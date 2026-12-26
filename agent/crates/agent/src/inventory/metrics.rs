//! Heartbeat metrics.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kajigger_common::protocol::{Metrics, Volume};
use sysinfo::{Disks, System};

use crate::platform;

/// Keeps the counters needed to turn totals into rates between samples.
pub struct MetricsCollector {
    system: System,
    /// Network byte totals (received, sent) at the previous sample, and when they were read.
    last_network: Option<Reading>,
    last_sample: Option<Instant>,
    /// The adapter drivers on this machine count packets but not bytes, so
    /// the byte totals come from the IP layer instead.
    use_ip_layer: bool,
}

/// Network byte totals (received, sent) and the moment they were read. A rate is the difference between two
/// readings over the time between those two moments, not between the samples that used them: the totals can come
/// from `netsh`, which may take seconds, and the CPU and memory figures are refreshed after them.
pub type Reading = ((u64, u64), Instant);

/// Reads the totals now and notes when.
fn stamped(totals: Option<(u64, u64)>) -> Option<Reading> {
    totals.map(|t| (t, Instant::now()))
}

impl Default for MetricsCollector {
    fn default() -> Self {
        MetricsCollector::new()
    }
}

/// Bits per second between two readings of a byte counter. A counter that
/// went backward (an adapter was reset or removed, or a 32-bit counter
/// wrapped) counts as no traffic for that one interval.
pub fn rate_bps(previous: u64, current: u64, seconds: f64) -> u64 {
    if seconds <= 0.0 || current < previous {
        return 0;
    }
    ((current - previous) as f64 * 8.0 / seconds) as u64
}

/// Parses `netsh interface ipv4|ipv6 show subinterfaces` into (bytes in,
/// bytes out). Data rows start with four numbers (MTU, media state, bytes
/// in, bytes out) whatever the display language; the loopback interface is
/// recognized by its MTU of 4294967295.
pub fn parse_subinterfaces(output: &str) -> (u64, u64) {
    let (mut received, mut sent) = (0u64, 0u64);
    for line in output.lines() {
        let numbers: Vec<u64> = line.split_whitespace().take(4).map_while(|t| t.parse().ok()).collect();
        if numbers.len() != 4 || line.split_whitespace().count() < 5 {
            continue;
        }
        if numbers[0] == u64::from(u32::MAX) {
            continue;
        }
        received = received.saturating_add(numbers[2]);
        sent = sent.saturating_add(numbers[3]);
    }
    (received, sent)
}

/// Byte totals as the IP layer counts them (IPv4 plus IPv6).
#[cfg(windows)]
async fn ip_layer_totals() -> Option<(u64, u64)> {
    use crate::proc::{capture, Command};
    let mut totals: Option<(u64, u64)> = None;
    for family in ["ipv4", "ipv6"] {
        let cmd =
            Command::new(platform::system_program("netsh.exe")).args(["interface", family, "show", "subinterfaces"]);
        let Ok(out) = capture(cmd, Duration::from_secs(20), 256 * 1024).await else {
            continue;
        };
        if !out.success() {
            continue;
        }
        let (rx, tx) = parse_subinterfaces(&out.stdout_text());
        let sum = totals.get_or_insert((0, 0));
        sum.0 = sum.0.saturating_add(rx);
        sum.1 = sum.1.saturating_add(tx);
    }
    totals
}

#[cfg(not(windows))]
async fn ip_layer_totals() -> Option<(u64, u64)> {
    None
}

/// Whether the driver counters are unusable: packets were counted but not a
/// single byte. Seen with the Intel PRO/1000 (e1000) driver in virtual machines.
pub fn driver_counts_no_bytes(totals: &platform::NetworkTotals) -> bool {
    totals.received == 0 && totals.sent == 0 && totals.packets > 0
}

impl MetricsCollector {
    pub fn new() -> MetricsCollector {
        let mut system = System::new();
        system.refresh_cpu_usage();
        MetricsCollector {
            system,
            last_network: None,
            last_sample: None,
            use_ip_layer: false,
        }
    }

    fn is_first_sample(&self) -> bool {
        self.last_sample.is_none()
    }

    /// Starts the measuring window for the first sample.
    fn prime(&mut self, network: Option<Reading>) {
        self.system.refresh_cpu_usage();
        self.last_network = network;
        self.last_sample = Some(Instant::now());
    }

    /// Takes a sample. CPU figures cover the time since the previous sample (or since `prime`), network figures the
    /// time between the previous reading and `network`, the current one.
    fn sample(&mut self, network: Option<Reading>) -> Metrics {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        let (rx_bps, tx_bps) = match (self.last_network, network) {
            (Some((before, then)), Some((now, at))) => {
                let seconds = at.saturating_duration_since(then).as_secs_f64();
                (rate_bps(before.0, now.0, seconds), rate_bps(before.1, now.1, seconds))
            }
            _ => (0, 0),
        };
        self.last_sample = Some(Instant::now());
        self.last_network = network;

        let sessions = platform::user_sessions();
        let mut logged_in_users: Vec<String> = sessions.into_iter().map(|s| s.user).collect();
        logged_in_users.sort();
        logged_in_users.dedup();

        Metrics {
            cpu_percent: (f64::from(self.system.global_cpu_usage()).clamp(0.0, 100.0) * 10.0).round() / 10.0,
            mem_total: self.system.total_memory(),
            mem_used: self.system.used_memory(),
            uptime_seconds: System::uptime(),
            volumes: volumes(),
            // Bits per second (the server's metrics API documents rx/tx that way).
            net_rx_bps: rx_bps,
            net_tx_bps: tx_bps,
            logged_in_users,
            last_user: platform::last_user(),
            reboot_pending: platform::reboot_pending(),
            // Asked beside the sample (`crate::idle`): it may wait for a program in the user's session.
            idle_seconds: None,
        }
    }
}

/// Current byte totals (received, sent): from the adapter drivers, or from
/// the IP layer when the drivers do not count bytes.
async fn network_totals(collector: &Arc<Mutex<MetricsCollector>>) -> Option<(u64, u64)> {
    let lock = |c: &Arc<Mutex<MetricsCollector>>| c.lock().map(|g| g.use_ip_layer).unwrap_or(false);
    if !lock(collector) {
        let native = tokio::task::spawn_blocking(platform::network_totals)
            .await
            .ok()
            .flatten();
        match native {
            Some(totals) if driver_counts_no_bytes(&totals) => {
                log::info!(target: "metrics", "the network driver reports no byte counts; using the IP layer's counters");
                if let Ok(mut guard) = collector.lock() {
                    guard.use_ip_layer = true;
                    // The two sources are not comparable; start a new baseline.
                    guard.last_network = None;
                }
            }
            Some(totals) => return Some((totals.received, totals.sent)),
            None => return None,
        }
    }
    ip_layer_totals().await
}

/// Takes one heartbeat sample. The first call measures over one second so
/// that even a single sample has CPU and network rates.
pub async fn sample(collector: &Arc<Mutex<MetricsCollector>>) -> Option<Metrics> {
    let first = collector.lock().map(|c| c.is_first_sample()).unwrap_or(false);
    if first {
        let baseline = stamped(network_totals(collector).await);
        if let Ok(mut guard) = collector.lock() {
            guard.prime(baseline);
        }
        tokio::time::sleep(Duration::from_millis(1000).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL)).await;
    }
    let network = stamped(network_totals(collector).await);
    let collector = collector.clone();
    tokio::task::spawn_blocking(move || collector.lock().ok().map(|mut c| c.sample(network)))
        .await
        .ok()
        .flatten()
}

/// Fixed volumes with a file system.
pub fn volumes() -> Vec<Volume> {
    let disks = Disks::new_with_refreshed_list();
    let mut out: Vec<Volume> = disks
        .list()
        .iter()
        .filter(|d| !d.is_removable() && d.total_space() > 0)
        .map(|d| {
            let mount = d.mount_point().to_string_lossy();
            let name = mount.trim_end_matches(['\\', '/']);
            Volume {
                name: if name.is_empty() {
                    mount.to_string()
                } else {
                    name.to_string()
                },
                label: d.name().to_string_lossy().into_owned(),
                fs: d.file_system().to_string_lossy().into_owned(),
                total: d.total_space(),
                free: d.available_space(),
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_are_bits_per_second_and_survive_counter_resets() {
        assert_eq!(rate_bps(1000, 2000, 1.0), 8000);
        assert_eq!(rate_bps(0, 7_500_000, 60.0), 1_000_000);
        assert_eq!(rate_bps(5000, 5000, 60.0), 0);
        assert_eq!(
            rate_bps(5000, 100, 60.0),
            0,
            "a counter that went backward is not traffic"
        );
        assert_eq!(rate_bps(0, 100, 0.0), 0);
    }

    #[test]
    fn subinterface_table_is_parsed_without_relying_on_the_headings() {
        // Output captured on a Windows 11 virtual machine whose Intel
        // PRO/1000 driver reports zero bytes to every other interface.
        let english = "\r\n       MTU  MediaSenseState      Bytes In     Bytes Out  Interface\r\n\
                       ----------  ---------------  ------------  ------------  -------------\r\n\
                       4294967295                1             0          8317  Loopback Pseudo-Interface 1\r\n\
                       \x20     1500                1    3716666945      33879857  Ethernet\r\n\r\n";
        assert_eq!(parse_subinterfaces(english), (3716666945, 33879857));

        // Another display language, two adapters, an interface name that starts with a number.
        let german = "   MTU  Medienerkennungsstatus  Bytes eingehend  Bytes ausgehend  Schnittstelle\r\n\
                      ------  ----------------------  ---------------  ---------------  -------------\r\n\
                      4294967295                1                0             100  Loopback Pseudo-Interface 1\r\n\
                      1500                1             1000             2000  Ethernet\r\n\
                      1400                5              300               40  2 WLAN\r\n";
        assert_eq!(parse_subinterfaces(german), (1300, 2040));
        assert_eq!(parse_subinterfaces(""), (0, 0));
        assert_eq!(
            parse_subinterfaces("The requested operation requires elevation.\r\n"),
            (0, 0)
        );
        assert_eq!(
            parse_subinterfaces("1 2 3 4\r\n"),
            (0, 0),
            "a row needs an interface name"
        );
    }

    #[test]
    fn drivers_without_byte_counts_are_detected() {
        let totals = |received, sent, packets| platform::NetworkTotals {
            received,
            sent,
            packets,
        };
        assert!(driver_counts_no_bytes(&totals(0, 0, 2_511_107)));
        assert!(!driver_counts_no_bytes(&totals(10, 0, 5)));
        assert!(
            !driver_counts_no_bytes(&totals(0, 0, 0)),
            "an adapter that has seen nothing is not broken"
        );
    }

    #[test]
    fn rates_come_from_the_difference_between_samples() {
        let mut c = MetricsCollector::new();
        let t0 = Instant::now();
        c.prime(Some(((1_000_000, 500_000), t0)));
        // 250,000 bytes in a quarter of a second: 8 Mbit/s, however long the sample itself takes to run.
        let m = c.sample(Some(((1_250_000, 500_000), t0 + Duration::from_millis(250))));
        assert_eq!(m.net_rx_bps, 8_000_000);
        assert_eq!(m.net_tx_bps, 0);
        // A reading that arrives late (a slow `netsh`) is measured to the moment it was read: 1,000,000 bytes over
        // the 4 seconds between the two readings.
        let m = c.sample(Some(((2_250_000, 500_000), t0 + Duration::from_millis(4_250))));
        assert_eq!(m.net_rx_bps, 2_000_000);
        // Readings out of order or at the same moment are no traffic, not a division by zero.
        assert_eq!(c.sample(Some(((3_000_000, 500_000), t0))).net_rx_bps, 0);
        // No reading this time: no rate, and no bogus spike on the next one.
        assert_eq!(c.sample(None).net_rx_bps, 0);
        let later = t0 + Duration::from_secs(10);
        assert_eq!(c.sample(Some(((9_000_000, 9_000_000), later))).net_rx_bps, 0);
    }

    #[tokio::test]
    async fn sample_is_plausible() {
        let collector = Arc::new(Mutex::new(MetricsCollector::new()));
        let m = sample(&collector).await.expect("sample");
        assert!(m.mem_total > 0 && m.mem_used <= m.mem_total);
        assert!((0.0..=100.0).contains(&m.cpu_percent));
        assert!(m.uptime_seconds > 0);
        assert!(!m.volumes.is_empty());
        for v in &m.volumes {
            assert!(v.free <= v.total);
            assert!(!v.name.ends_with('\\'));
        }
        // A second sample works without the one-second warm-up.
        assert!(sample(&collector).await.is_some());
    }
}
