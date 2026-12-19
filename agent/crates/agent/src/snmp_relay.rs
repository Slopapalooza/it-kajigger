//! SNMP trap relay (protocol section 12).
//!
//! A backup server inside a client's network (Veeam, a NAS) can send SNMP
//! traps, but rarely to a server on the internet, and SNMP v1/v2c would cross
//! it unencrypted. The server can make this agent a relay instead: it listens
//! on the UDP ports the server names, keeps only packets that look like SNMP
//! and come from an allowed sender, and forwards each one, untouched, over its
//! own connection as an `snmp_trap` frame. The server decodes the SNMP message;
//! the agent never parses more than the first byte.
//!
//! The settings are saved, so the relay listens from the moment the service
//! starts. Traps that arrive while the agent is not connected wait in memory
//! (at most [`QUEUE_LIMIT`]); a restart loses them.
//!
//! The relay only ever accepts senders the server names: with no sender in
//! its settings it opens no port at all. On Windows the agent also keeps one
//! inbound firewall rule for its own program and those ports (group
//! `ITKJ SNMP relay`), limited to those senders. Safe mode never touches the
//! firewall.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use kajigger_common::files::write_json_atomic;
use kajigger_common::protocol::{
    AgentMessage, RelayFirewall, SnmpRelayMessage, SnmpRelayPort, SnmpRelayState, SnmpTrap,
};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};

use crate::core::Core;
use crate::lockdown::ranges::{self, Family, Span};
use crate::safety::{SafeMode, SystemChange};

/// At most this many ports.
pub const MAX_PORTS: usize = 8;
/// At most this many allowed senders; the rest of a longer list is left out (the server never sends more).
pub const MAX_ALLOW: usize = 200;
/// Reported for each port while the settings name no sender.
pub const NO_SENDERS: &str = "no sender is allowed: name the backup server's address on the monitor";
/// Larger packets are not traps anyone sends; they are dropped.
pub const MAX_PACKET_BYTES: usize = 16 * 1024;
/// Traps kept while the agent is not connected. When full, the oldest trap of the sender with the most queued goes
/// (B-16), so one sender that floods pushes out its own traps, not the others'.
pub const QUEUE_LIMIT: usize = 500;
/// Packets accepted per second; the rest are dropped (a misconfigured device must not flood the connection).
pub const RATE_PER_SECOND: u32 = 50;
/// Packets accepted per second from one sender (B-16): one sender that floods leaves the rest of the budget to the
/// others.
pub const RATE_PER_SENDER: u32 = 25;
/// Senders counted within one second; packets from further senders that second are dropped.
const MAX_SENDERS_PER_SECOND: usize = 1024;
/// How often a port that could not be opened is tried again.
const RETRY_EVERY: Duration = Duration::from_secs(60);

/// Drops one trap from a full queue (B-16): the oldest of the sender with the most traps queued (the oldest of
/// those senders when several tie). False when the queue is empty.
fn shed(queue: &mut VecDeque<SnmpTrap>) -> bool {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for trap in queue.iter() {
        *counts.entry(trap.source.as_str()).or_insert(0) += 1;
    }
    let Some(most) = counts.values().copied().max() else {
        return false;
    };
    let Some(index) = queue.iter().position(|t| counts.get(t.source.as_str()) == Some(&most)) else {
        return false;
    };
    queue.remove(index);
    true
}

/// The relay's settings, normalized.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    pub ports: Vec<u16>,
    pub allow: Vec<String>,
}

impl RelayConfig {
    /// Sorted, without duplicates or entries that do not parse, within the limits.
    pub fn from_message(message: SnmpRelayMessage) -> RelayConfig {
        let mut ports: Vec<u16> = message.ports.into_iter().filter(|p| *p != 0).collect();
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(MAX_PORTS);
        let mut allow: Vec<String> = message
            .allow
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| ranges::parse_entry(a).is_some())
            .collect();
        allow.sort();
        allow.dedup();
        allow.truncate(MAX_ALLOW);
        RelayConfig { ports, allow }
    }

    pub fn is_active(&self) -> bool {
        !self.ports.is_empty()
    }

    /// Ports to open and at least one sender to accept: the relay never listens for everyone.
    pub fn listens(&self) -> bool {
        !self.ports.is_empty() && !self.allow.is_empty()
    }

    /// What the firewall rule is made for: nothing unless the relay listens.
    fn for_firewall(&self) -> RelayConfig {
        if self.listens() {
            self.clone()
        } else {
            RelayConfig::default()
        }
    }
}

/// What is saved in `snmp-relay.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    config: RelayConfig,
    /// The settings the firewall rule was last made for; `None` when there is no rule.
    firewall: Option<RelayConfig>,
}

impl Saved {
    fn load(path: &Path) -> Saved {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &Path) {
        if let Err(e) = write_json_atomic(path, self) {
            log::error!(target: "snmp_relay", "could not save the relay settings: {e}");
        }
    }
}

/// The senders a relay accepts.
struct Allow(Vec<(Family, Span)>);

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

impl Allow {
    fn new(entries: &[String]) -> Allow {
        Allow(entries.iter().filter_map(|e| ranges::parse_entry(e)).collect())
    }

    /// An empty list accepts nobody.
    fn permits(&self, ip: IpAddr) -> bool {
        let (family, number) = ranges::to_number(unmapped(ip));
        self.0
            .iter()
            .any(|(f, span)| *f == family && span.start <= number && number <= span.end)
    }
}

pub type FirewallFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// The relay's firewall rule, behind a trait so tests never touch the real firewall.
pub trait FirewallRule: Send + Sync {
    /// False where the agent does not manage the firewall (not Windows).
    fn managed(&self) -> bool;
    /// Replaces the relay's rule with one for these ports and senders; no ports removes it.
    fn apply<'a>(&'a self, permit: &'a SystemChange, config: &'a RelayConfig) -> FirewallFuture<'a>;
}

/// What the relay reaches the machine through: tests listen on loopback and record firewall changes.
pub struct Backend {
    pub firewall: Box<dyn FirewallRule>,
    /// The address the relay listens on.
    pub bind_ip: IpAddr,
}

impl Backend {
    /// Every IPv4 interface and the system's firewall.
    pub fn system() -> Backend {
        Backend {
            firewall: Box::new(SystemFirewall),
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        }
    }
}

struct SystemFirewall;

#[cfg(windows)]
const APPLY_SCRIPT: &str = r#"
$group = 'ITKJ SNMP relay'
$ports = @([string]$env:KJ_RELAY_PORTS -split ',' | Where-Object { $_ -ne '' })
foreach ($p in $ports) { if ($p -notmatch '^[0-9]{1,5}$') { throw ('not a port: ' + $p) } }
$remote = @([string]$env:KJ_RELAY_REMOTE -split ',' | Where-Object { $_ -ne '' })
foreach ($a in $remote) {
    if ($a -notmatch '^[0-9a-fA-F:\.]{2,45}(/[0-9]{1,3})?$') { throw ('not an address: ' + $a) }
}
$old = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
if ($ports.Count -gt 0) {
    if ($remote.Count -eq 0) { throw 'no senders to allow' }
    $params = @{
        Group = $group; DisplayName = ('ITKJ SNMP relay (UDP ' + ($ports -join ', ') + ')')
        Description = 'Lets the ITKJ Endpoint Agent receive SNMP traps to forward to IT-Kajigger (backup monitoring).'
        Direction = 'Inbound'; Action = 'Allow'; Protocol = 'UDP'; LocalPort = $ports; RemoteAddress = $remote
        Profile = 'Any'; Enabled = 'True'
    }
    if ($env:KJ_RELAY_PROGRAM) { $params['Program'] = $env:KJ_RELAY_PROGRAM }
    $null = New-NetFirewallRule @params
}
if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }
@{ ok = $true; removed = $old.Count } | ConvertTo-Json -Compress
"#;

impl FirewallRule for SystemFirewall {
    fn managed(&self) -> bool {
        cfg!(windows)
    }

    #[cfg(windows)]
    fn apply<'a>(&'a self, _permit: &'a SystemChange, config: &'a RelayConfig) -> FirewallFuture<'a> {
        Box::pin(async move {
            let ports = config.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
            // The script refuses ports without senders: a rule never lets everyone in.
            let remote = config.allow.join(",");
            let program = std::env::current_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            crate::ps::run_json::<serde_json::Value>(
                APPLY_SCRIPT,
                &[
                    ("KJ_RELAY_PORTS", ports),
                    ("KJ_RELAY_REMOTE", remote),
                    ("KJ_RELAY_PROGRAM", program),
                ],
                Duration::from_secs(120),
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
        })
    }

    #[cfg(not(windows))]
    fn apply<'a>(&'a self, _permit: &'a SystemChange, _config: &'a RelayConfig) -> FirewallFuture<'a> {
        Box::pin(async { Err("this agent does not manage the firewall here".to_string()) })
    }
}

/// The relay's shared state, held by [`Core`].
pub struct Relay {
    file: PathBuf,
    bind_ip: IpAddr,
    saved: Mutex<Saved>,
    firewall: Box<dyn FirewallRule>,
    /// The current settings; the relay task starts over when they change.
    config: watch::Sender<RelayConfig>,
    queue: Mutex<VecDeque<SnmpTrap>>,
    /// Signaled when a trap is queued.
    queued: Notify,
    window: Mutex<(Instant, u32, HashMap<IpAddr, u32>)>,
    received: AtomicU64,
    forwarded: AtomicU64,
    dropped: AtomicU64,
    ports: Mutex<Vec<SnmpRelayPort>>,
    firewall_state: Mutex<(RelayFirewall, Option<String>)>,
}

impl Relay {
    /// The relay with the settings saved in `file`.
    pub fn new(file: PathBuf, backend: Backend) -> Relay {
        let saved = Saved::load(&file);
        let (config, _) = watch::channel(saved.config.clone());
        Relay {
            file,
            bind_ip: backend.bind_ip,
            saved: Mutex::new(saved),
            firewall: backend.firewall,
            config,
            queue: Mutex::new(VecDeque::new()),
            queued: Notify::new(),
            window: Mutex::new((Instant::now(), 0, HashMap::new())),
            received: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            ports: Mutex::new(Vec::new()),
            firewall_state: Mutex::new((RelayFirewall::None, None)),
        }
    }

    /// Stores new settings and tells the relay task; false when nothing changed.
    fn set_config(&self, config: RelayConfig) -> bool {
        {
            let mut saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
            if saved.config == config {
                return false;
            }
            saved.config = config.clone();
            saved.save(&self.file);
        }
        self.config.send_replace(config);
        true
    }

    /// The current report.
    pub fn state(&self) -> SnmpRelayState {
        let (firewall, firewall_error) = self.firewall_state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        SnmpRelayState {
            ports: self.ports.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            firewall,
            firewall_error,
            received: self.received.load(Ordering::Relaxed),
            forwarded: self.forwarded.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            queued: self.queue.lock().unwrap_or_else(|e| e.into_inner()).len() as u64,
        }
    }

    fn report(&self, core: &Core) {
        core.send_volatile(AgentMessage::SnmpRelayState(self.state()));
    }

    /// Takes one packet: keeps it when it looks like SNMP, comes from an allowed sender, and fits the rate.
    fn accept_packet(&self, allow: &Allow, data: &[u8], from: IpAddr, port: u16, now: Instant) -> bool {
        self.received.fetch_add(1, Ordering::Relaxed);
        // Every SNMP message is an ASN.1 SEQUENCE.
        if data.is_empty() || data.len() > MAX_PACKET_BYTES || data[0] != 0x30 || !allow.permits(from) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        {
            let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
            if now.duration_since(window.0) >= Duration::from_secs(1) {
                *window = (now, 0, HashMap::new());
            }
            let known = window.2.contains_key(&from);
            let sender = if known || window.2.len() < MAX_SENDERS_PER_SECOND {
                *window.2.entry(from).or_insert(0)
            } else {
                RATE_PER_SENDER
            };
            if window.1 >= RATE_PER_SECOND || sender >= RATE_PER_SENDER {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            window.1 += 1;
            if let Some(count) = window.2.get_mut(&from) {
                *count += 1;
            }
        }
        let source = unmapped(from);
        let trap = SnmpTrap {
            received_at: precise_now(),
            source: source.to_string(),
            port,
            packet: base64::engine::general_purpose::STANDARD.encode(data),
        };
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.push_back(trap);
        while queue.len() > QUEUE_LIMIT && shed(&mut queue) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        drop(queue);
        self.queued.notify_one();
        true
    }

    /// Sends what is queued while the agent is connected and approved.
    async fn flush(&self, core: &Core) {
        loop {
            // Each send can wait five seconds for a stalled connection; with a full queue that would hold the
            // stopping service for most of an hour.
            if !core.is_connected() || !core.is_approved() || core.stop.is_canceled() {
                return;
            }
            let Some(trap) = self.queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front() else {
                return;
            };
            if core.send_volatile_wait(AgentMessage::SnmpTrap(trap.clone())).await {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
            } else if !core.is_connected() || !core.is_approved() {
                // The connection went away while this trap was on its way: it waits for the next one, first in
                // line. The loop ends here, so a trap is never retried before the connection is back.
                self.requeue(trap);
                return;
            } else {
                // Still connected, but the send queue stayed full for five seconds (each try waits that long, so
                // this cannot spin): given up, and counted as lost, never as forwarded.
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Puts a trap that was not sent back at the front of the queue. The queue keeps its bound: when traps arrived
    /// meanwhile and it is over the limit, traps go as they do when a trap arrives at a full queue.
    fn requeue(&self, trap: SnmpTrap) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.push_front(trap);
        while queue.len() > QUEUE_LIMIT && shed(&mut queue) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Brings the firewall rule in line with the settings. Without a change
    /// since the last rule, it is made again only at start-up (someone may
    /// have removed it).
    async fn sync_firewall(&self, safe: SafeMode, config: &RelayConfig, startup: bool) {
        let applied = self.saved.lock().unwrap_or_else(|e| e.into_inner()).firewall.clone();
        let state = if !self.firewall.managed() {
            (RelayFirewall::Unmanaged, None)
        } else if safe.is_enabled() {
            (RelayFirewall::Skipped, None)
        } else if !config.is_active() && applied.is_none() {
            (RelayFirewall::None, None)
        } else if applied.as_ref() == Some(config) && !startup {
            self.firewall_state.lock().unwrap_or_else(|e| e.into_inner()).clone()
        } else {
            let permit = match safe.authorize("change the SNMP relay's firewall rule") {
                Ok(p) => p,
                Err(_) => return,
            };
            match self.firewall.apply(&permit, config).await {
                Ok(()) => {
                    let mut saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
                    saved.firewall = config.is_active().then(|| config.clone());
                    saved.save(&self.file);
                    if config.is_active() {
                        log::info!(target: "snmp_relay", "firewall rule set for UDP {:?}", config.ports);
                        (RelayFirewall::Ok, None)
                    } else {
                        log::info!(target: "snmp_relay", "firewall rule removed");
                        (RelayFirewall::None, None)
                    }
                }
                Err(e) => {
                    log::warn!(target: "snmp_relay", "could not set the firewall rule: {e}");
                    (RelayFirewall::Failed, Some(e))
                }
            }
        };
        *self.firewall_state.lock().unwrap_or_else(|e| e.into_inner()) = state;
    }
}

/// Now in RFC 3339 with microseconds (traps can arrive within the same second).
fn precise_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    let now = now.replace_nanosecond(now.microsecond() * 1000).unwrap_or(now);
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| kajigger_common::timefmt::now_rfc3339())
}

/// What a port that cannot be opened is reported as.
fn bind_error(port: u16, e: &std::io::Error) -> String {
    match e.kind() {
        // Windows answers "access denied" when another program holds the port for itself.
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied => {
            if port == 162 && cfg!(windows) {
                "UDP port 162 is in use by another program (often the Windows SNMP Trap service, which holds it while it runs)"
                    .to_string()
            } else {
                format!("UDP port {port} is in use by another program, or not allowed")
            }
        }
        _ => format!("could not listen on UDP port {port}: {e}"),
    }
}

/// `snmp_relay` from the server.
pub fn handle_message(core: &Arc<Core>, message: SnmpRelayMessage) {
    let config = RelayConfig::from_message(message);
    if core.relay.set_config(config.clone()) {
        log::info!(target: "snmp_relay", "relay settings: UDP {:?}, {} allowed senders", config.ports, config.allow.len());
    } else {
        // Nothing changed: the server still wants to know how the relay is doing.
        core.relay.report(core);
    }
}

/// Removes the relay's firewall rule when the agent is uninstalled.
pub fn on_agent_uninstall(paths: &kajigger_common::paths::Paths) -> Result<Option<String>, String> {
    let saved = Saved::load(&paths.snmp_relay_file());
    if saved.firewall.is_none() {
        return Ok(None);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // Uninstalling is an explicit administrative action, not safe mode.
    let permit = SafeMode::new(false)
        .authorize("remove the SNMP relay's firewall rule during uninstall")
        .map_err(|e| e.to_string())?;
    runtime
        .block_on(SystemFirewall.apply(&permit, &RelayConfig::default()))
        .map(|()| Some("The SNMP relay's firewall rule was removed.".to_string()))
        .map_err(|e| format!("the SNMP relay's firewall rule could not be removed: {e}"))
}

/// Receives on one socket until the task is aborted.
async fn receive(core: Arc<Core>, socket: UdpSocket, port: u16, allow: Arc<Allow>) {
    let mut buf = vec![0u8; 65536];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                core.relay
                    .accept_packet(&allow, &buf[..n], from.ip(), port, Instant::now());
            }
            Err(e) => {
                // Windows reports an earlier ICMP "port unreachable" as an error on a UDP socket; nothing is wrong.
                log::debug!(target: "snmp_relay", "receive on UDP {port}: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// The relay task: listens with the current settings and starts over when they change.
pub async fn run(core: Arc<Core>) {
    let relay = &core.relay;
    let mut settings = relay.config.subscribe();
    let mut startup = true;
    loop {
        let config = settings.borrow_and_update().clone();
        let open = config.listens();
        relay.sync_firewall(core.safe, &config.for_firewall(), startup).await;
        startup = false;
        let allow = Arc::new(Allow::new(&config.allow));
        let mut receivers = tokio::task::JoinSet::new();
        let mut states: Vec<SnmpRelayPort> = Vec::new();
        for &port in &config.ports {
            if !open {
                states.push(SnmpRelayPort {
                    port,
                    listening: false,
                    error: Some(NO_SENDERS.to_string()),
                });
                continue;
            }
            states.push(match UdpSocket::bind(SocketAddr::new(relay.bind_ip, port)).await {
                Ok(socket) => {
                    receivers.spawn(receive(core.clone(), socket, port, allow.clone()));
                    SnmpRelayPort {
                        port,
                        listening: true,
                        error: None,
                    }
                }
                Err(e) => {
                    let error = bind_error(port, &e);
                    log::warn!(target: "snmp_relay", "{error}");
                    SnmpRelayPort {
                        port,
                        listening: false,
                        error: Some(error),
                    }
                }
            });
        }
        if open {
            log::info!(target: "snmp_relay", "relaying SNMP traps on UDP {:?}", config.ports);
        } else if config.is_active() {
            log::warn!(target: "snmp_relay", "not listening on UDP {:?}: {NO_SENDERS}", config.ports);
        }
        *relay.ports.lock().unwrap_or_else(|e| e.into_inner()) = states;
        relay.report(&core);

        let mut retry = tokio::time::interval(RETRY_EVERY);
        retry.tick().await;
        let mut flush = tokio::time::interval(Duration::from_secs(1));
        loop {
            let failed: Vec<u16> = relay
                .ports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|p| !p.listening)
                .map(|p| p.port)
                .collect();
            tokio::select! {
                _ = settings.changed() => break,
                _ = core.stop.canceled() => return,
                _ = relay.queued.notified() => relay.flush(&core).await,
                _ = flush.tick() => relay.flush(&core).await,
                _ = retry.tick(), if open && !failed.is_empty() => {
                    let mut opened = false;
                    for port in failed {
                        if let Ok(socket) = UdpSocket::bind(SocketAddr::new(relay.bind_ip, port)).await {
                            receivers.spawn(receive(core.clone(), socket, port, allow.clone()));
                            for p in relay.ports.lock().unwrap_or_else(|e| e.into_inner()).iter_mut().filter(|p| p.port == port) {
                                p.listening = true;
                                p.error = None;
                            }
                            log::info!(target: "snmp_relay", "UDP port {port} is open now");
                            opened = true;
                        }
                    }
                    if opened {
                        relay.report(&core);
                    }
                }
            }
        }
        // Closing the sockets before listening with the new settings.
        receivers.shutdown().await;
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;

    /// Records what the relay asked of the firewall.
    #[derive(Default)]
    pub struct RecordingFirewall {
        pub calls: Arc<Mutex<Vec<RelayConfig>>>,
    }

    /// Loopback and a recording firewall.
    pub fn backend() -> (Backend, Arc<Mutex<Vec<RelayConfig>>>) {
        let firewall = RecordingFirewall::default();
        let calls = firewall.calls.clone();
        (
            Backend {
                firewall: Box::new(firewall),
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            calls,
        )
    }

    impl FirewallRule for RecordingFirewall {
        fn managed(&self) -> bool {
            true
        }
        fn apply<'a>(&'a self, _permit: &'a SystemChange, config: &'a RelayConfig) -> FirewallFuture<'a> {
            self.calls.lock().unwrap().push(config.clone());
            Box::pin(async { Ok(()) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;
    use kajigger_common::protocol::Approval;

    fn message(ports: &[u16], allow: &[&str]) -> SnmpRelayMessage {
        SnmpRelayMessage {
            ports: ports.to_vec(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn settings_are_normalized() {
        let c = RelayConfig::from_message(message(
            &[1162, 0, 162, 162],
            &[" 10.0.0.5", "10.0.1.0/24", "nonsense", "10.0.0.5"],
        ));
        assert_eq!(c.ports, vec![162, 1162]);
        assert_eq!(c.allow, vec!["10.0.0.5", "10.0.1.0/24"]);
        assert!(c.is_active());
        assert!(!RelayConfig::from_message(message(&[], &[])).is_active());
        let many: Vec<String> = (0..=MAX_ALLOW)
            .map(|i| format!("10.2.{}.{}", i / 200, i % 200 + 1))
            .collect();
        let c = RelayConfig::from_message(SnmpRelayMessage {
            ports: vec![162],
            allow: many,
        });
        assert_eq!(c.allow.len(), MAX_ALLOW, "a longer list is cut, never opened up");
        assert!(c.listens());
        assert!(
            !RelayConfig::from_message(message(&[162], &["nonsense"])).listens(),
            "no sender, no listening"
        );
        // Ports that do not fit are left out, the rest of the message stays.
        let m: SnmpRelayMessage =
            serde_json::from_str(r#"{"ports":[162,70000,"x",1162],"allow":["10.0.0.5",7]}"#).unwrap();
        assert_eq!(m.ports, vec![162, 1162]);
        assert_eq!(m.allow, vec!["10.0.0.5"]);
    }

    #[test]
    fn senders_are_checked_against_the_allowed_list() {
        let allow = Allow::new(&["10.0.0.5".into(), "192.168.8.0/22".into()]);
        assert!(allow.permits("10.0.0.5".parse().unwrap()));
        assert!(allow.permits("192.168.11.254".parse().unwrap()));
        assert!(allow.permits("::ffff:10.0.0.5".parse().unwrap()));
        assert!(!allow.permits("10.0.0.6".parse().unwrap()));
        assert!(!allow.permits("192.168.12.1".parse().unwrap()));
        assert!(
            !Allow::new(&[]).permits("203.0.113.9".parse().unwrap()),
            "an empty list accepts nobody"
        );
    }

    /// A sender the settings allow through a range is relayed, whichever host it is, the relay device included, as
    /// in 0.1.19: a backup product on the relay device itself, named through its subnet, keeps working after an
    /// update.
    #[test]
    fn a_sender_inside_an_allowed_range_is_relayed_whichever_host_it_is() {
        let dir = temp_dir();
        let (relay, _) = relay(&dir);
        let subnet = Allow::new(&["10.0.0.0/24".into()]);
        let t0 = Instant::now();
        for sender in ["10.0.0.9", "10.0.0.5", "::ffff:10.0.0.9"] {
            assert!(
                relay.accept_packet(&subnet, &[0x30, 0x00], sender.parse().unwrap(), 162, t0),
                "{sender}"
            );
        }
        assert!(!relay.accept_packet(&subnet, &[0x30, 0x00], "127.0.0.1".parse().unwrap(), 162, t0));
        assert_eq!((relay.state().queued, relay.state().dropped), (3, 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A trap taken off the queue just as the connection dropped waits for the next connection, first in line.
    #[test]
    fn a_trap_the_lost_connection_did_not_take_goes_back_first() {
        let dir = temp_dir();
        let (relay, _) = relay(&dir);
        let allow = Allow::new(&["10.0.0.5".into()]);
        let t0 = Instant::now();
        for i in 0..3 {
            relay.accept_packet(
                &allow,
                &[0x30, i],
                "10.0.0.5".parse().unwrap(),
                162,
                t0 + Duration::from_secs(u64::from(i)),
            );
        }
        let first = relay.queue.lock().unwrap().pop_front().unwrap();
        relay.requeue(first.clone());
        assert_eq!(relay.queue.lock().unwrap().front().unwrap().packet, first.packet);
        assert_eq!((relay.state().queued, relay.state().dropped), (3, 0));

        // Over the limit, the oldest goes, as for a trap arriving at a full queue.
        for i in 0..QUEUE_LIMIT as u64 {
            relay.accept_packet(
                &allow,
                &[0x30, 0x7f],
                "10.0.0.5".parse().unwrap(),
                162,
                t0 + Duration::from_secs(10 + i),
            );
        }
        let oldest = relay.queue.lock().unwrap().pop_front().unwrap();
        relay.accept_packet(
            &allow,
            &[0x30, 0x7e],
            "10.0.0.5".parse().unwrap(),
            162,
            t0 + Duration::from_secs(9999),
        );
        let dropped = relay.state().dropped;
        relay.requeue(oldest.clone());
        let state = relay.state();
        assert_eq!((state.queued as usize, state.dropped), (QUEUE_LIMIT, dropped + 1));
        assert_ne!(
            relay.queue.lock().unwrap().front().unwrap().received_at,
            oldest.received_at
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Through `flush`: the connection drops while a send waits on a full queue; the trap is kept, not dropped, and
    /// the flush ends instead of retrying.
    #[tokio::test(start_paused = true)]
    async fn a_flush_cut_short_by_a_lost_connection_keeps_the_trap() {
        let core = testing::core(true);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        for _ in 0..300 {
            core.send_volatile(AgentMessage::Pong);
        }
        let allow = Allow::new(&["10.0.0.5".into()]);
        for i in 0..2 {
            core.relay.accept_packet(
                &allow,
                &[0x30, 0x00],
                "10.0.0.5".parse().unwrap(),
                162,
                Instant::now() + Duration::from_secs(i),
            );
        }
        let before = core.relay.state();
        let cut = {
            let core = core.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                core.set_connected(false);
            }
        };
        tokio::join!(core.relay.flush(&core), cut);
        let after = core.relay.state();
        assert_eq!(after.queued, 2, "both traps wait for the next connection");
        assert_eq!((after.forwarded, after.dropped), (before.forwarded, before.dropped));
        testing::cleanup(&core);
    }

    fn relay(dir: &Path) -> (Relay, Arc<Mutex<Vec<RelayConfig>>>) {
        let (backend, calls) = fake::backend();
        (Relay::new(dir.join("snmp-relay.json"), backend), calls)
    }

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-relay-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn packets_are_filtered_rate_limited_and_queued() {
        let dir = temp_dir();
        let (relay, _) = relay(&dir);
        let allow = Allow::new(&["10.0.0.5".into()]);
        let sender: IpAddr = "10.0.0.5".parse().unwrap();
        let t0 = Instant::now();
        assert!(relay.accept_packet(&allow, &[0x30, 0x10, 0x02], sender, 162, t0));
        assert!(!relay.accept_packet(&allow, b"hello", sender, 162, t0), "not SNMP");
        assert!(
            !relay.accept_packet(&allow, &[0x30; MAX_PACKET_BYTES + 1], sender, 162, t0),
            "too large"
        );
        assert!(
            !relay.accept_packet(&allow, &[0x30, 0x00], "10.0.0.6".parse().unwrap(), 162, t0),
            "sender"
        );
        for _ in 1..RATE_PER_SENDER {
            assert!(relay.accept_packet(&allow, &[0x30, 0x00], sender, 162, t0));
        }
        assert!(
            !relay.accept_packet(&allow, &[0x30, 0x00], sender, 162, t0),
            "over the rate"
        );
        assert!(relay.accept_packet(&allow, &[0x30, 0x00], sender, 162, t0 + Duration::from_secs(1)));
        let state = relay.state();
        assert_eq!(
            (state.received, state.dropped, state.queued),
            (u64::from(RATE_PER_SENDER) + 5, 4, u64::from(RATE_PER_SENDER) + 1)
        );
        let first = relay.queue.lock().unwrap().front().cloned().unwrap();
        assert_eq!(first.source, "10.0.0.5");
        assert_eq!(first.port, 162);
        assert_eq!(
            base64::engine::general_purpose::STANDARD.decode(&first.packet).unwrap(),
            vec![0x30, 0x10, 0x02]
        );
        assert!(kajigger_common::timefmt::parse_rfc3339(&first.received_at).is_some());

        // A full queue lets the oldest go.
        let open = Allow::new(&["10.0.0.5".into()]);
        for i in 0..QUEUE_LIMIT + 10 {
            relay.accept_packet(
                &open,
                &[0x30, 0x01],
                sender,
                162,
                t0 + Duration::from_secs(10 + i as u64),
            );
        }
        assert_eq!(relay.state().queued as usize, QUEUE_LIMIT);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// B-16: one sender that floods neither takes the whole rate nor pushes the other senders' traps out of the queue.
    #[test]
    fn one_flooding_sender_leaves_room_for_the_others() {
        let dir = temp_dir();
        let (relay, _) = relay(&dir);
        let allow = Allow::new(&["10.0.0.0/24".into()]);
        let flood: IpAddr = "10.0.0.9".parse().unwrap();
        let backup: IpAddr = "10.0.0.5".parse().unwrap();
        let t0 = Instant::now();
        let taken = (0..100).filter(|_| relay.accept_packet(&allow, &[0x30, 0x00], flood, 162, t0)).count();
        assert_eq!(taken, RATE_PER_SENDER as usize);
        assert!(relay.accept_packet(&allow, &[0x30, 0x01], backup, 162, t0), "the others still get through");
        // The total stays bounded.
        let others = (0..100u32)
            .filter(|i| relay.accept_packet(&allow, &[0x30, 0x00], IpAddr::from([10, 0, 0, 100 + (*i % 50) as u8]), 162, t0))
            .count();
        assert_eq!(taken + 1 + others, RATE_PER_SECOND as usize);

        // Offline for a long time: the flood fills the queue, and the backup server's trap stays.
        let mut t = t0;
        for _ in 0..(QUEUE_LIMIT / RATE_PER_SENDER as usize + 5) {
            t += Duration::from_secs(1);
            for _ in 0..RATE_PER_SENDER {
                relay.accept_packet(&allow, &[0x30, 0x00], flood, 162, t);
            }
        }
        let queue = relay.queue.lock().unwrap();
        assert_eq!(queue.len(), QUEUE_LIMIT);
        assert!(queue.iter().any(|trap| trap.source == "10.0.0.5"));
        drop(queue);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_firewall_rule_follows_the_settings_and_safe_mode() {
        let dir = temp_dir();
        let (relay, calls) = relay(&dir);
        let on = RelayConfig::from_message(message(&[162], &["10.0.0.5"]));
        // Nothing to do while the relay is off and no rule was made.
        relay
            .sync_firewall(SafeMode::new(false), &RelayConfig::default(), true)
            .await;
        assert!(calls.lock().unwrap().is_empty());
        relay.sync_firewall(SafeMode::new(false), &on, false).await;
        assert_eq!(relay.state().firewall, RelayFirewall::Ok);
        // The same settings again: no new rule, except at start-up.
        relay.sync_firewall(SafeMode::new(false), &on, false).await;
        assert_eq!(calls.lock().unwrap().len(), 1);
        let (reloaded, again) = super::tests::relay(&dir);
        reloaded.sync_firewall(SafeMode::new(false), &on, true).await;
        assert_eq!(again.lock().unwrap().len(), 1, "the rule is made again at start-up");
        // Turning the relay off removes the rule.
        relay
            .sync_firewall(SafeMode::new(false), &RelayConfig::default(), false)
            .await;
        assert_eq!(calls.lock().unwrap().last().unwrap(), &RelayConfig::default());
        assert_eq!(relay.state().firewall, RelayFirewall::None);
        assert!(Saved::load(&dir.join("snmp-relay.json")).firewall.is_none());
        // Safe mode never touches it.
        let (safe, untouched) = super::tests::relay(&dir);
        safe.sync_firewall(SafeMode::new(true), &on, true).await;
        assert!(untouched.lock().unwrap().is_empty());
        assert_eq!(safe.state().firewall, RelayFirewall::Skipped);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Settings from the server, a real UDP packet, and the frame that reaches the send queue.
    #[tokio::test]
    async fn relays_a_trap_from_the_network() {
        let core = testing::core(true);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        // A free port on loopback.
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let task = tokio::spawn(run(core.clone()));
        handle_message(&core, message(&[port], &["127.0.0.1"]));

        let mut rx = core.volatile_rx.lock().await;
        let state = loop {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("a frame")
                .unwrap()
            {
                AgentMessage::SnmpRelayState(s) if !s.ports.is_empty() => break s,
                _ => continue,
            }
        };
        assert_eq!(
            state.ports,
            vec![SnmpRelayPort {
                port,
                listening: true,
                error: None
            }]
        );
        assert_eq!(
            state.firewall,
            RelayFirewall::Skipped,
            "the test core runs in safe mode"
        );
        assert_eq!(Saved::load(&core.paths.snmp_relay_file()).config.ports, vec![port]);

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let packet = [
            0x30u8, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c',
        ];
        sender.send_to(&packet, ("127.0.0.1", port)).unwrap();
        let trap = loop {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("a trap")
                .unwrap()
            {
                AgentMessage::SnmpTrap(t) => break t,
                _ => continue,
            }
        };
        assert_eq!(trap.source, "127.0.0.1");
        assert_eq!(trap.port, port);
        assert_eq!(
            base64::engine::general_purpose::STANDARD.decode(&trap.packet).unwrap(),
            packet
        );
        assert_eq!(core.relay.state().forwarded, 1);

        // The same settings again only bring a report; turning the relay off closes the port.
        handle_message(&core, message(&[port], &["127.0.0.1"]));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap(),
            Some(AgentMessage::SnmpRelayState(_))
        ));
        handle_message(&core, message(&[], &[]));
        let state = loop {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("a frame")
                .unwrap()
            {
                AgentMessage::SnmpRelayState(s) => break s,
                _ => continue,
            }
        };
        assert!(state.ports.is_empty());
        drop(rx);
        let mut closed = false;
        for _ in 0..50 {
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(closed, "the port should be free again");

        // While disconnected, traps wait.
        core.set_connected(false);
        handle_message(&core, message(&[port], &["127.0.0.1"]));
        tokio::time::sleep(Duration::from_millis(300)).await;
        sender.send_to(&packet, ("127.0.0.1", port)).unwrap();
        for _ in 0..50 {
            if core.relay.state().queued == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(core.relay.state().queued, 1);

        core.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        testing::cleanup(&core);
    }

    /// A stopping agent does not work through the queue first (each send may wait for a stalled connection).
    #[tokio::test]
    async fn a_stopping_agent_does_not_flush() {
        let core = testing::core(true);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        let allow = Allow::new(&["10.0.0.5".into()]);
        for i in 0..3 {
            core.relay.accept_packet(
                &allow,
                &[0x30, 0x00],
                "10.0.0.5".parse().unwrap(),
                162,
                Instant::now() + Duration::from_secs(i),
            );
        }
        core.stop.cancel();
        core.relay.flush(&core).await;
        let state = core.relay.state();
        assert_eq!((state.queued, state.forwarded), (3, 0));
        testing::cleanup(&core);
    }

    /// A trap the connection does not take (its queue stays full past the wait) is counted as dropped, never as
    /// forwarded.
    #[tokio::test(start_paused = true)]
    async fn a_trap_the_connection_refuses_is_dropped_not_forwarded() {
        let core = testing::core(true);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        // Fill the send queue (256 frames); nothing reads it.
        for _ in 0..300 {
            core.send_volatile(AgentMessage::Pong);
        }
        let allow = Allow::new(&["10.0.0.5".into()]);
        core.relay
            .accept_packet(&allow, &[0x30, 0x00], "10.0.0.5".parse().unwrap(), 162, Instant::now());
        let before = core.relay.state();
        core.relay.flush(&core).await;
        let after = core.relay.state();
        assert_eq!(after.queued, 0);
        assert_eq!(after.forwarded, before.forwarded, "nothing reached the connection");
        assert_eq!(after.dropped, before.dropped + 1);
        testing::cleanup(&core);
    }

    /// Settings with a port but no sender open nothing and say why.
    #[tokio::test]
    async fn no_sender_means_no_listening() {
        let core = testing::core(true);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let task = tokio::spawn(run(core.clone()));
        handle_message(&core, message(&[port], &[]));
        let mut rx = core.volatile_rx.lock().await;
        let state = loop {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("a frame")
                .unwrap()
            {
                AgentMessage::SnmpRelayState(s) if !s.ports.is_empty() => break s,
                _ => continue,
            }
        };
        assert_eq!(
            state.ports,
            vec![SnmpRelayPort {
                port,
                listening: false,
                error: Some(NO_SENDERS.to_string())
            }]
        );
        assert!(
            std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok(),
            "the port stays closed"
        );
        drop(rx);
        core.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        testing::cleanup(&core);
    }
}
