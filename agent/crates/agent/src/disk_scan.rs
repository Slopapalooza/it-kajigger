//! The nightly disk space scan (protocol 11.4): every night, when the policy asks for it (`disk_scan`), the agent
//! measures the device's own drives one after another and saves what it found, so that a technician who opens Disk space
//! sees it at once.
//!
//! - It starts at the policy's time on the device's clock, up to an hour later by the device's number: the virtual
//!   machines of one host should not all read their disks at the same moment.
//! - It reads at Windows' background priority, and not while the device runs on battery.
//! - A device that was off or asleep then makes up for it when nobody has used it for a while.
//! - A technician's own scan of a drive comes first, and counts.

/// How long after its time the scan may start whoever uses the device; later it waits until nobody does.
const NIGHT: i64 = 3 * 3600;
/// How far the starts of different devices are apart at most, in minutes.
const SPREAD: i64 = 60;
const DAY: i64 = 86_400;

/// When the scan was last due, in Unix seconds: `minutes` after midnight on a clock `offset` seconds east of UTC, and
/// this device's own share of the hour after that.
fn last_due(now: i64, offset: i64, minutes: u32, device: i64) -> i64 {
    // 37 has no divisor in common with 60: devices enrolled one after another get minutes far apart.
    let share = (device.rem_euclid(SPREAD) * 37) % SPREAD;
    let local = now + offset;
    let mut due = local - local.rem_euclid(DAY) + (i64::from(minutes) + share) * 60;
    while due > local {
        due -= DAY;
    }
    due - offset
}

/// Whether the scan that was due at `due` may start now. `since` is when nightly scans were turned on: a night before
/// that was not missed.
fn may_start(now: i64, due: i64, since: i64, unused: bool) -> bool {
    due >= since && (now - due < NIGHT || unused)
}

#[cfg(windows)]
pub use task::run;

/// There is no Disk space elsewhere.
#[cfg(not(windows))]
pub async fn run(core: std::sync::Arc<crate::core::Core>) {
    let _ = (last_due(0, 0, 0, 0), may_start(0, 0, 0, false));
    core.stop.canceled().await;
}

#[cfg(windows)]
mod task {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{last_due, may_start};
    use crate::core::Core;
    use crate::ghost::nightly::{self, Nightly};

    /// The agent has other things to do right after it started, and so has the device.
    const FIRST: Duration = Duration::from_secs(10 * 60);
    const EVERY: Duration = Duration::from_secs(60);
    /// How often a running scan is looked after.
    const WATCH: Duration = Duration::from_secs(5);
    /// How long nobody has to have used a device that makes up for a night.
    const UNUSED_FOR: Duration = Duration::from_secs(15 * 60);

    fn unix_now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// The policy's time in minutes after midnight, when it asks for nightly scans and the agent may do them.
    fn wanted(core: &Core) -> Option<u32> {
        let policy = core.policy();
        let scan = &policy.config.disk_scan;
        (scan.enabled && core.is_approved() && !core.safe.is_enabled()).then(|| scan.minutes())
    }

    /// Waits, and says whether the agent goes on.
    async fn sleep(core: &Core, duration: Duration) -> bool {
        tokio::select! {
            _ = tokio::time::sleep(duration) => true,
            _ = core.stop.canceled() => false,
        }
    }

    pub async fn run(core: Arc<Core>) {
        // The night each drive was last scanned for, or tried: one that cannot be read is not tried all day.
        let mut done: HashMap<char, i64> = HashMap::new();
        let mut first = true;
        while sleep(&core, if std::mem::take(&mut first) { FIRST } else { EVERY }).await {
            let Some(minutes) = wanted(&core) else {
                // Turned off: no night is missed until it is on again. A device that has yet to hear from its server
                // keeps what it knows.
                if core.is_approved() && !core.policy().config.disk_scan.enabled {
                    core.with_state_if(|s| s.disk_scan_since.take().is_some());
                }
                continue;
            };
            let now = unix_now();
            core.with_state_if(|s| {
                let new = s.disk_scan_since.is_none();
                s.disk_scan_since.get_or_insert(now);
                new
            });
            let since = core.state.lock().unwrap_or_else(|e| e.into_inner()).disk_scan_since.unwrap_or(now);
            let due = last_due(now, crate::configs::local_offset(), minutes, core.config().device_id.unwrap_or(0));
            if !may_start(now, due, since, true) {
                continue;
            }
            let tried = done.clone();
            let drives = tokio::task::spawn_blocking(move || nightly::due_drives(due, |d| tried.get(&d) == Some(&due)));
            let drives = drives.await.unwrap_or_default();
            if drives.is_empty()
                || crate::platform::win::on_battery()
                || !may_start(now, due, since, false) && !crate::idle::unused_for(UNUSED_FOR).await
            {
                continue;
            }
            for drive in drives {
                match scan(&core, drive).await {
                    Some(true) => {
                        done.insert(drive, due);
                    }
                    Some(false) => {} // again in a while
                    None => break,
                }
            }
        }
    }

    /// Scans one drive. Whether that is done with for this night; `None` when nothing may be scanned now.
    async fn scan(core: &Core, drive: char) -> Option<bool> {
        let started = tokio::task::spawn_blocking(move || Nightly::start(drive)).await.ok()?;
        let scan = match started {
            Ok(scan) => scan,
            Err(nightly::NotNow::Busy) => return Some(false),
            Err(nightly::NotNow::Failed(why)) => {
                log::warn!(target: "ghost", "the nightly disk space scan of {drive}: could not start: {why}");
                return Some(true);
            }
        };
        log::info!(target: "ghost", "the nightly disk space scan of {drive}: has started");
        loop {
            if !sleep(core, WATCH).await || wanted(core).is_none() || crate::platform::win::on_battery() {
                return None; // the scan ends with `scan`
            }
            if let Some(ended) = scan.ended() {
                log::info!(
                    target: "ghost",
                    "the nightly disk space scan of {drive}: {}",
                    if ended { "made way for a technician's" } else { "is done" }
                );
                return Some(!ended);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3600;
    /// 2026-12-26T00:00:00Z.
    const MIDNIGHT: i64 = 1_798_243_200;
    const THREE: u32 = 180;

    #[test]
    fn it_is_due_every_night_on_the_devices_clock() {
        assert_eq!(MIDNIGHT % DAY, 0);
        let three = MIDNIGHT + 3 * HOUR;
        assert_eq!(last_due(three, 0, THREE, 0), three);
        assert_eq!(last_due(three - 1, 0, THREE, 0), three - DAY);
        assert_eq!(last_due(MIDNIGHT + 23 * HOUR, 0, THREE, 0), three);
        // Three in the morning in New York is 8:00 UTC, in Tokyo 18:00 UTC the day before.
        assert_eq!(last_due(MIDNIGHT + 9 * HOUR, -5 * HOUR, THREE, 0), MIDNIGHT + 8 * HOUR);
        assert_eq!(last_due(MIDNIGHT + 9 * HOUR, 9 * HOUR, THREE, 0), MIDNIGHT - 6 * HOUR);
        // Shortly before midnight, some devices start on the next day.
        let late = last_due(MIDNIGHT + 60, 0, 23 * 60 + 50, 1);
        assert_eq!(late, MIDNIGHT - DAY + 27 * 60);
        assert_eq!(last_due(MIDNIGHT + 27 * 60, 0, 23 * 60 + 50, 1), MIDNIGHT + 27 * 60);
    }

    #[test]
    fn devices_enrolled_together_start_apart() {
        let at = |device| last_due(MIDNIGHT + 12 * HOUR, 0, THREE, device) - MIDNIGHT - 3 * HOUR;
        let mut minutes: Vec<i64> = (100..160).map(|d| at(d) / 60).collect();
        assert!(minutes.windows(2).all(|w| (w[0] - w[1]).abs() > 20), "{minutes:?}");
        minutes.sort_unstable();
        assert_eq!(minutes, (0..60).collect::<Vec<_>>());
    }

    #[test]
    fn a_missed_night_waits_until_nobody_uses_the_device() {
        let due = MIDNIGHT + 3 * HOUR;
        let long_ago = due - 30 * DAY;
        assert!(may_start(due, due, long_ago, false));
        assert!(may_start(due + 2 * HOUR, due, long_ago, false));
        assert!(!may_start(due + 3 * HOUR, due, long_ago, false));
        assert!(may_start(due + 3 * HOUR, due, long_ago, true));
        // A device that gets this in the afternoon did not miss the night before.
        assert!(!may_start(due + 11 * HOUR, due, due + 10 * HOUR, true));
        assert!(may_start(due + DAY, due + DAY, due + 10 * HOUR, false));
    }
}
