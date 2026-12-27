//! The commit a feature update needs before the restart that installs it.
//!
//! A new version of Windows installs during the restart, and only when whoever installed it calls
//! `IUpdateInstaller4::Commit` right before that restart. Microsoft: once only, as a second call before the same restart
//! can make the update fail; other updates do not need it. So the agent keeps track of it in its state file:
//!
//! - [`note_install`] remembers that a feature update waits for a restart.
//! - [`before_restart`] and [`restart_scheduled`] commit it when the agent restarts the device, whoever asked for that.
//!
//! A restart that someone starts at the device is not the agent's, and commits nothing. The update is then still missing
//! afterwards, and the server counts it as failed.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::core::Core;
use crate::safety::SystemChange;

/// How long before the restart the update is committed: right before it, and with enough time to end.
const LEAD: Duration = Duration::from_secs(5 * 60);
const TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How far two readings of the time Windows started may differ within one run of Windows: it is worked out from the clock,
/// which may be corrected.
const SAME_START: i64 = 5 * 60;

const COMMIT_SCRIPT: &str = r#"
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'ITKJ Endpoint Agent'
$installer = $session.CreateUpdateInstaller()
[void]$installer.Commit(0)
"#;

/// A feature update that waits for a restart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Waiting {
    /// When Windows started, in Unix seconds: after another start it waits no longer.
    pub booted_at: i64,
    /// The one call was made.
    pub committed: bool,
}

/// When Windows started, in Unix seconds.
pub fn booted_at() -> i64 {
    i64::try_from(sysinfo::System::boot_time()).unwrap_or_default()
}

fn same_start(a: i64, b: i64) -> bool {
    (a - b).abs() < SAME_START
}

/// What is remembered once a feature update was installed in the run of Windows that began at `booted_at`. One that was
/// committed since then stays so: a second call is not allowed.
fn noted(before: Option<Waiting>, booted_at: i64) -> Waiting {
    before
        .filter(|w| same_start(w.booted_at, booted_at))
        .unwrap_or(Waiting {
            booted_at,
            committed: false,
        })
}

/// Whether the call is still to be made in the run of Windows that began at `booted_at`.
fn due(waiting: Option<Waiting>, booted_at: i64) -> bool {
    waiting.is_some_and(|w| !w.committed && same_start(w.booted_at, booted_at))
}

/// How long to wait with the commit when the device restarts in `delay`; `None`: not at all.
fn wait(delay: Duration) -> Option<Duration> {
    delay.checked_sub(LEAD).filter(|w| !w.is_zero())
}

/// Remembers that a feature update was installed and waits for a restart.
pub fn note_install(core: &Core) {
    core.with_state(|s| s.update_commit = Some(noted(s.update_commit, booted_at())));
}

/// Takes the one call: `false` when there is nothing to commit, or it was done.
fn take(core: &Core) -> bool {
    let now = booted_at();
    core.with_state_if(|s| {
        let take = due(s.update_commit, now);
        if take {
            s.update_commit = Some(Waiting {
                booted_at: now,
                committed: true,
            });
        }
        take
    })
}

/// Makes the call. It counts as made however it ends.
async fn commit(core: &Core) -> Option<String> {
    if !take(core) {
        return None;
    }
    Some(match crate::ps::run(COMMIT_SCRIPT, &[], TIMEOUT).await {
        Ok(_) => {
            log::info!(target: "updates", "the feature update was committed for the restart");
            "The new version of Windows is ready to install during the restart.".to_string()
        }
        Err(e) => {
            log::warn!(target: "updates", "the feature update could not be committed: {e:#}");
            format!("Windows could not get the new version ready for the restart: {e:#}")
        }
    })
}

/// To call right before the agent schedules a restart in `delay`: commits a feature update that waits for it, when the
/// restart is that close. Returns a line for the job's output when it did something.
pub async fn before_restart(core: &Core, _permit: &SystemChange, delay: Duration) -> Option<String> {
    match wait(delay) {
        None => commit(core).await,
        Some(_) => None,
    }
}

/// To call once that restart is scheduled: for a restart further away, commits shortly before it.
pub fn restart_scheduled(core: &Arc<Core>, delay: Duration) {
    let waiting = core.state.lock().unwrap_or_else(|e| e.into_inner()).update_commit;
    let Some(wait) = wait(delay).filter(|_| due(waiting, booted_at())) else {
        return;
    };
    let core = core.clone();
    let replaced = crate::jobs::system::replacements();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = core.stop.canceled() => return,
        }
        // Otherwise another restart took this one's place, and looked after the commit itself.
        if crate::jobs::system::replacements() == replaced {
            commit(&core).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_feature_update_is_committed_once_per_start_of_windows() {
        let first = noted(None, 1_000_000);
        assert!(due(Some(first), 1_000_000));
        // The clock was corrected a little: still the same run of Windows.
        assert!(due(Some(first), 1_000_100));
        // After the restart nothing waits any longer.
        assert!(!due(Some(first), 1_100_000));
        assert!(!due(None, 1_000_000));

        let committed = Waiting {
            committed: true,
            ..first
        };
        assert!(!due(Some(committed), 1_000_000));
        // Another installation before the same restart must not lead to a second call; one after it is a new one.
        assert_eq!(noted(Some(committed), 1_000_000), committed);
        assert!(due(Some(noted(Some(committed), 1_100_000)), 1_100_000));
    }

    #[test]
    fn the_call_is_made_shortly_before_the_restart() {
        let minutes = |n: u64| Duration::from_secs(n * 60);
        assert_eq!(wait(minutes(0)), None);
        assert_eq!(wait(minutes(1)), None);
        assert_eq!(wait(minutes(5)), None);
        assert_eq!(wait(minutes(15)), Some(minutes(10)));
    }

    #[test]
    fn only_one_caller_gets_the_call() {
        let core = crate::core::testing::core(false);
        assert!(!take(&core), "nothing waits");
        note_install(&core);
        assert!(take(&core));
        assert!(!take(&core));
        note_install(&core);
        assert!(!take(&core), "the same start of Windows");
        crate::core::testing::cleanup(&core);
    }
}
