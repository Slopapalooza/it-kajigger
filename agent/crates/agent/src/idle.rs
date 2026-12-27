//! How long nobody has used the device: `metrics.idle_seconds` of the heartbeat (protocol section 5).

/// Seconds since the last input in any signed-in session; `None` when nobody is signed in or it is not known.
#[cfg(windows)]
pub async fn seconds() -> Option<u64> {
    kajigger_common::idle::combined(&sessions().await?)
}

/// Whether nobody has used the device for at least this long, or nobody is signed in. Not when it is not known.
#[cfg(windows)]
pub async fn unused_for(least: std::time::Duration) -> bool {
    let Some(sessions) = sessions().await else { return false };
    sessions.is_empty() || kajigger_common::idle::combined(&sessions).is_some_and(|s| s >= least.as_secs())
}

#[cfg(windows)]
async fn sessions() -> Option<Vec<kajigger_common::idle::SessionIdle>> {
    use crate::platform::win;
    use kajigger_common::idle::SessionIdle;

    let sessions = tokio::task::spawn_blocking(|| {
        let console = win::console_session();
        win::user_sessions()
            .into_iter()
            .map(|s| (s.id, s.active, console == Some(s.id), win::session_times(s.id)))
            .collect::<Vec<_>>()
    })
    .await
    .ok()?;
    let mut idle = Vec::with_capacity(sessions.len());
    for (id, active, console, times) in sessions {
        let idle_ms = match (active, console) {
            // Its user could not use it after it was disconnected.
            (false, _) => times.disconnected_ms,
            (true, true) => console_idle_ms(id).await,
            (true, false) => times.last_input_ms,
        };
        idle.push(SessionIdle { connected: active, idle_ms });
    }
    Some(idle)
}

#[cfg(not(windows))]
pub async fn seconds() -> Option<u64> {
    None
}

/// The console session's idle time: from the tray that runs in it, or from a helper started there when the policy
/// hides the tray, or it is not connected.
#[cfg(windows)]
async fn console_idle_ms(session: u32) -> Option<u64> {
    use std::time::Duration;

    use kajigger_common::idle::{exit, parse, MAX_IDLE_MS, TRAY_IDLE_ARG};

    use crate::proc::{Command, RunAs};

    const TRAY_TIMEOUT: Duration = Duration::from_secs(2);
    const HELPER_TIMEOUT: Duration = Duration::from_secs(10);

    let asked = tokio::task::spawn_blocking(move || crate::traylink::hub().idle_ms(session, TRAY_TIMEOUT)).await;
    if let Ok(Ok(ms)) = asked {
        return Some(ms.min(MAX_IDLE_MS));
    }
    let helper = std::env::current_exe().ok()?.parent()?.join(kajigger_common::paths::TRAY_EXE);
    if !helper.is_file() {
        return None;
    }
    // As for a desktop preview: the service starts it as the session's user, an agent run by hand as itself.
    let run_as = if crate::platform::is_system() { RunAs::SessionUser(session) } else { RunAs::Agent };
    let command = Command::new(helper).arg(TRAY_IDLE_ARG).run_as(run_as);
    let output = crate::proc::capture(command, HELPER_TIMEOUT, 64).await.ok()?;
    if output.exit_code != Some(exit::OK) {
        return None;
    }
    parse(&output.stdout_text())
}

#[cfg(all(test, windows))]
mod tests {
    /// Needs a signed-in desktop and `itkj-tray.exe` beside the test program (`target\debug\deps`).
    #[test]
    #[ignore = "reads the real sessions of the PC it runs on"]
    fn this_pc_has_an_idle_time() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let seconds = runtime.block_on(super::seconds());
        println!("idle for {seconds:?} seconds");
        assert!(seconds.is_some());
    }
}
