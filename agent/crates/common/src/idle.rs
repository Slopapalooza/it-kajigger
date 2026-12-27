//! How long nobody has used a device (`metrics.idle_seconds`, protocol section 5): what the agent and the tray helper
//! share, and how the idle times of several sessions make one.
//!
//! Windows tells the service when a remote session last had input, but for the session at the console it only gives
//! the time the session was connected. There a program inside the session has to ask (`GetLastInputInfo`): the tray
//! over its link (section 7.1), or `itkj-tray.exe --idle-time` when no tray answers.

/// Command-line switch that makes `itkj-tray.exe` print its session's idle time in milliseconds and exit.
pub const TRAY_IDLE_ARG: &str = "--idle-time";

/// Exit codes of `itkj-tray.exe --idle-time`.
pub mod exit {
    /// The idle time is on standard output.
    pub const OK: i32 = 0;
    /// Windows did not say.
    pub const FAILED: i32 = 4;
}

/// Longest idle time taken from a session: Windows counts input in milliseconds that start over after 49.7 days.
pub const MAX_IDLE_MS: u64 = u32::MAX as u64;

/// What `--idle-time` printed: a number of milliseconds and nothing else.
pub fn parse(output: &str) -> Option<u64> {
    let text = output.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|ms| *ms <= MAX_IDLE_MS)
}

/// One signed-in session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdle {
    /// Someone can use it right now, at the console or over a remote connection.
    pub connected: bool,
    /// Milliseconds since its last input, or since it was disconnected; `None` when unknown.
    pub idle_ms: Option<u64>,
}

/// The device's idle time in seconds: that of the session used last. `None` when nobody is signed in, and when a
/// connected session's idle time is unknown, because someone may be working there.
pub fn combined(sessions: &[SessionIdle]) -> Option<u64> {
    if sessions.iter().any(|s| s.connected && s.idle_ms.is_none()) {
        return None;
    }
    sessions.iter().filter_map(|s| s.idle_ms).min().map(|ms| ms / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(idle_ms: u64) -> SessionIdle {
        SessionIdle { connected: true, idle_ms: Some(idle_ms) }
    }
    fn left(idle_ms: Option<u64>) -> SessionIdle {
        SessionIdle { connected: false, idle_ms }
    }

    #[test]
    fn the_session_used_last_counts() {
        assert_eq!(combined(&[at(125_900)]), Some(125));
        assert_eq!(combined(&[at(7_200_000), at(30_000)]), Some(30));
        assert_eq!(combined(&[at(7_200_000), left(Some(300_000))]), Some(300), "someone left 5 minutes ago");
        assert_eq!(combined(&[left(Some(300_000)), left(None)]), Some(300));
    }

    #[test]
    fn unknown_is_not_idle() {
        assert_eq!(combined(&[]), None, "nobody is signed in");
        assert_eq!(combined(&[left(None)]), None);
        let unknown = SessionIdle { connected: true, idle_ms: None };
        assert_eq!(combined(&[at(7_200_000), unknown]), None, "someone may be working in the other session");
    }

    #[test]
    fn only_a_plain_number_is_read() {
        assert_eq!(parse("0"), Some(0));
        assert_eq!(parse("125900\r\n"), Some(125_900));
        assert_eq!(parse("4294967295"), Some(MAX_IDLE_MS));
        for bad in ["", "\r\n", "-1", "+5", "12 34", "1e3", "4294967296", "99999999999999999999999", "idle"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
