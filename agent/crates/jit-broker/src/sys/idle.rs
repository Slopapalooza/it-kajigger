//! Input idle time of a user session, read by a short-lived helper inside the session.
//!
//! `WTSQuerySessionInformationW(WTSSessionInfo).LastInputTime` does not follow real input on the console session
//! (it stays at the connect time), so Technician Mode would pause for inactivity the moment it starts. Instead the
//! broker starts its own program as SYSTEM inside the session (`itkj-jit-broker.exe idle-probe`, see
//! [`super::desktop::run_in_session`]). The probe calls `GetLastInputInfo`, which reports the last keyboard or
//! mouse input of the session it runs in, and returns the idle time in its exit code.
//!
//! The probe runs as SYSTEM, so the user's own processes cannot open it or change what it reports. Input that a
//! program in the session synthesizes (`SendInput`) still counts as input, as it does for the screen saver: the
//! inactivity pause guards against a forgotten session, not against the signed-in user.
//!
//! Any failure (the probe could not start, did not finish, did not run as SYSTEM, or exited with a code outside
//! the probe's range) is "unknown", and an unknown idle time never pauses anything by itself.

use std::io;
use std::path::Path;

/// How long the probe may take.
const PROBE_TIMEOUT_MS: u32 = 5_000;

/// Exit codes from `PROBE_BASE` to `PROBE_BASE + PROBE_MAX_MS` carry the idle time in milliseconds; everything
/// else (usage errors, a crash's NTSTATUS, a panic's 101) means "unknown".
const PROBE_BASE: u32 = 0x2000_0000;
const PROBE_MAX_MS: u32 = 0x0FFF_FFFF;
pub const PROBE_USAGE: i32 = 2;
pub const PROBE_NOT_SYSTEM: i32 = 3;
pub const PROBE_FAILED: i32 = 4;

/// Milliseconds since the last keyboard or mouse input in `session_id`, or `None` when unknown. Starts the probe
/// in the session (nothing on the machine changes) and waits up to 5 seconds for it.
pub fn idle_ms(broker_exe: &Path, session_id: u32) -> Option<u64> {
    let line = probe_command_line(broker_exe).ok()?;
    let code = super::desktop::run_in_session(broker_exe, &line, session_id, PROBE_TIMEOUT_MS).ok()?;
    decode(code)
}

/// The probe itself (`idle-probe`, no arguments), run inside the session. Returns its exit code.
pub fn probe_main(args: &[String]) -> i32 {
    if !args.is_empty() {
        return PROBE_USAGE;
    }
    if !super::token::running_as_system() {
        return PROBE_NOT_SYSTEM;
    }
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a properly sized LASTINPUTINFO; both calls only read session state.
    let (ok, now) = unsafe { (GetLastInputInfo(&mut info), GetTickCount()) };
    if ok == 0 {
        return PROBE_FAILED;
    }
    encode(now.wrapping_sub(info.dwTime)) as i32
}

/// `"<broker_exe>" idle-probe`.
fn probe_command_line(broker_exe: &Path) -> io::Result<String> {
    let exe = broker_exe
        .to_str()
        .ok_or_else(|| super::err("refused: the broker path is not valid Unicode"))?;
    if exe.contains('"') || exe.contains('\0') {
        return Err(super::err("refused: bad probe arguments"));
    }
    Ok(format!("\"{exe}\" idle-probe"))
}

/// The probe's exit code for an idle time (tick counts wrap every 49.7 days; the difference is taken with
/// wrapping arithmetic, and anything longer than about three days is reported as that).
pub fn encode(idle_ms: u32) -> u32 {
    PROBE_BASE + idle_ms.min(PROBE_MAX_MS)
}

/// The idle time an exit code carries, `None` for any code outside the probe's range.
pub fn decode(code: u32) -> Option<u64> {
    (PROBE_BASE..=PROBE_BASE + PROBE_MAX_MS)
        .contains(&code)
        .then(|| u64::from(code - PROBE_BASE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_round_trip_and_anything_else_is_unknown() {
        assert_eq!(decode(encode(0)), Some(0));
        assert_eq!(decode(encode(12_345)), Some(12_345));
        assert_eq!(decode(encode(u32::MAX)), Some(u64::from(PROBE_MAX_MS)));
        for code in [
            0,
            1,
            2,
            3,
            4,
            101,
            259,
            PROBE_BASE - 1,
            PROBE_BASE + PROBE_MAX_MS + 1,
            0xC000_0005,
            u32::MAX,
        ] {
            assert_eq!(decode(code), None, "{code:#x}");
        }
        // The helper's own failure codes are never read as an idle time.
        for code in [PROBE_USAGE, PROBE_NOT_SYSTEM, PROBE_FAILED] {
            assert_eq!(decode(code as u32), None);
        }
    }

    #[test]
    fn probe_command_line_is_fixed() {
        assert_eq!(
            probe_command_line(Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe")).unwrap(),
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe" idle-probe"#
        );
        assert!(probe_command_line(Path::new(r#"C:\a"b.exe"#)).is_err());
    }

    #[test]
    fn probe_refuses_arguments() {
        assert_eq!(probe_main(&["x".to_string()]), PROBE_USAGE);
    }

    #[test]
    #[ignore = "lab: run as SYSTEM on the test VM with a user signed in at the console; type during the 5 s pause"]
    fn lab_idle_follows_input() {
        let exe = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe");
        let console = super::super::sessions::list()
            .unwrap()
            .into_iter()
            .find(|s| s.user_sid.is_some() && s.id != 0)
            .expect("a signed-in session");
        let first = idle_ms(exe, console.id).expect("the probe answers");
        std::thread::sleep(std::time::Duration::from_secs(5));
        let second = idle_ms(exe, console.id).expect("the probe answers");
        eprintln!("idle {first} ms, then {second} ms");
        assert!(second < first + 5_000, "the idle time did not follow input");
    }
}
