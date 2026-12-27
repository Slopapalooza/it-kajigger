//! How long this session has had no keyboard or mouse input (protocol section 5): the answer to the service's
//! `idle_request`, and `itkj-tray.exe --idle-time` for when no tray is connected.

use std::io::Write;

use kajigger_common::idle::exit;
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Milliseconds since the last input in the session this program runs in.
pub fn idle_ms() -> Option<u64> {
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a LASTINPUTINFO with its size set; the call only reads session state.
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return None;
    }
    // SAFETY: no arguments. Read after the input time; both start over after 49.7 days, hence the wrapping difference.
    let now = unsafe { GetTickCount() };
    Some(u64::from(now.wrapping_sub(info.dwTime)))
}

/// `--idle-time`: prints the milliseconds. Returns the process exit code.
pub fn run() -> i32 {
    let Some(ms) = idle_ms() else {
        return exit::FAILED;
    };
    let mut out = std::io::stdout().lock();
    if write!(out, "{ms}").and_then(|()| out.flush()).is_err() {
        return exit::FAILED;
    }
    exit::OK
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_says_when_the_last_input_was() {
        let ms = super::idle_ms().expect("the session has an input time");
        assert!(ms <= kajigger_common::idle::MAX_IDLE_MS);
    }
}
