//! `itkj-tray.exe --desktop-preview` (protocol section 13).
//!
//! The service starts this in the console session with the signed-in user's token whenever a desktop preview is
//! due. It captures every monitor once, writes the JPEG to standard output (a pipe the service holds), and exits.
//! It shows nothing, never writes the picture to disk, and does not take the tray's one-per-session lock, so it runs
//! beside the tray icon.

use std::io::Write;

use kajigger_common::preview::exit;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_READOBJECTS, UOI_NAME,
};

/// Whether the desktop receiving input is the user's own. On the lock screen, the sign-in screen, and a UAC prompt
/// it is the secure desktop, which a user's program cannot open (or which is not named "Default").
fn input_desktop_is_the_users() -> bool {
    // SAFETY: the desktop handle is closed below; the name buffer is large enough for the length passed.
    unsafe {
        let desktop = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if desktop.is_null() {
            return false;
        }
        let mut name = [0u16; 64];
        let mut needed = 0u32;
        let ok = GetUserObjectInformationW(
            desktop as _,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            (name.len() * 2) as u32,
            &mut needed,
        ) != 0;
        CloseDesktop(desktop);
        if !ok {
            return false;
        }
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("Default")
    }
}

/// Captures, encodes, and writes the preview. Returns the process exit code.
pub fn run() -> i32 {
    if !input_desktop_is_the_users() {
        eprintln!("the session is locked or a secure screen is showing");
        return exit::LOCKED;
    }
    let Some(screen) = crate::capture::capture_all_monitors() else {
        eprintln!("the screen could not be read");
        return exit::CAPTURE_FAILED;
    };
    let jpeg = match screen.to_preview_jpeg() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return exit::ENCODE_FAILED;
        }
    };
    drop(screen);
    let mut out = std::io::stdout().lock();
    if out.write_all(&jpeg).and_then(|()| out.flush()).is_err() {
        // Nobody is reading (started by hand, or the service gave up waiting).
        return exit::CAPTURE_FAILED;
    }
    exit::OK
}
