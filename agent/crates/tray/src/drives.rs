//! Mapped drives and the default printer, for the service (protocol sections 16.23, 16.24, 16.35).
//!
//! The service writes a drive into this user's registry; the tray connects it from there, never from a path the link
//! carries, so the link cannot make the tray connect (and sign in) anywhere the user's own registry does not name. A
//! disconnect happens only while the letter is still connected to the path the service says it wrote.

use kajigger_common::traylink::{plausible_letter, DriveResult, DrivesChanged, DrivesResult, MAX_ERROR_CHARS};

/// Most letters handled per frame.
const MAX_LETTERS: usize = 24;

fn short(e: String) -> String {
    e.chars().filter(|c| !c.is_control()).take(MAX_ERROR_CHARS).collect()
}

/// Answers `drives_changed`.
pub fn drives_changed(d: &DrivesChanged) -> DrivesResult {
    let mut results = Vec::new();
    for letter in d.connect.iter().take(MAX_LETTERS) {
        if !plausible_letter(letter) {
            continue;
        }
        let l = letter.to_ascii_uppercase();
        let r = connect(&l);
        results.push(DriveResult { letter: l, ok: r.is_ok(), error: r.err().map(short) });
    }
    for x in d.disconnect.iter().take(MAX_LETTERS) {
        if !plausible_letter(&x.letter) {
            continue;
        }
        let l = x.letter.to_ascii_uppercase();
        let r = disconnect(&l, &x.path);
        results.push(DriveResult { letter: l, ok: r.is_ok(), error: r.err().map(short) });
    }
    DrivesResult { id: d.id, results }
}

#[cfg(windows)]
mod win {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, WNetCancelConnection2W, WNetGetConnectionW, NETRESOURCEW, RESOURCETYPE_DISK,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `HKCU\Network\<letter>` value `RemotePath`.
    pub fn remembered(letter: &str) -> Option<String> {
        let key = wide(&format!(r"Network\{letter}"));
        let name = wide("RemotePath");
        let mut buf = vec![0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: the buffer and its size in bytes are valid.
        let r = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut size)
        };
        if r != 0 {
            return None;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end])).filter(|s| s.starts_with(r"\\"))
    }

    /// What a letter is connected to now.
    pub fn connected(letter: &str) -> Option<String> {
        let local = wide(&format!("{letter}:"));
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: the buffer and its length in characters are valid.
        if unsafe { WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len) } != 0 {
            return None;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    pub fn add(letter: &str, path: &str) -> Result<(), u32> {
        let mut local = wide(&format!("{letter}:"));
        let mut remote = wide(path);
        // SAFETY: a zeroed plain structure; the strings live until the call returns.
        let mut nr: NETRESOURCEW = unsafe { std::mem::zeroed() };
        nr.dwType = RESOURCETYPE_DISK;
        nr.lpLocalName = local.as_mut_ptr();
        nr.lpRemoteName = remote.as_mut_ptr();
        // No credentials (the user's own sign-in) and no profile update: the service keeps the registry entry.
        // SAFETY: as above.
        match unsafe { WNetAddConnection2W(&nr, null(), null(), 0) } {
            0 => Ok(()),
            e => Err(e),
        }
    }

    pub fn cancel(letter: &str) -> Result<(), u32> {
        let local = wide(&format!("{letter}:"));
        // Not forced: a drive with open files stays until sign-out.
        // SAFETY: a NUL-terminated name.
        match unsafe { WNetCancelConnection2W(local.as_ptr(), 0, 0) } {
            0 => Ok(()),
            e => Err(e),
        }
    }
}

#[cfg(windows)]
fn connect(letter: &str) -> Result<(), String> {
    let path = win::remembered(letter).ok_or_else(|| format!("{letter}: has no mapping in this user's registry"))?;
    if win::connected(letter).is_some_and(|c| c.eq_ignore_ascii_case(&path)) {
        return Ok(());
    }
    match win::add(letter, &path) {
        Ok(()) => Ok(()),
        // ERROR_ALREADY_ASSIGNED, ERROR_DEVICE_ALREADY_REMEMBERED.
        Err(85) | Err(1202) => Err(format!("{letter}: is in use on this device")),
        Err(e) => Err(format!("{letter}: could not be connected ({})", std::io::Error::from_raw_os_error(e as i32))),
    }
}

#[cfg(windows)]
fn disconnect(letter: &str, path: &str) -> Result<(), String> {
    match win::connected(letter) {
        Some(c) if c.eq_ignore_ascii_case(path) => win::cancel(letter)
            .map_err(|e| format!("{letter}: could not be disconnected ({})", std::io::Error::from_raw_os_error(e as i32))),
        _ => Ok(()),
    }
}

/// Answers `set_default_printer`: only a printer already in this user's list.
#[cfg(windows)]
pub fn set_default_printer(printer: &str) -> Result<(), String> {
    use kajigger_common::spooler::{self, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL};
    let list = spooler::enum_printers(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS)?;
    let name = crate::printers::connection_named(&list, printer)
        .ok_or_else(|| format!("{printer} is not in this user's printer list"))?;
    spooler::set_default_printer(&name)
}

#[cfg(not(windows))]
fn connect(letter: &str) -> Result<(), String> {
    Err(format!("{letter}: drives are not supported here"))
}

#[cfg(not(windows))]
fn disconnect(_letter: &str, _path: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
pub fn set_default_printer(_printer: &str) -> Result<(), String> {
    Err("not supported here".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::traylink::DriveDisconnect;

    #[test]
    fn implausible_letters_are_ignored() {
        let d = DrivesChanged {
            id: 3,
            connect: vec!["C".into(), "AB".into(), "1".into()],
            disconnect: vec![DriveDisconnect { letter: "A".into(), path: r"\\x\y".into() }],
        };
        let r = drives_changed(&d);
        assert_eq!((r.id, r.results.len()), (3, 0));
    }
}
