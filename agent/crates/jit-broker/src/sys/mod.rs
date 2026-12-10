//! Windows platform layer. Every `unsafe` call into Windows lives under this module (and `evidence::win`); the
//! rest of the broker is plain logic that is tested without changing the machine.
//!
//! Conventions for every file here:
//! - Each function documents what it changes on the machine. Functions that change the machine are never called
//!   from unit tests; tests that need a real Windows VM are `#[ignore]` with a note for the lab run.
//! - Errors are `io::Error` with a short plain-text message; no secret ever goes into an error, a log line, or a
//!   panic message.
//! - Handles are owned by [`Handle`] (closed on drop).

#![allow(clippy::upper_case_acronyms)]

pub mod accounts;
pub mod desktop;
pub mod fs;
pub mod idle;
pub mod launch;
pub mod lsa;
pub mod pipe;
pub mod platform;
pub mod procs;
pub mod profile;
pub mod reg;
pub mod run;
pub mod service;
pub mod sessions;
pub mod tasks;
pub mod time;
pub mod token;
pub mod uia;

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

/// Lab tests that write or remove the module's own registry entries, tasks, or pipes call this first: they refuse
/// to run while the module is installed, because they would remove or replace what the installed module relies on.
#[cfg(test)]
pub(crate) fn lab_refuse_if_installed() {
    use kajigger_jit_common::consts;
    let installed = reg::read_install_state().is_some()
        || service::query(consts::BROKER_SERVICE).0 != service::SvcState::Missing
        || service::query(consts::SUPERVISOR_SERVICE).0 != service::SvcState::Missing;
    assert!(
        !installed,
        "refused: the JIT module is installed on this machine and this lab test would remove or replace its          registry entries, tasks, or pipes. Run it on a machine without the module (or uninstall it first)."
    );
}

/// An owned kernel handle, closed on drop.
#[derive(Debug)]
pub struct Handle(pub HANDLE);

// SAFETY: kernel handles are process-wide and may be used from any thread.
unsafe impl Send for Handle {}
// SAFETY: the wrapped value is only ever passed to thread-safe Win32 calls.
unsafe impl Sync for Handle {}

impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// Wraps a handle returned by a call that reports failure with NULL or `INVALID_HANDLE_VALUE`.
    pub fn checked(h: HANDLE) -> std::io::Result<Handle> {
        let h = Handle(h);
        if h.is_valid() {
            Ok(h)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// NUL-terminated UTF-16.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    OsString::from_wide(std::slice::from_raw_parts(p, len))
        .to_string_lossy()
        .into_owned()
}

/// UTF-16 buffer (no NUL needed) to a string.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end]).to_string_lossy().into_owned()
}

/// A plain error with a message (no OS code).
pub fn err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::other(msg.into())
}
