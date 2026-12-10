//! Windows sessions (WTS): who is signed in where, logoff, and starting the per-session UI (idle time: `idle`).
//!
//! OWNER: identity subagent B.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSConnected, WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSLogoffSession,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfoEx, WTSUserName, WTSINFOEXW, WTS_CONNECTSTATE_CLASS,
    WTS_INFO_CLASS, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::launch::{env_block, user_environment};
use super::token::{context, duplicate_primary, is_service_account_sid, token_logon_id, token_user_sid};
use super::{err, from_wide_ptr, wide, Handle};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectState {
    Active,
    Connected,
    Disconnected,
    Other,
}

#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub id: u32,
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub state: ConnectState,
    /// From the session's user token (`WTSQueryUserToken`), `None` when nobody is signed in.
    pub user_sid: Option<String>,
    /// `DOMAIN\name`.
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub user_name: Option<String>,
    /// The logon session LUID of that token.
    pub logon_id: Option<u64>,
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub locked: Option<bool>,
}

/// All sessions except session 0 (`WTSEnumerateSessionsW`). Read-only. The user SID and logon ID need
/// `SeTcbPrivilege` (LocalSystem); without it they are `None`. A failed enumeration is an error, never an empty list:
/// "no session" must not be read where nothing could be read (D25, W3-L9).
pub fn list() -> io::Result<Vec<SessionEntry>> {
    Ok(enumerate()?
        .into_iter()
        .filter(|&(id, _)| id != 0)
        .map(|(id, state)| entry(id, state))
        .collect())
}

/// One session: `Ok(None)` when it does not exist, an error when the sessions cannot be enumerated. Session 0 is
/// never returned (no user works there). Read-only. Use this wherever "the session is gone" lets something pass.
pub fn try_get(session_id: u32) -> io::Result<Option<SessionEntry>> {
    if session_id == 0 {
        return Ok(None);
    }
    Ok(enumerate()?
        .into_iter()
        .find(|&(id, _)| id == session_id)
        .map(|(id, state)| entry(id, state)))
}

/// One session, `None` when it does not exist **or the sessions cannot be enumerated**. Only for callers where `None`
/// refuses or does nothing (the requester's session check, unlock, resume); anything that would pass on "gone" uses
/// [`try_get`].
pub fn get(session_id: u32) -> Option<SessionEntry> {
    try_get(session_id).ok().flatten()
}

/// Logs the session off (`WTSLogoffSession`, `bWait` = `wait`). `Ok` when the session does not exist. Refuses
/// session 0. Ends every program in the session.
pub fn logoff(session_id: u32, wait: bool) -> io::Result<()> {
    if session_id == 0 {
        return Err(err("refused: session 0 is never logged off"));
    }
    if try_get(session_id)?.is_none() {
        return Ok(());
    }
    // SAFETY: the current server (null handle) and a plain session ID.
    if unsafe { WTSLogoffSession(null_mut(), session_id, wait as i32) } == 0 {
        let e = io::Error::last_os_error();
        if matches!(try_get(session_id), Ok(None)) {
            return Ok(());
        }
        return Err(context("the session could not be logged off", e));
    }
    Ok(())
}

/// Starts `image` with `args` as the signed-in user of `session_id` (`WTSQueryUserToken`, the user's own
/// environment from `CreateEnvironmentBlock(user token, FALSE)`, desktop `WinSta0\Default`, no inherited handles,
/// working folder the image's folder). Returns the PID. Used only for the per-session UI.
///
/// Needs `SeTcbPrivilege` (LocalSystem). Refuses session 0, a relative image path, and a token of a service
/// account.
pub fn spawn_as_user(session_id: u32, image: &Path, args: &[&str]) -> io::Result<u32> {
    if session_id == 0 {
        return Err(err("refused: nothing is started in session 0"));
    }
    if !image.is_absolute() {
        return Err(err("refused: the program must be an absolute path"));
    }
    let line = command_line(image, args)?;
    let folder = image
        .parent()
        .ok_or_else(|| err("refused: the program has no folder"))?;
    let token = user_token(session_id)?;
    let user = token_user_sid(token.raw())?;
    if is_service_account_sid(&user) {
        return Err(err("refused: the session's token belongs to a service account"));
    }
    let env = env_block(&user_environment(&token)?);
    let image_w = wide(image);
    let mut line_w = wide(&line);
    let folder_w = wide(folder);
    let mut desktop_w = wide(r"WinSta0\Default");
    // SAFETY: zero is a valid bit pattern for both plain-data structs.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.lpDesktop = desktop_w.as_mut_ptr();
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer refers to a live, NUL-terminated buffer; no handles are inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            image_w.as_ptr(),
            line_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as *const c_void,
            folder_w.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(context(
            "the program could not be started in the session",
            io::Error::last_os_error(),
        ));
    }
    drop(Handle(info.hProcess));
    drop(Handle(info.hThread));
    Ok(info.dwProcessId)
}

// ------------------------------------------------------------------ helpers

/// `(id, state)` of every session.
fn enumerate() -> io::Result<Vec<(u32, WTS_CONNECTSTATE_CLASS)>> {
    let mut out = Vec::new();
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    // SAFETY: on success `info` points at `count` entries owned by the system until WTSFreeMemory.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) == 0 {
            return Err(context(
                "the sessions could not be enumerated",
                io::Error::last_os_error(),
            ));
        }
        for s in std::slice::from_raw_parts(info, count as usize) {
            out.push((s.SessionId, s.State));
        }
        WTSFreeMemory(info as *mut c_void);
    }
    Ok(out)
}

fn entry(id: u32, state: WTS_CONNECTSTATE_CLASS) -> SessionEntry {
    let user = session_string(id, WTSUserName);
    let domain = session_string(id, WTSDomainName);
    let token = user_token(id).ok();
    SessionEntry {
        id,
        state: connect_state(state),
        user_sid: token.as_ref().and_then(|t| token_user_sid(t.raw()).ok()),
        user_name: qualified_name(&domain, &user),
        logon_id: token.as_ref().and_then(|t| token_logon_id(t.raw()).ok()),
        locked: session_locked(id),
    }
}

fn connect_state(state: WTS_CONNECTSTATE_CLASS) -> ConnectState {
    if state == WTSActive {
        ConnectState::Active
    } else if state == WTSConnected {
        ConnectState::Connected
    } else if state == WTSDisconnected {
        ConnectState::Disconnected
    } else {
        ConnectState::Other
    }
}

/// `DOMAIN\name`, just `name` without a domain, `None` without a name.
fn qualified_name(domain: &str, user: &str) -> Option<String> {
    match (domain.is_empty(), user.is_empty()) {
        (_, true) => None,
        (true, false) => Some(user.to_string()),
        (false, false) => Some(format!("{domain}\\{user}")),
    }
}

/// `"<image>" arg arg...`, each argument quoted with the Windows rules.
fn command_line(image: &Path, args: &[&str]) -> io::Result<String> {
    let image = image
        .to_str()
        .ok_or_else(|| err("refused: the program path is not valid Unicode"))?;
    if image.contains('"') || image.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(err(
            "refused: quotes or NUL characters in the program path or arguments",
        ));
    }
    let mut line = format!("\"{image}\"");
    for arg in args {
        line.push(' ');
        super::run::quote_arg(arg, &mut line);
    }
    Ok(line)
}

fn session_string(session_id: u32, class: WTS_INFO_CLASS) -> String {
    let mut buffer: *mut u16 = null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success the buffer is a NUL-terminated string released with WTSFreeMemory.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), session_id, class, &mut buffer, &mut bytes) == 0 {
            return String::new();
        }
        let s = from_wide_ptr(buffer);
        WTSFreeMemory(buffer as *mut c_void);
        s
    }
}

/// Whether a session is locked. `None` when Windows does not say.
fn session_locked(session_id: u32) -> Option<bool> {
    let mut buffer: *mut u16 = null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success the buffer holds a WTSINFOEXW released with WTSFreeMemory; its size is checked first.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), session_id, WTSSessionInfoEx, &mut buffer, &mut bytes) == 0 {
            return None;
        }
        let mut flags = None;
        if !buffer.is_null() && bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let info = &*(buffer as *const WTSINFOEXW);
            if info.Level == 1 {
                flags = Some(info.Data.WTSInfoExLevel1.SessionFlags);
            }
        }
        WTSFreeMemory(buffer as *mut c_void);
        match flags.map(|f| f as u32) {
            Some(WTS_SESSIONSTATE_LOCK) => Some(true),
            Some(WTS_SESSIONSTATE_UNLOCK) => Some(false),
            _ => None,
        }
    }
}

/// A primary token for the user signed in to `session_id`. Only LocalSystem can do this.
pub(crate) fn user_token(session_id: u32) -> io::Result<Handle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` receives a handle wrapped right after.
    if unsafe { WTSQueryUserToken(session_id, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    duplicate_primary(token.raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(qualified_name("PC", "alex").as_deref(), Some(r"PC\alex"));
        assert_eq!(qualified_name("", "alex").as_deref(), Some("alex"));
        assert_eq!(qualified_name("PC", ""), None);
    }

    #[test]
    fn states() {
        assert_eq!(connect_state(WTSActive), ConnectState::Active);
        assert_eq!(connect_state(WTSConnected), ConnectState::Connected);
        assert_eq!(connect_state(WTSDisconnected), ConnectState::Disconnected);
        assert_eq!(connect_state(5), ConnectState::Other);
    }

    #[test]
    fn command_lines() {
        let image = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe");
        assert_eq!(
            command_line(image, &[]).unwrap(),
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe""#
        );
        assert_eq!(
            command_line(image, &["session", "a b", r#"q"x"#]).unwrap(),
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe" session "a b" "q\"x""#
        );
        assert!(command_line(Path::new(r#"C:\a"b.exe"#), &[]).is_err());
        assert!(command_line(image, &["a\0b"]).is_err());
    }

    #[test]
    fn read_only_sessions() {
        // Read-only: lists sessions; session 0 is never listed or returned.
        let all = list().unwrap();
        assert!(all.iter().all(|s| s.id != 0));
        assert!(get(0).is_none());
        if let Some(first) = all.first() {
            assert_eq!(get(first.id).map(|s| s.id), Some(first.id));
        }
        assert!(get(0xFFFF_0000).is_none());
    }

    #[test]
    fn refusals_happen_before_any_change() {
        // Refused before any session is touched.
        assert!(logoff(0, false).is_err());
        assert!(spawn_as_user(0, Path::new(r"C:\Windows\System32\notepad.exe"), &[]).is_err());
        assert!(spawn_as_user(1, Path::new("notepad.exe"), &[]).is_err());
    }

    #[test]
    #[ignore]
    fn lab_spawn_and_logoff() {
        // Lab: run as SYSTEM on the test VM with a test user signed in (not the console of a machine anyone works
        // on). Starts %SystemRoot%\System32\notepad.exe as that user, checks it runs as the session's user in that
        // session, then logs the session off and checks it is gone.
        let session = list().unwrap().into_iter().find(|s| s.user_sid.is_some()).unwrap();
        let image = super::super::launch::windows_dir().join(r"System32\notepad.exe");
        let pid = spawn_as_user(session.id, &image, &[]).unwrap();
        let info = super::super::procs::list()
            .unwrap()
            .into_iter()
            .find(|p| p.pid == pid)
            .unwrap();
        assert_eq!(info.session_id, session.id);
        assert_eq!(info.user_sid, session.user_sid);
        logoff(session.id, true).unwrap();
        // The session object can outlive the logoff call by a few seconds.
        let gone = (0..20).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            get(session.id).is_none()
        });
        assert!(gone, "the session was not gone 10 s after logoff");
    }
}
