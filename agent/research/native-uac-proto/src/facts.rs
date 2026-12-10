//! Facts about a process and a token, read through documented APIs only.

use std::ffi::c_void;

use serde_json::{json, Value};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, FILETIME, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevationType, TokenIntegrityLevel,
    TokenSessionId, TokenUser, TOKEN_ELEVATION_TYPE, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::GetCommandLineW;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::StationsAndDesktops::{
    GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, UOI_NAME,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetProcessTimes, OpenProcessToken,
    QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
};

/// Closes a handle when dropped.
pub struct Owned(pub HANDLE);

// SAFETY: a kernel handle may be used and closed from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above; the wrapper only reads the handle value.
unsafe impl Sync for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: a handle this wrapper owns.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: size query with a valid out pointer.
    let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut len) };
    if len == 0 || len > 64 * 1024 {
        return None;
    }
    // Over-aligned buffer: token structures hold pointers.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `len` bytes.
    unsafe { GetTokenInformation(token, class, Some(buf.as_mut_ptr() as *mut c_void), len, &mut len) }.ok()?;
    // SAFETY: plain bytes of the same buffer.
    Some(unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) }.to_vec())
}

/// The token's user SID as text (`S-1-5-18` for LocalSystem).
pub fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut buf = vec![0u64; 64];
    let mut len = 0u32;
    // SAFETY: 512-byte aligned buffer, more than a TOKEN_USER with the largest SID needs.
    unsafe { GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut c_void), 512, &mut len) }.ok()?;
    // SAFETY: GetTokenInformation filled a TOKEN_USER at the start of the buffer.
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_string(tu.User.Sid.0)
}

fn sid_string(sid: *mut c_void) -> Option<String> {
    let mut s = PWSTR::null();
    // SAFETY: a valid SID from the token; the string is freed below.
    unsafe { ConvertSidToStringSidW(windows::Win32::Security::PSID(sid), &mut s) }.ok()?;
    // SAFETY: NUL-terminated string from the call above.
    let out = unsafe { s.to_string() }.ok();
    // SAFETY: frees the LocalAlloc'd string.
    unsafe { LocalFree(Some(HLOCAL(s.0 as *mut c_void))) };
    out
}

/// The integrity level's RID (0x4000 System, 0x3000 High, 0x2000 Medium).
pub fn token_integrity(token: HANDLE) -> Option<u32> {
    let buf = token_info(token, TokenIntegrityLevel)?;
    // SAFETY: GetTokenInformation filled a TOKEN_MANDATORY_LABEL at the start of the buffer.
    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    // SAFETY: a valid SID in the same buffer.
    unsafe {
        let n = *GetSidSubAuthorityCount(sid);
        if n == 0 {
            return None;
        }
        Some(*GetSidSubAuthority(sid, u32::from(n) - 1))
    }
}

pub fn token_session(token: HANDLE) -> Option<u32> {
    let buf = token_info(token, TokenSessionId)?;
    Some(u32::from_ne_bytes(buf[..4].try_into().ok()?))
}

pub fn token_elevation_type(token: HANDLE) -> Option<i32> {
    let buf = token_info(token, TokenElevationType)?;
    Some(TOKEN_ELEVATION_TYPE(i32::from_ne_bytes(buf[..4].try_into().ok()?)).0)
}

pub fn integrity_name(rid: u32) -> &'static str {
    match rid {
        0x4000.. => "system",
        0x3000..=0x3fff => "high",
        0x2000..=0x2fff => "medium",
        0x1000..=0x1fff => "low",
        _ => "untrusted",
    }
}

/// The full Win32 path of a process's main image.
pub fn image_path(process: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: valid buffer and length.
    unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Creation time as 100 ns ticks since 1601 (used to notice a process ID being reused).
pub fn creation_time(process: HANDLE) -> Option<u64> {
    let (mut c, mut e, mut k, mut u) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: valid out pointers.
    unsafe { GetProcessTimes(process, &mut c, &mut e, &mut k, &mut u) }.ok()?;
    Some((u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
}

/// Parent process ID and executable name from a process snapshot (informational only: a parent can exit and its ID
/// can be reused).
pub fn parent_of(pid: u32) -> Option<(u32, String)> {
    // SAFETY: plain snapshot call; the handle is closed by `Owned`.
    let snap = Owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?);
    let mut e = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut parent = None;
    let mut names = Vec::new();
    // SAFETY: valid snapshot and entry.
    let mut ok = unsafe { Process32FirstW(snap.0, &mut e) }.is_ok();
    while ok {
        let name = String::from_utf16_lossy(&e.szExeFile[..e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0)]);
        if e.th32ProcessID == pid {
            parent = Some(e.th32ParentProcessID);
        }
        names.push((e.th32ProcessID, name));
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap.0, &mut e) }.is_ok();
    }
    let ppid = parent?;
    let pname = names
        .into_iter()
        .find(|(p, _)| *p == ppid)
        .map(|(_, n)| n)
        .unwrap_or_else(|| "(exited)".into());
    Some((ppid, pname))
}

fn object_name(h: HANDLE) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut need = 0u32;
    // SAFETY: valid buffer and size.
    unsafe {
        GetUserObjectInformationW(
            h,
            UOI_NAME,
            Some(buf.as_mut_ptr() as *mut c_void),
            (buf.len() * 2) as u32,
            Some(&mut need),
        )
    }
    .ok()?;
    Some(String::from_utf16_lossy(
        &buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)],
    ))
}

/// What the tile can see about the process that loaded it. Self-reported: a server must not trust any of it.
pub fn this_process() -> Value {
    // SAFETY: no arguments.
    let pid = unsafe { GetCurrentProcessId() };
    let mut session = u32::MAX;
    // SAFETY: valid out pointer.
    let _ = unsafe { ProcessIdToSessionId(pid, &mut session) };
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of this process; the token is closed by `Owned`.
    let tok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .ok()
        .map(|_| Owned(token));
    // SAFETY: pseudo-handle of this process.
    let exe = image_path(unsafe { GetCurrentProcess() });
    // SAFETY: this thread's desktop; not closed (GetThreadDesktop handles need no CloseDesktop).
    let desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) }
        .ok()
        .and_then(|d| object_name(HANDLE(d.0)));
    // SAFETY: as above, the process window station.
    let winsta = unsafe { GetProcessWindowStation() }
        .ok()
        .and_then(|w| object_name(HANDLE(w.0)));
    // SAFETY: the process command line, valid for the process lifetime.
    let cmdline = unsafe { pcwstr(GetCommandLineW()) };
    let parent = parent_of(pid);
    json!({
        "exe": exe,
        "pid": pid,
        "session": session,
        "user_sid": tok.as_ref().and_then(|t| token_user_sid(t.0)),
        "integrity": tok.as_ref().and_then(|t| token_integrity(t.0)).map(integrity_name),
        "elevation_type": tok.as_ref().and_then(|t| token_elevation_type(t.0)),
        "window_station": winsta,
        "thread_desktop": desktop,
        "command_line": cmdline,
        "parent": parent.map(|(p, n)| json!({"pid": p, "exe": n})),
    })
}

/// Reads a NUL-terminated wide string.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
pub unsafe fn pcwstr(p: PCWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: as the caller promised.
    unsafe { p.to_string() }.ok()
}

/// Token facts of another process: user SID, integrity, session, elevation type, image path and creation time.
/// Needs `PROCESS_QUERY_LIMITED_INFORMATION` and `TOKEN_QUERY` (the broker runs as LocalSystem).
pub fn process_facts(pid: u32) -> Option<Value> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: plain call; the handle is closed by `Owned`.
    let p = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
    let mut token = HANDLE::default();
    // SAFETY: valid process handle; the token is closed by `Owned`.
    let tok = unsafe { OpenProcessToken(p.0, TOKEN_QUERY, &mut token) }
        .ok()
        .map(|_| Owned(token));
    Some(json!({
        "pid": pid,
        "image": image_path(p.0),
        "created_ms": creation_time(p.0).map(|t| crate::log::filetime_ms(t)),
        "user_sid": tok.as_ref().and_then(|t| token_user_sid(t.0)),
        "integrity": tok.as_ref().and_then(|t| token_integrity(t.0)).map(integrity_name),
        "elevation_type": tok.as_ref().and_then(|t| token_elevation_type(t.0)),
        "session": tok.as_ref().and_then(|t| token_session(t.0)),
    }))
}

/// User SID of a process's token, or `None` when the process or its token cannot be opened.
pub fn process_user_sid(pid: u32) -> Option<String> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: plain call; the handle is closed by `Owned`.
    let p = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
    let mut token = HANDLE::default();
    // SAFETY: valid process handle.
    unsafe { OpenProcessToken(p.0, TOKEN_QUERY, &mut token) }.ok()?;
    let tok = Owned(token);
    token_user_sid(tok.0)
}

/// Every process: (pid, parent pid, exe name).
pub fn all_processes() -> Vec<(u32, u32, String)> {
    // SAFETY: plain snapshot call; the handle is closed by `Owned`.
    let Ok(h) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    let snap = Owned(h);
    let mut e = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = Vec::new();
    // SAFETY: valid snapshot and entry.
    let mut ok = unsafe { Process32FirstW(snap.0, &mut e) }.is_ok();
    while ok {
        let name = String::from_utf16_lossy(&e.szExeFile[..e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0)]);
        out.push((e.th32ProcessID, e.th32ParentProcessID, name));
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap.0, &mut e) }.is_ok();
    }
    out
}

/// A SID as text (`S-1-5-...`).
pub fn sid_text(sid: windows::Win32::Security::PSID) -> Option<String> {
    sid_string(sid.0)
}
