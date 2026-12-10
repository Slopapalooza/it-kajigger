//! P6 groundwork: Windows sign-in sessions and processes of one account, by SID (`LsaEnumerateLogonSessions`,
//! `LsaGetLogonSessionData`, process tokens), and the state of a Windows session (`WTSQuerySessionInformationW`).

use std::collections::HashMap;
use std::ffi::c_void;

use itkj_native_uac_proto::{facts, log};
use serde_json::{json, Value};
use windows::core::PWSTR;
use windows::Win32::Foundation::LUID;
use windows::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_SESSION_DATA,
};
use windows::Win32::System::RemoteDesktop::{
    WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName, WTS_CONNECTSTATE_CLASS,
    WTS_CURRENT_SERVER_HANDLE,
};

fn lsa_text(s: &windows::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING) -> String {
    if s.Buffer.is_null() || s.Length == 0 {
        return String::new();
    }
    // SAFETY: an LSA string of `Length` bytes.
    let w = unsafe { std::slice::from_raw_parts(s.Buffer.0, (s.Length / 2) as usize) };
    String::from_utf16_lossy(w)
}

/// Every logon session whose SID is `sid`: logon ID, type, Windows session, package, logon time.
pub fn logon_sessions(sid: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut count = 0u32;
    let mut list: *mut LUID = std::ptr::null_mut();
    // SAFETY: valid out pointers; the list is freed below.
    if unsafe { LsaEnumerateLogonSessions(&mut count, &mut list) }.0 != 0 || list.is_null() {
        return out;
    }
    // SAFETY: `count` LUIDs.
    let luids = unsafe { std::slice::from_raw_parts(list, count as usize) };
    for l in luids {
        let mut data: *mut SECURITY_LOGON_SESSION_DATA = std::ptr::null_mut();
        // SAFETY: a LUID from the list; the data is freed below.
        if unsafe { LsaGetLogonSessionData(l, &mut data) }.0 != 0 || data.is_null() {
            continue;
        }
        // SAFETY: valid structure returned by LSA.
        let d = unsafe { &*data };
        if !d.Sid.is_invalid() && facts::sid_text(d.Sid).as_deref() == Some(sid) {
            out.push(json!({
                "logon_id": format!("{:x}:{:x}", d.LogonId.HighPart, d.LogonId.LowPart),
                "logon_type": d.LogonType,
                "session": d.Session,
                "package": lsa_text(&d.AuthenticationPackage),
                "user": lsa_text(&d.UserName),
                "domain": lsa_text(&d.LogonDomain),
                "logon_time_ms": log::filetime_ms(d.LogonTime as u64),
            }));
        }
        // SAFETY: frees the LSA buffer.
        unsafe { let _ = LsaFreeReturnBuffer(data as *const c_void); }
    }
    // SAFETY: frees the LUID list.
    unsafe { let _ = LsaFreeReturnBuffer(list as *const c_void); }
    out
}

/// Remembers each process's token user so a sweep only opens new processes.
#[derive(Default)]
pub struct ProcCache(HashMap<(u32, String), Option<String>>);

impl ProcCache {
    /// Processes whose token user is `sid`: (pid, parent, exe).
    pub fn of(&mut self, sid: &str) -> Vec<(u32, u32, String)> {
        let mut out = Vec::new();
        for (pid, ppid, exe) in facts::all_processes() {
            let key = (pid, exe.clone());
            let user = self.0.entry(key).or_insert_with(|| facts::process_user_sid(pid)).clone();
            if user.as_deref() == Some(sid) {
                out.push((pid, ppid, exe));
            }
        }
        out
    }
}

/// The user name signed in to a Windows session and whether it is active.
pub fn session_state(session: u32) -> (Option<String>, Option<i32>) {
    let mut user = None;
    let mut state = None;
    let mut buf = PWSTR::null();
    let mut n = 0u32;
    // SAFETY: valid out pointers; the buffer is freed below.
    if unsafe { WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, WTSUserName, &mut buf, &mut n) }.is_ok() {
        // SAFETY: NUL-terminated string from WTS.
        user = unsafe { buf.to_string() }.ok();
        // SAFETY: frees the WTS buffer.
        unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
    }
    let mut buf = PWSTR::null();
    // SAFETY: as above.
    if unsafe { WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, WTSConnectState, &mut buf, &mut n) }.is_ok() {
        if n >= 4 && !buf.is_null() {
            // SAFETY: a WTS_CONNECTSTATE_CLASS value.
            state = Some(unsafe { *(buf.0 as *const WTS_CONNECTSTATE_CLASS) }.0);
        }
        // SAFETY: frees the WTS buffer.
        unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
    }
    (user, state)
}
