//! Logon sessions from the Local Security Authority (D27, `docs/jit-admin.md` section 11.5).
//!
//! Lists the logon sessions of an account SID with their logon type, session ID, and logon time, so the broker can
//! see the temporary account's sign-in after a native release (the gate review's H15: Windows never tells the
//! provider whether the sign-in worked; the logon session appears about 400 ms after a good release) and confirm at
//! closure that none is left. `LsaEnumerateLogonSessions` and `LsaGetLogonSessionData` are read-only; a session the
//! LSA cannot describe any more (it ended between the two calls) is skipped and counted, so a caller that must not
//! read it as absent can tell (W3V7-L1). A failure of the enumeration itself is an error, never "no sessions", so
//! nothing reads it as closed. One logon ID can also be asked about alone ([`lookup`], decision 85).

use std::io;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_SESSION_DATA,
};

use super::token::sid_to_string;

/// One logon session of an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogonSession {
    /// `0x` and 16 hex digits.
    pub logon_id: String,
    pub session_id: u32,
    /// The LSA logon type (2 interactive, 10 remote interactive, and so on).
    pub logon_type: u32,
    /// Unix seconds (0 when the LSA does not say).
    pub logon_time: i64,
}

/// What the LSA listed: every logon session it could describe, with its user SID (`None` when it has none, such as a
/// few system sessions), and the logon IDs of those it listed but could not describe (`skipped`; usually a session
/// that ended between the two calls, whose user is then unknown). Logon IDs are not reused within a boot, so a skipped
/// ID can be looked for again (decision 82).
#[derive(Debug, Clone, Default)]
pub struct SessionList {
    pub sessions: Vec<(Option<String>, LogonSession)>,
    pub skipped: Vec<u64>,
}

/// Every logon session the LSA lists ([`SessionList`]). Read-only.
pub fn all_sessions() -> io::Result<SessionList> {
    let mut count = 0u32;
    let mut list: *mut LUID = null_mut();
    // SAFETY: both out-pointers are valid; the list is freed with LsaFreeReturnBuffer below.
    let status = unsafe { LsaEnumerateLogonSessions(&mut count, &mut list) };
    if status != 0 {
        return Err(io::Error::other(format!(
            "the logon sessions could not be listed (NTSTATUS {status:#010x})"
        )));
    }
    let mut out = SessionList {
        sessions: Vec::with_capacity(count as usize),
        skipped: Vec::new(),
    };
    // SAFETY: the LSA returned `count` LUIDs at `list`, alive until freed below.
    let luids: Vec<LUID> = unsafe {
        if list.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(list, count as usize).to_vec()
        }
    };
    if !list.is_null() {
        // SAFETY: `list` came from LsaEnumerateLogonSessions and is freed once.
        unsafe { LsaFreeReturnBuffer(list as *const _) };
    }
    for luid in luids {
        let mut data: *mut SECURITY_LOGON_SESSION_DATA = null_mut();
        // SAFETY: `luid` is a valid LUID; `data` receives a buffer freed with LsaFreeReturnBuffer below.
        let status = unsafe { LsaGetLogonSessionData(&luid, &mut data) };
        if status != 0 || data.is_null() {
            // The session ended between the two calls, or is not ours to read: skipped, and counted, since it may have
            // been any account's (W3V7-L1); its ID is kept for the closure's next read (decision 82).
            out.skipped.push(super::token::luid_u64(luid));
            continue;
        }
        // SAFETY: `data` is a valid SECURITY_LOGON_SESSION_DATA until it is freed; the SID points inside it.
        let entry = unsafe {
            let d = &*data;
            let sid = if d.Sid.is_null() {
                None
            } else {
                sid_to_string(d.Sid).ok()
            };
            (
                sid,
                LogonSession {
                    logon_id: crate::util::logon_id_text(super::token::luid_u64(d.LogonId)),
                    session_id: d.Session,
                    logon_type: d.LogonType,
                    logon_time: filetime_unix(d.LogonTime),
                },
            )
        };
        // SAFETY: `data` came from LsaGetLogonSessionData and is freed once.
        unsafe { LsaFreeReturnBuffer(data as *const _) };
        out.sessions.push(entry);
    }
    Ok(out)
}

/// The logon sessions of `sid`, and how many sessions the LSA listed but could not describe: any of those may have
/// been `sid`'s, so a caller that rules something out by an empty list must not when the count is above 0 (W3V7-L1).
/// It is the only reader of an account's sessions, so none can drop the count: a skipped session never makes the
/// account unused or gone (decision 76). Read-only.
pub fn sessions_of_counted(sid: &str) -> io::Result<(Vec<LogonSession>, usize)> {
    if !crate::util::is_sid(sid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
    }
    let all = all_sessions()?;
    Ok((of_sid(all.sessions, sid), all.skipped.len()))
}

/// One read for the closure's logoff check (decision 82): how many logon sessions of the account the LSA lists
/// (`left`), those sessions (`sessions`, what the check names when it passes them, answer 2), and the logon IDs of the
/// sessions it listed but could not describe (`skipped`, any account's).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogoffRead {
    pub left: usize,
    pub skipped: Vec<u64>,
    pub sessions: Vec<LogonSession>,
}

/// Reads the account's logon sessions for the closure's logoff check ([`LogoffRead`], decision 82). Read-only.
pub fn logoff_read(sid: &str) -> io::Result<LogoffRead> {
    if !crate::util::is_sid(sid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
    }
    let all = all_sessions()?;
    let sessions = of_sid(all.sessions, sid);
    Ok(LogoffRead {
        left: sessions.len(),
        skipped: all.skipped,
        sessions,
    })
}

/// What the LSA says when one logon ID is asked about alone ([`lookup`], decision 85).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The LSA has no such session: it ended (logon IDs are not reused within a boot).
    Gone,
    /// Described, with its user SID (`None` when it has none).
    Described(Option<String>),
    /// Any other answer: not read.
    Unread,
}

/// `STATUS_NO_SUCH_LOGON_SESSION`, the LSA's answer for a logon ID it no longer has.
const STATUS_NO_SUCH_LOGON_SESSION: i32 = 0xC000_005F_u32 as i32;

/// Asks the LSA about one logon ID alone ([`Lookup`], decision 85). Read-only.
pub fn lookup(logon_id: u64) -> Lookup {
    let luid = LUID {
        LowPart: logon_id as u32,
        HighPart: (logon_id >> 32) as i32,
    };
    let mut data: *mut SECURITY_LOGON_SESSION_DATA = null_mut();
    // SAFETY: `luid` is a valid LUID; `data` receives a buffer freed with LsaFreeReturnBuffer below.
    let status = unsafe { LsaGetLogonSessionData(&luid, &mut data) };
    let answer = if status == STATUS_NO_SUCH_LOGON_SESSION {
        Lookup::Gone
    } else if status != 0 || data.is_null() {
        Lookup::Unread
    } else {
        // SAFETY: `data` is a valid SECURITY_LOGON_SESSION_DATA until it is freed; the SID points inside it. A SID
        // that cannot be read as text leaves the session unread, never another user's.
        unsafe {
            let d = &*data;
            if d.Sid.is_null() {
                Lookup::Described(None)
            } else {
                sid_to_string(d.Sid).map_or(Lookup::Unread, |s| Lookup::Described(Some(s)))
            }
        }
    };
    if !data.is_null() {
        // SAFETY: `data` came from LsaGetLogonSessionData and is freed once.
        unsafe { LsaFreeReturnBuffer(data as *const _) };
    }
    answer
}

/// The sessions of one SID from a listing (pure). SIDs compare case-insensitively (`S-1-5-...` is canonical, but a
/// recorded SID may differ in case).
pub fn of_sid(all: Vec<(Option<String>, LogonSession)>, sid: &str) -> Vec<LogonSession> {
    all.into_iter()
        .filter(|(s, _)| s.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(sid)))
        .map(|(_, l)| l)
        .collect()
}

/// A FILETIME-based LSA time (100 ns since 1601) as Unix seconds; 0 for none.
fn filetime_unix(t: i64) -> i64 {
    if t <= 0 {
        return 0;
    }
    t / 10_000_000 - 11_644_473_600
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_picked_by_sid_only() {
        let s = |id: &str| LogonSession {
            logon_id: id.into(),
            session_id: 1,
            logon_type: 2,
            logon_time: 0,
        };
        let all = vec![
            (Some("S-1-5-21-1-2-3-1005".to_string()), s("0x01")),
            (Some("S-1-5-21-1-2-3-10050".to_string()), s("0x02")),
            (None, s("0x03")),
            (Some("s-1-5-21-1-2-3-1005".to_string()), s("0x04")),
        ];
        let picked: Vec<String> = of_sid(all, "S-1-5-21-1-2-3-1005")
            .into_iter()
            .map(|l| l.logon_id)
            .collect();
        assert_eq!(picked, ["0x01", "0x04"]);
        assert_eq!(filetime_unix(0), 0);
        assert_eq!(filetime_unix(116_444_736_000_000_000), 0);
        assert_eq!(filetime_unix(116_444_736_000_000_000 + 10_000_000), 1);
    }

    #[test]
    fn this_machine_lists_its_own_sign_in() {
        // Read-only: the developer running the tests has a logon session of their own.
        let own = crate::sys::token::own_token(windows_sys::Win32::Security::TOKEN_QUERY).unwrap();
        let sid = crate::sys::token::token_user_sid(own.raw()).unwrap();
        // W3V7-L1: the account's sessions, beside the count of undescribed ones (any account's).
        let (mine, _skipped) = sessions_of_counted(&sid).unwrap();
        assert!(!mine.is_empty(), "no logon session for {sid}");
        assert!(mine
            .iter()
            .all(|l| l.logon_id.starts_with("0x") && l.logon_id.len() == 18));
        assert!(sessions_of_counted("not a sid").is_err());
        assert!(sessions_of_counted("S-1-5-21-1-2-3-999999").unwrap().0.is_empty());
        // Decision 82: the closure's read counts the same sessions and gives the skipped ones' IDs.
        assert!(logoff_read(&sid).unwrap().left > 0);
        assert_eq!(logoff_read("S-1-5-21-1-2-3-999999").unwrap().left, 0);
        assert!(logoff_read("not a sid").is_err());
        // Decision 85: one logon ID asked about alone. The test's own session is described with its user; an ID the
        // LSA never issued (from the top of the range) is gone.
        let own_id = u64::from_str_radix(mine[0].logon_id.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(lookup(own_id), Lookup::Described(Some(sid.clone())));
        assert_eq!(lookup(0x7fff_fff0_ffff_fff0), Lookup::Gone);
    }
}
