//! Tokens for a lease (D4) and the broker's own privileges.
//!
//! OWNER: identity subagent B.
//!
//! Also holds the small SID and token helpers the other identity files share (`accounts`, `profile`, `desktop`,
//! `launch`, `procs`, `sessions`).

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LogonUserW, LookupPrivilegeValueW,
    SecurityImpersonation, SetTokenInformation, TokenElevation, TokenGroups, TokenLinkedToken, TokenPrimary,
    TokenSessionId, TokenStatistics, TokenUser, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
    LUID_AND_ATTRIBUTES, PSID, SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::Zeroizing;

use super::{err, from_wide_ptr, wide, Handle};

/// LocalSystem.
pub const SID_SYSTEM: &str = "S-1-5-18";
/// LocalService.
pub const SID_LOCAL_SERVICE: &str = "S-1-5-19";
/// NetworkService.
pub const SID_NETWORK_SERVICE: &str = "S-1-5-20";

/// `SE_GROUP_LOGON_ID`: the group entry that is the logon SID of the token's logon session.
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// The elevated primary token of a temporary account, ready for `CreateProcessAsUserW` in the requester's session.
pub struct LeaseToken {
    /// Elevated (the linked full token), primary, `TokenSessionId` set to the target session.
    pub primary: Handle,
    /// The logon SID (`S-1-5-5-x-y`) of this logon (`TokenGroups` entry with `SE_GROUP_LOGON_ID`).
    pub logon_sid: String,
    /// `TokenStatistics.AuthenticationId` of the elevated token.
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub logon_id: u64,
    /// The account SID.
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub user_sid: String,
}

/// `LogonUserW(name, ".", password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT)`, then the linked token
/// (`TokenLinkedToken`; because the broker holds `SeTcbPrivilege` this is a primary token, otherwise it fails),
/// duplicated as a primary token with `TOKEN_ALL_ACCESS`, with `TokenSessionId` = `session_id` (needs
/// `SeTcbPrivilege`). Checks that the result is elevated (`TokenElevation`) and its user is the account. The
/// password is turned into a zeroized UTF-16 buffer for the call and wiped right after.
///
/// When the sign-in token is already elevated (User Account Control turned off, so there is no linked token), that
/// token is used. Changes nothing on the machine except creating a logon session (which ends when the last handle to
/// its tokens is closed and its processes have exited).
pub fn logon_elevated(name: &str, password: &Zeroizing<String>, session_id: u32) -> io::Result<LeaseToken> {
    if !super::accounts::is_temp_account_name(name) {
        return Err(err("refused: not a temporary account name"));
    }
    if session_id == 0 {
        return Err(err("refused: an elevated program is never started in session 0"));
    }
    enable_privilege("SeTcbPrivilege").map_err(|e| {
        context(
            "the broker cannot enable SeTcbPrivilege (it must run as LocalSystem)",
            e,
        )
    })?;
    let account_sid = super::accounts::lookup_local_user_sid(name)?;

    let name_w = wide(name);
    let domain_w = wide(".");
    let mut raw: HANDLE = null_mut();
    let signed_in = {
        let password_w = super::accounts::password_wide(password)?;
        // SAFETY: every string is NUL-terminated and outlives the call; `raw` receives a handle wrapped below.
        let ok = unsafe {
            LogonUserW(
                name_w.as_ptr(),
                domain_w.as_ptr(),
                password_w.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw,
            )
        };
        let e = io::Error::last_os_error();
        drop(password_w);
        if ok == 0 {
            Err(e)
        } else {
            Ok(())
        }
    };
    signed_in.map_err(|e| context("the temporary account could not sign in", e))?;
    let logon = Handle(raw);

    let full = if token_elevated(logon.raw())? {
        duplicate_primary(logon.raw())?
    } else {
        let mut linked = TOKEN_LINKED_TOKEN {
            LinkedToken: null_mut(),
        };
        let mut returned = 0u32;
        // SAFETY: the buffer is exactly one TOKEN_LINKED_TOKEN; the handle it receives is wrapped right after.
        let ok = unsafe {
            GetTokenInformation(
                logon.raw(),
                TokenLinkedToken,
                &mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void,
                std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(context(
                "the elevated token of the temporary account is not available",
                io::Error::last_os_error(),
            ));
        }
        let linked = Handle(linked.LinkedToken);
        duplicate_primary(linked.raw())?
    };
    drop(logon);

    // SAFETY: `full` is a primary token with TOKEN_ALL_ACCESS; the buffer is one u32.
    let ok = unsafe {
        SetTokenInformation(
            full.raw(),
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if ok == 0 {
        return Err(context(
            "the session of the elevated token could not be set",
            io::Error::last_os_error(),
        ));
    }

    let user_sid = token_user_sid(full.raw())?;
    if user_sid != account_sid {
        return Err(err(
            "refused: the elevated token does not belong to the temporary account",
        ));
    }
    if !token_elevated(full.raw())? {
        return Err(err("refused: the token of the temporary account is not elevated"));
    }
    // Gap 21: the full administrator token, at high integrity or above, with Administrators enabled (not
    // deny-only), so the approved work really runs with the rights the approver saw.
    let facts = admin_token_facts(full.raw())?;
    admin_token_verdict(&facts).map_err(err)?;
    if token_session_id(full.raw())? != session_id {
        return Err(err("refused: the elevated token is not in the requested session"));
    }
    let logon_sid = token_logon_sid(full.raw())?;
    let logon_id = token_logon_id(full.raw())?;
    Ok(LeaseToken {
        primary: full,
        logon_sid,
        logon_id,
        user_sid,
    })
}

/// Enables one privilege (for example `SeTcbPrivilege`, `SeDebugPrivilege`) on this process's token. Fails when the
/// token does not hold it (`ERROR_NOT_ALL_ASSIGNED`).
pub fn enable_privilege(name: &str) -> io::Result<()> {
    let token = own_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let name_w = wide(name);
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: the name is NUL-terminated; `luid` is a plain out value.
    if unsafe { LookupPrivilegeValueW(null(), name_w.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let state = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `state` is a complete TOKEN_PRIVILEGES with one entry; no previous state is asked for.
    let ok = unsafe { AdjustTokenPrivileges(token.raw(), 0, &state, 0, null_mut(), null_mut()) };
    // SAFETY: plain call; read right after AdjustTokenPrivileges, which always sets it.
    let last = unsafe { GetLastError() };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(last as i32));
    }
    if last == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::from_raw_os_error(last as i32));
    }
    Ok(())
}

/// Whether this process runs as LocalSystem.
pub fn running_as_system() -> bool {
    own_token(TOKEN_QUERY)
        .and_then(|t| token_user_sid(t.raw()))
        .is_ok_and(|sid| sid == SID_SYSTEM)
}

/// Whether this process's token is elevated (an administrator's full token or SYSTEM).
pub fn running_elevated() -> bool {
    own_token(TOKEN_QUERY)
        .and_then(|t| token_elevated(t.raw()))
        .unwrap_or(false)
}

// ------------------------------------------------------------------ shared helpers

/// Adds what failed to an OS error, keeping its kind (the OS text never contains a secret).
pub(crate) fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// The SID of one of the three service accounts (never a lease account, never a process the broker ends).
pub(crate) fn is_service_account_sid(sid: &str) -> bool {
    matches!(sid, SID_SYSTEM | SID_LOCAL_SERVICE | SID_NETWORK_SERVICE)
}

/// A logon SID in its text form: `S-1-5-5-<n>-<n>`, each number a canonical decimal `u32`.
pub(crate) fn is_logon_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-5-5-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 2 && parts.iter().all(|p| is_canonical_u32(p))
}

fn is_canonical_u32(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 10
        && p.bytes().all(|c| c.is_ascii_digit())
        && (p == "0" || !p.starts_with('0'))
        && p.parse::<u32>().is_ok()
}

/// A LUID as one number (`HighPart` in the upper 32 bits).
pub(crate) fn luid_u64(luid: LUID) -> u64 {
    ((luid.HighPart as u32 as u64) << 32) | luid.LowPart as u64
}

/// A SID allocated by `ConvertStringSidToSidW`, freed on drop.
pub(crate) struct LocalSid(PSID);

impl LocalSid {
    pub(crate) fn parse(sid: &str) -> io::Result<LocalSid> {
        if !crate::util::is_sid(sid) {
            return Err(err("not a SID"));
        }
        let sid_w = wide(sid);
        let mut psid: PSID = null_mut();
        // SAFETY: the string is NUL-terminated; `psid` receives a LocalAlloc SID owned by the result.
        if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalSid(psid))
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.0
    }
}

impl Drop for LocalSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by ConvertStringSidToSidW and freed exactly once.
            unsafe {
                LocalFree(self.0 as _);
            }
        }
    }
}

/// A binary SID as `S-1-...`.
pub(crate) fn sid_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(err("no SID"));
    }
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is valid for the call; `text` receives a LocalAlloc string freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let s = from_wide_ptr(text);
        LocalFree(text as _);
        Ok(s)
    }
}

/// This process's token with `access`.
pub(crate) fn own_token(access: TOKEN_ACCESS_MASK) -> io::Result<Handle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is wrapped right after.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(token))
}

/// A new primary token (`TOKEN_ALL_ACCESS`) for the same identity and logon session.
pub(crate) fn duplicate_primary(token: HANDLE) -> io::Result<Handle> {
    let mut out: HANDLE = null_mut();
    // SAFETY: `token` is a valid token handle; `out` receives a new handle wrapped right after.
    let ok = unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(out))
}

/// One variable-size piece of token information, in a buffer aligned for its struct (SIDs inside point into it).
pub(crate) fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: the first call only asks for the required size.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1 << 20 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes and aligned for every TOKEN_* struct.
    let ok = unsafe { GetTokenInformation(token, class, buffer.as_mut_ptr() as *mut c_void, needed, &mut needed) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// The SID (`S-1-...`) of the user a token belongs to.
pub(crate) fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let buffer = token_information(token, TokenUser)?;
    // SAFETY: `buffer` holds a TOKEN_USER filled in by GetTokenInformation; its SID points into the buffer.
    unsafe {
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid)
    }
}

/// Whether a token is elevated (`TokenElevation`).
pub(crate) fn token_elevated(token: HANDLE) -> io::Result<bool> {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one TOKEN_ELEVATION.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// What gap 21 checks on a launch token: its elevation type (`TokenElevationType`: 1 default, 2 full, 3
/// limited), its integrity level (the RID of its mandatory label: 0x3000 high, 0x4000 system), and whether
/// Administrators (S-1-5-32-544) is an enabled group (not deny-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminTokenFacts {
    pub elevation_type: u32,
    pub integrity_rid: u32,
    pub admin_enabled: bool,
}

/// The launch token is the full administrator token (pure, gap 21): elevation type full (or default, when User
/// Account Control is off and the sign-in token itself is elevated), integrity high or above, and Administrators
/// enabled.
pub fn admin_token_verdict(f: &AdminTokenFacts) -> Result<(), &'static str> {
    const DEFAULT: u32 = 1;
    const FULL: u32 = 2;
    const HIGH: u32 = 0x3000;
    if f.elevation_type != FULL && f.elevation_type != DEFAULT {
        return Err("refused: the token of the temporary account is a limited token");
    }
    if f.integrity_rid < HIGH {
        return Err("refused: the token of the temporary account is below high integrity");
    }
    if !f.admin_enabled {
        return Err("refused: Administrators is not enabled in the token of the temporary account");
    }
    Ok(())
}

/// Reads [`AdminTokenFacts`] from a token. Read-only.
pub(crate) fn admin_token_facts(token: HANDLE) -> io::Result<AdminTokenFacts> {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, TokenElevationType, TokenIntegrityLevel, TOKEN_MANDATORY_LABEL,
    };
    const SE_GROUP_ENABLED: u32 = 0x4;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
    let mut elevation_type = 0i32;
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one TOKEN_ELEVATION_TYPE (an i32).
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevationType,
            &mut elevation_type as *mut i32 as *mut c_void,
            std::mem::size_of::<i32>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let label = token_information(token, TokenIntegrityLevel)?;
    // SAFETY: `label` holds a TOKEN_MANDATORY_LABEL whose SID points into the same buffer, alive here; the
    // sub-authority count is read from the SID itself and the last one is the integrity RID.
    let integrity_rid = unsafe {
        let tml = &*(label.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let count = *GetSidSubAuthorityCount(tml.Label.Sid);
        if count == 0 {
            return Err(err("the token's integrity label has no level"));
        }
        *GetSidSubAuthority(tml.Label.Sid, u32::from(count) - 1)
    };
    let groups = token_information(token, TokenGroups)?;
    let mut admin_enabled = false;
    // SAFETY: `groups` holds a TOKEN_GROUPS whose SIDs point into the same buffer; the count is the structure's own.
    unsafe {
        let g = &*(groups.as_ptr() as *const TOKEN_GROUPS);
        for entry in std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize) {
            if sid_to_string(entry.Sid)? == "S-1-5-32-544" {
                admin_enabled =
                    entry.Attributes & SE_GROUP_ENABLED != 0 && entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0;
            }
        }
    }
    Ok(AdminTokenFacts {
        elevation_type: elevation_type as u32,
        integrity_rid,
        admin_enabled,
    })
}

/// `TokenSessionId`.
pub(crate) fn token_session_id(token: HANDLE) -> io::Result<u32> {
    let mut session = 0u32;
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one u32.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            &mut session as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(session)
}

/// `TokenStatistics.AuthenticationId` (the logon session LUID).
pub(crate) fn token_logon_id(token: HANDLE) -> io::Result<u64> {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut stats: TOKEN_STATISTICS = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one TOKEN_STATISTICS.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            &mut stats as *mut TOKEN_STATISTICS as *mut c_void,
            std::mem::size_of::<TOKEN_STATISTICS>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(luid_u64(stats.AuthenticationId))
}

/// The logon SID of a token: the `TokenGroups` entry carrying `SE_GROUP_LOGON_ID`, checked to be `S-1-5-5-x-y`.
pub(crate) fn token_logon_sid(token: HANDLE) -> io::Result<String> {
    let buffer = token_information(token, TokenGroups)?;
    // SAFETY: the buffer holds a TOKEN_GROUPS; the entries follow the count inside the same buffer, and the slice
    // taken never reaches past the buffer's end. Each SID points into the buffer.
    unsafe {
        let base = buffer.as_ptr() as *const TOKEN_GROUPS;
        let first = std::ptr::addr_of!((*base).Groups) as *const SID_AND_ATTRIBUTES;
        let offset = first as usize - base as usize;
        let room = (buffer.len() * 8).saturating_sub(offset) / std::mem::size_of::<SID_AND_ATTRIBUTES>();
        let count = ((*base).GroupCount as usize).min(room);
        for group in std::slice::from_raw_parts(first, count) {
            if group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID {
                let sid = sid_to_string(group.Sid)?;
                if is_logon_sid(&sid) {
                    return Ok(sid);
                }
            }
        }
    }
    Err(err("the token has no logon SID"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn launch_tokens_must_be_full_administrator_tokens() {
        let ok = AdminTokenFacts {
            elevation_type: 2,
            integrity_rid: 0x3000,
            admin_enabled: true,
        };
        assert!(admin_token_verdict(&ok).is_ok());
        // UAC off: the sign-in token is the elevated one (default type).
        assert!(admin_token_verdict(&AdminTokenFacts {
            elevation_type: 1,
            ..ok
        })
        .is_ok());
        assert!(admin_token_verdict(&AdminTokenFacts {
            integrity_rid: 0x4000,
            ..ok
        })
        .is_ok());
        assert!(
            admin_token_verdict(&AdminTokenFacts {
                elevation_type: 3,
                ..ok
            })
            .is_err(),
            "limited"
        );
        assert!(admin_token_verdict(&AdminTokenFacts {
            elevation_type: 0,
            ..ok
        })
        .is_err());
        assert!(
            admin_token_verdict(&AdminTokenFacts {
                integrity_rid: 0x2000,
                ..ok
            })
            .is_err(),
            "medium"
        );
        assert!(
            admin_token_verdict(&AdminTokenFacts {
                admin_enabled: false,
                ..ok
            })
            .is_err(),
            "deny-only"
        );
        // Read-only: this process's own token reads (a developer's token is usually medium and limited).
        let own = own_token(TOKEN_QUERY).unwrap();
        let facts = admin_token_facts(own.raw()).unwrap();
        assert!(facts.integrity_rid >= 0x1000);
    }

    use super::*;

    #[test]
    fn logon_sid_shape() {
        assert!(is_logon_sid("S-1-5-5-0-123456"));
        assert!(is_logon_sid("S-1-5-5-4294967295-1"));
        assert!(!is_logon_sid("S-1-5-5-4294967296-1"));
        assert!(!is_logon_sid("S-1-5-5-0"));
        assert!(!is_logon_sid("S-1-5-5-0-1-2"));
        assert!(!is_logon_sid("S-1-5-5-00-1"));
        assert!(!is_logon_sid("S-1-5-5--1"));
        assert!(!is_logon_sid("S-1-5-5-+1-2"));
        assert!(!is_logon_sid("S-1-5-18"));
        assert!(!is_logon_sid("S-1-5-32-544"));
        assert!(!is_logon_sid("s-1-5-5-0-1"));
    }

    #[test]
    fn service_accounts() {
        assert!(is_service_account_sid("S-1-5-18"));
        assert!(is_service_account_sid("S-1-5-19"));
        assert!(is_service_account_sid("S-1-5-20"));
        assert!(!is_service_account_sid("S-1-5-21-1-2-3-1001"));
        assert!(!is_service_account_sid("S-1-5-180"));
    }

    #[test]
    fn luids_keep_both_halves() {
        assert_eq!(
            luid_u64(LUID {
                LowPart: 0x89ab_cdef,
                HighPart: 0x0123_4567
            }),
            0x0123_4567_89ab_cdef
        );
        assert_eq!(
            luid_u64(LUID {
                LowPart: 0x3e7,
                HighPart: 0
            }),
            0x3e7
        );
    }

    #[test]
    fn own_token_is_readable() {
        // Read-only: the test process's own token.
        let token = own_token(TOKEN_QUERY).unwrap();
        let sid = token_user_sid(token.raw()).unwrap();
        assert!(crate::util::is_sid(&sid));
        assert!(is_logon_sid(&token_logon_sid(token.raw()).unwrap()) || sid == SID_SYSTEM);
        assert!(token_logon_id(token.raw()).unwrap() != 0);
        let parsed = LocalSid::parse(&sid).unwrap();
        assert_eq!(sid_to_string(parsed.as_psid()).unwrap(), sid);
        let _ = running_elevated();
        assert_eq!(running_as_system(), sid == SID_SYSTEM);
    }
}
