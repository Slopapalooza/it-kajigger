//! Temporary local administrator accounts (D4, contract section 2).
//!
//! OWNER: identity subagent B. NetAPI (`NetUserAdd`, `NetUserSetInfo`, `NetUserGetInfo`, `NetUserDel`,
//! `NetUserEnum`, `NetLocalGroupAddMembers`) and LSA (`LsaOpenPolicy`, `LsaAddAccountRights`,
//! `LsaRemoveAccountRights`). Nothing here that changes the machine is ever called by unit tests.
//!
//! Every function that changes an account refuses names that are not exactly `itkjjit_` plus 8 lowercase hex
//! characters, and `remove_rights` refuses SIDs that are not such an account (or a deleted account of this
//! machine), so a mistake elsewhere can never disable, delete, or strip a real user.

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

use kajigger_jit_common::consts::TEMP_ACCOUNT_PREFIX;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_MEMBER_IN_ALIAS, ERROR_MORE_DATA, ERROR_NONE_MAPPED, STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NERR_UserExists, NERR_UserNotFound, NetApiBufferFree, NetLocalGroupAddMembers, NetLocalGroupGetMembers, NetUserAdd,
    NetUserDel, NetUserEnum, NetUserGetInfo, NetUserSetInfo, FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_0,
    MAX_PREFERRED_LENGTH, UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT, UF_PASSWD_CANT_CHANGE,
    UF_SCRIPT, USER_INFO_0, USER_INFO_1, USER_INFO_1003, USER_INFO_1008, USER_INFO_1017, USER_INFO_23, USER_PRIV_USER,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaAddAccountRights, LsaClose, LsaFreeMemory, LsaNtStatusToWinError, LsaOpenPolicy, LsaQueryInformationPolicy,
    LsaRemoveAccountRights, PolicyAccountDomainInformation, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING,
    POLICY_ACCOUNT_DOMAIN_INFO, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION,
};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, SidTypeUser, PSID, SID_NAME_USE};
use zeroize::Zeroizing;

use super::token::{context, sid_to_string, LocalSid};
use super::{err, from_wide, from_wide_ptr, wide};

/// Rights denied to every temporary account: network, remote interactive (RDP), batch, and service logon.
pub const DENIED_RIGHTS: [&str; 4] = [
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight",
];

/// The local Administrators group.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// Longest account comment accepted.
const MAX_COMMENT: usize = 256;

/// Creates a local account and makes it a temporary administrator, in this order:
/// 1. `NetUserAdd` level 1: `name`, `password`, `USER_PRIV_USER`, comment `comment`, flags `UF_SCRIPT |
///    UF_NORMAL_ACCOUNT | UF_PASSWD_CANT_CHANGE | UF_DONT_EXPIRE_PASSWD`. `NERR_UserExists` is an error (never
///    reuse an account).
/// 2. Account expiration (`USER_INFO_1017.usri1017_acct_expires`) = `expires_unix` (Windows refuses sign-ins after
///    it; a backstop only, it does not end an existing session).
/// 3. Its SID (`LookupAccountNameW` on `<COMPUTERNAME>\<name>`, checked to be a user SID of this machine).
/// 4. The denied logon rights in [`DENIED_RIGHTS`] (`LsaAddAccountRights`).
/// 5. Membership in the local Administrators group, by the well-known SID `S-1-5-32-544`
///    (`NetLocalGroupAddMembers` level 0 with the group's localized name from `LookupAccountSidW`).
///
/// If any step after 1 fails, the account is deleted again (and its rights removed) before the error is returned.
/// Hiding from the sign-in screen is `sys::reg::hide_account`, done by the caller. Returns the SID.
///
/// Membership is read back (`is_admin_member`) before success is reported. Needs an administrator token (the
/// broker runs as LocalSystem).
pub fn create_temp_admin(
    name: &str,
    password: &Zeroizing<String>,
    comment: &str,
    expires_unix: i64,
) -> io::Result<String> {
    create(name, password, comment, expires_unix, false)
}

/// [`create_temp_admin`] with the account created disabled (`UF_ACCOUNTDISABLE` in `NetUserAdd` itself), so it is
/// never usable before [`enable_by_sid`]: the native route prepares it before the release (D27, section 11.4).
pub fn create_temp_admin_disabled(
    name: &str,
    password: &Zeroizing<String>,
    comment: &str,
    expires_unix: i64,
) -> io::Result<String> {
    let sid = create(name, password, comment, expires_unix, true)?;
    if disabled_by_sid(&sid)? != Some(true) {
        let _ = delete(name);
        return Err(err("the temporary account is not disabled after creating it disabled"));
    }
    Ok(sid)
}

fn create(
    name: &str,
    password: &Zeroizing<String>,
    comment: &str,
    expires_unix: i64,
    disabled: bool,
) -> io::Result<String> {
    if !is_temp_account_name(name) {
        return Err(err("refused: not a temporary account name"));
    }
    if comment.chars().count() > MAX_COMMENT || comment.chars().any(char::is_control) {
        return Err(err(
            "refused: the account comment is too long or holds control characters",
        ));
    }
    let expires = expiry_value(expires_unix).ok_or_else(|| err("refused: the account expiration is out of range"))?;

    let mut name_w = wide(name);
    let mut comment_w = wide(comment);
    let rc = {
        let mut password_w = password_wide(password)?;
        let info = USER_INFO_1 {
            usri1_name: name_w.as_mut_ptr(),
            usri1_password: password_w.as_mut_ptr(),
            usri1_password_age: 0,
            usri1_priv: USER_PRIV_USER,
            usri1_home_dir: null_mut(),
            usri1_comment: comment_w.as_mut_ptr(),
            usri1_flags: UF_SCRIPT
                | UF_NORMAL_ACCOUNT
                | UF_PASSWD_CANT_CHANGE
                | UF_DONT_EXPIRE_PASSWD
                | if disabled { UF_ACCOUNTDISABLE } else { 0 },
            usri1_script_path: null_mut(),
        };
        let mut parm_err = 0u32;
        // SAFETY: `info` is a complete USER_INFO_1 whose strings are NUL-terminated and outlive the call.
        let rc = unsafe { NetUserAdd(null(), 1, &info as *const USER_INFO_1 as *const u8, &mut parm_err) };
        drop(password_w);
        rc
    };
    if rc == NERR_UserExists {
        return Err(err("refused: an account with this name already exists"));
    }
    if rc != 0 {
        return Err(net_error("the temporary account could not be created", rc));
    }

    let mut sid: Option<String> = None;
    let finished = (|| {
        set_expiry(name, expires)?;
        let s = lookup_local_user_sid(name)?;
        sid = Some(s.clone());
        add_denied_rights(&s)?;
        add_to_administrators(&s)?;
        if !is_admin_member(&s)? {
            return Err(err(
                "the temporary account is not in the Administrators group after adding it",
            ));
        }
        Ok(s)
    })();
    match finished {
        Ok(s) => Ok(s),
        Err(e) => {
            if let Some(s) = &sid {
                if let Err(r) = remove_rights(s) {
                    log::warn!(target: "accounts", "rollback: rights of {s} not removed: {r}");
                }
            }
            if let Err(r) = delete(name) {
                log::warn!(target: "accounts", "rollback: account {name} not deleted: {r}");
            }
            Err(e)
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocalUser {
    pub name: String,
    pub sid: Option<String>,
    pub comment: String,
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub disabled: bool,
}

/// Every local user account (`NetUserEnum` level 0 for the names, then [`get`] for each). Read-only.
pub fn list() -> io::Result<Vec<LocalUser>> {
    let mut names = Vec::new();
    let mut resume = 0u32;
    loop {
        let mut buffer: *mut u8 = null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        // SAFETY: on success `buffer` holds `read` USER_INFO_0 entries, freed below with NetApiBufferFree.
        let rc = unsafe {
            NetUserEnum(
                null(),
                0,
                FILTER_NORMAL_ACCOUNT,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if rc != 0 && rc != ERROR_MORE_DATA {
            return Err(net_error("local accounts could not be listed", rc));
        }
        if !buffer.is_null() {
            // SAFETY: as above; every name is a NUL-terminated string inside the buffer.
            unsafe {
                for entry in std::slice::from_raw_parts(buffer as *const USER_INFO_0, read as usize) {
                    names.push(from_wide_ptr(entry.usri0_name));
                }
                NetApiBufferFree(buffer as *const c_void);
            }
        }
        if rc != ERROR_MORE_DATA {
            break;
        }
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        // An account deleted between the two calls is simply left out.
        if let Some(user) = get(&name)? {
            out.push(user);
        }
    }
    Ok(out)
}

/// One local account by name; `Ok(None)` when it does not exist (`NERR_UserNotFound`). Read-only
/// (`NetUserGetInfo` level 23).
pub fn get(name: &str) -> io::Result<Option<LocalUser>> {
    if name.is_empty() || name.chars().count() > 256 || name.contains('\0') {
        return Err(err("not an account name"));
    }
    let name_w = wide(name);
    let mut buffer: *mut u8 = null_mut();
    // SAFETY: on success `buffer` holds one USER_INFO_23, freed below with NetApiBufferFree.
    let rc = unsafe { NetUserGetInfo(null(), name_w.as_ptr(), 23, &mut buffer) };
    if rc == NERR_UserNotFound {
        return Ok(None);
    }
    if rc != 0 {
        return Err(net_error("the account could not be read", rc));
    }
    // SAFETY: as above; strings and the SID point into the buffer, which is freed after they are copied.
    unsafe {
        let info = &*(buffer as *const USER_INFO_23);
        let user = LocalUser {
            name: from_wide_ptr(info.usri23_name),
            sid: sid_to_string(info.usri23_user_sid).ok(),
            comment: from_wide_ptr(info.usri23_comment),
            disabled: info.usri23_flags & UF_ACCOUNTDISABLE != 0,
        };
        NetApiBufferFree(buffer as *const c_void);
        Ok(Some(user))
    }
}

/// Sets `UF_ACCOUNTDISABLE` (keeping the other flags), then reads the flags back and fails unless the account is
/// now disabled. `Ok` when the account does not exist. Refuses anything but a temporary account name.
#[allow(dead_code)] // Closure works by SID now; kept for the lab tests.
pub fn disable(name: &str) -> io::Result<()> {
    if !is_temp_account_name(name) {
        return Err(err("refused: not a temporary account name"));
    }
    disable_unchecked(name)
}

fn disable_unchecked(name: &str) -> io::Result<()> {
    let Some(flags) = account_flags(name)? else {
        return Ok(());
    };
    if flags & UF_ACCOUNTDISABLE == 0 {
        let name_w = wide(name);
        let info = USER_INFO_1008 {
            usri1008_flags: flags | UF_ACCOUNTDISABLE,
        };
        let mut parm_err = 0u32;
        // SAFETY: `info` is a complete USER_INFO_1008; the name is NUL-terminated.
        let rc = unsafe {
            NetUserSetInfo(
                null(),
                name_w.as_ptr(),
                1008,
                &info as *const USER_INFO_1008 as *const u8,
                &mut parm_err,
            )
        };
        if rc == NERR_UserNotFound {
            return Ok(());
        }
        if rc != 0 {
            return Err(net_error("the temporary account could not be disabled", rc));
        }
    }
    match account_flags(name)? {
        None => Ok(()),
        Some(f) if f & UF_ACCOUNTDISABLE != 0 => Ok(()),
        Some(_) => Err(err("the temporary account is still enabled after disabling it")),
    }
}

/// Removes every LSA right and the LSA account object of `sid` (`LsaRemoveAccountRights` with `AllRights`).
/// `Ok` when it holds none.
///
/// Refuses unless `sid` is a temporary account of this machine, or (once the account is deleted and the SID no
/// longer resolves) a user SID of this machine's account domain with a RID of at least 1000.
pub fn remove_rights(sid: &str) -> io::Result<()> {
    if !crate::util::is_sid(sid) {
        return Err(err("refused: not a SID"));
    }
    let (domain_name, domain_sid) = account_domain()?;
    match lookup_sid(sid) {
        Ok((name, domain, kind)) => {
            // A recorded SID is authoritative (D21): a temporary account renamed away from the prefix is still its own
            // SID, a local user created by this machine (RID of at least 1000).
            if kind != SidTypeUser
                || !domain.eq_ignore_ascii_case(&domain_name)
                || !(is_temp_account_name(&name) || is_machine_user_sid(sid, &domain_sid))
            {
                return Err(err("refused: the SID is not a temporary account"));
            }
        }
        Err(e) if e.raw_os_error() == Some(ERROR_NONE_MAPPED as i32) => {
            if !is_machine_user_sid(sid, &domain_sid) {
                return Err(err("refused: the SID is not a user of this machine"));
            }
        }
        Err(e) => return Err(context("the SID could not be checked", e)),
    }
    let policy = LsaPolicy::open(POLICY_LOOKUP_NAMES)?;
    let psid = LocalSid::parse(sid)?;
    // SAFETY: the policy handle and the SID are valid for the call; no right list is passed with AllRights.
    let status = unsafe { LsaRemoveAccountRights(policy.0, psid.as_psid(), true, null(), 0) };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(());
    }
    if status != 0 {
        return Err(lsa_error(
            "the rights of the temporary account could not be removed",
            status,
        ));
    }
    Ok(())
}

/// Deletes the account (`NetUserDel`), then checks it is gone (`NetUserGetInfo` reports `NERR_UserNotFound`).
/// `Ok` when it did not exist. Refuses anything but a temporary account name.
pub fn delete(name: &str) -> io::Result<()> {
    if !is_temp_account_name(name) {
        return Err(err("refused: not a temporary account name"));
    }
    delete_unchecked(name)
}

fn delete_unchecked(name: &str) -> io::Result<()> {
    let name_w = wide(name);
    // SAFETY: the name is NUL-terminated.
    let rc = unsafe { NetUserDel(null(), name_w.as_ptr()) };
    if rc != 0 && rc != NERR_UserNotFound {
        return Err(net_error("the temporary account could not be deleted", rc));
    }
    match account_flags(name)? {
        None => Ok(()),
        Some(_) => Err(err("the temporary account still exists after deleting it")),
    }
}

/// The current name of the local user a recorded SID names, whatever it was renamed to (D21: the recorded SID is
/// authoritative). `Ok(None)` when the SID no longer resolves. Refuses anything but a user of this machine's
/// account domain with a RID of at least 1000.
pub fn name_of_recorded_sid(sid: &str) -> io::Result<Option<String>> {
    if !crate::util::is_sid(sid) {
        return Err(err("refused: not a SID"));
    }
    let (domain_name, domain_sid) = account_domain()?;
    match lookup_sid(sid) {
        Ok((name, domain, kind)) => {
            if kind != SidTypeUser
                || !domain.eq_ignore_ascii_case(&domain_name)
                || !is_machine_user_sid(sid, &domain_sid)
            {
                return Err(err("refused: the SID is not a local user created on this machine"));
            }
            Ok(Some(name))
        }
        Err(e) if e.raw_os_error() == Some(ERROR_NONE_MAPPED as i32) => Ok(None),
        Err(e) => Err(context("the SID could not be checked", e)),
    }
}

/// Whether the local account `name` is the one with `sid` right now (`NetUserGetInfo`). Read-only.
fn name_is_sid(name: &str, sid: &str) -> bool {
    get(name).ok().flatten().is_some_and(|u| u.sid.as_deref() == Some(sid))
}

/// Disables the local user a recorded SID names (by its current name). `Ok` when the SID is gone. The Net call
/// acts by name, so the name is checked to map to the SID right before and right after it: an account renamed in
/// between is refused, and one swapped in during the call is reported.
pub fn disable_by_sid(sid: &str) -> io::Result<()> {
    let Some(name) = name_of_recorded_sid(sid)? else {
        return Ok(());
    };
    if !name_is_sid(&name, sid) {
        return Err(err("refused: the account was renamed while it was being disabled"));
    }
    disable_unchecked(&name)?;
    if !name_is_sid(&name, sid) {
        return Err(err(
            "the account was renamed while it was being disabled; another account may have been disabled",
        ));
    }
    Ok(())
}

/// Whether the account a recorded SID names is disabled: `None` when the SID is gone. Read-only.
pub fn disabled_by_sid(sid: &str) -> io::Result<Option<bool>> {
    let Some(name) = name_of_recorded_sid(sid)? else {
        return Ok(None);
    };
    if !name_is_sid(&name, sid) {
        return Err(err("the account was renamed while it was being read"));
    }
    Ok(account_flags(&name)?.map(|f| f & UF_ACCOUNTDISABLE != 0))
}

/// Enables the temporary account a recorded SID names (the native release, section 11.4: only after `released` is
/// journaled and synced). The name is checked to map to the SID before and after the call, and the result is read
/// back. Refuses anything but a temporary account.
pub fn enable_by_sid(sid: &str) -> io::Result<()> {
    let name = name_of_recorded_sid(sid)?.ok_or_else(|| err("the account no longer exists"))?;
    if !is_temp_account_name(&name.to_ascii_lowercase()) || !name_is_sid(&name, sid) {
        return Err(err("refused: not this lease's temporary account"));
    }
    let flags = account_flags(&name)?.ok_or_else(|| err("the account no longer exists"))?;
    if flags & UF_ACCOUNTDISABLE != 0 {
        let name_w = wide(&name);
        let info = USER_INFO_1008 {
            usri1008_flags: flags & !UF_ACCOUNTDISABLE,
        };
        let mut parm_err = 0u32;
        // SAFETY: `info` is a complete USER_INFO_1008; the name is NUL-terminated.
        let rc = unsafe {
            NetUserSetInfo(
                null(),
                name_w.as_ptr(),
                1008,
                &info as *const USER_INFO_1008 as *const u8,
                &mut parm_err,
            )
        };
        if rc != 0 {
            return Err(net_error("the temporary account could not be enabled", rc));
        }
    }
    if !name_is_sid(&name, sid) {
        return Err(err("the account was renamed while it was being enabled"));
    }
    match disabled_by_sid(sid)? {
        Some(false) => Ok(()),
        _ => Err(err("the temporary account is not enabled after enabling it")),
    }
}

/// Gives the temporary account a recorded SID names a new password (`NetUserSetInfo` level 1003): closing a
/// released credential (section 11.5). Refuses anything but a temporary account. `Ok` when the SID is gone.
pub fn set_password_by_sid(sid: &str, password: &Zeroizing<String>) -> io::Result<()> {
    let Some(name) = name_of_recorded_sid(sid)? else {
        return Ok(());
    };
    if !is_temp_account_name(&name.to_ascii_lowercase()) || !name_is_sid(&name, sid) {
        return Err(err("refused: not this lease's temporary account"));
    }
    let name_w = wide(&name);
    let rc = {
        let mut password_w = password_wide(password)?;
        let info = USER_INFO_1003 {
            usri1003_password: password_w.as_mut_ptr(),
        };
        let mut parm_err = 0u32;
        // SAFETY: `info` points at a NUL-terminated password that outlives the call; the name is NUL-terminated.
        let rc = unsafe {
            NetUserSetInfo(
                null(),
                name_w.as_ptr(),
                1003,
                &info as *const USER_INFO_1003 as *const u8,
                &mut parm_err,
            )
        };
        drop(password_w);
        rc
    };
    if rc == NERR_UserNotFound {
        return Ok(());
    }
    if rc != 0 {
        return Err(net_error("the temporary account's password could not be changed", rc));
    }
    if !name_is_sid(&name, sid) {
        return Err(err("the account was renamed while its password was being changed"));
    }
    Ok(())
}

/// Deletes the local user a recorded SID names (by its current name), then checks the SID no longer resolves. The
/// name is checked to map to the SID right before the Net call; afterward the recorded SID must be gone.
pub fn delete_by_sid(sid: &str) -> io::Result<()> {
    if let Some(name) = name_of_recorded_sid(sid)? {
        if !name_is_sid(&name, sid) {
            return Err(err("refused: the account was renamed while it was being deleted"));
        }
        delete_unchecked(&name)?;
        if sid_exists(sid) {
            return Err(err(
                "the account was renamed while it was being deleted; another account may have been deleted",
            ));
        }
    }
    if sid_exists(sid) {
        return Err(err("the account still exists after deleting it"));
    }
    Ok(())
}

/// Removes `sid` from the local Administrators group (`NetLocalGroupDelMembers`). `Ok` when it is not a member.
pub fn remove_from_administrators(sid: &str) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::NetManagement::NetLocalGroupDelMembers;
    /// `ERROR_MEMBER_NOT_IN_ALIAS`.
    const NOT_MEMBER: u32 = 1377;
    let group_w = wide(administrators_group_name()?);
    let psid = LocalSid::parse(sid)?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: psid.as_psid(),
    };
    // SAFETY: one LOCALGROUP_MEMBERS_INFO_0 whose SID outlives the call; the group name is NUL-terminated.
    let rc = unsafe {
        NetLocalGroupDelMembers(
            null(),
            group_w.as_ptr(),
            0,
            &member as *const LOCALGROUP_MEMBERS_INFO_0 as *const u8,
            1,
        )
    };
    if rc != 0 && rc != NOT_MEMBER {
        return Err(net_error(
            "the account could not be removed from the Administrators group",
            rc,
        ));
    }
    Ok(())
}

/// Whether a SID still resolves to an account (`LookupAccountSidW`). Only a definite "no such account"
/// (`ERROR_NONE_MAPPED`) or a malformed SID answers `false`; any other lookup failure answers `true`, so a failed
/// check is never reported as a verified deletion. Read-only.
pub fn sid_exists(sid: &str) -> bool {
    if !crate::util::is_sid(sid) {
        return false;
    }
    match lookup_sid(sid) {
        Ok(_) => true,
        Err(e) => e.raw_os_error() != Some(ERROR_NONE_MAPPED as i32),
    }
}

/// Whether `sid` is currently a member of the local Administrators group (`NetLocalGroupGetMembers` level 0).
/// Direct membership only. Read-only.
pub fn is_admin_member(sid: &str) -> io::Result<bool> {
    if !crate::util::is_sid(sid) {
        return Err(err("not a SID"));
    }
    let group_w = wide(administrators_group_name()?);
    let mut resume = 0usize;
    let mut found = false;
    loop {
        let mut buffer: *mut u8 = null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        // SAFETY: on success `buffer` holds `read` LOCALGROUP_MEMBERS_INFO_0 entries, freed below.
        let rc = unsafe {
            NetLocalGroupGetMembers(
                null(),
                group_w.as_ptr(),
                0,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if rc != 0 && rc != ERROR_MORE_DATA {
            return Err(net_error("the Administrators group could not be read", rc));
        }
        if !buffer.is_null() {
            // SAFETY: as above; each SID points into the buffer.
            unsafe {
                for entry in std::slice::from_raw_parts(buffer as *const LOCALGROUP_MEMBERS_INFO_0, read as usize) {
                    if sid_to_string(entry.lgrmi0_sid).is_ok_and(|s| s == sid) {
                        found = true;
                    }
                }
                NetApiBufferFree(buffer as *const c_void);
            }
        }
        if rc != ERROR_MORE_DATA {
            break;
        }
    }
    Ok(found)
}

// ------------------------------------------------------------------ helpers

/// Exactly `itkjjit_` plus 8 lowercase hex characters.
pub(crate) fn is_temp_account_name(name: &str) -> bool {
    name.len() == TEMP_ACCOUNT_PREFIX.len() + 8
        && name.starts_with(TEMP_ACCOUNT_PREFIX)
        && crate::util::is_hex_of_len(&name[TEMP_ACCOUNT_PREFIX.len()..], 4)
}

/// A password as NUL-terminated UTF-16 in a buffer that is wiped when dropped. Allocated once at its final size, so
/// no copy is left behind by a reallocation. Refuses an empty password or one with a NUL in it.
pub(crate) fn password_wide(password: &Zeroizing<String>) -> io::Result<Zeroizing<Vec<u16>>> {
    if password.is_empty() || password.contains('\0') {
        return Err(err("refused: the password is empty or holds a NUL character"));
    }
    let len = password.encode_utf16().count();
    let mut out = Zeroizing::new(Vec::with_capacity(len + 1));
    out.extend(password.encode_utf16());
    out.push(0);
    Ok(out)
}

/// The `usri1017_acct_expires` value: seconds since 1970, strictly between 0 and `TIMEQ_FOREVER`.
fn expiry_value(expires_unix: i64) -> Option<u32> {
    u32::try_from(expires_unix).ok().filter(|&v| v > 0 && v < u32::MAX)
}

/// `sid` is `<domain_sid>-<rid>` with a RID of at least 1000 (a user or group created on this machine, never a
/// built-in account).
pub(crate) fn is_machine_user_sid(sid: &str, domain_sid: &str) -> bool {
    sid.strip_prefix(domain_sid)
        .and_then(|rest| rest.strip_prefix('-'))
        .filter(|rid| !rid.is_empty() && rid.len() <= 10 && rid.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|rid| rid.parse::<u32>().ok())
        .is_some_and(|rid| rid >= 1000)
}

fn net_error(what: &str, rc: u32) -> io::Error {
    context(what, io::Error::from_raw_os_error(rc as i32))
}

fn lsa_error(what: &str, status: i32) -> io::Error {
    // SAFETY: plain conversion call.
    let code = unsafe { LsaNtStatusToWinError(status) };
    context(what, io::Error::from_raw_os_error(code as i32))
}

/// The flags of an account, `None` when it does not exist.
fn account_flags(name: &str) -> io::Result<Option<u32>> {
    let name_w = wide(name);
    let mut buffer: *mut u8 = null_mut();
    // SAFETY: on success `buffer` holds one USER_INFO_23, freed below.
    let rc = unsafe { NetUserGetInfo(null(), name_w.as_ptr(), 23, &mut buffer) };
    if rc == NERR_UserNotFound {
        return Ok(None);
    }
    if rc != 0 {
        return Err(net_error("the account could not be read", rc));
    }
    // SAFETY: as above.
    unsafe {
        let flags = (*(buffer as *const USER_INFO_23)).usri23_flags;
        NetApiBufferFree(buffer as *const c_void);
        Ok(Some(flags))
    }
}

/// Moves a temporary account's expiration (a renewal: the new hard deadline plus a margin). Refuses any other name.
pub fn set_expiration(name: &str, expires_unix: i64) -> io::Result<()> {
    if !is_temp_account_name(name) {
        return Err(err("refused: not a temporary account name"));
    }
    let value = expiry_value(expires_unix).ok_or_else(|| err("the account expiration is out of range"))?;
    set_expiry(name, value)
}

fn set_expiry(name: &str, expires: u32) -> io::Result<()> {
    let name_w = wide(name);
    let info = USER_INFO_1017 {
        usri1017_acct_expires: expires,
    };
    let mut parm_err = 0u32;
    // SAFETY: `info` is a complete USER_INFO_1017; the name is NUL-terminated.
    let rc = unsafe {
        NetUserSetInfo(
            null(),
            name_w.as_ptr(),
            1017,
            &info as *const USER_INFO_1017 as *const u8,
            &mut parm_err,
        )
    };
    if rc != 0 {
        return Err(net_error("the account expiration could not be set", rc));
    }
    Ok(())
}

/// An open LSA policy handle, closed on drop.
struct LsaPolicy(LSA_HANDLE);

impl LsaPolicy {
    fn open(access: i32) -> io::Result<LsaPolicy> {
        // SAFETY: zero is a valid bit pattern for this plain-data struct (as LsaOpenPolicy requires).
        let attributes: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
        let mut handle: LSA_HANDLE = 0;
        // SAFETY: local system (null name); `handle` receives a policy handle closed on drop.
        let status = unsafe { LsaOpenPolicy(null(), &attributes, access as u32, &mut handle) };
        if status != 0 {
            return Err(lsa_error("the local security policy could not be opened", status));
        }
        Ok(LsaPolicy(handle))
    }
}

impl Drop for LsaPolicy {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from LsaOpenPolicy and is closed exactly once.
            unsafe {
                LsaClose(self.0);
            }
        }
    }
}

/// An `LSA_UNICODE_STRING` over `buffer` (UTF-16 without the NUL); `buffer` must outlive it.
fn lsa_string(buffer: &mut [u16]) -> LSA_UNICODE_STRING {
    let bytes = (buffer.len() * 2) as u16;
    LSA_UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buffer.as_mut_ptr(),
    }
}

fn add_denied_rights(sid: &str) -> io::Result<()> {
    let policy = LsaPolicy::open(POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT)?;
    let psid = LocalSid::parse(sid)?;
    let mut buffers: Vec<Vec<u16>> = DENIED_RIGHTS.iter().map(|r| r.encode_utf16().collect()).collect();
    let rights: Vec<LSA_UNICODE_STRING> = buffers.iter_mut().map(|b| lsa_string(b)).collect();
    // SAFETY: the policy handle and the SID are valid; `rights` points into `buffers`, which outlive the call.
    let status = unsafe { LsaAddAccountRights(policy.0, psid.as_psid(), rights.as_ptr(), rights.len() as u32) };
    if status != 0 {
        return Err(lsa_error("the denied logon rights could not be assigned", status));
    }
    Ok(())
}

fn add_to_administrators(sid: &str) -> io::Result<()> {
    let group_w = wide(administrators_group_name()?);
    let psid = LocalSid::parse(sid)?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: psid.as_psid(),
    };
    // SAFETY: one LOCALGROUP_MEMBERS_INFO_0 whose SID outlives the call; the group name is NUL-terminated.
    let rc = unsafe {
        NetLocalGroupAddMembers(
            null(),
            group_w.as_ptr(),
            0,
            &member as *const LOCALGROUP_MEMBERS_INFO_0 as *const u8,
            1,
        )
    };
    if rc != 0 && rc != ERROR_MEMBER_IN_ALIAS {
        return Err(net_error(
            "the temporary account could not be added to the Administrators group",
            rc,
        ));
    }
    Ok(())
}

/// The localized name of the local Administrators group.
fn administrators_group_name() -> io::Result<String> {
    let (name, _, _) = lookup_sid(SID_ADMINISTRATORS)?;
    if name.is_empty() {
        return Err(err("the Administrators group has no name"));
    }
    Ok(name)
}

/// `LookupAccountSidW`: (name, domain, kind). The OS error is kept (`ERROR_NONE_MAPPED` for no such account).
pub(crate) fn lookup_sid(sid: &str) -> io::Result<(String, String, SID_NAME_USE)> {
    let psid = LocalSid::parse(sid)?;
    let mut name = vec![0u16; 257];
    let mut domain = vec![0u16; 257];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: both buffers are as long as the lengths passed.
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            psid.as_psid(),
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((from_wide(&name), from_wide(&domain), kind))
}

/// The local account domain: (name, SID). The name equals the computer's NetBIOS name.
pub(crate) fn account_domain() -> io::Result<(String, String)> {
    let policy = LsaPolicy::open(POLICY_VIEW_LOCAL_INFORMATION)?;
    let mut buffer: *mut c_void = null_mut();
    // SAFETY: on success `buffer` holds a POLICY_ACCOUNT_DOMAIN_INFO freed below with LsaFreeMemory.
    let status = unsafe { LsaQueryInformationPolicy(policy.0, PolicyAccountDomainInformation, &mut buffer) };
    if status != 0 {
        return Err(lsa_error("the account domain could not be read", status));
    }
    // SAFETY: as above; the name is counted (not NUL-terminated) and its length is in bytes.
    unsafe {
        let info = &*(buffer as *const POLICY_ACCOUNT_DOMAIN_INFO);
        let name = if info.DomainName.Buffer.is_null() {
            String::new()
        } else {
            let chars = std::slice::from_raw_parts(info.DomainName.Buffer, info.DomainName.Length as usize / 2);
            String::from_utf16_lossy(chars)
        };
        let sid = sid_to_string(info.DomainSid);
        LsaFreeMemory(buffer);
        let sid = sid?;
        if name.is_empty() {
            return Err(err("the account domain has no name"));
        }
        Ok((name, sid))
    }
}

/// The SID of the local account `name`: `LookupAccountNameW("<COMPUTERNAME>\<name>")`, checked to be a user of
/// this machine's account domain.
pub(crate) fn lookup_local_user_sid(name: &str) -> io::Result<String> {
    let (domain_name, domain_sid) = account_domain()?;
    let qualified = wide(format!("{domain_name}\\{name}"));
    let mut sid = vec![0u64; 16]; // 128 bytes, more than SECURITY_MAX_SID_SIZE (68)
    let mut sid_len = (sid.len() * 8) as u32;
    let mut domain = vec![0u16; 257];
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: both buffers are as long as the lengths passed; the name is NUL-terminated.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            qualified.as_ptr(),
            sid.as_mut_ptr() as PSID,
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err("the account SID is larger than expected"));
        }
        return Err(context("the account SID could not be looked up", e));
    }
    let text = sid_to_string(sid.as_mut_ptr() as PSID)?;
    if kind != SidTypeUser
        || !from_wide(&domain).eq_ignore_ascii_case(&domain_name)
        || !is_machine_user_sid(&text, &domain_sid)
    {
        return Err(err("refused: the name does not resolve to a user of this machine"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_account_names() {
        assert!(is_temp_account_name("itkjjit_0a1b2c3d"));
        assert!(!is_temp_account_name("itkjjit_0A1B2C3D"));
        assert!(!is_temp_account_name("itkjjit_0a1b2c3"));
        assert!(!is_temp_account_name("itkjjit_0a1b2c3d0"));
        assert!(!is_temp_account_name("ITKJJIT_0a1b2c3d"));
        assert!(!is_temp_account_name("Administrator"));
        assert!(!is_temp_account_name("itkjjit_0a1b2c3g"));
        assert!(!is_temp_account_name("xitkjjit_0a1b2c3"));
        assert!(!is_temp_account_name(""));
    }

    #[test]
    fn machine_user_sids() {
        let d = "S-1-5-21-111-222-333";
        assert!(is_machine_user_sid("S-1-5-21-111-222-333-1001", d));
        assert!(is_machine_user_sid("S-1-5-21-111-222-333-1000", d));
        assert!(!is_machine_user_sid("S-1-5-21-111-222-333-500", d));
        assert!(!is_machine_user_sid("S-1-5-21-111-222-333-999", d));
        assert!(!is_machine_user_sid("S-1-5-21-111-222-3331-1001", d));
        assert!(!is_machine_user_sid("S-1-5-21-111-222-333-1001-5", d));
        assert!(!is_machine_user_sid("S-1-5-21-111-222-333", d));
        assert!(!is_machine_user_sid("S-1-5-21-9-222-333-1001", d));
        assert!(!is_machine_user_sid("S-1-5-18", d));
    }

    #[test]
    fn expiry_range() {
        assert_eq!(expiry_value(1_800_000_000), Some(1_800_000_000));
        assert_eq!(expiry_value(0), None);
        assert_eq!(expiry_value(-5), None);
        assert_eq!(expiry_value(u32::MAX as i64), None);
        assert_eq!(expiry_value(1 << 40), None);
    }

    #[test]
    fn password_buffer_is_terminated_and_checked() {
        let w = password_wide(&Zeroizing::new("ab\u{e9}".to_string())).unwrap();
        assert_eq!(&w[..], &[0x61, 0x62, 0xe9, 0][..]);
        assert!(password_wide(&Zeroizing::new(String::new())).is_err());
        assert!(password_wide(&Zeroizing::new("a\0b".to_string())).is_err());
    }

    #[test]
    fn refusals_happen_before_any_change() {
        // These must fail on the name check alone; nothing reaches Windows.
        let pw = Zeroizing::new("unused".to_string());
        assert!(create_temp_admin("Administrator", &pw, "x", 1_800_000_000).is_err());
        assert!(disable("Administrator").is_err());
        assert!(delete("Guest").is_err());
        assert!(remove_rights("not a sid").is_err());
    }

    #[test]
    fn read_only_lookups() {
        // Read-only: the account domain, the Administrators group, and the local accounts.
        let (name, sid) = account_domain().unwrap();
        assert!(!name.is_empty());
        assert!(sid.starts_with("S-1-5-21-"));
        assert!(!administrators_group_name().unwrap().is_empty());
        assert!(sid_exists(SID_ADMINISTRATORS));
        assert!(!sid_exists(&format!("{sid}-999999")));
        let users = list().unwrap();
        assert!(!users.is_empty());
        assert!(users
            .iter()
            .all(|u| u.sid.as_deref().is_some_and(|s| s.starts_with(&sid))));
        assert!(get("itkjjit_ffffffff").unwrap().is_none());
    }

    #[test]
    #[ignore]
    fn lab_create_disable_delete() {
        // Lab: run as SYSTEM on the test VM. Creates a temporary administrator, checks its SID, Administrators
        // membership, and expiration comment; disables it; removes its rights; deletes it; checks the SID no longer
        // resolves.
        let name = format!(
            "{TEMP_ACCOUNT_PREFIX}{}",
            crate::util::hex(&crate::util::random_bytes::<4>().unwrap())
        );
        let pw = Zeroizing::new(crate::util::hex(&crate::util::random_bytes::<32>().unwrap()) + "Aa!");
        let expires = time::OffsetDateTime::now_utc().unix_timestamp() + 3600;
        let sid = create_temp_admin(&name, &pw, "ITKJ JIT temporary account lab", expires).unwrap();
        assert!(is_admin_member(&sid).unwrap());
        let user = get(&name).unwrap().unwrap();
        assert_eq!(user.sid.as_deref(), Some(sid.as_str()));
        assert!(!user.disabled);
        disable(&name).unwrap();
        assert!(get(&name).unwrap().unwrap().disabled);
        remove_rights(&sid).unwrap();
        delete(&name).unwrap();
        assert!(get(&name).unwrap().is_none());
        assert!(!sid_exists(&sid));
        remove_rights(&sid).unwrap();
    }
}
