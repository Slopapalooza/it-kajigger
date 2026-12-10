//! Temporary local administrator accounts for the prototype (`itkjp_` plus 8 hex characters), made the way the
//! product makes `itkjjit_` accounts (`agent/crates/jit-broker/src/sys/accounts.rs`): a normal account that cannot
//! change its password, network, remote desktop, batch and service sign-in denied, a member of Administrators by SID,
//! hidden from the sign-in screen. Created disabled; enabled only at release.
//!
//! Every function that changes an account refuses names that are not prototype accounts, so a mistake can never
//! touch a real user. Passwords are generated here and never logged.

use std::ffi::c_void;

use itkj_native_uac_proto::{facts, wipe};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupAddMembers, NetLocalGroupDelMembers, NetUserAdd, NetUserDel, NetUserEnum,
    NetUserSetInfo, FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, UF_ACCOUNTDISABLE,
    UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT, UF_PASSWD_CANT_CHANGE, UF_SCRIPT, USER_INFO_0, USER_INFO_1,
    USER_INFO_1003, USER_INFO_1008, USER_PRIV_USER,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaAddAccountRights, LsaClose, LsaOpenPolicy, LsaRemoveAccountRights, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING,
    POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE};
use windows::Win32::System::Registry::{
    RegCreateKeyExW, RegDeleteKeyValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
    REG_DWORD, REG_OPTION_NON_VOLATILE,
};
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
use windows::Win32::UI::Shell::DeleteProfileW;

pub const PREFIX: &str = "itkjp_";
const DENIED_RIGHTS: [&str; 4] = [
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight",
];
const BASE_FLAGS: u32 = UF_SCRIPT.0 | UF_NORMAL_ACCOUNT | UF_PASSWD_CANT_CHANGE.0 | UF_DONT_EXPIRE_PASSWD.0;
const USER_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";

pub fn is_temp(name: &str) -> bool {
    name.len() == PREFIX.len() + 8
        && name.starts_with(PREFIX)
        && name[PREFIX.len()..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    // SAFETY: valid buffer; system RNG.
    let _ = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    b
}

pub fn new_name() -> String {
    format!("{PREFIX}{}", random_bytes(4).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// 28 characters from all four character classes.
pub fn new_password() -> String {
    const SETS: [&str; 4] = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!#%+-=?@^_"];
    let all: Vec<char> = SETS.concat().chars().collect();
    let r = random_bytes(64);
    let mut out: Vec<char> = Vec::with_capacity(28);
    for (i, s) in SETS.iter().enumerate() {
        let c: Vec<char> = s.chars().collect();
        out.push(c[r[i] as usize % c.len()]);
    }
    for i in 4..28 {
        out.push(all[r[i] as usize % all.len()]);
    }
    // Fisher-Yates with the remaining random bytes.
    for i in (1..out.len()).rev() {
        let j = r[28 + i] as usize % (i + 1);
        out.swap(i, j);
    }
    out.into_iter().collect()
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn net(rc: u32, what: &str) -> Result<(), String> {
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("{what}: NET error {rc}"))
    }
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// SID (as text) of a local account.
pub fn lookup_sid(name: &str) -> Result<String, String> {
    let qualified = HSTRING::from(format!("{}\\{name}", computer_name()));
    let mut sid = vec![0u8; 256];
    let mut sid_len = sid.len() as u32;
    let mut dom = vec![0u16; 256];
    let mut dom_len = dom.len() as u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: buffers of the given sizes.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &qualified,
            Some(PSID(sid.as_mut_ptr() as *mut c_void)),
            &mut sid_len,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut dom_len,
            &mut use_,
        )
    }
    .map_err(|e| format!("LookupAccountNameW: {e}"))?;
    facts::sid_text(PSID(sid.as_mut_ptr() as *mut c_void)).ok_or_else(|| "SID to text".into())
}

struct Sid(PSID);
impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}
fn sid_from(text: &str) -> Result<Sid, String> {
    let mut p = PSID::default();
    // SAFETY: valid string and out pointer.
    unsafe { ConvertStringSidToSidW(&HSTRING::from(text), &mut p) }.map_err(|e| format!("SID {text}: {e}"))?;
    Ok(Sid(p))
}

fn administrators_name() -> Result<String, String> {
    let sid = sid_from("S-1-5-32-544")?;
    let mut name = vec![0u16; 256];
    let mut name_len = name.len() as u32;
    let mut dom = vec![0u16; 256];
    let mut dom_len = dom.len() as u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: buffers of the given sizes.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.0,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut dom_len,
            &mut use_,
        )
    }
    .map_err(|e| format!("LookupAccountSidW: {e}"))?;
    Ok(String::from_utf16_lossy(&name[..name_len as usize]))
}

fn lsa_string(s: &[u16]) -> LSA_UNICODE_STRING {
    let len = ((s.len() - 1) * 2) as u16;
    LSA_UNICODE_STRING { Length: len, MaximumLength: len + 2, Buffer: PWSTR(s.as_ptr() as *mut u16) }
}

fn rights(sid_text: &str, add: bool) -> Result<(), String> {
    let sid = sid_from(sid_text)?;
    let attrs = LSA_OBJECT_ATTRIBUTES { Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32, ..Default::default() };
    let mut h = windows::Win32::Security::Authentication::Identity::LSA_HANDLE::default();
    // SAFETY: valid attributes and out pointer.
    let st = unsafe { LsaOpenPolicy(None, &attrs, (POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES) as u32, &mut h) };
    if st.0 != 0 {
        return Err(format!("LsaOpenPolicy 0x{:08x}", st.0 as u32));
    }
    let names: Vec<Vec<u16>> = DENIED_RIGHTS.iter().map(|r| w(r)).collect();
    let list: Vec<LSA_UNICODE_STRING> = names.iter().map(|n| lsa_string(n)).collect();
    // SAFETY: open policy handle, valid SID and strings.
    let st = unsafe {
        if add {
            LsaAddAccountRights(h, sid.0, &list)
        } else {
            LsaRemoveAccountRights(h, sid.0, true, None)
        }
    };
    // SAFETY: closes the policy handle.
    let _ = unsafe { LsaClose(h) };
    if st.0 != 0 {
        return Err(format!("account rights 0x{:08x}", st.0 as u32));
    }
    Ok(())
}

fn group(sid_text: &str, add: bool) -> Result<(), String> {
    let sid = sid_from(sid_text)?;
    let g = HSTRING::from(administrators_name()?);
    let m = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: sid.0 };
    // SAFETY: one LOCALGROUP_MEMBERS_INFO_0 with a valid SID.
    let rc = unsafe {
        if add {
            NetLocalGroupAddMembers(PCWSTR::null(), &g, 0, &m as *const _ as *const u8, 1)
        } else {
            NetLocalGroupDelMembers(PCWSTR::null(), &g, 0, &m as *const _ as *const u8, 1)
        }
    };
    net(rc, "Administrators membership")
}

fn hide(name: &str, hidden: bool) -> Result<(), String> {
    if hidden {
        let mut k = HKEY::default();
        // SAFETY: valid strings and out pointer; the key is closed below.
        unsafe {
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(USER_LIST), None, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, None, &mut k, None)
                .ok()
                .map_err(|e| format!("UserList key: {e}"))?;
            let zero = 0u32.to_le_bytes();
            let r = RegSetValueExW(k, &HSTRING::from(name), None, REG_DWORD, Some(&zero)).ok();
            let _ = windows::Win32::System::Registry::RegCloseKey(k);
            r.map_err(|e| format!("UserList value: {e}"))
        }
    } else {
        // SAFETY: valid strings.
        let _ = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(USER_LIST), &HSTRING::from(name)) };
        Ok(())
    }
}

fn set_flags(name: &str, disabled: bool) -> Result<(), String> {
    let n = HSTRING::from(name);
    let info = USER_INFO_1008 {
        usri1008_flags: windows::Win32::NetworkManagement::NetManagement::USER_ACCOUNT_FLAGS(
            BASE_FLAGS | if disabled { UF_ACCOUNTDISABLE.0 } else { 0 },
        ),
    };
    // SAFETY: valid name and structure.
    net(unsafe { NetUserSetInfo(PCWSTR::null(), &n, 1008, &info as *const _ as *const u8, None) }, "account flags")
}

/// Creates a disabled temporary administrator. Returns its SID. Undone on any failure.
pub fn create_disabled(name: &str, password: &str) -> Result<String, String> {
    if !is_temp(name) {
        return Err("refused: not a prototype account name".into());
    }
    let mut nw = w(name);
    let mut pw = w(password);
    let mut cw = w("native UAC prototype (temporary)");
    let info = USER_INFO_1 {
        usri1_name: PWSTR(nw.as_mut_ptr()),
        usri1_password: PWSTR(pw.as_mut_ptr()),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: PWSTR::null(),
        usri1_comment: PWSTR(cw.as_mut_ptr()),
        usri1_flags: windows::Win32::NetworkManagement::NetManagement::USER_ACCOUNT_FLAGS(BASE_FLAGS | UF_ACCOUNTDISABLE.0),
        usri1_script_path: PWSTR::null(),
    };
    // SAFETY: a complete USER_INFO_1 whose strings outlive the call.
    let rc = unsafe { NetUserAdd(PCWSTR::null(), 1, &info as *const _ as *const u8, None) };
    pw.fill(0);
    net(rc, "NetUserAdd")?;
    let r = (|| {
        let sid = lookup_sid(name)?;
        rights(&sid, true)?;
        group(&sid, true)?;
        hide(name, true)?;
        Ok(sid)
    })();
    if r.is_err() {
        let _ = delete(name, None);
    }
    r
}

pub fn enable(name: &str) -> Result<(), String> {
    if !is_temp(name) {
        return Err("refused".into());
    }
    set_flags(name, false)
}

/// Closes the credential: a new random password nobody keeps, and the account disabled.
pub fn close_credential(name: &str) -> Result<(), String> {
    close_with(name, true, true)
}

/// P6: closes the credential one way or both (a new random password, the account disabled).
pub fn close_with(name: &str, change_password: bool, disable: bool) -> Result<(), String> {
    if !is_temp(name) {
        return Err("refused".into());
    }
    if change_password {
        let n = HSTRING::from(name);
        let mut p = new_password();
        let mut pw = w(&p);
        let info = USER_INFO_1003 { usri1003_password: PWSTR(pw.as_mut_ptr()) };
        // SAFETY: valid name and structure.
        let rc = unsafe { NetUserSetInfo(PCWSTR::null(), &n, 1003, &info as *const _ as *const u8, None) };
        pw.fill(0);
        wipe(&mut p);
        net(rc, "new password")?;
    }
    if disable {
        set_flags(name, true)?;
    }
    Ok(())
}

/// Ends every process whose token user is `sid`. Returns how many were ended.
pub fn end_processes(sid: &str) -> usize {
    let mut n = 0;
    for (pid, _, _) in facts::all_processes() {
        if facts::process_user_sid(pid).as_deref() == Some(sid) {
            // SAFETY: plain calls; the handle is closed right after.
            if let Ok(h) = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) } {
                if unsafe { TerminateProcess(h, 1) }.is_ok() {
                    n += 1;
                }
                let _ = unsafe { CloseHandle(h) };
            }
        }
    }
    n
}

/// Deletes a temporary account: processes, group membership, rights, profile, account, sign-in screen entry.
pub fn delete(name: &str, sid: Option<&str>) -> Result<serde_json::Value, String> {
    if !is_temp(name) {
        return Err("refused".into());
    }
    let sid = sid.map(String::from).or_else(|| lookup_sid(name).ok());
    let mut out = serde_json::json!({ "name": name });
    if let Some(s) = &sid {
        out["ended"] = end_processes(s).into();
        std::thread::sleep(std::time::Duration::from_millis(500));
        out["group"] = format!("{:?}", group(s, false)).into();
        out["rights"] = format!("{:?}", rights(s, false)).into();
        // SAFETY: valid strings.
        out["profile"] = format!("{:?}", unsafe { DeleteProfileW(&HSTRING::from(s.as_str()), PCWSTR::null(), PCWSTR::null()) }).into();
    }
    // SAFETY: valid name.
    out["account"] = format!("{:?}", net(unsafe { NetUserDel(PCWSTR::null(), &HSTRING::from(name)) }, "NetUserDel")).into();
    out["hidden_entry"] = format!("{:?}", hide(name, false)).into();
    Ok(out)
}

/// Names of every prototype account on this machine.
pub fn list() -> Vec<String> {
    let mut out = Vec::new();
    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    // SAFETY: valid out pointers; the buffer is freed below.
    let rc = unsafe { NetUserEnum(PCWSTR::null(), 0, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None) };
    if rc == 0 && !buf.is_null() {
        // SAFETY: `read` USER_INFO_0 entries.
        let list = unsafe { std::slice::from_raw_parts(buf as *const USER_INFO_0, read as usize) };
        for u in list {
            // SAFETY: NUL-terminated name from NetUserEnum.
            if let Ok(n) = unsafe { u.usri0_name.to_string() } {
                if is_temp(&n) {
                    out.push(n);
                }
            }
        }
    }
    if !buf.is_null() {
        // SAFETY: frees the buffer NetUserEnum allocated.
        unsafe { NetApiBufferFree(Some(buf as *const c_void)) };
    }
    out
}
