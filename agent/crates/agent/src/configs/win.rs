//! The real machine for configurations (Windows): the registry, user profiles, the default profile's hive, and the
//! WLAN API.
//!
//! The WLAN API is loaded from System32 when first needed rather than linked, so the agent still starts on a server
//! without the Wireless LAN Service feature (where `wlanapi.dll` may be missing).

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, HANDLE,
    LUID,
};
use winreg::enums::*;
use winreg::{RegKey, RegValue};

use serde_json::Value;

use super::sys::{
    Account, FirewallProfile, Hive, Place, PowerCaps, Profile, RegData, Switched, System, WlanError, CLASSES_SUFFIX,
    DEFAULT_MOUNT,
};
use super::win2;
use super::win3;
use kajigger_common::configs::{NetworkProfile, SecretText};
use crate::platform::win::wide;

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

pub struct Windows {
    /// The agent's private scratch folder (security policy files, 16.16).
    pub tmp: std::path::PathBuf,
}

fn not_found(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
}

fn root_and_path(hive: &Hive, path: &str) -> (RegKey, String) {
    match hive {
        Hive::Machine => (RegKey::predef(HKEY_LOCAL_MACHINE), path.to_string()),
        Hive::User(name) => (RegKey::predef(HKEY_USERS), format!(r"{name}\{path}")),
    }
}

fn to_data(v: RegValue) -> RegData {
    match v.vtype {
        REG_DWORD if v.bytes.len() == 4 => {
            RegData::Dword(u32::from_le_bytes([v.bytes[0], v.bytes[1], v.bytes[2], v.bytes[3]]))
        }
        REG_SZ if v.bytes.len() % 2 == 0 => {
            let units: Vec<u16> = v.bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let end = units.iter().rposition(|u| *u != 0).map(|i| i + 1).unwrap_or(0);
            RegData::Sz(String::from_utf16_lossy(&units[..end]))
        }
        other => RegData::Raw {
            ty: other as u32,
            hex: crate::library::hex(&v.bytes),
        },
    }
}

fn reg_type(ty: u32) -> RegType {
    match ty {
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        5 => REG_DWORD_BIG_ENDIAN,
        6 => REG_LINK,
        7 => REG_MULTI_SZ,
        11 => REG_QWORD,
        _ => REG_BINARY,
    }
}

fn from_data(d: &RegData) -> RegValue<'static> {
    match d {
        RegData::Dword(n) => RegValue {
            bytes: n.to_le_bytes().to_vec().into(),
            vtype: REG_DWORD,
        },
        RegData::Sz(s) => {
            let mut bytes = Vec::with_capacity(s.len() * 2 + 2);
            for u in s.encode_utf16().chain(std::iter::once(0)) {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            RegValue {
                bytes: bytes.into(),
                vtype: REG_SZ,
            }
        }
        RegData::Raw { ty, hex } => RegValue {
            bytes: (0..hex.len() / 2)
                .filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
                .collect::<Vec<u8>>()
                .into(),
            vtype: reg_type(*ty),
        },
    }
}

fn open(hive: &Hive, path: &str, access: u32) -> io::Result<Option<RegKey>> {
    if let Hive::User(name) = hive {
        return walk_user_key(name, path, access, false);
    }
    let (root, full) = root_and_path(hive, path);
    match root.open_subkey_with_flags(&full, access | KEY_WOW64_64KEY) {
        Ok(k) => Ok(Some(k)),
        Err(e) if not_found(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn create(hive: &Hive, path: &str) -> io::Result<RegKey> {
    if let Hive::User(name) = hive {
        return walk_user_key(name, path, KEY_READ | KEY_WRITE, true)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound));
    }
    let (root, full) = root_and_path(hive, path);
    root.create_subkey_with_flags(&full, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
        .map(|(k, _)| k)
}

/// Opens (or creates) a key in a user's hive one step at a time, refusing any step that is a registry link. The user
/// owns their hive and could link a key the agent writes to a place of the machine's; following no link keeps every
/// write inside that user's own hive.
fn walk_user_key(user: &str, path: &str, access: u32, create: bool) -> io::Result<Option<RegKey>> {
    let steps: Vec<&str> = path.split('\\').filter(|s| !s.is_empty()).collect();
    let mut key = match RegKey::predef(HKEY_USERS).open_subkey_with_flags(user, KEY_READ | if create { KEY_WRITE } else { 0 } | KEY_WOW64_64KEY) {
        Ok(k) => k,
        Err(e) if not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    for (i, step) in steps.iter().enumerate() {
        let last = i + 1 == steps.len();
        let perms = KEY_WOW64_64KEY | if last { access } else { KEY_READ | if create { KEY_WRITE } else { 0 } };
        let next = match key.open_subkey_with_options_flags(step, REG_OPTION_OPEN_LINK, perms) {
            Ok(k) => k,
            Err(e) if not_found(&e) && create => {
                key.create_subkey_with_options_flags(step, REG_OPTION_NON_VOLATILE, perms)?.0
            }
            Err(e) if not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        if next.get_raw_value("SymbolicLinkValue").is_ok_and(|v| v.vtype == REG_LINK) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("the key {step} is a registry link, which is not followed"),
            ));
        }
        key = next;
    }
    Ok(Some(key))
}

/// `DOMAIN\name` of a SID in text form.
pub(super) fn account_name(sid: &str) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
    let w = wide(sid);
    let mut psid: PSID = null_mut();
    // SAFETY: `psid` receives a LocalAlloc SID freed below.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut psid) } == 0 {
        return None;
    }
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: the buffers and their lengths are valid; `psid` is a valid SID.
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(psid) };
    if ok == 0 {
        return None;
    }
    let n = String::from_utf16_lossy(&name[..name_len as usize]);
    let d = String::from_utf16_lossy(&domain[..domain_len as usize]);
    Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
}

fn expand(text: &str) -> String {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let w = wide(text);
    let mut buf = vec![0u16; 1024];
    // SAFETY: the buffer and its length are valid.
    let n = unsafe { ExpandEnvironmentStringsW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return text.to_string();
    }
    String::from_utf16_lossy(&buf[..n.saturating_sub(1)])
}

/// Turns the backup and restore privileges on (or off again) for the agent's process: loading and unloading a hive
/// needs both.
fn hive_privileges(on: bool) -> io::Result<()> {
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token: HANDLE = null_mut();
    // SAFETY: plain calls with valid out pointers; the token handle is closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut result = Ok(());
        for name in ["SeRestorePrivilege", "SeBackupPrivilege"] {
            let w = wide(name);
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            if LookupPrivilegeValueW(null(), w.as_ptr(), &mut luid) == 0 {
                result = Err(io::Error::last_os_error());
                break;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: if on { SE_PRIVILEGE_ENABLED } else { 0 },
                }],
            };
            if AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut()) == 0 {
                result = Err(io::Error::last_os_error());
                break;
            }
            // AdjustTokenPrivileges "succeeds" without the privilege; the last error tells.
            let last = io::Error::last_os_error();
            if on && last.raw_os_error() == Some(1300) {
                result = Err(io::Error::other("the agent does not hold the backup and restore privileges"));
                break;
            }
        }
        CloseHandle(token);
        result
    }
}

impl System for Windows {
    fn reg_get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>> {
        let Some(key) = open(hive, path, KEY_READ)? else { return Ok(None) };
        match key.get_raw_value(name) {
            Ok(v) => Ok(Some(to_data(v))),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn reg_set(&self, hive: &Hive, path: &str, name: &str, data: &RegData) -> io::Result<()> {
        create(hive, path)?.set_raw_value(name, &from_data(data))
    }

    fn reg_delete(&self, hive: &Hive, path: &str, name: &str) -> io::Result<()> {
        let Some(key) = open(hive, path, KEY_READ | KEY_WRITE)? else { return Ok(()) };
        match key.delete_value(name) {
            Err(e) if not_found(&e) => Ok(()),
            r => r,
        }
    }

    fn reg_list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>> {
        let Some(key) = open(hive, path, KEY_READ)? else { return Ok(None) };
        let mut out = Vec::new();
        for v in key.enum_values() {
            let (name, value) = v?;
            out.push((name, to_data(value)));
        }
        Ok(Some(out))
    }

    fn reg_replace_values(&self, hive: &Hive, path: &str, values: &[(String, RegData)]) -> io::Result<()> {
        let key = create(hive, path)?;
        let names: Vec<String> = key.enum_values().filter_map(|v| v.ok().map(|(n, _)| n)).collect();
        for n in names {
            if !values.iter().any(|(v, _)| v.eq_ignore_ascii_case(&n)) {
                match key.delete_value(&n) {
                    Err(e) if !not_found(&e) => return Err(e),
                    _ => {}
                }
            }
        }
        for (n, d) in values {
            key.set_raw_value(n, &from_data(d))?;
        }
        Ok(())
    }

    fn reg_delete_key_if_empty(&self, hive: &Hive, path: &str) -> io::Result<()> {
        let Some(key) = open(hive, path, KEY_READ)? else { return Ok(()) };
        let info = key.query_info()?;
        drop(key);
        if info.sub_keys > 0 || info.values > 0 {
            return Ok(());
        }
        let result = match (hive, path.rsplit_once('\\')) {
            // In a user's hive the parent is opened the safe way and the key deleted from it.
            (Hive::User(_), Some((parent, last))) => match open(hive, parent, KEY_READ | KEY_WRITE)? {
                Some(p) => p.delete_subkey_with_flags(last, KEY_WOW64_64KEY),
                None => return Ok(()),
            },
            (Hive::User(_), None) => return Ok(()),
            (Hive::Machine, _) => {
                let (root, full) = root_and_path(hive, path);
                root.delete_subkey_with_flags(&full, KEY_WOW64_64KEY)
            }
        };
        match result {
            Err(e) if not_found(&e) => Ok(()),
            r => r,
        }
    }

    fn reg_subkeys(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<String>>> {
        let Some(key) = open(hive, path, KEY_READ)? else { return Ok(None) };
        Ok(Some(key.enum_keys().filter_map(Result::ok).collect()))
    }

    fn profiles(&self) -> io::Result<Vec<Profile>> {
        let list = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILE_LIST, KEY_READ | KEY_WOW64_64KEY)?;
        let mut out = Vec::new();
        for sid in list.enum_keys().filter_map(Result::ok) {
            if !super::sys::is_user_sid(&sid) {
                continue;
            }
            let folder: String = list
                .open_subkey_with_flags(&sid, KEY_READ | KEY_WOW64_64KEY)
                .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
                .unwrap_or_default();
            let folder_name = folder.rsplit('\\').next().unwrap_or("").to_string();
            if super::sys::is_jit_account(&folder_name) {
                continue;
            }
            let account = account_name(&sid).unwrap_or_else(|| if folder_name.is_empty() { sid.clone() } else { folder_name });
            if super::sys::is_jit_account(&account) {
                continue;
            }
            out.push(Profile { sid, account });
        }
        Ok(out)
    }

    fn hive_loaded(&self, sid: &str) -> bool {
        if let Some(base) = sid.strip_suffix(CLASSES_SUFFIX) {
            return super::sys::is_user_sid(base)
                && RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ).is_ok();
        }
        super::sys::is_user_sid(sid)
            && RegKey::predef(HKEY_USERS)
                .open_subkey_with_flags(format!(r"{sid}\Software"), KEY_READ)
                .is_ok()
    }

    fn is_admin(&self, sid: &str) -> bool {
        crate::platform::win::is_administrators_member(sid)
    }

    fn mount_default_hive(&self) -> io::Result<()> {
        use windows_sys::Win32::System::Registry::{RegLoadKeyW, RegUnLoadKeyW, HKEY_USERS as HKU};
        let users = RegKey::predef(HKEY_USERS);
        let default_dir: String = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(PROFILE_LIST, KEY_READ | KEY_WOW64_64KEY)?
            .get_value("Default")?;
        let file = format!(r"{}\NTUSER.DAT", expand(&default_dir));
        hive_privileges(true)?;
        let mount = wide(DEFAULT_MOUNT);
        // A mount left by an agent that stopped in the middle is unloaded first.
        if users.open_subkey_with_flags(DEFAULT_MOUNT, KEY_READ).is_ok() {
            // SAFETY: a fixed name under HKEY_USERS.
            unsafe { RegUnLoadKeyW(HKU, mount.as_ptr()) };
        }
        let file_w = wide(&file);
        // SAFETY: a fixed name under HKEY_USERS and a path that Windows checks.
        let r = unsafe { RegLoadKeyW(HKU, mount.as_ptr(), file_w.as_ptr()) };
        if r != ERROR_SUCCESS {
            let _ = hive_privileges(false);
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        Ok(())
    }

    fn unmount_default_hive(&self) -> io::Result<()> {
        use windows_sys::Win32::System::Registry::{RegUnLoadKeyW, HKEY_USERS as HKU};
        let mount = wide(DEFAULT_MOUNT);
        // SAFETY: a fixed name under HKEY_USERS; every key the engine opened under it is closed by now.
        let r = unsafe { RegUnLoadKeyW(HKU, mount.as_ptr()) };
        let _ = hive_privileges(false);
        if r != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        Ok(())
    }

    fn windows_build(&self) -> u32 {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ | KEY_WOW64_64KEY)
            .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"))
            .ok()
            .and_then(|b| b.trim().parse().ok())
            .unwrap_or(0)
    }

    fn joined(&self) -> bool {
        use windows_sys::Win32::NetworkManagement::NetManagement::{
            NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
        };
        let mut name = null_mut();
        let mut status = 0;
        // SAFETY: out pointers are valid; the buffer is freed with NetApiBufferFree.
        let domain = unsafe {
            let r = NetGetJoinInformation(null(), &mut name, &mut status);
            if !name.is_null() {
                NetApiBufferFree(name as *const c_void);
            }
            r == 0 && status == NetSetupDomainName
        };
        domain
            || RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(
                    r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo",
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .and_then(|k| k.query_info())
                .is_ok_and(|i| i.sub_keys > 0)
    }

    fn ad_joined(&self) -> bool {
        win2::ad_joined()
    }

    fn domain_controller(&self) -> bool {
        win2::domain_controller()
    }

    fn edition(&self) -> String {
        win2::edition()
    }

    fn boot_id(&self) -> i64 {
        win2::boot_id()
    }

    fn place_read(&self, place: &Place) -> io::Result<Option<Value>> {
        win2::place_read(place, &self.tmp)
    }

    fn place_write(&self, place: &Place, value: &Value) -> io::Result<bool> {
        // The never-managed lists hold here too, whatever the engine asks for (16.17), and so does the list of tasks (16.41).
        let refused = match place {
            Place::Service { name } => kajigger_common::configs::service_refused(name),
            Place::Feature { name } => kajigger_common::configs::feature_refused(name),
            Place::Task { path } if !kajigger_common::configs::background_task(path) => {
                Some("this scheduled task is never managed here".into())
            }
            _ => None,
        };
        if let Some(why) = refused {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        }
        win2::place_write(place, value, &self.tmp)
    }

    fn service_control(&self, name: &str, start: bool) -> io::Result<()> {
        if kajigger_common::configs::service_refused(name).is_some() && !name.eq_ignore_ascii_case("W32Time") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "this service is never managed here"));
        }
        win2::service_control(name, start)
    }

    fn time_resync(&self) -> io::Result<()> {
        win2::time_resync()
    }

    fn sntp_offset(&self, server: &str) -> io::Result<f64> {
        win2::sntp_offset(server)
    }

    fn power_caps(&self) -> PowerCaps {
        win2::power_caps()
    }

    fn power_scheme_exists(&self, guid: &str) -> bool {
        win2::power_scheme_exists(guid)
    }

    fn account(&self, rid: u32) -> io::Result<Option<Account>> {
        win2::account(rid)
    }

    fn name_taken(&self, name: &str) -> io::Result<bool> {
        win2::name_taken(name)
    }

    fn other_admins(&self) -> io::Result<usize> {
        win2::other_admins()
    }

    fn microsoft_accounts(&self) -> io::Result<Vec<String>> {
        win2::microsoft_accounts()
    }

    fn signed_in(&self) -> Vec<(u32, String)> {
        use crate::platform::win;
        let mut out: Vec<(u32, String)> = Vec::new();
        for s in win::user_sessions().into_iter().filter(|s| s.active) {
            let Ok(token) = win::user_token(s.id) else { continue };
            let Ok(sid) = win::token_user_sid(token.raw()) else { continue };
            if super::sys::is_user_sid(&sid) && !out.iter().any(|(_, x)| *x == sid) {
                out.push((s.id, sid));
            }
        }
        out
    }

    fn wlan_interfaces(&self) -> Result<Vec<String>, WlanError> {
        let api = wlan()?;
        let h = api.open()?;
        let mut list: *mut WlanInterfaceInfoList = null_mut();
        // SAFETY: a valid handle; the list is freed below.
        let r = unsafe { (api.enum_interfaces)(h.0, null(), &mut list) };
        if r != 0 {
            return Err(WlanError::Other(io::Error::from_raw_os_error(r as i32).to_string()));
        }
        if list.is_null() {
            return Err(WlanError::Other("Windows returned no list of adapters".to_string()));
        }
        let mut out = Vec::new();
        // SAFETY: the list is not null, and Windows returned `dwNumberOfItems` entries in it.
        unsafe {
            let n = (*list).count as usize;
            let first = std::ptr::addr_of!((*list).items) as *const WlanInterfaceInfo;
            for i in 0..n {
                out.push(guid_text(&(*first.add(i)).guid));
            }
            (api.free)(list as *const c_void);
        }
        Ok(out)
    }

    fn wlan_get(&self, interface: &str, profile: &str) -> io::Result<Option<String>> {
        let api = wlan().map_err(wlan_io)?;
        let h = api.open().map_err(wlan_io)?;
        let guid = parse_guid(interface).ok_or_else(|| io::Error::other("not an interface GUID"))?;
        let name = wide(profile);
        let mut xml: *mut u16 = null_mut();
        let mut flags: u32 = WLAN_PROFILE_GET_PLAINTEXT_KEY;
        let mut granted: u32 = 0;
        // SAFETY: valid handle, GUID, and name; the XML is freed below.
        let r = unsafe { (api.get_profile)(h.0, &guid, name.as_ptr(), null(), &mut xml, &mut flags, &mut granted) };
        if r == ERROR_NOT_FOUND {
            return Ok(None);
        }
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        // SAFETY: a NUL-terminated string from Windows; it holds the key in plain text, so it is overwritten before
        // it is freed.
        let text = unsafe {
            let mut len = 0usize;
            while *xml.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts_mut(xml, len);
            // Decoded into room for the longest result (3 bytes per unit), so the key is never left in a freed
            // buffer.
            let mut text = String::with_capacity(len * 3);
            for c in char::decode_utf16(slice.iter().copied()) {
                text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            slice.iter_mut().for_each(|u| std::ptr::write_volatile(u, 0));
            (api.free)(xml as *const c_void);
            text
        };
        Ok(Some(text))
    }

    fn wlan_set(&self, interface: &str, xml: &str) -> io::Result<()> {
        let api = wlan().map_err(wlan_io)?;
        let h = api.open().map_err(wlan_io)?;
        let guid = parse_guid(interface).ok_or_else(|| io::Error::other("not an interface GUID"))?;
        // Sized up front so the copy holding the key is never moved (and left behind) while it is built.
        let mut w: Vec<u16> = Vec::with_capacity(xml.len() + 1);
        w.extend(xml.encode_utf16());
        w.push(0);
        let mut reason: u32 = 0;
        // SAFETY: valid handle, GUID, and XML. Flags 0: an all-user profile; no custom security; overwrite.
        let r = unsafe { (api.set_profile)(h.0, &guid, 0, w.as_ptr(), null(), 1, null(), &mut reason) };
        // The copy holds the key.
        w.iter_mut().for_each(|u| unsafe { std::ptr::write_volatile(u, 0) });
        if r != 0 {
            return Err(io::Error::other(format!(
                "{} (reason code {reason})",
                io::Error::from_raw_os_error(r as i32)
            )));
        }
        Ok(())
    }

    fn wlan_delete(&self, interface: &str, profile: &str) -> io::Result<()> {
        let api = wlan().map_err(wlan_io)?;
        let h = api.open().map_err(wlan_io)?;
        let guid = parse_guid(interface).ok_or_else(|| io::Error::other("not an interface GUID"))?;
        let name = wide(profile);
        // SAFETY: valid handle, GUID, and name.
        let r = unsafe { (api.delete_profile)(h.0, &guid, name.as_ptr(), null()) };
        if r == 0 || r == ERROR_NOT_FOUND {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(r as i32))
        }
    }

    // Stage 3 (16.18 to 16.31): see win3.rs.

    fn domain_info(&self) -> super::sys::DomainInfo {
        win3::domain_info()
    }

    fn find_dc(&self, domain: &str, rediscover: bool) -> io::Result<Option<String>> {
        win3::find_dc(domain, rediscover)
    }

    fn dns_servers(&self) -> Vec<String> {
        win3::dns_servers()
    }

    fn computer_account_exists(
        &self,
        dc: &str,
        user: &str,
        password: &SecretText,
        name: &str,
    ) -> Result<bool, super::sys::NetError> {
        win3::computer_account_exists(dc, user, password, name)
    }

    fn join_domain(
        &self,
        domain: &str,
        dc: &str,
        ou: Option<&str>,
        user: &str,
        password: &SecretText,
        new_name: bool,
    ) -> Result<(), super::sys::NetError> {
        win3::join_domain(domain, dc, ou, user, password, new_name)
    }

    fn rename_in_domain(&self, name: &str, user: &str, password: &SecretText) -> Result<(), super::sys::NetError> {
        win3::rename_in_domain(name, user, password)
    }

    fn computer_names(&self) -> io::Result<(String, String)> {
        win3::computer_names()
    }

    fn set_computer_name(&self, name: &str) -> io::Result<()> {
        if !kajigger_common::configs::computer_name_ok(name) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a valid computer name"));
        }
        win3::set_computer_name(name)
    }

    fn name_inputs(&self) -> io::Result<(String, String)> {
        win3::name_inputs()
    }

    fn local_user(&self, name: &str) -> io::Result<Option<super::sys::LocalUser>> {
        win3::local_user(name)
    }

    fn create_user(&self, name: &str, password: &SecretText) -> io::Result<String> {
        refuse_jit(name)?;
        win3::create_user(name, password)
    }

    fn set_password(&self, name: &str, password: &SecretText) -> io::Result<()> {
        refuse_jit(name)?;
        win3::set_password(name, password)
    }

    fn enable_user(&self, name: &str) -> io::Result<()> {
        refuse_jit(name)?;
        win3::enable_user(name)
    }

    fn resolve(&self, name: &str) -> io::Result<Option<String>> {
        win3::resolve(name)
    }

    fn account_of(&self, sid: &str) -> Option<String> {
        account_name(sid)
    }

    fn local_group(&self, sid: &str) -> io::Result<Option<String>> {
        win3::local_group(sid)
    }

    fn group_members(&self, group_sid: &str) -> io::Result<Vec<String>> {
        win3::group_members(group_sid)
    }

    fn group_add(&self, group_sid: &str, member_sid: &str) -> io::Result<()> {
        win3::group_change(group_sid, member_sid, true)
    }

    fn group_remove(&self, group_sid: &str, member_sid: &str) -> io::Result<()> {
        // The built-in Administrator never leaves Administrators here, whatever the engine asks (16.21).
        if group_sid == "S-1-5-32-544" && member_sid.starts_with("S-1-5-21-") && member_sid.ends_with("-500") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the built-in Administrator is never removed"));
        }
        win3::group_change(group_sid, member_sid, false)
    }

    fn local_enabled(&self, sid: &str) -> Option<bool> {
        win3::local_enabled(sid)
    }

    fn cert_has(&self, store: kajigger_common::configs::CertStore, thumbprint: &str) -> io::Result<bool> {
        win3::cert_has(store, thumbprint)
    }

    fn cert_add(&self, store: kajigger_common::configs::CertStore, der: &[u8], name: Option<&str>) -> io::Result<bool> {
        win3::cert_add(store, der, name)
    }

    fn cert_delete(&self, store: kajigger_common::configs::CertStore, thumbprint: &str) -> io::Result<()> {
        win3::cert_delete(store, thumbprint)
    }

    fn firewall_running(&self) -> bool {
        win3::service_running("mpssvc")
    }

    fn firewall_rules(&self, group: &str) -> io::Result<Vec<Value>> {
        win3::firewall_rules(group)
    }

    fn firewall_apply(&self, set: &[Value], remove: &[String]) -> io::Result<Vec<(String, String)>> {
        win3::firewall_apply(set, remove)
    }

    fn firewall_switch(&self, rules: &[(String, bool)]) -> io::Result<Switched> {
        win3::firewall_switch(rules)
    }

    fn firewall_profiles(&self) -> io::Result<Vec<FirewallProfile>> {
        win3::firewall_profiles()
    }

    fn firewall_profiles_set(&self, set: &[(NetworkProfile, Value)]) -> io::Result<Vec<(NetworkProfile, String)>> {
        win3::firewall_profiles_set(set)
    }

    fn other_firewalls(&self) -> Vec<String> {
        win3::other_firewalls()
    }

    fn vpn_read(&self, name: &str) -> io::Result<Option<Value>> {
        win3::vpn_read(name)
    }

    fn vpn_write(&self, spec: &Value, psk: Option<&SecretText>, create: bool) -> io::Result<()> {
        win3::vpn_write(spec, psk, create)
    }

    fn vpn_remove(&self, name: &str) -> io::Result<()> {
        win3::vpn_remove(name)
    }

    fn machine_client_cert(&self) -> bool {
        win3::machine_client_cert()
    }

    fn spooler_running(&self) -> bool {
        win3::service_running("Spooler")
    }

    fn shared_printers(&self) -> io::Result<Vec<String>> {
        win3::shared_printers()
    }

    fn shared_printer_add(&self, path: &str) -> io::Result<Option<String>> {
        win3::shared_printer_add(path)
    }

    fn shared_printer_remove(&self, path: &str) -> io::Result<()> {
        win3::shared_printer_remove(path)
    }

    fn tcp_printer_read(&self, name: &str) -> io::Result<Option<Value>> {
        win3::tcp_printer_read(name)
    }

    fn tcp_printer_write(&self, spec: &Value) -> io::Result<()> {
        win3::tcp_printer_write(spec)
    }

    fn tcp_printer_remove(&self, name: &str, port: &str) -> io::Result<()> {
        win3::tcp_printer_remove(name, port)
    }

    fn onedrive_installed(&self) -> bool {
        win3::onedrive_installed()
    }

    fn user_sessions(&self) -> usize {
        crate::platform::win::user_sessions().len()
    }
}

/// The JIT module's accounts are never touched by configurations (16.20).
fn refuse_jit(name: &str) -> io::Result<()> {
    if name.to_ascii_lowercase().starts_with(&kajigger_common::configs::JIT_PREFIX.to_ascii_lowercase()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "accounts of the JIT module are never managed here"));
    }
    Ok(())
}

// --------------------------------------------------------------------------------------------------------- WLAN API

const WLAN_PROFILE_GET_PLAINTEXT_KEY: u32 = 4;

#[repr(C)]
struct WlanInterfaceInfo {
    guid: GUID,
    description: [u16; 256],
    state: i32,
}

#[repr(C)]
struct WlanInterfaceInfoList {
    count: u32,
    index: u32,
    items: [WlanInterfaceInfo; 1],
}

type OpenHandle = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type CloseWlan = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type EnumInterfaces = unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WlanInterfaceInfoList) -> u32;
type GetProfile =
    unsafe extern "system" fn(HANDLE, *const GUID, *const u16, *const c_void, *mut *mut u16, *mut u32, *mut u32) -> u32;
type SetProfile =
    unsafe extern "system" fn(HANDLE, *const GUID, u32, *const u16, *const u16, i32, *const c_void, *mut u32) -> u32;
type DeleteProfile = unsafe extern "system" fn(HANDLE, *const GUID, *const u16, *const c_void) -> u32;
type FreeMemory = unsafe extern "system" fn(*const c_void);

struct Wlan {
    open_handle: OpenHandle,
    close: CloseWlan,
    enum_interfaces: EnumInterfaces,
    get_profile: GetProfile,
    set_profile: SetProfile,
    delete_profile: DeleteProfile,
    free: FreeMemory,
}

struct WlanHandle<'a>(HANDLE, &'a Wlan);

impl Drop for WlanHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: a handle WlanOpenHandle returned.
        unsafe { (self.1.close)(self.0, null()) };
    }
}

impl Wlan {
    fn open(&self) -> Result<WlanHandle<'_>, WlanError> {
        let mut version = 0u32;
        let mut h: HANDLE = null_mut();
        // SAFETY: valid out pointers; client version 2 (Vista and later).
        let r = unsafe { (self.open_handle)(2, null(), &mut version, &mut h) };
        match r {
            0 => Ok(WlanHandle(h, self)),
            ERROR_SERVICE_NOT_ACTIVE => Err(WlanError::ServiceNotRunning),
            r => Err(WlanError::Other(io::Error::from_raw_os_error(r as i32).to_string())),
        }
    }
}

// SAFETY: plain function pointers into a DLL that stays loaded for the life of the process.
unsafe impl Send for Wlan {}
unsafe impl Sync for Wlan {}

fn wlan() -> Result<&'static Wlan, WlanError> {
    static API: OnceLock<Option<Wlan>> = OnceLock::new();
    API.get_or_init(|| {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
        let name = wide("wlanapi.dll");
        // SAFETY: loaded from System32 only and never freed; each symbol is transmuted to its documented signature.
        unsafe {
            let module = LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if module.is_null() {
                return None;
            }
            macro_rules! sym {
                ($name:literal) => {
                    std::mem::transmute(GetProcAddress(module, concat!($name, "\0").as_ptr())?)
                };
            }
            Some(Wlan {
                open_handle: sym!("WlanOpenHandle"),
                close: sym!("WlanCloseHandle"),
                enum_interfaces: sym!("WlanEnumInterfaces"),
                get_profile: sym!("WlanGetProfile"),
                set_profile: sym!("WlanSetProfile"),
                delete_profile: sym!("WlanDeleteProfile"),
                free: sym!("WlanFreeMemory"),
            })
        }
    })
    .as_ref()
    .ok_or(WlanError::NotInstalled)
}

fn wlan_io(e: WlanError) -> io::Error {
    match e {
        WlanError::ServiceNotRunning => io::Error::other("the WLAN AutoConfig service is not running"),
        WlanError::NotInstalled => io::Error::other("Windows has no Wi-Fi support installed"),
        WlanError::Other(t) => io::Error::other(t),
    }
}

fn guid_text(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6],
        g.data4[7]
    )
}

fn parse_guid(s: &str) -> Option<GUID> {
    let s = s.trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 || parts[0].len() != 8 || parts[1].len() != 4 || parts[2].len() != 4 || parts[3].len() != 4 || parts[4].len() != 12 {
        return None;
    }
    let tail = format!("{}{}", parts[3], parts[4]);
    let mut data4 = [0u8; 8];
    for (i, b) in data4.iter_mut().enumerate() {
        *b = u8::from_str_radix(tail.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(GUID {
        data1: u32::from_str_radix(parts[0], 16).ok()?,
        data2: u16::from_str_radix(parts[1], 16).ok()?,
        data3: u16::from_str_radix(parts[2], 16).ok()?,
        data4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_round_trip() {
        let text = "{0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}";
        assert_eq!(guid_text(&parse_guid(text).unwrap()), text);
        assert!(parse_guid("{nope}").is_none());
    }

    #[test]
    fn registry_data_round_trips() {
        for d in [
            RegData::Dword(7),
            RegData::Sz("héllo".into()),
            RegData::Raw { ty: 3, hex: "00ff10".into() },
        ] {
            assert_eq!(to_data(from_data(&d)), d);
        }
    }

    #[test]
    fn reading_is_harmless_on_this_machine() {
        // Reads only: the build number, the join state, the profile list.
        let w = Windows { tmp: std::env::temp_dir() };
        assert!(w.windows_build() > 0);
        let _ = w.joined();
        assert!(w.profiles().is_ok());
    }

    #[test]
    fn user_keys_are_walked_without_following_links() {
        // Reads only: opens a key that exists in every loaded user hive, one step at a time.
        let w = Windows { tmp: std::env::temp_dir() };
        for p in w.profiles().unwrap_or_default() {
            if w.hive_loaded(&p.sid) {
                let key = open(&Hive::User(p.sid.clone()), r"Software\Microsoft\Windows\CurrentVersion", KEY_READ);
                assert!(matches!(key, Ok(Some(_))), "{}: {:?}", p.sid, key.err());
            }
        }
    }
}
