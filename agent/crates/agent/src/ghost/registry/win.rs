//! The real registry, through the Registry API (advapi32) and `NtQueryKey` for a key's real location.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    FILETIME, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::PSID;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT,
    HKEY_CURRENT_CONFIG, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE,
    REG_CREATED_NEW_KEY, REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK,
};

use super::{Access, Hive, KeyInfo, RawValue, RegError, Root, View, REG_LINK};
use crate::ghost::winutil::{sid_to_account, wide};

const DELETE: u32 = 0x0001_0000;
const KEY_NAME_INFORMATION: u32 = 3;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQueryKey(key: HKEY, class: u32, info: *mut c_void, length: u32, result_length: *mut u32) -> i32;
}

/// The device's registry.
pub struct Native;

/// An open key, closed on drop.
pub struct Key {
    h: HKEY,
    /// `KEY_WOW64_64KEY` or `KEY_WOW64_32KEY`: subkeys open in the same view.
    view: u32,
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegOpenKeyExW/RegCreateKeyExW and is closed once.
        unsafe { RegCloseKey(self.h) };
    }
}

fn err(rc: u32) -> RegError {
    match rc {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => RegError::NotFound,
        ERROR_ACCESS_DENIED => RegError::Denied,
        other => RegError::Other(std::io::Error::from_raw_os_error(other as i32).to_string()),
    }
}

fn rights(access: Access) -> u32 {
    match access {
        Access::Read => KEY_READ,
        Access::Write => KEY_READ | KEY_WRITE,
        Access::Delete => KEY_READ | KEY_WRITE | DELETE,
    }
}

fn view_flag(view: View) -> u32 {
    match view {
        View::Native => KEY_WOW64_64KEY,
        View::Wow32 => KEY_WOW64_32KEY,
    }
}

fn open_raw(parent: HKEY, path: &str, options: u32, access: u32) -> Result<HKEY, RegError> {
    let w = wide(path);
    let mut h: HKEY = null_mut();
    // SAFETY: `w` is NUL-terminated and outlives the call; `h` receives the new handle.
    let rc = unsafe { RegOpenKeyExW(parent, w.as_ptr(), options, access, &mut h) };
    if rc != ERROR_SUCCESS {
        return Err(err(rc));
    }
    Ok(h)
}

fn predefined(root: Root) -> HKEY {
    match root {
        Root::Hklm => HKEY_LOCAL_MACHINE,
        Root::Hku => HKEY_USERS,
        Root::Hkcr => HKEY_CLASSES_ROOT,
        Root::Hkcc => HKEY_CURRENT_CONFIG,
    }
}

impl Hive for Native {
    type Key = Key;

    fn open(&self, root: Root, view: View, path: &str, access: Access) -> Result<Key, RegError> {
        let flag = view_flag(view);
        // An empty path opens a handle of its own to the root, which NtQueryKey can name.
        let h = open_raw(predefined(root), path, 0, rights(access) | flag)?;
        Ok(Key { h, view: flag })
    }

    fn open_child(&self, parent: &Key, name: &str, access: Access) -> Result<Key, RegError> {
        let h = open_raw(parent.h, name, REG_OPTION_OPEN_LINK, rights(access) | parent.view)?;
        Ok(Key { h, view: parent.view })
    }

    fn real_path(&self, key: &Key) -> Result<String, RegError> {
        let mut buffer: Vec<u32> = vec![0; 1024];
        for _ in 0..4 {
            let mut needed = 0u32;
            // SAFETY: the buffer is `len * 4` bytes, aligned for KEY_NAME_INFORMATION (a u32 length, then UTF-16).
            let status = unsafe {
                NtQueryKey(
                    key.h,
                    KEY_NAME_INFORMATION,
                    buffer.as_mut_ptr() as *mut c_void,
                    (buffer.len() * 4) as u32,
                    &mut needed,
                )
            };
            if status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL {
                buffer = vec![0; (needed as usize).div_ceil(4) + 1];
                continue;
            }
            if status < 0 {
                return Err(RegError::Other(format!("NtQueryKey failed with status 0x{:08x}", status as u32)));
            }
            let bytes = buffer[0] as usize;
            // SAFETY: the name follows the length; `bytes` is within the buffer NtQueryKey filled.
            let name = unsafe {
                std::slice::from_raw_parts((buffer.as_ptr() as *const u8).add(4) as *const u16, bytes / 2)
            };
            return Ok(String::from_utf16_lossy(name));
        }
        Err(RegError::Other("the key's name kept growing".into()))
    }

    fn info(&self, key: &Key) -> Result<KeyInfo, RegError> {
        let (mut subkeys, mut values) = (0u32, 0u32);
        let mut written = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: every out pointer is valid or null where Windows allows null.
        let rc = unsafe {
            RegQueryInfoKeyW(
                key.h,
                null_mut(),
                null_mut(),
                null(),
                &mut subkeys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut written,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        Ok(KeyInfo {
            subkeys,
            values,
            stamp: (u64::from(written.dwHighDateTime) << 32) | u64::from(written.dwLowDateTime),
        })
    }

    fn subkey_names(&self, key: &Key) -> Result<Vec<String>, RegError> {
        let mut out = Vec::new();
        // Key names are at most 255 characters.
        let mut name = [0u16; 512];
        let mut index = 0u32;
        loop {
            let mut len = name.len() as u32;
            // SAFETY: `name` holds `len` characters; the class and time are not asked for.
            let rc = unsafe {
                RegEnumKeyExW(
                    key.h,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match rc {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..len as usize])),
                ERROR_NO_MORE_ITEMS => return Ok(out),
                // A key that is changing under the enumeration: what was listed so far stands.
                ERROR_MORE_DATA => {}
                other if out.is_empty() => return Err(err(other)),
                _ => return Ok(out),
            }
            index += 1;
        }
    }

    fn values(&self, key: &Key) -> Result<Vec<RawValue>, RegError> {
        let mut out = Vec::new();
        let mut name: Vec<u16> = vec![0; 16384];
        let mut data: Vec<u8> = vec![0; 4096];
        let mut index = 0u32;
        let mut retries = 0;
        loop {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: the buffers hold `name_len` characters and `data_len` bytes.
            let rc = unsafe {
                RegEnumValueW(
                    key.h,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    out.push(RawValue {
                        name: String::from_utf16_lossy(&name[..name_len as usize]),
                        ty,
                        data: data[..data_len as usize].to_vec(),
                    });
                    index += 1;
                    retries = 0;
                }
                ERROR_NO_MORE_ITEMS => return Ok(out),
                ERROR_MORE_DATA if retries < 4 => {
                    // The data (or, rarely, the name) did not fit: grow and read the same value again.
                    let grow = (data_len as usize).max(data.len() * 2).min(64 << 20);
                    data.resize(grow, 0);
                    retries += 1;
                }
                other if out.is_empty() => return Err(err(other)),
                _ => return Ok(out),
            }
        }
    }

    fn value(&self, key: &Key, name: &str) -> Result<Option<RawValue>, RegError> {
        let w = wide(name);
        let mut data: Vec<u8> = vec![0; 4096];
        for _ in 0..4 {
            let mut ty = 0u32;
            let mut len = data.len() as u32;
            // SAFETY: `w` is NUL-terminated; `data` holds `len` bytes.
            let rc = unsafe { RegQueryValueExW(key.h, w.as_ptr(), null(), &mut ty, data.as_mut_ptr(), &mut len) };
            match rc {
                ERROR_SUCCESS => {
                    data.truncate(len as usize);
                    return Ok(Some(RawValue {
                        name: name.to_string(),
                        ty,
                        data,
                    }));
                }
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => data.resize((len as usize).max(data.len() * 2).min(64 << 20), 0),
                other => return Err(err(other)),
            }
        }
        Err(RegError::Other("the value kept growing while it was read".into()))
    }

    fn is_link(&self, key: &Key) -> bool {
        matches!(self.value(key, "SymbolicLinkValue"), Ok(Some(v)) if v.ty == REG_LINK)
    }

    fn set_value(&self, key: &Key, name: &str, ty: u32, data: &[u8]) -> Result<(), RegError> {
        let w = wide(name);
        // SAFETY: `w` is NUL-terminated; `data` is `data.len()` bytes.
        let rc = unsafe { RegSetValueExW(key.h, w.as_ptr(), 0, ty, data.as_ptr(), data.len() as u32) };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        Ok(())
    }

    fn delete_value(&self, key: &Key, name: &str) -> Result<(), RegError> {
        let w = wide(name);
        // SAFETY: `w` is NUL-terminated.
        let rc = unsafe { RegDeleteValueW(key.h, w.as_ptr()) };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        Ok(())
    }

    fn create_child(&self, parent: &Key, name: &str) -> Result<bool, RegError> {
        let w = wide(name);
        let mut h: HKEY = null_mut();
        let mut disposition = 0u32;
        // SAFETY: `w` is NUL-terminated; no class or security attributes; `h` is closed below.
        let rc = unsafe {
            RegCreateKeyExW(
                parent.h,
                w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | parent.view,
                null(),
                &mut h,
                &mut disposition,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        // SAFETY: `h` was just opened.
        unsafe { RegCloseKey(h) };
        Ok(disposition == REG_CREATED_NEW_KEY)
    }

    fn delete_tree(&self, parent: &Key, name: &str) -> Result<(), RegError> {
        // The key itself, not what a link would lead to; its contents first, then the empty key in the same view.
        let child = self.open_child(parent, name, Access::Delete)?;
        // SAFETY: a null subkey name deletes the key's subkeys and values, not the key.
        let rc = unsafe { RegDeleteTreeW(child.h, null()) };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        drop(child);
        let w = wide(name);
        // SAFETY: `w` is NUL-terminated.
        let rc = unsafe { RegDeleteKeyExW(parent.h, w.as_ptr(), parent.view, 0) };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        Ok(())
    }

    fn account_name(&self, sid: &str) -> Option<String> {
        let w = wide(sid);
        let mut psid: PSID = null_mut();
        // SAFETY: on success `psid` must be freed with LocalFree.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut psid) } == 0 {
            return None;
        }
        let name = sid_to_account(psid);
        // SAFETY: `psid` came from ConvertStringSidToSidW.
        unsafe { LocalFree(psid as _) };
        (!name.is_empty() && !name.starts_with("S-1-")).then_some(name)
    }

    fn signed_in_sids(&self) -> Vec<String> {
        crate::platform::user_sessions()
            .into_iter()
            .filter_map(|s| {
                let token = crate::platform::win::user_token(s.id).ok()?;
                crate::platform::win::token_user_sid(token.raw()).ok()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    //! Reads of this computer's registry. Nothing here writes: changes are tested against the in-memory registry,
    //! and on a test device with the ignored test below.
    use super::super::*;
    use super::*;

    #[test]
    fn reads_a_key_every_windows_has() {
        let h = Native;
        let key = h
            .open(Root::Hklm, View::Native, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", Access::Read)
            .unwrap();
        assert_eq!(
            h.real_path(&key).unwrap().to_ascii_uppercase(),
            r"\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION"
        );
        let v = h.value(&key, "CurrentBuild").unwrap().expect("CurrentBuild");
        assert_eq!(v.ty, REG_SZ);
        assert!(text_of(&v.data).parse::<u32>().unwrap() > 10000);
        assert!(h.values(&key).unwrap().iter().any(|v| v.name == "ProductName"));
        assert!(h.info(&key).unwrap().values > 5);
        assert_eq!(h.value(&key, "NoSuchValueHere").unwrap(), None);
        let root = h.open(Root::Hklm, View::Native, "", Access::Read).unwrap();
        assert_eq!(h.real_path(&root).unwrap().to_ascii_uppercase(), r"\REGISTRY\MACHINE");
        let names = h.subkey_names(&root).unwrap();
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("SOFTWARE")));
    }

    #[test]
    fn links_and_views_resolve_to_where_the_key_really_is() {
        let h = Native;
        let ccs = h.open(Root::Hklm, View::Native, r"SYSTEM\CurrentControlSet", Access::Read).unwrap();
        let real = h.real_path(&ccs).unwrap().to_ascii_uppercase();
        assert!(real.starts_with(r"\REGISTRY\MACHINE\SYSTEM\CONTROLSET"), "{real}");
        // Opened without following, CurrentControlSet is the link itself.
        let system = h.open(Root::Hklm, View::Native, "SYSTEM", Access::Read).unwrap();
        let link = h.open_child(&system, "CurrentControlSet", Access::Read).unwrap();
        assert!(h.is_link(&link));
        assert!(!h.is_link(&ccs));
        let wow = h.open(Root::Hklm, View::Wow32, r"SOFTWARE\Microsoft", Access::Read).unwrap();
        assert!(h.real_path(&wow).unwrap().to_ascii_uppercase().contains(r"\WOW6432NODE\"));
        // HKCR merges the machine's classes with the user's own (`<SID>_Classes`) when the user has the key.
        let classes = h.open(Root::Hkcr, View::Native, ".txt", Access::Read);
        if let Ok(k) = classes {
            let real = h.real_path(&k).unwrap().to_ascii_uppercase();
            assert!(real.ends_with(r"CLASSES\.TXT"), "{real}");
        }
    }

    #[test]
    fn the_secret_hives_are_refused_without_being_opened() {
        let call = |path: &str| {
            list(
                &Native,
                &json!({ "root": "HKLM", "path": path }),
            )
        };
        for path in ["SAM", r"SAM\SAM\Domains", "security", r"SECURITY\Policy\Secrets"] {
            let o = call(path);
            assert_eq!(o.status, kajigger_common::protocol::GhostStatus::Refused, "{path}");
        }
        let root = call("");
        assert_eq!(root.status, kajigger_common::protocol::GhostStatus::Ok);
        let subkeys = root.result["subkeys"].as_array().unwrap();
        let sam = subkeys.iter().find(|s| s["name"] == "SAM").expect("SAM is listed");
        assert_eq!(sam["blocked"], true);
    }

    #[test]
    fn hku_lists_loaded_profiles_with_names() {
        let o = list(&Native, &json!({ "root": "HKU" }));
        assert_eq!(o.status, kajigger_common::protocol::GhostStatus::Ok);
        let subkeys = o.result["subkeys"].as_array().unwrap();
        let system = subkeys.iter().find(|s| s["name"] == "S-1-5-18").expect("LocalSystem's hive");
        assert!(system["user"].as_str().unwrap_or_default().contains("SYSTEM"), "{system}");
    }

    /// Run on a test device only (`cargo test -p kajigger-agent -- --ignored real_hive`), as an administrator: it
    /// creates and deletes `HKLM\SOFTWARE\ITKJ Ghost Shell test`.
    #[test]
    #[ignore]
    fn real_hive_changes_round_trip() {
        use kajigger_common::protocol::GhostStatus;
        let h = Native;
        let call = |op: &str, params: Value, expect: Value| GhostCall {
            request_id: "r".into(),
            workspace_id: 1,
            generation: 1,
            operation: op.into(),
            op_id: Some("op".into()),
            check_only: false,
            params,
            expect,
        };
        let base = json!({ "root": "HKLM", "path": "SOFTWARE" });
        let o = create_key(&h, &call("registry.create_key", json!({ "root": "HKLM", "path": "SOFTWARE", "name": "ITKJ Ghost Shell test" }), json!({ "exists": false })));
        assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
        let key = json!({ "root": "HKLM", "path": r"SOFTWARE\ITKJ Ghost Shell test" });
        let mut p = key.clone();
        p["name"] = json!("Level");
        p["type"] = json!("REG_DWORD");
        p["data"] = json!(7);
        let o = set_value(&h, &call("registry.set_value", p, json!({ "exists": false })));
        assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
        let listed = list(&h, &key);
        assert_eq!(listed.result["values"][0]["data"], 7);
        let o = delete_key(&h, &call("registry.delete_key", key.clone(), json!({ "subkeys": 0, "values": 1 })));
        assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
        let undo = &o.result["undo"];
        let o = restore_key(&h, &call("registry.restore_key", undo["params"].clone(), undo["expect"].clone()));
        assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
        assert_eq!(list(&h, &key).result["values"][0]["data"], 7);
        let o = delete_key(&h, &call("registry.delete_key", key, json!({ "subkeys": 0, "values": 1 })));
        assert_eq!(o.status, GhostStatus::Ok, "{o:?}");
        let _ = base;
    }
}
