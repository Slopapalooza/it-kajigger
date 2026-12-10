//! The provider (`ICredentialProvider`, `ICredentialProviderSetUserArray`) and its class factory.
//!
//! Accepts only `CPUS_CREDUI`; every other scenario (sign-in, unlock, password change) gets `E_NOTIMPL`, so the
//! sign-in and lock screens never show this tile. Each call that tells the provider something about its caller is
//! logged as evidence.

use std::cell::RefCell;
use std::ffi::c_void;
use std::time::Duration;

use serde_json::{json, Value};
use windows::core::{implement, IUnknown, Interface, Ref, Result, BOOL, GUID, HSTRING, PWSTR};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, PROPERTYKEY,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
use windows::Win32::UI::Shell::{
    ICredentialProvider, ICredentialProviderCredential, ICredentialProviderCredential2, ICredentialProviderEvents,
    ICredentialProviderSetUserArray, ICredentialProviderSetUserArray_Impl, ICredentialProviderUserArray,
    ICredentialProvider_Impl, SHStrDupW, CPFG_CREDENTIAL_PROVIDER_LABEL, CPFG_CREDENTIAL_PROVIDER_LOGO,
    CPFT_LARGE_TEXT, CPFT_SMALL_TEXT, CPFT_SUBMIT_BUTTON, CPFT_TILE_IMAGE, CPUS_CHANGE_PASSWORD, CPUS_CREDUI,
    CPUS_LOGON, CPUS_PLAP, CPUS_UNLOCK_WORKSTATION, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR, CREDENTIAL_PROVIDER_FIELD_TYPE, CREDENTIAL_PROVIDER_NO_DEFAULT,
    CREDENTIAL_PROVIDER_USAGE_SCENARIO,
};

use crate::credential::{
    Credential, UserCredential, FID_LABEL, FID_LOGO, FID_STATUS, FID_SUBMIT, FID_TITLE, FIELD_COUNT,
};
use crate::proto::{exchange, CONFIG_KEY};
use crate::{facts, guard, log};

/// `PKEY_Identity_UserName` and `PKEY_Identity_QualifiedUserName` (propkey.h).
const PKEY_USER_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xc4322503_78ca_49c6_9acc_a68e2afd7b6b),
    pid: 100,
};
const PKEY_QUALIFIED_USER_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xda520e51_f4e9_4739_ac82_02e0a95c9030),
    pid: 100,
};

/// A DWORD switch under `HKLM\SOFTWARE\ITKJ-UacTilePoc`, or `default` when it is not set.
pub fn switch(name: &str, default: u32) -> u32 {
    let mut v = 0u32;
    let mut len = 4u32;
    // SAFETY: valid strings and a 4-byte out buffer.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(CONFIG_KEY),
            &HSTRING::from(name),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut u32 as *mut c_void),
            Some(&mut len),
        )
    };
    if r.is_ok() {
        v
    } else {
        default
    }
}

/// A string switch under `HKLM\SOFTWARE\ITKJ-UacTilePoc`, or `None` when it is not set or empty.
pub fn switch_str(name: &str) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: valid strings and a buffer of `len` bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(CONFIG_KEY),
            &HSTRING::from(name),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut len),
        )
    };
    if r.is_err() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]);
    Some(s).filter(|s| !s.is_empty())
}

pub fn scenario_name(cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO) -> &'static str {
    match cpus {
        CPUS_LOGON => "CPUS_LOGON",
        CPUS_UNLOCK_WORKSTATION => "CPUS_UNLOCK_WORKSTATION",
        CPUS_CHANGE_PASSWORD => "CPUS_CHANGE_PASSWORD",
        CPUS_CREDUI => "CPUS_CREDUI",
        CPUS_PLAP => "CPUS_PLAP",
        _ => "other",
    }
}

/// Names of the `CREDUIWIN_*` flags set in `flags` (wincred.h).
pub fn creduiwin_flags(flags: u32) -> Vec<String> {
    const NAMES: [(u32, &str); 13] = [
        (0x1, "CREDUIWIN_GENERIC"),
        (0x2, "CREDUIWIN_CHECKBOX"),
        (0x10, "CREDUIWIN_AUTHPACKAGE_ONLY"),
        (0x20, "CREDUIWIN_IN_CRED_ONLY"),
        (0x100, "CREDUIWIN_ENUMERATE_ADMINS"),
        (0x200, "CREDUIWIN_ENUMERATE_CURRENT_USER"),
        (0x1000, "CREDUIWIN_SECURE_PROMPT"),
        (0x2000, "CREDUIWIN_PREPROMPTING"),
        (0x40000, "CREDUIWIN_IGNORE_CLOUDAUTHORITY_NAME"),
        (0x1000_0000, "CREDUIWIN_PACK_32_WOW"),
        (0x2000_0000, "0x20000000"),
        (0x4000_0000, "0x40000000"),
        (0x8000_0000, "CREDUIWIN_DOWNLEVEL_HELLO_AS_SMART_CARD"),
    ];
    let mut out: Vec<String> = NAMES
        .iter()
        .filter(|(b, _)| flags & b != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let known: u32 = NAMES.iter().map(|(b, _)| b).sum();
    if flags & !known != 0 {
        out.push(format!("other bits 0x{:x}", flags & !known));
    }
    out
}

#[derive(Default)]
struct State {
    scenario: Option<CREDENTIAL_PROVIDER_USAGE_SCENARIO>,
    events: Option<(ICredentialProviderEvents, usize)>,
    credential: Option<ICredentialProviderCredential>,
}

#[implement(ICredentialProvider, ICredentialProviderSetUserArray)]
pub struct Provider {
    state: RefCell<State>,
}

fn take_pwstr(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string the caller allocated for us.
    let s = unsafe { p.to_string() }.ok();
    // SAFETY: we own it now.
    unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
    s
}

/// Summarizes an input serialization without copying its secret part. A packed `KERB_INTERACTIVE_UNLOCK_LOGON` (the
/// usual Negotiate/Kerberos layout) has its domain and user name read; any password is reported by length only.
fn summarize_serialization(s: &CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Value {
    let mut v = json!({
        "auth_package": s.ulAuthenticationPackage,
        "provider_clsid": format!("{{{:?}}}", s.clsidCredentialProvider).to_ascii_lowercase(),
        "size": s.cbSerialization,
    });
    if s.rgbSerialization.is_null() || s.cbSerialization < 64 || s.cbSerialization > 64 * 1024 {
        return v;
    }
    // SAFETY: the caller's buffer of `cbSerialization` bytes, read only during this call.
    let b = unsafe { std::slice::from_raw_parts(s.rgbSerialization, s.cbSerialization as usize) };
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or_default()) as usize;
    let text = |at: usize| -> Option<String> {
        let (len, off) = (u16_at(at), u64_at(at + 8));
        if len % 2 != 0 || off.checked_add(len)? > b.len() {
            return None;
        }
        let w: Vec<u16> = b[off..off + len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&w))
    };
    // x64 packed layout: MessageType u32 @0, LogonDomainName @8, UserName @24, Password @40 (UNICODE_STRING: u16
    // Length, u16 MaximumLength, 4 bytes padding, u64 offset), LogonId @56.
    let message_type = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    v["kerb_message_type"] = message_type.into();
    v["domain"] = text(8).into();
    v["user"] = text(24).into();
    v["password_length_bytes"] = u16_at(40).into();
    v
}

impl Provider_Impl {
    fn credential(&self) -> Option<ICredentialProviderCredential> {
        self.state.borrow().credential.clone()
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, dwflags: u32) -> Result<()> {
        guard(|| {
            let accepted = cpus == CPUS_CREDUI;
            log::tile(
                "SetUsageScenario",
                json!({
                    "scenario": scenario_name(cpus),
                    "scenario_value": cpus.0,
                    "flags": format!("0x{dwflags:x}"),
                    "flag_names": creduiwin_flags(dwflags),
                    "accepted": accepted,
                    "host": facts::this_process(),
                }),
            );
            if !accepted {
                return Err(E_NOTIMPL.into());
            }
            let mut st = self.state.borrow_mut();
            st.scenario = Some(cpus);
            // Tell the stub broker a dialog with the tile opened; its verdict on this host is shown on the tile.
            let hello = json!({ "event": "hello", "claimed": facts::this_process(), "flags": dwflags });
            let verdict = exchange(hello, Duration::from_millis(3000));
            log::tile("hello_answer", json!({ "answer": log::outcome(&verdict) }));
            // Question 2 variant: the tile as a sign-in option of one account instead of a tile of its own.
            st.credential = Some(match switch_str("AttachToUserSid") {
                Some(sid) => {
                    let c2: ICredentialProviderCredential2 = UserCredential::new(&verdict, sid).into();
                    (*c2).clone()
                }
                None => Credential::new(&verdict).into(),
            });
            Ok(())
        })
    }

    fn SetSerialization(&self, pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        guard(|| {
            let detail = if pcpcs.is_null() {
                json!({ "serialization": null })
            } else {
                // SAFETY: the caller's structure, read during this call.
                json!({ "serialization": summarize_serialization(unsafe { &*pcpcs }) })
            };
            log::tile("SetSerialization", detail);
            // Accepted and ignored: the tile never pre-fills or returns anything.
            Ok(())
        })
    }

    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        guard(|| {
            self.state.borrow_mut().events = pcpe.cloned().map(|e| (e, ctx));
            log::tile("Provider.Advise", json!({}));
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            self.state.borrow_mut().events = None;
            log::tile("Provider.UnAdvise", json!({}));
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(FIELD_COUNT)
    }

    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            let (cpft, guid, label): (CREDENTIAL_PROVIDER_FIELD_TYPE, GUID, &str) = match i {
                FID_LOGO => (CPFT_TILE_IMAGE, CPFG_CREDENTIAL_PROVIDER_LOGO, "ITKJ Admin Access"),
                FID_LABEL => (
                    CPFT_SMALL_TEXT,
                    CPFG_CREDENTIAL_PROVIDER_LABEL,
                    "Request access from IT",
                ),
                FID_TITLE => (CPFT_LARGE_TEXT, GUID::zeroed(), "Request access from IT"),
                FID_STATUS => (CPFT_SMALL_TEXT, GUID::zeroed(), "Status"),
                FID_SUBMIT => (CPFT_SUBMIT_BUTTON, GUID::zeroed(), "Submit"),
                _ => return Err(E_INVALIDARG.into()),
            };
            // SAFETY: copies a valid string into CoTaskMem memory; the caller frees it with the descriptor.
            let label = unsafe { SHStrDupW(&HSTRING::from(label)) }?;
            // SAFETY: plain allocation, checked for null.
            let d = unsafe { CoTaskMemAlloc(std::mem::size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>()) }
                as *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR;
            if d.is_null() {
                // SAFETY: frees the label allocated above.
                unsafe { CoTaskMemFree(Some(label.0 as *const c_void)) };
                return Err(E_OUTOFMEMORY.into());
            }
            // SAFETY: `d` points at enough fresh memory for one descriptor.
            unsafe {
                d.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                    dwFieldID: i,
                    cpft,
                    pszLabel: label,
                    guidFieldType: guid,
                })
            };
            Ok(d)
        })
    }

    fn GetCredentialCount(&self, pdwcount: *mut u32, pdwdefault: *mut u32, pbauto: *mut BOOL) -> Result<()> {
        guard(|| {
            if pdwcount.is_null() || pdwdefault.is_null() || pbauto.is_null() {
                return Err(E_POINTER.into());
            }
            let have = self.credential().is_some();
            // Question 2: ask to be the default tile when the switch is on. Never ask for auto-submit.
            let prefer_default = have && switch("PreferDefault", 0) != 0;
            // SAFETY: the caller's out parameters, checked for null.
            unsafe {
                *pdwcount = u32::from(have);
                *pdwdefault = if prefer_default {
                    0
                } else {
                    CREDENTIAL_PROVIDER_NO_DEFAULT
                };
                *pbauto = BOOL(0);
            }
            log::tile(
                "GetCredentialCount",
                json!({ "count": u32::from(have), "asked_default": prefer_default }),
            );
            Ok(())
        })
    }

    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            if i != 0 {
                return Err(E_INVALIDARG.into());
            }
            self.credential().ok_or_else(|| E_INVALIDARG.into())
        })
    }
}

impl ICredentialProviderSetUserArray_Impl for Provider_Impl {
    fn SetUserArray(&self, users: Ref<'_, ICredentialProviderUserArray>) -> Result<()> {
        guard(|| {
            let mut list = Vec::new();
            if let Some(users) = users.as_ref() {
                // SAFETY: the caller's user array, used during this call.
                let count = unsafe { users.GetCount() }.unwrap_or(0).min(64);
                for i in 0..count {
                    // SAFETY: as above, index within the count.
                    let Ok(u) = (unsafe { users.GetAt(i) }) else { continue };
                    // SAFETY: as above.
                    unsafe {
                        list.push(json!({
                            "user": take_pwstr(u.GetStringValue(&PKEY_USER_NAME).unwrap_or_default()),
                            "qualified": take_pwstr(u.GetStringValue(&PKEY_QUALIFIED_USER_NAME).unwrap_or_default()),
                            "sid": take_pwstr(u.GetSid().unwrap_or_default()),
                            "provider": u.GetProviderID().ok().map(|g| format!("{{{g:?}}}").to_ascii_lowercase()),
                        }));
                    }
                }
            }
            log::tile("SetUserArray", json!({ "users": list }));
            Ok(())
        })
    }
}

#[implement(IClassFactory)]
pub struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(&self, outer: Ref<'_, IUnknown>, riid: *const GUID, ppv: *mut *mut c_void) -> Result<()> {
        guard(|| {
            if ppv.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked for null.
            unsafe { *ppv = std::ptr::null_mut() };
            if outer.is_some() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let p: ICredentialProvider = Provider {
                state: RefCell::new(State::default()),
            }
            .into();
            // SAFETY: valid IID and out pointer from the caller.
            unsafe { p.query(riid, ppv) }.ok()
        })
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}
