//! The provider (`ICredentialProvider`, `ICredentialProviderSetUserArray`) and its class factory.
//!
//! Accepts only `CPUS_CREDUI`; every other scenario (sign-in, unlock, password change) gets `E_NOTIMPL`, so the
//! sign-in and lock screens never show this tile. Offers its tile only when its own process is
//! `%SystemRoot%\System32\consent.exe` (J6), unless the lab switch `OfferEverywhere` is set for P2. That self-check is
//! a courtesy: the broker decides from kernel facts on its side of the pipe.

use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;

use serde_json::json;
use windows::core::{implement, ComObject, IUnknown, Interface, Ref, Result, BOOL, GUID, HSTRING};
use windows::Win32::Foundation::{CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::UI::Shell::{
    ICredentialProvider, ICredentialProviderCredential, ICredentialProviderEvents, ICredentialProviderSetUserArray,
    ICredentialProviderSetUserArray_Impl, ICredentialProviderUserArray, ICredentialProvider_Impl, SHStrDupW,
    CPFG_CREDENTIAL_PROVIDER_LABEL, CPFG_CREDENTIAL_PROVIDER_LOGO, CPFT_LARGE_TEXT, CPFT_SMALL_TEXT,
    CPFT_SUBMIT_BUTTON, CPFT_TILE_IMAGE, CPUS_CHANGE_PASSWORD, CPUS_CREDUI, CPUS_LOGON, CPUS_PLAP,
    CPUS_UNLOCK_WORKSTATION, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
    CREDENTIAL_PROVIDER_FIELD_TYPE, CREDENTIAL_PROVIDER_NO_DEFAULT, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
};

use crate::credential::{Credential, FID_LABEL, FID_LOGO, FID_STATUS, FID_SUBMIT, FID_TITLE, FIELD_COUNT};
use crate::proto::CONFIG_KEY;
use crate::{enter, facts, guard, log, switches, verify};

/// A DWORD switch under `HKLM\SOFTWARE\ITKJ-NativeUacProto`, or `default` when it is not set.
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

/// A string switch under `HKLM\SOFTWARE\ITKJ-NativeUacProto`, or `None` when it is not set or empty.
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

/// True when this process's main image is `%SystemRoot%\System32\consent.exe`.
fn host_is_consent() -> bool {
    // SAFETY: pseudo-handle of this process.
    facts::image_path(unsafe { GetCurrentProcess() })
        .map(|p| p.eq_ignore_ascii_case(&verify::consent_path()))
        .unwrap_or(false)
}

type ProviderEvents = Rc<RefCell<Option<(ICredentialProviderEvents, usize)>>>;

#[derive(Default)]
struct State {
    events: ProviderEvents,
    credential: Option<ComObject<Credential>>,
}

#[implement(ICredentialProvider, ICredentialProviderSetUserArray)]
pub struct Provider {
    state: RefCell<State>,
}

impl Drop for Provider {
    fn drop(&mut self) {
        if let Some(c) = self.state.borrow_mut().credential.take() {
            c.stop();
        }
    }
}

impl Provider_Impl {
    fn credential(&self) -> Option<ComObject<Credential>> {
        self.state.borrow().credential.clone()
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, dwflags: u32) -> Result<()> {
        guard(|| {
            enter("SetUsageScenario")?;
            let consent = host_is_consent();
            let accepted = cpus == CPUS_CREDUI && (consent || switches().offer_everywhere);
            if switches().trace {
                log::tile(
                    "SetUsageScenario",
                    json!({ "scenario": scenario_name(cpus), "flags": format!("0x{dwflags:x}"), "host_is_consent": consent, "accepted": accepted, "host": facts::this_process() }),
                );
            }
            if !accepted {
                return Err(E_NOTIMPL.into());
            }
            // No broker contact here (U3): the tile only talks to the broker once the user selects it.
            let events = self.state.borrow().events.clone();
            self.state.borrow_mut().credential = Some(Credential::new(events));
            Ok(())
        })
    }

    fn SetSerialization(&self, pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        guard(|| {
            enter("SetSerialization")?;
            if switches().trace {
                // SAFETY: the caller's structure, read during this call (sizes only, never contents).
                let d = (!pcpcs.is_null()).then(|| unsafe { ((*pcpcs).ulAuthenticationPackage, (*pcpcs).cbSerialization) });
                log::tile("SetSerialization", json!({ "package_and_size": d }));
            }
            Ok(())
        })
    }

    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        guard(|| {
            enter("Provider.Advise")?;
            *self.state.borrow().events.borrow_mut() = pcpe.cloned().map(|e| (e, ctx));
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            enter("Provider.UnAdvise")?;
            self.state.borrow().events.borrow_mut().take();
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        guard(|| {
            enter("GetFieldDescriptorCount")?;
            Ok(FIELD_COUNT)
        })
    }

    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            enter("GetFieldDescriptorAt")?;
            let (cpft, guid, label): (CREDENTIAL_PROVIDER_FIELD_TYPE, GUID, &str) = match i {
                FID_LOGO => (CPFT_TILE_IMAGE, CPFG_CREDENTIAL_PROVIDER_LOGO, "ITKJ Admin Access"),
                FID_LABEL => (CPFT_SMALL_TEXT, CPFG_CREDENTIAL_PROVIDER_LABEL, "Request access from IT"),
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
            enter("GetCredentialCount")?;
            if pdwcount.is_null() || pdwdefault.is_null() || pbauto.is_null() {
                return Err(E_POINTER.into());
            }
            let c = self.credential();
            // Only with the AutoSubmit lab switch and after approval: ask to be the default with auto-submit
            // (continuation without a click is measured, never built: U2).
            let auto = c.as_ref().map(|c| c.auto_ready()).unwrap_or(false);
            // SAFETY: the caller's out parameters, checked for null.
            unsafe {
                *pdwcount = u32::from(c.is_some());
                *pdwdefault = if auto { 0 } else { CREDENTIAL_PROVIDER_NO_DEFAULT };
                *pbauto = BOOL(i32::from(auto));
            }
            if auto {
                log::tile("GetCredentialCount", json!({ "default": 0, "auto_submit": true }));
            }
            Ok(())
        })
    }

    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            enter("GetCredentialAt")?;
            if i != 0 {
                return Err(E_INVALIDARG.into());
            }
            self.credential()
                .map(|c| c.to_interface::<ICredentialProviderCredential>())
                .ok_or_else(|| E_INVALIDARG.into())
        })
    }
}

impl ICredentialProviderSetUserArray_Impl for Provider_Impl {
    fn SetUserArray(&self, users: Ref<'_, ICredentialProviderUserArray>) -> Result<()> {
        guard(|| {
            enter("SetUserArray")?;
            if switches().trace {
                // SAFETY: the caller's user array, used during this call.
                let n = users.as_ref().map(|u| unsafe { u.GetCount() }.unwrap_or(0));
                log::tile("SetUserArray", json!({ "count": n }));
            }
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
            enter("CreateInstance")?;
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
