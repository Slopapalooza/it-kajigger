//! The provider (`ICredentialProvider`) and its class factory.
//!
//! It offers its one tile only in the credential-dialog scenario (`CPUS_CREDUI`) and only when its own process is
//! `%SystemRoot%\System32\consent.exe`; every other scenario and host is refused with `E_NOTIMPL` (gate review H4).
//! That check decides presentation only: the broker verifies the process behind the pipe itself (section 11.1).
//! Nothing here starts a thread, a timer, or a pipe call: that waits for the user's selection (H1). The tile never
//! asks to be the default, except for an automatic continuation the broker offered after the user's own Yes (U2).

use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;

use windows::core::{implement, ComObject, IUnknown, Interface, Ref, Result, BOOL, GUID, HSTRING};
use windows::Win32::Foundation::{CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::{
    ICredentialProvider, ICredentialProviderCredential, ICredentialProviderEvents, ICredentialProvider_Impl, SHStrDupW,
    CPUS_CREDUI, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
    CREDENTIAL_PROVIDER_NO_DEFAULT, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
};

use crate::credential::{Credential, ProviderEvents};
use crate::fields::{descriptor, FIELD_COUNT};
use crate::{guard, ObjectCount, LOCKS};

#[derive(Default)]
struct State {
    offered: bool,
    events: ProviderEvents,
    credential: Option<ComObject<Credential>>,
}

#[implement(ICredentialProvider)]
pub struct Provider {
    _count: ObjectCount,
    state: RefCell<State>,
}

impl Provider {
    pub fn new() -> Provider {
        Provider {
            _count: ObjectCount::new(),
            state: RefCell::new(State {
                events: Rc::new(RefCell::new(None)),
                ..Default::default()
            }),
        }
    }

    /// The tile, created on first use, or `None` when this scenario shows none.
    fn credential(&self) -> Option<ComObject<Credential>> {
        let mut st = self.state.borrow_mut();
        if !st.offered {
            return None;
        }
        if let Some(c) = &st.credential {
            return Some(c.clone());
        }
        let c = ComObject::new(Credential::new(st.events.clone()));
        st.credential = Some(c.clone());
        Some(c)
    }
}

impl Default for Provider {
    fn default() -> Self {
        Provider::new()
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        // Runs inside COM's `Release`: a panic must not unwind into the prompt (security review F6).
        let state = &mut self.state;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(c) = state.get_mut().credential.take() {
                c.shutdown();
            }
        }));
    }
}

/// Whether this process is `%SystemRoot%\System32\consent.exe`. Read from the process itself; presentation only.
fn host_is_consent() -> bool {
    #[cfg(feature = "test-seam")]
    if crate::seam::any_host_allowed() {
        return true;
    }
    use windows::core::PWSTR;
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows::Win32::System::Threading::{GetCurrentProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    let mut root = [0u16; 260];
    // SAFETY: valid buffer.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut root)) } as usize;
    if n == 0 || n >= root.len() {
        return false;
    }
    let expected = format!(
        r"{}\{}",
        String::from_utf16_lossy(&root[..n]).trim_end_matches('\\'),
        kajigger_jit_common::consts::CONSENT_EXE_REL
    );
    let mut image = [0u16; 1024];
    let mut len = image.len() as u32;
    // SAFETY: the pseudo-handle of this process; valid buffer and length.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            GetCurrentProcess(),
            PROCESS_NAME_WIN32,
            PWSTR(image.as_mut_ptr()),
            &mut len,
        )
    };
    if ok.is_err() || len as usize >= image.len() {
        return false;
    }
    String::from_utf16_lossy(&image[..len as usize]).to_lowercase() == expected.to_lowercase()
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _flags: u32) -> Result<()> {
        guard(|| {
            if cpus != CPUS_CREDUI || !host_is_consent() {
                return Err(E_NOTIMPL.into());
            }
            self.state.borrow_mut().offered = true;
            Ok(())
        })
    }

    /// After Windows rejects a credential it hands it back here, with what the person typed when it was theirs. The
    /// provider never copies, keeps, unpacks or changes it, and answers `E_NOTIMPL` (D5, contract N1): the password
    /// option keeps its retry state. The broker recognizes a rejected release from the new instance's `hello`.
    fn SetSerialization(&self, _pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        guard(|| {
            *self.state.borrow().events.borrow_mut() = pcpe.cloned().map(|e| (e, ctx));
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            self.state.borrow().events.borrow_mut().take();
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        guard(|| Ok(FIELD_COUNT))
    }

    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            let (cpft, guid, label) = descriptor(i).ok_or(E_INVALIDARG)?;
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
            let c = self.credential();
            let auto = c.as_ref().is_some_and(|c| c.claim_auto_default());
            // SAFETY: the caller's out parameters, checked for null.
            unsafe {
                *pdwcount = u32::from(c.is_some());
                *pdwdefault = if auto { 0 } else { CREDENTIAL_PROVIDER_NO_DEFAULT };
                *pbauto = BOOL::from(auto);
            }
            Ok(())
        })
    }

    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            if i != 0 {
                return Err(E_INVALIDARG.into());
            }
            self.credential()
                .map(|c| c.to_interface::<ICredentialProviderCredential>())
                .ok_or_else(|| E_INVALIDARG.into())
        })
    }
}

#[implement(IClassFactory)]
pub struct Factory {
    _count: ObjectCount,
}

impl Factory {
    pub fn new() -> Factory {
        Factory {
            _count: ObjectCount::new(),
        }
    }
}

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
            let p: ICredentialProvider = Provider::new().into();
            // SAFETY: valid IID and out pointer from the caller.
            unsafe { p.query(riid, ppv) }.ok()
        })
    }

    fn LockServer(&self, lock: BOOL) -> Result<()> {
        guard(|| {
            if lock.as_bool() {
                LOCKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            } else {
                LOCKS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        })
    }
}
