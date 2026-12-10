//! The provider (`ICredentialProvider`, `ICredentialProviderSetUserArray`) and its class factory.
//!
//! The provider offers one tile of its own (see `credential.rs`) in two LogonUI scenarios:
//!
//! - `CPUS_LOGON`: the sign-in screen, and on Windows 10 and 11 also the lock screen with the default policy. When
//!   LogonUI runs in a session that belongs to one of the module's temporary accounts, that session is locked: the
//!   tile then asks the broker to unlock it (the broker checks the lease and the technician) instead of creating a
//!   new account. The module hides its accounts from the user list, so Windows offers no tile of its own for them.
//! - `CPUS_UNLOCK_WORKSTATION` (used when a policy such as "Interactive logon: Don't display last signed-in" is
//!   set): only when the locked user is one of the module's temporary accounts.
//!
//! Every other scenario, including credential dialogs (`CPUS_CREDUI`) and password change, is refused with
//! `E_NOTIMPL` (design 12.3), and the provider shows nothing in remote sessions, where the temporary account may not
//! sign in anyway.

use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::atomic::Ordering;

use kajigger_jit_common::logon::Surface;
use windows::core::{implement, ComObject, IUnknown, Interface, Ref, Result, BOOL, GUID, HSTRING, PWSTR};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, PROPERTYKEY,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Shell::{
    ICredentialProvider, ICredentialProviderCredential, ICredentialProviderEvents, ICredentialProviderSetUserArray,
    ICredentialProviderSetUserArray_Impl, ICredentialProviderUserArray, ICredentialProvider_Impl, SHStrDupW,
    CPFG_CREDENTIAL_PROVIDER_LABEL, CPFT_COMMAND_LINK, CPFT_LARGE_TEXT, CPFT_SMALL_TEXT, CPFT_TILE_IMAGE, CPUS_LOGON,
    CPUS_UNLOCK_WORKSTATION, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
    CREDENTIAL_PROVIDER_NO_DEFAULT, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

use crate::credential::Credential;
use crate::fields::{self, Kind, FIELD_COUNT};
use crate::tile::{is_temp_account_name, plan};
use crate::{guard, ObjectCount, LOCKS};

/// `PKEY_Identity_UserName` (propkey.h).
const PKEY_IDENTITY_USER_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xc4322503_78ca_49c6_9acc_a68e2afd7b6b),
    pid: 100,
};

#[derive(Default)]
struct State {
    surface: Option<Surface>,
    /// Unlock: the locked user's name when it is a temporary account.
    unlock_user: Option<String>,
    events: Option<(ICredentialProviderEvents, usize)>,
    credential: Option<ComObject<Credential>>,
}

#[implement(ICredentialProvider, ICredentialProviderSetUserArray)]
pub struct Provider {
    _count: ObjectCount,
    state: RefCell<State>,
}

impl Provider {
    pub fn new() -> Provider {
        Provider {
            _count: ObjectCount::new(),
            state: RefCell::new(State::default()),
        }
    }

    /// The credential, created on first use, or `None` when this scenario shows no tile.
    fn credential(&self) -> Option<ComObject<Credential>> {
        let mut st = self.state.borrow_mut();
        if let Some(c) = &st.credential {
            return Some(c.clone());
        }
        let surface = st.surface?;
        if remote_session() {
            return None;
        }
        let mut session_id = u32::MAX;
        // SAFETY: valid out pointer for this process's own session.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) }.ok()?;
        let session_owner = match surface {
            Surface::Logon => session_user(session_id),
            Surface::Unlock => None,
        };
        let plan = plan(surface, session_owner.as_deref(), st.unlock_user.as_deref())?;
        let cred = ComObject::new(Credential::new(
            plan.ask,
            session_id,
            plan.expected_user,
            plan.unlock_logon,
        ));
        cred.set_provider_events(st.events.clone());
        st.credential = Some(cred.clone());
        Some(cred)
    }
}

impl Default for Provider {
    fn default() -> Self {
        Provider::new()
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let cred = self.state.get_mut().credential.take();
        if let Some(c) = cred {
            c.shutdown();
        }
    }
}

/// Whether LogonUI runs in a Remote Desktop session.
fn remote_session() -> bool {
    #[cfg(feature = "test-seam")]
    if crate::transport::seam::remote_session_allowed() {
        return false;
    }
    // SAFETY: no arguments.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

/// The user name part of `DOMAIN\name` or `name`.
fn bare_name(s: &str) -> &str {
    s.rsplit('\\').next().unwrap_or(s)
}

/// Reads a CoTaskMem string and frees it.
fn take_pwstr(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` is a NUL-terminated string LogonUI allocated for us.
    let s = unsafe { p.to_string() }.ok();
    // SAFETY: we own it now.
    unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
    s
}

/// The user name of a session, without the domain; `None` when nobody is signed in to it.
fn session_user(session_id: u32) -> Option<String> {
    let mut buf = PWSTR::null();
    let mut len = 0u32;
    // SAFETY: valid out pointers; the buffer is freed with WTSFreeMemory below.
    unsafe { WTSQuerySessionInformationW(None, session_id, WTSUserName, &mut buf, &mut len) }.ok()?;
    if buf.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string from WTS, read before it is freed.
    let name = unsafe { buf.to_string() }.ok();
    // SAFETY: frees the buffer WTSQuerySessionInformationW allocated.
    unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
    name.filter(|n| !n.is_empty())
}

/// The first user in `users` that is one of the module's temporary accounts.
fn temp_user(users: &ICredentialProviderUserArray) -> Option<String> {
    // SAFETY: LogonUI's user array, used on its thread during the call.
    let count = unsafe { users.GetCount() }.ok()?.min(64);
    for i in 0..count {
        // SAFETY: as above, index within the count.
        let Ok(user) = (unsafe { users.GetAt(i) }) else {
            continue;
        };
        // SAFETY: as above.
        let Some(name) = take_pwstr(unsafe { user.GetStringValue(&PKEY_IDENTITY_USER_NAME) }.unwrap_or_default())
        else {
            continue;
        };
        let name = bare_name(&name).to_string();
        if !is_temp_account_name(&name) {
            continue;
        }
        // SAFETY: as above.
        let Some(sid) = take_pwstr(unsafe { user.GetSid() }.unwrap_or_default()) else {
            continue;
        };
        if sid.starts_with("S-1-5-21-") && sid.len() < 200 {
            return Some(name);
        }
    }
    None
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _dwflags: u32) -> Result<()> {
        guard(|| {
            let surface = match cpus {
                CPUS_LOGON => Surface::Logon,
                CPUS_UNLOCK_WORKSTATION => Surface::Unlock,
                // CPUS_CREDUI would hand the credential to an arbitrary application; CPUS_CHANGE_PASSWORD and
                // anything newer are not supported either (design 12.3).
                _ => return Err(E_NOTIMPL.into()),
            };
            let mut st = self.state.borrow_mut();
            if st.surface.is_some() && st.surface != Some(surface) {
                return Err(E_INVALIDARG.into());
            }
            st.surface = Some(surface);
            Ok(())
        })
    }

    fn SetSerialization(&self, _: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, upadvisecontext: usize) -> Result<()> {
        guard(|| {
            let ev = pcpe.cloned().map(|e| (e, upadvisecontext));
            let cred = {
                let mut st = self.state.borrow_mut();
                st.events = ev.clone();
                st.credential.clone()
            };
            if let Some(c) = cred {
                c.set_provider_events(ev);
            }
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            let cred = {
                let mut st = self.state.borrow_mut();
                st.events = None;
                st.credential.clone()
            };
            if let Some(c) = cred {
                c.set_provider_events(None);
            }
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(FIELD_COUNT)
    }

    fn GetFieldDescriptorAt(&self, dwindex: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            let kind = fields::kind(dwindex).ok_or(E_INVALIDARG)?;
            let (cpft, guid) = match kind {
                // No CPFG_CREDENTIAL_PROVIDER_LOGO: on a tile of its own the image is the large tile picture (the QR
                // code), not a sign-in option icon.
                Kind::Logo => (CPFT_TILE_IMAGE, GUID::zeroed()),
                Kind::Label => (CPFT_SMALL_TEXT, CPFG_CREDENTIAL_PROVIDER_LABEL),
                Kind::Large => (CPFT_LARGE_TEXT, GUID::zeroed()),
                Kind::Small => (CPFT_SMALL_TEXT, GUID::zeroed()),
                Kind::Link => (CPFT_COMMAND_LINK, GUID::zeroed()),
            };
            // SAFETY: copies a valid string into CoTaskMem memory; LogonUI frees it with the descriptor.
            let label = unsafe { SHStrDupW(&HSTRING::from(fields::label(dwindex))) }?;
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
                    dwFieldID: dwindex,
                    cpft,
                    pszLabel: label,
                    guidFieldType: guid,
                })
            };
            Ok(d)
        })
    }

    fn GetCredentialCount(
        &self,
        pdwcount: *mut u32,
        pdwdefault: *mut u32,
        pbautologonwithdefault: *mut BOOL,
    ) -> Result<()> {
        guard(|| {
            if pdwcount.is_null() || pdwdefault.is_null() || pbautologonwithdefault.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: LogonUI's out parameters, checked for null. The tile is never the default and never signs in
            // by itself unless an approved credential is waiting.
            unsafe {
                *pdwcount = 0;
                *pdwdefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
                *pbautologonwithdefault = BOOL(0);
            }
            if let Some(c) = self.credential() {
                let ready = c.autologon_ready();
                // SAFETY: as above.
                unsafe {
                    *pdwcount = 1;
                    if ready {
                        *pdwdefault = 0;
                        *pbautologonwithdefault = BOOL(1);
                    }
                }
            }
            Ok(())
        })
    }

    fn GetCredentialAt(&self, dwindex: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            if dwindex != 0 {
                return Err(E_INVALIDARG.into());
            }
            let c = self.state.borrow().credential.clone().ok_or(E_INVALIDARG)?;
            Ok(c.to_interface::<ICredentialProviderCredential>())
        })
    }
}

impl ICredentialProviderSetUserArray_Impl for Provider_Impl {
    fn SetUserArray(&self, users: Ref<'_, ICredentialProviderUserArray>) -> Result<()> {
        guard(|| {
            let found = users.as_ref().and_then(temp_user);
            let mut st = self.state.borrow_mut();
            if st.credential.is_none() {
                st.unlock_user = found;
            }
            Ok(())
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
    fn CreateInstance(
        &self,
        punkouter: Ref<'_, IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> Result<()> {
        guard(|| {
            if ppvobject.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked for null.
            unsafe { *ppvobject = std::ptr::null_mut() };
            if punkouter.is_some() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let p: ICredentialProvider = Provider::new().into();
            // SAFETY: valid IID and out pointer from the caller.
            unsafe { p.query(riid, ppvobject) }.ok()
        })
    }

    fn LockServer(&self, flock: BOOL) -> Result<()> {
        if flock.as_bool() {
            LOCKS.fetch_add(1, Ordering::SeqCst);
        } else {
            LOCKS.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}
