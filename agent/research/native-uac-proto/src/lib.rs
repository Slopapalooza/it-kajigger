//! Research only, never shipped: the native UAC route's prototype (plan `docs/plans/jit-design-v2.md` S2.5, report
//! `docs/research/native-uac-prototype.md`).
//!
//! The provider accepts only the credential-dialog scenario (`CPUS_CREDUI`) and offers its tile only when its host is
//! `%SystemRoot%\System32\consent.exe` (lab switch `OfferEverywhere` lifts that so the broker's own check can be tested
//! against other hosts). It does nothing until the user selects the tile (U3). Then it talks to the stub broker over
//! `\\.\pipe\itkj-native-uac-proto`, shows the broker's status as it changes, and at the user's "Yes" either sends the
//! request or, once the broker has approved, packs the temporary administrator's credential the broker releases and
//! returns it to Windows. The credential exists only in the reply to `release` and in the packed serialization.
//!
//! Its CLSID is its own (`CLSID` below), separate from the JIT module's provider and from the proof of concept's.

pub mod proto;

#[cfg(windows)]
pub mod facts;
#[cfg(windows)]
pub mod log;
#[cfg(windows)]
pub mod verify;

#[cfg(windows)]
mod bitmap;
#[cfg(windows)]
mod credential;
#[cfg(windows)]
pub mod pack;
#[cfg(windows)]
mod provider;

/// The prototype's CLSID, also written by `scripts/install.ps1`.
pub const CLSID_STR: &str = "{4f205f72-bc2e-402f-ac5f-cc013e33a5ec}";

#[cfg(windows)]
pub const CLSID: windows::core::GUID = windows::core::GUID::from_u128(0x4f205f72_bc2e_402f_ac5f_cc013e33a5ec);

/// Lab switches under `HKLM\SOFTWARE\ITKJ-NativeUacProto`, read once per host process (consent.exe is a new process
/// for every prompt).
#[cfg(windows)]
pub struct Switches {
    /// Name of one COM method that fails with `E_FAIL` (P0: the provider forced to fail in each method).
    pub fail_method: Option<String>,
    /// 1: offer the tile in every `CPUS_CREDUI` host, not only in consent.exe (P2: the broker's check alone decides).
    pub offer_everywhere: bool,
    /// 1: after approval raise `CredentialsChanged` and ask to be the default with auto-submit (measured, not built).
    pub auto_submit: bool,
    /// 0: `KERB_INTERACTIVE_UNLOCK_LOGON`, message type 0, password not protected (the SDK sample's CredUI case;
    /// rejected by the sign-in in consent.exe). 1: `CredPackAuthenticationBufferW`. 2: as 0 with the password wrapped
    /// by `CredProtectW` (rejected too). 3 (default): message type 2 (`KerbInteractiveLogon`), plain. 4: as 3, wrapped.
    pub pack_mode: u32,
    /// 1: log every COM method call (off for P0 timing runs).
    pub trace: bool,
    /// "attempt:nonce" of another attempt: on submit the tile first asks the broker to release that attempt (P2
    /// negative cases: stale instance, other prompt, other host). Anything it receives is wiped unused.
    pub probe_attempt: Option<String>,
}

#[cfg(windows)]
pub fn switches() -> &'static Switches {
    static S: std::sync::OnceLock<Switches> = std::sync::OnceLock::new();
    S.get_or_init(|| Switches {
        fail_method: provider::switch_str("FailMethod"),
        offer_everywhere: provider::switch("OfferEverywhere", 0) != 0,
        auto_submit: provider::switch("AutoSubmit", 0) != 0,
        pack_mode: provider::switch("PackMode", 3),
        trace: provider::switch("Trace", 1) != 0,
        probe_attempt: provider::switch_str("ProbeAttempt"),
    })
}

/// Entry check for every COM method: logs the call when tracing, and fails it when the `FailMethod` switch names it.
#[cfg(windows)]
pub(crate) fn enter(method: &str) -> windows::core::Result<()> {
    let s = switches();
    if s.trace {
        log::tile("call", serde_json::json!({ "method": method }));
    }
    if s.fail_method.as_deref() == Some(method) {
        if s.trace {
            log::tile("forced_failure", serde_json::json!({ "method": method }));
        }
        return Err(windows::Win32::Foundation::E_FAIL.into());
    }
    Ok(())
}

/// Runs a COM method body, turning a panic into `E_UNEXPECTED` instead of unwinding into the host process.
#[cfg(windows)]
fn guard<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(windows::Win32::Foundation::E_UNEXPECTED.into()),
    }
}

/// Overwrites a string's bytes before it is dropped (best effort; the prototype's only secret is the password).
pub fn wipe(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    unsafe { s.as_bytes_mut() }.fill(0);
    s.clear();
}

/// Keeps this DLL loaded until its host exits. Worker threads and timers must never run code from an unloaded module.
#[cfg(windows)]
fn pin_module() {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::LibraryLoader::{
        GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
    };
    static PINNED: std::sync::Once = std::sync::Once::new();
    PINNED.call_once(|| {
        let mut m = HMODULE::default();
        // SAFETY: any address inside this module identifies it; the out pointer is valid.
        let _ = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                PCWSTR(pin_module as *const u16),
                &mut m,
            )
        };
    });
}

#[cfg(windows)]
pub use exports::{DllCanUnloadNow, DllGetClassObject};

#[cfg(windows)]
mod exports {
    use std::ffi::c_void;

    use windows::core::{IUnknown, Interface, GUID, HRESULT};
    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_POINTER, S_FALSE, S_OK};

    use crate::provider::Factory;
    use crate::{enter, guard, pin_module, CLSID};

    /// Standard COM export: hands out the class factory for this DLL's one class.
    ///
    /// # Safety
    /// Called by COM with valid pointers (each is checked for null).
    #[no_mangle]
    pub unsafe extern "system" fn DllGetClassObject(
        rclsid: *const GUID,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        let r = guard(|| {
            if ppv.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked for null.
            unsafe { *ppv = std::ptr::null_mut() };
            if rclsid.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked for null.
            if unsafe { *rclsid } != CLSID {
                return Err(CLASS_E_CLASSNOTAVAILABLE.into());
            }
            enter("DllGetClassObject")?;
            pin_module();
            let f: IUnknown = Factory.into();
            // SAFETY: valid IID and out pointer from the caller.
            unsafe { f.query(riid, ppv) }.ok()
        });
        match r {
            Ok(()) => S_OK,
            Err(e) => e.code(),
        }
    }

    /// Standard COM export. The module pins itself on first use, so it never asks to be unloaded.
    #[no_mangle]
    pub extern "system" fn DllCanUnloadNow() -> HRESULT {
        S_FALSE
    }
}
