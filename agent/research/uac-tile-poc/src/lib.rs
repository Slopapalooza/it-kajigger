//! Research only, never shipped: a minimal Credential Provider that answers one question set (see
//! `docs/research/uac-credential-tile.md`): can ITKJ Admin Access offer "Request access from IT" inside the Windows
//! UAC credential prompt that standard users see?
//!
//! The provider accepts only the credential-dialog scenario (`CPUS_CREDUI`) and refuses every other one, so the
//! sign-in and lock screens never show it. Its one tile has no edit fields and never returns a credential to anyone:
//! on submit it reports to a stub pipe server (the "broker" of this experiment) and answers "no credential" (the UAC
//! prompt then stays open until the user answers "No"). Everything it learns about its host process and about what
//! Windows hands it is written to `C:\ProgramData\ITKJ-UacTilePoc\tile.log` as evidence.
//!
//! Its CLSID is its own (`CLSID` below), separate from the JIT module's provider.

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
mod provider;

/// The proof of concept's CLSID, also written by `scripts/install.ps1`.
pub const CLSID_STR: &str = "{d401b973-e803-4a16-8824-296da978f965}";

#[cfg(windows)]
pub const CLSID: windows::core::GUID = windows::core::GUID::from_u128(0xd401b973_e803_4a16_8824_296da978f965);

/// Runs a COM method body, turning a panic into `E_UNEXPECTED` instead of unwinding into the host process.
#[cfg(windows)]
fn guard<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(windows::Win32::Foundation::E_UNEXPECTED.into()),
    }
}

/// Keeps this DLL loaded until its host exits. The tile talks to the pipe server on a helper thread with a deadline;
/// a thread that outlives its deadline must never run code from an unloaded module.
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
    use crate::{guard, pin_module, CLSID};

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
