//! ITKJ JIT elevation provider: the "Request access from IT" tile under "More choices" in the Windows elevation prompt
//! (`docs/jit-admin.md` D27 and section 11).
//!
//! Runs inside `consent.exe` as SYSTEM, so it stays as small as the QR sign-in provider: one tile, a reason field,
//! no network access (only the broker's elevation pipe, `\\.\pipe\itkj-jit-elevate`), no files, no registry writes,
//! no logging. It offers its tile only in the credential-dialog scenario inside `%SystemRoot%\System32\consent.exe`
//! (a presentation check that gives no authority), does nothing until the user selects the tile, never selects
//! itself, and leaves the prompt's own administrator sign-in exactly as Windows shows it (D5). It holds a credential
//! only between the broker's answer to `release` and handing it to Windows, and wipes every copy it made. Every COM
//! method is contained against panics, and the module pins itself so a worker thread can never outlive its code
//! (gate review H7). Registration is the broker installer's job.

pub mod text;
pub mod tile;
pub mod transport;
pub mod worker;

#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod fields;
#[cfg(windows)]
mod pack;
#[cfg(windows)]
mod provider;

pub use kajigger_jit_common::consts::{ELEVPROV_CLSID, PIPE_ELEVATE};

#[cfg(test)]
mod h28;

#[cfg(feature = "test-seam")]
pub use transport::seam;

// The test seam replaces the pipe to the broker. It is never part of a release build (security review of WS5a).
#[cfg(all(feature = "test-seam", not(debug_assertions)))]
compile_error!("the `test-seam` feature is for debug builds and tests only");

/// The provider's version as sent in `hello`.
pub const PROVIDER_VERSION: &str = env!("CARGO_PKG_VERSION");

use std::sync::atomic::{AtomicIsize, Ordering};

/// Live COM objects created by this DLL.
static OBJECTS: AtomicIsize = AtomicIsize::new(0);
/// `IClassFactory::LockServer` count.
static LOCKS: AtomicIsize = AtomicIsize::new(0);

/// Counts a live object for `DllCanUnloadNow`.
struct ObjectCount;

impl ObjectCount {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn new() -> ObjectCount {
        OBJECTS.fetch_add(1, Ordering::SeqCst);
        ObjectCount
    }
}

impl Drop for ObjectCount {
    fn drop(&mut self) {
        OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether nothing of this DLL is in use. The module is pinned once a class object was handed out, so Windows
/// never unloads it anyway.
pub fn can_unload() -> bool {
    OBJECTS.load(Ordering::SeqCst) <= 0 && LOCKS.load(Ordering::SeqCst) <= 0
}

#[cfg(windows)]
pub use exports::{DllCanUnloadNow, DllGetClassObject};

#[cfg(windows)]
/// The provider's CLSID, the same value as `ELEVPROV_CLSID`.
pub const CLSID: windows::core::GUID = windows::core::GUID::from_u128(0xe88e057a_1439_488b_be14_c3708acfcdef);

/// Runs a COM method body, turning a panic into `E_UNEXPECTED` instead of unwinding into the prompt.
#[cfg(windows)]
fn guard<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(windows::Win32::Foundation::E_UNEXPECTED.into()),
    }
}

/// Pins this module in the process: a worker thread or timer of a tile can then never run after the code is
/// unloaded. `consent.exe` lives for one prompt, so nothing is held for long.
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
            let f: IUnknown = Factory::new().into();
            // SAFETY: valid IID and out pointer from the caller.
            unsafe { f.query(riid, ppv) }.ok()
        });
        match r {
            Ok(()) => S_OK,
            Err(e) => e.code(),
        }
    }

    /// Standard COM export: `S_OK` once no object of this DLL is alive.
    #[no_mangle]
    pub extern "system" fn DllCanUnloadNow() -> HRESULT {
        if crate::can_unload() {
            S_OK
        } else {
            S_FALSE
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn clsid_matches_the_contract() {
        let s = format!("{{{:?}}}", CLSID).to_ascii_lowercase();
        assert_eq!(s, ELEVPROV_CLSID);
    }
}
