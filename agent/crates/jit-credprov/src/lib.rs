//! ITKJ JIT Credential Provider: QR technician sign-in (`docs/jit-admin.md` D10 and section 3.2, design 12).
//!
//! Runs inside `LogonUI.exe` as SYSTEM, so it is deliberately small: one tile, no edit fields, no network access
//! (only the broker's local logon pipe), no files, no registry writes, no logging. It never panics across the COM
//! boundary (every method runs under `catch_unwind`) and never selects itself or signs in without a credential the
//! broker released for an approved challenge. Registration is the broker installer's job; see the README.

pub mod fields;
pub mod qr;
pub mod tile;
pub mod transport;
pub mod worker;

#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod pack;
#[cfg(windows)]
mod provider;

pub use kajigger_jit_common::consts::CREDPROV_CLSID;

#[cfg(feature = "test-seam")]
pub use transport::seam;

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

/// Whether nothing of this DLL is in use (worker threads hold their own module reference instead).
pub fn can_unload() -> bool {
    OBJECTS.load(Ordering::SeqCst) <= 0 && LOCKS.load(Ordering::SeqCst) <= 0
}

#[cfg(windows)]
pub use exports::{DllCanUnloadNow, DllGetClassObject};

#[cfg(windows)]
/// The provider's CLSID (D20), the same value as `CREDPROV_CLSID`.
pub const CLSID: windows::core::GUID = windows::core::GUID::from_u128(0x648cd6f3_87e8_46e0_837c_79732ec4e3b4);

/// Runs a COM method body, turning a panic into `E_UNEXPECTED` instead of unwinding into LogonUI.
#[cfg(windows)]
fn guard<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(windows::Win32::Foundation::E_UNEXPECTED.into()),
    }
}

#[cfg(windows)]
mod exports {
    use std::ffi::c_void;

    use windows::core::{IUnknown, Interface, GUID, HRESULT};
    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_POINTER, S_FALSE, S_OK};

    use crate::provider::Factory;
    use crate::{guard, CLSID};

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
        assert_eq!(s, CREDPROV_CLSID);
    }
}
