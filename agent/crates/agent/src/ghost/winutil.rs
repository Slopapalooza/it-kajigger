//! Small Windows helpers shared by the Ghost Shell providers.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{LocalFree, SYSTEMTIME};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};

pub use crate::platform::win::{from_wide_ptr, wide};

/// A string from a pointer that may be null.
pub fn opt_wide(p: *const u16) -> String {
    if p.is_null() {
        String::new()
    } else {
        // SAFETY: callers pass pointers Windows returned to NUL-terminated strings.
        unsafe { from_wide_ptr(p) }
    }
}

/// A FILETIME (100 ns since 1601) as RFC 3339 in UTC.
pub fn filetime_to_rfc3339(ft: u64) -> Option<String> {
    const EPOCH_DIFF: i128 = 116_444_736_000_000_000;
    let nanos = (i128::from(ft) - EPOCH_DIFF) * 100;
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
    Some(kajigger_common::timefmt::format_rfc3339(t))
}

/// A SYSTEMTIME in UTC as RFC 3339.
pub fn systemtime_to_rfc3339(st: &SYSTEMTIME) -> Option<String> {
    let month = time::Month::try_from(st.wMonth as u8).ok()?;
    let date = time::Date::from_calendar_date(i32::from(st.wYear), month, st.wDay as u8).ok()?;
    let clock =
        time::Time::from_hms_milli(st.wHour as u8, st.wMinute as u8, st.wSecond as u8, st.wMilliseconds).ok()?;
    Some(kajigger_common::timefmt::format_rfc3339(
        time::PrimitiveDateTime::new(date, clock).assume_utc(),
    ))
}

/// `DOMAIN\name` for a SID, or the `S-1-...` form when it has no name.
pub fn sid_to_account(sid: PSID) -> String {
    if sid.is_null() {
        return String::new();
    }
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: the buffers and their lengths are valid; `sid` came from Windows.
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok != 0 {
        let n = String::from_utf16_lossy(&name[..name_len as usize]);
        let d = String::from_utf16_lossy(&domain[..domain_len as usize]);
        return if d.is_empty() { n } else { format!("{d}\\{n}") };
    }
    let mut text: *mut u16 = null_mut();
    // SAFETY: on success `text` must be freed with LocalFree.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return String::new();
        }
        let s = from_wide_ptr(text);
        LocalFree(text as _);
        s
    }
}
