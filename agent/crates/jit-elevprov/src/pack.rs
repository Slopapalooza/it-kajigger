//! Builds the serialization the elevation prompt accepts (section 3.4, measured in prototype P1, gate review H3): a
//! packed `KERB_INTERACTIVE_UNLOCK_LOGON` with message type 2 (`KerbInteractiveLogon`) and the Negotiate
//! authentication package, the password as plain text inside the packed buffer, as in every P1 trial. Message type 0,
//! which the Windows SDK sample uses for credential dialogs, is rejected by the prompt (`0xC0000003`) and never built.
//!
//! "Packed" means the structure and its three strings sit in one buffer and each string's `Buffer` field holds the
//! string's byte offset from the start of the buffer instead of a pointer. Every plaintext copy made here lives in a
//! `Zeroizing` buffer and is wiped when dropped; the final buffer is wiped and freed on every error path. Windows
//! owns and frees the buffer once `GetSerialization` returns it.

use std::mem::size_of;
use std::ptr;

use kajigger_jit_common::logon::Credential;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::{
    KerbInteractiveLogon, LsaConnectUntrusted, LsaDeregisterLogonProcess, LsaLookupAuthenticationPackage,
    KERB_INTERACTIVE_LOGON, KERB_INTERACTIVE_UNLOCK_LOGON, LSA_STRING, LSA_UNICODE_STRING,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
use windows::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use windows::Win32::UI::Shell::CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION;
use zeroize::{Zeroize, Zeroizing};

/// Size of the fixed header.
pub const HEADER: usize = size_of::<KERB_INTERACTIVE_UNLOCK_LOGON>();
/// Longest string a `UNICODE_STRING` can describe, in UTF-16 units.
const MAX_UNITS: usize = (u16::MAX as usize) / 2;

#[derive(Debug, PartialEq, Eq)]
pub enum PackError {
    TooLong,
    NoMemory,
    Package,
    ComputerName,
}

/// Total size of the packed buffer.
pub fn packed_len(domain: &[u16], user: &[u16], password: &[u16]) -> Result<usize, PackError> {
    if [domain, user, password].iter().any(|s| s.len() > MAX_UNITS) {
        return Err(PackError::TooLong);
    }
    let len = HEADER + 2 * (domain.len() + user.len() + password.len());
    u32::try_from(len).map_err(|_| PackError::TooLong)?;
    Ok(len)
}

/// Writes the packed structure into `out`, which must be exactly `packed_len` bytes. The strings follow the header
/// in the order domain, user name, password.
pub fn pack_into(out: &mut [u8], domain: &[u16], user: &[u16], password: &[u16]) -> Result<(), PackError> {
    if out.len() != packed_len(domain, user, password)? {
        return Err(PackError::TooLong);
    }
    let mut offset = HEADER;
    let mut place = |s: &[u16], out: &mut [u8]| -> LSA_UNICODE_STRING {
        let bytes = s.len() * 2;
        for (i, unit) in s.iter().enumerate() {
            out[offset + 2 * i..offset + 2 * i + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let us = LSA_UNICODE_STRING {
            Length: bytes as u16,
            MaximumLength: bytes as u16,
            // A packed serialization stores the offset from the start of the buffer, not a pointer.
            Buffer: PWSTR(offset as *mut u16),
        };
        offset += bytes;
        us
    };
    let logon_domain = place(domain, out);
    let user_name = place(user, out);
    let pass = place(password, out);
    let header = KERB_INTERACTIVE_UNLOCK_LOGON {
        Logon: KERB_INTERACTIVE_LOGON {
            MessageType: KerbInteractiveLogon,
            LogonDomainName: logon_domain,
            UserName: user_name,
            Password: pass,
        },
        LogonId: LUID::default(),
    };
    // SAFETY: `out` holds at least HEADER bytes; the unaligned write copies the plain-data header.
    unsafe { ptr::write_unaligned(out.as_mut_ptr() as *mut KERB_INTERACTIVE_UNLOCK_LOGON, header) };
    Ok(())
}

/// UTF-16 without a terminator, allocated once at its final size so no partial copy is left behind by a regrow.
fn wide(s: &str) -> Zeroizing<Vec<u16>> {
    let mut v = Zeroizing::new(Vec::with_capacity(s.encode_utf16().count()));
    v.extend(s.encode_utf16());
    v
}

/// The Negotiate package's ID, once found: looked up on the worker thread when a tile is first selected
/// ([`prefetch_package`]), so the prompt's thread does not wait on LSA, which has no deadline (security review,
/// WS5b item 4).
static PACKAGE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// Finds the Negotiate package's ID now, off the prompt's thread.
pub fn prefetch_package() {
    if PACKAGE.get().is_none() {
        if let Ok(id) = negotiate_package() {
            let _ = PACKAGE.set(id);
        }
    }
}

/// The package's ID: the one found ahead, or (if that failed) a lookup now.
fn package() -> Result<u32, PackError> {
    match PACKAGE.get() {
        Some(&id) => Ok(id),
        None => negotiate_package(),
    }
}

/// The Negotiate package's ID.
fn negotiate_package() -> Result<u32, PackError> {
    let mut lsa = HANDLE::default();
    // SAFETY: `lsa` is a valid out pointer.
    if unsafe { LsaConnectUntrusted(&mut lsa) }.is_err() {
        return Err(PackError::Package);
    }
    let name = b"Negotiate";
    let s = LSA_STRING {
        Length: name.len() as u16,
        MaximumLength: name.len() as u16,
        Buffer: windows::core::PSTR(name.as_ptr() as *mut u8),
    };
    let mut package = 0u32;
    // SAFETY: `lsa` is open; `s` points at a static string; `package` is a valid out pointer.
    let st = unsafe { LsaLookupAuthenticationPackage(lsa, &s, &mut package) };
    // SAFETY: closes the handle opened above.
    let _ = unsafe { LsaDeregisterLogonProcess(lsa) };
    if st.is_err() {
        return Err(PackError::Package);
    }
    Ok(package)
}

/// The computer's NetBIOS name, used as the domain of a local account when the broker sent none.
fn computer_name() -> Result<Zeroizing<Vec<u16>>, PackError> {
    let mut buf = vec![0u16; 64];
    let mut n = buf.len() as u32;
    // SAFETY: `buf` holds `n` UTF-16 units.
    unsafe { GetComputerNameExW(ComputerNameNetBIOS, Some(PWSTR(buf.as_mut_ptr())), &mut n) }
        .map_err(|_| PackError::ComputerName)?;
    buf.truncate(n as usize);
    if buf.is_empty() {
        return Err(PackError::ComputerName);
    }
    Ok(Zeroizing::new(buf))
}

/// Turns a released credential into the serialization the prompt submits. Consumes the credential: its password is
/// wiped when it drops at the end of this function, whatever happens.
pub fn serialize(cred: Credential, clsid: GUID) -> Result<CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, PackError> {
    let package = package()?;
    let domain = if cred.domain.is_empty() || cred.domain == "." {
        computer_name()?
    } else {
        wide(&cred.domain)
    };
    let user = wide(&cred.username);
    let password = wide(&cred.password);
    drop(cred);
    let len = packed_len(&domain, &user, &password)?;
    // SAFETY: plain allocation; checked for null below. The prompt frees it with CoTaskMemFree.
    let buf = unsafe { CoTaskMemAlloc(len) } as *mut u8;
    if buf.is_null() {
        return Err(PackError::NoMemory);
    }
    // SAFETY: `buf` is a fresh allocation of `len` bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    out.fill(0);
    if let Err(e) = pack_into(out, &domain, &user, &password) {
        out.zeroize();
        // SAFETY: frees the allocation made above.
        unsafe { CoTaskMemFree(Some(buf as *const _)) };
        return Err(e);
    }
    Ok(CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
        ulAuthenticationPackage: package,
        clsidCredentialProvider: clsid,
        cbSerialization: len as u32,
        rgbSerialization: buf,
    })
}

#[cfg(test)]
mod tests {
    use std::mem::offset_of;

    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn read_header(buf: &[u8]) -> KERB_INTERACTIVE_UNLOCK_LOGON {
        // SAFETY: the buffer holds at least HEADER bytes of a packed header.
        unsafe { ptr::read_unaligned(buf.as_ptr() as *const KERB_INTERACTIVE_UNLOCK_LOGON) }
    }

    fn string_at(buf: &[u8], us: &LSA_UNICODE_STRING) -> Vec<u16> {
        let at = us.Buffer.0 as usize;
        buf[at..at + us.Length as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    }

    #[test]
    fn header_layout_matches_the_measured_one() {
        assert_eq!(HEADER, 64);
        assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, LogonDomainName), 8);
        assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, UserName), 24);
        assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, Password), 40);
        assert_eq!(offset_of!(KERB_INTERACTIVE_UNLOCK_LOGON, LogonId), 56);
    }

    #[test]
    fn the_message_type_is_interactive_logon_never_zero() {
        let (d, u, p) = (w("PC-042"), w("itkjjit_0a1b2c3d"), w("not-a-real-password"));
        let mut buf = vec![0u8; packed_len(&d, &u, &p).unwrap()];
        pack_into(&mut buf, &d, &u, &p).unwrap();
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 2);
        let h = read_header(&buf);
        assert_eq!(h.Logon.MessageType, KerbInteractiveLogon);
        assert_eq!(string_at(&buf, &h.Logon.LogonDomainName), d);
        assert_eq!(string_at(&buf, &h.Logon.UserName), u);
        assert_eq!(string_at(&buf, &h.Logon.Password), p);
        assert_eq!(h.Logon.LogonDomainName.Buffer.0 as usize, HEADER);
    }

    #[test]
    fn oversized_strings_and_wrong_buffers_are_refused() {
        let long = vec![b'a' as u16; MAX_UNITS + 1];
        assert_eq!(packed_len(&long, &[], &[]), Err(PackError::TooLong));
        let mut small = vec![0u8; 10];
        assert_eq!(
            pack_into(&mut small, &w("a"), &w("b"), &w("c")),
            Err(PackError::TooLong)
        );
    }

    #[test]
    fn negotiate_is_found() {
        assert!(negotiate_package().is_ok());
    }
}
