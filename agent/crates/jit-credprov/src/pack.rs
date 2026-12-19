//! Builds the logon serialization Windows expects from a credential provider: a packed
//! `KERB_INTERACTIVE_UNLOCK_LOGON` for the Negotiate package, as Microsoft's credential provider samples do.
//!
//! "Packed" means the structure and its three strings sit in one buffer and each string's `Buffer` field holds the
//! string's byte offset from the start of the buffer instead of a pointer. Every plaintext copy made here lives in a
//! `Zeroizing` buffer and is wiped when dropped; the final buffer is wiped and freed on every error path.

use std::mem::size_of;
use std::ptr;

use kajigger_jit_common::logon::Credential;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::{
    KerbInteractiveLogon, KerbWorkstationUnlockLogon, LsaConnectUntrusted, LsaDeregisterLogonProcess,
    LsaLookupAuthenticationPackage, KERB_INTERACTIVE_LOGON, KERB_INTERACTIVE_UNLOCK_LOGON, LSA_STRING,
    LSA_UNICODE_STRING,
};
use windows::Win32::Security::Credentials::CredProtectW;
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
    Protect,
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
pub fn pack_into(
    out: &mut [u8],
    unlock: bool,
    domain: &[u16],
    user: &[u16],
    password: &[u16],
) -> Result<(), PackError> {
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
            MessageType: if unlock {
                KerbWorkstationUnlockLogon
            } else {
                KerbInteractiveLogon
            },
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

/// The password in the protected form LSA accepts (`CredProtectW`, as the samples do for logon and unlock).
fn protect(password: &str) -> Result<Zeroizing<Vec<u16>>, PackError> {
    let n = password.encode_utf16().count();
    let mut input = Zeroizing::new(Vec::with_capacity(n + 1));
    input.extend(password.encode_utf16());
    input.push(0);
    let mut cch = 0u32;
    // SAFETY: a null output buffer with a zero size asks for the required size.
    let _ = unsafe { CredProtectW(false, &input, PWSTR::null(), &mut cch, None) };
    if cch == 0 || cch as usize > 16 * 1024 {
        return Err(PackError::Protect);
    }
    let mut out = Zeroizing::new(vec![0u16; cch as usize]);
    // SAFETY: `out` holds `cch` UTF-16 units.
    unsafe { CredProtectW(false, &input, PWSTR(out.as_mut_ptr()), &mut cch, None) }.map_err(|_| PackError::Protect)?;
    let len = out.iter().position(|&c| c == 0).ok_or(PackError::Protect)?;
    let mut exact = Zeroizing::new(Vec::with_capacity(len));
    exact.extend_from_slice(&out[..len]);
    Ok(exact)
}

/// The Negotiate package's ID, once found: looked up on the worker thread ([`prefetch_package`]), so LogonUI's thread
/// does not wait on LSA in `GetSerialization`, which has no deadline (D3-15, as the elevation provider does).
static PACKAGE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// Finds the Negotiate package's ID now, off LogonUI's thread.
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

/// The computer's NetBIOS name, used as the domain of a local account.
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

/// Turns an approved credential into the serialization LogonUI submits. Consumes the credential: its password is
/// wiped when it drops at the end of this function, whatever happens.
pub fn serialize(
    cred: Credential,
    unlock: bool,
    clsid: GUID,
) -> Result<CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, PackError> {
    let package = package()?;
    let domain = if cred.domain.is_empty() || cred.domain == "." {
        computer_name()?
    } else {
        wide(&cred.domain)
    };
    let user = wide(&cred.username);
    let password = protect(&cred.password)?;
    drop(cred);
    let len = packed_len(&domain, &user, &password)?;
    // SAFETY: plain allocation; checked for null below. LogonUI frees it with CoTaskMemFree.
    let buf = unsafe { CoTaskMemAlloc(len) } as *mut u8;
    if buf.is_null() {
        return Err(PackError::NoMemory);
    }
    // SAFETY: `buf` is a fresh allocation of `len` bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    out.fill(0);
    if let Err(e) = pack_into(out, unlock, &domain, &user, &password) {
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
        // SAFETY: the buffer holds at least HEADER bytes.
        unsafe { ptr::read_unaligned(buf.as_ptr() as *const KERB_INTERACTIVE_UNLOCK_LOGON) }
    }

    fn string_at(buf: &[u8], us: &LSA_UNICODE_STRING) -> Vec<u16> {
        let off = us.Buffer.0 as usize;
        buf[off..off + us.Length as usize]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    }

    #[test]
    fn header_layout_matches_the_windows_structure() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(HEADER, 64);
            assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, LogonDomainName), 8);
            assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, UserName), 24);
            assert_eq!(offset_of!(KERB_INTERACTIVE_LOGON, Password), 40);
            assert_eq!(offset_of!(KERB_INTERACTIVE_UNLOCK_LOGON, LogonId), 56);
        }
        #[cfg(target_pointer_width = "32")]
        assert_eq!(HEADER, 36);
    }

    #[test]
    fn strings_become_offsets_with_exact_lengths() {
        let (d, u, p) = (w("PC-042"), w("itkjjit_0a1b2c3d"), w("s3cr\u{e9}t-\u{1f511}"));
        let len = packed_len(&d, &u, &p).unwrap();
        assert_eq!(len, HEADER + 2 * (d.len() + u.len() + p.len()));
        let mut buf = vec![0xAAu8; len];
        pack_into(&mut buf, false, &d, &u, &p).unwrap();
        let h = read_header(&buf);
        assert_eq!(h.Logon.MessageType, KerbInteractiveLogon);
        assert_eq!(h.LogonId, LUID::default());

        let dom = &h.Logon.LogonDomainName;
        assert_eq!(dom.Buffer.0 as usize, HEADER);
        assert_eq!(dom.Length as usize, d.len() * 2);
        assert_eq!(dom.MaximumLength, dom.Length);

        let user = &h.Logon.UserName;
        assert_eq!(user.Buffer.0 as usize, HEADER + d.len() * 2);
        assert_eq!(user.Length as usize, u.len() * 2);

        let pass = &h.Logon.Password;
        assert_eq!(pass.Buffer.0 as usize, HEADER + (d.len() + u.len()) * 2);
        assert_eq!(pass.Length as usize, p.len() * 2);
        assert_eq!(
            pass.Buffer.0 as usize + pass.Length as usize,
            len,
            "the password ends the buffer"
        );

        assert_eq!(string_at(&buf, dom), d);
        assert_eq!(string_at(&buf, user), u);
        assert_eq!(string_at(&buf, pass), p);
    }

    #[test]
    fn unlock_uses_the_unlock_message_type() {
        let (d, u, p) = (w("."), w("itkjjit_0a1b2c3d"), w("x"));
        let mut buf = vec![0u8; packed_len(&d, &u, &p).unwrap()];
        pack_into(&mut buf, true, &d, &u, &p).unwrap();
        assert_eq!(read_header(&buf).Logon.MessageType, KerbWorkstationUnlockLogon);
    }

    #[test]
    fn oversized_strings_and_wrong_buffers_are_refused() {
        let long = vec![b'a' as u16; MAX_UNITS + 1];
        assert_eq!(packed_len(&long, &[], &[]), Err(PackError::TooLong));
        let (d, u, p) = (w("D"), w("U"), w("P"));
        let mut small = vec![0u8; HEADER];
        assert!(pack_into(&mut small, false, &d, &u, &p).is_err());
    }

    #[test]
    fn protected_passwords_differ_from_plain_text() {
        let p = protect("Correct-Horse-1").unwrap();
        assert!(!p.is_empty());
        assert_ne!(String::from_utf16_lossy(&p), "Correct-Horse-1");
    }

    #[test]
    fn negotiate_is_found() {
        assert!(negotiate_package().is_ok());
    }
}
