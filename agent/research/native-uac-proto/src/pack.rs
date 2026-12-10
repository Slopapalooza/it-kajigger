//! Credential packing for the credential-dialog scenario (P1). Five forms, picked by the `PackMode` switch (default 3):
//!
//! 0. `KERB_INTERACTIVE_UNLOCK_LOGON` packed the way the Windows SDK's sample provider does it for `CPUS_CREDUI`:
//!    message type 0, `UNICODE_STRING` buffers as offsets from the start, password not protected.
//! 1. `CredPackAuthenticationBufferW` with no flags, user name `DOMAIN\user`.
//! 2. As 0, with the password wrapped by `CredProtectW` first.
//! 3. As 0, with message type 2 (`KerbInteractiveLogon`). `consent.exe` hands the buffer to the sign-in itself, and
//!    LSA rejects message type 0 there (event 4625, status 0xC0000003, measured in P1).
//! 4. As 3, with the password wrapped by `CredProtectW`.
//!
//! The authentication package is Negotiate in every form. Every intermediate copy of the password is overwritten.

use windows::core::{PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authentication::Identity::{
    LsaConnectUntrusted, LsaDeregisterLogonProcess, LsaLookupAuthenticationPackage, LSA_STRING,
};
use windows::Win32::Security::Credentials::{CredPackAuthenticationBufferW, CredProtectW, CRED_PACK_FLAGS};

/// The packed bytes and the authentication package number for the serialization structure.
pub struct Packed {
    pub bytes: Vec<u8>,
    pub auth_package: u32,
    pub form: &'static str,
}

impl Drop for Packed {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

/// Looks up the Negotiate package's number (`LsaConnectUntrusted`, `LsaLookupAuthenticationPackage`).
pub fn negotiate_package() -> Result<u32, String> {
    let mut lsa = HANDLE::default();
    // SAFETY: valid out pointer; the handle is released below.
    let st = unsafe { LsaConnectUntrusted(&mut lsa) };
    if st.0 != 0 {
        return Err(format!("LsaConnectUntrusted 0x{:08x}", st.0 as u32));
    }
    let name = b"Negotiate";
    let s = LSA_STRING {
        Length: name.len() as u16,
        MaximumLength: name.len() as u16,
        Buffer: PSTR(name.as_ptr() as *mut u8),
    };
    let mut pkg = 0u32;
    // SAFETY: valid handle, string and out pointer.
    let st = unsafe { LsaLookupAuthenticationPackage(lsa, &s, &mut pkg) };
    // SAFETY: releases the handle from LsaConnectUntrusted.
    let _ = unsafe { LsaDeregisterLogonProcess(lsa) };
    if st.0 != 0 {
        return Err(format!("LsaLookupAuthenticationPackage 0x{:08x}", st.0 as u32));
    }
    Ok(pkg)
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `KERB_INTERACTIVE_UNLOCK_LOGON` (x64 layout): `Logon.MessageType` u32 @0, `LogonDomainName` @8, `UserName` @24,
/// `Password` @40 (each `UNICODE_STRING`: u16 Length, u16 MaximumLength, 4 bytes padding, u64 Buffer), `LogonId`
/// (LUID, 8 bytes) @56; 64 bytes, then the three strings without terminators. Buffers hold offsets from the start.
fn kerb_pack(message_type: u32, domain: &[u16], user: &[u16], password: &[u16]) -> Vec<u8> {
    const HEADER: usize = 64;
    let total = HEADER + 2 * (domain.len() + user.len() + password.len());
    let mut b = vec![0u8; total];
    b[0..4].copy_from_slice(&message_type.to_le_bytes());
    let mut at = HEADER;
    for (field, s) in [(8usize, domain), (24, user), (40, password)] {
        let len = (s.len() * 2) as u16;
        b[field..field + 2].copy_from_slice(&len.to_le_bytes());
        b[field + 2..field + 4].copy_from_slice(&len.to_le_bytes());
        b[field + 8..field + 16].copy_from_slice(&(at as u64).to_le_bytes());
        for (i, c) in s.iter().enumerate() {
            b[at + 2 * i..at + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
        }
        at += s.len() * 2;
    }
    b
}

/// `CredProtectW(FALSE, password)`: the protected form as UTF-16 without terminator.
fn protect(password: &[u16]) -> Result<Vec<u16>, String> {
    let mut input: Vec<u16> = password.to_vec();
    input.push(0);
    let mut out = vec![0u16; 1024];
    let mut n = out.len() as u32;
    // SAFETY: NUL-terminated input, output buffer of `n` characters.
    let r = unsafe { CredProtectW(false, &input, PWSTR(out.as_mut_ptr()), &mut n, None) };
    input.fill(0);
    if let Err(e) = r {
        out.fill(0);
        return Err(format!("CredProtectW: {e}"));
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    let v = out[..len].to_vec();
    out.fill(0);
    Ok(v)
}

/// Packs `domain\user` and `password` in the form `mode` selects.
pub fn pack(mode: u32, domain: &str, user: &str, password: &str) -> Result<Packed, String> {
    let auth_package = negotiate_package()?;
    let (d, u) = (utf16(domain), utf16(user));
    let mut p = utf16(password);
    let r = match mode {
        1 => {
            let qualified: Vec<u16> = utf16(&format!("{domain}\\{user}")).into_iter().chain([0]).collect();
            let mut pz: Vec<u16> = p.iter().copied().chain([0]).collect();
            let mut size = 0u32;
            // SAFETY: size query with NUL-terminated strings.
            let _ = unsafe {
                CredPackAuthenticationBufferW(
                    CRED_PACK_FLAGS(0),
                    PCWSTR(qualified.as_ptr()),
                    PCWSTR(pz.as_ptr()),
                    None,
                    &mut size,
                )
            };
            let r = if size == 0 || size > 64 * 1024 {
                Err(format!("CredPackAuthenticationBufferW size {size}"))
            } else {
                let mut buf = vec![0u8; size as usize];
                // SAFETY: buffer of `size` bytes.
                match unsafe {
                    CredPackAuthenticationBufferW(
                        CRED_PACK_FLAGS(0),
                        PCWSTR(qualified.as_ptr()),
                        PCWSTR(pz.as_ptr()),
                        Some(buf.as_mut_ptr()),
                        &mut size,
                    )
                } {
                    Ok(()) => {
                        buf.truncate(size as usize);
                        Ok(Packed { bytes: buf, auth_package, form: "CredPackAuthenticationBufferW" })
                    }
                    Err(e) => {
                        buf.fill(0);
                        Err(format!("CredPackAuthenticationBufferW: {e}"))
                    }
                }
            };
            pz.fill(0);
            r
        }
        2 => protect(&p).map(|mut pp| {
            let b = kerb_pack(0, &d, &u, &pp);
            pp.fill(0);
            Packed { bytes: b, auth_package, form: "KERB_INTERACTIVE_UNLOCK_LOGON, CredProtectW password" }
        }),
        3 => Ok(Packed {
            bytes: kerb_pack(2, &d, &u, &p),
            auth_package,
            form: "KERB_INTERACTIVE_UNLOCK_LOGON, message type 2, plain password",
        }),
        4 => protect(&p).map(|mut pp| {
            let b = kerb_pack(2, &d, &u, &pp);
            pp.fill(0);
            Packed { bytes: b, auth_package, form: "KERB_INTERACTIVE_UNLOCK_LOGON, message type 2, CredProtectW password" }
        }),
        _ => Ok(Packed {
            bytes: kerb_pack(0, &d, &u, &p),
            auth_package,
            form: "KERB_INTERACTIVE_UNLOCK_LOGON, message type 0, plain password",
        }),
    };
    p.fill(0);
    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn layout() {
        let b = super::kerb_pack(0, &[0x44], &[0x55, 0x56], &[0x50]);
        assert_eq!(b.len(), 64 + 8);
        assert_eq!(u16::from_le_bytes([b[8], b[9]]), 2);
        assert_eq!(u64::from_le_bytes(b[16..24].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes([b[24], b[25]]), 4);
        assert_eq!(u64::from_le_bytes(b[32..40].try_into().unwrap()), 66);
        assert_eq!(u64::from_le_bytes(b[48..56].try_into().unwrap()), 70);
        assert_eq!(&b[64..72], &[0x44, 0, 0x55, 0, 0x56, 0, 0x50, 0]);
    }
}
