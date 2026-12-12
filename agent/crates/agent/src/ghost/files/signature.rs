//! The digital signature of a file the Files panel opened, checked through that handle: the embedded Authenticode
//! signature, or a catalog signature when the file has none. Windows never fetches anything for it
//! (`WTD_CACHE_ONLY_URL_RETRIEVAL`), and revocation is not checked: the answer says whether the file is signed as
//! it is and who signed it.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertNameToStrW, CERT_CONTEXT, CERT_NAME_STR_REVERSE_FLAG, CERT_X500_NAME_STR, CRYPT_INTEGER_BLOB,
    X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};

use crate::ghost::winutil::wide;

const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
const CERT_E_CHAINING: u32 = 0x800B_010A;
const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
const CERT_E_EXPIRED: u32 = 0x800B_0101;
const CERT_E_REVOKED: u32 = 0x800B_010C;

/// The extensions whose files can carry a signature Windows checks.
const SIGNABLE: &[&str] = &[
    "exe", "dll", "sys", "ocx", "cpl", "scr", "efi", "drv", "mui", "com", "msi", "msp", "msu", "cab", "cat", "ps1",
    "psm1", "psd1", "appx", "msix", "appxbundle", "msixbundle", "vbs", "js", "wsf",
];

/// Whether a file with this name can carry a signature.
pub fn signable(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| SIGNABLE.iter().any(|s| s.eq_ignore_ascii_case(ext)))
}

/// What a `WinVerifyTrust` result means for the technician.
fn state_of(result: u32, timestamped: bool) -> &'static str {
    match result {
        0 => "valid",
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => "unsigned",
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING | CERT_E_UNTRUSTEDTESTROOT => "untrusted",
        TRUST_E_BAD_DIGEST => "modified",
        TRUST_E_EXPLICIT_DISTRUST | CERT_E_REVOKED => "distrusted",
        CERT_E_EXPIRED if !timestamped => "expired",
        _ => "invalid",
    }
}

#[derive(Default)]
struct Signer {
    subject: String,
    issuer: String,
    thumbprint: String,
    timestamp: Option<String>,
}

/// # Safety
/// `name` must point at a valid name blob.
unsafe fn name_to_string(name: *const CRYPT_INTEGER_BLOB) -> String {
    let flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
    let needed = CertNameToStrW(X509_ASN_ENCODING, name, flags, null_mut(), 0);
    if needed <= 1 || needed > 64 * 1024 {
        return String::new();
    }
    let mut buffer = vec![0u16; needed as usize];
    let written = CertNameToStrW(X509_ASN_ENCODING, name, flags, buffer.as_mut_ptr(), needed);
    let len = (written as usize).saturating_sub(1).min(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

fn filetime(ft: &FILETIME) -> i64 {
    ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) as i64
}

/// # Safety
/// `context` must be a valid certificate context.
unsafe fn signer_of(context: &CERT_CONTEXT) -> Signer {
    let mut signer = Signer::default();
    if !context.pbCertEncoded.is_null() {
        let der = std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize);
        signer.thumbprint = sha1_hex(der);
    }
    if !context.pCertInfo.is_null() {
        let info = &*context.pCertInfo;
        signer.subject = name_to_string(&info.Subject);
        signer.issuer = name_to_string(&info.Issuer);
    }
    signer
}

fn sha1_hex(der: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Runs `WinVerifyTrust` on prepared `data` (no UI, cached URLs only, no revocation), reads who signed while the
/// state is open, and closes it.
///
/// # Safety
/// `data` must be prepared, and whatever its union points at must outlive the call.
unsafe fn verify(data: &mut WINTRUST_DATA) -> (u32, Option<Signer>) {
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4 | WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = WinVerifyTrust(INVALID_HANDLE_VALUE as _, &mut action, data as *mut WINTRUST_DATA as *mut c_void) as u32;
    let mut found = None;
    if !data.hWVTStateData.is_null() {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !provider.is_null() {
            let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if !signer.is_null() {
                let certificate = WTHelperGetProvCertFromChain(signer, 0);
                if !certificate.is_null() && !(*certificate).pCert.is_null() {
                    let mut facts = signer_of(&*(*certificate).pCert);
                    if (*signer).csCounterSigners > 0 && !(*signer).pasCounterSigners.is_null() {
                        let counter = &*(*signer).pasCounterSigners;
                        facts.timestamp = super::exact_time(filetime(&counter.sftVerifyAsOf))
                            .map(|t| format!("{}Z", &t[..19]));
                    }
                    found = Some(facts);
                }
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(INVALID_HANDLE_VALUE as _, &mut action, data as *mut WINTRUST_DATA as *mut c_void);
    (result, found)
}

fn embedded(display: &str, file: &File) -> (u32, Option<Signer>) {
    let path_w = wide(display);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path_w.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: null_mut(),
    };
    // SAFETY: zero is a valid bit pattern for this plain-data struct; `info` and the name outlive the call.
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        verify(&mut data)
    }
}

fn catalog(display: &str, file: &File) -> Option<(u32, Option<Signer>)> {
    let path_w = wide(display);
    let handle = file.as_raw_handle() as HANDLE;
    for algorithm in [Some("SHA256"), None] {
        let algorithm_w = algorithm.map(wide);
        // SAFETY: every buffer outlives the calls that use it; the contexts are released on every path.
        unsafe {
            let mut admin: isize = 0;
            let algorithm_ptr = algorithm_w.as_ref().map(|w| w.as_ptr()).unwrap_or(null());
            if CryptCATAdminAcquireContext2(&mut admin, null(), algorithm_ptr, null(), 0) == 0 {
                continue;
            }
            let mut hash = [0u8; 64];
            let mut size = hash.len() as u32;
            let mut result = None;
            if CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut size, hash.as_mut_ptr(), 0) != 0
                && size > 0
                && size as usize <= hash.len()
            {
                let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, null_mut());
                if catalog != 0 {
                    let mut info: CATALOG_INFO = std::mem::zeroed();
                    info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
                    if CryptCATCatalogInfoFromContext(catalog, &mut info, 0) != 0 {
                        let tag: String = hash[..size as usize].iter().map(|b| format!("{b:02X}")).collect();
                        let tag = wide(tag);
                        let mut member = WINTRUST_CATALOG_INFO {
                            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                            dwCatalogVersion: 0,
                            pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                            pcwszMemberTag: tag.as_ptr(),
                            pcwszMemberFilePath: path_w.as_ptr(),
                            hMemberFile: handle,
                            pbCalculatedFileHash: hash.as_mut_ptr(),
                            cbCalculatedFileHash: size,
                            pcCatalogContext: null_mut(),
                            hCatAdmin: admin,
                        };
                        let mut data: WINTRUST_DATA = std::mem::zeroed();
                        data.dwUnionChoice = WTD_CHOICE_CATALOG;
                        data.Anonymous.pCatalog = &mut member;
                        result = Some(verify(&mut data));
                    }
                    CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
            }
            CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

/// The signature of the open file `file`, shown as `display`.
pub fn check(display: &str, file: &File) -> Value {
    let (mut result, mut signer) = embedded(display, file);
    let mut source = "embedded";
    let stamped = |s: &Option<Signer>| s.as_ref().is_some_and(|s| s.timestamp.is_some());
    if state_of(result, stamped(&signer)) == "unsigned" {
        if let Some((r, s)) = catalog(display, file) {
            (result, signer, source) = (r, s, "catalog");
        }
    }
    let state = state_of(result, stamped(&signer));
    if state == "unsigned" {
        return json!({ "state": "unsigned" });
    }
    let text = |s: &str| {
        let s = kajigger_common::validate::clean_text(s, 300, false);
        (!s.is_empty()).then_some(s)
    };
    json!({
        "state": state,
        "source": source,
        "code": format!("0x{result:08X}"),
        "subject": signer.as_ref().and_then(|s| text(&s.subject)),
        "issuer": signer.as_ref().and_then(|s| text(&s.issuer)),
        "thumbprint": signer.as_ref().map(|s| s.thumbprint.clone()).filter(|t| !t.is_empty()),
        "timestamp": signer.as_ref().and_then(|s| s.timestamp.clone()),
        "revocation": "not_checked",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_read_as_states() {
        assert_eq!(state_of(0, false), "valid");
        assert_eq!(state_of(TRUST_E_NOSIGNATURE, false), "unsigned");
        assert_eq!(state_of(TRUST_E_BAD_DIGEST, true), "modified");
        assert_eq!(state_of(CERT_E_EXPIRED, false), "expired");
        assert_eq!(state_of(CERT_E_EXPIRED, true), "invalid");
        assert_eq!(state_of(CERT_E_UNTRUSTEDROOT, false), "untrusted");
        assert!(signable("Setup.EXE") && signable("x.ps1") && !signable("notes.txt") && !signable("Makefile"));
    }

    #[test]
    fn a_windows_program_is_signed_through_its_handle() {
        let path = r"C:\Windows\System32\whoami.exe";
        let file = File::open(path).unwrap();
        let v = check(path, &file);
        assert_eq!(v["state"], "valid", "{v}");
        assert!(v["subject"].as_str().unwrap_or("").contains("Microsoft"), "{v}");
        assert_eq!(v["thumbprint"].as_str().map(str::len), Some(40));
    }
}
