//! Authenticode: the embedded signature of a file, or its catalog signature, as Windows judges it with no network
//! access. Revocation is checked from the local certificate cache only (contract D28, plan decision 8). Adapted from
//! `agent/crates/agent/src/platform/authenticode.rs::inspect`.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertNameToStrW, CERT_CHAIN_CONTEXT, CERT_CONTEXT, CERT_NAME_STR_REVERSE_FLAG, CERT_X500_NAME_STR,
    CRYPT_INTEGER_BLOB, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
    WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};

use super::parse;
use super::signer::{self, source, ChainElement, ChainRevocation};
use crate::sys::wide;
use crate::util::{clean_text, hex, rfc3339_unix};
use crate::wire::{signature_state, SignatureEvidence};

/// The most countersigners whose chains are read; a signature with more has revocation `offline` at best.
const MAX_COUNTER_SIGNERS: usize = 16;

/// The signer certificate of a verified signature.
#[derive(Debug, Clone, Default)]
struct Signer {
    subject: String,
    issuer: String,
    /// SHA-1 of the certificate (what Windows calls the thumbprint), lowercase hex.
    thumbprint: String,
    /// Unix seconds of the timestamp countersignature, when there is one.
    timestamp: Option<i64>,
}

/// What [`inspect`] found.
#[derive(Debug, Clone)]
pub struct Inspected {
    pub evidence: SignatureEvidence,
}

/// Converts a certificate name to text with `CertNameToStrW`.
///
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

fn filetime(ft: &FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Facts about a certificate context.
///
/// # Safety
/// `context` must be a valid certificate context.
unsafe fn signer_of(context: &CERT_CONTEXT) -> Signer {
    let mut signer = Signer::default();
    if !context.pbCertEncoded.is_null() {
        let der = std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize);
        signer.thumbprint = hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref());
    }
    if !context.pCertInfo.is_null() {
        let info = &*context.pCertInfo;
        signer.subject = name_to_string(&info.Subject);
        signer.issuer = name_to_string(&info.Issuer);
    }
    signer
}

/// Which `WinVerifyTrust` pass runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// No revocation check: is the signature valid as signed?
    Plain,
    /// Revocation of the whole chain except the root, from the local cache only (no network, D1).
    Revocation,
}

/// What a chain context says about revocation: its one simple chain, every certificate but the root (the revocation
/// pass excludes the root). Anything that is not exactly that shape is `Unknown`.
///
/// # Safety
/// `chain` must be null or a valid chain context.
unsafe fn chain_revocation(chain: *const CERT_CHAIN_CONTEXT) -> ChainRevocation {
    if chain.is_null() {
        return ChainRevocation::Unknown;
    }
    let chain = &*chain;
    if chain.cChain != 1 || chain.rgpChain.is_null() || (*chain.rgpChain).is_null() {
        return ChainRevocation::Unknown;
    }
    let simple = &**chain.rgpChain;
    let count = simple.cElement as usize;
    if count < 2 || simple.rgpElement.is_null() {
        return ChainRevocation::Unknown;
    }
    let below_root: Vec<ChainElement> = (0..count - 1)
        .map(|i| {
            let element = *simple.rgpElement.add(i);
            if element.is_null() {
                return ChainElement {
                    error_status: signer::chain_status::REVOCATION_STATUS_UNKNOWN,
                    revocation_result: None,
                };
            }
            let element = &*element;
            ChainElement {
                error_status: element.TrustStatus.dwErrorStatus,
                revocation_result: (!element.pRevocationInfo.is_null())
                    .then(|| (*element.pRevocationInfo).dwRevocationResult),
            }
        })
        .collect();
    signer::chain_revocation(&below_root)
}

/// Runs `WinVerifyTrust` (generic Authenticode action, no UI, cached URLs only, so never a network fetch) on prepared
/// `data`, reads who signed and what the certificate chains say about revocation while the state is open, and closes
/// it. Returns the result, the signer, and the chains' revocation: the signer's chain and, when the signature is
/// timestamped, the timestamp's chain too (F2).
///
/// # Safety
/// `data` must be fully prepared, and whatever its union points at must outlive the call.
unsafe fn verify(data: &mut WINTRUST_DATA, pass: Pass) -> (u32, Option<Signer>, ChainRevocation) {
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    match pass {
        Pass::Plain => {
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4 | WTD_CACHE_ONLY_URL_RETRIEVAL;
        }
        Pass::Revocation => {
            data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
            data.dwProvFlags =
                WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4 | WTD_CACHE_ONLY_URL_RETRIEVAL;
        }
    }
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = WinVerifyTrust(
        INVALID_HANDLE_VALUE as _,
        &mut action,
        data as *mut WINTRUST_DATA as *mut c_void,
    ) as u32;
    let mut found = None;
    let mut chains = ChainRevocation::Unknown;
    if !data.hWVTStateData.is_null() {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !provider.is_null() {
            let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if !signer.is_null() {
                let certificate = WTHelperGetProvCertFromChain(signer, 0);
                if !certificate.is_null() && !(*certificate).pCert.is_null() {
                    let mut facts = signer_of(&*(*certificate).pCert);
                    chains = chain_revocation((*signer).pChainContext);
                    if (*signer).csCounterSigners > 0 && !(*signer).pasCounterSigners.is_null() {
                        let counter = &*(*signer).pasCounterSigners;
                        facts.timestamp = parse::filetime_to_unix(filetime(&counter.sftVerifyAsOf))
                            .or_else(|| parse::filetime_to_unix(filetime(&(*signer).sftVerifyAsOf)));
                        // Every countersigner's chain, not only the first (round 4, N5).
                        let count = ((*signer).csCounterSigners as usize).min(MAX_COUNTER_SIGNERS);
                        if count < (*signer).csCounterSigners as usize {
                            chains = ChainRevocation::Unknown;
                        }
                        for i in 0..count {
                            let counter = &*(*signer).pasCounterSigners.add(i);
                            chains = signer::both(chains, chain_revocation(counter.pChainContext));
                        }
                    }
                    found = Some(facts);
                }
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(
        INVALID_HANDLE_VALUE as _,
        &mut action,
        data as *mut WINTRUST_DATA as *mut c_void,
    );
    (result, found, chains)
}

/// The embedded signature of the open file `file` (named `path`).
fn embedded(path: &Path, file: &File, pass: Pass) -> (u32, Option<Signer>, ChainRevocation) {
    let path_w = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path_w.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: null_mut(),
    };
    // SAFETY: zero is a valid bit pattern for this plain-data struct; `info` and the path outlive the call.
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        verify(&mut data, pass)
    }
}

/// The catalog signature of the open file `file`, when a catalog on this machine lists its hash (SHA-256 catalogs
/// first, then SHA-1). `None` when no catalog does.
fn catalog(path: &Path, file: &File, pass: Pass) -> Option<(u32, Option<Signer>, ChainRevocation)> {
    let path_w = wide(path);
    let handle = file.as_raw_handle() as HANDLE;
    for algorithm in [Some("SHA256"), None] {
        let algorithm_w = algorithm.map(wide);
        // SAFETY: every buffer outlives the calls that use it; the admin context and the catalog context are
        // released below on every path.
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
                        let tag = wide(hex(&hash[..size as usize]).to_ascii_uppercase());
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
                        result = Some(verify(&mut data, pass));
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

/// The signature of a file read from its open handle (contract D28): the embedded signature, or, when there is
/// none, a catalog signature (`source`). A signature that is valid as signed is checked a second time, through the
/// same handle and the same source, for revoked certificates in the local cache (`revocation`); a revoked one makes
/// it `invalid`. Signer text is cleaned.
pub fn inspect(path: &Path, file: &File) -> Inspected {
    let (mut result, mut signer, _) = embedded(path, file, Pass::Plain);
    let timestamped = |s: &Option<Signer>| s.as_ref().is_some_and(|s| s.timestamp.is_some());
    let mut state = parse::signature_state_of(result, timestamped(&signer));
    let mut from = Some(source::EMBEDDED);
    if state == signature_state::UNSIGNED {
        from = None;
        if let Some((catalog_result, catalog_signer, _)) = catalog(path, file, Pass::Plain) {
            result = catalog_result;
            signer = catalog_signer;
            state = parse::signature_state_of(result, timestamped(&signer));
            from = Some(source::CATALOG);
        }
    }
    if state == signature_state::UNSIGNED {
        from = None;
    }
    let second = (state == signature_state::TRUSTED).then(|| match from {
        Some(source::CATALOG) => catalog(path, file, Pass::Revocation).map(|(r, _, chains)| (r, chains)),
        _ => {
            let (r, _, chains) = embedded(path, file, Pass::Revocation);
            Some((r, chains))
        }
    });
    let (state, revocation) = signer::with_revocation(state, result, second.flatten());
    let text = |s: &str| Some(clean_text(s)).filter(|s| !s.is_empty());
    let signer = signer.filter(|_| state != signature_state::UNSIGNED);
    Inspected {
        evidence: SignatureEvidence {
            state: state.to_string(),
            subject: signer.as_ref().and_then(|s| text(&s.subject)),
            thumbprint: signer.as_ref().map(|s| s.thumbprint.clone()).filter(|t| !t.is_empty()),
            issuer: signer.as_ref().and_then(|s| text(&s.issuer)),
            timestamp: signer.as_ref().and_then(|s| s.timestamp).map(rfc3339_unix),
            revocation: Some(revocation.to_string()),
            source: from.map(str::to_string),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::win::{open_without_waiting, NoWaitOpen};

    fn open(path: &Path) -> File {
        open_without_waiting(path, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(2))).unwrap()
    }

    #[test]
    fn a_catalog_signed_windows_program_is_trusted() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let path = Path::new(&windows).join(r"System32\whoami.exe");
        let found = inspect(&path, &open(&path));
        assert_eq!(found.evidence.state, "trusted", "{found:?}");
        assert!(
            found.evidence.subject.as_deref().unwrap_or("").contains("Microsoft"),
            "{found:?}"
        );
        assert!(
            found.evidence.issuer.as_deref().unwrap_or("").contains("Microsoft"),
            "{found:?}"
        );
        assert_eq!(found.evidence.thumbprint.as_deref().map(str::len), Some(40));
        assert_eq!(found.evidence.source.as_deref(), Some("catalog"));
        assert!(
            matches!(found.evidence.revocation.as_deref(), Some("good" | "offline")),
            "{found:?}"
        );
    }

    #[test]
    fn an_unsigned_file_is_unsigned() {
        let dir = std::env::temp_dir().join(format!("itkj-jit-evidence-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plain.exe");
        std::fs::write(&path, b"MZ not really a program").unwrap();
        let found = inspect(&path, &open(&path));
        assert_eq!(found.evidence.state, "unsigned", "{found:?}");
        assert!(found.evidence.subject.is_none());
        assert_eq!(found.evidence.source, None);
        assert_eq!(found.evidence.revocation.as_deref(), Some("not_checked"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
