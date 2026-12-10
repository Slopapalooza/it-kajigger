//! Authenticode signatures and the machine's certificate stores (Windows).
//!
//! Like `win.rs`, this file only talks to Windows and reports what it
//! said. What the answers mean is decided in `crate::signing`, in code that
//! is tested without any of this.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{GetLastError, CRYPT_E_EXISTS, ERROR_FILE_NOT_FOUND, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{
    CertAddEncodedCertificateToStore, CertCloseStore, CertCompareCertificateName, CertCreateCertificateContext,
    CertDeleteCertificateFromStore, CertEnumCertificatesInStore, CertFindExtension, CertFreeCertificateContext,
    CertGetEnhancedKeyUsage, CertGetIntendedKeyUsage, CertGetPublicKeyLength, CertNameToStrW, CertOpenStore,
    CryptDecodeObject, CERT_BASIC_CONSTRAINTS2_INFO, CERT_CONTEXT, CERT_CRL_SIGN_KEY_USAGE,
    CERT_KEY_CERT_SIGN_KEY_USAGE, CERT_NAME_STR_CRLF_FLAG, CERT_NAME_STR_NO_QUOTING_FLAG, CERT_NAME_STR_REVERSE_FLAG,
    CERT_OID_NAME_STR, CERT_STORE_ADD_NEW, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_X500_NAME_STR, CRYPT_INTEGER_BLOB, CTL_USAGE,
    HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    TRUSTERROR_STEP_FINAL_OBJPROV, TRUSTERROR_STEP_FINAL_SIGPROV, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};

use super::win::wide;

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// What `WinVerifyTrust` found in a file.
#[derive(Debug, Clone, Default)]
pub struct RawSignature {
    /// The return value of `WinVerifyTrust` (0 means the Authenticode policy is satisfied).
    pub trust_result: u32,
    /// Error of the step that reads the file and its signature (0 = fine). A file changed
    /// after signing fails here: its digest is no longer the signed one.
    pub object_error: u32,
    /// Error of the step that checks the signature itself (0 = fine).
    pub signature_error: u32,
    pub signer: Option<RawSigner>,
}

/// The certificate that made the (first) signature.
#[derive(Debug, Clone, Default)]
pub struct RawSigner {
    /// The certificate in its DER encoding.
    pub certificate: Vec<u8>,
    /// The subject name in its DER encoding (the certificate's `Subject` blob).
    pub subject_der: Vec<u8>,
    /// The subject, one attribute per line as `<dotted OID>=<value>`, unquoted.
    pub subject_lines: String,
    /// The subject the way Windows shows it (`CN=..., O=..., C=..`).
    pub subject_text: String,
    /// `dwErrorStatus` of the certificate chain Windows built while verifying (`CERT_TRUST_*` bits).
    pub chain_errors: u32,
    /// The signature carries a timestamp countersignature.
    pub timestamped: bool,
}

/// Converts a certificate name to text with `CertNameToStrW`.
///
/// # Safety
/// `name` must point at a valid name blob.
unsafe fn name_to_string(name: *const CRYPT_INTEGER_BLOB, flags: u32) -> String {
    let needed = CertNameToStrW(X509_ASN_ENCODING, name, flags, null_mut(), 0);
    if needed <= 1 {
        return String::new();
    }
    let mut buffer = vec![0u16; needed as usize];
    let written = CertNameToStrW(X509_ASN_ENCODING, name, flags, buffer.as_mut_ptr(), needed);
    let len = (written as usize).saturating_sub(1).min(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

/// The two forms of a certificate's subject used here.
///
/// # Safety
/// `context` must be a valid certificate context.
unsafe fn subject_of(context: &CERT_CONTEXT) -> (String, String) {
    if context.pCertInfo.is_null() {
        return (String::new(), String::new());
    }
    let subject = &(*context.pCertInfo).Subject;
    (
        name_to_string(
            subject,
            CERT_OID_NAME_STR | CERT_NAME_STR_CRLF_FLAG | CERT_NAME_STR_NO_QUOTING_FLAG,
        ),
        name_to_string(subject, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG),
    )
}

/// The encoded subject name, exactly as it stands in the certificate.
///
/// # Safety
/// `context` must be a valid certificate context.
unsafe fn subject_der_of(context: &CERT_CONTEXT) -> Vec<u8> {
    if context.pCertInfo.is_null() {
        return Vec::new();
    }
    let subject = &(*context.pCertInfo).Subject;
    if subject.pbData.is_null() {
        return Vec::new();
    }
    std::slice::from_raw_parts(subject.pbData, subject.cbData as usize).to_vec()
}

/// # Safety
/// `context` must be a valid certificate context.
unsafe fn der_of(context: &CERT_CONTEXT) -> Vec<u8> {
    if context.pbCertEncoded.is_null() {
        return Vec::new();
    }
    std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize).to_vec()
}

/// Asks Windows about the embedded Authenticode signature of a file.
///
/// `WinVerifyTrust` is called with the generic Authenticode action, no
/// user interface, and no revocation checks. With `allow_network` false it
/// also fetches nothing, so the answer does not depend on the device being
/// online; with true, Windows may download issuer and root certificates it
/// is missing. The verification state is kept open long enough to read who
/// signed and which steps failed, then closed.
pub fn inspect(path: &Path, allow_network: bool) -> io::Result<RawSignature> {
    let path_w = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path_w.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;
    if !allow_network {
        data.dwProvFlags |= WTD_CACHE_ONLY_URL_RETRIEVAL;
    }
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: `data`, `file`, and the path buffer outlive both calls; the
    // pointers Windows hands back are only read between the verify call and
    // the close call, which is when they are valid.
    unsafe {
        let trust_result = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut c_void,
        ) as u32;
        let mut out = RawSignature {
            trust_result,
            // Without the provider data nothing is known about the steps.
            object_error: trust_result,
            signature_error: trust_result,
            signer: None,
        };
        if !data.hWVTStateData.is_null() {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !provider.is_null() {
                let steps = if (*provider).padwTrustStepErrors.is_null() {
                    &[][..]
                } else {
                    std::slice::from_raw_parts((*provider).padwTrustStepErrors, (*provider).cdwTrustStepErrors as usize)
                };
                if let (Some(object), Some(signature)) = (
                    steps.get(TRUSTERROR_STEP_FINAL_OBJPROV as usize),
                    steps.get(TRUSTERROR_STEP_FINAL_SIGPROV as usize),
                ) {
                    out.object_error = *object;
                    out.signature_error = *signature;
                }
                let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
                if !signer.is_null() {
                    let certificate = WTHelperGetProvCertFromChain(signer, 0);
                    if !certificate.is_null() && !(*certificate).pCert.is_null() {
                        let context = &*(*certificate).pCert;
                        let (subject_lines, subject_text) = subject_of(context);
                        out.signer = Some(RawSigner {
                            certificate: der_of(context),
                            subject_der: subject_der_of(context),
                            subject_lines,
                            subject_text,
                            chain_errors: if (*signer).pChainContext.is_null() {
                                0
                            } else {
                                (*(*signer).pChainContext).TrustStatus.dwErrorStatus
                            },
                            timestamped: (*signer).csCounterSigners > 0,
                        });
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut c_void,
        );
        Ok(out)
    }
}

/// Lowercase hex SHA-256 of a certificate's DER encoding: the form in which certificates are pinned.
pub fn certificate_sha256(der: &[u8]) -> String {
    crate::selfupdate::hex(&Sha256::digest(der))
}

/// What a certificate says about itself, read without any store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateFacts {
    pub sha256: String,
    pub subject_text: String,
    /// Subject and issuer are the same name.
    pub self_issued: bool,
    /// The certificate names its purposes and code signing is the only one.
    pub code_signing_only: bool,
    /// The certificate could act as a certificate authority: its basic constraints say so (or come in the old,
    /// deprecated form), its key usage allows signing certificates or revocation lists, or it has neither
    /// extension to say otherwise.
    pub can_issue: bool,
    /// An RSA key of at least 2048 bits or an elliptic-curve key of at least 256 bits.
    pub strong_key: bool,
}

/// Whether a certificate could issue others, from what its extensions say: `basic_constraints_ca` is
/// `None` without the extension (and `Some(true)` when it cannot be read), `key_usage` is `None`
/// without the extension. Windows accepts a certificate without basic constraints as an issuer, so
/// such a certificate counts as able to issue unless its key usage rules that out.
pub fn can_issue(basic_constraints_ca: Option<bool>, old_basic_constraints: bool, key_usage: Option<u8>) -> bool {
    const SIGNS_CERTIFICATES: u8 = (CERT_KEY_CERT_SIGN_KEY_USAGE | CERT_CRL_SIGN_KEY_USAGE) as u8;
    if old_basic_constraints || basic_constraints_ca == Some(true) {
        return true;
    }
    match key_usage {
        Some(bits) => bits & SIGNS_CERTIFICATES != 0,
        None => basic_constraints_ca.is_none(),
    }
}

/// Whether a public key is strong enough for a certificate the whole machine trusts.
pub fn is_strong_key(algorithm_oid: &str, bits: u32) -> bool {
    match algorithm_oid {
        OID_RSA_KEY => bits >= 2048,
        OID_EC_KEY => bits >= 256,
        _ => false,
    }
}

const OID_RSA_KEY: &str = "1.2.840.113549.1.1.1";
const OID_EC_KEY: &str = "1.2.840.10045.2.1";

/// An owned certificate context.
struct Context(*const CERT_CONTEXT);

impl Context {
    fn from_der(der: &[u8]) -> io::Result<Context> {
        let len = u32::try_from(der.len()).map_err(|_| io::Error::other("the certificate is too large"))?;
        // SAFETY: the pointer and length describe `der`; the context copies the bytes.
        let context = unsafe { CertCreateCertificateContext(ENCODING, der.as_ptr(), len) };
        if context.is_null() {
            return Err(io::Error::other("this is not a certificate"));
        }
        Ok(Context(context))
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context was created by this type and is released once.
        unsafe {
            CertFreeCertificateContext(self.0);
        }
    }
}

const OID_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";

/// Reads the facts the agent checks before it adds a certificate to a trust store.
pub fn certificate_facts(der: &[u8]) -> io::Result<CertificateFacts> {
    let context = Context::from_der(der)?;
    // SAFETY: the context is valid until `context` is dropped at the end of
    // this function, and every buffer is sized by the call that fills it. The
    // extensions and the key's algorithm point into the context.
    unsafe {
        let cert = &*context.0;
        let info = &*cert.pCertInfo;
        let (_, subject_text) = subject_of(cert);
        let self_issued = CertCompareCertificateName(X509_ASN_ENCODING, &info.Subject, &info.Issuer) != 0;

        // A certificate that names no purposes is good for all of them, and
        // then the list stays empty.
        let mut size = 0u32;
        let mut usages: Vec<String> = Vec::new();
        if CertGetEnhancedKeyUsage(cert, 0, null_mut(), &mut size) != 0 && size > 0 {
            // The buffer holds a CTL_USAGE followed by the strings it points at.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let usage = buffer.as_mut_ptr() as *mut CTL_USAGE;
            if CertGetEnhancedKeyUsage(cert, 0, usage, &mut size) != 0 {
                let count = (*usage).cUsageIdentifier as usize;
                for i in 0..count {
                    let oid = *(*usage).rgpszUsageIdentifier.add(i);
                    if !oid.is_null() {
                        usages.push(
                            std::ffi::CStr::from_ptr(oid as *const core::ffi::c_char)
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
            }
        }
        let extension = |oid: &core::ffi::CStr| {
            let found = CertFindExtension(oid.as_ptr() as *const u8, info.cExtension, info.rgExtension);
            (!found.is_null()).then(|| &*found)
        };
        // A value that cannot be decoded counts as "may issue": the certificate is then not added.
        let basic_constraints_ca = extension(c"2.5.29.19").map(|ext| {
            let mut decoded: CERT_BASIC_CONSTRAINTS2_INFO = std::mem::zeroed();
            let mut size = std::mem::size_of::<CERT_BASIC_CONSTRAINTS2_INFO>() as u32;
            CryptDecodeObject(
                X509_ASN_ENCODING,
                X509_BASIC_CONSTRAINTS2,
                ext.Value.pbData,
                ext.Value.cbData,
                0,
                &mut decoded as *mut CERT_BASIC_CONSTRAINTS2_INFO as *mut c_void,
                &mut size,
            ) == 0
                || decoded.fCA != 0
        });
        let old_basic_constraints = extension(c"2.5.29.10").is_some();
        let mut key_usage = [0u8; 2];
        let key_usage =
            (CertGetIntendedKeyUsage(X509_ASN_ENCODING, info, key_usage.as_mut_ptr(), 2) != 0).then_some(key_usage[0]);
        let key_bits = CertGetPublicKeyLength(X509_ASN_ENCODING, &info.SubjectPublicKeyInfo);
        let key_algorithm = if info.SubjectPublicKeyInfo.Algorithm.pszObjId.is_null() {
            String::new()
        } else {
            std::ffi::CStr::from_ptr(info.SubjectPublicKeyInfo.Algorithm.pszObjId as *const core::ffi::c_char)
                .to_string_lossy()
                .into_owned()
        };
        Ok(CertificateFacts {
            sha256: certificate_sha256(der),
            subject_text,
            self_issued,
            code_signing_only: !usages.is_empty() && usages.iter().all(|u| u == OID_CODE_SIGNING),
            can_issue: can_issue(basic_constraints_ca, old_basic_constraints, key_usage),
            strong_key: is_strong_key(&key_algorithm, key_bits),
        })
    }
}

/// The two machine stores the agent may add a publisher's certificate to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineStore {
    /// Trusted Root Certification Authorities.
    Root,
    /// Trusted Publishers.
    TrustedPublisher,
}

impl MachineStore {
    fn system_name(self) -> &'static str {
        match self {
            MachineStore::Root => "Root",
            MachineStore::TrustedPublisher => "TrustedPublisher",
        }
    }
}

/// An open local-machine certificate store.
struct Store(HCERTSTORE);

impl Store {
    fn open_with(store: MachineStore, flags: u32) -> io::Result<Store> {
        let name = wide(store.system_name());
        // SAFETY: the name is NUL-terminated and outlives the call.
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | flags,
                name.as_ptr() as *const c_void,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Store(handle))
    }

    /// Opens a store to look into it: only if it exists, and read-only.
    /// `None` when there is no such store yet, which means it holds nothing.
    fn open_to_read(store: MachineStore) -> io::Result<Option<Store>> {
        match Store::open_with(store, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG) {
            Ok(store) => Ok(Some(store)),
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Opens a store to change it, letting Windows create it first.
    ///
    /// On a fresh Windows nothing was ever added to Trusted Publishers and
    /// its registry key does not exist. Opened "only if it exists", such a
    /// store still opens (it has read-only members, group policy among
    /// them) but has nowhere to write to, and an add is refused with
    /// "access is denied". Without that flag Windows creates the place to
    /// write to, as it does for every other program that adds a certificate.
    fn open_to_change(store: MachineStore) -> io::Result<Store> {
        Store::open_with(store, 0)
    }

    /// The certificate with this SHA-256 in the store. The caller owns the
    /// returned context (free it, or hand it to a call that does).
    fn find(&self, sha256: &str) -> Option<*const CERT_CONTEXT> {
        let mut previous: *const CERT_CONTEXT = null();
        loop {
            // SAFETY: the store is open; the call frees `previous` and
            // returns the next context or null at the end.
            let next = unsafe { CertEnumCertificatesInStore(self.0, previous) };
            if next.is_null() {
                return None;
            }
            // SAFETY: `next` is a valid context until it is freed.
            let der = unsafe { der_of(&*next) };
            if certificate_sha256(&der).eq_ignore_ascii_case(sha256) {
                return Some(next);
            }
            previous = next;
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this type and is closed once.
        unsafe {
            CertCloseStore(self.0, 0);
        }
    }
}

/// Whether the store holds the certificate with this SHA-256.
pub fn store_contains(store: MachineStore, sha256: &str) -> io::Result<bool> {
    let Some(store) = Store::open_to_read(store)? else {
        return Ok(false);
    };
    match store.find(sha256) {
        Some(context) => {
            // SAFETY: the context came from the enumeration and is released once.
            unsafe {
                CertFreeCertificateContext(context);
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Adds a certificate unless the store already holds it. Returns true
/// when it was added, false when it was already there.
pub fn store_add(store: MachineStore, der: &[u8]) -> io::Result<bool> {
    let len = u32::try_from(der.len()).map_err(|_| io::Error::other("the certificate is too large"))?;
    let store = Store::open_to_change(store)?;
    // SAFETY: the pointer and length describe `der`; no context is requested back.
    let added = unsafe {
        CertAddEncodedCertificateToStore(store.0, ENCODING, der.as_ptr(), len, CERT_STORE_ADD_NEW, null_mut())
    };
    if added != 0 {
        return Ok(true);
    }
    // SAFETY: reads the calling thread's last error.
    if unsafe { GetLastError() } == CRYPT_E_EXISTS as u32 {
        return Ok(false);
    }
    Err(io::Error::last_os_error())
}

/// Removes the certificate with this SHA-256. Returns false when the store did not hold it.
pub fn store_remove(store: MachineStore, sha256: &str) -> io::Result<bool> {
    let store = Store::open_to_change(store)?;
    let Some(context) = store.find(sha256) else {
        return Ok(false);
    };
    // SAFETY: the call frees the context whether or not it succeeds.
    if unsafe { CertDeleteCertificateFromStore(context) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a certificate that says it is an end certificate stays out of the issuers: Windows takes
    /// one without basic constraints as a possible issuer.
    #[test]
    fn what_may_issue_certificates() {
        const DIGITAL_SIGNATURE: u8 = 0x80;
        const CERT_SIGN: u8 = CERT_KEY_CERT_SIGN_KEY_USAGE as u8;
        const CRL_SIGN: u8 = CERT_CRL_SIGN_KEY_USAGE as u8;
        assert!(!can_issue(Some(false), false, Some(DIGITAL_SIGNATURE)));
        assert!(!can_issue(Some(false), false, None));
        assert!(!can_issue(None, false, Some(DIGITAL_SIGNATURE)));
        assert!(can_issue(Some(true), false, Some(DIGITAL_SIGNATURE)));
        assert!(can_issue(Some(false), false, Some(DIGITAL_SIGNATURE | CERT_SIGN)));
        assert!(can_issue(Some(false), false, Some(CRL_SIGN)));
        assert!(can_issue(None, false, None), "nothing says it is an end certificate");
        assert!(
            can_issue(Some(false), true, Some(DIGITAL_SIGNATURE)),
            "the old basic constraints"
        );
    }

    #[test]
    fn strong_keys() {
        assert!(is_strong_key("1.2.840.113549.1.1.1", 2048));
        assert!(is_strong_key("1.2.840.113549.1.1.1", 4096));
        assert!(!is_strong_key("1.2.840.113549.1.1.1", 1024));
        assert!(is_strong_key("1.2.840.10045.2.1", 256));
        assert!(!is_strong_key("1.2.840.10045.2.1", 192));
        assert!(!is_strong_key("1.2.840.10040.4.1", 3072), "DSA");
        assert!(!is_strong_key("", 4096));
    }
}
