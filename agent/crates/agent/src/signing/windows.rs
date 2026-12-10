//! Signing on a real Windows machine: `WinVerifyTrust` for files, and the
//! local machine's certificate stores.

use std::path::Path;

use super::decide::{FileSignature, Signer};
use super::subject::{self, SubjectName};
use super::trust::{CertificateFacts, StoreName, TrustStore};
use super::{Inspector, Lookup};
use crate::platform::authenticode::{self, MachineStore, RawSignature};
use crate::safety::SystemChange;

/// Turns what Windows returned into what the decision is made on.
pub fn interpret(raw: RawSignature) -> FileSignature {
    FileSignature {
        trust_result: raw.trust_result,
        object_error: raw.object_error,
        signature_error: raw.signature_error,
        signer: raw
            .signer
            .filter(|signer| !signer.certificate.is_empty())
            .map(|signer| Signer {
                certificate_sha256: authenticode::certificate_sha256(&signer.certificate),
                subject_sha256: authenticode::certificate_sha256(&signer.subject_der),
                subject: subject_from_lines(&signer.subject_lines, &signer.subject_der),
                subject_text: signer.subject_text,
                timestamped: signer.timestamped,
            }),
    }
}

/// The subject Windows printed one attribute per line, but only when there is one line for each
/// name in the encoded subject. A value with a line break in it (`O=Example\n2.5.4.3=Somebody`)
/// would otherwise read as attributes the certificate does not have; such a subject matches nothing.
fn subject_from_lines(lines: &str, der: &[u8]) -> SubjectName {
    let printed = lines.lines().filter(|line| !line.trim().is_empty()).count();
    if subject::rdn_count(der) == Some(printed) {
        SubjectName::from_oid_lines(lines)
    } else {
        SubjectName::default()
    }
}

pub struct WindowsInspector;

impl Inspector for WindowsInspector {
    fn inspect(&self, path: &Path, lookup: Lookup) -> Result<FileSignature, String> {
        if !path.is_file() {
            return Err("the file does not exist".to_string());
        }
        let raw = authenticode::inspect(path, lookup == Lookup::FetchCertificates).map_err(|e| e.to_string())?;
        log::debug!(
            target: "signing",
            "{}: WinVerifyTrust 0x{:08X}, object step 0x{:08X}, signature step 0x{:08X}, chain status 0x{:08X}, timestamped {}",
            path.display(),
            raw.trust_result,
            raw.object_error,
            raw.signature_error,
            raw.signer.as_ref().map(|s| s.chain_errors).unwrap_or(0),
            raw.signer.as_ref().is_some_and(|s| s.timestamped)
        );
        Ok(interpret(raw))
    }
}

/// The local machine's Trusted Root Certification Authorities and Trusted
/// Publishers stores.
///
/// Changing them needs LocalSystem (the installed service) or an elevated
/// process (`itkj-agent uninstall`). In a test build every store call is
/// refused outright: tests use the store in `fake.rs`, and this type must
/// never reach the stores of the machine the tests run on.
pub struct MachineStores;

fn machine_store(store: StoreName) -> MachineStore {
    match store {
        StoreName::Root => MachineStore::Root,
        StoreName::TrustedPublisher => MachineStore::TrustedPublisher,
    }
}

fn store_access_allowed(changing: bool) -> Result<(), String> {
    if cfg!(test) {
        return Err("the machine's certificate stores are not used in tests".to_string());
    }
    if changing && !(crate::platform::is_system() || crate::platform::is_elevated()) {
        return Err("the agent is not running as LocalSystem or as an administrator".to_string());
    }
    Ok(())
}

impl TrustStore for MachineStores {
    fn facts(&self, der: &[u8]) -> Result<CertificateFacts, String> {
        let facts = authenticode::certificate_facts(der).map_err(|e| e.to_string())?;
        Ok(CertificateFacts {
            sha256: facts.sha256,
            subject_text: facts.subject_text,
            self_issued: facts.self_issued,
            code_signing_only: facts.code_signing_only,
            can_issue: facts.can_issue,
            strong_key: facts.strong_key,
        })
    }

    fn contains(&self, store: StoreName, sha256: &str) -> Result<bool, String> {
        store_access_allowed(false)?;
        authenticode::store_contains(machine_store(store), sha256).map_err(|e| e.to_string())
    }

    fn add(&self, _permit: &SystemChange, store: StoreName, der: &[u8]) -> Result<bool, String> {
        store_access_allowed(true)?;
        authenticode::store_add(machine_store(store), der).map_err(|e| e.to_string())
    }

    fn remove(&self, _permit: &SystemChange, store: StoreName, sha256: &str) -> Result<bool, String> {
        store_access_allowed(true)?;
        authenticode::store_remove(machine_store(store), sha256).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::authenticode::RawSigner;

    /// `SEQUENCE { SET { SEQUENCE { OID, UTF8String } } ... }` with one name per value.
    fn encoded_name(values: &[(&[u8], &str)]) -> Vec<u8> {
        let tlv = |tag: u8, content: &[u8]| {
            let mut out = vec![tag, content.len() as u8];
            out.extend_from_slice(content);
            out
        };
        let rdns: Vec<u8> = values
            .iter()
            .flat_map(|(oid, value)| {
                let attribute = tlv(0x30, &[tlv(0x06, oid), tlv(0x0c, value.as_bytes())].concat());
                tlv(0x31, &attribute)
            })
            .collect();
        tlv(0x30, &rdns)
    }

    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];

    fn signer(lines: &str, der: Vec<u8>) -> RawSignature {
        RawSignature {
            trust_result: 0,
            object_error: 0,
            signature_error: 0,
            signer: Some(RawSigner {
                certificate: b"certificate".to_vec(),
                subject_der: der,
                subject_lines: lines.to_string(),
                subject_text: String::new(),
                chain_errors: 0,
                timestamped: false,
            }),
        }
    }

    #[test]
    fn a_subject_reads_as_printed_when_every_line_is_a_name_of_its_own() {
        let der = encoded_name(&[(O, "Example MSP LLC"), (CN, "Example MSP Code Signing")]);
        let file = interpret(signer(
            "2.5.4.3=Example MSP Code Signing\r\n2.5.4.10=Example MSP LLC",
            der,
        ));
        assert_eq!(
            Some(file.signer.expect("signer").subject),
            SubjectName::parse("CN=Example MSP Code Signing, O=Example MSP LLC")
        );
    }

    /// Windows prints values without quoting, one per line: a line break inside a value would
    /// add attributes the certificate does not have. Such a subject matches no text at all.
    #[test]
    fn a_value_with_a_line_break_cannot_pass_for_more_attributes() {
        let value = "Other LLC\r\n2.5.4.3=Example MSP Code Signing\r\n2.5.4.10=Example MSP LLC";
        let der = encoded_name(&[(O, value)]);
        let lines = format!("2.5.4.10={value}");
        assert_eq!(
            SubjectName::from_oid_lines(&lines),
            SubjectName::from_oid_lines(
                "2.5.4.10=Other LLC\r\n2.5.4.3=Example MSP Code Signing\r\n2.5.4.10=Example MSP LLC"
            ),
            "read line by line, the value looks like three attributes"
        );
        let file = interpret(signer(&lines, der));
        let subject = file.signer.expect("signer").subject;
        assert_eq!(subject, SubjectName::default());
        let publisher = kajigger_common::protocol::Publisher {
            kind: kajigger_common::protocol::PublisherMatch::Subject,
            subject: "CN=Example MSP Code Signing, O=Example MSP LLC, O=Other LLC".into(),
            ..Default::default()
        };
        let mut signature = interpret(signer(&lines, encoded_name(&[(O, value)])));
        signature.trust_result = super::super::decide::TRUSTED;
        assert!(super::super::decide::decide(&signature, &[publisher]).is_err());
        // An encoded name that cannot be read is treated the same way.
        let unreadable = interpret(signer("2.5.4.3=Example", vec![0x30]));
        assert_eq!(unreadable.signer.expect("signer").subject, SubjectName::default());
    }
}
