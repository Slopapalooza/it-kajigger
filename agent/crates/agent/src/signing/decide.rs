//! The decision: is this file signed by a publisher the server named?
//!
//! [`decide`] is a pure function over [`FileSignature`], which holds what
//! Windows said about a file, so every rule of protocol section 10 is tested
//! here without a real file:
//!
//! - no signature, or one that does not fit the file any more: refused;
//! - a `certificate` publisher accepts exactly its certificate, whether or
//!   not Windows trusts it and whether or not it has expired, as long as the
//!   signature itself is intact;
//! - a `subject` publisher accepts a certificate with that subject only
//!   when Windows trusts its chain, and an expired one only when the
//!   signature has a timestamp from when it was valid;
//! - anything else: refused.

use base64::Engine;
use kajigger_common::protocol::{Publisher, PublisherMatch};
use sha2::{Digest, Sha256};

use super::subject::SubjectName;

// What `WinVerifyTrust` returns, as unsigned HRESULTs.
/// The Authenticode policy is satisfied: intact, trusted chain, valid or timestamped.
pub const TRUSTED: u32 = 0;
pub const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
pub const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
pub const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
/// The certificate has expired and no timestamp shows that it was signed in time.
pub const CERT_E_EXPIRED: u32 = 0x800B_0101;
/// The chain ends in a root this computer does not trust (a self-signed certificate, for one).
pub const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
/// No chain to a root could be built (an issuer's certificate is missing).
pub const CERT_E_CHAINING: u32 = 0x800B_010A;
pub const CERT_E_REVOKED: u32 = 0x800B_010C;
pub const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
pub const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
/// Windows could not open or read the file. The steps report no error then, and there is no signer.
pub const CRYPT_E_FILE_ERROR: u32 = 0x8009_2003;

/// What Windows said about a file's embedded signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSignature {
    /// The return value of `WinVerifyTrust`.
    pub trust_result: u32,
    /// Error of the step that reads the file and its signature (0 = fine).
    /// A file that was changed after signing fails here, with `TRUST_E_BAD_DIGEST`.
    pub object_error: u32,
    /// Error of the step that checks the signature itself (0 = fine).
    pub signature_error: u32,
    pub signer: Option<Signer>,
}

/// The certificate that signed the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// Lowercase hex SHA-256 of the certificate's DER encoding.
    pub certificate_sha256: String,
    /// Lowercase hex SHA-256 of the subject name's DER encoding.
    pub subject_sha256: String,
    /// The subject's attributes, for publishers that give their subject as text only.
    pub subject: SubjectName,
    /// The subject the way Windows shows it, for messages.
    pub subject_text: String,
    /// The signature carries a timestamp.
    pub timestamped: bool,
}

/// Why a file was accepted (for the log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// The signer is exactly a certificate the server named.
    Certificate { subject: String },
    /// The signer has a subject the server named and Windows trusts its chain.
    Subject { subject: String },
}

impl std::fmt::Display for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Accepted::Certificate { subject } => write!(f, "signed with the pinned certificate of {subject}"),
            Accepted::Subject { subject } => write!(f, "signed by {subject} with a certificate Windows trusts"),
        }
    }
}

/// The certificate a `certificate` publisher pins, as lowercase hex.
/// `sha256` is used when it is a SHA-256; otherwise it is computed from
/// `certificate`. `None` when the publisher names no certificate.
pub fn pinned_sha256(publisher: &Publisher) -> Option<String> {
    let stated: String = publisher
        .sha256
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if stated.len() == 64 && stated.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Some(stated);
    }
    certificate_der(publisher).map(|der| crate::selfupdate::hex(&Sha256::digest(der)))
}

/// The publisher's certificate, decoded.
pub fn certificate_der(publisher: &Publisher) -> Option<Vec<u8>> {
    let text: String = publisher.certificate.chars().filter(|c| !c.is_whitespace()).collect();
    if text.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()
        .filter(|der| !der.is_empty())
}

/// Whether the signer has the subject a `subject` publisher names.
///
/// A publisher with `subject_sha256` is decided by that alone: the SHA-256
/// of the signer's encoded subject name must be the same, and no text is
/// compared. Only a publisher without it (an older server) is compared by
/// its subject text, attribute by attribute and without regard to case.
fn has_subject(signer: &Signer, publisher: &Publisher) -> bool {
    let stated = publisher.subject_sha256.trim();
    if !stated.is_empty() {
        return stated.len() == 64 && stated.eq_ignore_ascii_case(&signer.subject_sha256);
    }
    SubjectName::parse(&publisher.subject).is_some_and(|wanted| wanted == signer.subject)
}

/// Whether a second look, in which Windows may download certificates it
/// is missing, could turn a refusal around. Windows keeps only the root
/// certificates a machine has needed so far and fetches others on demand,
/// which the first look (offline on purpose) does not do. That matters in
/// exactly one case: the signer has a subject the server named, and the only
/// thing missing is the chain to a root.
pub fn certificates_may_be_missing(signature: &FileSignature, publishers: &[Publisher]) -> bool {
    if signature.object_error != 0 || signature.signature_error != 0 {
        return false;
    }
    let Some(signer) = &signature.signer else {
        return false;
    };
    matches!(signature.trust_result, CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING)
        && publishers
            .iter()
            .any(|publisher| publisher.kind == PublisherMatch::Subject && has_subject(signer, publisher))
}

fn short(sha256: &str) -> &str {
    sha256.get(..16).unwrap_or(sha256)
}

/// Decides whether a file with this signature may be installed, given
/// the publishers the server named. The error is the reason in plain words.
pub fn decide(signature: &FileSignature, publishers: &[Publisher]) -> Result<Accepted, String> {
    if matches!(
        signature.trust_result,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    ) {
        return Err("the file is not signed".to_string());
    }
    if signature.object_error != 0 || signature.signature_error != 0 || signature.trust_result == TRUST_E_BAD_DIGEST {
        return Err("the file's signature is damaged, or the file was changed after it was signed".to_string());
    }
    if signature.trust_result == CRYPT_E_FILE_ERROR {
        return Err(
            "Windows could not open the file to check its signature; another program may be using it".to_string(),
        );
    }
    let Some(signer) = &signature.signer else {
        return Err("Windows could not tell who signed the file".to_string());
    };
    // The signature fits the file. What is left open is who the signer is
    // and what Windows thinks of the certificate; only these answers are
    // understood, and anything else is refused rather than guessed at.
    match signature.trust_result {
        TRUSTED | CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING | CERT_E_EXPIRED => {}
        TRUST_E_EXPLICIT_DISTRUST => {
            return Err(format!(
                "the certificate of {} is on this computer's list of untrusted certificates",
                signer.subject_text
            ))
        }
        CERT_E_REVOKED => return Err(format!("the certificate of {} has been revoked", signer.subject_text)),
        other => {
            return Err(format!(
                "Windows could not verify the file's signature (code 0x{other:08X})"
            ))
        }
    }

    let mut near_miss: Option<String> = None;
    for publisher in publishers {
        match publisher.kind {
            PublisherMatch::Certificate => {
                // Pinned: this exact certificate, trusted by Windows or not, expired or not.
                if pinned_sha256(publisher).is_some_and(|pin| pin == signer.certificate_sha256) {
                    return Ok(Accepted::Certificate {
                        subject: signer.subject_text.clone(),
                    });
                }
            }
            PublisherMatch::Subject => {
                if !has_subject(signer, publisher) {
                    continue;
                }
                // The name is right; the certificate must also be one Windows
                // trusts. Zero covers an expired certificate with a timestamp
                // from when it was valid, and nothing else that is expired.
                match signature.trust_result {
                    TRUSTED => {
                        return Ok(Accepted::Subject {
                            subject: signer.subject_text.clone(),
                        })
                    }
                    CERT_E_EXPIRED => {
                        near_miss = Some(format!(
                            "the certificate of {} has expired and the signature has no timestamp from when it was valid",
                            signer.subject_text
                        ));
                    }
                    _ => {
                        near_miss = Some(format!(
                            "the file names {} as its signer, but the certificate does not lead to a certificate authority that Windows trusts",
                            signer.subject_text
                        ));
                    }
                }
            }
            PublisherMatch::Unknown => {}
        }
    }
    Err(near_miss.unwrap_or_else(|| {
        format!(
            "the file is signed by {} (certificate {}...), which is not a publisher this server named",
            signer.subject_text,
            short(&signer.certificate_sha256)
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUBJECT: &str = "CN=Example MSP Code Signing, O=Example MSP LLC, C=US";

    fn sha(seed: &str) -> String {
        crate::selfupdate::hex(&Sha256::digest(seed.as_bytes()))
    }

    fn signed_by(seed: &str, subject: &str, trust_result: u32) -> FileSignature {
        FileSignature {
            trust_result,
            object_error: 0,
            signature_error: 0,
            signer: Some(Signer {
                certificate_sha256: sha(seed),
                subject_sha256: subject_sha(subject),
                subject: SubjectName::parse(subject).expect("subject"),
                subject_text: subject.to_string(),
                timestamped: false,
            }),
        }
    }

    /// Stands in for the SHA-256 of a subject's encoded name.
    fn subject_sha(subject: &str) -> String {
        sha(&format!("encoded name of {subject}"))
    }

    /// A `subject` publisher from a current server: text for people, SHA-256 for the match.
    fn named_by_hash(subject: &str) -> Publisher {
        Publisher {
            kind: PublisherMatch::Subject,
            // What a Go server prints: no spaces, `ST`, backslashes.
            subject: subject.replace(", ", ","),
            subject_sha256: subject_sha(subject),
            ..Publisher::default()
        }
    }

    fn pin(seed: &str) -> Publisher {
        Publisher {
            kind: PublisherMatch::Certificate,
            sha256: sha(seed),
            subject: SUBJECT.to_string(),
            ..Publisher::default()
        }
    }

    fn named(subject: &str) -> Publisher {
        Publisher {
            kind: PublisherMatch::Subject,
            subject: subject.to_string(),
            ..Publisher::default()
        }
    }

    #[test]
    fn a_pinned_certificate_is_accepted_whatever_windows_thinks_of_it() {
        for result in [TRUSTED, CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, CERT_E_EXPIRED] {
            assert_eq!(
                decide(&signed_by("ours", SUBJECT, result), &[pin("ours")]),
                Ok(Accepted::Certificate {
                    subject: SUBJECT.to_string()
                }),
                "{result:#x}"
            );
        }
        // Among several publishers, and however the pin is written.
        let mut spaced = pin("ours");
        spaced.sha256 = sha("ours")
            .to_ascii_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect::<Vec<_>>()
            .join(":");
        let list = [pin("another"), named("CN=Somebody"), spaced];
        assert!(decide(&signed_by("ours", SUBJECT, CERT_E_UNTRUSTEDROOT), &list).is_ok());
    }

    #[test]
    fn the_pin_can_come_from_the_certificate_itself() {
        let der = b"not really a certificate, but bytes are bytes";
        let mut publisher = Publisher {
            kind: PublisherMatch::Certificate,
            certificate: base64::engine::general_purpose::STANDARD.encode(der),
            ..Publisher::default()
        };
        let expected = crate::selfupdate::hex(&Sha256::digest(der));
        assert_eq!(pinned_sha256(&publisher).as_deref(), Some(expected.as_str()));
        assert_eq!(certificate_der(&publisher).as_deref(), Some(&der[..]));
        // A stated SHA-256 is the pin when both are present.
        publisher.sha256 = sha("stated");
        assert_eq!(pinned_sha256(&publisher), Some(sha("stated")));
        // Nothing usable: the publisher pins nothing and matches nothing.
        let empty = Publisher {
            kind: PublisherMatch::Certificate,
            sha256: "abc".into(),
            certificate: "***".into(),
            ..Publisher::default()
        };
        assert_eq!(pinned_sha256(&empty), None);
        assert!(decide(&signed_by("ours", SUBJECT, TRUSTED), &[empty]).is_err());
    }

    #[test]
    fn another_certificate_is_refused_even_with_the_same_name() {
        let err = decide(&signed_by("theirs", SUBJECT, TRUSTED), &[pin("ours")]).expect_err("refused");
        assert_eq!(
            err,
            format!(
                "the file is signed by {SUBJECT} (certificate {}...), which is not a publisher this server named",
                &sha("theirs")[..16]
            )
        );
        // The subject stated beside a certificate pin is a label, not a second way in.
        assert!(decide(&signed_by("theirs", SUBJECT, CERT_E_UNTRUSTEDROOT), &[pin("ours")]).is_err());
    }

    #[test]
    fn a_named_subject_needs_a_chain_windows_trusts() {
        let publishers = [named("C=US,O=Example MSP LLC,CN=Example MSP Code Signing")];
        assert_eq!(
            decide(&signed_by("any", SUBJECT, TRUSTED), &publishers),
            Ok(Accepted::Subject {
                subject: SUBJECT.to_string()
            })
        );
        // Anyone can make a certificate with this name; without a trusted chain it is worth nothing.
        for result in [CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING] {
            let err = decide(&signed_by("any", SUBJECT, result), &publishers).expect_err("refused");
            assert!(
                err.contains("does not lead to a certificate authority that Windows trusts"),
                "{err}"
            );
        }
        // A different name with a perfectly good certificate is still not the publisher.
        let err = decide(
            &signed_by("any", "CN=Somebody Else, O=Other LLC, C=US", TRUSTED),
            &publishers,
        )
        .expect_err("refused");
        assert!(err.contains("is not a publisher this server named"), "{err}");
    }

    #[test]
    fn a_subject_hash_decides_when_the_server_sends_one() {
        let file = signed_by("any", SUBJECT, TRUSTED);
        assert_eq!(
            decide(&file, &[named_by_hash(SUBJECT)]),
            Ok(Accepted::Subject {
                subject: SUBJECT.to_string()
            })
        );
        let mut upper = named_by_hash(SUBJECT);
        upper.subject_sha256 = upper.subject_sha256.to_ascii_uppercase();
        assert!(decide(&file, &[upper]).is_ok());

        // The text is for people only: the right text with another hash does not match,
        // and the right hash matches whatever the text says.
        let mut other_hash = named_by_hash(SUBJECT);
        other_hash.subject_sha256 = subject_sha("CN=Somebody Else");
        assert!(decide(&file, &[other_hash]).is_err());
        let mut odd_text = named_by_hash(SUBJECT);
        odd_text.subject = "not even a subject".into();
        assert!(decide(&file, &[odd_text]).is_ok());
        // A hash that is not one matches nothing; it does not fall back to the text.
        let mut broken = named_by_hash(SUBJECT);
        broken.subject = SUBJECT.to_string();
        broken.subject_sha256 = "abc".into();
        assert!(decide(&file, &[broken]).is_err());

        // The chain rules are the same as for a subject given as text.
        let untrusted = signed_by("any", SUBJECT, CERT_E_UNTRUSTEDROOT);
        let err = decide(&untrusted, &[named_by_hash(SUBJECT)]).expect_err("refused");
        assert!(
            err.contains("does not lead to a certificate authority that Windows trusts"),
            "{err}"
        );
        assert!(certificates_may_be_missing(&untrusted, &[named_by_hash(SUBJECT)]));
        assert!(!certificates_may_be_missing(
            &untrusted,
            &[named_by_hash("CN=Somebody Else")]
        ));
    }

    #[test]
    fn an_older_server_names_the_subject_as_text() {
        let file = signed_by("any", SUBJECT, TRUSTED);
        // As a Go server prints it, in another case, and as Windows shows it.
        for text in [
            "CN=Example MSP Code Signing,O=Example MSP LLC,C=US",
            "cn=example msp code signing,o=EXAMPLE MSP LLC,c=us",
            SUBJECT,
        ] {
            assert!(decide(&file, &[named(text)]).is_ok(), "{text}");
        }
        assert!(decide(&file, &[named("CN=Example MSP Code Signing")]).is_err());
    }

    #[test]
    fn an_expired_certificate_needs_a_timestamp_unless_it_is_pinned() {
        // Windows answers "expired" only when no timestamp vouches for the
        // signature; with a valid timestamp its answer is "trusted".
        let expired = signed_by("any", SUBJECT, CERT_E_EXPIRED);
        let err = decide(&expired, &[named(SUBJECT)]).expect_err("refused");
        assert_eq!(
            err,
            format!(
                "the certificate of {SUBJECT} has expired and the signature has no timestamp from when it was valid"
            )
        );
        let mut timestamped = signed_by("any", SUBJECT, TRUSTED);
        if let Some(signer) = timestamped.signer.as_mut() {
            signer.timestamped = true;
        }
        assert!(decide(&timestamped, &[named(SUBJECT)]).is_ok());
        assert!(decide(&signed_by("ours", SUBJECT, CERT_E_EXPIRED), &[pin("ours")]).is_ok());
    }

    #[test]
    fn certificates_are_fetched_only_when_that_could_change_the_answer() {
        let named_publisher = [pin("ours"), named(SUBJECT)];
        // The right name, and all that is missing is the way to a root.
        for result in [CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING] {
            assert!(certificates_may_be_missing(
                &signed_by("any", SUBJECT, result),
                &named_publisher
            ));
        }
        // Accepted already, expired, or damaged: fetching changes nothing.
        for result in [TRUSTED, CERT_E_EXPIRED, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE] {
            assert!(!certificates_may_be_missing(
                &signed_by("any", SUBJECT, result),
                &named_publisher
            ));
        }
        let mut damaged = signed_by("any", SUBJECT, CERT_E_UNTRUSTEDROOT);
        damaged.object_error = TRUST_E_BAD_DIGEST;
        assert!(!certificates_may_be_missing(&damaged, &named_publisher));
        // Nobody named this subject: a self-signed build of an instance never goes to the network.
        assert!(!certificates_may_be_missing(
            &signed_by("ours", SUBJECT, CERT_E_UNTRUSTEDROOT),
            &[pin("ours")]
        ));
        assert!(!certificates_may_be_missing(
            &signed_by("any", "CN=Somebody Else", CERT_E_UNTRUSTEDROOT),
            &named_publisher
        ));
        assert!(!certificates_may_be_missing(
            &signed_by("any", SUBJECT, CERT_E_UNTRUSTEDROOT),
            &[]
        ));
    }

    #[test]
    fn unsigned_and_damaged_files_are_refused() {
        let publishers = [pin("ours"), named(SUBJECT)];
        for result in [
            TRUST_E_NOSIGNATURE,
            TRUST_E_SUBJECT_FORM_UNKNOWN,
            TRUST_E_PROVIDER_UNKNOWN,
        ] {
            let unsigned = FileSignature {
                trust_result: result,
                object_error: result,
                signature_error: 0,
                signer: None,
            };
            assert_eq!(
                decide(&unsigned, &publishers),
                Err("the file is not signed".to_string())
            );
        }

        let damaged = "the file's signature is damaged, or the file was changed after it was signed";
        // The digest in the signature is not the file's digest: the right signer does not help.
        let mut changed = signed_by("ours", SUBJECT, TRUST_E_BAD_DIGEST);
        changed.signature_error = TRUST_E_BAD_DIGEST;
        assert_eq!(decide(&changed, &publishers), Err(damaged.to_string()));
        // Either step failing is enough, whatever the overall answer says.
        let mut odd = signed_by("ours", SUBJECT, CERT_E_UNTRUSTEDROOT);
        odd.signature_error = TRUST_E_BAD_DIGEST;
        assert_eq!(decide(&odd, &publishers), Err(damaged.to_string()));
        let mut unreadable = signed_by("ours", SUBJECT, TRUSTED);
        unreadable.object_error = 0x8009_200D;
        assert_eq!(decide(&unreadable, &publishers), Err(damaged.to_string()));
        let mut plain = signed_by("ours", SUBJECT, TRUST_E_BAD_DIGEST);
        plain.signer = None;
        assert_eq!(decide(&plain, &publishers), Err(damaged.to_string()));

        let mut nobody = signed_by("ours", SUBJECT, TRUSTED);
        nobody.signer = None;
        assert_eq!(
            decide(&nobody, &publishers),
            Err("Windows could not tell who signed the file".to_string())
        );

        // Nothing is known about a file Windows could not open, so nothing is said about its signature.
        nobody.trust_result = CRYPT_E_FILE_ERROR;
        assert_eq!(
            decide(&nobody, &publishers),
            Err("Windows could not open the file to check its signature; another program may be using it".to_string())
        );
    }

    #[test]
    fn answers_the_agent_does_not_understand_are_refusals() {
        let publishers = [pin("ours"), named(SUBJECT)];
        assert_eq!(
            decide(&signed_by("ours", SUBJECT, TRUST_E_EXPLICIT_DISTRUST), &publishers),
            Err(format!(
                "the certificate of {SUBJECT} is on this computer's list of untrusted certificates"
            ))
        );
        assert_eq!(
            decide(&signed_by("ours", SUBJECT, CERT_E_REVOKED), &publishers),
            Err(format!("the certificate of {SUBJECT} has been revoked"))
        );
        assert_eq!(
            decide(&signed_by("ours", SUBJECT, 0x8009_6005), &publishers),
            Err("Windows could not verify the file's signature (code 0x80096005)".to_string())
        );
    }

    #[test]
    fn nothing_matches_an_empty_or_unknown_list() {
        let file = signed_by("ours", SUBJECT, TRUSTED);
        assert!(decide(&file, &[]).is_err());
        let unknown = Publisher {
            kind: PublisherMatch::Unknown,
            sha256: sha("ours"),
            subject: SUBJECT.to_string(),
            ..Publisher::default()
        };
        assert!(decide(&file, &[unknown]).is_err());
        // A subject that cannot be read, or an empty one, matches nothing.
        assert!(decide(&file, &[named("Example MSP"), named("")]).is_err());
        assert_eq!(
            Accepted::Certificate { subject: "CN=x".into() }.to_string(),
            "signed with the pinned certificate of CN=x"
        );
    }
}
