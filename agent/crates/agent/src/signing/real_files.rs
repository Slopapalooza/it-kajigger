//! Signature checks against real files and the real Windows calls.
//!
//! Two kinds of files are used, and neither needs elevation or changes
//! anything on the machine:
//!
//! - a program that ships with Windows and carries Microsoft's embedded
//!   signature, for the `subject` rules (a chain Windows trusts);
//! - a copy of this test program that the test signs itself, in memory,
//!   with a certificate made on the spot, for the `certificate` rules: a
//!   signer Windows does not trust, an expired one, and a file changed after
//!   signing. Nothing is installed anywhere: the certificate exists only
//!   inside the signed file, and no certificate store is opened.
//!
//! `testdata/test-signer.pk8` is a throwaway RSA key made for these tests
//! with `openssl genpkey`. It signs nothing but the files created here.

use std::path::{Path, PathBuf};

use kajigger_common::protocol::{Publisher, PublisherMatch};
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use sha2::{Digest, Sha256};

use super::decide::{
    decide, Accepted, FileSignature, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, CRYPT_E_FILE_ERROR, TRUSTED,
    TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use super::subject::SubjectName;
use super::trust::TrustStore;
use super::windows::{MachineStores, WindowsInspector};
use super::{Inspector, Lookup};

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kajigger-signed-files-{}", uuid::Uuid::new_v4().as_simple()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn inspect(path: &Path) -> FileSignature {
    WindowsInspector.inspect(path, Lookup::Offline).expect("inspect")
}

fn subject_publisher(subject: &str) -> Publisher {
    Publisher {
        kind: PublisherMatch::Subject,
        subject: subject.to_string(),
        ..Publisher::default()
    }
}

fn certificate_publisher(der: &[u8]) -> Publisher {
    Publisher {
        kind: PublisherMatch::Certificate,
        sha256: crate::selfupdate::hex(&Sha256::digest(der)),
        ..Publisher::default()
    }
}

// ------------------------------------------------------ a Microsoft file

/// Programs that ship with Windows. Many system files are signed through a
/// catalog and carry no signature of their own, so the first candidate with
/// an embedded signature that Windows accepts is used.
fn microsoft_signed_file() -> (PathBuf, FileSignature) {
    let system = crate::platform::win::system_dir();
    let windows = system.parent().map(Path::to_path_buf).unwrap_or_default();
    let candidates = [
        system.join("WindowsPowerShell").join("v1.0").join("powershell.exe"),
        windows.join("explorer.exe"),
        system.join("ntdll.dll"),
        system.join("kernel32.dll"),
        system.join("ntoskrnl.exe"),
        system.join("svchost.exe"),
        system.join("cmd.exe"),
    ];
    let mut seen = Vec::new();
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let signature = inspect(&candidate);
        seen.push(format!("{}: 0x{:08X}", candidate.display(), signature.trust_result));
        if signature.trust_result == TRUSTED && signature.signer.is_some() {
            println!("Microsoft-signed file used: {}", candidate.display());
            return (candidate, signature);
        }
    }
    panic!("no Windows program with an embedded signature was found: {seen:?}");
}

#[test]
fn a_microsoft_program_is_accepted_for_its_subject_and_refused_for_another() {
    let (path, signature) = microsoft_signed_file();
    assert_eq!(signature.object_error, 0);
    assert_eq!(signature.signature_error, 0);
    let signer = signature.signer.clone().expect("signer");
    println!(
        "signed by {} (certificate {})",
        signer.subject_text, signer.certificate_sha256
    );
    assert!(signer.subject_text.contains("Microsoft"), "{}", signer.subject_text);
    assert_eq!(signer.certificate_sha256.len(), 64);
    // What Windows printed for people reads back as the same subject.
    assert_eq!(
        SubjectName::parse(&signer.subject_text).expect("readable subject"),
        signer.subject,
        "{}",
        signer.subject_text
    );

    // By the SHA-256 of its encoded subject name, which is what a current server sends.
    assert_eq!(signer.subject_sha256.len(), 64);
    let by_hash = |subject_sha256: &str| Publisher {
        kind: PublisherMatch::Subject,
        subject: "CN=Microsoft Windows,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US".to_string(),
        subject_sha256: subject_sha256.to_string(),
        ..Publisher::default()
    };
    assert!(matches!(
        decide(&signature, &[by_hash(&signer.subject_sha256)]),
        Ok(Accepted::Subject { .. })
    ));
    assert!(decide(&signature, &[by_hash(&"ab".repeat(32))]).is_err());

    // Its real subject as text (an older server), as Windows shows it: accepted.
    assert_eq!(
        decide(&signature, &[subject_publisher(&signer.subject_text)]),
        Ok(Accepted::Subject {
            subject: signer.subject_text.clone()
        })
    );
    // A different subject: refused, and so is a subject that only shares the common name.
    let err = decide(
        &signature,
        &[subject_publisher(
            "CN=Example MSP Code Signing, O=Example MSP LLC, C=US",
        )],
    )
    .expect_err("another publisher");
    assert!(err.contains("is not a publisher this server named"), "{err}");
    let common_name_only = signer.subject_text.split(',').next().unwrap_or_default().to_string();
    assert!(common_name_only.starts_with("CN="), "{common_name_only}");
    assert!(
        decide(&signature, &[subject_publisher(&common_name_only)]).is_err(),
        "{}",
        path.display()
    );
    // Pinned by its certificate: accepted. Another certificate: refused.
    let pin = Publisher {
        kind: PublisherMatch::Certificate,
        sha256: signer.certificate_sha256.clone(),
        ..Publisher::default()
    };
    assert!(matches!(decide(&signature, &[pin]), Ok(Accepted::Certificate { .. })));
    assert!(decide(&signature, &[certificate_publisher(b"some other certificate")]).is_err());
    // Allowed to fetch certificates, Windows says the same about a chain that is already complete.
    assert_eq!(
        WindowsInspector.inspect(&path, Lookup::FetchCertificates),
        Ok(signature)
    );
}

#[test]
fn unsigned_files_are_refused() {
    let dir = temp_dir();
    let publishers = [
        subject_publisher("CN=Example MSP Code Signing"),
        certificate_publisher(b"x"),
    ];

    // A program without a signature: this test program itself.
    let program = dir.join("unsigned-program.exe");
    std::fs::copy(std::env::current_exe().expect("own path"), &program).expect("copy");
    let signature = inspect(&program);
    assert_eq!(
        signature.trust_result, TRUST_E_NOSIGNATURE,
        "0x{:08X}",
        signature.trust_result
    );
    assert_eq!(signature.signer, None);
    assert_eq!(
        decide(&signature, &publishers),
        Err("the file is not signed".to_string())
    );

    // Something that is not a program at all.
    let text = dir.join("not-a-program.exe");
    std::fs::write(&text, b"this is not a program").expect("write");
    let signature = inspect(&text);
    assert!(
        matches!(
            signature.trust_result,
            TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_NOSIGNATURE
        ),
        "0x{:08X}",
        signature.trust_result
    );
    assert_eq!(
        decide(&signature, &publishers),
        Err("the file is not signed".to_string())
    );

    assert_eq!(
        WindowsInspector.inspect(&dir.join("missing.exe"), Lookup::Offline),
        Err("the file does not exist".to_string())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------- a file signed right here

/// Just enough DER to build a certificate and a signature.
mod der {
    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }
    pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    pub fn set(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x31, &parts.concat())
    }
    /// `[n]` constructed, explicit.
    pub fn context(n: u8, content: &[u8]) -> Vec<u8> {
        tlv(0xA0 | n, content)
    }
    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().expect("arc")).collect();
        let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for arc in &arcs[2..] {
            let mut bytes = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                bytes.push(0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            bytes.reverse();
            content.extend(bytes);
        }
        tlv(0x06, &content)
    }
    pub fn integer(bytes: &[u8]) -> Vec<u8> {
        let mut content = bytes.to_vec();
        if content.first().is_none_or(|b| b & 0x80 != 0) {
            content.insert(0, 0);
        }
        tlv(0x02, &content)
    }
    pub fn octets(bytes: &[u8]) -> Vec<u8> {
        tlv(0x04, bytes)
    }
    pub fn null() -> Vec<u8> {
        vec![0x05, 0x00]
    }
    pub fn utf8(text: &str) -> Vec<u8> {
        tlv(0x0c, text.as_bytes())
    }
    pub fn utc_time(text: &str) -> Vec<u8> {
        tlv(0x17, text.as_bytes())
    }
    pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut content = vec![0u8];
        content.extend_from_slice(bytes);
        tlv(0x03, &content)
    }
    pub fn boolean_true() -> Vec<u8> {
        vec![0x01, 0x01, 0xff]
    }
    /// The content of a TLV (what follows its tag and length).
    pub fn content(tlv: &[u8]) -> &[u8] {
        let skip = if tlv[1] < 0x80 { 2 } else { 2 + (tlv[1] & 0x7f) as usize };
        &tlv[skip..]
    }
}

const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const OID_SPC_PE_IMAGE_DATA: &str = "1.3.6.1.4.1.311.2.1.15";
const OID_SPC_OPUS_INFO: &str = "1.3.6.1.4.1.311.2.1.12";
const OID_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

fn test_key() -> RsaKeyPair {
    RsaKeyPair::from_pkcs8(include_bytes!("testdata/test-signer.pk8")).expect("test key")
}

fn rsa_sign(key: &RsaKeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        message,
        &mut signature,
    )
    .expect("sign");
    signature
}

fn algorithm(oid: &str) -> Vec<u8> {
    der::seq(&[&der::oid(oid), &der::null()])
}

/// A certificate made for one test.
struct TestCertificate {
    der: Vec<u8>,
    /// Its issuer name and serial number, which a signature refers to.
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject_text: String,
}

/// A self-signed certificate for the test key. `usages` are its extended key usages.
fn self_signed(
    key: &RsaKeyPair,
    common_name: &str,
    not_before: &str,
    not_after: &str,
    usages: &[&str],
) -> TestCertificate {
    // Not a certificate authority; key usage digitalSignature.
    self_signed_as(
        key,
        common_name,
        not_before,
        not_after,
        usages,
        &der::seq(&[]),
        &[0x03, 0x02, 0x07, 0x80],
    )
}

/// `self_signed` with the given basic constraints and key usage extension values.
fn self_signed_as(
    key: &RsaKeyPair,
    common_name: &str,
    not_before: &str,
    not_after: &str,
    usages: &[&str],
    basic_constraints: &[u8],
    key_usage: &[u8],
) -> TestCertificate {
    let attribute = |oid: &str, value: &str| der::set(&[&der::seq(&[&der::oid(oid), &der::utf8(value)])]);
    let name = der::seq(&[
        &attribute("2.5.4.6", "US"),
        &attribute("2.5.4.10", "ITKJ Agent Tests, Inc."),
        &attribute("2.5.4.3", common_name),
    ]);
    let serial = der::integer(&[0x49, 0x54, 0x4b, 0x4a, 0x01]);
    let public_key = der::seq(&[&algorithm(OID_RSA), &der::bit_string(key.public().as_ref())]);
    let usage_oids: Vec<Vec<u8>> = usages.iter().map(|u| der::oid(u)).collect();
    let usage_refs: Vec<&[u8]> = usage_oids.iter().map(Vec::as_slice).collect();
    let extension = |oid: &str, critical: bool, value: &[u8]| {
        if critical {
            der::seq(&[&der::oid(oid), &der::boolean_true(), &der::octets(value)])
        } else {
            der::seq(&[&der::oid(oid), &der::octets(value)])
        }
    };
    let extensions = der::seq(&[
        &extension("2.5.29.19", true, basic_constraints),
        &extension("2.5.29.15", true, key_usage),
        &extension("2.5.29.37", false, &der::seq(&usage_refs)),
    ]);
    let to_be_signed = der::seq(&[
        &der::context(0, &der::integer(&[2])),
        &serial,
        &algorithm(OID_SHA256_RSA),
        &name,
        &der::seq(&[&der::utc_time(not_before), &der::utc_time(not_after)]),
        &name,
        &public_key,
        &der::context(3, &extensions),
    ]);
    let signature = rsa_sign(key, &to_be_signed);
    TestCertificate {
        der: der::seq(&[&to_be_signed, &algorithm(OID_SHA256_RSA), &der::bit_string(&signature)]),
        issuer: name,
        serial,
        subject_text: format!("CN={common_name}, O=\"ITKJ Agent Tests, Inc.\", C=US"),
    }
}

fn valid_certificate(key: &RsaKeyPair, common_name: &str) -> TestCertificate {
    self_signed(key, common_name, "250101000000Z", "450101000000Z", &[OID_CODE_SIGNING])
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
}

/// Where the parts of a program file are that Authenticode treats specially.
struct Layout {
    checksum: usize,
    certificate_entry: usize,
    headers_end: usize,
    /// (offset, size) of each section's data in the file.
    sections: Vec<(usize, usize)>,
}

fn layout(file: &[u8]) -> Layout {
    assert_eq!(&file[..2], b"MZ");
    let pe = u32_at(file, 0x3c);
    assert_eq!(&file[pe..pe + 4], b"PE\0\0");
    let section_count = u16_at(file, pe + 6);
    let optional_size = u16_at(file, pe + 20);
    let optional = pe + 24;
    let directories = match u16_at(file, optional) {
        0x10b => optional + 96,
        0x20b => optional + 112,
        other => panic!("unknown optional header {other:#x}"),
    };
    let certificate_entry = directories + 4 * 8;
    assert_eq!(
        u32_at(file, certificate_entry + 4),
        0,
        "the file must not be signed yet"
    );
    let table = optional + optional_size;
    let mut sections: Vec<(usize, usize)> = (0..section_count)
        .map(|i| table + i * 40)
        .map(|s| (u32_at(file, s + 20), u32_at(file, s + 16)))
        .filter(|(_, size)| *size > 0)
        .collect();
    sections.sort();
    Layout {
        checksum: optional + 64,
        certificate_entry,
        headers_end: u32_at(file, optional + 60),
        sections,
    }
}

/// The Authenticode digest of a program file that has no signature yet:
/// the headers without the checksum and the certificate table entry, each
/// section's data in file order, and whatever follows the last section.
fn authenticode_digest(file: &[u8], layout: &Layout) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(&file[..layout.checksum]);
    hasher.update(&file[layout.checksum + 4..layout.certificate_entry]);
    hasher.update(&file[layout.certificate_entry + 8..layout.headers_end]);
    let mut hashed = layout.headers_end;
    for (offset, size) in &layout.sections {
        hasher.update(&file[*offset..offset + size]);
        hashed += size;
    }
    if file.len() > hashed {
        hasher.update(&file[hashed..]);
    }
    hasher.finalize().to_vec()
}

/// Signs a program file the way Authenticode expects and returns the signed file.
fn sign(unsigned: &[u8], key: &RsaKeyPair, certificate: &TestCertificate) -> Vec<u8> {
    let mut file = unsigned.to_vec();
    // The signature goes at the end, on an 8-byte boundary; the padding is part of what is signed.
    while !file.len().is_multiple_of(8) {
        file.push(0);
    }
    let layout = layout(&file);
    let digest = authenticode_digest(&file, &layout);

    // What is signed: "a program file with this SHA-256".
    let image_data = [0x30, 0x09, 0x03, 0x01, 0x00, 0xA0, 0x04, 0xA2, 0x02, 0x80, 0x00];
    let indirect_data = der::seq(&[
        &der::seq(&[&der::oid(OID_SPC_PE_IMAGE_DATA), &image_data]),
        &der::seq(&[&algorithm(OID_SHA256), &der::octets(&digest)]),
    ]);
    let content_digest = Sha256::digest(der::content(&indirect_data));

    let mut attributes = [
        der::seq(&[
            &der::oid(OID_CONTENT_TYPE),
            &der::set(&[&der::oid(OID_SPC_INDIRECT_DATA)]),
        ]),
        der::seq(&[
            &der::oid(OID_MESSAGE_DIGEST),
            &der::set(&[&der::octets(&content_digest)]),
        ]),
        der::seq(&[&der::oid(OID_SPC_OPUS_INFO), &der::set(&[&der::seq(&[])])]),
    ];
    attributes.sort();
    let attribute_bytes = attributes.concat();
    // Signed as a SET; stored in the signer info under the tag [0].
    let signature = rsa_sign(key, &der::tlv(0x31, &attribute_bytes));

    let signer_info = der::seq(&[
        &der::integer(&[1]),
        &der::seq(&[&certificate.issuer, &certificate.serial]),
        &algorithm(OID_SHA256),
        &der::context(0, &attribute_bytes),
        &algorithm(OID_RSA),
        &der::octets(&signature),
    ]);
    let signed_data = der::seq(&[
        &der::integer(&[1]),
        &der::set(&[&algorithm(OID_SHA256)]),
        &der::seq(&[&der::oid(OID_SPC_INDIRECT_DATA), &der::context(0, &indirect_data)]),
        &der::context(0, &certificate.der),
        &der::set(&[&signer_info]),
    ]);
    let mut pkcs7 = der::seq(&[&der::oid(OID_SIGNED_DATA), &der::context(0, &signed_data)]);
    while !pkcs7.len().is_multiple_of(8) {
        pkcs7.push(0);
    }

    // The certificate table: length, revision 2.0, type "PKCS #7 signed data".
    let table_offset = file.len() as u32;
    let table_size = pkcs7.len() as u32 + 8;
    file.extend_from_slice(&table_size.to_le_bytes());
    file.extend_from_slice(&0x0200u16.to_le_bytes());
    file.extend_from_slice(&0x0002u16.to_le_bytes());
    file.extend_from_slice(&pkcs7);
    file[layout.certificate_entry..layout.certificate_entry + 4].copy_from_slice(&table_offset.to_le_bytes());
    file[layout.certificate_entry + 4..layout.certificate_entry + 8].copy_from_slice(&table_size.to_le_bytes());
    file
}

fn own_program() -> Vec<u8> {
    std::fs::read(std::env::current_exe().expect("own path")).expect("read own program")
}

#[test]
fn a_file_signed_with_the_pinned_certificate_is_accepted_though_windows_does_not_trust_it() {
    let dir = temp_dir();
    let key = test_key();
    let certificate = valid_certificate(&key, "ITKJ Agent Test Signer");
    // Named as a downloaded agent update is: what the file is, not its name, tells Windows how to read it.
    let path = dir.join("itkj-agent.exe.new");
    std::fs::write(&path, sign(&own_program(), &key, &certificate)).expect("write");

    let signature = inspect(&path);
    println!(
        "self-signed: result 0x{:08X}, object step 0x{:08X}, signature step 0x{:08X}",
        signature.trust_result, signature.object_error, signature.signature_error
    );
    // The signature fits the file; only the certificate is unknown to Windows.
    assert_eq!(signature.object_error, 0);
    assert_eq!(signature.signature_error, 0);
    assert_eq!(
        signature.trust_result, CERT_E_UNTRUSTEDROOT,
        "0x{:08X}",
        signature.trust_result
    );
    let signer = signature.signer.clone().expect("signer");
    assert_eq!(
        signer.certificate_sha256,
        crate::selfupdate::hex(&Sha256::digest(&certificate.der))
    );
    assert_eq!(signer.subject_text, certificate.subject_text);
    // The subject hash is over the name exactly as it is encoded in the certificate.
    assert_eq!(
        signer.subject_sha256,
        crate::selfupdate::hex(&Sha256::digest(&certificate.issuer))
    );
    assert_eq!(
        Some(&signer.subject),
        SubjectName::parse(&certificate.subject_text).as_ref()
    );
    assert!(!signer.timestamped);

    // Pinned: accepted.
    assert_eq!(
        decide(&signature, &[certificate_publisher(&certificate.der)]),
        Ok(Accepted::Certificate {
            subject: certificate.subject_text.clone()
        })
    );
    // Its name alone is worth nothing: anyone can make such a certificate.
    let err = decide(&signature, &[subject_publisher(&certificate.subject_text)]).expect_err("name only");
    assert!(
        err.contains("does not lead to a certificate authority that Windows trusts"),
        "{err}"
    );
    // A certificate with the same name and key but made again is a different certificate.
    let other = self_signed(
        &key,
        "ITKJ Agent Test Signer",
        "250101000000Z",
        "440101000000Z",
        &[OID_CODE_SIGNING],
    );
    let err = decide(&signature, &[certificate_publisher(&other.der)]).expect_err("another certificate");
    assert!(err.contains("is not a publisher this server named"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A signed file that something still has open for writing, such as a second download to the same path: refused, and
/// the reason says that the file could not be opened, not that its signer is unknown.
#[test]
fn a_file_open_for_writing_is_refused_as_one_windows_could_not_open() {
    let dir = temp_dir();
    let key = test_key();
    let certificate = valid_certificate(&key, "Kajigger Test Signer");
    let path = dir.join("signed.exe");
    std::fs::write(&path, sign(&own_program(), &key, &certificate)).expect("write");
    let publishers = [certificate_publisher(&certificate.der)];

    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open for writing");
    let busy = inspect(&path);
    assert_eq!(busy.trust_result, CRYPT_E_FILE_ERROR, "0x{:08X}", busy.trust_result);
    assert_eq!(busy.signer, None);
    let reason = decide(&busy, &publishers).expect_err("a file that could not be read");
    assert!(reason.starts_with("Windows could not open the file"), "{reason}");

    drop(writer);
    assert!(
        decide(&inspect(&path), &publishers).is_ok(),
        "accepted once nothing holds it"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_changed_after_signing_is_refused_even_for_the_pinned_certificate() {
    let dir = temp_dir();
    let key = test_key();
    let certificate = valid_certificate(&key, "ITKJ Agent Test Signer");
    let mut signed = sign(&own_program(), &key, &certificate);
    // One byte in the middle of the program.
    let middle = layout(&own_program()).sections[0].0 + 0x100;
    signed[middle] ^= 0x01;
    let path = dir.join("changed-after-signing.exe");
    std::fs::write(&path, &signed).expect("write");

    let signature = inspect(&path);
    println!(
        "changed file: result 0x{:08X}, object step 0x{:08X}, signature step 0x{:08X}",
        signature.trust_result, signature.object_error, signature.signature_error
    );
    assert_eq!(
        signature.trust_result, TRUST_E_BAD_DIGEST,
        "0x{:08X}",
        signature.trust_result
    );
    // Windows notices in the step that reads the file and its signature.
    assert_eq!(signature.object_error, TRUST_E_BAD_DIGEST);
    assert_eq!(
        decide(&signature, &[certificate_publisher(&certificate.der)]),
        Err("the file's signature is damaged, or the file was changed after it was signed".to_string())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_expired_pinned_certificate_is_still_accepted() {
    let dir = temp_dir();
    let key = test_key();
    let certificate = self_signed(
        &key,
        "ITKJ Agent Expired Signer",
        "200101000000Z",
        "210101000000Z",
        &[OID_CODE_SIGNING],
    );
    let path = dir.join("signed-by-expired.exe");
    std::fs::write(&path, sign(&own_program(), &key, &certificate)).expect("write");

    let signature = inspect(&path);
    println!("expired self-signed: result 0x{:08X}", signature.trust_result);
    assert_eq!(signature.object_error, 0);
    assert_eq!(signature.signature_error, 0);
    // Windows reports one of the two problems the certificate has.
    assert!(
        matches!(signature.trust_result, CERT_E_EXPIRED | CERT_E_UNTRUSTEDROOT),
        "0x{:08X}",
        signature.trust_result
    );
    assert!(matches!(
        decide(&signature, &[certificate_publisher(&certificate.der)]),
        Ok(Accepted::Certificate { .. })
    ));
    assert!(decide(&signature, &[subject_publisher(&certificate.subject_text)]).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the agent reads from a certificate before it would add it to a
/// trust store. Only the certificate's bytes are read: no store is opened.
#[test]
fn certificate_facts_are_read_from_the_certificate() {
    let key = test_key();
    let good = valid_certificate(&key, "ITKJ Agent Test Signer");
    let facts = MachineStores.facts(&good.der).expect("facts");
    assert_eq!(facts.sha256, crate::selfupdate::hex(&Sha256::digest(&good.der)));
    assert_eq!(facts.subject_text, good.subject_text);
    assert!(facts.self_issued);
    assert!(facts.code_signing_only);
    assert!(!facts.can_issue, "an end certificate");
    assert!(facts.strong_key, "the test key is RSA 2048");

    // A certificate authority, and one whose key may sign certificates: never into the root store.
    let authority = self_signed_as(
        &key,
        "ITKJ Agent Test Authority",
        "250101000000Z",
        "450101000000Z",
        &[OID_CODE_SIGNING],
        &der::seq(&[&der::boolean_true()]),
        &[0x03, 0x02, 0x07, 0x80],
    );
    assert!(MachineStores.facts(&authority.der).expect("facts").can_issue);
    let cert_signer = self_signed_as(
        &key,
        "ITKJ Agent Test Cert Signer",
        "250101000000Z",
        "450101000000Z",
        &[OID_CODE_SIGNING],
        &der::seq(&[]),
        // digitalSignature and keyCertSign.
        &[0x03, 0x02, 0x02, 0x84],
    );
    assert!(MachineStores.facts(&cert_signer.der).expect("facts").can_issue);

    // Also good for identifying web servers: not something to put into the root store.
    let wide = self_signed(
        &key,
        "ITKJ Agent Wide Signer",
        "250101000000Z",
        "450101000000Z",
        &[OID_CODE_SIGNING, OID_SERVER_AUTH],
    );
    let facts = MachineStores.facts(&wide.der).expect("facts");
    assert!(facts.self_issued && !facts.code_signing_only);

    assert!(MachineStores.facts(b"not a certificate").is_err());
    // The stores themselves are out of reach in a test build.
    assert_eq!(
        MachineStores.contains(super::trust::StoreName::Root, &facts.sha256),
        Err("the machine's certificate stores are not used in tests".to_string())
    );
}
