//! Signed statements (`docs/jit-admin.md` section 4.2).
//!
//! `{key_id, statement, signature}`: `statement` is the base64 of the JSON bytes, `signature` the base64 Ed25519
//! signature over the ASCII domain, a newline, and those bytes exactly. The same format is produced by the server
//! (policy, grants, rotations) and by the broker (its envelopes).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signature domains.
pub mod domain {
    pub const UP: &str = "itkj-jit-up-v1";
    pub const POLICY: &str = "itkj-jit-policy-v1";
    /// The first grant format's domain. No grant is verified under it; it stays for the documented signature vector
    /// (section 4.2), which the server's tests check too.
    pub const GRANT: &str = "itkj-jit-grant-v1";
    /// Grants (section 5): bound to an attempt and a slot, signed with the grant key. The only domain a grant is
    /// verified under.
    pub const GRANT_V2: &str = "itkj-jit-grant-v2";
    pub const ROTATE: &str = "itkj-jit-rotate-v1";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub key_id: String,
    pub statement: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedError {
    /// `key_id` is not the ID of the key the statement was checked with.
    WrongKey,
    /// The public key is not 32 bytes.
    BadKey,
    /// `statement` or `signature` is not valid base64, or the signature is not 64 bytes.
    Malformed,
    /// The signature does not verify.
    BadSignature,
}

impl std::fmt::Display for SignedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SignedError::WrongKey => "signed by another key",
            SignedError::BadKey => "the public key is not an Ed25519 key",
            SignedError::Malformed => "the signed statement is malformed",
            SignedError::BadSignature => "the signature does not verify",
        })
    }
}

impl std::error::Error for SignedError {}

/// The key ID: the first 16 hex characters of the SHA-256 of the raw 32-byte public key.
pub fn key_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn message(domain: &str, statement: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 1 + statement.len());
    m.extend_from_slice(domain.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(statement);
    m
}

/// Verifies `signed` for `domain` with `public_key` and returns the statement bytes. The caller parses them and
/// checks everything else (audience, freshness, replay).
pub fn verify(signed: &Signed, domain: &str, public_key: &[u8]) -> Result<Vec<u8>, SignedError> {
    if public_key.len() != 32 {
        return Err(SignedError::BadKey);
    }
    if signed.key_id != key_id(public_key) {
        return Err(SignedError::WrongKey);
    }
    let statement = B64
        .decode(signed.statement.as_bytes())
        .map_err(|_| SignedError::Malformed)?;
    let signature = B64
        .decode(signed.signature.as_bytes())
        .map_err(|_| SignedError::Malformed)?;
    if signature.len() != 64 {
        return Err(SignedError::Malformed);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&message(domain, &statement), &signature)
        .map_err(|_| SignedError::BadSignature)?;
    Ok(statement)
}

/// Signs `statement` for `domain`.
pub fn sign(domain: &str, statement: &[u8], key: &Ed25519KeyPair) -> Signed {
    let public = key.public_key().as_ref();
    Signed {
        key_id: key_id(public),
        statement: B64.encode(statement),
        signature: B64.encode(key.sign(&message(domain, statement)).as_ref()),
    }
}

/// Base64 (standard, padded) helpers for keys carried in JSON.
pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    B64.decode(text.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn sign_then_verify() {
        let k = keypair();
        let s = sign(domain::GRANT_V2, br#"{"v":1}"#, &k);
        assert_eq!(
            verify(&s, domain::GRANT_V2, k.public_key().as_ref()).unwrap(),
            br#"{"v":1}"#
        );
    }

    #[test]
    fn the_domain_is_part_of_the_signature() {
        let k = keypair();
        let s = sign(domain::POLICY, b"{}", &k);
        assert_eq!(
            verify(&s, domain::GRANT_V2, k.public_key().as_ref()),
            Err(SignedError::BadSignature)
        );
    }

    #[test]
    fn another_key_is_refused_by_id_and_by_signature() {
        let (a, b) = (keypair(), keypair());
        let s = sign(domain::GRANT_V2, b"{}", &a);
        assert_eq!(
            verify(&s, domain::GRANT_V2, b.public_key().as_ref()),
            Err(SignedError::WrongKey)
        );
        let forged = Signed {
            key_id: key_id(b.public_key().as_ref()),
            ..s
        };
        assert_eq!(
            verify(&forged, domain::GRANT_V2, b.public_key().as_ref()),
            Err(SignedError::BadSignature)
        );
    }

    #[test]
    fn a_changed_statement_is_refused() {
        let k = keypair();
        let mut s = sign(domain::GRANT_V2, br#"{"n":1}"#, &k);
        s.statement = B64.encode(br#"{"n":2}"#);
        assert_eq!(
            verify(&s, domain::GRANT_V2, k.public_key().as_ref()),
            Err(SignedError::BadSignature)
        );
    }

    #[test]
    fn key_id_is_16_hex_characters() {
        let id = key_id(&[0u8; 32]);
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

/// The cross-language test vector in `docs/jit-admin.md` section 4.2. The server's Go tests check the same values.
#[cfg(test)]
mod vector {
    use ring::signature::{Ed25519KeyPair, KeyPair};

    pub const SEED: [u8; 32] = [7u8; 32];
    pub const PUBLIC_KEY: &str = "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";
    pub const STATEMENT: &[u8] = br#"{"v":1,"type":"launch"}"#;
    pub const KEY_ID: &str = "fe812c12f3ab4ce6";
    pub const STATEMENT_B64: &str = "eyJ2IjoxLCJ0eXBlIjoibGF1bmNoIn0=";
    pub const SIGNATURE: &str =
        "YjNWSOuYlUiN20pZ1EH9/LvDMDlgxOiqEiBGZgVEgcct3H67iYsviApXLMWP6PI0Q9vq+K+EO3EBiXuON4WfBA==";

    #[test]
    fn matches_the_documented_vector() {
        let k = Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap();
        assert_eq!(super::b64_encode(k.public_key().as_ref()), PUBLIC_KEY);
        let s = super::sign(super::domain::GRANT, STATEMENT, &k);
        assert_eq!(s.key_id, KEY_ID);
        assert_eq!(s.statement, STATEMENT_B64);
        assert_eq!(s.signature, SIGNATURE);
        let public = super::b64_decode(PUBLIC_KEY).unwrap();
        assert_eq!(super::verify(&s, super::domain::GRANT, &public).unwrap(), STATEMENT);
    }

    /// The second vector (contract 2 grants, `docs/jit-admin.md` section 4.2): same key, domain
    /// `itkj-jit-grant-v2`.
    pub const STATEMENT_V2: &[u8] = br#"{"v":2,"type":"native_release"}"#;
    pub const STATEMENT_V2_B64: &str = "eyJ2IjoyLCJ0eXBlIjoibmF0aXZlX3JlbGVhc2UifQ==";
    pub const SIGNATURE_V2: &str =
        "A3UrjFzZ2VAjpOLdAfcqhZJDa6Qg9ecm1LdlYbRE1F/SwO4gp5Gyn06VJpkSq3Mw77bjmj5EndZhza8dHjfDDw==";

    #[test]
    fn matches_the_documented_grant_v2_vector() {
        let k = Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap();
        let s = super::sign(super::domain::GRANT_V2, STATEMENT_V2, &k);
        assert_eq!(s.key_id, KEY_ID);
        assert_eq!(s.statement, STATEMENT_V2_B64);
        assert_eq!(s.signature, SIGNATURE_V2);
        let public = super::b64_decode(PUBLIC_KEY).unwrap();
        assert_eq!(
            super::verify(&s, super::domain::GRANT_V2, &public).unwrap(),
            STATEMENT_V2
        );
        // Another domain does not accept the signature.
        assert_eq!(
            super::verify(&s, super::domain::POLICY, &public),
            Err(super::SignedError::BadSignature)
        );
    }
}
