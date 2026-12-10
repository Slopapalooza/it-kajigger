//! The pinned publisher list (protocol section 10).
//!
//! The server signs every publisher list with an Ed25519 key of its own,
//! the list key. The agent pins that key the first time it receives a
//! signed list: at installation (from the enrollment answer), or once after
//! upgrading from an agent that did not know about signed lists. From then
//! on a new list must be signed by the pinned key, carry a higher number
//! than the one held, and name at least one publisher. Anything else is
//! refused and the agent keeps the list it holds.
//!
//! Only `itkj-agent install` with an enrollment token replaces a pin. The
//! service's own re-enrollment (after the server forgot the device) never
//! does: the server could otherwise reset the pin whenever it liked.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use kajigger_common::files::write_json_atomic;
use kajigger_common::protocol::{Publisher, SignedList, Signing};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signed together with the statement (the server's `signingListContext`).
pub const CONTEXT: &[u8] = b"itkj-publisher-list-v1\n";

/// What the agent holds: the list key and the number of the newest list it accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Base64 of the Ed25519 public key.
    pub key: String,
    pub seq: u64,
}

impl Pin {
    pub fn load(path: &Path) -> Option<Pin> {
        let text = std::fs::read_to_string(path).ok()?;
        let pin: Pin = serde_json::from_str(&text).ok()?;
        (!pin.key.is_empty()).then_some(pin)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        write_json_atomic(path, self).map_err(|e| format!("could not write {}: {e}", path.display()))
    }

    /// How the key is shown in logs and messages: the start of its SHA-256.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.key)
    }
}

/// The first 16 hex digits of the SHA-256 of a base64 public key.
pub fn fingerprint(key: &str) -> String {
    let raw = STANDARD.decode(key).unwrap_or_default();
    let digest = Sha256::digest(&raw);
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

#[derive(Deserialize)]
struct Statement {
    v: u32,
    seq: u64,
    key: String,
    #[serde(default)]
    publishers: Vec<Publisher>,
}

/// A list whose signature checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub key: String,
    pub seq: u64,
    pub publishers: Vec<Publisher>,
}

/// Checks a list's signature against the key it names. Whether that key is
/// the right one is `judge`'s question.
pub fn verify(list: &SignedList) -> Result<Verified, String> {
    let bad = |what: &str| format!("the signed publisher list is not valid ({what})");
    let key = STANDARD.decode(list.key.trim()).map_err(|_| bad("key"))?;
    let statement = STANDARD.decode(list.statement.trim()).map_err(|_| bad("statement"))?;
    let signature = STANDARD.decode(list.signature.trim()).map_err(|_| bad("signature"))?;
    if key.len() != 32 || signature.len() != 64 || statement.len() > 1 << 20 {
        return Err(bad("size"));
    }
    let mut message = CONTEXT.to_vec();
    message.extend_from_slice(&statement);
    UnparsedPublicKey::new(&ED25519, &key)
        .verify(&message, &signature)
        .map_err(|_| "the publisher list's signature does not match its key".to_string())?;
    let parsed: Statement = serde_json::from_slice(&statement).map_err(|_| bad("statement"))?;
    if parsed.v != 1 {
        return Err(format!(
            "the publisher list has a format this agent does not know (version {})",
            parsed.v
        ));
    }
    if parsed.key.trim() != list.key.trim() || parsed.seq == 0 {
        return Err(bad("statement"));
    }
    Ok(Verified {
        key: list.key.trim().to_string(),
        seq: parsed.seq,
        publishers: parsed.publishers,
    })
}

/// What to do with a list that arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No pin and no signature: a server that does not sign its lists. Taken as it is.
    Unsigned(Vec<Publisher>),
    /// The first signed list: its key becomes the pin.
    Adopt(Verified),
    /// A newer list signed with the pinned key.
    Newer(Verified),
    /// The list the agent already holds.
    Same,
}

/// Decides about `incoming` given the pin and the publishers held now. An
/// error is the reason it was refused; the agent then keeps what it holds.
pub fn judge(pin: Option<&Pin>, held: &[Publisher], incoming: &Signing) -> Result<Outcome, String> {
    let Some(list) = &incoming.list else {
        return match pin {
            None => Ok(Outcome::Unsigned(incoming.publishers.clone())),
            Some(_) => Err("the server sent a publisher list without a signature".to_string()),
        };
    };
    let verified = verify(list)?;
    if verified.publishers.is_empty() && !held.is_empty() {
        return Err("the server sent an empty publisher list, which would turn off the signature check".to_string());
    }
    let Some(pin) = pin else {
        return Ok(Outcome::Adopt(verified));
    };
    if verified.key != pin.key {
        return Err(format!(
            "the publisher list is signed with key {}, but this agent trusts only key {}",
            fingerprint(&verified.key),
            pin.fingerprint()
        ));
    }
    if verified.seq < pin.seq {
        return Err(format!(
            "the server sent publisher list {}, older than list {} that this agent holds",
            verified.seq, pin.seq
        ));
    }
    if verified.seq == pin.seq {
        return if verified.publishers == held {
            Ok(Outcome::Same)
        } else {
            Err(format!(
                "the server sent a different publisher list under the number {} that this agent holds",
                pin.seq
            ))
        };
    }
    Ok(Outcome::Newer(verified))
}

#[cfg(test)]
pub mod testing {
    //! Signs lists the way the server does.
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    pub struct ListKey(Ed25519KeyPair);

    impl ListKey {
        pub fn new() -> ListKey {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate");
            ListKey(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key"))
        }

        pub fn public(&self) -> String {
            STANDARD.encode(self.0.public_key().as_ref())
        }

        /// A list as the server sends it: the publishers beside the signed statement.
        pub fn sign(&self, seq: u64, publishers: &[Publisher]) -> Signing {
            let statement = serde_json::json!({
                "v": 1, "seq": seq, "key": self.public(), "issued_at": "2026-11-28T00:00:00Z",
                "publishers": publishers,
            })
            .to_string();
            let mut message = CONTEXT.to_vec();
            message.extend_from_slice(statement.as_bytes());
            Signing {
                install_trust: false,
                publishers: publishers.to_vec(),
                list: Some(SignedList {
                    key: self.public(),
                    statement: STANDARD.encode(statement.as_bytes()),
                    signature: STANDARD.encode(self.0.sign(&message).as_ref()),
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::ListKey;
    use super::*;
    use crate::signing::fake::certificate;

    fn pin(key: &ListKey, seq: u64) -> Pin {
        Pin { key: key.public(), seq }
    }

    #[test]
    fn a_signed_list_verifies_and_a_changed_one_does_not() {
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        let signed = key.sign(3, std::slice::from_ref(&ours));
        let verified = verify(signed.list.as_ref().expect("list")).expect("verifies");
        assert_eq!((verified.seq, verified.publishers), (3, vec![ours.clone()]));

        // Another key's signature on the same statement, or a key swapped in beside it.
        let other = ListKey::new();
        let mut forged = signed.list.clone().expect("list");
        forged.signature = other.sign(3, std::slice::from_ref(&ours)).list.expect("list").signature;
        assert!(verify(&forged).is_err());
        let mut swapped = signed.list.clone().expect("list");
        swapped.key = other.public();
        assert!(verify(&swapped).is_err());
        // A statement edited after signing.
        let mut edited = signed.list.clone().expect("list");
        edited.statement = other.sign(3, &[]).list.expect("list").statement;
        assert!(verify(&edited).is_err());
        // Garbage.
        let garbage = SignedList {
            key: "x".into(),
            statement: "y".into(),
            signature: "z".into(),
        };
        assert!(verify(&garbage).is_err());
    }

    /// A list exactly as the server signs it (`TestSignedPublisherListFormat` in
    /// server/internal/rmm/signing_list_test.go pins the same vector).
    #[test]
    fn a_list_signed_by_the_server_verifies() {
        let list = SignedList {
            key: "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=".into(),
            statement: "eyJ2IjoxLCJzZXEiOjcsImtleSI6ImViVldMby9tVlBsQWVMRVM2S21McDVBZmhUcm1sYjdYNE9PUkM2MEVsbVE9IiwiaXNzdWVkX2F0IjoiMjAyNi0xMS0yOFQxMjowMDowMFoiLCJwdWJsaXNoZXJzIjpbeyJtYXRjaCI6ImNlcnRpZmljYXRlIiwic2hhMjU2IjoiYWIiLCJzdWJqZWN0IjoiQ049RXhhbXBsZSBNU1AgQ29kZSBTaWduaW5nIiwiY2VydGlmaWNhdGUiOiJBQUVDIiwic2VsZl9pc3N1ZWQiOnRydWV9XX0=".into(),
            signature: "/TO1TsntXe/c1s+gifEb4GO1chzn5078Il/lHNECCBoC0vtIsM09e/PYiDlraJhB08XX72ZEUd5h54rfugX3BQ==".into(),
        };
        let verified = verify(&list).expect("the server's list verifies");
        assert_eq!(verified.seq, 7);
        assert_eq!(verified.publishers.len(), 1);
        assert_eq!(verified.publishers[0].subject, "CN=Example MSP Code Signing");
        assert!(verified.publishers[0].self_issued);
        let mut tampered = list.clone();
        tampered.signature = tampered.signature.replacen('/', "+", 1);
        assert!(verify(&tampered).is_err());
    }

    #[test]
    fn the_first_signed_list_is_adopted_and_then_ratchets() {
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        let (next, _) = certificate("next", true, true);

        // No pin: an unsigned list is taken as before; a signed one is adopted.
        let unsigned = Signing {
            install_trust: false,
            publishers: vec![ours.clone()],
            list: None,
        };
        assert_eq!(judge(None, &[], &unsigned), Ok(Outcome::Unsigned(vec![ours.clone()])));
        assert!(
            matches!(judge(None, std::slice::from_ref(&ours), &key.sign(5, std::slice::from_ref(&ours))), Ok(Outcome::Adopt(v)) if v.seq == 5)
        );
        // Even with no publishers yet: the key is what is pinned.
        assert!(matches!(judge(None, &[], &key.sign(1, &[])), Ok(Outcome::Adopt(_))));

        let held = vec![ours.clone()];
        let p = pin(&key, 5);
        // The same list again; a newer one with a replaced certificate.
        assert_eq!(judge(Some(&p), &held, &key.sign(5, &held)), Ok(Outcome::Same));
        assert!(
            matches!(judge(Some(&p), &held, &key.sign(6, std::slice::from_ref(&next))), Ok(Outcome::Newer(v)) if v.publishers == vec![next.clone()])
        );

        // Refused: no signature, an older or reused number, another key, an empty list.
        let refused = |incoming: &Signing| judge(Some(&p), &held, incoming).expect_err("refused");
        assert!(refused(&unsigned).contains("without a signature"));
        assert!(refused(&key.sign(4, std::slice::from_ref(&next))).contains("older than list 5"));
        assert!(
            refused(&key.sign(5, std::slice::from_ref(&next))).contains("different publisher list under the number 5")
        );
        assert!(refused(&ListKey::new().sign(9, std::slice::from_ref(&next))).contains("this agent trusts only key"));
        assert!(refused(&key.sign(9, &[])).contains("empty publisher list"));
        // An empty list also cannot replace an unpinned list that names publishers.
        assert!(judge(None, &held, &key.sign(9, &[])).is_err());
        // An empty list is fine while nothing is held (a server that has not signed anything yet).
        assert!(matches!(
            judge(Some(&pin(&key, 1)), &[], &key.sign(2, &[])),
            Ok(Outcome::Newer(_))
        ));
    }

    #[test]
    fn a_pin_survives_a_restart_and_a_damaged_file_is_no_pin() {
        let dir = std::env::temp_dir().join(format!("kajigger-pin-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("signing-pin.json");
        assert_eq!(Pin::load(&path), None);
        let p = Pin {
            key: ListKey::new().public(),
            seq: 7,
        };
        p.save(&path).expect("save");
        assert_eq!(Pin::load(&path), Some(p.clone()));
        assert_eq!(p.fingerprint().len(), 16);
        std::fs::write(&path, b"{ nonsense").expect("write");
        assert_eq!(Pin::load(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
