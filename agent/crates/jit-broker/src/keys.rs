//! Keys (D3): the broker's own Ed25519 key, the pinned server keys, and their rotation.
//!
//! - The broker key is generated at first start and stored sealed with DPAPI (machine scope) in a file only
//!   SYSTEM can read. A key file that cannot be opened (copied from another machine, damaged) is replaced by a new
//!   key, which the server holds as "key changed" until a technician approves it (clone detection, design 14.1).
//! - The policy and grant keys are pinned from the server's `pins` frame only while none are held (trust on first
//!   use through the agent's authenticated connection). Afterward a pinned key changes only through a rotation
//!   statement signed with the key being replaced, or by reinstalling the module.

use std::path::Path;

use anyhow::{anyhow, bail, Context};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use kajigger_jit_common::signed::{self, domain, Signed};

use crate::store::Store;
use crate::wire::{KeyStatus, PinsBody, Rotation};

const MAX_FILE: usize = 64 * 1024;

pub struct BrokerKey {
    pair: Ed25519KeyPair,
    pub public: Vec<u8>,
    pub key_id: String,
}

impl BrokerKey {
    fn from_pkcs8(pkcs8: &[u8]) -> anyhow::Result<BrokerKey> {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!("the broker key is not a valid key"))?;
        let public = pair.public_key().as_ref().to_vec();
        let key_id = signed::key_id(&public);
        Ok(BrokerKey { pair, public, key_id })
    }

    /// Signs a statement for `domain`.
    pub fn sign(&self, domain: &str, statement: &[u8]) -> Signed {
        signed::sign(domain, statement, &self.pair)
    }

    pub fn public_b64(&self) -> String {
        signed::b64_encode(&self.public)
    }
}

/// How the key came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrigin {
    Loaded,
    /// First start.
    Created,
    /// The stored key could not be opened and was replaced (copied installation or damage).
    Replaced,
}

/// Loads the broker key, or creates and stores a new one.
pub fn load_or_create(path: &Path, store: &dyn Store) -> anyhow::Result<(BrokerKey, KeyOrigin)> {
    let existing = store.read(path, MAX_FILE).context("reading the broker key")?;
    let origin = match existing {
        Some(sealed) => match store.unseal(&sealed) {
            Ok(pkcs8) => {
                let pkcs8 = Zeroizing::new(pkcs8);
                match BrokerKey::from_pkcs8(&pkcs8) {
                    Ok(k) => return Ok((k, KeyOrigin::Loaded)),
                    Err(_) => KeyOrigin::Replaced,
                }
            }
            Err(_) => KeyOrigin::Replaced,
        },
        None => KeyOrigin::Created,
    };
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("could not generate the broker key"))?;
    let pkcs8 = Zeroizing::new(pkcs8.as_ref().to_vec());
    let key = BrokerKey::from_pkcs8(&pkcs8)?;
    let sealed = store.seal(&pkcs8).context("sealing the broker key")?;
    store.write(path, &sealed, true).context("storing the broker key")?;
    Ok((key, origin))
}

/// The pinned server keys and the server's view of this broker's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    /// The broker key these pins were taken for: a new broker key starts over.
    pub broker_key_id: String,
    pub policy_key: String,
    pub policy_key_id: String,
    pub grant_key: String,
    pub grant_key_id: String,
    pub pinned_at: i64,
    #[serde(default)]
    pub policy_rotated_at: Option<i64>,
    #[serde(default)]
    pub grant_rotated_at: Option<i64>,
}

impl Pins {
    pub fn policy_key_bytes(&self) -> Vec<u8> {
        signed::b64_decode(&self.policy_key).unwrap_or_default()
    }

    pub fn grant_key_bytes(&self) -> Vec<u8> {
        signed::b64_decode(&self.grant_key).unwrap_or_default()
    }
}

fn decode_key(b64: &str, claimed_id: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = signed::b64_decode(b64).ok_or_else(|| anyhow!("a pinned key is not base64"))?;
    if bytes.len() != 32 {
        bail!("a pinned key is not 32 bytes");
    }
    if signed::key_id(&bytes) != claimed_id {
        bail!("a pinned key does not match its key ID");
    }
    Ok(bytes)
}

/// Takes pins from the server's `pins` frame, only when none are held.
pub fn take_pins(current: Option<&Pins>, body: &PinsBody, broker_key_id: &str, now_wall: i64) -> anyhow::Result<Pins> {
    if current.is_some() {
        bail!("keys are already pinned; they change only through a signed rotation");
    }
    let policy = decode_key(&body.policy_key, &body.policy_key_id)?;
    let grant = decode_key(&body.grant_key, &body.grant_key_id)?;
    if policy == grant {
        bail!("the policy key and the grant key must differ");
    }
    if body.policy_key_id == broker_key_id || body.grant_key_id == broker_key_id {
        bail!("a server key cannot be the broker's own key");
    }
    Ok(Pins {
        broker_key_id: broker_key_id.to_string(),
        policy_key: signed::b64_encode(&policy),
        policy_key_id: body.policy_key_id.clone(),
        grant_key: signed::b64_encode(&grant),
        grant_key_id: body.grant_key_id.clone(),
        pinned_at: now_wall,
        policy_rotated_at: None,
        grant_rotated_at: None,
    })
}

/// Applies a rotation statement (`itkj-jit-rotate-v1`) signed with the key it replaces.
pub fn rotate(pins: &Pins, statement: &Signed) -> anyhow::Result<Pins> {
    let (purpose, old_key) = if statement.key_id == pins.policy_key_id {
        ("policy", pins.policy_key_bytes())
    } else if statement.key_id == pins.grant_key_id {
        ("grant", pins.grant_key_bytes())
    } else {
        bail!("the rotation is not signed by a pinned key");
    };
    let bytes = signed::verify(statement, domain::ROTATE, &old_key).map_err(|e| anyhow!("rotation refused: {e}"))?;
    let r: Rotation = serde_json::from_slice(&bytes).map_err(|_| anyhow!("the rotation statement is malformed"))?;
    if r.v != 1 {
        bail!("unsupported rotation version");
    }
    if r.purpose != purpose {
        bail!("the rotation's purpose does not match the key that signed it");
    }
    if r.old_key_id != statement.key_id {
        bail!("the rotation names another old key");
    }
    let issued = crate::util::parse_unix(&r.issued_at).ok_or_else(|| anyhow!("the rotation time is malformed"))?;
    let new_key = signed::b64_decode(&r.new_key).ok_or_else(|| anyhow!("the new key is not base64"))?;
    if new_key.len() != 32 {
        bail!("the new key is not 32 bytes");
    }
    let new_id = signed::key_id(&new_key);
    if new_id == r.old_key_id {
        bail!("the new key is the old key");
    }
    let other_id = if purpose == "policy" {
        &pins.grant_key_id
    } else {
        &pins.policy_key_id
    };
    if &new_id == other_id || new_id == pins.broker_key_id {
        bail!("the new key is already used for something else");
    }
    let last = if purpose == "policy" {
        pins.policy_rotated_at
    } else {
        pins.grant_rotated_at
    };
    if last.is_some_and(|l| issued <= l) {
        bail!("the rotation is older than the last one applied");
    }
    let mut next = pins.clone();
    if purpose == "policy" {
        next.policy_key = signed::b64_encode(&new_key);
        next.policy_key_id = new_id;
        next.policy_rotated_at = Some(issued);
    } else {
        next.grant_key = signed::b64_encode(&new_key);
        next.grant_key_id = new_id;
        next.grant_rotated_at = Some(issued);
    }
    Ok(next)
}

pub fn load_pins(path: &Path, store: &dyn Store, broker_key_id: &str) -> Option<Pins> {
    let bytes = store.read(path, MAX_FILE).ok().flatten()?;
    let pins: Pins = serde_json::from_slice(&bytes).ok()?;
    // Pins taken for another broker key do not count; the server re-pins after it approved the new key.
    (pins.broker_key_id == broker_key_id).then_some(pins)
}

pub fn save_pins(path: &Path, store: &dyn Store, pins: &Pins) -> anyhow::Result<()> {
    store
        .write(path, &serde_json::to_vec_pretty(pins)?, false)
        .context("storing the pinned keys")
}

/// What the broker remembers between starts besides keys and journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerFile {
    pub broker_key_id: String,
    #[serde(default)]
    pub device_id: Option<i64>,
    #[serde(default)]
    pub server_url: Option<String>,
    pub key_status: KeyStatus,
}

impl BrokerFile {
    pub fn fresh(broker_key_id: &str) -> BrokerFile {
        BrokerFile {
            broker_key_id: broker_key_id.into(),
            device_id: None,
            server_url: None,
            key_status: KeyStatus::Unknown,
        }
    }
}

pub fn load_state(path: &Path, store: &dyn Store, broker_key_id: &str) -> BrokerFile {
    store
        .read(path, MAX_FILE)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<BrokerFile>(&b).ok())
        .filter(|s| s.broker_key_id == broker_key_id)
        .unwrap_or_else(|| BrokerFile::fresh(broker_key_id))
}

pub fn save_state(path: &Path, store: &dyn Store, s: &BrokerFile) -> anyhow::Result<()> {
    store
        .write(path, &serde_json::to_vec_pretty(s)?, false)
        .context("storing the broker state")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::store::{test_dir, TestStore};
    use ring::rand::SystemRandom;

    pub fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    pub fn pins_for(policy: &Ed25519KeyPair, grant: &Ed25519KeyPair, broker_key_id: &str) -> Pins {
        let body = PinsBody {
            policy_key: signed::b64_encode(policy.public_key().as_ref()),
            grant_key: signed::b64_encode(grant.public_key().as_ref()),
            policy_key_id: signed::key_id(policy.public_key().as_ref()),
            grant_key_id: signed::key_id(grant.public_key().as_ref()),
        };
        take_pins(None, &body, broker_key_id, 100).unwrap()
    }

    #[test]
    fn the_key_is_created_once_and_reloaded() {
        let dir = test_dir("keys");
        let path = dir.join("broker-key.bin");
        let (a, origin) = load_or_create(&path, &TestStore).unwrap();
        assert_eq!(origin, KeyOrigin::Created);
        let (b, origin) = load_or_create(&path, &TestStore).unwrap();
        assert_eq!(origin, KeyOrigin::Loaded);
        assert_eq!(a.key_id, b.key_id);
        // A key file sealed elsewhere (a copied installation) is replaced by a new key.
        std::fs::write(&path, b"sealed on another machine").unwrap();
        let (c, origin) = load_or_create(&path, &TestStore).unwrap();
        assert_eq!(origin, KeyOrigin::Replaced);
        assert_ne!(c.key_id, a.key_id);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pins_are_taken_only_once() {
        let (p, g) = (keypair(), keypair());
        let pins = pins_for(&p, &g, "broker");
        let body = PinsBody {
            policy_key: pins.policy_key.clone(),
            grant_key: pins.grant_key.clone(),
            policy_key_id: pins.policy_key_id.clone(),
            grant_key_id: pins.grant_key_id.clone(),
        };
        assert!(take_pins(Some(&pins), &body, "broker", 1).is_err());
        let mut bad = body.clone();
        bad.grant_key_id = "0000000000000000".into();
        assert!(take_pins(None, &bad, "broker", 1).is_err());
        let same = PinsBody {
            grant_key: body.policy_key.clone(),
            grant_key_id: body.policy_key_id.clone(),
            ..body
        };
        assert!(take_pins(None, &same, "broker", 1).is_err());
    }

    fn rotation(signer: &Ed25519KeyPair, purpose: &str, new: &Ed25519KeyPair, at: &str) -> Signed {
        let stmt = serde_json::json!({
            "v": 1, "purpose": purpose, "old_key_id": signed::key_id(signer.public_key().as_ref()),
            "new_key": signed::b64_encode(new.public_key().as_ref()), "issued_at": at
        });
        signed::sign(domain::ROTATE, &serde_json::to_vec(&stmt).unwrap(), signer)
    }

    #[test]
    fn rotation_needs_the_old_key_and_is_not_replayed() {
        let (p, g, g2, g3) = (keypair(), keypair(), keypair(), keypair());
        let pins = pins_for(&p, &g, "broker");
        // Signed by the grant key for the grant purpose: accepted.
        let r1 = rotation(&g, "grant", &g2, "2026-12-06T10:00:00Z");
        let next = rotate(&pins, &r1).unwrap();
        assert_eq!(next.grant_key_id, signed::key_id(g2.public_key().as_ref()));
        assert_eq!(next.policy_key_id, pins.policy_key_id);
        // The same statement again: the old key is no longer pinned.
        assert!(rotate(&next, &r1).is_err());
        // Signed by the policy key but claiming the grant purpose: refused.
        let wrong = rotation(&p, "grant", &g3, "2026-12-06T11:00:00Z");
        assert!(rotate(&next, &wrong).is_err());
        // Signed by an unpinned key: refused.
        let stranger = rotation(&g3, "grant", &g3, "2026-12-06T11:00:00Z");
        assert!(rotate(&next, &stranger).is_err());
        // Rotating to the other purpose's key: refused.
        let clash = rotation(&g2, "grant", &p, "2026-12-06T12:00:00Z");
        assert!(rotate(&next, &clash).is_err());
        // An older statement from the new key: refused.
        let older = rotation(&g2, "grant", &g3, "2026-12-06T09:00:00Z");
        assert!(rotate(&next, &older).is_err());
        let newer = rotation(&g2, "grant", &g3, "2026-12-06T12:00:00Z");
        assert!(rotate(&next, &newer).is_ok());
    }

    #[test]
    fn pins_for_another_broker_key_are_ignored() {
        let dir = test_dir("pins");
        let path = dir.join("pins.json");
        let pins = pins_for(&keypair(), &keypair(), "broker-a");
        save_pins(&path, &TestStore, &pins).unwrap();
        assert!(load_pins(&path, &TestStore, "broker-a").is_some());
        assert!(load_pins(&path, &TestStore, "broker-b").is_none());
        std::fs::remove_dir_all(dir).ok();
    }
}
