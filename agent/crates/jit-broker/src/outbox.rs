//! The outbox (contract section 4.3): every envelope to the server is signed, numbered with a `seq` that rises by
//! one for the life of the broker key, stored durably, and sent again until the server acknowledges it.
//!
//! `outbox\state.json` holds the key ID and the last `seq` used; it is written (flushed) before an envelope with that
//! number exists, so a crash never reuses a number. Each envelope is `outbox\<seq>.env` (20 digits).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use kajigger_jit_common::signed::{domain, Signed};

use crate::clock::Now;
use crate::keys::BrokerKey;
use crate::store::Store;
use crate::wire::{up, UpStatement};

/// More pending envelopes than this: `state` envelopes are dropped first (each is superseded by the next); if the
/// outbox is still full, new privileged work stops (design 16.3 "audit buffer fills").
pub const MAX_PENDING: usize = 5000;
const MAX_ENVELOPE: usize = 1024 * 1024;
/// Largest statement sent as such (well under the agent's 4 MiB frame and the stored-envelope limit once base64
/// encoded and signed).
pub const MAX_STATEMENT: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboxState {
    key_id: String,
    last_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    kind: String,
    signed: Signed,
}

pub struct Outbox {
    dir: PathBuf,
    key_id: String,
    last_seq: u64,
    pending: BTreeMap<u64, Stored>,
}

impl Outbox {
    /// Opens the outbox for `key_id`. An outbox of another key (the broker key was replaced) starts over at 1.
    pub fn open(dir: &Path, key_id: &str, store: &dyn Store) -> anyhow::Result<Outbox> {
        let state: Option<OutboxState> = store
            .read(&dir.join("state.json"), 4096)
            .context("reading the outbox state")?
            .and_then(|b| serde_json::from_slice(&b).ok());
        let mut out = Outbox {
            dir: dir.to_path_buf(),
            key_id: key_id.to_string(),
            last_seq: 0,
            pending: BTreeMap::new(),
        };
        let same_key = state.as_ref().is_some_and(|s| s.key_id == key_id);
        if same_key {
            out.last_seq = state.map(|s| s.last_seq).unwrap_or(0);
        }
        for entry in std::fs::read_dir(dir).context("listing the outbox")? {
            let path = entry?.path();
            let Some(seq) = envelope_seq(&path) else { continue };
            if !same_key || seq > out.last_seq {
                // Another key's envelopes, or one numbered past the recorded state (cannot happen when the state
                // is written first): never send them.
                store.remove(&path).ok();
                continue;
            }
            match store
                .read(&path, MAX_ENVELOPE)
                .ok()
                .flatten()
                .and_then(|b| serde_json::from_slice::<Stored>(&b).ok())
            {
                Some(s) => {
                    out.pending.insert(seq, s);
                }
                None => {
                    store.remove(&path).ok();
                }
            }
        }
        if !same_key {
            out.save_state(store)?;
        }
        Ok(out)
    }

    fn save_state(&self, store: &dyn Store) -> anyhow::Result<()> {
        let s = OutboxState {
            key_id: self.key_id.clone(),
            last_seq: self.last_seq,
        };
        store
            .write(&self.dir.join("state.json"), &serde_json::to_vec(&s)?, false)
            .context("storing the outbox state")
    }

    /// Whether this key has never sent anything.
    #[cfg(test)]
    pub fn is_new(&self) -> bool {
        self.last_seq == 0
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Full even after dropping superseded `state` envelopes.
    pub fn is_full(&self) -> bool {
        self.pending.len() >= MAX_PENDING
    }

    /// Signs, numbers, and stores an envelope; returns the signed statement to send now.
    pub fn push(
        &mut self,
        key: &BrokerKey,
        store: &dyn Store,
        kind: &str,
        body: Value,
        now: &Now,
    ) -> anyhow::Result<Signed> {
        if self.pending.len() >= MAX_PENDING {
            self.drop_superseded(store);
        }
        if self.pending.len() >= MAX_PENDING && kind == up::STATE {
            bail!("the outbox is full");
        }
        let seq = self.last_seq + 1;
        self.last_seq = seq;
        if let Err(e) = self.save_state(store) {
            self.last_seq = seq - 1;
            return Err(e);
        }
        let mut statement = UpStatement {
            v: 1,
            seq,
            kind: kind.to_string(),
            at: now.wall_text(),
            boot_id: now.boot_id.clone(),
            body,
        };
        let mut bytes = serde_json::to_vec(&statement)?;
        // An envelope the agent would refuse (frame limit) would stop the strictly ordered sequence forever: its
        // body is replaced by a small event saying so, and the sequence keeps moving.
        if bytes.len() > MAX_STATEMENT {
            let size = bytes.len();
            statement.kind = up::EVENT.to_string();
            statement.body = serde_json::json!({
                "category": "envelope_too_large", "severity": "error",
                "message": "An envelope was too large to send and was replaced.",
                "data": {"kind": kind, "size": size},
            });
            bytes = serde_json::to_vec(&statement)?;
        }
        let signed = key.sign(domain::UP, &bytes);
        let stored = Stored {
            kind: statement.kind.clone(),
            signed: signed.clone(),
        };
        store
            .write(
                &self.dir.join(format!("{seq:020}.env")),
                &serde_json::to_vec(&stored)?,
                false,
            )
            .context("storing an envelope")?;
        self.pending.insert(seq, stored);
        Ok(signed)
    }

    /// The `seq` of the newest envelope (0 before the first).
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// The kind the newest envelope was stored as (an oversized one is stored as an `event`).
    pub fn last_kind(&self) -> Option<&str> {
        self.pending.get(&self.last_seq).map(|s| s.kind.as_str())
    }

    fn drop_superseded(&mut self, store: &dyn Store) {
        let states: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, s)| s.kind == up::STATE)
            .map(|(k, _)| *k)
            .collect();
        // Keep the newest state envelope.
        for seq in states.iter().take(states.len().saturating_sub(1)) {
            self.pending.remove(seq);
            store.remove(&self.dir.join(format!("{seq:020}.env"))).ok();
        }
    }

    /// The server stored everything up to `seq`.
    pub fn ack(&mut self, seq: u64, store: &dyn Store) {
        if seq > self.last_seq {
            // An acknowledgement for something never sent; ignore it rather than dropping envelopes.
            return;
        }
        let done: Vec<u64> = self.pending.range(..=seq).map(|(k, _)| *k).collect();
        for s in done {
            self.pending.remove(&s);
            store.remove(&self.dir.join(format!("{s:020}.env"))).ok();
        }
    }

    /// The oldest envelope not yet acknowledged.
    pub fn first_pending(&self) -> Option<u64> {
        self.pending.keys().next().copied()
    }

    /// Envelopes not yet acknowledged with `seq` at least `from` and below `below`, oldest first.
    pub fn pending_range(&self, from: u64, below: u64) -> Vec<(u64, Signed)> {
        if from >= below {
            return Vec::new();
        }
        self.pending
            .range(from..below)
            .map(|(k, s)| (*k, s.signed.clone()))
            .collect()
    }
}

fn envelope_seq(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let digits = name.strip_suffix(".env")?;
    (digits.len() == 20 && digits.bytes().all(|c| c.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::load_or_create;
    use crate::store::{test_dir, TestStore};

    fn now() -> Now {
        Now {
            wall: 1_765_040_000,
            interrupt_ms: 1,
            boot_id: "b".into(),
        }
    }

    #[test]
    fn seq_rises_survives_restarts_and_acks_remove() {
        let dir = test_dir("outbox");
        let (key, _) = load_or_create(&dir.join("k.bin"), &TestStore).unwrap();
        let mut o = Outbox::open(&dir, &key.key_id, &TestStore).unwrap();
        assert!(o.is_new());
        let a = o
            .push(&key, &TestStore, up::REGISTER, serde_json::json!({}), &now())
            .unwrap();
        o.push(&key, &TestStore, up::STATE, serde_json::json!({}), &now())
            .unwrap();
        o.push(&key, &TestStore, up::EVENT, serde_json::json!({}), &now())
            .unwrap();
        let stmt: UpStatement =
            serde_json::from_slice(&kajigger_jit_common::signed::verify(&a, domain::UP, &key.public).unwrap()).unwrap();
        assert_eq!((stmt.seq, stmt.kind.as_str()), (1, "register"));
        drop(o);
        let mut o = Outbox::open(&dir, &key.key_id, &TestStore).unwrap();
        assert_eq!(o.len(), 3);
        o.ack(2, &TestStore);
        assert_eq!(o.len(), 1);
        // An ack beyond what was sent changes nothing.
        o.ack(99, &TestStore);
        assert_eq!(o.len(), 1);
        let next = o
            .push(&key, &TestStore, up::EVENT, serde_json::json!({}), &now())
            .unwrap();
        let stmt: UpStatement =
            serde_json::from_slice(&kajigger_jit_common::signed::verify(&next, domain::UP, &key.public).unwrap())
                .unwrap();
        assert_eq!(stmt.seq, 4);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_new_key_starts_over() {
        let dir = test_dir("outbox-key");
        let (key, _) = load_or_create(&dir.join("k.bin"), &TestStore).unwrap();
        let mut o = Outbox::open(&dir, &key.key_id, &TestStore).unwrap();
        o.push(&key, &TestStore, up::REGISTER, serde_json::json!({}), &now())
            .unwrap();
        drop(o);
        let o2 = Outbox::open(&dir, &key.key_id, &TestStore).unwrap();
        assert_eq!(o2.first_pending(), Some(1));
        assert_eq!(o2.pending_range(1, 5).len(), 1);
        assert!(o2.pending_range(2, 5).is_empty());
        drop(o2);
        let o = Outbox::open(&dir, "another-key", &TestStore).unwrap();
        assert!(o.is_new());
        assert_eq!(o.len(), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_oversized_envelope_becomes_a_small_event() {
        let dir = test_dir("outbox-big");
        let (key, _) = load_or_create(&dir.join("k.bin"), &TestStore).unwrap();
        let mut o = Outbox::open(&dir, &key.key_id, &TestStore).unwrap();
        let big = serde_json::json!({"x": "y".repeat(MAX_STATEMENT + 10)});
        let s = o.push(&key, &TestStore, up::REQUEST, big, &now()).unwrap();
        let stmt: UpStatement =
            serde_json::from_slice(&kajigger_jit_common::signed::verify(&s, domain::UP, &key.public).unwrap()).unwrap();
        assert_eq!(stmt.kind, "event");
        assert_eq!(stmt.seq, 1);
        assert_eq!(stmt.body["data"]["kind"], "request");
        assert_eq!(o.last_kind(), Some("event"));
        o.push(&key, &TestStore, up::LEASE, serde_json::json!({}), &now())
            .unwrap();
        assert_eq!(o.last_kind(), Some(up::LEASE));
        std::fs::remove_dir_all(dir).ok();
    }
}
