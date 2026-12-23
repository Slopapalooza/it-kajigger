//! Turning BitLocker on for the Windows drive, and on again when it is suspended (protocol section 3,
//! `bitlocker_enable` and `bitlocker_resume`).
//!
//! - [`readiness`] decides whether it can be turned on, check by check.
//! - [`enable`] is the job: recovery key first, stored by the server, then encryption.
//! - [`resume`] is the job for a drive whose protection is suspended.
//! - [`State`] connects the job to the server's `bitlocker_escrow_ack` and keeps the `encryption` inventory
//!   fresh while a drive is being encrypted.

pub mod enable;
pub mod readiness;
pub mod resume;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kajigger_common::protocol::{BitlockerEscrowAck, Section};
use serde_json::Value;
use tokio::sync::{oneshot, Notify};

use crate::core::Core;

/// How often the `encryption` section is sent while a drive is being encrypted or decrypted.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(120);

type Waiters = HashMap<(u64, String), oneshot::Sender<BitlockerEscrowAck>>;

/// BitLocker state the running agent keeps.
#[derive(Default)]
pub struct State {
    /// Jobs waiting for the server to confirm a stored recovery key, by job and key protector ID.
    waiting: Mutex<Waiters>,
    /// The last `encryption` inventory showed a drive being encrypted or decrypted.
    changing: AtomicBool,
    wake: Notify,
    /// A `bitlocker_enable` or `bitlocker_resume` job is running, or the removal of a key it left behind (see
    /// `enable::KeyCleanup`).
    enabling: Arc<AtomicBool>,
}

/// Held while a `bitlocker_enable` or `bitlocker_resume` job runs; see [`State::begin_enable`]. It owns what it
/// releases, so a task that outlives the job (removing a key the job left behind) can hold it until it is done.
pub struct EnableGuard(Arc<AtomicBool>);

impl Drop for EnableGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Stops waiting for an answer when dropped, also when the job is dropped at its hard deadline.
pub struct AckGuard<'a> {
    state: &'a State,
    job_id: u64,
    protector_id: String,
}

impl Drop for AckGuard<'_> {
    fn drop(&mut self) {
        self.state.forget(self.job_id, &self.protector_id);
    }
}

/// Key protector IDs are compared uppercase and without braces.
pub fn key_id(id: &str) -> String {
    id.trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_uppercase()
}

impl State {
    fn lock(&self) -> std::sync::MutexGuard<'_, Waiters> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts waiting for the answer about one key.
    pub fn expect_ack(&self, job_id: u64, protector_id: &str) -> oneshot::Receiver<BitlockerEscrowAck> {
        let (tx, rx) = oneshot::channel();
        self.lock().insert((job_id, key_id(protector_id)), tx);
        rx
    }

    /// Stops waiting (the answer came, or the job gave up).
    pub fn forget(&self, job_id: u64, protector_id: &str) {
        self.lock().remove(&(job_id, key_id(protector_id)));
    }

    /// Like [`State::expect_ack`], and stops waiting when the returned guard is dropped.
    pub fn expect_ack_guarded(
        &self,
        job_id: u64,
        protector_id: &str,
    ) -> (oneshot::Receiver<BitlockerEscrowAck>, AckGuard<'_>) {
        let rx = self.expect_ack(job_id, protector_id);
        let guard = AckGuard {
            state: self,
            job_id,
            protector_id: protector_id.to_string(),
        };
        (rx, guard)
    }

    /// Only one `bitlocker_enable` job may run at a time: two would each see the other's new protectors as their
    /// own, and one job's cleanup could remove a recovery key the other is about to encrypt the drive with. A
    /// `bitlocker_resume` job takes the same turn.
    /// `None` while another one runs.
    pub fn begin_enable(&self) -> Option<EnableGuard> {
        self.enabling
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| EnableGuard(self.enabling.clone()))
    }

    /// A `bitlocker_escrow_ack` from the server. One nobody waits for is ignored.
    pub fn on_ack(&self, ack: BitlockerEscrowAck) {
        let waiter = self.lock().remove(&(ack.job_id, key_id(&ack.protector_id)));
        match waiter {
            Some(tx) => {
                let _ = tx.send(ack);
            }
            None => log::debug!(target: "bitlocker", "escrow answer for job {} that nothing waits for", ack.job_id),
        }
    }

    /// Looks at a collected `encryption` document: while a drive is being encrypted or decrypted, the section
    /// is sent again every [`PROGRESS_INTERVAL`].
    pub fn note_inventory(&self, doc: &Value) {
        let busy = doc["volumes"].as_array().is_some_and(|volumes| {
            volumes.iter().any(|v| {
                matches!(
                    v["status"].as_str(),
                    Some("encryption_in_progress") | Some("decryption_in_progress")
                )
            })
        });
        self.changing.store(busy, Ordering::SeqCst);
        if busy {
            self.wake.notify_one();
        }
    }

    pub fn is_changing(&self) -> bool {
        self.changing.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn lock_is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// Keeps the `encryption` section current while a drive is being encrypted or decrypted, so the console shows
/// the progress. Started with the agent; idle until an inventory shows such a drive (after a restart too).
pub async fn progress_task(core: Arc<Core>) {
    loop {
        tokio::select! {
            _ = core.bitlocker.wake.notified() => {}
            _ = core.stop.canceled() => return,
        }
        while core.bitlocker.is_changing() {
            tokio::select! {
                _ = tokio::time::sleep(PROGRESS_INTERVAL) => {}
                _ = core.stop.canceled() => return,
            }
            if core.is_connected() && core.is_approved() {
                // Collecting the section updates `changing` (see `Core::collect_and_send`).
                core.send_inventory(&[Section::Encryption]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ack(job_id: u64, id: &str, stored: bool) -> BitlockerEscrowAck {
        BitlockerEscrowAck {
            job_id,
            protector_id: id.into(),
            stored,
            error: None,
        }
    }

    #[tokio::test]
    async fn an_answer_reaches_the_job_that_waits_for_that_key_only() {
        let state = State::default();
        let mut a = state.expect_ack(7, "{1b2c3d4e-0000-4a5b-8c9d-0123456789ab}");
        let mut b = state.expect_ack(8, "1B2C3D4E-0000-4A5B-8C9D-0123456789AB");

        // Another job's answer, or one for another key, does not count.
        state.on_ack(ack(9, "1B2C3D4E-0000-4A5B-8C9D-0123456789AB", true));
        state.on_ack(ack(7, "FFFFFFFF-0000-4A5B-8C9D-0123456789AB", true));
        assert!(a.try_recv().is_err());

        state.on_ack(ack(7, "1B2C3D4E-0000-4A5B-8C9D-0123456789AB", true));
        assert!(a.await.expect("answer").stored);

        state.forget(8, "1b2c3d4e-0000-4a5b-8c9d-0123456789ab");
        assert!(b.try_recv().is_err(), "nothing arrives after forgetting");
        state.on_ack(ack(8, "1B2C3D4E-0000-4A5B-8C9D-0123456789AB", true));
        assert!(state.lock().is_empty());
    }

    #[test]
    fn only_one_enable_job_runs_at_a_time() {
        let state = State::default();
        let first = state.begin_enable().expect("first");
        assert!(
            state.begin_enable().is_none(),
            "a second job is refused while the first runs"
        );
        drop(first);
        assert!(state.begin_enable().is_some(), "free again once the first is done");
    }

    #[test]
    fn a_dropped_wait_stops_waiting() {
        let state = State::default();
        let (_rx, guard) = state.expect_ack_guarded(7, "1B2C3D4E-0000-4A5B-8C9D-0123456789AB");
        assert_eq!(state.lock().len(), 1);
        drop(guard);
        assert!(state.lock().is_empty());
    }

    #[test]
    fn progress_is_watched_only_while_a_drive_changes() {
        let state = State::default();
        state.note_inventory(&json!({ "volumes": [ { "status": "fully_decrypted" } ] }));
        assert!(!state.is_changing());
        state.note_inventory(
            &json!({ "volumes": [ { "status": "fully_decrypted" }, { "status": "encryption_in_progress" } ] }),
        );
        assert!(state.is_changing());
        state.note_inventory(&json!({ "volumes": [ { "status": "encryption_paused" } ] }));
        assert!(!state.is_changing(), "a paused drive is not polled");
        state.note_inventory(&json!({ "supported": false }));
        assert!(!state.is_changing());
    }
}
