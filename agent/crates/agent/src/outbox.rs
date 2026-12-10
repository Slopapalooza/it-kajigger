//! Durable outgoing frames.
//!
//! Final `job_update` frames and events are written to disk before anything
//! else happens to them and are deleted only after they were written to the
//! WebSocket. If the connection is down they wait here and are replayed in
//! order after the next `welcome`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kajigger_common::files::write_atomic;
use kajigger_common::protocol::AgentMessage;
use tokio::sync::Notify;

/// Oldest entries are dropped beyond this many.
const MAX_ENTRIES: usize = 2000;

pub struct Outbox {
    dir: PathBuf,
    counter: AtomicU64,
    /// The time stamp (microseconds) in the newest name. Names never go below it, so a clock that is set
    /// back (a time sync, a restart with a drifting clock) cannot put a new frame before an older one.
    last_stamp: AtomicU64,
    notify: Notify,
    /// A frame was stored since the session last began sending the outbox. The session checks it before every
    /// frame from the volatile queue, so a frame stored first is sent first.
    unsent: AtomicBool,
}

/// The time stamp at the start of an entry's name.
fn stamp_of(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    name.get(..20)?.parse().ok()
}

impl Outbox {
    pub fn open(dir: &Path) -> Outbox {
        if let Err(e) = std::fs::create_dir_all(dir) {
            log::error!(target: "outbox", "could not create {}: {e}", dir.display());
        }
        let mut outbox = Outbox {
            dir: dir.to_path_buf(),
            counter: AtomicU64::new(0),
            last_stamp: AtomicU64::new(0),
            notify: Notify::new(),
            unsent: AtomicBool::new(false),
        };
        // The counter starts again at zero in a new process, so a new name must also be past the newest
        // stamp on disk, not merely equal to it.
        let newest = outbox.entries().iter().filter_map(|p| stamp_of(p)).max();
        if let Some(newest) = newest {
            *outbox.last_stamp.get_mut() = newest.saturating_add(1);
            *outbox.unsent.get_mut() = true;
        }
        outbox
    }

    /// The name of the next entry; `now` is the clock in microseconds.
    fn next_name(&self, now: u64) -> String {
        let previous = self.last_stamp.fetch_max(now, Ordering::SeqCst);
        let stamp = previous.max(now);
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        // Zero-padded so that names sort in the order the frames were produced.
        format!("{stamp:020}-{n:08}.json")
    }

    fn entries(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|x| x == "json"))
                    .filter(|p| p.file_name().is_some_and(|n| !n.to_string_lossy().starts_with('.')))
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files
    }

    /// Stores a frame. Returns false when it could not be written.
    pub fn push(&self, message: &AgentMessage) -> bool {
        let Ok(bytes) = serde_json::to_vec(message) else {
            return false;
        };
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
            .unwrap_or_default();
        let path = self.dir.join(self.next_name(micros));
        if let Err(e) = write_atomic(&path, &bytes) {
            log::error!(target: "outbox", "could not store a frame: {e}");
            return false;
        }
        let entries = self.entries();
        if entries.len() > MAX_ENTRIES {
            for old in &entries[..entries.len() - MAX_ENTRIES] {
                let _ = std::fs::remove_file(old);
            }
            log::warn!(target: "outbox", "outbox is full; the oldest frames were dropped");
        }
        // Set after the file is in place: whoever sees the flag also finds the file.
        self.unsent.store(true, Ordering::SeqCst);
        self.notify.notify_one();
        true
    }

    /// Whether a frame may have been stored since the last [`Outbox::begin_send`].
    pub fn has_unsent(&self) -> bool {
        self.unsent.load(Ordering::SeqCst)
    }

    /// Call before reading [`Outbox::pending`] to send it. Cleared first, so a frame stored during the send sets
    /// it again.
    pub fn begin_send(&self) {
        self.unsent.store(false, Ordering::SeqCst);
    }

    /// The oldest frames, in order. Unreadable files are removed.
    pub fn pending(&self, limit: usize) -> Vec<(PathBuf, AgentMessage)> {
        let mut out = Vec::new();
        for path in self.entries() {
            if out.len() >= limit {
                break;
            }
            match std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<AgentMessage>(&b).ok())
            {
                Some(message) => out.push((path, message)),
                None => {
                    log::warn!(target: "outbox", "dropping an unreadable frame: {}", path.display());
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        out
    }

    /// Call after a frame was written to the connection. False when the file is still there.
    pub fn remove(&self, path: &Path) -> bool {
        match std::fs::remove_file(path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries().is_empty()
    }

    /// Completes when a frame has been stored since the last call.
    pub async fn wait(&self) {
        self.notify.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::protocol::{Event, EventKind, JobUpdate, Severity};

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("kajigger-outbox-test-{}", uuid::Uuid::new_v4().as_simple()))
    }

    #[test]
    fn frames_survive_and_keep_their_order() {
        let dir = temp();
        {
            let outbox = Outbox::open(&dir);
            assert!(outbox.is_empty());
            for id in 1..=5 {
                assert!(outbox.push(&AgentMessage::JobUpdate(JobUpdate::failed(id, "x"))));
            }
        }
        // A new instance (after a restart) sees the same frames in order.
        let outbox = Outbox::open(&dir);
        let pending = outbox.pending(100);
        let ids: Vec<u64> = pending
            .iter()
            .map(|(_, m)| match m {
                AgentMessage::JobUpdate(u) => u.job_id,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
        assert_eq!(outbox.pending(2).len(), 2);

        outbox.remove(&pending[0].0);
        assert_eq!(outbox.pending(100).len(), 4);
        for (path, _) in outbox.pending(100) {
            outbox.remove(&path);
        }
        assert!(outbox.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_frames_are_discarded() {
        let dir = temp();
        let outbox = Outbox::open(&dir);
        std::fs::write(dir.join("00000000000000000001-00000000.json"), b"not json").expect("write");
        outbox.push(&AgentMessage::Event(Event::other(
            EventKind::UserLogon,
            Severity::Info,
            "hi".into(),
            serde_json::json!({}),
        )));
        let pending = outbox.pending(10);
        assert_eq!(pending.len(), 1);
        assert_eq!(std::fs::read_dir(&dir).expect("list").count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clock_set_back_does_not_reorder_frames() {
        let dir = temp();
        std::fs::create_dir_all(&dir).expect("mkdir");
        // A frame stored while the clock was far ahead (or before it was set back).
        let ahead = dir.join("05000000000000000000-00000007.json");
        std::fs::write(
            &ahead,
            serde_json::to_vec(&AgentMessage::JobUpdate(JobUpdate::failed(1, "x"))).expect("json"),
        )
        .expect("write");
        let outbox = Outbox::open(&dir);
        assert!(outbox.push(&AgentMessage::JobUpdate(JobUpdate::failed(2, "x"))));
        let first = outbox.next_name(1);
        let later_with_an_earlier_clock = outbox.next_name(0);
        assert!(
            later_with_an_earlier_clock > first,
            "names keep growing within a process"
        );
        let ids: Vec<u64> = outbox
            .pending(10)
            .iter()
            .map(|(_, m)| match m {
                AgentMessage::JobUpdate(u) => u.job_id,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(ids, vec![1, 2]);
        assert!(outbox.remove(&ahead));
        assert!(outbox.remove(&ahead), "a frame that is already gone counts as removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn push_wakes_a_waiter() {
        let dir = temp();
        let outbox = std::sync::Arc::new(Outbox::open(&dir));
        let waiter = outbox.clone();
        let task = tokio::spawn(async move { waiter.wait().await });
        tokio::task::yield_now().await;
        outbox.push(&AgentMessage::Pong);
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("woken")
            .expect("join");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
