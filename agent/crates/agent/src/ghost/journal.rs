//! The change journal: one record per Ghost Shell change, written before the
//! change runs and again after it. A change whose record exists is never run
//! again, so a repeated or replayed call can only report (protocol 11.2).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use kajigger_common::files::write_json_atomic;
use kajigger_common::protocol::{GhostCall, GhostStatus};
use kajigger_common::timefmt::now_rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Records older than this are removed.
const KEEP: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub op_id: String,
    pub workspace_id: i64,
    pub operation: String,
    pub started_at: String,
    #[serde(default)]
    pub done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<GhostStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub result: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// How often old records are looked for while the agent runs (it may run for months).
const PRUNE_EVERY: Duration = Duration::from_secs(24 * 3600);

pub struct Journal {
    dir: PathBuf,
    last_prune: std::sync::Mutex<std::time::Instant>,
}

/// `op-<the ID's bytes in hex>.json`.
fn file_name(op_id: &str) -> String {
    let hex: String = op_id.bytes().map(|b| format!("{b:02x}")).collect();
    format!("op-{hex}.json")
}

/// Names Windows reads as devices, whatever follows a dot.
fn is_device_name(id: &str) -> bool {
    let upper = id.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.len() == 4
            && upper.as_bytes()[3].is_ascii_digit())
}

/// Operation and request IDs: 1 to 64 of `[A-Za-z0-9_-]`, so they are safe as file names.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Journal {
    pub fn open(dir: &Path) -> Journal {
        let journal = Journal {
            dir: dir.to_path_buf(),
            last_prune: std::sync::Mutex::new(std::time::Instant::now()),
        };
        journal.prune();
        journal
    }

    /// Prunes when the last pruning is a day old.
    fn prune_when_due(&self) {
        let due = {
            let mut last = self.last_prune.lock().unwrap_or_else(|e| e.into_inner());
            let due = last.elapsed() >= PRUNE_EVERY;
            if due {
                *last = std::time::Instant::now();
            }
            due
        };
        if due {
            self.prune();
        }
    }

    /// The record's file. File names on Windows ignore case (`Op-1` and `op-1` would be one file) and some names
    /// are devices (`CON`, `NUL`, `COM1`, also with an extension), so the name is a fixed prefix and the ID's bytes in
    /// hex: one file per ID, exactly.
    fn path(&self, op_id: &str) -> PathBuf {
        self.dir.join(file_name(op_id))
    }

    pub fn get(&self, op_id: &str) -> Option<Record> {
        if !valid_id(op_id) {
            return None;
        }
        let record = match std::fs::read(self.path(op_id)) {
            Ok(bytes) => serde_json::from_slice::<Record>(&bytes).ok()?,
            // Records written by earlier agents are named after the ID itself; they go within seven days.
            Err(_) if !is_device_name(op_id) => {
                serde_json::from_slice::<Record>(&std::fs::read(self.dir.join(format!("{op_id}.json"))).ok()?).ok()?
            }
            Err(_) => return None,
        };
        // A record is only ever the one for exactly this ID (an older name may have been written for another case).
        (record.op_id == op_id).then_some(record)
    }

    /// Records that a change is about to run. The change must not run when this fails.
    pub fn start(&self, op_id: &str, call: &GhostCall) -> std::io::Result<()> {
        if !valid_id(op_id) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid operation id",
            ));
        }
        std::fs::create_dir_all(&self.dir)?;
        self.prune_when_due();
        let record = Record {
            op_id: op_id.to_string(),
            workspace_id: call.workspace_id,
            operation: call.operation.clone(),
            started_at: now_rfc3339(),
            done: false,
            status: None,
            error: None,
            result: Value::Null,
            finished_at: None,
        };
        write_json_atomic(&self.path(op_id), &record)
    }

    pub fn finish(&self, op_id: &str, status: GhostStatus, error: Option<String>, result: Value) {
        let Some(mut record) = self.get(op_id) else {
            log::warn!(target: "ghost", "no journal record for change {op_id} to finish");
            return;
        };
        record.done = true;
        record.status = Some(status);
        record.error = error;
        record.result = result;
        record.finished_at = Some(now_rfc3339());
        if let Err(e) = write_json_atomic(&self.path(op_id), &record) {
            log::warn!(target: "ghost", "could not record the outcome of change {op_id}: {e}");
        }
    }

    /// Removes records older than seven days.
    pub fn prune(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > KEEP);
            if old {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(op: &str) -> GhostCall {
        GhostCall {
            request_id: "r".into(),
            workspace_id: 3,
            generation: 1,
            operation: "services.control".into(),
            op_id: Some(op.into()),
            check_only: false,
            params: json!({}),
            expect: Value::Null,
        }
    }

    #[test]
    fn ids_are_file_safe() {
        assert!(valid_id("op-7Q3A_x"));
        assert!(!valid_id(""));
        assert!(!valid_id("../x"));
        assert!(!valid_id("a.b"));
        assert!(!valid_id(&"a".repeat(65)));
    }

    #[test]
    fn a_record_moves_from_started_to_done() {
        let dir = std::env::temp_dir().join(format!("kj-ghost-journal-{}", uuid::Uuid::new_v4()));
        let journal = Journal::open(&dir);
        assert!(journal.get("op-1").is_none());
        journal.start("op-1", &call("op-1")).unwrap();
        let started = journal.get("op-1").unwrap();
        assert!(!started.done);
        assert_eq!(started.workspace_id, 3);
        journal.finish(
            "op-1",
            GhostStatus::Stale,
            None,
            json!({"actual": {"status": "stopped"}}),
        );
        let done = journal.get("op-1").unwrap();
        assert!(done.done);
        assert_eq!(done.status, Some(GhostStatus::Stale));
        assert_eq!(done.result["actual"]["status"], "stopped");
        assert!(journal.start("../escape", &call("x")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ids_that_differ_only_in_case_or_name_a_device_have_their_own_records() {
        let dir = std::env::temp_dir().join(format!("kj-ghost-journal-{}", uuid::Uuid::new_v4()));
        let journal = Journal::open(&dir);
        journal.start("Op-1", &call("Op-1")).unwrap();
        assert!(journal.get("op-1").is_none(), "another ID, not the same change");
        journal.start("op-1", &call("op-1")).unwrap();
        assert_eq!(journal.get("Op-1").unwrap().op_id, "Op-1");
        assert_eq!(journal.get("op-1").unwrap().op_id, "op-1");
        for device in ["CON", "nul", "COM1", "lpt9", "AUX"] {
            assert!(is_device_name(device), "{device}");
            journal.start(device, &call(device)).unwrap();
            assert_eq!(journal.get(device).unwrap().op_id, device);
        }
        assert!(!is_device_name("COM") && !is_device_name("console") && !is_device_name("op-1"));
        assert_eq!(file_name("aZ_-9"), "op-615a5f2d39.json");
        // A record an older agent wrote under the ID's own name is still found, for that exact ID only.
        std::fs::write(
            dir.join("Old-7.json"),
            serde_json::to_vec(&Record {
                op_id: "Old-7".into(),
                workspace_id: 3,
                operation: "services.control".into(),
                started_at: now_rfc3339(),
                done: true,
                status: Some(GhostStatus::Ok),
                error: None,
                result: Value::Null,
                finished_at: None,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(journal.get("Old-7").is_some());
        assert!(journal.get("old-7").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_records_go_while_the_agent_runs() {
        let dir = std::env::temp_dir().join(format!("kj-ghost-journal-{}", uuid::Uuid::new_v4()));
        let journal = Journal::open(&dir);
        journal.start("op-old", &call("op-old")).unwrap();
        let eight_days = SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(journal.path("op-old"))
            .unwrap()
            .set_modified(eight_days)
            .unwrap();
        // Not due yet: the record stays.
        journal.start("op-new", &call("op-new")).unwrap();
        assert!(journal.get("op-old").is_some());
        // A day later the next change removes it.
        *journal.last_prune.lock().unwrap() = std::time::Instant::now() - PRUNE_EVERY;
        journal.start("op-newer", &call("op-newer")).unwrap();
        assert!(journal.get("op-old").is_none());
        assert!(journal.get("op-new").is_some() && journal.get("op-newer").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
