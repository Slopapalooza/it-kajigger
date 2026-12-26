//! Changes that take a while (copying, moving, or deleting a whole folder) report how far they are, and can be
//! canceled between two items. A job lives while its change runs; `files.jobs` reads the jobs of a workspace and
//! `files.cancel` asks one to stop. A workspace that closes, expires, or is replaced cancels its jobs.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde_json::{json, Value};

/// One running change.
pub struct Job {
    workspace_id: i64,
    op_id: String,
    operation: String,
    path: String,
    started: Instant,
    phase: Mutex<&'static str>,
    current: Mutex<String>,
    pub total_items: AtomicU64,
    pub done_items: AtomicU64,
    pub total_bytes: AtomicU64,
    pub done_bytes: AtomicU64,
    cancel: AtomicBool,
}

impl Job {
    /// A job that is not listed anywhere, for changes run outside a workspace call (tests).
    pub fn detached(operation: &str, path: &str) -> Arc<Job> {
        Arc::new(Job::new(0, "", operation, path))
    }

    fn new(workspace_id: i64, op_id: &str, operation: &str, path: &str) -> Job {
        Job {
            workspace_id,
            op_id: op_id.into(),
            operation: operation.into(),
            path: path.into(),
            started: Instant::now(),
            phase: Mutex::new("counting"),
            current: Mutex::new(String::new()),
            total_items: AtomicU64::new(0),
            done_items: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            done_bytes: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
        }
    }

    pub fn canceled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn phase(&self, phase: &'static str) {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = phase;
    }

    /// The item being worked on, as the technician sees it.
    pub fn at(&self, path: String) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = path;
    }

    pub fn totals(&self, items: u64, bytes: u64) {
        self.total_items.store(items, Ordering::Relaxed);
        self.total_bytes.store(bytes, Ordering::Relaxed);
    }

    pub fn item_done(&self) {
        self.done_items.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bytes_done(&self, n: u64) {
        self.done_bytes.fetch_add(n, Ordering::Relaxed);
    }

    fn json(&self) -> Value {
        json!({
            "op_id": self.op_id,
            "operation": self.operation,
            "path": self.path,
            "phase": *self.phase.lock().unwrap_or_else(|e| e.into_inner()),
            "current": *self.current.lock().unwrap_or_else(|e| e.into_inner()),
            "total_items": self.total_items.load(Ordering::Relaxed),
            "done_items": self.done_items.load(Ordering::Relaxed),
            "total_bytes": self.total_bytes.load(Ordering::Relaxed),
            "done_bytes": self.done_bytes.load(Ordering::Relaxed),
            "seconds": self.started.elapsed().as_secs(),
            "canceling": self.canceled(),
        })
    }
}

static JOBS: Mutex<Option<HashMap<String, Arc<Job>>>> = Mutex::new(None);

fn jobs() -> MutexGuard<'static, Option<HashMap<String, Arc<Job>>>> {
    JOBS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Keeps a job listed while its change runs.
pub struct Running(pub Arc<Job>);

impl Drop for Running {
    fn drop(&mut self) {
        if !self.0.op_id.is_empty() {
            if let Some(map) = jobs().as_mut() {
                map.remove(&self.0.op_id);
            }
        }
    }
}

/// Lists a change as a job until the returned guard is dropped.
pub fn start(workspace_id: i64, op_id: Option<&str>, operation: &str, path: &str) -> Running {
    let Some(op_id) = op_id.filter(|id| !id.is_empty()) else {
        return Running(Job::detached(operation, path));
    };
    let job = Arc::new(Job::new(workspace_id, op_id, operation, path));
    jobs().get_or_insert_with(HashMap::new).insert(op_id.to_string(), job.clone());
    Running(job)
}

/// `files.jobs`: the jobs of a workspace, oldest first.
pub fn list(workspace_id: i64) -> Value {
    let mut mine: Vec<Arc<Job>> = jobs()
        .as_ref()
        .map(|m| m.values().filter(|j| j.workspace_id == workspace_id).cloned().collect())
        .unwrap_or_default();
    mine.sort_by_key(|j| j.started);
    json!({ "jobs": mine.iter().map(|j| j.json()).collect::<Vec<_>>() })
}

/// Whether a job of this workspace is running.
pub fn any(workspace_id: i64) -> bool {
    jobs()
        .as_ref()
        .is_some_and(|m| m.values().any(|j| j.workspace_id == workspace_id))
}

/// `files.cancel`: asks a job of this workspace to stop. Whether it was running.
pub fn cancel(workspace_id: i64, op_id: &str) -> bool {
    match jobs().as_ref().and_then(|m| m.get(op_id).cloned()) {
        Some(job) if job.workspace_id == workspace_id => {
            job.cancel();
            true
        }
        _ => false,
    }
}

/// Cancels every job of a workspace (it closed, expired, or was replaced).
pub fn end_workspace(workspace_id: i64) {
    if let Some(map) = jobs().as_ref() {
        map.values().filter(|j| j.workspace_id == workspace_id).for_each(|j| j.cancel());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_has_a_job_while_its_change_runs() {
        assert!(!any(9_311));
        let job = start(9_311, Some("any-1"), "files.delete", "x");
        assert!(any(9_311) && !any(9_312));
        drop(job);
        assert!(!any(9_311));
    }

    #[test]
    fn jobs_are_listed_per_workspace_and_canceled_there_only() {
        let a = start(901, Some("op-jobs-a"), "files.copy", r"C:\a");
        let b = start(902, Some("op-jobs-b"), "files.delete", r"C:\b");
        a.0.totals(10, 1000);
        a.0.item_done();
        a.0.bytes_done(100);
        a.0.phase("copying");
        let listed = list(901);
        let jobs = listed["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["op_id"], "op-jobs-a");
        assert_eq!(jobs[0]["done_items"], 1);
        assert_eq!(jobs[0]["total_bytes"], 1000);
        assert_eq!(jobs[0]["phase"], "copying");

        assert!(!cancel(901, "op-jobs-b"), "another workspace's job");
        assert!(!b.0.canceled());
        assert!(cancel(902, "op-jobs-b"));
        assert!(b.0.canceled());
        end_workspace(901);
        assert!(a.0.canceled());

        drop(a);
        assert!(list(901)["jobs"].as_array().unwrap().is_empty());
        assert!(!cancel(901, "op-jobs-a"), "gone once it finished");
        // A change without an op_id is never listed.
        let lone = start(901, None, "files.copy", r"C:\x");
        assert!(list(901)["jobs"].as_array().unwrap().is_empty());
        drop(lone);
        drop(b);
    }
}
