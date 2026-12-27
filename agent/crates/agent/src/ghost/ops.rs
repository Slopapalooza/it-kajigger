//! The typed operations behind the Host tools panels (protocol 11.2).

use kajigger_common::protocol::{GhostCall, GhostStatus};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::safety::SystemChange;

/// One operation: the panel it belongs to and whether it changes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op {
    pub name: &'static str,
    pub panel: &'static str,
    pub change: bool,
}

const fn op(name: &'static str, panel: &'static str, change: bool) -> Op {
    Op { name, panel, change }
}

pub const OPS: &[Op] = &[
    op("events.channels", "events", false),
    op("events.query", "events", false),
    op("events.detail", "events", false),
    op("services.list", "services", false),
    op("services.control", "services", true),
    op("printers.list", "printers", false),
    op("printers.jobs", "printers", false),
    op("printers.job_control", "printers", true),
    op("printers.restart_spooler", "printers", true),
    op("processes.list", "processes", false),
    op("processes.kill", "processes", true),
    op("registry.list", "registry", false),
    op("registry.value", "registry", false),
    op("registry.search", "registry", false),
    op("registry.search_cancel", "registry", false),
    op("registry.create_key", "registry", true),
    op("registry.set_value", "registry", true),
    op("registry.rename_value", "registry", true),
    op("registry.delete_value", "registry", true),
    op("registry.delete_key", "registry", true),
    op("registry.restore_key", "registry", true),
    op("files.drives", "files", false),
    op("files.list", "files", false),
    op("files.properties", "files", false),
    op("files.hash", "files", false),
    op("files.download", "files", false),
    op("files.create_folder", "files", true),
    op("files.rename", "files", true),
    op("files.delete", "files", true),
    op("files.upload", "files", true),
    op("files.summary", "files", false),
    op("files.jobs", "files", false),
    op("files.cancel", "files", false),
    op("files.copy", "files", true),
    op("files.move", "files", true),
    op("files.scan", "files", false),
    op("files.scan_status", "files", false),
    op("files.scan_list", "files", false),
    op("files.scan_largest", "files", false),
    op("files.scan_places", "files", false),
    op("files.scan_cancel", "files", false),
    op("files.scan_open", "files", false),
    op("files.empty", "files", true),
    op("files.remove_profile", "files", true),
];

/// Panels a grant may name. Anything else in a grant is ignored.
pub const PANELS: &[&str] = &["events", "services", "printers", "processes", "registry", "files"];

pub fn lookup(name: &str) -> Option<Op> {
    OPS.iter().copied().find(|o| o.name == name)
}

/// What an operation came to.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub status: GhostStatus,
    pub error: Option<String>,
    pub result: Value,
}

impl Outcome {
    pub fn ok(result: Value) -> Outcome {
        Outcome {
            status: GhostStatus::Ok,
            error: None,
            result,
        }
    }

    /// The state the technician saw has moved on: nothing was changed.
    pub fn stale(actual: Value) -> Outcome {
        Outcome {
            status: GhostStatus::Stale,
            error: Some("the state changed since it was shown; nothing was changed".to_string()),
            result: json!({ "actual": actual }),
        }
    }

    pub fn failed(error: impl Into<String>) -> Outcome {
        Outcome {
            status: GhostStatus::Failed,
            error: Some(error.into()),
            result: Value::Null,
        }
    }

    pub fn refused(error: impl Into<String>) -> Outcome {
        Outcome {
            status: GhostStatus::Refused,
            error: Some(error.into()),
            result: Value::Null,
        }
    }
}

impl From<Result<Value, String>> for Outcome {
    fn from(r: Result<Value, String>) -> Outcome {
        match r {
            Ok(v) => Outcome::ok(v),
            Err(e) => Outcome::failed(e),
        }
    }
}

/// Reads typed parameters; a missing `params` reads as `{}`.
pub fn params<T: DeserializeOwned>(value: &Value) -> Result<T, Outcome> {
    let v = if value.is_null() { json!({}) } else { value.clone() };
    serde_json::from_value(v).map_err(|e| Outcome::failed(format!("invalid parameters: {e}")))
}

/// The field of `expect` with this name, when the technician's view had one.
pub fn expected<'a>(expect: &'a Value, key: &str) -> Option<&'a Value> {
    expect.get(key).filter(|v| !v.is_null())
}

/// Runs an operation. Changes get a permit; reads never do.
pub fn run(call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    let Some(op) = lookup(&call.operation) else {
        return Outcome::refused("unsupported operation");
    };
    if op.change && permit.is_none() {
        return Outcome::refused("refused: agent is in safe mode");
    }
    match op.panel {
        "processes" => super::processes::run(op.name, call, permit),
        #[cfg(windows)]
        "events" => super::events::run(op.name, call),
        #[cfg(windows)]
        "services" => super::services::run(op.name, call, permit),
        #[cfg(windows)]
        "printers" => super::printers::run(op.name, call, permit),
        #[cfg(windows)]
        "registry" => super::registry::run(op.name, call, permit),
        "files" => super::files::run(op.name, call, permit),
        _ => Outcome::failed("this operation needs Windows"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operation_belongs_to_a_known_panel() {
        for op in OPS {
            assert!(PANELS.contains(&op.panel), "{}", op.name);
            assert!(op.name.starts_with(&format!("{}.", op.panel)), "{}", op.name);
        }
        assert!(lookup("services.control").unwrap().change);
        assert!(!lookup("events.query").unwrap().change);
        assert!(lookup("registry.write").is_none());
        assert!(lookup("registry.set_value").unwrap().change);
        assert!(!lookup("registry.search_cancel").unwrap().change);
        assert!(lookup("files.upload").unwrap().change);
        assert!(!lookup("files.download").unwrap().change);
        assert!(lookup("files.create_folder").unwrap().change);
        assert!(lookup("files.copy").unwrap().change);
        assert!(lookup("files.move").unwrap().change);
        assert!(!lookup("files.summary").unwrap().change);
        assert!(!lookup("files.cancel").unwrap().change);
        assert!(!lookup("files.scan").unwrap().change);
        assert!(!lookup("files.scan_cancel").unwrap().change);
        assert!(!lookup("files.scan_open").unwrap().change);
        assert!(lookup("files.empty").unwrap().change);
        assert!(lookup("files.remove_profile").unwrap().change);
    }

    #[test]
    fn expected_ignores_null() {
        let e = json!({"status": "running", "pid": null});
        assert_eq!(expected(&e, "status"), Some(&json!("running")));
        assert!(expected(&e, "pid").is_none());
        assert!(expected(&Value::Null, "status").is_none());
    }
}
