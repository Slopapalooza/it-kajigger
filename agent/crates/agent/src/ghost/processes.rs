//! Processes panel: the process tree and ending one process.

use std::time::Duration;

use kajigger_common::protocol::GhostCall;
use kajigger_common::timefmt::unix_to_rfc3339;
use serde::Deserialize;
use serde_json::{json, Value};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

use super::ops::{expected, params, Outcome};
use crate::safety::SystemChange;

const MAX_PROCESSES: usize = 4000;
const MAX_COMMAND_LINE: usize = 1024;

pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    match name {
        "processes.list" => Outcome::ok(list()),
        "processes.kill" => match permit {
            Some(p) => kill(call, p),
            None => Outcome::refused("refused: agent is in safe mode"),
        },
        _ => Outcome::refused("unsupported operation"),
    }
}

fn command_line(p: &sysinfo::Process) -> String {
    let mut s = String::new();
    for part in p.cmd() {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&part.to_string_lossy());
        if s.len() > MAX_COMMAND_LINE {
            break;
        }
    }
    super::clip(s, MAX_COMMAND_LINE)
}

/// Every process with its parent, owner, CPU (over half a second), memory, start time, and command line.
pub fn list() -> Value {
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_user(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(Duration::from_millis(500).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL));
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let users = Users::new_with_refreshed_list();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f32;
    let mut list: Vec<Value> = system
        .processes()
        .values()
        .map(|p| {
            json!({
                "pid": p.pid().as_u32(),
                "parent_pid": p.parent().map(|x| x.as_u32()),
                "name": p.name().to_string_lossy(),
                "user": p.user_id().and_then(|uid| users.get_user_by_id(uid)).map(|u| u.name().to_string()),
                "cpu_percent": (f64::from(p.cpu_usage() / cpus).clamp(0.0, 100.0) * 10.0).round() / 10.0,
                "mem_bytes": p.memory(),
                "started_at": unix_to_rfc3339(p.start_time() as i64),
                "command_line": command_line(p),
            })
        })
        .collect();
    list.sort_by_key(|p| p["pid"].as_u64().unwrap_or_default());
    list.truncate(MAX_PROCESSES);
    json!({ "processes": list })
}

#[derive(Deserialize)]
struct KillParams {
    pid: u32,
}

/// The name and start time of one process, when it exists.
fn identify(pid: u32) -> Option<(String, Option<String>)> {
    let mut system = System::new();
    let pid = Pid::from_u32(pid);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
    system.process(pid).map(|p| {
        (
            p.name().to_string_lossy().into_owned(),
            unix_to_rfc3339(p.start_time() as i64),
        )
    })
}

fn kill(call: &GhostCall, _permit: &SystemChange) -> Outcome {
    let p: KillParams = match params(&call.params) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let Some((name, started)) = identify(p.pid) else {
        return Outcome::stale(json!({ "pid": p.pid, "running": false }));
    };
    let name_moved = expected(&call.expect, "name").is_some_and(|v| v.as_str() != Some(name.as_str()));
    let start_moved = expected(&call.expect, "started_at").is_some_and(|v| v.as_str() != started.as_deref());
    if name_moved || start_moved {
        // The ID now belongs to a different process.
        return Outcome::stale(json!({ "pid": p.pid, "running": true, "name": name, "started_at": started }));
    }
    if let Err(e) = crate::jobs::system::kill_allowed(p.pid, Some(&name), std::process::id()) {
        return Outcome::refused(e);
    }
    match crate::platform::kill_process(p.pid) {
        Ok(()) => Outcome::ok(json!({})),
        Err(e) => Outcome::failed(format!("could not end process {} ({name}): {e}", p.pid)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_includes_this_process() {
        let v = list();
        let own = std::process::id();
        let me = v["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pid"] == own)
            .expect("own process listed");
        assert!(me["name"].as_str().is_some_and(|n| !n.is_empty()));
        assert!(me["started_at"].is_string());
    }

    #[test]
    fn identify_finds_this_process() {
        let (name, started) = identify(std::process::id()).unwrap();
        assert!(!name.is_empty());
        assert!(started.is_some());
        assert!(identify(u32::MAX - 7).is_none());
    }
}
