//! Printers panel, through the print spooler API.
//!
//! The agent runs as SYSTEM, so the spooler shows it the printers installed for the whole computer. A printer
//! connection a user made for themselves (`\\printserver\printer`) lives in that user's profile. The agent asks the
//! user's tray helper for those (`crate::traylink`, protocol section 7.1): it runs as the user and reads them with
//! the user's own sign-in to the print server, and their queues and job changes go through it as well. When no tray
//! answers, the agent lists the user's connections from their loaded registry hive, without status or queue.
//!
//! The agent itself never opens a `\\server\printer` connection: as SYSTEM, Windows would sign in to that server as
//! the computer, which a relay attack can use against other servers in the network.

use std::time::Duration;

use kajigger_common::protocol::GhostCall;
use kajigger_common::spooler::{
    self, plausible_printer_name, JobAction, JobExpect, PrinterEntry, PRINTER_ACCESS_USE, PRINTER_ALL_ACCESS,
    PRINTER_ATTRIBUTE_SHARED, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL,
};
use kajigger_common::traylink::{
    clean_error, clean_job, clean_jobs, clean_list, plausible_sid, AnswerStatus, JobsResult, ListResult,
    PrintersAnswer, PrintersOp, UserPrinter,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::ops::{expected, params, Outcome};
use crate::safety::SystemChange;
use crate::traylink::{hub, AskError};

/// How long the list waits for the trays, all together.
const LIST_WAIT: Duration = Duration::from_secs(8);
/// How long a queue read waits for a tray.
const JOBS_WAIT: Duration = Duration::from_secs(15);
/// How long a job change waits for a tray.
const CONTROL_WAIT: Duration = Duration::from_secs(20);
/// A user's printer connections read from the registry, at most.
const MAX_REGISTRY_CONNECTIONS: usize = 200;

pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    match name {
        "printers.list" => list().into(),
        "printers.jobs" => match params::<JobsParams>(&call.params) {
            Ok(p) => match p.user_sid {
                Some(sid) => user_jobs(&sid, &p.printer),
                None => jobs(&p.printer).map(|j| json!({ "jobs": j })).into(),
            },
            Err(o) => o,
        },
        "printers.job_control" => match permit {
            Some(p) => job_control(call, p),
            None => Outcome::refused("refused: agent is in safe mode"),
        },
        "printers.restart_spooler" => match permit {
            Some(p) => restart_spooler(call, p),
            None => Outcome::refused("refused: agent is in safe mode"),
        },
        _ => Outcome::refused("unsupported operation"),
    }
}

/// The printers installed for the whole computer (and connections made for every user).
fn computer_printers() -> Result<Vec<PrinterEntry>, String> {
    spooler::enum_printers(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS)
}

/// The name of the installed printer the server asks for, as Windows spells it. Only a printer the device lists
/// is ever opened: OpenPrinter with `\\host\printer` makes this service connect to that host and sign in to it as
/// the computer, which a relay attack can use against other servers in the network.
fn installed_printer(name: &str) -> Result<String, String> {
    if !plausible_printer_name(name) {
        return Err("invalid printer name".to_string());
    }
    computer_printers()?
        .into_iter()
        .map(|p| p.name)
        .find(|n| n.eq_ignore_ascii_case(name))
        .ok_or_else(|| "there is no printer of that name on this device".to_string())
}

// ------------------------------------------------------------------ signed-in users

/// A user signed in to the device, once however many sessions they have.
struct SignedIn {
    sid: String,
    user: String,
    /// Their default printer as their registry names it.
    default: Option<String>,
}

fn signed_in_users() -> Vec<SignedIn> {
    let mut out: Vec<SignedIn> = Vec::new();
    for session in crate::platform::user_sessions() {
        let Ok(token) = crate::platform::win::user_token(session.id) else {
            continue;
        };
        let Ok(sid) = crate::platform::win::token_user_sid(token.raw()) else {
            continue;
        };
        if out.iter().any(|u| u.sid == sid) {
            continue;
        }
        let default = registry_default(&sid);
        out.push(SignedIn {
            sid,
            user: session.user.clone(),
            default,
        });
    }
    out
}

/// The printer a user's registry names as their default (`Device` is `name,winspool,port`).
fn registry_default(sid: &str) -> Option<String> {
    use winreg::enums::HKEY_USERS;
    use winreg::RegKey;
    let path = format!(r"{sid}\Software\Microsoft\Windows NT\CurrentVersion\Windows");
    let device: String = RegKey::predef(HKEY_USERS)
        .open_subkey(path)
        .ok()?
        .get_value("Device")
        .ok()?;
    device
        .split(',')
        .next()
        .map(str::to_string)
        .filter(|n| plausible_printer_name(n))
}

/// A printer connection from its key under `Printers\Connections` (`,,server,printer`): `(\\server\printer,
/// \\server)`.
fn connection_from_key(key: &str) -> Option<(String, String)> {
    let rest = key.strip_prefix(",,")?;
    let (server, printer) = rest.split_once(',')?;
    if server.is_empty() || printer.is_empty() || printer.contains(',') {
        return None;
    }
    let name = format!(r"\\{server}\{printer}");
    plausible_printer_name(&name).then(|| (name, format!(r"\\{server}")))
}

/// The printer connections a signed-in user made for themselves, from their loaded registry hive. Reading the
/// registry opens nothing on the print server.
fn registry_connections(sid: &str) -> Vec<(String, String)> {
    use winreg::enums::HKEY_USERS;
    use winreg::RegKey;
    let Ok(key) = RegKey::predef(HKEY_USERS).open_subkey(format!(r"{sid}\Printers\Connections")) else {
        return Vec::new();
    };
    key.enum_keys()
        .filter_map(Result::ok)
        .filter_map(|k| connection_from_key(&k))
        .take(MAX_REGISTRY_CONNECTIONS)
        .collect()
}

// ------------------------------------------------------------------ the list

/// Where a user's printers came from.
#[derive(Debug, Clone, PartialEq)]
enum Source {
    Tray,
    /// The registry, and why the tray did not answer.
    Registry {
        reason: &'static str,
        error: Option<String>,
    },
}

/// One signed-in user's own printers.
#[derive(Debug, Clone, PartialEq)]
struct UserPrinters {
    sid: String,
    user: String,
    source: Source,
    default: Option<String>,
    /// From the tray: with status and job count.
    printers: Vec<UserPrinter>,
    /// From the registry: `(name, server)`, nothing else known.
    connections: Vec<(String, String)>,
}

fn reason_for(e: &AskError, tray_enabled: bool, older_tray: bool) -> &'static str {
    match e {
        AskError::NoTray if !tray_enabled => "tray_off",
        AskError::NoTray if older_tray => "tray_outdated",
        AskError::NoTray => "no_tray",
        AskError::TimedOut | AskError::Busy => "no_answer",
        AskError::Gone => "no_tray",
    }
}

/// Each signed-in user's own printers: from their tray when it answers, from their registry otherwise.
fn users_printers() -> Vec<UserPrinters> {
    let users = signed_in_users();
    let tray_enabled = hub().tray_enabled();
    let asks = users
        .iter()
        .map(|u| (u.sid.clone(), PrintersOp::List))
        .collect::<Vec<_>>();
    let answers = if tray_enabled {
        hub().ask_each(asks, LIST_WAIT)
    } else {
        users.iter().map(|_| Err(AskError::NoTray)).collect()
    };
    users
        .into_iter()
        .zip(answers)
        .map(|(u, answer)| from_answer(u, answer, tray_enabled))
        .collect()
}

fn from_answer(u: SignedIn, answer: Result<PrintersAnswer, AskError>, tray_enabled: bool) -> UserPrinters {
    let registry = |reason: &'static str, error: Option<String>| UserPrinters {
        connections: registry_connections(&u.sid),
        sid: u.sid.clone(),
        user: u.user.clone(),
        source: Source::Registry { reason, error },
        default: u.default.clone(),
        printers: Vec::new(),
    };
    match answer {
        Ok(a) if a.status == AnswerStatus::Ok => match serde_json::from_value::<ListResult>(a.result) {
            Ok(list) => {
                let list = clean_list(list);
                UserPrinters {
                    default: list.default.or(u.default.clone()),
                    sid: u.sid,
                    user: u.user,
                    source: Source::Tray,
                    printers: list.printers,
                    connections: Vec::new(),
                }
            }
            Err(e) => registry("tray_failed", Some(format!("the tray's answer could not be read: {e}"))),
        },
        Ok(a) => registry("tray_failed", clean_error(a.error)),
        Err(e) => {
            let older = hub().any_tray(&u.sid).is_some();
            registry(reason_for(&e, tray_enabled, older), None)
        }
    }
}

pub fn list() -> Result<Value, String> {
    let computer = computer_printers()?;
    let users = users_printers();
    let spooler = super::services::status("Spooler").unwrap_or_else(|_| json!({ "status": "unknown" }));
    Ok(panel_value(&computer, &users, spooler))
}

/// The `printers.list` answer: the computer's printers, then each signed-in user's own (a connection that is the
/// computer's as well is listed once, as the computer's), and how each user's were read.
fn panel_value(computer: &[PrinterEntry], users: &[UserPrinters], spooler: Value) -> Value {
    let is_computers = |name: &str| computer.iter().any(|p| p.name.eq_ignore_ascii_case(name));
    let defaults_for = |name: &str| -> Vec<&str> {
        users
            .iter()
            .filter(|u| u.default.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(name)))
            .map(|u| u.user.as_str())
            .collect()
    };
    let mut list: Vec<Value> = computer
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "status": p.status,
                "jobs": p.jobs,
                "driver": p.driver,
                "port": p.port,
                "shared": p.attributes & PRINTER_ATTRIBUTE_SHARED != 0,
                "share_name": Some(&p.share_name).filter(|s| !s.is_empty()),
                "location": Some(&p.location).filter(|s| !s.is_empty()),
                "comment": Some(&p.comment).filter(|s| !s.is_empty()),
                "default_for": defaults_for(&p.name),
            })
        })
        .collect();
    let mut summary = Vec::new();
    for u in users {
        let is_default = |name: &str| u.default.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(name));
        let default_for = |name: &str| {
            if is_default(name) {
                vec![u.user.as_str()]
            } else {
                vec![]
            }
        };
        let (source, reason, error) = match &u.source {
            Source::Tray => ("tray", None, None),
            Source::Registry { reason, error } => ("registry", Some(*reason), error.clone()),
        };
        for p in u.printers.iter().filter(|p| !is_computers(&p.name)) {
            list.push(json!({
                "name": p.name,
                "status": p.status,
                "jobs": p.jobs,
                "driver": p.driver,
                "port": p.port,
                "shared": false,
                "share_name": null,
                "location": Some(&p.location).filter(|s| !s.is_empty()),
                "comment": Some(&p.comment).filter(|s| !s.is_empty()),
                "default_for": default_for(&p.name),
                "server": Some(&p.server).filter(|s| !s.is_empty()),
                "user": u.user,
                "user_sid": u.sid,
                "source": source,
            }));
        }
        for (name, server) in u.connections.iter().filter(|(n, _)| !is_computers(n)) {
            list.push(json!({
                "name": name,
                "status": null,
                "jobs": null,
                "driver": null,
                "port": null,
                "shared": false,
                "share_name": null,
                "location": null,
                "comment": null,
                "default_for": default_for(name),
                "server": server,
                "user": u.user,
                "user_sid": u.sid,
                "source": source,
            }));
        }
        summary.push(json!({ "user": u.user, "sid": u.sid, "source": source, "reason": reason, "error": error }));
    }
    json!({ "printers": list, "spooler": spooler, "users": summary })
}

// ------------------------------------------------------------------ queues

#[derive(Deserialize)]
struct JobsParams {
    printer: String,
    /// Set for a printer a user connected for themselves: the call goes to that user's tray.
    #[serde(default)]
    user_sid: Option<String>,
}

pub fn jobs(printer: &str) -> Result<Vec<spooler::Job>, String> {
    let printer = installed_printer(printer)?;
    let p = spooler::open(&printer, PRINTER_ACCESS_USE)?;
    spooler::jobs(&p, &printer)
}

/// Why a user's tray could not be asked, for the technician.
fn tray_error(e: AskError) -> String {
    match e {
        AskError::NoTray if !hub().tray_enabled() => {
            "this printer belongs to a user, and the tray helper that reads their printers is turned off in this \
             device's policy"
                .to_string()
        }
        AskError::NoTray | AskError::Gone => {
            "this printer belongs to a user, and the tray helper that reads their printers is not running in their \
             session (they may have signed out, or it was closed)"
                .to_string()
        }
        AskError::Busy => "the user's tray helper is still answering earlier requests".to_string(),
        AskError::TimedOut => "the user's tray helper did not answer in time".to_string(),
    }
}

fn user_target(sid: &str, printer: &str) -> Result<(), String> {
    if !plausible_sid(sid) {
        return Err("invalid user".to_string());
    }
    if !plausible_printer_name(printer) {
        return Err("invalid printer name".to_string());
    }
    Ok(())
}

/// The queue of a printer a user connected for themselves, read by their tray with their sign-in.
fn user_jobs(sid: &str, printer: &str) -> Outcome {
    if let Err(e) = user_target(sid, printer) {
        return Outcome::failed(e);
    }
    let op = PrintersOp::Jobs {
        printer: printer.to_string(),
    };
    match hub().ask(sid, op, JOBS_WAIT) {
        Ok(a) if a.status == AnswerStatus::Ok => match serde_json::from_value::<JobsResult>(a.result) {
            Ok(r) => Outcome::ok(json!({ "jobs": clean_jobs(r).jobs })),
            Err(e) => Outcome::failed(format!("the tray's answer could not be read: {e}")),
        },
        Ok(a) => Outcome::failed(clean_error(a.error).unwrap_or_else(|| "the tray could not read the queue".into())),
        Err(e) => Outcome::failed(tray_error(e)),
    }
}

#[derive(Deserialize)]
struct JobControlParams {
    printer: String,
    job_id: u32,
    action: String,
    #[serde(default)]
    user_sid: Option<String>,
}

fn job_control(call: &GhostCall, permit: &SystemChange) -> Outcome {
    let p: JobControlParams = match params(&call.params) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let Some(action) = JobAction::parse(&p.action) else {
        return Outcome::failed(format!("unknown job action {:?}", p.action));
    };
    if let Some(sid) = &p.user_sid {
        return user_job_control(call, sid, &p, action, permit);
    }
    let name = match installed_printer(&p.printer) {
        Ok(name) => name,
        Err(e) => return Outcome::failed(e),
    };
    let printer = match spooler::open(&name, PRINTER_ALL_ACCESS) {
        Ok(h) => h,
        Err(e) => return Outcome::failed(e),
    };
    let current = match spooler::job(&printer, p.job_id) {
        Ok(Some(j)) => serde_json::to_value(j).unwrap_or(Value::Null),
        Ok(None) => return Outcome::stale(json!({ "id": p.job_id, "exists": false })),
        Err(e) => return Outcome::failed(e),
    };
    let moved = ["document", "submitted"]
        .iter()
        .any(|k| expected(&call.expect, k).is_some_and(|want| current.get(*k) != Some(want)));
    if moved {
        return Outcome::stale(current);
    }
    match spooler::control_job(&printer, p.job_id, action) {
        Ok(()) => Outcome::ok(json!({})),
        Err(e) => Outcome::failed(e),
    }
}

/// A job change on a printer a user connected for themselves: their tray checks that the job is still the one the
/// technician saw and makes the change with the user's own rights. The permit was checked like any other change.
fn user_job_control(
    call: &GhostCall,
    sid: &str,
    p: &JobControlParams,
    action: JobAction,
    _permit: &SystemChange,
) -> Outcome {
    if let Err(e) = user_target(sid, &p.printer) {
        return Outcome::failed(e);
    }
    let expect: JobExpect = if call.expect.is_null() {
        JobExpect::default()
    } else {
        match serde_json::from_value(call.expect.clone()) {
            Ok(e) => e,
            Err(e) => return Outcome::failed(format!("invalid expect: {e}")),
        }
    };
    let op = PrintersOp::JobControl {
        printer: p.printer.clone(),
        job_id: p.job_id,
        action,
        expect,
    };
    match hub().ask(sid, op, CONTROL_WAIT) {
        Ok(a) => match a.status {
            AnswerStatus::Ok => Outcome::ok(json!({})),
            AnswerStatus::Stale => match serde_json::from_value::<spooler::Job>(a.result) {
                Ok(job) => Outcome::stale(serde_json::to_value(clean_job(job)).unwrap_or(Value::Null)),
                Err(_) => Outcome::stale(json!({ "id": p.job_id, "exists": false })),
            },
            AnswerStatus::Failed => Outcome::failed(
                clean_error(a.error).unwrap_or_else(|| format!("the tray could not {} the job", action.word())),
            ),
        },
        // The request may have reached the tray: say so rather than claim nothing happened.
        Err(AskError::TimedOut) => Outcome::failed(
            "the user's tray helper did not answer in time; the job may have changed anyway, so read the queue again",
        ),
        Err(e) => Outcome::failed(tray_error(e)),
    }
}

fn restart_spooler(call: &GhostCall, permit: &SystemChange) -> Outcome {
    let current = match super::services::status("Spooler") {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e),
    };
    if expected(&call.expect, "pid").is_some_and(|want| current.get("pid") != Some(want)) {
        return Outcome::stale(current);
    }
    super::services::restart_for_spooler(permit).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> PrinterEntry {
        PrinterEntry {
            name: name.to_string(),
            server: String::new(),
            status: vec!["ready"],
            jobs: 0,
            driver: "Microsoft IPP Class Driver".to_string(),
            port: "IPP_10.0.40.250".to_string(),
            attributes: 0,
            share_name: String::new(),
            location: String::new(),
            comment: String::new(),
        }
    }

    fn user_printer(name: &str) -> UserPrinter {
        UserPrinter {
            name: name.to_string(),
            server: r"\\print01".to_string(),
            status: vec!["printing".to_string()],
            jobs: 2,
            driver: "Driver".to_string(),
            port: "Port".to_string(),
            location: "Front desk".to_string(),
            comment: String::new(),
        }
    }

    #[test]
    fn only_a_printer_the_device_lists_is_opened() {
        // A name the device does not list never reaches OpenPrinter, so no connection to that host is made.
        for name in [r"\\203.0.113.9\share", r"\\attacker.example\x", "No such printer here"] {
            assert_eq!(
                installed_printer(name).unwrap_err(),
                "there is no printer of that name on this device"
            );
            assert!(jobs(name).is_err());
        }
        assert_eq!(
            installed_printer("x,XcvMonitor Local Port").unwrap_err(),
            "invalid printer name"
        );
    }

    #[test]
    fn the_local_printer_list_reads() {
        // Every Windows install has at least the spooler; a list with no printers is fine.
        let v = list().expect("printer list");
        assert!(v["printers"].is_array());
        assert!(v["users"].is_array());
        assert!(v["spooler"]["status"].is_string());
    }

    #[test]
    fn registry_keys_name_the_connection_and_its_server() {
        assert_eq!(
            connection_from_key(",,print01,Front desk"),
            Some((r"\\print01\Front desk".to_string(), r"\\print01".to_string()))
        );
        assert_eq!(
            connection_from_key(",,print01.corp.example,HP 4 (2nd floor)"),
            Some((
                r"\\print01.corp.example\HP 4 (2nd floor)".to_string(),
                r"\\print01.corp.example".to_string()
            ))
        );
        for bad in [
            "",
            "Front desk",
            ",print01,x",
            ",,print01",
            ",,,x",
            ",,print01,",
            ",,print01,a,b",
            ",,s,a\nb",
        ] {
            assert_eq!(connection_from_key(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_users_printers_join_the_computers_marked_with_the_user() {
        let computer = vec![entry("Reception Copier"), entry(r"\\print01\Everyone")];
        let users = vec![
            UserPrinters {
                sid: "S-1-5-21-1-1001".into(),
                user: r"SRA\tross".into(),
                source: Source::Tray,
                default: Some(r"\\print01\Tax room".into()),
                // A connection made for every user is the computer's and is listed once.
                printers: vec![user_printer(r"\\print01\Tax room"), user_printer(r"\\PRINT01\everyone")],
                connections: vec![],
            },
            UserPrinters {
                sid: "S-1-5-21-1-1002".into(),
                user: r"SRA\lbennett".into(),
                source: Source::Registry {
                    reason: "no_tray",
                    error: None,
                },
                default: Some("Reception Copier".into()),
                printers: vec![],
                connections: vec![(r"\\print01\Lab".into(), r"\\print01".into())],
            },
        ];
        let v = panel_value(&computer, &users, json!({ "status": "running", "pid": 4120 }));
        let printers = v["printers"].as_array().expect("printers");
        assert_eq!(printers.len(), 4);
        assert_eq!(printers[0]["name"], "Reception Copier");
        assert_eq!(printers[0]["default_for"], json!([r"SRA\lbennett"]));
        assert!(printers[0].get("user").is_none());

        let tax = &printers[2];
        assert_eq!(tax["name"], r"\\print01\Tax room");
        assert_eq!(tax["user"], r"SRA\tross");
        assert_eq!(tax["user_sid"], "S-1-5-21-1-1001");
        assert_eq!(tax["source"], "tray");
        assert_eq!(tax["server"], r"\\print01");
        assert_eq!(tax["status"], json!(["printing"]));
        assert_eq!(tax["jobs"], 2);
        assert_eq!(tax["default_for"], json!([r"SRA\tross"]));

        let lab = &printers[3];
        assert_eq!(lab["name"], r"\\print01\Lab");
        assert_eq!(lab["source"], "registry");
        assert!(lab["status"].is_null() && lab["jobs"].is_null());
        assert_eq!(lab["default_for"], json!([]));

        assert_eq!(
            v["users"],
            json!([
                { "user": r"SRA\tross", "sid": "S-1-5-21-1-1001", "source": "tray", "reason": null, "error": null },
                { "user": r"SRA\lbennett", "sid": "S-1-5-21-1-1002", "source": "registry", "reason": "no_tray", "error": null },
            ])
        );
    }

    #[test]
    fn why_the_registry_was_read() {
        assert_eq!(reason_for(&AskError::NoTray, false, false), "tray_off");
        assert_eq!(reason_for(&AskError::NoTray, true, true), "tray_outdated");
        assert_eq!(reason_for(&AskError::NoTray, true, false), "no_tray");
        assert_eq!(reason_for(&AskError::TimedOut, true, false), "no_answer");
        assert_eq!(reason_for(&AskError::Gone, true, false), "no_tray");
    }

    #[test]
    fn a_tray_answer_is_cleaned_and_a_failed_one_falls_back_to_the_registry() {
        let u = || SignedIn {
            sid: "S-1-5-21-9-1001".into(),
            user: r"CORP\jsmith".into(),
            default: Some("Fallback".into()),
        };
        let answer = PrintersAnswer::ok(
            1,
            json!({ "printers": [
                { "name": r"\\print01\Front desk", "server": r"\\print01", "status": ["ready"], "jobs": 0 },
                { "name": r"\\print01\x,XcvPort y", "status": ["ready"], "jobs": 0 },
            ], "default": r"\\print01\Front desk" }),
        );
        let from_tray = from_answer(u(), Ok(answer), true);
        assert_eq!(from_tray.source, Source::Tray);
        assert_eq!(from_tray.printers.len(), 1);
        assert_eq!(from_tray.default.as_deref(), Some(r"\\print01\Front desk"));

        let failed = from_answer(u(), Ok(PrintersAnswer::failed(2, "the spooler\nis not running")), true);
        assert_eq!(
            failed.source,
            Source::Registry {
                reason: "tray_failed",
                error: Some("the spooler is not running".into())
            }
        );
        assert_eq!(failed.default.as_deref(), Some("Fallback"));
        let garbled = from_answer(u(), Ok(PrintersAnswer::ok(3, json!({ "printers": 5 }))), true);
        assert!(matches!(
            garbled.source,
            Source::Registry {
                reason: "tray_failed",
                ..
            }
        ));
        let off = from_answer(u(), Err(AskError::NoTray), false);
        assert!(matches!(off.source, Source::Registry { reason: "tray_off", .. }));
    }

    #[test]
    fn a_users_printer_is_only_asked_of_their_tray_with_a_plausible_name() {
        assert_eq!(
            user_target("not a sid", r"\\print01\x"),
            Err("invalid user".to_string())
        );
        assert_eq!(
            user_target("S-1-5-21-1-1001", "x,XcvMonitor Local Port"),
            Err("invalid printer name".to_string())
        );
        // No tray of this user is connected: the queue is not read, and nothing is opened by the agent.
        let out = user_jobs("S-1-5-21-424242-1001", r"\\print01\Front desk");
        assert_eq!(out.status, kajigger_common::protocol::GhostStatus::Failed);
        assert!(out.error.unwrap().contains("tray helper"));
    }
}
