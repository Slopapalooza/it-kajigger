//! Printers panel, through the print spooler API.
//!
//! The agent runs as SYSTEM, so it sees the printers installed for the whole
//! computer. Printer connections a user added for themselves live in that
//! user's profile and are not listed.

use std::ptr::{null, null_mut};

use kajigger_common::protocol::GhostCall;
use serde::Deserialize;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::Graphics::Printing::{
    ClosePrinter, EnumJobsW, EnumPrintersW, GetJobW, OpenPrinterW, SetJobW, JOB_CONTROL_DELETE, JOB_CONTROL_PAUSE,
    JOB_CONTROL_RESTART, JOB_CONTROL_RESUME, JOB_INFO_2W, PRINTER_ACCESS_USE, PRINTER_ALL_ACCESS, PRINTER_DEFAULTSW,
    PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL, PRINTER_HANDLE, PRINTER_INFO_2W,
};

use super::ops::{expected, params, Outcome};
use super::winutil::{opt_wide, systemtime_to_rfc3339, wide};
use crate::safety::SystemChange;

const MAX_JOBS: u32 = 500;
const PRINTER_ATTRIBUTE_SHARED: u32 = 0x8;
const PRINTER_ATTRIBUTE_WORK_OFFLINE: u32 = 0x400;

pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    match name {
        "printers.list" => list().into(),
        "printers.jobs" => match params::<JobsParams>(&call.params) {
            Ok(p) => jobs(&p.printer).map(|j| json!({ "jobs": j })).into(),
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

const PRINTER_STATUS: [(u32, &str); 25] = [
    (0x1, "paused"),
    (0x2, "error"),
    (0x4, "pending_deletion"),
    (0x8, "paper_jam"),
    (0x10, "paper_out"),
    (0x20, "manual_feed"),
    (0x40, "paper_problem"),
    (0x80, "offline"),
    (0x100, "io_active"),
    (0x200, "busy"),
    (0x400, "printing"),
    (0x800, "output_bin_full"),
    (0x1000, "not_available"),
    (0x2000, "waiting"),
    (0x4000, "processing"),
    (0x8000, "initializing"),
    (0x10000, "warming_up"),
    (0x20000, "toner_low"),
    (0x40000, "no_toner"),
    (0x80000, "page_punt"),
    (0x100000, "user_intervention"),
    (0x200000, "out_of_memory"),
    (0x400000, "door_open"),
    (0x800000, "server_unknown"),
    (0x1000000, "power_save"),
];

const JOB_STATUS: [(u32, &str); 15] = [
    (0x1, "paused"),
    (0x2, "error"),
    (0x4, "deleting"),
    (0x8, "spooling"),
    (0x10, "printing"),
    (0x20, "offline"),
    (0x40, "paper_out"),
    (0x80, "printed"),
    (0x100, "deleted"),
    (0x200, "blocked"),
    (0x400, "user_intervention"),
    (0x800, "restarting"),
    (0x1000, "complete"),
    (0x2000, "retained"),
    (0x4000, "rendering_locally"),
];

pub fn printer_status(status: u32, attributes: u32) -> Vec<&'static str> {
    let mut out: Vec<&str> = PRINTER_STATUS
        .iter()
        .filter(|(bit, _)| status & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE != 0 && !out.contains(&"offline") {
        out.push("offline");
    }
    if out.is_empty() {
        out.push("ready");
    }
    out
}

pub fn job_status(status: u32) -> Vec<&'static str> {
    let out: Vec<&str> = JOB_STATUS
        .iter()
        .filter(|(bit, _)| status & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if out.is_empty() {
        vec!["waiting"]
    } else {
        out
    }
}

/// A printer handle, closed on drop.
struct Printer(PRINTER_HANDLE);

impl Drop for Printer {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenPrinterW and is closed once.
        unsafe { ClosePrinter(self.0) };
    }
}

fn open(name: &str, access: u32) -> Result<Printer, String> {
    let w = wide(name);
    let defaults = PRINTER_DEFAULTSW {
        pDatatype: null_mut(),
        pDevMode: null_mut(),
        DesiredAccess: access,
    };
    let mut handle = PRINTER_HANDLE { Value: null_mut() };
    // SAFETY: `w` and `defaults` outlive the call; `handle` receives the printer handle.
    if unsafe { OpenPrinterW(w.as_ptr(), &mut handle, &defaults) } == 0 {
        return Err(format!(
            "could not open printer {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Printer(handle))
}

/// Printer names each signed-in user has as their default printer.
fn defaults_by_user() -> Vec<(String, String)> {
    use winreg::enums::HKEY_USERS;
    use winreg::RegKey;
    let mut out = Vec::new();
    for session in crate::platform::user_sessions() {
        let Ok(token) = crate::platform::win::user_token(session.id) else {
            continue;
        };
        let Ok(sid) = crate::platform::win::token_user_sid(token.raw()) else {
            continue;
        };
        let path = format!(r"{sid}\Software\Microsoft\Windows NT\CurrentVersion\Windows");
        let device: Option<String> = RegKey::predef(HKEY_USERS)
            .open_subkey(path)
            .ok()
            .and_then(|k| k.get_value("Device").ok());
        if let Some(name) = device.and_then(|d| d.split(',').next().map(str::to_string)) {
            out.push((name, session.user.clone()));
        }
    }
    out
}

/// Calls `f` with the printers installed for the whole computer (and connections made for every user).
fn with_printers<R>(f: impl FnOnce(&[PRINTER_INFO_2W]) -> R) -> Result<R, String> {
    let flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
    let mut needed = 0u32;
    let mut returned = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe { EnumPrintersW(flags, null(), 2, null_mut(), 0, &mut needed, &mut returned) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer is at least `needed` bytes and aligned for PRINTER_INFO_2W.
    let ok = unsafe {
        EnumPrintersW(
            flags,
            null(),
            2,
            buffer.as_mut_ptr() as *mut u8,
            (buffer.len() * 8) as u32,
            &mut needed,
            &mut returned,
        )
    };
    if ok == 0 && needed != 0 {
        return Err(format!("could not list printers: {}", std::io::Error::last_os_error()));
    }
    let printers = if ok == 0 {
        &[][..]
    } else {
        // SAFETY: on success the buffer starts with `returned` PRINTER_INFO_2W entries.
        unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const PRINTER_INFO_2W, returned as usize) }
    };
    Ok(f(printers))
}

/// A name that can only mean one printer. OpenPrinter reads what follows a comma as a request for something else
/// (`,Job 5`, `,XcvPort ...`, `,XcvMonitor ...`), and Windows does not allow commas in printer names.
fn plausible_printer_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= 260 && !name.contains(',') && !name.chars().any(char::is_control)
}

/// The name of the installed printer the server asks for, as Windows spells it. Only a printer the device lists
/// is ever opened: OpenPrinter with `\\host\printer` makes this service connect to that host and sign in to it as
/// the computer, which a relay attack can use against other servers in the network.
fn installed_printer(name: &str) -> Result<String, String> {
    if !plausible_printer_name(name) {
        return Err("invalid printer name".to_string());
    }
    with_printers(|printers| {
        printers
            .iter()
            .map(|p| opt_wide(p.pPrinterName))
            .find(|n| n.eq_ignore_ascii_case(name))
    })?
    .ok_or_else(|| "there is no printer of that name on this device".to_string())
}

pub fn list() -> Result<Value, String> {
    with_printers(printers_value)?
}

fn printers_value(printers: &[PRINTER_INFO_2W]) -> Result<Value, String> {
    let defaults = defaults_by_user();
    let list: Vec<Value> = printers
        .iter()
        .map(|p| {
            let name = opt_wide(p.pPrinterName);
            let default_for: Vec<&String> = defaults
                .iter()
                .filter(|(printer, _)| printer.eq_ignore_ascii_case(&name))
                .map(|(_, user)| user)
                .collect();
            json!({
                "name": name,
                "status": printer_status(p.Status, p.Attributes),
                "jobs": p.cJobs,
                "driver": opt_wide(p.pDriverName),
                "port": opt_wide(p.pPortName),
                "shared": p.Attributes & PRINTER_ATTRIBUTE_SHARED != 0,
                "share_name": Some(opt_wide(p.pShareName)).filter(|s| !s.is_empty()),
                "location": Some(opt_wide(p.pLocation)).filter(|s| !s.is_empty()),
                "comment": Some(opt_wide(p.pComment)).filter(|s| !s.is_empty()),
                "default_for": default_for,
            })
        })
        .collect();
    let spooler = super::services::status("Spooler").unwrap_or_else(|_| json!({ "status": "unknown" }));
    Ok(json!({ "printers": list, "spooler": spooler }))
}

#[derive(Deserialize)]
struct JobsParams {
    printer: String,
}

fn job_value(j: &JOB_INFO_2W) -> Value {
    json!({
        "id": j.JobId,
        "document": opt_wide(j.pDocument),
        "owner": opt_wide(j.pUserName),
        "pages": j.TotalPages,
        "pages_printed": j.PagesPrinted,
        "size": j.Size,
        "submitted": systemtime_to_rfc3339(&j.Submitted),
        "status": job_status(j.Status),
        "status_text": Some(opt_wide(j.pStatus)).filter(|s| !s.is_empty()),
        "position": j.Position,
    })
}

pub fn jobs(printer: &str) -> Result<Vec<Value>, String> {
    let printer = installed_printer(printer)?;
    let p = open(&printer, PRINTER_ACCESS_USE)?;
    let mut needed = 0u32;
    let mut returned = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe { EnumJobsW(p.0, 0, MAX_JOBS, 2, null_mut(), 0, &mut needed, &mut returned) };
    if needed == 0 {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes and aligned for JOB_INFO_2W.
    let ok = unsafe {
        EnumJobsW(
            p.0,
            0,
            MAX_JOBS,
            2,
            buffer.as_mut_ptr() as *mut u8,
            (buffer.len() * 8) as u32,
            &mut needed,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(format!(
            "could not list the jobs on {printer}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: on success the buffer starts with `returned` JOB_INFO_2W entries.
    let jobs = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const JOB_INFO_2W, returned as usize) };
    Ok(jobs.iter().map(job_value).collect())
}

/// One job as it is now, or `None` when it no longer exists.
fn job(p: &Printer, job_id: u32) -> Result<Option<Value>, String> {
    let mut needed = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe { GetJobW(p.0, job_id, 2, null_mut(), 0, &mut needed) };
    if needed == 0 {
        // SAFETY: plain call.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Ok(None)
        } else {
            Err(format!(
                "could not read job {job_id}: {}",
                std::io::Error::last_os_error()
            ))
        };
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes.
    let ok = unsafe {
        GetJobW(
            p.0,
            job_id,
            2,
            buffer.as_mut_ptr() as *mut u8,
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Ok(None);
    }
    // SAFETY: on success the buffer holds a JOB_INFO_2W.
    Ok(Some(job_value(unsafe { &*(buffer.as_ptr() as *const JOB_INFO_2W) })))
}

#[derive(Deserialize)]
struct JobControlParams {
    printer: String,
    job_id: u32,
    action: String,
}

fn job_control(call: &GhostCall, _permit: &SystemChange) -> Outcome {
    let p: JobControlParams = match params(&call.params) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let command = match p.action.as_str() {
        "cancel" => JOB_CONTROL_DELETE,
        "pause" => JOB_CONTROL_PAUSE,
        "resume" => JOB_CONTROL_RESUME,
        "restart" => JOB_CONTROL_RESTART,
        other => return Outcome::failed(format!("unknown job action {other:?}")),
    };
    let name = match installed_printer(&p.printer) {
        Ok(name) => name,
        Err(e) => return Outcome::failed(e),
    };
    let printer = match open(&name, PRINTER_ALL_ACCESS) {
        Ok(h) => h,
        Err(e) => return Outcome::failed(e),
    };
    let current = match job(&printer, p.job_id) {
        Ok(Some(j)) => j,
        Ok(None) => return Outcome::stale(json!({ "id": p.job_id, "exists": false })),
        Err(e) => return Outcome::failed(e),
    };
    let moved = ["document", "submitted"]
        .iter()
        .any(|k| expected(&call.expect, k).is_some_and(|want| current.get(*k) != Some(want)));
    if moved {
        return Outcome::stale(current);
    }
    // SAFETY: level 0 with a null job buffer sends only the command.
    if unsafe { SetJobW(printer.0, p.job_id, 0, null(), command) } == 0 {
        return Outcome::failed(format!(
            "could not {} job {}: {}",
            p.action,
            p.job_id,
            std::io::Error::last_os_error()
        ));
    }
    Outcome::ok(json!({}))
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

    #[test]
    fn status_flags_read_as_words() {
        assert_eq!(printer_status(0, 0), vec!["ready"]);
        assert_eq!(printer_status(0x2 | 0x8, 0), vec!["error", "paper_jam"]);
        assert_eq!(printer_status(0, PRINTER_ATTRIBUTE_WORK_OFFLINE), vec!["offline"]);
        assert_eq!(job_status(0), vec!["waiting"]);
        assert_eq!(job_status(0x10 | 0x2), vec!["error", "printing"]);
    }

    #[test]
    fn only_a_printer_the_device_lists_is_opened() {
        assert!(plausible_printer_name("HP LaserJet 4 (Front desk)"));
        assert!(plausible_printer_name(r"\\print01\Front desk"));
        for bad in [
            "",
            "Printer,Job 5",
            "Printer,XcvPort LPT1:",
            ",XcvMonitor Local Port",
            "a\nb",
            "a\0b",
        ] {
            assert!(!plausible_printer_name(bad), "{bad:?}");
        }
        assert!(!plausible_printer_name(&"p".repeat(261)));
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
        assert!(v["spooler"]["status"].is_string());
    }
}
