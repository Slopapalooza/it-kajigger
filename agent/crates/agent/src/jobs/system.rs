//! `inventory`, `reboot`, `shutdown`, `process_kill`, `list_processes`,
//! and `uninstall_agent`.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kajigger_common::protocol::{
    Event, EventKind, InventoryPayload, PowerPayload, ProcessInfo, ProcessKillPayload, Section, Severity,
};
use kajigger_common::validate::clean_text;
use serde_json::json;

use super::output::Outcome;
use super::{Followup, JobCtx, JobResult};
use crate::core::{Core, ExitAction, RunMode};
use crate::platform;
use crate::proc::{self, Command};
use crate::safety::SystemChange;

/// `shutdown.exe` accepts at most ten years.
const MAX_SHUTDOWN_DELAY: u32 = 315_360_000;
const MAX_SHUTDOWN_MESSAGE: usize = 500;
const MAX_PROCESSES: usize = 4000;

// ---------------------------------------------------------------- inventory

/// Resolves the requested section names; an empty list means all sections.
pub fn requested_sections(names: &[String]) -> Result<Vec<Section>, String> {
    if names.is_empty() {
        return Ok(Section::ALL.to_vec());
    }
    let mut out = Vec::new();
    for name in names {
        match Section::parse(name) {
            Some(s) if !out.contains(&s) => out.push(s),
            Some(_) => {}
            // Echoed into the job's output and result: clipped, since it is whatever the server sent.
            None => return Err(format!("unknown inventory section {:?}", clean_text(name, 64, false))),
        }
    }
    Ok(out)
}

pub async fn inventory(ctx: &JobCtx) -> JobResult {
    let payload: InventoryPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let sections = match requested_sections(&payload.sections) {
        Ok(s) => s,
        Err(e) => return JobResult::failed(e),
    };
    let mut sent = Vec::new();
    let mut failed = Vec::new();
    for section in sections {
        if ctx.cancel.is_canceled() {
            break;
        }
        match ctx.core.collect_and_send(section).await {
            Ok(_) => {
                ctx.reporter.line(&format!("{}: sent", section.as_str()));
                sent.push(section.as_str());
            }
            Err(e) => {
                ctx.reporter.line(&format!("{}: failed ({e:#})", section.as_str()));
                failed.push(section.as_str());
            }
        }
    }
    let result = json!({ "sent": sent, "failed": failed });
    if failed.is_empty() {
        JobResult::done(Outcome::success().with_result(result))
    } else {
        JobResult::done(
            Outcome::failed(format!("{} sections could not be collected", failed.len())).with_result(result),
        )
    }
}

// -------------------------------------------------------------------- power

/// Arguments for `shutdown.exe`. The message is one argument, never parsed by a shell.
pub fn shutdown_args(reboot: bool, delay_seconds: u32, message: &str, force: bool) -> Vec<String> {
    let mut args = vec![
        if reboot { "/r" } else { "/s" }.to_string(),
        "/t".to_string(),
        delay_seconds.min(MAX_SHUTDOWN_DELAY).to_string(),
    ];
    if force {
        args.push("/f".to_string());
    }
    let message = clean_text(message, MAX_SHUTDOWN_MESSAGE, false);
    if !message.is_empty() {
        args.push("/c".to_string());
        args.push(message);
    }
    args
}

/// `shutdown.exe`'s exit code while a restart or shutdown is already scheduled (`ERROR_SHUTDOWN_IS_SCHEDULED`).
const ALREADY_SCHEDULED: i32 = 1190;

/// How often a technician's restart or shutdown took the place of a scheduled one ([`replacements`]).
static REPLACED: AtomicU64 = AtomicU64::new(0);

/// Who scheduled a restart and may call it off later compares this first: once it changed, the scheduled one is a
/// technician's.
pub fn replacements() -> u64 {
    REPLACED.load(Ordering::SeqCst)
}

/// Runs `shutdown.exe`: its exit code and what it printed.
async fn run_shutdown(args: Vec<String>) -> Result<(Option<i32>, String), String> {
    let cmd = Command::new(platform::system_program("shutdown.exe"))
        .args(args)
        .merged();
    let captured = proc::capture(cmd, Duration::from_secs(60), 16 * 1024)
        .await
        .map_err(|e| e.to_string())?;
    Ok((captured.exit_code, captured.stdout_text().trim().to_string()))
}

/// Schedules a restart or shutdown with `shutdown.exe`. One that is already scheduled stays, and this fails.
pub async fn schedule_power(
    _permit: &SystemChange,
    reboot: bool,
    delay_seconds: u32,
    message: &str,
    force: bool,
) -> Result<(), String> {
    match run_shutdown(shutdown_args(reboot, delay_seconds, message, force)).await? {
        (Some(0), _) => Ok(()),
        (_, text) => Err(format!("shutdown.exe failed: {text}")),
    }
}

/// Runs `shutdown.exe` with `args`; a restart or shutdown that is already scheduled is called off first. Returns
/// whether one was.
async fn schedule_instead<F, R>(args: Vec<String>, run: F) -> Result<bool, String>
where
    F: Fn(Vec<String>) -> R,
    R: Future<Output = Result<(Option<i32>, String), String>>,
{
    match run(args.clone()).await? {
        (Some(0), _) => return Ok(false),
        (Some(ALREADY_SCHEDULED), _) => {}
        (_, text) => return Err(format!("shutdown.exe failed: {text}")),
    }
    // Before it is called off: whoever scheduled it must not call off the new one.
    REPLACED.fetch_add(1, Ordering::SeqCst);
    // Its answer does not matter: when nothing is scheduled any more, the next call works, and otherwise it says why not.
    let called_off = matches!(run(vec!["/a".to_string()]).await, Ok((Some(0), _)));
    let error = match run(args).await {
        Ok((Some(0), _)) => return Ok(called_off),
        Ok((_, text)) => text,
        Err(e) => e,
    };
    Err(if called_off {
        format!(
            "the restart or shutdown that was scheduled before was called off, but shutdown.exe then failed: {error}"
        )
    } else {
        format!("shutdown.exe failed: {error}")
    })
}

async fn schedule_power_instead(_permit: &SystemChange, args: Vec<String>) -> Result<bool, String> {
    schedule_instead(args, run_shutdown).await
}

pub fn report_reboot(core: &Core, delay_seconds: u32, reason: &str) {
    core.emit_event(Event::other(
        EventKind::RebootInitiated,
        Severity::Info,
        format!("Restart scheduled in {delay_seconds} seconds ({reason})"),
        json!({ "delay_seconds": delay_seconds, "reason": reason }),
    ));
}

pub async fn power(ctx: &JobCtx, permit: &SystemChange, reboot: bool) -> JobResult {
    let payload: PowerPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    // The delay Windows is given, so the output, the event, and the result say what will actually happen.
    let delay_seconds = payload.delay_seconds.min(MAX_SHUTDOWN_DELAY);
    let args = shutdown_args(reboot, delay_seconds, &payload.message, payload.force);
    let in_time = Duration::from_secs(delay_seconds.into());
    if reboot {
        if let Some(line) = crate::update_commit::before_restart(&ctx.core, permit, in_time).await {
            ctx.reporter.line(&line);
        }
    }
    match schedule_power_instead(permit, args).await {
        Ok(replaced) => {
            let what = if reboot { "Restart" } else { "Shutdown" };
            if replaced {
                ctx.reporter
                    .line("A restart or shutdown was already scheduled. It was called off; this one takes its place.");
            }
            ctx.reporter
                .line(&format!("{what} scheduled in {delay_seconds} seconds."));
            if reboot {
                crate::update_commit::restart_scheduled(&ctx.core, in_time);
                report_reboot(&ctx.core, delay_seconds, "requested by a technician");
            }
            JobResult::done(Outcome::success().with_result(json!({ "delay_seconds": delay_seconds })))
        }
        Err(e) => JobResult::failed(e),
    }
}

// ---------------------------------------------------------------- processes

/// Processes whose termination takes Windows down with them.
const CRITICAL_PROCESSES: [&str; 7] = [
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
];

/// Decides whether a process may be terminated by a job.
pub fn kill_allowed(pid: u32, name: Option<&str>, own_pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("system processes cannot be terminated".to_string());
    }
    if pid == own_pid {
        return Err("the agent cannot terminate itself".to_string());
    }
    match name {
        None => Err(format!("process {pid} does not exist")),
        Some(n) if CRITICAL_PROCESSES.contains(&n.to_ascii_lowercase().as_str()) => {
            Err(format!("{n} is a critical system process and cannot be terminated"))
        }
        Some(_) => Ok(()),
    }
}

fn process_name(pid: u32) -> Option<String> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    let pid = Pid::from_u32(pid);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
    system.process(pid).map(|p| p.name().to_string_lossy().into_owned())
}

/// Terminates one process after the safety checks.
fn kill_checked(_permit: &SystemChange, pid: u32) -> Result<String, String> {
    let name = process_name(pid);
    kill_allowed(pid, name.as_deref(), std::process::id())?;
    platform::kill_process(pid).map_err(|e| format!("could not terminate process {pid}: {e}"))?;
    Ok(name.unwrap_or_default())
}

pub async fn process_kill(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: ProcessKillPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let pid = payload.pid;
    let permit = permit.again();
    let result = tokio::task::spawn_blocking(move || kill_checked(&permit, pid)).await;
    match result {
        Ok(Ok(name)) => {
            ctx.reporter.line(&format!("Process {pid} ({name}) was terminated."));
            JobResult::done(Outcome::success())
        }
        Ok(Err(e)) => JobResult::failed(e),
        Err(e) => JobResult::failed(format!("the task failed: {e}")),
    }
}

/// A snapshot of running processes with CPU use measured over half a second.
pub fn snapshot_processes() -> Vec<ProcessInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, Users};
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_user(sysinfo::UpdateKind::OnlyIfNotSet);
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(Duration::from_millis(500).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL));
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let users = Users::new_with_refreshed_list();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f32;
    let mut list: Vec<ProcessInfo> = system
        .processes()
        .values()
        .map(|p| ProcessInfo {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            user: p
                .user_id()
                .and_then(|uid| users.get_user_by_id(uid))
                .map(|u| u.name().to_string()),
            // sysinfo reports percent of one core; the protocol wants percent of the machine.
            cpu_percent: (f64::from(p.cpu_usage() / cpus).clamp(0.0, 100.0) * 10.0).round() / 10.0,
            mem_bytes: p.memory(),
        })
        .collect();
    list.sort_by_key(|p| p.pid);
    list.truncate(MAX_PROCESSES);
    list
}

pub async fn list_processes(_ctx: &JobCtx) -> JobResult {
    match tokio::task::spawn_blocking(snapshot_processes).await {
        Ok(processes) => JobResult::done(Outcome::success().with_result(json!({ "processes": processes }))),
        Err(e) => JobResult::failed(format!("the task failed: {e}")),
    }
}

// ---------------------------------------------------------------- uninstall

pub async fn uninstall_agent(ctx: &JobCtx, _permit: &SystemChange) -> JobResult {
    if ctx.core.mode != RunMode::Service {
        return JobResult::failed("the agent is not running as an installed service");
    }
    ctx.reporter.line("The agent will remove itself now.");
    JobResult {
        outcome: Outcome::success(),
        followup: Followup {
            exit: Some(ExitAction::Uninstall),
            ..Followup::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_section_list_means_all() {
        assert_eq!(requested_sections(&[]).expect("all"), Section::ALL.to_vec());
        assert_eq!(
            requested_sections(&names(&["system", "threats", "system"])).expect("some"),
            vec![Section::System, Section::Threats]
        );
        assert!(requested_sections(&names(&["system", "secrets"])).is_err());
        // An unknown name is echoed clipped and without control characters.
        let long = format!("x\r\n{}", "y".repeat(10_000));
        let err = requested_sections(&[long]).expect_err("unknown");
        assert!(err.len() < 120 && !err.contains('\n'), "{err}");
    }

    /// Answers for `shutdown.exe`, one per call, and what it was called with. Nothing is run.
    async fn instead(answers: &[(i32, &str)]) -> (Result<bool, String>, Vec<Vec<String>>) {
        let calls = std::sync::Mutex::new(Vec::new());
        let run = |args: Vec<String>| {
            let mut calls = calls.lock().expect("calls");
            let (code, text) = answers[calls.len()];
            calls.push(args);
            std::future::ready(Ok((Some(code), text.to_string())))
        };
        let result = schedule_instead(shutdown_args(true, 60, "", true), run).await;
        (result, calls.into_inner().expect("calls"))
    }

    #[tokio::test]
    async fn a_technicians_restart_takes_the_place_of_a_scheduled_one() {
        let restart = || names(&["/r", "/t", "60", "/f"]);
        let (result, calls) = instead(&[(0, "")]).await;
        assert_eq!((result, calls), (Ok(false), vec![restart()]), "nothing was scheduled");

        let before = replacements();
        let taken = "A system shutdown has already been scheduled.(1190)";
        let (result, calls) = instead(&[(1190, taken), (0, ""), (0, "")]).await;
        assert_eq!((result, calls), (Ok(true), vec![restart(), names(&["/a"]), restart()]));
        assert!(replacements() > before, "whoever scheduled the first one can tell");

        // It ran out or was called off in between: the new one is scheduled all the same.
        let (result, calls) = instead(&[(1190, taken), (1116, "nothing to call off"), (0, "")]).await;
        assert_eq!((result, calls.len()), (Ok(false), 3));

        let (result, _) = instead(&[(1190, taken), (0, ""), (5, "Access is denied.(5)")]).await;
        let error = result.expect_err("refused");
        assert!(
            error.contains("was called off") && error.ends_with("Access is denied.(5)"),
            "{error}"
        );
        let (result, calls) = instead(&[(5, "Access is denied.(5)")]).await;
        assert_eq!(
            (result.expect_err("refused").as_str(), calls.len()),
            ("shutdown.exe failed: Access is denied.(5)", 1)
        );
    }

    #[test]
    fn shutdown_arguments() {
        assert_eq!(
            shutdown_args(true, 60, "Restarting for updates", true),
            vec!["/r", "/t", "60", "/f", "/c", "Restarting for updates"]
        );
        assert_eq!(shutdown_args(false, 0, "", false), vec!["/s", "/t", "0"]);
        assert_eq!(shutdown_args(true, u32::MAX, "", false)[2], "315360000");
        // A hostile message stays one argument and loses its control characters.
        let args = shutdown_args(true, 5, "bye\" /a & calc\r\n", false);
        assert_eq!(args.len(), 5);
        assert_eq!(args[4], "bye\" /a & calc");
        assert_eq!(
            shutdown_args(true, 5, &"m".repeat(2000), false)[4].len(),
            MAX_SHUTDOWN_MESSAGE
        );
    }

    #[test]
    fn critical_processes_are_protected() {
        assert!(kill_allowed(0, Some("Idle"), 100).is_err());
        assert!(kill_allowed(4, Some("System"), 100).is_err());
        assert!(kill_allowed(100, Some("itkj-agent.exe"), 100).is_err());
        assert!(kill_allowed(600, Some("LSASS.EXE"), 100).is_err());
        assert!(kill_allowed(700, Some("csrss.exe"), 100).is_err());
        assert!(kill_allowed(800, None, 100).is_err());
        assert!(kill_allowed(900, Some("notepad.exe"), 100).is_ok());
    }

    #[test]
    fn process_snapshot_has_this_process() {
        let list = snapshot_processes();
        let me = list.iter().find(|p| p.pid == std::process::id()).expect("own process");
        assert!(me.mem_bytes > 0);
        assert!((0.0..=100.0).contains(&me.cpu_percent));
        assert!(list.windows(2).all(|w| w[0].pid <= w[1].pid));
    }
}
