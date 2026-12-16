//! `software_install`, `software_uninstall`, `software_upgrade`, and `software_replace` (Chocolatey).

use std::path::PathBuf;
use std::time::Duration;

use kajigger_common::protocol::{
    JobStatus, ProgramRef, Section, SoftwareInstallPayload, SoftwareReplacePayload, SoftwareUninstallPayload,
    SoftwareUpgradePayload, MAX_REPLACE_PROGRAMS,
};
use kajigger_common::validate::clean_text;
use serde_json::json;

use super::output::Outcome;
use super::{JobCtx, JobResult};
use crate::choco;
use crate::proc::{Command, Ended};
use crate::safety::SystemChange;
use crate::uninstall;

/// Chocolatey exit codes that mean "done, restart needed".
const REBOOT_EXIT_CODES: [i32; 2] = [1641, 3010];

/// Interprets how a Chocolatey run ended.
pub fn choco_outcome(ended: Ended) -> Outcome {
    match ended {
        Ended::Exited(code) if REBOOT_EXIT_CODES.contains(&code) => Outcome {
            status: JobStatus::Success,
            exit_code: Some(code),
            error: None,
            result: None,
        }
        .with_result(json!({ "reboot_required": true })),
        other => Outcome::from_ended(other),
    }
}

/// Returns the Chocolatey executable, installing Chocolatey first when it is missing.
async fn ensure_choco(ctx: &JobCtx, permit: &SystemChange) -> Result<PathBuf, JobResult> {
    match choco::locate() {
        Ok(Some(path)) => return Ok(path),
        Ok(None) => {}
        // A choco.exe that a user could have planted: neither run it nor install over it.
        Err(e) => return Err(JobResult::failed(format!("{e:#}"))),
    }
    if let Err(e) = choco::check_install_folders() {
        return Err(JobResult::failed(format!("{e:#}")));
    }
    ctx.reporter.line("Chocolatey is not installed. Installing it first...");
    let bootstrap = choco::bootstrap_command(permit, &ctx.core.http, &ctx.core.paths.tmp_dir())
        .await
        .map_err(|e| JobResult::failed(format!("could not prepare the Chocolatey installer: {e:#}")))?;
    if !bootstrap.other_copies.is_empty() {
        let ours = choco::install_folder().map_or_else(|| "its own folder".to_string(), |p| p.display().to_string());
        ctx.reporter.line(&format!(
            "Another copy of Chocolatey is in this device's PATH ({}). It stays as it is: IT-Kajigger installs its own in {ours} and uses only that one.",
            bootstrap.other_copies.join(", ")
        ));
    }
    let ended = ctx.run_process(bootstrap.command).await;
    drop(bootstrap.script);
    match ended {
        Ok(Ended::Exited(0)) => {}
        Ok(other) => {
            let mut outcome = Outcome::from_ended(other);
            outcome.error = Some(format!(
                "installing Chocolatey failed ({})",
                outcome.error.as_deref().unwrap_or("unknown error")
            ));
            return Err(JobResult::done(outcome));
        }
        Err(e) => {
            return Err(JobResult::failed(format!(
                "could not run the Chocolatey installer: {e}"
            )))
        }
    }
    match choco::locate() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(JobResult::failed(
            "Chocolatey was installed but its executable was not found",
        )),
        Err(e) => Err(JobResult::failed(format!("{e:#}"))),
    }
}

/// The installed Chocolatey for uninstall and upgrade, with the reason when one exists but is not used.
fn installed_choco() -> Result<PathBuf, JobResult> {
    match choco::locate() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(JobResult::failed("Chocolatey is not installed on this device")),
        Err(e) => Err(JobResult::failed(format!("{e:#}"))),
    }
}

/// Applies the Chocolatey for Business settings the job carries, if any (`choco_setup`). A failure fails the job: the
/// settings may turn the community repository off, and Chocolatey must not run without them.
async fn apply_settings(ctx: &JobCtx, permit: &SystemChange, choco: &std::path::Path) -> Result<(), JobResult> {
    let Some(settings) = crate::choco_setup::from_payload(&ctx.job.payload) else {
        return Ok(());
    };
    crate::choco_setup::apply(ctx, permit, choco, &settings)
        .await
        .map_err(|e| JobResult::failed(format!("the Chocolatey settings could not be applied: {e}")))
}

async fn run_choco(ctx: &JobCtx, cmd: anyhow::Result<Command>) -> JobResult {
    let cmd = match cmd {
        Ok(c) => c,
        Err(e) => return JobResult::failed(format!("{e:#}")),
    };
    match ctx.run_process(cmd).await {
        Ok(ended) => JobResult::done(choco_outcome(ended)),
        Err(e) => JobResult::failed(format!("could not start Chocolatey: {e}")),
    }
}

pub async fn install(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareInstallPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Validate before Chocolatey itself might get installed for nothing.
    let probe = choco::install_command(
        permit,
        std::path::Path::new("choco.exe"),
        &payload.package,
        payload.version.as_deref(),
        payload.params.as_deref(),
    );
    if let Err(e) = probe {
        return JobResult::failed(format!("{e:#}"));
    }
    let choco = match ensure_choco(ctx, permit).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = apply_settings(ctx, permit, &choco).await {
        return r;
    }
    let cmd = choco::install_command(
        permit,
        &choco,
        &payload.package,
        payload.version.as_deref(),
        payload.params.as_deref(),
    );
    run_choco(ctx, cmd).await.refresh(&[Section::Software])
}

pub async fn uninstall(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareUninstallPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let choco = match installed_choco() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = apply_settings(ctx, permit, &choco).await {
        return r;
    }
    run_choco(ctx, choco::uninstall_command(permit, &choco, &payload.package))
        .await
        .refresh(&[Section::Software])
}

pub async fn upgrade(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareUpgradePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let choco = match installed_choco() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = apply_settings(ctx, permit, &choco).await {
        return r;
    }
    run_choco(
        ctx,
        choco::upgrade_command(permit, &choco, &payload.packages, payload.all),
    )
    .await
    .refresh(&[Section::Software, Section::Patches])
}

/// A program named in a `software_replace` payload as people read it: "7-Zip 19.00 (x64 edition) 19.00.00.0".
fn program_label(p: &ProgramRef) -> String {
    match p.version.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => format!("{} {v}", p.name),
        None => p.name.clone(),
    }
}

/// Whether a payload's program names are ones the inventory could have reported (cleaned, at most 256 characters).
fn valid_program(p: &ProgramRef) -> bool {
    let clean = |s: &str| clean_text(s, 256, false) == s;
    !p.name.is_empty() && clean(&p.name) && p.version.as_deref().is_none_or(clean)
}

/// Whether a program is still listed for the whole machine (a per-user install of the same name does not count).
async fn machine_listed(program: &ProgramRef) -> bool {
    let (name, version) = (program.name.clone(), program.version.clone());
    tokio::task::spawn_blocking(move || uninstall::find(&name, version.as_deref()).iter().any(|e| !e.per_user))
        .await
        .unwrap_or(false)
}

/// Waits, at most five minutes, until a program whose uninstaller finished is no longer listed. Some uninstallers
/// start a copy of themselves and return at once; the package must not be installed while that copy still runs.
async fn wait_until_gone(ctx: &JobCtx, program: &ProgramRef) -> bool {
    for _ in 0..150 {
        if !machine_listed(program).await {
            return true;
        }
        if ctx.cancel.is_canceled() {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    !machine_listed(program).await
}

/// What happened to the programs a `software_replace` job removes.
#[derive(Default)]
struct Removals {
    removed: Vec<String>,
    gone: Vec<String>,
    failed: Vec<String>,
    reboot: bool,
}

/// `software_replace`: removes the named programs with their own uninstallers, then installs the package (or, when
/// it is installed already, installs it again with its dependencies, so files a removed program shared with it are
/// back). The package is installed even after a removal failed: a failed uninstaller may have taken files with it.
pub async fn replace(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareReplacePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let probe = choco::reinstall_command(permit, std::path::Path::new("choco.exe"), &payload.package);
    if let Err(e) = probe {
        return JobResult::failed(format!("{e:#}"));
    }
    if payload.remove.len() > MAX_REPLACE_PROGRAMS {
        return JobResult::failed(format!(
            "at most {MAX_REPLACE_PROGRAMS} programs can be removed at a time"
        ));
    }
    if let Some(bad) = payload.remove.iter().find(|p| !valid_program(p)) {
        return JobResult::failed(format!("not a program name the inventory reports: {:?}", bad.name));
    }
    // Chocolatey first: nothing is removed when the package could not be installed afterwards.
    let choco = match ensure_choco(ctx, permit).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = apply_settings(ctx, permit, &choco).await {
        return r;
    }
    #[cfg(windows)]
    let system_dir = crate::platform::win::system_dir();
    #[cfg(not(windows))]
    let system_dir = PathBuf::from(r"C:\Windows\System32");

    let mut done = Removals::default();
    for program in &payload.remove {
        let label = program_label(program);
        let (name, version) = (program.name.clone(), program.version.clone());
        let entries = tokio::task::spawn_blocking(move || uninstall::find(&name, version.as_deref()))
            .await
            .unwrap_or_default();
        if entries.is_empty() {
            ctx.reporter.line(&format!("{label} is not installed (any more)."));
            done.gone.push(label);
            continue;
        }
        let (mut ran, mut failed, mut orphan) = (false, false, false);
        for entry in entries {
            let cmd = uninstall::plan(&entry)
                .and_then(|plan| uninstall::command(&plan, &system_dir, crate::platform::trusted_program_path));
            let cmd = match cmd {
                Ok(c) => c,
                Err(why) => {
                    ctx.reporter.line(&format!("{label} is not removed: {why}."));
                    done.failed.push(format!("{label}: {why}"));
                    failed = true;
                    continue;
                }
            };
            ctx.reporter.line(&format!("Removing {label}..."));
            match ctx.run_process(cmd).await {
                Ok(Ended::Exited(0)) => ran = true,
                Ok(Ended::Exited(code)) if uninstall::RESTART_CODES.contains(&code) => {
                    ran = true;
                    done.reboot = true;
                }
                Ok(Ended::Exited(uninstall::UNKNOWN_PRODUCT)) => orphan = true,
                Ok(Ended::Canceled) => return JobResult::done(Outcome::from_ended(Ended::Canceled)),
                Ok(Ended::TimedOut) => {
                    return JobResult::done(Outcome::from_ended(Ended::TimedOut)).refresh(&[Section::Software])
                }
                Ok(Ended::Exited(code)) => {
                    ctx.reporter
                        .line(&format!("Removing {label} ended with exit code {code}."));
                    done.failed
                        .push(format!("{label}: its uninstaller ended with exit code {code}"));
                    failed = true;
                }
                Err(e) => {
                    done.failed
                        .push(format!("{label}: could not start its uninstaller: {e}"));
                    failed = true;
                }
            }
        }
        if orphan && !ran && !failed {
            ctx.reporter.line(&format!(
                "Windows Installer no longer knows {label}: only its entry in the list of installed programs is left."
            ));
            done.gone.push(label.clone());
        }
        if ran && !failed {
            if wait_until_gone(ctx, program).await {
                done.removed.push(label);
            } else if ctx.cancel.is_canceled() {
                return JobResult::done(Outcome::from_ended(Ended::Canceled)).refresh(&[Section::Software]);
            } else {
                ctx.reporter.line(&format!(
                    "{label} is still listed five minutes after its uninstaller finished."
                ));
                done.failed
                    .push(format!("{label}: still listed after its uninstaller finished"));
            }
        }
    }

    ctx.reporter.line(&format!(
        "{} {} with Chocolatey...",
        if payload.force {
            "Installing again:"
        } else {
            "Installing"
        },
        payload.package
    ));
    let cmd = if payload.force {
        choco::reinstall_command(permit, &choco, &payload.package)
    } else {
        choco::install_command(permit, &choco, &payload.package, None, None)
    };
    let installed = run_choco(ctx, cmd).await;
    let mut outcome = installed.outcome;
    let reboot = done.reboot
        || outcome
            .result
            .as_ref()
            .and_then(|r| r.get("reboot_required"))
            .and_then(|v| v.as_bool())
            == Some(true);
    if outcome.status == JobStatus::Success && !done.failed.is_empty() {
        outcome.status = JobStatus::Failed;
        outcome.error = Some(format!("not removed: {}", done.failed.join("; ")));
    } else if outcome.status != JobStatus::Success {
        let why = outcome.error.take().unwrap_or_else(|| "Chocolatey failed".to_string());
        let mut error = format!("installing {} failed ({why})", payload.package);
        if !done.removed.is_empty() {
            error.push_str(&format!("; removed before that: {}", done.removed.join(", ")));
        }
        if !done.failed.is_empty() {
            error.push_str(&format!("; not removed: {}", done.failed.join("; ")));
        }
        outcome.error = Some(error);
    }
    outcome.result = Some(json!({
        "removed": done.removed,
        "not_installed": done.gone,
        "failed": done.failed,
        "reboot_required": reboot,
    }));
    JobResult::done(outcome).refresh(&[Section::Software, Section::Patches])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_codes_count_as_success() {
        let o = choco_outcome(Ended::Exited(3010));
        assert_eq!(o.status, JobStatus::Success);
        assert_eq!(o.exit_code, Some(3010));
        assert_eq!(o.result, Some(json!({"reboot_required": true})));
        assert_eq!(choco_outcome(Ended::Exited(1641)).status, JobStatus::Success);
        assert_eq!(choco_outcome(Ended::Exited(0)).status, JobStatus::Success);
        assert_eq!(choco_outcome(Ended::Exited(1)).status, JobStatus::Failed);
        assert_eq!(choco_outcome(Ended::TimedOut).status, JobStatus::Timeout);
    }

    #[test]
    fn replace_names_programs_as_listed() {
        let p = |name: &str, version: Option<&str>| ProgramRef {
            name: name.into(),
            version: version.map(Into::into),
        };
        assert_eq!(
            program_label(&p("7-Zip 19.00 (x64 edition)", Some("19.00.00.0"))),
            "7-Zip 19.00 (x64 edition) 19.00.00.0"
        );
        assert_eq!(program_label(&p("Foo", None)), "Foo");
        assert!(valid_program(&p("7-Zip 19.00 (x64 edition)", Some("19.00.00.0"))));
        assert!(!valid_program(&p("", None)));
        assert!(!valid_program(&p("Foo\nBar", None)));
        assert!(!valid_program(&p(&"x".repeat(300), None)));
    }
}
