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
use crate::choco_first;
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

/// Returns the Chocolatey executable, installing Chocolatey first when it is missing. One job at a time: another one that
/// needs it meanwhile waits, and then finds it.
async fn ensure_choco(ctx: &JobCtx, permit: &SystemChange) -> Result<PathBuf, JobResult> {
    // A choco.exe that a user could have planted is an error here: neither run it nor install over it.
    let locate = || choco::locate().map_err(|e| JobResult::failed(format!("{e:#}")));
    let waiting = || {
        ctx.reporter
            .line("Another job is looking for Chocolatey or installing it. Waiting for that job...")
    };
    // Looks again after the installation: that judges the folder and everything directly in it, now that Chocolatey is
    // in it, before the agent runs it.
    match choco_first::find_or_install(locate, install_choco(ctx, permit), waiting).await? {
        Some(path) => Ok(path),
        None => Err(JobResult::failed(format!(
            "Chocolatey's installer ended without an error, but {} has no choco.exe. The installer's own messages are in the job's output",
            choco::install_folder().unwrap_or_default().display()
        ))),
    }
}

/// Runs Chocolatey's installer. Only for [`ensure_choco`], which lets one job at a time do this.
async fn install_choco(ctx: &JobCtx, permit: &SystemChange) -> Result<(), JobResult> {
    if let Err(e) = choco::check_install_folders() {
        return Err(JobResult::failed(format!("{e:#}")));
    }
    ctx.reporter.line("Chocolatey is not installed. Installing it first...");
    let bootstrap = choco::bootstrap_command(permit, &ctx.core.http, &ctx.core.paths.tmp_dir())
        .await
        .map_err(|e| JobResult::failed(format!("could not prepare the Chocolatey installer: {e:#}")))?;
    let target = &bootstrap.target;
    if !bootstrap.other_copies.is_empty() {
        ctx.reporter.line(&format!(
            "Another copy of Chocolatey is in this device's PATH ({}). It stays as it is: IT-Kajigger installs its own in {} and uses only that one.",
            bootstrap.other_copies.join(", "),
            target.display()
        ));
    }
    // Again right before the installer runs: the download and the check of its signature took a while.
    if let Err(e) = choco::check_install_folders().and_then(|()| choco_first::check_free(target)) {
        return Err(JobResult::failed(format!("{e:#}")));
    }
    // The agent makes the folder while the installer prepares itself, closed from the first moment, and judges it before
    // the installer puts anything in it or runs anything from it.
    let ended = choco_first::run(
        target,
        &bootstrap.area.work_folder(),
        choco_first::make_closed,
        choco::check_folder,
        ctx.run_process(bootstrap.command),
    )
    .await;
    // Whatever way that ended. The installer's processes end with its run; without its script, one that should still be
    // starting has nothing to do.
    drop(bootstrap.script);
    match ended.map_err(|e| JobResult::failed(format!("Chocolatey was not installed: {e:#}")))? {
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
    Ok(())
}

/// The installed Chocolatey for uninstall and upgrade, with the reason when one exists but is not used.
fn installed_choco() -> Result<PathBuf, JobResult> {
    match choco::locate() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(JobResult::failed("Chocolatey is not installed on this device")),
        Err(e) => Err(JobResult::failed(format!("{e:#}"))),
    }
}

/// Gets the device ready for a Chocolatey run that runs package scripts.
///
/// First the folders of the account the agent runs as that install scripts put shortcuts in
/// ([`crate::platform::ensure_account_folders`]): a script fails when one is missing, and a failed package can block
/// every other install and update ([`run_choco_in_step`]). Then the Chocolatey for Business settings the job carries,
/// if any (`choco_setup`). A failure there fails the job: the settings may turn the community repository off, and
/// Chocolatey must not run without them.
async fn prepare(ctx: &JobCtx, permit: &SystemChange, choco: &std::path::Path) -> Result<(), JobResult> {
    let created = tokio::task::spawn_blocking(crate::platform::ensure_account_folders)
        .await
        .unwrap_or_default();
    if !created.is_empty() {
        let list = created
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        ctx.reporter.line(&format!(
            "Created folders that package scripts expect and this device was missing: {list}"
        ));
    }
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

/// How much of a Chocolatey run's output is kept to read: its Failures list is at the end.
const KEEP_OUTPUT: usize = 1024 * 1024;
/// How many times one job puts packages back in step: each repair can bring the next pair to light.
const MAX_REPAIRS: usize = 3;
/// The line the agent writes before it runs Chocolatey again for the packages it refused. The server reads the
/// packages a run failed from the output, and a package named here counts by what the run after this line says
/// (docs/agent-protocol.md, section 3).
pub const AGAIN_LINE: &str = "Running Chocolatey again for the packages it refused: ";
/// The start of a job's error when the packages that block Chocolatey could not be put back in step.
pub const BLOCKED_ERROR: &str = "Chocolatey is blocked on this device: ";

/// Runs a Chocolatey command and keeps the end of its output.
async fn run_choco_kept(ctx: &JobCtx, cmd: anyhow::Result<Command>) -> Result<(Outcome, String), JobResult> {
    let cmd = cmd.map_err(|e| JobResult::failed(format!("{e:#}")))?;
    match ctx.run_process_kept(cmd, KEEP_OUTPUT).await {
        Ok((ended, text)) => Ok((choco_outcome(ended), text)),
        Err(e) => Err(JobResult::failed(format!("could not start Chocolatey: {e}"))),
    }
}

fn reboot_required(outcome: &Outcome) -> bool {
    outcome
        .result
        .as_ref()
        .and_then(|r| r.get("reboot_required"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

/// The packages a repair updates: each out-of-step pair, both packages, once, leaving out ones updated before.
fn repair_packages(pairs: &[choco::OutOfStep], done: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pair in pairs {
        for id in [&pair.package, &pair.dependency] {
            let seen = |p: &String| p.eq_ignore_ascii_case(id);
            if !out.iter().any(seen) && !done.iter().any(seen) {
                out.push(id.clone());
            }
        }
    }
    out
}

/// Runs a Chocolatey install or upgrade (`first`), putting packages back in step when they block it.
///
/// Chocolatey 2 refuses to install or update anything on a device while two installed packages are out of step
/// ([`choco::OutOfStep`]), whichever packages the job is about. The way out it names is updating those packages: so
/// the agent updates both packages of each pair Chocolatey names, then runs `again` for the packages it refused
/// (those it listed as failed because of the pair). A run's other failures still fail the job. When updating the pair
/// fails, the job fails with an error that names it ([`BLOCKED_ERROR`]).
async fn run_choco_in_step(
    ctx: &JobCtx,
    permit: &SystemChange,
    choco: &std::path::Path,
    first: anyhow::Result<Command>,
    again: impl Fn(&[String]) -> anyhow::Result<Command>,
) -> JobResult {
    let mut cmd = first;
    let mut updated: Vec<String> = Vec::new();
    let mut reboot = false;
    // The first run's outcome when it also failed for reasons of its own: the job fails with it in the end.
    let mut failed_besides: Option<Outcome> = None;
    let finish = |mut outcome: Outcome, failed_besides: Option<Outcome>, reboot: bool| {
        if outcome.status == JobStatus::Success {
            if let Some(earlier) = failed_besides {
                outcome = earlier;
            }
        }
        if reboot || reboot_required(&outcome) {
            outcome.result = Some(json!({ "reboot_required": true }));
        }
        JobResult::done(outcome)
    };
    for round in 0..=MAX_REPAIRS {
        let (outcome, text) = match run_choco_kept(ctx, cmd).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        if outcome.status != JobStatus::Failed || round == MAX_REPAIRS {
            return finish(outcome, failed_besides, reboot);
        }
        let failures = choco::parse_failures(&text);
        let refused: Vec<String> = failures
            .iter()
            .filter(|f| f.out_of_step)
            .map(|f| f.package.clone())
            .collect();
        let pairs = choco::parse_out_of_step(&text);
        let fix = repair_packages(&pairs, &updated);
        if refused.is_empty() || fix.is_empty() {
            return finish(outcome, failed_besides, reboot);
        }
        if failures.iter().any(|f| !f.out_of_step) && failed_besides.is_none() {
            failed_besides = Some(outcome.clone());
        }
        let why = pairs
            .iter()
            .map(choco::OutOfStep::describe)
            .collect::<Vec<_>>()
            .join("; ");
        ctx.reporter.line("");
        ctx.reporter.line(&format!(
            "Chocolatey's packages on this device are out of step: {why}. Chocolatey installs and updates nothing else \
             here until they are back in step, so the agent updates {} first.",
            fix.join(" and ")
        ));
        let (repair, _) = match run_choco_kept(ctx, choco::upgrade_command(permit, choco, &fix, false)).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        reboot |= reboot_required(&repair);
        if repair.status != JobStatus::Success {
            let mut outcome = repair;
            if outcome.status == JobStatus::Failed {
                outcome.error = Some(format!(
                    "{BLOCKED_ERROR}{why}, and updating {} failed ({}). Chocolatey installs and updates nothing else \
                     here until they are back in step: fix or uninstall {}.",
                    fix.join(" and "),
                    outcome.error.as_deref().unwrap_or("Chocolatey failed"),
                    pairs.first().map_or("them", |p| p.package.as_str())
                ));
            }
            return finish(outcome, None, reboot);
        }
        updated.extend(fix);
        let retry: Vec<String> = refused
            .into_iter()
            .filter(|p| !updated.iter().any(|u| u.eq_ignore_ascii_case(p)))
            .collect();
        if retry.is_empty() {
            return finish(Outcome::success(), failed_besides, reboot);
        }
        ctx.reporter.line("");
        ctx.reporter.line(&format!("{AGAIN_LINE}{}", retry.join(", ")));
        cmd = again(&retry);
    }
    unreachable!("the last round returns")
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
    if let Err(r) = prepare(ctx, permit, &choco).await {
        return r;
    }
    let install = |_: &[String]| {
        choco::install_command(
            permit,
            &choco,
            &payload.package,
            payload.version.as_deref(),
            payload.params.as_deref(),
        )
    };
    run_choco_in_step(ctx, permit, &choco, install(&[]), install)
        .await
        .refresh(&[Section::Software])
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
    if let Err(r) = prepare(ctx, permit, &choco).await {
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
    if let Err(r) = prepare(ctx, permit, &choco).await {
        return r;
    }
    run_choco_in_step(
        ctx,
        permit,
        &choco,
        choco::upgrade_command(permit, &choco, &payload.packages, payload.all),
        |refused| choco::upgrade_command(permit, &choco, refused, false),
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
    if let Err(r) = prepare(ctx, permit, &choco).await {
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
    let install = |_: &[String]| {
        if payload.force {
            choco::reinstall_command(permit, &choco, &payload.package)
        } else {
            choco::install_command(permit, &choco, &payload.package, None, None)
        }
    };
    let installed = run_choco_in_step(ctx, permit, &choco, install(&[]), install).await;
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
    fn repairs_update_both_packages_of_each_pair_once() {
        let pair = |package: &str, dependency: &str| choco::OutOfStep {
            package: package.into(),
            version: "1.0".into(),
            dependency: dependency.into(),
            requirement: "= 1.0".into(),
            found: "0.9".into(),
        };
        let pairs = [
            pair("crystaldiskinfo", "crystaldiskinfo.portable"),
            pair("imageglass", "dotnet"),
            pair("dotnetapp", "DotNet"),
        ];
        assert_eq!(
            repair_packages(&pairs, &[]),
            [
                "crystaldiskinfo",
                "crystaldiskinfo.portable",
                "imageglass",
                "dotnet",
                "dotnetapp"
            ]
        );
        // Packages a repair of this job already updated are not updated again.
        assert_eq!(
            repair_packages(&pairs, &["CrystalDiskInfo".into(), "crystaldiskinfo.portable".into()]),
            ["imageglass", "dotnet", "dotnetapp"]
        );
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
