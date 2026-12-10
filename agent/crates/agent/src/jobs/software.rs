//! `software_install`, `software_uninstall`, and `software_upgrade` (Chocolatey).

use std::path::PathBuf;

use kajigger_common::protocol::{
    JobStatus, Section, SoftwareInstallPayload, SoftwareUninstallPayload, SoftwareUpgradePayload,
};
use serde_json::json;

use super::output::Outcome;
use super::{JobCtx, JobResult};
use crate::choco;
use crate::proc::{Command, Ended};
use crate::safety::SystemChange;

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
    let (cmd, script) = choco::bootstrap_command(permit, &ctx.core.http, &ctx.core.paths.tmp_dir())
        .await
        .map_err(|e| JobResult::failed(format!("could not prepare the Chocolatey installer: {e:#}")))?;
    let ended = ctx.run_process(cmd).await;
    drop(script);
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
    run_choco(
        ctx,
        choco::upgrade_command(permit, &choco, &payload.packages, payload.all),
    )
    .await
    .refresh(&[Section::Software, Section::Patches])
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
}
