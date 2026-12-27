//! `patch_scan` and `patch_install`.

use kajigger_common::protocol::{
    JobStatus, PatchInstallPayload, PatchInstallResultItem, PatchScanPayload, RebootMode, RebootSpec, Section,
};
use serde_json::json;

use super::output::Outcome;
use super::script::TempFile;
use super::{JobCtx, JobResult};
use crate::proc::Ended;
use crate::safety::SystemChange;

/// Scans Windows Update and Chocolatey, then sends `patches` inventory. A `windows_only` scan leaves Chocolatey alone.
pub async fn scan(ctx: &JobCtx) -> JobResult {
    let payload: PatchScanPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if payload.windows_only {
        ctx.reporter
            .line("Third-party updates are left out: the server could not send the Chocolatey settings.");
    }
    // `choco outdated` asks the package sources, so the Chocolatey for Business settings come first (not in safe
    // mode, and only where Chocolatey is installed). The scan goes on without them when they fail.
    if let Some(settings) = crate::choco_setup::from_payload(&ctx.job.payload).filter(|_| !payload.windows_only) {
        if let (Ok(permit), Ok(Some(choco))) = (ctx.core.safe.authorize("chocolatey settings"), crate::choco::locate())
        {
            if let Err(e) = crate::choco_setup::apply(ctx, &permit, &choco, &settings).await {
                ctx.reporter
                    .line(&format!("The Chocolatey settings could not be applied: {e}."));
            }
        }
    }
    ctx.reporter.line("Scanning for missing updates...");
    match ctx
        .core
        .collect_and_send_with(Section::Patches, !payload.windows_only)
        .await
    {
        Ok(data) => {
            let missing = data["missing"].as_array().map(Vec::len).unwrap_or(0);
            ctx.reporter.line(&format!("{missing} updates are missing."));
            for problem in crate::updates::scan_problems(&data, !payload.windows_only) {
                ctx.reporter.line(&problem);
            }
            JobResult::done(Outcome::success().with_result(json!({ "missing": missing })))
        }
        Err(e) => JobResult::failed(format!("the scan failed: {e:#}")),
    }
}

/// Whether a restart should follow the installation.
pub fn should_reboot(spec: &RebootSpec, reboot_required: bool) -> bool {
    match spec.mode {
        RebootMode::None => false,
        RebootMode::IfRequired => reboot_required,
        RebootMode::Force => true,
    }
}

/// Merges the script's per-update results with the ids that were rejected
/// before the script ran, and decides the job's status.
pub fn summarize(
    mut updates: Vec<PatchInstallResultItem>,
    rejected: &[String],
) -> (Vec<PatchInstallResultItem>, Outcome) {
    for id in rejected {
        updates.push(PatchInstallResultItem {
            update_id: id.clone(),
            result: "not_found".to_string(),
            hresult: None,
            code: None,
            reboot_required: false,
            ended_at: None,
            feature: false,
        });
    }
    let failed = updates.iter().filter(|u| u.result == "failed").count();
    let outcome = if failed > 0 {
        Outcome {
            status: JobStatus::Failed,
            exit_code: Some(0),
            error: Some(format!("{failed} of {} updates failed to install", updates.len())),
            result: None,
        }
    } else {
        Outcome {
            exit_code: Some(0),
            ..Outcome::success()
        }
    };
    (updates, outcome)
}

/// Downloads and installs the requested updates through the Windows Update Agent.
pub async fn install(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: PatchInstallPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut result = install_updates(ctx, permit, &payload).await;
    result.followup.windows_only = payload.windows_only;
    result
}

async fn install_updates(ctx: &JobCtx, permit: &SystemChange, payload: &PatchInstallPayload) -> JobResult {
    if payload.update_ids.is_empty() {
        return JobResult::failed("no updates were requested");
    }
    let tmp = ctx.core.paths.tmp_dir();
    if let Err(e) = std::fs::create_dir_all(&tmp) {
        return JobResult::failed(format!("could not create the temporary directory: {e}"));
    }
    let result_file = TempFile(tmp.join(format!(
        "patch-{}-{}.json",
        ctx.job.job_id,
        uuid::Uuid::new_v4().as_simple()
    )));
    let (cmd, rejected) = match crate::updates::install_command(permit, &payload.update_ids, &result_file.0) {
        Ok(x) => x,
        Err(e) => return JobResult::failed(format!("{e:#}")),
    };

    // Not while a repair sets Windows Update's files aside.
    let busy = super::update_repair::alone(&ctx.reporter).await;
    let ended = match ctx.run_process(cmd).await {
        Ok(e) => e,
        Err(e) => return JobResult::failed(format!("could not start the update installer: {e}")),
    };
    drop(busy);
    if ended != Ended::Exited(0) {
        let mut outcome = Outcome::from_ended(ended);
        if let Ended::Exited(_) = ended {
            outcome.error = Some("the Windows Update Agent reported an error".to_string());
        }
        return JobResult::done(outcome).refresh(&[Section::Patches]);
    }

    let parsed = std::fs::read_to_string(&result_file.0)
        .map_err(anyhow::Error::from)
        .and_then(|text| crate::updates::parse_install_result(&text));
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => {
            return JobResult::failed(format!("the installer left no usable result: {e:#}"))
                .refresh(&[Section::Patches])
        }
    };
    let reboot_required = parsed.reboot_required || parsed.updates.iter().any(|u| u.reboot_required);
    let (updates, mut outcome) = summarize(parsed.updates, &rejected);
    if updates.iter().any(|u| u.feature && u.result == "installed" && u.reboot_required) {
        crate::update_commit::note_install(&ctx.core);
    }

    let mut reboot_scheduled = false;
    if should_reboot(&payload.reboot, reboot_required) {
        let delay = payload.reboot.delay_minutes.min(7 * 24 * 60) * 60;
        let in_time = std::time::Duration::from_secs(delay.into());
        if let Some(line) = crate::update_commit::before_restart(&ctx.core, permit, in_time).await {
            ctx.reporter.line(&line);
        }
        match super::system::schedule_power(permit, true, delay, &payload.reboot.message, true).await {
            Ok(()) => {
                reboot_scheduled = true;
                crate::update_commit::restart_scheduled(&ctx.core, in_time);
                ctx.reporter
                    .line(&format!("The device will restart in {} minutes.", delay / 60));
                super::system::report_reboot(&ctx.core, delay, "updates were installed");
            }
            Err(e) => ctx.reporter.line(&format!("Could not schedule the restart: {e}")),
        }
    }
    outcome.result = Some(json!({
        "updates": updates,
        "reboot_required": reboot_required,
        "reboot_scheduled": reboot_scheduled,
    }));
    JobResult::done(outcome).refresh(&[Section::Patches])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, result: &str) -> PatchInstallResultItem {
        PatchInstallResultItem {
            update_id: id.into(),
            result: result.into(),
            hresult: Some(0),
            code: None,
            reboot_required: false,
            ended_at: None,
            feature: false,
        }
    }

    #[test]
    fn reboot_rules() {
        let spec = |mode| RebootSpec {
            mode,
            delay_minutes: 15,
            message: String::new(),
        };
        assert!(!should_reboot(&spec(RebootMode::None), true));
        assert!(should_reboot(&spec(RebootMode::IfRequired), true));
        assert!(!should_reboot(&spec(RebootMode::IfRequired), false));
        assert!(should_reboot(&spec(RebootMode::Force), false));
    }

    /// The scan after an installation is limited to Windows updates when the job says so, however the job ends.
    #[tokio::test]
    async fn the_scan_after_an_installation_can_be_for_windows_updates_only() {
        let core = crate::core::testing::core(false);
        let permit = core.safe.authorize("patch_install").expect("permit");
        for (payload, windows_only) in [
            (json!({ "update_ids": [], "windows_only": true }), true),
            (json!({ "update_ids": [] }), false),
        ] {
            let job = serde_json::from_value(json!({ "job_id": 1, "kind": "patch_install", "payload": payload }));
            let ctx = JobCtx {
                job: job.expect("job"),
                core: core.clone(),
                reporter: std::sync::Arc::new(super::super::output::Reporter::new(
                    1,
                    std::sync::Arc::new(super::super::CoreSink(core.clone())),
                )),
                cancel: Default::default(),
                timeout: std::time::Duration::from_secs(60),
            };
            let result = install(&ctx, &permit).await;
            assert_eq!(result.outcome.status, JobStatus::Failed, "no updates were requested");
            assert_eq!(result.followup.windows_only, windows_only);
        }
        crate::core::testing::cleanup(&core);
    }

    #[test]
    fn results_are_merged_and_judged() {
        let (updates, outcome) = summarize(
            vec![item("a", "installed"), item("b", "not_found")],
            &["choco-pkg".to_string()],
        );
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[2].update_id, "choco-pkg");
        assert_eq!(updates[2].result, "not_found");
        assert_eq!(outcome.status, JobStatus::Success);

        let (_, outcome) = summarize(vec![item("a", "installed"), item("b", "failed")], &[]);
        assert_eq!(outcome.status, JobStatus::Failed);
        assert_eq!(outcome.error.as_deref(), Some("1 of 2 updates failed to install"));
    }
}
