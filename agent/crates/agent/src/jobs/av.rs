//! `av_scan`, `av_update`, `av_threat_action`, and `av_enable` (Microsoft Defender).

use kajigger_common::protocol::{AvEnablePayload, AvScanPayload, AvThreatActionPayload, Section};

use super::output::Outcome;
use super::{JobCtx, JobResult};
use crate::safety::SystemChange;

pub async fn scan(ctx: &JobCtx) -> JobResult {
    let payload: AvScanPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cmd = match crate::defender::scan_command(&payload.scan_type, payload.path.as_deref()) {
        Ok(c) => c,
        Err(e) => return JobResult::failed(format!("{e:#}")),
    };
    JobResult::done(ctx.run_to_outcome(cmd).await).refresh(&[Section::Antivirus, Section::Threats])
}

pub async fn update(ctx: &JobCtx) -> JobResult {
    JobResult::done(ctx.run_to_outcome(crate::defender::update_command()).await).refresh(&[Section::Antivirus])
}

pub async fn threat_action(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: AvThreatActionPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cmd = match crate::defender::threat_action_command(permit, &payload.threat_key, &payload.action) {
        Ok(c) => c,
        Err(e) => return JobResult::failed(format!("{e:#}")),
    };
    JobResult::done(ctx.run_to_outcome(cmd).await).refresh(&[Section::Antivirus, Section::Threats])
}

/// Turns Defender protections back on and says, per protection, whether it took.
pub async fn enable(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: AvEnablePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if payload.features.is_empty() && !payload.all {
        return JobResult::failed("no protections were requested");
    }
    ctx.reporter.line("Checking Microsoft Defender...");
    let policy = ctx.core.policy().config.antivirus.clone();
    let report = match crate::defender::enable::run(permit, &payload, &policy).await {
        Ok(r) => r,
        Err(e) => return JobResult::failed(format!("{e:#}")).refresh(&[Section::Antivirus]),
    };
    for line in report.lines() {
        ctx.reporter.line(&line);
    }
    let outcome = match report.error() {
        Some(error) => Outcome::failed(error),
        None => Outcome::success(),
    };
    JobResult::done(outcome.with_result(report.result())).refresh(&[Section::Antivirus])
}
