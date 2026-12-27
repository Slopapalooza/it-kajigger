//! Job execution (protocol section 3).
//!
//! Every job passes through [`gate`] first: unknown kinds fail at once and,
//! in safe mode, the kinds that change the system are refused. Handlers for
//! those kinds can only run with the [`SystemChange`] that the gate hands out.

pub mod av;
pub mod output;
pub mod patch;
pub mod script;
pub mod software;
pub mod system;
pub mod update_repair;

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;
use kajigger_common::protocol::{Job, JobStatus, RunAs, Section, JOB_KINDS, UNSUPPORTED_JOB_KIND};

use crate::core::{Core, CoreSink, ExitAction};
use crate::proc::{self, CancelFlag, Command, Ended};
use crate::safety::{JobPermit, SafeMode, SystemChange};
use output::{JobSink, Outcome, Reporter};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3600);
const MAX_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_CONCURRENT_JOBS: usize = 16;
/// How long a canceled or timed-out job gets to wind down on its own.
const WIND_DOWN: Duration = Duration::from_secs(15);

/// Jobs that are currently running, by id.
#[derive(Default)]
pub struct Registry {
    running: Mutex<HashMap<u64, CancelFlag>>,
}

impl Registry {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, CancelFlag>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registers a job. `Err` explains why it cannot start.
    pub fn register(&self, job_id: u64) -> Result<CancelFlag, &'static str> {
        let mut running = self.lock();
        if running.contains_key(&job_id) {
            return Err("duplicate");
        }
        if running.len() >= MAX_CONCURRENT_JOBS {
            return Err("too many jobs are already running");
        }
        let flag = CancelFlag::new();
        running.insert(job_id, flag.clone());
        Ok(flag)
    }

    /// Signals a running job to stop. Returns false when it is not running.
    pub fn cancel(&self, job_id: u64) -> bool {
        match self.lock().get(&job_id) {
            Some(flag) => {
                flag.cancel();
                true
            }
            None => false,
        }
    }

    pub fn cancel_all(&self) {
        for flag in self.lock().values() {
            flag.cancel();
        }
    }

    pub fn finish(&self, job_id: u64) {
        self.lock().remove(&job_id);
    }

    pub fn count(&self) -> usize {
        self.lock().len()
    }
}

/// What a handler returns besides the outcome.
#[derive(Debug, Default)]
pub struct Followup {
    /// Inventory sections to send after the final frame.
    pub refresh: Vec<Section>,
    /// The patch scan among them looks for Windows updates only.
    pub windows_only: bool,
    pub exit: Option<ExitAction>,
}

pub struct JobResult {
    pub outcome: Outcome,
    pub followup: Followup,
}

impl JobResult {
    pub fn done(outcome: Outcome) -> JobResult {
        JobResult {
            outcome,
            followup: Followup::default(),
        }
    }
    pub fn failed(error: impl Into<String>) -> JobResult {
        JobResult::done(Outcome::failed(error))
    }
    pub fn refresh(mut self, sections: &[Section]) -> JobResult {
        self.followup.refresh.extend_from_slice(sections);
        self
    }
}

/// Everything a handler needs.
pub struct JobCtx {
    pub job: Job,
    pub core: Arc<Core>,
    pub reporter: Arc<Reporter>,
    pub cancel: CancelFlag,
    pub timeout: Duration,
}

impl JobCtx {
    /// Parses the payload, turning a mismatch into the job's error.
    pub fn payload<T: serde::de::DeserializeOwned>(&self) -> Result<T, JobResult> {
        let value = if self.job.payload.is_null() {
            serde_json::json!({})
        } else {
            self.job.payload.clone()
        };
        serde_json::from_value(value).map_err(|e| JobResult::failed(format!("invalid payload: {}", payload_error(&e))))
    }

    /// Runs a process with the job's timeout and cancel flag, streaming its output.
    pub async fn run_process(&self, cmd: Command) -> std::io::Result<Ended> {
        let reporter = self.reporter.clone();
        let mut sink = move |stream: proc::Stream, bytes: &[u8]| reporter.push_bytes(stream, bytes);
        proc::run(cmd, self.timeout, &self.cancel, &mut sink).await
    }

    /// The proxy this device's policy sets for Chocolatey.
    pub fn choco_proxy(&self) -> Option<crate::choco_proxy::Proxy> {
        crate::choco_proxy::Proxy::of(&self.core.policy().config)
    }

    /// [`run_process`](Self::run_process), also keeping the last `keep` bytes of the output (stdout and stderr as
    /// they came, decoded leniently) for the handler to read afterwards.
    pub async fn run_process_kept(&self, cmd: Command, keep: usize) -> std::io::Result<(Ended, String)> {
        let reporter = self.reporter.clone();
        let mut kept: Vec<u8> = Vec::new();
        let mut sink = |stream: proc::Stream, bytes: &[u8]| {
            reporter.push_bytes(stream, bytes);
            kept.extend_from_slice(bytes);
            if kept.len() > keep.saturating_mul(2) {
                kept.drain(..kept.len() - keep);
            }
        };
        let ended = proc::run(cmd, self.timeout, &self.cancel, &mut sink).await?;
        let from = kept.len().saturating_sub(keep);
        Ok((ended, String::from_utf8_lossy(&kept[from..]).into_owned()))
    }

    /// Runs a process and converts the way it ended into an outcome.
    pub async fn run_to_outcome(&self, cmd: Command) -> Outcome {
        match self.run_process(cmd).await {
            Ok(ended) => Outcome::from_ended(ended),
            Err(e) => Outcome::failed(format!("could not start the process: {e}")),
        }
    }

    /// Which account a process for this job runs under. In safe mode
    /// everything runs as the user who started the agent.
    pub fn process_account(&self) -> proc::RunAs {
        if self.job.run_as == RunAs::User && !self.core.safe.is_enabled() {
            proc::RunAs::ActiveUser
        } else {
            proc::RunAs::Agent
        }
    }
}

/// What was wrong with a payload, without the value itself. serde quotes an offending string (`invalid type: string
/// "...", expected ...`), and a script variable sent with the wrong type may be a secret: the error is logged and
/// stored as the job's result. Field names and the expected types come from the agent's own definitions.
fn payload_error(e: &serde_json::Error) -> String {
    let text = e.to_string();
    let expected = text.split_once(", expected ").map(|(_, rest)| rest.to_string());
    if text.starts_with("missing field ") || text.starts_with("duplicate field ") || text.starts_with("unknown field ")
    {
        // `missing field `name``: no value in it, only the cut-off at the position suffix.
        return text.split(" at line ").next().unwrap_or(&text).to_string();
    }
    let what = if text.starts_with("invalid type") {
        "a value has the wrong type"
    } else if text.starts_with("unknown variant") {
        "a value is not one of the allowed choices"
    } else {
        "a value is not valid"
    };
    match expected {
        Some(expected) => format!("{what} (expected {})", expected.split(" at line ").next().unwrap_or("")),
        None => what.to_string(),
    }
}

/// The timeout a job runs with.
pub fn job_timeout(job: &Job) -> Duration {
    match job.timeout_seconds {
        Some(0) | None => DEFAULT_TIMEOUT,
        Some(secs) => Duration::from_secs(secs).min(MAX_TIMEOUT),
    }
}

/// The single entry check for every job.
pub fn gate(safe: SafeMode, job: &Job) -> Result<JobPermit, Outcome> {
    if !JOB_KINDS.contains(&job.kind.as_str()) {
        return Err(Outcome::failed(UNSUPPORTED_JOB_KIND));
    }
    if job.run_as == RunAs::Unknown {
        return Err(Outcome::failed("unsupported run_as value"));
    }
    safe.permit_job(&job.kind)
        .map_err(|refused| Outcome::failed(refused.to_string()))
}

fn need_permit(permit: &JobPermit) -> Result<&SystemChange, JobResult> {
    match permit {
        JobPermit::Change(p) => Ok(p),
        JobPermit::Unrestricted => Err(JobResult::failed(
            "internal error: this job kind needs a system-change permit",
        )),
    }
}

async fn execute(ctx: &JobCtx, permit: &JobPermit) -> JobResult {
    let run = async {
        Ok::<JobResult, JobResult>(match ctx.job.kind.as_str() {
            "script" => script::run_script(ctx).await,
            "software_install" => software::install(ctx, need_permit(permit)?).await,
            "software_uninstall" => software::uninstall(ctx, need_permit(permit)?).await,
            "software_upgrade" => software::upgrade(ctx, need_permit(permit)?).await,
            "software_replace" => software::replace(ctx, need_permit(permit)?).await,
            "patch_scan" => patch::scan(ctx).await,
            "patch_install" => patch::install(ctx, need_permit(permit)?).await,
            "av_scan" => av::scan(ctx).await,
            "av_update" => av::update(ctx).await,
            "av_threat_action" => av::threat_action(ctx, need_permit(permit)?).await,
            "av_enable" => av::enable(ctx, need_permit(permit)?).await,
            "inventory" => system::inventory(ctx).await,
            "reboot" => system::power(ctx, need_permit(permit)?, true).await,
            "shutdown" => system::power(ctx, need_permit(permit)?, false).await,
            "process_kill" => system::process_kill(ctx, need_permit(permit)?).await,
            "list_processes" => system::list_processes(ctx).await,
            "uninstall_agent" => system::uninstall_agent(ctx, need_permit(permit)?).await,
            "bitlocker_enable" => crate::bitlocker::enable::run(ctx, need_permit(permit)?).await,
            "bitlocker_resume" => crate::bitlocker::resume::run(ctx, need_permit(permit)?).await,
            "library_fetch" => crate::library::fetch_job(ctx, need_permit(permit)?).await,
            "update_repair" => update_repair::run(ctx, need_permit(permit)?).await,
            _ => JobResult::failed(UNSUPPORTED_JOB_KIND),
        })
    };
    match run.await {
        Ok(r) | Err(r) => r,
    }
}

/// Accepts a `job` message and runs it in its own task.
pub fn start(core: Arc<Core>, job: Job) {
    let sink: Arc<dyn JobSink> = Arc::new(CoreSink(core.clone()));
    tokio::spawn(run_job(core, job, sink));
}

/// Runs one job from the gate to the final frame.
pub async fn run_job(core: Arc<Core>, job: Job, sink: Arc<dyn JobSink>) {
    let job_id = job.job_id;
    let reporter = Arc::new(Reporter::new(job_id, sink));

    let permit = match gate(core.safe, &job) {
        Ok(p) => p,
        Err(outcome) => {
            log::warn!(target: "jobs", "job {job_id} ({}) refused: {}", job.kind, outcome.error.as_deref().unwrap_or(""));
            reporter.finish(outcome).await;
            return;
        }
    };
    let cancel = match core.jobs.register(job_id) {
        Ok(flag) => flag,
        Err("duplicate") => {
            log::warn!(target: "jobs", "job {job_id} is already running; the duplicate was ignored");
            return;
        }
        Err(reason) => {
            reporter.finish(Outcome::failed(reason)).await;
            return;
        }
    };

    log::info!(target: "jobs", "job {job_id} ({}) started", job.kind);
    reporter.started();
    let timeout = job_timeout(&job);
    let ctx = JobCtx {
        job,
        core: core.clone(),
        reporter: reporter.clone(),
        cancel: cancel.clone(),
        timeout,
    };

    let result = {
        let work = AssertUnwindSafe(execute(&ctx, &permit)).catch_unwind();
        tokio::pin!(work);
        let crashed = || JobResult::failed("the job crashed inside the agent");
        let start = tokio::time::Instant::now();
        let mut ticker = tokio::time::interval_at(start + output::FRAME_INTERVAL, output::FRAME_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Process-based handlers stop themselves at `timeout`; this later
        // deadline catches handlers that are not waiting on a process.
        let hard_deadline = tokio::time::sleep(timeout + WIND_DOWN);
        tokio::pin!(hard_deadline);
        loop {
            tokio::select! {
                r = &mut work => break r.unwrap_or_else(|_| crashed()),
                _ = ticker.tick() => reporter.flush_running(),
                _ = cancel.canceled() => {
                    // Give the handler a moment to notice and report its output.
                    break match tokio::time::timeout(WIND_DOWN, &mut work).await {
                        Ok(r) => {
                            let mut r = r.unwrap_or_else(|_| crashed());
                            r.outcome.status = JobStatus::Canceled;
                            r.outcome.error = Some("canceled".to_string());
                            r.followup.exit = None;
                            r
                        }
                        Err(_) => JobResult::done(Outcome::from_ended(Ended::Canceled)),
                    };
                }
                _ = &mut hard_deadline => break JobResult::done(Outcome::from_ended(Ended::TimedOut)),
            }
        }
        // Dropping `work` here stops any process it still owns.
    };

    log::info!(
        target: "jobs",
        "job {job_id} ({}) finished: {:?}{}",
        ctx.job.kind,
        result.outcome.status,
        result.outcome.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default()
    );
    reporter.finish(result.outcome).await;
    core.jobs.finish(job_id);

    if !result.followup.refresh.is_empty() {
        core.send_inventory_with(&result.followup.refresh, !result.followup.windows_only)
            .await;
    }
    if let Some(action) = result.followup.exit {
        // Let the final frame reach the server before the agent goes away.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while core.is_connected() && !core.outbox.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        core.request_exit(action);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;
    use kajigger_common::protocol::{JobUpdate, SAFE_MODE_REFUSAL, SAFE_MODE_REFUSED_KINDS};
    use output::RecordingSink;
    use serde_json::json;

    /// A value sent with the wrong type may be a secret (a script variable); the error names the problem only.
    #[test]
    fn payload_errors_never_repeat_the_value() {
        use kajigger_common::protocol::{BitlockerEnablePayload, ScriptPayload};
        let error = |v: serde_json::Value| -> String {
            let e = serde_json::from_value::<ScriptPayload>(v).expect_err("invalid");
            payload_error(&e)
        };
        let text = error(json!({ "language": "powershell", "content": "x", "variables": { "PIN": 48151623 } }));
        assert!(!text.contains("48151623"), "{text}");
        assert!(text.starts_with("a value has the wrong type (expected"), "{text}");
        let e = serde_json::from_value::<BitlockerEnablePayload>(
            json!({ "mount_point": "C:", "used_space_only": "hunter2" }),
        )
        .expect_err("invalid");
        let text = payload_error(&e);
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(text, "a value has the wrong type (expected a boolean)");
        let e = serde_json::from_value::<BitlockerEnablePayload>(json!({})).expect_err("missing");
        assert_eq!(payload_error(&e), "missing field `mount_point`");
    }

    fn job(id: u64, kind: &str, payload: serde_json::Value) -> Job {
        Job {
            job_id: id,
            kind: kind.into(),
            name: String::new(),
            run_as: RunAs::System,
            timeout_seconds: Some(60),
            payload,
        }
    }

    async fn run(core: &Arc<Core>, job: Job) -> Vec<JobUpdate> {
        let sink = Arc::new(RecordingSink::default());
        run_job(core.clone(), job, sink.clone()).await;
        sink.frames()
    }

    #[test]
    fn timeouts_have_a_default_and_a_ceiling() {
        let mut j = job(1, "script", json!({}));
        j.timeout_seconds = None;
        assert_eq!(job_timeout(&j), DEFAULT_TIMEOUT);
        j.timeout_seconds = Some(0);
        assert_eq!(job_timeout(&j), DEFAULT_TIMEOUT);
        j.timeout_seconds = Some(900);
        assert_eq!(job_timeout(&j), Duration::from_secs(900));
        j.timeout_seconds = Some(u64::MAX);
        assert_eq!(job_timeout(&j), MAX_TIMEOUT);
    }

    #[test]
    fn registry_tracks_and_cancels() {
        let r = Registry::default();
        let flag = r.register(1).expect("first");
        assert_eq!(r.register(1).expect_err("dup"), "duplicate");
        assert!(!flag.is_canceled());
        assert!(r.cancel(1));
        assert!(flag.is_canceled());
        assert!(!r.cancel(2));
        r.finish(1);
        assert_eq!(r.count(), 0);
        for id in 0..MAX_CONCURRENT_JOBS as u64 {
            r.register(id).expect("room");
        }
        assert!(r.register(999).is_err());
    }

    #[tokio::test]
    async fn safe_mode_refuses_every_protected_kind_with_one_final_frame() {
        let core = testing::core(true);
        for (i, kind) in SAFE_MODE_REFUSED_KINDS.iter().enumerate() {
            // Payloads that would be valid and destructive outside safe mode.
            let payload = match *kind {
                "software_install" | "software_uninstall" => json!({"package": "git"}),
                "software_upgrade" => json!({"all": true}),
                "software_replace" => {
                    json!({"package": "7zip", "remove": [{"name": "7-Zip 19.00 (x64 edition)", "version": "19.00.00.0"}]})
                }
                "patch_install" => {
                    json!({"update_ids": ["0f8fad5b-d9cb-469f-a165-70867728950e"], "reboot": {"mode": "force"}})
                }
                "av_threat_action" => {
                    json!({"threat_key": "1:{0f8fad5b-d9cb-469f-a165-70867728950e}", "action": "remove"})
                }
                "av_enable" => json!({"all": true}),
                "reboot" | "shutdown" => json!({"delay_seconds": 0}),
                "process_kill" => json!({"pid": 4}),
                "update_repair" => json!({"repair": "reset_update_files"}),
                _ => json!({}),
            };
            let frames = run(&core, job(i as u64 + 1, kind, payload)).await;
            assert_eq!(frames.len(), 1, "{kind}: no running frame for a refused job");
            let f = &frames[0];
            assert!(f.is_final, "{kind}");
            assert_eq!(f.status, JobStatus::Failed, "{kind}");
            assert_eq!(f.error.as_deref(), Some(SAFE_MODE_REFUSAL), "{kind}");
        }
        assert_eq!(core.jobs.count(), 0);
        assert_eq!(*core.exit_action.lock().expect("lock"), ExitAction::None);
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn unknown_kinds_and_accounts_fail_immediately() {
        let core = testing::core(true);
        let frames = run(&core, job(1, "format_disk", json!({}))).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].error.as_deref(), Some("unsupported job kind"));
        assert!(frames[0].is_final);

        let mut j = job(2, "script", json!({"language": "cmd", "content": "ver"}));
        j.run_as = RunAs::Unknown;
        let frames = run(&core, j).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].status, JobStatus::Failed);
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn gate_grants_permits_only_outside_safe_mode() {
        for kind in SAFE_MODE_REFUSED_KINDS {
            assert!(matches!(
                gate(SafeMode::new(false), &job(1, kind, json!({}))),
                Ok(JobPermit::Change(_))
            ));
            assert!(gate(SafeMode::new(true), &job(1, kind, json!({}))).is_err());
        }
        for kind in [
            "script",
            "patch_scan",
            "av_scan",
            "av_update",
            "inventory",
            "list_processes",
        ] {
            assert!(matches!(
                gate(SafeMode::new(true), &job(1, kind, json!({}))),
                Ok(JobPermit::Unrestricted)
            ));
        }
    }

    #[tokio::test]
    async fn invalid_payload_fails_the_job() {
        let core = testing::core(true);
        let frames = run(&core, job(1, "script", json!({"language": 5}))).await;
        let last = frames.last().expect("final");
        assert!(last.is_final);
        assert_eq!(last.status, JobStatus::Failed);
        assert!(last.error.as_deref().unwrap_or_default().starts_with("invalid payload"));
        testing::cleanup(&core);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_script_job_streams_output_and_finishes() {
        let core = testing::core(true);
        let frames = run(
            &core,
            job(
                5,
                "script",
                json!({"language": "cmd", "content": "@echo hello from job& exit /b 0"}),
            ),
        )
        .await;
        assert!(frames.len() >= 2);
        assert_eq!(frames[0].status, JobStatus::Running);
        assert_eq!(frames[0].output, "");
        let last = frames.last().expect("final");
        assert!(last.is_final);
        assert_eq!(last.status, JobStatus::Success);
        assert_eq!(last.exit_code, Some(0));
        let all: String = frames.iter().map(|f| f.output.as_str()).collect();
        assert!(all.contains("hello from job"), "{all}");
        assert_eq!(frames.iter().filter(|f| f.is_final).count(), 1);
        assert_eq!(core.jobs.count(), 0);
        testing::cleanup(&core);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_failing_script_reports_its_exit_code() {
        let core = testing::core(true);
        let frames = run(
            &core,
            job(6, "script", json!({"language": "cmd", "content": "@exit /b 7"})),
        )
        .await;
        let last = frames.last().expect("final");
        assert_eq!((last.status, last.exit_code), (JobStatus::Failed, Some(7)));
        testing::cleanup(&core);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn timeout_and_cancel_end_the_job_with_the_right_status() {
        let core = testing::core(true);
        let mut slow = job(
            7,
            "script",
            json!({"language": "cmd", "content": "@ping -n 60 127.0.0.1 >nul"}),
        );
        slow.timeout_seconds = Some(1);
        let frames = run(&core, slow).await;
        let last = frames.last().expect("final");
        assert_eq!(last.status, JobStatus::Timeout);
        // The result says that what the job did before it was stopped may stand.
        assert_eq!(last.error.as_deref(), Some(output::TIMED_OUT));

        let sink = Arc::new(RecordingSink::default());
        let task = tokio::spawn(run_job(
            core.clone(),
            job(
                8,
                "script",
                json!({"language": "cmd", "content": "@ping -n 60 127.0.0.1 >nul"}),
            ),
            sink.clone(),
        ));
        for _ in 0..100 {
            if core.jobs.count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(core.jobs.cancel(8));
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("job ends")
            .expect("join");
        let frames = sink.frames();
        let last = frames.last().expect("final");
        assert!(last.is_final);
        assert_eq!(last.status, JobStatus::Canceled);
        testing::cleanup(&core);
    }
}
