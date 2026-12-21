//! Check-and-fix parts (protocol section 16.8): run `detect`, and `fix` then `detect` again when it says the device
//! is not compliant. A pass decides which runs are due ([`super::engine::ScriptJob`]); they run here, outside the
//! pass, at most two at a time, and the next pass takes their results.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kajigger_common::configs::{ItemState, ScriptSettings};

use super::engine::{ScriptJob, ScriptResult};
use crate::core::Core;
use crate::jobs::script::{file_bytes, interpreter_command, Language};
use crate::proc::RunAs;

/// How much of a run's output ends the detail.
pub const OUTPUT_TAIL_CHARS: usize = 400;
/// At most this many check-and-fix runs at a time per device.
pub const PARALLEL: usize = 2;

/// One script run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// `None` when it was stopped at the timeout.
    pub exit: Option<i32>,
    pub output: String,
    /// It could not start: why.
    pub error: Option<String>,
}

/// The last [`OUTPUT_TAIL_CHARS`] characters of the output, control characters removed.
pub fn tail(output: &str) -> String {
    let clean: String = output
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let n = clean.chars().count();
    clean.chars().skip(n.saturating_sub(OUTPUT_TAIL_CHARS)).collect()
}

fn with_output(message: &str, run: &Run) -> String {
    let t = tail(&run.output);
    match (message.is_empty(), t.is_empty()) {
        (_, true) => message.to_string(),
        (true, false) => t,
        (false, false) => format!("{message}: {t}"),
    }
}

fn broke(what: &str, run: &Run, timeout: u32) -> String {
    match (&run.error, run.exit) {
        (Some(e), _) => format!("the {what} script could not start: {e}"),
        (None, None) => format!("the {what} script timed out after {timeout} seconds"),
        (None, Some(code)) => with_output(&format!("the {what} script failed (exit {code})"), run),
    }
}

/// One check: the state, the detail, and whether a fix made the device compliant.
pub async fn check<F, Fut>(settings: &ScriptSettings, mut run: F) -> (ItemState, String, bool)
where
    F: FnMut(&'static str, String) -> Fut,
    Fut: Future<Output = Run>,
{
    let timeout = settings.timeout_seconds;
    let detect = run("detect", settings.detect.clone()).await;
    match (&detect.error, detect.exit) {
        (None, Some(0)) => return (ItemState::Applied, with_output("", &detect), false),
        (None, Some(1)) => {}
        _ => return (ItemState::Failed, broke("detection", &detect, timeout), false),
    }
    let Some(fix) = &settings.fix else {
        return (ItemState::Failed, with_output("not compliant", &detect), false);
    };
    let fixed = run("fix", fix.clone()).await;
    if fixed.error.is_some() || fixed.exit != Some(0) {
        return (ItemState::Failed, broke("fix", &fixed, timeout), false);
    }
    let verify = run("verify", settings.detect.clone()).await;
    match (&verify.error, verify.exit) {
        (None, Some(0)) => (ItemState::Applied, with_output("", &verify), true),
        (None, Some(_)) => (
            ItemState::Failed,
            with_output("still not compliant after the fix", &verify),
            false,
        ),
        _ => (ItemState::Failed, broke("detection", &verify, timeout), false),
    }
}

/// Runs a due check for real and returns its result.
pub async fn run_job(_permit: &crate::safety::SystemChange, core: Arc<Core>, job: ScriptJob) -> ScriptResult {
    let settings = job.settings.clone();
    let run_as = match job.session {
        Some(n) => RunAs::SessionUser(n),
        None => RunAs::Agent,
    };
    let sid = (!job.scope.is_empty()).then(|| job.scope.clone());
    let core2 = core.clone();
    let (state, detail, fixed) = check(&settings, |phase, script| {
        let core = core2.clone();
        let sid = sid.clone();
        let timeout = settings.timeout_seconds;
        async move { run_once(&core, &script, phase, run_as, sid.as_deref(), timeout).await }
    })
    .await;
    ScriptResult {
        item_id: job.item_id,
        revision: job.revision,
        scope: job.scope,
        account: job.account,
        session: job.session.unwrap_or(0),
        state,
        detail,
        fixed,
        at: time::OffsetDateTime::now_utc().unix_timestamp(),
    }
}

/// Deletes a script file when dropped.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run_once(core: &Core, script: &str, phase: &str, run_as: RunAs, sid: Option<&str>, timeout: u32) -> Run {
    let failed = |e: String| Run {
        exit: None,
        output: String::new(),
        error: Some(e),
    };
    let dir = core.paths.tmp_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return failed(format!("could not create the script directory: {e}"));
    }
    let path = dir.join(format!("check-{}.ps1", uuid::Uuid::new_v4().as_simple()));
    let bytes = match file_bytes(Language::PowerShell, script) {
        Ok(b) => b,
        Err(e) => return failed(e),
    };
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes));
    let temp = Temp(path);
    if let Err(e) = written {
        return failed(format!("could not write the script file: {e}"));
    }
    #[cfg(windows)]
    if let Some(sid) = sid {
        if let Err(e) = crate::platform::win::grant_file_to_sid(&temp.0, sid, false) {
            return failed(format!("could not share the script with the user: {e}"));
        }
    }
    #[cfg(not(windows))]
    let _ = sid;
    let mut cmd = match interpreter_command(Language::PowerShell, &temp.0).await {
        Ok(c) => c,
        Err(e) => return failed(e),
    };
    cmd.env = core.library.script_env();
    cmd.env.push(("ITKJ_CHECK_PHASE".into(), phase.into()));
    let cmd = cmd.merged().run_as(run_as);
    match crate::proc::capture(cmd, Duration::from_secs(u64::from(timeout)), 256 * 1024).await {
        Ok(c) => {
            let output = c.stdout_text();
            Run {
                exit: c.exit_code,
                output,
                error: None,
            }
        }
        Err(e) => failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(fix: bool) -> ScriptSettings {
        ScriptSettings {
            user: false,
            detect: "detect".into(),
            fix: fix.then(|| "fix".into()),
            daily: false,
            timeout_seconds: 300,
            skip_admins: false,
        }
    }

    fn exit(code: Option<i32>, output: &str) -> Run {
        Run {
            exit: code,
            output: output.into(),
            error: None,
        }
    }

    /// Answers each phase from a list and records the phases run.
    async fn scripted(s: &ScriptSettings, answers: Vec<Run>) -> ((ItemState, String, bool), Vec<&'static str>) {
        let answers = std::sync::Mutex::new(answers.into_iter());
        let phases = std::sync::Mutex::new(Vec::new());
        let result = check(s, |phase, _| {
            phases.lock().unwrap().push(phase);
            let next = answers.lock().unwrap().next().expect("an answer");
            async move { next }
        })
        .await;
        (result, phases.into_inner().unwrap())
    }

    #[tokio::test]
    async fn the_exit_codes_decide() {
        let ((s, d, f), p) = scripted(&settings(true), vec![exit(Some(0), "ok\r\n")]).await;
        assert_eq!((s, d.as_str(), f, p), (ItemState::Applied, "ok", false, vec!["detect"]));

        let ((s, d, _), _) = scripted(&settings(false), vec![exit(Some(1), "spooler on")]).await;
        assert_eq!((s, d.as_str()), (ItemState::Failed, "not compliant: spooler on"));

        let ((s, _, f), p) = scripted(
            &settings(true),
            vec![exit(Some(1), ""), exit(Some(0), ""), exit(Some(0), "")],
        )
        .await;
        assert_eq!((s, f, p), (ItemState::Applied, true, vec!["detect", "fix", "verify"]));

        let ((s, d, _), _) = scripted(&settings(true), vec![exit(Some(1), ""), exit(Some(3), "")]).await;
        assert_eq!((s, d.as_str()), (ItemState::Failed, "the fix script failed (exit 3)"));

        let ((s, d, _), _) = scripted(
            &settings(true),
            vec![exit(Some(1), ""), exit(Some(0), ""), exit(Some(1), "")],
        )
        .await;
        assert_eq!(
            (s, d.as_str()),
            (ItemState::Failed, "still not compliant after the fix")
        );

        let ((s, d, _), p) = scripted(&settings(true), vec![exit(Some(2), "")]).await;
        assert_eq!(
            (s, d.as_str(), p),
            (
                ItemState::Failed,
                "the detection script failed (exit 2)",
                vec!["detect"]
            )
        );

        let ((_, d, _), _) = scripted(&settings(true), vec![exit(None, "")]).await;
        assert_eq!(d, "the detection script timed out after 300 seconds");

        let no_start = Run {
            exit: None,
            output: String::new(),
            error: Some("access denied".into()),
        };
        let ((_, d, _), _) = scripted(&settings(true), vec![no_start]).await;
        assert_eq!(d, "the detection script could not start: access denied");
    }

    #[test]
    fn only_the_end_of_the_output_is_kept() {
        let long = format!("{}\u{1b}[31mEND", "x".repeat(1000));
        let t = tail(&long);
        assert_eq!(t.chars().count(), OUTPUT_TAIL_CHARS);
        assert!(t.ends_with("[31mEND") && !t.contains('\u{1b}'));
    }
}
