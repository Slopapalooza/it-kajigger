//! Starting and stopping the agent: configuration, persisted lockdown,
//! supervised background tasks.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use futures_util::FutureExt;
use kajigger_common::paths::Paths;
use kajigger_common::protocol::{Event, EventKind, IsolationEventData, IsolationSource, Severity};
use serde_json::json;
use tokio::sync::Notify;

use crate::config::{AgentConfig, Secret, ServerUrl};
use crate::core::{Core, ExitAction, RunMode};
use crate::lockdown::{self, StartupOutcome};
use crate::proc::CancelFlag;
use crate::safety::SafeMode;

pub struct RunOptions {
    pub paths: Paths,
    pub safe: bool,
    pub mode: RunMode,
    /// Server URL from the command line (`run --server`).
    pub server: Option<String>,
    /// Enrollment token from the command line (`run --token`).
    pub token: Option<String>,
    /// Deployment ID from the command line (`run --deploy`).
    pub deploy: Option<String>,
    /// Signaled by the service control handler when a user session appears.
    pub session_changed: Arc<Notify>,
}

/// Combines what is stored with what was given on the command line. A stored
/// device key is kept only while the server stays the same. A deployment ID or
/// token given replaces the stored one of either kind.
pub fn resolve_config(
    stored: Option<AgentConfig>,
    server: Option<&str>,
    token: Option<&str>,
    deploy: Option<&str>,
) -> Result<AgentConfig> {
    let token = token.map(str::trim).filter(|t| !t.is_empty()).map(Secret::new);
    let deploy = match deploy.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => Some(
            kajigger_common::protocol::parse_deploy_id(d)
                .ok_or_else(|| anyhow::anyhow!("--deploy needs a deployment ID (a GUID)"))?,
        ),
        None => None,
    };
    let mut config = match (stored, server) {
        (Some(existing), Some(server)) => {
            let server = ServerUrl::parse(server)?;
            if existing.server == server {
                existing
            } else {
                AgentConfig::new(server, None)
            }
        }
        (Some(existing), None) => existing,
        (None, Some(server)) => AgentConfig::new(ServerUrl::parse(server)?, None),
        (None, None) => bail!("the agent is not configured: give --server and --deploy"),
    };
    if let Some(id) = deploy {
        config.deploy_id = Some(id);
        config.enrollment_token = None;
    } else if let Some(token) = token {
        config.enrollment_token = Some(token);
        config.deploy_id = None;
    }
    Ok(config)
}

/// Runs a task forever: if it returns or panics while the agent is still
/// running, it is logged and started again. A panic in one part of the agent
/// never ends the process.
fn supervise<F, Fut>(name: &'static str, core: &Arc<Core>, task: F) -> tokio::task::JoinHandle<()>
where
    F: Fn(Arc<Core>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let core = core.clone();
    tokio::spawn(async move {
        loop {
            let result = AssertUnwindSafe(task(core.clone())).catch_unwind().await;
            if core.stop.is_canceled() {
                return;
            }
            match result {
                Ok(()) => log::warn!(target: "runtime", "the {name} task ended unexpectedly; restarting it"),
                Err(_) => log::error!(target: "runtime", "the {name} task panicked; restarting it"),
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = core.stop.canceled() => return,
            }
        }
    })
}

#[cfg(windows)]
fn firewall(paths: &Paths) -> Box<dyn lockdown::Firewall> {
    Box::new(lockdown::firewall::WindowsFirewall::new(
        tokio::runtime::Handle::current(),
        paths.tmp_dir(),
    ))
}

#[cfg(not(windows))]
fn firewall(_paths: &Paths) -> Box<dyn lockdown::Firewall> {
    use crate::lockdown::{ProfileState, RuleSet};
    use crate::safety::SystemChange;
    struct Unsupported;
    impl lockdown::Firewall for Unsupported {
        fn read_profiles(&self) -> Result<Vec<ProfileState>, String> {
            Err(crate::platform::UNSUPPORTED.to_string())
        }
        fn apply_rules(&self, _: &SystemChange, _: &RuleSet) -> Result<(), String> {
            Err(crate::platform::UNSUPPORTED.to_string())
        }
        fn block_all(&self, _: &SystemChange) -> Result<(), String> {
            Err(crate::platform::UNSUPPORTED.to_string())
        }
        fn restore_profiles(&self, _: &SystemChange, _: &[ProfileState]) -> Result<(), String> {
            Err(crate::platform::UNSUPPORTED.to_string())
        }
        fn remove_rules(&self, _: &SystemChange) -> Result<(), String> {
            Err(crate::platform::UNSUPPORTED.to_string())
        }
    }
    Box::new(Unsupported)
}

/// The lockdown manager for this machine's real firewall.
pub fn lockdown_manager(paths: &Paths) -> lockdown::Manager {
    lockdown::Manager::new(
        firewall(paths),
        Box::new(lockdown::SystemResolver),
        Box::new(lockdown::TcpProbe),
        paths.lockdown_backup_file(),
        paths.lockdown_state_file(),
    )
}

/// Applies persisted isolation again (or undoes an interrupted attempt)
/// before the agent connects.
async fn restore_lockdown(core: &Arc<Core>) {
    let state = core.lockdown.state();
    let interrupted = !state.isolated && core.paths.lockdown_backup_file().exists();
    if !state.isolated && !interrupted {
        return;
    }
    let Ok(permit) = core.safe.authorize("lockdown at startup") else {
        log::warn!(target: "lockdown", "lockdown state exists on disk but the agent is in safe mode; the firewall is left alone");
        return;
    };
    let manager = core.lockdown.clone();
    let request = core.lockdown_request(&state.reason);
    let outcome = tokio::task::spawn_blocking(move || manager.startup(&permit, &request)).await;
    let event = |severity, message: String, isolated, source, reason: &str| {
        core.emit_event(Event::isolation_changed(
            severity,
            message,
            &IsolationEventData {
                isolated,
                source,
                reason: reason.to_string(),
            },
        ));
    };
    match outcome {
        Ok(StartupOutcome::NotIsolated) => {}
        Ok(StartupOutcome::Reapplied) => {
            log::warn!(target: "lockdown", "isolation was applied again at startup");
            // Allow-list entries the agent left out explain an address that cannot be reached while isolated.
            let mut message = "Device isolation re-applied at startup".to_string();
            if let Some(note) = core.lockdown.ignored_entries() {
                message.push_str(". ");
                message.push_str(&note);
            }
            event(
                Severity::Warning,
                message,
                true,
                IsolationSource::Startup,
                &state.reason,
            );
        }
        // The firewall was already released when the agent stopped; this start only finished the bookkeeping.
        // Reported as a release (source `startup`, not `rollback`), which is what the server should record.
        Ok(StartupOutcome::Recovered) if core.lockdown.startup_finished_release() => {
            log::warn!(target: "lockdown", "a release that was interrupted was finished at startup");
            event(
                Severity::Warning,
                "An interrupted release of device isolation was finished at startup".to_string(),
                false,
                IsolationSource::Startup,
                "the agent stopped while releasing isolation",
            );
        }
        Ok(StartupOutcome::Recovered) => {
            log::error!(target: "lockdown", "an interrupted lockdown attempt was undone at startup");
            event(
                Severity::Error,
                "An interrupted lockdown attempt was undone at startup".to_string(),
                false,
                IsolationSource::Rollback,
                "the agent stopped while applying lockdown",
            );
        }
        Ok(StartupOutcome::Failed(e)) => {
            log::error!(target: "lockdown", "lockdown at startup failed: {e}");
            event(
                Severity::Error,
                format!("Lockdown could not be re-applied at startup: {e}"),
                core.isolation_actual(),
                IsolationSource::Startup,
                &state.reason,
            );
        }
        Err(e) => log::error!(target: "lockdown", "the startup lockdown task failed: {e}"),
    }
}

/// Reports `agent_updated` once when a different version starts.
fn note_version(core: &Core) {
    let current = kajigger_common::AGENT_VERSION;
    let previous = core.with_state(|s| std::mem::replace(&mut s.last_version, current.to_string()));
    if !previous.is_empty() && previous != current {
        core.emit_event(Event::other(
            EventKind::AgentUpdated,
            Severity::Success,
            format!("Agent updated from {previous} to {current}"),
            json!({ "from": previous, "to": current }),
        ));
    }
    crate::selfupdate::settle_pending(core);
    // The previous binaries stay until this version has run for a few minutes and has reached the
    // server: until then the restart helper may still need them to roll back.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        while !crate::selfupdate::is_confirmed() {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        crate::selfupdate::remove_leftovers();
    });
}

/// Runs the agent until `stop` fires. Returns what the process should do next.
pub async fn run(options: RunOptions, stop: CancelFlag) -> Result<ExitAction> {
    Core::prepare_directories(&options.paths)?;
    if options.mode == RunMode::Service && crate::platform::is_system() {
        crate::systemp::install(&options.paths);
    }
    let stored = AgentConfig::load(&options.paths)?;
    let config = resolve_config(
        stored,
        options.server.as_deref(),
        options.token.as_deref(),
        options.deploy.as_deref(),
    )?;
    config
        .save(&options.paths)
        .context("could not save the configuration")?;

    let safe = SafeMode::new(options.safe);
    let manager = lockdown_manager(&options.paths);
    let core = Core::new(
        options.paths.clone(),
        safe,
        options.mode,
        config.clone(),
        manager,
        crate::core::Machine::system(),
        stop,
    )?;

    log::info!(
        target: "runtime",
        "ITKJ Endpoint Agent {} starting ({}{}), server {}, data in {}",
        kajigger_common::AGENT_VERSION,
        if options.mode == RunMode::Service { "service" } else { "foreground" },
        if options.safe { ", safe mode" } else { "" },
        config.server.as_str(),
        options.paths.data_dir.display(),
    );
    if options.safe {
        log::warn!(target: "runtime", "safe mode: no software, firewall, Defender, service, remote access, or power changes will be made");
    }

    note_version(&core);
    tokio::spawn(crate::selfupdate::ensure_tray_matches(core.clone()));
    restore_lockdown(&core).await;
    core.write_tray_status();
    core.update_runtime_status(|_| {});

    let mut tasks = vec![
        supervise("session", &core, crate::session::run),
        supervise("spool", &core, crate::spool::run),
        supervise("threat poller", &core, crate::tasks::threat_poller),
        supervise("condition monitor", &core, crate::tasks::condition_monitor),
        supervise("lockdown refresh", &core, crate::tasks::lockdown_refresh),
        supervise("Defender policy", &core, crate::tasks::antivirus_policy),
        supervise("antivirus question", &core, crate::tasks::antivirus_again),
        supervise("remote access", &core, crate::remote::upkeep_task),
        supervise("remote access messages", &core, crate::remote::message_task),
        supervise("JIT admin module", &core, crate::jit::upkeep_task),
        supervise("JIT relay", &core, crate::jit::relay_task),
        supervise("JIT relay sender", &core, crate::jit::up_task),
        supervise("file library", &core, crate::library::upkeep_task),
        supervise("configurations", &core, crate::configs::upkeep_task),
        supervise("configuration restarts", &core, crate::configs::restart_task),
        supervise("configuration firewall rules", &core, crate::configs::firewall_watch_task),
        supervise("SNMP relay", &core, crate::snmp_relay::run),
        supervise("BitLocker progress", &core, crate::bitlocker::progress_task),
        supervise("desktop previews", &core, crate::desktop_preview::run),
        supervise("tray link", &core, crate::traylink::run),
        supervise("nightly disk space scan", &core, crate::disk_scan::run),
    ];
    if options.mode == RunMode::Service {
        tasks.push(supervise("tray launcher", &core, crate::tasks::tray_launcher));
        let forward = core.clone();
        let events = options.session_changed.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = events.notified() => forward.session_changed.notify_waiters(),
                    _ = forward.stop.canceled() => return,
                }
            }
        }));
    }

    core.stop.canceled().await;
    log::info!(target: "runtime", "stopping");

    // Running jobs are canceled; their final frames go to the outbox and are
    // delivered on the next start if they cannot be sent now.
    core.jobs.cancel_all();
    // Nothing would end an armed remote session's time limit once the agent is gone.
    let _ = tokio::time::timeout(crate::remote::SHUTDOWN_BUDGET, core.remote.manager.shutdown()).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while core.jobs.count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    core.set_connected(false);
    let action = *core.exit_action.lock().unwrap_or_else(|e| e.into_inner());
    log::info!(target: "runtime", "stopped");
    log::logger().flush();
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(server: &str) -> AgentConfig {
        let mut c = AgentConfig::new(ServerUrl::parse(server).expect("url"), Some(Secret::new("kje_old")));
        c.device_id = Some(7);
        c.device_key = Some(Secret::new("kjd_7_key"));
        c
    }

    #[test]
    fn command_line_and_stored_configuration_are_merged() {
        // Same server: the device key is kept, a new token replaces the old one.
        let c = resolve_config(
            Some(stored("http://localhost:8080")),
            Some("http://localhost:8080/"),
            Some("kje_new"),
            None,
        )
        .expect("same");
        assert!(c.device_key.is_some());
        assert_eq!(c.enrollment_token.as_ref().map(Secret::expose), Some("kje_new"));

        // Different server: the old key must not be sent there.
        let c = resolve_config(
            Some(stored("http://localhost:8080")),
            Some("https://other.example.com"),
            Some("kje_new"),
            None,
        )
        .expect("other");
        assert!(c.device_key.is_none());
        assert_eq!(c.device_id, None);
        assert_eq!(c.server.as_str(), "https://other.example.com");

        // Nothing on the command line: use what is stored.
        let c = resolve_config(Some(stored("http://localhost:8080")), None, None, None).expect("stored");
        assert!(c.device_key.is_some());
        assert_eq!(c.enrollment_token.as_ref().map(Secret::expose), Some("kje_old"));

        // Fresh start.
        let c = resolve_config(None, Some("http://localhost:8080"), Some(" kje_x "), None).expect("fresh");
        assert_eq!(c.enrollment_token.as_ref().map(Secret::expose), Some("kje_x"));
        assert!(resolve_config(None, None, Some("kje_x"), None).is_err());
        assert!(resolve_config(None, Some("not a url"), None, None).is_err());

        // A deployment ID replaces a stored token; the device key stays.
        let c = resolve_config(
            Some(stored("http://localhost:8080")),
            None,
            None,
            Some("{0B6F2C1E-8D1A-4F43-9D0E-2A7C5B9E4F10}"),
        )
        .expect("deploy");
        assert!(c.device_key.is_some() && c.enrollment_token.is_none());
        assert_eq!(c.deploy_id.as_deref(), Some("0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10"));
        assert!(resolve_config(None, Some("http://localhost:8080"), None, Some("kje_x")).is_err());
    }

    /// The whole agent against a server that is not there: it must come up,
    /// write its files, and stop promptly when asked.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn starts_and_stops_cleanly_without_a_server() {
        let paths = Paths::new(
            std::env::temp_dir().join(format!("kajigger-runtime-test-{}", uuid::Uuid::new_v4().as_simple())),
        );
        let stop = CancelFlag::new();
        let options = RunOptions {
            paths: paths.clone(),
            safe: true,
            mode: RunMode::Foreground,
            server: Some("http://127.0.0.1:9".to_string()),
            token: Some("kje_test_token".to_string()),
            deploy: None,
            session_changed: Arc::new(Notify::new()),
        };
        let handle = tokio::spawn(run(options, stop.clone()));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!handle.is_finished(), "the agent keeps running while it cannot enroll");
        stop.cancel();
        let action = tokio::time::timeout(Duration::from_secs(60), handle)
            .await
            .expect("stops in time")
            .expect("join")
            .expect("run");
        assert_eq!(action, ExitAction::None);

        assert!(
            paths.status_file().exists(),
            "the tray status file is written at startup"
        );
        assert!(paths.runtime_status_file().exists());
        let config = std::fs::read_to_string(paths.config_file()).expect("config");
        assert!(config.contains("http://127.0.0.1:9"));
        assert!(!config.contains("kje_test_token"), "the token is stored sealed");
        assert!(!paths.lockdown_backup_file().exists() && !paths.lockdown_state_file().exists());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[tokio::test]
    async fn a_panicking_task_is_restarted_and_does_not_end_the_agent() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static RUNS: AtomicU32 = AtomicU32::new(0);
        let core = crate::core::testing::core(true);
        tokio::time::pause();
        let handle = supervise("test", &core, |_core| async {
            if RUNS.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("first run fails");
            }
            // Second run: stay alive.
            std::future::pending::<()>().await;
        });
        for _ in 0..50 {
            if RUNS.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(RUNS.load(Ordering::SeqCst), 2, "the task ran again after its panic");
        assert!(!handle.is_finished());
        core.stop.cancel();
        handle.abort();
        crate::core::testing::cleanup(&core);
    }
}
