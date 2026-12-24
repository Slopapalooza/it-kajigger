//! Windows service integration: the entry point the service manager calls,
//! and the helper that restarts the service after a self-update.

#[cfg(not(windows))]
use anyhow::Result;

#[cfg(not(windows))]
pub fn run_dispatcher() -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(not(windows))]
pub fn restart_after_update() -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(not(windows))]
pub fn recover_update() -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(windows)]
pub use imp::{recover_update, restart_after_update, run_dispatcher};

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context, Result};
    use kajigger_common::paths::{Paths, SERVICE_NAME};
    use tokio::sync::Notify;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
        SessionChangeReason,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use crate::core::{ExitAction, RunMode};
    use crate::proc::CancelFlag;
    use crate::runtime::{self, RunOptions};

    define_windows_service!(ffi_service_main, service_main);

    /// Called for `itkj-agent service`. Blocks until the service stops.
    pub fn run_dispatcher() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("could not connect to the service manager (this command is only for the Windows service manager)")
    }

    fn service_main(_arguments: Vec<OsString>) {
        // Started by the old service after an update from a version installed under the old names:
        // hand over to the helper that moves the installation, unless that has already failed
        // repeatedly, in which case the agent keeps working where it is.
        if crate::legacy::in_legacy_install() && crate::legacy::should_migrate() {
            if let Err(e) = hand_over_to_migration() {
                eprintln!("could not hand over to the migration helper: {e:#}");
            }
            return;
        }
        let paths = crate::legacy::active_paths();
        crate::logging::init(Some(&paths.log_file()), false);
        crate::install::refresh_apps_entry();
        if let Err(e) = run_service(paths) {
            log::error!(target: "service", "the service failed: {e:#}");
        }
        log::logger().flush();
    }

    fn status(state: ServiceState, accept: ServiceControlAccept, exit_code: u32, wait_hint: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        }
    }

    /// Runs as a service that does nothing but wait to be stopped by the migration helper it starts.
    /// If the helper never stops it, the service ends with an error so that the service manager
    /// starts it again (and the next attempt is counted).
    fn hand_over_to_migration() -> Result<()> {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let handler = move |control| -> ServiceControlHandlerResult {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    let _ = stop_tx.send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = service_control_handler::register(crate::legacy::active_service_name(), handler)
            .context("could not register the control handler")?;
        let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
        status_handle.set_service_status(status(ServiceState::Running, accept, 0, Duration::ZERO))?;

        let launched = crate::legacy::launch_migration();
        let stopped = launched.is_ok() && stop_rx.recv_timeout(Duration::from_secs(600)).is_ok();
        let exit_code = if stopped { 0 } else { 1 };
        status_handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
            Duration::ZERO,
        ))?;
        launched
    }

    /// How long the agent may take to stop, as Windows is told: running jobs, an open remote session, and the frames
    /// still to send get their time (`runtime::run`), then the async runtime gets 10 seconds.
    const STOP_HINT: Duration = Duration::from_secs(60);

    /// The status of a service that is stopping. `checkpoint` grows from one report to the next, which tells Windows that
    /// the stop goes on.
    fn stopping(checkpoint: u32) -> ServiceStatus {
        ServiceStatus {
            checkpoint,
            ..status(ServiceState::StopPending, ServiceControlAccept::empty(), 0, STOP_HINT)
        }
    }

    fn run_service(paths: Paths) -> Result<()> {
        let stop = CancelFlag::new();
        let session_changed = Arc::new(Notify::new());

        let handler_stop = stop.clone();
        let handler_sessions = session_changed.clone();
        let handle: Arc<OnceLock<ServiceStatusHandle>> = Arc::default();
        let handler_handle = handle.clone();
        let handler = move |control| -> ServiceControlHandlerResult {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    // Said at once: stopping takes the agent some seconds, and a service that still runs after it was
                    // told to stop counts as one that did not (`Stop-Service` fails).
                    if let Some(handle) = handler_handle.get() {
                        let _ = handle.set_service_status(stopping(1));
                    }
                    handler_stop.cancel();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(change) => {
                    if matches!(
                        change.reason,
                        SessionChangeReason::SessionLogon
                            | SessionChangeReason::ConsoleConnect
                            | SessionChangeReason::RemoteConnect
                    ) {
                        handler_sessions.notify_one();
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = service_control_handler::register(SERVICE_NAME, handler)
            .context("could not register the control handler")?;
        let _ = handle.set(status_handle);
        let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::SESSION_CHANGE;
        status_handle.set_service_status(status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            0,
            Duration::from_secs(30),
        ))?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("could not start the async runtime")?;
        status_handle.set_service_status(status(ServiceState::Running, accept, 0, Duration::ZERO))?;

        let options = RunOptions {
            paths,
            safe: false,
            mode: RunMode::Service,
            server: None,
            token: None,
            deploy: None,
            session_changed,
        };
        let result = runtime.block_on(runtime::run(options, stop));

        let _ = status_handle.set_service_status(stopping(2));
        let exit_code = match &result {
            Ok(action) => {
                after_stop(*action);
                0
            }
            Err(e) => {
                log::error!(target: "service", "{e:#}");
                // A nonzero exit code makes the service manager apply the
                // recovery actions (restart after one minute).
                1
            }
        };
        runtime.shutdown_timeout(Duration::from_secs(10));
        status_handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
            Duration::ZERO,
        ))?;
        result.map(|_| ())
    }

    /// Starts the helper that continues after this process has exited.
    fn after_stop(action: ExitAction) {
        let outcome = match action {
            ExitAction::None => return,
            // The helper runs from the previous binary (`<agent>.old`), which is known to work. The
            // new one may be too broken to run at all, and then nothing could put the old one back.
            ExitAction::RestartForUpdate => std::env::current_exe().map_err(anyhow::Error::from).and_then(|exe| {
                let old = crate::selfupdate::with_suffix(&exe, ".old");
                let helper = if old.is_file() { old } else { exe };
                crate::proc::spawn_detached(&helper, &["restart-service"]).map_err(anyhow::Error::from)
            }),
            ExitAction::Uninstall => crate::install::launch_self_uninstall(),
        };
        if let Err(e) = outcome {
            log::error!(target: "service", "could not start the follow-up helper: {e:#}");
        }
    }

    fn wait_for_state(
        service: &windows_service::service::Service,
        wanted: ServiceState,
        limit: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + limit;
        loop {
            let state = service
                .query_status()
                .context("could not query the service")?
                .current_state;
            if state == wanted {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(anyhow!("the service did not reach the expected state in time"));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// How long an updated agent has to reach the server before the previous version is restored.
    const CONFIRM_LIMIT: Duration = Duration::from_secs(300);
    /// The same after a restart of the machine, when the network can take longer to come up. Short
    /// enough for the outcome to reach the server before it gives up on the update (20 minutes).
    const CONFIRM_LIMIT_AFTER_BOOT: Duration = Duration::from_secs(600);

    /// Starts the service and waits until it has proved itself. `confirm` names the version that
    /// must also reach the server (see `selfupdate::confirm_running`): an agent that runs but can
    /// no longer connect would otherwise be out of reach for good.
    fn start_and_confirm(
        service: &windows_service::service::Service,
        confirm: Option<(&kajigger_common::paths::Paths, &str)>,
        limit: Duration,
    ) -> Result<()> {
        // After a restart of the machine the service manager may have started the service already;
        // then whatever it has confirmed since counts.
        let stopped = service
            .query_status()
            .context("could not query the service")?
            .current_state
            == ServiceState::Stopped;
        if stopped {
            if let Some((paths, _)) = confirm {
                let _ = std::fs::remove_file(paths.update_confirmed_file());
            }
            service.start::<&str>(&[]).context("could not start the service")?;
        }
        wait_for_state(service, ServiceState::Running, Duration::from_secs(60))?;
        // A binary that starts and dies right away is not a successful update.
        std::thread::sleep(Duration::from_secs(10));
        wait_for_state(service, ServiceState::Running, Duration::ZERO)?;
        let Some((paths, version)) = confirm else {
            return Ok(());
        };
        let deadline = Instant::now() + limit;
        loop {
            if crate::selfupdate::has_confirmed(paths, version) {
                let _ = std::fs::remove_file(paths.update_confirmed_file());
                return Ok(());
            }
            wait_for_state(service, ServiceState::Running, Duration::ZERO).context("the service stopped again")?;
            if Instant::now() >= deadline {
                return Err(anyhow!(
                    "it did not reach the server within {} minutes",
                    limit.as_secs() / 60
                ));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    /// `itkj-agent restart-service`: waits for the old process to stop,
    /// starts the service again, and puts the previous binary back if the new
    /// one does not stay up.
    pub fn restart_after_update() -> Result<()> {
        let paths = crate::legacy::active_paths();
        crate::logging::init(Some(&paths.log_file()), false);
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("could not open the service manager")?;
        let service = manager
            .open_service(
                crate::legacy::active_service_name(),
                ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
            )
            .context("could not open the service")?;
        wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(120))?;

        if crate::legacy::in_legacy_install() && crate::legacy::should_migrate() {
            // The old service starts this version, which hands over to the migration helper. That
            // helper stops the old service on purpose, so staying up is not the test of success here.
            service.start::<&str>(&[]).context("could not start the service")?;
            log::info!(target: "update", "the service was started to move the installation to its new names");
            return Ok(());
        }

        // The agent that was replaced noted the version it was moving to before it stopped.
        let target = crate::config::AgentState::load(&paths.state_file())
            .pending_update
            .map(|p| p.version)
            .filter(|v| !v.is_empty());
        let outcome = watch_new_version(&paths, &service, target, CONFIRM_LIMIT, "");
        // Settled either way: the task for a restart of the machine is not needed any more, unless a rollback left
        // no agent binary in place (D3-02), which is what the task's `PutBack` plan repairs.
        crate::recovery::disarm_if_installed(&paths);
        outcome
    }

    /// `itkj-agent recover-update`, run by a scheduled task at system start (see `recovery`): the
    /// machine restarted while an update was being confirmed, and the helper that would have put
    /// the previous version back went with it. This one takes its place.
    pub fn recover_update() -> Result<()> {
        use crate::recovery::{self, Plan};
        let paths = crate::legacy::active_paths();
        crate::logging::init(Some(&paths.log_file()), false);
        let record = recovery::Record::load(&paths);
        let me = std::env::current_exe().context("could not find the agent's own path")?;
        let (current, old) = crate::selfupdate::helper_paths(&me);
        let installed = recovery::file_sha256(&current).context("could not read the installed agent")?;
        let previous = recovery::file_sha256(&old).context("could not read the previous agent")?;
        let outcome = match (
            recovery::plan(record.as_ref(), installed.as_deref(), previous.as_deref()),
            record,
        ) {
            (Plan::Restore, Some(record)) => {
                log::error!(target: "update", "the device went down during the update to {} and the new agent binary is damaged; restoring the previous version", record.version);
                open_service().and_then(|service| {
                    let why = "the new agent binary was damaged when the device went down during the update";
                    roll_back(&paths, &service, &current, &old, &record.version, why)
                })
            }
            (Plan::Watch, Some(record)) => {
                log::warn!(target: "update", "the device restarted during the update to {}; checking that this version works", record.version);
                open_service().and_then(|service| {
                    watch_new_version(
                        &paths,
                        &service,
                        Some(record.version),
                        CONFIRM_LIMIT_AFTER_BOOT,
                        " (checked after the device restarted during the update)",
                    )
                })
            }
            (Plan::PutBack, _) => {
                // The agent that runs next reports the interrupted update (`selfupdate::settle_pending`).
                log::warn!(target: "update", "the device went down while the agent binary was being replaced; putting the previous one back");
                std::fs::rename(&old, &current)
                    .context("could not put the previous binary back")
                    .and_then(|()| open_service())
                    .map(|service| {
                        // The service manager may have tried already and found no file.
                        let _ = service.start::<&str>(&[]);
                    })
            }
            _ => {
                // The update was settled before the device went down, or the swap never happened.
                log::info!(target: "update", "the recovery task ran after a restart of the device: nothing to put back");
                Ok(())
            }
        };
        // The record goes last: if this helper is cut short as well, the next start tries again. Kept while the
        // agent binary is missing (D3-02), so the next system start can still put the previous one back.
        if current.is_file() {
            recovery::remove_task();
            let _ = std::fs::remove_file(paths.update_recovery_file());
        } else {
            log::error!(target: "update", "the agent binary is still missing; the recovery task stays armed");
        }
        if let Err(e) = &outcome {
            log::error!(target: "update", "recovery after a restart during an update: {e:#}");
        }
        log::logger().flush();
        outcome
    }

    fn open_service() -> Result<windows_service::service::Service> {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("could not open the service manager")?
            .open_service(
                crate::legacy::active_service_name(),
                ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
            )
            .context("could not open the service")
    }

    /// Starts the service on the new version `target` and waits until it has proved itself; puts
    /// the previous binaries back if it does not. `note` is added to the reason that is reported.
    fn watch_new_version(
        paths: &Paths,
        service: &windows_service::service::Service,
        target: Option<String>,
        limit: Duration,
        note: &str,
    ) -> Result<()> {
        let confirm = target
            .as_deref()
            .filter(|v| !crate::selfupdate::is_older(v, crate::selfupdate::CONFIRMS_SINCE))
            .map(|v| (paths, v));
        let first = start_and_confirm(service, confirm, limit);
        if first.is_ok() {
            log::info!(target: "update", "the service is running again");
            return Ok(());
        }
        let why = first.as_ref().err().map(|e| format!("{e:#}{note}")).unwrap_or_default();
        log::error!(target: "update", "the updated agent did not start: {why}");

        // Normally this helper is the previous version, started from `<agent>.old`. After an update
        // from a version before 0.1.10 it is the new binary itself.
        let me = std::env::current_exe().context("could not find the agent's own path")?;
        let (current, old) = crate::selfupdate::helper_paths(&me);
        // The new version clears the pending update when it starts, so the state file may no longer
        // name it; `target` was read before the start.
        let failed_version = target
            .clone()
            .or_else(|| {
                crate::config::AgentState::load(&paths.state_file())
                    .pending_update
                    .map(|p| p.version)
                    .filter(|v| !v.is_empty())
            })
            .unwrap_or_else(|| kajigger_common::AGENT_VERSION.to_string());
        roll_back(paths, service, &current, &old, &failed_version, &why)?;
        first
    }

    /// Puts the previous agent and tray binaries back, starts the service, and leaves a note about
    /// `failed_version` for the agent that runs next. Without a previous binary only the note is left.
    fn roll_back(
        paths: &Paths,
        service: &windows_service::service::Service,
        current: &std::path::Path,
        old: &std::path::Path,
        failed_version: &str,
        why: &str,
    ) -> Result<()> {
        // Whoever runs next reports what happened.
        let note = |outcome: &str| {
            crate::selfupdate::UpdateResult {
                version: failed_version.to_string(),
                outcome: outcome.to_string(),
                reason: format!("version {failed_version} was not kept after the update: {why}"),
            }
            .save(paths)
        };
        note("failed");
        if !old.is_file() {
            return Ok(());
        }
        // Windows allows a running program's file to be renamed, whichever of the two this helper
        // runs from.
        let _ = service.stop();
        let _ = wait_for_state(service, ServiceState::Stopped, Duration::from_secs(60));
        let bad = crate::selfupdate::with_suffix(current, ".bad");
        let _ = std::fs::remove_file(&bad);
        std::fs::rename(current, &bad).context("could not move the failed binary aside")?;
        if let Err(e) = std::fs::rename(old, current) {
            // D3-02: never leave the service without a binary. The failed build goes back in place (the next
            // start reports it); if even that fails, the recovery task stays armed to put `.old` back.
            let back = std::fs::rename(&bad, current);
            let _ = service.start::<&str>(&[]);
            return Err(match back {
                Ok(()) => anyhow::anyhow!("could not restore the previous binary ({e}); the failed build was put back in place"),
                Err(b) => anyhow::anyhow!(
                    "could not restore the previous binary ({e}), and the failed build could not be put back either ({b})"
                ),
            });
        }
        let _ = crate::platform::delete_on_reboot(&bad);
        // The tray helper goes back with it, so the two stay on the same version.
        if let Some(dir) = current.parent() {
            let tray = dir.join(kajigger_common::paths::TRAY_EXE);
            let tray_old = crate::selfupdate::with_suffix(&tray, ".old");
            if tray_old.is_file() {
                crate::install::stop_tray_processes(dir);
                let tray_bad = crate::selfupdate::with_suffix(&tray, ".bad");
                let _ = std::fs::remove_file(&tray_bad);
                // The tray helper is missing when power was lost in the middle of its own swap.
                let moved = !tray.exists() || std::fs::rename(&tray, &tray_bad).is_ok();
                if moved && std::fs::rename(&tray_old, &tray).is_err() {
                    let _ = std::fs::rename(&tray_bad, &tray);
                }
                let _ = crate::platform::delete_on_reboot(&tray_bad);
            }
        }
        // The tray helper that is in place now may be from another version than the agent (its own swap
        // may never have happened, with an older file still beside it). The agent that runs next checks
        // it against the build of its own version when it no longer takes it for known.
        let mut state = crate::config::AgentState::load(&paths.state_file());
        state.tray_version.clear();
        state.save(&paths.state_file());
        note("rolled_back");
        start_and_confirm(service, None, CONFIRM_LIMIT).context("the previous agent version did not start either")?;
        log::warn!(target: "update", "the previous agent version was restored");
        Ok(())
    }
}
