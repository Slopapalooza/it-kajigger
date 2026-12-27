//! Configurations (protocol section 16): Windows settings a technician defines once and policies apply.
//!
//! The policy's `configurations` section lists the items. A pass ([`engine::run`]) brings the device in line with
//! them and undoes what is no longer listed; it runs when the policy changes, at start, 5 seconds after a user signs
//! in, when the server asks (`configurations_retry`), when the connection or approval changes, and every hour.
//! Nothing runs while the device is not approved or while the section is absent; in safe mode nothing is changed and
//! each item is reported as skipped.

pub mod desires;
pub mod desires3;
pub mod engine;
pub mod kept;
pub mod ledger;
mod reach;
pub mod readonly;
pub mod scripts;
pub mod sys;
pub mod wifi;
#[cfg(windows)]
mod win;
#[cfg(windows)]
mod win2;
#[cfg(windows)]
mod win3;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::Notify;

use kajigger_common::configs::{
    AdminPasswordEscrow, AdminPasswordEscrowAck, AdminPasswordSet, AdminPasswordSetAck, ItemReport, Report, SecretAnswer,
    SecretRequest, SecretText,
};
use kajigger_common::paths::Paths;
use kajigger_common::protocol::{AgentMessage, Event, EventKind, Section};
use kajigger_common::validate::clean_text;

use crate::core::Core;
use engine::{SecretError, Secrets};
use ledger::Ledger;
use sys::System;

/// How often everything is checked again.
pub const CHECK_EVERY: Duration = Duration::from_secs(3600);
/// How long after a sign-in the user's values are written (the profile is loaded by then).
pub const AFTER_SIGN_IN: Duration = Duration::from_secs(5);
/// How long the agent waits for a secret from the server (16.33).
pub const SECRET_WAIT: Duration = Duration::from_secs(30);
/// How soon a ledger that could not be read is tried again.
pub const LEDGER_RETRY: Duration = Duration::from_secs(60);
/// How often the agent looks whether outbound block rules cut it off (16.27), and how long it tries to reach the server
/// in each step of a test.
const FIREWALL_WATCH_EVERY: Duration = Duration::from_secs(300);
const FIREWALL_WATCH_REACH: Duration = Duration::from_secs(60);
/// How long a pass waits after a start for the file library to have looked at the IT folder.
const IT_FOLDER_LIMIT: Duration = Duration::from_secs(30);
/// The detail of items skipped in safe mode.
pub const SAFE_MODE_DETAIL: &str = "skipped: agent is in safe mode";

/// The configurations of the running agent.
pub struct Configs {
    ledger_path: PathBuf,
    /// Where an uninstall kept the ledger of the agent before.
    kept_path: PathBuf,
    /// `None` while the ledger file cannot be read: then nothing runs, and nothing is saved over the file.
    ledger: Arc<Mutex<Option<Ledger>>>,
    system: Arc<dyn System + Send + Sync>,
    /// One pass at a time.
    run_lock: tokio::sync::Mutex<()>,
    /// Signaled by `configurations_retry`.
    retry: Notify,
    /// Secret requests waiting for their answer, by request ID.
    waiting: Mutex<HashMap<String, std::sync::mpsc::SyncSender<SecretAnswer>>>,
    /// What the inventory section reports.
    reports: Mutex<Vec<ItemReport>>,
    /// Check-and-fix runs that ended since the last pass (16.8).
    script_results: Mutex<Vec<engine::ScriptResult>>,
    /// Check-and-fix runs going on: item and scope.
    scripts_running: Mutex<BTreeSet<(i64, String)>>,
    script_slots: Arc<tokio::sync::Semaphore>,
    /// `configurations_retry` came: every check-and-fix part runs again.
    retry_scripts: AtomicBool,
    /// The policy version whose unreadable section or ignored entries were logged.
    logged_version: AtomicU64,
    /// Escrows waiting for the server's answer, by item and rotation (16.21).
    escrows: Mutex<HashMap<(i64, String), std::sync::mpsc::SyncSender<AdminPasswordEscrowAck>>>,
    /// `admin_password_set_ack`s for the next pass.
    set_acks: Mutex<BTreeSet<(i64, String)>>,
    /// `admin_password_rotate` for the next pass.
    rotate: Mutex<BTreeSet<i64>>,
    /// Tray answers for the next pass.
    tray_results: Mutex<Vec<engine::TrayResult>>,
}

/// The machine configurations work on: Windows, or nothing at all elsewhere.
fn system(paths: &Paths) -> Arc<dyn System + Send + Sync> {
    #[cfg(windows)]
    {
        Arc::new(win::Windows { tmp: paths.tmp_dir() })
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Arc::new(Unsupported)
    }
}

#[cfg(not(windows))]
struct Unsupported;

#[cfg(not(windows))]
impl System for Unsupported {
    fn reg_get(&self, _: &sys::Hive, _: &str, _: &str) -> std::io::Result<Option<sys::RegData>> {
        crate::platform::unsupported()
    }
    fn reg_set(&self, _: &sys::Hive, _: &str, _: &str, _: &sys::RegData) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn reg_delete(&self, _: &sys::Hive, _: &str, _: &str) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn reg_list(&self, _: &sys::Hive, _: &str) -> std::io::Result<Option<Vec<(String, sys::RegData)>>> {
        crate::platform::unsupported()
    }
    fn reg_replace_values(&self, _: &sys::Hive, _: &str, _: &[(String, sys::RegData)]) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn reg_delete_key_if_empty(&self, _: &sys::Hive, _: &str) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn profiles(&self) -> std::io::Result<Vec<sys::Profile>> {
        crate::platform::unsupported()
    }
    fn hive_loaded(&self, _: &str) -> bool {
        false
    }
    fn is_admin(&self, _: &str) -> bool {
        false
    }
    fn mount_default_hive(&self) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn unmount_default_hive(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn windows_build(&self) -> u32 {
        0
    }
    fn joined(&self) -> bool {
        false
    }
    fn reg_subkeys(&self, _: &sys::Hive, _: &str) -> std::io::Result<Option<Vec<String>>> {
        crate::platform::unsupported()
    }
    fn ad_joined(&self) -> bool {
        false
    }
    fn domain_controller(&self) -> bool {
        false
    }
    fn edition(&self) -> String {
        String::new()
    }
    fn boot_id(&self) -> i64 {
        0
    }
    fn place_read(&self, _: &sys::Place) -> std::io::Result<Option<serde_json::Value>> {
        crate::platform::unsupported()
    }
    fn place_write(&self, _: &sys::Place, _: &serde_json::Value) -> std::io::Result<bool> {
        crate::platform::unsupported()
    }
    fn service_control(&self, _: &str, _: bool) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn time_resync(&self) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn sntp_offset(&self, _: &str) -> std::io::Result<f64> {
        crate::platform::unsupported()
    }
    fn power_caps(&self) -> sys::PowerCaps {
        sys::PowerCaps::default()
    }
    fn power_scheme_exists(&self, _: &str) -> bool {
        false
    }
    fn account(&self, _: u32) -> std::io::Result<Option<sys::Account>> {
        crate::platform::unsupported()
    }
    fn name_taken(&self, _: &str) -> std::io::Result<bool> {
        crate::platform::unsupported()
    }
    fn other_admins(&self) -> std::io::Result<usize> {
        crate::platform::unsupported()
    }
    fn microsoft_accounts(&self) -> std::io::Result<Vec<String>> {
        crate::platform::unsupported()
    }
    fn signed_in(&self) -> Vec<(u32, String)> {
        Vec::new()
    }
    fn wlan_interfaces(&self) -> Result<Vec<String>, sys::WlanError> {
        Err(sys::WlanError::NotInstalled)
    }
    fn wlan_get(&self, _: &str, _: &str) -> std::io::Result<Option<String>> {
        crate::platform::unsupported()
    }
    fn wlan_set(&self, _: &str, _: &str) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
    fn wlan_delete(&self, _: &str, _: &str) -> std::io::Result<()> {
        crate::platform::unsupported()
    }
}

impl Configs {
    pub fn new(paths: &Paths) -> Configs {
        Configs::with_system(paths, system(paths))
    }

    pub fn with_system(paths: &Paths, system: Arc<dyn System + Send + Sync>) -> Configs {
        let ledger_path = paths.configurations_file();
        let ledger = match Ledger::load(&ledger_path) {
            Ok(l) => Some(l),
            Err(e) => {
                log::error!(target: "configs", "{} cannot be read now ({e}); configurations wait until it can", ledger_path.display());
                None
            }
        };
        let reports = ledger
            .as_ref()
            .map(|l| {
                let applied = l.items.values().filter_map(|m| m.last_report.clone());
                applied.chain(l.observed.values().filter_map(|o| o.last_report.clone())).collect()
            })
            .unwrap_or_default();
        Configs {
            ledger_path,
            kept_path: paths.kept_configurations_file(),
            ledger: Arc::new(Mutex::new(ledger)),
            system,
            run_lock: tokio::sync::Mutex::new(()),
            retry: Notify::new(),
            waiting: Mutex::new(HashMap::new()),
            reports: Mutex::new(reports),
            script_results: Mutex::new(Vec::new()),
            scripts_running: Mutex::new(BTreeSet::new()),
            script_slots: Arc::new(tokio::sync::Semaphore::new(scripts::PARALLEL)),
            retry_scripts: AtomicBool::new(false),
            logged_version: AtomicU64::new(u64::MAX),
            escrows: Mutex::new(HashMap::new()),
            set_acks: Mutex::new(BTreeSet::new()),
            rotate: Mutex::new(BTreeSet::new()),
            tray_results: Mutex::new(Vec::new()),
        }
    }

    /// `admin_password_escrow_ack`: handed to the escrow waiting for it (16.35).
    pub fn on_escrow_ack(&self, ack: AdminPasswordEscrowAck) {
        let waiter = self
            .escrows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(ack.item_id, ack.rotation_id.clone()));
        if let Some(tx) = waiter {
            let _ = tx.try_send(ack);
        }
    }

    /// `admin_password_set_ack`: the rotation is settled at the next pass.
    pub fn on_set_ack(&self, ack: AdminPasswordSetAck) {
        self.set_acks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((ack.item_id, ack.rotation_id));
    }

    /// `admin_password_rotate`: a rotation at the next pass, which runs now (at most one per 5 minutes per part,
    /// counted by the pass).
    pub fn on_rotate(&self, item_id: i64) {
        log::info!(target: "configs", "the server asked to rotate the password of configuration part {item_id}");
        self.rotate.lock().unwrap_or_else(|e| e.into_inner()).insert(item_id);
        self.retry.notify_one();
    }

    /// The inventory section (16.34).
    pub fn report(&self) -> Value {
        let items = self.reports.lock().unwrap_or_else(|e| e.into_inner()).clone();
        serde_json::to_value(Report { items }).unwrap_or(Value::Null)
    }

    /// `config_secret` from the server: handed to the request waiting for it, if any.
    pub fn on_secret(&self, answer: SecretAnswer) {
        let waiter = self.waiting.lock().unwrap_or_else(|e| e.into_inner()).remove(&answer.id);
        match waiter {
            Some(tx) => {
                let _ = tx.try_send(answer);
            }
            None => log::debug!(target: "configs", "a secret answer nobody waits for was dropped"),
        }
    }

    /// `configurations_retry` from the server. The IDs (of items, that is configuration parts) only say which ones
    /// the technician meant; a pass covers every item, so all of them are tried at once.
    pub fn on_retry(&self, ids: &[i64]) {
        log::info!(target: "configs", "the server asked to apply configurations again ({} named)", ids.len());
        self.retry_scripts.store(true, Ordering::SeqCst);
        self.retry.notify_one();
    }

    /// Runs a pass soon (a configuration image was placed, 16.11).
    pub fn wake(&self) {
        self.retry.notify_one();
    }

    /// One pass, if the device is approved and the policy has the section.
    pub async fn round(self: &Arc<Self>, core: &Arc<Core>) {
        if !core.is_approved() {
            return;
        }
        let policy = core.policy();
        let section = match &policy.config.configurations {
            kajigger_common::configs::Section::Absent => return,
            kajigger_common::configs::Section::Unreadable(e) => {
                if self.logged_version.swap(policy.version, Ordering::SeqCst) != policy.version {
                    log::warn!(target: "configs", "the policy's configurations section cannot be read, so nothing is changed: {e}");
                }
                return;
            }
            kajigger_common::configs::Section::Present(p) => p.clone(),
        };
        if !section.ignored.is_empty() && self.logged_version.swap(policy.version, Ordering::SeqCst) != policy.version {
            for why in &section.ignored {
                log::warn!(target: "configs", "a configurations entry was ignored: {why}");
            }
        }
        let images = !crate::library::config_images(&policy.config).is_empty();
        if images && policy.config.library.is_some() && !core.safe.is_enabled() {
            // Both start together. Without the folder, images that are in place would count as on their way.
            tokio::select! {
                _ = core.library.folder_known(IT_FOLDER_LIMIT) => {}
                _ = core.stop.canceled() => return,
            }
        }
        let _one = self.run_lock.lock().await;
        if let Err(e) = self.take_up_kept(core).await {
            self.publish(core, engine::skipped_reports(&section.items, None, &unreadable_detail(&e))).await;
            return;
        }
        let Ok(permit) = core.safe.authorize("apply configurations") else {
            let reports = {
                let slot = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
                engine::skipped_reports(&section.items, slot.as_ref(), SAFE_MODE_DETAIL)
            };
            self.publish(core, reports).await;
            return;
        };
        let ledger = self.ledger.clone();
        let path = self.ledger_path.clone();
        let system = self.system.clone();
        let secrets = Live {
            core: core.clone(),
            configs: self.clone(),
        };
        let items = section.items;
        let targets = server_addresses(core).await;
        let inputs = engine::Inputs {
            files: core.library.image_states(&policy.config),
            script_results: std::mem::take(&mut *self.script_results.lock().unwrap_or_else(|e| e.into_inner())),
            retry_scripts: self.retry_scripts.swap(false, Ordering::SeqCst),
            tray_results: std::mem::take(&mut *self.tray_results.lock().unwrap_or_else(|e| e.into_inner())),
            set_acks: std::mem::take(&mut *self.set_acks.lock().unwrap_or_else(|e| e.into_inner())),
            rotate: std::mem::take(&mut *self.rotate.lock().unwrap_or_else(|e| e.into_inner())),
            server: targets.server,
            remote_tcp: targets.remote_tcp,
            remote_udp: targets.remote_udp,
            agent_exe: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            isolation: engine::IsolationGate(Some(core.lockdown.clone())),
        };
        let outcome = tokio::task::spawn_blocking(move || {
            let mut slot = ledger.lock().unwrap_or_else(|e| e.into_inner());
            let ledger = match loaded(&mut slot, &path) {
                Ok(l) => l,
                Err(e) => {
                    return engine::Outcome {
                        reports: engine::skipped_reports(&items, None, &unreadable_detail(&e)),
                        ..Default::default()
                    };
                }
            };
            if ledger.hmac_key.is_empty() {
                ledger.hmac_key = engine::new_hmac_key();
            }
            let mut persist = |l: &Ledger| l.save(&path);
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            engine::run(&permit, system.as_ref(), ledger, &mut persist, &items, &secrets, &inputs, now)
        })
        .await;
        let outcome = match outcome {
            Ok(o) => o,
            Err(e) => {
                log::error!(target: "configs", "a configurations pass stopped unexpectedly: {e}");
                return;
            }
        };
        for ev in outcome.events {
            core.emit_event(Event::other(EventKind::Configuration, ev.severity, ev.message, ev.data));
        }
        for sid in &outcome.notify_sids {
            crate::traylink::hub().notify_settings(sid, outcome.wallpaper_sids.contains(sid));
        }
        for job in outcome.scripts_due {
            self.start_script(core, job);
        }
        self.ask_trays(outcome.tray);
        self.publish(core, outcome.reports).await;
        self.restart_check(core).await;
    }

    /// Goes on with the ledger an uninstall kept, if there is one for the device this agent is now ([`kept`]).
    async fn take_up_kept(&self, core: &Arc<Core>) -> Result<(), String> {
        let (server, device_id) = {
            let config = core.config();
            (config.server.clone(), config.device_id)
        };
        let (ledger, path, file) = (self.ledger.clone(), self.ledger_path.clone(), self.kept_path.clone());
        tokio::task::spawn_blocking(move || {
            let mut slot = ledger.lock().unwrap_or_else(|e| e.into_inner());
            let machine_id = || crate::platform::machine_id().unwrap_or_default();
            kept::take_up(&mut slot, &path, &file, &server, device_id, &machine_id)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    }

    /// Asks users' trays what the pass left for them (16.23, 16.24); the answers reach the next pass.
    fn ask_trays(self: &Arc<Self>, asks: Vec<engine::TrayAsk>) {
        if asks.is_empty() {
            return;
        }
        let configs = self.clone();
        tokio::task::spawn_blocking(move || {
            use kajigger_common::traylink::{AgentToTray, DriveDisconnect, DriveResult, DrivesChanged, SetDefaultPrinter};
            let hub = crate::traylink::hub();
            let mut results = Vec::new();
            for ask in asks {
                match ask {
                    engine::TrayAsk::Drives { sid, account, owners, connect, disconnect } => {
                        let answer = hub.ask_frame(
                            &sid,
                            |t| t.drives,
                            |id| {
                                AgentToTray::DrivesChanged(DrivesChanged {
                                    id,
                                    connect: connect.clone(),
                                    disconnect: disconnect
                                        .iter()
                                        .map(|(letter, path)| DriveDisconnect { letter: letter.clone(), path: path.clone() })
                                        .collect(),
                                })
                            },
                            TRAY_WAIT,
                        );
                        // No tray, or no answer: Windows connects the drive at the next sign-in anyway.
                        let Ok(answer) = answer else { continue };
                        let list: Vec<DriveResult> = serde_json::from_value(answer.result).unwrap_or_default();
                        for r in list.into_iter().filter(|r| !r.ok) {
                            let letter = r.letter.to_ascii_uppercase();
                            let Some((_, owner)) = owners.iter().find(|(l, _)| *l == letter) else { continue };
                            results.push(engine::TrayResult {
                                item_id: *owner,
                                revision: 0,
                                sid: sid.clone(),
                                account: account.clone(),
                                key: format!("drive:{}", letter.to_ascii_lowercase()),
                                error: Some(clean_text(&format!("{letter}: {}", r.error.unwrap_or_default()), 200, false)),
                            });
                        }
                    }
                    engine::TrayAsk::DefaultPrinter { sid, account, item_id, revision, printer } => {
                        let answer = hub.ask_frame(
                            &sid,
                            |t| t.default_printer,
                            |id| AgentToTray::SetDefaultPrinter(SetDefaultPrinter { id, printer: printer.clone() }),
                            TRAY_WAIT,
                        );
                        let error = match answer {
                            Ok(a) if a.status == kajigger_common::traylink::AnswerStatus::Ok => None,
                            Ok(a) => Some(clean_text(&a.error.unwrap_or_default(), 200, false)),
                            // Asked again at the next pass.
                            Err(_) => continue,
                        };
                        results.push(engine::TrayResult {
                            item_id,
                            revision,
                            sid,
                            account,
                            key: kajigger_common::configs::DEFAULT_PRINTER_KEY.into(),
                            error,
                        });
                    }
                }
            }
            if !results.is_empty() {
                configs.tray_results.lock().unwrap_or_else(|e| e.into_inner()).extend(results);
            }
        });
    }

    /// Restarts the device when parts wait for a restart and their restart setting says now (16.18). Checked after
    /// each pass and every 5 minutes.
    pub async fn restart_check(self: &Arc<Self>, core: &Arc<Core>) {
        use kajigger_common::configs::RestartMode;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let boot = self.system.boot_id();
        // A pass holds the ledger for as long as it runs: this check never waits for it on a runtime thread, it
        // skips the round instead (the next one is 5 minutes later, or after that pass).
        let wait = {
            let Some(mut slot) = self.try_ledger() else { return };
            let Some(ledger) = slot.as_mut() else { return };
            let Some(w) = ledger.restart.clone() else { return };
            if boot != 0 && w.boot != 0 && boot != w.boot {
                ledger.restart = None;
                let _ = ledger.save(&self.ledger_path);
                return;
            }
            if w.started_at.is_some_and(|t| now - t < 3600) {
                return;
            }
            w
        };
        if core.jobs.count() > 0 || crate::selfupdate::in_progress() {
            return;
        }
        let due = match wait.mode {
            RestartMode::None => false,
            RestartMode::WhenIdle => self.system.user_sessions() == 0,
            RestartMode::AtTime => wait.time.is_some_and(|t| engine::restart_due(t, wait.since, now, local_offset())),
        };
        if !due {
            return;
        }
        let Ok(permit) = core.safe.authorize("restart for configurations") else { return };
        // With users signed in (at_time), 15 minutes' notice; nobody is signed in for when_idle.
        let delay: u32 = if wait.mode == RestartMode::AtTime { 900 } else { 60 };
        if !self.mark_restart(Some(now)) {
            return;
        }
        let replaced = crate::jobs::system::replacements();
        let in_time = Duration::from_secs(delay.into());
        crate::update_commit::before_restart(core, &permit, in_time).await;
        if let Err(e) = schedule_restart(&permit, delay, &wait.message).await {
            log::warn!(target: "configs", "the restart for configurations could not be scheduled: {e}");
            self.mark_restart(None);
            return;
        }
        if wait.mode == RestartMode::WhenIdle {
            // Someone may sign in during the minute's delay: looked at again before it ends, and called off then.
            tokio::time::sleep(IDLE_RECHECK).await;
            // Not when a technician's restart or shutdown took its place: that one stays.
            if self.system.user_sessions() > 0 && crate::jobs::system::replacements() == replaced {
                match abort_restart(&permit).await {
                    Ok(()) => {
                        log::info!(target: "configs", "the configuration restart was called off: a user signed in");
                        self.mark_restart(None);
                        return;
                    }
                    Err(e) => log::warn!(target: "configs", "a user signed in, but the restart could not be called off: {e}"),
                }
            }
        }
        crate::update_commit::restart_scheduled(core, in_time);
        log::info!(target: "configs", "a restart in {delay} seconds was scheduled for configuration parts {:?}", wait.item_ids);
        core.emit_event(Event::other(
            EventKind::RebootInitiated,
            kajigger_common::protocol::Severity::Info,
            format!("Restart scheduled in {delay} seconds (configuration parts {:?} wait for it)", wait.item_ids),
            serde_json::json!({ "delay_seconds": delay, "reason": "configuration", "source": "configuration",
                                "item_ids": wait.item_ids }),
        ));
    }

    /// One look at whether outbound block rules cut the agent off ([`engine::watch_firewall`]). The `first` one after a
    /// start only turns rules on again that a test left off.
    async fn watch_firewall(self: &Arc<Self>, core: &Arc<Core>, first: bool) {
        let Ok(permit) = core.safe.authorize("check the firewall rules of configurations") else { return };
        let _one = self.run_lock.lock().await;
        let connected = core.is_connected();
        let (ledger, path, system) = (self.ledger.clone(), self.ledger_path.clone(), self.system.clone());
        let secrets = Live {
            core: core.clone(),
            configs: self.clone(),
        };
        let looked = tokio::task::spawn_blocking(move || {
            let mut slot = ledger.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(ledger) = loaded(&mut slot, &path) else { return engine::Looked::default() };
            let mut persist = |l: &Ledger| l.save(&path);
            // The clock is read once: Windows may set it while a test runs.
            let (now, started) = (time::OffsetDateTime::now_utc().unix_timestamp(), std::time::Instant::now());
            let clock = || now + started.elapsed().as_secs() as i64;
            if first {
                return engine::restore_firewall(&permit, system.as_ref(), ledger, &mut persist, &clock);
            }
            let way = engine::Way {
                port: secrets.core.config().server.port(),
                agent_exe: &std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            };
            let mut reaches = || secrets.reaches_server(FIREWALL_WATCH_REACH);
            engine::watch_firewall(&permit, system.as_ref(), ledger, &mut persist, &way, &clock, connected, &mut reaches)
        })
        .await;
        match looked {
            Ok(looked) => {
                for ev in looked.events {
                    core.emit_event(Event::other(EventKind::Configuration, ev.severity, ev.message, ev.data));
                }
                if looked.pass_due {
                    self.wake();
                }
                if looked.reached {
                    core.connect_now.notify_one();
                }
            }
            Err(e) => log::error!(target: "configs", "looking after the firewall rules stopped unexpectedly: {e}"),
        }
    }

    /// The ledger, unless a pass holds it now (`None`, also before it was read).
    fn try_ledger(&self) -> Option<std::sync::MutexGuard<'_, Option<Ledger>>> {
        match self.ledger.try_lock() {
            Ok(g) => Some(g),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Records when the restart was started (`None`: not started); `false` when the ledger is busy.
    fn mark_restart(&self, at: Option<i64>) -> bool {
        let Some(mut slot) = self.try_ledger() else { return false };
        if let Some(w) = slot.as_mut().and_then(|l| l.restart.as_mut()) {
            w.started_at = at;
        }
        if let Some(l) = slot.as_ref() {
            let _ = l.save(&self.ledger_path);
        }
        true
    }

    /// Runs a due check-and-fix part in a task of its own (16.8): at most [`scripts::PARALLEL`] at a time, never two
    /// for the same item and scope. Its result goes to the next pass, which runs at once.
    fn start_script(self: &Arc<Self>, core: &Arc<Core>, job: engine::ScriptJob) {
        let key = (job.item_id, job.scope.clone());
        if !self.scripts_running.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone()) {
            return;
        }
        let (configs, core) = (self.clone(), core.clone());
        tokio::spawn(async move {
            let result = match configs.script_slots.clone().acquire_owned().await {
                Ok(_slot) => match core.safe.authorize("run a check-and-fix script") {
                    Ok(permit) => Some(scripts::run_job(&permit, core.clone(), job).await),
                    Err(_) => None,
                },
                Err(_) => None,
            };
            configs.scripts_running.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
            if let Some(r) = result {
                configs.script_results.lock().unwrap_or_else(|e| e.into_inner()).push(r);
                configs.wake();
            }
        });
    }

    /// Whether the ledger is waiting to be read again. Never waits for it: whoever holds it has read it, and the watch
    /// over the firewall rules can hold it for minutes.
    fn ledger_unread(&self) -> bool {
        match self.ledger.try_lock() {
            Ok(slot) => slot.is_none(),
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().is_none(),
            Err(std::sync::TryLockError::WouldBlock) => false,
        }
    }

    /// Keeps the reports, and sends them when they changed (besides `checked_at`).
    async fn publish(&self, core: &Arc<Core>, reports: Vec<ItemReport>) {
        let changed = {
            let mut current = self.reports.lock().unwrap_or_else(|e| e.into_inner());
            let strip = |r: &[ItemReport]| -> Vec<ItemReport> {
                r.iter()
                    .cloned()
                    .map(|mut i| {
                        i.checked_at = None;
                        i
                    })
                    .collect()
            };
            let changed = strip(&current) != strip(&reports);
            *current = reports;
            changed
        };
        if changed {
            core.send_inventory(&[Section::Configurations]).await;
        }
    }
}

/// The detail of items while the ledger cannot be read.
fn unreadable_detail(e: &str) -> String {
    clean_text(
        &format!("the configurations record on this device cannot be read right now ({e}); nothing is changed until it can"),
        300,
        false,
    )
}

/// The ledger, read now if it could not be read before. An error leaves the slot empty: the caller runs nothing.
fn loaded<'a>(slot: &'a mut Option<Ledger>, path: &std::path::Path) -> Result<&'a mut Ledger, String> {
    if slot.is_none() {
        *slot = Some(Ledger::load(path)?);
    }
    Ok(slot.as_mut().expect("just set"))
}

/// How long a tray has to answer (16.35).
const TRAY_WAIT: Duration = Duration::from_secs(30);
/// How often an escrow is sent again while unanswered, and for how long in all (16.21).
/// When a `when_idle` restart looks again whether someone signed in, within its 60-second delay (16.18).
const IDLE_RECHECK: Duration = Duration::from_secs(40);
const ESCROW_RESEND: Duration = Duration::from_secs(20);
const ESCROW_WAIT: Duration = Duration::from_secs(120);

/// Restarts with `shutdown.exe` (as technician restarts do): `/r /t <delay> /d p:2:4` (operating system:
/// reconfiguration, planned) with the part's message.
async fn schedule_restart(_permit: &crate::safety::SystemChange, delay: u32, message: &str) -> Result<(), String> {
    let message = clean_text(message, 200, false);
    let cmd = crate::proc::Command::new(crate::platform::system_program("shutdown.exe"))
        .args(["/r".to_string(), "/t".into(), delay.to_string(), "/d".into(), "p:2:4".into(), "/c".into(), message])
        .merged();
    let captured = crate::proc::capture(cmd, Duration::from_secs(60), 16 * 1024)
        .await
        .map_err(|e| e.to_string())?;
    if captured.success() {
        Ok(())
    } else {
        Err(format!("shutdown.exe failed: {}", captured.stdout_text().trim()))
    }
}

/// Calls off a restart `shutdown.exe` scheduled.
async fn abort_restart(_permit: &crate::safety::SystemChange) -> Result<(), String> {
    let cmd = crate::proc::Command::new(crate::platform::system_program("shutdown.exe")).args(["/a".to_string()]).merged();
    let captured = crate::proc::capture(cmd, Duration::from_secs(30), 16 * 1024).await.map_err(|e| e.to_string())?;
    if captured.success() {
        Ok(())
    } else {
        Err(format!("shutdown.exe /a failed: {}", captured.stdout_text().trim()))
    }
}

/// Seconds east of UTC of the device's local time now.
pub(crate) fn local_offset() -> i64 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
        // SAFETY: a zeroed plain structure Windows fills in.
        let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out pointer.
        let r = unsafe { GetTimeZoneInformation(&mut tz) };
        let bias = match r {
            2 => tz.Bias + tz.DaylightBias,
            1 => tz.Bias + tz.StandardBias,
            0 => tz.Bias,
            _ => 0,
        };
        -i64::from(bias) * 60
    }
    #[cfg(not(windows))]
    {
        0
    }
}

impl engine::Isolation for crate::lockdown::Manager {
    fn while_released(&self, f: &mut dyn FnMut()) -> bool {
        crate::lockdown::Manager::while_released(self, f)
    }
}

/// Where the agent's connection goes: the server's addresses and port (16.27).
/// Where the agent's connections go (16.27).
#[derive(Default)]
struct Targets {
    server: Vec<std::net::SocketAddr>,
    remote_tcp: Vec<std::net::SocketAddr>,
    remote_udp: Vec<std::net::SocketAddr>,
}

/// The server (TCP), and ITKJ Remote's rendezvous (TCP and UDP) and relay (TCP) servers while remote control is on.
async fn server_addresses(core: &Arc<Core>) -> Targets {
    async fn lookup(target: (String, u16)) -> Vec<std::net::SocketAddr> {
        match tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host(target)).await {
            Ok(Ok(list)) => list.collect(),
            _ => Vec::new(),
        }
    }
    let mut out = Targets::default();
    let server = {
        let config = core.config();
        (config.server.host().trim_start_matches('[').trim_end_matches(']').to_string(), config.server.port())
    };
    out.server = lookup(server).await;
    let policy = core.policy();
    if policy.config.remote.enabled {
        if let Some(t) = host_port(&policy.config.remote.server.rendezvous, 21116) {
            let found = lookup(t).await;
            out.remote_udp.extend(found.iter().copied());
            out.remote_tcp.extend(found);
        }
        if let Some(t) = host_port(&policy.config.remote.server.relay, 21117) {
            out.remote_tcp.extend(lookup(t).await);
        }
    }
    out
}

/// `host[:port]` (also `[v6]:port`) with a default port.
fn host_port(text: &str, default: u16) -> Option<(String, u16)> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default);
        return Some((host.to_string(), port));
    }
    match t.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((t.to_string(), default)),
    }
}

/// Asks the server over the live connection (16.33, 16.35).
struct Live {
    core: Arc<Core>,
    configs: Arc<Configs>,
}

impl Secrets for Live {
    fn fetch(&self, item_id: i64, secret_version: i64) -> Result<SecretText, SecretError> {
        if !self.core.is_connected() || !self.core.is_approved() {
            return Err(SecretError::Unavailable);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.configs
            .waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), tx);
        self.core.send_volatile(AgentMessage::ConfigSecretRequest(SecretRequest {
            id: id.clone(),
            item_id,
            secret_version,
        }));
        let answer = rx.recv_timeout(SECRET_WAIT);
        self.configs.waiting.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        let mut answer = answer.map_err(|_| SecretError::Unavailable)?;
        if answer.item_id != item_id || answer.secret_version.is_some_and(|v| v != secret_version) {
            return Err(SecretError::Refused("the answer does not match the request".into()));
        }
        if let Some(e) = answer.error.as_deref() {
            return Err(SecretError::Refused(clean_text(e, 200, false)));
        }
        answer
            .values
            .as_mut()
            .and_then(|v| v.remove("password"))
            .ok_or_else(|| SecretError::Refused("the answer holds no password".into()))
    }

    fn fetch_named(&self, item_id: i64, secret_version: i64, name: &str) -> Result<SecretText, SecretError> {
        if !self.core.is_connected() || !self.core.is_approved() {
            return Err(SecretError::Unavailable);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.configs.waiting.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), tx);
        self.core.send_volatile(AgentMessage::ConfigSecretRequest(SecretRequest {
            id: id.clone(),
            item_id,
            secret_version,
        }));
        let answer = rx.recv_timeout(SECRET_WAIT);
        self.configs.waiting.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        let mut answer = answer.map_err(|_| SecretError::Unavailable)?;
        if answer.item_id != item_id || answer.secret_version.is_some_and(|v| v != secret_version) {
            return Err(SecretError::Refused("the answer does not match the request".into()));
        }
        if let Some(e) = answer.error.as_deref() {
            return Err(SecretError::Refused(clean_text(e, 200, false)));
        }
        answer
            .values
            .as_mut()
            .and_then(|v| v.remove(name))
            .ok_or_else(|| SecretError::Refused(format!("the answer holds no {name}")))
    }

    fn online(&self) -> bool {
        self.core.is_connected() && self.core.is_approved()
    }

    fn escrow(&self, message: &AdminPasswordEscrow) -> Result<(), SecretError> {
        let key = (message.item_id, message.rotation_id.clone());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.configs.escrows.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), tx);
        let started = std::time::Instant::now();
        let mut answer = None;
        while started.elapsed() < ESCROW_WAIT {
            if self.online() {
                // Live only: `send_volatile` never touches the outbox, and the frame is never logged.
                self.core.send_volatile(AgentMessage::AdminPasswordEscrow(message.clone()));
            }
            match rx.recv_timeout(ESCROW_RESEND.min(ESCROW_WAIT.saturating_sub(started.elapsed()))) {
                Ok(a) => {
                    answer = Some(a);
                    break;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break,
            }
        }
        self.configs.escrows.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        match answer {
            Some(a) if a.stored => Ok(()),
            Some(a) => Err(SecretError::Refused(clean_text(
                a.error.as_deref().unwrap_or("the server did not store it"),
                200,
                false,
            ))),
            None => Err(SecretError::Unavailable),
        }
    }

    fn send_set(&self, message: &AdminPasswordSet) {
        if self.online() {
            self.core.send_volatile(AgentMessage::AdminPasswordSet(message.clone()));
        }
    }

    fn reaches_server(&self, within: Duration) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return false };
        let route = reach::ToServer::of(&self.core);
        handle.block_on(reach::reaches(&route, within))
    }
}

/// Keeps configurations applied (see the module documentation).
pub async fn upkeep_task(core: Arc<Core>) {
    let configs = core.configs.clone();
    loop {
        let policy_changed = core.policy_changed.notified();
        tokio::pin!(policy_changed);
        policy_changed.as_mut().enable();
        let session = core.session_changed.notified();
        tokio::pin!(session);
        session.as_mut().enable();
        let link = core.link_changed.notified();
        tokio::pin!(link);
        link.as_mut().enable();
        let retry = configs.retry.notified();
        tokio::pin!(retry);
        retry.as_mut().enable();
        configs.round(&core).await;
        tokio::select! {
            _ = tokio::time::sleep(if configs.ledger_unread() { LEDGER_RETRY } else { CHECK_EVERY }) => {}
            _ = &mut policy_changed => {}
            _ = &mut link => {}
            _ = &mut retry => {}
            _ = &mut session => {
                tokio::select! {
                    _ = tokio::time::sleep(AFTER_SIGN_IN) => {}
                    _ = core.stop.canceled() => return,
                }
            }
            _ = core.stop.canceled() => return,
        }
    }
}

/// Looks every 5 minutes whether outbound block rules cut the agent off from the server (16.27). Not only while the
/// device is approved, as the rest: without a connection it never is.
pub async fn firewall_watch_task(core: Arc<Core>) {
    let configs = core.configs.clone();
    configs.watch_firewall(&core, true).await;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(FIREWALL_WATCH_EVERY) => {}
            _ = core.stop.canceled() => return,
        }
        configs.watch_firewall(&core, false).await;
    }
}

/// Checks every 5 minutes whether parts that wait for a restart may have it now (16.18).
pub async fn restart_task(core: Arc<Core>) {
    let configs = core.configs.clone();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(300)) => {}
            _ = core.stop.canceled() => return,
        }
        if core.is_approved() {
            configs.restart_check(&core).await;
        }
    }
}
