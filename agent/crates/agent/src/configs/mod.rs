//! Configurations (protocol section 16): Windows settings a technician defines once and policies apply.
//!
//! The policy's `configurations` section lists the items. A pass ([`engine::run`]) brings the device in line with
//! them and undoes what is no longer listed; it runs when the policy changes, at start, 5 seconds after a user signs
//! in, when the server asks (`configurations_retry`), when the connection or approval changes, and every hour.
//! Nothing runs while the device is not approved or while the section is absent; in safe mode nothing is changed and
//! each item is reported as skipped.

pub mod desires;
pub mod engine;
pub mod ledger;
pub mod scripts;
pub mod sys;
pub mod wifi;
#[cfg(windows)]
mod win;
#[cfg(windows)]
mod win2;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::Notify;

use kajigger_common::configs::{ItemReport, Report, SecretAnswer, SecretRequest, SecretText};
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
/// How long the agent waits for a secret from the server (16.19).
pub const SECRET_WAIT: Duration = Duration::from_secs(30);
/// How soon a ledger that could not be read is tried again.
pub const LEDGER_RETRY: Duration = Duration::from_secs(60);
/// The detail of items skipped in safe mode.
pub const SAFE_MODE_DETAIL: &str = "skipped: agent is in safe mode";

/// The configurations of the running agent.
pub struct Configs {
    ledger_path: PathBuf,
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
    fn boot_time(&self) -> i64 {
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
            .map(|l| l.items.values().filter_map(|m| m.last_report.clone()).collect())
            .unwrap_or_default();
        Configs {
            ledger_path,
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
        }
    }

    /// The inventory section (16.20).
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
        let _one = self.run_lock.lock().await;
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
        let inputs = engine::Inputs {
            files: core.library.image_states(core),
            script_results: std::mem::take(&mut *self.script_results.lock().unwrap_or_else(|e| e.into_inner())),
            retry_scripts: self.retry_scripts.swap(false, Ordering::SeqCst),
        };
        let outcome = tokio::task::spawn_blocking(move || {
            let mut slot = ledger.lock().unwrap_or_else(|e| e.into_inner());
            let ledger = match loaded(&mut slot, &path) {
                Ok(l) => l,
                Err(e) => {
                    let detail = clean_text(
                        &format!("the configurations record on this device cannot be read right now ({e}); nothing is changed until it can"),
                        300,
                        false,
                    );
                    return engine::Outcome {
                        reports: engine::skipped_reports(&items, None, &detail),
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
        self.publish(core, outcome.reports).await;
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

    /// Whether the ledger is waiting to be read again.
    fn ledger_unread(&self) -> bool {
        self.ledger.lock().unwrap_or_else(|e| e.into_inner()).is_none()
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

/// The ledger, read now if it could not be read before. An error leaves the slot empty: the caller runs nothing.
fn loaded<'a>(slot: &'a mut Option<Ledger>, path: &std::path::Path) -> Result<&'a mut Ledger, String> {
    if slot.is_none() {
        *slot = Some(Ledger::load(path)?);
    }
    Ok(slot.as_mut().expect("just set"))
}

/// Asks the server over the live connection (16.19).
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
