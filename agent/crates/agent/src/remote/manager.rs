//! The state machine for ITKJ Remote.
//!
//! One [`Manager`] owns everything the agent does with the module. All of
//! its operations take the same lock, so an install, a configuration, and an
//! arm request never run into each other. The rules it keeps:
//!
//! - The module is **disarmed** whenever no session is armed: approval by
//!   password only, the permanent password only, and no password set, so
//!   every login fails. Installing, configuring, a failed arm, the end of a
//!   session's time limit, a `disarm` message, the agent's start, and a
//!   policy that turns remote access off all end in that state.
//! - At most one session is armed. A new `arm` replaces the previous one.
//! - A session password is passed to the module's program and to nothing
//!   else: not to a log, a file, or an error text.
//! - Everything that touches the machine needs a [`SystemChange`], so in
//!   safe mode the module's program is never even started.

use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use kajigger_common::paths::remote::SETUP_FILE;
use kajigger_common::policy::{RemoteAccess, RemotePackage, RemotePolicy};
use kajigger_common::protocol::{
    RemoteInventory, RemoteMode, RemoteServiceState, RemoteState, SessionPassword, NOBODY_SIGNED_IN_TO_ACCEPT,
    SAFE_MODE_REMOTE_MESSAGE,
};
use kajigger_common::validate::{clean_text, is_sha256_hex};
use tokio::time::Instant;

use super::parse::{self, RENDEZVOUS_OPTION, TOKEN_KEY_OPTION};
use super::runner::{ModuleRunner, PackageSource, Switch};
use super::state::{config_hash, StateFile};
use crate::config::Secret;
use crate::safety::{SafeMode, SystemChange};

/// `remote_state` error when an arm request cannot be looked at in time.
pub const BUSY: &str = "ITKJ Remote is being installed or configured; try again in a few minutes";
/// `remote_state` error when the module took too long to arm.
pub const TOO_SLOW: &str = "ITKJ Remote did not answer in time";

/// Waiting times. Tests shorten nothing: they run on a paused clock.
#[derive(Debug, Clone)]
pub struct Timing {
    /// The setup file and the work it starts get this long together...
    pub install_total: Duration,
    /// ...and the work at least this long after the setup file itself ended.
    pub settle: Duration,
    /// Once the new program file is there, the installer has this long to
    /// start the service before the agent does it.
    pub service_grace: Duration,
    /// How often the machine is looked at while waiting.
    pub poll: Duration,
    /// How long the program may take to disappear after its uninstaller ended.
    pub removal: Duration,
    /// The module may not answer right after an install or a service start;
    /// configuring is tried this many times, this far apart.
    pub configure_attempts: u32,
    pub configure_pause: Duration,
    /// An arm request is answered within this time of its arrival. The
    /// server stops waiting after 30 seconds.
    pub arm_budget: Duration,
    /// Time limit of a session when the server names none, and the bounds for the one it names.
    pub default_ttl: Duration,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    /// Wait after a failed install before the same package is tried again;
    /// doubles with every failure up to `install_retry_max`.
    pub install_retry: Duration,
    pub install_retry_max: Duration,
    /// How long an inventory request waits for a running operation before it reports what was last known.
    pub inventory_wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            install_total: Duration::from_secs(300),
            settle: Duration::from_secs(120),
            service_grace: Duration::from_secs(60),
            poll: Duration::from_secs(2),
            removal: Duration::from_secs(60),
            configure_attempts: 3,
            configure_pause: Duration::from_secs(5),
            arm_budget: Duration::from_secs(25),
            default_ttl: Duration::from_secs(120),
            min_ttl: Duration::from_secs(10),
            max_ttl: Duration::from_secs(3600),
            install_retry: Duration::from_secs(600),
            install_retry_max: Duration::from_secs(6 * 3600),
            inventory_wait: Duration::from_secs(5),
        }
    }
}

impl Timing {
    fn ttl(&self, seconds: u64) -> Duration {
        if seconds == 0 {
            self.default_ttl
        } else {
            Duration::from_secs(seconds).clamp(self.min_ttl, self.max_ttl)
        }
    }
}

/// What the manager has to say to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    State(RemoteState),
    Inventory(RemoteInventory),
}

pub type Sink = Box<dyn Fn(Outgoing) + Send + Sync>;

/// An `arm` message.
#[derive(Debug, Clone)]
pub struct ArmRequest {
    pub session_id: String,
    pub mode: RemoteMode,
    pub password: SessionPassword,
    pub ttl_seconds: u64,
    /// When the message arrived; the answer is due `arm_budget` later.
    pub received: Instant,
}

struct Armed {
    session_id: String,
    /// Tells this arming from later ones, so an old timer never closes a new session.
    generation: u64,
}

struct Backoff {
    package: String,
    failures: u32,
    until: Instant,
}

#[derive(Default)]
struct Inner {
    state: StateFile,
    armed: Option<Armed>,
    generation: u64,
    /// Why the module could not be disarmed. It is tried again until it works.
    close_error: Option<String>,
    /// Safe mode kept the agent from doing what the policy asks.
    safe_refused: bool,
    started: bool,
    backoff: Option<Backoff>,
    /// The installer's firewall rules were looked for in this run of the agent (after an install, they are again).
    firewall_checked: bool,
}

/// Where the ID in an inventory report comes from.
enum IdSource {
    /// Ask the module (starts its program once).
    Read,
    /// It was read a moment ago.
    Known(String),
    /// Whatever was reported last; for reports about something else.
    Last,
}

/// Why a reconciliation stopped early.
enum Stop {
    /// Safe mode; reported through the inventory, nothing is stored.
    Refused,
    /// A failed install is not due to be tried again yet; the stored error stands.
    Waiting,
    Failed(String),
}

impl From<String> for Stop {
    fn from(error: String) -> Stop {
        Stop::Failed(error)
    }
}

pub struct Manager {
    runner: Box<dyn ModuleRunner>,
    source: Box<dyn PackageSource>,
    safe: SafeMode,
    state_file: PathBuf,
    tmp_dir: PathBuf,
    timing: Timing,
    inner: tokio::sync::Mutex<Inner>,
    sink: StdMutex<Option<Sink>>,
    last_reported: StdMutex<Option<RemoteInventory>>,
    /// Signaled when the module could not be disarmed, so the upkeep task
    /// tries again soon instead of at its next regular round.
    pub close_failed: tokio::sync::Notify,
    /// Only the installed service installs the module. A foreground run's
    /// data folder can be anywhere, and an elevated foreground run would
    /// start the installer from a folder others may be able to write to.
    may_install: std::sync::atomic::AtomicBool,
    me: Weak<Manager>,
}

/// Why a foreground run leaves the module as it is.
pub const FOREGROUND_DOES_NOT_INSTALL: &str =
    "this agent runs in the foreground; only the installed service installs or upgrades ITKJ Remote";

/// The refusal of a prompt session without a one-session password: the
/// module refuses every connection in click mode without one.
pub const PROMPT_NEEDS_PASSWORD: &str =
    "the server sent no password for this session, and ITKJ Remote only asks the signed-in user after the viewer gives one";

/// The refusal of an unattended session while someone is signed in to a
/// device whose policy then asks that person.
pub const SIGNED_IN_USER_MUST_ACCEPT: &str =
    "someone has signed in to this device, and its policy then requires them to accept the connection; ask again";

/// The two options of the disarmed state: connections are approved by
/// password only, and only by the permanent password. With no password set
/// (the third part of the state), every login then fails. These are also the
/// module's own defaults.
const DISARMED_OPTIONS: [(&str, &str); 2] = [
    ("approve-mode", "password"),
    ("verification-method", "use-permanent-password"),
];

/// What a session may use, from the policy: (option, on).
fn permissions(policy: &RemotePolicy) -> [(&'static str, bool); 3] {
    [
        ("enable-clipboard", policy.clipboard),
        ("enable-file-transfer", policy.file_transfer),
        ("enable-audio", policy.audio),
    ]
}

/// What a session may not use whatever the policy says: the terminal (it
/// runs as the signed-in user or as SYSTEM), TCP tunnels (they reach any
/// address the device can reach), the camera, the remote printer, restarting
/// the device from the viewer, recording on the technician's side, and
/// blocking the user's input. The session token denies each of these per
/// connection, and current module builds default them to N; writing N covers
/// a module built before those defaults, where an unset option means on.
const OFF_PERMISSIONS: [&str; 7] = [
    "enable-terminal",
    "enable-tunnel",
    "enable-camera",
    "enable-remote-printer",
    "enable-remote-restart",
    "enable-record-session",
    "enable-block-input",
];

/// What the agent pins: no direct connections that bypass the rendezvous
/// server, no updates from the module's upstream, and no changing its
/// settings from the far end.
///
/// The module's own build fixes the same three values so that nothing can
/// change them, and then these writes change nothing either. They are made
/// all the same, for a build that does not. All three are off unless
/// someone turned them on, so a write that is refused does not fail the
/// configuration; it is logged.
fn pinned_switches() -> [Switch; 3] {
    [
        Switch::set("direct-server", "N"),
        Switch::set("allow-auto-update", "N"),
        Switch::set("allow-remote-config-modification", "N"),
    ]
}

/// The first ITKJ Remote release that reads the session password from
/// standard input (`--password-stdin`, client patch 0052).
const PASSWORD_STDIN_SINCE: &str = "1.5.3-itkj.7";

/// The switch that sets a session's password. A module the agent installed
/// from release [`PASSWORD_STDIN_SINCE`] on gets it on standard input, so it
/// never appears on a command line, where process auditing with command
/// lines and security products would record it. An older module, or one of
/// unknown version (installed some other way), only takes it as an
/// argument; given an argument it does not know, it would open its user
/// interface and never end.
fn password_switch(state: &StateFile, password: Secret) -> Switch {
    match state.package_version.as_deref() {
        Some(version) if !module_version_older(version, PASSWORD_STDIN_SINCE) => Switch::SetPasswordStdin(password),
        _ => Switch::SetPassword(password),
    }
}

fn usable_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= 128 && !password.chars().any(char::is_control)
}

/// True when module version `a` sorts before `b` (semantic versioning: the
/// numbers, then a prerelease before its release, then the prerelease's
/// dot-separated parts, numbers by value: `1.5.3-itkj.10` is newer than
/// `1.5.3-itkj.9`). Versions that cannot be read count as older.
pub(crate) fn module_version_older(a: &str, b: &str) -> bool {
    use std::cmp::Ordering;
    fn split(v: &str) -> Option<(Vec<u64>, Vec<&str>)> {
        let v = v.split('+').next().unwrap_or(v);
        let (core, pre) = v.split_once('-').unwrap_or((v, ""));
        let numbers = core
            .split('.')
            .map(|p| p.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()?;
        if numbers.is_empty() || numbers.len() > 4 {
            return None;
        }
        let pre = if pre.is_empty() {
            Vec::new()
        } else {
            pre.split('.').collect()
        };
        Some((numbers, pre))
    }
    let (Some((an, ap)), Some((bn, bp))) = (split(a), split(b)) else {
        return a != b;
    };
    let mut order = an.cmp(&bn);
    if order == Ordering::Equal {
        order = match (ap.is_empty(), bp.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                let mut o = Ordering::Equal;
                for (x, y) in ap.iter().zip(bp.iter()) {
                    o = match (x.parse::<u64>(), y.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => x.cmp(y),
                    };
                    if o != Ordering::Equal {
                        break;
                    }
                }
                if o == Ordering::Equal {
                    ap.len().cmp(&bp.len())
                } else {
                    o
                }
            }
        };
    }
    order == Ordering::Less
}

fn valid_package(package: &RemotePackage) -> bool {
    crate::selfupdate::is_valid_version(&package.version)
        && is_sha256_hex(&package.sha256)
        && !package.url.trim().is_empty()
}

impl Manager {
    pub fn new(
        runner: Box<dyn ModuleRunner>,
        source: Box<dyn PackageSource>,
        safe: SafeMode,
        state_file: PathBuf,
        tmp_dir: PathBuf,
    ) -> Arc<Manager> {
        Manager::with_timing(runner, source, safe, state_file, tmp_dir, Timing::default())
    }

    pub fn with_timing(
        runner: Box<dyn ModuleRunner>,
        source: Box<dyn PackageSource>,
        safe: SafeMode,
        state_file: PathBuf,
        tmp_dir: PathBuf,
        timing: Timing,
    ) -> Arc<Manager> {
        let state = StateFile::load(&state_file);
        Arc::new_cyclic(|me| Manager {
            runner,
            source,
            safe,
            state_file,
            tmp_dir,
            timing,
            inner: tokio::sync::Mutex::new(Inner {
                state,
                ..Inner::default()
            }),
            sink: StdMutex::new(None),
            may_install: std::sync::atomic::AtomicBool::new(true),
            last_reported: StdMutex::new(None),
            close_failed: tokio::sync::Notify::new(),
            me: me.clone(),
        })
    }

    /// Where `remote_state` answers and inventory reports go.
    pub fn set_sink(&self, sink: Sink) {
        *self.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    fn emit(&self, outgoing: Outgoing) {
        if let Some(sink) = self.sink.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            sink(outgoing);
        }
    }

    /// The gate for everything the policy asks for. In safe mode the refusal
    /// is remembered for the inventory and logged once.
    fn permit(&self, inner: &mut Inner, what: &str) -> Result<SystemChange, Stop> {
        if self.safe.is_enabled() && inner.safe_refused {
            return Err(Stop::Refused);
        }
        match self.safe.authorize(what) {
            Ok(permit) => {
                inner.safe_refused = false;
                Ok(permit)
            }
            Err(_) => {
                inner.safe_refused = true;
                Err(Stop::Refused)
            }
        }
    }

    // ------------------------------------------------------------ switches

    async fn read(&self, permit: &SystemChange, switch: Switch) -> Result<String, String> {
        self.runner.run_switch(permit, &switch).await
    }

    /// Runs a switch that changes a setting and checks the module's answer.
    async fn write(&self, permit: &SystemChange, switch: Switch) -> Result<(), String> {
        let output = self.runner.run_switch(permit, &switch).await?;
        match &switch {
            Switch::SetPassword(_) | Switch::SetPasswordStdin(_) => parse::check_done(&output),
            other => parse::check_silent(&other.name(), &output),
        }
    }

    /// Reads an option back. The module prints nothing for a write whether
    /// or not it took (a value its build fixes stays as it is, silently), so
    /// a setting the agent depends on is only known once it has been read.
    async fn option(&self, permit: &SystemChange, key: &'static str) -> Result<String, String> {
        parse::option_value(&self.read(permit, Switch::GetOption(key)).await?)
    }

    /// Writes an option and reads it back; `holds` says whether the value
    /// that is there now will do.
    async fn set_option(
        &self,
        permit: &SystemChange,
        key: &'static str,
        value: &str,
        holds: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        self.write(permit, Switch::set(key, value)).await?;
        let now = self.option(permit, key).await?;
        if holds(&now) {
            Ok(())
        } else {
            Err(format!(
                "ITKJ Remote did not keep {key} {value} (it reports \"{}\")",
                clean_text(&now, 60, false)
            ))
        }
    }

    /// Sets one option of the disarmed state. These values are the
    /// module's own defaults, so when a write is accepted in silence but
    /// the value is not there afterward, removing the stored one (an empty
    /// value) gets there too. A write the module answers with an error is a
    /// failure at once.
    async fn set_disarmed_option(
        &self,
        permit: &SystemChange,
        key: &'static str,
        value: &'static str,
    ) -> Result<(), String> {
        self.write(permit, Switch::set(key, value)).await?;
        if self.option(permit, key).await? == value {
            return Ok(());
        }
        self.set_option(permit, key, "", |now| now == value)
            .await
            .map_err(|_| format!("ITKJ Remote did not keep {key} {value}"))
    }

    /// Puts the module into the disarmed state. Every step is tried even
    /// when an earlier one failed, because each closes one way in.
    async fn disarm_module(&self, inner: &mut Inner, permit: &SystemChange) -> Result<(), String> {
        if !self.runner.is_installed() {
            inner.close_error = None;
            return Ok(());
        }
        let mut first_error = None;
        for (key, value) in DISARMED_OPTIONS {
            if let Err(e) = self.set_disarmed_option(permit, key, value).await {
                first_error.get_or_insert(e);
            }
        }
        if let Err(e) = self.write(permit, Switch::clear_password()).await {
            first_error.get_or_insert(e);
        }
        match first_error {
            None => {
                inner.close_error = None;
                Ok(())
            }
            Some(e) => {
                let error = format!("ITKJ Remote could not be disarmed: {e}");
                inner.close_error = Some(error.clone());
                self.close_failed.notify_one();
                Err(error)
            }
        }
    }

    /// Tells the server how the session that just ended was closed.
    fn announce_closed(&self, session: Option<Armed>, result: &Result<(), String>) {
        if let Some(session) = session {
            self.emit(Outgoing::State(match result {
                Ok(()) => RemoteState::disarmed(&session.session_id),
                Err(e) => RemoteState::failed(&session.session_id, e.clone()),
            }));
        }
    }

    /// Forgets the armed session (and thereby its timer).
    fn take_session(inner: &mut Inner) -> Option<Armed> {
        let session = inner.armed.take();
        if session.is_some() {
            inner.generation += 1;
        }
        session
    }

    /// Disarms the module and announces the end of the armed session, if any.
    async fn close_session(&self, inner: &mut Inner) -> Result<(), String> {
        let session = Self::take_session(inner);
        let result = match self.safe.authorize("disarm ITKJ Remote") {
            Ok(permit) => self.disarm_module(inner, &permit).await,
            Err(refused) => Err(refused.to_string()),
        };
        self.announce_closed(session, &result);
        result
    }

    // ----------------------------------------------------------- inventory

    async fn read_id(&self) -> Option<String> {
        // Never in safe mode: the module's program is not started there at all.
        if self.safe.is_enabled() {
            return None;
        }
        let permit = self.safe.authorize("read the ITKJ Remote ID").ok()?;
        match self
            .read(&permit, Switch::GetId)
            .await
            .and_then(|out| parse::parse_id(&out))
        {
            Ok(id) => Some(id),
            Err(e) => {
                log::debug!(target: "remote", "the ITKJ Remote ID could not be read: {e}");
                None
            }
        }
    }

    async fn snapshot(&self, inner: &Inner, id: IdSource) -> RemoteInventory {
        let installed = self.runner.is_installed();
        let id = match id {
            _ if !installed => None,
            IdSource::Known(id) => Some(id),
            IdSource::Read => self.read_id().await,
            IdSource::Last => self
                .last_reported
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .and_then(|last| last.id.clone()),
        };
        let error = if inner.safe_refused {
            Some(SAFE_MODE_REMOTE_MESSAGE.to_string())
        } else {
            inner.state.last_error.clone().or_else(|| inner.close_error.clone())
        };
        RemoteInventory {
            installed,
            version: if installed {
                inner.state.package_version.clone()
            } else {
                None
            },
            id,
            service: self.runner.service_state(),
            configured: installed && inner.state.config_hash.is_some(),
            error,
        }
    }

    /// Sends the inventory section when it differs from what was last sent.
    async fn report(&self, inner: &Inner, id: IdSource) {
        self.report_if(inner, id, false).await;
    }

    /// Sends the inventory section when it differs from what was last sent, or always with `always`.
    async fn report_if(&self, inner: &Inner, id: IdSource, always: bool) {
        let snapshot = self.snapshot(inner, id).await;
        let changed = {
            let mut last = self.last_reported.lock().unwrap_or_else(|e| e.into_inner());
            let changed = last.as_ref() != Some(&snapshot);
            *last = Some(snapshot.clone());
            changed
        };
        if changed || always {
            self.emit(Outgoing::Inventory(snapshot));
        }
    }

    /// The `remote` inventory section as it is now. While a long operation
    /// (an install) is running, this is what was last reported; `None` when
    /// nothing has been reported yet.
    pub async fn inventory(&self) -> Option<RemoteInventory> {
        match tokio::time::timeout(self.timing.inventory_wait, self.inner.lock()).await {
            Ok(inner) => {
                let snapshot = self.snapshot(&inner, IdSource::Read).await;
                *self.last_reported.lock().unwrap_or_else(|e| e.into_inner()) = Some(snapshot.clone());
                Some(snapshot)
            }
            Err(_) => self.last_reported.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    // ------------------------------------------------------------- startup

    /// Disarms the module once when the agent starts: whatever a previous
    /// run left armed, nobody is watching its time limit any more.
    /// For a run that is not the installed service: never install or upgrade the module.
    pub fn forbid_install(&self) {
        self.may_install.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub async fn startup(&self) {
        let mut inner = self.inner.lock().await;
        if std::mem::replace(&mut inner.started, true) || !self.runner.is_installed() {
            return;
        }
        let Ok(permit) = self.permit(&mut inner, "disarm ITKJ Remote at startup") else {
            return;
        };
        match self.disarm_module(&mut inner, &permit).await {
            Ok(()) => log::info!(target: "remote", "ITKJ Remote was disarmed at startup"),
            Err(e) => log::warn!(target: "remote", "{e} (at startup; it will be tried again)"),
        }
    }

    /// Tries again to disarm a module that could not be disarmed earlier.
    /// Returns true while that is still owed.
    pub async fn retry_close(&self) -> bool {
        let mut inner = self.inner.lock().await;
        if inner.close_error.is_none() {
            return false;
        }
        let Ok(permit) = self.safe.authorize("disarm ITKJ Remote") else {
            return false;
        };
        if self.disarm_module(&mut inner, &permit).await.is_ok() {
            log::info!(target: "remote", "ITKJ Remote is disarmed now");
            self.report(&inner, IdSource::Last).await;
        }
        inner.close_error.is_some()
    }

    /// When the agent stops, nothing would end an armed session's time
    /// limit, so the module is disarmed now. Skipped while another operation runs.
    pub async fn shutdown(&self) {
        // Waits for whatever the module is busy with (arming, for example); the caller bounds the wait
        // (SHUTDOWN_BUDGET). What is still armed after that is disarmed at the next start.
        let mut inner = self.inner.lock().await;
        if inner.armed.is_none() {
            return;
        }
        log::info!(target: "remote", "the agent is stopping: disarming ITKJ Remote");
        if let Err(e) = self.close_session(&mut inner).await {
            log::warn!(target: "remote", "{e}");
        }
    }

    // ----------------------------------------------------------- reconcile

    /// Makes the machine match the policy: install or upgrade, configure,
    /// or close and remove. Reports the inventory when something changed.
    pub async fn reconcile(&self, policy: &RemotePolicy) {
        let mut inner = self.inner.lock().await;
        let before = inner.state.clone();
        let refused_before = inner.safe_refused;
        let worked = match self.reconcile_steps(&mut inner, policy).await {
            Ok(worked) => {
                // The machine matches the policy: nothing failed and nothing was withheld.
                inner.state.last_error = None;
                inner.safe_refused = false;
                worked
            }
            Err(Stop::Refused) | Err(Stop::Waiting) => false,
            Err(Stop::Failed(error)) => {
                if inner.state.last_error.as_deref() != Some(error.as_str()) {
                    log::error!(target: "remote", "{error}");
                }
                inner.state.last_error = Some(error);
                true
            }
        };
        if inner.state != before {
            inner.state.save(&self.state_file);
        }
        let never_reported = self.last_reported.lock().unwrap_or_else(|e| e.into_inner()).is_none();
        // A rewritten configuration is reported even when the section reads the same: the server counts a device as
        // having taken new settings only once a report arrives after the change ("devices still to confirm", which
        // an administrator waits for before rolling the rendezvous server back). Before agent 0.1.23 that report
        // came with the next periodic inventory, up to an hour later.
        let rewritten = inner.state.config_hash != before.config_hash
            || inner.state.package_version != before.package_version;
        if worked || never_reported || inner.state != before || inner.safe_refused || refused_before {
            self.report_if(&inner, IdSource::Read, rewritten).await;
        }
    }

    async fn reconcile_steps(&self, inner: &mut Inner, policy: &RemotePolicy) -> Result<bool, Stop> {
        let installed = self.runner.is_installed();
        if !policy.enabled {
            return self.reconcile_disabled(inner, installed).await;
        }
        if !valid_package(&policy.package) {
            return Err(Stop::Failed(
                "the ITKJ Remote package details in the policy are not valid".to_string(),
            ));
        }
        let hash = config_hash(policy);
        let mut needs_install =
            !installed || inner.state.package_version.as_deref() != Some(policy.package.version.as_str());
        // A package older than the installed module is refused unless the server asks for the downgrade. The installed
        // module then stays, and its settings are still kept current, since none of them depends on the package: above
        // all the token key, which has to be cleared before the rendezvous server is rolled back to one that does not
        // forward tokens (review pass 3). The refusal is still the error reported.
        let mut refused_package = None;
        if needs_install && installed {
            if let Some(old) = inner.state.package_version.as_deref() {
                if module_version_older(&policy.package.version, old) && !policy.package.allow_downgrade {
                    refused_package = Some(format!(
                        "ITKJ Remote {} is older than the installed {old}, and the server did not ask for a downgrade",
                        policy.package.version
                    ));
                    needs_install = false;
                }
            }
        }
        let needs_configure = needs_install || inner.state.config_hash.as_deref() != Some(hash.as_str());
        let service_down = !needs_install && self.runner.service_state() != RemoteServiceState::Running;
        let needs_close = inner.close_error.is_some();
        if !(needs_install || needs_configure || service_down || needs_close) {
            // A module installed before agent 0.1.21 may still have its installer's firewall rules. Removed once per run
            // of the agent; never in safe mode, and without counting as a refusal there (nothing else was asked).
            if installed && !inner.firewall_checked && !self.safe.is_enabled() {
                if let Ok(permit) = self.safe.authorize("remove the ITKJ Remote installer's firewall rules") {
                    self.remove_firewall_rules(inner, &permit).await;
                }
            }
            return match refused_package {
                Some(error) => Err(Stop::Failed(error)),
                None => Ok(false),
            };
        }

        if needs_install && !self.may_install.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Stop::Failed(FOREGROUND_DOES_NOT_INSTALL.to_string()));
        }
        let permit = self.permit(inner, "install or configure ITKJ Remote")?;
        if needs_install {
            let key = format!(
                "{}:{}",
                policy.package.version,
                policy.package.sha256.to_ascii_lowercase()
            );
            if inner
                .backoff
                .as_ref()
                .is_some_and(|b| b.package == key && Instant::now() < b.until)
            {
                return Err(Stop::Waiting);
            }
            match self.install(inner, &permit, policy, installed).await {
                Ok(()) => {
                    inner.backoff = None;
                    // An older package may ignore FIREWALLRULES=0: its rules are looked for again below.
                    inner.firewall_checked = false;
                }
                Err(error) => {
                    let failures = match &inner.backoff {
                        Some(b) if b.package == key => b.failures + 1,
                        _ => 1,
                    };
                    let wait = self
                        .timing
                        .install_retry
                        .saturating_mul(1u32 << (failures - 1).min(16))
                        .min(self.timing.install_retry_max);
                    log::warn!(
                        target: "remote",
                        "installing ITKJ Remote failed ({failures} in a row); the next attempt is in {} minutes",
                        wait.as_secs() / 60
                    );
                    inner.backoff = Some(Backoff {
                        package: key,
                        failures,
                        until: Instant::now() + wait,
                    });
                    return Err(Stop::Failed(error));
                }
            }
        } else if service_down {
            let created = self
                .runner
                .ensure_service(&permit)
                .await
                .map_err(|e| format!("the ITKJ Remote service is not running and could not be started: {e}"))?;
            log::warn!(
                target: "remote",
                "the ITKJ-Remote service was not running; the agent {} it",
                if created { "created and started" } else { "started" }
            );
        }
        if needs_configure {
            self.configure(inner, &permit, policy, &hash).await?;
        } else if needs_close {
            self.disarm_module(inner, &permit).await?;
        }
        if !inner.firewall_checked {
            self.remove_firewall_rules(inner, &permit).await;
        }
        match refused_package {
            Some(error) => Err(Stop::Failed(error)),
            None => Ok(true),
        }
    }

    /// Removes the firewall rules the module's installer added (review pass 2, F1). Every session is started by the
    /// device itself (a TCP punch it makes outward) or goes through the relay, which the lab run of 2026-12-06 showed
    /// working without them; an inbound rule only exposed the module's direct-connection listener on every network
    /// the device joins. A failure is logged and tried again at the next start of the agent, not at every reconcile.
    async fn remove_firewall_rules(&self, inner: &mut Inner, permit: &SystemChange) {
        match self.runner.remove_firewall_rules(permit).await {
            Ok(0) => {}
            Ok(n) => log::info!(target: "remote", "removed {n} firewall rule(s) the ITKJ Remote installer had added"),
            Err(e) => log::warn!(target: "remote", "the ITKJ Remote installer's firewall rules could not be removed: {e}"),
        }
        inner.firewall_checked = true;
    }

    /// The policy turns remote access off: a session ends, the module is
    /// closed, and a module the agent installed is removed.
    async fn reconcile_disabled(&self, inner: &mut Inner, installed: bool) -> Result<bool, Stop> {
        if !installed {
            // Nothing is on the machine. Forget what was known about an earlier copy.
            let session = Self::take_session(inner);
            let had_session = session.is_some();
            self.announce_closed(session, &Ok(()));
            inner.close_error = None;
            inner.safe_refused = false;
            let remembered = inner.state.package_version.is_some()
                || inner.state.installed_by_agent
                || inner.state.config_hash.is_some();
            inner.state.package_version = None;
            inner.state.installed_by_agent = false;
            inner.state.config_hash = None;
            return Ok(remembered || had_session);
        }
        let opened_by_agent = inner.armed.is_some() || inner.close_error.is_some() || inner.state.config_hash.is_some();
        if !inner.state.installed_by_agent && !opened_by_agent {
            // A copy the agent neither installed nor configured is left alone.
            return Ok(false);
        }
        let permit = self.permit(inner, "close or remove ITKJ Remote")?;
        let removed = self
            .close_or_remove(inner, &permit, "remote access is disabled by policy")
            .await?;
        if !removed {
            // No longer kept configured.
            inner.state.config_hash = None;
        }
        Ok(true)
    }

    /// Closes the module and, when the agent installed it, removes it.
    /// Returns true when it was removed.
    async fn close_or_remove(&self, inner: &mut Inner, permit: &SystemChange, why: &str) -> Result<bool, String> {
        let session = Self::take_session(inner);
        // Disarm first even when the program is about to go: its settings
        // stay on the disk and would be found by a later installation.
        let closed = self.disarm_module(inner, permit).await;
        self.announce_closed(session, &closed);
        if !inner.state.installed_by_agent {
            closed?;
            log::info!(
                target: "remote",
                "{why}: ITKJ Remote was disarmed and left installed, because the agent did not install it"
            );
            return Ok(false);
        }
        log::info!(target: "remote", "{why}: removing ITKJ Remote");
        self.runner
            .uninstall(permit)
            .await
            .map_err(|e| format!("ITKJ Remote could not be removed: {e}"))?;
        // The uninstaller returns at once (with an exit code that says
        // nothing); the program and its service are gone some twenty seconds later.
        let deadline = Instant::now() + self.timing.removal;
        while self.runner.is_installed() || self.runner.service_state() != RemoteServiceState::Missing {
            if Instant::now() >= deadline {
                return Err(if self.runner.is_installed() {
                    "the ITKJ Remote uninstaller finished but the program is still installed".to_string()
                } else {
                    "the ITKJ Remote uninstaller finished but its service is still there".to_string()
                });
            }
            tokio::time::sleep(self.timing.poll).await;
        }
        // What the uninstaller leaves: the module's ID, keys, settings, and logs.
        if let Err(e) = self.runner.remove_module_data(permit).await {
            log::warn!(target: "remote", "the data ITKJ Remote left behind could not be deleted: {e}");
        }
        inner.state.package_version = None;
        inner.state.installed_by_agent = false;
        inner.state.config_hash = None;
        inner.close_error = None;
        inner.state.save(&self.state_file);
        log::info!(target: "remote", "ITKJ Remote was removed");
        Ok(true)
    }

    /// For `itkj-agent uninstall`: closes the module and removes it when the
    /// agent installed it. Returns a line for the person uninstalling.
    pub async fn retire(&self) -> Result<Option<&'static str>, String> {
        let mut inner = self.inner.lock().await;
        if !self.runner.is_installed() {
            return Ok(None);
        }
        let permit = self
            .safe
            .authorize("close or remove ITKJ Remote")
            .map_err(|refused| refused.to_string())?;
        let removed = self
            .close_or_remove(&mut inner, &permit, "the agent is being uninstalled")
            .await?;
        Ok(Some(if removed {
            "ITKJ Remote was removed."
        } else {
            "ITKJ Remote was disarmed and left installed (the agent did not install it)."
        }))
    }

    /// Installs or upgrades the module, and cleans up after the setup file
    /// whether or not that worked.
    async fn install(
        &self,
        inner: &mut Inner,
        permit: &SystemChange,
        policy: &RemotePolicy,
        was_installed: bool,
    ) -> Result<(), String> {
        let result = self.install_steps(inner, permit, policy, was_installed).await;
        if let Err(e) = self.runner.remove_setup_leftovers(permit).await {
            log::warn!(target: "remote", "what the ITKJ Remote setup file unpacked could not be deleted: {e}");
        }
        result
    }

    /// Downloads the package, runs it, and checks the result by looking at
    /// the machine: the setup file's exit code and what it prints on a good
    /// run say nothing.
    async fn install_steps(
        &self,
        inner: &mut Inner,
        permit: &SystemChange,
        policy: &RemotePolicy,
        was_installed: bool,
    ) -> Result<(), String> {
        let version = policy.package.version.as_str();
        match (was_installed, inner.state.package_version.as_deref()) {
            (false, _) => log::info!(target: "remote", "installing ITKJ Remote {version}"),
            (true, Some(old)) if module_version_older(version, old) => {
                log::info!(target: "remote", "going back from ITKJ Remote {old} to {version}, as the server asked")
            }
            (true, Some(old)) => log::info!(target: "remote", "upgrading ITKJ Remote from {old} to {version}"),
            (true, None) => {
                log::info!(target: "remote", "replacing an ITKJ Remote of unknown version with {version}")
            }
        }
        let before = self.runner.installed_fingerprint();

        std::fs::create_dir_all(&self.tmp_dir)
            .map_err(|e| format!("the agent's temporary folder could not be created: {e}"))?;
        let setup = self.tmp_dir.join(SETUP_FILE);
        let _ = std::fs::remove_file(&setup);
        self.source
            .fetch(&policy.package, &setup)
            .await
            .map_err(|e| format!("the ITKJ Remote package could not be downloaded: {e}"))?;
        // A package the server marked as signed must be signed by a publisher
        // it named; otherwise it is deleted without being run.
        if let Err(e) = self.source.verify(&policy.package, &setup).await {
            let _ = std::fs::remove_file(&setup);
            return Err(format!("the ITKJ Remote package was refused: {e}"));
        }

        let started = Instant::now();
        let ran = self.runner.run_setup(permit, &setup).await;
        if let Err(e) = std::fs::remove_file(&setup) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!(target: "remote", "the ITKJ Remote setup file could not be deleted: {e}");
            }
        }
        let output = ran.map_err(|e| format!("the ITKJ Remote installer failed: {e}"))?;
        let said = parse::installer_complaint(&output)
            .map(|line| format!(" (it reported: {line})"))
            .unwrap_or_default();

        // The setup file can end before its work is done. Wait until the
        // program file is a new one and the service runs. Once the file is
        // there, the installer gets a little longer to start the service;
        // after that the agent does it (below).
        let deadline = (started + self.timing.install_total).max(Instant::now() + self.timing.settle);
        let mut replaced_at: Option<Instant> = None;
        let (replaced, service) = loop {
            let replaced = self
                .runner
                .installed_fingerprint()
                .is_some_and(|now| before.as_ref() != Some(&now));
            let service = self.runner.service_state();
            let now = Instant::now();
            if replaced && replaced_at.is_none() {
                replaced_at = Some(now);
            }
            let service_overdue = replaced_at.is_some_and(|at| now >= at + self.timing.service_grace);
            if (replaced && service == RemoteServiceState::Running) || service_overdue || now >= deadline {
                break (replaced, service);
            }
            tokio::time::sleep(self.timing.poll).await;
        };
        if !self.runner.is_installed() {
            return Err(format!(
                "the ITKJ Remote installer finished but the program is not installed{said}"
            ));
        }
        if !replaced {
            return Err(format!(
                "the ITKJ Remote installer finished but the installed program was not replaced{said}"
            ));
        }
        if !said.is_empty() {
            log::warn!(target: "remote", "the ITKJ Remote installer installed the program but complained{said}");
        }
        if !was_installed {
            inner.state.installed_by_agent = true;
        }
        // Whatever was configured before is not known to hold for the new copy.
        inner.state.config_hash = None;
        inner.state.save(&self.state_file);

        if service != RemoteServiceState::Running {
            let created = self
                .runner
                .ensure_service(permit)
                .await
                .map_err(|e| format!("ITKJ Remote was installed but its service could not be started: {e}"))?;
            log::warn!(
                target: "remote",
                "the installer copied ITKJ Remote but left its service {}; the agent {} it",
                if service == RemoteServiceState::Missing { "missing" } else { "stopped" },
                if created { "created and started" } else { "started" }
            );
            if self.runner.service_state() != RemoteServiceState::Running {
                return Err("ITKJ Remote was installed but its service is not running".to_string());
            }
        }
        inner.state.package_version = Some(version.to_string());
        inner.state.save(&self.state_file);
        log::info!(target: "remote", "ITKJ Remote {version} is installed and its service is running");
        Ok(())
    }

    /// Writes the servers, the session token key, and the permission switches, reads the server
    /// address back, and leaves the module disarmed.
    async fn configure(
        &self,
        inner: &mut Inner,
        permit: &SystemChange,
        policy: &RemotePolicy,
        hash: &str,
    ) -> Result<(), String> {
        // A session that is armed ends with the old configuration.
        let session = Self::take_session(inner);
        if inner.state.config_hash.take().is_some() {
            inner.state.save(&self.state_file);
        }
        let parsed = parse::config_string(&policy.server, self.source.allows_plain_http())
            .and_then(|config| Ok((config, parse::token_key(&policy.server)?)));
        let (config, token_key) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                // Nothing can be applied, but the module is still closed.
                let closed = self.disarm_module(inner, permit).await;
                self.announce_closed(session, &closed);
                return Err(format!("ITKJ Remote was not configured: {e}"));
            }
        };
        let mut attempt = 1;
        let (applied, closed) = loop {
            let applied = self.apply_settings(permit, &config, &token_key, policy).await;
            // Closed whether or not the settings took.
            let closed = self.disarm_module(inner, permit).await;
            if (applied.is_ok() && closed.is_ok()) || attempt >= self.timing.configure_attempts {
                break (applied, closed);
            }
            attempt += 1;
            tokio::time::sleep(self.timing.configure_pause).await;
        };
        self.announce_closed(session, &closed);
        applied.map_err(|e| format!("ITKJ Remote could not be configured: {e}"))?;
        closed?;
        inner.state.config_hash = Some(hash.to_string());
        inner.state.save(&self.state_file);
        log::info!(
            target: "remote",
            "ITKJ Remote is configured for {} and disarmed",
            policy.server.rendezvous.trim()
        );
        Ok(())
    }

    async fn apply_settings(
        &self,
        permit: &SystemChange,
        config: &str,
        token_key: &str,
        policy: &RemotePolicy,
    ) -> Result<(), String> {
        self.write(permit, Switch::Config(config.to_string())).await?;
        // The key the module checks session tokens with, or none. Written either way and read back exactly: a
        // key left behind after the server stopped sending one would make the module refuse every session, and
        // a key that did not take would leave the device accepting requests the rendezvous server never checked.
        self.set_option(permit, TOKEN_KEY_OPTION, token_key, |now| now == token_key)
            .await?;
        for (key, on) in permissions(policy) {
            // The module allows a thing unless its option says N.
            if on {
                self.set_option(permit, key, "Y", |now| now != "N").await?;
            } else {
                self.set_option(permit, key, "N", |now| now == "N").await?;
            }
        }
        for key in OFF_PERMISSIONS {
            self.set_option(permit, key, "N", |now| now == "N").await?;
        }
        for switch in pinned_switches() {
            let name = switch.name();
            if let Err(e) = self.write(permit, switch).await {
                log::warn!(target: "remote", "{name} N was not written: {e}");
            }
        }
        let reported = parse::option_value(&self.read(permit, Switch::GetOption(RENDEZVOUS_OPTION)).await?)?;
        if reported != policy.server.rendezvous.trim() {
            return Err(format!(
                "it did not keep the server address (it reports \"{}\")",
                clean_text(&reported, 100, false)
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------- arm and disarm

    /// Handles an `arm` message. The answer is sent to the sink and returned.
    pub async fn arm(&self, policy: &RemotePolicy, request: ArmRequest) -> RemoteState {
        let session_id = request.session_id.clone();
        let deadline = request.received + self.timing.arm_budget;
        // A request that waited too long (behind an install, or in the queue)
        // is not started: the server has given up on it by now.
        let waited = async {
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::timeout_at(deadline, self.inner.lock()).await.ok()
        };
        let Some(mut inner) = waited.await else {
            log::warn!(target: "remote", "remote session {session_id} was not armed: another operation is running");
            let state = RemoteState::failed(&session_id, BUSY);
            self.emit(Outgoing::State(state.clone()));
            return state;
        };

        // Set as soon as the module may have been opened; a failure after that closes it again.
        let mut touched = false;
        let outcome =
            tokio::time::timeout_at(deadline, self.arm_steps(&mut inner, policy, &request, &mut touched)).await;
        let (state, id) = match outcome {
            Ok(Ok(id)) => {
                inner.generation += 1;
                let generation = inner.generation;
                inner.armed = Some(Armed {
                    session_id: session_id.clone(),
                    generation,
                });
                let ttl = self.timing.ttl(request.ttl_seconds);
                self.start_timer(generation, ttl);
                log::info!(
                    target: "remote",
                    "ITKJ Remote is armed for session {session_id} ({}) for {} seconds",
                    if request.mode == RemoteMode::Prompt { "the signed-in user is asked" } else { "unattended" },
                    ttl.as_secs()
                );
                (RemoteState::armed(&session_id, id.clone()), IdSource::Known(id))
            }
            failed => {
                let error = match failed {
                    Ok(Err(error)) => error,
                    _ => TOO_SLOW.to_string(),
                };
                log::warn!(target: "remote", "remote session {session_id} was not armed: {error}");
                if touched {
                    if let Ok(permit) = self.safe.authorize("disarm ITKJ Remote") {
                        if let Err(e) = self.disarm_module(&mut inner, &permit).await {
                            log::error!(target: "remote", "{e} (after a failed arm; it will be tried again)");
                        }
                    }
                }
                (RemoteState::failed(&session_id, error), IdSource::Last)
            }
        };
        self.emit(Outgoing::State(state.clone()));
        self.report(&inner, id).await;
        state
    }

    /// Everything between the request and an armed module. Returns the module's ID.
    async fn arm_steps(
        &self,
        inner: &mut Inner,
        policy: &RemotePolicy,
        request: &ArmRequest,
        touched: &mut bool,
    ) -> Result<String, String> {
        let permit = match self.safe.authorize("arm ITKJ Remote") {
            Ok(permit) => permit,
            Err(refused) => {
                inner.safe_refused = true;
                return Err(refused.to_string());
            }
        };
        if !policy.enabled {
            return Err("remote access is not enabled for this device".to_string());
        }
        let password = match request.mode {
            RemoteMode::Unattended => {
                if policy.access == RemoteAccess::Prompt {
                    return Err(
                        "this device's policy requires the signed-in user to accept the connection".to_string(),
                    );
                }
                // The server decides from the last heartbeat whether someone is signed in, which can be
                // a minute old. The device knows.
                if policy.access == RemoteAccess::PromptIfSignedIn && self.runner.user_signed_in() {
                    return Err(SIGNED_IN_USER_MUST_ACCEPT.to_string());
                }
                if !usable_password(request.password.expose()) {
                    return Err("the server sent no usable password for an unattended session".to_string());
                }
                Some(Secret::new(request.password.expose()))
            }
            RemoteMode::Prompt => {
                // The module asks the viewer for the one-session password before it shows the Accept prompt, so
                // the session token, which the rendezvous server sees, is not enough to reach the user. A module
                // in click mode without a password refuses every connection, so a prompt session needs one too.
                if request.password.is_empty() {
                    return Err(PROMPT_NEEDS_PASSWORD.to_string());
                }
                if !usable_password(request.password.expose()) {
                    return Err("the server sent a password for this session that cannot be used".to_string());
                }
                Some(Secret::new(request.password.expose()))
            }
            RemoteMode::Unknown => return Err("the requested mode is not supported by this agent".to_string()),
        };
        if !self.runner.is_installed() {
            return Err("ITKJ Remote is not installed on this device".to_string());
        }
        if request.mode == RemoteMode::Prompt && !self.runner.user_signed_in() {
            return Err(NOBODY_SIGNED_IN_TO_ACCEPT.to_string());
        }
        if self.runner.service_state() != RemoteServiceState::Running {
            self.runner
                .ensure_service(&permit)
                .await
                .map_err(|e| format!("the ITKJ Remote service is not running and could not be started: {e}"))?;
            log::warn!(target: "remote", "the ITKJ-Remote service was not running; the agent started it");
        }

        // The session that was armed until now ends here, whatever happens next.
        if let Some(previous) = Self::take_session(inner) {
            *touched = true;
            if previous.session_id != request.session_id {
                log::info!(
                    target: "remote",
                    "remote session {} is replaced by {}",
                    previous.session_id,
                    request.session_id
                );
                self.emit(Outgoing::State(RemoteState::disarmed(&previous.session_id)));
            }
        }

        let hash = config_hash(policy);
        if inner.state.config_hash.as_deref() != Some(hash.as_str()) {
            *touched = true;
            if let Err(error) = self.configure(inner, &permit, policy, &hash).await {
                inner.state.last_error = Some(error.clone());
                inner.state.save(&self.state_file);
                return Err(error);
            }
        }

        *touched = true;
        let Some(password) = password else {
            return Err("the server sent no usable password for this session".to_string());
        };
        match request.mode {
            RemoteMode::Prompt => {
                // The new password first, then click approval: switching to click first would, for a moment,
                // let the password of a session this one replaces bring up the Accept prompt. The link with
                // the new password is handed out only once the device answers armed.
                self.write(&permit, password_switch(&inner.state, password)).await?;
                // Read back: if this did not take, nobody would ever be asked.
                self.set_option(&permit, "approve-mode", "click", |now| now == "click")
                    .await?;
            }
            _ => {
                for (key, value) in DISARMED_OPTIONS {
                    self.set_disarmed_option(&permit, key, value).await?;
                }
                self.write(&permit, password_switch(&inner.state, password)).await?;
            }
        }
        // Read every time: the ID can change.
        parse::parse_id(&self.read(&permit, Switch::GetId).await?)
    }

    fn start_timer(&self, generation: u64, ttl: Duration) {
        let me = self.me.clone();
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            if let Some(manager) = me.upgrade() {
                manager.expire(generation).await;
            }
        });
    }

    /// The end of a session's time limit.
    async fn expire(&self, generation: u64) {
        let mut inner = self.inner.lock().await;
        let Some(armed) = inner.armed.as_ref().filter(|a| a.generation == generation) else {
            return;
        };
        log::info!(
            target: "remote",
            "the time limit of remote session {} has passed: disarming ITKJ Remote",
            armed.session_id
        );
        if let Err(e) = self.close_session(&mut inner).await {
            log::error!(target: "remote", "{e} (it will be tried again)");
        }
        self.report(&inner, IdSource::Last).await;
    }

    /// Handles a `disarm` message. The answer is sent to the sink and returned.
    pub async fn disarm(&self, session_id: &str) -> RemoteState {
        let mut inner = self.inner.lock().await;
        if inner.armed.as_ref().is_some_and(|a| a.session_id != session_id) {
            // That session was replaced by the one that is armed now, which stays.
            let state = RemoteState::disarmed(session_id);
            self.emit(Outgoing::State(state.clone()));
            return state;
        }
        Self::take_session(&mut inner);
        let result = if !self.runner.is_installed() {
            Ok(())
        } else {
            match self.safe.authorize("disarm ITKJ Remote") {
                Ok(permit) => self.disarm_module(&mut inner, &permit).await,
                Err(refused) => {
                    inner.safe_refused = true;
                    Err(refused.to_string())
                }
            }
        };
        let state = match result {
            Ok(()) => {
                log::info!(target: "remote", "ITKJ Remote is disarmed (remote session {session_id} was ended)");
                RemoteState::disarmed(session_id)
            }
            Err(error) => {
                log::error!(target: "remote", "remote session {session_id}: {error}");
                RemoteState::failed(session_id, error)
            }
        };
        self.emit(Outgoing::State(state.clone()));
        self.report(&inner, IdSource::Last).await;
        state
    }
}
