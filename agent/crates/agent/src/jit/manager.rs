//! Installs, updates, and removes the JIT admin module (`docs/jit-admin.md` D1, section 2, and 4.1).
//!
//! One [`Manager`] owns everything the agent does to the module's programs. Its operations take one lock, so an
//! install and a removal never run into each other. The rules it keeps:
//!
//! - All programs come from one build (one `jit.package.version`): four from module version 0.1.26, which adds the
//!   elevation provider, and three before it. Each is downloaded from the agent's own server, checked against the
//!   SHA-256 the policy states and against the publisher list (protocol section 10), and hashed again in the
//!   program folder. A build that fails any check is not installed at all.
//! - The program folder is writable only by SYSTEM and Administrators; the broker program is only run from there,
//!   and only after that has been checked.
//! - Installing and updating both run `itkj-jit-broker.exe install [--qr-login] [--native-uac]` (`--native-uac`
//!   only for a build with the elevation provider); turning the module off runs `itkj-jit-broker.exe uninstall` and
//!   then deletes the programs. Nothing is removed before the first policy arrives: a device that has not heard
//!   from the server yet keeps what it has.
//! - An install counts as applied only while the programs have the policy's hashes, both services run, and
//!   everything else its installer set up is there as it wrote it: the Run entry, the context menu, the backstop
//!   task, the install state, the Credential Provider registration exactly when QR sign-in is on, and the elevation
//!   provider registration exactly when the native route is on and the broker registered it (it does only where
//!   the route is certified). When only those registrations are missing or changed, `itkj-jit-broker.exe repair`
//!   (with the same flags) rewrites them without draining leases or stopping the services. A service that stopped
//!   is started the same way (`repair` starts stopped services and leaves running ones alone); only when that does
//!   not bring both up does the installer run, which drains leases and restarts both. After three successful
//!   repairs within 24 hours the agent reports [`REPAIRS_SLOWED`] and from then on repairs at most once every 6
//!   hours, so the backstop task and the Credential Provider are never left missing for long; a policy change that
//!   reinstalls the module, or its removal, starts counting again.
//! - A removal only counts once nothing of the module is left: no program folder, and none of the services and
//!   registrations its installer set up. If the broker program is missing while some of those remain, the build
//!   that was last installed is put back first so its `uninstall` can remove them.
//! - A failure is reported in the `jit` inventory section and tried again after a pause that doubles each time.
//! - Everything that touches the machine needs a [`SystemChange`], so in safe mode nothing is installed, run, or
//!   removed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use kajigger_common::policy::{JitPackage, JitPolicy};
use kajigger_common::protocol::{JitInventory, JitServiceState};
use kajigger_common::validate::is_sha256_hex;
use tokio::time::Instant;

use super::host::{BuildSource, Component, ModuleHost, Setup, Staged};
use super::state::StateFile;
use crate::safety::{SafeMode, SystemChange};

/// `error` of the `jit` inventory section when safe mode keeps the agent from managing the module.
pub const SAFE_MODE_MESSAGE: &str = "JIT admin module changes skipped: agent is in safe mode";
/// Why a foreground run leaves the module as it is.
pub const FOREGROUND_DOES_NOT_INSTALL: &str =
    "this agent runs in the foreground; only the installed service installs or updates the JIT admin module";
/// The policy turns the module on, but the server offers no complete build.
pub const NO_BUILD: &str =
    "no complete JIT admin module build (broker, user interface, and Credential Provider of one version) is published on the server";
/// `error` of the `jit` inventory section while registrations keep being removed and the agent repairs them only
/// every [`SLOW_REPAIR_SECS`].
pub const REPAIRS_SLOWED: &str = "registrations keep being removed";
/// How many successful repairs within [`REPAIR_WINDOW_SECS`] the agent makes before it slows down.
const MAX_REPAIRS: usize = 3;
const REPAIR_WINDOW_SECS: i64 = 24 * 3600;
/// The least time between two repairs once they have slowed down.
const SLOW_REPAIR_SECS: i64 = 6 * 3600;
/// `error` of the `jit` inventory section while the module's services keep stopping after the agent starts them:
/// [`MAX_STARTS`] starts within [`START_WINDOW`].
pub const SERVICES_KEEP_STOPPING: &str = "the JIT admin module's services keep stopping after they are started";
const MAX_STARTS: usize = 3;
const START_WINDOW: Duration = Duration::from_secs(3600);

/// Start of the error when `install` ended but the services are not running.
const SERVICES_NOT_RUNNING: &str = "the JIT admin module's installer finished, but its services are not running";
/// Prefix of a staging folder in the agent's temporary folder.
const STAGING_PREFIX: &str = "jit-staging-";

/// Waiting times. Tests shorten nothing: they run on a paused clock.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Wait after a failed install or removal before the same thing is tried again; doubles with every failure up
    /// to `retry_max`.
    pub retry: Duration,
    pub retry_max: Duration,
    /// Wait after an install whose services did not keep running: doubles from here up to `retry`, because a
    /// stopped broker or supervisor leaves the device without its controls and its lease cleanup.
    pub service_retry: Duration,
    /// How long an inventory request waits for a running operation before it reports what was last known.
    pub inventory_wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            retry: Duration::from_secs(600),
            retry_max: Duration::from_secs(6 * 3600),
            service_retry: Duration::from_secs(90),
            inventory_wait: Duration::from_secs(5),
        }
    }
}

pub type Sink = Box<dyn Fn(JitInventory) + Send + Sync>;

struct Backoff {
    key: String,
    failures: u32,
    until: Instant,
}

#[derive(Default)]
struct Inner {
    state: StateFile,
    /// Safe mode kept the agent from doing what the policy asks.
    safe_refused: bool,
    backoff: Option<Backoff>,
    /// When stopped services were started again (see [`Manager::start_services`]), within the last [`START_WINDOW`].
    starts: Vec<Instant>,
}

/// Why a reconciliation stopped early.
enum Stop {
    /// Safe mode; reported through the inventory, nothing is stored.
    Refused,
    /// A failure is not due to be tried again yet; the stored error stands.
    Waiting,
    Failed(String),
}

impl From<String> for Stop {
    fn from(error: String) -> Stop {
        Stop::Failed(error)
    }
}

pub struct Manager {
    host: Box<dyn ModuleHost>,
    source: Box<dyn BuildSource>,
    safe: SafeMode,
    state_file: PathBuf,
    tmp_dir: PathBuf,
    timing: Timing,
    inner: tokio::sync::Mutex<Inner>,
    sink: StdMutex<Option<Sink>>,
    last_reported: StdMutex<Option<JitInventory>>,
    /// Why the agent refuses the program that serves the broker's pipe (B-33): another program took the name, so the
    /// broker is cut off from the server and its own report cannot leave the device.
    link_refused: StdMutex<Option<String>>,
    /// Only the installed service installs the module (see the remote access manager for why).
    may_install: AtomicBool,
    /// The wall clock at a moment of the monotonic clock: repair times are stored as wall-clock times so they
    /// survive restarts, and are measured from here so a paused test clock moves them too.
    started: (std::time::SystemTime, Instant),
}

/// The SHA-256 values of a build's programs (three or four), lowercase, in installation order.
fn sums(package: &JitPackage) -> Vec<String> {
    Component::of_build(package)
        .iter()
        .map(|(_, part)| part.sha256.trim().to_ascii_lowercase())
        .collect()
}

fn valid_package(package: &JitPackage) -> bool {
    crate::selfupdate::is_valid_version(&package.version)
        && Component::of_build(package)
            .iter()
            .all(|(_, part)| is_sha256_hex(part.sha256.trim()) && !part.url.trim().is_empty())
}

/// What `install` and `repair` are told for `policy`. `--native-uac` goes only to a build with the elevation
/// provider: an older broker knows neither the flag nor the route, and would refuse to run.
fn setup_for(policy: &JitPolicy) -> Setup {
    Setup {
        qr_login: policy.qr_login,
        native_uac: policy.native_uac && policy.package.jit_elevprov.is_some(),
    }
}

/// `install` or `repair` with the flags `setup` asks for.
fn broker_args(command: &'static str, setup: Setup) -> Vec<&'static str> {
    let mut args = vec![command];
    if setup.qr_login {
        args.push("--qr-login");
    }
    if setup.native_uac {
        args.push("--native-uac");
    }
    args
}

impl Manager {
    pub fn new(
        host: Box<dyn ModuleHost>,
        source: Box<dyn BuildSource>,
        safe: SafeMode,
        state_file: PathBuf,
        tmp_dir: PathBuf,
    ) -> Manager {
        Manager::with_timing(host, source, safe, state_file, tmp_dir, Timing::default())
    }

    pub fn with_timing(
        host: Box<dyn ModuleHost>,
        source: Box<dyn BuildSource>,
        safe: SafeMode,
        state_file: PathBuf,
        tmp_dir: PathBuf,
        timing: Timing,
    ) -> Manager {
        let state = StateFile::load(&state_file);
        Manager {
            host,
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
            last_reported: StdMutex::new(None),
            link_refused: StdMutex::new(None),
            may_install: AtomicBool::new(true),
            started: (std::time::SystemTime::now(), Instant::now()),
        }
    }

    /// Now, in Unix seconds.
    fn wall_secs(&self) -> i64 {
        let now = self.started.0 + self.started.1.elapsed();
        now.duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    /// For a run that is not the installed service: never install or update the module.
    pub fn forbid_install(&self) {
        self.may_install.store(false, Ordering::SeqCst);
    }

    /// Where inventory reports go.
    pub fn set_sink(&self, sink: Sink) {
        *self.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    /// Whether the broker program is in the program folder (the relay connects only then).
    pub fn is_installed(&self) -> bool {
        self.host.is_installed()
    }

    /// The module is installed but its broker or supervisor is not running: worth a look before the regular
    /// round. Only asks the service manager.
    pub fn services_down(&self) -> bool {
        self.host.is_installed()
            && (self.host.broker_state() != JitServiceState::Running
                || self.host.supervisor_state() != JitServiceState::Running)
    }

    /// The gate for everything the policy asks for. In safe mode the refusal is remembered for the inventory.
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

    // ----------------------------------------------------------- inventory

    fn snapshot(&self, inner: &Inner) -> JitInventory {
        let installed = self.host.is_installed();
        let error = if inner.safe_refused {
            Some(SAFE_MODE_MESSAGE.to_string())
        } else if inner.state.last_error.is_some() {
            inner.state.last_error.clone()
        } else if inner.state.repairs_slowed {
            // Stays reported (and the server's alert open) between slow repairs, until the policy reinstalls.
            Some(REPAIRS_SLOWED.to_string())
        } else if inner.starts.iter().filter(|t| t.elapsed() < START_WINDOW).count() >= MAX_STARTS {
            // The agent keeps starting them (a program that stops right after it starts): someone should look.
            Some(SERVICES_KEEP_STOPPING.to_string())
        } else {
            self.link_refused
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|why| format!("the agent refuses the JIT broker's pipe: {why}"))
        };
        JitInventory {
            installed,
            version: if installed { inner.state.version.clone() } else { None },
            broker: self.host.broker_state(),
            supervisor: self.host.supervisor_state(),
            credential_provider: self.host.credential_provider_registered(),
            elevation_provider: self.host.elevation_provider_registered(),
            error,
        }
    }

    /// Records why the agent refuses the program serving the broker's pipe (`None`: linked, or not refused), and
    /// reports the inventory when that changes (B-33).
    pub async fn set_link_refused(&self, why: Option<String>) {
        {
            let mut held = self.link_refused.lock().unwrap_or_else(|e| e.into_inner());
            if *held == why {
                return;
            }
            *held = why;
        }
        let inner = self.inner.lock().await;
        self.report(&inner);
    }

    /// Sends the inventory section when it differs from what was last sent.
    fn report(&self, inner: &Inner) {
        let snapshot = self.snapshot(inner);
        let changed = {
            let mut last = self.last_reported.lock().unwrap_or_else(|e| e.into_inner());
            let changed = last.as_ref() != Some(&snapshot);
            *last = Some(snapshot.clone());
            changed
        };
        if changed {
            if let Some(sink) = self.sink.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                sink(snapshot);
            }
        }
    }

    /// The `jit` inventory section as it is now. While a long operation (an install that waits for leases) is
    /// running, this is what was last reported; `None` when nothing has been reported yet.
    pub async fn inventory(&self) -> Option<JitInventory> {
        match tokio::time::timeout(self.timing.inventory_wait, self.inner.lock()).await {
            Ok(inner) => {
                let snapshot = self.snapshot(&inner);
                *self.last_reported.lock().unwrap_or_else(|e| e.into_inner()) = Some(snapshot.clone());
                Some(snapshot)
            }
            Err(_) => self.last_reported.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    // ------------------------------------------------------------- startup

    /// Deletes staging folders an earlier run left in the agent's temporary folder.
    pub fn startup(&self) {
        let Ok(entries) = std::fs::read_dir(&self.tmp_dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(STAGING_PREFIX) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    // ----------------------------------------------------------- reconcile

    /// Makes the machine match the policy: install, update, or remove. `have_policy` is false while the agent has
    /// never received a policy; nothing is removed then. Reports the inventory when something changed.
    pub async fn reconcile(&self, policy: &JitPolicy, have_policy: bool) {
        let mut inner = self.inner.lock().await;
        let before = inner.state.clone();
        let refused_before = inner.safe_refused;
        let worked = match self.reconcile_steps(&mut inner, policy, have_policy).await {
            Ok(worked) => {
                inner.state.last_error = None;
                inner.safe_refused = false;
                worked
            }
            Err(Stop::Refused) | Err(Stop::Waiting) => false,
            Err(Stop::Failed(error)) => {
                if inner.state.last_error.as_deref() != Some(error.as_str()) {
                    log::error!(target: "jit", "{error}");
                }
                inner.state.last_error = Some(error);
                true
            }
        };
        if inner.state != before {
            inner.state.save(&self.state_file);
        }
        let never_reported = self.last_reported.lock().unwrap_or_else(|e| e.into_inner()).is_none();
        if worked || never_reported || inner.state != before || inner.safe_refused || refused_before {
            self.report(&inner);
        }
    }

    async fn reconcile_steps(&self, inner: &mut Inner, policy: &JitPolicy, have_policy: bool) -> Result<bool, Stop> {
        if !policy.enabled {
            if !have_policy {
                return Ok(false);
            }
            return self.reconcile_disabled(inner).await;
        }
        inner.backoff = inner.backoff.take().filter(|b| b.key != "uninstall");
        let package = &policy.package;
        let setup = setup_for(policy);
        let installed = self.host.is_installed();
        // The native route is off, or the build has no elevation provider, while the provider is still registered:
        // the installed broker removes the registration before anything that can wait (an install drains leases for
        // up to 30 minutes first), back off, or stop for want of a complete build (security review F1: "delete the
        // bad build and turn the route off" must remove the provider too). It is the broker that registered it; an
        // older build's broker would not know it. Each reconcile tries again while it stays registered.
        if installed
            && !setup.native_uac
            && self.may_install.load(Ordering::SeqCst)
            && self.host.elevation_provider_registered()
        {
            let permit = self.permit(inner, "remove the JIT elevation provider registration")?;
            log::info!(
                target: "jit",
                "the native route is off for the JIT admin module; removing the elevation provider registration first"
            );
            if let Err(e) = self.host.run_broker(&permit, &broker_args("repair", setup)).await {
                log::warn!(target: "jit", "the elevation provider registration could not be removed first: {e}");
            }
        }
        if !valid_package(package) {
            return Err(Stop::Failed(if package.version.trim().is_empty() {
                NO_BUILD.to_string()
            } else {
                "the JIT admin module build details in the policy are not valid".to_string()
            }));
        }
        let wanted = sums(package);
        let files_ok = installed
            && Component::of_build(package)
                .iter()
                .zip(&wanted)
                .all(|((c, _), sum)| self.host.file_sha256(*c).as_deref() == Some(sum.as_str()));
        let current = files_ok
            && inner.state.version.as_deref() == Some(package.version.as_str())
            && inner.state.qr_login == setup.qr_login
            && inner.state.native_uac == setup.native_uac
            && inner.state.sha256 == wanted;
        let running = self.host.broker_state() == JitServiceState::Running
            && self.host.supervisor_state() == JitServiceState::Running;
        if current && running {
            // Everything else the installer set up is checked too, so a registration removed by hand, by a partial
            // uninstall, or by tampering is put back, by `repair` rather than a full install.
            let gaps = self.host.install_gaps(setup);
            if gaps.is_empty() {
                return Ok(false);
            }
            return self.repair(inner, policy, setup, &gaps).await;
        }

        if !self.may_install.load(Ordering::SeqCst) {
            return Err(Stop::Failed(FOREGROUND_DOES_NOT_INSTALL.to_string()));
        }
        if installed {
            if let Some(old) = inner.state.version.as_deref() {
                if old != package.version
                    && crate::selfupdate::is_older(&package.version, old)
                    && !package.allow_downgrade
                {
                    return Err(Stop::Failed(format!(
                        "JIT admin module {} is older than the installed {old}, and the server did not ask for a downgrade",
                        package.version
                    )));
                }
            }
        }
        // A build without the provider, while the registration the first step tried to remove is still there:
        // nothing after this would remove it, so the step back waits until it is gone (security review F8). An
        // update's installer removes it first itself.
        if installed && package.jit_elevprov.is_none() && self.host.elevation_provider_registered() {
            return Err(Stop::Failed(format!(
                "the JIT admin module {} has no elevation provider, and the installed one's registration could not be                  removed; the build is not installed until it is",
                package.version
            )));
        }
        let key = format!(
            "install:{}:{}:{}:{}",
            package.version,
            wanted.join(","),
            setup.qr_login,
            setup.native_uac
        );
        if inner
            .backoff
            .as_ref()
            .is_some_and(|b| b.key == key && Instant::now() < b.until)
        {
            return Err(Stop::Waiting);
        }
        // Only a service stopped (a crash, a stop by hand, a failed start): `repair` starts it without draining leases
        // or stopping the other one. The installer, which drains leases and restarts both, runs only when that does not
        // bring both up (a service that does not start, or a broker build whose `repair` starts nothing); a start that
        // does not work is therefore tried no more often than the installer.
        let services_exist = self.host.broker_state() != JitServiceState::Missing
            && self.host.supervisor_state() != JitServiceState::Missing;
        if current && services_exist && self.start_services(inner, setup).await? {
            if inner.backoff.as_ref().is_some_and(|b| b.key == key) {
                inner.backoff = None;
            }
            // A registration `repair` could not write stays reported; its own repair (and pause) comes next.
            let gaps = self.host.install_gaps(setup);
            if !gaps.is_empty() {
                return Err(Stop::Failed(format!(
                    "the JIT admin module's services run again, but its install is still incomplete: {}",
                    gaps.join("; ")
                )));
            }
            return Ok(true);
        }
        let permit = self.permit(inner, "install or update the JIT admin module")?;
        match self.install(inner, &permit, policy, setup, files_ok, &wanted).await {
            Ok(()) => {
                inner.backoff = None;
                Ok(true)
            }
            Err(error) => {
                // Services that stopped right after their installer ran are tried again within minutes.
                let soon = error.starts_with(SERVICES_NOT_RUNNING);
                self.back_off_from(inner, key, "installing the JIT admin module", soon);
                Err(Stop::Failed(error))
            }
        }
    }

    /// Starts the stopped services of an install that is otherwise current, with `repair`, which also rewrites the
    /// registrations and never drains leases or stops a service. True when both run afterward (a registration that
    /// `repair` could not write is left to the next pass's repair); false (logged) when they do not, and the installer
    /// is next. Not counted as a repair of registrations; [`MAX_STARTS`] starts within [`START_WINDOW`] are reported
    /// as [`SERVICES_KEEP_STOPPING`].
    async fn start_services(&self, inner: &mut Inner, setup: Setup) -> Result<bool, Stop> {
        let permit = self.permit(inner, "start the JIT admin module's stopped services")?;
        log::warn!(
            target: "jit",
            "the JIT admin module's services are not all running (broker {}, supervisor {}); starting them",
            service_word(self.host.broker_state()),
            service_word(self.host.supervisor_state())
        );
        let result = self.host.run_broker(&permit, &broker_args("repair", setup)).await;
        let (broker, supervisor) = (self.host.broker_state(), self.host.supervisor_state());
        if broker == JitServiceState::Running && supervisor == JitServiceState::Running {
            if let Err(e) = &result {
                log::warn!(target: "jit", "the JIT admin module's services run again, but its repair failed: {e}");
            }
            let now = Instant::now();
            inner.starts.retain(|t| now.duration_since(*t) < START_WINDOW);
            inner.starts.push(now);
            if inner.starts.len() >= MAX_STARTS {
                log::error!(
                    target: "jit",
                    "the JIT admin module's services were started {} times within an hour and keep stopping",
                    inner.starts.len()
                );
            } else {
                log::info!(target: "jit", "the JIT admin module's services are running again");
            }
            return Ok(true);
        }
        let why = match result {
            Ok(()) => format!(
                "broker {}, supervisor {}",
                service_word(broker),
                service_word(supervisor)
            ),
            Err(e) => e,
        };
        log::warn!(
            target: "jit",
            "starting the JIT admin module's services did not work ({why}); running its installer"
        );
        Ok(false)
    }

    /// Rewrites missing or changed registrations of an install that is otherwise current and running, with
    /// `repair`, which neither drains leases nor stops the services. After [`MAX_REPAIRS`] successful repairs within
    /// 24 hours it repairs at most once every [`SLOW_REPAIR_SECS`] (reported as [`REPAIRS_SLOWED`]).
    async fn repair(
        &self,
        inner: &mut Inner,
        policy: &JitPolicy,
        setup: Setup,
        gaps: &[&'static str],
    ) -> Result<bool, Stop> {
        if !self.may_install.load(Ordering::SeqCst) {
            return Err(Stop::Failed(FOREGROUND_DOES_NOT_INSTALL.to_string()));
        }
        let now = self.wall_secs();
        // Times outside the window either way (a clock set back far) are forgotten.
        inner
            .state
            .repairs
            .retain(|t| *t > now - REPAIR_WINDOW_SECS && *t < now + REPAIR_WINDOW_SECS);
        if !inner.state.repairs_slowed && inner.state.repairs.len() >= MAX_REPAIRS {
            log::error!(
                target: "jit",
                "the JIT admin module's registrations were repaired {MAX_REPAIRS} times within 24 hours and are \
                 missing again ({}); until the policy reinstalls the module, the agent repairs them at most once \
                 every {} hours",
                gaps.join("; "),
                SLOW_REPAIR_SECS / 3600
            );
            inner.state.repairs_slowed = true;
            // Saved at once: a restart must not lose it.
            inner.state.save(&self.state_file);
        }
        if inner.state.repairs_slowed {
            // Due once the latest repair is 6 hours old. One that seems to lie ahead (the clock was set back) does
            // not hold the next repair back: an extra repair is harmless, a missing backstop task is not.
            let due = inner
                .state
                .repairs
                .iter()
                .all(|t| *t > now || now - *t >= SLOW_REPAIR_SECS);
            if !due {
                return Err(Stop::Waiting);
            }
        }
        let key = format!(
            "repair:{}:{}:{}",
            policy.package.version, setup.qr_login, setup.native_uac
        );
        if inner
            .backoff
            .as_ref()
            .is_some_and(|b| b.key == key && Instant::now() < b.until)
        {
            return Err(Stop::Waiting);
        }
        let permit = self.permit(inner, "repair the JIT admin module's registrations")?;
        log::warn!(
            target: "jit",
            "the JIT admin module's registrations are incomplete ({}); repairing them",
            gaps.join("; ")
        );
        let result = match self.host.run_broker(&permit, &broker_args("repair", setup)).await {
            Err(e) => Err(format!("the JIT admin module's repair failed: {e}")),
            Ok(()) => {
                let left = self.host.install_gaps(setup);
                if left.is_empty() {
                    Ok(())
                } else {
                    Err(format!(
                        "the JIT admin module's repair finished, but its install is still incomplete: {}",
                        left.join("; ")
                    ))
                }
            }
        };
        match result {
            Ok(()) => {
                inner.backoff = None;
                inner.state.repairs.push(now);
                inner.state.save(&self.state_file);
                log::info!(target: "jit", "the JIT admin module's registrations are repaired");
                Ok(true)
            }
            Err(error) => {
                self.back_off(inner, key, "repairing the JIT admin module");
                Err(Stop::Failed(error))
            }
        }
    }

    fn back_off(&self, inner: &mut Inner, key: String, what: &str) {
        self.back_off_from(inner, key, what, false)
    }

    /// Records a failure and when to try again: from `retry` doubling up to `retry_max`, or, with `soon`, from
    /// `service_retry` doubling up to `retry`.
    fn back_off_from(&self, inner: &mut Inner, key: String, what: &str, soon: bool) {
        let failures = match &inner.backoff {
            Some(b) if b.key == key => b.failures + 1,
            _ => 1,
        };
        let (base, cap) = if soon {
            (self.timing.service_retry, self.timing.retry)
        } else {
            (self.timing.retry, self.timing.retry_max)
        };
        let wait = base.saturating_mul(1u32 << (failures - 1).min(16)).min(cap);
        log::warn!(
            target: "jit",
            "{what} failed ({failures} in a row); the next attempt is in {} seconds",
            wait.as_secs()
        );
        inner.backoff = Some(Backoff {
            key,
            failures,
            until: Instant::now() + wait,
        });
    }

    /// Downloads and places the programs when the folder does not already hold exactly this build, then runs the
    /// broker's installer and checks that both services run.
    async fn install(
        &self,
        inner: &mut Inner,
        permit: &SystemChange,
        policy: &JitPolicy,
        setup: Setup,
        files_ok: bool,
        wanted: &[String],
    ) -> Result<(), String> {
        let package = &policy.package;
        // The policy asks for another build, QR setting, or native route setting than the one installed: a
        // reinstall that starts the repair count again (a restart of stopped services or a damaged file does not).
        let policy_change = inner.state.version.as_deref() != Some(package.version.as_str())
            || inner.state.qr_login != setup.qr_login
            || inner.state.native_uac != setup.native_uac;
        match inner.state.version.as_deref() {
            Some(old) if old != package.version && self.host.is_installed() => {
                log::info!(target: "jit", "updating the JIT admin module from {old} to {}", package.version)
            }
            _ if files_ok => log::info!(target: "jit", "running the JIT admin module's installer again"),
            _ => log::info!(target: "jit", "installing the JIT admin module {}", package.version),
        }
        if !files_ok {
            // A registered elevation provider the new build does not have is gone by now (see `reconcile_steps`).
            self.fetch_and_place(permit, package).await?;
        }
        self.host
            .run_broker(permit, &broker_args("install", setup))
            .await
            .map_err(|e| format!("the JIT admin module's installer failed: {e}"))?;
        let (broker, supervisor) = (self.host.broker_state(), self.host.supervisor_state());
        if broker != JitServiceState::Running || supervisor != JitServiceState::Running {
            return Err(format!(
                "{SERVICES_NOT_RUNNING} (broker {}, supervisor {})",
                service_word(broker),
                service_word(supervisor)
            ));
        }
        let gaps = self.host.install_gaps(setup);
        if !gaps.is_empty() {
            return Err(format!(
                "the JIT admin module's installer finished, but its install is incomplete: {}",
                gaps.join("; ")
            ));
        }
        self.host.tidy(permit);
        inner.state.version = Some(package.version.clone());
        inner.state.qr_login = setup.qr_login;
        inner.state.native_uac = setup.native_uac;
        inner.state.sha256 = wanted.to_vec();
        inner.state.package = Some(package.clone());
        if policy_change {
            inner.state.repairs.clear();
            inner.state.repairs_slowed = false;
        }
        inner.starts.clear();
        inner.state.save(&self.state_file);
        let word = |on: bool| if on { "on" } else { "off" };
        log::info!(
            target: "jit",
            "the JIT admin module {} is installed and running (QR technician sign-in {}, native route {})",
            package.version,
            word(setup.qr_login),
            word(setup.native_uac)
        );
        Ok(())
    }

    /// Downloads, verifies, and places the programs of `package` through a staging folder that is always deleted
    /// afterwards.
    async fn fetch_and_place(&self, permit: &SystemChange, package: &JitPackage) -> Result<(), String> {
        let staging = self
            .tmp_dir
            .join(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4().as_simple()));
        let placed = self.download_and_place(permit, package, &staging).await;
        if let Err(e) = std::fs::remove_dir_all(&staging) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!(target: "jit", "the staging folder {} could not be deleted: {e}", staging.display());
            }
        }
        placed
    }

    async fn download_and_place(
        &self,
        permit: &SystemChange,
        package: &JitPackage,
        staging: &Path,
    ) -> Result<(), String> {
        std::fs::create_dir_all(staging).map_err(|e| format!("the agent's temporary folder could not be used: {e}"))?;
        let programs = Component::of_build(package);
        let mut staged = Vec::with_capacity(programs.len());
        for (component, part) in programs {
            let dest = staging.join(component.file_name());
            log::debug!(target: "jit", "downloading the {} build {}", component.release_name(), package.version);
            self.source.fetch(part, &dest).await.map_err(|e| {
                format!(
                    "{} of the JIT admin module could not be downloaded: {e}",
                    component.file_name()
                )
            })?;
            // A build the server marked as signed must be signed by a publisher it named; otherwise none of its
            // programs is installed.
            self.source
                .verify(part, &dest)
                .await
                .map_err(|e| format!("{} of the JIT admin module was refused: {e}", component.file_name()))?;
            staged.push(Staged {
                component,
                path: dest,
                sha256: part.sha256.trim().to_ascii_lowercase(),
            });
        }
        self.host.place(permit, &staged).await
    }

    /// Whether anything of the module is on this machine: its program folder, or anything its installer set up.
    fn anything_left(&self) -> bool {
        self.host.program_dir_exists() || !self.host.leftovers().is_empty()
    }

    /// The policy turns the module off: the broker's uninstaller runs, then the programs go.
    async fn reconcile_disabled(&self, inner: &mut Inner) -> Result<bool, Stop> {
        inner.backoff = inner.backoff.take().filter(|b| b.key == "uninstall");
        inner.starts.clear();
        if !self.anything_left() {
            let remembered = inner.state != StateFile::default();
            inner.state = StateFile::default();
            return Ok(remembered);
        }
        if inner.backoff.as_ref().is_some_and(|b| Instant::now() < b.until) {
            return Err(Stop::Waiting);
        }
        let permit = self.permit(inner, "remove the JIT admin module")?;
        let pinned = inner.state.package.clone();
        match self
            .remove(&permit, pinned.as_ref(), "the JIT admin module is turned off by policy")
            .await
        {
            Ok(()) => {
                inner.backoff = None;
                inner.state = StateFile::default();
                Ok(true)
            }
            Err(error) => {
                self.back_off(inner, "uninstall".to_string(), "removing the JIT admin module");
                Err(Stop::Failed(error))
            }
        }
    }

    /// Runs the broker's `uninstall` and deletes the program folder, and succeeds only when nothing of the module is
    /// left. `pinned` is the build last installed: it is put back when the broker program is missing but services or
    /// registrations remain, because only its `uninstall` can end leases and remove them.
    async fn remove(&self, permit: &SystemChange, pinned: Option<&JitPackage>, why: &str) -> Result<(), String> {
        log::info!(target: "jit", "{why}: removing it");
        let left = self.host.leftovers();
        if !self.host.is_installed() && !left.is_empty() {
            let list = join_words(&left);
            let Some(package) = pinned.filter(|p| valid_package(p)) else {
                return Err(format!(
                    "the JIT admin module's broker program is missing, but {list} remain; the agent has no record of the installed build to restore it from, so they are left in place"
                ));
            };
            if !self.may_install.load(Ordering::SeqCst) {
                return Err(format!(
                    "the JIT admin module's broker program is missing, but {list} remain; {FOREGROUND_DOES_NOT_INSTALL}"
                ));
            }
            log::warn!(
                target: "jit",
                "the JIT admin module's broker program is missing, but {list} remain; putting build {} back to remove them",
                package.version
            );
            self.fetch_and_place(permit, package).await.map_err(|e| {
                format!("the JIT admin module's broker program is missing, and it could not be put back to remove {list}: {e}")
            })?;
        }
        if self.host.is_installed() {
            self.host
                .run_broker(permit, &["uninstall"])
                .await
                .map_err(|e| format!("the JIT admin module's uninstaller failed: {e}"))?;
        } else {
            log::warn!(target: "jit", "the JIT admin module's program folder has no broker program; only the folder is removed");
        }
        // The programs stay while anything they manage is left, so the next attempt can run `uninstall` again.
        let left = self.host.leftovers();
        if !left.is_empty() {
            return Err(format!(
                "the JIT admin module's uninstaller finished, but {} remain",
                join_words(&left)
            ));
        }
        self.host
            .remove_programs(permit)
            .await
            .map_err(|e| format!("the JIT admin module's programs could not be deleted: {e}"))?;
        log::info!(target: "jit", "the JIT admin module was removed");
        Ok(())
    }

    /// For `itkj-agent uninstall`: removes the module, which only the agent installs. Returns a line for the person
    /// uninstalling, or `None` when the module is not on this machine. An error means some of the module is still
    /// there (an open lease the uninstaller could not close, for example); the caller must not go on as if it were
    /// gone.
    pub async fn retire(&self) -> Result<Option<&'static str>, String> {
        let mut inner = self.inner.lock().await;
        if !self.anything_left() {
            return Ok(None);
        }
        let permit = self
            .safe
            .authorize("remove the JIT admin module")
            .map_err(|refused| refused.to_string())?;
        let pinned = inner.state.package.clone();
        self.remove(&permit, pinned.as_ref(), "the agent is being uninstalled")
            .await?;
        inner.state = StateFile::default();
        inner.state.save(&self.state_file);
        Ok(Some("The JIT admin module was removed."))
    }
}

/// "a", "a and b", "a, b, and c".
fn join_words(words: &[&str]) -> String {
    match words {
        [] => String::new(),
        [one] => one.to_string(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

fn service_word(state: JitServiceState) -> &'static str {
    match state {
        JitServiceState::Running => "running",
        JitServiceState::Stopped => "stopped",
        JitServiceState::Missing => "missing",
    }
}
