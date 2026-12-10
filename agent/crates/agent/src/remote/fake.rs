//! A module that exists only in memory, for tests. It behaves the way the
//! source study says the real one does (silent writes, `Done!` for a
//! password, an exit code that says nothing) and records what was asked of it.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use futures_util::future::BoxFuture;
use kajigger_common::policy::RemotePackage;
use kajigger_common::protocol::RemoteServiceState;

use super::runner::{ModuleRunner, PackageSource, Switch};
use crate::safety::SystemChange;

/// One thing the agent did to the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// The package of this version was downloaded.
    Fetch(String),
    /// The signature of a package marked as signed was checked.
    Verify(String),
    /// The setup file of this name was run.
    Setup(String),
    Switch(Switch),
    EnsureService,
    Uninstall,
}

pub struct FakeState {
    pub installed: bool,
    /// Counts installations; part of the fingerprint.
    pub copy: u32,
    pub service: RemoteServiceState,
    pub signed_in: bool,
    /// What `--get-id` prints.
    pub id_output: String,
    pub options: BTreeMap<String, String>,
    /// Options the build fixes: a write prints nothing and changes nothing.
    pub pinned: BTreeMap<String, String>,
    /// A write of a value that is the option's default is not stored and
    /// leaves what is stored as it is (one way such programs behave).
    pub default_writes_ignored: bool,
    /// How often what the setup file unpacked was cleaned up.
    pub leftovers_removed: u32,
    /// The module's data folder exists (its uninstaller leaves it).
    pub data_left: bool,
    /// The permanent password the module holds.
    pub password: Option<String>,
    /// Firewall rules for the module's program (an older installer added two: inbound and outbound).
    pub firewall_rules: u32,
    /// Whether running the setup file adds them (an older package that ignores `FIREWALLRULES=0`).
    pub setup_adds_firewall_rules: bool,
    /// How often the agent asked to remove them.
    pub firewall_removals: u32,
    /// Removing them fails with this error.
    pub firewall_error: Option<String>,
    /// Everything the agent did, in order.
    pub calls: Vec<Call>,
    /// Everything a runner would write to the log.
    pub logged: Vec<String>,

    /// The download fails with this error.
    pub fetch_error: Option<String>,
    /// The download takes this long.
    pub fetch_delay: Duration,
    /// The signature of a signed package is refused for this reason.
    pub verify_error: Option<String>,
    /// Running the setup file fails with this error.
    pub setup_error: Option<String>,
    /// What the setup file prints.
    pub setup_output: String,
    /// Whether running the setup file installs the program.
    pub setup_installs: bool,
    /// The state the setup file leaves the service in.
    pub service_after_setup: RemoteServiceState,
    /// The setup file returns at once and its work shows up this many looks later.
    pub setup_lag: u32,
    pending_setup: Option<u32>,
    /// Starting the service fails with this error.
    pub service_error: Option<String>,
    /// The uninstaller fails with this error.
    pub uninstall_error: Option<String>,
    /// Whether the uninstaller removes the program.
    pub uninstall_removes: bool,
    /// Answers for switches by name (`--password`, `--option approve-mode`, ...), used
    /// instead of the normal behavior. The number says how many times; `u32::MAX` is always.
    pub answers: Vec<(String, u32, Result<String, String>)>,
}

impl Default for FakeState {
    fn default() -> Self {
        FakeState {
            installed: false,
            copy: 0,
            service: RemoteServiceState::Missing,
            signed_in: true,
            id_output: "123456789\r\n".to_string(),
            options: BTreeMap::new(),
            pinned: ["direct-server", "allow-auto-update", "allow-remote-config-modification"]
                .iter()
                .map(|key| (key.to_string(), "N".to_string()))
                .collect(),
            default_writes_ignored: false,
            leftovers_removed: 0,
            data_left: false,
            password: None,
            firewall_rules: 0,
            setup_adds_firewall_rules: false,
            firewall_removals: 0,
            firewall_error: None,
            calls: Vec::new(),
            logged: Vec::new(),
            fetch_error: None,
            fetch_delay: Duration::ZERO,
            verify_error: None,
            setup_error: None,
            // What a good run prints on a real device.
            setup_output:
                "executing C:\\unpacked\\.\\ITKJ-Remote.exe\r\nWindows version: 10.0\r\nis windows7: false\r\n"
                    .to_string(),
            setup_installs: true,
            service_after_setup: RemoteServiceState::Running,
            setup_lag: 0,
            pending_setup: None,
            service_error: None,
            uninstall_error: None,
            uninstall_removes: true,
            answers: Vec::new(),
        }
    }
}

impl FakeState {
    fn finish_setup(&mut self) {
        self.installed = true;
        self.copy += 1;
        if self.setup_adds_firewall_rules {
            self.firewall_rules = 2;
        }
        self.service = self.service_after_setup;
        // The service's process starts over; settings on the disk stay.
        self.pending_setup = None;
        self.data_left = true;
    }

    /// The installer works in the background: each look brings it closer to done.
    fn look(&mut self) {
        match self.pending_setup {
            Some(0) => self.finish_setup(),
            Some(n) => self.pending_setup = Some(n - 1),
            None => {}
        }
    }

    /// What an option is right now: fixed by the build, stored, or the default.
    pub fn effective(&self, key: &str) -> Option<String> {
        self.pinned
            .get(key)
            .or_else(|| self.options.get(key))
            .cloned()
            .or_else(|| default_of(key).map(str::to_string))
    }

    /// The switches that were run, in order.
    pub fn switches(&self) -> Vec<Switch> {
        self.calls
            .iter()
            .filter_map(|call| match call {
                Call::Switch(switch) => Some(switch.clone()),
                _ => None,
            })
            .collect()
    }

    /// The calls as short words, for comparing sequences.
    pub fn outline(&self) -> Vec<String> {
        self.calls
            .iter()
            .map(|call| match call {
                Call::Fetch(version) => format!("fetch {version}"),
                Call::Verify(version) => format!("verify {version}"),
                Call::Setup(name) => format!("setup {name}"),
                Call::Switch(switch) => switch.to_string(),
                Call::EnsureService => "ensure-service".to_string(),
                Call::Uninstall => "uninstall".to_string(),
            })
            .collect()
    }

    /// Makes a switch answer something else. `name` is [`Switch::name`].
    pub fn answer(&mut self, name: &str, times: u32, answer: Result<&str, &str>) {
        self.answers.push((
            name.to_string(),
            times,
            answer.map(str::to_string).map_err(str::to_string),
        ));
    }

    fn run(&mut self, switch: &Switch) -> Result<String, String> {
        self.calls.push(Call::Switch(switch.clone()));
        // What the real runner logs: the printable form, never the arguments.
        self.logged.push(format!("running ITKJ-Remote.exe {switch}"));
        let name = switch.name();
        if let Some(entry) = self.answers.iter_mut().find(|(n, times, _)| *n == name && *times > 0) {
            if entry.1 != u32::MAX {
                entry.1 -= 1;
            }
            return entry.2.clone();
        }
        if !self.installed {
            return Err("ITKJ-Remote.exe could not be started: the system cannot find the file specified".to_string());
        }
        Ok(match switch {
            Switch::GetId => self.id_output.clone(),
            Switch::Config(config) => {
                for part in config.split(',') {
                    let (key, value) = part.split_once('=').unwrap_or((part, ""));
                    let option = match key {
                        "host" => "custom-rendezvous-server",
                        "key" => "key",
                        "api" => "api-server",
                        "relay" => "relay-server",
                        other => panic!("unexpected part {other:?} in the --config string"),
                    };
                    self.options.insert(option.to_string(), value.to_string());
                }
                String::new()
            }
            Switch::SetOption { key, value } => {
                // Silent whether or not anything changed.
                let is_default = default_of(key) == Some(value.as_str());
                if self.pinned.contains_key(*key) || (is_default && self.default_writes_ignored) {
                    // Nothing changes.
                } else if value.is_empty() || is_default {
                    self.options.remove(*key);
                } else {
                    self.options.insert(key.to_string(), value.to_string());
                }
                String::new()
            }
            Switch::GetOption(key) => format!("{}\r\n", self.effective(key).unwrap_or_default()),
            Switch::SetPassword(password) | Switch::SetPasswordStdin(password) => {
                if self.service != RemoteServiceState::Running {
                    // The password lives in the service's process.
                    return Ok(String::new());
                }
                self.password = Some(password.expose().to_string()).filter(|p| !p.is_empty());
                "Done!\r\n".to_string()
            }
        })
    }
}

/// The module's own defaults: the disarmed state, and the permissions that are
/// off unless a session token allows them (current builds).
fn default_of(key: &str) -> Option<&'static str> {
    match key {
        "approve-mode" => Some("password"),
        "verification-method" => Some("use-permanent-password"),
        "enable-terminal"
        | "enable-tunnel"
        | "enable-camera"
        | "enable-remote-printer"
        | "enable-remote-restart"
        | "enable-record-session"
        | "enable-block-input" => Some("N"),
        _ => None,
    }
}

/// A handle to the fake; clones share one state.
#[derive(Clone)]
pub struct FakeModule(Arc<Mutex<FakeState>>);

impl FakeModule {
    /// Nothing is installed.
    pub fn absent() -> FakeModule {
        FakeModule(Arc::new(Mutex::new(FakeState::default())))
    }

    /// The module is installed and its service runs, as after an install by someone else.
    pub fn installed() -> FakeModule {
        let fake = FakeModule::absent();
        {
            let mut state = fake.state();
            state.installed = true;
            state.copy = 1;
            state.service = RemoteServiceState::Running;
        }
        fake
    }

    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ModuleRunner for FakeModule {
    fn is_installed(&self) -> bool {
        self.state().installed
    }

    fn installed_fingerprint(&self) -> Option<String> {
        let state = self.state();
        state.installed.then(|| format!("copy-{}", state.copy))
    }

    fn service_state(&self) -> RemoteServiceState {
        let mut state = self.state();
        state.look();
        state.service
    }

    fn user_signed_in(&self) -> bool {
        self.state().signed_in
    }

    fn run_switch<'a>(&'a self, _: &'a SystemChange, switch: &'a Switch) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move { self.state().run(switch) })
    }

    fn run_setup<'a>(&'a self, _: &'a SystemChange, setup: &'a Path) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let mut state = self.state();
            let name = setup
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            assert!(setup.is_file(), "the setup file must exist while it runs");
            state.calls.push(Call::Setup(name));
            state
                .logged
                .push("running the ITKJ Remote installer (--silent-install printer=0 FIREWALLRULES=0)".to_string());
            if let Some(error) = state.setup_error.clone() {
                return Err(error);
            }
            if state.setup_installs {
                if state.setup_lag == 0 {
                    state.finish_setup();
                } else {
                    // The old copy goes first, as the real installer does it.
                    state.installed = false;
                    state.service = RemoteServiceState::Missing;
                    state.pending_setup = Some(state.setup_lag);
                }
            }
            Ok(state.setup_output.clone())
        })
    }

    fn remove_setup_leftovers<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.state().leftovers_removed += 1;
            Ok(())
        })
    }

    fn remove_firewall_rules<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<u32, String>> {
        Box::pin(async move {
            let mut state = self.state();
            state.firewall_removals += 1;
            if let Some(error) = state.firewall_error.clone() {
                return Err(error);
            }
            Ok(std::mem::take(&mut state.firewall_rules))
        })
    }

    fn remove_module_data<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.state();
            assert!(
                !state.installed && state.service == RemoteServiceState::Missing,
                "the data is only deleted once the module and its service are gone"
            );
            state.data_left = false;
            Ok(())
        })
    }

    fn ensure_service<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut state = self.state();
            state.calls.push(Call::EnsureService);
            if let Some(error) = state.service_error.clone() {
                return Err(error);
            }
            let created = state.service == RemoteServiceState::Missing;
            state.service = RemoteServiceState::Running;
            Ok(created)
        })
    }

    fn uninstall<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.state();
            state.calls.push(Call::Uninstall);
            state.logged.push("running ITKJ-Remote.exe --uninstall".to_string());
            if let Some(error) = state.uninstall_error.clone() {
                return Err(error);
            }
            if state.uninstall_removes {
                state.installed = false;
                state.service = RemoteServiceState::Missing;
            }
            Ok(())
        })
    }
}

impl PackageSource for FakeModule {
    fn fetch<'a>(&'a self, package: &'a RemotePackage, dest: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let delay = self.state().fetch_delay;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let mut state = self.state();
            state.calls.push(Call::Fetch(package.version.clone()));
            if let Some(error) = state.fetch_error.clone() {
                return Err(error);
            }
            std::fs::write(dest, b"setup").map_err(|e| e.to_string())
        })
    }

    fn verify<'a>(&'a self, package: &'a RemotePackage, file: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // As the real one: a package not marked as signed is not looked at.
            if !package.signed {
                return Ok(());
            }
            assert!(file.is_file(), "the package must exist while it is checked");
            let mut state = self.state();
            state.calls.push(Call::Verify(package.version.clone()));
            match state.verify_error.clone() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        })
    }
}

/// Everything the agent logs while the tests run, so that a test can check
/// what never reaches the log.
pub struct CapturedLog(Mutex<Vec<String>>);

impl CapturedLog {
    pub fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl log::Log for CapturedLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // The same records the agent's own logger writes at its most talkative setting.
        if !crate::logging::is_own_target(record.target(), record.level()) {
            return;
        }
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(format!(
            "{} {}: {}",
            record.level(),
            record.target(),
            record.args()
        ));
    }
    fn flush(&self) {}
}

/// Installs the capturing logger (once per test run) and returns it. It
/// holds what the agent logged, at every level, since the first call.
pub fn captured_log() -> &'static CapturedLog {
    static LOG: OnceLock<&'static CapturedLog> = OnceLock::new();
    LOG.get_or_init(|| {
        let log: &'static CapturedLog = Box::leak(Box::new(CapturedLog(Mutex::new(Vec::new()))));
        log::set_logger(log).expect("no other logger is installed in the tests");
        log::set_max_level(log::LevelFilter::Trace);
        log
    })
}
