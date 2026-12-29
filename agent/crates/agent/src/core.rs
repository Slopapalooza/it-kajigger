//! Shared state of the running agent and the operations several parts need:
//! sending frames, applying policy, changing isolation, collecting inventory.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::Result;
use kajigger_common::files::{write_json_atomic, TrayStatus};
use kajigger_common::paths::Paths;
use kajigger_common::policy::PolicyConfig;
use kajigger_common::protocol::{
    AgentMessage, Approval, Event, EventKind, Heartbeat, Inventory, IsolationEventData, IsolationSource, JobUpdate,
    Section, Severity, SAFE_MODE_LOCKDOWN_MESSAGE,
};
use kajigger_common::timefmt::now_rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};

use crate::config::{AgentConfig, AgentState, PolicyState};
use crate::defender::silence::{self, Answer, Silence};
use crate::inventory::{self, metrics::MetricsCollector};
use crate::jobs::output::JobSink;
use crate::lockdown::{self, IsolateError};
use crate::platform::{self, DirAcl};
use crate::proc::CancelFlag;
use crate::remote::{self, Remote};
use crate::safety::SafeMode;
use crate::signing;

/// How the agent was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Under the Windows service manager, as LocalSystem.
    Service,
    /// `itkj-agent run`, in a terminal.
    Foreground,
}

/// What the process should do after the runtime stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitAction {
    None,
    /// A new binary is in place; a helper restarts the service.
    RestartForUpdate,
    /// The server asked the agent to remove itself.
    Uninstall,
}

/// Written to `runtime-status.json` for `itkj-agent status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeStatus {
    pub pid: u32,
    pub agent_version: String,
    pub started_at: String,
    pub updated_at: String,
    pub connected: bool,
    pub last_connected_at: Option<String>,
    pub approval: Option<String>,
    /// A technician has to confirm that this computer is the device the server knows.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub claim: bool,
    pub policy_version: u64,
    pub isolated: bool,
    pub safe_mode: bool,
    pub last_error: Option<String>,
    /// The newest policy the agent refused, until a policy at least as new is applied. The server gets a
    /// `policy_refused` event; `itkj-agent status` is where a technician on the device sees it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_policy: Option<RefusedPolicy>,
}

/// A policy that did not pass validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RefusedPolicy {
    pub version: u64,
    pub reason: String,
    pub at: String,
}

/// Longest refusal reason kept for `itkj-agent status`, in characters.
const REFUSED_POLICY_REASON_CHARS: usize = 500;

pub struct Core {
    pub paths: Paths,
    pub safe: SafeMode,
    pub mode: RunMode,
    pub http: reqwest::Client,
    config: Arc<Mutex<AgentConfig>>,
    policy: RwLock<Arc<PolicyState>>,
    pub state: Mutex<AgentState>,
    pub outbox: Outbox,
    volatile_tx: mpsc::Sender<AgentMessage>,
    pub volatile_rx: tokio::sync::Mutex<mpsc::Receiver<AgentMessage>>,
    connected: AtomicBool,
    approved: AtomicBool,
    pub lockdown: Arc<lockdown::Manager>,
    /// ITKJ Remote: the manager and the queue of `remote` messages.
    pub remote: Remote,
    /// The JIT admin module: its installer and the relay to its broker.
    pub jit: crate::jit::Jit,
    /// Signaled when the connection or the approval changes (the JIT relay tells the broker).
    pub link_changed: Notify,
    /// Moves to the server's new address (section 2.5).
    pub relocation: crate::relocate::Relocation,
    /// Signaled after the server address in the configuration changed: the session reconnects to it.
    pub reconnect: Notify,
    /// Signaled when the server can be reached again while the session waits for its next try: it connects now.
    pub connect_now: Notify,
    /// The publishers whose signed builds are accepted, and the checks against them.
    pub signing: Arc<signing::Service>,
    isolation_gate: tokio::sync::Mutex<()>,
    /// Holds back releases of a self-initiated isolation that may predate the server's knowledge of it.
    release_gate: Mutex<ReleaseGate>,
    safe_skip_reported: AtomicBool,
    /// Volatile frames put in the send queue, and taken from it by the session (D3-04, [`Core::volatile_mark`]).
    volatile_queued: std::sync::atomic::AtomicU64,
    volatile_taken: std::sync::atomic::AtomicU64,
    pub jobs: crate::jobs::Registry,
    /// Ghost Shell workspace grants, the change journal, and terminals.
    pub ghost: crate::ghost::Ghost,
    /// The SNMP trap relay (section 12).
    pub relay: crate::snmp_relay::Relay,
    /// Where the antivirus report comes from, and what happens to it while Defender does not answer.
    antivirus: Box<dyn silence::Source>,
    silence: Mutex<Silence>,
    /// BitLocker: jobs waiting for the server to store a recovery key, and the progress refresh.
    pub bitlocker: crate::bitlocker::State,
    /// Desktop previews (section 13).
    pub previews: crate::desktop_preview::Previews,
    /// The file library and the IT folder (section 15).
    pub library: Arc<crate::library::Library>,
    /// Configurations (section 16).
    pub configs: Arc<crate::configs::Configs>,
    /// Set when the agent is shutting down.
    pub stop: CancelFlag,
    pub exit_action: Mutex<ExitAction>,
    /// Signaled whenever a new policy has been stored.
    pub policy_changed: Notify,
    /// Signaled when a user session appears (service mode).
    pub session_changed: Notify,
    metrics: Arc<Mutex<MetricsCollector>>,
    known_users: Mutex<Option<BTreeSet<String>>>,
    /// One lock per inventory section (indexed like `Section::ALL`).
    inventory_gates: [tokio::sync::Mutex<()>; Section::ALL.len()],
    runtime_status: Mutex<RuntimeStatus>,
    /// Writes the tray status on threads of its own (see [`TrayStatusWriter`]).
    tray_writer: TrayStatusWriter,
}

use crate::outbox::Outbox;

/// What the agent reaches the rest of the machine through, besides the
/// firewall: tests put fakes here.
pub struct Machine {
    /// The ITKJ Remote module.
    pub remote: Box<dyn remote::ModuleRunner>,
    /// The JIT admin module.
    pub jit: Box<dyn crate::jit::ModuleHost>,
    /// File signatures and the certificate stores.
    pub signing: signing::Backends,
    /// Where the SNMP relay listens, and its firewall rule.
    pub relay: crate::snmp_relay::Backend,
    /// The antivirus report, and the clock for asking again.
    pub antivirus: Box<dyn silence::Source>,
}

impl Machine {
    /// The real machine.
    pub fn system() -> Machine {
        Machine {
            remote: remote::system_runner(),
            jit: crate::jit::system_host(),
            signing: signing::system_backends(),
            relay: crate::snmp_relay::Backend::system(),
            antivirus: Box::new(silence::Machine),
        }
    }
}

/// Decides when a release (`isolation_desired: false`) may end an isolation the agent started itself
/// (`on_threat.lockdown`) and the server has not confirmed yet.
///
/// On a reconnect after isolating itself offline, the server answers with a `welcome` and, because the
/// desired and actual states differ, a `state` message, both saying "not isolated": a snapshot taken before
/// the server read the agent's report (which goes out right after the `welcome`). Honoring it would release a
/// device that isolated itself because of a threat until the server re-isolates it at the next heartbeat.
/// The server repeats a release in answer to every heartbeat whose `isolation_actual` differs from what it
/// wants, so a release is honored only when it arrives after a heartbeat that left after an earlier release:
/// by then the server has read the report, and a release it still sends is a real one. A real release thus
/// takes at most one heartbeat interval longer.
#[derive(Debug, Default)]
pub struct ReleaseGate {
    /// A release was held back on this connection.
    held: bool,
    /// A heartbeat was sent after that.
    heartbeat_since: bool,
}

impl ReleaseGate {
    /// A new connection: earlier releases and heartbeats say nothing about this one.
    pub fn reset(&mut self) {
        *self = ReleaseGate::default();
    }

    pub fn heartbeat_sent(&mut self) {
        if self.held {
            self.heartbeat_since = true;
        }
    }

    /// Whether a release may be acted on now.
    pub fn allow_release(&mut self, awaiting_server: bool, from_welcome: bool) -> bool {
        if !awaiting_server {
            return true;
        }
        // A `welcome` is a snapshot by definition. It does not count as a held release either: a heartbeat
        // queued while it was handled may leave before the agent's report.
        if from_welcome {
            return false;
        }
        if self.held && self.heartbeat_since {
            return true;
        }
        self.held = true;
        false
    }
}

/// While approval is pending the agent only sends heartbeats and `system` inventory.
pub fn allowed_while_pending(message: &AgentMessage) -> bool {
    match message {
        AgentMessage::Hello(_) | AgentMessage::Heartbeat(_) | AgentMessage::Pong => true,
        AgentMessage::Inventory(inv) => inv.section == Section::System,
        AgentMessage::JobUpdate(_)
        | AgentMessage::Event(_)
        | AgentMessage::RemoteState(_)
        | AgentMessage::GhostState(_)
        | AgentMessage::GhostResult(_)
        | AgentMessage::GhostTermOut(_)
        | AgentMessage::GhostFileOut(_)
        | AgentMessage::SnmpTrap(_)
        | AgentMessage::SnmpRelayState(_)
        | AgentMessage::BitlockerEscrow(_)
        | AgentMessage::SoftwareIcons(_)
        | AgentMessage::DesktopPreview(_)
        | AgentMessage::JitUp(_)
        | AgentMessage::ConfigSecretRequest(_)
        | AgentMessage::AdminPasswordEscrow(_)
        | AgentMessage::AdminPasswordSet(_) => false,
    }
}

impl Core {
    pub fn new(
        paths: Paths,
        safe: SafeMode,
        mode: RunMode,
        config: AgentConfig,
        lockdown: lockdown::Manager,
        machine: Machine,
        stop: CancelFlag,
    ) -> Result<Arc<Core>> {
        let (volatile_tx, volatile_rx) = mpsc::channel(256);
        let policy = PolicyState::load(&paths);
        let mut state = AgentState::load(&paths.state_file());
        let silence = Silence::started(
            machine.antivirus.now(),
            machine.antivirus.uptime(),
            &mut state.av_ask_again_at,
        );
        let outbox = Outbox::open(&paths.outbox_dir());
        let ghost = crate::ghost::Ghost::new(&paths.data_dir);
        let relay = crate::snmp_relay::Relay::new(paths.snmp_relay_file(), machine.relay);
        let status = RuntimeStatus {
            pid: std::process::id(),
            agent_version: kajigger_common::AGENT_VERSION.to_string(),
            started_at: now_rfc3339(),
            safe_mode: safe.is_enabled(),
            policy_version: policy.version,
            ..RuntimeStatus::default()
        };
        let config = Arc::new(Mutex::new(config));
        let lockdown = Arc::new(lockdown);
        // An isolated machine may have no DNS; the lockdown knows where the server is.
        let http = crate::net::http_client_knowing({
            let (config, lockdown) = (config.clone(), lockdown.clone());
            Arc::new(move |host: &str| {
                let server = config.lock().unwrap_or_else(|e| e.into_inner()).server.clone();
                if server.host().eq_ignore_ascii_case(host) {
                    lockdown.server_addresses()
                } else {
                    Vec::new()
                }
            })
        })?;
        // The module's package is downloaded from whatever server the agent is enrolled with at that time.
        let server = {
            let config = config.clone();
            move || config.lock().unwrap_or_else(|e| e.into_inner()).server.clone()
        };
        // Only the installed service changes the machine's trust stores.
        let signing = signing::Service::new(machine.signing, safe, mode == RunMode::Service, &paths);
        let remote_manager = remote::Manager::new(
            machine.remote,
            Box::new(remote::ServerPackages::new(
                http.clone(),
                Box::new(server),
                signing.clone(),
            )),
            safe,
            paths.remote_state_file(),
            paths.tmp_dir(),
        );
        if mode != RunMode::Service {
            remote_manager.forbid_install();
        }
        let jit_manager = crate::jit::Manager::new(
            machine.jit,
            Box::new(crate::jit::ServerBuilds::new(
                http.clone(),
                Box::new({
                    let config = config.clone();
                    move || config.lock().unwrap_or_else(|e| e.into_inner()).server.clone()
                }),
                signing.clone(),
            )),
            safe,
            paths.jit_state_file(),
            paths.tmp_dir(),
        );
        if mode != RunMode::Service {
            jit_manager.forbid_install();
        }
        let tray_writer = TrayStatusWriter::new(&paths);
        let library = Arc::new(crate::library::Library::new(&paths));
        let configs = Arc::new(crate::configs::Configs::new(&paths));
        let relocation = crate::relocate::Relocation::load(paths.relocation_checks_file());
        let core = Arc::new(Core {
            http,
            paths,
            safe,
            mode,
            config,
            policy: RwLock::new(Arc::new(policy)),
            state: Mutex::new(state),
            outbox,
            volatile_tx,
            volatile_rx: tokio::sync::Mutex::new(volatile_rx),
            connected: AtomicBool::new(false),
            approved: AtomicBool::new(false),
            lockdown,
            remote: Remote::new(remote_manager),
            jit: crate::jit::Jit::new(jit_manager),
            link_changed: Notify::new(),
            relocation,
            reconnect: Notify::new(),
            connect_now: Notify::new(),
            signing,
            isolation_gate: tokio::sync::Mutex::new(()),
            release_gate: Mutex::new(ReleaseGate::default()),
            safe_skip_reported: AtomicBool::new(false),
            volatile_queued: std::sync::atomic::AtomicU64::new(0),
            volatile_taken: std::sync::atomic::AtomicU64::new(0),
            jobs: crate::jobs::Registry::default(),
            ghost,
            relay,
            antivirus: machine.antivirus,
            silence: Mutex::new(silence),
            bitlocker: crate::bitlocker::State::default(),
            previews: crate::desktop_preview::Previews::system(),
            library,
            configs,
            stop,
            exit_action: Mutex::new(ExitAction::None),
            policy_changed: Notify::new(),
            session_changed: Notify::new(),
            metrics: Arc::new(Mutex::new(MetricsCollector::new())),
            known_users: Mutex::new(None),
            inventory_gates: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            runtime_status: Mutex::new(status),
            tray_writer,
        });
        // What the remote access manager has to say travels like other frames
        // that are only useful right now.
        let weak = Arc::downgrade(&core);
        core.remote.manager.set_sink(Box::new(move |outgoing| {
            let Some(core) = weak.upgrade() else { return };
            core.send_volatile(match outgoing {
                remote::Outgoing::State(state) => AgentMessage::RemoteState(state),
                remote::Outgoing::Inventory(data) => AgentMessage::Inventory(Inventory {
                    section: Section::Remote,
                    data: serde_json::to_value(data).unwrap_or(Value::Null),
                }),
            });
        }));
        let weak = Arc::downgrade(&core);
        core.jit.manager.set_sink(Box::new(move |data| {
            let Some(core) = weak.upgrade() else { return };
            core.send_volatile(AgentMessage::Inventory(Inventory {
                section: Section::Jit,
                data: serde_json::to_value(data).unwrap_or(Value::Null),
            }));
        }));
        Ok(core)
    }

    /// Creates the data directories. Access rules are only applied when the
    /// agent runs as LocalSystem; a developer running in the foreground keeps
    /// ordinary permissions on the directory they chose.
    pub fn prepare_directories(paths: &Paths) -> Result<()> {
        let create = |dir: &std::path::Path| {
            std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("could not create {}: {e}", dir.display()))
        };
        // Every user may create folders and files under `%ProgramData%`, and whoever owns a folder can
        // change its permissions back at any time. A user who slips a folder of theirs into the data
        // folder (before the agent is installed, or while its folders are being made) would control
        // what the service reads and runs as SYSTEM, so the real data folder is locked before anything
        // is made in it and checked afterward.
        let guarded = ownership::guarded(paths);
        if guarded && !platform::is_system() {
            // An administrator's run (`install`, an elevated `run`): what it writes into the data folder later
            // (`agent.json`, the publisher pin, the log) gets Administrators as owner, not the administrator's
            // own account, whatever the "default owner" policy says. The service trusts only SYSTEM,
            // Administrators, and the owner of the install folder; another administrator's account is none of
            // those, and the service would refuse to start after a reinstall by a colleague.
            if let Err(e) = ownership::administrators_own_new_files() {
                log::warn!(target: "core", "new files keep this account as their owner: {e}");
            }
        }
        if guarded {
            ownership::check_existing(paths)?;
            create(&paths.data_dir)?;
            ownership::check_existing(paths)?;
            ownership::lock_outer(paths);
        }
        for dir in [
            paths.data_dir.clone(),
            paths.log_dir(),
            paths.tmp_dir(),
            paths.outbox_dir(),
            paths.public_dir(),
            paths.tickets_dir(),
        ] {
            create(&dir)?;
        }
        if guarded {
            // Before the access rules: they are applied by name and would follow a junction.
            ownership::check_tree(paths)?;
        }
        if platform::is_system() || guarded {
            let failed = apply_directory_acls_reporting(paths);
            // Only the service fails closed: during `install` an administrator's account still owns the folders
            // (claimed for Administrators afterward), which the check below does not accept, and the service
            // checks again when it starts.
            if guarded && platform::is_system() {
                let open = still_open(&failed, platform::check_trusted_folder);
                if !open.is_empty() {
                    anyhow::bail!(
                        "the access rules of the agent's folders could not be set and other accounts can change \
                         them, so the agent does not use them: {}",
                        open.join("; ")
                    );
                }
            }
        }
        if guarded {
            // Nothing can have been added since the rules were applied; this catches what was
            // added between the first check and the rules.
            ownership::check_tree(paths)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ config

    pub fn config(&self) -> AgentConfig {
        self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Changes the enrollment state and saves it.
    pub fn update_config(&self, change: impl FnOnce(&mut AgentConfig)) {
        let snapshot = {
            let mut guard = self.config.lock().unwrap_or_else(|e| e.into_inner());
            change(&mut guard);
            guard.clone()
        };
        if let Err(e) = snapshot.save(&self.paths) {
            log::error!(target: "config", "could not save the configuration: {e:#}");
        }
    }

    pub fn policy(&self) -> Arc<PolicyState> {
        self.policy.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn with_state<T>(&self, change: impl FnOnce(&mut AgentState) -> T) -> T {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let result = change(&mut guard);
        guard.save(&self.paths.state_file());
        result
    }

    /// [`Core::with_state`] for a change that seldom has anything to do: `change` says whether it did.
    pub fn with_state_if(&self, change: impl FnOnce(&mut AgentState) -> bool) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let changed = change(&mut guard);
        if changed {
            guard.save(&self.paths.state_file());
        }
        changed
    }

    // ------------------------------------------------------- connection

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn is_approved(&self) -> bool {
        self.approved.load(Ordering::SeqCst)
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::SeqCst);
        if !connected {
            self.approved.store(false, Ordering::SeqCst);
        }
        self.link_changed.notify_waiters();
        self.update_runtime_status(|s| {
            s.connected = connected;
            if connected {
                s.last_connected_at = Some(now_rfc3339());
                s.last_error = None;
            }
        });
    }

    pub fn set_approval(&self, approval: Approval) {
        self.approved.store(approval == Approval::Approved, Ordering::SeqCst);
        self.link_changed.notify_waiters();
        self.update_runtime_status(|s| {
            s.approval = Some(
                if approval == Approval::Approved {
                    "approved"
                } else {
                    "pending"
                }
                .to_string(),
            )
        });
    }

    pub fn update_runtime_status(&self, change: impl FnOnce(&mut RuntimeStatus)) {
        let snapshot = {
            let mut guard = self.runtime_status.lock().unwrap_or_else(|e| e.into_inner());
            change(&mut guard);
            guard.updated_at = now_rfc3339();
            guard.policy_version = self.policy().version;
            guard.isolated = self.lockdown.is_isolated();
            guard.clone()
        };
        if let Err(e) = write_json_atomic(&self.paths.runtime_status_file(), &snapshot) {
            log::debug!(target: "core", "could not write the runtime status: {e}");
        }
    }

    // ----------------------------------------------------------- frames

    /// Sends a frame that is only useful right now (heartbeat, inventory,
    /// streamed output). It is dropped when there is no connection.
    pub fn send_volatile(&self, message: AgentMessage) {
        if !self.is_connected() {
            return;
        }
        if !self.is_approved() && !allowed_while_pending(&message) {
            return;
        }
        if self.volatile_tx.try_send(message).is_err() {
            log::warn!(target: "core", "the send queue is full; a frame was dropped");
        } else {
            self.volatile_queued.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// How many volatile frames were queued so far. Once [`Core::volatile_taken_up_to`] this mark, every frame queued
    /// before it has left the queue, and the session sends whatever it took before anything it does next, the outbox
    /// included (D3-04: a job's final frame, stored durably, must not overtake its last `running` frames).
    pub fn volatile_mark(&self) -> u64 {
        self.volatile_queued.load(Ordering::SeqCst)
    }

    /// Whether the session took every volatile frame up to `mark` from the queue (or there is no connection, which
    /// drops them anyway).
    pub fn volatile_taken_up_to(&self, mark: u64) -> bool {
        !self.is_connected() || self.volatile_taken.load(Ordering::SeqCst) >= mark
    }

    /// The session took one frame from the send queue.
    pub fn note_volatile_taken(&self) {
        self.volatile_taken.fetch_add(1, Ordering::SeqCst);
    }

    /// Like [`Core::send_volatile`], but waits (up to five seconds) for room in the
    /// send queue instead of dropping the frame. For streams such as terminal output.
    ///
    /// Returns whether the frame was queued; `false` means it was dropped (not connected, not approved, or
    /// the queue stayed full), so a caller that counts what it sent can count honestly.
    pub async fn send_volatile_wait(&self, message: AgentMessage) -> bool {
        if !self.is_connected() || !self.is_approved() {
            return false;
        }
        if self
            .volatile_tx
            .send_timeout(message, std::time::Duration::from_secs(5))
            .await
            .is_err()
        {
            log::warn!(target: "core", "the send queue stayed full; a frame was dropped");
            return false;
        }
        self.volatile_queued.fetch_add(1, Ordering::SeqCst);
        true
    }

    /// Stores a frame that must reach the server (events, final job updates).
    pub fn send_durable(&self, message: AgentMessage) {
        self.outbox.push(&message);
    }

    pub fn emit_event(&self, event: Event) {
        log::info!(target: "event", "{:?}: {}", event.kind, event.message);
        self.send_durable(AgentMessage::Event(event));
    }

    pub fn isolation_actual(&self) -> bool {
        self.lockdown.is_isolated()
    }

    pub fn release_gate(&self) -> std::sync::MutexGuard<'_, ReleaseGate> {
        self.release_gate.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Builds and sends a heartbeat, and reports users who signed in since the last one.
    pub async fn send_heartbeat(&self) {
        let (sample, idle_seconds) = tokio::join!(inventory::metrics::sample(&self.metrics), crate::idle::seconds());
        let Some(mut metrics) = sample else {
            return;
        };
        metrics.idle_seconds = idle_seconds;

        let current: BTreeSet<String> = metrics.logged_in_users.iter().cloned().collect();
        let previous = self
            .known_users
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(current.clone());
        if let Some(previous) = previous {
            for user in current.difference(&previous) {
                self.emit_event(Event::other(
                    EventKind::UserLogon,
                    Severity::Info,
                    format!("{user} signed in"),
                    json!({ "user": user }),
                ));
            }
        }
        self.send_volatile(AgentMessage::Heartbeat(Heartbeat {
            ts: now_rfc3339(),
            metrics,
            isolation_actual: self.isolation_actual(),
            policy_version: self.policy().version,
        }));
        // Queued behind the outbox, which goes out first: the server reads the isolation report before this.
        self.release_gate().heartbeat_sent();
    }

    // -------------------------------------------------------- inventory

    /// Collects one section, sends it, and returns the data.
    pub async fn collect_and_send(&self, section: Section) -> Result<Value> {
        self.collect_and_send_with(section, true).await
    }

    /// Keeps `section` from being collected until the guard is dropped, after a collection in progress.
    pub async fn hold_inventory(&self, section: Section) -> tokio::sync::MutexGuard<'_, ()> {
        let index = Section::ALL.iter().position(|s| *s == section).unwrap_or(0);
        self.inventory_gates[index].lock().await
    }

    /// [`Core::collect_and_send`]; without `third_party`, a patch scan looks for Windows updates only.
    pub async fn collect_and_send_with(&self, section: Section, third_party: bool) -> Result<Value> {
        // One collection per section at a time. Sections do not wait for
        // each other: the software list after an install must not sit behind
        // a Windows Update scan that takes minutes.
        let _gate = self.hold_inventory(section).await;
        let mut data =
            if section == Section::Remote {
                // Not a collector: the remote access manager knows what it did.
                let report =
                    self.remote.manager.inventory().await.ok_or_else(|| {
                        anyhow::anyhow!("ITKJ Remote is busy; its state is reported when that is done")
                    })?;
                serde_json::to_value(report)?
            } else if section == Section::Jit {
                // Not a collector either: the JIT module manager knows what it installed.
                let report = self.jit.manager.inventory().await.ok_or_else(|| {
                    anyhow::anyhow!("the JIT admin module is busy; its state is reported when that is done")
                })?;
                serde_json::to_value(report)?
            } else if section == Section::Library {
                // The file library knows what it placed (section 15.6).
                self.library.report(self).await
            } else if section == Section::Configurations {
                // So do configurations (section 16.34).
                self.configs.report()
            } else if section == Section::Antivirus {
                self.antivirus_report().await?
            } else {
                let options = inventory::Options {
                    third_party,
                    choco_proxy: crate::choco_proxy::Proxy::of(&self.policy().config),
                    escrow_recovery_keys: self.policy().config.agent.escrow_recovery_keys,
                    safe: self.safe,
                    ..inventory::Options::default()
                };
                inventory::collect(section, options).await?
            };
        if section == Section::Encryption {
            self.bitlocker.note_inventory(&data);
        }
        if section == Section::Patches {
            crate::update_failures::add_to(self, &mut data).await;
        }
        self.send_volatile(AgentMessage::Inventory(Inventory {
            section,
            data: data.clone(),
        }));
        log::info!(target: "inventory", "{} inventory sent", section.as_str());
        Ok(data)
    }

    /// The antivirus report, or an error when it is held back because Defender may only be busy (section 4.4).
    async fn antivirus_report(&self) -> Result<Value> {
        match self.antivirus.ask().await {
            Ok(Answer::Report(report)) => {
                self.with_silence(|silence, _, again| silence.answered(again));
                Ok(report)
            }
            Ok(Answer::Off(report)) => match self.with_silence(|silence, now, again| silence.off(now, again)) {
                None => Ok(report),
                Some(at) => anyhow::bail!(
                    "Microsoft Defender says that it is not running; it may be starting or updating itself, so the last report \
                     stays, and the agent asks again at {}",
                    kajigger_common::timefmt::unix_to_rfc3339(at).unwrap_or_default()
                ),
            },
            Ok(Answer::Silent { report, reason }) => {
                match self.with_silence(|silence, now, again| silence.silent(now, again)) {
                    None => Ok(report),
                    Some(at) => anyhow::bail!(
                        "Microsoft Defender did not answer ({reason}); it may be starting or updating itself, so the last report \
                         stays, and the agent asks again at {}",
                        kajigger_common::timefmt::unix_to_rfc3339(at).unwrap_or_default()
                    ),
                }
            }
            Err(e) => {
                self.with_silence(|silence, now, again| silence.failed(now, again));
                Err(e)
            }
        }
    }

    /// Whether an antivirus report was held back and it is time to ask again.
    pub fn antivirus_due(&self) -> bool {
        self.with_silence(|silence, now, again| silence.due(now, again))
    }

    /// Runs `step` with the time and the stored time of the next question, and stores that when it changed.
    fn with_silence<T>(&self, step: impl FnOnce(&mut Silence, i64, &mut Option<i64>) -> T) -> T {
        let mut silence = self.silence.lock().unwrap_or_else(|e| e.into_inner());
        let before = self.state.lock().unwrap_or_else(|e| e.into_inner()).av_ask_again_at;
        let mut again = before;
        let result = step(&mut silence, self.antivirus.now(), &mut again);
        if again != before {
            self.with_state(|s| s.av_ask_again_at = again);
        }
        result
    }

    /// Sends the given sections, logging (not propagating) failures.
    pub async fn send_inventory(&self, sections: &[Section]) {
        self.send_inventory_with(sections, true).await
    }

    /// [`Core::send_inventory`]; without `third_party`, a patch scan looks for Windows updates only.
    pub async fn send_inventory_with(&self, sections: &[Section], third_party: bool) {
        for section in sections {
            if self.stop.is_canceled() || !self.is_connected() {
                return;
            }
            if !self.is_approved() && *section != Section::System {
                continue;
            }
            if let Err(e) = self.collect_and_send_with(*section, third_party).await {
                log::warn!(target: "inventory", "{} inventory failed: {e:#}", section.as_str());
            }
        }
    }

    // ---------------------------------------------------------- signing

    /// Takes the publisher list from a `welcome` or `signing` message
    /// (protocol section 10) and brings the machine's trust stores in line
    /// with it in the background.
    pub fn on_signing(&self, mut list: kajigger_common::protocol::Signing) {
        // The list is kept either way, but a device that is not approved
        // gets nothing added to its trust stores, whatever the message says
        // (the server sends `install_trust: false` to such a device itself).
        if !self.is_approved() {
            list.install_trust = false;
        }
        if let Err(refusal) = self.signing.accept(list) {
            if refusal.new {
                self.emit_event(Event::other(
                    EventKind::AgentUpdateFailed,
                    Severity::Error,
                    format!(
                        "The agent refused a new publisher list: {}. It keeps the publishers it holds.",
                        refusal.reason
                    ),
                    serde_json::json!({ "component": "signing", "reason": refusal.reason }),
                ));
            }
            return;
        }
        let service = self.signing.clone();
        tokio::task::spawn_blocking(move || service.sync_trust());
    }

    // ----------------------------------------------------------- policy

    /// Handles a `policy` message: validate, persist, then apply.
    pub async fn accept_policy(self: &Arc<Self>, version: u64, raw: Value) {
        let config = match PolicyConfig::from_value(&raw) {
            Ok(c) => c,
            Err(e) => {
                let reason = kajigger_common::validate::clean_text(&e.to_string(), REFUSED_POLICY_REASON_CHARS, false);
                // Once per version, also across restarts: heartbeats go on reporting the version the device keeps, so
                // the server sends the same policy again.
                let reported = self.state.lock().unwrap_or_else(|e| e.into_inner()).refused_policy_reported;
                if reported == Some(version) {
                    log::debug!(target: "policy", "policy version {version} is not valid and was ignored again");
                } else {
                    let kept = self.policy().version;
                    log::error!(
                        target: "policy",
                        "policy version {version} is not valid and was ignored; the device keeps policy version {kept}: {e}"
                    );
                    self.emit_event(Event::other(
                        EventKind::PolicyRefused,
                        Severity::Error,
                        format!("The agent refused policy version {version} and keeps the policy it has: {reason}"),
                        json!({ "version": version, "kept_version": kept, "reason": reason }),
                    ));
                    self.with_state(|s| s.refused_policy_reported = Some(version));
                }
                self.update_runtime_status(|s| {
                    if s.refused_policy.as_ref().is_none_or(|r| r.version != version) {
                        s.refused_policy = Some(RefusedPolicy {
                            version,
                            reason,
                            at: now_rfc3339(),
                        });
                    }
                });
                return;
            }
        };
        if let Err(e) = PolicyState::save(&self.paths, version, &raw) {
            log::error!(target: "policy", "{e:#}");
        }
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(PolicyState { version, config });
        log::info!(target: "policy", "policy version {version} stored");
        let reported = self.state.lock().unwrap_or_else(|e| e.into_inner()).refused_policy_reported;
        if reported.is_some() {
            self.with_state(|s| s.refused_policy_reported = None);
        }
        // Versions do not rise, so the one that applies now ends any refusal.
        self.update_runtime_status(|s| s.refused_policy = None);
        self.write_tray_status();
        // The background tasks (Defender policy, conditions, lockdown refresh,
        // heartbeat timing) pick the new policy up from here.
        self.policy_changed.notify_waiters();
    }

    /// Applies the Defender part of the policy (never in safe mode) and sends
    /// `antivirus` inventory afterward.
    pub async fn apply_antivirus_policy(&self) {
        let policy = self.policy();
        if !policy.config.antivirus.manage {
            return;
        }
        let permit = match self.safe.authorize("apply Defender preferences") {
            Ok(p) => p,
            Err(_) => return,
        };
        let failed = match crate::defender::apply_policy(&permit, &policy.config.antivirus, &self.paths.tmp_dir()).await {
            Ok(report) => {
                log::info!(target: "defender", "applied {} Defender settings", report.applied.len());
                for error in &report.errors {
                    log::warn!(target: "defender", "setting not applied: {error}");
                }
                report.failed()
            }
            Err(e) => {
                log::error!(target: "defender", "could not apply Defender preferences: {e:#}");
                true
            }
        };
        self.with_state(|s| {
            // Tried again soon (tasks.rs, `antivirus_apply_due`); a new version of the policy starts over.
            let before = if s.av_applied_version == Some(policy.version) { s.av_apply_failures } else { 0 };
            s.av_apply_failures = if failed { before.saturating_add(1) } else { 0 };
            s.av_applied_at = Some(now_rfc3339());
            s.av_applied_version = Some(policy.version);
        });
        self.send_inventory(&[Section::Antivirus]).await;
    }

    // -------------------------------------------------------- isolation

    pub fn lockdown_request(&self, reason: &str) -> lockdown::Request {
        let config = self.config();
        let policy = self.policy();
        lockdown::Request {
            server_host: config.server.host().to_string(),
            server_port: config.server.port(),
            allow: policy.config.lockdown.allow.clone(),
            allow_dns: policy.config.lockdown.allow_dns,
            allow_dhcp: policy.config.lockdown.allow_dhcp,
            reason: reason.to_string(),
        }
    }

    fn isolation_event(
        &self,
        severity: Severity,
        message: String,
        isolated: bool,
        source: IsolationSource,
        reason: &str,
    ) {
        self.emit_event(Event::isolation_changed(
            severity,
            message,
            &IsolationEventData {
                isolated,
                source,
                reason: reason.to_string(),
            },
        ));
        self.update_runtime_status(|_| {});
        self.write_tray_status();
    }

    /// Reacts to `isolation_desired` from a `welcome` or `state` message.
    pub async fn on_server_isolation(self: &Arc<Self>, desired: bool, reason: Option<String>, from_welcome: bool) {
        let state = self.lockdown.state();
        if desired {
            self.release_gate().reset();
            if state.isolated {
                // The server now agrees with an isolation the agent started itself.
                self.lockdown.set_awaiting_server(false);
                return;
            }
            let reason = reason.unwrap_or_else(|| "Requested by the server".to_string());
            self.set_isolation(true, IsolationSource::Server, &reason).await;
        } else {
            self.safe_skip_reported.store(false, Ordering::SeqCst);
            if !state.isolated {
                return;
            }
            if !self.release_gate().allow_release(state.awaiting_server, from_welcome) {
                log::info!(target: "lockdown", "keeping self-initiated isolation until the server confirms or releases it after reading the agent's report");
                return;
            }
            let reason = reason.unwrap_or_else(|| "Released by the server".to_string());
            self.set_isolation(false, IsolationSource::Server, &reason).await;
        }
    }

    /// Looks the host names of a lockdown up again and updates its rules when their addresses changed. False when the
    /// agent may not change the firewall.
    pub async fn refresh_lockdown(&self) -> bool {
        let Ok(permit) = self.safe.authorize("lockdown refresh") else {
            return false;
        };
        let manager = self.lockdown.clone();
        let request = self.lockdown_request(&manager.state().reason);
        match tokio::task::spawn_blocking(move || manager.refresh(&permit, &request)).await {
            Ok(Ok(true)) => log::info!(target: "lockdown", "allow rules updated after resolving host names again"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => log::error!(target: "lockdown", "could not refresh the allow rules: {e}"),
            Err(e) => log::error!(target: "lockdown", "the refresh task failed: {e}"),
        }
        true
    }

    /// The server welcomed this device on a connection to `address`.
    pub fn on_server_answered(self: &Arc<Self>, address: std::net::IpAddr) {
        if self.lockdown.server_answered_at(address) {
            let core = self.clone();
            tokio::spawn(async move { core.refresh_lockdown().await });
        }
    }

    /// Takes the server's current addresses from a `state` message, for reaching it again without DNS.
    pub async fn on_server_addresses(&self, told: &[String]) {
        if self.lockdown.learn_server_addresses(told) {
            log::info!(target: "lockdown", "the server's addresses changed; bringing the allow rules up to date");
            self.refresh_lockdown().await;
        }
    }

    /// Isolates or releases the machine and reports the result.
    pub async fn set_isolation(self: &Arc<Self>, isolate: bool, source: IsolationSource, reason: &str) {
        let _gate = self.isolation_gate.lock().await;
        let permit = match self
            .safe
            .authorize(if isolate { "lockdown" } else { "lockdown release" })
        {
            Ok(p) => p,
            Err(_) => {
                // Report once per request, not on every reconnect.
                if !self.safe_skip_reported.swap(true, Ordering::SeqCst) {
                    self.isolation_event(
                        Severity::Warning,
                        SAFE_MODE_LOCKDOWN_MESSAGE.to_string(),
                        self.isolation_actual(),
                        source,
                        reason,
                    );
                }
                return;
            }
        };
        let manager = self.lockdown.clone();
        if isolate {
            if manager.is_isolated() {
                return;
            }
            let request = self.lockdown_request(reason);
            let self_initiated = source == IsolationSource::Policy;
            let result = tokio::task::spawn_blocking(move || manager.isolate(&permit, &request, self_initiated)).await;
            match result {
                Ok(Ok(())) => {
                    self.release_gate().reset();
                    log::warn!(target: "lockdown", "the machine is now isolated: {reason}");
                    // Allow-list entries the agent left out explain an address that cannot be reached now.
                    let mut message = format!("Device isolated: {reason}");
                    if let Some(note) = self.lockdown.ignored_entries() {
                        message.push_str(". ");
                        message.push_str(&note);
                    }
                    self.isolation_event(Severity::Warning, message, true, source, reason);
                }
                Ok(Err(e)) => {
                    log::error!(target: "lockdown", "{e}");
                    let detail = match &e {
                        IsolateError::NotAttempted(m) | IsolateError::RolledBack(m) => m.clone(),
                    };
                    self.isolation_event(
                        Severity::Error,
                        e.to_string(),
                        false,
                        IsolationSource::Rollback,
                        &detail,
                    );
                }
                Err(e) => log::error!(target: "lockdown", "the lockdown task failed: {e}"),
            }
        } else {
            if !manager.is_isolated() {
                return;
            }
            let result = tokio::task::spawn_blocking(move || manager.release(&permit)).await;
            match result {
                Ok(Ok(())) => {
                    log::info!(target: "lockdown", "isolation released");
                    self.isolation_event(
                        Severity::Success,
                        "Device isolation released".to_string(),
                        false,
                        source,
                        reason,
                    );
                }
                Ok(Err(e)) => {
                    log::error!(target: "lockdown", "release had problems: {e}");
                    let isolated = self.isolation_actual();
                    self.isolation_event(
                        Severity::Error,
                        format!("Releasing isolation had problems: {e}"),
                        isolated,
                        source,
                        reason,
                    );
                }
                Err(e) => log::error!(target: "lockdown", "the release task failed: {e}"),
            }
            if !self.lockdown.is_isolated() {
                // The configurations that keep Windows Firewall on waited for this (protocol section 16.37).
                self.configs.wake();
            }
        }
    }

    // -------------------------------------------------------------- tray

    /// Hands the current status to the tray helpers (`public\status-<seq>.json`, and `status.json` for older ones;
    /// see `kajigger_common::status_handoff`). Returns at once: the files are written on threads of their own,
    /// because a user who holds `status.json` with an opportunistic lock can stall its replacement.
    pub fn write_tray_status(&self) {
        let policy = self.policy();
        // A tray the policy turns off is not asked for anything (protocol section 7.1).
        crate::traylink::hub().set_tray_enabled(policy.config.tray.enabled);
        let isolated = self.isolation_actual();
        let status = TrayStatus {
            company_name: policy.config.tray.company_name.clone(),
            support_phone: policy.config.tray.support_phone.clone(),
            support_email: policy.config.tray.support_email.clone(),
            help_request: policy.config.tray.help_request,
            isolated,
            isolation_message: if isolated {
                policy.config.lockdown.message.clone()
            } else {
                String::new()
            },
            device_name: platform::hostname(),
            tray_enabled: policy.config.tray.enabled,
            agent_version: kajigger_common::AGENT_VERSION.to_string(),
            ghost_notice: self.ghost.notice(),
            preview_notice: {
                let previews = &policy.config.desktop_preview;
                (previews.enabled && previews.notify_user).then(|| kajigger_common::files::PreviewNotice {
                    interval_minutes: previews.interval_minutes(),
                })
            },
        };
        match serde_json::to_vec_pretty(&status) {
            Ok(bytes) => self.tray_writer.submit(bytes),
            Err(e) => log::warn!(target: "core", "could not encode the tray status: {e}"),
        }
        // Tests read the files right after this call.
        #[cfg(test)]
        self.tray_writer.flush();
    }

    /// Asks the runtime to stop and says what should happen next.
    pub fn request_exit(&self, action: ExitAction) {
        *self.exit_action.lock().unwrap_or_else(|e| e.into_inner()) = action;
        self.stop.cancel();
    }
}

// ------------------------------------------------------------ tray status writer

/// Writes the tray status away from the async workers, in order, newest last.
///
/// One thread publishes the numbered file the trays read and removes the ones it replaces; it never waits on another
/// user: the file it writes is guarded (see `kajigger_common::status_handoff`), and it removes old files only with
/// [`remove_file_without_waiting`], leaving one that someone holds for the next status. A second thread then rewrites
/// `status.json` for older trays; that may wait on a user who holds it, and only that thread waits. Each thread takes the newest status waiting for it, so a stall never builds a queue, and a status
/// is never written after a newer one. A run of failures is logged once, at `warn`, until a write succeeds again.
struct TrayStatusWriter {
    shared: Arc<TrayWriterShared>,
    dir: std::path::PathBuf,
    legacy: std::path::PathBuf,
    started: std::sync::OnceLock<bool>,
}

#[derive(Default)]
struct TrayWriterShared {
    slot: Mutex<TraySlot>,
    wake: std::sync::Condvar,
}

#[derive(Default)]
struct TraySlot {
    /// Counts `submit` calls; each status carries its count.
    requested: u64,
    /// The newest status not yet published, for the first thread.
    pending: Option<(u64, Vec<u8>)>,
    /// The newest published status not yet copied to `status.json`, with the time its numbered file is stamped with.
    legacy_pending: Option<(u64, Vec<u8>, Option<std::time::SystemTime>)>,
    published: u64,
    legacy_done: u64,
    closed: bool,
}

/// Logs the first failure of a run at `warn`, the rest at `debug`, and the recovery at `info`.
#[derive(Default)]
struct FailureNote {
    failing: bool,
}

impl FailureNote {
    /// Returns whether this call logged at `warn` (for tests).
    fn record(&mut self, what: &str, result: std::io::Result<()>) -> bool {
        match result {
            Ok(()) => {
                if std::mem::take(&mut self.failing) {
                    log::info!(target: "core", "{what}: works again");
                }
                false
            }
            Err(e) if self.failing => {
                log::debug!(target: "core", "{what}: still failing: {e}");
                false
            }
            Err(e) => {
                self.failing = true;
                log::warn!(target: "core", "{what}: {e} (further failures are not logged until it works again)");
                true
            }
        }
    }
}

impl TrayStatusWriter {
    fn new(paths: &Paths) -> TrayStatusWriter {
        TrayStatusWriter {
            shared: Arc::default(),
            dir: paths.public_dir(),
            legacy: paths.status_file(),
            started: std::sync::OnceLock::new(),
        }
    }

    fn submit(&self, bytes: Vec<u8>) {
        let running = *self.started.get_or_init(|| self.start());
        if !running {
            // No thread could be started: write `status.json` here, as the service did before.
            FailureNote::default().record(
                "could not write the tray status file",
                kajigger_common::files::write_atomic(&self.legacy, &bytes),
            );
            return;
        }
        let mut slot = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.requested += 1;
        slot.pending = Some((slot.requested, bytes));
        self.shared.wake.notify_all();
    }

    /// Waits until everything submitted so far is written (or has failed).
    #[cfg(test)]
    fn flush(&self) {
        if self.started.get() != Some(&true) {
            return;
        }
        let mut slot = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        let target = slot.requested;
        while slot.published < target || slot.legacy_done < target {
            slot = self.shared.wake.wait(slot).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn start(&self) -> bool {
        let spawn = |name: &str, run: fn(&TrayWriterShared, &std::path::Path, &std::path::Path)| {
            let shared = self.shared.clone();
            let (dir, legacy) = (self.dir.clone(), self.legacy.clone());
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || run(&shared, &dir, &legacy))
        };
        match spawn("tray-status", publish_loop).and_then(|_| spawn("tray-status-legacy", legacy_loop)) {
            Ok(_) => true,
            Err(e) => {
                log::warn!(target: "core", "could not start the tray status writer: {e}");
                // A thread that did start ends at once.
                self.close();
                false
            }
        }
    }

    fn close(&self) {
        self.shared.slot.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
        self.shared.wake.notify_all();
    }
}

impl Drop for TrayStatusWriter {
    fn drop(&mut self) {
        // The threads write what is waiting and end.
        self.close();
    }
}

/// How long removing an old tray status file waits for a tray that is reading it (a tray's read takes a moment).
const STATUS_REMOVE_PATIENCE: std::time::Duration = std::time::Duration::from_millis(20);

/// Deletes a file without ever waiting on another user, or leaves it. A plain delete waits for anyone holding a
/// read-handle oplock on the file to let go, and any user may take one on a file they can read: that would stall
/// whatever deletes it (the tray status writer, the spool). Here the file is opened exclusively, which cannot wait
/// (`open_without_waiting`) and succeeds only when nobody else has it open, and so nobody can hold an oplock on it;
/// it is then marked for deletion through that handle and goes when the handle closes. A link is removed itself, never
/// what it points to. `WouldBlock` when someone holds the file.
pub(crate) fn remove_file_without_waiting(
    path: &std::path::Path,
    patience: std::time::Duration,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        };
        let file = crate::platform::win::open_without_waiting(
            path,
            crate::platform::win::NoWaitOpen {
                access: DELETE,
                share: 0,
                folders: false,
                as_itself: true,
                patience,
            },
        )?;
        let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the handle is open with delete access for the call; the buffer is one FILE_DISPOSITION_INFO.
        let ok = unsafe {
            SetFileInformationByHandle(
                std::os::windows::io::AsRawHandle::as_raw_handle(&file) as _,
                FileDispositionInfo,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = patience;
        std::fs::remove_file(path)
    }
}

fn publish_loop(shared: &TrayWriterShared, dir: &std::path::Path, legacy: &std::path::Path) {
    let mut publisher = kajigger_common::status_handoff::StatusPublisher::new(dir, legacy);
    let mut note = FailureNote::default();
    let mut leftovers = FailureNote::default();
    let remove = |path: &std::path::Path| remove_file_without_waiting(path, STATUS_REMOVE_PATIENCE);
    loop {
        let (generation, bytes) = {
            let mut slot = shared.slot.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(next) = slot.pending.take() {
                    break next;
                }
                if slot.closed {
                    return;
                }
                slot = shared.wake.wait(slot).unwrap_or_else(|e| e.into_inner());
            }
        };
        let published = publisher.publish_with(&bytes, &remove);
        // Only a status that went out as a numbered file has a time for `status.json` to stay behind; otherwise
        // `status.json`, written with the time it is written, is the newer file and new trays read it too.
        let stamp = published.is_ok().then(|| publisher.current_modified()).flatten();
        note.record("could not write the tray status file", published);
        // Files of earlier runs, and ones someone held before.
        let result = match publisher.remove_stale_with(&remove) {
            0 => Ok(()),
            n => Err(std::io::Error::other(format!("{n} still held open"))),
        };
        leftovers.record("could not remove old tray status files", result);
        let mut slot = shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.published = generation;
        slot.legacy_pending = Some((generation, bytes, stamp));
        shared.wake.notify_all();
    }
}

fn legacy_loop(shared: &TrayWriterShared, _dir: &std::path::Path, legacy: &std::path::Path) {
    let mut note = FailureNote::default();
    loop {
        let (generation, bytes, stamp) = {
            let mut slot = shared.slot.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(next) = slot.legacy_pending.take() {
                    break next;
                }
                // After `closed`, the publisher may still hand over the last status.
                if slot.closed && slot.pending.is_none() && slot.published == slot.requested {
                    return;
                }
                slot = shared.wake.wait(slot).unwrap_or_else(|e| e.into_inner());
            }
        };
        // Stamped just before the numbered file it copies, so no tray prefers it: written late (a user can stall this
        // write), it holds an older status than the newest numbered file, and must not look newer.
        let written = match stamp.and_then(|s| s.checked_sub(std::time::Duration::from_millis(1))) {
            Some(stamp) => kajigger_common::files::write_atomic_stamped(legacy, &bytes, stamp),
            None => kajigger_common::files::write_atomic(legacy, &bytes),
        };
        note.record("could not update status.json for older tray helpers", written);
        let mut slot = shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.legacy_done = generation;
        shared.wake.notify_all();
    }
}

/// Data: SYSTEM and Administrators only. `public`: readable by Users.
/// `spool\tickets`: Users may add files.
pub fn apply_directory_acls(paths: &Paths) {
    let _ = apply_directory_acls_reporting(paths);
}

/// As [`apply_directory_acls`]; returns the folders whose service-read content depends on rules that could not be
/// set (the vendor folder, the data folder, `logs`, `tmp`, `outbox`).
fn apply_directory_acls_reporting(paths: &Paths) -> Vec<std::path::PathBuf> {
    let mut failed = Vec::new();
    // The vendor folder above the data folder (`%ProgramData%\ITKJ`) is created by the agent, and by
    // default anyone could add to a new folder under ProgramData.
    if paths.is_default() {
        if let Some(parent) = paths.data_dir.parent() {
            if let Err(e) = platform::restrict_dir(parent, DirAcl::PublicRead) {
                log::error!(target: "core", "could not set permissions on {}: {e}", parent.display());
                failed.push(parent.to_path_buf());
            }
        }
    }
    // `logs`, `tmp`, and `outbox` get their rules set too instead of relying on inheritance from the data
    // folder: a folder that kept rules of its own from before (an older version, a copy) would keep them.
    for (dir, acl, trusted_content) in [
        (paths.data_dir.clone(), DirAcl::Private, true),
        (paths.log_dir(), DirAcl::Private, true),
        (paths.tmp_dir(), DirAcl::Private, true),
        (paths.outbox_dir(), DirAcl::Private, true),
        (paths.public_dir(), DirAcl::PublicRead, false),
        (paths.tickets_dir(), DirAcl::UserDropbox, false),
    ] {
        if let Err(e) = platform::restrict_dir(&dir, acl) {
            log::error!(target: "core", "could not set permissions on {}: {e}", dir.display());
            if trusted_content {
                failed.push(dir);
            }
        }
    }
    failed
}

/// The folders from [`apply_directory_acls_reporting`] whose rules could not be set and that `check` does not
/// find closed to ordinary users either, with why. A folder whose rules were right already (from an earlier
/// start) is no reason to stop; one that users can write to is, because the service would run what is in it.
pub fn still_open<E: std::fmt::Display>(
    failed: &[std::path::PathBuf],
    check: impl Fn(&std::path::Path) -> std::result::Result<(), E>,
) -> Vec<String> {
    failed
        .iter()
        .filter_map(|dir| check(dir).err().map(|e| format!("{}: {e}", dir.display())))
        .collect()
}

/// Who may own the agent's folders and the files the service reads from them.
pub mod ownership {
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use kajigger_common::paths::Paths;

    /// SYSTEM, Administrators, and TrustedInstaller.
    pub const TRUSTED_OWNERS: [&str; 3] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];

    /// More entries than the agent ever keeps in one of its folders (the outbox holds at most 2000).
    const MAX_CHILDREN: usize = 20_000;

    /// What the file system says about one entry, read without following a link.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Facts {
        /// A junction, symbolic link, or other reparse point.
        pub reparse_point: bool,
        pub owner: String,
    }

    /// Why an entry must not be used, or `None`. `also_trusted` are owners besides
    /// [`TRUSTED_OWNERS`] that only an administrator can be: the account this process runs as and the
    /// owner of the install folder (where policy makes an administrator, not the Administrators group,
    /// the owner of what an administrator creates).
    pub fn problem(facts: &Facts, also_trusted: &[String]) -> Option<String> {
        if facts.reparse_point {
            return Some("is a junction or link".to_string());
        }
        if TRUSTED_OWNERS.contains(&facts.owner.as_str()) || also_trusted.contains(&facts.owner) {
            None
        } else {
            Some(format!(
                "belongs to {}, not to SYSTEM or the administrators",
                facts.owner
            ))
        }
    }

    /// Whether the folders are checked: the real data folder, by the service or an administrator.
    /// A developer's own data folder keeps ordinary permissions.
    pub fn guarded(paths: &Paths) -> bool {
        cfg!(windows) && paths.is_default() && (crate::platform::is_system() || crate::platform::is_elevated())
    }

    fn vendor_dir(paths: &Paths) -> Option<PathBuf> {
        paths.data_dir.parent().map(Path::to_path_buf)
    }

    fn refuse(paths: &Paths, path: &Path, why: &str) -> anyhow::Error {
        let message = format!(
            "{} {why}. Another account may have put it there to take control of the agent, so the agent does not \
             use this folder. Remove {} and install the agent again",
            path.display(),
            paths.data_dir.display()
        );
        log::error!(target: "core", "{message}");
        anyhow::anyhow!(message)
    }

    fn also_trusted() -> Vec<String> {
        let mut owners = Vec::new();
        if let Some(me) = imp::own_sid() {
            owners.push(me);
        }
        if let Ok(Some(facts)) = imp::inspect(&kajigger_common::paths::install_dir()) {
            if !facts.reparse_point {
                owners.push(facts.owner);
            }
        }
        owners
    }

    /// Checks one entry; `Ok(false)` when it is not there.
    fn check(paths: &Paths, path: &Path, trusted: &[String]) -> Result<bool> {
        match imp::inspect(path) {
            Ok(None) => Ok(false),
            Ok(Some(facts)) => match problem(&facts, trusted) {
                Some(why) => Err(refuse(paths, path, &why)),
                None => Ok(true),
            },
            Err(e) => Err(refuse(paths, path, &format!("cannot be inspected ({e})"))),
        }
    }

    /// `%ProgramData%\ITKJ` and the data folder, where they already exist.
    pub fn check_existing(paths: &Paths) -> Result<()> {
        let trusted = also_trusted();
        for dir in vendor_dir(paths).into_iter().chain([paths.data_dir.clone()]) {
            check(paths, &dir, &trusted)?;
        }
        Ok(())
    }

    /// Closes the two outer folders to ordinary users before anything is created in them.
    pub fn lock_outer(paths: &Paths) {
        use crate::platform::{self, DirAcl};
        for (dir, acl) in vendor_dir(paths)
            .map(|d| (d, DirAcl::PublicRead))
            .into_iter()
            .chain([(paths.data_dir.clone(), DirAcl::Private)])
        {
            if let Err(e) = platform::restrict_dir(&dir, acl) {
                log::error!(target: "core", "could not set permissions on {}: {e}", dir.display());
            }
        }
    }

    /// Every folder the agent made, and everything directly inside the ones whose content the service
    /// trusts (not `spool\tickets`, where users' files belong).
    pub fn check_tree(paths: &Paths) -> Result<()> {
        let trusted = also_trusted();
        check_existing(paths)?;
        let spool = paths.tickets_dir().parent().map(Path::to_path_buf);
        let scanned: Vec<PathBuf> = [
            Some(paths.data_dir.clone()),
            Some(paths.log_dir()),
            Some(paths.tmp_dir()),
            Some(paths.outbox_dir()),
            Some(paths.public_dir()),
            spool,
        ]
        .into_iter()
        .flatten()
        .collect();
        for dir in scanned.iter().chain([&paths.tickets_dir()]) {
            if !check(paths, dir, &trusted)? {
                return Err(refuse(paths, dir, "is missing"));
            }
        }
        check_children(paths, &scanned, &trusted)
    }

    /// Whether an entry that `problem` refused may be used after all: it is not a link, the folder it is in is
    /// closed to everyone but SYSTEM and administrators (so only they can have put it there since), and its owner
    /// is a member of the local Administrators group. That is a file an administrator wrote where policy makes the
    /// administrator's own account the owner (the "object creator" owner policy, the built-in Administrator
    /// without Admin Approval Mode): for example `agent.json` after a reinstall by a second administrator. A
    /// planted folder never gets here, because the folder itself is refused first.
    pub fn administrator_entry_accepted(
        facts: &Facts,
        folder_closed: bool,
        owner_is_administrator: impl FnOnce(&str) -> bool,
    ) -> bool {
        !facts.reparse_point && folder_closed && owner_is_administrator(&facts.owner)
    }

    /// Checks the entries directly inside each of `dirs`.
    pub fn check_children(paths: &Paths, dirs: &[PathBuf], trusted: &[String]) -> Result<()> {
        for dir in dirs {
            let entries = std::fs::read_dir(dir).map_err(|e| refuse(paths, dir, &format!("cannot be listed ({e})")))?;
            // Asked once per folder, and only when an entry needs it.
            let mut folder_closed: Option<bool> = None;
            for (n, entry) in entries.enumerate() {
                if n >= MAX_CHILDREN {
                    return Err(refuse(paths, dir, "holds more entries than the agent ever makes"));
                }
                let entry = entry.map_err(|e| refuse(paths, dir, &format!("cannot be listed ({e})")))?;
                let path = entry.path();
                let facts = match imp::inspect(&path) {
                    Ok(None) => continue,
                    Ok(Some(facts)) => facts,
                    Err(e) => return Err(refuse(paths, &path, &format!("cannot be inspected ({e})"))),
                };
                let Some(why) = problem(&facts, trusted) else {
                    continue;
                };
                let closed = *folder_closed.get_or_insert_with(|| crate::platform::check_trusted_folder(dir).is_ok());
                if !administrator_entry_accepted(&facts, closed, imp::is_administrator) {
                    return Err(refuse(paths, &path, &why));
                }
                log::info!(
                    target: "core",
                    "{} belongs to {}, a member of the Administrators group; it is used",
                    path.display(),
                    facts.owner
                );
                // The service makes it its own, so later starts need not ask about the account again.
                if crate::platform::is_system() {
                    if let Err(e) = imp::make_system_owner(&path) {
                        log::warn!(target: "core", "could not make SYSTEM the owner of {}: {e}", path.display());
                    }
                }
            }
        }
        Ok(())
    }

    /// Makes the Administrators group the owner of everything this process creates from now on (its token's
    /// default owner). Fails in a process that is not an elevated administrator.
    pub fn administrators_own_new_files() -> std::io::Result<()> {
        imp::administrators_own_new_files()
    }

    /// The account this process runs as.
    #[cfg(test)]
    pub fn own_sid() -> Option<String> {
        imp::own_sid()
    }

    /// Whether an account is a member of the local Administrators group.
    #[cfg(test)]
    pub fn is_administrator(sid: &str) -> bool {
        imp::is_administrator(sid)
    }

    /// Reads an entry's facts without following a link; `Ok(None)` when nothing is there.
    #[cfg(test)]
    pub fn inspect(path: &Path) -> std::io::Result<Option<Facts>> {
        imp::inspect(path)
    }

    #[cfg(windows)]
    mod imp {
        use std::path::Path;
        use std::ptr::null_mut;

        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        use super::Facts;
        use crate::platform::win::{from_wide_ptr, token_user_sid, wide, Handle};

        pub fn own_sid() -> Option<String> {
            let mut token = null_mut();
            // SAFETY: GetCurrentProcess returns a pseudo handle; the token is closed by `Handle`.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return None;
            }
            let token = Handle(token);
            token_user_sid(token.raw()).ok()
        }

        /// Whether the account `sid` is a member of the local Administrators group (directly or through a domain
        /// group), as Windows works out the groups of a sign-in by that account. `false` when that cannot be done.
        pub fn is_administrator(sid: &str) -> bool {
            crate::platform::win::is_administrators_member(sid)
        }

        /// Makes SYSTEM the owner of the entry at `path`, opened as itself (a link is refused, never followed).
        pub fn make_system_owner(path: &Path) -> std::io::Result<()> {
            use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
            use windows_sys::Win32::Security::{CreateWellKnownSid, WinLocalSystemSid};
            use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
            let path_w = wide(path);
            // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `Handle` below.
            let raw = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let handle = Handle(raw);
            // SAFETY: zero is a valid bit pattern for this plain-data struct; the handle is valid while it lives.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(std::io::Error::other("it is a link"));
            }
            // SECURITY_MAX_SID_SIZE.
            let mut sid = [0u8; 68];
            let mut size = sid.len() as u32;
            // SAFETY: `sid` is a writable buffer of `size` bytes, used while it lives; the handle is valid.
            let status = unsafe {
                if CreateWellKnownSid(WinLocalSystemSid, null_mut(), sid.as_mut_ptr() as PSID, &mut size) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                SetSecurityInfo(
                    handle.raw(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    sid.as_mut_ptr() as PSID,
                    null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(status as i32))
            }
        }

        pub fn administrators_own_new_files() -> std::io::Result<()> {
            use windows_sys::Win32::Security::{
                CreateWellKnownSid, SetTokenInformation, TokenOwner, WinBuiltinAdministratorsSid, TOKEN_ADJUST_DEFAULT,
                TOKEN_OWNER,
            };
            // SECURITY_MAX_SID_SIZE.
            let mut sid = [0u8; 68];
            let mut size = sid.len() as u32;
            // SAFETY: `sid` is a writable buffer of `size` bytes; no domain SID is needed for a builtin group.
            if unsafe {
                CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    null_mut(),
                    sid.as_mut_ptr() as PSID,
                    &mut size,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let mut token = null_mut();
            // SAFETY: GetCurrentProcess returns a pseudo handle; the token is closed by `Handle`.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let token = Handle(token);
            let owner = TOKEN_OWNER {
                Owner: sid.as_mut_ptr() as PSID,
            };
            // SAFETY: `owner` points at the SID in `sid`, which outlives the call; the size is that of TOKEN_OWNER.
            // Windows copies the SID and refuses one the token may not use as owner (not an elevated administrator).
            let done = unsafe {
                SetTokenInformation(
                    token.raw(),
                    TokenOwner,
                    &owner as *const TOKEN_OWNER as *const core::ffi::c_void,
                    std::mem::size_of::<TOKEN_OWNER>() as u32,
                )
            };
            if done == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        /// Whether the open that just failed on this thread failed because the entry is being deleted.
        fn delete_pending() -> bool {
            const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
            #[link(name = "ntdll", kind = "raw-dylib")]
            extern "system" {
                fn RtlGetLastNtStatus() -> i32;
            }
            // SAFETY: reads this thread's last status; no arguments.
            unsafe { RtlGetLastNtStatus() == STATUS_DELETE_PENDING }
        }

        /// One handle answers both questions, so the entry cannot be swapped between them.
        pub fn inspect(path: &Path) -> std::io::Result<Option<Facts>> {
            let path_w = wide(path);
            // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned below.
            let raw = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    READ_CONTROL | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE {
                let e = std::io::Error::last_os_error();
                return match e.kind() {
                    std::io::ErrorKind::NotFound => Ok(None),
                    // Deleted while someone still had it open (without POSIX deletion, as on Windows Server 2016): the
                    // name stays until they close it, but nobody can open it any more, the service included. Gone, as
                    // far as this check goes; refusing it would let any user who holds a file the service removes from
                    // `public` keep the service from starting.
                    _ if delete_pending() => Ok(None),
                    _ => Err(e),
                };
            }
            let handle = Handle(raw);
            // SAFETY: zero is a valid bit pattern for this plain-data struct.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: the handle is valid while `handle` lives.
            if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut owner: PSID = null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: `owner` points into `sd`, which is freed after the SID was copied to a string.
            let owner = unsafe {
                let status = GetSecurityInfo(
                    handle.raw(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut sd,
                );
                if status != ERROR_SUCCESS {
                    return Err(std::io::Error::from_raw_os_error(status as i32));
                }
                let mut text: *mut u16 = null_mut();
                let converted = ConvertSidToStringSidW(owner, &mut text);
                let result = if converted == 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    let s = from_wide_ptr(text);
                    LocalFree(text as _);
                    Ok(s)
                };
                LocalFree(sd as _);
                result?
            };
            Ok(Some(Facts {
                reparse_point: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                owner,
            }))
        }
    }

    #[cfg(not(windows))]
    mod imp {
        use std::path::Path;

        use super::Facts;

        pub fn own_sid() -> Option<String> {
            None
        }

        pub fn administrators_own_new_files() -> std::io::Result<()> {
            Err(std::io::Error::other(crate::platform::UNSUPPORTED))
        }

        pub fn is_administrator(_sid: &str) -> bool {
            false
        }

        pub fn make_system_owner(_path: &Path) -> std::io::Result<()> {
            Err(std::io::Error::other(crate::platform::UNSUPPORTED))
        }

        pub fn inspect(_path: &Path) -> std::io::Result<Option<Facts>> {
            Err(std::io::Error::other(crate::platform::UNSUPPORTED))
        }
    }
}

/// Routes job frames: `running` frames go over the connection if there is
/// one, final frames are stored durably first.
pub struct CoreSink(pub Arc<Core>);

impl JobSink for CoreSink {
    fn mark(&self) -> Option<u64> {
        Some(self.0.volatile_mark())
    }
    fn taken(&self, mark: u64) -> bool {
        self.0.volatile_taken_up_to(mark)
    }
    fn send(&self, update: JobUpdate) {
        if update.is_final {
            self.0.send_durable(AgentMessage::JobUpdate(update));
        } else {
            self.0.send_volatile(AgentMessage::JobUpdate(update));
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::config::ServerUrl;
    use crate::lockdown::{Firewall, ProfileState, Resolver, RuleSet};
    use crate::safety::SystemChange;

    /// A firewall that fails the test if anything tries to change it.
    pub struct UntouchableFirewall;

    impl Firewall for UntouchableFirewall {
        fn read_profiles(&self) -> Result<Vec<ProfileState>, String> {
            Err("no firewall in tests".into())
        }
        fn apply_rules(&self, _: &SystemChange, _: &RuleSet) -> Result<(), String> {
            panic!("the firewall must not be changed in this test")
        }
        fn block_all(&self, _: &SystemChange) -> Result<(), String> {
            panic!("the firewall must not be changed in this test")
        }
        fn restore_profiles(&self, _: &SystemChange, _: &[ProfileState]) -> Result<(), String> {
            panic!("the firewall must not be changed in this test")
        }
        fn remove_rules(&self, _: &SystemChange) -> Result<(), String> {
            panic!("the firewall must not be changed in this test")
        }
    }

    struct NoResolver;
    impl Resolver for NoResolver {
        fn resolve(&self, _: &str) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
    }

    /// A core on a temporary directory with no network, an untouchable
    /// firewall, and no ITKJ Remote on the machine.
    pub fn core(safe: bool) -> Arc<Core> {
        core_with(safe, remote::fake::FakeModule::absent(), |_| {})
    }

    /// As [`core`], with the given ITKJ Remote module. `prepare` can put
    /// files into the data directory before the core reads them.
    pub fn core_with(safe: bool, module: remote::fake::FakeModule, prepare: impl FnOnce(&Paths)) -> Arc<Core> {
        core_with_signing(safe, module, signing::fake::backends(), prepare)
    }

    /// As [`core_with`], with the given signature inspector and certificate stores.
    pub fn core_with_signing(
        safe: bool,
        module: remote::fake::FakeModule,
        signing_backends: signing::Backends,
        prepare: impl FnOnce(&Paths),
    ) -> Arc<Core> {
        core_on(safe, module, signing_backends, silence::fake::FakeSource::default(), prepare)
    }

    /// As [`core`], with the given antivirus and clock.
    pub fn core_with_antivirus(source: silence::fake::FakeSource, prepare: impl FnOnce(&Paths)) -> Arc<Core> {
        core_on(
            true,
            remote::fake::FakeModule::absent(),
            signing::fake::backends(),
            source,
            prepare,
        )
    }

    fn core_on(
        safe: bool,
        module: remote::fake::FakeModule,
        signing_backends: signing::Backends,
        antivirus: silence::fake::FakeSource,
        prepare: impl FnOnce(&Paths),
    ) -> Arc<Core> {
        let paths =
            Paths::new(std::env::temp_dir().join(format!("kajigger-core-test-{}", uuid::Uuid::new_v4().as_simple())));
        Core::prepare_directories(&paths).expect("dirs");
        prepare(&paths);
        let manager = lockdown::Manager::new(
            Box::new(UntouchableFirewall),
            Box::new(NoResolver),
            Box::new(lockdown::TcpProbe),
            paths.lockdown_backup_file(),
            paths.lockdown_state_file(),
        );
        let config = AgentConfig::new(ServerUrl::parse("http://127.0.0.1:9").expect("url"), None);
        Core::new(
            paths,
            SafeMode::new(safe),
            RunMode::Foreground,
            config,
            manager,
            Machine {
                remote: Box::new(module),
                jit: Box::new(crate::jit::fake::FakeHost::absent()),
                signing: signing_backends,
                relay: crate::snmp_relay::fake::backend().0,
                antivirus: Box::new(antivirus),
            },
            CancelFlag::new(),
        )
        .expect("core")
    }

    pub fn cleanup(core: &Core) {
        let _ = std::fs::remove_dir_all(&core.paths.data_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::protocol::{Hello, Metrics};

    #[test]
    fn pending_devices_only_send_heartbeats_and_system_inventory() {
        let inventory = |section| {
            AgentMessage::Inventory(Inventory {
                section,
                data: json!({}),
            })
        };
        assert!(allowed_while_pending(&AgentMessage::Heartbeat(Heartbeat {
            ts: String::new(),
            metrics: Metrics::default(),
            isolation_actual: false,
            policy_version: 0,
        })));
        assert!(allowed_while_pending(&inventory(Section::System)));
        assert!(allowed_while_pending(&AgentMessage::Pong));
        assert!(allowed_while_pending(&AgentMessage::Hello(Hello {
            agent_version: String::new(),
            os_family: String::new(),
            hostname: String::new(),
            policy_version: 0,
            isolation_actual: false,
            safe_mode: false,
            capabilities: vec![],
            server_url: String::new(),
        })));
        for section in [
            Section::Remote,
            Section::Software,
            Section::Patches,
            Section::Antivirus,
            Section::Threats,
            Section::Encryption,
        ] {
            assert!(!allowed_while_pending(&inventory(section)), "{section:?}");
        }
        assert!(!allowed_while_pending(&AgentMessage::JobUpdate(JobUpdate::failed(
            1, "x"
        ))));
        assert!(!allowed_while_pending(&AgentMessage::RemoteState(
            kajigger_common::protocol::RemoteState::disarmed("7e0c")
        )));
        assert!(!allowed_while_pending(&AgentMessage::Event(Event::other(
            EventKind::UserLogon,
            Severity::Info,
            String::new(),
            json!({})
        ))));
    }

    /// Reconnecting after isolating itself offline: the server's `welcome` and connect-time `state` both say
    /// "not isolated" from before it read the agent's report; neither may release the device.
    #[test]
    fn a_stale_release_does_not_end_a_self_isolation() {
        let mut gate = ReleaseGate::default();
        // A heartbeat queued while the welcome was handled may leave before the report.
        assert!(!gate.allow_release(true, true), "welcome snapshot");
        gate.heartbeat_sent();
        assert!(!gate.allow_release(true, false), "connect-time state snapshot");
        // The server reads the report before the next heartbeat. A release it still sends is real.
        gate.heartbeat_sent();
        assert!(gate.allow_release(true, false));

        // Without a heartbeat in between, repeated releases stay held.
        let mut gate = ReleaseGate::default();
        assert!(!gate.allow_release(true, false));
        assert!(!gate.allow_release(true, false));
        // A new connection starts over.
        gate.heartbeat_sent();
        gate.reset();
        assert!(!gate.allow_release(true, false));

        // An isolation the server asked for (or one it already confirmed) is released at once.
        let mut gate = ReleaseGate::default();
        assert!(gate.allow_release(false, true));
        assert!(gate.allow_release(false, false));
    }

    #[test]
    fn folders_whose_rules_failed_stop_the_service_only_while_others_can_change_them() {
        let failed = vec![
            std::path::PathBuf::from(r"C:\ProgramData\ITKJ\Endpoint Agent"),
            std::path::PathBuf::from(r"C:\ProgramData\ITKJ\Endpoint Agent\tmp"),
        ];
        // Rules from an earlier start are still right: no reason to stop.
        assert!(still_open(&failed, |_| Ok::<(), String>(())).is_empty());
        let open = still_open(&failed, |dir| {
            if dir.ends_with("tmp") {
                Err("can be changed by Users (S-1-5-32-545)".to_string())
            } else {
                Ok(())
            }
        });
        assert_eq!(open.len(), 1);
        assert!(open[0].contains(r"tmp: can be changed by Users"), "{open:?}");
        assert!(still_open(&[], |_| Err::<(), _>("never asked")).is_empty());
    }

    /// Only an elevated administrator may make Administrators the owner of what it creates; this test
    /// process is usually not one, and nothing may change then.
    #[cfg(windows)]
    #[test]
    fn administrators_become_owners_only_in_an_elevated_process() {
        if platform::is_system() {
            return;
        }
        let result = ownership::administrators_own_new_files();
        let dir = std::env::temp_dir().join(format!("kajigger-owner-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let owner = ownership::inspect(&dir).expect("inspect").expect("there").owner;
        let _ = std::fs::remove_dir_all(&dir);
        if platform::is_elevated() {
            result.expect("an elevated administrator may");
            assert_eq!(owner, ownership::TRUSTED_OWNERS[1]);
        } else {
            assert!(result.is_err(), "a standard process cannot");
            assert_eq!(Some(owner), ownership::own_sid());
        }
    }

    /// The tray ignores a status file over 64 KiB, and with it the isolation notice: oversized policy text is
    /// bounded where the file is written.
    #[test]
    fn an_oversized_policy_still_gives_the_tray_a_status_it_reads() {
        let core = testing::core(false);
        let huge = "x".repeat(200_000);
        let raw = json!({
            "tray": { "company_name": huge, "support_phone": huge, "support_email": huge },
            "lockdown": { "message": format!("line one\r\n{huge}") }
        });
        *core.policy.write().expect("policy") = Arc::new(PolicyState {
            version: 2,
            config: PolicyConfig::from_value(&raw).expect("policy"),
        });
        core.write_tray_status();
        let bytes = std::fs::read(core.paths.status_file()).expect("status");
        assert!(
            (bytes.len() as u64) < kajigger_common::files::MAX_STATUS_BYTES,
            "{} bytes",
            bytes.len()
        );
        let status: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(status["company_name"].as_str().map(|s| s.chars().count()), Some(100));
        testing::cleanup(&core);
    }

    /// A file an administrator's own account owns (the "object creator" owner policy, a reinstall by a second
    /// administrator) is used when its folder is closed to others; a link, a file in a folder others can change,
    /// and a file of an ordinary account never are.
    /// What a standard user can still do to the tray status, with real handles and oplocks: none of it makes the
    /// service's status writer or a tray wait, or makes the trays show an older status.
    #[cfg(windows)]
    #[test]
    fn no_user_can_make_the_status_writer_or_a_tray_wait() {
        use crate::platform::win::test_oplock::{hold, HANDLE as H, READ as R, WRITE as W};
        use kajigger_common::status_handoff::{read_newest_status, read_status_file, StatusPublisher, StatusRead};
        use std::os::windows::fs::OpenOptionsExt;
        use std::time::{Duration, Instant};
        const GENERIC_READ: u32 = 0x8000_0000;
        const SHARE_ALL: u32 = 0x7;
        let core = testing::core(false);
        let public = core.paths.public_dir();
        let legacy = core.paths.status_file();
        let numbered = || -> Vec<std::path::PathBuf> {
            let mut found: Vec<_> = std::fs::read_dir(&public)
                .expect("list")
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("status-"))
                .map(|e| e.path())
                .collect();
            found.sort();
            found
        };
        let company = || match read_newest_status(
            &public,
            &legacy,
            |p| read_status_file(p, 64 * 1024),
            |b| serde_json::from_slice::<TrayStatus>(b).ok(),
        ) {
            StatusRead::Read(status) => status.company_name,
            other => panic!("{other:?}"),
        };
        let publish = |name: &str| {
            let raw = json!({ "tray": { "company_name": name } });
            *core.policy.write().expect("policy") = Arc::new(PolicyState {
                version: 3,
                config: PolicyConfig::from_value(&raw).expect("policy"),
            });
            let started = Instant::now();
            core.write_tray_status();
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{name}: {:?}",
                started.elapsed()
            );
        };
        publish("One");
        let first = numbered().pop().expect("a numbered file");

        // A read-handle oplock on the current file (granted although the file is guarded).
        let holder = hold(&first, R | H, GENERIC_READ, SHARE_ALL).expect("oplock");
        // With a plain delete, as before, the writer waits for the holder to let go.
        let other = public.join("other");
        std::fs::create_dir_all(&other).expect("mkdir");
        let mut before = StatusPublisher::new(&other, &other.join("status.json"));
        before.publish(b"a").expect("publish");
        let old = other.join(kajigger_common::status_handoff::status_file_name(
            before.current_seq().unwrap(),
        ));
        let old_holder = hold(&old, R | H, GENERIC_READ, SHARE_ALL).expect("oplock");
        let stalled = std::thread::spawn(move || before.publish(b"b"));
        std::thread::sleep(Duration::from_millis(400));
        assert!(!stalled.is_finished(), "a plain delete waits for the holder");
        // Now: the next status goes out at once, and the held file is left.
        publish("Two");
        assert_eq!(company(), "Two");
        assert!(numbered().contains(&first), "the held file is left for later");
        drop(holder);
        publish("Three");
        assert_eq!(numbered().len(), 1, "and removed once it is let go");
        drop(old_holder);
        let _ = stalled.join();

        // status.json is stamped before the numbered file it copies, so trays read the guarded file. A status.json
        // whose write a user stalled lands late with an older status; it must not look newer.
        let newest = numbered().pop().expect("newest");
        let time = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).expect("time");
        assert!(time(&legacy) < time(&newest));
        // Any oplock on status.json (nobody else holds it): the tray never waits, and still reads the newest status.
        let holder = hold(&legacy, R | W | H, GENERIC_READ, SHARE_ALL).expect("oplock");
        let plain_path = legacy.clone();
        let plain = std::thread::spawn(move || std::fs::read(plain_path).map(drop));
        std::thread::sleep(Duration::from_millis(400));
        assert!(!plain.is_finished(), "a plain read waits for the holder");
        let started = Instant::now();
        assert!(read_status_file(&legacy, 64 * 1024).is_none());
        assert_eq!(company(), "Three");
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(holder);
        let _ = plain.join();

        // While the writer runs, nobody can hold `public` without sharing (which would keep the trays from listing it).
        let exclusive = std::fs::OpenOptions::new()
            .access_mode(0x1)
            .share_mode(0)
            .custom_flags(0x0200_0000)
            .open(&public);
        assert!(exclusive.is_err(), "public can be held without sharing");
        testing::cleanup(&core);
    }

    /// A file deleted while someone still has it open keeps its name until they close it (without POSIX deletion,
    /// as on Windows Server 2016) and cannot be opened by anyone: the start-up check passes over it instead of
    /// refusing to start.
    #[cfg(windows)]
    #[test]
    fn a_file_being_deleted_does_not_stop_the_service() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        };
        let dir = std::env::temp_dir().join(format!("kajigger-pending-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("status-00000000000000000001.json");
        std::fs::write(&file, b"{}").expect("write");
        let user = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7)
            .open(&file)
            .expect("open");
        let deleter = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(0x7)
            .open(&file)
            .expect("open to delete");
        let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the handle has delete access; the buffer is one FILE_DISPOSITION_INFO.
        let marked = unsafe {
            SetFileInformationByHandle(
                std::os::windows::io::AsRawHandle::as_raw_handle(&deleter) as _,
                FileDispositionInfo,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        assert_ne!(marked, 0, "{}", std::io::Error::last_os_error());
        drop(deleter);
        assert_eq!(std::fs::read_dir(&dir).expect("list").count(), 1, "the name stays");
        assert!(ownership::inspect(&file).expect("not an error").is_none());
        // Anything else that cannot be opened is still an error.
        assert!(ownership::inspect(&dir.join("missing")).expect("missing").is_none());
        drop(user);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn files_are_removed_without_waiting_or_left() {
        use crate::platform::win::test_oplock::{hold, HANDLE as H, READ as R};
        use std::time::{Duration, Instant};
        let dir = std::env::temp_dir().join(format!("kajigger-remove-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("a.json");
        std::fs::write(&file, b"{}").expect("write");
        remove_file_without_waiting(&file, Duration::from_millis(50)).expect("removed");
        assert!(!file.exists());
        assert!(
            remove_file_without_waiting(&dir, Duration::from_millis(50)).is_err(),
            "not a folder"
        );
        std::fs::write(&file, b"{}").expect("write");
        // Held open by someone, with or without an oplock: left, at once.
        for oplock in [true, false] {
            let held: Box<dyn std::any::Any> = if oplock {
                Box::new(hold(&file, R | H, 0x8000_0000, 0x7).expect("oplock"))
            } else {
                use std::os::windows::fs::OpenOptionsExt;
                Box::new(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(0x7)
                        .open(&file)
                        .expect("open"),
                )
            };
            let started = Instant::now();
            let err = remove_file_without_waiting(&file, Duration::from_millis(50)).expect_err("held");
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            assert!(started.elapsed() < Duration::from_secs(1));
            assert!(file.exists());
            drop(held);
        }
        remove_file_without_waiting(&file, Duration::from_millis(50)).expect("removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tray status goes out as a numbered file (which no user can lock) and as `status.json` for older trays,
    /// in order; a user holding `status.json` keeps only older trays from the news.
    #[test]
    fn the_tray_status_reaches_trays_even_when_status_json_is_held() {
        use kajigger_common::status_handoff::{read_newest_status, StatusRead};
        let core = testing::core(false);
        let read = |core: &Core| {
            read_newest_status(
                &core.paths.public_dir(),
                &core.paths.status_file(),
                |p| std::fs::read(p).ok(),
                |b| serde_json::from_slice::<TrayStatus>(b).ok(),
            )
        };
        core.write_tray_status();
        let StatusRead::Read(first) = read(&core) else {
            panic!("no status")
        };
        assert!(!first.isolated);
        let numbered = || {
            std::fs::read_dir(core.paths.public_dir())
                .expect("list")
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("status-"))
                .count()
        };
        assert_eq!(numbered(), 1);
        assert!(core.paths.status_file().exists(), "older trays still get status.json");

        #[cfg(windows)]
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(core.paths.status_file())
                .expect("hold status.json without sharing")
        };
        let raw = json!({ "tray": { "company_name": "Blue IT" } });
        *core.policy.write().expect("policy") = Arc::new(PolicyState {
            version: 3,
            config: PolicyConfig::from_value(&raw).expect("policy"),
        });
        core.write_tray_status();
        let StatusRead::Read(second) = read(&core) else {
            panic!("no status")
        };
        assert_eq!(second.company_name, "Blue IT", "the newest status counts");
        assert_eq!(numbered(), 1, "old numbered files are removed");
        #[cfg(windows)]
        drop(held);
        testing::cleanup(&core);
    }

    /// A refused policy shows in `itkj-agent status` (through `runtime-status.json`) until a policy is applied, and is
    /// reported to the server once.
    #[tokio::test]
    async fn a_refused_policy_is_shown_in_the_status_until_one_applies() {
        let core = testing::core(false);
        let runtime = |core: &Core| -> RuntimeStatus {
            serde_json::from_str(&std::fs::read_to_string(core.paths.runtime_status_file()).expect("read"))
                .expect("json")
        };
        core.accept_policy(5, json!({"agent": {"heartbeat_seconds": "often\r\nX"}}))
            .await;
        let refused = runtime(&core).refused_policy.expect("recorded");
        assert_eq!(refused.version, 5);
        assert!(
            !refused.reason.is_empty() && !refused.reason.contains('\n'),
            "{}",
            refused.reason
        );
        assert_eq!(core.policy().version, 0, "the device keeps what it had");
        let text = crate::status::report(&core.paths).join("\n");
        assert!(text.contains("Refused policy:   version 5"), "{text}");
        let reported = |core: &Core| -> Vec<Value> {
            let events = core.outbox.pending(10).into_iter().map(|(_, m)| serde_json::to_value(m).expect("json"));
            events.filter(|e| e["kind"] == "policy_refused").collect()
        };
        let events = reported(&core);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["type"], "event");
        assert_eq!(events[0]["severity"], "error");
        assert_eq!(
            events[0]["data"],
            json!({ "version": 5, "kept_version": 0, "reason": refused.reason })
        );
        assert_eq!(
            AgentState::load(&core.paths.state_file()).refused_policy_reported,
            Some(5),
            "a restarted agent does not report it again"
        );
        core.accept_policy(5, json!({"agent": {"heartbeat_seconds": "often"}})).await;
        assert_eq!(reported(&core).len(), 1, "the same version again is not reported again");
        core.accept_policy(7, json!({"agent": 7})).await;
        assert_eq!(reported(&core).len(), 2, "another version is");
        core.accept_policy(8, json!({})).await;
        assert_eq!(core.with_state(|s| s.refused_policy_reported), None);
        core.accept_policy(9, json!({"agent": 7})).await;

        core.accept_policy(4, json!({})).await;
        assert!(runtime(&core).refused_policy.is_none(), "the version of a good policy can be a lower number");
        testing::cleanup(&core);
    }

    #[test]
    fn a_run_of_failures_is_logged_once() {
        let mut note = FailureNote::default();
        let fail = || Err(std::io::Error::other("held"));
        assert!(note.record("x", fail()), "the first failure is a warning");
        assert!(!note.record("x", fail()));
        assert!(!note.record("x", fail()));
        assert!(!note.record("x", Ok(())));
        assert!(note.record("x", fail()), "a new run is a new warning");
    }

    #[test]
    fn a_file_an_administrator_wrote_into_a_closed_folder_is_used() {
        use ownership::{administrator_entry_accepted, Facts};
        let admin = "S-1-5-21-1-2-3-500";
        let user = "S-1-5-21-1-2-3-1001";
        let is_admin = |sid: &str| sid == admin;
        let file = |owner: &str, reparse_point: bool| Facts {
            reparse_point,
            owner: owner.to_string(),
        };
        assert!(administrator_entry_accepted(&file(admin, false), true, is_admin));
        assert!(!administrator_entry_accepted(&file(user, false), true, is_admin));
        assert!(
            !administrator_entry_accepted(&file(admin, false), false, is_admin),
            "the folder is open"
        );
        assert!(
            !administrator_entry_accepted(&file(admin, true), true, is_admin),
            "a link"
        );
        // The membership is not even asked about when the folder is open.
        assert!(!administrator_entry_accepted(&file(admin, false), false, |_| panic!(
            "not asked"
        )));
    }

    /// The membership as Windows works it out for an account, compared with what `whoami` says about this one.
    #[cfg(windows)]
    #[test]
    fn administrators_are_known_by_their_groups() {
        assert!(ownership::is_administrator("S-1-5-32-544"));
        assert!(!ownership::is_administrator("not a SID"));
        assert!(
            !ownership::is_administrator("S-1-5-21-1-2-3-424242"),
            "an account that does not exist"
        );
        let me = ownership::own_sid().expect("own sid");
        let groups = std::process::Command::new(crate::platform::system_program("whoami.exe"))
            .args(["/groups", "/fo", "csv", "/nh"])
            .output()
            .expect("whoami");
        let listed = String::from_utf8_lossy(&groups.stdout).contains("S-1-5-32-544");
        // A filtered (not elevated) administrator still lists the group, for deny only; the membership is real.
        assert_eq!(ownership::is_administrator(&me), listed, "{me}");
    }

    #[test]
    fn only_system_and_administrators_may_own_the_data_folders() {
        use ownership::{problem, Facts};
        let facts = |owner: &str, reparse_point: bool| Facts {
            reparse_point,
            owner: owner.to_string(),
        };
        for owner in ownership::TRUSTED_OWNERS {
            assert_eq!(problem(&facts(owner, false), &[]), None, "{owner}");
        }
        let user = "S-1-5-21-1-2-3-1001";
        assert!(problem(&facts(user, false), &[])
            .expect("a user's folder")
            .contains(user));
        assert_eq!(problem(&facts(user, false), &[user.to_string()]), None);
        assert!(
            problem(&facts("S-1-5-18", true), &[])
                .expect("a link")
                .contains("junction"),
            "a link is refused whoever owns it"
        );
    }

    /// A folder a user planted is found by the same calls the service makes, without following links.
    #[cfg(windows)]
    #[test]
    fn planted_entries_in_the_data_folders_are_refused() {
        let paths =
            Paths::new(std::env::temp_dir().join(format!("kajigger-owner-test-{}", uuid::Uuid::new_v4().as_simple())));
        let tmp = paths.tmp_dir();
        // The planted folder and file belong to the test's account. An elevated administrator's would belong to
        // the Administrators group, whose entries the agent trusts.
        std::fs::create_dir_all(&tmp).expect("mkdir");
        crate::platform::win::make_own(&tmp).expect("owner");
        std::fs::write(tmp.join("job.ps1"), b"x").expect("file");
        crate::platform::win::make_own(&tmp.join("job.ps1")).expect("owner");
        let me = ownership::own_sid().expect("own sid");

        let facts = ownership::inspect(&tmp).expect("inspect").expect("present");
        assert_eq!(facts.owner, me);
        assert!(!facts.reparse_point);
        assert_eq!(ownership::inspect(&tmp.join("missing")).expect("inspect"), None);

        // Owned by this test's account: refused unless that account is trusted.
        assert!(ownership::check_children(&paths, std::slice::from_ref(&tmp), &[]).is_err());
        ownership::check_children(&paths, std::slice::from_ref(&tmp), std::slice::from_ref(&me)).expect("own files");

        // A junction is refused even when its owner is trusted.
        let target = paths.data_dir.join("elsewhere");
        std::fs::create_dir_all(&target).expect("target");
        let junction = tmp.join("scripts");
        let made = std::process::Command::new(crate::platform::system_program("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        assert!(
            ownership::inspect(&junction)
                .expect("inspect")
                .expect("present")
                .reparse_point
        );
        let refused = ownership::check_children(&paths, std::slice::from_ref(&tmp), std::slice::from_ref(&me))
            .expect_err("junction");
        assert!(refused.to_string().contains("junction"), "{refused}");
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[tokio::test]
    async fn safe_mode_reports_lockdown_as_skipped_and_never_touches_the_firewall() {
        let core = testing::core(true);
        core.on_server_isolation(true, Some("Threat detected".into()), false)
            .await;
        // A reconnect repeats the request; the event is not repeated.
        core.on_server_isolation(true, Some("Threat detected".into()), true)
            .await;
        core.set_isolation(true, IsolationSource::Policy, "Threat detected")
            .await;

        let pending = core.outbox.pending(10);
        assert_eq!(pending.len(), 1);
        match &pending[0].1 {
            AgentMessage::Event(e) => {
                assert_eq!(e.kind, EventKind::IsolationChanged);
                assert_eq!(e.severity, Severity::Warning);
                assert_eq!(e.message, "lockdown skipped: agent is in safe mode");
                assert_eq!(
                    e.data,
                    json!({"isolated": false, "source": "server", "reason": "Threat detected"})
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(!core.isolation_actual());
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn failed_lockdown_is_reported_as_a_rollback_event() {
        // Not safe mode: the manager runs, cannot resolve the server, and
        // must report an error without having changed anything.
        let core = testing::core(false);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse("http://unresolvable.invalid:8080").expect("url")
        });
        core.set_isolation(true, IsolationSource::Server, "test").await;
        let pending = core.outbox.pending(10);
        assert_eq!(pending.len(), 1);
        match &pending[0].1 {
            AgentMessage::Event(e) => {
                assert_eq!(e.severity, Severity::Error);
                assert_eq!(e.data["isolated"], false);
                assert_eq!(e.data["source"], "rollback");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(!core.isolation_actual());
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn frames_follow_the_connection_and_approval_state() {
        let core = testing::core(true);
        let update = || AgentMessage::JobUpdate(JobUpdate::running(1, "x".into()));
        // Not connected: volatile frames are dropped.
        core.send_volatile(update());
        assert!(core.volatile_rx.lock().await.try_recv().is_err());

        // Connected but pending: only heartbeats and system inventory pass.
        core.set_connected(true);
        core.send_volatile(update());
        core.send_volatile(AgentMessage::Inventory(Inventory {
            section: Section::System,
            data: json!({}),
        }));
        let got = core.volatile_rx.lock().await.try_recv().expect("system inventory");
        assert!(matches!(got, AgentMessage::Inventory(_)));
        assert!(core.volatile_rx.lock().await.try_recv().is_err());

        // Approved: everything passes.
        core.set_approval(Approval::Approved);
        core.send_volatile(update());
        assert!(matches!(
            core.volatile_rx.lock().await.try_recv(),
            Ok(AgentMessage::JobUpdate(_))
        ));

        // Final job frames are stored durably, whatever the connection state.
        core.set_connected(false);
        CoreSink(core.clone()).send(JobUpdate::failed(9, "x"));
        CoreSink(core.clone()).send(JobUpdate::running(9, "dropped".into()));
        assert_eq!(core.outbox.pending(10).len(), 1);
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn invalid_policy_is_ignored_and_valid_policy_is_persisted() {
        let core = testing::core(true);
        core.accept_policy(5, json!({"agent": {"heartbeat_seconds": "x"}}))
            .await;
        assert_eq!(core.policy().version, 0);

        core.accept_policy(
            6,
            json!({"agent": {"heartbeat_seconds": 30}, "tray": {"company_name": "Blue IT", "help_request": false}}),
        )
        .await;
        assert_eq!(core.policy().version, 6);
        assert_eq!(PolicyState::load(&core.paths).version, 6);
        let status: TrayStatus =
            serde_json::from_str(&std::fs::read_to_string(core.paths.status_file()).expect("status")).expect("json");
        assert_eq!(status.company_name, "Blue IT");
        assert!(!status.help_request);
        assert!(!status.isolated);
        testing::cleanup(&core);
    }
}
