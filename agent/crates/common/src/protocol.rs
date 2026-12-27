//! Wire types for `docs/agent-protocol.md` (v1).
//!
//! Unknown `type` values and unknown fields are ignored, as the protocol
//! requires: server messages fall back to [`ServerMessage::Unknown`] and no
//! struct denies unknown fields.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Reads a field, falling back to its default when the value does not fit,
/// so one malformed field never costs the rest of the message. The value
/// that did not fit is not kept or quoted anywhere.
pub fn lenient<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    let value = Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

/// Reads a field that may be `null`, which then counts as absent. The server is written in Go, which encodes an
/// empty list or map that was never allocated as `null`; a value of the wrong type is still an error.
pub fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Reads a session password without ever quoting it. Absent or `null` is no password. A value that is not text
/// was still sent as a password, so it must not read as "none": a `prompt` session would then be armed without
/// the password the server asked for. It becomes a value no consumer accepts (a control character), which keeps
/// the rest of the message and gets the arm refused with a clear reason.
fn password_or_unusable<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<SessionPassword, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::String(text) => SessionPassword(text),
        Value::Null => SessionPassword::default(),
        _ => SessionPassword(char::from(0u8).to_string()),
    })
}

/// Reads a list, leaving out the elements that do not fit.
pub fn lenient_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::Array(items) => items
            .into_iter()
            .filter_map(|item| serde_json::from_value(item).ok())
            .collect(),
        _ => Vec::new(),
    })
}

/// Maximum WebSocket frame size in either direction.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `output` length of one `job_update` frame.
pub const OUTPUT_FRAME_BYTES: usize = 64 * 1024;
/// Total output cap per job.
pub const OUTPUT_TOTAL_BYTES: usize = 1024 * 1024;
/// Appended once when the cap is reached.
pub const OUTPUT_TRUNCATED_MARKER: &str = "\n[output truncated]";
/// Error text for job kinds refused in safe mode.
pub const SAFE_MODE_REFUSAL: &str = "refused: agent is in safe mode";
/// Event message when lockdown is requested in safe mode.
pub const SAFE_MODE_LOCKDOWN_MESSAGE: &str = "lockdown skipped: agent is in safe mode";
/// Error text for unknown job kinds.
pub const UNSUPPORTED_JOB_KIND: &str = "unsupported job kind";
/// Error text when `run_as: "user"` finds nobody signed in.
pub const NO_USER_SIGNED_IN: &str = "no user is signed in";
/// `error` of the `remote` inventory section when safe mode keeps the agent from managing ITKJ Remote.
pub const SAFE_MODE_REMOTE_MESSAGE: &str = "remote access skipped: agent is in safe mode";
/// `remote_state` error when a session needs someone to accept it and nobody is signed in.
pub const NOBODY_SIGNED_IN_TO_ACCEPT: &str = "nobody is signed in to accept the connection";

/// Capabilities announced in `hello`.
pub const CAPABILITIES: &[&str] = &[
    "script",
    "choco",
    "windows_update",
    "defender",
    "lockdown",
    "tray",
    "run_as_user",
    "remote",
    "ghost",
    "ghost_user_context",
    "ghost_files",
    "ghost_files_tree",
    "ghost_files_scan",
    "ghost_files_saved",
    "ghost_files_create",
    "snmp_relay",
    "bitlocker_enable",
    "software_icons",
    "desktop_preview",
    "server_address",
    "software_replace",
    "choco_business",
    "file_library",
    "script_fields",
    crate::configs::CAPABILITY,
    crate::configs::CAPABILITY_WIFI,
    crate::configs::CAPABILITY_BROWSER,
    crate::configs::CAPABILITY_TASKBAR,
    crate::configs::CAPABILITIES_STAGE2[0],
    crate::configs::CAPABILITIES_STAGE2[1],
    crate::configs::CAPABILITIES_STAGE2[2],
    crate::configs::CAPABILITIES_STAGE2[3],
    crate::configs::CAPABILITIES_STAGE2[4],
    crate::configs::CAPABILITIES_STAGE2[5],
    crate::configs::CAPABILITIES_STAGE2[6],
    crate::configs::CAPABILITIES_STAGE2[7],
    crate::configs::CAPABILITIES_STAGE2[8],
    crate::configs::CAPABILITIES_STAGE2[9],
    crate::configs::CAPABILITIES_STAGE2[10],
    crate::configs::CAPABILITIES_STAGE2[11],
    crate::configs::CAPABILITIES_STAGE3[0],
    crate::configs::CAPABILITIES_STAGE3[1],
    crate::configs::CAPABILITIES_STAGE3[2],
    crate::configs::CAPABILITIES_STAGE3[3],
    crate::configs::CAPABILITIES_STAGE3[4],
    crate::configs::CAPABILITIES_STAGE3[5],
    crate::configs::CAPABILITIES_STAGE3[6],
    crate::configs::CAPABILITIES_STAGE3[7],
    crate::configs::CAPABILITIES_STAGE3[8],
    crate::configs::CAPABILITIES_STAGE3[9],
    crate::configs::CAPABILITIES_STAGE3[10],
    crate::configs::CAPABILITIES_STAGE3[11],
    crate::configs::CAPABILITIES_STAGE3[12],
    crate::configs::CAPABILITY_FIREFOX,
    crate::configs::CAPABILITY_FIREWALL_PROFILES,
    crate::configs::CAPABILITY_BACKGROUND_ACTIVITY,
    crate::configs::CAPABILITY_REPORT,
    "bitlocker_resume",
    "update_repair",
];

/// Announced in `hello` besides [`CAPABILITIES`] when the agent can relay to the JIT module's broker
/// (`docs/jit-admin.md` 4.1): its relay is linked to the broker, or the module is installed.
pub const CAPABILITY_JIT: &str = "jit";

// ---------------------------------------------------------------- enrollment

/// Reads a deployment ID (a client's or folder's, section 1) in any spelling a GUID has; `None` for anything else.
/// The result is the lowercase hyphenated form.
pub fn parse_deploy_id(text: &str) -> Option<String> {
    let id = uuid::Uuid::parse_str(text.trim()).ok()?;
    (!id.is_nil()).then(|| id.hyphenated().to_string())
}

/// What an agent enrolls with: exactly one of `token` (an enrollment token) and `deploy_id` (a deployment ID).
/// `Debug` leaves both out, as it does the device keys: they let a computer join a client, or be a device.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub deploy_id: String,
    /// The agent enrolls again on its own, after the server stopped knowing its key. The server refuses that for a
    /// device a technician removed; an installation (`false`) enrolls it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reenroll: bool,
    /// The device key this computer has, or had last: the proof that it is the device the server knows. Without it
    /// an enrollment for a known device waits for a technician.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub previous_key: String,
    /// The keys before that one, newest first, for a server restored from a backup that is older than a key change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier_keys: Vec<String>,
    pub machine_id: String,
    pub hostname: String,
    pub os_family: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub arch: String,
    pub agent_version: String,
    pub role_hint: String,
    pub is_virtual: bool,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub domain: String,
}

impl std::fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &if self.token.is_empty() { "" } else { "***" })
            .field("deploy_id", &if self.deploy_id.is_empty() { "" } else { "***" })
            .field("reenroll", &self.reenroll)
            .field("previous_key", &if self.previous_key.is_empty() { "" } else { "***" })
            .field("earlier_keys", &self.earlier_keys.len())
            .field("machine_id", &self.machine_id)
            .field("hostname", &self.hostname)
            .field("os_family", &self.os_family)
            .field("os_name", &self.os_name)
            .field("os_version", &self.os_version)
            .field("os_build", &self.os_build)
            .field("arch", &self.arch)
            .field("agent_version", &self.agent_version)
            .field("role_hint", &self.role_hint)
            .field("is_virtual", &self.is_virtual)
            .field("manufacturer", &self.manufacturer)
            .field("model", &self.model)
            .field("serial", &self.serial)
            .field("domain", &self.domain)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    Approved,
    /// Also used for values this agent does not know: unknown means "not yet trusted".
    #[default]
    #[serde(other)]
    Pending,
}

/// `Debug` leaves out the device key, which is the device's credential.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: i64,
    pub device_key: String,
    #[serde(default)]
    pub approval: Approval,
    /// The server knows this computer's record, and the enrollment did not prove that this is the same computer: a
    /// technician has to confirm it. `approval` is `pending` then, and the key opens only the connection it waits on.
    #[serde(default, deserialize_with = "lenient")]
    pub claim: bool,
    #[serde(default)]
    pub server_time: Option<String>,
    /// The publisher list (section 10), so the agent pins it at enrollment.
    #[serde(default)]
    pub signing: Option<Signing>,
    /// The IT folder of the device's client (section 15.1), as the setting reads (`%ProgramData%\\ITKJ`), not
    /// expanded. `None` when absent or not text (an older server): `install` then makes no IT folder.
    #[serde(default, deserialize_with = "lenient")]
    pub it_folder: Option<String>,
}

impl std::fmt::Debug for EnrollResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollResponse")
            .field("device_id", &self.device_id)
            .field("device_key", &"***")
            .field("approval", &self.approval)
            .field("claim", &self.claim)
            .field("server_time", &self.server_time)
            .field("signing", &self.signing)
            .field("it_folder", &self.it_folder)
            .finish()
    }
}

/// Error body used by every HTTP endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ErrorBody {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub code: Option<String>,
}

/// Response of `POST /agent/v1/tickets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TicketResponse {
    #[serde(default)]
    pub ticket_id: i64,
    pub number: i64,
}

// ------------------------------------------------------------ agent → server

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello(Hello),
    Heartbeat(Heartbeat),
    Inventory(Inventory),
    JobUpdate(JobUpdate),
    Event(Event),
    RemoteState(RemoteState),
    GhostState(GhostState),
    GhostResult(GhostResult),
    GhostTermOut(GhostTermOut),
    GhostFileOut(GhostFileOut),
    SnmpTrap(SnmpTrap),
    SnmpRelayState(SnmpRelayState),
    BitlockerEscrow(BitlockerEscrow),
    SoftwareIcons(SoftwareIcons),
    DesktopPreview(DesktopPreview),
    /// A frame from the JIT module's broker, relayed unchanged (`docs/jit-admin.md` 3.3 and 4.1).
    JitUp(JitFrame),
    /// Asks for the secrets of a configuration part (section 16.33). Sent only on the live connection, never queued.
    ConfigSecretRequest(crate::configs::SecretRequest),
    /// A local administrator password the agent is about to set (section 16.35). Only on the live connection, never
    /// queued, never logged.
    AdminPasswordEscrow(crate::configs::AdminPasswordEscrow),
    /// Whether it was set (section 16.35).
    AdminPasswordSet(crate::configs::AdminPasswordSet),
    Pong,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub agent_version: String,
    pub os_family: String,
    pub hostname: String,
    pub policy_version: u64,
    pub isolation_actual: bool,
    pub safe_mode: bool,
    pub capabilities: Vec<String>,
    /// The server address the agent uses (section 2.5).
    #[serde(default)]
    pub server_url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub ts: String,
    pub metrics: Metrics,
    pub isolation_actual: bool,
    /// The policy version the agent has applied; 0 before any policy.
    pub policy_version: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Metrics {
    pub cpu_percent: f64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub uptime_seconds: u64,
    pub volumes: Vec<Volume>,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub logged_in_users: Vec<String>,
    pub last_user: Option<String>,
    pub reboot_pending: bool,
    /// Seconds since anyone last used the device (`crate::idle`). Left out when nobody is signed in and when it is not
    /// known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Volume {
    pub name: String,
    pub label: String,
    pub fs: String,
    pub total: u64,
    pub free: u64,
}

/// Inventory sections defined by the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    System,
    /// ITKJ Remote (section 9.2). Reported by the remote access manager, not by a collector.
    Remote,
    Software,
    Patches,
    Antivirus,
    Threats,
    Encryption,
    /// The JIT admin module (section 14). Reported by the JIT module manager, not by a collector.
    Jit,
    /// The IT folder and the library files on the device (section 15.6). Reported by the file library, not by a
    /// collector.
    Library,
    /// Configurations (section 16.34). Reported by the configurations engine, not by a collector.
    Configurations,
}

impl Section {
    /// In sending order. `remote` comes early so that it never waits behind a Windows Update scan.
    pub const ALL: [Section; 10] = [
        Section::System,
        Section::Remote,
        Section::Jit,
        Section::Library,
        Section::Configurations,
        Section::Software,
        Section::Patches,
        Section::Antivirus,
        Section::Threats,
        Section::Encryption,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Section::System => "system",
            Section::Remote => "remote",
            Section::Software => "software",
            Section::Patches => "patches",
            Section::Antivirus => "antivirus",
            Section::Threats => "threats",
            Section::Encryption => "encryption",
            Section::Jit => "jit",
            Section::Library => "library",
            Section::Configurations => "configurations",
        }
    }

    pub fn parse(s: &str) -> Option<Section> {
        Section::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub section: Section,
    pub data: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Success,
    Failed,
    Timeout,
    Canceled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobUpdate {
    pub job_id: u64,
    pub status: JobStatus,
    /// Text appended since the last update (at most 64 KiB).
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(rename = "final", default)]
    pub is_final: bool,
}

impl JobUpdate {
    pub fn running(job_id: u64, output: String) -> JobUpdate {
        JobUpdate {
            job_id,
            status: JobStatus::Running,
            output,
            exit_code: None,
            error: None,
            result: None,
            is_final: false,
        }
    }

    /// A final frame for a job that never started.
    pub fn failed(job_id: u64, error: impl Into<String>) -> JobUpdate {
        JobUpdate {
            job_id,
            status: JobStatus::Failed,
            output: String::new(),
            exit_code: None,
            error: Some(error.into()),
            result: None,
            is_final: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ThreatDetected,
    Condition,
    IsolationChanged,
    UserLogon,
    AgentUpdated,
    /// Progress of a self-update that has not succeeded (yet): `data.state` is
    /// `started`, `deferred`, `failed`, or `rolled_back`.
    AgentUpdate,
    RebootInitiated,
    /// A downloaded agent or tray build was refused (section 10).
    AgentUpdateFailed,
    /// The agent moved to the server's new address, is waiting to, could not, or went back (section 2.5):
    /// `data.state` is `moved`, `waiting`, `failed`, or `reverted`.
    ServerAddress,
    /// The IT folder or a library file (section 15.7): `data.action` says what happened.
    Library,
    /// A configuration (section 16.35): `data.action` says what happened.
    Configuration,
    /// The agent refused a policy and keeps the one it has (section 4).
    PolicyRefused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub kind: EventKind,
    pub severity: Severity,
    pub message: String,
    pub data: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionState {
    Triggered,
    Reset,
}

/// `data` of a `condition` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionEventData {
    pub condition_id: String,
    pub state: ConditionState,
    pub value: String,
}

/// Who asked for an isolation change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationSource {
    /// A `state` or `welcome` message.
    Server,
    /// The antivirus `on_threat.lockdown` rule.
    Policy,
    /// Persisted lockdown re-applied when the agent started.
    Startup,
    /// Lockdown was attempted and undone.
    Rollback,
}

/// `data` of an `isolation_changed` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IsolationEventData {
    pub isolated: bool,
    pub source: IsolationSource,
    pub reason: String,
}

/// `data` of a `threat_detected` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatEventData {
    pub threat_key: String,
    pub name: String,
    pub severity: String,
}

impl Event {
    fn with_data<T: Serialize>(kind: EventKind, severity: Severity, message: String, data: &T) -> Event {
        Event {
            kind,
            severity,
            message,
            data: serde_json::to_value(data).unwrap_or(Value::Null),
        }
    }

    pub fn condition(severity: Severity, message: String, data: &ConditionEventData) -> Event {
        Event::with_data(EventKind::Condition, severity, message, data)
    }

    pub fn isolation_changed(severity: Severity, message: String, data: &IsolationEventData) -> Event {
        Event::with_data(EventKind::IsolationChanged, severity, message, data)
    }

    pub fn threat_detected(severity: Severity, message: String, data: &ThreatEventData) -> Event {
        Event::with_data(EventKind::ThreatDetected, severity, message, data)
    }

    pub fn other(kind: EventKind, severity: Severity, message: String, data: Value) -> Event {
        Event {
            kind,
            severity,
            message,
            data,
        }
    }
}

// --------------------------------------------------------------- ITKJ Remote

/// State of the module's Windows service as reported in the `remote` inventory section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemoteServiceState {
    Running,
    Stopped,
    #[default]
    Missing,
}

/// State of one of the JIT module's Windows services in the `jit` inventory section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JitServiceState {
    Running,
    Stopped,
    #[default]
    Missing,
}

/// `data` of the `jit` inventory section (section 14.3; `docs/jit-admin.md` 4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JitInventory {
    /// The module's broker program is in its program folder.
    pub installed: bool,
    /// The module version the agent installed; `None` when the module is not installed or the agent does not know
    /// which version it is.
    pub version: Option<String>,
    pub broker: JitServiceState,
    pub supervisor: JitServiceState,
    /// The Credential Provider is registered (QR technician sign-in).
    pub credential_provider: bool,
    /// The elevation provider is registered (the native route, section 14.5).
    pub elevation_provider: bool,
    /// The last install, update, or removal failure in plain words.
    pub error: Option<String>,
}

/// `jit_up` (agent to server) and `jit_down` (server to agent): one JIT module frame. The agent relays `payload`
/// unchanged and never reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JitFrame {
    pub payload: Value,
}

/// `data` of the `remote` inventory section (section 9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RemoteInventory {
    pub installed: bool,
    /// The package version the agent installed; `None` when the module is not
    /// installed or the agent did not install it.
    pub version: Option<String>,
    /// The module's rendezvous ID (digits).
    pub id: Option<String>,
    pub service: RemoteServiceState,
    pub configured: bool,
    /// The last install or configuration failure in plain words.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteStatus {
    Armed,
    Disarmed,
    Failed,
}

/// The agent's answer to a `remote` message (section 9.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteState {
    pub session_id: String,
    pub status: RemoteStatus,
    /// The module's rendezvous ID (digits); set when `status` is `armed`.
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl RemoteState {
    pub fn armed(session_id: &str, id: String) -> RemoteState {
        RemoteState {
            session_id: session_id.to_string(),
            status: RemoteStatus::Armed,
            id: Some(id),
            error: None,
        }
    }

    pub fn disarmed(session_id: &str) -> RemoteState {
        RemoteState {
            session_id: session_id.to_string(),
            status: RemoteStatus::Disarmed,
            id: None,
            error: None,
        }
    }

    pub fn failed(session_id: &str, error: impl Into<String>) -> RemoteState {
        RemoteState {
            session_id: session_id.to_string(),
            status: RemoteStatus::Failed,
            id: None,
            error: Some(error.into()),
        }
    }
}

/// The password of one remote session. It is a secret: `Debug` never shows
/// it, and a value of the wrong type is rejected without being quoted in the
/// error (which could end up in a log).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SessionPassword(String);

impl SessionPassword {
    pub fn new(value: impl Into<String>) -> SessionPassword {
        SessionPassword(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SessionPassword {
    fn drop(&mut self) {
        crate::secret::wipe_string(&mut self.0);
    }
}

impl std::fmt::Debug for SessionPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionPassword(***)")
    }
}

impl Serialize for SessionPassword {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SessionPassword {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<SessionPassword, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(s) => Ok(SessionPassword(s)),
            Value::Null => Ok(SessionPassword::default()),
            _ => Err(serde::de::Error::custom("the password must be a string")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAction {
    Arm,
    Disarm,
    /// Absent, or a value this agent does not know; the message is ignored.
    #[default]
    #[serde(other)]
    Unknown,
}

/// How a session is let in, already resolved by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMode {
    /// The module's password is set to the one in the message.
    Unattended,
    /// The signed-in user must accept; no password is used.
    Prompt,
    /// Absent (as in `disarm`), or a value this agent does not know; arming is refused.
    #[default]
    #[serde(other)]
    Unknown,
}

/// A `remote` message (section 9.3). It is not a job: nothing about it is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMessage {
    #[serde(default, deserialize_with = "lenient")]
    pub action: RemoteAction,
    #[serde(default, deserialize_with = "lenient")]
    pub session_id: String,
    #[serde(default, deserialize_with = "lenient")]
    pub mode: RemoteMode,
    /// Only sent with `arm` in `unattended` mode.
    #[serde(
        default,
        skip_serializing_if = "SessionPassword::is_empty",
        deserialize_with = "password_or_unusable"
    )]
    pub password: SessionPassword,
    /// How long the module stays armed; 0 or absent means the agent's default.
    #[serde(default, deserialize_with = "lenient")]
    pub ttl_seconds: u64,
}

// -------------------------------------------------------------- code signing

/// Response header of a download that carries a signature the agent must check.
pub const SIGNED_HEADER: &str = "X-Kajigger-Signed";

/// How a publisher is recognized (section 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PublisherMatch {
    /// The signer's certificate is exactly this one (`sha256`).
    Certificate,
    /// The signer's certificate has this subject and Windows trusts its chain.
    Subject,
    /// Absent, or a kind this agent does not know; such a publisher matches nothing.
    #[default]
    #[serde(other)]
    Unknown,
}

/// One publisher whose builds the agent accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Publisher {
    #[serde(rename = "match")]
    pub kind: PublisherMatch,
    /// Hex SHA-256 of the certificate (its DER encoding).
    pub sha256: String,
    /// The subject as text. For messages; a `subject` match is decided by
    /// `subject_sha256` when the server sends it.
    pub subject: String,
    /// Hex SHA-256 of the certificate's subject name in its DER encoding.
    /// Absent from older servers.
    pub subject_sha256: String,
    /// The certificate, base64 of its DER encoding. Present for `certificate` matches.
    pub certificate: String,
    /// The certificate is its own issuer; with `install_trust` the agent
    /// adds it to the machine's trust stores.
    pub self_issued: bool,
}

/// The `signing` object (section 10). It is not secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Signing {
    /// Add self-issued publisher certificates to the machine's trust
    /// stores. Absent means no: the agent does not change the stores unless told to.
    #[serde(deserialize_with = "lenient")]
    pub install_trust: bool,
    /// Empty means the instance does not sign yet. A publisher that does not
    /// fit is left out (and a pinned agent takes the list from `list` anyway).
    #[serde(deserialize_with = "lenient_list")]
    pub publishers: Vec<Publisher>,
    /// The same publishers, signed with the server's list key. Once an
    /// agent has pinned that key it takes the publishers from here only.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub list: Option<SignedList>,
}

/// A publisher list signed with the server's list key (section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SignedList {
    /// Base64 of the Ed25519 public key that signed it.
    pub key: String,
    /// Base64 of the signed statement (JSON: `v`, `seq`, `key`, `issued_at`, `publishers`).
    pub statement: String,
    /// Base64 of the Ed25519 signature over the line `itkj-publisher-list-v1`
    /// (with its newline) followed by the statement bytes.
    pub signature: String,
}

/// A `signing` message: the same object as on `welcome`, sent when it
/// changes while the agent is connected. Both shapes are accepted: the
/// object under `signing`, or its fields beside `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SigningMessage {
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub signing: Option<Signing>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub install_trust: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_publishers"
    )]
    pub publishers: Option<Vec<Publisher>>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub list: Option<SignedList>,
}

fn lenient_publishers<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<Publisher>>, D::Error> {
    lenient_list(deserializer).map(Some)
}

impl SigningMessage {
    /// The object the message carries; `None` when it carries nothing.
    pub fn into_signing(self) -> Option<Signing> {
        if let Some(signing) = self.signing {
            return Some(signing);
        }
        if self.install_trust.is_none() && self.publishers.is_none() && self.list.is_none() {
            return None;
        }
        Some(Signing {
            install_trust: self.install_trust.unwrap_or(false),
            publishers: self.publishers.unwrap_or_default(),
            list: self.list,
        })
    }
}

// ------------------------------------------------------------ SNMP trap relay

/// `snmp_relay` (server to agent, section 12): the UDP ports to listen on for SNMP traps and the senders to accept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpRelayMessage {
    /// Empty: stop listening. A port that does not fit is left out.
    #[serde(default, deserialize_with = "lenient_list")]
    pub ports: Vec<u16>,
    /// Sender addresses or ranges (`10.0.0.5`, `10.0.0.0/24`). Empty: no sender is allowed, so the relay opens no
    /// port (section 12); it never falls back to a wider set.
    #[serde(default, deserialize_with = "lenient_list")]
    pub allow: Vec<String>,
}

/// `snmp_trap` (agent to server): one trap as it arrived. `Debug` shows the packet's size only: it holds the
/// community string.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpTrap {
    /// When the agent received it (it may wait for a connection).
    pub received_at: String,
    /// The sender's address.
    pub source: String,
    /// The local UDP port it arrived on.
    pub port: u16,
    /// The UDP payload, base64: the server decodes the SNMP message.
    pub packet: String,
}

impl std::fmt::Debug for SnmpTrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpTrap")
            .field("received_at", &self.received_at)
            .field("source", &self.source)
            .field("port", &self.port)
            .field("packet", &format_args!("<{} bytes>", self.packet.len()))
            .finish()
    }
}

/// The relay's firewall rule, as `snmp_relay_state` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RelayFirewall {
    /// The rule is in place.
    Ok,
    /// The rule could not be made; `firewall_error` says why.
    Failed,
    /// Safe mode: the firewall is never changed.
    Skipped,
    /// Not Windows: the agent does not manage this machine's firewall.
    Unmanaged,
    /// Nothing to allow (the relay is off).
    #[default]
    None,
}

/// One port of `snmp_relay_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpRelayPort {
    pub port: u16,
    pub listening: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// `snmp_relay_state` (agent to server): what the relay listens on, its firewall rule, and its counters since the
/// agent started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpRelayState {
    pub ports: Vec<SnmpRelayPort>,
    pub firewall: RelayFirewall,
    #[serde(default)]
    pub firewall_error: Option<String>,
    /// Packets that arrived.
    pub received: u64,
    /// Traps sent to the server.
    pub forwarded: u64,
    /// Packets left out: not SNMP, too large, from a sender not allowed, over the rate, or pushed out of a full queue.
    pub dropped: u64,
    /// Traps waiting for a connection.
    pub queued: u64,
}

// ------------------------------------------------------------ BitLocker

/// A BitLocker recovery password. It is a secret: `Debug` never shows it, and a
/// value of the wrong type is rejected without being quoted in the error.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RecoveryPassword(String);

impl RecoveryPassword {
    pub fn new(value: impl Into<String>) -> RecoveryPassword {
        RecoveryPassword(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for RecoveryPassword {
    fn drop(&mut self) {
        crate::secret::wipe_string(&mut self.0);
    }
}

impl std::fmt::Debug for RecoveryPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPassword(***)")
    }
}

impl Serialize for RecoveryPassword {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RecoveryPassword {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<RecoveryPassword, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(s) => Ok(RecoveryPassword(s)),
            _ => Err(serde::de::Error::custom("the recovery password must be a string")),
        }
    }
}

/// `bitlocker_escrow` (agent to server, section 3): during a `bitlocker_enable` job, the recovery password the
/// agent just added. The agent starts encryption only after the matching `bitlocker_escrow_ack` says it is stored.
/// Sent only over the live connection, never stored in the outbox.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitlockerEscrow {
    pub job_id: u64,
    pub mount_point: String,
    /// Key protector ID: uppercase, no braces.
    pub protector_id: String,
    pub password: RecoveryPassword,
}

/// `bitlocker_escrow_ack` (server to agent): whether the server stored the key from `bitlocker_escrow`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitlockerEscrowAck {
    pub job_id: u64,
    pub protector_id: String,
    #[serde(default)]
    pub stored: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// `bitlocker_enable` job payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitlockerEnablePayload {
    /// The Windows drive, such as `C:`.
    pub mount_point: String,
    /// `XtsAes128` (default), `XtsAes256`, `Aes128`, or `Aes256`.
    #[serde(default = "default_bitlocker_method")]
    pub encryption_method: String,
    /// Encrypt only the space in use (faster). Default true.
    #[serde(default = "default_true")]
    pub used_space_only: bool,
    /// Let Windows test the TPM at the next restart before it encrypts. Default false: encryption starts now.
    #[serde(default)]
    pub hardware_test: bool,
}

/// `bitlocker_resume` job payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitlockerResumePayload {
    /// The Windows drive, such as `C:`.
    pub mount_point: String,
}

fn default_bitlocker_method() -> String {
    "XtsAes128".to_string()
}

fn default_true() -> bool {
    true
}

// ------------------------------------------------------------ software icons

/// `software_icons_wanted` (server to agent, section 2.4): icons the server does not have yet, by the hash the
/// `software` inventory gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareIconsWanted {
    #[serde(default, deserialize_with = "lenient_list")]
    pub hashes: Vec<String>,
}

/// One icon of `software_icons`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareIcon {
    /// Lowercase hex SHA-256 of the PNG.
    pub hash: String,
    /// The PNG, base64.
    pub png: String,
}

/// `software_icons` (agent to server): the icons asked for that the agent still has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareIcons {
    pub items: Vec<SoftwareIcon>,
}

// ------------------------------------------------------------ desktop previews

/// What a preview attempt found (section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PreviewStatus {
    /// `image` holds the picture.
    Ok,
    /// Nobody is signed in at the console, or the console session is disconnected.
    #[default]
    NoUser,
    /// The session is locked, or the sign-in screen or a UAC prompt is showing.
    Locked,
    /// The policy has previews off (the answer to a request).
    Disabled,
    /// The picture could not be taken; `error` says why.
    Failed,
}

/// `desktop_preview` (agent to server): one preview, or why there is none. `Debug` shows the picture's size only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPreview {
    /// Set when this answers a `desktop_preview_request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub status: PreviewStatus,
    /// When the picture was taken, or the attempt made.
    pub captured_at: String,
    /// `DOMAIN\user` signed in at the console, when there is one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    /// The JPEG, base64. Empty unless `status` is `ok`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl std::fmt::Debug for DesktopPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopPreview")
            .field("request_id", &self.request_id)
            .field("status", &self.status)
            .field("captured_at", &self.captured_at)
            .field("user", &self.user)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("image", &format_args!("<{} bytes>", self.image.len()))
            .field("error", &self.error)
            .finish()
    }
}

/// `desktop_preview_request` (server to agent): take a preview now ("Capture now" on the device page).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPreviewRequest {
    #[serde(default, deserialize_with = "lenient")]
    pub request_id: String,
}

// ------------------------------------------------------------ server → agent

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Welcome(Welcome),
    Policy(PolicyMessage),
    State(StateMessage),
    Job(Job),
    Cancel(Cancel),
    Ping,
    Update(UpdateMessage),
    Remote(RemoteMessage),
    Signing(SigningMessage),
    Ghost(GhostMessage),
    GhostCall(GhostCall),
    GhostTerm(GhostTerm),
    GhostFile(GhostFile),
    SnmpRelay(SnmpRelayMessage),
    BitlockerEscrowAck(BitlockerEscrowAck),
    SoftwareIconsWanted(SoftwareIconsWanted),
    DesktopPreviewRequest(DesktopPreviewRequest),
    /// A frame for the JIT module's broker, relayed unchanged (`docs/jit-admin.md` 3.3 and 4.1).
    JitDown(JitFrame),
    /// The server's address is now this https URL (section 2.5).
    ServerAddress(ServerAddressMessage),
    /// The secrets of a configuration part, or why there are none (section 16.33).
    ConfigSecret(crate::configs::SecretAnswer),
    /// Run a configurations pass now (section 16.35).
    ConfigurationsRetry(crate::configs::Retry),
    /// The server stored an escrowed local administrator password (section 16.35).
    AdminPasswordEscrowAck(crate::configs::AdminPasswordEscrowAck),
    /// The server recorded a rotation's outcome.
    AdminPasswordSetAck(crate::configs::AdminPasswordSetAck),
    /// Rotate a local administrator password now.
    AdminPasswordRotate(crate::configs::AdminPasswordRotate),
    /// Any `type` this agent does not know; ignored.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Welcome {
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub device_id: Option<i64>,
    #[serde(default)]
    pub approval: Approval,
    /// This computer waits for a technician to confirm that it is the device the server knows (section 1.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not", deserialize_with = "lenient")]
    pub claim: bool,
    #[serde(default)]
    pub policy_version: u64,
    /// `None` when the server did not send the field: the isolation the
    /// device is in stays. Absent must never read as "release", or a server
    /// or proxy that drops the field would un-isolate every device. A value
    /// that is not a boolean counts as absent; it must not cost the whole
    /// `welcome` (the agent would wait for one and reconnect, again and again).
    #[serde(default, deserialize_with = "lenient")]
    pub isolation_desired: Option<bool>,
    /// The publishers whose builds the agent accepts (section 10). `None`
    /// when the server did not send the field, or sent one that does not
    /// fit: what the agent has stays.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub signing: Option<Signing>,
    /// The deployment ID of the device's client (section 1): the agent keeps it, in place of an enrollment token,
    /// for enrolling again. `None` when absent or not a string; the agent checks the form itself.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub deploy_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyMessage {
    pub version: u64,
    /// Kept as raw JSON so that a config this agent cannot parse is rejected
    /// as a policy, not dropped as an unknown frame.
    #[serde(default)]
    pub config: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateMessage {
    /// Absent means "no change" (the message may carry other state later).
    #[serde(default)]
    pub isolation_desired: Option<bool>,
    #[serde(default)]
    pub isolation_reason: Option<String>,
    /// The addresses the server's name stands for now, sent to an isolated agent, which may be unable to look the name
    /// up (section 4.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_addresses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunAs {
    #[default]
    System,
    User,
    /// A value this agent does not know; the job is refused.
    #[serde(other)]
    Unknown,
}

/// `Debug` leaves out the payload: a script job's variables carry the values of the server's secret fields.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub job_id: u64,
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub run_as: RunAs,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub payload: Value,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("job_id", &self.job_id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("run_as", &self.run_as)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("payload", &"***")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cancel {
    pub job_id: u64,
}

/// `server_address`: the address the agent should use from now on (section 2.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerAddressMessage {
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateMessage {
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// The build carries a signature that must match a publisher (section 10).
    #[serde(default)]
    pub signed: bool,
    /// The tray helper build of the same version, when the server has one.
    #[serde(default)]
    pub tray_url: Option<String>,
    #[serde(default)]
    pub tray_sha256: Option<String>,
    /// The tray build carries a signature that must match a publisher (section 10).
    #[serde(default)]
    pub tray_signed: bool,
    /// Set by the server when it means to move the device to an older version
    /// (a pinned policy or a technician's request). Without it the agent
    /// refuses anything older than itself.
    #[serde(default)]
    pub allow_downgrade: bool,
}

// --------------------------------------------------------------- job payloads

/// Job kinds refused in safe mode (section 5).
pub const SAFE_MODE_REFUSED_KINDS: &[&str] = &[
    "software_install",
    "software_uninstall",
    "software_upgrade",
    "software_replace",
    "patch_install",
    "av_threat_action",
    "av_enable",
    "reboot",
    "shutdown",
    "process_kill",
    "uninstall_agent",
    "bitlocker_enable",
    "bitlocker_resume",
    "library_fetch",
    "update_repair",
];

/// Every job kind in section 3.
pub const JOB_KINDS: &[&str] = &[
    "script",
    "software_install",
    "software_uninstall",
    "software_upgrade",
    "software_replace",
    "patch_scan",
    "patch_install",
    "av_scan",
    "av_update",
    "av_threat_action",
    "av_enable",
    "inventory",
    "reboot",
    "shutdown",
    "process_kill",
    "list_processes",
    "uninstall_agent",
    "bitlocker_enable",
    "bitlocker_resume",
    "library_fetch",
    "update_repair",
];

/// `Debug` names the variables but leaves out their values, which may be secrets.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ScriptPayload {
    pub language: String,
    pub content: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub variables: BTreeMap<String, String>,
    /// The device's and its client's custom field values, by environment variable (`KJ_FIELD_<KEY>`,
    /// `KJ_CLIENT_FIELD_<KEY>`). Kept as plain JSON: an entry the agent cannot accept is left out and named, and the
    /// script still runs.
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: BTreeMap<String, Value>,
    /// Library files the script uses (section 15.3), each set as the environment variable it names.
    #[serde(default, deserialize_with = "null_as_default")]
    pub files: Vec<ScriptLibraryFile>,
}

impl std::fmt::Debug for ScriptPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptPayload")
            .field("language", &self.language)
            .field("content", &format_args!("<{} bytes>", self.content.len()))
            .field("variables", &self.variables.keys().collect::<Vec<_>>())
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .field("files", &self.files)
            .finish()
    }
}

/// A library file as the policy (section 15.2), a `script` job, and a `library_fetch` job name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryFileEntry {
    pub file_id: i64,
    pub version_id: i64,
    /// The file name in `Library` (`unpack: "none"`), the folder name in `Library` (`"library"`), or only a label
    /// (`"folder"`).
    pub name: String,
    /// Lowercase hex SHA-256 of the file as the server stored it.
    pub sha256: String,
    pub size: u64,
    /// Only SYSTEM and Administrators may read it.
    #[serde(default, deserialize_with = "null_as_default")]
    pub hidden: bool,
    /// `none`, `library`, or `folder`. Kept as text: a value this agent does not know fails that one file, not
    /// everything that carries it.
    #[serde(default = "unpack_none", deserialize_with = "unpack_or_none")]
    pub unpack: String,
    /// The folder an archive is unpacked into (`unpack: "folder"`), as the setting reads (not expanded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

fn unpack_none() -> String {
    "none".to_string()
}

/// `unpack`, where `null` (a Go server's empty value) reads as `none`. A value that is not text is an error.
fn unpack_or_none<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(unpack_none))
}

/// A library file of a `script` job: the entry and the variable that gets its path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptLibraryFile {
    pub variable: String,
    pub file_id: i64,
    pub version_id: i64,
    pub name: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub hidden: bool,
    #[serde(default = "unpack_none", deserialize_with = "unpack_or_none")]
    pub unpack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl ScriptLibraryFile {
    /// The file entry without the variable.
    pub fn entry(&self) -> LibraryFileEntry {
        LibraryFileEntry {
            file_id: self.file_id,
            version_id: self.version_id,
            name: self.name.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            hidden: self.hidden,
            unpack: self.unpack.clone(),
            path: self.path.clone(),
        }
    }
}

/// `library_fetch` (section 15.3): places library files ahead of time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryFetchPayload {
    #[serde(default, deserialize_with = "null_as_default")]
    pub files: Vec<LibraryFileEntry>,
}

/// `Debug` shows the size of `params` only: package parameters may hold a license key.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareInstallPayload {
    pub package: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub params: Option<String>,
}

impl std::fmt::Debug for SoftwareInstallPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareInstallPayload")
            .field("package", &self.package)
            .field("version", &self.version)
            .field("params", &self.params.as_ref().map(|p| format!("<{} bytes>", p.len())))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareUninstallPayload {
    pub package: String,
}

/// Chocolatey for Business settings, in the payload of every job that runs Chocolatey (`chocolatey`; section 3). A
/// job without them leaves Chocolatey as it is. `Debug` shows neither the license nor a password.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ChocoSettings {
    /// The license file's text; empty: no license (one the agent put in place earlier is removed).
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub sources: Vec<ChocoSourceSetting>,
    /// Keep Chocolatey's community repository (the `chocolatey` source) enabled.
    #[serde(default = "default_true")]
    pub community: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ChocoSourceSetting {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl std::fmt::Debug for ChocoSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChocoSettings")
            .field("license", &format!("<{} bytes>", self.license.len()))
            .field("sources", &self.sources)
            .field("community", &self.community)
            .finish()
    }
}

impl std::fmt::Debug for ChocoSourceSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChocoSourceSetting")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("priority", &self.priority)
            .field("username", &self.username)
            .field("password", &if self.password.is_empty() { "" } else { "<set>" })
            .finish()
    }
}

/// Most programs one `software_replace` job removes.
pub const MAX_REPLACE_PROGRAMS: usize = 20;

/// `software_replace`: remove other installs of an app, then install its Chocolatey package (section 3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareReplacePayload {
    pub package: String,
    /// Installed programs to remove first, as the `software` inventory names them.
    #[serde(default)]
    pub remove: Vec<ProgramRef>,
    /// The package is already installed: reinstall it and its dependencies, to put back files a removed program
    /// shared with it.
    #[serde(default)]
    pub force: bool,
}

/// An installed program by its uninstall entry's `DisplayName` and `DisplayVersion`, as the inventory reports them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgramRef {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SoftwareUpgradePayload {
    /// `null` with `all: true`: the server's "Update all" sends a list it never filled.
    #[serde(default, deserialize_with = "null_as_default")]
    pub packages: Vec<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RebootMode {
    #[default]
    None,
    IfRequired,
    Force,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RebootSpec {
    pub mode: RebootMode,
    pub delay_minutes: u32,
    pub message: String,
}

impl Default for RebootSpec {
    fn default() -> Self {
        RebootSpec {
            mode: RebootMode::None,
            delay_minutes: 15,
            message: String::new(),
        }
    }
}

/// `chocolatey` is read apart (see [`ChocoSettings`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchScanPayload {
    /// Look for Windows updates only, and do not run Chocolatey: the server could not send its settings.
    #[serde(default)]
    pub windows_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchInstallPayload {
    pub update_ids: Vec<String>,
    #[serde(default)]
    pub reboot: RebootSpec,
    /// The scan after the installation is a `windows_only` one.
    #[serde(default)]
    pub windows_only: bool,
}

/// One entry of the `patch_install` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchInstallResultItem {
    pub update_id: String,
    /// `installed`, `failed`, or `not_found`.
    pub result: String,
    #[serde(default)]
    pub hresult: Option<i64>,
    /// `hresult` as people look it up: `0xC19001E1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    /// When the installation ended, by this device's clock (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// A new version of Windows (a feature update), which installs during the restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub feature: bool,
}

/// What an `update_repair` job does. A repair this agent does not know fails the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateRepair {
    /// Sets Windows Update's own files aside, so it downloads updates again.
    ResetUpdateFiles,
    /// Has Windows repair its component store and system files.
    RepairSystemFiles,
    /// Deletes old temporary files and replaced Windows components.
    FreeDiskSpace,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateRepairPayload {
    pub repair: UpdateRepair,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AvScanPayload {
    pub scan_type: String,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AvThreatActionPayload {
    pub threat_key: String,
    pub action: String,
}

/// Microsoft Defender protections that `av_enable` can turn on (section 3).
/// Tamper protection is not one of them: Windows only lets the Windows
/// Security app, Intune, or the Defender portal change it.
pub const AV_ENABLE_FEATURES: &[&str] = &[
    "realtime_protection",
    "behavior_monitoring",
    "ioav_protection",
    "cloud_protection",
    "pua_protection",
    "network_protection",
];

/// `av_enable`: the protections to turn on, or `all` for every protection in
/// [`AV_ENABLE_FEATURES`] that is off on the device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AvEnablePayload {
    #[serde(deserialize_with = "null_as_default")]
    pub features: Vec<String>,
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct InventoryPayload {
    #[serde(default, deserialize_with = "null_as_default")]
    pub sections: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PowerPayload {
    pub delay_seconds: u32,
    pub message: String,
    pub force: bool,
}

impl Default for PowerPayload {
    fn default() -> Self {
        PowerPayload {
            delay_seconds: 60,
            message: String::new(),
            force: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessKillPayload {
    pub pid: u32,
}

/// One entry of the `list_processes` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub user: Option<String>,
    pub cpu_percent: f64,
    pub mem_bytes: u64,
}

// ---------------------------------------------------------------- Ghost Shell (section 11)

/// What a `ghost` message asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GhostAction {
    Open,
    Renew,
    Close,
    /// Absent, or a value this agent does not know; the message is ignored. A message that does not say what it
    /// wants must never open or replace a grant.
    #[default]
    #[serde(other)]
    Unknown,
}

/// Opens, renews, or closes a Ghost Shell workspace grant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GhostMessage {
    #[serde(default)]
    pub action: GhostAction,
    pub workspace_id: i64,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub technician: String,
    #[serde(default)]
    pub ticket: String,
    #[serde(default)]
    pub seconds_left: u64,
    /// Panels that may be read.
    #[serde(default, deserialize_with = "lenient_list")]
    pub read: Vec<String>,
    /// Panels that may change things; only those also in `read` count.
    #[serde(default, deserialize_with = "lenient_list")]
    pub write: Vec<String>,
    /// `system` when the terminal may be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    /// The tray helper tells the signed-in user that someone is working in the background.
    #[serde(default)]
    pub notice: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GhostStateKind {
    Ready,
    Closed,
    Failed,
}

/// The answer to `open` and `close`, and the report of an expired grant. Durable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostState {
    pub workspace_id: i64,
    pub generation: u64,
    pub state: GhostStateKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One typed operation in a workspace. Changes carry an `op_id`. `Debug` shows the names in `params` and
/// `expect`, not their values (a registry value or a file's content, for example).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostCall {
    pub request_id: String,
    pub workspace_id: i64,
    #[serde(default)]
    pub generation: u64,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(default)]
    pub check_only: bool,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub expect: Value,
}

/// The member names of a JSON object, or the kind of a value that is not one, for `Debug` output.
fn value_shape(value: &Value) -> String {
    match value {
        Value::Object(map) => format!("{{{}}}", map.keys().map(String::as_str).collect::<Vec<_>>().join(", ")),
        Value::Null => "null".to_string(),
        Value::Array(items) => format!("<list of {}>", items.len()),
        Value::String(s) => format!("<{} bytes>", s.len()),
        Value::Bool(_) | Value::Number(_) => "<value>".to_string(),
    }
}

impl std::fmt::Debug for GhostCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostCall")
            .field("request_id", &self.request_id)
            .field("workspace_id", &self.workspace_id)
            .field("generation", &self.generation)
            .field("operation", &self.operation)
            .field("op_id", &self.op_id)
            .field("check_only", &self.check_only)
            .field("params", &format_args!("{}", value_shape(&self.params)))
            .field("expect", &format_args!("{}", value_shape(&self.expect)))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GhostStatus {
    Ok,
    /// The state the technician saw has moved on; nothing was changed.
    Stale,
    Refused,
    Failed,
    Running,
    OutcomeUnknown,
    NotFound,
}

/// The answer to a `ghost_call`. Durable for changes, sent once for reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostResult {
    pub request_id: String,
    pub workspace_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    pub status: GhostStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub result: Value,
}

impl GhostResult {
    pub fn new(call: &GhostCall, status: GhostStatus, error: Option<String>, result: Value) -> GhostResult {
        GhostResult {
            request_id: call.request_id.clone(),
            workspace_id: call.workspace_id,
            op_id: call.op_id.clone(),
            status,
            error,
            result,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GhostTermAction {
    Open,
    Input,
    Resize,
    Lease,
    Close,
    /// Absent, or a value this agent does not know; nothing is started.
    #[default]
    #[serde(other)]
    Unknown,
}

/// Drives a Ghost Shell terminal. `Debug` leaves out `data`: what a technician types can be a password.
#[derive(Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GhostTerm {
    pub workspace_id: i64,
    #[serde(default)]
    pub generation: u64,
    pub term_id: String,
    #[serde(default)]
    pub action: GhostTermAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// `system` (the default) or `user`: still SYSTEM, started in the signed-in user's folder with their registry
    /// as `HKCU:` (agents that list `ghost_user_context`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// Base64 of UTF-8 input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ms: Option<u64>,
}

impl std::fmt::Debug for GhostTerm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostTerm")
            .field("workspace_id", &self.workspace_id)
            .field("generation", &self.generation)
            .field("term_id", &self.term_id)
            .field("action", &self.action)
            .field("shell", &self.shell)
            .field("context", &self.context)
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("data", &self.data.as_ref().map(|d| format!("<{} bytes>", d.len())))
            .field("lease_ms", &self.lease_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GhostTermState {
    Open,
    Exited,
    Failed,
    Closed,
}

/// Terminal output and state changes. Never stored. `Debug` shows the output's size only.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostTermOut {
    pub workspace_id: i64,
    pub term_id: String,
    pub seq: u64,
    /// Base64 of UTF-8 output; empty for a frame that only reports a state.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<GhostTermState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// With `state: "open"` of a terminal opened with `context: "user"`: whose context it has (`DOMAIN\name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

impl std::fmt::Debug for GhostTermOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostTermOut")
            .field("workspace_id", &self.workspace_id)
            .field("term_id", &self.term_id)
            .field("seq", &self.seq)
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("state", &self.state)
            .field("exit_code", &self.exit_code)
            .field("error", &self.error)
            .field("user", &self.user)
            .finish()
    }
}

/// What a `ghost_file` frame asks for (section 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GhostFileAction {
    /// Begin a staged upload of `size` bytes.
    Upload,
    /// One chunk of an upload, `seq` counting from 0.
    Data,
    /// Send a download that a `files.download` call opened.
    Start,
    /// The server passed a download's chunks on, through `seq`.
    Ack,
    /// Stop the transfer; a staged upload is deleted.
    Cancel,
    /// Absent, or a value this agent does not know; ignored.
    #[default]
    #[serde(other)]
    Unknown,
}

/// Drives a Ghost Shell file transfer (server to agent). `Debug` shows the size of `data`, never its content.
#[derive(Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GhostFile {
    pub workspace_id: i64,
    #[serde(default)]
    pub generation: u64,
    pub transfer_id: String,
    #[serde(default)]
    pub action: GhostFileAction,
    #[serde(default)]
    pub seq: u64,
    /// Base64 of the chunk (`data`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    /// The upload's size in bytes (`upload`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

impl std::fmt::Debug for GhostFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostFile")
            .field("workspace_id", &self.workspace_id)
            .field("generation", &self.generation)
            .field("transfer_id", &self.transfer_id)
            .field("action", &self.action)
            .field("seq", &self.seq)
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("size", &self.size)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GhostFileState {
    /// The staging file for an upload exists; send its chunks.
    Ready,
    /// Every byte of an upload is in the staging file (`size`, `sha256`); it waits for `files.upload`.
    Staged,
    /// A download's last chunk was sent (`size`, `sha256` of what was sent).
    Done,
    /// The transfer stopped (`error`); a staged upload was deleted.
    Failed,
}

/// Transfer data and states (agent to server). Never stored. `Debug` shows the size of `data` only.
#[derive(Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GhostFileOut {
    pub workspace_id: i64,
    pub transfer_id: String,
    /// A download chunk's number, counting from 0.
    #[serde(default)]
    pub seq: u64,
    /// Base64 of a download chunk.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    /// The upload chunk with this `seq` is written to the staging file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<GhostFileState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl std::fmt::Debug for GhostFileOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostFileOut")
            .field("workspace_id", &self.workspace_id)
            .field("transfer_id", &self.transfer_id)
            .field("seq", &self.seq)
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("ack", &self.ack)
            .field("state", &self.state)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .field("error", &self.error)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip_agent(msg: &AgentMessage) -> Value {
        let text = serde_json::to_string(msg).expect("serialize");
        let back: AgentMessage = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(&back, msg);
        serde_json::from_str(&text).expect("value")
    }

    fn parse_server(v: Value) -> ServerMessage {
        let msg: ServerMessage = serde_json::from_value(v).expect("deserialize");
        let text = serde_json::to_string(&msg).expect("serialize");
        let back: ServerMessage = serde_json::from_str(&text).expect("deserialize again");
        assert_eq!(back, msg);
        msg
    }

    #[test]
    fn enroll_request_and_response() {
        let req = EnrollRequest {
            token: "kje_x".into(),
            deploy_id: String::new(),
            reenroll: false,
            previous_key: String::new(),
            earlier_keys: Vec::new(),
            machine_id: "guid".into(),
            hostname: "BLUE-APP01".into(),
            os_family: "windows".into(),
            os_name: "Windows 11 Pro".into(),
            os_version: "25H2".into(),
            os_build: "26200.1234".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
            role_hint: "workstation".into(),
            is_virtual: false,
            manufacturer: "Dell Inc.".into(),
            model: "OptiPlex 7010".into(),
            serial: "ABC123".into(),
            domain: "corp.local".into(),
        };
        let v = serde_json::to_value(&req).expect("serialize");
        assert_eq!(v["machine_id"], "guid");
        assert_eq!(v["role_hint"], "workstation");
        assert_eq!(v["is_virtual"], false);
        assert_eq!(v.as_object().map(|o| o.len()), Some(15));
        // A deployment ID goes instead of the token, and an agent enrolling on its own says so.
        let again = EnrollRequest {
            token: String::new(),
            deploy_id: "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10".into(),
            reenroll: true,
            ..req.clone()
        };
        let v = serde_json::to_value(&again).expect("serialize");
        assert!(v.get("token").is_none());
        assert_eq!(v["deploy_id"], "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10");
        assert_eq!(v["reenroll"], true);
        // The keys that prove which device this is go along when there are any, and never into a log.
        let proven = EnrollRequest {
            previous_key: "kjd_42_newest".into(),
            earlier_keys: vec!["kjd_42_older".into()],
            ..req.clone()
        };
        let v = serde_json::to_value(&proven).expect("serialize");
        assert_eq!(v["previous_key"], "kjd_42_newest");
        assert_eq!(v["earlier_keys"], json!(["kjd_42_older"]));
        let printed = format!("{proven:?}");
        assert!(!printed.contains("kjd_42"), "{printed}");

        let resp: EnrollResponse = serde_json::from_value(json!({
            "device_id": 42, "device_key": "kjd_42_abc", "approval": "pending", "server_time": "2026-01-01T00:00:00Z",
            "something_new": true
        }))
        .expect("response");
        assert_eq!(resp.device_id, 42);
        assert_eq!(resp.approval, Approval::Pending);
        assert!(!resp.claim);
        let claim: EnrollResponse = serde_json::from_value(
            json!({"device_id": 42, "device_key": "kjd_42_abc", "approval": "pending", "claim": true}),
        )
        .expect("claim");
        assert!(claim.claim);

        let approved: EnrollResponse =
            serde_json::from_value(json!({"device_id": 1, "device_key": "k", "approval": "approved"}))
                .expect("approved");
        assert_eq!(approved.approval, Approval::Approved);
        // Unknown approval values are treated as pending.
        let odd: EnrollResponse =
            serde_json::from_value(json!({"device_id": 1, "device_key": "k", "approval": "quarantined"})).expect("odd");
        assert_eq!(odd.approval, Approval::Pending);

        let err: ErrorBody = serde_json::from_value(json!({"error": "nope", "code": "token_expired"})).expect("error");
        assert_eq!(err.code.as_deref(), Some("token_expired"));

        // The IT folder (section 15.1): taken as sent, never expanded; absent or not text is none.
        let with_folder: EnrollResponse =
            serde_json::from_value(json!({"device_id": 1, "device_key": "k", "it_folder": "%ProgramData%\\ITKJ"}))
                .expect("it folder");
        assert_eq!(with_folder.it_folder.as_deref(), Some("%ProgramData%\\ITKJ"));
        assert_eq!(approved.it_folder, None);
        let odd: EnrollResponse =
            serde_json::from_value(json!({"device_id": 1, "device_key": "k", "it_folder": 5})).expect("odd folder");
        assert_eq!(odd.it_folder, None);
    }

    #[test]
    fn library_file_entries_in_scripts_and_fetches() {
        let p: ScriptPayload = serde_json::from_value(json!({
            "language": "powershell", "content": "Start-Process $env:Installer", "variables": {"Mode": "quiet"},
            "files": [{ "variable": "Installer", "file_id": 12, "version_id": 40, "name": "setup.exe",
                        "sha256": "ab", "size": 734003200, "hidden": false, "unpack": "none" }]
        }))
        .expect("script with files");
        assert_eq!(p.files.len(), 1);
        let entry = p.files[0].entry();
        assert_eq!((entry.file_id, entry.version_id, entry.size), (12, 40, 734003200));
        assert_eq!((entry.unpack.as_str(), entry.path.as_deref()), ("none", None));
        assert!(format!("{p:?}").contains("Installer"));
        // Older payloads have no files; null is none.
        let p: ScriptPayload =
            serde_json::from_value(json!({"language": "cmd", "content": "ver", "files": null})).expect("null files");
        assert!(p.files.is_empty());
        // Defaults and a Go server's nulls.
        let f: LibraryFetchPayload = serde_json::from_value(json!({"files": [
            { "file_id": 14, "version_id": 44, "name": "Scanner", "sha256": "cd", "size": 5,
              "hidden": null, "unpack": null },
            { "file_id": 15, "version_id": 45, "name": "Tool", "sha256": "ef", "size": 6,
              "unpack": "folder", "path": "%ProgramFiles%\\Acme" }
        ]}))
        .expect("fetch");
        assert!(!f.files[0].hidden);
        assert_eq!(f.files[0].unpack, "none");
        assert_eq!(f.files[1].path.as_deref(), Some("%ProgramFiles%\\Acme"));
        // Wrong types are refused.
        assert!(serde_json::from_value::<LibraryFetchPayload>(
            json!({"files": [{ "file_id": "12", "version_id": 1, "name": "a", "sha256": "", "size": 1 }]})
        )
        .is_err());
        assert!(serde_json::from_value::<LibraryFetchPayload>(
            json!({"files": [{ "file_id": 12, "version_id": 1, "name": "a", "sha256": "", "size": 1, "unpack": 3 }]})
        )
        .is_err());
    }

    #[test]
    fn secrets_in_jobs_and_terminal_input_never_show_in_debug_output() {
        let job: Job = serde_json::from_value(json!({
            "job_id": 7, "kind": "script", "name": "Map drive",
            "payload": {"language": "powershell", "content": "net use", "variables": {"DRIVE_PASSWORD": "Hunter2-Secret"},
                        "fields": {"KJ_FIELD_ADMIN_PW": "Hunter2-Field"}}
        }))
        .expect("job");
        let printed = format!("{job:?}");
        assert!(
            !printed.contains("Hunter2") && printed.contains("Map drive"),
            "{printed}"
        );
        let script: ScriptPayload = serde_json::from_value(job.payload.clone()).expect("payload");
        let printed = format!("{script:?}");
        assert!(
            !printed.contains("Hunter2") && printed.contains("DRIVE_PASSWORD") && printed.contains("KJ_FIELD_ADMIN_PW"),
            "{printed}"
        );
        assert_eq!(script.variables["DRIVE_PASSWORD"], "Hunter2-Secret");

        let typed = "UGFzc3dvcmQxMjMh"; // base64 of what the technician typed
        let term: GhostTerm = serde_json::from_value(json!({
            "workspace_id": 1, "term_id": "t-1", "action": "input", "data": typed
        }))
        .expect("term");
        let printed = format!("{term:?}");
        assert!(!printed.contains(typed) && printed.contains("t-1"), "{printed}");
        assert_eq!(term.data.as_deref(), Some(typed));
    }

    /// Messages that carry secrets or user content print sizes and names, never the content; their wire form is
    /// unchanged.
    #[test]
    fn user_content_never_shows_in_debug_output() {
        let trap = SnmpTrap {
            received_at: "2026-12-05T10:00:00Z".into(),
            source: "10.0.0.5".into(),
            port: 162,
            packet: "cHVibGljLWNvbW11bml0eQ==".into(),
        };
        let printed = format!("{trap:?}");
        assert!(!printed.contains("cHVibGlj") && printed.contains("10.0.0.5") && printed.contains("<24 bytes>"));
        assert_eq!(
            serde_json::to_value(&trap).unwrap()["packet"],
            "cHVibGljLWNvbW11bml0eQ=="
        );

        let install: SoftwareInstallPayload =
            serde_json::from_value(json!({"package": "office", "params": "/PIDKEY=ABCDE-SECRET"})).unwrap();
        let printed = format!("{install:?}");
        assert!(!printed.contains("SECRET") && printed.contains("office"), "{printed}");
        assert_eq!(
            serde_json::to_value(&install).unwrap(),
            json!({"package": "office", "version": null, "params": "/PIDKEY=ABCDE-SECRET"})
        );

        let out = GhostTermOut {
            workspace_id: 1,
            term_id: "t-1".into(),
            seq: 3,
            data: "cGFzc3dvcmQ=".into(),
            state: None,
            exit_code: None,
            error: None,
            user: None,
        };
        let printed = format!("{out:?}");
        assert!(!printed.contains("cGFzc3dvcmQ") && printed.contains("t-1"), "{printed}");
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            json!({"workspace_id": 1, "term_id": "t-1", "seq": 3, "data": "cGFzc3dvcmQ="})
        );

        let call: GhostCall = serde_json::from_value(json!({
            "request_id": "r", "workspace_id": 1, "operation": "registry.set",
            "params": {"path": "HKLM\\X", "value": "TopSecretValue"}, "expect": "OldSecret"
        }))
        .unwrap();
        let printed = format!("{call:?}");
        assert!(
            !printed.contains("TopSecretValue") && !printed.contains("OldSecret") && printed.contains("{path, value}"),
            "{printed}"
        );
        assert_eq!(
            serde_json::to_value(&call).unwrap()["params"]["value"],
            "TopSecretValue"
        );

        let preview = DesktopPreview {
            request_id: None,
            status: PreviewStatus::Ok,
            captured_at: "now".into(),
            user: "BLUE\\jo".into(),
            width: 2,
            height: 2,
            image: "/9j/4AAQSkZJRg==".into(),
            error: None,
        };
        let printed = format!("{preview:?}");
        assert!(!printed.contains("/9j/") && printed.contains("<16 bytes>"), "{printed}");
        assert_eq!(serde_json::to_value(&preview).unwrap()["image"], "/9j/4AAQSkZJRg==");
    }

    #[test]
    fn enrollment_credentials_never_show_in_debug_output() {
        let req: EnrollRequest = serde_json::from_value(json!({
            "token": "kje_SECRET-TOKEN", "machine_id": "m", "hostname": "BLUE-APP01", "os_family": "windows",
            "os_name": "", "os_version": "", "os_build": "", "arch": "", "agent_version": "", "role_hint": "",
            "is_virtual": false, "manufacturer": "", "model": "", "serial": "", "domain": ""
        }))
        .expect("request");
        let printed = format!("{req:?}");
        assert!(
            !printed.contains("SECRET-TOKEN") && printed.contains("BLUE-APP01"),
            "{printed}"
        );
        // The wire form still carries it.
        assert_eq!(serde_json::to_value(&req).expect("value")["token"], "kje_SECRET-TOKEN");

        let resp: EnrollResponse =
            serde_json::from_value(json!({"device_id": 42, "device_key": "kjd_42_SECRETKEY", "approval": "approved"}))
                .expect("response");
        let printed = format!("{resp:?}");
        assert!(!printed.contains("SECRETKEY") && printed.contains("42"), "{printed}");
        assert_eq!(resp.device_key, "kjd_42_SECRETKEY");
    }

    #[test]
    fn hello() {
        let v = round_trip_agent(&AgentMessage::Hello(Hello {
            agent_version: "0.1.0".into(),
            os_family: "windows".into(),
            hostname: "BLUE-APP01".into(),
            policy_version: 7,
            isolation_actual: false,
            safe_mode: true,
            capabilities: CAPABILITIES.iter().map(|s| s.to_string()).collect(),
            server_url: "https://rmm.example.com".into(),
        }));
        assert_eq!(v["type"], "hello");
        assert_eq!(v["policy_version"], 7);
        assert_eq!(v["safe_mode"], true);
        assert_eq!(v["server_url"], "https://rmm.example.com");
        assert_eq!(v["capabilities"][0], "script");
        assert_eq!(v["capabilities"].as_array().map(|a| a.len()), Some(59));
        assert!(CAPABILITIES.contains(&"script_fields"));
        for c in crate::configs::CAPABILITIES_STAGE2.iter().chain(&crate::configs::CAPABILITIES_STAGE3) {
            assert!(CAPABILITIES.contains(&c), "{c}");
        }
        assert!(CAPABILITIES.contains(&"file_library"));
        for c in ["configurations", "config.wifi", "config.browser", "config.taskbar", "config.firefox", "config.firewall_profiles", "config.background_activity", "config.report"] {
            assert!(CAPABILITIES.contains(&c), "{c}");
        }
        assert!(CAPABILITIES.contains(&"software_replace"));
        assert!(CAPABILITIES.contains(&"choco_business"));
        assert!(CAPABILITIES.contains(&"server_address"));
        assert!(CAPABILITIES.contains(&"ghost_files"));
        assert!(CAPABILITIES.contains(&"ghost_files_tree"));
        assert!(CAPABILITIES.contains(&"ghost_files_scan"));
        assert!(CAPABILITIES.contains(&"ghost_files_saved"));
        assert!(CAPABILITIES.contains(&"ghost_files_create"));
        assert!(CAPABILITIES.contains(&"ghost"));
        assert!(CAPABILITIES.contains(&"remote"));
        assert!(CAPABILITIES.contains(&"snmp_relay"));
        assert!(CAPABILITIES.contains(&"bitlocker_enable"));
        assert!(CAPABILITIES.contains(&"bitlocker_resume"));
        assert!(CAPABILITIES.contains(&"desktop_preview"));
    }

    #[test]
    fn admin_password_messages() {
        use crate::configs::*;
        let escrow = AgentMessage::AdminPasswordEscrow(AdminPasswordEscrow {
            item_id: 75,
            rotation_id: "r1".into(),
            account: EscrowAccount { sid: "S-1-5-21-1-2-3-1004".into(), name: "itkj-admin".into(), builtin: false },
            password: SecretText::new("Xy7!abcdEFGH2345"),
        });
        let v = serde_json::to_value(&escrow).unwrap();
        assert_eq!(v["type"], "admin_password_escrow");
        assert_eq!(v["password"], "Xy7!abcdEFGH2345");
        assert!(!format!("{escrow:?}").contains("Xy7"), "Debug never shows the password");
        let set = serde_json::to_value(AgentMessage::AdminPasswordSet(AdminPasswordSet {
            item_id: 75,
            rotation_id: "r1".into(),
            result: SetResult::Unknown,
            error: None,
        }))
        .unwrap();
        assert_eq!((set["type"].as_str(), set["result"].as_str()), (Some("admin_password_set"), Some("unknown")));
        let m: ServerMessage = serde_json::from_value(serde_json::json!({ "type": "admin_password_escrow_ack",
            "item_id": 75, "rotation_id": "r1", "stored": true })).unwrap();
        assert!(matches!(m, ServerMessage::AdminPasswordEscrowAck(a) if a.stored));
        let m: ServerMessage = serde_json::from_value(serde_json::json!({ "type": "admin_password_rotate",
            "id": "x", "item_id": 75 })).unwrap();
        assert!(matches!(m, ServerMessage::AdminPasswordRotate(r) if r.item_id == 75));
    }

    #[test]
    fn bitlocker_messages() {
        let password = "111111-222222-333333-444444-555555-666666-777777-888888";
        let escrow = AgentMessage::BitlockerEscrow(BitlockerEscrow {
            job_id: 9,
            mount_point: "C:".into(),
            protector_id: "1B2C3D4E-0000-4A5B-8C9D-0123456789AB".into(),
            password: RecoveryPassword::new(password),
        });
        assert!(
            !format!("{escrow:?}").contains("111111"),
            "Debug never shows the password"
        );
        let v = round_trip_agent(&escrow);
        assert_eq!(v["type"], "bitlocker_escrow");
        assert_eq!(v["password"], password);
        assert!(serde_json::from_value::<BitlockerEscrow>(
            json!({"job_id": 1, "mount_point": "C:", "protector_id": "x", "password": 5})
        )
        .is_err_and(|e| !e.to_string().contains('5')));

        match parse_server(json!({"type": "bitlocker_escrow_ack", "job_id": 9, "protector_id": "X", "stored": true})) {
            ServerMessage::BitlockerEscrowAck(a) => assert!(a.stored && a.error.is_none() && a.job_id == 9),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "bitlocker_escrow_ack", "job_id": 9, "protector_id": "X"})) {
            ServerMessage::BitlockerEscrowAck(a) => assert!(!a.stored, "a missing answer is not stored"),
            other => panic!("unexpected {other:?}"),
        }

        let p: BitlockerEnablePayload = serde_json::from_value(json!({"mount_point": "C:"})).expect("defaults");
        assert_eq!(
            (p.encryption_method.as_str(), p.used_space_only, p.hardware_test),
            ("XtsAes128", true, false)
        );
        assert!(SAFE_MODE_REFUSED_KINDS.contains(&"bitlocker_enable"));
        let p: BitlockerResumePayload = serde_json::from_value(json!({"mount_point": "C:"})).expect("resume");
        assert_eq!(p.mount_point, "C:");
        assert!(JOB_KINDS.contains(&"bitlocker_resume") && SAFE_MODE_REFUSED_KINDS.contains(&"bitlocker_resume"));
        assert!(CAPABILITIES.contains(&"software_icons"));
    }

    #[test]
    fn software_icon_messages() {
        match parse_server(json!({"type": "software_icons_wanted", "hashes": ["ab", 3]})) {
            ServerMessage::SoftwareIconsWanted(m) => assert_eq!(m.hashes, vec!["ab"]),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "software_icons_wanted"})) {
            ServerMessage::SoftwareIconsWanted(m) => assert!(m.hashes.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        let v = round_trip_agent(&AgentMessage::SoftwareIcons(SoftwareIcons {
            items: vec![SoftwareIcon {
                hash: "ab".into(),
                png: "iVBO".into(),
            }],
        }));
        assert_eq!(v["type"], "software_icons");
        assert_eq!(v["items"][0]["hash"], "ab");
        assert_eq!(v["items"][0]["png"], "iVBO");
    }

    #[test]
    fn desktop_preview_messages() {
        match parse_server(json!({"type": "desktop_preview_request", "request_id": "r1", "later": 1})) {
            ServerMessage::DesktopPreviewRequest(m) => assert_eq!(m.request_id, "r1"),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "desktop_preview_request", "request_id": 7})) {
            ServerMessage::DesktopPreviewRequest(m) => assert_eq!(m.request_id, ""),
            other => panic!("unexpected {other:?}"),
        }
        let v = round_trip_agent(&AgentMessage::DesktopPreview(DesktopPreview {
            request_id: Some("r1".into()),
            status: PreviewStatus::Ok,
            captured_at: "2026-12-01T10:00:00Z".into(),
            user: "CORP\\jsmith".into(),
            width: 1280,
            height: 720,
            image: "/9j/".into(),
            error: None,
        }));
        assert_eq!(v["type"], "desktop_preview");
        assert_eq!(v["status"], "ok");
        assert_eq!(v["request_id"], "r1");
        assert_eq!(v["user"], "CORP\\jsmith");
        assert_eq!(v["image"], "/9j/");
        assert!(v.get("error").is_none());
        let v = round_trip_agent(&AgentMessage::DesktopPreview(DesktopPreview {
            request_id: None,
            status: PreviewStatus::Locked,
            captured_at: "2026-12-01T10:00:00Z".into(),
            user: String::new(),
            width: 0,
            height: 0,
            image: String::new(),
            error: None,
        }));
        assert_eq!(v["status"], "locked");
        assert!(v.get("image").is_none() && v.get("request_id").is_none() && v.get("user").is_none());
    }

    #[test]
    fn snmp_relay_messages() {
        match parse_server(
            json!({"type": "snmp_relay", "ports": [162, 99999, "x"], "allow": ["10.0.0.5", 4], "later": true}),
        ) {
            ServerMessage::SnmpRelay(m) => {
                assert_eq!(m.ports, vec![162]);
                assert_eq!(m.allow, vec!["10.0.0.5"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "snmp_relay"})) {
            ServerMessage::SnmpRelay(m) => assert_eq!(m, SnmpRelayMessage::default()),
            other => panic!("unexpected {other:?}"),
        }
        let v = round_trip_agent(&AgentMessage::SnmpTrap(SnmpTrap {
            received_at: "2026-12-01T10:00:00.123456Z".into(),
            source: "10.0.0.5".into(),
            port: 162,
            packet: "MCk=".into(),
        }));
        assert_eq!(v["type"], "snmp_trap");
        assert_eq!(v["source"], "10.0.0.5");
        assert_eq!(v["packet"], "MCk=");
        let v = round_trip_agent(&AgentMessage::SnmpRelayState(SnmpRelayState {
            ports: vec![SnmpRelayPort {
                port: 162,
                listening: false,
                error: Some("in use".into()),
            }],
            firewall: RelayFirewall::Skipped,
            ..SnmpRelayState::default()
        }));
        assert_eq!(v["type"], "snmp_relay_state");
        assert_eq!(v["ports"][0]["error"], "in use");
        assert_eq!(v["firewall"], "skipped");
        assert_eq!(v["queued"], 0);
    }

    #[test]
    fn ghost_messages() {
        match parse_server(json!({
            "type": "ghost", "action": "open", "workspace_id": 17, "generation": 2, "technician": "Sam",
            "ticket": "#1", "seconds_left": 600, "read": ["events", 3, "services"], "write": ["services"],
            "terminal": "system"
        })) {
            ServerMessage::Ghost(g) => {
                assert_eq!(g.action, GhostAction::Open);
                assert_eq!(g.workspace_id, 17);
                assert_eq!(g.read, vec!["events".to_string(), "services".to_string()]);
                assert_eq!(g.terminal.as_deref(), Some("system"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "ghost", "action": "later", "workspace_id": 1})) {
            ServerMessage::Ghost(g) => assert_eq!(g.action, GhostAction::Unknown),
            other => panic!("unexpected {other:?}"),
        }
        // A message that does not say what it wants opens nothing: no grant, no SYSTEM shell.
        match parse_server(json!({
            "type": "ghost", "workspace_id": 1, "generation": 1, "seconds_left": 600,
            "read": ["processes"], "write": ["processes"], "terminal": "system"
        })) {
            ServerMessage::Ghost(g) => assert_eq!(g.action, GhostAction::Unknown),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "ghost_term", "workspace_id": 1, "term_id": "t", "shell": "powershell"})) {
            ServerMessage::GhostTerm(t) => assert_eq!(t.action, GhostTermAction::Unknown),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({
            "type": "ghost_call", "request_id": "r", "workspace_id": 1, "generation": 1,
            "operation": "services.control", "op_id": "op-1", "params": {"name": "Spooler"}
        })) {
            ServerMessage::GhostCall(c) => {
                assert_eq!(c.op_id.as_deref(), Some("op-1"));
                assert!(!c.check_only);
                assert!(c.expect.is_null());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(
            json!({"type": "ghost_term", "workspace_id": 1, "term_id": "t", "action": "lease", "lease_ms": 5000}),
        ) {
            ServerMessage::GhostTerm(t) => assert_eq!(t.action, GhostTermAction::Lease),
            other => panic!("unexpected {other:?}"),
        }
        let v = round_trip_agent(&AgentMessage::GhostResult(GhostResult {
            request_id: "r".into(),
            workspace_id: 1,
            op_id: None,
            status: GhostStatus::OutcomeUnknown,
            error: None,
            result: Value::Null,
        }));
        assert_eq!(v["type"], "ghost_result");
        assert_eq!(v["status"], "outcome_unknown");
        assert!(v.get("result").is_none());
        let v = round_trip_agent(&AgentMessage::GhostTermOut(GhostTermOut {
            workspace_id: 1,
            term_id: "t".into(),
            seq: 3,
            data: String::new(),
            state: Some(GhostTermState::Exited),
            exit_code: Some(0),
            error: None,
            user: None,
        }));
        assert_eq!(v["type"], "ghost_term_out");
        assert_eq!(v["state"], "exited");
        assert!(v.get("data").is_none());
    }

    #[test]
    fn ghost_file_frames() {
        let m: ServerMessage = serde_json::from_value(json!({
            "type": "ghost_file", "workspace_id": 17, "generation": 2, "transfer_id": "x-1", "action": "data",
            "seq": 4, "data": "aGVsbG8="
        }))
        .unwrap();
        match m {
            ServerMessage::GhostFile(f) => {
                assert_eq!(f.action, GhostFileAction::Data);
                assert_eq!((f.workspace_id, f.generation, f.seq), (17, 2, 4));
                let shown = format!("{f:?}");
                assert!(shown.contains("<8 bytes>") && !shown.contains("aGVsbG8"), "{shown}");
            }
            other => panic!("{other:?}"),
        }
        // An action this agent does not know is kept as Unknown, so it is ignored rather than refused.
        let m: ServerMessage = serde_json::from_value(
            json!({"type": "ghost_file", "workspace_id": 1, "transfer_id": "x", "action": "rewind"}),
        )
        .unwrap();
        assert!(matches!(
            m,
            ServerMessage::GhostFile(GhostFile {
                action: GhostFileAction::Unknown,
                ..
            })
        ));

        let v = round_trip_agent(&AgentMessage::GhostFileOut(GhostFileOut {
            workspace_id: 17,
            transfer_id: "x-1".into(),
            state: Some(GhostFileState::Staged),
            size: Some(5),
            sha256: Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into()),
            ..GhostFileOut::default()
        }));
        assert_eq!(v["type"], "ghost_file_out");
        assert_eq!(v["state"], "staged");
        assert!(v.get("data").is_none() && v.get("ack").is_none() && v.get("error").is_none());
        let shown = format!(
            "{:?}",
            GhostFileOut {
                data: "c2VjcmV0".into(),
                ..GhostFileOut::default()
            }
        );
        assert!(!shown.contains("c2VjcmV0"), "{shown}");
    }

    #[test]
    fn heartbeat() {
        let v = round_trip_agent(&AgentMessage::Heartbeat(Heartbeat {
            ts: "2026-01-01T00:00:00Z".into(),
            metrics: Metrics {
                cpu_percent: 12.5,
                mem_total: 17179869184,
                mem_used: 9126805504,
                uptime_seconds: 86400,
                volumes: vec![Volume {
                    name: "C:".into(),
                    label: "Windows".into(),
                    fs: "NTFS".into(),
                    total: 510000000000,
                    free: 210000000000,
                }],
                net_rx_bps: 12000,
                net_tx_bps: 4000,
                logged_in_users: vec!["CORP\\jsmith".into()],
                last_user: Some("CORP\\jsmith".into()),
                reboot_pending: false,
                idle_seconds: Some(754),
            },
            isolation_actual: false,
            policy_version: 0,
        }));
        assert_eq!(v["type"], "heartbeat");
        assert_eq!(v["metrics"]["volumes"][0]["name"], "C:");
        assert_eq!(v["metrics"]["mem_total"], 17179869184u64);
        assert_eq!(v["metrics"]["logged_in_users"][0], "CORP\\jsmith");
        assert_eq!(v["metrics"]["idle_seconds"], 754);
        let unknown = serde_json::to_value(Metrics::default()).unwrap();
        assert!(unknown.get("idle_seconds").is_none(), "left out, not null or 0, when it is not known");
        assert_eq!(v["isolation_actual"], false);
        // Required in every heartbeat, 0 before any policy.
        assert_eq!(v["policy_version"], 0);
    }

    #[test]
    fn inventory() {
        for section in Section::ALL {
            let v = round_trip_agent(&AgentMessage::Inventory(Inventory {
                section,
                data: json!({"items": []}),
            }));
            assert_eq!(v["type"], "inventory");
            assert_eq!(v["section"], section.as_str());
            assert_eq!(Section::parse(section.as_str()), Some(section));
        }
        assert_eq!(Section::parse("metrics"), None);
        assert_eq!(Section::ALL.len(), 10);
        assert_eq!(Section::parse("library"), Some(Section::Library));
        assert_eq!(Section::parse("configurations"), Some(Section::Configurations));
        assert_eq!(Section::parse("services"), None);
        assert_eq!(Section::parse("remote"), Some(Section::Remote));
        assert_eq!(Section::parse("jit"), Some(Section::Jit));
    }

    #[test]
    fn jit_frames_carry_the_payload_unchanged() {
        let payload =
            json!({"key_id": "fe812c12f3ab4ce6", "statement": "eyJ2IjoxfQ==", "signature": "c2ln", "x": [1, null]});
        let v = round_trip_agent(&AgentMessage::JitUp(JitFrame {
            payload: payload.clone(),
        }));
        assert_eq!(v, json!({"type": "jit_up", "payload": payload}));

        let down: ServerMessage =
            serde_json::from_value(json!({"type": "jit_down", "payload": {"kind": "ack", "body": {"seq": 7}}}))
                .expect("down");
        match down {
            ServerMessage::JitDown(f) => assert_eq!(f.payload, json!({"kind": "ack", "body": {"seq": 7}})),
            other => panic!("unexpected {other:?}"),
        }
        // A frame without a payload is not a JIT frame.
        assert!(serde_json::from_value::<ServerMessage>(json!({"type": "jit_down"})).is_err());

        let inv = JitInventory {
            installed: true,
            version: Some("0.1.22".into()),
            broker: JitServiceState::Running,
            supervisor: JitServiceState::Stopped,
            credential_provider: true,
            elevation_provider: true,
            error: None,
        };
        assert_eq!(
            serde_json::to_value(&inv).expect("inventory"),
            json!({"installed": true, "version": "0.1.22", "broker": "running", "supervisor": "stopped",
                   "credential_provider": true, "elevation_provider": true, "error": null})
        );
        assert_eq!(
            serde_json::to_value(JitInventory::default()).expect("default"),
            json!({"installed": false, "version": null, "broker": "missing", "supervisor": "missing",
                   "credential_provider": false, "elevation_provider": false, "error": null})
        );
    }

    #[test]
    fn job_update() {
        let v = round_trip_agent(&AgentMessage::JobUpdate(JobUpdate {
            job_id: 991,
            status: JobStatus::Success,
            output: "done".into(),
            exit_code: Some(0),
            error: None,
            result: Some(json!({})),
            is_final: true,
        }));
        assert_eq!(v["type"], "job_update");
        assert_eq!(v["job_id"], 991);
        assert_eq!(v["status"], "success");
        assert_eq!(v["final"], true);
        assert_eq!(v["exit_code"], 0);
        assert!(v["error"].is_null());

        for (status, text) in [
            (JobStatus::Running, "running"),
            (JobStatus::Success, "success"),
            (JobStatus::Failed, "failed"),
            (JobStatus::Timeout, "timeout"),
            (JobStatus::Canceled, "canceled"),
        ] {
            assert_eq!(serde_json::to_value(status).expect("status"), json!(text));
        }

        let running =
            serde_json::to_value(AgentMessage::JobUpdate(JobUpdate::running(1, "x".into()))).expect("running");
        assert_eq!(running["final"], false);
        assert_eq!(running["status"], "running");

        let failed = JobUpdate::failed(2, UNSUPPORTED_JOB_KIND);
        assert!(failed.is_final);
        assert_eq!(failed.error.as_deref(), Some("unsupported job kind"));
    }

    #[test]
    fn events() {
        let v = round_trip_agent(&AgentMessage::Event(Event::condition(
            Severity::Warning,
            "Spooler stopped".into(),
            &ConditionEventData {
                condition_id: "c1a2".into(),
                state: ConditionState::Triggered,
                value: "stopped".into(),
            },
        )));
        assert_eq!(v["type"], "event");
        assert_eq!(v["kind"], "condition");
        assert_eq!(v["severity"], "warning");
        assert_eq!(
            v["data"],
            json!({"condition_id": "c1a2", "state": "triggered", "value": "stopped"})
        );

        let v = round_trip_agent(&AgentMessage::Event(Event::isolation_changed(
            Severity::Error,
            "rolled back".into(),
            &IsolationEventData {
                isolated: false,
                source: IsolationSource::Rollback,
                reason: "server unreachable".into(),
            },
        )));
        assert_eq!(v["kind"], "isolation_changed");
        assert_eq!(
            v["data"],
            json!({"isolated": false, "source": "rollback", "reason": "server unreachable"})
        );

        for (source, text) in [
            (IsolationSource::Server, "server"),
            (IsolationSource::Policy, "policy"),
            (IsolationSource::Startup, "startup"),
            (IsolationSource::Rollback, "rollback"),
        ] {
            assert_eq!(serde_json::to_value(source).expect("source"), json!(text));
        }

        let v = round_trip_agent(&AgentMessage::Event(Event::threat_detected(
            Severity::Error,
            "Threat detected".into(),
            &ThreatEventData {
                threat_key: "1:{g}".into(),
                name: "Trojan:Win32/X".into(),
                severity: "severe".into(),
            },
        )));
        assert_eq!(v["kind"], "threat_detected");
        assert_eq!(
            v["data"],
            json!({"threat_key": "1:{g}", "name": "Trojan:Win32/X", "severity": "severe"})
        );

        for (kind, text) in [
            (EventKind::ThreatDetected, "threat_detected"),
            (EventKind::Condition, "condition"),
            (EventKind::IsolationChanged, "isolation_changed"),
            (EventKind::UserLogon, "user_logon"),
            (EventKind::AgentUpdated, "agent_updated"),
            (EventKind::AgentUpdate, "agent_update"),
            (EventKind::RebootInitiated, "reboot_initiated"),
            (EventKind::AgentUpdateFailed, "agent_update_failed"),
            (EventKind::ServerAddress, "server_address"),
            (EventKind::Library, "library"),
        ] {
            assert_eq!(serde_json::to_value(kind).expect("kind"), json!(text));
        }
        for (severity, text) in [
            (Severity::Info, "info"),
            (Severity::Success, "success"),
            (Severity::Warning, "warning"),
            (Severity::Error, "error"),
        ] {
            assert_eq!(serde_json::to_value(severity).expect("severity"), json!(text));
        }
    }

    #[test]
    fn remote_inventory_and_state() {
        let data = RemoteInventory {
            installed: true,
            version: Some("1.5.3-itkj.1".into()),
            id: Some("123456789".into()),
            service: RemoteServiceState::Running,
            configured: true,
            error: None,
        };
        let value = serde_json::to_value(&data).expect("data");
        assert_eq!(
            value,
            json!({"installed": true, "version": "1.5.3-itkj.1", "id": "123456789", "service": "running",
                   "configured": true, "error": null})
        );
        assert_eq!(
            serde_json::from_value::<RemoteInventory>(value.clone()).expect("back"),
            data
        );
        let v = round_trip_agent(&AgentMessage::Inventory(Inventory {
            section: Section::Remote,
            data: value,
        }));
        assert_eq!(v["section"], "remote");
        assert_eq!(v["data"]["service"], "running");

        // Nothing installed: every key is still present.
        assert_eq!(
            serde_json::to_value(RemoteInventory::default()).expect("default"),
            json!({"installed": false, "version": null, "id": null, "service": "missing", "configured": false,
                   "error": null})
        );
        for (state, text) in [
            (RemoteServiceState::Running, "running"),
            (RemoteServiceState::Stopped, "stopped"),
            (RemoteServiceState::Missing, "missing"),
        ] {
            assert_eq!(serde_json::to_value(state).expect("state"), json!(text));
        }

        let v = round_trip_agent(&AgentMessage::RemoteState(RemoteState::armed(
            "7e0c",
            "123456789".into(),
        )));
        assert_eq!(
            v,
            json!({"type": "remote_state", "session_id": "7e0c", "status": "armed", "id": "123456789", "error": null})
        );
        let v = round_trip_agent(&AgentMessage::RemoteState(RemoteState::disarmed("7e0c")));
        assert_eq!(v["status"], "disarmed");
        assert!(v["id"].is_null() && v["error"].is_null());
        let v = round_trip_agent(&AgentMessage::RemoteState(RemoteState::failed(
            "7e0c",
            NOBODY_SIGNED_IN_TO_ACCEPT,
        )));
        assert_eq!(v["status"], "failed");
        assert_eq!(v["error"], "nobody is signed in to accept the connection");
    }

    #[test]
    fn remote_message() {
        match parse_server(json!({
            "type": "remote", "action": "arm", "session_id": "7e0c", "mode": "unattended", "password": "s3cret-Pass",
            "ttl_seconds": 120
        })) {
            ServerMessage::Remote(m) => {
                assert_eq!(m.action, RemoteAction::Arm);
                assert_eq!(m.session_id, "7e0c");
                assert_eq!(m.mode, RemoteMode::Unattended);
                assert_eq!(m.password.expose(), "s3cret-Pass");
                assert_eq!(m.ttl_seconds, 120);
                // The password never shows up when the message is printed.
                let printed = format!("{m:?}");
                assert!(!printed.contains("s3cret-Pass"), "{printed}");
                assert!(printed.contains("***"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(
            json!({"type": "remote", "action": "arm", "session_id": "7e0c", "mode": "prompt", "ttl_seconds": 60}),
        ) {
            ServerMessage::Remote(m) => {
                assert_eq!(m.mode, RemoteMode::Prompt);
                assert!(m.password.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "remote", "action": "disarm", "session_id": "7e0c"})) {
            ServerMessage::Remote(m) => {
                assert_eq!(m.action, RemoteAction::Disarm);
                assert_eq!(m.mode, RemoteMode::Unknown);
                assert_eq!(m.ttl_seconds, 0);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Values from a newer server are kept apart, not mistaken for something else.
        match parse_server(json!({"type": "remote", "action": "pause", "mode": "observe"})) {
            ServerMessage::Remote(m) => {
                assert_eq!(m.action, RemoteAction::Unknown);
                assert_eq!(m.mode, RemoteMode::Unknown);
                assert!(m.session_id.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        // A password of the wrong type is not "no password": it was sent, so it reads as one that cannot be
        // used (the arm then fails with a clear reason, in `prompt` mode too). The message still arrives, and
        // the value is not kept or shown.
        match parse_server(
            json!({"type": "remote", "action": "arm", "session_id": "x", "mode": "unattended", "password": 987654321}),
        ) {
            ServerMessage::Remote(m) => {
                assert!(!m.password.is_empty());
                assert!(m.password.expose().chars().all(char::is_control));
                assert!(!format!("{m:?}").contains("987654321"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn pong() {
        let v = round_trip_agent(&AgentMessage::Pong);
        assert_eq!(v, json!({"type": "pong"}));
    }

    #[test]
    fn deploy_ids_are_guids() {
        assert_eq!(
            parse_deploy_id(" {0B6F2C1E-8D1A-4F43-9D0E-2A7C5B9E4F10} ").as_deref(),
            Some("0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10")
        );
        for bad in [
            "",
            "kje_abc",
            "00000000-0000-0000-0000-000000000000",
            "0b6f2c1e-8d1a-4f43-9d0e",
        ] {
            assert_eq!(parse_deploy_id(bad), None, "{bad}");
        }
        // A welcome whose deploy_id is not a string still parses.
        match parse_server(json!({"type": "welcome", "deploy_id": 5})) {
            ServerMessage::Welcome(w) => assert_eq!(w.deploy_id, None),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn welcome() {
        let msg = parse_server(json!({
            "type": "welcome", "server_time": "2026-01-01T00:00:00Z", "device_id": 42, "approval": "approved",
            "policy_version": 7, "isolation_desired": true, "future_field": [1, 2, 3],
            "deploy_id": "0B6F2C1E-8D1A-4F43-9D0E-2A7C5B9E4F10"
        }));
        match msg {
            ServerMessage::Welcome(w) => {
                assert_eq!(w.device_id, Some(42));
                assert_eq!(w.deploy_id.as_deref(), Some("0B6F2C1E-8D1A-4F43-9D0E-2A7C5B9E4F10"));
                assert_eq!(w.approval, Approval::Approved);
                assert_eq!(w.policy_version, 7);
                assert_eq!(w.isolation_desired, Some(true));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Missing approval is treated as pending.
        match parse_server(json!({"type": "welcome"})) {
            ServerMessage::Welcome(w) => {
                assert_eq!(w.approval, Approval::Pending);
                assert_eq!(
                    w.isolation_desired, None,
                    "a welcome without the field leaves isolation alone"
                );
                assert_eq!(w.signing, None, "an older server sends no publisher list");
                assert_eq!(w.deploy_id, None, "an older server sends no deployment ID");
            }
            other => panic!("unexpected {other:?}"),
        }
        // Present and false releases; null and a value of the wrong type change nothing, and the rest of the
        // welcome still arrives (a lost welcome means reconnecting until the server sends one that parses).
        for (value, expected) in [
            (json!(false), Some(false)),
            (json!(true), Some(true)),
            (Value::Null, None),
            (json!("true"), None),
            (json!(1), None),
            (json!({"isolated": true}), None),
        ] {
            match parse_server(json!({
                "type": "welcome", "approval": "approved", "policy_version": 9, "isolation_desired": value.clone()
            })) {
                ServerMessage::Welcome(w) => {
                    assert_eq!(w.isolation_desired, expected, "{value}");
                    assert_eq!((w.approval, w.policy_version), (Approval::Approved, 9), "{value}");
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    fn p_without_hash() -> Publisher {
        serde_json::from_value(json!({"match": "subject", "subject": "CN=Example MSP"})).expect("publisher")
    }

    #[test]
    fn signing() {
        let publisher = json!({
            "match": "certificate", "sha256": "ab".repeat(32), "subject": "CN=Example MSP Code Signing",
            "certificate": "MIIB", "self_issued": true
        });
        match parse_server(json!({
            "type": "welcome", "approval": "approved",
            "signing": { "install_trust": true, "publishers": [publisher.clone()] }
        })) {
            ServerMessage::Welcome(w) => {
                let signing = w.signing.expect("signing");
                assert!(signing.install_trust);
                assert_eq!(signing.publishers.len(), 1);
                let p = &signing.publishers[0];
                assert_eq!(p.kind, PublisherMatch::Certificate);
                assert_eq!(p.sha256, "ab".repeat(32));
                assert_eq!(p.subject, "CN=Example MSP Code Signing");
                assert_eq!(p.certificate, "MIIB");
                assert!(p.self_issued);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Keys the server leaves out: nothing is trusted and nothing is installed.
        let signing: Signing = serde_json::from_value(json!({})).expect("empty");
        assert_eq!(signing, Signing::default());
        assert!(!signing.install_trust && signing.publishers.is_empty());
        let signing: Signing = serde_json::from_value(json!({
            "publishers": [{"match": "subject", "subject": "CN=Example MSP,O=Example MSP LLC,C=US",
                            "subject_sha256": "cd".repeat(32)},
                           {"match": "fingerprint", "sha256": "cd"}, {}]
        }))
        .expect("partial");
        assert_eq!(signing.publishers[0].kind, PublisherMatch::Subject);
        assert_eq!(signing.publishers[0].subject_sha256, "cd".repeat(32));
        // An older server sends the subject as text only.
        assert!(p_without_hash().subject_sha256.is_empty());
        assert!(signing.publishers[0].certificate.is_empty() && !signing.publishers[0].self_issued);
        // A kind from a newer server, or none at all, matches nothing.
        assert_eq!(signing.publishers[1].kind, PublisherMatch::Unknown);
        assert_eq!(signing.publishers[2], Publisher::default());
        assert_eq!(signing.publishers[2].kind, PublisherMatch::Unknown);
        for (kind, text) in [
            (PublisherMatch::Certificate, "certificate"),
            (PublisherMatch::Subject, "subject"),
        ] {
            assert_eq!(serde_json::to_value(kind).expect("kind"), json!(text));
        }
        assert_eq!(
            serde_json::to_value(&signing.publishers[0]).expect("publisher")["match"],
            "subject"
        );

        // The message for changes while connected, in either shape.
        let expected = Signing {
            install_trust: true,
            publishers: vec![serde_json::from_value(publisher.clone()).expect("publisher")],
            list: None,
        };
        match parse_server(
            json!({"type": "signing", "signing": {"install_trust": true, "publishers": [publisher.clone()]}}),
        ) {
            ServerMessage::Signing(m) => assert_eq!(m.into_signing(), Some(expected.clone())),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "signing", "install_trust": true, "publishers": [publisher]})) {
            ServerMessage::Signing(m) => assert_eq!(m.into_signing(), Some(expected)),
            other => panic!("unexpected {other:?}"),
        }
        // An empty list is a list (the instance stopped signing); nothing at all is not.
        match parse_server(json!({"type": "signing", "publishers": []})) {
            ServerMessage::Signing(m) => assert_eq!(m.into_signing(), Some(Signing::default())),
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "signing"})) {
            ServerMessage::Signing(m) => assert_eq!(m.into_signing(), None),
            other => panic!("unexpected {other:?}"),
        }
        // The signed list travels beside the publishers, in either shape.
        let list = json!({"key": "a2V5", "statement": "c3Q=", "signature": "c2ln"});
        for message in [
            json!({"type": "signing", "publishers": [], "list": list.clone()}),
            json!({"type": "signing", "signing": {"publishers": [], "list": list.clone()}}),
        ] {
            match parse_server(message) {
                ServerMessage::Signing(m) => {
                    let got = m.into_signing().expect("signing").list.expect("list");
                    assert_eq!(
                        (got.key.as_str(), got.statement.as_str(), got.signature.as_str()),
                        ("a2V5", "c3Q=", "c2ln")
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // A malformed part costs that part, not the message.
        match parse_server(
            json!({"type": "signing", "install_trust": "yes", "publishers": [publisher.clone(), 5, {"match": 3}], "list": 7}),
        ) {
            ServerMessage::Signing(m) => {
                let s = m.into_signing().expect("signing");
                assert!(!s.install_trust && s.list.is_none());
                assert_eq!(s.publishers.len(), 1, "the publishers that fit are kept");
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(
            json!({"type": "welcome", "cursor": 0, "policy_version": 3, "signing": {"publishers": "nonsense", "install_trust": []}}),
        ) {
            ServerMessage::Welcome(w) => assert_eq!(w.policy_version, 3),
            other => panic!("a welcome with a malformed signing part must still arrive: {other:?}"),
        }
        match parse_server(
            json!({"type": "remote", "action": "arm", "session_id": "7e0c", "mode": "unattended", "password": 12, "ttl_seconds": "x"}),
        ) {
            ServerMessage::Remote(r) => {
                assert_eq!(
                    (r.action, r.session_id.as_str(), r.ttl_seconds),
                    (RemoteAction::Arm, "7e0c", 0)
                );
                assert!(
                    r.password.expose().chars().all(char::is_control) && !r.password.is_empty(),
                    "a password of the wrong type is one that cannot be used"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        // And in the enrollment answer.
        let enrolled: EnrollResponse = serde_json::from_value(json!({
            "device_id": 1, "device_key": "k", "signing": {"install_trust": false, "publishers": [], "list": list}
        }))
        .expect("enroll");
        assert!(enrolled.signing.and_then(|s| s.list).is_some());
    }

    #[test]
    fn policy_message() {
        match parse_server(json!({"type": "policy", "version": 8, "config": {"agent": {"heartbeat_seconds": 30}}})) {
            ServerMessage::Policy(p) => {
                assert_eq!(p.version, 8);
                assert_eq!(p.config["agent"]["heartbeat_seconds"], 30);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn state_message() {
        match parse_server(json!({"type": "state", "isolation_desired": true, "isolation_reason": "Threat detected"})) {
            ServerMessage::State(s) => {
                assert_eq!(s.isolation_desired, Some(true));
                assert_eq!(s.isolation_reason.as_deref(), Some("Threat detected"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "state"})) {
            ServerMessage::State(s) => {
                assert_eq!(s.isolation_desired, None);
                assert_eq!(s.server_addresses, None);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "state", "server_addresses": ["203.0.113.10", "2001:db8::10"]})) {
            ServerMessage::State(s) => {
                assert_eq!(s.isolation_desired, None, "the addresses change nothing about the isolation");
                assert_eq!(s.server_addresses.map(|a| a.len()), Some(2));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn job_message() {
        match parse_server(json!({
            "type": "job", "job_id": 991, "kind": "script", "name": "Clear temp files",
            "run_as": "user", "timeout_seconds": 900, "payload": {"language": "powershell", "content": "1"}
        })) {
            ServerMessage::Job(j) => {
                assert_eq!(j.job_id, 991);
                assert_eq!(j.kind, "script");
                assert_eq!(j.run_as, RunAs::User);
                assert_eq!(j.timeout_seconds, Some(900));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "job", "job_id": 1, "kind": "patch_scan"})) {
            ServerMessage::Job(j) => {
                assert_eq!(j.run_as, RunAs::System);
                assert_eq!(j.timeout_seconds, None);
                assert!(j.payload.is_null());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "job", "job_id": 1, "kind": "script", "run_as": "root"})) {
            ServerMessage::Job(j) => assert_eq!(j.run_as, RunAs::Unknown),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn cancel_ping_update_unknown() {
        assert_eq!(
            parse_server(json!({"type": "cancel", "job_id": 991})),
            ServerMessage::Cancel(Cancel { job_id: 991 })
        );
        assert_eq!(parse_server(json!({"type": "ping"})), ServerMessage::Ping);
        match parse_server(json!({
            "type": "update", "version": "0.2.0", "url": "/agent/v1/download/agent?os=windows&arch=x86_64", "sha256": "ab"
        })) {
            ServerMessage::Update(u) => {
                assert_eq!(u.version, "0.2.0");
                assert!(u.url.starts_with("/agent/v1/download/agent"));
                assert!(!u.signed, "a build is not signed unless the server says so");
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_server(json!({"type": "update", "version": "0.2.0", "url": "/x", "sha256": "ab", "signed": true})) {
            ServerMessage::Update(u) => assert!(u.signed),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            parse_server(json!({"type": "server_address", "url": "https://rmm.example.com"})),
            ServerMessage::ServerAddress(ServerAddressMessage {
                url: "https://rmm.example.com".into()
            })
        );
        let unknown: ServerMessage =
            serde_json::from_value(json!({"type": "brand_new_thing", "x": 1})).expect("unknown types are ignored");
        assert_eq!(unknown, ServerMessage::Unknown);
    }

    #[test]
    fn job_payloads() {
        let p: ScriptPayload = serde_json::from_value(json!({
            "language": "powershell", "content": "Write-Output $env:NAME", "variables": {"NAME": "value"}
        }))
        .expect("script");
        assert_eq!(p.variables.get("NAME").map(String::as_str), Some("value"));
        let p: ScriptPayload = serde_json::from_value(json!({"language": "cmd", "content": "ver"})).expect("script");
        assert!(p.variables.is_empty() && p.fields.is_empty());

        let p: SoftwareInstallPayload = serde_json::from_value(json!({"package": "git"})).expect("install");
        assert_eq!((p.version, p.params), (None, None));
        let p: SoftwareInstallPayload =
            serde_json::from_value(json!({"package": "git", "version": "2.1", "params": "/NoShell"})).expect("install");
        assert_eq!(p.version.as_deref(), Some("2.1"));

        let p: SoftwareUninstallPayload = serde_json::from_value(json!({"package": "git"})).expect("uninstall");
        assert_eq!(p.package, "git");

        let p: SoftwareUpgradePayload =
            serde_json::from_value(json!({"packages": ["git"], "all": false})).expect("upgrade");
        assert_eq!(p.packages, vec!["git".to_string()]);
        assert!(!p.all);
        // What the server's "Update all" sends: Go encodes the list it never filled as null.
        let p: SoftwareUpgradePayload =
            serde_json::from_value(json!({"packages": null, "all": true})).expect("upgrade all");
        assert!(p.all && p.packages.is_empty());
        // The same for the other lists and maps a Go server could leave unallocated; a wrong type stays an error.
        let p: ScriptPayload =
            serde_json::from_value(json!({"language": "cmd", "content": "ver", "variables": null, "fields": null}))
                .expect("script");
        assert!(p.variables.is_empty() && p.fields.is_empty());
        let p: AvEnablePayload = serde_json::from_value(json!({"features": null, "all": true})).expect("av enable");
        assert!(p.all && p.features.is_empty());
        let p: InventoryPayload = serde_json::from_value(json!({"sections": null})).expect("inventory");
        assert!(p.sections.is_empty());
        assert!(serde_json::from_value::<SoftwareUpgradePayload>(json!({"packages": "git"})).is_err());

        let p: PatchInstallPayload = serde_json::from_value(json!({
            "update_ids": ["0f8fad5b-d9cb-469f-a165-70867728950e"],
            "reboot": {"mode": "if_required", "delay_minutes": 5, "message": "Rebooting"}
        }))
        .expect("patch");
        assert_eq!(p.reboot.mode, RebootMode::IfRequired);
        assert_eq!(p.reboot.delay_minutes, 5);
        let p: PatchInstallPayload = serde_json::from_value(json!({"update_ids": []})).expect("patch defaults");
        assert_eq!(p.reboot.mode, RebootMode::None);
        assert_eq!(p.reboot.delay_minutes, 15);
        assert!(!p.windows_only);
        let p: PatchInstallPayload =
            serde_json::from_value(json!({"update_ids": [], "windows_only": true})).expect("windows only");
        assert!(p.windows_only);
        for (payload, windows_only) in [
            (json!({}), false),
            (json!({"chocolatey": {"community": true}}), false),
            (json!({"windows_only": true}), true),
        ] {
            let p: PatchScanPayload = serde_json::from_value(payload).expect("scan");
            assert_eq!(p.windows_only, windows_only);
        }

        let item = PatchInstallResultItem {
            update_id: "x".into(),
            result: "installed".into(),
            hresult: Some(0),
            code: None,
            reboot_required: true,
            ended_at: None,
            feature: false,
        };
        assert_eq!(
            serde_json::to_value(&item).expect("item"),
            json!({"update_id": "x", "result": "installed", "hresult": 0, "reboot_required": true})
        );
        let item = PatchInstallResultItem {
            result: "failed".into(),
            hresult: Some(-1047526943),
            code: Some("0xC19001E1".into()),
            reboot_required: false,
            ended_at: Some("2026-12-27T02:50:00Z".into()),
            feature: true,
            ..item
        };
        assert_eq!(
            serde_json::to_value(&item).expect("item"),
            json!({"update_id": "x", "result": "failed", "hresult": -1047526943, "code": "0xC19001E1",
                "reboot_required": false, "ended_at": "2026-12-27T02:50:00Z", "feature": true})
        );

        for (name, repair) in [
            ("reset_update_files", UpdateRepair::ResetUpdateFiles),
            ("repair_system_files", UpdateRepair::RepairSystemFiles),
            ("free_disk_space", UpdateRepair::FreeDiskSpace),
        ] {
            let p: UpdateRepairPayload = serde_json::from_value(json!({ "repair": name })).expect("repair");
            assert_eq!(p.repair, repair);
        }
        assert!(serde_json::from_value::<UpdateRepairPayload>(json!({ "repair": "format" })).is_err());

        let p: AvScanPayload =
            serde_json::from_value(json!({"scan_type": "custom", "path": "C:\\Users"})).expect("scan");
        assert_eq!(p.path.as_deref(), Some("C:\\Users"));

        let p: AvThreatActionPayload =
            serde_json::from_value(json!({"threat_key": "1:{g}", "action": "quarantine"})).expect("threat action");
        assert_eq!(p.action, "quarantine");

        let p: AvEnablePayload =
            serde_json::from_value(json!({"features": ["realtime_protection"]})).expect("av enable");
        assert_eq!((p.features.len(), p.all), (1, false));
        let p: AvEnablePayload = serde_json::from_value(json!({"all": true})).expect("av enable all");
        assert!(p.all && p.features.is_empty());

        let p: InventoryPayload = serde_json::from_value(json!({})).expect("inventory");
        assert!(p.sections.is_empty());

        let p: PowerPayload = serde_json::from_value(json!({})).expect("power defaults");
        assert_eq!((p.delay_seconds, p.force), (60, true));
        let p: PowerPayload =
            serde_json::from_value(json!({"delay_seconds": 5, "message": "bye", "force": false})).expect("power");
        assert_eq!((p.delay_seconds, p.message.as_str(), p.force), (5, "bye", false));

        let p: ProcessKillPayload = serde_json::from_value(json!({"pid": 1234})).expect("kill");
        assert_eq!(p.pid, 1234);
        assert!(serde_json::from_value::<ProcessKillPayload>(json!({"pid": -1})).is_err());

        let info = ProcessInfo {
            pid: 4,
            name: "System".into(),
            user: None,
            cpu_percent: 0.5,
            mem_bytes: 10,
        };
        assert_eq!(serde_json::to_value(&info).expect("info")["mem_bytes"], 10);
    }

    #[test]
    fn safe_mode_kinds_are_known_kinds() {
        for kind in SAFE_MODE_REFUSED_KINDS {
            assert!(JOB_KINDS.contains(kind), "{kind}");
        }
        assert_eq!(SAFE_MODE_REFUSED_KINDS.len(), 15);
        assert_eq!(JOB_KINDS.len(), 21);
        assert!(SAFE_MODE_REFUSED_KINDS.contains(&"library_fetch") && SAFE_MODE_REFUSED_KINDS.contains(&"update_repair"));
    }

    #[test]
    fn secret_types_keep_clone_serialization_and_redaction_with_wipe_on_drop() {
        let original = SessionPassword::new("hunter2");
        let copy = original.clone();
        drop(original);
        assert_eq!(
            copy.expose(),
            "hunter2",
            "a clone owns its own text, so dropping the original leaves it"
        );
        assert_eq!(serde_json::to_value(&copy).unwrap(), json!("hunter2"));
        assert_eq!(format!("{copy:?}"), "SessionPassword(***)");
        let back: SessionPassword = serde_json::from_value(json!("hunter2")).unwrap();
        assert_eq!(back, copy);

        let original = RecoveryPassword::new("111111-222222");
        let copy = original.clone();
        drop(original);
        assert_eq!(copy.expose(), "111111-222222");
        assert_eq!(serde_json::to_value(&copy).unwrap(), json!("111111-222222"));
        assert_eq!(format!("{copy:?}"), "RecoveryPassword(***)");
    }
}
