//! The effective policy document (protocol section 4).
//!
//! Every key is optional. Settings with a concrete default in the protocol use
//! that default. Two deliberate exceptions, both on the side of leaving the
//! machine alone:
//!
//! - `antivirus.manage` is `false` when absent, so a policy without an
//!   antivirus section never reconfigures Defender.
//! - The Defender settings the protocol lists as alternatives (for example
//!   `cloud_protection: "advanced | basic | disabled"`) have no stated default;
//!   when absent they are left as they are on the device.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_LOCKDOWN_MESSAGE: &str =
    "This computer has been isolated by IT because of a security issue. Contact support.";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyConfig {
    pub agent: AgentSettings,
    pub tray: TraySettings,
    pub antivirus: AntivirusPolicy,
    pub lockdown: LockdownPolicy,
    pub conditions: Vec<ConditionSpec>,
    pub remote: RemotePolicy,
    /// Desktop previews (section 13). A section that does not parse counts as absent: previews stay off, and the
    /// rest of the policy still applies.
    #[serde(deserialize_with = "crate::protocol::lenient")]
    pub desktop_preview: DesktopPreviewPolicy,
    /// The nightly disk space scan (section 11.4). A section that does not parse counts as absent.
    #[serde(deserialize_with = "crate::protocol::lenient")]
    pub disk_scan: DiskScanPolicy,
    /// How the agent runs Chocolatey (section 4.5). A section that does not parse counts as absent.
    #[serde(deserialize_with = "crate::protocol::lenient")]
    pub chocolatey: ChocolateyPolicy,
    /// Just-in-time admin (JIT admin): the module the agent installs and relays for (`docs/jit-admin.md` 4.1).
    /// Parsed strictly like `remote`: a section that does not parse refuses the whole policy, so a damaged
    /// document can never read as "turned off" and remove the module.
    pub jit: JitPolicy,
    /// The IT folder and the library files the device keeps (section 15.2). `None` when the section is absent (a
    /// server from before the file library): the agent then changes nothing it placed and makes no IT folder.
    /// Parsed strictly: a section that does not parse refuses the whole policy, so a damaged document can never
    /// read as "no files" and delete them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<LibraryPolicy>,
    /// Configurations (section 16.1). Read leniently: a section that cannot be read counts as absent and never
    /// refuses the rest of the policy; an item that breaks the rules is kept as a failed item.
    #[serde(default, deserialize_with = "crate::configs::lenient_section", skip_serializing)]
    pub configurations: crate::configs::Section,
}

/// Policy section `library` (section 15.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LibraryPolicy {
    /// The IT folder as the setting reads (`%ProgramData%\\ITKJ`); the agent expands and checks it (section 15.1).
    pub folder: String,
    /// The files the device's policies keep on it, each at its current version.
    pub files: Vec<crate::protocol::LibraryFileEntry>,
}

/// Desktop previews (section 13): a picture of the console session's screen every few minutes. Off unless the
/// policy turns it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopPreviewPolicy {
    pub enabled: bool,
    pub interval_minutes: u64,
    /// The tray tells the signed-in user that previews are taken.
    pub notify_user: bool,
}

impl Default for DesktopPreviewPolicy {
    fn default() -> Self {
        DesktopPreviewPolicy {
            enabled: false,
            interval_minutes: crate::preview::DEFAULT_INTERVAL_MINUTES,
            notify_user: false,
        }
    }
}

impl DesktopPreviewPolicy {
    /// Minutes between previews, clamped to 2 through 60.
    pub fn interval_minutes(&self) -> u64 {
        self.interval_minutes.clamp(
            crate::preview::MIN_INTERVAL_MINUTES,
            crate::preview::MAX_INTERVAL_MINUTES,
        )
    }
    pub fn interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.interval_minutes() * 60)
    }
}

/// The nightly disk space scan (section 11.4). Off unless the policy turns it on, as the server does by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskScanPolicy {
    pub enabled: bool,
    /// `HH:MM` on the device's clock.
    pub time: String,
}

impl Default for DiskScanPolicy {
    fn default() -> Self {
        DiskScanPolicy {
            enabled: false,
            time: "03:00".into(),
        }
    }
}

impl DiskScanPolicy {
    /// The time in minutes after midnight; three in the morning when it is not a time.
    pub fn minutes(&self) -> u32 {
        let part = |s: &str, end: u32| {
            let digits = s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit());
            s.parse().ok().filter(|n: &u32| digits && *n < end)
        };
        let time = self.time.split_once(':').and_then(|(h, m)| Some(part(h, 24)? * 60 + part(m, 60)?));
        time.unwrap_or(3 * 60)
    }
}

/// How the agent runs Chocolatey (section 4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ChocolateyPolicy {
    /// The HTTP proxy Chocolatey uses. `None`: whatever the device itself is set to.
    pub proxy: Option<ChocolateyProxy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChocolateyProxy {
    /// A host name or an IP address.
    pub address: String,
    pub port: u16,
}

impl ChocolateyProxy {
    /// `http://<address>:<port>`; `None` when they are not a host and a port alone.
    pub fn url(&self) -> Option<String> {
        if self.port == 0 || !crate::validate::is_valid_host(&self.address) {
            return None;
        }
        Some(match self.address.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("http://[{ip}]:{}", self.port),
            Err(_) => format!("http://{}:{}", self.address, self.port),
        })
    }
}

impl PolicyConfig {
    /// Parses a policy `config` value. An empty or null config is the default policy.
    ///
    /// A `null` anywhere counts as absent (the setting takes its default; a `null` in a list is left out). The
    /// server copies the `agent`, `antivirus`, and `lockdown` sections through untyped, and a policy layer or
    /// device override that sets a key to `null` replaces the inherited value with `null`. A value of the wrong
    /// type is still an error: the whole policy is refused, and the agent keeps the one it had. So is a policy that
    /// crashes the code that reads it.
    pub fn from_value(v: &Value) -> Result<PolicyConfig, serde_json::Error> {
        if v.is_null() {
            return Ok(PolicyConfig::default());
        }
        let mut v = v.clone();
        drop_nulls(&mut v);
        crash_is_an_error(|| {
            #[cfg(test)]
            assert!(v.get("crash_for_test").is_none(), "a crash for a test");
            serde_json::from_value(v)
        })
    }
}

/// Runs code that reads a policy, and turns a panic in it into an error. Without this a policy with such a value would
/// end the connection each time the server sends it, and the server could not be told why.
fn crash_is_an_error<T>(read: impl FnOnce() -> Result<T, serde_json::Error>) -> Result<T, serde_json::Error> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).unwrap_or_else(|_| {
        Err(serde::de::Error::custom(
            "the agent crashed while it read the policy (its log says where)",
        ))
    })
}

/// Removes object members and list items that are `null`, at every depth.
fn drop_nulls(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.retain(|_, item| !item.is_null());
            map.values_mut().for_each(drop_nulls);
        }
        Value::Array(items) => {
            items.retain(|item| !item.is_null());
            items.iter_mut().for_each(drop_nulls);
        }
        _ => {}
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentSettings {
    pub heartbeat_seconds: u64,
    pub inventory_minutes: u64,
    pub threat_poll_seconds: u64,
    /// Send BitLocker recovery passwords to the server for safekeeping.
    pub escrow_recovery_keys: bool,
}

impl Default for AgentSettings {
    fn default() -> Self {
        AgentSettings {
            heartbeat_seconds: 60,
            inventory_minutes: 60,
            threat_poll_seconds: 60,
            escrow_recovery_keys: true,
        }
    }
}

impl AgentSettings {
    /// Heartbeat interval, clamped to 10 seconds through 1 hour.
    pub fn heartbeat(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.heartbeat_seconds.clamp(10, 3600))
    }
    /// Inventory interval, clamped to 5 minutes through 7 days.
    pub fn inventory(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.inventory_minutes.clamp(5, 7 * 24 * 60) * 60)
    }
    /// Threat polling interval, clamped to 15 seconds through 1 hour.
    pub fn threat_poll(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.threat_poll_seconds.clamp(15, 3600))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TraySettings {
    pub enabled: bool,
    pub help_request: bool,
    pub company_name: String,
    pub support_phone: String,
    pub support_email: String,
}

impl Default for TraySettings {
    fn default() -> Self {
        TraySettings {
            enabled: true,
            help_request: true,
            company_name: "Kajigger MSP".to_string(),
            support_phone: String::new(),
            support_email: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockdownPolicy {
    /// IP addresses, CIDR ranges, and host names that stay reachable.
    pub allow: Vec<String>,
    pub allow_dns: bool,
    pub allow_dhcp: bool,
    pub message: String,
}

impl Default for LockdownPolicy {
    fn default() -> Self {
        LockdownPolicy {
            allow: Vec::new(),
            allow_dns: true,
            allow_dhcp: true,
            message: DEFAULT_LOCKDOWN_MESSAGE.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntivirusPolicy {
    pub manage: bool,
    pub realtime_protection: bool,
    pub behavior_monitoring: bool,
    /// `advanced`, `basic`, or `disabled`; absent leaves the device setting alone.
    pub cloud_protection: Option<String>,
    /// `safe`, `all`, `never`, or `prompt`.
    pub sample_submission: Option<String>,
    /// `enabled`, `audit`, or `disabled`.
    pub pua_protection: Option<String>,
    pub network_protection: Option<String>,
    pub controlled_folder_access: Option<String>,
    pub scan_archives: bool,
    pub scan_removable_drives: bool,
    pub scan_network_files: bool,
    pub scan_email: bool,
    pub quick_scan: QuickScan,
    pub full_scan: FullScan,
    pub signature_update_hours: u32,
    pub cpu_load_percent: u32,
    pub exclusions: Exclusions,
    pub threat_actions: ThreatActions,
    /// Attack surface reduction rules: rule GUID to `block`, `audit`, `warn`,
    /// or `off`. Only listed rules are managed; all others are left alone.
    pub asr_rules: BTreeMap<String, String>,
    /// While the policy puts the rule "Block executable files from running
    /// unless they meet a prevalence, age, or trusted list criterion" on
    /// `block` or `warn`, exempt the agent's and ITKJ Remote's own folders
    /// from that one rule. Defender judges by cloud reputation, so it blocks
    /// every new agent build and module however they are signed.
    pub asr_allow_own_programs: bool,
    pub on_threat: OnThreat,
}

impl Default for AntivirusPolicy {
    fn default() -> Self {
        AntivirusPolicy {
            manage: false,
            realtime_protection: true,
            behavior_monitoring: true,
            cloud_protection: None,
            sample_submission: None,
            pua_protection: None,
            network_protection: None,
            controlled_folder_access: None,
            scan_archives: true,
            scan_removable_drives: false,
            scan_network_files: false,
            scan_email: false,
            quick_scan: QuickScan::default(),
            full_scan: FullScan::default(),
            signature_update_hours: 4,
            cpu_load_percent: 50,
            exclusions: Exclusions::default(),
            threat_actions: ThreatActions::default(),
            asr_rules: BTreeMap::new(),
            asr_allow_own_programs: true,
            on_threat: OnThreat::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuickScan {
    pub enabled: bool,
    /// `HH:MM`, local time.
    pub time: String,
}

impl Default for QuickScan {
    fn default() -> Self {
        QuickScan {
            enabled: true,
            time: "12:00".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FullScan {
    pub enabled: bool,
    /// Lowercase English weekday name.
    pub day: String,
    pub time: String,
}

impl Default for FullScan {
    fn default() -> Self {
        FullScan {
            enabled: true,
            day: "sunday".to_string(),
            time: "02:00".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Exclusions {
    pub paths: Vec<String>,
    pub extensions: Vec<String>,
    pub processes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreatActions {
    pub low: String,
    pub moderate: String,
    pub high: String,
    pub severe: String,
}

impl Default for ThreatActions {
    fn default() -> Self {
        ThreatActions {
            low: "quarantine".to_string(),
            moderate: "quarantine".to_string(),
            high: "quarantine".to_string(),
            severe: "remove".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnThreatLockdown {
    #[default]
    Never,
    Severe,
    High,
    Any,
}

impl OnThreatLockdown {
    /// Whether a threat of the given severity (`low`, `moderate`, `high`,
    /// `severe`, `unknown`) triggers self-isolation.
    pub fn matches(self, severity: &str) -> bool {
        match self {
            OnThreatLockdown::Never => false,
            OnThreatLockdown::Severe => severity == "severe",
            OnThreatLockdown::High => severity == "severe" || severity == "high",
            OnThreatLockdown::Any => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OnThreat {
    pub lockdown: OnThreatLockdown,
}

/// Who lets a technician in (section 9.1). The server resolves this to a mode for each session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAccess {
    /// A technician connects without anyone at the device.
    Unattended,
    /// The signed-in user must accept.
    Prompt,
    /// Prompt when someone is signed in, unattended otherwise. Also used for
    /// values this agent does not know, as the server does.
    #[default]
    #[serde(other)]
    PromptIfSignedIn,
}

/// Where the module registers and reports (filled in by the server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RemoteServer {
    /// `host[:port]` of the rendezvous server.
    pub rendezvous: String,
    /// `host[:port]` of the relay server.
    pub relay: String,
    /// The rendezvous server's public key (base64).
    pub key: String,
    /// URL the module sends its connection reports to.
    pub api: String,
    /// The public key (standard base64 of the 32-byte Ed25519 key) the
    /// module checks each session token with, which the rendezvous server
    /// forwards with every connection request. Empty when the rendezvous
    /// server does not forward tokens: the module's key is then cleared, since
    /// a module with a key refuses every request without a valid token.
    pub token_key: String,
}

/// The module build the device should have (filled in by the server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RemotePackage {
    pub version: String,
    pub sha256: String,
    /// Download location on the agent's own server.
    pub url: String,
    /// The package carries a signature that must match a publisher (protocol section 10).
    pub signed: bool,
    /// Set by the server when a newer module was published and withdrawn, so
    /// this older one is meant. Without it the agent does not replace an
    /// installed module with an older one.
    pub allow_downgrade: bool,
}

/// ITKJ Remote (section 9.1). An absent section, or an absent `enabled`,
/// means remote access is off and a module the agent installed is removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemotePolicy {
    pub enabled: bool,
    pub access: RemoteAccess,
    pub clipboard: bool,
    pub file_transfer: bool,
    pub audio: bool,
    pub server: RemoteServer,
    pub package: RemotePackage,
}

impl Default for RemotePolicy {
    fn default() -> Self {
        RemotePolicy {
            enabled: false,
            access: RemoteAccess::PromptIfSignedIn,
            clipboard: true,
            file_transfer: true,
            audio: true,
            server: RemoteServer::default(),
            package: RemotePackage::default(),
        }
    }
}

/// One program of the JIT module build (filled in by the server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JitComponent {
    /// Download location on the agent's own server.
    pub url: String,
    pub sha256: String,
    /// The file carries a signature that must match a publisher (protocol section 10).
    pub signed: bool,
}

/// The JIT module build the device should have: the programs of one version (filled in by the server). Builds from
/// module version 0.1.26 have four programs; earlier ones have three and no `jit_elevprov`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JitPackage {
    pub version: String,
    /// Set by the server when a newer build was published and withdrawn, so this older one is meant.
    pub allow_downgrade: bool,
    pub jit_broker: JitComponent,
    pub jit_ui: JitComponent,
    pub jit_credprov: JitComponent,
    /// The elevation provider (protocol section 14.5); absent from builds before it existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jit_elevprov: Option<JitComponent>,
}

/// Just-in-time admin (`docs/jit-admin.md` 4.1). An absent section, or an absent `enabled`, means the module is
/// off and the agent removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JitPolicy {
    pub enabled: bool,
    /// QR technician sign-in: the module registers its Credential Provider only when this is on.
    pub qr_login: bool,
    /// The native route ("Request access from IT" in the Windows elevation prompt, protocol section 14.5): the
    /// module registers its elevation provider only when this is on and the broker finds the route certified.
    pub native_uac: bool,
    pub package: JitPackage,
}

/// One agent-evaluated condition (section 4.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionSpec {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub params: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_crash_while_reading_is_an_error() {
        assert_eq!(crash_is_an_error(|| Ok(5)).expect("read"), 5);
        let text = "Menü";
        let crashed = crash_is_an_error(|| Ok(text[..4].to_string())).expect_err("an error, not a crash");
        assert!(crashed.to_string().contains("crashed while it read the policy"), "{crashed}");
        let policy = PolicyConfig::from_value(&json!({ "crash_for_test": true })).expect_err("an error, not a crash");
        assert!(policy.to_string().contains("crashed while it read the policy"), "{policy}");
    }

    #[test]
    fn empty_policy_uses_defaults() {
        let p = PolicyConfig::from_value(&json!({})).expect("parse");
        assert_eq!(p.agent.heartbeat_seconds, 60);
        assert_eq!(p.agent.inventory_minutes, 60);
        assert_eq!(p.agent.threat_poll_seconds, 60);
        assert!(
            p.agent.escrow_recovery_keys,
            "recovery keys are kept in escrow unless the policy says no"
        );
        assert!(p.tray.enabled && p.tray.help_request);
        assert_eq!(p.tray.company_name, "Kajigger MSP");
        assert!(p.lockdown.allow.is_empty());
        assert!(p.lockdown.allow_dns && p.lockdown.allow_dhcp);
        assert_eq!(p.lockdown.message, DEFAULT_LOCKDOWN_MESSAGE);
        assert!(
            !p.antivirus.manage,
            "an absent antivirus section must not manage Defender"
        );
        assert_eq!(p.antivirus.on_threat.lockdown, OnThreatLockdown::Never);
        assert!(p.conditions.is_empty());
        assert!(
            !p.remote.enabled,
            "an absent remote section must not enable remote access"
        );
        assert_eq!(p.remote.access, RemoteAccess::PromptIfSignedIn);
        assert!(p.remote.clipboard && p.remote.file_transfer && p.remote.audio);
        assert_eq!(p.remote.server, RemoteServer::default());
        assert!(p.remote.package.version.is_empty() && p.remote.package.url.is_empty());
        assert_eq!(PolicyConfig::from_value(&Value::Null).expect("null"), p);
    }

    #[test]
    fn full_policy_parses() {
        let p = PolicyConfig::from_value(&json!({
            "agent": { "heartbeat_seconds": 30, "inventory_minutes": 120, "threat_poll_seconds": 20 },
            "tray": { "enabled": true, "help_request": false, "company_name": "Blue IT", "support_phone": "555", "support_email": "a@b.c" },
            "antivirus": {
                "manage": true, "realtime_protection": true, "behavior_monitoring": true, "cloud_protection": "advanced",
                "sample_submission": "safe", "pua_protection": "enabled", "network_protection": "audit",
                "controlled_folder_access": "disabled", "scan_archives": true, "scan_removable_drives": false,
                "scan_network_files": false, "scan_email": false,
                "quick_scan": { "enabled": true, "time": "12:00" },
                "full_scan": { "enabled": true, "day": "sunday", "time": "02:00" },
                "signature_update_hours": 4, "cpu_load_percent": 50,
                "exclusions": { "paths": ["C:\\Data"], "extensions": [".tmp"], "processes": ["sqlservr.exe"] },
                "threat_actions": { "low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "remove" },
                "asr_rules": { "56a863a9-875e-4185-98a7-b882c64b5ce5": "block", "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "audit" },
                "on_threat": { "lockdown": "high" }
            },
            "lockdown": { "allow": ["203.0.113.10", "10.0.0.0/8", "dc01.corp.local"], "allow_dns": true, "allow_dhcp": false, "message": "Isolated" },
            "conditions": [
                { "id": "c1a2", "type": "service", "params": { "name": "Spooler", "state": "stopped", "duration_minutes": 2 } },
                { "id": "e5c6", "type": "event_log", "params": { "log": "System", "source": "disk", "event_ids": [7, 11], "count": 3, "window_minutes": 60 } }
            ],
            "remote": {
                "enabled": true, "access": "unattended", "clipboard": true, "file_transfer": false, "audio": true,
                "server": { "rendezvous": "rmm.example.com:21116", "relay": "rmm.example.com:21117", "key": "S2V5PQ==",
                            "api": "https://rmm.example.com/remote/v1" },
                "package": { "version": "1.5.3-itkj.1", "sha256": "ab", "url": "/agent/v1/download/remote?os=windows&arch=x86_64" }
            },
            "patching": { "window": "ignored by the agent" }
        }))
        .expect("parse");
        assert!(p.remote.enabled);
        assert_eq!(p.remote.access, RemoteAccess::Unattended);
        assert!(p.remote.clipboard && !p.remote.file_transfer && p.remote.audio);
        assert_eq!(p.remote.server.rendezvous, "rmm.example.com:21116");
        assert_eq!(p.remote.server.relay, "rmm.example.com:21117");
        assert_eq!(p.remote.server.key, "S2V5PQ==");
        assert_eq!(p.remote.server.api, "https://rmm.example.com/remote/v1");
        assert_eq!(p.remote.package.version, "1.5.3-itkj.1");
        assert!(p.remote.package.url.starts_with("/agent/v1/download/remote"));
        assert!(
            !p.remote.package.signed,
            "a package is not signed unless the server says so"
        );
        let signed = PolicyConfig::from_value(&json!({"remote": {"package": {"version": "1", "signed": true}}}))
            .expect("signed package");
        assert!(signed.remote.package.signed);
        assert_eq!(p.agent.heartbeat_seconds, 30);
        assert!(!p.tray.help_request);
        assert!(p.antivirus.manage);
        assert_eq!(p.antivirus.cloud_protection.as_deref(), Some("advanced"));
        assert_eq!(p.antivirus.exclusions.paths, vec!["C:\\Data".to_string()]);
        assert_eq!(p.antivirus.on_threat.lockdown, OnThreatLockdown::High);
        assert_eq!(p.antivirus.asr_rules.len(), 2);
        assert_eq!(
            p.antivirus
                .asr_rules
                .get("d4f940ab-401b-4efc-aadc-ad5f3c50688a")
                .map(String::as_str),
            Some("audit")
        );
        assert_eq!(p.lockdown.allow.len(), 3);
        assert!(!p.lockdown.allow_dhcp);
        assert_eq!(p.conditions.len(), 2);
        assert_eq!(p.conditions[0].kind, "service");
        assert_eq!(p.conditions[1].params["count"], 3);

        // The document round-trips.
        let again = PolicyConfig::from_value(&serde_json::to_value(&p).expect("to value")).expect("again");
        assert_eq!(again, p);
    }

    #[test]
    fn remote_section_defaults_mean_not_enabled() {
        // Keys the server did not send: remote access stays off and nothing is configured.
        let p = PolicyConfig::from_value(&json!({"remote": {}})).expect("empty section");
        assert_eq!(p.remote, RemotePolicy::default());
        assert!(!p.remote.enabled);

        // What the server sends while the instance is not ready: off, with the servers filled in.
        let p = PolicyConfig::from_value(&json!({"remote": {
            "enabled": false, "access": "prompt", "clipboard": false, "file_transfer": false, "audio": false,
            "server": {"rendezvous": "rmm.example.com:21116"}
        }}))
        .expect("disabled");
        assert!(!p.remote.enabled);
        assert_eq!(p.remote.access, RemoteAccess::Prompt);
        assert!(!p.remote.clipboard && !p.remote.file_transfer && !p.remote.audio);
        assert_eq!(p.remote.server.rendezvous, "rmm.example.com:21116");
        assert!(p.remote.server.key.is_empty());
        assert!(p.remote.package.sha256.is_empty());

        for (access, text) in [
            (RemoteAccess::Unattended, "unattended"),
            (RemoteAccess::Prompt, "prompt"),
            (RemoteAccess::PromptIfSignedIn, "prompt_if_signed_in"),
        ] {
            assert_eq!(serde_json::to_value(access).expect("access"), json!(text));
        }
        // An access value from a newer server falls back the way the server's own default does.
        let p = PolicyConfig::from_value(&json!({"remote": {"enabled": true, "access": "scheduled"}})).expect("odd");
        assert_eq!(p.remote.access, RemoteAccess::PromptIfSignedIn);
        assert!(PolicyConfig::from_value(&json!({"remote": {"enabled": "yes"}})).is_err());
    }

    #[test]
    fn wrong_types_are_rejected() {
        assert!(PolicyConfig::from_value(&json!({"agent": {"heartbeat_seconds": "soon"}})).is_err());
        assert!(PolicyConfig::from_value(&json!({"antivirus": {"on_threat": {"lockdown": "sometimes"}}})).is_err());
    }

    #[test]
    fn null_means_absent() {
        // What a Go server sends when an override sets a key to null, or a list was never allocated. Refusing the
        // whole policy would leave the device on its previous one (previews on, remote access on) unnoticed.
        let p = PolicyConfig::from_value(&json!({
            "agent": { "heartbeat_seconds": null, "escrow_recovery_keys": null },
            "tray": { "company_name": null, "enabled": null },
            "lockdown": { "allow": null, "allow_dns": null, "message": null },
            "antivirus": { "manage": null, "exclusions": { "paths": null, "processes": ["a.exe", null] },
                           "on_threat": { "lockdown": null } },
            "conditions": [ null, { "id": "c1", "type": "service", "params": null } ],
            "remote": { "enabled": false, "server": null, "package": null },
            "desktop_preview": null
        }))
        .expect("nulls are absent");
        let defaults = PolicyConfig::default();
        assert_eq!(p.agent, defaults.agent);
        assert_eq!(p.tray, defaults.tray);
        assert_eq!(p.lockdown, defaults.lockdown);
        assert!(!p.antivirus.manage);
        assert!(p.antivirus.exclusions.paths.is_empty());
        assert_eq!(p.antivirus.exclusions.processes, vec!["a.exe".to_string()]);
        assert_eq!(p.antivirus.on_threat.lockdown, OnThreatLockdown::Never);
        assert_eq!(p.conditions.len(), 1);
        assert!(p.conditions[0].params.is_null());
        assert!(!p.remote.enabled && !p.desktop_preview.enabled);
        // A wrong type is still refused as a whole.
        assert!(PolicyConfig::from_value(&json!({"lockdown": {"allow": "10.0.0.0/8"}})).is_err());
    }

    #[test]
    fn intervals_are_clamped() {
        let a = AgentSettings {
            heartbeat_seconds: 0,
            inventory_minutes: 0,
            threat_poll_seconds: 1,
            ..AgentSettings::default()
        };
        assert_eq!(a.heartbeat().as_secs(), 10);
        assert_eq!(a.inventory().as_secs(), 300);
        assert_eq!(a.threat_poll().as_secs(), 15);
        let a = AgentSettings {
            heartbeat_seconds: 999_999,
            inventory_minutes: 999_999,
            threat_poll_seconds: 999_999,
            ..AgentSettings::default()
        };
        assert_eq!(a.heartbeat().as_secs(), 3600);
        assert_eq!(a.threat_poll().as_secs(), 3600);
    }

    #[test]
    fn desktop_previews_are_off_unless_turned_on() {
        let p = PolicyConfig::from_value(&json!({})).expect("empty");
        assert_eq!(p.desktop_preview, DesktopPreviewPolicy::default());
        assert!(!p.desktop_preview.enabled && !p.desktop_preview.notify_user);
        assert_eq!(p.desktop_preview.interval_minutes(), 5);

        let p = PolicyConfig::from_value(
            &json!({"desktop_preview": {"enabled": true, "interval_minutes": 10, "notify_user": true}}),
        )
        .expect("on");
        assert!(p.desktop_preview.enabled && p.desktop_preview.notify_user);
        assert_eq!(p.desktop_preview.interval().as_secs(), 600);

        // Out of range: clamped.
        for (asked, used) in [(0, 2), (1, 2), (2, 2), (60, 60), (1000, 60)] {
            let d = DesktopPreviewPolicy {
                enabled: true,
                interval_minutes: asked,
                notify_user: false,
            };
            assert_eq!(d.interval_minutes(), used, "{asked}");
        }

        // A section that does not parse leaves previews off and the rest of the policy intact.
        let p = PolicyConfig::from_value(
            &json!({"desktop_preview": {"enabled": "yes"}, "agent": {"heartbeat_seconds": 30}}),
        )
        .expect("rest of the policy");
        assert!(!p.desktop_preview.enabled);
        assert_eq!(p.agent.heartbeat_seconds, 30);
        let p = PolicyConfig::from_value(&json!({"desktop_preview": {"enabled": true, "interval_minutes": 2.5}}))
            .expect("odd");
        assert!(!p.desktop_preview.enabled);
        let p = PolicyConfig::from_value(&json!({"desktop_preview": null})).expect("null");
        assert!(!p.desktop_preview.enabled);
    }

    #[test]
    fn nightly_disk_scans_are_off_unless_turned_on() {
        let p = PolicyConfig::from_value(&json!({})).expect("empty");
        assert!(!p.disk_scan.enabled);
        assert_eq!(p.disk_scan.minutes(), 180);
        let p = PolicyConfig::from_value(&json!({"disk_scan": {"enabled": true, "time": "23:45"}})).expect("on");
        assert!(p.disk_scan.enabled);
        assert_eq!(p.disk_scan.minutes(), 23 * 60 + 45);
        for odd in ["", "4", "24:00", "12:60", "+4:00", "04:00:00", "4:00", "noon"] {
            let scan = DiskScanPolicy { enabled: true, time: odd.into() };
            assert_eq!(scan.minutes(), 180, "{odd}");
        }
        // A section that does not parse leaves the scans off and the rest of the policy intact.
        let p = PolicyConfig::from_value(&json!({"disk_scan": {"enabled": 1}, "agent": {"heartbeat_seconds": 30}}))
            .expect("rest of the policy");
        assert!(!p.disk_scan.enabled);
        assert_eq!(p.agent.heartbeat_seconds, 30);
    }

    #[test]
    fn the_chocolatey_proxy_is_an_address_and_a_port() {
        let p = PolicyConfig::from_value(&json!({})).expect("empty");
        assert_eq!(p.chocolatey.proxy, None);
        let url = |address: &str, port: u16| {
            let address = address.to_string();
            ChocolateyProxy { address, port }.url()
        };
        assert_eq!(url("proxy.example.com", 8080).as_deref(), Some("http://proxy.example.com:8080"));
        assert_eq!(url("10.0.0.5", 3128).as_deref(), Some("http://10.0.0.5:3128"));
        assert_eq!(url("fd00::5", 3128).as_deref(), Some("http://[fd00::5]:3128"));
        assert_eq!(url("proxy.example.com", 0), None);
        assert_eq!(url("proxy.example.com --force", 8080), None);
        // A section that does not parse sets no proxy and leaves the rest of the policy intact.
        for odd in [
            json!({"proxy": {"address": "proxy", "port": 70000}}),
            json!({"proxy": {"address": "proxy"}}),
            json!({"proxy": "proxy:8080"}),
            json!([]),
            json!(null),
        ] {
            let p = PolicyConfig::from_value(&json!({"chocolatey": odd, "agent": {"heartbeat_seconds": 30}}))
                .expect("rest of the policy");
            assert_eq!(p.chocolatey.proxy, None);
            assert_eq!(p.agent.heartbeat_seconds, 30);
        }
    }

    #[test]
    fn jit_section_parses_and_defaults_to_off() {
        let p = PolicyConfig::from_value(&json!({})).expect("empty");
        assert_eq!(p.jit, JitPolicy::default());
        assert!(!p.jit.enabled && !p.jit.qr_login);

        let p = PolicyConfig::from_value(&json!({"jit": {
            "enabled": true, "qr_login": true,
            "package": {"version": "0.1.22",
                "jit_broker": {"url": "/agent/v1/download/jit_broker?os=windows&arch=x86_64&version=0.1.22",
                               "sha256": "ab", "signed": true},
                "jit_ui": {"url": "/u", "sha256": "cd"},
                "jit_credprov": {"url": "/c", "sha256": "ef", "signed": true}}
        }}))
        .expect("full");
        assert!(p.jit.enabled && p.jit.qr_login && !p.jit.native_uac);
        assert_eq!(p.jit.package.version, "0.1.22");
        assert!(p.jit.package.jit_broker.signed && !p.jit.package.jit_ui.signed);
        assert_eq!(p.jit.package.jit_credprov.sha256, "ef");
        assert!(!p.jit.package.allow_downgrade);
        // A build before the elevation provider has no fourth program, and saving it adds none.
        assert_eq!(p.jit.package.jit_elevprov, None);
        let saved = serde_json::to_value(&p.jit.package).expect("package");
        assert!(saved.get("jit_elevprov").is_none(), "{saved}");

        // Contract 2: the native route switch and the elevation provider.
        let p = PolicyConfig::from_value(&json!({"jit": {
            "enabled": true, "native_uac": true,
            "package": {"version": "0.1.26",
                "jit_broker": {"url": "/b", "sha256": "ab"}, "jit_ui": {"url": "/u", "sha256": "cd"},
                "jit_credprov": {"url": "/c", "sha256": "ef"},
                "jit_elevprov": {"url": "/e", "sha256": "01", "signed": true}}
        }}))
        .expect("contract 2");
        assert!(p.jit.native_uac && !p.jit.qr_login);
        let elevprov = p.jit.package.jit_elevprov.expect("the fourth program");
        assert!(elevprov.signed && elevprov.sha256 == "01" && elevprov.url == "/e");
        assert!(PolicyConfig::from_value(&json!({"jit": {"native_uac": 1}})).is_err());

        // A damaged section refuses the whole policy: it must never read as "turned off".
        assert!(PolicyConfig::from_value(&json!({"jit": {"enabled": "yes"}})).is_err());
        assert!(PolicyConfig::from_value(&json!({"jit": "on"})).is_err());
        // null counts as absent.
        let p = PolicyConfig::from_value(&json!({"jit": {"enabled": true, "package": null}})).expect("null package");
        assert!(p.jit.enabled && p.jit.package.version.is_empty());
    }

    #[test]
    fn library_section_is_absent_unless_sent_and_strict() {
        let p = PolicyConfig::from_value(&json!({})).expect("empty");
        assert_eq!(
            p.library, None,
            "an older server sends no section: nothing placed is touched"
        );
        let p = PolicyConfig::from_value(&json!({"library": null})).expect("null");
        assert_eq!(p.library, None);

        let p = PolicyConfig::from_value(&json!({"library": {
            "folder": "%ProgramData%\\ITKJ",
            "files": [
                { "file_id": 12, "version_id": 40, "name": "setup.exe", "sha256": "ab", "size": 734003200,
                  "hidden": false, "unpack": "none" },
                null,
                { "file_id": 14, "version_id": 44, "name": "Scanner", "sha256": "cd", "size": 5242880,
                  "hidden": true, "unpack": "folder", "path": "%ProgramFiles%\\Acme Scanner" }
            ]
        }}))
        .expect("library");
        let library = p.library.expect("section");
        assert_eq!(library.folder, "%ProgramData%\\ITKJ");
        assert_eq!(library.files.len(), 2);
        assert!(library.files[1].hidden && library.files[1].unpack == "folder");
        // `files: []` keeps nothing by policy, which is not the same as no section.
        let p = PolicyConfig::from_value(&json!({"library": {"folder": "C:\\IT", "files": []}})).expect("none kept");
        assert!(p.library.is_some_and(|l| l.files.is_empty()));

        // A damaged section refuses the whole policy: it must never read as "no files" and delete them.
        assert!(PolicyConfig::from_value(&json!({"library": "on"})).is_err());
        assert!(PolicyConfig::from_value(&json!({"library": {"files": "all"}})).is_err());
        assert!(PolicyConfig::from_value(&json!({"library": {"files": [{"file_id": 1}]}})).is_err());
        assert!(PolicyConfig::from_value(
            &json!({"library": {"files": [{"file_id": 1, "version_id": 2, "name": "a", "sha256": "", "size": -1}]}})
        )
        .is_err());
        // The document round-trips.
        let p = PolicyConfig::from_value(&json!({"library": {"folder": "C:\\IT", "files": []}})).expect("again");
        let again = PolicyConfig::from_value(&serde_json::to_value(&p).expect("to value")).expect("parse");
        assert_eq!(again, p);
    }

    #[test]
    fn on_threat_matching() {
        use OnThreatLockdown::*;
        assert!(!Never.matches("severe"));
        assert!(Severe.matches("severe") && !Severe.matches("high"));
        assert!(High.matches("severe") && High.matches("high") && !High.matches("moderate"));
        assert!(Any.matches("low") && Any.matches("unknown"));
    }
}
