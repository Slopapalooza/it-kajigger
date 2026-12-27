//! Persistent agent state: enrollment (`agent.json`), the last policy
//! (`policy.json`), and small bookkeeping facts (`state.json`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use kajigger_common::files::write_json_atomic;
use kajigger_common::paths::Paths;
use kajigger_common::policy::PolicyConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform;

/// A value that must never be logged or printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        kajigger_common::secret::wipe_string(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// The server's base URL, for example `https://rmm.example.com`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    url: reqwest::Url,
}

impl ServerUrl {
    pub fn parse(input: &str) -> Result<ServerUrl> {
        let trimmed = input.trim().trim_end_matches('/');
        let url = reqwest::Url::parse(trimmed).with_context(|| "the server URL is not valid".to_string())?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("the server URL must start with http:// or https://");
        }
        if url.host_str().is_none_or(str::is_empty) {
            bail!("the server URL has no host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("the server URL must not contain credentials");
        }
        if url.query().is_some() || url.fragment().is_some() {
            bail!("the server URL must not contain a query or fragment");
        }
        Ok(ServerUrl { url })
    }

    pub fn as_str(&self) -> &str {
        self.url.as_str().trim_end_matches('/')
    }

    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }

    pub fn port(&self) -> u16 {
        self.url.port_or_known_default().unwrap_or(443)
    }

    pub fn is_tls(&self) -> bool {
        self.url.scheme() == "https"
    }

    /// The URL is only scheme, host and port, with no path (what the server sends when its address changes).
    pub fn is_origin(&self) -> bool {
        self.url.path() == "/" || self.url.path().is_empty()
    }

    /// The server is this computer (`localhost`, `127.0.0.1`, `::1`): plain
    /// http never leaves the machine.
    pub fn is_loopback(&self) -> bool {
        let host = self.host().trim_start_matches('[').trim_end_matches(']');
        host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Why `install` refuses this server without `--allow-http`, or `None`.
    pub fn plain_http_refusal(&self, allow_http: bool) -> Option<String> {
        if self.is_tls() || self.is_loopback() || allow_http {
            return None;
        }
        Some(format!(
            "{} uses plain http: anyone on the network path between this device and the server could read and change \
             what the agent receives, including the jobs it runs as SYSTEM. Use an https:// address, or add --allow-http \
             to install against it anyway (for a test setup)",
            self.as_str()
        ))
    }

    /// `{server}/agent/v1{path}`.
    pub fn agent_endpoint(&self, path: &str) -> String {
        format!("{}/agent/v1{}", self.as_str(), path)
    }

    /// The WebSocket URL of the session endpoint (`ws://` or `wss://`).
    pub fn websocket(&self) -> String {
        let http = self.agent_endpoint("/ws");
        match http.strip_prefix("https://") {
            Some(rest) => format!("wss://{rest}"),
            None => format!("ws://{}", http.trim_start_matches("http://")),
        }
    }

    /// Resolves a URL sent by the server (usually a path such as
    /// `/agent/v1/download/agent?...`). Absolute URLs are only accepted when
    /// they point at this same server.
    pub fn resolve_same_origin(&self, reference: &str) -> Result<reqwest::Url> {
        let joined = self.url.join(reference).context("the URL is not valid")?;
        let same = joined.scheme() == self.url.scheme()
            && joined.host_str() == self.url.host_str()
            && joined.port_or_known_default() == self.url.port_or_known_default();
        if !same {
            bail!("the URL points at a different server");
        }
        Ok(joined)
    }
}

/// Enrollment state.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub server: ServerUrl,
    pub device_id: Option<i64>,
    pub device_key: Option<Secret>,
    /// The deployment ID of the device's client or folder (section 1), kept so the agent can enroll again if the
    /// server stops knowing its key. Not a secret. Used before `enrollment_token`, which the agent drops once the
    /// server sends a deployment ID.
    pub deploy_id: Option<String>,
    /// An enrollment token, from installations made before deployment IDs; used like `deploy_id`.
    pub enrollment_token: Option<Secret>,
    /// The key was never approved: it belongs to a computer that waits for a technician. The first approved `welcome`
    /// clears it.
    pub key_unconfirmed: bool,
    /// The keys this device had before `device_key`, newest first: the proof that it is the device the server knows
    /// (section 1.1). Only keys that were approved, at most [`MAX_EARLIER_KEYS`].
    pub earlier_keys: Vec<Secret>,
    /// The address the agent used before it moved to `server` (section 2.5), until a session there is welcomed.
    /// The agent goes back to it when the new address does not work.
    pub previous_server: Option<ServerUrl>,
}

#[derive(Serialize, Deserialize, Default)]
struct StoredConfig {
    server_url: String,
    #[serde(default)]
    device_id: Option<i64>,
    /// DPAPI (machine scope) ciphertext, base64, with a scheme prefix.
    #[serde(default)]
    device_key: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    key_unconfirmed: bool,
    /// Sealed like `device_key`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deploy_id: Option<String>,
    #[serde(default)]
    enrollment_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_server_url: Option<String>,
}

/// What the agent enrolls with.
#[derive(Debug, Clone)]
pub enum Enrollment {
    /// A client's or folder's deployment ID.
    Deploy(String),
    /// An enrollment token.
    Token(Secret),
}

/// How many earlier keys the agent keeps. A server restored from a backup may know one of them.
pub const MAX_EARLIER_KEYS: usize = 3;

const SCHEME: &str = if cfg!(windows) { "dpapi:" } else { "plain:" };

pub(crate) fn seal(secret: &Secret) -> Result<String> {
    let sealed = platform::protect(secret.expose().as_bytes()).context("could not protect a secret")?;
    Ok(format!(
        "{SCHEME}{}",
        base64::engine::general_purpose::STANDARD.encode(sealed)
    ))
}

pub(crate) fn unseal(stored: &str) -> Result<Secret> {
    let encoded = stored
        .strip_prefix(SCHEME)
        .ok_or_else(|| anyhow!("unknown secret format"))?;
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("secret is not valid base64")?;
    let plain = platform::unprotect(&sealed).context("could not unprotect a secret")?;
    Ok(Secret::new(
        String::from_utf8(plain).context("secret is not valid text")?,
    ))
}

impl AgentConfig {
    pub fn new(server: ServerUrl, enrollment_token: Option<Secret>) -> AgentConfig {
        AgentConfig {
            server,
            device_id: None,
            device_key: None,
            deploy_id: None,
            enrollment_token,
            key_unconfirmed: false,
            earlier_keys: Vec::new(),
            previous_server: None,
        }
    }

    /// The approved keys this device has or had, newest first: what it proves with, and what it keeps.
    pub fn approved_keys(&self) -> Vec<Secret> {
        let current = self.device_key.iter().filter(|_| !self.key_unconfirmed);
        let mut keys: Vec<Secret> = Vec::new();
        for key in current.chain(&self.earlier_keys) {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        keys.truncate(MAX_EARLIER_KEYS);
        keys
    }

    /// The server no longer takes the device key. An approved one is kept as proof for the next enrollment; one that
    /// was still waiting for a technician proves nothing and is dropped, so it never pushes out one that does.
    pub fn retire_key(&mut self) {
        self.earlier_keys = self.approved_keys();
        self.device_key = None;
        self.key_unconfirmed = false;
    }

    /// Takes the key of an enrollment that was answered.
    pub fn adopt_key(&mut self, response: &kajigger_common::protocol::EnrollResponse) {
        self.device_id = Some(response.device_id);
        self.device_key = Some(Secret::new(response.device_key.clone()));
        self.key_unconfirmed = response.claim || response.approval != kajigger_common::protocol::Approval::Approved;
    }

    /// What the agent enrolls with when it has no device key: the deployment ID, else the enrollment token.
    pub fn enrollment(&self) -> Option<Enrollment> {
        match &self.deploy_id {
            Some(id) => Some(Enrollment::Deploy(id.clone())),
            None => self.enrollment_token.clone().map(Enrollment::Token),
        }
    }

    /// Loads `agent.json`; `Ok(None)` when the agent has never been configured.
    pub fn load(paths: &Paths) -> Result<Option<AgentConfig>> {
        let path = paths.config_file();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        let stored: StoredConfig =
            serde_json::from_str(&text).with_context(|| format!("{} is not valid", path.display()))?;
        let server = ServerUrl::parse(&stored.server_url)?;
        // A secret that cannot be decrypted (for example after the disk moved
        // to another machine) is treated as absent.
        let open = |value: Option<String>, what: &str| match value.as_deref().map(unseal) {
            Some(Ok(secret)) => Some(secret),
            Some(Err(e)) => {
                log::error!(target: "config", "the stored {what} cannot be read: {e:#}");
                None
            }
            None => None,
        };
        Ok(Some(AgentConfig {
            server,
            device_id: stored.device_id,
            device_key: open(stored.device_key, "device key"),
            key_unconfirmed: stored.key_unconfirmed,
            earlier_keys: stored
                .earlier_keys
                .into_iter()
                .take(MAX_EARLIER_KEYS)
                .filter_map(|k| open(Some(k), "earlier device key"))
                .collect(),
            // One that is not a GUID is forgotten, like a secret that cannot be read.
            deploy_id: stored
                .deploy_id
                .as_deref()
                .and_then(kajigger_common::protocol::parse_deploy_id),
            enrollment_token: open(stored.enrollment_token, "enrollment token"),
            // An address that no longer parses is forgotten: the agent then stays where it is.
            previous_server: stored
                .previous_server_url
                .as_deref()
                .and_then(|u| ServerUrl::parse(u).ok()),
        }))
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        let stored = StoredConfig {
            server_url: self.server.as_str().to_string(),
            device_id: self.device_id,
            device_key: self.device_key.as_ref().map(seal).transpose()?,
            key_unconfirmed: self.key_unconfirmed,
            earlier_keys: self.earlier_keys.iter().map(seal).collect::<Result<_>>()?,
            deploy_id: self.deploy_id.clone(),
            enrollment_token: self.enrollment_token.as_ref().map(seal).transpose()?,
            previous_server_url: self.previous_server.as_ref().map(|u| u.as_str().to_string()),
        };
        std::fs::create_dir_all(&paths.data_dir)
            .with_context(|| format!("could not create {}", paths.data_dir.display()))?;
        write_json_atomic(&paths.config_file(), &stored)
            .with_context(|| format!("could not write {}", paths.config_file().display()))
    }

    pub fn is_enrolled(&self) -> bool {
        self.device_key.is_some()
    }
}

/// The policy the agent last accepted.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PolicyState {
    /// 0 before any policy.
    pub version: u64,
    pub config: PolicyConfig,
}

#[derive(Serialize, Deserialize)]
struct StoredPolicy {
    version: u64,
    config: Value,
}

impl PolicyState {
    pub fn load(paths: &Paths) -> PolicyState {
        let Ok(text) = std::fs::read_to_string(paths.policy_file()) else {
            return PolicyState::default();
        };
        let parsed = serde_json::from_str::<StoredPolicy>(&text)
            .map_err(anyhow::Error::from)
            .and_then(|s| {
                Ok(PolicyState {
                    version: s.version,
                    config: PolicyConfig::from_value(&s.config)?,
                })
            });
        match parsed {
            Ok(p) => p,
            Err(e) => {
                log::error!(target: "config", "the stored policy is not valid and is ignored: {e:#}");
                PolicyState::default()
            }
        }
    }

    /// Stores the raw config exactly as the server sent it.
    pub fn save(paths: &Paths, version: u64, raw_config: &Value) -> Result<()> {
        write_json_atomic(
            &paths.policy_file(),
            &StoredPolicy {
                version,
                config: raw_config.clone(),
            },
        )
        .context("could not write the policy file")
    }
}

/// A self-update between "the new binary is in place" and "the new version runs".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingUpdate {
    pub version: String,
    pub from: String,
    pub started_at: String,
}

/// Facts that must survive a restart so the agent does not repeat itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentState {
    /// The version that last ran, to report `agent_updated` once.
    pub last_version: String,
    /// A self-update that replaced the binary and has not been confirmed yet.
    pub pending_update: Option<PendingUpdate>,
    /// The version the installed tray helper is known to be (empty: unknown).
    pub tray_version: String,
    /// Threat keys already reported as active.
    pub seen_threats: BTreeSet<String>,
    /// Every detection and its status as last sent, to notice changes
    /// between the regular inventories.
    pub threat_states: BTreeSet<String>,
    /// Agent-evaluated conditions that are currently triggered.
    pub triggered_conditions: BTreeMap<String, bool>,
    /// When Defender preferences were last applied, or tried (RFC 3339).
    pub av_applied_at: Option<String>,
    /// Policy version the Defender preferences were last applied, or tried, for.
    pub av_applied_version: Option<u64>,
    /// How many times in a row Defender did not take the preferences of that version; 0 once it did.
    pub av_apply_failures: u32,
    /// When to ask for the antivirus again, after a report that was held back because Defender did not answer (Unix
    /// seconds; see defender/silence.rs).
    pub av_ask_again_at: Option<i64>,
    /// When the server first refused this device's own re-enrollment with an unknown deployment ID (Unix
    /// seconds): it keeps trying for 30 days from then (session.rs, `REENROLL_RETRY`).
    pub reenroll_refused_since: Option<u64>,
    /// The policy version whose refusal was last reported: the server sends the same policy again and again, and hears
    /// about it once.
    pub refused_policy_reported: Option<u64>,
    /// Since when the policy asks for a nightly disk space scan (Unix seconds; see disk_scan.rs).
    pub disk_scan_since: Option<i64>,
    /// A feature update that waits for a restart (update_commit.rs).
    pub update_commit: Option<crate::update_commit::Waiting>,
}

impl AgentState {
    pub fn load(path: &Path) -> AgentState {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Err(e) = write_json_atomic(path, self) {
            log::warn!(target: "config", "could not write {}: {e}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths() -> Paths {
        Paths::new(std::env::temp_dir().join(format!("kajigger-config-test-{}", uuid::Uuid::new_v4().as_simple())))
    }

    #[test]
    fn plain_http_needs_a_flag_unless_it_stays_on_this_computer() {
        let refused = |url: &str, allow: bool| ServerUrl::parse(url).expect("url").plain_http_refusal(allow);
        assert_eq!(refused("https://rmm.example.com", false), None);
        let why = refused("http://192.168.100.5:8080", false).expect("refused");
        assert!(why.contains("--allow-http"), "{why}");
        assert_eq!(refused("http://rmm.example.com", true), None);
        for local in [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://LOCALHOST",
        ] {
            assert_eq!(refused(local, false), None, "{local}");
        }
        assert!(refused("http://localhost.example.com", false).is_some());
    }

    #[test]
    fn server_urls() {
        let s = ServerUrl::parse("https://rmm.example.com/").expect("https");
        assert_eq!(s.as_str(), "https://rmm.example.com");
        assert_eq!(s.agent_endpoint("/enroll"), "https://rmm.example.com/agent/v1/enroll");
        assert_eq!(s.websocket(), "wss://rmm.example.com/agent/v1/ws");
        assert_eq!((s.host(), s.port(), s.is_tls()), ("rmm.example.com", 443, true));

        let s = ServerUrl::parse("http://localhost:8080").expect("http");
        assert_eq!(s.websocket(), "ws://localhost:8080/agent/v1/ws");
        assert_eq!((s.host(), s.port(), s.is_tls()), ("localhost", 8080, false));

        let s = ServerUrl::parse("https://example.com/kajigger/").expect("sub path");
        assert_eq!(
            s.agent_endpoint("/tickets"),
            "https://example.com/kajigger/agent/v1/tickets"
        );

        for bad in [
            "",
            "rmm.example.com",
            "ftp://x",
            "https://user:pw@x",
            "https://x/?a=1",
            "file:///c:/x",
        ] {
            assert!(ServerUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn download_urls_must_stay_on_the_server() {
        let s = ServerUrl::parse("https://rmm.example.com").expect("url");
        let ok = s
            .resolve_same_origin("/agent/v1/download/agent?os=windows&arch=x86_64")
            .expect("relative");
        assert_eq!(
            ok.as_str(),
            "https://rmm.example.com/agent/v1/download/agent?os=windows&arch=x86_64"
        );
        assert!(s
            .resolve_same_origin("https://rmm.example.com/agent/v1/download/agent")
            .is_ok());
        assert!(s.resolve_same_origin("https://evil.example.net/agent.exe").is_err());
        assert!(s.resolve_same_origin("http://rmm.example.com/agent.exe").is_err());
        assert!(s.resolve_same_origin("//evil.example.net/agent.exe").is_err());
        assert!(s.resolve_same_origin("https://rmm.example.com:8443/agent.exe").is_err());
    }

    #[test]
    fn config_round_trip_keeps_secrets_out_of_the_file() {
        let paths = temp_paths();
        assert!(AgentConfig::load(&paths).expect("load").is_none());
        let mut cfg = AgentConfig::new(
            ServerUrl::parse("http://localhost:8080").expect("url"),
            Some(Secret::new("kje_token")),
        );
        cfg.device_id = Some(42);
        cfg.device_key = Some(Secret::new("kjd_42_secretsecret"));
        cfg.save(&paths).expect("save");

        let text = std::fs::read_to_string(paths.config_file()).expect("read");
        if cfg!(windows) {
            assert!(
                !text.contains("kjd_42_secretsecret") && !text.contains("kje_token"),
                "secrets must be sealed"
            );
        }
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        assert_eq!(loaded.device_id, Some(42));
        assert_eq!(
            loaded.device_key.as_ref().map(Secret::expose),
            Some("kjd_42_secretsecret")
        );
        assert_eq!(loaded.enrollment_token.as_ref().map(Secret::expose), Some("kje_token"));
        assert_eq!(format!("{:?}", loaded.device_key), "Some(Secret(***))");
        assert!(matches!(loaded.enrollment(), Some(Enrollment::Token(_))));
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    fn exposed(keys: &[Secret]) -> Vec<&str> {
        keys.iter().map(Secret::expose).collect()
    }

    #[test]
    fn approved_keys_are_kept_as_proof_and_waiting_ones_are_not() {
        let paths = temp_paths();
        let mut cfg = AgentConfig::new(ServerUrl::parse("http://localhost:8080").expect("url"), None);
        let answer = |key: &str, approval: &str, claim: bool| {
            serde_json::from_value::<kajigger_common::protocol::EnrollResponse>(
                serde_json::json!({"device_id": 42, "device_key": key, "approval": approval, "claim": claim}),
            )
            .expect("answer")
        };
        cfg.adopt_key(&answer("kjd_42_one", "approved", false));
        assert!(!cfg.key_unconfirmed);
        cfg.retire_key();
        assert!(cfg.device_key.is_none());
        assert_eq!(exposed(&cfg.earlier_keys), ["kjd_42_one"]);

        // Keys of a computer that waits come and go; the approved one stays.
        for n in 0..5 {
            cfg.adopt_key(&answer(&format!("kjd_42_waits{n}"), "pending", true));
            assert!(cfg.key_unconfirmed);
            assert_eq!(exposed(&cfg.approved_keys()), ["kjd_42_one"]);
            cfg.retire_key();
        }
        assert_eq!(exposed(&cfg.earlier_keys), ["kjd_42_one"]);

        // Newest first, no more than the limit, and sealed in the file.
        for n in ["two", "three", "four"] {
            cfg.adopt_key(&answer(&format!("kjd_42_{n}"), "approved", false));
            cfg.retire_key();
        }
        cfg.adopt_key(&answer("kjd_42_five", "pending", true));
        cfg.save(&paths).expect("save");
        let text = std::fs::read_to_string(paths.config_file()).expect("read");
        if cfg!(windows) {
            assert!(!text.contains("kjd_42_"), "keys must be sealed");
        }
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        assert!(loaded.key_unconfirmed);
        assert_eq!(
            exposed(&loaded.earlier_keys),
            ["kjd_42_four", "kjd_42_three", "kjd_42_two"]
        );

        // A file written by an earlier version: its key was in use, so it is proof.
        let mut old = AgentConfig::new(ServerUrl::parse("http://localhost:8080").expect("url"), None);
        old.device_id = Some(42);
        old.device_key = Some(Secret::new("kjd_42_old"));
        old.save(&paths).expect("save");
        let text = std::fs::read_to_string(paths.config_file()).expect("read");
        assert!(!text.contains("key_unconfirmed") && !text.contains("earlier_keys"));
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        assert_eq!(exposed(&loaded.approved_keys()), ["kjd_42_old"]);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn a_deployment_id_is_kept_and_used_before_a_token() {
        let paths = temp_paths();
        let mut cfg = AgentConfig::new(
            ServerUrl::parse("http://localhost:8080").expect("url"),
            Some(Secret::new("kje_token")),
        );
        cfg.deploy_id = Some("0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10".into());
        cfg.save(&paths).expect("save");
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        match loaded.enrollment() {
            Some(Enrollment::Deploy(id)) => assert_eq!(id, "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10"),
            other => panic!("unexpected {other:?}"),
        }
        // A stored value that is not a GUID is dropped.
        std::fs::write(
            paths.config_file(),
            r#"{"server_url":"http://localhost:8080","deploy_id":"not-a-guid"}"#,
        )
        .expect("write");
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        assert!(loaded.deploy_id.is_none() && loaded.enrollment().is_none());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn secret_clone_survives_the_original_being_wiped() {
        let original = Secret::new("kjd_7_key");
        let copy = original.clone();
        drop(original);
        assert_eq!(copy.expose(), "kjd_7_key");
        assert_eq!(format!("{copy:?}"), "Secret(***)");
    }

    #[test]
    fn unreadable_secret_is_treated_as_absent() {
        let paths = temp_paths();
        std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
        std::fs::write(
            paths.config_file(),
            r#"{"server_url":"http://localhost:8080","device_id":1,"device_key":"dpapi:AAAA","enrollment_token":"what"}"#,
        )
        .expect("write");
        let loaded = AgentConfig::load(&paths).expect("load").expect("present");
        if cfg!(windows) {
            assert!(loaded.device_key.is_none());
        }
        assert!(loaded.enrollment_token.is_none());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn policy_and_state_persist() {
        let paths = temp_paths();
        std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
        assert_eq!(PolicyState::load(&paths), PolicyState::default());
        let raw = serde_json::json!({"agent": {"heartbeat_seconds": 30}, "unknown_section": {"x": 1}});
        PolicyState::save(&paths, 8, &raw).expect("save");
        let loaded = PolicyState::load(&paths);
        assert_eq!(loaded.version, 8);
        assert_eq!(loaded.config.agent.heartbeat_seconds, 30);

        std::fs::write(paths.policy_file(), "not json").expect("write");
        assert_eq!(PolicyState::load(&paths).version, 0);

        let mut state = AgentState::default();
        state.seen_threats.insert("1:x".into());
        state.triggered_conditions.insert("c1".into(), true);
        state.save(&paths.state_file());
        assert_eq!(AgentState::load(&paths.state_file()), state);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
