//! What the agent remembers about the module between runs
//! (`remote-state.json` in the data folder). It holds no secrets: a session
//! password is never written anywhere.

use std::path::Path;

use kajigger_common::files::write_json_atomic;
use kajigger_common::policy::RemotePolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Raised when the set of options the agent applies changes, so that every
/// device is configured again after an agent update. 2: the permissions that
/// are always off (`OFF_PERMISSIONS` in the manager). 3: the session token
/// key (`itkj-token-key`).
const CONFIG_FORMAT: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StateFile {
    /// `remote.package.version` of the package the agent installed.
    pub package_version: Option<String>,
    /// True when the agent put the module on this machine. Only then does
    /// the agent remove it again.
    pub installed_by_agent: bool,
    /// [`config_hash`] of the configuration that was last applied and read back.
    pub config_hash: Option<String>,
    /// The last install or configuration failure in plain words.
    pub last_error: Option<String>,
}

impl StateFile {
    /// A missing or unreadable file is the empty state: the agent then
    /// installs and configures again, which is always safe.
    pub fn load(path: &Path) -> StateFile {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Err(e) = write_json_atomic(path, self) {
            log::warn!(target: "remote", "could not write {}: {e}", path.display());
        }
    }
}

/// Identifies everything the agent writes into the module's settings from
/// the policy: the servers and the three permission switches.
pub fn config_hash(policy: &RemotePolicy) -> String {
    let mut hasher = Sha256::new();
    for part in [
        CONFIG_FORMAT.to_string().as_str(),
        policy.server.rendezvous.trim(),
        policy.server.relay.trim(),
        policy.server.key.trim(),
        policy.server.api.trim(),
        policy.server.token_key.trim(),
        if policy.clipboard { "Y" } else { "N" },
        if policy.file_transfer { "Y" } else { "N" },
        if policy.audio { "Y" } else { "N" },
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    crate::selfupdate::hex(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::policy::RemoteAccess;

    #[test]
    fn hash_follows_servers_and_switches_only() {
        let mut policy = RemotePolicy::default();
        policy.server.rendezvous = "rmm.example.com:21116".into();
        policy.server.key = "S2V5".into();
        let base = config_hash(&policy);
        assert_eq!(base.len(), 64);
        assert_eq!(config_hash(&policy.clone()), base);

        let changed = |change: fn(&mut RemotePolicy)| {
            let mut p = policy.clone();
            change(&mut p);
            config_hash(&p)
        };
        assert_ne!(
            changed(|p| p.server.rendezvous = "other.example.com:21116".into()),
            base
        );
        assert_ne!(changed(|p| p.server.relay = "relay.example.com".into()), base);
        assert_ne!(changed(|p| p.server.key = "T3RoZXI=".into()), base);
        assert_ne!(
            changed(|p| p.server.api = "https://rmm.example.com/remote/v1".into()),
            base
        );
        assert_ne!(
            changed(|p| p.server.token_key = "VG9rZW4ga2V5IGZvciBzZXNzaW9uIHRva2Vucywgb2s=".into()),
            base
        );
        assert_ne!(changed(|p| p.clipboard = false), base);
        assert_ne!(changed(|p| p.file_transfer = false), base);
        assert_ne!(changed(|p| p.audio = false), base);
        // Values cannot run into each other.
        assert_ne!(
            changed(|p| {
                p.server.rendezvous = "rmm.example.com:2111".into();
                p.server.relay = "6".into();
            }),
            changed(|p| {
                p.server.rendezvous = "rmm.example.com:21116".into();
                p.server.relay = String::new();
            })
        );

        // What is not written into the module does not force a new configuration.
        assert_eq!(changed(|p| p.enabled = true), base);
        assert_eq!(changed(|p| p.access = RemoteAccess::Unattended), base);
        assert_eq!(changed(|p| p.package.version = "2.0.0".into()), base);
    }

    #[test]
    fn state_file_round_trips_and_tolerates_damage() {
        let dir = std::env::temp_dir().join(format!("kajigger-remote-state-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("remote-state.json");
        assert_eq!(StateFile::load(&path), StateFile::default());

        let state = StateFile {
            package_version: Some("1.5.3-itkj.1".into()),
            installed_by_agent: true,
            config_hash: Some("ab".repeat(32)),
            last_error: Some("the installer failed".into()),
        };
        state.save(&path);
        assert_eq!(StateFile::load(&path), state);
        let keys: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(keys.as_object().map(|o| o.len()), Some(4), "nothing else is stored");

        std::fs::write(&path, b"{ not json").expect("write");
        assert_eq!(StateFile::load(&path), StateFile::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
