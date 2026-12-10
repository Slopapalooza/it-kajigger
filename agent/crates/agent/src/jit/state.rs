//! What the agent remembers about the JIT module between runs (`jit-state.json` in the data folder). It holds no
//! secrets: only which build was installed and how.

use std::path::Path;

use kajigger_common::files::write_json_atomic;
use kajigger_common::policy::JitPackage;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StateFile {
    /// `jit.package.version` of the build whose `install` last succeeded.
    pub version: Option<String>,
    /// Whether that `install` was told to register the Credential Provider (`--qr-login`).
    pub qr_login: bool,
    /// Whether that `install` was told to register the elevation provider where the route is certified
    /// (`--native-uac`).
    pub native_uac: bool,
    /// SHA-256 of the programs that `install` ran with, in the order broker, UI, Credential Provider, and (from
    /// module version 0.1.26) elevation provider.
    pub sha256: Vec<String>,
    /// The last install, update, or removal failure in plain words.
    pub last_error: Option<String>,
    /// The build `install` last succeeded with, as the policy stated it (download addresses and SHA-256 values). If
    /// the broker program goes missing while its services or registrations remain, this build is put back so its
    /// `uninstall` can remove them.
    pub package: Option<JitPackage>,
    /// When `repair` last succeeded, as Unix times in seconds, for the last 24 hours (`docs/jit-admin.md` 4.1).
    pub repairs: Vec<i64>,
    /// Registrations kept being removed, so the agent repairs them at most once every 6 hours and reports it.
    /// Cleared when the policy asks for another build, QR setting, or native route setting and `install` succeeds, or
    /// when the module is removed.
    #[serde(alias = "repairs_stopped")]
    pub repairs_slowed: bool,
}

impl StateFile {
    /// A missing or unreadable file is the empty state: the agent then installs again, which the module's
    /// installer treats as an update, so that is always safe.
    pub fn load(path: &Path) -> StateFile {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Err(e) = write_json_atomic(path, self) {
            log::warn!(target: "jit", "could not write {}: {e}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_file_round_trips_and_tolerates_damage() {
        let dir = std::env::temp_dir().join(format!("kajigger-jit-state-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("jit-state.json");
        assert_eq!(StateFile::load(&path), StateFile::default());
        let state = StateFile {
            version: Some("0.1.22".into()),
            qr_login: true,
            native_uac: true,
            sha256: vec!["ab".repeat(32), "cd".repeat(32), "ef".repeat(32), "01".repeat(32)],
            last_error: Some("the installer failed".into()),
            package: Some(JitPackage {
                version: "0.1.22".into(),
                ..JitPackage::default()
            }),
            repairs: vec![1_796_000_000, 1_796_003_600],
            repairs_slowed: true,
        };
        state.save(&path);
        assert_eq!(StateFile::load(&path), state);
        // A state file from before the native route installed without it.
        std::fs::write(&path, br#"{"version": "0.1.25", "qr_login": true}"#).expect("write");
        assert!(!StateFile::load(&path).native_uac);
        // A state file from the build that stopped repairing still counts as slowed down.
        std::fs::write(&path, br#"{"repairs_stopped": true}"#).expect("write");
        assert!(StateFile::load(&path).repairs_slowed);
        std::fs::write(&path, b"{ not json").expect("write");
        assert_eq!(StateFile::load(&path), StateFile::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
