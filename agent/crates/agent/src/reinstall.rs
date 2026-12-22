//! Proving after a reinstall that this is the device the server knows (protocol section 1.1).
//!
//! The proof is a device key the computer has or had. An installation over an existing one takes the keys from
//! `agent.json`. After an uninstall they are in `reinstall.json`, alone in the locked data folder and sealed like the
//! ones in `agent.json`; the file counts for 30 days, only on the computer it was written on under the name it had
//! (a copy made from a disk image gets a name of its own), and the next installation that completes removes it whatever it holds.

use anyhow::{Context, Result};
use kajigger_common::files::write_json_atomic;
use kajigger_common::paths::Paths;
use serde::{Deserialize, Serialize};

use crate::config::{seal, unseal, AgentConfig, Secret, ServerUrl, MAX_EARLIER_KEYS};

/// How long the keys of a removed agent count.
const KEPT_FOR_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Serialize, Deserialize)]
struct KeptKeys {
    server_url: String,
    machine_id: String,
    hostname: String,
    /// Unix seconds.
    saved_at: u64,
    /// Sealed, newest first.
    keys: Vec<String>,
}

/// Who and when: what a kept file is written for and checked against.
struct Here {
    machine_id: String,
    hostname: String,
    now: u64,
}

impl Here {
    fn current() -> Here {
        Here {
            machine_id: crate::platform::machine_id().unwrap_or_default(),
            hostname: crate::platform::hostname(),
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }
}

/// The keys an installation proves with, and the ones the new configuration keeps.
#[derive(Debug, Default)]
pub struct Proof {
    /// Newest first. May start with a key that still waits for a technician: the server then goes on with that request
    /// instead of making another.
    pub offer: Vec<Secret>,
    /// The approved ones of these.
    pub keep: Vec<Secret>,
}

/// Whether keys for `old` may be sent to `new`: the same server, and never from https to an address without it, where
/// anyone on the network path could read them.
fn may_send(old: &ServerUrl, new: &ServerUrl) -> bool {
    crate::install::same_server(old, new) && (new.is_tls() || !old.is_tls())
}

/// Gathers the proof from the installation that is replaced, else from what an uninstall left (`kept`).
pub fn proof(previous: Option<&AgentConfig>, server: &ServerUrl, kept: Vec<Secret>) -> Proof {
    let Some(config) = previous.filter(|c| may_send(&c.server, server)) else {
        return Proof {
            offer: kept.clone(),
            keep: kept,
        };
    };
    let mut keep = config.approved_keys();
    if keep.is_empty() {
        keep = kept;
    }
    let mut offer: Vec<Secret> = config
        .device_key
        .iter()
        .filter(|_| config.key_unconfirmed)
        .cloned()
        .collect();
    offer.extend(keep.iter().cloned());
    Proof { offer, keep }
}

/// Leaves the device's keys for an installation that follows. The caller made the data folder and closed it.
pub fn keep(paths: &Paths, config: &AgentConfig) -> Result<()> {
    keep_at(paths, config, &Here::current())
}

fn keep_at(paths: &Paths, config: &AgentConfig, here: &Here) -> Result<()> {
    let kept = KeptKeys {
        server_url: config.server.as_str().to_string(),
        machine_id: here.machine_id.clone(),
        hostname: here.hostname.clone(),
        saved_at: here.now,
        keys: config.approved_keys().iter().map(seal).collect::<Result<_>>()?,
    };
    write_json_atomic(&paths.reinstall_file(), &kept)
        .with_context(|| format!("could not write {}", paths.reinstall_file().display()))
}

/// The keys an uninstall left, if they are this computer's and may go to `server`.
pub fn kept(paths: &Paths, server: &ServerUrl) -> Vec<Secret> {
    kept_at(paths, server, &Here::current())
}

/// Removes what an uninstall left, once the installation has a configuration of its own. Not before: an installation
/// that is refused (a mistyped deployment ID) is started again, and still has to prove which device this is.
pub fn discard(paths: &Paths) {
    let file = paths.reinstall_file();
    match std::fs::remove_file(&file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            log::warn!(target: "install", "could not remove {}: {e}", file.display())
        }
        _ => {}
    }
}

fn kept_at(paths: &Paths, server: &ServerUrl, here: &Here) -> Vec<Secret> {
    let Ok(text) = std::fs::read_to_string(paths.reinstall_file()) else {
        return Vec::new();
    };
    let Ok(kept) = serde_json::from_str::<KeptKeys>(&text) else {
        return Vec::new();
    };
    let ours = !here.machine_id.is_empty()
        && kept.machine_id == here.machine_id
        && kept.hostname.eq_ignore_ascii_case(&here.hostname)
        && here.now.saturating_sub(kept.saved_at) < KEPT_FOR_SECS
        && ServerUrl::parse(&kept.server_url).is_ok_and(|old| may_send(&old, server));
    if !ours {
        log::info!(target: "install", "the key an earlier installation left is not used: it is old, or for another computer or server");
        return Vec::new();
    }
    kept.keys
        .iter()
        .take(MAX_EARLIER_KEYS)
        .filter_map(|k| unseal(k).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> ServerUrl {
        ServerUrl::parse(s).expect("url")
    }

    fn config(server: &str, key: &str, unconfirmed: bool, earlier: &[&str]) -> AgentConfig {
        let mut c = AgentConfig::new(url(server), None);
        c.device_id = Some(42);
        c.device_key = Some(Secret::new(key));
        c.key_unconfirmed = unconfirmed;
        c.earlier_keys = earlier.iter().map(|k| Secret::new(*k)).collect();
        c
    }

    fn exposed(keys: &[Secret]) -> Vec<&str> {
        keys.iter().map(Secret::expose).collect()
    }

    #[test]
    fn an_installation_over_another_proves_with_its_keys() {
        let server = url("https://rmm.example.com");
        let p = proof(
            Some(&config("https://RMM.example.com:8443", "new", false, &["old"])),
            &server,
            Vec::new(),
        );
        assert_eq!(
            (exposed(&p.offer), exposed(&p.keep)),
            (vec!["new", "old"], vec!["new", "old"])
        );
        // From http to https of the same server, but never the other way, and never to another server.
        let p = proof(
            Some(&config("http://rmm.example.com", "k", false, &[])),
            &server,
            Vec::new(),
        );
        assert_eq!(exposed(&p.offer), ["k"]);
        for (old, new) in [
            ("https://rmm.example.com", "http://rmm.example.com"),
            ("https://rmm.example.com", "https://rmm.example.net"),
        ] {
            let p = proof(Some(&config(old, "k", false, &["e"])), &url(new), Vec::new());
            assert!(p.offer.is_empty() && p.keep.is_empty(), "{old} -> {new}");
        }
        // One that waits for a technician is offered, so the request goes on, but it is not kept as proof.
        let p = proof(
            Some(&config("https://rmm.example.com", "waits", true, &["old"])),
            &server,
            Vec::new(),
        );
        assert_eq!(
            (exposed(&p.offer), exposed(&p.keep)),
            (vec!["waits", "old"], vec!["old"])
        );
        // Nothing installed: what the uninstall left.
        let p = proof(None, &server, vec![Secret::new("kept")]);
        assert_eq!((exposed(&p.offer), exposed(&p.keep)), (vec!["kept"], vec!["kept"]));
        assert!(proof(None, &server, Vec::new()).offer.is_empty());
    }

    #[test]
    fn keys_left_by_an_uninstall_count_here_and_for_a_while() {
        let paths = Paths::new(
            std::env::temp_dir().join(format!("kajigger-reinstall-test-{}", uuid::Uuid::new_v4().as_simple())),
        );
        std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
        let here = |machine: &str, host: &str, now: u64| Here {
            machine_id: machine.into(),
            hostname: host.into(),
            now,
        };
        let day = 24 * 60 * 60;
        let server = url("https://rmm.example.com");
        let left = config("https://rmm.example.com", "kjd_42_current", false, &["kjd_42_earlier"]);
        let leave = || keep_at(&paths, &left, &here("guid", "PC-1", 1000 * day)).expect("keep");

        leave();
        let text = std::fs::read_to_string(paths.reinstall_file()).expect("read");
        if cfg!(windows) {
            assert!(!text.contains("kjd_42_"), "keys must be sealed");
        }
        let keys = kept_at(&paths, &server, &here("guid", "pc-1", 1029 * day));
        assert_eq!(exposed(&keys), ["kjd_42_current", "kjd_42_earlier"]);
        // Still there for an installation that was refused and starts again; gone after one that completed.
        assert_eq!(kept_at(&paths, &server, &here("guid", "PC-1", 1000 * day)).len(), 2);
        discard(&paths);
        discard(&paths);
        assert!(kept_at(&paths, &server, &here("guid", "PC-1", 1000 * day)).is_empty());

        for (why, server, here) in [
            (
                "a copy with a name of its own",
                "https://rmm.example.com",
                here("guid", "PC-2", 1000 * day),
            ),
            (
                "another computer",
                "https://rmm.example.com",
                here("other", "PC-1", 1000 * day),
            ),
            (
                "a computer without a machine ID",
                "https://rmm.example.com",
                here("", "PC-1", 1000 * day),
            ),
            ("too old", "https://rmm.example.com", here("guid", "PC-1", 1030 * day)),
            (
                "another server",
                "https://rmm.example.net",
                here("guid", "PC-1", 1000 * day),
            ),
            (
                "without https",
                "http://rmm.example.com",
                here("guid", "PC-1", 1000 * day),
            ),
        ] {
            leave();
            assert!(kept_at(&paths, &url(server), &here).is_empty(), "{why}");
        }
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
