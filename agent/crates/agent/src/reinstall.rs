//! Proving after a reinstall that this is the device the server knows (protocol section 1.1).
//!
//! The proof is a device key the computer has or had. An installation over an existing one takes the keys from
//! `agent.json`. After an uninstall the current one is in `reinstall.json`, alone in the locked data folder and sealed
//! like the ones in `agent.json`.
//!
//! Nothing of the agent is left then that could delete the file later, so its content ends by itself: the uninstall
//! tells the server (`enroll::uninstalled`), and from that moment the key opens nothing and proves which device this is
//! for 30 days by the server's clock. When the server does not confirm that, no file is written. The installation that
//! follows uses the file only on the computer it was written on, under the name it had (a copy made from a disk image
//! gets a name of its own), and the first one that completes deletes it whatever it holds.
//!
//! What configurations changed on the computer is kept beside it, for the same device ([`crate::configs::kept`]).

use anyhow::{Context, Result};
use kajigger_common::files::write_json_atomic;
use kajigger_common::paths::Paths;
use serde::{Deserialize, Serialize};

use crate::config::{seal, unseal, AgentConfig, Secret, ServerUrl};

/// How long the key of a removed agent counts. The server has the last word; this only spares it the question.
const KEPT_FOR_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Serialize, Deserialize)]
struct KeptKey {
    server_url: String,
    machine_id: String,
    hostname: String,
    /// Unix seconds.
    saved_at: u64,
    /// Sealed.
    key: String,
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
pub fn proof(previous: Option<&AgentConfig>, server: &ServerUrl, kept: Option<Secret>) -> Proof {
    let kept: Vec<Secret> = kept.into_iter().collect();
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

/// Leaves the key the server ended for an installation that follows. The caller made the data folder and closed it.
pub fn keep(paths: &Paths, server: &ServerUrl, ended: &Secret) -> Result<()> {
    keep_at(paths, server, ended, &Here::current())
}

fn keep_at(paths: &Paths, server: &ServerUrl, ended: &Secret, here: &Here) -> Result<()> {
    let kept = KeptKey {
        server_url: server.as_str().to_string(),
        machine_id: here.machine_id.clone(),
        hostname: here.hostname.clone(),
        saved_at: here.now,
        key: seal(ended)?,
    };
    write_json_atomic(&paths.reinstall_file(), &kept)
        .with_context(|| format!("could not write {}", paths.reinstall_file().display()))
}

/// The key an uninstall left, if it is this computer's and may go to `server`.
pub fn kept(paths: &Paths, server: &ServerUrl) -> Option<Secret> {
    kept_at(paths, server, &Here::current())
}

/// Removes what an uninstall left, once the installation has a configuration of its own. Not before: an installation
/// that is refused (a mistyped deployment ID) is started again, and still has to prove which device this is. The record of
/// configurations stays for an installation that may be the same device (`proves`: it has the key an uninstall left, or
/// replaces another installation): only the server's answer to the running agent tells.
pub fn discard(paths: &Paths, proves: bool) {
    if !proves {
        crate::configs::kept::discard(&paths.kept_configurations_file());
    }
    let file = paths.reinstall_file();
    match std::fs::remove_file(&file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            log::warn!(target: "install", "could not remove {}: {e}", file.display())
        }
        _ => {}
    }
}

fn kept_at(paths: &Paths, server: &ServerUrl, here: &Here) -> Option<Secret> {
    let text = std::fs::read_to_string(paths.reinstall_file()).ok()?;
    let kept: KeptKey = serde_json::from_str(&text).ok()?;
    let ours = !here.machine_id.is_empty()
        && kept.machine_id == here.machine_id
        && kept.hostname.eq_ignore_ascii_case(&here.hostname)
        && here.now.saturating_sub(kept.saved_at) < KEPT_FOR_SECS
        && ServerUrl::parse(&kept.server_url).is_ok_and(|old| may_send(&old, server));
    if !ours {
        log::info!(target: "install", "the key an earlier installation left is not used: it is old, or for another computer or server");
        return None;
    }
    unseal(&kept.key).ok()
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
            None,
        );
        assert_eq!(
            (exposed(&p.offer), exposed(&p.keep)),
            (vec!["new", "old"], vec!["new", "old"])
        );
        // From http to https of the same server, but never the other way, and never to another server.
        let p = proof(Some(&config("http://rmm.example.com", "k", false, &[])), &server, None);
        assert_eq!(exposed(&p.offer), ["k"]);
        for (old, new) in [
            ("https://rmm.example.com", "http://rmm.example.com"),
            ("https://rmm.example.com", "https://rmm.example.net"),
        ] {
            let p = proof(Some(&config(old, "k", false, &["e"])), &url(new), None);
            assert!(p.offer.is_empty() && p.keep.is_empty(), "{old} -> {new}");
        }
        // One that waits for a technician is offered, so the request goes on, but it is not kept as proof.
        let p = proof(
            Some(&config("https://rmm.example.com", "waits", true, &["old"])),
            &server,
            None,
        );
        assert_eq!(
            (exposed(&p.offer), exposed(&p.keep)),
            (vec!["waits", "old"], vec!["old"])
        );
        // Nothing installed: what the uninstall left.
        let p = proof(None, &server, Some(Secret::new("kept")));
        assert_eq!((exposed(&p.offer), exposed(&p.keep)), (vec!["kept"], vec!["kept"]));
        assert!(proof(None, &server, None).offer.is_empty());
    }

    #[test]
    fn the_key_left_by_an_uninstall_counts_here_and_for_a_while() {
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
        let leave = || {
            let ended = Secret::new("kjd_42_ended");
            keep_at(&paths, &server, &ended, &here("guid", "PC-1", 1000 * day)).expect("keep")
        };

        leave();
        let text = std::fs::read_to_string(paths.reinstall_file()).expect("read");
        if cfg!(windows) {
            assert!(!text.contains("kjd_42_"), "keys must be sealed");
        }
        let key = kept_at(&paths, &server, &here("guid", "pc-1", 1029 * day));
        assert_eq!(key.expect("kept").expose(), "kjd_42_ended");
        // Still there for an installation that was refused and starts again; gone after one that completed.
        assert!(kept_at(&paths, &server, &here("guid", "PC-1", 1000 * day)).is_some());
        let record = paths.kept_configurations_file();
        std::fs::write(&record, b"{}").expect("write");
        discard(&paths, true);
        discard(&paths, true);
        assert!(kept_at(&paths, &server, &here("guid", "PC-1", 1000 * day)).is_none());
        // What configurations changed waits for the server's answer, unless this cannot be the same device.
        assert!(record.exists());
        discard(&paths, false);
        assert!(!record.exists());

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
            assert!(kept_at(&paths, &url(server), &here).is_none(), "{why}");
        }
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
