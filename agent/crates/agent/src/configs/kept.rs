//! What an uninstall leaves of the ledger (protocol 16.32), so an agent installed again goes on where the one before it
//! stopped: it still knows the accounts and rules it made, and what was there before.
//!
//! It is `configurations-kept.json` beside the key [`crate::reinstall`] keeps, and is written only when that key is. An
//! installation that has that key, or replaces another, leaves the file alone; any other one deletes it. The agent takes it
//! up at its first pass, which runs only once the server let it in, and only as the device the record is from. A computer
//! that waits for a technician, or was rejected, keeps it unused. One that became another device drops it.
//!
//! It holds no secret, but the ledger can: see [`without_secrets`].

use std::path::Path;

use anyhow::{Context, Result};
use kajigger_common::files::write_json_atomic;
use kajigger_common::paths::Paths;
use serde::{Deserialize, Serialize};

use super::engine::may_be_secret;
use super::ledger::{Ledger, Prior, MAX_LEDGER_BYTES};
use crate::config::{Secret, ServerUrl};

#[derive(Serialize, Deserialize)]
struct KeptLedger {
    server_url: String,
    machine_id: String,
    device_id: i64,
    ledger: Ledger,
}

impl KeptLedger {
    fn is_from(&self, server: &ServerUrl, machine_id: &str, device_id: Option<i64>) -> bool {
        !machine_id.is_empty()
            && self.machine_id == machine_id
            && Some(self.device_id) == device_id
            && ServerUrl::parse(&self.server_url).is_ok_and(|s| crate::install::same_server(&s, server))
    }
}

/// The device a key is for (`kjd_<id>_<secret>`).
fn device_of(key: &Secret) -> Option<i64> {
    key.expose().strip_prefix("kjd_")?.split('_').next()?.parse().ok()
}

/// Whether nothing was changed on this device: what the agent counts and watches meanwhile is no change.
fn records_nothing(ledger: &Ledger) -> bool {
    let rest = Ledger {
        hmac_key: String::new(),
        drift: Vec::new(),
        ntp: None,
        firewall_watch: Default::default(),
        ..ledger.clone()
    };
    rest == Ledger::default()
}

/// The ledger without what must not outlive the agent:
///
/// - the key of the Wi-Fi HMACs, and the HMACs: with both, someone could try passwords. The networks are recorded as not
///   confirmed, so the next pass asks the server for the password and sets them again;
/// - values that were there before and may be a secret, such as a password for automatic sign-in: nothing else on the
///   computer may still have them. Undoing deletes the value in their place.
fn without_secrets(mut ledger: Ledger) -> Ledger {
    ledger.hmac_key.clear();
    for w in ledger.wifi.iter_mut().filter(|w| w.key_hmac.is_some()) {
        w.key_hmac = None;
        w.confirmed = false;
    }
    for r in ledger.machine.iter_mut().chain(ledger.users.values_mut().flatten()) {
        let name = r.name.as_deref();
        let secret = match &r.prior {
            Prior::Value { data } => may_be_secret(&r.path, name, data),
            Prior::List { values } => values.iter().any(|(_, data)| may_be_secret(&r.path, name, data)),
            Prior::Absent | Prior::Unrestorable => false,
        };
        if secret {
            r.prior = Prior::Unrestorable;
        }
    }
    ledger
}

/// What an uninstall has to keep for the device whose key `ended`: the ledger, or else one an earlier uninstall kept and
/// no agent took up. `None` when configurations changed nothing. Read before the data folder goes.
pub fn read(paths: &Paths, ended: &Secret) -> Result<Option<Ledger>, String> {
    let ledger = Ledger::load(&paths.configurations_file())?;
    if !records_nothing(&ledger) {
        return Ok(Some(ledger));
    }
    let unused = read_kept(&paths.kept_configurations_file()).map_err(|e| e.to_string())?;
    Ok(unused.flatten().filter(|k| Some(k.device_id) == device_of(ended)).map(|k| k.ledger))
}

/// Leaves `ledger` for the installation that follows, for the device whose key `ended`. The caller has kept the key, in the
/// folder it closed.
pub fn keep(paths: &Paths, server: &ServerUrl, ended: &Secret, ledger: Ledger) -> Result<()> {
    keep_as(paths, server, ended, ledger, crate::platform::machine_id().unwrap_or_default())
}

pub(super) fn keep_as(
    paths: &Paths,
    server: &ServerUrl,
    ended: &Secret,
    ledger: Ledger,
    machine_id: String,
) -> Result<()> {
    let kept = KeptLedger {
        server_url: server.as_str().to_string(),
        machine_id,
        device_id: device_of(ended).context("the key names no device")?,
        ledger: without_secrets(ledger),
    };
    let file = paths.kept_configurations_file();
    write_json_atomic(&file, &kept).with_context(|| format!("could not write {}", file.display()))
}

/// Removes what an uninstall kept.
pub fn discard(file: &Path) {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            log::warn!(target: "configs", "could not remove {}: {e}", file.display())
        }
        _ => {}
    }
}

/// The kept file: `None` when there is none, `Some(None)` when it is not one. An error may pass (the file is in use).
fn read_kept(file: &Path) -> std::io::Result<Option<Option<KeptLedger>>> {
    let bytes = match std::fs::metadata(file) {
        Ok(m) if m.len() > 2 * MAX_LEDGER_BYTES => return Ok(Some(None)),
        Ok(_) => std::fs::read(file),
        Err(e) => Err(e),
    };
    match bytes {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).ok())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Makes a record an uninstall kept this agent's ledger, once: before the first pass, when the server has let the agent in
/// as `device_id`. One that is another device's, or comes too late (this agent changed something already), is deleted. On
/// an error the slot is empty, as for a ledger that cannot be read: nothing may run until it can be tried again, since a
/// pass without the record would start one of its own.
pub fn take_up(
    slot: &mut Option<Ledger>,
    path: &Path,
    file: &Path,
    server: &ServerUrl,
    device_id: Option<i64>,
    machine_id: &dyn Fn() -> String,
) -> Result<(), String> {
    let kept = match read_kept(file) {
        Ok(None) => return Ok(()),
        Ok(Some(kept)) => kept,
        Err(e) => {
            *slot = None;
            return Err(format!("{}: {e}", file.display()));
        }
    };
    let ledger = super::loaded(slot, path)?;
    let unused = match kept {
        None => "it cannot be read",
        Some(k) if !k.is_from(server, &machine_id(), device_id) => "it is another device's",
        Some(_) if !records_nothing(ledger) => "configurations changed something here already",
        Some(k) => {
            if let Err(e) = k.ledger.save(path) {
                *slot = None;
                return Err(format!("{}: {e}", path.display()));
            }
            *ledger = k.ledger;
            log::info!(target: "configs", "going on with the record of configurations an uninstall kept");
            discard(file);
            return Ok(());
        }
    };
    log::info!(target: "configs", "the record of configurations an uninstall kept is not used: {unused}");
    discard(file);
    Ok(())
}
