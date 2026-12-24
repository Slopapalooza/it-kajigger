//! The ledger (16.32): what configurations changed on this device and what was there before, so a removed
//! configuration can be undone and a changed value told apart from one the agent wrote.
//!
//! It is kept in the agent's data folder (SYSTEM and Administrators only) and written before each change it
//! records, with `confirmed: false`, and again once the change is made. It holds no password: a Wi-Fi key is kept only
//! as an HMAC under a random key of the ledger's own. A value that was there before can be anything, so an uninstall
//! keeps the ledger without the ones that may be a secret ([`super::kept`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use kajigger_common::configs::{ItemReport, ItemState, RestartMode, SetResult};

use super::sys::{Hive, Object, Place, RegData};

/// Largest ledger the agent reads.
pub const MAX_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

/// The largest text kept as a prior (and the most bytes of the other types the `registry` type writes, 16.7);
/// anything larger, or of a type configurations never write, is [`Prior::Unrestorable`]. A standard user controls the values in their own hive, so priors must not let them grow
/// the ledger.
pub const MAX_PRIOR_TEXT_BYTES: usize = 1024;
/// Most values kept as a list key's prior.
pub const MAX_PRIOR_LIST: usize = 1000;

/// What a value or list key held before configurations first wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Prior {
    Absent,
    Value { data: RegData },
    List { values: Vec<(String, RegData)> },
    /// Something was there that is not kept (too large, or of another type): undoing deletes the value (or empties
    /// the list key).
    Unrestorable,
}

fn keepable(data: &RegData) -> bool {
    match data {
        RegData::Dword(_) => true,
        RegData::Sz(s) => s.len() <= MAX_PRIOR_TEXT_BYTES,
        // REG_EXPAND_SZ, REG_BINARY, REG_MULTI_SZ, REG_QWORD (16.7).
        RegData::Raw { ty, hex } => [2, 3, 7, 11].contains(ty) && hex.len() <= 2 * MAX_PRIOR_TEXT_BYTES,
    }
}

impl Prior {
    /// What a value held, as far as it is kept.
    pub fn of_value(current: Option<&RegData>) -> Prior {
        match current {
            None => Prior::Absent,
            Some(d) if keepable(d) => Prior::Value { data: d.clone() },
            Some(_) => Prior::Unrestorable,
        }
    }

    /// What a list key held, as far as it is kept.
    pub fn of_list(current: Option<&[(String, RegData)]>) -> Prior {
        match current {
            None => Prior::Absent,
            Some(values)
                if values.len() <= MAX_PRIOR_LIST
                    && values.iter().all(|(n, d)| n.len() <= 64 && keepable(d)) =>
            {
                Prior::List { values: values.to_vec() }
            }
            Some(_) => Prior::Unrestorable,
        }
    }
}

/// What configurations wrote: one value, or a list key's texts in order (`1`, `2`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Written {
    Value { data: RegData },
    List { items: Vec<String> },
    /// The value is deleted (a `registry` delete, 16.7; Windows 11's right-click menu, 16.13).
    Absent,
}

/// A registry value, or a whole list key (`name: None`), that configurations wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueRecord {
    /// The configuration that holds it now.
    pub owner: i64,
    /// Its conflict key.
    pub key: String,
    pub path: String,
    pub name: Option<String>,
    pub prior: Prior,
    pub written: Written,
    /// The write was made (false between recording it and making it).
    pub confirmed: bool,
    /// A goal state (16.5): never undone; the record is dropped when nothing wants the place.
    #[serde(default)]
    pub keep: bool,
    /// Written for a change Windows makes at the next restart, during the boot that started then.
    #[serde(default)]
    pub restart_boot: Option<i64>,
    /// How many keys, from the value's own upward, to delete when they are left empty after a delete or an undo.
    #[serde(default)]
    pub prune: u8,
    /// Windows applies this value at the next restart (so it undoes it at the next restart too).
    #[serde(default)]
    pub restart: bool,
    /// Undone during the boot that started then: kept, and `waiting_restart`, until the device restarts.
    #[serde(default)]
    pub undone_boot: Option<i64>,
}

/// A place that is not a registry value (see [`Place`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceRecord {
    pub owner: i64,
    pub key: String,
    pub place: Place,
    /// What it held before; `None` when that could not be read.
    pub prior: Option<serde_json::Value>,
    pub written: serde_json::Value,
    pub confirmed: bool,
    /// A goal state: never undone.
    #[serde(default)]
    pub keep: bool,
    /// The item revision it was written for (a goal set once per revision).
    #[serde(default)]
    pub revision: i64,
    /// Written for a change Windows makes at the next restart, during the boot that started then.
    #[serde(default)]
    pub restart_boot: Option<i64>,
    /// When it was last read (features are read once a day).
    #[serde(default)]
    pub checked_at: i64,
    /// Undone during the boot that started then, and Windows finishes the undo at the next restart (a feature
    /// put back with exit code 3010): kept, and `waiting_restart`, until the device restarts.
    #[serde(default)]
    pub undone_boot: Option<i64>,
}

/// What a check-and-fix part (16.8) found, per scope: the machine (`""`) or a user SID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ScriptRecord {
    pub revision: i64,
    pub scopes: BTreeMap<String, ScriptScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptScope {
    pub account: String,
    pub last_run: i64,
    pub state: ItemState,
    pub detail: String,
    /// The user's session it ran in: a new sign-in runs it again.
    #[serde(default)]
    pub session: u32,
}

/// What a report-only part (16.38) showed at the last pass, so an event is sent once per change. It records no change:
/// nothing here is ever undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Observed {
    pub revision: i64,
    /// The keys that differed; a user's as `<sid>|<key>`.
    pub differs: BTreeSet<String>,
    /// Slow places that held what the part sets, by key: when they were read (see [`Place::slow`]).
    pub held_at: BTreeMap<String, i64>,
    pub scripts: ScriptRecord,
    /// Sent again until the next pass, after a restart, too.
    pub last_report: Option<ItemReport>,
}

/// The daily time check (16.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NtpCheck {
    pub at: i64,
    pub warning: Option<String>,
}

impl ValueRecord {
    pub fn same_place(&self, path: &str, name: Option<&str>) -> bool {
        self.path.eq_ignore_ascii_case(path)
            && match (&self.name, name) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// A Wi-Fi profile configurations set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiRecord {
    pub owner: i64,
    pub key: String,
    /// The profile name (the SSID).
    pub profile: String,
    /// A profile of that name was there before.
    pub prior_existed: bool,
    /// The settings it was set with (authentication, encryption, connection mode, broadcast).
    pub fields: String,
    /// HMAC-SHA-256 of the key it was set with, under [`Ledger::hmac_key`]; `None` for an open network.
    pub key_hmac: Option<String>,
    pub secret_version: i64,
    /// Interfaces it was set on.
    pub interfaces: BTreeSet<String>,
    pub confirmed: bool,
    /// Set while the profile is being removed (no item wants it any more).
    #[serde(default)]
    pub removing_since: Option<i64>,
    /// Interfaces where setting the profile failed, and when to try again.
    #[serde(default)]
    pub backoff: BTreeMap<String, Backoff>,
}

/// The watch over the agent's connection while outbound block rules are in place (16.27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FirewallWatch {
    /// Looks in a row without a connection to the server.
    pub missed: u32,
    /// Looks before the next test: twice as many after each one; 0 is the first interval.
    pub wait: u32,
    /// Looks with a connection since `wait` last changed because of them: a day of them halves it.
    pub connected: u32,
    /// The rules `wait` holds for, as a fingerprint: others are tested after the first interval again.
    pub rules: String,
    /// Rules a test turned off and has not turned on again, and since when (Unix time).
    pub testing: BTreeSet<String>,
    pub off_since: Option<i64>,
    /// Of the unverified rules, the ones a test found to cut the connection.
    pub cut_off: BTreeSet<String>,
}

/// When to try an interface again after `WlanSetProfile` failed on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backoff {
    pub next_at: i64,
    pub delay: i64,
    pub error: String,
}

/// Something stage 3 added that is not a registry value (16.32): a certificate, a group member, a printer, a firewall
/// rule or a rule's state, a VPN connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRecord {
    pub owner: i64,
    pub key: String,
    pub object: Object,
    /// It was there before the agent added it: undo never removes it.
    pub existed: bool,
    /// What it held before, for a firewall rule's enabled state.
    #[serde(default)]
    pub prior: Option<serde_json::Value>,
    /// The fields it was set with, to tell drift from a change of the part.
    #[serde(default)]
    pub written: serde_json::Value,
    pub confirmed: bool,
    /// The VPN pre-shared key's `secret_version` it was set with.
    #[serde(default)]
    pub secret_version: i64,
}

/// A rotation's step that is not finished (16.21). The password is never here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationPhase {
    /// Sent for escrow; not stored yet, and not set.
    Escrowing,
    /// Stored by the server; the agent may or may not have set it.
    Escrowed,
    /// Stored by the server, and the account is being created with it: once the account exists, it has this
    /// password.
    Creating,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationStep {
    pub id: String,
    pub phase: RotationPhase,
    /// Why it rotates (for the `rotated` event).
    pub why: String,
}

/// A rotation's outcome that waits for `admin_password_set_ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetNotice {
    pub id: String,
    pub result: SetResult,
    #[serde(default)]
    pub error: Option<String>,
}

/// The local administrator password an `admin_password` part manages (16.21).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RotationRecord {
    pub owner: i64,
    pub account: String,
    pub sid: String,
    pub builtin: bool,
    /// The agent created the named account.
    #[serde(default)]
    pub created: bool,
    /// When the agent last set the password (Unix seconds; 0 never).
    #[serde(default)]
    pub set_at: i64,
    #[serde(default)]
    pub current: Option<RotationStep>,
    #[serde(default)]
    pub unacked: Vec<SetNotice>,
    /// After a failed escrow.
    #[serde(default)]
    pub backoff: Option<Backoff>,
    /// The last on-demand rotation (at most one per 5 minutes).
    #[serde(default)]
    pub last_request: i64,
    /// A rotation must follow (an `unknown` outcome, a password changed by someone else, on request).
    #[serde(default)]
    pub due_now: Option<String>,
}

/// A domain join the agent made or tries (16.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JoinRecord {
    pub owner: i64,
    pub domain: String,
    /// The boot the agent joined in: `waiting_restart` until the next.
    #[serde(default)]
    pub joined_boot: Option<i64>,
    #[serde(default)]
    pub backoff: Option<Backoff>,
    #[serde(default)]
    pub last_attempt: i64,
    /// The revision and secret version the backoff counts for; a new one ends the wait.
    #[serde(default)]
    pub attempt_of: (i64, i64),
    /// When no domain controller was found last (tried again 15 minutes later).
    #[serde(default)]
    pub no_dc_at: i64,
    #[serde(default)]
    pub no_dc_detail: String,
    /// The domain refused the join account's sign-in at the last attempt.
    #[serde(default)]
    pub credentials_refused: bool,
}

/// The name a `device_name` part gave the device (16.20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NameRecord {
    pub owner: i64,
    pub revision: i64,
    /// The name worked out for this revision; empty when it could not be.
    pub name: String,
    #[serde(default)]
    pub error: String,
    /// The text of `{random4}` for this revision.
    #[serde(default)]
    pub random4: String,
    /// The boot the name was set in: `waiting_restart` until the active name is the new one.
    #[serde(default)]
    pub set_boot: Option<i64>,
    #[serde(default)]
    pub done: bool,
    #[serde(default)]
    pub backoff: Option<Backoff>,
    /// The `secret_version` of the join part last tried for a rename in the domain (16.20).
    #[serde(default)]
    pub join_secret: i64,
    /// The domain refused the join account's sign-in at the last attempt.
    #[serde(default)]
    pub credentials_refused: bool,
}

/// A restart that parts wait for (16.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartWait {
    /// The boot the wait began in: a restart since ends it.
    pub boot: i64,
    pub mode: RestartMode,
    #[serde(default)]
    pub time: Option<(u8, u8)>,
    pub message: String,
    pub item_ids: Vec<i64>,
    /// When the wait began (Unix seconds).
    pub since: i64,
    /// When the restart was asked of Windows (Unix seconds). A restart someone stopped is asked again an hour later.
    #[serde(default)]
    pub started_at: Option<i64>,
}

/// What the agent remembers per configuration, for reports and events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ItemMeta {
    /// The configuration (bundle) the item, a part of it, belongs to.
    #[serde(default)]
    pub configuration_id: i64,
    pub name: String,
    pub type_name: String,
    pub revision: i64,
    /// The state and detail last reported, so events are sent once per change (also across restarts).
    pub last_state: Option<ItemState>,
    pub last_detail: String,
    /// The revision `applied` was last reached at, and when.
    pub applied_revision: i64,
    pub applied_at: Option<String>,
    pub drift_corrections: u64,
    pub last_drift_at: Option<String>,
    /// Keys that are contested now.
    pub contested: BTreeSet<String>,
    /// The last report, sent again until the next pass (after a restart, too).
    pub last_report: Option<ItemReport>,
}

/// One drift correction, for the contested rule (three within 24 hours).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftMark {
    pub owner: i64,
    pub key: String,
    /// The user SID for user scope, empty for the machine: three users who each change their own value once do not
    /// make a key contested.
    #[serde(default)]
    pub scope: String,
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Ledger {
    /// 32 random bytes in hex: the key Wi-Fi key HMACs are made with.
    pub hmac_key: String,
    /// `HKLM` values and list keys.
    pub machine: Vec<ValueRecord>,
    pub wifi: Vec<WifiRecord>,
    /// Per user SID, and [`DEFAULT_MOUNT`] for the default profile.
    pub users: BTreeMap<String, Vec<ValueRecord>>,
    pub items: BTreeMap<i64, ItemMeta>,
    pub drift: Vec<DriftMark>,
    /// Places that are not registry values.
    pub places: Vec<PlaceRecord>,
    /// Check-and-fix parts.
    pub scripts: BTreeMap<i64, ScriptRecord>,
    pub ntp: Option<NtpCheck>,
    /// Stage 3 objects (16.32).
    pub objects: Vec<ObjectRecord>,
    /// Local administrator passwords (16.21), by part.
    pub rotations: BTreeMap<i64, RotationRecord>,
    pub join: Option<JoinRecord>,
    pub device_name: Option<NameRecord>,
    pub restart: Option<RestartWait>,
    /// Default printers set per part: the revision and the users done (16.24).
    pub default_printers: BTreeMap<i64, (i64, BTreeSet<String>)>,
    /// Outbound block rules removed again (the agent could not reach the server after adding them, or stopped
    /// before it checked): rule name → the part's revision and why. Not added again until the part changes (16.27).
    pub firewall_rolled_back: BTreeMap<String, (i64, String)>,
    /// Outbound block rules added but not yet seen to leave the agent's connection alone: rule name → (part, key,
    /// revision). Written before the rules are added; one still here when a pass starts is removed (16.27).
    pub firewall_unverified: BTreeMap<String, (i64, String, i64)>,
    /// Whether outbound block rules cut the agent off later (16.27, `engine/firewall_watch.rs`).
    pub firewall_watch: FirewallWatch,
    /// Report-only parts (16.38).
    pub observed: BTreeMap<i64, Observed>,
}

impl Ledger {
    /// Reads the ledger. A missing file is an empty ledger. A file that is too large or not a ledger is set aside as
    /// `configurations.json.unreadable` and the agent starts over (it can no longer undo what it recorded). Any other
    /// error (the file is in use, say) is `Err`: nothing may run, and above all nothing may be saved over the file,
    /// until it can be read.
    pub fn load(path: &Path) -> Result<Ledger, String> {
        let set_aside = |why: &str| -> Result<Ledger, String> {
            let aside = path.with_extension("json.unreadable");
            match std::fs::rename(path, &aside) {
                Ok(()) => {
                    log::error!(target: "configs", "{} {why}; it was set aside as {} and configurations start over", path.display(), aside.display());
                    Ok(Ledger::default())
                }
                Err(e) => Err(format!("it {why} and could not be set aside: {e}")),
            }
        };
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ledger::default()),
            Err(e) => return Err(e.to_string()),
        };
        if meta.len() > MAX_LEDGER_BYTES {
            return set_aside("is too large");
        }
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ledger::default()),
            Err(e) => return Err(e.to_string()),
        };
        match serde_json::from_slice(&bytes) {
            Ok(l) => Ok(l),
            Err(e) => set_aside(&format!("cannot be read ({e})")),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        kajigger_common::files::write_json_atomic(path, self)
    }

    /// The records of one hive.
    pub fn records(&self, hive: &Hive) -> &[ValueRecord] {
        match hive {
            Hive::Machine => &self.machine,
            Hive::User(name) => self.users.get(name).map(Vec::as_slice).unwrap_or(&[]),
        }
    }

    pub fn records_mut(&mut self, hive: &Hive) -> &mut Vec<ValueRecord> {
        match hive {
            Hive::Machine => &mut self.machine,
            Hive::User(name) => self.users.entry(name.clone()).or_default(),
        }
    }

    /// Whether anything is still recorded for a configuration.
    pub fn holds(&self, owner: i64) -> bool {
        self.machine.iter().any(|r| r.owner == owner && !r.keep)
            || self.wifi.iter().any(|r| r.owner == owner)
            || self.users.values().flatten().any(|r| r.owner == owner && !r.keep)
            || self.places.iter().any(|r| r.owner == owner && !r.keep)
            || self.objects.iter().any(|r| r.owner == owner && (!r.existed || r.prior.is_some()))
            || self
                .rotations
                .get(&owner)
                .is_some_and(|r| r.current.is_some() || !r.unacked.is_empty())
    }

    /// Keeps drift marks of the last 24 hours, and says whether a key had [`super::engine::CONTESTED_AFTER`] of them
    /// in one scope (the machine, or one user).
    pub fn contested(&mut self, owner: i64, key: &str, now: i64) -> bool {
        self.drift.retain(|d| now - d.at < 24 * 3600);
        let mut per_scope: BTreeMap<&str, usize> = BTreeMap::new();
        for d in self.drift.iter().filter(|d| d.owner == owner && d.key == key) {
            *per_scope.entry(d.scope.as_str()).or_default() += 1;
        }
        per_scope.values().any(|n| *n >= super::engine::CONTESTED_AFTER)
    }

    /// Forgets empty user entries.
    pub fn tidy(&mut self) {
        self.users.retain(|_, v| !v.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-ledger-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir.join("configurations.json")
    }

    #[test]
    fn a_missing_ledger_is_empty() {
        let path = scratch();
        assert_eq!(Ledger::load(&path), Ok(Ledger::default()));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_ledger_that_is_not_one_is_set_aside_before_starting_over() {
        let path = scratch();
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(Ledger::load(&path), Ok(Ledger::default()));
        assert!(!path.exists());
        assert_eq!(std::fs::read(path.with_extension("json.unreadable")).unwrap(), b"{ not json");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_ledger_that_is_too_large_is_set_aside() {
        let path = scratch();
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_LEDGER_BYTES + 1).unwrap();
        drop(f);
        assert_eq!(Ledger::load(&path), Ok(Ledger::default()));
        assert!(!path.exists() && path.with_extension("json.unreadable").exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn a_ledger_in_use_is_an_error_and_stays_where_it_is() {
        use std::os::windows::fs::OpenOptionsExt;
        let path = scratch();
        std::fs::write(&path, b"{}").unwrap();
        let lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert!(Ledger::load(&path).is_err());
        drop(lock);
        assert!(path.exists() && !path.with_extension("json.unreadable").exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn priors_keep_only_small_values() {
        assert_eq!(Prior::of_value(None), Prior::Absent);
        assert_eq!(Prior::of_value(Some(&RegData::Dword(1))), Prior::Value { data: RegData::Dword(1) });
        let small = RegData::Sz("x".repeat(MAX_PRIOR_TEXT_BYTES));
        assert_eq!(Prior::of_value(Some(&small)), Prior::Value { data: small.clone() });
        let big = RegData::Sz("x".repeat(MAX_PRIOR_TEXT_BYTES + 1));
        assert_eq!(Prior::of_value(Some(&big)), Prior::Unrestorable);
        let raw = RegData::Raw { ty: 3, hex: "00".into() };
        assert_eq!(Prior::of_value(Some(&raw)), Prior::Value { data: raw.clone() });
        let link = RegData::Raw { ty: 6, hex: "00".into() };
        assert_eq!(Prior::of_value(Some(&link)), Prior::Unrestorable);
        let big = RegData::Raw { ty: 3, hex: "00".repeat(MAX_PRIOR_TEXT_BYTES + 1) };
        assert_eq!(Prior::of_value(Some(&big)), Prior::Unrestorable);
        let list = vec![("1".to_string(), small)];
        assert_eq!(Prior::of_list(Some(&list)), Prior::List { values: list.clone() });
        let many: Vec<_> = (0..=MAX_PRIOR_LIST).map(|i| (i.to_string(), RegData::Dword(0))).collect();
        assert_eq!(Prior::of_list(Some(&many)), Prior::Unrestorable);
        assert_eq!(Prior::of_list(Some(&[("1".to_string(), big)])), Prior::Unrestorable);
    }
}
