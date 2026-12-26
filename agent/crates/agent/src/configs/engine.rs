//! One configurations pass (16.1 to 16.4, 16.32): compares what the items want with what the device has and the ledger
//! remembers, writes what differs, undoes what is no longer wanted, and works out each item's report and events.
//!
//! Everything here is synchronous and reaches Windows only through [`System`], so tests run it against a fake
//! machine. A pass runs on a blocking thread; asking the server for a secret blocks it for at most 30 seconds.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use serde_json::{json, Value};

use kajigger_common::configs::{
    wifi_password_ok, BrowserSettings, ConfigBody, ConfigItem, FirefoxSettings, ItemReport, ItemState, KeyReport,
    PolicyLevel, PolicyValue, RegValueData, ScriptSettings, SecretText, TaskbarMode, TaskbarSetting, TaskbarSettings,
    UserReport, WifiSettings, FIREFOX_POLICY_KEY, MAX_DETAIL_CHARS, MAX_REPORT_KEYS, MAX_REPORT_USERS, MAX_WARNINGS,
    MAX_WARNING_CHARS, MODE_REPORT,
};

use super::desires::{self, Files};
use kajigger_common::protocol::Severity;
use kajigger_common::validate::clean_text;

use super::ledger::{
    Backoff, DriftMark, ItemMeta, Ledger, NtpCheck, PlaceRecord, Prior, ScriptRecord, ValueRecord, WifiRecord, Written,
};
use super::sys::{is_jit_account, Checked, Hive, Place, RegData, System, WlanError, CLASSES_SUFFIX, DEFAULT_MOUNT, USER_KEYS};
use super::wifi;

mod firewall_profiles;
pub(super) mod firewall_watch;
mod report;
mod stage3;
pub use firewall_watch::{restore_firewall, watch_firewall, Looked, Way};
pub(super) use report::may_be_secret;
#[allow(unused_imports)]
pub use stage3::{blocks_agent, blocks_dhcp, generate_password, restart_due, rule_name, verify_self_signed};

/// Corrections of one key within 24 hours that make it contested (16.34).
pub const CONTESTED_AFTER: usize = 3;

/// How long a Wi-Fi profile waits for an interface that is not here before its removal there is given up.
pub const WIFI_GIVE_UP_AFTER: i64 = 30 * 24 * 3600;
/// Backoff after `WlanSetProfile` failed on an interface: 15 minutes, doubling to 6 hours.
pub const WIFI_BACKOFF_FIRST: i64 = 15 * 60;
pub const WIFI_BACKOFF_MAX: i64 = 6 * 3600;

/// The first Windows 11 build: `start_alignment` does not exist before it.
pub const WINDOWS_11_BUILD: u32 = 22000;

/// The browser warning of 16.3.
pub const NOT_JOINED_WARNING: &str = "This device is not domain-joined or managed, so Chrome, Edge, and Brave ignore some \
     policies here (for example the homepage and startup pages).";

/// Why a secret could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// No answer (offline, or not in time): the item waits.
    Unavailable,
    /// The server said why not: the item fails with that text.
    Refused(String),
}

/// What the pass asks of the server (16.33, 16.35).
pub trait Secrets {
    /// Asks for the secret of one item (a configuration part).
    fn fetch(&self, item_id: i64, secret_version: i64) -> Result<SecretText, SecretError>;
    /// Asks for one named value of an item's secret (`password`, `psk`).
    fn fetch_named(&self, item_id: i64, secret_version: i64, name: &str) -> Result<SecretText, SecretError> {
        if name == "password" {
            self.fetch(item_id, secret_version)
        } else {
            Err(SecretError::Unavailable)
        }
    }
    /// Whether the live connection is up (a rotation waits for it, 16.21).
    fn online(&self) -> bool {
        false
    }
    /// Sends a password for escrow and waits until the server says it stored it: resent every 20 seconds, for up to
    /// 2 minutes. `Refused` carries the server's error.
    fn escrow(&self, _message: &kajigger_common::configs::AdminPasswordEscrow) -> Result<(), SecretError> {
        Err(SecretError::Unavailable)
    }
    /// Sends a rotation's outcome (live only; resent at each pass until acknowledged).
    fn send_set(&self, _message: &kajigger_common::configs::AdminPasswordSet) {}
    /// Whether the agent reaches the server with a fresh connection (a new TCP and TLS handshake, not the live
    /// connection, which can look up for 90 seconds after packets stop) within this long (16.27).
    fn reaches_server(&self, _within: std::time::Duration) -> bool {
        false
    }
}

/// An event to send.
#[derive(Debug, Clone, PartialEq)]
pub struct Ev {
    pub severity: Severity,
    pub message: String,
    pub data: Value,
}

/// What a pass leaves to its caller.
#[derive(Debug, Default)]
pub struct Outcome {
    pub reports: Vec<ItemReport>,
    pub events: Vec<Ev>,
    /// Users whose loaded hive was written: their tray is told (16.35).
    pub notify_sids: BTreeSet<String>,
    /// Of those, users whose desktop wallpaper was written (16.11).
    pub wallpaper_sids: BTreeSet<String>,
    /// Check-and-fix runs that are due (16.8); the caller runs them outside the pass.
    pub scripts_due: Vec<ScriptJob>,
    /// Questions for users' trays (16.23, 16.24), asked by the caller after the pass.
    pub tray: Vec<TrayAsk>,
}

/// A question for a user's tray after the pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAsk {
    /// Connect these letters (from the user's own registry) and disconnect these `(letter, path)`.
    Drives { sid: String, account: String, owners: Vec<(String, i64)>, connect: Vec<String>, disconnect: Vec<(String, String)> },
    /// Make a printer the user's default.
    DefaultPrinter { sid: String, account: String, item_id: i64, revision: i64, printer: String },
}

/// What a tray answered, for the next pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayResult {
    pub item_id: i64,
    pub revision: i64,
    pub sid: String,
    pub account: String,
    /// `printer:default`, or `drive:<letter>`.
    pub key: String,
    pub error: Option<String>,
}

/// The lockdown (4.1), as the part that keeps Windows Firewall on sees it (16.37).
pub trait Isolation: Send + Sync {
    /// Runs `f` unless the device is isolated, and lets nothing isolate or release it meanwhile. `false` when it is
    /// isolated and `f` did not run.
    fn while_released(&self, f: &mut dyn FnMut()) -> bool;
}

/// The device's [`Isolation`]; the default is a device that is never isolated.
#[derive(Clone, Default)]
pub struct IsolationGate(pub Option<Arc<dyn Isolation>>);

impl IsolationGate {
    fn while_released(&self, f: &mut dyn FnMut()) -> bool {
        match &self.0 {
            Some(gate) => gate.while_released(f),
            None => {
                f();
                true
            }
        }
    }
}

impl std::fmt::Debug for IsolationGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IsolationGate({})", self.0.is_some())
    }
}

/// What a pass gets besides the items: the state of library images (16.11) and finished check-and-fix runs (16.8).
#[derive(Debug, Default)]
pub struct Inputs {
    pub files: Files,
    pub script_results: Vec<ScriptResult>,
    /// `configurations_retry`: every check-and-fix part runs again, and a domain join waiting out its backoff is
    /// tried when its last attempt is 15 minutes old (16.19).
    pub retry_scripts: bool,
    /// Answers of users' trays since the last pass.
    pub tray_results: Vec<TrayResult>,
    /// `admin_password_set_ack`s since the last pass: item and rotation.
    pub set_acks: BTreeSet<(i64, String)>,
    /// `admin_password_rotate` since the last pass, by item.
    pub rotate: BTreeSet<i64>,
    /// Where the agent's connection goes (the server's addresses and port, TCP), for the firewall check (16.27).
    pub server: Vec<std::net::SocketAddr>,
    /// ITKJ Remote's rendezvous and relay servers (TCP) and rendezvous server (UDP) while remote control is on.
    pub remote_tcp: Vec<std::net::SocketAddr>,
    pub remote_udp: Vec<std::net::SocketAddr>,
    /// The agent's own executable.
    pub agent_exe: String,
    /// Whether the device is isolated, asked when the firewall's profiles are due (16.37).
    pub isolation: IsolationGate,
}

/// A check-and-fix run that ended (16.8).
#[derive(Debug, Clone, PartialEq)]
pub struct ScriptResult {
    pub item_id: i64,
    pub revision: i64,
    /// `""` for SYSTEM, else the user's SID.
    pub scope: String,
    pub account: String,
    pub session: u32,
    pub state: ItemState,
    pub detail: String,
    /// The fix ran and the verification passed.
    pub fixed: bool,
    pub at: i64,
    /// It ran for a report-only item (16.38): the check alone.
    pub report: bool,
}

/// A check-and-fix run the pass found due.
#[derive(Debug, Clone, PartialEq)]
pub struct ScriptJob {
    pub item_id: i64,
    pub revision: i64,
    pub scope: String,
    pub account: String,
    /// The user's session (`run_as: "user"`).
    pub session: Option<u32>,
    pub settings: kajigger_common::configs::ScriptSettings,
    /// For a report-only item (16.38): the check runs, the fix never does.
    pub report: bool,
}

/// A check is due this long before its period ends, so an hourly pass that runs a little early does not skip it.
const SCRIPT_SLACK: i64 = 300;

/// Saves the ledger; the pass makes no change it could not record first.
pub type Persist<'a> = &'a mut dyn FnMut(&Ledger) -> io::Result<()>;

#[derive(Default)]
struct Status {
    /// Set for an item that could not be used at all.
    explicit: Option<(ItemState, String)>,
    keys: BTreeMap<String, (ItemState, String)>,
    /// Per user SID: account, state, detail.
    users: BTreeMap<String, (String, ItemState, String)>,
    warnings: Vec<String>,
    /// The item applies to user profiles but none exists yet.
    no_users: bool,
    /// Per key, a fixed word for the server (16.34).
    /// Key → the reason word and the `secret_version` it concerns (16.34).
    reasons: BTreeMap<String, (String, Option<i64>)>,
    /// `admin_password` items (16.21).
    rotation: Option<kajigger_common::configs::RotationReport>,
}

/// The machine work left for the end of a pass.
struct Later {
    places: Vec<PlaceDesire>,
    services: Vec<(i64, String, String, bool)>,
    ntp: Vec<(i64, Vec<String>)>,
    ntp_written: bool,
}

/// A value or list key an item wants.
#[derive(Debug, Clone)]
pub struct Desire {
    pub owner: i64,
    pub key: String,
    pub path: String,
    pub name: Option<String>,
    pub want: Written,
    pub once: bool,
    /// A goal state (16.5): never undone.
    pub keep: bool,
    /// Windows applies it at the next restart.
    pub restart: bool,
    /// Keys to delete when left empty (see [`ValueRecord::prune`]).
    pub prune: u8,
}

impl Desire {
    pub fn value(owner: i64, key: &str, path: &str, name: &str, data: RegData) -> Desire {
        Desire {
            owner,
            key: key.to_string(),
            path: path.to_string(),
            name: Some(name.to_string()),
            want: Written::Value { data },
            once: false,
            keep: false,
            restart: false,
            prune: 0,
        }
    }
}

/// A place that is not a registry value an item wants (see [`Place`]).
#[derive(Debug, Clone)]
pub struct PlaceDesire {
    pub owner: i64,
    pub key: String,
    pub place: Place,
    pub want: Value,
    /// Set once per revision (`revision`), then left as it is.
    pub once: bool,
    pub keep: bool,
    pub revision: i64,
    /// A place the device does not have counts as done (SMB1 that Windows no longer has, 16.14).
    pub absent_ok: bool,
}

/// What became of one desire or undo.
struct Done {
    owner: i64,
    key: String,
    state: ItemState,
    detail: String,
    /// The value that was there before could not be kept (see [`Prior::Unrestorable`]).
    unrestorable: Option<String>,
    /// Something was written for it.
    wrote: bool,
}

/// Runs one pass. `now` is in Unix seconds. The permit shows the agent is not in safe mode.
///
/// Report-only items (16.38) are left out of the part that changes the device, as if they were not listed: what the
/// ledger holds for them is undone there. They are then compared by [`report`], which cannot write.
#[allow(clippy::too_many_arguments)]
pub fn run(
    permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: Persist<'_>,
    items: &[ConfigItem],
    secrets: &dyn Secrets,
    inputs: &Inputs,
    now: i64,
) -> Outcome {
    let applied: Cow<'_, [ConfigItem]> = if items.iter().any(|i| i.report) {
        Cow::Owned(items.iter().filter(|i| !i.report).cloned().collect())
    } else {
        Cow::Borrowed(items)
    };
    let mut outcome = enforce(permit, sys, ledger, &mut *persist, &applied, secrets, inputs, now);
    report::run(sys, ledger, persist, items, inputs, now, &mut outcome);
    outcome
}

/// The part of a pass that changes the device; `items` holds no report-only item.
#[allow(clippy::too_many_arguments)]
fn enforce(
    _permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: Persist<'_>,
    items: &[ConfigItem],
    secrets: &dyn Secrets,
    inputs: &Inputs,
    now: i64,
) -> Outcome {
    let files = &inputs.files;
    let mut pass = Pass {
        sys,
        reg: Checked(sys),
        ledger,
        persist,
        secrets,
        files,
        now,
        status: BTreeMap::new(),
        frozen: BTreeSet::new(),
        held: BTreeSet::new(),
        unreported: BTreeSet::new(),
        outcome: Outcome::default(),
    };
    for item in items {
        let status = pass.status.entry(item.id).or_default();
        if let Err(e) = &item.body {
            status.explicit = Some((ItemState::Failed, e.clone()));
            // Its earlier changes stay as they are until it can be read again.
            pass.frozen.insert(item.id);
        }
    }
    // The order of 16.18.
    pass.certificates(items);
    pass.wifi(items);
    pass.vpn(items);
    pass.admin_passwords(items, inputs);
    pass.local_groups(items);
    pass.firewall(items, inputs);
    pass.rdp_firewall(items);
    pass.firewall_profiles(items, inputs);
    pass.printers(items);
    let later = pass.machine(items);
    pass.users(items, inputs);
    pass.printer_users(items, inputs);
    let new_name = pass.device_name(items);
    pass.domain_join(items, inputs, new_name);
    // Places that are not registry values last: some (features) take minutes.
    pass.places(&later.places, items);
    pass.services(&later.services);
    pass.time_servers(&later.ntp, later.ntp_written);
    pass.scripts(items, inputs);
    pass.restart_decision(items);
    pass.finish(items);
    pass.ledger.tidy();
    let _ = pass.save();
    pass.outcome
}

struct Pass<'a> {
    sys: &'a dyn System,
    reg: Checked<'a>,
    ledger: &'a mut Ledger,
    persist: Persist<'a>,
    secrets: &'a dyn Secrets,
    files: &'a Files,
    now: i64,
    status: BTreeMap<i64, Status>,
    /// Items whose changes are left alone this pass (they could not be read).
    frozen: BTreeSet<i64>,
    /// `(owner, key)` whose recorded changes are left alone this pass (a guard, an image on its way).
    held: BTreeSet<(i64, String)>,
    /// Check-and-fix parts that have not run at their revision yet: left out of the report (16.8).
    unreported: BTreeSet<i64>,
    outcome: Outcome,
}

fn short(e: &io::Error) -> String {
    clean_text(&e.to_string(), 200, false)
}

fn now_text(now: i64) -> Option<String> {
    kajigger_common::timefmt::unix_to_rfc3339(now)
}

fn list_matches(current: &Option<Vec<(String, RegData)>>, items: &[String]) -> bool {
    let Some(values) = current else { return false };
    values.len() == items.len()
        && items.iter().enumerate().all(|(i, item)| {
            let name = (i + 1).to_string();
            values
                .iter()
                .any(|(n, d)| n.eq_ignore_ascii_case(&name) && *d == RegData::Sz(item.clone()))
        })
}

fn list_values(items: &[String]) -> Vec<(String, RegData)> {
    items
        .iter()
        .enumerate()
        .map(|(i, item)| ((i + 1).to_string(), RegData::Sz(item.clone())))
        .collect()
}

impl Pass<'_> {
    fn save(&mut self) -> io::Result<()> {
        let r = (self.persist)(self.ledger);
        if let Err(e) = &r {
            log::error!(target: "configs", "the configurations ledger could not be saved: {e}");
        }
        r
    }

    fn status(&mut self, id: i64) -> &mut Status {
        self.status.entry(id).or_default()
    }

    fn name_of(&self, id: i64, items: &[ConfigItem]) -> String {
        items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.name.clone())
            .or_else(|| self.ledger.items.get(&id).map(|m| m.name.clone()))
            .unwrap_or_default()
    }

    /// The configuration (bundle) an item belongs to, from the policy or else the ledger.
    fn bundle_of(&self, id: i64, items: &[ConfigItem]) -> i64 {
        items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.configuration_id)
            .or_else(|| self.ledger.items.get(&id).map(|m| m.configuration_id))
            .unwrap_or(0)
    }

    fn drifted(&mut self, owner: i64, key: &str, scope: &str, items: &[ConfigItem]) {
        self.ledger.drift.push(DriftMark {
            owner,
            key: key.to_string(),
            scope: scope.to_string(),
            at: self.now,
        });
        let at = now_text(self.now);
        let meta = self.ledger.items.entry(owner).or_default();
        meta.drift_corrections += 1;
        meta.last_drift_at = at;
        let name = self.name_of(owner, items);
        let revision = items.iter().find(|i| i.id == owner).map(|i| i.revision).unwrap_or(0);
        self.outcome.events.push(Ev {
            severity: Severity::Warning,
            message: format!("Configuration \"{name}\": {key} had changed and was set again"),
            data: json!({ "action": "drift_corrected", "item_id": owner,
                          "configuration_id": self.bundle_of(owner, items), "revision": revision,
                          "name": name, "key": key, "detail": "" }),
        });
    }

    // ----------------------------------------------------------------------------------------- registry, any hive

    /// Brings one hive in line: undoes records nobody wants (except frozen owners'), then applies each desire.
    fn reconcile(&mut self, hive: &Hive, desires: &[Desire], items: &[ConfigItem]) -> (Vec<Done>, bool) {
        let mut done = Vec::new();
        let mut wrote = false;

        // Undone values Windows applies at the next restart wait for it (16.5); wanted again, they start afresh.
        let undone: Vec<ValueRecord> =
            self.ledger.records(hive).iter().filter(|r| r.undone_boot.is_some()).cloned().collect();
        for record in undone {
            let wanted = desires.iter().any(|d| record.same_place(&d.path, d.name.as_deref()));
            if wanted || !self.waits_for_restart(record.undone_boot) {
                self.ledger
                    .records_mut(hive)
                    .retain(|r| !r.same_place(&record.path, record.name.as_deref()));
                let _ = self.save();
            } else {
                done.push(Done {
                    unrestorable: None,
                    wrote: false,
                    owner: record.owner,
                    key: record.key.clone(),
                    state: ItemState::WaitingRestart,
                    detail: "Windows undoes this at the next restart".into(),
                });
            }
        }

        // Undo first, so a value moving between configurations is never undone after it was written.
        let stale: Vec<ValueRecord> = self
            .ledger
            .records(hive)
            .iter()
            .filter(|r| {
                r.undone_boot.is_none()
                    && !self.frozen.contains(&r.owner)
                    && !self.held.contains(&(r.owner, r.key.clone()))
                    && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref()))
            })
            .cloned()
            .collect();
        for record in stale {
            if record.keep {
                // A goal state stays as it is; only the record goes.
                self.ledger
                    .records_mut(hive)
                    .retain(|r| !r.same_place(&record.path, record.name.as_deref()));
                let _ = self.save();
                continue;
            }
            match self.undo(hive, &record) {
                Ok(true) if record.restart => {
                    wrote = true;
                    let boot = self.sys.boot_id();
                    if let Some(r) = self
                        .ledger
                        .records_mut(hive)
                        .iter_mut()
                        .find(|r| r.same_place(&record.path, record.name.as_deref()))
                    {
                        r.undone_boot = Some(boot);
                    }
                    let _ = self.save();
                    done.push(Done {
                        unrestorable: None,
                        wrote: true,
                        owner: record.owner,
                        key: record.key.clone(),
                        state: ItemState::WaitingRestart,
                        detail: "Windows undoes this at the next restart".into(),
                    });
                }
                Ok(changed) => {
                    wrote |= changed;
                    self.ledger
                        .records_mut(hive)
                        .retain(|r| !r.same_place(&record.path, record.name.as_deref()));
                    let _ = self.save();
                }
                Err(e) => done.push(Done {
                    unrestorable: None,
                    wrote: false,
                    owner: record.owner,
                    key: record.key.clone(),
                    state: ItemState::Removing,
                    detail: format!(
                        "could not undo {}: {}",
                        record.name.as_deref().unwrap_or(&record.path),
                        short(&e)
                    ),
                }),
            }
        }

        for d in desires {
            let (state, detail, changed) = self.apply(hive, d, items);
            wrote |= changed;
            let unrestorable = self
                .ledger
                .records(hive)
                .iter()
                .find(|r| r.same_place(&d.path, d.name.as_deref()) && r.prior == Prior::Unrestorable)
                .map(|r| {
                    format!(
                        "the earlier value of {} could not be kept (too large, of another type, or possibly a secret); removing this configuration deletes it",
                        r.name.as_deref().unwrap_or(&r.path)
                    )
                });
            done.push(Done {
                owner: d.owner,
                key: d.key.clone(),
                state,
                detail,
                unrestorable,
                wrote: changed,
            });
        }
        (done, wrote)
    }

    fn read(&self, hive: &Hive, path: &str, name: Option<&str>) -> io::Result<CurrentValue> {
        read_value(&self.reg, hive, path, name)
    }

    fn holds(current: &CurrentValue, want: &Written) -> bool {
        match (current, want) {
            (CurrentValue::Value(v), Written::Value { data }) => v.as_ref() == Some(data),
            (CurrentValue::List(l), Written::List { items }) => list_matches(l, items),
            (CurrentValue::Value(v), Written::Absent) => v.is_none(),
            _ => false,
        }
    }

    fn write(&self, hive: &Hive, path: &str, name: Option<&str>, want: &Written, prune: u8) -> io::Result<()> {
        match (name, want) {
            (Some(n), Written::Value { data }) => self.reg.set(hive, path, n, data),
            (None, Written::List { items }) => self.reg.replace_values(hive, path, &list_values(items)),
            (Some(n), Written::Absent) => {
                self.reg.delete(hive, path, n)?;
                self.prune(hive, path, prune)
            }
            _ => Err(io::Error::other("a list cannot be written as one value")),
        }
    }

    /// Deletes `levels` keys from `path` upward while they are empty.
    fn prune(&self, hive: &Hive, path: &str, levels: u8) -> io::Result<()> {
        let mut p = path.to_string();
        for _ in 0..levels {
            self.reg.delete_key_if_empty(hive, &p)?;
            match p.rfind('\\') {
                Some(i) => p.truncate(i),
                None => break,
            }
        }
        Ok(())
    }

    /// Undoes one record: puts back what was there before, while the place still holds what was written.
    /// `Ok(true)` when something was changed.
    fn undo(&mut self, hive: &Hive, record: &ValueRecord) -> io::Result<bool> {
        let current = self.read(hive, &record.path, record.name.as_deref())?;
        if !Self::holds(&current, &record.written) {
            // Someone changed it since: theirs stays. A key that is gone (a network adapter removed since, 16.14)
            // reads as changed too, so undo never creates it again; the caller drops the record.
            return Ok(false);
        }
        match (&record.prior, record.name.as_deref()) {
            // A deleted value that was not there before: nothing to put back.
            (Prior::Absent | Prior::Unrestorable, Some(_)) if record.written == Written::Absent => return Ok(false),
            (Prior::Absent, Some(n)) => {
                self.reg.delete(hive, &record.path, n)?;
                self.prune(hive, &record.path, record.prune)?;
            }
            (Prior::Value { data }, Some(n)) => self.reg.set(hive, &record.path, n, data)?,
            (Prior::Absent, None) => {
                self.reg.replace_values(hive, &record.path, &[])?;
                self.reg.delete_key_if_empty(hive, &record.path)?;
                if let Some((above, _)) = record.path.rsplit_once('\\') {
                    self.prune(hive, above, record.prune)?;
                }
            }
            (Prior::List { values }, None) => self.reg.replace_values(hive, &record.path, values)?,
            (Prior::Unrestorable, Some(n)) => self.reg.delete(hive, &record.path, n)?,
            (Prior::Unrestorable, None) => {
                self.reg.replace_values(hive, &record.path, &[])?;
                self.reg.delete_key_if_empty(hive, &record.path)?;
            }
            _ => return Err(io::Error::other("the ledger record is inconsistent")),
        }
        Ok(true)
    }

    /// Applies one desire. Returns its state, a detail, and whether something was written.
    fn apply(&mut self, hive: &Hive, d: &Desire, items: &[ConfigItem]) -> (ItemState, String, bool) {
        let label = d.name.clone().unwrap_or_else(|| d.path.rsplit('\\').next().unwrap_or("").to_string());
        let index = self
            .ledger
            .records(hive)
            .iter()
            .position(|r| r.same_place(&d.path, d.name.as_deref()));

        // A value set once stays as the user left it while what was written is still what is wanted.
        if d.once {
            if let Some(i) = index {
                let r = &self.ledger.records(hive)[i];
                if r.confirmed && r.written == d.want {
                    if r.owner != d.owner || r.key != d.key {
                        let r = &mut self.ledger.records_mut(hive)[i];
                        r.owner = d.owner;
                        r.key = d.key.clone();
                    }
                    return (ItemState::Applied, String::new(), false);
                }
            }
        }

        let current = match self.read(hive, &d.path, d.name.as_deref()) {
            Ok(c) => c,
            Err(e) => return (ItemState::Failed, format!("could not read {label}: {}", short(&e)), false),
        };
        let mut drift = false;
        match index {
            Some(i) => {
                let r = &mut self.ledger.records_mut(hive)[i];
                r.owner = d.owner;
                r.key = d.key.clone();
                if Self::holds(&current, &d.want) {
                    if !(r.confirmed && r.written == d.want) {
                        r.written = d.want.clone();
                        r.confirmed = true;
                        let _ = self.save();
                    }
                    return (ItemState::Applied, String::new(), false);
                }
                drift = r.confirmed && r.written == d.want && !d.once;
                r.written = d.want.clone();
                r.confirmed = false;
            }
            None => {
                // What was there before is kept as the prior, also when it already is what is wanted: undoing then
                // leaves it as it was.
                let prior = match &current {
                    CurrentValue::Value(v) => Prior::of_value(v.as_ref()),
                    CurrentValue::List(l) => Prior::of_list(l.as_deref()),
                };
                self.ledger.records_mut(hive).push(ValueRecord {
                    owner: d.owner,
                    key: d.key.clone(),
                    path: d.path.clone(),
                    name: d.name.clone(),
                    prior,
                    written: d.want.clone(),
                    confirmed: false,
                    keep: d.keep,
                    restart_boot: None,
                    prune: d.prune,
                    restart: d.restart,
                    undone_boot: None,
                });
                if Self::holds(&current, &d.want) {
                    let r = self.ledger.records_mut(hive).last_mut().expect("just pushed");
                    r.confirmed = true;
                    let _ = self.save();
                    return (ItemState::Applied, String::new(), false);
                }
            }
        }
        if let Err(e) = self.save() {
            return (
                ItemState::Failed,
                format!("the change to {label} could not be recorded on the device: {}", short(&e)),
                false,
            );
        }
        if let Err(e) = self.write(hive, &d.path, d.name.as_deref(), &d.want, d.prune) {
            return (ItemState::Failed, format!("could not change {label}: {}", short(&e)), false);
        }
        match self.read(hive, &d.path, d.name.as_deref()) {
            Ok(after) if Self::holds(&after, &d.want) => {}
            Ok(_) => return (ItemState::Failed, format!("Windows refused the change to {label}"), true),
            Err(e) => return (ItemState::Failed, format!("could not read {label} back: {}", short(&e)), true),
        }
        let boot = self.sys.boot_id();
        if let Some(r) = self
            .ledger
            .records_mut(hive)
            .iter_mut()
            .find(|r| r.same_place(&d.path, d.name.as_deref()))
        {
            r.confirmed = true;
            r.keep = d.keep;
            r.prune = d.prune;
            r.restart = d.restart;
            if d.restart {
                r.restart_boot = Some(boot);
            }
        }
        let _ = self.save();
        if drift {
            let scope = match hive {
                Hive::Machine => String::new(),
                Hive::User(sid) => sid.clone(),
            };
            self.drifted(d.owner, &d.key, &scope, items);
        }
        (ItemState::Applied, String::new(), true)
    }

    // ------------------------------------------------------------------------------------------- machine (HKLM)

    /// Marks a key's state, keeping the worse when several values or places share it.
    fn key_state(&mut self, owner: i64, key: &str, state: ItemState, detail: String) {
        let status = self.status(owner);
        let slot = status.keys.entry(key.to_string()).or_insert((state, detail.clone()));
        if state < slot.0 {
            *slot = (state, detail);
        }
    }

    fn warn(&mut self, owner: i64, warning: String) {
        let warnings = &mut self.status(owner).warnings;
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }

    /// Whether a change made during boot `b` still waits for the restart.
    /// Whether Windows has not started again since boot `b` (16.5). A boot counter that cannot be read now counts
    /// as no restart, so a state never clears without one.
    fn waits_for_restart(&self, b: Option<i64>) -> bool {
        b.is_some_and(|b| !restarted_since(self.sys.boot_id(), b))
    }

    fn machine(&mut self, items: &[ConfigItem]) -> Later {
        let want = desires::machine(self.sys, &self.reg, items, self.files);
        self.held.extend(want.held.iter().cloned());
        for (owner, key, state, detail) in &want.keys {
            self.key_state(*owner, key, *state, detail.clone());
        }
        for (owner, w) in &want.warnings {
            self.warn(*owner, w.clone());
        }

        let (done, _) = self.reconcile(&Hive::Machine, &want.desires, items);
        let mut any_applied = BTreeSet::new();
        let mut ntp_written = false;
        for d in done {
            if d.state == ItemState::Applied {
                any_applied.insert(d.owner);
            }
            if d.wrote && d.key == "time:ntp" {
                ntp_written = true;
            }
            if let Some(w) = &d.unrestorable {
                self.warn(d.owner, w.clone());
            }
            let mut state = d.state;
            let mut detail = d.detail;
            if state == ItemState::Applied {
                let pending = self
                    .ledger
                    .machine
                    .iter()
                    .filter(|r| r.owner == d.owner && r.key == d.key)
                    .any(|r| self.waits_for_restart(r.restart_boot));
                if pending {
                    state = ItemState::WaitingRestart;
                    detail = "Windows applies this at the next restart".into();
                }
            }
            self.key_state(d.owner, &d.key, state, detail);
        }
        // A restart that happened clears the marks.
        let boot = self.sys.boot_id();
        for r in self.ledger.machine.iter_mut() {
            if r.restart_boot.is_some_and(|b| restarted_since(boot, b)) {
                r.restart_boot = None;
            }
        }
        if !any_applied.is_empty() && !self.sys.joined() {
            for id in any_applied {
                if items.iter().any(|i| i.id == id && matches!(i.body, Ok(ConfigBody::Browser(_)))) {
                    self.status(id).warnings.push(NOT_JOINED_WARNING.to_string());
                }
            }
        }

        Later {
            places: want.places,
            services: want.services,
            ntp: want.ntp,
            ntp_written,
        }
    }

    /// Starts or stops services as items want (16.17). Not recorded: undo never stops a service.
    fn services(&mut self, wanted: &[(i64, String, String, bool)]) {
        for (owner, key, name, running) in wanted {
            let current = self
                .sys
                .place_read(&Place::Service { name: name.clone() })
                .ok()
                .flatten()
                .and_then(|v| v.get("running").and_then(Value::as_bool));
            let Some(is_running) = current else { continue };
            if is_running == *running {
                continue;
            }
            if let Err(e) = self.sys.service_control(name, *running) {
                self.key_state(*owner, key, ItemState::Failed, short(&e));
            }
        }
    }

    /// After time server settings changed, W32Time takes them; once a day the clock is compared (16.6).
    fn time_servers(&mut self, items: &[(i64, Vec<String>)], written: bool) {
        if written {
            if let Err(e) = self.sys.time_resync() {
                for (owner, _) in items {
                    self.warn(*owner, format!("the time service could not take the new settings: {}", short(&e)));
                }
            }
        }
        let Some((_, servers)) = items.first() else {
            self.ledger.ntp = None;
            return;
        };
        let due = written || self.ledger.ntp.as_ref().is_none_or(|c| self.now - c.at >= 24 * 3600);
        if due {
            let mut warning = Some("No NTP server answered.".to_string());
            for server in servers {
                if let Ok(offset) = self.sys.sntp_offset(server) {
                    warning = (offset.abs() > 60.0).then(|| {
                        format!(
                            "The clock is {} seconds {} {server}.",
                            offset.abs().round() as i64,
                            if offset > 0.0 { "behind" } else { "ahead of" }
                        )
                    });
                    break;
                }
            }
            self.ledger.ntp = Some(NtpCheck { at: self.now, warning });
        }
        if let Some(w) = self.ledger.ntp.as_ref().and_then(|c| c.warning.clone()) {
            for (owner, _) in items {
                self.warn(*owner, w.clone());
            }
        }
    }

    // ----------------------------------------------------------------------------------------- places (16.5)

    fn places(&mut self, wanted: &[PlaceDesire], items: &[ConfigItem]) {
        // Undone places Windows finishes at the next restart wait for it (16.5); wanted again, they start afresh.
        let undone: Vec<PlaceRecord> = self.ledger.places.iter().filter(|r| r.undone_boot.is_some()).cloned().collect();
        for r in undone {
            if wanted.iter().any(|d| d.place == r.place) || !self.waits_for_restart(r.undone_boot) {
                self.ledger.places.retain(|x| x.place != r.place);
                let _ = self.save();
            } else {
                self.key_state(r.owner, &r.key, ItemState::WaitingRestart, "Windows undoes this at the next restart".into());
            }
        }
        let mut stale: Vec<PlaceRecord> = self
            .ledger
            .places
            .iter()
            .filter(|r| {
                r.undone_boot.is_none()
                    && !self.frozen.contains(&r.owner)
                    && !self.held.contains(&(r.owner, r.key.clone()))
                    && !wanted.iter().any(|d| d.place == r.place)
            })
            .cloned()
            .collect();
        // Last changed, first undone: a service comes back before the ones that need it to start.
        stale.reverse();
        // Power values before the plan, so each is put back into its own plan before the old plan is active again.
        stale.sort_by_key(|r| matches!(r.place, Place::PowerPlan));
        for r in stale {
            match self.undo_place(&r) {
                Ok(true) => {
                    let boot = self.sys.boot_id();
                    if let Some(x) = self.ledger.places.iter_mut().find(|x| x.place == r.place) {
                        x.undone_boot = Some(boot);
                    }
                    let _ = self.save();
                    self.key_state(r.owner, &r.key, ItemState::WaitingRestart, "Windows undoes this at the next restart".into());
                }
                Ok(false) => {
                    self.ledger.places.retain(|x| x.place != r.place);
                    let _ = self.save();
                }
                Err(e) => self.key_state(
                    r.owner,
                    &r.key,
                    ItemState::Removing,
                    format!("could not undo {}: {}", place_label(&r.place), short(&e)),
                ),
            }
        }
        for d in wanted {
            let (state, detail) = self.apply_place(d, items);
            self.key_state(d.owner, &d.key, state, detail);
        }
    }

    /// Puts a place back; `true` when Windows finishes that at the next restart.
    fn undo_place(&mut self, r: &PlaceRecord) -> io::Result<bool> {
        if r.keep {
            return Ok(false);
        }
        let Some(prior) = &r.prior else { return Ok(false) };
        let Some(current) = self.sys.place_read(&r.place)? else { return Ok(false) };
        if !Place::holds(&current, &r.written) {
            // Changed since by someone else: theirs stays.
            return Ok(false);
        }
        let back = match (&r.place, prior) {
            // A service gets its start type back, and is started again if it ran before (never stopped).
            (Place::Service { name }, Value::Object(p)) => {
                if let Some(startup) = p.get("startup") {
                    self.sys.place_write(&r.place, &json!({ "startup": startup }))?;
                }
                let ran = p.get("running").and_then(Value::as_bool) == Some(true);
                let runs = current.get("running").and_then(Value::as_bool) == Some(true);
                if ran && !runs {
                    self.sys.service_control(name, true)?;
                }
                return Ok(false);
            }
            (Place::Feature { .. }, Value::String(s)) => json!(s.replace("enable_pending", "enabled").replace("disable_pending", "disabled")),
            (_, v) => v.clone(),
        };
        self.sys.place_write(&r.place, &back)
    }

    fn apply_place(&mut self, d: &PlaceDesire, items: &[ConfigItem]) -> (ItemState, String) {
        let label = place_label(&d.place);
        let index = self.ledger.places.iter().position(|r| r.place == d.place);
        if let Some(i) = index {
            let r = &self.ledger.places[i];
            let settled = r.confirmed && r.written == d.want;
            // A goal set once per revision, and a feature read at most once a day.
            let fresh_feature = d.place.slow() && self.now - r.checked_at < 24 * 3600;
            if settled && ((d.once && r.revision == d.revision) || fresh_feature) {
                let pending = self.waits_for_restart(r.restart_boot);
                let r = &mut self.ledger.places[i];
                r.owner = d.owner;
                r.key = d.key.clone();
                return if pending {
                    (ItemState::WaitingRestart, "Windows applies this at the next restart".into())
                } else {
                    (ItemState::Applied, String::new())
                };
            }
        }
        let current = match self.sys.place_read(&d.place) {
            Ok(Some(c)) => c,
            Ok(None) if d.absent_ok => {
                return (ItemState::Applied, absent_text(&d.place).into());
            }
            Ok(None) => return (ItemState::NotApplicable, not_here(&d.place)),
            Err(e) => return (ItemState::Failed, format!("could not read {label}: {}", short(&e))),
        };
        let mut drift = false;
        match index {
            Some(i) => {
                let restart_pending = self.waits_for_restart(self.ledger.places[i].restart_boot);
                let now = self.now;
                let r = &mut self.ledger.places[i];
                r.owner = d.owner;
                r.key = d.key.clone();
                r.keep = d.keep;
                if Place::holds(&current, &d.want) {
                    r.written = d.want.clone();
                    r.confirmed = true;
                    r.revision = d.revision;
                    r.checked_at = now;
                    let pending = Place::pending(&current) || restart_pending;
                    let _ = self.save();
                    return if pending {
                        (ItemState::WaitingRestart, "Windows applies this at the next restart".into())
                    } else {
                        (ItemState::Applied, String::new())
                    };
                }
                drift = r.confirmed && r.written == d.want && !d.once;
                r.written = d.want.clone();
                r.confirmed = false;
            }
            None => {
                self.ledger.places.push(PlaceRecord {
                    owner: d.owner,
                    key: d.key.clone(),
                    place: d.place.clone(),
                    prior: Some(current.clone()),
                    written: d.want.clone(),
                    confirmed: false,
                    keep: d.keep,
                    revision: d.revision,
                    restart_boot: None,
                    checked_at: self.now,
                    undone_boot: None,
                });
                if Place::holds(&current, &d.want) {
                    let r = self.ledger.places.last_mut().expect("just pushed");
                    r.confirmed = true;
                    let _ = self.save();
                    return if Place::pending(&current) {
                        (ItemState::WaitingRestart, "Windows applies this at the next restart".into())
                    } else {
                        (ItemState::Applied, String::new())
                    };
                }
            }
        }
        if let Err(e) = self.save() {
            return (
                ItemState::Failed,
                format!("the change to {label} could not be recorded on the device: {}", short(&e)),
            );
        }
        let restart = match self.sys.place_write(&d.place, &d.want) {
            Ok(r) => r,
            Err(e) => return (ItemState::Failed, format!("could not change {label}: {}", short(&e))),
        };
        if !restart {
            match self.sys.place_read(&d.place) {
                Ok(Some(after)) if Place::holds(&after, &d.want) => {}
                Ok(_) => return (ItemState::Failed, format!("Windows refused the change to {label}")),
                Err(e) => return (ItemState::Failed, format!("could not read {label} back: {}", short(&e))),
            }
        }
        let boot = self.sys.boot_id();
        let now = self.now;
        if let Some(r) = self.ledger.places.iter_mut().find(|r| r.place == d.place) {
            r.confirmed = true;
            r.revision = d.revision;
            r.checked_at = now;
            r.restart_boot = restart.then_some(boot);
        }
        let _ = self.save();
        if drift {
            self.drifted(d.owner, &d.key, "", items);
        }
        if restart {
            (ItemState::WaitingRestart, "Windows applies this at the next restart".into())
        } else {
            (ItemState::Applied, String::new())
        }
    }

    // ------------------------------------------------------------------------------------------------------- Wi-Fi

    fn wifi(&mut self, items: &[ConfigItem]) {
        let mut wanted: Vec<(&ConfigItem, &WifiSettings)> = Vec::new();
        for item in items {
            let Ok(ConfigBody::Wifi(w)) = &item.body else { continue };
            if item.skips(&w.key()) || wanted.iter().any(|(_, x)| x.key() == w.key()) {
                continue;
            }
            wanted.push((item, w));
        }
        if wanted.is_empty() && self.ledger.wifi.is_empty() {
            return;
        }
        let interfaces = self.sys.wlan_interfaces();
        let present: Vec<String> = interfaces.as_ref().map(|l| l.clone()).unwrap_or_default();
        // Profiles nobody wants any more.
        let stale: Vec<WifiRecord> = self
            .ledger
            .wifi
            .iter()
            .filter(|r| !self.frozen.contains(&r.owner) && !wanted.iter().any(|(_, w)| w.key() == r.key))
            .cloned()
            .collect();
        for record in stale {
            self.wifi_undo(record, &interfaces, &present, items);
        }
        for r in &mut self.ledger.wifi {
            if wanted.iter().any(|(_, w)| w.key() == r.key) {
                r.removing_since = None;
            }
        }

        for (item, w) in wanted {
            let (state, detail) = match wifi_adapters(&interfaces) {
                Err(no_wifi) => no_wifi,
                Ok(list) => match self.enterprise_check(w) {
                    Some(not_here) => not_here,
                    None => {
                        let device = wifi::for_device(w, self.sys.ad_joined());
                        self.wifi_one(item, &device, list, items)
                    }
                },
            };
            self.status(item.id).keys.insert(w.key(), (state, detail));
        }
    }

    /// Why an enterprise network (16.26) cannot be set here, if it cannot.
    fn enterprise_check(&self, w: &WifiSettings) -> Option<(ItemState, String)> {
        let e = w.eap.as_ref()?;
        if let Some(why) = enterprise_not_here(self.sys, w) {
            return Some((ItemState::NotApplicable, why.into()));
        }
        for t in &e.trusted_roots {
            match self.sys.cert_has(kajigger_common::configs::CertStore::Root, t) {
                Ok(true) => {}
                Ok(false) => {
                    return Some((
                        ItemState::Failed,
                        format!("the trusted root {}... is not on this device; add it with a certificates part", &t[..8]),
                    ))
                }
                Err(e) => return Some((ItemState::Failed, format!("could not read the Root store: {}", short(&e)))),
            }
        }
        None
    }

    /// Removes a profile from every interface it was set on. Interfaces that are not here now (an unplugged USB
    /// adapter, or every adapter while the WLAN service is stopped) keep the record, reported `removing`, until they
    /// are back; [`WIFI_GIVE_UP_AFTER`] after the removal began, the interfaces still left are given up with an
    /// info event.
    fn wifi_undo(
        &mut self,
        mut r: WifiRecord,
        interfaces: &Result<Vec<String>, WlanError>,
        present: &[String],
        items: &[ConfigItem],
    ) {
        let now = self.now;
        let since = *r.removing_since.get_or_insert(now);
        let mut error = None;
        if interfaces.is_ok() {
            for iface in present {
                match self.sys.wlan_delete(iface, &r.profile) {
                    Ok(()) => {
                        r.interfaces.remove(iface);
                        r.backoff.remove(iface);
                    }
                    Err(e) => error = Some(format!("could not delete the Wi-Fi profile {}: {}", r.profile, short(&e))),
                }
            }
        } else if let Err(WlanError::Other(e)) = interfaces {
            error = Some(format!("could not delete the Wi-Fi profile {}: {e}", r.profile));
        }
        let gone: Vec<String> = if now - since >= WIFI_GIVE_UP_AFTER {
            r.interfaces.iter().cloned().collect()
        } else {
            Vec::new()
        };
        if !gone.is_empty() {
            for i in &gone {
                r.interfaces.remove(i);
                r.backoff.remove(i);
            }
            let name = self.name_of(r.owner, items);
            let detail = format!(
                "the Wi-Fi profile {} was left on {} wireless adapter(s) not reachable in the 30 days since its removal began",
                r.profile,
                gone.len()
            );
            let revision = self.ledger.items.get(&r.owner).map(|m| m.revision).unwrap_or(0);
            self.outcome.events.push(Ev {
                severity: Severity::Info,
                message: format!("Configuration \"{name}\": {detail}"),
                data: json!({ "action": "removed", "item_id": r.owner,
                              "configuration_id": self.bundle_of(r.owner, items), "revision": revision,
                              "name": name, "key": r.key, "detail": detail }),
            });
            error = None;
        }
        let key = r.key.clone();
        let owner = r.owner;
        if r.interfaces.is_empty() && error.is_none() {
            self.ledger.wifi.retain(|x| x.key != key);
        } else {
            let waiting = r.interfaces.len();
            if let Some(slot) = self.ledger.wifi.iter_mut().find(|x| x.key == key) {
                *slot = r;
            }
            let detail = error.unwrap_or_else(|| {
                format!("waiting for {waiting} wireless adapter(s) that are not connected now")
            });
            self.status(owner).keys.insert(key, (ItemState::Removing, detail));
        }
        let _ = self.save();
    }

    fn hmac(&self, key: &str) -> String {
        let secret = hex_decode(&self.ledger.hmac_key).unwrap_or_default();
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        crate::library::hex(ring::hmac::sign(&k, key.as_bytes()).as_ref())
    }

    fn wifi_one(
        &mut self,
        item: &ConfigItem,
        w: &WifiSettings,
        interfaces: &[String],
        items: &[ConfigItem],
    ) -> (ItemState, String) {
        let key = w.key();
        let fields = wifi::fields_of(w);
        let record = self.ledger.wifi.iter().find(|r| r.key == key).cloned();
        // The record describes this revision's profile (the key it holds is this secret version's).
        let current = record
            .as_ref()
            .is_some_and(|r| r.fields == fields && r.secret_version == item.secret_version);
        let settled = current && record.as_ref().is_some_and(|r| r.confirmed);

        // Which interfaces differ, and whether that is drift.
        let mut differ = Vec::new();
        let mut drift = false;
        let mut existed = false;
        for iface in interfaces {
            let stored = match self.sys.wlan_get(iface, &w.ssid) {
                Ok(s) => s,
                Err(e) => return (ItemState::Failed, format!("could not read the Wi-Fi profile: {}", short(&e))),
            };
            let matches = match stored {
                None => false,
                Some(mut xml) => {
                    existed = true;
                    let s = wifi::read_profile(&xml);
                    kajigger_common::secret::wipe_string(&mut xml);
                    let key_ok = if !w.security.needs_password() {
                        s.key.is_none() && !s.key_protected
                    } else if s.key_protected {
                        // Cannot be compared (not running as SYSTEM): trust the record for this interface.
                        current && record.as_ref().is_some_and(|r| r.interfaces.contains(iface))
                    } else {
                        match (&s.key, record.as_ref().and_then(|r| r.key_hmac.as_ref())) {
                            (Some(k), Some(h)) => current && self.hmac(k) == *h,
                            _ => false,
                        }
                    };
                    s.fields == fields && key_ok
                }
            };
            if matches {
                // Matching again ends any wait on this interface.
                if let Some(r) = self.ledger.wifi.iter_mut().find(|r| r.key == key) {
                    r.backoff.remove(iface);
                }
            } else {
                if settled && record.as_ref().is_some_and(|r| r.interfaces.contains(iface)) {
                    drift = true;
                }
                differ.push(iface.clone());
            }
        }
        if differ.is_empty() {
            if let Some(r) = self.ledger.wifi.iter_mut().find(|r| r.key == key) {
                if r.owner != item.id || !r.confirmed {
                    r.owner = item.id;
                    r.confirmed = true;
                    let _ = self.save();
                }
            } else {
                // Already exactly as wanted, but the key was not checked against anything of ours: set it once.
                differ = interfaces.to_vec();
            }
        }
        if differ.is_empty() {
            return (ItemState::Applied, String::new());
        }

        // Interfaces where setting failed wait their turn; the secret is asked for only when something will be set.
        let now = self.now;
        let waiting: Vec<(String, Backoff)> = record
            .as_ref()
            .map(|r| {
                differ
                    .iter()
                    .filter_map(|i| r.backoff.get(i).filter(|b| b.next_at > now).map(|b| (i.clone(), b.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let to_set: Vec<String> = differ.iter().filter(|i| !waiting.iter().any(|(w, _)| w == *i)).cloned().collect();
        let backing_off = |waiting: &[(String, Backoff)]| -> Option<(ItemState, String)> {
            let (_, first) = waiting.iter().min_by_key(|(_, b)| b.next_at)?;
            let at = now_text(first.next_at).unwrap_or_default();
            Some((
                ItemState::Failed,
                format!(
                    "{} (on {} adapter(s); tried again after {at})",
                    first.error,
                    waiting.len()
                ),
            ))
        };
        if to_set.is_empty() {
            return backing_off(&waiting).unwrap_or((ItemState::Applied, String::new()));
        }

        let password = if w.security.needs_password() {
            match self.secrets.fetch(item.id, item.secret_version) {
                Ok(p) if wifi_password_ok(p.expose()) => Some(p),
                Ok(_) => {
                    return (
                        ItemState::Failed,
                        "the password the server sent does not meet the Wi-Fi rules".to_string(),
                    )
                }
                Err(SecretError::Unavailable) => {
                    return (ItemState::WaitingSecret, "waiting for the password from the server".to_string())
                }
                Err(SecretError::Refused(e)) => {
                    return (ItemState::Failed, clean_text(&format!("the server sent no password: {e}"), 300, false))
                }
            }
        } else {
            None
        };

        match self.ledger.wifi.iter_mut().find(|r| r.key == key) {
            Some(r) => {
                r.owner = item.id;
                r.confirmed = false;
            }
            None => self.ledger.wifi.push(WifiRecord {
                owner: item.id,
                key: key.clone(),
                profile: w.ssid.clone(),
                prior_existed: existed,
                fields: fields.clone(),
                key_hmac: None,
                secret_version: item.secret_version,
                interfaces: BTreeSet::new(),
                confirmed: false,
                removing_since: None,
                backoff: BTreeMap::new(),
            }),
        }
        if let Err(e) = self.save() {
            return (
                ItemState::Failed,
                format!("the change could not be recorded on the device: {}", short(&e)),
            );
        }
        let mut xml = wifi::profile_xml(w, password.as_ref().map(SecretText::expose));
        let mut results = Vec::new();
        for iface in &to_set {
            results.push((iface.clone(), self.sys.wlan_set(iface, &xml).map_err(|e| short(&e))));
        }
        kajigger_common::secret::wipe_string(&mut xml);
        let key_hmac = password.as_ref().map(|p| self.hmac(p.expose()));
        drop(password);
        let mut all_waiting = waiting.clone();
        if let Some(r) = self.ledger.wifi.iter_mut().find(|r| r.key == key) {
            r.fields = fields;
            r.key_hmac = key_hmac;
            r.secret_version = item.secret_version;
            for (iface, result) in results {
                match result {
                    Ok(()) => {
                        r.interfaces.insert(iface.clone());
                        r.backoff.remove(&iface);
                    }
                    Err(e) => {
                        let delay = r
                            .backoff
                            .get(&iface)
                            .map(|b| (b.delay * 2).min(WIFI_BACKOFF_MAX))
                            .unwrap_or(WIFI_BACKOFF_FIRST);
                        let b = Backoff {
                            next_at: now + delay,
                            delay,
                            error: format!("could not set the Wi-Fi profile: {e}"),
                        };
                        all_waiting.push((iface.clone(), b.clone()));
                        r.backoff.insert(iface, b);
                    }
                }
            }
            r.confirmed = all_waiting.is_empty();
        }
        let _ = self.save();
        if let Some(failed) = backing_off(&all_waiting) {
            return failed;
        }
        if drift {
            self.drifted(item.id, &key, "", items);
        }
        (ItemState::Applied, String::new())
    }

    // ---------------------------------------------------------------------------------------- user scope (users)

    fn users(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        let user_items: Vec<&ConfigItem> = items
            .iter()
            .filter(|i| has_user_part(i))
            .collect();
        // Drives a tray could not connect at the last pass (16.23).
        for r in inputs.tray_results.iter().filter(|r| r.key.starts_with("drive:")) {
            if let Some(e) = &r.error {
                if items.iter().any(|i| i.id == r.item_id) {
                    self.warn(r.item_id, format!("{}: {}", r.account, e));
                }
            }
        }
        if user_items.is_empty() && self.ledger.users.is_empty() {
            return;
        }
        let profiles = match self.sys.profiles() {
            Ok(p) => p,
            Err(e) => {
                for item in &user_items {
                    self.status(item.id).explicit =
                        Some((ItemState::Failed, format!("the user profiles cannot be read: {}", short(&e))));
                }
                return;
            }
        };
        let profiles: Vec<_> = profiles.into_iter().filter(|p| !is_jit_account(&p.account)).collect();
        let build = self.sys.windows_build();
        for item in &user_items {
            if let Some(w) = start_alignment_warning(item, build) {
                self.status(item.id).warnings.push(w.into());
            }
        }

        // Profiles that are gone take their records with them.
        let known: BTreeSet<String> = profiles.iter().map(|p| p.sid.clone()).collect();
        self.ledger.users.retain(|h, _| {
            h == DEFAULT_MOUNT || known.contains(h.strip_suffix(CLASSES_SUFFIX).unwrap_or(h))
        });

        let items_owned: Vec<ConfigItem> = user_items.iter().map(|i| (*i).clone()).collect();
        for profile in &profiles {
            let loaded = self.sys.hive_loaded(&profile.sid);
            let classes_name = format!("{}{CLASSES_SUFFIX}", profile.sid);
            let classes_loaded = self.sys.hive_loaded(&classes_name);
            let is_admin = self.sys.is_admin(&profile.sid);
            let hive = Hive::User(profile.sid.clone());
            let want = {
                let records = self.ledger.records(&hive);
                let ours = |path: &str, name: &str| records.iter().any(|r| r.same_place(path, Some(name)));
                desires::user(
                    self.sys,
                    &self.reg,
                    &items_owned,
                    Some(&profile.sid),
                    is_admin,
                    classes_loaded,
                    self.files,
                    &ours,
                )
            };
            // Drives the agent wrote that nobody wants any more: the tray disconnects them (16.23).
            let disconnect: Vec<(String, String)> = self
                .ledger
                .records(&hive)
                .iter()
                .filter(|r| r.key.starts_with("drive:") && r.name.as_deref() == Some("RemotePath"))
                .filter(|r| !self.frozen.contains(&r.owner) && !self.held.contains(&(r.owner, r.key.clone())))
                .filter(|r| !want.main.iter().any(|d| r.same_place(&d.path, d.name.as_deref())))
                .filter_map(|r| match &r.written {
                    Written::Value { data: RegData::Sz(p) } => {
                        Some((r.key.trim_start_matches("drive:").to_ascii_uppercase(), p.clone()))
                    }
                    _ => None,
                })
                .collect();
            let mut results = if loaded {
                let (done, wrote) = self.reconcile(&hive, &want.main, items);
                let mut connect: Vec<(String, i64)> = done
                    .iter()
                    .filter(|d| d.wrote && d.key.starts_with("drive:"))
                    .map(|d| (d.key.trim_start_matches("drive:").to_ascii_uppercase(), d.owner))
                    .collect();
                connect.sort();
                connect.dedup();
                if !connect.is_empty() || !disconnect.is_empty() {
                    self.outcome.tray.push(TrayAsk::Drives {
                        sid: profile.sid.clone(),
                        account: profile.account.clone(),
                        connect: connect.iter().map(|(l, _)| l.clone()).collect(),
                        owners: connect,
                        disconnect: disconnect.clone(),
                    });
                }
                if wrote {
                    self.outcome.notify_sids.insert(profile.sid.clone());
                    if want.wallpaper && done.iter().any(|d| d.wrote && d.key == "wallpaper:desktop") {
                        self.outcome.wallpaper_sids.insert(profile.sid.clone());
                    }
                }
                done
            } else {
                self.offline_user(&hive, &want.main)
            };
            let classes = Hive::User(classes_name);
            if classes_loaded {
                let (done, wrote) = self.reconcile(&classes, &want.classes, items);
                if wrote {
                    self.outcome.notify_sids.insert(profile.sid.clone());
                }
                results.extend(done);
            } else {
                results.extend(self.offline_user(&classes, &want.classes));
            }

            // Values the agent refuses to write: failed on the key and for this user, as on the machine (16.7).
            for (owner, key, why) in &want.failed {
                self.key_state(*owner, key, ItemState::Failed, why.clone());
                results.push(Done {
                    owner: *owner,
                    key: key.clone(),
                    state: ItemState::Failed,
                    detail: why.clone(),
                    unrestorable: None,
                    wrote: false,
                });
            }
            let mut per_item: BTreeMap<i64, (ItemState, String)> = BTreeMap::new();
            for d in &results {
                if let Some(w) = &d.unrestorable {
                    self.warn(d.owner, format!("{}: {w}", profile.account));
                }
            }
            for d in results {
                let slot = per_item.entry(d.owner).or_insert((d.state, d.detail.clone()));
                if d.state < slot.0 {
                    *slot = (d.state, d.detail);
                }
            }
            for (id, why) in &want.not_applicable {
                if !want.applies.contains(id) {
                    per_item.entry(*id).or_insert((ItemState::NotApplicable, why.clone()));
                }
            }
            for id in &want.applies {
                per_item.entry(*id).or_insert((ItemState::Applied, String::new()));
            }
            for (id, (state, detail)) in per_item {
                self.status(id)
                    .users
                    .insert(profile.sid.clone(), (profile.account.clone(), state, detail));
            }
        }
        for item in &user_items {
            if profiles.is_empty() {
                self.status(item.id).no_users = true;
            }
        }
        self.default_profile(&items_owned, items);
    }

    /// A user who is not signed in: what the ledger says, and `waiting_sign_in` for the rest.
    fn offline_user(&self, hive: &Hive, desires: &[Desire]) -> Vec<Done> {
        let records = self.ledger.records(hive);
        let mut done: Vec<Done> = desires
            .iter()
            .map(|d| {
                let settled = records
                    .iter()
                    .any(|r| r.same_place(&d.path, d.name.as_deref()) && r.confirmed && r.written == d.want);
                Done {
                    owner: d.owner,
                    key: d.key.clone(),
                    state: if settled { ItemState::Applied } else { ItemState::WaitingSignIn },
                    detail: String::new(),
                    unrestorable: None,
                    wrote: false,
                }
            })
            .collect();
        for r in records {
            if !self.frozen.contains(&r.owner)
                && !r.keep
                && !self.held.contains(&(r.owner, r.key.clone()))
                && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref()))
            {
                done.push(Done {
                    owner: r.owner,
                    key: r.key.clone(),
                    state: ItemState::Removing,
                    detail: "undone at the user's next sign-in".into(),
                    unrestorable: None,
                    wrote: false,
                });
            }
        }
        done
    }

    /// `once` values for new users, in the default profile (16.4, 16.5).
    fn default_profile(&mut self, user_items: &[ConfigItem], items: &[ConfigItem]) {
        let want = {
            let records = self.ledger.records(&Hive::User(DEFAULT_MOUNT.to_string()));
            let ours = |path: &str, name: &str| records.iter().any(|r| r.same_place(path, Some(name)));
            desires::user(self.sys, &self.reg, user_items, None, false, false, self.files, &ours)
        };
        let desires = want.main;
        let hive = Hive::User(DEFAULT_MOUNT.to_string());
        let records = self.ledger.records(&hive);
        let needs_write = desires.iter().any(|d| {
            !records
                .iter()
                .any(|r| r.same_place(&d.path, d.name.as_deref()) && r.confirmed && r.written == d.want)
        });
        let needs_undo = records.iter().any(|r| {
            !self.frozen.contains(&r.owner)
                && !self.held.contains(&(r.owner, r.key.clone()))
                && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref()))
        });
        if !needs_write && !needs_undo {
            return;
        }
        if let Err(e) = self.sys.mount_default_hive() {
            let warning = format!(
                "the default profile could not be loaded ({}); new users get these values after the next check",
                short(&e)
            );
            for item in user_items {
                if desires.iter().any(|d| d.owner == item.id) {
                    self.status(item.id).warnings.push(warning.clone());
                }
            }
            return;
        }
        let (done, _) = self.reconcile(&hive, &desires, items);
        if let Err(e) = self.sys.unmount_default_hive() {
            log::warn!(target: "configs", "the default profile's hive could not be unloaded: {e}");
        }
        for d in done.into_iter().filter(|d| d.state == ItemState::Failed || d.state == ItemState::Removing) {
            self.status(d.owner)
                .warnings
                .push(format!("default profile: {}", d.detail));
        }
    }

    // ---------------------------------------------------------------------------------------- check and fix (16.8)

    fn scripts(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        // Runs that ended: their state, and a fix after the first run of a revision counts as drift.
        for r in inputs.script_results.iter().filter(|r| !r.report) {
            let Some(item) = items.iter().find(|i| i.id == r.item_id && i.revision == r.revision) else { continue };
            let first = keep_result(self.ledger.scripts.entry(item.id).or_default(), r);
            if r.fixed && !first {
                self.drifted(item.id, &format!("script:{}", item.id), &r.scope, items);
            }
        }
        let wanted: BTreeSet<i64> = items
            .iter()
            .filter(|i| matches!(i.body, Ok(ConfigBody::Script(_))))
            .map(|i| i.id)
            .collect();
        self.ledger.scripts.retain(|id, _| wanted.contains(id));

        for item in items {
            let Ok(ConfigBody::Script(s)) = &item.body else { continue };
            let record = self.ledger.scripts.get(&item.id).cloned();
            let plan = script_plan(self.sys, item, s, record.as_ref(), inputs.retry_scripts, self.now);
            if !plan.known {
                self.unreported.insert(item.id);
            }
            let status = self.status(item.id);
            status.explicit = plan.explicit.or(status.explicit.take());
            status.keys.extend(plan.key.map(|k| (format!("script:{}", item.id), k)));
            status.users.extend(plan.users);
            self.outcome.scripts_due.extend(plan.jobs);
        }
        let _ = self.save();
    }

    // ------------------------------------------------------------------------------------------------- reports

    fn finish(&mut self, items: &[ConfigItem]) {
        let checked = now_text(self.now);
        for item in items {
            if self.unreported.contains(&item.id) {
                continue;
            }
            let status = self.status.remove(&item.id).unwrap_or_default();
            let contested: BTreeSet<String> = {
                let keys: Vec<String> = match &item.body {
                    Ok(ConfigBody::Script(_)) => vec![format!("script:{}", item.id)],
                    Ok(body) => body.keys(),
                    Err(_) => Vec::new(),
                };
                keys.into_iter()
                    .filter(|k| !item.skips(k) && self.ledger.contested(item.id, k, self.now))
                    .collect()
            };
            let mut keys: Vec<KeyReport> = status
                .keys
                .iter()
                .map(|(k, (state, detail))| KeyReport {
                    key: k.clone(),
                    state: if *state == ItemState::Applied && contested.contains(k) {
                        ItemState::Contested
                    } else {
                        *state
                    },
                    detail: clean_text(detail, MAX_DETAIL_CHARS, false),
                    reason: status.reasons.get(k).map(|r| r.0.clone()),
                    secret_version: status.reasons.get(k).and_then(|r| r.1),
                })
                .collect();
            // Taskbar values are reported per user; their keys only when contested.
            for k in &contested {
                if !keys.iter().any(|r| &r.key == k) {
                    keys.push(KeyReport {
                        key: k.clone(),
                        state: ItemState::Contested,
                        detail: String::new(),
                        reason: None,
                        secret_version: None,
                    });
                }
            }
            let users = user_reports(&status.users);
            let (state, detail) = overall(&status, &keys);
            cap_keys(&mut keys);
            let mut warnings = status.warnings.clone();
            for k in &contested {
                warnings.push(format!(
                    "Something else keeps changing {k} (Group Policy, for example); the agent sets it again at each hourly check."
                ));
            }
            let warnings = cap_warnings(&warnings);
            let detail = clean_text(&detail, MAX_DETAIL_CHARS, false);

            let meta = self.ledger.items.entry(item.id).or_default();
            let mut events = Vec::new();
            let data = |action: &str, key: Option<&str>, detail: &str| {
                let mut d = json!({ "action": action, "item_id": item.id,
                                    "configuration_id": item.configuration_id, "revision": item.revision,
                                    "name": item.name, "detail": detail });
                if let Some(k) = key {
                    d["key"] = json!(k);
                }
                d
            };
            if state == ItemState::Applied
                && (meta.last_state != Some(ItemState::Applied) || meta.applied_revision != item.revision)
            {
                meta.applied_revision = item.revision;
                meta.applied_at = checked.clone();
                events.push(Ev {
                    severity: Severity::Success,
                    message: format!("Configuration \"{}\" applied", item.name),
                    data: data("applied", None, &detail),
                });
            }
            if state == ItemState::Failed
                && (meta.last_state != Some(ItemState::Failed) || meta.last_detail != detail)
            {
                events.push(Ev {
                    severity: Severity::Error,
                    message: format!("Configuration \"{}\" failed: {detail}", item.name),
                    data: data("failed", None, &detail),
                });
            }
            for k in contested.difference(&meta.contested) {
                events.push(Ev {
                    severity: Severity::Warning,
                    message: format!("Configuration \"{}\": something else keeps changing {k}", item.name),
                    data: data("contested", Some(k), ""),
                });
            }
            meta.contested = contested;
            meta.name = item.name.clone();
            meta.configuration_id = item.configuration_id;
            meta.type_name = item.type_name.clone();
            meta.revision = item.revision;
            meta.last_state = Some(state);
            meta.last_detail = detail.clone();
            let report = ItemReport {
                id: item.id,
                configuration_id: item.configuration_id,
                revision: item.revision,
                type_name: item.type_name.clone(),
                state,
                detail,
                warnings,
                keys,
                users,
                applied_at: if meta.applied_revision > 0 { meta.applied_at.clone() } else { None },
                checked_at: checked.clone(),
                drift_corrections: meta.drift_corrections,
                last_drift_at: meta.last_drift_at.clone(),
                rotation: status.rotation.clone(),
                mode: None,
            };
            meta.last_report = Some(report.clone());
            self.outcome.reports.push(report);
            self.outcome.events.extend(events);
        }

        // Configurations no longer sent: still being undone, or done.
        let gone: Vec<i64> = self
            .ledger
            .items
            .keys()
            .copied()
            .filter(|id| !items.iter().any(|i| i.id == *id))
            .collect();
        for id in gone {
            let status = self.status.remove(&id).unwrap_or_default();
            if self.ledger.holds(id) {
                let detail = status
                    .keys
                    .values()
                    .map(|(_, d)| d)
                    .chain(status.users.values().map(|u| &u.2))
                    .find(|d| !d.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "being undone".into());
                // Removing, or waiting for the restart that finishes the undo.
                let state = if status.keys.values().any(|(s, _)| *s == ItemState::Removing)
                    || status.keys.values().all(|(s, _)| *s != ItemState::WaitingRestart)
                {
                    ItemState::Removing
                } else {
                    ItemState::WaitingRestart
                };
                let meta = self.ledger.items.get_mut(&id).expect("listed");
                let report = ItemReport {
                    id,
                    configuration_id: meta.configuration_id,
                    revision: meta.revision.max(1),
                    type_name: meta.type_name.clone(),
                    state,
                    detail: clean_text(&detail, MAX_DETAIL_CHARS, false),
                    warnings: Vec::new(),
                    keys: Vec::new(),
                    users: status
                        .users
                        .iter()
                        .take(MAX_REPORT_USERS)
                        .map(|(sid, (account, state, detail))| UserReport {
                            sid: sid.clone(),
                            account: account.clone(),
                            state: *state,
                            detail: detail.clone(),
                        })
                        .collect(),
                    applied_at: None,
                    checked_at: checked.clone(),
                    drift_corrections: meta.drift_corrections,
                    last_drift_at: meta.last_drift_at.clone(),
                    rotation: None,
                    mode: None,
                };
                meta.last_state = Some(state);
                meta.last_report = Some(report.clone());
                self.outcome.reports.push(report);
            } else {
                let meta = self.ledger.items.remove(&id).expect("listed");
                self.ledger.drift.retain(|d| d.owner != id);
                if meta.last_state.is_some() {
                    self.outcome.events.push(Ev {
                        severity: Severity::Info,
                        message: format!("Configuration \"{}\" was undone", meta.name),
                        data: json!({ "action": "removed", "item_id": id, "configuration_id": meta.configuration_id,
                                      "revision": meta.revision,
                                      "name": meta.name, "detail": "" }),
                    });
                }
            }
        }
    }
}

/// The current content of a place: one value, or a key's values (`None` when absent).
enum CurrentValue {
    Value(Option<RegData>),
    List(Option<Vec<(String, RegData)>>),
}

/// The wireless adapters, or the state of every Wi-Fi network when there is nothing to set them on.
fn wifi_adapters(interfaces: &Result<Vec<String>, WlanError>) -> Result<&[String], (ItemState, String)> {
    let not_here = |why: &str| Err((ItemState::NotApplicable, why.to_string()));
    match interfaces {
        Err(WlanError::ServiceNotRunning) => not_here("the WLAN AutoConfig service is not running"),
        Err(WlanError::NotInstalled) => not_here("Windows has no Wi-Fi support installed on this device"),
        Err(WlanError::Other(e)) => Err((ItemState::Failed, format!("Wi-Fi cannot be used: {e}"))),
        Ok(list) if list.is_empty() => not_here("this device has no wireless network adapter"),
        Ok(list) => Ok(list),
    }
}

/// Why an enterprise network (16.26) does not apply to this device, if it does not.
fn enterprise_not_here(sys: &dyn System, w: &WifiSettings) -> Option<&'static str> {
    let e = w.eap.as_ref()?;
    if w.security == kajigger_common::configs::WifiSecurity::Wpa3Enterprise && sys.windows_build() < WINDOWS_11_BUILD {
        return Some("WPA3-Enterprise needs Windows 11");
    }
    (e.authentication == kajigger_common::configs::EapAuth::Machine && !sys.ad_joined())
        .then_some("machine authentication needs a domain-joined device")
}

fn read_value(reg: &Checked<'_>, hive: &Hive, path: &str, name: Option<&str>) -> io::Result<CurrentValue> {
    Ok(match name {
        Some(n) => CurrentValue::Value(reg.get(hive, path, n)?),
        None => CurrentValue::List(reg.list(hive, path)?),
    })
}

/// Whether an item sets something in user profiles (besides the user scope of a check-and-fix part).
fn has_user_part(item: &ConfigItem) -> bool {
    match &item.body {
        Ok(ConfigBody::Taskbar(_) | ConfigBody::Explorer(_) | ConfigBody::MappedDrives(_)) => true,
        Ok(ConfigBody::Registry(r)) => r.user,
        Ok(ConfigBody::Wallpaper(w)) => w.desktop.is_some(),
        Ok(ConfigBody::Office(o)) => o.user(),
        Ok(ConfigBody::Printers(p)) => p.default_printer.is_some(),
        _ => false,
    }
}

fn start_alignment_warning(item: &ConfigItem, build: u32) -> Option<&'static str> {
    let Ok(ConfigBody::Taskbar(t)) = &item.body else { return None };
    (build < WINDOWS_11_BUILD && t.values.iter().any(|v| v.setting == TaskbarSetting::StartAlignment))
        .then_some("Start alignment needs Windows 11; it does not apply on this device.")
}

/// Keeps the result of a check-and-fix run; `true` for the first of its scope at this revision.
fn keep_result(record: &mut ScriptRecord, r: &ScriptResult) -> bool {
    if record.revision != r.revision {
        record.revision = r.revision;
        record.scopes.clear();
    }
    let scope = super::ledger::ScriptScope {
        account: r.account.clone(),
        last_run: r.at,
        state: r.state,
        detail: r.detail.clone(),
        session: r.session,
    };
    record.scopes.insert(r.scope.clone(), scope).is_none()
}

/// What a check-and-fix part (16.8) has found so far, and the runs that are due.
struct ScriptPlan {
    explicit: Option<(ItemState, String)>,
    /// Its key's state, for a part that runs as SYSTEM.
    key: Option<(ItemState, String)>,
    users: BTreeMap<String, (String, ItemState, String)>,
    /// `false` until it ran once at this revision: the item is left out of the report.
    known: bool,
    jobs: Vec<ScriptJob>,
}

fn script_plan(
    sys: &dyn System,
    item: &ConfigItem,
    s: &ScriptSettings,
    record: Option<&ScriptRecord>,
    retry: bool,
    now: i64,
) -> ScriptPlan {
    let mut plan = ScriptPlan { explicit: None, key: None, users: BTreeMap::new(), known: true, jobs: Vec::new() };
    let scope_of = |scope: &str| record.filter(|r| r.revision == item.revision).and_then(|r| r.scopes.get(scope));
    let period = if s.daily { 24 * 3600 } else { 3600 } - SCRIPT_SLACK;
    let due = |scope: &str, session: Option<u32>| match scope_of(scope) {
        None => true,
        Some(sc) => retry || session.is_some_and(|n| n != sc.session) || now - sc.last_run >= period,
    };
    let job = |scope: &str, account: &str, session: Option<u32>| ScriptJob {
        item_id: item.id,
        revision: item.revision,
        scope: scope.to_string(),
        account: account.to_string(),
        session,
        // A report-only item's fix never leaves the engine (16.38).
        settings: ScriptSettings { fix: s.fix.clone().filter(|_| !item.report), ..s.clone() },
        report: item.report,
    };
    if !s.user {
        if due("", None) {
            plan.jobs.push(job("", "SYSTEM", None));
        }
        plan.key = scope_of("").map(|sc| (sc.state, sc.detail.clone()));
        plan.known = plan.key.is_some();
        return plan;
    }
    let profiles = match sys.profiles() {
        Ok(p) => p,
        Err(e) => {
            plan.explicit = Some((ItemState::Failed, format!("the user profiles cannot be read: {}", short(&e))));
            return plan;
        }
    };
    let signed_in = sys.signed_in();
    for p in profiles.iter().filter(|p| !is_jit_account(&p.account)) {
        if s.skip_admins && sys.is_admin(&p.sid) {
            continue;
        }
        let session = signed_in.iter().find(|(_, sid)| *sid == p.sid).map(|(n, _)| *n);
        if session.is_some() && due(&p.sid, session) {
            plan.jobs.push(job(&p.sid, &p.account, session));
        }
        match scope_of(&p.sid) {
            Some(sc) => {
                plan.users.insert(p.sid.clone(), (p.account.clone(), sc.state, sc.detail.clone()));
            }
            None if session.is_none() => {
                plan.users.insert(p.sid.clone(), (p.account.clone(), ItemState::WaitingSignIn, String::new()));
            }
            // Signed in, not run yet: left out until it has.
            None => {}
        }
    }
    if profiles.is_empty() {
        plan.explicit = Some((ItemState::NotApplicable, "no user profiles yet".into()));
    } else {
        plan.known = !plan.users.is_empty();
    }
    plan
}

/// The users of a report (16.34).
fn user_reports(users: &BTreeMap<String, (String, ItemState, String)>) -> Vec<UserReport> {
    users
        .iter()
        .take(MAX_REPORT_USERS)
        .map(|(sid, (account, state, detail))| UserReport {
            sid: sid.clone(),
            account: clean_text(account, 256, false),
            state: *state,
            detail: clean_text(detail, MAX_DETAIL_CHARS, false),
        })
        .collect()
}

/// An item's state and detail, from all of its keys and users.
fn overall(status: &Status, keys: &[KeyReport]) -> (ItemState, String) {
    if let Some((s, d)) = &status.explicit {
        return (*s, d.clone());
    }
    let parts = keys.iter().map(|k| k.state).chain(status.users.values().map(|u| u.1));
    match ItemState::worst(parts) {
        None if status.no_users => (ItemState::Applied, "No user profiles yet".to_string()),
        None => (ItemState::Applied, String::new()),
        Some(s) => (s, item_detail(s, keys, &status.users)),
    }
}

/// A report lists at most [`MAX_REPORT_KEYS`] keys, and a `registry` part may have more (16.7, 16.34): the worst stay.
fn cap_keys(keys: &mut Vec<KeyReport>) {
    if keys.len() > MAX_REPORT_KEYS {
        keys.sort_by_key(|k| k.state);
        keys.truncate(MAX_REPORT_KEYS);
    }
}

fn cap_warnings(warnings: &[String]) -> Vec<String> {
    warnings.iter().take(MAX_WARNINGS).map(|w| clean_text(w, MAX_WARNING_CHARS, false)).collect()
}

fn item_detail(
    state: ItemState,
    keys: &[KeyReport],
    users: &BTreeMap<String, (String, ItemState, String)>,
) -> String {
    match state {
        ItemState::WaitingSignIn => {
            let waiting = users.values().filter(|u| u.1 == ItemState::WaitingSignIn).count();
            let all = users.values().filter(|u| u.1 != ItemState::NotApplicable).count();
            if waiting == 1 {
                format!("1 of {all} users waits for sign-in")
            } else {
                format!("{waiting} of {all} users wait for sign-in")
            }
        }
        _ => keys
            .iter()
            .filter(|k| k.state == state)
            .map(|k| k.detail.clone())
            .chain(
                users
                    .values()
                    .filter(|u| u.1 == state)
                    .map(|u| if u.2.is_empty() { String::new() } else { format!("{}: {}", u.0, u.2) }),
            )
            .find(|d| !d.is_empty())
            .unwrap_or_default(),
    }
}

/// Whether boot `now` is a later start of Windows than boot `then` (both `BootId` values; 0 is unknown).
fn restarted_since(now: i64, then: i64) -> bool {
    now != 0 && then != 0 && now != then
}

/// What a place is called in details.
fn place_label(p: &Place) -> String {
    match p {
        Place::TimeZone => "the time zone".into(),
        Place::PowerPlan => "the power plan".into(),
        Place::PowerValue { setting, ac, .. } => format!("power setting {setting} ({})", if *ac { "AC" } else { "DC" }),
        Place::Hibernate => "hibernation".into(),
        Place::AccountName { rid } | Place::AccountDisabled { rid } => {
            if *rid == 500 { "the Administrator account".into() } else { "the Guest account".into() }
        }
        Place::PasswordPolicy { field } => field.replace('_', " "),
        Place::Feature { name } => format!("feature {name}"),
        Place::Service { name } => format!("service {name}"),
        Place::Task { path } => format!("task {}", path.rsplit('\\').next().unwrap_or(path)),
    }
}

/// The detail of a place that is not on this device where that is what the item wants (`absent_ok`).
fn absent_text(p: &Place) -> &'static str {
    match p {
        Place::Feature { .. } => "SMB1 is not part of this Windows",
        _ => "",
    }
}

/// Why a place does not apply on this device.
fn not_here(p: &Place) -> String {
    match p {
        Place::Feature { name } => format!("this Windows has no feature {name}"),
        Place::Service { name } => format!("no service {name} on this device"),
        Place::AccountName { .. } | Place::AccountDisabled { .. } => "this device has no such account".into(),
        Place::PowerPlan | Place::PowerValue { .. } => "this device does not have this power setting".into(),
        Place::Hibernate => "this device cannot hibernate".into(),
        other => format!("{} is not on this device", place_label(other)),
    }
}

/// Where a policy goes and what is written there: a list is a key of its own named after the policy, anything else one
/// value of `base`. `prune` keys from `base` upward go with the policy when that leaves them empty.
fn policy_desire(owner: i64, key: String, base: String, name: &str, value: &PolicyValue, prune: u8) -> Desire {
    let one = |data| Written::Value { data };
    let want = match value {
        PolicyValue::Text(t) => one(RegData::Sz(t.clone())),
        PolicyValue::Number(n) => one(RegData::Dword(*n)),
        PolicyValue::Bool(v) => one(RegData::Dword(u32::from(*v))),
        PolicyValue::Json(t) => one(super::desires::reg_data(&RegValueData::MultiSz(vec![t.clone()]))),
        PolicyValue::List(items) => Written::List { items: items.clone() },
    };
    let (path, name) = match want {
        Written::List { .. } => (format!(r"{base}\{name}"), None),
        _ => (base, Some(name.to_string())),
    };
    Desire {
        owner,
        key,
        path,
        name,
        want,
        once: false,
        keep: false,
        restart: false,
        prune,
    }
}

/// The values a Firefox item wants, in `HKLM` (16.36): the levels of a policy's name are keys, its last one the value.
pub fn firefox_desires(item: &ConfigItem, f: &FirefoxSettings) -> Vec<Desire> {
    let mut out = Vec::new();
    for p in &f.policies {
        let key = p.key();
        if item.skips(&key) {
            continue;
        }
        let (base, name) = match p.name.rsplit_once('\\') {
            Some((levels, name)) => (format!(r"{FIREFOX_POLICY_KEY}\{levels}"), name),
            None => (FIREFOX_POLICY_KEY.to_string(), p.name.as_str()),
        };
        let levels = p.name.matches('\\').count() as u8;
        out.push(policy_desire(item.id, key, base, name, &p.value, levels));
    }
    out
}

/// The values a browser item wants, in `HKLM` (16.3).
pub fn browser_desires(item: &ConfigItem, b: &BrowserSettings) -> Vec<Desire> {
    let mut out = Vec::new();
    for p in &b.policies {
        for browser in &p.browsers {
            let key = kajigger_common::configs::policy_key(*browser, &p.name);
            if item.skips(&key) {
                continue;
            }
            let base = match p.level {
                PolicyLevel::Mandatory => browser.policy_key().to_string(),
                PolicyLevel::Recommended => format!(r"{}\Recommended", browser.policy_key()),
            };
            out.push(policy_desire(item.id, key, base, &p.name, &p.value, 0));
        }
    }
    out
}

/// The values a taskbar item wants in one user's hive (or, `default_only`, its `once` values for the default
/// profile).
pub fn taskbar_desires(item: &ConfigItem, t: &TaskbarSettings, build: u32, default_only: bool) -> Vec<Desire> {
    let mut out = Vec::new();
    for v in &t.values {
        let key = v.setting.key();
        if item.skips(&key) || (v.setting == TaskbarSetting::StartAlignment && build < WINDOWS_11_BUILD) {
            continue;
        }
        if default_only && v.mode != TaskbarMode::Once {
            continue;
        }
        let (sub, name) = v.setting.location();
        let path = if sub == "Search" { USER_KEYS[1].to_string() } else { USER_KEYS[0].to_string() };
        debug_assert!(path.ends_with(sub));
        out.push(Desire {
            owner: item.id,
            key,
            path,
            name: Some(name.to_string()),
            want: Written::Value {
                data: RegData::Dword(v.data),
            },
            once: v.mode == TaskbarMode::Once,
            keep: false,
            restart: false,
            prune: 0,
        });
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Makes a new HMAC key for a ledger that has none.
pub fn new_hmac_key() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        // Not expected on a working system; random UUIDs come from the same source by another route.
        bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    crate::library::hex(&bytes)
}

/// The report of a configuration that no pass ran for (safe mode, or a ledger that cannot be read now), keeping
/// what the ledger knows about it.
pub fn skipped_report(
    id: i64,
    configuration_id: i64,
    revision: i64,
    type_name: &str,
    state: ItemState,
    detail: &str,
    meta: Option<&ItemMeta>,
) -> ItemReport {
    ItemReport {
        id,
        configuration_id,
        revision,
        type_name: type_name.to_string(),
        state,
        detail: detail.to_string(),
        warnings: Vec::new(),
        keys: Vec::new(),
        users: Vec::new(),
        applied_at: meta.filter(|m| m.applied_revision > 0).and_then(|m| m.applied_at.clone()),
        checked_at: now_text(time::OffsetDateTime::now_utc().unix_timestamp()),
        drift_corrections: meta.map(|m| m.drift_corrections).unwrap_or(0),
        last_drift_at: meta.and_then(|m| m.last_drift_at.clone()),
        rotation: meta.and_then(|m| m.last_report.as_ref()).and_then(|r| r.rotation.clone()),
        mode: None,
    }
}

/// Reports for a run that did not happen: every item `failed` with `detail`, and every configuration the ledger
/// still holds changes for that is no longer listed as `removing` with the same detail.
pub fn skipped_reports(items: &[ConfigItem], ledger: Option<&Ledger>, detail: &str) -> Vec<ItemReport> {
    let mut out: Vec<ItemReport> = items
        .iter()
        .map(|i| {
            // A report-only item applied nothing and corrected nothing (16.38).
            let meta = ledger.filter(|_| !i.report).and_then(|l| l.items.get(&i.id));
            let mut r =
                skipped_report(i.id, i.configuration_id, i.revision, &i.type_name, ItemState::Failed, detail, meta);
            r.mode = i.report.then(|| MODE_REPORT.to_string());
            r
        })
        .collect();
    if let Some(l) = ledger {
        for (id, meta) in &l.items {
            if !items.iter().any(|i| i.id == *id) && l.holds(*id) {
                out.push(skipped_report(
                    *id,
                    meta.configuration_id,
                    meta.revision.max(1),
                    &meta.type_name,
                    ItemState::Removing,
                    detail,
                    Some(meta),
                ));
            }
        }
    }
    out
}
