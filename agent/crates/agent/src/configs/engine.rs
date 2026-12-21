//! One configurations pass (16.1 to 16.4, 16.18): compares what the items want with what the device has and the ledger
//! remembers, writes what differs, undoes what is no longer wanted, and works out each item's report and events.
//!
//! Everything here is synchronous and reaches Windows only through [`System`], so tests run it against a fake
//! machine. A pass runs on a blocking thread; asking the server for a secret blocks it for at most 30 seconds.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde_json::{json, Value};

use kajigger_common::configs::{
    wifi_password_ok, BrowserSettings, ConfigBody, ConfigItem, ItemReport, ItemState, KeyReport, PolicyLevel,
    PolicyValue, SecretText, TaskbarMode, TaskbarSetting, TaskbarSettings, UserReport, WifiSettings,
    MAX_DETAIL_CHARS, MAX_REPORT_KEYS, MAX_REPORT_USERS, MAX_WARNINGS, MAX_WARNING_CHARS,
};
use kajigger_common::protocol::Severity;
use kajigger_common::validate::clean_text;

use super::ledger::{Backoff, DriftMark, ItemMeta, Ledger, Prior, ValueRecord, WifiRecord, Written};
use super::sys::{is_jit_account, Checked, Hive, RegData, System, WlanError, DEFAULT_MOUNT, USER_KEYS};
use super::wifi;

/// Corrections of one key within 24 hours that make it contested (16.20).
pub const CONTESTED_AFTER: usize = 3;

/// How long a Wi-Fi profile waits for an interface that is not here before its removal there is given up.
pub const WIFI_GIVE_UP_AFTER: i64 = 30 * 24 * 3600;
/// Backoff after `WlanSetProfile` failed on an interface: 15 minutes, doubling to 6 hours.
pub const WIFI_BACKOFF_FIRST: i64 = 15 * 60;
pub const WIFI_BACKOFF_MAX: i64 = 6 * 3600;

/// The first Windows 11 build: `start_alignment` does not exist before it.
pub const WINDOWS_11_BUILD: u32 = 22000;

/// The browser warning of 16.3.
pub const NOT_JOINED_WARNING: &str = "This device is not domain-joined or managed, so Chrome and Edge ignore some \
     policies here (for example the homepage and startup pages).";

/// Why a secret could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// No answer (offline, or not in time): the item waits.
    Unavailable,
    /// The server said why not: the item fails with that text.
    Refused(String),
}

/// Asks the server for a configuration's secrets (16.19).
pub trait Secrets {
    /// Asks for the secret of one item (a configuration part).
    fn fetch(&self, item_id: i64, secret_version: i64) -> Result<SecretText, SecretError>;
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
    /// Users whose loaded hive was written: their tray is told (16.21).
    pub notify_sids: BTreeSet<String>,
}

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
}

/// A value or list key an item wants.
#[derive(Debug, Clone)]
struct Desire {
    owner: i64,
    key: String,
    path: String,
    name: Option<String>,
    want: Written,
    once: bool,
}

/// What became of one desire or undo.
struct Done {
    owner: i64,
    key: String,
    state: ItemState,
    detail: String,
    /// The value that was there before could not be kept (see [`Prior::Unrestorable`]).
    unrestorable: Option<String>,
}

/// Runs one pass. `now` is in Unix seconds. The permit shows the agent is not in safe mode.
pub fn run(
    _permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: Persist<'_>,
    items: &[ConfigItem],
    secrets: &dyn Secrets,
    now: i64,
) -> Outcome {
    let mut pass = Pass {
        sys,
        reg: Checked(sys),
        ledger,
        persist,
        secrets,
        now,
        status: BTreeMap::new(),
        frozen: BTreeSet::new(),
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
    pass.machine(items);
    pass.wifi(items);
    pass.users(items);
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
    now: i64,
    status: BTreeMap<i64, Status>,
    /// Items whose changes are left alone this pass (they could not be read).
    frozen: BTreeSet<i64>,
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

        // Undo first, so a value moving between configurations is never undone after it was written.
        let stale: Vec<ValueRecord> = self
            .ledger
            .records(hive)
            .iter()
            .filter(|r| {
                !self.frozen.contains(&r.owner)
                    && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref()))
            })
            .cloned()
            .collect();
        for record in stale {
            match self.undo(hive, &record) {
                Ok(changed) => {
                    wrote |= changed;
                    self.ledger
                        .records_mut(hive)
                        .retain(|r| !r.same_place(&record.path, record.name.as_deref()));
                    let _ = self.save();
                }
                Err(e) => done.push(Done {
                    unrestorable: None,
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
                        "the earlier value of {} could not be kept (too large, or of another type); removing this configuration deletes it",
                        r.name.as_deref().unwrap_or(&r.path)
                    )
                });
            done.push(Done {
                owner: d.owner,
                key: d.key.clone(),
                state,
                detail,
                unrestorable,
            });
        }
        (done, wrote)
    }

    fn read(&self, hive: &Hive, path: &str, name: Option<&str>) -> io::Result<CurrentValue> {
        Ok(match name {
            Some(n) => CurrentValue::Value(self.reg.get(hive, path, n)?),
            None => CurrentValue::List(self.reg.list(hive, path)?),
        })
    }

    fn holds(current: &CurrentValue, want: &Written) -> bool {
        match (current, want) {
            (CurrentValue::Value(v), Written::Value { data }) => v.as_ref() == Some(data),
            (CurrentValue::List(l), Written::List { items }) => list_matches(l, items),
            _ => false,
        }
    }

    fn write(&self, hive: &Hive, path: &str, name: Option<&str>, want: &Written) -> io::Result<()> {
        match (name, want) {
            (Some(n), Written::Value { data }) => self.reg.set(hive, path, n, data),
            (None, Written::List { items }) => self.reg.replace_values(hive, path, &list_values(items)),
            _ => Err(io::Error::other("a list cannot be written as one value")),
        }
    }

    /// Undoes one record: puts back what was there before, while the place still holds what was written.
    /// `Ok(true)` when something was changed.
    fn undo(&mut self, hive: &Hive, record: &ValueRecord) -> io::Result<bool> {
        let current = self.read(hive, &record.path, record.name.as_deref())?;
        if !Self::holds(&current, &record.written) {
            // Someone changed it since: theirs stays.
            return Ok(false);
        }
        match (&record.prior, record.name.as_deref()) {
            (Prior::Absent, Some(n)) => self.reg.delete(hive, &record.path, n)?,
            (Prior::Value { data }, Some(n)) => self.reg.set(hive, &record.path, n, data)?,
            (Prior::Absent, None) => {
                self.reg.replace_values(hive, &record.path, &[])?;
                self.reg.delete_key_if_empty(hive, &record.path)?;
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
        if let Err(e) = self.write(hive, &d.path, d.name.as_deref(), &d.want) {
            return (ItemState::Failed, format!("could not change {label}: {}", short(&e)), false);
        }
        match self.read(hive, &d.path, d.name.as_deref()) {
            Ok(after) if Self::holds(&after, &d.want) => {}
            Ok(_) => return (ItemState::Failed, format!("Windows refused the change to {label}"), true),
            Err(e) => return (ItemState::Failed, format!("could not read {label} back: {}", short(&e)), true),
        }
        if let Some(r) = self
            .ledger
            .records_mut(hive)
            .iter_mut()
            .find(|r| r.same_place(&d.path, d.name.as_deref()))
        {
            r.confirmed = true;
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

    // ---------------------------------------------------------------------------------------------- browser (HKLM)

    fn machine(&mut self, items: &[ConfigItem]) {
        let mut desires: Vec<Desire> = Vec::new();
        for item in items {
            let Ok(ConfigBody::Browser(b)) = &item.body else { continue };
            for d in browser_desires(item, b) {
                if !desires.iter().any(|x| x.path.eq_ignore_ascii_case(&d.path) && x.name == d.name) {
                    desires.push(d);
                }
            }
        }
        let (done, _) = self.reconcile(&Hive::Machine, &desires, items);
        let mut any_applied = BTreeSet::new();
        for d in done {
            if d.state == ItemState::Applied {
                any_applied.insert(d.owner);
            }
            if let Some(w) = &d.unrestorable {
                let warnings = &mut self.status(d.owner).warnings;
                if !warnings.contains(w) {
                    warnings.push(w.clone());
                }
            }
            let status = self.status(d.owner);
            // A key written in two places (both levels) takes the worse result.
            let slot = status.keys.entry(d.key.clone()).or_insert((d.state, d.detail.clone()));
            if d.state < slot.0 {
                *slot = (d.state, d.detail);
            }
        }
        if !any_applied.is_empty() && !self.sys.joined() {
            for id in any_applied {
                if items.iter().any(|i| i.id == id && matches!(i.body, Ok(ConfigBody::Browser(_)))) {
                    self.status(id).warnings.push(NOT_JOINED_WARNING.to_string());
                }
            }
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
            let (state, detail) = match &interfaces {
                Err(WlanError::ServiceNotRunning) => (
                    ItemState::NotApplicable,
                    "the WLAN AutoConfig service is not running".to_string(),
                ),
                Err(WlanError::NotInstalled) => (
                    ItemState::NotApplicable,
                    "Windows has no Wi-Fi support installed on this device".to_string(),
                ),
                Err(WlanError::Other(e)) => (ItemState::Failed, format!("Wi-Fi cannot be used: {e}")),
                Ok(list) if list.is_empty() => {
                    (ItemState::NotApplicable, "this device has no wireless network adapter".to_string())
                }
                Ok(list) => self.wifi_one(item, w, list, items),
            };
            self.status(item.id).keys.insert(w.key(), (state, detail));
        }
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

    // ------------------------------------------------------------------------------------------- taskbar (users)

    fn users(&mut self, items: &[ConfigItem]) {
        let taskbars: Vec<(&ConfigItem, &TaskbarSettings)> = items
            .iter()
            .filter_map(|i| match &i.body {
                Ok(ConfigBody::Taskbar(t)) => Some((i, t)),
                _ => None,
            })
            .collect();
        if taskbars.is_empty() && self.ledger.users.is_empty() {
            return;
        }
        let profiles = match self.sys.profiles() {
            Ok(p) => p,
            Err(e) => {
                for (item, _) in &taskbars {
                    self.status(item.id).explicit =
                        Some((ItemState::Failed, format!("the user profiles cannot be read: {}", short(&e))));
                }
                return;
            }
        };
        let profiles: Vec<_> = profiles.into_iter().filter(|p| !is_jit_account(&p.account)).collect();
        let build = self.sys.windows_build();
        if build < WINDOWS_11_BUILD {
            for (item, t) in &taskbars {
                if t.values.iter().any(|v| v.setting == TaskbarSetting::StartAlignment) {
                    self.status(item.id)
                        .warnings
                        .push("Start alignment needs Windows 11; it does not apply on this device.".into());
                }
            }
        }

        // Profiles that are gone take their records with them.
        let known: BTreeSet<&str> = profiles.iter().map(|p| p.sid.as_str()).collect();
        self.ledger
            .users
            .retain(|sid, _| sid == DEFAULT_MOUNT || known.contains(sid.as_str()));

        for profile in &profiles {
            let mut desires = Vec::new();
            let mut applies = Vec::new();
            let mut only_na = Vec::new();
            for (item, t) in &taskbars {
                if t.skip_admins && self.sys.is_admin(&profile.sid) {
                    continue;
                }
                let mine = taskbar_desires(item, t, build, false);
                if mine.is_empty() {
                    if t.values.iter().all(|v| v.setting == TaskbarSetting::StartAlignment) && build < WINDOWS_11_BUILD {
                        only_na.push(item.id);
                    }
                    continue;
                }
                applies.push(item.id);
                for d in mine {
                    if !desires.iter().any(|x: &Desire| x.path.eq_ignore_ascii_case(&d.path) && x.name == d.name) {
                        desires.push(d);
                    }
                }
            }
            for id in only_na {
                self.status(id).users.insert(
                    profile.sid.clone(),
                    (profile.account.clone(), ItemState::NotApplicable, "needs Windows 11".into()),
                );
            }
            let hive = Hive::User(profile.sid.clone());
            let results = if self.sys.hive_loaded(&profile.sid) {
                let (done, wrote) = self.reconcile(&hive, &desires, items);
                if wrote {
                    self.outcome.notify_sids.insert(profile.sid.clone());
                }
                done
            } else {
                self.offline_user(&hive, &desires)
            };
            let mut per_item: BTreeMap<i64, (ItemState, String)> = BTreeMap::new();
            for d in &results {
                if let Some(w) = &d.unrestorable {
                    let w = format!("{}: {w}", profile.account);
                    let warnings = &mut self.status(d.owner).warnings;
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
            }
            for d in results {
                let slot = per_item.entry(d.owner).or_insert((d.state, d.detail.clone()));
                if d.state < slot.0 {
                    *slot = (d.state, d.detail);
                }
            }
            for id in applies {
                per_item.entry(id).or_insert((ItemState::Applied, String::new()));
            }
            for (id, (state, detail)) in per_item {
                self.status(id)
                    .users
                    .insert(profile.sid.clone(), (profile.account.clone(), state, detail));
            }
        }
        for (item, _) in &taskbars {
            if profiles.is_empty() {
                self.status(item.id).no_users = true;
            }
        }
        self.default_profile(&taskbars, build, items);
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
                }
            })
            .collect();
        for r in records {
            if !self.frozen.contains(&r.owner) && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref())) {
                done.push(Done {
                    owner: r.owner,
                    key: r.key.clone(),
                    state: ItemState::Removing,
                    detail: "undone at the user's next sign-in".into(),
                    unrestorable: None,
                });
            }
        }
        done
    }

    /// `once` values for new users, in the default profile (16.4).
    fn default_profile(&mut self, taskbars: &[(&ConfigItem, &TaskbarSettings)], build: u32, items: &[ConfigItem]) {
        let mut desires: Vec<Desire> = Vec::new();
        for (item, t) in taskbars {
            for d in taskbar_desires(item, t, build, true) {
                if !desires.iter().any(|x| x.path.eq_ignore_ascii_case(&d.path) && x.name == d.name) {
                    desires.push(d);
                }
            }
        }
        let hive = Hive::User(DEFAULT_MOUNT.to_string());
        let records = self.ledger.records(&hive);
        let needs_write = desires.iter().any(|d| {
            !records
                .iter()
                .any(|r| r.same_place(&d.path, d.name.as_deref()) && r.confirmed && r.written == d.want)
        });
        let needs_undo = records.iter().any(|r| {
            !self.frozen.contains(&r.owner) && !desires.iter().any(|d| r.same_place(&d.path, d.name.as_deref()))
        });
        if !needs_write && !needs_undo {
            return;
        }
        if let Err(e) = self.sys.mount_default_hive() {
            let warning = format!(
                "the default profile could not be loaded ({}); new users get these values after the next check",
                short(&e)
            );
            for (item, _) in taskbars {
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

    // ------------------------------------------------------------------------------------------------- reports

    fn finish(&mut self, items: &[ConfigItem]) {
        let checked = now_text(self.now);
        for item in items {
            let status = self.status.remove(&item.id).unwrap_or_default();
            let contested: BTreeSet<String> = {
                let keys: Vec<String> = match &item.body {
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
                })
                .collect();
            // Taskbar values are reported per user; their keys only when contested.
            for k in &contested {
                if !keys.iter().any(|r| &r.key == k) {
                    keys.push(KeyReport {
                        key: k.clone(),
                        state: ItemState::Contested,
                        detail: String::new(),
                    });
                }
            }
            keys.truncate(MAX_REPORT_KEYS);
            let users: Vec<UserReport> = status
                .users
                .iter()
                .take(MAX_REPORT_USERS)
                .map(|(sid, (account, state, detail))| UserReport {
                    sid: sid.clone(),
                    account: clean_text(account, 256, false),
                    state: *state,
                    detail: clean_text(detail, MAX_DETAIL_CHARS, false),
                })
                .collect();

            let (state, detail) = match &status.explicit {
                Some((s, d)) => (*s, d.clone()),
                None => {
                    let parts: Vec<ItemState> = keys
                        .iter()
                        .map(|k| k.state)
                        .chain(status.users.values().map(|u| u.1))
                        .collect();
                    match ItemState::worst(parts) {
                        None if status.no_users => (ItemState::Applied, "No user profiles yet".to_string()),
                        None => (ItemState::Applied, String::new()),
                        Some(s) => (s, item_detail(s, &keys, &status.users)),
                    }
                }
            };
            let mut warnings = status.warnings.clone();
            for k in &contested {
                warnings.push(format!(
                    "Something else keeps changing {k} (Group Policy, for example); the agent sets it again at each hourly check."
                ));
            }
            let warnings: Vec<String> = warnings
                .iter()
                .take(MAX_WARNINGS)
                .map(|w| clean_text(w, MAX_WARNING_CHARS, false))
                .collect();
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
                let meta = self.ledger.items.get_mut(&id).expect("listed");
                let report = ItemReport {
                    id,
                    configuration_id: meta.configuration_id,
                    revision: meta.revision.max(1),
                    type_name: meta.type_name.clone(),
                    state: ItemState::Removing,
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
                };
                meta.last_state = Some(ItemState::Removing);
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

/// The values a browser item wants, in `HKLM` (16.3).
fn browser_desires(item: &ConfigItem, b: &BrowserSettings) -> Vec<Desire> {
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
            let (path, name, want) = match &p.value {
                PolicyValue::Text(t) => (base, Some(p.name.clone()), Written::Value { data: RegData::Sz(t.clone()) }),
                PolicyValue::Number(n) => (base, Some(p.name.clone()), Written::Value { data: RegData::Dword(*n) }),
                PolicyValue::Bool(v) => (
                    base,
                    Some(p.name.clone()),
                    Written::Value {
                        data: RegData::Dword(u32::from(*v)),
                    },
                ),
                PolicyValue::List(items) => (format!(r"{base}\{}", p.name), None, Written::List { items: items.clone() }),
            };
            out.push(Desire {
                owner: item.id,
                key,
                path,
                name,
                want,
                once: false,
            });
        }
    }
    out
}

/// The values a taskbar item wants in one user's hive (or, `default_only`, its `once` values for the default
/// profile).
fn taskbar_desires(item: &ConfigItem, t: &TaskbarSettings, build: u32, default_only: bool) -> Vec<Desire> {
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
    }
}

/// Reports for a run that did not happen: every item `failed` with `detail`, and every configuration the ledger
/// still holds changes for that is no longer listed as `removing` with the same detail.
pub fn skipped_reports(items: &[ConfigItem], ledger: Option<&Ledger>, detail: &str) -> Vec<ItemReport> {
    let mut out: Vec<ItemReport> = items
        .iter()
        .map(|i| {
            let meta = ledger.and_then(|l| l.items.get(&i.id));
            skipped_report(i.id, i.configuration_id, i.revision, &i.type_name, ItemState::Failed, detail, meta)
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
