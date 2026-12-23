//! Windows Firewall kept on (protocol section 16.37): the local store's settings per network profile. The lockdown
//! (4.1) sets and backs up the same settings, so nothing is written or undone while the device is isolated, and the
//! device is neither isolated nor released while a pass writes them.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use kajigger_common::configs::{ConfigBody, ConfigItem, FirewallProfilesSettings, ItemState, NetworkProfile};

use super::super::ledger::ObjectRecord;
use super::super::sys::{FirewallProfile, Object, System};
use super::{short, Inputs, Pass};

pub(super) const NOT_RUNNING: &str = "Windows Firewall is not running";
pub(super) const ISOLATED: &str = "checked again once the device is released from isolation";

type Fields = Map<String, Value>;

/// The fields of the local store a part sets.
pub(super) fn wanted_fields(f: &FirewallProfilesSettings) -> Fields {
    let mut out = Fields::new();
    out.insert("enabled".into(), json!("True"));
    if f.block_inbound {
        out.insert("inbound".into(), json!("Block"));
    }
    if let Some(on) = f.log_dropped {
        out.insert("log_dropped".into(), json!(if on { "True" } else { "False" }));
    }
    out
}

/// Whether the local store holds a field: the wanted value, or "not configured" where Windows' own default, which is
/// then in effect, is the wanted one.
pub(super) fn field_holds(p: &FirewallProfile, field: &str, want: &Value) -> bool {
    p.local[field] == *want || (p.local[field] == "NotConfigured" && p.active[field] == *want)
}

fn all_hold(p: &FirewallProfile, want: &Fields) -> bool {
    want.iter().all(|(f, v)| field_holds(p, f, v))
}

/// The profiles by name, or why they cannot be read.
pub(super) fn read(sys: &dyn System) -> Result<BTreeMap<NetworkProfile, FirewallProfile>, String> {
    let list = sys
        .firewall_profiles()
        .map_err(|e| format!("could not read the firewall's network profiles: {}", short(&e)))?;
    let map: BTreeMap<_, _> = list.into_iter().map(|p| (p.profile, p)).collect();
    match NetworkProfile::ALL.iter().find(|p| !map.contains_key(p)) {
        Some(p) => Err(format!("the {} firewall profile was not reported", p.as_str())),
        None => Ok(map),
    }
}

/// A state, a detail, and a warning.
type Finding = (ItemState, String, Option<String>);

/// What the settings in effect say about a profile whose local settings are as wanted: its state, and a warning.
fn in_effect(p: &FirewallProfile, want: &Fields, other: Option<&String>) -> Finding {
    let name = p.profile.as_str();
    let failed = |why: String| (ItemState::Failed, why, None);
    if p.active["enabled"] != "True" {
        if let Some(product) = other {
            return (
                ItemState::NotApplicable,
                format!("{product} is this device's firewall"),
                None,
            );
        }
        return failed(if field_holds(p, "enabled", &want["enabled"]) {
            format!("Group Policy turns the firewall off for {name} networks")
        } else {
            format!("the firewall did not stay on for {name} networks")
        });
    }
    if let Some(field) = want.keys().find(|f| !field_holds(p, f, &want[*f])) {
        return failed(format!(
            "Windows refused the change to {} for {name} networks",
            label(field)
        ));
    }
    if want.get("inbound").is_some_and(|v| p.active["inbound"] != *v) {
        return failed(format!("Group Policy lets inbound connections in on {name} networks"));
    }
    let logging = want.get("log_dropped").is_some_and(|v| p.active["log_dropped"] != *v);
    let warning =
        logging.then(|| format!("Group Policy decides whether dropped packets are logged on {name} networks"));
    (ItemState::Applied, String::new(), warning)
}

fn label(field: &str) -> &'static str {
    match field {
        "enabled" => "the firewall",
        "inbound" => "inbound connections",
        _ => "the log of dropped packets",
    }
}

/// What a report-only part (16.38) finds per profile it names.
pub(super) fn look(sys: &dyn System, f: &FirewallProfilesSettings) -> Vec<(NetworkProfile, Finding)> {
    let all = |why: String| {
        f.profiles
            .iter()
            .map(|p| (*p, (ItemState::Failed, why.clone(), None)))
            .collect()
    };
    if !sys.firewall_running() {
        return all(NOT_RUNNING.into());
    }
    let now = match read(sys) {
        Ok(n) => n,
        Err(e) => return all(e),
    };
    let want = wanted_fields(f);
    let off = f.profiles.iter().any(|p| now[p].active["enabled"] != "True");
    let other = if off {
        sys.other_firewalls().first().cloned()
    } else {
        None
    };
    f.profiles
        .iter()
        .map(|p| {
            let current = &now[p];
            let taken = other.is_some() && current.active["enabled"] != "True";
            if taken || all_hold(current, &want) {
                return (*p, in_effect(current, &want, other.as_ref()));
            }
            let change: Vec<String> = want
                .iter()
                .filter(|(field, v)| !field_holds(current, field, v))
                .map(|(field, v)| {
                    let (is, would) = (words(field, &current.active[field]), words(field, v));
                    format!(
                        "{} {} {is}, would be {would}",
                        label(field),
                        if field == "inbound" { "are" } else { "is" }
                    )
                })
                .collect();
            (*p, (ItemState::Differs, change.join("; "), None))
        })
        .collect()
}

fn words(field: &str, v: &Value) -> &'static str {
    match (field, v.as_str().unwrap_or("")) {
        ("inbound", "Block") => "blocked",
        ("inbound", "Allow") => "allowed",
        (_, "True") => "on",
        (_, "False") => "off",
        _ => "not set",
    }
}

fn object(v: &Value) -> Fields {
    v.as_object().cloned().unwrap_or_default()
}

/// What puts `fields` back to what they were before the agent, as far as they still hold what it wrote.
fn put_back(now: &FirewallProfile, prior: &Fields, written: &Fields, fields: &[String]) -> Fields {
    let mut back = Fields::new();
    for f in fields {
        if let (Some(p), Some(w)) = (prior.get(f), written.get(f)) {
            if now.local[f] == *w && p != w {
                back.insert(f.clone(), p.clone());
            }
        }
    }
    back
}

/// What the parts want of one profile, and who.
struct Wanted {
    owner: i64,
    fields: Fields,
}

impl Pass<'_> {
    pub(super) fn firewall_profiles(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        let mut wanted: BTreeMap<NetworkProfile, Wanted> = BTreeMap::new();
        for item in items {
            let Ok(ConfigBody::FirewallProfiles(f)) = &item.body else {
                continue;
            };
            for p in f.profiles.iter().filter(|p| !item.skips(&p.key())) {
                wanted.entry(*p).or_insert_with(|| Wanted {
                    owner: item.id,
                    fields: wanted_fields(f),
                });
            }
        }
        let objects: Vec<Object> = wanted.keys().map(|p| Object::FirewallProfile { profile: *p }).collect();
        let stale: Vec<(NetworkProfile, ObjectRecord)> = self
            .stale(|o| matches!(o, Object::FirewallProfile { .. }), &objects)
            .into_iter()
            .filter_map(|r| match r.object {
                Object::FirewallProfile { profile } => Some((profile, r)),
                _ => None,
            })
            .collect();
        if wanted.is_empty() && stale.is_empty() {
            return;
        }
        if !self.sys.firewall_running() {
            self.profiles_state(&wanted, &stale, ItemState::Failed, NOT_RUNNING, NOT_RUNNING);
            return;
        }
        let released = inputs
            .isolation
            .while_released(&mut || self.keep_profiles(&wanted, &stale, items));
        if !released {
            self.isolated_profiles(&wanted, &stale);
        }
    }

    /// The same state for every wanted profile, and `removing` for every one still to be undone.
    fn profiles_state(
        &mut self,
        wanted: &BTreeMap<NetworkProfile, Wanted>,
        stale: &[(NetworkProfile, ObjectRecord)],
        state: ItemState,
        detail: &str,
        removing: &str,
    ) {
        for (p, w) in wanted {
            self.key_state(w.owner, &p.key(), state, detail.to_string());
        }
        for (p, r) in stale {
            self.key_state(r.owner, &p.key(), ItemState::Removing, removing.to_string());
        }
    }

    /// The device is isolated: the settings are only read.
    fn isolated_profiles(
        &mut self,
        wanted: &BTreeMap<NetworkProfile, Wanted>,
        stale: &[(NetworkProfile, ObjectRecord)],
    ) {
        self.profiles_state(&BTreeMap::new(), stale, ItemState::WaitingNetwork, "", ISOLATED);
        let now = read(self.sys).unwrap_or_default();
        for (p, w) in wanted {
            let holds = now
                .get(p)
                .is_some_and(|x| all_hold(x, &w.fields) && in_effect(x, &w.fields, None).0 == ItemState::Applied);
            let (state, detail) = if holds {
                (ItemState::Applied, "")
            } else {
                (ItemState::WaitingNetwork, ISOLATED)
            };
            self.key_state(w.owner, &p.key(), state, detail.into());
        }
    }

    fn keep_profiles(
        &mut self,
        wanted: &BTreeMap<NetworkProfile, Wanted>,
        stale: &[(NetworkProfile, ObjectRecord)],
        items: &[ConfigItem],
    ) {
        let mut now = match read(self.sys) {
            Ok(n) => n,
            Err(e) => {
                self.profiles_state(wanted, stale, ItemState::Failed, &e, &e);
                return;
            }
        };
        let mut set: Vec<(NetworkProfile, Value)> = Vec::new();
        for (p, r) in stale {
            let (prior, written) = (object(r.prior.as_ref().unwrap_or(&Value::Null)), object(&r.written));
            let fields: Vec<String> = written.keys().cloned().collect();
            let back = put_back(&now[p], &prior, &written, &fields);
            if back.is_empty() {
                self.drop_record(&r.object);
            } else {
                set.push((*p, Value::Object(back)));
            }
        }

        // Asked for only when a profile is off.
        let sys = self.sys;
        let mut others: Option<Vec<String>> = None;
        let mut other = |now: &FirewallProfile| -> Option<String> {
            if now.active["enabled"] == "True" {
                return None;
            }
            others.get_or_insert_with(|| sys.other_firewalls()).first().cloned()
        };
        // Profiles to look at again after the writes, and whether a change someone made is corrected.
        let mut kept: Vec<(NetworkProfile, bool)> = Vec::new();
        for (p, w) in wanted {
            let current = &now[p];
            let object_of = Object::FirewallProfile { profile: *p };
            let rec = self.record(&object_of);
            let confirmed = rec.as_ref().is_some_and(|r| r.confirmed);
            let mut prior = rec
                .as_ref()
                .and_then(|r| r.prior.as_ref())
                .map(object)
                .unwrap_or_default();
            let mut written = rec.as_ref().map(|r| object(&r.written)).unwrap_or_default();
            let on = &w.fields["enabled"];
            if confirmed && written.get("enabled") == Some(on) && !field_holds(current, "enabled", on) {
                if let Some(product) = other(current) {
                    // Another firewall turned this one off again after the agent had turned it on: left alone.
                    let why = format!("{product} is this device's firewall");
                    self.key_state(w.owner, &p.key(), ItemState::NotApplicable, why);
                    continue;
                }
            }
            // Settings the part no longer has go back to what they were.
            let gone: Vec<String> = written.keys().filter(|f| !w.fields.contains_key(*f)).cloned().collect();
            let mut change = put_back(current, &prior, &written, &gone);
            for f in &gone {
                prior.remove(f);
                written.remove(f);
            }
            let mut drift = false;
            for (f, v) in &w.fields {
                let before = written.insert(f.clone(), v.clone());
                prior.entry(f.clone()).or_insert_with(|| current.local[f].clone());
                if !field_holds(current, f, v) {
                    drift |= confirmed && before.as_ref() == Some(v);
                    change.insert(f.clone(), v.clone());
                }
            }
            self.put_record(ObjectRecord {
                owner: w.owner,
                key: p.key(),
                object: object_of,
                existed: true,
                prior: Some(Value::Object(prior)),
                written: Value::Object(written),
                confirmed: change.is_empty(),
                secret_version: 0,
            });
            if !change.is_empty() {
                set.push((*p, Value::Object(change)));
            }
            kept.push((*p, drift));
        }
        if let Err(e) = self.save() {
            let why = format!("the change could not be recorded on the device: {}", short(&e));
            self.profiles_state(wanted, stale, ItemState::Failed, &why, &why);
            return;
        }

        let mut errors: BTreeMap<NetworkProfile, String> = BTreeMap::new();
        if !set.is_empty() {
            match self.sys.firewall_profiles_set(&set) {
                Ok(list) => errors.extend(list),
                Err(e) => errors.extend(set.iter().map(|(p, _)| (*p, short(&e)))),
            }
            match read(self.sys) {
                Ok(n) => now = n,
                Err(e) => {
                    for (p, _) in &set {
                        errors.entry(*p).or_insert_with(|| e.clone());
                    }
                }
            }
        }
        for (p, r) in stale {
            match errors.get(p) {
                None => self.drop_record(&r.object),
                Some(e) => self.key_state(r.owner, &p.key(), ItemState::Removing, format!("could not undo: {e}")),
            }
        }
        for (p, drift) in kept {
            let w = &wanted[&p];
            if let Some(e) = errors.get(&p) {
                let why = format!("could not change the firewall for {} networks: {e}", p.as_str());
                self.key_state(w.owner, &p.key(), ItemState::Failed, why);
                continue;
            }
            let object_of = Object::FirewallProfile { profile: p };
            if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object_of) {
                r.confirmed = true;
            }
            let (state, detail, warning) = in_effect(&now[&p], &w.fields, other(&now[&p]).as_ref());
            if let Some(text) = warning {
                self.warn(w.owner, text);
            }
            if drift && state == ItemState::Applied {
                self.drifted(w.owner, &p.key(), "", items);
            }
            self.key_state(w.owner, &p.key(), state, detail);
        }
        let _ = self.save();
    }
}
