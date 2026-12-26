//! Report-only items (protocol section 16.38): compared with the device, never applied.
//!
//! Nothing here can change the device. The comparison sees it only through [`ReadOnly`], which refuses every write; it
//! holds the ledger as a shared reference; and it has neither the pass's way to the server's secrets nor its list of
//! questions for trays. All that is kept is what was found ([`Observed`]), so an event is sent once per change.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::slice;

use serde_json::{json, Value};

use kajigger_common::configs::{
    member_key, x509, AdminAccount, AdminPasswordSettings, CertStore, CertificatesSettings, ConfigBody, ConfigItem,
    DeviceNameSettings, DomainJoinSettings, FirewallProfilesSettings, FirewallRulesSettings, GroupRef, ItemReport,
    ItemState, KeyReport, LocalGroupsSettings, NameInputs, NameToken, PrinterProtocol, PrintersSettings,
    RemoteDesktopSettings, ScriptSettings, VpnSettings, WifiSettings, DEFAULT_PRINTER_KEY, DEVICE_NAME_KEY,
    DOMAIN_JOIN_KEY, FIREWALL_GROUP, MAX_DETAIL_CHARS, MODE_REPORT, RDP_RULE_GROUP,
};
use kajigger_common::protocol::Severity;
use kajigger_common::validate::clean_text;

use super::super::desires;
use super::super::ledger::{Ledger, Observed, Written};
use super::super::readonly::ReadOnly;
use super::super::sys::{
    fields_hold, fw_fields, is_jit_account, printer_fields, vpn_fields, Checked, Hive, Place, RegData, System,
    CLASSES_SUFFIX,
};
use super::super::wifi;
use super::{
    absent_text, blocks_agent, blocks_dhcp, cap_keys, cap_warnings, enterprise_not_here, firewall_profiles, has_user_part, item_detail,
    keep_result, not_here, now_text, overall, place_label, read_value, rule_name, script_plan, short, stage3,
    start_alignment_warning, user_reports, verify_self_signed, wifi_adapters, CurrentValue, Desire, Ev, Inputs,
    Outcome, Pass, Persist, PlaceDesire, Status, NOT_JOINED_WARNING,
};

/// How much of a text a detail shows.
const SHOWN_CHARS: usize = 60;

/// Compares every report-only item and adds its report. One the ledger still holds changes for (it was applied before)
/// is only marked: it is `removing` until those are undone.
pub(super) fn run(
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: Persist<'_>,
    items: &[ConfigItem],
    inputs: &Inputs,
    now: i64,
    outcome: &mut Outcome,
) {
    let wanted: Vec<&ConfigItem> = items.iter().filter(|i| i.report).collect();
    if wanted.is_empty() && ledger.observed.is_empty() {
        return;
    }
    let mut observed = std::mem::take(&mut ledger.observed);
    let read_only = ReadOnly(sys);
    for item in wanted {
        let before = observed.remove(&item.id).unwrap_or_default();
        if ledger.holds(item.id) {
            let kept = ledger.items.get_mut(&item.id).and_then(|m| m.last_report.as_mut());
            for r in outcome.reports.iter_mut().filter(|r| r.id == item.id).chain(kept) {
                as_report_only(r, item);
            }
            continue;
        }
        let mut look = Look {
            sys: &read_only,
            reg: Checked(&read_only),
            ledger,
            items,
            item,
            inputs,
            now,
            observed: before,
            found: Vec::new(),
            users: BTreeMap::new(),
            status: Status::default(),
        };
        let known = look.compare(outcome);
        let after = look.finish(known, outcome);
        ledger.observed.insert(item.id, after);
    }
    if let Err(e) = persist(ledger) {
        log::error!(target: "configs", "the configurations ledger could not be saved: {e}");
    }
}

/// Makes the report of an item that is still being undone one of a report-only item.
fn as_report_only(r: &mut ItemReport, item: &ConfigItem) {
    r.configuration_id = item.configuration_id;
    r.revision = item.revision;
    r.type_name = item.type_name.clone();
    r.mode = Some(MODE_REPORT.into());
    r.applied_at = None;
    r.drift_corrections = 0;
    r.last_drift_at = None;
}

/// What was found for one value, place, or object.
struct Found {
    key: String,
    /// What it is called when the key has several.
    label: String,
    state: ItemState,
    detail: String,
}

struct Look<'a> {
    sys: &'a dyn System,
    reg: Checked<'a>,
    ledger: &'a Ledger,
    items: &'a [ConfigItem],
    item: &'a ConfigItem,
    inputs: &'a Inputs,
    now: i64,
    observed: Observed,
    found: Vec<Found>,
    /// By SID: the account and what was found for it.
    users: BTreeMap<String, (String, Vec<Found>)>,
    status: Status,
}

type Verdict = (ItemState, String);

fn applied() -> Verdict {
    (ItemState::Applied, String::new())
}

fn differs(detail: impl Into<String>) -> Verdict {
    (ItemState::Differs, detail.into())
}

fn failed(detail: impl Into<String>) -> Verdict {
    (ItemState::Failed, detail.into())
}

fn not_applicable(detail: impl Into<String>) -> Verdict {
    (ItemState::NotApplicable, detail.into())
}

impl Look<'_> {
    fn add(&mut self, key: &str, (state, detail): Verdict) {
        self.found.push(Found {
            key: key.into(),
            label: String::new(),
            state,
            detail,
        });
    }

    fn warn(&mut self, text: String) {
        if !self.status.warnings.contains(&text) {
            self.status.warnings.push(text);
        }
    }

    /// Compares the item. `false` when nothing is known yet: a check that has not run (16.8).
    fn compare(&mut self, outcome: &mut Outcome) -> bool {
        let item = self.item;
        let body = match &item.body {
            Ok(b) => b,
            Err(e) => {
                self.status.explicit = Some(failed(e.clone()));
                return true;
            }
        };
        self.machine();
        if has_user_part(item) {
            self.user_part();
        }
        match body {
            ConfigBody::Script(s) => return self.script(s, outcome),
            ConfigBody::Wifi(w) => self.wifi(w),
            ConfigBody::Certificates(c) => self.certificates(c),
            ConfigBody::Vpn(v) => self.vpn(v),
            ConfigBody::AdminPassword(a) => self.admin_password(a),
            ConfigBody::LocalGroups(g) => self.local_groups(g),
            ConfigBody::FirewallRules(f) => self.firewall_rules(f),
            ConfigBody::FirewallProfiles(f) => self.firewall_profiles(f),
            ConfigBody::RemoteDesktop(r) => self.rdp_firewall(r),
            ConfigBody::Printers(p) => self.printers(p),
            ConfigBody::DeviceName(d) => self.device_name(d),
            ConfigBody::DomainJoin(j) => self.domain_join(j),
            ConfigBody::Browser(_) => {
                if self.found.iter().any(|f| f.state == ItemState::Applied) && !self.sys.joined() {
                    self.warn(NOT_JOINED_WARNING.to_string());
                }
            }
            // Registry values and places alone, compared above.
            ConfigBody::Firefox(_)
            | ConfigBody::Taskbar(_)
            | ConfigBody::Time(_)
            | ConfigBody::Registry(_)
            | ConfigBody::Power(_)
            | ConfigBody::ScreenLock(_)
            | ConfigBody::Wallpaper(_)
            | ConfigBody::LocalAccounts(_)
            | ConfigBody::Explorer(_)
            | ConfigBody::Hardening(_)
            | ConfigBody::Restrictions(_)
            | ConfigBody::PasswordPolicy(_)
            | ConfigBody::FeaturesServices(_)
            | ConfigBody::BackgroundActivity(_)
            | ConfigBody::MappedDrives(_)
            | ConfigBody::OneDrive(_)
            | ConfigBody::Office(_) => {}
        }
        true
    }

    // ------------------------------------------------------------------------------- registry values and places

    fn machine(&mut self) {
        let want = desires::machine(self.sys, &self.reg, slice::from_ref(self.item), &self.inputs.files);
        for (_, key, state, detail) in want.keys {
            // Nothing is fetched for a report-only item, so an image only it names never arrives.
            let verdict = if state == ItemState::WaitingDownload {
                differs("the image is not on this device; it would be downloaded and set")
            } else {
                (state, detail)
            };
            self.add(&key, verdict);
        }
        for (_, w) in want.warnings {
            self.warn(w);
        }
        for d in &want.desires {
            let verdict = self.value(&Hive::Machine, d);
            self.push_value(d, verdict);
        }
        for d in &want.places {
            let (state, detail) = self.place(d);
            self.found.push(Found {
                key: d.key.clone(),
                // A switch has one key for all its tasks (16.41).
                label: match d.place {
                    Place::Task { .. } => place_label(&d.place),
                    _ => String::new(),
                },
                state,
                detail,
            });
        }
        for (_, key, name, running) in &want.services {
            let now = self
                .sys
                .place_read(&Place::Service { name: name.clone() })
                .ok()
                .flatten();
            if now.and_then(|v| v.get("running").and_then(Value::as_bool)) == Some(!running) {
                let detail = if *running {
                    "is stopped, would be started"
                } else {
                    "is running, would be stopped"
                };
                self.add(key, differs(detail));
            }
        }
    }

    fn push_value(&mut self, d: &Desire, (state, detail): Verdict) {
        self.found.push(Found {
            key: d.key.clone(),
            label: value_name(d),
            state,
            detail,
        });
    }

    fn value(&self, hive: &Hive, d: &Desire) -> Verdict {
        match read_value(&self.reg, hive, &d.path, d.name.as_deref()) {
            Err(e) => failed(format!("could not read {}: {}", value_name(d), short(&e))),
            Ok(c) if Pass::holds(&c, &d.want) => applied(),
            Ok(c) => {
                // What someone else wrote in a place of the technician's choosing, or in a user's own settings, is not
                // repeated: it can be anything.
                let typed = !matches!(self.item.body, Ok(ConfigBody::Registry(_)));
                let show = typed && (*hive == Hive::Machine || d.key.starts_with("drive:"));
                differs(difference(&c, d, show))
            }
        }
    }

    fn place(&mut self, d: &PlaceDesire) -> Verdict {
        // As in a pass that applies: a slow place that held is read again after a day.
        let fresh = self.observed.revision == self.item.revision && !self.inputs.retry_scripts;
        if let Some(at) = self.observed.held_at.get(&d.key).filter(|_| fresh && d.place.slow()) {
            if self.now - at < 24 * 3600 {
                return applied();
            }
        }
        self.observed.held_at.remove(&d.key);
        match self.sys.place_read(&d.place) {
            Err(e) => failed(format!("could not read {}: {}", place_label(&d.place), short(&e))),
            Ok(None) if d.absent_ok => (ItemState::Applied, absent_text(&d.place).into()),
            Ok(None) => not_applicable(not_here(&d.place)),
            Ok(Some(c)) if Place::holds(&c, &d.want) => {
                if d.place.slow() {
                    self.observed.held_at.insert(d.key.clone(), self.now);
                }
                applied()
            }
            Ok(Some(c)) => differs(format!(
                "is {}, would be {}",
                place_text(&d.place, &c),
                place_text(&d.place, &d.want)
            )),
        }
    }

    // ------------------------------------------------------------------------------------------------------ users

    /// The user part, per profile. `once` values count like the others: they are compared with what is there now.
    fn user_part(&mut self) {
        let item = self.item;
        let profiles = match self.sys.profiles() {
            Ok(p) => p,
            Err(e) => {
                self.status.explicit = Some(failed(format!("the user profiles cannot be read: {}", short(&e))));
                return;
            }
        };
        let profiles: Vec<_> = profiles.into_iter().filter(|p| !is_jit_account(&p.account)).collect();
        if let Some(w) = start_alignment_warning(item, self.sys.windows_build()) {
            self.warn(w.into());
        }
        self.status.no_users = profiles.is_empty();
        for p in profiles {
            let (hive, classes) = (
                Hive::User(p.sid.clone()),
                Hive::User(format!("{}{CLASSES_SUFFIX}", p.sid)),
            );
            let loaded = |h: &Hive| matches!(h, Hive::User(name) if self.sys.hive_loaded(name));
            let (main_loaded, classes_loaded) = (loaded(&hive), loaded(&classes));
            let is_admin = self.sys.is_admin(&p.sid);
            let want = desires::user(
                self.sys,
                &self.reg,
                slice::from_ref(item),
                Some(&p.sid),
                is_admin,
                classes_loaded,
                &self.inputs.files,
                &|_, _| false,
            );
            let mut found = Vec::new();
            for (hive, loaded, list) in [
                (&hive, main_loaded, &want.main),
                (&classes, classes_loaded, &want.classes),
            ] {
                for d in list {
                    let (state, detail) = if loaded {
                        self.value(hive, d)
                    } else {
                        (ItemState::WaitingSignIn, String::new())
                    };
                    found.push(Found {
                        key: d.key.clone(),
                        label: value_name(d),
                        state,
                        detail,
                    });
                }
            }
            if let (Ok(ConfigBody::Printers(printers)), true) = (&item.body, want.applies.contains(&item.id)) {
                if let Some((state, detail)) = self.default_printer(printers, &hive, main_loaded) {
                    found.push(Found {
                        key: DEFAULT_PRINTER_KEY.into(),
                        label: String::new(),
                        state,
                        detail,
                    });
                }
            }
            for (_, key, why) in &want.failed {
                self.add(key, failed(why.clone()));
                found.push(Found {
                    key: key.clone(),
                    label: String::new(),
                    state: ItemState::Failed,
                    detail: why.clone(),
                });
            }
            if !want.applies.contains(&item.id) {
                for (_, why) in &want.not_applicable {
                    let (state, detail) = not_applicable(why.clone());
                    found.push(Found {
                        key: String::new(),
                        label: String::new(),
                        state,
                        detail,
                    });
                }
                if found.is_empty() {
                    continue;
                }
            }
            // A drive that is not mapped as wanted says so once, not for each of the values Windows keeps for it.
            let unmapped: BTreeSet<String> = found
                .iter()
                .filter(|f| f.key.starts_with("drive:") && f.label == "RemotePath" && f.state == ItemState::Differs)
                .map(|f| f.key.clone())
                .collect();
            found.retain(|f| f.label == "RemotePath" || !unmapped.contains(&f.key));
            self.users.insert(p.sid, (p.account, found));
        }
    }

    /// The user's default printer, as Windows keeps it for programs: `name,winspool,port`.
    fn default_printer(&self, p: &PrintersSettings, hive: &Hive, loaded: bool) -> Option<Verdict> {
        let (printer, _) = p.default_printer.as_ref()?;
        if !loaded {
            return Some((ItemState::WaitingSignIn, String::new()));
        }
        let want = stage3::default_printer_name(p, printer);
        let current = match self
            .reg
            .get(hive, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Device")
        {
            Ok(Some(RegData::Sz(d))) => d.split(',').next().unwrap_or("").to_string(),
            Ok(_) => String::new(),
            Err(e) => return Some(failed(format!("could not read the default printer: {}", short(&e)))),
        };
        Some(if current.eq_ignore_ascii_case(&want) {
            applied()
        } else {
            let is = if current.is_empty() {
                "not set".to_string()
            } else {
                quoted(&current)
            };
            differs(format!("the default printer is {is}, would be {}", quoted(&want)))
        })
    }

    // ------------------------------------------------------------------------------------------- check and fix (16.8)

    /// The check runs on its schedule; its fix is not even in the job (see [`script_plan`]).
    fn script(&mut self, s: &ScriptSettings, outcome: &mut Outcome) -> bool {
        let item = self.item;
        for r in self.inputs.script_results.iter().filter(|r| r.report) {
            if r.item_id == item.id && r.revision == item.revision {
                keep_result(&mut self.observed.scripts, r);
            }
        }
        let plan = script_plan(
            self.sys,
            item,
            s,
            Some(&self.observed.scripts),
            self.inputs.retry_scripts,
            self.now,
        );
        outcome.scripts_due.extend(plan.jobs);
        self.status.explicit = plan.explicit;
        let key = format!("script:{}", item.id);
        if let Some(verdict) = plan.key {
            self.add(&key, verdict);
        }
        for (sid, (account, state, detail)) in plan.users {
            let found = Found {
                key: key.clone(),
                label: String::new(),
                state,
                detail,
            };
            self.users.insert(sid, (account, vec![found]));
        }
        plan.known
    }

    // --------------------------------------------------------------------------------------------------- the network

    /// By the profile's settings: the key is neither asked for nor compared.
    fn wifi(&mut self, w: &WifiSettings) {
        if self.item.skips(&w.key()) {
            return;
        }
        let interfaces = self.sys.wlan_interfaces();
        let verdict = match wifi_adapters(&interfaces) {
            Err(no_wifi) => no_wifi,
            Ok(list) => match enterprise_not_here(self.sys, w) {
                Some(why) => not_applicable(why),
                None => self.wifi_profiles(w, list),
            },
        };
        self.add(&w.key(), verdict);
    }

    fn wifi_profiles(&self, w: &WifiSettings, interfaces: &[String]) -> Verdict {
        let want = wifi::fields_of(&wifi::for_device(w, self.sys.ad_joined()));
        let mut verdict = applied();
        for iface in interfaces {
            match self.sys.wlan_get(iface, &w.ssid) {
                Err(e) => return failed(format!("could not read the Wi-Fi profile: {}", short(&e))),
                Ok(None) => verdict = differs("the Wi-Fi profile would be added"),
                Ok(Some(mut xml)) => {
                    let same = wifi::read_profile(&xml).fields == want;
                    kajigger_common::secret::wipe_string(&mut xml);
                    if !same && verdict.0 == ItemState::Applied {
                        verdict = differs("the Wi-Fi profile has other settings and would be changed");
                    }
                }
            }
        }
        verdict
    }

    /// Without the pre-shared key.
    fn vpn(&mut self, v: &VpnSettings) {
        if self.item.skips(&v.key()) {
            return;
        }
        let fields = vpn_fields(v);
        let verdict = match self.sys.vpn_read(&v.name) {
            Err(e) => failed(format!("could not read the VPN connection: {}", short(&e))),
            Ok(None) => differs("the connection would be created"),
            Ok(Some(c)) => {
                if !v.replace_existing {
                    self.warn(format!(
                        "an all-users connection named {} already exists here, and this part does not replace one",
                        v.name
                    ));
                }
                if fields_hold(&c, &fields) {
                    applied()
                } else {
                    differs(fields_difference(&c, &fields))
                }
            }
        };
        self.add(&v.key(), verdict);
        if v.authentication == "MachineCertificate" && !self.sys.machine_client_cert() {
            self.warn("no machine certificate for client authentication on this device".into());
        }
    }

    fn certificates(&mut self, c: &CertificatesSettings) {
        for cert in &c.certificates {
            let key = cert.key();
            if self.item.skips(&key) {
                continue;
            }
            let label = cert
                .name
                .clone()
                .unwrap_or_else(|| format!("certificate {}", &cert.thumbprint[..8]));
            let present = match self.sys.cert_has(cert.store, &cert.thumbprint) {
                Ok(p) => p,
                Err(e) => {
                    self.add(
                        &key,
                        failed(format!("could not read the certificate store: {}", short(&e))),
                    );
                    continue;
                }
            };
            let checked = x509::inspect(&cert.der).and_then(|f| {
                if cert.store == CertStore::Root {
                    verify_self_signed(&f)?;
                }
                Ok((f.not_after, x509::check(cert.store, &f, self.now)))
            });
            let verdict = match checked {
                Ok((_, Ok(warnings))) => {
                    for w in warnings {
                        self.warn(w);
                    }
                    if present {
                        applied()
                    } else {
                        differs("the certificate would be added")
                    }
                }
                Ok((not_after, Err(_))) if present && not_after < self.now => {
                    let on = now_text(not_after).unwrap_or_default();
                    self.warn(format!("{label} expired on {}", on.get(..10).unwrap_or("")));
                    applied()
                }
                Ok((_, Err(e))) | Err(e) => failed(format!("{label}: {e}")),
            };
            self.add(&key, verdict);
        }
    }

    // ---------------------------------------------------------------------------------------------- the firewall

    fn firewall_rules(&mut self, f: &FirewallRulesSettings) {
        let id = self.item.id;
        let running = self.sys.firewall_running();
        let current = if running {
            self.sys.firewall_rules(FIREWALL_GROUP)
        } else {
            Ok(Vec::new())
        };
        for r in &f.rules {
            let key = format!("firewall:{id}:{}", r.name.to_lowercase());
            if self.item.skips(&key) {
                continue;
            }
            let name = rule_name(id, &r.name);
            let verdict = if !running {
                failed(firewall_profiles::NOT_RUNNING)
            } else if blocks_agent(r, self.inputs) {
                failed("this rule would block the agent's connection to the server")
            } else if blocks_dhcp(r) {
                failed(stage3::BLOCKS_DHCP)
            } else {
                match &current {
                    Err(e) => failed(format!("could not read the firewall rules: {}", short(e))),
                    Ok(list) => match list
                        .iter()
                        .find(|v| v.get("name").and_then(Value::as_str) == Some(&name))
                    {
                        None => differs("the rule would be added"),
                        Some(c) if fields_hold(c, &fw_fields(r)) => applied(),
                        Some(c) => differs(fields_difference(c, &fw_fields(r))),
                    },
                }
            };
            self.add(&key, verdict);
        }
    }

    fn firewall_profiles(&mut self, f: &FirewallProfilesSettings) {
        let item = self.item;
        let sys = self.sys;
        // What the lockdown set is not the device's own state, so the profiles are read while nothing can change it.
        let mut seen = None;
        let released = self
            .inputs
            .isolation
            .while_released(&mut || seen = Some(firewall_profiles::look(sys, f)));
        let seen = seen.unwrap_or_else(|| firewall_profiles::look(sys, f));
        for (p, (state, detail, warning)) in seen {
            if item.skips(&p.key()) {
                continue;
            }
            if !released && state != ItemState::Applied {
                self.add(
                    &p.key(),
                    (ItemState::WaitingNetwork, firewall_profiles::ISOLATED.into()),
                );
                continue;
            }
            if let Some(w) = warning {
                self.warn(w);
            }
            self.add(&p.key(), (state, detail));
        }
    }

    fn rdp_firewall(&mut self, r: &RemoteDesktopSettings) {
        const KEY: &str = "rdp:firewall";
        let Some(on) = r.firewall.filter(|_| !self.item.skips(KEY)) else {
            return;
        };
        // On Windows Home the key is not applicable already.
        if super::super::desires3::home(&self.sys.edition()) {
            return;
        }
        let verdict = match self.sys.firewall_rules(RDP_RULE_GROUP) {
            Err(e) => failed(format!("could not read the Remote Desktop rules: {}", short(&e))),
            Ok(rules) => {
                let states: Vec<bool> = rules
                    .iter()
                    .filter_map(|v| v.get("enabled").and_then(Value::as_bool))
                    .collect();
                match states.iter().filter(|e| **e != on).count() {
                    0 => applied(),
                    n => {
                        let (is, would) = if on { ("off", "on") } else { ("on", "off") };
                        differs(format!(
                            "{n} of {} Remote Desktop rules are {is}, would be {would}",
                            states.len()
                        ))
                    }
                }
            }
        };
        self.add(KEY, verdict);
    }

    // ----------------------------------------------------------------------------------------- accounts and groups

    /// Whether the account is there and enabled. No password is made, asked for, or compared.
    fn admin_password(&mut self, a: &AdminPasswordSettings) {
        if self.item.skips(&a.key()) {
            return;
        }
        let verdict = self.admin_account(a);
        self.add(&a.key(), verdict);
    }

    fn admin_account(&mut self, a: &AdminPasswordSettings) -> Verdict {
        if self.sys.domain_controller() {
            return not_applicable(stage3::DC_NO_ACCOUNTS);
        }
        let unreadable = |e: io::Error| failed(format!("the local accounts cannot be read: {}", short(&e)));
        let name = match &a.account {
            AdminAccount::Named(n) => n.clone(),
            AdminAccount::Builtin => match self.sys.account(500) {
                Err(e) => return unreadable(e),
                Ok(None) => return failed("the built-in Administrator is not found"),
                Ok(Some(acc)) => {
                    // Applying leaves a disabled built-in Administrator disabled, so that is no difference.
                    return if stage3::laps_manages(&self.reg, &acc.name, true) {
                        not_applicable(stage3::LAPS_HANDLES)
                    } else {
                        applied()
                    };
                }
            },
        };
        if stage3::laps_manages(&self.reg, &name, false) {
            return not_applicable(stage3::LAPS_HANDLES);
        }
        match self.sys.local_user(&name) {
            Err(e) => unreadable(e),
            Ok(None) => differs("the account would be created"),
            Ok(Some(u)) => {
                if !a.take_over_existing {
                    self.warn(format!(
                        "an account named {name} already exists; this part does not take over existing accounts"
                    ));
                }
                if u.enabled {
                    applied()
                } else {
                    differs("the account is disabled, would be enabled")
                }
            }
        }
    }

    fn local_groups(&mut self, g: &LocalGroupsSettings) {
        if self.sys.domain_controller() {
            for k in g.keys().iter().filter(|k| !self.item.skips(k)) {
                self.add(k, not_applicable("a domain controller has no local groups"));
            }
            return;
        }
        let protected: BTreeSet<String> = self
            .ledger
            .rotations
            .values()
            .map(|r| r.sid.to_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        for change in &g.groups {
            let (label, sid) = match &change.group {
                GroupRef::Sid(s) => (s.clone(), Some(s.clone())),
                GroupRef::Name(n) => (n.clone(), self.sys.resolve(n).ok().flatten()),
            };
            let sid = sid
                .filter(|s| matches!(self.sys.local_group(s), Ok(Some(_))))
                .map(|s| s.to_uppercase());
            let members: Option<Result<Vec<String>, String>> = sid.as_ref().map(|s| {
                let list = self.sys.group_members(s).map_err(|e| short(&e))?;
                Ok(list.into_iter().map(|m| m.to_uppercase()).collect())
            });
            let entries = change
                .add
                .iter()
                .map(|m| (m, true))
                .chain(change.remove.iter().map(|m| (m, false)));
            for (member, add) in entries {
                let key = member_key(&change.group, member);
                if self.item.skips(&key) {
                    continue;
                }
                let verdict = match (&sid, &members) {
                    (Some(group), Some(Ok(now))) => self.member(group, now, member, add, &protected),
                    (_, Some(Err(e))) => failed(format!("could not read the group: {e}")),
                    _ => not_applicable(format!("no group {label} on this device")),
                };
                self.add(&key, verdict);
            }
        }
    }

    fn member(&self, group: &str, now: &[String], member: &str, add: bool, protected: &BTreeSet<String>) -> Verdict {
        let sid = if member.to_ascii_uppercase().starts_with("S-1-") {
            member.to_ascii_uppercase()
        } else {
            match self.sys.resolve(member) {
                Ok(Some(s)) => s.to_uppercase(),
                Ok(None) => return failed(format!("cannot find {member}")),
                Err(e) => return failed(format!("cannot find {member}: {}", short(&e))),
            }
        };
        match (now.contains(&sid), add) {
            (true, true) | (false, false) => applied(),
            (false, true) => differs("is not a member, would be added"),
            (true, false) => match stage3::removal_refused(self.sys, group, &sid, now, protected) {
                Some(why) => failed(why),
                None => differs("is a member, would be removed"),
            },
        }
    }

    // --------------------------------------------------------------------------------------------------- printers

    fn printers(&mut self, p: &PrintersSettings) {
        let shared = p
            .shared
            .iter()
            .map(|path| (format!("printer:{}", path.to_lowercase()), path));
        let shared: Vec<(String, &String)> = shared.filter(|(k, _)| !self.item.skips(k)).collect();
        let tcp = p
            .tcpip
            .iter()
            .map(|t| (format!("printer:{}", t.name.to_lowercase()), t));
        let tcp: Vec<_> = tcp.filter(|(k, _)| !self.item.skips(k)).collect();
        if !self.sys.spooler_running() {
            for key in shared.iter().map(|(k, _)| k).chain(tcp.iter().map(|(k, _)| k)) {
                self.add(key, not_applicable("the Print Spooler service is not running"));
            }
            return;
        }
        if !shared.is_empty() {
            let connections = self.sys.shared_printers();
            for (key, path) in &shared {
                let verdict = match &connections {
                    Err(e) => failed(format!("could not read the printer connections: {}", short(e))),
                    Ok(list) if list.iter().any(|c| c.eq_ignore_ascii_case(path)) => applied(),
                    Ok(_) => differs("the printer would be added"),
                };
                self.add(key, verdict);
            }
        }
        for (key, t) in &tcp {
            let verdict = match self.sys.tcp_printer_read(&t.name) {
                Err(e) => failed(format!("could not read the printer: {}", short(&e))),
                Ok(None) => differs("the printer would be added"),
                Ok(Some(c)) => {
                    let mut want = printer_fields(t);
                    let same = c
                        .get("address")
                        .and_then(Value::as_str)
                        .is_some_and(|a| a.eq_ignore_ascii_case(&t.address))
                        && c.get("port_number").and_then(Value::as_u64) == Some(u64::from(t.port));
                    if same {
                        // A printer already at this address keeps its own port.
                        want = json!({ "name": want["name"], "driver": want["driver"], "location": want["location"],
                                       "comment": want["comment"] });
                    } else if t.protocol != PrinterProtocol::Ipp {
                        self.warn(format!(
                            "a printer named {} with another address already exists here",
                            t.name
                        ));
                    }
                    if fields_hold(&c, &want) {
                        applied()
                    } else {
                        differs(fields_difference(&c, &want))
                    }
                }
            };
            self.add(key, verdict);
        }
    }

    // --------------------------------------------------------------------------------------------- name and domain

    fn device_name(&mut self, d: &DeviceNameSettings) {
        if self.item.skips(DEVICE_NAME_KEY) {
            return;
        }
        let verdict = self.device_name_verdict(d);
        self.add(DEVICE_NAME_KEY, verdict);
    }

    fn device_name_verdict(&self, d: &DeviceNameSettings) -> Verdict {
        if self.sys.domain_controller() {
            return not_applicable("a domain controller is never renamed here");
        }
        let (serial, asset) = self.sys.name_inputs().unwrap_or_default();
        // Random characters are drawn when the part is applied; these only stand in for them.
        let want = match d.expand(&NameInputs {
            serial,
            asset,
            random4: "0000".into(),
        }) {
            Ok(n) => n,
            Err(e) => return failed(e),
        };
        let (active, pending) = match self.sys.computer_names() {
            Ok(n) => n,
            Err(e) => return failed(format!("could not read the device's name: {}", short(&e))),
        };
        let random = d.tokens.contains(&NameToken::Random4);
        if !random && active.eq_ignore_ascii_case(&want) {
            return applied();
        }
        if !random && pending.eq_ignore_ascii_case(&want) {
            return (
                ItemState::WaitingRestart,
                format!("the device is named {want} at the next restart"),
            );
        }
        if let Some(domain) = self.sys.domain_info().dns {
            let join = self.items.iter().any(|i| {
                i.configuration_id == self.item.configuration_id
                    && matches!(&i.body, Ok(ConfigBody::DomainJoin(j)) if j.domain.eq_ignore_ascii_case(&domain))
            });
            if !join {
                return not_applicable(format!(
                    "this device is joined to {domain}; renaming it needs a domain join part for {domain} in this bundle"
                ));
            }
        }
        differs(if random {
            format!("is {active}, would get a name from the pattern {}", quoted(&d.pattern))
        } else {
            format!("is {active}, would be {want}")
        })
    }

    /// No domain controller is looked for and no password is asked for.
    fn domain_join(&mut self, j: &DomainJoinSettings) {
        if self.item.skips(DOMAIN_JOIN_KEY) {
            return;
        }
        let info = self.sys.domain_info();
        let verdict = if self.sys.domain_controller() {
            not_applicable("this device is a domain controller")
        } else if super::super::desires3::home(&self.sys.edition()) {
            not_applicable("Windows Home cannot join a domain")
        } else if let Some(dns) = &info.dns {
            if stage3::joined_to(&info, j) {
                applied()
            } else {
                not_applicable(format!("joined to {dns}; left as is"))
            }
        } else if info.entra {
            not_applicable("this device is joined to Entra ID; left as is")
        } else {
            differs(format!("is not joined to a domain, would be joined to {}", j.domain))
        };
        self.add(DOMAIN_JOIN_KEY, verdict);
    }

    // ----------------------------------------------------------------------------------------------------- report

    /// The item's report and event, and what is remembered of it.
    fn finish(self, known: bool, outcome: &mut Outcome) -> Observed {
        let Look {
            item,
            now,
            mut observed,
            found,
            users,
            mut status,
            ..
        } = self;
        observed.revision = item.revision;
        observed.held_at.retain(|_, at| now - *at < 24 * 3600);
        if !known {
            return observed;
        }
        let mut differing = BTreeSet::new();
        // What cannot be told now (a user signed out, a value that cannot be read) stays as it was last seen: a user
        // who signs in every morning is no news.
        let mut note = |key: String, state: ItemState| match state {
            ItemState::Differs => {
                differing.insert(key);
            }
            ItemState::Applied | ItemState::Contested | ItemState::NotApplicable => {}
            _ => {
                if observed.differs.contains(&key) {
                    differing.insert(key);
                }
            }
        };
        let mut keys = Vec::new();
        for (key, (state, detail)) in by_key(&found) {
            note(key.to_string(), state);
            keys.push(KeyReport {
                key: key.to_string(),
                state,
                detail: clean_text(&detail, MAX_DETAIL_CHARS, false),
                reason: None,
                secret_version: None,
            });
        }
        for (sid, (account, found)) in &users {
            let per_key = by_key(found);
            for (key, (state, _)) in &per_key {
                note(format!("{sid}|{key}"), *state);
            }
            // A user has no keys in the report, so the detail names them.
            let state = ItemState::worst(per_key.values().map(|v| v.0)).unwrap_or(ItemState::Applied);
            let parts = per_key.iter().filter(|(_, v)| v.0 == state && !v.1.is_empty());
            let detail = parts
                .map(|(k, v)| {
                    if k.is_empty() || *k == format!("script:{}", item.id) {
                        v.1.clone()
                    } else {
                        format!("{k}: {}", v.1)
                    }
                })
                .collect::<Vec<_>>()
                .join("; ");
            status.users.insert(sid.clone(), (account.clone(), state, detail));
        }
        let explicit = status.explicit.is_some();
        let (state, mut detail) = overall(&status, &keys);
        let summary = differs_detail(&keys, &status.users);
        if state == ItemState::Differs {
            detail = summary.clone();
        }
        if explicit && state == ItemState::Failed {
            differing.clone_from(&observed.differs);
        }
        if !differing.is_empty() && differing != observed.differs {
            let detail = clean_text(&summary, MAX_DETAIL_CHARS, false);
            outcome.events.push(Ev {
                severity: Severity::Info,
                message: format!(
                    "Configuration \"{}\" (report only): the device differs: {detail}",
                    item.name
                ),
                data: json!({ "action": "differs", "item_id": item.id, "configuration_id": item.configuration_id,
                              "revision": item.revision, "name": item.name, "detail": detail }),
            });
        }
        observed.differs = differing;
        cap_keys(&mut keys);
        let report = ItemReport {
            id: item.id,
            configuration_id: item.configuration_id,
            revision: item.revision,
            type_name: item.type_name.clone(),
            state,
            detail: clean_text(&detail, MAX_DETAIL_CHARS, false),
            warnings: cap_warnings(&status.warnings),
            keys,
            users: user_reports(&status.users),
            applied_at: None,
            checked_at: now_text(now),
            drift_corrections: 0,
            last_drift_at: None,
            rotation: None,
            mode: Some(MODE_REPORT.into()),
        };
        observed.last_report = Some(report.clone());
        outcome.reports.push(report);
        observed
    }
}

/// One state and detail per key: the worst of what was found for it, naming the values when it has several.
fn by_key(found: &[Found]) -> BTreeMap<&str, Verdict> {
    let mut keys: BTreeMap<&str, Vec<&Found>> = BTreeMap::new();
    for f in found {
        keys.entry(&f.key).or_default().push(f);
    }
    keys.into_iter()
        .map(|(key, list)| {
            let state = ItemState::worst(list.iter().map(|f| f.state)).unwrap_or(ItemState::Applied);
            let mut parts: Vec<String> = Vec::new();
            for f in list.iter().filter(|f| f.state == state && !f.detail.is_empty()) {
                let text = if list.len() > 1 && !f.label.is_empty() && state == ItemState::Differs {
                    format!("{} {}", f.label, f.detail)
                } else {
                    f.detail.clone()
                };
                if !parts.contains(&text) {
                    parts.push(text);
                }
            }
            (key, (state, parts.join("; ")))
        })
        .collect()
}

/// An item that differs: the one difference, or how many there are.
fn differs_detail(keys: &[KeyReport], users: &BTreeMap<String, (String, ItemState, String)>) -> String {
    let key_details: Vec<&KeyReport> = keys.iter().filter(|k| k.state == ItemState::Differs).collect();
    let differing = users.values().filter(|u| u.1 == ItemState::Differs).count();
    if key_details.len() + differing == 1 {
        return item_detail(ItemState::Differs, keys, users);
    }
    let mut parts = Vec::new();
    if !key_details.is_empty() {
        parts.push(format!("{} of {} settings differ", key_details.len(), keys.len()));
    }
    if differing > 0 {
        parts.push(format!("settings differ for {differing} of {} users", users.len()));
    }
    parts.join("; ")
}

// ---------------------------------------------------------------------------------------------- what a detail says

/// A value's name, or its key's last part for a key that is written as a whole.
fn value_name(d: &Desire) -> String {
    match d.name.as_deref() {
        Some("") => "(default)".into(),
        Some(n) => n.to_string(),
        None => d.path.rsplit('\\').next().unwrap_or("").to_string(),
    }
}

/// `is 1, would be 0`. `show` is whether text that is there now may be repeated.
fn difference(current: &CurrentValue, d: &Desire, show: bool) -> String {
    let secret = secret_name(d);
    let is = match current {
        CurrentValue::Value(None) | CurrentValue::List(None) => "is not set".to_string(),
        CurrentValue::Value(Some(v)) => match data_text(v, &secret) {
            Some(t) if show || matches!(v, RegData::Dword(_)) => format!("is {t}"),
            _ => "holds something else".into(),
        },
        CurrentValue::List(Some(l)) => format!("has {}", entries(l.len())),
    };
    let would = match (&d.want, current) {
        (Written::Absent, _) => "would be deleted".to_string(),
        (Written::Value { data }, _) => match data_text(data, &secret) {
            Some(t) => format!("would be {t}"),
            None => "would be set".into(),
        },
        (Written::List { items }, CurrentValue::List(Some(l))) if l.len() == items.len() => "some would change".into(),
        (Written::List { items }, _) => format!("would have {}", entries(items.len())),
    };
    format!("{is}, {would}")
}

fn entries(n: usize) -> String {
    if n == 1 {
        "1 entry".into()
    } else {
        format!("{n} entries")
    }
}

fn quoted(t: &str) -> String {
    if t.chars().count() > SHOWN_CHARS {
        format!("\"{}...\"", t.chars().take(SHOWN_CHARS).collect::<String>())
    } else {
        format!("\"{t}\"")
    }
}

/// How secret a value's name says it is.
#[derive(PartialEq)]
enum Secret {
    No,
    /// Its text may be one; a number is a switch (`PasswordManagerEnabled`).
    Text,
    /// It is named after one.
    All,
}

const SECRET_WORDS: [&str; 9] = [
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "credential",
    "psk",
    "apikey",
];

fn secret_name(d: &Desire) -> Secret {
    named_secret(&d.path, d.name.as_deref())
}

/// `name`: `None` for a key that is written as a whole.
fn named_secret(path: &str, name: Option<&str>) -> Secret {
    let last = path.rsplit('\\').next().unwrap_or("").to_lowercase();
    let name = name.map_or_else(|| last.clone(), str::to_lowercase);
    if name == "pin" || SECRET_WORDS.iter().any(|w| name.ends_with(w)) {
        Secret::All
    } else if name.ends_with("key") || SECRET_WORDS.iter().any(|w| name.contains(w) || last.contains(w)) {
        Secret::Text
    } else {
        Secret::No
    }
}

/// Text that carries a secret inside: a structured value that names one, or an address with a password in it.
fn secret_text(t: &str) -> bool {
    let lower = t.to_lowercase();
    let user_info = t
        .split("://")
        .skip(1)
        .any(|rest| rest.split(['/', '?', '#']).next().unwrap_or("").contains('@'));
    user_info || SECRET_WORDS.iter().any(|w| lower.contains(w))
}

/// Registry data in a detail; `None` for what is not shown.
fn data_text(data: &RegData, secret: &Secret) -> Option<String> {
    let number = |n: u64| (*secret != Secret::All).then(|| n.to_string());
    let text = |t: &str| (*secret == Secret::No && !secret_text(t)).then(|| quoted(t));
    match data {
        RegData::Dword(n) => number(u64::from(*n)),
        RegData::Sz(t) if t.is_empty() => Some("empty".into()),
        RegData::Sz(t) => text(t),
        // REG_EXPAND_SZ and REG_QWORD.
        RegData::Raw { ty: 2, hex } => text(&utf16_text(&super::hex_decode(hex)?)),
        RegData::Raw { ty: 11, hex } => {
            let bytes: [u8; 8] = super::hex_decode(hex)?.try_into().ok()?;
            number(u64::from_le_bytes(bytes))
        }
        RegData::Raw { .. } => None,
    }
}

/// Whether a value may be a secret: one a detail does not show, and binary data and lists of texts by the same rules.
pub(in crate::configs) fn may_be_secret(path: &str, name: Option<&str>, data: &RegData) -> bool {
    let secret = named_secret(path, name);
    match data {
        // A switch, such as "always ask for the password".
        RegData::Dword(0 | 1) => false,
        // REG_MULTI_SZ: every text, not only the first.
        RegData::Raw { ty: 7, hex } => {
            let texts = super::hex_decode(hex).map(|b| {
                let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                String::from_utf16_lossy(&units)
            });
            secret != Secret::No || texts.is_none_or(|t| t.split('\0').any(secret_text))
        }
        RegData::Raw { ty, .. } if ![2, 11].contains(ty) => secret != Secret::No,
        _ => data_text(data, &secret).is_none(),
    }
}

fn utf16_text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn place_text(p: &Place, v: &Value) -> String {
    use kajigger_common::configs::PowerPlan;
    let word = |on: &str, off: &str| {
        if v.as_bool() == Some(true) {
            on.to_string()
        } else {
            off.to_string()
        }
    };
    match (p, v) {
        (Place::Hibernate | Place::Task { .. }, _) => word("on", "off"),
        (Place::AccountDisabled { .. }, _) => word("disabled", "enabled"),
        (Place::Service { .. }, _) => v
            .get("startup")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .replace('_', " "),
        (Place::Feature { .. }, Value::String(s)) => s.replace('_', " "),
        (Place::PowerPlan, Value::String(g)) => {
            let plans = [
                (PowerPlan::Balanced, "Balanced"),
                (PowerPlan::HighPerformance, "High performance"),
                (PowerPlan::PowerSaver, "Power saver"),
            ];
            let known = plans.iter().find(|(p, _)| p.guid().eq_ignore_ascii_case(g));
            known
                .map(|(_, n)| n.to_string())
                .unwrap_or_else(|| "another plan".into())
        }
        (_, Value::String(s)) => quoted(s),
        _ => v.to_string(),
    }
}

/// The fields of a VPN connection, printer, or firewall rule that differ.
fn fields_difference(current: &Value, want: &Value) -> String {
    let text = |v: Option<&Value>| match v {
        None | Some(Value::Null) => "not set".to_string(),
        Some(Value::String(s)) if s.is_empty() => "empty".into(),
        Some(Value::String(s)) => quoted(s),
        Some(Value::Array(l)) if l.is_empty() => "empty".into(),
        Some(Value::Array(l)) => quoted(&l.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
        Some(v) => v.to_string(),
    };
    let fields = want.as_object().into_iter().flatten();
    fields
        .filter(|(k, v)| !fields_hold(current, &json!({ k.as_str(): v })))
        .map(|(k, v)| {
            format!(
                "{} is {}, would be {}",
                k.replace('_', " "),
                text(current.get(k)),
                text(Some(v))
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}
