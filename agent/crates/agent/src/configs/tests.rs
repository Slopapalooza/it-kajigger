//! Configurations against a fake machine: nothing here touches this computer's registry, profiles, or Wi-Fi.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde_json::{json, Value};

use kajigger_common::configs::{parse_section, ConfigItem, ItemReport, ItemState, NetworkProfile, SecretText};

use super::engine::{self, Ev, Outcome, SecretError, Secrets, NOT_JOINED_WARNING};
use super::ledger::{ItemMeta, Ledger, Prior};
use super::sys::{Account, Hive, Place, PowerCaps, Profile, RegData, System, WlanError, DEFAULT_MOUNT};
use super::wifi;

const ADV: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
const SEARCH: &str = r"Software\Microsoft\Windows\CurrentVersion\Search";
const CHROME: &str = r"SOFTWARE\Policies\Google\Chrome";
const EDGE: &str = r"SOFTWARE\Policies\Microsoft\Edge";
const BRAVE: &str = r"SOFTWARE\Policies\BraveSoftware\Brave";
const FIREFOX: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
const PAT: &str = "S-1-5-21-1-2-3-1001";
const SAM: &str = "S-1-5-21-1-2-3-1002";

fn hive_name(hive: &Hive) -> String {
    match hive {
        Hive::Machine => "HKLM".into(),
        Hive::User(n) => n.clone(),
    }
}

struct Fake {
    /// (hive, lowercase path) → values (lowercase name → (name, data)).
    reg: RefCell<BTreeMap<(String, String), BTreeMap<String, (String, RegData)>>>,
    profiles: Vec<Profile>,
    loaded: RefCell<BTreeSet<String>>,
    admins: BTreeSet<String>,
    build: u32,
    joined: bool,
    wlan: RefCell<Result<Vec<String>, WlanError>>,
    /// (interface, lowercase profile) → XML.
    profiles_xml: RefCell<BTreeMap<(String, String), String>>,
    default_mounted: RefCell<bool>,
    mount_fails: bool,
    /// Value names whose writes Windows "refuses" (the write succeeds but the value stays).
    refused: BTreeSet<String>,
    writes: RefCell<usize>,
    /// Interfaces where setting a Wi-Fi profile fails.
    wlan_fails: RefCell<BTreeSet<String>>,
    // Stage 2 (16.5 to 16.17).
    ad: bool,
    dc: bool,
    edition: String,
    boot: RefCell<i64>,
    /// Places that are not registry values; a place not listed is not on the device.
    places: RefCell<BTreeMap<Place, Value>>,
    /// Places whose writes Windows finishes at the next restart.
    restart_places: BTreeSet<Place>,
    /// Places whose writes fail.
    failing_places: BTreeSet<Place>,
    /// Services started (true) or stopped.
    service_calls: RefCell<Vec<(String, bool)>>,
    resyncs: RefCell<usize>,
    sntp: Result<f64, String>,
    caps: PowerCaps,
    schemes: BTreeSet<String>,
    taken: BTreeSet<String>,
    other_admins: usize,
    msa: Vec<String>,
    signed_in: Vec<(u32, String)>,
    /// Stage 3 (16.18 to 16.31).
    s3: RefCell<stage3::Machine>,
    /// The writing methods called, in order.
    written: RefCell<Vec<&'static str>>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            reg: RefCell::default(),
            profiles: Vec::new(),
            loaded: RefCell::default(),
            admins: BTreeSet::new(),
            build: 26100,
            joined: false,
            wlan: RefCell::new(Ok(vec!["{IF-1}".into()])),
            profiles_xml: RefCell::default(),
            default_mounted: RefCell::new(false),
            mount_fails: false,
            refused: BTreeSet::new(),
            writes: RefCell::new(0),
            wlan_fails: RefCell::default(),
            ad: false,
            dc: false,
            edition: "Professional".into(),
            boot: RefCell::new(41),
            places: RefCell::default(),
            restart_places: BTreeSet::new(),
            failing_places: BTreeSet::new(),
            service_calls: RefCell::default(),
            resyncs: RefCell::new(0),
            sntp: Ok(0.5),
            caps: PowerCaps {
                battery: true,
                lid: true,
                hibernate: true,
            },
            schemes: ["381b4222-f694-41f0-9685-ff5bb260df2e".to_string()].into(),
            taken: BTreeSet::new(),
            other_admins: 1,
            msa: Vec::new(),
            signed_in: Vec::new(),
            s3: RefCell::default(),
            written: RefCell::default(),
        }
    }

    fn wrote(&self, method: &'static str) {
        self.written.borrow_mut().push(method);
    }

    fn place(&self, p: &Place) -> Option<Value> {
        self.places.borrow().get(p).cloned()
    }

    fn set_place(&self, p: Place, v: Value) {
        self.places.borrow_mut().insert(p, v);
    }

    fn get(&self, hive: &str, path: &str, name: &str) -> Option<RegData> {
        self.reg
            .borrow()
            .get(&(hive.to_string(), path.to_lowercase()))
            .and_then(|k| k.get(&name.to_lowercase()))
            .map(|(_, d)| d.clone())
    }

    fn put(&self, hive: &str, path: &str, name: &str, data: RegData) {
        self.reg
            .borrow_mut()
            .entry((hive.to_string(), path.to_lowercase()))
            .or_default()
            .insert(name.to_lowercase(), (name.to_string(), data));
    }

    fn key_exists(&self, hive: &str, path: &str) -> bool {
        self.reg.borrow().contains_key(&(hive.to_string(), path.to_lowercase()))
    }

    fn user(&mut self, sid: &str, account: &str, loaded: bool) {
        self.profiles.push(Profile {
            sid: sid.into(),
            account: account.into(),
        });
        if loaded {
            self.loaded.borrow_mut().insert(sid.into());
        }
    }

    fn mounted_check(&self, hive: &Hive) -> io::Result<()> {
        match hive {
            Hive::User(n) if n == DEFAULT_MOUNT && !*self.default_mounted.borrow() => {
                Err(io::Error::other("the default hive is not loaded"))
            }
            Hive::User(n) if n != DEFAULT_MOUNT && !self.loaded.borrow().contains(n) => {
                Err(io::Error::other("the user's hive is not loaded"))
            }
            _ => Ok(()),
        }
    }
}

impl System for Fake {
    fn reg_get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>> {
        self.mounted_check(hive)?;
        Ok(self.get(&hive_name(hive), path, name))
    }
    fn reg_set(&self, hive: &Hive, path: &str, name: &str, data: &RegData) -> io::Result<()> {
        self.wrote("reg_set");
        self.mounted_check(hive)?;
        *self.writes.borrow_mut() += 1;
        if self.refused.contains(name) {
            return Ok(());
        }
        self.put(&hive_name(hive), path, name, data.clone());
        Ok(())
    }
    fn reg_delete(&self, hive: &Hive, path: &str, name: &str) -> io::Result<()> {
        self.wrote("reg_delete");
        self.mounted_check(hive)?;
        if let Some(k) = self.reg.borrow_mut().get_mut(&(hive_name(hive), path.to_lowercase())) {
            k.remove(&name.to_lowercase());
        }
        Ok(())
    }
    fn reg_list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>> {
        self.mounted_check(hive)?;
        Ok(self
            .reg
            .borrow()
            .get(&(hive_name(hive), path.to_lowercase()))
            .map(|k| k.values().cloned().collect()))
    }
    fn reg_replace_values(&self, hive: &Hive, path: &str, values: &[(String, RegData)]) -> io::Result<()> {
        self.wrote("reg_replace_values");
        self.mounted_check(hive)?;
        *self.writes.borrow_mut() += 1;
        let mut reg = self.reg.borrow_mut();
        let k = reg.entry((hive_name(hive), path.to_lowercase())).or_default();
        k.clear();
        for (n, d) in values {
            k.insert(n.to_lowercase(), (n.clone(), d.clone()));
        }
        Ok(())
    }
    fn reg_delete_key_if_empty(&self, hive: &Hive, path: &str) -> io::Result<()> {
        self.wrote("reg_delete_key_if_empty");
        let mut reg = self.reg.borrow_mut();
        let id = (hive_name(hive), path.to_lowercase());
        if reg.get(&id).is_some_and(|k| k.is_empty()) {
            reg.remove(&id);
        }
        Ok(())
    }
    fn profiles(&self) -> io::Result<Vec<Profile>> {
        Ok(self.profiles.clone())
    }
    fn hive_loaded(&self, sid: &str) -> bool {
        self.loaded.borrow().contains(sid)
    }
    fn is_admin(&self, sid: &str) -> bool {
        self.admins.contains(sid)
    }
    fn mount_default_hive(&self) -> io::Result<()> {
        self.wrote("mount_default_hive");
        if self.mount_fails {
            return Err(io::Error::other("in use"));
        }
        *self.default_mounted.borrow_mut() = true;
        Ok(())
    }
    fn unmount_default_hive(&self) -> io::Result<()> {
        self.wrote("unmount_default_hive");
        *self.default_mounted.borrow_mut() = false;
        Ok(())
    }
    fn windows_build(&self) -> u32 {
        self.build
    }
    fn joined(&self) -> bool {
        self.joined
    }
    fn reg_subkeys(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<String>>> {
        self.mounted_check(hive)?;
        let (h, p) = (hive_name(hive), format!("{}\\", path.to_lowercase()));
        let reg = self.reg.borrow();
        let mut found = reg.keys().any(|(kh, kp)| *kh == h && (kp.starts_with(&p) || *kp == path.to_lowercase()));
        let mut out: Vec<String> = Vec::new();
        for (kh, kp) in reg.keys() {
            if *kh != h {
                continue;
            }
            if let Some(rest) = kp.strip_prefix(&p) {
                found = true;
                let child = rest.split('\\').next().unwrap_or("").to_string();
                if !child.is_empty() && !out.contains(&child) {
                    out.push(child);
                }
            }
        }
        Ok(found.then_some(out))
    }
    fn ad_joined(&self) -> bool {
        self.ad
    }
    fn domain_controller(&self) -> bool {
        self.dc
    }
    fn edition(&self) -> String {
        self.edition.clone()
    }
    fn boot_id(&self) -> i64 {
        *self.boot.borrow()
    }
    fn place_read(&self, place: &Place) -> io::Result<Option<Value>> {
        Ok(self.place(place))
    }
    fn place_write(&self, place: &Place, value: &Value) -> io::Result<bool> {
        self.wrote("place_write");
        if self.failing_places.contains(place) {
            return Err(io::Error::other("Windows refused it"));
        }
        *self.writes.borrow_mut() += 1;
        let restart = self.restart_places.contains(place);
        let stored = match (place, value) {
            (Place::Service { .. }, Value::Object(w)) => {
                let mut current = self.place(place).unwrap_or_else(|| json!({ "running": false }));
                for (k, v) in w {
                    current[k] = v.clone();
                }
                current
            }
            (Place::Feature { .. }, Value::String(v)) if restart => json!(format!("{}_pending", v.trim_end_matches('d'))),
            _ => value.clone(),
        };
        self.set_place(place.clone(), stored);
        Ok(restart)
    }
    fn service_control(&self, name: &str, start: bool) -> io::Result<()> {
        self.wrote("service_control");
        self.service_calls.borrow_mut().push((name.to_string(), start));
        let p = Place::Service { name: name.to_string() };
        if let Some(mut v) = self.place(&p) {
            v["running"] = json!(start);
            self.set_place(p, v);
        }
        Ok(())
    }
    fn time_resync(&self) -> io::Result<()> {
        self.wrote("time_resync");
        *self.resyncs.borrow_mut() += 1;
        Ok(())
    }
    fn sntp_offset(&self, _server: &str) -> io::Result<f64> {
        self.sntp.clone().map_err(io::Error::other)
    }
    fn power_caps(&self) -> PowerCaps {
        self.caps
    }
    fn power_scheme_exists(&self, guid: &str) -> bool {
        self.schemes.contains(guid)
    }
    fn account(&self, rid: u32) -> io::Result<Option<Account>> {
        let name = self.place(&Place::AccountName { rid });
        let disabled = self.place(&Place::AccountDisabled { rid });
        Ok(name.map(|n| Account {
            name: n.as_str().unwrap_or("").to_string(),
            disabled: disabled.and_then(|d| d.as_bool()).unwrap_or(false),
        }))
    }
    fn name_taken(&self, name: &str) -> io::Result<bool> {
        Ok(self.taken.iter().any(|t| t.eq_ignore_ascii_case(name)))
    }
    fn other_admins(&self) -> io::Result<usize> {
        Ok(self.other_admins)
    }
    fn microsoft_accounts(&self) -> io::Result<Vec<String>> {
        Ok(self.msa.clone())
    }
    fn signed_in(&self) -> Vec<(u32, String)> {
        self.signed_in.clone()
    }
    fn wlan_interfaces(&self) -> Result<Vec<String>, WlanError> {
        self.wlan.borrow().clone()
    }
    fn wlan_get(&self, interface: &str, profile: &str) -> io::Result<Option<String>> {
        Ok(self
            .profiles_xml
            .borrow()
            .get(&(interface.to_string(), profile.to_lowercase()))
            .cloned())
    }
    fn wlan_set(&self, interface: &str, xml: &str) -> io::Result<()> {
        self.wrote("wlan_set");
        if self.wlan_fails.borrow().contains(interface) {
            return Err(io::Error::other("the adapter refused the profile"));
        }
        let s = wifi::read_profile(xml);
        let _ = s;
        let name = xml.split("<name>").nth(1).and_then(|r| r.split("</name>").next()).unwrap_or("");
        let name = wifi::unescape(name);
        self.profiles_xml
            .borrow_mut()
            .insert((interface.to_string(), name.to_lowercase()), xml.to_string());
        Ok(())
    }
    fn wlan_delete(&self, interface: &str, profile: &str) -> io::Result<()> {
        self.wrote("wlan_delete");
        self.profiles_xml
            .borrow_mut()
            .remove(&(interface.to_string(), profile.to_lowercase()));
        Ok(())
    }
    // Stage 3: the fake machine in tests/stage3.rs.
    fn domain_info(&self) -> super::sys::DomainInfo {
        self.s3.borrow().domain.clone()
    }
    fn find_dc(&self, _domain: &str, rediscover: bool) -> io::Result<Option<String>> {
        let mut m = self.s3.borrow_mut();
        m.dc_lookups.push(rediscover);
        Ok(m.dc.clone())
    }
    fn dns_servers(&self) -> Vec<String> {
        vec!["192.0.2.53".into()]
    }
    fn computer_account_exists(
        &self,
        _dc: &str,
        _user: &str,
        password: &SecretText,
        name: &str,
    ) -> Result<bool, super::sys::NetError> {
        self.wrote("computer_account_exists");
        let m = self.s3.borrow();
        if let Some(e) = &m.join_error {
            return Err(e.clone());
        }
        assert!(!password.expose().is_empty());
        Ok(m.computer_accounts.iter().any(|a| a.eq_ignore_ascii_case(name)))
    }
    fn join_domain(
        &self,
        domain: &str,
        dc: &str,
        ou: Option<&str>,
        user: &str,
        password: &SecretText,
        new_name: bool,
    ) -> Result<(), super::sys::NetError> {
        self.wrote("join_domain");
        let mut m = self.s3.borrow_mut();
        m.joins.push((domain.into(), dc.into(), ou.map(String::from), user.into(), password.expose().into(), new_name));
        if let Some(e) = &m.join_error {
            return Err(e.clone());
        }
        m.domain.dns = Some(domain.into());
        m.domain.netbios = Some(domain.split('.').next().unwrap_or("").into());
        Ok(())
    }
    fn rename_in_domain(&self, name: &str, user: &str, password: &SecretText) -> Result<(), super::sys::NetError> {
        self.wrote("rename_in_domain");
        let mut m = self.s3.borrow_mut();
        m.renames.push((name.into(), user.into(), password.expose().into()));
        if let Some(e) = &m.rename_error {
            return Err(e.clone());
        }
        m.computer.1 = name.to_uppercase();
        Ok(())
    }
    fn computer_names(&self) -> io::Result<(String, String)> {
        Ok(self.s3.borrow().computer.clone())
    }
    fn set_computer_name(&self, name: &str) -> io::Result<()> {
        self.wrote("set_computer_name");
        self.s3.borrow_mut().computer.1 = name.to_uppercase();
        Ok(())
    }
    fn name_inputs(&self) -> io::Result<(String, String)> {
        Ok(("ab12-cd34-ef56-7890".into(), String::new()))
    }
    fn local_user(&self, name: &str) -> io::Result<Option<super::sys::LocalUser>> {
        Ok(self.s3.borrow().users.get(&name.to_lowercase()).cloned())
    }
    fn create_user(&self, name: &str, password: &SecretText) -> io::Result<String> {
        self.wrote("create_user");
        let mut m = self.s3.borrow_mut();
        let sid = format!("S-1-5-21-1-2-3-{}", 1100 + m.users.len());
        m.users.insert(
            name.to_lowercase(),
            super::sys::LocalUser { sid: sid.clone(), name: name.into(), enabled: true, password_age: 0, microsoft: false },
        );
        m.accounts.insert(sid.clone(), format!(r"PC1\{name}"));
        m.passwords.insert(name.to_lowercase(), password.expose().into());
        if m.create_fails {
            // Added, but the call reports a failure after it (its SID could not be read).
            return Err(io::Error::other("the new account is not found"));
        }
        Ok(sid)
    }
    fn set_password(&self, name: &str, password: &SecretText) -> io::Result<()> {
        self.wrote("set_password");
        let mut m = self.s3.borrow_mut();
        if m.set_fails {
            return Err(io::Error::other("the password does not meet the policy"));
        }
        m.passwords.insert(name.to_lowercase(), password.expose().into());
        if let Some(u) = m.users.get_mut(&name.to_lowercase()) {
            u.password_age = 0;
        }
        Ok(())
    }
    fn enable_user(&self, name: &str) -> io::Result<()> {
        self.wrote("enable_user");
        if let Some(u) = self.s3.borrow_mut().users.get_mut(&name.to_lowercase()) {
            u.enabled = true;
        }
        Ok(())
    }
    fn resolve(&self, name: &str) -> io::Result<Option<String>> {
        let m = self.s3.borrow();
        Ok(m.accounts.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)).map(|(s, _)| s.clone()))
    }
    fn account_of(&self, sid: &str) -> Option<String> {
        self.s3.borrow().accounts.get(sid).cloned()
    }
    fn local_group(&self, sid: &str) -> io::Result<Option<String>> {
        let m = self.s3.borrow();
        Ok(m.groups.contains_key(sid).then(|| m.accounts.get(sid).cloned().unwrap_or_default()))
    }
    fn group_members(&self, group_sid: &str) -> io::Result<Vec<String>> {
        Ok(self.s3.borrow().groups.get(group_sid).cloned().unwrap_or_default())
    }
    fn group_add(&self, group_sid: &str, member_sid: &str) -> io::Result<()> {
        self.wrote("group_add");
        let mut m = self.s3.borrow_mut();
        let g = m.groups.entry(group_sid.into()).or_default();
        if !g.iter().any(|s| s.eq_ignore_ascii_case(member_sid)) {
            g.push(member_sid.into());
        }
        Ok(())
    }
    fn group_remove(&self, group_sid: &str, member_sid: &str) -> io::Result<()> {
        self.wrote("group_remove");
        let mut m = self.s3.borrow_mut();
        if let Some(g) = m.groups.get_mut(group_sid) {
            g.retain(|s| !s.eq_ignore_ascii_case(member_sid));
        }
        Ok(())
    }
    fn local_enabled(&self, sid: &str) -> Option<bool> {
        let m = self.s3.borrow();
        m.users.values().find(|u| u.sid == sid).map(|u| u.enabled)
    }
    fn cert_has(&self, store: kajigger_common::configs::CertStore, thumbprint: &str) -> io::Result<bool> {
        Ok(self.s3.borrow().certs.contains(&(store.as_str().to_string(), thumbprint.to_string())))
    }
    fn cert_add(&self, store: kajigger_common::configs::CertStore, _der: &[u8], _name: Option<&str>) -> io::Result<bool> {
        self.wrote("cert_add");
        let thumbprint = kajigger_common::configs::hex_lower(&kajigger_common::configs::sha1(_der));
        Ok(self.s3.borrow_mut().certs.insert((store.as_str().to_string(), thumbprint)))
    }
    fn cert_delete(&self, store: kajigger_common::configs::CertStore, thumbprint: &str) -> io::Result<()> {
        self.wrote("cert_delete");
        self.s3.borrow_mut().certs.remove(&(store.as_str().to_string(), thumbprint.to_string()));
        Ok(())
    }
    fn firewall_running(&self) -> bool {
        !self.s3.borrow().firewall_stopped
    }
    fn firewall_rules(&self, group: &str) -> io::Result<Vec<Value>> {
        let m = self.s3.borrow();
        if group == kajigger_common::configs::RDP_RULE_GROUP {
            return Ok(m.rdp_rules.iter().map(|(n, on)| json!({ "name": n, "enabled": on })).collect());
        }
        Ok(m.rules.values().cloned().collect())
    }
    fn firewall_switch(&self, rules: &[(String, bool)]) -> io::Result<super::sys::Switched> {
        self.wrote("firewall_enable");
        let mut m = self.s3.borrow_mut();
        m.switch_calls += 1;
        let mut done = super::sys::Switched::default();
        if rules.iter().any(|(_, on)| *on) && m.switch_on_fails > 0 {
            m.switch_on_fails -= 1;
            return Err(io::Error::other("PowerShell took too long"));
        }
        for (name, on) in rules {
            if !name.starts_with(kajigger_common::configs::FIREWALL_RULE_PREFIX) {
                m.rdp_rules.insert(name.clone(), *on);
            } else if m.firewall_fails.contains(name) {
                done.errors.push((name.clone(), "access is denied".into()));
            } else if let Some(r) = m.rules.get_mut(name) {
                r["enabled"] = json!(on);
            } else {
                done.missing.push(name.clone());
            }
        }
        Ok(done)
    }
    fn firewall_profiles(&self) -> io::Result<Vec<super::sys::FirewallProfile>> {
        self.s3.borrow().network_profiles()
    }
    fn firewall_profiles_set(&self, set: &[(NetworkProfile, Value)]) -> io::Result<Vec<(NetworkProfile, String)>> {
        self.wrote("firewall_profiles_set");
        Ok(self.s3.borrow_mut().set_network_profiles(set))
    }
    fn other_firewalls(&self) -> Vec<String> {
        self.s3.borrow().other_firewalls.clone()
    }
    fn firewall_apply(&self, set: &[Value], remove: &[String]) -> io::Result<Vec<(String, String)>> {
        self.wrote("firewall_apply");
        let mut m = self.s3.borrow_mut();
        let mut errors = Vec::new();
        for n in remove {
            if m.firewall_fails.contains(n) {
                errors.push((n.clone(), "access is denied".to_string()));
                continue;
            }
            m.rules.remove(n);
        }
        for r in set {
            let name = r["name"].as_str().unwrap_or("").to_string();
            assert!(name.starts_with("ITKJCfg-"), "{name}");
            m.rules.insert(name, r.clone());
        }
        m.firewall_calls += 1;
        Ok(errors)
    }
    fn tcp_printer_read(&self, name: &str) -> io::Result<Option<Value>> {
        Ok(self.s3.borrow().printers.get(&name.to_lowercase()).cloned())
    }
    fn tcp_printer_write(&self, spec: &Value) -> io::Result<()> {
        self.wrote("tcp_printer_write");
        let mut m = self.s3.borrow_mut();
        m.printer_writes.push(spec.clone());
        let name = spec["name"].as_str().unwrap_or("").to_lowercase();
        m.printers.insert(name, spec.clone());
        Ok(())
    }
    fn tcp_printer_remove(&self, name: &str, _port: &str) -> io::Result<()> {
        self.wrote("tcp_printer_remove");
        self.s3.borrow_mut().printers.remove(&name.to_lowercase());
        Ok(())
    }
    fn vpn_read(&self, name: &str) -> io::Result<Option<Value>> {
        Ok(self.s3.borrow().vpns.get(&name.to_lowercase()).cloned())
    }
    fn vpn_write(&self, spec: &Value, psk: Option<&SecretText>, create: bool) -> io::Result<()> {
        self.wrote("vpn_write");
        let mut m = self.s3.borrow_mut();
        m.vpn_writes.push((psk.map(|p| p.expose().to_string()), create));
        let name = spec["name"].as_str().unwrap_or("").to_lowercase();
        m.vpns.insert(name, spec.clone());
        Ok(())
    }
    fn spooler_running(&self) -> bool {
        true
    }
    fn shared_printers(&self) -> io::Result<Vec<String>> {
        Ok(self.s3.borrow().shared.clone())
    }
    fn shared_printer_add(&self, path: &str) -> io::Result<Option<String>> {
        self.wrote("shared_printer_add");
        self.s3.borrow_mut().shared.push(path.into());
        Ok(None)
    }
    fn shared_printer_remove(&self, path: &str) -> io::Result<()> {
        self.wrote("shared_printer_remove");
        self.s3.borrow_mut().shared.retain(|p| !p.eq_ignore_ascii_case(path));
        Ok(())
    }
    fn vpn_remove(&self, name: &str) -> io::Result<()> {
        self.wrote("vpn_remove");
        self.s3.borrow_mut().vpns.remove(&name.to_lowercase());
        Ok(())
    }

}

/// Hands out a password and counts the requests.
struct Server {
    password: Result<String, SecretError>,
    asked: RefCell<Vec<(i64, i64)>>,
}

impl Server {
    fn with(password: &str) -> Server {
        Server {
            password: Ok(password.into()),
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl Secrets for Server {
    fn fetch(&self, id: i64, version: i64) -> Result<SecretText, SecretError> {
        self.asked.borrow_mut().push((id, version));
        self.password.clone().map(SecretText::new)
    }
}

struct Rig {
    fake: Fake,
    ledger: Ledger,
    saves: usize,
    now: i64,
    /// Library images by version (16.11).
    files: super::desires::Files,
    /// Check-and-fix results for the next pass (16.8).
    script_results: Vec<engine::ScriptResult>,
    retry_scripts: bool,
    tray_results: Vec<engine::TrayResult>,
    set_acks: BTreeSet<(i64, String)>,
    rotate: BTreeSet<i64>,
    isolation: engine::IsolationGate,
}

impl Rig {
    fn new(fake: Fake) -> Rig {
        Rig {
            fake,
            ledger: Ledger {
                hmac_key: engine::new_hmac_key(),
                ..Ledger::default()
            },
            saves: 0,
            now: 1_800_000_000,
            files: Default::default(),
            script_results: Vec::new(),
            retry_scripts: false,
            tray_results: Vec::new(),
            set_acks: BTreeSet::new(),
            rotate: BTreeSet::new(),
            isolation: Default::default(),
        }
    }

    fn pass(&mut self, items: &[ConfigItem], server: &Server) -> Outcome {
        self.pass_with(items, server)
    }

    fn pass_with(&mut self, items: &[ConfigItem], server: &dyn Secrets) -> Outcome {
        let mut saves = 0;
        let mut persist = |_: &Ledger| -> io::Result<()> {
            saves += 1;
            Ok(())
        };
        let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
        let inputs = engine::Inputs {
            files: self.files.clone(),
            script_results: std::mem::take(&mut self.script_results),
            retry_scripts: std::mem::take(&mut self.retry_scripts),
            tray_results: std::mem::take(&mut self.tray_results),
            set_acks: std::mem::take(&mut self.set_acks),
            rotate: std::mem::take(&mut self.rotate),
            isolation: self.isolation.clone(),
            server: vec!["203.0.113.10:443".parse().expect("address")],
            agent_exe: r"C:\Program Files\IT-Kajigger\itkj-agent.exe".into(),
            ..Default::default()
        };
        let outcome =
            engine::run(&permit, &self.fake, &mut self.ledger, &mut persist, items, server, &inputs, self.now);
        self.saves += saves;
        // The ledger always survives a save and a load unchanged.
        let text = serde_json::to_string(&self.ledger).expect("ledger");
        assert_eq!(serde_json::from_str::<Ledger>(&text).expect("ledger back"), self.ledger);
        outcome
    }
}

/// The bundle a test part belongs to when the test does not say: 1000 + the part's ID.
fn bundle(id: i64) -> i64 {
    1000 + id
}

fn items(mut list: Value) -> Vec<ConfigItem> {
    for item in list.as_array_mut().into_iter().flatten() {
        if item.get("configuration_id").is_none() {
            let id = item["id"].as_i64().unwrap_or(0);
            item["configuration_id"] = json!(bundle(id));
        }
    }
    let section = parse_section(&json!({ "items": list })).expect("section");
    assert!(section.ignored.is_empty(), "{:?}", section.ignored);
    section.items
}

fn report(o: &Outcome, id: i64) -> &ItemReport {
    o.reports.iter().find(|r| r.id == id).expect("report")
}

fn actions(o: &Outcome) -> Vec<String> {
    o.events
        .iter()
        .map(|e: &Ev| e.data["action"].as_str().unwrap_or("").to_string())
        .collect()
}

fn wifi_item(id: i64, revision: i64, ssid: &str, secret_version: i64) -> Value {
    json!({ "id": id, "revision": revision, "type": "wifi", "name": "Office Wi-Fi", "scope": "machine",
            "settings": { "ssid": ssid, "security": "wpa2_personal" }, "secret_version": secret_version })
}

fn browser_item(id: i64, policies: Value, skip: Value) -> Value {
    json!({ "id": id, "revision": 1, "type": "browser", "name": "Browsers", "scope": "machine",
            "settings": { "browsers": ["chrome", "edge"], "policies": policies }, "skip": skip })
}

fn taskbar_item(id: i64, values: Value) -> Value {
    json!({ "id": id, "revision": 1, "type": "taskbar", "name": "Taskbar", "scope": "user",
            "settings": { "values": values } })
}

// ----------------------------------------------------------------------------------------------------------- Wi-Fi

#[test]
fn wifi_is_set_on_every_interface_checked_and_undone() {
    let fake = Fake::new();
    *fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into(), "{IF-2}".into()]);
    let mut rig = Rig::new(fake);
    let server = Server::with("correct horse");
    let list = items(json!([wifi_item(7, 1, "Acme", 1)]));

    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 7).state, ItemState::Applied, "{:?}", report(&o, 7));
    assert_eq!(report(&o, 7).configuration_id, bundle(7));
    assert_eq!(server.asked.borrow().as_slice(), &[(7, 1)]);
    assert_eq!(actions(&o), vec!["applied"]);
    assert_eq!(o.events[0].data["item_id"], 7);
    assert_eq!(o.events[0].data["configuration_id"], bundle(7));
    for iface in ["{IF-1}", "{IF-2}"] {
        let xml = rig.fake.profiles_xml.borrow()[&(iface.to_string(), "acme".to_string())].clone();
        assert_eq!(wifi::read_profile(&xml).key.as_deref(), Some("correct horse"));
    }
    // The ledger keeps no password, only its HMAC.
    let text = serde_json::to_string(&rig.ledger).unwrap();
    assert!(!text.contains("correct horse"));

    // Unchanged: nothing is asked or set again.
    let o = rig.pass(&list, &server);
    assert_eq!(server.asked.borrow().len(), 1);
    assert!(o.events.is_empty(), "{:?}", o.events);

    // Someone changes the key on one interface: drift, set again.
    let changed = wifi::profile_xml(
        &kajigger_common::configs::WifiSettings {
            ssid: "Acme".into(),
            security: kajigger_common::configs::WifiSecurity::Wpa2Personal,
            auto_connect: true,
            hidden: false,
            eap: None,
        },
        Some("other password"),
    );
    rig.fake
        .profiles_xml
        .borrow_mut()
        .insert(("{IF-2}".into(), "acme".into()), changed);
    let o = rig.pass(&list, &server);
    assert_eq!(actions(&o), vec!["drift_corrected"]);
    assert_eq!(report(&o, 7).drift_corrections, 1);
    assert_eq!(server.asked.borrow().len(), 2);

    // A new secret version: asked for again, not drift.
    let o = rig.pass(&items(json!([wifi_item(7, 2, "Acme", 2)])), &server);
    assert_eq!(server.asked.borrow().last(), Some(&(7, 2)));
    assert_eq!(actions(&o), vec!["applied"]);

    // Removed: the profile is deleted from every interface, and the item leaves the report.
    let o = rig.pass(&[], &server);
    assert!(rig.fake.profiles_xml.borrow().is_empty());
    assert_eq!(actions(&o), vec!["removed"]);
    assert_eq!(o.events[0].data["configuration_id"], bundle(7), "the bundle is remembered by the ledger");
    assert!(o.reports.is_empty());
    assert!(rig.ledger.wifi.is_empty() && rig.ledger.items.is_empty());
}

#[test]
fn wifi_waits_for_the_secret_and_reports_refusals_and_missing_adapters() {
    let mut rig = Rig::new(Fake::new());
    let list = items(json!([wifi_item(7, 1, "Acme", 1)]));
    let offline = Server {
        password: Err(SecretError::Unavailable),
        asked: RefCell::new(Vec::new()),
    };
    let o = rig.pass(&list, &offline);
    assert_eq!(report(&o, 7).state, ItemState::WaitingSecret);
    assert!(rig.fake.profiles_xml.borrow().is_empty());

    let refused = Server {
        password: Err(SecretError::Refused("not assigned to this device".into())),
        asked: RefCell::new(Vec::new()),
    };
    let o = rig.pass(&list, &refused);
    assert_eq!(report(&o, 7).state, ItemState::Failed);
    assert!(report(&o, 7).detail.contains("not assigned"));
    assert_eq!(actions(&o), vec!["failed"]);

    let bad = Server::with("short");
    let o = rig.pass(&list, &bad);
    assert_eq!(report(&o, 7).state, ItemState::Failed);

    *rig.fake.wlan.borrow_mut() = Ok(vec![]);
    let o = rig.pass(&list, &bad);
    assert_eq!(report(&o, 7).state, ItemState::NotApplicable);
    *rig.fake.wlan.borrow_mut() = Err(WlanError::ServiceNotRunning);
    let o = rig.pass(&list, &bad);
    assert_eq!(report(&o, 7).state, ItemState::NotApplicable);
    assert!(report(&o, 7).detail.contains("WLAN AutoConfig"));
}

#[test]
fn open_wifi_needs_no_secret() {
    let mut rig = Rig::new(Fake::new());
    let server = Server {
        password: Err(SecretError::Refused("never asked".into())),
        asked: RefCell::new(Vec::new()),
    };
    let list = items(json!([{ "id": 3, "revision": 1, "type": "wifi", "name": "Guest",
                              "settings": { "ssid": "Guest", "security": "open", "hidden": true } }]));
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 3).state, ItemState::Applied);
    assert!(server.asked.borrow().is_empty());
    let o = rig.pass(&list, &server);
    assert!(o.events.is_empty());
}

// --------------------------------------------------------------------------------------------------------- browser

#[test]
fn browser_policies_are_written_where_they_belong_and_undone_to_what_was_there() {
    let fake = Fake::new();
    // An administrator set this before: undoing must put it back.
    fake.put("HKLM", CHROME, "HomepageLocation", RegData::Sz("https://old".into()));
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([browser_item(8, json!([
        { "name": "HomepageLocation", "value": "https://intranet.example" },
        { "name": "ExtensionInstallForcelist", "value": ["aaa", "bbb"] },
        { "name": "PasswordManagerEnabled", "value": false, "level": "recommended" },
        { "name": "DownloadRestrictions", "value": 3 }
    ]), json!(["edge:HomepageLocation"]))]));

    let o = rig.pass(&list, &server);
    let r = report(&o, 8);
    assert_eq!(r.state, ItemState::Applied, "{r:?}");
    assert_eq!(r.keys.len(), 7, "{:?}", r.keys);
    assert!(r.warnings.iter().any(|w| w == NOT_JOINED_WARNING));
    let f = &rig.fake;
    assert_eq!(f.get("HKLM", CHROME, "HomepageLocation"), Some(RegData::Sz("https://intranet.example".into())));
    assert_eq!(f.get("HKLM", EDGE, "HomepageLocation"), None, "skipped for Edge");
    assert_eq!(f.get("HKLM", &format!(r"{CHROME}\Recommended"), "PasswordManagerEnabled"), Some(RegData::Dword(0)));
    assert_eq!(f.get("HKLM", EDGE, "DownloadRestrictions"), Some(RegData::Dword(3)));
    assert_eq!(f.get("HKLM", &format!(r"{EDGE}\ExtensionInstallForcelist"), "2"), Some(RegData::Sz("bbb".into())));

    // A shorter list replaces the whole key.
    let shorter = items(json!([browser_item(8, json!([
        { "name": "HomepageLocation", "value": "https://intranet.example" },
        { "name": "ExtensionInstallForcelist", "value": ["aaa"] },
        { "name": "PasswordManagerEnabled", "value": false, "level": "mandatory" },
        { "name": "DownloadRestrictions", "value": 3 }
    ]), json!(["edge:HomepageLocation"]))]));
    let o = rig.pass(&shorter, &server);
    assert!(o.events.is_empty(), "a change of settings is not drift: {:?}", o.events);
    assert_eq!(rig.fake.get("HKLM", &format!(r"{CHROME}\ExtensionInstallForcelist"), "2"), None);
    // Moved from recommended to mandatory: the recommended value is undone.
    assert_eq!(rig.fake.get("HKLM", &format!(r"{CHROME}\Recommended"), "PasswordManagerEnabled"), None);
    assert_eq!(rig.fake.get("HKLM", CHROME, "PasswordManagerEnabled"), Some(RegData::Dword(0)));

    // Drift is corrected and counted; the third time within a day it is contested.
    for round in 1..=3 {
        rig.fake.put("HKLM", CHROME, "DownloadRestrictions", RegData::Dword(0));
        rig.now += 3600;
        let o = rig.pass(&shorter, &server);
        assert_eq!(rig.fake.get("HKLM", CHROME, "DownloadRestrictions"), Some(RegData::Dword(3)));
        let r = report(&o, 8);
        assert_eq!(r.drift_corrections, round);
        if round < 3 {
            assert_eq!(actions(&o), vec!["drift_corrected"]);
        } else {
            assert_eq!(actions(&o), vec!["drift_corrected", "contested"]);
            assert_eq!(r.state, ItemState::Applied);
            assert!(r.keys.iter().any(|k| k.key == "chrome:downloadrestrictions" && k.state == ItemState::Contested));
            assert!(r.warnings.iter().any(|w| w.contains("Something else keeps changing")));
        }
    }

    // A user's own later change to one value stays when the item is removed; the rest goes back.
    rig.fake.put("HKLM", EDGE, "DownloadRestrictions", RegData::Dword(1));
    let o = rig.pass(&[], &server);
    assert_eq!(actions(&o), vec!["removed"]);
    let f = &rig.fake;
    assert_eq!(f.get("HKLM", CHROME, "HomepageLocation"), Some(RegData::Sz("https://old".into())));
    assert_eq!(f.get("HKLM", CHROME, "DownloadRestrictions"), None);
    assert_eq!(f.get("HKLM", EDGE, "DownloadRestrictions"), Some(RegData::Dword(1)));
    assert!(!f.key_exists("HKLM", &format!(r"{CHROME}\ExtensionInstallForcelist")));
    assert!(rig.ledger.machine.is_empty());
}

#[test]
fn brave_policies_go_to_braves_own_key() {
    let mut rig = Rig::new(Fake::new());
    let server = Server::with("unused1");
    let list = items(json!([{ "id": 8, "revision": 1, "type": "browser", "name": "Browsers", "scope": "machine",
        "settings": { "browsers": ["chrome", "brave"], "policies": [
            { "name": "DefaultNotificationsSetting", "value": 2 },
            { "name": "TorDisabled", "value": true, "browsers": ["brave"] },
            { "name": "PasswordManagerEnabled", "value": false, "level": "recommended", "browsers": ["brave"] }] } }]));
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 8).state, ItemState::Applied, "{:?}", report(&o, 8));
    let f = &rig.fake;
    assert_eq!(f.get("HKLM", CHROME, "DefaultNotificationsSetting"), Some(RegData::Dword(2)));
    assert_eq!(f.get("HKLM", BRAVE, "DefaultNotificationsSetting"), Some(RegData::Dword(2)));
    assert_eq!(f.get("HKLM", BRAVE, "TorDisabled"), Some(RegData::Dword(1)));
    assert_eq!(f.get("HKLM", CHROME, "TorDisabled"), None);
    assert_eq!(f.get("HKLM", &format!(r"{BRAVE}\Recommended"), "PasswordManagerEnabled"), Some(RegData::Dword(0)));
    rig.pass(&[], &server);
    assert_eq!(rig.fake.get("HKLM", BRAVE, "TorDisabled"), None);
    assert!(rig.ledger.machine.is_empty());
}

#[test]
fn firefox_policies_are_written_as_firefox_reads_them_and_leave_nothing_behind() {
    let fake = Fake::new();
    // An administrator set this before: undoing must put it back, and keep its key.
    fake.put("HKLM", &format!(r"{FIREFOX}\Homepage"), "URL", RegData::Sz("https://old".into()));
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let item = |policies: Value, skip: Value| {
        items(json!([{ "id": 9, "revision": 1, "type": "firefox", "name": "Firefox", "scope": "machine",
                       "settings": { "policies": policies }, "skip": skip }]))
    };
    let policies = json!([
        { "name": r"Homepage\URL", "value": "https://intranet.example" },
        { "name": r"Homepage\Locked", "value": true },
        { "name": "DisableTelemetry", "value": true },
        { "name": "PrivateBrowsingModeAvailability", "value": 1 },
        { "name": r"Permissions\Notifications\BlockNewRequests", "value": true },
        { "name": r"PopupBlocking\Allow", "value": ["https://a.example", "https://b.example"] },
        { "name": "ExtensionSettings", "value": { "*": { "installation_mode": "blocked" } } }
    ]);
    let o = rig.pass(&item(policies.clone(), json!(["firefox:DisableTelemetry"])), &server);
    let r = report(&o, 9);
    assert_eq!(r.state, ItemState::Applied, "{r:?}");
    assert!(r.warnings.is_empty(), "Firefox takes its policies on every device: {:?}", r.warnings);
    assert_eq!(r.keys.len(), 6, "{:?}", r.keys);
    let f = &rig.fake;
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\Homepage"), "URL"), Some(RegData::Sz("https://intranet.example".into())));
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\Homepage"), "Locked"), Some(RegData::Dword(1)));
    assert_eq!(f.get("HKLM", FIREFOX, "DisableTelemetry"), None, "a stronger configuration has it");
    assert_eq!(f.get("HKLM", FIREFOX, "PrivateBrowsingModeAvailability"), Some(RegData::Dword(1)));
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\Permissions\Notifications"), "BlockNewRequests"), Some(RegData::Dword(1)));
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\PopupBlocking\Allow"), "2"), Some(RegData::Sz("https://b.example".into())));
    // JSON goes in as REG_MULTI_SZ, one line: the text, its NUL, and the list's NUL.
    let json = r#"{"*":{"installation_mode":"blocked"}}"#;
    let bytes: Vec<u8> = json.encode_utf16().chain([0, 0]).flat_map(u16::to_le_bytes).collect();
    assert_eq!(
        f.get("HKLM", FIREFOX, "ExtensionSettings"),
        Some(RegData::Raw { ty: 7, hex: crate::library::hex(&bytes) })
    );

    // Nothing to do the second time.
    let before = *rig.fake.writes.borrow();
    let o = rig.pass(&item(policies, json!(["firefox:DisableTelemetry"])), &server);
    assert!(o.events.is_empty(), "{:?}", o.events);
    assert_eq!(*rig.fake.writes.borrow(), before);

    let o = rig.pass(&[], &server);
    assert_eq!(actions(&o), vec!["removed"]);
    let f = &rig.fake;
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\Homepage"), "URL"), Some(RegData::Sz("https://old".into())));
    assert_eq!(f.get("HKLM", &format!(r"{FIREFOX}\Homepage"), "Locked"), None);
    for key in [r"Permissions\Notifications", r"PopupBlocking\Allow", "PopupBlocking"] {
        assert!(!f.key_exists("HKLM", &format!(r"{FIREFOX}\{key}")), "{key}");
    }
    assert!(rig.ledger.machine.is_empty());
}

#[test]
fn a_value_moves_to_the_stronger_configuration_without_being_undone() {
    let mut fake = Fake::new();
    fake.joined = true;
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let weak = browser_item(2, json!([{ "name": "HomepageLocation", "value": "https://weak" }]), json!([]));
    let o = rig.pass(&items(json!([weak])), &server);
    assert!(report(&o, 2).warnings.is_empty(), "a joined device gets no warning");

    // A stronger configuration takes the key; the weaker one skips it.
    let strong = browser_item(1, json!([{ "name": "HomepageLocation", "value": "https://strong" }]), json!([]));
    let weak_skips = browser_item(
        2,
        json!([{ "name": "HomepageLocation", "value": "https://weak" }]),
        json!(["chrome:HomepageLocation", "edge:HomepageLocation"]),
    );
    let o = rig.pass(&items(json!([strong, weak_skips])), &server);
    assert_eq!(rig.fake.get("HKLM", CHROME, "HomepageLocation"), Some(RegData::Sz("https://strong".into())));
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert!(rig.ledger.machine.iter().all(|r| r.owner == 1));

    // When the stronger one goes, the value goes back to what was there before either: nothing.
    let o = rig.pass(&[], &server);
    assert_eq!(rig.fake.get("HKLM", CHROME, "HomepageLocation"), None);
    assert_eq!(actions(&o).iter().filter(|a| *a == "removed").count(), 2);
}

#[test]
fn a_bad_item_fails_alone_and_keeps_its_earlier_changes() {
    let mut rig = Rig::new(Fake::new());
    let server = Server::with("unused1");
    let good = browser_item(8, json!([{ "name": "BlockThirdPartyCookies", "value": true }]), json!([]));
    rig.pass(&items(json!([good])), &server);
    assert_eq!(rig.fake.get("HKLM", EDGE, "BlockThirdPartyCookies"), Some(RegData::Dword(1)));
    let broken = json!({ "id": 8, "revision": 2, "type": "browser", "settings": { "browsers": ["opera"] } });
    let other = taskbar_item(9, json!({ "search": { "value": "hidden" } }));
    let o = rig.pass(&items(json!([broken, other])), &server);
    assert_eq!(report(&o, 8).state, ItemState::Failed);
    assert_eq!(report(&o, 9).state, ItemState::Applied);
    assert_eq!(rig.fake.get("HKLM", EDGE, "BlockThirdPartyCookies"), Some(RegData::Dword(1)), "left alone");
    let unknown = json!({ "id": 10, "revision": 1, "type": "printer", "settings": {} });
    let o = rig.pass(&items(json!([unknown])), &server);
    assert_eq!(report(&o, 10).detail, "unsupported type \"printer\"");
}

// --------------------------------------------------------------------------------------------------------- taskbar

#[test]
fn taskbar_values_reach_signed_in_users_now_and_others_at_sign_in() {
    let mut fake = Fake::new();
    fake.user(PAT, r"PC01\pat", true);
    fake.user(SAM, r"PC01\sam", false);
    fake.user("S-1-5-21-1-2-3-1099", r"PC01\itkjjit_0a1b2c3d", true);
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([taskbar_item(9, json!({
        "start_alignment": { "value": "left", "mode": "once" },
        "search": { "value": "hidden", "mode": "enforce" }
    }))]));

    let o = rig.pass(&list, &server);
    let r = report(&o, 9);
    assert_eq!(r.state, ItemState::WaitingSignIn, "{r:?}");
    assert_eq!(r.detail, "1 of 2 users waits for sign-in");
    assert_eq!(r.users.len(), 2, "the JIT account is left out");
    assert!(o.notify_sids.contains(PAT));
    let f = &rig.fake;
    assert_eq!(f.get(PAT, ADV, "TaskbarAl"), Some(RegData::Dword(0)));
    assert_eq!(f.get(PAT, SEARCH, "SearchboxTaskbarMode"), Some(RegData::Dword(0)));
    assert_eq!(f.get("S-1-5-21-1-2-3-1099", ADV, "TaskbarAl"), None);
    // The default profile gets the "once" value only, and is unloaded again.
    assert_eq!(f.get(DEFAULT_MOUNT, ADV, "TaskbarAl"), Some(RegData::Dword(0)));
    assert_eq!(f.get(DEFAULT_MOUNT, SEARCH, "SearchboxTaskbarMode"), None);
    assert!(!*f.default_mounted.borrow());

    // Sam signs in.
    rig.fake.loaded.borrow_mut().insert(SAM.into());
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 9).state, ItemState::Applied);
    assert_eq!(actions(&o), vec!["applied"]);
    assert_eq!(rig.fake.get(SAM, ADV, "TaskbarAl"), Some(RegData::Dword(0)));

    // Pat changes both: the "once" value stays as Pat set it; the enforced one is set back (drift).
    rig.fake.put(PAT, ADV, "TaskbarAl", RegData::Dword(1));
    rig.fake.put(PAT, SEARCH, "SearchboxTaskbarMode", RegData::Dword(2));
    let o = rig.pass(&list, &server);
    assert_eq!(rig.fake.get(PAT, ADV, "TaskbarAl"), Some(RegData::Dword(1)));
    assert_eq!(rig.fake.get(PAT, SEARCH, "SearchboxTaskbarMode"), Some(RegData::Dword(0)));
    assert_eq!(actions(&o), vec!["drift_corrected"]);

    // Removed while Sam is signed out: Pat's values are undone now (the one Pat changed stays), Sam's later.
    rig.fake.loaded.borrow_mut().remove(SAM);
    let o = rig.pass(&[], &server);
    assert_eq!(report(&o, 9).state, ItemState::Removing);
    assert_eq!(rig.fake.get(PAT, ADV, "TaskbarAl"), Some(RegData::Dword(1)));
    assert_eq!(rig.fake.get(PAT, SEARCH, "SearchboxTaskbarMode"), None);
    assert_eq!(rig.fake.get(DEFAULT_MOUNT, ADV, "TaskbarAl"), None);
    rig.fake.loaded.borrow_mut().insert(SAM.into());
    let o = rig.pass(&[], &server);
    assert_eq!(actions(&o), vec!["removed"]);
    assert_eq!(rig.fake.get(SAM, ADV, "TaskbarAl"), None);
    assert!(o.reports.is_empty());
    assert!(rig.ledger.users.is_empty());
}

#[test]
fn taskbar_skips_admins_windows_10_and_refused_values() {
    let mut fake = Fake::new();
    fake.user(PAT, r"PC01\pat", true);
    fake.user(SAM, r"PC01\admin", true);
    fake.admins.insert(SAM.into());
    fake.build = 19045;
    fake.refused.insert("TaskbarDa".into());
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([{ "id": 9, "revision": 1, "type": "taskbar", "name": "T",
        "settings": { "skip_admins": true, "values": {
            "start_alignment": { "value": "left" }, "widgets": { "value": false } } } }]));
    let o = rig.pass(&list, &server);
    let r = report(&o, 9);
    assert_eq!(r.users.len(), 1, "the administrator is skipped: {r:?}");
    assert_eq!(r.state, ItemState::Failed);
    assert!(r.detail.contains("Windows refused the change to TaskbarDa"), "{}", r.detail);
    assert!(r.warnings.iter().any(|w| w.contains("Windows 11")));
    assert_eq!(rig.fake.get(PAT, ADV, "TaskbarAl"), None, "no start alignment on Windows 10");

    let only_alignment = items(json!([taskbar_item(9, json!({ "start_alignment": { "value": "left" } }))]));
    let o = rig.pass(&only_alignment, &server);
    assert_eq!(report(&o, 9).state, ItemState::NotApplicable);
}

#[test]
fn a_default_profile_that_cannot_be_loaded_is_a_warning() {
    let mut fake = Fake::new();
    fake.mount_fails = true;
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let o = rig.pass(&items(json!([taskbar_item(9, json!({ "task_view": { "value": false } }))])), &server);
    let r = report(&o, 9);
    assert_eq!(r.state, ItemState::Applied);
    assert_eq!(r.detail, "No user profiles yet");
    assert!(r.warnings.iter().any(|w| w.contains("default profile could not be loaded")));
}

#[test]
fn reports_survive_a_restart_through_the_ledger() {
    let mut rig = Rig::new(Fake::new());
    let server = Server::with("good password");
    let o = rig.pass(&items(json!([wifi_item(7, 1, "Acme", 1)])), &server);
    let text = serde_json::to_string(&rig.ledger).unwrap();
    let back: Ledger = serde_json::from_str(&text).unwrap();
    assert_eq!(back.items[&7].last_report.as_ref(), Some(report(&o, 7)));
}

#[test]
fn the_engine_never_writes_outside_its_keys() {
    // The fake accepts anything, so the guard is what keeps a forged list path out.
    let rig_fake = Fake::new();
    let checked = super::sys::Checked(&rig_fake);
    assert!(checked
        .set(
            &Hive::Machine,
            r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent",
            "ImagePath",
            &RegData::Sz("evil".into())
        )
        .is_err());
    assert!(checked
        .replace_values(&Hive::User(PAT.into()), r"Software\Microsoft\Windows\CurrentVersion\RunOnce", &[])
        .is_err());
    assert_eq!(*rig_fake.writes.borrow(), 0);
}

// ------------------------------------------------------------------------------------------------- review fixes

#[test]
fn a_profile_on_an_unplugged_adapter_is_removed_when_it_comes_back() {
    let fake = Fake::new();
    *fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into(), "{USB}".into()]);
    let mut rig = Rig::new(fake);
    let server = Server::with("correct horse");
    rig.pass(&items(json!([wifi_item(7, 1, "Acme", 1)])), &server);
    assert_eq!(rig.fake.profiles_xml.borrow().len(), 2);

    // The USB adapter is unplugged, then the item is removed: the record stays until the adapter is back.
    *rig.fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into()]);
    let o = rig.pass(&[], &server);
    assert_eq!(report(&o, 7).state, ItemState::Removing, "{:?}", report(&o, 7));
    assert!(report(&o, 7).detail.contains("not connected"));
    assert_eq!(rig.ledger.wifi.len(), 1);
    assert!(rig.ledger.wifi[0].interfaces.contains("{USB}"));
    assert!(!rig.fake.profiles_xml.borrow().contains_key(&("{IF-1}".to_string(), "acme".to_string())));

    // Wi-Fi switched off entirely is no reason to forget it either.
    *rig.fake.wlan.borrow_mut() = Err(WlanError::ServiceNotRunning);
    let o = rig.pass(&[], &server);
    assert_eq!(report(&o, 7).state, ItemState::Removing);

    rig.now += 3600;
    *rig.fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into(), "{USB}".into()]);
    let o = rig.pass(&[], &server);
    assert!(rig.fake.profiles_xml.borrow().is_empty());
    assert_eq!(actions(&o), vec!["removed"]);
    assert!(o.reports.is_empty() && rig.ledger.wifi.is_empty());
}

#[test]
fn a_profile_left_on_an_adapter_gone_for_30_days_is_given_up() {
    let fake = Fake::new();
    *fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into(), "{USB}".into()]);
    let mut rig = Rig::new(fake);
    let server = Server::with("correct horse");
    rig.pass(&items(json!([wifi_item(7, 1, "Acme", 1)])), &server);
    *rig.fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into()]);
    rig.now += 24 * 3600;
    let o = rig.pass(&[], &server);
    assert_eq!(report(&o, 7).state, ItemState::Removing);

    rig.now += engine::WIFI_GIVE_UP_AFTER - 60;
    let o = rig.pass(&[], &server);
    assert_eq!(report(&o, 7).state, ItemState::Removing, "not yet 30 days since the removal began");

    rig.now += 120;
    let o = rig.pass(&[], &server);
    assert!(rig.ledger.wifi.is_empty() && o.reports.is_empty());
    let given_up = o.events.iter().find(|e| e.data["detail"].as_str().is_some_and(|d| d.contains("30 days")));
    let given_up = given_up.expect("an event says the profile was left behind");
    assert_eq!(given_up.severity, kajigger_common::protocol::Severity::Info);
}

#[test]
fn a_failing_adapter_backs_off_without_asking_for_the_password_every_pass() {
    let fake = Fake::new();
    *fake.wlan.borrow_mut() = Ok(vec!["{IF-1}".into(), "{IF-2}".into()]);
    fake.wlan_fails.borrow_mut().insert("{IF-2}".into());
    let mut rig = Rig::new(fake);
    let server = Server::with("correct horse");
    let list = items(json!([wifi_item(7, 1, "Acme", 1)]));

    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 7).state, ItemState::Failed);
    assert!(report(&o, 7).detail.contains("refused the profile"), "{}", report(&o, 7).detail);
    assert_eq!(server.asked.borrow().len(), 1);
    assert!(rig.fake.profiles_xml.borrow().contains_key(&("{IF-1}".to_string(), "acme".to_string())));

    // Passes within the backoff ask nothing and set nothing.
    for _ in 0..5 {
        rig.now += 60;
        let o = rig.pass(&list, &server);
        assert_eq!(report(&o, 7).state, ItemState::Failed);
    }
    assert_eq!(server.asked.borrow().len(), 1);

    // After 15 minutes: one more try, then 30 minutes.
    rig.now += engine::WIFI_BACKOFF_FIRST;
    rig.pass(&list, &server);
    assert_eq!(server.asked.borrow().len(), 2);
    assert_eq!(rig.ledger.wifi[0].backoff["{IF-2}"].delay, 2 * engine::WIFI_BACKOFF_FIRST);
    rig.now += engine::WIFI_BACKOFF_FIRST + 60;
    rig.pass(&list, &server);
    assert_eq!(server.asked.borrow().len(), 2);

    // The delay never passes 6 hours.
    for _ in 0..10 {
        rig.now += engine::WIFI_BACKOFF_MAX;
        rig.pass(&list, &server);
    }
    assert_eq!(rig.ledger.wifi[0].backoff["{IF-2}"].delay, engine::WIFI_BACKOFF_MAX);

    // The adapter takes it at the next try: applied, and the backoff is forgotten.
    rig.fake.wlan_fails.borrow_mut().clear();
    rig.now += engine::WIFI_BACKOFF_MAX;
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 7).state, ItemState::Applied, "{:?}", report(&o, 7));
    assert!(rig.ledger.wifi[0].backoff.is_empty() && rig.ledger.wifi[0].confirmed);
    let asked = server.asked.borrow().len();
    rig.now += 60;
    rig.pass(&list, &server);
    assert_eq!(server.asked.borrow().len(), asked);
}

#[test]
fn a_huge_value_a_user_left_is_not_kept_and_undo_deletes_it() {
    let mut fake = Fake::new();
    fake.user(PAT, r"PC01\pat", true);
    // Pat pre-creates a huge binary TaskbarAl in their own hive.
    fake.put(PAT, ADV, "TaskbarAl", RegData::Raw { ty: 3, hex: "ab".repeat(4 * 1024 * 1024) });
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([taskbar_item(9, json!({ "start_alignment": { "value": "left", "mode": "enforce" } }))]));

    let o = rig.pass(&list, &server);
    assert_eq!(rig.fake.get(PAT, ADV, "TaskbarAl"), Some(RegData::Dword(0)));
    let records = &rig.ledger.users[PAT];
    assert_eq!(records[0].prior, Prior::Unrestorable);
    assert!(serde_json::to_string(&rig.ledger).unwrap().len() < 10_000);
    let r = report(&o, 9);
    assert!(r.warnings.iter().any(|w| w.contains("pat") && w.contains("could not be kept")), "{r:?}");

    rig.pass(&[], &server);
    assert_eq!(rig.fake.get(PAT, ADV, "TaskbarAl"), None);
}

#[test]
fn machine_priors_are_capped_too() {
    let fake = Fake::new();
    fake.put("HKLM", CHROME, "HomepageLocation", RegData::Sz("x".repeat(2000)));
    fake.put("HKLM", EDGE, "HomepageLocation", RegData::Sz("https://kept".into()));
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([browser_item(8, json!([{ "name": "HomepageLocation", "value": "https://new" }]), json!([]))]));
    let o = rig.pass(&list, &server);
    assert!(report(&o, 8).warnings.iter().any(|w| w.contains("HomepageLocation")), "{:?}", report(&o, 8));
    rig.pass(&[], &server);
    assert_eq!(rig.fake.get("HKLM", CHROME, "HomepageLocation"), None);
    assert_eq!(rig.fake.get("HKLM", EDGE, "HomepageLocation"), Some(RegData::Sz("https://kept".into())));
}

#[test]
fn contested_counts_corrections_per_user() {
    let mut fake = Fake::new();
    let sids = ["S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1003"];
    for (i, sid) in sids.iter().enumerate() {
        fake.user(sid, &format!(r"PC01\u{i}"), true);
    }
    let mut rig = Rig::new(fake);
    let server = Server::with("unused1");
    let list = items(json!([taskbar_item(9, json!({ "search": { "value": "hidden", "mode": "enforce" } }))]));
    rig.pass(&list, &server);

    // Three users each change it once: three corrections, not contested.
    for sid in sids {
        rig.fake.put(sid, SEARCH, "SearchboxTaskbarMode", RegData::Dword(2));
        rig.now += 60;
        rig.pass(&list, &server);
    }
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 9).drift_corrections, 3);
    assert!(report(&o, 9).keys.iter().all(|k| k.state != ItemState::Contested), "{:?}", report(&o, 9));
    assert!(report(&o, 9).warnings.is_empty(), "{:?}", report(&o, 9));

    // One user changes it twice more: three of theirs within a day, contested.
    for _ in 0..2 {
        rig.fake.put(sids[0], SEARCH, "SearchboxTaskbarMode", RegData::Dword(2));
        rig.now += 60;
        rig.pass(&list, &server);
    }
    let o = rig.pass(&list, &server);
    assert_eq!(report(&o, 9).keys[0].state, ItemState::Contested, "{:?}", report(&o, 9));
}

#[test]
fn skipped_passes_keep_what_the_ledger_knows() {
    let mut ledger = Ledger::default();
    ledger.items.insert(
        7,
        ItemMeta {
            name: "Office Wi-Fi".into(),
            type_name: "wifi".into(),
            revision: 2,
            applied_revision: 2,
            applied_at: Some("2026-12-20T10:00:00Z".into()),
            drift_corrections: 4,
            last_drift_at: Some("2026-12-20T11:00:00Z".into()),
            ..ItemMeta::default()
        },
    );
    ledger.items.insert(
        8,
        ItemMeta {
            configuration_id: 70,
            name: "Old browsers".into(),
            type_name: "browser".into(),
            revision: 3,
            ..ItemMeta::default()
        },
    );
    ledger.machine.push(super::ledger::ValueRecord {
        owner: 8,
        key: "chrome:homepagelocation".into(),
        path: CHROME.into(),
        name: Some("HomepageLocation".into()),
        prior: Prior::Absent,
        written: super::ledger::Written::Value { data: RegData::Sz("x".into()) },
        confirmed: true,
        keep: false,
        restart_boot: None,
        prune: 0,
        restart: false,
        undone_boot: None,
    });
    let list = items(json!([wifi_item(7, 2, "Acme", 1)]));
    let reports = engine::skipped_reports(&list, Some(&ledger), super::SAFE_MODE_DETAIL);
    assert_eq!(reports.len(), 2);
    let r7 = reports.iter().find(|r| r.id == 7).unwrap();
    assert_eq!((r7.state, r7.detail.as_str()), (ItemState::Failed, super::SAFE_MODE_DETAIL));
    assert_eq!(r7.applied_at.as_deref(), Some("2026-12-20T10:00:00Z"));
    assert_eq!(r7.drift_corrections, 4);
    assert_eq!(r7.last_drift_at.as_deref(), Some("2026-12-20T11:00:00Z"));
    let r8 = reports.iter().find(|r| r.id == 8).unwrap();
    assert_eq!((r8.state, r8.revision, r8.type_name.as_str()), (ItemState::Removing, 3, "browser"));
    assert_eq!((r7.configuration_id, r8.configuration_id), (bundle(7), 70));
}

#[test]
fn a_ledger_that_cannot_be_read_now_is_tried_again_and_never_replaced() {
    let dir = std::env::temp_dir().join(format!("kajigger-configs-{}", uuid::Uuid::new_v4().as_simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("configurations.json");
    let mut kept = Ledger::default();
    kept.hmac_key = "00".repeat(32);
    kept.save(&path).unwrap();
    let mut slot: Option<Ledger> = None;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Held open with no sharing: a transient sharing violation.
        let lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert!(super::loaded(&mut slot, &path).is_err());
        assert!(slot.is_none());
        drop(lock);
    }
    assert_eq!(super::loaded(&mut slot, &path).unwrap().hmac_key, kept.hmac_key);
    let _ = std::fs::remove_dir_all(&dir);
}

mod background_activity;
mod firewall_profiles;
mod kept;
mod report;
mod stage2;
mod firewall_watch;
mod stage3;
