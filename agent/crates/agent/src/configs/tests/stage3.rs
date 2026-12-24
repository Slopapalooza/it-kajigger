//! Stage 3 types (16.18 to 16.31) against the fake machine. Nothing here touches this PC's domain, accounts,
//! groups, drives, printers, certificates, Wi-Fi, firewall, VPN, or policies: every call goes to the fake.

use super::*;
use crate::configs::engine::TrayResult;
use crate::configs::ledger::{RotationPhase, RotationRecord, RotationStep};
use crate::configs::sys::{DomainInfo, FirewallProfile, LocalUser, NetError};
use kajigger_common::configs::{AdminPasswordEscrow, AdminPasswordSet, ConfigBody, RestartMode, SetResult};

pub(super) const ADMINS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const BUILTIN_ADMIN: &str = "S-1-5-21-1-2-3-500";
pub(super) const ROOT: &str = include_str!("../../../../common/testdata/certs/root.b64");
const WEAK: &str = include_str!("../../../../common/testdata/certs/weak.b64");

/// The stage 3 side of the fake machine.
#[derive(Default)]
pub(super) struct Machine {
    /// (store, thumbprint).
    pub certs: BTreeSet<(String, String)>,
    /// Lowercase name → account.
    pub users: BTreeMap<String, LocalUser>,
    pub passwords: BTreeMap<String, String>,
    pub set_fails: bool,
    pub create_fails: bool,
    /// SID → `DOMAIN\name` (accounts and groups).
    pub accounts: BTreeMap<String, String>,
    /// Group SID → member SIDs.
    pub groups: BTreeMap<String, Vec<String>>,
    pub rules: BTreeMap<String, Value>,
    pub firewall_calls: usize,
    pub domain: DomainInfo,
    pub dc: Option<String>,
    pub dc_lookups: Vec<bool>,
    pub computer_accounts: Vec<String>,
    pub join_error: Option<NetError>,
    /// (domain, DC, OU, user, password, new name).
    pub joins: Vec<(String, String, Option<String>, String, String, bool)>,
    pub renames: Vec<(String, String, String)>,
    /// (active, pending).
    pub computer: (String, String),
    pub vpns: BTreeMap<String, Value>,
    /// (pre-shared key, create).
    pub vpn_writes: Vec<(Option<String>, bool)>,
    /// Per-machine printer connections.
    pub shared: Vec<String>,
    /// TCP/IP printers by lowercase name, and what was written.
    pub printers: BTreeMap<String, Value>,
    pub printer_writes: Vec<Value>,
    /// Firewall rules that cannot be removed.
    pub firewall_fails: BTreeSet<String>,
    /// How often rules were turned on or off, and how many of the next calls that turn some on fail.
    pub switch_calls: usize,
    pub switch_on_fails: usize,
    pub rename_error: Option<NetError>,
    /// The rules of the Remote Desktop group, and whether each is on.
    pub rdp_rules: BTreeMap<String, bool>,
    pub firewall_stopped: bool,
    /// The local store's settings and Group Policy's, per network profile (16.37).
    pub network: BTreeMap<NetworkProfile, Value>,
    pub policy: BTreeMap<NetworkProfile, Value>,
    /// What was asked of the local store, one entry per call.
    pub network_sets: Vec<Vec<(NetworkProfile, Value)>>,
    /// Profiles Windows does not change.
    pub network_fails: BTreeSet<NetworkProfile>,
    /// Other firewalls that are on: Windows Firewall does not come on in their place.
    pub other_firewalls: Vec<String>,
}

impl Machine {
    pub fn network_profiles(&self) -> io::Result<Vec<FirewallProfile>> {
        let defaults = json!({ "enabled": "True", "inbound": "Block", "log_dropped": "False" });
        let list = NetworkProfile::ALL.into_iter().map(|profile| {
            let local = self.network.get(&profile).cloned().unwrap_or_else(
                || json!({ "enabled": "NotConfigured", "inbound": "NotConfigured", "log_dropped": "NotConfigured" }),
            );
            let mut active = defaults.clone();
            for source in [Some(&local), self.policy.get(&profile)].into_iter().flatten() {
                for (k, v) in source.as_object().unwrap().iter().filter(|(_, v)| **v != "NotConfigured") {
                    active[k] = v.clone();
                }
            }
            if !self.other_firewalls.is_empty() {
                active["enabled"] = json!("False");
            }
            FirewallProfile { profile, local, active }
        });
        Ok(list.collect())
    }

    pub fn set_network_profiles(&mut self, set: &[(NetworkProfile, Value)]) -> Vec<(NetworkProfile, String)> {
        self.network_sets.push(set.to_vec());
        let now = self.network_profiles().expect("the profiles");
        let mut errors = Vec::new();
        for (p, values) in set {
            if self.network_fails.contains(p) {
                errors.push((*p, "access is denied".to_string()));
                continue;
            }
            let mut local = now.iter().find(|x| x.profile == *p).expect("a profile").local.clone();
            for (k, v) in values.as_object().unwrap() {
                local[k] = v.clone();
            }
            self.network.insert(*p, local);
        }
        errors
    }
}

/// The server's side: named secrets, escrow, and the outcomes the agent sends.
pub(super) struct Live {
    online: bool,
    named: BTreeMap<String, String>,
    pub asked: RefCell<Vec<(i64, i64, String)>>,
    escrow: RefCell<Result<(), SecretError>>,
    /// (rotation, account, password).
    pub escrowed: RefCell<Vec<(String, String, String)>>,
    /// The SID in the newest escrow.
    pub escrowed_sid: RefCell<String>,
    pub sets: RefCell<Vec<AdminPasswordSet>>,
    holds: bool,
    /// Whether the server is reachable before rules are added.
    reachable: bool,
    /// The connection checks asked for, by how long they may take.
    pub checks: RefCell<Vec<std::time::Duration>>,
}

impl Live {
    pub fn new() -> Live {
        Live {
            online: true,
            named: BTreeMap::new(),
            asked: RefCell::default(),
            escrow: RefCell::new(Ok(())),
            escrowed: RefCell::default(),
            escrowed_sid: RefCell::default(),
            sets: RefCell::default(),
            holds: true,
            reachable: true,
            checks: RefCell::default(),
        }
    }

    pub fn set_reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    pub fn with(name: &str, value: &str) -> Live {
        let mut l = Live::new();
        l.named.insert(name.into(), value.into());
        l
    }
}

impl Secrets for Live {
    fn fetch(&self, id: i64, version: i64) -> Result<SecretText, SecretError> {
        self.fetch_named(id, version, "password")
    }
    fn fetch_named(&self, id: i64, version: i64, name: &str) -> Result<SecretText, SecretError> {
        self.asked.borrow_mut().push((id, version, name.into()));
        self.named.get(name).cloned().map(SecretText::new).ok_or(SecretError::Unavailable)
    }
    fn online(&self) -> bool {
        self.online
    }
    fn escrow(&self, m: &AdminPasswordEscrow) -> Result<(), SecretError> {
        // The server takes the SID of a local account, or none for a named account that does not exist yet (16.35).
        *self.escrowed_sid.borrow_mut() = m.account.sid.clone();
        assert!(m.account.sid.starts_with("S-1-5-21-") || (m.account.sid.is_empty() && !m.account.builtin), "{:?}", m.account);
        self.escrowed
            .borrow_mut()
            .push((m.rotation_id.clone(), m.account.name.clone(), m.password.expose().to_string()));
        self.escrow.borrow().clone()
    }
    fn send_set(&self, m: &AdminPasswordSet) {
        self.sets.borrow_mut().push(m.clone());
    }
    fn reaches_server(&self, within: std::time::Duration) -> bool {
        self.checks.borrow_mut().push(within);
        // Before the rules (30 seconds) as `reachable` says, afterwards (longer than the 90-second floor) as `holds`.
        if within.as_secs() <= 30 {
            self.reachable
        } else {
            assert!(within.as_secs() > 90);
            self.holds
        }
    }
}

pub(super) fn part(id: i64, revision: i64, type_name: &str, settings: Value) -> Value {
    json!({ "id": id, "revision": revision, "type": type_name, "name": format!("Bundle: {type_name}"),
            "scope": "machine", "settings": settings })
}

pub(super) fn key<'a>(o: &'a Outcome, id: i64, k: &str) -> &'a kajigger_common::configs::KeyReport {
    report(o, id).keys.iter().find(|x| x.key == k).unwrap_or_else(|| panic!("no key {k}: {:?}", report(o, id)))
}

pub(super) fn machine() -> Fake {
    let fake = Fake::new();
    {
        let mut m = fake.s3.borrow_mut();
        m.computer = ("PC1".into(), "PC1".into());
        for (sid, name) in [
            (ADMINS, r"BUILTIN\Administrators"),
            (USERS, r"BUILTIN\Users"),
            (BUILTIN_ADMIN, r"PC1\Administrator"),
            ("S-1-5-21-1-2-3-1001", r"PC1\pat"),
            ("S-1-5-21-1-2-3-1002", r"PC1\itkjjit_x7"),
            ("S-1-5-4", r"NT AUTHORITY\INTERACTIVE"),
            ("S-1-5-21-9-9-9-513", r"CORP\Domain Users"),
        ] {
            m.accounts.insert(sid.into(), name.into());
        }
        m.groups.insert(ADMINS.into(), vec![BUILTIN_ADMIN.into(), "S-1-5-21-1-2-3-1001".into()]);
        m.groups.insert(USERS.into(), vec!["S-1-5-4".into()]);
        m.users.insert(
            "administrator".into(),
            LocalUser { sid: BUILTIN_ADMIN.into(), name: "Administrator".into(), enabled: false, password_age: 0, microsoft: false },
        );
        m.users.insert(
            "pat".into(),
            LocalUser { sid: "S-1-5-21-1-2-3-1001".into(), name: "pat".into(), enabled: true, password_age: 0, microsoft: false },
        );
    }
    fake.set_place(Place::AccountName { rid: 500 }, json!("Administrator"));
    fake
}

// ------------------------------------------------------------------------------------------------ certificates

#[test]
fn certificates_are_added_once_and_removed_only_when_the_agent_added_them() {
    let mut rig = Rig::new(machine());
    let list = items(json!([part(1, 1, "certificates", json!({ "certificates": [
        { "store": "root", "data": ROOT.trim(), "name": "Acme Root" } ] }))]));
    let live = Live::new();
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().certs.len(), 1);
    // Unchanged on the next pass.
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert!(o.events.is_empty(), "{:?}", o.events);
    // Removed: the agent added it, so it goes.
    let o = rig.pass_with(&[], &live);
    assert!(o.reports.is_empty() || report(&o, 1).state != ItemState::Failed);
    assert!(rig.fake.s3.borrow().certs.is_empty());

    // One that was there before the part stays when the part goes.
    let mut rig = Rig::new(machine());
    let der = kajigger_common::configs::certificate_der(ROOT.trim()).unwrap();
    let thumb = kajigger_common::configs::hex_lower(&kajigger_common::configs::sha1(&der));
    rig.fake.s3.borrow_mut().certs.insert(("root".into(), thumb));
    rig.pass_with(&list, &live);
    rig.pass_with(&[], &live);
    assert_eq!(rig.fake.s3.borrow().certs.len(), 1);
}

#[test]
fn a_weak_certificate_is_refused_and_never_added() {
    let mut rig = Rig::new(machine());
    let list = items(json!([part(1, 1, "certificates", json!({ "certificates": [
        { "store": "ca", "data": WEAK.trim() } ] }))]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().certs.is_empty());
}

// --------------------------------------------------------------------------------------------- admin password

fn builtin_part(id: i64) -> Value {
    part(id, 1, "admin_password", json!({ "account": "builtin", "every_days": 30, "length": 20 }))
}

#[test]
fn a_rotation_escrows_first_then_sets_and_never_keeps_the_password() {
    let mut rig = Rig::new(machine());
    let list = items(json!([builtin_part(1)]));
    let live = Live::new();
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    let escrowed = live.escrowed.borrow().clone();
    assert_eq!(escrowed.len(), 1);
    let (rotation, account, password) = &escrowed[0];
    assert_eq!(account, "Administrator");
    assert_eq!(password.len(), 20);
    // What Windows got is what the server stored.
    assert_eq!(rig.fake.s3.borrow().passwords.get("administrator"), Some(password));
    // The outcome goes to the server and stays until acknowledged.
    let sets = live.sets.borrow().clone();
    assert_eq!((sets.len(), sets[0].result, &sets[0].rotation_id), (1, SetResult::Set, rotation));
    assert_eq!(rig.ledger.rotations[&1].unacked.len(), 1);
    assert!(actions(&o).contains(&"rotated".to_string()), "{:?}", actions(&o));
    let rotation_report = report(&o, 1).rotation.clone().expect("rotation");
    assert_eq!(rotation_report.sid, BUILTIN_ADMIN);
    assert!(rotation_report.due_at.is_some());
    // The built-in account is not enabled or added anywhere: only its password changes.
    assert!(!rig.fake.s3.borrow().users["administrator"].enabled);
    // The password is in no event, report, or ledger.
    let ledger = serde_json::to_string(&rig.ledger).unwrap();
    let out = format!("{:?}{:?}", o.events, o.reports);
    assert!(!ledger.contains(password.as_str()) && !out.contains(password.as_str()));

    // Not acknowledged: sent again at the next pass, and nothing rotates.
    rig.pass_with(&list, &live);
    assert_eq!(live.sets.borrow().len(), 2);
    assert_eq!(live.escrowed.borrow().len(), 1);
    // Acknowledged: no more resends.
    rig.set_acks.insert((1, rotation.clone()));
    rig.pass_with(&list, &live);
    assert!(rig.ledger.rotations[&1].unacked.is_empty());
    let sent = live.sets.borrow().len();
    rig.pass_with(&list, &live);
    assert_eq!(live.sets.borrow().len(), sent);

    // Due after every_days; and on request.
    rig.now += 30 * 86400;
    rig.pass_with(&list, &live);
    assert_eq!(live.escrowed.borrow().len(), 2);
    rig.rotate.insert(1);
    rig.pass_with(&list, &live);
    assert_eq!(live.escrowed.borrow().len(), 3);
}

#[test]
fn a_failed_escrow_changes_nothing_and_backs_off() {
    let mut rig = Rig::new(machine());
    let list = items(json!([builtin_part(1)]));
    let live = Live::new();
    *live.escrow.borrow_mut() = Err(SecretError::Refused("the vault is sealed".into()));
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().passwords.is_empty());
    assert!(live.sets.borrow().is_empty(), "nothing to settle");
    // Within the backoff nothing is tried.
    rig.now += 60;
    rig.pass_with(&list, &live);
    assert_eq!(live.escrowed.borrow().len(), 1);
}

#[test]
fn windows_refusing_the_password_is_sent_as_not_set_and_backs_off() {
    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().set_fails = true;
    let list = items(json!([builtin_part(1)]));
    let live = Live::new();
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert_eq!(live.sets.borrow()[0].result, SetResult::NotSet);
    rig.now += 60;
    rig.pass_with(&list, &live);
    assert_eq!(live.escrowed.borrow().len(), 1, "no new escrow at every pass");
}

#[test]
fn a_rotation_the_agent_stopped_in_is_settled() {
    let step = |phase| RotationRecord {
        owner: 1,
        account: "Administrator".into(),
        sid: BUILTIN_ADMIN.into(),
        builtin: true,
        set_at: 1_800_000_000 - 86400,
        current: Some(RotationStep { id: "r-1".into(), phase, why: "due".into() }),
        ..Default::default()
    };
    let list = items(json!([builtin_part(1)]));
    let rotated_a_day_ago = |fake: Fake| {
        fake.s3.borrow_mut().users.get_mut("administrator").unwrap().password_age = 86400;
        fake
    };

    // Stopped before the server confirmed the escrow: not set, and no new rotation (not due).
    let mut rig = Rig::new(rotated_a_day_ago(machine()));
    rig.ledger.rotations.insert(1, step(RotationPhase::Escrowing));
    let live = Live::new();
    rig.pass_with(&list, &live);
    assert_eq!(live.sets.borrow()[0].result, SetResult::NotSet);
    assert!(live.escrowed.borrow().is_empty());

    // Stopped after it: unknown, and a new rotation right away.
    let mut rig = Rig::new(rotated_a_day_ago(machine()));
    rig.ledger.rotations.insert(1, step(RotationPhase::Escrowed));
    let live = Live::new();
    rig.pass_with(&list, &live);
    assert_eq!(live.sets.borrow()[0].result, SetResult::Unknown);
    assert_eq!(live.escrowed.borrow().len(), 1);
}

#[test]
fn a_rotation_waits_for_the_connection_and_refuses_accounts_it_may_not_take() {
    let mut rig = Rig::new(machine());
    let mut live = Live::new();
    live.online = false;
    let o = rig.pass_with(&items(json!([builtin_part(1)])), &live);
    assert_eq!(report(&o, 1).state, ItemState::WaitingNetwork);

    // An existing named account without take_over_existing.
    let named = items(json!([part(2, 1, "admin_password", json!({ "account": "named", "name": "pat" }))]));
    let o = rig.pass_with(&named, &Live::new());
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().passwords.is_empty());

    // A new named account is created, enabled, and in Administrators.
    let new = items(json!([part(3, 1, "admin_password", json!({ "account": "named", "name": "itsupport" }))]));
    let o = rig.pass_with(&new, &Live::new());
    assert_eq!(report(&o, 3).state, ItemState::Applied, "{:?}", report(&o, 3));
    let m = rig.fake.s3.borrow();
    let sid = &m.users["itsupport"].sid;
    assert!(m.groups[ADMINS].contains(sid));
}

// ---------------------------------------------------------------------------------------------- local groups

#[test]
fn group_changes_are_made_and_undone_and_the_guards_hold() {
    let mut rig = Rig::new(machine());
    let list = items(json!([part(1, 1, "local_groups", json!({ "groups": [
        { "group": ADMINS, "add": [r"CORP\Domain Users"], "remove": [BUILTIN_ADMIN, r"PC1\itkjjit_x7"] },
        { "group": USERS, "remove": ["S-1-5-4"] } ] }))]));
    let o = rig.pass_with(&list, &Live::new());
    let admins = |rig: &Rig| rig.fake.s3.borrow().groups[ADMINS].clone();
    assert!(admins(&rig).contains(&"S-1-5-21-9-9-9-513".to_string()));
    assert!(admins(&rig).contains(&BUILTIN_ADMIN.to_string()), "the built-in Administrator stays");
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().groups[USERS].contains(&"S-1-5-4".to_string()));

    // The last enabled administrator stays.
    let mut rig = Rig::new(machine());
    let o = rig.pass_with(
        &items(json!([part(2, 1, "local_groups", json!({ "groups": [
            { "group": ADMINS, "remove": ["S-1-5-21-1-2-3-1001"] } ] }))])),
        &Live::new(),
    );
    assert_eq!(report(&o, 2).state, ItemState::Failed, "{:?}", report(&o, 2));
    assert!(admins(&rig).contains(&"S-1-5-21-1-2-3-1001".to_string()));

    // An add is undone when the part goes; a member that was there before stays.
    let mut rig = Rig::new(machine());
    let add = items(json!([part(3, 1, "local_groups", json!({ "groups": [
        { "group": ADMINS, "add": [r"CORP\Domain Users", r"PC1\pat"] } ] }))]));
    let o = rig.pass_with(&add, &Live::new());
    assert_eq!(report(&o, 3).state, ItemState::Applied);
    rig.pass_with(&[], &Live::new());
    assert!(!admins(&rig).contains(&"S-1-5-21-9-9-9-513".to_string()));
    assert!(admins(&rig).contains(&"S-1-5-21-1-2-3-1001".to_string()));
}

// -------------------------------------------------------------------------------------------- firewall rules

fn rules(id: i64, revision: i64, rules: Value) -> Vec<ConfigItem> {
    items(json!([part(id, revision, "firewall_rules", json!({ "rules": rules }))]))
}

#[test]
fn firewall_rules_are_set_in_one_call_and_removed_with_their_part() {
    let mut rig = Rig::new(machine());
    let list = rules(1, 1, json!([
        { "name": "Line of business app", "direction": "in", "action": "allow", "protocol": "tcp",
          "local_ports": ["8443"], "profiles": ["domain", "private"] },
        { "name": "Block telnet", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["23"] } ]));
    let live = Live::new();
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().rules.len(), 2);
    assert_eq!(rig.fake.s3.borrow().firewall_calls, 1);
    // What the fake reports back holds: no change on the next pass.
    rig.pass_with(&list, &live);
    assert_eq!(rig.fake.s3.borrow().firewall_calls, 1);
    rig.pass_with(&[], &live);
    assert!(rig.fake.s3.borrow().rules.is_empty());
}

#[test]
fn a_rule_that_could_cut_the_agent_off_is_refused_or_removed_again() {
    let mut rig = Rig::new(machine());
    // Matches the server's address and port.
    let list = rules(1, 1, json!([
        { "name": "Block web", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["443"] } ]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().rules.is_empty());

    // Narrow enough to pass the check, but the connection drops: removed again, and kept out until the part changes.
    let list = rules(2, 1, json!([
        { "name": "Block one host", "direction": "out", "action": "block", "remote_addresses": ["198.51.100.7"] } ]));
    let mut live = Live::new();
    live.holds = false;
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().rules.is_empty());
    let calls = rig.fake.s3.borrow().firewall_calls;
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    assert_eq!(rig.fake.s3.borrow().firewall_calls, calls, "not added again");
    let changed = rules(2, 2, json!([
        { "name": "Block one host", "direction": "out", "action": "block", "remote_addresses": ["198.51.100.7"] } ]));
    let o = rig.pass_with(&changed, &Live::new());
    assert_eq!(report(&o, 2).state, ItemState::Applied, "{:?}", report(&o, 2));
}

/// The server and the form refuse the same rules: they read these cases too.
#[test]
fn rules_that_block_dhcp() {
    let cases = include_str!("../../../../../../server/internal/rmm/testdata/dhcp_rules.json");
    let cases: Vec<Value> = serde_json::from_str(cases).expect("the cases");
    assert!(cases.len() > 20);
    for c in cases {
        let list = rules(1, 1, json!([c["rule"]]));
        let Ok(ConfigBody::FirewallRules(f)) = &list[0].body else {
            panic!("{list:?}");
        };
        assert_eq!(engine::blocks_dhcp(&f.rules[0]), c["blocks"] == true, "{}", c["rule"]);
    }
}

/// A rule that blocks DHCP does no harm until the address runs out, so no check finds it: it is not added at all, and one
/// that was there under this name is deleted.
#[test]
fn a_rule_that_blocks_dhcp_is_never_added() {
    let mut rig = Rig::new(machine());
    let list = |revision: i64, port: &str| {
        rules(1, revision, json!([
            { "name": "Services", "direction": "out", "action": "block", "protocol": "udp", "remote_ports": [port] },
            { "name": "Block telnet", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["23"] } ]))
    };
    let o = rig.pass_with(&list(1, "123"), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().rules.len(), 2);
    let live = Live::new();
    let o = rig.pass_with(&list(2, "60-70"), &live);
    let k = key(&o, 1, "firewall:1:services");
    assert_eq!(k.state, ItemState::Failed);
    assert!(k.detail.contains("would block DHCP") && k.detail.contains("67 and 547"), "{}", k.detail);
    assert_eq!(key(&o, 1, "firewall:1:block telnet").state, ItemState::Applied);
    assert_eq!(rig.fake.s3.borrow().rules.len(), 1, "only the other rule is left");
    assert!(live.checks.borrow().is_empty(), "nothing was added that needs a check");
    let calls = rig.fake.s3.borrow().firewall_calls;
    rig.pass_with(&list(2, "60-70"), &Live::new());
    assert_eq!(rig.fake.s3.borrow().firewall_calls, calls, "and nothing changes at the next pass");
}

// ----------------------------------------------------------------------------------------------- domain join

fn join(id: i64, secret_version: i64, restart: Value) -> Vec<ConfigItem> {
    let mut p = part(id, 1, "domain_join", json!({ "domain": "corp.example", "username": r"CORP\joiner", "restart": restart }));
    p["secret_version"] = json!(secret_version);
    items(json!([p]))
}

#[test]
fn a_join_waits_for_a_domain_controller_and_backs_off_on_refused_credentials() {
    let mut rig = Rig::new(machine());
    let list = join(1, 1, json!({ "mode": "none" }));
    let live = Live::with("password", "join-secret");
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::WaitingNetwork, "{:?}", report(&o, 1));
    assert!(key(&o, 1, "domain:join").detail.contains("192.0.2.53"));
    assert!(live.asked.borrow().is_empty(), "no password before a DC answers");
    // Within 15 minutes nothing is looked up again.
    rig.pass_with(&list, &live);
    assert_eq!(rig.fake.s3.borrow().dc_lookups.len(), 1);

    rig.now += 16 * 60;
    {
        let mut m = rig.fake.s3.borrow_mut();
        m.dc = Some("dc1.corp.example".into());
        m.join_error = Some(NetError { code: 1326, message: "the user name or password is wrong".into() });
    }
    let o = rig.pass_with(&list, &live);
    assert_eq!(rig.fake.s3.borrow().dc_lookups, vec![false, true], "the second lookup forces rediscovery");
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert_eq!(key(&o, 1, "domain:join").reason.as_deref(), Some("credentials_refused"));
    assert_eq!(key(&o, 1, "domain:join").secret_version, Some(1));
    // Only a new password helps, so no time for the next try is named: not now, and not while backing off.
    let waits = "; waits until the join password is saved again";
    assert!(report(&o, 1).detail.ends_with(waits), "{}", report(&o, 1).detail);
    // Backing off: no new attempt.
    rig.now += 60;
    let o = rig.pass_with(&list, &live);
    assert_eq!(live.asked.borrow().len(), 1);
    assert!(report(&o, 1).detail.ends_with(waits), "{}", report(&o, 1).detail);
    // A new password is tried at once.
    rig.fake.s3.borrow_mut().join_error = None;
    let o = rig.pass_with(&join(1, 2, json!({ "mode": "none" })), &live);
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
    let joins = rig.fake.s3.borrow().joins.clone();
    assert_eq!(joins.last().map(|j| (j.0.as_str(), j.1.as_str())), Some(("corp.example", "dc1.corp.example")));
    // The password is nowhere but in the call.
    let ledger = serde_json::to_string(&rig.ledger).unwrap();
    assert!(!ledger.contains("join-secret") && !format!("{:?}", o.reports).contains("join-secret"));
    // After the restart: applied.
    *rig.fake.boot.borrow_mut() += 1;
    let o = rig.pass_with(&join(1, 2, json!({ "mode": "none" })), &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied);
}

#[test]
fn a_join_that_fails_for_another_reason_says_when_it_is_tried_again() {
    let mut rig = Rig::new(machine());
    {
        let mut m = rig.fake.s3.borrow_mut();
        m.dc = Some("dc1.corp.example".into());
        m.join_error = Some(NetError { code: 5, message: "access is denied".into() });
    }
    let o = rig.pass_with(&join(1, 1, json!({ "mode": "none" })), &Live::with("password", "join-secret"));
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert_eq!(key(&o, 1, "domain:join").reason, None);
    assert!(report(&o, 1).detail.contains("; tried again after "), "{}", report(&o, 1).detail);
}

#[test]
fn a_join_leaves_an_existing_computer_account_and_other_domains_alone() {
    let mut rig = Rig::new(machine());
    {
        let mut m = rig.fake.s3.borrow_mut();
        m.dc = Some("dc1.corp.example".into());
        m.computer_accounts.push("PC1".into());
    }
    let live = Live::with("password", "join-secret");
    let o = rig.pass_with(&join(1, 1, json!({ "mode": "none" })), &live);
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(rig.fake.s3.borrow().joins.is_empty());

    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().domain = DomainInfo { dns: Some("other.example".into()), netbios: Some("other".into()), entra: false };
    let o = rig.pass_with(&join(1, 1, json!({ "mode": "none" })), &live);
    assert_eq!(report(&o, 1).state, ItemState::NotApplicable);
}

#[test]
fn a_join_that_waits_for_its_restart_records_when_to_restart() {
    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().dc = Some("dc1.corp.example".into());
    let list = join(1, 1, json!({ "mode": "at_time", "time": "02:30" }));
    let o = rig.pass_with(&list, &Live::with("password", "join-secret"));
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart);
    let wait = rig.ledger.restart.clone().expect("restart wait");
    assert_eq!((wait.mode, wait.time, wait.item_ids), (RestartMode::AtTime, Some((2, 30)), vec![1]));
    // Restarted: the wait is gone.
    *rig.fake.boot.borrow_mut() += 1;
    rig.pass_with(&list, &Live::with("password", "join-secret"));
    assert!(rig.ledger.restart.is_none());
}

// ----------------------------------------------------------------------------------------------- device name

#[test]
fn the_device_is_named_at_the_next_restart_and_a_joined_one_needs_its_join_part() {
    let mut rig = Rig::new(machine());
    let list = items(json!([part(1, 1, "device_name", json!({ "pattern": "PC-{serial:4}" }))]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().computer.1, "PC-7890");
    *rig.fake.boot.borrow_mut() += 1;
    rig.fake.s3.borrow_mut().computer.0 = "PC-7890".into();
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied);

    // Joined to a domain, without a join part for it in the bundle.
    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().domain = DomainInfo { dns: Some("corp.example".into()), netbios: Some("corp".into()), entra: false };
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::NotApplicable);
    // With one: renamed in the domain with the join account.
    let mut both = json!([
        part(1, 1, "device_name", json!({ "pattern": "PC-{serial:4}" })),
        part(2, 1, "domain_join", json!({ "domain": "corp.example", "username": r"CORP\joiner" }))
    ]);
    both[0]["configuration_id"] = json!(50);
    both[1]["configuration_id"] = json!(50);
    let live = Live::with("password", "join-secret");
    let o = rig.pass_with(&items(both), &live);
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().renames[0].0, "PC-7890");
}

#[test]
fn a_name_that_could_not_be_worked_out_is_tried_again_and_keeps_its_random_part() {
    let mut rig = Rig::new(machine());
    let named = |revision: i64, client: Option<&str>| {
        let mut settings = json!({ "pattern": "{client}-{random4}" });
        if let Some(c) = client {
            settings["client_code"] = json!(c);
        }
        items(json!([part(1, revision, "device_name", settings)]))
    };
    let o = rig.pass_with(&named(1, None), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert!(report(&o, 1).detail.contains("no abbreviation"), "{}", report(&o, 1).detail);
    let random = rig.ledger.device_name.clone().expect("a record").random4;
    assert_eq!(random.len(), 4);
    // Still none: the same answer, not a new name each time.
    let o = rig.pass_with(&named(1, None), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Failed);

    // The client got one: the same revision is enough.
    let o = rig.pass_with(&named(1, Some("ACME")), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().computer.1, format!("ACME-{random}"));
    // A name that was worked out stays for its revision, whatever the client is called later.
    let o = rig.pass_with(&named(1, Some("OTHER")), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.s3.borrow().computer.1, format!("ACME-{random}"));
}

// ------------------------------------------------------------------------------------------------------- VPN

#[test]
fn an_l2tp_connection_gets_its_key_by_name_and_keeps_it_out_of_the_ledger() {
    let mut rig = Rig::new(machine());
    let mut p = part(1, 1, "vpn", json!({ "name": "Office", "server": "vpn.example.com", "tunnel": "l2tp" }));
    p["secret_version"] = json!(1);
    let list = items(json!([p]));
    let live = Live::with("psk", "shared-key-1");
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(live.asked.borrow()[0].2, "psk");
    assert_eq!(rig.fake.s3.borrow().vpn_writes, vec![(Some("shared-key-1".to_string()), true)]);
    assert!(!serde_json::to_string(&rig.ledger).unwrap().contains("shared-key-1"));
    // Unchanged: the key is not asked for again.
    rig.pass_with(&list, &live);
    assert_eq!(live.asked.borrow().len(), 1);
    // Removed with its part.
    rig.pass_with(&[], &live);
    assert!(rig.fake.s3.borrow().vpns.is_empty());
}

// ------------------------------------------------------------------------------------------- default printer

#[test]
fn a_users_default_printer_is_set_once_per_revision() {
    let mut rig = Rig::new(machine());
    rig.fake.user(PAT, "pat", true);
    rig.fake.signed_in = vec![(1, PAT.into())];
    let list = items(json!([part(1, 1, "printers", json!({ "shared": [{ "path": r"\\print1\hall" }],
        "default_printer": { "printer": r"\\print1\hall" } }))]));
    let o = rig.pass_with(&list, &Live::new());
    let asked = o.tray.len();
    assert_eq!(asked, 1, "{:?}", o.reports);
    rig.tray_results.push(TrayResult {
        item_id: 1,
        revision: 1,
        sid: PAT.into(),
        account: "pat".into(),
        key: "printer:default".into(),
        error: None,
    });
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(rig.fake.s3.borrow().shared, vec![r"\\print1\hall".to_string()]);
    assert!(o.tray.is_empty(), "{:?}", o.tray);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
}

// --------------------------------------------------------------------------------------- drives, RDP, OneDrive

#[test]
fn a_drive_is_written_for_the_user_connected_by_the_tray_and_undone() {
    let mut fake = machine();
    fake.user(PAT, "pat", true);
    fake.signed_in = vec![(1, PAT.into())];
    let mut rig = Rig::new(fake);
    let mut p = part(1, 1, "mapped_drives", json!({ "drives": [
        { "letter": "s", "path": r"\\files\share", "label": "Shared" } ] }));
    p["scope"] = json!("user");
    let list = items(json!([p]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(rig.fake.get(PAT, r"Network\S", "RemotePath"), Some(RegData::Sz(r"\\files\share".into())));
    let asks: Vec<_> = o
        .tray
        .iter()
        .filter_map(|a| match a {
            engine::TrayAsk::Drives { sid, connect, .. } => Some((sid.clone(), connect.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(asks, vec![(PAT.to_string(), vec!["S".to_string()])]);

    // A mapping the user made themselves is left alone.
    let mut fake = machine();
    fake.user(SAM, "sam", true);
    fake.put(SAM, r"Network\S", "RemotePath", RegData::Sz(r"\\other\x".into()));
    let mut rig2 = Rig::new(fake);
    let o = rig2.pass_with(&list, &Live::new());
    assert_eq!(rig2.fake.get(SAM, r"Network\S", "RemotePath"), Some(RegData::Sz(r"\\other\x".into())));
    assert_ne!(report(&o, 1).state, ItemState::Failed, "{:?}", report(&o, 1));

    // Removed: the values and the key go, and the tray disconnects the drive.
    let o = rig.pass_with(&[], &Live::new());
    assert_eq!(rig.fake.get(PAT, r"Network\S", "RemotePath"), None);
    assert!(!rig.fake.key_exists(PAT, r"Network\S"));
    assert!(o.tray.iter().any(|a| matches!(a, engine::TrayAsk::Drives { disconnect, .. } if !disconnect.is_empty())));
}

#[test]
fn remote_desktop_is_not_applicable_on_home_and_set_elsewhere() {
    let list = items(json!([part(1, 1, "remote_desktop", json!({ "enabled": true, "nla_required": true }))]));
    let mut fake = machine();
    fake.edition = "Core".into();
    let mut rig = Rig::new(fake);
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::NotApplicable, "{:?}", report(&o, 1));
    assert_eq!(rig.fake.get("HKLM", kajigger_common::configs::TERMINAL_SERVER, "fDenyTSConnections"), None);

    let mut rig = Rig::new(machine());
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(
        rig.fake.get("HKLM", kajigger_common::configs::TERMINAL_SERVER, "fDenyTSConnections"),
        Some(RegData::Dword(0))
    );
    assert_eq!(rig.fake.get("HKLM", kajigger_common::configs::RDP_TCP, "UserAuthentication"), Some(RegData::Dword(1)));
}

// ------------------------------------------------------------------------------------------------ review fixes

fn one_host_rule(revision: i64) -> Vec<ConfigItem> {
    rules(2, revision, json!([
        { "name": "Block one host", "direction": "out", "action": "block", "remote_addresses": ["198.51.100.7"] } ]))
}

#[test]
fn outbound_block_rules_wait_until_the_server_is_reachable_and_are_checked_with_a_fresh_connection() {
    let mut rig = Rig::new(machine());
    let mut live = Live::new();
    live.reachable = false;
    let o = rig.pass_with(&one_host_rule(1), &live);
    assert_eq!(report(&o, 2).state, ItemState::WaitingNetwork, "{:?}", report(&o, 2));
    assert!(rig.fake.s3.borrow().rules.is_empty());
    // Reachable: added, checked once afterwards (longer than the 90-second floor), and the mark cleared.
    let live = Live::new();
    let o = rig.pass_with(&one_host_rule(1), &live);
    assert_eq!(report(&o, 2).state, ItemState::Applied);
    assert_eq!(live.checks.borrow().len(), 2);
    assert!(rig.ledger.firewall_unverified.is_empty());
    assert_eq!(rig.fake.s3.borrow().rules.len(), 1);
}

#[test]
fn block_rules_left_unverified_by_a_stopped_agent_are_removed_at_the_next_pass() {
    let mut rig = Rig::new(machine());
    rig.pass_with(&one_host_rule(1), &Live::new());
    let name = rule_name_of(&rig);
    // As if the agent had stopped during the check.
    rig.ledger.firewall_unverified.insert(name.clone(), (2, "firewall:2:block one host".into(), 1));
    let o = rig.pass_with(&one_host_rule(1), &Live::new());
    assert!(rig.fake.s3.borrow().rules.is_empty());
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    assert!(key(&o, 2, "firewall:2:block one host").detail.contains("stopped"));
    // Not added again until the part changes.
    rig.pass_with(&one_host_rule(1), &Live::new());
    assert!(rig.fake.s3.borrow().rules.is_empty());
    rig.pass_with(&one_host_rule(2), &Live::new());
    assert_eq!(rig.fake.s3.borrow().rules.len(), 1);
}

fn rule_name_of(rig: &Rig) -> String {
    rig.fake.s3.borrow().rules.keys().next().expect("a rule").clone()
}

#[test]
fn a_block_rule_that_cannot_be_removed_again_keeps_its_record_and_is_tried_again() {
    let mut rig = Rig::new(machine());
    let name = crate::configs::engine::rule_name(2, "Block one host");
    rig.fake.s3.borrow_mut().firewall_fails.insert(name.clone());
    let mut live = Live::new();
    live.holds = false;
    let o = rig.pass_with(&one_host_rule(1), &live);
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    assert!(key(&o, 2, "firewall:2:block one host").detail.contains("could not be removed"));
    assert!(rig.fake.s3.borrow().rules.contains_key(&name));
    assert!(rig.ledger.firewall_unverified.contains_key(&name));
    assert!(rig.ledger.objects.iter().any(|r| r.object == crate::configs::sys::Object::FirewallRule { name: name.clone() }));
    // Removable now: the next pass takes it out.
    rig.fake.s3.borrow_mut().firewall_fails.clear();
    rig.pass_with(&one_host_rule(1), &live);
    assert!(rig.fake.s3.borrow().rules.is_empty());
    assert!(rig.ledger.firewall_unverified.is_empty());
}

/// The server refuses the SID of another account, so an account that does not exist yet is named without one.
#[test]
fn a_new_account_is_escrowed_without_the_sid_of_the_one_before() {
    let mut rig = Rig::new(machine());
    let live = Live::new();
    rig.pass_with(&items(json!([builtin_part(1)])), &live);
    assert_eq!(*live.escrowed_sid.borrow(), BUILTIN_ADMIN);
    // The part changes from the built-in account to a new one.
    let named = items(json!([part(1, 2, "admin_password", json!({ "account": "named", "name": "itlocal" }))]));
    let o = rig.pass_with(&named, &live);
    assert_eq!((live.escrowed.borrow().len(), live.escrowed_sid.borrow().as_str()), (2, ""));
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    let sid = rig.fake.s3.borrow().users["itlocal"].sid.clone();
    assert_eq!(report(&o, 1).rotation.clone().expect("rotation").sid, sid);
    // Somebody deletes it: made again, without the SID of the deleted one.
    rig.fake.s3.borrow_mut().users.remove("itlocal");
    rig.pass_with(&named, &live);
    assert_eq!((live.escrowed.borrow().len(), live.escrowed_sid.borrow().as_str()), (3, ""));
}

#[test]
fn a_new_account_that_exists_after_a_failed_call_is_the_agents_and_set() {
    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().create_fails = true;
    let new = items(json!([part(3, 1, "admin_password", json!({ "account": "named", "name": "itsupport" }))]));
    let live = Live::new();
    rig.pass_with(&new, &live);
    assert_eq!(live.sets.borrow()[0].result, SetResult::Set);
    let rec = &rig.ledger.rotations[&3];
    assert!(rec.created && rec.set_at > 0);
    let sid = rig.fake.s3.borrow().users["itsupport"].sid.clone();
    assert!(rig.fake.s3.borrow().groups[ADMINS].contains(&sid));

    // Stopped while creating: an account that exists is `set`, a missing one `not_set`.
    let creating = |exists: bool| {
        let fake = machine();
        if exists {
            fake.s3.borrow_mut().users.insert(
                "itsupport".into(),
                LocalUser { sid: "S-1-5-21-1-2-3-1200".into(), name: "itsupport".into(), enabled: true, password_age: 60, microsoft: false },
            );
        }
        let mut rig = Rig::new(fake);
        rig.ledger.rotations.insert(
            3,
            RotationRecord {
                owner: 3,
                account: "itsupport".into(),
                current: Some(RotationStep { id: "r-9".into(), phase: RotationPhase::Creating, why: "a new account".into() }),
                ..Default::default()
            },
        );
        let live = Live::new();
        rig.pass_with(&new, &live);
        let first = live.sets.borrow()[0].clone();
        (first.rotation_id, first.result, rig.ledger.rotations[&3].created)
    };
    assert_eq!(creating(true), ("r-9".to_string(), SetResult::Set, true));
    let (id, result, _) = creating(false);
    assert_eq!((id.as_str(), result), ("r-9", SetResult::NotSet));
}

#[test]
fn undoing_an_add_passes_the_removal_guards() {
    let fake = machine();
    // Only the disabled built-in Administrator is in Administrators.
    fake.s3.borrow_mut().groups.insert(ADMINS.into(), vec![BUILTIN_ADMIN.into()]);
    let mut rig = Rig::new(fake);
    let add = items(json!([part(1, 1, "local_groups", json!({ "groups": [ { "group": ADMINS, "add": [r"PC1\pat"] } ] }))]));
    rig.pass_with(&add, &Live::new());
    assert!(rig.fake.s3.borrow().groups[ADMINS].contains(&"S-1-5-21-1-2-3-1001".to_string()));
    // The part goes, but pat is the only enabled administrator: kept, and the record with it.
    let o = rig.pass_with(&[], &Live::new());
    assert!(rig.fake.s3.borrow().groups[ADMINS].contains(&"S-1-5-21-1-2-3-1001".to_string()));
    assert!(rig.ledger.objects.iter().any(|r| r.owner == 1));
    assert_eq!(report(&o, 1).state, ItemState::Removing);
    assert!(report(&o, 1).detail.starts_with("left in the group"), "{}", report(&o, 1).detail);
    // Another enabled administrator appears: now it goes.
    rig.fake.s3.borrow_mut().users.get_mut("administrator").unwrap().enabled = true;
    rig.pass_with(&[], &Live::new());
    assert!(!rig.fake.s3.borrow().groups[ADMINS].contains(&"S-1-5-21-1-2-3-1001".to_string()));
}

#[test]
fn an_adopted_printer_is_kept_to_the_parts_settings_on_its_own_port_and_never_removed() {
    let mut rig = Rig::new(machine());
    rig.fake.s3.borrow_mut().printers.insert(
        "front desk".into(),
        json!({ "name": "Front desk", "driver": "Old driver", "location": "", "comment": "", "port": "IP_10.0.0.5",
                "address": "10.0.0.5", "port_number": 9100 }),
    );
    let list = items(json!([part(1, 1, "printers", json!({ "tcpip": [
        { "name": "Front desk", "address": "10.0.0.5", "location": "Lobby" } ] }))]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    let writes = rig.fake.s3.borrow().printer_writes.clone();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["port"], json!("IP_10.0.0.5"));
    assert_eq!(writes[0]["driver"], json!("Microsoft PCL6 Class Driver"));
    assert_eq!(writes[0]["location"], json!("Lobby"));
    // Unchanged now; and when the part goes it stays.
    rig.pass_with(&list, &Live::new());
    assert_eq!(rig.fake.s3.borrow().printer_writes.len(), 1);
    rig.pass_with(&[], &Live::new());
    assert!(rig.fake.s3.borrow().printers.contains_key("front desk"));
}

#[test]
fn wildcards_are_refused_in_printer_and_vpn_names() {
    for (t, settings) in [
        ("printers", json!({ "tcpip": [ { "name": "Front*", "address": "10.0.0.5" } ] })),
        ("vpn", json!({ "name": "Office [1]", "server": "vpn.example.com" })),
    ] {
        let section = parse_section(&json!({ "items": [part(1, 1, t, settings)] })).expect("section");
        let bad = section.items.first().map(|i| i.body.is_err()).unwrap_or(true);
        assert!(bad, "{t}");
    }
}

#[test]
fn a_refused_rename_reports_the_tried_version_and_a_new_password_retries_at_once() {
    let mut rig = Rig::new(machine());
    {
        let mut m = rig.fake.s3.borrow_mut();
        m.domain = DomainInfo { dns: Some("corp.example".into()), netbios: Some("corp".into()), entra: false };
        m.rename_error = Some(NetError { code: 1326, message: "the user name or password is wrong".into() });
    }
    let bundle = |secret_version: i64| {
        let mut both = json!([
            part(1, 1, "device_name", json!({ "pattern": "PC-{serial:4}" })),
            part(2, 1, "domain_join", json!({ "domain": "corp.example", "username": r"CORP\joiner" }))
        ]);
        for p in both.as_array_mut().unwrap() {
            p["configuration_id"] = json!(50);
        }
        both[1]["secret_version"] = json!(secret_version);
        items(both)
    };
    let live = Live::with("password", "join-secret");
    let o = rig.pass_with(&bundle(1), &live);
    let k = key(&o, 1, "device:name");
    assert_eq!((k.reason.as_deref(), k.secret_version), (Some("credentials_refused"), Some(1)));
    let waits = "; waits until the join password is saved again";
    assert!(k.detail.ends_with(waits), "{}", k.detail);
    rig.now += 60;
    let o = rig.pass_with(&bundle(1), &live);
    assert_eq!(rig.fake.s3.borrow().renames.len(), 1, "backing off");
    assert!(report(&o, 1).detail.ends_with(waits), "{}", report(&o, 1).detail);
    rig.fake.s3.borrow_mut().rename_error = None;
    let o = rig.pass_with(&bundle(2), &live);
    assert_eq!(rig.fake.s3.borrow().renames.len(), 2);
    assert_eq!(report(&o, 1).state, ItemState::WaitingRestart, "{:?}", report(&o, 1));
}
