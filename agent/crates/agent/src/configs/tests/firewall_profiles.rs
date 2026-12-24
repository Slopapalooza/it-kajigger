//! `firewall_profiles` (16.37) against the fake machine's firewall.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::stage3::{key, machine, part, Live};
use super::*;
use NetworkProfile::{Domain, Private, Public};

fn list(revision: i64, settings: Value) -> Vec<ConfigItem> {
    items(json!([part(1, revision, "firewall_profiles", settings)]))
}

fn all_on() -> Vec<ConfigItem> {
    list(
        1,
        json!({ "profiles": ["domain", "private", "public"], "block_inbound": true, "log_dropped": true }),
    )
}

/// A machine whose firewall someone turned off, and opened, for every network.
fn off() -> Fake {
    let fake = machine();
    for p in NetworkProfile::ALL {
        fake.s3.borrow_mut().network.insert(
            p,
            json!({ "enabled": "False", "inbound": "Allow", "log_dropped": "NotConfigured" }),
        );
    }
    fake
}

fn local(rig: &Rig, p: NetworkProfile) -> Value {
    rig.fake.s3.borrow().network[&p].clone()
}

fn sets(rig: &Rig) -> usize {
    rig.fake.s3.borrow().network_sets.len()
}

pub(super) struct Gate(pub AtomicBool);

impl engine::Isolation for Gate {
    fn while_released(&self, f: &mut dyn FnMut()) -> bool {
        if self.0.load(Ordering::SeqCst) {
            return false;
        }
        f();
        true
    }
}

#[test]
fn the_firewall_is_turned_on_kept_on_and_put_back() {
    let mut rig = Rig::new(off());
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(sets(&rig), 1, "one call for the three profiles");
    assert_eq!(
        local(&rig, Public),
        json!({ "enabled": "True", "inbound": "Block", "log_dropped": "True" })
    );

    // Nothing to do at the next pass; turned off again by someone, it is corrected and counted.
    let o = rig.pass_with(&all_on(), &Live::new());
    assert!(o.events.is_empty() && sets(&rig) == 1);
    rig.fake.s3.borrow_mut().network.get_mut(&Private).unwrap()["enabled"] = json!("False");
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(actions(&o), ["drift_corrected"]);
    assert_eq!(report(&o, 1).drift_corrections, 1);
    assert_eq!(
        rig.fake.s3.borrow().network_sets.last().unwrap(),
        &vec![(Private, json!({ "enabled": "True" }))]
    );

    // The part goes: what it set is what it was before, except where someone else has changed it since.
    rig.fake.s3.borrow_mut().network.get_mut(&Domain).unwrap()["inbound"] = json!("NotConfigured");
    let o = rig.pass_with(&[], &Live::new());
    assert!(o.reports.is_empty(), "{:?}", o.reports);
    assert_eq!(
        local(&rig, Public),
        json!({ "enabled": "False", "inbound": "Allow", "log_dropped": "NotConfigured" })
    );
    assert_eq!(local(&rig, Domain)["inbound"], "NotConfigured");
    assert_eq!(local(&rig, Domain)["enabled"], "False");
    assert!(rig.ledger.objects.is_empty());
}

#[test]
fn a_firewall_that_is_on_by_default_is_left_as_it_is() {
    let mut rig = Rig::new(machine());
    let on = list(1, json!({ "profiles": ["domain", "public"], "block_inbound": true }));
    let o = rig.pass_with(&on, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert_eq!(report(&o, 1).keys.len(), 2);
    rig.pass_with(&[], &Live::new());
    assert_eq!(sets(&rig), 0);
    assert!(rig.ledger.objects.is_empty());
}

#[test]
fn a_setting_the_part_drops_goes_back() {
    let mut rig = Rig::new(off());
    rig.pass_with(&all_on(), &Live::new());
    let o = rig.pass_with(
        &list(2, json!({ "profiles": ["domain", "private", "public"] })),
        &Live::new(),
    );
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert_eq!(
        local(&rig, Public),
        json!({ "enabled": "True", "inbound": "Allow", "log_dropped": "NotConfigured" })
    );
    // One profile less: back to off, the others stay.
    rig.pass_with(&list(3, json!({ "profiles": ["public"] })), &Live::new());
    assert_eq!(
        (&local(&rig, Private)["enabled"], &local(&rig, Public)["enabled"]),
        (&json!("False"), &json!("True"))
    );
}

#[test]
fn group_policy_that_overrides_the_part_is_named() {
    let fake = off();
    fake.s3.borrow_mut().policy.extend([
        (Private, json!({ "enabled": "False" })),
        (Public, json!({ "inbound": "Allow" })),
        (Domain, json!({ "log_dropped": "False" })),
    ]);
    let mut rig = Rig::new(fake);
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Failed);
    assert_eq!(
        key(&o, 1, "fwprofile:private").detail,
        "Group Policy turns the firewall off for private networks"
    );
    assert_eq!(
        key(&o, 1, "fwprofile:public").detail,
        "Group Policy lets inbound connections in on public networks"
    );
    assert_eq!(key(&o, 1, "fwprofile:domain").state, ItemState::Applied);
    assert!(
        report(&o, 1)
            .warnings
            .iter()
            .any(|w| w.contains("logged on domain networks")),
        "{:?}",
        report(&o, 1).warnings
    );
    // Its own settings hold, so it writes nothing at the next pass.
    rig.pass_with(&all_on(), &Live::new());
    assert_eq!(sets(&rig), 1);
}

#[test]
fn another_firewall_is_not_fought() {
    let fake = off();
    fake.s3.borrow_mut().other_firewalls = vec!["Acme Firewall".into()];
    let mut rig = Rig::new(fake);
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::NotApplicable, "{:?}", report(&o, 1));
    assert_eq!(
        key(&o, 1, "fwprofile:public").detail,
        "Acme Firewall is this device's firewall"
    );
    // It turns Windows Firewall off again: the agent does not turn it on every hour, and counts no drift.
    for p in NetworkProfile::ALL {
        rig.fake.s3.borrow_mut().network.get_mut(&p).unwrap()["enabled"] = json!("False");
    }
    let before = sets(&rig);
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::NotApplicable);
    assert_eq!((sets(&rig), report(&o, 1).drift_corrections), (before, 0));
    // Gone: Windows Firewall comes on.
    rig.fake.s3.borrow_mut().other_firewalls.clear();
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied);
}

#[test]
fn a_stopped_service_and_a_refused_profile_are_reported() {
    let mut rig = Rig::new(off());
    rig.fake.s3.borrow_mut().firewall_stopped = true;
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(
        (report(&o, 1).state, report(&o, 1).detail.as_str()),
        (ItemState::Failed, "Windows Firewall is not running")
    );
    assert_eq!(sets(&rig), 0);
    assert!(rig.ledger.objects.is_empty());

    rig.fake.s3.borrow_mut().firewall_stopped = false;
    rig.fake.s3.borrow_mut().network_fails.insert(Public);
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(key(&o, 1, "fwprofile:private").state, ItemState::Applied);
    let public = key(&o, 1, "fwprofile:public");
    assert_eq!(public.state, ItemState::Failed);
    assert!(public.detail.contains("access is denied"), "{}", public.detail);

    // Stopped again when the part goes: it is removing until the settings can be put back.
    rig.fake.s3.borrow_mut().firewall_stopped = true;
    let o = rig.pass_with(&[], &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Removing);
    rig.fake.s3.borrow_mut().firewall_stopped = false;
    rig.fake.s3.borrow_mut().network_fails.clear();
    let o = rig.pass_with(&[], &Live::new());
    assert!(o.reports.is_empty() && rig.ledger.objects.is_empty());
    assert_eq!(local(&rig, Private)["enabled"], "False");
}

#[test]
fn nothing_is_written_or_undone_while_the_device_is_isolated() {
    let gate = Arc::new(Gate(AtomicBool::new(true)));
    let mut rig = Rig::new(off());
    rig.isolation = engine::IsolationGate(Some(gate.clone()));
    // The lockdown has the public profile as the part wants it, and the others not.
    rig.fake.s3.borrow_mut().network.insert(
        Public,
        json!({ "enabled": "True", "inbound": "Block", "log_dropped": "True" }),
    );
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(key(&o, 1, "fwprofile:public").state, ItemState::Applied);
    let private = key(&o, 1, "fwprofile:private");
    assert_eq!(private.state, ItemState::WaitingNetwork);
    assert_eq!(
        private.detail,
        "checked again once the device is released from isolation"
    );
    assert!(rig.ledger.objects.is_empty() && rig.fake.written.borrow().is_empty());

    gate.0.store(false, Ordering::SeqCst);
    let o = rig.pass_with(&all_on(), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Applied);

    // Isolated again when the part goes: put back after the release.
    gate.0.store(true, Ordering::SeqCst);
    let before = sets(&rig);
    let o = rig.pass_with(&[], &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Removing);
    assert_eq!(
        report(&o, 1).detail,
        "checked again once the device is released from isolation"
    );
    assert_eq!(sets(&rig), before);
    gate.0.store(false, Ordering::SeqCst);
    rig.pass_with(&[], &Live::new());
    assert_eq!(local(&rig, Private)["enabled"], "False");
}

#[test]
fn a_profile_two_parts_name_follows_the_first() {
    let mut rig = Rig::new(off());
    let both = items(json!([
        part(1, 1, "firewall_profiles", json!({ "profiles": ["public"] })),
        part(
            2,
            1,
            "firewall_profiles",
            json!({ "profiles": ["public", "private"], "block_inbound": true })
        ),
    ]));
    let o = rig.pass_with(&both, &Live::new());
    assert_eq!(local(&rig, Public)["inbound"], "Allow");
    assert_eq!(local(&rig, Private)["inbound"], "Block");
    assert_eq!(report(&o, 2).keys.len(), 1);
}
