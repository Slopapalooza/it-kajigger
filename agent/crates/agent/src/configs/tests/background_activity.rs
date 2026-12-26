//! `background_activity` (16.41) against the fake machine's services, scheduled tasks, and policies.

use super::report::reporting;
use super::stage3::{key, part, Live};
use super::*;

const WER: &str = r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting";
const QUEUE: &str = r"\Microsoft\Windows\Windows Error Reporting\QueueReporting";
const APPRAISER: &str = r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp";
const MARE: &str = r"\Microsoft\Windows\Application Experience\MareBackup";
const WER_POLICY_KEY: &str = r"registry:hklm:software\policies\microsoft\windows\windows error reporting|disabled";

fn none() -> Server {
    Server::with("not asked for")
}

fn list(revision: i64, settings: Value) -> Vec<ConfigItem> {
    items(json!([part(1, revision, "background_activity", settings)]))
}

fn service(name: &str) -> Place {
    Place::Service { name: name.into() }
}

fn task(path: &str) -> Place {
    Place::Task { path: path.into() }
}

/// A Windows with some of the services and tasks, all of them on.
fn busy() -> Fake {
    let fake = Fake::new();
    for (name, startup, running) in [
        ("InventorySvc", "manual", true),
        ("WerSvc", "manual", false),
        ("WMPNetworkSvc", "manual", true),
        ("WSearch", "automatic_delayed", true),
        ("XblAuthManager", "manual", true),
        ("XblGameSave", "manual", true),
    ] {
        fake.set_place(service(name), json!({ "startup": startup, "running": running }));
    }
    for path in [APPRAISER, MARE, QUEUE] {
        fake.set_place(task(path), json!(true));
    }
    fake
}

fn state(rig: &Rig, name: &str) -> Value {
    rig.fake.place(&service(name)).unwrap()
}

fn off() -> Value {
    json!({ "startup": "disabled", "running": false })
}

#[test]
fn services_tasks_and_policies_go_off_and_come_back() {
    let mut rig = Rig::new(busy());
    let both = json!({ "compatibility_appraiser_off": true, "error_reporting_off": true });
    let o = rig.pass(&list(1, both.clone()), &none());
    let r = report(&o, 1);
    assert_eq!((r.state, r.detail.as_str()), (ItemState::Applied, ""), "{r:?}");
    // Tasks this Windows does not have are no news.
    assert!(
        r.keys
            .iter()
            .all(|k| k.state == ItemState::Applied && k.detail.is_empty()),
        "{r:?}"
    );
    assert_eq!((state(&rig, "InventorySvc"), state(&rig, "WerSvc")), (off(), off()));
    for path in [APPRAISER, MARE, QUEUE] {
        assert_eq!(rig.fake.place(&task(path)), Some(json!(false)), "{path}");
    }
    assert_eq!(rig.fake.get("HKLM", WER, "Disabled"), Some(RegData::Dword(1)));
    // Nothing else is touched.
    assert_eq!(
        state(&rig, "WSearch"),
        json!({ "startup": "automatic_delayed", "running": true })
    );

    // A Windows update turns some of it on again: the next check turns it off.
    rig.fake.set_place(task(APPRAISER), json!(true));
    rig.fake
        .set_place(service("InventorySvc"), json!({ "startup": "manual", "running": true }));
    rig.now += 3600;
    let o = rig.pass(&list(1, both), &none());
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert!(report(&o, 1).drift_corrections > 0);
    assert_eq!(rig.fake.place(&task(APPRAISER)), Some(json!(false)));
    assert_eq!(state(&rig, "InventorySvc"), off());

    // One switch taken out: only what it did is undone.
    rig.pass(&list(2, json!({ "compatibility_appraiser_off": true })), &none());
    assert_eq!(rig.fake.place(&task(QUEUE)), Some(json!(true)));
    assert_eq!(rig.fake.get("HKLM", WER, "Disabled"), None);
    assert_eq!(state(&rig, "WerSvc"), json!({ "startup": "manual", "running": false }));
    assert_eq!(state(&rig, "InventorySvc"), off());

    // Removed: everything is as it was, and what ran runs again.
    rig.pass(&[], &none());
    assert_eq!(
        state(&rig, "InventorySvc"),
        json!({ "startup": "manual", "running": true })
    );
    assert_eq!(rig.fake.place(&task(MARE)), Some(json!(true)));
    assert!(rig.ledger.machine.is_empty() && rig.ledger.places.is_empty());
}

#[test]
fn services_stop_before_the_ones_they_need_and_come_back_after_them() {
    let mut rig = Rig::new(busy());
    let all = json!({ "search_indexing_off": true, "media_sharing_off": true, "xbox_off": true });
    rig.pass(&list(1, all), &none());
    let calls = |rig: &Rig| -> Vec<String> { rig.fake.service_calls.borrow().iter().map(|c| c.0.clone()).collect() };
    assert_eq!(
        calls(&rig),
        ["WMPNetworkSvc", "WSearch", "XblGameSave", "XblAuthManager"]
    );
    rig.fake.service_calls.borrow_mut().clear();
    rig.pass(&[], &none());
    assert_eq!(
        calls(&rig),
        ["XblAuthManager", "XblGameSave", "WSearch", "WMPNetworkSvc"]
    );
}

#[test]
fn a_device_without_any_of_it_has_what_the_part_wants() {
    let mut rig = Rig::new(Fake::new());
    let o = rig.pass(&list(1, json!({ "xbox_off": true, "sysmain_off": true })), &none());
    assert_eq!(
        (report(&o, 1).state, report(&o, 1).detail.as_str()),
        (ItemState::Applied, "")
    );
    assert!(rig.fake.service_calls.borrow().is_empty() && rig.ledger.places.is_empty());
}

#[test]
fn what_a_stronger_configuration_sets_is_left_to_it() {
    let mut rig = Rig::new(busy());
    let mut weaker = part(1, 1, "background_activity", json!({ "error_reporting_off": true }));
    weaker["skip"] = json!(["service:wersvc", WER_POLICY_KEY]);
    let o = rig.pass(&items(json!([weaker])), &none());
    assert_eq!(state(&rig, "WerSvc"), json!({ "startup": "manual", "running": false }));
    assert_eq!(rig.fake.get("HKLM", WER, "Disabled"), None);
    assert_eq!(rig.fake.place(&task(QUEUE)), Some(json!(false)));
    assert_eq!(report(&o, 1).keys.len(), 1, "{:?}", report(&o, 1));
}

#[test]
fn no_changes_nothing_and_undoes_what_was_turned_off() {
    let mut rig = Rig::new(busy());
    rig.pass(&list(1, json!({ "search_indexing_off": true })), &none());
    assert_eq!(state(&rig, "WSearch"), off());
    let o = rig.pass(
        &list(2, json!({ "search_indexing_off": false, "error_reporting_off": false })),
        &none(),
    );
    assert_eq!(report(&o, 1).state, ItemState::Applied);
    assert_eq!(
        state(&rig, "WSearch"),
        json!({ "startup": "automatic_delayed", "running": true })
    );
    assert_eq!(rig.fake.place(&task(QUEUE)), Some(json!(true)));
    assert_eq!(rig.fake.get("HKLM", WER, "Disabled"), None);
    assert!(rig.ledger.places.is_empty() && rig.ledger.machine.is_empty());
}

#[test]
fn a_task_windows_keeps_is_named() {
    let mut fake = busy();
    fake.failing_places.insert(task(MARE));
    let mut rig = Rig::new(fake);
    let o = rig.pass(&list(1, json!({ "compatibility_appraiser_off": true })), &none());
    let k = key(&o, 1, "background:compatibility_appraiser_off");
    assert_eq!(k.state, ItemState::Failed);
    assert!(report(&o, 1).detail.contains("task MareBackup"), "{:?}", report(&o, 1));
    // The rest is done all the same.
    assert_eq!(rig.fake.place(&task(APPRAISER)), Some(json!(false)));
    assert_eq!(state(&rig, "InventorySvc"), off());
}

#[test]
fn report_only_says_what_is_on() {
    let mut rig = Rig::new(busy());
    let list = reporting(json!([part(
        1,
        1,
        "background_activity",
        json!({ "compatibility_appraiser_off": true, "search_indexing_off": false })
    )]));
    let o = rig.pass_with(&list, &Live::new());
    let detail = |k: &str| {
        let found = key(&o, 1, k);
        (found.state, found.detail.clone())
    };
    assert_eq!(
        detail("background:compatibility_appraiser_off"),
        (
            ItemState::Differs,
            "task Microsoft Compatibility Appraiser Exp is on, would be off; task MareBackup is on, would be off"
                .into()
        )
    );
    assert_eq!(
        detail("service:inventorysvc"),
        (
            ItemState::Differs,
            "is manual, would be disabled; is running, would be stopped".into()
        )
    );
    assert_eq!(detail("service:wsearch"), (ItemState::Applied, String::new()));
    assert_eq!(rig.fake.place(&task(MARE)), Some(json!(true)));
    assert!(rig.fake.service_calls.borrow().is_empty());
}
