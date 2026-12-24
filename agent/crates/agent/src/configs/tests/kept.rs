//! The record an uninstall keeps for the next installation, against the fake machine.

use super::stage3::{machine, part, Live, ADMINS};
use super::*;
use crate::config::{Secret, ServerUrl};
use crate::configs::kept;
use kajigger_common::paths::Paths;

fn paths() -> Paths {
    let paths = Paths::new(std::env::temp_dir().join(format!("kajigger-kept-{}", uuid::Uuid::new_v4().as_simple())));
    std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
    paths
}

fn url(s: &str) -> ServerUrl {
    ServerUrl::parse(s).expect("url")
}

const SERVER: &str = "https://rmm.example.com";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

/// An uninstall by the agent of device 42 on computer `guid`: its data folder goes, and the record is kept.
fn uninstall(paths: &Paths, ledger: &Ledger) {
    ledger.save(&paths.configurations_file()).expect("save");
    let ended = Secret::new("kjd_42_ended");
    let record = kept::read(paths, &ended).expect("read").expect("a record");
    std::fs::remove_dir_all(&paths.data_dir).expect("remove");
    std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
    kept::keep_as(paths, &url(SERVER), &ended, record, "guid".into()).expect("keep");
}

/// What the agent of an installation starts with once the server let it in as `device`.
fn installed(paths: &Paths, server: &str, machine_id: &str, device: i64) -> Ledger {
    let path = paths.configurations_file();
    let mut slot = Some(Ledger::load(&path).expect("load"));
    let machine_id = || machine_id.to_string();
    kept::take_up(&mut slot, &path, &paths.kept_configurations_file(), &url(server), Some(device), &machine_id).expect("take up");
    assert!(!paths.kept_configurations_file().exists(), "used once, or dropped");
    let ledger = slot.expect("a ledger");
    assert_eq!(Ledger::load(&path).expect("load"), ledger, "saved before it is used");
    ledger
}

/// An account, a firewall rule, registry values, and a Wi-Fi network of three configurations.
fn parts() -> Vec<ConfigItem> {
    items(json!([
        part(1, 1, "admin_password", json!({ "account": "named", "name": "itsupport" })),
        part(2, 1, "firewall_rules", json!({ "rules": [ { "name": "Backup server", "direction": "in", "action": "allow",
            "protocol": "tcp", "local_ports": ["6160"], "profiles": ["domain"] } ] })),
        part(3, 1, "registry", json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\Acme\App", "name": "Mode", "type": "dword", "data": 1 } ] })),
        wifi_item(4, 1, "Acme", 1),
    ]))
}

#[test]
fn an_agent_installed_again_goes_on_with_what_the_one_before_it_changed() {
    let mut rig = Rig::new(machine());
    rig.fake.put("HKLM", r"SOFTWARE\Acme\App", "Mode", RegData::Dword(7));
    let live = Live::with("password", "correct horse");
    let o = rig.pass_with(&parts(), &live);
    for id in 1..=4 {
        assert_eq!(report(&o, id).state, ItemState::Applied, "{:?}", report(&o, id));
    }
    let rotated = report(&o, 1).rotation.clone().expect("rotation");
    let paths = paths();
    uninstall(&paths, &rig.ledger);

    // The account is still the agent's, with the password the server holds, and nothing counts as changed by someone else.
    rig.now += 3600;
    rig.fake.s3.borrow_mut().users.get_mut("itsupport").expect("the account").password_age = 3600;
    rig.ledger = installed(&paths, SERVER, "guid", 42);
    rig.ledger.hmac_key = engine::new_hmac_key();
    let o = rig.pass_with(&parts(), &live);
    for id in 1..=4 {
        assert_eq!((report(&o, id).state, report(&o, id).drift_corrections), (ItemState::Applied, 0), "{:?}", report(&o, id));
    }
    assert_eq!(report(&o, 1).rotation, Some(rotated));
    assert_eq!(live.escrowed.borrow().len(), 1);
    assert_eq!(actions(&o), Vec::<String>::new());
    // Rotated on request, as before.
    rig.rotate.insert(1);
    rig.pass_with(&parts(), &live);
    assert_eq!(live.escrowed.borrow().len(), 2);

    // Taken off the device after another uninstall: undone.
    uninstall(&paths, &rig.ledger);
    rig.ledger = installed(&paths, SERVER, "guid", 42);
    rig.pass_with(&[], &live);
    assert_eq!(rig.fake.get("HKLM", r"SOFTWARE\Acme\App", "Mode"), Some(RegData::Dword(7)));
    assert!(rig.fake.s3.borrow().rules.is_empty(), "{:?}", rig.fake.s3.borrow().rules);
    assert_eq!(rig.fake.wlan_get("wlan0", "Acme").expect("read"), None);
    // An administrator password part leaves its account.
    let sid = rig.fake.s3.borrow().users["itsupport"].sid.clone();
    assert!(rig.fake.s3.borrow().groups[ADMINS].contains(&sid));
    let _ = std::fs::remove_dir_all(&paths.data_dir);
}

#[test]
fn a_kept_record_holds_no_secret() {
    let mut rig = Rig::new(machine());
    let before = [
        (WINLOGON, "DefaultPassword", RegData::Sz("hunter2-winlogon".into())),
        (WINLOGON, "DefaultUserName", RegData::Sz("kiosk".into())),
        (r"SOFTWARE\Acme\App", "Server", RegData::Sz("https://svc:hunter2-url@acme.example".into())),
        // Texts and binary data as hexadecimal digits.
        (r"SOFTWARE\Acme\App", "List", RegData::Raw { ty: 7, hex: utf16("first\0Pwd=hunter2\0\0") }),
        (r"SOFTWARE\Acme\App", "Token", RegData::Raw { ty: 3, hex: "c0ffee".into() }),
        (r"SOFTWARE\Acme\App", "Layout", RegData::Raw { ty: 3, hex: "0badf00d".into() }),
        // A switch about passwords, and a number that could be one.
        (r"SOFTWARE\Acme\App", "AskForPassword", RegData::Dword(1)),
        (r"SOFTWARE\Acme\App", "DoorPassword", RegData::Dword(4711)),
    ];
    for (path, name, data) in &before {
        rig.fake.put("HKLM", path, name, data.clone());
    }
    let values: Vec<Value> = before
        .iter()
        .map(|(path, name, _)| json!({ "path": path, "name": name, "type": "sz", "data": "new" }))
        .collect();
    let list = items(json!([ part(1, 1, "registry", json!({ "hive": "machine", "values": values })), wifi_item(2, 1, "Acme", 1) ]));
    let live = Live::with("password", "correct horse");
    let o = rig.pass_with(&list, &live);
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    assert_eq!(rig.ledger.machine.len(), before.len());
    let hmac = rig.ledger.wifi[0].key_hmac.clone().expect("an HMAC");
    let hmac_key = rig.ledger.hmac_key.clone();
    let paths = paths();
    uninstall(&paths, &rig.ledger);

    let text = std::fs::read_to_string(paths.kept_configurations_file()).expect("the kept record");
    for secret in ["hunter2", &utf16("hunter2"), "c0ffee", &hmac, &hmac_key, "correct horse"] {
        assert!(!text.contains(secret), "{secret} is in {text}");
    }
    // The rest is put back when the configuration goes; what may have been a secret is deleted.
    rig.ledger = installed(&paths, SERVER, "guid", 42);
    rig.pass_with(&[], &live);
    let now: Vec<_> = before.iter().map(|(path, name, _)| rig.fake.get("HKLM", path, name)).collect();
    assert_eq!(now, [None, Some(before[1].2.clone()), None, None, None, Some(before[5].2.clone()), Some(RegData::Dword(1)), None]);
    let _ = std::fs::remove_dir_all(&paths.data_dir);
}

fn utf16(s: &str) -> String {
    s.encode_utf16().flat_map(u16::to_le_bytes).map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_kept_record_is_for_the_same_device_only_and_never_replaces_one() {
    let mut rig = Rig::new(machine());
    rig.pass_with(&parts(), &Live::with("password", "correct horse"));
    let paths = paths();
    for (why, server, machine_id, device) in [
        ("a device of its own", SERVER, "guid", 43),
        ("another server", "https://rmm.example.net", "guid", 42),
        ("another computer", SERVER, "other", 42),
        ("a computer without a machine ID", SERVER, "", 42),
    ] {
        uninstall(&paths, &rig.ledger);
        assert_eq!(installed(&paths, server, machine_id, device), Ledger::default(), "{why}");
        let _ = std::fs::remove_file(paths.configurations_file());
    }
    // No record: an empty ledger, and no file is written.
    let mut slot = Some(Ledger::default());
    let (path, file) = (paths.configurations_file(), paths.kept_configurations_file());
    let guid = || "guid".to_string();
    kept::take_up(&mut slot, &path, &file, &url(SERVER), Some(42), &guid).expect("nothing to do");
    assert!(slot == Some(Ledger::default()) && !path.exists());
    // Something that is no record is dropped.
    std::fs::write(&file, b"{ not json").expect("write");
    assert_eq!(installed_over(&paths, &Ledger::default()), Ledger::default());

    // This agent has changed something already.
    let own = Ledger { default_printers: [(9, (1, BTreeSet::new()))].into(), ..Ledger::default() };
    uninstall(&paths, &rig.ledger);
    assert_eq!(installed_over(&paths, &own), own);
    // Checks alone change nothing.
    let mut idle = Ledger { hmac_key: "00".repeat(32), ..Ledger::default() };
    idle.firewall_watch.connected = 3;
    uninstall(&paths, &rig.ledger);
    assert!(installed_over(&paths, &idle).rotations.contains_key(&1));
    let _ = std::fs::remove_dir_all(&paths.data_dir);
}

fn installed_over(paths: &Paths, ledger: &Ledger) -> Ledger {
    ledger.save(&paths.configurations_file()).expect("save");
    installed(paths, SERVER, "guid", 42)
}

#[test]
fn an_uninstall_keeps_a_record_no_agent_took_up() {
    let mut rig = Rig::new(machine());
    rig.pass_with(&parts(), &Live::with("password", "correct horse"));
    let paths = paths();
    uninstall(&paths, &rig.ledger);
    let read = |key: &str| kept::read(&paths, &Secret::new(key)).expect("read");
    assert!(read("kjd_42_next").is_some_and(|l| l.rotations.contains_key(&1)));
    assert!(read("kjd_43_other").is_none(), "another device's");
    // Nothing was changed, and nothing kept.
    std::fs::remove_file(paths.kept_configurations_file()).expect("remove");
    assert!(read("kjd_42_next").is_none());
    let _ = std::fs::remove_dir_all(&paths.data_dir);
}

/// Without it a pass would start a record of its own, and the kept one would be lost.
#[cfg(windows)]
#[test]
fn a_kept_record_in_use_stops_the_pass_and_is_tried_again() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut rig = Rig::new(machine());
    rig.pass_with(&parts(), &Live::with("password", "correct horse"));
    let paths = paths();
    uninstall(&paths, &rig.ledger);
    let (path, file) = (paths.configurations_file(), paths.kept_configurations_file());
    let guid = || "guid".to_string();
    let mut slot = Some(Ledger::default());
    let lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&file).expect("open");
    assert!(kept::take_up(&mut slot, &path, &file, &url(SERVER), Some(42), &guid).is_err());
    assert!(slot.is_none() && !path.exists() && file.exists());
    drop(lock);
    kept::take_up(&mut slot, &path, &file, &url(SERVER), Some(42), &guid).expect("take up");
    assert!(slot.expect("a ledger").rotations.contains_key(&1) && path.exists() && !file.exists());
    let _ = std::fs::remove_dir_all(&paths.data_dir);
}

/// The agent takes it up at its first pass, which waits until the server lets the computer in. In safe mode here, so the
/// pass itself changes nothing.
#[tokio::test]
async fn a_computer_that_waits_keeps_the_record_until_it_is_let_in() {
    use kajigger_common::protocol::Approval;
    let mut rig = Rig::new(machine());
    rig.pass_with(&parts(), &Live::with("password", "correct horse"));
    let this_computer = crate::platform::machine_id().expect("a machine ID");
    let core = crate::core::testing::core(true);
    core.update_config(|c| {
        c.server = url(SERVER);
        c.device_id = Some(42);
    });
    kept::keep_as(&core.paths, &url(SERVER), &Secret::new("kjd_42_ended"), rig.ledger.clone(), this_computer).expect("keep");
    let policy = json!({ "configurations": { "items": [] } });
    core.accept_policy(1, serde_json::from_value(policy).expect("a policy")).await;

    let (ledger, record) = (core.paths.configurations_file(), core.paths.kept_configurations_file());
    core.set_approval(Approval::Pending);
    core.configs.round(&core).await;
    assert!(record.exists() && !ledger.exists(), "unused while a technician has to decide");
    core.set_approval(Approval::Approved);
    core.configs.round(&core).await;
    assert!(!record.exists() && Ledger::load(&ledger).expect("load").rotations.contains_key(&1));
    let reported: Vec<i64> = core.configs.reports.lock().unwrap().iter().map(|r| r.id).collect();
    assert_eq!(reported, [1, 2, 3, 4], "what is still to be undone, and a rotation to settle");
    let _ = std::fs::remove_dir_all(&core.paths.data_dir);
}
