//! Report-only items (16.38) against the fake machine: what differs is said, and nothing is changed.

use super::stage3::{key, machine, part, Live, ADMINS, ROOT};
use super::*;
use crate::configs::desires::FileState;
use crate::configs::sys::LocalUser;

/// The parts as report-only items.
pub(super) fn reporting(mut parts: Value) -> Vec<ConfigItem> {
    for p in parts.as_array_mut().unwrap() {
        p["mode"] = json!("report");
    }
    items(parts)
}

/// One part of every type, with as many of its settings as fit.
fn every_type() -> Value {
    let file =
        |id: i64| json!({ "file_id": id, "version_id": id, "name": "a.png", "sha256": "ab".repeat(32), "size": 100 });
    let user = |mut p: Value| {
        p["scope"] = json!("user");
        p
    };
    json!([
        part(1, 1, "wifi", json!({ "ssid": "Acme", "security": "wpa2_personal" })),
        part(
            2,
            1,
            "browser",
            json!({ "browsers": ["chrome"], "policies": [
            { "name": "HomepageLocation", "value": "https://intranet.example" },
            { "name": "ExtensionInstallForcelist", "value": ["a", "b"] } ] })
        ),
        user(part(
            3,
            1,
            "taskbar",
            json!({ "values": { "start_alignment": { "value": "left" }, "widgets": { "value": false, "mode": "once" } } })
        )),
        part(
            4,
            1,
            "time",
            json!({ "time_zone": "W. Europe Standard Time", "ntp": { "servers": ["ntp.example.com"] } })
        ),
        part(
            5,
            1,
            "registry",
            json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\Acme", "name": "Server", "type": "sz", "data": "app01" },
            { "path": r"SOFTWARE\Acme", "name": "Old", "action": "delete" } ] })
        ),
        user(part(
            6,
            1,
            "registry",
            json!({ "hive": "user", "values": [
            { "path": r"Software\Acme", "name": "Port", "type": "dword", "data": 8443, "mode": "once" } ] })
        )),
        part(
            7,
            1,
            "script",
            json!({ "run_as": "system", "language": "powershell", "detect": "exit 1", "fix": "exit 0" })
        ),
        user(part(
            8,
            1,
            "script",
            json!({ "run_as": "user", "language": "powershell", "detect": "exit 1", "fix": "exit 0" })
        )),
        part(
            9,
            1,
            "power",
            json!({ "plan": "balanced", "hibernate": false, "ac": { "sleep_minutes": 0 } })
        ),
        part(
            10,
            1,
            "screen_lock",
            json!({ "inactivity_lock_minutes": 10, "banner": { "title": "Acme", "text": "Authorized use only." } })
        ),
        user(part(
            11,
            1,
            "wallpaper",
            json!({ "desktop": { "file": file(21), "style": "fit", "mode": "enforce" }, "lock_screen": { "file": file(22) } })
        )),
        part(
            12,
            1,
            "local_accounts",
            json!({ "administrator": { "rename_to": "acme-admin" }, "guest": { "disabled": true } })
        ),
        user(part(
            13,
            1,
            "explorer",
            json!({ "values": { "file_extensions": { "value": true, "mode": "enforce" }, "classic_context_menu": { "value": true } } })
        )),
        part(
            14,
            1,
            "hardening",
            json!({ "smb1_off": true, "llmnr_off": true, "lsa_protection": true })
        ),
        part(
            15,
            1,
            "restrictions",
            json!({ "camera": "blocked", "removable_storage": "read_only" })
        ),
        part(
            16,
            1,
            "password_policy",
            json!({ "min_length": 12, "complexity": true })
        ),
        part(
            17,
            1,
            "features_services",
            json!({ "features": [{ "name": "TelnetClient", "state": "disabled" }],
            "services": [{ "name": "Spooler", "startup": "disabled", "status": "stopped" }] })
        ),
        part(
            18,
            1,
            "domain_join",
            json!({ "domain": "corp.example", "username": r"CORP\joiner", "restart": { "mode": "when_idle" } })
        ),
        part(
            19,
            1,
            "device_name",
            json!({ "pattern": "PC-{serial:4}", "restart": { "mode": "when_idle" } })
        ),
        part(
            20,
            1,
            "admin_password",
            json!({ "account": "named", "name": "itsupport" })
        ),
        part(
            21,
            1,
            "local_groups",
            json!({ "groups": [
            { "group": ADMINS, "add": [r"CORP\Domain Users"], "remove": ["S-1-5-21-1-2-3-1001"] } ] })
        ),
        user(part(
            22,
            1,
            "mapped_drives",
            json!({ "drives": [{ "letter": "s", "path": r"\\files\share", "label": "Shared" }] })
        )),
        part(
            23,
            1,
            "printers",
            json!({ "shared": [{ "path": r"\\print1\hall" }], "tcpip": [{ "name": "Front desk", "address": "10.0.0.5" }],
            "default_printer": { "printer": "Front desk" } })
        ),
        part(
            24,
            1,
            "certificates",
            json!({ "certificates": [{ "store": "root", "data": ROOT.trim(), "name": "Acme Root" }] })
        ),
        part(
            25,
            1,
            "firewall_rules",
            json!({ "rules": [
            { "name": "Allow app", "direction": "in", "action": "allow", "protocol": "tcp", "local_ports": ["8443"] },
            { "name": "Block out", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["25"] } ] })
        ),
        part(
            26,
            1,
            "vpn",
            json!({ "name": "Office", "server": "vpn.example.com", "tunnel": "l2tp" })
        ),
        part(27, 1, "onedrive", json!({ "files_on_demand": true })),
        part(
            28,
            1,
            "remote_desktop",
            json!({ "enabled": true, "nla_required": true, "firewall": true })
        ),
        user(part(
            29,
            1,
            "office",
            json!({ "update_channel": "current", "apps": ["word"], "block_internet_macros": true })
        )),
        part(
            30,
            1,
            "firefox",
            json!({ "policies": [{ "name": "DisableTelemetry", "value": true }] })
        ),
        part(
            31,
            1,
            "firewall_profiles",
            json!({ "profiles": ["public"], "block_inbound": true })
        ),
        part(32, 1, "background_activity", json!({ "error_reporting_off": true })),
    ])
}

/// A device that has nothing [`every_type`] sets yet, with one user signed in and one not.
fn untouched() -> Fake {
    let mut fake = machine();
    fake.user(PAT, r"PC1\pat", true);
    fake.loaded.borrow_mut().insert(format!("{PAT}_Classes"));
    fake.user("S-1-5-21-1-2-3-1007", r"PC1\kim", false);
    fake.signed_in = vec![(2, PAT.into())];
    let zones = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\W. Europe Standard Time";
    fake.put("HKLM", zones, "Display", RegData::Sz("(UTC+01:00)".into()));
    fake.put("HKLM", r"SOFTWARE\Acme", "Old", RegData::Sz("hunter2".into()));
    let office = r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration";
    fake.put("HKLM", office, "VersionToReport", RegData::Sz("16.0.1".into()));
    for (place, value) in [
        (Place::TimeZone, json!("UTC")),
        (Place::PowerPlan, json!("a1841308-3541-4fab-bc81-f71556f20b4a")),
        (Place::Hibernate, json!(true)),
        (Place::AccountDisabled { rid: 501 }, json!(false)),
        (Place::AccountName { rid: 501 }, json!("Guest")),
        (
            Place::PasswordPolicy {
                field: "min_length".into(),
            },
            json!(0),
        ),
        (
            Place::PasswordPolicy {
                field: "complexity".into(),
            },
            json!(0),
        ),
        (
            Place::Feature {
                name: "SMB1Protocol".into(),
            },
            json!("enabled"),
        ),
        (
            Place::Feature {
                name: "TelnetClient".into(),
            },
            json!("enabled"),
        ),
        (
            Place::Service { name: "Spooler".into() },
            json!({ "startup": "automatic", "running": true }),
        ),
    ] {
        fake.set_place(place, value);
    }
    let sleep = Place::PowerValue {
        scheme: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
        subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20".into(),
        setting: "29f6c1db-86da-48c5-9fdb-f2b67b1f44da".into(),
        ac: true,
    };
    fake.set_place(sleep, json!(1800));
    {
        let mut m = fake.s3.borrow_mut();
        m.dc = Some("dc1.corp.example".into());
        // A second administrator: the only one is never removed (16.22).
        let sam = "S-1-5-21-1-2-3-1008";
        m.accounts.insert(sam.into(), r"PC1\sam".into());
        m.groups.get_mut(ADMINS).unwrap().push(sam.into());
        m.users.insert(
            "sam".into(),
            LocalUser {
                sid: sam.into(),
                name: "sam".into(),
                enabled: true,
                password_age: 0,
                microsoft: false,
            },
        );
        m.rdp_rules.insert("RemoteDesktop-UserMode-In-TCP".into(), false);
        m.network.insert(
            NetworkProfile::Public,
            json!({ "enabled": "False", "inbound": "Allow", "log_dropped": "NotConfigured" }),
        );
    }
    fake
}

fn detail<'a>(o: &'a Outcome, id: i64, k: &str) -> (ItemState, &'a str) {
    let found = key(o, id, k);
    (found.state, found.detail.as_str())
}

#[test]
fn every_type_is_compared_and_none_changes_anything() {
    let list = reporting(every_type());
    // The list names every type there is.
    let types: BTreeSet<String> = list
        .iter()
        .map(|i| {
            format!(
                "config.{}",
                i.body
                    .as_ref()
                    .unwrap_or_else(|e| panic!("{}: {e}", i.type_name))
                    .type_name()
            )
        })
        .collect();
    let known: BTreeSet<String> = kajigger_common::protocol::CAPABILITIES
        .iter()
        // `wifi_enterprise` is an ability of `wifi`, and `report` is this mode.
        .filter(|c| c.starts_with("config.") && !["config.report", "config.wifi_enterprise"].contains(c))
        .map(|c| c.to_string())
        .collect();
    assert_eq!(types, known);

    let mut rig = Rig::new(untouched());
    let before = rig.ledger.clone();
    let reg = rig.fake.reg.borrow().clone();
    let places = rig.fake.places.borrow().clone();
    let live = Live::with("password", "join-secret");
    let mut out = Vec::new();
    for _ in 0..2 {
        // The wallpaper's lock screen image is here (another part's); its desktop image is not.
        rig.files.insert(22, FileState::Present(r"C:\IT\Library\a.png".into()));
        rig.rotate.insert(20);
        rig.retry_scripts = true;
        out.push(rig.pass_with(&list, &live));
        rig.now += 3600;
    }
    assert_eq!(*rig.fake.written.borrow(), Vec::<&str>::new());
    assert_eq!(*rig.fake.reg.borrow(), reg);
    assert_eq!(*rig.fake.places.borrow(), places);
    assert!(
        rig.fake.s3.borrow().dc_lookups.is_empty(),
        "no domain controller is looked for"
    );
    // The server was asked for nothing and told nothing.
    assert!(live.asked.borrow().is_empty() && live.escrowed.borrow().is_empty());
    assert!(live.sets.borrow().is_empty() && live.checks.borrow().is_empty());
    // Of the ledger, only what was found is new.
    assert_eq!(rig.ledger.observed.len(), list.len());
    let mut ledger = rig.ledger.clone();
    ledger.observed.clear();
    assert_eq!(ledger, before);

    for o in &out {
        assert!(o.tray.is_empty() && o.notify_sids.is_empty() && o.wallpaper_sids.is_empty());
        // The checks run, without their fix.
        assert_eq!(
            o.scripts_due
                .iter()
                .map(|j| (j.item_id, j.scope.as_str()))
                .collect::<Vec<_>>(),
            [(7, ""), (8, PAT)]
        );
        assert!(o.scripts_due.iter().all(|j| j.report && j.settings.fix.is_none()));
        for r in &o.reports {
            assert_eq!(r.mode.as_deref(), Some("report"));
            assert_eq!(
                (r.drift_corrections, &r.applied_at, &r.last_drift_at),
                (0, &None, &None)
            );
            let text = serde_json::to_string(r).unwrap();
            assert!(!text.contains(crate::configs::readonly::REFUSED), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            // The first script has no result yet.
            if r.id != 8 {
                // A user who is not signed in comes first in an item's state (16.38).
                let waits = r.users.iter().any(|u| u.state == ItemState::WaitingSignIn);
                let want = if waits {
                    ItemState::WaitingSignIn
                } else {
                    ItemState::Differs
                };
                assert_eq!(r.state, want, "{}: {text}", r.type_name);
                assert!(r
                    .keys
                    .iter()
                    .map(|k| k.state)
                    .chain(r.users.iter().map(|u| u.state))
                    .any(|s| s == ItemState::Differs));
                assert!(!r.detail.is_empty(), "{text}");
            }
        }
        assert_eq!(o.reports.len(), list.len() - 1);
    }
    // One event per item that differs, at the first pass only.
    assert_eq!(out[0].events.len(), list.len() - 2, "{:?}", out[0].events);
    assert!(actions(&out[0]).iter().all(|a| a == "differs"));
    assert!(out[1].events.is_empty(), "{:?}", out[1].events);
}

#[test]
fn details_say_what_would_change() {
    let mut rig = Rig::new(untouched());
    let o = rig.pass_with(&reporting(every_type()), &Live::new());
    let d = ItemState::Differs;
    assert_eq!(detail(&o, 1, "wifi:acme"), (d, "the Wi-Fi profile would be added"));
    assert_eq!(
        detail(&o, 2, "chrome:homepagelocation"),
        (d, "is not set, would be \"https://intranet.example\"")
    );
    assert_eq!(
        detail(&o, 2, "chrome:extensioninstallforcelist"),
        (d, "is not set, would have 2 entries")
    );
    assert_eq!(report(&o, 2).detail, "2 of 2 settings differ");
    assert_eq!(detail(&o, 9, "power:plan"), (d, "is Power saver, would be Balanced"));
    assert_eq!(detail(&o, 9, "power:hibernate"), (d, "is on, would be off"));
    assert_eq!(
        detail(&o, 12, "accounts:guest.disabled"),
        (d, "is enabled, would be disabled")
    );
    assert_eq!(
        detail(&o, 14, "feature:smb1protocol"),
        (d, "is enabled, would be disabled")
    );
    assert_eq!(detail(&o, 16, "password:min_length"), (d, "is 0, would be 12"));
    assert_eq!(
        detail(&o, 17, "service:spooler"),
        (d, "is automatic, would be disabled; is running, would be stopped")
    );
    assert_eq!(
        report(&o, 18).detail,
        "is not joined to a domain, would be joined to corp.example"
    );
    assert_eq!(report(&o, 19).detail, "is PC1, would be PC-7890");
    assert_eq!(report(&o, 20).detail, "the account would be created");
    assert_eq!(report(&o, 24).detail, "the certificate would be added");
    assert_eq!(report(&o, 28).keys.len(), 3);
    assert_eq!(
        detail(&o, 28, "rdp:firewall"),
        (d, "1 of 1 Remote Desktop rules are off, would be on")
    );
    assert_eq!(
        detail(&o, 31, "fwprofile:public"),
        (
            d,
            "the firewall is off, would be on; inbound connections are allowed, would be blocked"
        )
    );
    // A user has no keys in the report, so the detail names them. A user who is not signed in waits.
    let taskbar = report(&o, 3);
    assert_eq!(
        taskbar.users.iter().map(|u| u.state).collect::<Vec<_>>(),
        [d, ItemState::WaitingSignIn]
    );
    assert!(
        taskbar.users[0]
            .detail
            .contains("taskbar:start_alignment: is not set, would be 0"),
        "{}",
        taskbar.users[0].detail
    );
    assert_eq!(
        report(&o, 22).users[0].detail,
        r#"drive:s: is not set, would be "\\files\share""#
    );
}

#[test]
fn a_device_that_has_it_all_is_reported_as_applied() {
    // Applied first, by the engine that applies; then compared with an empty ledger.
    let mut rig = Rig::new(untouched());
    rig.files.insert(21, FileState::Present(r"C:\IT\Library\b.png".into()));
    rig.files.insert(22, FileState::Present(r"C:\IT\Library\a.png".into()));
    let parts: Vec<Value> = every_type()
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["type"] != "script" && p["type"] != "vpn" && p["type"] != "wifi")
        .cloned()
        .collect();
    rig.pass_with(
        &items(Value::Array(parts.clone())),
        &Live::with("password", "join-secret"),
    );
    rig.fake.s3.borrow_mut().computer.0 = "PC-7890".into();
    let device = r"Software\Microsoft\Windows NT\CurrentVersion\Windows";
    rig.fake
        .put(PAT, device, "Device", RegData::Sz("Front desk,winspool,Ne01:".into()));
    assert!(rig.fake.written.borrow().len() > 20, "the fake sees what is written");
    rig.fake.written.borrow_mut().clear();
    rig.ledger = Ledger::default();

    let o = rig.pass_with(&reporting(Value::Array(parts)), &Live::new());
    assert!(rig.fake.written.borrow().is_empty());
    for r in &o.reports {
        let kim_only = r.users.iter().any(|u| u.state == ItemState::WaitingSignIn);
        let want = if kim_only {
            ItemState::WaitingSignIn
        } else {
            ItemState::Applied
        };
        assert_eq!(r.state, want, "{r:?}");
        assert!(r.keys.iter().all(|k| k.state == ItemState::Applied), "{r:?}");
        assert!(r.users.iter().all(|u| u.state != ItemState::Differs), "{r:?}");
    }
    assert!(o.events.is_empty(), "{:?}", o.events);
}

#[test]
fn secrets_never_reach_a_detail() {
    let fake = machine();
    let acme = r"SOFTWARE\Acme";
    for (name, data) in [
        ("AdminPassword", RegData::Sz("hunter2".into())),
        ("Pin", RegData::Dword(4711)),
        ("Server", RegData::Sz("hunter2".into())),
        ("Port", RegData::Dword(80)),
    ] {
        fake.put("HKLM", acme, name, data);
    }
    fake.put(
        "HKLM",
        CHROME,
        "ProxySettings",
        RegData::Sz("http://pat:hunter2@proxy.example".into()),
    );
    fake.put("HKLM", CHROME, "PasswordManagerEnabled", RegData::Dword(1));
    let mut rig = Rig::new(fake);
    let list = reporting(json!([
        part(
            1,
            1,
            "registry",
            json!({ "hive": "machine", "values": [
            { "path": acme, "name": "AdminPassword", "type": "sz", "data": "new-secret" },
            { "path": acme, "name": "Pin", "type": "dword", "data": 1234 },
            { "path": acme, "name": "Server", "type": "sz", "data": "app01" },
            { "path": acme, "name": "Port", "type": "dword", "data": 8443 } ] })
        ),
        part(
            2,
            1,
            "browser",
            json!({ "browsers": ["chrome"], "policies": [
            { "name": "ProxySettings", "value": "https://sam:new-secret@proxy.example" },
            { "name": "PasswordManagerEnabled", "value": false } ] })
        ),
    ]));
    let o = rig.pass_with(&list, &Live::new());
    let all = format!(
        "{:?}{:?}{}",
        o.reports,
        o.events,
        serde_json::to_string(&rig.ledger).unwrap()
    );
    for secret in ["hunter2", "new-secret", "4711", "1234"] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    let details: Vec<&str> = report(&o, 1).keys.iter().map(|k| k.detail.as_str()).collect();
    assert!(
        details.contains(&"holds something else, would be \"app01\""),
        "{details:?}"
    );
    assert!(details.contains(&"is 80, would be 8443"), "{details:?}");
    assert_eq!(
        details
            .iter()
            .filter(|d| **d == "holds something else, would be set")
            .count(),
        2,
        "{details:?}"
    );
    assert_eq!(detail(&o, 2, "chrome:passwordmanagerenabled").1, "is 1, would be 0");
}

#[test]
fn from_apply_to_report_undoes_first_and_then_compares() {
    let hardening = |mode: &str| {
        let mut p = part(1, 1, "hardening", json!({ "llmnr_off": true, "lsa_protection": true }));
        p["mode"] = json!(mode);
        items(json!([p]))
    };
    let llmnr = (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast");
    let mut rig = Rig::new(machine());
    let o = rig.pass_with(&hardening("apply"), &Live::new());
    assert_eq!(
        (report(&o, 1).state, &report(&o, 1).mode),
        (ItemState::WaitingRestart, &None)
    );
    assert_eq!(rig.fake.get("HKLM", llmnr.0, llmnr.1), Some(RegData::Dword(0)));

    // LSA protection is undone at the next restart: until then the item is on its way out.
    let o = rig.pass_with(&hardening("report"), &Live::new());
    let r = report(&o, 1);
    assert_eq!(
        (r.state, r.mode.as_deref(), r.drift_corrections),
        (ItemState::WaitingRestart, Some("report"), 0)
    );
    assert!(o.events.is_empty(), "{:?}", o.events);
    assert_eq!(rig.fake.get("HKLM", llmnr.0, llmnr.1), None);
    assert_eq!(
        rig.ledger.items[&1].last_report.as_ref().unwrap().mode.as_deref(),
        Some("report")
    );
    *rig.fake.boot.borrow_mut() += 1;
    let o = rig.pass_with(&hardening("report"), &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::Differs);
    assert_eq!(actions(&o), ["removed", "differs"]);
    assert!(!rig.ledger.items.contains_key(&1) && rig.ledger.machine.is_empty());

    // Back to apply: an ordinary new item.
    let o = rig.pass_with(&hardening("apply"), &Live::new());
    assert_eq!(rig.fake.get("HKLM", llmnr.0, llmnr.1), Some(RegData::Dword(0)));
    assert_eq!(report(&o, 1).mode, None);
    assert!(rig.ledger.observed.is_empty());
}

#[test]
fn a_report_only_item_takes_no_key_from_one_that_applies() {
    let mut rig = Rig::new(machine());
    let mut strong = part(
        1,
        1,
        "registry",
        json!({ "hive": "machine", "values": [
        { "path": r"SOFTWARE\Acme", "name": "Port", "type": "dword", "data": 1 } ] }),
    );
    strong["mode"] = json!("report");
    let weak = part(
        2,
        1,
        "registry",
        json!({ "hive": "machine", "values": [
        { "path": r"SOFTWARE\Acme", "name": "Port", "type": "dword", "data": 2 } ] }),
    );
    let o = rig.pass_with(&items(json!([strong, weak])), &Live::new());
    assert_eq!(rig.fake.get("HKLM", r"SOFTWARE\Acme", "Port"), Some(RegData::Dword(2)));
    assert_eq!(report(&o, 2).state, ItemState::Applied);
    assert_eq!(report(&o, 1).detail, "is 2, would be 1");
}

#[test]
fn one_event_when_the_differing_keys_change() {
    let mut fake = machine();
    fake.user(PAT, r"PC1\pat", true);
    let mut rig = Rig::new(fake);
    let list = reporting(json!([
        part(
            1,
            1,
            "hardening",
            json!({ "llmnr_off": true, "ps_module_logging": true })
        ),
        taskbar_item(
            2,
            json!({ "start_alignment": { "value": "left" }, "widgets": { "value": false, "mode": "once" } })
        ),
    ]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(actions(&o), ["differs", "differs"]);
    assert_eq!(o.events[0].data["detail"], "2 of 2 settings differ");
    assert_eq!(o.events[0].severity, kajigger_common::protocol::Severity::Info);

    // One of them is set by hand.
    rig.fake.put(
        "HKLM",
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
        RegData::Dword(0),
    );
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(actions(&o), ["differs"]);
    assert_eq!(report(&o, 1).state, ItemState::Differs);

    // A user who signs out and in again is no news; `once` values are compared like the others.
    rig.fake.loaded.borrow_mut().clear();
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 2).state, ItemState::WaitingSignIn);
    assert!(o.events.is_empty());
    rig.fake.loaded.borrow_mut().insert(PAT.into());
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 2).state, ItemState::Differs);
    assert!(o.events.is_empty(), "{:?}", o.events);
    rig.fake.put(PAT, ADV, "TaskbarAl", RegData::Dword(0));
    rig.fake.put(PAT, ADV, "TaskbarDa", RegData::Dword(0));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 2).state, ItemState::Applied, "{:?}", report(&o, 2));
    assert!(o.events.is_empty());
}

#[test]
fn a_check_is_reported_and_its_fix_never_runs() {
    let mut rig = Rig::new(machine());
    let list = reporting(json!([part(
        13,
        1,
        "script",
        json!({ "run_as": "system", "language": "powershell",
        "detect": "exit 1", "fix": "exit 0" })
    )]));
    let o = rig.pass_with(&list, &Live::new());
    assert!(o.reports.is_empty(), "not reported before its first run");
    assert_eq!(o.scripts_due[0].settings.fix, None);
    let result = |report: bool, state: ItemState, at: i64| engine::ScriptResult {
        item_id: 13,
        revision: 1,
        scope: String::new(),
        account: "SYSTEM".into(),
        session: 0,
        state,
        detail: "not compliant".into(),
        fixed: false,
        at,
        report,
    };
    // A run that was started while the part still applied its fix does not count.
    rig.script_results.push(result(false, ItemState::Applied, rig.now));
    let o = rig.pass_with(&list, &Live::new());
    assert!(o.reports.is_empty() && o.scripts_due.len() == 1);
    rig.script_results.push(result(true, ItemState::Differs, rig.now));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(
        (report(&o, 13).state, report(&o, 13).detail.as_str()),
        (ItemState::Differs, "not compliant")
    );
    assert_eq!(actions(&o), ["differs"]);
    assert!(o.scripts_due.is_empty() && rig.ledger.scripts.is_empty());
    rig.now += 3600;
    let o = rig.pass_with(&list, &Live::new());
    assert!(o.scripts_due.len() == 1 && o.events.is_empty());
}

#[test]
fn an_item_that_cannot_be_read_or_run_is_reported_as_such() {
    let mut rig = Rig::new(machine());
    let mut odd = part(1, 1, "hologram", json!({ "x": 1 }));
    odd["mode"] = json!("report");
    let list = items(json!([odd]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(
        (report(&o, 1).state, report(&o, 1).mode.as_deref()),
        (ItemState::Failed, Some("report"))
    );
    assert!(o.events.is_empty(), "{:?}", o.events);
    // Safe mode, or a ledger that cannot be read.
    let skipped = engine::skipped_reports(&list, Some(&rig.ledger), "not now");
    assert_eq!(
        (skipped[0].state, skipped[0].mode.as_deref()),
        (ItemState::Failed, Some("report"))
    );
}

#[test]
fn a_report_keeps_the_worst_of_more_keys_than_it_can_list() {
    let mut rig = Rig::new(machine());
    let values: Vec<Value> = (0..500)
        .map(|n| json!({ "path": r"SOFTWARE\Acme", "name": format!("V{n:03}"), "type": "dword", "data": 1 }))
        .collect();
    for n in 0..500 {
        rig.fake.put(
            "HKLM",
            r"SOFTWARE\Acme",
            &format!("V{n:03}"),
            RegData::Dword(u32::from(n != 450)),
        );
    }
    let p = part(1, 1, "registry", json!({ "hive": "machine", "values": values }));
    let o = rig.pass_with(&reporting(json!([p.clone()])), &Live::new());
    let r = report(&o, 1);
    assert_eq!(
        (r.state, r.detail.as_str(), r.keys.len()),
        (ItemState::Differs, "is 0, would be 1", 200)
    );
    assert_eq!(r.keys[0].state, ItemState::Differs);

    // The same for an item that applies.
    rig.fake.refused.insert("V450".into());
    let o = rig.pass_with(&items(json!([p])), &Live::new());
    let r = report(&o, 1);
    assert_eq!(
        (r.state, r.keys.len(), r.keys[0].state),
        (ItemState::Failed, 200, ItemState::Failed)
    );
}

#[test]
fn a_report_only_wallpaper_fetches_no_image() {
    let image = json!({ "file_id": 22, "version_id": 58, "name": "a.png", "sha256": "ab".repeat(32), "size": 100 });
    let mut p = part(1, 1, "wallpaper", json!({ "lock_screen": { "file": image } }));
    p["configuration_id"] = json!(50);
    let images = |p: &Value| {
        let policy = serde_json::from_value(json!({ "configurations": { "items": [p] } })).expect("policy");
        crate::library::config_images(&policy).len()
    };
    assert_eq!(images(&p), 1);
    p["mode"] = json!("report");
    assert_eq!(images(&p), 0);
}

#[test]
fn the_firewall_of_an_isolated_device_is_not_judged() {
    let gate = std::sync::Arc::new(super::firewall_profiles::Gate(true.into()));
    let mut rig = Rig::new(untouched());
    rig.isolation = engine::IsolationGate(Some(gate.clone()));
    let list = reporting(json!([part(
        1,
        1,
        "firewall_profiles",
        json!({ "profiles": ["public"] })
    )]));
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).state, ItemState::WaitingNetwork);
    assert!(o.events.is_empty());
    gate.0.store(false, std::sync::atomic::Ordering::SeqCst);
    let o = rig.pass_with(&list, &Live::new());
    assert_eq!(report(&o, 1).detail, "the firewall is off, would be on");
    assert_eq!(actions(&o), ["differs"]);
}

#[test]
fn a_rule_that_blocks_dhcp_is_reported_as_refused() {
    let mut rig = Rig::new(untouched());
    let list = reporting(json!([part(
        1,
        1,
        "firewall_rules",
        json!({ "rules": [
            { "name": "Services", "direction": "out", "action": "block", "protocol": "udp" },
            { "name": "Time", "direction": "out", "action": "block", "protocol": "udp", "remote_ports": ["123"] } ] })
    )]));
    let o = rig.pass_with(&list, &Live::new());
    let k = key(&o, 1, "firewall:1:services");
    assert_eq!(k.state, ItemState::Failed);
    assert!(k.detail.contains("would block DHCP"), "{}", k.detail);
    assert_eq!(key(&o, 1, "firewall:1:time").detail, "the rule would be added");
}
