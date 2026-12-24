//! Stage 2 types (16.5 to 16.17) against the fake machine.

use super::*;
use crate::configs::desires::FileState;
use crate::configs::engine::ScriptResult;

const SYS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const W32: &str = r"SYSTEM\CurrentControlSet\Services\W32Time";
const TZ_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones";

fn part(id: i64, revision: i64, type_name: &str, scope: &str, settings: Value) -> Value {
    json!({ "id": id, "revision": revision, "type": type_name, "name": format!("Bundle: {type_name}"),
            "scope": scope, "settings": settings })
}

fn key_state(o: &Outcome, id: i64, key: &str) -> Option<ItemState> {
    report(o, id).keys.iter().find(|k| k.key == key).map(|k| k.state)
}

fn none() -> Server {
    Server {
        password: Err(SecretError::Refused("no secrets in stage 2".into())),
        asked: RefCell::new(Vec::new()),
    }
}

// ----------------------------------------------------------------------------------------------------- registry

#[test]
fn registry_values_of_every_type_are_set_checked_and_undone() {
    let fake = Fake::new();
    fake.put("HKLM", r"SOFTWARE\Acme", "Old", RegData::Sz("before".into()));
    fake.put("HKLM", r"SOFTWARE\Acme", "Server", RegData::Sz("was".into()));
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        1,
        1,
        "registry",
        "machine",
        json!({ "hive": "machine", "values": [
        { "path": r"SOFTWARE\Acme", "name": "Server", "type": "sz", "data": "app01" },
        { "path": r"SOFTWARE\Acme", "name": "Port", "type": "dword", "data": 8443 },
        { "path": r"SOFTWARE\Acme", "name": "Big", "type": "qword", "data": "4294967296" },
        { "path": r"SOFTWARE\Acme", "name": "Home", "type": "expand_sz", "data": "%ProgramData%\\Acme" },
        { "path": r"SOFTWARE\Acme", "name": "List", "type": "multi_sz", "data": ["a", "b"] },
        { "path": r"SOFTWARE\Acme", "name": "Blob", "type": "binary", "data": "0aff" },
        { "path": r"SOFTWARE\Acme", "name": "Old", "action": "delete" } ] })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 1).state, ItemState::Applied, "{:?}", report(&o, 1));
    let get = |rig: &Rig, n: &str| rig.fake.get("HKLM", r"SOFTWARE\Acme", n);
    assert_eq!(get(&rig, "Server"), Some(RegData::Sz("app01".into())));
    assert_eq!(get(&rig, "Port"), Some(RegData::Dword(8443)));
    assert_eq!(
        get(&rig, "Big"),
        Some(RegData::Raw {
            ty: 11,
            hex: "0000000001000000".into()
        })
    );
    assert_eq!(
        get(&rig, "List"),
        Some(RegData::Raw {
            ty: 7,
            hex: "61000000620000000000".into()
        })
    );
    assert_eq!(
        get(&rig, "Blob"),
        Some(RegData::Raw {
            ty: 3,
            hex: "0aff".into()
        })
    );
    assert_eq!(get(&rig, "Old"), None);

    // Drift on one value is corrected and counted.
    rig.fake.put("HKLM", r"SOFTWARE\Acme", "Port", RegData::Dword(80));
    let o = rig.pass(&list, &none());
    assert_eq!(actions(&o), vec!["drift_corrected"]);
    assert_eq!(get(&rig, "Port"), Some(RegData::Dword(8443)));

    // Removed: what was there comes back, what was not goes.
    let o = rig.pass(&[], &none());
    assert_eq!(actions(&o), vec!["removed"]);
    assert_eq!(get(&rig, "Server"), Some(RegData::Sz("was".into())));
    assert_eq!(get(&rig, "Old"), Some(RegData::Sz("before".into())));
    assert_eq!(
        (get(&rig, "Port"), get(&rig, "Big"), get(&rig, "Blob")),
        (None, None, None)
    );
}

#[test]
fn the_agent_refuses_never_written_places_whatever_the_server_sends() {
    let mut rig = Rig::new(Fake::new());
    for (path, name) in [
        (r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent", "Start"),
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"),
        (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "C:\\"),
        (r"SOFTWARE\Policies\Google\Chrome", "HomepageLocation"),
    ] {
        let list = items(json!([part(
            1,
            1,
            "registry",
            "machine",
            json!({ "hive": "machine", "values": [
            { "path": path, "name": name, "type": "dword", "data": 1 } ] })
        )]));
        let o = rig.pass(&list, &none());
        assert_eq!(report(&o, 1).state, ItemState::Failed, "{path}");
        assert!(rig.fake.get("HKLM", path, name).is_none(), "{path}");
    }
    assert_eq!(*rig.fake.writes.borrow(), 0);
}

#[test]
fn user_registry_values_follow_their_mode() {
    let mut fake = Fake::new();
    fake.user(PAT, "ACME\\pat", true);
    fake.user(SAM, "ACME\\sam", false);
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        2,
        1,
        "registry",
        "user",
        json!({ "hive": "user", "values": [
        { "path": r"Software\Acme", "name": "Theme", "type": "sz", "data": "dark", "mode": "once" },
        { "path": r"Software\Acme", "name": "Server", "type": "sz", "data": "app01", "mode": "enforce" } ] })
    )]));
    let o = rig.pass(&list, &none());
    let r = report(&o, 2);
    assert_eq!(r.users.iter().find(|u| u.sid == PAT).unwrap().state, ItemState::Applied);
    assert_eq!(
        r.users.iter().find(|u| u.sid == SAM).unwrap().state,
        ItemState::WaitingSignIn
    );
    // Only the `once` value goes into the default profile.
    assert_eq!(
        rig.fake.get(DEFAULT_MOUNT, r"Software\Acme", "Theme"),
        Some(RegData::Sz("dark".into()))
    );
    assert_eq!(rig.fake.get(DEFAULT_MOUNT, r"Software\Acme", "Server"), None);
    // The user changes both: `once` stays theirs, `enforce` is set again.
    rig.fake
        .put(PAT, r"Software\Acme", "Theme", RegData::Sz("light".into()));
    rig.fake.put(PAT, r"Software\Acme", "Server", RegData::Sz("x".into()));
    rig.pass(&list, &none());
    assert_eq!(
        rig.fake.get(PAT, r"Software\Acme", "Theme"),
        Some(RegData::Sz("light".into()))
    );
    assert_eq!(
        rig.fake.get(PAT, r"Software\Acme", "Server"),
        Some(RegData::Sz("app01".into()))
    );
}

// --------------------------------------------------------------------------------------------------------- time

#[test]
fn time_zone_is_a_goal_and_time_servers_are_set_checked_and_restored() {
    let fake = Fake::new();
    fake.put(
        "HKLM",
        &format!(r"{TZ_KEY}\W. Europe Standard Time"),
        "Std",
        RegData::Sz("x".into()),
    );
    fake.set_place(Place::TimeZone, json!("Pacific Standard Time"));
    fake.put(
        "HKLM",
        &format!(r"{W32}\Parameters"),
        "NtpServer",
        RegData::Sz("time.windows.com,0x9".into()),
    );
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        3,
        1,
        "time",
        "machine",
        json!({ "time_zone": "W. Europe Standard Time",
        "ntp": { "servers": ["ntp.example.com", "10.0.0.1"], "interval_minutes": 30 } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 3).state, ItemState::Applied, "{:?}", report(&o, 3));
    assert_eq!(rig.fake.place(&Place::TimeZone), Some(json!("W. Europe Standard Time")));
    assert_eq!(
        rig.fake.get("HKLM", &format!(r"{W32}\Parameters"), "NtpServer"),
        Some(RegData::Sz("ntp.example.com,0x9 10.0.0.1,0x9".into()))
    );
    assert_eq!(rig.fake.get("HKLM", W32, "Start"), Some(RegData::Dword(2)));
    assert_eq!(
        rig.fake
            .get("HKLM", r"SYSTEM\CurrentControlSet\Services\tzautoupdate", "Start"),
        Some(RegData::Dword(4))
    );
    assert_eq!(*rig.fake.resyncs.borrow(), 1);

    // The zone is a goal: changed by hand, it is not set again within the revision.
    rig.fake.set_place(Place::TimeZone, json!("UTC"));
    rig.pass(&list, &none());
    assert_eq!(rig.fake.place(&Place::TimeZone), Some(json!("UTC")));
    assert_eq!(*rig.fake.resyncs.borrow(), 1, "unchanged servers are not applied again");

    // The clock is compared once a day.
    rig.fake.sntp = Ok(-95.0);
    rig.now += 24 * 3600;
    let o = rig.pass(&list, &none());
    assert!(
        report(&o, 3)
            .warnings
            .iter()
            .any(|w| w.contains("95 seconds ahead of ntp.example.com")),
        "{:?}",
        report(&o, 3)
    );

    // Removed: the servers come back; the zone stays.
    rig.pass(&[], &none());
    assert_eq!(
        rig.fake.get("HKLM", &format!(r"{W32}\Parameters"), "NtpServer"),
        Some(RegData::Sz("time.windows.com,0x9".into()))
    );
    assert_eq!(rig.fake.place(&Place::TimeZone), Some(json!("UTC")));
    assert_eq!(
        rig.fake
            .get("HKLM", r"SYSTEM\CurrentControlSet\Services\tzautoupdate", "Start"),
        Some(RegData::Dword(4)),
        "part of the goal"
    );
}

#[test]
fn time_follows_the_domain_and_knows_its_zones() {
    let mut fake = Fake::new();
    fake.ad = true;
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        3,
        1,
        "time",
        "machine",
        json!({ "time_zone": "Nowhere Standard Time",
        "ntp": { "servers": ["ntp.example.com"] } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 3, "time:ntp"), Some(ItemState::NotApplicable));
    assert_eq!(key_state(&o, 3, "time:time_zone"), Some(ItemState::Failed));
    assert!(report(&o, 3).detail.contains("does not know the time zone"));
    assert!(rig
        .fake
        .get("HKLM", &format!(r"{W32}\Parameters"), "NtpServer")
        .is_none());
}

// -------------------------------------------------------------------------------------------- power and lock

#[test]
fn power_settings_apply_where_the_hardware_has_them() {
    let mut fake = Fake::new();
    fake.caps.battery = false;
    let sleep = |ac| Place::PowerValue {
        scheme: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
        subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20".into(),
        setting: "29f6c1db-86da-48c5-9fdb-f2b67b1f44da".into(),
        ac,
    };
    fake.set_place(sleep(true), json!(1800));
    fake.set_place(Place::PowerPlan, json!("381b4222-f694-41f0-9685-ff5bb260df2e"));
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        4,
        1,
        "power",
        "machine",
        json!({ "plan": "high_performance",
        "ac": { "sleep_minutes": 0 }, "dc": { "sleep_minutes": 15 } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 4, "power:plan"), Some(ItemState::NotApplicable));
    assert_eq!(
        key_state(&o, 4, "power:dc.sleep_minutes"),
        Some(ItemState::NotApplicable)
    );
    assert_eq!(key_state(&o, 4, "power:ac.sleep_minutes"), Some(ItemState::Applied));
    assert_eq!(rig.fake.place(&sleep(true)), Some(json!(0)));
    rig.pass(&[], &none());
    assert_eq!(rig.fake.place(&sleep(true)), Some(json!(1800)), "put back");
}

#[test]
fn the_inactivity_lock_waits_for_a_restart() {
    let mut rig = Rig::new(Fake::new());
    let list = items(json!([part(
        5,
        1,
        "screen_lock",
        "machine",
        json!({ "inactivity_lock_minutes": 10,
        "banner": { "title": "Acme", "text": "Authorized use only.\nActivity is logged." },
        "require_ctrl_alt_del": true })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 5).state, ItemState::WaitingRestart);
    assert_eq!(key_state(&o, 5, "screen_lock:banner"), Some(ItemState::Applied));
    assert_eq!(
        rig.fake.get("HKLM", SYS, "InactivityTimeoutSecs"),
        Some(RegData::Dword(600))
    );
    assert_eq!(rig.fake.get("HKLM", SYS, "DisableCAD"), Some(RegData::Dword(0)));
    assert_eq!(
        rig.fake.get("HKLM", SYS, "LegalNoticeText"),
        Some(RegData::Sz("Authorized use only.\r\nActivity is logged.".into()))
    );
    *rig.fake.boot.borrow_mut() += 1;
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 5).state, ItemState::Applied);
}

// ---------------------------------------------------------------------------------------------------- wallpaper

#[test]
fn wallpaper_waits_for_its_image_then_reaches_users_and_the_lock_screen() {
    let mut fake = Fake::new();
    fake.user(PAT, "ACME\\pat", true);
    fake.edition = "Enterprise".into();
    let mut rig = Rig::new(fake);
    let file = |id: i64, v: i64| json!({ "file_id": id, "version_id": v, "name": "acme.jpg", "sha256": "ab".repeat(32), "size": 100 });
    let list = items(json!([part(
        6,
        1,
        "wallpaper",
        "user",
        json!({ "desktop": { "file": file(21, 57), "style": "fit",
        "mode": "enforce" }, "lock_screen": { "file": file(22, 58) } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 6).state, ItemState::WaitingDownload, "{:?}", report(&o, 6));
    assert!(rig.fake.get(PAT, r"Control Panel\Desktop", "Wallpaper").is_none());

    rig.files
        .insert(57, FileState::Present(r"C:\IT\Library\.configurations\57.jpg".into()));
    rig.files
        .insert(58, FileState::Present(r"C:\IT\Library\.configurations\58.jpg".into()));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 6).state, ItemState::Applied, "{:?}", report(&o, 6));
    assert_eq!(
        rig.fake.get(PAT, r"Control Panel\Desktop", "Wallpaper"),
        Some(RegData::Sz(r"C:\IT\Library\.configurations\57.jpg".into()))
    );
    assert_eq!(
        rig.fake.get(PAT, r"Control Panel\Desktop", "WallpaperStyle"),
        Some(RegData::Sz("6".into()))
    );
    assert!(o.wallpaper_sids.contains(PAT) && o.notify_sids.contains(PAT));
    let csp = r"SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP";
    assert_eq!(
        rig.fake.get("HKLM", csp, "LockScreenImageStatus"),
        Some(RegData::Dword(1))
    );

    // A download that fails holds what is in place.
    rig.files.insert(58, FileState::Failed("the download failed".into()));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 6, "wallpaper:lock_screen"), Some(ItemState::Failed));
    assert_eq!(
        rig.fake.get("HKLM", csp, "LockScreenImageStatus"),
        Some(RegData::Dword(1))
    );
}

#[test]
fn the_lock_screen_does_not_apply_on_home() {
    let mut fake = Fake::new();
    fake.edition = "Core".into();
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        6,
        1,
        "wallpaper",
        "machine",
        json!({ "lock_screen": { "file":
        { "file_id": 22, "version_id": 58, "name": "a.png", "sha256": "ab".repeat(32), "size": 100 } } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 6).state, ItemState::NotApplicable);
}

// ----------------------------------------------------------------------------------------------- local accounts

#[test]
fn the_administrator_is_renamed_once_and_never_left_the_only_way_in() {
    let mut fake = Fake::new();
    fake.set_place(Place::AccountName { rid: 500 }, json!("Administrator"));
    fake.set_place(Place::AccountDisabled { rid: 500 }, json!(false));
    fake.set_place(Place::AccountName { rid: 501 }, json!("Guest"));
    fake.set_place(Place::AccountDisabled { rid: 501 }, json!(false));
    fake.other_admins = 0;
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        7,
        1,
        "local_accounts",
        "machine",
        json!({
        "administrator": { "rename_to": "acme-admin", "disabled": true }, "guest": { "disabled": true } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(
        rig.fake.place(&Place::AccountName { rid: 500 }),
        Some(json!("acme-admin"))
    );
    assert_eq!(
        key_state(&o, 7, "accounts:administrator.disabled"),
        Some(ItemState::Failed)
    );
    assert!(
        report(&o, 7).detail.contains("only enabled administrator"),
        "{:?}",
        report(&o, 7)
    );
    assert_eq!(rig.fake.place(&Place::AccountDisabled { rid: 500 }), Some(json!(false)));
    assert_eq!(rig.fake.place(&Place::AccountDisabled { rid: 501 }), Some(json!(true)));

    // Renamed back by hand: left alone in this revision, renamed again in the next.
    rig.fake
        .set_place(Place::AccountName { rid: 500 }, json!("Administrator"));
    rig.pass(&list, &none());
    assert_eq!(
        rig.fake.place(&Place::AccountName { rid: 500 }),
        Some(json!("Administrator"))
    );
    let next = items(json!([part(
        7,
        2,
        "local_accounts",
        "machine",
        json!({
        "administrator": { "rename_to": "acme-admin" } })
    )]));
    rig.pass(&next, &none());
    assert_eq!(
        rig.fake.place(&Place::AccountName { rid: 500 }),
        Some(json!("acme-admin"))
    );

    // Removed: Guest is enabled again; the name stays.
    rig.pass(&[], &none());
    assert_eq!(rig.fake.place(&Place::AccountDisabled { rid: 501 }), Some(json!(false)));
    assert_eq!(
        rig.fake.place(&Place::AccountName { rid: 500 }),
        Some(json!("acme-admin"))
    );
}

#[test]
fn a_taken_name_is_not_used_and_domain_controllers_are_left_alone() {
    let mut fake = Fake::new();
    fake.set_place(Place::AccountName { rid: 500 }, json!("Administrator"));
    fake.taken.insert("acme-admin".into());
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        7,
        1,
        "local_accounts",
        "machine",
        json!({
        "administrator": { "rename_to": "acme-admin" } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 7).state, ItemState::Failed);
    assert_eq!(
        rig.fake.place(&Place::AccountName { rid: 500 }),
        Some(json!("Administrator"))
    );
    rig.fake.dc = true;
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 7).state, ItemState::NotApplicable);
}

// ---------------------------------------------------------------------------------------------------- explorer

#[test]
fn explorer_values_reach_the_user_and_the_classes_hive() {
    let mut fake = Fake::new();
    fake.user(PAT, "ACME\\pat", true);
    fake.loaded.borrow_mut().insert(format!("{PAT}_Classes"));
    // Gallery and Home exist on this Windows 11.
    fake.put(
        "HKLM",
        r"SOFTWARE\Classes\CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}",
        "",
        RegData::Sz("Gallery".into()),
    );
    // The user's OneDrive.
    fake.put(
        &format!("{PAT}_Classes"),
        r"CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}",
        "System.IsPinnedToNameSpaceTree",
        RegData::Dword(1),
    );
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        8,
        1,
        "explorer",
        "user",
        json!({ "values": {
        "file_extensions": { "value": true, "mode": "enforce" },
        "classic_context_menu": { "value": true },
        "nav_gallery": { "value": false },
        "nav_onedrive": { "value": false },
        "launch_to": { "value": "this_pc" } } })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 8).state, ItemState::Applied, "{:?}", report(&o, 8));
    let classes = format!("{PAT}_Classes");
    let menu = format!(r"CLSID\{}\InprocServer32", kajigger_common::configs::CLASSIC_MENU_CLSID);
    assert_eq!(rig.fake.get(&classes, &menu, ""), Some(RegData::Sz(String::new())));
    assert_eq!(
        rig.fake.get(
            &classes,
            r"CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}",
            "System.IsPinnedToNameSpaceTree"
        ),
        Some(RegData::Dword(0))
    );
    assert_eq!(
        rig.fake.get(
            &classes,
            r"CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}",
            "System.IsPinnedToNameSpaceTree"
        ),
        Some(RegData::Dword(0))
    );
    assert_eq!(rig.fake.get(PAT, ADV, "HideFileExt"), Some(RegData::Dword(0)));
    assert_eq!(rig.fake.get(PAT, ADV, "LaunchTo"), Some(RegData::Dword(1)));
    // Nothing for the default profile goes into a classes hive.
    assert!(!rig.fake.key_exists(&format!("{DEFAULT_MOUNT}_Classes"), &menu));

    // Removed: the classic menu key is deleted again, and the nav entries come back.
    rig.pass(&[], &none());
    assert!(rig.fake.get(&classes, &menu, "").is_none());
    assert!(!rig.fake.key_exists(&classes, &menu));
    assert_eq!(
        rig.fake.get(
            &classes,
            r"CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}",
            "System.IsPinnedToNameSpaceTree"
        ),
        Some(RegData::Dword(1))
    );
}

#[test]
fn windows_11_explorer_settings_do_not_apply_on_windows_10() {
    let mut fake = Fake::new();
    fake.build = 19045;
    fake.user(PAT, "ACME\\pat", true);
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        8,
        1,
        "explorer",
        "user",
        json!({ "values": {
        "classic_context_menu": { "value": true }, "launch_to": { "value": "downloads" } } })
    )]));
    let o = rig.pass(&list, &none());
    let r = report(&o, 8);
    assert_eq!(r.users[0].state, ItemState::NotApplicable, "{r:?}");
    assert!(rig.fake.get(PAT, ADV, "LaunchTo").is_none());
}

// ------------------------------------------------------------------------------- hardening and restrictions

#[test]
fn hardening_switches_write_their_places() {
    let mut fake = Fake::new();
    fake.build = 22000;
    let netbt = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
    fake.put(
        "HKLM",
        &format!(r"{netbt}\Tcpip_{{A}}"),
        "NetbiosOptions",
        RegData::Dword(0),
    );
    fake.put(
        "HKLM",
        &format!(r"{netbt}\Tcpip_{{B}}"),
        "NetbiosOptions",
        RegData::Dword(0),
    );
    fake.set_place(
        Place::Feature {
            name: "SMB1Protocol".into(),
        },
        json!("enabled"),
    );
    fake.restart_places.insert(Place::Feature {
        name: "SMB1Protocol".into(),
    });
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        9,
        1,
        "hardening",
        "machine",
        json!({ "smb1_off": true, "netbios_off": true,
        "lsa_protection": true, "ps_module_logging": true, "llmnr_off": true })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(
        key_state(&o, 9, "feature:smb1protocol"),
        Some(ItemState::WaitingRestart)
    );
    assert_eq!(
        key_state(&o, 9, "hardening:lsa_protection"),
        Some(ItemState::NotApplicable)
    );
    for iface in ["Tcpip_{A}", "Tcpip_{B}"] {
        assert_eq!(
            rig.fake.get("HKLM", &format!(r"{netbt}\{iface}"), "NetbiosOptions"),
            Some(RegData::Dword(2))
        );
    }
    assert_eq!(
        rig.fake.get(
            "HKLM",
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames",
            "*"
        ),
        Some(RegData::Sz("*".into()))
    );
    assert_eq!(
        rig.fake.get(
            "HKLM",
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast"
        ),
        Some(RegData::Dword(0))
    );
}

#[test]
fn undoing_lsa_protection_waits_for_the_restart() {
    let mut fake = Fake::new();
    fake.build = 22631;
    let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
    fake.put("HKLM", lsa, "RunAsPPL", RegData::Dword(0));
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        9,
        1,
        "hardening",
        "machine",
        json!({ "lsa_protection": true })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 9).state, ItemState::WaitingRestart);
    *rig.fake.boot.borrow_mut() += 1;
    assert_eq!(report(&rig.pass(&list, &none()), 9).state, ItemState::Applied);

    // Removed: the value goes back at once, and the item waits for the restart that makes Windows take it.
    let o = rig.pass(&[], &none());
    assert_eq!(rig.fake.get("HKLM", lsa, "RunAsPPL"), Some(RegData::Dword(0)));
    assert_eq!(
        (report(&o, 9).state, report(&o, 9).detail.as_str()),
        (ItemState::WaitingRestart, "Windows undoes this at the next restart")
    );
    assert!(actions(&o).is_empty());
    let o = rig.pass(&[], &none());
    assert_eq!(report(&o, 9).state, ItemState::WaitingRestart, "still the same boot");
    *rig.fake.boot.borrow_mut() += 1;
    let o = rig.pass(&[], &none());
    assert_eq!(actions(&o), vec!["removed"]);
    assert!(o.reports.is_empty() && rig.ledger.machine.is_empty());

    // Taken out of a part that stays: the key waits, the part reports it.
    let both = items(json!([part(
        9,
        2,
        "hardening",
        "machine",
        json!({ "lsa_protection": true, "llmnr_off": true })
    )]));
    rig.pass(&both, &none());
    *rig.fake.boot.borrow_mut() += 1;
    let less = items(json!([part(
        9,
        3,
        "hardening",
        "machine",
        json!({ "llmnr_off": true })
    )]));
    let o = rig.pass(&less, &none());
    assert_eq!(
        key_state(&o, 9, "hardening:lsa_protection"),
        Some(ItemState::WaitingRestart)
    );
    assert_eq!(report(&o, 9).state, ItemState::WaitingRestart);
}

#[test]
fn netbios_undo_skips_adapters_that_are_gone() {
    let fake = Fake::new();
    let netbt = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
    fake.put(
        "HKLM",
        &format!(r"{netbt}\Tcpip_{{A}}"),
        "NetbiosOptions",
        RegData::Dword(0),
    );
    fake.put(
        "HKLM",
        &format!(r"{netbt}\Tcpip_{{B}}"),
        "NetbiosOptions",
        RegData::Dword(0),
    );
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        9,
        1,
        "hardening",
        "machine",
        json!({ "netbios_off": true })
    )]));
    rig.pass(&list, &none());
    assert_eq!(rig.ledger.machine.len(), 2);

    // Adapter B is removed (a dock unplugged for good): its record goes, nothing is written for it.
    let b = format!(r"{netbt}\Tcpip_{{B}}");
    rig.fake
        .reg
        .borrow_mut()
        .remove(&("HKLM".to_string(), b.to_lowercase()));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 9).state, ItemState::Applied);
    assert_eq!(rig.ledger.machine.len(), 1);
    assert!(!rig.fake.key_exists("HKLM", &b));

    // Removed while B is still gone: A goes back, B stays gone.
    rig.pass(&[], &none());
    assert_eq!(
        rig.fake.get("HKLM", &format!(r"{netbt}\Tcpip_{{A}}"), "NetbiosOptions"),
        Some(RegData::Dword(0))
    );
    assert!(!rig.fake.key_exists("HKLM", &b));
    assert!(rig.ledger.machine.is_empty());
}

#[test]
fn restrictions_check_who_would_be_locked_out() {
    let mut fake = Fake::new();
    fake.msa = vec!["pat".into()];
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        10,
        1,
        "restrictions",
        "machine",
        json!({ "microsoft_accounts": "blocked",
        "consumer_features": "off", "camera": "blocked", "removable_storage": "read_only" })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(
        key_state(&o, 10, "restrictions:microsoft_accounts"),
        Some(ItemState::Failed)
    );
    assert!(rig.fake.get("HKLM", SYS, "NoConnectedUser").is_none());
    assert_eq!(
        key_state(&o, 10, "restrictions:consumer_features"),
        Some(ItemState::NotApplicable)
    );
    assert_eq!(key_state(&o, 10, "restrictions:camera"), Some(ItemState::Applied));
    assert_eq!(
        rig.fake
            .get("HKLM", r"SOFTWARE\Policies\Microsoft\Camera", "AllowCamera"),
        Some(RegData::Dword(0))
    );
    rig.fake.msa.clear();
    let o = rig.pass(&list, &none());
    assert_eq!(
        key_state(&o, 10, "restrictions:microsoft_accounts"),
        Some(ItemState::Applied)
    );
    assert_eq!(rig.fake.get("HKLM", SYS, "NoConnectedUser"), Some(RegData::Dword(3)));
}

// --------------------------------------------------------------------------------- password, features, services

#[test]
fn password_policy_applies_off_the_domain_and_is_restored() {
    let fake = Fake::new();
    for (f, v) in [("min_length", 0), ("complexity", 0), ("lockout_threshold", 0)] {
        fake.set_place(Place::PasswordPolicy { field: f.into() }, json!(v));
    }
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        11,
        1,
        "password_policy",
        "machine",
        json!({ "min_length": 12,
        "complexity": true, "lockout_threshold": 10 })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 11).state, ItemState::Applied, "{:?}", report(&o, 11));
    assert_eq!(
        rig.fake.place(&Place::PasswordPolicy {
            field: "min_length".into()
        }),
        Some(json!(12))
    );
    assert_eq!(
        rig.fake.place(&Place::PasswordPolicy {
            field: "complexity".into()
        }),
        Some(json!(1))
    );
    rig.pass(&[], &none());
    assert_eq!(
        rig.fake.place(&Place::PasswordPolicy {
            field: "min_length".into()
        }),
        Some(json!(0))
    );
    assert_eq!(
        rig.fake.place(&Place::PasswordPolicy {
            field: "complexity".into()
        }),
        Some(json!(0))
    );

    rig.fake.ad = true;
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 11).state, ItemState::NotApplicable);
}

#[test]
fn features_and_services_apply_and_undo_never_stops_a_service() {
    let fake = Fake::new();
    fake.set_place(
        Place::Feature {
            name: "TelnetClient".into(),
        },
        json!("enabled"),
    );
    fake.set_place(
        Place::Service { name: "Spooler".into() },
        json!({ "startup": "automatic", "running": true }),
    );
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        12,
        1,
        "features_services",
        "machine",
        json!({
        "features": [{ "name": "TelnetClient", "state": "disabled" }, { "name": "NoSuchFeature", "state": "enabled" }],
        "services": [{ "name": "Spooler", "startup": "disabled", "status": "stopped" },
                     { "name": "Missing", "startup": "manual" }] })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 12, "feature:telnetclient"), Some(ItemState::Applied));
    assert_eq!(
        key_state(&o, 12, "feature:nosuchfeature"),
        Some(ItemState::NotApplicable)
    );
    assert_eq!(key_state(&o, 12, "service:missing"), Some(ItemState::NotApplicable));
    assert_eq!(
        rig.fake.place(&Place::Service { name: "Spooler".into() }),
        Some(json!({ "startup": "disabled", "running": false }))
    );
    assert_eq!(
        rig.fake.service_calls.borrow().as_slice(),
        &[("Spooler".to_string(), false)]
    );

    // Features are read once a day.
    let writes = *rig.fake.writes.borrow();
    rig.fake.set_place(
        Place::Feature {
            name: "TelnetClient".into(),
        },
        json!("enabled"),
    );
    rig.pass(&list, &none());
    assert_eq!(*rig.fake.writes.borrow(), writes);
    rig.now += 24 * 3600;
    rig.pass(&list, &none());
    assert_eq!(
        rig.fake.place(&Place::Feature {
            name: "TelnetClient".into()
        }),
        Some(json!("disabled"))
    );

    // Removed: the start type comes back and the service is started again (it ran before).
    rig.pass(&[], &none());
    assert_eq!(
        rig.fake.place(&Place::Service { name: "Spooler".into() }),
        Some(json!({ "startup": "automatic", "running": true }))
    );
    assert_eq!(
        rig.fake.place(&Place::Feature {
            name: "TelnetClient".into()
        }),
        Some(json!("enabled"))
    );
}

// ---------------------------------------------------------------------------------------------- check and fix

fn script_part(id: i64, revision: i64, run_as: &str) -> Value {
    part(
        id,
        revision,
        "script",
        if run_as == "user" { "user" } else { "machine" },
        json!({ "run_as": run_as,
        "language": "powershell", "detect": "exit 0", "fix": "exit 0" }),
    )
}

fn result(id: i64, revision: i64, scope: &str, state: ItemState, fixed: bool, at: i64) -> ScriptResult {
    ScriptResult {
        item_id: id,
        revision,
        scope: scope.into(),
        account: "SYSTEM".into(),
        session: 0,
        state,
        detail: String::new(),
        fixed,
        at,
        report: false,
    }
}

#[test]
fn check_and_fix_runs_when_due_and_counts_fixes_as_drift() {
    let mut rig = Rig::new(Fake::new());
    let list = items(json!([script_part(13, 1, "system")]));
    let o = rig.pass(&list, &none());
    assert_eq!(o.scripts_due.len(), 1);
    assert!(
        o.reports.iter().all(|r| r.id != 13),
        "not reported before its first run"
    );

    // The first run fixed it: applied, not drift.
    rig.script_results
        .push(result(13, 1, "", ItemState::Applied, true, rig.now));
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 13).state, ItemState::Applied);
    assert_eq!(report(&o, 13).drift_corrections, 0);
    assert!(o.scripts_due.is_empty(), "not due again within the hour");

    // An hour later it is due; three fixes in a day make it contested.
    for _ in 0..3 {
        rig.now += 3600;
        let o = rig.pass(&list, &none());
        assert_eq!(o.scripts_due.len(), 1);
        rig.script_results
            .push(result(13, 1, "", ItemState::Applied, true, rig.now));
    }
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 13).drift_corrections, 3);
    assert_eq!(key_state(&o, 13, "script:13"), Some(ItemState::Contested));
    assert_eq!(report(&o, 13).state, ItemState::Applied);

    // A retry runs it at once; a result for an older revision is dropped.
    rig.retry_scripts = true;
    assert_eq!(rig.pass(&list, &none()).scripts_due.len(), 1);
    rig.script_results
        .push(result(13, 0, "", ItemState::Failed, false, rig.now));
    let o = rig.pass(&list, &none());
    assert_ne!(report(&o, 13).state, ItemState::Failed);

    // Removed: nothing to undo; it leaves the report.
    let o = rig.pass(&[], &none());
    assert!(o.reports.is_empty());
    assert!(rig.ledger.scripts.is_empty());
}

#[test]
fn user_checks_run_per_signed_in_user() {
    let mut fake = Fake::new();
    fake.user(PAT, "ACME\\pat", true);
    fake.user(SAM, "ACME\\sam", false);
    fake.signed_in = vec![(2, PAT.into())];
    let mut rig = Rig::new(fake);
    let list = items(json!([script_part(14, 1, "user")]));
    let o = rig.pass(&list, &none());
    assert_eq!(o.scripts_due.len(), 1);
    assert_eq!(
        (o.scripts_due[0].scope.as_str(), o.scripts_due[0].session),
        (PAT, Some(2))
    );
    let r = report(&o, 14);
    assert_eq!(r.users.len(), 1);
    assert_eq!(r.users[0].state, ItemState::WaitingSignIn);

    let mut done = result(14, 1, PAT, ItemState::Failed, false, rig.now);
    done.session = 2;
    rig.script_results.push(done);
    let o = rig.pass(&list, &none());
    assert_eq!(report(&o, 14).state, ItemState::Failed);
    assert!(o.scripts_due.is_empty());
    // A new sign-in runs it again.
    rig.fake.signed_in = vec![(5, PAT.into())];
    assert_eq!(rig.pass(&list, &none()).scripts_due.len(), 1);
}

// ------------------------------------------------------------------------------------------- review fixes

const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
const HIGH: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

fn ac_sleep(scheme: &str) -> Place {
    Place::PowerValue {
        scheme: scheme.into(),
        subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20".into(),
        setting: "29f6c1db-86da-48c5-9fdb-f2b67b1f44da".into(),
        ac: true,
    }
}

#[test]
fn power_values_are_written_and_undone_in_their_own_plan() {
    let mut fake = Fake::new();
    fake.schemes.insert(HIGH.into());
    fake.set_place(Place::PowerPlan, json!(BALANCED));
    fake.set_place(ac_sleep(BALANCED), json!(1800));
    fake.set_place(ac_sleep(HIGH), json!(3600));
    let mut rig = Rig::new(fake);
    // The plan in one bundle, the timeout in another: the timeout goes into the plan that is set.
    let list = items(json!([
        part(4, 1, "power", "machine", json!({ "plan": "high_performance" })),
        part(5, 1, "power", "machine", json!({ "ac": { "sleep_minutes": 0 } })),
    ]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 4, "power:plan"), Some(ItemState::Applied));
    assert_eq!(key_state(&o, 5, "power:ac.sleep_minutes"), Some(ItemState::Applied));
    assert_eq!(rig.fake.place(&Place::PowerPlan), Some(json!(HIGH)));
    assert_eq!(rig.fake.place(&ac_sleep(HIGH)), Some(json!(0)));
    assert_eq!(rig.fake.place(&ac_sleep(BALANCED)), Some(json!(1800)), "the other plan is left alone");

    // Both removed: the value goes back into High performance, then Balanced is active again, untouched.
    rig.pass(&[], &none());
    assert_eq!(rig.fake.place(&ac_sleep(HIGH)), Some(json!(3600)));
    assert_eq!(rig.fake.place(&Place::PowerPlan), Some(json!(BALANCED)));
    assert_eq!(rig.fake.place(&ac_sleep(BALANCED)), Some(json!(1800)));
    assert!(rig.ledger.places.is_empty());
}

#[test]
fn undoing_a_feature_windows_finishes_at_restart_waits_for_it() {
    let fake = Fake::new();
    let telnet = Place::Feature {
        name: "TelnetClient".into(),
    };
    fake.set_place(telnet.clone(), json!("disabled"));
    let mut fake = fake;
    fake.restart_places.insert(telnet.clone());
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        12,
        1,
        "features_services",
        "machine",
        json!({ "features": [{ "name": "TelnetClient", "state": "enabled" }] })
    )]));
    assert_eq!(report(&rig.pass(&list, &none()), 12).state, ItemState::WaitingRestart);
    // Windows finished it at the restart.
    *rig.fake.boot.borrow_mut() += 1;
    rig.fake.set_place(telnet.clone(), json!("enabled"));
    rig.now += 25 * 3600;
    assert_eq!(report(&rig.pass(&list, &none()), 12).state, ItemState::Applied);

    let o = rig.pass(&[], &none());
    assert_eq!(rig.fake.place(&telnet), Some(json!("disable_pending")));
    assert_eq!(
        (report(&o, 12).state, report(&o, 12).detail.as_str()),
        (ItemState::WaitingRestart, "Windows undoes this at the next restart")
    );
    let o = rig.pass(&[], &none());
    assert_eq!(report(&o, 12).state, ItemState::WaitingRestart, "still the same boot");
    assert_eq!(*rig.fake.writes.borrow(), 2, "undone once, not again");
    *rig.fake.boot.borrow_mut() += 1;
    let o = rig.pass(&[], &none());
    assert!(o.reports.is_empty() && rig.ledger.places.is_empty());
}

#[test]
fn a_clock_change_is_not_a_restart() {
    let mut rig = Rig::new(Fake::new());
    let list = items(json!([part(
        5,
        1,
        "screen_lock",
        "machine",
        json!({ "inactivity_lock_minutes": 10 })
    )]));
    assert_eq!(report(&rig.pass(&list, &none()), 5).state, ItemState::WaitingRestart);
    // The clock jumps (a time resync) in either direction: the same boot, so still waiting.
    for step in [3 * 3600, -6 * 3600, 30 * 86_400] {
        rig.now += step;
        assert_eq!(report(&rig.pass(&list, &none()), 5).state, ItemState::WaitingRestart);
    }
    // A boot counter that cannot be read is no restart either.
    let boot = *rig.fake.boot.borrow();
    *rig.fake.boot.borrow_mut() = 0;
    assert_eq!(report(&rig.pass(&list, &none()), 5).state, ItemState::WaitingRestart);
    *rig.fake.boot.borrow_mut() = boot + 1;
    assert_eq!(report(&rig.pass(&list, &none()), 5).state, ItemState::Applied);
}

#[test]
fn lockout_never_locks_until_an_administrator_unlocks() {
    let field = |f: &str| Place::PasswordPolicy { field: f.into() };
    // Refused outright when the part sets both.
    let list = items(json!([part(
        11,
        1,
        "password_policy",
        "machine",
        json!({ "lockout_threshold": 5, "lockout_duration_minutes": 0, "lockout_reset_minutes": 10 })
    )]));
    let mut rig = Rig::new(Fake::new());
    assert_eq!(report(&rig.pass(&list, &none()), 11).state, ItemState::Failed);

    // A threshold alone on a device whose duration is 0: that key fails and nothing changes.
    let fake = Fake::new();
    fake.set_place(field("lockout_threshold"), json!(0));
    fake.set_place(field("lockout_duration_minutes"), json!(0));
    fake.set_place(field("min_length"), json!(0));
    let mut rig = Rig::new(fake);
    let list = items(json!([part(
        11,
        1,
        "password_policy",
        "machine",
        json!({ "lockout_threshold": 5, "min_length": 12 })
    )]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 11, "password:lockout_threshold"), Some(ItemState::Failed));
    assert!(report(&o, 11).detail.contains("lockout_duration_minutes"), "{}", report(&o, 11).detail);
    assert_eq!(key_state(&o, 11, "password:min_length"), Some(ItemState::Applied));
    assert_eq!(rig.fake.place(&field("lockout_threshold")), Some(json!(0)));

    // With a duration from another bundle the pair is fine.
    let list = items(json!([
        part(11, 2, "password_policy", "machine", json!({ "lockout_threshold": 5 })),
        part(12, 1, "password_policy", "machine", json!({ "lockout_duration_minutes": 15 })),
    ]));
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 11, "password:lockout_threshold"), Some(ItemState::Applied));
    assert_eq!(rig.fake.place(&field("lockout_threshold")), Some(json!(5)));
    assert_eq!(rig.fake.place(&field("lockout_duration_minutes")), Some(json!(15)));
}

#[test]
fn a_refused_user_value_fails_its_key_for_each_user() {
    let mut fake = Fake::new();
    fake.user(PAT, "ACME\\pat", true);
    let mut rig = Rig::new(fake);
    let mut list = items(json!([part(
        2,
        1,
        "registry",
        "user",
        json!({ "hive": "user", "values": [
        { "path": r"Software\Acme", "name": "Theme", "type": "sz", "data": "dark", "mode": "enforce" },
        { "path": r"Software\Acme", "name": "Other", "type": "sz", "data": "x", "mode": "enforce" } ] })
    )]));
    // As if the server had sent a place the agent refuses (the parser refuses it too, so it is put in here).
    let Ok(kajigger_common::configs::ConfigBody::Registry(r)) = &mut list[0].body else { panic!("registry") };
    r.values[1].path = r"Software\ITKJ\Agent".into();
    let key = r.values[1].key(true);
    let o = rig.pass(&list, &none());
    assert_eq!(key_state(&o, 2, &key), Some(ItemState::Failed));
    let pat = report(&o, 2).users.iter().find(|u| u.sid == PAT).cloned().expect("pat");
    assert_eq!(pat.state, ItemState::Failed);
    assert!(pat.detail.contains("never written"), "{}", pat.detail);
    assert!(rig.fake.get(PAT, r"Software\ITKJ\Agent", "Other").is_none());
    assert_eq!(rig.fake.get(PAT, r"Software\Acme", "Theme"), Some(RegData::Sz("dark".into())));
}
