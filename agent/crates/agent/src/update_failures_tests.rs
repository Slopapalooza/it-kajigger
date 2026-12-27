use super::*;

const ID: &str = "4b6d1d5a-22ab-4c35-9f6a-61a1d5d9a001";
const OTHER: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

fn event(event: u32, id: &str, code: &str, at: &str) -> Event {
    Event {
        event,
        update_id: id.into(),
        code: code.into(),
        at: at.into(),
    }
}

#[test]
fn codes_are_shown_as_windows_writes_them() {
    assert_eq!(code(-1047526943).as_deref(), Some("0xC19001E1"));
    assert_eq!(code(3247440353).as_deref(), Some("0xC19001E1"));
    assert_eq!(code(0), None);
    assert_eq!(code_from_text("0x80073d02").as_deref(), Some("0x80073D02"));
    assert_eq!(code_from_text(" 0xc19001e1 ").as_deref(), Some("0xC19001E1"));
    assert_eq!(code_from_text("-2145124329").as_deref(), Some("0x80240017"));
    for none in ["", "0x0", "0", "none"] {
        assert_eq!(code_from_text(none), None, "{none}");
    }
}

/// The failures of a feature update as a device's event log has them: newest first, as Windows returns them.
#[test]
fn an_update_failed_when_its_last_outcome_is_a_failure() {
    let events = vec![
        event(FAILED, ID, "0xc19001e1", "2026-12-27T02:50:10Z"),
        event(STARTED, ID, "", "2026-12-27T02:20:00Z"),
        event(FAILED, ID, "0xc19001e1", "2026-12-26T04:50:00Z"),
        event(STARTED, ID, "", "2026-12-26T04:21:00Z"),
        event(FAILED, ID, "0xc1900101", "2026-12-19T04:56:00Z"),
        // Failed, then installed: nothing to report.
        event(INSTALLED, OTHER, "", "2026-12-20T10:00:00Z"),
        event(FAILED, OTHER, "0x80070005", "2026-12-19T10:00:00Z"),
    ];
    let failures = judge(events);
    assert_eq!(failures.len(), 1);
    let f = &failures[0];
    assert_eq!(f.update_id, ID);
    assert_eq!(f.code.as_deref(), Some("0xC19001E1"));
    assert_eq!(f.started_at.as_deref(), Some("2026-12-27T02:20:00Z"));
    assert_eq!(f.failed_at, "2026-12-27T02:50:10Z");
    assert_eq!((f.times, f.first_failed_at.as_str()), (3, "2026-12-19T04:56:00Z"));
}

#[test]
fn failures_count_from_the_last_time_it_installed() {
    let failures = judge(vec![
        event(FAILED, ID, "0x80070005", "2026-12-01T10:00:00Z"),
        event(INSTALLED, ID, "", "2026-12-02T10:00:00Z"),
        // Installed again with a code of its own, which Windows wrote down twice.
        event(STARTED, ID, "", "2026-12-10T10:00:00Z"),
        event(FAILED, ID, "0x800f0922", "2026-12-10T10:05:00Z"),
        event(FAILED, ID, "0x800f0922", "2026-12-10T10:05:30Z"),
        // A try that is still going on says nothing yet.
        event(STARTED, ID, "", "2026-12-11T10:00:00Z"),
    ]);
    assert_eq!(failures.len(), 1);
    let f = &failures[0];
    assert_eq!((f.times, f.code.as_deref()), (1, Some("0x800F0922")));
    assert_eq!(f.failed_at, "2026-12-10T10:05:30Z");
    assert_eq!(f.started_at.as_deref(), Some("2026-12-10T10:00:00Z"));
    assert!(judge(vec![event(STARTED, ID, "", "2026-12-11T10:00:00Z")]).is_empty());
    assert!(judge(Vec::new()).is_empty());
}

/// What a device had: another program disabled the service again and again, 8 to 11 seconds before each failure, and turned it
/// on again 2 seconds after it. The script reads only when it was disabled.
#[test]
fn the_service_was_turned_off_during_the_installation() {
    for seconds in [8, 9, 11] {
        let off = [
            "2026-12-01T09:59:00Z".to_string(),
            "2026-12-07T08:00:00Z".to_string(),
            "2026-12-10T08:00:00Z".to_string(),
            format!("2026-12-10T10:00:{:02}Z", 30 - seconds),
            "2026-12-10T12:00:00Z".to_string(),
        ];
        let failure = &judge(vec![
            event(STARTED, ID, "", "2026-12-10T09:30:00Z"),
            event(FAILED, ID, "0xc19001e1", "2026-12-10T10:00:30Z"),
        ])[0];
        let found = service_off(&off, failure).expect("turned off during the installation");
        assert_eq!(found.at, off[3]);
        // Not the one more than 7 days before, nor the one after the failure.
        assert_eq!(found.times, 3);
    }
}

/// Off already, or turned off at some other time, is not what ended the installation.
#[test]
fn a_service_that_was_off_at_another_time_is_no_cause() {
    let found = |off: &str, events: Vec<Event>| service_off(&[off.to_string()], &judge(events)[0]);
    let start = |at: &str| event(STARTED, ID, "", at);
    let failed = |at: &str| event(FAILED, ID, "0x80070422", at);
    let installation = || vec![start("2026-12-10T10:00:00Z"), failed("2026-12-10T10:30:00Z")];

    assert!(found("2026-12-10T10:29:00Z", installation()).is_some());
    for (when, off) in [
        ("before it started", "2026-12-10T09:59:58Z"),
        ("more than a minute before the failure", "2026-12-10T10:28:59Z"),
        ("after the failure", "2026-12-10T10:30:02Z"),
    ] {
        assert_eq!(found(off, installation()), None, "{when}");
    }
    // It was off already when a short try began.
    let short = vec![start("2026-12-10T10:00:05Z"), failed("2026-12-10T10:00:10Z")];
    assert_eq!(found("2026-12-10T10:00:01Z", short), None);
    // Nothing says when it started, or only when the try before it did.
    let off = "2026-12-10T10:59:55Z";
    assert_eq!(found(off, vec![failed("2026-12-10T11:00:00Z")]), None);
    let mut two = installation();
    two.push(failed("2026-12-10T11:00:00Z"));
    assert_eq!(judge(two.clone())[0].started_at, None);
    assert_eq!(found(off, two), None);
}

#[test]
fn a_hold_counts_only_for_the_version_being_installed() {
    assert_eq!(version_in("Windows 11, version 25H2"), Some("25H2"));
    assert_eq!(
        version_in("Feature update to Windows 10, version 22h2 x64"),
        Some("22h2")
    );
    assert_eq!(version_in("2026-12 Cumulative Update for Windows 11"), None);

    let hold = |version: &str, status: &str, id: &str| Hold {
        version: version.into(),
        status: status.into(),
        id: id.into(),
    };
    // From a device with 23H2 installed: the one entry with a hold is for that version.
    let mut holds = vec![
        hold("NI23H2", "0", "47615939"),
        hold("GE24H2Setup", "2", ""),
        hold("UNV", "2", "None"),
    ];
    assert_eq!(hold_for(&holds, "25H2"), None);
    assert_eq!(hold_for(&holds, "24H2"), None);
    holds.push(hold("GE25H2", "2", "11111111"));
    assert_eq!(hold_for(&holds, "25H2"), None, "not on hold");
    holds.push(hold("GE25H2", "0", "None"));
    assert_eq!(hold_for(&holds, "25H2"), None, "no number");
    holds.push(hold("GE25H2", "0", "56318982"));
    assert_eq!(hold_for(&holds, "25h2").as_deref(), Some("56318982"));
}

#[test]
fn what_setup_left_becomes_evidence() {
    let raw: RawSetup = serde_json::from_value(json!({
        "box_result": 3247440353u32,
        "setupdiag": { "rule": "FindSuccessfulUpgrade", "failure": "", "details": "", "advice": "" },
        "blocking_apps": ["Old VPN Client", "Old VPN Client", " "],
        "blocking_drivers": ["oem12.inf"],
        "holds": [{ "version": "GE25H2", "status": "0", "id": "56318982" }],
        "log": [
            "2026-12-26 21:41:44, Error                 CProcessDrivers::DoExecute: PnpPropMigGatherW failed. Error: 0x80070050[gle=0x00000003]",
            "2026-12-26 21:30:02, Error                 CONX   0xd0000034 Failed to add user mode driver [%SystemRoot%\\system32\\DRIVERS\\UMDF\\x.dll]",
            "2026-12-26 21:29:15, Error                 SP     pSPRemoveUpgradeRegTree: failed to delete reg tree HKLM\\SYSTEM\\Setup\\Upgrade[gle=0x00000005]"
        ]
    }))
    .expect("raw");
    let e = evidence(raw, Some("25H2"));
    assert_eq!(e.setup_result.as_deref(), Some("0xC19001E1"));
    assert_eq!(
        e.setupdiag, None,
        "it found a success, which says nothing about this failure"
    );
    assert_eq!(e.blocking_apps, ["Old VPN Client"]);
    assert_eq!(e.blocking_drivers, ["oem12.inf"]);
    assert_eq!(e.hold.as_deref(), Some("56318982"));
    assert_eq!(e.log.len(), 2, "without the compatibility check's noise: {:?}", e.log);
    assert!(e.log[0].contains("pSPRemoveUpgradeRegTree"), "by time: {:?}", e.log);

    // A device where nothing was found sends an empty object, and nothing it would have to explain.
    let nothing = evidence(RawSetup::default(), None);
    assert_eq!(serde_json::to_value(nothing).expect("json"), json!({}));
}

#[test]
fn setupdiag_sends_nothing_and_writes_only_to_the_agents_folder() {
    let results = Path::new(r"C:\ProgramData\ITKJ\Temp\setupdiag-1\SetupDiagResults.xml");
    let cmd = setupdiag_command(Path::new(r"C:\$WINDOWS.~BT\Sources\SetupDiag.exe"), results);
    assert_eq!(
        cmd.args,
        [
            r"/Output:C:\ProgramData\ITKJ\Temp\setupdiag-1\SetupDiagResults.xml",
            "/Format:xml",
            "/ZipLogs:False",
            "/NoTel"
        ]
    );
    assert_eq!(
        cmd.cwd.as_deref(),
        Some(Path::new(r"C:\ProgramData\ITKJ\Temp\setupdiag-1"))
    );
}

#[test]
fn only_missing_windows_updates_are_asked_about() {
    let data = json!({ "missing": [
        { "update_id": format!("{{{}}}", ID.to_uppercase()), "kind": "os", "title": "Windows 11, version 25H2", "category": "upgrade" },
        { "update_id": "zoom", "kind": "software", "title": "zoom", "category": "software" },
        { "update_id": OTHER, "kind": "os", "title": "Cumulative Update", "category": "security" }
    ]});
    assert_eq!(
        missing(&data),
        [
            (ID.to_string(), "Windows 11, version 25H2".to_string(), true),
            (OTHER.to_string(), "Cumulative Update".to_string(), false)
        ]
    );
}

/// A SetupDiag result and a compatibility report as Microsoft documents them, read by the real script.
#[cfg(windows)]
#[tokio::test]
async fn setups_files_are_read_when_they_are_newer_than_the_installation() {
    let dir = Folder(std::env::temp_dir().join(format!("kajigger-setup-test-{}", uuid::Uuid::new_v4().as_simple())));
    let panther = dir.0.join("Panther");
    std::fs::create_dir_all(&panther).expect("mkdir");
    let results = dir.0.join("SetupDiagResults.xml");
    let xml = r#"<?xml version="1.0" encoding="utf-16"?>
<SetupDiag xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="https://learn.microsoft.com/windows/deployment/upgrade/setupdiag">
  <Version>1.7.0.0</Version>
  <ProfileName>DiskSpaceBlockInDownLevel</ProfileName>
  <ProfileGuid>6080AFAC-892E-4903-94EA-7A17E69E549E</ProfileGuid>
  <SystemInfo><MachineName>Offline</MachineName></SystemInfo>
  <FailureData>Error: SetupDiag reports not enough space.</FailureData>
  <FailureData>Need 9 GB more.</FailureData>
  <FailureDetails>Err = 0x80070070</FailureDetails>
</SetupDiag>"#;
    let wide: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(xml.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    std::fs::write(&results, wide).expect("results");
    std::fs::write(
        panther.join("CompatData_2026_12_26_21_30_00_1_1.xml"),
        r#"<CompatReport xmlns="http://schemas.microsoft.com/compat">
  <Programs>
    <Program Name="Old VPN Client" Id="1"><CompatibilityInfo BlockingType="Hard" StatusDetail="UpgradeBlock"/></Program>
    <Program Name="Harmless" Id="2"><CompatibilityInfo BlockingType="None"/></Program>
  </Programs>
  <DriverPackages>
    <DriverPackage Inf="oem1.inf" BlockMigration="False"/>
    <DriverPackage Inf="oem12.inf" BlockMigration="True"/>
  </DriverPackages>
</CompatReport>"#,
    )
    .expect("compat");
    std::fs::write(
        panther.join("setuperr.log"),
        "2020-01-01 10:00:00, Error  SP  from an earlier attempt\r\n2099-01-01 10:00:00, Error  SP  from this one\r\nno time\r\n",
    )
    .expect("log");

    let hour_ago = unix_to_rfc3339(time::OffsetDateTime::now_utc().unix_timestamp() - 3600).expect("time");
    let raw = read_setup(&hour_ago, Some(&dir.0), &results).await.expect("read");
    let found = useful(raw.setupdiag).expect("a result");
    assert_eq!(found.rule, "DiskSpaceBlockInDownLevel");
    assert_eq!(
        found.failure,
        "Error: SetupDiag reports not enough space.\nNeed 9 GB more."
    );
    assert_eq!(found.details, "Err = 0x80070070");
    assert_eq!(raw.blocking_apps, ["Old VPN Client"]);
    assert_eq!(raw.blocking_drivers, ["oem12.inf"]);
    assert_eq!(raw.log, ["2099-01-01 10:00:00, Error  SP  from this one"]);

    // From before the installation: it says nothing about this failure.
    let tomorrow = unix_to_rfc3339(time::OffsetDateTime::now_utc().unix_timestamp() + 86_400).expect("time");
    let raw = read_setup(&tomorrow, Some(&dir.0), &results).await.expect("read");
    assert!(raw.setupdiag.is_none() && raw.blocking_apps.is_empty() && raw.blocking_drivers.is_empty());
}

/// The event log of the computer the test runs on: only the query and the form of the answer are checked.
#[cfg(windows)]
#[tokio::test]
async fn windows_events_can_be_read() {
    let found = crate::ps::run_json::<Events>(EVENTS_SCRIPT, &[("KJ_UPDATE_IDS", ID.to_string())], READ_TIMEOUT)
        .await
        .expect("events");
    assert!(found.events.is_empty(), "no update has this id");
}
