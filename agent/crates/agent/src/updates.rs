//! Windows Update through the Windows Update Agent COM API, driven from
//! embedded PowerShell that emits JSON, plus software updates from Chocolatey.

use std::time::Duration;

use anyhow::{bail, Result};
use kajigger_common::protocol::PatchInstallResultItem;
use kajigger_common::timefmt::now_rfc3339;
use kajigger_common::validate::{clean_text, normalize_guid};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::choco::{Answer, OutdatedScan, MAX_REASON};
use crate::proc::Command;
use crate::safety::SystemChange;

const SCAN_SCRIPT: &str = r#"
function KjUtc($d) {
    if ($null -eq $d) { return $null }
    try { return ([datetime]::SpecifyKind([datetime]$d, 'Utc')).ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'ITKJ Endpoint Agent'
$searcher = $session.CreateUpdateSearcher()
$searcher.Online = ($env:KJ_ONLINE -eq '1')
$result = $searcher.Search('IsInstalled=0 and IsHidden=0')
$missing = @()
foreach ($u in $result.Updates) {
    $kb = $null
    if ($u.KBArticleIDs.Count -gt 0) { $kb = 'KB' + [string]$u.KBArticleIDs.Item(0) }
    $categoryIds = @()
    $categoryNames = @()
    foreach ($c in $u.Categories) { $categoryIds += [string]$c.CategoryID; $categoryNames += [string]$c.Name }
    # BrowseOnly (IUpdate3): Windows Update offers the update only on request, such as a preview of the next
    # cumulative update. Older Windows Update Agents lack the property; their updates count as not optional.
    $browseOnly = $false
    try { $browseOnly = [bool]$u.BrowseOnly } catch { }
    $missing += @{
        update_id = [string]$u.Identity.UpdateID
        kb = $kb
        title = [string]$u.Title
        msrc_severity = [string]$u.MsrcSeverity
        category_ids = $categoryIds
        category_names = $categoryNames
        size_bytes = [double]$u.MaxDownloadSize
        released_at = (KjUtc $u.LastDeploymentChangeTime)
        reboot_behavior = [int]$u.InstallationBehavior.RebootBehavior
        update_type = [int]$u.Type
        browse_only = $browseOnly
    }
}
$installed = @()
$count = $searcher.GetTotalHistoryCount()
if ($count -gt 0) {
    $cutoff = [datetime]::UtcNow.AddDays(-30)
    foreach ($h in $searcher.QueryHistory(0, [Math]::Min($count, 200))) {
        if ($h.Operation -ne 1) { continue }
        if ($h.ResultCode -ne 2 -and $h.ResultCode -ne 3) { continue }
        if ($h.Date -lt $cutoff) { continue }
        $installed += @{ update_id = [string]$h.UpdateIdentity.UpdateID; title = [string]$h.Title; installed_at = (KjUtc $h.Date) }
    }
}
@{ missing = $missing; recently_installed = $installed } | ConvertTo-Json -Depth 4 -Compress
"#;

const INSTALL_SCRIPT: &str = r#"
$ids = @($env:KJ_UPDATE_IDS -split ',' | Where-Object { $_ } | ForEach-Object { ([guid]$_).ToString() })
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'ITKJ Endpoint Agent'
$searcher = $session.CreateUpdateSearcher()
Write-Output 'Searching for updates...'
$found = $searcher.Search('IsInstalled=0 and IsHidden=0')
$results = @()
$needsReboot = $false
function KjCode($n) { '0x{0:X8}' -f ([int64]$n -band 0xFFFFFFFFL) }
foreach ($id in $ids) {
    $u = $null
    $feature = $false
    foreach ($c in $found.Updates) { if ([string]$c.Identity.UpdateID -eq $id) { $u = $c; break } }
    if ($null -eq $u) {
        Write-Output ('Not found: ' + $id)
        $results += @{ update_id = $id; result = 'not_found'; hresult = $null; reboot_required = $false }
        continue
    }
    Write-Output ('Installing: ' + [string]$u.Title)
    foreach ($c in $u.Categories) { if ([string]$c.CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5') { $feature = $true } }
    try {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        $coll = New-Object -ComObject Microsoft.Update.UpdateColl
        [void]$coll.Add($u)
        if (-not $u.IsDownloaded) {
            Write-Output '  downloading...'
            $downloader = $session.CreateUpdateDownloader()
            $downloader.Updates = $coll
            $dr = $downloader.Download()
            if ($dr.ResultCode -ne 2 -and $dr.ResultCode -ne 3) {
                $hr = [int64]$dr.GetUpdateResult(0).HResult
                if ($hr -eq 0) { $hr = [int64]$dr.HResult }
                Write-Output ('  download failed: ' + (KjCode $hr))
                $results += @{ update_id = $id; result = 'failed'; hresult = $hr; reboot_required = $false; ended_at = (KjDate (Get-Date)); feature = $feature }
                continue
            }
        }
        Write-Output '  installing...'
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $coll
        $ir = $installer.Install()
        $one = $ir.GetUpdateResult(0)
        $ok = ($one.ResultCode -eq 2 -or $one.ResultCode -eq 3)
        if ($one.RebootRequired) { $needsReboot = $true }
        if ($ok) { Write-Output '  installed' } else { Write-Output ('  failed: ' + (KjCode $one.HResult)) }
        $results += @{ update_id = $id; result = $(if ($ok) { 'installed' } else { 'failed' }); hresult = [int64]$one.HResult
                       reboot_required = [bool]$one.RebootRequired; ended_at = (KjDate (Get-Date)); feature = $feature }
    } catch {
        $hr = $null
        if ($_.Exception.HResult) { $hr = [int64]$_.Exception.HResult }
        Write-Output ('  failed: ' + $_.Exception.Message)
        $results += @{ update_id = $id; result = 'failed'; hresult = $hr; reboot_required = $false; ended_at = (KjDate (Get-Date)); feature = $feature }
    }
}
$json = @{ updates = $results; reboot_required = $needsReboot } | ConvertTo-Json -Depth 4 -Compress
[System.IO.File]::WriteAllText($env:KJ_RESULT_FILE, $json)
if ($needsReboot) { Write-Output 'A restart is required to finish installing updates.' }
"#;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawScan {
    missing: Vec<RawUpdate>,
    recently_installed: Vec<RawHistory>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawUpdate {
    update_id: String,
    kb: Option<String>,
    title: String,
    msrc_severity: String,
    category_ids: Vec<String>,
    category_names: Vec<String>,
    size_bytes: Option<f64>,
    released_at: Option<String>,
    reboot_behavior: i64,
    update_type: i64,
    browse_only: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawHistory {
    update_id: String,
    title: String,
    installed_at: Option<String>,
}

/// MSRC severity to the protocol's values.
pub fn map_severity(msrc: &str) -> &'static str {
    match msrc.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "important" => "important",
        "moderate" => "moderate",
        "low" => "low",
        _ => "unspecified",
    }
}

/// Windows Update classification to a stable category name. The classification
/// GUIDs are checked first because category names are localized.
pub fn map_category(category_ids: &[String], category_names: &[String], update_type: i64) -> &'static str {
    // In priority order: the most specific classification wins.
    const BY_ID: &[(&str, &str)] = &[
        ("0fa1201d-4330-4fa8-8ae9-b877473b6441", "security"),
        ("e6cf1350-c01b-414d-a61f-263d14d133b4", "critical"),
        ("e0789628-ce08-4437-be74-2495b842f43b", "definition"),
        ("28bc880e-0592-4cbf-8f95-c79b17911d5f", "rollup"),
        ("68c5b0a3-d1a6-4553-ae49-01d3a7827828", "service_pack"),
        ("b54e7d24-7add-428f-8b75-90a396fa584f", "feature_pack"),
        ("3689bdc8-b205-4af4-8d4a-a63924c5e9d5", "upgrade"),
        ("ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0", "driver"),
        ("b4832bd8-e735-4761-8daf-37f882276dab", "tool"),
        ("cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83", "update"),
    ];
    const BY_NAME: &[(&str, &str)] = &[
        ("security updates", "security"),
        ("critical updates", "critical"),
        ("definition updates", "definition"),
        ("update rollups", "rollup"),
        ("service packs", "service_pack"),
        ("feature packs", "feature_pack"),
        ("upgrades", "upgrade"),
        ("drivers", "driver"),
        ("tools", "tool"),
        ("updates", "update"),
    ];
    let ids: Vec<String> = category_ids.iter().filter_map(|id| normalize_guid(id)).collect();
    for (id, name) in BY_ID {
        if ids.iter().any(|x| x == id) {
            return name;
        }
    }
    let names: Vec<String> = category_names.iter().map(|n| n.trim().to_ascii_lowercase()).collect();
    for (label, name) in BY_NAME {
        if names.iter().any(|x| x == label) {
            return name;
        }
    }
    if update_type == 2 {
        "driver"
    } else {
        "other"
    }
}

/// Finds a KB number in an update title.
pub fn kb_from_title(title: &str) -> Option<String> {
    let upper = title.to_ascii_uppercase();
    let mut search = upper.as_str();
    while let Some(pos) = search.find("KB") {
        let digits: String = search[pos + 2..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 5 {
            return Some(format!("KB{digits}"));
        }
        search = &search[pos + 2..];
    }
    None
}

fn os_update_json(u: RawUpdate) -> Option<Value> {
    let update_id = normalize_guid(&u.update_id)?;
    let kb = u.kb.filter(|k| k.len() > 2).or_else(|| kb_from_title(&u.title));
    Some(json!({
        "update_id": update_id,
        "kind": "os",
        "kb": kb,
        "title": u.title,
        "severity": map_severity(&u.msrc_severity),
        "category": map_category(&u.category_ids, &u.category_names, u.update_type),
        "size_bytes": u.size_bytes.filter(|s| *s >= 0.0).map(|s| s as u64),
        "released_at": u.released_at,
        "current_version": null,
        "new_version": null,
        // RebootBehavior: 0 never, 1 always, 2 "may ask". Nearly every update
        // reports 2, so only "always" is stated as a requirement up front.
        "reboot_required": u.reboot_behavior == 1,
        // Offered only on request (BrowseOnly): the server holds these apart
        // from their category, so a preview does not install with the rest.
        "optional": u.browse_only,
    }))
}

/// How far one kind of update was looked for: an entry of `scans` in the `patches` inventory (protocol section 2.3).
/// Only after `complete` may the server read "not listed" as "not missing".
fn scan_state(state: &str, error: Option<String>) -> Value {
    json!({ "state": state, "error": error.map(|e| clean_text(&e, MAX_REASON, false)) })
}

/// Builds the `patches` inventory document from the two sources. `os_problem` says why Windows Update was not asked,
/// when `scan` holds only what it knew already.
fn build_inventory(scan: RawScan, os_problem: Option<String>, outdated: OutdatedScan) -> Value {
    let mut scans = json!({
        "os": match os_problem {
            None => scan_state("complete", None),
            Some(e) => scan_state("incomplete", Some(e)),
        },
        "software": match outdated.answer {
            Answer::Complete => scan_state("complete", None),
            Answer::Incomplete(e) => scan_state("incomplete", Some(e)),
            Answer::NotInstalled => scan_state("absent", Some("Chocolatey is not installed on this device".to_string())),
        },
    });
    // Whether these have an update is not known, however well the search went for the others.
    scans["software"]["not_found"] = json!(outdated.not_found);
    let mut missing: Vec<Value> = scan.missing.into_iter().filter_map(os_update_json).collect();
    for p in outdated.packages.into_iter().filter(|p| !p.pinned) {
        missing.push(json!({
            "update_id": p.id,
            "kind": "software",
            "kb": null,
            "title": p.id,
            "severity": "unspecified",
            "category": "software",
            "size_bytes": null,
            "released_at": null,
            "current_version": p.current,
            "new_version": p.available,
            "reboot_required": false,
            "optional": false,
        }));
    }
    let recently_installed: Vec<Value> = scan
        .recently_installed
        .into_iter()
        .filter_map(|h| {
            let update_id = normalize_guid(&h.update_id)?;
            Some(json!({
                "update_id": update_id,
                "kind": "os",
                "kb": kb_from_title(&h.title),
                "title": h.title,
                "installed_at": h.installed_at,
            }))
        })
        .collect();
    json!({ "scanned_at": now_rfc3339(), "scans": scans, "missing": missing, "recently_installed": recently_installed })
}

/// What the `scans` part of a `patches` document says could not be looked for in full, for a job's output. Without
/// `third_party` the scan left those updates out on purpose, which is no problem to report.
pub fn scan_problems(data: &Value, third_party: bool) -> Vec<String> {
    [("os", "Windows updates"), ("software", "Third-party updates")]
        .into_iter()
        .filter(|(key, _)| third_party || *key != "software")
        .filter(|(key, _)| data["scans"][key]["state"] == "incomplete")
        .map(|(key, what)| {
            format!(
                "{what} could not be checked in full: {}.",
                data["scans"][key]["error"]
                    .as_str()
                    .unwrap_or("no reason given")
                    .trim_end_matches('.')
            )
        })
        .collect()
}

/// Why the online search failed, without the words about the PowerShell process that ran it.
fn search_error(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    match text
        .strip_prefix("PowerShell exited with code ")
        .and_then(|rest| rest.split_once(": "))
    {
        Some((_, reason)) => reason.to_string(),
        None => text,
    }
}

/// Why a scan for Windows updates only says nothing about the others.
const LEFT_OUT: &str =
    "The scan looked for Windows updates only, because the server could not send the Chocolatey settings";

/// What `ask` finds, or without asking, when third-party updates are left out, that nothing is known about them. That is
/// never [`Answer::NotInstalled`]: nobody looked whether Chocolatey is there, and the server removes updates after it.
async fn outdated_packages(third_party: bool, ask: impl std::future::Future<Output = OutdatedScan>) -> OutdatedScan {
    if !third_party {
        return OutdatedScan::unknown(LEFT_OUT);
    }
    let outdated = ask.await;
    if let Answer::Incomplete(reason) = &outdated.answer {
        log::warn!(target: "updates", "third-party updates could not be checked in full: {reason}");
    }
    outdated
}

/// Scans Windows Update and Chocolatey and returns the `patches` inventory.
/// `online: false` reads only what Windows Update already knows locally; without `third_party`, Chocolatey is not run.
/// Chocolatey asks its sources through `proxy`, when the policy sets one.
pub async fn scan(
    online: bool,
    third_party: bool,
    proxy: Option<&crate::choco_proxy::Proxy>,
    safe: crate::safety::SafeMode,
) -> Result<Value> {
    let run = |online: bool| async move {
        let env = [("KJ_ONLINE", if online { "1" } else { "0" }.to_string())];
        crate::ps::run_json::<RawScan>(SCAN_SCRIPT, &env, Duration::from_secs(1800)).await
    };
    let (scan, os_problem) = match run(online).await {
        Ok(scan) if online => (scan, None),
        Ok(scan) => (scan, Some("Only what Windows Update already knew was read".to_string())),
        Err(e) if online => {
            // The update service cannot be reached (the device is isolated or
            // offline, or the service is down). What Windows Update already
            // knows locally is still the truth about this machine; an empty
            // list would tell the server that nothing is missing. The server is
            // told that the list may lack newer updates.
            log::warn!(target: "updates", "online Windows Update scan failed ({e:#}); using the local results");
            let known = run(false)
                .await
                .map_err(|offline| offline.context("Windows Update could not be queried"))?;
            (
                known,
                Some(format!("Windows Update could not be reached ({})", search_error(&e))),
            )
        }
        Err(e) => return Err(e.context("Windows Update could not be queried")),
    };
    let permit = crate::choco::repair_permit(safe);
    let outdated = outdated_packages(third_party, crate::choco::list_outdated(permit.as_ref(), proxy)).await;
    Ok(build_inventory(scan, os_problem, outdated))
}

/// Validates the requested ids and builds the install command. Ids that are
/// not Windows Update GUIDs are returned separately so the caller can report
/// them as `not_found`.
pub fn install_command(
    _permit: &SystemChange,
    update_ids: &[String],
    result_file: &std::path::Path,
) -> Result<(Command, Vec<String>)> {
    if update_ids.len() > 500 {
        bail!("too many updates requested");
    }
    let mut valid = Vec::new();
    let mut rejected = Vec::new();
    for id in update_ids {
        match normalize_guid(id) {
            Some(guid) if !valid.contains(&guid) => valid.push(guid),
            Some(_) => {}
            None => rejected.push(id.clone()),
        }
    }
    let cmd = crate::ps::command(
        INSTALL_SCRIPT,
        &[
            ("KJ_UPDATE_IDS", valid.join(",")),
            ("KJ_RESULT_FILE", result_file.to_string_lossy().into_owned()),
        ],
    )
    .merged();
    Ok((cmd, rejected))
}

/// What the install script wrote to its result file.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct InstallResult {
    pub updates: Vec<PatchInstallResultItem>,
    pub reboot_required: bool,
}

pub fn parse_install_result(text: &str) -> Result<InstallResult> {
    let mut result: InstallResult = crate::ps::parse_json(text)?;
    for u in result.updates.iter_mut().filter(|u| u.result == "failed") {
        u.code = u.hresult.and_then(crate::update_failures::code);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;

    #[test]
    fn severities() {
        assert_eq!(map_severity("Critical"), "critical");
        assert_eq!(map_severity("Important"), "important");
        assert_eq!(map_severity("Moderate"), "moderate");
        assert_eq!(map_severity("Low"), "low");
        assert_eq!(map_severity(""), "unspecified");
        assert_eq!(map_severity("Unspecified"), "unspecified");
    }

    #[test]
    fn categories() {
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            map_category(&ids(&["0FA1201D-4330-4FA8-8AE9-B877473B6441"]), &[], 1),
            "security"
        );
        // Security wins over the generic "Updates" classification.
        assert_eq!(
            map_category(
                &ids(&[
                    "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83",
                    "0fa1201d-4330-4fa8-8ae9-b877473b6441"
                ]),
                &[],
                1
            ),
            "security"
        );
        assert_eq!(
            map_category(&ids(&["e0789628-ce08-4437-be74-2495b842f43b"]), &[], 1),
            "definition"
        );
        assert_eq!(map_category(&[], &ids(&["Windows 11", "Update Rollups"]), 1), "rollup");
        assert_eq!(map_category(&[], &ids(&["Drivers"]), 2), "driver");
        assert_eq!(map_category(&[], &[], 2), "driver");
        assert_eq!(map_category(&ids(&["not-a-guid"]), &ids(&["Sonstiges"]), 1), "other");
    }

    #[test]
    fn kb_numbers() {
        assert_eq!(
            kb_from_title("2024-10 Cumulative Update for Windows 11 (KB5044284)").as_deref(),
            Some("KB5044284")
        );
        assert_eq!(
            kb_from_title("Security Intelligence Update - KB2267602 (Version 1.2)").as_deref(),
            Some("KB2267602")
        );
        assert_eq!(kb_from_title("Realtek driver update"), None);
        assert_eq!(kb_from_title("KB12"), None);
    }

    /// A scan limited to Windows updates does not run Chocolatey, and its report does not pass for "no third-party
    /// update is missing".
    #[tokio::test]
    async fn a_windows_only_scan_leaves_third_party_updates_out() {
        let frame: Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol-samples/patch-scan-windows-only.json"
        ))
        .expect("frame");
        let payload: kajigger_common::protocol::PatchScanPayload =
            serde_json::from_value(frame["payload"].clone()).expect("payload");
        let outdated = outdated_packages(!payload.windows_only, async { panic!("Chocolatey was asked") }).await;
        let v = build_inventory(RawScan::default(), None, outdated);
        // The Windows part of the search is complete all the same. The other never reads "absent": nobody looked.
        assert_eq!(v["scans"]["os"]["state"], "complete");
        assert_eq!(
            v["scans"]["software"],
            json!({ "state": "incomplete", "error": LEFT_OUT, "not_found": [] })
        );
        assert_eq!(v["missing"], json!([]));
        // The job has said so before the scan, and says it once.
        assert!(scan_problems(&v, false).is_empty());
        assert_eq!(scan_problems(&v, true).len(), 1);

        let found = OutdatedScan {
            packages: Vec::new(),
            not_found: vec!["ourapp".into()],
            answer: Answer::Complete,
        };
        assert_eq!(outdated_packages(true, async { found.clone() }).await, found);
    }

    #[test]
    fn inventory_shape() {
        let scan: RawScan = serde_json::from_value(json!({
            "missing": [{
                "update_id": "0F8FAD5B-D9CB-469F-A165-70867728950E", "kb": "KB5044284", "title": "Cumulative Update",
                "msrc_severity": "Critical", "category_ids": ["0fa1201d-4330-4fa8-8ae9-b877473b6441"],
                "category_names": ["Security Updates"], "size_bytes": 123456.0, "released_at": "2024-10-08T00:00:00Z",
                "reboot_behavior": 1, "update_type": 1
            }, {
                "update_id": "1F8FAD5B-D9CB-469F-A165-70867728950E", "kb": "KB5070001", "title": "Cumulative Update Preview",
                "msrc_severity": "", "category_ids": ["cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83"], "category_names": ["Updates"],
                "update_type": 1, "browse_only": true
            }, { "update_id": "garbage", "title": "dropped" }],
            "recently_installed": [{ "update_id": "0f8fad5b-d9cb-469f-a165-70867728950f", "title": "Update (KB5000001)", "installed_at": "2024-10-01T00:00:00Z" }]
        }))
        .expect("raw");
        let outdated = vec![
            crate::choco::Outdated {
                id: "git".into(),
                current: "2.45.1".into(),
                available: "2.46.0".into(),
                pinned: false,
            },
            crate::choco::Outdated {
                id: "nodejs".into(),
                current: "20".into(),
                available: "22".into(),
                pinned: true,
            },
        ];
        let v = build_inventory(
            scan,
            None,
            OutdatedScan {
                packages: outdated,
                not_found: vec!["ourapp".into()],
                answer: Answer::Complete,
            },
        );
        assert!(v["scanned_at"].is_string());
        assert_eq!(v["scans"]["os"], json!({ "state": "complete", "error": null }));
        assert_eq!(
            v["scans"]["software"],
            json!({ "state": "complete", "error": null, "not_found": ["ourapp"] })
        );
        assert!(scan_problems(&v, true).is_empty());
        let missing = v["missing"].as_array().expect("missing");
        assert_eq!(missing.len(), 3, "invalid ids and pinned packages are left out");
        assert_eq!(missing[0]["update_id"], "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert_eq!(missing[0]["kind"], "os");
        assert_eq!(missing[0]["severity"], "critical");
        assert_eq!(missing[0]["category"], "security");
        assert_eq!(missing[0]["size_bytes"], 123456);
        assert_eq!(missing[0]["reboot_required"], true);
        assert_eq!(missing[0]["optional"], false);
        assert_eq!(missing[1]["category"], "update");
        assert_eq!(missing[1]["optional"], true, "a browse-only update is optional");
        let sw = &missing[2];
        assert_eq!(sw["kind"], "software");
        assert_eq!(sw["update_id"], "git");
        assert_eq!(sw["current_version"], "2.45.1");
        assert_eq!(sw["new_version"], "2.46.0");
        assert_eq!(sw["optional"], false);
        for key in [
            "update_id",
            "kind",
            "kb",
            "title",
            "severity",
            "category",
            "size_bytes",
            "released_at",
            "current_version",
            "new_version",
            "reboot_required",
            "optional",
        ] {
            assert!(missing.iter().all(|m| m.get(key).is_some()), "{key}");
        }
        let recent = v["recently_installed"].as_array().expect("recent");
        assert_eq!(recent[0]["kb"], "KB5000001");
        assert_eq!(recent[0]["installed_at"], "2024-10-01T00:00:00Z");
    }

    #[test]
    fn optional_defaults_to_false() {
        // A scan without the BrowseOnly property (an older Windows Update
        // Agent) reports its updates as not optional.
        let scan: RawScan = serde_json::from_value(json!({
            "missing": [{ "update_id": "0F8FAD5B-D9CB-469F-A165-70867728950E", "title": "Update", "category_names": ["Updates"] }]
        }))
        .expect("raw");
        let v = build_inventory(
            scan,
            None,
            OutdatedScan {
                packages: Vec::new(),
                not_found: Vec::new(),
                answer: Answer::Complete,
            },
        );
        assert_eq!(v["missing"][0]["optional"], false);
    }

    /// A list from a source that did not answer says so, with the reason, and keeps what was found anyway.
    #[test]
    fn inventory_says_which_lists_are_not_complete() {
        let git = crate::choco::Outdated {
            id: "git".into(),
            current: "2.45.1".into(),
            available: "2.46.0".into(),
            pinned: false,
        };
        let v = build_inventory(
            RawScan::default(),
            Some(format!("Windows Update could not be reached ({})", "x".repeat(1000))),
            OutdatedScan {
                packages: vec![git],
                not_found: Vec::new(),
                answer: Answer::Incomplete("Chocolatey could not reach the package source packages.example.com".into()),
            },
        );
        assert_eq!(v["scans"]["os"]["state"], "incomplete");
        assert_eq!(v["scans"]["os"]["error"].as_str().map(str::len), Some(MAX_REASON));
        assert_eq!(v["scans"]["software"]["state"], "incomplete");
        assert_eq!(v["missing"][0]["update_id"], "git");
        let problems = scan_problems(&v, true);
        assert_eq!(problems.len(), 2);
        assert_eq!(
            problems[1],
            "Third-party updates could not be checked in full: Chocolatey could not reach the package source packages.example.com."
        );

        let v = build_inventory(
            RawScan::default(),
            None,
            OutdatedScan {
                packages: Vec::new(),
                not_found: Vec::new(),
                answer: Answer::NotInstalled,
            },
        );
        assert_eq!(v["scans"]["software"]["state"], "absent");
        assert!(
            scan_problems(&v, true).is_empty(),
            "a device without Chocolatey is nothing to report"
        );
    }

    #[test]
    fn search_errors_leave_out_the_process() {
        let e = anyhow::anyhow!("PowerShell exited with code 1: Exception from HRESULT: 0x8024402C");
        assert_eq!(search_error(&e), "Exception from HRESULT: 0x8024402C");
        let e = anyhow::anyhow!("PowerShell did not finish within 1800 seconds");
        assert_eq!(search_error(&e), "PowerShell did not finish within 1800 seconds");
    }

    #[test]
    fn install_command_only_passes_guids() {
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let ids = vec![
            "{0F8FAD5B-D9CB-469F-A165-70867728950E}".to_string(),
            "0f8fad5b-d9cb-469f-a165-70867728950e".to_string(),
            "git".to_string(),
            "x'; Restart-Computer; '".to_string(),
        ];
        let (cmd, rejected) =
            install_command(&permit, &ids, std::path::Path::new("C:\\tmp\\result.json")).expect("cmd");
        let env: std::collections::HashMap<_, _> = cmd.env.iter().cloned().collect();
        assert_eq!(env["KJ_UPDATE_IDS"], "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert_eq!(rejected, vec!["git".to_string(), "x'; Restart-Computer; '".to_string()]);
        // Nothing from the request reaches the command line.
        assert!(cmd.args.iter().all(|a| !a.contains("0f8fad5b")));
        assert!(cmd.raw_tail.is_none());
    }

    #[test]
    fn install_result_parses() {
        let r = parse_install_result(
            r#"{"updates":[{"update_id":"a","result":"installed","hresult":0,"reboot_required":true},{"update_id":"b","result":"not_found","hresult":null,"reboot_required":false}],"reboot_required":true}"#,
        )
        .expect("result");
        assert_eq!(r.updates.len(), 2);
        assert!(r.reboot_required);
        assert_eq!(r.updates[1].hresult, None);
    }
}
