//! Microsoft Defender: status, preferences, detections, policy, scans, and threat actions.
//!
//! PowerShell reports raw values; the mapping to and from the protocol's
//! vocabulary happens here in Rust where it can be tested.

use std::time::Duration;

use anyhow::{bail, Result};
use kajigger_common::policy::AntivirusPolicy;
use kajigger_common::validate::{clean_text, normalize_guid, parse_threat_key};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::proc::Command;
use crate::safety::SystemChange;
use silence::Answer;

/// Reads the registry values listed in `KJ_AV_PROBES` (the machine policies
/// that can keep a protection off, [`enable::PROBES`]) and returns those that
/// exist, by index. Shared by the inventory script and `av_enable`.
macro_rules! probes_ps {
    () => {
        r#"
function KjProbes {
    $out = @{}
    if (-not $env:KJ_AV_PROBES) { return $out }
    $list = @(($env:KJ_AV_PROBES | ConvertFrom-Json).probes)
    for ($i = 0; $i -lt $list.Count; $i++) {
        $key = [string]$list[$i].key
        $name = [string]$list[$i].name
        if ($key -notlike 'HKLM:\SOFTWARE\*') { continue }
        $item = KjTry { Get-ItemProperty -LiteralPath $key -Name $name }
        if ($item -and $null -ne $item.$name) {
            try { $out[[string]$i] = [int64]$item.$name } catch {}
        }
    }
    return $out
}
"#
    };
}

pub mod enable;
pub mod silence;

// ------------------------------------------------------------- inventory

const ANTIVIRUS_SCRIPT: &str = concat!(
    probes_ps!(),
    r#"
function KjMinutes($v) {
    if ($null -eq $v) { return $null }
    if ($v -is [timespan]) { return [int]$v.TotalMinutes }
    if ($v -is [datetime]) { return [int]$v.TimeOfDay.TotalMinutes }
    return $null
}
function KjList($v) {
    # The leading comma keeps the result an array even with zero or one entries.
    return ,@($v | Where-Object { $_ -and (([string]$_) -notlike 'N/A*') } | ForEach-Object { [string]$_ })
}
# The age of the definitions in days. Without definitions (Defender is not
# running, say) it reads as the largest number of its type, 65535 or
# 4294967295, which means "none" and not an age.
function KjAge($v) {
    if ($null -eq $v) { return $null }
    try { $n = [int64]$v } catch { return $null }
    if ($n -lt 0 -or $n -ge 65535) { return $null }
    return $n
}
# "Not installed" and "did not answer just now" are different things: the
# first is reported as no status, the second must not wipe what the server
# knows at once (see silence.rs).
$hasDefender = [bool](Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)
$statusError = $null
$status = $null
$s = $null
if ($hasDefender) {
    try { $s = Get-MpComputerStatus } catch { $statusError = [string]$_.Exception.Message }
    if (-not $s -and -not $statusError) { $statusError = 'Get-MpComputerStatus returned nothing' }
}
if ($s) {
    $status = @{
        am_service_enabled = [bool]$s.AMServiceEnabled
        antivirus_enabled = [bool]$s.AntivirusEnabled
        antispyware_enabled = [bool]$s.AntispywareEnabled
        realtime_enabled = [bool]$s.RealTimeProtectionEnabled
        behavior_monitor_enabled = [bool]$s.BehaviorMonitorEnabled
        ioav_enabled = [bool]$s.IoavProtectionEnabled
        nis_enabled = [bool]$s.NISEnabled
        tamper_protected = [bool]$s.IsTamperProtected
        running_mode = [string]$s.AMRunningMode
        engine_version = [string]$s.AMEngineVersion
        product_version = [string]$s.AMProductVersion
        signature_version = [string]$s.AntivirusSignatureVersion
        signature_updated_at = (KjDate $s.AntivirusSignatureLastUpdated)
        signature_age_days = (KjAge $s.AntivirusSignatureAge)
        quick_scan_at = (KjDate $s.QuickScanEndTime)
        full_scan_at = (KjDate $s.FullScanEndTime)
    }
}
$prefs = $null
$p = KjTry { Get-MpPreference }
# A setting that does not read as expected costs the settings, not the status.
if ($p) { try {
    $prefs = @{
        DisableRealtimeMonitoring = [bool]$p.DisableRealtimeMonitoring
        DisableBehaviorMonitoring = [bool]$p.DisableBehaviorMonitoring
        MAPSReporting = [int]$p.MAPSReporting
        SubmitSamplesConsent = [int]$p.SubmitSamplesConsent
        PUAProtection = [int]$p.PUAProtection
        EnableNetworkProtection = [int]$p.EnableNetworkProtection
        EnableControlledFolderAccess = [int]$p.EnableControlledFolderAccess
        DisableArchiveScanning = [bool]$p.DisableArchiveScanning
        DisableRemovableDriveScanning = [bool]$p.DisableRemovableDriveScanning
        DisableScanningNetworkFiles = [bool]$p.DisableScanningNetworkFiles
        DisableEmailScanning = [bool]$p.DisableEmailScanning
        ScanScheduleQuickScanTime = (KjMinutes $p.ScanScheduleQuickScanTime)
        ScanParameters = [int]$p.ScanParameters
        ScanScheduleDay = [int]$p.ScanScheduleDay
        ScanScheduleTime = (KjMinutes $p.ScanScheduleTime)
        SignatureUpdateInterval = [int]$p.SignatureUpdateInterval
        ScanAvgCPULoadFactor = [int]$p.ScanAvgCPULoadFactor
        ExclusionPath = (KjList $p.ExclusionPath)
        ExclusionExtension = (KjList $p.ExclusionExtension)
        ExclusionProcess = (KjList $p.ExclusionProcess)
        AsrIds = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ } | ForEach-Object { [string]$_ })
        AsrActions = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
        # Per-rule exclusions: rule ids and, in the same order, their folders joined with '|'.
        AsrExclusionIds = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions_Id | ForEach-Object { [string]$_ })
        AsrExclusionPaths = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions | ForEach-Object { [string]$_ })
        LowThreatDefaultAction = [int]$p.LowThreatDefaultAction
        ModerateThreatDefaultAction = [int]$p.ModerateThreatDefaultAction
        HighThreatDefaultAction = [int]$p.HighThreatDefaultAction
        SevereThreatDefaultAction = [int]$p.SevereThreatDefaultAction
    }
} catch { $prefs = $null } }
$other = @()
foreach ($a in @(KjTry { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct })) {
    if ($a) { $other += @{ name = [string]$a.displayName; state = [int64]$a.productState } }
}
@{ status = $status; preferences = $prefs; other = $other; has_defender = $hasDefender; status_error = $statusError; probes = (KjProbes) } | ConvertTo-Json -Depth 4 -Compress
"#
);

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawAntivirus {
    status: Option<Value>,
    preferences: Option<RawPreferences>,
    other: Vec<RawProduct>,
    /// The Defender cmdlets exist on this machine.
    has_defender: bool,
    /// Why `Get-MpComputerStatus` failed, when it did.
    status_error: Option<String>,
    /// Machine policy values that exist, by index in [`enable::PROBES`].
    probes: std::collections::BTreeMap<String, i64>,
}

impl RawAntivirus {
    /// Defender is installed but did not answer (its service or WMI provider
    /// is restarting, typically during a platform or definition update).
    fn defender_unresponsive(&self) -> bool {
        self.has_defender && self.status.is_none() && self.status_error.is_some()
    }

    /// Defender answered that it is not running. True for good when someone turned it off, and for a moment while it starts
    /// or replaces its own platform.
    fn defender_off(&self) -> bool {
        self.status.as_ref().is_some_and(|s| {
            let mode = s["running_mode"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
            mode.starts_with("not running") || s["am_service_enabled"] == false
        })
    }

    /// Whether an antivirus other than Defender is on.
    fn third_party_active(&self) -> bool {
        self.other
            .iter()
            .any(|p| !p.name.is_empty() && !is_defender_name(&p.name) && decode_product_state(p.state).0)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawProduct {
    name: String,
    state: i64,
}

/// PowerShell 5.1 turns a one-element list into a bare string and an empty
/// one into `null` or `{}` in some code paths; accept all of those as a list.
fn lenient_list<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::Array(items) => items
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Value::String(one) => vec![one],
        _ => Vec::new(),
    })
}

/// `Get-MpPreference` values as Defender names them.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RawPreferences {
    pub disable_realtime_monitoring: bool,
    pub disable_behavior_monitoring: bool,
    #[serde(rename = "MAPSReporting")]
    pub maps_reporting: i64,
    pub submit_samples_consent: i64,
    #[serde(rename = "PUAProtection")]
    pub pua_protection: i64,
    pub enable_network_protection: i64,
    pub enable_controlled_folder_access: i64,
    pub disable_archive_scanning: bool,
    pub disable_removable_drive_scanning: bool,
    pub disable_scanning_network_files: bool,
    pub disable_email_scanning: bool,
    pub scan_schedule_quick_scan_time: Option<i64>,
    pub scan_parameters: i64,
    pub scan_schedule_day: i64,
    pub scan_schedule_time: Option<i64>,
    pub signature_update_interval: i64,
    #[serde(rename = "ScanAvgCPULoadFactor")]
    pub scan_avg_cpu_load_factor: i64,
    #[serde(deserialize_with = "lenient_list")]
    pub exclusion_path: Vec<String>,
    #[serde(deserialize_with = "lenient_list")]
    pub exclusion_extension: Vec<String>,
    #[serde(deserialize_with = "lenient_list")]
    pub exclusion_process: Vec<String>,
    pub low_threat_default_action: i64,
    pub moderate_threat_default_action: i64,
    pub high_threat_default_action: i64,
    pub severe_threat_default_action: i64,
    /// Attack surface reduction rule ids and, in the same order, their actions.
    #[serde(rename = "AsrIds", deserialize_with = "lenient_list")]
    pub asr_ids: Vec<String>,
    #[serde(rename = "AsrActions", deserialize_with = "lenient_numbers")]
    pub asr_actions: Vec<i64>,
    /// Rules that have exclusions of their own and, in the same order, their
    /// folders joined with `|`.
    #[serde(rename = "AsrExclusionIds", deserialize_with = "lenient_list")]
    pub asr_exclusion_ids: Vec<String>,
    #[serde(rename = "AsrExclusionPaths", deserialize_with = "lenient_list")]
    pub asr_exclusion_paths: Vec<String>,
}

/// Like `lenient_list`, for numbers.
fn lenient_numbers<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<i64>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::Array(items) => items.iter().filter_map(Value::as_i64).collect(),
        Value::Number(one) => one.as_i64().into_iter().collect(),
        _ => Vec::new(),
    })
}

// ------------------------------------------------ attack surface reduction

/// Policy action to the number Defender uses.
pub fn asr_action_code(action: &str) -> Option<i64> {
    match action {
        "off" => Some(0),
        "block" => Some(1),
        "audit" => Some(2),
        "warn" => Some(6),
        _ => None,
    }
}

/// Defender's number to the protocol's action. 5 ("not configured") and
/// values this agent does not know are not reported.
pub fn asr_action_name(code: i64) -> Option<&'static str> {
    match code {
        0 => Some("off"),
        1 => Some("block"),
        2 => Some("audit"),
        6 => Some("warn"),
        _ => None,
    }
}

/// A rule id exactly as the protocol writes it: 36 characters, lowercase, no braces.
pub fn canonical_asr_id(key: &str) -> Option<String> {
    let trimmed = key.trim();
    let normalized = normalize_guid(trimmed)?;
    // Braces and other decorations are not part of the protocol's form.
    if trimmed.len() == 36 {
        Some(normalized)
    } else {
        None
    }
}

/// One rule to apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsrRule {
    pub id: String,
    pub action: i64,
}

/// Validates the policy's rules. Keys that are not GUIDs and actions that are
/// not known are skipped and reported; nothing unvalidated is passed on.
pub fn asr_settings(rules: &std::collections::BTreeMap<String, String>) -> (Vec<AsrRule>, Vec<String>) {
    let mut out: Vec<AsrRule> = Vec::new();
    let mut skipped = Vec::new();
    for (key, action) in rules.iter().take(500) {
        let Some(id) = canonical_asr_id(key) else {
            skipped.push("asr_rules: a key is not a rule GUID".to_string());
            continue;
        };
        let Some(code) = asr_action_code(action) else {
            skipped.push(format!("asr_rules.{id}: unknown action"));
            continue;
        };
        // The same rule written twice (different letter case) keeps the last value.
        out.retain(|r| r.id != id);
        out.push(AsrRule { id, action: code });
    }
    (out, skipped)
}

/// The machine's current rules for the `antivirus` inventory.
pub fn asr_inventory(ids: &[String], actions: &[i64]) -> Vec<Value> {
    let mut rules: Vec<(String, &'static str)> = ids
        .iter()
        .zip(actions.iter())
        .filter_map(|(id, code)| Some((normalize_guid(id)?, asr_action_name(*code)?)))
        .collect();
    rules.sort();
    rules.dedup_by(|a, b| a.0 == b.0);
    rules
        .into_iter()
        .map(|(id, action)| json!({ "id": id, "action": action }))
        .collect()
}

/// "Block executable files from running unless they meet a prevalence, age,
/// or trusted list criterion". Defender decides by how often and how long
/// Microsoft's cloud has seen a file, not by its signature: a new agent build
/// or ITKJ Remote module is blocked however it is signed.
pub const PREVALENCE_RULE: &str = "01443614-cd74-433a-b99e-2ecdc07bfc25";

/// The folders exempted from [`PREVALENCE_RULE`] (and from no other rule):
/// the agent's program folder, its private temporary folder (downloaded
/// builds and setup files), ITKJ Remote's program folder, and the folder the
/// module's setup file unpacks itself into under the service account's
/// profile. Only administrators and the system can write to any of them.
/// Each ends in `\`, the form Defender stores.
pub fn own_program_folders(agent_tmp_dir: &std::path::Path) -> Vec<String> {
    use kajigger_common::paths;
    let mut folders = vec![
        paths::install_dir(),
        agent_tmp_dir.to_path_buf(),
        paths::remote::install_dir(),
    ];
    folders.extend(paths::remote::setup_unpack_dir().filter(|dir| is_system_profile_dir(dir)));
    // The SYSTEM children's temporary folder (B-14): installers that Chocolatey downloads run from there.
    folders.extend(crate::systemp::root().map(std::path::Path::to_path_buf));
    folders
        .iter()
        .filter(|p| p.is_absolute())
        .map(|p| format!("{}\\", p.to_string_lossy().trim_end_matches(['\\', '/'])))
        .collect()
}

/// Whether `dir` lies in LocalSystem's own profile (`%SystemRoot%\System32\config\systemprofile`), which only
/// SYSTEM and administrators can write to. The setup file's unpack folder comes from `%LOCALAPPDATA%` of the account
/// the agent runs as; for the installed service that is this profile. Run by anybody else (a foreground run), it is
/// that person's own folder, where any program they start could put files, so it is not exempted.
fn is_system_profile_dir(dir: &std::path::Path) -> bool {
    let profile = crate::platform::system_program("config").join("systemprofile");
    let lower = |p: &std::path::Path| p.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    let (dir, profile) = (lower(dir), lower(&profile));
    dir.starts_with(&format!("{}\\", profile.trim_end_matches('\\'))) && !dir.contains("\\..")
}

/// What to do with the agent's own exclusions from [`PREVALENCE_RULE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsrExclusion {
    pub id: String,
    /// Folders to exempt (added when missing; added before the rules are set).
    pub add: Vec<String>,
    /// Folders to take out again (only when present; after the rules are set).
    pub remove: Vec<String>,
}

/// The folders are exempted while the policy itself puts the rule on block or
/// warn and allows it; otherwise the agent takes out the ones it would have
/// added. Exclusions anybody else made are never touched.
pub fn asr_exclusion(policy: &AntivirusPolicy, rules: &[AsrRule], folders: Vec<String>) -> AsrExclusion {
    let blocks = rules
        .iter()
        .any(|r| r.id == PREVALENCE_RULE && (r.action == 1 || r.action == 6));
    let (add, remove) = if policy.asr_allow_own_programs && blocks {
        (folders, Vec::new())
    } else {
        (Vec::new(), folders)
    };
    AsrExclusion {
        id: PREVALENCE_RULE.to_string(),
        add,
        remove,
    }
}

/// The machine's per-rule exclusions for the `antivirus` inventory:
/// `[{id, paths}]`, ids lowercase, sorted.
pub fn asr_exclusion_inventory(ids: &[String], paths: &[String]) -> Vec<Value> {
    let mut out: Vec<(String, Vec<String>)> = ids
        .iter()
        .zip(paths.iter())
        .filter_map(|(id, joined)| {
            let id = normalize_guid(id)?;
            let folders: Vec<String> = joined
                .split('|')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect();
            (!folders.is_empty()).then_some((id, folders))
        })
        .collect();
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out.into_iter()
        .map(|(id, paths)| json!({ "id": id, "paths": paths }))
        .collect()
}

const DAYS: [&str; 7] = [
    "sunday",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
];

fn three_state(value: i64) -> &'static str {
    // Defender's convention for PUA, network protection, and controlled folder access.
    match value {
        1 => "enabled",
        2 => "audit",
        _ => "disabled",
    }
}

fn three_state_code(text: &str) -> Option<i64> {
    match text {
        "disabled" => Some(0),
        "enabled" => Some(1),
        "audit" => Some(2),
        _ => None,
    }
}

fn threat_action_name(code: i64) -> &'static str {
    match code {
        1 => "clean",
        2 => "quarantine",
        3 => "remove",
        6 => "allow",
        8 => "user_defined",
        9 => "no_action",
        10 => "block",
        _ => "default",
    }
}

fn threat_action_code(name: &str) -> Option<i64> {
    match name {
        "clean" => Some(1),
        "quarantine" => Some(2),
        "remove" => Some(3),
        "allow" => Some(6),
        "no_action" => Some(9),
        "block" => Some(10),
        _ => None,
    }
}

fn minutes_to_hhmm(minutes: i64) -> String {
    let m = minutes.rem_euclid(24 * 60);
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// `HH:MM` to minutes after midnight.
pub fn hhmm_to_minutes(text: &str) -> Option<i64> {
    let (h, m) = text.trim().split_once(':')?;
    if h.len() > 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    if (0..24).contains(&h) && (0..60).contains(&m) {
        Some(h * 60 + m)
    } else {
        None
    }
}

/// Defender's current preferences in the shape of the policy (section 4.2).
pub fn preferences_to_policy_shape(p: &RawPreferences) -> Value {
    let quick_minutes = p.scan_schedule_quick_scan_time.unwrap_or(0);
    let full_enabled = p.scan_parameters == 2 && (0..=7).contains(&p.scan_schedule_day);
    let full_day = match p.scan_schedule_day {
        0 => "everyday",
        d @ 1..=7 => DAYS[(d - 1) as usize],
        _ => "never",
    };
    json!({
        "realtime_protection": !p.disable_realtime_monitoring,
        "behavior_monitoring": !p.disable_behavior_monitoring,
        "cloud_protection": match p.maps_reporting { 2 => "advanced", 1 => "basic", _ => "disabled" },
        "sample_submission": match p.submit_samples_consent { 1 => "safe", 2 => "never", 3 => "all", _ => "prompt" },
        "pua_protection": three_state(p.pua_protection),
        "network_protection": three_state(p.enable_network_protection),
        "controlled_folder_access": three_state(p.enable_controlled_folder_access),
        "scan_archives": !p.disable_archive_scanning,
        "scan_removable_drives": !p.disable_removable_drive_scanning,
        "scan_network_files": !p.disable_scanning_network_files,
        "scan_email": !p.disable_email_scanning,
        "quick_scan": { "enabled": quick_minutes != 0, "time": minutes_to_hhmm(quick_minutes) },
        "full_scan": {
            "enabled": full_enabled,
            "day": full_day,
            "time": minutes_to_hhmm(p.scan_schedule_time.unwrap_or(0)),
        },
        "signature_update_hours": p.signature_update_interval,
        "cpu_load_percent": p.scan_avg_cpu_load_factor,
        "exclusions": {
            "paths": p.exclusion_path,
            "extensions": p.exclusion_extension,
            "processes": p.exclusion_process,
        },
        "threat_actions": {
            "low": threat_action_name(p.low_threat_default_action),
            "moderate": threat_action_name(p.moderate_threat_default_action),
            "high": threat_action_name(p.high_threat_default_action),
            "severe": threat_action_name(p.severe_threat_default_action),
        },
    })
}

/// Decodes `AntiVirusProduct.productState`: (enabled, up to date).
pub fn decode_product_state(state: i64) -> (bool, bool) {
    let enabled = (state >> 12) & 0xF == 1;
    let up_to_date = (state >> 4) & 0xF == 0;
    (enabled, up_to_date)
}

fn is_defender_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("windows defender") || n.contains("microsoft defender")
}

/// The `antivirus` inventory section, and whether it only says that Defender did not answer or is not running: the running
/// agent does not send that at once (see [`silence`]).
pub async fn ask_antivirus() -> Result<Answer> {
    const ATTEMPTS: u32 = 4;
    let mut attempt = 1;
    loop {
        let probes = [("KJ_AV_PROBES", enable::probes_env())];
        let raw: RawAntivirus = crate::ps::run_json(ANTIVIRUS_SCRIPT, &probes, Duration::from_secs(120)).await?;
        if !raw.defender_unresponsive() {
            // With another product in charge, Defender is expected to be off.
            let off = raw.defender_off() && !raw.third_party_active();
            let report = antivirus_inventory(raw);
            return Ok(if off { Answer::Off(report) } else { Answer::Report(report) });
        }
        let reason = raw.status_error.clone().unwrap_or_default();
        if attempt >= ATTEMPTS {
            // With another product in charge, a silent Defender is expected.
            if raw.third_party_active() {
                return Ok(Answer::Report(antivirus_inventory(raw)));
            }
            return Ok(Answer::Silent {
                reason: reason.trim().to_string(),
                report: antivirus_inventory(raw),
            });
        }
        log::debug!(target: "defender", "Defender did not answer (attempt {attempt}): {}", reason.trim());
        attempt += 1;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

fn antivirus_inventory(raw: RawAntivirus) -> Value {
    let other: Vec<Value> = raw
        .other
        .iter()
        .filter(|p| !p.name.is_empty() && !is_defender_name(&p.name))
        .map(|p| {
            let (enabled, up_to_date) = decode_product_state(p.state);
            json!({ "name": p.name, "enabled": enabled, "up_to_date": up_to_date })
        })
        .collect();
    let silent = raw.defender_unresponsive();
    let product = if raw.status.is_some() || (silent && !raw.third_party_active()) {
        "Microsoft Defender".to_string()
    } else {
        other
            .first()
            .and_then(|p| p["name"].as_str())
            .unwrap_or("unknown")
            .to_string()
    };
    let mut report = json!({
        "product": product,
        "status": raw.status,
        "preferences": raw.preferences.as_ref().map(preferences_to_policy_shape),
        "asr_rules": raw
            .preferences
            .as_ref()
            .map(|p| asr_inventory(&p.asr_ids, &p.asr_actions))
            .unwrap_or_default(),
        "asr_exclusions": raw
            .preferences
            .as_ref()
            .map(|p| asr_exclusion_inventory(&p.asr_exclusion_ids, &p.asr_exclusion_paths))
            .unwrap_or_default(),
        "other_products": other,
        "policy_locks": enable::locks_inventory(&raw.probes),
    });
    if silent {
        // Tells "installed, but it does not answer" from "not installed".
        let why = clean_text(raw.status_error.as_deref().unwrap_or_default().trim(), 300, false);
        report["status_error"] = json!(why);
    }
    report
}

// ------------------------------------------------------------- detections

// Whoever plants files decides how many detections there are and how long their paths are (up to 32,767
// characters each). Unbounded, the output outgrew what the agent reads from a script, every poll failed, and no
// new threat was reported or isolated the machine. So only the newest 500 detections are kept, with clipped text
// and a budget for resource paths (see `map_detections` for the frame size this keeps). At most 20 of them per
// threat: otherwise dropping 500 copies of one test file right after a real detection would push the real one out
// of the list before the next poll, and it would never be reported or isolate the machine.
const THREATS_SCRIPT: &str = r#"
function KjClip($v, $n) {
    $s = [string]$v
    if ($s.Length -gt $n) { return $s.Substring(0, $n) }
    return $s
}
$available = [bool](Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)
$threats = @{}
foreach ($t in @(KjTry { Get-MpThreat })) { if ($t) { $threats[[string]$t.ThreatID] = $t } }
$cutoff = (Get-Date).AddDays(-30)
# Active as `map_threat_status` decides it. Active detections are kept ahead of every cut: a flood of test files that
# Defender quarantines at once must not push out one it has not dealt with.
function KjActive($d) {
    $s = [int]$d.ThreatStatusID
    if ($s -eq 1) { return $true }
    if (@(2, 3, 4, 5, 6) -contains $s -or ($s -ge 101 -and $s -le 199)) { return $false }
    $t = $threats[[string]$d.ThreatID]
    return [bool]($t -and $t.IsActive)
}
$order = @(@{ Expression = { KjActive $_ }; Descending = $true }, @{ Expression = { $_.InitialDetectionTime }; Descending = $true })
$recent = @(@(KjTry { Get-MpThreatDetection }) | Where-Object {
        $_ -and -not ($_.InitialDetectionTime -and ($_.InitialDetectionTime -lt $cutoff)) } |
    Sort-Object -Property $order |
    Group-Object -Property { [string]$_.ThreatID } | ForEach-Object { $_.Group | Select-Object -First 20 } |
    Sort-Object -Property $order | Select-Object -First 500)
$items = @()
# Characters of resource paths in all; the newest detections get theirs first.
$budget = 400000
foreach ($d in $recent) {
    $t = $threats[[string]$d.ThreatID]
    $res = @()
    foreach ($r in @($d.Resources | Where-Object { $_ } | Select-Object -First 20)) {
        if ($budget -le 0) { break }
        $c = KjClip $r 1024
        $budget -= $c.Length
        $res += $c
    }
    $items += @{
        threat_id = KjClip $d.ThreatID 32
        detection_id = KjClip $d.DetectionID 64
        name = if ($t) { KjClip $t.ThreatName 200 } else { '' }
        severity_id = if ($t) { [int]$t.SeverityID } else { -1 }
        category_id = if ($t) { [int]$t.CategoryID } else { -1 }
        is_active = if ($t) { [bool]$t.IsActive } else { $false }
        status_id = [int]$d.ThreatStatusID
        action_id = [int]$d.CleaningActionID
        resources = $res
        process_name = KjClip $d.ProcessName 260
        user_name = KjClip $d.DomainUser 128
        detected_at = (KjDate $d.InitialDetectionTime)
    }
}
@{ available = $available; items = $items } | ConvertTo-Json -Depth 4 -Compress
"#;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawThreats {
    available: bool,
    items: Vec<RawDetection>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct RawDetection {
    pub threat_id: String,
    pub detection_id: String,
    pub name: String,
    pub severity_id: i64,
    pub category_id: i64,
    pub is_active: bool,
    pub status_id: i64,
    pub action_id: i64,
    #[serde(deserialize_with = "lenient_list")]
    pub resources: Vec<String>,
    pub process_name: String,
    pub user_name: String,
    pub detected_at: Option<String>,
}

/// One entry of the `threats` inventory.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Threat {
    pub threat_key: String,
    pub name: String,
    pub severity: String,
    pub category: String,
    pub status: String,
    pub resources: Vec<String>,
    pub process_name: String,
    pub user_name: String,
    pub action: String,
    pub detected_at: Option<String>,
}

/// Defender `SeverityID` to the protocol's severity.
pub fn map_threat_severity(id: i64) -> &'static str {
    match id {
        1 => "low",
        2 => "moderate",
        4 => "high",
        5 => "severe",
        _ => "unknown",
    }
}

/// Defender `ThreatStatusID` to the protocol's status.
///
/// 1 detected, 2 cleaned, 3 quarantined, 4 removed, 5 allowed, 6 blocked,
/// 102 to 107 are the failed variants. "Blocked" means the item was stopped
/// before it could run or land, so it is reported as removed. An unknown
/// status counts as active only while Defender itself lists the threat as active.
pub fn map_threat_status(status_id: i64, is_active: bool) -> &'static str {
    match status_id {
        1 => "active",
        2 | 4 | 6 => "removed",
        3 => "quarantined",
        5 => "allowed",
        101..=199 => "failed",
        _ if is_active => "active",
        _ => "removed",
    }
}

/// Defender `CategoryID` to a lowercase name.
pub fn map_threat_category(id: i64) -> &'static str {
    match id {
        1 => "adware",
        2 => "spyware",
        3 => "password_stealer",
        4 => "trojan_downloader",
        5 => "worm",
        6 => "backdoor",
        7 => "remote_access_trojan",
        8 => "trojan",
        9 => "email_flooder",
        10 => "keylogger",
        11 => "dialer",
        12 => "monitoring_software",
        13 => "browser_modifier",
        19 => "joke_program",
        21 => "software_bundler",
        23 => "settings_modifier",
        27 => "potentially_unwanted_software",
        30 => "exploit",
        32 => "malware_creation_tool",
        34 => "tool",
        36 => "trojan_denial_of_service",
        37 => "trojan_dropper",
        38 => "trojan_mass_mailer",
        39 => "trojan_monitoring_software",
        40 => "trojan_proxy_server",
        42 => "virus",
        46 => "behavior",
        47 => "vulnerability",
        48 => "policy",
        50 => "ransomware",
        51 => "attack_surface_reduction",
        _ => "other",
    }
}

/// Bounds for the text of detections. Threat names, file paths, process and user names come from whoever
/// planted the file; they reach event messages, the agent's log, and the server. The `threats` inventory is one
/// frame and the server closes the connection on a frame over 4 MiB (and the durable copy would be sent again
/// after every reconnect), so 500 detections with these bounds stay near 3 MB even at four bytes per character.
const THREAT_NAME_CHARS: usize = 200;
const THREAT_PATH_CHARS: usize = 1024;
const THREAT_PROCESS_CHARS: usize = 260;
const THREAT_USER_CHARS: usize = 128;
/// Resources kept per detection (the script keeps no more either).
const THREAT_RESOURCES: usize = 20;
/// Characters of resource paths across all detections, newest detections first.
const THREAT_RESOURCE_BUDGET: usize = 400_000;
/// Detections kept per threat ID (the script keeps no more either).
const THREAT_DETECTIONS_PER_THREAT: usize = 20;

/// Converts raw detections to protocol entries, dropping malformed ones.
pub fn map_detections(raw: Vec<RawDetection>) -> Vec<Threat> {
    let text = |s: &str, max: usize| clean_text(s, max, false);
    let mut out: Vec<Threat> = raw
        .into_iter()
        .filter(|d| {
            !d.threat_id.is_empty()
                && d.threat_id.len() <= 18
                && d.threat_id.bytes().all(|c| c.is_ascii_digit())
                && !text(&d.detection_id, 64).is_empty()
        })
        .map(|d| {
            let name = text(&d.name, THREAT_NAME_CHARS);
            Threat {
                // A detection ID is a GUID, which cleaning leaves exactly as it is (the key must stay stable).
                threat_key: format!("{}:{}", d.threat_id, text(&d.detection_id, 64)),
                name: if name.is_empty() {
                    format!("Threat {}", d.threat_id)
                } else {
                    name
                },
                severity: map_threat_severity(d.severity_id).to_string(),
                category: map_threat_category(d.category_id).to_string(),
                status: map_threat_status(d.status_id, d.is_active).to_string(),
                resources: d
                    .resources
                    .iter()
                    .take(THREAT_RESOURCES)
                    .map(|r| text(r, THREAT_PATH_CHARS))
                    .filter(|r| !r.is_empty())
                    .collect(),
                process_name: text(&d.process_name, THREAT_PROCESS_CHARS),
                user_name: text(&d.user_name, THREAT_USER_CHARS),
                action: threat_action_name(d.action_id).to_string(),
                detected_at: d.detected_at.map(|t| text(&t, 32)),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.detected_at
            .cmp(&a.detected_at)
            .then_with(|| a.threat_key.cmp(&b.threat_key))
    });
    out.dedup_by(|a, b| a.threat_key == b.threat_key);
    // As in the script: active detections first (the sort is stable, so newest first among each), so a flood of
    // detections Defender already quarantined cannot push one it has not dealt with out of the list.
    out.sort_by_key(|t| t.status != "active");
    // As in the script: a flood of one threat must not push other threats out of the list.
    let mut per_threat: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    out.retain(|t| {
        let id = t.threat_key.split(':').next().unwrap_or_default().to_string();
        let seen = per_threat.entry(id).or_insert(0);
        *seen += 1;
        *seen <= THREAT_DETECTIONS_PER_THREAT
    });
    out.truncate(500);
    let mut budget = THREAT_RESOURCE_BUDGET;
    for threat in &mut out {
        let mut kept = 0;
        for r in &threat.resources {
            if budget == 0 {
                break;
            }
            budget = budget.saturating_sub(r.chars().count());
            kept += 1;
        }
        threat.resources.truncate(kept);
    }
    out
}

/// Defender's detection history for the last 30 days. `Ok(None)` when the
/// Defender cmdlets do not exist on this machine.
pub async fn detections() -> Result<Option<Vec<Threat>>> {
    let raw: RawThreats = crate::ps::run_json(THREATS_SCRIPT, &[], Duration::from_secs(120)).await?;
    if !raw.available {
        return Ok(None);
    }
    Ok(Some(map_detections(raw.items)))
}

/// The `threats` inventory section.
pub async fn collect_threats() -> Result<Value> {
    let items = detections().await?.unwrap_or_default();
    Ok(json!({ "items": items }))
}

// ----------------------------------------------------------------- policy

/// One `Set-MpPreference` parameter.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Setting {
    pub name: &'static str,
    /// `bool`, `int`, `time` (minutes after midnight), `list`, or `unset`.
    pub kind: &'static str,
    pub value: Value,
}

fn setting(name: &'static str, kind: &'static str, value: impl Into<Value>) -> Setting {
    Setting {
        name,
        kind,
        value: value.into(),
    }
}

fn clean_exclusions(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
        .take(500)
        .collect()
}

/// Translates the antivirus policy into Defender parameters. Values the agent
/// does not recognize are skipped (and reported) instead of guessed.
pub fn policy_settings(policy: &AntivirusPolicy) -> (Vec<Setting>, Vec<String>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    out.push(setting(
        "DisableRealtimeMonitoring",
        "bool",
        !policy.realtime_protection,
    ));
    out.push(setting(
        "DisableBehaviorMonitoring",
        "bool",
        !policy.behavior_monitoring,
    ));

    if let Some(v) = policy.cloud_protection.as_deref() {
        match v {
            "advanced" => out.push(setting("MAPSReporting", "int", 2)),
            "basic" => out.push(setting("MAPSReporting", "int", 1)),
            "disabled" => out.push(setting("MAPSReporting", "int", 0)),
            other => skipped.push(format!("cloud_protection: unknown value {other:?}")),
        }
    }
    if let Some(v) = policy.sample_submission.as_deref() {
        match v {
            "prompt" => out.push(setting("SubmitSamplesConsent", "int", 0)),
            "safe" => out.push(setting("SubmitSamplesConsent", "int", 1)),
            "never" => out.push(setting("SubmitSamplesConsent", "int", 2)),
            "all" => out.push(setting("SubmitSamplesConsent", "int", 3)),
            other => skipped.push(format!("sample_submission: unknown value {other:?}")),
        }
    }
    for (key, name, value) in [
        ("pua_protection", "PUAProtection", &policy.pua_protection),
        (
            "network_protection",
            "EnableNetworkProtection",
            &policy.network_protection,
        ),
        (
            "controlled_folder_access",
            "EnableControlledFolderAccess",
            &policy.controlled_folder_access,
        ),
    ] {
        if let Some(v) = value.as_deref() {
            match three_state_code(v) {
                Some(code) => out.push(setting(name, "int", code)),
                None => skipped.push(format!("{key}: unknown value {v:?}")),
            }
        }
    }

    out.push(setting("DisableArchiveScanning", "bool", !policy.scan_archives));
    out.push(setting(
        "DisableRemovableDriveScanning",
        "bool",
        !policy.scan_removable_drives,
    ));
    out.push(setting(
        "DisableScanningNetworkFiles",
        "bool",
        !policy.scan_network_files,
    ));
    out.push(setting("DisableEmailScanning", "bool", !policy.scan_email));

    if policy.quick_scan.enabled {
        match hhmm_to_minutes(&policy.quick_scan.time) {
            Some(m) => out.push(setting("ScanScheduleQuickScanTime", "time", m)),
            None => skipped.push(format!("quick_scan.time: not a time {:?}", policy.quick_scan.time)),
        }
    } else {
        out.push(setting("ScanScheduleQuickScanTime", "unset", Value::Null));
    }

    if policy.full_scan.enabled {
        let day = DAYS
            .iter()
            .position(|d| *d == policy.full_scan.day.to_ascii_lowercase())
            .map(|i| i as i64 + 1);
        let day = if policy.full_scan.day.eq_ignore_ascii_case("everyday") {
            Some(0)
        } else {
            day
        };
        match (day, hhmm_to_minutes(&policy.full_scan.time)) {
            (Some(day), Some(minutes)) => {
                out.push(setting("ScanParameters", "int", 2));
                out.push(setting("ScanScheduleDay", "int", day));
                out.push(setting("ScanScheduleTime", "time", minutes));
            }
            _ => skipped.push(format!(
                "full_scan: not a valid day and time ({:?}, {:?})",
                policy.full_scan.day, policy.full_scan.time
            )),
        }
    } else {
        // 8 = never run the scheduled scan.
        out.push(setting("ScanScheduleDay", "int", 8));
    }

    out.push(setting(
        "SignatureUpdateInterval",
        "int",
        policy.signature_update_hours.min(24),
    ));
    out.push(setting(
        "ScanAvgCPULoadFactor",
        "int",
        policy.cpu_load_percent.clamp(5, 100),
    ));

    out.push(setting(
        "ExclusionPath",
        "list",
        clean_exclusions(&policy.exclusions.paths),
    ));
    out.push(setting(
        "ExclusionExtension",
        "list",
        clean_exclusions(&policy.exclusions.extensions),
    ));
    out.push(setting(
        "ExclusionProcess",
        "list",
        clean_exclusions(&policy.exclusions.processes),
    ));

    for (key, name, value) in [
        ("low", "LowThreatDefaultAction", &policy.threat_actions.low),
        (
            "moderate",
            "ModerateThreatDefaultAction",
            &policy.threat_actions.moderate,
        ),
        ("high", "HighThreatDefaultAction", &policy.threat_actions.high),
        ("severe", "SevereThreatDefaultAction", &policy.threat_actions.severe),
    ] {
        match threat_action_code(value) {
            Some(code) => out.push(setting(name, "int", code)),
            None => skipped.push(format!("threat_actions.{key}: unknown value {value:?}")),
        }
    }
    (out, skipped)
}

/// Applies settings one at a time so that a single refusal (tamper protection,
/// a parameter this Windows build does not have) does not block the rest.
/// Names are checked against a fixed list on both sides.
const APPLY_SCRIPT: &str = r#"
$allowed = @('DisableRealtimeMonitoring','DisableBehaviorMonitoring','MAPSReporting','SubmitSamplesConsent','PUAProtection',
    'EnableNetworkProtection','EnableControlledFolderAccess','DisableArchiveScanning','DisableRemovableDriveScanning',
    'DisableScanningNetworkFiles','DisableEmailScanning','ScanScheduleQuickScanTime','ScanParameters','ScanScheduleDay',
    'ScanScheduleTime','SignatureUpdateInterval','ScanAvgCPULoadFactor','ExclusionPath','ExclusionExtension',
    'ExclusionProcess','LowThreatDefaultAction','ModerateThreatDefaultAction','HighThreatDefaultAction','SevereThreatDefaultAction')
$doc = [System.IO.File]::ReadAllText($env:KJ_AV_SETTINGS_FILE, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$applied = @()
$errors = @()
foreach ($s in @($doc.settings)) {
    $name = [string]$s.name
    if ($allowed -notcontains $name) { $errors += ($name + ': not an allowed setting'); continue }
    try {
        $splat = @{}
        switch ([string]$s.kind) {
            'bool' { $splat[$name] = [bool]$s.value; Set-MpPreference @splat }
            'int'  { $splat[$name] = [int]$s.value; Set-MpPreference @splat }
            'time' { $splat[$name] = [datetime]::Today.AddMinutes([int]$s.value); Set-MpPreference @splat }
            'unset' { $splat[$name] = $true; Remove-MpPreference @splat }
            'list' {
                $wanted = @($s.value | Where-Object { $_ } | ForEach-Object { [string]$_ })
                if ($wanted.Count -gt 0) {
                    $splat[$name] = $wanted
                    Set-MpPreference @splat
                } else {
                    $current = @((Get-MpPreference).$name | Where-Object { $_ -and (([string]$_) -notlike 'N/A*') })
                    if ($current.Count -gt 0) { $splat[$name] = $current; Remove-MpPreference @splat }
                }
            }
            default { throw 'unknown kind' }
        }
        $applied += $name
    } catch {
        $errors += ($name + ': ' + $_.Exception.Message)
    }
}
# Defender accepts some changes without an error and then ignores them (with
# tamper protection on, the default threat actions for example). Read the
# values back and say so instead of claiming success.
$final = KjTry { Get-MpPreference }
if ($final) {
    foreach ($s in @($doc.settings)) {
        $name = [string]$s.name
        if ($applied -notcontains $name) { continue }
        $actual = $final.$name
        $same = $true
        if ([string]$s.kind -eq 'bool') { $same = ([bool]$actual -eq [bool]$s.value) }
        elseif ([string]$s.kind -eq 'int') { $same = ([int]$actual -eq [int]$s.value) }
        if (-not $same) {
            $applied = @($applied | Where-Object { $_ -ne $name })
            $errors += ($name + ': Defender kept its own value (' + [string]$actual + '); tamper protection or another policy is in control')
        }
    }
}
# The agent's own exclusions from one rule. Defender keeps a rule's folders
# as one '|'-joined string; adding is idempotent, removing an absent folder
# fails, so both look first. Additions come before the rules are set, so a
# rule switched to block never stops the agent; removals come after.
function KjRuleExclusions($id) {
    $p = Get-MpPreference
    $ids = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions_Id)
    $vals = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if ([string]$ids[$i] -eq $id) { return @(([string]$vals[$i]) -split '\|' | Where-Object { $_ }) }
    }
    return @()
}
$x = $doc.asr_exclusion
$xid = [string]$x.id
$xchanged = $false
if ($x -and $xid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $errors += 'asr exclusion: not a rule id'; $x = $null }
if ($x -and @($x.add).Count -gt 0) {
    try {
        $have = KjRuleExclusions $xid
        foreach ($path in @($x.add)) {
            $path = [string]$path
            if ($path -notmatch '^[A-Za-z]:\\.*\\$') { $errors += ('asr exclusion ' + $path + ': not a folder'); continue }
            if ($have -contains $path) { continue }
            try {
                Add-MpPreference -AttackSurfaceReductionRules_RuleSpecificExclusions_Id $xid -AttackSurfaceReductionRules_RuleSpecificExclusions $path
                $applied += ('asr exclusion ' + $path)
                $xchanged = $true
            } catch { $errors += ('asr exclusion ' + $path + ': ' + $_.Exception.Message) }
        }
    } catch { $errors += ('asr exclusions: ' + $_.Exception.Message) }
}
# Attack surface reduction rules, one at a time: Add-MpPreference sets the
# listed rule and leaves every other rule on the machine as it is.
foreach ($r in @($doc.asr_rules)) {
    $id = [string]$r.id
    try {
        if ($id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { throw 'not a rule id' }
        $action = [int]$r.action
        if (@(0, 1, 2, 6) -notcontains $action) { throw 'not a rule action' }
        Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $action
        $applied += ('asr ' + $id)
    } catch {
        $errors += ('asr rule ' + $id + ': ' + $_.Exception.Message)
    }
}
if ($x -and @($x.remove).Count -gt 0) {
    try {
        $have = KjRuleExclusions $xid
        foreach ($path in @($x.remove)) {
            $path = [string]$path
            if ($have -notcontains $path) { continue }
            try {
                Remove-MpPreference -AttackSurfaceReductionRules_RuleSpecificExclusions_Id $xid -AttackSurfaceReductionRules_RuleSpecificExclusions $path
                $applied += ('asr exclusion removed ' + $path)
                $xchanged = $true
            } catch { $errors += ('asr exclusion ' + $path + ': ' + $_.Exception.Message) }
        }
    } catch { $errors += ('asr exclusions: ' + $_.Exception.Message) }
}
# Defender can stop enforcing a rule after several of its exclusions are
# removed in a row (seen on Windows 11 with platform 4.18.26100: the rule
# still reads as block but lets everything run), and setting the same value
# again does not wake it. Changing the rule's mode does, so after any change
# to its exclusions the rule goes briefly to another mode (audit, or off for
# a rule in audit) and back to what it was.
if ($x -and $xchanged) {
    try {
        $p = Get-MpPreference
        $ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { [string]$_ })
        $i = [array]::IndexOf([string[]]$ids, $xid)
        if ($i -ge 0) {
            $now = [int]@($p.AttackSurfaceReductionRules_Actions)[$i]
            if (@(1, 2, 6) -contains $now) {
                $via = if ($now -eq 2) { 0 } else { 2 }
                Add-MpPreference -AttackSurfaceReductionRules_Ids $xid -AttackSurfaceReductionRules_Actions $via
                Start-Sleep -Seconds 2
                Add-MpPreference -AttackSurfaceReductionRules_Ids $xid -AttackSurfaceReductionRules_Actions $now
                $applied += ('asr rule renewed ' + $xid)
            }
        }
    } catch { $errors += ('asr rule ' + $xid + ' could not be renewed: ' + $_.Exception.Message) }
}
@{ applied = $applied; errors = $errors } | ConvertTo-Json -Depth 3 -Compress
"#;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ApplyReport {
    pub applied: Vec<String>,
    pub errors: Vec<String>,
}

/// Defender's error while its service does not answer: it is starting, updating itself, or off.
const SERVICE_UNAVAILABLE: &str = "0x800106ba";

impl ApplyReport {
    /// Defender took nothing, or stopped answering on the way: worth another try soon. Single settings that it refuses
    /// (tamper protection, a value this Windows does not know) are not.
    pub fn failed(&self) -> bool {
        !self.errors.is_empty()
            && (self.applied.is_empty() || self.errors.iter().any(|e| e.to_ascii_lowercase().contains(SERVICE_UNAVAILABLE)))
    }
}

/// A file that is deleted when this value goes: also when a write fails half way, and when the future that owns it
/// is dropped (the agent stopping while PowerShell applies the policy).
struct RemovedOnDrop(std::path::PathBuf);

impl Drop for RemovedOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Applies the antivirus policy with `Set-MpPreference`. Requires the
/// safe-mode gate's permission; does nothing unless `manage` is true.
pub async fn apply_policy(
    _permit: &SystemChange,
    policy: &AntivirusPolicy,
    tmp_dir: &std::path::Path,
) -> Result<ApplyReport> {
    if !policy.manage {
        return Ok(ApplyReport::default());
    }
    let (settings, mut skipped) = policy_settings(policy);
    let (asr, asr_skipped) = asr_settings(&policy.asr_rules);
    skipped.extend(asr_skipped);
    let exclusion = asr_exclusion(policy, &asr, own_program_folders(tmp_dir));
    let mut doc = Map::new();
    doc.insert("settings".to_string(), serde_json::to_value(&settings)?);
    doc.insert("asr_rules".to_string(), serde_json::to_value(&asr)?);
    doc.insert("asr_exclusion".to_string(), serde_json::to_value(&exclusion)?);

    // Long exclusion or rule lists do not fit in an environment variable, so
    // the document travels in a file inside the agent's private directory.
    tokio::fs::create_dir_all(tmp_dir).await?;
    let file = RemovedOnDrop(tmp_dir.join(format!("defender-settings-{}.json", uuid::Uuid::new_v4().as_simple())));
    tokio::fs::write(&file.0, Value::Object(doc).to_string()).await?;
    let env = [("KJ_AV_SETTINGS_FILE", file.0.to_string_lossy().into_owned())];
    let result = crate::ps::run_json::<ApplyReport>(APPLY_SCRIPT, &env, Duration::from_secs(600)).await;
    drop(file);
    let mut report = result?;
    report.errors.extend(skipped);
    Ok(report)
}

// ------------------------------------------------------------------- jobs

const SCAN_SCRIPT: &str = r#"
$type = switch ($env:KJ_SCAN_TYPE) {
    'quick' { 'QuickScan' }
    'full' { 'FullScan' }
    'custom' { 'CustomScan' }
    default { throw 'unknown scan type' }
}
Write-Output ('Starting ' + $type + '...')
if ($type -eq 'CustomScan') {
    Start-MpScan -ScanType CustomScan -ScanPath $env:KJ_SCAN_PATH
} else {
    Start-MpScan -ScanType $type
}
Write-Output 'Scan finished.'
"#;

const UPDATE_SCRIPT: &str = r#"
Write-Output 'Updating security intelligence...'
Update-MpSignature
Write-Output 'Update finished.'
# Right after an update Defender's status provider can be busy for a moment;
# that must not turn a successful update into a failed job.
$s = KjTry { Get-MpComputerStatus }
if ($s) { Write-Output ('Signature version: ' + [string]$s.AntivirusSignatureVersion) }
"#;

/// Each step's effect is printed the moment it took effect. The job's output streams, and it is kept when the job
/// is stopped at its time limit or canceled, so a job cut off during the slow `Remove-MpThreat` (or after the
/// preference change, for `allow`) still says that the default action was set: its answer never understates what
/// was applied. The preference comes first because it decides what Defender does to this threat from now on,
/// `Remove-MpThreat` included.
const THREAT_ACTION_SCRIPT: &str = r#"
$id = [int64]$env:KJ_THREAT_ID
$action = switch ($env:KJ_ACTION) {
    'remove' { 3 }
    'quarantine' { 2 }
    'allow' { 6 }
    default { throw 'unknown action' }
}
Write-Output ('Setting the default action for threat ' + [string]$id + ' to ' + $env:KJ_ACTION + '...')
Add-MpPreference -ThreatIDDefaultAction_Ids $id -ThreatIDDefaultAction_Actions $action
Write-Output ('Applied: the default action for threat ' + [string]$id + ' is now ' + $env:KJ_ACTION + '.')
if ($action -ne 6) {
    Write-Output 'Asking Defender to act on the active threats now. This can take a while; the default action above stays set even if this step is stopped.'
    Remove-MpThreat
    Write-Output 'Defender applied its actions to the active threats.'
}
"#;

/// A path that starts with a drive letter (`C:\...`). Network paths (`\\server\share`) and device paths
/// (`\\?\`, `\\.\`) are refused: Defender, running as the computer, would sign in to whatever server the path
/// names, which hands that server the computer account's credentials to relay.
fn is_local_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
}

/// `Start-MpScan`. A custom scan needs an absolute path on a local drive.
pub fn scan_command(scan_type: &str, path: Option<&str>) -> Result<Command> {
    let mut env = vec![("KJ_SCAN_TYPE", scan_type.to_string())];
    match scan_type {
        "quick" | "full" => {}
        "custom" => {
            let p = path.unwrap_or_default();
            if p.is_empty() || p.len() > 1024 || p.chars().any(char::is_control) || !is_local_drive_path(p) {
                bail!("a custom scan needs an absolute path on a drive of the device (such as C:\\Users)");
            }
            env.push(("KJ_SCAN_PATH", p.to_string()));
        }
        _ => bail!("unknown scan type"),
    }
    Ok(crate::ps::command(SCAN_SCRIPT, &env).merged())
}

/// `Update-MpSignature`.
pub fn update_command() -> Command {
    crate::ps::command(UPDATE_SCRIPT, &[]).merged()
}

/// Sets the default action for one threat id and, for remove and quarantine,
/// has Defender act on the active threats.
pub fn threat_action_command(_permit: &SystemChange, threat_key: &str, action: &str) -> Result<Command> {
    let Some(key) = parse_threat_key(threat_key) else {
        bail!("invalid threat key")
    };
    if !matches!(action, "remove" | "quarantine" | "allow") {
        bail!("unknown threat action");
    }
    Ok(crate::ps::command(
        THREAT_ACTION_SCRIPT,
        &[
            ("KJ_THREAT_ID", key.threat_id.to_string()),
            ("KJ_ACTION", action.to_string()),
        ],
    )
    .merged())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;
    use kajigger_common::policy::PolicyConfig;

    fn permit() -> SystemChange {
        SafeMode::new(false).authorize("test").expect("permit")
    }

    fn find<'a>(settings: &'a [Setting], name: &str) -> Option<&'a Setting> {
        settings.iter().find(|s| s.name == name)
    }

    #[test]
    fn policy_translates_to_defender_parameters() {
        let policy = PolicyConfig::from_value(&json!({ "antivirus": {
            "manage": true, "realtime_protection": true, "behavior_monitoring": false, "cloud_protection": "advanced",
            "sample_submission": "safe", "pua_protection": "audit", "network_protection": "enabled",
            "controlled_folder_access": "disabled", "scan_archives": true, "scan_removable_drives": true,
            "quick_scan": { "enabled": true, "time": "12:30" },
            "full_scan": { "enabled": true, "day": "sunday", "time": "02:00" },
            "signature_update_hours": 4, "cpu_load_percent": 50,
            "exclusions": { "paths": ["C:\\Data", " "], "extensions": [], "processes": ["sql.exe"] },
            "threat_actions": { "low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "remove" }
        }}))
        .expect("policy")
        .antivirus;
        let (settings, skipped) = policy_settings(&policy);
        assert!(skipped.is_empty(), "{skipped:?}");
        let value = |name: &str| find(&settings, name).map(|s| s.value.clone());
        assert_eq!(value("DisableRealtimeMonitoring"), Some(json!(false)));
        assert_eq!(value("DisableBehaviorMonitoring"), Some(json!(true)));
        assert_eq!(value("MAPSReporting"), Some(json!(2)));
        assert_eq!(value("SubmitSamplesConsent"), Some(json!(1)));
        assert_eq!(value("PUAProtection"), Some(json!(2)));
        assert_eq!(value("EnableNetworkProtection"), Some(json!(1)));
        assert_eq!(value("EnableControlledFolderAccess"), Some(json!(0)));
        assert_eq!(value("DisableArchiveScanning"), Some(json!(false)));
        assert_eq!(value("DisableRemovableDriveScanning"), Some(json!(false)));
        assert_eq!(value("DisableScanningNetworkFiles"), Some(json!(true)));
        assert_eq!(value("ScanScheduleQuickScanTime"), Some(json!(750)));
        assert_eq!(value("ScanParameters"), Some(json!(2)));
        assert_eq!(value("ScanScheduleDay"), Some(json!(1)));
        assert_eq!(value("ScanScheduleTime"), Some(json!(120)));
        assert_eq!(value("ExclusionPath"), Some(json!(["C:\\Data"])));
        assert_eq!(
            value("ExclusionExtension"),
            Some(json!([])),
            "exclusions are replaced, so an empty list clears them"
        );
        assert_eq!(value("SevereThreatDefaultAction"), Some(json!(3)));
        assert_eq!(value("LowThreatDefaultAction"), Some(json!(2)));
    }

    #[test]
    fn absent_and_unknown_values_are_not_guessed() {
        let mut policy = AntivirusPolicy {
            manage: true,
            ..AntivirusPolicy::default()
        };
        let (settings, skipped) = policy_settings(&policy);
        assert!(skipped.is_empty());
        for name in [
            "MAPSReporting",
            "SubmitSamplesConsent",
            "PUAProtection",
            "EnableNetworkProtection",
            "EnableControlledFolderAccess",
        ] {
            assert!(
                find(&settings, name).is_none(),
                "{name} must be left alone when the policy does not set it"
            );
        }

        policy.cloud_protection = Some("maximum".into());
        policy.pua_protection = Some("on".into());
        policy.threat_actions.low = "explode".into();
        policy.quick_scan.time = "25:99".into();
        policy.full_scan.day = "someday".into();
        let (settings, skipped) = policy_settings(&policy);
        assert_eq!(skipped.len(), 5, "{skipped:?}");
        assert!(find(&settings, "MAPSReporting").is_none());
        assert!(find(&settings, "LowThreatDefaultAction").is_none());
        assert!(find(&settings, "ScanScheduleQuickScanTime").is_none());
        assert!(find(&settings, "ScanScheduleDay").is_none());
    }

    #[test]
    fn disabled_scans_are_turned_off() {
        let mut policy = AntivirusPolicy::default();
        policy.quick_scan.enabled = false;
        policy.full_scan.enabled = false;
        let (settings, _) = policy_settings(&policy);
        assert_eq!(
            find(&settings, "ScanScheduleQuickScanTime").map(|s| s.kind),
            Some("unset")
        );
        assert_eq!(
            find(&settings, "ScanScheduleDay").map(|s| s.value.clone()),
            Some(json!(8))
        );
        assert!(find(&settings, "ScanParameters").is_none());
    }

    #[test]
    fn every_setting_name_is_on_the_script_allowlist() {
        let (settings, _) = policy_settings(&AntivirusPolicy {
            cloud_protection: Some("basic".into()),
            sample_submission: Some("never".into()),
            pua_protection: Some("enabled".into()),
            network_protection: Some("enabled".into()),
            controlled_folder_access: Some("audit".into()),
            ..AntivirusPolicy::default()
        });
        for s in &settings {
            assert!(APPLY_SCRIPT.contains(&format!("'{}'", s.name)), "{}", s.name);
            assert!(["bool", "int", "time", "list", "unset"].contains(&s.kind));
        }
    }

    #[test]
    fn preferences_round_trip_through_the_policy_shape() {
        let raw: RawPreferences = serde_json::from_value(json!({
            "DisableRealtimeMonitoring": false, "DisableBehaviorMonitoring": true, "MAPSReporting": 2,
            "SubmitSamplesConsent": 1, "PUAProtection": 2, "EnableNetworkProtection": 1, "EnableControlledFolderAccess": 0,
            "DisableArchiveScanning": false, "DisableRemovableDriveScanning": true, "DisableScanningNetworkFiles": true,
            "DisableEmailScanning": true, "ScanScheduleQuickScanTime": 750, "ScanParameters": 2, "ScanScheduleDay": 1,
            "ScanScheduleTime": 120, "SignatureUpdateInterval": 4, "ScanAvgCPULoadFactor": 50,
            "ExclusionPath": ["C:\\Data"], "ExclusionExtension": [], "ExclusionProcess": [],
            "LowThreatDefaultAction": 2, "ModerateThreatDefaultAction": 2, "HighThreatDefaultAction": 2, "SevereThreatDefaultAction": 3
        }))
        .expect("raw");
        let shape = preferences_to_policy_shape(&raw);
        assert_eq!(shape["realtime_protection"], true);
        assert_eq!(shape["behavior_monitoring"], false);
        assert_eq!(shape["cloud_protection"], "advanced");
        assert_eq!(shape["sample_submission"], "safe");
        assert_eq!(shape["pua_protection"], "audit");
        assert_eq!(shape["network_protection"], "enabled");
        assert_eq!(shape["controlled_folder_access"], "disabled");
        assert_eq!(shape["quick_scan"], json!({"enabled": true, "time": "12:30"}));
        assert_eq!(
            shape["full_scan"],
            json!({"enabled": true, "day": "sunday", "time": "02:00"})
        );
        assert_eq!(shape["exclusions"]["paths"], json!(["C:\\Data"]));
        assert_eq!(shape["threat_actions"]["severe"], "remove");

        // The reported shape parses as a policy and produces the same parameters again.
        let mut as_policy: AntivirusPolicy = serde_json::from_value(shape).expect("policy shape");
        as_policy.manage = true;
        let (settings, skipped) = policy_settings(&as_policy);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(
            find(&settings, "ScanScheduleQuickScanTime").map(|s| s.value.clone()),
            Some(json!(750))
        );
        assert_eq!(
            find(&settings, "PUAProtection").map(|s| s.value.clone()),
            Some(json!(2))
        );
    }

    #[test]
    fn powershell_list_quirks_are_tolerated() {
        let raw: RawPreferences = serde_json::from_value(json!({
            "ExclusionPath": "OnePath", "ExclusionExtension": {}, "ExclusionProcess": null
        }))
        .expect("raw");
        assert_eq!(raw.exclusion_path.len(), 1);
        assert!(raw.exclusion_extension.is_empty() && raw.exclusion_process.is_empty());
        let d: RawDetection =
            serde_json::from_value(json!({"threat_id": "1", "resources": "file:x"})).expect("detection");
        assert_eq!(d.resources.len(), 1);
    }

    #[test]
    fn times() {
        assert_eq!(hhmm_to_minutes("00:00"), Some(0));
        assert_eq!(hhmm_to_minutes("2:05"), Some(125));
        assert_eq!(hhmm_to_minutes("23:59"), Some(1439));
        for bad in ["24:00", "12:60", "noon", "12", "1:2:3", "-1:00", "12:5"] {
            assert_eq!(hhmm_to_minutes(bad), None, "{bad}");
        }
        assert_eq!(minutes_to_hhmm(750), "12:30");
    }

    #[test]
    fn third_party_products() {
        // 397568 = 0x061100: enabled and up to date. 393472 = 0x060100: disabled. 397584 = 0x061110: out of date.
        assert_eq!(decode_product_state(397568), (true, true));
        assert_eq!(decode_product_state(393472), (false, true));
        assert_eq!(decode_product_state(397584), (true, false));

        let inv = antivirus_inventory(RawAntivirus {
            status: None,
            preferences: None,
            has_defender: false,
            status_error: None,
            probes: Default::default(),
            other: vec![
                RawProduct {
                    name: "Windows Defender".into(),
                    state: 393472,
                },
                RawProduct {
                    name: "Acme AV".into(),
                    state: 397568,
                },
            ],
        });
        assert_eq!(inv["product"], "Acme AV");
        assert!(inv["status"].is_null());
        assert_eq!(
            inv["other_products"],
            json!([{"name": "Acme AV", "enabled": true, "up_to_date": true}])
        );

        let inv = antivirus_inventory(RawAntivirus {
            status: Some(json!({"antivirus_enabled": true})),
            ..Default::default()
        });
        assert_eq!(inv["product"], "Microsoft Defender");
    }

    #[test]
    fn own_folders_are_exempted_only_while_the_policy_blocks_the_prevalence_rule() {
        let folders = || vec!["C:\\A\\".to_string(), "C:\\B b\\".to_string()];
        let rule = |action: i64| AsrRule {
            id: PREVALENCE_RULE.to_string(),
            action,
        };
        let other = AsrRule {
            id: "d4f940ab-401b-4efc-aadc-ad5f3c50688a".to_string(),
            action: 1,
        };
        let policy = AntivirusPolicy::default();
        assert!(
            policy.asr_allow_own_programs,
            "allowed unless the policy says otherwise"
        );
        for action in [1, 6] {
            let x = asr_exclusion(&policy, &[other.clone(), rule(action)], folders());
            assert_eq!(x.id, PREVALENCE_RULE);
            assert_eq!(x.add, folders(), "action {action}");
            assert!(x.remove.is_empty());
        }
        // Audit, off, or a rule the policy does not manage: the agent's own
        // folders are taken out again (and only those).
        for rules in [vec![rule(2)], vec![rule(0)], vec![other.clone()], vec![]] {
            let x = asr_exclusion(&policy, &rules, folders());
            assert!(x.add.is_empty(), "{rules:?}");
            assert_eq!(x.remove, folders());
        }
        let refused = AntivirusPolicy {
            asr_allow_own_programs: false,
            ..AntivirusPolicy::default()
        };
        let x = asr_exclusion(&refused, &[rule(1)], folders());
        assert!(x.add.is_empty());
        assert_eq!(x.remove, folders());
    }

    #[test]
    fn own_folders_are_absolute_folders_in_defenders_form() {
        let tmp = if cfg!(windows) {
            std::path::PathBuf::from(r"C:\ProgramData\ITKJ\Endpoint Agent\tmp\")
        } else {
            std::path::PathBuf::from("/var/lib/itkj-agent/tmp")
        };
        let folders = own_program_folders(&tmp);
        assert!(folders.len() >= 3, "{folders:?}");
        for f in &folders {
            assert!(f.ends_with('\\') && !f.ends_with("\\\\"), "{f}");
        }
        if cfg!(windows) {
            assert!(
                folders.contains(&r"C:\ProgramData\ITKJ\Endpoint Agent\tmp\".to_string()),
                "{folders:?}"
            );
            assert!(
                folders.iter().any(|f| f.ends_with(r"\ITKJ\Endpoint Agent\")),
                "{folders:?}"
            );
            assert!(folders.iter().any(|f| f.ends_with(r"\ITKJ-Remote\")), "{folders:?}");
            for f in &folders {
                assert!(f.as_bytes()[1] == b':' && f.as_bytes()[2] == b'\\', "{f}");
            }
        }
    }

    #[test]
    fn per_rule_exclusions_are_reported() {
        let raw: RawPreferences = serde_json::from_value(json!({
            "AsrExclusionIds": ["01443614-CD74-433A-B99E-2ECDC07BFC25", "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "junk"],
            "AsrExclusionPaths": ["C:\\A\\|C:\\B b\\", "C:\\C\\", "C:\\D\\"]
        }))
        .unwrap();
        assert_eq!(
            asr_exclusion_inventory(&raw.asr_exclusion_ids, &raw.asr_exclusion_paths),
            vec![
                json!({"id": PREVALENCE_RULE, "paths": ["C:\\A\\", "C:\\B b\\"]}),
                json!({"id": "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "paths": ["C:\\C\\"]}),
            ]
        );
        // PowerShell 5.1 sends a single entry as a bare string; no exclusions at all as nulls.
        let one: RawPreferences = serde_json::from_value(json!({
            "AsrExclusionIds": PREVALENCE_RULE, "AsrExclusionPaths": "C:\\A\\"
        }))
        .unwrap();
        assert_eq!(
            asr_exclusion_inventory(&one.asr_exclusion_ids, &one.asr_exclusion_paths).len(),
            1
        );
        let none: RawPreferences = serde_json::from_value(json!({
            "AsrExclusionIds": [""], "AsrExclusionPaths": [""]
        }))
        .unwrap();
        assert!(asr_exclusion_inventory(&none.asr_exclusion_ids, &none.asr_exclusion_paths).is_empty());
    }

    #[test]
    fn asr_actions_map_both_ways() {
        for (name, code) in [("off", 0), ("block", 1), ("audit", 2), ("warn", 6)] {
            assert_eq!(asr_action_code(name), Some(code));
            assert_eq!(asr_action_name(code), Some(name));
        }
        for bad in ["", "Block", "enabled", "5", "disable"] {
            assert_eq!(asr_action_code(bad), None, "{bad:?}");
        }
        for unreported in [5, 3, 4, 7, -1, 100] {
            assert_eq!(asr_action_name(unreported), None, "{unreported}");
        }
    }

    #[test]
    fn asr_rule_ids_must_be_plain_guids() {
        assert_eq!(
            canonical_asr_id("56A863A9-875E-4185-98A7-B882C64B5CE5").as_deref(),
            Some("56a863a9-875e-4185-98a7-b882c64b5ce5")
        );
        assert_eq!(
            canonical_asr_id(" 56a863a9-875e-4185-98a7-b882c64b5ce5 ").as_deref(),
            Some("56a863a9-875e-4185-98a7-b882c64b5ce5")
        );
        for bad in [
            "",
            "56a863a9",
            "{56a863a9-875e-4185-98a7-b882c64b5ce5}",
            "56a863a9-875e-4185-98a7-b882c64b5ce5,d4f940ab-401b-4efc-aadc-ad5f3c50688a",
            "56a863a9-875e-4185-98a7-b882c64b5ce5; Set-MpPreference -DisableRealtimeMonitoring 1",
            "56a863a9-875e-4185-98a7-b882c64b5ceg",
            "56a863a9875e418598a7b882c64b5ce5",
            "$(calc)",
        ] {
            assert_eq!(canonical_asr_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn asr_policy_is_validated_rule_by_rule() {
        let mut rules = std::collections::BTreeMap::new();
        rules.insert("56a863a9-875e-4185-98a7-b882c64b5ce5".to_string(), "block".to_string());
        rules.insert("D4F940AB-401B-4EFC-AADC-AD5F3C50688A".to_string(), "audit".to_string());
        rules.insert("3b576869-a4ec-4529-8536-b80a7769e899".to_string(), "off".to_string());
        rules.insert("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84".to_string(), "warn".to_string());
        // A GUID this agent has never heard of is passed through: Microsoft adds rules.
        rules.insert("11111111-2222-3333-4444-555555555555".to_string(), "audit".to_string());
        rules.insert("not-a-guid; calc".to_string(), "block".to_string());
        rules.insert(
            "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2".to_string(),
            "obliterate".to_string(),
        );
        let (applied, skipped) = asr_settings(&rules);
        assert_eq!(applied.len(), 5);
        assert_eq!(skipped.len(), 2);
        let find = |id: &str| applied.iter().find(|r| r.id == id).map(|r| r.action);
        assert_eq!(find("56a863a9-875e-4185-98a7-b882c64b5ce5"), Some(1));
        assert_eq!(
            find("d4f940ab-401b-4efc-aadc-ad5f3c50688a"),
            Some(2),
            "ids are lowercased"
        );
        assert_eq!(find("3b576869-a4ec-4529-8536-b80a7769e899"), Some(0));
        assert_eq!(find("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"), Some(6));
        assert_eq!(find("11111111-2222-3333-4444-555555555555"), Some(2));
        assert!(skipped.iter().all(|s| !s.contains("calc")), "a bad key is never echoed");
        // Every id that reaches the script matches the script's own pattern.
        for rule in &applied {
            assert_eq!(rule.id.len(), 36);
            assert!(rule
                .id
                .bytes()
                .all(|c| c == b'-' || (c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));
            assert!([0, 1, 2, 6].contains(&rule.action));
        }
        assert_eq!(asr_settings(&std::collections::BTreeMap::new()), (vec![], vec![]));
    }

    #[test]
    fn asr_inventory_reports_what_the_machine_has() {
        let ids = vec![
            "D4F940AB-401B-4EFC-AADC-AD5F3C50688A".to_string(),
            "56a863a9-875e-4185-98a7-b882c64b5ce5".to_string(),
            "3b576869-a4ec-4529-8536-b80a7769e899".to_string(),
            "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84".to_string(),
            "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2".to_string(),
            "garbage".to_string(),
        ];
        let actions = vec![2, 1, 5, 6, 0, 1];
        assert_eq!(
            asr_inventory(&ids, &actions),
            vec![
                json!({"id": "56a863a9-875e-4185-98a7-b882c64b5ce5", "action": "block"}),
                json!({"id": "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "action": "warn"}),
                json!({"id": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "action": "off"}),
                json!({"id": "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "action": "audit"}),
            ],
            "sorted, lowercase, action 5 and non-GUIDs left out"
        );
        assert!(asr_inventory(&[], &[]).is_empty());
        // Lists of different length: only complete pairs count.
        assert_eq!(asr_inventory(&ids, &[2]).len(), 1);

        let raw: RawPreferences = serde_json::from_value(json!({
            "AsrIds": "56a863a9-875e-4185-98a7-b882c64b5ce5", "AsrActions": 1
        }))
        .expect("PowerShell may flatten one-element lists");
        assert_eq!(raw.asr_ids.len(), 1);
        assert_eq!(raw.asr_actions, vec![1]);
        let inv = antivirus_inventory(RawAntivirus {
            status: Some(json!({})),
            preferences: Some(raw),
            ..Default::default()
        });
        assert_eq!(
            inv["asr_rules"],
            json!([{"id": "56a863a9-875e-4185-98a7-b882c64b5ce5", "action": "block"}])
        );
        let none = antivirus_inventory(RawAntivirus::default());
        assert_eq!(none["asr_rules"], json!([]));
    }

    #[test]
    fn a_silent_defender_is_told_apart_from_a_missing_one() {
        let raw = |has_defender, status: Option<Value>, error: Option<&str>| RawAntivirus {
            status,
            has_defender,
            status_error: error.map(str::to_string),
            ..Default::default()
        };
        assert!(raw(true, None, Some("Provider load failure")).defender_unresponsive());
        assert!(
            !raw(false, None, None).defender_unresponsive(),
            "no Defender on this machine"
        );
        assert!(!raw(true, Some(json!({})), None).defender_unresponsive());
        let mut with_other = raw(true, None, Some("x"));
        with_other.other = vec![
            RawProduct {
                name: "Acme AV".into(),
                state: 397568,
            },
            RawProduct {
                name: "Windows Defender".into(),
                state: 0,
            },
        ];
        assert!(with_other.third_party_active());
        with_other.other[0].state = 393472;
        assert!(!with_other.third_party_active(), "a product that is off protects nothing");
    }

    #[test]
    fn a_silent_defender_is_reported_as_silent() {
        let silent = |other: Vec<RawProduct>| {
            antivirus_inventory(RawAntivirus {
                has_defender: true,
                status_error: Some("The service\r\ncannot be started 0x800106ba ".into()),
                other,
                ..Default::default()
            })
        };
        let report = silent(vec![]);
        assert_eq!(report["product"], "Microsoft Defender");
        assert!(report["status"].is_null());
        let why = report["status_error"].as_str().expect("why");
        assert!(why.contains("0x800106ba") && !why.contains('\n'), "{why:?}");
        let acme = || RawProduct {
            name: "Acme AV".into(),
            state: 397568,
        };
        assert_eq!(silent(vec![acme()])["product"], "Acme AV");
        // Defender that answers, or is not installed, has no error to report.
        for raw in [
            RawAntivirus::default(),
            RawAntivirus {
                has_defender: true,
                status: Some(json!({})),
                ..Default::default()
            },
        ] {
            assert!(antivirus_inventory(raw).get("status_error").is_none());
        }
    }

    /// Runs the inventory script with stand-ins for the Defender cmdlets, so nothing is asked of this machine's Defender.
    #[cfg(windows)]
    async fn inventory_with(stand_ins: &str) -> RawAntivirus {
        let script: &'static str = Box::leak(format!("{stand_ins}\n{ANTIVIRUS_SCRIPT}").into_boxed_str());
        crate::ps::run_json(script, &[], Duration::from_secs(120))
            .await
            .expect("the script prints a report")
    }

    #[cfg(windows)]
    const STATUS_STAND_IN: &str = r#"
function Get-CimInstance { }
function Get-MpPreference { [pscustomobject]@{ MAPSReporting = [byte]2; ScanAvgCPULoadFactor = [byte]50 } }
function Get-MpComputerStatus {
    [pscustomobject]@{
        AMServiceEnabled = $on; AntivirusEnabled = $on; AntispywareEnabled = $on; RealTimeProtectionEnabled = $on
        BehaviorMonitorEnabled = $on; IoavProtectionEnabled = $on; NISEnabled = $on; IsTamperProtected = $false
        AMRunningMode = $mode; AMEngineVersion = '0.0.0.0'; AMProductVersion = '4.18.1.1'
        AntivirusSignatureVersion = '0.0.0.0'; AntivirusSignatureLastUpdated = $null; AntivirusSignatureAge = $age
        QuickScanEndTime = $null; FullScanEndTime = $null
    }
}
"#;

    #[test]
    fn preferences_that_defender_did_not_take_count_as_failed() {
        let report = |applied: &[&str], errors: &[&str]| ApplyReport {
            applied: applied.iter().map(|s| s.to_string()).collect(),
            errors: errors.iter().map(|s| s.to_string()).collect(),
        };
        let busy = "MAPSReporting: Operation failed with the following error: 0x800106BA. Operation: Set-MpPreference.";
        let refused = "HighThreatDefaultAction: Defender kept its own value (0); tamper protection or another policy is in control";
        assert!(report(&[], &[busy, busy]).failed());
        assert!(report(&["PUAProtection"], &[busy]).failed(), "it stopped answering on the way");
        assert!(report(&[], &[refused]).failed(), "nothing at all was taken");
        assert!(!report(&["PUAProtection"], &[refused]).failed());
        assert!(!report(&["PUAProtection"], &[]).failed());
        assert!(!report(&[], &[]).failed());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_defender_that_is_not_running_is_reported() {
        for age in ["[uint32]4294967295", "[uint32]65535", "[uint16]65535", "$null"] {
            let raw = inventory_with(&format!(
                "$on = $false; $mode = 'Not running'; $age = {age}{STATUS_STAND_IN}"
            ))
            .await;
            assert!(!raw.defender_unresponsive(), "{age}: {:?}", raw.status_error);
            assert!(raw.defender_off());
            let report = antivirus_inventory(raw);
            assert_eq!(report["product"], "Microsoft Defender");
            assert_eq!(report["status"]["antivirus_enabled"], json!(false));
            assert_eq!(report["status"]["running_mode"], "Not running");
            assert!(report["status"]["signature_age_days"].is_null(), "{age}: {report}");
        }
        let raw = inventory_with(&format!(
            "$on = $true; $mode = 'Normal'; $age = [uint32]3{STATUS_STAND_IN}"
        ))
        .await;
        assert!(!raw.defender_off());
        let report = antivirus_inventory(raw);
        assert_eq!(report["status"]["signature_age_days"], json!(3));
        assert_eq!(report["status"]["realtime_enabled"], json!(true));
        assert_eq!(report["preferences"]["cloud_protection"], "advanced");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_defender_that_does_not_answer_is_told_from_one_that_does() {
        for answer in ["throw 'Operation failed: 0x800106ba'", "return"] {
            let raw = inventory_with(&format!(
                "function Get-CimInstance {{ }}\nfunction Get-MpPreference {{ throw 'x' }}\nfunction Get-MpComputerStatus {{ {answer} }}"
            ))
            .await;
            assert!(raw.defender_unresponsive(), "{answer}");
        }
        // A setting that cannot be read costs the settings, not the status.
        let raw = inventory_with(&format!(
            "$on = $true; $mode = 'Normal'; $age = [uint32]0{STATUS_STAND_IN}
             function Get-MpPreference {{ [pscustomobject]@{{ ScanParameters = [uint32]4294967295 }} }}"
        ))
        .await;
        assert!(raw.status.is_some() && raw.preferences.is_none());
    }

    #[test]
    fn detections_map_to_protocol_values() {
        let raw = vec![
            RawDetection {
                threat_id: "2147735503".into(),
                detection_id: "{0F8FAD5B-D9CB-469F-A165-70867728950E}".into(),
                name: "Trojan:Win32/Test".into(),
                severity_id: 5,
                category_id: 8,
                is_active: true,
                status_id: 1,
                action_id: 2,
                resources: vec!["file:_C:\\x.exe".into()],
                process_name: "x.exe".into(),
                user_name: "CORP\\jo".into(),
                detected_at: Some("2026-01-02T00:00:00Z".into()),
            },
            RawDetection {
                threat_id: "12".into(),
                detection_id: "{g}".into(),
                status_id: 3,
                severity_id: 2,
                ..Default::default()
            },
            RawDetection {
                threat_id: "bad id".into(),
                detection_id: "{g}".into(),
                ..Default::default()
            },
            RawDetection {
                threat_id: "13".into(),
                detection_id: String::new(),
                ..Default::default()
            },
        ];
        let threats = map_detections(raw);
        assert_eq!(threats.len(), 2);
        let t = &threats[0];
        assert_eq!(t.threat_key, "2147735503:{0F8FAD5B-D9CB-469F-A165-70867728950E}");
        assert_eq!(
            (
                t.severity.as_str(),
                t.category.as_str(),
                t.status.as_str(),
                t.action.as_str()
            ),
            ("severe", "trojan", "active", "quarantine")
        );
        assert!(
            parse_threat_key(&t.threat_key).is_some(),
            "the key the agent reports is one it accepts back"
        );
        assert_eq!(threats[1].status, "quarantined");
        assert_eq!(threats[1].name, "Threat 12");
    }

    /// Detection text comes from whoever planted the file: no forged log lines, and a flood of detections with
    /// long paths still fits in one frame the server accepts (4 MiB).
    /// A local user can create detections at will (test files). Hundreds of copies of one test file dropped right
    /// after a real detection must not push the real one out of the list before the next poll sees it.
    #[test]
    fn a_flood_of_one_threat_cannot_bury_another() {
        let detection = |threat: u32, i: u32, second: u32| RawDetection {
            threat_id: threat.to_string(),
            detection_id: format!("{{0F8FAD5B-D9CB-469F-A165-{:012X}}}", i),
            name: format!("Threat {threat}"),
            severity_id: 5,
            is_active: true,
            status_id: 1,
            detected_at: Some(format!("2026-12-05T10:{:02}:{:02}Z", second / 60, second % 60)),
            ..Default::default()
        };
        let mut raw = vec![detection(2_147_700_000, 0, 0)];
        raw.extend((1..=900).map(|i| detection(2_147_519_003, i, i)));
        let threats = map_detections(raw);
        assert!(
            threats.iter().any(|t| t.threat_key.starts_with("2147700000:")),
            "the real threat is kept"
        );
        assert_eq!(
            threats
                .iter()
                .filter(|t| t.threat_key.starts_with("2147519003:"))
                .count(),
            THREAT_DETECTIONS_PER_THREAT
        );
        assert!(
            THREATS_SCRIPT.contains("Select-Object -First 20 }"),
            "the script keeps the same number per threat"
        );
    }

    /// The same with many threats: test files of 30 different threats, 20 each, which Defender quarantined at once,
    /// arrive after one detection Defender has not dealt with. The active one stays in the list.
    #[test]
    fn a_flood_of_quarantined_threats_cannot_bury_an_active_one() {
        let detection = |threat: u32, i: u32, second: u32, status_id: i64| RawDetection {
            threat_id: threat.to_string(),
            detection_id: format!("{{0F8FAD5B-D9CB-469F-A165-{:012X}}}", i),
            name: format!("Threat {threat}"),
            severity_id: 5,
            is_active: status_id == 1,
            status_id,
            detected_at: Some(format!(
                "2026-12-05T{:02}:{:02}:{:02}Z",
                second / 3600,
                second / 60 % 60,
                second % 60
            )),
            ..Default::default()
        };
        let mut raw = vec![detection(2_147_700_000, 0, 0, 1)];
        for threat in 0..30u32 {
            raw.extend((0..20).map(|i| detection(2_147_519_000 + threat, 1 + threat * 20 + i, 1 + threat * 20 + i, 3)));
        }
        let threats = map_detections(raw);
        assert_eq!(threats.len(), 500);
        assert!(
            threats
                .iter()
                .any(|t| t.threat_key.starts_with("2147700000:") && t.status == "active"),
            "the active detection is kept"
        );
        assert_eq!(threats[0].status, "active", "active detections come first");
        assert!(
            THREATS_SCRIPT.contains("Sort-Object -Property $order"),
            "the script orders the same way"
        );
    }

    #[test]
    fn hostile_detections_are_cleaned_and_bounded() {
        let one = |i: u32| RawDetection {
            threat_id: format!("{}", 1000 + i),
            detection_id: format!("{{0F8FAD5B-D9CB-469F-A165-{:012X}}}", i),
            name: format!("Evil\r\n2026-12-05 INFO forged line\u{202E}{}", "&".repeat(5000)),
            severity_id: 5,
            is_active: true,
            status_id: 1,
            // Four bytes per character in UTF-8, the worst case for the frame size.
            resources: (0..21)
                .map(|_| format!("file:_C:\\{}", "\u{10348}".repeat(1100)))
                .collect(),
            process_name: "p\n".repeat(200),
            user_name: "u".repeat(300),
            detected_at: Some(format!("2026-01-01T00:00:{:02}Z", i % 60)),
            ..Default::default()
        };
        let threats = map_detections((0..520).map(one).collect());
        assert_eq!(threats.len(), 500);
        let t = &threats[0];
        assert!(!t.name.contains('\n') && !t.name.contains('\r') && !t.name.contains('\u{202E}'));
        assert!(t.name.chars().count() <= THREAT_NAME_CHARS);
        assert!(t.resources.len() <= THREAT_RESOURCES);
        assert!(t.resources.iter().all(|r| r.chars().count() <= THREAT_PATH_CHARS));
        assert!(!t.process_name.contains('\n'));
        assert!(t.user_name.chars().count() <= THREAT_USER_CHARS);
        assert_eq!(
            t.threat_key, "1059:{0F8FAD5B-D9CB-469F-A165-00000000003B}",
            "a GUID stays exactly as Defender wrote it"
        );
        let frame = serde_json::to_vec(&json!({ "items": threats })).expect("json");
        assert!(frame.len() < 4 << 20, "{} bytes", frame.len());
    }

    #[test]
    fn threat_vocabulary() {
        assert_eq!(map_threat_severity(1), "low");
        assert_eq!(map_threat_severity(2), "moderate");
        assert_eq!(map_threat_severity(4), "high");
        assert_eq!(map_threat_severity(5), "severe");
        assert_eq!(map_threat_severity(0), "unknown");
        assert_eq!(map_threat_status(1, false), "active");
        assert_eq!(map_threat_status(2, true), "removed");
        assert_eq!(map_threat_status(3, true), "quarantined");
        assert_eq!(map_threat_status(4, false), "removed");
        assert_eq!(map_threat_status(5, false), "allowed");
        assert_eq!(map_threat_status(102, false), "failed");
        assert_eq!(map_threat_status(0, true), "active");
        assert_eq!(map_threat_status(0, false), "removed");
        assert_eq!(map_threat_category(50), "ransomware");
        assert_eq!(map_threat_category(999), "other");
    }

    #[test]
    fn job_commands_validate_and_pass_data_through_the_environment() {
        let p = permit();
        let cmd =
            threat_action_command(&p, "2147735503:{0F8FAD5B-D9CB-469F-A165-70867728950E}", "quarantine").expect("cmd");
        let env: std::collections::HashMap<_, _> = cmd.env.iter().cloned().collect();
        assert_eq!(env["KJ_THREAT_ID"], "2147735503");
        assert_eq!(env["KJ_ACTION"], "quarantine");
        assert!(threat_action_command(&p, "1; Remove-Item C:\\ -Recurse:{g}", "remove").is_err());
        assert!(threat_action_command(&p, "1:{0F8FAD5B-D9CB-469F-A165-70867728950E}", "format").is_err());

        assert!(scan_command("quick", None).is_ok());
        assert!(scan_command("full", None).is_ok());
        assert!(scan_command("custom", None).is_err());
        assert!(scan_command("custom", Some("relative\\path")).is_err());
        assert!(scan_command("everything", None).is_err());
        if cfg!(windows) {
            let cmd = scan_command("custom", Some("C:\\Users\\Public")).expect("custom");
            assert!(cmd
                .env
                .iter()
                .any(|(k, v)| k == "KJ_SCAN_PATH" && v == "C:\\Users\\Public"));
        }
    }

    /// Defender scans as the computer: a network path would make it sign in to whatever server the path names.
    #[test]
    fn a_custom_scan_stays_on_the_devices_own_drives() {
        for remote in [
            "\\\\attacker.example\\share",
            "\\\\?\\UNC\\attacker.example\\share",
            "\\\\.\\pipe\\x",
            "\\\\?\\C:\\Users",
            "//attacker.example/share",
            "\\Users\\Public",
            "C:",
            "1:\\x",
        ] {
            assert!(scan_command("custom", Some(remote)).is_err(), "{remote}");
        }
        for local in ["C:\\Users\\Public", "d:/data", "Z:\\"] {
            assert!(is_local_drive_path(local), "{local}");
        }
    }

    /// The setup unpack folder is only exempted where only SYSTEM and administrators can write: LocalSystem's profile.
    #[test]
    fn the_settings_file_goes_when_its_owner_is_dropped() {
        let dir = std::env::temp_dir().join(format!("kajigger-defender-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("defender-settings-x.json");
        let file = RemovedOnDrop(path.clone());
        std::fs::write(&file.0, b"{}").expect("write");
        // As when the agent stops while PowerShell still applies the policy: the future, and the guard with it, go.
        let future = async move {
            let _held = file;
            std::future::pending::<()>().await;
        };
        drop(Box::pin(future));
        assert!(!path.exists());
        drop(RemovedOnDrop(dir.join("never-written.json")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_service_accounts_unpack_folder_is_exempted() {
        let profile = crate::platform::system_program("config").join("systemprofile");
        let system = profile.join("AppData").join("Local").join("itkj-remote");
        assert!(is_system_profile_dir(&system));
        let upper = std::path::PathBuf::from(system.to_string_lossy().to_ascii_uppercase());
        assert!(is_system_profile_dir(&upper));
        assert!(!is_system_profile_dir(std::path::Path::new(
            "C:\\Users\\someone\\AppData\\Local\\itkj-remote"
        )));
        assert!(!is_system_profile_dir(&profile.join("..").join("..").join("Temp")));
        assert!(!is_system_profile_dir(std::path::Path::new(&format!(
            "{}-other\\x",
            profile.to_string_lossy()
        ))));
    }
    /// A job cut off at its time limit keeps the output printed so far; the line saying the preference took effect
    /// comes right after the change and before the slow step, so the answer never understates what was applied.
    #[test]
    fn the_threat_action_says_what_took_effect_before_the_slow_step() {
        let script = THREAT_ACTION_SCRIPT;
        let set = script.find("Add-MpPreference").expect("preference");
        let applied = script.find("Write-Output ('Applied:").expect("applied line");
        let remove = script.find("\n    Remove-MpThreat").expect("remove");
        assert!(set < applied && applied < remove);
        let between = &script[set..applied];
        assert_eq!(
            between.lines().count(),
            1,
            "nothing runs between the change and its report: {between:?}"
        );
        assert!(threat_action_command(&permit(), "2147519003:{8B3A7D5C-1111-2222-3333-444455556666}", "allow").is_ok());
    }
}
