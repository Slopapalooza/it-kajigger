//! Why Windows updates fail on this device, for the `patches` inventory (protocol section 2.3).
//!
//! A job knows only how its own installation ended. A new version of Windows installs during the restart that follows,
//! and Windows also installs updates by itself; both end up in the System event log. So every scan reads there which of
//! the missing updates failed last time, with which code, and when.
//!
//! For a new version of Windows the code often names no cause: Windows Setup writes that in its own files. The agent
//! reads those once per failure, only what is newer than the start of that installation, and keeps what it found, since
//! Windows deletes the files. It reports what it found; the server says what it means.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use kajigger_common::timefmt::{now_rfc3339, parse_rfc3339, unix_to_rfc3339};
use kajigger_common::validate::{clean_text, normalize_guid};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::core::Core;
use crate::proc::Command;

/// Windows Update's events: an update was installed, failed, or its installation started.
const INSTALLED: u32 = 19;
const FAILED: u32 = 20;
const STARTED: u32 = 43;

const READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const SETUPDIAG_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Two failures this close together are one, which Windows wrote down twice.
const SAME_FAILURE: i64 = 120;
/// An installation ends within seconds after the Windows Update service was turned off.
const SERVICE_OFF_BEFORE: i64 = 60;
/// How far back the times are counted that the service was turned off.
const SERVICE_OFF_COUNTED: i64 = 7 * 24 * 3600;
/// Most updates asked about; a scan lists a few hundred at most.
const MAX_UPDATES: usize = 500;
const MAX_NAMES: usize = 10;
const MAX_NAME: usize = 200;
const MAX_TEXT: usize = 1000;
const LOG_LINES: usize = 8;
const MAX_LINE: usize = 300;

const EVENTS_SCRIPT: &str = r#"
$ids = @{}
foreach ($id in ($env:KJ_UPDATE_IDS -split ',')) { if ($id) { $ids[$id] = $true } }
$events = @()
try {
    $events = @(Get-WinEvent -MaxEvents 3000 -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'
        Id = 19, 20, 43; StartTime = [datetime]::Now.AddDays(-60) })
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
}
$out = @()
foreach ($e in $events) {
    $data = @{}
    foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { if ($n.Name) { $data[[string]$n.Name] = [string]$n.'#text' } }
    $id = ([string]$data['updateGuid']).Trim('{', '}').ToLowerInvariant()
    if (-not $ids.ContainsKey($id)) { continue }
    $out += @{ event = [int]$e.Id; update_id = $id; code = [string]$data['errorCode']; at = (KjDate $e.TimeCreated) }
}
# When the Windows Update service was set to disabled. The event has the word in the language of Windows: only English is known.
$off = @()
$query = "*[System[Provider[@Name='Service Control Manager'] and (EventID=7040) and TimeCreated[timediff(@SystemTime) <= 5184000000]]" +
    " and EventData[Data[@Name='param4']='wuauserv' and Data[@Name='param3']='disabled']]"
foreach ($e in @(KjTry { Get-WinEvent -LogName System -FilterXPath $query -MaxEvents 3000 })) { if ($e) { $off += (KjDate $e.TimeCreated) } }
@{ events = @($out); service_off = @($off) } | ConvertTo-Json -Depth 3 -Compress
"#;

/// Reads what Windows Setup left behind. Everything in a file is used only when the file is newer than the start of the
/// installation: Setup's folder and SetupDiag's results stay from one attempt to the next.
const SETUP_SCRIPT: &str = r#"
$start = [datetimeoffset]::Parse($env:KJ_START, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
function KjXml([string]$path) {
    $x = New-Object System.Xml.XmlDocument
    $x.XmlResolver = $null
    $x.Load($path)
    return $x
}
$out = @{ box_result = $null; setupdiag = $null; blocking_apps = @(); blocking_drivers = @(); holds = @(); log = @() }

# Empty after a restart.
$volatile = KjTry { Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup\MoSetup\Volatile' }
if ($volatile -and $null -ne $volatile.BoxResult) { $out.box_result = [int64]$volatile.BoxResult }

$out.setupdiag = KjTry {
    $file = Get-Item -LiteralPath $env:KJ_RESULTS
    if ($file.LastWriteTimeUtc -lt $start) { return $null }
    $root = (KjXml $file.FullName).DocumentElement
    $part = { param($name) (@($root.SelectNodes("*[local-name()='$name']") | ForEach-Object { $_.InnerText.Trim() }) -join "`n") }
    @{ rule = (& $part 'ProfileName'); failure = (& $part 'FailureData'); details = (& $part 'FailureDetails'); advice = (& $part 'Remediation') }
}

$indicators = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'
$holds = KjTry { @(Get-ChildItem -LiteralPath $indicators | ForEach-Object {
    $p = Get-ItemProperty -LiteralPath $_.PSPath
    @{ version = [string]$_.PSChildName; status = [string]$p.GStatus; id = ((@($p.GatedBlockId) | ForEach-Object { [string]$_ }) -join ',') }
}) }
if ($holds) { $out.holds = @($holds) }

if ($env:KJ_SETUP) {
    $compat = KjTry { Get-ChildItem -LiteralPath (Join-Path $env:KJ_SETUP 'Panther') -Filter 'CompatData*.xml' -Force |
        Where-Object { $_.LastWriteTimeUtc -ge $start } | Sort-Object LastWriteTimeUtc | Select-Object -Last 1 }
    if ($compat) {
        $x = KjTry { KjXml $compat.FullName }
        if ($x) {
            $out.blocking_apps = @($x.SelectNodes("//*[local-name()='Program'][.//*[local-name()='CompatibilityInfo'][@BlockingType='Hard']]/@Name") |
                ForEach-Object { [string]$_.Value })
            $out.blocking_drivers = @($x.SelectNodes("//*[local-name()='DriverPackage'][@BlockMigration='True']/@Inf") | ForEach-Object { [string]$_.Value })
        }
    }
    # The logs are in local time: 2026-12-26 21:41:44, Error      SP     ...
    $from = $start.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $lines = foreach ($dir in 'Panther', 'Rollback') {
        KjTry { Get-Content -LiteralPath (Join-Path $env:KJ_SETUP "$dir\setuperr.log") -Tail 500 } |
            Where-Object { $_ -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d, Error' -and [string]::CompareOrdinal($_.Substring(0, 19), $from) -ge 0 }
    }
    $out.log = @($lines | ForEach-Object { [string]$_ })
}
$out | ConvertTo-Json -Depth 4 -Compress
"#;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Event {
    event: u32,
    update_id: String,
    code: String,
    /// UTC to the second, always in the same form: as text, they are in the order of time.
    at: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Events {
    events: Vec<Event>,
    /// When the Windows Update service was turned off, in the form of `Event::at`.
    service_off: Vec<String>,
}

/// An update that is missing, and failed when it was last installed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Failure {
    pub update_id: String,
    /// `0xC19001E1`; `None` when Windows gave no code.
    pub code: Option<String>,
    pub started_at: Option<String>,
    pub failed_at: String,
    /// How often it failed since it was last installed, or in the last 60 days, and when that was first.
    pub times: u32,
    pub first_failed_at: String,
    pub evidence: Evidence,
}

/// What the device shows about a failure, read once.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    /// Free on the Windows drive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reboot_pending: bool,
    /// The Windows Update service was turned off right before the failure. That ends an installation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_off: Option<ServiceOff>,
    /// The code Windows Setup itself ended with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setupdiag: Option<SetupDiag>,
    /// Names of apps and driver files (`oem12.inf`) that Setup says keep it from going on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocking_apps: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocking_drivers: Vec<String>,
    /// The number of Microsoft's safeguard hold for the version being installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    /// The last errors in Setup's log. They need not be the cause.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub log: Vec<String>,
    /// Why something could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The Windows Update service was turned off during an installation. Some management tools do that for a moment, again and again.
/// Windows does not say who did it: a person can, too. The agent never does (`jobs::update_repair` only stops the service).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceOff {
    pub at: String,
    /// How often in the 7 days up to the failure, this time included. The event log may not go back that far.
    pub times: u32,
}

/// What Microsoft's SetupDiag makes of Setup's logs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SetupDiag {
    /// The rule that matched: `DiskSpaceBlockInDownLevel`.
    pub rule: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub failure: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub details: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub advice: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawSetup {
    box_result: Option<i64>,
    setupdiag: Option<SetupDiag>,
    blocking_apps: Vec<String>,
    blocking_drivers: Vec<String>,
    holds: Vec<Hold>,
    log: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Hold {
    version: String,
    status: String,
    id: String,
}

/// What was found about the last failure of an update, kept in the agent's data folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    failed_at: String,
    evidence: Evidence,
}

/// An error code as people look it up: `0xC19001E1`. `None` for no error.
pub fn code(value: i64) -> Option<String> {
    // Windows' codes are 32 bits, which some programs read as a negative number.
    (value != 0).then(|| format!("0x{:08X}", value as u32))
}

fn code_from_text(text: &str) -> Option<String> {
    let text = text.trim();
    let value = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    code(value)
}

fn seconds_between(earlier: &str, later: &str) -> Option<i64> {
    Some((parse_rfc3339(later)? - parse_rfc3339(earlier)?).whole_seconds())
}

/// The updates whose last installation failed, from Windows' events about them.
fn judge(mut events: Vec<Event>) -> Vec<Failure> {
    events.retain(|e| !e.at.is_empty());
    events.sort_by(|a, b| a.at.cmp(&b.at));
    let mut by_update: BTreeMap<&str, Vec<&Event>> = BTreeMap::new();
    for e in &events {
        by_update.entry(&e.update_id).or_default().push(e);
    }
    let mut out = Vec::new();
    for (id, events) in by_update {
        let since = events.iter().rposition(|e| e.event == INSTALLED).map_or(0, |i| i + 1);
        let events = &events[since..];
        let mut failures: Vec<&Event> = Vec::new();
        for e in events.iter().filter(|e| e.event == FAILED) {
            match failures.last_mut() {
                Some(last) if seconds_between(&last.at, &e.at).is_some_and(|s| s < SAME_FAILURE) => *last = e,
                _ => failures.push(e),
            }
        }
        let (Some(first), Some(last)) = (failures.first(), failures.last()) else {
            continue;
        };
        // Windows does not always say when it started: the start of the try before is not the start of this one.
        let before = failures.iter().rev().nth(1).map_or("", |e| e.at.as_str());
        out.push(Failure {
            update_id: id.to_string(),
            code: code_from_text(&last.code),
            started_at: events
                .iter()
                .rfind(|e| e.event == STARTED && e.at <= last.at && e.at.as_str() > before)
                .map(|e| e.at.clone()),
            failed_at: last.at.clone(),
            times: failures.len() as u32,
            first_failed_at: first.at.clone(),
            evidence: Evidence::default(),
        });
    }
    out
}

/// Whether the Windows Update service was turned off right before `failure`, during that installation. `off` has when it was.
/// Only for an installation whose start is known: otherwise the service may have been off already, which is another problem.
fn service_off(off: &[String], failure: &Failure) -> Option<ServiceOff> {
    let within =
        |at: &str, seconds: i64| seconds_between(at, &failure.failed_at).is_some_and(|s| (0..=seconds).contains(&s));
    let started = failure.started_at.as_deref()?;
    let at = off
        .iter()
        .filter(|at| within(at, SERVICE_OFF_BEFORE) && at.as_str() > started)
        .max()?;
    Some(ServiceOff {
        at: at.clone(),
        times: off.iter().filter(|at| within(at, SERVICE_OFF_COUNTED)).count() as u32,
    })
}

/// The version a feature update's title names: `25H2` in "Windows 11, version 25H2".
fn version_in(title: &str) -> Option<&str> {
    title.split(|c: char| !c.is_ascii_alphanumeric()).find(|w| {
        let b = w.as_bytes();
        b.len() == 4 && b[..2].iter().all(u8::is_ascii_digit) && matches!(b[2], b'H' | b'h') && b[3].is_ascii_digit()
    })
}

/// The hold for `version`. The registry lists one entry per version (`GE25H2`), also for the one that is installed: only
/// that of the version being installed can be in the way.
fn hold_for(holds: &[Hold], version: &str) -> Option<String> {
    holds
        .iter()
        .filter(|h| h.version.to_ascii_uppercase().ends_with(&version.to_ascii_uppercase()))
        .filter(|h| h.status.trim() == "0")
        .map(|h| clean_text(h.id.trim(), 60, false))
        .find(|id| !id.is_empty() && !id.eq_ignore_ascii_case("none"))
}

/// Whether a line of Setup's log is worth showing. The compatibility check writes many errors on healthy devices too.
fn worth_showing(line: &str) -> bool {
    let lower = line.to_lowercase();
    ![
        "conx",
        "devinv",
        "acmigration",
        "appraiser",
        "command line",
        "commandline",
        "password",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

fn names(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in list {
        let name = clean_text(name.trim(), MAX_NAME, false);
        if !name.is_empty() && !out.contains(&name) && out.len() < MAX_NAMES {
            out.push(name);
        }
    }
    out
}

/// A SetupDiag result that names a failure.
fn useful(found: Option<SetupDiag>) -> Option<SetupDiag> {
    let text = |s: &str| clean_text(s.trim(), MAX_TEXT, true);
    found
        .map(|d| SetupDiag {
            rule: clean_text(d.rule.trim(), 100, false),
            failure: text(&d.failure),
            details: text(&d.details),
            advice: text(&d.advice),
        })
        .filter(|d| !d.rule.is_empty() && d.rule != "FindSuccessfulUpgrade")
}

fn evidence(raw: RawSetup, version: Option<&str>) -> Evidence {
    let mut log: Vec<String> = Vec::new();
    for line in raw.log.iter().filter(|l| worth_showing(l)) {
        let line = clean_text(line, MAX_LINE, false);
        if log.last() != Some(&line) {
            log.push(line);
        }
    }
    // By their time, with which every line starts: they come from two files.
    log.sort();
    log.drain(..log.len().saturating_sub(LOG_LINES));
    Evidence {
        setup_result: raw.box_result.and_then(code),
        setupdiag: useful(raw.setupdiag),
        blocking_apps: names(raw.blocking_apps),
        blocking_drivers: names(raw.blocking_drivers),
        hold: version.and_then(|v| hold_for(&raw.holds, v)),
        log,
        ..Evidence::default()
    }
}

/// Setup's folder on the Windows drive, when only administrators can change what is in it: the agent runs a program
/// from there, and any user may create folders on that drive.
fn setup_folder() -> Result<Option<PathBuf>, String> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let dir = PathBuf::from(format!(r"{drive}\$WINDOWS.~BT\Sources"));
    if !dir.is_dir() {
        return Ok(None);
    }
    match crate::platform::check_trusted_folder(&dir) {
        Ok(()) => Ok(Some(dir)),
        Err(e) => Err(e.to_string()),
    }
}

/// Where Setup has SetupDiag write its results.
fn setupdiag_results() -> PathBuf {
    let windows = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    windows.join(r"Logs\SetupDiag\SetupDiagResults.xml")
}

async fn read_setup(start: &str, folder: Option<&Path>, results: &Path) -> Result<RawSetup> {
    let env = [
        ("KJ_START", start.to_string()),
        (
            "KJ_SETUP",
            folder.map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
        ),
        ("KJ_RESULTS", results.to_string_lossy().into_owned()),
    ];
    crate::ps::run_json(SETUP_SCRIPT, &env, READ_TIMEOUT).await
}

/// Whether Microsoft signed the program.
#[cfg(windows)]
fn from_microsoft(program: &Path) -> bool {
    crate::platform::authenticode::inspect(program, false).is_ok_and(|s| {
        s.trust_result == 0
            && s.signer.is_some_and(|c| {
                c.subject_lines
                    .lines()
                    .any(|l| l.trim() == "2.5.4.10=Microsoft Corporation")
            })
    })
}

#[cfg(not(windows))]
fn from_microsoft(_program: &Path) -> bool {
    false
}

/// SetupDiag's command line: the results as XML in `results`, no copies of the logs, and nothing sent to Microsoft.
fn setupdiag_command(program: &Path, results: &Path) -> Command {
    let mut cmd = Command::new(program).args([
        format!("/Output:{}", results.display()),
        "/Format:xml".to_string(),
        "/ZipLogs:False".to_string(),
        "/NoTel".to_string(),
    ]);
    cmd.cwd = results.parent().map(Path::to_path_buf);
    cmd.merged()
}

/// A folder of the agent's own that is deleted again.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the SetupDiag that Setup left on the device. `Err` says why it was not run or found nothing.
async fn run_setupdiag(core: &Core, folder: &Path, start: &str) -> Result<SetupDiag, String> {
    let program = folder.join("SetupDiag.exe");
    if !program.is_file() {
        return Err("Windows left no SetupDiag on the device".into());
    }
    let program = crate::platform::trusted_program_path(&program).map_err(|e| e.to_string())?;
    if !from_microsoft(&program) {
        return Err("the SetupDiag on the device is not signed by Microsoft".into());
    }
    let dir = Folder(
        core.paths
            .tmp_dir()
            .join(format!("setupdiag-{}", uuid::Uuid::new_v4().as_simple())),
    );
    std::fs::create_dir_all(&dir.0).map_err(|e| e.to_string())?;
    let results = dir.0.join("SetupDiagResults.xml");
    log::info!(target: "updates", "running SetupDiag to find out why a feature update failed");
    let ended = crate::proc::capture(setupdiag_command(&program, &results), SETUPDIAG_TIMEOUT, 64 * 1024)
        .await
        .map_err(|e| format!("SetupDiag did not start: {e}"))?;
    if !results.is_file() {
        return Err(match ended.exit_code {
            Some(code) => format!("SetupDiag ended with code {code} and wrote no result"),
            None => "SetupDiag did not finish in time".into(),
        });
    }
    let raw = read_setup(start, None, &results).await.map_err(|e| format!("{e:#}"))?;
    useful(raw.setupdiag).ok_or_else(|| "SetupDiag did not recognize the failure".into())
}

/// Reads what the device shows about `failure`.
async fn collect(core: &Core, failure: &Failure, title: &str, feature: bool) -> Evidence {
    let mut found = Evidence::default();
    if feature {
        // Without the event about its start, only what is about as old as the failure counts.
        let start = failure.started_at.clone().unwrap_or_else(|| {
            parse_rfc3339(&failure.failed_at)
                .and_then(|t| unix_to_rfc3339(t.unix_timestamp() - 3 * 3600))
                .unwrap_or_else(now_rfc3339)
        });
        let (folder, mut note) = match setup_folder() {
            Ok(folder) => (folder, None),
            Err(e) => (None, Some(format!("Setup's files were not read: {e}"))),
        };
        match read_setup(&start, folder.as_deref(), &setupdiag_results()).await {
            Ok(raw) => found = evidence(raw, version_in(title)),
            Err(e) => note = Some(format!("Setup's files could not be read: {e:#}")),
        }
        if found.setupdiag.is_none() && !core.safe.is_enabled() {
            if let Some(folder) = &folder {
                match run_setupdiag(core, folder, &start).await {
                    Ok(result) => found.setupdiag = Some(result),
                    Err(e) => note = note.or(Some(e)),
                }
            }
        }
        if let Some(note) = note {
            log::info!(target: "updates", "{note}");
            found.note = Some(clean_text(&note, MAX_LINE, false));
        }
    }
    found.free_bytes = free_bytes();
    found.reboot_pending = crate::platform::reboot_pending();
    found
}

#[cfg(windows)]
pub fn free_bytes() -> Option<u64> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    crate::platform::win::free_space(Path::new(&format!(r"{drive}\"))).ok()
}

#[cfg(not(windows))]
pub fn free_bytes() -> Option<u64> {
    None
}

/// What the scan found missing from Windows Update: id, title, and whether it is a new version of Windows.
fn missing(data: &Value) -> Vec<(String, String, bool)> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    data["missing"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|u| u["kind"] == "os")
        .filter_map(|u| {
            let id = normalize_guid(&text(&u["update_id"]))?;
            Some((id, text(&u["title"]), u["category"] == "upgrade"))
        })
        .take(MAX_UPDATES)
        .collect()
}

/// Adds to a `patches` document when Windows started and which of the missing updates failed last time. When the event
/// log cannot be read, `failures` is left out: the server then knows no more than before.
pub async fn add_to(core: &Core, data: &mut Value) {
    data["booted_at"] = json!(unix_to_rfc3339(crate::update_commit::booted_at()));
    let missing = missing(data);
    let mut failures = Vec::new();
    let mut off = Vec::new();
    if !missing.is_empty() {
        let ids: Vec<&str> = missing.iter().map(|(id, _, _)| id.as_str()).collect();
        match crate::ps::run_json::<Events>(EVENTS_SCRIPT, &[("KJ_UPDATE_IDS", ids.join(","))], READ_TIMEOUT).await {
            Ok(found) => {
                failures = judge(found.events);
                off = found.service_off;
            }
            Err(e) => {
                log::warn!(target: "updates", "could not read which updates failed: {e:#}");
                return;
            }
        }
    }
    let file = core.paths.data_dir.join("update-failures.json");
    let before: BTreeMap<String, Kept> = std::fs::read_to_string(&file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut kept = BTreeMap::new();
    let mut new = false;
    for f in &mut failures {
        f.evidence = match before.get(&f.update_id).filter(|k| k.failed_at == f.failed_at) {
            Some(k) => k.evidence.clone(),
            None => {
                new = true;
                let update = missing.iter().find(|(id, _, _)| *id == f.update_id);
                let (title, feature) = update.map_or(("", false), |(_, title, feature)| (title, *feature));
                Evidence {
                    service_off: service_off(&off, f),
                    ..collect(core, f, title, feature).await
                }
            }
        };
        kept.insert(
            f.update_id.clone(),
            Kept {
                failed_at: f.failed_at.clone(),
                evidence: f.evidence.clone(),
            },
        );
    }
    if new || kept.len() != before.len() {
        if let Err(e) = kajigger_common::files::write_json_atomic(&file, &kept) {
            log::warn!(target: "updates", "could not write {}: {e}", file.display());
        }
    }
    data["failures"] = json!(failures);
}

#[cfg(test)]
#[path = "update_failures_tests.rs"]
mod tests;
