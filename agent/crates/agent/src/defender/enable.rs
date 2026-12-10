//! `av_enable`: turning Microsoft Defender protections back on (protocol section 3).
//!
//! Two PowerShell runs. The first reads Defender's state and the machine
//! policies that set each protection (Group Policy, Intune or another MDM);
//! Rust decides what is worth trying; the second calls `Set-MpPreference` for
//! those and reads the result back. Everything that explains a protection that
//! stays off is decided here, where it can be tested.
//!
//! Tamper protection is not something a script can turn on: Microsoft only
//! lets the Windows Security app, Intune, or the Defender portal change it
//! ("You can't use PowerShell to configure tamper protection during normal
//! operation"). Network inspection has no documented setting of its own.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use kajigger_common::policy::AntivirusPolicy;
use kajigger_common::protocol::{AvEnablePayload, AV_ENABLE_FEATURES};
use kajigger_common::validate::clean_text;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::safety::SystemChange;

/// The protections a technician may ask about but that `Set-MpPreference`
/// cannot turn on. Requests for them get guidance instead.
pub const GUIDANCE_ONLY: &[&str] = &["tamper_protection", "network_inspection"];

/// Entries of `features` looked at; far more than there are protections.
const MAX_REQUESTED_FEATURES: usize = 32;

/// The protection's name as the UI and the job output show it.
pub fn label(feature: &str) -> &'static str {
    match feature {
        "realtime_protection" => "Real-time protection",
        "behavior_monitoring" => "Behavior monitoring",
        "ioav_protection" => "Download and attachment scanning",
        "cloud_protection" => "Cloud-delivered protection",
        "pua_protection" => "Potentially unwanted app blocking",
        "network_protection" => "Network protection",
        "tamper_protection" => "Tamper protection",
        "network_inspection" => "Network inspection",
        _ => "Unknown protection",
    }
}

// ------------------------------------------------------- machine policies

/// Who set a policy value on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    GroupPolicy,
    Mdm,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::GroupPolicy => "group_policy",
            Source::Mdm => "mdm",
        }
    }
    fn describe(self) -> &'static str {
        match self {
            Source::GroupPolicy => "Group Policy",
            Source::Mdm => "Intune or another MDM",
        }
    }
}

/// One registry value through which a machine policy sets a protection.
pub struct Probe {
    /// A protection from [`AV_ENABLE_FEATURES`], or `antivirus` for the whole product.
    pub feature: &'static str,
    pub source: Source,
    pub key: &'static str,
    pub name: &'static str,
    /// Whether the value keeps the protection off (or only auditing).
    pub off: fn(i64) -> bool,
}

fn is_one(v: i64) -> bool {
    v == 1
}
fn is_zero(v: i64) -> bool {
    v == 0
}
fn not_one(v: i64) -> bool {
    v != 1
}

const fn gp(feature: &'static str, key: &'static str, name: &'static str, off: fn(i64) -> bool) -> Probe {
    Probe {
        feature,
        source: Source::GroupPolicy,
        key,
        name,
        off,
    }
}
const fn mdm(feature: &'static str, key: &'static str, name: &'static str, off: fn(i64) -> bool) -> Probe {
    Probe {
        feature,
        source: Source::Mdm,
        key,
        name,
        off,
    }
}

const GP_ROOT: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender";
const GP_RTP: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const GP_SPYNET: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet";
const GP_ENGINE: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine";
const GP_NP: &str =
    r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection";
/// Policy CSP (Intune and other MDMs): `./Device/Vendor/MSFT/Policy/Config/Defender/*`.
const CSP: &str = r"HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Defender";
/// Where Defender keeps the MDM settings it was given.
const CSP_MIRROR: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager";

/// Group Policy value names come from the Policy CSP's "Group policy mapping"
/// tables; the MDM names are the Policy CSP's own.
pub const PROBES: &[Probe] = &[
    gp("antivirus", GP_ROOT, "DisableAntiSpyware", is_one),
    gp("realtime_protection", GP_RTP, "DisableRealtimeMonitoring", is_one),
    gp("realtime_protection", GP_RTP, "DisableOnAccessProtection", is_one),
    gp("behavior_monitoring", GP_RTP, "DisableBehaviorMonitoring", is_one),
    gp("ioav_protection", GP_RTP, "DisableIOAVProtection", is_one),
    gp("cloud_protection", GP_SPYNET, "SpynetReporting", is_zero),
    gp("pua_protection", GP_ROOT, "PUAProtection", not_one),
    gp("pua_protection", GP_ENGINE, "MpEnablePus", not_one),
    gp("network_protection", GP_NP, "EnableNetworkProtection", not_one),
    mdm("realtime_protection", CSP, "AllowRealtimeMonitoring", is_zero),
    mdm("realtime_protection", CSP, "AllowOnAccessProtection", is_zero),
    mdm("behavior_monitoring", CSP, "AllowBehaviorMonitoring", is_zero),
    mdm("ioav_protection", CSP, "AllowIOAVProtection", is_zero),
    mdm("cloud_protection", CSP, "AllowCloudProtection", is_zero),
    mdm("pua_protection", CSP, "PUAProtection", not_one),
    mdm("network_protection", CSP, "EnableNetworkProtection", not_one),
    mdm("realtime_protection", CSP_MIRROR, "AllowRealtimeMonitoring", is_zero),
    mdm("realtime_protection", CSP_MIRROR, "AllowOnAccessProtection", is_zero),
    mdm("behavior_monitoring", CSP_MIRROR, "AllowBehaviorMonitoring", is_zero),
    mdm("ioav_protection", CSP_MIRROR, "AllowIOAVProtection", is_zero),
    mdm("cloud_protection", CSP_MIRROR, "AllowCloudProtection", is_zero),
    mdm("pua_protection", CSP_MIRROR, "PUAProtection", not_one),
    mdm("network_protection", CSP_MIRROR, "EnableNetworkProtection", not_one),
];

/// The probe list for the scripts (`KJ_AV_PROBES`): keys and value names only.
pub fn probes_env() -> String {
    let list: Vec<Value> = PROBES.iter().map(|p| json!({ "key": p.key, "name": p.name })).collect();
    json!({ "probes": list }).to_string()
}

/// A machine policy that keeps a protection off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lock {
    pub feature: &'static str,
    pub source: &'static str,
    /// `HKLM\...\Name = value`, for the technician to find it.
    pub setting: String,
}

impl Lock {
    fn source_text(&self) -> &'static str {
        if self.source == "mdm" {
            Source::Mdm.describe()
        } else {
            Source::GroupPolicy.describe()
        }
    }
}

/// The machine policies that keep protections off, from the probe values the
/// script found (index in [`PROBES`] to value). The first lock per protection
/// and source is kept.
pub fn locks(values: &BTreeMap<String, i64>) -> Vec<Lock> {
    let mut out: Vec<Lock> = Vec::new();
    for (i, probe) in PROBES.iter().enumerate() {
        let Some(value) = values.get(&i.to_string()) else {
            continue;
        };
        if !(probe.off)(*value) {
            continue;
        }
        if out
            .iter()
            .any(|l| l.feature == probe.feature && l.source == probe.source.name())
        {
            continue;
        }
        out.push(Lock {
            feature: probe.feature,
            source: probe.source.name(),
            setting: format!("{}\\{} = {}", probe.key.replacen("HKLM:", "HKLM", 1), probe.name, value),
        });
    }
    out
}

fn lock_for<'a>(locks: &'a [Lock], feature: &str) -> Option<&'a Lock> {
    locks.iter().find(|l| l.feature == feature)
}

/// The `policy_locks` list of the `antivirus` inventory.
pub fn locks_inventory(values: &BTreeMap<String, i64>) -> Vec<Value> {
    locks(values)
        .into_iter()
        .map(|l| json!({ "feature": l.feature, "source": l.source, "setting": l.setting }))
        .collect()
}

/// The IT-Kajigger policy's value for a protection when the policy manages
/// Defender and keeps that protection off, so the agent would set it back.
pub fn policy_turns_off(policy: &AntivirusPolicy, feature: &str) -> Option<String> {
    if !policy.manage {
        return None;
    }
    let three_state = |v: &Option<String>| v.as_deref().filter(|v| *v != "enabled").map(str::to_string);
    match feature {
        "realtime_protection" => (!policy.realtime_protection).then(|| "off".to_string()),
        "behavior_monitoring" => (!policy.behavior_monitoring).then(|| "off".to_string()),
        "cloud_protection" => policy
            .cloud_protection
            .as_deref()
            .filter(|v| *v == "disabled")
            .map(str::to_string),
        "pua_protection" => three_state(&policy.pua_protection),
        "network_protection" => three_state(&policy.network_protection),
        _ => None,
    }
}

// ------------------------------------------------------------------ state

/// Whether each protection is on, as Defender reports it now.
macro_rules! on_ps {
    () => {
        r#"
function KjOn {
    $on = @{}
    $s = KjTry { Get-MpComputerStatus }
    if ($s) {
        $on['realtime_protection'] = [bool]$s.RealTimeProtectionEnabled
        $on['behavior_monitoring'] = [bool]$s.BehaviorMonitorEnabled
        $on['ioav_protection'] = [bool]$s.IoavProtectionEnabled
    }
    $p = KjTry { Get-MpPreference }
    if ($p) {
        $on['cloud_protection'] = ([int]$p.MAPSReporting -ne 0)
        $on['pua_protection'] = ([int]$p.PUAProtection -eq 1)
        $on['network_protection'] = ([int]$p.EnableNetworkProtection -eq 1)
    }
    return $on
}
"#
    };
}

const STATE_SCRIPT: &str = concat!(
    probes_ps!(),
    on_ps!(),
    r#"
$hasDefender = [bool](Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)
$s = $null
$statusError = $null
if ($hasDefender) {
    try { $s = Get-MpComputerStatus } catch { $statusError = [string]$_.Exception.Message }
}
$other = @()
foreach ($a in @(KjTry { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct })) {
    if ($a) { $other += @{ name = [string]$a.displayName; state = [int64]$a.productState } }
}
$os = KjTry { Get-CimInstance -ClassName Win32_OperatingSystem }
@{
    has_defender = $hasDefender
    status_error = $statusError
    running_mode = if ($s) { [string]$s.AMRunningMode } else { '' }
    antivirus_enabled = [bool]($s -and $s.AntivirusEnabled)
    am_service_enabled = [bool]($s -and $s.AMServiceEnabled)
    tamper_protected = [bool]($s -and $s.IsTamperProtected)
    server = [bool]($os -and ([int]$os.ProductType -ne 1))
    other = $other
    on = $(if ($s) { KjOn } else { @{} })
    probes = (KjProbes)
} | ConvertTo-Json -Depth 4 -Compress
"#
);

/// Names are checked against a fixed list here too. Values are Defender's
/// documented names (`Set-MpPreference`), not numbers.
const APPLY_SCRIPT: &str = concat!(
    on_ps!(),
    r#"
$want = @(([string]$env:KJ_AV_FEATURES) -split ',' | Where-Object { $_ })
# Protections a machine policy keeps off: still set locally (that value may
# count once the policy goes away), but not waited for.
$locked = @(([string]$env:KJ_AV_LOCKED) -split ',' | Where-Object { $_ })
$server = $env:KJ_AV_SERVER -eq '1'
$errors = @{}
$notes = @()
foreach ($f in $want) {
    try {
        switch ($f) {
            'realtime_protection' { Set-MpPreference -DisableRealtimeMonitoring $false }
            'behavior_monitoring' { Set-MpPreference -DisableBehaviorMonitoring $false }
            'ioav_protection' { Set-MpPreference -DisableIOAVProtection $false }
            'cloud_protection' { Set-MpPreference -MAPSReporting Advanced }
            'pua_protection' { Set-MpPreference -PUAProtection Enabled }
            'network_protection' {
                # Without this Windows Server ignores the network protection setting.
                if ($server) {
                    Set-MpPreference -AllowNetworkProtectionOnWinServer $true
                    $notes += 'Allowed network protection on Windows Server (AllowNetworkProtectionOnWinServer).'
                }
                Set-MpPreference -EnableNetworkProtection Enabled
            }
            default { throw 'not a protection this agent turns on' }
        }
    } catch {
        $errors[$f] = [string]$_.Exception.Message
    }
}
# Defender takes a few seconds to report real-time protection and its
# companions as running again.
$deadline = (Get-Date).AddSeconds(20)
do {
    Start-Sleep -Seconds 2
    $on = KjOn
    $pending = @($want | Where-Object { -not $errors.ContainsKey($_) -and $locked -notcontains $_ -and -not $on[$_] })
} while ($pending.Count -gt 0 -and (Get-Date) -lt $deadline)
$s = KjTry { Get-MpComputerStatus }
@{ errors = $errors; on = $on; notes = $notes; tamper_protected = [bool]($s -and $s.IsTamperProtected) } | ConvertTo-Json -Depth 4 -Compress
"#
);

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct RawProduct {
    pub name: String,
    pub state: i64,
}

/// What the first script reports.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct RawState {
    pub has_defender: bool,
    pub status_error: Option<String>,
    pub running_mode: String,
    pub antivirus_enabled: bool,
    pub am_service_enabled: bool,
    pub tamper_protected: bool,
    /// Windows Server (`ProductType` other than 1).
    pub server: bool,
    pub other: Vec<RawProduct>,
    pub on: BTreeMap<String, bool>,
    pub probes: BTreeMap<String, i64>,
}

/// What the second script reports.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct RawApply {
    pub errors: BTreeMap<String, String>,
    pub on: BTreeMap<String, bool>,
    pub notes: Vec<String>,
    pub tamper_protected: bool,
}

/// Third-party antivirus products that are switched on.
fn active_other_products(state: &RawState) -> Vec<String> {
    state
        .other
        .iter()
        .filter(|p| !p.name.is_empty() && !super::is_defender_name(&p.name))
        .filter(|p| super::decode_product_state(p.state).0)
        .map(|p| p.name.clone())
        .collect()
}

/// Why nothing can be turned on right now, when Defender is not the active
/// antivirus: (cause, sentence).
pub fn defender_blocker(state: &RawState) -> Option<(&'static str, String)> {
    if !state.has_defender {
        return Some((
            "not_installed",
            "Microsoft Defender Antivirus is not installed on this device.".to_string(),
        ));
    }
    if state.on.is_empty() {
        if let Some(e) = state.status_error.as_deref() {
            return Some((
                "not_answering",
                format!(
                    "Microsoft Defender did not answer ({}). Try again in a few minutes.",
                    e.trim()
                ),
            ));
        }
    }
    let mode = state.running_mode.to_ascii_lowercase();
    let others = active_other_products(state);
    let names = if others.is_empty() {
        "another antivirus product".to_string()
    } else {
        others.join(", ")
    };
    if mode.contains("passive") || mode.contains("edr block") {
        return Some((
            "passive_mode",
            format!(
                "Microsoft Defender Antivirus is in {} because {names} is the primary antivirus. In that mode Defender does not \
                 provide real-time protection, cloud-delivered protection, network protection, or PUA blocking, whatever its \
                 settings say. Remove the other product or make Defender the primary antivirus.",
                state.running_mode.trim()
            ),
        ));
    }
    if !state.antivirus_enabled || mode.contains("not running") {
        if !others.is_empty() {
            return Some((
                "other_antivirus",
                format!(
                    "Windows turned Microsoft Defender Antivirus off because {names} is registered as the antivirus. Defender \
                     comes back on by itself when that product is removed or stops protecting the device."
                ),
            ));
        }
        let gp = locks(&state.probes)
            .into_iter()
            .find(|l| l.feature == "antivirus")
            .map(|l| {
                format!(
                    " Group Policy has the legacy setting “Turn off Microsoft Defender Antivirus” ({}).",
                    l.setting
                )
            })
            .unwrap_or_default();
        return Some((
            "defender_off",
            format!("Microsoft Defender Antivirus is turned off on this device.{gp}"),
        ));
    }
    None
}

// ------------------------------------------------------------------ result

/// The outcome for one protection (the job's `result.features`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FeatureResult {
    pub feature: String,
    /// `turned_on`, `already_on`, `still_off`, or `not_supported`.
    pub result: &'static str,
    /// For `still_off` and `not_supported`: what holds it off or why it cannot
    /// be done here (`group_policy`, `mdm`, `passive_mode`, `other_antivirus`,
    /// `defender_off`, `not_installed`, `not_answering`, `tamper_protection`,
    /// `error`, `unknown`, `manual_only`, `no_setting`, `unknown_feature`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    /// Why, in a sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// For a protection that is on: what is likely to turn it off again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl FeatureResult {
    fn new(feature: &str, result: &'static str) -> FeatureResult {
        FeatureResult {
            feature: feature.to_string(),
            result,
            cause: None,
            reason: None,
            warning: None,
        }
    }
    fn because(mut self, cause: &'static str, reason: impl Into<String>) -> FeatureResult {
        self.cause = Some(cause);
        self.reason = Some(reason.into());
        self
    }
    pub fn is_on(&self) -> bool {
        matches!(self.result, "turned_on" | "already_on")
    }
    /// One line of job output.
    pub fn line(&self) -> String {
        let what = match self.result {
            "turned_on" => "turned on.",
            "already_on" => "already on.",
            "still_off" => "still off.",
            _ => "cannot be turned on by the agent.",
        };
        let mut line = format!("{}: {what}", label(&self.feature));
        for extra in [&self.reason, &self.warning].into_iter().flatten() {
            line.push(' ');
            line.push_str(extra);
        }
        line
    }
}

fn guidance(feature: &str) -> FeatureResult {
    if !GUIDANCE_ONLY.contains(&feature) {
        return FeatureResult::new(feature, "not_supported")
            .because("unknown_feature", "Not a protection the agent knows.");
    }
    match feature {
        "tamper_protection" => FeatureResult::new(feature, "not_supported").because(
            "manual_only",
            "Windows does not let scripts or Set-MpPreference change tamper protection. Turn it on in the Windows Security app \
             on the device (Virus & threat protection settings, as a local administrator), in an Intune antivirus policy \
             (devices onboarded to Defender for Endpoint), or for the whole tenant in the Microsoft Defender portal \
             (Settings, Endpoints, Advanced features).",
        ),
        "network_inspection" => FeatureResult::new(feature, "not_supported").because(
            "no_setting",
            "Network inspection has no setting of its own in Set-MpPreference. It normally runs again once real-time \
             protection is on; if it stays off, check the Defender services on the device.",
        ),
        _ => FeatureResult::new(feature, "not_supported").because("unknown_feature", "Not a protection the agent knows."),
    }
}

/// What to do: the protections to try, and the results already decided.
#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    pub attempt: Vec<&'static str>,
    pub decided: Vec<FeatureResult>,
}

/// Decides what to try. With `all`, every protection the agent can turn on
/// that is off now; otherwise the requested ones, in the agent's order.
pub fn plan(payload: &AvEnablePayload, state: &RawState) -> Plan {
    let mut out = Plan::default();
    let mut wanted: Vec<&'static str> = Vec::new();
    // Unknown names are echoed in the result and the job output, so their number and text are bounded.
    for f in payload.features.iter().take(MAX_REQUESTED_FEATURES) {
        match AV_ENABLE_FEATURES.iter().find(|k| **k == f.as_str()) {
            Some(k) => wanted.push(*k),
            None => {
                let shown = clean_text(f, 64, false);
                if !out.decided.iter().any(|r| r.feature == shown) {
                    out.decided.push(guidance(&shown));
                }
            }
        }
    }
    if payload.all {
        wanted.extend(
            AV_ENABLE_FEATURES
                .iter()
                .copied()
                .filter(|k| state.on.get(*k) != Some(&true)),
        );
    }
    let wanted: Vec<&'static str> = AV_ENABLE_FEATURES
        .iter()
        .copied()
        .filter(|k| wanted.contains(k))
        .collect();

    let blocker = defender_blocker(state);
    for feature in wanted {
        if let Some((cause, reason)) = &blocker {
            out.decided
                .push(FeatureResult::new(feature, "still_off").because(cause, reason.clone()));
        } else if state.on.get(feature) == Some(&true) {
            out.decided.push(FeatureResult::new(feature, "already_on"));
        } else {
            out.attempt.push(feature);
        }
    }
    out
}

/// The protections to try that a machine policy keeps off. The apply script
/// does not wait for them to come on.
pub fn locked_features(attempt: &[&'static str], state: &RawState) -> Vec<&'static str> {
    let locks = locks(&state.probes);
    attempt
        .iter()
        .copied()
        .filter(|f| lock_for(&locks, f).is_some())
        .collect()
}

/// Judges the protections that were tried.
pub fn judge(attempted: &[&'static str], state: &RawState, applied: &RawApply) -> Vec<FeatureResult> {
    let locks = locks(&state.probes);
    attempted
        .iter()
        .map(|feature| {
            let lock = lock_for(&locks, feature);
            if applied.on.get(*feature) == Some(&true) {
                let mut r = FeatureResult::new(feature, "turned_on");
                if let Some(l) = lock {
                    r.warning = Some(format!(
                        "{} also sets it off ({}), so it may be turned off again at the next policy refresh.",
                        l.source_text(),
                        l.setting
                    ));
                }
                return r;
            }
            let r = FeatureResult::new(feature, "still_off");
            if let Some(l) = lock {
                let cause = if l.source == "mdm" { "mdm" } else { "group_policy" };
                let mut reason = format!(
                    "{} sets it off ({}); a local change does not override it. Change the policy instead.",
                    l.source_text(),
                    l.setting
                );
                if let Some(e) = applied.errors.get(*feature) {
                    reason.push_str(&format!(" (Set-MpPreference: {})", e.trim()));
                }
                return r.because(cause, reason);
            }
            if let Some(e) = applied.errors.get(*feature) {
                return r.because("error", format!("Set-MpPreference failed: {}", e.trim()));
            }
            if applied.tamper_protected || state.tamper_protected {
                return r.because(
                    "tamper_protection",
                    "Defender kept its own value. Tamper protection blocks changes from scripts; change it in the Windows \
                     Security app or the device's Intune policy.",
                );
            }
            r.because(
                "unknown",
                "Defender accepted the change but still reports it off. Restart the device and check again; if it stays off, \
                 look for another security product or a policy that manages Defender.",
            )
        })
        .collect()
}

/// What to judge when the apply step did not finish (`why`): the protections as read back afterward, and for each one
/// still off, that the step was cut short.
pub fn cut_short(attempted: &[&'static str], after: &RawState, why: &str) -> RawApply {
    RawApply {
        errors: attempted
            .iter()
            .filter(|f| after.on.get(**f) != Some(&true))
            .map(|f| {
                (
                    f.to_string(),
                    format!("the step that turns protections on did not finish ({why})"),
                )
            })
            .collect(),
        on: after.on.clone(),
        notes: Vec::new(),
        tamper_protected: after.tamper_protected,
    }
}

/// Adds the IT-Kajigger policy's warning to protections that are on.
pub fn add_policy_warnings(results: &mut [FeatureResult], policy: &AntivirusPolicy) {
    for r in results.iter_mut().filter(|r| r.is_on()) {
        if let Some(value) = policy_turns_off(policy, &r.feature) {
            let note = format!(
                "The IT-Kajigger policy manages Microsoft Defender and sets this to {value}, so the agent changes it back the \
                 next time it applies the policy (at the latest within a day)."
            );
            r.warning = Some(match r.warning.take() {
                Some(w) => format!("{w} {note}"),
                None => note,
            });
        }
    }
}

/// The whole report.
#[derive(Debug, Default)]
pub struct Report {
    pub features: Vec<FeatureResult>,
    pub notes: Vec<String>,
    pub running_mode: String,
}

impl Report {
    /// The protections that were asked for and are not on.
    pub fn failures(&self) -> usize {
        self.features.iter().filter(|r| !r.is_on()).count()
    }
    pub fn result(&self) -> Value {
        json!({ "features": self.features, "notes": self.notes, "running_mode": self.running_mode })
    }
    pub fn lines(&self) -> Vec<String> {
        let mut out: Vec<String> = self.features.iter().map(FeatureResult::line).collect();
        if self.features.is_empty() {
            out.push("Every protection the agent can turn on is already on.".to_string());
        }
        out.extend(self.notes.iter().cloned());
        out
    }
    /// The job's error when something stayed off.
    pub fn error(&self) -> Option<String> {
        let failed = self.failures();
        (failed > 0).then(|| {
            format!(
                "{failed} of {} {} still off",
                self.features.len(),
                if self.features.len() == 1 {
                    "protection is"
                } else {
                    "protections are"
                }
            )
        })
    }
}

/// Reads Defender's state, turns on what can be turned on, and reads it back.
pub async fn run(_permit: &SystemChange, payload: &AvEnablePayload, policy: &AntivirusPolicy) -> Result<Report> {
    let probes = [("KJ_AV_PROBES", probes_env())];
    let state: RawState = crate::ps::run_json(STATE_SCRIPT, &probes, Duration::from_secs(120)).await?;
    let plan = plan(payload, &state);
    let mut features = plan.decided;
    let mut notes = Vec::new();
    if !plan.attempt.is_empty() {
        let env = [
            ("KJ_AV_FEATURES", plan.attempt.join(",")),
            ("KJ_AV_LOCKED", locked_features(&plan.attempt, &state).join(",")),
            ("KJ_AV_SERVER", if state.server { "1" } else { "0" }.to_string()),
        ];
        let applied: RawApply = match crate::ps::run_json(APPLY_SCRIPT, &env, Duration::from_secs(180)).await {
            Ok(applied) => applied,
            // Cut off or failed part way, after some Set-MpPreference calls may have run: what is on now is read
            // back, so the result names the protections that were turned on instead of only "did not finish".
            Err(e) => {
                let why = clean_text(&format!("{e:#}"), 300, false);
                match crate::ps::run_json::<RawState>(STATE_SCRIPT, &probes, Duration::from_secs(60)).await {
                    Ok(after) => cut_short(&plan.attempt, &after, &why),
                    Err(again) => {
                        return Err(e.context(format!(
                            "turning the protections on did not finish, and reading them back failed too ({again:#}); \
                             some may be on now"
                        )))
                    }
                }
            }
        };
        features.extend(judge(&plan.attempt, &state, &applied));
        notes = applied.notes;
    }
    // The agent's order, guidance last.
    features.sort_by_key(|r| {
        AV_ENABLE_FEATURES
            .iter()
            .position(|k| *k == r.feature)
            .unwrap_or(usize::MAX)
    });
    add_policy_warnings(&mut features, policy);
    Ok(Report {
        features,
        notes,
        running_mode: state.running_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::policy::PolicyConfig;

    fn probe_index(feature: &str, source: Source, name: &str) -> String {
        PROBES
            .iter()
            .position(|p| p.feature == feature && p.source == source && p.name == name)
            .expect("probe")
            .to_string()
    }

    fn healthy() -> RawState {
        RawState {
            has_defender: true,
            running_mode: "Normal".into(),
            antivirus_enabled: true,
            am_service_enabled: true,
            on: AV_ENABLE_FEATURES.iter().map(|k| (k.to_string(), true)).collect(),
            ..Default::default()
        }
    }

    fn off(mut s: RawState, features: &[&str]) -> RawState {
        for f in features {
            s.on.insert(f.to_string(), false);
        }
        s
    }

    fn ask(features: &[&str]) -> AvEnablePayload {
        AvEnablePayload {
            features: features.iter().map(|s| s.to_string()).collect(),
            all: false,
        }
    }

    #[test]
    fn every_feature_has_a_label_and_probes_point_at_known_features() {
        for f in AV_ENABLE_FEATURES.iter().chain(GUIDANCE_ONLY) {
            assert_ne!(label(f), "Unknown protection", "{f}");
        }
        for p in PROBES {
            assert!(
                p.feature == "antivirus" || AV_ENABLE_FEATURES.contains(&p.feature),
                "{}",
                p.feature
            );
            assert!(p.key.starts_with(r"HKLM:\SOFTWARE\"), "{}", p.key);
            assert!(p.key.is_ascii() && p.name.is_ascii());
        }
        let env: Value = serde_json::from_str(&probes_env()).expect("json");
        assert_eq!(env["probes"].as_array().map(Vec::len), Some(PROBES.len()));
    }

    #[test]
    fn scripts_are_ascii() {
        assert!(STATE_SCRIPT.is_ascii());
        assert!(APPLY_SCRIPT.is_ascii());
    }

    #[test]
    fn plan_tries_only_what_is_off_and_gives_guidance_for_the_rest() {
        let state = off(healthy(), &["realtime_protection", "pua_protection"]);
        let p = plan(
            &ask(&[
                "pua_protection",
                "realtime_protection",
                "behavior_monitoring",
                "tamper_protection",
                "tamper_protection",
                "format_disk",
            ]),
            &state,
        );
        assert_eq!(
            p.attempt,
            vec!["realtime_protection", "pua_protection"],
            "the agent's order"
        );
        let decided: Vec<(&str, &str)> = p.decided.iter().map(|r| (r.feature.as_str(), r.result)).collect();
        assert_eq!(
            decided,
            vec![
                ("tamper_protection", "not_supported"),
                ("format_disk", "not_supported"),
                ("behavior_monitoring", "already_on"),
            ]
        );
        assert_eq!(p.decided[0].cause, Some("manual_only"));
        assert!(p.decided[0]
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("Windows Security app"));
    }

    #[test]
    fn unknown_feature_names_are_bounded_before_they_are_echoed() {
        let mut features: Vec<String> = (0..10_000).map(|i| format!("unknown_{i}")).collect();
        features.insert(0, format!("bad\r\nforged line{}", "x".repeat(10_000)));
        let p = plan(&AvEnablePayload { features, all: false }, &healthy());
        assert_eq!(p.decided.len(), MAX_REQUESTED_FEATURES);
        assert!(p.decided.iter().all(|r| r.feature.chars().count() <= 64));
        assert!(!p.decided[0].feature.contains('\n') && !p.decided[0].line().contains('\r'));
    }

    #[test]
    fn all_means_every_supported_protection_that_is_off() {
        let state = off(healthy(), &["cloud_protection", "network_protection"]);
        let p = plan(
            &AvEnablePayload {
                features: vec![],
                all: true,
            },
            &state,
        );
        assert_eq!(p.attempt, vec!["cloud_protection", "network_protection"]);
        assert!(p.decided.is_empty());

        let p = plan(
            &AvEnablePayload {
                features: vec![],
                all: true,
            },
            &healthy(),
        );
        assert_eq!(p, Plan::default(), "nothing to do");
    }

    #[test]
    fn nothing_is_tried_while_defender_is_not_the_active_antivirus() {
        let mut passive = off(healthy(), &["realtime_protection"]);
        passive.running_mode = "Passive Mode".into();
        passive.other = vec![RawProduct {
            name: "Acme AV".into(),
            state: 397568,
        }];
        let p = plan(&ask(&["realtime_protection"]), &passive);
        assert!(p.attempt.is_empty());
        assert_eq!(p.decided[0].cause, Some("passive_mode"));
        assert!(p.decided[0].reason.as_deref().unwrap_or_default().contains("Acme AV"));

        let mut disabled = off(healthy(), &["realtime_protection"]);
        disabled.antivirus_enabled = false;
        disabled.running_mode = "Not running".into();
        disabled.other = passive.other.clone();
        assert_eq!(
            plan(&ask(&["realtime_protection"]), &disabled).decided[0].cause,
            Some("other_antivirus")
        );

        disabled.other.clear();
        disabled
            .probes
            .insert(probe_index("antivirus", Source::GroupPolicy, "DisableAntiSpyware"), 1);
        let r = &plan(&ask(&["realtime_protection"]), &disabled).decided[0];
        assert_eq!(r.cause, Some("defender_off"));
        assert!(r
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("DisableAntiSpyware = 1"));

        let missing = RawState::default();
        assert_eq!(
            plan(&ask(&["realtime_protection"]), &missing).decided[0].cause,
            Some("not_installed")
        );

        let silent = RawState {
            has_defender: true,
            status_error: Some("Provider load failure".into()),
            ..Default::default()
        };
        assert_eq!(
            plan(&ask(&["realtime_protection"]), &silent).decided[0].cause,
            Some("not_answering")
        );
    }

    #[test]
    fn locks_read_machine_policies() {
        let mut values = BTreeMap::new();
        values.insert(
            probe_index("realtime_protection", Source::GroupPolicy, "DisableRealtimeMonitoring"),
            0,
        );
        values.insert(
            probe_index("cloud_protection", Source::GroupPolicy, "SpynetReporting"),
            0,
        );
        values.insert(probe_index("pua_protection", Source::Mdm, "PUAProtection"), 2);
        values.insert(
            probe_index("network_protection", Source::Mdm, "EnableNetworkProtection"),
            1,
        );
        let found = locks(&values);
        let summary: Vec<(&str, &str)> = found.iter().map(|l| (l.feature, l.source)).collect();
        assert_eq!(
            summary,
            vec![("cloud_protection", "group_policy"), ("pua_protection", "mdm")],
            "values that leave a protection on are not locks"
        );
        assert_eq!(
            found[0].setting,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\SpynetReporting = 0"
        );
        assert_eq!(locks_inventory(&values).len(), 2);
    }

    #[test]
    fn locked_protections_are_not_waited_for() {
        let mut state = off(healthy(), &["pua_protection", "network_protection"]);
        state
            .probes
            .insert(probe_index("pua_protection", Source::GroupPolicy, "PUAProtection"), 0);
        let attempt = ["pua_protection", "network_protection"];
        assert_eq!(locked_features(&attempt, &state), vec!["pua_protection"]);
        assert!(locked_features(&attempt, &healthy()).is_empty());
    }

    #[test]
    fn judging_explains_what_stayed_off() {
        let mut state = off(
            healthy(),
            &[
                "realtime_protection",
                "behavior_monitoring",
                "ioav_protection",
                "cloud_protection",
            ],
        );
        state.probes.insert(
            probe_index("behavior_monitoring", Source::Mdm, "AllowBehaviorMonitoring"),
            0,
        );
        state.probes.insert(
            probe_index("realtime_protection", Source::GroupPolicy, "DisableRealtimeMonitoring"),
            1,
        );
        let applied = RawApply {
            on: [
                ("realtime_protection", true),
                ("behavior_monitoring", false),
                ("ioav_protection", false),
                ("cloud_protection", false),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
            errors: [("ioav_protection".to_string(), "0x800106ba ".to_string())].into(),
            ..Default::default()
        };
        let attempted = [
            "realtime_protection",
            "behavior_monitoring",
            "ioav_protection",
            "cloud_protection",
        ];
        let r = judge(&attempted, &state, &applied);
        assert_eq!(r[0].result, "turned_on");
        assert!(r[0].warning.as_deref().unwrap_or_default().contains("Group Policy"));
        assert_eq!((r[1].result, r[1].cause), ("still_off", Some("mdm")));
        assert!(r[1].reason.as_deref().unwrap_or_default().contains("Intune"));
        assert_eq!(r[2].cause, Some("error"));
        assert_eq!(r[2].reason.as_deref(), Some("Set-MpPreference failed: 0x800106ba"));
        assert_eq!(r[3].cause, Some("unknown"));

        let tamper = RawApply {
            tamper_protected: true,
            ..Default::default()
        };
        assert_eq!(
            judge(&["cloud_protection"], &state, &tamper)[0].cause,
            Some("tamper_protection")
        );
    }

    #[test]
    fn the_kajigger_policy_warning_names_the_value_it_sets() {
        let policy = PolicyConfig::from_value(&json!({ "antivirus": {
            "manage": true, "realtime_protection": false, "pua_protection": "audit",
            "network_protection": "enabled", "cloud_protection": "basic"
        }}))
        .expect("policy")
        .antivirus;
        assert_eq!(policy_turns_off(&policy, "realtime_protection").as_deref(), Some("off"));
        assert_eq!(policy_turns_off(&policy, "behavior_monitoring"), None);
        assert_eq!(policy_turns_off(&policy, "pua_protection").as_deref(), Some("audit"));
        assert_eq!(policy_turns_off(&policy, "network_protection"), None);
        assert_eq!(policy_turns_off(&policy, "cloud_protection"), None);
        assert_eq!(policy_turns_off(&policy, "ioav_protection"), None);
        let unmanaged = AntivirusPolicy {
            manage: false,
            ..policy.clone()
        };
        assert_eq!(policy_turns_off(&unmanaged, "realtime_protection"), None);

        let mut results = vec![
            FeatureResult::new("realtime_protection", "turned_on"),
            FeatureResult::new("pua_protection", "still_off"),
        ];
        add_policy_warnings(&mut results, &policy);
        assert!(results[0]
            .warning
            .as_deref()
            .unwrap_or_default()
            .contains("sets this to off"));
        assert_eq!(results[1].warning, None, "only protections that are on get the warning");
    }

    #[test]
    fn the_report_reads_well() {
        let report = Report {
            features: vec![
                FeatureResult::new("realtime_protection", "turned_on"),
                FeatureResult::new("cloud_protection", "still_off")
                    .because("group_policy", "Group Policy sets it off."),
            ],
            notes: vec!["A note.".into()],
            running_mode: "Normal".into(),
        };
        assert_eq!(report.failures(), 1);
        assert_eq!(report.error().as_deref(), Some("1 of 2 protections are still off"));
        assert_eq!(
            report.lines(),
            vec![
                "Real-time protection: turned on.".to_string(),
                "Cloud-delivered protection: still off. Group Policy sets it off.".to_string(),
                "A note.".to_string(),
            ]
        );
        assert_eq!(report.result()["features"][1]["cause"], "group_policy");
        assert!(report.result()["features"][0].get("cause").is_none());
        let empty = Report::default();
        assert_eq!(empty.error(), None);
        assert_eq!(empty.lines().len(), 1);
    }

    /// An apply step cut off after turning some protections on: the result names those, not only the failure.
    #[test]
    fn a_cut_off_apply_step_still_says_what_was_turned_on() {
        let attempted = ["realtime_protection", "cloud_protection"];
        let before = RawState {
            has_defender: true,
            on: [
                ("realtime_protection".to_string(), false),
                ("cloud_protection".to_string(), false),
            ]
            .into(),
            ..RawState::default()
        };
        let after = RawState {
            on: [
                ("realtime_protection".to_string(), true),
                ("cloud_protection".to_string(), false),
            ]
            .into(),
            ..before.clone()
        };
        let applied = cut_short(&attempted, &after, "PowerShell did not finish within 180 seconds");
        let results = judge(&attempted, &before, &applied);
        assert_eq!(results[0].result, "turned_on");
        assert_eq!(results[1].result, "still_off");
        assert_eq!(results[1].cause, Some("error"));
        let reason = results[1].reason.as_deref().expect("reason");
        assert!(
            reason.contains("did not finish (PowerShell did not finish within 180 seconds)"),
            "{reason}"
        );
    }

    /// The scripts are parsed, not run: the apply script changes Defender.
    #[cfg(windows)]
    #[tokio::test]
    async fn scripts_parse() {
        const PARSE: &str = r#"
$errs = $null
$tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($env:KJ_SCRIPT, [ref]$tokens, [ref]$errs)
@{ errors = @($errs | ForEach-Object { [string]$_.Message }) } | ConvertTo-Json -Compress
"#;
        for (name, script) in [
            ("state", STATE_SCRIPT),
            ("apply", APPLY_SCRIPT),
            ("inventory", super::super::ANTIVIRUS_SCRIPT),
            ("threat action", super::super::THREAT_ACTION_SCRIPT),
        ] {
            let v: Value = crate::ps::run_json(PARSE, &[("KJ_SCRIPT", script.to_string())], Duration::from_secs(60))
                .await
                .expect("parse");
            assert_eq!(v["errors"], json!([]), "{name}");
        }
    }

    /// Reads Defender's state on this machine without changing anything.
    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "reads the local Defender state; run by hand"]
    async fn state_script_runs() {
        let probes = [("KJ_AV_PROBES", probes_env())];
        let state: RawState = crate::ps::run_json(STATE_SCRIPT, &probes, Duration::from_secs(120))
            .await
            .expect("state");
        println!("{state:#?}");
        println!("{:?}", defender_blocker(&state));
    }
}
