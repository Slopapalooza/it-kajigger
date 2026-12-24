//! Whether BitLocker can be turned on for the Windows drive, as a list of checks.
//!
//! PowerShell only gathers facts (all of them readable without changing anything); the decisions and the
//! explanations are made here so they can be tested. The result travels in the `encryption` inventory section as
//! `readiness`, and the `bitlocker_enable` job evaluates it again right before it changes anything.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::inventory::encryption::snake;

const FACTS_SCRIPT: &str = r#"
$WarningPreference = 'SilentlyContinue'
$r = [ordered]@{}
$os = KjTry { Get-CimInstance Win32_OperatingSystem }
$cv = KjTry { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
$r.caption = [string]$os.Caption
$r.product_type = $null
if ($os) { $r.product_type = [int]$os.ProductType }
$r.edition_id = [string]$cv.EditionID
$r.system_drive = [string]$env:SystemDrive
$r.cmdlets = [bool](Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)
$r.firmware = [string]$env:firmware_type

$sb = KjTry { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' }
$r.secure_boot = $null
if ($null -ne $sb -and $null -ne $sb.UEFISecureBootEnabled) { $r.secure_boot = ([int]$sb.UEFISecureBootEnabled -eq 1) }

$tpm = [ordered]@{ error = ''; spec_version = ''; device = '' }
try {
    $t = Get-Tpm
    # Without administrator rights Get-Tpm answers with empty fields instead of an error.
    if ($null -eq $t -or $null -eq $t.TpmPresent) { $tpm.error = 'the TPM state can only be read with administrator rights' }
    else {
        $tpm.present = [bool]$t.TpmPresent; $tpm.ready = [bool]$t.TpmReady; $tpm.enabled = [bool]$t.TpmEnabled
        $tpm.activated = [bool]$t.TpmActivated; $tpm.owned = [bool]$t.TpmOwned; $tpm.restart_pending = [bool]$t.RestartPending
    }
} catch { $tpm.error = [string]$_.Exception.Message }
$w = KjTry { Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm }
if ($w) { $tpm.spec_version = [string]$w.SpecVersion }
# What Get-Tpm's RestartPending is about: a request to the firmware that it has not carried out (0: none).
$tpm.request = $null
if ($w) {
    $q = KjTry { Invoke-CimMethod -InputObject $w -MethodName GetPhysicalPresenceRequest }
    if ($q -and [int64]$q.ReturnValue -eq 0) { $tpm.request = [int64]$q.Request }
}
$pnp = KjTry { @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SecurityDevices'") | Where-Object { [string]$_.Name -like '*Trusted Platform Module*' } | Select-Object -First 1 }
if ($pnp) { $tpm.device = [string]$pnp.Name }
$r.tpm = $tpm

$r.partition_error = ''
$r.system_partitions = @()
try {
    $osp = Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':'))
    $r.os_partition = @{ disk = [int]$osp.DiskNumber; partition = [int]$osp.PartitionNumber }
    $r.partition_style = [string](Get-Disk -Number $osp.DiskNumber).PartitionStyle
    $r.system_partitions = @(Get-Partition | Where-Object { $_.IsSystem } | ForEach-Object {
        @{ disk = [int]$_.DiskNumber; partition = [int]$_.PartitionNumber; is_boot = [bool]$_.IsBoot }
    })
} catch { $r.partition_error = [string]$_.Exception.Message }

$r.winre = ''
$re = KjTry { [xml](Get-Content -Raw -LiteralPath (Join-Path $env:SystemRoot 'System32\Recovery\ReAgent.xml')) }
if ($re -and $re.WindowsRE -and $re.WindowsRE.InstallState) {
    if ([string]$re.WindowsRE.InstallState.state -eq '1') { $r.winre = 'enabled' } else { $r.winre = 'disabled' }
}
if (-not $r.winre) {
    $info = KjTry { (& "$env:SystemRoot\System32\reagentc.exe" /info 2>$null) -join "`n" }
    if ($info -match 'Windows RE status:\s*(Enabled|Disabled)') { $r.winre = $Matches[1].ToLower() }
}

# Windows refuses the TPM protector while a bootable CD or DVD is in a drive. A disc counts as bootable when it
# carries a boot manager (Windows setup and recovery discs, most installers and live discs).
$r.discs_error = ''
$r.discs = @()
try {
    $r.discs = @(Get-CimInstance Win32_CDROMDrive | Where-Object { $_.MediaLoaded -and $_.Drive } | ForEach-Object {
        $root = [string]$_.Drive + '\'
        $bootable = $false
        foreach ($p in 'bootmgr', 'efi\boot', 'boot\etfsboot.com', 'isolinux') {
            if (Test-Path -LiteralPath (Join-Path $root $p)) { $bootable = $true }
        }
        @{ drive = [string]$_.Drive; label = [string]$_.VolumeName; bootable = $bootable }
    })
} catch { $r.discs_error = [string]$_.Exception.Message }

# Whether a hardware test waits for the next restart (Win32_EncryptableVolume.GetHardwareTestStatus: 0 none pending,
# 1 failed, 2 pending). Read-only; answers only for the Windows drive and only with administrator rights.
$r.hardware_test = $null
$ev = KjTry { Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='" + $env:SystemDrive + "'") }
if ($ev) {
    $h = KjTry { Invoke-CimMethod -InputObject $ev -MethodName GetHardwareTestStatus }
    if ($h -and [int]$h.ReturnValue -eq 0) { $r.hardware_test = [int]$h.TestStatus }
}

$fve = KjTry { Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' }
$policy = [ordered]@{}
foreach ($n in 'UseAdvancedStartup','UseTPM','UseTPMPIN','UseTPMKey','UseTPMKeyPIN','OSRecovery','OSRecoveryPassword',
               'OSRequireActiveDirectoryBackup','OSActiveDirectoryBackup','EncryptionMethodWithXtsOs','OSEncryptionType') {
    if ($fve -and $null -ne $fve.$n) { $policy[$n] = [int]$fve.$n }
}
$r.policy = $policy
$r | ConvertTo-Json -Depth 5 -Compress
"#;

/// What the facts script reports.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub caption: String,
    pub product_type: Option<i64>,
    pub edition_id: String,
    pub system_drive: String,
    pub cmdlets: bool,
    pub firmware: String,
    pub secure_boot: Option<bool>,
    pub tpm: Tpm,
    pub os_partition: Option<PartitionRef>,
    pub partition_style: String,
    pub system_partitions: Vec<SystemPartition>,
    pub partition_error: String,
    pub winre: String,
    /// The discs in CD and DVD drives.
    pub discs: Vec<Disc>,
    pub discs_error: String,
    /// Values under `HKLM\SOFTWARE\Policies\Microsoft\FVE` (BitLocker group policy) that are set.
    pub policy: BTreeMap<String, i64>,
    /// `GetHardwareTestStatus` for the Windows drive: 0 no test pending, 1 failed, 2 pending; `None` unknown.
    pub hardware_test: Option<i64>,
}

/// `GetHardwareTestStatus`: no hardware test is pending.
const HARDWARE_TEST_NONE_PENDING: i64 = 0;

/// A disc in a CD or DVD drive.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Disc {
    pub drive: String,
    pub label: String,
    /// It carries a boot manager, so the computer could start from it.
    pub bootable: bool,
}

impl Facts {
    /// The Windows drive, such as `C:`.
    pub fn drive(&self) -> String {
        if self.system_drive.trim().is_empty() {
            "C:".to_string()
        } else {
            drive(&self.system_drive)
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Tpm {
    pub present: Option<bool>,
    pub ready: Option<bool>,
    pub enabled: Option<bool>,
    pub activated: Option<bool>,
    pub owned: Option<bool>,
    /// The firmware holds a request about the TPM that it has not carried out. That is all Windows means by this: the
    /// TPM may be ready all the same, and some firmware keeps such a request through every restart.
    pub restart_pending: Option<bool>,
    /// Which request that is (`Win32_Tpm.GetPhysicalPresenceRequest`): 0 none, `None` unknown.
    pub request: Option<i64>,
    pub spec_version: String,
    /// The TPM's device name in Device Manager ("Trusted Platform Module 2.0"), readable without administrator
    /// rights.
    pub device: String,
    pub error: String,
}

/// What a request to the firmware about the TPM would do to a drive that BitLocker protects with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    /// Nothing: it turns the TPM on, or changes a setting.
    Harmless,
    /// Windows would ask for the recovery key after it, with what it does to the TPM.
    Harmful(&'static str),
}

/// The requests of the TCG's Physical Presence Interface. One that is not known here counts as harmful.
fn request_effect(code: i64) -> Request {
    match code {
        // Turn it on (1, 3, 6), who may own it (8 to 10), what needs somebody at the device (15 to 20, 25 to 32), log
        // every digest (33), and settings about disks (96 to 101).
        1 | 3 | 6 | 8..=10 | 15..=20 | 25..=33 | 96..=101 => Request::Harmless,
        5 | 14 | 21 | 22 => Request::Harmful("clear the TPM"),
        2 | 4 | 7 | 11 => Request::Harmful("turn the TPM off"),
        23 => Request::Harmful("change what the TPM measures"),
        24 => Request::Harmful("replace the TPM's identity"),
        _ => Request::Harmful("change the TPM"),
    }
}

impl Tpm {
    /// The request the firmware still has to carry out, when it would lock a drive BitLocker protects: what it does.
    fn harmful_request(&self) -> Option<&'static str> {
        match (self.request, self.restart_pending) {
            (Some(0), _) | (None, None | Some(false)) => None,
            (Some(code), _) => match request_effect(code) {
                Request::Harmless => None,
                Request::Harmful(what) => Some(what),
            },
            (None, Some(true)) => Some("change the TPM"),
        }
    }

    /// "2.0" or "1.2", from the TPM itself or else from its device name.
    pub fn version(&self) -> String {
        let spec = tpm_version(&self.spec_version);
        if !spec.is_empty() {
            return spec.to_string();
        }
        self.device
            .split_whitespace()
            .last()
            .filter(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.') && v.contains('.'))
            .unwrap_or("")
            .to_string()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PartitionRef {
    pub disk: i64,
    pub partition: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SystemPartition {
    pub disk: i64,
    pub partition: i64,
    pub is_boot: bool,
}

/// The Windows drive as the `encryption` section reports it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OsVolume {
    pub mount_point: String,
    pub protection: String,
    pub status: String,
    pub percent: i64,
    pub locked: bool,
    pub protectors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Fine.
    Pass,
    /// Does not stop BitLocker, but worth fixing.
    Warn,
    /// Stops BitLocker from being turned on here.
    Fail,
    /// Could not be determined; does not stop it.
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub label: String,
    pub status: Status,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

/// Where the Windows drive stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Every check passed (warnings allowed): BitLocker can be turned on.
    Ready,
    /// At least one check failed.
    Blocked,
    /// BitLocker already protects the drive.
    Protected,
    /// Encryption or decryption is running or paused.
    InProgress,
    /// BitLocker was turned on with the hardware test; it starts encrypting after the next restart.
    PendingRestart,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness {
    /// The Windows drive, such as `C:`.
    pub mount_point: String,
    pub state: State,
    pub ready: bool,
    /// The encryption method group policy requires for the Windows drive (`XtsAes256`, ...), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_method: Option<String>,
    /// Whether group policy requires used-space-only (true) or full (false) encryption, if it decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_used_space_only: Option<bool>,
    pub checks: Vec<Check>,
}

impl Readiness {
    /// The checks that stop BitLocker, as one sentence list.
    pub fn blocking_summary(&self) -> String {
        let failed: Vec<String> = self
            .checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .map(|c| format!("{}: {}", c.label, c.detail))
            .collect();
        if failed.is_empty() {
            match self.state {
                State::Protected => "BitLocker is already on".to_string(),
                State::InProgress => "encryption or decryption is already in progress".to_string(),
                State::PendingRestart => "BitLocker is already waiting for a restart to start encrypting".to_string(),
                _ => "the checks did not pass".to_string(),
            }
        } else {
            failed.join("; ")
        }
    }
}

/// Gathers the facts. Nothing on the machine is changed.
pub async fn facts() -> Result<Facts> {
    crate::ps::run_json(FACTS_SCRIPT, &[], Duration::from_secs(90)).await
}

fn check(id: &str, label: &str, status: Status, detail: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        id: id.to_string(),
        label: label.to_string(),
        status,
        detail: detail.into(),
        fix: fix.into(),
    }
}

fn yes_no(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

/// "2.0, 0, 1.38" to "2.0".
fn tpm_version(spec: &str) -> &str {
    spec.split(',').next().unwrap_or("").trim()
}

/// The drive letter part of `C:` (or `C:\`), uppercase, with the colon.
pub fn drive(mount: &str) -> String {
    let m = mount.trim().trim_end_matches('\\');
    m.to_ascii_uppercase()
}

fn is_home(f: &Facts) -> bool {
    f.edition_id.trim().to_ascii_lowercase().starts_with("core")
}

fn edition(f: &Facts) -> Check {
    let name = if f.caption.trim().is_empty() {
        "This edition of Windows"
    } else {
        f.caption.trim()
    };
    if is_home(f) {
        return check(
            "edition",
            "Windows edition",
            Status::Fail,
            format!("{name} does not include BitLocker."),
            "Upgrade the device to Windows Pro, Enterprise, or Education. Home editions only have Device Encryption, which this feature does not manage.",
        );
    }
    if !f.cmdlets {
        if matches!(f.product_type, Some(2) | Some(3)) {
            return check(
                "edition",
                "Windows edition",
                Status::Fail,
                format!("The BitLocker Drive Encryption feature is not installed on {name}."),
                "Install it with Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools, then restart.",
            );
        }
        return check(
            "edition",
            "Windows edition",
            Status::Fail,
            format!("The BitLocker tools were not found on {name}."),
            "Check that this edition includes BitLocker and that the BitLocker feature has not been removed.",
        );
    }
    check(
        "edition",
        "Windows edition",
        Status::Pass,
        format!("{name} includes BitLocker."),
        "",
    )
}

fn os_volume(drive: &str, v: Option<&OsVolume>, hardware_test: Option<i64>) -> (Check, Option<State>) {
    let label = "Windows drive";
    let Some(v) = v else {
        return (
            check(
                "os_volume",
                label,
                Status::Fail,
                format!("BitLocker did not report the Windows drive ({drive})."),
                "Refresh the inventory. If it stays missing, run Get-BitLockerVolume on the device to see why.",
            ),
            None,
        );
    };
    let has = |p: &str| v.protectors.iter().any(|x| x == p);
    if v.locked {
        return (
            check(
                "os_volume",
                label,
                Status::Fail,
                format!("{drive} is locked."),
                "Unlock the drive first.",
            ),
            None,
        );
    }
    if v.protection == "on" {
        return (
            check(
                "os_volume",
                label,
                Status::Pass,
                format!("BitLocker already protects {drive}."),
                "",
            ),
            Some(State::Protected),
        );
    }
    match v.status.as_str() {
        "encryption_in_progress" | "decryption_in_progress" | "encryption_paused" | "decryption_paused" => {
            let p = v.percent;
            let (detail, fix) = match v.status.as_str() {
                "encryption_in_progress" => (format!("{drive} is being encrypted ({p}%)."), "Wait until it finishes."),
                "decryption_in_progress" => (format!("{drive} is being decrypted ({p}%)."), "Wait until it finishes."),
                "encryption_paused" => (
                    format!("Encryption of {drive} is paused at {p}%."),
                    "Resume it with manage-bde -resume on the device.",
                ),
                _ => (
                    format!("Decryption of {drive} is paused at {p}%."),
                    "Resume it with manage-bde -resume on the device.",
                ),
            };
            (check("os_volume", label, Status::Fail, detail, fix), Some(State::InProgress))
        }
        // A TPM protector on a drive that is not encrypted, and Windows says no hardware test waits for a restart:
        // the `Enable-BitLocker` that added it was cut short (the agent stopped in the middle) or someone added the
        // protector by hand. A restart starts nothing here, so it is not reported as waiting for one.
        "fully_decrypted" if has("tpm") && hardware_test == Some(HARDWARE_TEST_NONE_PENDING) => (
            check(
                "os_volume",
                label,
                Status::Fail,
                format!("{drive} has a TPM protector but is not encrypted, and no hardware test is waiting for a restart; turning BitLocker on was not finished."),
                format!("Nothing is encrypted yet: remove the drive's key protectors (Get-BitLockerVolume -MountPoint {drive}, then Remove-BitLockerKeyProtector for each) and turn BitLocker on again."),
            ),
            None,
        ),
        "fully_decrypted" if has("tpm") => (
            check(
                "os_volume",
                label,
                Status::Pass,
                format!("BitLocker is set up on {drive} and starts encrypting after the next restart (hardware test)."),
                "Restart the device.",
            ),
            Some(State::PendingRestart),
        ),
        "fully_decrypted" => (
            check("os_volume", label, Status::Pass, format!("{drive} is not encrypted."), ""),
            None,
        ),
        "fully_encrypted" if v.protectors.is_empty() => (
            check(
                "os_volume",
                label,
                Status::Pass,
                format!("Windows encrypted {drive} but has not protected it yet (waiting for activation). Turning BitLocker on protects it."),
                "",
            ),
            None,
        ),
        // Recovery passwords alone do not switch protection on: this is still a drive waiting for activation, with
        // keys left by a job that was interrupted between adding its key and the server storing it (agent restart,
        // power loss). Calling it suspended would block every later attempt and suggest Resume-BitLocker, which
        // does not apply without a TPM protector.
        "fully_encrypted" if v.protectors.iter().all(|p| p == "recovery_password") => (
            check(
                "os_volume",
                label,
                Status::Pass,
                format!(
                    "Windows encrypted {drive} but has not protected it yet (waiting for activation; it has {} recovery {} but no TPM protector). Turning BitLocker on protects it.",
                    v.protectors.len(),
                    if v.protectors.len() == 1 { "password" } else { "passwords" }
                ),
                "",
            ),
            None,
        ),
        "fully_encrypted" => (
            check(
                "os_volume",
                label,
                Status::Fail,
                format!("BitLocker protection is suspended on {drive}."),
                format!("Resume it with Resume-BitLocker -MountPoint {drive}; it does not need to be turned on again."),
            ),
            None,
        ),
        other => (
            check(
                "os_volume",
                label,
                Status::Fail,
                format!(
                    "{drive} reports the state \"{}\".",
                    if other.is_empty() { "unknown" } else { other }
                ),
                "Check the drive with Get-BitLockerVolume on the device.",
            ),
            None,
        ),
    }
}

/// Cancels the request the firmware holds about the TPM (`SetPhysicalPresenceRequest`: 0 clears a pending request).
const CANCEL_REQUEST: &str = r"Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm | Invoke-CimMethod -MethodName SetPhysicalPresenceRequest -Arguments @{Request=[uint32]0}";

fn tpm(f: &Facts) -> Check {
    let t = &f.tpm;
    let label = "TPM";
    if t.present.is_none() {
        let why = if t.error.trim().is_empty() {
            "no answer".to_string()
        } else {
            t.error.trim().chars().take(200).collect()
        };
        let seen = if t.device.trim().is_empty() {
            String::new()
        } else {
            format!(" Windows lists a {}.", t.device.trim())
        };
        return check(
            "tpm",
            label,
            Status::Fail,
            format!("The TPM could not be read: {why}.{seen}"),
            "The agent reads the TPM as the system account. Open tpm.msc on the device to see its state.",
        );
    }
    if t.present == Some(false) {
        return check(
            "tpm",
            label,
            Status::Fail,
            "No TPM was found.",
            "Turn the TPM on in the firmware settings (it may be called Intel PTT, AMD fTPM, or Security Chip). A virtual machine needs a virtual TPM.",
        );
    }
    if t.ready != Some(true) && t.restart_pending == Some(true) {
        return check(
            "tpm",
            label,
            Status::Fail,
            "The TPM is not ready and waits for a restart to finish a change.",
            "Restart the device, then check again.",
        );
    }
    if let Some(what) = t.harmful_request() {
        return check(
            "tpm",
            label,
            Status::Fail,
            format!("The firmware still has a request to {what}. Once BitLocker is on, that would make Windows ask for the recovery key."),
            format!("Restart the device once. If the request is still there, the firmware ignores it, and restarting again does not help: cancel it in PowerShell as administrator with {CANCEL_REQUEST}, then check again."),
        );
    }
    if t.ready != Some(true) {
        return check(
            "tpm",
            label,
            Status::Fail,
            format!(
                "The TPM is present but not ready (enabled: {}, activated: {}, owned: {}).",
                yes_no(t.enabled),
                yes_no(t.activated),
                yes_no(t.owned)
            ),
            "Turn it on and activate it in the firmware settings, or run Initialize-Tpm (or open tpm.msc and choose Prepare the TPM), then restart.",
        );
    }
    let version = t.version();
    let detail = if version.is_empty() {
        "The TPM is ready.".to_string()
    } else {
        format!("TPM {version} is ready.")
    };
    check("tpm", label, Status::Pass, detail, "")
}

fn firmware(f: &Facts) -> Check {
    let label = "Firmware";
    let version = f.tpm.version();
    match f.firmware.trim().to_ascii_lowercase().as_str() {
        "uefi" => check("firmware", label, Status::Pass, "UEFI.", ""),
        "legacy" | "bios" => {
            if version.starts_with('2') {
                check(
                    "firmware",
                    label,
                    Status::Fail,
                    "Windows starts in Legacy BIOS mode, and BitLocker cannot use a TPM 2.0 that way.",
                    "Convert the disk to GPT with mbr2gpt /convert /allowFullOS, switch the firmware from Legacy (CSM) to UEFI, and restart.",
                )
            } else if version.starts_with('1') {
                check(
                    "firmware",
                    label,
                    Status::Pass,
                    "Legacy BIOS, which works with this TPM 1.2.",
                    "",
                )
            } else {
                check(
                    "firmware",
                    label,
                    Status::Warn,
                    "Legacy BIOS. BitLocker supports it only with a TPM 1.2.",
                    "Use UEFI mode where the device supports it.",
                )
            }
        }
        _ => check(
            "firmware",
            label,
            Status::Info,
            "The firmware type could not be determined.",
            "",
        ),
    }
}

fn secure_boot(f: &Facts) -> Check {
    let label = "Secure Boot";
    let legacy = matches!(f.firmware.trim().to_ascii_lowercase().as_str(), "legacy" | "bios");
    match f.secure_boot {
        Some(true) => check("secure_boot", label, Status::Pass, "On.", ""),
        Some(false) => check(
            "secure_boot",
            label,
            Status::Warn,
            "Secure Boot is off. BitLocker still works, but firmware and boot changes are then more likely to ask for the recovery key.",
            "Turn Secure Boot on in the firmware settings.",
        ),
        None if legacy => check(
            "secure_boot",
            label,
            Status::Warn,
            "Not available: Secure Boot needs UEFI firmware.",
            "",
        ),
        None => check("secure_boot", label, Status::Info, "The Secure Boot state could not be read.", ""),
    }
}

fn system_partition(f: &Facts) -> Check {
    let label = "System partition";
    if !f.partition_error.trim().is_empty() {
        return check(
            "system_partition",
            label,
            Status::Warn,
            format!(
                "The partitions could not be read: {}",
                f.partition_error.trim().chars().take(200).collect::<String>()
            ),
            "",
        );
    }
    let fix = "Create one with bdehdcfg -target default (it takes about 350 MB from the Windows drive), restart, and check again.";
    let Some(os) = f.os_partition else {
        return check(
            "system_partition",
            label,
            Status::Warn,
            "The Windows partition could not be found.",
            "",
        );
    };
    let separate = f
        .system_partitions
        .iter()
        .any(|p| !(p.disk == os.disk && p.partition == os.partition) && !p.is_boot);
    if separate {
        let kind = if f.partition_style.eq_ignore_ascii_case("gpt") {
            "an EFI system partition"
        } else {
            "a separate system partition"
        };
        return check(
            "system_partition",
            label,
            Status::Pass,
            format!("Windows starts from {kind}."),
            "",
        );
    }
    if f.system_partitions.is_empty() {
        return check(
            "system_partition",
            label,
            Status::Fail,
            "No system partition was found. BitLocker needs a separate, unencrypted partition to start Windows from.",
            fix,
        );
    }
    check(
        "system_partition",
        label,
        Status::Fail,
        "Windows starts from the same partition it is installed on. BitLocker needs a separate, unencrypted partition to start from.",
        fix,
    )
}

fn winre(f: &Facts) -> Check {
    let label = "Windows Recovery Environment";
    match f.winre.as_str() {
        "enabled" => check("winre", label, Status::Pass, "On.", ""),
        "disabled" => check(
            "winre",
            label,
            Status::Warn,
            "The Windows Recovery Environment is off. BitLocker works without it, but the device then has no repair tools when it asks for the recovery key.",
            "Turn it on with reagentc /enable.",
        ),
        _ => check("winre", label, Status::Info, "Its state could not be read.", ""),
    }
}

fn policy_value(f: &Facts, name: &str) -> Option<i64> {
    f.policy.get(name).copied()
}

/// The method group policy requires for the Windows drive.
pub fn policy_method(f: &Facts) -> Option<String> {
    match policy_value(f, "EncryptionMethodWithXtsOs")? {
        3 => Some("Aes128".into()),
        4 => Some("Aes256".into()),
        6 => Some("XtsAes128".into()),
        7 => Some("XtsAes256".into()),
        _ => None,
    }
}

/// Whether group policy requires used-space-only encryption (true) or full encryption (false).
pub fn policy_used_space_only(f: &Facts) -> Option<bool> {
    match policy_value(f, "OSEncryptionType")? {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

fn group_policy(f: &Facts) -> Check {
    let label = "Group policy";
    let advanced = policy_value(f, "UseAdvancedStartup") == Some(1);
    let tpm_only_refused = advanced
        && (policy_value(f, "UseTPM") == Some(0)
            || policy_value(f, "UseTPMPIN") == Some(1)
            || policy_value(f, "UseTPMKey") == Some(1)
            || policy_value(f, "UseTPMKeyPIN") == Some(1));
    if tpm_only_refused {
        return check(
            "group_policy",
            label,
            Status::Fail,
            "A group policy requires a startup PIN or key, or does not allow the TPM on its own. This feature turns BitLocker on with the TPM only.",
            "Allow the TPM on its own in \"Require additional authentication at startup\", or turn BitLocker on at the device.",
        );
    }
    let recovery_policy = policy_value(f, "OSRecovery") == Some(1);
    if recovery_policy && policy_value(f, "OSRecoveryPassword") == Some(0) {
        return check(
            "group_policy",
            label,
            Status::Fail,
            "A group policy does not allow 48-digit recovery passwords, so there would be no recovery key to store here.",
            "Allow recovery passwords in \"Choose how BitLocker-protected operating system drives can be recovered\".",
        );
    }
    if recovery_policy && policy_value(f, "OSRequireActiveDirectoryBackup") == Some(1) {
        return check(
            "group_policy",
            label,
            Status::Warn,
            "A group policy requires the recovery key to be backed up to Active Directory first. BitLocker turns on only while the device can reach a domain controller.",
            "",
        );
    }
    let mut notes = Vec::new();
    if let Some(m) = policy_method(f) {
        notes.push(format!("it requires {m}"));
    }
    match policy_used_space_only(f) {
        Some(true) => notes.push("it requires used-space-only encryption".to_string()),
        Some(false) => notes.push("it requires full encryption".to_string()),
        None => {}
    }
    if notes.is_empty() {
        check("group_policy", label, Status::Pass, "No BitLocker policy stops it.", "")
    } else {
        check(
            "group_policy",
            label,
            Status::Pass,
            format!("No BitLocker policy stops it; {}.", notes.join(" and ")),
            "",
        )
    }
}

/// Windows refuses the TPM protector while a bootable disc is in a CD or DVD drive ("BitLocker Drive Encryption
/// detected bootable media (CD or DVD) in the computer").
fn boot_media(f: &Facts) -> Check {
    let label = "DVD drive";
    if !f.discs_error.is_empty() {
        return check(
            "boot_media",
            label,
            Status::Info,
            "Whether a bootable disc is in a DVD drive could not be read.",
            "",
        );
    }
    let bootable: Vec<String> = f
        .discs
        .iter()
        .filter(|d| d.bootable)
        .map(|d| match d.label.trim() {
            "" => drive(&d.drive),
            name => format!("{} ({name})", drive(&d.drive)),
        })
        .collect();
    let detail = match bootable.len() {
        0 => return check("boot_media", label, Status::Pass, "No bootable disc.", ""),
        1 => format!("{} holds a bootable disc.", bootable[0]),
        _ => format!("{} hold bootable discs.", bootable.join(" and ")),
    };
    check(
        "boot_media",
        label,
        Status::Fail,
        format!("{detail} Windows does not turn BitLocker on while one is in the computer."),
        "Remove the disc (on a virtual machine, eject the ISO), then refresh the inventory. No restart is needed.",
    )
}

fn pending_restart(reboot_pending: bool) -> Check {
    if reboot_pending {
        check(
            "pending_restart",
            "Pending restart",
            Status::Warn,
            "Windows has a restart pending (updates or servicing).",
            "Restart the device first, so the pending changes finish before BitLocker starts.",
        )
    } else {
        check("pending_restart", "Pending restart", Status::Pass, "None.", "")
    }
}

/// Evaluates the checks for the Windows drive.
pub fn evaluate(f: &Facts, volume: Option<&OsVolume>, reboot_pending: bool) -> Readiness {
    let drive = f.drive();
    let (volume_check, volume_state) = os_volume(&drive, volume, f.hardware_test);
    let checks = vec![
        edition(f),
        volume_check,
        tpm(f),
        firmware(f),
        secure_boot(f),
        system_partition(f),
        winre(f),
        group_policy(f),
        boot_media(f),
        pending_restart(reboot_pending),
    ];
    let state = match volume_state {
        Some(s) => s,
        None if checks.iter().any(|c| c.status == Status::Fail) => State::Blocked,
        None => State::Ready,
    };
    Readiness {
        mount_point: drive,
        state,
        ready: state == State::Ready,
        policy_method: policy_method(f),
        policy_used_space_only: policy_used_space_only(f),
        checks,
    }
}

/// The Windows drive from an `encryption` document's `volumes`.
pub fn find_os_volume(doc: &Value, drive_name: &str) -> Option<OsVolume> {
    let want = drive(drive_name);
    doc["volumes"]
        .as_array()?
        .iter()
        .filter_map(|v| serde_json::from_value::<OsVolume>(v.clone()).ok())
        .find(|v| drive(&v.mount_point) == want)
        .map(|mut v| {
            v.status = snake(&v.status);
            v
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good() -> Facts {
        serde_json::from_value(json!({
            "caption": "Microsoft Windows 11 Pro", "product_type": 1, "edition_id": "Professional", "system_drive": "C:",
            "cmdlets": true, "firmware": "UEFI", "secure_boot": true,
            "tpm": { "present": true, "ready": true, "enabled": true, "activated": true, "owned": true, "restart_pending": false,
                     "spec_version": "2.0, 0, 1.59", "error": "" },
            "os_partition": { "disk": 0, "partition": 3 }, "partition_style": "GPT",
            "system_partitions": [ { "disk": 0, "partition": 1, "is_boot": false } ],
            "partition_error": "", "winre": "enabled", "policy": {}
        }))
        .expect("facts parse")
    }

    fn off() -> OsVolume {
        OsVolume {
            mount_point: "C:".into(),
            protection: "off".into(),
            status: "fully_decrypted".into(),
            percent: 0,
            locked: false,
            protectors: vec![],
        }
    }

    fn status_of(r: &Readiness, id: &str) -> Status {
        r.checks.iter().find(|c| c.id == id).expect(id).status
    }

    #[test]
    fn a_typical_business_pc_is_ready() {
        let r = evaluate(&good(), Some(&off()), false);
        assert_eq!(r.state, State::Ready);
        assert!(r.ready);
        assert_eq!(r.mount_point, "C:");
        assert!(r.checks.iter().all(|c| c.status == Status::Pass), "{:#?}", r.checks);
        assert_eq!(r.checks.len(), 10);
        let tpm = r.checks.iter().find(|c| c.id == "tpm").expect("tpm");
        assert_eq!(tpm.detail, "TPM 2.0 is ready.");
    }

    #[test]
    fn home_edition_is_blocked_with_a_fix() {
        let mut f = good();
        f.edition_id = "Core".into();
        f.caption = "Microsoft Windows 11 Home".into();
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(r.state, State::Blocked);
        assert!(!r.ready);
        let c = r.checks.iter().find(|c| c.id == "edition").expect("edition");
        assert_eq!(c.status, Status::Fail);
        assert!(c.fix.contains("Pro"));
        assert!(r
            .blocking_summary()
            .starts_with("Windows edition: Microsoft Windows 11 Home does not include BitLocker"));
    }

    #[test]
    fn a_server_without_the_feature_says_how_to_install_it() {
        let mut f = good();
        f.edition_id = "ServerStandard".into();
        f.product_type = Some(3);
        f.cmdlets = false;
        let r = evaluate(&f, None, false);
        let c = r.checks.iter().find(|c| c.id == "edition").expect("edition");
        assert_eq!(c.status, Status::Fail);
        assert!(c.fix.contains("Install-WindowsFeature BitLocker"));
        assert_eq!(status_of(&r, "os_volume"), Status::Fail);
    }

    /// Windows keeps saying "restart pending" as long as the firmware holds a request, however often the device restarts.
    #[test]
    fn a_tpm_request_blocks_only_when_it_would_lock_the_drive() {
        let judge = |pending: Option<bool>, request: Option<i64>| {
            let mut f = good();
            f.tpm.restart_pending = pending;
            f.tpm.request = request;
            let r = evaluate(&f, Some(&off()), false);
            r.checks.into_iter().find(|c| c.id == "tpm").expect("tpm")
        };
        for (pending, request) in [
            (Some(false), Some(0)),
            (Some(false), None),
            (Some(true), Some(0)),
            (Some(true), Some(6)),
            (Some(true), Some(18)),
            (Some(true), Some(33)),
            (Some(true), Some(97)),
        ] {
            let c = judge(pending, request);
            assert_eq!((c.status, c.detail.as_str()), (Status::Pass, "TPM 2.0 is ready."), "{request:?}");
        }
        for (request, what) in [
            (Some(5), "clear the TPM"),
            (Some(14), "clear the TPM"),
            (Some(22), "clear the TPM"),
            (Some(7), "turn the TPM off"),
            (Some(23), "change what the TPM measures"),
            (Some(130), "change the TPM"),
            (None, "change the TPM"),
        ] {
            let c = judge(Some(true), request);
            assert_eq!(c.status, Status::Fail, "{request:?}");
            assert!(c.detail.contains(&format!("a request to {what}.")), "{}", c.detail);
            assert!(c.fix.contains("SetPhysicalPresenceRequest"), "{}", c.fix);
        }
    }

    #[test]
    fn tpm_problems_block() {
        let mut f = good();
        f.tpm = Tpm {
            present: Some(false),
            ..Tpm::default()
        };
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(status_of(&r, "tpm"), Status::Fail);
        assert_eq!(r.state, State::Blocked);

        let mut f = good();
        f.tpm.ready = Some(false);
        f.tpm.owned = Some(false);
        let r = evaluate(&f, Some(&off()), false);
        let c = r.checks.iter().find(|c| c.id == "tpm").expect("tpm");
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("owned: no"), "{}", c.detail);

        // Not ready, and a restart may help.
        let mut f = good();
        f.tpm.ready = Some(false);
        f.tpm.restart_pending = Some(true);
        f.tpm.request = Some(6);
        let r = evaluate(&f, Some(&off()), false);
        let c = r.checks.iter().find(|c| c.id == "tpm").expect("tpm");
        assert_eq!((c.status, c.fix.as_str()), (Status::Fail, "Restart the device, then check again."));

        // Not readable at all (a foreground agent without administrator rights).
        let mut f = good();
        f.tpm = Tpm {
            error: "Access denied".into(),
            device: "Trusted Platform Module 2.0".into(),
            ..Tpm::default()
        };
        let r = evaluate(&f, Some(&off()), false);
        let c = r.checks.iter().find(|c| c.id == "tpm").expect("tpm");
        assert_eq!(c.status, Status::Fail);
        assert_eq!(
            c.detail,
            "The TPM could not be read: Access denied. Windows lists a Trusted Platform Module 2.0."
        );
        assert_eq!(
            f.tpm.version(),
            "2.0",
            "the version comes from the device name when the TPM cannot be read"
        );
    }

    #[test]
    fn legacy_bios_blocks_tpm_2_but_not_tpm_1_2() {
        let mut f = good();
        f.firmware = "Legacy".into();
        f.secure_boot = None;
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(status_of(&r, "firmware"), Status::Fail);
        assert_eq!(status_of(&r, "secure_boot"), Status::Warn);
        assert_eq!(r.state, State::Blocked);

        f.tpm.spec_version = "1.2, 2, 3".into();
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(status_of(&r, "firmware"), Status::Pass);
        assert_eq!(r.state, State::Ready, "Secure Boot and WinRE only warn");
    }

    /// VM 161: the Windows setup ISO in E: made `Enable-BitLocker -TpmProtector` fail; D: holds an answer-file disc.
    #[test]
    fn a_bootable_disc_in_a_dvd_drive_blocks() {
        let mut f = good();
        f.discs = serde_json::from_value(json!([
            { "drive": "D:", "label": "KJSETUP", "bootable": false },
            { "drive": "e:", "label": "ESD-ISO", "bootable": true }
        ]))
        .expect("discs parse");
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(r.state, State::Blocked);
        let c = r.checks.iter().find(|c| c.id == "boot_media").expect("boot_media");
        assert_eq!(c.status, Status::Fail);
        assert!(
            c.detail.starts_with("E: (ESD-ISO) holds a bootable disc."),
            "{}",
            c.detail
        );
        assert!(
            !c.detail.contains("D:"),
            "a disc that cannot start the computer is not mentioned"
        );
        assert!(c.fix.contains("eject the ISO"));
        assert!(r.blocking_summary().contains("E: (ESD-ISO)"));

        f.discs.retain(|d| !d.bootable);
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(status_of(&r, "boot_media"), Status::Pass);
        assert_eq!(r.state, State::Ready);

        f.discs_error = "Invalid class".into();
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(status_of(&r, "boot_media"), Status::Info);
        assert_eq!(r.state, State::Ready, "an unreadable drive does not block");
    }

    #[test]
    fn warnings_do_not_block() {
        let mut f = good();
        f.secure_boot = Some(false);
        f.winre = "disabled".into();
        let r = evaluate(&f, Some(&off()), true);
        assert_eq!(status_of(&r, "secure_boot"), Status::Warn);
        assert_eq!(status_of(&r, "winre"), Status::Warn);
        assert_eq!(status_of(&r, "pending_restart"), Status::Warn);
        assert_eq!(r.state, State::Ready);
    }

    #[test]
    fn windows_on_its_own_system_partition_is_blocked() {
        let mut f = good();
        f.partition_style = "MBR".into();
        f.os_partition = Some(PartitionRef { disk: 0, partition: 1 });
        f.system_partitions = vec![SystemPartition {
            disk: 0,
            partition: 1,
            is_boot: true,
        }];
        let r = evaluate(&f, Some(&off()), false);
        let c = r.checks.iter().find(|c| c.id == "system_partition").expect("sp");
        assert_eq!(c.status, Status::Fail);
        assert!(c.fix.contains("bdehdcfg"));

        f.system_partitions = vec![];
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "system_partition"),
            Status::Fail
        );

        f.partition_error = "Get-Partition failed".into();
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "system_partition"),
            Status::Warn
        );
    }

    #[test]
    fn group_policy_that_needs_a_pin_or_forbids_recovery_passwords_blocks() {
        let mut f = good();
        f.policy = BTreeMap::from([("UseAdvancedStartup".into(), 1), ("UseTPMPIN".into(), 1)]);
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "group_policy"),
            Status::Fail
        );

        // The startup settings only count while the policy itself is on.
        f.policy = BTreeMap::from([("UseAdvancedStartup".into(), 0), ("UseTPMPIN".into(), 1)]);
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "group_policy"),
            Status::Pass
        );

        f.policy = BTreeMap::from([("OSRecovery".into(), 1), ("OSRecoveryPassword".into(), 0)]);
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "group_policy"),
            Status::Fail
        );

        f.policy = BTreeMap::from([("OSRecovery".into(), 1), ("OSRequireActiveDirectoryBackup".into(), 1)]);
        assert_eq!(
            status_of(&evaluate(&f, Some(&off()), false), "group_policy"),
            Status::Warn
        );

        f.policy = BTreeMap::from([("EncryptionMethodWithXtsOs".into(), 7), ("OSEncryptionType".into(), 1)]);
        let r = evaluate(&f, Some(&off()), false);
        assert_eq!(r.policy_method.as_deref(), Some("XtsAes256"));
        assert_eq!(r.policy_used_space_only, Some(false));
        assert!(r.checks.iter().any(|c| c.detail.contains("XtsAes256")));
        assert!(r.ready);
    }

    #[test]
    fn the_drive_state_decides_before_the_checks() {
        let f = good();
        let mut v = off();
        v.protection = "on".into();
        v.status = "fully_encrypted".into();
        v.protectors = vec!["recovery_password".into(), "tpm".into()];
        assert_eq!(evaluate(&f, Some(&v), false).state, State::Protected);

        v.protection = "off".into();
        v.status = "encryption_in_progress".into();
        v.percent = 40;
        let r = evaluate(&f, Some(&v), false);
        assert_eq!(r.state, State::InProgress);
        assert!(!r.ready);
        assert!(r.checks.iter().any(|c| c.detail == "C: is being encrypted (40%)."));

        v.status = "fully_decrypted".into();
        assert_eq!(evaluate(&f, Some(&v), false).state, State::PendingRestart);
        // Windows confirms the hardware test waits for a restart: the same.
        let mut pending = f.clone();
        pending.hardware_test = Some(2);
        assert_eq!(evaluate(&pending, Some(&v), false).state, State::PendingRestart);
        // No test waits: a restart would do nothing, so it is not reported as waiting for one.
        let mut cut_short = f.clone();
        cut_short.hardware_test = Some(HARDWARE_TEST_NONE_PENDING);
        let r = evaluate(&cut_short, Some(&v), false);
        assert_eq!(r.state, State::Blocked);
        assert!(r
            .checks
            .iter()
            .any(|c| c.id == "os_volume" && c.fix.contains("Remove-BitLockerKeyProtector")));

        // Suspended protection is resumed, not turned on again.
        v.status = "fully_encrypted".into();
        let r = evaluate(&f, Some(&v), false);
        assert_eq!(r.state, State::Blocked);
        assert!(r.checks.iter().any(|c| c.fix.contains("Resume-BitLocker")));

        // Encrypted by Windows, waiting for activation: can be turned on.
        v.protectors.clear();
        assert_eq!(evaluate(&f, Some(&v), false).state, State::Ready);

        // The same drive with the recovery key of an interrupted job: still waiting for activation, not suspended.
        v.protectors = vec!["recovery_password".into()];
        let r = evaluate(&f, Some(&v), false);
        assert_eq!(r.state, State::Ready);
        assert!(!r.checks.iter().any(|c| c.fix.contains("Resume-BitLocker")));
        // A TPM protector among them is a suspended drive again.
        v.protectors = vec!["recovery_password".into(), "tpm".into()];
        assert_eq!(evaluate(&f, Some(&v), false).state, State::Blocked);

        // Not reported at all.
        assert_eq!(evaluate(&f, None, false).state, State::Blocked);
    }

    #[test]
    fn the_os_volume_is_found_in_the_inventory_document() {
        let doc = json!({ "volumes": [
            { "mount_point": "D:", "protection": "off", "status": "fully_decrypted", "protectors": [] },
            { "mount_point": "C:", "protection": "off", "status": "fully_decrypted", "percent": 0, "locked": false, "protectors": [] }
        ]});
        let v = find_os_volume(&doc, "c:").expect("C:");
        assert_eq!(v.mount_point, "C:");
        assert!(find_os_volume(&doc, "E:").is_none());
        assert_eq!(drive("c:\\"), "C:");
    }

    #[test]
    fn the_result_round_trips_through_json() {
        let r = evaluate(&good(), Some(&off()), true);
        let v = serde_json::to_value(&r).expect("json");
        assert_eq!(v["state"], "ready");
        assert_eq!(v["checks"][0]["status"], "pass");
        assert!(v["checks"][0].get("fix").is_none(), "empty fixes are left out");
        let back: Readiness = serde_json::from_value(v).expect("parse");
        assert_eq!(back, r);
    }
}
