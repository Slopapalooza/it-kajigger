//! `encryption` inventory: BitLocker status for every volume, whether BitLocker can be turned on for the
//! Windows drive (`readiness`), and, when the policy asks for it, the recovery passwords so the server can keep
//! them in escrow.
//!
//! Recovery passwords are read, sent, and forgotten: they are never written to the agent's log,
//! its state file, or its outbox (inventory frames are not stored on disk).

use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::bitlocker::readiness;

const SCRIPT: &str = r#"
if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
    @{ supported = $false; reason = 'BitLocker is not available on this edition of Windows'; volumes = @() } | ConvertTo-Json -Compress
    return
}
$labels = @{}
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue)) { $labels[[string]$d.DeviceID] = [string]$d.VolumeName }
try { $all = @(Get-BitLockerVolume -ErrorAction Stop) }
catch {
    @{ supported = $false; reason = [string]$_.Exception.Message; volumes = @() } | ConvertTo-Json -Compress
    return
}
$volumes = @()
foreach ($v in $all) {
    $protectors = @()
    $keys = @()
    foreach ($k in @($v.KeyProtector)) {
        $type = [string]$k.KeyProtectorType
        $protectors += $type
        if ($type -eq 'RecoveryPassword') {
            # The password is read only when it is to be escrowed.
            $password = if ($env:KJ_ESCROW -eq '1') { [string]$k.RecoveryPassword } else { '' }
            $keys += @{ id = [string]$k.KeyProtectorId; password = $password }
        }
    }
    $mount = [string]$v.MountPoint
    $volumes += @{
        mount_point = $mount; label = [string]$labels[$mount]; volume_type = [string]$v.VolumeType
        protection = [string]$v.ProtectionStatus; status = [string]$v.VolumeStatus
        percent = [int]$v.EncryptionPercentage; method = [string]$v.EncryptionMethod
        lock_status = [string]$v.LockStatus; auto_unlock = [bool]$v.AutoUnlockEnabled
        capacity_gb = [double]$v.CapacityGB; protectors = $protectors; recovery_keys = $keys
    }
}
@{ supported = $true; volumes = $volumes } | ConvertTo-Json -Depth 5 -Compress
"#;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Raw {
    supported: bool,
    reason: String,
    volumes: Vec<RawVolume>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawVolume {
    mount_point: String,
    label: String,
    volume_type: String,
    protection: String,
    status: String,
    percent: Option<i64>,
    method: String,
    lock_status: String,
    auto_unlock: Option<bool>,
    capacity_gb: Option<f64>,
    protectors: Vec<String>,
    recovery_keys: Vec<RawKey>,
}

// Defaults per field: a struct-wide default would move fields out of a value that wipes itself on drop.
#[derive(Debug, Default, Deserialize)]
struct RawKey {
    #[serde(default)]
    id: String,
    #[serde(default)]
    password: String,
}

impl Drop for RawKey {
    fn drop(&mut self) {
        kajigger_common::secret::wipe_string(&mut self.password);
    }
}

/// `FullyEncrypted` to `fully_encrypted`, `TpmPin` to `tpm_pin`. A name that is already snake case stays as it is.
pub fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for c in name.trim().chars() {
        if c.is_ascii_uppercase() || c == '_' {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            if c != '_' {
                out.push(c.to_ascii_lowercase());
            }
        } else if c.is_ascii_alphanumeric() {
            out.push(c);
        }
    }
    out.trim_end_matches('_').to_string()
}

/// The key protector ID as Windows shows it on the recovery screen: 36 characters, uppercase, no braces.
pub fn normalize_key_id(id: &str) -> Option<String> {
    let id = id
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_uppercase();
    let bytes = id.as_bytes();
    let well_formed = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    well_formed.then_some(id)
}

/// A recovery password is eight groups of six digits.
pub fn is_recovery_password(password: &str) -> bool {
    let groups: Vec<&str> = password.split('-').collect();
    groups.len() == 8
        && groups
            .iter()
            .all(|g| g.len() == 6 && g.bytes().all(|b| b.is_ascii_digit()))
}

fn volume_type(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "operatingsystem" => "os",
        "data" => "data",
        _ => "other",
    }
}

fn build(raw: Raw, escrow: bool) -> Value {
    let mut volumes: Vec<Value> = raw
        .volumes
        .into_iter()
        .filter(|v| !v.mount_point.trim().is_empty())
        .map(|v| {
            let keys: Vec<Value> = v
                .recovery_keys
                .iter()
                .filter_map(|k| {
                    let id = normalize_key_id(&k.id)?;
                    let password = k.password.trim();
                    if escrow && is_recovery_password(password) {
                        Some(json!({ "id": id, "password": password }))
                    } else {
                        Some(json!({ "id": id }))
                    }
                })
                .collect();
            let mut protectors: Vec<String> = v.protectors.iter().map(|p| snake(p)).filter(|p| !p.is_empty()).collect();
            protectors.sort();
            protectors.dedup();
            json!({
                "mount_point": v.mount_point.trim(),
                "label": v.label.trim(),
                "volume_type": volume_type(&v.volume_type),
                "protection": match v.protection.trim().to_ascii_lowercase().as_str() { "on" => "on", "off" => "off", _ => "unknown" },
                "status": snake(&v.status),
                "percent": v.percent.unwrap_or(0).clamp(0, 100),
                "method": v.method.trim(),
                "locked": v.lock_status.trim().eq_ignore_ascii_case("locked"),
                "auto_unlock": v.auto_unlock.unwrap_or(false),
                "capacity_gb": (v.capacity_gb.unwrap_or(0.0) * 10.0).round() / 10.0,
                "protectors": protectors,
                "recovery_keys": keys,
            })
        })
        .collect();
    volumes.sort_by(|a, b| a["mount_point"].as_str().cmp(&b["mount_point"].as_str()));
    let mut doc = json!({ "supported": raw.supported, "escrow": escrow, "volumes": volumes });
    if !raw.supported && !raw.reason.trim().is_empty() {
        doc["reason"] = json!(raw.reason.trim().chars().take(300).collect::<String>());
    }
    doc
}

/// Reads the volumes; with `escrow`, their recovery passwords too, through a run whose buffers are wiped, and the
/// output is wiped as soon as it is parsed. Without it the script reads no password at all.
async fn volumes(escrow: bool) -> Result<Raw> {
    let env = [("KJ_ESCROW", if escrow { "1" } else { "0" }.to_string())];
    if !escrow {
        return crate::ps::run_json(SCRIPT, &env, Duration::from_secs(120)).await;
    }
    let mut out = crate::ps::run_secret(SCRIPT, &env, Duration::from_secs(120)).await?;
    let parsed = crate::ps::parse_json(&out);
    kajigger_common::secret::wipe_string(&mut out);
    parsed
}

fn evaluate(doc: &Value, facts: &readiness::Facts) -> readiness::Readiness {
    evaluate_with(doc, facts, crate::platform::reboot_pending())
}

fn evaluate_with(doc: &Value, facts: &readiness::Facts, reboot_pending: bool) -> readiness::Readiness {
    let volume = readiness::find_os_volume(doc, &facts.drive());
    readiness::evaluate(facts, volume.as_ref(), reboot_pending)
}

/// The `encryption` inventory section. With `escrow` off, recovery keys are listed by ID only. When the
/// prerequisite checks cannot run, the section goes without `readiness`.
pub async fn collect(escrow: bool) -> Result<Value> {
    let mut doc = build(volumes(escrow).await?, escrow);
    match readiness::facts().await {
        Ok(facts) => doc["readiness"] = serde_json::to_value(evaluate(&doc, &facts))?,
        Err(e) => log::warn!(target: "inventory", "the BitLocker prerequisite checks could not run: {e:#}"),
    }
    Ok(doc)
}

/// The prerequisite checks for the Windows drive, read fresh (no recovery passwords are read).
pub async fn readiness() -> Result<readiness::Readiness> {
    let doc = build(volumes(false).await?, false);
    let facts = readiness::facts().await?;
    Ok(evaluate(&doc, &facts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Raw {
        serde_json::from_value(json!({
            "supported": true,
            "volumes": [
                { "mount_point": "D:", "label": "Data", "volume_type": "Data", "protection": "Off", "status": "FullyDecrypted",
                  "percent": 0, "method": "None", "lock_status": "Unlocked", "auto_unlock": false, "capacity_gb": 99.96,
                  "protectors": [], "recovery_keys": [] },
                { "mount_point": "C:", "label": "Windows", "volume_type": "OperatingSystem", "protection": "On", "status": "FullyEncrypted",
                  "percent": 100, "method": "XtsAes128", "lock_status": "Unlocked", "auto_unlock": null, "capacity_gb": 237.3,
                  "protectors": ["Tpm", "RecoveryPassword"],
                  "recovery_keys": [
                    { "id": "{1b2c3d4e-0000-4a5b-8c9d-0123456789ab}", "password": "111111-222222-333333-444444-555555-666666-777777-888888" },
                    { "id": "not a key id", "password": "111111-222222-333333-444444-555555-666666-777777-888888" }
                  ] }
            ]
        }))
        .expect("the sample parses")
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(snake("FullyEncrypted"), "fully_encrypted");
        assert_eq!(snake("TpmPinStartupKey"), "tpm_pin_startup_key");
        assert_eq!(snake("Tpm"), "tpm");
        // Already normalized names (the inventory document read back) stay as they are.
        assert_eq!(snake("fully_encrypted"), "fully_encrypted");
        assert_eq!(snake(&snake("EncryptionInProgress")), "encryption_in_progress");
        assert_eq!(snake("Fully_Encrypted"), "fully_encrypted");
        assert_eq!(
            normalize_key_id("{1b2c3d4e-0000-4a5b-8c9d-0123456789ab}").as_deref(),
            Some("1B2C3D4E-0000-4A5B-8C9D-0123456789AB")
        );
        assert!(normalize_key_id("1b2c3d4e").is_none());
        assert!(is_recovery_password(
            "111111-222222-333333-444444-555555-666666-777777-888888"
        ));
        assert!(!is_recovery_password("111111-222222"));
        assert!(!is_recovery_password(
            "11111a-222222-333333-444444-555555-666666-777777-888888"
        ));
    }

    #[test]
    fn escrow_sends_passwords_for_well_formed_keys_only() {
        let doc = build(sample(), true);
        assert_eq!(doc["escrow"], json!(true));
        let c = &doc["volumes"][0];
        assert_eq!(c["mount_point"], "C:", "volumes are sorted by mount point");
        assert_eq!(c["volume_type"], "os");
        assert_eq!(c["protection"], "on");
        assert_eq!(c["status"], "fully_encrypted");
        assert_eq!(c["protectors"], json!(["recovery_password", "tpm"]));
        let keys = c["recovery_keys"].as_array().expect("keys");
        assert_eq!(keys.len(), 1, "the malformed key ID is dropped");
        assert_eq!(keys[0]["id"], "1B2C3D4E-0000-4A5B-8C9D-0123456789AB");
        assert!(keys[0]["password"].as_str().is_some_and(is_recovery_password));
        assert_eq!(doc["volumes"][1]["protection"], "off");
    }

    #[test]
    fn without_escrow_no_password_leaves_the_device() {
        let doc = build(sample(), false);
        assert_eq!(doc["escrow"], json!(false));
        let text = doc.to_string();
        assert!(!text.contains("111111"), "no recovery password in the document");
        assert_eq!(
            doc["volumes"][0]["recovery_keys"][0]["id"],
            "1B2C3D4E-0000-4A5B-8C9D-0123456789AB"
        );
    }

    /// The readiness checks read the Windows drive back from the finished document, as `collect` does.
    fn readiness_for(status: &str, protection: &str, protectors: Value) -> readiness::Readiness {
        let raw: Raw = serde_json::from_value(json!({ "supported": true, "volumes": [
            { "mount_point": "C:", "label": "Windows", "volume_type": "OperatingSystem", "protection": protection, "status": status,
              "percent": 100, "method": "XtsAes128", "lock_status": "Unlocked", "capacity_gb": 78.8,
              "protectors": protectors, "recovery_keys": [] }
        ]}))
        .expect("the volume parses");
        let facts: readiness::Facts = serde_json::from_value(json!({
            "caption": "Microsoft Windows 11 Pro", "product_type": 1, "edition_id": "Professional", "system_drive": "C:",
            "cmdlets": true, "firmware": "UEFI", "secure_boot": true,
            "tpm": { "present": true, "ready": true, "enabled": true, "activated": true, "owned": true, "restart_pending": false,
                     "spec_version": "2.0, 0, 1.59", "error": "" },
            "os_partition": { "disk": 0, "partition": 3 }, "partition_style": "GPT",
            "system_partitions": [ { "disk": 0, "partition": 1, "is_boot": false } ],
            "partition_error": "", "winre": "enabled", "policy": {}
        }))
        .expect("the facts parse");
        evaluate_with(&build(raw, false), &facts, false)
    }

    #[test]
    fn readiness_reads_the_windows_drive_from_the_document() {
        // Found on a real Windows 11 VM: Windows encrypted C: itself and waits for a protector.
        let r = readiness_for("FullyEncrypted", "Off", json!([]));
        assert_eq!(r.state, readiness::State::Ready, "{:?}", r.checks);
        let r = readiness_for("FullyDecrypted", "Off", json!([]));
        assert_eq!(r.state, readiness::State::Ready, "{:?}", r.checks);
        let r = readiness_for("EncryptionInProgress", "Off", json!(["Tpm", "RecoveryPassword"]));
        assert_eq!(r.state, readiness::State::InProgress, "{:?}", r.checks);
        let r = readiness_for("FullyEncrypted", "On", json!(["Tpm", "RecoveryPassword"]));
        assert_eq!(r.state, readiness::State::Protected, "{:?}", r.checks);
    }

    #[test]
    fn unsupported_reports_the_reason() {
        let raw = Raw {
            supported: false,
            reason: "BitLocker is not available".into(),
            volumes: vec![],
        };
        let doc = build(raw, true);
        assert_eq!(doc["supported"], json!(false));
        assert_eq!(doc["reason"], "BitLocker is not available");
    }
}
