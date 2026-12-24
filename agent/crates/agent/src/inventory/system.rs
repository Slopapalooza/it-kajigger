//! `system` inventory and the identity sent at enrollment.
//!
//! Fast facts come from the registry and `sysinfo`; the hardware long tail
//! (disks, adapters, BIOS, BitLocker, TPM) comes from one CIM query script.

use std::time::Duration;

use anyhow::Result;
use kajigger_common::protocol::EnrollRequest;
use kajigger_common::timefmt::unix_to_rfc3339;
use serde::Deserialize;
use serde_json::{json, Value};
use sysinfo::System;

use crate::platform;

/// Facts that are available without starting another process.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Basics {
    pub hostname: String,
    pub domain: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub arch: String,
    pub manufacturer: String,
    pub model: String,
    pub is_virtual: bool,
    pub role_hint: String,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub secure_boot: Option<bool>,
}

/// Recognizes virtual machines from the firmware's manufacturer and model strings.
pub fn looks_virtual(manufacturer: &str, model: &str) -> bool {
    let m = manufacturer.to_ascii_lowercase();
    let p = model.to_ascii_lowercase();
    const MODEL_MARKERS: &[&str] = &[
        "virtual machine",
        "vmware",
        "virtualbox",
        "kvm",
        "qemu",
        "hvm domu",
        "bochs",
        "bhyve",
        "parallels",
    ];
    const MAKER_MARKERS: &[&str] = &[
        "vmware",
        "innotek",
        "qemu",
        "xen",
        "parallels",
        "amazon ec2",
        "google",
        "nutanix",
        "ovirt",
        "red hat",
    ];
    MODEL_MARKERS.iter().any(|x| p.contains(x))
        || MAKER_MARKERS.iter().any(|x| m.contains(x))
        || (m.contains("microsoft corporation") && p.contains("virtual"))
}

/// Windows 11 still calls itself "Windows 10" in the registry; the build number tells them apart.
pub fn fix_windows_name(product_name: &str, build: u32) -> String {
    if build >= 22000 && product_name.starts_with("Windows 10") {
        product_name.replacen("Windows 10", "Windows 11", 1)
    } else {
        product_name.to_string()
    }
}

#[cfg(windows)]
pub fn basics() -> Basics {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;

    let open = |path: &str| {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
            .ok()
    };
    let text = |key: &Option<RegKey>, name: &str| -> String {
        key.as_ref()
            .and_then(|k| k.get_value::<String, _>(name).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let nt = open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let build_number = text(&nt, "CurrentBuildNumber");
    let build: u32 = build_number.parse().unwrap_or(0);
    let ubr: Option<u32> = nt.as_ref().and_then(|k| k.get_value("UBR").ok());
    let mut os_version = text(&nt, "DisplayVersion");
    if os_version.is_empty() {
        os_version = text(&nt, "ReleaseId");
    }
    let os_build = match ubr {
        Some(ubr) if !build_number.is_empty() => format!("{build_number}.{ubr}"),
        _ => build_number,
    };

    let bios = open(r"HARDWARE\DESCRIPTION\System\BIOS");
    let manufacturer = text(&bios, "SystemManufacturer");
    let model = text(&bios, "SystemProductName");

    let product_type = text(&open(r"SYSTEM\CurrentControlSet\Control\ProductOptions"), "ProductType");
    let role_hint = if product_type.eq_ignore_ascii_case("WinNT") || product_type.is_empty() {
        "workstation"
    } else {
        "server"
    };

    let secure_boot = open(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State")
        .and_then(|k| k.get_value::<u32, _>("UEFISecureBootEnabled").ok())
        .map(|v| v != 0);

    Basics {
        hostname: platform::hostname(),
        domain: text(&open(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"), "Domain"),
        os_name: fix_windows_name(&text(&nt, "ProductName"), build),
        os_version,
        os_build,
        arch: platform::arch().to_string(),
        is_virtual: looks_virtual(&manufacturer, &model),
        manufacturer,
        model,
        role_hint: role_hint.to_string(),
        bios_vendor: text(&bios, "BIOSVendor"),
        bios_version: text(&bios, "BIOSVersion"),
        bios_date: text(&bios, "BIOSReleaseDate"),
        secure_boot,
    }
}

#[cfg(not(windows))]
pub fn basics() -> Basics {
    Basics {
        hostname: platform::hostname(),
        os_name: System::name().unwrap_or_default(),
        os_version: System::os_version().unwrap_or_default(),
        os_build: System::kernel_version().unwrap_or_default(),
        arch: platform::arch().to_string(),
        role_hint: "server".to_string(),
        ..Basics::default()
    }
}

const SERIAL_SCRIPT: &str = r#"
$b = KjTry { Get-CimInstance Win32_BIOS }
@{ serial = if ($b) { ([string]$b.SerialNumber).Trim() } else { '' } } | ConvertTo-Json -Compress
"#;

const HARDWARE_SCRIPT: &str = r#"
$cs = KjTry { Get-CimInstance Win32_ComputerSystem }
$bios = KjTry { Get-CimInstance Win32_BIOS }
$chassis = @()
foreach ($e in @(KjTry { Get-CimInstance Win32_SystemEnclosure })) {
    if ($e) { foreach ($t in @($e.ChassisTypes)) { if ($null -ne $t) { $chassis += [int]$t } } }
}

$disks = @()
$pd = KjTry { Get-PhysicalDisk }
if ($pd) {
    foreach ($d in @($pd)) {
        $disks += @{ model = [string]$d.FriendlyName; size = [uint64]$d.Size; media_type = [string]$d.MediaType
                     serial = ([string]$d.SerialNumber).Trim(); health = [string]$d.HealthStatus }
    }
} else {
    foreach ($d in @(KjTry { Get-CimInstance Win32_DiskDrive })) {
        if (-not $d) { continue }
        $disks += @{ model = [string]$d.Model; size = [uint64]$d.Size; media_type = [string]$d.MediaType
                     serial = ([string]$d.SerialNumber).Trim(); health = [string]$d.Status }
    }
}

$adapters = @{}
foreach ($a in @(KjTry { Get-CimInstance Win32_NetworkAdapter })) { if ($a) { $adapters[[int]$a.Index] = $a } }
$nics = @()
foreach ($c in @(KjTry { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' })) {
    if (-not $c) { continue }
    $a = $adapters[[int]$c.Index]
    $speed = $null
    if ($a -and $a.Speed -and ([uint64]$a.Speed -lt 9000000000000000000)) { $speed = [uint64]$a.Speed }
    $nics += @{
        name = if ($a) { [string]$a.NetConnectionID } else { '' }
        description = [string]$c.Description
        mac = [string]$c.MACAddress
        ips = @($c.IPAddress | Where-Object { $_ } | ForEach-Object { [string]$_ })
        gateway = [string](@($c.DefaultIPGateway | Where-Object { $_ }) | Select-Object -First 1)
        dns = @($c.DNSServerSearchOrder | Where-Object { $_ } | ForEach-Object { [string]$_ })
        dhcp = [bool]$c.DHCPEnabled
        speed_bps = $speed
    }
}

$gpus = @()
foreach ($g in @(KjTry { Get-CimInstance Win32_VideoController })) {
    if ($g) { $gpus += @{ name = [string]$g.Name; driver_version = [string]$g.DriverVersion } }
}

$bitlocker = @()
foreach ($v in @(KjTry { Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume })) {
    if ($v -and $v.DriveLetter) { $bitlocker += @{ volume = [string]$v.DriveLetter; status = [int]$v.ProtectionStatus } }
}

$tpm = @{ present = $null; version = $null }
$t = KjTry { Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm }
if ($t) {
    $tpm.present = $true
    $tpm.version = ([string]$t.SpecVersion -split ',')[0].Trim()
}

@{
    part_of_domain = if ($cs) { [bool]$cs.PartOfDomain } else { $false }
    domain = if ($cs) { [string]$cs.Domain } else { '' }
    serial = if ($bios) { ([string]$bios.SerialNumber).Trim() } else { '' }
    pc_system_type = if ($cs -and $null -ne $cs.PCSystemType) { [int]$cs.PCSystemType } else { 0 }
    pc_system_type_ex = if ($cs -and $null -ne $cs.PCSystemTypeEx) { [int]$cs.PCSystemTypeEx } else { 0 }
    chassis_types = $chassis
    disks = $disks
    nics = $nics
    gpus = $gpus
    bitlocker = $bitlocker
    tpm = $tpm
} | ConvertTo-Json -Depth 5 -Compress
"#;

/// Windows Firewall's service, the state in effect per network profile, and the firewalls Security Center knows
/// (workstations only). The active store holds what Group Policy and the local settings come to; it cannot be read
/// while the service is stopped, and nothing is filtered then.
const FIREWALL_SCRIPT: &str = r#"
$service = KjTry { Get-Service -Name mpssvc }
if (-not $service) { 'null'; return }
$running = ([string]$service.Status -eq 'Running')
$profiles = @()
if ($running) {
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
        $profiles += [pscustomobject]@{ name = [string]$p.Name; enabled = ([string]$p.Enabled -eq 'True') }
    }
}
$products = @()
foreach ($f in @(KjTry { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct })) {
    if ($f) { $products += [pscustomobject]@{ name = [string]$f.displayName; state = [int64]$f.productState } }
}
@{ running = $running; profiles = $profiles; products = $products } | ConvertTo-Json -Depth 4 -Compress
"#;

/// The `firewall` object from what the script printed; `None` when it could not be read (the object is then left out).
fn firewall_object(raw: &Value) -> Option<Value> {
    let running = raw["running"].as_bool()?;
    let mut profiles = serde_json::Map::new();
    for name in ["domain", "private", "public"] {
        let row = raw["profiles"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)));
        // Without its service the firewall is on for no network.
        let on = if running { row?["enabled"].as_bool()? } else { false };
        profiles.insert(name.into(), json!(on));
    }
    let mut products: Vec<String> = raw["products"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| crate::defender::decode_product_state(p["state"].as_i64().unwrap_or(0)).0)
        .filter_map(|p| p["name"].as_str())
        .map(|n| kajigger_common::validate::clean_text(n, 100, false))
        .filter(|n| !n.is_empty())
        .take(20)
        .collect();
    products.dedup();
    Some(json!({ "running": running, "profiles": profiles, "products": products }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Hardware {
    part_of_domain: bool,
    domain: String,
    serial: String,
    pc_system_type: i64,
    pc_system_type_ex: i64,
    chassis_types: Vec<i64>,
    disks: Vec<Value>,
    nics: Vec<Value>,
    gpus: Vec<Value>,
    bitlocker: Vec<BitLockerRaw>,
    tpm: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BitLockerRaw {
    volume: String,
    status: i64,
}

/// `Win32_EncryptableVolume.ProtectionStatus` to text.
pub fn bitlocker_status(code: i64) -> &'static str {
    match code {
        0 => "off",
        1 => "on",
        _ => "unknown",
    }
}

/// What the computer is built as, for its icon and its name: "laptop", "desktop", "tablet", or "" when the firmware does not
/// say (rack servers, most virtual machines). `pc_system_type` and `pc_system_type_ex` are
/// `Win32_ComputerSystem.PCSystemType` and `PCSystemTypeEx`, which Windows takes from the firmware's power profile (2 is
/// Mobile; 8, only in the second, is Slate); `chassis_types` are the SMBIOS enclosure types of
/// `Win32_SystemEnclosure.ChassisTypes`.
pub fn chassis(pc_system_type: i64, pc_system_type_ex: i64, chassis_types: &[i64]) -> &'static str {
    // Tablet, Detachable (the keyboard comes off).
    const TABLET: &[i64] = &[30, 32];
    // Portable, Laptop, Notebook, Hand Held, Sub Notebook, Convertible (the screen folds over).
    const PORTABLE: &[i64] = &[8, 9, 10, 11, 14, 31];
    // Desktop, Low Profile Desktop, Pizza Box, Mini Tower, Tower, All in One, Space-saving, Lunch Box, Sealed-case PC,
    // Embedded PC, Mini PC, Stick PC.
    const DESK: &[i64] = &[3, 4, 5, 6, 7, 13, 15, 16, 24, 34, 35, 36];
    // Tablets often call their enclosure a laptop, and are Mobile in the older of the two fields.
    if pc_system_type_ex == 8 || chassis_types.iter().any(|t| TABLET.contains(t)) {
        "tablet"
    } else if pc_system_type == 2 || chassis_types.iter().any(|t| PORTABLE.contains(t)) {
        "laptop"
    } else if pc_system_type == 1 || pc_system_type == 3 || chassis_types.iter().any(|t| DESK.contains(t)) {
        "desktop"
    } else {
        ""
    }
}

/// Placeholder serial numbers that firmware vendors ship.
pub fn clean_serial(serial: &str) -> String {
    let s = serial.trim();
    const JUNK: &[&str] = &[
        "to be filled by o.e.m.",
        "default string",
        "system serial number",
        "none",
        "0",
        "n/a",
    ];
    if JUNK.iter().any(|j| s.eq_ignore_ascii_case(j)) {
        String::new()
    } else {
        s.to_string()
    }
}

/// The enrollment document (protocol section 1).
pub async fn enroll_request() -> EnrollRequest {
    let b = tokio::task::spawn_blocking(basics).await.unwrap_or_default();
    #[derive(Deserialize, Default)]
    struct Serial {
        #[serde(default)]
        serial: String,
    }
    let serial = match crate::ps::run_json::<Serial>(SERIAL_SCRIPT, &[], Duration::from_secs(60)).await {
        Ok(s) => clean_serial(&s.serial),
        Err(e) => {
            log::debug!(target: "inventory", "serial number unavailable: {e:#}");
            String::new()
        }
    };
    EnrollRequest {
        token: String::new(),
        deploy_id: String::new(),
        reenroll: false,
        previous_key: String::new(),
        earlier_keys: Vec::new(),
        machine_id: platform::machine_id().unwrap_or_default(),
        hostname: b.hostname,
        os_family: platform::os_family().to_string(),
        os_name: b.os_name,
        os_version: b.os_version,
        os_build: b.os_build,
        arch: b.arch,
        agent_version: kajigger_common::AGENT_VERSION.to_string(),
        role_hint: b.role_hint,
        is_virtual: b.is_virtual,
        manufacturer: b.manufacturer,
        model: b.model,
        serial,
        domain: b.domain,
    }
}

fn string_list(nics: &[Value], field: &str) -> Vec<String> {
    let mut out: Vec<String> = nics
        .iter()
        .flat_map(|n| match &n[field] {
            Value::Array(a) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>(),
            Value::String(s) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The `system` inventory section.
pub async fn collect() -> Result<Value> {
    let b = tokio::task::spawn_blocking(basics).await?;
    let hw: Hardware = match crate::ps::run_json(HARDWARE_SCRIPT, &[], Duration::from_secs(120)).await {
        Ok(hw) => hw,
        Err(e) => {
            log::warn!(target: "inventory", "hardware details unavailable: {e:#}");
            Hardware::default()
        }
    };
    let firewall = match crate::ps::run_json::<Value>(FIREWALL_SCRIPT, &[], Duration::from_secs(60)).await {
        Ok(raw) => firewall_object(&raw),
        Err(e) => {
            log::debug!(target: "inventory", "the firewall's state is unavailable: {e:#}");
            None
        }
    };
    let (cpu_model, cpu_cores, ram_bytes) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let model = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default();
        let cores = System::physical_core_count().unwrap_or_else(|| sys.cpus().len());
        (model, cores, sys.total_memory())
    })
    .await?;
    let tz = platform::time_zone();

    let domain = if hw.part_of_domain && !hw.domain.is_empty() {
        hw.domain.clone()
    } else {
        b.domain.clone()
    };
    let bitlocker: Vec<Value> = hw
        .bitlocker
        .iter()
        .map(|v| json!({ "volume": v.volume, "protection_status": bitlocker_status(v.status) }))
        .collect();
    let tpm = if hw.tpm.is_object() {
        hw.tpm.clone()
    } else {
        json!({ "present": null, "version": null })
    };

    let mut out = json!({
        "hostname": b.hostname,
        "domain": domain,
        "os_name": b.os_name,
        "os_version": b.os_version,
        "os_build": b.os_build,
        "arch": b.arch,
        "manufacturer": b.manufacturer,
        "model": b.model,
        "serial": clean_serial(&hw.serial),
        "is_virtual": b.is_virtual,
        "chassis": chassis(hw.pc_system_type, hw.pc_system_type_ex, &hw.chassis_types),
        "cpu_model": cpu_model,
        "cpu_cores": cpu_cores,
        "ram_bytes": ram_bytes,
        "timezone": tz.name,
        "utc_offset_minutes": tz.utc_offset_minutes,
        "last_boot_at": i64::try_from(System::boot_time()).ok().and_then(unix_to_rfc3339),
        "local_ips": string_list(&hw.nics, "ips"),
        "mac_addresses": string_list(&hw.nics, "mac"),
        "bios": { "vendor": b.bios_vendor, "version": b.bios_version, "date": b.bios_date },
        "disks": hw.disks,
        "nics": hw.nics,
        "gpus": hw.gpus,
        "bitlocker": bitlocker,
        "tpm": tpm,
        "secure_boot": b.secure_boot,
    });
    if let Some(f) = firewall {
        out["firewall"] = f;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_machine_detection() {
        assert!(looks_virtual("Microsoft Corporation", "Virtual Machine"));
        assert!(looks_virtual("VMware, Inc.", "VMware Virtual Platform"));
        assert!(looks_virtual("innotek GmbH", "VirtualBox"));
        assert!(looks_virtual("QEMU", "Standard PC (Q35 + ICH9, 2009)"));
        assert!(looks_virtual("Xen", "HVM domU"));
        assert!(looks_virtual("Amazon EC2", "t3.medium"));
        assert!(!looks_virtual("Dell Inc.", "OptiPlex 7010"));
        assert!(!looks_virtual("Microsoft Corporation", "Surface Pro 9"));
        assert!(!looks_virtual("LENOVO", "20XW00FPUS"));
    }

    #[test]
    fn windows_11_is_named_correctly() {
        assert_eq!(fix_windows_name("Windows 10 Pro", 26100), "Windows 11 Pro");
        assert_eq!(fix_windows_name("Windows 10 Pro", 19045), "Windows 10 Pro");
        assert_eq!(
            fix_windows_name("Windows Server 2022 Standard", 20348),
            "Windows Server 2022 Standard"
        );
        assert_eq!(
            fix_windows_name("Windows Server 2025 Standard", 26100),
            "Windows Server 2025 Standard"
        );
    }

    #[test]
    fn chassis_kinds() {
        // A laptop's power profile says Mobile even when its enclosure reads oddly; convertibles count.
        assert_eq!(chassis(2, 2, &[3]), "laptop");
        assert_eq!(chassis(0, 0, &[10]), "laptop");
        assert_eq!(chassis(1, 1, &[31]), "laptop");
        assert_eq!(chassis(1, 1, &[3]), "desktop");
        assert_eq!(chassis(3, 3, &[]), "desktop");
        assert_eq!(chassis(0, 0, &[35]), "desktop");
        // A tablet by its power profile, though its enclosure says laptop, or by its enclosure.
        assert_eq!(chassis(2, 8, &[9]), "tablet");
        assert_eq!(chassis(2, 2, &[30]), "tablet");
        assert_eq!(chassis(0, 0, &[32]), "tablet");
        // A rack server, a virtual machine ("Other"), or nothing read: not said.
        assert_eq!(chassis(4, 4, &[23]), "");
        assert_eq!(chassis(0, 0, &[1]), "");
        assert_eq!(chassis(0, 0, &[]), "");
    }

    #[test]
    fn serial_placeholders_are_dropped() {
        assert_eq!(clean_serial(" ABC123 "), "ABC123");
        assert_eq!(clean_serial("To Be Filled By O.E.M."), "");
        assert_eq!(clean_serial("Default string"), "");
    }

    #[test]
    fn bitlocker_codes() {
        assert_eq!(bitlocker_status(0), "off");
        assert_eq!(bitlocker_status(1), "on");
        assert_eq!(bitlocker_status(2), "unknown");
    }

    #[test]
    fn lists_are_flattened_and_deduplicated() {
        let nics = vec![
            json!({"ips": ["10.0.0.2", "fe80::1"], "mac": "AA:BB"}),
            json!({"ips": ["10.0.0.2"], "mac": ""}),
            json!({"ips": null}),
        ];
        assert_eq!(
            string_list(&nics, "ips"),
            vec!["10.0.0.2".to_string(), "fe80::1".to_string()]
        );
        assert_eq!(string_list(&nics, "mac"), vec!["AA:BB".to_string()]);
    }

    #[test]
    fn the_firewall_is_reported_only_when_it_was_read() {
        let rows = |d: bool, p: bool, u: bool| json!([{ "name": "Domain", "enabled": d }, { "name": "Private", "enabled": p }, { "name": "Public", "enabled": u }]);
        let raw = json!({ "running": true, "profiles": rows(true, false, true),
                          "products": [{ "name": "Acme Firewall", "state": 266240 }, { "name": "Old Firewall", "state": 262144 }] });
        assert_eq!(
            firewall_object(&raw),
            Some(
                json!({ "running": true, "profiles": { "domain": true, "private": false, "public": true },
                         "products": ["Acme Firewall"] })
            )
        );
        // Stopped: on for no network. Nothing in Security Center: an empty list, not a missing one.
        assert_eq!(
            firewall_object(&json!({ "running": false, "profiles": [], "products": [] })),
            Some(
                json!({ "running": false, "profiles": { "domain": false, "private": false, "public": false },
                         "products": [] })
            )
        );
        // Running, but a profile is missing: not read.
        assert_eq!(
            firewall_object(&json!({ "running": true, "profiles": [], "products": [] })),
            None
        );
        assert_eq!(firewall_object(&Value::Null), None);
        assert!(FIREWALL_SCRIPT.is_ascii());
    }

    #[cfg(windows)]
    #[test]
    fn basics_are_filled_in() {
        let b = basics();
        assert!(!b.hostname.is_empty());
        assert!(b.os_name.starts_with("Windows"), "{}", b.os_name);
        assert!(b.os_build.contains('.'), "{}", b.os_build);
        assert!(b.role_hint == "workstation" || b.role_hint == "server");
    }
}
