//! The Windows side of the stage 3 types (16.18 to 16.31). Domain, name, account, group, certificate, and printer
//! connection calls go to the Windows API; firewall rules, VPN connections, TCP/IP printers, and the BIOS serial go
//! through the agent's embedded PowerShell (the `ps.rs` pattern: fixed scripts, values in `KJ_*` environment
//! variables). Secrets are copied only into buffers that are zeroed after the call.

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::time::Duration;

use serde_json::Value;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::NetworkManagement::NetManagement::*;
use winreg::enums::*;
use winreg::RegKey;

use kajigger_common::configs::{CertStore, NetworkProfile, SecretText};

use super::sys::{DomainInfo, FirewallProfile, LocalUser, NetError, Switched};
use crate::platform::win::wide;

fn other(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

fn win32(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn net_error(code: u32) -> NetError {
    let message = match code {
        1326 => "the user name or password is wrong".to_string(),
        1909 => "the join account is locked out".into(),
        1330 => "the join account's password has expired".into(),
        1331 => "the join account is disabled".into(),
        1327 => "the join account may not sign in here".into(),
        2732 => "the computer account already exists".into(),
        c => win32(c).to_string(),
    };
    NetError { code, message }
}

/// A UTF-16 copy of a secret, zeroed when dropped.
struct SecretWide(Vec<u16>);

impl SecretWide {
    fn new(s: &SecretText) -> SecretWide {
        let mut v = Vec::with_capacity(s.expose().len() + 1);
        v.extend(s.expose().encode_utf16());
        v.push(0);
        SecretWide(v)
    }
    fn ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

impl Drop for SecretWide {
    fn drop(&mut self) {
        for x in self.0.iter_mut() {
            // SAFETY: a valid element of the vector.
            unsafe { std::ptr::write_volatile(x, 0) };
        }
    }
}

fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: a NUL-terminated string Windows returned.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

fn hklm(path: &str) -> io::Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
}

fn computer() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

// ------------------------------------------------------------------------------------------------- PowerShell

fn ps(script: &'static str, env: &[(&str, String)], secret: bool) -> io::Result<String> {
    let handle = tokio::runtime::Handle::try_current().map_err(|_| other("no runtime to run PowerShell on"))?;
    let timeout = Duration::from_secs(300);
    let r = if secret {
        handle.block_on(crate::ps::run_secret(script, env, timeout))
    } else {
        handle.block_on(crate::ps::run(script, env, timeout))
    };
    r.map_err(|e| other(kajigger_common::validate::clean_text(&e.to_string(), 300, false)))
}

fn ps_json(script: &'static str, env: &[(&str, String)]) -> io::Result<Option<Value>> {
    let out = ps(script, env, false)?;
    if out.trim().trim_start_matches('\u{feff}') == "null" {
        return Ok(None);
    }
    crate::ps::parse_json(&out).map(Some).map_err(|e| other(e.to_string()))
}

const FIREWALL_READ: &str = r#"
function KjCidr([string]$a) {
    if ($a -match '^([0-9.]+)/([0-9.]+)$' -and $Matches[2].Contains('.')) {
        $bits = 0
        foreach ($o in $Matches[2].Split('.')) { $bits += ([Convert]::ToString([int]$o, 2) -replace '0', '').Length }
        return "$($Matches[1])/$bits"
    }
    return $a
}
$out = @()
foreach ($r in @(Get-NetFirewallRule -Group $env:KJ_GROUP -ErrorAction SilentlyContinue)) {
    $p = $r | Get-NetFirewallPortFilter
    $a = $r | Get-NetFirewallAddressFilter
    $app = $r | Get-NetFirewallApplicationFilter
    $prof = @()
    if ([string]$r.Profile -eq 'Any') { $prof = @('domain', 'private', 'public') }
    else { foreach ($x in 'Domain', 'Private', 'Public') { if ([string]$r.Profile -match $x) { $prof += $x.ToLower() } } }
    $out += [pscustomobject]@{
        name = [string]$r.Name
        enabled = ([string]$r.Enabled -eq 'True')
        direction = [string]$r.Direction
        action = [string]$r.Action
        protocol = [string]$p.Protocol
        local_ports = @(@($p.LocalPort) | Where-Object { $_ -ne 'Any' } | ForEach-Object { [string]$_ })
        remote_ports = @(@($p.RemotePort) | Where-Object { $_ -ne 'Any' } | ForEach-Object { [string]$_ })
        remote_addresses = @(@($a.RemoteAddress) | Where-Object { $_ -ne 'Any' } | ForEach-Object { KjCidr ([string]$_) })
        program = $(if ($app.Program -and $app.Program -ne 'Any') { [string]$app.Program } else { '' })
        profiles = (($prof | Sort-Object) -join ',')
    }
}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"#;

const FIREWALL_APPLY: &str = r#"
$g = $env:KJ_GROUP
$set = ConvertFrom-Json $env:KJ_SET
$remove = ConvertFrom-Json $env:KJ_REMOVE
$errors = @{}
foreach ($n in @($remove)) {
    if (-not ([string]$n).StartsWith('ITKJCfg-')) { continue }
    try {
        $old = Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
        if ($old -and $old.Group -eq $g) { Remove-NetFirewallRule -Name $n }
    } catch { $errors[[string]$n] = $_.Exception.Message }
}
foreach ($r in @($set)) {
    try {
        if (-not ([string]$r.name).StartsWith('ITKJCfg-')) { throw 'not one of the agent rules' }
        $old = Get-NetFirewallRule -Name $r.name -ErrorAction SilentlyContinue
        if ($old) {
            if ($old.Group -ne $g) { throw 'a rule of that name exists outside the agent rule group' }
            Remove-NetFirewallRule -Name $r.name
        }
        $profiles = @(([string]$r.profiles).Split(',') | ForEach-Object { $_.Substring(0, 1).ToUpper() + $_.Substring(1) })
        $p = @{ Name = $r.name; DisplayName = $r.display; Description = $r.description; Group = $g
                Direction = $r.direction; Action = $r.action; Profile = $profiles
                Enabled = $(if ($r.enabled) { 'True' } else { 'False' }) }
        if ($r.protocol -ne 'Any') { $p.Protocol = $r.protocol }
        if (@($r.local_ports).Count -gt 0) { $p.LocalPort = @($r.local_ports) }
        if (@($r.remote_ports).Count -gt 0) { $p.RemotePort = @($r.remote_ports) }
        if (@($r.remote_addresses).Count -gt 0) { $p.RemoteAddress = @($r.remote_addresses) }
        if ($r.program) { $p.Program = $r.program }
        New-NetFirewallRule @p | Out-Null
    } catch { $errors[[string]$r.name] = $_.Exception.Message }
}
ConvertTo-Json -InputObject $errors -Compress
"#;

/// Each rule by itself: one that does not exist (`ObjectNotFound`) or cannot be changed does not stop the others.
const FIREWALL_SWITCH: &str = r#"
$rules = ConvertFrom-Json $env:KJ_RULES
$missing = @()
$errors = @{}
foreach ($r in @($rules)) {
    try {
        $found = @(Get-NetFirewallRule -Name $r.name -ErrorAction SilentlyContinue -ErrorVariable fwErrors)
        foreach ($e in @($fwErrors)) {
            if ([string]$e.CategoryInfo.Category -ne 'ObjectNotFound') { throw $e }
        }
        if ($found.Count -eq 0) { $missing += [string]$r.name }
        elseif ($r.on) { Enable-NetFirewallRule -Name $r.name }
        else { Disable-NetFirewallRule -Name $r.name }
    } catch { $errors[[string]$r.name] = $_.Exception.Message }
}
ConvertTo-Json -InputObject @{ missing = $missing; errors = $errors } -Compress
"#;

/// The network profiles in the local store and as in effect (the active store: Group Policy included). Read-only.
const FIREWALL_PROFILES_READ: &str = r#"
$out = @()
foreach ($store in 'PersistentStore', 'ActiveStore') {
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore $store)) {
        $out += [pscustomobject]@{
            store = $store
            profile = [string]$p.Name
            enabled = [string]$p.Enabled
            inbound = [string]$p.DefaultInboundAction
            log_dropped = [string]$p.LogBlocked
        }
    }
}
ConvertTo-Json -InputObject @($out) -Compress
"#;

/// Sets the fields each entry names, in the local store (as the lockdown does). Every value goes through a fixed list,
/// and the default for outgoing traffic is never touched (16.37).
const FIREWALL_PROFILES_SET: &str = r#"
$names = @{ domain = 'Domain'; private = 'Private'; public = 'Public' }
$states = @{ True = 'True'; False = 'False'; NotConfigured = 'NotConfigured' }
$actions = @{ Allow = 'Allow'; Block = 'Block'; NotConfigured = 'NotConfigured' }
$errors = @{}
$set = ConvertFrom-Json $env:KJ_SET
foreach ($r in @($set)) {
    try {
        $p = @{ Name = $names[[string]$r.profile] }
        if (-not $p.Name) { throw 'unknown profile' }
        foreach ($f in @($r.values.PSObject.Properties)) {
            switch ($f.Name) {
                'enabled' { $p.Enabled = $states[[string]$f.Value]; if (-not $p.Enabled) { throw 'unknown state' } }
                'inbound' { $p.DefaultInboundAction = $actions[[string]$f.Value]; if (-not $p.DefaultInboundAction) { throw 'unknown action' } }
                'log_dropped' { $p.LogBlocked = $states[[string]$f.Value]; if (-not $p.LogBlocked) { throw 'unknown state' } }
                default { throw 'unknown field' }
            }
        }
        if ($p.Count -gt 1) { Set-NetFirewallProfile @p }
    } catch { $errors[[string]$r.profile] = $_.Exception.Message }
}
ConvertTo-Json -InputObject $errors -Compress
"#;

/// The firewalls registered in Security Center, which servers do not have. Read-only.
const OTHER_FIREWALLS: &str = r#"
$out = @()
foreach ($f in @(KjTry { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct })) {
    if ($f) { $out += [pscustomobject]@{ name = [string]$f.displayName; state = [int64]$f.productState } }
}
ConvertTo-Json -InputObject @($out) -Compress
"#;

const VPN_READ: &str = r#"
$c = Get-VpnConnection -AllUserConnection -Name $env:KJ_NAME -ErrorAction SilentlyContinue
if (-not $c) { 'null'; return }
[pscustomobject]@{
    name = [string]$c.Name
    server = [string]$c.ServerAddress
    tunnel = [string]$c.TunnelType
    authentication = [string](@($c.AuthenticationMethod)[0])
    split_tunneling = [bool]$c.SplitTunneling
    routes = @(@($c.Routes) | Where-Object { $_ } | ForEach-Object { [string]$_.DestinationPrefix })
    dns_suffix = [string]$c.DnsSuffix
    remember_credentials = [bool]$c.RememberCredential
    connected = ([string]$c.ConnectionStatus -eq 'Connected')
} | ConvertTo-Json -Compress
"#;

const VPN_WRITE: &str = r#"
$s = ConvertFrom-Json $env:KJ_SPEC
$p = @{ Name = $s.name; ServerAddress = $s.server; TunnelType = $s.tunnel; AuthenticationMethod = $s.authentication
        SplitTunneling = [bool]$s.split_tunneling; RememberCredential = [bool]$s.remember_credentials
        AllUserConnection = $true; Force = $true }
if ($s.dns_suffix) { $p.DnsSuffix = $s.dns_suffix }
if ($env:KJ_CREATE -eq '1') {
    if (Get-VpnConnection -AllUserConnection -Name $s.name -ErrorAction SilentlyContinue) {
        Remove-VpnConnection -AllUserConnection -Name $s.name -Force
    }
    $p.EncryptionLevel = 'Required'
    Add-VpnConnection @p
} else {
    Set-VpnConnection @p
}
$have = @(@((Get-VpnConnection -AllUserConnection -Name $s.name).Routes) | Where-Object { $_ } | ForEach-Object { [string]$_.DestinationPrefix })
foreach ($r in @($s.routes)) {
    if ($have -notcontains $r) { Add-VpnConnectionRoute -AllUserConnection -ConnectionName $s.name -DestinationPrefix $r }
}
foreach ($r in $have) {
    if (@($s.routes) -notcontains $r) { Remove-VpnConnectionRoute -AllUserConnection -ConnectionName $s.name -DestinationPrefix $r }
}
'{}'
"#;

const VPN_REMOVE: &str = r#"
if (Get-VpnConnection -AllUserConnection -Name $env:KJ_NAME -ErrorAction SilentlyContinue) {
    Remove-VpnConnection -AllUserConnection -Name $env:KJ_NAME -Force
}
'{}'
"#;

const CLIENT_CERT: &str = r#"
$c = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and (@($_.EnhancedKeyUsageList.ObjectId) -contains '1.3.6.1.5.5.7.3.2') })
if ($c.Count -gt 0) { '{"present":true}' } else { '{"present":false}' }
"#;

// The printer cmdlets take wildcards in `-Name`: printers and ports are always picked by exact name from the full
// list, and passed on as objects.
const PRINTER_READ: &str = r#"
$n = [string]$env:KJ_NAME
$p = @(Get-Printer | Where-Object { $_.Name -eq $n })[0]
if (-not $p) { 'null'; return }
$o = [ordered]@{ name = [string]$p.Name; driver = [string]$p.DriverName; location = [string]$p.Location; comment = [string]$p.Comment }
$port = @(Get-PrinterPort | Where-Object { $_.Name -eq $p.PortName })[0]
if ($port -and ([string]$p.PortName).StartsWith('ITKJ_')) {
    $o.port = [string]$p.PortName
    if ([int]$port.Protocol -eq 2) {
        $o.protocol = 'lpr'; $o.address = [string]$port.LprHostAddress; $o.queue = [string]$port.LprQueueName
        $o.port_number = 515
    } else {
        $o.protocol = 'raw'; $o.address = [string]$port.PrinterHostAddress; $o.port_number = [int]$port.PortNumber
        $o.queue = ''
    }
} elseif ($port) {
    $o.port = [string]$p.PortName
    $o.address = [string]$port.PrinterHostAddress
    $o.port_number = [int]$port.PortNumber
}
[pscustomobject]$o | ConvertTo-Json -Compress
"#;

const PRINTER_WRITE: &str = r#"
$s = ConvertFrom-Json $env:KJ_SPEC
$n = [string]$s.name
function KjPrinter { @(Get-Printer | Where-Object { $_.Name -eq $n })[0] }
function KjPort([string]$name) { @(Get-PrinterPort | Where-Object { $_.Name -eq $name })[0] }
if ($s.protocol -eq 'ipp') {
    if (-not (Get-Command Add-Printer).Parameters.ContainsKey('IppURL')) { '{"unsupported":true}'; return }
    $old = KjPrinter
    if ($old) { $old | Remove-Printer }
    Add-Printer -Name $n -IppURL $s.ipp_url
} else {
    if (-not @(Get-PrinterDriver | Where-Object { $_.Name -eq $s.driver })[0]) { Add-PrinterDriver -Name $s.driver }
    $old = KjPrinter
    if ($old -and ($old.DriverName -ne $s.driver -or $old.PortName -ne $s.port)) {
        $old | Remove-Printer
        $old = $null
    }
    $port = KjPort $s.port
    $wantLpr = ($s.protocol -eq 'lpr')
    $portOk = $port -and ($(if ($wantLpr) { [int]$port.Protocol -eq 2 -and $port.LprHostAddress -eq $s.address -and $port.LprQueueName -eq $s.queue }
                             else { [int]$port.Protocol -ne 2 -and $port.PrinterHostAddress -eq $s.address -and [int]$port.PortNumber -eq [int]$s.port_number }))
    if ($port -and -not $portOk) {
        if ($old) { $old | Remove-Printer; $old = $null }
        if (-not @(Get-Printer | Where-Object { $_.PortName -eq $s.port })[0]) { $port | Remove-PrinterPort }
        $port = KjPort $s.port
    }
    if (-not $port) {
        if ($wantLpr) { Add-PrinterPort -Name $s.port -LprHostAddress $s.address -LprQueueName $s.queue -LprByteCounting }
        else { Add-PrinterPort -Name $s.port -PrinterHostAddress $s.address -PortNumber $s.port_number }
    }
    if (-not $old) { Add-Printer -Name $n -DriverName $s.driver -PortName $s.port }
}
KjPrinter | Set-Printer -Location $s.location -Comment $s.comment
'{}'
"#;

const PRINTER_REMOVE: &str = r#"
$n = [string]$env:KJ_NAME
$p = @(Get-Printer | Where-Object { $_.Name -eq $n })[0]
if ($p) { $p | Remove-Printer }
$port = [string]$env:KJ_PORT
if ($port.StartsWith('ITKJ_') -and -not @(Get-Printer | Where-Object { $_.PortName -eq $port })[0]) {
    @(Get-PrinterPort | Where-Object { $_.Name -eq $port }) | Remove-PrinterPort -ErrorAction SilentlyContinue
}
'{}'
"#;

const NAME_INPUTS: &str = r#"
$b = Get-CimInstance Win32_BIOS
$e = @(Get-CimInstance Win32_SystemEnclosure)[0]
[pscustomobject]@{ serial = [string]$b.SerialNumber; asset = [string]$e.SMBIOSAssetTag } | ConvertTo-Json -Compress
"#;

pub fn firewall_rules(group: &str) -> io::Result<Vec<Value>> {
    match ps_json(FIREWALL_READ, &[("KJ_GROUP", group.to_string())])? {
        Some(Value::Array(a)) => Ok(a),
        Some(v @ Value::Object(_)) => Ok(vec![v]),
        _ => Ok(Vec::new()),
    }
}

pub fn firewall_apply(set: &[Value], remove: &[String]) -> io::Result<Vec<(String, String)>> {
    let env = [
        ("KJ_GROUP", kajigger_common::configs::FIREWALL_GROUP.to_string()),
        ("KJ_SET", serde_json::to_string(set).unwrap_or_else(|_| "[]".into())),
        ("KJ_REMOVE", serde_json::to_string(remove).unwrap_or_else(|_| "[]".into())),
    ];
    Ok(rule_errors(&ps_json(FIREWALL_APPLY, &env)?.unwrap_or(Value::Null)))
}

/// `{ "<rule>": "<error>" }` as a script reports it.
fn rule_errors(v: &Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), kajigger_common::validate::clean_text(v.as_str().unwrap_or(""), 300, false)))
                .collect()
        })
        .unwrap_or_default()
}

/// The network profiles, each with its local and its effective settings (16.37).
pub fn firewall_profiles() -> io::Result<Vec<FirewallProfile>> {
    profiles_of(&ps_json(FIREWALL_PROFILES_READ, &[])?.unwrap_or(Value::Null))
}

fn profiles_of(rows: &Value) -> io::Result<Vec<FirewallProfile>> {
    let find = |store: &str, profile: NetworkProfile| -> io::Result<Value> {
        let row = rows.as_array().into_iter().flatten().find(|r| {
            r["store"] == store && r["profile"].as_str().and_then(NetworkProfile::parse) == Some(profile)
        });
        let row = row.ok_or_else(|| other(format!("the {} firewall profile was not reported", profile.as_str())))?;
        Ok(serde_json::json!({
            "enabled": row["enabled"], "inbound": row["inbound"], "log_dropped": row["log_dropped"],
        }))
    };
    NetworkProfile::ALL
        .into_iter()
        .map(|profile| {
            Ok(FirewallProfile {
                profile,
                local: find("PersistentStore", profile)?,
                active: find("ActiveStore", profile)?,
            })
        })
        .collect()
}

pub fn firewall_profiles_set(set: &[(NetworkProfile, Value)]) -> io::Result<Vec<(NetworkProfile, String)>> {
    let list: Vec<Value> = set
        .iter()
        .map(|(p, values)| serde_json::json!({ "profile": p.as_str(), "values": values }))
        .collect();
    let errors = ps_json(FIREWALL_PROFILES_SET, &[("KJ_SET", Value::Array(list).to_string())])?.unwrap_or(Value::Null);
    let text = |e: &Value| kajigger_common::validate::clean_text(e.as_str().unwrap_or("unknown error"), 300, false);
    Ok(errors
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(p, e)| Some((NetworkProfile::parse(p)?, text(e))))
        .collect())
}

/// Other firewalls that are on, by Security Center's list.
pub fn other_firewalls() -> Vec<String> {
    let rows = ps_json(OTHER_FIREWALLS, &[]).ok().flatten().unwrap_or(Value::Null);
    rows.as_array()
        .into_iter()
        .flatten()
        .filter(|f| crate::defender::decode_product_state(f["state"].as_i64().unwrap_or(0)).0)
        .filter_map(|f| f["name"].as_str())
        .map(|n| kajigger_common::validate::clean_text(n, 100, false))
        .filter(|n| !n.is_empty())
        .collect()
}

pub fn firewall_switch(rules: &[(String, bool)]) -> io::Result<Switched> {
    switch_with(FIREWALL_SWITCH, rules)
}

fn switch_with(script: &'static str, rules: &[(String, bool)]) -> io::Result<Switched> {
    if rules.is_empty() {
        return Ok(Switched::default());
    }
    let list: Vec<Value> = rules.iter().map(|(n, on)| serde_json::json!({ "name": n, "on": on })).collect();
    let done = ps_json(script, &[("KJ_RULES", Value::Array(list).to_string())])?.unwrap_or(Value::Null);
    let missing = done["missing"].as_array().ok_or_else(|| other("the firewall script gave no answer"))?;
    Ok(Switched {
        missing: missing.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        errors: rule_errors(&done["errors"]),
    })
}

pub fn vpn_read(name: &str) -> io::Result<Option<Value>> {
    ps_json(VPN_READ, &[("KJ_NAME", name.to_string())])
}

/// Sets the connection with PowerShell, then its pre-shared key natively: the key never passes through PowerShell,
/// whose module logging would record it as a parameter.
pub fn vpn_write(spec: &Value, psk: Option<&SecretText>, create: bool) -> io::Result<()> {
    let env = [
        ("KJ_SPEC", spec.to_string()),
        ("KJ_CREATE", if create { "1".to_string() } else { "0".to_string() }),
    ];
    ps(VPN_WRITE, &env, false)?;
    match psk {
        Some(p) => vpn_set_psk(spec["name"].as_str().unwrap_or(""), p),
        None => Ok(()),
    }
}

/// The all-users phonebook, where `Add-VpnConnection -AllUserConnection` keeps its entries.
fn all_users_phonebook() -> String {
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    format!(r"{data}\Microsoft\Network\Connections\Pbk\rasphone.pbk")
}

/// Makes an L2TP entry use a pre-shared key and sets it (`RasSetEntryPropertiesW`, `RasSetCredentialsW` with
/// `RASCM_PreSharedKey`).
fn vpn_set_psk(name: &str, psk: &SecretText) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::Rras::{
        RasGetEntryPropertiesW, RasSetCredentialsW, RasSetEntryPropertiesW, RASCM_PreSharedKey, RASCREDENTIALSW,
        RASENTRYW, RASEO2_UsePreSharedKey,
    };
    let pbk = wide(&all_users_phonebook());
    let entry = wide(name);
    // SAFETY: a zeroed plain structure with its size set, as RasGetEntryPropertiesW expects.
    let mut e: RASENTRYW = unsafe { std::mem::zeroed() };
    e.dwSize = std::mem::size_of::<RASENTRYW>() as u32;
    let mut size = e.dwSize;
    // SAFETY: valid strings and an entry buffer of `size` bytes; no device information is asked for.
    let r = unsafe { RasGetEntryPropertiesW(pbk.as_ptr(), entry.as_ptr(), &mut e, &mut size, null_mut(), null_mut()) };
    if r != 0 {
        return Err(other(format!("the VPN connection could not be read back ({})", win32(r))));
    }
    if e.dwfOptions2 & RASEO2_UsePreSharedKey == 0 {
        e.dwfOptions2 |= RASEO2_UsePreSharedKey;
        // SAFETY: the entry as read, with one flag more.
        let r = unsafe { RasSetEntryPropertiesW(pbk.as_ptr(), entry.as_ptr(), &e, e.dwSize, null(), 0) };
        if r != 0 {
            return Err(other(format!("the VPN connection could not be set to use a pre-shared key ({})", win32(r))));
        }
    }
    let mut c = RASCREDENTIALSW { dwSize: std::mem::size_of::<RASCREDENTIALSW>() as u32, dwMask: RASCM_PreSharedKey, ..Default::default() };
    let key: Vec<u16> = psk.expose().encode_utf16().collect();
    if key.len() >= c.szPassword.len() {
        return Err(other("the pre-shared key is too long"));
    }
    c.szPassword[..key.len()].copy_from_slice(&key);
    drop(SecretWide(key));
    // SAFETY: valid strings and structure; FALSE keeps (sets) the key.
    let r = unsafe { RasSetCredentialsW(pbk.as_ptr(), entry.as_ptr(), &c, 0) };
    for x in c.szPassword.iter_mut() {
        // SAFETY: a valid element of the array.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    if r != 0 {
        return Err(other(format!("the pre-shared key could not be set ({})", win32(r))));
    }
    Ok(())
}

pub fn vpn_remove(name: &str) -> io::Result<()> {
    ps(VPN_REMOVE, &[("KJ_NAME", name.to_string())], false).map(|_| ())
}

pub fn machine_client_cert() -> bool {
    ps_json(CLIENT_CERT, &[]).ok().flatten().and_then(|v| v.get("present").and_then(Value::as_bool)) == Some(true)
}

pub fn tcp_printer_read(name: &str) -> io::Result<Option<Value>> {
    ps_json(PRINTER_READ, &[("KJ_NAME", name.to_string())])
}

pub fn tcp_printer_write(spec: &Value) -> io::Result<()> {
    let out = ps_json(PRINTER_WRITE, &[("KJ_SPEC", spec.to_string())])?;
    if out.as_ref().and_then(|v| v.get("unsupported")).is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "this Windows cannot add IPP printers by address"));
    }
    Ok(())
}

pub fn tcp_printer_remove(name: &str, port: &str) -> io::Result<()> {
    ps(PRINTER_REMOVE, &[("KJ_NAME", name.to_string()), ("KJ_PORT", port.to_string())], false).map(|_| ())
}

pub fn name_inputs() -> io::Result<(String, String)> {
    let v = ps_json(NAME_INPUTS, &[])?.unwrap_or(Value::Null);
    let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    Ok((text("serial"), text("asset")))
}

// ---------------------------------------------------------------------------------------------- the domain

pub fn domain_info() -> DomainInfo {
    use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsDomain, GetComputerNameExW};
    let mut name = null_mut();
    let mut status = 0;
    // SAFETY: out pointers are valid; the buffer is freed below.
    let netbios = unsafe {
        let r = NetGetJoinInformation(null(), &mut name, &mut status);
        let n = pwstr(name);
        if !name.is_null() {
            NetApiBufferFree(name as *const c_void);
        }
        (r == 0 && status == NetSetupDomainName).then_some(n.to_lowercase())
    };
    let dns = netbios.as_ref().map(|nb| {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        // SAFETY: the buffer and its length are valid.
        let ok = unsafe { GetComputerNameExW(ComputerNameDnsDomain, buf.as_mut_ptr(), &mut len) } != 0;
        let d = if ok { String::from_utf16_lossy(&buf[..len as usize]) } else { String::new() };
        if d.is_empty() { nb.clone() } else { d.to_lowercase() }
    });
    let entra = hklm(r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo")
        .and_then(|k| k.query_info())
        .is_ok_and(|i| i.sub_keys > 0);
    DomainInfo { dns, netbios, entra }
}

pub fn find_dc(domain: &str, rediscover: bool) -> io::Result<Option<String>> {
    use windows_sys::Win32::Networking::ActiveDirectory::{
        DsGetDcNameW, DOMAIN_CONTROLLER_INFOW, DS_DIRECTORY_SERVICE_REQUIRED, DS_FORCE_REDISCOVERY, DS_IS_DNS_NAME,
        DS_RETURN_DNS_NAME,
    };
    let w = wide(domain);
    let mut flags = DS_DIRECTORY_SERVICE_REQUIRED | DS_IS_DNS_NAME | DS_RETURN_DNS_NAME;
    if rediscover {
        flags |= DS_FORCE_REDISCOVERY;
    }
    let mut info: *mut DOMAIN_CONTROLLER_INFOW = null_mut();
    // SAFETY: valid strings; `info` is freed below.
    let r = unsafe { DsGetDcNameW(null(), w.as_ptr(), null(), null(), flags, &mut info) };
    if r == 1355 {
        return Ok(None);
    }
    if r != 0 {
        return Err(win32(r));
    }
    if info.is_null() {
        return Err(other("Windows named no domain controller"));
    }
    // SAFETY: a structure Windows returned, and not null.
    let name = unsafe { pwstr((*info).DomainControllerName) };
    // SAFETY: allocated by DsGetDcNameW.
    unsafe { NetApiBufferFree(info as *const c_void) };
    Ok(Some(name.trim_start_matches('\\').to_string()))
}

pub fn dns_servers() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetNetworkParams, FIXED_INFO_W2KSP1, IP_ADDR_STRING};
    let mut len = 0u32;
    // SAFETY: the first call asks for the size.
    unsafe { GetNetworkParams(null_mut(), &mut len) };
    if len == 0 || len > 1 << 20 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let info = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
    // SAFETY: the buffer holds `len` bytes, aligned for the structure.
    if unsafe { GetNetworkParams(info, &mut len) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: a linked list inside the buffer.
    unsafe {
        let mut node: *const IP_ADDR_STRING = &(*info).DnsServerList;
        while !node.is_null() && out.len() < 8 {
            let bytes: Vec<u8> = (*node).IpAddress.String.iter().take_while(|b| **b != 0).map(|b| *b as u8).collect();
            let s = String::from_utf8_lossy(&bytes).to_string();
            if !s.is_empty() {
                out.push(s);
            }
            node = (*node).Next;
        }
    }
    out
}

/// `DOMAIN\name` or `name@domain` as `LogonUserW` takes them.
fn split_user(user: &str) -> (Option<String>, String) {
    match user.split_once('\\') {
        Some((d, n)) => (Some(d.to_string()), n.to_string()),
        None => (None, user.to_string()),
    }
}

pub fn computer_account_exists(dc: &str, user: &str, password: &SecretText, name: &str) -> Result<bool, NetError> {
    use windows_sys::Win32::Security::{
        ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50,
    };
    let (domain, account) = split_user(user);
    let (dw, aw) = (domain.as_deref().map(wide), wide(&account));
    let pw = SecretWide::new(password);
    let mut token: HANDLE = null_mut();
    // SAFETY: valid strings; the token is closed below.
    let ok = unsafe {
        LogonUserW(
            aw.as_ptr(),
            dw.as_ref().map(|d| d.as_ptr()).unwrap_or(null()),
            pw.ptr(),
            LOGON32_LOGON_NEW_CREDENTIALS,
            LOGON32_PROVIDER_WINNT50,
            &mut token,
        )
    };
    drop(pw);
    if ok == 0 {
        return Err(net_error(io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32));
    }
    let server = wide(&format!(r"\\{dc}"));
    let target = wide(&format!("{name}$"));
    // SAFETY: the token is valid; impersonation is ended right after the call.
    let r = unsafe {
        if ImpersonateLoggedOnUser(token) == 0 {
            CloseHandle(token);
            return Err(net_error(io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32));
        }
        let mut buf: *mut u8 = null_mut();
        let r = NetUserGetInfo(server.as_ptr(), target.as_ptr(), 0, &mut buf);
        if !buf.is_null() {
            NetApiBufferFree(buf as *const c_void);
        }
        RevertToSelf();
        CloseHandle(token);
        r
    };
    match r {
        0 => Ok(true),
        2221 => Ok(false),
        e => Err(net_error(e)),
    }
}

pub fn join_domain(
    domain: &str,
    dc: &str,
    ou: Option<&str>,
    user: &str,
    password: &SecretText,
    new_name: bool,
) -> Result<(), NetError> {
    let target = wide(&format!(r"{domain}\{dc}"));
    let ou = ou.map(wide);
    let account = wide(user);
    let pw = SecretWide::new(password);
    let mut flags = NETSETUP_JOIN_DOMAIN | NETSETUP_ACCT_CREATE;
    if new_name {
        flags |= NETSETUP_JOIN_WITH_NEW_NAME;
    }
    // SAFETY: valid strings for the call.
    let r = unsafe {
        NetJoinDomain(
            null(),
            target.as_ptr(),
            ou.as_ref().map(|o| o.as_ptr()).unwrap_or(null()),
            account.as_ptr(),
            pw.ptr(),
            flags,
        )
    };
    drop(pw);
    if r == 0 { Ok(()) } else { Err(net_error(r)) }
}

pub fn rename_in_domain(name: &str, user: &str, password: &SecretText) -> Result<(), NetError> {
    let n = wide(name);
    let account = wide(user);
    let pw = SecretWide::new(password);
    // SAFETY: valid strings for the call.
    let r = unsafe { NetRenameMachineInDomain(null(), n.as_ptr(), account.as_ptr(), pw.ptr(), NETSETUP_ACCT_CREATE) };
    drop(pw);
    if r == 0 { Ok(()) } else { Err(net_error(r)) }
}

pub fn computer_names() -> io::Result<(String, String)> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer and its length are valid.
    if unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let active = String::from_utf16_lossy(&buf[..len as usize]).to_uppercase();
    let pending = hklm(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters")
        .and_then(|k| k.get_value::<String, _>("NV Hostname"))
        .map(|s| s.to_uppercase())
        .unwrap_or_else(|_| active.clone());
    Ok((active, pending))
}

pub fn set_computer_name(name: &str) -> io::Result<()> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, SetComputerNameExW};
    let w = wide(name);
    // SAFETY: a NUL-terminated name.
    if unsafe { SetComputerNameExW(ComputerNamePhysicalDnsHostname, w.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------- accounts, groups

fn sid_text(psid: *mut c_void) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut text: *mut u16 = null_mut();
    // SAFETY: a valid SID; the string is freed below.
    unsafe {
        if ConvertSidToStringSidW(psid, &mut text) == 0 {
            return None;
        }
        let s = pwstr(text);
        LocalFree(text as *mut c_void);
        Some(s)
    }
}

/// A SID in binary form, freed on drop.
struct Sid(*mut c_void);

impl Sid {
    fn parse(sid: &str) -> io::Result<Sid> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        let w = wide(sid);
        let mut p = null_mut();
        // SAFETY: `p` receives a LocalAlloc SID.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sid(p))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(self.0) };
    }
}

/// The SID and kind of an account name; `.\name` is looked up on this device.
pub fn resolve(name: &str) -> io::Result<Option<String>> {
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
    let name = match name.strip_prefix(r".\") {
        Some(n) => format!(r"{}\{n}", computer()),
        None => name.to_string(),
    };
    let w = wide(&name);
    let mut sid = vec![0u8; 256];
    let mut sid_len = sid.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: the buffers and their lengths are valid.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            w.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(1332) { Ok(None) } else { Err(e) };
    }
    Ok(sid_text(sid.as_mut_ptr().cast()))
}

/// A local group's name by SID.
pub fn local_group(sid: &str) -> io::Result<Option<String>> {
    let Some(full) = super::win::account_name(sid) else { return Ok(None) };
    let name = full.rsplit('\\').next().unwrap_or(&full).to_string();
    let w = wide(&name);
    let mut buf: *mut u8 = null_mut();
    // SAFETY: a valid name; the buffer is freed below.
    let r = unsafe { NetLocalGroupGetInfo(null(), w.as_ptr(), 0, &mut buf) };
    if !buf.is_null() {
        // SAFETY: allocated by the call.
        unsafe { NetApiBufferFree(buf as *const c_void) };
    }
    match r {
        0 => Ok(Some(name)),
        2220 | 1376 => Ok(None),
        e => Err(win32(e)),
    }
}

fn group_name(group_sid: &str) -> io::Result<Vec<u16>> {
    let name = local_group(group_sid)?.ok_or_else(|| other(format!("no local group {group_sid}")))?;
    Ok(wide(&name))
}

pub fn group_members(group_sid: &str) -> io::Result<Vec<String>> {
    let g = group_name(group_sid)?;
    let mut buf: *mut u8 = null_mut();
    let (mut read, mut total, mut resume) = (0u32, 0u32, 0usize);
    // SAFETY: Windows allocates the buffer; it is freed below.
    let r = unsafe {
        NetLocalGroupGetMembers(null(), g.as_ptr(), 0, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume)
    };
    if r != 0 {
        if !buf.is_null() {
            // SAFETY: allocated by the call.
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        return Err(win32(r));
    }
    let mut out = Vec::new();
    // SAFETY: `read` entries of LOCALGROUP_MEMBERS_INFO_0.
    unsafe {
        for m in std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_0, read as usize) {
            if let Some(s) = sid_text(m.lgrmi0_sid) {
                out.push(s);
            }
        }
        NetApiBufferFree(buf as *const c_void);
    }
    Ok(out)
}

pub fn group_change(group_sid: &str, member_sid: &str, add: bool) -> io::Result<()> {
    let g = group_name(group_sid)?;
    let sid = Sid::parse(member_sid)?;
    let info = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: sid.0 };
    // SAFETY: one valid entry.
    let r = unsafe {
        if add {
            NetLocalGroupAddMembers(null(), g.as_ptr(), 0, (&info as *const LOCALGROUP_MEMBERS_INFO_0).cast(), 1)
        } else {
            NetLocalGroupDelMembers(null(), g.as_ptr(), 0, (&info as *const LOCALGROUP_MEMBERS_INFO_0).cast(), 1)
        }
    };
    match r {
        // ERROR_MEMBER_IN_ALIAS, ERROR_MEMBER_NOT_IN_ALIAS: already as wanted.
        0 | 1378 | 1377 => Ok(()),
        e => Err(win32(e)),
    }
}

fn user_flags(name: &str) -> io::Result<Option<(u32, u32)>> {
    let w = wide(name);
    let mut buf: *mut u8 = null_mut();
    // SAFETY: a valid name; the buffer is freed below.
    let r = unsafe { NetUserGetInfo(null(), w.as_ptr(), 1, &mut buf) };
    if r == 2221 {
        return Ok(None);
    }
    if r != 0 || buf.is_null() {
        return Err(win32(r));
    }
    // SAFETY: a USER_INFO_1.
    let (flags, age) = unsafe { ((*(buf as *const USER_INFO_1)).usri1_flags, (*(buf as *const USER_INFO_1)).usri1_password_age) };
    // SAFETY: allocated by the call.
    unsafe { NetApiBufferFree(buf as *const c_void) };
    Ok(Some((flags, age)))
}

pub fn local_user(name: &str) -> io::Result<Option<LocalUser>> {
    let Some((flags, age)) = user_flags(name)? else { return Ok(None) };
    let sid = resolve(&format!(r"{}\{name}", computer()))?.unwrap_or_default();
    let microsoft = super::win2::microsoft_accounts()
        .unwrap_or_default()
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name));
    Ok(Some(LocalUser {
        sid,
        name: name.to_string(),
        enabled: flags & UF_ACCOUNTDISABLE == 0,
        password_age: i64::from(age),
        microsoft,
    }))
}

pub fn create_user(name: &str, password: &SecretText) -> io::Result<String> {
    let n = wide(name);
    let mut comment = wide("Managed by IT-Kajigger");
    let pw = SecretWide::new(password);
    let info = USER_INFO_1 {
        usri1_name: n.as_ptr() as *mut u16,
        usri1_password: pw.ptr() as *mut u16,
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: null_mut(),
        usri1_comment: comment.as_mut_ptr(),
        usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_NORMAL_ACCOUNT,
        usri1_script_path: null_mut(),
    };
    let mut err = 0u32;
    // SAFETY: a valid USER_INFO_1 whose strings live until the call returns.
    let r = unsafe { NetUserAdd(null(), 1, (&info as *const USER_INFO_1).cast(), &mut err) };
    drop(pw);
    if r != 0 {
        return Err(win32(r));
    }
    resolve(&format!(r"{}\{name}", computer()))?.ok_or_else(|| other("the new account is not found"))
}

pub fn set_password(name: &str, password: &SecretText) -> io::Result<()> {
    let n = wide(name);
    let pw = SecretWide::new(password);
    let info = USER_INFO_1003 { usri1003_password: pw.ptr() as *mut u16 };
    let mut err = 0u32;
    // SAFETY: a valid USER_INFO_1003 whose string lives until the call returns.
    let r = unsafe { NetUserSetInfo(null(), n.as_ptr(), 1003, (&info as *const USER_INFO_1003).cast(), &mut err) };
    drop(pw);
    if r == 0 { Ok(()) } else { Err(win32(r)) }
}

pub fn enable_user(name: &str) -> io::Result<()> {
    let Some((flags, _)) = user_flags(name)? else { return Err(other(format!("no account {name}"))) };
    let n = wide(name);
    let info = USER_INFO_1008 { usri1008_flags: flags & !UF_ACCOUNTDISABLE };
    let mut err = 0u32;
    // SAFETY: a valid USER_INFO_1008.
    let r = unsafe { NetUserSetInfo(null(), n.as_ptr(), 1008, (&info as *const USER_INFO_1008).cast(), &mut err) };
    if r == 0 { Ok(()) } else { Err(win32(r)) }
}

pub fn local_enabled(sid: &str) -> Option<bool> {
    let full = super::win::account_name(sid)?;
    let (domain, name) = full.split_once('\\')?;
    if !domain.eq_ignore_ascii_case(&computer()) {
        return None;
    }
    user_flags(name).ok().flatten().map(|(f, _)| f & UF_ACCOUNTDISABLE == 0)
}

// --------------------------------------------------------------------------------------------- certificates

struct Store(windows_sys::Win32::Security::Cryptography::HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: a store opened below, closed once.
        unsafe { windows_sys::Win32::Security::Cryptography::CertCloseStore(self.0, 0) };
    }
}

fn open_store(store: CertStore, existing: bool) -> io::Result<Store> {
    use windows_sys::Win32::Security::Cryptography::{
        CertOpenStore, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    };
    let name = wide(store.windows_name());
    let flags = CERT_SYSTEM_STORE_LOCAL_MACHINE | if existing { CERT_STORE_OPEN_EXISTING_FLAG } else { 0 };
    // SAFETY: the store name lives until the call returns.
    let h = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.as_ptr().cast()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Store(h))
}

fn find(store: &Store, thumbprint: &str) -> *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT {
    use windows_sys::Win32::Security::Cryptography::{
        CertFindCertificateInStore, CERT_FIND_SHA1_HASH, CRYPT_INTEGER_BLOB, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let mut hash: Vec<u8> = (0..thumbprint.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(thumbprint.get(i..i + 2)?, 16).ok())
        .collect();
    let blob = CRYPT_INTEGER_BLOB { cbData: hash.len() as u32, pbData: hash.as_mut_ptr() };
    // SAFETY: the blob lives until the call returns.
    unsafe {
        CertFindCertificateInStore(
            store.0,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SHA1_HASH,
            (&blob as *const CRYPT_INTEGER_BLOB).cast(),
            null(),
        )
    }
}

pub fn cert_has(store: CertStore, thumbprint: &str) -> io::Result<bool> {
    let s = match open_store(store, true) {
        Ok(s) => s,
        Err(e) if e.raw_os_error() == Some(2) => return Ok(false),
        Err(e) => return Err(e),
    };
    let ctx = find(&s, thumbprint);
    if ctx.is_null() {
        return Ok(false);
    }
    // SAFETY: a context the find returned.
    unsafe { windows_sys::Win32::Security::Cryptography::CertFreeCertificateContext(ctx) };
    Ok(true)
}

pub fn cert_add(store: CertStore, der: &[u8], name: Option<&str>) -> io::Result<bool> {
    use windows_sys::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertFreeCertificateContext, CertSetCertificateContextProperty, CERT_CONTEXT,
        CERT_FRIENDLY_NAME_PROP_ID, CERT_STORE_ADD_NEW, CRYPT_INTEGER_BLOB, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Foundation::CRYPT_E_EXISTS;
    let s = open_store(store, false)?;
    let mut ctx: *mut CERT_CONTEXT = null_mut();
    // SAFETY: the encoded bytes live until the call returns; the context is freed below.
    let ok = unsafe {
        CertAddEncodedCertificateToStore(s.0, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_NEW, &mut ctx)
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(CRYPT_E_EXISTS) { Ok(false) } else { Err(e) };
    }
    if let Some(n) = name {
        let mut w = wide(n);
        let blob = CRYPT_INTEGER_BLOB { cbData: (w.len() * 2) as u32, pbData: w.as_mut_ptr().cast() };
        // SAFETY: a valid context and blob.
        unsafe { CertSetCertificateContextProperty(ctx, CERT_FRIENDLY_NAME_PROP_ID, 0, (&blob as *const CRYPT_INTEGER_BLOB).cast()) };
    }
    // SAFETY: the context the add returned.
    unsafe { CertFreeCertificateContext(ctx) };
    Ok(true)
}

pub fn cert_delete(store: CertStore, thumbprint: &str) -> io::Result<()> {
    let s = open_store(store, true)?;
    let ctx = find(&s, thumbprint);
    if ctx.is_null() {
        return Ok(());
    }
    // SAFETY: the context the find returned; the delete frees it.
    if unsafe { windows_sys::Win32::Security::Cryptography::CertDeleteCertificateFromStore(ctx) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------- printers

#[link(name = "winspool")]
extern "system" {
    fn AddPerMachineConnectionW(server: *const u16, printer: *const u16, print_server: *const u16, provider: *const u16) -> i32;
    fn DeletePerMachineConnectionW(server: *const u16, printer: *const u16) -> i32;
    fn EnumPerMachineConnectionsW(server: *const u16, buf: *mut u8, cb: u32, needed: *mut u32, returned: *mut u32) -> i32;
}

pub fn shared_printers() -> io::Result<Vec<String>> {
    use windows_sys::Win32::Graphics::Printing::PRINTER_INFO_4W;
    let (mut needed, mut returned) = (0u32, 0u32);
    // SAFETY: the first call asks for the size.
    unsafe { EnumPerMachineConnectionsW(null(), null_mut(), 0, &mut needed, &mut returned) };
    if needed == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer holds `needed` bytes.
    if unsafe { EnumPerMachineConnectionsW(null(), buf.as_mut_ptr().cast(), needed, &mut needed, &mut returned) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `returned` PRINTER_INFO_4W entries at the start of the buffer.
    let list = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const PRINTER_INFO_4W, returned as usize) };
    Ok(list.iter().map(|p| pwstr(p.pPrinterName)).collect())
}

pub fn shared_printer_add(path: &str) -> io::Result<Option<String>> {
    use windows_sys::Win32::Graphics::Printing::{
        AddPrinterConnection2W, DeletePrinterConnectionW, PRINTER_CONNECTION_INFO_1W, PRINTER_CONNECTION_NO_UI,
    };
    let w = wide(path);
    // The driver first, as SYSTEM: a connection of the agent's own installs the server's driver; it is removed again.
    let info = PRINTER_CONNECTION_INFO_1W { dwFlags: PRINTER_CONNECTION_NO_UI, pszDriverName: null_mut() };
    // SAFETY: valid strings and structure.
    let driver = unsafe { AddPrinterConnection2W(null_mut(), w.as_ptr(), 1, (&info as *const PRINTER_CONNECTION_INFO_1W).cast()) } != 0;
    if driver {
        // SAFETY: as above.
        unsafe { DeletePrinterConnectionW(w.as_ptr()) };
    }
    // SAFETY: as above.
    if unsafe { AddPerMachineConnectionW(null(), w.as_ptr(), null(), null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((!driver).then(|| {
        format!(
            "the driver for {path} could not be installed in advance; users who are not administrators may be asked for an administrator's sign-in when it is first used"
        )
    }))
}

pub fn shared_printer_remove(path: &str) -> io::Result<()> {
    let w = wide(path);
    // SAFETY: a valid string.
    if unsafe { DeletePerMachineConnectionW(null(), w.as_ptr()) } == 0 {
        let e = io::Error::last_os_error();
        // Already gone.
        if e.raw_os_error() != Some(1801) {
            return Err(e);
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------ misc

pub fn onedrive_installed() -> bool {
    let program_files = std::env::var("ProgramW6432").or_else(|_| std::env::var("ProgramFiles")).unwrap_or_default();
    if std::path::Path::new(&program_files).join(r"Microsoft OneDrive\OneDrive.exe").exists() {
        return true;
    }
    let Ok(list) = hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") else { return false };
    list.enum_keys().flatten().any(|sid| {
        list.open_subkey(&sid)
            .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
            .is_ok_and(|p| std::path::Path::new(&p).join(r"AppData\Local\Microsoft\OneDrive\OneDrive.exe").exists())
    })
}

pub fn service_running(name: &str) -> bool {
    let place = super::sys::Place::Service { name: name.to_string() };
    super::win2::place_read(&place, std::path::Path::new("."))
        .ok()
        .flatten()
        .and_then(|v| v.get("running").and_then(Value::as_bool))
        == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_split_for_sign_in() {
        assert_eq!(split_user(r"CORP\svc"), (Some("CORP".into()), "svc".into()));
        assert_eq!(split_user("svc@corp.example"), (None, "svc@corp.example".into()));
    }

    #[test]
    fn scripts_are_ascii() {
        for s in [
            FIREWALL_READ, FIREWALL_APPLY, FIREWALL_SWITCH, VPN_READ, VPN_WRITE, VPN_REMOVE, CLIENT_CERT, PRINTER_READ,
            PRINTER_WRITE, PRINTER_REMOVE, NAME_INPUTS, FIREWALL_PROFILES_READ, FIREWALL_PROFILES_SET, OTHER_FIREWALLS,
        ] {
            assert!(s.is_ascii());
            // Windows PowerShell passes a JSON list on as one object, so `@(ConvertFrom-Json ...)` is a list of one
            // list, and a loop over it runs once. The list goes into a variable first.
            assert!(!s.contains("@(ConvertFrom-Json"));
        }
    }

    /// Runs the script with stand-ins for Windows' own commands: functions, which PowerShell takes first. No firewall is
    /// read or changed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rule_that_is_gone_or_fails_does_not_stop_the_others() {
        const STAND_INS: &str = r#"
$script:log = @()
function Get-NetFirewallRule { [CmdletBinding()] param([string]$Name)
    if ($Name -eq 'gone') { Write-Error -Message 'no such rule' -Category ObjectNotFound; return }
    if ($Name -eq 'unreadable') { Write-Error -Message 'the store is busy' -Category ResourceBusy; return }
    [pscustomobject]@{ Name = $Name }
}
function Enable-NetFirewallRule { [CmdletBinding()] param([string]$Name) $script:log += "on:$Name" }
function Disable-NetFirewallRule { [CmdletBinding()] param([string]$Name)
    if ($Name -eq 'stuck') { throw 'access is denied' }
    $script:log += "off:$Name"
}
"#;
        // What was switched comes back as one more "missing" entry.
        let script = FIREWALL_SWITCH.replace("missing = $missing;", "missing = $missing + ($script:log -join ' ');");
        assert_ne!(script, FIREWALL_SWITCH);
        let script: &'static str = Box::leak(format!("{STAND_INS}{script}").into_boxed_str());
        let rules = [("gone", false), ("a", false), ("stuck", false), ("unreadable", false), ("b", false), ("c", true)];
        let rules: Vec<(String, bool)> = rules.map(|(n, on)| (n.to_string(), on)).to_vec();
        let done = tokio::task::spawn_blocking(move || switch_with(script, &rules)).await.expect("ran").expect("an answer");
        assert_eq!(done.missing, ["gone", "off:a off:b on:c"]);
        assert!(done.failed("stuck") && done.failed("unreadable"), "{done:?}");
        assert_eq!(done.errors.len(), 2);
        assert!(done.errors.iter().any(|(_, e)| e.contains("access is denied")), "{done:?}");
    }

    #[test]
    fn firewall_profiles_are_read_from_both_stores() {
        let row = |store: &str, profile: &str, enabled: &str, inbound: &str| {
            serde_json::json!({ "store": store, "profile": profile, "enabled": enabled, "inbound": inbound,
                "log_dropped": "False" })
        };
        let mut rows = Vec::new();
        for p in ["Domain", "Private", "Public"] {
            rows.push(row("PersistentStore", p, "NotConfigured", "NotConfigured"));
            rows.push(row("ActiveStore", p, "True", "Block"));
        }
        let list = profiles_of(&Value::Array(rows.clone())).unwrap();
        assert_eq!(list.iter().map(|p| p.profile).collect::<Vec<_>>(), NetworkProfile::ALL);
        assert_eq!(list[1].local["enabled"], "NotConfigured");
        assert_eq!(list[1].active["enabled"], "True");
        assert_eq!(list[1].active["inbound"], "Block");
        // A store that did not report a profile is an error, never a profile that is off.
        rows.pop();
        let e = profiles_of(&Value::Array(rows)).unwrap_err();
        assert!(e.to_string().contains("public"));
        assert!(profiles_of(&Value::Null).is_err());
    }
}
