//! What the configurations engine needs from Windows, behind one trait so tests use a fake machine.
//!
//! [`Checked`] wraps every registry call and refuses a place configurations may not write (the typed places of 16.5,
//! anything else only as the `registry` type's rules allow, 16.7, and only the Explorer allowlist in a classes hive,
//! 16.13), whatever the engine asks for: a mistake in the engine can never reach another part of the registry.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use kajigger_common::configs::{
    machine_typed_key, machine_typed_written, registry_refused, user_typed, user_typed_key, NetworkProfile, SecretText,
    CLASSIC_MENU_CLSID,
};

/// Registry data as the engine compares and restores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
pub enum RegData {
    Dword(u32),
    /// `REG_SZ`, without the trailing NUL.
    Sz(String),
    /// Any other type, kept as it was to put back: the type and the data in hex.
    Raw { ty: u32, hex: String },
}

/// Which hive a path is in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hive {
    /// `HKLM`.
    Machine,
    /// `HKU\<name>`: a user's SID, or [`DEFAULT_MOUNT`] for the default profile while it is loaded.
    User(String),
}

/// Where the default profile's hive is loaded while the agent writes it (16.4).
pub const DEFAULT_MOUNT: &str = "ITKJ_Default";

/// The suffix of a user's classes hive under `HKU` (`HKU\<sid>_Classes`, 16.13).
pub const CLASSES_SUFFIX: &str = "_Classes";

/// A place that is not a registry value (16.6, 16.9, 16.12, 16.16, 16.17, 16.41). Each is read and written as a JSON value:
/// the time zone ID and power plan GUID as text, power values and password policy fields as numbers (as the
/// settings give them: seconds, days, minutes, counts, complexity 0 or 1), the hibernate and account switches as
/// `true`/`false`, a feature's state as `enabled`, `disabled`, `enable_pending`, or `disable_pending`, a
/// service as `{ "startup": "...", "running": bool }` (written as `{ "startup": "..." }`), and a scheduled task as
/// `true` when Windows may run it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Place {
    TimeZone,
    PowerPlan,
    /// One AC or DC value of one power plan (`scheme`, a GUID), read and written in that plan whichever is active.
    PowerValue { scheme: String, subgroup: String, setting: String, ac: bool },
    Hibernate,
    AccountName { rid: u32 },
    AccountDisabled { rid: u32 },
    PasswordPolicy { field: String },
    Feature { name: String },
    Service { name: String },
    /// One of the scheduled tasks `background_activity` turns off, by its path (16.41).
    Task { path: String },
}

impl Place {
    /// Whether `current` already holds `want`: for an object, the fields `want` names; a pending feature state
    /// holds the state it leads to.
    pub fn holds(current: &Value, want: &Value) -> bool {
        match (current, want) {
            (Value::Object(c), Value::Object(w)) => w.iter().all(|(k, v)| c.get(k) == Some(v)),
            (Value::String(c), Value::String(w)) => {
                c.eq_ignore_ascii_case(w) || c.strip_suffix("_pending").is_some_and(|base| format!("{base}d") == *w)
            }
            _ => current == want,
        }
    }

    /// Read at most once a day once it holds the value (DISM and `secedit` are slow, 16.16, 16.17).
    pub fn slow(&self) -> bool {
        match self {
            Place::Feature { .. } => true,
            Place::PasswordPolicy { field } => field == "complexity",
            _ => false,
        }
    }

    /// A pending feature state: Windows finishes it at the next restart.
    pub fn pending(current: &Value) -> bool {
        current.as_str().is_some_and(|c| c.ends_with("_pending"))
    }
}

/// What the device can do about power (16.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PowerCaps {
    pub battery: bool,
    pub lid: bool,
    pub hibernate: bool,
}

/// A local account found by RID (16.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub disabled: bool,
}

/// A user profile on the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub sid: String,
    /// `DOMAIN\name`, or the profile folder's name when the account cannot be looked up.
    pub account: String,
}

/// Why Wi-Fi cannot be used on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WlanError {
    /// The WLAN AutoConfig service is not running.
    ServiceNotRunning,
    /// Windows has no WLAN support installed (a server without the Wireless LAN Service feature).
    NotInstalled,
    Other(String),
}

/// The device's domain membership (16.19).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainInfo {
    /// The Active Directory domain's DNS name (lowercase), when joined to one.
    pub dns: Option<String>,
    /// Its NetBIOS name (lowercase).
    pub netbios: Option<String>,
    /// Joined to Entra ID (a device join, not a work account registration).
    pub entra: bool,
}

/// A failed network management call: Windows' error code and text (16.19, 16.20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError {
    pub code: u32,
    pub message: String,
}

impl NetError {
    /// The domain refused the join account's sign-in (16.19).
    pub fn credentials_refused(&self) -> bool {
        matches!(self.code, 1326 | 1909 | 1330 | 1331 | 1327)
    }
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

/// A local user account (16.21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUser {
    pub sid: String,
    pub name: String,
    pub enabled: bool,
    /// Seconds since its password was set (`usri1_password_age`).
    pub password_age: i64,
    /// Linked to a Microsoft account.
    pub microsoft: bool,
}

/// Something the stage 3 engine adds and may remove again that is not a registry value (16.22 to 16.28, 16.30).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Object {
    /// A certificate in a machine store, by its SHA-1 thumbprint.
    Cert { store: kajigger_common::configs::CertStore, thumbprint: String },
    /// A member (SID) of a local group (SID).
    Member { group: String, member: String },
    /// A per-machine printer connection.
    SharedPrinter { path: String },
    /// A TCP/IP printer and its port.
    TcpPrinter { name: String, port: String },
    /// A rule in the agent's firewall rule group, by its unique name.
    FirewallRule { name: String },
    /// A Windows firewall rule (of the Remote Desktop group) whose enabled state the agent set.
    FirewallState { name: String },
    /// An all-users VPN connection.
    Vpn { name: String },
    /// A network profile of Windows Firewall whose settings the agent keeps (16.37).
    FirewallProfile { profile: NetworkProfile },
}

/// A network profile of Windows Firewall (16.37): what the local store holds and what is in effect, with Group Policy
/// (the active store). Each is an object with `enabled` and `log_dropped` (`True`, `False`, `NotConfigured`) and
/// `inbound` (`Allow`, `Block`, `NotConfigured`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallProfile {
    pub profile: NetworkProfile,
    pub local: Value,
    pub active: Value,
}

/// The machine the engine works on.
pub trait System {
    /// A value, or `None` when it (or its key) does not exist.
    fn reg_get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>>;
    /// Writes a value, creating the key when needed.
    fn reg_set(&self, hive: &Hive, path: &str, name: &str, data: &RegData) -> io::Result<()>;
    /// Deletes a value; one that does not exist is fine.
    fn reg_delete(&self, hive: &Hive, path: &str, name: &str) -> io::Result<()>;
    /// Every value of a key, or `None` when the key does not exist.
    fn reg_list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>>;
    /// Makes a key hold exactly these values (creating it when needed).
    fn reg_replace_values(&self, hive: &Hive, path: &str, values: &[(String, RegData)]) -> io::Result<()>;
    /// Deletes a key when it has no values and no subkeys; anything else is left.
    fn reg_delete_key_if_empty(&self, hive: &Hive, path: &str) -> io::Result<()>;

    /// The user profiles whose settings configurations may change: local, domain, and Entra accounts, never the JIT
    /// admin module's temporary accounts.
    fn profiles(&self) -> io::Result<Vec<Profile>>;
    /// Whether the user's hive is loaded at `HKU\<sid>`.
    fn hive_loaded(&self, sid: &str) -> bool;
    /// Whether the account is a member of the local Administrators group.
    fn is_admin(&self, sid: &str) -> bool;
    /// Loads the default profile's hive at `HKU\` [`DEFAULT_MOUNT`].
    fn mount_default_hive(&self) -> io::Result<()>;
    /// Unloads it again.
    fn unmount_default_hive(&self) -> io::Result<()>;

    /// The subkeys of a key, or `None` when it does not exist.
    fn reg_subkeys(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<String>>>;

    /// The Windows build number (Windows 11 is 22000 and later).
    fn windows_build(&self) -> u32;
    /// Joined to a domain or to Entra ID.
    fn joined(&self) -> bool;
    /// Joined to an Active Directory domain.
    fn ad_joined(&self) -> bool;
    /// A domain controller.
    fn domain_controller(&self) -> bool;
    /// `EditionID` (`Professional`, `Enterprise`, `Core`, `ServerStandard`, ...).
    fn edition(&self) -> String;
    /// Which start of Windows this is: the boot counter Windows keeps in `BootId` (16.5), which rises at every
    /// start and is unaffected by clock changes; 0 when it cannot be read.
    fn boot_id(&self) -> i64;

    /// A place's current value, or `None` when the device does not have it (an unknown feature, a missing service,
    /// a power plan that does not exist). An error for one that cannot be managed says why.
    fn place_read(&self, place: &Place) -> io::Result<Option<Value>>;
    /// Writes a place. `Ok(true)` when Windows finishes the change at the next restart.
    fn place_write(&self, place: &Place, value: &Value) -> io::Result<bool>;
    /// Starts (`true`) or stops a service, waiting up to 60 seconds; a stop is refused while services that depend
    /// on it run.
    fn service_control(&self, name: &str, start: bool) -> io::Result<()>;

    /// Applies new time server settings: starts W32Time, then `w32tm /config /update` and `/resync /nowait`.
    fn time_resync(&self) -> io::Result<()>;
    /// The clock's offset from an NTP server in seconds (positive: the device is behind), by one SNTP request.
    fn sntp_offset(&self, server: &str) -> io::Result<f64>;

    fn power_caps(&self) -> PowerCaps;
    /// Whether a power scheme with this GUID exists.
    fn power_scheme_exists(&self, guid: &str) -> bool;

    /// The local account with this RID (500 Administrator, 501 Guest).
    fn account(&self, rid: u32) -> io::Result<Option<Account>>;
    /// Whether a local account or group has this name.
    fn name_taken(&self, name: &str) -> io::Result<bool>;
    /// Members of the local Administrators group besides the built-in Administrator that may sign in (enabled local
    /// accounts, any domain account or group); JIT accounts do not count.
    fn other_admins(&self) -> io::Result<usize>;
    /// Enabled local accounts connected to a Microsoft account.
    fn microsoft_accounts(&self) -> io::Result<Vec<String>>;
    /// Signed-in users: each user's first active session and SID.
    fn signed_in(&self) -> Vec<(u32, String)>;

    /// The wireless interfaces, as GUID text.
    fn wlan_interfaces(&self) -> Result<Vec<String>, WlanError>;
    /// A profile's XML with its key in plain text, or `None` when the interface has no such profile.
    fn wlan_get(&self, interface: &str, profile: &str) -> io::Result<Option<String>>;
    /// Sets an all-users profile (replacing one of the same name). The XML holds the key: never log it.
    fn wlan_set(&self, interface: &str, xml: &str) -> io::Result<()>;
    /// Deletes a profile; one that does not exist is fine.
    fn wlan_delete(&self, interface: &str, profile: &str) -> io::Result<()>;

    // ---------------------------------------------------------------------------------------- stage 3 (16.18)
    // Defaults say "not here", so a machine without stage 3 support (and the tests' fakes) need not implement them.

    /// The device's domain membership.
    fn domain_info(&self) -> DomainInfo {
        DomainInfo::default()
    }
    /// A domain controller of `domain` found through DNS (`DsGetDcNameW`), or `None` when none was found.
    fn find_dc(&self, _domain: &str, _rediscover: bool) -> io::Result<Option<String>> {
        Err(unsupported())
    }
    /// The DNS servers the device uses, for details.
    fn dns_servers(&self) -> Vec<String> {
        Vec::new()
    }
    /// Whether the domain has a computer account `<name>$`, asked as the join account.
    fn computer_account_exists(&self, _dc: &str, _user: &str, _password: &SecretText, _name: &str) -> Result<bool, NetError> {
        Err(net_unsupported())
    }
    /// `NetJoinDomain` against `dc`; `new_name` adds `NETSETUP_JOIN_WITH_NEW_NAME`.
    fn join_domain(
        &self,
        _domain: &str,
        _dc: &str,
        _ou: Option<&str>,
        _user: &str,
        _password: &SecretText,
        _new_name: bool,
    ) -> Result<(), NetError> {
        Err(net_unsupported())
    }
    /// `NetRenameMachineInDomain`.
    fn rename_in_domain(&self, _name: &str, _user: &str, _password: &SecretText) -> Result<(), NetError> {
        Err(net_unsupported())
    }
    /// The active and the pending computer name (`PhysicalDnsHostname`), uppercase.
    fn computer_names(&self) -> io::Result<(String, String)> {
        Err(unsupported())
    }
    /// `SetComputerNameExW(ComputerNamePhysicalDnsHostname)`.
    fn set_computer_name(&self, _name: &str) -> io::Result<()> {
        Err(unsupported())
    }
    /// The BIOS serial number and the SMBIOS asset tag.
    fn name_inputs(&self) -> io::Result<(String, String)> {
        Err(unsupported())
    }

    /// A local user by name.
    fn local_user(&self, _name: &str) -> io::Result<Option<LocalUser>> {
        Err(unsupported())
    }
    /// Creates a local account with this password (`NetUserAdd` level 1) and returns its SID. Adding it to
    /// Administrators is a separate step (`group_add`), so the account counts as created as soon as it exists.
    fn create_user(&self, _name: &str, _password: &SecretText) -> io::Result<String> {
        Err(unsupported())
    }
    /// Sets a local account's password (`NetUserSetInfo` level 1003).
    fn set_password(&self, _name: &str, _password: &SecretText) -> io::Result<()> {
        Err(unsupported())
    }
    /// Enables a local account.
    fn enable_user(&self, _name: &str) -> io::Result<()> {
        Err(unsupported())
    }

    /// The SID of an account or group by name (`LookupAccountNameW`); `None` when it does not exist.
    fn resolve(&self, _name: &str) -> io::Result<Option<String>> {
        Err(unsupported())
    }
    /// `DOMAIN\name` of a SID, when it can be looked up.
    fn account_of(&self, _sid: &str) -> Option<String> {
        None
    }
    /// A local group's name by SID, or `None` when the device has no such group.
    fn local_group(&self, _sid: &str) -> io::Result<Option<String>> {
        Err(unsupported())
    }
    /// A local group's members, as SIDs.
    fn group_members(&self, _group_sid: &str) -> io::Result<Vec<String>> {
        Err(unsupported())
    }
    fn group_add(&self, _group_sid: &str, _member_sid: &str) -> io::Result<()> {
        Err(unsupported())
    }
    fn group_remove(&self, _group_sid: &str, _member_sid: &str) -> io::Result<()> {
        Err(unsupported())
    }
    /// Whether a SID is an enabled local account (`Some(false)` disabled, `None` not a local account).
    fn local_enabled(&self, _sid: &str) -> Option<bool> {
        None
    }

    /// Whether a machine store holds a certificate with this SHA-1 thumbprint (lowercase hex).
    fn cert_has(&self, _store: kajigger_common::configs::CertStore, _thumbprint: &str) -> io::Result<bool> {
        Err(unsupported())
    }
    /// Adds a certificate (`CERT_STORE_ADD_NEW`). `Ok(false)` when it was there already.
    fn cert_add(&self, _store: kajigger_common::configs::CertStore, _der: &[u8], _name: Option<&str>) -> io::Result<bool> {
        Err(unsupported())
    }
    /// Deletes a certificate by thumbprint; one that is gone is fine.
    fn cert_delete(&self, _store: kajigger_common::configs::CertStore, _thumbprint: &str) -> io::Result<()> {
        Err(unsupported())
    }

    /// Whether the Windows Firewall service runs.
    fn firewall_running(&self) -> bool {
        false
    }
    /// The rules of a rule group: unique name and fields as [`fw_fields`] builds them.
    fn firewall_rules(&self, _group: &str) -> io::Result<Vec<Value>> {
        Err(unsupported())
    }
    /// Creates or replaces these rules (each as [`fw_fields`] builds them, with `name` and `display`) and deletes the
    /// named ones, all in the agent's rule group. Per rule, an error.
    fn firewall_apply(&self, _set: &[Value], _remove: &[String]) -> io::Result<Vec<(String, String)>> {
        Err(unsupported())
    }
    /// Enables or disables rules by unique name. One that does not exist or cannot be changed does not stop the others.
    fn firewall_switch(&self, _rules: &[(String, bool)]) -> io::Result<Switched> {
        Err(unsupported())
    }
    /// The same, where each rule must exist and change.
    fn firewall_enable(&self, rules: &[(String, bool)]) -> io::Result<()> {
        let done = self.firewall_switch(rules)?;
        if let Some((_, e)) = done.errors.first() {
            return Err(io::Error::other(e.clone()));
        }
        match done.missing.first() {
            Some(name) => Err(io::Error::new(io::ErrorKind::NotFound, format!("there is no firewall rule {name}"))),
            None => Ok(()),
        }
    }
    /// The firewall's network profiles (16.37).
    fn firewall_profiles(&self) -> io::Result<Vec<FirewallProfile>> {
        Err(unsupported())
    }
    /// Sets these fields of these profiles in the local store. Per profile, an error.
    fn firewall_profiles_set(&self, _set: &[(NetworkProfile, Value)]) -> io::Result<Vec<(NetworkProfile, String)>> {
        Err(unsupported())
    }
    /// Other firewalls Security Center lists as on (workstations only).
    fn other_firewalls(&self) -> Vec<String> {
        Vec::new()
    }

    /// An all-users VPN connection as [`vpn_fields`] builds it, plus `connected`; `None` when there is none.
    fn vpn_read(&self, _name: &str) -> io::Result<Option<Value>> {
        Err(unsupported())
    }
    /// Creates (`replace`: removes the existing one first) or changes an all-users VPN connection. The PSK, when
    /// given, reaches the script only in an environment variable.
    fn vpn_write(&self, _spec: &Value, _psk: Option<&SecretText>, _create: bool) -> io::Result<()> {
        Err(unsupported())
    }
    fn vpn_remove(&self, _name: &str) -> io::Result<()> {
        Err(unsupported())
    }
    /// Whether the machine's personal store has a certificate for client authentication (16.28).
    fn machine_client_cert(&self) -> bool {
        false
    }

    /// Whether the Print Spooler runs.
    fn spooler_running(&self) -> bool {
        false
    }
    /// The per-machine printer connections.
    fn shared_printers(&self) -> io::Result<Vec<String>> {
        Err(unsupported())
    }
    /// Adds a per-machine connection, installing its driver as SYSTEM first; `Ok(Some(warning))` when the driver
    /// could not be installed in advance.
    fn shared_printer_add(&self, _path: &str) -> io::Result<Option<String>> {
        Err(unsupported())
    }
    fn shared_printer_remove(&self, _path: &str) -> io::Result<()> {
        Err(unsupported())
    }
    /// A local printer as [`printer_fields`] builds it; `None` when there is none.
    fn tcp_printer_read(&self, _name: &str) -> io::Result<Option<Value>> {
        Err(unsupported())
    }
    /// Adds or corrects a TCP/IP printer and its port. `ErrorKind::Unsupported` when this Windows cannot add IPP
    /// printers by address.
    fn tcp_printer_write(&self, _spec: &Value) -> io::Result<()> {
        Err(unsupported())
    }
    /// Removes a printer, then its port when nothing else uses it.
    fn tcp_printer_remove(&self, _name: &str, _port: &str) -> io::Result<()> {
        Err(unsupported())
    }

    /// Whether OneDrive is installed for the machine or in any user profile (16.29).
    fn onedrive_installed(&self) -> bool {
        false
    }
    /// Sessions with a signed-in user, active or disconnected (16.18).
    fn user_sessions(&self) -> usize {
        0
    }
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "not supported on this system")
}

fn net_unsupported() -> NetError {
    NetError {
        code: 50,
        message: "not supported on this system".into(),
    }
}

/// The fields of a firewall rule the agent sets and compares (16.27), as the Windows side reads them back.
pub fn fw_fields(r: &kajigger_common::configs::FirewallRule) -> Value {
    let ports = |l: &[String]| -> Value {
        let mut v: Vec<String> = l.to_vec();
        v.sort();
        serde_json::json!(v)
    };
    let mut addresses: Vec<String> = r
        .remote_addresses
        .iter()
        .map(|a| {
            kajigger_common::configs::ADDRESS_KEYWORDS
                .iter()
                .find(|(k, _)| k == a)
                .map(|(_, w)| w.to_string())
                .unwrap_or_else(|| a.clone())
        })
        .collect();
    addresses.sort();
    let mut profiles = r.profiles.clone();
    profiles.sort();
    serde_json::json!({
        "direction": if r.direction == "in" { "Inbound" } else { "Outbound" },
        "action": if r.action == "allow" { "Allow" } else { "Block" },
        "protocol": match r.protocol.as_str() { "tcp" => "TCP", "udp" => "UDP", "icmpv4" => "ICMPv4", "icmpv6" => "ICMPv6", "any" => "Any", n => n },
        "local_ports": ports(&r.local_ports),
        "remote_ports": ports(&r.remote_ports),
        "remote_addresses": addresses,
        "program": r.program.clone().unwrap_or_default(),
        "profiles": profiles.join(","),
        "enabled": r.enabled,
    })
}

/// What [`System::firewall_switch`] could not do.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Switched {
    /// Names without a rule.
    pub missing: Vec<String>,
    /// (name, error).
    pub errors: Vec<(String, String)>,
}

impl Switched {
    pub fn failed(&self, name: &str) -> bool {
        self.errors.iter().any(|(n, _)| n == name)
    }
}

/// The fields of a VPN connection the agent sets and compares (16.28).
pub fn vpn_fields(v: &kajigger_common::configs::VpnSettings) -> Value {
    let mut routes = v.routes.clone();
    routes.sort();
    serde_json::json!({
        "name": v.name,
        "server": v.server,
        "tunnel": v.tunnel,
        "authentication": v.authentication,
        "split_tunneling": v.split_tunneling,
        "routes": routes,
        "dns_suffix": v.dns_suffix.clone().unwrap_or_default(),
        "remember_credentials": v.remember_credentials,
    })
}

/// The fields of a TCP/IP printer the agent sets and compares (16.24). An IPP printer's address lives in its URL,
/// which Windows does not report back: only its name, driver, location, and comment are compared.
pub fn printer_fields(p: &kajigger_common::configs::TcpPrinter) -> Value {
    use kajigger_common::configs::PrinterProtocol;
    let mut v = serde_json::json!({
        "name": p.name,
        "driver": p.driver.windows_name(),
        "location": p.location,
        "comment": p.comment,
    });
    match p.protocol {
        PrinterProtocol::Ipp => {
            v["protocol"] = serde_json::json!("ipp");
            v["ipp_url"] = serde_json::json!(p.ipp_url());
        }
        proto => {
            v["protocol"] = serde_json::json!(if proto == PrinterProtocol::Lpr { "lpr" } else { "raw" });
            v["port"] = serde_json::json!(p.port_name());
            v["address"] = serde_json::json!(p.address);
            v["port_number"] = serde_json::json!(p.port);
            v["queue"] = serde_json::json!(p.queue.clone().unwrap_or_default());
        }
    }
    v
}

/// Whether what Windows reports holds every field the agent wants (text compared case-insensitively, lists as
/// sets). A field Windows does not report at all is not compared (the scripts report every field they can read).
pub fn fields_hold(current: &Value, want: &Value) -> bool {
    let Value::Object(w) = want else { return current == want };
    w.iter().all(|(k, v)| {
        let Some(c) = current.get(k) else { return true };
        match (c, v) {
            (Value::String(a), Value::String(b)) => a.eq_ignore_ascii_case(b),
            (Value::Array(a), Value::Array(b)) => {
                let norm = |l: &Vec<Value>| -> Vec<String> {
                    let mut x: Vec<String> =
                        l.iter().map(|i| i.as_str().map(str::to_ascii_lowercase).unwrap_or_else(|| i.to_string())).collect();
                    x.sort();
                    x
                };
                norm(a) == norm(b)
            }
            (Value::Null, Value::String(b)) => b.is_empty(),
            (Value::Null, Value::Array(b)) => b.is_empty(),
            _ => c == v,
        }
    })
}

/// The user keys taskbar values live in (16.4), under `HKU\<sid>`.
pub const USER_KEYS: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
    r"Software\Microsoft\Windows\CurrentVersion\Search",
];

/// The places of a classes hive configurations may write (16.13): the classic menu key, and the
/// `System.IsPinnedToNameSpaceTree` value of a CLSID.
pub fn classes_allowed(path: &str, name: Option<&str>) -> bool {
    let menu = format!(r"CLSID\{CLASSIC_MENU_CLSID}");
    let menu_server = format!(r"{menu}\InprocServer32");
    if path.eq_ignore_ascii_case(&menu_server) {
        return name.is_none_or(str::is_empty);
    }
    if path.eq_ignore_ascii_case(&menu) {
        return name.is_none();
    }
    let Some(clsid) = path.strip_prefix(r"CLSID\") else { return false };
    let guid = clsid.len() == 38
        && clsid.starts_with('{')
        && clsid.ends_with('}')
        && clsid[1..37].bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    guid && name.is_some_and(|n| n.eq_ignore_ascii_case("System.IsPinnedToNameSpaceTree"))
}

/// Whether configurations may write a place: `name` a value, `None` a key as a whole. In `HKLM` and user hives, a
/// typed place (16.5) or a value the `registry` type may write (16.7), and as a whole only a key a type owns
/// entirely; in a classes hive only [`classes_allowed`]; in no other hive.
pub fn allowed(hive: &Hive, path: &str, name: Option<&str>) -> bool {
    if path.is_empty() || path.starts_with('\\') || path.ends_with('\\') || path.contains("\\\\") {
        return false;
    }
    if path.split('\\').any(|s| s == "." || s == "..") {
        return false;
    }
    match hive {
        Hive::Machine => match name {
            Some(_) => machine_typed_written(path, name).is_some() || registry_refused(path, name, false).is_none(),
            None => machine_typed_key(path).is_some(),
        },
        Hive::User(h) => {
            if let Some(sid) = h.strip_suffix(CLASSES_SUFFIX) {
                return is_user_sid(sid) && classes_allowed(path, name);
            }
            (h == DEFAULT_MOUNT || is_user_sid(h))
                && match name {
                    Some(_) => user_typed(path, name).is_some() || registry_refused(path, name, true).is_none(),
                    None => user_typed_key(path).is_some(),
                }
        }
    }
}

/// A user SID configurations work with: local or domain (`S-1-5-21-`) or Entra (`S-1-12-1-`), nothing else.
pub fn is_user_sid(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
        && sid.len() <= 184
        && sid[2..].split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// A JIT admin module temporary account (`itkjjit_` and 8 lowercase hex characters), by account or profile folder
/// name. Errs toward leaving accounts out: any name starting with the prefix counts.
pub fn is_jit_account(name: &str) -> bool {
    let user = name.rsplit('\\').next().unwrap_or(name);
    user.to_ascii_lowercase()
        .starts_with(kajigger_jit_common::consts::TEMP_ACCOUNT_PREFIX)
}

/// Wraps a [`System`] and refuses every registry write outside [`allowed`].
pub struct Checked<'a>(pub &'a dyn System);

fn refuse(hive: &Hive, path: &str, name: Option<&str>) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refused: configurations do not write {hive:?}\\{path}\\{}", name.unwrap_or("")),
    )
}

impl Checked<'_> {
    pub fn get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>> {
        self.0.reg_get(hive, path, name)
    }
    pub fn list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>> {
        self.0.reg_list(hive, path)
    }
    pub fn subkeys(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<String>>> {
        self.0.reg_subkeys(hive, path)
    }
    pub fn set(&self, hive: &Hive, path: &str, name: &str, data: &RegData) -> io::Result<()> {
        if !allowed(hive, path, Some(name)) {
            return Err(refuse(hive, path, Some(name)));
        }
        self.0.reg_set(hive, path, name, data)
    }
    pub fn delete(&self, hive: &Hive, path: &str, name: &str) -> io::Result<()> {
        if !allowed(hive, path, Some(name)) {
            return Err(refuse(hive, path, Some(name)));
        }
        self.0.reg_delete(hive, path, name)
    }
    pub fn replace_values(&self, hive: &Hive, path: &str, values: &[(String, RegData)]) -> io::Result<()> {
        if !allowed(hive, path, None) {
            return Err(refuse(hive, path, None));
        }
        self.0.reg_replace_values(hive, path, values)
    }
    pub fn delete_key_if_empty(&self, hive: &Hive, path: &str) -> io::Result<()> {
        if !allowed(hive, path, None) {
            return Err(refuse(hive, path, None));
        }
        self.0.reg_delete_key_if_empty(hive, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_places_configurations_may_write_are_written() {
        let m = Hive::Machine;
        let ok = |h: &Hive, p: &str, n: &str| allowed(h, p, Some(n));
        assert!(ok(&m, r"SOFTWARE\Policies\Google\Chrome", "HomepageLocation"));
        assert!(allowed(&m, r"software\policies\google\chrome\Recommended\ExtensionInstallForcelist", None));
        assert!(ok(&m, r"SOFTWARE\Acme\Client", "Server"));
        assert!(ok(&m, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"), "a typed place");
        assert!(!allowed(&m, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", None), "only values");
        assert!(!allowed(&m, r"SOFTWARE\Acme", None), "registry parts write values, never whole keys");
        assert!(allowed(&m, r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{x}", None));
        assert!(!ok(&m, r"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages"));
        assert!(!ok(&m, r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent", "Start"));
        assert!(!ok(&m, r"SOFTWARE\Policies\Google\Chrome\..\..\Microsoft", "x"));
        assert!(!ok(&m, r"SYSTEM\ControlSet001\Services\x", "Start"));
        assert!(!ok(&m, r"SAM\SAM", "x"));
        let u = Hive::User("S-1-5-21-1-2-3-1001".into());
        assert!(ok(&u, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl"));
        assert!(ok(&u, r"Software\Acme", "x"));
        assert!(!ok(&u, r"Software\Classes\CLSID\x", "y"));
        assert!(!ok(&u, r"Software\Microsoft\Windows\CurrentVersion\Run", "ITKJEndpointAgentTray"));
        assert!(ok(&Hive::User(DEFAULT_MOUNT.into()), r"Software\Microsoft\Windows\CurrentVersion\Search", "x"));
        assert!(!ok(&Hive::User("S-1-5-18".into()), r"Software\Acme", "x"));
        assert!(!ok(&Hive::User(".DEFAULT".into()), r"Software\Acme", "x"));
        let c = Hive::User("S-1-5-21-1-2-3-1001_Classes".into());
        let menu = format!(r"CLSID\{CLASSIC_MENU_CLSID}\InprocServer32");
        assert!(ok(&c, &menu, ""));
        assert!(allowed(&c, &menu, None));
        assert!(!ok(&c, &menu, "ThreadingModel"));
        assert!(ok(&c, r"CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}", "System.IsPinnedToNameSpaceTree"));
        assert!(!ok(&c, r"CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}\InprocServer32", ""));
        assert!(!ok(&c, r"CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}", ""));
        assert!(!ok(&c, r"exefile\shell\open\command", ""));
        assert!(!ok(&Hive::User("S-1-5-18_Classes".into()), &menu, ""));
    }

    #[test]
    fn user_sids_and_jit_accounts() {
        assert!(is_user_sid("S-1-5-21-1-2-3-1001"));
        assert!(is_user_sid("S-1-12-1-1-2-3-4"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(!is_user_sid("S-1-5-21-1-2-3-1001_Classes"));
        assert!(!is_user_sid("S-1-5-21-1-2-x"));
        assert!(is_jit_account(r"PC01\itkjjit_0a1b2c3d"));
        assert!(is_jit_account("ITKJJIT_0A1B2C3D"));
        assert!(!is_jit_account(r"PC01\pat"));
    }
}
