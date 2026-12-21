//! What the configurations engine needs from Windows, behind one trait so tests use a fake machine.
//!
//! [`Checked`] wraps every registry call and refuses a place configurations may not write (the typed places of 16.5,
//! anything else only as the `registry` type's rules allow, 16.7, and only the Explorer allowlist in a classes hive,
//! 16.13), whatever the engine asks for: a mistake in the engine can never reach another part of the registry.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use kajigger_common::configs::{
    machine_typed_key, machine_typed_written, registry_refused, user_typed, user_typed_key, CLASSIC_MENU_CLSID,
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

/// A place that is not a registry value (16.6, 16.9, 16.12, 16.16, 16.17). Each is read and written as a JSON value:
/// the time zone ID and power plan GUID as text, power values and password policy fields as numbers (as the
/// settings give them: seconds, days, minutes, counts, complexity 0 or 1), the hibernate and account switches as
/// `true`/`false`, a feature's state as `enabled`, `disabled`, `enable_pending`, or `disable_pending`, and a
/// service as `{ "startup": "...", "running": bool }` (written as `{ "startup": "..." }`).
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
