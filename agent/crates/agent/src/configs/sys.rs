//! What the configurations engine needs from Windows, behind one trait so tests use a fake machine.
//!
//! [`Checked`] wraps every registry call and refuses a path outside the keys configurations may write (16.3 and
//! 16.4), whatever the engine asks for: a mistake in the engine can never reach another part of the registry.

use std::io;

use serde::{Deserialize, Serialize};

use kajigger_common::configs::Browser;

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

    /// The Windows build number (Windows 11 is 22000 and later).
    fn windows_build(&self) -> u32;
    /// Joined to a domain or to Entra ID.
    fn joined(&self) -> bool;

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

/// Whether configurations may write `path` in `hive`: under one of the browser policy keys in `HKLM` (16.3), or
/// exactly one of [`USER_KEYS`] in a user's hive (16.4).
pub fn allowed(hive: &Hive, path: &str) -> bool {
    if path.contains("..") || path.starts_with('\\') || path.ends_with('\\') || path.contains("\\\\") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    match hive {
        Hive::Machine => [Browser::Chrome, Browser::Edge].iter().any(|b| {
            let base = b.policy_key().to_ascii_lowercase();
            lower == base || lower.strip_prefix(&base).is_some_and(|rest| rest.starts_with('\\'))
        }),
        Hive::User(name) => {
            (name == DEFAULT_MOUNT || is_user_sid(name)) && USER_KEYS.iter().any(|k| k.eq_ignore_ascii_case(path))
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

fn refuse(hive: &Hive, path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refused: configurations do not write {hive:?}\\{path}"),
    )
}

impl Checked<'_> {
    pub fn get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>> {
        self.0.reg_get(hive, path, name)
    }
    pub fn list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>> {
        self.0.reg_list(hive, path)
    }
    pub fn set(&self, hive: &Hive, path: &str, name: &str, data: &RegData) -> io::Result<()> {
        if !allowed(hive, path) {
            return Err(refuse(hive, path));
        }
        self.0.reg_set(hive, path, name, data)
    }
    pub fn delete(&self, hive: &Hive, path: &str, name: &str) -> io::Result<()> {
        if !allowed(hive, path) {
            return Err(refuse(hive, path));
        }
        self.0.reg_delete(hive, path, name)
    }
    pub fn replace_values(&self, hive: &Hive, path: &str, values: &[(String, RegData)]) -> io::Result<()> {
        if !allowed(hive, path) {
            return Err(refuse(hive, path));
        }
        self.0.reg_replace_values(hive, path, values)
    }
    pub fn delete_key_if_empty(&self, hive: &Hive, path: &str) -> io::Result<()> {
        if !allowed(hive, path) {
            return Err(refuse(hive, path));
        }
        self.0.reg_delete_key_if_empty(hive, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_configuration_keys_may_be_written() {
        let m = Hive::Machine;
        assert!(allowed(&m, r"SOFTWARE\Policies\Google\Chrome"));
        assert!(allowed(&m, r"software\policies\google\chrome\Recommended\ExtensionInstallForcelist"));
        assert!(allowed(&m, r"SOFTWARE\Policies\Microsoft\Edge\Recommended"));
        assert!(!allowed(&m, r"SOFTWARE\Policies\Google\ChromeX"));
        assert!(!allowed(&m, r"SOFTWARE\Policies\Google"));
        assert!(!allowed(&m, r"SOFTWARE\Policies\Google\Chrome\..\..\Microsoft"));
        assert!(!allowed(&m, r"SYSTEM\CurrentControlSet"));
        assert!(!allowed(&m, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"));
        let u = Hive::User("S-1-5-21-1-2-3-1001".into());
        assert!(allowed(&u, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"));
        assert!(allowed(&u, r"Software\Microsoft\Windows\CurrentVersion\Search"));
        assert!(!allowed(&u, r"Software\Microsoft\Windows\CurrentVersion\Run"));
        assert!(!allowed(&u, r"SOFTWARE\Policies\Google\Chrome"));
        assert!(allowed(&Hive::User(DEFAULT_MOUNT.into()), r"Software\Microsoft\Windows\CurrentVersion\Search"));
        assert!(!allowed(&Hive::User("S-1-5-18".into()), r"Software\Microsoft\Windows\CurrentVersion\Search"));
        assert!(!allowed(&Hive::User(".DEFAULT".into()), r"Software\Microsoft\Windows\CurrentVersion\Search"));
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
