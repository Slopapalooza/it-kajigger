//! The stage 2 types (protocol sections 16.5 to 16.17): their settings, the rules each must meet, their conflict
//! keys, and the places in the registry each owns ("typed places"), which a `registry` part may never write.
//!
//! Every optional field that is absent (or `null`) means "leave this alone". Unknown fields are refused, so a newer
//! server's field is never silently ignored.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::{flag, short, text};

// ----------------------------------------------------------------------------------------------------------- shared

/// `once` or `enforce` for a user-scope value (16.4, 16.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Once,
    Enforce,
}

pub(super) fn mode(entry: &Map<String, Value>, what: &str) -> Result<Mode, String> {
    match text(entry, "mode")?.as_deref() {
        None | Some("once") => Ok(Mode::Once),
        Some("enforce") => Ok(Mode::Enforce),
        Some(other) => Err(format!("{what}.mode \"{}\" is not known", short(other))),
    }
}

/// Refuses fields other than `known`.
pub(super) fn only(s: &Map<String, Value>, known: &[&str], what: &str) -> Result<(), String> {
    for k in s.keys() {
        if !known.contains(&k.as_str()) {
            return Err(format!("{what}field \"{}\" is not known", short(k)));
        }
    }
    Ok(())
}

pub(super) fn present<'a>(s: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    s.get(key).filter(|v| !v.is_null())
}

pub(super) fn opt_text(s: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match present(s, key) {
        None => Ok(None),
        Some(_) => text(s, key),
    }
}

pub(super) fn opt_flag(s: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match present(s, key) {
        None => Ok(None),
        Some(_) => flag(s, key),
    }
}

pub(super) fn number(s: &Map<String, Value>, key: &str, min: u64, max: u64) -> Result<Option<u64>, String> {
    match present(s, key) {
        None => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
            _ => Err(format!("{key} must be a whole number from {min} to {max}")),
        },
    }
}

pub(super) fn object<'a>(s: &'a Map<String, Value>, key: &str) -> Result<Option<&'a Map<String, Value>>, String> {
    match present(s, key) {
        None => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(format!("{key} must be an object")),
    }
}

pub(super) fn choice<T: Copy>(s: &Map<String, Value>, key: &str, choices: &[(&str, T)]) -> Result<Option<T>, String> {
    match opt_text(s, key)? {
        None => Ok(None),
        Some(t) => choices
            .iter()
            .find(|(n, _)| *n == t)
            .map(|(_, v)| Some(*v))
            .ok_or_else(|| {
                let names: Vec<String> = choices.iter().map(|(n, _)| format!("\"{n}\"")).collect();
                format!("{key} must be one of {}", names.join(", "))
            }),
    }
}

pub(super) fn no_control(t: &str) -> bool {
    !t.chars().any(|c| c.is_control())
}

/// `skip` for domain-joined devices (16.6, 16.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDomain {
    Skip,
    Force,
}

fn on_domain(s: &Map<String, Value>) -> Result<OnDomain, String> {
    Ok(choice(s, "on_domain", &[("skip", OnDomain::Skip), ("force", OnDomain::Force)])?.unwrap_or(OnDomain::Skip))
}

// ------------------------------------------------------------------------------------------------------ typed places

/// `HKLM` and user-hive places that belong to a type (16.5): `(path, Some(value))` is one value, `(path, None)` the
/// key and everything below it. Paths are compared case-insensitively.
pub const MACHINE_TYPED: &[(&str, Option<&str>, &str)] = &[
    // browser (16.3)
    (r"SOFTWARE\Policies\Google\Chrome", None, "browser"),
    (r"SOFTWARE\Policies\Microsoft\Edge", None, "browser"),
    (r"SOFTWARE\Policies\BraveSoftware\Brave", None, "browser"),
    // firefox (16.36)
    (super::FIREFOX_POLICY_KEY, None, "firefox"),
    // time (16.6)
    (r"SYSTEM\CurrentControlSet\Services\tzautoupdate", Some("Start"), "time"),
    (r"SYSTEM\CurrentControlSet\Services\W32Time", Some("Start"), "time"),
    (
        r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
        Some("NtpServer"),
        "time",
    ),
    (
        r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
        Some("Type"),
        "time",
    ),
    (
        r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient",
        Some("SpecialPollInterval"),
        "time",
    ),
    // screen_lock (16.10)
    (POLICIES_SYSTEM, Some("InactivityTimeoutSecs"), "screen_lock"),
    (POLICIES_SYSTEM, Some("LegalNoticeCaption"), "screen_lock"),
    (POLICIES_SYSTEM, Some("LegalNoticeText"), "screen_lock"),
    (POLICIES_SYSTEM, Some("DontDisplayLastUserName"), "screen_lock"),
    (POLICIES_SYSTEM, Some("DisableCAD"), "screen_lock"),
    // wallpaper (16.11)
    (PERSONALIZATION_CSP, Some("LockScreenImagePath"), "wallpaper"),
    (PERSONALIZATION_CSP, Some("LockScreenImageUrl"), "wallpaper"),
    (PERSONALIZATION_CSP, Some("LockScreenImageStatus"), "wallpaper"),
    // hardening (16.14)
    (LANMAN_WORKSTATION, Some("RequireSecuritySignature"), "hardening"),
    (LANMAN_WORKSTATION, Some("EnableSecuritySignature"), "hardening"),
    (LANMAN_SERVER, Some("RequireSecuritySignature"), "hardening"),
    (LANMAN_SERVER, Some("EnableSecuritySignature"), "hardening"),
    (
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        Some("EnableMulticast"),
        "hardening",
    ),
    (NETBT_INTERFACES, None, "hardening"),
    (
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        Some("UseLogonCredential"),
        "hardening",
    ),
    (r"SYSTEM\CurrentControlSet\Control\Lsa", Some("RunAsPPL"), "hardening"),
    (POLICIES_EXPLORER, Some("NoDriveTypeAutoRun"), "hardening"),
    (POLICIES_EXPLORER, Some("NoAutorun"), "hardening"),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
        Some("NoAutoplayfornonVolume"),
        "hardening",
    ),
    (
        r"SOFTWARE\Microsoft\Windows Script Host\Settings",
        Some("Enabled"),
        "hardening",
    ),
    (
        r"SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings",
        Some("Enabled"),
        "hardening",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        None,
        "hardening",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging",
        None,
        "hardening",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
        None,
        "hardening",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging",
        None,
        "hardening",
    ),
    (
        r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        Some("fAllowToGetHelp"),
        "hardening",
    ),
    (
        r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        Some("fAllowFullControl"),
        "hardening",
    ),
    // restrictions (16.15)
    (REMOVABLE_STORAGE, None, "restrictions"),
    (
        r"SOFTWARE\Policies\Microsoft\Camera",
        Some("AllowCamera"),
        "restrictions",
    ),
    (POLICIES_SYSTEM, Some("NoConnectedUser"), "restrictions"),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        Some("DisableWindowsConsumerFeatures"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        Some("DisableSoftLanding"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        Some("DisableCloudOptimizedContent"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        Some("AllowTelemetry"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
        Some("DisabledByGroupPolicy"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        Some("EnableActivityFeed"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        Some("PublishUserActivities"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        Some("UploadUserActivities"),
        "restrictions",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
        Some("DisableLocation"),
        "restrictions",
    ),
];

/// User-hive places that belong to a type, below `HKU\<sid>`.
pub const USER_TYPED: &[(&str, Option<&str>, &str)] = &[
    // taskbar (16.4)
    (EXPLORER_ADVANCED, Some("TaskbarAl"), "taskbar"),
    (
        r"Software\Microsoft\Windows\CurrentVersion\Search",
        Some("SearchboxTaskbarMode"),
        "taskbar",
    ),
    (EXPLORER_ADVANCED, Some("ShowTaskViewButton"), "taskbar"),
    (EXPLORER_ADVANCED, Some("TaskbarDa"), "taskbar"),
    (EXPLORER_ADVANCED, Some("ShowCopilotButton"), "taskbar"),
    (EXPLORER_ADVANCED, Some("Start_TrackDocs"), "taskbar"),
    // wallpaper (16.11)
    (r"Control Panel\Desktop", Some("Wallpaper"), "wallpaper"),
    (r"Control Panel\Desktop", Some("WallpaperStyle"), "wallpaper"),
    (r"Control Panel\Desktop", Some("TileWallpaper"), "wallpaper"),
    // explorer (16.13)
    (EXPLORER_ADVANCED, Some("HideFileExt"), "explorer"),
    (EXPLORER_ADVANCED, Some("Hidden"), "explorer"),
    (EXPLORER_ADVANCED, Some("ShowSuperHidden"), "explorer"),
    (
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\CabinetState",
        Some("FullPath"),
        "explorer",
    ),
    (EXPLORER_ADVANCED, Some("UseCompactMode"), "explorer"),
    (EXPLORER_ADVANCED, Some("AutoCheckSelect"), "explorer"),
    (EXPLORER_ADVANCED, Some("NavPaneExpandToCurrentFolder"), "explorer"),
    (EXPLORER_KEY, Some("ShowRecent"), "explorer"),
    (EXPLORER_KEY, Some("ShowFrequent"), "explorer"),
    (EXPLORER_ADVANCED, Some("LaunchTo"), "explorer"),
    (DESKTOP_ICONS, None, "explorer"),
];

pub const POLICIES_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const POLICIES_EXPLORER: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
pub const PERSONALIZATION_CSP: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP";
pub const LANMAN_WORKSTATION: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
pub const LANMAN_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
pub const NETBT_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
pub const REMOVABLE_STORAGE: &str = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";
pub const EXPLORER_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";
pub const EXPLORER_ADVANCED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
pub const DESKTOP_ICONS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel";

/// Whether `path` is `base` or below it, case ignored.
pub fn under(path: &str, base: &str) -> bool {
    let (p, b) = (path.to_ascii_lowercase(), base.to_ascii_lowercase());
    p == b || p.strip_prefix(&b).is_some_and(|rest| rest.starts_with('\\'))
}

fn typed_in(table: &[(&str, Option<&str>, &'static str)], path: &str, name: Option<&str>) -> Option<&'static str> {
    table.iter().find_map(|(p, n, t)| {
        let hit = match (n, name) {
            (None, _) => under(path, p),
            (Some(n), Some(name)) => path.eq_ignore_ascii_case(p) && n.eq_ignore_ascii_case(name),
            // A whole key holds the typed value.
            (Some(_), None) => path.eq_ignore_ascii_case(p),
        };
        hit.then_some(*t)
    })
}

/// The type a machine place belongs to, if any (`name: None` asks about the key as a whole).
pub fn machine_typed(path: &str, name: Option<&str>) -> Option<&'static str> {
    machine_typed_written(path, name).or_else(|| service_start_typed(path, name))
}

/// The type a machine place belongs to that the agent writes as a registry value ([`MACHINE_TYPED`]): the typed
/// places the agent's own registry writes may reach. Service start types are left out: `features_services` sets
/// them through the service manager, never as registry values.
pub fn machine_typed_written(path: &str, name: Option<&str>) -> Option<&'static str> {
    typed_in(MACHINE_TYPED, &without_wow(path), name)
        .or_else(|| typed_in(MACHINE_TYPED, path, name))
        .or_else(|| super::stage3::machine_typed3(&without_wow(path), name))
}

/// Every service's `Start` and `DelayedAutostart` values belong to `features_services` (16.17), so a `registry`
/// part and a `features_services` part never set the same start type. A whole service key holds them too.
fn service_start_typed(path: &str, name: Option<&str>) -> Option<&'static str> {
    service_key(path).filter(|(_, below)| !below)?;
    match name {
        Some(n) if n.eq_ignore_ascii_case("Start") || n.eq_ignore_ascii_case("DelayedAutostart") => {
            Some("features_services")
        }
        Some(_) => None,
        None => Some("features_services"),
    }
}

/// For a path under `SYSTEM\CurrentControlSet\Services\<name>`: the service's name, and whether the path is below
/// the service's own key (a subkey such as `Parameters`).
pub fn service_key(path: &str) -> Option<(String, bool)> {
    let segments: Vec<&str> = path.split('\\').collect();
    let base = ["SYSTEM", "CurrentControlSet", "Services"];
    if segments.len() < 4 || !segments.iter().zip(base).all(|(s, b)| s.eq_ignore_ascii_case(b)) {
        return None;
    }
    Some((segments[3].to_string(), segments.len() > 4))
}

/// The type that owns a whole machine key (a key whose every value belongs to it), if any: the only keys
/// configurations may write or delete as a whole.
pub fn machine_typed_key(path: &str) -> Option<&'static str> {
    let p = without_wow(path);
    MACHINE_TYPED
        .iter()
        .find(|(k, n, _)| n.is_none() && under(&p, k))
        .map(|(_, _, t)| *t)
}

/// The same for a user's hive.
pub fn user_typed_key(path: &str) -> Option<&'static str> {
    USER_TYPED
        .iter()
        .find(|(k, n, _)| n.is_none() && under(path, k))
        .map(|(_, _, t)| *t)
        .or_else(|| super::stage3::user_typed_key3(path))
}

/// The type a user-hive place belongs to, if any.
pub fn user_typed(path: &str, name: Option<&str>) -> Option<&'static str> {
    typed_in(USER_TYPED, path, name).or_else(|| super::stage3::user_typed3(path, name))
}

/// `SOFTWARE\WOW6432Node\x` as `SOFTWARE\x` (and `...\Classes\WOW6432Node` likewise), so the 32-bit twin of a place
/// counts as the place.
pub fn without_wow(path: &str) -> String {
    path.split('\\')
        .filter(|s| !s.eq_ignore_ascii_case("WOW6432Node"))
        .collect::<Vec<_>>()
        .join("\\")
}

// ------------------------------------------------------------------------------------------------- 16.6 time

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpSettings {
    pub servers: Vec<String>,
    pub interval_minutes: u32,
    pub on_domain: OnDomain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeSettings {
    pub time_zone: Option<String>,
    pub automatic_time_zone: Option<bool>,
    pub ntp: Option<NtpSettings>,
}

impl TimeSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        if self.time_zone.is_some() || self.automatic_time_zone.is_some() {
            k.push("time:time_zone".to_string());
        }
        if self.ntp.is_some() {
            k.push("time:ntp".to_string());
        }
        k
    }
}

pub(super) fn host_ok(h: &str) -> bool {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    h.len() <= 253
        && !h.is_empty()
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A Windows time zone ID: letters, digits, spaces, and `.-+()`.
pub fn time_zone_id_ok(id: &str) -> bool {
    (1..=128).contains(&id.chars().count())
        && id.trim() == id
        && id.chars().all(|c| c.is_ascii_alphanumeric() || " .-+()".contains(c))
}

pub(super) fn parse_time(s: &Map<String, Value>) -> Result<TimeSettings, String> {
    only(s, &["time_zone", "automatic_time_zone", "ntp"], "")?;
    let time_zone = opt_text(s, "time_zone")?;
    if let Some(tz) = &time_zone {
        if !time_zone_id_ok(tz) {
            return Err("time_zone is not a Windows time zone ID".into());
        }
    }
    let automatic_time_zone = opt_flag(s, "automatic_time_zone")?;
    if time_zone.is_some() && automatic_time_zone == Some(true) {
        return Err("time_zone and automatic_time_zone: true cannot be used together".into());
    }
    let ntp = match object(s, "ntp")? {
        None => None,
        Some(n) => {
            only(n, &["servers", "interval_minutes", "on_domain"], "ntp ")?;
            let servers = match n.get("servers") {
                Some(Value::Array(list)) if (1..=5).contains(&list.len()) => {
                    let mut out: Vec<String> = Vec::new();
                    for v in list {
                        let h = v.as_str().ok_or("ntp.servers must be texts")?;
                        if !host_ok(h) {
                            return Err(format!("ntp.servers: \"{}\" is not a host name or address", short(h)));
                        }
                        if out.iter().any(|x| x.eq_ignore_ascii_case(h)) {
                            return Err("ntp.servers must be unique".into());
                        }
                        out.push(h.to_string());
                    }
                    out
                }
                _ => return Err("ntp.servers must list 1 to 5 servers".into()),
            };
            Some(NtpSettings {
                servers,
                interval_minutes: number(n, "interval_minutes", 15, 1440)?.unwrap_or(60) as u32,
                on_domain: on_domain(n)?,
            })
        }
    };
    let t = TimeSettings {
        time_zone,
        automatic_time_zone,
        ntp,
    };
    if t.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(t)
}

// --------------------------------------------------------------------------------------------- 16.7 registry

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValueData {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
    MultiSz(Vec<String>),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    pub path: String,
    pub name: String,
    /// `None` deletes the value.
    pub data: Option<RegValueData>,
    pub mode: Mode,
}

impl RegistryValue {
    pub fn key(&self, user: bool) -> String {
        format!(
            "registry:{}:{}|{}",
            if user { "hku" } else { "hklm" },
            self.path.to_lowercase(),
            self.name.to_lowercase()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrySettings {
    pub user: bool,
    pub skip_admins: bool,
    pub values: Vec<RegistryValue>,
}

impl RegistrySettings {
    pub fn keys(&self) -> Vec<String> {
        self.values.iter().map(|v| v.key(self.user)).collect()
    }
}

/// The shape of a registry path (16.7), before the never-written list.
pub fn registry_path_ok(path: &str, user: bool) -> bool {
    let segments: Vec<&str> = path.split('\\').collect();
    if path.chars().count() > 512 || segments.is_empty() || segments.len() > 32 {
        return false;
    }
    if !segments.iter().all(|s| {
        !s.is_empty() && s.chars().count() <= 255 && *s != "." && *s != ".." && !s.contains('|') && no_control(s)
    }) {
        return false;
    }
    if user {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    segments[0].eq_ignore_ascii_case("SOFTWARE")
        || (lower.starts_with(r"system\currentcontrolset\") && segments.len() > 2)
}

/// Why a `registry` part may not write a place (16.7), or `None` when it may. `name: None` asks about a whole key.
pub fn registry_refused(path: &str, name: Option<&str>, user: bool) -> Option<String> {
    if !registry_path_ok(path, user) {
        return Some(format!("{} is not a path configurations may write", short(path)));
    }
    if user {
        if under(path, r"Software\Classes") {
            return Some(r"Software\Classes is a link into the user's classes hive, which is not written here".into());
        }
        if let Some(t) = user_typed(path, name) {
            return Some(format!("use the {t} type for {}", short(name.unwrap_or(path))));
        }
        if itkj(path, name) {
            return Some("IT-Kajigger's own settings are never written by configurations".into());
        }
        return super::stage3::never_written3(path, name, true);
    }
    if let Some(t) = machine_typed(path, name) {
        return Some(format!("use the {t} type for {}", short(name.unwrap_or(path))));
    }
    let p = without_wow(path);
    if itkj(&p, name) {
        return Some("IT-Kajigger's own settings are never written by configurations".into());
    }
    if let Some(why) = super::stage3::never_written3(&p, name, false) {
        return Some(why);
    }
    // A service the agent or another section depends on: nothing in its key or below it (16.7, 16.17).
    if let Some((service, _)) = service_key(&p) {
        if let Some(why) = service_refused(&service) {
            return Some(why);
        }
    }
    const JIT_CLSIDS: [&str; 2] = [
        "{648cd6f3-87e8-46e0-837c-79732ec4e3b4}",
        "{e88e057a-1439-488b-be14-c3708acfcdef}",
    ];
    if p.split('\\')
        .any(|s| JIT_CLSIDS.iter().any(|c| c.eq_ignore_ascii_case(s)))
    {
        return Some("the JIT module's providers are never written by configurations".into());
    }
    const KEYS: &[(&str, &str)] = &[
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "it loads code into LSASS"),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            "it can hijack any program, the agent included",
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
            "it can hijack any program, the agent included",
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
            "it runs code at every sign-in",
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions",
            "it runs code at every sign-in",
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
            "it loads DLLs into every process",
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "the antivirus section manages Defender",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender",
            "the antivirus section manages Defender",
        ),
        (
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy",
            "lockdown and the firewall section manage it",
        ),
        (
            r"SOFTWARE\Policies\Microsoft\WindowsFirewall",
            "Group Policy's firewall settings there can defeat lockdown",
        ),
    ];
    for (k, why) in KEYS {
        if under(&p, k) {
            return Some(format!("{k} is never written by configurations: {why}"));
        }
    }
    const VALUES: &[(&str, &[&str], &str)] = &[
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            &["Userinit", "Shell", "AppSetup", "Taskman", "VmApplet"],
            "it runs code at every sign-in",
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            &["AppInit_DLLs", "LoadAppInit_DLLs"],
            "it loads DLLs into every process",
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\SecurityProviders",
            &["SecurityProviders"],
            "it loads code into LSASS",
        ),
    ];
    for (k, names, why) in VALUES {
        if p.eq_ignore_ascii_case(k) {
            match name {
                Some(n) if names.iter().any(|x| x.eq_ignore_ascii_case(n)) => {
                    return Some(format!("{k}\\{n} is never written by configurations: {why}"));
                }
                // A whole key (a list) cannot hold them either.
                None => return Some(format!("{k} is never written as a whole by configurations")),
                _ => {}
            }
        }
    }
    None
}

/// Whether a text starts with an ASCII prefix, in any case. By bytes: the prefix's length may lie inside a letter of
/// the text, where a slice of it would panic.
pub(super) fn starts_ignore_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// A path segment or value name that starts with `ITKJ`.
fn itkj(path: &str, name: Option<&str>) -> bool {
    let starts = |s: &str| starts_ignore_case(s, "itkj");
    path.split('\\').any(starts) || name.is_some_and(starts)
}

fn reg_data(entry: &Map<String, Value>, i: usize) -> Result<RegValueData, String> {
    let ty = text(entry, "type")?.ok_or_else(|| format!("values[{i}].type is missing"))?;
    let data = entry
        .get("data")
        .ok_or_else(|| format!("values[{i}].data is missing"))?;
    let text_ok = |t: &str| t.chars().count() <= 16_384 && !t.contains('\0');
    Ok(match ty.as_str() {
        "sz" | "expand_sz" => {
            let t = data
                .as_str()
                .filter(|t| text_ok(t))
                .ok_or_else(|| format!("values[{i}].data must be a text of at most 16,384 characters without NUL"))?;
            if ty == "sz" {
                RegValueData::Sz(t.to_string())
            } else {
                RegValueData::ExpandSz(t.to_string())
            }
        }
        "dword" => RegValueData::Dword(
            data.as_u64()
                .filter(|n| *n <= u64::from(u32::MAX))
                .ok_or_else(|| format!("values[{i}].data must be a whole number from 0 to 4,294,967,295"))?
                as u32,
        ),
        "qword" => RegValueData::Qword(
            data.as_str()
                .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|t| t.parse::<u64>().ok())
                .ok_or_else(|| {
                    format!("values[{i}].data must be a decimal text from \"0\" to \"18446744073709551615\"")
                })?,
        ),
        "multi_sz" => {
            let list = data
                .as_array()
                .filter(|l| l.len() <= 1000)
                .ok_or_else(|| format!("values[{i}].data must be a list of at most 1,000 texts"))?;
            let mut out = Vec::new();
            for v in list {
                let t = v
                    .as_str()
                    .filter(|t| !t.is_empty() && text_ok(t))
                    .ok_or_else(|| format!("values[{i}].data must hold texts of 1 to 16,384 characters without NUL"))?;
                out.push(t.to_string());
            }
            RegValueData::MultiSz(out)
        }
        "binary" => {
            let hex = data
                .as_str()
                .filter(|t| t.len() % 2 == 0 && t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| format!("values[{i}].data must be hex text of at most 4,096 digits"))?;
            RegValueData::Binary(
                (0..hex.len())
                    .step_by(2)
                    .map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap_or(0))
                    .collect(),
            )
        }
        other => return Err(format!("values[{i}].type \"{}\" is not known", short(other))),
    })
}

/// A part a technician writes has at most 100 values; one the server makes from Group Policy settings (16.39) up to
/// this many.
pub const MAX_REGISTRY_VALUES: usize = 500;

pub(super) fn parse_registry(s: &Map<String, Value>) -> Result<RegistrySettings, String> {
    only(s, &["hive", "skip_admins", "values"], "")?;
    let user = match text(s, "hive")?.as_deref() {
        Some("machine") => false,
        Some("user") => true,
        _ => return Err("hive must be \"machine\" or \"user\"".into()),
    };
    let skip_admins = opt_flag(s, "skip_admins")?.unwrap_or(false);
    if skip_admins && !user {
        return Err("skip_admins is only for hive \"user\"".into());
    }
    let list = match s.get("values") {
        Some(Value::Array(l)) if (1..=MAX_REGISTRY_VALUES).contains(&l.len()) => l,
        _ => return Err(format!("values must list 1 to {MAX_REGISTRY_VALUES} values")),
    };
    let mut values: Vec<RegistryValue> = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, v) in list.iter().enumerate() {
        let e = v.as_object().ok_or_else(|| format!("values[{i}] must be an object"))?;
        only(
            e,
            &["path", "name", "action", "type", "data", "mode"],
            &format!("values[{i}] "),
        )?;
        let path = text(e, "path")?.ok_or_else(|| format!("values[{i}].path is missing"))?;
        let name = text(e, "name")?.ok_or_else(|| format!("values[{i}].name is missing"))?;
        if name.chars().count() > 255 || name.contains('\0') {
            return Err(format!("values[{i}].name must be at most 255 characters without NUL"));
        }
        if let Some(why) = registry_refused(&path, Some(&name), user) {
            return Err(format!("values[{i}]: {why}"));
        }
        let data = match text(e, "action")?.as_deref() {
            None | Some("set") => Some(reg_data(e, i)?),
            Some("delete") => {
                if e.contains_key("type") || e.contains_key("data") {
                    return Err(format!("values[{i}]: a delete has no type or data"));
                }
                None
            }
            Some(other) => return Err(format!("values[{i}].action \"{}\" is not known", short(other))),
        };
        if e.contains_key("mode") && !user {
            return Err(format!("values[{i}].mode is only for hive \"user\""));
        }
        let mode = mode(e, &format!("values[{i}]"))?;
        if !seen.insert((path.to_lowercase(), name.to_lowercase())) {
            return Err(format!("values[{i}] names the same value as an earlier one"));
        }
        values.push(RegistryValue {
            path,
            name,
            data,
            mode: if user { mode } else { Mode::Enforce },
        });
    }
    Ok(RegistrySettings {
        user,
        skip_admins,
        values,
    })
}

// ------------------------------------------------------------------------------------------------ 16.8 script

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptSettings {
    /// Each signed-in user, rather than SYSTEM.
    pub user: bool,
    pub detect: String,
    pub fix: Option<String>,
    pub daily: bool,
    pub timeout_seconds: u32,
    pub skip_admins: bool,
}

pub const MAX_CHECK_SCRIPT_CHARS: usize = 65_536;

pub(super) fn parse_script(s: &Map<String, Value>) -> Result<ScriptSettings, String> {
    only(
        s,
        &[
            "run_as",
            "language",
            "detect",
            "fix",
            "check",
            "timeout_seconds",
            "skip_admins",
        ],
        "",
    )?;
    let user = match text(s, "run_as")?.as_deref() {
        Some("system") => false,
        Some("user") => true,
        _ => return Err("run_as must be \"system\" or \"user\"".into()),
    };
    match text(s, "language")?.as_deref() {
        Some("powershell") => {}
        _ => return Err("language must be \"powershell\"".into()),
    }
    let script = |key: &str| -> Result<Option<String>, String> {
        match opt_text(s, key)? {
            Some(t) if (1..=MAX_CHECK_SCRIPT_CHARS).contains(&t.chars().count()) => Ok(Some(t)),
            Some(_) => Err(format!("{key} must be 1 to 65,536 characters")),
            None => Ok(None),
        }
    };
    let detect = script("detect")?.ok_or("detect is missing")?;
    let fix = script("fix")?;
    let daily = match opt_text(s, "check")?.as_deref() {
        None | Some("hourly") => false,
        Some("daily") => true,
        Some(_) => return Err("check must be \"hourly\" or \"daily\"".into()),
    };
    let skip_admins = opt_flag(s, "skip_admins")?.unwrap_or(false);
    if skip_admins && !user {
        return Err("skip_admins is only for run_as \"user\"".into());
    }
    Ok(ScriptSettings {
        user,
        detect,
        fix,
        daily,
        timeout_seconds: number(s, "timeout_seconds", 10, 3600)?.unwrap_or(300) as u32,
        skip_admins,
    })
}

// ------------------------------------------------------------------------------------------------- 16.9 power

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerPlan {
    Balanced,
    HighPerformance,
    PowerSaver,
}

impl PowerPlan {
    pub fn guid(self) -> &'static str {
        match self {
            PowerPlan::Balanced => "381b4222-f694-41f0-9685-ff5bb260df2e",
            PowerPlan::HighPerformance => "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
            PowerPlan::PowerSaver => "a1841308-3541-4fab-bc81-f71556f20b4a",
        }
    }
}

/// One power setting: its field name, subgroup and setting GUIDs, and whether it is a timeout in minutes (else an
/// action 0 to 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerField {
    pub field: &'static str,
    pub subgroup: &'static str,
    pub setting: &'static str,
    pub minutes: bool,
}

pub const POWER_FIELDS: [PowerField; 5] = [
    PowerField {
        field: "sleep_minutes",
        subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
        setting: "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
        minutes: true,
    },
    PowerField {
        field: "display_minutes",
        subgroup: "7516b95f-f776-4464-8c53-06167f40cc99",
        setting: "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e",
        minutes: true,
    },
    PowerField {
        field: "hibernate_minutes",
        subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
        setting: "9d7815a6-7ee4-497e-8888-515a05f02364",
        minutes: true,
    },
    PowerField {
        field: "lid",
        subgroup: "4f971e89-eebd-4455-a8de-9e59040e7347",
        setting: "5ca83367-6e45-459f-a27b-476b1d01c936",
        minutes: false,
    },
    PowerField {
        field: "power_button",
        subgroup: "4f971e89-eebd-4455-a8de-9e59040e7347",
        setting: "7648efa3-dd9c-4e3e-b566-50f929386280",
        minutes: false,
    },
];

/// One wanted power value: the field, AC (`true`) or DC, and the value Windows stores (seconds, or 0 to 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerValue {
    pub field: PowerField,
    pub ac: bool,
    pub value: u32,
}

impl PowerValue {
    pub fn key(&self) -> String {
        format!("power:{}.{}", if self.ac { "ac" } else { "dc" }, self.field.field)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerSettings {
    pub plan: Option<PowerPlan>,
    pub values: Vec<PowerValue>,
    pub hibernate: Option<bool>,
}

impl PowerSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k: Vec<String> = Vec::new();
        if self.plan.is_some() {
            k.push("power:plan".into());
        }
        if self.hibernate.is_some() {
            k.push("power:hibernate".into());
        }
        k.extend(self.values.iter().map(PowerValue::key));
        k
    }
}

pub(super) fn parse_power(s: &Map<String, Value>) -> Result<PowerSettings, String> {
    only(s, &["plan", "ac", "dc", "hibernate"], "")?;
    let plan = choice(
        s,
        "plan",
        &[
            ("balanced", PowerPlan::Balanced),
            ("high_performance", PowerPlan::HighPerformance),
            ("power_saver", PowerPlan::PowerSaver),
        ],
    )?;
    let actions = [("nothing", 0u32), ("sleep", 1), ("hibernate", 2), ("shut_down", 3)];
    let mut values = Vec::new();
    for (side, ac) in [("ac", true), ("dc", false)] {
        let Some(o) = object(s, side)? else { continue };
        only(
            o,
            &[
                "sleep_minutes",
                "display_minutes",
                "hibernate_minutes",
                "lid",
                "power_button",
            ],
            &format!("{side} "),
        )?;
        for f in POWER_FIELDS {
            let value = if f.minutes {
                number(o, f.field, 0, 1440)?.map(|m| m as u32 * 60)
            } else {
                choice(o, f.field, &actions)?
            };
            if let Some(value) = value {
                values.push(PowerValue { field: f, ac, value });
            }
        }
    }
    let p = PowerSettings {
        plan,
        values,
        hibernate: opt_flag(s, "hibernate")?,
    };
    if p.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(p)
}

// ------------------------------------------------------------------------------------------ 16.10 screen lock

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenLockSettings {
    pub inactivity_lock_minutes: Option<u32>,
    pub banner: Option<(String, String)>,
    pub hide_last_user: Option<bool>,
    pub require_ctrl_alt_del: Option<bool>,
}

impl ScreenLockSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        if self.inactivity_lock_minutes.is_some() {
            k.push("screen_lock:inactivity".to_string());
        }
        if self.banner.is_some() {
            k.push("screen_lock:banner".to_string());
        }
        if self.hide_last_user.is_some() {
            k.push("screen_lock:hide_last_user".to_string());
        }
        if self.require_ctrl_alt_del.is_some() {
            k.push("screen_lock:ctrl_alt_del".to_string());
        }
        k
    }
}

pub(super) fn parse_screen_lock(s: &Map<String, Value>) -> Result<ScreenLockSettings, String> {
    only(
        s,
        &[
            "inactivity_lock_minutes",
            "banner",
            "hide_last_user",
            "require_ctrl_alt_del",
        ],
        "",
    )?;
    let banner = match object(s, "banner")? {
        None => None,
        Some(b) => {
            only(b, &["title", "text"], "banner ")?;
            let title = text(b, "title")?.unwrap_or_default();
            let body = text(b, "text")?.unwrap_or_default();
            if !(1..=200).contains(&title.chars().count()) || !no_control(&title) {
                return Err("banner.title must be 1 to 200 characters on one line".into());
            }
            if !(1..=4000).contains(&body.chars().count())
                || body.chars().any(|c| c.is_control() && c != '\n' && c != '\r')
            {
                return Err("banner.text must be 1 to 4,000 characters".into());
            }
            // Line breaks are written as CR LF.
            let body = body.replace("\r\n", "\n").replace('\r', "\n").replace('\n', "\r\n");
            Some((title, body))
        }
    };
    let t = ScreenLockSettings {
        inactivity_lock_minutes: number(s, "inactivity_lock_minutes", 1, 9999)?.map(|n| n as u32),
        banner,
        hide_last_user: opt_flag(s, "hide_last_user")?,
        require_ctrl_alt_del: opt_flag(s, "require_ctrl_alt_del")?,
    };
    if t.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(t)
}

// -------------------------------------------------------------------------------------------- 16.11 wallpaper

/// An image from the file library (16.11): a library entry (15.2) the server filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryImage {
    pub file_id: i64,
    pub version_id: i64,
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

impl LibraryImage {
    /// The extension, lowercase, with its dot.
    pub fn extension(&self) -> String {
        let lower = self.name.to_ascii_lowercase();
        lower.rfind('.').map(|i| lower[i..].to_string()).unwrap_or_default()
    }
}

pub const MAX_IMAGE_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperStyle {
    Fill,
    Fit,
    Stretch,
    Tile,
    Center,
    Span,
}

impl WallpaperStyle {
    /// `WallpaperStyle` and `TileWallpaper`.
    pub fn values(self) -> (&'static str, &'static str) {
        match self {
            WallpaperStyle::Fill => ("10", "0"),
            WallpaperStyle::Fit => ("6", "0"),
            WallpaperStyle::Stretch => ("2", "0"),
            WallpaperStyle::Tile => ("0", "1"),
            WallpaperStyle::Center => ("0", "0"),
            WallpaperStyle::Span => ("22", "0"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopWallpaper {
    pub file: LibraryImage,
    pub style: WallpaperStyle,
    pub mode: Mode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WallpaperSettings {
    pub desktop: Option<DesktopWallpaper>,
    pub lock_screen: Option<LibraryImage>,
    pub skip_admins: bool,
}

impl WallpaperSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        if self.desktop.is_some() {
            k.push("wallpaper:desktop".to_string());
        }
        if self.lock_screen.is_some() {
            k.push("wallpaper:lock_screen".to_string());
        }
        k
    }
}

fn image(o: &Map<String, Value>, what: &str) -> Result<LibraryImage, String> {
    let f = match o.get("file") {
        Some(Value::Object(f)) => f,
        _ => return Err(format!("{what}.file is missing")),
    };
    let id = |k: &str| f.get(k).and_then(Value::as_i64).filter(|n| *n > 0);
    let (Some(file_id), Some(version_id)) = (id("file_id"), id("version_id")) else {
        return Err(format!("{what}.file needs file_id and version_id"));
    };
    let name = f.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let sha256 = f
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let size = f.get("size").and_then(Value::as_u64).unwrap_or(0);
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{what}.file.sha256 must be 64 hex digits"));
    }
    if size == 0 || size > MAX_IMAGE_BYTES {
        return Err(format!("{what}.file.size must be 1 byte to 50 MiB"));
    }
    let img = LibraryImage {
        file_id,
        version_id,
        name,
        sha256,
        size,
    };
    let name_ok = (1..=120).contains(&img.name.chars().count())
        && !img.name.chars().any(|c| c.is_control() || "\\/:*?\"<>|%".contains(c))
        && !img.name.ends_with('.')
        && !img.name.ends_with(' ');
    if ![".jpg", ".jpeg", ".png", ".bmp"].contains(&img.extension().as_str()) || !name_ok {
        return Err(format!("{what}.file must be a .jpg, .jpeg, .png, or .bmp file"));
    }
    Ok(img)
}

pub(super) fn parse_wallpaper(s: &Map<String, Value>) -> Result<WallpaperSettings, String> {
    only(s, &["desktop", "lock_screen", "skip_admins"], "")?;
    let desktop = match object(s, "desktop")? {
        None => None,
        Some(d) => {
            only(d, &["file", "style", "mode"], "desktop ")?;
            Some(DesktopWallpaper {
                file: image(d, "desktop")?,
                style: choice(
                    d,
                    "style",
                    &[
                        ("fill", WallpaperStyle::Fill),
                        ("fit", WallpaperStyle::Fit),
                        ("stretch", WallpaperStyle::Stretch),
                        ("tile", WallpaperStyle::Tile),
                        ("center", WallpaperStyle::Center),
                        ("span", WallpaperStyle::Span),
                    ],
                )?
                .unwrap_or(WallpaperStyle::Fill),
                mode: mode(d, "desktop")?,
            })
        }
    };
    let lock_screen = match object(s, "lock_screen")? {
        None => None,
        Some(l) => {
            only(l, &["file"], "lock_screen ")?;
            Some(image(l, "lock_screen")?)
        }
    };
    let skip_admins = opt_flag(s, "skip_admins")?.unwrap_or(false);
    if skip_admins && desktop.is_none() {
        return Err("skip_admins is only for desktop".into());
    }
    let w = WallpaperSettings {
        desktop,
        lock_screen,
        skip_admins,
    };
    if w.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(w)
}

// ------------------------------------------------------------------------------------------ 16.12 local accounts

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccountsSettings {
    pub rename_to: Option<String>,
    pub administrator_disabled: Option<bool>,
    pub guest_disabled: Option<bool>,
}

impl LocalAccountsSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        if self.rename_to.is_some() {
            k.push("accounts:administrator.name".to_string());
        }
        if self.administrator_disabled.is_some() {
            k.push("accounts:administrator.disabled".to_string());
        }
        if self.guest_disabled.is_some() {
            k.push("accounts:guest.disabled".to_string());
        }
        k
    }
}

/// A name the built-in Administrator may be given (16.12).
pub fn account_name_ok(name: &str) -> bool {
    (1..=20).contains(&name.chars().count())
        && !name.chars().any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>@".contains(c))
        && !name.chars().all(|c| c == '.' || c == ' ')
        && !name.eq_ignore_ascii_case("Administrator")
        && !name.eq_ignore_ascii_case("Guest")
}

pub(super) fn parse_local_accounts(s: &Map<String, Value>) -> Result<LocalAccountsSettings, String> {
    only(s, &["administrator", "guest"], "")?;
    let mut out = LocalAccountsSettings {
        rename_to: None,
        administrator_disabled: None,
        guest_disabled: None,
    };
    if let Some(a) = object(s, "administrator")? {
        only(a, &["rename_to", "disabled"], "administrator ")?;
        out.rename_to = opt_text(a, "rename_to")?;
        if out.rename_to.as_deref().is_some_and(|n| !account_name_ok(n)) {
            return Err("administrator.rename_to is not a name Windows accepts".into());
        }
        out.administrator_disabled = opt_flag(a, "disabled")?;
    }
    if let Some(g) = object(s, "guest")? {
        only(g, &["disabled"], "guest ")?;
        out.guest_disabled = opt_flag(g, "disabled")?;
    }
    if out.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(out)
}

// -------------------------------------------------------------------------------------------- 16.13 explorer

/// Where an Explorer value lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplorerPlace {
    /// A `REG_DWORD` in the user's hive.
    User { path: &'static str, name: &'static str },
    /// The classic right-click menu key in the user's classes hive.
    ClassicMenu,
    /// `System.IsPinnedToNameSpaceTree` of a CLSID in the user's classes hive (OneDrive also covers the user's
    /// OneDrive for work entries).
    NavPane { clsid: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExplorerSetting {
    FileExtensions,
    HiddenFiles,
    ProtectedOsFiles,
    FullPathInTitle,
    CompactView,
    ItemCheckBoxes,
    ExpandToOpenFolder,
    ShowRecent,
    ShowFrequent,
    LaunchTo,
    ClassicContextMenu,
    NavHome,
    NavGallery,
    NavOnedrive,
    NavNetwork,
    NavLibraries,
    DesktopThisPc,
    DesktopRecycleBin,
    DesktopUserFiles,
    DesktopNetwork,
}

pub const CLASSIC_MENU_CLSID: &str = "{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
pub const ONEDRIVE_CLSID: &str = "{018D5C66-4533-4307-9B53-224DE2ED1FE6}";

impl ExplorerSetting {
    pub const ALL: [ExplorerSetting; 20] = [
        ExplorerSetting::FileExtensions,
        ExplorerSetting::HiddenFiles,
        ExplorerSetting::ProtectedOsFiles,
        ExplorerSetting::FullPathInTitle,
        ExplorerSetting::CompactView,
        ExplorerSetting::ItemCheckBoxes,
        ExplorerSetting::ExpandToOpenFolder,
        ExplorerSetting::ShowRecent,
        ExplorerSetting::ShowFrequent,
        ExplorerSetting::LaunchTo,
        ExplorerSetting::ClassicContextMenu,
        ExplorerSetting::NavHome,
        ExplorerSetting::NavGallery,
        ExplorerSetting::NavOnedrive,
        ExplorerSetting::NavNetwork,
        ExplorerSetting::NavLibraries,
        ExplorerSetting::DesktopThisPc,
        ExplorerSetting::DesktopRecycleBin,
        ExplorerSetting::DesktopUserFiles,
        ExplorerSetting::DesktopNetwork,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ExplorerSetting::FileExtensions => "file_extensions",
            ExplorerSetting::HiddenFiles => "hidden_files",
            ExplorerSetting::ProtectedOsFiles => "protected_os_files",
            ExplorerSetting::FullPathInTitle => "full_path_in_title",
            ExplorerSetting::CompactView => "compact_view",
            ExplorerSetting::ItemCheckBoxes => "item_check_boxes",
            ExplorerSetting::ExpandToOpenFolder => "expand_to_open_folder",
            ExplorerSetting::ShowRecent => "show_recent",
            ExplorerSetting::ShowFrequent => "show_frequent",
            ExplorerSetting::LaunchTo => "launch_to",
            ExplorerSetting::ClassicContextMenu => "classic_context_menu",
            ExplorerSetting::NavHome => "nav_home",
            ExplorerSetting::NavGallery => "nav_gallery",
            ExplorerSetting::NavOnedrive => "nav_onedrive",
            ExplorerSetting::NavNetwork => "nav_network",
            ExplorerSetting::NavLibraries => "nav_libraries",
            ExplorerSetting::DesktopThisPc => "desktop_this_pc",
            ExplorerSetting::DesktopRecycleBin => "desktop_recycle_bin",
            ExplorerSetting::DesktopUserFiles => "desktop_user_files",
            ExplorerSetting::DesktopNetwork => "desktop_network",
        }
    }

    pub fn key(self) -> String {
        format!("explorer:{}", self.as_str())
    }

    pub fn place(self) -> ExplorerPlace {
        use ExplorerSetting::*;
        let user = |path, name| ExplorerPlace::User { path, name };
        match self {
            FileExtensions => user(EXPLORER_ADVANCED, "HideFileExt"),
            HiddenFiles => user(EXPLORER_ADVANCED, "Hidden"),
            ProtectedOsFiles => user(EXPLORER_ADVANCED, "ShowSuperHidden"),
            FullPathInTitle => user(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\CabinetState",
                "FullPath",
            ),
            CompactView => user(EXPLORER_ADVANCED, "UseCompactMode"),
            ItemCheckBoxes => user(EXPLORER_ADVANCED, "AutoCheckSelect"),
            ExpandToOpenFolder => user(EXPLORER_ADVANCED, "NavPaneExpandToCurrentFolder"),
            ShowRecent => user(EXPLORER_KEY, "ShowRecent"),
            ShowFrequent => user(EXPLORER_KEY, "ShowFrequent"),
            LaunchTo => user(EXPLORER_ADVANCED, "LaunchTo"),
            ClassicContextMenu => ExplorerPlace::ClassicMenu,
            NavHome => ExplorerPlace::NavPane {
                clsid: "{f874310e-b6b7-47dc-bc84-b9e6b38f5903}",
            },
            NavGallery => ExplorerPlace::NavPane {
                clsid: "{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}",
            },
            NavOnedrive => ExplorerPlace::NavPane { clsid: ONEDRIVE_CLSID },
            NavNetwork => ExplorerPlace::NavPane {
                clsid: "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}",
            },
            NavLibraries => ExplorerPlace::NavPane {
                clsid: "{031E4825-7B94-4dc3-B131-E946B44C8DD5}",
            },
            DesktopThisPc => user(DESKTOP_ICONS, "{20D04FE0-3AEA-1069-A2D8-08002B30309D}"),
            DesktopRecycleBin => user(DESKTOP_ICONS, "{645FF040-5081-101B-9F08-00AA002F954E}"),
            DesktopUserFiles => user(DESKTOP_ICONS, "{59031a47-3f72-44a7-89c5-5595fe6b30ee}"),
            DesktopNetwork => user(DESKTOP_ICONS, "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}"),
        }
    }

    /// Whether the setting exists on Windows 10 (for `launch_to`, apart from `downloads`).
    pub fn on_windows_10(self) -> bool {
        !matches!(
            self,
            ExplorerSetting::CompactView
                | ExplorerSetting::ClassicContextMenu
                | ExplorerSetting::NavHome
                | ExplorerSetting::NavGallery
        )
    }

    /// Takes effect only after Explorer restarts or the user signs in again.
    pub fn needs_explorer_restart(self) -> bool {
        matches!(self.place(), ExplorerPlace::ClassicMenu | ExplorerPlace::NavPane { .. })
    }

    fn parse(name: &str) -> Option<ExplorerSetting> {
        ExplorerSetting::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerValue {
    pub setting: ExplorerSetting,
    /// The `REG_DWORD` to write (for the classic menu: 1 the classic menu, 0 Windows 11's).
    pub data: u32,
    pub mode: Mode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerSettings {
    pub skip_admins: bool,
    pub values: Vec<ExplorerValue>,
}

impl ExplorerSettings {
    pub fn keys(&self) -> Vec<String> {
        self.values.iter().map(|v| v.setting.key()).collect()
    }
}

pub(super) fn parse_explorer(s: &Map<String, Value>) -> Result<ExplorerSettings, String> {
    only(s, &["skip_admins", "values"], "")?;
    let skip_admins = opt_flag(s, "skip_admins")?.unwrap_or(false);
    let values = match s.get("values") {
        Some(Value::Object(v)) => v,
        _ => return Err("values must be an object".into()),
    };
    let mut out = Vec::new();
    for (key, entry) in values {
        let setting =
            ExplorerSetting::parse(key).ok_or_else(|| format!("Explorer setting \"{}\" is not known", short(key)))?;
        let entry = entry.as_object().ok_or_else(|| format!("{key} must be an object"))?;
        only(entry, &["value", "mode"], &format!("{key} "))?;
        let value = entry.get("value").ok_or_else(|| format!("{key}.value is missing"))?;
        let data = if setting == ExplorerSetting::LaunchTo {
            match value.as_str() {
                Some("this_pc") => 1,
                Some("home") => 2,
                Some("downloads") => 3,
                _ => return Err(format!("{key}.value must be \"this_pc\", \"home\", or \"downloads\"")),
            }
        } else {
            let b = value
                .as_bool()
                .ok_or_else(|| format!("{key}.value must be true or false"))?;
            use ExplorerSetting::*;
            match setting {
                // true shows the extensions: HideFileExt 0.
                FileExtensions => u32::from(!b),
                HiddenFiles => {
                    if b {
                        1
                    } else {
                        2
                    }
                }
                // true shows the icon: hidden 0.
                DesktopThisPc | DesktopRecycleBin | DesktopUserFiles | DesktopNetwork => u32::from(!b),
                _ => u32::from(b),
            }
        };
        out.push(ExplorerValue {
            setting,
            data,
            mode: mode(entry, key)?,
        });
    }
    if out.is_empty() {
        return Err("values is empty".into());
    }
    out.sort_by_key(|v| v.setting);
    Ok(ExplorerSettings {
        skip_admins,
        values: out,
    })
}

// ------------------------------------------------------------------------------------------- 16.14 hardening

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HardeningSwitch {
    Smb1Off,
    SmbSigningRequired,
    LlmnrOff,
    NetbiosOff,
    WdigestOff,
    LsaProtection,
    AutorunOff,
    WshOff,
    PsScriptBlockLogging,
    PsModuleLogging,
    RemoteAssistanceOff,
}

impl HardeningSwitch {
    pub const ALL: [HardeningSwitch; 11] = [
        HardeningSwitch::Smb1Off,
        HardeningSwitch::SmbSigningRequired,
        HardeningSwitch::LlmnrOff,
        HardeningSwitch::NetbiosOff,
        HardeningSwitch::WdigestOff,
        HardeningSwitch::LsaProtection,
        HardeningSwitch::AutorunOff,
        HardeningSwitch::WshOff,
        HardeningSwitch::PsScriptBlockLogging,
        HardeningSwitch::PsModuleLogging,
        HardeningSwitch::RemoteAssistanceOff,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            HardeningSwitch::Smb1Off => "smb1_off",
            HardeningSwitch::SmbSigningRequired => "smb_signing_required",
            HardeningSwitch::LlmnrOff => "llmnr_off",
            HardeningSwitch::NetbiosOff => "netbios_off",
            HardeningSwitch::WdigestOff => "wdigest_off",
            HardeningSwitch::LsaProtection => "lsa_protection",
            HardeningSwitch::AutorunOff => "autorun_off",
            HardeningSwitch::WshOff => "wsh_off",
            HardeningSwitch::PsScriptBlockLogging => "ps_script_block_logging",
            HardeningSwitch::PsModuleLogging => "ps_module_logging",
            HardeningSwitch::RemoteAssistanceOff => "remote_assistance_off",
        }
    }

    pub fn key(self) -> String {
        match self {
            HardeningSwitch::Smb1Off => "feature:smb1protocol".to_string(),
            HardeningSwitch::NetbiosOff => "hardening:netbios".to_string(),
            other => format!("hardening:{}", other.as_str()),
        }
    }

    /// The registry values (`HKLM` path, name, `REG_DWORD` when on, when off; `None` = not written that way).
    pub fn values(self) -> Vec<(&'static str, &'static str, Option<u32>, Option<u32>)> {
        use HardeningSwitch::*;
        match self {
            Smb1Off | NetbiosOff => Vec::new(),
            SmbSigningRequired => vec![
                (LANMAN_WORKSTATION, "RequireSecuritySignature", Some(1), Some(0)),
                (LANMAN_WORKSTATION, "EnableSecuritySignature", Some(1), Some(0)),
                (LANMAN_SERVER, "RequireSecuritySignature", Some(1), Some(0)),
                (LANMAN_SERVER, "EnableSecuritySignature", Some(1), Some(0)),
            ],
            LlmnrOff => vec![(
                r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "EnableMulticast",
                Some(0),
                Some(1),
            )],
            WdigestOff => vec![(
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                "UseLogonCredential",
                Some(0),
                None,
            )],
            LsaProtection => vec![(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", Some(2), Some(0))],
            AutorunOff => vec![
                (POLICIES_EXPLORER, "NoDriveTypeAutoRun", Some(255), Some(145)),
                (POLICIES_EXPLORER, "NoAutorun", Some(1), Some(0)),
                (
                    r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
                    "NoAutoplayfornonVolume",
                    Some(1),
                    Some(0),
                ),
            ],
            WshOff => vec![
                (
                    r"SOFTWARE\Microsoft\Windows Script Host\Settings",
                    "Enabled",
                    Some(0),
                    Some(1),
                ),
                (
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings",
                    "Enabled",
                    Some(0),
                    Some(1),
                ),
            ],
            PsScriptBlockLogging => vec![
                (
                    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                    "EnableScriptBlockLogging",
                    Some(1),
                    Some(0),
                ),
                (
                    r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging",
                    "EnableScriptBlockLogging",
                    Some(1),
                    Some(0),
                ),
            ],
            PsModuleLogging => vec![
                (
                    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
                    "EnableModuleLogging",
                    Some(1),
                    Some(0),
                ),
                (
                    r"SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging",
                    "EnableModuleLogging",
                    Some(1),
                    Some(0),
                ),
            ],
            RemoteAssistanceOff => vec![
                (
                    r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
                    "fAllowToGetHelp",
                    Some(0),
                    Some(1),
                ),
                (
                    r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
                    "fAllowFullControl",
                    Some(0),
                    Some(1),
                ),
            ],
        }
    }

    /// Windows applies it at the next restart.
    pub fn needs_restart(self) -> bool {
        matches!(
            self,
            HardeningSwitch::SmbSigningRequired | HardeningSwitch::LsaProtection
        )
    }

    fn parse(name: &str) -> Option<HardeningSwitch> {
        HardeningSwitch::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// The `ModuleNames` subkey module logging needs (`*` = `*`), when it is on.
pub const MODULE_NAMES: [&str; 2] = [
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames",
    r"SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging\ModuleNames",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardeningSettings {
    /// Each switch named, with `true` (on) or `false` (explicitly off), in [`HardeningSwitch::ALL`] order.
    pub switches: Vec<(HardeningSwitch, bool)>,
}

impl HardeningSettings {
    pub fn keys(&self) -> Vec<String> {
        self.switches.iter().map(|(s, _)| s.key()).collect()
    }
}

pub(super) fn parse_hardening(s: &Map<String, Value>) -> Result<HardeningSettings, String> {
    let mut switches = Vec::new();
    for (k, v) in s {
        let sw = HardeningSwitch::parse(k).ok_or_else(|| format!("field \"{}\" is not known", short(k)))?;
        match v {
            Value::Null => {}
            Value::Bool(b) => {
                if sw == HardeningSwitch::WdigestOff && !b {
                    return Err("wdigest_off takes only true".into());
                }
                switches.push((sw, *b));
            }
            _ => return Err(format!("{k} must be true or false")),
        }
    }
    if switches.is_empty() {
        return Err("nothing is set".into());
    }
    switches.sort();
    Ok(HardeningSettings { switches })
}

// ---------------------------------------------------------------------------------------- 16.15 restrictions

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Restriction {
    RemovableStorage,
    Camera,
    MicrosoftAccounts,
    ConsumerFeatures,
    DiagnosticData,
    AdvertisingId,
    ActivityHistory,
    Location,
}

impl Restriction {
    pub const ALL: [Restriction; 8] = [
        Restriction::RemovableStorage,
        Restriction::Camera,
        Restriction::MicrosoftAccounts,
        Restriction::ConsumerFeatures,
        Restriction::DiagnosticData,
        Restriction::AdvertisingId,
        Restriction::ActivityHistory,
        Restriction::Location,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Restriction::RemovableStorage => "removable_storage",
            Restriction::Camera => "camera",
            Restriction::MicrosoftAccounts => "microsoft_accounts",
            Restriction::ConsumerFeatures => "consumer_features",
            Restriction::DiagnosticData => "diagnostic_data",
            Restriction::AdvertisingId => "advertising_id",
            Restriction::ActivityHistory => "activity_history",
            Restriction::Location => "location",
        }
    }

    pub fn key(self) -> String {
        format!("restrictions:{}", self.as_str())
    }

    pub fn choices(self) -> &'static [&'static str] {
        match self {
            Restriction::RemovableStorage => &["allowed", "read_only", "blocked"],
            Restriction::Camera => &["allowed", "blocked"],
            Restriction::MicrosoftAccounts => &["allowed", "no_add", "blocked"],
            Restriction::ConsumerFeatures | Restriction::AdvertisingId | Restriction::ActivityHistory => &["off"],
            Restriction::DiagnosticData => &["security", "required", "optional"],
            Restriction::Location => &["off", "allowed"],
        }
    }

    /// The `HKLM` values one choice writes (`REG_DWORD`).
    pub fn values(self, choice: &str) -> Vec<(String, &'static str, u32)> {
        const RS_CLASSES: [&str; 4] = [
            "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
            "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}",
            "{6AC27878-A6FA-4155-BA85-F98F491D4F33}",
            "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}",
        ];
        let p = |s: &str| s.to_string();
        let classes = |v: u32| -> Vec<(String, &'static str, u32)> {
            RS_CLASSES
                .iter()
                .map(|c| (format!(r"{REMOVABLE_STORAGE}\{c}"), "Deny_Write", v))
                .collect()
        };
        match (self, choice) {
            (Restriction::RemovableStorage, "read_only") => classes(1),
            (Restriction::RemovableStorage, "blocked") => vec![(p(REMOVABLE_STORAGE), "Deny_All", 1)],
            (Restriction::RemovableStorage, _) => {
                let mut v = vec![(p(REMOVABLE_STORAGE), "Deny_All", 0)];
                v.extend(classes(0));
                v
            }
            (Restriction::Camera, c) => {
                vec![(
                    p(r"SOFTWARE\Policies\Microsoft\Camera"),
                    "AllowCamera",
                    u32::from(c == "allowed"),
                )]
            }
            (Restriction::MicrosoftAccounts, c) => vec![(
                p(POLICIES_SYSTEM),
                "NoConnectedUser",
                match c {
                    "no_add" => 1,
                    "blocked" => 3,
                    _ => 0,
                },
            )],
            (Restriction::ConsumerFeatures, _) => {
                let k = r"SOFTWARE\Policies\Microsoft\Windows\CloudContent";
                vec![
                    (p(k), "DisableWindowsConsumerFeatures", 1),
                    (p(k), "DisableSoftLanding", 1),
                    (p(k), "DisableCloudOptimizedContent", 1),
                ]
            }
            (Restriction::DiagnosticData, c) => vec![(
                p(r"SOFTWARE\Policies\Microsoft\Windows\DataCollection"),
                "AllowTelemetry",
                match c {
                    "security" => 0,
                    "required" => 1,
                    _ => 3,
                },
            )],
            (Restriction::AdvertisingId, _) => {
                vec![(
                    p(r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo"),
                    "DisabledByGroupPolicy",
                    1,
                )]
            }
            (Restriction::ActivityHistory, _) => {
                let k = r"SOFTWARE\Policies\Microsoft\Windows\System";
                vec![
                    (p(k), "EnableActivityFeed", 0),
                    (p(k), "PublishUserActivities", 0),
                    (p(k), "UploadUserActivities", 0),
                ]
            }
            (Restriction::Location, c) => vec![(
                p(r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"),
                "DisableLocation",
                u32::from(c == "off"),
            )],
        }
    }

    fn parse(name: &str) -> Option<Restriction> {
        Restriction::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictionsSettings {
    /// Each restriction named, with its choice, in [`Restriction::ALL`] order.
    pub fields: Vec<(Restriction, &'static str)>,
}

impl RestrictionsSettings {
    pub fn keys(&self) -> Vec<String> {
        self.fields.iter().map(|(r, _)| r.key()).collect()
    }

    pub fn get(&self, r: Restriction) -> Option<&'static str> {
        self.fields.iter().find(|(x, _)| *x == r).map(|(_, c)| *c)
    }
}

pub(super) fn parse_restrictions(s: &Map<String, Value>) -> Result<RestrictionsSettings, String> {
    let mut fields = Vec::new();
    for (k, v) in s {
        let r = Restriction::parse(k).ok_or_else(|| format!("field \"{}\" is not known", short(k)))?;
        match v {
            Value::Null => {}
            Value::String(c) => {
                let found = r.choices().iter().find(|x| *x == c).ok_or_else(|| {
                    let names: Vec<String> = r.choices().iter().map(|n| format!("\"{n}\"")).collect();
                    format!("{k} must be one of {}", names.join(", "))
                })?;
                fields.push((r, *found));
            }
            _ => return Err(format!("{k} must be a text")),
        }
    }
    if fields.is_empty() {
        return Err("nothing is set".into());
    }
    fields.sort();
    Ok(RestrictionsSettings { fields })
}

// -------------------------------------------------------------------------------------- 16.16 password policy

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordField {
    MinLength,
    MaxAgeDays,
    MinAgeDays,
    History,
    Complexity,
    LockoutThreshold,
    LockoutDurationMinutes,
    LockoutResetMinutes,
}

impl PasswordField {
    pub const ALL: [PasswordField; 8] = [
        PasswordField::MinLength,
        PasswordField::MaxAgeDays,
        PasswordField::MinAgeDays,
        PasswordField::History,
        PasswordField::Complexity,
        PasswordField::LockoutThreshold,
        PasswordField::LockoutDurationMinutes,
        PasswordField::LockoutResetMinutes,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PasswordField::MinLength => "min_length",
            PasswordField::MaxAgeDays => "max_age_days",
            PasswordField::MinAgeDays => "min_age_days",
            PasswordField::History => "history",
            PasswordField::Complexity => "complexity",
            PasswordField::LockoutThreshold => "lockout_threshold",
            PasswordField::LockoutDurationMinutes => "lockout_duration_minutes",
            PasswordField::LockoutResetMinutes => "lockout_reset_minutes",
        }
    }

    pub fn key(self) -> String {
        format!("password:{}", self.as_str())
    }

    fn range(self) -> (u64, u64) {
        match self {
            PasswordField::MinLength => (0, 14),
            PasswordField::MaxAgeDays => (0, 999),
            PasswordField::MinAgeDays => (0, 998),
            PasswordField::History => (0, 24),
            PasswordField::Complexity => (0, 1),
            PasswordField::LockoutThreshold => (0, 999),
            PasswordField::LockoutDurationMinutes => (0, 99_999),
            PasswordField::LockoutResetMinutes => (1, 99_999),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicySettings {
    /// Each field named, with its value as given (`complexity` 1 or 0), in [`PasswordField::ALL`] order.
    pub fields: Vec<(PasswordField, u32)>,
    pub on_domain: OnDomain,
}

impl PasswordPolicySettings {
    pub fn keys(&self) -> Vec<String> {
        self.fields.iter().map(|(f, _)| f.key()).collect()
    }

    pub fn get(&self, f: PasswordField) -> Option<u32> {
        self.fields.iter().find(|(x, _)| *x == f).map(|(_, v)| *v)
    }
}

pub(super) fn parse_password_policy(s: &Map<String, Value>) -> Result<PasswordPolicySettings, String> {
    let mut known: Vec<&str> = PasswordField::ALL.iter().map(|f| f.as_str()).collect();
    known.push("on_domain");
    only(s, &known, "")?;
    let mut fields = Vec::new();
    for f in PasswordField::ALL {
        let v = if f == PasswordField::Complexity {
            opt_flag(s, f.as_str())?.map(u32::from)
        } else {
            let (lo, hi) = f.range();
            number(s, f.as_str(), lo, hi)?.map(|n| n as u32)
        };
        if let Some(v) = v {
            fields.push((f, v));
        }
    }
    let p = PasswordPolicySettings {
        fields,
        on_domain: on_domain(s)?,
    };
    if p.fields.is_empty() {
        return Err("nothing is set".into());
    }
    if let (Some(min), Some(max)) = (p.get(PasswordField::MinAgeDays), p.get(PasswordField::MaxAgeDays)) {
        if max > 0 && min >= max {
            return Err("min_age_days must be below max_age_days".into());
        }
    }
    if let (Some(d), Some(r)) = (
        p.get(PasswordField::LockoutDurationMinutes),
        p.get(PasswordField::LockoutResetMinutes),
    ) {
        if d > 0 && d < r {
            return Err("lockout_duration_minutes must be at least lockout_reset_minutes".into());
        }
    }
    // Locked until an administrator unlocks: that can lock out the built-in Administrator itself (16.16).
    if p.get(PasswordField::LockoutThreshold).is_some_and(|t| t > 0)
        && p.get(PasswordField::LockoutDurationMinutes) == Some(0)
    {
        return Err("lockout_duration_minutes must be at least 1 when lockout_threshold is set".into());
    }
    Ok(p)
}

// ------------------------------------------------------------------------------- 16.17 features and services

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Startup {
    Automatic,
    AutomaticDelayed,
    Manual,
    Disabled,
}

impl Startup {
    pub fn as_str(self) -> &'static str {
        match self {
            Startup::Automatic => "automatic",
            Startup::AutomaticDelayed => "automatic_delayed",
            Startup::Manual => "manual",
            Startup::Disabled => "disabled",
        }
    }

    pub fn parse(t: &str) -> Option<Startup> {
        [
            Startup::Automatic,
            Startup::AutomaticDelayed,
            Startup::Manual,
            Startup::Disabled,
        ]
        .into_iter()
        .find(|s| s.as_str() == t)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWant {
    pub name: String,
    pub startup: Startup,
    /// `Some(true)` running, `Some(false)` stopped, `None` left as it is.
    pub running: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeaturesServicesSettings {
    /// Feature name and whether it is wanted enabled.
    pub features: Vec<(String, bool)>,
    pub services: Vec<ServiceWant>,
}

impl FeaturesServicesSettings {
    pub fn keys(&self) -> Vec<String> {
        self.features
            .iter()
            .map(|(n, _)| format!("feature:{}", n.to_lowercase()))
            .chain(
                self.services
                    .iter()
                    .map(|s| format!("service:{}", s.name.to_lowercase())),
            )
            .collect()
    }
}

/// Services never managed (16.17), compared case-insensitively; and anything starting with `ITKJ`.
pub const SERVICES_NEVER: &[&str] = &[
    "RpcSs",
    "RpcEptMapper",
    "DcomLaunch",
    "PlugPlay",
    "Power",
    "BrokerInfrastructure",
    "SystemEventsBroker",
    "CoreMessagingRegistrar",
    "LSM",
    "SamSs",
    "ProfSvc",
    "EventLog",
    "Winmgmt",
    "Schedule",
    "gpsvc",
    "Dhcp",
    "Dnscache",
    "nsi",
    "NlaSvc",
    "netprofm",
    "WinHttpAutoProxySvc",
    "Wlansvc",
    "WwanSvc",
    "BFE",
    "mpssvc",
    "CryptSvc",
    "KeyIso",
    "wuauserv",
    "UsoSvc",
    "BITS",
    "TrustedInstaller",
    "msiserver",
    "WinDefend",
    "WdNisSvc",
    "Sense",
    "SecurityHealthService",
    "wscsvc",
    "W32Time",
    "tzautoupdate",
    "Appinfo",
    "Wcmsvc",
    "UserManager",
];

/// Why a service may not be managed, or `None`.
pub fn service_refused(name: &str) -> Option<String> {
    if starts_ignore_case(name, "itkj") {
        return Some(format!(
            "{} is part of IT-Kajigger and is never managed here",
            short(name)
        ));
    }
    SERVICES_NEVER
        .iter()
        .find(|s| s.eq_ignore_ascii_case(name))
        .map(|s| format!("{s} is never managed by configurations: the agent or another section depends on it"))
}

/// Why a feature may not be managed, or `None`.
pub fn feature_refused(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("windows-defender") {
        return Some(format!("{} belongs to the antivirus section", short(name)));
    }
    if [
        "microsoftwindowspowershell",
        "microsoftwindowspowershellroot",
        "powershellroot",
        "powershell",
    ]
    .contains(&lower.as_str())
    {
        return Some(format!(
            "{} is never turned off: the agent's scripts need PowerShell",
            short(name)
        ));
    }
    None
}

fn feature_name_ok(n: &str) -> bool {
    (1..=128).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn service_name_ok(n: &str) -> bool {
    (1..=256).contains(&n.chars().count()) && !n.contains('\\') && !n.contains('/') && no_control(n)
}

pub(super) fn parse_features_services(s: &Map<String, Value>) -> Result<FeaturesServicesSettings, String> {
    only(s, &["features", "services"], "")?;
    let mut features: Vec<(String, bool)> = Vec::new();
    if let Some(v) = present(s, "features") {
        let list = v
            .as_array()
            .filter(|l| l.len() <= 50)
            .ok_or("features must list at most 50 features")?;
        for (i, f) in list.iter().enumerate() {
            let f = f
                .as_object()
                .ok_or_else(|| format!("features[{i}] must be an object"))?;
            only(f, &["name", "state"], &format!("features[{i}] "))?;
            let name = text(f, "name")?
                .filter(|n| feature_name_ok(n))
                .ok_or_else(|| format!("features[{i}].name must be 1 to 128 letters, digits, '-', '_', and '.'"))?;
            if let Some(why) = feature_refused(&name) {
                return Err(format!("features[{i}]: {why}"));
            }
            let on = match text(f, "state")?.as_deref() {
                Some("enabled") => true,
                Some("disabled") => false,
                _ => return Err(format!("features[{i}].state must be \"enabled\" or \"disabled\"")),
            };
            if features.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                return Err(format!("features[{i}] names a feature twice"));
            }
            features.push((name, on));
        }
    }
    let mut services: Vec<ServiceWant> = Vec::new();
    if let Some(v) = present(s, "services") {
        let list = v
            .as_array()
            .filter(|l| l.len() <= 100)
            .ok_or("services must list at most 100 services")?;
        for (i, e) in list.iter().enumerate() {
            let e = e
                .as_object()
                .ok_or_else(|| format!("services[{i}] must be an object"))?;
            only(e, &["name", "startup", "status"], &format!("services[{i}] "))?;
            let name = text(e, "name")?
                .filter(|n| service_name_ok(n))
                .ok_or_else(|| format!("services[{i}].name must be a service's key name"))?;
            if let Some(why) = service_refused(&name) {
                return Err(format!("services[{i}]: {why}"));
            }
            let startup = text(e, "startup")?.as_deref().and_then(Startup::parse).ok_or_else(|| {
                format!("services[{i}].startup must be automatic, automatic_delayed, manual, or disabled")
            })?;
            let running = match opt_text(e, "status")?.as_deref() {
                None => None,
                Some("running") => Some(true),
                Some("stopped") => Some(false),
                Some(_) => return Err(format!("services[{i}].status must be \"running\" or \"stopped\"")),
            };
            if services.iter().any(|x| x.name.eq_ignore_ascii_case(&name)) {
                return Err(format!("services[{i}] names a service twice"));
            }
            services.push(ServiceWant { name, startup, running });
        }
    }
    if features.is_empty() && services.is_empty() {
        return Err("at least one feature or service is needed".into());
    }
    Ok(FeaturesServicesSettings { features, services })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn time_rules() {
        let t = parse_time(&obj(json!({ "time_zone": "W. Europe Standard Time",
            "ntp": { "servers": ["ntp.example.com", "10.0.0.1"] } })))
        .unwrap();
        assert_eq!(t.ntp.as_ref().unwrap().interval_minutes, 60);
        assert_eq!(t.keys(), vec!["time:time_zone", "time:ntp"]);
        assert!(parse_time(&obj(json!({ "time_zone": "X", "automatic_time_zone": true }))).is_err());
        assert!(parse_time(&obj(json!({ "time_zone": "Bad/Zone" }))).is_err());
        assert!(parse_time(&obj(json!({ "ntp": { "servers": [] } }))).is_err());
        assert!(parse_time(&obj(json!({ "ntp": { "servers": ["a b"] } }))).is_err());
        assert!(parse_time(&obj(json!({ "ntp": { "servers": ["a"], "interval_minutes": 5 } }))).is_err());
        assert!(parse_time(&obj(json!({}))).is_err());
        assert!(parse_time(&obj(json!({ "time_zone": "UTC", "color": 1 })))
            .unwrap_err()
            .contains("not known"));
    }

    /// Group Policy parts (16.39) arrive as registry items of up to 500 values.
    #[test]
    fn a_registry_item_has_up_to_500_values() {
        let item = |n: usize| {
            let values: Vec<Value> = (0..n)
                .map(|i| json!({ "path": r"SOFTWARE\Acme", "name": format!("v{i}"), "type": "dword", "data": 1 }))
                .collect();
            parse_registry(&obj(json!({ "hive": "machine", "values": values })))
        };
        assert_eq!(item(500).unwrap().keys().len(), 500);
        assert!(item(501).unwrap_err().contains("1 to 500 values"));
        assert!(item(0).is_err());
    }

    #[test]
    fn registry_rules_and_the_never_written_list() {
        let r = parse_registry(&obj(json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\Acme\Client", "name": "Server", "type": "sz", "data": "app" },
            { "path": r"SOFTWARE\Acme\Client", "name": "Big", "type": "qword", "data": "18446744073709551615" },
            { "path": r"SOFTWARE\Acme\Client", "name": "Bin", "type": "binary", "data": "00FF" },
            { "path": r"SOFTWARE\Acme\Client", "name": "Old", "action": "delete" } ] })))
        .unwrap();
        assert_eq!(r.values[1].data, Some(RegValueData::Qword(u64::MAX)));
        assert_eq!(r.values[2].data, Some(RegValueData::Binary(vec![0, 255])));
        assert_eq!(r.values[3].data, None);
        assert_eq!(r.keys()[0], r"registry:hklm:software\acme\client|server");

        for (path, name) in [
            (r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent", "Start"),
            (r"SOFTWARE\ITKJ\JIT", "x"),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "ITKJEndpointAgentTray",
            ),
            (r"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"),
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"),
            (
                r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\itkj-agent.exe",
                "Debugger",
            ),
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"),
            (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "C:\\"),
            (r"SOFTWARE\Classes\CLSID\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}", ""),
            (r"SOFTWARE\Policies\Google\Chrome", "HomepageLocation"),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "LegalNoticeText",
            ),
            (
                r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{x}",
                "NetbiosOptions",
            ),
            (r"SYSTEM\ControlSet001\Services\x", "Start"),
            (r"SAM\SAM", "x"),
            (r"SOFTWARE\..\SAM", "x"),
        ] {
            assert!(registry_refused(path, Some(name), false).is_some(), "{path}\\{name}");
        }
        assert!(registry_refused(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            Some("AutoRestartShell"),
            false
        )
        .is_none());
        // Start types belong to features_services; a service the agent depends on is refused in full.
        assert_eq!(
            registry_refused(r"SYSTEM\CurrentControlSet\Services\Spooler", Some("Start"), false).as_deref(),
            Some("use the features_services type for Start")
        );
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Services\Spooler", Some("DelayedAutostart"), false).is_some());
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Services\Spooler", None, false).is_some());
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Services\Spooler", Some("DisplayName"), false).is_none());
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Services\Spooler\Parameters", Some("Start"), false).is_none());
        for (path, name) in [
            (r"SYSTEM\CurrentControlSet\Services\Dhcp", "ImagePath"),
            (r"SYSTEM\CurrentControlSet\Services\bfe\Parameters", "x"),
            (r"SYSTEM\CurrentControlSet\Services\Appinfo", "Type"),
            (r"system\currentcontrolset\services\MPSSVC\Parameters\PortKeywords", "x"),
            (r"SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent", "ImagePath"),
            (r"SOFTWARE\Policies\Microsoft\WindowsFirewall", "PolicyVersion"),
            (r"SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile", "AllowLocalPolicyMerge"),
            (r"SOFTWARE\WOW6432Node\Policies\Microsoft\WindowsFirewall\DomainProfile", "DefaultOutboundAction"),
            (r"SYSTEM\CurrentControlSet\Control\SecurityProviders", "SecurityProviders"),
        ] {
            assert!(registry_refused(path, Some(name), false).is_some(), "{path}\\{name}");
        }
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Services\Dhcp", Some("Start"), false).is_some());
        assert!(registry_refused(r"SYSTEM\CurrentControlSet\Control\SecurityProviders", None, false).is_some());
        assert_eq!(machine_typed_written(r"SYSTEM\CurrentControlSet\Services\Spooler", Some("Start")), None);
        assert_eq!(machine_typed_written(r"SYSTEM\CurrentControlSet\Services\W32Time", Some("Start")), Some("time"));
        for s in ["Appinfo", "wcmsvc", "UserManager"] {
            assert!(service_refused(s).is_some(), "{s}");
        }
        assert!(registry_refused(r"Software\Classes\CLSID\x", Some(""), true).is_some());
        assert!(registry_refused(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            Some("HideFileExt"),
            true
        )
        .unwrap()
        .contains("explorer"));
        assert!(registry_refused(r"Software\Acme", Some("x"), true).is_none());

        assert!(parse_registry(&obj(json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\A", "name": "x", "type": "dword", "data": 1, "mode": "once" } ] })))
        .is_err());
        assert!(parse_registry(&obj(json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\A", "name": "x", "type": "qword", "data": 1 } ] })))
        .is_err());
        assert!(parse_registry(&obj(json!({ "hive": "machine", "values": [
            { "path": r"SOFTWARE\A", "name": "x", "type": "dword", "data": 1 },
            { "path": r"software\a", "name": "X", "action": "delete" } ] })))
        .is_err());
    }

    #[test]
    fn script_power_lock_and_accounts_rules() {
        let s = parse_script(&obj(
            json!({ "run_as": "user", "language": "powershell", "detect": "exit 0" }),
        ))
        .unwrap();
        assert!(s.user && !s.daily && s.timeout_seconds == 300 && s.fix.is_none());
        assert!(parse_script(&obj(json!({ "run_as": "system", "language": "cmd", "detect": "x" }))).is_err());
        assert!(parse_script(&obj(
            json!({ "run_as": "system", "language": "powershell", "detect": "x",
            "skip_admins": true })
        ))
        .is_err());

        let p = parse_power(&obj(
            json!({ "plan": "balanced", "dc": { "sleep_minutes": 15, "lid": "sleep" } }),
        ))
        .unwrap();
        assert_eq!(p.keys(), vec!["power:plan", "power:dc.sleep_minutes", "power:dc.lid"]);
        assert_eq!(p.values[0].value, 900);
        assert!(parse_power(&obj(json!({ "ac": { "sleep_minutes": 2000 } }))).is_err());

        let l = parse_screen_lock(&obj(json!({ "banner": { "title": "A", "text": "one\ntwo" } }))).unwrap();
        assert_eq!(l.banner.unwrap().1, "one\r\ntwo");
        assert!(parse_screen_lock(&obj(json!({ "banner": { "title": "A" } }))).is_err());

        assert!(parse_local_accounts(&obj(json!({ "administrator": { "rename_to": "acme-admin" } }))).is_ok());
        for bad in ["Admin[1]", "Administrator", "...", "averyveryverylongname1"] {
            assert!(
                parse_local_accounts(&obj(json!({ "administrator": { "rename_to": bad } }))).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn explorer_hardening_restrictions_password_and_services_rules() {
        let e = parse_explorer(&obj(json!({ "values": {
            "file_extensions": { "value": true }, "hidden_files": { "value": false, "mode": "enforce" },
            "launch_to": { "value": "this_pc" }, "desktop_this_pc": { "value": true } } })))
        .unwrap();
        let data: Vec<u32> = e.values.iter().map(|v| v.data).collect();
        assert_eq!(data, vec![0, 2, 1, 0]);
        assert!(parse_explorer(&obj(json!({ "values": { "nav_bogus": { "value": true } } }))).is_err());

        let h = parse_hardening(&obj(
            json!({ "smb1_off": true, "llmnr_off": false, "lsa_protection": null }),
        ))
        .unwrap();
        assert_eq!(h.keys(), vec!["feature:smb1protocol", "hardening:llmnr_off"]);
        assert!(parse_hardening(&obj(json!({ "wdigest_off": false }))).is_err());
        assert!(parse_hardening(&obj(json!({ "smb3_off": true }))).is_err());

        let r = parse_restrictions(&obj(json!({ "removable_storage": "read_only", "camera": "blocked" }))).unwrap();
        assert_eq!(r.get(Restriction::Camera), Some("blocked"));
        assert_eq!(Restriction::RemovableStorage.values("read_only").len(), 4);
        assert!(parse_restrictions(&obj(json!({ "camera": "maybe" }))).is_err());

        assert!(parse_password_policy(&obj(json!({ "min_length": 12, "complexity": true }))).is_ok());
        assert!(parse_password_policy(&obj(json!({ "min_length": 15 }))).is_err());
        assert!(parse_password_policy(&obj(json!({ "max_age_days": 30, "min_age_days": 30 }))).is_err());
        assert!(parse_password_policy(&obj(
            json!({ "lockout_duration_minutes": 5, "lockout_reset_minutes": 10 })
        ))
        .is_err());

        let f = parse_features_services(&obj(
            json!({ "features": [{ "name": "TelnetClient", "state": "disabled" }],
            "services": [{ "name": "Spooler", "startup": "disabled", "status": "stopped" }] }),
        ))
        .unwrap();
        assert_eq!(f.keys(), vec!["feature:telnetclient", "service:spooler"]);
        for bad in [
            "ITKJEndpointAgent",
            "itkj-remote",
            "rpcss",
            "Wlansvc",
            "W32Time",
            "WinDefend",
        ] {
            assert!(
                parse_features_services(&obj(json!({ "services": [{ "name": bad, "startup": "disabled" }] }))).is_err(),
                "{bad}"
            );
        }
        assert!(parse_features_services(&obj(
            json!({ "features": [{ "name": "Windows-Defender-Gui", "state": "disabled" }] })
        ))
        .is_err());
        assert!(parse_features_services(&obj(
            json!({ "features": [{ "name": "MicrosoftWindowsPowerShellV2Root", "state": "disabled" }] })
        ))
        .is_ok());
    }

    /// The fourth byte of these names lies inside a letter: they are compared like any other name.
    #[test]
    fn names_with_letters_outside_ascii_are_read() {
        for name in ["Menü", "Café", "Größe", "名前", "АСУ", "ab€", "ü"] {
            let r = parse_registry(&obj(json!({ "hive": "machine", "values": [
                { "path": format!(r"SOFTWARE\Acme\{name}"), "name": name, "type": "sz", "data": name } ] })))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(r.values.len(), 1);
            let f = parse_features_services(&obj(
                json!({ "services": [{ "name": name, "startup": "manual" }] }),
            ))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(f.services[0].name, name);
        }
        // What starts with the product's letters stays refused, whatever follows them.
        for name in ["ITKJü", "itkj名前"] {
            assert!(service_refused(name).is_some(), "{name}");
            let value = json!({ "path": r"SOFTWARE\Acme", "name": name, "type": "sz", "data": "x" });
            assert!(parse_registry(&obj(json!({ "hive": "machine", "values": [value] }))).is_err(), "{name}");
        }
    }
}
