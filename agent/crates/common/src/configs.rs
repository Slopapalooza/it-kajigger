//! Configurations (protocol section 16): the policy section `configurations`, the rules each item must meet, its
//! conflict keys, and the shapes the agent reports.
//!
//! The section is read leniently: a section that cannot be read at all counts as absent (the agent changes
//! nothing), and an item whose settings break the rules is kept as a failed item, so the other items still apply.
//! The rules here are the same the server applies (`docs/api/rmm.md`, Configurations); the agent checks again
//! because it never trusts what it is sent.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

mod stage2;
pub use stage2::*;
mod stage3;
pub use stage3::*;
mod firefox;
pub use firefox::*;
mod firewall_profiles;
pub use firewall_profiles::*;
mod background_activity;
pub use background_activity::*;
pub mod x509;

/// The capability for the whole feature, and one per type.
pub const CAPABILITY: &str = "configurations";
pub const CAPABILITY_WIFI: &str = "config.wifi";
pub const CAPABILITY_BROWSER: &str = "config.browser";
pub const CAPABILITY_TASKBAR: &str = "config.taskbar";
/// The stage 2 types (16.5).
pub const CAPABILITIES_STAGE2: [&str; 12] = [
    "config.time",
    "config.registry",
    "config.script",
    "config.power",
    "config.screen_lock",
    "config.wallpaper",
    "config.local_accounts",
    "config.explorer",
    "config.hardening",
    "config.restrictions",
    "config.password_policy",
    "config.features_services",
];

/// Report-only items (16.38): a mode of every type, not a type.
pub const CAPABILITY_REPORT: &str = "config.report";
/// `mode` of a report-only item, in the policy and in the report.
pub const MODE_REPORT: &str = "report";

/// Longest `name` of an item.
pub const MAX_NAME_CHARS: usize = 200;
/// Longest `detail` in the report.
pub const MAX_DETAIL_CHARS: usize = 500;
/// Most warnings per item, and the longest one.
pub const MAX_WARNINGS: usize = 10;
pub const MAX_WARNING_CHARS: usize = 300;
/// Most `keys` and `users` per reported item.
pub const MAX_REPORT_KEYS: usize = 200;
pub const MAX_REPORT_USERS: usize = 100;
/// Most items the agent reads from one section; the rest are ignored (and logged).
pub const MAX_ITEMS: usize = 500;
/// Most entries in one item's `skip`.
pub const MAX_SKIP: usize = 1000;

/// Wi-Fi limits (16.2).
pub const MAX_SSID_BYTES: usize = 32;
/// Browser limits (16.3).
pub const MAX_BROWSER_POLICIES: usize = 200;
pub const MAX_POLICY_TEXT_CHARS: usize = 8192;
pub const MAX_POLICY_LIST: usize = 1000;
pub const MAX_POLICY_LIST_ITEM_CHARS: usize = 2048;

/// Where an item is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Machine,
    User,
}

/// The policy section `configurations` as the agent read it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ConfigurationsPolicy {
    /// Strongest first, as sent.
    pub items: Vec<ConfigItem>,
    /// Why entries were left out entirely (no usable `id` or `revision`, or past [`MAX_ITEMS`]); for the log only.
    pub ignored: Vec<String>,
}

/// One item as sent: one part of a configuration (a named bundle of parts of different types).
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigItem {
    /// The part's ID, unique across all configurations and stable across edits.
    pub id: i64,
    /// The configuration (bundle) the part belongs to; 0 when it was not sent (the item is then `failed`).
    pub configuration_id: i64,
    /// The bundle's revision.
    pub revision: i64,
    /// The type as sent (also an unknown one).
    pub type_name: String,
    pub name: String,
    pub secret_version: i64,
    /// Conflict keys a stronger configuration sets (compared case-insensitively).
    pub skip: BTreeSet<String>,
    /// `mode: "report"` (16.38): the agent says what differs and changes nothing.
    pub report: bool,
    /// The checked settings, or why they cannot be used (the item is then reported `failed` and changes nothing).
    pub body: Result<ConfigBody, String>,
}

impl ConfigItem {
    /// Whether this item leaves `key` to a stronger configuration.
    pub fn skips(&self, key: &str) -> bool {
        self.skip.contains(&key.to_lowercase())
    }

    pub fn scope(&self) -> Scope {
        match &self.body {
            Ok(b) => b.scope(),
            Err(_) => Scope::Machine,
        }
    }
}

/// The settings of a known type.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigBody {
    Wifi(WifiSettings),
    Browser(BrowserSettings),
    Taskbar(TaskbarSettings),
    Time(TimeSettings),
    Registry(RegistrySettings),
    Script(ScriptSettings),
    Power(PowerSettings),
    ScreenLock(ScreenLockSettings),
    Wallpaper(WallpaperSettings),
    LocalAccounts(LocalAccountsSettings),
    Explorer(ExplorerSettings),
    Hardening(HardeningSettings),
    Restrictions(RestrictionsSettings),
    PasswordPolicy(PasswordPolicySettings),
    FeaturesServices(FeaturesServicesSettings),
    DomainJoin(DomainJoinSettings),
    DeviceName(DeviceNameSettings),
    AdminPassword(AdminPasswordSettings),
    LocalGroups(LocalGroupsSettings),
    MappedDrives(MappedDrivesSettings),
    Printers(PrintersSettings),
    Certificates(CertificatesSettings),
    FirewallRules(FirewallRulesSettings),
    Vpn(VpnSettings),
    OneDrive(OneDriveSettings),
    RemoteDesktop(RemoteDesktopSettings),
    Office(OfficeSettings),
    Firefox(FirefoxSettings),
    FirewallProfiles(FirewallProfilesSettings),
    BackgroundActivity(BackgroundActivitySettings),
}

impl ConfigBody {
    pub fn type_name(&self) -> &'static str {
        match self {
            ConfigBody::Wifi(_) => "wifi",
            ConfigBody::Browser(_) => "browser",
            ConfigBody::Taskbar(_) => "taskbar",
            ConfigBody::Time(_) => "time",
            ConfigBody::Registry(_) => "registry",
            ConfigBody::Script(_) => "script",
            ConfigBody::Power(_) => "power",
            ConfigBody::ScreenLock(_) => "screen_lock",
            ConfigBody::Wallpaper(_) => "wallpaper",
            ConfigBody::LocalAccounts(_) => "local_accounts",
            ConfigBody::Explorer(_) => "explorer",
            ConfigBody::Hardening(_) => "hardening",
            ConfigBody::Restrictions(_) => "restrictions",
            ConfigBody::PasswordPolicy(_) => "password_policy",
            ConfigBody::FeaturesServices(_) => "features_services",
            ConfigBody::DomainJoin(_) => "domain_join",
            ConfigBody::DeviceName(_) => "device_name",
            ConfigBody::AdminPassword(_) => "admin_password",
            ConfigBody::LocalGroups(_) => "local_groups",
            ConfigBody::MappedDrives(_) => "mapped_drives",
            ConfigBody::Printers(_) => "printers",
            ConfigBody::Certificates(_) => "certificates",
            ConfigBody::FirewallRules(_) => "firewall_rules",
            ConfigBody::Vpn(_) => "vpn",
            ConfigBody::OneDrive(_) => "onedrive",
            ConfigBody::RemoteDesktop(_) => "remote_desktop",
            ConfigBody::Office(_) => "office",
            ConfigBody::Firefox(_) => "firefox",
            ConfigBody::FirewallProfiles(_) => "firewall_profiles",
            ConfigBody::BackgroundActivity(_) => "background_activity",
        }
    }

    /// Where the item applies (16.5): fixed per type, or decided by `hive`, `run_as`, or `desktop`.
    pub fn scope(&self) -> Scope {
        match self {
            ConfigBody::Taskbar(_) | ConfigBody::Explorer(_) | ConfigBody::MappedDrives(_) => Scope::User,
            ConfigBody::Office(o) if o.user() => Scope::User,
            ConfigBody::Registry(r) if r.user => Scope::User,
            ConfigBody::Script(s) if s.user => Scope::User,
            ConfigBody::Wallpaper(w) if w.desktop.is_some() => Scope::User,
            _ => Scope::Machine,
        }
    }

    /// The item's conflict keys, in lowercase (16.2 to 16.4).
    pub fn keys(&self) -> Vec<String> {
        match self {
            ConfigBody::Wifi(w) => vec![w.key()],
            ConfigBody::Browser(b) => b
                .policies
                .iter()
                .flat_map(|p| p.browsers.iter().map(move |browser| policy_key(*browser, &p.name)))
                .collect(),
            ConfigBody::Taskbar(t) => t.values.iter().map(|v| v.setting.key()).collect(),
            ConfigBody::Time(t) => t.keys(),
            ConfigBody::Registry(r) => r.keys(),
            // A check-and-fix part's key is its own (16.8); the item knows its ID.
            ConfigBody::Script(_) => Vec::new(),
            ConfigBody::Power(p) => p.keys(),
            ConfigBody::ScreenLock(l) => l.keys(),
            ConfigBody::Wallpaper(w) => w.keys(),
            ConfigBody::LocalAccounts(a) => a.keys(),
            ConfigBody::Explorer(e) => e.keys(),
            ConfigBody::Hardening(h) => h.keys(),
            ConfigBody::Restrictions(r) => r.keys(),
            ConfigBody::PasswordPolicy(p) => p.keys(),
            ConfigBody::FeaturesServices(f) => f.keys(),
            ConfigBody::DomainJoin(_) => vec![DOMAIN_JOIN_KEY.into()],
            ConfigBody::DeviceName(_) => vec![DEVICE_NAME_KEY.into()],
            ConfigBody::AdminPassword(a) => vec![a.key()],
            ConfigBody::LocalGroups(g) => g.keys(),
            ConfigBody::MappedDrives(d) => d.drives.iter().map(Drive::key).collect(),
            ConfigBody::Printers(p) => p.keys(),
            ConfigBody::Certificates(c) => c.certificates.iter().map(Certificate::key).collect(),
            // Firewall rules never conflict (16.27): their keys hold the part's ID, which the item knows.
            ConfigBody::FirewallRules(_) => Vec::new(),
            ConfigBody::Vpn(v) => vec![v.key()],
            ConfigBody::OneDrive(o) => o.keys(),
            ConfigBody::RemoteDesktop(r) => r.keys(),
            ConfigBody::Office(o) => o.keys(),
            ConfigBody::Firefox(f) => f.keys(),
            ConfigBody::FirewallProfiles(f) => f.keys(),
            ConfigBody::BackgroundActivity(b) => b.keys(),
        }
    }
}

// ------------------------------------------------------------------------------------------------------------ Wi-Fi

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiSecurity {
    Wpa2Personal,
    Wpa3Personal,
    Open,
    /// Stage 3 (16.26).
    Wpa2Enterprise,
    Wpa3Enterprise,
}

impl WifiSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            WifiSecurity::Wpa2Personal => "wpa2_personal",
            WifiSecurity::Wpa3Personal => "wpa3_personal",
            WifiSecurity::Open => "open",
            WifiSecurity::Wpa2Enterprise => "wpa2_enterprise",
            WifiSecurity::Wpa3Enterprise => "wpa3_enterprise",
        }
    }
    /// The profile's `authentication` and `encryption`.
    pub fn auth_encryption(self) -> (&'static str, &'static str) {
        match self {
            WifiSecurity::Wpa2Personal => ("WPA2PSK", "AES"),
            WifiSecurity::Wpa3Personal => ("WPA3SAE", "AES"),
            WifiSecurity::Open => ("open", "none"),
            WifiSecurity::Wpa2Enterprise => ("WPA2", "AES"),
            WifiSecurity::Wpa3Enterprise => ("WPA3ENT", "AES"),
        }
    }
    pub fn needs_password(self) -> bool {
        matches!(self, WifiSecurity::Wpa2Personal | WifiSecurity::Wpa3Personal)
    }
    pub fn enterprise(self) -> bool {
        matches!(self, WifiSecurity::Wpa2Enterprise | WifiSecurity::Wpa3Enterprise)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiSettings {
    pub ssid: String,
    pub security: WifiSecurity,
    pub auto_connect: bool,
    pub hidden: bool,
    /// Enterprise security only (16.26).
    pub eap: Option<Eap>,
}

impl WifiSettings {
    pub fn key(&self) -> String {
        format!("wifi:{}", self.ssid.to_lowercase())
    }
}

/// Whether a Wi-Fi password meets 16.2: 8 to 63 printable ASCII characters, or exactly 64 hex digits.
pub fn wifi_password_ok(password: &str) -> bool {
    let printable = password.bytes().all(|b| (0x20..=0x7e).contains(&b));
    (printable && (8..=63).contains(&password.len()))
        || (password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a password is the 64-hex-digit form (a `networkKey` rather than a `passPhrase`).
pub fn wifi_password_is_key(password: &str) -> bool {
    password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_wifi(s: &Map<String, Value>) -> Result<WifiSettings, String> {
    let ssid = text(s, "ssid")?.ok_or("ssid is missing")?;
    if ssid.is_empty() || ssid.len() > MAX_SSID_BYTES {
        return Err(format!("ssid must be 1 to {MAX_SSID_BYTES} bytes"));
    }
    if ssid.chars().any(char::is_control) {
        return Err("ssid holds a control character".into());
    }
    let security = match text(s, "security")?.as_deref() {
        Some("wpa2_personal") => WifiSecurity::Wpa2Personal,
        Some("wpa3_personal") => WifiSecurity::Wpa3Personal,
        Some("open") => WifiSecurity::Open,
        Some("wpa2_enterprise") => WifiSecurity::Wpa2Enterprise,
        Some("wpa3_enterprise") => WifiSecurity::Wpa3Enterprise,
        Some(other) => return Err(format!("security \"{}\" is not known", short(other))),
        None => return Err("security is missing".into()),
    };
    let eap = if security.enterprise() {
        Some(stage3::parse_eap(s)?)
    } else if s.get("eap").is_some_and(|e| !e.is_null()) {
        return Err("eap goes with enterprise security only".into());
    } else {
        None
    };
    Ok(WifiSettings {
        ssid,
        security,
        auto_connect: flag(s, "auto_connect")?.unwrap_or(true),
        hidden: flag(s, "hidden")?.unwrap_or(false),
        eap,
    })
}

// ---------------------------------------------------------------------------------------------------------- browser

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
}

impl Browser {
    pub const ALL: [Browser; 3] = [Browser::Chrome, Browser::Edge, Browser::Brave];

    fn parse(name: &str) -> Option<Browser> {
        Browser::ALL.into_iter().find(|b| b.as_str() == name)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Brave => "brave",
        }
    }
    /// The policy key under `HKLM` (16.3).
    pub fn policy_key(self) -> &'static str {
        match self {
            Browser::Chrome => r"SOFTWARE\Policies\Google\Chrome",
            Browser::Edge => r"SOFTWARE\Policies\Microsoft\Edge",
            Browser::Brave => r"SOFTWARE\Policies\BraveSoftware\Brave",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Browser::Chrome => "Chrome",
            Browser::Edge => "Edge",
            Browser::Brave => "Brave",
        }
    }
}

/// `<browser>:<name>` in lowercase.
pub fn policy_key(browser: Browser, name: &str) -> String {
    format!("{}:{}", browser.as_str(), name.to_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLevel {
    Mandatory,
    Recommended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyValue {
    Text(String),
    Number(u32),
    Bool(bool),
    List(Vec<String>),
    /// An object or a list of objects, as compact JSON (Firefox only, 16.36).
    Json(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPolicy {
    pub name: String,
    pub value: PolicyValue,
    pub level: PolicyLevel,
    /// The browsers this entry is written for: the entry's own `browsers`, or all of the item's when absent.
    pub browsers: Vec<Browser>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSettings {
    /// Without repeats, in a fixed order.
    pub browsers: Vec<Browser>,
    pub policies: Vec<BrowserPolicy>,
}

/// A policy name: a letter, then letters and digits, at most 100 in all. `Recommended` is refused: a list policy of
/// that name would be the `Recommended` key itself, and writing it would replace every recommended policy.
fn policy_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && name.len() <= 100
        && chars.all(|c| c.is_ascii_alphanumeric())
        && !name.eq_ignore_ascii_case("Recommended")
}

/// A policy's value: a text, a whole number, `true`/`false`, or a list of texts.
fn policy_value(name: &str, value: Option<&Value>) -> Result<PolicyValue, String> {
    Ok(match value {
        Some(Value::String(t)) => {
            if t.chars().count() > MAX_POLICY_TEXT_CHARS || t.contains('\0') {
                return Err(format!("{name}: the text is too long or holds NUL"));
            }
            PolicyValue::Text(t.clone())
        }
        Some(Value::Bool(b)) => PolicyValue::Bool(*b),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) if v <= u64::from(u32::MAX) => PolicyValue::Number(v as u32),
            _ => return Err(format!("{name}: the number must be a whole number from 0 to 4294967295")),
        },
        Some(Value::Array(items)) => {
            if items.is_empty() || items.len() > MAX_POLICY_LIST {
                return Err(format!("{name}: the list must hold 1 to {MAX_POLICY_LIST} texts"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(t) if t.chars().count() <= MAX_POLICY_LIST_ITEM_CHARS && !t.contains('\0') => {
                        out.push(t.to_string())
                    }
                    _ => {
                        return Err(format!(
                            "{name}: every list entry must be a text of at most {MAX_POLICY_LIST_ITEM_CHARS} characters without NUL"
                        ))
                    }
                }
            }
            PolicyValue::List(out)
        }
        Some(_) => return Err(format!("{name}: the value has a type that is not allowed")),
        None => return Err(format!("{name}: the value is missing")),
    })
}

fn parse_browser(s: &Map<String, Value>) -> Result<BrowserSettings, String> {
    let mut browsers = BTreeSet::new();
    match s.get("browsers") {
        Some(Value::Array(list)) => {
            for b in list {
                let b = b.as_str().ok_or("browsers must be a list of texts")?;
                browsers.insert(Browser::parse(b).ok_or_else(|| format!("browser \"{}\" is not known", short(b)))?);
            }
        }
        Some(_) => return Err("browsers must be a list".into()),
        None => {}
    }
    if browsers.is_empty() {
        return Err("browsers is empty".into());
    }
    let list = match s.get("policies") {
        Some(Value::Array(list)) => list,
        Some(_) => return Err("policies must be a list".into()),
        None => return Err("policies is missing".into()),
    };
    if list.is_empty() || list.len() > MAX_BROWSER_POLICIES {
        return Err(format!("policies must hold 1 to {MAX_BROWSER_POLICIES} entries"));
    }
    let mut seen = BTreeSet::new();
    let mut policies = Vec::with_capacity(list.len());
    for (i, entry) in list.iter().enumerate() {
        let entry = entry.as_object().ok_or_else(|| format!("policies[{i}] is not an object"))?;
        let name = text(entry, "name")?.ok_or_else(|| format!("policies[{i}].name is missing"))?;
        if !policy_name_ok(&name) {
            return Err(format!("policies[{i}].name \"{}\" is not a policy name", short(&name)));
        }
        let entry_browsers: Vec<Browser> = match entry.get("browsers") {
            None => browsers.iter().copied().collect(),
            Some(Value::Array(list)) => {
                let mut own = BTreeSet::new();
                for b in list {
                    let b = b
                        .as_str()
                        .and_then(Browser::parse)
                        .ok_or_else(|| format!("{name}: browsers must name chrome, edge, or brave"))?;
                    if !browsers.contains(&b) {
                        return Err(format!("{name}: browser {} is not one of the item's browsers", b.as_str()));
                    }
                    own.insert(b);
                }
                if own.is_empty() {
                    return Err(format!("{name}: browsers is empty"));
                }
                own.into_iter().collect()
            }
            Some(_) => return Err(format!("{name}: browsers must be a list")),
        };
        for b in &entry_browsers {
            if !seen.insert(policy_key(*b, &name)) {
                return Err(format!("policy {name} is listed twice for {}", b.label()));
            }
        }
        let value = policy_value(&name, entry.get("value"))?;
        let level = match text(entry, "level")?.as_deref() {
            None | Some("mandatory") => PolicyLevel::Mandatory,
            Some("recommended") => PolicyLevel::Recommended,
            Some(other) => return Err(format!("{name}: level \"{}\" is not known", short(other))),
        };
        policies.push(BrowserPolicy {
            name,
            value,
            level,
            browsers: entry_browsers,
        });
    }
    Ok(BrowserSettings {
        browsers: browsers.into_iter().collect(),
        policies,
    })
}

// ---------------------------------------------------------------------------------------------------------- taskbar

/// The taskbar values of 16.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskbarSetting {
    StartAlignment,
    Search,
    TaskView,
    Widgets,
    Copilot,
    StartRecentFiles,
}

impl TaskbarSetting {
    pub const ALL: [TaskbarSetting; 6] = [
        TaskbarSetting::StartAlignment,
        TaskbarSetting::Search,
        TaskbarSetting::TaskView,
        TaskbarSetting::Widgets,
        TaskbarSetting::Copilot,
        TaskbarSetting::StartRecentFiles,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarSetting::StartAlignment => "start_alignment",
            TaskbarSetting::Search => "search",
            TaskbarSetting::TaskView => "task_view",
            TaskbarSetting::Widgets => "widgets",
            TaskbarSetting::Copilot => "copilot",
            TaskbarSetting::StartRecentFiles => "start_recent_files",
        }
    }

    pub fn key(self) -> String {
        format!("taskbar:{}", self.as_str())
    }

    /// The key under the user's `Software\Microsoft\Windows\CurrentVersion` and the value name (16.4).
    pub fn location(self) -> (&'static str, &'static str) {
        match self {
            TaskbarSetting::StartAlignment => (r"Explorer\Advanced", "TaskbarAl"),
            TaskbarSetting::Search => ("Search", "SearchboxTaskbarMode"),
            TaskbarSetting::TaskView => (r"Explorer\Advanced", "ShowTaskViewButton"),
            TaskbarSetting::Widgets => (r"Explorer\Advanced", "TaskbarDa"),
            TaskbarSetting::Copilot => (r"Explorer\Advanced", "ShowCopilotButton"),
            TaskbarSetting::StartRecentFiles => (r"Explorer\Advanced", "Start_TrackDocs"),
        }
    }

    fn parse(name: &str) -> Option<TaskbarSetting> {
        TaskbarSetting::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskbarMode {
    Once,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskbarValue {
    pub setting: TaskbarSetting,
    /// The `REG_DWORD` data to write.
    pub data: u32,
    pub mode: TaskbarMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskbarSettings {
    pub skip_admins: bool,
    /// In the order of [`TaskbarSetting::ALL`].
    pub values: Vec<TaskbarValue>,
}

fn parse_taskbar(s: &Map<String, Value>) -> Result<TaskbarSettings, String> {
    let skip_admins = flag(s, "skip_admins")?.unwrap_or(false);
    let values = match s.get("values") {
        Some(Value::Object(v)) => v,
        Some(_) => return Err("values must be an object".into()),
        None => return Err("values is missing".into()),
    };
    let mut out = Vec::new();
    for (key, entry) in values {
        let setting =
            TaskbarSetting::parse(key).ok_or_else(|| format!("taskbar setting \"{}\" is not known", short(key)))?;
        let entry = entry.as_object().ok_or_else(|| format!("{key} must be an object"))?;
        let value = entry.get("value").ok_or_else(|| format!("{key}.value is missing"))?;
        let data = match setting {
            TaskbarSetting::StartAlignment => match value.as_str() {
                Some("left") => 0,
                Some("center") => 1,
                _ => return Err(format!("{key}.value must be \"left\" or \"center\"")),
            },
            TaskbarSetting::Search => match value.as_str() {
                Some("hidden") => 0,
                Some("icon") => 1,
                Some("box") => 2,
                Some("icon_label") => 3,
                _ => return Err(format!("{key}.value must be \"hidden\", \"icon\", \"box\", or \"icon_label\"")),
            },
            _ => match value.as_bool() {
                Some(b) => u32::from(b),
                None => return Err(format!("{key}.value must be true or false")),
            },
        };
        let mode = match text(entry, "mode")?.as_deref() {
            None | Some("once") => TaskbarMode::Once,
            Some("enforce") => TaskbarMode::Enforce,
            Some(other) => return Err(format!("{key}.mode \"{}\" is not known", short(other))),
        };
        out.push(TaskbarValue { setting, data, mode });
    }
    if out.is_empty() {
        return Err("values is empty".into());
    }
    out.sort_by_key(|v| v.setting);
    Ok(TaskbarSettings {
        skip_admins,
        values: out,
    })
}

// ---------------------------------------------------------------------------------------------------------- section

/// Reads the section. `Err` when it cannot be read at all (it then counts as absent).
pub fn parse_section(v: &Value) -> Result<ConfigurationsPolicy, String> {
    let section = v.as_object().ok_or("the section is not an object")?;
    let items = match section.get("items") {
        Some(Value::Array(items)) => items,
        None => return Ok(ConfigurationsPolicy::default()),
        Some(_) => return Err("items is not a list".into()),
    };
    let mut out = ConfigurationsPolicy::default();
    let mut ids = BTreeSet::new();
    for (i, raw) in items.iter().enumerate() {
        if out.items.len() >= MAX_ITEMS {
            out.ignored.push(format!("items past the first {MAX_ITEMS} were ignored"));
            break;
        }
        let Some(obj) = raw.as_object() else {
            out.ignored.push(format!("items[{i}] is not an object"));
            continue;
        };
        let id = obj.get("id").and_then(Value::as_i64).filter(|n| *n > 0);
        let revision = obj.get("revision").and_then(Value::as_i64).filter(|n| *n > 0);
        let (Some(id), Some(revision)) = (id, revision) else {
            out.ignored.push(format!("items[{i}] has no usable id or revision"));
            continue;
        };
        if !ids.insert(id) {
            out.ignored.push(format!("item {id} is listed twice; the first one counts"));
            continue;
        }
        out.items.push(parse_item(id, revision, obj));
    }
    Ok(out)
}

fn parse_item(id: i64, revision: i64, obj: &Map<String, Value>) -> ConfigItem {
    let type_name = obj.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    let shown_name = crate::validate::clean_text(name, MAX_NAME_CHARS, false);
    let configuration_id = obj.get("configuration_id").and_then(Value::as_i64).filter(|n| *n > 0);
    let mut item = ConfigItem {
        id,
        configuration_id: configuration_id.unwrap_or(0),
        revision,
        type_name: crate::validate::clean_text(&type_name, 40, false),
        name: shown_name,
        secret_version: 0,
        skip: BTreeSet::new(),
        report: obj.get("mode").and_then(Value::as_str) == Some(MODE_REPORT),
        body: Err(String::new()),
    };
    item.body = (|| {
        // An unknown mode fails the item: it might mean "change nothing", so nothing is changed.
        match obj.get("mode") {
            None | Some(Value::Null) => {}
            Some(m) if matches!(m.as_str(), Some("apply" | MODE_REPORT)) => {}
            Some(m) => return Err(format!("mode \"{}\" is not known", short(m.as_str().unwrap_or("")))),
        }
        if configuration_id.is_none() {
            return Err("configuration_id is missing or not a positive whole number".into());
        }
        if name.chars().count() > MAX_NAME_CHARS {
            return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
        }
        match obj.get("secret_version") {
            None => {}
            Some(v) => match v.as_i64() {
                Some(n) if n >= 0 => item.secret_version = n,
                _ => return Err("secret_version must be a whole number of 0 or more".into()),
            },
        }
        match obj.get("skip") {
            None => {}
            Some(Value::Array(list)) if list.len() <= MAX_SKIP => {
                for k in list {
                    let k = k.as_str().ok_or("skip must be a list of texts")?;
                    item.skip.insert(k.to_lowercase());
                }
            }
            Some(_) => return Err(format!("skip must be a list of at most {MAX_SKIP} texts")),
        }
        let empty = Map::new();
        let settings = match obj.get("settings") {
            Some(Value::Object(s)) => s,
            None => &empty,
            Some(_) => return Err("settings is not an object".into()),
        };
        let body = match type_name.as_str() {
            "wifi" => ConfigBody::Wifi(parse_wifi(settings)?),
            "browser" => ConfigBody::Browser(parse_browser(settings)?),
            "taskbar" => ConfigBody::Taskbar(parse_taskbar(settings)?),
            "time" => ConfigBody::Time(stage2::parse_time(settings)?),
            "registry" => ConfigBody::Registry(stage2::parse_registry(settings)?),
            "script" => ConfigBody::Script(stage2::parse_script(settings)?),
            "power" => ConfigBody::Power(stage2::parse_power(settings)?),
            "screen_lock" => ConfigBody::ScreenLock(stage2::parse_screen_lock(settings)?),
            "wallpaper" => ConfigBody::Wallpaper(stage2::parse_wallpaper(settings)?),
            "local_accounts" => ConfigBody::LocalAccounts(stage2::parse_local_accounts(settings)?),
            "explorer" => ConfigBody::Explorer(stage2::parse_explorer(settings)?),
            "hardening" => ConfigBody::Hardening(stage2::parse_hardening(settings)?),
            "restrictions" => ConfigBody::Restrictions(stage2::parse_restrictions(settings)?),
            "password_policy" => ConfigBody::PasswordPolicy(stage2::parse_password_policy(settings)?),
            "features_services" => ConfigBody::FeaturesServices(stage2::parse_features_services(settings)?),
            "domain_join" => ConfigBody::DomainJoin(stage3::parse_domain_join(settings)?),
            "device_name" => ConfigBody::DeviceName(stage3::parse_device_name(settings)?),
            "admin_password" => ConfigBody::AdminPassword(stage3::parse_admin_password(settings)?),
            "local_groups" => ConfigBody::LocalGroups(stage3::parse_local_groups(settings)?),
            "mapped_drives" => ConfigBody::MappedDrives(stage3::parse_mapped_drives(settings)?),
            "printers" => ConfigBody::Printers(stage3::parse_printers(settings)?),
            "certificates" => ConfigBody::Certificates(stage3::parse_certificates(settings)?),
            "firewall_rules" => ConfigBody::FirewallRules(stage3::parse_firewall_rules(settings)?),
            "vpn" => ConfigBody::Vpn(stage3::parse_vpn(settings)?),
            "onedrive" => ConfigBody::OneDrive(stage3::parse_onedrive(settings)?),
            "remote_desktop" => ConfigBody::RemoteDesktop(stage3::parse_remote_desktop(settings)?),
            "office" => ConfigBody::Office(stage3::parse_office(settings)?),
            "firefox" => ConfigBody::Firefox(firefox::parse_firefox(settings)?),
            "firewall_profiles" => {
                ConfigBody::FirewallProfiles(firewall_profiles::parse_firewall_profiles(settings)?)
            }
            "background_activity" => {
                ConfigBody::BackgroundActivity(background_activity::parse_background_activity(settings)?)
            }
            other => return Err(format!("unsupported type \"{}\"", short(other))),
        };
        let scope = match body.scope() {
            Scope::Machine => "machine",
            Scope::User => "user",
        };
        match obj.get("scope").and_then(Value::as_str) {
            Some(s) if s == scope => {}
            None => {}
            Some(other) => {
                return Err(format!(
                    "scope \"{}\" does not match type {type_name}",
                    short(other)
                ))
            }
        }
        Ok(body)
    })();
    item
}

/// The `configurations` key of a policy as read.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Section {
    /// Not in the policy (an older server): the agent changes nothing.
    #[default]
    Absent,
    /// In the policy but not readable (why): treated like absent, and logged by the agent. It never refuses the rest
    /// of the policy.
    Unreadable(String),
    Present(ConfigurationsPolicy),
}

impl Section {
    pub fn present(&self) -> Option<&ConfigurationsPolicy> {
        match self {
            Section::Present(p) => Some(p),
            _ => None,
        }
    }
}

/// Reads the `configurations` key of a policy (see [`Section`]).
pub fn lenient_section<'de, D>(deserializer: D) -> Result<Section, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Ok(Section::Absent);
    }
    Ok(match parse_section(&value) {
        Ok(section) => Section::Present(section),
        Err(e) => Section::Unreadable(e),
    })
}

fn text(s: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match s.get(key) {
        None => Ok(None),
        Some(Value::String(t)) => Ok(Some(t.clone())),
        Some(_) => Err(format!("{key} must be a text")),
    }
}

fn flag(s: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match s.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{key} must be true or false")),
    }
}

/// A value quoted in an error: one line, at most 40 characters.
fn short(s: &str) -> String {
    crate::validate::clean_text(s, 40, false)
}

// ----------------------------------------------------------------------------------------------------------- report

/// An item's or a key's or a user's state in the report (16.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    // In the order the worst counts: an item takes the first of its keys' and users' states.
    Failed,
    WaitingSecret,
    WaitingDownload,
    /// Stage 3 (16.18): something on the network is not there now.
    WaitingNetwork,
    WaitingRestart,
    WaitingSignIn,
    /// Report-only items (16.38): the device does not have what the item would set.
    Differs,
    Removing,
    Contested,
    Applied,
    NotApplicable,
}

impl ItemState {
    pub fn as_str(self) -> &'static str {
        match self {
            ItemState::Failed => "failed",
            ItemState::WaitingSecret => "waiting_secret",
            ItemState::WaitingDownload => "waiting_download",
            ItemState::WaitingNetwork => "waiting_network",
            ItemState::WaitingRestart => "waiting_restart",
            ItemState::WaitingSignIn => "waiting_sign_in",
            ItemState::Differs => "differs",
            ItemState::Removing => "removing",
            ItemState::Contested => "contested",
            ItemState::Applied => "applied",
            ItemState::NotApplicable => "not_applicable",
        }
    }

    /// The state an item takes from its parts: the worst, where `contested` counts as `applied`, and only all
    /// `not_applicable` is `not_applicable`.
    pub fn worst(parts: impl IntoIterator<Item = ItemState>) -> Option<ItemState> {
        parts
            .into_iter()
            .map(|s| if s == ItemState::Contested { ItemState::Applied } else { s })
            .min()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReport {
    pub key: String,
    pub state: ItemState,
    #[serde(default)]
    pub detail: String,
    /// A fixed word the server acts on (16.34): `credentials_refused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// With `credentials_refused`: the `secret_version` that was tried (16.34).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_version: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserReport {
    pub sid: String,
    pub account: String,
    pub state: ItemState,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemReport {
    /// The part's ID.
    pub id: i64,
    /// The configuration (bundle) the part belongs to.
    #[serde(default)]
    pub configuration_id: i64,
    pub revision: i64,
    #[serde(rename = "type")]
    pub type_name: String,
    pub state: ItemState,
    pub detail: String,
    pub warnings: Vec<String>,
    pub keys: Vec<KeyReport>,
    pub users: Vec<UserReport>,
    pub applied_at: Option<String>,
    pub checked_at: Option<String>,
    pub drift_corrections: u64,
    pub last_drift_at: Option<String>,
    /// `admin_password` items (16.21).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<RotationReport>,
    /// [`MODE_REPORT`] for a report-only item (16.38).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// The inventory section `configurations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Report {
    pub items: Vec<ItemReport>,
}

/// The `configurations_retry` message (16.35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Retry {
    #[serde(default, deserialize_with = "crate::protocol::lenient_list")]
    pub ids: Vec<i64>,
}

/// `config_secret_request` (16.33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRequest {
    pub id: String,
    /// The part whose secret is asked for.
    pub item_id: i64,
    pub secret_version: i64,
}

/// One secret value. `Debug` never shows it, it is wiped when dropped, and a value of the wrong type is refused
/// without being quoted.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(value: impl Into<String>) -> SecretText {
        SecretText(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        crate::secret::wipe_string(&mut self.0);
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(***)")
    }
}

impl Serialize for SecretText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<SecretText, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(s) => Ok(SecretText(s)),
            _ => Err(serde::de::Error::custom("a secret value must be a string")),
        }
    }
}

/// `config_secret` (16.33): the values, or why there are none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAnswer {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub item_id: i64,
    #[serde(default)]
    pub secret_version: Option<i64>,
    #[serde(default)]
    pub values: Option<std::collections::BTreeMap<String, SecretText>>,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn one(mut item: Value) -> ConfigItem {
        if item.get("configuration_id").is_none() {
            item["configuration_id"] = json!(1);
        }
        let mut section = parse_section(&json!({ "items": [item] })).expect("section");
        assert_eq!(section.items.len(), 1, "{:?}", section.ignored);
        section.items.remove(0)
    }

    fn wifi(settings: Value) -> Result<ConfigBody, String> {
        one(json!({ "id": 7, "revision": 3, "type": "wifi", "name": "W", "scope": "machine", "settings": settings,
                    "secret_version": 2 }))
        .body
    }

    #[test]
    fn reads_the_contract_example() {
        let section = parse_section(&json!({ "items": [
            { "id": 71, "configuration_id": 7, "revision": 3, "type": "wifi", "name": "Office: Acme", "scope": "machine",
              "settings": { "ssid": "Acme", "security": "wpa2_personal", "auto_connect": true, "hidden": false },
              "secret_version": 2, "skip": [] },
            { "id": 72, "configuration_id": 7, "revision": 3, "type": "browser", "name": "Office: Chrome and Edge", "scope": "machine",
              "settings": { "browsers": ["chrome", "edge"],
                            "policies": [ { "name": "HomepageLocation", "value": "https://intranet.example", "level": "mandatory" },
                                          { "name": "ExtensionInstallForcelist", "value": ["aapbdbdomjkkjkaonfhkkikfgjllcleb"], "level": "mandatory" },
                                          { "name": "PasswordManagerEnabled", "value": false, "level": "recommended" } ] },
              "skip": ["edge:HomepageLocation"] },
            { "id": 91, "configuration_id": 9, "revision": 1, "type": "taskbar", "name": "Desktop: Taskbar and Start", "scope": "user",
              "settings": { "skip_admins": false,
                            "values": { "start_alignment": { "value": "left", "mode": "once" },
                                        "search": { "value": "hidden", "mode": "enforce" } } },
              "skip": [] }
        ]}))
        .expect("section");
        assert_eq!(section.items.len(), 3);
        let w = &section.items[0];
        assert_eq!((w.id, w.configuration_id, w.revision), (71, 7, 3));
        assert_eq!(w.secret_version, 2);
        assert_eq!(section.items[1].configuration_id, 7);
        assert_eq!(section.items[2].configuration_id, 9);
        assert!(matches!(&w.body, Ok(ConfigBody::Wifi(s)) if s.ssid == "Acme" && s.security == WifiSecurity::Wpa2Personal));
        let b = &section.items[1];
        assert!(b.skips("edge:homepagelocation"));
        assert!(b.skips("EDGE:HomepageLocation"));
        let Ok(ConfigBody::Browser(bs)) = &b.body else { panic!("browser") };
        assert_eq!(bs.browsers, vec![Browser::Chrome, Browser::Edge]);
        assert_eq!(bs.policies[2].value, PolicyValue::Bool(false));
        assert_eq!(bs.policies[2].level, PolicyLevel::Recommended);
        assert_eq!(b.body.as_ref().unwrap().keys().len(), 6);
        let t = &section.items[2];
        assert_eq!(t.scope(), Scope::User);
        let Ok(ConfigBody::Taskbar(ts)) = &t.body else { panic!("taskbar") };
        assert_eq!(ts.values[0].setting, TaskbarSetting::StartAlignment);
        assert_eq!(ts.values[0].data, 0);
        assert_eq!(ts.values[1].mode, TaskbarMode::Enforce);
    }

    #[test]
    fn the_mode_of_an_item() {
        let item = |mode: Value| {
            one(json!({ "id": 7, "revision": 3, "type": "firewall_profiles", "name": "F", "scope": "machine", "mode": mode,
                        "settings": { "profiles": ["domain"] } }))
        };
        assert!(item(json!("report")).report && item(json!("report")).body.is_ok());
        for apply in [json!("apply"), json!(null)] {
            assert!(!item(apply.clone()).report && item(apply).body.is_ok());
        }
        assert!(!one(json!({ "id": 7, "revision": 3, "type": "wifi" })).report);
        for bad in [json!("Report"), json!("watch"), json!(true), json!("")] {
            assert!(item(bad.clone()).body.is_err(), "{bad}");
        }
        // A report item that cannot be read is still one.
        let broken = one(json!({ "id": 7, "revision": 3, "type": "nope", "mode": "report" }));
        assert!(broken.report && broken.body.is_err());
        assert_eq!(serde_json::to_value(ItemState::Differs).unwrap(), "differs");
        assert_eq!(ItemState::Differs.as_str(), "differs");
        use ItemState::*;
        assert_eq!(ItemState::worst([Applied, Differs, Removing]), Some(Differs));
        assert_eq!(ItemState::worst([Differs, WaitingSignIn]), Some(WaitingSignIn));
    }

    #[test]
    fn an_unreadable_section_or_item_is_contained() {
        assert!(parse_section(&json!("nope")).is_err());
        assert!(parse_section(&json!({ "items": {} })).is_err());
        assert_eq!(parse_section(&json!({})).unwrap().items.len(), 0);
        let s = parse_section(&json!({ "items": [ 1, { "id": 0, "revision": 1 }, { "id": 3, "configuration_id": 1, "revision": 1, "type": "x" },
                                                 { "id": 3, "revision": 2, "type": "wifi" },
                                                 { "id": 4, "revision": 1, "type": "wifi" } ] }))
        .unwrap();
        assert_eq!(s.items.len(), 2);
        assert_eq!(s.ignored.len(), 3);
        assert_eq!(s.items[0].body, Err("unsupported type \"x\"".to_string()));
        // A part without its configuration fails alone.
        assert_eq!(s.items[1].configuration_id, 0);
        assert!(s.items[1].body.as_ref().unwrap_err().contains("configuration_id"));
    }

    #[test]
    fn wifi_rules() {
        assert!(wifi(json!({ "ssid": "A", "security": "open" })).is_ok());
        assert!(wifi(json!({ "ssid": "", "security": "open" })).is_err());
        assert!(wifi(json!({ "ssid": "a".repeat(33), "security": "open" })).is_err());
        assert!(wifi(json!({ "ssid": "é".repeat(16), "security": "open" })).is_ok());
        assert!(wifi(json!({ "ssid": "é".repeat(17), "security": "open" })).is_err());
        assert!(wifi(json!({ "ssid": "a\u{7}", "security": "open" })).is_err());
        assert!(wifi(json!({ "ssid": "a", "security": "wpa3_transition" })).is_err());
        assert!(wifi(json!({ "ssid": "a", "security": "open", "hidden": "yes" })).is_err());
        let Ok(ConfigBody::Wifi(w)) = wifi(json!({ "ssid": "A", "security": "wpa3_personal" })) else { panic!() };
        assert!(w.auto_connect && !w.hidden);
        assert_eq!(w.key(), "wifi:a");
        assert!(wifi_password_ok("12345678"));
        assert!(!wifi_password_ok("1234567"));
        assert!(wifi_password_ok(&"a".repeat(63)));
        assert!(!wifi_password_ok(&"g".repeat(64)));
        assert!(wifi_password_ok(&"ab".repeat(32)));
        assert!(wifi_password_is_key(&"ab".repeat(32)));
        assert!(!wifi_password_ok("pässwörd1"));
    }

    #[test]
    fn browser_rules() {
        let item = |policies: Value| {
            one(json!({ "id": 1, "revision": 1, "type": "browser", "settings": { "browsers": ["edge"], "policies": policies } })).body
        };
        assert!(item(json!([{ "name": "A1", "value": 4294967295u64 }])).is_ok());
        assert!(item(json!([{ "name": "A1", "value": 4294967296u64 }])).is_err());
        assert!(item(json!([{ "name": "A1", "value": -1 }])).is_err());
        assert!(item(json!([{ "name": "A1", "value": 1.5 }])).is_err());
        assert!(item(json!([{ "name": "1A", "value": 1 }])).is_err());
        assert!(item(json!([{ "name": "A_b", "value": 1 }])).is_err());
        assert!(item(json!([{ "name": "Recommended", "value": ["x"] }])).is_err());
        assert!(item(json!([{ "name": "RECOMMENDED", "value": 1 }])).is_err());
        assert!(item(json!([{ "name": "RecommendedX", "value": 1 }])).is_ok());
        assert!(item(json!([{ "name": "A", "value": [] }])).is_err());
        assert!(item(json!([{ "name": "A", "value": ["x\u{0}"] }])).is_err());
        assert!(item(json!([{ "name": "A", "value": {"x": 1} }])).is_err());
        assert!(item(json!([{ "name": "A", "value": 1 }, { "name": "a", "value": 2 }])).is_err());
        assert!(item(json!([{ "name": "A", "value": 1, "browsers": ["chrome"] }])).is_err(), "not one of the item's");
        assert!(item(json!([{ "name": "A", "value": 1, "browsers": [] }])).is_err());
        let Ok(ConfigBody::Browser(brave)) = one(json!({ "id": 1, "revision": 1, "type": "browser",
            "settings": { "browsers": ["brave", "chrome"], "policies": [
                { "name": "DefaultNotificationsSetting", "value": 2 }, { "name": "TorDisabled", "value": true, "browsers": ["brave"] }] } }))
        .body
        else {
            panic!("brave")
        };
        assert_eq!(brave.browsers, vec![Browser::Chrome, Browser::Brave]);
        assert_eq!(
            ConfigBody::Browser(brave).keys(),
            vec!["chrome:defaultnotificationssetting", "brave:defaultnotificationssetting", "brave:tordisabled"]
        );
        let both = |policies: Value| {
            one(json!({ "id": 1, "revision": 1, "type": "browser",
                        "settings": { "browsers": ["chrome", "edge"], "policies": policies } })).body
        };
        let Ok(ConfigBody::Browser(b)) = both(json!([
            { "name": "IncognitoModeAvailability", "value": 1, "browsers": ["chrome"] },
            { "name": "InPrivateModeAvailability", "value": 1, "browsers": ["edge"] },
            { "name": "HomepageLocation", "value": "https://a", "browsers": ["chrome"] },
            { "name": "HomepageLocation", "value": "https://b", "browsers": ["edge"] }
        ])) else { panic!("per-browser entries") };
        assert_eq!(
            ConfigBody::Browser(b).keys(),
            vec!["chrome:incognitomodeavailability", "edge:inprivatemodeavailability", "chrome:homepagelocation", "edge:homepagelocation"]
        );
        assert!(both(json!([{ "name": "A", "value": 1 }, { "name": "A", "value": 2, "browsers": ["edge"] }])).is_err());
        assert!(item(json!([])).is_err());
        assert!(item(json!([{ "name": "A", "value": "x", "level": "maybe" }])).is_err());
        let none = one(json!({ "id": 1, "revision": 1, "type": "browser", "settings": { "browsers": [], "policies": [{ "name": "A", "value": 1 }] } }));
        assert!(none.body.is_err());
    }

    #[test]
    fn taskbar_rules() {
        let item = |values: Value| {
            one(json!({ "id": 1, "revision": 1, "type": "taskbar", "settings": { "values": values } })).body
        };
        assert!(item(json!({})).is_err());
        assert!(item(json!({ "start_alignment": { "value": "right" } })).is_err());
        assert!(item(json!({ "nope": { "value": true } })).is_err());
        assert!(item(json!({ "widgets": { "value": 1 } })).is_err());
        assert!(item(json!({ "widgets": { "value": true, "mode": "always" } })).is_err());
        let Ok(ConfigBody::Taskbar(t)) = item(json!({ "widgets": { "value": true }, "search": { "value": "icon_label" } })) else {
            panic!()
        };
        assert_eq!(t.values[0].setting, TaskbarSetting::Search);
        assert_eq!(t.values[0].data, 3);
        assert_eq!(t.values[1].data, 1);
        assert_eq!(t.values[1].mode, TaskbarMode::Once);
        let wrong_scope = one(json!({ "id": 1, "revision": 1, "type": "taskbar", "scope": "machine",
                                      "settings": { "values": { "widgets": { "value": true } } } }));
        assert!(wrong_scope.body.is_err());
    }

    #[test]
    fn worst_state_counts_contested_as_applied() {
        use ItemState::*;
        assert_eq!(ItemState::worst([Applied, Contested]), Some(Applied));
        assert_eq!(ItemState::worst([NotApplicable, Applied]), Some(Applied));
        assert_eq!(ItemState::worst([NotApplicable]), Some(NotApplicable));
        assert_eq!(ItemState::worst([Applied, WaitingSignIn, Removing]), Some(WaitingSignIn));
        assert_eq!(ItemState::worst([WaitingSecret, Failed]), Some(Failed));
    }

    #[test]
    fn a_broken_section_never_refuses_the_policy() {
        use crate::policy::PolicyConfig;
        let p = PolicyConfig::from_value(&json!({ "configurations": { "items": "nope" }, "tray": { "enabled": false } }))
            .expect("the rest of the policy still applies");
        assert!(!p.tray.enabled);
        assert!(matches!(p.configurations, Section::Unreadable(_)));
        let p = PolicyConfig::from_value(&json!({ "configurations": 5 })).expect("policy");
        assert!(matches!(p.configurations, Section::Unreadable(_)));
        let p = PolicyConfig::from_value(&json!({})).expect("policy");
        assert_eq!(p.configurations, Section::Absent);
        let p = PolicyConfig::from_value(&json!({ "configurations": null })).expect("policy");
        assert_eq!(p.configurations, Section::Absent);
        let p = PolicyConfig::from_value(&json!({ "configurations": { "items": [] } })).expect("policy");
        assert_eq!(p.configurations.present().map(|s| s.items.len()), Some(0));
    }

    #[test]
    fn the_messages_have_the_documented_shapes() {
        use crate::protocol::{AgentMessage, ServerMessage};
        let request = AgentMessage::ConfigSecretRequest(SecretRequest {
            id: "r1".into(),
            item_id: 7,
            secret_version: 2,
        });
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({ "type": "config_secret_request", "id": "r1", "item_id": 7, "secret_version": 2 })
        );
        let answer: ServerMessage = serde_json::from_value(json!({ "type": "config_secret", "id": "r1",
            "item_id": 7, "secret_version": 2, "values": { "password": "pw123456" } }))
        .unwrap();
        assert!(matches!(answer, ServerMessage::ConfigSecret(a) if a.values.as_ref().unwrap()["password"].expose() == "pw123456"));
        let refused: ServerMessage = serde_json::from_value(json!({ "type": "config_secret", "id": "r1",
            "item_id": 7, "error": "not assigned to this device" }))
        .unwrap();
        assert!(matches!(refused, ServerMessage::ConfigSecret(a) if a.error.as_deref() == Some("not assigned to this device")));
        let retry: ServerMessage = serde_json::from_value(json!({ "type": "configurations_retry", "ids": [7] })).unwrap();
        assert_eq!(retry, ServerMessage::ConfigurationsRetry(Retry { ids: vec![7] }));
        let all: ServerMessage = serde_json::from_value(json!({ "type": "configurations_retry" })).unwrap();
        assert_eq!(all, ServerMessage::ConfigurationsRetry(Retry { ids: vec![] }));
    }

    #[test]
    fn secret_text_never_prints() {
        let answer: SecretAnswer = serde_json::from_value(json!({ "id": "x", "item_id": 7, "secret_version": 2,
                                                                   "values": { "password": "hunter22" } }))
        .unwrap();
        let printed = format!("{answer:?}");
        assert!(!printed.contains("hunter22"), "{printed}");
        assert_eq!(answer.values.unwrap()["password"].expose(), "hunter22");
        let bad = serde_json::from_value::<SecretAnswer>(json!({ "values": { "password": 12345678 } }));
        assert!(!bad.unwrap_err().to_string().contains("12345678"));
    }
}
