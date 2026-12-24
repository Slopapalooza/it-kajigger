//! Stage 3 types (protocol sections 16.18 to 16.31): their settings, the rules each must meet, and their conflict
//! keys. As in stage 2, unknown fields are refused and the agent checks everything again.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::stage2::{
    choice, host_ok, mode, no_control, number, object, only, opt_flag, opt_text, present, starts_ignore_case, under, Mode,
};
use super::{short, text, SecretText};

/// The stage 3 capabilities (16.18).
pub const CAPABILITIES_STAGE3: [&str; 13] = [
    "config.domain_join",
    "config.device_name",
    "config.admin_password",
    "config.local_groups",
    "config.mapped_drives",
    "config.printers",
    "config.certificates",
    "config.wifi_enterprise",
    "config.firewall_rules",
    "config.vpn",
    "config.onedrive",
    "config.remote_desktop",
    "config.office",
];

/// A list field: absent is empty.
fn list<'a>(s: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], String> {
    match present(s, key) {
        None => Ok(&[]),
        Some(Value::Array(l)) => Ok(l),
        Some(_) => Err(format!("{key} must be a list")),
    }
}

fn texts(s: &Map<String, Value>, key: &str, max: usize) -> Result<Vec<String>, String> {
    let l = list(s, key)?;
    if l.len() > max {
        return Err(format!("{key} holds more than {max} entries"));
    }
    l.iter()
        .map(|v| v.as_str().map(str::to_string).ok_or_else(|| format!("{key} must be a list of texts")))
        .collect()
}

fn objects<'a>(s: &'a Map<String, Value>, key: &str, min: usize, max: usize) -> Result<Vec<&'a Map<String, Value>>, String> {
    let l = list(s, key)?;
    if l.len() < min || l.len() > max {
        return Err(format!("{key} must hold {min} to {max} entries"));
    }
    l.iter()
        .enumerate()
        .map(|(i, v)| v.as_object().ok_or_else(|| format!("{key}[{i}] is not an object")))
        .collect()
}

/// A DNS name with at least two labels (16.19).
pub fn dns_domain_ok(d: &str) -> bool {
    d.parse::<std::net::IpAddr>().is_err() && host_ok(d) && d.len() >= 3 && d.contains('.')
}

/// A host name or IPv4 address (16.23, 16.24).
pub fn server_ok(h: &str) -> bool {
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => true,
        Ok(std::net::IpAddr::V6(_)) => false,
        Err(_) => host_ok(h),
    }
}

// ----------------------------------------------------------------------------------------------- restart (16.18)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RestartMode {
    #[default]
    None,
    WhenIdle,
    AtTime,
}

pub const DEFAULT_RESTART_MESSAGE: &str = "IT is restarting this computer to finish setting it up.";

/// The restart setting of `domain_join` and `device_name` (16.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Restart {
    pub mode: RestartMode,
    /// Hours and minutes, local time (`at_time`).
    pub time: Option<(u8, u8)>,
    pub message: String,
}

fn parse_restart(s: &Map<String, Value>) -> Result<Restart, String> {
    let Some(r) = object(s, "restart")? else {
        return Ok(Restart {
            message: DEFAULT_RESTART_MESSAGE.into(),
            ..Restart::default()
        });
    };
    only(r, &["mode", "time", "message"], "restart.")?;
    let mode = choice(
        r,
        "mode",
        &[("none", RestartMode::None), ("when_idle", RestartMode::WhenIdle), ("at_time", RestartMode::AtTime)],
    )?
    .unwrap_or_default();
    let time = match opt_text(r, "time")? {
        None => None,
        Some(t) => {
            let ok = t.len() == 5 && t.as_bytes()[2] == b':';
            let h = t.get(0..2).and_then(|x| x.parse::<u8>().ok()).filter(|h| ok && *h < 24);
            let m = t.get(3..5).and_then(|x| x.parse::<u8>().ok()).filter(|m| ok && *m < 60);
            match (h, m) {
                (Some(h), Some(m)) => Some((h, m)),
                _ => return Err("restart.time must be HH:MM (24-hour)".into()),
            }
        }
    };
    if mode == RestartMode::AtTime && time.is_none() {
        return Err("restart.time is needed with at_time".into());
    }
    let message = opt_text(r, "message")?.unwrap_or_else(|| DEFAULT_RESTART_MESSAGE.into());
    if message.is_empty() || message.chars().count() > 200 || !no_control(&message) {
        return Err("restart.message must be 1 to 200 characters without control characters".into());
    }
    Ok(Restart { mode, time, message })
}

// ------------------------------------------------------------------------------------------- domain join (16.19)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainJoinSettings {
    /// Lowercase.
    pub domain: String,
    pub username: String,
    pub ou: Option<String>,
    pub reuse_existing_account: bool,
    pub restart: Restart,
}

pub const DOMAIN_JOIN_KEY: &str = "domain:join";

pub(super) fn parse_domain_join(s: &Map<String, Value>) -> Result<DomainJoinSettings, String> {
    only(s, &["domain", "username", "ou", "reuse_existing_account", "restart"], "")?;
    let domain = text(s, "domain")?.ok_or("domain is missing")?.to_ascii_lowercase();
    if !dns_domain_ok(&domain) {
        return Err("domain must be a DNS name with at least two labels".into());
    }
    let username = text(s, "username")?.ok_or("username is missing")?;
    let user_ok = match (username.split_once('\\'), username.split_once('@')) {
        (Some((d, n)), None) => !d.is_empty() && !n.is_empty() && !n.contains('\\'),
        (None, Some((n, d))) => !n.is_empty() && dns_domain_ok(d),
        _ => false,
    };
    if !user_ok || username.chars().count() > 256 || !no_control(&username) {
        return Err("username must be DOMAIN\\name or name@dns.domain".into());
    }
    let ou = opt_text(s, "ou")?;
    if let Some(ou) = &ou {
        let lower = ou.to_ascii_lowercase().replace(", ", ",");
        let dcs: Vec<String> = domain.split('.').map(|l| format!("dc={l}")).collect();
        if ou.chars().count() > 1024
            || !no_control(ou)
            || !(lower.starts_with("ou=") || lower.starts_with("cn="))
            || !lower.ends_with(&dcs.join(","))
        {
            return Err("ou must be an OU's distinguished name ending with the domain's DC= parts".into());
        }
    }
    Ok(DomainJoinSettings {
        domain,
        username,
        ou,
        reuse_existing_account: opt_flag(s, "reuse_existing_account")?.unwrap_or(false),
        restart: parse_restart(s)?,
    })
}

// ------------------------------------------------------------------------------------------- device name (16.20)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameToken {
    Text(String),
    /// The last `n` characters, or all of it.
    Serial(Option<usize>),
    Client,
    Asset,
    Random4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNameSettings {
    pub pattern: String,
    pub tokens: Vec<NameToken>,
    /// From the server: the client's abbreviation, cleaned.
    pub client_code: Option<String>,
    pub restart: Restart,
}

pub const DEVICE_NAME_KEY: &str = "device:name";
/// The NetBIOS limit.
pub const MAX_COMPUTER_NAME: usize = 15;

/// Uppercase letters, digits, and `-` only.
pub fn name_clean(t: &str) -> String {
    t.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// A serial number or asset tag that is empty or a known placeholder.
pub fn placeholder(t: &str) -> bool {
    let c = name_clean(t);
    const KNOWN: [&str; 9] = [
        "0",
        "NONE",
        "DEFAULTSTRING",
        "TOBEFILLEDBYOEM",
        "NOTSPECIFIED",
        "NOASSETTAG",
        "SYSTEMSERIALNUMBER",
        "CHASSISSERIALNUMBER",
        "NOTAPPLICABLE",
    ];
    let squashed: String = c.chars().filter(|ch| *ch != '-').collect();
    squashed.is_empty()
        || KNOWN.contains(&squashed.as_str())
        || squashed.chars().all(|ch| Some(ch) == squashed.chars().next())
}

/// A name Windows takes: 1 to 15 letters, digits, and `-`, not only digits, not starting or ending with `-`.
pub fn computer_name_ok(n: &str) -> bool {
    (1..=MAX_COMPUTER_NAME).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !n.bytes().all(|b| b.is_ascii_digit())
        && !n.starts_with('-')
        && !n.ends_with('-')
}

pub(super) fn parse_device_name(s: &Map<String, Value>) -> Result<DeviceNameSettings, String> {
    only(s, &["pattern", "client_code", "restart"], "")?;
    let pattern = text(s, "pattern")?.ok_or("pattern is missing")?;
    if pattern.is_empty() || pattern.chars().count() > 64 {
        return Err("pattern must be 1 to 64 characters".into());
    }
    let mut tokens = Vec::new();
    let mut rest = pattern.as_str();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('{') {
            let end = after.find('}').ok_or("pattern has a { without }")?;
            let token = after[..end].to_ascii_lowercase();
            rest = &after[end + 1..];
            tokens.push(match token.as_str() {
                "serial" => NameToken::Serial(None),
                "client" => NameToken::Client,
                "asset" => NameToken::Asset,
                "random4" => NameToken::Random4,
                t => match t.strip_prefix("serial:").and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) if (1..=MAX_COMPUTER_NAME).contains(&n) => NameToken::Serial(Some(n)),
                    _ => return Err(format!("pattern token {{{}}} is not known", short(t))),
                },
            });
        } else {
            let end = rest.find('{').unwrap_or(rest.len());
            let lit = &rest[..end];
            if !lit.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err("pattern text may hold only letters, digits, and -".into());
            }
            tokens.push(NameToken::Text(lit.to_ascii_uppercase()));
            rest = &rest[end..];
        }
    }
    let client_code = opt_text(s, "client_code")?.map(|c| name_clean(&c)).filter(|c| !c.is_empty());
    Ok(DeviceNameSettings {
        pattern,
        tokens,
        client_code,
        restart: parse_restart(s)?,
    })
}

/// What a device offers for the tokens.
#[derive(Debug, Clone, Default)]
pub struct NameInputs {
    pub serial: String,
    pub asset: String,
    pub random4: String,
}

impl DeviceNameSettings {
    /// The name this device gets (16.20), or why there is none.
    pub fn expand(&self, inputs: &NameInputs) -> Result<String, String> {
        let serial = name_clean(&inputs.serial);
        let mut parts: Vec<(bool, String)> = Vec::new();
        for t in &self.tokens {
            parts.push(match t {
                NameToken::Text(x) => (false, x.clone()),
                NameToken::Serial(n) => {
                    if placeholder(&inputs.serial) {
                        return Err("this device has no usable serial number".into());
                    }
                    match n {
                        Some(n) => (false, serial[serial.len().saturating_sub(*n)..].to_string()),
                        None => (true, serial.clone()),
                    }
                }
                NameToken::Client => match &self.client_code {
                    Some(c) => (false, c.clone()),
                    None => return Err("this device's client has no abbreviation; set one on the client".into()),
                },
                NameToken::Asset => {
                    if placeholder(&inputs.asset) {
                        return Err("this device has no asset tag".into());
                    }
                    (false, name_clean(&inputs.asset))
                }
                NameToken::Random4 => (false, name_clean(&inputs.random4)),
            });
        }
        let mut name: String = parts.iter().map(|(_, p)| p.as_str()).collect();
        if name.len() > MAX_COMPUTER_NAME {
            let over = name.len() - MAX_COMPUTER_NAME;
            if let Some((_, s)) = parts.iter_mut().find(|(cut, s)| *cut && s.len() > over) {
                *s = s[over..].to_string();
                name = parts.iter().map(|(_, p)| p.as_str()).collect();
            }
        }
        if name.len() > MAX_COMPUTER_NAME {
            return Err(format!("the name {} is longer than 15 characters", short(&name)));
        }
        if !computer_name_ok(&name) {
            return Err(format!("{} is not a name Windows takes", short(&name)));
        }
        Ok(name)
    }
}

// --------------------------------------------------------------------------------------- admin password (16.21)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAccount {
    Builtin,
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPasswordSettings {
    pub account: AdminAccount,
    pub take_over_existing: bool,
    pub every_days: u32,
    pub length: usize,
}

/// The JIT module's temporary account prefix (16.21; the agent's own check uses the JIT crate's constant).
pub const JIT_PREFIX: &str = "itkjjit_";

impl AdminPasswordSettings {
    pub fn key(&self) -> String {
        match &self.account {
            AdminAccount::Builtin => "accounts:administrator.password".into(),
            AdminAccount::Named(n) => format!("accounts:{}.password", n.to_lowercase()),
        }
    }
}

pub(super) fn parse_admin_password(s: &Map<String, Value>) -> Result<AdminPasswordSettings, String> {
    only(s, &["account", "name", "take_over_existing", "every_days", "length"], "")?;
    let account = match text(s, "account")?.as_deref() {
        Some("builtin") => {
            if present(s, "name").is_some() || present(s, "take_over_existing").is_some() {
                return Err("name and take_over_existing go with account: named".into());
            }
            AdminAccount::Builtin
        }
        Some("named") => {
            let name = text(s, "name")?.ok_or("name is missing")?;
            if !super::stage2::account_name_ok(&name) || name.to_ascii_lowercase().starts_with(JIT_PREFIX) {
                return Err("name is not an account name that may be managed".into());
            }
            AdminAccount::Named(name)
        }
        _ => return Err("account must be \"builtin\" or \"named\"".into()),
    };
    Ok(AdminPasswordSettings {
        account,
        take_over_existing: opt_flag(s, "take_over_existing")?.unwrap_or(false),
        every_days: number(s, "every_days", 1, 365)?.unwrap_or(30) as u32,
        length: number(s, "length", 16, 64)?.unwrap_or(24) as usize,
    })
}

/// The characters a generated password is drawn from (16.21), by group; one of each group at least.
pub const PASSWORD_GROUPS: [&str; 4] = [
    "ABCDEFGHJKLMNPQRSTUVWXYZ",
    "abcdefghijkmnopqrstuvwxyz",
    "23456789",
    "!#%+-=?@_",
];

/// `admin_password_escrow` (agent to server, 16.35). Sent only over the live connection; never queued or logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPasswordEscrow {
    pub item_id: i64,
    pub rotation_id: String,
    pub account: EscrowAccount,
    pub password: SecretText,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowAccount {
    pub sid: String,
    pub name: String,
    pub builtin: bool,
}

/// `admin_password_escrow_ack` (server to agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPasswordEscrowAck {
    #[serde(default)]
    pub item_id: i64,
    #[serde(default)]
    pub rotation_id: String,
    #[serde(default)]
    pub stored: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// What became of a rotation on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetResult {
    Set,
    NotSet,
    Unknown,
}

/// `admin_password_set` (agent to server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPasswordSet {
    pub item_id: i64,
    pub rotation_id: String,
    pub result: SetResult,
    #[serde(default)]
    pub error: Option<String>,
}

/// `admin_password_set_ack` (server to agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPasswordSetAck {
    #[serde(default)]
    pub item_id: i64,
    #[serde(default)]
    pub rotation_id: String,
}

/// `admin_password_rotate` (server to agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPasswordRotate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub item_id: i64,
}

/// The `rotation` of an `admin_password` item in the report (16.34). Never the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationReport {
    pub account: String,
    pub sid: String,
    pub rotated_at: Option<String>,
    pub due_at: Option<String>,
}

// ------------------------------------------------------------------------------------------ local groups (16.22)

/// The built-in groups by name (16.22).
pub const GROUPS: [(&str, &str); 13] = [
    ("administrators", "S-1-5-32-544"),
    ("users", "S-1-5-32-545"),
    ("guests", "S-1-5-32-546"),
    ("power_users", "S-1-5-32-547"),
    ("backup_operators", "S-1-5-32-551"),
    ("remote_desktop_users", "S-1-5-32-555"),
    ("network_configuration_operators", "S-1-5-32-556"),
    ("performance_monitor_users", "S-1-5-32-558"),
    ("performance_log_users", "S-1-5-32-559"),
    ("distributed_com_users", "S-1-5-32-562"),
    ("event_log_readers", "S-1-5-32-573"),
    ("hyper_v_administrators", "S-1-5-32-578"),
    ("remote_management_users", "S-1-5-32-580"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupRef {
    /// A built-in group's SID (uppercase `S`).
    Sid(String),
    /// Another local group by name.
    Name(String),
}

impl GroupRef {
    /// How it appears in conflict keys (lowercase).
    pub fn key_part(&self) -> String {
        match self {
            GroupRef::Sid(s) | GroupRef::Name(s) => s.to_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChange {
    pub group: GroupRef,
    pub add: Vec<String>,
    pub remove: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalGroupsSettings {
    pub groups: Vec<GroupChange>,
}

pub fn member_key(group: &GroupRef, member: &str) -> String {
    format!("group:{}:{}", group.key_part(), member.to_lowercase())
}

impl LocalGroupsSettings {
    pub fn keys(&self) -> Vec<String> {
        self.groups
            .iter()
            .flat_map(|g| g.add.iter().chain(&g.remove).map(move |m| member_key(&g.group, m)))
            .collect()
    }
}

/// A SID in text form.
pub fn sid_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else { return false };
    s.len() <= 184 && !rest.is_empty() && rest.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn member_ok(m: &str) -> bool {
    if m.chars().count() > 256 || m.is_empty() || !no_control(m) {
        return false;
    }
    if m.to_ascii_uppercase().starts_with("S-1-") {
        return sid_ok(&m.to_ascii_uppercase());
    }
    match m.split_once('\\') {
        Some((d, n)) => !d.is_empty() && !n.is_empty() && !n.contains('\\'),
        None => false,
    }
}

pub(super) fn parse_local_groups(s: &Map<String, Value>) -> Result<LocalGroupsSettings, String> {
    only(s, &["groups"], "")?;
    let mut groups: Vec<GroupChange> = Vec::new();
    for (i, g) in objects(s, "groups", 1, 20)?.into_iter().enumerate() {
        only(g, &["group", "add", "remove"], &format!("groups[{i}]."))?;
        let name = text(g, "group")?.ok_or_else(|| format!("groups[{i}].group is missing"))?;
        let group = if let Some((_, sid)) = GROUPS.iter().find(|(n, _)| *n == name) {
            GroupRef::Sid(sid.to_string())
        } else if name.to_ascii_uppercase().starts_with("S-1-5-32-") && sid_ok(&name.to_ascii_uppercase()) {
            GroupRef::Sid(name.to_ascii_uppercase())
        } else if (1..=256).contains(&name.chars().count())
            && !name.chars().any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>".contains(c))
        {
            GroupRef::Name(name)
        } else {
            return Err(format!("groups[{i}].group is not a group"));
        };
        if groups.iter().any(|x| x.group.key_part() == group.key_part()) {
            return Err(format!("group {} is listed twice", group.key_part()));
        }
        let add = texts(g, "add", 50)?;
        let remove = texts(g, "remove", 50)?;
        if add.is_empty() && remove.is_empty() {
            return Err(format!("groups[{i}] adds and removes nobody"));
        }
        for m in add.iter().chain(&remove) {
            if !member_ok(m) {
                return Err(format!("{} is not a member: give a SID or DOMAIN\\name", short(m)));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in add.iter().chain(&remove) {
            if !seen.insert(m.to_lowercase()) {
                return Err(format!("{} is named twice in groups[{i}]", short(m)));
            }
        }
        groups.push(GroupChange { group, add, remove });
    }
    Ok(LocalGroupsSettings { groups })
}

// ----------------------------------------------------------------------------------------- mapped drives (16.23)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// Uppercase.
    pub letter: char,
    pub path: String,
    pub label: Option<String>,
    pub replace_user_mapping: bool,
    pub mode: Mode,
}

impl Drive {
    pub fn key(&self) -> String {
        format!("drive:{}", self.letter.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedDrivesSettings {
    pub skip_admins: bool,
    pub drives: Vec<Drive>,
}

/// `\\server\share[\folder...]` (16.23); `%USERNAME%` may stand in the folders.
pub fn unc_ok(p: &str, folders: bool) -> bool {
    let Some(rest) = p.strip_prefix(r"\\") else { return false };
    let parts: Vec<&str> = rest.split('\\').collect();
    if p.chars().count() > 260 || parts.len() < 2 || (!folders && parts.len() != 2) || p.contains('@') {
        return false;
    }
    server_ok(parts[0])
        && parts[1..].iter().enumerate().all(|(i, s)| {
            let s = if i > 0 { s.replace("%USERNAME%", "u") } else { s.to_string() };
            (1..=80).contains(&s.chars().count())
                && s != "."
                && s != ".."
                && !s.chars().any(|c| c.is_control() || "/:*?\"<>|%".contains(c))
        })
}

pub(super) fn parse_mapped_drives(s: &Map<String, Value>) -> Result<MappedDrivesSettings, String> {
    only(s, &["skip_admins", "drives"], "")?;
    let mut drives: Vec<Drive> = Vec::new();
    for (i, d) in objects(s, "drives", 1, 20)?.into_iter().enumerate() {
        only(d, &["letter", "path", "label", "replace_user_mapping", "mode"], &format!("drives[{i}]."))?;
        let letter = text(d, "letter")?.unwrap_or_default().to_ascii_uppercase();
        let letter = match letter.as_bytes() {
            [b] if (b'D'..=b'Z').contains(b) => *b as char,
            _ => return Err(format!("drives[{i}].letter must be D to Z")),
        };
        if drives.iter().any(|x| x.letter == letter) {
            return Err(format!("drive {letter}: is listed twice"));
        }
        let path = text(d, "path")?.ok_or_else(|| format!("drives[{i}].path is missing"))?;
        if !unc_ok(&path, true) {
            return Err(format!("drives[{i}].path must be a UNC path \\\\server\\share"));
        }
        let label = opt_text(d, "label")?;
        if label.as_ref().is_some_and(|l| l.is_empty() || l.chars().count() > 32 || !no_control(l)) {
            return Err(format!("drives[{i}].label must be 1 to 32 characters"));
        }
        drives.push(Drive {
            letter,
            path,
            label,
            replace_user_mapping: opt_flag(d, "replace_user_mapping")?.unwrap_or(false),
            mode: mode(d, &format!("drives[{i}]"))?,
        });
    }
    Ok(MappedDrivesSettings {
        skip_admins: opt_flag(s, "skip_admins")?.unwrap_or(false),
        drives,
    })
}

// --------------------------------------------------------------------------------------------- printers (16.24)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrinterProtocol {
    Raw,
    Lpr,
    Ipp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrinterDriver {
    Pcl6,
    Postscript,
    Ipp,
}

impl PrinterDriver {
    /// Windows' own class driver.
    pub fn windows_name(self) -> &'static str {
        match self {
            PrinterDriver::Pcl6 => "Microsoft PCL6 Class Driver",
            PrinterDriver::Postscript => "Microsoft PS Class Driver",
            PrinterDriver::Ipp => "Microsoft IPP Class Driver",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpPrinter {
    pub name: String,
    pub address: String,
    pub protocol: PrinterProtocol,
    pub port: u16,
    pub queue: Option<String>,
    pub tls: bool,
    pub driver: PrinterDriver,
    pub location: String,
    pub comment: String,
}

impl TcpPrinter {
    /// The agent's own port name (16.24).
    pub fn port_name(&self) -> String {
        format!("ITKJ_{}_{}", self.address, self.port)
    }
    pub fn ipp_url(&self) -> String {
        format!(
            "{}://{}:{}/{}",
            if self.tls { "ipps" } else { "ipp" },
            self.address,
            self.port,
            self.queue.as_deref().unwrap_or("ipp/print")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintersSettings {
    pub shared: Vec<String>,
    pub tcpip: Vec<TcpPrinter>,
    /// The printer (a `tcpip` name or a `shared` path) and `skip_admins`.
    pub default_printer: Option<(String, bool)>,
}

pub const DEFAULT_PRINTER_KEY: &str = "printer:default";

impl PrintersSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k: Vec<String> = self
            .shared
            .iter()
            .map(|p| format!("printer:{}", p.to_lowercase()))
            .chain(self.tcpip.iter().map(|p| format!("printer:{}", p.name.to_lowercase())))
            .collect();
        if self.default_printer.is_some() {
            k.push(DEFAULT_PRINTER_KEY.into());
        }
        k
    }
}

fn printer_name_ok(n: &str) -> bool {
    // `*?[]` too: the printer cmdlets read them as wildcards.
    (1..=100).contains(&n.chars().count()) && !n.chars().any(|c| c.is_control() || "\\,!*?[]".contains(c))
}

pub(super) fn parse_printers(s: &Map<String, Value>) -> Result<PrintersSettings, String> {
    only(s, &["shared", "tcpip", "default_printer"], "")?;
    let mut shared: Vec<String> = Vec::new();
    for (i, p) in objects(s, "shared", 0, 20)?.into_iter().enumerate() {
        only(p, &["path"], &format!("shared[{i}]."))?;
        let path = text(p, "path")?.ok_or_else(|| format!("shared[{i}].path is missing"))?;
        let name_ok = path.rsplit('\\').next().is_some_and(|n| !n.contains(',') && !n.contains('!'));
        if !unc_ok(&path, false) || !name_ok {
            return Err(format!("shared[{i}].path must be \\\\server\\printer"));
        }
        if shared.iter().any(|x| x.eq_ignore_ascii_case(&path)) {
            return Err(format!("{} is listed twice", short(&path)));
        }
        shared.push(path);
    }
    let mut tcpip: Vec<TcpPrinter> = Vec::new();
    for (i, p) in objects(s, "tcpip", 0, 20)?.into_iter().enumerate() {
        let at = format!("tcpip[{i}].");
        only(
            p,
            &["name", "address", "protocol", "port", "queue", "tls", "driver", "location", "comment"],
            &at,
        )?;
        let name = text(p, "name")?.ok_or_else(|| format!("{at}name is missing"))?;
        if !printer_name_ok(&name) {
            return Err(format!("{at}name must be 1 to 100 characters without \\ , ! * ? [ or ]"));
        }
        if tcpip.iter().any(|x| x.name.eq_ignore_ascii_case(&name)) {
            return Err(format!("printer {} is listed twice", short(&name)));
        }
        let address = text(p, "address")?.ok_or_else(|| format!("{at}address is missing"))?;
        if !server_ok(&address) {
            return Err(format!("{at}address must be a host name or IPv4 address"));
        }
        let protocol = choice(
            p,
            "protocol",
            &[("raw", PrinterProtocol::Raw), ("lpr", PrinterProtocol::Lpr), ("ipp", PrinterProtocol::Ipp)],
        )?
        .unwrap_or(PrinterProtocol::Raw);
        let tls = opt_flag(p, "tls")?.unwrap_or(false);
        if tls && protocol != PrinterProtocol::Ipp {
            return Err(format!("{at}tls goes with ipp only"));
        }
        let default_port = match protocol {
            PrinterProtocol::Raw => 9100,
            PrinterProtocol::Lpr => 515,
            PrinterProtocol::Ipp if tls => 443,
            PrinterProtocol::Ipp => 631,
        };
        let port = number(p, "port", 1, 65535)?.unwrap_or(default_port) as u16;
        let queue = opt_text(p, "queue")?;
        match (protocol, &queue) {
            (PrinterProtocol::Raw, Some(_)) => return Err(format!("{at}queue does not go with raw")),
            (PrinterProtocol::Lpr, None) => return Err(format!("{at}queue is needed with lpr")),
            (PrinterProtocol::Lpr, Some(q))
                if !(1..=32).contains(&q.len()) || !q.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
            {
                return Err(format!("{at}queue must be 1 to 32 letters, digits, _ and -"))
            }
            (PrinterProtocol::Ipp, Some(q))
                if q.is_empty()
                    || q.len() > 128
                    || !q.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
                    || q.split('/').any(|s| s.is_empty() || s == "..") =>
            {
                return Err(format!("{at}queue must be a path such as ipp/print"))
            }
            _ => {}
        }
        let driver = match protocol {
            PrinterProtocol::Ipp => {
                if present(p, "driver").is_some() {
                    return Err(format!("{at}driver does not go with ipp"));
                }
                PrinterDriver::Ipp
            }
            _ => choice(p, "driver", &[("pcl6", PrinterDriver::Pcl6), ("postscript", PrinterDriver::Postscript)])?
                .unwrap_or(PrinterDriver::Pcl6),
        };
        let extra = |key: &str| -> Result<String, String> {
            let t = opt_text(p, key)?.unwrap_or_default();
            if t.chars().count() > 256 || !no_control(&t) {
                return Err(format!("{at}{key} must be at most 256 characters"));
            }
            Ok(t)
        };
        let location = extra("location")?;
        let comment = extra("comment")?;
        tcpip.push(TcpPrinter {
            name,
            address,
            protocol,
            port,
            queue,
            tls,
            driver,
            location,
            comment,
        });
    }
    if shared.is_empty() && tcpip.is_empty() {
        return Err("shared and tcpip are both empty".into());
    }
    let default_printer = match object(s, "default_printer")? {
        None => None,
        Some(d) => {
            only(d, &["printer", "skip_admins"], "default_printer.")?;
            let printer = text(d, "printer")?.ok_or("default_printer.printer is missing")?;
            if !shared.iter().any(|x| x.eq_ignore_ascii_case(&printer))
                && !tcpip.iter().any(|x| x.name.eq_ignore_ascii_case(&printer))
            {
                return Err("default_printer.printer must be one of this part's printers".into());
            }
            Some((printer, opt_flag(d, "skip_admins")?.unwrap_or(false)))
        }
    };
    Ok(PrintersSettings {
        shared,
        tcpip,
        default_printer,
    })
}

// ------------------------------------------------------------------------------------------ certificates (16.25)

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertStore {
    Root,
    Ca,
    TrustedPublisher,
}

impl CertStore {
    pub fn as_str(self) -> &'static str {
        match self {
            CertStore::Root => "root",
            CertStore::Ca => "ca",
            CertStore::TrustedPublisher => "trusted_publisher",
        }
    }
    /// The system store's name.
    pub fn windows_name(self) -> &'static str {
        match self {
            CertStore::Root => "Root",
            CertStore::Ca => "CA",
            CertStore::TrustedPublisher => "TrustedPublisher",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub store: CertStore,
    pub der: Vec<u8>,
    /// SHA-1 of the DER, lowercase hex: how Windows finds it.
    pub thumbprint: String,
    pub name: Option<String>,
}

impl Certificate {
    pub fn key(&self) -> String {
        format!("cert:{}:{}", self.store.as_str(), self.thumbprint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificatesSettings {
    pub certificates: Vec<Certificate>,
}

/// Decodes standard base64 (whitespace ignored); `None` for anything else.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits, mut pad) = (0u32, 0u32, 0usize);
    for c in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            _ => return None,
        };
        if pad > 0 {
            return None;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (pad <= 2).then_some(out)
}

/// SHA-1, for certificate thumbprints only (an identifier Windows uses, not a security check).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The DER of a certificate given as PEM (one `CERTIFICATE` block) or as base64 DER (16.25).
pub fn certificate_der(data: &str) -> Result<Vec<u8>, String> {
    if data.chars().count() > 16_384 {
        return Err("the certificate is larger than 16 KiB".into());
    }
    if data.contains("PRIVATE KEY") {
        return Err("a private key is never accepted".into());
    }
    let body = if data.contains("-----BEGIN") {
        let begin = "-----BEGIN CERTIFICATE-----";
        let end = "-----END CERTIFICATE-----";
        if data.matches("-----BEGIN").count() != 1 {
            return Err("give one certificate per entry".into());
        }
        let start = data.find(begin).ok_or("the PEM block is not a CERTIFICATE")? + begin.len();
        let stop = data[start..].find(end).ok_or("the PEM block has no end")? + start;
        &data[start..stop]
    } else {
        data
    };
    let der = base64_decode(body).ok_or("the certificate is neither PEM nor base64")?;
    // A DER SEQUENCE.
    if der.len() < 64 || der[0] != 0x30 {
        return Err("the data is not a certificate".into());
    }
    Ok(der)
}

pub(super) fn parse_certificates(s: &Map<String, Value>) -> Result<CertificatesSettings, String> {
    only(s, &["certificates"], "")?;
    let mut certificates: Vec<Certificate> = Vec::new();
    for (i, c) in objects(s, "certificates", 1, 20)?.into_iter().enumerate() {
        only(c, &["store", "data", "name"], &format!("certificates[{i}]."))?;
        let store = choice(
            c,
            "store",
            &[("root", CertStore::Root), ("ca", CertStore::Ca), ("trusted_publisher", CertStore::TrustedPublisher)],
        )?
        .ok_or_else(|| format!("certificates[{i}].store is missing"))?;
        let data = text(c, "data")?.ok_or_else(|| format!("certificates[{i}].data is missing"))?;
        let der = certificate_der(&data).map_err(|e| format!("certificates[{i}]: {e}"))?;
        let name = opt_text(c, "name")?;
        if name.as_ref().is_some_and(|n| n.is_empty() || n.chars().count() > 100 || !no_control(n)) {
            return Err(format!("certificates[{i}].name must be 1 to 100 characters"));
        }
        let thumbprint = hex_lower(&sha1(&der));
        if certificates.iter().any(|x| x.thumbprint == thumbprint) {
            return Err(format!("certificate {thumbprint} is listed twice"));
        }
        certificates.push(Certificate {
            store,
            der,
            thumbprint,
            name,
        });
    }
    Ok(CertificatesSettings { certificates })
}

// --------------------------------------------------------------------------------------- enterprise Wi-Fi (16.26)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapAuth {
    User,
    Machine,
    MachineOrUser,
}

impl EapAuth {
    pub fn profile_mode(self) -> &'static str {
        match self {
            EapAuth::User => "user",
            EapAuth::Machine => "machine",
            EapAuth::MachineOrUser => "machineOrUser",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eap {
    pub authentication: EapAuth,
    /// `UseWinLogonCredentials`.
    pub windows_sign_in: bool,
    pub server_names: Vec<String>,
    /// Lowercase hex.
    pub trusted_roots: Vec<String>,
}

pub(super) fn parse_eap(s: &Map<String, Value>) -> Result<Eap, String> {
    let e = object(s, "eap")?.ok_or("eap is needed with enterprise security")?;
    only(e, &["method", "authentication", "credentials", "server_names", "trusted_root_thumbprints"], "eap.")?;
    if text(e, "method")?.as_deref().unwrap_or("peap_mschapv2") != "peap_mschapv2" {
        return Err("eap.method must be peap_mschapv2".into());
    }
    let authentication = choice(
        e,
        "authentication",
        &[("user", EapAuth::User), ("machine", EapAuth::Machine), ("machine_or_user", EapAuth::MachineOrUser)],
    )?
    .unwrap_or(EapAuth::User);
    let windows_sign_in =
        choice(e, "credentials", &[("windows_sign_in", true), ("prompt", false)])?.unwrap_or(true);
    let server_names = texts(e, "server_names", 10)?;
    if server_names.is_empty() || server_names.iter().any(|n| n.parse::<std::net::IpAddr>().is_ok() || !host_ok(n)) {
        return Err("eap.server_names must hold 1 to 10 host names".into());
    }
    let trusted_roots: Vec<String> = texts(e, "trusted_root_thumbprints", 10)?
        .into_iter()
        .map(|t| t.to_ascii_lowercase().replace([' ', ':'], ""))
        .collect();
    if trusted_roots.is_empty() || trusted_roots.iter().any(|t| t.len() != 40 || !t.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("eap.trusted_root_thumbprints must hold 1 to 10 SHA-1 thumbprints".into());
    }
    Ok(Eap {
        authentication,
        windows_sign_in,
        server_names,
        trusted_roots,
    })
}

// ---------------------------------------------------------------------------------------- firewall rules (16.27)

pub const FIREWALL_GROUP: &str = "ITKJ Configurations";
pub const FIREWALL_RULE_PREFIX: &str = "ITKJCfg-";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub name: String,
    /// `in` / `out`.
    pub direction: String,
    /// `allow` / `block`.
    pub action: String,
    /// `any`, `tcp`, `udp`, `icmpv4`, `icmpv6`, or a number.
    pub protocol: String,
    pub local_ports: Vec<String>,
    pub remote_ports: Vec<String>,
    pub remote_addresses: Vec<String>,
    pub program: Option<String>,
    /// Subset of `domain`, `private`, `public`.
    pub profiles: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRulesSettings {
    pub rules: Vec<FirewallRule>,
}

/// Remote address keywords (16.27) and the names Windows uses.
pub const ADDRESS_KEYWORDS: [(&str, &str); 6] = [
    ("local_subnet", "LocalSubnet"),
    ("dns", "DNS"),
    ("dhcp", "DHCP"),
    ("default_gateway", "DefaultGateway"),
    ("intranet", "Intranet"),
    ("internet", "Internet"),
];

fn port_ok(p: &str) -> bool {
    let one = |x: &str| x.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
    match p.split_once('-') {
        Some((a, b)) => one(a) && one(b) && a.parse::<u32>().ok() <= b.parse::<u32>().ok(),
        None => one(p),
    }
}

fn address_ok(a: &str) -> bool {
    if ADDRESS_KEYWORDS.iter().any(|(k, _)| *k == a) {
        return true;
    }
    if let Some((ip, bits)) = a.split_once('/') {
        return match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => bits.parse::<u8>().is_ok_and(|b| b <= 32),
            Ok(std::net::IpAddr::V6(_)) => bits.parse::<u8>().is_ok_and(|b| b <= 128),
            Err(_) => false,
        };
    }
    if let Some((x, y)) = a.split_once('-') {
        return x.parse::<std::net::IpAddr>().is_ok() && y.parse::<std::net::IpAddr>().is_ok();
    }
    a.parse::<std::net::IpAddr>().is_ok()
}

/// A program path a firewall rule may name (16.27).
pub fn program_ok(p: &str) -> bool {
    const VARS: [&str; 5] = ["%ProgramFiles%", "%ProgramFiles(x86)%", "%ProgramData%", "%SystemRoot%", "%SystemDrive%"];
    let b = p.as_bytes();
    let absolute = b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\";
    let var = VARS.iter().any(|v| starts_ignore_case(p, v) && b.get(v.len()) == Some(&b'\\'));
    (absolute || var)
        && p.chars().count() <= 260
        && !p.starts_with(r"\\")
        && !p.split('\\').any(|s| s == "..")
        && !p.chars().any(|c| c.is_control() || "\"<>|?*".contains(c))
        && (var || !p[2..].contains(':'))
}

pub(super) fn parse_firewall_rules(s: &Map<String, Value>) -> Result<FirewallRulesSettings, String> {
    only(s, &["rules"], "")?;
    let mut rules: Vec<FirewallRule> = Vec::new();
    for (i, r) in objects(s, "rules", 1, 100)?.into_iter().enumerate() {
        let at = format!("rules[{i}].");
        only(
            r,
            &[
                "name",
                "direction",
                "action",
                "protocol",
                "local_ports",
                "remote_ports",
                "remote_addresses",
                "program",
                "profiles",
                "enabled",
            ],
            &at,
        )?;
        let name = text(r, "name")?.ok_or_else(|| format!("{at}name is missing"))?;
        if name.is_empty() || name.chars().count() > 80 || !no_control(&name) {
            return Err(format!("{at}name must be 1 to 80 characters"));
        }
        if rules.iter().any(|x| x.name.eq_ignore_ascii_case(&name)) {
            return Err(format!("rule {} is listed twice", short(&name)));
        }
        let direction = choice(r, "direction", &[("in", "in"), ("out", "out")])?
            .ok_or_else(|| format!("{at}direction is missing"))?;
        let action = choice(r, "action", &[("allow", "allow"), ("block", "block")])?
            .ok_or_else(|| format!("{at}action is missing"))?;
        let protocol = match present(r, "protocol") {
            None => "any".to_string(),
            Some(Value::Number(n)) => match n.as_u64() {
                Some(p) if p <= 255 => p.to_string(),
                _ => return Err(format!("{at}protocol must be 0 to 255")),
            },
            Some(Value::String(p)) if ["any", "tcp", "udp", "icmpv4", "icmpv6"].contains(&p.as_str()) => p.clone(),
            Some(_) => return Err(format!("{at}protocol is not known")),
        };
        let local_ports = texts(r, "local_ports", 20)?;
        let remote_ports = texts(r, "remote_ports", 20)?;
        if (!local_ports.is_empty() || !remote_ports.is_empty()) && protocol != "tcp" && protocol != "udp" {
            return Err(format!("{at}ports go with tcp or udp only"));
        }
        if let Some(p) = local_ports.iter().chain(&remote_ports).find(|p| !port_ok(p)) {
            return Err(format!("{at}{} is not a port or port range", short(p)));
        }
        let remote_addresses = texts(r, "remote_addresses", 50)?;
        if let Some(a) = remote_addresses.iter().find(|a| !address_ok(a)) {
            return Err(format!("{at}{} is not an address, range, or keyword", short(a)));
        }
        let program = opt_text(r, "program")?;
        if program.as_ref().is_some_and(|p| !program_ok(p)) {
            return Err(format!("{at}program must be a full path or start with %ProgramFiles% and the like"));
        }
        let mut profiles = texts(r, "profiles", 3)?;
        if present(r, "profiles").is_none() {
            profiles = vec!["domain".into(), "private".into(), "public".into()];
        }
        if profiles.is_empty() || profiles.iter().any(|p| !["domain", "private", "public"].contains(&p.as_str())) {
            return Err(format!("{at}profiles must be a non-empty subset of domain, private, public"));
        }
        profiles.sort();
        profiles.dedup();
        rules.push(FirewallRule {
            name,
            direction: direction.into(),
            action: action.into(),
            protocol,
            local_ports,
            remote_ports,
            remote_addresses,
            program,
            profiles,
            enabled: opt_flag(r, "enabled")?.unwrap_or(true),
        });
    }
    Ok(FirewallRulesSettings { rules })
}

// --------------------------------------------------------------------------------------------------- VPN (16.28)

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnSettings {
    pub name: String,
    pub server: String,
    /// `Ikev2`, `Sstp`, `L2tp`, `Automatic` (the cmdlet's words).
    pub tunnel: String,
    /// `Eap`, `MSChapv2`, `MachineCertificate` (the cmdlet's words).
    pub authentication: String,
    pub split_tunneling: bool,
    pub routes: Vec<String>,
    pub dns_suffix: Option<String>,
    pub remember_credentials: bool,
    pub replace_existing: bool,
}

impl VpnSettings {
    pub fn key(&self) -> String {
        format!("vpn:{}", self.name.to_lowercase())
    }
    pub fn needs_psk(&self) -> bool {
        self.tunnel == "L2tp"
    }
}

pub(super) fn parse_vpn(s: &Map<String, Value>) -> Result<VpnSettings, String> {
    only(
        s,
        &[
            "name",
            "server",
            "tunnel",
            "authentication",
            "split_tunneling",
            "routes",
            "dns_suffix",
            "remember_credentials",
            "replace_existing",
        ],
        "",
    )?;
    let name = text(s, "name")?.ok_or("name is missing")?;
    // `[]` too: the VPN cmdlets read `*?[]` in a name as wildcards.
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(|c| c.is_control() || "\\/:*?\"<>|[]".contains(c)) {
        return Err("name must be 1 to 100 characters without \\ / : * ? \" < > | [ or ]".into());
    }
    let server = text(s, "server")?.ok_or("server is missing")?;
    if !host_ok(&server) {
        return Err("server must be a host name or IP address".into());
    }
    let tunnel = choice(s, "tunnel", &[("ikev2", "Ikev2"), ("sstp", "Sstp"), ("l2tp", "L2tp"), ("automatic", "Automatic")])?
        .ok_or("tunnel is missing")?;
    let allowed: &[(&str, &str)] = match tunnel {
        "Ikev2" => &[("eap_mschapv2", "Eap"), ("machine_certificate", "MachineCertificate")],
        _ => &[("mschapv2", "MSChapv2"), ("eap_mschapv2", "Eap")],
    };
    let authentication = choice(s, "authentication", allowed)?.unwrap_or(allowed[0].1);
    let split_tunneling = opt_flag(s, "split_tunneling")?.unwrap_or(false);
    let routes = texts(s, "routes", 50)?;
    if !routes.is_empty() && !split_tunneling {
        return Err("routes go with split_tunneling".into());
    }
    if let Some(r) = routes.iter().find(|r| !r.contains('/') || !address_ok(r)) {
        return Err(format!("{} is not a CIDR range", short(r)));
    }
    let dns_suffix = opt_text(s, "dns_suffix")?;
    if dns_suffix.as_ref().is_some_and(|d| !host_ok(d) || d.parse::<std::net::IpAddr>().is_ok()) {
        return Err("dns_suffix must be a DNS name".into());
    }
    Ok(VpnSettings {
        name,
        server,
        tunnel: tunnel.into(),
        authentication: authentication.into(),
        split_tunneling,
        routes,
        dns_suffix,
        remember_credentials: opt_flag(s, "remember_credentials")?.unwrap_or(true),
        replace_existing: opt_flag(s, "replace_existing")?.unwrap_or(false),
    })
}

/// Whether an L2TP pre-shared key meets 16.28: 1 to 255 printable ASCII characters.
pub fn psk_ok(psk: &str) -> bool {
    (1..=255).contains(&psk.len()) && psk.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

// ----------------------------------------------------------------------------------------------- OneDrive (16.29)

pub const ONEDRIVE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\OneDrive";
/// Every value `onedrive` writes (its typed places).
pub const ONEDRIVE_VALUES: [&str; 8] = [
    "KFMSilentOptIn",
    "KFMSilentOptInDesktop",
    "KFMSilentOptInDocuments",
    "KFMSilentOptInPictures",
    "KFMSilentOptInWithNotification",
    "KFMBlockOptOut",
    "FilesOnDemandEnabled",
    "SilentAccountConfig",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderBackup {
    pub tenant_id: String,
    pub desktop: bool,
    pub documents: bool,
    pub pictures: bool,
    pub notify: bool,
    pub block_opt_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneDriveSettings {
    pub folder_backup: Option<FolderBackup>,
    pub files_on_demand: Option<bool>,
    pub silent_account_config: Option<bool>,
}

impl OneDriveSettings {
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        if self.folder_backup.is_some() {
            k.push("onedrive:folder_backup".to_string());
        }
        if self.files_on_demand.is_some() {
            k.push("onedrive:files_on_demand".into());
        }
        if self.silent_account_config.is_some() {
            k.push("onedrive:silent_account_config".into());
        }
        k
    }
}

fn guid_ok(g: &str) -> bool {
    g.len() == 36
        && g.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

pub(super) fn parse_onedrive(s: &Map<String, Value>) -> Result<OneDriveSettings, String> {
    only(s, &["tenant_id", "folder_backup", "files_on_demand", "silent_account_config"], "")?;
    let tenant = opt_text(s, "tenant_id")?.map(|t| t.to_ascii_lowercase());
    if tenant.as_ref().is_some_and(|t| !guid_ok(t)) {
        return Err("tenant_id must be a GUID".into());
    }
    let folder_backup = match object(s, "folder_backup")? {
        None => None,
        Some(f) => {
            only(f, &["folders", "notify", "block_opt_out"], "folder_backup.")?;
            let folders = texts(f, "folders", 3)?;
            if folders.is_empty() || folders.iter().any(|x| !["desktop", "documents", "pictures"].contains(&x.as_str())) {
                return Err("folder_backup.folders must be a non-empty subset of desktop, documents, pictures".into());
            }
            Some(FolderBackup {
                tenant_id: tenant.clone().ok_or("tenant_id is needed with folder_backup")?,
                desktop: folders.iter().any(|x| x == "desktop"),
                documents: folders.iter().any(|x| x == "documents"),
                pictures: folders.iter().any(|x| x == "pictures"),
                notify: opt_flag(f, "notify")?.unwrap_or(false),
                block_opt_out: opt_flag(f, "block_opt_out")?.unwrap_or(false),
            })
        }
    };
    let o = OneDriveSettings {
        folder_backup,
        files_on_demand: opt_flag(s, "files_on_demand")?,
        silent_account_config: opt_flag(s, "silent_account_config")?,
    };
    if o.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(o)
}

// ----------------------------------------------------------------------------------------- Remote Desktop (16.30)

pub const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
pub const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
/// Windows' "Remote Desktop" rule group, language-neutral.
pub const RDP_RULE_GROUP: &str = "@FirewallAPI.dll,-28752";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDesktopSettings {
    pub enabled: Option<bool>,
    pub nla_required: Option<bool>,
    pub firewall: Option<bool>,
}

impl RemoteDesktopSettings {
    pub fn keys(&self) -> Vec<String> {
        [("rdp:enabled", self.enabled), ("rdp:nla_required", self.nla_required), ("rdp:firewall", self.firewall)]
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_string())
            .collect()
    }
}

pub(super) fn parse_remote_desktop(s: &Map<String, Value>) -> Result<RemoteDesktopSettings, String> {
    only(s, &["enabled", "nla_required", "firewall"], "")?;
    let r = RemoteDesktopSettings {
        enabled: opt_flag(s, "enabled")?,
        nla_required: opt_flag(s, "nla_required")?,
        firewall: opt_flag(s, "firewall")?,
    };
    if r.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(r)
}

// --------------------------------------------------------------------------------------------------- Office (16.31)

pub const OFFICE_APPS: [&str; 5] = ["word", "excel", "powerpoint", "access", "visio"];
/// The apps protected view applies to.
pub const PROTECTED_VIEW_APPS: [&str; 3] = ["word", "excel", "powerpoint"];
pub const OFFICE_UPDATE_KEY: &str = r"SOFTWARE\Policies\Microsoft\Office\16.0\Common\OfficeUpdate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfficeSettings {
    pub apps: Vec<String>,
    pub block_internet_macros: Option<bool>,
    /// `vbawarnings` 2, 3, or 4.
    pub vba_warnings: Option<u32>,
    /// Internet files, attachments, unsafe locations: protected view on (true).
    pub protected_view: Option<(bool, bool, bool)>,
    /// `UpdateBranch`.
    pub update_channel: Option<String>,
    pub skip_admins: bool,
}

impl OfficeSettings {
    pub fn user(&self) -> bool {
        self.block_internet_macros.is_some() || self.vba_warnings.is_some() || self.protected_view.is_some()
    }
    pub fn keys(&self) -> Vec<String> {
        let mut k = Vec::new();
        for app in &self.apps {
            if self.block_internet_macros.is_some() {
                k.push(format!("office:{app}.block_internet_macros"));
            }
            if self.vba_warnings.is_some() {
                k.push(format!("office:{app}.vba_warnings"));
            }
            if self.protected_view.is_some() && PROTECTED_VIEW_APPS.contains(&app.as_str()) {
                k.push(format!("office:{app}.protected_view"));
            }
        }
        if self.update_channel.is_some() {
            k.push("office:update_channel".into());
        }
        k
    }
}

/// The user key of an Office app's security settings (16.31).
pub fn office_security_key(app: &str) -> String {
    format!(r"Software\Policies\Microsoft\Office\16.0\{app}\Security")
}

pub(super) fn parse_office(s: &Map<String, Value>) -> Result<OfficeSettings, String> {
    only(
        s,
        &["apps", "block_internet_macros", "vba_warnings", "protected_view", "update_channel", "skip_admins"],
        "",
    )?;
    let mut apps = texts(s, "apps", 5)?;
    if present(s, "apps").is_none() {
        apps = vec!["word".into(), "excel".into(), "powerpoint".into()];
    }
    if apps.is_empty() || apps.iter().any(|a| !OFFICE_APPS.contains(&a.as_str())) {
        return Err("apps must be a non-empty subset of word, excel, powerpoint, access, visio".into());
    }
    apps.sort();
    apps.dedup();
    let vba_warnings = choice(
        s,
        "vba_warnings",
        &[("disable_all", 4u32), ("disable_with_notification", 2), ("disable_except_signed", 3)],
    )?;
    let protected_view = match object(s, "protected_view")? {
        None => None,
        Some(p) => {
            only(p, &["internet_files", "attachments", "unsafe_locations"], "protected_view.")?;
            let f = |k: &str| -> Result<bool, String> {
                opt_flag(p, k)?.ok_or_else(|| format!("protected_view.{k} is missing"))
            };
            Some((f("internet_files")?, f("attachments")?, f("unsafe_locations")?))
        }
    };
    let update_channel = choice(
        s,
        "update_channel",
        &[
            ("current", "Current"),
            ("current_preview", "FirstReleaseCurrent"),
            ("monthly_enterprise", "MonthlyEnterprise"),
            ("semi_annual", "Deferred"),
            ("semi_annual_preview", "FirstReleaseDeferred"),
        ],
    )?
    .map(str::to_string);
    let o = OfficeSettings {
        apps,
        block_internet_macros: opt_flag(s, "block_internet_macros")?,
        vba_warnings,
        protected_view,
        update_channel,
        skip_admins: opt_flag(s, "skip_admins")?.unwrap_or(false),
    };
    if o.keys().is_empty() {
        return Err("nothing is set".into());
    }
    Ok(o)
}

// ------------------------------------------------------------------------------- typed and never-written (16.18)

/// Stage 3 machine places that belong to a type: OneDrive's values, Remote Desktop's two, the Office update
/// channel.
pub fn machine_typed3(path: &str, name: Option<&str>) -> Option<&'static str> {
    let is = |p: &str, n: &str| path.eq_ignore_ascii_case(p) && name.is_none_or(|x| x.eq_ignore_ascii_case(n));
    if path.eq_ignore_ascii_case(ONEDRIVE_POLICY)
        && name.is_none_or(|n| ONEDRIVE_VALUES.iter().any(|v| v.eq_ignore_ascii_case(n)))
    {
        return Some("onedrive");
    }
    if is(TERMINAL_SERVER, "fDenyTSConnections") || is(RDP_TCP, "UserAuthentication") {
        return Some("remote_desktop");
    }
    if is(OFFICE_UPDATE_KEY, "UpdateBranch") {
        return Some("office");
    }
    None
}

/// Stage 3 user places that belong to a type: mapped drives (the `Network` key and the drive labels), Office's
/// security values, and `LegacyDefaultPrinterMode`.
/// `Network\<letter>`: a mapped drive's key (16.23).
fn drive_key(path: &str) -> bool {
    path.split_once('\\').is_some_and(|(top, letter)| {
        top.eq_ignore_ascii_case("Network") && letter.len() == 1 && letter.chars().all(|c| c.is_ascii_alphabetic())
    })
}

/// A user-hive key the stage 3 types own as a whole and may delete when empty.
pub fn user_typed_key3(path: &str) -> Option<&'static str> {
    if drive_key(path) {
        return Some("mapped_drives");
    }
    if under(path, r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2")
        && path.split('\\').count() == 7
        && path.rsplit('\\').next().is_some_and(|k| k.starts_with("##"))
    {
        return Some("mapped_drives");
    }
    None
}

pub fn user_typed3(path: &str, name: Option<&str>) -> Option<&'static str> {
    if drive_key(path) {
        return Some("mapped_drives");
    }
    if under(path, r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2")
        && name.is_none_or(|n| n.eq_ignore_ascii_case("_LabelFromReg"))
        && path.split('\\').count() == 7
        && path.rsplit('\\').next().is_some_and(|k| k.starts_with("##"))
    {
        return Some("mapped_drives");
    }
    if path.eq_ignore_ascii_case(r"Software\Microsoft\Windows NT\CurrentVersion\Windows")
        && name.is_some_and(|n| n.eq_ignore_ascii_case("LegacyDefaultPrinterMode"))
    {
        return Some("printers");
    }
    for app in OFFICE_APPS {
        let key = office_security_key(app);
        let names: &[&str] = &["blockcontentexecutionfrominternet", "vbawarnings"];
        if path.eq_ignore_ascii_case(&key) && name.is_none_or(|n| names.iter().any(|x| x.eq_ignore_ascii_case(n))) {
            return Some("office");
        }
        let pv: &[&str] = &["DisableInternetFilesInPV", "DisableAttachmentsInPV", "DisableUnsafeLocationsInPV"];
        if path.eq_ignore_ascii_case(&format!(r"{key}\ProtectedView"))
            && name.is_none_or(|n| pv.iter().any(|x| x.eq_ignore_ascii_case(n)))
        {
            return Some("office");
        }
    }
    None
}

/// Stage 3 places no configuration writes as registry values (16.18), with why.
pub fn never_written3(path: &str, name: Option<&str>, user: bool) -> Option<String> {
    if user {
        // A user's own certificate stores: trusted roots planted there bypass the certificates type.
        const USER_KEYS: &[&str] = &[r"Software\Microsoft\SystemCertificates", r"Software\Policies\Microsoft\SystemCertificates"];
        return USER_KEYS
            .iter()
            .find(|k| under(path, k))
            .map(|k| format!("{k} is never written by configurations: the certificate stores"));
    }
    const KEYS: &[(&str, &str)] = &[
        (r"SOFTWARE\Microsoft\SystemCertificates", "the certificate stores: use the certificates type"),
        (r"SOFTWARE\Policies\Microsoft\SystemCertificates", "the certificate stores: use the certificates type"),
        (r"SOFTWARE\Microsoft\EnterpriseCertificates", "the certificate stores: use the certificates type"),
        (r"SYSTEM\CurrentControlSet\Control\ComputerName", "the device's name: use the device_name type"),
        (r"SYSTEM\CurrentControlSet\Control\Print\Connections", "per-machine printers: use the printers type"),
        (r"SOFTWARE\Microsoft\Policies\LAPS", "Windows' own local administrator password management"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS", "Windows' own local administrator password management"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS", "Windows' own local administrator password management"),
        (r"SOFTWARE\Policies\Microsoft Services\AdmPwd", "Windows' own local administrator password management"),
    ];
    for (k, why) in KEYS {
        if under(path, k) {
            return Some(format!("{k} is never written by configurations: {why}"));
        }
    }
    let tcpip = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    if path.eq_ignore_ascii_case(tcpip) {
        let names = ["Hostname", "NV Hostname", "Domain", "NV Domain"];
        match name {
            None => return Some(format!("{tcpip} is never written as a whole by configurations")),
            Some(n) if names.iter().any(|x| x.eq_ignore_ascii_case(n)) => {
                return Some(format!("{tcpip}\\{n} is never written by configurations: the device's name and domain"))
            }
            _ => {}
        }
    }
    if path.eq_ignore_ascii_case(RDP_TCP) && name.is_none_or(|n| n.eq_ignore_ascii_case("PortNumber")) {
        return Some("the Remote Desktop port is never changed by configurations".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().cloned().expect("object")
    }

    #[test]
    fn sha1_and_base64_match_known_values() {
        assert_eq!(hex_lower(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex_lower(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        let long = vec![b'a'; 1000];
        assert_eq!(hex_lower(&sha1(&long)), "291e9a6c66994949b57ba5e650361e98fc36b1ba");
        assert_eq!(base64_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("aGVs\nbG8h"), Some(b"hello!".to_vec()));
        assert_eq!(base64_decode("a$b"), None);
    }

    #[test]
    fn domain_join_and_restart_rules() {
        let d = parse_domain_join(&obj(json!({ "domain": "Corp.Example", "username": "CORP\\svc-join",
            "ou": "OU=Workstations,DC=corp,DC=example", "restart": { "mode": "at_time", "time": "02:30" } })))
        .unwrap();
        assert_eq!(d.domain, "corp.example");
        assert_eq!(d.restart.time, Some((2, 30)));
        assert_eq!(d.restart.message, DEFAULT_RESTART_MESSAGE);
        for bad in [
            json!({ "domain": "corp", "username": "a\\b" }),
            json!({ "domain": "corp.example", "username": "nobody" }),
            json!({ "domain": "corp.example", "username": "a@corp.example", "ou": "OU=X,DC=other,DC=example" }),
            json!({ "domain": "corp.example", "username": "a\\b", "restart": { "mode": "at_time" } }),
            json!({ "domain": "corp.example", "username": "a\\b", "restart": { "mode": "at_time", "time": "25:00" } }),
            json!({ "domain": "corp.example", "username": "a\\b", "password": "x" }),
        ] {
            assert!(parse_domain_join(&obj(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn device_names_expand_within_fifteen_characters() {
        let p = |pattern: &str, code: Option<&str>| {
            let mut s = json!({ "pattern": pattern });
            if let Some(c) = code {
                s["client_code"] = json!(c);
            }
            parse_device_name(&obj(s)).unwrap()
        };
        let inputs = NameInputs {
            serial: "ab12-cd34-ef56-7890".into(),
            asset: "To Be Filled By O.E.M.".into(),
            random4: "K7Q2".into(),
        };
        assert_eq!(p("{client}-{serial:6}", Some("acme")).expand(&inputs).unwrap(), "ACME-6-7890");
        // A long serial is cut from the left to fit.
        assert_eq!(p("PC-{serial}", None).expand(&inputs).unwrap(), "PC-34-EF56-7890");
        assert_eq!(p("PC-{random4}", None).expand(&inputs).unwrap(), "PC-K7Q2");
        assert!(p("{client}-1", None).expand(&inputs).unwrap_err().contains("abbreviation"));
        assert!(p("{asset}", None).expand(&inputs).unwrap_err().contains("asset tag"));
        let vm = NameInputs { serial: "0".into(), ..inputs.clone() };
        assert!(p("PC-{serial}", None).expand(&vm).unwrap_err().contains("serial"));
        assert!(p("1234", None).expand(&inputs).is_err(), "only digits");
        assert!(p("ACME-LONGLONGNAME1", None).expand(&inputs).is_err());
        assert!(parse_device_name(&obj(json!({ "pattern": "{nope}" }))).is_err());
        assert!(parse_device_name(&obj(json!({ "pattern": "a b" }))).is_err());
    }

    #[test]
    fn admin_password_and_group_rules() {
        let a = parse_admin_password(&obj(json!({ "account": "named", "name": "itkj-admin" }))).unwrap();
        assert_eq!((a.every_days, a.length, a.key()), (30, 24, "accounts:itkj-admin.password".to_string()));
        assert!(parse_admin_password(&obj(json!({ "account": "named", "name": "ITKJJIT_1" }))).is_err());
        assert!(parse_admin_password(&obj(json!({ "account": "named", "name": "Administrator" }))).is_err());
        assert!(parse_admin_password(&obj(json!({ "account": "builtin", "length": 12 }))).is_err());
        assert!(parse_admin_password(&obj(json!({ "account": "builtin", "name": "x" }))).is_err());
        let g = parse_local_groups(&obj(json!({ "groups": [
            { "group": "administrators", "add": ["CORP\\IT Admins"], "remove": [".\\pat"] },
            { "group": "S-1-5-32-555", "add": ["S-1-12-1-1-2-3-4"] } ] })))
        .unwrap();
        assert_eq!(g.keys(), vec![
            "group:s-1-5-32-544:corp\\it admins".to_string(),
            "group:s-1-5-32-544:.\\pat".into(),
            "group:s-1-5-32-555:s-1-12-1-1-2-3-4".into()
        ]);
        assert!(parse_local_groups(&obj(json!({ "groups": [ { "group": "users", "add": ["x"] } ] }))).is_err());
        assert!(parse_local_groups(&obj(json!({ "groups": [ { "group": "users", "add": ["A\\b"], "remove": ["a\\B"] } ] }))).is_err());
    }

    #[test]
    fn drives_printers_and_certificates_rules() {
        let d = parse_mapped_drives(&obj(json!({ "drives": [
            { "letter": "s", "path": "\\\\files01\\shared", "label": "Shared" },
            { "letter": "H", "path": "\\\\files01\\home$\\%USERNAME%", "mode": "enforce" } ] })))
        .unwrap();
        assert_eq!((d.drives[0].letter, d.drives[0].key()), ('S', "drive:s".to_string()));
        for bad in ["\\\\files01", "\\\\a@ssl\\x", "C:\\x", "\\\\files01\\..\\x"] {
            assert!(parse_mapped_drives(&obj(json!({ "drives": [ { "letter": "S", "path": bad } ] }))).is_err(), "{bad}");
        }
        assert!(parse_mapped_drives(&obj(json!({ "drives": [ { "letter": "C", "path": "\\\\a\\b" } ] }))).is_err());
        let p = parse_printers(&obj(json!({ "shared": [ { "path": "\\\\print01\\Accounting" } ],
            "tcpip": [ { "name": "Front desk", "address": "10.0.5.20" },
                       { "name": "Lab", "address": "lab.corp.example", "protocol": "ipp", "tls": true } ],
            "default_printer": { "printer": "front desk" } })))
        .unwrap();
        assert_eq!((p.tcpip[0].port, p.tcpip[0].driver), (9100, PrinterDriver::Pcl6));
        assert_eq!(p.tcpip[1].ipp_url(), "ipps://lab.corp.example:443/ipp/print");
        assert_eq!(p.tcpip[0].port_name(), "ITKJ_10.0.5.20_9100");
        assert!(parse_printers(&obj(json!({ "tcpip": [ { "name": "x", "address": "a", "protocol": "lpr" } ] }))).is_err());
        assert!(parse_printers(&obj(json!({ "shared": [], "tcpip": [] }))).is_err());
        assert!(parse_printers(&obj(json!({ "shared": [ { "path": "\\\\p\\x" } ], "default_printer": { "printer": "y" } }))).is_err());

        let der: Vec<u8> = std::iter::once(0x30).chain((0..100).map(|i| i as u8)).collect();
        let b64 = |b: &[u8]| {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut s = String::new();
            for c in b.chunks(3) {
                let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
                for i in 0..4 {
                    if i <= c.len() {
                        s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                    } else {
                        s.push('=');
                    }
                }
            }
            s
        };
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", b64(&der));
        let c = parse_certificates(&obj(json!({ "certificates": [ { "store": "root", "data": pem } ] }))).unwrap();
        assert_eq!(c.certificates[0].der, der);
        assert_eq!(c.certificates[0].key(), format!("cert:root:{}", hex_lower(&sha1(&der))));
        assert!(parse_certificates(&obj(json!({ "certificates": [ { "store": "root", "data": "-----BEGIN PRIVATE KEY-----x" } ] }))).is_err());
        assert!(parse_certificates(&obj(json!({ "certificates": [ { "store": "my", "data": b64(&der) } ] }))).is_err());
    }

    #[test]
    fn firewall_vpn_onedrive_rdp_and_office_rules() {
        let f = parse_firewall_rules(&obj(json!({ "rules": [ { "name": "App", "direction": "in", "action": "allow",
            "protocol": "tcp", "local_ports": ["8443", "9000-9010"], "remote_addresses": ["local_subnet", "10.0.0.0/8"],
            "program": "%ProgramFiles%\\Acme\\app.exe" } ] })))
        .unwrap();
        assert_eq!(f.rules[0].profiles, vec!["domain", "private", "public"]);
        for bad in [
            json!({ "name": "x", "direction": "in", "action": "allow", "local_ports": ["80"] }),
            json!({ "name": "x", "direction": "in", "action": "allow", "protocol": "tcp", "local_ports": ["0"] }),
            json!({ "name": "x", "direction": "in", "action": "allow", "program": "..\\x.exe" }),
            json!({ "name": "x", "direction": "in", "action": "allow", "program": "\\\\srv\\x.exe" }),
            json!({ "name": "x", "direction": "up", "action": "allow" }),
        ] {
            assert!(parse_firewall_rules(&obj(json!({ "rules": [bad.clone()] }))).is_err(), "{bad}");
        }
        let v = parse_vpn(&obj(json!({ "name": "Acme VPN", "server": "vpn.acme.example", "tunnel": "l2tp",
            "split_tunneling": true, "routes": ["10.20.0.0/16"] })))
        .unwrap();
        assert!(v.needs_psk() && v.authentication == "MSChapv2");
        assert!(parse_vpn(&obj(json!({ "name": "x", "server": "v", "tunnel": "ikev2", "authentication": "mschapv2" }))).is_err());
        assert!(parse_vpn(&obj(json!({ "name": "x", "server": "v", "tunnel": "pptp" }))).is_err());
        assert!(parse_onedrive(&obj(json!({ "folder_backup": { "folders": ["desktop"] } }))).is_err(), "needs the tenant");
        assert!(parse_onedrive(&obj(json!({}))).is_err());
        assert!(parse_remote_desktop(&obj(json!({ "port": 3390 }))).is_err());
        let o = parse_office(&obj(json!({ "vba_warnings": "disable_all", "protected_view": { "internet_files": true,
            "attachments": true, "unsafe_locations": false }, "apps": ["visio", "word"] })))
        .unwrap();
        assert_eq!(o.keys(), vec!["office:visio.vba_warnings", "office:word.vba_warnings", "office:word.protected_view"]);
        assert!(parse_office(&obj(json!({ "vba_warnings": "enable_all" }))).is_err());
    }

    /// Program paths with letters outside ASCII, some of them where one of the %variables% would end.
    #[test]
    fn program_paths_with_letters_outside_ascii_are_read() {
        for path in [
            r"C:\Program Files\Müller\app.exe",
            r"C:\Programmé\x.exe",
            r"C:\Apps\名前\名前.exe",
            r"C:\Größe\Prüfung\Übersicht.exe",
            r"%ProgramFiles%\Müller\app.exe",
            r"%programdata%\名前\x.exe",
        ] {
            assert!(program_ok(path), "{path}");
            let rule = json!({ "name": "Prüfung", "direction": "out", "action": "allow", "program": path });
            let f = parse_firewall_rules(&obj(json!({ "rules": [rule] }))).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(f.rules[0].program.as_deref(), Some(path));
        }
        // At every length, so a letter lies across the end of each variable's name.
        for n in 0..24 {
            for letter in ["é", "€", "😀"] {
                assert!(!program_ok(&format!("{}{letter}{letter}", "x".repeat(n))));
                assert!(!program_ok(&format!("%ProgramFiles{}{letter}", "%".repeat(n))));
            }
        }
    }

    #[test]
    fn stage_three_places_are_typed_or_never_written() {
        assert_eq!(machine_typed3(ONEDRIVE_POLICY, Some("KFMBlockOptOut")), Some("onedrive"));
        assert_eq!(machine_typed3(RDP_TCP, Some("UserAuthentication")), Some("remote_desktop"));
        assert_eq!(user_typed3(r"Network\S", Some("RemotePath")), Some("mapped_drives"));
        assert_eq!(
            user_typed3(r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##files01#shared", Some("_LabelFromReg")),
            Some("mapped_drives")
        );
        assert_eq!(user_typed3(&office_security_key("excel"), Some("VBAWarnings")), Some("office"));
        assert!(never_written3(r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\x", Some("Blob"), false).is_some());
        assert!(never_written3(RDP_TCP, Some("PortNumber"), false).is_some());
        assert!(never_written3(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", Some("NV Hostname"), false).is_some());
        assert!(never_written3(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", Some("EnableICMPRedirect"), false).is_none());
        // The user's own certificate stores, through a registry part too.
        for p in [r"Software\Microsoft\SystemCertificates\Root\Certificates\AB12", r"software\policies\microsoft\systemcertificates"] {
            assert!(never_written3(p, Some("Blob"), true).is_some(), "{p}");
            assert!(super::super::registry_refused(p, Some("Blob"), true).is_some(), "{p}");
        }
        assert!(super::super::registry_refused(r"Software\Acme", Some("Server"), true).is_none());
    }
}
