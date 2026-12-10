//! Restricted task adapters (D9, design 2.1 and 24 "change receipts").
//!
//! OWNER: adapters subagent D (this folder). Each adapter is a fixed, typed operation. Parameters come only from the
//! catalog item's `allowed` object in the signed policy: the user picks one of the listed values, never free text.
//! Validation (`validate`) is pure and unit-tested; running (`run`) changes the machine and is never called by unit
//! tests.
//!
//! # `allowed` and `params` per adapter
//!
//! Fields of `allowed` this build does not know are ignored; a known field with the wrong type or a bad value makes
//! the whole item invalid. Parameter names other than the ones below are refused. Names are matched
//! case-insensitively and the policy's spelling is what runs.
//!
//! | Adapter | `allowed` | `params` |
//! | --- | --- | --- |
//! | `service.restart` | `{"services": ["Spooler", ...]}` (1 to 64 names, `[A-Za-z0-9_.-]`, at most 256 characters, never one of [`PROTECTED_SERVICES`]) | `{"service": "<one of them>"}` |
//! | `print.clear_queue` | `{"printers": ["<local printer name>", ...]}` (1 to 64 names, at most 256 characters, no control characters, no `\ / , " * ? < > \|`) | `{"printer": "<one of them>"}` |
//! | `print.restart_spooler` | `{}` (or absent) | none |
//! | `network.flush_dns` | `{}` (or absent) | none |
//! | `network.renew_dhcp` | `{}`, or `{"adapters": ["Ethernet", "*", ...]}` (1 to 64 adapter names, same rules as printers plus no `% ^ & ;` and no leading `/` or `-`; `"*"` alone is the "all adapters" entry) | `{"adapter": "<one of them>"}`; no `adapter` (or `"*"`) means all adapters, allowed only when `allowed` has no list or lists `"*"` |
//! | `network.set_dns` | `{"adapters": ["Ethernet", "*", ...], "server_sets": [{"name": "Office DNS", "servers": ["10.0.0.10", "10.0.0.11"]}, {"name": "Automatic (DHCP)", "servers": []}]}` (both required; `adapters` as for `network.renew_dhcp`, where `"*"` means any adapter that exists on the device; 1 to 16 sets with unique names, case-insensitively, of 1 to 64 characters without control or direction characters or surrounding spaces; `servers` holds at most 4 distinct IPv4 or IPv6 literals, no host names, zone IDs, spaces, unspecified, broadcast, or multicast addresses; an empty list means "obtain DNS servers automatically") | `{"adapter": "<one of them, or any adapter on the device when \"*\" is listed>", "server_set": "<a set name>"}`, both required; `"*"` is never a choice |
//! | `software.install` | `{"path": "C:\\Packages\\x.msi", "sha256": "<64 hex>", "type": "msi \| exe", "properties": ["ALLUSERS=1"], "switches": ["/S"], "timeout_s": 1800}` | none |
//! | `diagnostics.collect` | `{}` (or absent) | none |
//!
//! `network.set_dns` applies a set with `netsh.exe` (see [`netsh_dns_steps`]): each address family with servers in
//! the set gets them as static servers in the listed order; a family with none (both, for an empty set) is set to
//! obtain its DNS servers through DHCP, so the adapter ends up with exactly the set and no leftover static servers.
//!
//! `software.install`: `path` is an absolute drive-letter path (at most 1024 characters, no `..` or `.` components,
//! no `/`, `"`, alternate data streams, trailing dots or spaces) whose extension matches `type`; `evidence::collect`
//! checks it again in depth. `properties` (MSI only, at most 32) are public `NAME=value` properties checked with
//! `manifest::msi_arguments`; the run always adds `/qn /norestart`. `switches` (exe only, at most 32) are single
//! tokens without whitespace, quotes, `%`, `^`, `&`, `|`, `<`, `>`. `timeout_s` is 60 to 7200 (default 1800).

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::device_adapters;

use std::net::IpAddr;

use serde::Serialize;
use serde_json::{json, Map, Value};

use kajigger_jit_common::consts::{BROKER_SERVICE, SUPERVISOR_SERVICE};
use kajigger_jit_common::ui::ParamChoice;

use crate::util;

/// The adapters this build knows. A catalog item naming anything else is refused.
#[allow(dead_code)] // Used by lab tests or kept for later callers.
pub const ADAPTERS: [&str; 8] = [
    "service.restart",
    "print.clear_queue",
    "print.restart_spooler",
    "network.flush_dns",
    "network.renew_dhcp",
    "network.set_dns",
    "software.install",
    "diagnostics.collect",
];

/// Longest service, printer, or adapter name.
pub const MAX_NAME: usize = 256;
/// Most names in one list.
pub const MAX_LIST: usize = 64;
/// Most MSI properties or installer switches.
pub const MAX_ARGUMENTS: usize = 32;
/// Longest package path.
pub const MAX_PATH: usize = 1024;
pub const INSTALL_TIMEOUT_MIN_S: u64 = 60;
pub const INSTALL_TIMEOUT_MAX_S: u64 = 7200;
pub const INSTALL_TIMEOUT_DEFAULT_S: u64 = 1800;
/// Most DNS server sets in one `network.set_dns` item.
pub const MAX_DNS_SETS: usize = 16;
/// Longest DNS server set name.
pub const MAX_DNS_SET_NAME: usize = 64;
/// Most DNS servers in one set.
pub const MAX_DNS_SERVERS: usize = 4;

/// Services `service.restart` never touches, whatever policy says: this module's own services and the endpoint
/// agent (stopping them would end the task midway or turn off the guard), and services whose stop turns off logging
/// or protection or takes Windows down.
pub const PROTECTED_SERVICES: [&str; 16] = [
    BROKER_SERVICE,
    SUPERVISOR_SERVICE,
    "ITKJEndpointAgent",
    "EventLog",
    "WinDefend",
    "WdNisSvc",
    "Sense",
    "MpsSvc",
    "BFE",
    "wscsvc",
    "SecurityHealthService",
    "SamSs",
    "LSM",
    "RpcSs",
    "RpcEptMapper",
    "DcomLaunch",
];

pub const OUTCOME_SUCCEEDED: &str = "succeeded";
pub const OUTCOME_FAILED: &str = "failed";

/// A task whose parameters passed validation against the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validated {
    ServiceRestart {
        service: String,
    },
    PrintClearQueue {
        printer: String,
    },
    PrintRestartSpooler,
    FlushDns,
    RenewDhcp {
        adapter: Option<String>,
    },
    /// `servers` empty: obtain DNS servers automatically (DHCP).
    SetDns {
        adapter: String,
        set_name: String,
        servers: Vec<IpAddr>,
    },
    SoftwareInstall(SoftwarePackage),
    DiagnosticsCollect,
}

impl Validated {
    /// The adapter name this task came from.
    pub fn adapter(&self) -> &'static str {
        match self {
            Validated::ServiceRestart { .. } => "service.restart",
            Validated::PrintClearQueue { .. } => "print.clear_queue",
            Validated::PrintRestartSpooler => "print.restart_spooler",
            Validated::FlushDns => "network.flush_dns",
            Validated::RenewDhcp { .. } => "network.renew_dhcp",
            Validated::SetDns { .. } => "network.set_dns",
            Validated::SoftwareInstall(_) => "software.install",
            Validated::DiagnosticsCollect => "diagnostics.collect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwarePackage {
    /// Absolute local path of the package as policy names it.
    pub path: String,
    /// The pinned digest.
    pub sha256: String,
    /// `msi` or `exe`.
    pub kind: String,
    /// MSI: `NAME=value` properties; exe: fixed switches. Each already validated.
    pub arguments: Vec<String>,
    pub timeout_s: u64,
}

/// Checks `params` (what the user picked) against the catalog item's `allowed` object for `adapter`. Unknown
/// adapters, unknown parameter names, values not in the allowed lists, and malformed `allowed` objects are refused
/// with a plain message.
pub fn validate(adapter: &str, allowed: &Value, params: &Map<String, Value>) -> Result<Validated, String> {
    match adapter {
        "service.restart" => {
            let services = services_of(allowed)?;
            let service = pick(params, "service", &services, "service")?;
            Ok(Validated::ServiceRestart { service })
        }
        "print.clear_queue" => {
            let printers = printers_of(allowed)?;
            let printer = pick(params, "printer", &printers, "printer")?;
            Ok(Validated::PrintClearQueue { printer })
        }
        "print.restart_spooler" | "network.flush_dns" | "diagnostics.collect" => {
            object_or_empty(allowed)?;
            no_params(params)?;
            Ok(match adapter {
                "print.restart_spooler" => Validated::PrintRestartSpooler,
                "network.flush_dns" => Validated::FlushDns,
                _ => Validated::DiagnosticsCollect,
            })
        }
        "network.renew_dhcp" => {
            let list = adapters_of(allowed)?;
            let all_allowed = list.as_ref().is_none_or(|l| l.iter().any(|n| n == ALL_ADAPTERS));
            // "*" listed together with names lets the user name any adapter on the device; "*" alone keeps meaning
            // "all adapters" only.
            let any_named = list
                .as_ref()
                .is_some_and(|l| l.iter().any(|n| n == ALL_ADAPTERS) && l.iter().any(|n| n != ALL_ADAPTERS));
            let named: Vec<String> = list
                .unwrap_or_default()
                .into_iter()
                .filter(|n| n != ALL_ADAPTERS)
                .collect();
            only_keys(params, &["adapter"])?;
            match params.get("adapter") {
                None => {}
                Some(Value::String(s)) if s == ALL_ADAPTERS => {}
                // With "*" listed, any adapter name that passes the name rules; the run refuses one that does not
                // exist on the device.
                Some(Value::String(s)) if any_named && !named.iter().any(|n| same_name(n, s)) => {
                    check_adapter_name(s).map_err(|_| "the network adapter name is not valid".to_string())?;
                    return Ok(Validated::RenewDhcp {
                        adapter: Some(s.clone()),
                    });
                }
                Some(_) => {
                    let adapter = pick(params, "adapter", &named, "network adapter")?;
                    return Ok(Validated::RenewDhcp { adapter: Some(adapter) });
                }
            }
            if all_allowed {
                Ok(Validated::RenewDhcp { adapter: None })
            } else {
                Err("choose one of the allowed network adapters".into())
            }
        }
        "network.set_dns" => {
            let dns = dns_of(allowed)?;
            only_keys(params, &["adapter", "server_set"])?;
            let adapter = match params.get("adapter") {
                Some(Value::String(s)) if s == ALL_ADAPTERS => return Err("choose one network adapter".into()),
                Some(Value::String(s)) if dns.any_adapter && !dns.adapters.iter().any(|n| same_name(n, s)) => {
                    check_adapter_name(s).map_err(|_| "the network adapter name is not valid".to_string())?;
                    s.clone()
                }
                v => pick_value(v, &dns.adapters, "network adapter")?,
            };
            let names: Vec<String> = dns.sets.iter().map(|s| s.name.clone()).collect();
            let set_name = pick_value(params.get("server_set"), &names, "DNS server set")?;
            let servers = dns
                .sets
                .into_iter()
                .find(|s| s.name == set_name)
                .map(|s| s.servers)
                .unwrap_or_default();
            Ok(Validated::SetDns {
                adapter,
                set_name,
                servers,
            })
        }
        "software.install" => {
            let pkg = package_of(allowed)?;
            no_params(params)?;
            Ok(Validated::SoftwareInstall(pkg))
        }
        other => Err(format!(
            "the task type {} is not supported",
            util::clean_text_max(other, 64)
        )),
    }
}

/// Checks only the catalog item's `allowed` object (no parameters). The broker uses it to leave malformed items
/// out of the catalog it shows.
pub fn check_allowed(adapter: &str, allowed: &Value) -> Result<(), String> {
    match adapter {
        "service.restart" => services_of(allowed).map(|_| ()),
        "print.clear_queue" => printers_of(allowed).map(|_| ()),
        "print.restart_spooler" | "network.flush_dns" | "diagnostics.collect" => object_or_empty(allowed).map(|_| ()),
        "network.renew_dhcp" => adapters_of(allowed).map(|_| ()),
        "network.set_dns" => dns_of(allowed).map(|_| ()),
        "software.install" => package_of(allowed).map(|_| ()),
        other => Err(format!(
            "the task type {} is not supported",
            util::clean_text_max(other, 64)
        )),
    }
}

/// The choices the UI offers for an item (contract `CatalogItemView.params`). Empty for adapters without
/// parameters and for a malformed `allowed` object (which [`validate`] refuses anyway). For `network.renew_dhcp`
/// with `"*"` in the list, `"*"` is offered as a choice and means all adapters. For `network.set_dns` the listed
/// adapter names (never `"*"`, which there means "any adapter on the device") and the set names.
pub fn param_choices(adapter: &str, allowed: &Value) -> Vec<ParamChoice> {
    param_choices_on_device(adapter, allowed, &[])
}

/// One network adapter as the device lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAdapter {
    pub name: String,
    /// `IfType` (`IF_TYPE_*`).
    pub if_type: u32,
}

/// `IF_TYPE_SOFTWARE_LOOPBACK` and `IF_TYPE_TUNNEL`: never offered.
const IF_TYPE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;

/// The device's adapter names worth offering when policy lists `"*"` (pure): valid by the same name rules, no
/// loopback or tunnel adapters, no duplicates, sorted.
pub fn device_choices(device: &[DeviceAdapter]) -> Vec<String> {
    let mut names: Vec<String> = device
        .iter()
        .filter(|a| a.if_type != IF_TYPE_LOOPBACK && a.if_type != IF_TYPE_TUNNEL)
        .filter(|a| check_adapter_name(&a.name).is_ok() && a.name != ALL_ADAPTERS)
        .map(|a| a.name.clone())
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    dedupe(names)
}

/// [`param_choices`] with the device's own adapters (`device_choices`) added where policy lists `"*"`:
/// `network.set_dns` offers them as adapters; `network.renew_dhcp`, when it lists `"*"` together with names, offers
/// `"*"` (all adapters), the listed names, and them.
pub fn param_choices_on_device(adapter: &str, allowed: &Value, device: &[String]) -> Vec<ParamChoice> {
    let one = |name: &str, label: &str, choices: Vec<String>| ParamChoice {
        name: name.into(),
        label: label.into(),
        choices: dedupe(choices),
    };
    let choice = |name: &str, label: &str, choices: Vec<String>| vec![one(name, label, choices)];
    match adapter {
        "service.restart" => services_of(allowed)
            .map(|l| choice("service", "Service", l))
            .unwrap_or_default(),
        "print.clear_queue" => printers_of(allowed)
            .map(|l| choice("printer", "Printer", l))
            .unwrap_or_default(),
        "network.renew_dhcp" => match adapters_of(allowed) {
            Ok(Some(mut l)) => {
                if l.iter().any(|n| n == ALL_ADAPTERS) && l.iter().any(|n| n != ALL_ADAPTERS) {
                    l.extend(device.iter().cloned());
                }
                choice("adapter", "Network adapter", l)
            }
            _ => Vec::new(),
        },
        "network.set_dns" => match dns_of(allowed) {
            Ok(d) => vec![
                one("adapter", "Network adapter", {
                    let mut names = d.adapters;
                    if d.any_adapter {
                        names.extend(device.iter().cloned());
                    }
                    names
                }),
                one(
                    "server_set",
                    "DNS servers",
                    d.sets.into_iter().map(|s| s.name).collect(),
                ),
            ],
            Err(_) => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// A change receipt (design 24): what ran, what it changed, and whether it worked.
#[derive(Debug, Clone, Serialize)]
pub struct Receipt {
    pub adapter: String,
    /// `succeeded | failed`
    pub outcome: String,
    pub started_at: String,
    pub finished_at: String,
    /// State before and after (for example the service state), adapter-specific.
    pub before: Value,
    pub after: Value,
    /// Plain-text lines describing the changes.
    pub changes: Vec<String>,
    /// Where diagnostics were written, readable by the requester.
    pub output_path: Option<String>,
    pub details: String,
}

impl Receipt {
    /// A receipt for a task starting now: outcome `failed` until [`Receipt::finish`] says otherwise, empty state.
    pub fn begin(adapter: &str) -> Receipt {
        Receipt {
            adapter: adapter.to_string(),
            outcome: OUTCOME_FAILED.into(),
            started_at: util::rfc3339(time::OffsetDateTime::now_utc()),
            finished_at: String::new(),
            before: json!({}),
            after: json!({}),
            changes: Vec::new(),
            output_path: None,
            details: String::new(),
        }
    }

    /// Stamps the finish time and outcome. `details` and every change line pass through `util::clean_text`.
    pub fn finish(mut self, succeeded: bool, details: impl AsRef<str>) -> Receipt {
        self.finished_at = util::rfc3339(time::OffsetDateTime::now_utc());
        self.outcome = if succeeded { OUTCOME_SUCCEEDED } else { OUTCOME_FAILED }.into();
        self.details = util::clean_text(details.as_ref());
        self.changes = self
            .changes
            .iter()
            .map(|c| util::clean_text(c))
            .filter(|c| !c.is_empty())
            .collect();
        self
    }

    /// Adds one change line.
    pub fn change(&mut self, line: impl Into<String>) {
        self.changes.push(line.into());
    }
}

/// What a running task may use.
pub struct TaskContext<'a> {
    pub requester_sid: &'a str,
    /// The request's local ID (a UUID); names output folders.
    pub local_id: &'a str,
    /// `%ProgramData%\ITKJ\JIT`.
    pub data_dir: &'a std::path::Path,
    /// `%ProgramData%\ITKJ\JIT\staging`.
    pub staging_root: &'a std::path::Path,
    /// Guardrails from the signed policy, applied to a package's scan as for elevated applications (D9).
    pub require_scan: bool,
    pub deny_on_scan_unavailable: bool,
    /// A technician approved this run (a server grant); a local automatic approval is not.
    pub human_approved: bool,
}

/// Why a package's scan result stops its installation, if it does (D7, D9): a detection always does; with
/// `require_scan`, a result other than `no_detection` does when `deny_on_scan_unavailable` is set or when no
/// technician approved the run (an unscanned package is never installed on a local automatic approval alone, as an
/// unscanned application is never approved locally).
pub fn scan_refusal(
    result: &str,
    require_scan: bool,
    deny_on_unavailable: bool,
    human_approved: bool,
) -> Option<&'static str> {
    use crate::wire::scan_result;
    if result == scan_result::DETECTED {
        return Some("detected");
    }
    if require_scan && result != scan_result::NO_DETECTION && (deny_on_unavailable || !human_approved) {
        return Some("not_scanned");
    }
    None
}

/// Runs a validated task inside the broker (as SYSTEM, session 0, never a user-supplied program) and returns its
/// receipt. Never panics; failures are a receipt with outcome `failed`.
#[cfg(windows)]
pub fn run(task: &Validated, ctx: &TaskContext) -> Receipt {
    win::run(task, ctx)
}

// ------------------------------------------------------------------ validation helpers

/// The `network.renew_dhcp` list entry and parameter value that mean every adapter.
pub const ALL_ADAPTERS: &str = "*";

fn object_or_empty(allowed: &Value) -> Result<Option<&Map<String, Value>>, String> {
    match allowed {
        Value::Null => Ok(None),
        Value::Object(m) => Ok(Some(m)),
        _ => Err("the task's allowed settings are not an object".into()),
    }
}

fn object(allowed: &Value) -> Result<&Map<String, Value>, String> {
    match allowed {
        Value::Object(m) => Ok(m),
        _ => Err("the task's allowed settings are not an object".into()),
    }
}

/// A list of names under `key`: present, an array of 1 to [`MAX_LIST`] strings, each accepted by `check`.
fn name_list(
    obj: &Map<String, Value>,
    key: &str,
    check: impl Fn(&str) -> Result<(), String>,
) -> Result<Option<Vec<String>>, String> {
    let Some(v) = obj.get(key) else { return Ok(None) };
    let Value::Array(items) = v else {
        return Err(format!("the allowed {key} are not a list"));
    };
    if items.is_empty() {
        return Err(format!("the allowed {key} list is empty"));
    }
    if items.len() > MAX_LIST {
        return Err(format!("the allowed {key} list has more than {MAX_LIST} entries"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(s) = item else {
            return Err(format!("the allowed {key} list has an entry that is not text"));
        };
        check(s)?;
        out.push(s.clone());
    }
    Ok(Some(out))
}

fn services_of(allowed: &Value) -> Result<Vec<String>, String> {
    name_list(object(allowed)?, "services", check_service_name)?.ok_or_else(|| "the task lists no services".into())
}

fn printers_of(allowed: &Value) -> Result<Vec<String>, String> {
    name_list(object(allowed)?, "printers", check_printer_name)?.ok_or_else(|| "the task lists no printers".into())
}

/// `None` when `allowed` has no `adapters` list (every adapter).
fn adapters_of(allowed: &Value) -> Result<Option<Vec<String>>, String> {
    match object_or_empty(allowed)? {
        None => Ok(None),
        Some(obj) => name_list(obj, "adapters", |s| {
            if s == ALL_ADAPTERS {
                Ok(())
            } else {
                check_adapter_name(s)
            }
        }),
    }
}

/// Text that `util::clean_text_max` leaves unchanged: no control or direction characters, no surrounding
/// whitespace, at most `max` characters, not empty.
fn is_clean(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && util::clean_text_max(s, max) == s
}

pub fn check_service_name(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        && !s.bytes().all(|c| c == b'.');
    if !ok {
        return Err("a service name in the task is not valid".into());
    }
    if PROTECTED_SERVICES.iter().any(|p| p.eq_ignore_ascii_case(s)) {
        return Err(format!("the service {s} cannot be restarted by a task"));
    }
    Ok(())
}

pub fn check_printer_name(s: &str) -> Result<(), String> {
    if is_clean(s, MAX_NAME)
        && !s
            .chars()
            .any(|c| matches!(c, '\\' | '/' | ',' | '"' | '*' | '?' | '<' | '>' | '|'))
    {
        Ok(())
    } else {
        Err("a printer name in the task is not valid".into())
    }
}

pub fn check_adapter_name(s: &str) -> Result<(), String> {
    let ok = is_clean(s, MAX_NAME)
        && !s.starts_with(['/', '-'])
        && !s.chars().any(|c| {
            matches!(
                c,
                '\\' | '/' | ',' | '"' | '*' | '?' | '<' | '>' | '|' | '%' | '^' | '&' | ';'
            )
        });
    if ok {
        Ok(())
    } else {
        Err("a network adapter name in the task is not valid".into())
    }
}

fn only_keys(params: &Map<String, Value>, known: &[&str]) -> Result<(), String> {
    match params.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!(
            "the parameter {} is not allowed for this task",
            util::clean_text_max(k, 64)
        )),
        None => Ok(()),
    }
}

fn no_params(params: &Map<String, Value>) -> Result<(), String> {
    only_keys(params, &[])
}

/// The value of `key` (the only key allowed in `params`), matched case-insensitively against `list`; returns the
/// list's spelling.
fn pick(params: &Map<String, Value>, key: &str, list: &[String], what: &str) -> Result<String, String> {
    only_keys(params, &[key])?;
    pick_value(params.get(key), list, what)
}

/// Names compared as [`pick`] compares them.
fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// One parameter value matched case-insensitively against `list`; returns the list's spelling.
fn pick_value(value: Option<&Value>, list: &[String], what: &str) -> Result<String, String> {
    let v = match value {
        None => return Err(format!("choose a {what}")),
        Some(Value::String(s)) => s,
        Some(_) => return Err(format!("the {what} must be one of the listed names")),
    };
    if v.is_empty() || v.chars().count() > MAX_NAME {
        return Err(format!("the {what} must be one of the listed names"));
    }
    list.iter()
        .find(|n| same_name(n, v))
        .cloned()
        .ok_or_else(|| format!("{} is not one of the allowed {what}s", util::clean_text_max(v, 64)))
}

/// One DNS server set of a `network.set_dns` item.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsServerSet {
    name: String,
    /// Empty: obtain DNS servers automatically.
    servers: Vec<IpAddr>,
}

/// A checked `network.set_dns` `allowed` object.
#[derive(Debug)]
struct DnsAllowed {
    /// The listed adapter names without `"*"`.
    adapters: Vec<String>,
    /// `"*"` is listed: any adapter that exists on the device may be chosen.
    any_adapter: bool,
    sets: Vec<DnsServerSet>,
}

fn dns_of(allowed: &Value) -> Result<DnsAllowed, String> {
    let obj = object(allowed)?;
    let list = adapters_of(allowed)?.ok_or_else(|| "the task lists no network adapters".to_string())?;
    let any_adapter = list.iter().any(|n| n == ALL_ADAPTERS);
    let adapters = list.into_iter().filter(|n| n != ALL_ADAPTERS).collect();
    let Some(v) = obj.get("server_sets") else {
        return Err("the task lists no DNS server sets".into());
    };
    let Value::Array(items) = v else {
        return Err("the allowed DNS server sets are not a list".into());
    };
    if items.is_empty() {
        return Err("the allowed DNS server sets list is empty".into());
    }
    if items.len() > MAX_DNS_SETS {
        return Err(format!("the task has more than {MAX_DNS_SETS} DNS server sets"));
    }
    let mut sets: Vec<DnsServerSet> = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(set) = item else {
            return Err("a DNS server set in the task is not an object".into());
        };
        let name = match set.get("name") {
            Some(Value::String(s)) if is_clean(s, MAX_DNS_SET_NAME) => s.clone(),
            _ => return Err("a DNS server set name in the task is not valid".into()),
        };
        if sets.iter().any(|s| same_name(&s.name, &name)) {
            return Err(format!("the DNS server set {name} is listed twice"));
        }
        let Some(Value::Array(list)) = set.get("servers") else {
            return Err(format!("the DNS server set {name} has no list of servers"));
        };
        if list.len() > MAX_DNS_SERVERS {
            return Err(format!(
                "the DNS server set {name} has more than {MAX_DNS_SERVERS} servers"
            ));
        }
        let mut servers: Vec<IpAddr> = Vec::with_capacity(list.len());
        for s in list {
            let ip = match s {
                Value::String(t) => dns_server(t),
                _ => None,
            }
            .ok_or_else(|| format!("the DNS server set {name} has an entry that is not an IP address"))?;
            if servers.contains(&ip) {
                return Err(format!("the DNS server set {name} lists {ip} twice"));
            }
            servers.push(ip);
        }
        sets.push(DnsServerSet { name, servers });
    }
    Ok(DnsAllowed {
        adapters,
        any_adapter,
        sets,
    })
}

/// A DNS server address: an IPv4 or IPv6 literal exactly as `IpAddr` parses it (no host names, zone IDs,
/// brackets, ports, or spaces), and not an unspecified or multicast address.
fn dns_server(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
        return None;
    }
    Some(ip)
}

fn dedupe(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for n in list {
        if !out.iter().any(|o| o.to_lowercase() == n.to_lowercase()) {
            out.push(n);
        }
    }
    out
}

fn package_of(allowed: &Value) -> Result<SoftwarePackage, String> {
    let obj = object(allowed)?;
    let text = |key: &str| match obj.get(key) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(format!("the package {key} is not text")),
        None => Err(format!("the package has no {key}")),
    };
    let kind = match text("type")? {
        "msi" | "MSI" => "msi",
        "exe" | "EXE" => "exe",
        _ => return Err("the package type must be msi or exe".into()),
    };
    let path = text("path")?;
    check_package_path(path, kind)?;
    let sha256 = text("sha256")?.to_ascii_lowercase();
    if !util::is_sha256_hex(&sha256) {
        return Err("the package digest is not a SHA-256 value".into());
    }
    let list = |key: &str| -> Result<Vec<String>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                if items.len() > MAX_ARGUMENTS {
                    return Err(format!("the package has more than {MAX_ARGUMENTS} {key}"));
                }
                items
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => Ok(s.clone()),
                        _ => Err(format!("the package {key} must be text")),
                    })
                    .collect()
            }
            Some(_) => Err(format!("the package {key} are not a list")),
        }
    };
    let properties = list("properties")?;
    let switches = list("switches")?;
    let arguments = match kind {
        "msi" => {
            if !switches.is_empty() {
                return Err("an MSI package takes properties, not installer switches".into());
            }
            let mut out: Vec<String> = Vec::with_capacity(properties.len());
            for p in &properties {
                let prop = msi_property(p)?;
                let name = &prop[..prop.find('=').unwrap_or(prop.len())];
                if out.iter().any(|o| o.split('=').next() == Some(name)) {
                    return Err(format!("the installer property {name} is listed twice"));
                }
                out.push(prop);
            }
            out
        }
        _ => {
            if !properties.is_empty() {
                return Err("an exe package takes installer switches, not MSI properties".into());
            }
            for s in &switches {
                check_switch(s)?;
            }
            switches
        }
    };
    let timeout_s = match obj.get("timeout_s") {
        None | Some(Value::Null) => INSTALL_TIMEOUT_DEFAULT_S,
        Some(v) => match v.as_u64() {
            Some(t) if (INSTALL_TIMEOUT_MIN_S..=INSTALL_TIMEOUT_MAX_S).contains(&t) => t,
            _ => {
                return Err(format!(
                    "the package timeout must be {INSTALL_TIMEOUT_MIN_S} to {INSTALL_TIMEOUT_MAX_S} seconds"
                ))
            }
        },
    };
    Ok(SoftwarePackage {
        path: path.to_string(),
        sha256,
        kind: kind.to_string(),
        arguments,
        timeout_s,
    })
}

/// An absolute drive-letter path with the extension of `kind`. `evidence::collect` repeats these checks and adds
/// the ones that need the file system.
pub fn check_package_path(path: &str, kind: &str) -> Result<(), String> {
    let bad = || Err("the package path is not a plain local path".to_string());
    if !is_clean(path, MAX_PATH) || path.contains(['/', '"', '*', '?', '<', '>', '|']) {
        return bad();
    }
    let b = path.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return bad();
    }
    let rest = &path[3..];
    if rest.contains(':') {
        return bad();
    }
    for part in rest.split('\\') {
        if part.is_empty() || part == "." || part == ".." || part.ends_with('.') || part.ends_with(' ') {
            return bad();
        }
    }
    let ext = format!(".{kind}");
    if path.len() <= ext.len() || !path.to_ascii_lowercase().ends_with(&ext) {
        return Err(format!("the package path must end in {ext}"));
    }
    Ok(())
}

/// One MSI property from policy, normalized to `NAME=value` without quotes (the run quotes the whole argument when
/// the value has spaces). Exactly one public property per entry; switches are fixed by the adapter.
pub fn msi_property(p: &str) -> Result<String, String> {
    if p.chars().count() > MAX_PATH || p.chars().any(|c| c.is_control()) {
        return Err("an installer property is not valid".into());
    }
    let tokens = crate::manifest::msi_arguments(p)?;
    let [tok] = tokens.as_slice() else {
        return Err("each installer property must be one NAME=value entry".into());
    };
    let Some(eq) = tok.find('=') else {
        return Err("installer switches are fixed by the task; list only NAME=value properties".into());
    };
    let (name, value) = (&tok[..eq], &tok[eq + 1..]);
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    if value.contains('"') || (value.contains(char::is_whitespace) && value.ends_with('\\')) {
        return Err(format!("the value of {name} is not allowed"));
    }
    Ok(format!("{name}={value}"))
}

/// One fixed switch for an exe installer.
pub fn check_switch(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.chars().count() <= MAX_NAME
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '%' | '^' | '&' | '|' | '<' | '>'))
        && util::clean_text_max(s, MAX_NAME) == s;
    if ok {
        Ok(())
    } else {
        Err(format!(
            "the installer switch {} is not allowed",
            util::clean_text_max(s, 64)
        ))
    }
}

// ------------------------------------------------------------------ pure pieces of running

/// Arguments of `msiexec.exe` for a staged package.
pub fn msiexec_args<'a>(package: &'a str, properties: &'a [String]) -> Vec<&'a str> {
    let mut args = vec!["/i", package, "/qn", "/norestart"];
    args.extend(properties.iter().map(String::as_str));
    args
}

/// Exit codes of Windows Installer (and installers that follow it) that mean success.
pub const INSTALL_OK: u32 = 0;
pub const INSTALL_RESTART_INITIATED: u32 = 1641;
pub const INSTALL_RESTART_REQUIRED: u32 = 3010;

/// `(succeeded, restart_needed)` for an installer's exit.
pub fn install_result(exit_code: Option<u32>, timed_out: bool) -> (bool, bool) {
    match (exit_code, timed_out) {
        (_, true) | (None, _) => (false, false),
        (Some(INSTALL_OK), _) => (true, false),
        (Some(INSTALL_RESTART_INITIATED | INSTALL_RESTART_REQUIRED), _) => (true, true),
        _ => (false, false),
    }
}

/// Arguments of `ipconfig.exe /renew`.
pub fn renew_args(adapter: Option<&str>) -> Vec<&str> {
    let mut args = vec!["/renew"];
    if let Some(a) = adapter {
        args.push(a);
    }
    args
}

/// One `netsh.exe` call that applies part of a DNS server set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetshStep {
    /// Arguments, each one element (`sys::run` quotes them); `name=<adapter>` stays one argument with its spaces.
    pub args: Vec<String>,
    /// What the step does, for the receipt.
    pub what: String,
}

/// The `netsh.exe` calls that give `adapter` exactly the DNS servers in `servers`, IPv4 first, then IPv6. A family
/// with servers: `interface <family> set dnsservers name=<adapter> source=static address=<first> register=primary
/// validate=no`, then `interface <family> add dnsservers name=<adapter> address=<next> index=<n> validate=no` for
/// each other server in order (`n` from 2). A family without servers, including both for an empty set:
/// `interface <family> set dnsservers name=<adapter> source=dhcp`, so no static server from before is left behind.
pub fn netsh_dns_steps(adapter: &str, servers: &[IpAddr]) -> Vec<NetshStep> {
    let name = format!("name={adapter}");
    let mut steps = Vec::new();
    for (family, label, v4) in [("ipv4", "IPv4", true), ("ipv6", "IPv6", false)] {
        let base = |verb: &str| -> Vec<String> {
            vec![
                "interface".into(),
                family.into(),
                verb.into(),
                "dnsservers".into(),
                name.clone(),
            ]
        };
        let list: Vec<&IpAddr> = servers.iter().filter(|ip| ip.is_ipv4() == v4).collect();
        let Some((first, rest)) = list.split_first() else {
            let mut args = base("set");
            args.push("source=dhcp".into());
            steps.push(NetshStep {
                args,
                what: format!("Set {adapter} to obtain its {label} DNS servers automatically (DHCP)"),
            });
            continue;
        };
        let mut args = base("set");
        args.extend([
            "source=static".to_string(),
            format!("address={first}"),
            "register=primary".into(),
            "validate=no".into(),
        ]);
        steps.push(NetshStep {
            args,
            what: format!("Set the {label} DNS server of {adapter} to {first} (static)"),
        });
        for (i, ip) in rest.iter().enumerate() {
            let index = i + 2;
            let mut args = base("add");
            args.extend([format!("address={ip}"), format!("index={index}"), "validate=no".into()]);
            steps.push(NetshStep {
                args,
                what: format!("Added {ip} as {label} DNS server {index} of {adapter}"),
            });
        }
    }
    steps
}

/// An adapter's DNS servers, before or after `network.set_dns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsState {
    pub adapter: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

/// Receipt lines comparing an adapter's DNS servers before and after.
pub fn dns_changes(before: &DnsState, after: &DnsState) -> Vec<String> {
    let show = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(", ")
        }
    };
    [("IPv4", &before.ipv4, &after.ipv4), ("IPv6", &before.ipv6, &after.ipv6)]
        .into_iter()
        .map(|(label, b, a)| {
            if b == a {
                format!("{}: {label} DNS servers unchanged ({})", after.adapter, show(a))
            } else {
                format!("{}: {label} DNS servers {} -> {}", after.adapter, show(b), show(a))
            }
        })
        .collect()
}

pub const SET_DNS_TIMEOUT_S: u64 = 30;
pub const FLUSH_DNS_TIMEOUT_S: u64 = 30;
pub const RENEW_DHCP_TIMEOUT_S: u64 = 90;
/// Output kept from `ipconfig.exe` and installers (only a summary goes into the receipt).
pub const COMMAND_OUTPUT_MAX: usize = 64 * 1024;
/// Output kept per diagnostics file.
pub const DIAGNOSTICS_OUTPUT_MAX: usize = 8 * 1024 * 1024;

/// One fixed diagnostics command: a program in `System32`, its arguments, and the file it writes.
#[derive(Debug, Clone, Copy)]
pub struct DiagCommand {
    pub file: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub timeout_s: u64,
}

/// The fixed diagnostics set.
pub const DIAGNOSTICS: [DiagCommand; 5] = [
    DiagCommand {
        file: "systeminfo.txt",
        program: "systeminfo.exe",
        args: &[],
        timeout_s: 120,
    },
    DiagCommand {
        file: "ipconfig-all.txt",
        program: "ipconfig.exe",
        args: &["/all"],
        timeout_s: 60,
    },
    DiagCommand {
        file: "services.txt",
        program: "sc.exe",
        args: &["query", "type=", "service", "state=", "all"],
        timeout_s: 60,
    },
    DiagCommand {
        file: "events-system-errors.txt",
        program: "wevtutil.exe",
        args: &[
            "qe",
            "System",
            "/c:200",
            "/rd:true",
            "/f:text",
            "/q:*[System[(Level=1 or Level=2)]]",
        ],
        timeout_s: 120,
    },
    DiagCommand {
        file: "events-application-errors.txt",
        program: "wevtutil.exe",
        args: &[
            "qe",
            "Application",
            "/c:200",
            "/rd:true",
            "/f:text",
            "/q:*[System[(Level=1 or Level=2)]]",
        ],
        timeout_s: 120,
    },
];

/// A short, single-line summary of command output for a receipt: non-empty lines joined with ` | `, cleaned and
/// cut to 300 characters.
pub fn summarize_output(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    let joined = text
        .lines()
        .map(util::clean_text)
        .filter(|l| !l.is_empty())
        .take(20)
        .collect::<Vec<_>>()
        .join(" | ");
    util::clean_text_max(&joined, 300)
}

/// Name of a service state (`SERVICE_STATUS_PROCESS.dwCurrentState`).
pub fn service_state_name(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

pub fn service_state_json(service: &str, state: u32, pid: u32) -> Value {
    json!({ "service": service, "state": service_state_name(state), "pid": pid })
}

/// Names of the printer status flags (`PRINTER_INFO_2.Status`) a receipt shows; `ready` when none is set.
pub fn printer_status_names(status: u32) -> Vec<&'static str> {
    const FLAGS: [(u32, &str); 12] = [
        (0x1, "paused"),
        (0x2, "error"),
        (0x4, "pending_deletion"),
        (0x8, "paper_jam"),
        (0x10, "paper_out"),
        (0x20, "manual_feed"),
        (0x40, "paper_problem"),
        (0x80, "offline"),
        (0x200, "busy"),
        (0x400, "printing"),
        (0x400000, "door_open"),
        (0x1000000, "not_available"),
    ];
    let names: Vec<&str> = FLAGS.iter().filter(|(f, _)| status & f != 0).map(|(_, n)| *n).collect();
    if names.is_empty() && status == 0 {
        vec!["ready"]
    } else if names.is_empty() {
        vec!["other"]
    } else {
        names
    }
}

pub fn printer_state_json(printer: &str, status: u32, jobs: u32) -> Value {
    json!({ "printer": printer, "jobs": jobs, "status": printer_status_names(status) })
}

/// A network adapter's IPv4 state, before or after a DHCP renewal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdapterState {
    pub name: String,
    pub up: bool,
    pub ipv4: Vec<String>,
}

/// Receipt lines comparing adapter addresses before and after a renewal.
pub fn address_changes(before: &[AdapterState], after: &[AdapterState]) -> Vec<String> {
    let show = |v: &[String]| {
        if v.is_empty() {
            "no IPv4 address".to_string()
        } else {
            v.join(", ")
        }
    };
    let mut out = Vec::new();
    for a in after {
        match before.iter().find(|b| b.name == a.name) {
            Some(b) if b.ipv4 == a.ipv4 => out.push(format!("{}: address unchanged ({})", a.name, show(&a.ipv4))),
            Some(b) => out.push(format!("{}: {} -> {}", a.name, show(&b.ipv4), show(&a.ipv4))),
            None => out.push(format!("{}: now {}", a.name, show(&a.ipv4))),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    fn none() -> Map<String, Value> {
        Map::new()
    }

    #[test]
    fn every_known_adapter_is_handled() {
        for a in ADAPTERS {
            // Each one gives a specific answer, never "not supported".
            let r = validate(a, &Value::Null, &none());
            if let Err(e) = r {
                assert!(!e.contains("not supported"), "{a}: {e}");
            }
        }
        assert!(validate("shell.run", &json!({}), &none())
            .unwrap_err()
            .contains("not supported"));
        assert!(check_allowed("Service.Restart", &json!({"services": ["Spooler"]})).is_err());
    }

    #[test]
    fn service_restart_picks_from_the_list() {
        let allowed = json!({"services": ["Spooler", "W32Time"], "note": "ignored"});
        assert_eq!(
            validate("service.restart", &allowed, &params(json!({"service": "spooler"}))).unwrap(),
            Validated::ServiceRestart {
                service: "Spooler".into()
            }
        );
        for bad in [
            json!({"service": "Dnscache"}),
            json!({"service": "Spooler\" & calc"}),
            json!({"service": "..\\Spooler"}),
            json!({"service": 7}),
            json!({"service": ["Spooler"]}),
            json!({"service": null}),
            json!({"service": "x".repeat(100_000)}),
            json!({"service": ""}),
            json!({"service": "Spooler", "extra": 1}),
            json!({}),
        ] {
            assert!(
                validate("service.restart", &allowed, &params(bad.clone())).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn service_lists_are_strict() {
        for bad in [
            json!({}),
            json!(null),
            json!(["Spooler"]),
            json!("Spooler"),
            json!({"services": []}),
            json!({"services": "Spooler"}),
            json!({"services": [1]}),
            json!({"services": ["Spooler", "bad name"]}),
            json!({"services": ["..\\x"]}),
            json!({"services": [".."]}),
            json!({"services": ["Spo\"oler"]}),
            json!({"services": ["x".repeat(257)]}),
            json!({"services": ["eventlog"]}),
            json!({"services": ["ITKJJitBroker"]}),
            json!({"services": vec!["A"; 65]}),
        ] {
            assert!(check_allowed("service.restart", &bad).is_err(), "{bad}");
            assert!(param_choices("service.restart", &bad).is_empty(), "{bad}");
        }
        assert!(check_allowed("service.restart", &json!({"services": ["x".repeat(256)]})).is_ok());
        assert!(check_allowed("service.restart", &json!({"services": ["My_Svc-2.0"]})).is_ok());
    }

    #[test]
    fn printers() {
        let allowed = json!({"printers": ["HP LaserJet (Front Desk)", "Zebra #2"]});
        assert_eq!(
            validate(
                "print.clear_queue",
                &allowed,
                &params(json!({"printer": "hp laserjet (front desk)"}))
            )
            .unwrap(),
            Validated::PrintClearQueue {
                printer: "HP LaserJet (Front Desk)".into()
            }
        );
        assert!(validate("print.clear_queue", &allowed, &params(json!({"printer": "Other"}))).is_err());
        assert!(validate("print.clear_queue", &allowed, &params(json!({"service": "Zebra #2"}))).is_err());
        for bad in [
            r"\\server\queue",
            ",XcvMonitor Local Port",
            "Printer*",
            " padded",
            "line\nbreak",
            "evil\u{202E}txt",
            "",
        ] {
            assert!(
                check_allowed("print.clear_queue", &json!({"printers": [bad]})).is_err(),
                "{bad:?}"
            );
        }
        let choices = param_choices("print.clear_queue", &json!({"printers": ["A", "a", "B"]}));
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].name, "printer");
        assert_eq!(choices[0].choices, vec!["A", "B"]);
    }

    #[test]
    fn adapters_without_parameters() {
        for a in ["print.restart_spooler", "network.flush_dns", "diagnostics.collect"] {
            assert!(validate(a, &json!({}), &none()).is_ok());
            assert!(validate(a, &Value::Null, &none()).is_ok());
            assert!(validate(a, &json!({"anything": [1, 2]}), &none()).is_ok());
            assert!(validate(a, &json!({}), &params(json!({"x": 1}))).is_err());
            assert!(validate(a, &json!([]), &none()).is_err());
            assert!(validate(a, &json!("x"), &none()).is_err());
            assert!(param_choices(a, &json!({})).is_empty());
        }
        assert_eq!(
            validate("network.flush_dns", &json!({}), &none()).unwrap(),
            Validated::FlushDns
        );
    }

    #[test]
    fn dhcp_renewal() {
        let any = |allowed: Value, p: Value| validate("network.renew_dhcp", &allowed, &params(p));
        // No list: all adapters only.
        assert_eq!(
            any(json!({}), json!({})).unwrap(),
            Validated::RenewDhcp { adapter: None }
        );
        assert_eq!(
            any(Value::Null, json!({})).unwrap(),
            Validated::RenewDhcp { adapter: None }
        );
        assert!(any(json!({}), json!({"adapter": "Ethernet"})).is_err());
        // A list without "*": one of them, required.
        let list = json!({"adapters": ["Ethernet", "Wi-Fi"]});
        assert_eq!(
            any(list.clone(), json!({"adapter": "wi-fi"})).unwrap(),
            Validated::RenewDhcp {
                adapter: Some("Wi-Fi".into())
            }
        );
        assert!(any(list.clone(), json!({})).is_err());
        assert!(any(list.clone(), json!({"adapter": "*"})).is_err());
        assert!(any(list.clone(), json!({"adapter": "Eth*"})).is_err());
        assert!(any(list.clone(), json!({"adapter": "Ethernet 2"})).is_err());
        assert!(any(list.clone(), json!({"adapter": "Ethernet", "x": 1})).is_err());
        // A list with "*": all adapters or one of them.
        let star = json!({"adapters": ["*", "Ethernet"]});
        assert_eq!(
            any(star.clone(), json!({})).unwrap(),
            Validated::RenewDhcp { adapter: None }
        );
        assert_eq!(
            any(star.clone(), json!({"adapter": "*"})).unwrap(),
            Validated::RenewDhcp { adapter: None }
        );
        assert_eq!(
            any(star.clone(), json!({"adapter": "ETHERNET"})).unwrap(),
            Validated::RenewDhcp {
                adapter: Some("Ethernet".into())
            }
        );
        assert!(any(json!({"adapters": ["*"]}), json!({"adapter": "Ethernet"})).is_err());
        // Wildcards and switches inside names are refused.
        for bad in ["Eth*", "Ether?et", "/all", "-x", "a\"b", "a%PATH%", "x & y", ""] {
            assert!(
                check_allowed("network.renew_dhcp", &json!({"adapters": [bad]})).is_err(),
                "{bad}"
            );
        }
        assert!(check_allowed("network.renew_dhcp", &json!({"adapters": []})).is_err());
        assert!(check_allowed("network.renew_dhcp", &json!({"adapters": "*"})).is_err());
        let c = param_choices("network.renew_dhcp", &star);
        assert_eq!(c[0].choices, vec!["*", "Ethernet"]);
        assert!(param_choices("network.renew_dhcp", &json!({})).is_empty());
    }

    fn dns_allowed(adapters: Value) -> Value {
        json!({
            "adapters": adapters,
            "server_sets": [
                {"name": "Office DNS", "servers": ["10.0.0.10", "10.0.0.11"]},
                {"name": "Mixed", "servers": ["1.1.1.1", "2606:4700:4700::1111", "9.9.9.9", "2620:fe::fe"]},
                {"name": "Automatic (DHCP)", "servers": []}
            ],
            "note": "ignored"
        })
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn set_dns_picks_an_adapter_and_a_set() {
        let set = |allowed: &Value, p: Value| validate("network.set_dns", allowed, &params(p));
        let listed = dns_allowed(json!(["Ethernet", "Wi-Fi"]));
        assert_eq!(
            set(&listed, json!({"adapter": "ethernet", "server_set": "office dns"})).unwrap(),
            Validated::SetDns {
                adapter: "Ethernet".into(),
                set_name: "Office DNS".into(),
                servers: vec![ip("10.0.0.10"), ip("10.0.0.11")],
            }
        );
        assert_eq!(
            set(&listed, json!({"adapter": "Wi-Fi", "server_set": "Automatic (DHCP)"})).unwrap(),
            Validated::SetDns {
                adapter: "Wi-Fi".into(),
                set_name: "Automatic (DHCP)".into(),
                servers: vec![],
            }
        );
        assert_eq!(
            set(&listed, json!({"adapter": "Wi-Fi", "server_set": "Office DNS"}))
                .unwrap()
                .adapter(),
            "network.set_dns"
        );
        for bad in [
            json!({}),
            json!({"adapter": "Ethernet"}),
            json!({"server_set": "Office DNS"}),
            json!({"adapter": "Ethernet 2", "server_set": "Office DNS"}),
            json!({"adapter": "*", "server_set": "Office DNS"}),
            json!({"adapter": "Ethernet", "server_set": "Other"}),
            json!({"adapter": "Ethernet", "server_set": ""}),
            json!({"adapter": 1, "server_set": "Office DNS"}),
            json!({"adapter": "Ethernet", "server_set": ["Office DNS"]}),
            json!({"adapter": null, "server_set": "Office DNS"}),
            json!({"adapter": "Ethernet", "server_set": "Office DNS", "servers": ["8.8.8.8"]}),
            json!({"adapter": "Ethernet", "server_set": "Office DNS", "extra": 1}),
        ] {
            assert!(set(&listed, bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn set_dns_star_allows_any_valid_adapter_name() {
        let set = |allowed: &Value, p: Value| validate("network.set_dns", allowed, &params(p));
        let star = dns_allowed(json!(["*", "Ethernet"]));
        // A listed name keeps the policy's spelling; another name is taken as typed (the run checks it exists).
        let v = set(&star, json!({"adapter": "ETHERNET", "server_set": "Mixed"})).unwrap();
        assert!(matches!(v, Validated::SetDns { ref adapter, .. } if adapter == "Ethernet"));
        let v = set(&star, json!({"adapter": "Ethernet 2", "server_set": "Mixed"})).unwrap();
        assert!(matches!(v, Validated::SetDns { ref adapter, .. } if adapter == "Ethernet 2"));
        let only_star = dns_allowed(json!(["*"]));
        assert!(set(
            &only_star,
            json!({"adapter": "vEthernet (Default Switch)", "server_set": "Mixed"})
        )
        .is_ok());
        // Never all adapters, never a pattern or a switch, always one adapter.
        for bad in [
            "*",
            "Eth*",
            "/all",
            "-x",
            "a\"b",
            "x & y",
            " Ethernet",
            "Ethernet\n",
            "a%PATH%",
            "",
        ] {
            assert!(
                set(&only_star, json!({"adapter": bad, "server_set": "Mixed"})).is_err(),
                "{bad:?}"
            );
        }
        assert!(set(&only_star, json!({"server_set": "Mixed"})).is_err());
        assert!(set(&only_star, json!({"adapter": "x".repeat(257), "server_set": "Mixed"})).is_err());
    }

    #[test]
    fn set_dns_allowed_is_strict() {
        let with_sets = |sets: Value| json!({"adapters": ["Ethernet"], "server_sets": sets});
        let one = |servers: Value| with_sets(json!([{"name": "A", "servers": servers}]));
        for good in [
            one(json!([])),
            one(json!(["10.0.0.1"])),
            one(json!(["fe80::1", "::ffff:10.0.0.1", "2001:db8::53", "10.0.0.1"])),
            with_sets(json!([{"name": "x".repeat(64), "servers": []}])),
            with_sets(Value::Array(
                (0..16)
                    .map(|i| json!({"name": format!("Set {i}"), "servers": []}))
                    .collect(),
            )),
        ] {
            assert!(check_allowed("network.set_dns", &good).is_ok(), "{good}");
        }
        for bad in [
            json!(null),
            json!({}),
            json!([]),
            json!({"server_sets": [{"name": "A", "servers": []}]}),
            json!({"adapters": [], "server_sets": [{"name": "A", "servers": []}]}),
            json!({"adapters": ["Eth*"], "server_sets": [{"name": "A", "servers": []}]}),
            json!({"adapters": "Ethernet", "server_sets": [{"name": "A", "servers": []}]}),
            json!({"adapters": ["Ethernet"]}),
            with_sets(json!([])),
            with_sets(json!({"name": "A", "servers": []})),
            with_sets(json!(["A"])),
            with_sets(Value::Array(
                (0..17)
                    .map(|i| json!({"name": format!("Set {i}"), "servers": []}))
                    .collect(),
            )),
            with_sets(json!([{"name": "A", "servers": []}, {"name": "a", "servers": ["10.0.0.1"]}])),
            with_sets(json!([{"name": "", "servers": []}])),
            with_sets(json!([{"name": "x".repeat(65), "servers": []}])),
            with_sets(json!([{"name": " A", "servers": []}])),
            with_sets(json!([{"name": "A\nB", "servers": []}])),
            with_sets(json!([{"name": "A\u{202E}B", "servers": []}])),
            with_sets(json!([{"name": 5, "servers": []}])),
            with_sets(json!([{"servers": []}])),
            with_sets(json!([{"name": "A"}])),
            with_sets(json!([{"name": "A", "servers": null}])),
            with_sets(json!([{"name": "A", "servers": "10.0.0.1"}])),
            one(json!(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"])),
            one(json!(["10.0.0.1", "10.0.0.1"])),
            one(json!(["dns.example.com"])),
            one(json!(["localhost"])),
            one(json!(["1.2.3.4 "])),
            one(json!([" 1.2.3.4"])),
            one(json!(["fe80::1%3"])),
            one(json!(["fe80::1%eth0"])),
            one(json!(["[2001:db8::1]"])),
            one(json!(["10.0.0.1:53"])),
            one(json!(["010.0.0.1"])),
            one(json!(["10.0.0"])),
            one(json!(["10.0.0.1/24"])),
            one(json!(["0.0.0.0"])),
            one(json!(["::"])),
            one(json!(["255.255.255.255"])),
            one(json!(["224.0.0.251"])),
            one(json!(["ff02::fb"])),
            one(json!([10])),
            one(json!([null])),
            one(json!([""])),
        ] {
            assert!(check_allowed("network.set_dns", &bad).is_err(), "{bad}");
            assert!(param_choices("network.set_dns", &bad).is_empty(), "{bad}");
            assert!(
                validate(
                    "network.set_dns",
                    &bad,
                    &params(json!({"adapter": "Ethernet", "server_set": "A"}))
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn set_dns_choices() {
        let c = param_choices(
            "network.set_dns",
            &dns_allowed(json!(["*", "Ethernet", "ethernet", "Wi-Fi"])),
        );
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "adapter");
        assert_eq!(c[0].choices, vec!["Ethernet", "Wi-Fi"]);
        assert_eq!(c[1].name, "server_set");
        assert_eq!(c[1].choices, vec!["Office DNS", "Mixed", "Automatic (DHCP)"]);
        let c = param_choices("network.set_dns", &dns_allowed(json!(["*"])));
        assert!(c[0].choices.is_empty());
        assert_eq!(c[1].choices.len(), 3);
    }

    #[test]
    fn netsh_dns_command_lines() {
        let args = |steps: &[NetshStep]| -> Vec<Vec<String>> { steps.iter().map(|s| s.args.clone()).collect() };
        let v = |a: &[&str]| -> Vec<String> { a.iter().map(|s| s.to_string()).collect() };
        // An empty set: both families back to DHCP.
        let steps = netsh_dns_steps("Ethernet 2", &[]);
        assert_eq!(
            args(&steps),
            vec![
                v(&[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    "name=Ethernet 2",
                    "source=dhcp"
                ]),
                v(&[
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    "name=Ethernet 2",
                    "source=dhcp"
                ]),
            ]
        );
        assert!(steps[0].what.contains("automatically"));
        // IPv4 only: static IPv4 in order, IPv6 to DHCP.
        assert_eq!(
            args(&netsh_dns_steps("Ethernet", &[ip("10.0.0.10"), ip("10.0.0.11")])),
            vec![
                v(&[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    "name=Ethernet",
                    "source=static",
                    "address=10.0.0.10",
                    "register=primary",
                    "validate=no"
                ]),
                v(&[
                    "interface",
                    "ipv4",
                    "add",
                    "dnsservers",
                    "name=Ethernet",
                    "address=10.0.0.11",
                    "index=2",
                    "validate=no"
                ]),
                v(&["interface", "ipv6", "set", "dnsservers", "name=Ethernet", "source=dhcp"]),
            ]
        );
        // Mixed: each family keeps its own order and index; addresses are written in canonical form.
        let steps = netsh_dns_steps(
            "Wi-Fi",
            &[
                ip("1.1.1.1"),
                ip("2606:4700:4700:0:0:0:0:1111"),
                ip("9.9.9.9"),
                ip("2620:fe::fe"),
            ],
        );
        assert_eq!(
            args(&steps),
            vec![
                v(&[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    "name=Wi-Fi",
                    "source=static",
                    "address=1.1.1.1",
                    "register=primary",
                    "validate=no"
                ]),
                v(&[
                    "interface",
                    "ipv4",
                    "add",
                    "dnsservers",
                    "name=Wi-Fi",
                    "address=9.9.9.9",
                    "index=2",
                    "validate=no"
                ]),
                v(&[
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    "name=Wi-Fi",
                    "source=static",
                    "address=2606:4700:4700::1111",
                    "register=primary",
                    "validate=no"
                ]),
                v(&[
                    "interface",
                    "ipv6",
                    "add",
                    "dnsservers",
                    "name=Wi-Fi",
                    "address=2620:fe::fe",
                    "index=2",
                    "validate=no"
                ]),
            ]
        );
        assert_eq!(steps[3].what, "Added 2620:fe::fe as IPv6 DNS server 2 of Wi-Fi");
        // IPv6 only: IPv4 to DHCP first.
        let steps = netsh_dns_steps("LAN", &[ip("2001:db8::53")]);
        assert_eq!(steps[0].args[5], "source=dhcp");
        assert_eq!(steps[1].args[1], "ipv6");
        // An adapter name with spaces stays one argument and is quoted once by the command line builder.
        let steps = netsh_dns_steps("vEthernet (Default Switch)", &[]);
        let refs: Vec<&str> = steps[0].args.iter().map(String::as_str).collect();
        assert_eq!(
            crate::sys::run::command_line("C:\\Windows\\System32\\netsh.exe", &refs).unwrap(),
            "\"C:\\Windows\\System32\\netsh.exe\" interface ipv4 set dnsservers \"name=vEthernet (Default Switch)\" source=dhcp"
        );
    }

    #[test]
    fn dns_change_lines() {
        let s = |v4: &[&str], v6: &[&str]| DnsState {
            adapter: "Ethernet".into(),
            ipv4: v4.iter().map(|x| x.to_string()).collect(),
            ipv6: v6.iter().map(|x| x.to_string()).collect(),
        };
        assert_eq!(
            dns_changes(&s(&["192.168.1.1"], &[]), &s(&["10.0.0.10", "10.0.0.11"], &[])),
            vec![
                "Ethernet: IPv4 DNS servers 192.168.1.1 -> 10.0.0.10, 10.0.0.11",
                "Ethernet: IPv6 DNS servers unchanged (none)"
            ]
        );
        assert_eq!(
            serde_json::to_value(s(&["10.0.0.10"], &["fe80::1"])).unwrap(),
            json!({"adapter": "Ethernet", "ipv4": ["10.0.0.10"], "ipv6": ["fe80::1"]})
        );
    }

    fn pkg(extra: Value) -> Value {
        let mut base = json!({"path": "C:\\Packages\\app.msi", "sha256": "ab".repeat(32), "type": "msi"});
        if let (Value::Object(b), Value::Object(e)) = (&mut base, extra) {
            for (k, v) in e {
                b.insert(k, v);
            }
        }
        base
    }

    #[test]
    fn software_install_msi() {
        let allowed =
            pkg(json!({"properties": ["ALLUSERS=1", "INSTALLDIR=\"C:\\Program Files\\App\""], "timeout_s": 900}));
        let Validated::SoftwareInstall(p) = validate("software.install", &allowed, &none()).unwrap() else {
            panic!("wrong variant")
        };
        assert_eq!(p.kind, "msi");
        assert_eq!(p.arguments, vec!["ALLUSERS=1", "INSTALLDIR=C:\\Program Files\\App"]);
        assert_eq!(p.timeout_s, 900);
        let p2 = package_of(&pkg(json!({}))).unwrap();
        assert_eq!(p2.timeout_s, INSTALL_TIMEOUT_DEFAULT_S);
        assert!(p2.arguments.is_empty());
        assert!(validate("software.install", &allowed, &params(json!({"path": "C:\\x.msi"}))).is_err());
        assert_eq!(
            package_of(&pkg(json!({"sha256": "AB".repeat(32)}))).unwrap().sha256,
            "ab".repeat(32)
        );
    }

    #[test]
    fn software_install_refuses_bad_packages() {
        for bad in [
            json!({"path": "C:\\Packages\\app.exe"}),
            json!({"path": "C:\\Packages\\..\\Windows\\app.msi"}),
            json!({"path": "C:\\Packages\\.\\app.msi"}),
            json!({"path": "\\\\server\\share\\app.msi"}),
            json!({"path": "\\\\?\\C:\\app.msi"}),
            json!({"path": "C:/Packages/app.msi"}),
            json!({"path": "Packages\\app.msi"}),
            json!({"path": "C:\\Packages\\app.msi:stream"}),
            json!({"path": "C:\\Packages\\app.msi."}),
            json!({"path": "C:\\Pack\"ages\\app.msi"}),
            json!({"path": "C:\\Packages\\\\app.msi"}),
            json!({"path": format!("C:\\{}.msi", "a".repeat(1100))}),
            json!({"path": 5}),
            json!({"sha256": "ab"}),
            json!({"sha256": "zz".repeat(32)}),
            json!({"type": "ps1"}),
            json!({"type": null}),
            json!({"properties": ["TRANSFORMS=evil.mst"]}),
            json!({"properties": ["/x"]}),
            json!({"properties": ["/qb"]}),
            json!({"properties": ["A=1 B=2"]}),
            json!({"properties": ["lower=1"]}),
            json!({"properties": ["A=\\\\server\\x"]}),
            json!({"properties": ["A=\"x y\\\""]}),
            json!({"properties": ["A=1", "A=2"]}),
            json!({"properties": "ALLUSERS=1"}),
            json!({"properties": [1]}),
            json!({"properties": vec!["A=1"; 33]}),
            json!({"switches": ["/S"]}),
            json!({"timeout_s": 59}),
            json!({"timeout_s": 7201}),
            json!({"timeout_s": "1800"}),
            json!({"timeout_s": 1800.5}),
            json!({"timeout_s": -1}),
        ] {
            assert!(check_allowed("software.install", &pkg(bad.clone())).is_err(), "{bad}");
        }
        assert!(check_allowed("software.install", &json!({})).is_err());
        assert!(check_allowed("software.install", &Value::Null).is_err());
    }

    #[test]
    fn software_install_exe_switches() {
        let exe = |sw: Value| pkg(json!({"path": "D:\\Apps\\setup.EXE", "type": "exe", "switches": sw}));
        let p = package_of(&exe(json!(["/S", "--silent", "/D=C:\\App"]))).unwrap();
        assert_eq!(p.kind, "exe");
        assert_eq!(p.arguments, vec!["/S", "--silent", "/D=C:\\App"]);
        for bad in [
            "/S /D",
            "\"x\"",
            "%TEMP%",
            "a^b",
            "a&b",
            "a|b",
            "<x",
            ">x",
            "",
            "a\tb",
            "a\u{202E}b",
        ] {
            assert!(package_of(&exe(json!([bad]))).is_err(), "{bad:?}");
        }
        assert!(package_of(&exe(json!(vec!["/S"; 33]))).is_err());
        assert!(package_of(&pkg(
            json!({"path": "D:\\setup.exe", "type": "exe", "properties": ["A=1"]})
        ))
        .is_err());
    }

    #[test]
    fn command_lines() {
        let props = vec![
            "ALLUSERS=1".to_string(),
            "INSTALLDIR=C:\\Program Files\\App".to_string(),
        ];
        assert_eq!(
            msiexec_args("C:\\ProgramData\\ITKJ\\JIT\\staging\\x\\app.msi", &props),
            vec![
                "/i",
                "C:\\ProgramData\\ITKJ\\JIT\\staging\\x\\app.msi",
                "/qn",
                "/norestart",
                "ALLUSERS=1",
                "INSTALLDIR=C:\\Program Files\\App"
            ]
        );
        assert_eq!(renew_args(None), vec!["/renew"]);
        assert_eq!(renew_args(Some("Wi-Fi")), vec!["/renew", "Wi-Fi"]);
        for d in DIAGNOSTICS {
            assert!(d.program.ends_with(".exe") && !d.program.contains('\\'));
            assert!(d.file.ends_with(".txt") && !d.file.contains(['\\', '/']));
            assert!(d.timeout_s > 0 && d.timeout_s <= 300);
        }
    }

    #[test]
    fn install_exit_codes() {
        assert_eq!(install_result(Some(0), false), (true, false));
        assert_eq!(install_result(Some(3010), false), (true, true));
        assert_eq!(install_result(Some(1641), false), (true, true));
        assert_eq!(install_result(Some(1603), false), (false, false));
        assert_eq!(install_result(None, true), (false, false));
        assert_eq!(install_result(Some(0), true), (false, false));
    }

    #[test]
    fn receipts_are_shaped_and_cleaned() {
        let mut r = Receipt::begin("network.flush_dns");
        assert_eq!(r.outcome, OUTCOME_FAILED);
        assert!(util::parse_rfc3339(&r.started_at).is_some());
        r.change("line\r\nforged");
        r.change("\u{1b}");
        let r = r.finish(true, format!("done {}", "x".repeat(1000)));
        assert_eq!(r.outcome, OUTCOME_SUCCEEDED);
        assert!(util::parse_rfc3339(&r.finished_at).is_some());
        assert_eq!(r.changes, vec!["lineforged"]);
        assert_eq!(r.details.chars().count(), util::MAX_TEXT);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["adapter"], "network.flush_dns");
        assert!(v["output_path"].is_null());
    }

    #[test]
    fn output_summaries_are_short_single_lines() {
        let s =
            summarize_output(b"\r\nWindows IP Configuration\r\n\r\nSuccessfully flushed the DNS Resolver Cache.\r\n");
        assert_eq!(
            s,
            "Windows IP Configuration | Successfully flushed the DNS Resolver Cache."
        );
        let big = "y\n".repeat(10_000);
        assert!(summarize_output(big.as_bytes()).chars().count() <= 300);
        assert_eq!(summarize_output(b"\xff\x1b[31mred"), "\u{fffd}[31mred");
    }

    #[test]
    fn state_shapes() {
        assert_eq!(
            service_state_json("Spooler", 4, 1200),
            json!({"service": "Spooler", "state": "running", "pid": 1200})
        );
        assert_eq!(service_state_name(99), "unknown");
        assert_eq!(printer_status_names(0), vec!["ready"]);
        assert_eq!(printer_status_names(0x81), vec!["paused", "offline"]);
        assert_eq!(printer_status_names(0x800), vec!["other"]);
        assert_eq!(printer_state_json("P", 0, 3)["jobs"], 3);
    }

    #[test]
    fn address_change_lines() {
        let s = |n: &str, a: &[&str]| AdapterState {
            name: n.into(),
            up: true,
            ipv4: a.iter().map(|x| x.to_string()).collect(),
        };
        let before = vec![s("Ethernet", &["10.0.0.5"]), s("Wi-Fi", &[])];
        let after = vec![
            s("Ethernet", &["10.0.0.5"]),
            s("Wi-Fi", &["192.168.1.20"]),
            s("VPN", &["10.8.0.2"]),
        ];
        assert_eq!(
            address_changes(&before, &after),
            vec![
                "Ethernet: address unchanged (10.0.0.5)",
                "Wi-Fi: no IPv4 address -> 192.168.1.20",
                "VPN: now 10.8.0.2"
            ]
        );
    }

    #[test]
    fn package_scan_guardrails() {
        use super::scan_refusal;
        assert_eq!(scan_refusal("detected", false, false, true), Some("detected"));
        assert_eq!(scan_refusal("no_detection", true, true, false), None);
        assert_eq!(scan_refusal("unavailable", false, false, false), None);
        assert_eq!(scan_refusal("timeout", true, false, true), None);
        assert_eq!(scan_refusal("timeout", true, false, false), Some("not_scanned"));
        assert_eq!(scan_refusal("error", true, true, true), Some("not_scanned"));
    }

    #[test]
    fn device_adapters_fill_the_choices_where_policy_allows_any() {
        let device = device_choices(&[
            DeviceAdapter {
                name: "Wi-Fi".into(),
                if_type: 71,
            },
            DeviceAdapter {
                name: "Ethernet".into(),
                if_type: 6,
            },
            DeviceAdapter {
                name: "Loopback Pseudo-Interface 1".into(),
                if_type: 24,
            },
            DeviceAdapter {
                name: "Teredo".into(),
                if_type: 131,
            },
            DeviceAdapter {
                name: "bad;name".into(),
                if_type: 6,
            },
            DeviceAdapter {
                name: "ethernet".into(),
                if_type: 6,
            },
        ]);
        assert_eq!(device, vec!["Ethernet".to_string(), "Wi-Fi".to_string()]);
        let dns = json!({"adapters": ["*"], "server_sets": [{"name": "Auto", "servers": []}]});
        let c = param_choices_on_device("network.set_dns", &dns, &device);
        assert_eq!(c[0].choices, device);
        let listed = json!({"adapters": ["Ethernet"], "server_sets": [{"name": "Auto", "servers": []}]});
        assert_eq!(
            param_choices_on_device("network.set_dns", &listed, &device)[0].choices,
            vec!["Ethernet".to_string()]
        );
        let renew = json!({"adapters": ["*", "Office LAN"]});
        let c = param_choices_on_device("network.renew_dhcp", &renew, &device);
        assert!(c[0].choices.contains(&"*".to_string()));
        assert!(c[0].choices.contains(&"Office LAN".to_string()));
        assert!(c[0].choices.contains(&"Wi-Fi".to_string()));
        let named_only = json!({"adapters": ["Office LAN"]});
        assert_eq!(
            param_choices_on_device("network.renew_dhcp", &named_only, &device)[0].choices,
            vec!["Office LAN".to_string()]
        );
        // With "*", renew accepts a device adapter not in the list (existence is checked when it runs).
        let p = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            validate("network.renew_dhcp", &renew, &p(json!({"adapter": "Wi-Fi"}))).unwrap(),
            Validated::RenewDhcp {
                adapter: Some("Wi-Fi".into())
            }
        );
        assert!(validate("network.renew_dhcp", &named_only, &p(json!({"adapter": "Wi-Fi"}))).is_err());
        assert!(validate("network.renew_dhcp", &renew, &p(json!({"adapter": "bad;name"}))).is_err());
    }
}
