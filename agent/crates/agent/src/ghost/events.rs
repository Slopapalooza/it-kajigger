//! Events panel, through the Windows event log API (`wevtapi`).
//!
//! Queries are XPath filters built from typed fields, or an Event Viewer
//! custom view (`<QueryList>`) passed to Windows as it is. Messages are
//! rendered with the publisher's own message tables, as Event Viewer does.

use std::collections::HashMap;
use std::ptr::{null, null_mut};

use kajigger_common::protocol::GhostCall;
use serde::Deserialize;
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::EventLog::{
    EvtChannelConfigClassicEventlog, EvtChannelConfigEnabled, EvtChannelConfigType, EvtClose, EvtCreateRenderContext,
    EvtFormatMessage, EvtFormatMessageEvent, EvtFormatMessageKeyword, EvtFormatMessageTask,
    EvtGetChannelConfigProperty, EvtNext, EvtNextChannelPath, EvtOpenChannelConfig, EvtOpenChannelEnum,
    EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtQueryTolerateQueryErrors,
    EvtRender, EvtRenderContextSystem, EvtRenderEventValues, EvtRenderEventXml, EVT_HANDLE, EVT_VARIANT,
};

use super::ops::{params, Outcome};
use super::winutil::{filetime_to_rfc3339, from_wide_ptr, sid_to_account, wide};

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 200;
/// How many events a text search looks through.
const MAX_SCANNED: usize = 5000;
const MAX_MESSAGE: usize = 4096;
const MAX_XML: usize = 256 * 1024;
const MAX_QUERY_XML: usize = 64 * 1024;
/// Unresolved inserts still leave a usable message in the buffer.
const ERROR_EVT_UNRESOLVED_VALUE_INSERT: u32 = 15029;
const ERROR_EVT_UNRESOLVED_PARAMETER_INSERT: u32 = 15030;
const ERROR_EVT_MAX_INSERTS_REACHED: u32 = 15031;

pub fn run(name: &str, call: &GhostCall) -> Outcome {
    match name {
        "events.channels" => channels().into(),
        "events.query" => match params::<QueryParams>(&call.params) {
            Ok(p) => query(&p).into(),
            Err(o) => o,
        },
        "events.detail" => match params::<DetailParams>(&call.params) {
            Ok(p) => detail(&p).into(),
            Err(o) => o,
        },
        _ => Outcome::refused("unsupported operation"),
    }
}

/// An event log handle, closed on drop.
struct Evt(EVT_HANDLE);

impl Drop for Evt {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from an Evt* call and is closed once.
            unsafe { EvtClose(self.0) };
        }
    }
}

fn last_error() -> u32 {
    // SAFETY: plain call.
    unsafe { GetLastError() }
}

fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

// ---------------------------------------------------------------- channels

/// A property read into a buffer aligned for EVT_VARIANT.
fn channel_property(config: &Evt, id: i32) -> Option<(u32, u64)> {
    let mut buffer = vec![0u64; 64];
    let mut used = 0u32;
    // SAFETY: the buffer is 512 bytes, enough for the fixed-size properties read here.
    let ok = unsafe {
        EvtGetChannelConfigProperty(
            config.0,
            id,
            0,
            (buffer.len() * 8) as u32,
            buffer.as_mut_ptr() as *mut EVT_VARIANT,
            &mut used,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with one EVT_VARIANT.
    let v = unsafe { &*(buffer.as_ptr() as *const EVT_VARIANT) };
    // SAFETY: the union is read as the widest integer; callers interpret it by type.
    Some((v.Type, unsafe { v.Anonymous.UInt64Val }))
}

const CLASSIC_ORDER: [&str; 5] = ["Application", "Security", "Setup", "System", "ForwardedEvents"];

pub fn channels() -> Result<Value, String> {
    // SAFETY: local session, no flags.
    let list = Evt(unsafe { EvtOpenChannelEnum(0, 0) });
    if list.0 == 0 {
        return Err(os_error("could not list event channels"));
    }
    let mut out = Vec::new();
    let mut buffer = vec![0u16; 512];
    loop {
        let mut used = 0u32;
        // SAFETY: the buffer and its length in characters match.
        let ok = unsafe { EvtNextChannelPath(list.0, buffer.len() as u32, buffer.as_mut_ptr(), &mut used) };
        if ok == 0 {
            match last_error() {
                ERROR_NO_MORE_ITEMS => break,
                ERROR_INSUFFICIENT_BUFFER if (used as usize) > buffer.len() && used < 65536 => {
                    buffer = vec![0u16; used as usize];
                    continue;
                }
                _ => return Err(os_error("could not list event channels")),
            }
        }
        let name = String::from_utf16_lossy(&buffer[..(used as usize).saturating_sub(1)]);
        let w = wide(&name);
        // SAFETY: `w` is NUL-terminated and outlives the call.
        let config = Evt(unsafe { EvtOpenChannelConfig(0, w.as_ptr(), 0) });
        if config.0 == 0 {
            continue;
        }
        // EVT_CHANNEL_TYPE: 0 admin, 1 operational, 2 analytic, 3 debug.
        let kind = channel_property(&config, EvtChannelConfigType)
            .map(|(_, v)| v as u32)
            .unwrap_or(1);
        if kind >= 2 {
            continue;
        }
        let flag = |id| channel_property(&config, id).is_some_and(|(_, v)| v as u32 != 0);
        out.push(json!({
            "name": name,
            "kind": if kind == 0 { "admin" } else { "operational" },
            "enabled": flag(EvtChannelConfigEnabled),
            "classic": flag(EvtChannelConfigClassicEventlog),
        }));
    }
    out.sort_by_key(|c| {
        let name = c["name"].as_str().unwrap_or_default().to_string();
        let rank = CLASSIC_ORDER
            .iter()
            .position(|n| *n == name)
            .unwrap_or(CLASSIC_ORDER.len());
        (rank, name.to_lowercase())
    });
    Ok(json!({ "channels": out }))
}

// ---------------------------------------------------------------- queries

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct QueryParams {
    pub channel: Option<String>,
    pub query_xml: Option<String>,
    pub levels: Vec<u8>,
    pub ids: Vec<u32>,
    pub providers: Vec<String>,
    pub since_hours: Option<u32>,
    pub text: Option<String>,
    pub before_record: Option<u64>,
    pub limit: Option<usize>,
}

fn valid_channel(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.chars().any(|c| c.is_control() || "<>&\"'*[]".contains(c))
}

fn valid_provider(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.chars().all(|c| c.is_alphanumeric() || " ._-/()".contains(c))
}

/// The XPath filter for typed fields, newest first (reverse direction is a query flag).
pub fn xpath(p: &QueryParams) -> Result<String, String> {
    let mut conds = Vec::new();
    if !p.levels.is_empty() {
        let mut levels: Vec<u8> = p.levels.iter().copied().filter(|l| (1..=5).contains(l)).collect();
        // Event Viewer counts level 0 (LogAlways) as Information.
        if levels.contains(&4) {
            levels.push(0);
        }
        levels.sort_unstable();
        levels.dedup();
        if levels.is_empty() {
            return Err("levels must be between 1 and 5".to_string());
        }
        conds.push(format!(
            "({})",
            levels
                .iter()
                .map(|l| format!("Level={l}"))
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    if !p.ids.is_empty() {
        if p.ids.len() > 50 || p.ids.iter().any(|id| *id > 65535) {
            return Err("at most 50 event IDs, each from 0 to 65535".to_string());
        }
        conds.push(format!(
            "({})",
            p.ids
                .iter()
                .map(|id| format!("EventID={id}"))
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    if !p.providers.is_empty() {
        if p.providers.len() > 20 || !p.providers.iter().all(|n| valid_provider(n)) {
            return Err("providers must be at most 20 plain source names".to_string());
        }
        conds.push(format!(
            "Provider[{}]",
            p.providers
                .iter()
                .map(|n| format!("@Name='{n}'"))
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    if let Some(hours) = p.since_hours {
        let hours = u64::from(hours.clamp(1, 24 * 366));
        conds.push(format!("TimeCreated[timediff(@SystemTime) <= {}]", hours * 3_600_000));
    }
    if let Some(before) = p.before_record {
        conds.push(format!("EventRecordID < {before}"));
    }
    Ok(if conds.is_empty() {
        "*".to_string()
    } else {
        format!("*[System[{}]]", conds.join(" and "))
    })
}

/// The `<QueryList>` element of an Event Viewer custom view.
pub fn query_list(xml: &str) -> Result<String, String> {
    if xml.len() > MAX_QUERY_XML {
        return Err("the custom view is larger than 64 KiB".to_string());
    }
    let start = xml
        .find("<QueryList")
        .ok_or("the custom view has no <QueryList> element")?;
    let end = xml[start..]
        .find("</QueryList>")
        .map(|i| start + i + "</QueryList>".len())
        .ok_or("the custom view's <QueryList> is not closed")?;
    let list = &xml[start..end];
    // A query path may name a saved log file (`file://...`). Opening `file://\\host\share\x.evtx` would make this
    // service connect to that host and sign in to it as the computer, which a relay attack can use, and other
    // paths read files outside the event log. Character references and declarations could spell `file:` in a
    // way a plain search does not see, so they are refused too; Event Viewer writes neither.
    let lower = list.to_ascii_lowercase();
    if lower.contains("file:") || lower.contains("&#") || lower.contains("<!") {
        return Err("the custom view may only query event channels, not log files".to_string());
    }
    // Beyond that list of things to refuse: only the elements a custom view has, and every path must be a channel
    // name. A path is where Windows would open a file or reach another computer, so it is checked for what it
    // must be, not for what it must not be.
    check_structure(list)?;
    Ok(list.to_string())
}

/// The elements of a `<QueryList>`.
const QUERY_ELEMENTS: [&str; 4] = ["QueryList", "Query", "Select", "Suppress"];

/// An attribute value with XML's five named entities resolved (character references are refused before this).
fn attribute_value(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Walks the tags of a `<QueryList>`: only [`QUERY_ELEMENTS`], and every `Path` attribute (in any case) a channel
/// name. Text between tags is XPath, where XML has no raw `<`.
fn check_structure(list: &str) -> Result<(), String> {
    let refuse = |why: &str| Err(format!("the custom view {why}"));
    let mut rest = list;
    while let Some(open) = rest.find('<') {
        let tag = &rest[open + 1..];
        // The tag ends at the first `>` outside quotes.
        let mut quote = None;
        let end = tag.char_indices().find_map(|(i, c)| match (quote, c) {
            (None, '"' | '\'') => {
                quote = Some(c);
                None
            }
            (Some(q), c) if c == q => {
                quote = None;
                None
            }
            (None, '>') => Some(i),
            _ => None,
        });
        let Some(end) = end else {
            return refuse("has a tag that is not closed");
        };
        rest = &tag[end + 1..];
        let body = tag[..end].trim_end_matches('/');
        let (body, closing) = match body.strip_prefix('/') {
            Some(b) => (b, true),
            None => (body, false),
        };
        let name_end = body.find(|c: char| c.is_ascii_whitespace()).unwrap_or(body.len());
        let name = &body[..name_end];
        if !QUERY_ELEMENTS.contains(&name) {
            return refuse(&format!("has an element a custom view does not have: <{name}>"));
        }
        let mut attrs = body[name_end..].trim_start();
        if closing && !attrs.is_empty() {
            return refuse("has a closing tag with attributes");
        }
        while !attrs.is_empty() {
            let eq = attrs
                .find('=')
                .ok_or("the custom view has an attribute without a value")?;
            let attr = attrs[..eq].trim();
            let after = attrs[eq + 1..].trim_start();
            let q = after.chars().next().filter(|c| *c == '"' || *c == '\'');
            let Some(q) = q else {
                return refuse("has an attribute value without quotes");
            };
            let close = after[1..]
                .find(q)
                .ok_or("the custom view has an attribute value that is not closed")?;
            let value = attribute_value(&after[1..1 + close]);
            if attr.is_empty() || !attr.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') {
                return refuse("has an attribute that cannot be read");
            }
            if attr.eq_ignore_ascii_case("Path") && !is_channel_path(&value) {
                return refuse("may only query event channels, not log files or other computers");
            }
            attrs = after[1 + close + 1..].trim_start();
        }
    }
    Ok(())
}

/// A channel name as Event Viewer writes it (`System`, `Microsoft-Windows-PrintService/Admin`): never a drive, a
/// file, a share, or a URL.
fn is_channel_path(value: &str) -> bool {
    valid_channel(value) && !value.contains(['\\', ':']) && !value.starts_with('/')
}

/// The System properties of one event.
struct System {
    provider: String,
    event_id: u16,
    level: u8,
    task: u16,
    time: Option<String>,
    record_id: u64,
    channel: String,
    computer: String,
    user: String,
}

fn variant_string(v: &EVT_VARIANT) -> String {
    // SAFETY: a String-typed variant holds a NUL-terminated wide string.
    if v.Type == 1 && unsafe { !v.Anonymous.StringVal.is_null() } {
        unsafe { from_wide_ptr(v.Anonymous.StringVal) }
    } else {
        String::new()
    }
}

fn render_system(context: &Evt, event: EVT_HANDLE) -> Option<System> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe {
        EvtRender(
            context.0,
            event,
            EvtRenderEventValues,
            0,
            null_mut(),
            &mut used,
            &mut count,
        )
    };
    if used == 0 || used > 1 << 20 {
        return None;
    }
    let mut buffer = vec![0u64; (used as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `used` bytes and aligned for EVT_VARIANT.
    let ok = unsafe {
        EvtRender(
            context.0,
            event,
            EvtRenderEventValues,
            (buffer.len() * 8) as u32,
            buffer.as_mut_ptr() as *mut _,
            &mut used,
            &mut count,
        )
    };
    if ok == 0 || count < 17 {
        return None;
    }
    // SAFETY: on success the buffer starts with `count` EVT_VARIANT values.
    let v = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const EVT_VARIANT, count as usize) };
    // SAFETY (each read): the union member read matches the variant's type tag checked first.
    let u16_of = |x: &EVT_VARIANT| {
        if x.Type == 6 {
            unsafe { x.Anonymous.UInt16Val }
        } else {
            0
        }
    };
    let u8_of = |x: &EVT_VARIANT| if x.Type == 4 { unsafe { x.Anonymous.ByteVal } } else { 0 };
    let u64_of = |x: &EVT_VARIANT| {
        if x.Type == 10 || x.Type == 21 {
            unsafe { x.Anonymous.UInt64Val }
        } else {
            0
        }
    };
    Some(System {
        provider: variant_string(&v[0]),
        event_id: u16_of(&v[2]),
        level: u8_of(&v[4]),
        task: u16_of(&v[5]),
        time: if v[8].Type == 17 {
            filetime_to_rfc3339(unsafe { v[8].Anonymous.FileTimeVal })
        } else {
            None
        },
        record_id: u64_of(&v[9]),
        channel: variant_string(&v[14]),
        computer: variant_string(&v[15]),
        user: if v[16].Type == 19 {
            sid_to_account(unsafe { v[16].Anonymous.SidVal })
        } else {
            String::new()
        },
    })
}

/// Formats one part of an event's message with its publisher's message table.
fn format(publisher: EVT_HANDLE, event: EVT_HANDLE, flags: u32) -> Option<String> {
    let mut buffer = vec![0u16; 2048];
    for _ in 0..2 {
        let mut used = 0u32;
        // SAFETY: the buffer and its length in characters match.
        let ok = unsafe {
            EvtFormatMessage(
                publisher,
                event,
                0,
                0,
                null(),
                flags,
                buffer.len() as u32,
                buffer.as_mut_ptr(),
                &mut used,
            )
        };
        let error = if ok == 0 { last_error() } else { 0 };
        if ok != 0
            || matches!(
                error,
                ERROR_EVT_UNRESOLVED_VALUE_INSERT
                    | ERROR_EVT_UNRESOLVED_PARAMETER_INSERT
                    | ERROR_EVT_MAX_INSERTS_REACHED
            ) && used > 0
                && (used as usize) <= buffer.len()
        {
            let len = (used as usize).min(buffer.len());
            // Keyword lists are several strings separated by NUL.
            let text = String::from_utf16_lossy(&buffer[..len]);
            let parts: Vec<&str> = text.split('\0').map(str::trim).filter(|s| !s.is_empty()).collect();
            return Some(
                parts
                    .join(if flags == EvtFormatMessageKeyword { ", " } else { " " })
                    .trim()
                    .to_string(),
            );
        }
        if error == ERROR_INSUFFICIENT_BUFFER && (used as usize) > buffer.len() && used < 1 << 20 {
            buffer = vec![0u16; used as usize];
            continue;
        }
        return None;
    }
    None
}

pub fn level_name(level: u8) -> &'static str {
    match level {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        0 | 4 => "Information",
        5 => "Verbose",
        _ => "Other",
    }
}

/// Publisher metadata handles for one query, opened once per provider.
#[derive(Default)]
struct Publishers(HashMap<String, Evt>);

impl Publishers {
    fn get(&mut self, provider: &str) -> EVT_HANDLE {
        if let Some(h) = self.0.get(provider) {
            return h.0;
        }
        let w = wide(provider);
        // SAFETY: `w` is NUL-terminated; a zero handle means no metadata (it is cached as such too).
        let handle = Evt(unsafe { EvtOpenPublisherMetadata(0, w.as_ptr(), null(), 0, 0) });
        let raw = handle.0;
        self.0.insert(provider.to_string(), handle);
        raw
    }
}

fn message_for(publishers: &mut Publishers, s: &System, event: EVT_HANDLE) -> String {
    let publisher = publishers.get(&s.provider);
    format(publisher, event, EvtFormatMessageEvent)
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| {
            format!(
                "No description is available for event {} from {}.",
                s.event_id, s.provider
            )
        })
}

fn event_value(publishers: &mut Publishers, s: &System, event: EVT_HANDLE, message: String) -> Value {
    let publisher = publishers.get(&s.provider);
    let task = format(publisher, event, EvtFormatMessageTask)
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| {
            if s.task == 0 {
                "None".to_string()
            } else {
                format!("({})", s.task)
            }
        });
    let keywords = format(publisher, event, EvtFormatMessageKeyword).unwrap_or_default();
    json!({
        "record_id": s.record_id,
        "channel": s.channel,
        "time": s.time,
        "level": s.level,
        "level_name": level_name(s.level),
        "provider": s.provider,
        "event_id": s.event_id,
        "task": task,
        "keywords": keywords,
        "computer": s.computer,
        "user": if s.user.is_empty() { Value::Null } else { json!(s.user) },
        "message": super::clip(message, MAX_MESSAGE),
    })
}

fn open_query(path: Option<&str>, query: &str) -> Result<Evt, String> {
    let path_w = path.map(wide);
    let query_w = wide(query);
    let flags = EvtQueryChannelPath | EvtQueryReverseDirection | EvtQueryTolerateQueryErrors;
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let handle = unsafe {
        EvtQuery(
            0,
            path_w.as_ref().map(|w| w.as_ptr()).unwrap_or(null()),
            query_w.as_ptr(),
            flags,
        )
    };
    if handle == 0 {
        return Err(os_error("the event query failed"));
    }
    Ok(Evt(handle))
}

pub fn query(p: &QueryParams) -> Result<Value, String> {
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let results = match p.query_xml.as_deref().filter(|x| !x.trim().is_empty()) {
        Some(xml) => open_query(None, &query_list(xml)?)?,
        None => {
            let channel = p.channel.as_deref().unwrap_or("System");
            if !valid_channel(channel) {
                return Err("invalid channel name".to_string());
            }
            open_query(Some(channel), &xpath(p)?)?
        }
    };
    let text = p
        .text
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase);
    // SAFETY: no value paths; the context renders the System properties.
    let context = Evt(unsafe { EvtCreateRenderContext(0, null(), EvtRenderContextSystem) });
    if context.0 == 0 {
        return Err(os_error("could not prepare event rendering"));
    }
    let mut publishers = Publishers::default();
    let mut events = Vec::new();
    let mut scanned = 0usize;
    let mut more = false;
    'outer: loop {
        let mut batch = [0isize; 32];
        let mut returned = 0u32;
        // SAFETY: the array holds 32 handles; each returned one is closed below.
        let ok = unsafe {
            EvtNext(
                results.0,
                batch.len() as u32,
                batch.as_mut_ptr(),
                5000,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            break;
        }
        let handles: Vec<Evt> = batch[..returned as usize].iter().map(|h| Evt(*h)).collect();
        for event in &handles {
            if events.len() == limit {
                more = true;
                break 'outer;
            }
            // Also without a text search: events that cannot be rendered do not count toward `limit`.
            if scanned >= MAX_SCANNED {
                more = true;
                break 'outer;
            }
            scanned += 1;
            let Some(system) = render_system(&context, event.0) else {
                continue;
            };
            let message = message_for(&mut publishers, &system, event.0);
            if let Some(t) = &text {
                if !message.to_lowercase().contains(t) && !system.provider.to_lowercase().contains(t) {
                    continue;
                }
            }
            events.push(event_value(&mut publishers, &system, event.0, message));
        }
    }
    Ok(json!({ "events": events, "more": more }))
}

#[derive(Debug, Deserialize)]
pub struct DetailParams {
    pub channel: String,
    pub record_id: u64,
}

fn render_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe { EvtRender(0, event, EvtRenderEventXml, 0, null_mut(), &mut used, &mut count) };
    if used == 0 || used as usize > MAX_XML * 4 {
        return None;
    }
    let mut buffer = vec![0u16; (used as usize).div_ceil(2)];
    // SAFETY: the buffer is at least `used` bytes.
    let ok = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            (buffer.len() * 2) as u32,
            buffer.as_mut_ptr() as *mut _,
            &mut used,
            &mut count,
        )
    };
    if ok == 0 {
        return None;
    }
    let chars = (used as usize / 2).min(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..chars]);
    Some(super::clip(text.trim_end_matches('\0').to_string(), MAX_XML))
}

pub fn detail(p: &DetailParams) -> Result<Value, String> {
    if !valid_channel(&p.channel) {
        return Err("invalid channel name".to_string());
    }
    let results = open_query(Some(&p.channel), &format!("*[System[EventRecordID={}]]", p.record_id))?;
    let mut handle = [0isize; 1];
    let mut returned = 0u32;
    // SAFETY: room for one handle, closed by the wrapper below.
    let ok = unsafe { EvtNext(results.0, 1, handle.as_mut_ptr(), 5000, 0, &mut returned) };
    if ok == 0 || returned == 0 {
        return Err(format!("event {} is no longer in {}", p.record_id, p.channel));
    }
    let event = Evt(handle[0]);
    // SAFETY: as in `query`.
    let context = Evt(unsafe { EvtCreateRenderContext(0, null(), EvtRenderContextSystem) });
    let mut publishers = Publishers::default();
    let message = render_system(&context, event.0)
        .map(|s| message_for(&mut publishers, &s, event.0))
        .unwrap_or_default();
    Ok(json!({ "xml": render_xml(event.0), "message": message }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_become_an_xpath() {
        assert_eq!(xpath(&QueryParams::default()).unwrap(), "*");
        let p = QueryParams {
            levels: vec![2, 4],
            ids: vec![7031, 7034],
            providers: vec!["Service Control Manager".into()],
            since_hours: Some(24),
            before_record: Some(500),
            ..QueryParams::default()
        };
        assert_eq!(
            xpath(&p).unwrap(),
            "*[System[(Level=0 or Level=2 or Level=4) and (EventID=7031 or EventID=7034) and \
             Provider[@Name='Service Control Manager'] and TimeCreated[timediff(@SystemTime) <= 86400000] and \
             EventRecordID < 500]]"
        );
    }

    #[test]
    fn unsafe_filter_values_are_refused() {
        let quote = QueryParams {
            providers: vec!["x' or '1'='1".into()],
            ..QueryParams::default()
        };
        assert!(xpath(&quote).is_err());
        let ids = QueryParams {
            ids: vec![70000],
            ..QueryParams::default()
        };
        assert!(xpath(&ids).is_err());
        assert!(!valid_channel("System']"));
        assert!(valid_channel("Microsoft-Windows-PrintService/Admin"));
    }

    #[test]
    fn a_custom_view_yields_its_query_list() {
        let view = "<ViewerConfig><QueryConfig><QueryParams/><QueryNode><QueryList><Query Id=\"0\" Path=\"System\">\
                    <Select Path=\"System\">*[System[(Level=2)]]</Select></Query></QueryList></QueryNode></QueryConfig></ViewerConfig>";
        let q = query_list(view).unwrap();
        assert!(q.starts_with("<QueryList>") && q.ends_with("</QueryList>"));
        assert!(query_list("<Select/>").is_err());
        // Event Viewer writes comparisons as entities; those stay.
        let since = "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">\
                     *[System[TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]</Select></Query></QueryList>";
        assert_eq!(query_list(since).unwrap(), since);
    }

    #[test]
    fn a_custom_view_is_channels_only() {
        let view = |query: &str, select: &str| {
            format!(
                "<QueryList><Query Id=\"0\" Path=\"{query}\"><Select Path=\"{select}\">*</Select></Query></QueryList>"
            )
        };
        assert!(query_list(&view(
            "Microsoft-Windows-PrintService/Admin",
            "Microsoft-Windows-PrintService/Admin"
        ))
        .is_ok());
        assert!(query_list(&view("Application", "Setup")).is_ok());
        for bad in [
            r"\\attacker.example\share\x.evtx",
            r"C:\Windows\System32\winevt\Logs\Security.evtx",
            r"//attacker/share/x.evtx",
            "http://attacker/x",
            "System']",
        ] {
            assert!(query_list(&view("System", bad)).is_err(), "{bad}");
            assert!(query_list(&view(bad, "System")).is_err(), "{bad}");
        }
        // Spacing, other quotes, and the attribute's case do not get a path past the check.
        for tricky in [
            "<QueryList><Query Id='0' path = '\\\\h\\s\\x.evtx'><Select Path=\"System\">*</Select></Query></QueryList>",
            "<QueryList><Query Id=\"0\"><Select\n  Path\t=\n\"\\\\h\\s\\x.evtx\">*</Select></Query></QueryList>",
            "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"&lt;x&gt;\">*</Select></Query></QueryList>",
            "<QueryList><Remote Computer=\"dc01\"/><Query Id=\"0\" Path=\"System\"/></QueryList>",
            "<QueryList><Query Id=\"0\" Path=System><Select Path=\"System\">*</Select></Query></QueryList>",
        ] {
            assert!(query_list(tricky).is_err(), "{tricky}");
        }
        // Suppress and self-closing elements are part of the format.
        assert!(query_list(
            "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*</Select>\
             <Suppress Path=\"System\">*[System[(Level=4)]]</Suppress></Query><Query Id=\"1\" Path=\"Application\"/></QueryList>"
        )
        .is_ok());
    }

    /// Custom views as Event Viewer writes them must pass the structure check unchanged.
    #[test]
    fn custom_views_event_viewer_writes_are_accepted() {
        // "Export Custom View": a declaration and the ViewerConfig wrapper around the query list.
        let exported = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<ViewerConfig><QueryConfig><QueryParams>\
            <Simple><Channel>System</Channel><RelativeTimeInfo>0</RelativeTimeInfo><Level>1,2,3</Level>\
            <BySource>False</BySource></Simple></QueryParams><QueryNode><Name>Errors, last day</Name>\
            <QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*[System[(Level=1  or Level=2 or \
            Level=3) and TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]</Select><Select Path=\"Application\">\
            *[System[(Level=1  or Level=2 or Level=3)]]</Select><Suppress Path=\"System\">\
            *[System[Provider[@Name='Microsoft-Windows-DistributedCOM']]]</Suppress></Query></QueryList>\
            </QueryNode></QueryConfig></ViewerConfig>";
        let list = query_list(exported).expect("an exported view");
        assert!(list.starts_with("<QueryList>") && list.contains("<Suppress Path=\"System\">"));
        // The XML tab of "Filter Current Log": indented, several queries, a time range, event data with quotes.
        let filter = "<QueryList>\r\n  <Query Id=\"0\" Path=\"Security\">\r\n    <Select Path=\"Security\">\
            *[System[(EventID=4625) and TimeCreated[@SystemTime&gt;='2026-11-01T00:00:00.000Z' and \
            @SystemTime&lt;='2026-11-30T23:59:59.999Z']]] and *[EventData[Data[@Name='TargetUserName']='jsmith']]\
            </Select>\r\n  </Query>\r\n  <Query Id=\"1\" Path=\"Microsoft-Windows-PrintService/Operational\">\r\n    \
            <Select Path=\"Microsoft-Windows-PrintService/Operational\">*</Select>\r\n  </Query>\r\n  \
            <Query Id=\"2\" Path=\"Windows PowerShell\">\r\n    <Select Path=\"Windows PowerShell\">*</Select>\r\n  \
            </Query>\r\n</QueryList>";
        assert_eq!(query_list(filter).expect("a filter"), filter);
        // Some tools add the event schema's namespace to the list element.
        let namespaced = "<QueryList xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\
            <Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*</Select></Query></QueryList>";
        assert_eq!(query_list(namespaced).expect("a namespace"), namespaced);
    }

    #[test]
    fn a_custom_view_cannot_open_log_files() {
        for path in [
            r"file://\\attacker.example\share\x.evtx",
            r"FILE://C:\Windows\System32\winevt\Logs\Security.evtx",
            r"&#102;ile://\\attacker.example\share\x.evtx",
            "&#x66;ile://attacker",
        ] {
            let view = format!(
                "<QueryList><Query Id=\"0\" Path=\"{path}\"><Select Path=\"{path}\">*</Select></Query></QueryList>"
            );
            assert!(query_list(&view).is_err(), "{path}");
        }
        let declared = "<QueryList><!DOCTYPE x [<!ENTITY f \"file\">]><Query Id=\"0\" Path=\"&f;://h/x.evtx\">\
                        <Select Path=\"System\">*</Select></Query></QueryList>";
        assert!(query_list(declared).is_err());
    }

    #[test]
    fn the_local_system_log_reads() {
        let channels = channels().expect("channel list");
        let names: Vec<&str> = channels["channels"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        assert_eq!(names.first(), Some(&"Application"));
        assert!(names.contains(&"System"));
        let v = query(&QueryParams {
            channel: Some("System".into()),
            limit: Some(5),
            ..QueryParams::default()
        })
        .expect("system log query");
        let events = v["events"].as_array().unwrap();
        assert!(!events.is_empty());
        let first = &events[0];
        assert!(first["record_id"].as_u64().unwrap() > 0);
        assert!(first["message"].as_str().is_some_and(|m| !m.is_empty()));
        let d = detail(&DetailParams {
            channel: "System".into(),
            record_id: first["record_id"].as_u64().unwrap(),
        })
        .expect("detail");
        assert!(d["xml"].as_str().is_some_and(|x| x.contains("<Event ")));
    }
}
