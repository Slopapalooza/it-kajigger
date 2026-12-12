//! Registry panel (protocol 11.2): browse keys and values, search under a key, and change values and keys through
//! the Registry API.
//!
//! - The roots are `HKLM`, `HKU`, `HKCR`, and `HKCC`, each in the 64-bit view or the 32-bit one (`WOW6432Node`). The
//!   agent is SYSTEM, so its own `HKCU` would be SYSTEM's: a signed-in user's settings are their hive under `HKU`,
//!   which lists every loaded profile with the account's name.
//! - `HKLM\SAM` and `HKLM\SECURITY` hold password hashes and stored secrets. They are never opened, and any key whose
//!   real location (after links and redirection) lies inside them is refused.
//! - Values that hold a secret in plain text (`Winlogon\DefaultPassword`, and other text or binary values named like
//!   a password or secret) are masked: their data is never sent, searched, exported, or written. They can be
//!   deleted.
//! - Every change carries the state it expects to replace (`expect`), checks it right before it runs, and exports
//!   what it replaces first: the result holds the export as a `.reg` file and the change that undoes it.
//!
//! The logic works on [`Hive`], so it is tested against an in-memory registry ([`memory`]); [`win`] is the real one.

#[cfg(test)]
mod memory;
mod win;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kajigger_common::protocol::GhostCall;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::ops::{expected, params, Outcome};
use crate::safety::SystemChange;

pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_DWORD_BIG_ENDIAN: u32 = 5;
pub const REG_LINK: u32 = 6;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

/// Subkeys listed per page by default, and at most.
const PAGE: usize = 1000;
const MAX_PAGE: usize = 5000;
/// Values listed for one key.
const MAX_VALUES: usize = 2000;
/// What a listing shows of one value: characters of text, bytes of binary data.
const SHOW_TEXT: usize = 8 * 1024;
const SHOW_BYTES: usize = 4 * 1024;
/// What `registry.value` shows of one value.
const FULL_TEXT: usize = 256 * 1024;
const FULL_BYTES: usize = 64 * 1024;
/// Shown data in one listing, in bytes; values past it are listed without their data.
const LIST_BUDGET: usize = 1 << 20;
/// The largest value a change writes.
const MAX_SET_BYTES: usize = 1 << 20;
/// What a change may replace: the export for undo must fit in one answer with room to spare.
const MAX_EXPORT_BYTES: usize = 256 * 1024;
const MAX_EXPORT_KEYS: usize = 2000;
/// Search limits.
const SEARCH_RESULTS: usize = 200;
const MAX_SEARCH_RESULTS: usize = 1000;
const SEARCH_SECONDS: u64 = 15;
/// Below the server's 30-second wait for a read.
const MAX_SEARCH_SECONDS: u64 = 20;
const MAX_SEARCHES: usize = 2;
const MAX_QUERY: usize = 256;
/// Characters of matching data shown with a search result.
const SNIPPET: usize = 200;

const SECRET_REFUSAL: &str =
    "HKLM\\SAM and HKLM\\SECURITY hold password hashes and stored secrets, so Ghost Shell never reads them";

// ---------------------------------------------------------------- shapes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    Hklm,
    Hku,
    Hkcr,
    Hkcc,
}

impl Root {
    pub fn parse(s: &str) -> Option<Root> {
        match s.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(Root::Hklm),
            "HKU" | "HKEY_USERS" => Some(Root::Hku),
            "HKCR" | "HKEY_CLASSES_ROOT" => Some(Root::Hkcr),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Some(Root::Hkcc),
            _ => None,
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Root::Hklm => "HKLM",
            Root::Hku => "HKU",
            Root::Hkcr => "HKCR",
            Root::Hkcc => "HKCC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// The 64-bit view (the agent's own).
    Native,
    /// The 32-bit view: `WOW6432Node` where Windows redirects.
    Wow32,
}

impl View {
    fn parse(s: Option<&str>) -> Result<View, String> {
        match s.unwrap_or("64") {
            "64" | "" => Ok(View::Native),
            "32" => Ok(View::Wow32),
            other => Err(format!("view must be 64 or 32, not {other:?}")),
        }
    }
}

/// A value as Windows stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawValue {
    pub name: String,
    pub ty: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyInfo {
    pub subkeys: u32,
    pub values: u32,
    /// The key's last write time (FILETIME).
    pub stamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegError {
    NotFound,
    Denied,
    Other(String),
}

impl std::fmt::Display for RegError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegError::NotFound => f.write_str("it does not exist"),
            RegError::Denied => f.write_str("access denied"),
            RegError::Other(e) => f.write_str(e),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    /// Read, set values, create subkeys.
    Write,
    /// Write, and delete the key itself.
    Delete,
}

/// The registry the panel works on.
pub trait Hive {
    type Key;
    /// Opens a key below a root in a view, following links (`CurrentControlSet`).
    fn open(&self, root: Root, view: View, path: &str, access: Access) -> Result<Self::Key, RegError>;
    /// Opens a subkey (one or more names) without following a link: a link is opened as itself.
    fn open_child(&self, parent: &Self::Key, name: &str, access: Access) -> Result<Self::Key, RegError>;
    /// Where the key really is, as `\REGISTRY\MACHINE\...` or `\REGISTRY\USER\...`.
    fn real_path(&self, key: &Self::Key) -> Result<String, RegError>;
    fn info(&self, key: &Self::Key) -> Result<KeyInfo, RegError>;
    fn subkey_names(&self, key: &Self::Key) -> Result<Vec<String>, RegError>;
    fn values(&self, key: &Self::Key) -> Result<Vec<RawValue>, RegError>;
    fn value(&self, key: &Self::Key, name: &str) -> Result<Option<RawValue>, RegError>;
    /// Whether a key opened with [`Hive::open_child`] is a symbolic link.
    fn is_link(&self, key: &Self::Key) -> bool;
    fn set_value(&self, key: &Self::Key, name: &str, ty: u32, data: &[u8]) -> Result<(), RegError>;
    fn delete_value(&self, key: &Self::Key, name: &str) -> Result<(), RegError>;
    /// Creates a subkey (and any missing keys on the way); false when it already existed.
    fn create_child(&self, parent: &Self::Key, name: &str) -> Result<bool, RegError>;
    /// Deletes a subkey with everything below it.
    fn delete_tree(&self, parent: &Self::Key, name: &str) -> Result<(), RegError>;
    /// `DOMAIN\name` for a SID, when Windows knows it.
    fn account_name(&self, sid: &str) -> Option<String>;
    /// SIDs of the users signed in to the device.
    fn signed_in_sids(&self) -> Vec<String>;
}

// ---------------------------------------------------------------- entry point

pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    let hive = win::Native;
    match name {
        "registry.list" => list(&hive, &call.params),
        "registry.value" => read_value(&hive, &call.params),
        "registry.search" => search(&hive, call.workspace_id, &call.params),
        "registry.search_cancel" => cancel_search(call.workspace_id, &call.params),
        _ if permit.is_none() => Outcome::refused("refused: agent is in safe mode"),
        "registry.create_key" => create_key(&hive, call),
        "registry.set_value" => set_value(&hive, call),
        "registry.rename_value" => rename_value(&hive, call),
        "registry.delete_value" => delete_value(&hive, call),
        "registry.delete_key" => delete_key(&hive, call),
        "registry.restore_key" => restore_key(&hive, call),
        _ => Outcome::refused("unsupported operation"),
    }
}

// ---------------------------------------------------------------- names and paths

/// A key path below a root: names separated by `\`, none empty, none longer than 255 characters.
pub fn clean_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim_matches('\\');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 16 * 1024 {
        return Err("the key path is too long".into());
    }
    for part in trimmed.split('\\') {
        check_key_name(part)?;
    }
    Ok(trimmed.to_string())
}

fn check_key_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a key path cannot have an empty name in it".into());
    }
    if name.encode_utf16().count() > 255 {
        return Err("a key name is at most 255 characters".into());
    }
    if name.contains('\0') {
        return Err("a key name cannot hold a NUL character".into());
    }
    Ok(())
}

fn check_value_name(name: &str) -> Result<(), String> {
    if name.encode_utf16().count() > 16383 {
        return Err("a value name is at most 16,383 characters".into());
    }
    if name.contains('\0') {
        return Err("a value name cannot hold a NUL character".into());
    }
    Ok(())
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        format!("{path}\\{name}")
    }
}

fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or("")
}

fn parent_of(path: &str) -> &str {
    path.rfind('\\').map_or("", |i| &path[..i])
}

/// `HKLM\SAM` and `HKLM\SECURITY` by the path asked for. Checked before anything is opened.
pub fn blocked_by_name(root: Root, path: &str) -> bool {
    root == Root::Hklm
        && path
            .split('\\')
            .next()
            .is_some_and(|first| first.eq_ignore_ascii_case("SAM") || first.eq_ignore_ascii_case("SECURITY"))
}

/// A real location inside the SAM or SECURITY hive, however it was reached.
pub fn blocked_real(real: &str) -> bool {
    let up = real.to_ascii_uppercase();
    [r"\REGISTRY\MACHINE\SAM", r"\REGISTRY\MACHINE\SECURITY"]
        .iter()
        .any(|p| up == *p || up.starts_with(&format!("{p}\\")))
}

fn components(real: &str) -> Vec<String> {
    real.split('\\')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .collect()
}

/// Whether the key is the agent's own service registration, or lies below it, or holds it (`include_above`).
/// Changing it could cut the device off from management, as stopping the service would.
pub fn touches_agent_service(real: &str, include_above: bool) -> bool {
    let c = components(real);
    let services = [
        kajigger_common::paths::SERVICE_NAME.to_ascii_uppercase(),
        kajigger_common::paths::legacy::SERVICE_NAME.to_ascii_uppercase(),
    ];
    let matches = |i: usize, part: &str| match i {
        0 => part == "REGISTRY",
        1 => part == "MACHINE",
        2 => part == "SYSTEM",
        3 => part.starts_with("CONTROLSET") || part == "CURRENTCONTROLSET",
        4 => part == "SERVICES",
        _ => services.iter().any(|s| s == part),
    };
    if c.len() < 6 && !include_above {
        return false;
    }
    c.iter().take(6).enumerate().all(|(i, part)| matches(i, part))
}

/// A hive's top key (`HKLM\SOFTWARE`, `HKU\<SID>`) or a root itself.
fn is_hive_top(real: &str) -> bool {
    components(real).len() < 4
}

/// `\REGISTRY\MACHINE\X` as `.reg` files name it: `HKEY_LOCAL_MACHINE\X`.
pub fn reg_path(real: &str) -> String {
    let c: Vec<&str> = real.split('\\').filter(|s| !s.is_empty()).collect();
    if c.len() >= 2 && c[0].eq_ignore_ascii_case("REGISTRY") {
        let rest = c[2..].join("\\");
        let top = if c[1].eq_ignore_ascii_case("MACHINE") {
            Some("HKEY_LOCAL_MACHINE")
        } else if c[1].eq_ignore_ascii_case("USER") {
            Some("HKEY_USERS")
        } else {
            None
        };
        if let Some(top) = top {
            return if rest.is_empty() { top.to_string() } else { format!("{top}\\{rest}") };
        }
    }
    real.to_string()
}

/// The real location as a root and path in the 64-bit view, which names one key on every later call (the 32-bit
/// view's redirection and `HKCR`'s merge are already resolved in it).
fn canonical(real: &str) -> Option<(Root, String)> {
    let c: Vec<&str> = real.split('\\').filter(|s| !s.is_empty()).collect();
    if c.len() < 2 || !c[0].eq_ignore_ascii_case("REGISTRY") {
        return None;
    }
    let root = if c[1].eq_ignore_ascii_case("MACHINE") {
        Root::Hklm
    } else if c[1].eq_ignore_ascii_case("USER") {
        Root::Hku
    } else {
        return None;
    };
    Some((root, c[2..].join("\\")))
}

// ---------------------------------------------------------------- values

pub fn type_name(ty: u32) -> String {
    match ty {
        REG_NONE => "REG_NONE".into(),
        REG_SZ => "REG_SZ".into(),
        REG_EXPAND_SZ => "REG_EXPAND_SZ".into(),
        REG_BINARY => "REG_BINARY".into(),
        REG_DWORD => "REG_DWORD".into(),
        REG_DWORD_BIG_ENDIAN => "REG_DWORD_BIG_ENDIAN".into(),
        REG_LINK => "REG_LINK".into(),
        REG_MULTI_SZ => "REG_MULTI_SZ".into(),
        8 => "REG_RESOURCE_LIST".into(),
        9 => "REG_FULL_RESOURCE_DESCRIPTOR".into(),
        10 => "REG_RESOURCE_REQUIREMENTS_LIST".into(),
        REG_QWORD => "REG_QWORD".into(),
        other => format!("0x{other:08x}"),
    }
}

pub fn parse_type(s: &str) -> Option<u32> {
    let known = (0..=11).find(|t| type_name(*t).eq_ignore_ascii_case(s));
    known.or_else(|| {
        s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
    })
}

fn utf16(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect()
}

/// A string value's text, up to its first NUL.
pub fn text_of(data: &[u8]) -> String {
    let w = utf16(data);
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// A multi-string value's lines.
pub fn lines_of(data: &[u8]) -> Vec<String> {
    let w = utf16(data);
    let mut out: Vec<String> = w.split(|&c| c == 0).map(String::from_utf16_lossy).collect();
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

pub fn encode_text(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

pub fn encode_lines(lines: &[String]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for l in lines {
        out.extend(encode_text(l));
    }
    out.extend([0, 0]);
    if lines.is_empty() {
        // An empty multi-string is one NUL character pair, as Windows writes it.
        out.extend([0, 0]);
    }
    out
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hex digits, ignoring spaces, commas, and line breaks between bytes.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !matches!(b, b' ' | b',' | b'\r' | b'\n' | b'\t'))
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err("hex data needs two digits per byte".into());
    }
    digits
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| "hex data may only hold the digits 0-9 and a-f".to_string())
        })
        .collect()
}

/// Words in the name of a text or binary value that holds a secret in plain text.
const SECRET_WORDS: &[&str] = &["password", "passwd", "pwd", "passphrase", "secret"];

/// Whether a value holds a secret: a text or binary value named like a password or secret
/// (`Winlogon\DefaultPassword`), or the default value of a key named so. Numbers are never secrets.
pub fn is_secret(key_name: &str, value_name: &str, ty: u32) -> bool {
    if !matches!(ty, REG_NONE | REG_SZ | REG_EXPAND_SZ | REG_BINARY | REG_MULTI_SZ) {
        return false;
    }
    let name = if value_name.is_empty() { key_name } else { value_name }.to_lowercase();
    SECRET_WORDS.iter().any(|w| name.contains(w))
}

fn fingerprint_key() -> &'static ring::hmac::Key {
    static KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    KEY.get_or_init(|| {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .unwrap_or_else(|_| ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &fastrand::u64(..).to_le_bytes()))
    })
}

/// What identifies a value's type and data for `expect`. Unmasked values: a SHA-256 that stays the same across agent
/// restarts, so a change can be undone later. Masked values: keyed with a secret the agent picks at start, so their
/// fingerprint tells nothing about the secret and cannot be tested against guesses.
pub fn fingerprint(v: &RawValue, masked: bool) -> String {
    let mut bytes = v.ty.to_le_bytes().to_vec();
    bytes.extend_from_slice(&v.data);
    if masked {
        let tag = ring::hmac::sign(fingerprint_key(), &bytes);
        format!("k1:{}", hex(&tag.as_ref()[..16]))
    } else {
        let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
        format!("s1:{}", hex(&digest.as_ref()[..16]))
    }
}

fn clip_chars(s: &str, max: usize) -> (String, bool) {
    match s.char_indices().nth(max) {
        Some((i, _)) => (s[..i].to_string(), true),
        None => (s.to_string(), false),
    }
}

/// How the panel shows a value: `{ name, type, size, format, data, truncated, masked, fingerprint }`. `format` says
/// what `data` is: `string`, `multi` (lines), `dword` (a number), `qword` (a decimal string, since it may not fit a
/// JSON number), or `hex`. `budget` is what is left of the answer's size; past it, data is left out.
pub fn shown(key_name: &str, v: &RawValue, text: usize, bytes: usize, budget: &mut usize) -> Value {
    let masked = is_secret(key_name, &v.name, v.ty);
    let (format, mut data, mut truncated) = match v.ty {
        REG_SZ | REG_EXPAND_SZ | REG_LINK => {
            let (t, cut) = clip_chars(&text_of(&v.data), text);
            ("string", json!(t), cut)
        }
        REG_MULTI_SZ => {
            let mut left = text;
            let mut cut = false;
            let mut lines = Vec::new();
            for l in lines_of(&v.data) {
                if left == 0 {
                    cut = true;
                    break;
                }
                let (t, c) = clip_chars(&l, left);
                left = left.saturating_sub(t.chars().count());
                cut |= c;
                lines.push(t);
            }
            ("multi", json!(lines), cut)
        }
        REG_DWORD if v.data.len() == 4 => (
            "dword",
            json!(u32::from_le_bytes(v.data[..4].try_into().unwrap_or_default())),
            false,
        ),
        REG_DWORD_BIG_ENDIAN if v.data.len() == 4 => (
            "dword",
            json!(u32::from_be_bytes(v.data[..4].try_into().unwrap_or_default())),
            false,
        ),
        REG_QWORD if v.data.len() == 8 => (
            "qword",
            json!(u64::from_le_bytes(v.data[..8].try_into().unwrap_or_default()).to_string()),
            false,
        ),
        _ => {
            let cut = v.data.len() > bytes;
            ("hex", json!(hex(&v.data[..v.data.len().min(bytes)])), cut)
        }
    };
    if masked {
        data = Value::Null;
        truncated = false;
    } else {
        let cost = data.to_string().len();
        if cost > *budget {
            data = Value::Null;
            truncated = true;
        } else {
            *budget -= cost;
        }
    }
    let mut out = json!({
        "name": v.name,
        "type": type_name(v.ty),
        "size": v.data.len(),
        "format": format,
        "data": data,
        "fingerprint": fingerprint(v, masked),
    });
    if truncated {
        out["truncated"] = json!(true);
    }
    if masked {
        out["masked"] = json!(true);
    }
    out
}

/// A value as a change result shows it, with `exists`.
fn value_state(key_name: &str, v: Option<&RawValue>) -> Value {
    match v {
        None => json!({ "exists": false }),
        Some(v) => {
            let mut budget = usize::MAX;
            let mut s = shown(key_name, v, SHOW_TEXT, SHOW_BYTES, &mut budget);
            s["exists"] = json!(true);
            s
        }
    }
}

/// The data a `registry.set_value` writes: `data` in the form the type takes, or `hex` for the exact bytes.
pub fn encode(ty: u32, data: &Value, hex_data: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(h) = hex_data {
        return parse_hex(h);
    }
    let number = |max: u64| -> Result<u64, String> {
        let n = match data {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => {
                let s = s.trim();
                match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    Some(h) => u64::from_str_radix(h, 16).ok(),
                    None => s.parse::<u64>().ok(),
                }
            }
            _ => None,
        };
        n.filter(|n| *n <= max)
            .ok_or_else(|| format!("{} takes a number from 0 to {max}, in decimal or as 0x hex", type_name(ty)))
    };
    match ty {
        REG_SZ | REG_EXPAND_SZ => {
            let s = data.as_str().ok_or("this type takes text")?;
            if s.contains('\0') {
                return Err("text cannot hold a NUL character".into());
            }
            Ok(encode_text(s))
        }
        REG_MULTI_SZ => {
            let lines: Vec<String> = data
                .as_array()
                .ok_or("REG_MULTI_SZ takes a list of lines")?
                .iter()
                .map(|l| l.as_str().map(str::to_string).ok_or("each line must be text"))
                .collect::<Result<_, _>>()?;
            if lines.iter().any(|l| l.is_empty() || l.contains('\0')) {
                return Err("a multi-string value cannot hold empty lines or NUL characters".into());
            }
            Ok(encode_lines(&lines))
        }
        REG_DWORD => Ok((number(u32::MAX as u64)? as u32).to_le_bytes().to_vec()),
        REG_DWORD_BIG_ENDIAN => Ok((number(u32::MAX as u64)? as u32).to_be_bytes().to_vec()),
        REG_QWORD => Ok(number(u64::MAX)?.to_le_bytes().to_vec()),
        _ => parse_hex(data.as_str().ok_or("this type takes hex data")?),
    }
}

// ---------------------------------------------------------------- .reg export

/// A `.reg` file (Registry Editor version 5.00) that puts back what a change replaced.
pub struct RegFile {
    out: String,
}

fn reg_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl RegFile {
    pub fn new() -> RegFile {
        RegFile {
            out: "Windows Registry Editor Version 5.00\r\n".to_string(),
        }
    }

    pub fn comment(&mut self, text: &str) {
        for line in text.lines() {
            self.out.push_str(&format!("; {line}\r\n"));
        }
    }

    pub fn key(&mut self, real: &str) {
        self.out.push_str(&format!("\r\n[{}]\r\n", reg_path(real)));
    }

    pub fn remove_key(&mut self, real: &str) {
        self.out.push_str(&format!("\r\n[-{}]\r\n", reg_path(real)));
    }

    fn name(name: &str) -> String {
        if name.is_empty() {
            "@".into()
        } else {
            reg_quote(name)
        }
    }

    pub fn remove_value(&mut self, name: &str) {
        self.out.push_str(&format!("{}=-\r\n", Self::name(name)));
    }

    pub fn value(&mut self, v: &RawValue) {
        let lhs = format!("{}=", Self::name(&v.name));
        if v.ty == REG_SZ {
            let t = text_of(&v.data);
            if encode_text(&t) == v.data && !t.contains(['\r', '\n']) {
                self.out.push_str(&format!("{lhs}{}\r\n", reg_quote(&t)));
                return;
            }
        }
        if v.ty == REG_DWORD && v.data.len() == 4 {
            let n = u32::from_le_bytes(v.data[..4].try_into().unwrap_or_default());
            self.out.push_str(&format!("{lhs}dword:{n:08x}\r\n"));
            return;
        }
        let prefix = if v.ty == REG_BINARY {
            "hex:".to_string()
        } else {
            format!("hex({:x}):", v.ty)
        };
        // Wrapped as Registry Editor wraps it: lines of about 80 characters, continued with a backslash.
        let mut line = format!("{lhs}{prefix}");
        let bytes: Vec<String> = v.data.iter().map(|b| format!("{b:02x}")).collect();
        for (i, b) in bytes.iter().enumerate() {
            line.push_str(b);
            if i + 1 < bytes.len() {
                line.push(',');
                if line.len() >= 76 {
                    self.out.push_str(&line);
                    self.out.push_str("\\\r\n");
                    line = "  ".to_string();
                }
            }
        }
        self.out.push_str(&line);
        self.out.push_str("\r\n");
    }

    pub fn finish(self) -> String {
        self.out
    }
}

impl Default for RegFile {
    fn default() -> Self {
        RegFile::new()
    }
}

// ---------------------------------------------------------------- reads

#[derive(Deserialize)]
struct KeyParams {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    limit: Option<usize>,
}

/// The root, path, and view of a request, checked.
fn target(root: &str, path: &str, view: Option<&str>) -> Result<(Root, String, View), Outcome> {
    let root = Root::parse(root).ok_or_else(|| Outcome::failed("root must be HKLM, HKU, HKCR, or HKCC"))?;
    let path = clean_path(path).map_err(Outcome::failed)?;
    let view = View::parse(view).map_err(Outcome::failed)?;
    if blocked_by_name(root, &path) {
        return Err(Outcome::refused(SECRET_REFUSAL));
    }
    Ok((root, path, view))
}

/// Opens a key and checks where it really is. `Ok(Err(outcome))` is an answer about the key (missing, denied).
fn open_checked<H: Hive>(
    h: &H,
    root: Root,
    view: View,
    path: &str,
    access: Access,
) -> Result<(H::Key, String), Outcome> {
    let key = match h.open(root, view, path, access) {
        Ok(k) => k,
        Err(RegError::NotFound) => return Err(Outcome::failed("the key does not exist")),
        Err(RegError::Denied) => return Err(Outcome::failed("access denied: the agent cannot open this key")),
        Err(e) => return Err(Outcome::failed(format!("could not open the key: {e}"))),
    };
    let real = h
        .real_path(&key)
        .map_err(|e| Outcome::failed(format!("could not tell where the key is: {e}")))?;
    if blocked_real(&real) {
        return Err(Outcome::refused(SECRET_REFUSAL));
    }
    Ok((key, real))
}

fn key_state(info: &KeyInfo) -> Value {
    let modified = (info.stamp != 0)
        .then(|| crate::ghost::winutil::filetime_to_rfc3339(info.stamp))
        .flatten();
    json!({
        "subkeys": info.subkeys,
        "values": info.values,
        "stamp": info.stamp.to_string(),
        "modified": modified,
    })
}

/// `registry.list`: a key's subkeys (a page) and values.
fn list<H: Hive>(h: &H, raw: &Value) -> Outcome {
    let p: KeyParams = match params(raw) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let key = match h.open(root, view, &path, Access::Read) {
        Ok(k) => k,
        // A key that is gone or that the agent may not open is an answer, not a failure: the panel says so.
        Err(RegError::NotFound) => return Outcome::ok(json!({ "root": root.short(), "path": path, "exists": false })),
        Err(RegError::Denied) => return Outcome::ok(json!({ "root": root.short(), "path": path, "denied": true })),
        Err(e) => return Outcome::failed(format!("could not open the key: {e}")),
    };
    let real = match h.real_path(&key) {
        Ok(r) => r,
        Err(e) => return Outcome::failed(format!("could not tell where the key is: {e}")),
    };
    if blocked_real(&real) {
        return Outcome::refused(SECRET_REFUSAL);
    }
    let info = h.info(&key).unwrap_or_default();
    let names = match h.subkey_names(&key) {
        Ok(n) => n,
        Err(RegError::Denied) => return Outcome::ok(json!({ "root": root.short(), "path": path, "denied": true })),
        Err(e) => return Outcome::failed(format!("could not list the subkeys: {e}")),
    };
    let total = names.len();
    let limit = p.limit.unwrap_or(PAGE).clamp(1, MAX_PAGE);
    let (users, signed_in) = if root == Root::Hku && path.is_empty() {
        (true, h.signed_in_sids())
    } else {
        (false, Vec::new())
    };
    let subkeys: Vec<Value> = names
        .iter()
        .skip(p.offset)
        .take(limit)
        .map(|name| {
            let mut s = Map::new();
            s.insert("name".into(), json!(name));
            if root == Root::Hklm && path.is_empty() && blocked_by_name(root, name) {
                s.insert("blocked".into(), json!(true));
                return Value::Object(s);
            }
            match h.open_child(&key, name, Access::Read) {
                Ok(child) => {
                    if h.is_link(&child) {
                        s.insert("link".into(), json!(true));
                    }
                    if let Ok(i) = h.info(&child) {
                        s.insert("subkeys".into(), json!(i.subkeys));
                    }
                }
                Err(RegError::Denied) => {
                    s.insert("denied".into(), json!(true));
                }
                Err(_) => {}
            }
            if users && name.starts_with("S-1-") {
                let (sid, classes) = match name.strip_suffix("_Classes") {
                    Some(sid) => (sid, true),
                    None => (name.as_str(), false),
                };
                if let Some(account) = h.account_name(sid) {
                    s.insert("user".into(), json!(account));
                }
                if classes {
                    s.insert("classes".into(), json!(true));
                }
                if signed_in.iter().any(|x| x.eq_ignore_ascii_case(sid)) {
                    s.insert("signed_in".into(), json!(true));
                }
            }
            Value::Object(s)
        })
        .collect();
    let mut values = h.values(&key).unwrap_or_default();
    values.sort_by_key(|v| v.name.to_lowercase());
    let more_values = values.len() > MAX_VALUES;
    let key_name = leaf(&path);
    let mut budget = LIST_BUDGET;
    let shown_values: Vec<Value> = values
        .iter()
        .take(MAX_VALUES)
        .map(|v| shown(key_name, v, SHOW_TEXT, SHOW_BYTES, &mut budget))
        .collect();
    Outcome::ok(json!({
        "root": root.short(),
        "path": path,
        "view": if view == View::Wow32 { "32" } else { "64" },
        "real": reg_path(&real),
        "key": key_state(&info),
        "subkeys": subkeys,
        "subkeys_total": total,
        "more": p.offset + limit < total,
        "values": shown_values,
        "values_more": more_values,
    }))
}

#[derive(Deserialize)]
struct ValueParams {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    name: String,
}

/// `registry.value`: one value with more of its data, for editing.
fn read_value<H: Hive>(h: &H, raw: &Value) -> Outcome {
    let p: ValueParams = match params(raw) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let (key, _) = match open_checked(h, root, view, &path, Access::Read) {
        Ok(k) => k,
        Err(o) => return o,
    };
    match h.value(&key, &p.name) {
        Ok(None) => Outcome::ok(json!({ "exists": false })),
        Ok(Some(v)) => {
            let mut budget = usize::MAX;
            let mut s = shown(leaf(&path), &v, FULL_TEXT, FULL_BYTES, &mut budget);
            s["exists"] = json!(true);
            Outcome::ok(s)
        }
        Err(e) => Outcome::failed(format!("could not read the value: {e}")),
    }
}

// ---------------------------------------------------------------- search

#[derive(Deserialize)]
struct SearchParams {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    view: Option<String>,
    query: String,
    #[serde(default = "yes")]
    keys: bool,
    #[serde(default = "yes")]
    values: bool,
    #[serde(default = "yes")]
    data: bool,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    max_seconds: Option<u64>,
    search_id: String,
}

fn yes() -> bool {
    true
}

type Searches = Mutex<Vec<(i64, String, Arc<AtomicBool>)>>;

fn searches() -> &'static Searches {
    static S: OnceLock<Searches> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Vec::new()))
}

/// A running search, listed so it can be canceled; removed when dropped.
struct Running {
    workspace: i64,
    id: String,
    flag: Arc<AtomicBool>,
}

impl Running {
    fn begin(workspace: i64, id: &str) -> Result<Running, String> {
        let mut list = searches().lock().unwrap_or_else(|e| e.into_inner());
        if list.iter().any(|(w, i, _)| *w == workspace && i == id) {
            return Err("a search with this id is already running".into());
        }
        if list.len() >= MAX_SEARCHES {
            return Err("the device is already running two registry searches; wait for one to finish".into());
        }
        let flag = Arc::new(AtomicBool::new(false));
        list.push((workspace, id.to_string(), flag.clone()));
        Ok(Running {
            workspace,
            id: id.to_string(),
            flag,
        })
    }

    fn canceled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut list = searches().lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|(w, i, _)| !(*w == self.workspace && *i == self.id));
    }
}

#[derive(Deserialize)]
struct CancelParams {
    search_id: String,
}

/// `registry.search_cancel`: stops a running search, which then answers with what it found so far.
fn cancel_search(workspace: i64, raw: &Value) -> Outcome {
    let p: CancelParams = match params(raw) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let list = searches().lock().unwrap_or_else(|e| e.into_inner());
    let found = list
        .iter()
        .find(|(w, i, _)| *w == workspace && *i == p.search_id)
        .map(|(_, _, f)| f.store(true, Ordering::Relaxed))
        .is_some();
    Outcome::ok(json!({ "canceled": found }))
}

/// Text a number value is found by: decimal and hex.
fn number_texts(v: &RawValue) -> Option<String> {
    match v.ty {
        REG_DWORD if v.data.len() == 4 => {
            let n = u32::from_le_bytes(v.data[..4].try_into().ok()?);
            Some(format!("{n} 0x{n:08x}"))
        }
        REG_QWORD if v.data.len() == 8 => {
            let n = u64::from_le_bytes(v.data[..8].try_into().ok()?);
            Some(format!("{n} 0x{n:016x}"))
        }
        _ => None,
    }
}

/// The text of a value that data searches look in; none for binary data and masked values.
fn searchable_text(key_name: &str, v: &RawValue) -> Option<String> {
    if is_secret(key_name, &v.name, v.ty) {
        return None;
    }
    match v.ty {
        REG_SZ | REG_EXPAND_SZ => Some(text_of(&v.data)),
        REG_MULTI_SZ => Some(lines_of(&v.data).join("\n")),
        _ => number_texts(v),
    }
}

struct Frame<K> {
    key: K,
    path: String,
    children: std::vec::IntoIter<String>,
}

/// `registry.search`: key names, value names, and data under a key, within a time and result limit. A canceled
/// or stopped search answers with what it found.
fn search<H: Hive>(h: &H, workspace: i64, raw: &Value) -> Outcome {
    let p: SearchParams = match params(raw) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let query = p.query.trim().to_lowercase();
    if query.is_empty() || query.chars().count() > MAX_QUERY {
        return Outcome::failed("the search text must be 1 to 256 characters");
    }
    if !(p.keys || p.values || p.data) {
        return Outcome::failed("search key names, value names, or data");
    }
    if !super::journal::valid_id(&p.search_id) {
        return Outcome::failed("invalid search id");
    }
    let running = match Running::begin(workspace, &p.search_id) {
        Ok(r) => r,
        Err(e) => return Outcome::refused(e),
    };
    let max_results = p.max_results.unwrap_or(SEARCH_RESULTS).clamp(1, MAX_SEARCH_RESULTS);
    let limit = Duration::from_secs(p.max_seconds.unwrap_or(SEARCH_SECONDS).clamp(1, MAX_SEARCH_SECONDS));
    let started = Instant::now();
    let (start, _) = match open_checked(h, root, view, &path, Access::Read) {
        Ok(k) => k,
        Err(o) => return o,
    };

    let mut matches: Vec<Value> = Vec::new();
    let mut scanned = 0usize;
    let mut denied = 0usize;
    let mut stopped: Option<&str> = None;
    let hit = |s: &str| s.to_lowercase().contains(&query);
    let look_in_values = |key: &H::Key, key_path: &str, matches: &mut Vec<Value>| {
        if !(p.values || p.data) {
            return;
        }
        let key_name = leaf(key_path);
        for v in h.values(key).unwrap_or_default() {
            let by_name = p.values && hit(&v.name);
            let text = if p.data && !by_name { searchable_text(key_name, &v) } else { None };
            let by_data = text.as_deref().is_some_and(hit);
            if by_name || by_data {
                let mut m = json!({ "path": key_path, "kind": if by_name { "value" } else { "data" },
                    "value": v.name, "type": type_name(v.ty) });
                if let Some(t) = text {
                    m["data"] = json!(clip_chars(&t, SNIPPET).0);
                }
                matches.push(m);
            }
        }
    };

    scanned += 1;
    look_in_values(&start, &path, &mut matches);
    let mut frames = vec![Frame {
        children: h.subkey_names(&start).unwrap_or_default().into_iter(),
        key: start,
        path: path.clone(),
    }];
    while let Some(top) = frames.last_mut() {
        if matches.len() >= max_results {
            stopped = Some("limit");
            break;
        }
        if running.canceled() {
            stopped = Some("canceled");
            break;
        }
        if started.elapsed() >= limit {
            stopped = Some("time");
            break;
        }
        let Some(name) = top.children.next() else {
            frames.pop();
            continue;
        };
        let child_path = join(&top.path, &name);
        if root == Root::Hklm && top.path.is_empty() && blocked_by_name(root, &name) {
            continue;
        }
        if p.keys && hit(&name) {
            matches.push(json!({ "path": child_path, "kind": "key" }));
        }
        // Links are not followed: what they point to is searched where it really is.
        match h.open_child(&top.key, &name, Access::Read) {
            Ok(child) => {
                scanned += 1;
                look_in_values(&child, &child_path, &mut matches);
                let children = h.subkey_names(&child).unwrap_or_default();
                frames.push(Frame {
                    key: child,
                    path: child_path,
                    children: children.into_iter(),
                });
            }
            Err(RegError::Denied) => denied += 1,
            Err(_) => {}
        }
    }
    matches.truncate(max_results);
    drop(running);
    Outcome::ok(json!({
        "matches": matches,
        "keys_scanned": scanned,
        "denied": denied,
        "stopped": stopped,
        "seconds": started.elapsed().as_secs_f64(),
    }))
}

// ---------------------------------------------------------------- changes

#[derive(Deserialize)]
struct ChangeParams {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    new_name: Option<String>,
    #[serde(default, rename = "type")]
    ty: Option<String>,
    #[serde(default)]
    data: Value,
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    keys: Vec<ExportedKey>,
}

/// One key of a restored tree: its path below the restored key (empty for that key) and its values.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct ExportedKey {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub values: Vec<ExportedValue>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct ExportedValue {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub hex: String,
}

/// What `expect` says about a value: required on every value change.
struct ValueExpect {
    exists: bool,
    ty: Option<String>,
    fingerprint: Option<String>,
}

fn value_expect(expect: &Value) -> Result<ValueExpect, Outcome> {
    let exists = expected(expect, "exists").and_then(Value::as_bool).ok_or_else(|| {
        Outcome::refused("a registry change must say what it expects to replace (expect.exists)")
    })?;
    let fingerprint = expected(expect, "fingerprint").and_then(Value::as_str).map(str::to_string);
    if exists && fingerprint.is_none() {
        return Err(Outcome::refused(
            "a change to an existing value must carry the fingerprint of the value it replaces",
        ));
    }
    Ok(ValueExpect {
        exists,
        ty: expected(expect, "type").and_then(Value::as_str).map(str::to_string),
        fingerprint,
    })
}

fn value_matches(key_name: &str, current: Option<&RawValue>, e: &ValueExpect) -> bool {
    match current {
        None => !e.exists,
        Some(v) => {
            e.exists
                && e.ty.as_deref().is_none_or(|t| parse_type(t) == Some(v.ty))
                && e.fingerprint.as_deref() == Some(&fingerprint(v, is_secret(key_name, &v.name, v.ty)))
        }
    }
}

fn require_absent(expect: &Value) -> Result<(), Outcome> {
    match expected(expect, "exists").and_then(Value::as_bool) {
        Some(false) => Ok(()),
        _ => Err(Outcome::refused(
            "creating a key must say that it expects none to exist (expect.exists: false)",
        )),
    }
}

fn denied_or(e: RegError, what: &str) -> Outcome {
    match e {
        RegError::Denied => Outcome::failed(format!("Windows refused to {what}: access denied")),
        other => Outcome::failed(format!("could not {what}: {other}")),
    }
}

/// The refusals every change shares, on the key it changes.
fn check_change_target(real: &str) -> Result<(), Outcome> {
    if touches_agent_service(real, false) {
        return Err(Outcome::refused(
            "the agent's own service registration cannot be changed from Ghost Shell",
        ));
    }
    Ok(())
}

/// The change that undoes this one, named by the key's real location so it finds the same key later.
fn undo(operation: &str, real: &str, extra: Value, expect: Value) -> Value {
    let Some((root, path)) = canonical(real) else {
        return Value::Null;
    };
    let mut params = json!({ "root": root.short(), "path": path, "view": "64" });
    if let (Some(p), Value::Object(extra)) = (params.as_object_mut(), extra) {
        p.extend(extra);
    }
    json!({ "operation": operation, "params": params, "expect": expect })
}

fn too_large() -> Outcome {
    Outcome::failed("what this change would replace is too large to export for undo, so nothing was changed")
}

/// Opens the key a value change works on, with its real location checked.
fn open_for_change<H: Hive>(h: &H, p: &ChangeParams, access: Access) -> Result<(H::Key, String, String), Outcome> {
    let (root, path, view) = target(&p.root, &p.path, p.view.as_deref())?;
    check_value_name(&p.name).map_err(Outcome::failed)?;
    let (key, real) = match open_checked(h, root, view, &path, access) {
        Ok(k) => k,
        Err(o) if o.error.as_deref() == Some("the key does not exist") => {
            return Err(Outcome::stale(json!({ "exists": false, "key_exists": false })))
        }
        Err(o) => return Err(o),
    };
    check_change_target(&real)?;
    Ok((key, real, path))
}

fn change_params(call: &GhostCall) -> Result<ChangeParams, Outcome> {
    params(&call.params)
}

/// `registry.set_value`: create or replace a value.
fn set_value<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let Some(ty) = p.ty.as_deref().and_then(parse_type) else {
        return Outcome::failed("type must be a registry value type, such as REG_SZ or REG_DWORD");
    };
    let data = match encode(ty, &p.data, p.hex.as_deref()) {
        Ok(d) => d,
        Err(e) => return Outcome::failed(e),
    };
    if data.len() > MAX_SET_BYTES {
        return Outcome::failed("a value written from Ghost Shell is at most 1 MiB");
    }
    let e = match value_expect(&call.expect) {
        Ok(e) => e,
        Err(o) => return o,
    };
    let (key, real, path) = match open_for_change(h, &p, Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let key_name = leaf(&path);
    if is_secret(key_name, &p.name, ty) {
        return Outcome::refused(
            "values named like a password or secret hold secrets in plain text; Ghost Shell does not write them",
        );
    }
    let current = match h.value(&key, &p.name) {
        Ok(c) => c,
        Err(e) => return denied_or(e, "read the value"),
    };
    if let Some(c) = &current {
        if is_secret(key_name, &c.name, c.ty) {
            return Outcome::refused("this value holds a secret; Ghost Shell can delete it but does not overwrite it");
        }
    }
    if !value_matches(key_name, current.as_ref(), &e) {
        return Outcome::stale(value_state(key_name, current.as_ref()));
    }
    if current.as_ref().is_some_and(|c| c.data.len() > MAX_EXPORT_BYTES) {
        return too_large();
    }
    let mut reg = RegFile::new();
    reg.comment(&format!("Puts back what Ghost Shell replaced in {}.", reg_path(&real)));
    reg.key(&real);
    match &current {
        Some(c) => reg.value(c),
        None => reg.remove_value(&p.name),
    }
    if let Err(e) = h.set_value(&key, &p.name, ty, &data) {
        return denied_or(e, "set the value");
    }
    let after = h.value(&key, &p.name).ok().flatten();
    let written = RawValue {
        name: p.name.clone(),
        ty,
        data,
    };
    let undo_change = match &current {
        Some(c) => undo(
            "registry.set_value",
            &real,
            json!({ "name": c.name, "type": type_name(c.ty), "hex": hex(&c.data) }),
            json!({ "exists": true, "type": type_name(ty), "fingerprint": fingerprint(&written, false) }),
        ),
        None => undo(
            "registry.delete_value",
            &real,
            json!({ "name": p.name }),
            json!({ "exists": true, "type": type_name(ty), "fingerprint": fingerprint(&written, false) }),
        ),
    };
    Outcome::ok(json!({
        "key": reg_path(&real),
        "before": value_state(key_name, current.as_ref()),
        "after": value_state(key_name, Some(after.as_ref().unwrap_or(&written))),
        "reg": reg.finish(),
        "undo": undo_change,
    }))
}

/// `registry.delete_value`.
fn delete_value<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let e = match value_expect(&call.expect) {
        Ok(e) => e,
        Err(o) => return o,
    };
    let (key, real, path) = match open_for_change(h, &p, Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let key_name = leaf(&path);
    let current = match h.value(&key, &p.name) {
        Ok(c) => c,
        Err(e) => return denied_or(e, "read the value"),
    };
    if current.is_none() || !value_matches(key_name, current.as_ref(), &e) {
        return Outcome::stale(value_state(key_name, current.as_ref()));
    }
    let Some(c) = current else {
        return Outcome::stale(json!({ "exists": false }));
    };
    let masked = is_secret(key_name, &c.name, c.ty);
    if !masked && c.data.len() > MAX_EXPORT_BYTES {
        return too_large();
    }
    let mut reg = RegFile::new();
    reg.comment(&format!("Puts back the value Ghost Shell deleted in {}.", reg_path(&real)));
    reg.key(&real);
    if masked {
        reg.comment("The value held a secret, so its data was never exported and cannot be put back.");
    } else {
        reg.value(&c);
    }
    if let Err(e) = h.delete_value(&key, &p.name) {
        return denied_or(e, "delete the value");
    }
    let undo_change = if masked {
        Value::Null
    } else {
        undo(
            "registry.set_value",
            &real,
            json!({ "name": c.name, "type": type_name(c.ty), "hex": hex(&c.data) }),
            json!({ "exists": false }),
        )
    };
    Outcome::ok(json!({
        "key": reg_path(&real),
        "before": value_state(key_name, Some(&c)),
        "after": { "exists": false },
        "reg": reg.finish(),
        "undo": undo_change,
    }))
}

/// `registry.rename_value`: a copy under the new name, then the old one deleted.
fn rename_value<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let new_name = p.new_name.clone().unwrap_or_default();
    if p.name.is_empty() || new_name.is_empty() {
        return Outcome::failed("the default value cannot be renamed, and a value cannot be renamed to it");
    }
    if let Err(e) = check_value_name(&new_name) {
        return Outcome::failed(e);
    }
    if new_name == p.name {
        return Outcome::failed("the new name is the same as the old one");
    }
    let e = match value_expect(&call.expect) {
        Ok(e) => e,
        Err(o) => return o,
    };
    let (key, real, path) = match open_for_change(h, &p, Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let key_name = leaf(&path);
    let current = match h.value(&key, &p.name) {
        Ok(c) => c,
        Err(e) => return denied_or(e, "read the value"),
    };
    if current.is_none() || !value_matches(key_name, current.as_ref(), &e) {
        return Outcome::stale(value_state(key_name, current.as_ref()));
    }
    let Some(c) = current else {
        return Outcome::stale(json!({ "exists": false }));
    };
    if is_secret(key_name, &c.name, c.ty) || is_secret(key_name, &new_name, c.ty) {
        return Outcome::refused("values that hold secrets are not renamed from Ghost Shell");
    }
    // Names are compared as Windows compares them: without regard to case.
    if !new_name.eq_ignore_ascii_case(&p.name) {
        match h.value(&key, &new_name) {
            Ok(Some(_)) => return Outcome::failed(format!("a value named {new_name:?} already exists; nothing was changed")),
            Ok(None) => {}
            Err(e) => return denied_or(e, "read the value"),
        }
    }
    if c.data.len() > MAX_EXPORT_BYTES {
        return too_large();
    }
    let mut reg = RegFile::new();
    reg.comment(&format!("Puts back the value Ghost Shell renamed in {}.", reg_path(&real)));
    reg.key(&real);
    reg.remove_value(&new_name);
    reg.value(&c);
    if new_name.eq_ignore_ascii_case(&p.name) {
        // Only the case changes: Windows keeps one value, so it is deleted and written again.
        if let Err(e) = h.delete_value(&key, &p.name) {
            return denied_or(e, "rename the value");
        }
        if let Err(e) = h.set_value(&key, &new_name, c.ty, &c.data) {
            let _ = h.set_value(&key, &c.name, c.ty, &c.data);
            return denied_or(e, "rename the value");
        }
    } else {
        if let Err(e) = h.set_value(&key, &new_name, c.ty, &c.data) {
            return denied_or(e, "write the value under its new name");
        }
        if let Err(e) = h.delete_value(&key, &p.name) {
            // Nothing half done is left: the copy goes again.
            let _ = h.delete_value(&key, &new_name);
            return denied_or(e, "remove the value's old name");
        }
    }
    let renamed = RawValue {
        name: new_name.clone(),
        ..c.clone()
    };
    Outcome::ok(json!({
        "key": reg_path(&real),
        "before": value_state(key_name, Some(&c)),
        "after": value_state(key_name, Some(&renamed)),
        "reg": reg.finish(),
        "undo": undo(
            "registry.rename_value",
            &real,
            json!({ "name": new_name, "new_name": c.name }),
            json!({ "exists": true, "type": type_name(c.ty), "fingerprint": fingerprint(&renamed, false) }),
        ),
    }))
}

/// `registry.create_key`: a new subkey of `path`.
fn create_key<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    if let Err(e) = check_key_name(&p.name) {
        return Outcome::failed(e);
    }
    if p.name.contains('\\') {
        return Outcome::failed("a new key's name cannot hold a backslash");
    }
    if let Err(o) = require_absent(&call.expect) {
        return o;
    }
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    if blocked_by_name(root, &join(&path, &p.name)) {
        return Outcome::refused(SECRET_REFUSAL);
    }
    let (parent, parent_real) = match open_checked(h, root, view, &path, Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let real = join(&parent_real, &p.name);
    if let Err(o) = check_change_target(&real) {
        return o;
    }
    if let Ok(existing) = h.open_child(&parent, &p.name, Access::Read) {
        let info = h.info(&existing).unwrap_or_default();
        let mut actual = key_state(&info);
        actual["exists"] = json!(true);
        return Outcome::stale(actual);
    }
    match h.create_child(&parent, &p.name) {
        Ok(true) => {}
        Ok(false) => return Outcome::stale(json!({ "exists": true })),
        Err(e) => return denied_or(e, "create the key"),
    }
    let mut reg = RegFile::new();
    reg.comment("Removes the key Ghost Shell created.");
    reg.remove_key(&real);
    Outcome::ok(json!({
        "key": reg_path(&real),
        "before": { "exists": false },
        "after": { "exists": true, "subkeys": 0, "values": 0 },
        "reg": reg.finish(),
        "undo": undo("registry.delete_key", &real, json!({}), json!({ "subkeys": 0, "values": 0 })),
    }))
}

/// A key's tree as it is exported before it is deleted.
struct Export {
    keys: Vec<ExportedKey>,
    reg: RegFile,
    bytes: usize,
    masked: usize,
}

/// Walks a key's tree, parent first, without following links. Refuses a tree it cannot read whole, one with a link
/// in it, or one too large to export.
fn export_tree<H: Hive>(h: &H, key: &H::Key, real: &str, out: &mut Export, rel: &str, depth: usize) -> Result<(), Outcome> {
    if out.keys.len() >= MAX_EXPORT_KEYS || depth > 256 {
        return Err(too_large());
    }
    let key_name = leaf(real);
    let mut values = h
        .values(key)
        .map_err(|_| Outcome::failed("part of this key cannot be read, so it cannot be exported for undo; nothing was deleted"))?;
    values.sort_by_key(|v| v.name.to_lowercase());
    out.reg.key(real);
    let mut kept = Vec::new();
    for v in values {
        if is_secret(key_name, &v.name, v.ty) {
            out.masked += 1;
            out.reg.comment(&format!("{} held a secret and was not exported.", reg_quote(&v.name)));
            continue;
        }
        out.bytes += v.data.len();
        if out.bytes > MAX_EXPORT_BYTES {
            return Err(too_large());
        }
        out.reg.value(&v);
        kept.push(ExportedValue {
            name: v.name.clone(),
            ty: type_name(v.ty),
            hex: hex(&v.data),
        });
    }
    out.keys.push(ExportedKey {
        path: rel.to_string(),
        values: kept,
    });
    let names = h
        .subkey_names(key)
        .map_err(|_| Outcome::failed("part of this key cannot be read, so it cannot be exported for undo; nothing was deleted"))?;
    for name in names {
        let child = h.open_child(key, &name, Access::Read).map_err(|_| {
            Outcome::failed(format!(
                "the subkey {name} cannot be read, so the key cannot be exported for undo; nothing was deleted"
            ))
        })?;
        if h.is_link(&child) {
            return Err(Outcome::refused(format!(
                "the subkey {name} is a link to another key; Ghost Shell does not delete trees with links in them"
            )));
        }
        let child_real = join(real, &name);
        if blocked_real(&child_real) || touches_agent_service(&child_real, false) {
            return Err(Outcome::refused("this key holds a key Ghost Shell may not change"));
        }
        export_tree(h, &child, &child_real, out, &join(rel, &name), depth + 1)?;
    }
    Ok(())
}

/// `registry.delete_key`: the key and everything below it, exported first.
fn delete_key<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    if path.is_empty() {
        return Outcome::refused("a root cannot be deleted");
    }
    let (Some(subkeys), Some(values)) = (
        expected(&call.expect, "subkeys").and_then(Value::as_u64),
        expected(&call.expect, "values").and_then(Value::as_u64),
    ) else {
        return Outcome::refused("deleting a key must say how many subkeys and values it expects (expect.subkeys, expect.values)");
    };
    let stamp = expected(&call.expect, "stamp").and_then(Value::as_str).map(str::to_string);
    let (parent, _) = match open_checked(h, root, view, parent_of(&path), Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let name = leaf(&path);
    let key = match h.open_child(&parent, name, Access::Read) {
        Ok(k) => k,
        Err(RegError::NotFound) => return Outcome::stale(json!({ "exists": false })),
        Err(e) => return denied_or(e, "open the key"),
    };
    let real = match h.real_path(&key) {
        Ok(r) => r,
        Err(e) => return Outcome::failed(format!("could not tell where the key is: {e}")),
    };
    if blocked_real(&real) {
        return Outcome::refused(SECRET_REFUSAL);
    }
    if is_hive_top(&real) {
        return Outcome::refused("a hive's top key cannot be deleted");
    }
    if h.is_link(&key) {
        return Outcome::refused("this key is a link to another key; Ghost Shell does not delete links");
    }
    if touches_agent_service(&real, true) {
        return Outcome::refused("this key holds the agent's own service registration, which Ghost Shell does not change");
    }
    let info = match h.info(&key) {
        Ok(i) => i,
        Err(e) => return denied_or(e, "read the key"),
    };
    if u64::from(info.subkeys) != subkeys
        || u64::from(info.values) != values
        || stamp.as_deref().is_some_and(|s| s != info.stamp.to_string())
    {
        let mut actual = key_state(&info);
        actual["exists"] = json!(true);
        return Outcome::stale(actual);
    }
    let mut export = Export {
        keys: Vec::new(),
        reg: RegFile::new(),
        bytes: 0,
        masked: 0,
    };
    export
        .reg
        .comment(&format!("Puts back the key Ghost Shell deleted: {}.", reg_path(&real)));
    if let Err(o) = export_tree(h, &key, &real, &mut export, "", 0) {
        return o;
    }
    drop(key);
    if let Err(e) = h.delete_tree(&parent, name) {
        return denied_or(e, "delete the key");
    }
    let mut result = json!({
        "key": reg_path(&real),
        "before": { "exists": true, "subkeys": info.subkeys, "values": info.values, "keys": export.keys.len() },
        "after": { "exists": false },
        "reg": export.reg.finish(),
        "undo": undo("registry.restore_key", &real, json!({ "keys": export.keys }), json!({ "exists": false })),
    });
    if export.masked > 0 {
        result["masked_not_exported"] = json!(export.masked);
    }
    Outcome::ok(result)
}

/// `registry.restore_key`: puts back a key tree as `registry.delete_key` exported it.
fn restore_key<H: Hive>(h: &H, call: &GhostCall) -> Outcome {
    let p = match change_params(call) {
        Ok(p) => p,
        Err(o) => return o,
    };
    if let Err(o) = require_absent(&call.expect) {
        return o;
    }
    let (root, path, view) = match target(&p.root, &p.path, p.view.as_deref()) {
        Ok(t) => t,
        Err(o) => return o,
    };
    if path.is_empty() {
        return Outcome::refused("a root cannot be restored");
    }
    if p.keys.is_empty() || p.keys.len() > MAX_EXPORT_KEYS || !p.keys[0].path.is_empty() {
        return Outcome::failed("keys must list the key itself first, then at most 2,000 keys below it");
    }
    // Everything is checked before anything is written.
    let mut tree: Vec<(String, Vec<RawValue>)> = Vec::new();
    let mut bytes = 0usize;
    for k in &p.keys {
        let rel = match clean_path(&k.path) {
            Ok(r) => r,
            Err(e) => return Outcome::failed(e),
        };
        let key_name = if rel.is_empty() { leaf(&path) } else { leaf(&rel) };
        let mut values = Vec::new();
        for v in &k.values {
            let Some(ty) = parse_type(&v.ty) else {
                return Outcome::failed(format!("unknown value type {:?}", v.ty));
            };
            if let Err(e) = check_value_name(&v.name) {
                return Outcome::failed(e);
            }
            if is_secret(key_name, &v.name, ty) {
                return Outcome::refused("values that hold secrets are not written from Ghost Shell");
            }
            let data = match parse_hex(&v.hex) {
                Ok(d) => d,
                Err(e) => return Outcome::failed(e),
            };
            bytes += data.len();
            values.push(RawValue {
                name: v.name.clone(),
                ty,
                data,
            });
        }
        tree.push((rel, values));
    }
    if bytes > MAX_SET_BYTES {
        return Outcome::failed("a restored key holds at most 1 MiB of data");
    }
    let (parent, parent_real) = match open_checked(h, root, view, parent_of(&path), Access::Write) {
        Ok(k) => k,
        Err(o) => return o,
    };
    let name = leaf(&path);
    let real = join(&parent_real, name);
    if is_hive_top(&real) {
        return Outcome::refused("a hive's top key cannot be restored");
    }
    if touches_agent_service(&real, true) {
        return Outcome::refused("this key holds the agent's own service registration, which Ghost Shell does not change");
    }
    if let Ok(existing) = h.open_child(&parent, name, Access::Read) {
        let info = h.info(&existing).unwrap_or_default();
        let mut actual = key_state(&info);
        actual["exists"] = json!(true);
        return Outcome::stale(actual);
    }
    match h.create_child(&parent, name) {
        Ok(true) => {}
        Ok(false) => return Outcome::stale(json!({ "exists": true })),
        Err(e) => return denied_or(e, "create the key"),
    }
    let write_all = || -> Result<(), RegError> {
        let top = h.open_child(&parent, name, Access::Write)?;
        for (rel, values) in &tree {
            if !rel.is_empty() {
                h.create_child(&top, rel)?;
            }
            let key = if rel.is_empty() { h.open_child(&parent, name, Access::Write)? } else { h.open_child(&top, rel, Access::Write)? };
            for v in values {
                h.set_value(&key, &v.name, v.ty, &v.data)?;
            }
        }
        Ok(())
    };
    if let Err(e) = write_all() {
        // A tree half put back would be a state nobody saw: what was created goes again.
        let _ = h.delete_tree(&parent, name);
        return denied_or(e, "restore the key");
    }
    let info = h
        .open_child(&parent, name, Access::Read)
        .and_then(|k| h.info(&k))
        .unwrap_or_default();
    let mut reg = RegFile::new();
    reg.comment("Removes the key Ghost Shell put back.");
    reg.remove_key(&real);
    Outcome::ok(json!({
        "key": reg_path(&real),
        "before": { "exists": false },
        "after": { "exists": true, "subkeys": info.subkeys, "values": info.values, "keys": tree.len() },
        "reg": reg.finish(),
        "undo": undo(
            "registry.delete_key",
            &real,
            json!({}),
            json!({ "subkeys": info.subkeys, "values": info.values }),
        ),
    }))
}

#[cfg(test)]
mod tests;
