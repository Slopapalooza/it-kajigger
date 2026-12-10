//! Evidence log: one JSON object per line, appended to a file in the evidence folder. Never logs secrets: the only
//! secret is the temporary password, which no log call receives.

use std::io::Write;

use serde_json::{json, Value};
use windows::Win32::System::SystemInformation::{GetSystemTime, GetSystemTimePreciseAsFileTime};
use windows::Win32::System::Threading::GetCurrentProcessId;

use crate::proto::DATA_DIR;

/// UTC time as `2026-12-07T23:59:59.123Z`.
pub fn now() -> String {
    // SAFETY: no arguments.
    let t = unsafe { GetSystemTime() };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

/// Milliseconds since 1970 with sub-millisecond precision, comparable across processes on the machine.
pub fn now_ms() -> f64 {
    // SAFETY: no arguments.
    let ft = unsafe { GetSystemTimePreciseAsFileTime() };
    filetime_ms((ft.dwHighDateTime as u64) << 32 | ft.dwLowDateTime as u64)
}

/// A FILETIME value (100 ns since 1601) as milliseconds since 1970.
pub fn filetime_ms(v: u64) -> f64 {
    (v as f64 - 116_444_736_000_000_000.0) / 10_000.0
}

/// Appends `{"t", "ms", "pid", "event", ...detail}` to `<DATA_DIR>\<file>`. Errors are ignored: evidence is best
/// effort and must never break the host's dialog.
pub fn write(file: &str, event: &str, detail: Value) {
    // SAFETY: no arguments.
    let pid = unsafe { GetCurrentProcessId() };
    let mut line = json!({ "t": now(), "ms": now_ms(), "pid": pid, "event": event });
    if let (Some(dst), Value::Object(src)) = (line.as_object_mut(), detail) {
        for (k, v) in src {
            dst.insert(k, v);
        }
    }
    let path = format!(r"{DATA_DIR}\{file}");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

/// The tile's log.
pub fn tile(event: &str, detail: Value) {
    write("tile.log", event, detail);
}

/// `{"ok": value}` or `{"error": text}` for a pipe exchange's outcome.
pub fn outcome(r: &Result<Value, String>) -> Value {
    match r {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": e }),
    }
}
