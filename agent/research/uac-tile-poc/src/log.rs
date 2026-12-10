//! Evidence log: one JSON object per line, appended to a file in the evidence folder. Never logs secrets (the tile has
//! no secret to log: no edit fields, and input serializations are summarized by length only).

use std::io::Write;

use serde_json::{json, Value};
use windows::Win32::System::SystemInformation::GetSystemTime;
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

/// Appends `{"t", "pid", "event", ...detail}` to `<DATA_DIR>\<file>`. Errors are ignored: evidence is best effort and
/// must never break the host's dialog.
pub fn write(file: &str, event: &str, detail: Value) {
    // SAFETY: no arguments.
    let pid = unsafe { GetCurrentProcessId() };
    let mut line = json!({ "t": now(), "pid": pid, "event": event });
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
