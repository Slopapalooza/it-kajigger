//! The Security log's failed sign-ins (event 4625) while a native lease runs (contract section 11.5, N4). WS5b.
//!
//! A pull subscription to future 4625 events, opened before the credential leaves the broker so that none is missed,
//! and read without waiting. Each event's fields are rendered by name; [`super::correlate::classify_failure`] decides
//! what it means. The logon session decides the outcome and these events only tell sooner, because audit policy can
//! turn them off: a subscription that cannot be opened leaves the lease to the logon session and the provider's
//! signals (gate review H15). Which fields Windows fills is a lab check (section 12).

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtCreateRenderContext, EvtNext, EvtRender, EvtRenderContextValues, EvtRenderEventValues, EvtSubscribe,
    EvtSubscribeToFutureEvents, EvtVarTypeHexInt32, EvtVarTypeHexInt64, EvtVarTypeInt32, EvtVarTypeSid,
    EvtVarTypeSizeT, EvtVarTypeString, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE, EVT_VARIANT,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use super::correlate::FailedSignIn;
use crate::sys::{wide, Handle};

/// Failed sign-ins only; the account is matched after rendering, because a 4625 may name it by name or by SID.
const QUERY: &str = "*[System[(EventID=4625)]]";

/// The fields read from each event, in the order [`from_values`] expects them.
const FIELDS: [&str; 8] = [
    "Event/EventData/Data[@Name='TargetUserSid']",
    "Event/EventData/Data[@Name='TargetUserName']",
    "Event/EventData/Data[@Name='TargetDomainName']",
    "Event/EventData/Data[@Name='LogonType']",
    "Event/EventData/Data[@Name='Status']",
    "Event/EventData/Data[@Name='SubStatus']",
    "Event/EventData/Data[@Name='ProcessId']",
    "Event/EventData/Data[@Name='ProcessName']",
];

/// The most events read per call to `EvtNext`, and the most calls per look: the rest wait for the next look.
const BATCH: usize = 16;
const BATCHES_PER_LOOK: usize = 8;

/// The longest text read from a field.
const TEXT_MAX: usize = 1024;

struct Evt(EVT_HANDLE);

impl Drop for Evt {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from an Evt* call and is closed once.
            unsafe { EvtClose(self.0) };
        }
    }
}

/// An open subscription to the Security log's 4625 events.
pub struct FailedSignIns {
    subscription: Evt,
    context: Evt,
    /// Required by a pull subscription; the reader looks on its own schedule instead of waiting on it.
    _signal: Handle,
}

impl FailedSignIns {
    /// Subscribes to 4625 events logged from now on. Needs the right to read the Security log (the broker runs as
    /// SYSTEM).
    pub fn open() -> io::Result<FailedSignIns> {
        // SAFETY: an unnamed manual-reset event, owned by `Handle`.
        let signal = Handle::checked(unsafe { CreateEventW(null(), 1, 1, null()) })?;
        let channel = wide("Security");
        let query = wide(QUERY);
        // SAFETY: NUL-terminated strings that outlive the call; a pull subscription (no callback) with its event.
        let subscription = Evt(unsafe {
            EvtSubscribe(
                0,
                signal.raw(),
                channel.as_ptr(),
                query.as_ptr(),
                0,
                null(),
                None,
                EvtSubscribeToFutureEvents,
            )
        });
        if subscription.0 == 0 {
            return Err(io::Error::last_os_error());
        }
        let paths: Vec<Vec<u16>> = FIELDS.iter().map(wide).collect();
        let pointers: Vec<*const u16> = paths.iter().map(|p| p.as_ptr()).collect();
        // SAFETY: `pointers` holds `FIELDS.len()` NUL-terminated strings that outlive the call.
        let context =
            Evt(unsafe { EvtCreateRenderContext(pointers.len() as u32, pointers.as_ptr(), EvtRenderContextValues) });
        if context.0 == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(FailedSignIns {
            subscription,
            context,
            _signal: signal,
        })
    }

    /// The 4625 events logged since the last look, without waiting. An event that cannot be rendered is skipped.
    pub fn drain(&mut self) -> Vec<FailedSignIn> {
        let mut out = Vec::new();
        for _ in 0..BATCHES_PER_LOOK {
            let mut events = [0isize; BATCH];
            let mut returned = 0u32;
            // SAFETY: `events` has room for `BATCH` handles; a zero timeout returns at once.
            let ok = unsafe {
                EvtNext(
                    self.subscription.0,
                    BATCH as u32,
                    events.as_mut_ptr(),
                    0,
                    0,
                    &mut returned,
                )
            };
            if ok == 0 {
                // ERROR_NO_MORE_ITEMS when nothing is new; any other error is tried again at the next look.
                break;
            }
            let returned = (returned as usize).min(BATCH);
            for &event in &events[..returned] {
                let event = Evt(event);
                if let Some(f) = self.render(event.0) {
                    out.push(f);
                }
            }
            if returned < BATCH {
                break;
            }
        }
        out
    }

    fn render(&self, event: EVT_HANDLE) -> Option<FailedSignIn> {
        let mut used = 0u32;
        let mut count = 0u32;
        // SAFETY: a size query with no buffer.
        let sized = unsafe {
            EvtRender(
                self.context.0,
                event,
                EvtRenderEventValues,
                0,
                null_mut(),
                &mut used,
                &mut count,
            )
        };
        // SAFETY: reads the calling thread's last error.
        if sized == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        // `u64` cells keep the variants aligned.
        let mut buffer = vec![0u64; (used as usize).div_ceil(8).max(1)];
        // SAFETY: the buffer is as long as the size query asked for.
        let ok = unsafe {
            EvtRender(
                self.context.0,
                event,
                EvtRenderEventValues,
                (buffer.len() * 8) as u32,
                buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        };
        if ok == 0 {
            return None;
        }
        let count = (count as usize).min(FIELDS.len());
        // SAFETY: EvtRender wrote `count` variants at the start of the buffer, and what they point to lies within it.
        let variants = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<EVT_VARIANT>(), count) };
        let values: Vec<Value> = variants.iter().map(value_of).collect();
        Some(from_values(&values))
    }
}

/// A rendered field.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Missing,
    Text(String),
    Number(u64),
    Sid(String),
}

fn value_of(v: &EVT_VARIANT) -> Value {
    // SAFETY: the union member read is the one `Type` names; strings and SIDs point into the render buffer.
    unsafe {
        match v.Type as i32 {
            t if t == EvtVarTypeString => Value::Text(text_at(v.Anonymous.StringVal)),
            t if t == EvtVarTypeSid => crate::sys::token::sid_to_string(v.Anonymous.SidVal)
                .map(Value::Sid)
                .unwrap_or(Value::Missing),
            t if t == EvtVarTypeUInt32 || t == EvtVarTypeHexInt32 => Value::Number(u64::from(v.Anonymous.UInt32Val)),
            t if t == EvtVarTypeInt32 => Value::Number(u64::from(v.Anonymous.Int32Val as u32)),
            t if t == EvtVarTypeUInt64 || t == EvtVarTypeHexInt64 => Value::Number(v.Anonymous.UInt64Val),
            t if t == EvtVarTypeSizeT => Value::Number(v.Anonymous.SizeTVal as u64),
            _ => Value::Missing,
        }
    }
}

/// A NUL-terminated UTF-16 string, read up to [`TEXT_MAX`] characters.
///
/// # Safety
/// `p` is null or points to a NUL-terminated string.
unsafe fn text_at(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the string is NUL-terminated; the reading stops at the NUL or at the cap.
    while len < TEXT_MAX && unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` characters were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// A number written as text: `0x`-prefixed hexadecimal or decimal.
fn number_in(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// The 4625's fields, in the order of [`FIELDS`] (pure). Windows writes `-` for an empty field.
fn from_values(v: &[Value]) -> FailedSignIn {
    let text = |i: usize| match v.get(i) {
        Some(Value::Text(s)) | Some(Value::Sid(s)) if s != "-" => s.clone(),
        _ => String::new(),
    };
    let number = |i: usize| match v.get(i) {
        Some(Value::Number(n)) => Some(*n),
        Some(Value::Text(s)) => number_in(s),
        _ => None,
    };
    let small = |i: usize| number(i).and_then(|n| u32::try_from(n).ok());
    FailedSignIn {
        target_sid: match v.first() {
            Some(Value::Sid(s)) => Some(s.clone()),
            Some(Value::Text(s)) if s.starts_with("S-") => Some(s.clone()),
            _ => None,
        },
        target_name: text(1),
        target_domain: text(2),
        logon_type: small(3).unwrap_or(0),
        status: small(4).unwrap_or(0),
        sub_status: small(5).unwrap_or(0),
        caller_pid: small(6).filter(|p| *p != 0),
        caller_image: Some(text(7)).filter(|s| !s.is_empty()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fields of prototype P4's 4625 (type 11, `0xC000010B`, caller `consent.exe`), as `EvtRender` gives them.
    #[test]
    fn a_rendered_4625_reads_as_its_fields() {
        let f = from_values(&[
            Value::Sid("S-1-0-0".into()),
            Value::Text("itkj-jit-4f2a".into()),
            Value::Text("PC01".into()),
            Value::Number(11),
            Value::Number(0xC000_010B),
            Value::Number(0),
            Value::Number(4242),
            Value::Text(r"C:\Windows\System32\consent.exe".into()),
        ]);
        assert_eq!(
            f,
            FailedSignIn {
                target_sid: Some("S-1-0-0".into()),
                target_name: "itkj-jit-4f2a".into(),
                target_domain: "PC01".into(),
                logon_type: 11,
                status: 0xC000_010B,
                sub_status: 0,
                caller_pid: Some(4242),
                caller_image: Some(r"C:\Windows\System32\consent.exe".into()),
            }
        );
    }

    /// A network sign-in has no caller process (`0x0`, `-`); numbers written as text are read; missing fields stay
    /// empty and never name a caller.
    #[test]
    fn missing_and_textual_fields_name_no_caller() {
        let f = from_values(&[
            Value::Text("S-1-5-21-1-2-3-1050".into()),
            Value::Text("itkj-jit-4f2a".into()),
            Value::Text("-".into()),
            Value::Text("3".into()),
            Value::Text("0xc000006d".into()),
            Value::Text("0xC000006A".into()),
            Value::Text("0x0".into()),
            Value::Text("-".into()),
        ]);
        assert_eq!(f.target_sid.as_deref(), Some("S-1-5-21-1-2-3-1050"));
        assert_eq!(f.target_domain, "");
        assert_eq!((f.logon_type, f.status, f.sub_status), (3, 0xC000_006D, 0xC000_006A));
        assert_eq!((f.caller_pid, f.caller_image), (None, None));

        let empty = from_values(&vec![Value::Missing; 8]);
        assert_eq!(empty, FailedSignIn::default());
        assert_eq!(from_values(&[]), FailedSignIn::default());
        assert_eq!(
            from_values(&[Value::Missing, Value::Missing, Value::Missing, Value::Number(1 << 40)]).logon_type,
            0,
            "a number too large for its field is not read"
        );
    }

    /// Lab check (section 12): reading the Security log needs SYSTEM or an administrator.
    #[test]
    #[ignore]
    fn the_security_log_can_be_subscribed_to() {
        let mut s = FailedSignIns::open().expect("subscribe to the Security log");
        let _ = s.drain();
    }
}
