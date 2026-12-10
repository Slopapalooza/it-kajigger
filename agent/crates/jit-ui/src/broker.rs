//! Talking to the broker over the UI pipe (`docs/jit-admin.md` section 3.1).
//!
//! Every call opens its own connection, sends one request, and reads one answer, on a worker thread with a deadline.
//! A broker that does not answer in time is reported as "no answer", which the windows never treat as a yes; the
//! stuck connection is left to its thread, and while too many are stuck new calls are refused instead of piling up.
//! The pipe client refuses a server outside session 0, so a program squatting the pipe name gets no requests.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use kajigger_jit_common::consts::{MAX_FRAME_UI, PIPE_UI};
use kajigger_jit_common::pipe::PipeClient;
use kajigger_jit_common::ui::{ErrorBody, ReasonCode, UiEvent, UiOp, UiRequest, UiResponse, MAX_WAIT_MS};

#[derive(Debug, Clone)]
pub enum CallError {
    /// No broker to talk to (pipe missing, or not served by a service).
    Unavailable,
    /// Connected, but no answer arrived in time. Never means yes.
    NoAnswer,
    /// The broker said no; its message is safe to show.
    Refused(ErrorBody),
    /// The answer could not be understood.
    Protocol,
}

/// A checked, successful answer.
#[derive(Debug, Clone)]
pub struct Answer {
    /// Boxed: a response is large and travels through channels and enums.
    pub resp: Box<UiResponse>,
    /// Catalog item categories by `item_id` (see [`categories`]).
    pub categories: Categories,
    /// `hello` only: the broker replaces this out-of-date UI (contract 3.1).
    pub replace: bool,
    /// The order the call was sent in, across all calls of this process: an answer from an earlier call is older
    /// than one from a later call (W6L-N2: two request lists answered out of order).
    pub sent: u64,
}

/// `category` of catalog and palette items, by `item_id`. Read from the answer's JSON because
/// `CatalogItemView` has no `category` field yet (contract section 6); a missing one means "Other".
pub type Categories = HashMap<String, String>;

/// Collects `category` from every object in `v` that has an `item_id` (catalog items, the Technician Mode palette,
/// and both inside events). Bounded in depth and count; values are only ever matched against the known categories.
pub fn categories(v: &serde_json::Value) -> Categories {
    fn walk(v: &serde_json::Value, depth: u32, out: &mut Categories) {
        if depth > 6 || out.len() >= 500 {
            return;
        }
        match v {
            serde_json::Value::Object(map) => {
                if let (Some(id), Some(category)) = (
                    map.get("item_id").and_then(|x| x.as_str()),
                    map.get("category").and_then(|x| x.as_str()),
                ) {
                    if id.len() <= 128 && category.len() <= 32 {
                        out.insert(id.to_string(), category.to_string());
                    }
                }
                for child in map.values() {
                    walk(child, depth + 1, out);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    walk(child, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Categories::new();
    walk(v, 0, &mut out);
    out
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// Calls that may be outstanding at once (the event poll holds one).
const MAX_IN_FLIGHT: usize = 8;

/// How long to wait for each operation's answer. Requests for a program wait longest: the broker hashes, stages,
/// and scans the file before it answers.
pub fn timeout_for(op: &UiOp) -> Duration {
    Duration::from_secs(match op {
        UiOp::Hello { .. } => 5,
        UiOp::RequestApp { .. } => 180,
        UiOp::RunNow { .. } | UiOp::RunTask { .. } | UiOp::TechmodeLaunch { .. } => 90,
        UiOp::WaitEvents { timeout_ms, .. } => u64::from((*timeout_ms).min(MAX_WAIT_MS)) / 1000 + 10,
        _ => 20,
    })
}

/// One request and its answer, blocking the calling thread (never the window thread) for at most the operation's
/// timeout.
pub fn call(op: UiOp) -> Result<Answer, CallError> {
    let timeout = timeout_for(&op);
    if IN_FLIGHT.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        return Err(CallError::NoAnswer);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("jit-pipe".into()).spawn(move || {
        let result = exchange(id, op);
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(result);
    });
    if spawned.is_err() {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        return Err(CallError::Unavailable);
    }
    rx.recv_timeout(timeout).unwrap_or(Err(CallError::NoAnswer))
}

fn exchange(id: u64, op: UiOp) -> Result<Answer, CallError> {
    // A preview build never opens the pipe: it answers from sample data (see `crate::preview`).
    #[cfg(feature = "preview")]
    return parse_answer(id, crate::preview::answer(id, &op));
    #[cfg_attr(feature = "preview", allow(unreachable_code))]
    let mut client = PipeClient::connect(PIPE_UI, MAX_FRAME_UI, 2000).map_err(|_| CallError::Unavailable)?;
    client.send(&UiRequest { id, op }).map_err(|_| CallError::Unavailable)?;
    let value: serde_json::Value = client.recv().map_err(|_| CallError::Protocol)?;
    parse_answer(id, value)
}

/// Checks an answer belongs to the request and splits a refusal from a result.
pub fn parse_answer(id: u64, value: serde_json::Value) -> Result<Answer, CallError> {
    let categories = categories(&value);
    let resp: UiResponse = serde_json::from_value(value).map_err(|_| CallError::Protocol)?;
    if resp.id != id {
        return Err(CallError::Protocol);
    }
    if !resp.ok {
        return Err(CallError::Refused(resp.error.unwrap_or(ErrorBody {
            code: ReasonCode::Internal,
            message: String::new(),
            correlation_id: String::new(),
        })));
    }
    let replace = resp.replace == Some(true);
    Ok(Answer {
        resp: Box::new(resp),
        categories,
        replace,
        sent: id,
    })
}

/// What the event feed tells the window thread.
pub enum Feed {
    /// `hello` answered (the first message after every (re)connect).
    Connected(Answer),
    /// The broker cannot be reached (sent once per outage).
    Unavailable,
    /// The current requests and Technician Mode state, after every (re)connect. `reconnect` is false only for the
    /// first one: after a reconnect, changes found by comparing with the known state are notified, because their
    /// events were missed.
    Synced {
        requests: Option<Answer>,
        techmode: Option<Answer>,
        reconnect: bool,
    },
    /// New events, in order, and the categories of palette items they carry.
    Events(Vec<UiEvent>, Categories),
}

/// The longest pause between attempts while the broker is away or failing.
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// How long a connection must keep working before the pause between attempts starts small again.
const STABLE: Duration = Duration::from_secs(60);

/// Long-polls `wait_events` until `stop` is set. Any failure of the poll (a broken connection, a refusal, an answer
/// that cannot be read) or a sequence number lower than the last one (the broker restarted) starts over: `hello`, a
/// fresh baseline, the request list and Technician Mode state. The pause before starting over grows while attempts
/// keep failing, so a broker that answers `hello` but fails everything else is not hammered.
pub fn spawn_feed(stop: Arc<AtomicBool>, sink: impl Fn(Feed) + Send + 'static) {
    let _ = std::thread::Builder::new().name("jit-events".into()).spawn(move || {
        let mut pause = Duration::from_secs(1);
        let mut reported_down = false;
        let mut synced_before = false;
        while !stop.load(Ordering::SeqCst) {
            if let Some(mut after) = connect(&sink, &mut reported_down, synced_before) {
                synced_before = true;
                let connected_at = std::time::Instant::now();
                while !stop.load(Ordering::SeqCst) {
                    let a = match call(UiOp::WaitEvents {
                        after_seq: after,
                        timeout_ms: MAX_WAIT_MS,
                    }) {
                        Ok(a) => a,
                        Err(e) => {
                            crate::ui_log!("waiting for events failed ({}); connecting again", error_kind(&e));
                            break;
                        }
                    };
                    let seq = a.resp.seq.unwrap_or(after);
                    if seq < after {
                        crate::ui_log!("the broker's event sequence began again; connecting again");
                        break; // the broker restarted and its sequence began again
                    }
                    let events: Vec<UiEvent> = a
                        .resp
                        .events
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| e.seq > after)
                        .collect();
                    after = seq.max(events.iter().map(|e| e.seq).max().unwrap_or(0));
                    if !events.is_empty() {
                        sink(Feed::Events(events, a.categories));
                    }
                    // Only a connection that keeps working resets the pause: a broker whose answers keep going
                    // missing (or that fails every few polls) is retried less and less often.
                    if connected_at.elapsed() >= STABLE {
                        pause = Duration::from_secs(1);
                    }
                }
            }
            sleep_unless(&stop, pause);
            pause = (pause * 2).min(MAX_PAUSE);
        }
    });
}

/// `hello`, the baseline sequence number, and the current state. `None` when any step failed.
fn connect(sink: &impl Fn(Feed), reported_down: &mut bool, synced_before: bool) -> Option<u64> {
    let hello = match call(UiOp::Hello {
        ui_version: kajigger_jit_common::JIT_VERSION.to_string(),
    }) {
        Ok(a) => a,
        Err(e) => {
            crate::ui_log!("hello failed ({})", error_kind(&e));
            if !*reported_down {
                sink(Feed::Unavailable);
                *reported_down = true;
            }
            return None;
        }
    };
    *reported_down = false;
    let techmode = hello.resp.features.as_ref().is_some_and(|f| f.techmode);
    let replace = hello.replace;
    sink(Feed::Connected(hello));
    if replace {
        return None; // the window thread exits; nothing more to read
    }
    // Where the event stream is now. The events it returns are not replayed as notifications; the state below is
    // the current truth.
    // An answer cut to fit (`more`) ends at its last event, not at the current sequence: ask on from there.
    let mut after = 0;
    for _ in 0..50 {
        let a = call(UiOp::WaitEvents {
            after_seq: after,
            timeout_ms: 0,
        })
        .map_err(|e| crate::ui_log!("reading the event baseline failed ({})", error_kind(&e)))
        .ok()?;
        let seq = a.resp.seq.unwrap_or(after);
        if seq < after {
            return None; // restarted meanwhile
        }
        after = seq;
        if a.resp.more != Some(true) {
            break;
        }
    }
    let requests = Some(
        call(UiOp::ListRequests)
            .map_err(|e| crate::ui_log!("reading the request list failed ({})", error_kind(&e)))
            .ok()?,
    );
    crate::ui_log!("events follow from sequence {after}");
    let techmode = if techmode {
        call(UiOp::TechmodeStatus).ok()
    } else {
        None
    };
    sink(Feed::Synced {
        requests,
        techmode,
        reconnect: synced_before,
    });
    Some(after)
}

/// A call's failure, for the log (a refusal names only its reason code).
pub fn error_kind(e: &CallError) -> String {
    match e {
        CallError::Unavailable => "unavailable".into(),
        CallError::NoAnswer => "no answer".into(),
        CallError::Refused(body) => format!("refused: {:?}", body.code),
        CallError::Protocol => "unreadable answer".into(),
    }
}

fn sleep_unless(stop: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(250);
    let mut slept = Duration::ZERO;
    while slept < total && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(step);
        slept += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_jit_common::states::{AttemptState, DecisionState, DisposalState, Route};
    use kajigger_jit_common::ui::EventKind;

    #[test]
    fn answers_are_matched_and_refusals_split_out() {
        let ok = serde_json::json!({"id": 4, "ok": true, "seq": 9, "events": []});
        assert_eq!(parse_answer(4, ok.clone()).unwrap().resp.seq, Some(9));
        assert!(matches!(parse_answer(5, ok), Err(CallError::Protocol)));
        let refused = serde_json::json!({"id": 4, "ok": false,
            "error": {"code": "cooldown", "message": "Not yet", "correlation_id": "x"}});
        match parse_answer(4, refused) {
            Err(CallError::Refused(e)) => assert_eq!(e.code, ReasonCode::Cooldown),
            other => panic!("{other:?}"),
        }
        // A refusal without a body is still a refusal, never a success.
        assert!(matches!(
            parse_answer(4, serde_json::json!({"id": 4, "ok": false})),
            Err(CallError::Refused(_))
        ));
        assert!(matches!(
            parse_answer(4, serde_json::json!({"ok": true})),
            Err(CallError::Protocol)
        ));
    }

    #[test]
    fn unknown_contract_2_values_read_as_absent_not_fatal() {
        let r = |extra: serde_json::Value| {
            let mut v = serde_json::json!({"request_id": "0f3c2a10", "kind": "app", "display_name": "x",
                "state": "approved", "created_at": "2026-12-06T18:00:00Z", "correlation_id": "c"});
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            v
        };
        let v = serde_json::json!({"id": 3, "ok": true, "requests": [
            r(serde_json::json!({"route": "native_uac", "next_action": "teleport", "evidence_class": "vibes",
                "attempt": "waiting", "exchange": "quantum", "decision": "redeemable"})),
            r(serde_json::json!({"state": "from_the_future", "disposal": "pending", "lease_state": "zzz"})),
        ], "events": [{"seq": 9, "kind": "request_updated", "request": r(serde_json::json!({"route": "warp"}))}]});
        let a = parse_answer(3, v).unwrap();
        let list = a.resp.requests.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].route, Some(Route::NativeUac));
        assert_eq!(list[0].attempt, Some(AttemptState::Waiting));
        assert_eq!(list[0].decision, Some(DecisionState::Redeemable));
        assert!(list[0].next_action.is_none() && list[0].evidence_class.is_none() && list[0].exchange.is_none());
        assert_eq!(list[1].disposal, Some(DisposalState::Pending));
        assert!(list[1].lease_state.is_none());
        let events = a.resp.events.unwrap();
        assert!(events[0].request.as_ref().unwrap().route.is_none());
    }

    #[test]
    fn handoff_events_carry_their_attempt_id() {
        let v = serde_json::json!({"id": 1, "ok": true, "seq": 11, "events": [
            {"seq": 10, "kind": "native_handoff", "attempt_id": "0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f"},
            {"seq": 11, "kind": "native_handoff"},
        ]});
        let events = parse_answer(1, v).unwrap().resp.events.unwrap();
        assert_eq!(events[0].kind, EventKind::NativeHandoff);
        assert_eq!(
            events[0].attempt_id.as_deref(),
            Some("0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f")
        );
        assert!(events[1].attempt_id.is_none());
    }

    #[test]
    fn categories_are_read_by_item() {
        let v = serde_json::json!({"id": 1, "ok": true,
            "items": [{"item_id": "a", "category": "tasks"}, {"item_id": "b"}],
            "events": [{"seq": 2, "techmode": {"items": [{"item_id": "c", "category": "settings"}]}}]});
        let c = categories(&v);
        assert_eq!(c.get("a").map(String::as_str), Some("tasks"));
        assert_eq!(c.get("c").map(String::as_str), Some("settings"));
        assert!(!c.contains_key("b"));
    }

    #[test]
    fn waits_are_bounded() {
        assert_eq!(
            timeout_for(&UiOp::WaitEvents {
                after_seq: 0,
                timeout_ms: u32::MAX
            }),
            Duration::from_secs(35)
        );
        assert_eq!(
            timeout_for(&UiOp::Hello {
                ui_version: String::new()
            }),
            Duration::from_secs(5)
        );
    }
}
