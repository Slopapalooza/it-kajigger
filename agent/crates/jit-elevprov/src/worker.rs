//! The worker thread and its link to the prompt's thread (section 3.4, gate review H2).
//!
//! The worker owns the one connection of this provider instance: `hello`, then the requests the prompt's thread
//! queues (`selection`, `submit`, `release`, `ack`, `result`), and between them `status` polls. Each poll asks for the
//! current status at once (`timeout_ms` 0) and the worker waits between polls on the link itself, so no `status` is
//! ever pending when the prompt's thread queues a request: `selection` and the rest go out at once (section 3.4,
//! N12). The prompt's thread never touches the pipe. Its only wait is for the answer to `release`, at most
//! [`RELEASE_WAIT_MS`](kajigger_jit_common::elevate::RELEASE_WAIT_MS); if the credential arrives after it gave up,
//! the worker wipes it and answers `ack` `dropped`, so the broker closes it at once.
//!
//! Any failed exchange ends the link: the tile offers nothing more and the connection is closed (one connection is
//! one attempt; the worker never reconnects).

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kajigger_jit_common::elevate::{
    AckOutcome, ElevOp, ElevRequest, ElevResponse, ReleaseTrigger, TilePhase, TileStatus, RELEASE_WAIT_MS,
};
use kajigger_jit_common::logon::Credential;

use crate::transport::Transport;

/// Pause between `status` polls. A queued request ends the pause at once.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Deadline for `hello`: the broker verifies the consent process (signature included) before it answers.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(10);
/// Deadline for `release`: the prompt's thread waits no longer than this anyway.
pub const RELEASE_DEADLINE: Duration = Duration::from_millis(RELEASE_WAIT_MS as u64);
/// Deadline for every other exchange.
pub const CALL_DEADLINE: Duration = Duration::from_secs(5);
/// Deadline for `bye`, sent as the instance goes away.
pub const BYE_DEADLINE: Duration = Duration::from_secs(2);

/// A request the prompt's thread queues for the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Selection(bool),
    Submit(String),
    Release(ReleaseTrigger),
    Ack(AckOutcome),
    Result(i32, i32),
}

/// Where the one pending `release` is.
#[derive(Debug, Default)]
enum Slot {
    #[default]
    Idle,
    /// The prompt's thread is waiting.
    Waiting,
    /// The credential arrived while the prompt's thread was waiting; it takes it.
    Delivered(Credential),
    /// The broker refused, or the exchange failed.
    Refused,
    /// The prompt's thread stopped waiting; a credential that arrives now is wiped and dropped.
    Abandoned,
}

#[derive(Debug, Default)]
struct State {
    status: Option<TileStatus>,
    attempt_id: Option<String>,
    broken: bool,
    stop: bool,
    queue: VecDeque<Cmd>,
    slot: Slot,
}

/// Shared between the prompt's thread and the worker.
#[derive(Debug, Default)]
pub struct Link {
    state: Mutex<State>,
    cv: Condvar,
}

/// What the prompt's thread got for its `release`.
#[derive(Debug)]
pub enum Released {
    Credential(Credential),
    /// Refused, failed, or no answer in time: the tile shows the broker's status and the prompt stays open.
    Nothing,
}

impl Link {
    pub fn new() -> Arc<Link> {
        Arc::new(Link::default())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The latest status and whether the link is broken, for the prompt's thread.
    pub fn snapshot(&self) -> (Option<TileStatus>, bool) {
        let s = self.lock();
        (s.status.clone(), s.broken)
    }

    pub fn attempt_id(&self) -> Option<String> {
        self.lock().attempt_id.clone()
    }

    /// Queues a request for the worker. Nothing is queued once the link is broken or stopping.
    pub fn push(&self, cmd: Cmd) {
        let mut s = self.lock();
        if s.broken || s.stop {
            return;
        }
        s.queue.push_back(cmd);
        self.cv.notify_all();
    }

    /// The instance is going away: the worker sends what is queued (an `ack` must not be lost), then `bye`.
    pub fn stop(&self) {
        let mut s = self.lock();
        s.stop = true;
        self.cv.notify_all();
    }

    /// On the prompt's thread: asks for the credential and waits for it at most `wait`. A credential that arrives
    /// later is dropped by the worker (`ack` `dropped`).
    pub fn release(&self, trigger: ReleaseTrigger, wait: Duration) -> Released {
        let deadline = Instant::now() + wait;
        let mut s = self.lock();
        if s.broken || s.stop || !matches!(s.slot, Slot::Idle) {
            return Released::Nothing;
        }
        s.slot = Slot::Waiting;
        s.queue.push_back(Cmd::Release(trigger));
        self.cv.notify_all();
        loop {
            match std::mem::take(&mut s.slot) {
                Slot::Delivered(c) => return Released::Credential(c),
                Slot::Refused => return Released::Nothing,
                Slot::Waiting => s.slot = Slot::Waiting,
                other => {
                    s.slot = other;
                    return Released::Nothing;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                s.slot = Slot::Abandoned;
                return Released::Nothing;
            }
            s = self
                .cv
                .wait_timeout(s, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn apply(&self, s: &mut State, status: Option<TileStatus>) {
        if let Some(st) = status {
            if s.status.as_ref().is_none_or(|cur| st.seq > cur.seq) {
                s.status = Some(st);
            }
        }
    }

    /// The worker could not start or connect: the tile offers nothing.
    pub fn fail(&self) {
        self.set_broken();
    }

    fn set_broken(&self) {
        let mut s = self.lock();
        s.broken = true;
        if matches!(s.slot, Slot::Waiting) {
            s.slot = Slot::Refused;
        }
        s.queue.clear();
        self.cv.notify_all();
    }
}

/// Builds requests with rising ids.
struct Ids(u64);

impl Ids {
    fn req(&mut self, op: ElevOp) -> ElevRequest {
        self.0 += 1;
        ElevRequest { id: self.0, op }
    }
}

/// The worker's body. `instance` is the provider instance's nonce, `window` the prompt's window handle.
pub fn run(link: &Link, transport: &mut dyn Transport, instance: String, window: u64, provider_version: &str) {
    let mut ids = Ids(0);
    let hello = transport.call(
        &ids.req(ElevOp::Hello {
            instance,
            window,
            provider_version: provider_version.to_string(),
        }),
        HELLO_DEADLINE,
    );
    match hello {
        Ok(r) if r.ok && r.attempt_id.is_some() => {
            let mut s = link.lock();
            s.attempt_id = r.attempt_id;
            link.apply(&mut s, r.status);
            link.cv.notify_all();
        }
        Ok(r) => {
            // Refused: show what the broker said, offer nothing, end the connection.
            {
                let mut s = link.lock();
                link.apply(&mut s, r.status);
            }
            link.set_broken();
            return;
        }
        Err(_) => {
            link.set_broken();
            return;
        }
    }
    let ok = serve(link, transport, &mut ids);
    if ok {
        // Courtesy: the broker also watches the host process itself (H12).
        let _ = transport.call(&ids.req(ElevOp::Bye), BYE_DEADLINE);
    }
}

/// Queued requests and status polls until the instance stops, the attempt ends, or an exchange fails. Returns
/// whether the connection is still usable.
fn serve(link: &Link, transport: &mut dyn Transport, ids: &mut Ids) -> bool {
    let mut next_poll = Instant::now();
    loop {
        let (cmd, stop, after_seq, ended) = {
            let mut s = link.lock();
            let cmd = if s.stop {
                // Only what must not be lost goes out after stop: the answer about a credential.
                let pos = s.queue.iter().position(|c| matches!(c, Cmd::Ack(_)));
                pos.and_then(|p| s.queue.remove(p))
            } else {
                s.queue.pop_front()
            };
            let seq = s.status.as_ref().map_or(0, |st| st.seq);
            let ended = s.status.as_ref().is_some_and(|st| st.phase == TilePhase::Ended);
            (cmd, s.stop, seq, ended)
        };
        if let Some(cmd) = cmd {
            if !exchange(link, transport, ids, cmd) {
                link.set_broken();
                return false;
            }
            continue;
        }
        if stop {
            return true;
        }
        // Nothing more can happen on an ended attempt: no more polls, only queued requests until it goes away.
        let now = Instant::now();
        if !ended && now >= next_poll {
            let poll = ids.req(ElevOp::Status {
                after_seq,
                timeout_ms: 0,
            });
            match transport.call(&poll, CALL_DEADLINE) {
                Ok(r) if r.ok => {
                    let mut s = link.lock();
                    link.apply(&mut s, r.status);
                    link.cv.notify_all();
                }
                _ => {
                    link.set_broken();
                    return false;
                }
            }
            next_poll = Instant::now() + POLL_INTERVAL;
            continue;
        }
        // Wait for the next poll, a queued request, or the stop, whichever comes first.
        let wait = if ended {
            POLL_INTERVAL
        } else {
            next_poll.saturating_duration_since(now).max(Duration::from_millis(1))
        };
        let s = link.lock();
        if s.queue.is_empty() && !s.stop {
            let _ = link.cv.wait_timeout(s, wait);
        }
    }
}

/// Sends one queued request. Returns false when the exchange failed (the connection is then unusable).
fn exchange(link: &Link, transport: &mut dyn Transport, ids: &mut Ids, cmd: Cmd) -> bool {
    match cmd {
        Cmd::Release(trigger) => {
            let r = transport.call(&ids.req(ElevOp::Release { trigger }), RELEASE_DEADLINE);
            match r {
                Ok(mut resp) => {
                    let cred = resp.credential.take().filter(|_| resp.ok);
                    let mut s = link.lock();
                    link.apply(&mut s, resp.status.take());
                    s.slot = match (cred, std::mem::take(&mut s.slot)) {
                        (Some(c), Slot::Waiting) => Slot::Delivered(c),
                        (Some(c), _) => {
                            // Nobody waits for it any more: wipe it and tell the broker so it closes it at once.
                            drop(c);
                            s.queue.push_front(Cmd::Ack(AckOutcome::Dropped));
                            Slot::Idle
                        }
                        (None, Slot::Waiting) => Slot::Refused,
                        (None, _) => Slot::Idle,
                    };
                    link.cv.notify_all();
                    true
                }
                Err(_) => false,
            }
        }
        Cmd::Ack(outcome) => transport.call(&ids.req(ElevOp::Ack { outcome }), CALL_DEADLINE).is_ok(),
        Cmd::Selection(selected) => answered(
            link,
            transport.call(&ids.req(ElevOp::Selection { selected }), CALL_DEADLINE),
        ),
        Cmd::Submit(reason) => answered(link, transport.call(&ids.req(ElevOp::Submit { reason }), CALL_DEADLINE)),
        Cmd::Result(status, substatus) => answered(
            link,
            transport.call(&ids.req(ElevOp::ReportResult { status, substatus }), CALL_DEADLINE),
        ),
    }
}

/// Takes the status an answer carries. A refusal (`ok: false`) with a status is shown; a failed exchange breaks the
/// link.
fn answered(link: &Link, r: std::io::Result<ElevResponse>) -> bool {
    match r {
        Ok(resp) => {
            let mut s = link.lock();
            link.apply(&mut s, resp.status);
            link.cv.notify_all();
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::mpsc;
    use std::thread;

    use kajigger_jit_common::elevate::YesAction;

    use super::*;

    fn st(seq: u64, phase: TilePhase, yes: YesAction) -> TileStatus {
        TileStatus {
            seq,
            phase,
            text: format!("status {seq}"),
            detail: None,
            yes,
            reason_needed: false,
            auto_continue: false,
        }
    }

    fn cred() -> Credential {
        Credential {
            username: "itkjjit_0a1b2c3d".into(),
            domain: "PC-042".into(),
            password: "not-a-real-password".into(),
        }
    }

    /// A scripted broker: answers each request through a closure and records the ops.
    struct Fake<F: FnMut(&ElevRequest) -> io::Result<ElevResponse> + Send> {
        answer: F,
        seen: mpsc::Sender<ElevOp>,
    }

    impl<F: FnMut(&ElevRequest) -> io::Result<ElevResponse> + Send> Transport for Fake<F> {
        fn call(&mut self, req: &ElevRequest, _limit: Duration) -> io::Result<ElevResponse> {
            let _ = self.seen.send(req.op.clone());
            let mut r = (self.answer)(req)?;
            r.id = req.id;
            Ok(r)
        }
    }

    fn ok(status: Option<TileStatus>) -> io::Result<ElevResponse> {
        Ok(ElevResponse {
            ok: true,
            status,
            ..Default::default()
        })
    }

    fn hello_ok() -> io::Result<ElevResponse> {
        Ok(ElevResponse {
            ok: true,
            attempt_id: Some("att-1".into()),
            status: Some(st(1, TilePhase::Checking, YesAction::None)),
            ..Default::default()
        })
    }

    fn ops(rx: &mpsc::Receiver<ElevOp>) -> Vec<String> {
        rx.try_iter()
            .map(|op| {
                serde_json::to_value(ElevRequest { id: 0, op }).unwrap()["op"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn a_refused_hello_shows_the_brokers_status_and_offers_nothing() {
        let link = Link::new();
        let (tx, rx) = mpsc::channel();
        let mut t = Fake {
            answer: |_r: &ElevRequest| {
                Ok(ElevResponse {
                    ok: false,
                    status: Some(st(1, TilePhase::Unavailable, YesAction::None)),
                    ..Default::default()
                })
            },
            seen: tx,
        };
        run(&link, &mut t, "nonce".into(), 0, "0.1.26");
        let (status, broken) = link.snapshot();
        assert!(broken);
        assert_eq!(status.unwrap().phase, TilePhase::Unavailable);
        assert_eq!(ops(&rx), ["hello"]);
        // Nothing is queued on a broken link.
        link.push(Cmd::Submit("x".into()));
        assert!(matches!(
            link.release(ReleaseTrigger::UserYes, Duration::from_millis(10)),
            Released::Nothing
        ));
    }

    #[test]
    fn an_unreachable_broker_breaks_the_link() {
        let link = Link::new();
        let (tx, _rx) = mpsc::channel();
        let mut t = Fake {
            answer: |_r: &ElevRequest| Err(io::Error::new(io::ErrorKind::TimedOut, "no answer")),
            seen: tx,
        };
        run(&link, &mut t, "nonce".into(), 0, "0.1.26");
        assert_eq!(link.snapshot(), (None, true));
    }

    #[test]
    fn statuses_follow_the_broker_and_a_stop_sends_bye() {
        let link = Link::new();
        let (tx, rx) = mpsc::channel();
        let l2 = link.clone();
        let mut polls = 0;
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: move |r: &ElevRequest| match &r.op {
                    ElevOp::Hello { .. } => hello_ok(),
                    ElevOp::Status { after_seq, timeout_ms } => {
                        assert_eq!(*timeout_ms, 0, "a poll never waits at the broker");
                        polls += 1;
                        if polls == 1 {
                            assert_eq!(*after_seq, 1);
                            ok(Some(st(2, TilePhase::AskReason, YesAction::Submit)))
                        } else {
                            thread::sleep(Duration::from_millis(5));
                            ok(Some(st(2, TilePhase::AskReason, YesAction::Submit)))
                        }
                    }
                    _ => ok(None),
                },
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 77, "0.1.26");
        });
        while link.snapshot().0.map(|s| s.seq) != Some(2) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(link.attempt_id().as_deref(), Some("att-1"));
        link.stop();
        h.join().unwrap();
        let seen = ops(&rx);
        assert_eq!(seen.first().map(String::as_str), Some("hello"));
        assert_eq!(seen.last().map(String::as_str), Some("bye"));
    }

    #[test]
    fn a_selection_goes_out_at_once_and_never_waits_for_a_poll() {
        let link = Link::new();
        let (tx, rx) = mpsc::channel();
        let l2 = link.clone();
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: |r: &ElevRequest| match &r.op {
                    ElevOp::Hello { .. } => hello_ok(),
                    ElevOp::Status { .. } => ok(Some(st(2, TilePhase::AskReason, YesAction::Submit))),
                    _ => ok(None),
                },
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 0, "0.1.26");
        });
        while link.snapshot().0.map(|s| s.seq) != Some(2) {
            thread::sleep(Duration::from_millis(1));
        }
        // The first poll was answered; the next one is due only after the pause. A selection queued now goes out
        // before it.
        let pushed = Instant::now();
        link.push(Cmd::Selection(false));
        let mut seen = Vec::new();
        while !seen.iter().any(|o| o == "selection") && pushed.elapsed() < Duration::from_secs(5) {
            seen.extend(ops(&rx));
            thread::sleep(Duration::from_millis(1));
        }
        assert!(pushed.elapsed() < POLL_INTERVAL, "{:?}", pushed.elapsed());
        link.stop();
        h.join().unwrap();
        assert_eq!(seen[..3], ["hello", "status", "selection"], "{seen:?}");
    }

    fn approved_broker(release_delay: Duration) -> impl FnMut(&ElevRequest) -> io::Result<ElevResponse> + Send {
        move |r: &ElevRequest| match &r.op {
            ElevOp::Hello { .. } => hello_ok(),
            ElevOp::Status { .. } => {
                thread::sleep(Duration::from_millis(2));
                ok(Some(st(3, TilePhase::Approved, YesAction::Release)))
            }
            ElevOp::Release { .. } => {
                thread::sleep(release_delay);
                Ok(ElevResponse {
                    ok: true,
                    credential: Some(cred()),
                    ..Default::default()
                })
            }
            _ => ok(None),
        }
    }

    #[test]
    fn a_release_hands_the_credential_to_the_waiting_thread() {
        let link = Link::new();
        let (tx, rx) = mpsc::channel();
        let l2 = link.clone();
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: approved_broker(Duration::ZERO),
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 0, "0.1.26");
        });
        while link.snapshot().0.map(|s| s.phase) != Some(TilePhase::Approved) {
            thread::sleep(Duration::from_millis(1));
        }
        match link.release(ReleaseTrigger::UserYes, Duration::from_secs(5)) {
            Released::Credential(c) => assert_eq!(c.username, "itkjjit_0a1b2c3d"),
            other => panic!("no credential: {other:?}"),
        }
        link.push(Cmd::Ack(AckOutcome::Returned));
        link.stop();
        h.join().unwrap();
        let seen = ops(&rx);
        let release = seen.iter().position(|o| o == "release").unwrap();
        let ack = seen.iter().position(|o| o == "ack").unwrap();
        assert!(release < ack && seen.last().unwrap() == "bye", "{seen:?}");
    }

    #[test]
    fn a_credential_that_comes_too_late_is_dropped_and_reported() {
        let link = Link::new();
        let (tx, rx) = mpsc::channel();
        let l2 = link.clone();
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: approved_broker(Duration::from_millis(150)),
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 0, "0.1.26");
        });
        while link.snapshot().0.map(|s| s.phase) != Some(TilePhase::Approved) {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(
            link.release(ReleaseTrigger::UserYes, Duration::from_millis(20)),
            Released::Nothing
        ));
        // The worker answers `ack dropped` on its own once the late credential arrives.
        let started = Instant::now();
        let mut seen = Vec::new();
        while !seen.iter().any(|o| o == "ack") && started.elapsed() < Duration::from_secs(5) {
            seen.extend(ops(&rx));
            thread::sleep(Duration::from_millis(2));
        }
        link.stop();
        h.join().unwrap();
        assert!(seen.iter().any(|o| o == "ack"), "{seen:?}");
    }

    #[test]
    fn a_refused_release_shows_the_brokers_status() {
        let link = Link::new();
        let (tx, _rx) = mpsc::channel();
        let l2 = link.clone();
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: |r: &ElevRequest| match &r.op {
                    ElevOp::Hello { .. } => hello_ok(),
                    ElevOp::Release { .. } => Ok(ElevResponse {
                        ok: false,
                        status: Some(st(9, TilePhase::Approved, YesAction::Release)),
                        ..Default::default()
                    }),
                    _ => {
                        thread::sleep(Duration::from_millis(2));
                        ok(None)
                    }
                },
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 0, "0.1.26");
        });
        while link.attempt_id().is_none() {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(
            link.release(ReleaseTrigger::Auto, Duration::from_secs(5)),
            Released::Nothing
        ));
        assert_eq!(link.snapshot().0.unwrap().seq, 9);
        link.stop();
        h.join().unwrap();
    }

    #[test]
    fn a_failed_release_breaks_the_link_and_releases_the_waiting_thread() {
        let link = Link::new();
        let (tx, _rx) = mpsc::channel();
        let l2 = link.clone();
        let h = thread::spawn(move || {
            let mut t = Fake {
                answer: |r: &ElevRequest| match &r.op {
                    ElevOp::Hello { .. } => hello_ok(),
                    ElevOp::Release { .. } => Err(io::Error::new(io::ErrorKind::TimedOut, "late")),
                    _ => {
                        thread::sleep(Duration::from_millis(2));
                        ok(None)
                    }
                },
                seen: tx,
            };
            run(&l2, &mut t, "nonce".into(), 0, "0.1.26");
        });
        while link.attempt_id().is_none() {
            thread::sleep(Duration::from_millis(1));
        }
        let started = Instant::now();
        assert!(matches!(
            link.release(ReleaseTrigger::UserYes, Duration::from_secs(5)),
            Released::Nothing
        ));
        assert!(started.elapsed() < Duration::from_secs(4));
        h.join().unwrap();
        assert!(link.snapshot().1);
    }
}
