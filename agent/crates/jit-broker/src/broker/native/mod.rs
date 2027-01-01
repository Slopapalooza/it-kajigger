//! The native UAC route (D27, `docs/jit-admin.md` section 11): a temporary administrator's credential released to
//! one verified Windows elevation prompt, so Windows starts the program the user asked for.
//!
//! Parts:
//! - WS5a: [`serve`] (the elevation pipe, section 3.4), [`attempts`], [`consumer`] and [`host`] (consumer and scope
//!   checks), [`request`] (manifest, local policy, the request), [`tile`] (the tile's wording), [`start`], and the
//!   hooks the server handler calls ([`on_request_state`], [`on_decision`], [`on_attempt_state`]).
//! - WS5b: [`release`], [`observe`], [`correlate`] (after the P gate review), or the hand-off fallback (11.9).
//!
//! Rules every part keeps (section 11): nothing is released without a verified `native_release` grant (no local or
//! offline release); the credential exists only in the reply to `release`, to the one consumer the grant names;
//! `released` is journaled and synced before the credential leaves the broker; typing a real administrator's
//! password in the same prompt always works exactly as without the module (D5).
//!
//! Requests on one connection may overlap (section 3.4, N12): the reader answers each by its `id`, and a `status`
//! long poll that must wait goes to the connection's own waiter thread, so it never delays another request.
//!
//! Locks: the attempt registry has its own lock. Code that needs both takes the broker's `core` lock first and the
//! registry's second, never the other way round; a connection's waiter slot comes after the registry's.

pub mod attempts;
pub mod consumer;
pub mod correlate;
mod flow;
mod host;
pub mod observe;
mod procwatch;
pub mod release;
mod request;
mod seclog;
mod tile;
mod watch;

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::json;

use kajigger_jit_common::consts::MAX_FRAME_ELEVATE;
use kajigger_jit_common::elevate::{ElevOp, ElevRequest, ElevResponse, TileStatus, MAX_STATUS_WAIT_MS};
use kajigger_jit_common::states::{AttemptState, RouteState};
use kajigger_jit_common::ui::{ErrorBody, EventKind, ReasonCode, RequestView};

use self::attempts::{Attempt, BeginError, DecisionRoute, HostKey, NewAttempt, Registry, Retry};
use self::flow::Left;
use self::tile::Show;
use super::pipes::{id_of, write_json, BODY, FIRST_FRAME, IDLE};
use super::{Core, Shared};
use crate::evidence::observed::RequesterToken;
use crate::sys::pipe::{ClientProcess, PipeConn, PipeKind};
use crate::wire::up;
use crate::wire::v2::{AttemptStateBody, AttemptUpdate, Decision};
use crate::wire::{RequestStateBody, Settings};

/// The server refuses a larger `native_wait_s` (contract 2, gate review C3).
const NATIVE_WAIT_MAX_S: u64 = 105;
/// How often a waiting `status` looks at the host process and the wait budget.
const STATUS_SLICE: Duration = Duration::from_millis(250);
/// At most this many events of each kind of refused `hello` (`native_consumer_refused`, `native_requester_refused`) in
/// [`REFUSED_EVENT_WINDOW`], each kind with its own count (Fable's W5G-N3). Each refused `hello` is logged. The same
/// limit, with a count of its own, holds `native_first_process_not_compared` (ND-L1).
const MAX_REFUSED_EVENTS: usize = 10;
const REFUSED_EVENT_WINDOW: Duration = Duration::from_secs(10 * 60);
const UNVERIFIED_MESSAGE: &str = "This prompt cannot request access.";
/// The tile's text for a prompt in a session of the module's own temporary accounts (W5E-L3), as on the UI pipe.
const TEMP_ACCOUNT_MESSAGE: &str = "This temporary account cannot request administrator access.";
/// The message of the `native_requester_refused` event (section 3.4, Fable's W5F-N2).
const TEMP_ACCOUNT_EVENT: &str = concat!(
    "A Windows elevation prompt in a session of one of this module's temporary accounts was refused: ",
    "those accounts never request administrator access."
);
/// The elevation provider this broker answers: the one from the same build (security review F9).
const PROVIDER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// How often the broker looks again at whether the native route is certified (security review F10).
const ROUTE_CHECK_EVERY: Duration = Duration::from_secs(60);
/// Looks in a row that find the route not certified before the broker removes the provider's registration: one
/// unreadable fact at start (a boot) does not undo an install.
const ROUTE_MISSES: u32 = 2;
/// At most this many capability reports because something changed (`server::report_changes`) in [`REPORT_WINDOW`]: a
/// fact that keeps changing back and forth must not fill the server's report history. The newest state still goes out,
/// once the window has room.
const MAX_REPORTS: usize = 8;
const REPORT_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The attempt registry and the signal for waiting `status` calls.
struct State {
    registry: Mutex<Registry>,
    changed: Condvar,
    /// `native_consumer_refused` events.
    refused_events: Mutex<VecDeque<Instant>>,
    /// `native_requester_refused` events, counted apart so a temporary account's prompts never hold back a refused
    /// consumer's report (W5G-N3).
    requester_events: Mutex<VecDeque<Instant>>,
    /// `native_attempt` reports of prompts the tile could not help with (security review F5).
    refused_attempts: Mutex<VecDeque<Instant>>,
    /// `native_first_process_not_compared` events (Fable's ND-L1), within the refusal events' limit, counted apart.
    not_compared_events: Mutex<VecDeque<Instant>>,
}

fn state() -> &'static State {
    static STATE: OnceLock<State> = OnceLock::new();
    STATE.get_or_init(|| State {
        registry: Mutex::new(Registry::default()),
        changed: Condvar::new(),
        refused_events: Mutex::new(VecDeque::new()),
        requester_events: Mutex::new(VecDeque::new()),
        refused_attempts: Mutex::new(VecDeque::new()),
        not_compared_events: Mutex::new(VecDeque::new()),
    })
}

/// Whether a `native_first_process_not_compared` event may be sent now (Fable's ND-L1): at most
/// [`MAX_REFUSED_EVENTS`] in [`REFUSED_EVENT_WINDOW`], counted apart from the refusal events. Each one is logged.
pub(crate) fn admit_not_compared_event(now: Instant) -> bool {
    admit_report(&state().not_compared_events, now)
}

fn registry() -> MutexGuard<'static, Registry> {
    state().registry.lock().unwrap_or_else(|e| e.into_inner())
}

fn notify() {
    state().changed.notify_all();
}

/// Counts one more report in `times` unless [`MAX_REFUSED_EVENTS`] were counted in the last
/// [`REFUSED_EVENT_WINDOW`]. Returns whether this one may go.
fn admit_report(times: &Mutex<VecDeque<Instant>>, now: Instant) -> bool {
    let mut times = times.lock().unwrap_or_else(|e| e.into_inner());
    admit(&mut times, now, MAX_REFUSED_EVENTS, REFUSED_EVENT_WINDOW)
}

/// Counts one more in `times` unless `max` were counted in the last `window`. Returns whether this one may go.
fn admit(times: &mut VecDeque<Instant>, now: Instant, max: usize, window: Duration) -> bool {
    while times
        .front()
        .is_some_and(|&t| now.saturating_duration_since(t) >= window)
    {
        times.pop_front();
    }
    if times.len() >= max {
        return false;
    }
    times.push_back(now);
    true
}

/// Follows the native route's certification on this device for as long as the broker runs (security review F10):
/// the elevation pipe (section 3.4) is created once the route is certified, at start or later; a route that stops
/// being certified (a UAC policy change, a matrix update, a route override) has the provider's registration removed,
/// so `consent.exe` stops loading the DLL, and the install state's `NativeUac` cleared, so the agent's check agrees.
/// The broker never registers the provider itself: that stays with `install` and `repair`. The broker's start calls
/// this next to the other pipes.
pub fn start(shared: &Arc<Shared>) -> anyhow::Result<()> {
    let mut watch = RouteWatch::default();
    watch.look(shared);
    let s = shared.clone();
    std::thread::Builder::new().name("native-route".into()).spawn(move || {
        let mut waited = Duration::ZERO;
        while !s.stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(1));
            waited += Duration::from_secs(1);
            if waited < ROUTE_CHECK_EVERY {
                continue;
            }
            waited = Duration::ZERO;
            if std::panic::catch_unwind(AssertUnwindSafe(|| watch.look(&s))).is_err() {
                log::error!("the native route check recovered from a panic");
            }
        }
    })?;
    Ok(())
}

/// What one look at the route asks for (any of them).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RouteSteps {
    /// The route is certified and the pipe is not served yet.
    serve: bool,
    /// The route is no longer certified and the pipe is served: it stops being served at once (F10); the process watch
    /// stops once the last native lease has closed (X7).
    stop: bool,
    /// The route was not certified [`ROUTE_MISSES`] looks in a row and the provider is still registered.
    unregister: bool,
    /// The provider is unregistered but the install state's `NativeUac` could not be cleared: tried again.
    clear_state: bool,
}

/// The route watcher's memory between looks.
#[derive(Debug, Default)]
struct RouteWatch {
    serving: bool,
    misses: u32,
    clear_pending: bool,
    /// When reports went out because something changed ([`MAX_REPORTS`]).
    reports: VecDeque<Instant>,
}

impl RouteWatch {
    /// Decides from one look; pure, so the tests can walk it.
    fn step(&mut self, route: RouteState, registered: bool) -> RouteSteps {
        if route == RouteState::Certified {
            self.misses = 0;
            return RouteSteps {
                serve: !self.serving,
                ..RouteSteps::default()
            };
        }
        self.misses = self.misses.saturating_add(1);
        let stop = std::mem::take(&mut self.serving);
        RouteSteps {
            stop,
            unregister: registered && self.misses >= ROUTE_MISSES,
            clear_state: !registered && self.clear_pending,
            ..RouteSteps::default()
        }
    }

    fn look(&mut self, shared: &Arc<Shared>) {
        // The state with the provider counted as registered: `caps::native_uac_state()` says `not_installed` while it
        // is not, which would hide a certified route from the pipe.
        let route = crate::install::native_route_state();
        // `install` and `repair` run without the policy, and only they register the provider: the agent runs `repair`
        // once the route could be used here (the policy now allows other sign-in add-ons, say) and it is not registered.
        let ready = route == RouteState::Certified;
        if let Err(e) = crate::sys::reg::write_native_uac_hints(super::caps::other_providers_allowed(), ready) {
            log::warn!("the install state could not be updated for the native route (tried again later): {e}");
        }
        let steps = self.step(route, crate::sys::reg::elevprov_registered());
        if steps.serve {
            match super::pipes::serve(shared, PipeKind::Elevate) {
                Ok(()) => {
                    self.serving = true;
                    log::info!("the native route is certified on this device: the elevation pipe is served");
                    // Native leases are prepared and released only while process creation is watched (H26).
                    procwatch::start(shared);
                }
                Err(e) => log::error!("the elevation pipe could not be created (tried again later): {e:#}"),
            }
        }
        if self.serving && !steps.serve {
            // A watch thread that ended is started again (it is a no-op while one runs, W8).
            procwatch::start(shared);
        }
        if steps.stop {
            log::warn!(
                "the native route is {route:?} on this device, no longer certified: the elevation pipe is closed"
            );
            super::pipes::stop_elevate();
            procwatch::stop(shared);
        }
        if steps.unregister {
            log::warn!(
                "the native route is {route:?} on this device, no longer certified: the elevation provider's registration is removed"
            );
            match crate::sys::reg::unregister_elevprov() {
                Err(e) => {
                    log::error!("the elevation provider's registration could not be removed (tried again later): {e}")
                }
                Ok(()) => self.clear_state(),
            }
            // The capability report reads the registration again.
            super::caps::refresh();
        } else if steps.clear_state {
            self.clear_state();
        }
        // This look read the facts again, so the report is a current one.
        super::server::report_changes(shared, || {
            admit(&mut self.reports, Instant::now(), MAX_REPORTS, REPORT_WINDOW)
        });
    }

    fn clear_state(&mut self) {
        match crate::sys::reg::clear_native_uac_state() {
            Ok(()) => self.clear_pending = false,
            Err(e) => {
                self.clear_pending = true;
                log::warn!("the install state's NativeUac could not be cleared (tried again later): {e}");
            }
        }
    }
}

/// How long a request may wait at the prompt before the tile says it is still with IT (U8, rerun ruling item 4): the
/// smaller of `native_wait_s` and how long this device's prompt stays open (`caps::native_prompt_limit`). Windows
/// closes the prompt that long after it opens or after the last input in it (pointer movement included), so never
/// earlier than that after the Yes that sent the request: the budget runs from that Yes on the monotonic clock
/// (`Attempt::waiting_since`), never from when the prompt opened.
fn wait_budget(settings: &Settings) -> Duration {
    wait_budget_for(settings, super::caps::native_prompt_limit())
}

fn wait_budget_for(settings: &Settings, prompt_limit: Duration) -> Duration {
    Duration::from_secs(settings.native_wait_s.min(NATIVE_WAIT_MAX_S)).min(prompt_limit)
}

fn ok(id: u64) -> ElevResponse {
    ElevResponse {
        id,
        ok: true,
        ..Default::default()
    }
}

fn error(id: u64, code: ReasonCode, message: &str) -> ElevResponse {
    ElevResponse {
        id,
        ok: false,
        error: Some(ErrorBody {
            code,
            message: message.to_string(),
            correlation_id: crate::util::new_uuid(),
        }),
        ..Default::default()
    }
}

/// One elevation pipe connection. Requests on it may overlap (section 3.4, N12): the reader answers most of them at
/// once, and the connection's `status` waiter answers a pending long poll, so answers come from two threads and take
/// turns writing.
struct Conn<'a> {
    pipe: &'a PipeConn,
    write: Mutex<()>,
    waiter: Mutex<Waiter>,
    /// A write failed, or the connection was ended on purpose: nothing more is written, and the pipe is
    /// disconnected so a pending read ends too.
    failed: AtomicBool,
}

impl<'a> Conn<'a> {
    fn new(pipe: &'a PipeConn) -> Conn<'a> {
        Conn {
            pipe,
            write: Mutex::new(()),
            waiter: Mutex::new(Waiter::default()),
            failed: AtomicBool::new(false),
        }
    }

    /// Writes one answer. A failed write (the client is gone, or it stopped reading for the write's time limit, which
    /// may leave part of a frame on the pipe) ends the connection: no later answer can follow a cut frame (security
    /// review F14).
    fn answer(&self, response: &ElevResponse) -> bool {
        let _turn = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        let written = write_json(self.pipe, response, MAX_FRAME_ELEVATE);
        if !written {
            self.fail();
        }
        written
    }

    /// [`Conn::answer`] for the one answer that carries a credential: serialized into a buffer that is wiped after
    /// the write (`pipes::write_json_secret`).
    fn answer_secret(&self, response: &ElevResponse) -> bool {
        let _turn = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        let written = super::pipes::write_json_secret(self.pipe, response, MAX_FRAME_ELEVATE);
        if !written {
            self.fail();
        }
        written
    }

    /// Ends the connection from any thread: no more writes, and the reader's pending read ends.
    fn fail(&self) {
        self.failed.store(true, Ordering::SeqCst);
        self.pipe.disconnect();
    }

    /// Taken after the registry's lock, never before it.
    fn waiter(&self) -> MutexGuard<'_, Waiter> {
        self.waiter.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A `status` long poll waiting for the tile's status to move past `after_seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingStatus {
    id: u64,
    after_seq: u64,
    deadline: Instant,
}

/// The connection's pending `status` poll, if any. A pending poll never delays another request (N12).
#[derive(Debug, Default)]
struct Waiter {
    pending: Option<PendingStatus>,
    stop: bool,
}

impl Waiter {
    /// Takes a new poll. Returns the polls to answer at once with the current status: the one it replaced (a
    /// provider has one poll pending at a time, so an older one is answered rather than left without an answer),
    /// then the new one itself when it is already due.
    fn hand_over(&mut self, poll: PendingStatus, seq: Option<u64>, live: bool, now: Instant) -> Vec<PendingStatus> {
        let mut at_once: Vec<PendingStatus> = self.pending.take().into_iter().collect();
        self.pending = Some(poll);
        at_once.extend(self.take_due(seq, live, now));
        at_once
    }

    /// Takes the pending poll when it is due: the status moved past it, the attempt is gone or over, or its time is
    /// up. `seq` is the attempt's status `seq` (`None`: no such attempt any more).
    fn take_due(&mut self, seq: Option<u64>, live: bool, now: Instant) -> Option<PendingStatus> {
        let poll = self.pending?;
        let due = seq.is_none_or(|s| s > poll.after_seq) || !live || now >= poll.deadline;
        due.then(|| self.pending.take()).flatten()
    }
}

/// The tile's status now; a status for an attempt that is gone says it ended.
fn current_status(reg: &mut Registry, attempt_id: &str) -> TileStatus {
    reg.sent_status(attempt_id, Instant::now())
        .unwrap_or_else(|| tile::status(u64::MAX, &Show::Ended(ReasonCode::StaleAttempt)))
}

fn now_text(shared: &Shared) -> String {
    crate::util::rfc3339_unix(shared.now().wall)
}

/// Serves one connection on the elevation pipe: one provider instance, one attempt.
pub fn serve(shared: &Arc<Shared>, conn: PipeConn) {
    let conn_id = {
        let mut core = shared.lock();
        core.next_conn_id += 1;
        core.next_conn_id
    };
    // The process is found and held from the connection itself, before anything it says is read.
    let client = conn.client_process();
    {
        let link = Conn::new(&conn);
        if let Some(opened) = hello(shared, &link, conn_id, client) {
            // The attempt ends when the connection does, even if something below panics (security review F13).
            let _close = CloseOnDrop {
                shared,
                attempt_id: &opened.attempt_id,
                client: &opened.client,
            };
            run(shared, &link, &opened);
        }
    }
    conn.close();
}

/// Ends a connection's attempt `canceled` (`prompt_closed`) when dropped, on every path out of [`serve`].
struct CloseOnDrop<'a> {
    shared: &'a Arc<Shared>,
    attempt_id: &'a str,
    client: &'a ClientProcess,
}

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        // The lease hears first, while the attempt still says whether it released (WS5b).
        flow::instance_left(self.shared, self.attempt_id, Left::Instance, Some(self.client));
        closed(self.shared, self.attempt_id, ReasonCode::PromptClosed);
    }
}

/// Runs `f`; a panic in it is logged, ends the attempt (`internal`) unless it released, closes its prepared account,
/// and ends the connection, instead of surfacing when the connection's thread scope ends (security review F13, WS5b
/// review B1 and B6). A released attempt stays with its exchange: the connection's end tells its lease.
fn contained(shared: &Arc<Shared>, link: &Conn, attempt_id: &str, what: &str, f: impl FnOnce()) {
    if std::panic::catch_unwind(AssertUnwindSafe(f)).is_err() {
        log::error!("the elevation pipe's {what} failed unexpectedly for attempt {attempt_id}");
        end_attempts(shared, &[attempt_id.to_string()], ReasonCode::Internal, None);
        link.fail();
    }
}

/// Ends the attempts in `ids` that have not released (pure over the registry; WS5b review B1). A released attempt
/// belongs to its exchange (section 11.5) whatever the server or a failed thread says afterward: the decision turns
/// `spent` after every good release, and the lease must still hear of a new instance, the host's end and N16. `show`
/// is the tile's text, or the state's own when `None`. Returns the attempts ended.
fn end_unreleased(
    reg: &mut Registry,
    ids: &[String],
    code: ReasonCode,
    show: Option<&Show>,
    now: Instant,
) -> Vec<String> {
    ids.iter()
        .filter(|id| {
            reg.get(id).is_some_and(|a| a.state != AttemptState::Released)
                && match show {
                    Some(show) => reg.finish(id, AttemptState::Canceled, code, show.clone(), now),
                    None => reg.end(id, AttemptState::Canceled, code, now),
                }
        })
        .cloned()
        .collect()
}

/// [`end_unreleased`], then the server hears of each attempt ended and each prepared lease is closed.
fn end_attempts(shared: &Arc<Shared>, ids: &[String], code: ReasonCode, show: Option<&Show>) {
    let mut core = shared.lock();
    let ended = end_unreleased(&mut registry(), ids, code, show, Instant::now());
    for id in &ended {
        send_update(shared, &mut core, id, None);
    }
    drop(core);
    if !ended.is_empty() {
        notify();
    }
    for id in ids {
        flow::ended(shared, id, code);
    }
}

/// A connection whose `hello` was answered with an attempt.
struct Opened {
    attempt_id: String,
    /// The verified host, held until the connection ends.
    client: ClientProcess,
    session: u32,
}

/// Reads and answers the first message, which must be `hello` from a verified consumer. Returns the attempt and the
/// held host process when the connection goes on.
fn hello(shared: &Arc<Shared>, link: &Conn, conn_id: u64, client: std::io::Result<ClientProcess>) -> Option<Opened> {
    let body = link.pipe.read_frame(MAX_FRAME_ELEVATE, FIRST_FRAME, BODY).ok()?;
    let id = id_of(&body);
    let Ok(ElevRequest {
        op: ElevOp::Hello {
            instance,
            window,
            provider_version,
        },
        ..
    }) = serde_json::from_slice::<ElevRequest>(&body)
    else {
        link.answer(&error(id, ReasonCode::BadRequest, "The first message must be hello."));
        return None;
    };
    let instance_ok = base64::engine::general_purpose::STANDARD
        .decode(instance.as_bytes())
        .is_ok_and(|b| b.len() == 16);
    if !instance_ok {
        link.answer(&error(id, ReasonCode::BadRequest, "The instance is not valid."));
        return None;
    }

    // Consumer checks (section 11.1). A process that cannot even be opened is refused like any other.
    let consent = consumer::consent_path(&crate::sys::launch::windows_dir());
    let (verdict, client) = match client {
        Ok(client) => (consumer::verdict(&host::probe(&client), &consent), Some(client)),
        Err(e) => {
            log::warn!("the elevation pipe's client process could not be read: {e}");
            (unreadable_verdict(link.pipe), None)
        }
    };
    let Some(client) = client.filter(|_| verdict.verified()) else {
        refused(shared, &verdict);
        link.answer(&error(id, ReasonCode::ConsumerUnverified, UNVERIFIED_MESSAGE));
        return None;
    };
    let session = verdict.facts.session_id;
    // The provider and the broker come from one build; any other pair cannot answer (security review F9).
    if provider_version != PROVIDER_VERSION {
        log::warn!(
            "the elevation provider in process {} is version {:?}, not {PROVIDER_VERSION}",
            client.pid,
            crate::util::clean_text_max(&provider_version, 32)
        );
        let mut e = error(id, ReasonCode::UpdateRequired, UNVERIFIED_MESSAGE);
        e.status = Some(tile::status(1, &Show::Unavailable(ReasonCode::UpdateRequired)));
        link.answer(&e);
        return None;
    }
    let Some(requester) = host::requester(session) else {
        // A prompt in a session nobody is signed in to is outside the certified scope.
        let mut e = error(id, ReasonCode::UnsupportedRoute, UNVERIFIED_MESSAGE);
        e.status = Some(tile::status(1, &Show::Unavailable(ReasonCode::UnsupportedRoute)));
        link.answer(&e);
        return None;
    };
    // The module's own temporary accounts never request anything, here as on the UI pipe (`ui::handle`, W5E-L3).
    let temp_sids = shared.lock().temp_account_sids();
    if temp_account_requester(&requester, &temp_sids) {
        log::warn!("a native prompt in session {session} was refused: its user is a temporary account of this module");
        // Reported like every other refused `hello` (Fable's W5F-N2), within its own limit (W5G-N3).
        if admit_report(&state().requester_events, Instant::now()) {
            let mut core = shared.lock();
            shared.report_event(
                &mut core,
                "native_requester_refused",
                "warning",
                TEMP_ACCOUNT_EVENT,
                request::requester_refused_event(session, &requester.sid),
            );
        }
        let mut e = error(id, ReasonCode::PolicyDenied, TEMP_ACCOUNT_MESSAGE);
        e.status = Some(tile::status(1, &Show::Unavailable(ReasonCode::PolicyDenied)));
        link.answer(&e);
        return None;
    }
    let scope = host::scope(session, window);

    let now = Instant::now();
    let mut core = shared.lock();
    let begun = {
        let mut reg = registry();
        match reg.begin(
            NewAttempt {
                instance,
                conn: conn_id,
                host: HostKey {
                    pid: client.pid,
                    created: client.created,
                },
                facts: verdict.facts.clone(),
                requester,
                window,
                provider_version: crate::util::clean_text_max(&provider_version, 32),
            },
            now,
            crate::util::new_uuid,
        ) {
            Ok(b) => b,
            Err(BeginError::InstanceUsed) => {
                drop(reg);
                drop(core);
                link.answer(&error(id, ReasonCode::ConsumerUnverified, UNVERIFIED_MESSAGE));
                return None;
            }
        }
    };
    let attempt_id = begun.attempt_id.clone();
    for old in &begun.superseded {
        superseded(shared, &mut core, old);
    }
    // Their leases hear of the new instance once the locks are let go (section 11.6).
    let replaced: Vec<String> = begun.superseded.iter().map(|o| o.attempt_id.clone()).collect();

    let issues = consumer::scope_issues(&scope);
    if !issues.is_empty() {
        log::info!(
            "a native prompt in session {session} is outside the certified scope: {:?}",
            issues.iter().map(|i| i.name()).collect::<Vec<_>>()
        );
    }
    let facts = Gate {
        route: super::caps::native_uac_state(),
        blocked: core.work_blocked().map(|(code, _)| code),
        policy: core.policy.is_some(),
        key_approved: core.key_approved(),
        watch_live: shared.process_watch_live(),
        online: core.online,
        in_scope: issues.is_empty(),
    };
    let gate = gate(&facts, || registry().admit_start(session, now));
    let status = {
        let mut reg = registry();
        if let Some(code) = gate {
            reg.end(&attempt_id, AttemptState::Canceled, code, now);
        }
        reg.sent_status(&attempt_id, now)
    };
    if let Some(code) = gate {
        // Reported under the same cap as refused consumers; a rate-limited start is not reported (F5).
        log::info!(
            "the native prompt's tile is unavailable: {code:?} ({})",
            facts.why(code)
        );
        if code != ReasonCode::RateLimited && admit_report(&state().refused_attempts, now) {
            send_native_attempt(shared, &mut core, &attempt_id);
        }
        drop(core);
        notify();
        tell_replaced(shared, &replaced);
        // A tile that cannot help gets its final status in a refused answer, and the connection ends, so it holds
        // none of the pipe's connections while the prompt stays open (security review F4).
        let mut e = error(id, code, UNVERIFIED_MESSAGE);
        e.status = status;
        link.answer(&e);
        return None;
    }
    drop(core);
    notify();
    tell_replaced(shared, &replaced);

    let mut hello_answer = ok(id);
    hello_answer.attempt_id = Some(attempt_id.clone());
    hello_answer.status = status;
    if !link.answer(&hello_answer) {
        closed(shared, &attempt_id, ReasonCode::PromptClosed);
        return None;
    }
    Some(Opened {
        attempt_id,
        client,
        session,
    })
}

/// A newer provider instance replaced these attempts in the same prompt: a prepared lease is abandoned, a released
/// one hears of the new instance (`failed` when no sign-in was seen, section 11.5).
fn tell_replaced(shared: &Arc<Shared>, attempt_ids: &[String]) {
    for id in attempt_ids {
        flow::instance_left(shared, id, Left::Replaced, None);
    }
}

/// The verdict on a pipe client whose process could not even be opened: nothing about it was verified.
fn unreadable_verdict(conn: &PipeConn) -> consumer::Verdict {
    use consumer::Check::*;
    consumer::Verdict {
        facts: crate::wire::v2::HostFacts {
            image: String::new(),
            pid: conn.client_pid().unwrap_or(0),
            created_at: String::new(),
            session_id: conn.client_session().unwrap_or(0),
            user_sid: String::new(),
            integrity: consumer::integrity_name(None).into(),
            signer: None,
            parent_image: None,
            parent_service: None,
            verified: false,
        },
        failed: vec![Image, User, Integrity, Session, Parent, Signer, PipeClient],
    }
}

/// What the broker knows at `hello` that can stop the tile before anything is read.
struct Gate {
    route: RouteState,
    blocked: Option<ReasonCode>,
    policy: bool,
    key_approved: bool,
    /// The process-creation watch is live (X8): without it no approval could be used.
    watch_live: bool,
    online: bool,
    in_scope: bool,
}

impl Gate {
    /// What stood in the way when [`gate`] answered `code`, for the log: several checks share one code, and the tile
    /// and the server are told the code alone.
    fn why(&self, code: ReasonCode) -> String {
        if self.route != RouteState::Certified {
            return format!("the route is {:?}", self.route);
        }
        if self.blocked == Some(code) {
            return "the broker takes no new work".into();
        }
        let missing: Vec<&str> = [
            (!self.policy, "no policy"),
            (!self.key_approved, "the broker key is not approved"),
            (
                !self.watch_live,
                "the process-creation watch is not live (its own warnings say why)",
            ),
        ]
        .into_iter()
        .filter_map(|(is, what)| is.then_some(what))
        .collect();
        if !missing.is_empty() {
            missing.join(", ")
        } else if !self.online {
            "the server is not connected".into()
        } else if !self.in_scope {
            "the prompt is outside the certified scope".into()
        } else {
            "too many prompts started in this session".into()
        }
    }
}

/// Why the tile cannot help with this prompt, checked in order: the route, the broker's own state, its policy and
/// key and process-creation watch, the connection, the certified scope, and last the session's start limit (`admit`,
/// which counts a start only when everything else passed). `None`: go on. A tile that cannot help says so at once
/// and points to an administrator's password (D5), instead of asking for an approval that would be voided (X8).
fn gate(g: &Gate, admit: impl FnOnce() -> bool) -> Option<ReasonCode> {
    if g.route != RouteState::Certified {
        Some(ReasonCode::UnsupportedRoute)
    } else if let Some(code) = g.blocked {
        Some(code)
    } else if !g.policy || !g.key_approved || !g.watch_live {
        Some(ReasonCode::EnforcementUnavailable)
    } else if !g.online {
        Some(ReasonCode::ConnectivityRequired)
    } else if !g.in_scope {
        Some(ReasonCode::UnsupportedRoute)
    } else if !admit() {
        Some(ReasonCode::RateLimited)
    } else {
        None
    }
}

/// Reads the prompt (WS5b), classes it, applies local policy, and reports the prompt (`native_attempt`).
fn evaluate(shared: &Arc<Shared>, attempt_id: &str, session: u32, client: &ClientProcess) {
    let Some(window) = registry().get(attempt_id).map(|a| a.window) else {
        return;
    };
    let asked = observe::may_open_details();
    let raw = observe::read(
        &shared.paths.broker_exe(),
        session,
        client.pid,
        window,
        asked,
        observe::OBSERVER_TIMEOUT,
    );
    let read_at = now_text(shared);
    let prompt = raw.as_ref().and_then(|r| observe::prompt_of(r, read_at.clone()));
    // The same-file check as the prompt session's user (contract item 87, WS5b review B3).
    let user = observe::session_user(session);
    let requester = user.as_ref().map(|(token, logon_id)| RequesterToken {
        token: token.raw(),
        logon_id,
    });
    let assessed = observe::assess(prompt.as_ref(), &read_at, requester);
    drop(user);
    let (observation, class) = (assessed.observation, assessed.class);
    let now = Instant::now();
    let wall = shared.now().wall;
    let mut redeemed = None;
    let mut core = shared.lock();
    let settings = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.clone())
        .unwrap_or_default();
    // Automatic continuation is not offered until the capability report says the route continues automatically
    // (WS4) and the release path is built (WS5b).
    let auto = false;
    let show = request::evaluate(&settings, observation.kind, class, assessed.reason, auto);
    // Hard denies, the scan and the guardrails apply to every prompt whose file the broker opened (section 11.7).
    let show = match (show, assessed.evidence.as_ref()) {
        (Show::AskReason { auto }, Some(ev)) => {
            let identity = assessed.examined.as_ref().map(|e| e.identity());
            match local_denial(shared, &core, ev, identity) {
                Some(code) => Show::Denied(code),
                None => Show::AskReason { auto },
            }
        }
        (show, _) => show,
    };
    log::info!(
        "{}",
        observe::evaluated_line(
            attempt_id,
            observation.kind,
            class,
            assessed.reason,
            &observe::details_said(raw.as_ref(), asked),
            assessed.examined.is_some(),
            &format!("{show:?}"),
        )
    );
    {
        let mut reg = registry();
        if let Some(a) = reg.get_mut(attempt_id) {
            a.observation = Some(observation);
            a.evidence_class = class;
            a.class_reason = Some(assessed.reason);
            a.prompt = prompt;
            a.evidence = assessed.evidence;
            // An attempt that ended meanwhile keeps no file.
            if a.is_live() {
                a.examined = assessed.examined;
            }
        }
        match show {
            Show::Denied(code) => {
                reg.finish(attempt_id, AttemptState::Canceled, code, show, now);
            }
            Show::AskReason { auto } => {
                // An approval kept for this requester's prompt, after the prompt that asked for it closed (contract
                // 11.6): used now, without a new reason. The local denials above still came first.
                let digest = reg.get(attempt_id).map(prompt_digest);
                redeemed = digest.and_then(|d| reg.redeem(attempt_id, &d, wait_budget(&settings), now, wall));
                if redeemed.is_none() {
                    reg.set_show(attempt_id, Show::AskReason { auto });
                }
            }
            show => {
                reg.set_show(attempt_id, show);
            }
        }
    }
    send_native_attempt(shared, &mut core, attempt_id);
    if let Some(r) = redeemed {
        log::info!(
            "native attempt {attempt_id} uses the approval of request {} (decision {})",
            r.local_id,
            r.decision.decision_id
        );
        send_attempt_of(shared, &mut core, attempt_id, wall);
    }
    drop(core);
    notify();
}

/// The manifest digest of an attempt's prompt as read (section 5.1): the one its request names, and the one a fresh
/// prompt must have to use a kept approval (contract 11.6).
fn prompt_digest(a: &Attempt) -> String {
    let observation = a
        .observation
        .clone()
        .unwrap_or_else(|| request::unread_observation(String::new()));
    let sha256 = a.evidence.as_ref().map(|e| e.sha256.as_str());
    request::manifest(&observation, a.evidence_class, sha256).digest()
}

/// Sends `attempt` for an attempt bound to a decision.
fn send_attempt_of(shared: &Shared, core: &mut Core, attempt_id: &str, now_wall: i64) {
    let grant_s = flow::grant_s(core);
    let body = registry()
        .get(attempt_id)
        .and_then(|a| flow::attempt_body(a, now_wall, grant_s));
    if let Some(body) = body {
        flow::send_attempt(shared, core, &body);
    }
}

/// The managed launch's local evaluation for a native prompt whose file the broker opened (section 11.7, N2), with
/// this broker's facts: see [`native_denial`].
fn local_denial(
    shared: &Shared,
    core: &super::Core,
    ev: &crate::wire::Evidence,
    identity: Option<crate::evidence::FileIdentity>,
) -> Option<ReasonCode> {
    let now = shared.now();
    let facts = LocalFacts {
        policy: core.policy.as_ref(),
        control_halt: core.journal.state().control_halt,
        route_off: shared.route_off(core.policy.as_ref(), kajigger_jit_common::states::Route::NativeUac),
        online: core.online,
        is_vm: shared.platform.is_vm,
        rollback: core.rollback,
        offline_launches: &core.journal.state().offline_launches,
        now: &now,
    };
    native_denial(&facts, ev, identity)
}

/// What the local evaluation of a native prompt needs from the broker.
struct LocalFacts<'a> {
    policy: Option<&'a crate::policy::ActivePolicy>,
    control_halt: bool,
    /// The native route is off here (`Shared::route_off`).
    route_off: bool,
    online: bool,
    is_vm: bool,
    rollback: bool,
    offline_launches: &'a std::collections::BTreeMap<String, u32>,
    now: &'a crate::clock::Now,
}

/// A detection, an isolated device, a hard deny, or a scan guardrail denies a native prompt whose file the broker
/// opened, as they deny a managed launch (section 11.7, N2). Nothing is approved automatically on the native route (C1,
/// rerun ruling item 5): no automatic rule is consulted, so the result is a denial or nothing (pure).
fn native_denial(
    f: &LocalFacts,
    ev: &crate::wire::Evidence,
    identity: Option<crate::evidence::FileIdentity>,
) -> Option<ReasonCode> {
    let input = crate::policy::EvalInput {
        policy: f.policy,
        control_halt: f.control_halt,
        route_off: f.route_off,
        key_approved: false,
        online: f.online,
        is_vm: f.is_vm,
        rollback: f.rollback,
        kind: crate::policy::EvalKind::App,
        evidence: Some(ev),
        scan_identity: identity,
        arguments: &ev.arguments.exact,
        item: None,
        now: f.now,
        arguments_altered: super::ui::arguments_altered(ev),
        technician_only: true,
        convenience: None,
        offline_launches: f.offline_launches,
    };
    match crate::policy::evaluate(&input) {
        crate::policy::Decision::Deny { code, .. } => Some(code),
        crate::policy::Decision::Auto(_) | crate::policy::Decision::Forward => None,
    }
}

/// Serves the connection after `hello` until the provider leaves, the host ends, or the connection fails: the
/// reader on this thread, the `status` waiter beside it, and the prompt's first reading (when the tile may help)
/// beside them, so neither a pending `status` nor the reading delays another request (N12).
fn run(shared: &Arc<Shared>, link: &Conn, opened: &Opened) {
    std::thread::scope(|scope| {
        let id = opened.attempt_id.as_str();
        let waiter = std::thread::Builder::new()
            .name("elevate-status".into())
            .spawn_scoped(scope, || {
                contained(shared, link, id, "status thread", || {
                    status_waiter(shared, link, id, &opened.client)
                })
            });
        if let Err(e) = waiter {
            log::warn!("the elevation pipe could not start its status thread: {e}");
            return;
        }
        // The reading is bounded by the observer's own time limit (`observe::OBSERVER_TIMEOUT`).
        let read = || {
            contained(shared, link, id, "reading", || {
                evaluate(shared, id, opened.session, &opened.client)
            })
        };
        let reading = std::thread::Builder::new()
            .name("elevate-read".into())
            .spawn_scoped(scope, read);
        if reading.is_err() {
            read();
        }
        contained(shared, link, id, "reader", || {
            read_requests(shared, link, id, &opened.client)
        });
        {
            let _reg = registry();
            link.waiter().stop = true;
        }
        notify();
    });
}

/// Reads and answers requests. A `status` that cannot be answered yet goes to the connection's waiter.
fn read_requests(shared: &Arc<Shared>, link: &Conn, attempt_id: &str, client: &ClientProcess) {
    loop {
        if !client.running() {
            return;
        }
        let Ok(body) = link.pipe.read_frame(MAX_FRAME_ELEVATE, IDLE, BODY) else {
            return;
        };
        let id = id_of(&body);
        let Ok(req) = serde_json::from_slice::<ElevRequest>(&body) else {
            link.answer(&error(id, ReasonCode::BadRequest, "The request is not valid."));
            return;
        };
        let response = match req.op {
            ElevOp::Hello { .. } => {
                // One connection, one instance: a second hello ends the connection.
                link.answer(&error(id, ReasonCode::ConsumerUnverified, UNVERIFIED_MESSAGE));
                return;
            }
            ElevOp::Status { after_seq, timeout_ms } => {
                let now = Instant::now();
                let poll = PendingStatus {
                    id,
                    after_seq,
                    deadline: now + Duration::from_millis(u64::from(timeout_ms.min(MAX_STATUS_WAIT_MS))),
                };
                let (at_once, status) = {
                    let mut reg = registry();
                    let attempt = reg.get(attempt_id);
                    let at_once = link.waiter().hand_over(
                        poll,
                        attempt.map(|a| a.seq),
                        attempt.is_some_and(Attempt::is_live),
                        now,
                    );
                    (at_once, current_status(&mut reg, attempt_id))
                };
                notify();
                for p in at_once {
                    if !link.answer(&ElevResponse {
                        status: Some(status.clone()),
                        ..ok(p.id)
                    }) {
                        return;
                    }
                }
                continue;
            }
            ElevOp::Selection { selected } => {
                // Lab 0.1.29: when the user chose or left the tile, next to the observer's reading.
                log::info!(
                    "native attempt {attempt_id}: the tile was {}",
                    if selected { "selected" } else { "left" }
                );
                registry().selection(attempt_id, selected);
                notify();
                ok(id)
            }
            ElevOp::Submit { reason } => submit(shared, id, attempt_id, &reason),
            ElevOp::Release { trigger } => {
                // Section 11.4: the checks, the release, and the credential in this answer only.
                if !flow::release(shared, link, id, attempt_id, trigger, client) {
                    return;
                }
                continue;
            }
            ElevOp::Ack { outcome } => {
                flow::ack(shared, attempt_id, outcome);
                ok(id)
            }
            ElevOp::ReportResult { status, substatus } => {
                log::info!("the elevation prompt reported {status:#x}/{substatus:#x} for attempt {attempt_id}");
                ok(id)
            }
            ElevOp::Bye => {
                link.answer(&ok(id));
                return;
            }
        };
        if !link.answer(&response) {
            return;
        }
    }
}

/// The connection's `status` waiter: answers the pending poll once the tile's status moves past it, at its
/// timeout, or when the attempt ends. Meanwhile it moves requests whose wait budget ran out to "still with IT" and
/// ends the attempt when its host exits. Runs until the reader stops it.
fn status_waiter(shared: &Arc<Shared>, link: &Conn, attempt_id: &str, client: &ClientProcess) {
    loop {
        let expired = registry().tick(Instant::now());
        if !expired.is_empty() {
            wait_expired(shared, &expired);
            notify();
        }
        if !client.running() {
            // The prompt is gone: end the attempt, and the connection, so the reader stops waiting for it.
            flow::instance_left(shared, attempt_id, Left::Host, Some(client));
            closed(shared, attempt_id, ReasonCode::PromptClosed);
            link.fail();
            return;
        }
        let mut reg = registry();
        let now = Instant::now();
        let attempt = reg.get(attempt_id);
        let (due, wait) = {
            let mut waiter = link.waiter();
            if waiter.stop {
                return;
            }
            let due = waiter.take_due(attempt.map(|a| a.seq), attempt.is_some_and(Attempt::is_live), now);
            let wait = waiter.pending.map_or(STATUS_SLICE, |p| {
                STATUS_SLICE.min(p.deadline.saturating_duration_since(now))
            });
            (due, wait)
        };
        if let Some(poll) = due {
            let status = current_status(&mut reg, attempt_id);
            drop(reg);
            // A failed write ends the connection (F14); the reader then stops this thread.
            if !link.answer(&ElevResponse {
                status: Some(status),
                ..ok(poll.id)
            }) {
                return;
            }
            continue;
        }
        let _ = state().changed.wait_timeout(reg, wait);
    }
}

/// `submit`: the user's Yes on a tile that asks for a reason sends the request (section 11.2, step 5). A repeated
/// `submit` (a double Yes), or one at any other phase, sends nothing and gets the current status.
fn submit(shared: &Arc<Shared>, id: u64, attempt_id: &str, reason: &str) -> ElevResponse {
    let Some(reason) = request::clean_reason(reason) else {
        return error(id, ReasonCode::BadRequest, "The reason is too long.");
    };
    let now = Instant::now();
    let mut core = shared.lock();
    let blocked = core
        .work_blocked()
        .map(|(code, _)| code)
        .or((!core.online).then_some(ReasonCode::ConnectivityRequired));
    let settings = core
        .policy
        .as_ref()
        .map(|p| p.policy.settings.clone())
        .unwrap_or_default();
    let budget = wait_budget(&settings);
    let mut reg = registry();
    let Some(a) = reg
        .get(attempt_id)
        .filter(|a| a.is_live() && matches!(a.show, Show::AskReason { .. }))
    else {
        let status = reg.sent_status(attempt_id, now);
        return ElevResponse { status, ..ok(id) };
    };
    if let Some(code) = blocked {
        reg.end(attempt_id, AttemptState::Canceled, code, now);
        let status = reg.sent_status(attempt_id, now);
        drop(reg);
        notify();
        return ElevResponse { status, ..ok(id) };
    }
    let digest = prompt_digest(a);
    let local_id = crate::util::new_uuid();
    let body = request::body(a, &local_id, &digest, &reason, true);
    let stored = serde_json::to_value(&body).is_ok_and(|v| shared.emit(&mut core, up::REQUEST, v));
    if stored {
        reg.sent(attempt_id, &local_id, &digest, true, budget, now);
        if let Some(a) = reg.get_mut(attempt_id) {
            a.requested_at = Some(now_text(shared));
        }
        // The request outlives the prompt (contract 11.6): kept for its pending lifetime.
        let wall = shared.now().wall;
        reg.keep_request(attempt_id, wall + settings.pending_lifetime_s as i64, wall);
        log::info!("native attempt {attempt_id} sent request {local_id}");
    } else {
        reg.end(attempt_id, AttemptState::Canceled, ReasonCode::JournalUnavailable, now);
    }
    let status = reg.sent_status(attempt_id, now);
    drop(reg);
    drop(core);
    notify();
    ElevResponse { status, ..ok(id) }
}

/// The connection ended, the provider said `bye`, or the host process exited: an attempt that has not released and
/// has not ended ends `canceled` (`prompt_closed`), and the server hears of it if it had a request.
fn closed(shared: &Arc<Shared>, attempt_id: &str, reason: ReasonCode) {
    let mut core = shared.lock();
    let ended = {
        let mut reg = registry();
        let releasable = reg.get(attempt_id).is_some_and(|a| a.state != AttemptState::Released);
        releasable && reg.end(attempt_id, AttemptState::Canceled, reason, Instant::now())
    };
    if ended {
        send_update(shared, &mut core, attempt_id, None);
        drop(core);
        notify();
    }
}

/// A session signed out, disconnected, connected again, or changed its user (H12, section 11.4 check 5): every live
/// attempt in it whose session is no longer active with the same user ends `canceled` (`changed_session`), and the
/// server hears of it if it had a request. A released attempt is left to the exchange (section 11.5). The broker's
/// session handler calls this for sign-out, disconnect, and connect events.
pub fn session_changed(shared: &Arc<Shared>, session_id: u32) {
    let now_session = crate::sys::sessions::get(session_id);
    let seen = now_session.as_ref().map(|e| {
        (
            e.state == crate::sys::sessions::ConnectState::Active,
            e.user_sid.as_deref(),
        )
    });
    let mut core = shared.lock();
    let ended: Vec<String> = {
        let mut reg = registry();
        let voided: Vec<String> = reg
            .live_ids()
            .into_iter()
            .filter(|id| reg.get(id).is_some_and(|a| session_ends(a, session_id, seen)))
            .collect();
        let now = Instant::now();
        voided
            .into_iter()
            .filter(|id| reg.end(id, AttemptState::Canceled, ReasonCode::ChangedSession, now))
            .collect()
    };
    for id in &ended {
        log::info!("native attempt {id} ended: session {session_id} is no longer active with the same user");
        send_update(shared, &mut core, id, None);
    }
    drop(core);
    if !ended.is_empty() {
        notify();
    }
    for id in &ended {
        flow::ended(shared, id, ReasonCode::ChangedSession);
    }
}

/// Whether a session change ends attempt `a` (pure): it is in that session, has not released, and the session is no
/// longer active with its requester, the session's user (B4: never the prompt host's own SID, which is LocalSystem).
fn session_ends(a: &Attempt, session_id: u32, seen: Option<(bool, Option<&str>)>) -> bool {
    a.facts.session_id == session_id && a.state != AttemptState::Released && !same_session(&a.requester.sid, seen)
}

/// Whether a session seen as `(active, user SID)` (`None`: it is gone) is still the one an attempt of `user_sid`
/// started in: active, and signed in to by the same user.
fn same_session(user_sid: &str, seen: Option<(bool, Option<&str>)>) -> bool {
    match seen {
        Some((true, Some(now))) => !user_sid.is_empty() && now.eq_ignore_ascii_case(user_sid),
        _ => false,
    }
}

/// An attempt a newer provider instance in the same prompt replaced (section 11.6). WS5b voids a grant it holds and
/// closes its prepared account; a released one is judged by the exchange (section 11.5).
fn superseded(shared: &Shared, core: &mut Core, old: &Attempt) {
    if old.is_live() && old.state != AttemptState::Released {
        send_update(shared, core, &old.attempt_id, None);
    }
}

/// Requests whose wait budget ran out: the request stays open, and the server hears why the tile changed.
fn wait_expired(shared: &Shared, attempt_ids: &[String]) {
    let mut core = shared.lock();
    for id in attempt_ids {
        send_update(shared, &mut core, id, None);
    }
}

/// `attempt_update` for an attempt that sent a request (only those: before a request the server knows the prompt
/// from `native_attempt`), and the requester's UI hears what changed ([`send_ui_updates`]).
fn send_update(shared: &Shared, core: &mut Core, attempt_id: &str, message: Option<String>) {
    let update = {
        let reg = registry();
        reg.get(attempt_id).and_then(|a| {
            Some(AttemptUpdate {
                attempt_id: a.attempt_id.clone(),
                local_id: a.local_id.clone()?,
                state: a.state,
                reason_code: a.reason_code,
                message,
                grant_id: None,
                lease_id: None,
                at: now_text(shared),
            })
        })
    };
    if let Some(Ok(v)) = update.map(serde_json::to_value) {
        shared.emit(core, up::ATTEMPT_UPDATE, v);
    }
    send_ui_updates(shared, core);
}

/// Each native request whose view changed goes to its requester's UI as `request_updated` (WS6 B2): only to that SID
/// and logon session, in its session, as for any request. Sent after each attempt update, after each report of a
/// native lease (`lease::emit_lease`), and every second for the changes no such path reports ([`ui_tick`]). Called
/// with the core lock held and not the registry's (lock order: core, registry).
pub fn send_ui_updates(shared: &Shared, core: &mut Core) {
    let now_wall = shared.now().wall;
    let updates = registry().ui_updates(now_wall, |v| core.native_fields(v));
    for u in updates {
        let owner = Some(super::model::Owner::new(&u.sid, Some(&u.logon_id)));
        let view = u.view;
        shared.ui_event_for(core, u.session_id, owner, EventKind::RequestUpdated, |e| {
            e.request = Some(view);
        });
    }
}

/// Every second: [`send_ui_updates`] for the changes no other path sent yet (a tile's approval, a wait that ran out).
pub fn ui_tick(shared: &Shared) {
    let mut core = shared.lock();
    send_ui_updates(shared, &mut core);
}

/// A native lease's report says it closed (`lease::emit_lease`), `verified` or not: its released attempt ends
/// ([`Registry::lease_closed`]). The caller holds the core lock and not the registry's (lock order: core, registry).
pub fn lease_closed(lease_id: &str, verified: bool) {
    if registry().lease_closed(lease_id, verified, Instant::now()) {
        let how = if verified { "verified" } else { "not verified yet" };
        log::info!("native lease {lease_id} closed ({how}): its attempt ended");
    }
}

/// The UI's view of the request whose lease is `lease_id`, before its lease fields (WS6 B1, `Core::lease_view`). The
/// caller holds the core lock (lock order: core, registry).
pub fn view_for_lease(lease_id: &str) -> Option<RequestView> {
    registry().view_for_lease(lease_id, crate::sys::time::now().wall)
}

/// Whether a prompt's user is one of the module's own temporary accounts (pure; Fable's W5E-L3). Such a session never
/// requests anything, on the elevation pipe as on the UI pipe, so its `hello` is refused before an attempt begins: a
/// QR technician's account is already an administrator and gains nothing, and no request goes out in its name.
fn temp_account_requester(requester: &crate::wire::Requester, temp_sids: &[String]) -> bool {
    temp_sids.iter().any(|s| s.eq_ignore_ascii_case(&requester.sid))
}

/// `native_attempt` for a verified prompt, once its first phase is known.
fn send_native_attempt(shared: &Shared, core: &mut Core, attempt_id: &str) {
    let body = {
        let reg = registry();
        let Some(a) = reg.get(attempt_id) else { return };
        request::native_attempt(a, now_text(shared))
    };
    if let Ok(v) = serde_json::to_value(body) {
        shared.emit(core, up::NATIVE_ATTEMPT, v);
    }
}

/// Reports a refused `hello` as a warning event (section 3.4), at most [`MAX_REFUSED_EVENTS`] in
/// [`REFUSED_EVENT_WINDOW`]; every refusal is logged.
fn refused(shared: &Shared, verdict: &consumer::Verdict) {
    let failed = verdict.failed_names();
    log::warn!(
        "the elevation pipe refused process {} ({}): failed checks {:?}",
        verdict.facts.pid,
        verdict.facts.image,
        failed
    );
    if !admit_report(&state().refused_events, Instant::now()) {
        return;
    }
    let mut core = shared.lock();
    shared.report_event(
        &mut core,
        "native_consumer_refused",
        "warning",
        "A process that is not the Windows elevation prompt used the elevation pipe; it was refused.",
        request::refused_event(verdict.facts.pid, &verdict.facts.image, &failed),
    );
}

/// The server moved a request (contract 1 `request_state`). Returns whether it was a native request. A request that
/// ends (denied, expired, canceled, superseded, failed) ends its live attempts that have not released; the tile says
/// so (B1).
pub fn on_request_state(shared: &Arc<Shared>, body: &RequestStateBody) -> bool {
    let expires_at = body.expires_at.as_deref().and_then(crate::util::parse_unix);
    let wall = shared.now().wall;
    let (ids, known) = {
        let mut reg = registry();
        let ids: Vec<String> = reg
            .by_local_id(&body.local_id)
            .iter()
            .map(|a| a.attempt_id.clone())
            .collect();
        // A request kept after its prompt closed (contract 11.6) is the native route's too. Joined local IDs share
        // the server's request ID (W5LA-L1).
        reg.request_seen(&body.local_id, body.request_id);
        let known = reg.request_state(&body.local_id, &body.state, expires_at, wall);
        (ids, known)
    };
    if ids.is_empty() {
        return known;
    }
    let code = body
        .reason_code
        .as_deref()
        .and_then(|c| serde_json::from_value::<ReasonCode>(json!(c)).ok());
    let end = match body.state.as_str() {
        "denied" => Some((Show::NotApproved, code.unwrap_or(ReasonCode::PolicyDenied))),
        "expired" => Some((Show::Ended(ReasonCode::ApprovalExpired), ReasonCode::ApprovalExpired)),
        "canceled" | "superseded" | "failed" => {
            let c = code.unwrap_or(ReasonCode::StaleAttempt);
            Some((Show::Ended(c), c))
        }
        _ => None,
    };
    if let Some((show, code)) = end {
        end_attempts(shared, &ids, code, Some(&show));
    }
    true
}

/// The server's `decision` for a request. Returns whether it was a native request: one a live attempt carries, or one
/// kept after its prompt closed (contract 11.6); any other is left to the core, which ignores it. An approval moves on
/// in WS5b (`attempt`, then a `native_release` grant). One that no live attempt can use is kept with the request: a
/// prompt already open at the Reason form for the same requester and digest uses it now, and otherwise the user is told
/// to start the program again (`native_retry`). A decision that can no longer be used ends the attempts that have not
/// released (B1: it turns `spent` after every good release) and forgets the request.
pub fn on_decision(shared: &Arc<Shared>, decision: &Decision) -> bool {
    let wall = shared.now().wall;
    let route = registry().decision(decision, wall);
    match route {
        DecisionRoute::Unknown => return false,
        DecisionRoute::Ended(ids) => {
            if ids.is_empty() {
                log::info!(
                    "the approval of native request {} ended ({:?}) with no prompt using it",
                    decision.local_id,
                    decision.state
                );
            }
            end_attempts(shared, &ids, ended_reason(decision.reason_code), None);
        }
        DecisionRoute::Approved => {
            flow::on_approved(shared, decision);
            after_approval(shared, decision, wall);
        }
    }
    true
}

/// A usable approval after its own attempts went on ([`Registry::after_approval`]): a prompt already open at the
/// Reason form for the same requester, class and digest uses it now (the user started the program again before the
/// approval came), its tile back to "Checking with IT..." and a later `submit` sending nothing; otherwise the
/// requester may be told to start the program again. The halt and the connection are read again first, as `submit`
/// reads them (W5LA-N5).
fn after_approval(shared: &Arc<Shared>, decision: &Decision, wall: i64) {
    let mut core = shared.lock();
    let gate_open = core.work_blocked().is_none() && core.online;
    let budget = wait_budget(
        &core
            .policy
            .as_ref()
            .map(|p| p.policy.settings.clone())
            .unwrap_or_default(),
    );
    let next = registry().after_approval(decision, gate_open, budget, Instant::now(), wall, prompt_digest);
    if let Some((attempt_id, r)) = next.redeemed {
        log::info!(
            "native attempt {attempt_id}, open at the Reason form, uses the approval of request {} (decision {})",
            r.local_id,
            r.decision.decision_id
        );
        // The server links the prompt to the request it now uses, then hears its `attempt`.
        send_native_attempt(shared, &mut core, &attempt_id);
        send_attempt_of(shared, &mut core, &attempt_id, wall);
        drop(core);
        notify();
        return;
    }
    drop(core);
    if let Some(r) = next.retry {
        send_retry(shared, &r);
    }
}

/// Every second: a `native_retry` that [`Registry::after_approval`] held back while the broker was halted or offline
/// goes out once neither holds (W5LA2-N1).
pub fn tell_held_back(shared: &Arc<Shared>) {
    let wall = shared.now().wall;
    let retries = {
        let core = shared.lock();
        let mut reg = registry();
        if !reg.has_held_back() || core.work_blocked().is_some() || !core.online {
            return;
        }
        reg.held_back_retries(wall)
    };
    for r in retries {
        send_retry(shared, &r);
    }
}

/// Tells the requester that an approval came after its prompt closed (contract 11.6 `native_retry`): start the program
/// again and choose "Request access from IT". The event carries the approved request's view, which says until when.
fn send_retry(shared: &Arc<Shared>, r: &Retry) {
    log::info!(
        "native request {} was approved after its prompt closed; it can be used until {}",
        r.view.request_id,
        r.view.approval_expires_at.as_deref().unwrap_or("its approval ends")
    );
    let mut core = shared.lock();
    let owner = Some(super::model::Owner::new(&r.sid, Some(&r.logon_id)));
    let view = r.view.clone();
    shared.ui_event_for(&mut core, r.session_id, owner, EventKind::NativeRetry, |e| {
        e.request = Some(view);
    });
}

/// Why an ended decision ends its attempts (C17): the server's own reason, so a revoke, a hold or a halt is shown and
/// reported as itself. Without one, or with one this broker does not know (read as `internal`), `approval_expired`
/// as before.
fn ended_reason(reason: Option<ReasonCode>) -> ReasonCode {
    reason
        .filter(|c| *c != ReasonCode::Internal)
        .unwrap_or(ReasonCode::ApprovalExpired)
}

/// The server ended or moved an attempt (`attempt_state`). Returns whether it was a native attempt.
pub fn on_attempt_state(shared: &Arc<Shared>, body: &AttemptStateBody) -> bool {
    if registry().get(&body.attempt_id).is_none() {
        return false;
    }
    let state: AttemptState = body.state.into();
    let reason = body.reason_code.unwrap_or(ReasonCode::StaleAttempt);
    let mut core = shared.lock();
    let ended = {
        let mut reg = registry();
        reg.get(&body.attempt_id)
            .is_some_and(|a| a.state != AttemptState::Released)
            && reg.end(&body.attempt_id, state, reason, Instant::now())
    };
    if ended {
        send_update(shared, &mut core, &body.attempt_id, None);
    }
    drop(core);
    notify();
    if ended {
        flow::ended(shared, &body.attempt_id, reason);
    }
    true
}

/// A verified `native_release` grant (WS3's `server::on_grant`): see `flow::on_grant`.
pub fn on_grant(shared: &Arc<Shared>, checked: crate::grant::Checked) {
    flow::on_grant(shared, checked);
}

/// The live attempts, as `(attempt_id, prompt_id, state)`, for the broker's status report.
#[allow(dead_code)] // For the broker's status report (WS3 has no caller yet; see the WS5 hand-over).
pub fn live_attempts() -> Vec<(String, String, AttemptState)> {
    let reg = registry();
    reg.live_ids()
        .into_iter()
        .filter_map(|id| {
            reg.get(&id)
                .map(|a| (a.attempt_id.clone(), a.prompt_id.clone(), a.state))
        })
        .collect()
}

/// The UI's list of one user's native requests (WS3 seam 8, `ui::native_views`): see [`Registry::views`]. The caller
/// may hold the core lock (lock order: core, registry).
pub fn views_for(user_sid: &str, logon_id: u64) -> Vec<RequestView> {
    registry().views(user_sid, logon_id, crate::sys::time::now().wall)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fable's W5E-L3: a prompt in a session of the module's own temporary accounts is refused at `hello`; any other
    /// user's prompt goes on.
    #[test]
    fn a_temporary_account_s_prompt_is_refused() {
        // W5G-N2: the event's text is one sentence, with no run of spaces from a joined line.
        assert!(!TEMP_ACCOUNT_EVENT.contains("  ") && TEMP_ACCOUNT_EVENT.ends_with("access."));
        let requester = |sid: &str| crate::wire::Requester {
            sid: sid.into(),
            name: "itkjjit_0a1b2c3d".into(),
            logon_id: "0x0000000000a1b2c3".into(),
            session_id: 2,
        };
        let temp = vec!["S-1-5-21-1-2-3-1005".to_string()];
        assert!(temp_account_requester(&requester("S-1-5-21-1-2-3-1005"), &temp));
        assert!(
            temp_account_requester(&requester("s-1-5-21-1-2-3-1005"), &temp),
            "any case"
        );
        assert!(!temp_account_requester(&requester("S-1-5-21-1-2-3-1001"), &temp));
        assert!(!temp_account_requester(&requester("S-1-5-21-1-2-3-1005"), &[]));
    }

    /// The digest a request names and a kept approval is matched by is one function of the prompt as read (contract
    /// 11.6): battery S1.2's request 4 (cmd.exe, displayed, no path or command line, kind unknown) had
    /// `bae46ddc...7102`, and a fresh prompt read the same way, at another time, has it too.
    #[test]
    fn a_prompt_digest_is_the_one_its_request_names() {
        use kajigger_jit_common::states::EvidenceClass;
        let mut r = Registry::default();
        let id = r
            .begin(
                attempts::tests::hello("i1", 4242, 1),
                Instant::now(),
                attempts::tests::ids(),
            )
            .unwrap()
            .attempt_id;
        let unread = prompt_digest(r.get(&id).unwrap());
        assert_eq!(
            unread,
            request::manifest(
                &request::unread_observation("2026-12-09T01:00:00Z".into()),
                EvidenceClass::Unidentified,
                None
            )
            .digest(),
            "nothing read: unidentified, kind unknown"
        );
        let mut o = request::unread_observation("2026-12-09T01:16:10Z".into());
        o.program_name = Some("Windows Command Processor".into());
        o.publisher = Some("Microsoft Windows".into());
        o.publisher_verified = Some(true);
        let a = r.get_mut(&id).unwrap();
        a.observation = Some(o.clone());
        a.evidence_class = EvidenceClass::Displayed;
        let lab = "bae46ddc57a04a3bf856b07b576925eae403a2e0844c896506a927ea00047102";
        assert_eq!(prompt_digest(r.get(&id).unwrap()), lab);
        o.read_at = "2026-12-09T01:21:45Z".into();
        r.get_mut(&id).unwrap().observation = Some(o.clone());
        assert_eq!(
            prompt_digest(r.get(&id).unwrap()),
            lab,
            "the time of the reading is not in it"
        );
        o.arguments = Some(crate::wire::ArgumentsEvidence {
            exact: "/k".into(),
            ..Default::default()
        });
        r.get_mut(&id).unwrap().observation = Some(o);
        assert_ne!(prompt_digest(r.get(&id).unwrap()), lab, "a command line shown is in it");
    }

    /// H12: an attempt keeps its session only while it is active with the same user.
    #[test]
    fn a_session_is_the_same_only_while_active_with_the_same_user() {
        let user = "S-1-5-21-1-2-3-1001";
        assert!(same_session(user, Some((true, Some(user)))));
        assert!(same_session(user, Some((true, Some("s-1-5-21-1-2-3-1001")))));
        assert!(!same_session(user, Some((false, Some(user)))), "disconnected");
        assert!(
            !same_session(user, Some((true, Some("S-1-5-21-1-2-3-1002")))),
            "another user"
        );
        assert!(!same_session(user, Some((true, None))), "signed out");
        assert!(!same_session(user, None), "gone");
        assert!(!same_session("", Some((true, Some("")))), "an attempt without a user");
    }

    /// B4: a session event ends an attempt only when the session's user is no longer its requester; the prompt host's
    /// own SID (the verified `consent.exe` runs as LocalSystem) is never what is compared.
    #[test]
    fn a_session_event_ends_only_attempts_whose_user_left() {
        let mut r = Registry::default();
        let id = r
            .begin(
                attempts::tests::hello("i1", 4242, 1),
                Instant::now(),
                attempts::tests::ids(),
            )
            .unwrap()
            .attempt_id;
        let a = r.get(&id).unwrap();
        assert_eq!(a.facts.user_sid, "S-1-5-18", "the host's own SID");
        let (user, session) = (a.requester.sid.clone(), a.facts.session_id);
        assert!(
            !session_ends(a, session, Some((true, Some(&user)))),
            "a lock or an unlock changes nothing"
        );
        assert!(session_ends(a, session, Some((false, Some(&user)))), "disconnected");
        assert!(
            session_ends(a, session, Some((true, Some("S-1-5-21-1-2-3-1002")))),
            "another user"
        );
        assert!(session_ends(a, session, None), "signed out");
        assert!(!session_ends(a, session + 1, None), "another session");
        r.get_mut(&id).unwrap().state = AttemptState::Released;
        assert!(
            !session_ends(r.get(&id).unwrap(), session, None),
            "a released attempt is the exchange's"
        );
    }

    /// A released attempt and a waiting one, both for request `L1`.
    fn released_and_waiting() -> (Registry, String, String) {
        let mut r = Registry::default();
        let now = Instant::now();
        let released = r
            .begin(attempts::tests::hello("i1", 4242, 1), now, attempts::tests::ids())
            .unwrap()
            .attempt_id;
        let mut n = 100;
        let waiting = r
            .begin(attempts::tests::hello("i2", 5151, 2), now, move || {
                n += 1;
                format!("id-{n}")
            })
            .unwrap()
            .attempt_id;
        for id in [&released, &waiting] {
            r.set_show(id, Show::AskReason { auto: false });
            r.sent(id, "L1", "d", true, Duration::from_secs(100), now);
        }
        r.get_mut(&released).unwrap().state = AttemptState::Released;
        (r, released, waiting)
    }

    /// After a late frame the released attempt is still released and live, so its lease still hears of a new
    /// instance, the host's end, and the host living on (N16).
    fn the_lease_still_hears(r: &Registry, released: &str) {
        let a = r.get(released).unwrap();
        assert_eq!(a.state, AttemptState::Released);
        assert!(a.is_live());
        let released = a.state == AttemptState::Released;
        assert_eq!(
            flow::left_action(released, Left::Host, false),
            flow::LeftAction::HostEnded
        );
        assert_eq!(
            flow::left_action(released, Left::Replaced, true),
            flow::LeftAction::NewInstance
        );
        assert_eq!(
            flow::left_action(released, Left::Instance, true),
            flow::LeftAction::WatchHost
        );
        assert_eq!(
            flow::left_action(released, Left::Instance, false),
            flow::LeftAction::HostEnded
        );
    }

    /// B1: the `decision` turns `spent` after every good release; it ends only the attempts that have not released.
    #[test]
    fn a_spent_decision_after_the_release_leaves_the_attempt_released() {
        let (mut r, released, waiting) = released_and_waiting();
        let ids: Vec<String> = r.by_local_id("L1").iter().map(|a| a.attempt_id.clone()).collect();
        assert_eq!(ids.len(), 2);
        let ended = end_unreleased(&mut r, &ids, ReasonCode::ApprovalExpired, None, Instant::now());
        assert_eq!(ended, vec![waiting.clone()]);
        assert_eq!(r.get(&waiting).unwrap().state, AttemptState::Canceled);
        the_lease_still_hears(&r, &released);
        // Before the release the same frame abandons the prepared lease.
        assert_eq!(
            flow::left_action(false, Left::Host, false),
            flow::LeftAction::Abandon(ReasonCode::PromptClosed)
        );
    }

    /// C17: an ended decision ends its attempts with the server's reason, so a revoke or a hold is shown and reported
    /// as itself; with none, or one this broker does not know, `approval_expired` as before.
    #[test]
    fn an_ended_decision_ends_its_attempts_with_the_servers_reason() {
        for code in [
            ReasonCode::NativeRouteHeld,
            ReasonCode::PolicyDenied,
            ReasonCode::Halted,
            ReasonCode::ExpiredGrant,
            ReasonCode::UpdateRequired,
        ] {
            assert_eq!(ended_reason(Some(code)), code);
        }
        assert_eq!(ended_reason(None), ReasonCode::ApprovalExpired);
        let unknown: ReasonCode = serde_json::from_value(json!("a_code_from_a_newer_server")).unwrap();
        assert_eq!(unknown, ReasonCode::Internal);
        assert_eq!(ended_reason(Some(unknown)), ReasonCode::ApprovalExpired);
        // The waiting attempt ends with it and the tile says so; the released one is left alone (B1).
        let (mut r, released, waiting) = released_and_waiting();
        let ids = vec![released.clone(), waiting.clone()];
        let code = ended_reason(Some(ReasonCode::NativeRouteHeld));
        assert_eq!(
            end_unreleased(&mut r, &ids, code, None, Instant::now()),
            vec![waiting.clone()]
        );
        let a = r.get(&waiting).unwrap();
        assert_eq!(a.reason_code, Some(ReasonCode::NativeRouteHeld));
        assert_eq!(a.status().phase, kajigger_jit_common::elevate::TilePhase::Ended);
        the_lease_still_hears(&r, &released);
    }

    /// B1: a `request_state` that ends the request after the release leaves the released attempt alone.
    #[test]
    fn a_request_that_ends_after_the_release_leaves_the_attempt_released() {
        let (mut r, released, waiting) = released_and_waiting();
        let ids = vec![released.clone(), waiting.clone()];
        let show = Show::Ended(ReasonCode::StaleAttempt);
        let ended = end_unreleased(&mut r, &ids, ReasonCode::StaleAttempt, Some(&show), Instant::now());
        assert_eq!(ended, vec![waiting]);
        the_lease_still_hears(&r, &released);
    }

    /// B1 and B6: a thread of the connection that fails after the release ends nothing that released.
    #[test]
    fn a_failed_thread_after_the_release_leaves_the_attempt_released() {
        let (mut r, released, waiting) = released_and_waiting();
        let now = Instant::now();
        assert!(end_unreleased(&mut r, std::slice::from_ref(&released), ReasonCode::Internal, None, now).is_empty());
        the_lease_still_hears(&r, &released);
        assert_eq!(
            end_unreleased(&mut r, std::slice::from_ref(&waiting), ReasonCode::Internal, None, now),
            vec![waiting.clone()]
        );
    }

    /// F10: the pipe comes once the route is certified, at start or later, and goes at the first look that finds it
    /// not certified; a registration goes only after the route was not certified twice in a row, and never comes back
    /// from the broker; a failed clear of the install state is tried again.
    #[test]
    fn the_route_watch_serves_while_certified_and_unregisters_after_two_misses() {
        use RouteState::*;
        let none = RouteSteps::default();
        let serve = RouteSteps { serve: true, ..none };
        let mut w = RouteWatch::default();
        assert_eq!(w.step(Unsupported, true), none, "one miss is not enough");
        assert_eq!(w.step(Certified, true), serve);
        w.serving = true;
        assert_eq!(w.step(Certified, true), none);
        assert_eq!(
            w.step(Off, true),
            RouteSteps { stop: true, ..none },
            "the pipe goes at the first miss"
        );
        assert!(!w.serving);
        assert_eq!(
            w.step(Handoff, true),
            RouteSteps {
                unregister: true,
                ..none
            }
        );
        assert_eq!(
            w.step(Unsupported, true),
            RouteSteps {
                unregister: true,
                ..none
            },
            "tried again while it stays"
        );
        assert_eq!(w.step(Unsupported, false), none);
        w.clear_pending = true;
        assert_eq!(
            w.step(Unsupported, false),
            RouteSteps {
                clear_state: true,
                ..none
            },
            "a failed clear is tried again"
        );
        // Certified again: the pipe is served again; registering stays with `install` and `repair`.
        assert_eq!(w.step(Certified, false), serve);
        assert_eq!(w.misses, 0);

        let mut w = RouteWatch::default();
        assert_eq!(w.step(Unsupported, false), none);
        assert_eq!(w.step(Unsupported, false), none);
        assert_eq!(
            w.step(Certified, false),
            serve,
            "a route certified after start gets its pipe"
        );
    }

    #[test]
    fn refused_reports_are_capped_per_window() {
        let times = Mutex::new(VecDeque::new());
        let t0 = Instant::now();
        for _ in 0..MAX_REFUSED_EVENTS {
            assert!(admit_report(&times, t0));
        }
        assert!(!admit_report(&times, t0 + Duration::from_secs(1)));
        assert!(!admit_report(
            &times,
            t0 + REFUSED_EVENT_WINDOW - Duration::from_millis(1)
        ));
        assert!(admit_report(&times, t0 + REFUSED_EVENT_WINDOW));
    }

    /// A fact that keeps changing back and forth: the reports stop at the limit, and go on once the window has room.
    #[test]
    fn changed_reports_are_capped_per_hour() {
        let mut times = VecDeque::new();
        let t0 = Instant::now();
        for i in 0..MAX_REPORTS as u32 {
            assert!(admit(
                &mut times,
                t0 + ROUTE_CHECK_EVERY * i,
                MAX_REPORTS,
                REPORT_WINDOW
            ));
        }
        let later = t0 + ROUTE_CHECK_EVERY * MAX_REPORTS as u32;
        assert!(!admit(&mut times, later, MAX_REPORTS, REPORT_WINDOW));
        assert!(admit(&mut times, t0 + REPORT_WINDOW, MAX_REPORTS, REPORT_WINDOW));
        assert!(
            !admit(&mut times, t0 + REPORT_WINDOW, MAX_REPORTS, REPORT_WINDOW),
            "one left the window, one came in"
        );
    }

    fn open() -> Gate {
        Gate {
            route: RouteState::Certified,
            blocked: None,
            policy: true,
            key_approved: true,
            watch_live: true,
            online: true,
            in_scope: true,
        }
    }

    #[test]
    fn the_hello_gate_in_order_and_the_start_counted_last() {
        assert_eq!(gate(&open(), || true), None);
        assert_eq!(gate(&open(), || false), Some(ReasonCode::RateLimited));
        let never = || -> bool { panic!("a start is counted only when everything else passed") };
        for (g, want) in [
            (
                Gate {
                    route: RouteState::Unsupported,
                    ..open()
                },
                ReasonCode::UnsupportedRoute,
            ),
            (
                Gate {
                    route: RouteState::Off,
                    blocked: Some(ReasonCode::Halted),
                    ..open()
                },
                ReasonCode::UnsupportedRoute,
            ),
            (
                Gate {
                    blocked: Some(ReasonCode::Halted),
                    online: false,
                    ..open()
                },
                ReasonCode::Halted,
            ),
            (
                Gate {
                    policy: false,
                    ..open()
                },
                ReasonCode::EnforcementUnavailable,
            ),
            (
                Gate {
                    key_approved: false,
                    ..open()
                },
                ReasonCode::EnforcementUnavailable,
            ),
            (
                Gate {
                    watch_live: false,
                    online: false,
                    ..open()
                },
                ReasonCode::EnforcementUnavailable,
            ),
            (
                Gate {
                    online: false,
                    in_scope: false,
                    ..open()
                },
                ReasonCode::ConnectivityRequired,
            ),
            (
                Gate {
                    in_scope: false,
                    ..open()
                },
                ReasonCode::UnsupportedRoute,
            ),
        ] {
            assert_eq!(gate(&g, never), Some(want));
        }
    }

    /// `enforcement_unavailable` covers four checks; the log names the one that failed.
    #[test]
    fn the_log_names_what_stood_in_the_way() {
        let code = ReasonCode::EnforcementUnavailable;
        let watch = Gate {
            watch_live: false,
            ..open()
        };
        assert!(watch.why(code).starts_with("the process-creation watch is not live"));
        let both = Gate {
            policy: false,
            key_approved: false,
            ..open()
        };
        assert_eq!(both.why(code), "no policy, the broker key is not approved");
        let draining = Gate {
            blocked: Some(code),
            watch_live: false,
            ..open()
        };
        assert_eq!(draining.why(code), "the broker takes no new work");
        let off = Gate {
            route: RouteState::Off,
            ..open()
        };
        assert_eq!(off.why(ReasonCode::UnsupportedRoute), "the route is Off");
        let far = Gate {
            in_scope: false,
            ..open()
        };
        assert_eq!(
            far.why(ReasonCode::UnsupportedRoute),
            "the prompt is outside the certified scope"
        );
        assert_eq!(
            open().why(ReasonCode::RateLimited),
            "too many prompts started in this session"
        );
    }

    #[test]
    fn the_wait_budget_is_the_smaller_of_the_setting_and_the_prompt_limit() {
        let limit = Duration::from_secs(122);
        let mut s = Settings::default();
        assert_eq!(wait_budget_for(&s, limit), Duration::from_secs(100), "the default");
        s.native_wait_s = 3600;
        assert_eq!(
            wait_budget_for(&s, limit),
            Duration::from_secs(NATIVE_WAIT_MAX_S),
            "the server's maximum"
        );
        s.native_wait_s = 30;
        assert_eq!(wait_budget_for(&s, limit), Duration::from_secs(30));
        s.native_wait_s = 105;
        assert_eq!(
            wait_budget_for(&s, Duration::from_secs(90)),
            Duration::from_secs(90),
            "a row whose prompt closes sooner"
        );
    }

    fn poll(id: u64, after_seq: u64, deadline: Instant) -> PendingStatus {
        PendingStatus {
            id,
            after_seq,
            deadline,
        }
    }

    #[test]
    fn a_status_poll_waits_only_for_its_own_answer() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut w = Waiter::default();

        // Nothing new yet: the poll waits, and nothing is answered at once.
        assert_eq!(w.hand_over(poll(1, 3, later), Some(3), true, now), []);
        assert_eq!(w.take_due(Some(3), true, now), None);
        // The status moved past it.
        assert_eq!(w.take_due(Some(4), true, now), Some(poll(1, 3, later)));
        assert_eq!(w.pending, None);
        // Answered only once.
        assert_eq!(w.take_due(Some(5), true, now), None);

        // Its time is up.
        w.hand_over(poll(2, 4, later), Some(4), true, now);
        assert_eq!(w.take_due(Some(4), true, later), Some(poll(2, 4, later)));
        // The attempt ended, or is gone.
        w.hand_over(poll(3, 4, later), Some(4), true, now);
        assert_eq!(w.take_due(Some(4), false, now), Some(poll(3, 4, later)));
        w.hand_over(poll(4, 4, later), Some(4), true, now);
        assert_eq!(w.take_due(None, false, now), Some(poll(4, 4, later)));
    }

    #[test]
    fn a_due_poll_is_answered_at_once_and_a_replaced_one_is_not_left_unanswered() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut w = Waiter::default();
        // Already past `after_seq`, or no wait asked for: answered at once, nothing left pending.
        assert_eq!(w.hand_over(poll(1, 2, later), Some(3), true, now), [poll(1, 2, later)]);
        assert_eq!(w.hand_over(poll(2, 3, now), Some(3), true, now), [poll(2, 3, now)]);
        assert_eq!(w.pending, None);
        // A second poll while one waits: the older one is answered at once, the newer one waits.
        w.hand_over(poll(3, 3, later), Some(3), true, now);
        assert_eq!(w.hand_over(poll(4, 3, later), Some(3), true, now), [poll(3, 3, later)]);
        assert_eq!(w.pending, Some(poll(4, 3, later)));
    }

    /// A native prompt whose file was opened meets the managed launch's denials, and an automatic rule that matches
    /// its file never approves it (section 11.7, C1).
    #[test]
    fn a_native_file_meets_the_local_denials_and_no_automatic_rule() {
        use crate::policy::tests::{active, evidence, now, policy_json, NO_LAUNCHES};
        let n = now();
        let mut v = policy_json(10);
        v["auto_rules"] = serde_json::json!([{ "id": "r-1", "revision": 2, "kind": "app",
            "routes": ["managed_launch", "native_uac"],
            "match": { "sha256": ["aa"], "arguments_exact": "" }, "max_s": 900 }]);
        let p = active(v.clone());
        // The same file as a managed launch is approved by the rule; the native prompt is not.
        let ev = evidence("aa");
        let as_launch = crate::policy::EvalInput {
            policy: Some(&p),
            control_halt: false,
            route_off: false,
            key_approved: true,
            online: true,
            is_vm: false,
            rollback: false,
            kind: crate::policy::EvalKind::App,
            evidence: Some(&ev),
            scan_identity: None,
            arguments: "",
            item: None,
            now: &n,
            arguments_altered: false,
            technician_only: false,
            convenience: None,
            offline_launches: &NO_LAUNCHES,
        };
        assert!(matches!(
            crate::policy::evaluate(&as_launch),
            crate::policy::Decision::Auto(_)
        ));
        let facts = |p| LocalFacts {
            policy: Some(p),
            control_halt: false,
            route_off: false,
            online: true,
            is_vm: false,
            rollback: false,
            offline_launches: &NO_LAUNCHES,
            now: &n,
        };
        assert_eq!(native_denial(&facts(&p), &ev, None), None, "a technician decides");

        v["hard_denies"] = serde_json::json!([{ "id": "bl-1", "match": { "sha256": ["aa"] } }]);
        let denied = active(v);
        assert_eq!(
            native_denial(&facts(&denied), &ev, None),
            Some(ReasonCode::PolicyDenied)
        );

        let mut detected = evidence("aa");
        detected.scan.result = crate::wire::scan_result::DETECTED.into();
        assert_eq!(
            native_denial(&facts(&p), &detected, None),
            Some(ReasonCode::MalwareDetected)
        );
    }
}
