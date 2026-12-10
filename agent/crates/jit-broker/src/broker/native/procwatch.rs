//! Process creation for the native route (contract section 11.5, gate review H26, W3V2-M1/M2/L4, WS5b review W1 to
//! W9, delta review D1 to D6, wiring review X1, X2, X4, X5, X7, delta review of 27f5af3 Y1, Y2 and N1 to N4, decision
//! 77, the lab's W5 finding). WS5b.
//!
//! WMI's process-start trace (`Win32_ProcessStartTrace`) reports every process Windows creates, with the new process's
//! user SID and the event's time (`TIME_CREATED`), as it starts. The broker reads it instead of sweeping the process
//! list, so a program that ends within milliseconds is still noticed. One reader thread watches for the whole route
//! ([`start`], while the elevation pipe is served), and it only reads (D4). A start that may be a native lease's
//! account's is opened at once, so its process ID cannot pass to another process, and handed, in the order WMI gives
//! them, to one worker thread: by the notice's SID, or, for a notice with no SID, unless the opened process's token
//! names another user (W3V2-L4: a process whose user cannot be read goes to WS3, which decides). The worker passes it
//! to WS3's first-process check (`sidlease::on_first_process`) with the notice's `TIME_CREATED` unchanged as the
//! creation time (D2, X1): WS3 takes the process it finds as the noticed one only when it was created within its
//! window of that time (`procs::created_near`). The worker may block through a mismatch's closure while the reader
//! keeps reading. While a query is open the reader never takes the broker's core lock: it matches starts against the
//! accounts the worker last read ([`refresh`]); only after a query closed does its thread take that lock, to report a
//! failed revert (W5V4-N3). Other users' processes are opened only when their notice carries no SID.
//!
//! The route counts on this watch: `sidlease::prepare` and `release` refuse a native lease once WS3's deadline
//! (`Shared::renew_process_watch`) has passed, and only a canary renews it (D1). Every [`CANARY_EVERY`], whatever the
//! traffic, the reader creates a process of its own: the broker's program as LocalService, created suspended and
//! ended before any of its code runs. The trace names the creating thread's user (lab, VM 165), so the canary is
//! created the way AppInfo creates an elevated program: by a thread of its own that impersonates LocalService for that
//! call only and always reverts; a revert that fails ends the watch for this broker run ([`CanaryUser`]). Its notice is
//! the one with its process ID and a `TIME_CREATED` within WS3's window of its own creation time (X5: a queued notice
//! of an earlier process with that ID does not answer). That notice renews the watch for [`LIVE_FOR`] only when it
//! carries LocalService's SID, which shows that a notice names the user a process was created as, the property the
//! route relies on for the lease account (W5; the broker itself runs as SYSTEM), and arrived within [`MAX_DELAY`] of
//! the creation (D5); the time tie also proves, on each device, the window WS3 applies to every first process (X1). Any
//! sign that notices are lost or late clears the watch at once, and only the next good canary renews it: a late
//! canary or one naming another user, a notice with the canary's ID but another time, WMI reporting dropped events
//! (`__EventDroppedEvent`), a worker stuck on one notice for [`WORKER_STUCK`], a first-process check that panicked
//! (its notice is lost, Y1), a start that may be an account's but has no process ID (N2). The one exception is a
//! canary whose notice cannot be tied by time while the wall clock changed lately (decision 77,
//! `Shared::clock_changed_lately`; the reader takes a clock reading at each canary): its stamp and its creation time
//! may lie on two sides of the change, so it is no answer, neither proof nor loss, and the deadline decides. A canary
//! not seen within [`CANARY_WAIT`], a failed read, or a panic also opens the query again with a new canary. A reader
//! that died or hangs renews nothing, so the route lapses by itself at the deadline. Each release asks for a canary as
//! it begins and collects the answer after its reread ([`ask`], [`proven`]: W1, X4). That canary goes out at once,
//! even while another is awaited, which stays awaited and judged (decision 86 with D86-1, below). When the route
//! stops, the watch
//! runs on until the last native lease has closed (X7). The canaries' delays and `TIME_CREATED` offsets are logged
//! for the lab (W6). Reading the trace and logging on LocalService need SYSTEM, which the broker is.
//!
//! The timing values come from the lab (W6): canaries took up to about 3.0 s there, so a notice may arrive up to
//! [`MAX_DELAY`] (4 s, at first 2 s) after its canary's creation and still renew, for [`LIVE_FOR`] (8 s, at first 6 s).
//! That is a trade. A notice that arrives later than before is still accepted, so the route stays open on a trace
//! that runs up to 4 s behind, and an account's first process may run that long before its notice is judged. A watch
//! that stops delivering is detected after [`LIVE_FOR`] rather than 6 s: `prepare` can go on that much longer on a
//! stopped watch. A release does not rest on the deadline alone; it still needs its own canary, created after it
//! began and noticed in time (W1).
//!
//! A release waits for its canary only within its own window, below the provider's 5 s on the prompt's thread
//! (`flow::CANARY_WINDOW`, about 3.5 s from the ask). Waiting for a canary already awaited and then its own could take
//! twice [`MAX_DELAY`], so a release's canary supersedes the waiting, not the judging (decision 86 with D86-1): it goes
//! out at once beside the one awaited, answers every ask made before its creation (releases that ask together share
//! it), and the release waits only for it. The canary it went out beside stays awaited and is judged as any canary:
//! late, naming another user or stamped at another time, it clears the watch; on time it renews, but answers only the
//! asks made before its own creation, never the one that superseded it; not seen within [`CANARY_WAIT`], it fails the
//! query, which clears the watch. The rule: every canary the broker creates is either judged or fails the query. A
//! notice is matched to a canary by that canary's own process ID and creation time only, and a canary's own notice is
//! consumed, never handed on as another process's start ([`goes_on`]; one with no SID would otherwise reach WS3). Every
//! canary's handle is held until [`HOLD_ENDED`] after its creation, longer than it is awaited, so no other process gets
//! its ID ([`Canaries`]). Canaries for releases go out only while fewer than [`HELD_MAX`] handles are held; past that,
//! an ask waits for the periodic canary, which answers it too. The periodic canary goes out a period after the last
//! canary, once none is awaited.
//!
//! The trade, for review: the release's window is shorter than [`MAX_DELAY`]. A release's canary that lands between
//! the two (about 3.5 s to 4 s) renews the watch, but that release is refused (`enforcement_unavailable`, the grant
//! voided) before anything is consumed ([`proof`]). The lab's longest delay so far (about 3.0 s) fits the window.

use std::collections::VecDeque;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use windows::core::{w, BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Ole::{SafeArrayAccessData, SafeArrayGetLBound, SafeArrayGetUBound, SafeArrayUnaccessData};
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_ARRAY, VT_BSTR, VT_I4, VT_I8, VT_UI1, VT_UI4, VT_UI8};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemContext, IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_S_TIMEDOUT,
};

use super::Shared;
use crate::sys::procs::created_near;
use crate::sys::token::SID_LOCAL_SERVICE;

const QUERY: &str = "SELECT * FROM Win32_ProcessStartTrace";
/// WMI's report of events it did not deliver (a full queue among them).
const DROPPED_QUERY: &str = "SELECT * FROM __EventDroppedEvent";

// The canary's timing, in one place (D1, D5); the module doc's last paragraph gives the trade, and the test
// `the_canary_values_hold_together` the invariants.

/// How often the reader sends a canary, whatever the traffic (D1, D5).
pub const CANARY_EVERY: Duration = Duration::from_secs(2);
/// The longest a canary's notice may take, from the canary's creation to the notice's arrival, and still renew the
/// watch (D5). Set from the delays the broker logged in the lab (W6; 0.1.27-lab on VM 165, 2.9 hours, 3,829
/// canaries): the longest 3.019 s, 38% of them over the starting 2 s. 4 s leaves a margin over the longest.
pub const MAX_DELAY: Duration = Duration::from_secs(4);
/// How long a good canary keeps the watch live: four canary periods (D1). After a renewal the next canary goes out
/// at most a period and a read later, so even one whose notice arrives at the full [`MAX_DELAY`] renews before the
/// lapse.
pub const LIVE_FOR: Duration = CANARY_EVERY.saturating_mul(4);
/// How long the reader waits for a canary's notice before it counts the query as not delivering and opens it again.
pub const CANARY_WAIT: Duration = Duration::from_secs(10);
/// How long the worker may spend on one notice before the watch is cleared. A mismatch's closure takes seconds; a
/// worker that hangs must not leave the route live while notices wait unhandled.
pub const WORKER_STUCK: Duration = Duration::from_secs(60);
/// How often the worker reads the native leases' accounts again when no notice comes.
const REFRESH_EVERY: Duration = Duration::from_secs(1);
/// How long one read waits for a notice: short, so a canary is sent on time.
const READ_WAIT: Duration = Duration::from_millis(100);
/// The wait before the query is opened again after a failure: doubled each time, up to the maximum.
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// How often the canaries' delays and offsets are summarized in the log (W6).
const SUMMARY_EVERY: Duration = Duration::from_secs(600);
/// The canary's command line after the program: it is never resumed, so this only names it in process listings.
const CANARY_VERB: &str = "process-watch-canary";

/// The watch thread runs (so [`start`] does not start a second).
static STARTED: AtomicBool = AtomicBool::new(false);
/// The route asked the watch to stop: it ends once no native lease is left (X7).
static STOP: AtomicBool = AtomicBool::new(false);
/// The W5 failure is logged once per broker run.
static WRONG_SID_LOGGED: AtomicBool = AtomicBool::new(false);
/// A canary's thread could not stop impersonating LocalService: the watch ends and is not started again in this
/// broker run, so no native lease runs (fail closed).
static UNREVERTED: AtomicBool = AtomicBool::new(false);
/// The event raised when [`UNREVERTED`] is set (W5V1-N2).
const UNREVERTED_EVENT: &str = "native_process_watch_stopped";
const UNREVERTED_MESSAGE: &str = "The JIT broker stopped watching process starts for Windows prompts: a check \
     could not return to the broker's own account. Requests from Windows prompts are refused on this device until \
     the broker service restarts.";

/// Canaries asked for by [`ask`] and seen (W1): `proven` is the highest ask a good canary created after it answered.
struct Proofs {
    asked: u64,
    proven: u64,
}

static PROOFS: Mutex<Proofs> = Mutex::new(Proofs { asked: 0, proven: 0 });
static PROVEN: Condvar = Condvar::new();
/// The account SIDs of this device's native leases, as last read under the core lock ([`refresh`]); the reader
/// matches starts against them without taking that lock (D4).
static ACCOUNTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// When the worker took the notice it is handling, while it handles one.
static BUSY: Mutex<Option<Instant>> = Mutex::new(None);

fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn proofs() -> MutexGuard<'static, Proofs> {
    lock(&PROOFS)
}

/// Wakes a release waiting in [`proven`], under the lock so it cannot miss it.
fn wake_provers() {
    let _p = proofs();
    PROVEN.notify_all();
}

/// Live for [`LIVE_FOR`] from `now` (WS3's deadline).
fn renew(shared: &Shared, now: Instant) {
    let was = shared.process_watch_live();
    shared.renew_process_watch(now + LIVE_FOR);
    if !was {
        log::info!("the native route's process-creation watch is delivering notices on time");
    }
}

/// Not live from now; renewed only by the next good canary.
fn clear(shared: &Shared, why: &str) {
    let was = shared.process_watch_live();
    shared.clear_process_watch();
    if was {
        log::warn!("the native route's process-creation watch stopped ({why}): no native lease runs until it is back");
    }
    wake_provers();
}

/// A release's ask for a canary (W1): answered only by a good canary created after the ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask(u64);

/// Asks for a canary as a release begins (X4), so the canary and the release's reread overlap. The accounts the reader
/// watches are read again first, so the releasing lease's account is among them before its credential can leave.
pub fn ask(shared: &Shared) -> Ask {
    refresh(shared);
    let mut p = proofs();
    p.asked += 1;
    Ask(p.asked)
}

/// Where a release waiting in [`proven`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    Proven,
    Refused,
    Waiting,
}

/// Proven once a good canary created after the ask renewed the watch (`proven` is the highest ask answered) while the
/// watch is live; refused when it is not live, or when the release's time (`left`) ran out first. A canary that lands
/// after that time but within [`MAX_DELAY`] still renews the watch; it only comes too late for that release (decision
/// 86, pure).
pub fn proof(live: bool, proven: u64, ask: Ask, left: Duration) -> Proof {
    if !live {
        Proof::Refused
    } else if proven >= ask.0 {
        Proof::Proven
    } else if left.is_zero() {
        Proof::Refused
    } else {
        Proof::Waiting
    }
}

/// Whether the watch is live and a good canary created after `ask` was noticed, waiting at most `within` for it.
/// False when the watch is not live or lapses meanwhile, or the canary is not seen in time ([`proof`]).
pub fn proven(shared: &Shared, ask: Ask, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    let mut p = proofs();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match proof(shared.process_watch_live(), p.proven, ask, left) {
            Proof::Proven => return true,
            Proof::Refused => return false,
            Proof::Waiting => {}
        }
        // Woken by a canary or a clear; a lapse is seen at the latest after a canary period.
        p = PROVEN
            .wait_timeout(p, left.min(CANARY_EVERY))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// Reads the account SIDs of this device's native leases under the core lock, for the reader.
fn refresh(shared: &Shared) {
    let accounts: Vec<String> = {
        let core = shared.lock();
        core.leases
            .values()
            .filter(|l| l.native.is_some())
            .filter_map(|l| l.account_sid.clone())
            .collect()
    };
    *lock(&ACCOUNTS) = accounts;
}

/// Starts the route's process-creation watch, or keeps the running one (it is asked to stop by [`stop`]).
pub fn start(shared: &Arc<Shared>) {
    STOP.store(false, Ordering::SeqCst);
    if UNREVERTED.load(Ordering::SeqCst) {
        // Logged when it happened; the route stays without a live watch until the broker starts again.
        return;
    }
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let s = shared.clone();
    let spawned = std::thread::Builder::new().name("native-procs".into()).spawn(move || {
        // However the thread ends, a panic included, the watch is cleared and can be started again (W8).
        let _off = Off(s.clone());
        let image = s.paths.broker_exe();
        let mut worker: Option<Sender<Notice>> = None;
        let mut retry = RETRY_MIN;
        while !stopping(&s) {
            if worker.is_none() {
                worker = spawn_worker(&s);
            }
            // A panic is contained here: the watch is cleared and the query opened again with a new canary (D1).
            let served = match worker.as_ref() {
                None => Ok(Served::default()),
                Some(tx) => std::panic::catch_unwind(AssertUnwindSafe(|| {
                    match CanaryUser::logon().and_then(|user| Starts::open().map(|q| (user, q))) {
                        Ok((user, q)) => serve(&s, &q, &user, &image, tx),
                        Err(e) => {
                            log::warn!("the process-creation watch could not start (tried again): {e}");
                            Served::default()
                        }
                    }
                })),
            };
            clear(&s, "its query closed");
            match served {
                Ok(done) => {
                    if let Some(why) = &done.unreverted {
                        // W5V1-N2: the state lasts until the broker restarts, so the server hears of it (an error
                        // event raises an alert there).
                        let mut core = s.lock();
                        s.report_event(
                            &mut core,
                            UNREVERTED_EVENT,
                            "error",
                            UNREVERTED_MESSAGE,
                            serde_json::json!({"error": why}),
                        );
                    }
                    if done.was_live {
                        retry = RETRY_MIN;
                    }
                    if done.worker_gone {
                        worker = None;
                    }
                }
                Err(_) => log::error!("the process-creation watch recovered from a panic"),
            }
            let until = Instant::now() + retry;
            while Instant::now() < until && !stopping(&s) {
                std::thread::sleep(Duration::from_millis(250));
            }
            retry = (retry * 2).min(RETRY_MAX);
        }
    });
    if let Err(e) = spawned {
        STARTED.store(false, Ordering::SeqCst);
        log::error!("the native route's process-creation watch could not start: {e}");
    }
}

/// Asks the watch to stop (the route is no longer served). It watches on until the last native lease has closed, so
/// a credential already released keeps its first-process check (X7); a new one cannot be released meanwhile, since a
/// release needs the route certified.
pub fn stop(shared: &Shared) {
    STOP.store(true, Ordering::SeqCst);
    refresh(shared);
    if !lock(&ACCOUNTS).is_empty() {
        log::info!("the process-creation watch runs on until the last native lease closes");
    }
}

/// The broker stops, a canary's thread could not stop impersonating, or the route stopped and no native lease is left.
fn stopping(shared: &Shared) -> bool {
    watch_ends(
        shared.stop.load(Ordering::SeqCst),
        UNREVERTED.load(Ordering::SeqCst),
        STOP.load(Ordering::SeqCst),
        lock(&ACCOUNTS).is_empty(),
    )
}

/// Whether the watch thread ends (pure): the broker stops; a canary's thread could not stop impersonating LocalService
/// (fail closed: whatever leases remain, no notice is trusted any more, and WS3 closes them at the gap); or the route
/// stopped and no native lease is left (X7).
pub fn watch_ends(broker_stop: bool, unreverted: bool, route_stop: bool, no_lease: bool) -> bool {
    broker_stop || unreverted || (route_stop && no_lease)
}

/// Clears the watch and the started mark when the watch thread ends.
struct Off(Arc<Shared>);

impl Drop for Off {
    fn drop(&mut self) {
        clear(&self.0, "its thread ended");
        STARTED.store(false, Ordering::SeqCst);
    }
}

/// A start that may be a lease's account's, with its process held since the notice was read (`None` when it was gone
/// by then).
struct Notice {
    start: Start,
    /// For a notice with no SID: the held process's token user, when it could be read.
    user: Option<String>,
    _held: Option<Held>,
}

/// Starts the worker that hands notices to WS3 in the order they come (D4). It ends when the reader drops its sender.
fn spawn_worker(shared: &Arc<Shared>) -> Option<Sender<Notice>> {
    let (tx, rx) = mpsc::channel::<Notice>();
    let s = shared.clone();
    let spawned = std::thread::Builder::new()
        .name("native-first".into())
        .spawn(move || loop {
            match rx.recv_timeout(REFRESH_EVERY) {
                Ok(n) => {
                    *lock(&BUSY) = Some(Instant::now());
                    contain(
                        || dispatch(&s, &n),
                        || {
                            log::error!(
                                "the first-process check of process {} panicked: its notice is lost",
                                n.start.pid
                            );
                            clear(&s, "a first-process check panicked");
                        },
                    );
                    *lock(&BUSY) = None;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if std::panic::catch_unwind(AssertUnwindSafe(|| refresh(&s))).is_err() {
                log::error!("reading the native leases' accounts panicked (contained)");
            }
        });
    match spawned {
        Ok(_) => Some(tx),
        Err(e) => {
            log::error!("the native route's first-process worker could not start: {e}");
            None
        }
    }
}

/// Runs one notice's first-process check, containing a panic (Y1). A panic loses the notice for every lease it was
/// for, so `lost` runs and clears the watch, as at any other sign of loss: in the new epoch WS3 takes no later notice
/// as the first process of a lease released before it (D6), and its watcher closes those leases with the unseen
/// warning (W3V3-L1), instead of judging the account's next process as the first. Whether the check finished.
fn contain(check: impl FnOnce(), lost: impl FnOnce()) -> bool {
    let finished = std::panic::catch_unwind(AssertUnwindSafe(check)).is_ok();
    if !finished {
        lost();
    }
    finished
}

/// Whether the worker has spent [`WORKER_STUCK`] or more on one notice.
fn worker_stuck(now: Instant) -> bool {
    lock(&BUSY).is_some_and(|t| now.saturating_duration_since(t) >= WORKER_STUCK)
}

/// How one open query ended.
#[derive(Debug, Default)]
struct Served {
    /// A good canary renewed the watch at least once.
    was_live: bool,
    /// The worker is gone: a new one is started.
    worker_gone: bool,
    /// A canary's thread could not stop impersonating LocalService: why. The watch has stopped for this broker run.
    unreverted: Option<String>,
}

/// Reads one open query until it fails, stops delivering, or the watch stops. Only reads, sends canaries, renews and
/// clears: starts that may be a lease's go to the worker.
fn serve(shared: &Arc<Shared>, q: &Starts, user: &CanaryUser, image: &Path, tx: &Sender<Notice>) -> Served {
    let mut probe = Liveness::default();
    // Every canary's handle, until WS3's tie window has passed since its creation (longer than it is awaited), so no
    // ID is reused meanwhile (A1, W5V3-N1, D86-3).
    let mut canaries: Canaries<Canary> = Canaries::default();
    let mut timing = Timing::new(Instant::now());
    let mut out = Served::default();
    let mut shown_live = false;
    loop {
        if stopping(shared) {
            return out;
        }
        let live = shared.process_watch_live();
        if shown_live && !live {
            log::warn!("the native route's process-creation watch lapsed: no good canary for {LIVE_FOR:?}");
            wake_provers();
        }
        shown_live = live;
        match q.dropped() {
            Ok(false) => {}
            Ok(true) => clear(shared, "WMI reported events it did not deliver"),
            Err(e) => {
                log::warn!("WMI's report of dropped events failed: {e}");
                return out;
            }
        }
        let asked = proofs().asked;
        let now = Instant::now();
        match probe.next(now, asked, canaries.room(now)) {
            Next::Wait => {}
            Next::Probe => {
                // Decision 77: a clock reading at each canary, so a wall-clock step between a canary's creation and
                // its notice is seen against a reading at most a canary period old, also while no lease runs.
                let _ = shared.clock_reading();
                match user.spawn(image) {
                    Ok(c) => {
                        timing.spawned(c.took);
                        probe.probing(c.pid, c.created, asked, c.sent);
                        // W5V6-N1: handles go by the instant the awaited canaries were judged, however long this
                        // creation took; the new canary is held from just after it.
                        canaries.fly(c, now, Instant::now());
                    }
                    Err(SpawnError::Unreverted(e)) => {
                        UNREVERTED.store(true, Ordering::SeqCst);
                        // Logged here, on the reader (W5V1-N2); the event goes out once the query is closed, since
                        // the reader never takes the core lock (D4).
                        log::error!(
                            "the process-creation watch stops until the broker starts again: a canary's thread could \
                             not stop impersonating LocalService (that thread has ended): {e}; no native lease runs"
                        );
                        out.unreverted = Some(e.to_string());
                        return out;
                    }
                    Err(SpawnError::Failed(e)) => {
                        log::warn!("the process-start trace cannot be checked (no canary process): {e}");
                        return out;
                    }
                }
            }
            Next::Failed(pid) => {
                log::warn!(
                    "the process-start trace did not report the canary {pid} within {CANARY_WAIT:?}: opened again"
                );
                return out;
            }
        }
        let st = match q.next(READ_WAIT) {
            Ok(Some(st)) => st,
            Ok(None) => continue,
            Err(e) => {
                log::warn!("the process-start trace failed: {e}");
                return out;
            }
        };
        timing.unusual(&st);
        let now = Instant::now();
        let clock_changed = || shared.clock_changed_lately();
        let back = probe.notice(st.pid, st.sid.as_deref(), st.noticed_at, now, clock_changed);
        if let Some(back) = &back {
            let offset = offset_us(back.created, st.noticed_at);
            if back.tied {
                timing.record(back.delay, offset, shared.clock_changed_lately(), now);
            } else if back.untold {
                log::warn!(
                    "a notice with the canary's process ID {} is stamped {offset:?} µs from its creation, near a \
                     wall-clock change: no answer, the next canary decides (decision 77)",
                    st.pid
                );
            } else {
                log::warn!(
                    "a notice with the canary's process ID {} is stamped {offset:?} µs from its creation",
                    st.pid
                );
            }
            if back.tied && !back.sid_ok && !WRONG_SID_LOGGED.swap(true, Ordering::SeqCst) {
                log::error!(
                    "the process-start trace named SID {:?} for the canary, which a thread acting as LocalService \
                     created: notices do not name the creating thread's user, as the route needs, so no native lease \
                     can run on this device (W5)",
                    st.sid
                );
            }
            match verdict(back, worker_stuck(now)) {
                Verdict::Renew => {
                    renew(shared, now);
                    shown_live = true;
                    out.was_live = true;
                    probe.proved(back.covers);
                    let mut p = proofs();
                    if back.covers > p.proven {
                        // For the lab (decision 86): each release's canary delay, against the release's window.
                        log::info!(
                            "a canary for a release (asks up to {}) was noticed after {:?}",
                            back.covers,
                            back.delay
                        );
                    }
                    p.proven = p.proven.max(back.covers);
                    PROVEN.notify_all();
                }
                Verdict::Clear(why) => clear(shared, why),
                // Neither proof nor loss: the watch's deadline decides, and a waiting release gets a new canary.
                Verdict::NoAnswer => {}
            }
        }
        // A canary's own notice is consumed (D86-3). Not tied to the canary: an earlier process with its ID, or
        // (untold) maybe the canary's own across a clock change. Handled as any other start: the canary's own names
        // LocalService and goes nowhere.
        if !goes_on(back.as_ref()) {
            continue;
        }
        // N2: a start that may be a lease's account's but has no process ID cannot be checked, so it is lost.
        if unchecked_start(&st, &lock(&ACCOUNTS)) {
            clear(
                shared,
                "a start that may be a native lease's account's has no process ID",
            );
            continue;
        }
        if forward(st, tx).is_err() {
            log::error!("the native route's first-process worker ended: started again");
            out.worker_gone = true;
            return out;
        }
    }
}

/// Whether a start goes on to the first-process path once the canaries had their say (pure). A notice tied to an
/// awaited canary is that canary's own and is consumed, whatever user it names, so one with no SID never reaches WS3
/// as a possible first process (D86-3). One with a canary's ID that is not tied is an earlier process's and goes on.
pub fn goes_on(back: Option<&Back>) -> bool {
    back.is_none_or(|b| !b.tied)
}

/// Whether a start may be the account's of one of `accounts` (by its SID, or it has none) but has no process ID, so it
/// cannot be opened or handed to WS3 (N2, pure). It should not occur; the reader counts it as a lost notice.
pub fn unchecked_start(start: &Start, accounts: &[String]) -> bool {
    start.pid == 0
        && start.sid.as_deref().map_or(!accounts.is_empty(), |s| {
            accounts.iter().any(|a| s.eq_ignore_ascii_case(a))
        })
}

/// Hands a start to the worker when it may be a native lease's account's ([`hands_to`]), with its process held.
fn forward(st: Start, tx: &Sender<Notice>) -> Result<(), ()> {
    let accounts: Vec<String> = lock(&ACCOUNTS).clone();
    if accounts.is_empty() {
        return Ok(());
    }
    // A notice that names another user is never opened.
    if st.sid.is_some() && !accounts.iter().any(|a| hands_to(&st, None, a)) {
        return Ok(());
    }
    let held = hold_process(st.pid);
    let user = match (&st.sid, &held) {
        (None, Some(h)) => token_user(&h.0),
        _ => None,
    };
    if !accounts.iter().any(|a| hands_to(&st, user.as_deref(), a)) {
        return Ok(());
    }
    tx.send(Notice {
        start: st,
        user,
        _held: held,
    })
    .map_err(|_| ())
}

/// A start goes to WS3's first-process check (section 11.5, H26), on the worker, for each native lease whose account
/// it may be ([`hands_to`]). WS3 decides what a notice means once a first process is recorded, whether the watch was
/// unbroken since the lease's release (D6), and what a process whose user cannot be read is (W3V2-L4).
fn dispatch(shared: &Arc<Shared>, n: &Notice) {
    let st = &n.start;
    let leases: Vec<String> = {
        let core = shared.lock();
        core.leases
            .values()
            .filter(|l| l.native.is_some())
            .filter(|l| {
                l.account_sid
                    .as_deref()
                    .is_some_and(|sid| hands_to(st, n.user.as_deref(), sid))
            })
            .map(|l| l.lease_id.clone())
            .collect()
    };
    for lease_id in leases {
        log::info!(
            "native lease {lease_id}: process {} ({}) may be the account's",
            st.pid,
            st.name
        );
        // D2, X1: the notice's time unchanged, never the opened process's own; WS3 checks what it finds against it.
        // X2: no image name goes with it. WS3's rule 3 opens that name (an NT path) when the process is gone, and
        // reads a name that does not open as "not the held file", a mismatch. This trace gives only `ProcessName`, a
        // bare file name that never opens, so passing it would end every honest program that exits before it is
        // opened. Nor does the held process give one: WS3 finds a process held here, so it is gone only when the
        // ID was already another process's when it was held, and that process's image is not the notice's.
        // Y2: the notice's name goes as report text only, for the unseen warning; WS3 never compares it.
        crate::broker::sidlease::on_first_process(shared, &lease_id, st.pid, st.noticed_at, None, report_name(st));
    }
}

/// A process opened at its notice: the handle keeps its ID from passing to another process, and its image readable
/// after it ends, while the worker handles it.
struct Held(crate::sys::Handle);

/// Opens process `pid` for reading and waiting.
fn hold_process(pid: u32) -> Option<Held> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};
    // SAFETY: a plain OpenProcess call; the handle is owned by `Handle`.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
    crate::sys::Handle::checked(handle).ok().map(Held)
}

/// The token user of a held process, when it can be read.
fn token_user(process: &crate::sys::Handle) -> Option<String> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut token = std::ptr::null_mut();
    // SAFETY: a valid process handle; the token handle is owned right after.
    if unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = crate::sys::Handle::checked(token).ok()?;
    crate::sys::token::token_user_sid(token.raw()).ok()
}

/// A process's creation time (FILETIME), 0 when it cannot be read.
fn creation_time(process: &crate::sys::Handle) -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a valid process handle and four FILETIMEs to fill.
    let ok = unsafe { GetProcessTimes(process.raw(), &mut created, &mut exited, &mut kernel, &mut user) } != 0;
    if ok {
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
    } else {
        0
    }
}

/// How far a notice's `TIME_CREATED` lies after the process's creation time, in microseconds (negative: before);
/// `None` when either is unknown (pure).
fn offset_us(created: u64, noticed: u64) -> Option<i64> {
    (created != 0 && noticed != 0).then(|| {
        let d = (i128::from(noticed) - i128::from(created)) / 10;
        i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
    })
}

/// LocalService, for the canary (W5): a built-in account that is neither the broker's own (SYSTEM) nor a lease
/// account. The process-start trace names the creating thread's user, not the new process's (lab, VM 165: a process
/// SYSTEM creates with another user's primary token is reported as SYSTEM's; one created by a thread impersonating
/// the user, as seclogon and AppInfo do, as that user's). So the canary is created the way AppInfo creates an
/// elevated program: its process gets `primary`, and the creating thread wears `impersonation` for that call only.
struct CanaryUser {
    primary: crate::sys::Handle,
    /// An impersonation copy of `primary` with `SeAssignPrimaryTokenPrivilege` and `SeIncreaseQuotaPrivilege` enabled
    /// where LocalService holds them: `CreateProcessAsUserW` checks them on the creating thread's token.
    impersonation: crate::sys::Handle,
}

/// Why a canary was not created.
#[derive(Debug)]
enum SpawnError {
    /// It could not be created or ended: the reader opens the query again after its retry wait.
    Failed(io::Error),
    /// Its thread could not stop impersonating LocalService (why). That thread has ended, and a canary it created was
    /// ended by the reader (W5V1-N1); the watch stops for this broker run ([`UNREVERTED`]), so no native lease runs.
    Unreverted(io::Error),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::Failed(e) => e.fmt(f),
            SpawnError::Unreverted(e) => {
                write!(f, "the canary's thread could not stop impersonating LocalService: {e}")
            }
        }
    }
}

/// How work done while impersonating ended ([`impersonating`]).
#[derive(Debug)]
enum Impersonated<T> {
    /// The impersonation ended; the work's own result.
    Done(io::Result<T>),
    /// The impersonation could not be ended: why, and what the work made if it succeeded, for the caller to undo on
    /// its own thread (W5V1-N1).
    Unreverted { error: io::Error, made: Option<T> },
}

/// Ends the impersonation when dropped, on every path (an error, an early return, a panic); a failure is recorded,
/// not logged: the thread may still wear the canary's token (W5V1-N2).
struct Revert<'a, R: Fn() -> io::Result<()>> {
    revert: &'a R,
    failed: &'a Mutex<Option<io::Error>>,
}

impl<R: Fn() -> io::Result<()>> Drop for Revert<'_, R> {
    fn drop(&mut self) {
        if let Err(e) = (self.revert)() {
            *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(e);
        }
    }
}

/// Runs `work` on a thread of its own that first impersonates (`impersonate`) and always reverts (`revert`, in a
/// guard made before the impersonation starts, so it runs on every path). The thread ends right after, so no other
/// work ever runs on a thread that wears the canary's token, not even when the revert fails. A failed revert is
/// [`Impersonated::Unreverted`] whatever the work returned, with what it made so the caller can undo it; a panic in
/// the work is an error once reverted. Nothing is logged on that thread.
fn impersonating<T: Send>(
    impersonate: impl FnOnce() -> io::Result<()> + Send,
    work: impl FnOnce() -> io::Result<T> + Send,
    revert: impl Fn() -> io::Result<()> + Sync,
) -> Impersonated<T> {
    let failed: Mutex<Option<io::Error>> = Mutex::new(None);
    let joined = std::thread::scope(|s| {
        let thread = std::thread::Builder::new()
            .name("native-canary".into())
            .spawn_scoped(s, || {
                let _revert = Revert {
                    revert: &revert,
                    failed: &failed,
                };
                impersonate()?;
                work()
            });
        match thread {
            Ok(t) => t.join().map_err(|_| crate::sys::err("the canary's thread panicked")),
            Err(e) => Ok(Err(e)),
        }
    });
    let result = joined.and_then(|r| r);
    match failed.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some(error) => Impersonated::Unreverted {
            error,
            made: result.ok(),
        },
        None => Impersonated::Done(result),
    }
}

/// Makes the calling thread wear `token` (an impersonation token).
fn wear(token: &crate::sys::Handle) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::SetThreadToken;
    // SAFETY: a null thread is the calling thread; `token` is an impersonation token opened with TOKEN_IMPERSONATE.
    if unsafe { SetThreadToken(std::ptr::null(), token.raw()) } == 0 {
        return Err(crate::sys::token::context(
            "the canary's thread could not impersonate LocalService",
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// Ends the calling thread's impersonation. Logs nothing: on failure the thread still wears LocalService's token,
/// under which the log file may not open (W5V1-N2); the reader logs the error.
fn revert_to_self() -> io::Result<()> {
    // SAFETY: plain call on the current thread.
    if unsafe { windows_sys::Win32::Security::RevertToSelf() } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// An impersonation copy of `token` that may be worn and have its privileges enabled.
fn impersonation_copy(token: &crate::sys::Handle) -> io::Result<crate::sys::Handle> {
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_IMPERSONATE,
        TOKEN_QUERY,
    };
    let mut out = std::ptr::null_mut();
    // SAFETY: a valid token handle; `out` receives a new handle wrapped right after.
    let ok = unsafe {
        DuplicateTokenEx(
            token.raw(),
            TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            std::ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(crate::sys::token::context(
            "LocalService's token could not be copied for impersonation",
            io::Error::last_os_error(),
        ));
    }
    crate::sys::Handle::checked(out)
}

/// Enables privilege `name` on `token`; an error when the token does not hold it (`ERROR_NOT_ALL_ASSIGNED`).
fn enable_on(token: &crate::sys::Handle, name: &str) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_ALL_ASSIGNED, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES,
    };
    let name_w = crate::sys::wide(name);
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: the name is NUL-terminated; `luid` is a plain out value.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), name_w.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let state = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `state` is a complete TOKEN_PRIVILEGES with one entry; no previous state is asked for.
    let ok = unsafe { AdjustTokenPrivileges(token.raw(), 0, &state, 0, std::ptr::null_mut(), std::ptr::null_mut()) };
    // SAFETY: plain call; read right after AdjustTokenPrivileges, which always sets it.
    let last = unsafe { GetLastError() };
    if ok == 0 || last == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::from_raw_os_error(last as i32));
    }
    Ok(())
}

/// How long an ended canary's handle is kept after its creation (W5V3-N1): WS3's whole tie window, so no later canary
/// can get its process ID while a notice of it could still tie to that later one.
const HOLD_ENDED: Duration =
    crate::sys::procs::NOTICE_BEFORE_LIMIT.saturating_add(crate::sys::procs::NOTICE_AFTER_TOLERANCE);
/// The most canary handles held before a release's ask sends no canary of its own (decision 86): about six periodic
/// canaries fill one tie window, so this leaves room for several releases at once.
const HELD_MAX: usize = 16;

/// Every canary of this query still inside WS3's tie window (A1, W5V3-N1). Each canary's handle is kept until
/// [`HOLD_ENDED`] has passed since its creation, whether its notice is still awaited (at most [`CANARY_WAIT`], which is
/// shorter) or came, so no later canary gets its process ID meanwhile: after an untold notice (decision 77) the notice
/// that ended a canary's wait may have been an earlier process's with the same ID, and the canary's own notice may
/// still come; given to a later canary, that ID would let the late notice tie to it and prove a canary it does not
/// belong to. Holding only the last one is not enough when canaries follow each other quickly (releases asking while
/// one is awaited, D86-1). At one canary every 2 s the queue holds about six handles; it is let go of with the query.
/// A canary a release asks for is sent only while fewer than [`HELD_MAX`] are held ([`Canaries::room`]); otherwise the
/// ask waits for the next periodic canary, which answers it too. So at most `HELD_MAX` handles and the periodic
/// canaries of one tie window are held.
struct Canaries<C> {
    /// Each with the moment it flew (just after its creation), oldest first.
    held: VecDeque<(Instant, C)>,
}

impl<C> Default for Canaries<C> {
    fn default() -> Self {
        Canaries { held: VecDeque::new() }
    }
}

impl<C> Canaries<C> {
    /// A new canary exists. `judged` is the instant [`Liveness::next`] judged the awaited canaries and sent this one;
    /// `now` is just after its creation. Canaries whose hold had passed by `judged` are let go, then the new one is
    /// held from `now` (W5V6-N1). By construction none let go is still awaited, however long the creation took: each
    /// was held from after its send time, so a hold of [`HOLD_ENDED`] passed by `judged` means a wait of
    /// [`CANARY_WAIT`] (no longer) had passed by then too, and `next` would have failed the query instead.
    fn fly(&mut self, canary: C, judged: Instant, now: Instant) {
        self.held
            .retain(|(since, _)| judged.saturating_duration_since(*since) < HOLD_ENDED);
        self.held.push_back((now, canary));
    }

    /// Whether a canary a release asks for may be sent at `now`: fewer than [`HELD_MAX`] handles are held, leaving out
    /// those whose hold has passed (they go at the next flight).
    fn room(&self, now: Instant) -> bool {
        let held = self
            .held
            .iter()
            .filter(|(since, _)| now.saturating_duration_since(*since) < HOLD_ENDED)
            .count();
        held < HELD_MAX
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.held.len()
    }
}

/// A canary: created suspended and ended before it ran, its handle held until WS3's tie window has passed since its
/// creation, longer than its notice is awaited ([`Canaries`]).
struct Canary {
    pid: u32,
    /// Just before it was created.
    sent: Instant,
    /// From `sent` until its creating thread returned: the creation, for the lab's summary.
    took: Duration,
    /// Its creation time (FILETIME), 0 when unread (then no notice ties to it).
    created: u64,
    _process: crate::sys::Handle,
}

impl CanaryUser {
    /// Logs on LocalService (needs SYSTEM; no password: a built-in service account).
    fn logon() -> io::Result<CanaryUser> {
        use windows_sys::Win32::Security::{LogonUserW, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT};
        let name = crate::sys::wide("LocalService");
        let domain = crate::sys::wide("NT AUTHORITY");
        let mut raw = std::ptr::null_mut();
        // SAFETY: NUL-terminated names that outlive the call, no password, and a handle to fill, owned right after.
        let ok = unsafe {
            LogonUserW(
                name.as_ptr(),
                domain.as_ptr(),
                std::ptr::null(),
                LOGON32_LOGON_SERVICE,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw,
            )
        };
        if ok == 0 {
            return Err(crate::sys::token::context(
                "LocalService could not be logged on for the canary",
                io::Error::last_os_error(),
            ));
        }
        let primary = crate::sys::Handle::checked(raw)?;
        // The proof rests on whose process the canary is: check it.
        let user = crate::sys::token::token_user_sid(primary.raw())?;
        if user != SID_LOCAL_SERVICE {
            return Err(crate::sys::err(format!(
                "refused: the canary's token is {user}, not LocalService"
            )));
        }
        let impersonation = impersonation_copy(&primary)?;
        for name in ["SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"] {
            // Not fatal here: if the create needs it, the create fails and says why.
            if let Err(e) = enable_on(&impersonation, name) {
                log::warn!("{name} could not be enabled on LocalService's token for the canary: {e}");
            }
        }
        Ok(CanaryUser { primary, impersonation })
    }

    /// Creates the canary: `image` (the broker's program) as LocalService, suspended, with no window and no inherited
    /// handles, and ends it at once, so none of its code runs. Windows reports a process's start as it is created.
    /// The create runs on a thread of its own that impersonates LocalService for that call only ([`impersonating`]),
    /// so its notice names LocalService as AppInfo's elevations name the lease account; the image is opened as
    /// LocalService. The canary is ended back on the reader's thread, as SYSTEM.
    fn spawn(&self, image: &Path) -> Result<Canary, SpawnError> {
        let shown = image.display().to_string();
        if shown.contains('"') {
            return Err(SpawnError::Failed(crate::sys::err(
                "refused: the broker's path holds a quote",
            )));
        }
        let image_w = crate::sys::wide(image);
        let mut line_w = crate::sys::wide(format!("\"{shown}\" {CANARY_VERB}"));
        let cwd_w = crate::sys::wide(crate::sys::fs::system_dir());
        let sent = Instant::now();
        let created = impersonating(
            || wear(&self.impersonation),
            || create_suspended(&self.primary, &image_w, &mut line_w, &cwd_w),
            revert_to_self,
        );
        let took = sent.elapsed();
        let (process, pid) = match created {
            Impersonated::Unreverted { error, made } => {
                // W5V1-N1: a canary created before the failed revert is ended here, on the reader, as SYSTEM.
                if let Some((process, pid)) = made {
                    if let Err(e) = end_canary(&process, pid) {
                        log::error!("the canary {pid}, created before a failed revert, could not be ended: {e}");
                    }
                }
                return Err(SpawnError::Unreverted(error));
            }
            Impersonated::Done(r) => r.map_err(SpawnError::Failed)?,
        };
        end_canary(&process, pid).map_err(SpawnError::Failed)?;
        Ok(Canary {
            pid,
            sent,
            took,
            created: creation_time(&process),
            _process: process,
        })
    }
}

/// Creates `image_w` suspended as the user of `primary`, from the calling thread (which impersonates that user):
/// its process handle and ID; the thread handle is closed.
fn create_suspended(
    primary: &crate::sys::Handle,
    image_w: &[u16],
    line_w: &mut [u16],
    cwd_w: &[u16],
) -> io::Result<(crate::sys::Handle, u32)> {
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_SUSPENDED, DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
    };
    // SAFETY: zero is a valid bit pattern for both plain-data structs.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every string is NUL-terminated and outlives the call, the command line buffer is mutable, no handles
    // are inherited, and the environment is this service's own (the process never runs).
    let ok = unsafe {
        CreateProcessAsUserW(
            primary.raw(),
            image_w.as_ptr(),
            line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED | DETACHED_PROCESS,
            std::ptr::null(),
            cwd_w.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        // Read before the guard reverts, which may set another error.
        return Err(crate::sys::token::context(
            "the canary could not be created as LocalService",
            io::Error::last_os_error(),
        ));
    }
    drop(crate::sys::Handle(info.hThread));
    Ok((crate::sys::Handle(info.hProcess), info.dwProcessId))
}

/// Ends a canary that is still suspended, so none of its code runs.
fn end_canary(process: &crate::sys::Handle, pid: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::TerminateProcess;
    // SAFETY: a process handle from CreateProcessAsUserW (full access), still suspended.
    if unsafe { TerminateProcess(process.raw(), 0) } == 0 {
        // N3: never counted as a proof. The reader opens the query again after its retry wait, which bounds how many
        // suspended canaries such a failure can leave.
        return Err(crate::sys::token::context(
            &format!("the canary {pid} could not be ended before it ran"),
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// The delays the summary counts canaries over, besides [`MAX_DELAY`]: where they fall against the release's window.
const OVER: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3)];

/// The canaries' delays and `TIME_CREATED` offsets, and the notices that should not occur, summarized in the log for
/// the lab (W6, N1, N2).
struct Timing {
    since: Instant,
    count: u64,
    /// Delays over each of [`OVER`].
    over: [u64; 3],
    late: u64,
    longest: Duration,
    /// The smallest and largest offset of `TIME_CREATED` from the canary's creation time, in microseconds.
    offsets: Option<(i64, i64)>,
    /// The largest delay minus its notice's offset, in microseconds: the canary's creation plus the time from WMI's
    /// stamp to the read, the part of a delay not spent before WMI had the notice. Left out while the wall clock
    /// changed lately, since the offset is wall-clock time.
    outside: Option<i64>,
    /// The longest canary creation ([`Canary::took`]).
    creation: Duration,
    /// Notices with no SID (N1) and with no process ID (N2).
    no_sid: u64,
    no_pid: u64,
}

impl Timing {
    fn new(now: Instant) -> Timing {
        Timing {
            since: now,
            count: 0,
            over: [0; 3],
            late: 0,
            longest: Duration::ZERO,
            offsets: None,
            outside: None,
            creation: Duration::ZERO,
            no_sid: 0,
            no_pid: 0,
        }
    }

    /// Counts a notice with no SID (N1: it goes to every native lease unless its process's user is read as another's,
    /// so one inside a lease's first second is a false alert) or no process ID (N2). The first of each kind in a
    /// summary period is logged; the summary counts them, so the lab can show they stay at zero.
    fn unusual(&mut self, st: &Start) {
        if st.sid.is_none() {
            if self.no_sid == 0 {
                log::warn!(
                    "a process-start notice has no SID (process {}, {:?}); counted in the next summary",
                    st.pid,
                    st.name
                );
            }
            self.no_sid += 1;
        }
        if st.pid == 0 {
            if self.no_pid == 0 {
                log::warn!(
                    "a process-start notice has no process ID ({:?}, SID {:?}); counted in the next summary",
                    st.name,
                    st.sid
                );
            }
            self.no_pid += 1;
        }
    }

    /// A canary was created; `took` is how long its creation took.
    fn spawned(&mut self, took: Duration) {
        self.creation = self.creation.max(took);
    }

    /// A canary's tied notice: its delay, its offset, and whether the wall clock changed lately.
    fn record(&mut self, delay: Duration, offset: Option<i64>, clock_changed: bool, now: Instant) {
        log::debug!("canary noticed after {delay:?}; TIME_CREATED minus its creation: {offset:?} µs");
        self.count += 1;
        for (n, limit) in self.over.iter_mut().zip(OVER) {
            if delay > limit {
                *n += 1;
            }
        }
        if delay > MAX_DELAY {
            self.late += 1;
        }
        self.longest = self.longest.max(delay);
        if let Some(o) = offset {
            self.offsets = Some(self.offsets.map_or((o, o), |(lo, hi)| (lo.min(o), hi.max(o))));
            if !clock_changed {
                let us = i64::try_from(delay.as_micros()).unwrap_or(i64::MAX);
                let outside = us.saturating_sub(o);
                self.outside = Some(self.outside.map_or(outside, |m| m.max(outside)));
            }
        }
        if now.saturating_duration_since(self.since) >= SUMMARY_EVERY {
            // The lab parses this line: new fields go at its end.
            log::info!(
                "process-creation watch: {} canaries, {} over {MAX_DELAY:?}, longest {:?}; TIME_CREATED minus \
                 creation from {:?} µs; notices with no SID {}, with no process ID {}; over {:?}: {:?}; delay minus \
                 that offset at most {:?} µs; longest creation {:?}",
                self.count,
                self.late,
                self.longest,
                self.offsets,
                self.no_sid,
                self.no_pid,
                OVER,
                self.over,
                self.outside,
                self.creation
            );
            *self = Timing::new(now);
        }
    }
}

/// What the reader does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Wait,
    /// Send a canary: a canary period passed since the last one, or a release asked for one.
    Probe,
    /// The canary with this process ID (the oldest such) was not seen within [`CANARY_WAIT`]: the query does not
    /// deliver.
    Failed(u32),
}

/// A notice with an awaited canary's process ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Back {
    /// The asks it answers when it renews: those made before that canary's creation.
    pub covers: u64,
    /// That canary's creation time (FILETIME).
    pub created: u64,
    /// From the canary's creation to the notice's arrival (D5).
    pub delay: Duration,
    /// Its `TIME_CREATED` is within WS3's window of the canary's creation time (X1, X5); otherwise it is about an
    /// earlier process with that ID, or this device's clocks do not meet WS3's window.
    pub tied: bool,
    /// Not tied, and the wall clock changed lately (decision 77, `Shared::clock_changed_lately`): its time says
    /// nothing either way, since the canary's creation time and the notice's stamp may lie on two sides of the change.
    pub untold: bool,
    /// The notice names LocalService, the user the canary's creating thread acted as (W5: a notice names the creating
    /// thread's user, so this is how a native lease's account is named too).
    pub sid_ok: bool,
}

/// What a notice with the canary's ID does to the watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Renew,
    /// Cleared at once, for the reason given.
    Clear(&'static str),
    /// Neither a proof nor a sign of loss (decision 77): the watch is left as it is, so its deadline decides, and the
    /// next canary goes out.
    NoAnswer,
}

/// Renews only for a notice tied to the canary by time, naming LocalService, on time, while the worker keeps up. A
/// notice untold across a wall-clock change is no answer, unless the worker is stuck. Any other sign clears the watch
/// at once. The same for every canary, a release's or one it went out beside (D86-1, pure).
pub fn verdict(back: &Back, worker_stuck: bool) -> Verdict {
    if back.untold {
        if worker_stuck {
            Verdict::Clear("the first-process worker is stuck on one notice")
        } else {
            Verdict::NoAnswer
        }
    } else if !back.tied {
        Verdict::Clear("a notice with the canary's process ID was not stamped with its creation time")
    } else if !back.sid_ok {
        Verdict::Clear("the canary's notice names another user (W5)")
    } else if back.delay > MAX_DELAY {
        Verdict::Clear("the canary's notice was late")
    } else if worker_stuck {
        Verdict::Clear("the first-process worker is stuck on one notice")
    } else {
        Verdict::Renew
    }
}

/// An awaited canary.
#[derive(Debug, Clone, Copy)]
struct Flight {
    pid: u32,
    /// Its creation time (FILETIME).
    created: u64,
    /// The asks it answers: those made before its creation.
    covers: u64,
    sent: Instant,
}

/// When to send canaries and which notice is one (pure over the times and asks given).
#[derive(Debug, Default)]
pub struct Liveness {
    /// The canaries whose notices are awaited, oldest first. Usually one; a release's canary goes out beside one still
    /// awaited (decision 86 with D86-1). Each is judged when its notice comes, or fails the query when not seen within
    /// [`CANARY_WAIT`]. Never more than the handles held ([`Canaries`]), which outlast the wait.
    flights: Vec<Flight>,
    last_sent: Option<Instant>,
    /// The highest ask a canary that renewed answered.
    proven: u64,
}

impl Liveness {
    /// A canary with process ID `pid`, created at `created` (FILETIME), was created at `now`, after the asks up to
    /// `asked`. It is awaited beside any canary still awaited, which stays awaited and judged (D86-1).
    pub fn probing(&mut self, pid: u32, created: u64, asked: u64, now: Instant) {
        self.flights.push(Flight {
            pid,
            created,
            covers: asked,
            sent: now,
        });
        self.last_sent = Some(now);
    }

    /// A notice for process `pid` with user SID `sid`, stamped `noticed_at`, arrived at `now`: what it says when it
    /// carries an awaited canary's process ID. It is judged against that canary's own creation time and asks, never
    /// another canary's (D86-3). A notice tied to the canary by time ends its wait (X5). One that is not tied while
    /// `clock_changed` says the wall clock changed lately (asked only then) is untold and ends it too, with no answer
    /// (decision 77): across the change, its stamp cannot tell the canary's notice from an earlier process's.
    pub fn notice(
        &mut self,
        pid: u32,
        sid: Option<&str>,
        noticed_at: u64,
        now: Instant,
        clock_changed: impl FnOnce() -> bool,
    ) -> Option<Back> {
        let i = self.flights.iter().position(|f| f.pid == pid)?;
        let f = self.flights[i];
        let tied = created_near(f.created, noticed_at);
        let untold = !tied && clock_changed();
        if tied || untold {
            self.flights.remove(i);
        }
        Some(Back {
            covers: f.covers,
            created: f.created,
            delay: now.saturating_duration_since(f.sent),
            tied,
            untold,
            sid_ok: sid.is_some_and(|s| s.eq_ignore_ascii_case(SID_LOCAL_SERVICE)),
        })
    }

    /// A canary renewed the watch: the asks up to `covers` are answered.
    pub fn proved(&mut self, covers: u64) {
        self.proven = self.proven.max(covers);
    }

    /// What to do at `now`, with `asked` the asks made so far and `room` whether a canary may be sent for an ask
    /// ([`Canaries::room`]). Any canary awaited for [`CANARY_WAIT`] fails the query. A release that asked after the
    /// newest awaited canary was created gets its own canary at once, beside it (decision 86 with D86-1: it supersedes
    /// the waiting, not the judging); it answers every ask made before its creation. Otherwise one canary at a time:
    /// the periodic canary goes out a period after the last canary, the release's included, once none is awaited.
    pub fn next(&self, now: Instant, asked: u64, room: bool) -> Next {
        // Sent in order, so the first found is the oldest.
        if let Some(lost) = self
            .flights
            .iter()
            .find(|f| now.saturating_duration_since(f.sent) >= CANARY_WAIT)
        {
            return Next::Failed(lost.pid);
        }
        match self.flights.last() {
            Some(f) if room && asked > f.covers.max(self.proven) => Next::Probe,
            Some(_) => Next::Wait,
            None if (room && asked > self.proven)
                || self
                    .last_sent
                    .is_none_or(|t| now.saturating_duration_since(t) >= CANARY_EVERY) =>
            {
                Next::Probe
            }
            None => Next::Wait,
        }
    }
}

/// `RPC_C_AUTHN_WINNT` and `RPC_C_AUTHZ_NONE`: the local WMI service's usual proxy security.
const AUTHN_WINNT: u32 = 10;
const AUTHZ_NONE: u32 = 0;

/// The longest SID read from a notice (a SID is at most 68 bytes).
const SID_MAX: usize = 68;

/// One process start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    pub pid: u32,
    /// The user SID of the new process's token, when the notice carried one.
    pub sid: Option<String>,
    /// The image name the notice gave, cleaned ([`notice_name`]): text only, never opened or compared.
    pub name: String,
    /// The notice's `TIME_CREATED` (FILETIME), 0 when absent: when the event was made. Handed to WS3 unchanged as the
    /// process's creation time (D2, X1); WS3 compares it with the creation time of the process it finds.
    pub noticed_at: u64,
}

/// The longest image name kept from a notice (a file name is at most 255 characters): the length WS3's reports keep.
const NAME_MAX: usize = crate::broker::sidlease::REPORT_NAME_MAX;

/// A notice's `ProcessName` as it is logged and reported (N4, pure): control and direction characters removed and cut
/// to [`NAME_MAX`] characters, like other text the broker did not write.
pub fn notice_name(raw: &str) -> String {
    crate::util::clean_text_max(raw, NAME_MAX)
}

/// The name WS3's unseen warning reports for a start (Y2, pure): the notice's cleaned `ProcessName`, or none when the
/// notice gave none. Report text only: never compared, never opened, never judged by.
pub fn report_name(start: &Start) -> Option<&str> {
    (!start.name.is_empty()).then_some(start.name.as_str())
}

/// Whether a start goes to a native lease of `account` (pure; by user, never by parent or name, H20): by the notice's
/// SID, which names the creating thread's user (W5; AppInfo creates an elevated program while acting as the account,
/// and WS3 also checks the opened process's own token user); for a notice with none, unless the process's token user
/// (`token_user`) was read and is another user, so a process whose user cannot be read reaches WS3, which decides
/// (W3V2-L4).
pub fn hands_to(start: &Start, token_user: Option<&str>, account: &str) -> bool {
    if start.pid == 0 || account.is_empty() {
        return false;
    }
    match start.sid.as_deref() {
        Some(s) => s.eq_ignore_ascii_case(account),
        None => token_user.is_none_or(|u| u.eq_ignore_ascii_case(account)),
    }
}

/// An open process-start query, with WMI's report of events it dropped. Read it on the thread that opened it.
pub struct Starts {
    events: IEnumWbemClassObject,
    dropped: IEnumWbemClassObject,
}

fn wmi(e: windows::core::Error) -> io::Error {
    io::Error::other(format!("WMI: {e}"))
}

impl Starts {
    /// Opens the query and the report of dropped events; process starts from now on are reported.
    pub fn open() -> io::Result<Starts> {
        // SAFETY: joins the multithreaded apartment; a repeated call on the same thread is harmless.
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // SAFETY: the standard in-process WMI locator.
        let locator: IWbemLocator =
            unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(wmi)?;
        let empty = BSTR::new();
        // SAFETY: local namespace, the caller's own identity.
        let services = unsafe {
            locator.ConnectServer(
                &BSTR::from(r"ROOT\CIMV2"),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None::<&IWbemContext>,
            )
        }
        .map_err(wmi)?;
        // SAFETY: sets the proxy's security on an interface this thread owns.
        unsafe {
            CoSetProxyBlanket(
                &services,
                AUTHN_WINNT,
                AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        }
        .map_err(wmi)?;
        let flags = WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_RETURN_IMMEDIATELY.0 | WBEM_FLAG_FORWARD_ONLY.0);
        // The report of dropped events opens first, so no loss after the start query opens goes unreported.
        // SAFETY: semisynchronous event queries, as WMI requires for notification queries.
        let dropped = unsafe {
            services.ExecNotificationQuery(
                &BSTR::from("WQL"),
                &BSTR::from(DROPPED_QUERY),
                flags,
                None::<&IWbemContext>,
            )
        }
        .map_err(wmi)?;
        // SAFETY: as above.
        let events = unsafe {
            services.ExecNotificationQuery(&BSTR::from("WQL"), &BSTR::from(QUERY), flags, None::<&IWbemContext>)
        }
        .map_err(wmi)?;
        Ok(Starts { events, dropped })
    }

    /// The next process start, waiting at most `wait`; `None` when none came.
    pub fn next(&self, wait: Duration) -> io::Result<Option<Start>> {
        let Some(object) = next_object(&self.events, wait)? else {
            return Ok(None);
        };
        Ok(Some(Start {
            pid: property(&object, w!("ProcessID")).and_then(|v| v.number()).unwrap_or(0),
            sid: property(&object, w!("Sid")).and_then(|v| v.sid()),
            name: notice_name(
                &property(&object, w!("ProcessName"))
                    .and_then(|v| v.text())
                    .unwrap_or_default(),
            ),
            noticed_at: property(&object, w!("TIME_CREATED"))
                .and_then(|v| v.wide_number())
                .unwrap_or(0),
        }))
    }

    /// Whether WMI reported, since the last look, events it did not deliver; does not wait.
    pub fn dropped(&self) -> io::Result<bool> {
        Ok(next_object(&self.dropped, Duration::ZERO)?.is_some())
    }
}

/// The next object of an event query, waiting at most `wait`.
fn next_object(query: &IEnumWbemClassObject, wait: Duration) -> io::Result<Option<IWbemClassObject>> {
    let mut objects: [Option<IWbemClassObject>; 1] = [None];
    let mut returned = 0u32;
    let ms = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: room for one object; `returned` says whether it was filled.
    let hr = unsafe { query.Next(ms, &mut objects, &mut returned) };
    if hr.0 == WBEM_S_TIMEDOUT.0 {
        return Ok(None);
    }
    hr.ok().map_err(wmi)?;
    Ok(objects[0].take().filter(|_| returned == 1))
}

/// A property's value, cleared when dropped.
struct Value(VARIANT);

impl Drop for Value {
    fn drop(&mut self) {
        // SAFETY: the variant was filled by `IWbemClassObject::Get` and is cleared once.
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

fn property(object: &IWbemClassObject, name: PCWSTR) -> Option<Value> {
    let mut v = Value(VARIANT::default());
    // SAFETY: a NUL-terminated name and a variant to fill.
    unsafe { object.Get(name, 0, &mut v.0, None, None) }.ok()?;
    Some(v)
}

impl Value {
    fn vt(&self) -> u16 {
        // SAFETY: `vt` is valid in every variant.
        unsafe { self.0.Anonymous.Anonymous.vt.0 }
    }

    fn number(&self) -> Option<u32> {
        let vt = self.vt();
        // SAFETY: the member read is the one `vt` names.
        unsafe {
            if vt == VT_I4.0 {
                Some(self.0.Anonymous.Anonymous.Anonymous.lVal as u32)
            } else if vt == VT_UI4.0 {
                Some(self.0.Anonymous.Anonymous.Anonymous.ulVal)
            } else {
                None
            }
        }
    }

    /// A 64-bit number: WMI gives `uint64` properties as decimal text.
    fn wide_number(&self) -> Option<u64> {
        let vt = self.vt();
        // SAFETY: the member read is the one `vt` names.
        unsafe {
            if vt == VT_UI8.0 {
                Some(self.0.Anonymous.Anonymous.Anonymous.ullVal)
            } else if vt == VT_I8.0 {
                u64::try_from(self.0.Anonymous.Anonymous.Anonymous.llVal).ok()
            } else {
                self.text().and_then(|t| t.trim().parse().ok())
            }
        }
    }

    fn text(&self) -> Option<String> {
        // SAFETY: the member read is the one `vt` names.
        (self.vt() == VT_BSTR.0).then(|| unsafe { self.0.Anonymous.Anonymous.Anonymous.bstrVal.to_string() })
    }

    /// A SID given as an array of bytes, as text (`S-1-...`).
    fn sid(&self) -> Option<String> {
        if self.vt() != VT_ARRAY.0 | VT_UI1.0 {
            return None;
        }
        // SAFETY: the member read is the one `vt` names.
        let array = unsafe { self.0.Anonymous.Anonymous.Anonymous.parray };
        if array.is_null() {
            return None;
        }
        // SAFETY: a one-dimensional byte array owned by the variant; accessed and released in pairs.
        let bytes = unsafe {
            let low = SafeArrayGetLBound(array, 1).ok()?;
            let high = SafeArrayGetUBound(array, 1).ok()?;
            let len = usize::try_from(i64::from(high) - i64::from(low) + 1).ok()?;
            if len == 0 || len > SID_MAX {
                return None;
            }
            let mut data = std::ptr::null_mut();
            SafeArrayAccessData(array, &mut data).ok()?;
            let bytes = std::slice::from_raw_parts(data.cast::<u8>(), len).to_vec();
            let _ = SafeArrayUnaccessData(array);
            bytes
        };
        sid_text(&bytes)
    }
}

/// A binary SID as text, only when it is a valid SID that fits the bytes given.
fn sid_text(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
    // A SID's length follows from its sub-authority count (byte 1): 8 + 4 per sub-authority.
    let needed = 8 + 4 * usize::from(*bytes.get(1)?);
    if bytes.len() < needed {
        return None;
    }
    let mut owned = bytes.to_vec();
    let sid = owned.as_mut_ptr().cast();
    // SAFETY: `owned` holds at least the length the header claims; checked before it is read as a SID.
    unsafe {
        if IsValidSid(sid) == 0 || GetLengthSid(sid) as usize > owned.len() {
            return None;
        }
    }
    crate::sys::token::sid_to_string(sid).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A FILETIME, and 1 ms in FILETIME units.
    const AT: u64 = 134_000_000_000_000_000;
    const MS: u64 = 10_000;
    const LS: Option<&str> = Some(SID_LOCAL_SERVICE);

    fn start(pid: u32, sid: Option<&str>) -> Start {
        Start {
            pid,
            sid: sid.map(String::from),
            name: "app.exe".into(),
            noticed_at: AT,
        }
    }

    #[test]
    fn a_start_goes_to_the_account_by_its_sid_or_when_its_user_cannot_be_read() {
        let account = "S-1-5-21-1-2-3-1050";
        assert!(hands_to(&start(42, Some(account)), None, account));
        assert!(hands_to(&start(42, Some("s-1-5-21-1-2-3-1050")), None, account));
        assert!(!hands_to(&start(42, Some("S-1-5-18")), None, account), "another user");
        assert!(
            !hands_to(&start(42, Some("S-1-5-18")), Some(account), account),
            "the notice's SID decides when it has one"
        );
        assert!(!hands_to(&start(0, Some(account)), None, account), "no process ID");
        assert!(!hands_to(&start(42, Some("")), None, ""), "no account");
        // W3V2-L4: a notice with no SID.
        assert!(
            hands_to(&start(42, None), None, account),
            "its user cannot be read: WS3 decides"
        );
        assert!(
            hands_to(&start(42, None), Some(account), account),
            "its token is the account's"
        );
        assert!(
            !hands_to(&start(42, None), Some("S-1-5-18"), account),
            "its token is another user's"
        );
    }

    /// The lab's W5 finding (VM 165): the canary is created by a thread of its own that impersonates LocalService,
    /// and the impersonation ends on every path: a create that worked, one that failed, one that panicked, and an
    /// impersonation that could not start (then nothing is created).
    #[test]
    fn the_canarys_impersonation_ends_on_every_path() {
        use std::sync::atomic::AtomicUsize;
        let reverts = AtomicUsize::new(0);
        let revert = || {
            reverts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        match impersonating(|| Ok(()), || Ok(7u32), revert) {
            Impersonated::Done(Ok(7)) => {}
            other => panic!("created: {other:?}"),
        }
        match impersonating(|| Ok(()), || Err::<u32, _>(denied()), revert) {
            Impersonated::Done(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
            other => panic!("the create failed: {other:?}"),
        }
        let ran = AtomicBool::new(false);
        let work = || {
            ran.store(true, Ordering::SeqCst);
            Ok(1u32)
        };
        match impersonating(|| Err(denied()), work, revert) {
            Impersonated::Done(Err(_)) => assert!(!ran.load(Ordering::SeqCst), "nothing runs unimpersonated"),
            other => panic!("the impersonation failed: {other:?}"),
        }
        match impersonating(
            || Ok(()),
            || -> io::Result<u32> { panic!("a create that panics") },
            revert,
        ) {
            Impersonated::Done(Err(_)) => {}
            other => panic!("the create panicked: {other:?}"),
        }
        assert_eq!(reverts.load(Ordering::SeqCst), 4, "one revert on each path");
        // Never on the caller's thread, so the reader itself never wears the canary's token.
        let caller = std::thread::current().id();
        match impersonating(|| Ok(()), || Ok(std::thread::current().id()), revert) {
            Impersonated::Done(Ok(id)) => assert_ne!(id, caller),
            other => panic!("{other:?}"),
        }
    }

    /// A revert that fails is `Unreverted` whatever the create did, with its error and what the create made, so the
    /// reader ends that canary and logs the error itself (W5V1-N1, W5V1-N2); the watch then ends for good: no native
    /// lease runs until the broker starts again.
    #[test]
    fn a_failed_revert_stops_the_watch_for_good() {
        let failed = || Err(io::Error::from_raw_os_error(1));
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        match impersonating(|| Ok(()), || Ok(5u32), failed) {
            Impersonated::Unreverted { error, made } => {
                assert_eq!(error.raw_os_error(), Some(1), "the revert's own error");
                assert_eq!(made, Some(5), "the canary it created comes back to be ended");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            impersonating(|| Ok(()), || Err::<u32, _>(denied()), failed),
            Impersonated::Unreverted { made: None, .. }
        ));
        assert!(matches!(
            impersonating(|| Err(denied()), || Ok(5u32), failed),
            Impersonated::Unreverted { made: None, .. }
        ));
        assert!(matches!(
            impersonating(
                || Ok(()),
                || -> io::Result<u32> { panic!("a create that panics") },
                failed
            ),
            Impersonated::Unreverted { made: None, .. }
        ));
        // The watch ends once a revert failed, whatever else holds, leases still running included.
        for broker_stop in [false, true] {
            for route_stop in [false, true] {
                for no_lease in [false, true] {
                    assert!(watch_ends(broker_stop, true, route_stop, no_lease));
                }
            }
        }
        // Otherwise as before: X7 keeps it while leases remain after the route stopped.
        assert!(!watch_ends(false, false, false, false));
        assert!(!watch_ends(false, false, true, false), "X7");
        assert!(watch_ends(false, false, true, true));
        assert!(watch_ends(true, false, false, false));
    }

    /// Y1: a first-process check that panics loses its notice, so the watch is cleared. A lease released in the life
    /// before takes no later notice as its first process (D6), and WS3's watcher closes it (W3V3-L1).
    #[test]
    fn a_panic_in_a_first_process_check_clears_the_watch() {
        use crate::broker::sidlease::{gap_ends_lease, watch_unbroken, WatchLiveness};
        let t0 = Instant::now();
        let mut w = WatchLiveness::at_start();
        w.renew(t0 + LIVE_FOR, t0);
        let released = w.live_epoch(t0);
        assert!(released.is_some());
        // A check that finishes leaves the watch as it was.
        assert!(contain(|| {}, || w.clear(t0)));
        assert_eq!(w.live_epoch(t0), released);
        // One that panics clears it.
        assert!(!contain(|| panic!("a first-process check that fails"), || w.clear(t0)));
        assert_eq!(w.live_epoch(t0), None);
        // The next good canary starts a new life: the lease released before it is not judged by a later notice and
        // is closed at its watcher's next round.
        w.renew(t0 + LIVE_FOR, t0);
        let now = w.live_epoch(t0);
        assert!(now.is_some());
        assert!(!watch_unbroken(released, now));
        assert!(gap_ends_lease(true, true, false, released, now));
    }

    /// N2: a start with no process ID cannot be checked; it is lost when it may be a lease's account's.
    #[test]
    fn a_start_with_no_process_id_is_lost_when_it_may_be_an_accounts() {
        let account = "S-1-5-21-1-2-3-1050";
        let accounts = [account.to_string()];
        assert!(unchecked_start(&start(0, Some(account)), &accounts));
        assert!(unchecked_start(&start(0, Some("s-1-5-21-1-2-3-1050")), &accounts));
        assert!(
            unchecked_start(&start(0, None), &accounts),
            "no SID either: may be the account's"
        );
        assert!(
            !unchecked_start(&start(0, Some("S-1-5-18")), &accounts),
            "another user's"
        );
        assert!(!unchecked_start(&start(0, None), &[]), "no native lease");
        assert!(!unchecked_start(&start(42, Some(account)), &accounts), "it has one");
        assert!(!unchecked_start(&start(42, None), &accounts));
    }

    /// N1, N2: notices with no SID or no process ID are counted for the summary, each kind on its own.
    #[test]
    fn notices_with_no_sid_or_no_process_id_are_counted() {
        let mut t = Timing::new(Instant::now());
        t.unusual(&start(42, LS));
        assert_eq!((t.no_sid, t.no_pid), (0, 0));
        t.unusual(&start(42, None));
        t.unusual(&start(43, None));
        t.unusual(&start(0, LS));
        t.unusual(&start(0, None));
        assert_eq!((t.no_sid, t.no_pid), (3, 2));
    }

    /// The lab's summary counters (where the canary delays go): the delays over 1, 2 and 3 s, the largest delay minus
    /// its offset (left out while the wall clock changed lately, or with no offset), and the longest creation. A
    /// summary starts them again.
    #[test]
    fn the_summary_counts_where_the_delays_fall() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut t = Timing::new(t0);
        t.spawned(ms(30));
        t.spawned(ms(80));
        t.spawned(ms(20));
        t.record(ms(500), Some(450_000), false, t0);
        t.record(ms(1_500), Some(1_480_000), false, t0);
        t.record(ms(2_500), Some(2_300_000), false, t0);
        t.record(ms(3_100), Some(1_000), true, t0);
        t.record(ms(4_100), None, false, t0);
        assert_eq!(t.count, 5);
        assert_eq!(t.over, [4, 3, 2]);
        assert_eq!(t.late, 1);
        assert_eq!(t.longest, ms(4_100));
        assert_eq!(
            t.outside,
            Some(200_000),
            "2.5 s minus 2.3 s; the clock-changed one is left out"
        );
        assert_eq!(t.creation, ms(80));
        assert_eq!(t.offsets, Some((1_000, 2_300_000)));
        // With coarse stamps the difference may be negative; it still counts.
        let mut t = Timing::new(t0);
        t.record(ms(15), Some(20_000), false, t0);
        assert_eq!(t.outside, Some(-5_000));
        // The summary is logged and the counters start again.
        t.record(ms(1_200), Some(1_000_000), false, t0 + SUMMARY_EVERY);
        assert_eq!(
            (t.count, t.over, t.outside, t.creation),
            (0, [0; 3], None, Duration::ZERO)
        );
    }

    /// N4: the notice's name is logged and reported cleaned, like other text the broker did not write.
    #[test]
    fn the_notice_name_is_cleaned() {
        assert_eq!(notice_name("setup.exe"), "setup.exe");
        assert_eq!(notice_name("set\nup.exe"), "setup.exe", "no forged log line");
        assert_eq!(
            notice_name("photo\u{202E}gpj.exe"),
            "photogpj.exe",
            "no direction override"
        );
        assert_eq!(notice_name(" app.exe "), "app.exe");
        assert_eq!(notice_name(&"a".repeat(1000)).chars().count(), NAME_MAX);
        assert_eq!(notice_name(""), "");
    }

    /// Y2: the unseen warning gets the notice's cleaned name; a notice with no name gives none.
    #[test]
    fn the_unseen_warning_gets_the_notices_cleaned_name() {
        assert_eq!(report_name(&start(42, LS)), Some("app.exe"));
        let unnamed = Start {
            name: String::new(),
            ..start(42, LS)
        };
        assert_eq!(report_name(&unnamed), None);
        let forged = Start {
            name: notice_name("set\nup\u{202E}.exe"),
            ..start(42, LS)
        };
        assert_eq!(report_name(&forged), Some("setup.exe"));
        assert_eq!(NAME_MAX, crate::broker::sidlease::REPORT_NAME_MAX);
    }

    #[test]
    fn a_sid_is_read_only_when_whole_and_valid() {
        // S-1-5-18 (LocalSystem): revision 1, one sub-authority, authority 5, sub-authority 18.
        let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_text(&system).as_deref(), Some("S-1-5-18"));
        assert_eq!(sid_text(&system[..10]), None, "cut short");
        assert_eq!(sid_text(&[]), None);
        let mut bad_revision = system;
        bad_revision[0] = 2;
        assert_eq!(sid_text(&bad_revision), None);
    }

    /// D1: a canary every period whatever the traffic, one at a time.
    #[test]
    fn canaries_go_out_every_period_one_at_a_time() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        assert_eq!(l.next(t0, 0, true), Next::Probe, "the first canary at once");
        l.probing(77, AT, 0, t0);
        assert_eq!(
            l.next(t0 + ms(500), 0, true),
            Next::Wait,
            "one canary at a time while no release asks"
        );
        assert_eq!(l.notice(5, LS, AT, t0 + ms(200), || false), None, "another process");
        let back = l.notice(77, LS, AT + MS, t0 + ms(300), || false).unwrap();
        assert_eq!(verdict(&back, false), Verdict::Renew);
        assert_eq!(back.delay, ms(300));
        l.proved(back.covers);
        assert_eq!(
            l.next(t0 + ms(1900), 0, true),
            Next::Wait,
            "busy or idle, the next one waits its period"
        );
        assert_eq!(l.next(t0 + CANARY_EVERY, 0, true), Next::Probe);
    }

    /// The timing values hold together (D1, D5), whatever the lab sets them to.
    #[test]
    fn the_canary_values_hold_together() {
        // A notice on time is never taken for one the query did not deliver.
        assert!(MAX_DELAY < CANARY_WAIT);
        // A good canary keeps the watch live past its own longest delay...
        assert!(MAX_DELAY < LIVE_FOR);
        // ... and past the next canary's: that one goes out at most a period and a read after the renewal (its send
        // time is taken before it is created, so its delay counts the creation) and may arrive at the full delay.
        assert!(CANARY_EVERY + READ_WAIT + MAX_DELAY < LIVE_FOR);
        assert_eq!(LIVE_FOR, CANARY_EVERY * 4, "four canary periods");
        // WS3 caps a renewal: a longer `LIVE_FOR` would be cut short.
        assert!(LIVE_FOR <= crate::broker::sidlease::WATCH_RENEW_MAX);
        // D86-3: every canary's handle is held while its notice is awaited (the hold counts from just
        // after its creation, the wait from just before).
        assert!(HOLD_ENDED >= CANARY_WAIT);
    }

    /// A run of canaries whose notices each arrive at the full `MAX_DELAY`, after one that arrived at once, keeps the
    /// watch in one life with no gap; the reader acts at most a read late.
    #[test]
    fn canaries_at_the_full_delay_keep_the_watch_live() {
        use crate::broker::sidlease::WatchLiveness;
        let t0 = Instant::now();
        let mut w = WatchLiveness::at_start();
        let mut l = Liveness::default();
        let mut now = t0;
        let mut life = None;
        for round in 0..12u32 {
            while l.next(now, 0, true) != Next::Probe {
                now += READ_WAIT;
            }
            l.probing(100 + round, AT, 0, now);
            let delay = if round == 0 {
                Duration::from_millis(15)
            } else {
                MAX_DELAY
            };
            let arrived = now + delay;
            if life.is_some() {
                assert_eq!(
                    w.live_epoch(arrived),
                    life,
                    "round {round}: lapsed before its canary arrived"
                );
            }
            let back = l.notice(100 + round, LS, AT + MS, arrived, || false).unwrap();
            assert_eq!(verdict(&back, false), Verdict::Renew, "round {round}");
            l.proved(back.covers);
            w.renew(arrived + LIVE_FOR, arrived);
            let now_life = w.live_epoch(arrived);
            assert!(now_life.is_some());
            if life.is_some() {
                assert_eq!(now_life, life, "round {round}: one life throughout");
            }
            life = now_life;
            now = arrived;
        }
        // One past the full delay clears it.
        while l.next(now, 0, true) != Next::Probe {
            now += READ_WAIT;
        }
        l.probing(999, AT, 0, now);
        let back = l
            .notice(999, LS, AT + MS, now + MAX_DELAY + Duration::from_millis(1), || false)
            .unwrap();
        assert_eq!(verdict(&back, false), Verdict::Clear("the canary's notice was late"));
    }

    #[test]
    fn a_canary_never_seen_opens_the_query_again() {
        let t0 = Instant::now();
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        assert_eq!(l.next(t0 + CANARY_WAIT - Duration::from_millis(1), 0, true), Next::Wait);
        assert_eq!(l.next(t0 + CANARY_WAIT, 0, true), Next::Failed(77));
    }

    /// D5, W5 and the 1587e66 verification: a late canary, one naming another user, or a stuck worker clears the watch.
    #[test]
    fn only_a_timely_canary_with_its_own_sid_renews_and_anything_else_clears() {
        let t0 = Instant::now();
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        let late = l
            .notice(77, LS, AT, t0 + MAX_DELAY + Duration::from_millis(1), || false)
            .unwrap();
        assert!(matches!(verdict(&late, false), Verdict::Clear(_)), "late (D5)");

        l.probing(78, AT, 0, t0);
        let on_time = l.notice(78, LS, AT, t0 + MAX_DELAY, || false).unwrap();
        assert_eq!(verdict(&on_time, false), Verdict::Renew);
        assert!(
            matches!(verdict(&on_time, true), Verdict::Clear(_)),
            "the worker is stuck"
        );

        for sid in [Some("S-1-5-18"), Some("S-1-5-21-1-2-3-1050"), None] {
            l.probing(79, AT, 0, t0);
            let back = l.notice(79, sid, AT, t0, || false).unwrap();
            assert!(!back.sid_ok, "{sid:?} is not the canary's user (W5)");
            assert!(matches!(verdict(&back, false), Verdict::Clear(_)));
        }
        l.probing(80, AT, 0, t0);
        let back = l.notice(80, Some("s-1-5-19"), AT, t0, || false).unwrap();
        assert_eq!(verdict(&back, false), Verdict::Renew, "SIDs compare ignoring case");
    }

    /// X1 and X5: the canary is its process ID and a notice time within WS3's window of its creation.
    #[test]
    fn the_canary_is_known_by_its_id_and_its_creation_time() {
        let t0 = Instant::now();
        let mut l = Liveness::default();
        l.probing(77, AT, 1, t0);
        // A queued notice of an earlier process that had the same ID: the watch is late, so it clears; the canary
        // is still awaited.
        let earlier = l.notice(77, LS, AT - 5_000 * MS, t0, || false).unwrap();
        assert!(!earlier.tied);
        assert!(matches!(verdict(&earlier, false), Verdict::Clear(_)));
        assert_eq!(l.next(t0, 1, true), Next::Wait, "still in flight");
        let back = l.notice(77, LS, AT + MS, t0, || false).unwrap();
        assert!(back.tied);
        assert_eq!(verdict(&back, false), Verdict::Renew);
        assert_eq!(back.covers, 1);
        assert_eq!(l.notice(77, LS, AT + MS, t0, || false), None, "its flight ended");

        // No notice time, or no creation time read: nothing ties, so nothing renews.
        l.probing(78, AT, 1, t0);
        assert!(!l.notice(78, LS, 0, t0, || false).unwrap().tied);
        l.probing(79, 0, 1, t0);
        assert!(!l.notice(79, LS, AT, t0, || false).unwrap().tied);
    }

    /// Decision 77: a canary whose notice is stamped across a wall-clock step cannot be tied by time. Near a change it
    /// is no answer (no proof, no clear; the deadline decides and the next canary goes out), never a proof; away from
    /// one it is a sign of loss as before. The step is simulated through WS3's `ClockWatch`, readings a canary period
    /// apart, with the lab's measured step (P: -3.2 s).
    #[test]
    fn a_canary_untied_across_a_clock_step_is_no_answer() {
        use crate::clock::ClockWatch;
        let window_ms = crate::broker::sidlease::clock_window_ms();
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let period_ms = CANARY_EVERY.as_millis() as u64;
        // The interrupt clock (ms) and the wall clock (FILETIME) read together at each canary.
        let mut clocks = ClockWatch::default();
        let mut interrupt = 1_000_000u64;
        let mut wall = AT;
        assert!(!clocks.read_at(wall, interrupt));
        let step_back = 3_200 * MS;

        // The canary is created at `AT`; the wall clock steps back 3.2 s before its notice is stamped.
        let mut l = Liveness::default();
        l.probing(77, AT, 1, t0);
        interrupt += period_ms;
        wall += period_ms * MS;
        wall -= step_back;
        let noticed_at = AT + 50 * MS - step_back;
        assert!(!created_near(AT, noticed_at), "the step breaks the tie");
        // The notice is handled with a fresh reading, as `Shared::clock_changed_lately` takes one.
        let changed_lately = |c: &mut ClockWatch, wall: u64, now_ms: u64| {
            c.read_at(wall, now_ms);
            c.changed_since(now_ms.saturating_sub(window_ms))
        };
        let back = l
            .notice(77, LS, noticed_at, t0 + ms(50), || {
                changed_lately(&mut clocks, wall, interrupt)
            })
            .unwrap();
        assert!(!back.tied && back.untold);
        assert_eq!(verdict(&back, false), Verdict::NoAnswer, "neither proof nor loss");
        assert!(
            matches!(verdict(&back, true), Verdict::Clear(_)),
            "a stuck worker still clears"
        );
        // Never a proof: the ask stays open, the flight ended, so a new canary goes out at once.
        assert_eq!(l.notice(77, LS, noticed_at, t0, || true), None, "its flight ended");
        assert_eq!(
            l.next(t0 + ms(60), 1, true),
            Next::Probe,
            "the release's ask is still open"
        );

        // The next canary, created and stamped after the step, ties and proves as usual.
        l.probing(78, wall, 1, t0 + ms(60));
        let back = l.notice(78, LS, wall + MS, t0 + ms(100), || true).unwrap();
        assert!(back.tied && !back.untold);
        assert_eq!(verdict(&back, false), Verdict::Renew);

        // Once the change is older than WS3's window, an untied canary is a sign of loss again.
        interrupt += window_ms + period_ms;
        wall += (window_ms + period_ms) * MS;
        l.probing(79, wall, 2, t0 + ms(200));
        let queued = l
            .notice(79, LS, wall - 5_000 * MS, t0 + ms(250), || {
                changed_lately(&mut clocks, wall, interrupt)
            })
            .unwrap();
        assert!(!queued.tied && !queued.untold);
        assert!(matches!(verdict(&queued, false), Verdict::Clear(_)));
        assert_eq!(l.next(t0 + ms(260), 2, true), Next::Wait, "still awaited");

        // A steady clock gives no excuse at all.
        let mut steady = ClockWatch::default();
        steady.read_at(AT, 5_000);
        l.probing(80, AT, 3, t0);
        let back = l
            .notice(80, LS, AT - 5_000 * MS, t0, || {
                changed_lately(&mut steady, AT + 2_000 * MS, 7_000)
            })
            .unwrap();
        assert!(!back.untold);
        assert!(matches!(verdict(&back, false), Verdict::Clear(_)));
    }

    /// W1: a release's ask is answered only by a canary created after it, and only by one that renewed.
    #[test]
    fn a_release_is_proven_only_by_a_renewing_canary_created_after_its_ask() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        let back = l.notice(77, LS, AT, t0, || false).unwrap();
        l.proved(back.covers);
        assert_eq!(
            l.next(t0 + ms(100), 1, true),
            Next::Probe,
            "a release asked: a canary at once"
        );
        l.probing(78, AT, 1, t0 + ms(100));
        assert_eq!(
            l.next(t0 + ms(100), 1, true),
            Next::Wait,
            "its ask is covered: no other canary"
        );
        let back = l.notice(78, LS, AT, t0 + ms(200), || false).unwrap();
        assert_eq!(back.covers, 1, "answers the first ask only");
        l.proved(back.covers);
        assert_eq!(
            l.next(t0 + ms(200), 2, true),
            Next::Probe,
            "the second ask came after that canary"
        );
        l.probing(79, AT, 2, t0 + ms(200));
        let late = l.notice(79, LS, AT, t0 + ms(200) + MAX_DELAY * 2, || false).unwrap();
        assert!(matches!(verdict(&late, false), Verdict::Clear(_)), "late: not proved");
        assert_eq!(
            l.next(t0 + ms(300) + MAX_DELAY * 2, 2, true),
            Next::Probe,
            "a late canary proves nothing: another at once"
        );
    }

    /// Decision 86 with D86-1: a release that asks while a canary is awaited gets its own canary at once and is
    /// proven by it without waiting for the other, which stays awaited and judged. The periodic canary goes out a
    /// period after the release's, once none is awaited.
    #[test]
    fn an_ask_during_a_flight_is_proven_by_a_new_canary_at_once() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        assert_eq!(
            l.next(t0 + ms(100), 0, true),
            Next::Wait,
            "no ask: the awaited canary is waited for"
        );
        assert_eq!(
            l.next(t0 + ms(100), 1, true),
            Next::Probe,
            "a release asked: its canary at once"
        );
        l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
        assert_eq!(l.next(t0 + ms(150), 1, true), Next::Wait, "its ask is covered");
        let back = l.notice(78, LS, AT + 101 * MS, t0 + ms(400), || false).unwrap();
        assert_eq!((back.covers, back.delay, back.created), (1, ms(300), AT + 100 * MS));
        assert_eq!(verdict(&back, false), Verdict::Renew);
        l.proved(back.covers);
        assert_eq!(
            proof(true, back.covers, Ask(1), ms(3_200)),
            Proof::Proven,
            "proven 300 ms after its canary went out, canary 77 still awaited"
        );
        // Canary 77 is judged when its notice comes: on time, it renews.
        let old = l.notice(77, LS, AT + MS, t0 + ms(1_500), || false).unwrap();
        assert_eq!((old.covers, old.created), (0, AT));
        assert_eq!(verdict(&old, false), Verdict::Renew);
        assert_eq!(
            l.notice(77, LS, AT + MS, t0 + ms(1_600), || false),
            None,
            "awaited no more"
        );
        // The periodic canary goes out a period after the release's canary, not after canary 77.
        assert_eq!(l.next(t0 + ms(2_050), 1, true), Next::Wait);
        assert_eq!(l.next(t0 + ms(100) + CANARY_EVERY, 1, true), Next::Probe);
    }

    /// Decision 86: the asks made before a canary's creation share it; a later ask is not answered by it.
    #[test]
    fn two_asks_share_one_canary() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        // Two releases ask before the reader acts.
        assert_eq!(l.next(t0 + ms(50), 2, true), Next::Probe);
        l.probing(78, AT + 50 * MS, 2, t0 + ms(50));
        assert_eq!(l.next(t0 + ms(60), 2, true), Next::Wait, "one canary for both");
        let back = l.notice(78, LS, AT + 51 * MS, t0 + ms(300), || false).unwrap();
        assert_eq!(verdict(&back, false), Verdict::Renew);
        l.proved(back.covers);
        for ask in [Ask(1), Ask(2)] {
            assert_eq!(proof(true, back.covers, ask, ms(10)), Proof::Proven, "{ask:?}");
        }
        assert_eq!(proof(true, back.covers, Ask(3), ms(10)), Proof::Waiting, "a later ask");
        assert_eq!(
            l.next(t0 + ms(310), 2, true),
            Next::Wait,
            "both answered: no other canary"
        );
        assert_eq!(l.next(t0 + ms(310), 3, true), Next::Probe, "the later ask gets its own");
    }

    /// D86-1: the canary a release's canary went out beside is judged as any canary. On time it renews, answering
    /// only the asks made before its own creation, never the one that superseded it; late, naming another user or
    /// stamped at another time, it clears.
    #[test]
    fn a_superseded_canary_is_judged_as_any_canary() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let two = || {
            let mut l = Liveness::default();
            l.probing(77, AT, 0, t0);
            l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
            l
        };
        let mut l = two();
        let on_time = l.notice(77, LS, AT + MS, t0 + ms(800), || false).unwrap();
        assert_eq!(verdict(&on_time, false), Verdict::Renew);
        assert_eq!(on_time.covers, 0);
        assert_eq!(
            proof(true, on_time.covers, Ask(1), ms(10)),
            Proof::Waiting,
            "never the ask that superseded it"
        );
        let mut l = two();
        let late = l.notice(77, LS, AT + MS, t0 + MAX_DELAY + ms(1), || false).unwrap();
        assert_eq!(verdict(&late, false), Verdict::Clear("the canary's notice was late"));
        let mut l = two();
        let other = l.notice(77, Some("S-1-5-18"), AT + MS, t0 + ms(800), || false).unwrap();
        assert_eq!(
            verdict(&other, false),
            Verdict::Clear("the canary's notice names another user (W5)")
        );
        // Stamped at another time: an earlier process's with its ID. It clears, and canary 77 stays awaited.
        let mut l = two();
        let untied = l.notice(77, LS, AT - 5_000 * MS, t0 + ms(800), || false).unwrap();
        assert!(!untied.tied);
        assert!(matches!(verdict(&untied, false), Verdict::Clear(_)));
        let own = l.notice(77, LS, AT + MS, t0 + ms(900), || false).unwrap();
        assert!(own.tied, "still awaited");
    }

    /// D86-1: a canary a release's canary went out beside that is never seen fails the query (the watch is cleared
    /// as it closes), even when the release's canary was good. Every canary is judged or fails the query.
    #[test]
    fn a_lost_superseded_canary_fails_the_query() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
        let back = l.notice(78, LS, AT + 101 * MS, t0 + ms(300), || false).unwrap();
        assert_eq!(verdict(&back, false), Verdict::Renew);
        l.proved(back.covers);
        assert_eq!(l.next(t0 + CANARY_WAIT - ms(1), 1, true), Next::Wait);
        assert_eq!(l.next(t0 + CANARY_WAIT, 1, true), Next::Failed(77));
    }

    /// D86-3: two awaited canaries are matched by their own IDs. Each notice is judged against its own canary's
    /// creation time, asks and send time, never the other's.
    #[test]
    fn two_flights_are_matched_by_their_own_ids() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        l.probing(78, AT + 5_000 * MS, 1, t0 + ms(5_000));
        // 78's ID stamped at 77's creation: it would tie to 77's record, but not to 78's own.
        let wrong = l.notice(78, LS, AT + MS, t0 + ms(5_100), || false).unwrap();
        assert!(!wrong.tied);
        assert_eq!(wrong.created, AT + 5_000 * MS);
        // Out of order: 78's own notice, then 77's, each with its own asks and delay.
        let b78 = l.notice(78, LS, AT + 5_001 * MS, t0 + ms(5_200), || false).unwrap();
        assert_eq!((b78.tied, b78.covers, b78.delay), (true, 1, ms(200)));
        assert_eq!(verdict(&b78, false), Verdict::Renew);
        let b77 = l.notice(77, LS, AT + MS, t0 + ms(5_300), || false).unwrap();
        assert_eq!((b77.tied, b77.covers, b77.delay), (true, 0, ms(5_300)));
        assert_eq!(
            verdict(&b77, false),
            Verdict::Clear("the canary's notice was late"),
            "its own delay"
        );
        assert_eq!(
            l.notice(79, LS, AT + MS, t0 + ms(5_400), || false),
            None,
            "no canary has that ID"
        );
    }

    /// D86-3: a canary's own notice is consumed whatever user it names, so one with no SID never reaches WS3 as a
    /// possible first process. A notice with a canary's ID that is not tied goes on, as any start.
    #[test]
    fn a_superseded_notice_with_no_sid_is_consumed() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
        let no_sid = l.notice(77, None, AT + MS, t0 + ms(600), || false).unwrap();
        assert!(no_sid.tied && !no_sid.sid_ok);
        assert!(!goes_on(Some(&no_sid)), "consumed");
        assert_eq!(
            verdict(&no_sid, false),
            Verdict::Clear("the canary's notice names another user (W5)")
        );
        let earlier = l.notice(78, None, AT - 5_000 * MS, t0 + ms(700), || false).unwrap();
        assert!(!earlier.tied);
        assert!(
            goes_on(Some(&earlier)),
            "an earlier process's: on to the first-process path"
        );
        assert!(goes_on(None), "any other start");
    }

    /// Decision 86: a release's canary that lands after the release's window but within `MAX_DELAY` (here 3.6 s)
    /// renews the watch, and that release is refused. The window covers the lab's longest delay so far.
    #[test]
    fn a_release_canary_at_3_6_s_refuses_the_release_and_keeps_the_watch_live() {
        use crate::broker::sidlease::WatchLiveness;
        let ms = Duration::from_millis;
        let window = super::super::flow::CANARY_WINDOW;
        assert!(
            window >= ms(3_000) + READ_WAIT,
            "the lab's longest delay (about 3.0 s) and a read"
        );
        assert!(window < ms(3_600) && ms(3_600) <= MAX_DELAY);
        let t0 = Instant::now();
        let mut w = WatchLiveness::at_start();
        w.renew(t0 + LIVE_FOR, t0);
        let life = w.live_epoch(t0);
        assert!(life.is_some());
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        // The release asks at 500 ms and its canary goes out at once.
        let asked_at = t0 + ms(500);
        assert_eq!(l.next(asked_at, 1, true), Next::Probe);
        l.probing(78, AT + 500 * MS, 1, asked_at);
        let left = |at: Instant| window.saturating_sub(at.saturating_duration_since(asked_at));
        assert_eq!(proof(true, 0, Ask(1), left(asked_at + ms(3_000))), Proof::Waiting);
        assert_eq!(
            proof(true, 0, Ask(1), left(asked_at + window)),
            Proof::Refused,
            "its window ran out"
        );
        // At 3.6 s the canary is noticed, on time for the watch.
        let at = asked_at + ms(3_600);
        assert_eq!(w.live_epoch(at), life);
        let back = l.notice(78, LS, AT + 501 * MS, at, || false).unwrap();
        assert_eq!(back.delay, ms(3_600));
        assert_eq!(verdict(&back, false), Verdict::Renew);
        w.renew(at + LIVE_FOR, at);
        assert_eq!(w.live_epoch(at + LIVE_FOR - ms(1)), life, "live, in the same life");
    }

    /// Decision 86: a release's canary is judged like any other. Lost, it fails the query (the watch is cleared as the
    /// query closes), even when the canary it went out beside was good; later than `MAX_DELAY`, it clears.
    #[test]
    fn a_lost_or_late_release_canary_clears_the_watch() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
        let back = l.notice(77, LS, AT + MS, t0 + ms(500), || false).unwrap();
        assert_eq!(verdict(&back, false), Verdict::Renew, "the other canary was good");
        assert_eq!(l.next(t0 + ms(99) + CANARY_WAIT, 1, true), Next::Wait);
        assert_eq!(
            l.next(t0 + ms(100) + CANARY_WAIT, 1, true),
            Next::Failed(78),
            "the release's canary is lost"
        );

        let mut l = Liveness::default();
        l.probing(77, AT, 0, t0);
        l.probing(78, AT + 100 * MS, 1, t0 + ms(100));
        let late = l
            .notice(78, LS, AT + 101 * MS, t0 + ms(101) + MAX_DELAY, || false)
            .unwrap();
        assert_eq!(verdict(&late, false), Verdict::Clear("the canary's notice was late"));
    }

    /// Decision 86: under a flood of asks, canaries for releases stop once `HELD_MAX` handles are held; the periodic
    /// canary goes on (and answers the waiting asks), and the awaited canaries never outnumber the handles held. Both
    /// with notices that never come and with notices that come at once.
    #[test]
    fn the_held_canaries_stay_bounded_under_a_flood_of_asks() {
        use std::rc::Rc;
        let ms = Duration::from_millis;
        let periodic_in_window = (HOLD_ENDED.as_millis() / CANARY_EVERY.as_millis()) as usize + 1;
        for noticed in [false, true] {
            let t0 = Instant::now();
            let mut l = Liveness::default();
            let mut canaries: Canaries<Rc<u32>> = Canaries::default();
            let (mut asked, mut pid, mut most, mut proved) = (0u64, 1_000u32, 0usize, 0u64);
            let mut now = t0;
            // A minute with a release asking at every read.
            while now < t0 + ms(60_000) {
                asked += 1;
                match l.next(now, asked, canaries.room(now)) {
                    Next::Probe => {
                        pid += 1;
                        l.probing(pid, AT, asked, now);
                        canaries.fly(Rc::new(pid), now, now);
                    }
                    // The query opens again: the canaries go with it.
                    Next::Failed(_) => {
                        l = Liveness::default();
                        canaries = Canaries::default();
                    }
                    Next::Wait => {}
                }
                if noticed {
                    if let Some(back) = l.notice(pid, LS, AT + MS, now + ms(15), || false) {
                        if verdict(&back, false) == Verdict::Renew {
                            l.proved(back.covers);
                            proved = proved.max(back.covers);
                        }
                    }
                }
                most = most.max(canaries.len());
                assert!(l.flights.len() <= canaries.len());
                now += READ_WAIT;
            }
            assert!(most >= HELD_MAX, "noticed {noticed}: the cap was reached ({most})");
            assert!(most <= HELD_MAX + periodic_in_window, "noticed {noticed}: {most} held");
            if noticed {
                assert!(
                    proved + 25 >= asked,
                    "the asks are still answered, at the latest by a periodic canary"
                );
            }
        }
    }

    #[test]
    fn the_notice_time_offset_is_signed_and_unknown_without_both_times() {
        assert_eq!(offset_us(AT, AT + 30), Some(3), "stamped after the creation");
        assert_eq!(offset_us(AT, AT - 20_000), Some(-2_000));
        assert_eq!(offset_us(0, AT), None);
        assert_eq!(offset_us(AT, 0), None);
    }

    /// A1, W5V3-N1 and D86-3: every canary is held until WS3's tie window has passed since its creation, also when
    /// canaries follow each other quickly, and is let go only when a new canary flies. That is longer than a canary
    /// is awaited, so an awaited canary's ID is never reused.
    #[test]
    fn canaries_are_held_until_their_tie_window_has_passed() {
        use std::rc::Rc;
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let ids: Vec<Rc<u64>> = (0..8).map(Rc::new).collect();
        let held = |c: &Rc<u64>| Rc::strong_count(c) == 2;
        let mut canaries: Canaries<Rc<u64>> = Canaries::default();
        // Six canaries 200 ms apart (releases asking while one is awaited): each is held.
        for (i, c) in ids.iter().take(6).enumerate() {
            let at = t0 + ms(200 * i as u64);
            canaries.fly(c.clone(), at, at);
        }
        assert!(ids[..6].iter().all(held), "all six held inside the window");
        // The next canary, once the window has passed for the first two only.
        let at = t0 + HOLD_ENDED + ms(300);
        canaries.fly(ids[6].clone(), at, at);
        assert!(!held(&ids[0]) && !held(&ids[1]), "past the window: let go");
        assert!(ids[2..7].iter().all(held), "still inside it: held");
        // Every earlier canary is let go once its window has passed and a new canary flies.
        let at = t0 + HOLD_ENDED * 2 + ms(1_000);
        canaries.fly(ids[7].clone(), at, at);
        assert!(ids[..7].iter().all(|c| !held(c)));
        assert!(held(&ids[7]));
        assert_eq!(canaries.len(), 1);
        assert!(HOLD_ENDED >= crate::sys::procs::NOTICE_BEFORE_LIMIT);
        assert!(HOLD_ENDED >= CANARY_WAIT, "held longer than awaited");
    }

    /// W5V6-N1: an awaited canary's handle is never let go, however long the next canary's creation takes. Handles go
    /// by the instant `next` judged; the awaited canary fails the query at its wait's end with its handle still held,
    /// and its ID is named.
    #[test]
    fn a_slow_creation_never_lets_an_awaited_canary_go() {
        use std::rc::Rc;
        let ms = Duration::from_millis;
        for creation in [ms(0), ms(100), ms(500), ms(5_000)] {
            let t0 = Instant::now();
            let mut l = Liveness::default();
            let mut canaries: Canaries<Rc<u32>> = Canaries::default();
            let awaited = Rc::new(77);
            // Sent at t0, held from just after a 50 ms creation; its notice never comes.
            l.probing(77, AT, 0, t0);
            canaries.fly(awaited.clone(), t0, t0 + ms(50));
            // A release asks just before the awaited canary's wait ends: its canary goes out beside it.
            let judged = t0 + CANARY_WAIT - ms(1);
            assert_eq!(l.next(judged, 1, canaries.room(judged)), Next::Probe);
            l.probing(78, AT + 100 * MS, 1, judged);
            canaries.fly(Rc::new(78), judged, judged + creation);
            assert_eq!(
                Rc::strong_count(&awaited),
                2,
                "creation {creation:?}: still held while awaited"
            );
            assert_eq!(
                l.next(judged + creation.max(ms(1)), 1, true),
                Next::Failed(77),
                "creation {creation:?}: the query fails with the handle held, naming the canary"
            );
            assert_eq!(Rc::strong_count(&awaited), 2);
        }
    }

    /// Lab check (section 12, W5, W6, X1), as SYSTEM, the broker's account: the canary, a LocalService process ended
    /// before it ran and created by a thread acting as LocalService, is noticed with LocalService's SID (the creating
    /// thread's user, W5) and a `TIME_CREATED` within WS3's window of its creation time; WMI's report of dropped events
    /// opens. Prints the delay and the offset.
    #[test]
    #[ignore]
    fn a_local_service_canary_is_noticed_with_its_own_sid_and_time() {
        let starts = Starts::open().expect("open the process-start trace and the report of dropped events");
        let user = CanaryUser::logon().expect("log on LocalService (needs SYSTEM)");
        // The installed broker when there is one, so LocalService's read of the module folder is tried too.
        let installed = crate::paths::Paths::system().broker_exe();
        let image = if installed.is_file() {
            installed
        } else {
            std::env::current_exe().unwrap()
        };
        println!("canary image: {}", image.display());
        let c = user
            .spawn(&image)
            .expect("create the canary while impersonating LocalService");
        // The impersonation stayed on the canary's own thread: this thread wears no token.
        {
            use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_TOKEN};
            use windows_sys::Win32::Security::TOKEN_QUERY;
            use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
            let mut token = std::ptr::null_mut();
            // SAFETY: the current thread's pseudo handle; a token handle to fill.
            let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0;
            // SAFETY: plain call right after.
            let last = unsafe { GetLastError() };
            if opened {
                drop(crate::sys::Handle(token));
            }
            assert!(!opened && last == ERROR_NO_TOKEN, "the test's thread impersonates");
        }
        let mut l = Liveness::default();
        l.probing(c.pid, c.created, 0, c.sent);
        let deadline = Instant::now() + CANARY_WAIT;
        while Instant::now() < deadline {
            if let Some(s) = starts.next(Duration::from_millis(500)).unwrap() {
                if let Some(back) = l.notice(s.pid, s.sid.as_deref(), s.noticed_at, Instant::now(), || false) {
                    let offset = offset_us(c.created, s.noticed_at);
                    println!(
                        "canary {}: noticed after {:?}; TIME_CREATED minus creation {offset:?} µs",
                        c.pid, back.delay
                    );
                    assert!(back.sid_ok, "the notice names {:?}, not LocalService (W5)", s.sid);
                    assert!(back.tied, "{} against {} (X1)", c.created, s.noticed_at);
                    assert!(!starts.dropped().unwrap(), "WMI reported dropped events");
                    return;
                }
            }
        }
        panic!("the canary {} was not noticed", c.pid);
    }
}
