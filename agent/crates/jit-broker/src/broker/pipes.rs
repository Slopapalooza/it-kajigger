//! Serving the three pipes (contract section 3): accept loops, per-connection limits, rate limits, and timeouts.
//! The caller's identity is read from the connection once, after its first frame.
//!
//! A pipe name someone else already holds never stops the broker: that pipe is retried every 30 s on a thread of
//! its own, and the holder is reported (`pipe_squatted`, critical) once per process ID.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kajigger_jit_common::consts::MAX_FRAME_UI;
use kajigger_jit_common::logon::LogonRequest;
use kajigger_jit_common::ui::{ReasonCode, UiRequest, UiResponse};
use serde_json::json;
use zeroize::Zeroizing;

use crate::callers::{self, Caller};
use crate::sys::pipe::{self as syspipe, ConnError, PipeConn, PipeKind, PipeServer, PipeStopper};

use super::{agent, login, ui, Shared};

/// Time to wait for the first frame of a new UI or logon connection (until then it holds an instance without
/// being identified).
pub(super) const FIRST_FRAME: Duration = Duration::from_secs(5);
/// Time to wait for the next request on an idle UI or logon connection (`wait_events` itself takes up to 25 s).
pub(super) const IDLE: Duration = Duration::from_secs(120);
/// Time allowed for the rest of a frame once its length arrived.
pub(super) const BODY: Duration = Duration::from_secs(5);
const WRITE: Duration = Duration::from_secs(5);
/// UI connections at once, and per session.
const MAX_UI: u32 = 64;
const MAX_UI_PER_SESSION: usize = 8;
/// UI connections per session that were accepted but have not sent their first frame yet.
const MAX_UI_UNIDENTIFIED_PER_SESSION: usize = 4;
/// How often a pipe whose name is taken is tried again.
const RECLAIM_EVERY: Duration = Duration::from_secs(30);
/// Requests per second per connection (burst, refill).
const BURST: f64 = 40.0;
const RATE: f64 = 20.0;

/// The elevation pipe is served only while the native route is certified (F10): whether it is wanted, and the
/// stopper of its accept loop once it runs.
static ELEVATE_WANTED: AtomicBool = AtomicBool::new(false);
static ELEVATE_STOPPER: Mutex<Option<PipeStopper>> = Mutex::new(None);

/// Stops serving the elevation pipe: its accept loop ends and closes the waiting instance, and a retry of a taken
/// name gives up. Connections already accepted go on; each request on them is checked against the route again.
pub fn stop_elevate() {
    ELEVATE_WANTED.store(false, Ordering::SeqCst);
    if let Some(s) = ELEVATE_STOPPER.lock().unwrap_or_else(|e| e.into_inner()).take() {
        s.stop();
    }
}

fn elevate_unwanted(kind: PipeKind) -> bool {
    kind == PipeKind::Elevate && !ELEVATE_WANTED.load(Ordering::SeqCst)
}

/// Starts the accept loop of one pipe. When the name is already taken, the pipe is retried every 30 s on a thread
/// of its own and the holder is reported; that is not an error for the broker. Errors only when a thread cannot
/// be started.
pub fn serve(shared: &Arc<Shared>, kind: PipeKind) -> anyhow::Result<()> {
    if kind == PipeKind::Elevate {
        ELEVATE_WANTED.store(true, Ordering::SeqCst);
    }
    match PipeServer::create(kind, limit(kind)) {
        Ok(server) => accept_loop(shared, kind, server),
        Err(e) => {
            log::error!(
                "the pipe {} could not be created (is another program using its name?): {e}",
                kind.name()
            );
            let s = shared.clone();
            std::thread::Builder::new()
                .name(format!("pipe-{kind:?}-reclaim"))
                .spawn(move || reclaim(&s, kind))?;
            Ok(())
        }
    }
}

fn limit(kind: PipeKind) -> u32 {
    match kind {
        PipeKind::Ui => MAX_UI,
        PipeKind::Logon => 8,
        PipeKind::Agent => 2,
        // One connection per provider instance; at most 4 at a time (section 3.4).
        PipeKind::Elevate => 4,
    }
}

/// Reports who holds the pipe name, then tries to create the pipe every [`RECLAIM_EVERY`] until it works or the
/// broker stops.
fn reclaim(shared: &Arc<Shared>, kind: PipeKind) {
    let mut reported: HashSet<Option<u32>> = HashSet::new();
    loop {
        report_holder(shared, kind, &mut reported);
        let wake = Instant::now() + RECLAIM_EVERY;
        while Instant::now() < wake {
            if shared.stop.load(Ordering::SeqCst) || elevate_unwanted(kind) {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        match PipeServer::create(kind, limit(kind)) {
            Ok(server) => {
                log::info!("the pipe {} is served now", kind.name());
                if let Err(e) = accept_loop(shared, kind, server) {
                    log::error!("the pipe {} could not be served: {e}", kind.name());
                }
                return;
            }
            Err(e) => log::warn!("the pipe {} still cannot be created: {e}", kind.name()),
        }
    }
}

/// One `pipe_squatted` event per process that holds the name (an unknown process counts once).
fn report_holder(shared: &Arc<Shared>, kind: PipeKind, reported: &mut HashSet<Option<u32>>) {
    let (pid, image) = match syspipe::pipe_holder(kind.name()) {
        Ok(h) => (
            Some(h.pid),
            h.image.map(|i| crate::util::clean_text(&i.to_string_lossy())),
        ),
        // Nobody holds the name now: the next attempt will most likely work.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            log::warn!("the holder of the pipe {} could not be read: {e}", kind.name());
            (None, None)
        }
    };
    if !reported.insert(pid) {
        return;
    }
    let mut core = shared.lock();
    shared.report_event(
        &mut core,
        "pipe_squatted",
        "critical",
        "Another program holds the name of a broker pipe; the broker cannot serve it.",
        json!({"pipe": kind.name(), "pid": pid, "image": image}),
    );
}

/// Counts a UI connection that has not sent its first frame yet against its session, until dropped.
struct Unidentified {
    map: Arc<Mutex<HashMap<u32, usize>>>,
    session: u32,
}

impl Unidentified {
    fn admit(map: &Arc<Mutex<HashMap<u32, usize>>>, session: u32) -> Option<Unidentified> {
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(session).or_default();
        if *n >= MAX_UI_UNIDENTIFIED_PER_SESSION {
            return None;
        }
        *n += 1;
        Some(Unidentified {
            map: map.clone(),
            session,
        })
    }
}

impl Drop for Unidentified {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.session) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.session);
            }
        }
    }
}

fn accept_loop(shared: &Arc<Shared>, kind: PipeKind, mut server: PipeServer) -> anyhow::Result<()> {
    shared
        .pipe_stoppers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(server.stopper());
    if kind == PipeKind::Elevate {
        let mut slot = ELEVATE_STOPPER.lock().unwrap_or_else(|e| e.into_inner());
        if elevate_unwanted(kind) {
            return Ok(());
        }
        if let Some(old) = slot.replace(server.stopper()) {
            old.stop();
        }
    }
    if shared.stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    let s = shared.clone();
    std::thread::Builder::new()
        .name(format!("pipe-{kind:?}"))
        .spawn(move || {
            let per_session: Arc<Mutex<HashMap<u32, usize>>> = Arc::default();
            let unidentified: Arc<Mutex<HashMap<u32, usize>>> = Arc::default();
            let total = Arc::new(AtomicUsize::new(0));
            loop {
                match server.accept() {
                    Ok(conn) => {
                        if s.stop.load(Ordering::SeqCst) {
                            conn.close();
                            return;
                        }
                        let pending = if kind == PipeKind::Ui {
                            // A session may hold only a few connections that have not said anything yet.
                            match conn
                                .client_session()
                                .ok()
                                .and_then(|session| Unidentified::admit(&unidentified, session))
                            {
                                Some(p) => Some(p),
                                None => {
                                    drop(conn);
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let s2 = s.clone();
                        let per = per_session.clone();
                        let tot = total.clone();
                        let _ = std::thread::Builder::new()
                            .name(format!("conn-{kind:?}"))
                            .spawn(move || {
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match kind {
                                    PipeKind::Ui => ui_conn(&s2, conn, pending, &per, &tot),
                                    PipeKind::Logon => logon_conn(&s2, conn),
                                    PipeKind::Agent => agent::run(&s2, conn),
                                    PipeKind::Elevate => super::native::serve(&s2, conn),
                                }));
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return,
                    Err(e) => {
                        if s.stop.load(Ordering::SeqCst) {
                            return;
                        }
                        log::warn!("accepting on {} failed: {e}", kind.name());
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        })?;
    Ok(())
}

/// A token bucket per connection.
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new() -> Bucket {
        Bucket {
            tokens: BURST,
            at: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * RATE).min(BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub(super) fn write_json<T: serde::Serialize>(conn: &PipeConn, msg: &T, max: usize) -> bool {
    match serde_json::to_vec(msg) {
        Ok(body) => conn.write_frame(&body, max, WRITE).is_ok(),
        Err(_) => false,
    }
}

/// [`write_json`] for answers that may carry a password (logon pipe): serialized into one buffer allocated at the
/// frame limit up front (so growing it leaves no copies behind) and wiped when done.
pub(super) fn write_json_secret<T: serde::Serialize>(conn: &PipeConn, msg: &T, max: usize) -> bool {
    let mut body = Zeroizing::new(Vec::with_capacity(max + 1));
    match serde_json::to_writer(&mut *body, msg) {
        Ok(()) => conn.write_frame(&body, max, WRITE).is_ok(),
        Err(_) => false,
    }
}

/// The `id` of a request that could not be parsed, so the error answer can name it.
pub(super) fn id_of(body: &[u8]) -> u64 {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("id")?.as_u64())
        .unwrap_or(0)
}

fn ui_conn(
    shared: &Arc<Shared>,
    conn: PipeConn,
    pending: Option<Unidentified>,
    per_session: &Mutex<HashMap<u32, usize>>,
    total: &AtomicUsize,
) {
    let first = conn.read_frame(MAX_FRAME_UI, FIRST_FRAME, BODY);
    drop(pending);
    let first = match first {
        Ok(b) => b,
        Err(_) => return conn.close(),
    };
    let caller: Caller = match conn.identity() {
        Ok(id) => id.into(),
        Err(e) => {
            log::warn!("a UI pipe caller could not be identified: {e}");
            return conn.close();
        }
    };
    if let Err(m) = callers::check_ui(&caller) {
        log::warn!("a UI pipe caller was refused: {m}");
        let _ = write_json(
            &conn,
            &UiResponse::err(
                id_of(&first),
                ReasonCode::PolicyDenied,
                "Not available.",
                crate::util::new_uuid(),
            ),
            MAX_FRAME_UI,
        );
        return conn.close();
    }
    let session = caller.process_session_id;
    {
        let mut map = per_session.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(session).or_default();
        if *n >= MAX_UI_PER_SESSION || total.load(Ordering::SeqCst) >= MAX_UI as usize {
            drop(map);
            let _ = write_json(
                &conn,
                &UiResponse::err(
                    id_of(&first),
                    ReasonCode::RateLimited,
                    "Too many connections.",
                    crate::util::new_uuid(),
                ),
                MAX_FRAME_UI,
            );
            return conn.close();
        }
        *n += 1;
        total.fetch_add(1, Ordering::SeqCst);
    }
    let mut bucket = Bucket::new();
    let mut next = Some(first);
    loop {
        let body = match next.take() {
            Some(b) => b,
            None => match conn.read_frame(MAX_FRAME_UI, IDLE, BODY) {
                Ok(b) => b,
                Err(ConnError::TooLarge) => {
                    let _ = write_json(
                        &conn,
                        &UiResponse::err(
                            0,
                            ReasonCode::BadRequest,
                            "The request is too large.",
                            crate::util::new_uuid(),
                        ),
                        MAX_FRAME_UI,
                    );
                    break;
                }
                Err(_) => break,
            },
        };
        if !bucket.take() {
            let _ = write_json(
                &conn,
                &UiResponse::err(
                    id_of(&body),
                    ReasonCode::RateLimited,
                    "Too many requests.",
                    crate::util::new_uuid(),
                ),
                MAX_FRAME_UI,
            );
            break;
        }
        let req: UiRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => {
                // Malformed JSON or an unknown operation: an error answer, then the connection ends.
                let _ = write_json(
                    &conn,
                    &UiResponse::err(
                        id_of(&body),
                        ReasonCode::BadRequest,
                        "The request is not understood.",
                        crate::util::new_uuid(),
                    ),
                    MAX_FRAME_UI,
                );
                break;
            }
        };
        let resp = ui::handle(shared, &caller, req);
        if !write_json(&conn, &resp, MAX_FRAME_UI) {
            break;
        }
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
    }
    {
        let mut map = per_session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&session) {
            *n = n.saturating_sub(1);
        }
        total.fetch_sub(1, Ordering::SeqCst);
    }
    conn.close();
}

fn logon_conn(shared: &Arc<Shared>, conn: PipeConn) {
    let conn_id = {
        let mut core = shared.lock();
        core.next_conn_id += 1;
        core.next_conn_id
    };
    let mut caller: Option<Caller> = None;
    let mut bucket = Bucket::new();
    while let Ok(body) = conn.read_frame(MAX_FRAME_UI, if caller.is_none() { FIRST_FRAME } else { IDLE }, BODY) {
        if caller.is_none() {
            match conn.identity() {
                Ok(id) => caller = Some(id.into()),
                Err(_) => break,
            }
        }
        let c = caller.as_ref().expect("set above");
        // The pipe is SYSTEM-only; the image and session are checked per operation (the session comes with `begin`).
        if c.user_sid != callers::SID_SYSTEM || !bucket.take() {
            break;
        }
        let req: LogonRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => {
                let resp = kajigger_jit_common::logon::LogonResponse {
                    id: id_of(&body),
                    ok: false,
                    error: Some(kajigger_jit_common::ui::ErrorBody {
                        code: ReasonCode::BadRequest,
                        message: "Not understood.".into(),
                        correlation_id: crate::util::new_uuid(),
                    }),
                    ..Default::default()
                };
                let _ = write_json(&conn, &resp, MAX_FRAME_UI);
                break;
            }
        };
        // The answer to `poll` may carry a credential; it wipes itself when `resp` is dropped.
        let resp = login::handle(shared, conn_id, c, req);
        if !write_json_secret(&conn, &resp, MAX_FRAME_UI) {
            break;
        }
    }
    // Challenges of a closed connection can never release a credential.
    let mine: Vec<String> = shared
        .lock()
        .challenges
        .values()
        .filter(|c| c.conn_id == conn_id)
        .map(|c| c.local_id.clone())
        .collect();
    for local in mine {
        login::abandon(shared, &local, false);
    }
    conn.close();
}
