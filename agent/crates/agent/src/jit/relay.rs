//! The relay between the server and the JIT module's broker (`docs/jit-admin.md` D2 and section 3.3).
//!
//! The agent holds the device's only outbound connection; the broker never opens one. The relay carries opaque
//! frames both ways over the agent pipe and interprets nothing in them: it checks only that each pipe frame is
//! well-formed JSON of the contract's shape and within the 4 MiB limit. The broker does not trust the agent for
//! authorization (grants and policy are signed by the server, and the broker signs what it sends), so the relay's
//! job is delivery, not judgment.
//!
//! - `down`: a `jit_down` payload from the server, forwarded while the broker is linked, dropped otherwise (the
//!   server sends again what the broker has not acknowledged). The socket reader never waits for the broker: it
//!   queues the frame, up to [`DOWN_QUEUE`] frames and [`DOWN_QUEUE_BYTES`], room for the largest burst the server
//!   sends when the agent connects. A frame beyond either is never dropped silently: the relay logs it and asks the
//!   session to reconnect ([`Relay::resync_due`]), and the server sends everything open again at every connect. The
//!   queue is emptied then, since all of it comes again, and the reconnect happens at most once per [`RESYNC_MIN`],
//!   so a broker that stopped reading cannot make the agent reconnect in a loop.
//! - `up`: kept in a buffer of at most [`AGENT_UP_BUFFER`] frames and [`UP_BUFFER_BYTES`] (the oldest are dropped
//!   beyond either) and sent as
//!   `jit_up` while the device is connected and approved. Durability is the broker's job: its outbox is resent until
//!   the server acknowledges it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex as StdMutex;

use kajigger_common::protocol::MAX_FRAME_BYTES;
use kajigger_jit_common::consts::MAX_FRAME_AGENT;
use kajigger_jit_common::link::{LinkFrame, AGENT_UP_BUFFER};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

use crate::proc::CancelFlag;

/// The most `down` frames waiting for the pipe. The server's burst at connect (every unredeemed grant, every open
/// lease revocation, at most 500 grant revocations, at most 200 open approvals with their launch intents, policy,
/// keys and pins) is far below it; more is a broker that stopped reading, or a flood.
pub const DOWN_QUEUE: usize = 4096;
/// The most the `down` queue holds, counted in pipe-frame bytes.
pub const DOWN_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// The shortest time between two reconnects the relay asks for after dropping `down` frames.
pub const RESYNC_MIN: Duration = Duration::from_secs(60);
/// What `jit_up` adds around a payload, generously: `{"type":"jit_up","payload":` and `}`.
const UP_ENVELOPE_BYTES: usize = 64;
/// The most the `up` buffer holds, counted in pipe-frame bytes. 256 frames of up to 4 MiB each would be 1 GiB.
pub const UP_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// A buffered `up` frame and its size on the pipe.
#[derive(Debug, Clone, PartialEq)]
pub struct UpFrame {
    pub payload: Value,
    pub bytes: usize,
}

#[derive(Default)]
struct UpBuffer {
    frames: VecDeque<UpFrame>,
    bytes: usize,
}

/// Encoded `down` pipe frames waiting for the broker.
#[derive(Default)]
struct DownQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
}

/// Whether the relay wants the session to reconnect, and when it last did.
#[derive(Default)]
struct Resync {
    pending: bool,
    last: Option<Instant>,
}

pub struct Relay {
    up: StdMutex<UpBuffer>,
    /// Signaled when an `up` frame is buffered.
    pub up_ready: Notify,
    down: StdMutex<DownQueue>,
    /// Signaled when a `down` frame is queued.
    down_ready: Notify,
    linked: AtomicBool,
    dropped_up: AtomicU64,
    dropped_down: AtomicU64,
    resync: StdMutex<Resync>,
    /// Signaled when `down` frames were dropped and the session should reconnect.
    resync_wanted: Notify,
    /// Signaled when the broker links while the server was not told in `hello` that the agent relays for it.
    pub reannounce: Notify,
}

impl Default for Relay {
    fn default() -> Self {
        Relay::new()
    }
}

impl Relay {
    pub fn new() -> Relay {
        Relay {
            up: StdMutex::new(UpBuffer::default()),
            up_ready: Notify::new(),
            down: StdMutex::new(DownQueue::default()),
            down_ready: Notify::new(),
            linked: AtomicBool::new(false),
            dropped_up: AtomicU64::new(0),
            dropped_down: AtomicU64::new(0),
            resync: StdMutex::new(Resync::default()),
            resync_wanted: Notify::new(),
            reannounce: Notify::new(),
        }
    }

    /// Whether a broker is connected to the relay now.
    pub fn is_linked(&self) -> bool {
        self.linked.load(Ordering::SeqCst)
    }

    /// A `jit_down` payload from the server. Never waits; never looks inside. Queued for the broker; beyond
    /// [`DOWN_QUEUE`] frames or [`DOWN_QUEUE_BYTES`] it is dropped, logged, and a reconnect is asked for.
    pub fn down(&self, payload: Value) {
        if !self.is_linked() {
            log::debug!(target: "jit", "a JIT frame from the server was dropped: the broker is not connected");
            return;
        }
        let body = match serde_json::to_vec(&LinkFrame::Down { payload }) {
            Ok(body) => body,
            Err(e) => {
                log::warn!(target: "jit", "a JIT frame from the server could not be encoded and was dropped: {e}");
                return;
            }
        };
        if body.len() > MAX_FRAME_AGENT {
            // The server would send the same frame again: a reconnect cannot help.
            log::warn!(target: "jit", "a JIT frame from the server is over the 4 MiB pipe limit and was dropped");
            return;
        }
        {
            let mut down = self.down.lock().unwrap_or_else(|e| e.into_inner());
            if down.frames.len() < DOWN_QUEUE && down.bytes.saturating_add(body.len()) <= DOWN_QUEUE_BYTES {
                down.bytes += body.len();
                down.frames.push_back(body);
                drop(down);
                self.down_ready.notify_one();
                return;
            }
        }
        let dropped = self.dropped_down.fetch_add(1, Ordering::SeqCst) + 1;
        if dropped == 1 || dropped.is_power_of_two() {
            log::warn!(
                target: "jit",
                "{dropped} JIT frame(s) from the server were dropped because the broker is not reading them; the agent reconnects so the server sends them again"
            );
        }
        self.resync.lock().unwrap_or_else(|e| e.into_inner()).pending = true;
        self.resync_wanted.notify_one();
    }

    /// The oldest queued `down` pipe frame.
    fn take_down(&self) -> Option<Vec<u8>> {
        let mut down = self.down.lock().unwrap_or_else(|e| e.into_inner());
        let body = down.frames.pop_front()?;
        down.bytes -= body.len();
        Some(body)
    }

    /// The next queued `down` pipe frame, waiting for one. Cancel-safe: a frame is taken only when it is returned.
    async fn next_down(&self) -> Vec<u8> {
        loop {
            let ready = self.down_ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(body) = self.take_down() {
                return body;
            }
            ready.await;
        }
    }

    /// Completes when `down` frames were dropped and the session should reconnect so the server sends them again:
    /// at once the first time, otherwise no sooner than [`RESYNC_MIN`] after the last reconnect it asked for. The
    /// session then calls [`Relay::resync_started`]. Cancel-safe.
    pub async fn resync_due(&self) {
        loop {
            let wanted = self.resync_wanted.notified();
            tokio::pin!(wanted);
            wanted.as_mut().enable();
            let due = {
                let r = self.resync.lock().unwrap_or_else(|e| e.into_inner());
                r.pending
                    .then(|| r.last.map_or_else(Instant::now, |last| last + RESYNC_MIN))
            };
            if let Some(at) = due {
                tokio::time::sleep_until(at).await;
                return;
            }
            wanted.await;
        }
    }

    /// The session is reconnecting for [`Relay::resync_due`]. Ends this drop incident (the next drop is counted and
    /// logged from one again) and empties the `down` queue.
    pub fn resync_started(&self) {
        {
            let mut r = self.resync.lock().unwrap_or_else(|e| e.into_inner());
            r.pending = false;
            r.last = Some(Instant::now());
        }
        self.dropped_down.store(0, Ordering::SeqCst);
        // Emptying throws away frames already queued in order, including ones that were never dropped. That is
        // safe only because the server sends again, at every connect (`AgentConnected` and `resendOpen` in
        // `server/internal/jit/gateway.go`), everything a dropped or discarded frame could carry: key status, pins,
        // halt, key rotations, the policy bundle, every issued grant whose fate is unknown, every unanswered lease
        // revoke, the open approvals with their launch intents, and the revokes of withdrawn grants (review W4T3-L1:
        // the server resends these at connect only with WS1's fix). A new kind of `jit_down` frame that the server does not resend at connect breaks this.
        let mut down = self.down.lock().unwrap_or_else(|e| e.into_inner());
        down.frames.clear();
        down.bytes = 0;
    }

    /// The session's connection ended, for any reason. A reconnect asked for on it is done (the next connection
    /// brings the server's whole burst again), so it is not carried over to close the next connection mid-burst
    /// (review W4T3-N1), and the drop incident ends (W4T3-N2). The queue is kept, and so is the time of the last
    /// forced reconnect, so [`RESYNC_MIN`] still holds.
    pub fn connection_ended(&self) {
        self.resync.lock().unwrap_or_else(|e| e.into_inner()).pending = false;
        self.dropped_down.store(0, Ordering::SeqCst);
    }

    /// Buffers an `up` frame of `bytes` pipe bytes, dropping the oldest beyond [`AGENT_UP_BUFFER`] frames or
    /// [`UP_BUFFER_BYTES`].
    pub fn push_up(&self, payload: Value, bytes: usize) {
        {
            let mut up = self.up.lock().unwrap_or_else(|e| e.into_inner());
            while !up.frames.is_empty()
                && (up.frames.len() >= AGENT_UP_BUFFER || up.bytes.saturating_add(bytes) > UP_BUFFER_BYTES)
            {
                if let Some(old) = up.frames.pop_front() {
                    up.bytes -= old.bytes;
                }
                let dropped = self.dropped_up.fetch_add(1, Ordering::SeqCst) + 1;
                if dropped == 1 || dropped.is_power_of_two() {
                    log::warn!(
                        target: "jit",
                        "{dropped} JIT frame(s) from the broker were dropped while the server could not be reached (the broker sends them again)"
                    );
                }
            }
            up.bytes += bytes;
            up.frames.push_back(UpFrame { payload, bytes });
        }
        self.up_ready.notify_one();
    }

    /// The oldest buffered `up` frame.
    pub fn take_up(&self) -> Option<UpFrame> {
        let mut up = self.up.lock().unwrap_or_else(|e| e.into_inner());
        let frame = up.frames.pop_front()?;
        up.bytes -= frame.bytes;
        Some(frame)
    }

    /// Puts back a frame that could not be sent, in front, unless newer frames filled the buffer meanwhile (then it
    /// is the oldest and is dropped).
    pub fn put_back(&self, frame: UpFrame) {
        let mut up = self.up.lock().unwrap_or_else(|e| e.into_inner());
        if up.frames.len() < AGENT_UP_BUFFER && up.bytes.saturating_add(frame.bytes) <= UP_BUFFER_BYTES {
            up.bytes += frame.bytes;
            up.frames.push_front(frame);
        }
    }

    #[cfg(test)]
    pub fn buffered(&self) -> usize {
        self.up.lock().unwrap_or_else(|e| e.into_inner()).frames.len()
    }

    #[cfg(test)]
    pub fn buffered_bytes(&self) -> usize {
        self.up.lock().unwrap_or_else(|e| e.into_inner()).bytes
    }
}

/// Reads one frame (4-byte little-endian length, then UTF-8 JSON). A length over `max` is refused before anything
/// of the body is read, so a hostile peer cannot make the agent allocate more.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

/// Writes one frame in a single write. Refuses, without writing anything, a body over `max`.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8], max: usize) -> std::io::Result<()> {
    if body.len() > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf).await?;
    w.flush().await
}

/// What the relay needs from the agent while a broker is linked.
pub struct Link<'a> {
    /// The first frame (`hello`).
    pub hello: LinkFrame,
    /// Whether the agent's WebSocket is up and the device approved.
    pub online: &'a (dyn Fn() -> bool + Send + Sync),
    /// Signaled when `online` may have changed.
    pub changed: &'a Notify,
    pub stop: &'a CancelFlag,
}

/// Reads `up` frames until the broker goes away or breaks the protocol.
async fn read_loop<R: AsyncRead + Unpin>(relay: &Relay, mut r: R) -> String {
    loop {
        let body = match read_frame(&mut r, MAX_FRAME_AGENT).await {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return "the broker closed the pipe".to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return "the broker sent a frame over the 4 MiB limit".to_string()
            }
            Err(e) => return format!("reading from the broker failed: {e}"),
        };
        match serde_json::from_slice::<LinkFrame>(&body) {
            Ok(LinkFrame::Up { payload }) => {
                if body.len() + UP_ENVELOPE_BYTES > MAX_FRAME_BYTES {
                    log::warn!(target: "jit", "a JIT frame from the broker is too large to send to the server and was dropped");
                    continue;
                }
                relay.push_up(payload, body.len());
            }
            // Only `up` goes from the broker to the agent. Anything else is a broken peer: the connection ends.
            Ok(_) => return "the broker sent a frame only the agent may send".to_string(),
            Err(_) => return "the broker sent a frame that is not a valid agent pipe frame".to_string(),
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, frame: &LinkFrame) -> Result<(), String> {
    let body = serde_json::to_vec(frame).map_err(|e| format!("a frame could not be encoded: {e}"))?;
    write_frame(w, &body, MAX_FRAME_AGENT)
        .await
        .map_err(|e| format!("writing to the broker failed: {e}"))
}

/// Serves one broker connection until it ends; returns why it ended. Sends `hello` and `link` first, then a `link`
/// on every change, and the `down` frames from the server; buffers the broker's `up` frames.
pub async fn serve<S: AsyncRead + AsyncWrite>(relay: &Relay, stream: S, link: Link<'_>) -> String {
    let (r, mut w) = tokio::io::split(stream);
    if let Err(e) = send(&mut w, &link.hello).await {
        return e;
    }
    let mut online = (link.online)();
    if let Err(e) = send(&mut w, &LinkFrame::Link { online }).await {
        return e;
    }
    relay.linked.store(true, Ordering::SeqCst);
    let reader = read_loop(relay, r);
    tokio::pin!(reader);
    let reason = loop {
        let changed = link.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let now = (link.online)();
        if now != online {
            online = now;
            if let Err(e) = send(&mut w, &LinkFrame::Link { online }).await {
                break e;
            }
        }
        tokio::select! {
            reason = &mut reader => break reason,
            body = relay.next_down() => {
                if let Err(e) = write_frame(&mut w, &body, MAX_FRAME_AGENT).await {
                    break format!("writing to the broker failed: {e}");
                }
            }
            _ = &mut changed => {}
            _ = link.stop.canceled() => break "the agent is stopping".to_string(),
        }
    };
    relay.linked.store(false, Ordering::SeqCst);
    reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    fn hello() -> LinkFrame {
        LinkFrame::Hello {
            agent_version: "0.1.22".into(),
            device_id: 42,
            server_url: "https://rmm.example.com".into(),
        }
    }

    async fn recv<R: AsyncRead + Unpin>(r: &mut R) -> Value {
        serde_json::from_slice(&read_frame(r, MAX_FRAME_AGENT).await.expect("frame")).expect("json")
    }

    async fn send_raw<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) {
        write_frame(w, &serde_json::to_vec(v).expect("encode"), MAX_FRAME_AGENT)
            .await
            .expect("write");
    }

    #[test]
    fn the_up_buffer_keeps_the_newest_256() {
        let relay = Relay::new();
        for i in 0..300 {
            relay.push_up(json!({ "n": i }), 10);
        }
        assert_eq!(relay.buffered(), 256);
        assert_eq!(relay.buffered_bytes(), 2560);
        let first = relay.take_up().expect("a frame");
        assert_eq!(first.payload, json!({"n": 44}));
        relay.put_back(first);
        assert_eq!(relay.take_up().map(|f| f.payload), Some(json!({"n": 44})));
        let mut last = None;
        while let Some(f) = relay.take_up() {
            last = Some(f.payload);
        }
        assert_eq!(last, Some(json!({"n": 299})));
        assert_eq!(relay.buffered_bytes(), 0);
    }

    #[test]
    fn the_up_buffer_is_capped_by_bytes_too() {
        let relay = Relay::new();
        let frame = 4 * 1024 * 1024;
        for i in 0..6 {
            relay.push_up(json!({ "n": i }), frame);
        }
        // 16 MiB holds four frames of 4 MiB; the two oldest were dropped.
        assert_eq!(relay.buffered(), 4);
        assert_eq!(relay.buffered_bytes(), UP_BUFFER_BYTES);
        let oldest = relay.take_up().expect("a frame");
        assert_eq!(oldest.payload, json!({"n": 2}));
        // While it was out, a newer frame filled the buffer: the one put back is dropped, not the newer one.
        relay.push_up(json!({ "n": 6 }), frame);
        relay.put_back(oldest);
        assert_eq!(relay.buffered(), 4);
        assert_eq!(relay.take_up().map(|f| f.payload), Some(json!({"n": 3})));
    }

    #[test]
    fn downs_are_dropped_while_no_broker_is_linked() {
        let relay = Relay::new();
        relay.down(json!({"kind": "ack"}));
        assert!(relay.take_down().is_none());
    }

    fn linked() -> Relay {
        let relay = Relay::new();
        relay.linked.store(true, Ordering::SeqCst);
        relay
    }

    fn resync_pending(relay: &Relay) -> bool {
        relay.resync.lock().expect("resync").pending
    }

    /// The server's burst at connect (500 grant revocations, 400 approval frames, and the rest) is queued whole, in
    /// order, with nothing dropped.
    #[test]
    fn a_connect_burst_is_queued_whole() {
        let relay = linked();
        for i in 0..1500 {
            relay.down(json!({"kind": "revoke", "body": {"scope": "grant", "id": format!("{i:036}"), "reason": "The approval was withdrawn.", "urgent": true}}));
        }
        let mut n = 0;
        while let Some(body) = relay.take_down() {
            let frame: Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(frame["t"], "down");
            assert_eq!(frame["payload"]["body"]["id"], format!("{n:036}"));
            n += 1;
        }
        assert_eq!(n, 1500);
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 0);
        assert!(!resync_pending(&relay));
    }

    /// A frame beyond the queue is dropped, counted, and makes the session reconnect: at once the first time, then
    /// no sooner than `RESYNC_MIN` after the last reconnect, and the queue is emptied since the server sends it again.
    #[tokio::test(start_paused = true)]
    async fn a_full_queue_drops_loudly_and_asks_for_a_reconnect() {
        let relay = linked();
        for i in 0..DOWN_QUEUE {
            relay.down(json!({ "n": i }));
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), relay.resync_due())
                .await
                .is_err(),
            "nothing was dropped yet"
        );
        relay.down(json!({"n": "one too many"}));
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 1);
        let started = Instant::now();
        relay.resync_due().await;
        assert_eq!(started.elapsed(), Duration::ZERO, "the first reconnect is due at once");
        relay.resync_started();
        assert!(!resync_pending(&relay));
        assert!(relay.take_down().is_none(), "emptied: the server sends all of it again");

        for i in 0..=DOWN_QUEUE {
            relay.down(json!({ "n": i }));
        }
        assert_eq!(
            relay.dropped_down.load(Ordering::SeqCst),
            1,
            "a new incident counts from one"
        );
        let started = Instant::now();
        relay.resync_due().await;
        assert_eq!(started.elapsed(), RESYNC_MIN, "no reconnect loop");
    }

    /// W4T3-N1: a reconnect asked for on a connection that then ended for another reason is not carried over to
    /// close the next one mid-burst. The queue is kept, and the minute between forced reconnects still holds.
    #[tokio::test(start_paused = true)]
    async fn a_reconnect_asked_for_ends_with_its_connection() {
        let relay = linked();
        for i in 0..=DOWN_QUEUE {
            relay.down(json!({ "n": i }));
        }
        assert!(resync_pending(&relay));
        relay.connection_ended();
        assert!(!resync_pending(&relay));
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), relay.resync_due())
                .await
                .is_err(),
            "the next connection is not closed for the old drop"
        );
        assert_eq!(
            relay.down.lock().expect("down").frames.len(),
            DOWN_QUEUE,
            "the queue is kept"
        );

        // A forced reconnect, its connection's end, then a drop on the next connection: still a minute apart.
        relay.resync_started();
        relay.connection_ended();
        for i in 0..=DOWN_QUEUE {
            relay.down(json!({ "n": i }));
        }
        let started = Instant::now();
        relay.resync_due().await;
        assert_eq!(started.elapsed(), RESYNC_MIN);
    }

    /// W4T3-N2: every drop incident counts, and so logs, from its first drop: a forced reconnect or the end of the
    /// connection starts the count over.
    #[test]
    fn every_drop_incident_counts_from_one() {
        let relay = linked();
        for i in 0..DOWN_QUEUE + 3 {
            relay.down(json!({ "n": i }));
        }
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 3);
        relay.resync_started();
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 0);
        for i in 0..=DOWN_QUEUE {
            relay.down(json!({ "n": i }));
        }
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 1);
        relay.connection_ended();
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 0);
        relay.down(json!({"n": "after the end"}));
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_down_queue_is_capped_by_bytes_too() {
        let relay = linked();
        let big = "x".repeat(1024 * 1024);
        for i in 0..20 {
            relay.down(json!({ "n": i, "pad": big }));
        }
        let queued = relay.down.lock().expect("down").bytes;
        assert!(queued <= DOWN_QUEUE_BYTES, "{queued}");
        let dropped = relay.dropped_down.load(Ordering::SeqCst);
        assert!(dropped >= 4, "{dropped}");
        assert!(resync_pending(&relay));
        let mut n = 0;
        while relay.take_down().is_some() {
            n += 1;
        }
        assert_eq!(n + dropped, 20);
    }

    /// A broker that reads slowly through a small pipe still gets every frame, in order: the relay waits for the
    /// pipe, the socket reader never waits for the relay, and nothing is dropped.
    #[tokio::test]
    async fn a_slow_broker_gets_every_frame_in_order() {
        let relay = Arc::new(Relay::new());
        let changed = Arc::new(Notify::new());
        let stop = CancelFlag::new();
        let (agent_end, mut broker_end) = tokio::io::duplex(1024);
        let task = {
            let (relay, changed, stop) = (relay.clone(), changed.clone(), stop.clone());
            tokio::spawn(async move {
                let is_online = || true;
                serve(
                    &relay,
                    agent_end,
                    Link {
                        hello: hello(),
                        online: &is_online,
                        changed: &changed,
                        stop: &stop,
                    },
                )
                .await
            })
        };
        recv(&mut broker_end).await;
        recv(&mut broker_end).await;
        while !relay.is_linked() {
            tokio::task::yield_now().await;
        }
        for i in 0..500 {
            relay.down(json!({"kind": "revoke", "body": {"id": i, "reason": "The approval was withdrawn."}}));
        }
        for i in 0..500 {
            let frame = recv(&mut broker_end).await;
            assert_eq!(frame["payload"]["body"]["id"], i);
            if i % 50 == 0 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(relay.dropped_down.load(Ordering::SeqCst), 0);
        stop.cancel();
        assert!(task.await.expect("serve ends").contains("stopping"));
    }

    /// The whole conversation on one pipe: hello and link first, downs forwarded unchanged, ups buffered unchanged,
    /// link changes announced, and the connection ended by a frame the broker may not send.
    #[tokio::test]
    async fn frames_flow_both_ways_unchanged() {
        let relay = Arc::new(Relay::new());
        let online = Arc::new(AtomicBool::new(false));
        let changed = Arc::new(Notify::new());
        let stop = CancelFlag::new();
        let (agent_end, mut broker_end) = tokio::io::duplex(64 * 1024);
        let task = {
            let (relay, online, changed, stop) = (relay.clone(), online.clone(), changed.clone(), stop.clone());
            tokio::spawn(async move {
                let is_online = move || online.load(Ordering::SeqCst);
                serve(
                    &relay,
                    agent_end,
                    Link {
                        hello: hello(),
                        online: &is_online,
                        changed: &changed,
                        stop: &stop,
                    },
                )
                .await
            })
        };
        assert_eq!(
            recv(&mut broker_end).await,
            json!({"t": "hello", "agent_version": "0.1.22", "device_id": 42, "server_url": "https://rmm.example.com"})
        );
        assert_eq!(recv(&mut broker_end).await, json!({"t": "link", "online": false}));
        while !relay.is_linked() {
            tokio::task::yield_now().await;
        }

        online.store(true, Ordering::SeqCst);
        changed.notify_waiters();
        assert_eq!(recv(&mut broker_end).await, json!({"t": "link", "online": true}));

        let payload = json!({"kind": "grant", "body": {"signed": {"key_id": "fe812c12f3ab4ce6", "statement": "e30=", "signature": "c2ln"}}, "extra": [1, 2.5, null, "\u{1F600}"]});
        relay.down(payload.clone());
        assert_eq!(recv(&mut broker_end).await, json!({"t": "down", "payload": payload}));

        let up = json!({"key_id": "0011223344556677", "statement": "eyJ2IjoxfQ==", "signature": "AAAA", "odd": {"n": 1e300}});
        send_raw(&mut broker_end, &json!({"t": "up", "payload": up})).await;
        while relay.buffered() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(relay.take_up().map(|f| f.payload), Some(up));

        // A broker that sends what only the agent may send is a broken peer.
        send_raw(&mut broker_end, &json!({"t": "down", "payload": {}})).await;
        let reason = task.await.expect("serve ends");
        assert!(reason.contains("only the agent may send"), "{reason}");
        assert!(!relay.is_linked());
    }

    #[tokio::test]
    async fn an_oversized_or_malformed_frame_ends_the_connection() {
        for bad in [Vec::from((u32::MAX).to_le_bytes()), {
            let mut v = Vec::from(3u32.to_le_bytes());
            v.extend_from_slice(b"{x}");
            v
        }] {
            let relay = Relay::new();
            let (agent_end, mut broker_end) = tokio::io::duplex(64 * 1024);
            let changed = Notify::new();
            let stop = CancelFlag::new();
            let is_online = || true;
            let serve = serve(
                &relay,
                agent_end,
                Link {
                    hello: hello(),
                    online: &is_online,
                    changed: &changed,
                    stop: &stop,
                },
            );
            let broker = async {
                recv(&mut broker_end).await;
                recv(&mut broker_end).await;
                broker_end.write_all(&bad).await.expect("write");
                // Keep the pipe open until the relay gives up on its own.
                let mut rest = Vec::new();
                let _ = broker_end.read_to_end(&mut rest).await;
            };
            let (reason, ()) = tokio::join!(serve, broker);
            assert!(
                reason.contains("4 MiB") || reason.contains("not a valid agent pipe frame"),
                "{reason}"
            );
            assert_eq!(relay.buffered(), 0);
        }
    }

    #[tokio::test]
    async fn the_agent_never_writes_a_frame_over_the_limit() {
        let mut sink = Vec::new();
        let big = vec![b'x'; MAX_FRAME_AGENT + 1];
        assert!(write_frame(&mut sink, &big, MAX_FRAME_AGENT).await.is_err());
        assert!(sink.is_empty());
    }
}
