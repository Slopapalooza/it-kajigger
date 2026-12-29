//! The service's end of the tray link (protocol section 7.1; frames and messages in `kajigger_common::traylink`).
//!
//! Every tray helper connects to the pipe and says hello. Who it is comes from the connection, never from what it
//! says: the token Windows took when the tray opened the pipe (read with `ImpersonateNamedPipeClient` at
//! identification level, which lets the agent learn the user but not act as them). A program a user runs can only
//! ever speak for that user.
//!
//! Ghost Shell's Printers panel asks the tray of a signed-in user for that user's own printers ([`Hub::ask`]). The
//! asking side runs on a blocking thread (the panel's operations do) and waits on a channel; the pipe side runs on
//! the runtime.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use kajigger_common::traylink::{encode, AgentToTray, PrintersAnswer, PrintersOp, PrintersRequest};

/// Connections from tray helpers at once, for all users together.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_CONNECTIONS: usize = 64;
/// Connections one user may hold at once (one per session they are signed in to is normal).
const MAX_PER_USER: usize = 4;
/// Connections that have not said hello yet.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_HANDSHAKES: usize = 16;
/// How long a new connection has to say hello. A tray sends it at once (B-12).
#[cfg_attr(not(windows), allow(dead_code))]
const HELLO_TIMEOUT: Duration = Duration::from_secs(3);
/// How long writing one request to a tray may take.
#[cfg_attr(not(windows), allow(dead_code))]
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Frames a tray may send that answer nothing it was asked before the agent hangs up on it.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_UNASKED_FRAMES: u32 = 20;
/// Requests waiting to be written to one tray.
const QUEUE: usize = 16;

/// Connections that have not said hello yet (B-12). The client is known only after its first frame, so the slots
/// are shared by all users; when they are full, the oldest is told to hang up and the new one gets its slot, so
/// connections that say nothing cannot keep every tray out.
#[derive(Default)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct Handshakes {
    inner: Mutex<(u64, std::collections::VecDeque<(u64, std::sync::Arc<tokio::sync::Notify>)>)>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Handshakes {
    fn lock(&self) -> MutexGuard<'_, (u64, std::collections::VecDeque<(u64, std::sync::Arc<tokio::sync::Notify>)>)> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().1.len()
    }

    /// A slot for a new connection, and what tells it to hang up. Takes the oldest connection's slot when all are
    /// taken.
    pub(crate) fn admit(&self) -> (u64, std::sync::Arc<tokio::sync::Notify>) {
        let mut g = self.lock();
        while g.1.len() >= MAX_HANDSHAKES {
            if let Some((_, oldest)) = g.1.pop_front() {
                oldest.notify_one();
            }
        }
        g.0 += 1;
        let id = g.0;
        let hang_up = std::sync::Arc::new(tokio::sync::Notify::new());
        g.1.push_back((id, hang_up.clone()));
        (id, hang_up)
    }

    /// The connection said hello, or is gone.
    pub(crate) fn done(&self, id: u64) {
        self.lock().1.retain(|(i, _)| *i != id);
    }
}

/// A connected tray helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayInfo {
    pub conn: u64,
    /// The user's SID, from the connection.
    pub sid: String,
    /// `DOMAIN\name` of the SID (the SID itself when it has no name).
    pub user: String,
    /// The Windows session the tray runs in.
    pub session: u32,
    /// What the tray said its version is (cleaned; for the log only).
    pub version: String,
    /// It answers printer requests.
    pub printers: bool,
    /// It takes `settings_changed` (protocol section 16.35).
    pub settings: bool,
    /// It sets the desktop wallpaper when told to (16.11).
    pub wallpaper: bool,
    /// It connects mapped drives when told to (16.23).
    pub drives: bool,
    /// It sets its user's default printer when told to (16.24).
    pub default_printer: bool,
    /// It says how long its session has had no input (section 5).
    pub idle: bool,
}

/// Why a tray could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskError {
    /// No tray of that user is connected, or none that answers printer requests.
    NoTray,
    /// The tray has too many requests waiting.
    Busy,
    /// No answer in time.
    TimedOut,
    /// The tray hung up before it answered.
    Gone,
}

struct Conn {
    info: TrayInfo,
    connected: Instant,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

struct Pending {
    conn: u64,
    reply: std::sync::mpsc::SyncSender<PrintersAnswer>,
}

#[derive(Default)]
struct State {
    conns: Vec<Conn>,
    pending: HashMap<u64, Pending>,
}

/// The connected trays and the questions waiting for them.
pub struct Hub {
    state: Mutex<State>,
    next_request: AtomicU64,
    next_conn: AtomicU64,
    tray_enabled: AtomicBool,
}

static HUB: OnceLock<Hub> = OnceLock::new();

/// The agent's one hub.
pub fn hub() -> &'static Hub {
    HUB.get_or_init(Hub::new)
}

impl Hub {
    fn new() -> Hub {
        Hub {
            state: Mutex::new(State::default()),
            next_request: AtomicU64::new(1),
            next_conn: AtomicU64::new(1),
            tray_enabled: AtomicBool::new(true),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the policy shows the tray (`tray.enabled`). A tray turned off by policy does not connect.
    pub fn tray_enabled(&self) -> bool {
        self.tray_enabled.load(Ordering::Relaxed)
    }

    pub fn set_tray_enabled(&self, on: bool) {
        self.tray_enabled.store(on, Ordering::Relaxed);
    }

    fn new_conn_id(&self) -> u64 {
        self.next_conn.fetch_add(1, Ordering::Relaxed)
    }

    /// Adds a tray that said hello. `false` when its user already holds [`MAX_PER_USER`] connections.
    fn register(&self, info: TrayInfo, tx: tokio::sync::mpsc::Sender<Vec<u8>>) -> bool {
        let mut st = self.lock();
        if st.conns.iter().filter(|c| c.info.sid == info.sid).count() >= MAX_PER_USER {
            return false;
        }
        st.conns.push(Conn {
            info,
            connected: Instant::now(),
            tx,
        });
        true
    }

    /// Forgets a tray; whoever waits for one of its answers hears that it is gone.
    fn unregister(&self, conn: u64) {
        let mut st = self.lock();
        st.conns.retain(|c| c.info.conn != conn);
        st.pending.retain(|_, p| p.conn != conn);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn connections(&self) -> usize {
        self.lock().conns.len()
    }

    /// Hands an answer to whoever asked, if it was asked of this connection. `false` for an answer nobody waits for.
    fn deliver(&self, conn: u64, answer: PrintersAnswer) -> bool {
        let mut st = self.lock();
        match st.pending.get(&answer.id) {
            Some(p) if p.conn == conn => {
                let p = st.pending.remove(&answer.id).expect("present");
                let _ = p.reply.try_send(answer);
                true
            }
            _ => false,
        }
    }

    /// The newest connected tray of each user that answers printer requests.
    #[cfg(test)]
    pub fn printer_trays(&self) -> Vec<TrayInfo> {
        let st = self.lock();
        let mut out: Vec<(&Conn, TrayInfo)> = Vec::new();
        for c in st.conns.iter().filter(|c| c.info.printers) {
            match out.iter_mut().find(|(_, t)| t.sid == c.info.sid) {
                Some(slot) if slot.0.connected < c.connected => *slot = (c, c.info.clone()),
                Some(_) => {}
                None => out.push((c, c.info.clone())),
            }
        }
        out.into_iter().map(|(_, t)| t).collect()
    }

    /// Any connected tray of this user, also one that does not answer printer requests (an older tray).
    pub fn any_tray(&self, sid: &str) -> Option<TrayInfo> {
        self.lock()
            .conns
            .iter()
            .find(|c| c.info.sid == sid)
            .map(|c| c.info.clone())
    }

    /// Tells every tray of `sid` that takes it that values were written into its user's hive (protocol section
    /// 16.35), and whether the desktop wallpaper changed (16.11; only to trays that set it). Nothing is waited for; a
    /// tray that is busy or gone simply misses it.
    pub fn notify_settings(&self, sid: &str, wallpaper: bool) {
        if !self.tray_enabled() {
            return;
        }
        let Ok(plain) = encode(&AgentToTray::SettingsChanged { wallpaper: false }) else { return };
        let Ok(with) = encode(&AgentToTray::SettingsChanged { wallpaper }) else { return };
        let st = self.lock();
        for c in st.conns.iter().filter(|c| c.info.sid == sid && c.info.settings) {
            let frame = if c.info.wallpaper { &with } else { &plain };
            let _ = c.tx.try_send(frame.clone());
        }
    }

    /// Sends a request to the newest tray of `sid` that answers printer requests.
    fn send(&self, sid: &str, op: PrintersOp) -> Result<(u64, std::sync::mpsc::Receiver<PrintersAnswer>), AskError> {
        self.send_frame(sid, |t| t.printers, |id| AgentToTray::PrintersRequest(PrintersRequest { id, request: op }))
    }

    /// Sends a frame built for a new request ID to the newest tray of `sid` that `pick` accepts.
    fn send_frame(
        &self,
        sid: &str,
        pick: impl Fn(&TrayInfo) -> bool,
        build: impl FnOnce(u64) -> AgentToTray,
    ) -> Result<(u64, std::sync::mpsc::Receiver<PrintersAnswer>), AskError> {
        // A tray the policy turned off may still be connected until it notices; it is not asked.
        if !self.tray_enabled() {
            return Err(AskError::NoTray);
        }
        let tray = {
            let st = self.lock();
            st.conns
                .iter()
                .filter(|c| c.info.sid == sid && pick(&c.info))
                .max_by_key(|c| c.connected)
                .map(|c| c.info.clone())
                .ok_or(AskError::NoTray)?
        };
        let id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let frame = encode(&build(id)).map_err(|_| AskError::Busy)?;
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let mut st = self.lock();
        let conn = st
            .conns
            .iter()
            .find(|c| c.info.conn == tray.conn)
            .ok_or(AskError::Gone)?;
        conn.tx.try_send(frame).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => AskError::Busy,
            tokio::sync::mpsc::error::TrySendError::Closed(_) => AskError::Gone,
        })?;
        st.pending.insert(id, Pending { conn: tray.conn, reply });
        Ok((id, rx))
    }

    /// Waits for the answer to request `id` until `deadline`. A question that times out is forgotten, so a late
    /// answer to it is ignored.
    fn wait(
        &self,
        id: u64,
        rx: std::sync::mpsc::Receiver<PrintersAnswer>,
        deadline: Instant,
    ) -> Result<PrintersAnswer, AskError> {
        let answer = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(answer) => return Ok(answer),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(AskError::TimedOut),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(AskError::Gone),
        };
        self.lock().pending.remove(&id);
        answer
    }

    /// Asks the tray of `sid` and waits for its answer. Blocks: call it from a blocking thread.
    pub fn ask(&self, sid: &str, op: PrintersOp, timeout: Duration) -> Result<PrintersAnswer, AskError> {
        let deadline = Instant::now() + timeout;
        let (id, rx) = self.send(sid, op)?;
        self.wait(id, rx, deadline)
    }

    /// Sends a stage 3 frame (16.35) to the newest tray of `sid` that `pick` accepts and waits for its answer,
    /// delivered as a [`PrintersAnswer`] whose `result` is the answer's JSON. Blocks.
    pub fn ask_frame(
        &self,
        sid: &str,
        pick: impl Fn(&TrayInfo) -> bool,
        build: impl FnOnce(u64) -> AgentToTray,
        timeout: Duration,
    ) -> Result<PrintersAnswer, AskError> {
        let deadline = Instant::now() + timeout;
        let (id, rx) = self.send_frame(sid, pick, build)?;
        self.wait(id, rx, deadline)
    }

    /// Asks the newest tray that runs in `session` how many milliseconds ago that session last had input. Blocks.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn idle_ms(&self, session: u32, timeout: Duration) -> Result<u64, AskError> {
        let pick = |t: &TrayInfo| t.idle && t.session == session;
        let sid = {
            let st = self.lock();
            let newest = st.conns.iter().filter(|c| pick(&c.info)).max_by_key(|c| c.connected);
            newest.map(|c| c.info.sid.clone()).ok_or(AskError::NoTray)?
        };
        let answer = self.ask_frame(&sid, pick, |id| AgentToTray::IdleRequest { id }, timeout)?;
        // A tray that could not tell is as good as none.
        answer.result.as_u64().ok_or(AskError::NoTray)
    }

    /// Asks several trays at once and waits at most `timeout` for all of them together. Blocks.
    pub fn ask_each(
        &self,
        asks: Vec<(String, PrintersOp)>,
        timeout: Duration,
    ) -> Vec<Result<PrintersAnswer, AskError>> {
        let deadline = Instant::now() + timeout;
        let sent: Vec<_> = asks.into_iter().map(|(sid, op)| self.send(&sid, op)).collect();
        sent.into_iter()
            .map(|r| r.and_then(|(id, rx)| self.wait(id, rx, deadline)))
            .collect()
    }
}

#[cfg(windows)]
pub use server::run;

#[cfg(not(windows))]
pub async fn run(_core: std::sync::Arc<crate::core::Core>) {
    std::future::pending::<()>().await
}

#[cfg(windows)]
mod server {
    use std::ffi::c_void;
    use std::io;
    use std::ptr::{null, null_mut};
    use std::sync::Arc;
    use std::time::Duration;

    use kajigger_common::traylink::{
        body_len, decode, TrayToAgent, FEATURE_DEFAULT_PRINTER, FEATURE_DRIVES, FEATURE_IDLE, FEATURE_PRINTERS,
        FEATURE_SETTINGS, FEATURE_WALLPAPER, PIPE_NAME,
    };
    use kajigger_common::validate::clean_text;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
    use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, RevertToSelf, TokenSessionId, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    use super::*;
    use crate::core::Core;
    use crate::platform::win::{token_user_sid, wide, Handle};
    use crate::proc::CancelFlag;

    /// Only SYSTEM may create instances of the pipe; signed-in users may connect, read, and write (`0x0012018b`:
    /// read and write data, attributes, extended attributes, read control, synchronize, but not
    /// `FILE_CREATE_PIPE_INSTANCE`). Network sign-ins are denied, and remote clients are refused as well.
    const DACL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x0012018b;;;AU)";

    /// The pipe's security. The service makes LocalSystem its owner, which is what trays check (no user can make an
    /// object SYSTEM's). An agent run by hand (in development, and the tests) names no owner, so the pipe belongs to
    /// its own user (to the Administrators group when it runs elevated), and OWNER RIGHTS gives that owner what
    /// SYSTEM has, or it could not create the pipe's next instance.
    fn sddl() -> String {
        if crate::platform::is_system() {
            format!("O:{}{DACL}", kajigger_common::traylink::SERVICE_OWNER_SID)
        } else {
            format!("{DACL}(A;;GA;;;OW)")
        }
    }

    /// A security descriptor made from SDDL, freed on drop.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        fn new(sddl: &str) -> io::Result<Descriptor> {
            let w = wide(sddl);
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: `sd` receives a LocalAlloc security descriptor that Drop frees.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Descriptor(sd))
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0) };
        }
    }

    fn create(name: &str, first: bool) -> io::Result<NamedPipeServer> {
        let sd = Descriptor::new(&sddl())?;
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: `attrs` and the descriptor it points to live until the call returns.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .pipe_mode(PipeMode::Byte)
                .max_instances(MAX_CONNECTIONS + MAX_HANDSHAKES + 1)
                .in_buffer_size(64 * 1024)
                .out_buffer_size(64 * 1024)
                .create_with_security_attributes_raw(name, &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void)
        }
    }

    /// Serves the pipe until the agent stops. When the name is taken (another program created it first, or an
    /// earlier agent is still stopping) it tries again every 30 seconds; trays refuse a pipe that is not served by
    /// SYSTEM, so whoever holds the name learns nothing.
    pub async fn run(core: Arc<Core>) {
        let handshakes = Arc::new(Handshakes::default());
        loop {
            // A name with no instance of ours could have been taken meanwhile: the first instance makes sure it
            // was not.
            let first = hub().connections() == 0 && handshakes.len() == 0;
            if let Err(e) = serve(PIPE_NAME, &core.stop, &handshakes, first).await {
                log::warn!(target: "tray", "the tray link pipe could not be served: {e}");
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                _ = core.stop.canceled() => return,
            }
        }
    }

    /// `first`: the name must not exist yet (no instance of ours holds it), so it is created as the first instance
    /// and creating it fails if another program holds the name.
    pub(super) async fn serve(
        name: &str,
        stop: &CancelFlag,
        handshakes: &Arc<Handshakes>,
        first: bool,
    ) -> io::Result<()> {
        let mut server = create(name, first)?;
        log::info!(target: "tray", "serving the tray link");
        loop {
            tokio::select! {
                r = server.connect() => r?,
                _ = stop.canceled() => return Ok(()),
            }
            // The connected instance is handed off before the next one is made, so a failure to make it does not
            // drop a tray that has just connected.
            let pipe = server;
            if hub().connections() >= MAX_CONNECTIONS {
                log::debug!(target: "tray", "a tray link connection was refused: too many connections");
                drop(pipe);
            } else {
                // When all handshake slots are taken, the oldest connection that has not said hello is dropped.
                let (slot, hang_up) = handshakes.admit();
                let stop = stop.clone();
                let handshakes = handshakes.clone();
                tokio::spawn(async move {
                    connection(stop, pipe, handshakes, slot, hang_up).await;
                });
            }
            server = create(name, false)?;
        }
    }

    async fn read_body<R: AsyncReadExt + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
        let mut header = [0u8; 4];
        r.read_exact(&mut header).await?;
        let len = body_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        Ok(body)
    }

    async fn connection(
        stop: CancelFlag,
        mut pipe: NamedPipeServer,
        handshakes: Arc<Handshakes>,
        slot: u64,
        hang_up: Arc<tokio::sync::Notify>,
    ) {
        let hello = tokio::select! {
            r = tokio::time::timeout(HELLO_TIMEOUT, read_body(&mut pipe)) => r,
            _ = hang_up.notified() => {
                log::debug!(target: "tray", "a tray link connection was dropped: newer connections took its place");
                return;
            }
        };
        let identified = match hello {
            Ok(Ok(body)) => match decode::<TrayToAgent>(&body) {
                Ok(TrayToAgent::Hello { version, features }) => {
                    identify(&pipe).map(|(sid, user, session)| (sid, user, session, version, features))
                }
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the first frame was not hello",
                )),
                Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            },
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no hello in time")),
        };
        handshakes.done(slot);
        let (sid, user, session, version, features) = match identified {
            Ok(v) => v,
            Err(e) => {
                log::debug!(target: "tray", "a tray link connection was dropped: {e}");
                return;
            }
        };
        let conn = hub().new_conn_id();
        let info = TrayInfo {
            conn,
            sid,
            user,
            session,
            version: clean_text(&version, 32, false),
            printers: features.iter().any(|f| f == FEATURE_PRINTERS),
            settings: features.iter().any(|f| f == FEATURE_SETTINGS),
            wallpaper: features.iter().any(|f| f == FEATURE_WALLPAPER),
            drives: features.iter().any(|f| f == FEATURE_DRIVES),
            default_printer: features.iter().any(|f| f == FEATURE_DEFAULT_PRINTER),
            idle: features.iter().any(|f| f == FEATURE_IDLE),
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(QUEUE);
        if !hub().register(info.clone(), tx) {
            log::warn!(target: "tray", "{} already holds {MAX_PER_USER} tray link connections; another was refused", info.user);
            return;
        }
        log::info!(target: "tray", "the tray helper of {} in session {} connected (version {})", info.user, info.session, info.version);

        let (mut rd, mut wr) = tokio::io::split(pipe);
        let reader = async {
            let mut unasked = 0u32;
            loop {
                let body = read_body(&mut rd).await?;
                let answered = match decode::<TrayToAgent>(&body) {
                    Ok(TrayToAgent::PrintersAnswer(answer)) => hub().deliver(conn, answer),
                    Ok(TrayToAgent::DrivesResult(r)) => {
                        hub().deliver(conn, PrintersAnswer::ok(r.id, serde_json::to_value(&r.results).unwrap_or_default()))
                    }
                    Ok(TrayToAgent::DefaultPrinterResult(r)) => {
                        let answer = if r.ok {
                            PrintersAnswer::ok(r.id, serde_json::Value::Null)
                        } else {
                            PrintersAnswer::failed(r.id, r.error.unwrap_or_default())
                        };
                        hub().deliver(conn, answer)
                    }
                    Ok(TrayToAgent::IdleResult { id, idle_ms }) => {
                        hub().deliver(conn, PrintersAnswer::ok(id, serde_json::json!(idle_ms)))
                    }
                    _ => false,
                };
                if !answered {
                    unasked += 1;
                    if unasked > MAX_UNASKED_FRAMES {
                        return Err::<(), io::Error>(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many frames that answer nothing",
                        ));
                    }
                }
            }
        };
        let writer = async {
            while let Some(frame) = rx.recv().await {
                match tokio::time::timeout(WRITE_TIMEOUT, wr.write_all(&frame)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return e,
                    Err(_) => {
                        return io::Error::new(io::ErrorKind::TimedOut, "the tray did not take a request in time")
                    }
                }
            }
            io::Error::other("closed")
        };
        let ended = tokio::select! {
            r = reader => r.err().map(|e| e.to_string()).unwrap_or_default(),
            e = writer => e.to_string(),
            _ = stop.canceled() => "the agent is stopping".to_string(),
        };
        hub().unregister(conn);
        log::info!(target: "tray", "the tray helper of {} in session {} disconnected: {ended}", info.user, info.session);
    }

    /// The user and session of the pipe's client, from the token Windows took when the client opened the pipe.
    /// Must run after a frame was read (Windows allows impersonation only then); the impersonation lasts for these
    /// few calls on this thread, with nothing awaited in between.
    fn identify(pipe: &NamedPipeServer) -> io::Result<(String, String, u32)> {
        use std::os::windows::io::AsRawHandle;
        let handle = pipe.as_raw_handle() as HANDLE;
        // SAFETY: a connected pipe handle.
        if unsafe { ImpersonateNamedPipeClient(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut token: HANDLE = null_mut();
        // SAFETY: the thread impersonates the client; OpenAsSelf checks access as the agent.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
        let open_error = io::Error::last_os_error();
        // SAFETY: plain call. A thread that could not stop impersonating must not run anything else.
        if unsafe { RevertToSelf() } == 0 {
            log::error!(target: "tray", "could not stop impersonating a tray link client; stopping");
            std::process::abort();
        }
        if opened == 0 {
            // An anonymous client has no token to open.
            return Err(open_error);
        }
        let token = Handle(token);
        let sid = token_user_sid(token.raw())?;
        if sid == "S-1-5-7" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client is anonymous",
            ));
        }
        let mut session = 0u32;
        let mut len = 0u32;
        // SAFETY: `session` is a u32, the size of TokenSessionId's information.
        if unsafe {
            GetTokenInformation(
                token.raw(),
                TokenSessionId,
                &mut session as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
                &mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = account_name(&sid).unwrap_or_else(|| sid.clone());
        Ok((sid, user, session))
    }

    /// `DOMAIN\name` of a SID in text form.
    fn account_name(sid: &str) -> Option<String> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
        let w = wide(sid);
        let mut psid: PSID = null_mut();
        // SAFETY: `psid` receives a LocalAlloc SID freed below.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut psid) } == 0 {
            return None;
        }
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain_len = domain.len() as u32;
        let mut kind: SID_NAME_USE = 0;
        // SAFETY: the buffers and their lengths are valid; `psid` is a valid SID.
        let ok = unsafe {
            LookupAccountSidW(
                null(),
                psid,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        };
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(psid) };
        if ok == 0 {
            return None;
        }
        let n = String::from_utf16_lossy(&name[..name_len as usize]);
        let d = String::from_utf16_lossy(&domain[..domain_len as usize]);
        Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::traylink::{decode, AnswerStatus};
    use serde_json::json;

    fn tray(conn: u64, sid: &str, printers: bool) -> TrayInfo {
        TrayInfo {
            conn,
            sid: sid.to_string(),
            user: format!("CORP\\{sid}"),
            session: 1,
            version: "0.1.32".to_string(),
            printers,
            settings: false,
            wallpaper: false,
            drives: false,
            default_printer: false,
            idle: false,
        }
    }

    #[test]
    fn settings_changed_goes_to_every_tray_of_the_user_that_takes_it() {
        let hub = Hub::new();
        let (tx1, mut rx1) = tokio::sync::mpsc::channel(4);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(4);
        let (tx3, mut rx3) = tokio::sync::mpsc::channel(4);
        let (tx4, mut rx4) = tokio::sync::mpsc::channel(4);
        assert!(hub.register(TrayInfo { settings: true, ..tray(1, "S-1-5-21-1", true) }, tx1));
        assert!(hub.register(tray(2, "S-1-5-21-1", true), tx2));
        assert!(hub.register(TrayInfo { settings: true, ..tray(3, "S-1-5-21-2", true) }, tx3));
        assert!(hub.register(TrayInfo { settings: true, wallpaper: true, ..tray(4, "S-1-5-21-1", true) }, tx4));
        hub.notify_settings("S-1-5-21-1", true);
        let frame = rx1.try_recv().expect("sent");
        assert_eq!(
            decode::<AgentToTray>(&frame[4..]).expect("frame"),
            AgentToTray::SettingsChanged { wallpaper: false },
            "a tray without the wallpaper feature gets the frame it always did"
        );
        assert!(!String::from_utf8_lossy(&frame[4..]).contains("wallpaper"));
        let frame = rx4.try_recv().expect("sent");
        assert_eq!(decode::<AgentToTray>(&frame[4..]).expect("frame"), AgentToTray::SettingsChanged { wallpaper: true });
        assert!(rx2.try_recv().is_err(), "an older tray does not take it");
        assert!(rx3.try_recv().is_err(), "another user's tray is not told");
        hub.set_tray_enabled(false);
        hub.notify_settings("S-1-5-21-1", false);
        assert!(rx1.try_recv().is_err(), "nothing while the tray is off by policy");
    }

    #[test]
    fn the_idle_time_comes_from_the_tray_in_that_session() {
        let hub = std::sync::Arc::new(Hub::new());
        let soon = Duration::from_millis(50);
        let (old, _old) = tokio::sync::mpsc::channel(4);
        let (other, mut other_rx) = tokio::sync::mpsc::channel(4);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), old));
        assert!(hub.register(TrayInfo { idle: true, session: 7, ..tray(2, "S-1-5-21-1", true) }, other));
        assert_eq!(hub.idle_ms(1, soon), Err(AskError::NoTray), "an older tray, and one in another session");
        assert!(other_rx.try_recv().is_err(), "the other session is not asked");

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        assert!(hub.register(TrayInfo { idle: true, ..tray(3, "S-1-5-21-1", true) }, tx));
        for (says, want) in [(json!(125_900), Ok(125_900)), (json!(null), Err(AskError::NoTray))] {
            let asking = {
                let hub = hub.clone();
                std::thread::spawn(move || hub.idle_ms(1, Duration::from_secs(10)))
            };
            let frame = rx.blocking_recv().expect("asked");
            let AgentToTray::IdleRequest { id } = decode::<AgentToTray>(&frame[4..]).expect("frame") else {
                panic!("not an idle request")
            };
            assert!(hub.deliver(3, PrintersAnswer::ok(id, says)));
            assert_eq!(asking.join().expect("thread"), want);
        }
        assert_eq!(hub.idle_ms(1, soon), Err(AskError::TimedOut), "a tray that does not answer");
        hub.set_tray_enabled(false);
        assert_eq!(hub.idle_ms(1, soon), Err(AskError::NoTray), "turned off by policy");
    }

    fn request_id(frame: &[u8]) -> u64 {
        let AgentToTray::PrintersRequest(r) = decode::<AgentToTray>(&frame[4..]).expect("request") else {
            panic!("not a request")
        };
        r.id
    }

    #[test]
    fn a_question_reaches_the_users_tray_and_only_its_answer_counts() {
        let hub = Hub::new();
        let (tx1, mut rx1) = tokio::sync::mpsc::channel(QUEUE);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), tx1));
        assert!(hub.register(tray(2, "S-1-5-21-2", true), tx2));
        std::thread::scope(|s| {
            let asked = s.spawn(|| hub.ask("S-1-5-21-1", PrintersOp::List, Duration::from_secs(10)));
            let id = request_id(&rx1.blocking_recv().expect("a request for the first tray"));
            // Another user's tray cannot answer it.
            assert!(!hub.deliver(2, PrintersAnswer::ok(id, json!({ "printers": [] }))));
            assert!(hub.deliver(1, PrintersAnswer::ok(id, json!({ "printers": [] }))));
            let answer = asked.join().expect("thread").expect("answer");
            assert_eq!((answer.id, answer.status), (id, AnswerStatus::Ok));
            // The same answer twice counts once.
            assert!(!hub.deliver(1, PrintersAnswer::ok(id, json!({}))));
        });
        assert!(rx2.try_recv().is_err(), "the other tray was not asked");
    }

    #[test]
    fn unanswered_questions_time_out_and_late_answers_are_ignored() {
        let hub = Hub::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), tx));
        assert_eq!(
            hub.ask("S-1-5-21-1", PrintersOp::List, Duration::from_millis(50)),
            Err(AskError::TimedOut)
        );
        let id = request_id(&rx.try_recv().expect("the request was sent"));
        assert!(!hub.deliver(1, PrintersAnswer::ok(id, json!({}))));
        assert!(hub.lock().pending.is_empty());
    }

    #[test]
    fn a_tray_that_hangs_up_fails_its_questions() {
        let hub = Hub::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), tx));
        std::thread::scope(|s| {
            let asked = s.spawn(|| hub.ask("S-1-5-21-1", PrintersOp::List, Duration::from_secs(10)));
            rx.blocking_recv().expect("request");
            hub.unregister(1);
            assert_eq!(asked.join().expect("thread"), Err(AskError::Gone));
        });
        assert_eq!(
            hub.ask("S-1-5-21-1", PrintersOp::List, Duration::from_secs(1)),
            Err(AskError::NoTray)
        );
    }

    #[test]
    fn the_newest_tray_of_a_user_answers_and_each_user_holds_a_few_connections() {
        let hub = Hub::new();
        let mut keep = Vec::new();
        for conn in 1..=MAX_PER_USER as u64 {
            let (tx, rx) = tokio::sync::mpsc::channel(QUEUE);
            keep.push(rx);
            assert!(hub.register(tray(conn, "S-1-5-21-1", true), tx));
            std::thread::sleep(Duration::from_millis(2));
        }
        let (tx, _rx) = tokio::sync::mpsc::channel(QUEUE);
        assert!(!hub.register(tray(99, "S-1-5-21-1", true), tx), "one too many");
        let trays = hub.printer_trays();
        assert_eq!(trays.len(), 1);
        assert_eq!(trays[0].conn, MAX_PER_USER as u64);

        // A tray from before the tray link answered printers is connected but not asked.
        let (tx, _rx2) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(50, "S-1-5-21-7", false), tx));
        assert!(hub.printer_trays().iter().all(|t| t.sid != "S-1-5-21-7"));
        assert!(hub.any_tray("S-1-5-21-7").is_some());
        assert_eq!(
            hub.ask("S-1-5-21-7", PrintersOp::List, Duration::from_secs(1)),
            Err(AskError::NoTray)
        );
    }

    #[test]
    fn several_trays_are_asked_at_once() {
        let hub = Hub::new();
        let (tx1, mut rx1) = tokio::sync::mpsc::channel(QUEUE);
        let (tx2, _rx2) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), tx1));
        assert!(hub.register(tray(2, "S-1-5-21-2", true), tx2));
        std::thread::scope(|s| {
            let asked = s.spawn(|| {
                hub.ask_each(
                    vec![
                        ("S-1-5-21-1".to_string(), PrintersOp::List),
                        ("S-1-5-21-2".to_string(), PrintersOp::List),
                        ("S-1-5-21-3".to_string(), PrintersOp::List),
                    ],
                    Duration::from_millis(300),
                )
            });
            let id = request_id(&rx1.blocking_recv().expect("request"));
            assert!(hub.deliver(1, PrintersAnswer::failed(id, "no spooler")));
            let answers = asked.join().expect("thread");
            assert_eq!(answers[0].as_ref().map(|a| a.status), Ok(AnswerStatus::Failed));
            assert_eq!(answers[1], Err(AskError::TimedOut));
            assert_eq!(answers[2], Err(AskError::NoTray));
        });
    }

    #[test]
    fn a_tray_the_policy_turned_off_is_not_asked() {
        let hub = Hub::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(QUEUE);
        assert!(hub.register(tray(1, "S-1-5-21-1", true), tx));
        assert!(hub.tray_enabled());
        hub.set_tray_enabled(false);
        assert_eq!(
            hub.ask("S-1-5-21-1", PrintersOp::List, Duration::from_secs(1)),
            Err(AskError::NoTray)
        );
        assert!(rx.try_recv().is_err());
    }

    /// B-12: connections that say nothing cannot keep a new one out; the oldest gives up its slot.
    #[tokio::test]
    async fn a_new_connection_takes_the_slot_of_the_oldest_silent_one() {
        let slots = Handshakes::default();
        let admitted: Vec<_> = (0..MAX_HANDSHAKES).map(|_| slots.admit()).collect();
        assert_eq!(slots.len(), MAX_HANDSHAKES);
        let (newest, _) = slots.admit();
        assert_eq!(slots.len(), MAX_HANDSHAKES, "the slots stay bounded");
        tokio::time::timeout(Duration::from_millis(100), admitted[0].1.notified())
            .await
            .expect("the oldest is told to hang up");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), admitted[1].1.notified()).await.is_err(),
            "the others keep their slots"
        );
        slots.done(newest);
        slots.done(admitted[1].0);
        assert_eq!(slots.len(), MAX_HANDSHAKES - 2);
    }
}

#[cfg(all(test, windows))]
mod pipe_tests {
    use std::sync::Arc;

    use kajigger_common::traylink::{
        decode, encode, AgentToTray, AnswerStatus, PrintersAnswer, PrintersOp, TrayToAgent, CLIENT_ACCESS,
        FEATURE_PRINTERS,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows_sys::Win32::Foundation::{GENERIC_ALL, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };

    use super::server::serve;
    use super::*;
    use crate::platform::win::wide;
    use crate::proc::CancelFlag;

    fn open_raw(name: &str, access: u32) -> std::io::Result<NamedPipeClient> {
        let w = wide(name);
        // SAFETY: plain call; the handle is handed to tokio, which closes it.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: an overlapped pipe handle we own.
        unsafe { NamedPipeClient::from_raw_handle(h as _) }
    }

    fn pipe_owner(client: &NamedPipeClient) -> String {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the handle is open with READ_CONTROL; `sd` is freed below and `owner` points into it.
        let status = unsafe {
            GetSecurityInfo(
                client.as_raw_handle() as _,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(status, 0, "the owner of the pipe can be read");
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: `owner` is valid while `sd` lives; `text` is freed below.
        unsafe {
            assert_ne!(ConvertSidToStringSidW(owner, &mut text), 0);
            let s = crate::platform::win::from_wide_ptr(text);
            windows_sys::Win32::Foundation::LocalFree(text as _);
            windows_sys::Win32::Foundation::LocalFree(sd);
            s
        }
    }

    /// The pipe's DACL as (allows, SID, rights) for each entry.
    fn pipe_aces(client: &NamedPipeClient) -> Vec<(bool, String, u32)> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the handle is open with READ_CONTROL; `sd` is freed below and `dacl` points into it.
        let status = unsafe {
            GetSecurityInfo(
                client.as_raw_handle() as _,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(status, 0, "the DACL of the pipe can be read");
        assert!(!dacl.is_null());
        let mut out = Vec::new();
        // SAFETY: `dacl` is valid while `sd` lives; each entry is read through its header first. Allow (type 0) and
        // deny (type 1) entries share the ACCESS_ALLOWED_ACE layout.
        unsafe {
            for i in 0..(*dacl).AceCount as u32 {
                let mut ace = std::ptr::null_mut();
                assert_ne!(GetAce(dacl, i, &mut ace), 0);
                let kind = (*(ace as *const ACE_HEADER)).AceType;
                if kind > 1 {
                    continue;
                }
                let entry = &*(ace as *const ACCESS_ALLOWED_ACE);
                let mut text: *mut u16 = std::ptr::null_mut();
                assert_ne!(ConvertSidToStringSidW(&entry.SidStart as *const u32 as _, &mut text), 0);
                out.push((kind == 0, crate::platform::win::from_wide_ptr(text), entry.Mask));
                windows_sys::Win32::Foundation::LocalFree(text as _);
            }
            windows_sys::Win32::Foundation::LocalFree(sd);
        }
        out
    }

    fn own_sid() -> String {
        let mut token = std::ptr::null_mut();
        // SAFETY: a pseudo handle; the token handle is wrapped and closed.
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut token,
            )
        };
        let token = crate::platform::win::Handle(token);
        crate::platform::win::token_user_sid(token.raw()).expect("own SID")
    }

    async fn read_request(client: &mut NamedPipeClient) -> kajigger_common::traylink::PrintersRequest {
        let mut header = [0u8; 4];
        client.read_exact(&mut header).await.expect("header");
        let mut body = vec![0u8; kajigger_common::traylink::body_len(header).expect("length")];
        client.read_exact(&mut body).await.expect("body");
        let AgentToTray::PrintersRequest(r) = decode(&body).expect("request") else { panic!("not a request") };
        r
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tray_connects_is_identified_by_windows_and_answers() {
        let name = format!(r"\\.\pipe\itkj-traylink-test-{}", uuid::Uuid::new_v4().simple());
        let stop = CancelFlag::new();
        let server = {
            let (name, stop) = (name.clone(), stop.clone());
            tokio::spawn(async move { serve(&name, &stop, &Arc::new(Handshakes::default()), true).await })
        };
        let mut client = loop {
            match open_raw(&name, CLIENT_ACCESS) {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        // Signed-in users may connect, read, and write, but not create instances of the pipe; only SYSTEM and the
        // pipe's owner may (here the account running the test, as the owner of an agent run by hand). Network
        // sign-ins are denied outright.
        let aces = pipe_aces(&client);
        let users = aces
            .iter()
            .find(|a| a.0 && a.1 == "S-1-5-11")
            .expect("an entry for signed-in users");
        assert_eq!(users.2, 0x0012_018b);
        assert_eq!(users.2 & FILE_CREATE_PIPE_INSTANCE, 0);
        for (allow, sid, mask) in &aces {
            if *allow && mask & (FILE_CREATE_PIPE_INSTANCE | GENERIC_ALL) != 0 {
                assert!(sid == "S-1-5-18" || sid == "S-1-3-4", "{sid} may create instances");
            }
        }
        assert!(
            aces.iter().any(|a| !a.0 && a.1 == "S-1-5-2"),
            "network sign-ins are denied"
        );
        // A tray can read who owns the pipe: the service makes it SYSTEM's, and an agent run by hand (as here) leaves
        // it to whoever owns what its account makes. That is its own user, or the Administrators group for an
        // administrator who runs it elevated.
        let owner = pipe_owner(&client);
        assert!(
            owner == own_sid() || (crate::platform::is_elevated() && owner == "S-1-5-32-544"),
            "{owner}"
        );

        // What the tray says about itself is not who it is: the user comes from the connection.
        // Short enough to survive the 32-character cut the agent applies to a tray's version.
        let version = format!("test-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let hello = TrayToAgent::Hello {
            version: version.clone(),
            features: vec![FEATURE_PRINTERS.to_string()],
        };
        client.write_all(&encode(&hello).unwrap()).await.unwrap();
        let tray = loop {
            if let Some(t) = hub().printer_trays().into_iter().find(|t| t.version == version) {
                break t;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(kajigger_common::traylink::plausible_sid(&tray.sid), "{}", tray.sid);
        assert!(!tray.user.is_empty());
        let mut session = 0u32;
        // SAFETY: plain call with a valid out pointer.
        unsafe { windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut session) };
        assert_eq!(tray.session, session);

        let sid = tray.sid.clone();
        let asked = tokio::task::spawn_blocking(move || {
            hub().ask(
                &sid,
                PrintersOp::Jobs {
                    printer: r"\\print01\Front desk".to_string(),
                },
                Duration::from_secs(10),
            )
        });
        let request = read_request(&mut client).await;
        assert_eq!(
            request.request,
            PrintersOp::Jobs {
                printer: r"\\print01\Front desk".to_string()
            }
        );
        let answer = TrayToAgent::PrintersAnswer(PrintersAnswer::ok(request.id, serde_json::json!({ "jobs": [] })));
        client.write_all(&encode(&answer).unwrap()).await.unwrap();
        let got = asked.await.unwrap().expect("answer");
        assert_eq!((got.id, got.status), (request.id, AnswerStatus::Ok));

        // A tray that hangs up is forgotten.
        drop(client);
        while hub().printer_trays().iter().any(|t| t.version == version) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.cancel();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_name_cannot_be_served_twice() {
        let name = format!(r"\\.\pipe\itkj-traylink-test-{}", uuid::Uuid::new_v4().simple());
        let stop = CancelFlag::new();
        let first = {
            let (name, stop) = (name.clone(), stop.clone());
            tokio::spawn(async move { serve(&name, &stop, &Arc::new(Handshakes::default()), true).await })
        };
        while open_raw(&name, CLIENT_ACCESS).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Whoever comes second (a program that wants the trays to talk to it) gets nothing.
        let second = serve(&name, &CancelFlag::new(), &Arc::new(Handshakes::default()), true).await;
        assert!(second.is_err());
        stop.cancel();
        first.await.unwrap().unwrap();
    }
}
