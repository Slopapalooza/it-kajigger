//! The WebSocket session (protocol section 2): enroll when needed, connect,
//! exchange frames, and reconnect with backoff.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, SinkExt, StreamExt};
use kajigger_common::protocol::{
    AgentMessage, Approval, ErrorBody, Hello, JobUpdate, Section, ServerMessage, CAPABILITIES, CAPABILITY_JIT,
    MAX_FRAME_BYTES,
};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, Request};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::backoff::Backoff;
use crate::config::{Enrollment, Secret};
use crate::core::Core;
use crate::enroll::{self, EnrollError};
use crate::platform;

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How much of it goes to the server's known addresses while the device is isolated, and to one of them once it has
/// accepted the connection. The rest is left for looking the server's name up.
const KNOWN_ADDRESSES_TIMEOUT: Duration = Duration::from_secs(20);
const KNOWN_ADDRESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(30);
/// How often an agent without key and token checks whether that changed.
const IDLE_RECHECK: Duration = Duration::from_secs(60);
/// How long a small frame may take to reach the connection. A peer that stops reading (or a network that
/// drops packets without resetting the connection) would otherwise hold the session forever: while a
/// send waits, no timeout of the session loop can fire, and the agent never reconnects.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// The slowest link a large frame must still get through (4 KiB/s, about 32 kbit/s). A fixed limit would
/// cut a healthy slow link short: a 1 MB inventory needs minutes on a congested satellite or mobile link, and
/// the agent sends all inventory (and replays durable frames) again after every reconnect, so it would never
/// stay connected.
const SLOWEST_LINK_BYTES_PER_SECOND: u64 = 4 * 1024;

/// The time limit for sending a frame of `len` bytes.
fn send_timeout(len: usize) -> Duration {
    SEND_TIMEOUT + Duration::from_secs(len as u64 / SLOWEST_LINK_BYTES_PER_SECOND)
}
/// How long a goodbye may take on a connection that is being given up anyway.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum ConnectError {
    /// `401` with code `unknown_device`: the key is dead.
    UnknownDevice,
    Other(String),
}

/// Decides what a failed WebSocket handshake means.
fn classify_handshake_failure(status: u16, body: Option<&[u8]>) -> ConnectError {
    let code = body
        .and_then(|b| serde_json::from_slice::<ErrorBody>(b).ok())
        .and_then(|b| b.code)
        .unwrap_or_default();
    if status == 401 && code == "unknown_device" {
        ConnectError::UnknownDevice
    } else if status == 403 && code == "rejected" {
        ConnectError::Other("a technician rejected this computer on the server".to_string())
    } else {
        ConnectError::Other(format!("the server answered {status} to the WebSocket request"))
    }
}

/// Connects to the server at one of `addresses`, without looking its name up. `request` and the TLS connection carry
/// the server's name as always, so another machine at one of the addresses cannot pass for the server; the next
/// address is tried then. `None` when nothing that could be the server answered.
async fn connect_known(
    request: &Request<()>,
    port: u16,
    addresses: &[IpAddr],
    ws_config: WebSocketConfig,
    connector: &Connector,
) -> Option<Result<Socket, ConnectError>> {
    let deadline = Instant::now() + KNOWN_ADDRESSES_TIMEOUT;
    let mut dials: FuturesUnordered<_> = addresses
        .iter()
        .map(|ip| SocketAddr::new(*ip, port))
        .map(|to| async move { (to, tokio::net::TcpStream::connect(to).await) })
        .collect();
    let mut refused = None;
    while let Ok(Some((to, dialed))) = tokio::time::timeout_at(deadline, dials.next()).await {
        let stream = match dialed {
            Ok(stream) => stream,
            Err(e) => {
                log::debug!(target: "session", "no connection to the server at {to}: {e}");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let handshake = tokio_tungstenite::client_async_tls_with_config(
            request.clone(),
            stream,
            Some(ws_config),
            Some(connector.clone()),
        );
        let limit = deadline.min(Instant::now() + KNOWN_ADDRESS_HANDSHAKE_TIMEOUT);
        match tokio::time::timeout_at(limit, handshake).await {
            Ok(Ok((socket, _response))) => return Some(Ok(socket)),
            Ok(Err(WsError::Http(response))) => {
                match classify_handshake_failure(response.status().as_u16(), response.body().as_deref()) {
                    ConnectError::UnknownDevice => return Some(Err(ConnectError::UnknownDevice)),
                    other => refused = Some(Err(other)),
                }
            }
            Ok(Err(e)) => log::debug!(target: "session", "{to} did not answer as the server: {e}"),
            Err(_) => log::debug!(target: "session", "{to} accepted the connection but did not answer"),
        }
    }
    refused
}

async fn connect(core: &Core, key: &Secret) -> Result<Socket, ConnectError> {
    let config = core.config();
    let url = config.server.websocket();
    let other = |m: String| ConnectError::Other(m);
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| other(format!("invalid server URL: {e}")))?;
    let mut bearer = HeaderValue::from_str(&format!("Bearer {}", key.expose()))
        .map_err(|_| other("the stored device key is not usable".to_string()))?;
    // Keeps the key out of anything that prints the request.
    bearer.set_sensitive(true);
    request.headers_mut().insert("Authorization", bearer);
    request
        .headers_mut()
        .insert("User-Agent", HeaderValue::from_static(crate::net::USER_AGENT));

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES));
    let connector = if config.server.is_tls() {
        Connector::Rustls(crate::net::tls_config().map_err(|e| other(format!("{e:#}")))?)
    } else {
        Connector::Plain
    };
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    // An isolated device may have no DNS, but the lockdown knows (and allows) the server's addresses.
    let known = core.lockdown.server_addresses();
    if !known.is_empty() {
        let port = config.server.port();
        if let Some(result) = connect_known(&request, port, &known, ws_config, &connector).await {
            return result;
        }
        log::info!(target: "session", "the server did not answer at its known addresses; looking its name up");
    }
    if crate::net::never_resolves(config.server.host()) {
        return Err(other(format!("{} is not the name of a computer", config.server.host())));
    }
    let attempt = tokio_tungstenite::connect_async_tls_with_config(request, Some(ws_config), true, Some(connector));
    match tokio::time::timeout_at(deadline, attempt).await {
        Err(_) => Err(other("connecting timed out".to_string())),
        Ok(Ok((socket, _response))) => Ok(socket),
        Ok(Err(WsError::Http(response))) => Err(classify_handshake_failure(
            response.status().as_u16(),
            response.body().as_deref(),
        )),
        Ok(Err(e)) => Err(other(format!("could not connect: {e}"))),
    }
}

/// A frame's text that holds a secret: wiped when the last reference to it goes.
struct WipedText(Vec<u8>);

impl AsRef<[u8]> for WipedText {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for WipedText {
    fn drop(&mut self) {
        kajigger_common::secret::wipe_bytes(&mut self.0);
    }
}

/// Messages whose text holds a secret (a recovery password, a local administrator password).
fn holds_secret(message: &AgentMessage) -> bool {
    matches!(message, AgentMessage::BitlockerEscrow(_) | AgentMessage::AdminPasswordEscrow(_))
}

async fn send_frame(socket: &mut Socket, message: &AgentMessage) -> Result<(), String> {
    let mut text = serde_json::to_string(message).map_err(|e| e.to_string())?;
    let len = text.len();
    if len > MAX_FRAME_BYTES {
        // Dropping one oversized frame is better than losing the session.
        kajigger_common::secret::wipe_string(&mut text);
        log::error!(target: "session", "a frame of {len} bytes exceeds the protocol limit and was dropped");
        return Ok(());
    }
    let body = if holds_secret(message) {
        // The frame's text is wiped once sent (the WebSocket and TLS libraries' own write buffers are not).
        let bytes = tokio_tungstenite::tungstenite::Bytes::from_owner(WipedText(text.into_bytes()));
        tokio_tungstenite::tungstenite::Utf8Bytes::try_from(bytes).map_err(|e| e.to_string())?
    } else {
        text.into()
    };
    let limit = send_timeout(len);
    match tokio::time::timeout(limit, socket.send(Message::Text(body))).await {
        Ok(sent) => sent.map_err(|e| e.to_string()),
        Err(_) => Err(format!("a frame could not be sent within {} seconds", limit.as_secs())),
    }
}

/// Says goodbye, but never waits long for a connection that is being given up.
async fn close(socket: &mut Socket) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, socket.close(None)).await;
}

fn hello(core: &Core) -> AgentMessage {
    let mut capabilities: Vec<String> = CAPABILITIES.iter().map(|s| s.to_string()).collect();
    if core.jit.announce() {
        capabilities.push(CAPABILITY_JIT.to_string());
    }
    AgentMessage::Hello(Hello {
        agent_version: kajigger_common::AGENT_VERSION.to_string(),
        os_family: platform::os_family().to_string(),
        hostname: platform::hostname(),
        policy_version: core.policy().version,
        isolation_actual: core.isolation_actual(),
        safe_mode: core.safe.is_enabled(),
        capabilities,
        server_url: core.config().server.as_str().to_string(),
    })
}

/// Keeps the deployment ID of the device's client from a `welcome` for enrolling again (section 1), in place of an
/// enrollment token: an agent installed with a token moves over to the ID here.
fn adopt_deploy_id(core: &Core, sent: Option<&str>) {
    let Some(id) = sent.and_then(kajigger_common::protocol::parse_deploy_id) else {
        return;
    };
    let config = core.config();
    if config.deploy_id.as_deref() == Some(id.as_str()) && config.enrollment_token.is_none() {
        return;
    }
    let had_token = config.enrollment_token.is_some();
    core.update_config(|c| {
        c.deploy_id = Some(id);
        c.enrollment_token = None;
    });
    if had_token {
        log::info!(target: "session", "the client's deployment ID replaces the stored enrollment token");
    } else {
        log::info!(target: "session", "stored the client's deployment ID for enrolling again");
    }
}

/// After a server is restored from a backup, it may not know the deployment ID of a client created after the
/// backup (protocol section 1). An agent enrolling again on its own keeps its deployment ID through that refusal
/// and tries again every 6 hours for 30 days (an administrator can give the lost ID to the client meanwhile)
/// before it gives the ID up.
const REENROLL_RETRY: Duration = Duration::from_secs(6 * 3600);
const REENROLL_GIVE_UP_SECS: u64 = 30 * 24 * 3600;

/// Whether a refused enrollment keeps its deployment ID and is tried again (see `REENROLL_RETRY`). `since` is when
/// the first such refusal came (Unix seconds), `now` the time now.
fn keep_trying(code: &str, with: &Enrollment, reenroll: bool, since: Option<u64>, now: u64) -> bool {
    reenroll
        && matches!(with, Enrollment::Deploy(_))
        && code == "invalid_deploy_id"
        && since.is_none_or(|s| now.saturating_sub(s) < REENROLL_GIVE_UP_SECS)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Waits, but returns early (true) when the agent is stopping.
async fn pause(core: &Core, duration: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => false,
        _ = core.stop.canceled() => true,
    }
}

/// How the wait before the next try to connect ended.
#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Out,
    /// Cut short: the server can be reached again ([`Core::connect_now`]).
    ConnectNow,
    Stopping,
}

/// The wait before the next try to connect.
async fn wait_to_connect(connect_now: &Notify, stop: &crate::proc::CancelFlag, delay: Duration) -> Waited {
    tokio::select! {
        _ = tokio::time::sleep(delay) => Waited::Out,
        _ = connect_now.notified() => Waited::ConnectNow,
        _ = stop.canceled() => Waited::Stopping,
    }
}

/// Enrolls with the stored deployment ID or token. `reenroll`: this device was enrolled before (the server
/// refuses that for a device a technician removed); a fresh installation whose first try failed is not.
async fn try_enroll(core: &Core, with: &Enrollment, reenroll: bool) -> Result<(), EnrollError> {
    let config = core.config();
    let server = config.server.clone();
    log::info!(target: "enroll", "enrolling with {}", server.as_str());
    let response = enroll::enroll(&core.http, &server, with, reenroll, &config.earlier_keys).await?;
    // The service enrolling on its own only adopts a pin it does not have yet; replacing one is for an
    // installation by an administrator (signing::pin_at_install).
    if let Some(list) = response.signing.clone() {
        core.on_signing(list);
    }
    core.update_config(|c| c.adopt_key(&response));
    log::info!(
        target: "enroll",
        "enrolled as device {} ({})",
        response.device_id,
        if response.approval == Approval::Approved { "approved" } else { "pending approval" }
    );
    if response.claim {
        log::warn!(target: "enroll", "{}", enroll::CLAIM_NOTE);
    }
    Ok(())
}

/// The session loop. Runs until the agent stops.
pub async fn run(core: Arc<Core>) {
    let mut backoff = Backoff::new();
    let mut idle_logged = false;
    loop {
        if core.stop.is_canceled() {
            return;
        }
        let config = core.config();
        let Some(key) = config.device_key.clone() else {
            let reenroll = config.device_id.is_some();
            match config.enrollment() {
                Some(with) => match try_enroll(&core, &with, reenroll).await {
                    Ok(()) => {
                        // No backoff reset here (D3-03): an enrollment proves nothing about the session that follows,
                        // and a server that accepts it and then refuses the new key would get both every 2 seconds.
                        if core.with_state(|s| s.reenroll_refused_since.is_some()) {
                            core.with_state(|s| s.reenroll_refused_since = None);
                        }
                        continue;
                    }
                    Err(EnrollError::Rejected { code, message }) => {
                        core.update_runtime_status(|s| s.last_error = Some(format!("enrollment refused ({code})")));
                        let now = unix_now();
                        let since = core.with_state(|s| s.reenroll_refused_since);
                        if keep_trying(&code, &with, reenroll, since, now) {
                            if since.is_none() {
                                core.with_state(|s| s.reenroll_refused_since = Some(now));
                            }
                            log::warn!(
                                target: "enroll",
                                "enrollment was refused ({code}): {message}; the server may have been restored from a backup, \
                                 so the agent keeps its deployment ID and tries again in 6 hours"
                            );
                            if pause(&core, REENROLL_RETRY).await {
                                return;
                            }
                            continue;
                        }
                        log::error!(target: "enroll", "enrollment was refused ({code}): {message}");
                        // What was refused is dead; stop using it.
                        core.update_config(|c| match with {
                            Enrollment::Deploy(_) => c.deploy_id = None,
                            Enrollment::Token(_) => c.enrollment_token = None,
                        });
                        core.with_state(|s| s.reenroll_refused_since = None);
                    }
                    Err(EnrollError::Transient(message)) => {
                        let delay = backoff.next_delay();
                        log::warn!(target: "enroll", "enrollment failed: {message}; retrying in {} s", delay.as_secs());
                        core.update_runtime_status(|s| s.last_error = Some(format!("enrollment failed: {message}")));
                        if pause(&core, delay).await {
                            return;
                        }
                    }
                },
                None => {
                    if !idle_logged {
                        log::error!(
                            target: "session",
                            "this agent has no device key and nothing to enroll with; it stays idle until it is installed again"
                        );
                        idle_logged = true;
                    }
                    if pause(&core, IDLE_RECHECK).await {
                        return;
                    }
                    // An administrator may have enrolled the agent again in the meantime.
                    if let Ok(Some(fresh)) = crate::config::AgentConfig::load(&core.paths) {
                        if fresh.device_key.is_some() || fresh.enrollment().is_some() {
                            core.update_config(|c| *c = fresh);
                            idle_logged = false;
                        }
                    }
                }
            }
            continue;
        };

        match connect(&core, &key).await {
            Ok(socket) => {
                log::info!(target: "session", "connected to {}", config.server.as_str());
                core.set_connected(true);
                let end = connection(&core, socket).await;
                core.set_connected(false);
                core.lockdown.server_gone();
                // A signal from before this connection is not about the wait that follows it.
                let _ = core.connect_now.notified().now_or_never();
                // A reconnect the relay asked for on this connection is done by this end, whatever ended it.
                core.jit.relay.connection_ended();
                // A session that failed right after a move may send the agent back to its previous address.
                // Only a connection that stayed up (or one the agent ended on purpose) resets the backoff (D3-03): a
                // server that welcomes and then drops every connection would otherwise get one every 2 seconds.
                if end.stable || crate::relocate::session_failed(&core, &config.server, &end.reason, false) {
                    backoff.reset();
                }
                log::warn!(target: "session", "disconnected: {}", end.reason);
                core.update_runtime_status(|s| s.last_error = Some(end.reason.clone()));
            }
            Err(ConnectError::UnknownDevice) => {
                // Right after a move, the server at the new address is not the one that knows this device: go back
                // and keep the key.
                if crate::relocate::session_failed(
                    &core,
                    &config.server,
                    "the server there does not know this device",
                    true,
                ) {
                    backoff.reset();
                } else {
                    // The key stays as the proof of which device this was (a server restored from a backup may not
                    // know the newest one).
                    log::error!(target: "session", "the server does not know this device's key; the agent enrolls again");
                    core.update_config(crate::config::AgentConfig::retire_key);
                    core.update_runtime_status(|s| {
                        s.last_error = Some("the server does not know this device's key".to_string())
                    });
                }
                // Falls through to the backoff: a server that accepts the enrollment and then refuses the new
                // key every time would otherwise get both requests in a tight loop.
            }
            Err(ConnectError::Other(message)) => {
                log::warn!(target: "session", "{message}");
                if crate::relocate::session_failed(&core, &config.server, &message, false) {
                    backoff.reset();
                }
                core.update_runtime_status(|s| s.last_error = Some(message));
            }
        }
        if core.stop.is_canceled() {
            return;
        }
        let delay = backoff.next_delay();
        log::info!(target: "session", "reconnecting in {:.1} s", delay.as_secs_f64());
        match wait_to_connect(&core.connect_now, &core.stop, delay).await {
            Waited::Out => {}
            Waited::ConnectNow => {
                log::info!(target: "session", "the server can be reached again; connecting now");
                backoff.reset();
            }
            Waited::Stopping => return,
        }
    }
}

struct SessionEnd {
    /// The connection stayed up for [`STABLE_AFTER`] past its `welcome`, or the agent ended it on purpose (a move, a
    /// reconnect to announce the JIT module): the next attempt starts from the shortest delay.
    stable: bool,
    reason: String,
}

/// How long a welcomed connection must stay up before its end resets the reconnect backoff (D3-03).
const STABLE_AFTER: Duration = Duration::from_secs(60);

/// The shortest idle limit, above the server's 30-second ping interval with room for jitter (D3-08): at the
/// smallest heartbeat (10 s) three intervals would equal that ping interval, and a quiet connection would flap.
const IDLE_FLOOR: Duration = Duration::from_secs(90);

/// When a connection that last received a frame at `last_received` counts as dead (pure).
fn idle_deadline(last_received: Instant, heartbeat: Duration) -> Instant {
    last_received + (heartbeat * 3).max(IDLE_FLOOR)
}

/// Whether a connection's end resets the backoff (pure, see [`SessionEnd::stable`]).
fn stable_end(welcomed_at: Option<Instant>, ended_at: Instant, deliberate: bool) -> bool {
    welcomed_at.is_some_and(|w| deliberate || ended_at.saturating_duration_since(w) >= STABLE_AFTER)
}

/// The connection's inventory run: ended with the connection (D3-07), so a fast reconnect does not leave the old run
/// going beside the new one's.
#[derive(Default)]
struct InventoryTask(Option<tokio::task::JoinHandle<()>>);

impl InventoryTask {
    fn running(&self) -> bool {
        self.0.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for InventoryTask {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.abort();
        }
    }
}

/// One connection, from `hello` until it ends.
/// How often the same kind of unreadable frame is reported.
const PARSE_WARNING_EVERY: Duration = Duration::from_secs(600);

/// What is logged about a frame that could not be read: its `type` (when it has a plain one) and where the parser
/// stopped, never its content, which may hold a password or a script.
fn unreadable_frame(text: &str, error: &serde_json::Error) -> (String, String) {
    let kind = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
        .filter(|t| !t.is_empty() && t.len() <= 40 && t.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'))
        .unwrap_or_else(|| "(no readable type)".to_string());
    let line = format!(
        "a `{kind}` frame from the server could not be read and was ignored ({:?} error at line {}, column {})",
        error.classify(),
        error.line(),
        error.column()
    );
    (kind, line)
}

/// Says once per kind of frame and ten minutes that frames are being ignored: a lost `state` or `job` must be
/// visible, a server that keeps sending a bad frame must not fill the log.
#[derive(Default)]
struct ParseWarnings {
    last: std::collections::HashMap<String, Instant>,
}

impl ParseWarnings {
    fn should_warn(&mut self, kind: &str, now: Instant) -> bool {
        if self
            .last
            .get(kind)
            .is_some_and(|at| now.saturating_duration_since(*at) < PARSE_WARNING_EVERY)
        {
            return false;
        }
        // Only plain type names get here, but there is no need to remember many.
        if self.last.len() >= 64 {
            self.last.clear();
        }
        self.last.insert(kind.to_string(), now);
        true
    }
}

/// Sends the stored frames, oldest first, deleting each after it was written. Returns why the connection failed.
async fn send_outbox(core: &Core, socket: &mut Socket) -> Result<(), String> {
    loop {
        core.outbox.begin_send();
        let pending = core.outbox.pending(100);
        let full = pending.len() == 100;
        let mut all_removed = true;
        for (path, message) in pending {
            send_frame(socket, &message)
                .await
                .map_err(|e| format!("send failed: {e}"))?;
            all_removed &= core.outbox.remove(&path);
        }
        // A full batch means there may be more. Not when a sent frame could not be deleted: the same batch
        // would be sent again and again without a pause.
        if !(full && all_removed) {
            return Ok(());
        }
    }
}

/// The address of the machine at the other end.
fn peer_address(socket: &Socket) -> Option<IpAddr> {
    let stream = match socket.get_ref() {
        MaybeTlsStream::Plain(stream) => stream,
        MaybeTlsStream::Rustls(tls) => tls.get_ref().0,
        _ => return None,
    };
    stream.peer_addr().ok().map(|a| a.ip())
}

async fn connection(core: &Arc<Core>, mut socket: Socket) -> SessionEnd {
    let mut welcomed = false;
    let mut welcomed_at: Option<Instant> = None;
    let end_with = |welcomed_at: Option<Instant>, deliberate: bool, reason: String| SessionEnd {
        stable: stable_end(welcomed_at, Instant::now(), deliberate),
        reason,
    };

    // Frames queued for an earlier connection are stale.
    let mut volatile = core.volatile_rx.lock().await;
    while volatile.try_recv().is_ok() {
        core.note_volatile_taken();
    }

    // The address this session uses: when the configuration moves to another one, the session ends.
    let connected_to = core.config().server;
    if let Err(e) = send_frame(&mut socket, &hello(core)).await {
        return end_with(None, false, format!("could not send hello: {e}"));
    }

    let connected_at = Instant::now();
    let mut last_received = Instant::now();
    let mut flush_outbox = false;
    let mut parse_warnings = ParseWarnings::default();
    let mut inventory_task = InventoryTask::default();
    let mut heartbeat_every = core.policy().config.agent.heartbeat();
    let mut inventory_every = core.policy().config.agent.inventory();
    let mut next_heartbeat = Instant::now() + heartbeat_every;
    let mut next_inventory = Instant::now() + inventory_every;

    let spawn_inventory = |core: &Arc<Core>, task: &mut InventoryTask| {
        // Unit tests exercise the session against a local server; they must
        // not start Windows Update scans and package queries on the build machine.
        if cfg!(test) || task.running() {
            return;
        }
        let core = core.clone();
        task.0 = Some(tokio::spawn(async move { core.send_inventory(&Section::ALL).await }));
    };
    let spawn_heartbeat = |core: &Arc<Core>| {
        let core = core.clone();
        tokio::spawn(async move { core.send_heartbeat().await });
    };

    loop {
        if flush_outbox && welcomed && core.is_approved() {
            flush_outbox = false;
            if let Err(reason) = send_outbox(core, &mut socket).await {
                return end_with(welcomed_at, false, reason);
            }
        }

        let idle_deadline = idle_deadline(last_received, heartbeat_every);
        let welcome_deadline = connected_at + WELCOME_TIMEOUT;
        tokio::select! {
            incoming = socket.next() => {
                let message = match incoming {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => return end_with(welcomed_at, false, format!("connection error: {e}")),
                    None => return end_with(welcomed_at, false, "the server closed the connection".to_string()),
                };
                last_received = Instant::now();
                let text = match message {
                    Message::Text(t) => t,
                    Message::Close(_) => return end_with(welcomed_at, false, "the server closed the connection".to_string()),
                    // Pings are answered by the WebSocket library; binary frames are not part of the protocol.
                    _ => continue,
                };
                let parsed: ServerMessage = match serde_json::from_str(text.as_str()) {
                    Ok(m) => m,
                    Err(e) => {
                        let (kind, line) = unreadable_frame(text.as_str(), &e);
                        if parse_warnings.should_warn(&kind, Instant::now()) {
                            log::warn!(target: "session", "{line}");
                        } else {
                            log::debug!(target: "session", "{line}");
                        }
                        continue;
                    }
                };
                match parsed {
                    ServerMessage::Welcome(w) => {
                        // The server knows this device, and this version can talk to it.
                        crate::selfupdate::confirm_running(&core.paths);
                        let was_approved = core.is_approved();
                        let first = !welcomed;
                        welcomed = true;
                        welcomed_at.get_or_insert_with(Instant::now);
                        core.set_approval(w.approval);
                        core.update_runtime_status(|s| s.claim = w.claim);
                        if core.is_approved() && core.config().key_unconfirmed {
                            core.update_config(|c| c.key_unconfirmed = false);
                        }
                        log::info!(
                            target: "session",
                            "welcome: {}, server policy version {}",
                            match (w.approval, w.claim) {
                                (Approval::Approved, _) => "approved",
                                (_, true) => "a technician has to confirm this computer",
                                _ => "pending approval",
                            },
                            w.policy_version
                        );
                        if let (Some(theirs), Some(ours)) = (w.device_id, core.config().device_id) {
                            if theirs != ours {
                                log::warn!(target: "session", "the server calls this device {theirs}, the agent has {ours}");
                            }
                        }
                        adopt_deploy_id(core, w.deploy_id.as_deref());
                        if first {
                            // A move to this address is complete.
                            crate::relocate::session_welcomed(core, &connected_to);
                            if let Some(address) = peer_address(&socket) {
                                core.on_server_answered(address);
                            }
                            // Releases held back and heartbeats sent on an earlier connection say nothing here.
                            core.release_gate().reset();
                            spawn_heartbeat(core);
                            next_heartbeat = Instant::now() + heartbeat_every;
                        }
                        // Before anything else the server may send next (an update, for one).
                        if let Some(list) = w.signing {
                            core.on_signing(list);
                        }
                        if core.is_approved() {
                            flush_outbox = true;
                            // A welcome without the field changes nothing (it never releases).
                            if let Some(desired) = w.isolation_desired {
                                let c = core.clone();
                                tokio::spawn(async move { c.on_server_isolation(desired, None, true).await });
                            }
                            // Tasks that waited for approval look again now.
                            core.policy_changed.notify_waiters();
                        }
                        if first || (core.is_approved() && !was_approved) {
                            spawn_inventory(core, &mut inventory_task);
                            next_inventory = Instant::now() + inventory_every;
                        }
                    }
                    ServerMessage::Policy(p) => {
                        core.accept_policy(p.version, p.config).await;
                        heartbeat_every = core.policy().config.agent.heartbeat();
                        inventory_every = core.policy().config.agent.inventory();
                        next_heartbeat = next_heartbeat.min(Instant::now() + heartbeat_every);
                        next_inventory = next_inventory.min(Instant::now() + inventory_every);
                    }
                    ServerMessage::State(s) => {
                        if !core.is_approved() {
                            log::warn!(target: "session", "ignoring a state message while approval is pending");
                        } else {
                            if let Some(desired) = s.isolation_desired {
                                let c = core.clone();
                                tokio::spawn(async move { c.on_server_isolation(desired, s.isolation_reason, false).await });
                            }
                            if let Some(told) = s.server_addresses {
                                let c = core.clone();
                                tokio::spawn(async move { c.on_server_addresses(&told).await });
                            }
                        }
                    }
                    ServerMessage::Job(job) => {
                        if core.is_approved() {
                            crate::jobs::start(core.clone(), job);
                        } else {
                            // No jobs run while approval is pending. The refusal is
                            // stored and delivered once the device is approved.
                            log::warn!(target: "session", "job {} refused: approval is pending", job.job_id);
                            core.send_durable(AgentMessage::JobUpdate(JobUpdate::failed(
                                job.job_id,
                                "the device is pending approval",
                            )));
                        }
                    }
                    ServerMessage::Cancel(c) => {
                        if !core.jobs.cancel(c.job_id) {
                            log::debug!(target: "session", "cancel for job {} which is not running", c.job_id);
                        }
                    }
                    ServerMessage::Ping => {
                        if let Err(e) = send_frame(&mut socket, &AgentMessage::Pong).await {
                            return end_with(welcomed_at, false, format!("send failed: {e}"));
                        }
                    }
                    ServerMessage::Update(u) => {
                        if core.is_approved() {
                            let c = core.clone();
                            tokio::spawn(async move { crate::selfupdate::handle(c, u).await });
                        }
                    }
                    ServerMessage::Signing(message) => {
                        if let Some(list) = message.into_signing() {
                            core.on_signing(list);
                        }
                    }
                    ServerMessage::Remote(message) => {
                        // Queued, not handled here: arming can take seconds. The
                        // message is never printed (it can carry a password).
                        if core.is_approved() {
                            core.remote.accept(message);
                        } else {
                            log::warn!(target: "session", "ignoring a remote access message while approval is pending");
                        }
                    }
                    ServerMessage::Ghost(message) => {
                        if core.is_approved() {
                            crate::ghost::handle_message(core, message);
                        } else {
                            log::warn!(target: "session", "ignoring a Ghost Shell message while approval is pending");
                        }
                    }
                    ServerMessage::GhostCall(call) => {
                        if core.is_approved() {
                            crate::ghost::handle_call(core, call);
                        }
                    }
                    ServerMessage::GhostTerm(t) => {
                        if core.is_approved() {
                            crate::ghost::handle_term(core, t);
                        }
                    }
                    ServerMessage::GhostFile(f) => {
                        if core.is_approved() {
                            crate::ghost::handle_file(core, f);
                        }
                    }
                    ServerMessage::SnmpRelay(message) => {
                        if core.is_approved() {
                            crate::snmp_relay::handle_message(core, message);
                        } else {
                            log::warn!(target: "session", "ignoring SNMP relay settings while approval is pending");
                        }
                    }
                    ServerMessage::BitlockerEscrowAck(ack) => {
                        // Never logged in full: only which job and key it concerns.
                        core.bitlocker.on_ack(ack);
                    }
                    ServerMessage::SoftwareIconsWanted(message) => {
                        if core.is_approved() {
                            crate::inventory::icons::send(core, &message.hashes);
                        }
                    }
                    ServerMessage::DesktopPreviewRequest(request) => {
                        if core.is_approved() {
                            crate::desktop_preview::handle_request(core, request);
                        }
                    }
                    ServerMessage::ConfigSecret(answer) => {
                        // Never logged: it holds a password.
                        core.configs.on_secret(answer);
                    }
                    ServerMessage::ConfigurationsRetry(retry) => {
                        if core.is_approved() {
                            core.configs.on_retry(&retry.ids);
                        }
                    }
                    ServerMessage::AdminPasswordEscrowAck(ack) => core.configs.on_escrow_ack(ack),
                    ServerMessage::AdminPasswordSetAck(ack) => core.configs.on_set_ack(ack),
                    ServerMessage::AdminPasswordRotate(rotate) => {
                        if core.is_approved() {
                            core.configs.on_rotate(rotate.item_id);
                        }
                    }
                    ServerMessage::ServerAddress(message) => {
                        if core.is_approved() {
                            let c = core.clone();
                            tokio::spawn(async move { crate::relocate::handle(c, message.url).await });
                        }
                    }
                    ServerMessage::JitDown(frame) => {
                        // Relayed unchanged and never logged: the agent does not read JIT frames.
                        if core.is_approved() {
                            core.jit.relay.down(frame.payload);
                        } else {
                            log::warn!(target: "session", "ignoring a JIT frame while approval is pending");
                        }
                    }
                    ServerMessage::Unknown => {}
                }
            }
            outgoing = volatile.recv() => {
                let Some(message) = outgoing else { return end_with(welcomed_at, false, "the send queue closed".to_string()) };
                core.note_volatile_taken();
                // Durable frames stored before this one go first, whichever branch `select!` picked: the
                // `ReleaseGate` relies on the isolation report leaving before a heartbeat queued after it.
                if welcomed && core.is_approved() && core.outbox.has_unsent() {
                    if let Err(reason) = send_outbox(core, &mut socket).await {
                        return end_with(welcomed_at, false, reason);
                    }
                }
                if let Err(e) = send_frame(&mut socket, &message).await {
                    return end_with(welcomed_at, false, format!("send failed: {e}"));
                }
            }
            _ = core.outbox.wait() => flush_outbox = true,
            // The JIT broker linked after this connection's `hello`, which therefore did not announce the relay.
            _ = core.jit.relay.reannounce.notified(), if welcomed => {
                if !core.jit.announced() {
                    close(&mut socket).await;
                    return end_with(welcomed_at, true, "the JIT admin module started; reconnecting to announce it".to_string());
                }
            }
            // The relay dropped JIT frames from the server (the broker is not reading them): the server sends
            // everything open again when the agent connects.
            _ = core.jit.relay.resync_due(), if welcomed => {
                core.jit.relay.resync_started();
                close(&mut socket).await;
                return end_with(welcomed_at, true, "JIT frames for the broker were dropped; reconnecting so the server sends them again".to_string());
            }
            _ = tokio::time::sleep_until(next_heartbeat), if welcomed => {
                spawn_heartbeat(core);
                next_heartbeat = Instant::now() + heartbeat_every;
            }
            _ = tokio::time::sleep_until(next_inventory), if welcomed => {
                spawn_inventory(core, &mut inventory_task);
                next_inventory = Instant::now() + inventory_every;
            }
            _ = tokio::time::sleep_until(welcome_deadline), if !welcomed => {
                close(&mut socket).await;
                return end_with(None, false, "no welcome from the server".to_string());
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                close(&mut socket).await;
                return end_with(welcomed_at, false, "no frame arrived for three heartbeat intervals".to_string());
            }
            _ = core.stop.canceled() => {
                close(&mut socket).await;
                return end_with(welcomed_at, true, "the agent is stopping".to_string());
            }
            _ = core.reconnect.notified() => {
                // A signal left over from an earlier session means nothing when the address is still this one.
                if core.config().server != connected_to {
                    close(&mut socket).await;
                    return end_with(welcomed_at, true, format!("moving to {}", core.config().server.as_str()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_connection_that_stayed_up_resets_the_backoff() {
        let t0 = Instant::now();
        assert!(!stable_end(None, t0 + Duration::from_secs(600), false), "never welcomed");
        assert!(!stable_end(None, t0, true), "never welcomed, even on purpose");
        assert!(!stable_end(Some(t0), t0 + Duration::from_secs(5), false), "welcomed, then dropped");
        assert!(stable_end(Some(t0), t0 + STABLE_AFTER, false));
        assert!(stable_end(Some(t0), t0 + Duration::from_secs(1), true), "the agent ended it on purpose");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_next_try_ends_when_the_server_can_be_reached() {
        let (connect_now, stop) = (Notify::new(), crate::proc::CancelFlag::new());
        let pause = Duration::from_secs(300);
        let t0 = Instant::now();
        assert_eq!(wait_to_connect(&connect_now, &stop, pause).await, Waited::Out);
        assert_eq!(t0.elapsed(), pause);

        let t0 = Instant::now();
        let signal = async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            connect_now.notify_one();
        };
        let (waited, ()) = tokio::join!(wait_to_connect(&connect_now, &stop, pause), signal);
        assert_eq!((waited, t0.elapsed()), (Waited::ConnectNow, Duration::from_secs(20)));

        stop.cancel();
        assert_eq!(wait_to_connect(&connect_now, &stop, pause).await, Waited::Stopping);
    }

    #[test]
    fn the_idle_limit_never_falls_to_the_servers_ping_interval() {
        let t0 = Instant::now();
        assert_eq!(idle_deadline(t0, Duration::from_secs(10)), t0 + IDLE_FLOOR);
        assert_eq!(idle_deadline(t0, Duration::from_secs(60)), t0 + Duration::from_secs(180));
    }
    use crate::core::testing;
    use kajigger_common::protocol::{Event, EventKind, Severity};
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    #[test]
    fn a_restored_server_gets_thirty_days_to_know_the_deployment_id_again() {
        let deploy = Enrollment::Deploy("0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10".to_string());
        let token = Enrollment::Token(Secret::new("kje_x".to_string()));
        let day = 24 * 3600;
        // The agent's own re-enrollment keeps its deployment ID through an unknown-ID refusal, for 30 days.
        assert!(keep_trying("invalid_deploy_id", &deploy, true, None, 1_000 * day));
        assert!(keep_trying("invalid_deploy_id", &deploy, true, Some(1_000 * day), 1_029 * day));
        assert!(!keep_trying("invalid_deploy_id", &deploy, true, Some(1_000 * day), 1_030 * day));
        // An installation, a token, and a removal give up at once, as before.
        assert!(!keep_trying("invalid_deploy_id", &deploy, false, None, 0));
        assert!(!keep_trying("invalid_token", &token, true, None, 0));
        assert!(!keep_trying("device_removed", &deploy, true, None, 0));
    }

    #[test]
    fn handshake_failures() {
        assert!(matches!(
            classify_handshake_failure(401, Some(br#"{"error":"gone","code":"unknown_device"}"#)),
            ConnectError::UnknownDevice
        ));
        for (status, body) in [
            (401u16, Some(&br#"{"error":"bad key","code":"invalid_key"}"#[..])),
            (401, None),
            (403, Some(&br#"{"code":"unknown_device"}"#[..])),
            (403, Some(&br#"{"code":"rejected"}"#[..])),
            (404, Some(&b"not found"[..])),
            (502, Some(&b"<html>"[..])),
        ] {
            assert!(
                matches!(classify_handshake_failure(status, body), ConnectError::Other(_)),
                "{status}"
            );
        }
    }

    /// A known frame that does not parse is reported by its type and where the parser stopped; the content
    /// (here a script) never reaches the log, and the same kind is reported once per ten minutes.
    #[test]
    fn unreadable_frames_are_reported_without_their_content() {
        // Built to fail where a known type's field has the wrong kind of value.
        let text_job = r#"{"type":"job","job_id":"not a number","kind":"script","payload":{"content":"SECRET"}}"#;
        let error = serde_json::from_str::<ServerMessage>(text_job).expect_err("a job id must be a number");
        let (kind, line) = unreadable_frame(text_job, &error);
        assert_eq!(kind, "job");
        assert!(
            line.contains("`job`") && !line.contains("SECRET") && !line.contains("not a number"),
            "{line}"
        );
        let error = serde_json::from_str::<serde_json::Value>("{").expect_err("cut short");
        assert_eq!(unreadable_frame("{", &error).0, "(no readable type)");
        let weird = r#"{"type":"Ghost
INJECTED","x":1}"#;
        assert_eq!(unreadable_frame(weird, &error).0, "(no readable type)");

        let mut warnings = ParseWarnings::default();
        let now = Instant::now();
        assert!(warnings.should_warn("job", now));
        assert!(!warnings.should_warn("job", now + Duration::from_secs(60)));
        assert!(warnings.should_warn("state", now + Duration::from_secs(60)));
        assert!(warnings.should_warn("job", now + PARSE_WARNING_EVERY));
    }

    #[test]
    fn frames_with_secrets_are_sent_from_text_that_is_wiped() {
        use kajigger_common::configs::{AdminPasswordEscrow, EscrowAccount, SecretText};
        let escrow = AgentMessage::AdminPasswordEscrow(AdminPasswordEscrow {
            item_id: 1,
            rotation_id: "r".into(),
            account: EscrowAccount { sid: "S-1-5-21-1-500".into(), name: "Administrator".into(), builtin: true },
            password: SecretText::new("Correct-Horse-9"),
        });
        assert!(holds_secret(&escrow));
        assert!(!holds_secret(&AgentMessage::Pong));
        let text = serde_json::to_string(&escrow).unwrap();
        let bytes = tokio_tungstenite::tungstenite::Bytes::from_owner(WipedText(text.clone().into_bytes()));
        let body = tokio_tungstenite::tungstenite::Utf8Bytes::try_from(bytes).unwrap();
        assert_eq!(body.as_str(), text);
    }

    #[test]
    fn hello_reports_the_agent_state() {
        let core = testing::core(true);
        match hello(&core) {
            AgentMessage::Hello(h) => {
                assert!(h.safe_mode);
                assert_eq!(h.policy_version, 0);
                assert!(!h.isolation_actual);
                assert_eq!(h.os_family, platform::os_family());
                assert_eq!(h.capabilities.len(), 59);
                assert!(h.capabilities.iter().any(|c| c == "script_fields"));
                assert!(h.capabilities.iter().any(|c| c == "config.admin_password"));
                assert!(h.capabilities.iter().any(|c| c == "file_library"));
                assert!(h.capabilities.iter().any(|c| c == "configurations"));
                assert!(h.capabilities.iter().any(|c| c == "config.taskbar"));
                assert!(h.capabilities.iter().any(|c| c == "server_address"));
                assert!(h.capabilities.iter().any(|c| c == "software_replace"));
                assert!(h.capabilities.iter().any(|c| c == "update_repair"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_files"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_files_tree"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_files_scan"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_files_saved"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_files_create"));
                assert_eq!(h.server_url, core.config().server.as_str());
                assert!(h.capabilities.iter().any(|c| c == "bitlocker_enable"));
                assert!(h.capabilities.iter().any(|c| c == "bitlocker_resume"));
                assert!(h.capabilities.iter().any(|c| c == "software_icons"));
                assert!(h.capabilities.iter().any(|c| c == "desktop_preview"));
                assert!(h.capabilities.iter().any(|c| c == "ghost"));
                assert!(h.capabilities.iter().any(|c| c == "snmp_relay"));
                assert!(h.capabilities.iter().any(|c| c == "ghost_user_context"));
                assert!(h.capabilities.iter().any(|c| c == "remote"));
            }
            other => panic!("unexpected {other:?}"),
        }
        testing::cleanup(&core);
    }

    /// A core enrolled at `https://` or `http://rmm.invalid:port`, a name no lookup answers for.
    fn enrolled_at_a_name(scheme: &str, port: u16) -> Arc<Core> {
        let core = testing::core(false);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("{scheme}://rmm.invalid:{port}")).expect("url");
        });
        core
    }

    /// An isolated device reaches the server without DNS: at the addresses its lockdown allows, one of which may no
    /// longer be the server's. The request still names the server.
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn an_isolated_device_connects_without_looking_the_server_up() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut host = String::new();
            let ws = tokio_tungstenite::accept_hdr_async(stream, |request: &Request, response: Response| {
                host = request.headers()["host"].to_str().unwrap_or_default().to_string();
                Ok(response)
            })
            .await
            .expect("handshake");
            (host, ws)
        });
        let core = enrolled_at_a_name("http", port);
        let key = Secret::new(format!("kjd_42_{}", "k".repeat(43)));
        assert!(connect(&core, &key).await.is_err(), "the name must not resolve in this test");

        core.lockdown.pretend_isolated_with(&["127.0.0.2", "127.0.0.1"]);
        let socket = connect(&core, &key).await.expect("connected at a known address");
        let (host, ws) = server.await.expect("server");
        assert_eq!(host, format!("rmm.invalid:{port}"));
        drop((socket, ws));
        testing::cleanup(&core);
    }

    /// At a known address the TLS connection still asks for the server by its name, and a machine there that cannot
    /// prove to be the server gets no request.
    #[tokio::test]
    async fn a_known_address_must_still_prove_to_be_the_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut hello = vec![0u8; 4096];
            let n = stream.read(&mut hello).await.expect("client hello");
            hello.truncate(n);
            let _ = stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").await;
            let mut more = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut more)).await;
            hello.extend(more);
            hello
        });
        let core = enrolled_at_a_name("https", port);
        core.lockdown.pretend_isolated_with(&["127.0.0.1"]);
        let key = Secret::new(format!("kjd_42_{}", "k".repeat(43)));
        assert!(connect(&core, &key).await.is_err());
        let seen = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the known address was tried")
            .expect("server");
        let has = |text: &[u8]| seen.windows(text.len()).any(|w| w == text);
        assert_eq!(seen.first(), Some(&22), "a TLS handshake record");
        assert!(has(b"rmm.invalid"), "the server name is asked for");
        assert!(!has(b"kjd_42_"), "the device key was sent before the server proved itself");
        testing::cleanup(&core);
    }

    /// Uploads and downloads of an isolated device go to the same addresses; other hosts are looked up as always.
    #[tokio::test]
    async fn an_isolated_device_uploads_and_downloads_without_dns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0u8; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                    .await;
            }
        });
        let core = enrolled_at_a_name("http", port);
        let get = |host: &str| core.http.get(format!("http://{host}:{port}/file")).send();
        assert!(get("rmm.invalid").await.is_err(), "the name must not resolve in this test");
        core.lockdown.pretend_isolated_with(&["127.0.0.1"]);
        let answer = get("rmm.invalid").await.expect("answer");
        assert_eq!(answer.text().await.expect("body"), "ok");
        assert!(get("other.invalid").await.is_err(), "only the server's addresses are known");
        testing::cleanup(&core);
    }

    /// A server that accepts the connection and then never reads: the agent's send gives up instead of
    /// waiting forever, so the session can end and reconnect.
    #[tokio::test]
    async fn a_peer_that_stops_reading_does_not_hold_the_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_async(stream).await.expect("handshake");
            // Holds the connection open without ever reading from it.
            tokio::time::sleep(Duration::from_secs(3600)).await;
            drop(ws);
        });
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/"))
            .await
            .expect("connect");
        let big = AgentMessage::JobUpdate(JobUpdate::running(1, "x".repeat(1024 * 1024)));
        // Let paused time stand in for the 30 seconds once the socket buffers are full.
        tokio::time::pause();
        let mut failed = None;
        for _ in 0..1000 {
            if let Err(e) = send_frame(&mut socket, &big).await {
                failed = Some(e);
                break;
            }
        }
        let error = failed.expect("a send that cannot complete must fail");
        assert!(error.contains("could not be sent within"), "{error}");
        server.abort();
    }

    /// The agent sends every inventory section after each reconnect; a fixed 30-second limit would cut a 1 MB
    /// section short on a slow link and reconnect forever.
    #[test]
    fn large_frames_get_time_for_a_slow_link() {
        assert_eq!(send_timeout(100), SEND_TIMEOUT);
        let one_mb = send_timeout(1024 * 1024);
        assert!(one_mb >= Duration::from_secs(250), "{one_mb:?}");
        let largest = send_timeout(MAX_FRAME_BYTES);
        assert!(
            largest >= Duration::from_secs(1024) && largest <= Duration::from_secs(1200),
            "{largest:?}"
        );
    }

    /// A frame stored in the outbox goes out before a volatile frame queued after it, every time, even though
    /// `select!` picks its ready branches at random. The `ReleaseGate` in `core.rs` relies on this.
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn stored_frames_leave_before_volatile_frames_queued_after_them() {
        const ROUNDS: usize = 20;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let core = testing::core(false);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream).await.expect("handshake");
            let mut seen = Vec::new();
            next_of_type(&mut ws, "hello", &mut seen).await;
            let welcome = json!({"type": "welcome", "approval": "approved", "device_id": 42, "policy_version": 0});
            ws.send(Message::Text(welcome.to_string().into()))
                .await
                .expect("welcome");
            let mut order = Vec::new();
            while order.iter().filter(|t| *t == "pong").count() < ROUNDS {
                let frame = next_of_type(&mut ws, "pong", &mut seen).await;
                order.extend(seen.drain(..).filter_map(|v| {
                    let t = v["type"].as_str()?;
                    (t == "event" || t == "pong").then(|| t.to_string())
                }));
                drop(frame);
            }
            let _ = ws.close(None).await;
            order
        });
        let session = tokio::spawn(run(core.clone()));
        tokio::time::timeout(Duration::from_secs(30), async {
            while !core.is_approved() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("welcomed");
        for round in 0..ROUNDS {
            core.emit_event(Event::other(
                EventKind::AgentUpdated,
                Severity::Info,
                format!("round {round}"),
                json!({}),
            ));
            core.send_volatile(AgentMessage::Pong);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let order = tokio::time::timeout(Duration::from_secs(60), server)
            .await
            .expect("server done")
            .expect("join");
        core.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(30), session).await;
        let mut events = 0;
        let mut pongs = 0;
        for t in &order {
            if t == "event" {
                events += 1;
            } else {
                pongs += 1;
                assert!(events >= pongs, "a volatile frame overtook a stored one: {order:?}");
            }
        }
        testing::cleanup(&core);
    }

    /// Reads text frames until one of the wanted type arrives.
    async fn next_of_type(
        ws: &mut WebSocketStream<tokio::net::TcpStream>,
        wanted: &str,
        seen: &mut Vec<Value>,
    ) -> Value {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(30), ws.next())
                .await
                .expect("frame in time")
                .expect("open")
                .expect("frame");
            if let Message::Text(t) = message {
                let v: Value = serde_json::from_str(t.as_str()).expect("json");
                seen.push(v.clone());
                if v["type"] == wanted {
                    return v;
                }
            }
        }
    }

    /// Serves one agent session: reads its hello, welcomes it, and keeps the connection until the agent closes it.
    async fn welcome_one(listener: TcpListener) -> Value {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(stream).await.expect("handshake");
        let mut seen = Vec::new();
        let hello = next_of_type(&mut ws, "hello", &mut seen).await;
        let welcome = json!({"type": "welcome", "approval": "approved", "device_id": 42, "policy_version": 0});
        ws.send(Message::Text(welcome.to_string().into()))
            .await
            .expect("welcome");
        while let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(60), ws.next()).await {
            if message.is_close() {
                break;
            }
        }
        hello
    }

    /// After a move the session leaves the old address, says hello at the new one with its address, and the
    /// welcome there settles the move.
    #[tokio::test]
    async fn a_move_reconnects_to_the_new_address_and_its_welcome_settles_it() {
        let old = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let new = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let old_url = format!("http://127.0.0.1:{}", old.local_addr().expect("addr").port());
        let new_url = format!("http://127.0.0.1:{}", new.local_addr().expect("addr").port());
        let core = testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&old_url).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        let at_old = tokio::spawn(welcome_one(old));
        let at_new = tokio::spawn(welcome_one(new));
        let session = tokio::spawn(run(core.clone()));

        let deadline = Instant::now() + Duration::from_secs(30);
        while !(core.is_connected() && core.is_approved()) {
            assert!(Instant::now() < deadline, "no session at the old address");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        core.update_config(|c| {
            c.previous_server = Some(c.server.clone());
            c.server = crate::config::ServerUrl::parse(&new_url).expect("url");
        });
        core.reconnect.notify_one();

        let hello = tokio::time::timeout(Duration::from_secs(30), at_old)
            .await
            .expect("old session ends")
            .expect("join");
        assert_eq!(hello["server_url"], old_url.as_str());
        let deadline = Instant::now() + Duration::from_secs(30);
        while core.config().previous_server.is_some() {
            assert!(Instant::now() < deadline, "the move was not settled");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        core.stop.cancel();
        let hello = tokio::time::timeout(Duration::from_secs(30), at_new)
            .await
            .expect("new session ends")
            .expect("join");
        assert_eq!(hello["server_url"], new_url.as_str());
        assert!(hello["capabilities"]
            .as_array()
            .expect("list")
            .iter()
            .any(|c| c == "server_address"));
        tokio::time::timeout(Duration::from_secs(30), session)
            .await
            .expect("session stops")
            .expect("join");
        let stored = crate::config::AgentConfig::load(&core.paths)
            .expect("load")
            .expect("present");
        assert_eq!(stored.server.as_str(), new_url);
        assert!(stored.previous_server.is_none());
        testing::cleanup(&core);
    }

    /// The server stops knowing the key: the agent enrolls again and proves with it which device it is. Told to wait for
    /// a technician, it does, and says so; once accepted under the same key, it is the device again.
    #[tokio::test]
    async fn a_key_the_server_forgot_is_the_proof_of_the_next_enrollment() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let known = format!("kjd_42_{}", "k".repeat(43));
        let waiting = format!("kjd_42_{}", "w".repeat(43));
        let core = testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(known.clone()));
            c.earlier_keys = vec![Secret::new("kjd_42_before")];
            c.deploy_id = Some("0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10".into());
        });
        let (old_key, new_key) = (known.clone(), waiting.clone());
        let server = tokio::spawn(async move {
            let respond = |status: &str, body: Value| {
                let body = body.to_string();
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let mut enrolled = Value::Null;
            let mut welcomes = 0;
            while welcomes < 2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut head = vec![0u8; 16 * 1024];
                let n = stream.peek(&mut head).await.expect("peek");
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                if head.starts_with("POST /agent/v1/enroll") {
                    let mut request = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        let n = stream.read(&mut chunk).await.expect("read");
                        request.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&request);
                        let body = text
                            .split_once("\r\n\r\n")
                            .map(|(_, b)| b.to_string())
                            .unwrap_or_default();
                        if let Ok(v) = serde_json::from_str::<Value>(&body) {
                            enrolled = v;
                            break;
                        }
                    }
                    let answer = json!({"device_id": 42, "device_key": new_key, "approval": "pending", "claim": true});
                    stream
                        .write_all(respond("200 OK", answer).as_bytes())
                        .await
                        .expect("answer");
                } else if head.contains(&old_key) {
                    // Read what was peeked at: closing with unread data would reset the connection before the answer.
                    let mut request = vec![0u8; 16 * 1024];
                    let _ = stream.read(&mut request).await.expect("read");
                    let answer = json!({"error": "this device is not enrolled", "code": "unknown_device"});
                    stream
                        .write_all(respond("401 Unauthorized", answer).as_bytes())
                        .await
                        .expect("refuse");
                } else {
                    assert!(head.contains(&new_key), "the session uses the new key");
                    let mut ws = tokio_tungstenite::accept_async(stream).await.expect("handshake");
                    let mut seen = Vec::new();
                    next_of_type(&mut ws, "hello", &mut seen).await;
                    let welcome = if welcomes == 0 {
                        json!({"type": "welcome", "approval": "pending", "claim": true, "device_id": 42, "policy_version": 0})
                    } else {
                        json!({"type": "welcome", "approval": "approved", "device_id": 42, "policy_version": 0})
                    };
                    ws.send(Message::Text(welcome.to_string().into()))
                        .await
                        .expect("welcome");
                    welcomes += 1;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let _ = ws.close(None).await;
                }
            }
            enrolled
        });
        let session = tokio::spawn(run(core.clone()));
        let until = |what: &'static str, ok: Box<dyn Fn(&Core) -> bool + Send>| {
            let core = core.clone();
            async move {
                let deadline = Instant::now() + Duration::from_secs(60);
                while !ok(&core) {
                    assert!(Instant::now() < deadline, "waited for: {what}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let shown = |core: &Core| std::fs::read_to_string(core.paths.runtime_status_file()).unwrap_or_default();
        until(
            "the wait to show",
            Box::new(move |c| shown(c).contains("\"claim\":true") || shown(c).contains("\"claim\": true")),
        )
        .await;
        let config = core.config();
        assert!(config.key_unconfirmed && !core.is_approved());
        assert_eq!(config.device_key.as_ref().map(Secret::expose), Some(waiting.as_str()));
        assert_eq!(config.earlier_keys[0].expose(), known);

        until(
            "the approval",
            Box::new(|c| c.is_approved() && !c.config().key_unconfirmed),
        )
        .await;
        assert!(!shown(&core).contains("\"claim\""));
        core.stop.cancel();
        let enrolled = tokio::time::timeout(Duration::from_secs(30), server)
            .await
            .expect("server done")
            .expect("join");
        let _ = tokio::time::timeout(Duration::from_secs(30), session).await;
        assert_eq!(enrolled["reenroll"], true);
        assert_eq!(enrolled["previous_key"], known.as_str());
        assert_eq!(enrolled["earlier_keys"], json!(["kjd_42_before"]));
        testing::cleanup(&core);
    }

    /// The lockdown knows where the server is from its welcome to the end of the session.
    #[tokio::test]
    async fn a_session_notes_where_the_server_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let core = testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        let server = tokio::spawn(welcome_one(listener));
        let session = tokio::spawn(run(core.clone()));
        let deadline = Instant::now() + Duration::from_secs(30);
        while core.lockdown.server_at().is_none() {
            assert!(Instant::now() < deadline, "the address was not noted");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(core.lockdown.server_at(), Some(IpAddr::from([127, 0, 0, 1])));
        assert!(core.is_approved(), "noted before the welcome");
        core.stop.cancel();
        for task in [server, tokio::spawn(async move { session.await.map(|()| Value::Null).expect("join") })] {
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .expect("the session ends")
                .expect("join");
        }
        assert_eq!(core.lockdown.server_at(), None);
        testing::cleanup(&core);
    }

    /// A complete exchange against an in-process WebSocket server: hello,
    /// welcome, policy, ping/pong, a job, a remote access request, the durable
    /// replay, and an unknown frame type that must be ignored.
    #[cfg(windows)]
    #[allow(clippy::result_large_err)] // the handshake callback's signature is tungstenite's
    #[tokio::test]
    async fn full_session_against_a_local_server() {
        let log = crate::remote::fake::captured_log();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let core = testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        // An event from before the connection must be replayed after welcome.
        core.emit_event(Event::other(
            EventKind::AgentUpdated,
            Severity::Success,
            "updated".into(),
            json!({"to": "0.1.0"}),
        ));

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut auth = None;
            let callback =
                |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    auth = request
                        .headers()
                        .get("Authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    assert_eq!(request.uri().path(), "/agent/v1/ws");
                    Ok(response)
                };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, callback)
                .await
                .expect("handshake");
            assert_eq!(
                auth.as_deref(),
                Some(format!("Bearer kjd_42_{}", "k".repeat(43)).as_str())
            );

            let mut seen = Vec::new();
            let hello = next_of_type(&mut ws, "hello", &mut seen).await;
            assert_eq!(seen.len(), 1, "hello is the first frame");
            assert_eq!(hello["safe_mode"], true);
            assert_eq!(hello["policy_version"], 0);

            let send = |v: Value| Message::Text(v.to_string().into());
            ws.send(send(json!({
                "type": "welcome", "approval": "approved", "device_id": 42, "policy_version": 3,
                "isolation_desired": false,
                "signing": {"install_trust": false, "publishers": [
                    {"match": "subject", "subject": "CN=First Publisher"}
                ]}
            })))
            .await
            .expect("welcome");
            ws.send(send(json!({"type": "something_from_the_future", "x": 1})))
                .await
                .expect("unknown");
            ws.send(send(
                json!({"type": "policy", "version": 3, "config": {"agent": {"heartbeat_seconds": 10}}}),
            ))
            .await
            .expect("policy");
            ws.send(send(json!({"type": "ping"}))).await.expect("ping");
            ws.send(send(
                json!({"type": "job", "job_id": 77, "kind": "script", "run_as": "system", "timeout_seconds": 60,
                "payload": {"language": "cmd", "content": "@echo job-output"}}),
            ))
            .await
            .expect("job");
            ws.send(send(
                json!({"type": "job", "job_id": 78, "kind": "reboot", "payload": {"delay_seconds": 0}}),
            ))
            .await
            .expect("refused job");
            ws.send(send(json!({
                "type": "signing", "install_trust": false, "publishers": [
                    {"match": "subject", "subject": "CN=First Publisher"},
                    {"match": "subject", "subject": "CN=Second Publisher"}
                ]
            })))
            .await
            .expect("signing");
            ws.send(send(json!({
                "type": "remote", "action": "arm", "session_id": "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f",
                "mode": "unattended", "password": "wire-password-5d1f", "ttl_seconds": 120
            })))
            .await
            .expect("remote");

            // Collect until both jobs have reported their final frame.
            let mut finals = std::collections::HashMap::new();
            while finals.len() < 2 {
                let update = next_of_type(&mut ws, "job_update", &mut seen).await;
                if update["final"] == true {
                    finals.insert(update["job_id"].as_u64().expect("id"), update);
                }
            }
            if !seen.iter().any(|v| v["type"] == "remote_state") {
                next_of_type(&mut ws, "remote_state", &mut seen).await;
            }
            // The first heartbeat needs about a second to measure CPU use.
            if !seen.iter().any(|v| v["type"] == "heartbeat") {
                next_of_type(&mut ws, "heartbeat", &mut seen).await;
            }
            let _ = ws.close(None).await;
            (seen, finals)
        });

        let session = tokio::spawn(run(core.clone()));
        let remote = tokio::spawn(crate::remote::message_task(core.clone()));
        let (seen, finals) = tokio::time::timeout(Duration::from_secs(90), server)
            .await
            .expect("server done")
            .expect("join");
        core.stop.cancel();
        tokio::time::timeout(Duration::from_secs(30), session)
            .await
            .expect("session stops")
            .expect("join");
        tokio::time::timeout(Duration::from_secs(30), remote)
            .await
            .expect("remote messages stop")
            .expect("join");

        let types: Vec<&str> = seen.iter().filter_map(|v| v["type"].as_str()).collect();
        assert!(types.contains(&"pong"), "{types:?}");
        assert!(types.contains(&"heartbeat"), "{types:?}");
        let replayed = seen
            .iter()
            .find(|v| v["type"] == "event")
            .expect("the stored event was replayed");
        assert_eq!(replayed["kind"], "agent_updated");
        let heartbeat = seen.iter().find(|v| v["type"] == "heartbeat").expect("heartbeat");
        assert!(heartbeat["metrics"]["mem_total"].as_u64().unwrap_or(0) > 0);
        assert!(heartbeat["policy_version"].is_u64());

        let ok = &finals[&77];
        assert_eq!(ok["status"], "success");
        assert_eq!(ok["exit_code"], 0);
        let output: String = seen
            .iter()
            .filter(|v| v["type"] == "job_update" && v["job_id"] == 77)
            .filter_map(|v| v["output"].as_str())
            .collect();
        assert!(output.contains("job-output"), "{output}");
        let refused = &finals[&78];
        assert_eq!(refused["status"], "failed");
        assert_eq!(refused["error"], "refused: agent is in safe mode");

        // The remote access request was answered (refused: this agent is in safe mode), and its
        // password went nowhere.
        let remote_state = seen
            .iter()
            .find(|v| v["type"] == "remote_state")
            .expect("the remote request was answered");
        assert_eq!(
            remote_state,
            &json!({"type": "remote_state", "session_id": "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f", "status": "failed",
                    "id": null, "error": "refused: agent is in safe mode"})
        );
        assert!(seen.iter().all(|v| !v.to_string().contains("wire-password-5d1f")));
        let logged = log.lines();
        assert!(
            logged
                .iter()
                .any(|line| line.contains("7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f")),
            "the refusal was logged"
        );
        assert!(logged.iter().all(|line| !line.contains("wire-password-5d1f")));

        // The publisher list from `welcome` was replaced by the one in the later `signing` message.
        let publishers = core.signing.current().publishers;
        assert_eq!(publishers.len(), 2, "{publishers:?}");
        assert_eq!(publishers[1].subject, "CN=Second Publisher");
        assert_eq!(core.policy().version, 3, "the policy was stored");
        assert_eq!(core.policy().config.agent.heartbeat_seconds, 10);
        testing::cleanup(&core);
    }

    /// Ghost Shell over a real session: a workspace opens, a read is answered, a change in safe mode is
    /// refused (and journaled, so a repeat is refused the same way), panels outside the grant are refused,
    /// and the terminal runs a command only while its lease is live.
    #[cfg(windows)]
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn ghost_shell_over_a_session() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let core = testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_id = Some(42);
            c.device_key = Some(Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream).await.expect("handshake");
            let mut seen = Vec::new();
            let hello = next_of_type(&mut ws, "hello", &mut seen).await;
            assert!(hello["capabilities"].as_array().unwrap().iter().any(|c| c == "ghost"));
            let send = |v: Value| Message::Text(v.to_string().into());
            ws.send(send(
                json!({"type": "welcome", "approval": "approved", "device_id": 42, "policy_version": 0}),
            ))
            .await
            .expect("welcome");
            ws.send(send(json!({
                "type": "ghost", "action": "open", "workspace_id": 5, "generation": 1, "technician": "Test",
                "ticket": "#1", "seconds_left": 600, "read": ["processes", "services"], "write": ["processes"],
                "terminal": "system"
            })))
            .await
            .expect("open");
            let state = next_of_type(&mut ws, "ghost_state", &mut seen).await;
            assert_eq!(state["state"], "ready");

            ws.send(send(
                json!({"type": "ghost_call", "request_id": "r1", "workspace_id": 5, "generation": 1,
                "operation": "processes.list"}),
            ))
            .await
            .expect("read");
            let read = next_of_type(&mut ws, "ghost_result", &mut seen).await;
            assert_eq!(read["request_id"], "r1");
            assert_eq!(read["status"], "ok", "{read}");
            assert!(read["result"]["processes"].as_array().is_some_and(|p| !p.is_empty()));

            let change = json!({"type": "ghost_call", "request_id": "r2", "workspace_id": 5, "generation": 1,
                "operation": "processes.kill", "op_id": "op-safe-1", "params": {"pid": 999999}});
            ws.send(send(change.clone())).await.expect("change");
            let refused = next_of_type(&mut ws, "ghost_result", &mut seen).await;
            assert_eq!(refused["op_id"], "op-safe-1");
            assert_eq!(refused["status"], "refused", "{refused}");

            for (id, op) in [("r3", "printers.list"), ("r4", "registry.read")] {
                ws.send(send(
                    json!({"type": "ghost_call", "request_id": id, "workspace_id": 5, "generation": 1,
                    "operation": op}),
                ))
                .await
                .expect("refused read");
                let r = next_of_type(&mut ws, "ghost_result", &mut seen).await;
                assert_eq!(r["status"], "refused", "{r}");
            }
            ws.send(send(
                json!({"type": "ghost_call", "request_id": "r5", "workspace_id": 5, "generation": 1,
                "operation": "services.control", "op_id": "op-ro-1", "params": {"name": "Spooler", "action": "stop"}}),
            ))
            .await
            .expect("read-only change");
            let r = next_of_type(&mut ws, "ghost_result", &mut seen).await;
            assert_eq!(r["status"], "refused");
            assert!(r["error"].as_str().unwrap_or_default().contains("read-only"), "{r}");

            // The terminal: input without a lease is dropped; with one it reaches the shell.
            let term = |action: &str, extra: Value| {
                let mut v = json!({"type": "ghost_term", "workspace_id": 5, "generation": 1, "term_id": "t1", "action": action});
                for (k, x) in extra.as_object().unwrap() {
                    v[k] = x.clone();
                }
                send(v)
            };
            ws.send(term("open", json!({"shell": "cmd", "cols": 100, "rows": 30})))
                .await
                .expect("term open");
            let opened = next_of_type(&mut ws, "ghost_term_out", &mut seen).await;
            assert_eq!(opened["state"], "open", "{opened}");
            ws.send(term("input", json!({"data": b64.encode("echo no-lease-marker\r\n")})))
                .await
                .expect("input");
            ws.send(term("lease", json!({"lease_ms": 5000}))).await.expect("lease");
            ws.send(term(
                "input",
                json!({"data": b64.encode("echo ghost-terminal-%USERNAME%\r\n")}),
            ))
            .await
            .expect("input");
            let mut output = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            // The echoed command line and its output each contain the marker.
            while output.matches("ghost-terminal-").count() < 2 {
                assert!(tokio::time::Instant::now() < deadline, "terminal output: {output}");
                let frame = next_of_type(&mut ws, "ghost_term_out", &mut seen).await;
                if let Some(d) = frame["data"].as_str() {
                    output.push_str(&String::from_utf8_lossy(&b64.decode(d).unwrap()));
                }
            }
            assert!(
                !output.contains("no-lease-marker"),
                "input without a lease reached the shell: {output}"
            );
            ws.send(term("close", json!({}))).await.expect("term close");
            loop {
                let frame = next_of_type(&mut ws, "ghost_term_out", &mut seen).await;
                if frame["state"].is_string() {
                    assert_eq!(frame["state"], "closed", "{frame}");
                    break;
                }
            }

            // A repeat of the refused change is answered from the journal, not run.
            ws.send(send(change)).await.expect("repeat");
            let again = next_of_type(&mut ws, "ghost_result", &mut seen).await;
            assert_eq!(again["status"], "refused");

            ws.send(send(
                json!({"type": "ghost", "action": "close", "workspace_id": 5, "generation": 1}),
            ))
            .await
            .expect("close");
            let closed = next_of_type(&mut ws, "ghost_state", &mut seen).await;
            assert_eq!(closed["state"], "closed");
            ws.send(send(
                json!({"type": "ghost_call", "request_id": "r6", "workspace_id": 5, "generation": 1,
                "operation": "processes.list"}),
            ))
            .await
            .expect("after close");
            let after = next_of_type(&mut ws, "ghost_result", &mut seen).await;
            assert_eq!(after["status"], "refused");
            let _ = ws.close(None).await;
        });

        let session = tokio::spawn(run(core.clone()));
        tokio::time::timeout(Duration::from_secs(90), server)
            .await
            .expect("server done")
            .expect("join");
        core.stop.cancel();
        tokio::time::timeout(Duration::from_secs(30), session)
            .await
            .expect("session stops")
            .expect("join");
        testing::cleanup(&core);
    }
}
