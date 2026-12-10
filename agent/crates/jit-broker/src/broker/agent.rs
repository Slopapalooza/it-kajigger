//! The agent pipe (contract 3.3): one long-lived, full-duplex connection from the agent service. The agent relays
//! opaque frames; the broker trusts it for nothing but delivery (D2).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use kajigger_jit_common::consts::MAX_FRAME_AGENT;
use kajigger_jit_common::link::LinkFrame;

use crate::callers::{self, Caller};
use crate::keys;
use crate::sys;
use crate::sys::pipe::{ConnError, PipeConn};

use super::{server, Shared};

/// The agent service's name (its process ID is compared with the caller's).
const AGENT_SERVICE: &str = "ITKJEndpointAgent";

pub fn run(shared: &Arc<Shared>, conn: PipeConn) {
    let first = match conn.read_frame(MAX_FRAME_AGENT, Duration::from_secs(10), Duration::from_secs(30)) {
        Ok(b) => b,
        Err(_) => return conn.close(),
    };
    let caller: Caller = match conn.identity() {
        Ok(id) => id.into(),
        Err(e) => {
            log::warn!("the agent pipe caller could not be identified: {e}");
            return conn.close();
        }
    };
    let (_, agent_pid) = sys::service::query(AGENT_SERVICE);
    if let Err(m) = callers::check_agent(&caller, &shared.platform.program_files, agent_pid) {
        log::warn!("an agent pipe caller was refused ({m}): {}", caller.image.display());
        return conn.close();
    }
    let hello = match serde_json::from_slice::<LinkFrame>(&first) {
        Ok(LinkFrame::Hello {
            agent_version,
            device_id,
            server_url,
        }) => (agent_version, device_id, server_url),
        _ => {
            log::warn!("the agent's first frame was not hello");
            return conn.close();
        }
    };
    if !accept_hello(shared, hello) {
        return conn.close();
    }
    let writer = match conn.split() {
        Ok(w) => w,
        Err(e) => {
            log::warn!("the agent connection could not be split: {e}");
            return conn.close();
        }
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<Value>(1024);
    *shared.agent_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    let writer_thread = std::thread::Builder::new().name("agent-writer".into()).spawn(move || {
        for frame in rx {
            let Ok(body) = serde_json::to_vec(&frame) else { continue };
            if body.len() > MAX_FRAME_AGENT {
                log::error!("an envelope over the agent frame limit was not sent");
                continue;
            }
            if writer
                .write_frame(&body, MAX_FRAME_AGENT, Duration::from_secs(30))
                .is_err()
            {
                break;
            }
        }
        writer.close();
    });
    {
        let mut core = shared.lock();
        core.agent_connected = true;
        core.state_dirty = true;
        log::info!("the agent connected");
        // A new connection starts from the first unacknowledged envelope (sent once the link says online).
        core.next_send = 0;
    }
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        let body = match conn.read_frame(MAX_FRAME_AGENT, Duration::from_secs(60), Duration::from_secs(30)) {
            Ok(b) => b,
            Err(ConnError::Timeout) if conn.connected() => continue,
            Err(e) => {
                log::info!("the agent connection ended: {e}");
                break;
            }
        };
        match serde_json::from_slice::<LinkFrame>(&body) {
            Ok(LinkFrame::Link { online }) => set_online(shared, online),
            Ok(LinkFrame::Down { payload }) => server::handle_down(shared, payload),
            Ok(LinkFrame::Hello {
                agent_version,
                device_id,
                server_url,
            }) => {
                if !accept_hello(shared, (agent_version, device_id, server_url)) {
                    break;
                }
            }
            Ok(LinkFrame::Up { .. }) | Err(_) => log::warn!("an unexpected frame from the agent was ignored"),
        }
    }
    {
        let now_ms = shared.now().interrupt_ms;
        let mut core = shared.lock();
        core.agent_connected = false;
        core.online = false;
        core.offline_since_ms.get_or_insert(now_ms);
        core.state_dirty = true;
    }
    *shared.agent_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if let Ok(t) = writer_thread {
        let _ = t.join();
    }
    conn.close();
}

/// Records the device and server the agent names. A different device ID than the one stored is reported; the
/// stored pins stay (they are bound to this broker key, and the server holds a key that moved to another device).
fn accept_hello(shared: &Arc<Shared>, (agent_version, device_id, server_url): (String, i64, String)) -> bool {
    let url_ok = (server_url.starts_with("https://") || server_url.starts_with("http://"))
        && server_url.len() <= 512
        && !server_url.chars().any(|c| c.is_control() || c.is_whitespace());
    if !url_ok || device_id <= 0 {
        log::warn!("the agent's hello was refused (device or server URL)");
        return false;
    }
    let mut core = shared.lock();
    let changed =
        core.file.device_id != Some(device_id) || core.file.server_url.as_deref() != Some(server_url.as_str());
    if let Some(old) = core.file.device_id.filter(|d| *d != device_id) {
        shared.report_event(
            &mut core,
            "device_changed",
            "warning",
            "The agent reports another device ID than before.",
            json!({"old": old, "new": device_id}),
        );
    }
    if changed {
        core.file.device_id = Some(device_id);
        core.file.server_url = Some(server_url.trim_end_matches('/').to_string());
        if let Err(e) = keys::save_state(&shared.paths.state_file(), &shared.store, &core.file) {
            log::error!("the broker state could not be stored: {e:#}");
        }
    }
    log::info!(
        "agent {} for device {device_id}",
        crate::util::clean_text_max(&agent_version, 32)
    );
    core.state_dirty = true;
    true
}

fn set_online(shared: &Arc<Shared>, online: bool) {
    let now_ms = shared.now().interrupt_ms;
    let mut core = shared.lock();
    if core.online == online {
        return;
    }
    core.online = online;
    core.offline_since_ms = if online { None } else { Some(now_ms) };
    core.state_dirty = true;
    if online {
        // A new server connection: a `key_status` `retired`, and an accepted changed key, may each ask for `register`
        // again once more.
        core.reregistered = false;
        core.approval_registered = false;
        // Everything not yet acknowledged goes again, in `seq` order from the first one, then the current state.
        shared.resend_all(&mut core);
        if core.pins.is_none() {
            let body = server::register_body(shared, &core);
            shared.emit(&mut core, crate::wire::up::REGISTER, body);
        }
        server::send_state(shared, &mut core);
    }
}
