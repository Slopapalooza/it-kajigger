//! Downloads and uploads of the Files panel (protocol 11.4), through the agent's own connection.
//!
//! - A download is a file that `files.download` opened (with every check of a content read). The server sends
//!   `start` once the browser is there; the agent then sends the file in chunks, at most [`WINDOW`] ahead of the
//!   server's acknowledgments, and ends with the size and SHA-256 of what it sent.
//! - An upload arrives in chunks into a staging file in the agent's data folder, which only SYSTEM and administrators
//!   can open and which is deleted when the agent lets go of it. When every byte is there, the agent reports its size
//!   and SHA-256 and waits for the journaled change `files.upload`, which moves it into place if the target is still
//!   as expected.
//!
//! Every chunk is checked against the workspace's grant: a workspace that closes ends its transfers.

use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use kajigger_common::protocol::{AgentMessage, GhostFile, GhostFileAction, GhostFileOut, GhostFileState};
use sha2::{Digest, Sha256};

use super::pe::ReadAt;
use super::{Problem, CHUNK_BYTES, MAX_TRANSFER_BYTES, WINDOW};
use crate::core::Core;

/// How long an opened download waits for `start`, and an upload for its next chunk.
const IDLE_FOR: Duration = Duration::from_secs(60);
/// How long a staged upload waits for `files.upload`.
const STAGED_FOR: Duration = Duration::from_secs(10 * 60);
/// Transfers open at once on the device.
const MAX_TRANSFERS: usize = 8;
/// Free space left on the agent's drive after staging an upload.
const KEEP_FREE: u64 = 1024 * 1024 * 1024;
/// The longest `data` text of one chunk.
const MAX_CHUNK_BASE64: usize = CHUNK_BYTES.div_ceil(3) * 4;

/// An upload with every byte in its staging file.
pub struct Staged {
    pub file: File,
    pub size: u64,
    pub sha256: String,
}

/// A download in flight: acknowledgments and cancel reach it here.
struct Flow {
    /// Chunks the server has acknowledged (the highest `seq` plus one).
    acked: AtomicU64,
    cancel: AtomicBool,
    wake: tokio::sync::Notify,
}

struct Upload {
    tx: SyncSender<Vec<u8>>,
    next_seq: u64,
    queued: u64,
    size: u64,
}

enum Slot {
    Download { file: File, size: u64 },
    Streaming(Arc<Flow>),
    Receiving(Upload),
    Staged(Staged),
}

struct Transfer {
    workspace_id: i64,
    touched: Instant,
    slot: Slot,
}

static TRANSFERS: LazyLock<Mutex<HashMap<String, Transfer>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn transfers() -> MutexGuard<'static, HashMap<String, Transfer>> {
    TRANSFERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ends a transfer, whatever it is doing: a stream stops at its next chunk, a staging file is deleted.
fn end(t: Transfer) {
    if let Slot::Streaming(flow) = &t.slot {
        flow.cancel.store(true, Ordering::SeqCst);
        flow.wake.notify_one();
    }
}

/// Drops transfers that waited too long. Streams and uploads in progress time out on their own.
pub fn purge() {
    super::win::scan::purge();
    let now = Instant::now();
    let mut map = transfers();
    let old: Vec<String> = map
        .iter()
        .filter(|(_, t)| match t.slot {
            Slot::Download { .. } => now.duration_since(t.touched) > IDLE_FOR,
            Slot::Staged(_) => now.duration_since(t.touched) > STAGED_FOR,
            _ => false,
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in old {
        if let Some(t) = map.remove(&id) {
            end(t);
        }
    }
}

/// Ends every transfer of a workspace (it closed, expired, or was replaced), cancels its running jobs, and forgets its
/// disk space scan.
pub fn end_workspace(workspace_id: i64) {
    super::jobs::end_workspace(workspace_id);
    super::win::scan::end_workspace(workspace_id);
    let ended: Vec<Transfer> = {
        let mut map = transfers();
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, t)| t.workspace_id == workspace_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| map.remove(id)).collect()
    };
    ended.into_iter().for_each(end);
}

fn insert(id: &str, workspace_id: i64, slot: Slot) -> Result<(), Problem> {
    purge();
    let mut map = transfers();
    if map.contains_key(id) {
        return Err(Problem::Failed("this transfer id is already in use".into()));
    }
    if map.len() >= MAX_TRANSFERS {
        return Err(Problem::Failed("too many transfers are in progress on this device".into()));
    }
    map.insert(
        id.to_string(),
        Transfer {
            workspace_id,
            touched: Instant::now(),
            slot,
        },
    );
    Ok(())
}

/// Keeps a file `files.download` opened until the server starts the download.
pub fn register_download(workspace_id: i64, _generation: u64, id: &str, file: File, size: u64) -> Result<(), Problem> {
    insert(id, workspace_id, Slot::Download { file, size })
}

/// Takes a staged upload for `files.upload`. It is used once: a failed or stale move deletes it.
pub fn take_staged(workspace_id: i64, id: &str) -> Result<Staged, Problem> {
    let mut map = transfers();
    match map.get(id) {
        Some(t) if t.workspace_id == workspace_id && matches!(t.slot, Slot::Staged(_)) => {}
        _ => {
            return Err(Problem::Failed(
                "the upload is not staged on the device (it expired, or the agent restarted); upload it again".into(),
            ))
        }
    }
    match map.remove(id).map(|t| t.slot) {
        Some(Slot::Staged(s)) => Ok(s),
        _ => Err(Problem::Failed("the upload is not staged on the device".into())),
    }
}

fn out(workspace_id: i64, id: &str) -> GhostFileOut {
    GhostFileOut {
        workspace_id,
        transfer_id: id.to_string(),
        ..GhostFileOut::default()
    }
}

fn failed_frame(workspace_id: i64, id: &str, error: impl Into<String>) -> AgentMessage {
    AgentMessage::GhostFileOut(GhostFileOut {
        state: Some(GhostFileState::Failed),
        error: Some(error.into()),
        ..out(workspace_id, id)
    })
}

fn fail(core: &Core, workspace_id: i64, id: &str, error: impl Into<String>) {
    let error = error.into();
    log::info!(target: "ghost", "workspace {workspace_id}: transfer {id} failed: {error}");
    core.send_volatile(failed_frame(workspace_id, id, error));
}

/// Ends a transfer and says why.
fn abort(core: &Core, workspace_id: i64, id: &str, error: impl Into<String>) {
    let t = {
        let mut map = transfers();
        match map.get(id) {
            Some(t) if t.workspace_id == workspace_id => map.remove(id),
            _ => None,
        }
    };
    if let Some(t) = t {
        end(t);
    }
    fail(core, workspace_id, id, error);
}

/// `ghost_file`: a transfer's data and control.
pub fn handle_file(core: &Arc<Core>, f: GhostFile) {
    if !crate::ghost::valid_id(&f.transfer_id) {
        return;
    }
    match f.action {
        GhostFileAction::Upload => start_upload(core, f),
        GhostFileAction::Data => upload_data(core, f),
        GhostFileAction::Start => start_download(core, f),
        GhostFileAction::Ack => {
            let map = transfers();
            if let Some(Transfer {
                workspace_id,
                slot: Slot::Streaming(flow),
                ..
            }) = map.get(&f.transfer_id)
            {
                if *workspace_id == f.workspace_id {
                    flow.acked.fetch_max(f.seq.saturating_add(1), Ordering::SeqCst);
                    flow.wake.notify_one();
                }
            }
        }
        GhostFileAction::Cancel => {
            let t = {
                let mut map = transfers();
                match map.get(&f.transfer_id) {
                    Some(t) if t.workspace_id == f.workspace_id => map.remove(&f.transfer_id),
                    _ => None,
                }
            };
            if let Some(t) = t {
                log::info!(target: "ghost", "workspace {}: transfer {} canceled", f.workspace_id, f.transfer_id);
                end(t);
            }
        }
        GhostFileAction::Unknown => {}
    }
}

// --------------------------------------------------------------------------- downloads

fn start_download(core: &Arc<Core>, f: GhostFile) {
    let (ws, id) = (f.workspace_id, f.transfer_id.clone());
    if let Err(e) = core.ghost.allows(ws, f.generation, "files", false) {
        return abort(core, ws, &id, e);
    }
    let flow = Arc::new(Flow {
        acked: AtomicU64::new(0),
        cancel: AtomicBool::new(false),
        wake: tokio::sync::Notify::new(),
    });
    let taken = {
        let mut map = transfers();
        match map.get_mut(&id) {
            Some(t) if t.workspace_id == ws && matches!(t.slot, Slot::Download { .. }) => {
                t.touched = Instant::now();
                match std::mem::replace(&mut t.slot, Slot::Streaming(flow.clone())) {
                    Slot::Download { file, size } => Some((file, size)),
                    _ => None,
                }
            }
            _ => None,
        }
    };
    let Some((file, size)) = taken else {
        return fail(core, ws, &id, "this download is not open on the device (it waited too long); start it again");
    };
    log::info!(target: "ghost", "workspace {ws}: download {id} started ({size} bytes)");
    let core = core.clone();
    tokio::spawn(async move {
        let sent = stream(&core, ws, f.generation, Arc::new(file), size, &id, &flow).await;
        let stopped = transfers().remove(&id).is_none();
        match sent {
            Ok(sha256) => {
                log::info!(target: "ghost", "workspace {ws}: download {id} sent ({size} bytes, SHA-256 {sha256})");
                core.send_volatile_wait(AgentMessage::GhostFileOut(GhostFileOut {
                    state: Some(GhostFileState::Done),
                    size: Some(size),
                    sha256: Some(sha256),
                    ..out(ws, &id)
                }))
                .await;
            }
            Err(_) if stopped => {}
            Err(e) => fail(&core, ws, &id, e),
        }
    });
}

/// Sends a file in chunks, no more than [`WINDOW`] ahead of the acknowledgments; returns the SHA-256 of what was sent.
async fn stream(
    core: &Core,
    ws: i64,
    generation: u64,
    file: Arc<File>,
    size: u64,
    id: &str,
    flow: &Flow,
) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let (mut sent, mut seq) = (0u64, 0u64);
    let b64 = base64::engine::general_purpose::STANDARD;
    while sent < size {
        loop {
            if flow.cancel.load(Ordering::SeqCst) {
                return Err("canceled".into());
            }
            if seq < flow.acked.load(Ordering::SeqCst) + WINDOW {
                break;
            }
            if tokio::time::timeout(IDLE_FOR, flow.wake.notified()).await.is_err() {
                return Err("the server stopped taking the file".into());
            }
        }
        core.ghost.allows(ws, generation, "files", false)?;
        let n = (size - sent).min(CHUNK_BYTES as u64) as usize;
        let (reader, offset) = (file.clone(), sent);
        let chunk = tokio::task::spawn_blocking(move || {
            let mut chunk = vec![0u8; n];
            reader.read_exact_at(offset, &mut chunk).map(|()| chunk)
        })
        .await
        .ok()
        .flatten()
        .ok_or("the file could not be read to the end (it may have been shortened meanwhile)")?;
        hasher.update(&chunk);
        let frame = AgentMessage::GhostFileOut(GhostFileOut {
            seq,
            data: b64.encode(&chunk),
            ..out(ws, id)
        });
        if !core.send_volatile_wait(frame).await {
            return Err("the connection could not take the file".into());
        }
        sent += n as u64;
        seq += 1;
    }
    Ok(super::win::hex(&hasher.finalize()))
}

// --------------------------------------------------------------------------- uploads

fn free_space(dir: &std::path::Path) -> Option<u64> {
    let w = crate::ghost::winutil::wide(dir);
    let mut free = 0u64;
    // SAFETY: NUL-terminated path; the output is a local.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

/// Creates a staging file that only the agent holds and that is deleted when the agent lets go of it.
fn staging_file(dir: &std::path::Path, id: &str) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    std::fs::create_dir_all(dir)?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(dir.join(format!("{id}.part")))
}

/// Uploads larger than [`MAX_TRANSFER_BYTES`] are refused before anything is staged.
pub fn upload_limit(size: u64) -> Result<(), String> {
    if size > MAX_TRANSFER_BYTES {
        return Err(format!("uploads are limited to {} MiB", MAX_TRANSFER_BYTES / (1024 * 1024)));
    }
    Ok(())
}

fn start_upload(core: &Arc<Core>, f: GhostFile) {
    let (ws, id) = (f.workspace_id, f.transfer_id.clone());
    if let Err(e) = core.ghost.allows(ws, f.generation, "files", true) {
        return fail(core, ws, &id, e);
    }
    let Some(size) = f.size else {
        return fail(core, ws, &id, "an upload needs its size");
    };
    if let Err(e) = upload_limit(size) {
        return fail(core, ws, &id, e);
    }
    let Some(dir) = super::staging_dir() else {
        return fail(core, ws, &id, "the agent has no staging folder");
    };
    let _ = std::fs::create_dir_all(&dir);
    if free_space(&dir).is_some_and(|free| free < size.saturating_add(KEEP_FREE)) {
        return fail(core, ws, &id, "there is not enough free space on the agent's drive to stage this upload");
    }
    let file = match staging_file(&dir, &id) {
        Ok(f) => f,
        Err(e) => return fail(core, ws, &id, format!("the staging file could not be created: {e}")),
    };
    if size == 0 {
        let sha256 = super::win::hex(&Sha256::digest([]));
        if let Err(p) = insert(
            &id,
            ws,
            Slot::Staged(Staged {
                file,
                size: 0,
                sha256: sha256.clone(),
            }),
        ) {
            return fail(core, ws, &id, p.text());
        }
        core.send_volatile(AgentMessage::GhostFileOut(GhostFileOut {
            state: Some(GhostFileState::Staged),
            size: Some(0),
            sha256: Some(sha256),
            ..out(ws, &id)
        }));
        return;
    }
    let (tx, rx) = sync_channel((WINDOW + 2) as usize);
    if let Err(p) = insert(
        &id,
        ws,
        Slot::Receiving(Upload {
            tx,
            next_seq: 0,
            queued: 0,
            size,
        }),
    ) {
        return fail(core, ws, &id, p.text());
    }
    let runtime = tokio::runtime::Handle::current();
    let writer_core = core.clone();
    let writer_id = id.clone();
    let spawned = std::thread::Builder::new()
        .name("ghost-upload".into())
        .spawn(move || write_upload(writer_core, runtime, ws, writer_id, file, size, rx));
    if spawned.is_err() {
        return abort(core, ws, &id, "the upload could not start");
    }
    log::info!(target: "ghost", "workspace {ws}: upload {id} started ({size} bytes)");
    core.send_volatile(AgentMessage::GhostFileOut(GhostFileOut {
        state: Some(GhostFileState::Ready),
        ..out(ws, &id)
    }));
}

fn upload_data(core: &Arc<Core>, f: GhostFile) {
    let (ws, id) = (f.workspace_id, f.transfer_id.as_str());
    if let Err(e) = core.ghost.allows(ws, f.generation, "files", true) {
        return abort(core, ws, id, e);
    }
    if f.data.len() > MAX_CHUNK_BASE64 {
        return abort(core, ws, id, "a chunk was larger than the protocol allows");
    }
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&f.data) else {
        return abort(core, ws, id, "a chunk was not valid base64");
    };
    let problem = {
        let mut map = transfers();
        match map.get_mut(id) {
            Some(Transfer {
                workspace_id,
                touched,
                slot: Slot::Receiving(u),
            }) if *workspace_id == ws => {
                if f.seq != u.next_seq {
                    Some(format!("chunk {} arrived where {} was expected", f.seq, u.next_seq))
                } else if u.queued + bytes.len() as u64 > u.size {
                    Some("more data arrived than the upload's size".to_string())
                } else {
                    let len = bytes.len() as u64;
                    match u.tx.try_send(bytes) {
                        Ok(()) => {
                            u.next_seq += 1;
                            u.queued += len;
                            *touched = Instant::now();
                            None
                        }
                        Err(TrySendError::Full(_)) => Some("more chunks arrived than the window allows".to_string()),
                        Err(TrySendError::Disconnected(_)) => Some("the upload already stopped".to_string()),
                    }
                }
            }
            _ => Some("this upload is not open on the device".to_string()),
        }
    };
    if let Some(e) = problem {
        abort(core, ws, id, e);
    }
}

/// Writes an upload's chunks to its staging file, acknowledges each, and stages the file when every byte is there.
fn write_upload(
    core: Arc<Core>,
    runtime: tokio::runtime::Handle,
    ws: i64,
    id: String,
    mut file: File,
    size: u64,
    rx: Receiver<Vec<u8>>,
) {
    use std::io::Write;
    let mut hasher = Sha256::new();
    let (mut written, mut seq) = (0u64, 0u64);
    while written < size {
        let chunk = match rx.recv_timeout(IDLE_FOR) {
            Ok(c) => c,
            Err(RecvTimeoutError::Timeout) => return abort(&core, ws, &id, "no data arrived for a minute"),
            // Ended by cancel, a closed workspace, or an error already reported.
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if let Err(e) = file.write_all(&chunk) {
            return abort(&core, ws, &id, format!("the staging file could not be written: {e}"));
        }
        hasher.update(&chunk);
        written += chunk.len() as u64;
        runtime.block_on(core.send_volatile_wait(AgentMessage::GhostFileOut(GhostFileOut {
            ack: Some(seq),
            ..out(ws, &id)
        })));
        seq += 1;
    }
    if let Err(e) = file.sync_all() {
        return abort(&core, ws, &id, format!("the staging file could not be written: {e}"));
    }
    let sha256 = super::win::hex(&hasher.finalize());
    let staged = {
        let mut map = transfers();
        match map.get_mut(&id) {
            Some(t) if t.workspace_id == ws && matches!(t.slot, Slot::Receiving(_)) => {
                t.slot = Slot::Staged(Staged {
                    file,
                    size,
                    sha256: sha256.clone(),
                });
                t.touched = Instant::now();
                true
            }
            _ => false,
        }
    };
    if staged {
        log::info!(target: "ghost", "workspace {ws}: upload {id} staged ({size} bytes, SHA-256 {sha256})");
        runtime.block_on(core.send_volatile_wait(AgentMessage::GhostFileOut(GhostFileOut {
            state: Some(GhostFileState::Staged),
            size: Some(size),
            sha256: Some(sha256),
            ..out(ws, &id)
        })));
    }
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;

    /// Stages `content` for `workspace_id` as `id`, the way a finished upload is.
    pub fn stage(dir: &std::path::Path, workspace_id: i64, id: &str, content: &[u8]) -> String {
        use std::io::Write;
        let mut file = staging_file(dir, id).expect("staging file");
        file.write_all(content).unwrap();
        let sha256 = super::super::win::hex(&Sha256::digest(content));
        insert(
            id,
            workspace_id,
            Slot::Staged(Staged {
                file,
                size: content.len() as u64,
                sha256: sha256.clone(),
            }),
        )
        .ok()
        .expect("insert");
        sha256
    }

    pub fn exists(id: &str) -> bool {
        transfers().contains_key(id)
    }
}
