//! Self-update on the `update` message: download, verify the SHA-256, swap
//! the binary by renaming, and let a helper restart the service.
//!
//! The server decides when a device should update (policy, rollout, window);
//! the agent decides whether it is safe to do so right now and reports how it
//! went with `agent_update` events:
//!
//! - an older version is refused unless the server explicitly asks for a
//!   downgrade;
//! - a failed download is retried with growing pauses;
//! - the tray helper of the same version is downloaded before anything is
//!   replaced, so the two never drift apart because of a failed download;
//! - nothing is replaced while a job (a script, a patch install) is running;
//! - what was started is remembered across the restart, so the next start can
//!   tell success from a rollback or an interruption and say so.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use kajigger_common::paths::Paths;
use kajigger_common::protocol::{Event, EventKind, Severity, UpdateMessage, SIGNED_HEADER};
use kajigger_common::validate::is_sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::config::PendingUpdate;
use crate::core::{Core, ExitAction, RunMode};
use crate::safety::SystemChange;

const MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1800);
/// Pauses before the second, third, and fourth download attempt.
const DOWNLOAD_RETRY_PAUSES: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(300),
];
/// How long an update waits for running jobs before it gives up for now.
const IDLE_WAIT_LIMIT: Duration = Duration::from_secs(3600);
const IDLE_POLL: Duration = Duration::from_secs(5);

/// One dot-separated part of a prerelease tag. Numeric parts compare as numbers and come before parts with
/// letters, which compare as text (semantic versioning, and the order the server's `cmpVersion` uses): `rc.10`
/// follows `rc.9`, while `rc10` sorts before `rc9`. Agent and server must agree here, or the agent would refuse as
/// a downgrade a version the server rolls out as an upgrade.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PrereleasePart {
    Number(u64),
    Text(String),
}

fn prerelease_part(part: &str) -> Option<PrereleasePart> {
    if !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()) {
        return part.parse().ok().map(PrereleasePart::Number);
    }
    Some(PrereleasePart::Text(part.to_string()))
}

/// The parts of a version that decide its order: numbers, then whether it is a
/// release (a prerelease such as `1.0.0-rc1` comes before `1.0.0`), then the
/// prerelease tag, part by part.
fn version_key(version: &str) -> Option<([u64; 3], bool, Vec<PrereleasePart>)> {
    let without_build = version.split('+').next().unwrap_or(version);
    let (core, pre) = match without_build.split_once('-') {
        Some((core, pre)) => (core, pre),
        None => (without_build, ""),
    };
    let mut numbers = [0u64; 3];
    let mut parts = core.split('.');
    for slot in &mut numbers {
        *slot = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let pre_parts = if pre.is_empty() {
        Vec::new()
    } else {
        pre.split('.').map(prerelease_part).collect::<Option<Vec<_>>>()?
    };
    Some((numbers, pre.is_empty(), pre_parts))
}

/// Checks the version a downloaded build carries in its own file properties against the version the
/// `update` message names. The hash and the signature say who made a build, not which build it is: an
/// older build of the same publisher verifies just as well, so a message that names a high version
/// with an old build's hash would get past the downgrade check without this. `file` is the build's
/// fixed file version (major, minor, patch, build), `None` when it has none.
pub fn check_build_version(file: Option<[u16; 4]>, named: &str, allow_downgrade: bool) -> Result<(), String> {
    let Some([major, minor, patch, _]) = file else {
        // Every build since 0.1.6 carries its version; one that does not can only be an older build.
        return if allow_downgrade {
            Ok(())
        } else {
            Err("the build does not say which version it is".to_string())
        };
    };
    let Some((numbers, _, _)) = version_key(named) else {
        return Err(format!("the version {named} cannot be compared with the build"));
    };
    let carried = [u64::from(major), u64::from(minor), u64::from(patch)];
    if carried == numbers {
        Ok(())
    } else {
        Err(format!(
            "the build is version {major}.{minor}.{patch}, not the {named} the update named"
        ))
    }
}

/// The fixed file version of a program (from its version resource), read as data: nothing in the file runs.
#[cfg(windows)]
pub(crate) fn file_version(path: &Path) -> Option<[u16; 4]> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
    };
    let path_w = crate::platform::win::wide(path);
    let root = crate::platform::win::wide("\\");
    // SAFETY: the buffer is sized by the first call; `fixed` points into it and is read while it lives,
    // and its length is checked before the struct is read.
    unsafe {
        let size = GetFileVersionInfoSizeW(path_w.as_ptr(), std::ptr::null_mut());
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        if GetFileVersionInfoW(path_w.as_ptr(), 0, size, buffer.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let mut fixed: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if VerQueryValueW(buffer.as_ptr().cast(), root.as_ptr(), &mut fixed, &mut len) == 0
            || fixed.is_null()
            || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let info = std::ptr::read_unaligned(fixed as *const VS_FIXEDFILEINFO);
        // VS_FFI_SIGNATURE: the block really is a fixed file version.
        if info.dwSignature != 0xFEEF04BD {
            return None;
        }
        Some([
            (info.dwFileVersionMS >> 16) as u16,
            (info.dwFileVersionMS & 0xFFFF) as u16,
            (info.dwFileVersionLS >> 16) as u16,
            (info.dwFileVersionLS & 0xFFFF) as u16,
        ])
    }
}

#[cfg(not(windows))]
pub(crate) fn file_version(_path: &Path) -> Option<[u16; 4]> {
    None
}

/// `check_build_version` for a downloaded file; a build that is refused is deleted.
async fn verify_build_version(file: &Path, named: &str, allow_downgrade: bool, what: &str) -> Result<()> {
    let path = file.to_path_buf();
    let carried = tokio::task::spawn_blocking(move || file_version(&path))
        .await
        .unwrap_or(None);
    if let Err(reason) = check_build_version(carried, named, allow_downgrade) {
        let _ = tokio::fs::remove_file(file).await;
        bail!("the downloaded {what} was refused: {reason}");
    }
    Ok(())
}

/// True when `candidate` is an older version than `current`. Versions that
/// cannot be compared are treated as older: the safe answer for an update.
pub fn is_older(candidate: &str, current: &str) -> bool {
    match (version_key(candidate), version_key(current)) {
        (Some(a), Some(b)) => a < b,
        _ => candidate != current,
    }
}

/// For the restart helper: the installed agent binary and the previous one
/// kept beside it, whichever of the two the helper itself runs from.
pub fn helper_paths(me: &Path) -> (PathBuf, PathBuf) {
    match me.to_string_lossy().strip_suffix(".old") {
        Some(agent) => (PathBuf::from(agent), me.to_path_buf()),
        None => (me.to_path_buf(), with_suffix(me, ".old")),
    }
}

/// Removes what a finished update leaves beside the binaries: the previous
/// versions (`.old`, and `.old.<id>` files parked while still in use),
/// downloads that were never put in place (`.new`), and builds that were
/// rolled back (`.bad`). A file that is still in use stays until next time.
///
/// Downloads are left alone while an update is being handled: they may be
/// verified files waiting for running jobs to finish.
pub fn remove_leftovers() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let updating = UPDATING.load(Ordering::SeqCst);
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let ours = name.starts_with("itkj-") || name.starts_with("kajigger-");
        let download = name.ends_with(".exe.new");
        if ours && (name.contains(".exe.old") || name.ends_with(".exe.bad") || (download && !updating)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The first version whose restart helper waits for `confirm_running`. An
/// older build never confirms, so for a move to one of those staying up is
/// the only test.
pub const CONFIRMS_SINCE: &str = "0.1.10";

/// Set once this process has been welcomed by the server.
static CONFIRMED: AtomicBool = AtomicBool::new(false);

/// How long an agent leaves its own binary alone after the server first
/// welcomed it. When the process was started by an update, the restart helper
/// of that update is still watching for a while: it takes a service that stops
/// for a new version that did not stay up, and puts the previous files back.
/// A second update inside that time would end with the wrong files in place.
const SETTLE_AFTER_WELCOME: Duration = Duration::from_secs(90);

/// When the server first welcomed this process.
static WELCOMED_AT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// How much of `SETTLE_AFTER_WELCOME` is left; nothing once it is over.
fn settle_left(welcomed: Option<std::time::Instant>, now: std::time::Instant) -> Option<Duration> {
    let Some(welcomed) = welcomed else {
        return Some(SETTLE_AFTER_WELCOME);
    };
    SETTLE_AFTER_WELCOME
        .checked_sub(now.saturating_duration_since(welcomed))
        .filter(|left| !left.is_zero())
}

/// Whether the server has welcomed this process.
pub fn is_confirmed() -> bool {
    CONFIRMED.load(Ordering::SeqCst)
}

/// Called when the server welcomes this agent: the version that is running
/// can reach the server and is accepted by it. The restart helper of an
/// update waits for this before it gives up the previous version.
pub fn confirm_running(paths: &Paths) {
    if CONFIRMED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = WELCOMED_AT.set(std::time::Instant::now());
    // Whatever update came before this start is settled now: either this is
    // the new version and it works, or it is the previous one and it is back.
    if paths.update_recovery_file().exists() {
        let paths = paths.clone();
        std::thread::spawn(move || crate::recovery::disarm(&paths));
    }
    if let Err(e) = std::fs::write(paths.update_confirmed_file(), kajigger_common::AGENT_VERSION) {
        log::warn!(target: "update", "could not note that this version reached the server: {e}");
    }
}

/// For the restart helper: whether `version` has confirmed that it reached
/// the server since the helper removed the note.
pub fn has_confirmed(paths: &Paths, version: &str) -> bool {
    std::fs::read_to_string(paths.update_confirmed_file()).is_ok_and(|text| text.trim() == version)
}

/// Left in the data directory by the restart helper when the new version did
/// not stay up.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateResult {
    pub version: String,
    /// `rolled_back` (the previous version was restored) or `failed`.
    pub outcome: String,
    pub reason: String,
}

impl UpdateResult {
    pub fn save(&self, paths: &Paths) {
        if let Ok(text) = serde_json::to_string(self) {
            let _ = std::fs::write(paths.update_result_file(), text);
        }
    }

    fn take(paths: &Paths) -> Option<UpdateResult> {
        let file = paths.update_result_file();
        let text = std::fs::read_to_string(&file).ok()?;
        let _ = std::fs::remove_file(&file);
        serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
    }
}

/// What to report at startup about an update that was in progress when the
/// agent last stopped: `(version, state, reason)`, or nothing when it went
/// well (the `agent_updated` event covers that) or nothing was in progress.
pub fn pending_outcome(
    current: &str,
    pending: Option<&PendingUpdate>,
    result: Option<&UpdateResult>,
) -> Option<(String, &'static str, String)> {
    if pending.is_some_and(|p| p.version == current) {
        return None;
    }
    if let Some(r) = result {
        if r.version != current && !r.version.is_empty() {
            let state = if r.outcome == "rolled_back" {
                "rolled_back"
            } else {
                "failed"
            };
            return Some((r.version.clone(), state, r.reason.clone()));
        }
    }
    let p = pending?;
    Some((
        p.version.clone(),
        "failed",
        format!(
            "the update was interrupted before version {} started (the device restarted or the service was stopped); still on {current}",
            p.version
        ),
    ))
}

fn report(core: &Core, version: &str, state: &str, reason: &str) {
    let (severity, text) = match state {
        "started" => (Severity::Info, format!("Updating the agent to {version}")),
        "deferred" => (
            Severity::Info,
            format!("Agent update to {version} is waiting: {reason}"),
        ),
        "rolled_back" => (
            Severity::Error,
            format!("Agent update to {version} was rolled back: {reason}"),
        ),
        _ => (Severity::Error, format!("Agent update to {version} failed: {reason}")),
    };
    core.emit_event(Event::other(
        EventKind::AgentUpdate,
        severity,
        text,
        json!({ "version": version, "state": state, "reason": reason, "from": kajigger_common::AGENT_VERSION }),
    ));
}

/// Called once at startup: reports an update that did not end with the new
/// version running, and forgets it.
pub fn settle_pending(core: &Core) {
    let pending = core.with_state(|s| s.pending_update.take());
    let result = UpdateResult::take(&core.paths);
    if let Some((version, state, reason)) =
        pending_outcome(kajigger_common::AGENT_VERSION, pending.as_ref(), result.as_ref())
    {
        report(core, &version, state, &reason);
    }
}

/// Checks a downloaded build against the publishers the server named
/// (protocol section 10) when it is marked as signed. A build that is
/// refused is deleted and reported to the server; nothing is installed.
async fn verify_or_discard(core: &Core, file: &Path, signed: bool, component: &str, version: &str) -> Result<()> {
    let Err(reason) = core.signing.check(file, signed).await else {
        return Ok(());
    };
    if let Err(e) = tokio::fs::remove_file(file).await {
        log::warn!(target: "update", "the refused download {} could not be deleted: {e}", file.display());
    }
    let what = if component == "tray" { "tray helper" } else { "agent" };
    let message = format!("The {what} update to {version} was refused: {reason}");
    log::error!(target: "update", "{message}");
    core.emit_event(Event::other(
        EventKind::AgentUpdateFailed,
        Severity::Error,
        message,
        serde_json::json!({ "component": component, "version": version, "reason": reason }),
    ));
    Err(anyhow!("the downloaded {what} was refused: {reason}"))
}

/// `path` with `suffix` appended to its file name (`agent.exe` + `.old`).
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A version string the agent is willing to act on.
pub fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 32
        && version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+'))
}

/// Replaces `current` with `new`, keeping the previous file as `<current>.old`.
/// A running executable can be renamed on Windows, which is what makes this
/// work. If the second step fails, the first is undone.
pub fn swap_binary(_permit: &SystemChange, current: &Path, new: &Path) -> std::io::Result<()> {
    let old = with_suffix(current, ".old");
    if std::fs::remove_file(&old).is_err() && old.exists() {
        // The previous version is still running from that file (seen with a
        // tray helper that outlived an earlier update). It cannot be deleted,
        // but it can be moved out of the way.
        let parked = with_suffix(&old, &format!(".{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::rename(&old, &parked)?;
        let _ = crate::platform::delete_on_reboot(&parked);
    }
    std::fs::rename(current, &old)?;
    if let Err(e) = std::fs::rename(new, current) {
        // D3-02: a restore that fails too leaves no binary at `current`; the error says so, and the caller keeps the
        // recovery task armed (its `PutBack` plan renames `.old` back at the next system start).
        if let Err(restore) = std::fs::rename(&old, current) {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{e}; putting the previous file back failed too ({restore}), so {} is missing and {} holds it",
                    current.display(),
                    old.display()
                ),
            ));
        }
        return Err(e);
    }
    Ok(())
}

/// Downloads `url` into `dest` and checks its SHA-256. On any failure the
/// partial file is removed.
pub(crate) async fn download_verified(
    http: &reqwest::Client,
    url: reqwest::Url,
    dest: &Path,
    sha256: &str,
) -> Result<()> {
    let result = async {
        let mut response = http
            .get(url)
            .timeout(DOWNLOAD_TIMEOUT)
            .send()
            .await
            .context("the download could not be started")?;
        if !response.status().is_success() {
            bail!("the download returned {}", response.status());
        }
        let mut file = tokio::fs::File::create(dest)
            .await
            .with_context(|| format!("could not create {}", dest.display()))?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        while let Some(chunk) = response.chunk().await.context("the download was interrupted")? {
            total += chunk.len() as u64;
            if total > MAX_DOWNLOAD_BYTES {
                bail!("the download is larger than expected");
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.context("could not write the download")?;
        }
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        if total == 0 {
            bail!("the download is empty");
        }
        let actual = hex(&hasher.finalize());
        if !actual.eq_ignore_ascii_case(sha256) {
            bail!("the SHA-256 of the download does not match (got {actual})");
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(dest).await;
    }
    result
}

/// `download_verified`, tried again after a pause when it fails (a dropped
/// connection, a proxy that returned an error page). Gives up early when the
/// agent is stopping.
///
/// A download whose hash is right then has its signature checked (see
/// `verify_or_discard`); a build that is refused is not downloaded again.
async fn download_with_retry(
    core: &Core,
    url: reqwest::Url,
    dest: &Path,
    sha256: &str,
    signed: bool,
    component: &str,
    version: &str,
) -> Result<()> {
    let mut pauses = DOWNLOAD_RETRY_PAUSES.iter();
    loop {
        match download_verified(&core.http, url.clone(), dest, sha256).await {
            Ok(()) => return verify_or_discard(core, dest, signed, component, version).await,
            Err(e) => {
                let Some(pause) = pauses.next() else { return Err(e) };
                if core.stop.is_canceled() {
                    return Err(e);
                }
                log::warn!(target: "update", "download failed ({e:#}); trying again in {} seconds", pause.as_secs());
                tokio::time::sleep(*pause).await;
            }
        }
    }
}

/// Downloads the tray helper of `message.version` next to the installed one
/// (as `<tray>.new`) without replacing anything yet. `Ok(None)` when no tray
/// helper is installed or the server has none for this version.
async fn download_tray(core: &Core, message: &UpdateMessage, dir: &Path) -> Result<Option<PathBuf>> {
    let tray = dir.join(kajigger_common::paths::TRAY_EXE);
    if !tray.is_file() {
        return Ok(None);
    }
    let new = with_suffix(&tray, ".new");
    // A server that states the tray build in the message covers it with the
    // same hash check (and later the same signature) as the agent itself.
    if let (Some(url), Some(sha256)) = (&message.tray_url, &message.tray_sha256) {
        if !is_sha256_hex(sha256) {
            bail!("the update message is not valid");
        }
        let url = core.config().server.resolve_same_origin(url)?;
        download_with_retry(core, url, &new, sha256, message.tray_signed, "tray", &message.version)
            .await
            .context("the tray helper could not be downloaded")?;
        verify_build_version(&new, &message.version, message.allow_downgrade, "tray helper").await?;
        return Ok(Some(new));
    }
    // Older servers: ask the download endpoint, which states the version and
    // hash in headers. Best effort, as before.
    match download_tray_by_header(core, &message.version, &new).await {
        Ok(found) => Ok(found.then_some(new)),
        Err(e) => {
            log::warn!(target: "update", "the tray helper was not updated: {e:#}");
            Ok(None)
        }
    }
}

/// Ends the running tray helpers (they hold the old file) and puts the
/// downloaded one in place. The restarted service starts it in every session.
async fn swap_tray(permit: &SystemChange, dir: &Path, new: &Path) -> Result<()> {
    let tray = dir.join(kajigger_common::paths::TRAY_EXE);
    let install_dir = dir.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || crate::install::stop_tray_processes(&install_dir)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    swap_binary(permit, &tray, new).context("could not replace the tray helper")
}

/// Waits until no job is running and this process has been up long enough
/// (`SETTLE_AFTER_WELCOME`). Says so once when it has to wait.
async fn wait_until_idle(core: &Core, version: &str) -> Result<()> {
    let deadline = tokio::time::Instant::now() + IDLE_WAIT_LIMIT;
    let mut said = false;
    loop {
        let running = core.jobs.count();
        let settling = settle_left(WELCOMED_AT.get().copied(), std::time::Instant::now());
        if running == 0 && settling.is_none() {
            return Ok(());
        }
        if core.stop.is_canceled() {
            bail!("the agent is stopping");
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("{running} job(s) were still running after an hour; the update will be tried again later");
        }
        if !said {
            said = true;
            let why = if running > 0 {
                format!("{running} job(s) are running; the update starts when they finish")
            } else {
                "this agent started a moment ago; the update starts once that start has settled".to_string()
            };
            report(core, version, "deferred", &why);
        }
        tokio::time::sleep(settling.map_or(IDLE_POLL, |left| left.min(IDLE_POLL))).await;
    }
}

/// Asks the download endpoint for the tray build of exactly `version`. Returns
/// where to get it, its SHA-256, and whether it is signed (from the response
/// headers), or nothing when the server has no such build.
async fn tray_build_on_server(core: &Core, version: &str) -> Result<Option<(reqwest::Url, String, bool)>> {
    let server = core.config().server;
    // Servers that know the `version` parameter answer with that build or 404;
    // older ones ignore it and answer with their newest, which the version
    // header then shows.
    let url = server.resolve_same_origin(&format!(
        "{}?os={}&arch={}&version={}",
        server.agent_endpoint("/download/tray"),
        crate::platform::os_family(),
        crate::platform::arch(),
        version
    ))?;
    let head = core.http.get(url.clone()).timeout(DOWNLOAD_TIMEOUT).send().await?;
    if head.status().as_u16() == 404 {
        return Ok(None);
    }
    let header = |name: &str| {
        head.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (their_version, sha256) = (header("X-Kajigger-Version"), header("X-Kajigger-SHA256"));
    let signed = header(SIGNED_HEADER).trim() == "1";
    drop(head);
    if their_version != version || !is_sha256_hex(&sha256) {
        return Ok(None);
    }
    Ok(Some((url, sha256, signed)))
}

/// The header-based tray download used with servers that do not state the tray
/// build in the `update` message. Returns whether a file was downloaded.
async fn download_tray_by_header(core: &Core, version: &str, new: &Path) -> Result<bool> {
    let Some((url, sha256, signed)) = tray_build_on_server(core, version).await? else {
        bail!("the server has no tray build for version {version}");
    };
    download_verified(&core.http, url, new, &sha256).await?;
    verify_or_discard(core, new, signed, "tray", version).await?;
    verify_build_version(new, version, false, "tray helper").await?;
    Ok(true)
}

/// Brings the installed tray helper to this agent's own version when it is
/// not: after an update from an agent too old to do it properly, or after a
/// tray swap that failed. Runs once per start, when the server is reachable.
pub async fn ensure_tray_matches(core: Arc<Core>) {
    let version = kajigger_common::AGENT_VERSION;
    if core.mode != RunMode::Service || !is_valid_version(version) {
        return;
    }
    // Wait for an approved connection; give up quietly after a day.
    for _ in 0..1440 {
        tokio::time::sleep(Duration::from_secs(60)).await;
        if core.stop.is_canceled() {
            return;
        }
        if core.is_connected() && core.is_approved() && !UPDATING.load(Ordering::SeqCst) {
            break;
        }
    }
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    else {
        return;
    };
    let tray = dir.join(kajigger_common::paths::TRAY_EXE);
    let known = core.with_state(|s| s.tray_version.clone());
    if known == version || !tray.is_file() {
        return;
    }
    // An `update` message handled at the same time downloads to the same `<tray>.new`: the file
    // checked here could be replaced by a half-written one before it is swapped in. Whichever of
    // the two starts first has the files to itself; an update that arrives meanwhile is ignored and
    // offered again by the server an hour later, or when the agent connects again.
    let Some(_claim) = Updating::claim() else {
        log::info!(target: "update", "the tray helper check is skipped: an update is in progress");
        return;
    };
    let outcome: Result<&str> = async {
        let Some((url, sha256, signed)) = tray_build_on_server(&core, version).await? else {
            return Ok("the server has no tray build for this version");
        };
        let local = tokio::fs::read(&tray)
            .await
            .context("could not read the installed tray helper")?;
        if hex(&Sha256::digest(&local)).eq_ignore_ascii_case(&sha256) {
            core.with_state(|s| s.tray_version = version.to_string());
            return Ok("it is already the right build");
        }
        let permit = core
            .safe
            .authorize("tray helper update")
            .map_err(|e| anyhow!(e.to_string()))?;
        let new = with_suffix(&tray, ".new");
        download_verified(&core.http, url, &new, &sha256).await?;
        verify_or_discard(&core, &new, signed, "tray", version).await?;
        verify_build_version(&new, version, false, "tray helper").await?;
        swap_tray(&permit, &dir, &new).await?;
        core.with_state(|s| s.tray_version = version.to_string());
        // The service starts the new helper in each session when it next looks.
        core.session_changed.notify_one();
        Ok("replaced with the build of this version")
    }
    .await;
    match outcome {
        Ok(what) => log::info!(target: "update", "tray helper check for version {version}: {what}"),
        Err(e) => log::warn!(target: "update", "the tray helper could not be brought to version {version}: {e:#}"),
    }
}

async fn update(core: &Arc<Core>, message: &UpdateMessage) -> Result<bool> {
    if !is_valid_version(&message.version) || !is_sha256_hex(&message.sha256) {
        bail!("the update message is not valid");
    }
    if message.version == kajigger_common::AGENT_VERSION {
        log::info!(target: "update", "already running version {}", message.version);
        return Ok(false);
    }
    // An old `update` message replayed by someone in the path must not be able
    // to put a version with known flaws back. The server says so explicitly
    // when it means to go back (a pinned policy, a technician's request).
    if is_older(&message.version, kajigger_common::AGENT_VERSION) && !message.allow_downgrade {
        bail!(
            "version {} is older than the running {} and the server did not ask for a downgrade",
            message.version,
            kajigger_common::AGENT_VERSION
        );
    }
    if core.mode != RunMode::Service {
        log::warn!(target: "update", "update to {} ignored: the agent is not running as an installed service", message.version);
        return Ok(false);
    }
    let permit = core.safe.authorize("self-update").map_err(|e| anyhow!(e.to_string()))?;
    let url = core.config().server.resolve_same_origin(&message.url)?;
    let current = std::env::current_exe().context("could not find the agent's own path")?;
    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("the agent's path has no directory"))?
        .to_path_buf();
    let new = with_suffix(&current, ".new");

    // Everything is downloaded and verified before anything is replaced.
    log::info!(target: "update", "downloading version {}", message.version);
    download_with_retry(
        core,
        url,
        &new,
        &message.sha256,
        message.signed,
        "agent",
        &message.version,
    )
    .await?;
    verify_build_version(&new, &message.version, message.allow_downgrade, "agent").await?;
    let tray_new = download_tray(core, message, &dir).await?;

    // From the swap until the new version has reached the server, a restart of
    // the machine must not strand the device on a build that cannot run. The
    // task for that is registered here, before the wait for running jobs, and
    // removed again if the update does not go ahead (`handle`).
    if !crate::legacy::in_legacy_install() {
        let (paths, version, sha256, exe) = (
            core.paths.clone(),
            message.version.clone(),
            message.sha256.clone(),
            current.clone(),
        );
        let armed = tokio::task::spawn_blocking(move || crate::recovery::arm(&paths, &version, &sha256, &exe)).await;
        match armed {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                log::warn!(target: "update", "the update goes on without its recovery task for a restart of the machine: {e:#}")
            }
            Err(e) => log::warn!(target: "update", "the recovery task could not be set up: {e}"),
        }
    }

    // Never in the middle of a script or a patch installation. The check is
    // repeated after the server has been told, because a job can arrive in
    // between; the server holds new jobs back once it knows.
    loop {
        wait_until_idle(core, &message.version).await?;
        // Written down before the server is told: from the moment the server
        // counts this update as started, a restart or a power cut at any
        // point is noticed and reported by the next start (`settle_pending`).
        core.with_state(|s| {
            s.pending_update = Some(PendingUpdate {
                version: message.version.clone(),
                from: kajigger_common::AGENT_VERSION.to_string(),
                started_at: kajigger_common::timefmt::now_rfc3339(),
            })
        });
        report(core, &message.version, "started", "");
        tokio::time::sleep(Duration::from_secs(3)).await;
        if core.jobs.count() == 0 {
            break;
        }
    }
    swap_binary(&permit, &current, &new).context("could not replace the agent binary")?;
    log::info!(target: "update", "version {} is in place; restarting the service", message.version);
    if let Some(tray_new) = tray_new {
        match swap_tray(&permit, &dir, &tray_new).await {
            Ok(()) => core.with_state(|s| s.tray_version = message.version.clone()),
            // The agent is already replaced; the new version brings the tray
            // helper in line after it starts (`ensure_tray_matches`).
            Err(e) => log::warn!(target: "update", "the tray helper was not updated: {e:#}"),
        }
    }
    Ok(true)
}

/// Removes downloads that were not put in place.
fn discard_downloads() {
    let Ok(current) = std::env::current_exe() else { return };
    let _ = std::fs::remove_file(with_suffix(&current, ".new"));
    if let Some(dir) = current.parent() {
        let _ = std::fs::remove_file(with_suffix(&dir.join(kajigger_common::paths::TRAY_EXE), ".new"));
    }
}

/// Set while an `update` message is being handled or the tray helper is being brought in line:
/// both download beside the installed binaries.
static UPDATING: AtomicBool = AtomicBool::new(false);

/// Whether an agent update is under way (a configuration restart waits for it, protocol section 16.18).
pub fn in_progress() -> bool {
    UPDATING.load(Ordering::SeqCst)
}

/// Holds `UPDATING` and lets go of it when dropped, also when the work in between fails.
struct Updating;

impl Updating {
    /// `None` when another update holds it.
    ///
    /// `then`, not `then_some`: that one makes the value whether or not it is wanted, and dropping the unwanted one
    /// clears the flag of the update that holds it. Up to agent 0.1.52 every third `update` message that arrived
    /// during an update started a second one over the first one's files.
    fn claim() -> Option<Updating> {
        (!UPDATING.swap(true, Ordering::SeqCst)).then(|| Updating)
    }
}

impl Drop for Updating {
    fn drop(&mut self) {
        UPDATING.store(false, Ordering::SeqCst);
    }
}

/// Handles an `update` message. One update at a time.
pub async fn handle(core: Arc<Core>, message: UpdateMessage) {
    let Some(claim) = Updating::claim() else {
        return;
    };
    match update(&core, &message).await {
        Ok(true) => {
            // The new binaries are in place and this process is on its way out. Another `update` arriving
            // before it has stopped must not start: it would replace `<agent>.old` (what the restart helper
            // puts back if the new version fails) and remove the recovery record of this update. So the
            // claim is never given back; the next start begins without it.
            std::mem::forget(claim);
            core.request_exit(ExitAction::RestartForUpdate);
        }
        Ok(false) => {}
        Err(e) => {
            log::error!(target: "update", "update to {} failed: {e:#}", message.version);
            // This failure is reported right here; nothing is left for the next start to settle.
            core.with_state(|s| s.pending_update = None);
            let paths = core.paths.clone();
            // D3-02: never while the agent binary is missing (a swap whose undo failed): the recovery task's
            // `PutBack` plan is what renames `<agent>.old` back at the next system start.
            let _ = tokio::task::spawn_blocking(move || crate::recovery::disarm_if_installed(&paths)).await;
            discard_downloads();
            if is_valid_version(&message.version) {
                report(&core, &message.version, "failed", &format!("{e:#}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;

    fn temp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-update-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn swap_keeps_the_previous_binary() {
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let dir = temp();
        let current = dir.join("itkj-agent.exe");
        let new = dir.join("itkj-agent.exe.new");
        std::fs::write(&current, b"old version").expect("write");
        std::fs::write(&new, b"new version").expect("write");
        // A stale .old from an earlier update must not get in the way.
        std::fs::write(with_suffix(&current, ".old"), b"ancient").expect("write");

        swap_binary(&permit, &current, &new).expect("swap");
        assert_eq!(std::fs::read(&current).expect("current"), b"new version");
        assert_eq!(
            std::fs::read(with_suffix(&current, ".old")).expect("old"),
            b"old version"
        );
        assert!(!new.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The situation found on the test machine: the `.old` file from an
    /// earlier update is still running. A running program can be renamed but
    /// not deleted, so the test runs a real one (a copy of cmd.exe that waits
    /// for input).
    #[cfg(windows)]
    #[test]
    fn swap_works_while_the_previous_old_file_is_still_running() {
        use std::process::{Command, Stdio};
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let dir = temp();
        let current = dir.join("itkj-tray.exe");
        let new = dir.join("itkj-tray.exe.new");
        let old = with_suffix(&current, ".old");
        std::fs::write(&current, b"version 2").expect("write");
        std::fs::write(&new, b"version 3").expect("write");
        std::fs::copy(crate::platform::system_program("cmd.exe"), &old).expect("copy");
        let mut running = Command::new(&old)
            .args(["/d", "/q", "/k"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start");
        assert!(
            std::fs::remove_file(&old).is_err(),
            "a running program cannot be deleted"
        );

        let result = swap_binary(&permit, &current, &new);
        let _ = running.kill();
        let _ = running.wait();
        result.expect("swap despite the running old version");
        assert_eq!(std::fs::read(&current).expect("current"), b"version 3");
        assert_eq!(std::fs::read(&old).expect("old"), b"version 2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_swap_restores_the_original() {
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let dir = temp();
        let current = dir.join("itkj-agent.exe");
        std::fs::write(&current, b"old version").expect("write");
        let missing = dir.join("does-not-exist.new");
        assert!(swap_binary(&permit, &current, &missing).is_err());
        assert_eq!(
            std::fs::read(&current).expect("current"),
            b"old version",
            "the agent binary is still in place"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tray helper check and an `update` message download to the same `<tray>.new`; only one
    /// of them may hold the files at a time, and a failed one lets go.
    #[test]
    fn one_download_beside_the_binaries_at_a_time() {
        let first = Updating::claim().expect("free at first");
        // More than once: a refused claim must not let go of what the first one holds.
        for _ in 0..3 {
            assert!(Updating::claim().is_none(), "held by the first");
            assert!(in_progress(), "a refused claim leaves the first in place");
        }
        drop(first);
        let again = Updating::claim().expect("free once the first is done");
        drop(again);
        assert!(!UPDATING.load(Ordering::SeqCst));
    }

    #[test]
    fn hashes_and_versions() {
        let digest = hex(&Sha256::digest(b"abc"));
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_sha256_hex(&digest));
        assert!(is_valid_version("0.2.0"));
        assert!(is_valid_version("1.0.0-rc1+build5"));
        assert!(!is_valid_version(""));
        assert!(!is_valid_version("1.0 && calc"));
        assert!(!is_valid_version(&"1".repeat(33)));
        assert_eq!(
            with_suffix(Path::new("a/agent.exe"), ".old"),
            PathBuf::from("a/agent.exe.old")
        );
    }

    #[test]
    fn the_helper_finds_both_binaries_from_either_one() {
        let agent = Path::new("dir").join("itkj-agent.exe");
        let old = Path::new("dir").join("itkj-agent.exe.old");
        assert_eq!(helper_paths(&old), (agent.clone(), old.clone()));
        assert_eq!(helper_paths(&agent), (agent, old));
    }

    #[test]
    fn a_fresh_start_is_left_to_settle_before_the_next_update() {
        let now = std::time::Instant::now();
        // Not welcomed yet: the whole time is still ahead.
        assert_eq!(settle_left(None, now), Some(SETTLE_AFTER_WELCOME));
        // Welcomed just now, and a while ago.
        assert_eq!(settle_left(Some(now), now), Some(SETTLE_AFTER_WELCOME));
        let later = now + Duration::from_secs(30);
        assert_eq!(
            settle_left(Some(now), later),
            Some(SETTLE_AFTER_WELCOME - Duration::from_secs(30))
        );
        // Over: updates may go ahead.
        assert_eq!(settle_left(Some(now), now + SETTLE_AFTER_WELCOME), None);
        assert_eq!(
            settle_left(Some(now), now + SETTLE_AFTER_WELCOME + Duration::from_secs(600)),
            None
        );
    }

    #[test]
    fn versions_are_ordered_like_releases() {
        assert!(is_older("0.1.5", "0.1.6"));
        assert!(is_older("0.1.9", "0.1.10"));
        assert!(is_older("0.9.9", "1.0.0"));
        assert!(is_older("1.0.0-rc1", "1.0.0"));
        assert!(is_older("1.0.0-rc1", "1.0.0-rc2"));
        assert!(!is_older("0.1.6", "0.1.6"));
        assert!(!is_older("0.1.6+build7", "0.1.6"));
        assert!(!is_older("0.2.0", "0.1.6"));
        assert!(!is_older("1.0.0", "1.0.0-rc1"));
        // Anything that cannot be compared is not accepted as newer.
        assert!(is_older("banana", "0.1.6"));
        assert!(is_older("1.2", "0.1.6"));
    }

    /// Prerelease tags compare part by part, numbers as numbers: with text comparison `rc9` would count
    /// as newer than `rc10`, and going back from `rc10` to `rc9` would pass as an upgrade.
    #[test]
    fn prerelease_numbers_are_compared_as_numbers() {
        // Numeric parts by value; a part with letters as text, as the server orders them (`cmpPrerelease`):
        // the server rolls out `rc9` to a device on `rc10` as an upgrade, and the agent must agree.
        assert!(is_older("1.0.0-rc10", "1.0.0-rc9"));
        assert!(!is_older("1.0.0-rc9", "1.0.0-rc10"));
        assert!(is_older("1.0.0-rc.9", "1.0.0-rc.10"));
        assert!(
            is_older("1.0.0-rc.1", "1.0.0-rc1"),
            "\"rc\" sorts before \"rc1\" as text"
        );
        assert!(is_older("1.0.0-alpha", "1.0.0-alpha.1"));
        assert!(is_older("1.0.0-alpha.1", "1.0.0-alpha.beta"), "numbers before text");
        assert!(is_older("1.0.0-beta.11", "1.0.0-rc.1"));
        assert!(!is_older("1.0.0-rc.1", "1.0.0-rc.1"));
        assert!(
            is_older("1.0.0-rc.99999999999999999999999", "1.0.0"),
            "cannot be compared"
        );
    }

    /// The version the build carries must be the one the message names: a message naming a high version
    /// with the hash of an older build of the same publisher is refused.
    #[test]
    fn a_build_must_be_the_version_the_update_names() {
        assert_eq!(check_build_version(Some([0, 2, 0, 0]), "0.2.0", false), Ok(()));
        assert_eq!(check_build_version(Some([0, 2, 0, 0]), "0.2.0-rc1+b7", false), Ok(()));
        assert!(check_build_version(Some([0, 1, 9, 0]), "0.2.0", false)
            .expect_err("older build")
            .contains("0.1.9"));
        assert!(
            check_build_version(Some([0, 1, 9, 0]), "0.2.0", true).is_err(),
            "a downgrade names its own version"
        );
        assert!(check_build_version(Some([0, 2, 0, 0]), "banana", false).is_err());
        // Without a version in the file: only when the server means to go back to an older build.
        assert!(check_build_version(None, "0.2.0", false).is_err());
        assert_eq!(check_build_version(None, "0.1.5", true), Ok(()));
    }

    /// The real file properties of this test program (built with the agent's build script).
    #[cfg(windows)]
    #[test]
    fn the_version_is_read_from_the_file_properties() {
        let exe = std::env::current_exe().expect("own path");
        // A test program has no version resource of its own; Windows' own files do.
        let kernel32 = crate::platform::system_program("kernel32.dll");
        let version = file_version(&kernel32).expect("kernel32.dll has a version");
        assert_ne!(version, [0; 4]);
        assert_eq!(file_version(&exe.with_file_name("missing.exe")), None);
        let text = std::env::temp_dir().join(format!("kj-version-{}.txt", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&text, b"not a program").expect("write");
        assert_eq!(file_version(&text), None);
        let _ = std::fs::remove_file(&text);
    }

    #[test]
    fn a_pending_update_is_settled_at_the_next_start() {
        let pending = |version: &str| PendingUpdate {
            version: version.into(),
            from: "0.1.6".into(),
            started_at: String::new(),
        };
        let result = |version: &str, outcome: &str| UpdateResult {
            version: version.into(),
            outcome: outcome.into(),
            reason: "it crashed".into(),
        };
        // Nothing was in progress.
        assert_eq!(pending_outcome("0.1.6", None, None), None);
        // The new version runs: success is reported by `agent_updated`.
        assert_eq!(pending_outcome("0.1.7", Some(&pending("0.1.7")), None), None);
        // The helper restored the previous version.
        let rolled =
            pending_outcome("0.1.6", Some(&pending("0.1.7")), Some(&result("0.1.7", "rolled_back"))).expect("report");
        assert_eq!(
            (rolled.0.as_str(), rolled.1, rolled.2.as_str()),
            ("0.1.7", "rolled_back", "it crashed")
        );
        // The note alone is enough (the state file was lost or never written).
        let noted = pending_outcome("0.1.6", None, Some(&result("0.1.7", "failed"))).expect("report");
        assert_eq!((noted.0.as_str(), noted.1), ("0.1.7", "failed"));
        // A reboot in the middle: still on the old version and nobody said why.
        let interrupted = pending_outcome("0.1.6", Some(&pending("0.1.7")), None).expect("report");
        assert_eq!((interrupted.0.as_str(), interrupted.1), ("0.1.7", "failed"));
        assert!(interrupted.2.contains("interrupted"));
        // A stale note about the version that now runs is not a failure.
        assert_eq!(pending_outcome("0.1.7", None, Some(&result("0.1.7", "failed"))), None);
    }

    #[tokio::test]
    async fn an_older_version_needs_the_servers_say_so() {
        let core = crate::core::testing::core(false);
        let mut old = UpdateMessage {
            version: "0.0.1".into(),
            url: "/agent/v1/download/agent".into(),
            sha256: "a".repeat(64),
            ..UpdateMessage::default()
        };
        let refused = update(&core, &old)
            .await
            .expect_err("a downgrade without permission is refused");
        assert!(refused.to_string().contains("older than the running"));
        // With the server's say-so it gets as far as any update does in foreground mode.
        old.allow_downgrade = true;
        assert!(!update(&core, &old).await.expect("ignored outside service mode"));
        assert_eq!(*core.exit_action.lock().expect("lock"), ExitAction::None);
        crate::core::testing::cleanup(&core);
    }

    #[tokio::test]
    async fn updates_are_refused_outside_service_mode_and_for_bad_messages() {
        let core = crate::core::testing::core(false);
        let good_hash = "a".repeat(64);
        let message = |version: &str, url: &str, sha: &str| UpdateMessage {
            version: version.into(),
            url: url.into(),
            sha256: sha.into(),
            ..UpdateMessage::default()
        };

        assert!(update(&core, &message("9.9.9", "/agent/v1/download/agent", "short"))
            .await
            .is_err());
        assert!(update(&core, &message("9.9 9", "/agent/v1/download/agent", &good_hash))
            .await
            .is_err());
        // Foreground mode never replaces its own binary.
        assert!(
            !update(&core, &message("9.9.9", "/agent/v1/download/agent", &good_hash))
                .await
                .expect("ignored")
        );
        // The running version is not downloaded again.
        assert!(
            !update(&core, &message(kajigger_common::AGENT_VERSION, "/x", &good_hash))
                .await
                .expect("same version")
        );
        assert_eq!(*core.exit_action.lock().expect("lock"), ExitAction::None);
        crate::core::testing::cleanup(&core);
    }

    /// A downloaded build that is marked as signed is installed only when a
    /// publisher the server named signed it; a refused one is deleted and reported.
    #[tokio::test]
    async fn a_refused_build_is_deleted_and_reported() {
        use crate::signing::decide::{CERT_E_UNTRUSTEDROOT, TRUSTED};
        use crate::signing::fake::{certificate, signed_by, FakeInspector, FakeStore};
        use kajigger_common::protocol::{AgentMessage, Signing};

        let inspector = FakeInspector::default();
        let core = crate::core::testing::core_with_signing(
            false,
            crate::remote::fake::FakeModule::absent(),
            crate::signing::Backends {
                inspector: Arc::new(inspector.clone()),
                store: Box::new(FakeStore::default()),
            },
            |_| {},
        );
        let download = |name: &str| {
            let path = core.paths.tmp_dir().join(name);
            std::fs::write(&path, b"MZ downloaded build").expect("write");
            path
        };

        // No publishers named yet: a build passes on its SHA-256, signed or not.
        let file = download("itkj-agent.exe.new");
        verify_or_discard(&core, &file, true, "agent", "9.9.9")
            .await
            .expect("no publishers");
        assert_eq!(inspector.count(), 0);

        core.signing
            .accept(Signing {
                install_trust: false,
                publishers: vec![certificate("Example MSP", true, true).0],
                list: None,
            })
            .expect("accepted");
        // Not marked as signed while publishers are named: refused (and reported, below).
        let unsigned = download("itkj-agent-unsigned.exe.new");
        assert!(verify_or_discard(&core, &unsigned, false, "agent", "9.9.9")
            .await
            .is_err());
        assert!(!unsigned.exists());
        assert_eq!(inspector.count(), 0);

        // Signed with the instance's certificate, which Windows does not know: accepted.
        inspector.answer(&file, Ok(signed_by("Example MSP", CERT_E_UNTRUSTEDROOT)));
        verify_or_discard(&core, &file, true, "agent", "9.9.9")
            .await
            .expect("our signer");
        assert!(file.exists());
        assert_eq!(core.outbox.pending(10).len(), 1, "only the unsigned build was reported");

        // Signed by someone else, however trusted: refused, deleted, reported.
        inspector.answer(&file, Ok(signed_by("Somebody Else", TRUSTED)));
        let err = verify_or_discard(&core, &file, true, "agent", "9.9.9")
            .await
            .expect_err("foreign signer");
        assert!(err
            .to_string()
            .starts_with("the downloaded agent was refused: the file is signed by CN=Somebody Else"));
        assert!(!file.exists(), "the refused download is deleted");

        // The tray helper is checked the same way.
        let tray = download("itkj-tray.exe.new");
        inspector.answer(&tray, Err("the file does not exist".to_string()));
        assert!(verify_or_discard(&core, &tray, true, "tray", "9.9.9").await.is_err());
        assert!(!tray.exists());

        let mut events: Vec<Event> = core
            .outbox
            .pending(10)
            .into_iter()
            .filter_map(|(_, message)| match message {
                AgentMessage::Event(event) => Some(event),
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 3);
        assert!(events.remove(0).message.contains("is not marked as signed"));
        assert_eq!(events[0].kind, EventKind::AgentUpdateFailed);
        assert_eq!(events[0].severity, Severity::Error);
        assert!(
            events[0]
                .message
                .starts_with("The agent update to 9.9.9 was refused: the file is signed by CN=Somebody Else"),
            "{}",
            events[0].message
        );
        assert_eq!(events[0].data["component"], "agent");
        assert_eq!(events[0].data["version"], "9.9.9");
        assert!(events[0].data["reason"]
            .as_str()
            .is_some_and(|r| r.contains("is not a publisher this server named")));
        assert_eq!(
            events[1].message,
            "The tray helper update to 9.9.9 was refused: the signature could not be checked: the file does not exist"
        );
        assert_eq!(events[1].data["component"], "tray");
        crate::core::testing::cleanup(&core);
    }
}
