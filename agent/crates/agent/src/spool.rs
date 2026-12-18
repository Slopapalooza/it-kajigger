//! Help requests from the tray helper (protocol section 7).
//!
//! The spool folder is writable by every user, so everything in it is
//! untrusted: file names must match a strict pattern, files are opened in a
//! way that refuses links and oversized content, every text field is cleaned
//! and bounded, and a screenshot must really be a PNG or JPEG.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use kajigger_common::files::{
    request_id_from_file_name, result_file_name, result_id_from_file_name, sniff_image, validate_ticket,
    write_json_atomic, ImageKind, TicketRequest, TicketResult, ValidTicket, MAX_REQUEST_JSON_BYTES,
    MAX_SCREENSHOT_BYTES,
};
use kajigger_common::protocol::{ErrorBody, TicketResponse};
use kajigger_common::validate::clean_text;
use uuid::Uuid;

use crate::core::Core;
use crate::platform;

const SCAN_INTERVAL: Duration = Duration::from_secs(3);
const MAX_REQUESTS_PER_SCAN: usize = 20;
const MAX_DIRECTORY_ENTRIES: usize = 5000;
/// Requests older than this are answered with an error instead of uploaded.
const REQUEST_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// Result files nobody collected and other leftovers are removed after this.
const LEFTOVER_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Help requests one account may send per hour. Every user may add requests to the spool; without a
/// limit one of them could turn the device into a ticket generator for the help desk.
const MAX_REQUESTS_PER_USER_PER_HOUR: usize = 10;
const QUOTA_WINDOW: Duration = Duration::from_secs(3600);
/// What a request over the limit is answered with.
pub const QUOTA_EXCEEDED: &str =
    "too many help requests were sent from this account in the last hour; please wait a while or contact support another way";

/// A time stamp further in the future than this was set on purpose (whoever owns a file can set its
/// times) and counts as old; otherwise junk could stay in the spool forever.
const FUTURE_TOLERANCE: Duration = Duration::from_secs(24 * 3600);

/// A request read from the spool and validated.
#[derive(Debug)]
pub struct LoadedRequest {
    pub ticket: ValidTicket,
    pub screenshot: Option<(Vec<u8>, ImageKind)>,
}

/// Reads and validates one request. An `Err` is a message for the user. The screenshot is read
/// (up to 10 MiB) only with `with_screenshot`, that is, when the request is about to be uploaded.
pub fn load_request(dir: &Path, id: &Uuid, with_screenshot: bool) -> Result<LoadedRequest, String> {
    let json_path = dir.join(kajigger_common::files::request_file_name(id));
    let bytes = platform::read_untrusted_file(&json_path, MAX_REQUEST_JSON_BYTES)
        .map_err(|_| "the request could not be read".to_string())?;
    // Windows PowerShell writes UTF-8 files with a byte-order mark.
    let json = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let raw: TicketRequest = serde_json::from_slice(json).map_err(|_| "the request is not valid".to_string())?;
    let ticket = validate_ticket(id, &raw)?;
    let screenshot = match &ticket.screenshot {
        Some(name) if with_screenshot => {
            let data = platform::read_untrusted_file(&dir.join(name), MAX_SCREENSHOT_BYTES)
                .map_err(|_| "the screenshot could not be read or is larger than 10 MiB".to_string())?;
            let kind = sniff_image(&data).ok_or_else(|| "the screenshot is not a PNG or JPEG image".to_string())?;
            Some((data, kind))
        }
        _ => None,
    };
    Ok(LoadedRequest { ticket, screenshot })
}

/// What happened to an upload.
#[derive(Debug, PartialEq)]
pub enum UploadOutcome {
    Created(i64),
    /// The server refused this request; trying again will not help.
    Rejected(String),
    /// Try again later.
    Retry(String),
}

/// Interprets the server's answer to `POST /agent/v1/tickets`.
pub fn classify_response(status: u16, body: &[u8]) -> UploadOutcome {
    if (200..300).contains(&status) {
        return match serde_json::from_slice::<TicketResponse>(body) {
            Ok(t) => UploadOutcome::Created(t.number),
            Err(_) => UploadOutcome::Retry("the server sent an answer this agent does not understand".to_string()),
        };
    }
    let message = serde_json::from_slice::<ErrorBody>(body)
        .ok()
        .map(|b| clean_text(&b.error, 200, false))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("the server answered {status}"));
    match status {
        // Problems with this particular request.
        400 | 413 | 415 | 422 => UploadOutcome::Rejected(message),
        // Authentication, rate limits, missing endpoint, server trouble: wait.
        _ => UploadOutcome::Retry(message),
    }
}

async fn upload(core: &Core, request: &LoadedRequest) -> UploadOutcome {
    let config = core.config();
    let Some(key) = config.device_key else {
        return UploadOutcome::Retry("the agent is not enrolled".to_string());
    };
    let ticket = &request.ticket;
    let mut form = reqwest::multipart::Form::new()
        .text("subject", ticket.subject.clone())
        .text("description", ticket.description.clone())
        .text("user_name", ticket.user_name.clone());
    if let Some(email) = &ticket.user_email {
        form = form.text("user_email", email.clone());
    }
    if let Some(phone) = &ticket.phone {
        form = form.text("phone", phone.clone());
    }
    if let Some((data, kind)) = &request.screenshot {
        let part = reqwest::multipart::Part::bytes(data.clone())
            .file_name(kind.file_name())
            .mime_str(kind.mime());
        match part {
            Ok(part) => form = form.part("screenshot", part),
            Err(e) => return UploadOutcome::Rejected(format!("the screenshot could not be attached: {e}")),
        }
    }
    let response = core
        .http
        .post(config.server.agent_endpoint("/tickets"))
        .bearer_auth(key.expose())
        .multipart(form)
        .send()
        .await;
    match response {
        Err(e) => UploadOutcome::Retry(crate::enroll::describe(&e)),
        Ok(response) => {
            let status = response.status().as_u16();
            match crate::net::read_body_limited(response, 64 * 1024).await {
                Ok(body) => classify_response(status, &body),
                Err(e) => UploadOutcome::Retry(format!("{e:#}")),
            }
        }
    }
}

/// Writes `<uuid>.result.json`, lets the requesting user read and delete it,
/// and removes the request files.
fn finish_request(dir: &Path, id: &Uuid, result: &TicketResult, screenshot: Option<&str>) {
    let request_path = dir.join(kajigger_common::files::request_file_name(id));
    let result_path = dir.join(result_file_name(id));
    // The owner of the request file is the user who asked.
    let owner = platform::file_owner_sid(&request_path).ok();
    match write_json_atomic(&result_path, result) {
        Ok(()) => {
            if let Some(sid) = owner {
                if let Err(e) = platform::grant_file_to_sid(&result_path, &sid, true) {
                    log::debug!(target: "spool", "could not adjust permissions on a result file: {e}");
                }
            }
        }
        Err(e) => log::error!(target: "spool", "could not write a result file: {e}"),
    }
    // The user's own files: one they hold (with an oplock, a plain delete would wait for them, and the spool for
    // every user with it) is left; the leftover sweep tries again later.
    let _ = remove_user_file(&request_path);
    if let Some(name) = screenshot {
        let _ = remove_user_file(&dir.join(name));
    }
    // An image may exist under another allowed extension than the one named.
    for ext in ["png", "jpg", "jpeg"] {
        let _ = remove_user_file(&dir.join(format!("{}.{ext}", id.as_hyphenated())));
    }
}

/// How long removing a file of the spool waits for someone who has it open.
const REMOVE_PATIENCE: Duration = Duration::from_millis(200);

/// Removes a file a user created, without waiting on them (see `core::remove_file_without_waiting`).
fn remove_user_file(path: &Path) -> std::io::Result<()> {
    crate::core::remove_file_without_waiting(path, REMOVE_PATIENCE)
}

fn age(path: &Path) -> Option<Duration> {
    let modified = std::fs::symlink_metadata(path).ok()?.modified().ok()?;
    Some(age_from(modified, SystemTime::now()))
}

fn age_from(modified: SystemTime, now: SystemTime) -> Duration {
    match now.duration_since(modified) {
        Ok(age) => age,
        Err(ahead) if ahead.duration() > FUTURE_TOLERANCE => Duration::MAX,
        Err(_) => Duration::ZERO,
    }
}

/// The request id when `name` is a screenshot named after a request (`<uuid>.png`, `.jpg`, `.jpeg`).
fn image_id_from_file_name(name: &str) -> Option<Uuid> {
    let stem = [".png", ".jpg", ".jpeg"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))?;
    request_id_from_file_name(&format!("{stem}.json"))
}

/// Lists request ids in the spool and removes leftovers that are too old.
pub fn scan_directory(dir: &Path) -> Vec<Uuid> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let entries: Vec<std::fs::DirEntry> = entries.flatten().take(MAX_DIRECTORY_ENTRIES).collect();
    let names: Vec<String> = entries
        .iter()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut requests: Vec<Uuid> = names.iter().filter_map(|n| request_id_from_file_name(n)).collect();
    let live: HashSet<Uuid> = requests.iter().copied().collect();
    for (entry, name) in entries.iter().zip(&names) {
        if request_id_from_file_name(name).is_some() {
            continue;
        }
        // A request may wait up to a week while the device is offline; its screenshot waits with it.
        if image_id_from_file_name(name).is_some_and(|id| live.contains(&id)) {
            continue;
        }
        // Everything else is a result, an orphaned image, a temporary file, or junk, and ages out.
        let is_result = result_id_from_file_name(name).is_some();
        let limit = if is_result {
            LEFTOVER_MAX_AGE
        } else {
            LEFTOVER_MAX_AGE * 2
        };
        if age(&entry.path()).is_some_and(|a| a > limit) {
            let path = entry.path();
            // The entry's own type, not what a link points to.
            let removed = match entry.file_type() {
                Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
                Ok(t) if t.is_symlink() => remove_user_file(&path).or_else(|_| std::fs::remove_dir(&path)),
                _ => remove_user_file(&path),
            };
            if removed.is_ok() {
                log::info!(target: "spool", "removed a leftover file from the spool");
            }
        }
    }
    requests.sort();
    requests
}

/// Retry timing per request.
#[derive(Default)]
struct RetryBook {
    next_attempt: HashMap<Uuid, (Instant, u32)>,
    /// Requests that were valid when last read and wait for the connection; they are read again
    /// only when they can be sent.
    waiting: HashSet<Uuid>,
}

impl RetryBook {
    fn due(&self, id: &Uuid) -> bool {
        self.next_attempt.get(id).is_none_or(|(at, _)| Instant::now() >= *at)
    }
    fn defer(&mut self, id: Uuid) {
        let attempts = self.next_attempt.get(&id).map(|(_, n)| *n).unwrap_or(0);
        // 15 s, 30 s, 60 s, ... up to 5 minutes.
        let delay = Duration::from_secs((15u64 << attempts.min(5)).min(300));
        self.next_attempt.insert(id, (Instant::now() + delay, attempts + 1));
    }
    fn forget(&mut self, id: &Uuid) {
        self.next_attempt.remove(id);
        self.waiting.remove(id);
    }
    fn retain(&mut self, live: &[Uuid]) {
        let live: HashSet<&Uuid> = live.iter().collect();
        self.next_attempt.retain(|id, _| live.contains(id));
        self.waiting.retain(|id| live.contains(id));
    }
}

/// Requests sent per requesting account (the owner of the request file) in the last hour.
///
/// Kept in `help-quota.json` in the private data folder as well: a user can restart a workstation, and with it
/// the service, so a count in memory only would let them send ten more after every restart. In memory the times
/// are monotonic; only the file holds wall-clock times. In memory each request is kept as the moment it stops
/// counting (sent + one hour), which an `Instant` can always hold: the moment it was sent may lie before the machine
/// started, which an `Instant` cannot hold, and such requests were dropped at every reboot (D3-09).
#[derive(Default)]
struct UserQuota {
    /// When each request of an account stops counting.
    sent: HashMap<String, Vec<Instant>>,
    file: Option<PathBuf>,
}

/// `help-quota.json`: Unix seconds of the requests each account sent.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct StoredQuota {
    sent: HashMap<String, Vec<u64>>,
}

/// The file holds at most this many accounts (the most recent ones), and is read up to this size.
const QUOTA_MAX_ACCOUNTS: usize = 1000;
const QUOTA_MAX_FILE_BYTES: u64 = 256 * 1024;
/// Longest account name kept (a SID is well under it).
const QUOTA_MAX_OWNER_CHARS: usize = 200;

impl UserQuota {
    /// Reads the counts a previous run left. A missing, damaged, or oversized file is an empty quota.
    fn load(file: PathBuf) -> UserQuota {
        let stored = std::fs::File::open(&file)
            .ok()
            .and_then(|f| {
                use std::io::Read;
                let mut bytes = Vec::new();
                f.take(QUOTA_MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
                (bytes.len() as u64 <= QUOTA_MAX_FILE_BYTES).then_some(bytes)
            })
            .and_then(|bytes| serde_json::from_slice::<StoredQuota>(&bytes).ok())
            .unwrap_or_default();
        let mut quota = UserQuota {
            sent: HashMap::new(),
            file: Some(file),
        };
        quota.restore(stored, SystemTime::now(), Instant::now());
        quota
    }

    /// Turns stored wall-clock times into monotonic ones. A time outside the last hour is dropped, and so is one
    /// in the future (the clock was set back since): counting it would hold an account back for as long as the
    /// clock was moved.
    fn restore(&mut self, stored: StoredQuota, wall_now: SystemTime, now: Instant) {
        let wall_secs = wall_now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for (owner, times) in stored.sent {
            if owner.chars().count() > QUOTA_MAX_OWNER_CHARS || self.sent.len() >= QUOTA_MAX_ACCOUNTS {
                continue;
            }
            let mut kept: Vec<Instant> = times
                .into_iter()
                .filter(|t| *t <= wall_secs)
                .map(|t| Duration::from_secs(wall_secs - t))
                .filter(|age| *age < QUOTA_WINDOW)
                .map(|age| now + (QUOTA_WINDOW - age))
                .collect();
            kept.sort();
            let excess = kept.len().saturating_sub(MAX_REQUESTS_PER_USER_PER_HOUR);
            kept.drain(..excess);
            if !kept.is_empty() {
                self.sent.insert(owner, kept);
            }
        }
    }

    fn stored(&self, wall_now: SystemTime, now: Instant) -> StoredQuota {
        let wall_secs = wall_now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut accounts: Vec<(&String, &Vec<Instant>)> = self.sent.iter().collect();
        // The most recent accounts are kept when there are too many.
        accounts.sort_by_key(|(_, times)| std::cmp::Reverse(times.iter().max().copied()));
        accounts.truncate(QUOTA_MAX_ACCOUNTS);
        StoredQuota {
            sent: accounts
                .into_iter()
                .map(|(owner, times)| {
                    let secs = times
                        .iter()
                        .map(|expires| {
                            let age = QUOTA_WINDOW.saturating_sub(expires.saturating_duration_since(now));
                            wall_secs.saturating_sub(age.as_secs())
                        })
                        .collect();
                    (owner.clone(), secs)
                })
                .collect(),
        }
    }

    fn save(&mut self, now: Instant) {
        self.forget_before(now);
        let Some(file) = &self.file else { return };
        if let Err(e) = write_json_atomic(file, &self.stored(SystemTime::now(), now)) {
            log::debug!(target: "spool", "could not store the help request counts: {e}");
        }
    }

    /// Whether `owner` may send another request at `now`.
    fn allows(&mut self, owner: &str, now: Instant) -> bool {
        self.forget_before(now);
        self.sent.get(owner).map_or(0, Vec::len) < MAX_REQUESTS_PER_USER_PER_HOUR
    }

    /// A request of `owner` reached the server at `now`.
    fn record(&mut self, owner: &str, now: Instant) {
        self.sent.entry(owner.to_string()).or_default().push(now + QUOTA_WINDOW);
        self.save(now);
    }

    fn forget_before(&mut self, now: Instant) {
        self.sent.retain(|_, times| {
            times.retain(|expires| *expires > now);
            !times.is_empty()
        });
    }
}

/// Runs file work on a blocking thread: a file in the spool belongs to a user, who can hold up any
/// open of it (with an opportunistic lock) for as long as they like, and that must not stall one of
/// the threads every other part of the agent runs on.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

async fn finish(dir: &Path, id: Uuid, result: TicketResult) {
    let dir = dir.to_path_buf();
    blocking(move || finish_request(&dir, &id, &result, None)).await;
}

async fn process_once(core: &Core, retries: &mut RetryBook, quota: &mut UserQuota) {
    let dir: PathBuf = core.paths.tickets_dir();
    let scan_dir = dir.clone();
    let Some(requests) = blocking(move || scan_directory(&scan_dir)).await else {
        return;
    };
    retries.retain(&requests);

    // Requests that wait cost nothing; only reading and sending count toward one scan's work.
    let mut budget = MAX_REQUESTS_PER_SCAN;
    for id in requests {
        if core.stop.is_canceled() || budget == 0 {
            return;
        }
        let request_path = dir.join(kajigger_common::files::request_file_name(&id));
        if age(&request_path).is_some_and(|a| a > REQUEST_MAX_AGE) {
            budget -= 1;
            finish(
                &dir,
                id,
                TicketResult::failure("the request waited too long and was not sent"),
            )
            .await;
            retries.forget(&id);
            continue;
        }
        // Requests wait in the spool while the agent is offline or not yet approved.
        let ready = core.is_connected() && core.is_approved() && retries.due(&id);
        if !ready && retries.waiting.contains(&id) {
            continue;
        }
        budget -= 1;
        let load_dir = dir.clone();
        let loaded = match blocking(move || load_request(&load_dir, &id, ready)).await {
            Some(Ok(l)) => l,
            Some(Err(message)) => {
                log::warn!(target: "spool", "help request {id} refused: {message}");
                finish(&dir, id, TicketResult::failure(message)).await;
                retries.forget(&id);
                continue;
            }
            None => continue,
        };
        if !ready {
            // Checked now, so a user with a mistake in the request hears at once; read again when it is sent.
            retries.waiting.insert(id);
            continue;
        }
        // The owner of the request file is the account that asked (only its creator can own a file there).
        let owner_path = request_path.clone();
        let owner = blocking(move || platform::file_owner_sid(&owner_path).ok())
            .await
            .flatten()
            .unwrap_or_else(|| "an unknown account".to_string());
        if !quota.allows(&owner, Instant::now()) {
            log::warn!(target: "spool", "help request {id} refused: {owner} sent {MAX_REQUESTS_PER_USER_PER_HOUR} in the last hour");
            finish(&dir, id, TicketResult::failure(QUOTA_EXCEEDED)).await;
            retries.forget(&id);
            continue;
        }
        match upload(core, &loaded).await {
            UploadOutcome::Created(number) => {
                quota.record(&owner, Instant::now());
                log::info!(target: "spool", "help request {id} became ticket #{number}");
                finish(&dir, id, TicketResult::success(number)).await;
                retries.forget(&id);
            }
            UploadOutcome::Rejected(message) => {
                quota.record(&owner, Instant::now());
                log::warn!(target: "spool", "help request {id} was rejected by the server: {message}");
                finish(&dir, id, TicketResult::failure(message)).await;
                retries.forget(&id);
            }
            UploadOutcome::Retry(message) => {
                log::warn!(target: "spool", "help request {id} could not be sent yet: {message}");
                retries.defer(id);
            }
        }
    }
}

/// Watches the spool until the agent stops.
pub async fn run(core: Arc<Core>) {
    let mut retries = RetryBook::default();
    let mut quota = UserQuota::load(core.paths.help_quota_file());
    loop {
        process_once(&core, &mut retries, &mut quota).await;
        tokio::select! {
            _ = tokio::time::sleep(SCAN_INTERVAL) => {}
            _ = core.stop.canceled() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::files::{request_file_name, screenshot_file_name};

    const PNG: [u8; 12] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];

    fn temp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-spool-test-{}", Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn write_request(dir: &Path, id: &Uuid, json: serde_json::Value) {
        std::fs::write(dir.join(request_file_name(id)), json.to_string()).expect("write");
    }

    #[test]
    fn loads_a_valid_request_with_screenshot() {
        let dir = temp();
        let id = Uuid::new_v4();
        std::fs::write(dir.join(screenshot_file_name(&id)), PNG).expect("png");
        write_request(
            &dir,
            &id,
            serde_json::json!({
                "subject": "Help", "description": "It broke", "user_name": "Jo", "user_email": "jo@example.com",
                "phone": "", "screenshot": screenshot_file_name(&id)
            }),
        );
        let loaded = load_request(&dir, &id, true).expect("valid");
        assert_eq!(loaded.ticket.subject, "Help");
        let (data, kind) = loaded.screenshot.expect("screenshot");
        assert_eq!(kind, ImageKind::Png);
        assert_eq!(data, PNG);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_byte_order_mark_is_tolerated() {
        let dir = temp();
        let id = Uuid::new_v4();
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            serde_json::json!({"subject": "Help", "user_name": "Jo"})
                .to_string()
                .as_bytes(),
        );
        std::fs::write(dir.join(request_file_name(&id)), bytes).expect("write");
        let loaded = load_request(&dir, &id, true).expect("a request written by Windows PowerShell is valid");
        assert_eq!(loaded.ticket.subject, "Help");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_untrusted_input() {
        let dir = temp();

        // Not JSON.
        let id = Uuid::new_v4();
        std::fs::write(dir.join(request_file_name(&id)), b"\x00\x01 not json").expect("write");
        assert!(load_request(&dir, &id, true).is_err());

        // Too large.
        let id = Uuid::new_v4();
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "description": "d".repeat(100_000)}),
        );
        assert_eq!(
            load_request(&dir, &id, true).expect_err("too big"),
            "the request could not be read"
        );

        // Screenshot outside the spool.
        let id = Uuid::new_v4();
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": "..\\..\\secret.png"}),
        );
        assert_eq!(
            load_request(&dir, &id, true).expect_err("traversal"),
            "the screenshot name is not valid"
        );

        // Screenshot that is not an image (for example a copied system file).
        let id = Uuid::new_v4();
        std::fs::write(dir.join(screenshot_file_name(&id)), b"MZ\x90\x00 this is an executable").expect("write");
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
        );
        assert_eq!(
            load_request(&dir, &id, true).expect_err("not an image"),
            "the screenshot is not a PNG or JPEG image"
        );

        // Screenshot named but missing.
        let id = Uuid::new_v4();
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
        );
        assert!(load_request(&dir, &id, true).is_err());

        // Screenshot that is a hard link to another file.
        let id = Uuid::new_v4();
        let target = dir.join("target.bin");
        std::fs::write(&target, PNG).expect("target");
        if cfg!(windows) && std::fs::hard_link(&target, dir.join(screenshot_file_name(&id))).is_ok() {
            write_request(
                &dir,
                &id,
                serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
            );
            assert!(load_request(&dir, &id, true).is_err(), "hard links are refused");
        }

        // Missing subject.
        let id = Uuid::new_v4();
        write_request(&dir, &id, serde_json::json!({"description": "no subject"}));
        assert_eq!(
            load_request(&dir, &id, true).expect_err("subject"),
            "a subject is required"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_screenshot_is_refused() {
        let dir = temp();
        let id = Uuid::new_v4();
        let mut big = PNG.to_vec();
        big.resize(MAX_SCREENSHOT_BYTES as usize + 1, 0);
        std::fs::write(dir.join(screenshot_file_name(&id)), big).expect("write");
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
        );
        assert!(load_request(&dir, &id, true).expect_err("too big").contains("10 MiB"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_only_returns_well_named_requests() {
        let dir = temp();
        let id = Uuid::new_v4();
        write_request(&dir, &id, serde_json::json!({"subject": "s"}));
        std::fs::write(dir.join(result_file_name(&Uuid::new_v4())), b"{}").expect("result");
        std::fs::write(dir.join("notes.json"), b"{}").expect("junk");
        std::fs::write(dir.join(format!("{}.JSON", Uuid::new_v4().as_hyphenated())), b"{}").expect("junk");
        std::fs::write(dir.join(format!("{}.json.exe", id.as_hyphenated())), b"MZ").expect("junk");
        assert_eq!(scan_directory(&dir), vec![id]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn screenshots_wait_with_their_request_and_junk_cannot_hide_in_the_future() {
        let dir = temp();
        let old = SystemTime::now() - LEFTOVER_MAX_AGE * 3;
        let set_time = |name: &str, time: SystemTime| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.join(name))
                .expect("open")
                .set_modified(time)
                .expect("set time");
        };
        // A request that has waited for days (the device was offline) with its screenshot.
        let waiting = Uuid::new_v4();
        write_request(
            &dir,
            &waiting,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&waiting)}),
        );
        std::fs::write(dir.join(screenshot_file_name(&waiting)), PNG).expect("png");
        set_time(&screenshot_file_name(&waiting), old);
        // A screenshot whose request is gone.
        let orphan = format!("{}.jpg", Uuid::new_v4().as_hyphenated());
        std::fs::write(dir.join(&orphan), PNG).expect("orphan");
        set_time(&orphan, old);
        // Junk dated a year ahead.
        std::fs::write(dir.join("junk.bin"), b"x").expect("junk");
        set_time("junk.bin", SystemTime::now() + Duration::from_secs(365 * 24 * 3600));

        assert_eq!(scan_directory(&dir), vec![waiting]);
        assert!(
            dir.join(screenshot_file_name(&waiting)).exists(),
            "the waiting request keeps its screenshot"
        );
        assert!(!dir.join(&orphan).exists(), "an orphaned screenshot ages out");
        assert!(
            !dir.join("junk.bin").exists(),
            "a time stamp in the future does not keep junk"
        );
        assert!(load_request(&dir, &waiting, true)
            .expect("still complete")
            .screenshot
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ages() {
        let now = SystemTime::now();
        assert_eq!(age_from(now - Duration::from_secs(60), now), Duration::from_secs(60));
        assert_eq!(
            age_from(now + Duration::from_secs(60), now),
            Duration::ZERO,
            "small clock skew"
        );
        assert_eq!(age_from(now + FUTURE_TOLERANCE * 2, now), Duration::MAX);
        assert!(image_id_from_file_name("0f8fad5b-d9cb-469f-a165-70867728950e.jpeg").is_some());
        assert_eq!(
            image_id_from_file_name("0f8fad5b-d9cb-469f-a165-70867728950e.json"),
            None
        );
        assert_eq!(image_id_from_file_name("x.png"), None);
    }

    #[test]
    fn a_waiting_request_is_read_without_its_screenshot() {
        let dir = temp();
        let id = Uuid::new_v4();
        std::fs::write(dir.join(screenshot_file_name(&id)), b"not an image at all").expect("png");
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
        );
        let waiting = load_request(&dir, &id, false).expect("the request itself is valid");
        assert!(waiting.screenshot.is_none());
        assert!(
            load_request(&dir, &id, true).is_err(),
            "the image is checked when it is sent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A user who holds an oplock on their own request file (a plain delete waits for them to let go) cannot hold
    /// the spool: the file is left, and goes once they let go.
    #[cfg(windows)]
    #[test]
    fn a_request_file_its_user_holds_does_not_hold_the_spool() {
        use crate::platform::win::test_oplock::{hold, HANDLE as H, READ as R};
        let dir = temp();
        let id = Uuid::new_v4();
        write_request(&dir, &id, serde_json::json!({"subject": "s"}));
        let request = dir.join(kajigger_common::files::request_file_name(&id));
        let holder = hold(&request, R | H, 0x8000_0000, 0x7).expect("oplock");
        // What the spool did before: the delete waits for the holder.
        let plain_dir = temp();
        let plain_file = plain_dir.join("held.json");
        std::fs::write(&plain_file, b"{}").expect("write");
        let plain_holder = hold(&plain_file, R | H, 0x8000_0000, 0x7).expect("oplock");
        let plain_path = plain_file.clone();
        let plain = std::thread::spawn(move || std::fs::remove_file(plain_path));
        std::thread::sleep(Duration::from_millis(400));
        assert!(!plain.is_finished(), "a plain delete waits for the holder");

        let started = Instant::now();
        finish_request(&dir, &id, &TicketResult::success(1), None);
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(dir.join(result_file_name(&id)).exists(), "the answer is written");
        assert!(request.exists(), "the held request is left");
        drop(holder);
        assert!(remove_user_file(&request).is_ok(), "and goes once it is let go");
        assert!(!request.exists());
        drop(plain_holder);
        let _ = plain.join();
        let _ = std::fs::remove_dir_all(&plain_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finishing_writes_the_result_and_removes_the_request() {
        let dir = temp();
        let id = Uuid::new_v4();
        std::fs::write(dir.join(screenshot_file_name(&id)), PNG).expect("png");
        write_request(
            &dir,
            &id,
            serde_json::json!({"subject": "s", "screenshot": screenshot_file_name(&id)}),
        );
        finish_request(
            &dir,
            &id,
            &TicketResult::success(1007),
            Some(&screenshot_file_name(&id)),
        );
        let names: Vec<String> = std::fs::read_dir(&dir)
            .expect("list")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![result_file_name(&id)]);
        let result: TicketResult =
            serde_json::from_str(&std::fs::read_to_string(dir.join(result_file_name(&id))).expect("read"))
                .expect("json");
        assert_eq!(result, TicketResult::success(1007));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_answers() {
        assert_eq!(
            classify_response(200, br#"{"ticket_id":7,"number":1007}"#),
            UploadOutcome::Created(1007)
        );
        assert_eq!(classify_response(201, br#"{"number":5}"#), UploadOutcome::Created(5));
        assert!(matches!(classify_response(200, b"<html>"), UploadOutcome::Retry(_)));
        assert_eq!(
            classify_response(400, br#"{"error":"subject is required"}"#),
            UploadOutcome::Rejected("subject is required".to_string())
        );
        assert!(matches!(classify_response(413, b""), UploadOutcome::Rejected(_)));
        for status in [401, 403, 404, 429, 500, 502, 503] {
            assert!(
                matches!(classify_response(status, b"{}"), UploadOutcome::Retry(_)),
                "{status}"
            );
        }
        // Server text is cleaned before it is shown to the user.
        match classify_response(422, format!(r#"{{"error":"{}"}}"#, "x".repeat(1000)).as_bytes()) {
            UploadOutcome::Rejected(m) => assert_eq!(m.len(), 200),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn retries_back_off() {
        let mut book = RetryBook::default();
        let id = Uuid::new_v4();
        assert!(book.due(&id));
        book.defer(id);
        assert!(!book.due(&id));
        assert_eq!(book.next_attempt[&id].1, 1);
        book.defer(id);
        assert_eq!(book.next_attempt[&id].1, 2);
        book.retain(&[]);
        assert!(book.due(&id));
    }

    #[test]
    fn each_account_may_send_a_few_requests_an_hour() {
        let mut quota = UserQuota::default();
        let start = Instant::now();
        for _ in 0..MAX_REQUESTS_PER_USER_PER_HOUR {
            assert!(quota.allows("S-1-5-21-1-2-3-1001", start));
            quota.record("S-1-5-21-1-2-3-1001", start);
        }
        assert!(!quota.allows("S-1-5-21-1-2-3-1001", start));
        assert!(
            quota.allows("S-1-5-21-1-2-3-1002", start),
            "another account has its own count"
        );
        let later = start + QUOTA_WINDOW + Duration::from_secs(1);
        assert!(quota.allows("S-1-5-21-1-2-3-1001", later), "an hour later");
        assert!(quota.sent.is_empty(), "old entries are forgotten");
    }

    /// The counts survive a restart of the service (a user can restart a workstation), and a damaged file or
    /// times from a clock that was set back cost nothing.
    #[test]
    fn the_hourly_counts_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("kajigger-quota-test-{}", Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("help-quota.json");
        let user = "S-1-5-21-1-2-3-1001";
        let mut quota = UserQuota::load(file.clone());
        assert!(quota.sent.is_empty(), "no file: an empty quota");
        for _ in 0..MAX_REQUESTS_PER_USER_PER_HOUR {
            quota.record(user, Instant::now());
        }
        let mut restarted = UserQuota::load(file.clone());
        assert!(
            !restarted.allows(user, Instant::now()),
            "still over the limit after a restart"
        );
        assert!(restarted.allows("S-1-5-21-1-2-3-1002", Instant::now()));

        // Stored times an hour old, in the future, or for too many requests are left out.
        let wall = SystemTime::now();
        let secs = wall.duration_since(SystemTime::UNIX_EPOCH).expect("clock").as_secs();
        let mut stored = StoredQuota::default();
        stored.sent.insert("old".into(), vec![secs - 3601]);
        stored.sent.insert("future".into(), vec![secs + 600]);
        stored.sent.insert("many".into(), vec![secs - 5; 50]);
        stored.sent.insert("x".repeat(QUOTA_MAX_OWNER_CHARS + 1), vec![secs]);
        let mut fresh = UserQuota::default();
        fresh.restore(stored, wall, Instant::now());
        assert_eq!(fresh.sent.len(), 1, "{:?}", fresh.sent.keys().collect::<Vec<_>>());
        assert_eq!(fresh.sent["many"].len(), MAX_REQUESTS_PER_USER_PER_HOUR);

        // D3-09: requests sent before the machine started (older than its uptime, which an `Instant` cannot hold)
        // still count after a reboot, until their hour is over.
        let mut stored = StoredQuota::default();
        stored.sent.insert(user.into(), vec![secs - 3000; MAX_REQUESTS_PER_USER_PER_HOUR]);
        let mut rebooted = UserQuota::default();
        let boot_now = Instant::now();
        rebooted.restore(stored, wall, boot_now);
        assert!(!rebooted.allows(user, boot_now), "still over the limit after a reboot");
        assert!(rebooted.allows(user, boot_now + Duration::from_secs(601)), "free once the hour is over");
        // Stored again, the times come back as they were.
        let mut stored = StoredQuota::default();
        stored.sent.insert(user.into(), vec![secs - 3000]);
        let mut q = UserQuota::default();
        q.restore(stored, wall, boot_now);
        let back = q.stored(wall, boot_now);
        assert_eq!(back.sent[user], vec![secs - 3000]);

        for junk in [&b"{ not json"[..], br#"{"sent": {"a": "b"}}"#, &vec![b' '; 300 * 1024]] {
            std::fs::write(&file, junk).expect("write");
            assert!(UserQuota::load(file.clone()).sent.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request over the limit is answered at once and never reaches the server.
    #[tokio::test]
    async fn a_request_over_the_hourly_limit_is_answered_without_being_sent() {
        let core = crate::core::testing::core(true);
        core.set_connected(true);
        core.set_approval(kajigger_common::protocol::Approval::Approved);
        let dir = core.paths.tickets_dir();
        let id = Uuid::new_v4();
        write_request(&dir, &id, serde_json::json!({"subject": "Help", "user_name": "Jo"}));
        let owner = platform::file_owner_sid(&dir.join(request_file_name(&id))).expect("owner");
        let mut quota = UserQuota::default();
        for _ in 0..MAX_REQUESTS_PER_USER_PER_HOUR {
            quota.record(&owner, Instant::now());
        }
        process_once(&core, &mut RetryBook::default(), &mut quota).await;
        let result: TicketResult =
            serde_json::from_str(&std::fs::read_to_string(dir.join(result_file_name(&id))).expect("result"))
                .expect("json");
        assert_eq!(result, TicketResult::failure(QUOTA_EXCEEDED));
        assert!(!dir.join(request_file_name(&id)).exists());
        crate::core::testing::cleanup(&core);
    }

    #[tokio::test]
    async fn requests_wait_while_offline_and_invalid_ones_get_an_answer() {
        let core = crate::core::testing::core(true);
        let dir = core.paths.tickets_dir();
        let good = Uuid::new_v4();
        write_request(&dir, &good, serde_json::json!({"subject": "Help", "user_name": "Jo"}));
        let bad = Uuid::new_v4();
        write_request(&dir, &bad, serde_json::json!({"subject": "", "user_name": "Jo"}));

        let mut retries = RetryBook::default();
        process_once(&core, &mut retries, &mut UserQuota::default()).await;

        assert!(
            dir.join(request_file_name(&good)).exists(),
            "a valid request waits for the connection"
        );
        assert!(!dir.join(result_file_name(&good)).exists());
        assert!(
            !dir.join(request_file_name(&bad)).exists(),
            "an invalid request is answered and removed"
        );
        let result: TicketResult =
            serde_json::from_str(&std::fs::read_to_string(dir.join(result_file_name(&bad))).expect("result"))
                .expect("json");
        assert_eq!(result, TicketResult::failure("a subject is required"));
        assert!(
            retries.waiting.contains(&good),
            "the valid request is remembered as waiting"
        );
        // A waiting request is not read again on every scan; one that cannot be read would otherwise be answered.
        std::fs::write(dir.join(request_file_name(&good)), b"changed while waiting").expect("rewrite");
        process_once(&core, &mut retries, &mut UserQuota::default()).await;
        assert!(dir.join(request_file_name(&good)).exists());
        crate::core::testing::cleanup(&core);
    }

    /// Reads one HTTP request from a socket: headers, then `Content-Length` bytes.
    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut data = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let n = stream.read(&mut buffer).await.expect("read");
            if n == 0 {
                return data;
            }
            data.extend_from_slice(&buffer[..n]);
            let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("the upload states its length");
            if data.len() >= end + 4 + length {
                return data;
            }
        }
    }

    /// The whole path of a help request: a file in the spool becomes a
    /// multipart upload with the device key, and the server's answer becomes
    /// the result file.
    #[tokio::test]
    async fn a_spooled_request_is_uploaded_and_answered() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut stream).await;
            let body = br#"{"ticket_id":7,"number":1007}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.expect("write");
            stream.write_all(body).await.expect("write");
            let _ = stream.shutdown().await;
            request
        });

        let core = crate::core::testing::core(true);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url");
            c.device_key = Some(crate::config::Secret::new(format!("kjd_42_{}", "k".repeat(43))));
        });
        core.set_connected(true);
        core.set_approval(kajigger_common::protocol::Approval::Approved);

        let dir = core.paths.tickets_dir();
        let id = Uuid::new_v4();
        std::fs::write(dir.join(screenshot_file_name(&id)), PNG).expect("png");
        write_request(
            &dir,
            &id,
            serde_json::json!({
                "subject": "Printer is on fire", "description": "Smoke.\nLots of it.", "user_name": "Jo Smith",
                "user_email": "jo@example.com", "phone": "", "screenshot": screenshot_file_name(&id)
            }),
        );

        let mut retries = RetryBook::default();
        process_once(&core, &mut retries, &mut UserQuota::default()).await;
        let request = tokio::time::timeout(Duration::from_secs(30), server)
            .await
            .expect("server")
            .expect("join");
        let text = String::from_utf8_lossy(&request);

        assert!(
            text.starts_with("POST /agent/v1/tickets HTTP/1.1\r\n"),
            "{}",
            &text[..text.len().min(80)]
        );
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains(&format!("authorization: bearer kjd_42_{}", "k".repeat(43))));
        assert!(lower.contains("content-type: multipart/form-data; boundary="));
        for field in ["subject", "description", "user_name", "user_email"] {
            assert!(text.contains(&format!("name=\"{field}\"")), "{field}");
        }
        assert!(!text.contains("name=\"phone\""), "an empty optional field is left out");
        assert!(text.contains("Printer is on fire") && text.contains("Smoke.\nLots of it."));
        assert!(text.contains("name=\"screenshot\"; filename=\"screenshot.png\""));
        assert!(lower.contains("content-type: image/png"));
        assert!(
            request.windows(PNG.len()).any(|w| w == PNG),
            "the image bytes are in the upload"
        );

        let result: TicketResult =
            serde_json::from_str(&std::fs::read_to_string(dir.join(result_file_name(&id))).expect("result"))
                .expect("json");
        assert_eq!(result, TicketResult::success(1007));
        assert!(!dir.join(request_file_name(&id)).exists(), "the request is removed");
        assert!(
            !dir.join(screenshot_file_name(&id)).exists(),
            "the screenshot is removed"
        );
        crate::core::testing::cleanup(&core);
    }
}
