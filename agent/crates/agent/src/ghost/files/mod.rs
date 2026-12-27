//! The Files panel (protocol 11.4): browse the device's local drives as SYSTEM, read a file's properties and hash,
//! and move files through the agent's own connection.
//!
//! - Only paths on local drives are accepted ([`path`]); network paths and mapped drives are refused before anything
//!   is opened.
//! - Every path is opened one component at a time from the drive's root, each component as itself, so a junction or a
//!   symbolic link is shown with its target and never followed (`win.rs`).
//! - Credential stores are listed and never read ([`path::protected`]).
//! - Changes (rename, delete, upload) carry the state the technician saw; a file that changed since is left alone. A
//!   new folder or file never takes the place of an existing item.
//! - Uploads are staged in the agent's data folder and moved into place by a journaled change ([`transfer`]).
//! - Whole folders are counted, copied, moved, and deleted item by item, never through a link, with progress and a
//!   way to cancel ([`jobs`]). Folders Windows depends on are kept where they are ([`path::kept`]).
//! - What uses the space on a drive is measured in the background and looked at folder by folder (`scan.rs`,
//!   [`usage`]); temporary folders and the recycle bin can be emptied (`empty.rs`, [`path::place`]).

pub mod jobs;
#[cfg_attr(not(windows), allow(dead_code))]
mod pack;
mod path;
mod pe;
#[cfg_attr(not(windows), allow(dead_code))]
mod usage;

#[cfg(windows)]
pub mod transfer;
/// Transfers need Windows; elsewhere every one is refused.
#[cfg(not(windows))]
pub mod transfer {
    use kajigger_common::protocol::{AgentMessage, GhostFile, GhostFileAction, GhostFileOut, GhostFileState};

    pub fn handle_file(core: &std::sync::Arc<crate::core::Core>, f: GhostFile) {
        if matches!(f.action, GhostFileAction::Upload | GhostFileAction::Start) {
            core.send_volatile(AgentMessage::GhostFileOut(GhostFileOut {
                workspace_id: f.workspace_id,
                transfer_id: f.transfer_id,
                state: Some(GhostFileState::Failed),
                error: Some("file transfers need Windows".into()),
                ..GhostFileOut::default()
            }));
        }
    }

    pub fn end_workspace(workspace_id: i64) {
        super::jobs::end_workspace(workspace_id);
    }

    pub fn purge() {}
}

#[cfg(windows)]
pub(crate) mod signature;
#[cfg(windows)]
mod win;

#[cfg(all(test, windows))]
mod tests;

use std::path::Path;
use std::sync::Mutex;

use kajigger_common::protocol::GhostCall;
use serde::Deserialize;
use serde_json::{json, Value};

use super::ops::{self, Outcome};
use crate::safety::SystemChange;
pub use path::LocalPath;

/// The largest file a download or an upload may move: transfers stream through the agent's connection.
pub const MAX_TRANSFER_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes in one transfer chunk (before base64): a frame stays far below the 4 MiB frame limit.
pub const CHUNK_BYTES: usize = 192 * 1024;
/// Chunks a sender may have on the way before it waits for an acknowledgment.
pub const WINDOW: u64 = 8;
/// Most entries one `files.list` returns.
const MAX_LIMIT: usize = 1000;
const DEFAULT_LIMIT: usize = 200;
/// Most entries a folder listing reads; a larger folder is cut off (`truncated`).
pub const MAX_ENTRIES: usize = 100_000;

/// Where uploads are staged, which folder is the agent's own (never listed as readable), and where Windows and the
/// agent's program are (their folders are kept where they are).
#[derive(Default)]
struct Setup {
    staging: Option<std::path::PathBuf>,
    agent_data: Option<LocalPath>,
    system: Option<path::SystemFolders>,
}

static SETUP: Mutex<Setup> = Mutex::new(Setup {
    staging: None,
    agent_data: None,
    system: None,
});

fn setup() -> std::sync::MutexGuard<'static, Setup> {
    SETUP.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the nightly disk space scan (`disk_scan.rs`) needs of the Files panel.
#[cfg(windows)]
pub mod nightly {
    use super::{win::scan, LocalPath, Problem, EPOCH_DIFF_SECS};

    pub struct Nightly(scan::Nightly);

    /// Why a scan did not start.
    pub enum NotNow {
        /// A technician is scanning the drive.
        Busy,
        Failed(String),
    }

    impl Nightly {
        pub fn start(drive: char) -> Result<Nightly, NotNow> {
            scan::Nightly::start(drive).map(Nightly).map_err(|p| match p {
                Problem::Refused(_) => NotNow::Busy,
                Problem::Failed(e) | Problem::Partial(e, _) => NotNow::Failed(e),
                Problem::Stale(_) => NotNow::Failed("the drive changed".into()),
            })
        }

        /// Whether it was ended before it was through; `None` while it runs.
        pub fn ended(&self) -> Option<bool> {
            self.0.ended()
        }
    }

    /// The drives without a scan since `due` (Unix seconds), except those `done` picks.
    pub fn due_drives(due: i64, done: impl Fn(char) -> bool) -> Vec<char> {
        let due = (due + EPOCH_DIFF_SECS) * 10_000_000;
        let mut drives = scan::nightly_drives();
        drives.retain(|d| !done(*d) && scan::saved::started(&LocalPath::root(*d)).is_none_or(|t| t < due));
        drives
    }
}

/// Ends the scan that a `files.scan` or `files.scan_open` call brought (its result says which one), and nothing else of the workspace.
#[cfg_attr(not(windows), allow(unused_variables))]
pub fn end_scan(workspace_id: i64, result: &Value) {
    #[cfg(windows)]
    if let Some(id) = result["scan"]["scan_id"].as_str() {
        win::scan::end(workspace_id, id);
    }
}

/// Names the agent's data folder: uploads are staged in `ghost-staging` below it (emptied here, since a staged upload
/// does not outlive the agent), disk space scans are saved in `disk-space`, and the folder itself is never read through
/// the Files panel.
pub fn init(data_dir: &Path) {
    let staging = data_dir.join("ghost-staging");
    if staging.exists() {
        if let Ok(entries) = std::fs::read_dir(&staging) {
            for e in entries.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let agent_data = data_dir.to_str().and_then(|t| LocalPath::parse(t).ok());
    let mut s = setup();
    s.staging = Some(staging);
    s.agent_data = agent_data;
    s.system = Some(system_folders());
    drop(s);
    // Tests make many agents at once, and name the folder of the scans themselves.
    #[cfg(all(windows, not(test)))]
    win::scan::saved::init(data_dir.join("disk-space"));
}

/// Where Windows is (`SystemRoot`) and the folder of the agent's own program.
fn system_folders() -> path::SystemFolders {
    let windows = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("windir"))
        .ok()
        .and_then(|t| LocalPath::parse(&t).ok());
    let agent_program = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().and_then(|d| d.to_str()).and_then(|t| LocalPath::parse(t).ok()));
    path::SystemFolders { windows, agent_program }
}

fn system() -> path::SystemFolders {
    let mut s = setup();
    s.system.get_or_insert_with(system_folders).clone()
}

/// Why a folder is never deleted, moved, or renamed, if it is one of those ([`path::kept`]).
pub fn kept_why(p: &LocalPath) -> Option<&'static str> {
    path::kept(p, &system())
}

/// Why a whole folder at `p` is not deleted or moved, if it is in such a tree ([`path::system_tree`]).
pub fn system_why(p: &LocalPath) -> Option<&'static str> {
    path::system_tree(p, &system())
}

/// The place `files.empty` takes at `p`, if it is one ([`path::place`]).
pub fn place(p: &LocalPath) -> Option<path::Place> {
    path::place(p, &system())
}

/// What of the agent itself is in the folder `p`, if anything is.
pub fn agent_folder_in(p: &LocalPath) -> Option<&'static str> {
    let program = system().agent_program;
    let inside = |f: Option<&LocalPath>| f.is_some_and(|f| f.within(p));
    if inside(program.as_ref()) {
        return Some("the agent's own program");
    }
    inside(setup().agent_data.as_ref()).then_some("the agent's own data")
}

/// The Windows folder.
pub fn windows_folder() -> LocalPath {
    path::windows(&system())
}

/// Empties Windows' temporary folder by the rules of `files.empty`, except what is less than a week old, for the
/// `update_repair` job. Returns how many items went, and their size.
#[cfg(windows)]
pub fn empty_windows_temp(_permit: &SystemChange) -> Result<(u64, u64), String> {
    let path = windows_folder().child("Temp");
    let p = EmptyParams {
        path: path.display(),
        older_than_hours: 7 * 24,
        seen_at: kajigger_common::timefmt::now_rfc3339(),
    };
    let expect = Expect {
        kind: Some("folder".into()),
        ..Expect::default()
    };
    let job = jobs::Job::detached("files.empty", &path.display());
    let deleted = &win::empty(&path, &p, &expect, &job).map_err(|e| e.text())?["deleted"];
    let count = |key: &str| deleted[key].as_u64().unwrap_or_default();
    Ok((count("files") + count("folders") + count("links"), count("bytes")))
}

/// Refuses deleting, moving, or renaming a folder that is kept where it is.
pub fn not_kept(p: &LocalPath) -> Result<(), Problem> {
    match kept_why(p) {
        Some(why) => Err(Problem::Refused(format!("{} is {why}: it is never deleted, moved, or renamed", p.display()))),
        None => Ok(()),
    }
}

pub fn staging_dir() -> Option<std::path::PathBuf> {
    setup().staging.clone()
}

/// Why `path` is listed but never read or changed, if it is.
pub fn protected(path: &LocalPath) -> Option<&'static str> {
    let s = setup();
    path::protected(path, s.agent_data.as_ref())
}

/// What a Files operation came to, before it becomes an [`Outcome`].
#[derive(Debug, Clone, PartialEq)]
pub enum Problem {
    /// Refused on principle (a network path, a credential store, a link not followed).
    Refused(String),
    Failed(String),
    /// The item is not what the technician saw: nothing was changed. Carries what is there now.
    Stale(Value),
    /// A change on many items that did part of its work (some items could not be changed, or it was canceled):
    /// what happened, and the details.
    Partial(String, Value),
}

impl Problem {
    /// The text a technician reads.
    pub fn text(&self) -> String {
        match self {
            Problem::Refused(e) | Problem::Failed(e) | Problem::Partial(e, _) => e.clone(),
            Problem::Stale(_) => "the item changed since it was shown; nothing was changed".into(),
        }
    }
}

impl From<Problem> for Outcome {
    fn from(p: Problem) -> Outcome {
        match p {
            Problem::Refused(e) => Outcome::refused(e),
            Problem::Failed(e) => Outcome::failed(e),
            Problem::Stale(actual) => Outcome::stale(actual),
            Problem::Partial(e, details) => Outcome {
                result: details,
                ..Outcome::failed(e)
            },
        }
    }
}

impl From<path::PathError> for Problem {
    fn from(e: path::PathError) -> Problem {
        match e {
            path::PathError::Invalid(_) => Problem::Failed(e.to_string()),
            _ => Problem::Refused(e.to_string()),
        }
    }
}

/// Parses a path from the technician: a network or device path is refused here, before anything is opened.
pub fn local_path(text: &str) -> Result<LocalPath, Problem> {
    Ok(LocalPath::parse(text)?)
}

/// Refuses reading or changing a credential store or the agent's own data.
pub fn not_protected(p: &LocalPath) -> Result<(), Problem> {
    match protected(p) {
        Some(why) => Err(Problem::Refused(format!("{} is protected ({why}): it is listed, never read or changed", p.display()))),
        None => Ok(()),
    }
}

/// An item as the expectations of a change see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub kind: &'static str,
    pub size: u64,
    /// [`exact_time`] of the last write.
    pub modified: Option<String>,
}

impl Facts {
    pub fn json(&self) -> Value {
        json!({ "exists": true, "kind": self.kind, "size": self.size, "modified": self.modified })
    }
}

/// What a change expects to find (`expect` of the call). Fields left out are not checked.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Expect {
    pub exists: Option<bool>,
    pub kind: Option<String>,
    pub size: Option<u64>,
    pub modified: Option<String>,
    pub sha256: Option<String>,
    /// For deleting a folder with what it holds: the counts the technician confirmed (`files.summary`).
    pub files: Option<u64>,
    pub folders: Option<u64>,
    pub links: Option<u64>,
    pub bytes: Option<u64>,
}

impl Expect {
    pub fn from_call(call: &GhostCall) -> Result<Expect, Problem> {
        if call.expect.is_null() {
            return Ok(Expect::default());
        }
        serde_json::from_value(call.expect.clone()).map_err(|e| Problem::Failed(format!("invalid expectations: {e}")))
    }

    /// Whether this names a state at all. A change that could overwrite or delete something must.
    pub fn says_something(&self) -> bool {
        self.exists.is_some()
            || self.kind.is_some()
            || self.size.is_some()
            || self.modified.is_some()
            || self.sha256.is_some()
    }

    /// Whether `actual` (None: nothing there) is what this expects. `sha256` is the item's hash when one was needed.
    pub fn matches(&self, actual: Option<&Facts>, sha256: Option<&str>) -> bool {
        let Some(a) = actual else {
            return self.exists != Some(true)
                && self.kind.is_none()
                && self.size.is_none()
                && self.modified.is_none()
                && self.sha256.is_none();
        };
        if self.exists == Some(false) {
            return false;
        }
        if self.kind.as_deref().is_some_and(|k| k != a.kind) {
            return false;
        }
        if self.size.is_some_and(|s| s != a.size) {
            return false;
        }
        if self.modified.is_some() && self.modified != a.modified {
            return false;
        }
        if let Some(want) = &self.sha256 {
            if !sha256.is_some_and(|got| got.eq_ignore_ascii_case(want)) {
                return false;
            }
        }
        true
    }
}

/// What a stale answer says is there now.
pub fn actual_json(actual: Option<&Facts>, sha256: Option<&str>) -> Value {
    match actual {
        None => json!({ "exists": false }),
        Some(f) => {
            let mut v = f.json();
            if let Some(h) = sha256 {
                v["sha256"] = json!(h);
            }
            v
        }
    }
}

const EPOCH_DIFF_SECS: i64 = 11_644_473_600;

/// A FILETIME (100 ns units since 1601) as RFC 3339 with all seven decimal places, in UTC:
/// `2026-12-12T08:30:15.1234567Z`. Changes compare this text exactly, so a file written within the same second
/// still counts as changed. `None` for 0 (not set) and times out of range.
pub fn exact_time(ft: i64) -> Option<String> {
    if ft <= 0 {
        return None;
    }
    let secs = ft / 10_000_000 - EPOCH_DIFF_SECS;
    let frac = ft % 10_000_000;
    let t = time::OffsetDateTime::from_unix_timestamp(secs).ok()?;
    if t.year() > 9999 || t.year() < 1 {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        frac
    ))
}

/// The attribute bits technicians recognize, by name.
pub fn attribute_names(attributes: u32) -> Vec<&'static str> {
    const NAMES: [(u32, &str); 13] = [
        (0x1, "read_only"),
        (0x2, "hidden"),
        (0x4, "system"),
        (0x20, "archive"),
        (0x100, "temporary"),
        (0x200, "sparse"),
        (0x800, "compressed"),
        (0x1000, "offline"),
        (0x2000, "not_indexed"),
        (0x4000, "encrypted"),
        (0x8_0000, "pinned"),
        (0x10_0000, "unpinned"),
        (0x40_0000, "cloud_only"),
    ];
    NAMES.iter().filter(|(bit, _)| attributes & bit != 0).map(|(_, n)| *n).collect()
}

/// Whether the content is only in the cloud: reading it would download it (as SYSTEM, from the user's account).
pub fn cloud_only(attributes: u32) -> bool {
    attributes & (0x40_0000 | 0x1000) != 0
}

/// The same for a folder, whose list would be fetched. Anyone can give a folder the "offline" attribute, which says
/// nothing about where its content is.
pub fn cloud_folder(attributes: u32) -> bool {
    attributes & (0x40_0000 | 0x4_0000) != 0
}

/// The FILETIME of a time as [`exact_time`] writes it.
pub fn filetime(text: &str) -> Option<i64> {
    let t = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()?;
    let ticks = t.unix_timestamp_nanos() / 100 + i128::from(EPOCH_DIFF_SECS) * 10_000_000;
    i64::try_from(ticks).ok().filter(|t| *t > 0)
}

/// Now, as a FILETIME.
pub fn now() -> i64 {
    let ticks = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 100 + i128::from(EPOCH_DIFF_SECS) * 10_000_000;
    ticks as i64
}

/// One entry of a folder, as enumerated (before its link target is read).
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    /// The name as the disk has it, when it is not valid text: `name` would not find the item then.
    pub raw: Option<Box<[u16]>>,
    pub folder: bool,
    pub link: bool,
    pub size: u64,
    /// Bytes on the disk, as the folder has it.
    pub allocated: u64,
    /// The file's number on its volume: the same for every name of a file with several (hard links).
    pub id: i64,
    pub modified: i64,
    pub created: i64,
    /// When anything about it last changed, its name and its folder included. 0 where the file system has no such time.
    pub changed: i64,
    pub attributes: u32,
    pub tag: u32,
}

impl Entry {
    /// The name to open it by.
    pub fn units(&self) -> Vec<u16> {
        units(&self.name, self.raw.as_deref())
    }

    pub fn kind(&self) -> &'static str {
        if self.link {
            "link"
        } else if self.folder {
            "folder"
        } else {
            "file"
        }
    }
}

/// The name of an item as the disk has it: `raw`, or `name` when that is all there is to it.
pub fn units(name: &str, raw: Option<&[u16]>) -> Vec<u16> {
    raw.map_or_else(|| name.encode_utf16().collect(), <[u16]>::to_vec)
}

/// `files.list` parameters.
#[derive(Debug, Clone, Deserialize)]
pub struct ListParams {
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub desc: bool,
    #[serde(default)]
    pub q: Option<String>,
}

/// Filters, sorts, and pages enumerated entries; returns the page and how many matched. Folders (and links to
/// folders) come first whatever the order; names compare without case.
pub fn page(mut entries: Vec<Entry>, p: &ListParams) -> (Vec<Entry>, usize) {
    if let Some(q) = p.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let q = q.to_lowercase();
        entries.retain(|e| e.name.to_lowercase().contains(&q));
    }
    let key = |e: &Entry| e.name.to_lowercase();
    let ext = |e: &Entry| {
        e.name
            .rsplit_once('.')
            .filter(|_| !e.folder)
            .map(|(_, x)| x.to_lowercase())
            .unwrap_or_default()
    };
    let sort = p.sort.as_deref().unwrap_or("name");
    entries.sort_by(|a, b| {
        let by = match sort {
            "size" => a.size.cmp(&b.size),
            "modified" => a.modified.cmp(&b.modified),
            "type" => ext(a).cmp(&ext(b)),
            _ => std::cmp::Ordering::Equal,
        }
        .then_with(|| key(a).cmp(&key(b)));
        let by = if p.desc { by.reverse() } else { by };
        b.folder.cmp(&a.folder).then(by)
    });
    let total = entries.len();
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let page = entries.into_iter().skip(p.offset).take(limit).collect();
    (page, total)
}

#[derive(Deserialize)]
struct PathParams {
    path: String,
}

#[derive(Deserialize)]
struct DownloadParams {
    path: String,
    transfer_id: String,
}

#[derive(Deserialize)]
struct RenameParams {
    path: String,
    new_name: String,
}

#[derive(Deserialize)]
struct DeleteParams {
    path: String,
    /// The folder and everything in it (`files.summary` counts confirmed in `expect`).
    #[serde(default)]
    recursive: bool,
}

/// `files.copy` and `files.move`: the item, the folder it goes to, and its name there.
#[derive(Deserialize)]
struct CopyParams {
    path: String,
    to: String,
    name: String,
}

#[derive(Deserialize)]
struct CancelParams {
    op_id: String,
}

#[derive(Deserialize)]
struct ScanParams {
    scan_id: String,
}

/// `files.scan_list` and `files.scan_largest`; the latter reads only `scan_id`, `path`, and `limit`.
#[derive(Debug, Clone, Deserialize)]
pub struct ScanListParams {
    pub scan_id: String,
    /// The scan's own folder when left out.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub sort: Option<String>,
    /// Largest and latest first when left out, names from A to Z.
    #[serde(default)]
    pub desc: Option<bool>,
}

/// `files.empty`: a place, how old an item must be, and when the technician saw what is in it.
#[derive(Debug, Clone, Deserialize)]
pub struct EmptyParams {
    pub path: String,
    pub older_than_hours: u32,
    pub seen_at: String,
}

/// `files.remove_profile`: the folder, and whose it was when the technician saw it.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoveProfileParams {
    pub path: String,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub last_used: Option<String>,
}

#[derive(Deserialize)]
struct UploadParams {
    transfer_id: String,
    path: String,
    size: u64,
    sha256: String,
}

fn params<T: serde::de::DeserializeOwned>(call: &GhostCall) -> Result<T, Problem> {
    ops::params(&call.params).map_err(|o| Problem::Failed(o.error.unwrap_or_default()))
}

/// Runs a Files operation. Changes get a permit; reads never do.
pub fn run(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Outcome {
    let result = dispatch(name, call, permit);
    match result {
        Ok(v) => Outcome::ok(v),
        Err(p) => p.into(),
    }
}

/// Takes a change into the scans' numbers. `whole` is what it made, moved, or took away, which is measured anew with
/// everything below it. A change that did nothing leaves that alone, and only the folder `item` is in is looked at.
#[cfg(windows)]
fn counted(result: &Result<Value, Problem>, whole: &[&LocalPath], item: &LocalPath) {
    let did = matches!(result, Ok(_) | Err(Problem::Partial(..)));
    win::scan::changed(if did { whole } else { &[] }, item);
}

#[cfg(windows)]
fn dispatch(name: &str, call: &GhostCall, permit: Option<&SystemChange>) -> Result<Value, Problem> {
    match name {
        "files.drives" => win::drives(),
        "files.list" => win::list(&params::<ListParams>(call)?),
        "files.properties" => win::properties(&local_path(&params::<PathParams>(call)?.path)?),
        "files.hash" => win::hash(&local_path(&params::<PathParams>(call)?.path)?),
        "files.summary" => win::summary(&local_path(&params::<PathParams>(call)?.path)?),
        "files.jobs" => Ok(jobs::list(call.workspace_id)),
        "files.cancel" => {
            let p: CancelParams = params(call)?;
            Ok(json!({ "op_id": p.op_id, "canceled": jobs::cancel(call.workspace_id, &p.op_id) }))
        }
        "files.scan" => win::scan::start(call.workspace_id, call.generation, &local_path(&params::<PathParams>(call)?.path)?),
        "files.scan_status" => Ok(win::scan::status(call.workspace_id)),
        "files.scan_list" => win::scan::list(call.workspace_id, &params(call)?),
        "files.scan_largest" => win::scan::largest(call.workspace_id, &params(call)?),
        "files.scan_places" => win::scan::places(call.workspace_id, &params::<ScanParams>(call)?.scan_id),
        "files.scan_open" => win::scan::open(call.workspace_id, call.generation, &local_path(&params::<PathParams>(call)?.path)?),
        "files.scan_cancel" => win::scan::cancel(call.workspace_id, &params::<ScanParams>(call)?.scan_id),
        "files.download" => {
            let p: DownloadParams = params(call)?;
            if !super::valid_id(&p.transfer_id) {
                return Err(Problem::Failed("invalid transfer id".into()));
            }
            let target = local_path(&p.path)?;
            let (file, facts, name) = win::open_for_download(&target)?;
            transfer::register_download(call.workspace_id, call.generation, &p.transfer_id, file, facts.size)?;
            Ok(json!({
                "transfer_id": p.transfer_id,
                "path": target.display(),
                "name": name,
                "size": facts.size,
                "modified": facts.modified,
            }))
        }
        "files.create_folder" | "files.rename" | "files.delete" | "files.upload" | "files.copy" | "files.move"
        | "files.empty" | "files.remove_profile" => {
            if permit.is_none() {
                return Err(Problem::Refused("refused: agent is in safe mode".into()));
            }
            let expect = Expect::from_call(call)?;
            // Names the change's own temporary items (`~itkj-<tag>.tmp`).
            let tag = call
                .op_id
                .clone()
                .filter(|id| super::valid_id(id))
                .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
            match name {
                "files.create_folder" => {
                    let target = local_path(&params::<PathParams>(call)?.path)?;
                    let result = win::new_folder(&target);
                    counted(&result, &[&target], &target);
                    result
                }
                "files.rename" => {
                    let p: RenameParams = params(call)?;
                    let target = local_path(&p.path)?;
                    let result = win::rename(&target, &p.new_name, &expect);
                    let made = target.parent().unwrap_or_else(|| target.clone()).child(&p.new_name);
                    counted(&result, &[&target, &made], &target);
                    result
                }
                "files.delete" => {
                    let p: DeleteParams = params(call)?;
                    let target = local_path(&p.path)?;
                    if p.recursive {
                        let job = jobs::start(call.workspace_id, call.op_id.as_deref(), name, &target.display());
                        let result = win::delete_tree(&target, &expect, &job.0);
                        counted(&result, &[&target], &target);
                        result
                    } else {
                        let result = win::delete(&target, &expect);
                        counted(&result, &[&target], &target);
                        result
                    }
                }
                "files.copy" | "files.move" => {
                    let p: CopyParams = params(call)?;
                    let (from, to) = (local_path(&p.path)?, local_path(&p.to)?);
                    let job = jobs::start(call.workspace_id, call.op_id.as_deref(), name, &from.display());
                    let made = to.child(&p.name);
                    if name == "files.copy" {
                        let result = win::copy(&from, &to, &p.name, &expect, &tag, &job.0);
                        counted(&result, &[&made], &made);
                        result
                    } else {
                        let result = win::move_item(&from, &to, &p.name, &expect, &tag, &job.0);
                        counted(&result, &[&from], &from);
                        counted(&result, &[&made], &made);
                        result
                    }
                }
                "files.empty" => {
                    let p: EmptyParams = params(call)?;
                    let target = local_path(&p.path)?;
                    let job = jobs::start(call.workspace_id, call.op_id.as_deref(), name, &target.display());
                    if let Some(held) = win::scan::held(call.workspace_id, &target) {
                        job.0.totals(held.items(), held.size);
                    }
                    let result = win::empty(&target, &p, &expect, &job.0);
                    counted(&result, &[&target], &target);
                    result
                }
                "files.remove_profile" => {
                    let p: RemoveProfileParams = params(call)?;
                    let target = local_path(&p.path)?;
                    let job = jobs::start(call.workspace_id, call.op_id.as_deref(), name, &target.display());
                    if let Some(held) = win::scan::held(call.workspace_id, &target) {
                        job.0.totals(held.items() + 1, held.size);
                    }
                    let result = win::remove_profile(&target, &p, &expect, &job.0);
                    // What could not be deleted is in a folder with another name now, which comes with the one above.
                    counted(&result, &[&target], &target);
                    result
                }
                _ => {
                    let p: UploadParams = params(call)?;
                    let target = local_path(&p.path)?;
                    let staged = transfer::take_staged(call.workspace_id, &p.transfer_id)?;
                    if staged.size != p.size || !staged.sha256.eq_ignore_ascii_case(&p.sha256) {
                        return Err(Problem::Failed(
                            "the staged upload is not the file the server received; nothing was changed".into(),
                        ));
                    }
                    let result = win::place(&staged, &target, &expect, &p.transfer_id);
                    counted(&result, &[], &target);
                    result
                }
            }
        }
        _ => Err(Problem::Refused("unsupported operation".into())),
    }
}

#[cfg(not(windows))]
fn dispatch(_name: &str, _call: &GhostCall, _permit: Option<&SystemChange>) -> Result<Value, Problem> {
    Err(Problem::Failed("this operation needs Windows".into()))
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn entry(name: &str, folder: bool, size: u64, modified: i64) -> Entry {
        Entry {
            raw: None,
            name: name.into(),
            folder,
            link: false,
            size,
            allocated: size,
            id: 0,
            modified,
            created: 0,
            changed: 0,
            attributes: 0,
            tag: 0,
        }
    }

    fn list(sort: &str, desc: bool, q: Option<&str>, offset: usize, limit: usize) -> ListParams {
        ListParams {
            path: r"C:\".into(),
            offset,
            limit: Some(limit),
            sort: Some(sort.into()),
            desc,
            q: q.map(str::to_string),
        }
    }

    fn names(v: &[Entry]) -> Vec<&str> {
        v.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn folders_come_first_and_pages_cut_where_asked() {
        let entries = vec![
            entry("b.txt", false, 30, 3),
            entry("Zeta", true, 0, 1),
            entry("a.log", false, 10, 9),
            entry("alpha", true, 0, 5),
            entry("C.TXT", false, 20, 1),
        ];
        let (p, total) = page(entries.clone(), &list("name", false, None, 0, 100));
        assert_eq!(total, 5);
        assert_eq!(names(&p), ["alpha", "Zeta", "a.log", "b.txt", "C.TXT"]);
        let (p, _) = page(entries.clone(), &list("size", true, None, 0, 100));
        assert_eq!(names(&p), ["Zeta", "alpha", "b.txt", "C.TXT", "a.log"]);
        let (p, _) = page(entries.clone(), &list("modified", false, None, 0, 100));
        assert_eq!(names(&p), ["Zeta", "alpha", "C.TXT", "b.txt", "a.log"]);
        let (p, _) = page(entries.clone(), &list("type", false, None, 0, 100));
        assert_eq!(names(&p), ["alpha", "Zeta", "a.log", "b.txt", "C.TXT"]);
        let (p, total) = page(entries.clone(), &list("name", false, Some("TXT"), 0, 100));
        assert_eq!((names(&p), total), (vec!["b.txt", "C.TXT"], 2));
        let (p, total) = page(entries.clone(), &list("name", false, None, 2, 2));
        assert_eq!((names(&p), total), (vec!["a.log", "b.txt"], 5));
        // A limit is kept between 1 and the most a page may hold.
        let (p, _) = page(entries, &list("name", false, None, 0, 0));
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn exact_times_keep_every_digit() {
        // 2026-12-12T08:30:15Z is Unix 1797064215.
        let ft = (1_797_064_215 + EPOCH_DIFF_SECS) * 10_000_000 + 1_234_567;
        assert_eq!(exact_time(ft).as_deref(), Some("2026-12-12T08:30:15.1234567Z"));
        assert_eq!(exact_time(ft - 1_234_567).as_deref(), Some("2026-12-12T08:30:15.0000000Z"));
        assert_eq!(exact_time(0), None);
        assert_eq!(exact_time(-5), None);
        // And back.
        assert_eq!(filetime("2026-12-12T08:30:15.1234567Z"), Some(ft));
        assert_eq!(filetime("2026-12-12T09:30:15.1234567+01:00"), Some(ft));
        assert_eq!(filetime("yesterday"), None);
        assert!(now() > ft - 1_000 * 86_400 * 10_000_000);
    }

    #[test]
    fn expectations_compare_what_they_name() {
        let file = Facts {
            kind: "file",
            size: 10,
            modified: Some("2026-12-12T08:30:15.1234567Z".into()),
        };
        let seen = Expect {
            kind: Some("file".into()),
            size: Some(10),
            modified: Some("2026-12-12T08:30:15.1234567Z".into()),
            ..Expect::default()
        };
        assert!(seen.matches(Some(&file), None));
        // Written again within the same second: changed.
        let rewritten = Facts {
            modified: Some("2026-12-12T08:30:15.1234568Z".into()),
            ..file.clone()
        };
        assert!(!seen.matches(Some(&rewritten), None));
        assert!(!seen.matches(None, None), "deleted meanwhile");
        let folder = Facts {
            kind: "folder",
            ..file.clone()
        };
        assert!(!seen.matches(Some(&folder), None));

        let absent = Expect {
            exists: Some(false),
            ..Expect::default()
        };
        assert!(absent.matches(None, None));
        assert!(!absent.matches(Some(&file), None), "a file appeared");

        let hashed = Expect {
            sha256: Some("ABCD".into()),
            ..Expect::default()
        };
        assert!(hashed.matches(Some(&file), Some("abcd")));
        assert!(!hashed.matches(Some(&file), Some("abce")));
        assert!(!hashed.matches(Some(&file), None));
        assert!(!Expect::default().says_something());
        assert!(absent.says_something());
        assert_eq!(actual_json(None, None), json!({"exists": false}));
        assert_eq!(actual_json(Some(&file), Some("ab"))["sha256"], "ab");
    }

    #[test]
    fn attributes_read_as_names() {
        assert_eq!(attribute_names(0x1 | 0x2 | 0x20), vec!["read_only", "hidden", "archive"]);
        assert!(cloud_only(0x40_0000));
        assert!(cloud_only(0x1000));
        assert!(!cloud_only(0x8_0000));
    }

    #[test]
    fn path_errors_are_refusals_or_failures() {
        assert!(matches!(local_path(r"\\server\share\x"), Err(Problem::Refused(_))));
        assert!(matches!(local_path(r"\\?\C:\x"), Err(Problem::Refused(_))));
        assert!(matches!(local_path(r"C:\a\..\b"), Err(Problem::Failed(_))));
        assert!(local_path(r"C:\Users").is_ok());
    }
}
