//! The file library and the IT folder (protocol section 15).
//!
//! Technicians upload files to the server; the policy lists the ones a device keeps, and script jobs name the ones
//! they use. The agent keeps them in `<IT folder>\Library` (or unpacks an archive into a folder of its own), in
//! folders only SYSTEM and Administrators can change, and checks each file against the SHA-256 the server recorded
//! right before a script uses it, holding it so nothing can change it while the script runs.
//!
//! - [`rules`]: what is accepted (folders, names, entries, archive paths). Text only.
//! - [`manifest`]: what was placed (in the data folder) and the sync decisions.
//! - [`archive`]: checking and unpacking archives.
//! - `download`: authenticated, resumable downloads.
//! - `disk`: the folders, placing, and checking on Windows.
//!
//! Nothing happens while the device is not approved or the agent is in safe mode.

pub mod archive;
#[cfg(windows)]
mod disk;
#[cfg(not(windows))]
#[path = "disk_other.rs"]
mod disk;
mod download;
pub mod manifest;
pub mod rules;
#[cfg(all(test, windows))]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kajigger_common::paths::Paths;
use kajigger_common::protocol::{
    Event, EventKind, LibraryFetchPayload, LibraryFileEntry, ScriptLibraryFile, Section, Severity, SAFE_MODE_REFUSAL,
};
use kajigger_common::timefmt::now_rfc3339;
use serde_json::{json, Value};
use tokio::sync::{Notify, Semaphore};

use crate::core::Core;
use crate::jobs::output::Outcome;
use crate::jobs::{JobCtx, JobResult};
use crate::platform::DirAcl;
use crate::safety::SystemChange;
use manifest::{Manifest, Placed};
use rules::{Kind, Places, Target, LIBRARY_DIR};

/// A download or an unpack never leaves the drive with less than this free.
pub const MIN_FREE: u64 = 2 * 1024 * 1024 * 1024;
/// Downloads after a policy change start after a random delay of up to this.
const MAX_DELAY: Duration = Duration::from_secs(600);
/// Quick checks (size, last write time, file ID) and the folder rules: hourly.
const QUICK_EVERY: Duration = Duration::from_secs(3600);
/// Full checks (SHA-256): daily.
const FULL_EVERY: Duration = Duration::from_secs(24 * 3600);
/// At most this many library downloads at a time.
const PARALLEL_DOWNLOADS: usize = 2;
/// Most files one `library_fetch` may name.
const MAX_FETCH_FILES: usize = 100;
/// `writable_by_others` and `foreign` lengths (section 15.6).
const MAX_WRITABLE: usize = 20;
const MAX_FOREIGN: usize = 50;

/// Where images configurations name are kept, in `Library` (protocol section 16.11).
pub const CONFIG_DIR: &str = ".configurations";

/// The library images the policy's configurations name (16.11), once per file.
pub fn config_images(config: &kajigger_common::policy::PolicyConfig) -> Vec<LibraryFileEntry> {
    let kajigger_common::configs::Section::Present(section) = &config.configurations else {
        return Vec::new();
    };
    let mut out: Vec<LibraryFileEntry> = Vec::new();
    // A report-only item fetches nothing (16.38).
    for item in section.items.iter().filter(|i| !i.report) {
        let Ok(kajigger_common::configs::ConfigBody::Wallpaper(w)) = &item.body else { continue };
        let images = w.desktop.iter().map(|d| &d.file).chain(w.lock_screen.iter());
        for img in images {
            if out.iter().any(|e| e.file_id == img.file_id) {
                continue;
            }
            out.push(LibraryFileEntry {
                file_id: img.file_id,
                version_id: img.version_id,
                name: img.name.clone(),
                sha256: img.sha256.clone(),
                size: img.size,
                hidden: false,
                unpack: "none".into(),
                path: None,
            });
        }
    }
    out
}

/// Where configuration images go: `Library\.configurations\<version_id><extension>`, or nowhere when the policy's
/// own files already keep that version (the configuration uses that copy). A file the policy keeps in another version
/// fails.
pub fn config_targets(
    images: &[LibraryFileEntry],
    it_folder: &Path,
    policy_targets: &[Target],
) -> (Vec<Target>, Vec<(LibraryFileEntry, String)>) {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for img in images {
        if let Some(t) = policy_targets.iter().find(|t| t.entry.file_id == img.file_id) {
            if t.entry.version_id != img.version_id || t.kind != Kind::File {
                failed.push((img.clone(), "the file library keeps this file in another form or version".into()));
            }
            continue;
        }
        if !kajigger_common::validate::is_sha256_hex(&img.sha256) || img.file_id <= 0 || img.version_id <= 0 {
            failed.push((img.clone(), "the image entry is not valid".into()));
            continue;
        }
        let ext = img.name.rfind('.').map(|i| img.name[i..].to_ascii_lowercase()).unwrap_or_default();
        if ![".jpg", ".jpeg", ".png", ".bmp"].contains(&ext.as_str()) {
            failed.push((img.clone(), "the image is not a .jpg, .jpeg, .png, or .bmp file".into()));
            continue;
        }
        let mut entry = img.clone();
        entry.sha256 = entry.sha256.to_ascii_lowercase();
        let path = it_folder.join(LIBRARY_DIR).join(CONFIG_DIR).join(format!("{}{ext}", img.version_id));
        ok.push(Target {
            entry,
            kind: Kind::File,
            path,
        });
    }
    (ok, failed)
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Length and SHA-256 of a file.
pub fn sha256_of_path(path: &Path) -> std::io::Result<(u64, String)> {
    let file = std::fs::File::open(path)?;
    hash_reader(file)
}

fn hash_reader(mut reader: impl std::io::Read) -> std::io::Result<(u64, String)> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, hex(&hasher.finalize())))
}

/// Where the manifest is kept.
pub fn manifest_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join("library.json")
}

/// A file's state for the inventory while it is not simply present.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileState {
    version_id: i64,
    name: String,
    path: String,
    state: &'static str,
    error: String,
}

/// What the library knows right now, besides the manifest.
#[derive(Debug, Default)]
struct Status {
    configured: String,
    /// The IT folder, expanded (also when it has a problem).
    expanded: Option<PathBuf>,
    /// Set while the IT folder is usable.
    usable: Option<PathBuf>,
    problem: Option<String>,
    /// A configurations pass asked for its images before the folder was looked at ([`Library::image_states`]).
    asked_too_early: bool,
    writable_by_others: Vec<String>,
    foreign: Vec<String>,
    files: BTreeMap<i64, FileState>,
    /// The policy version whose downloads wait, and until when.
    delay: Option<(u64, tokio::time::Instant)>,
}

impl Status {
    /// Whether it is known if the IT folder can be used: after a start, not before the first round looked at it.
    fn knows_folder(&self) -> bool {
        self.usable.is_some() || self.problem.is_some()
    }
}

/// The file library of the running agent.
pub struct Library {
    manifest_path: PathBuf,
    manifest: Mutex<Manifest>,
    status: Mutex<Status>,
    /// Files running jobs hold, with how many jobs hold each.
    in_use: Mutex<BTreeMap<i64, usize>>,
    /// Signaled when a job lets go of its files.
    released: Notify,
    /// Signaled when it is known whether the IT folder can be used.
    folder_looked_at: Notify,
    downloads: Semaphore,
    file_locks: Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>,
    /// Setting up or moving the IT folder (write) against placing and checking files (read).
    folder_lock: tokio::sync::RwLock<()>,
}

/// Library files a job checked and holds until it ends, with the environment variables they give the script.
pub struct JobFiles {
    pub env: Vec<(String, String)>,
    pub lines: Vec<String>,
    _held: Vec<disk::Held>,
    _in_use: InUse,
}

/// Counts files as held by a job until it is dropped.
struct InUse {
    library: Arc<Library>,
    ids: Vec<i64>,
}

impl InUse {
    fn add(&mut self, file_id: i64) {
        *self.library.lock_in_use().entry(file_id).or_insert(0) += 1;
        self.ids.push(file_id);
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        {
            let mut in_use = self.library.lock_in_use();
            for id in &self.ids {
                if let Some(n) = in_use.get_mut(id) {
                    *n -= 1;
                    if *n == 0 {
                        in_use.remove(id);
                    }
                }
            }
        }
        self.library.released.notify_waiters();
    }
}

/// How an entry is described in events and inventory.
fn entry_data(action: &str, file: Option<(i64, i64, &str, &Path)>, detail: &str) -> Value {
    let mut data = json!({ "action": action, "detail": detail });
    if let Some((file_id, version_id, name, path)) = file {
        data["file_id"] = json!(file_id);
        data["version_id"] = json!(version_id);
        data["name"] = json!(name);
        data["path"] = json!(path.to_string_lossy());
    }
    data
}

fn library_event(core: &Core, severity: Severity, message: String, data: Value) {
    core.emit_event(Event::other(EventKind::Library, severity, message, data));
}

fn target_of_record(p: &Placed) -> LibraryFileEntry {
    LibraryFileEntry {
        file_id: p.file_id,
        version_id: p.version_id,
        name: p.name.clone(),
        sha256: p.sha256.clone(),
        size: p.size,
        hidden: p.hidden,
        unpack: match p.kind {
            Kind::File => "none",
            Kind::LibraryFolder => "library",
            Kind::Folder => "folder",
        }
        .to_string(),
        path: p.configured_path.clone(),
    }
}

/// Runs blocking file work on a blocking thread.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("the work stopped unexpectedly: {e}"))
}

impl Library {
    pub fn new(paths: &Paths) -> Library {
        let manifest_path = manifest_file(paths);
        Library {
            manifest: Mutex::new(Manifest::load(&manifest_path)),
            manifest_path,
            status: Mutex::new(Status::default()),
            in_use: Mutex::new(BTreeMap::new()),
            released: Notify::new(),
            folder_looked_at: Notify::new(),
            downloads: Semaphore::new(PARALLEL_DOWNLOADS),
            file_locks: Mutex::new(HashMap::new()),
            folder_lock: tokio::sync::RwLock::new(()),
        }
    }

    fn lock_manifest(&self) -> std::sync::MutexGuard<'_, Manifest> {
        self.manifest.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_in_use(&self) -> std::sync::MutexGuard<'_, BTreeMap<i64, usize>> {
        self.in_use.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes the manifest and saves it.
    fn change<T>(&self, f: impl FnOnce(&mut Manifest) -> T) -> T {
        let mut m = self.lock_manifest();
        let result = f(&mut m);
        if let Err(e) = m.save(&self.manifest_path) {
            log::error!(target: "library", "could not save {}: {e}", self.manifest_path.display());
        }
        result
    }

    fn file_lock(&self, file_id: i64) -> Arc<tokio::sync::Mutex<()>> {
        self.file_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(file_id)
            .or_default()
            .clone()
    }

    fn in_use_ids(&self) -> BTreeSet<i64> {
        self.lock_in_use().keys().copied().collect()
    }

    fn set_state(&self, entry: &LibraryFileEntry, path: &Path, state: &'static str, error: &str) {
        self.lock_status().files.insert(
            entry.file_id,
            FileState {
                version_id: entry.version_id,
                name: entry.name.clone(),
                path: path.to_string_lossy().into_owned(),
                state,
                error: error.to_string(),
            },
        );
    }

    fn clear_state(&self, file_id: i64) {
        self.lock_status().files.remove(&file_id);
    }

    /// Waits until it is known whether the IT folder can be used, at most `limit`.
    pub async fn folder_known(&self, limit: Duration) {
        let known = async {
            loop {
                let looked_at = self.folder_looked_at.notified();
                tokio::pin!(looked_at);
                looked_at.as_mut().enable();
                if self.lock_status().knows_folder() {
                    return;
                }
                looked_at.await;
            }
        };
        let _ = tokio::time::timeout(limit, known).await;
    }

    /// The state of each configuration image (16.11) of this policy, by version.
    pub fn image_states(&self, config: &kajigger_common::policy::PolicyConfig) -> crate::configs::desires::Files {
        use crate::configs::desires::FileState as S;
        let images = config_images(config);
        let mut out = crate::configs::desires::Files::new();
        if images.is_empty() {
            return out;
        }
        let manifest = self.lock_manifest().clone();
        let mut status = self.lock_status();
        let looked_at = status.knows_folder();
        status.asked_too_early |= !looked_at && config.library.is_some();
        let problem = if config.library.is_none() {
            Some("the file library is not set up for this device".to_string())
        } else if status.usable.is_none() {
            status.problem.clone()
        } else {
            None
        };
        for img in images {
            let state = if let Some(p) = &problem {
                S::Failed(format!("the file library cannot place files on this device: {p}"))
            } else if !looked_at {
                S::Waiting
            } else if let Some(placed) = manifest.get(img.file_id).filter(|p| p.version_id == img.version_id) {
                S::Present(placed.path.to_string_lossy().into_owned())
            } else {
                match status.files.get(&img.file_id) {
                    Some(f) if f.version_id == img.version_id && f.state == "failed" => S::Failed(f.error.clone()),
                    _ => S::Waiting,
                }
            };
            out.insert(img.version_id, state);
        }
        out
    }

    /// The IT folder while it is usable.
    pub fn usable_folder(&self) -> Option<PathBuf> {
        self.lock_status().usable.clone()
    }

    /// `ITKJ_IT_FOLDER` and `ITKJ_LIBRARY` for every script job, while the IT folder is usable.
    pub fn script_env(&self) -> Vec<(String, String)> {
        match self.usable_folder() {
            Some(it) => vec![
                ("ITKJ_IT_FOLDER".to_string(), it.to_string_lossy().into_owned()),
                (
                    "ITKJ_LIBRARY".to_string(),
                    it.join(LIBRARY_DIR).to_string_lossy().into_owned(),
                ),
            ],
            None => Vec::new(),
        }
    }

    // ------------------------------------------------------------------------------------------- the IT folder

    fn folder_problem(&self, core: &Core, configured: &str, expanded: Option<PathBuf>, why: String) {
        {
            let mut status = self.lock_status();
            status.configured = configured.to_string();
            status.expanded = expanded.clone();
            status.usable = None;
            status.problem = Some(why.clone());
        }
        self.folder_looked_at.notify_waiters();
        let report = self.change(|m| {
            let new = m.folder_problem_reported.as_deref() != Some(why.as_str());
            m.folder_problem_reported = Some(why.clone());
            new
        });
        log::error!(target: "library", "the IT folder cannot be used: {why}");
        if report {
            let mut data = entry_data("folder_problem", None, &why);
            data["path"] = json!(expanded.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default());
            library_event(
                core,
                Severity::Error,
                format!("The IT folder cannot be used: {why}. No library file is placed until it can."),
                data,
            );
        }
    }

    /// Makes the IT folder `configured` usable (section 15.1): expanded and checked, created or adopted with its
    /// rules, `Library` in it, the rules set back when they changed, and the library's files moved when the folder
    /// changed. On a problem nothing is placed until it is solved.
    async fn setup_folder(&self, core: &Core, configured: &str) -> Result<PathBuf, String> {
        let _folder = self.folder_lock.write().await;
        let places = Places::system(&core.paths.data_dir);
        let it = match rules::expand_folder(configured, &places, true) {
            Ok(it) => it,
            Err(why) => {
                self.folder_problem(core, configured, None, why.clone());
                return Err(why);
            }
        };
        let vendor = places.is_vendor_dir(&it);
        let previous = self.lock_manifest().folder.clone();
        let known = previous
            .as_ref()
            .is_some_and(|p| rules::same_path(&p.to_string_lossy(), &it.to_string_lossy()));
        if previous.is_some() && !known && !self.lock_in_use().is_empty() {
            // Files of the library are held by running jobs and cannot move now; the move happens when they let go.
            if let Some(current) = self.usable_folder() {
                log::info!(target: "library", "the IT folder moves to {} when the running jobs let go of their library files", it.display());
                return Ok(current);
            }
        }
        let target = it.clone();
        let made = blocking(move || {
            // The vendor folder is the agent's own: the service locks it at every start and refuses to start when it
            // is not trustworthy, so it is never set aside here.
            let outer = disk::make_folder(&target, DirAcl::PublicRead, !vendor)?;
            let inner = disk::make_folder(&target.join(LIBRARY_DIR), DirAcl::PublicRead, true)?;
            Ok::<_, String>((outer, inner))
        })
        .await
        .and_then(|r| r);
        let (outer, inner) = match made {
            Ok(m) => m,
            Err(why) => {
                self.folder_problem(core, configured, Some(it.clone()), why.clone());
                return Err(why);
            }
        };
        for (made, what) in [(&outer, "The IT folder"), (&inner, "Library in the IT folder")] {
            if let Some((was, now)) = &made.set_aside {
                library_event(
                    core,
                    Severity::Warning,
                    format!(
                        "{what} at {} belonged to a standard user; it was renamed to {} and a new one was made.",
                        was.display(),
                        now.display()
                    ),
                    entry_data("folder_set_aside", None, &format!("renamed to {}", now.display())),
                );
            }
            if made.rules_set && known {
                library_event(
                    core,
                    Severity::Warning,
                    format!("The owner or permissions of {what} had changed and were set back."),
                    entry_data("folder_fixed", None, &format!("{what} was set back")),
                );
            } else if made.rules_set {
                log::info!(target: "library", "{what} was there already and was adopted: its permissions were set");
            }
        }
        self.change(|m| {
            for dir in outer.created.iter().chain(&inner.created) {
                if !m.created.iter().any(|c| c == dir) {
                    m.created.push(dir.clone());
                }
            }
            m.folder_problem_reported = None;
        });
        if let Some(old) = previous.filter(|_| !known) {
            self.move_files(core, &old, &it).await;
        }
        self.change(|m| {
            m.folder = Some(it.clone());
            m.configured = configured.to_string();
        });
        {
            let mut status = self.lock_status();
            status.configured = configured.to_string();
            status.expanded = Some(it.clone());
            status.usable = Some(it.clone());
            status.problem = None;
        }
        self.folder_looked_at.notify_waiters();
        Ok(it)
    }

    /// The IT folder changed: the library's files in the old `Library` move to the new one (each checked again on
    /// arrival; a file that does not arrive whole is downloaded again by the next round), then the old `Library` is
    /// deleted. The rest of the old folder stays as it is.
    async fn move_files(&self, core: &Core, old: &Path, new: &Path) {
        let old_library = old.join(LIBRARY_DIR);
        let new_library = new.join(LIBRARY_DIR);
        let records: Vec<Placed> = self
            .lock_manifest()
            .files
            .iter()
            .filter(|p| p.kind != Kind::Folder)
            .cloned()
            .collect();
        let mut moved = 0usize;
        for record in records {
            let Some(name) = record.path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            let to = new_library.join(&name);
            let from = record.path.clone();
            let kind = record.kind;
            let (sha, size, unpacked) = (record.sha256.clone(), record.size, record.unpacked.clone());
            let target = to.clone();
            let arrived = blocking(move || {
                disk::rename(&from, &target).map_err(|e| e.to_string())?;
                if kind == Kind::File {
                    disk::check_file(&target, size, &sha).map(drop)?;
                } else {
                    for u in &unpacked {
                        disk::check_file(&target.join(&u.rel), u.size, &u.sha256).map(drop)?;
                    }
                }
                Ok::<_, String>(())
            })
            .await
            .and_then(|r| r);
            self.change(|m| match arrived {
                Ok(()) => {
                    if let Some(p) = m.get_mut(record.file_id) {
                        p.path = to.clone();
                        p.checked_at = Some(now_rfc3339());
                    }
                    moved += 1;
                }
                Err(e) => {
                    log::warn!(target: "library", "{} did not move to the new IT folder ({e}); it is placed again", record.name);
                    m.remove(record.file_id);
                }
            });
        }
        let left = blocking(move || disk::delete_now_or_later(&old_library))
            .await
            .ok()
            .flatten();
        if let Some(left) = left {
            self.change(|m| m.leftovers.push(left));
        }
        library_event(
            core,
            Severity::Info,
            format!(
                "The IT folder changed from {} to {}; {moved} library files moved. The rest of the old folder stayed as \
                 it is.",
                old.display(),
                new.display()
            ),
            entry_data(
                "folder_moved",
                None,
                &format!("from {} to {}; the old folder's other content stayed", old.display(), new.display()),
            ),
        );
    }

    /// The IT folder for a job: the usable one, or made usable now from the policy (a job can arrive before the first
    /// sync round).
    async fn folder_for_job(&self, core: &Core) -> Result<PathBuf, String> {
        if let Some(it) = self.usable_folder() {
            return Ok(it);
        }
        let configured = match core.policy().config.library.as_ref() {
            Some(l) => l.folder.clone(),
            None => {
                let m = self.lock_manifest();
                if m.configured.is_empty() {
                    return Err("the server has not sent the IT folder yet".to_string());
                }
                m.configured.clone()
            }
        };
        self.setup_folder(core, &configured).await
    }

    // ----------------------------------------------------------------------------------------------- placing

    /// Makes sure the target is in place at its version, downloading it when it is not. `for_job` jobs go at once;
    /// a file another job holds at another version cannot be replaced.
    async fn ensure(&self, core: &Core, target: &Target, for_job: bool) -> Result<(), String> {
        let lock = self.file_lock(target.entry.file_id);
        let _file = lock.lock().await;
        let _folder = self.folder_lock.read().await;
        if self
            .lock_manifest()
            .get(target.entry.file_id)
            .is_some_and(|p| p.matches(target))
        {
            return Ok(());
        }
        let holders = self.lock_in_use().get(&target.entry.file_id).copied().unwrap_or(0);
        if holders > usize::from(for_job) && self.lock_manifest().get(target.entry.file_id).is_some() {
            return Err("another job is using the version that is in place; it is replaced when that job ends".into());
        }
        // Records of other files whose place this one takes go first, unless the policy still keeps them there.
        let in_the_way: Vec<Placed> = self
            .lock_manifest()
            .files
            .iter()
            .filter(|p| manifest::in_the_way(p, target))
            .cloned()
            .collect();
        let kept: BTreeSet<i64> = core
            .policy()
            .config
            .library
            .as_ref()
            .map(|l| l.files.iter().map(|f| f.file_id).collect())
            .unwrap_or_default();
        for other in in_the_way {
            if self.lock_in_use().contains_key(&other.file_id) || kept.contains(&other.file_id) {
                return Err(format!("{} already has that place", other.name));
            }
            self.remove_record(&other).await;
        }
        let placed = self.place(core, target).await;
        if placed.is_err() {
            self.clear_state(target.entry.file_id);
        }
        placed
    }

    /// Downloads and places a target (the caller holds its file lock and the folder lock).
    async fn place(&self, core: &Core, target: &Target) -> Result<(), String> {
        let entry = &target.entry;
        let it = self
            .usable_folder()
            .ok_or_else(|| "the IT folder cannot be used".to_string())?;
        let library = it.join(LIBRARY_DIR);
        let dest = target.path.clone();
        let kind = target.kind;
        let staging = {
            let library = library.clone();
            let dest = dest.clone();
            let made = blocking(move || {
                let staging = disk::make_staging(&library)?;
                let mut created = Vec::new();
                // Configuration images (16.11) have a folder of their own in `Library`, readable like it.
                if let Some(parent) = dest.parent().filter(|p| !rules::same_path(&p.to_string_lossy(), &library.to_string_lossy())) {
                    if kind == Kind::File && rules::same_path(&parent.to_string_lossy(), &library.join(CONFIG_DIR).to_string_lossy()) {
                        created = disk::make_folder(parent, DirAcl::PublicRead, true)?.created;
                    }
                }
                if kind == Kind::Folder {
                    let mut made = disk::Made::default();
                    disk::make_parents(&dest, &mut made)?;
                    created = made.created;
                    if let Some(parent) = dest.parent() {
                        crate::platform::check_trusted_folder(parent).map_err(|e| e.to_string())?;
                    }
                }
                Ok::<_, String>((staging, created))
            })
            .await??;
            if !made.1.is_empty() {
                self.change(|m| m.created.extend(made.1.iter().cloned()));
            }
            made.0
        };
        let part = staging.join(format!("v{}.part", entry.version_id));
        let have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0).min(entry.size);
        let free = disk::free_space(&staging).map_err(|e| format!("the free space cannot be read: {e}"))?;
        if free < (entry.size - have).saturating_add(MIN_FREE) {
            return Err("downloading it would leave less than 2 GiB free on the drive".to_string());
        }
        self.set_state(entry, &dest, "downloading", "");
        let config = core.config();
        let key = config
            .device_key
            .clone()
            .ok_or_else(|| "the device is not enrolled".to_string())?;
        let url = reqwest::Url::parse(&config.server.agent_endpoint(&format!("/library/{}", entry.version_id)))
            .map_err(|e| format!("the download address is not valid: {e}"))?;
        {
            let _permit = self
                .downloads
                .acquire()
                .await
                .map_err(|_| "the agent is stopping".to_string())?;
            let request = download::Request {
                http: &core.http,
                url,
                device_key: key.expose(),
                size: entry.size,
                sha256: &entry.sha256,
            };
            download::fetch(&request, &part, &core.stop)
                .await
                .map_err(|e| e.reason)?;
        }
        let previous = self.lock_manifest().get(entry.file_id).cloned();
        let same_place = previous
            .as_ref()
            .is_some_and(|p| rules::same_path(&p.path.to_string_lossy(), &dest.to_string_lossy()));
        let ours = same_place && previous.as_ref().is_some_and(|p| p.kind == kind);
        if let Some(p) = previous.as_ref().filter(|_| same_place && !ours) {
            // The same file changed between a plain file and an archive: what the library put there goes first.
            let (path, folder) = (p.path.clone(), p.kind.is_archive());
            if let Some(left) = blocking(move || disk::set_aside_and_delete(&path, folder)).await?? {
                self.change(|m| m.leftovers.push(left));
            }
        }
        let (hidden, stop) = (entry.hidden, core.stop.clone());
        let (part_for_place, dest_for_place) = (part.clone(), dest.clone());
        let placed = blocking(move || match kind {
            Kind::File => disk::place_file(&part_for_place, &dest_for_place, hidden, ours),
            _ => disk::place_archive(&part_for_place, &dest_for_place, hidden, ours, MIN_FREE, &|| {
                stop.is_canceled()
            }),
        })
        .await?;
        // On a failure the checked download stays in `.staging` for the next attempt; the round deletes it once no
        // file wants that version.
        let placed = placed?;
        let now = now_rfc3339();
        let record = Placed {
            file_id: entry.file_id,
            version_id: entry.version_id,
            name: entry.name.clone(),
            sha256: entry.sha256.to_ascii_lowercase(),
            size: entry.size,
            hidden: entry.hidden,
            kind,
            configured_path: if kind == Kind::Folder { entry.path.clone() } else { None },
            path: dest.clone(),
            stamp: placed.stamp,
            unpacked: placed.unpacked,
            placed_at: now.clone(),
            checked_at: Some(now.clone()),
            hashed_at: Some(now),
            last_used_at: previous.as_ref().and_then(|p| p.last_used_at.clone()),
        };
        self.change(|m| {
            m.put(record);
            if let Some(left) = placed.leftover {
                m.leftovers.push(left);
            }
            m.failures_reported
                .remove(&format!("{}:{}", entry.file_id, entry.version_id));
        });
        // The previous version at another place goes.
        if let Some(previous) = previous.filter(|_| !same_place) {
            let path = previous.path.clone();
            let folder = previous.kind.is_archive();
            if let Ok(Ok(Some(left))) = blocking(move || disk::set_aside_and_delete(&path, folder)).await {
                self.change(|m| m.leftovers.push(left));
            }
        }
        self.clear_state(entry.file_id);
        log::info!(target: "library", "{} version {} is in place at {}", entry.name, entry.version_id, dest.display());
        Ok(())
    }

    /// Deletes a record's file or folder and forgets it.
    async fn remove_record(&self, record: &Placed) {
        let path = record.path.clone();
        let folder = record.kind.is_archive();
        let left = blocking(move || disk::set_aside_and_delete(&path, folder)).await;
        let id = record.file_id;
        self.change(|m| {
            m.remove(id);
            if let Ok(Ok(Some(left))) = left {
                m.leftovers.push(left);
            }
        });
        log::info!(target: "library", "{} is no longer kept and was deleted", record.name);
    }

    /// Checks a placed target before use (section 15.5) and returns the handles that hold its files.
    async fn check(&self, target: &Target) -> Result<Vec<disk::Held>, String> {
        let _folder = self.folder_lock.read().await;
        let record = self
            .lock_manifest()
            .get(target.entry.file_id)
            .filter(|p| p.matches(target))
            .cloned()
            .ok_or_else(|| "it is not in place".to_string())?;
        let it = self
            .usable_folder()
            .ok_or_else(|| "the IT folder cannot be used".to_string())?;
        let checked = blocking(move || check_record(&it, &record)).await??;
        let now = now_rfc3339();
        self.change(|m| {
            if let Some(p) = m.get_mut(target.entry.file_id) {
                p.checked_at = Some(now.clone());
                p.hashed_at = Some(now.clone());
            }
        });
        Ok(checked)
    }

    /// A file that failed a check is set aside and placed again (downloaded), and reported.
    async fn replace(&self, core: &Core, target: &Target, why: &str) -> Result<(), String> {
        let lock = self.file_lock(target.entry.file_id);
        let _file = lock.lock().await;
        let _folder = self.folder_lock.read().await;
        let record = self.lock_manifest().get(target.entry.file_id).cloned();
        if let Some(record) = record {
            let path = record.path.clone();
            let folder = record.kind.is_archive();
            let left = blocking(move || disk::set_aside_and_delete(&path, folder)).await??;
            self.change(|m| {
                m.remove(record.file_id);
                if let Some(left) = left {
                    m.leftovers.push(left);
                }
            });
        }
        if let Err(e) = self.place(core, target).await {
            self.clear_state(target.entry.file_id);
            return Err(e);
        }
        library_event(
            core,
            Severity::Warning,
            format!(
                "{} was changed or missing on the device ({why}); the agent placed it again.",
                target.entry.name
            ),
            entry_data(
                "replaced",
                Some((
                    target.entry.file_id,
                    target.entry.version_id,
                    &target.entry.name,
                    &target.path,
                )),
                why,
            ),
        );
        Ok(())
    }

    // ------------------------------------------------------------------------------------------------- jobs

    /// Places and checks the library files a job names (section 15.3) and holds them until the returned value is
    /// dropped. The error names the file and the reason.
    pub async fn prepare(
        self: &Arc<Self>,
        core: &Core,
        files: &[(Option<String>, LibraryFileEntry)],
    ) -> Result<JobFiles, String> {
        let mut in_use = InUse {
            library: self.clone(),
            ids: Vec::new(),
        };
        let mut held = Vec::new();
        let mut env = Vec::new();
        let mut lines = Vec::new();
        let it = match self.folder_for_job(core).await {
            Ok(it) => it,
            Err(why) => {
                let name = files.first().map(|(_, e)| e.name.as_str()).unwrap_or("the file");
                return Err(format!(
                    "{name} could not be placed: the IT folder cannot be used: {why}"
                ));
            }
        };
        let places = Places::system(&core.paths.data_dir);
        for (variable, entry) in files {
            let target =
                rules::target(entry, &it, &places).map_err(|e| format!("{} could not be placed: {e}", entry.name))?;
            in_use.add(entry.file_id);
            self.ensure(core, &target, true)
                .await
                .map_err(|e| format!("{} could not be placed: {e}", entry.name))?;
            let handles = match self.check(&target).await {
                Ok(h) => h,
                Err(first) => {
                    log::warn!(target: "library", "{} failed its check ({first}); it is placed again", entry.name);
                    self.replace(core, &target, &first).await.map_err(|e| {
                        format!(
                            "{} could not be checked: {first}; placing it again failed: {e}",
                            entry.name
                        )
                    })?;
                    self.check(&target)
                        .await
                        .map_err(|e| format!("{} could not be checked: {e}", entry.name))?
                }
            };
            held.extend(handles);
            let now = now_rfc3339();
            self.change(|m| m.note_use(entry.file_id, &now));
            let path = target.path.to_string_lossy().into_owned();
            let short: String = target.entry.sha256.chars().take(8).collect();
            let label = variable.as_deref().unwrap_or(&entry.name);
            lines.push(format!(
                "{label}: {path} (version {}, SHA-256 {short}...) checked",
                entry.version_id
            ));
            if let Some(variable) = variable {
                env.push((variable.clone(), path));
            }
        }
        Ok(JobFiles {
            env,
            lines,
            _held: held,
            _in_use: in_use,
        })
    }

    // ----------------------------------------------------------------------------------------------- upkeep

    /// One sync round (section 15.2): the folder, the policy's files, removals, checks. Returns when the next round
    /// is due at the latest.
    async fn round(&self, core: &Core, schedule: &mut Schedule) -> Duration {
        let mut next = QUICK_EVERY;
        let policy = core.policy();
        let Some(section) = policy.config.library.clone() else {
            return next;
        };
        let problem = self.lock_status().problem.clone();
        let folder = self.setup_folder(core, &section.folder).await;
        let changed = {
            let mut status = self.lock_status();
            std::mem::take(&mut status.asked_too_early) || status.problem != problem
        };
        if changed && !config_images(&policy.config).is_empty() {
            // What a configurations pass found out about its images does not hold any more.
            core.configs.wake();
        }
        if folder.is_err() {
            core.send_inventory(&[Section::Library]).await;
            return next;
        }
        let Some(it) = self.usable_folder() else { return next };
        let places = Places::system(&core.paths.data_dir);
        let (mut targets, mut refused) = rules::targets(&section.files, &it, &places);
        // Configuration images (16.11): kept like the policy's files, but placed without the random delay.
        let (config, config_refused) = config_targets(&config_images(&policy.config), &it, &targets);
        let config_ids: BTreeSet<i64> = config.iter().map(|t| t.entry.file_id).collect();
        targets.extend(config);
        refused.extend(config_refused);
        let mut changed = false;
        for (entry, why) in &refused {
            self.failed(core, entry, &PathBuf::new(), why);
        }
        let now = time::OffsetDateTime::now_utc();
        let plan = manifest::plan(&targets, &self.lock_manifest(), &self.in_use_ids(), now);

        // Files no longer kept.
        for id in &plan.remove {
            let record = self.lock_manifest().get(*id).cloned();
            if let Some(record) = record {
                let lock = self.file_lock(*id);
                let _file = lock.lock().await;
                self.remove_record(&record).await;
                self.clear_state(*id);
                changed = true;
            }
        }
        {
            let mut status = self.lock_status();
            let wanted: BTreeSet<i64> = targets.iter().map(|t| t.entry.file_id).collect();
            status.files.retain(|id, s| {
                wanted.contains(id) || (s.state == "failed" && refused.iter().any(|(e, _)| e.file_id == *id))
            });
        }

        // Every hour each file in place is checked quickly, and once a day by its SHA-256.
        let quick = schedule.quick_due();
        if quick {
            let kept: Vec<i64> = plan.check.iter().chain(&plan.kept_for_jobs).copied().collect();
            for id in kept {
                if self.lock_in_use().contains_key(&id) {
                    continue;
                }
                let Some(record) = self.lock_manifest().get(id).cloned() else {
                    continue;
                };
                let full = record
                    .hashed_at
                    .as_deref()
                    .and_then(kajigger_common::timefmt::parse_rfc3339)
                    .is_none_or(|at| {
                        kajigger_common::timefmt::period_passed(
                            at,
                            now,
                            time::Duration::seconds(FULL_EVERY.as_secs() as i64),
                        )
                    });
                let target = targets
                    .iter()
                    .find(|t| t.entry.file_id == id)
                    .cloned()
                    .or_else(|| rules::target(&target_of_record(&record), &it, &places).ok());
                let Some(target) = target else { continue };
                let it2 = it.clone();
                let r = record.clone();
                let result = blocking(move || {
                    if full {
                        check_record(&it2, &r).map(drop)
                    } else {
                        quick_check(&r)
                    }
                })
                .await;
                match result.and_then(|r| r) {
                    Ok(()) => {
                        let now = now_rfc3339();
                        self.change(|m| {
                            if let Some(p) = m.get_mut(id) {
                                p.checked_at = Some(now.clone());
                                if full {
                                    p.hashed_at = Some(now.clone());
                                }
                            }
                        });
                    }
                    Err(why) => {
                        changed = true;
                        if let Err(e) = self.replace(core, &target, &why).await {
                            self.failed(core, &target.entry, &target.path, &e);
                        }
                    }
                }
            }
            schedule.checked();
        }

        // Configuration images at once; the configurations look again when one is in place.
        let (now_place, later): (Vec<Target>, Vec<Target>) =
            plan.place.iter().cloned().partition(|t| config_ids.contains(&t.entry.file_id));
        if !now_place.is_empty() {
            let results = futures_util::future::join_all(
                now_place.iter().map(|t| async move { (t, self.ensure(core, t, false).await) }),
            )
            .await;
            for (t, result) in results {
                if let Err(e) = result {
                    self.failed(core, &t.entry, &t.path, &e);
                }
            }
            changed = true;
            core.configs.wake();
        }
        let plan = manifest::Plan { place: later, ..plan };

        // New files and versions: after the random delay of this policy version.
        if !plan.place.is_empty() {
            let deadline = {
                let mut status = self.lock_status();
                match status.delay {
                    Some((version, at)) if version == policy.version => at,
                    _ => {
                        let at =
                            tokio::time::Instant::now() + Duration::from_secs(fastrand::u64(0..=MAX_DELAY.as_secs()));
                        status.delay = Some((policy.version, at));
                        at
                    }
                }
            };
            let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !wait.is_zero() {
                for t in &plan.place {
                    self.set_state(&t.entry, &t.path, "waiting", "");
                }
                next = next.min(wait);
                changed = true;
            } else {
                let results = futures_util::future::join_all(
                    plan.place
                        .iter()
                        .map(|t| async move { (t, self.ensure(core, t, false).await) }),
                )
                .await;
                for (t, result) in results {
                    match result {
                        Ok(()) => {}
                        Err(e) => self.failed(core, &t.entry, &t.path, &e),
                    }
                }
                changed = true;
                // A failed file is tried again within the hour.
            }
        }

        // Parts nobody wants any more (not the policy, not a download running for a job), and what could not be
        // deleted before (already scheduled for the next restart; only tried again here).
        let mut wanted_versions: BTreeSet<i64> = plan.place.iter().map(|t| t.entry.version_id).collect();
        wanted_versions.extend(
            self.lock_status()
                .files
                .values()
                .filter(|s| s.state == "downloading")
                .map(|s| s.version_id),
        );
        let staging = it.join(LIBRARY_DIR).join(rules::STAGING_DIR);
        let leftovers = self.lock_manifest().leftovers.clone();
        let still = blocking(move || {
            if let Ok(entries) = std::fs::read_dir(&staging) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let version = name
                        .strip_prefix('v')
                        .and_then(|n| n.strip_suffix(".part"))
                        .and_then(|n| n.parse::<i64>().ok());
                    if version.is_none_or(|v| !wanted_versions.contains(&v)) {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            leftovers
                .into_iter()
                .filter(|p| !disk::delete_quietly(p))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        self.change(|m| m.leftovers = still);

        if changed || quick {
            self.refresh_listings(core, &it).await;
        }
        if changed {
            core.send_inventory(&[Section::Library]).await;
        }
        next
    }

    /// Notes a file that could not be placed: its state, and a `failed` event once per file, version, and reason.
    fn failed(&self, core: &Core, entry: &LibraryFileEntry, path: &Path, why: &str) {
        self.set_state(entry, path, "failed", why);
        let key = format!("{}:{}", entry.file_id, entry.version_id);
        let new = self.change(|m| {
            let new = m.failures_reported.get(&key).map(String::as_str) != Some(why);
            m.failures_reported.insert(key, why.to_string());
            new
        });
        log::warn!(target: "library", "{} could not be placed: {why}", entry.name);
        if new {
            library_event(
                core,
                Severity::Error,
                format!("{} could not be placed on the device: {why}", entry.name),
                entry_data(
                    "failed",
                    Some((entry.file_id, entry.version_id, &entry.name, path)),
                    why,
                ),
            );
        }
    }

    /// Recomputes what the inventory lists about the IT folder's own content.
    async fn refresh_listings(&self, core: &Core, it: &Path) {
        let m = self.lock_manifest().clone();
        let names: Vec<String> = m
            .files
            .iter()
            .filter(|p| p.kind != Kind::Folder)
            .filter_map(|p| p.path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        let archives: Vec<(PathBuf, Vec<String>)> = m
            .files
            .iter()
            .filter(|p| p.kind.is_archive())
            .map(|p| (p.path.clone(), p.unpacked.iter().map(|u| u.rel.clone()).collect()))
            .collect();
        let it = it.to_path_buf();
        let skip = vec![core.paths.data_dir.clone()];
        if let Ok((writable, foreign)) = blocking(move || {
            (
                disk::writable_by_others(&it, &skip, MAX_WRITABLE),
                disk::foreign(&it, &names, &archives, MAX_FOREIGN),
            )
        })
        .await
        {
            let mut status = self.lock_status();
            status.writable_by_others = writable;
            status.foreign = foreign;
        }
    }

    // ---------------------------------------------------------------------------------------------- inventory

    /// The `library` inventory section (section 15.6).
    pub async fn report(&self, core: &Core) -> Value {
        if core.safe.is_enabled() {
            return json!({
                "folder": { "configured": "", "path": "", "state": "problem",
                            "detail": "the agent is in safe mode: it keeps no IT folder and places no library file",
                            "writable_by_others": [] },
                "files": [], "foreign": [] });
        }
        let policy = core.policy();
        let section = policy.config.library.clone();
        let (folder, states, foreign) = {
            let status = self.lock_status();
            let configured = if status.configured.is_empty() {
                section.as_ref().map(|s| s.folder.clone()).unwrap_or_default()
            } else {
                status.configured.clone()
            };
            let detail = match (&status.problem, &section, &status.usable) {
                (Some(p), _, _) => p.clone(),
                (None, None, None) => "the server has not sent the IT folder".to_string(),
                (None, _, None) => "the IT folder has not been set up yet".to_string(),
                _ => String::new(),
            };
            (
                json!({
                    "configured": configured,
                    "path": status.expanded.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                    "state": if status.usable.is_some() { "ok" } else { "problem" },
                    "detail": detail,
                    "writable_by_others": status.writable_by_others,
                }),
                status.files.clone(),
                status.foreign.clone(),
            )
        };
        let m = self.lock_manifest().clone();
        let now = time::OffsetDateTime::now_utc();
        let policy_ids: BTreeSet<i64> = section
            .as_ref()
            .map(|s| s.files.iter().map(|f| f.file_id).collect())
            .unwrap_or_default();
        // Signatures of kept files, the first time a version is reported.
        let wanted: Vec<(i64, PathBuf)> = if core.is_connected() {
            m.files
                .iter()
                .filter(|p| p.kind == Kind::File && !m.signatures_sent.contains(&p.version_id))
                .map(|p| (p.version_id, p.path.clone()))
                .collect()
        } else {
            Vec::new()
        };
        // A file whose type cannot carry a signature has none to send; one that cannot be read now is tried again.
        let looked: BTreeMap<i64, Option<Value>> = blocking(move || {
            wanted
                .into_iter()
                .filter_map(|(v, path)| disk::signature(&path).ok().map(|s| (v, s)))
                .collect()
        })
        .await
        .unwrap_or_default();
        if !looked.is_empty() {
            self.change(|m| m.signatures_sent.extend(looked.keys().copied()));
        }
        let signatures: BTreeMap<i64, Value> = looked.into_iter().filter_map(|(v, s)| s.map(|s| (v, s))).collect();
        let mut files = Vec::new();
        let mut listed = BTreeSet::new();
        for p in &m.files {
            let state = states
                .get(&p.file_id)
                .filter(|s| s.version_id != p.version_id || s.state == "failed");
            let mut sources = Vec::new();
            if policy_ids.contains(&p.file_id) {
                sources.push("policy");
            }
            if p.used_recently(now) {
                sources.push("job");
            }
            let mut item = json!({
                "file_id": p.file_id,
                "version_id": state.map_or(p.version_id, |s| s.version_id),
                "name": p.name,
                "path": p.path.to_string_lossy(),
                "state": state.map_or("present", |s| s.state),
                "error": state.map(|s| s.error.clone()).unwrap_or_default(),
                "sources": sources,
                "checked_at": p.checked_at,
                "last_used_at": p.last_used_at,
            });
            if state.is_none() {
                if let Some(signature) = signatures.get(&p.version_id) {
                    item["signature"] = signature.clone();
                }
            }
            listed.insert(p.file_id);
            files.push(item);
        }
        for (id, s) in &states {
            if listed.contains(id) {
                continue;
            }
            let mut sources = Vec::new();
            if policy_ids.contains(id) {
                sources.push("policy");
            }
            files.push(json!({
                "file_id": id, "version_id": s.version_id, "name": s.name, "path": s.path, "state": s.state,
                "error": s.error, "sources": sources, "checked_at": null, "last_used_at": null,
            }));
        }
        json!({ "folder": folder, "files": files, "foreign": foreign })
    }
}

/// When the hourly checks are due (a file's daily SHA-256 check goes by when it was last hashed).
struct Schedule {
    last_quick: Option<tokio::time::Instant>,
}

impl Schedule {
    fn new() -> Schedule {
        Schedule { last_quick: None }
    }
    fn quick_due(&self) -> bool {
        self.last_quick.is_none_or(|t| t.elapsed() >= QUICK_EVERY)
    }
    fn checked(&mut self) {
        self.last_quick = Some(tokio::time::Instant::now());
    }
}

/// The checks before use of one record: the trust check of its folders, then each file (section 15.5).
fn check_record(it: &Path, record: &Placed) -> Result<Vec<disk::Held>, String> {
    let trusted = |dir: &Path| crate::platform::check_trusted_folder(dir).map_err(|e| e.to_string());
    match record.kind {
        Kind::File => {
            trusted(&it.join(LIBRARY_DIR))?;
            Ok(vec![disk::check_file(&record.path, record.size, &record.sha256)?])
        }
        Kind::LibraryFolder | Kind::Folder => {
            trusted(&record.path)?;
            let dirs: BTreeSet<PathBuf> = record
                .unpacked
                .iter()
                .filter_map(|u| record.path.join(&u.rel).parent().map(Path::to_path_buf))
                .filter(|d| d != &record.path)
                .collect();
            for dir in dirs {
                trusted(&dir)?;
            }
            record
                .unpacked
                .iter()
                .map(|u| disk::check_file(&record.path.join(&u.rel), u.size, &u.sha256))
                .collect()
        }
    }
}

/// The hourly check: each file's size, last write time, and file ID are what was recorded.
fn quick_check(record: &Placed) -> Result<(), String> {
    let same = |path: &Path, recorded: &Option<manifest::Stamp>| match (disk::stamp_at(path), recorded) {
        (Ok(now), Some(then)) if &now == then => Ok(()),
        (Ok(_), _) => Err(format!("{} was changed", path.display())),
        (Err(_), _) => Err(format!("{} is missing", path.display())),
    };
    match record.kind {
        Kind::File => same(&record.path, &record.stamp),
        _ => record
            .unpacked
            .iter()
            .try_for_each(|u| same(&record.path.join(&u.rel), &u.stamp)),
    }
}

/// Keeps the IT folder and the policy's files in line (section 15.2): when a policy arrives, when the device is
/// approved, when a job lets go of files, and every hour. Nothing happens while the device is not approved or in
/// safe mode.
pub async fn upkeep_task(core: Arc<Core>) {
    let library = core.library.clone();
    let mut schedule = Schedule::new();
    loop {
        let policy_changed = core.policy_changed.notified();
        tokio::pin!(policy_changed);
        policy_changed.as_mut().enable();
        let released = library.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let link = core.link_changed.notified();
        tokio::pin!(link);
        link.as_mut().enable();
        let mut next = QUICK_EVERY;
        if core.is_approved() && !core.safe.is_enabled() {
            next = library.round(&core, &mut schedule).await;
        }
        tokio::select! {
            _ = tokio::time::sleep(next) => {}
            _ = &mut policy_changed => {}
            _ = &mut released => {}
            _ = &mut link => {}
            _ = core.stop.canceled() => return,
        }
    }
}

// ----------------------------------------------------------------------------------------------------------- jobs

/// Checks the `files` of a `script` payload (section 15.3): at most 20, each `variable` a valid, unreserved name
/// that is not also a key of `variables` nor used twice. The error is the `invalid payload` text.
pub fn validate_script_files(
    files: &[ScriptLibraryFile],
    variables: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<(Option<String>, LibraryFileEntry)>, String> {
    use kajigger_common::validate::{is_reserved_env_name, is_valid_env_name};
    if files.len() > rules::MAX_JOB_FILES {
        return Err(format!(
            "a script job may name at most {} library files",
            rules::MAX_JOB_FILES
        ));
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(files.len());
    for f in files {
        if !is_valid_env_name(&f.variable) {
            return Err("a library file's variable name is not valid".to_string());
        }
        if is_reserved_env_name(&f.variable) {
            return Err(format!("variable name {} is reserved", f.variable));
        }
        let upper = f.variable.to_ascii_uppercase();
        if variables.keys().any(|k| k.eq_ignore_ascii_case(&f.variable)) {
            return Err(format!("{} is both a variable and a library file", f.variable));
        }
        if !seen.insert(upper) {
            return Err(format!("{} names two library files", f.variable));
        }
        out.push((Some(f.variable.clone()), f.entry()));
    }
    Ok(out)
}

/// `library_fetch` (section 15.3): places files ahead of time.
pub async fn fetch_job(ctx: &JobCtx, _permit: &SystemChange) -> JobResult {
    let payload: LibraryFetchPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if payload.files.len() > MAX_FETCH_FILES {
        return JobResult::failed(format!(
            "invalid payload: at most {MAX_FETCH_FILES} files can be fetched at once"
        ));
    }
    let core = &ctx.core;
    let mut results = Vec::new();
    let mut errors = Vec::new();
    for entry in &payload.files {
        let one = core
            .library
            .prepare(core, &[(None, entry.clone())])
            .await
            .map(|files| files.lines.join("\n"));
        let path = core
            .library
            .lock_manifest()
            .get(entry.file_id)
            .filter(|p| p.version_id == entry.version_id)
            .map(|p| p.path.to_string_lossy().into_owned())
            .unwrap_or_default();
        match one {
            Ok(line) => {
                ctx.reporter.line(&line.replace(" checked", " present"));
                results.push(
                    json!({ "file_id": entry.file_id, "version_id": entry.version_id, "state": "present",
                                     "path": path, "error": "" }),
                );
            }
            Err(e) => {
                ctx.reporter.line(&e);
                errors.push(e.clone());
                results.push(
                    json!({ "file_id": entry.file_id, "version_id": entry.version_id, "state": "failed",
                                     "path": path, "error": e }),
                );
            }
        }
    }
    let result = json!({ "files": results });
    let outcome = if errors.is_empty() {
        Outcome::success()
    } else {
        Outcome::failed(format!(
            "{} of {} files could not be placed: {}",
            errors.len(),
            payload.files.len(),
            errors[0]
        ))
    };
    JobResult::done(outcome.with_result(result)).refresh(&[Section::Library])
}

/// The library part of a `script` job: refuses in safe mode, refuses hidden files for the signed-in user, then
/// places and checks the files. `Ok(None)` when the job names none.
pub async fn for_script(
    ctx: &JobCtx,
    files: &[ScriptLibraryFile],
    variables: &std::collections::BTreeMap<String, String>,
) -> Result<Option<JobFiles>, JobResult> {
    let entries =
        validate_script_files(files, variables).map_err(|e| JobResult::failed(format!("invalid payload: {e}")))?;
    if entries.is_empty() {
        return Ok(None);
    }
    if ctx.core.safe.is_enabled() {
        return Err(JobResult::failed(SAFE_MODE_REFUSAL));
    }
    if !matches!(ctx.process_account(), crate::proc::RunAs::Agent) {
        if let Some((_, hidden)) = entries.iter().find(|(_, e)| e.hidden) {
            return Err(JobResult::failed(format!(
                "{} is hidden from users, and the job runs as the signed-in user, who could not read it",
                hidden.name
            )));
        }
    }
    let prepared = ctx
        .core
        .library
        .prepare(&ctx.core, &entries)
        .await
        .map_err(JobResult::failed)?;
    for line in &prepared.lines {
        ctx.reporter.line(line);
    }
    Ok(Some(prepared))
}

// ------------------------------------------------------------------------------------------ install and uninstall

/// `itkj-agent install`: creates and locks the IT folder from the enrollment answer before the service starts
/// (section 15.1). Returns a line for the person installing.
pub fn install_it_folder(paths: &Paths, configured: &str) -> Result<String, String> {
    let places = Places::system(&paths.data_dir);
    let it = rules::expand_folder(configured, &places, true)?;
    let vendor = places.is_vendor_dir(&it);
    let made = disk::make_folder(&it, DirAcl::PublicRead, !vendor)?;
    let path = manifest_file(paths);
    let mut m = Manifest::load(&path);
    for dir in &made.created {
        if !m.created.contains(dir) {
            m.created.push(dir.clone());
        }
    }
    m.save(&path)
        .map_err(|e| format!("could not save {}: {e}", path.display()))?;
    let mut line = format!("The IT folder {} is ready.", it.display());
    if let Some((was, now)) = made.set_aside {
        line = format!(
            "{} belonged to a standard user and was renamed to {}. {line}",
            was.display(),
            now.display()
        );
    }
    Ok(line)
}

/// Uninstall (section 15.1): removes `Library`, the folders archives were unpacked into, the parents the library
/// created for them when they are then empty, and the IT folder when it is then empty and is not the vendor folder.
pub fn on_agent_uninstall(paths: &Paths) -> Result<Option<String>, String> {
    let path = manifest_file(paths);
    if !path.exists() {
        return Ok(None);
    }
    let m = Manifest::load(&path);
    let mut problems = Vec::new();
    let mut remove = |p: &Path| {
        if disk::delete_now_or_later(p).is_some() {
            problems.push(format!("{} goes at the next restart", p.display()));
        }
    };
    for record in &m.files {
        if record.kind == Kind::Folder {
            remove(&record.path);
        }
    }
    for left in &m.leftovers {
        remove(left);
    }
    let places = Places::system(&paths.data_dir);
    if let Some(it) = &m.folder {
        remove(&it.join(LIBRARY_DIR));
    }
    // Created folders, innermost first, when empty; never the vendor folder.
    for dir in m.created.iter().rev() {
        if places.is_vendor_dir(dir) {
            continue;
        }
        let _ = std::fs::remove_dir(dir);
    }
    if let Some(it) = &m.folder {
        if !places.is_vendor_dir(it) {
            let _ = std::fs::remove_dir(it);
        }
    }
    if problems.is_empty() {
        Ok(Some("The file library was removed.".to_string()))
    } else {
        Err(format!("the file library was removed, but {}", problems.join("; ")))
    }
}
