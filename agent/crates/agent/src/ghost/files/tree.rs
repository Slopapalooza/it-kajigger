//! Whole folders on Windows (protocol 11.4): counting what a folder holds, deleting it with everything in it, copying,
//! and moving. A child of `win`, so every item is opened the same way: one component at a time, each as itself, never
//! through a link. A link inside a folder is deleted as a link (what it points to is left alone) and is never copied.
//!
//! - Nothing is deleted or copied from a folder that holds a credential store; nothing is deleted from one that holds
//!   a folder Windows depends on ([`super::super::kept_why`]).
//! - Deleting a folder checks first that it still holds exactly what the technician confirmed (the counts of
//!   `files.summary`).
//! - A copy is made under a temporary name (`~itkj-<op>.tmp` or `.partial`) and takes its name only when it is
//!   complete, never over an existing item. A canceled copy is removed again.
//! - A move within a drive is a rename. Across drives it is a copy, after which only what was copied, and is still as
//!   it was copied, is deleted from the original.
//! - Walks keep an explicit stack and check for cancellation between items. Counting and deleting keep one path for all
//!   levels of the stack: folders may be nested thousands deep, and a path for each level would take gigabytes then.

use std::collections::HashMap;
use std::sync::Arc;

use windows_sys::Win32::Storage::FileSystem::FILE_BASIC_INFO;

use super::super::jobs::Job;
use super::super::{kept_why, system_why};
use super::*;

/// Most items one whole-folder change or count works on.
const MAX_ITEMS: u64 = 1_000_000;
/// How long counting may take: the server waits about five minutes for a read.
const COUNT_TIME: Duration = Duration::from_secs(240);
/// Items named in a result; the counts cover the rest.
pub(super) const NAMED: usize = 50;
/// Most text in them together: paths can be very long, and a frame has room for 4 MiB.
const NAMED_BYTES: usize = 256 * 1024;
/// What a copy keeps free on the drive it writes to, besides one percent of what it copies.
const SPARE_BYTES: u64 = 64 * 1024 * 1024;
const ERROR_NOT_SAME_DEVICE: i32 = 17;
const CANCELED: &str = "canceled";

const ATTRIBUTE_READONLY: u32 = 0x1;
const ATTRIBUTE_HIDDEN: u32 = 0x2;
const ATTRIBUTE_SYSTEM: u32 = 0x4;
const ATTRIBUTE_ARCHIVE: u32 = 0x20;
const ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;

/// Files, folders, and links, and the bytes of the files.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub files: u64,
    pub folders: u64,
    pub links: u64,
    pub bytes: u64,
}

impl Tally {
    pub(super) fn items(&self) -> u64 {
        self.files + self.folders + self.links
    }

    pub(super) fn json(&self) -> Value {
        json!({ "files": self.files, "folders": self.folders, "links": self.links, "bytes": self.bytes })
    }

    pub(super) fn add(&mut self, info: &Info) {
        if info.link() {
            self.links += 1;
        } else if info.directory {
            self.folders += 1;
        } else {
            self.files += 1;
            self.bytes += info.size;
        }
    }

    pub(super) fn add_all(&mut self, other: &Tally) {
        self.files += other.files;
        self.folders += other.folders;
        self.links += other.links;
        self.bytes += other.bytes;
    }
}

/// Items named in a result, with why, and how many there were in all.
#[derive(Debug, Default)]
pub(super) struct Named {
    items: Vec<(String, String)>,
    bytes: usize,
    pub(super) count: u64,
}

impl Named {
    pub(super) fn note(&mut self, path: &LocalPath, why: impl Into<String>) {
        self.count += 1;
        if self.items.len() < NAMED && self.bytes < NAMED_BYTES {
            let (path, why) = (path.display(), why.into());
            self.bytes += path.len() + why.len();
            if self.bytes <= NAMED_BYTES {
                self.items.push((path, why));
            }
        }
    }

    pub(super) fn json(&self) -> Value {
        Value::Array(self.items.iter().map(|(p, w)| json!({ "path": p, "why": w })).collect())
    }

    /// The first one, as `path (why)`, and how many more there are.
    pub(super) fn first(&self) -> String {
        match self.items.first() {
            None => String::new(),
            Some((p, w)) if self.count > 1 => format!("{p} ({w}) and {} more", self.count - 1),
            Some((p, w)) => format!("{p} ({w})"),
        }
    }
}

/// What a folder holds, as counted.
#[derive(Debug, Default)]
struct Count {
    tally: Tally,
    cloud_only: u64,
    /// Credential stores inside: never read, copied, or deleted.
    protected: Named,
    /// Folders inside that are kept where they are (a user profile in `C:\Users`).
    kept: Named,
    /// Why the count stopped short (too many items, out of time), if it did.
    truncated: Option<String>,
}

fn canceled() -> Problem {
    Problem::Failed(CANCELED.into())
}

/// How long a finished copy waits to get its name while something in it is open, before it is given up: it took long to
/// make, and canceling ends the wait.
const NAME_COPY_WITHIN: Duration = Duration::from_secs(5 * 60);

/// Counts what the folder `root` (at `at`) holds, not the folder itself, without following any link.
fn count(root: File, at: &LocalPath, job: &Job) -> Result<Count, Problem> {
    /// A folder that was read, and its subfolders that are still to be.
    struct Level {
        dir: File,
        folders: std::vec::IntoIter<Entry>,
    }
    let deadline = Instant::now() + COUNT_TIME;
    let mut c = Count::default();
    let mut levels: Vec<Level> = Vec::new();
    // Where the folder being read is.
    let mut path = at.clone();
    let mut next = Some(root);
    loop {
        if job.canceled() {
            return Err(canceled());
        }
        if Instant::now() > deadline {
            c.truncated = Some("counting took longer than four minutes".into());
            break;
        }
        let Some(dir) = next.take() else {
            let Some(top) = levels.last_mut() else { break };
            let Some(e) = top.folders.next() else {
                levels.pop();
                if !levels.is_empty() {
                    path.parts.pop();
                }
                continue;
            };
            let units = e.units();
            path.parts.push(e.name);
            match open_folder_with(&top.dir, &units, &path, true, 0, PATIENCE) {
                Ok(f) => next = Some(f),
                // It became a link meanwhile: a link is counted, never entered.
                Err(Problem::Refused(_)) => {
                    c.tally.folders -= 1;
                    c.tally.links += 1;
                    path.parts.pop();
                }
                Err(e) => return Err(e),
            }
            continue;
        };
        job.at(path.display());
        let (entries, cut) = enumerate(&dir).map_err(|e| io_fail(&path, e))?;
        if cut {
            c.truncated = Some(format!("{} holds more than {MAX_ENTRIES} items", path.display()));
            break;
        }
        let mut folders = Vec::new();
        for e in entries {
            let p = path.child(&e.name);
            if let Some(why) = protected(&p) {
                c.protected.note(&p, why);
            }
            if e.link {
                c.tally.links += 1;
            } else if e.folder {
                if let Some(why) = kept_why(&p) {
                    c.kept.note(&p, why);
                }
                c.tally.folders += 1;
                folders.push(e);
            } else {
                c.tally.files += 1;
                c.tally.bytes += e.size;
                if cloud_only(e.attributes) {
                    c.cloud_only += 1;
                }
            }
        }
        if c.tally.items() > MAX_ITEMS {
            c.truncated = Some(format!("it holds more than {MAX_ITEMS} items"));
            break;
        }
        levels.push(Level {
            dir,
            folders: folders.into_iter(),
        });
    }
    Ok(c)
}

/// `files.summary`: what a folder holds, and whether it may be deleted or copied whole.
pub fn summary(path: &LocalPath) -> Result<Value, Problem> {
    let dir = open_folder(path)?;
    let info = info_of(&dir).map_err(|e| io_fail(path, e))?;
    let job = Job::detached("files.summary", &path.display());
    let c = count(dir, path, &job)?;
    Ok(json!({
        "path": path.display(),
        "kind": "folder",
        "modified": exact_time(info.modified),
        "files": c.tally.files,
        "folders": c.tally.folders,
        "links": c.tally.links,
        "bytes": c.tally.bytes,
        "cloud_only": c.cloud_only,
        "protected": c.protected.json(),
        "protected_count": c.protected.count,
        "kept_inside": c.kept.json(),
        "kept_inside_count": c.kept.count,
        "kept": kept_why(path),
        "system": system_why(path),
        "truncated": c.truncated,
    }))
}

// --------------------------------------------------------------------------- deleting

/// What deleting found and did.
#[derive(Debug, Default)]
pub(super) struct Removal {
    pub(super) tally: Tally,
    pub(super) failed: Named,
    pub(super) left: Named,
    /// A folder held more than one list of [`MAX_ENTRIES`], so there is more to delete.
    pub(super) more: bool,
    /// Set by the caller to use the backup and restore privileges, which the thread has to have on: Windows then does
    /// not go by the permissions of the items.
    pub(super) backup: bool,
    pub(super) waits: Waits,
}

/// Deletes what the folder `root` (at `at`) holds, deepest first; the folder itself stays for the caller. `may` says
/// why an item is left, if it is. Whether it was canceled.
pub(super) fn delete_inside(
    root: File,
    at: &LocalPath,
    job: &Job,
    may: &dyn Fn(&LocalPath, &Info) -> Option<String>,
    r: &mut Removal,
) -> bool {
    struct Frame {
        dir: File,
        entries: std::vec::IntoIter<Entry>,
    }
    let entries = match enumerate(&root) {
        Ok((entries, cut)) => {
            r.more |= cut;
            entries
        }
        Err(e) => {
            r.failed.note(at, e.to_string());
            return false;
        }
    };
    let options = FILE_OPEN_REPARSE_POINT | if r.backup { FILE_OPEN_FOR_BACKUP_INTENT } else { 0 };
    let mut stack = vec![Frame {
        dir: root,
        entries: entries.into_iter(),
    }];
    // Where the folder on top of the stack is.
    let mut path = at.clone();
    while let Some(top) = stack.last_mut() {
        if job.canceled() {
            return true;
        }
        let Some(e) = top.entries.next() else {
            let frame = stack.pop().expect("a frame");
            if stack.is_empty() {
                break; // the folder itself: the caller's
            }
            match r.waits.delete(&frame.dir) {
                Ok(()) => {
                    r.tally.folders += 1;
                    job.item_done();
                }
                Err(e) if e.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY as i32) => {
                    r.left.note(&path, "not empty: something in it was left");
                }
                Err(e) => r.failed.note(&path, e.to_string()),
            }
            path.parts.pop();
            continue;
        };
        let p = path.child(&e.name);
        job.at(p.display());
        let folder = e.folder && !e.link;
        let how = How {
            access: DELETE | FILE_READ_ATTRIBUTES | if folder { FILE_LIST_DIRECTORY | FILE_TRAVERSE } else { 0 },
            share: if folder { SHARE_READ | SHARE_WRITE } else { SHARE_ALL },
            options,
            disposition: FILE_OPEN,
        };
        let began = Instant::now();
        let opened = nt_create_within(Some(&top.dir), &e.units(), how, r.waits.patience());
        r.waits.took(began.elapsed());
        let f = match opened {
            Ok(f) => f,
            Err(s) if not_found(s) => continue, // gone already
            Err(s) => {
                r.failed.note(&p, status_text(s));
                continue;
            }
        };
        let info = match info_of(&f) {
            Ok(i) => i,
            Err(err) => {
                r.failed.note(&p, err.to_string());
                continue;
            }
        };
        if let Some(why) = may(&p, &info) {
            r.left.note(&p, why);
            continue;
        }
        if info.directory && !info.link() {
            match enumerate(&f) {
                Ok((entries, cut)) => {
                    r.more |= cut;
                    path = p;
                    stack.push(Frame {
                        dir: f,
                        entries: entries.into_iter(),
                    });
                }
                Err(err) => r.failed.note(&p, err.to_string()),
            }
            continue;
        }
        // A file, or a link itself (never what it points to).
        match r.waits.delete(&f) {
            Ok(()) => {
                r.tally.add(&info);
                job.item_done();
                if !info.link() {
                    job.bytes_done(info.size);
                }
            }
            Err(err) => r.failed.note(&p, err.to_string()),
        }
    }
    false
}

/// What keeps an item inside a folder that is being deleted: a credential store, or a folder kept where it is.
pub(super) fn never_deleted(p: &LocalPath, info: &Info) -> Option<String> {
    if let Some(why) = protected(p) {
        return Some(format!("protected: {why}"));
    }
    if info.directory && !info.link() {
        if let Some(why) = kept_why(p) {
            return Some(format!("{why}, which is kept"));
        }
    }
    None
}

fn tree_json(info: &Info, t: &Tally) -> Value {
    json!({
        "exists": true,
        "kind": "folder",
        "modified": exact_time(info.modified),
        "files": t.files,
        "folders": t.folders,
        "links": t.links,
        "bytes": t.bytes,
    })
}

/// `files.delete` with `recursive`: a folder and everything in it, if it still holds what was confirmed.
pub fn delete_tree(path: &LocalPath, expect: &Expect, job: &Job) -> Result<Value, Problem> {
    let name = path
        .name()
        .ok_or_else(|| Problem::Refused("a drive's root folder is never deleted".into()))?;
    not_protected(path)?;
    not_kept(path)?;
    if let Some(why) = system_why(path) {
        return Err(Problem::Refused(format!(
            "{} is {why}: whole folders there are not deleted; delete single files instead",
            path.display()
        )));
    }
    let (Some(files), Some(folders), Some(links), Some(bytes)) = (expect.files, expect.folders, expect.links, expect.bytes)
    else {
        return Err(Problem::Failed(
            "deleting a folder with what it holds needs the counts that were confirmed; nothing was changed".into(),
        ));
    };
    let want = Tally { files, folders, links, bytes };
    let parent = open_parent(path)?;
    let Some((held, info)) = open_for_change(&parent, name, path)? else {
        return Err(Problem::Stale(actual_json(None, None)));
    };
    if info.link() || !info.directory {
        return Err(Problem::Stale(actual_json(Some(&info.facts()), None)));
    }
    check_names(&held, &info, path)?;

    job.phase("counting");
    let c = match count(open_folder_in(&parent, name, path, true)?, path, job) {
        Err(Problem::Failed(e)) if e == CANCELED => {
            return Err(Problem::Failed("canceled before anything was deleted".into()))
        }
        other => other?,
    };
    if c.protected.count > 0 {
        return Err(Problem::Refused(format!(
            "{} holds protected items, which are never deleted: {}; nothing was deleted",
            path.display(),
            c.protected.first()
        )));
    }
    if c.kept.count > 0 {
        return Err(Problem::Refused(format!(
            "{} holds folders that are kept where they are: {}; nothing was deleted",
            path.display(),
            c.kept.first()
        )));
    }
    if let Some(why) = &c.truncated {
        return Err(Problem::Refused(format!(
            "{} is too large to delete in one change ({why}); nothing was deleted",
            path.display()
        )));
    }
    if c.tally != want {
        return Err(Problem::Stale(tree_json(&info, &c.tally)));
    }

    job.phase("deleting");
    job.totals(c.tally.items() + 1, c.tally.bytes);
    let mut r = Removal::default();
    let was_canceled = delete_inside(open_folder_in(&parent, name, path, true)?, path, job, &never_deleted, &mut r);
    let mut whole = false;
    if !was_canceled && r.failed.count == 0 && r.left.count == 0 {
        match delete_handle(&held) {
            Ok(()) => {
                r.tally.folders += 1;
                job.item_done();
                whole = true;
            }
            Err(e) => r.failed.note(path, e.to_string()),
        }
    }
    let result = json!({
        "path": path.display(),
        "kind": "folder",
        "deleted": r.tally.json(),
        "failed": r.failed.json(),
        "failed_count": r.failed.count,
        "left": r.left.json(),
        "left_count": r.left.count,
        "complete": whole,
        "canceled": was_canceled,
    });
    let of = c.tally.items() + 1;
    if was_canceled {
        return Err(Problem::Partial(
            format!("canceled: {} of {of} items had been deleted; the rest is still there", r.tally.items()),
            result,
        ));
    }
    if !whole {
        let first = if r.failed.count > 0 { r.failed.first() } else { r.left.first() };
        return Err(Problem::Partial(
            format!(
                "{} of {of} items were deleted; {} could not be: {first}",
                r.tally.items(),
                r.failed.count + r.left.count
            ),
            result,
        ));
    }
    Ok(result)
}

// --------------------------------------------------------------------------- copying

/// Room for `bytes` on a drive, with some to spare.
fn enough_space(drive: char, bytes: u64) -> Result<(), Problem> {
    let root = wide(format!("{drive}:\\"));
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: NUL-terminated root path; the outputs are locals.
    let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, null_mut()) } != 0;
    let needed = bytes.saturating_add(bytes / 100).saturating_add(SPARE_BYTES);
    if ok && needed > free {
        return Err(Problem::Refused(format!(
            "{drive}: has {} free, and this needs about {}; nothing was copied",
            size_text(free),
            size_text(needed)
        )));
    }
    Ok(())
}

fn size_text(n: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} bytes")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

/// A new file named `name` in `dir`, open for writing (and deleting, should the copy fail).
fn create_file(dir: &File, name: &str, p: &LocalPath) -> Result<File, Problem> {
    nt_create(
        Some(dir),
        &utf16(name),
        How {
            access: FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            share: 0,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: FILE_CREATE,
        },
    )
    .map_err(|s| fail(p, s))
}

/// A new folder named `name` in `dir`, open for adding to it (and deleting it, should the copy fail).
fn create_folder(dir: &File, name: &str, p: &LocalPath) -> Result<File, Problem> {
    nt_create(
        Some(dir),
        &utf16(name),
        How {
            access: FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            share: SHARE_READ | SHARE_WRITE,
            options: FILE_DIRECTORY_FILE,
            disposition: FILE_CREATE,
        },
    )
    .map_err(|s| fail(p, s))
}

/// `files.create_folder`: a new, empty folder at `path`, never in place of an existing item. It takes its permissions
/// from the folder it is made in, as in Windows.
pub fn new_folder(path: &LocalPath) -> Result<Value, Problem> {
    let name = path
        .name()
        .ok_or_else(|| Problem::Failed("give the new folder's full path, not a drive".into()))?;
    path::check_new_name(name)?;
    not_protected(path)?;
    let parent = open_parent(path)?;
    create_folder(&parent, name, path)?;
    Ok(json!({ "path": path.display(), "kind": "folder" }))
}

/// Copies a file's content, counting the bytes and stopping when the job is canceled.
fn copy_data(from: &File, to: &File, p: &LocalPath, job: &Job) -> Result<u64, Problem> {
    let mut buf = vec![0u8; 1024 * 1024];
    let (mut reader, mut writer) = (from, to);
    let mut total = 0u64;
    loop {
        if job.canceled() {
            return Err(canceled());
        }
        let n = reader.read(&mut buf).map_err(|e| io_fail(p, e))?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|e| io_fail(p, e))?;
        total += n as u64;
        job.bytes_done(n as u64);
    }
    Ok(total)
}

/// Gives a copy the original's last-write time and its read-only, hidden, system, and archive attributes. The rest
/// (creation time, permissions, owner) is the new item's own, as when copying in Windows.
fn copy_times(to: &File, from: &Info) {
    let keep = ATTRIBUTE_READONLY | ATTRIBUTE_HIDDEN | ATTRIBUTE_SYSTEM | ATTRIBUTE_ARCHIVE | ATTRIBUTE_NOT_CONTENT_INDEXED;
    let mut attributes = from.attributes & keep;
    if from.directory {
        attributes |= ATTRIBUTE_DIRECTORY;
    } else if attributes == 0 {
        attributes = ATTRIBUTE_NORMAL;
    }
    let basic = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: from.modified,
        ChangeTime: 0,
        FileAttributes: attributes,
    };
    // SAFETY: plain struct of the size passed; the handle has write-attributes access. Best effort: a copy without
    // the original's time is still a copy.
    unsafe {
        SetFileInformationByHandle(
            to.as_raw_handle() as HANDLE,
            FileBasicInfo,
            &basic as *const _ as *const c_void,
            std::mem::size_of_val(&basic) as u32,
        );
    }
}

/// What a copy did.
#[derive(Debug, Default)]
struct Copied {
    tally: Tally,
    skipped: Named,
    failed: Named,
}

/// Copies one file from `src_dir` into `dst_dir` under the same name. The source's facts when it was read.
fn copy_one(src_dir: &File, name: &str, p: &LocalPath, dst_dir: &File, q: &LocalPath, job: &Job) -> Result<Facts, Problem> {
    let (data, info) = open_data_in(src_dir, name, p, SHARE_READ | SHARE_WRITE)?;
    let to = create_file(dst_dir, name, q)?;
    match copy_data(&data, &to, p, job) {
        Ok(_) => {
            copy_times(&to, &info);
            Ok(info.facts())
        }
        Err(e) => {
            let _ = delete_handle(&to);
            Err(e)
        }
    }
}

/// Copies what the folder `src` holds into the folder `dst`, deepest folders included. Records every source item
/// that was copied (with its facts) when `record` is given. Whether it was canceled.
fn copy_inside(
    src: File,
    src_at: &LocalPath,
    dst: Arc<File>,
    dst_at: &LocalPath,
    job: &Job,
    out: &mut Copied,
    mut record: Option<&mut HashMap<String, Facts>>,
) -> bool {
    struct Frame {
        src: File,
        dst: Arc<File>,
        src_path: LocalPath,
        dst_path: LocalPath,
        info: Option<Info>,
        entries: std::vec::IntoIter<Entry>,
    }
    let entries = match enumerate(&src) {
        Ok((entries, _)) => entries,
        Err(e) => {
            out.failed.note(src_at, e.to_string());
            return false;
        }
    };
    let mut stack = vec![Frame {
        info: info_of(&src).ok(),
        src,
        dst,
        src_path: src_at.clone(),
        dst_path: dst_at.clone(),
        entries: entries.into_iter(),
    }];
    while let Some(top) = stack.last_mut() {
        if job.canceled() {
            return true;
        }
        let Some(e) = top.entries.next() else {
            let frame = stack.pop().expect("a frame");
            if let Some(info) = &frame.info {
                copy_times(&frame.dst, info);
            }
            if !stack.is_empty() {
                out.tally.folders += 1;
                job.item_done();
            }
            continue;
        };
        let p = top.src_path.child(&e.name);
        let q = top.dst_path.child(&e.name);
        job.at(p.display());
        if e.link {
            out.skipped.note(&p, "a link: links are not copied");
            job.item_done();
            continue;
        }
        if e.folder {
            let from = match open_folder_in(&top.src, &e.name, &p, true) {
                Ok(f) => f,
                Err(err) => {
                    out.failed.note(&p, err.text());
                    continue;
                }
            };
            let to = match create_folder(&top.dst, &e.name, &q) {
                Ok(f) => f,
                Err(err) => {
                    out.failed.note(&q, err.text());
                    continue;
                }
            };
            let entries = match enumerate(&from) {
                Ok((entries, _)) => entries,
                Err(err) => {
                    out.failed.note(&p, err.to_string());
                    continue;
                }
            };
            if let Some(r) = record.as_deref_mut() {
                r.insert(p.display().to_lowercase(), Facts { kind: "folder", size: 0, modified: None });
            }
            stack.push(Frame {
                info: info_of(&from).ok(),
                src: from,
                dst: Arc::new(to),
                src_path: p,
                dst_path: q,
                entries: entries.into_iter(),
            });
            continue;
        }
        if cloud_only(e.attributes) {
            out.skipped.note(&p, "only in the cloud: copying it would download it");
            job.item_done();
            continue;
        }
        let (src_dir, dst_dir) = (&top.src, top.dst.clone());
        match copy_one(src_dir, &e.name, &p, &dst_dir, &q, job) {
            Ok(facts) => {
                out.tally.files += 1;
                out.tally.bytes += facts.size;
                job.item_done();
                if let Some(r) = record.as_deref_mut() {
                    r.insert(p.display().to_lowercase(), facts);
                }
            }
            Err(_) if job.canceled() => return true,
            Err(err) => out.failed.note(&p, err.text()),
        }
    }
    false
}

/// Removes a copy that did not finish: the temporary folder `name` in `dir`, with what it holds.
fn remove_partial(dir: &File, name: &str, at: &LocalPath, held: &File) {
    if let Ok(list) = open_folder_in(dir, name, at, true) {
        let quiet = Job::detached("files.copy", &at.display());
        let mut r = Removal::default();
        delete_inside(list, at, &quiet, &|_, _| None, &mut r);
    }
    let _ = delete_handle(held);
}

/// The source's name and the item's path where it goes, after the checks every copy and move makes.
fn targets<'a>(src: &'a LocalPath, to: &LocalPath, name: &str) -> Result<(&'a str, LocalPath), Problem> {
    let src_name = src
        .name()
        .ok_or_else(|| Problem::Refused("a drive's root folder is not copied or moved; open it and pick items".into()))?;
    path::check_new_name(name)?;
    let dest = to.child(name);
    not_protected(src)?;
    not_protected(to)?;
    not_protected(&dest)?;
    if to.within(src) {
        return Err(Problem::Refused(format!(
            "{} is inside {}: a folder is not copied or moved into itself",
            to.display(),
            src.display()
        )));
    }
    Ok((src_name, dest))
}

fn name_taken(name: &str, to: &LocalPath, verb: &str) -> Problem {
    Problem::Failed(format!("an item named {name} already exists in {}; nothing was {verb}", to.display()))
}

/// A file copied to `dst_dir` under a temporary name, then given `name`. The source's facts when it was read.
#[allow(clippy::too_many_arguments)]
fn copy_file_to(
    src_dir: &File,
    src_name: &str,
    src: &LocalPath,
    share: u32,
    dst_dir: &File,
    to: &LocalPath,
    name: &str,
    tag: &str,
    job: &Job,
    verb: &str,
) -> Result<Facts, Problem> {
    let (data, info) = open_data_in(src_dir, src_name, src, share)?;
    enough_space(to.drive, info.size)?;
    job.phase("copying");
    job.totals(1, info.size);
    job.at(src.display());
    let tmp_name = format!("~itkj-{tag}.tmp");
    let tmp_path = to.child(&tmp_name);
    let tmp = create_file(dst_dir, &tmp_name, &tmp_path)?;
    let placed = (|| -> Result<(), Problem> {
        copy_data(&data, &tmp, src, job)?;
        copy_times(&tmp, &info);
        rename_in_time(&tmp, None, name, RENAME_WITHIN, || job.canceled())
            .map_err(|e| if already_exists(&e) { name_taken(name, to, verb) } else { io_fail(&to.child(name), e) })
    })();
    if let Err(p) = placed {
        let _ = delete_handle(&tmp);
        return Err(if job.canceled() {
            Problem::Failed(format!("canceled; nothing was {verb}"))
        } else {
            p
        });
    }
    job.item_done();
    Ok(info.facts())
}

/// A folder copied into `dst_dir` under a temporary name, then given `name`. With `record`, notes every item copied.
#[allow(clippy::too_many_arguments)]
fn copy_folder_to(
    src_dir: &File,
    src_name: &str,
    src: &LocalPath,
    dst_dir: &File,
    to: &LocalPath,
    name: &str,
    tag: &str,
    job: &Job,
    verb: &str,
    record: Option<&mut HashMap<String, Facts>>,
) -> Result<Copied, Problem> {
    job.phase("counting");
    let c = match count(open_folder_in(src_dir, src_name, src, true)?, src, job) {
        Err(Problem::Failed(e)) if e == CANCELED => return Err(Problem::Failed(format!("canceled; nothing was {verb}"))),
        other => other?,
    };
    if c.protected.count > 0 {
        return Err(Problem::Refused(format!(
            "{} holds protected items, which are never copied: {}; nothing was {verb}",
            src.display(),
            c.protected.first()
        )));
    }
    if let Some(why) = &c.truncated {
        return Err(Problem::Refused(format!("{} is too large for one change ({why}); nothing was {verb}", src.display())));
    }
    enough_space(to.drive, c.tally.bytes)?;
    job.phase("copying");
    job.totals(c.tally.items() + 1, c.tally.bytes);
    let part_name = format!("~itkj-{tag}.partial");
    let part_path = to.child(&part_name);
    let root = Arc::new(create_folder(dst_dir, &part_name, &part_path)?);
    let mut out = Copied::default();
    let from = match open_folder_in(src_dir, src_name, src, true) {
        Ok(f) => f,
        Err(e) => {
            remove_partial(dst_dir, &part_name, &part_path, &root);
            return Err(e);
        }
    };
    let was_canceled = copy_inside(from, src, root.clone(), &part_path, job, &mut out, record);
    if was_canceled {
        job.phase("cleaning up");
        remove_partial(dst_dir, &part_name, &part_path, &root);
        return Err(Problem::Failed(format!(
            "canceled; nothing was {verb} (what had been copied was removed again)"
        )));
    }
    if let Err(e) = rename_in_time(&root, None, name, NAME_COPY_WITHIN, || job.canceled()) {
        job.phase("cleaning up");
        remove_partial(dst_dir, &part_name, &part_path, &root);
        return Err(if already_exists(&e) {
            name_taken(name, to, verb)
        } else if job.canceled() {
            Problem::Failed(format!(
                "canceled; nothing was {verb} (what had been copied was removed again)"
            ))
        } else if is_open(&e) {
            Problem::Failed(format!(
                "nothing was {verb}: something in the finished copy stayed open, in a program or a scan, so it could not get its name and was removed again"
            ))
        } else {
            io_fail(&to.child(name), e)
        });
    }
    out.tally.folders += 1;
    job.item_done();
    Ok(out)
}

fn copied_json(dest: &LocalPath, src: &LocalPath, kind: &str, out: &Copied) -> Value {
    json!({
        "path": dest.display(),
        "from": src.display(),
        "kind": kind,
        "copied": out.tally.json(),
        "skipped": out.skipped.json(),
        "skipped_count": out.skipped.count,
        "failed": out.failed.json(),
        "failed_count": out.failed.count,
        "complete": out.failed.count == 0,
    })
}

/// `files.copy`: a file or a folder (with what it holds) copied into the folder `to` as `name`, never over an
/// existing item. `expect` names the source as the technician saw it.
pub fn copy(src: &LocalPath, to: &LocalPath, name: &str, expect: &Expect, tag: &str, job: &Job) -> Result<Value, Problem> {
    let (src_name, dest) = targets(src, to, name)?;
    require_expectation(expect)?;
    let src_parent = open_parent(src)?;
    let item = open_item_in(&src_parent, src_name, src, 0)?;
    let info = info_of(&item).map_err(|e| io_fail(src, e))?;
    if info.link() {
        return Err(link_not_copied(&item, src));
    }
    drop(item);
    if !expect.matches(Some(&info.facts()), None) {
        return Err(Problem::Stale(actual_json(Some(&info.facts()), None)));
    }
    let dst_dir = open_folder(to)?;
    if !info.directory {
        let facts = copy_file_to(&src_parent, src_name, src, SHARE_READ | SHARE_WRITE, &dst_dir, to, name, tag, job, "copied")?;
        let out = Copied {
            tally: Tally { files: 1, bytes: facts.size, ..Tally::default() },
            ..Copied::default()
        };
        return Ok(copied_json(&dest, src, "file", &out));
    }
    let out = copy_folder_to(&src_parent, src_name, src, &dst_dir, to, name, tag, job, "copied", None)?;
    let result = copied_json(&dest, src, "folder", &out);
    if out.failed.count > 0 {
        return Err(Problem::Partial(
            format!(
                "copied to {}, but {} items could not be copied: {}",
                dest.display(),
                out.failed.count,
                out.failed.first()
            ),
            result,
        ));
    }
    Ok(result)
}

fn link_not_copied(f: &File, at: &LocalPath) -> Problem {
    let link = link_of(f, at);
    let next = match link["follow"].as_str() {
        Some(t) => format!("; copy its target, {t}, instead"),
        None => String::new(),
    };
    Problem::Refused(format!("{} is a link, and links are not copied{next}", at.display()))
}

// --------------------------------------------------------------------------- moving

/// `files.move`: a file or a folder moved into the folder `to` as `name`, never over an existing item. Within a
/// drive it is renamed; across drives it is copied, and then only what was copied and is unchanged is deleted.
pub fn move_item(src: &LocalPath, to: &LocalPath, name: &str, expect: &Expect, tag: &str, job: &Job) -> Result<Value, Problem> {
    let (src_name, dest) = targets(src, to, name)?;
    not_kept(src)?;
    require_expectation(expect)?;
    let src_parent = open_parent(src)?;
    let Some((held, info)) = open_for_change(&src_parent, src_name, src)? else {
        return Err(Problem::Stale(actual_json(None, None)));
    };
    let folder = info.directory && !info.link();
    if folder {
        if let Some(why) = system_why(src) {
            return Err(Problem::Refused(format!(
                "{} is {why}: whole folders there are not moved",
                src.display()
            )));
        }
    }
    check_names(&held, &info, src)?;
    check_expect(&src_parent, src_name, src, Some(&info), expect)?;
    let dst_dir = open_folder(to)?;
    job.phase("moving");
    job.at(src.display());
    match rename_in_time(&held, Some(&dst_dir), name, RENAME_WITHIN, || job.canceled()) {
        Ok(()) => {
            return Ok(json!({
                "path": dest.display(),
                "from": src.display(),
                "kind": info.facts().kind,
                "across_drives": false,
                "complete": true,
            }))
        }
        Err(e) if already_exists(&e) => return Err(name_taken(name, to, "moved")),
        Err(e) if e.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE) => {}
        Err(e) => return Err(not_renamed(src, folder, e)),
    }

    // Another drive: copy, then delete the original.
    if info.link() {
        return Err(Problem::Refused(format!(
            "{} is a link: a link is moved only within its drive",
            src.display()
        )));
    }
    if !folder {
        // The held handle keeps others from writing or deleting meanwhile; reading shares delete with it.
        let facts = copy_file_to(&src_parent, src_name, src, SHARE_READ | SHARE_DELETE, &dst_dir, to, name, tag, job, "moved")?;
        let now = info_of(&held).ok().map(|i| i.facts());
        let left = if now.as_ref() != Some(&facts) {
            Some("it changed while it was copied".to_string())
        } else {
            delete_handle(&held).err().map(|e| e.to_string())
        };
        let result = json!({
            "path": dest.display(),
            "from": src.display(),
            "kind": "file",
            "across_drives": true,
            "complete": left.is_none(),
            "left_behind": left,
        });
        return match left {
            Some(why) => Err(Problem::Partial(
                format!("copied to {}, but the original was left in place: {why}", dest.display()),
                result,
            )),
            None => Ok(result),
        };
    }

    let mut copied = HashMap::new();
    let out = copy_folder_to(&src_parent, src_name, src, &dst_dir, to, name, tag, job, "moved", Some(&mut copied))?;
    let mut result = copied_json(&dest, src, "folder", &out);
    result["across_drives"] = json!(true);
    if out.failed.count > 0 || out.skipped.count > 0 {
        result["complete"] = json!(false);
        let (n, first) = if out.failed.count > 0 {
            (out.failed.count, out.failed.first())
        } else {
            (out.skipped.count, out.skipped.first())
        };
        return Err(Problem::Partial(
            format!(
                "copied to {}, but {n} items were not copied ({first}), so the original was left in place",
                dest.display()
            ),
            result,
        ));
    }
    job.phase("deleting the original");
    let unchanged = |p: &LocalPath, i: &Info| -> Option<String> {
        if let Some(why) = never_deleted(p, i) {
            return Some(why);
        }
        match copied.get(&p.display().to_lowercase()) {
            None => Some("added while the folder was copied".into()),
            Some(f) if f.kind == "folder" && i.directory && !i.link() => None,
            Some(f) if *f == i.facts() => None,
            Some(_) => Some("it changed while it was copied".into()),
        }
    };
    let mut r = Removal::default();
    let was_canceled = delete_inside(open_folder_in(&src_parent, src_name, src, true)?, src, job, &unchanged, &mut r);
    let whole = !was_canceled && r.failed.count == 0 && r.left.count == 0 && delete_handle(&held).is_ok();
    result["left_behind"] = r.left.json();
    result["left_count"] = json!(r.left.count + r.failed.count);
    result["complete"] = json!(whole);
    if !whole {
        let first = if r.left.count > 0 { r.left.first() } else { r.failed.first() };
        let why = if was_canceled { "canceled while the original was deleted".to_string() } else { first };
        return Err(Problem::Partial(
            format!("copied to {}, but part of the original was left in place: {why}", dest.display()),
            result,
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_names_items_within_its_room() {
        let mut n = Named::default();
        let p = LocalPath::parse(r"C:\Data\file").unwrap();
        (0..NAMED + 5).for_each(|_| n.note(&p, "in use"));
        assert_eq!((n.json().as_array().unwrap().len(), n.count), (NAMED, NAMED as u64 + 5));
        assert_eq!(n.first(), format!(r"C:\Data\file (in use) and {} more", NAMED + 4));
        let mut n = Named::default();
        let long = LocalPath {
            drive: 'C',
            parts: vec!["\u{6f22}".repeat(255); 120],
        };
        (0..NAMED).for_each(|_| n.note(&long, "in use"));
        let v = n.json();
        assert!(!v.as_array().unwrap().is_empty() && v.to_string().len() < 2 * NAMED_BYTES);
        assert_eq!(n.count, NAMED as u64);
    }

    #[test]
    fn waiting_for_programs_to_let_go_has_an_end() {
        let s = Duration::from_secs;
        let mut w = Waits { each: s(1), left: s(3) };
        assert_eq!(w.limit(), s(1));
        w.took(Duration::from_millis(1)); // as long as deleting takes
        assert_eq!(w.left, s(3));
        w.took(s(1));
        w.took(s(1));
        w.took(Duration::from_millis(600));
        assert_eq!(w.limit(), Duration::from_millis(400));
        w.took(s(1));
        assert_eq!((w.left, w.limit()), (Duration::ZERO, Waits::AT_ONCE));
        assert_eq!(w.patience(), Duration::ZERO, "opening an item no longer waits either");
        assert_eq!(Waits::default().limit(), DELETE_WITHIN);
        assert_eq!(Waits::default().patience(), PATIENCE);
    }
}
