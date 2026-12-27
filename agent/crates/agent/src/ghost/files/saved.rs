//! Finished scans on the device's own disk (protocol 11.4), so that a technician who comes back, and one who looks for
//! the first time after a nightly scan, need not wait for a new one. A child of `scan`.
//!
//! - One file for each drive and for each of the last few folders, in the agent's data folder, which only SYSTEM and
//!   administrators can open. A scan has the names of folders and of the largest files, and no content.
//! - A file is written beside the one before it and then takes its place, so there is always a whole one. It ends with
//!   its hash; one that does not read as it was written is deleted.
//! - A scan belongs to the volume it was made of: a drive letter can stand for another disk tomorrow.
//! - What Ghost Shell changes on a drive while its scan is only in the file is noted, and read again when the scan is
//!   opened.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::super::super::pack::{Reader, Writer};
use super::*;

/// The first bytes of a file, and the version of what follows. A file of another version is not read.
const MAGIC: &[u8; 8] = b"ITKJDSK\x01";
const HASH: usize = 32;
/// The largest head and file that are read.
const MAX_HEAD: usize = 512 * 1024;
const MAX_FILE: u64 = 512 * 1024 * 1024;
/// Scans of whole drives, and of folders, that are kept.
const DRIVES: usize = 12;
const FOLDERS: usize = 3;
/// A scan this old says little about the drive.
const KEEP_FOR: i64 = 30 * 86_400 * 10_000_000;
/// What has to stay free on the agent's drive.
const LEAVE_FREE: u64 = 256 * 1024 * 1024;
/// Most changes noted for a scan until it is opened.
const MAX_CHANGES: usize = 1_000;

/// What is known of a saved scan without reading all of it.
#[derive(Clone, Serialize, Deserialize)]
struct Head {
    path: String,
    /// The volume's serial number.
    volume: u32,
    file_system: Option<String>,
    started_at: i64,
    finished_at: i64,
    seconds: u64,
    nightly: bool,
    truncated: Option<String>,
    /// As in [`Usage`]: allocated, size, files, folders, links.
    usage: [u64; 5],
}

struct Saved {
    head: Head,
    path: LocalPath,
    file: PathBuf,
    /// Made on the drive since the scan was saved.
    changes: Vec<Change>,
}

#[derive(Default)]
struct Store {
    dir: Option<PathBuf>,
    all: Vec<Saved>,
}

static STORE: Mutex<Store> = Mutex::new(Store {
    dir: None,
    all: Vec::new(),
});
/// Held while a scan is saved, so that two of the same folder do not get in each other's way.
static SAVING: Mutex<()> = Mutex::new(());

/// The serial number of the volume that has this letter now, if it is a disk of this device.
fn volume_now(letter: char) -> Option<u32> {
    open_root(letter, 0).ok().and_then(|r| volume_serial(&r))
}

fn delete(file: &Path) {
    if let Err(e) = std::fs::remove_file(file) {
        if e.kind() != io::ErrorKind::NotFound {
            log::warn!(target: "ghost", "could not delete {}: {e}", file.display());
        }
    }
}

/// Names the folder the scans are in, and looks at what is there.
pub fn init(dir: PathBuf) {
    let mut all = Vec::new();
    for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let file = e.path();
        match read_head(&file) {
            Some((head, path)) if file.extension().is_some_and(|x| x == "scan") => all.push(Saved {
                head,
                path,
                file,
                changes: Vec::new(),
            }),
            // One that was being written when the agent stopped, or that this agent cannot read.
            _ => delete(&file),
        }
    }
    let mut store = lock(&STORE);
    *store = Store { dir: Some(dir), all };
    tidy(&mut store);
}

/// Saves nothing from here on, and forgets what was.
#[cfg(test)]
pub fn forget() {
    *lock(&STORE) = Store::default();
}

fn read_head(file: &Path) -> Option<(Head, LocalPath)> {
    let mut f = File::open(file).ok()?;
    let mut start = [0; 12];
    f.read_exact(&mut start).ok()?;
    let mut text = vec![0; head_length(&start)?];
    f.read_exact(&mut text).ok()?;
    let head: Head = serde_json::from_slice(&text).ok()?;
    let path = LocalPath::parse(&head.path).ok()?;
    Some((head, path))
}

fn head_length(start: &[u8]) -> Option<usize> {
    let length = u32::from_le_bytes(start.strip_prefix(MAGIC)?.get(..4)?.try_into().ok()?) as usize;
    (length <= MAX_HEAD).then_some(length)
}

/// Deletes the scans there are too many of, and those that are too old.
fn tidy(store: &mut Store) {
    store.all.sort_by_key(|s| std::cmp::Reverse(s.head.started_at));
    let (mut drives, mut folders) = (0, 0);
    let oldest = now() - KEEP_FOR;
    store.all.retain(|s| {
        let (count, most) = if s.path.parts.is_empty() { (&mut drives, DRIVES) } else { (&mut folders, FOLDERS) };
        *count += 1;
        let keep = *count <= most && s.head.started_at > oldest;
        if !keep {
            delete(&s.file);
        }
        keep
    });
}

/// `saved` of `files.scan_status`: the scans that can be opened, the latest first.
pub fn list() -> Value {
    let mut volumes: HashMap<char, Option<u32>> = HashMap::new();
    let oldest = now() - KEEP_FOR;
    let heads: Vec<(char, Head)> = lock(&STORE).all.iter().map(|s| (s.path.drive, s.head.clone())).collect();
    heads
        .into_iter()
        .filter(|(drive, h)| {
            h.started_at > oldest && *volumes.entry(*drive).or_insert_with(|| volume_now(*drive)) == Some(h.volume)
        })
        .map(|(_, h)| {
            let [allocated, size, files, folders, links] = h.usage;
            json!({
                "path": h.path,
                "started_at": exact_time(h.started_at),
                "finished_at": exact_time(h.finished_at),
                "nightly": h.nightly,
                "truncated": h.truncated,
                "usage": Usage { allocated, size, files, folders, links }.json(),
            })
        })
        .collect()
}

/// When the latest saved scan with `path` in it began, on the volume that is there now.
pub fn started(path: &LocalPath) -> Option<i64> {
    let volume = volume_now(path.drive)?;
    let store = lock(&STORE);
    let of = store.all.iter().filter(|s| path.within(&s.path) && s.head.volume == volume);
    of.map(|s| s.head.started_at).filter(|t| *t > now() - KEEP_FOR).max()
}

/// Notes a change for the saved scans it concerns.
pub fn note(change: &Change) {
    for s in &mut lock(&STORE).all {
        let concerns = |p: &LocalPath| p.within(&s.path) || s.path.within(p);
        if (concerns(&change.item) || change.whole.iter().any(concerns)) && s.changes.len() < MAX_CHANGES {
            s.changes.push(change.clone());
        }
    }
}

/// Saves a finished scan in place of the one of the same folder before it, unless that one is newer.
pub fn keep(scan: &Scan) {
    if let Err(e) = save(scan) {
        log::warn!(target: "ghost", "the disk space scan of {} could not be saved: {e}", scan.path.display());
    }
}

fn save(scan: &Scan) -> Result<(), String> {
    let _one = lock(&SAVING);
    let (Some(volume), Some(dir)) = (scan.volume, lock(&STORE).dir.clone()) else {
        return Ok(());
    };
    let same = |s: &Saved| s.head.volume == volume && s.path.within(&scan.path) && scan.path.within(&s.path);
    if lock(&STORE).all.iter().any(|s| same(s) && s.head.started_at > scan.started_at) {
        return Ok(());
    }
    let Some((head, bytes)) = written(scan, volume)? else {
        return Ok(());
    };

    let text = |e: io::Error| e.to_string();
    std::fs::create_dir_all(&dir).map_err(text)?;
    let drive = dir.to_str().and_then(|d| LocalPath::parse(d).ok()).map(|p| p.drive);
    if let Some((_, free)) = drive.and_then(drive_space) {
        if free < bytes.len() as u64 + LEAVE_FREE {
            return Err("there is almost no space left on the agent's drive".into());
        }
    }
    let name = NameNumbers::of(&scan.path).number(&volume.to_string());
    let file = dir.join(format!("{name:016x}.scan"));
    let new = file.with_extension("new");
    let write = || {
        let mut f = File::create(&new)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&new, &file)
    };
    write().map_err(|e| {
        delete(&new);
        e.to_string()
    })?;

    let mut store = lock(&STORE);
    // A scan of a drive has everything the older ones of its folders have.
    store.all.retain(|s| {
        let older = s.head.volume == volume && s.path.within(&scan.path) && s.head.started_at <= scan.started_at;
        if older && s.file != file {
            delete(&s.file);
        }
        !older
    });
    store.all.push(Saved {
        head,
        path: scan.path.clone(),
        file,
        changes: Vec::new(),
    });
    tidy(&mut store);
    Ok(())
}

/// The file of a scan; `None` when its numbers are not whole.
fn written(scan: &Scan, volume: u32) -> Result<Option<(Head, Vec<u8>)>, String> {
    // Not while a change is being taken in: a folder has no numbers for a moment then.
    let _reading = lock(&scan.reading);
    let st = scan.state();
    let (Phase::Done, Some(finished_at), false) = (st.phase, st.finished_at, scan.cut.load(Ordering::Relaxed)) else {
        return Ok(None);
    };
    let u = st.tree.total(ROOT);
    let head = Head {
        path: scan.path.display(),
        volume,
        file_system: scan.file_system.clone(),
        started_at: scan.started_at,
        finished_at,
        seconds: st.seconds,
        nightly: scan.nightly,
        truncated: st.truncated.clone(),
        usage: [u.allocated, u.size, u.files, u.folders, u.links],
    };
    let text = serde_json::to_vec(&head).map_err(|e| e.to_string())?;
    if text.len() > MAX_HEAD {
        return Err("its path is too long".into());
    }
    let mut w = Writer(MAGIC.to_vec());
    w.0.extend((text.len() as u32).to_le_bytes());
    w.0.extend(text);
    let numbers = st.tree.write(&mut w);
    st.largest.write(&mut w, &numbers);
    st.shared.write(&mut w, &numbers);
    st.hard_links.write(&mut w, &numbers);
    st.cloud_only.write(&mut w, &numbers);
    w.number(st.loose.len() as u64);
    st.loose.iter().for_each(|id| w.id(*id as u64));
    w.number(st.unreadable.more);
    w.number(st.unreadable.list.len() as u64);
    for (path, why) in &st.unreadable.list {
        let names = &path.parts[scan.path.parts.len().min(path.parts.len())..];
        w.number(names.len() as u64);
        names.iter().for_each(|n| w.text(n));
        w.text(why);
    }
    drop(st);
    let hash = Sha256::digest(&w.0);
    w.0.extend_from_slice(&hash);
    Ok(Some((head, w.0)))
}

/// Reads the latest saved scan with `path` in it for a workspace; `None` when there is none.
pub fn open(workspace_id: i64, generation: u64, path: &LocalPath) -> Option<Scan> {
    let volume = volume_now(path.drive)?;
    loop {
        // The latest first; one that turns out to be damaged gives way to the next.
        let (file, root, changes) = {
            let store = lock(&STORE);
            let of = store.all.iter().filter(|s| path.within(&s.path) && s.head.volume == volume);
            let s = of.max_by_key(|s| s.head.started_at)?;
            (s.file.clone(), s.path.clone(), s.changes.clone())
        };
        // Not while it is being replaced.
        let read = {
            let _one = lock(&SAVING);
            read(&file)
        };
        if let Some((head, mut state)) = read {
            state.changes.extend(changes);
            return Some(Scan {
                file_system: head.file_system,
                started_at: head.started_at,
                nightly: head.nightly,
                ..Scan::new(workspace_id, generation, root, Some(volume), state)
            });
        }
        log::warn!(target: "ghost", "the saved disk space scan of {} cannot be read", root.display());
        delete(&file);
        lock(&STORE).all.retain(|s| s.file != file);
    }
}

fn read(file: &Path) -> Option<(Head, State)> {
    if std::fs::metadata(file).ok()?.len() > MAX_FILE {
        return None;
    }
    let bytes = std::fs::read(file).ok()?;
    let (content, hash) = bytes.split_at_checked(bytes.len().checked_sub(HASH)?)?;
    if Sha256::digest(content)[..] != *hash {
        return None;
    }
    let body = content.get(12..)?;
    let (text, body) = body.split_at_checked(head_length(content)?)?;
    let head: Head = serde_json::from_slice(text).ok()?;
    let root = LocalPath::parse(&head.path).ok()?;

    let r = &mut Reader(body);
    let tree = Tree::read(r, MAX_FOLDERS)?;
    let folders = tree.len();
    let mut state = State {
        phase: Phase::Done,
        finished_at: Some(head.finished_at),
        seconds: head.seconds,
        largest: Largest::read(r, LARGEST, folders)?,
        shared: Shared::read(r, folders)?,
        hard_links: Aside::read(r, folders)?,
        cloud_only: Aside::read(r, folders)?,
        truncated: head.truncated.clone(),
        ..State::new(tree)
    };
    for _ in 0..r.count(8)? {
        state.loose.push(r.id()? as i64);
    }
    let more = r.number()?;
    for _ in 0..r.count(2)? {
        let mut path = root.clone();
        for _ in 0..r.count(1)? {
            path.parts.push(r.text()?.to_string());
        }
        state.unreadable.note(&path, r.text()?.to_string());
    }
    state.unreadable.more = state.unreadable.more.saturating_add(more);
    r.0.is_empty().then_some((head, state))
}
