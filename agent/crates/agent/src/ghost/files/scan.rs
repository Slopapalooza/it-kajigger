//! What takes up the space in a folder or on a drive (protocol 11.4). A child of `win`, so every folder is opened the
//! same way: one component at a time, each as itself, never through a link.
//!
//! - A scan runs on its own thread, which reads one folder after another and pauses in between, so it never takes a
//!   whole processor core. (At a lower priority it would stand still on a busy device, where it is needed most.) It
//!   only reads folders, never a file's content.
//! - It keeps the sums of every folder and the largest files ([`usage`]), in memory, for one workspace. A folder is
//!   read anew when the technician looks at it, so the items shown are the ones a change will find.
//! - What a change did is read again before its answer goes out ([`changed`]). A folder that is read again gives up
//!   everything it counted first, so what moved is counted where it is now.
//! - A finished scan is saved on the device's disk ([`saved`]), and opened from there when the workspace has none.
//! - The nightly scan ([`Nightly`]) is one that belongs to no workspace. Nobody waits for it, so it does run at a lower
//!   priority.
//!
//! [`usage`]: super::super::usage

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use super::super::path::{Place, MAX_PATH_UNITS};
use super::super::usage::{Aside, LargeFile, Largest, Shared, Tree, Usage, ROOT};
use super::super::{kept_why, now, place, system_why, units, windows_folder, ScanListParams, DEFAULT_LIMIT, MAX_LIMIT};
use super::tree::{Named, NAMED};
use super::*;

#[path = "saved.rs"]
pub mod saved;

/// Most folders kept apart; what is in further ones counts in the folders above them.
const MAX_FOLDERS: usize = 500_000;
/// How many of the largest files a scan remembers.
const LARGEST: usize = 5_000;
/// Most files one `files.scan_largest` returns.
const MAX_LARGEST: usize = 500;
const DEFAULT_LARGEST: usize = 100;
/// How long looking at the largest files again may take: the server waits a minute.
const LARGEST_WITHIN: Duration = Duration::from_secs(20);
/// About how much text the items of an answer come to at most: paths can be very long, and a frame has room for 4 MiB.
const MAX_ANSWER: usize = 2 * 1024 * 1024;
/// Scans held on the device, one per workspace.
const MAX_SCANS: usize = 3;
/// How long a scan may read, in hours: one a technician waits for, and the nightly one.
const SCAN_HOURS: u32 = 2;
const NIGHTLY_HOURS: u32 = 5;
/// The most that one step counts for: a device that slept in the middle of it did not read all that time.
const LONGEST_STEP: Duration = Duration::from_secs(60);
/// The workspace of the nightly scan, which no real one has.
const NIGHTLY: i64 = i64::MIN;
/// A scan nobody asks for goes away.
const IDLE_FOR: Duration = Duration::from_secs(30 * 60);
/// After working this long, the scan pauses.
const WORK: Duration = Duration::from_millis(40);
const PAUSE: Duration = Duration::from_millis(10);
/// How long after a change a scan is saved again, once for all the changes that come together.
const SAVE_AFTER: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 10_000 });
/// Most unreadable folders remembered by name, and how long their paths may be together, in UTF-16 units.
const MAX_UNREADABLE: usize = 10_000;
const MAX_UNREADABLE_UNITS: usize = 1_000_000;
/// How long a change waits for reading other folders again, because they have another name of a file that went.
const HEIRS_WITHIN: Duration = Duration::from_secs(10);
/// Outside the Windows folder, files from this size on are checked for further names (hard links).
const SHARED_FROM: u64 = 1024 * 1024;

const ATTRIBUTE_SPARSE: u32 = 0x200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    Done,
    Canceled,
    Failed,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Running => "running",
            Phase::Done => "done",
            Phase::Canceled => "canceled",
            Phase::Failed => "failed",
        }
    }
}

/// A change made while the scan was still reading, or was only in its file: taken in when it is through, or opened.
#[derive(Clone)]
pub struct Change {
    /// Folders to read again with everything below them.
    whole: Vec<LocalPath>,
    /// The item that changed: the folder it is in is read again.
    item: LocalPath,
}

/// Folders that could not be read, with why.
#[derive(Default)]
struct Unreadable {
    list: Vec<(LocalPath, String)>,
    /// How long the paths in it are together.
    units: usize,
    more: u64,
}

impl Unreadable {
    fn note(&mut self, path: &LocalPath, why: String) {
        let units = self.units + path.length();
        if self.list.len() < MAX_UNREADABLE && units <= MAX_UNREADABLE_UNITS {
            self.list.push((path.clone(), why));
            self.units = units;
        } else {
            self.more += 1;
        }
    }

    fn forget(&mut self, gone: impl Fn(&LocalPath) -> bool) {
        self.list.retain(|(p, _)| !gone(p));
        self.units = self.list.iter().map(|(p, _)| p.length()).sum();
    }

    fn count(&self) -> u64 {
        self.list.len() as u64 + self.more
    }

    /// The first ones, as every answer names items.
    fn named(&self) -> Named {
        let mut n = Named::default();
        self.list.iter().take(NAMED).for_each(|(p, w)| n.note(p, w.clone()));
        n
    }
}

struct State {
    phase: Phase,
    error: Option<String>,
    finished_at: Option<i64>,
    seconds: u64,
    tree: Tree,
    largest: Largest,
    shared: Shared,
    /// Further names of files that count under another one.
    hard_links: Aside,
    cloud_only: Aside,
    unreadable: Unreadable,
    truncated: Option<String>,
    /// Files whose counted name went while another one is known.
    loose: Vec<i64>,
    /// They, or changes, are still being taken in, in the background.
    settling: bool,
    changes: VecDeque<Change>,
    /// Something was taken in since the scan was last saved, and somebody is on it.
    unsaved: bool,
    saving: bool,
}

impl State {
    fn new(tree: Tree) -> State {
        State {
            phase: Phase::Running,
            error: None,
            finished_at: None,
            seconds: 0,
            tree,
            largest: Largest::new(LARGEST),
            shared: Shared::default(),
            hard_links: Aside::default(),
            cloud_only: Aside::default(),
            unreadable: Unreadable::default(),
            truncated: None,
            loose: Vec::new(),
            settling: false,
            changes: VecDeque::new(),
            unsaved: false,
            saving: false,
        }
    }

    /// Takes back what the folders `picked` counted beside the tree: they are read again, or are gone. For folders
    /// that are gone it has to run before the tree gets new ones, which take their numbers.
    fn forget(&mut self, picked: impl Fn(&Tree, u32) -> bool) {
        let tree = &self.tree;
        let gone = |node: u32| picked(tree, node);
        self.largest.retain(|f| !gone(f.folder));
        self.loose.extend(self.shared.release(gone));
        self.hard_links.release(gone);
        self.cloud_only.release(gone);
    }
}

pub struct Scan {
    id: String,
    workspace_id: i64,
    generation: u64,
    path: LocalPath,
    windows: LocalPath,
    /// The volume's serial number.
    volume: Option<u32>,
    file_system: Option<String>,
    /// Made by the nightly scan, whoever looks at it now.
    nightly: bool,
    started: Instant,
    started_at: i64,
    asked: Mutex<Instant>,
    current: Mutex<String>,
    /// The technician stopped it: what was measured stays.
    canceled: AtomicBool,
    /// It was replaced or its workspace ended: nobody will look at it again.
    ended: AtomicBool,
    /// Reading stopped part-way because of that, so the numbers are not whole.
    cut: AtomicBool,
    /// Held by whoever reads folders into the scan.
    reading: Mutex<()>,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a folder counts.
#[derive(Clone, Copy)]
struct Spot {
    /// Its own node, or that of a folder above it when the scan has too many.
    node: u32,
    /// How many of the last names of its path lie below the node's folder: none for a folder with its own.
    below: usize,
}

/// A folder that was read, and its subfolders that are still to be. There is one of these for each level a scan is
/// down, with names only: folders may be nested thousands deep, and a path for each would take gigabytes then.
struct Level {
    dir: File,
    spot: Spot,
    left: std::vec::IntoIter<Sub>,
}

struct Sub {
    name: String,
    /// The name as the disk has it, when it is not valid text.
    raw: Option<Box<[u16]>>,
    /// Its node, unless the scan has too many.
    node: Option<u32>,
}

/// Numbers for the names in a folder, to tell the names of one file apart. The same for every way to write the case, and
/// the same in every version of the agent, as a saved scan has them (FNV-1a).
#[derive(Clone, Copy)]
struct NameNumbers(u64);

impl NameNumbers {
    fn of(folder: &LocalPath) -> NameNumbers {
        let start = NameNumbers(0xcbf2_9ce4_8422_2325).with(&folder.drive.to_lowercase().to_string());
        folder.parts.iter().fold(start, |h, name| h.with("\\").with(&name.to_lowercase()))
    }

    fn with(self, text: &str) -> NameNumbers {
        let step = |h: u64, b: u8| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        NameNumbers(text.bytes().fold(self.0, step))
    }

    fn number(self, name: &str) -> u64 {
        self.with("\\").with(&name.to_lowercase()).0
    }
}

/// Short turns of work with a pause after each, and how long they came to.
struct Turns {
    since: Instant,
    took: Duration,
}

impl Turns {
    fn pause(&mut self) {
        let worked = self.since.elapsed();
        if worked >= WORK {
            std::thread::sleep(PAUSE);
            self.took += worked.min(LONGEST_STEP) + PAUSE;
            self.since = Instant::now();
        }
    }
}

/// A file that may have further names.
struct MaybeShared {
    id: i64,
    file: Usage,
    name: String,
}

/// What one folder holds itself.
#[derive(Default)]
struct Found {
    own: Usage,
    shared: Vec<MaybeShared>,
    cloud_only: Usage,
    folders: Vec<Sub>,
    large: Vec<(u64, String)>,
}

/// What an item says itself, where the folder's list is not enough.
fn standard(dir: &File, e: &Entry) -> Option<FILE_STANDARD_INFO> {
    let how = How {
        access: FILE_READ_ATTRIBUTES,
        share: SHARE_ALL,
        options: FILE_OPEN_REPARSE_POINT,
        disposition: FILE_OPEN,
    };
    let f = nt_create_within(Some(dir), &e.units(), how, Duration::ZERO).ok()?;
    query(&f, FileStandardInfo).ok()
}

/// The space a file takes up on the disk. A folder lists the files Windows compressed itself (`compact /exe`, compact
/// installs) with none at all; those are asked for one by one.
fn on_disk(dir: &File, e: &Entry) -> u64 {
    if e.allocated > 0 || e.size == 0 || cloud_only(e.attributes) || e.attributes & ATTRIBUTE_SPARSE != 0 {
        return e.allocated;
    }
    standard(dir, e).map_or(0, |s| s.AllocationSize.max(0) as u64)
}

/// A subfolder, opened as itself for reading. `Err(None)` when it is not there anymore (or is a link now).
fn open_subfolder(parent: &File, name: &[u16]) -> Result<File, Option<String>> {
    let how = How {
        access: FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
        share: SHARE_ALL,
        options: FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        disposition: FILE_OPEN,
    };
    let f = nt_create_within(Some(parent), name, how, Duration::ZERO)
        .map_err(|s| (!not_found(s) && s != STATUS_DELETE_PENDING).then(|| status_text(s)))?;
    match info_of(&f) {
        Ok(i) if i.link() => Err(None),
        Ok(_) => Ok(f),
        Err(e) => Err(Some(e.to_string())),
    }
}

/// Whether a folder could not be opened because it is not there anymore (or is a link now).
fn is_gone(p: &Problem) -> bool {
    match p {
        Problem::Failed(e) => e.ends_with(&format!(": {}", status_text(STATUS_OBJECT_NAME_NOT_FOUND))),
        Problem::Refused(_) => true,
        _ => false,
    }
}

impl Scan {
    fn new(workspace_id: i64, generation: u64, path: LocalPath, volume: Option<u32>, state: State) -> Scan {
        Scan {
            id: format!("s-{}", uuid::Uuid::new_v4().as_simple()),
            workspace_id,
            generation,
            path,
            windows: windows_folder(),
            volume,
            file_system: None,
            nightly: false,
            started: Instant::now(),
            started_at: now(),
            asked: Mutex::new(Instant::now()),
            current: Mutex::new(String::new()),
            canceled: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            reading: Mutex::new(()),
            state: Mutex::new(state),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The names from the scan's folder down to `path`, when it is in there.
    fn below(&self, path: &LocalPath) -> Option<Vec<String>> {
        path.within(&self.path)
            .then(|| path.parts[self.path.parts.len()..].to_vec())
    }

    /// The path of a node, with the names as the disk has them.
    fn path_of(&self, tree: &Tree, node: u32) -> LocalPath {
        let mut p = self.path.clone();
        p.parts.extend(tree.parts(node));
        p
    }

    /// Whether to stop reading. The scan itself can be stopped; what is read again after a change ends with the scan.
    fn stopped(&self, first: bool) -> bool {
        let ended = self.ended.load(Ordering::Relaxed);
        if ended {
            self.cut.store(true, Ordering::Relaxed);
        }
        ended || (first && self.canceled.load(Ordering::Relaxed))
    }

    /// Whether a file is checked for further names (hard links): every file would take too much memory.
    fn may_share(&self, in_windows: bool, e: &Entry, allocated: u64) -> bool {
        let numbered = self.file_system.as_deref() == Some("NTFS") && e.id != 0 && e.id != -1;
        numbered && (in_windows || allocated >= SHARED_FROM)
    }

    /// Reads what a folder holds itself, and whether it was read to its end (it is not when the scan was stopped). An
    /// error part-way still leaves what was read before it.
    fn look(&self, dir: &File, path: &LocalPath, first: bool) -> (Found, io::Result<bool>) {
        let mut f = Found::default();
        let in_windows = path.within(&self.windows);
        let floor = self.state().largest.floor();
        let read = each_entry(dir, |e| {
            if e.link {
                f.own.links += 1;
            } else if e.folder {
                f.own.folders += 1;
                if cloud_folder(e.attributes) {
                    f.cloud_only.folders += 1; // reading it would fetch its list
                } else {
                    f.folders.push(Sub {
                        name: e.name,
                        raw: e.raw,
                        node: None,
                    });
                }
            } else {
                let file = Usage {
                    allocated: on_disk(dir, &e),
                    size: e.size,
                    files: 1,
                    ..Usage::default()
                };
                if cloud_only(e.attributes) {
                    f.cloud_only.add(&file);
                }
                if self.may_share(in_windows, &e, file.allocated) {
                    f.shared.push(MaybeShared {
                        id: e.id,
                        file,
                        name: e.name,
                    });
                } else {
                    f.own.add(&file);
                    if file.allocated > 0 && file.allocated >= floor {
                        f.large.push((file.allocated, e.name));
                    }
                }
            }
            !self.stopped(first)
        });
        (f, read)
    }

    /// Reads the folder at `path` into the scan, and returns it with its subfolders that are still to be read. `first`
    /// is the scan itself; afterwards, a folder that is read again has nodes already, and only what is new in it is
    /// returned.
    fn read(&self, dir: File, path: &LocalPath, spot: Spot, first: bool) -> Option<Level> {
        let (found, read) = self.look(&dir, path, first);
        if matches!(read, Ok(false)) {
            return None; // stopped part-way: it counts as not read
        }
        let node = spot.node;
        let mut guard = self.state();
        let st = &mut *guard;
        if let Err(e) = &read {
            st.unreadable.note(path, e.to_string());
        }
        let mut own = found.own;
        let mut large = found.large;
        let numbers = NameNumbers::of(path);
        for f in found.shared {
            if st.shared.counts(f.id, node, numbers.number(&f.name)) {
                own.add(&f.file);
                large.push((f.file.allocated, f.name));
            } else {
                st.hard_links.add(node, &f.file);
            }
        }
        st.cloud_only.add(node, &found.cloud_only);
        if spot.below == 0 {
            st.tree.set_own(node, own);
        } else {
            st.tree.add_merged(node, &own);
        }
        let floor = st.largest.floor();
        large.retain(|(allocated, _)| *allocated >= floor);
        if !large.is_empty() {
            let above: String = path.parts[path.parts.len() - spot.below..]
                .iter()
                .map(|n| format!("{n}\\"))
                .collect();
            for (allocated, name) in large {
                st.largest.offer(LargeFile {
                    allocated,
                    folder: node,
                    name: format!("{above}{name}").into(),
                });
            }
        }

        // Names that are not valid text may read the same, so one name can have several nodes.
        let mut had: HashMap<String, Vec<u32>> = HashMap::new();
        if spot.below == 0 {
            for (id, name) in st.tree.children(node) {
                had.entry(name.to_string()).or_default().push(id);
            }
        }
        let mut fresh = found.folders;
        fresh.retain(|f| had.get_mut(&f.name).and_then(Vec::pop).is_none());
        had.retain(|_, nodes| !nodes.is_empty());
        // What is not in the list is gone, if the list is whole.
        if !had.is_empty() && read.is_ok() {
            let gone: HashSet<u32> = had.values().flatten().copied().collect();
            st.tree.keep_children(node, |id| !gone.contains(&id));
            st.forget(|tree, id| tree.gone(id));
            st.unreadable
                .forget(|p| p.within(path) && p.parts.get(path.parts.len()).is_some_and(|name| had.contains_key(name)));
        }
        // A folder in one without a node has none either.
        if spot.below == 0 {
            for f in &mut fresh {
                f.node = st.tree.add_child(node, &f.name);
            }
        }
        Some(Level {
            dir,
            spot,
            left: fresh.into_iter(),
        })
    }

    /// Reads the subfolders of `top`, the folder at `path`, and everything below them.
    fn walk(&self, top: Option<Level>, mut path: LocalPath, first: bool) {
        let hours = if self.nightly { NIGHTLY_HOURS } else { SCAN_HOURS };
        let mut turns = Turns {
            since: Instant::now(),
            took: Duration::ZERO,
        };
        let mut levels: Vec<Level> = top.into_iter().collect();
        while let Some(level) = levels.last_mut() {
            if self.stopped(first) {
                return;
            }
            let Some(sub) = level.left.next() else {
                levels.pop();
                if !levels.is_empty() {
                    path.parts.pop();
                }
                continue;
            };
            let name = units(&sub.name, sub.raw.as_deref());
            path.parts.push(sub.name);
            if first {
                if turns.took > Duration::from_secs(3600) * hours {
                    self.state().truncated = Some(format!("the scan took longer than {hours} hours and was stopped"));
                    return;
                }
                *lock(&self.current) = path.display();
                turns.pause();
            }
            let spot = Spot {
                node: sub.node.unwrap_or(level.spot.node),
                below: if sub.node.is_some() { 0 } else { level.spot.below + 1 },
            };
            let opened = if path.length() > MAX_PATH_UNITS {
                Err(Some("its path is too long to open".into()))
            } else {
                open_subfolder(&level.dir, &name)
            };
            let next = match opened {
                Ok(dir) => self.read(dir, &path, spot, first),
                Err(None) => {
                    // Nothing refers to its node yet.
                    if let Some(node) = sub.node {
                        self.state().tree.remove(node);
                    }
                    None
                }
                Err(Some(why)) => {
                    self.state().unreadable.note(&path, why);
                    None
                }
            };
            match next {
                Some(next) => levels.push(next),
                None => {
                    path.parts.pop();
                }
            }
        }
    }

    /// Reads one folder of the scan again: with everything below it (`whole`), or only what it holds itself, what is
    /// new in it, and what is gone from it. A folder the scan has no numbers for stays without.
    fn read_again(&self, path: &LocalPath, whole: bool) {
        let Some(parts) = self.below(path) else { return };
        let (path, spot) = {
            let st = self.state();
            let Some(node) = st.tree.find(&parts).filter(|n| st.tree.known(*n).is_some()) else {
                return;
            };
            (self.path_of(&st.tree, node), Spot { node, below: 0 })
        };
        let opened = open_folder(&path);
        // A name that is not valid text is not kept as the disk has it, so nothing is found by it.
        let unsure = path.parts.iter().any(|n| n.contains(char::REPLACEMENT_CHARACTER));
        let dir = {
            let mut guard = self.state();
            let st = &mut *guard;
            let dir = match opened {
                Ok(dir) => Some(dir),
                Err(p) if is_gone(&p) && !unsure => None,
                Err(_) => return, // it cannot be looked at now: its numbers stay
            };
            if dir.is_none() && spot.node != ROOT {
                st.tree.remove(spot.node);
                st.forget(|tree, id| tree.gone(id));
                st.unreadable.forget(|p| p.within(&path));
                return;
            }
            if whole || dir.is_none() {
                st.tree.keep_children(spot.node, |_| false);
                st.forget(|tree, id| tree.gone(id));
                st.unreadable.forget(|p| p.within(&path));
            } else {
                // This folder's own, and those below it that are read again because they have no node.
                let (tree, top) = (&st.tree, self.path.parts.len());
                let merged = tree.merged(spot.node);
                st.unreadable
                    .forget(|p| p.within(&path) && (path.within(p) || merged && tree.find(&p.parts[top..]).is_none()));
            }
            st.tree.clear_merged(spot.node);
            st.forget(|_, id| id == spot.node);
            if dir.is_none() {
                st.tree.set_own(ROOT, Usage::default());
            }
            dir
        };
        if let Some(dir) = dir {
            let top = self.read(dir, &path, spot, false);
            self.walk(top, path, false);
        }
    }

    /// The nearest folder at or above `path` that has numbers. A folder made since the scan, or one it had no room
    /// for, comes into the numbers when the one above it is read again.
    fn nearest(&self, path: &LocalPath) -> Option<LocalPath> {
        let mut parts = self.below(path)?;
        let st = self.state();
        loop {
            if let Some(node) = st.tree.find(&parts).filter(|n| st.tree.known(*n).is_some()) {
                return Some(self.path_of(&st.tree, node));
            }
            parts.pop()?;
        }
    }

    fn take_in(&self, c: &Change) {
        // The scan's own folder went, or one it is in.
        if c.whole.iter().any(|p| self.path.within(p)) {
            self.read_again(&self.path, true);
        } else if self.path.within(&c.item) {
            self.read_again(&self.path, false);
        }
        // What a change made, moved, or took away is looked at anew, also when the scan knows a folder by that name: it
        // may be another one.
        c.whole.iter().for_each(|p| self.let_go(p));
        let mut again: Vec<LocalPath> = Vec::new();
        for p in std::iter::once(&c.item).chain(&c.whole) {
            let folder = p.parent().and_then(|f| self.nearest(&f));
            if let Some(folder) = folder.filter(|f| !again.contains(f)) {
                self.read_again(&folder, false);
                again.push(folder);
            }
        }
    }

    /// Lets go of what is known of a folder inside the scan: when the one above it is read again, it is new there.
    fn let_go(&self, path: &LocalPath) {
        let Some(parts) = self.below(path).filter(|p| !p.is_empty()) else {
            return;
        };
        let mut guard = self.state();
        let st = &mut *guard;
        if let Some(node) = st.tree.find(&parts) {
            st.tree.remove(node);
            st.forget(|tree, id| tree.gone(id));
            st.unreadable.forget(|p| p.within(path));
        }
    }

    /// Counts the files that counted under a name that went, and still have another one, under that one: the folder it
    /// is in is read again. Whether that is through; it is not when it took longer than `within`.
    fn settle(&self, within: Duration) -> bool {
        let began = Instant::now();
        loop {
            let folder = {
                let mut st = self.state();
                loop {
                    let Some(id) = st.loose.pop() else { return true };
                    if let Some(node) = st.shared.heir(id) {
                        break self.path_of(&st.tree, node);
                    }
                }
            };
            if self.stopped(false) {
                return true;
            }
            self.read_again(&folder, false);
            if began.elapsed() >= within {
                return self.state().loose.is_empty();
            }
        }
    }

    fn run(&self, root: File) {
        let _reading = lock(&self.reading);
        let spot = Spot { node: ROOT, below: 0 };
        let top = self.read(root, &self.path, spot, true);
        self.walk(top, self.path.clone(), true);
        loop {
            let change = {
                let mut st = self.state();
                // In the order they were made: what moved leaves the old place before it comes to the new one.
                let Some(c) = st.changes.pop_front() else {
                    // Under the same lock as the last look for changes: a later one is taken in by whoever made it.
                    let canceled = self.canceled.load(Ordering::Relaxed);
                    self.finish(&mut st, if canceled { Phase::Canceled } else { Phase::Done }, None);
                    return;
                };
                c
            };
            self.take_in(&change);
            while !self.settle(HEIRS_WITHIN) {}
        }
    }

    fn finish(&self, st: &mut State, phase: Phase, error: Option<String>) {
        st.phase = phase;
        st.error = error;
        st.finished_at = Some(now());
        st.seconds = self.started.elapsed().as_secs();
        lock(&self.current).clear();
    }

    fn json(&self) -> Value {
        let drive = drive_space(self.path.drive);
        let current = lock(&self.current).clone();
        let st = self.state();
        let (hard_links, cloud_only) = (st.hard_links.total(), st.cloud_only.total());
        json!({
            "scan_id": self.id,
            "path": self.path.display(),
            "state": st.phase.name(),
            "error": st.error,
            "started_at": exact_time(self.started_at),
            "finished_at": st.finished_at.and_then(exact_time),
            "seconds": if st.phase == Phase::Running { self.started.elapsed().as_secs() } else { st.seconds },
            "current": (!current.is_empty()).then_some(current),
            "drive": drive.map(|(size, free)| json!({ "size": size, "free": free, "file_system": self.file_system })),
            "usage": st.tree.total(ROOT).json(),
            "hard_links": { "files": hard_links.files, "allocated": hard_links.allocated },
            "cloud_only": { "files": cloud_only.files, "folders": cloud_only.folders, "size": cloud_only.size },
            "unreadable": st.unreadable.named().json(),
            "unreadable_count": st.unreadable.count(),
            "truncated": st.truncated,
            "settling": st.settling,
            "nightly": self.nightly,
        })
    }

    /// The path a technician asked for, which has to be in the scan, or the scan's own.
    fn asked_path(&self, path: Option<&str>) -> Result<LocalPath, Problem> {
        let Some(text) = path else { return Ok(self.path.clone()) };
        let p = local_path(text)?;
        if !p.within(&self.path) {
            return Err(Problem::Failed(format!(
                "{} is not in this scan of {}",
                p.display(),
                self.path.display()
            )));
        }
        Ok(p)
    }
}

// --------------------------------------------------------------------------- the scans of the device

static SCANS: Mutex<Vec<Arc<Scan>>> = Mutex::new(Vec::new());

/// The threads that work on scans, for [`wait_for_threads`].
#[cfg(test)]
static THREADS: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());

/// Starts a thread that works on a scan: one that reads it, saves it again, or takes changes in.
fn in_background(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    let thread = std::thread::Builder::new().name(name.into()).spawn(work)?;
    #[cfg(test)]
    lock(&THREADS).push(thread);
    #[cfg(not(test))]
    drop(thread);
    Ok(())
}

/// Waits until the threads of all scans so far have ended, and says whether they did within `limit`. The agent never
/// waits for them: a scan that changed is saved again a moment later, also when its workspace has closed by then. A
/// test does, because the next one names another folder for the saved scans, and that scan would be saved there.
#[cfg(test)]
pub fn wait_for_threads(limit: Duration) -> bool {
    let began = Instant::now();
    loop {
        let left = {
            let mut threads = lock(&THREADS);
            threads.retain(|t| !t.is_finished());
            threads.len()
        };
        if left == 0 || began.elapsed() > limit {
            return left == 0;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Drops the scans `gone` picks; their threads stop within a moment.
fn drop_scans(all: &mut Vec<Arc<Scan>>, gone: impl Fn(&Scan) -> bool) {
    all.retain(|s| {
        let drop = gone(s);
        if drop {
            s.ended.store(true, Ordering::Relaxed);
        }
        !drop
    });
}

fn find(workspace_id: i64, id: &str) -> Result<Arc<Scan>, Problem> {
    let scan = lock(&SCANS)
        .iter()
        .find(|s| s.workspace_id == workspace_id && s.id == id)
        .cloned();
    let Some(scan) = scan else {
        return Err(Problem::Partial(
            "the device no longer has this scan; scan again".into(),
            json!({ "gone": true }),
        ));
    };
    *lock(&scan.asked) = Instant::now();
    Ok(scan)
}

/// `files.scan`: starts measuring a folder or a drive in the background, in place of the workspace's scan before it.
/// `generation` is the workspace's, which the server raises when it replaces the workspace's grant.
pub fn start(workspace_id: i64, generation: u64, path: &LocalPath) -> Result<Value, Problem> {
    let scan = begin(workspace_id, generation, path)?;
    Ok(json!({ "scan": scan.json() }))
}

fn begin(workspace_id: i64, generation: u64, path: &LocalPath) -> Result<Arc<Scan>, Problem> {
    // A folder that cannot be opened is refused here, and the scan before it stays.
    let root = open_folder(path)?;
    let nightly = workspace_id == NIGHTLY;
    // The name as the disk has it, so paths read the same everywhere.
    let named = final_path(&root).filter(|p| p.drive == path.drive).unwrap_or_else(|| path.clone());
    let state = State::new(Tree::new(MAX_FOLDERS));
    let scan = Arc::new(Scan {
        file_system: volume_names(&root).map(|(_, fs)| fs),
        nightly,
        current: Mutex::new(path.display()),
        ..Scan::new(workspace_id, generation, named, volume_serial(&root), state)
    });
    enter(&scan)?;
    let worker = scan.clone();
    let started = in_background("disk-space", move || {
        if nightly {
            // SAFETY: changes how this thread, which ends with the scan, is given the processor and the disks.
            unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
        }
        let run = std::panic::AssertUnwindSafe(|| worker.run(root));
        if std::panic::catch_unwind(run).is_err() {
            log::error!(target: "ghost", "the disk space scan stopped unexpectedly");
            worker.finish(
                &mut worker.state(),
                Phase::Failed,
                Some("the scan stopped unexpectedly".into()),
            );
        }
        saved::keep(&worker);
        if nightly {
            lock(&SCANS).retain(|s| s.id != worker.id);
        }
    });
    if let Err(e) = started {
        drop_scans(&mut lock(&SCANS), |s| s.id == scan.id);
        return Err(Problem::Failed(format!("the scan could not start: {e}")));
    }
    Ok(scan)
}

/// Puts a scan in the place of the one its workspace has.
fn enter(scan: &Arc<Scan>) -> Result<(), Problem> {
    let mut all = lock(&SCANS);
    let own = |s: &Scan| s.workspace_id == scan.workspace_id;
    // A call that took long, for a grant that has been replaced since.
    if all.iter().any(|s| own(s) && s.generation > scan.generation) {
        return Err(Problem::Refused("this workspace was replaced by a newer one".into()));
    }
    if scan.workspace_id == NIGHTLY {
        if all.iter().any(|s| s.path.drive == scan.path.drive && s.state().phase == Phase::Running) {
            return Err(Problem::Refused("a technician is scanning this drive".into()));
        }
    } else if all.iter().filter(|s| !own(s) && s.workspace_id != NIGHTLY).count() >= MAX_SCANS {
        return Err(Problem::Refused(format!(
            "the device already holds {MAX_SCANS} scans for other technicians; try again when one of them is done"
        )));
    }
    // The nightly scan makes way for one that somebody waits for, and starts again later.
    let running = scan.state().phase == Phase::Running;
    drop_scans(&mut all, |s| own(s) || running && s.workspace_id == NIGHTLY && s.path.drive == scan.path.drive);
    all.push(scan.clone());
    Ok(())
}

/// `files.scan_open`: shows the latest saved scan with `path` in it, in place of the workspace's scan.
pub fn open(workspace_id: i64, generation: u64, path: &LocalPath) -> Result<Value, Problem> {
    let own = lock(&SCANS).iter().find(|s| s.workspace_id == workspace_id).cloned();
    if let Some(s) = own {
        let phase = s.state().phase;
        if phase == Phase::Running {
            return Err(Problem::Failed(format!(
                "a scan of {} is still running in this workspace; wait until it is done, or stop it",
                s.path.display()
            )));
        }
        // What the workspace has may be the very scan that was saved.
        if phase == Phase::Done && path.within(&s.path) && saved::started(path).is_none_or(|t| t <= s.started_at) {
            *lock(&s.asked) = Instant::now();
            return Ok(json!({ "scan": s.json() }));
        }
    }
    let Some(scan) = saved::open(workspace_id, generation, path).map(Arc::new) else {
        return Err(Problem::Failed(format!("the device has no saved scan of {}", path.display())));
    };
    enter(&scan)?;
    if !scan.state().changes.is_empty() {
        save_later(&scan);
    }
    settle_later(&scan);
    Ok(json!({ "scan": scan.json() }))
}

/// The nightly scan of a drive. It ends when this is let go of.
pub struct Nightly(Arc<Scan>);

impl Nightly {
    /// Fails when the drive cannot be read, and while a technician's scan of it runs.
    pub fn start(drive: char) -> Result<Nightly, Problem> {
        begin(NIGHTLY, 0, &LocalPath::root(drive)).map(Nightly)
    }

    /// Whether it was ended before it was through, by a technician's scan; `None` while it runs.
    pub fn ended(&self) -> Option<bool> {
        if self.0.ended.load(Ordering::Relaxed) {
            return Some(true);
        }
        let runs = lock(&SCANS).iter().any(|s| s.id == self.0.id);
        (!runs).then_some(false)
    }
}

impl Drop for Nightly {
    fn drop(&mut self) {
        end(NIGHTLY, &self.0.id);
    }
}

/// The drives the nightly scan reads, the one Windows is on first: disks that stay in the device.
pub fn nightly_drives() -> Vec<char> {
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives: Vec<char> = (b'A'..=b'Z')
        .filter(|l| mask & (1 << (l - b'A')) != 0)
        .map(char::from)
        .filter(|l| dos_device(*l).is_some_and(|d| classify_device(&d).is_ok()))
        // SAFETY: a NUL-terminated root path of a drive found to be a local disk.
        .filter(|l| unsafe { GetDriveTypeW(wide(format!("{l}:\\")).as_ptr()) } == DRIVE_FIXED)
        .collect();
    let windows = windows_folder().drive;
    drives.sort_by_key(|l| *l != windows);
    drives
}

/// `files.scan_status`: the workspace's scan, or null, and the scans that are saved on the device.
pub fn status(workspace_id: i64) -> Value {
    let scan = lock(&SCANS).iter().find(|s| s.workspace_id == workspace_id).cloned();
    if let Some(s) = &scan {
        *lock(&s.asked) = Instant::now();
    }
    json!({ "scan": scan.map(|s| s.json()), "saved": saved::list() })
}

/// `files.scan_cancel`: stops a running scan; what it measured stays.
pub fn cancel(workspace_id: i64, id: &str) -> Result<Value, Problem> {
    let scan = find(workspace_id, id)?;
    let running = scan.state().phase == Phase::Running;
    scan.canceled.store(true, Ordering::Relaxed);
    Ok(json!({ "canceled": running }))
}

/// Forgets one scan, if it is still there.
pub fn end(workspace_id: i64, id: &str) {
    drop_scans(&mut lock(&SCANS), |s| s.workspace_id == workspace_id && s.id == id);
}

/// Forgets the scan of a workspace that closed, expired, or was replaced.
pub fn end_workspace(workspace_id: i64) {
    drop_scans(&mut lock(&SCANS), |s| s.workspace_id == workspace_id);
}

/// Forgets the scans nobody has asked for in a while. A change of the workspace may take longer than that, and its
/// technician then wants to see what it freed.
pub fn purge() {
    drop_scans(&mut lock(&SCANS), |s| {
        if s.workspace_id == NIGHTLY {
            return false;
        }
        let mut asked = lock(&s.asked);
        if super::super::jobs::any(s.workspace_id) {
            *asked = Instant::now();
        }
        asked.elapsed() > IDLE_FOR
    });
}

/// Takes a change into every scan it concerns: the folder `item` is in, and what the change made, moved, or took away
/// (`whole`) with everything below it. Called when the change is through, also when it failed part-way.
pub fn changed(whole: &[&LocalPath], item: &LocalPath) {
    let change = Change {
        whole: whole.iter().map(|p| (*p).clone()).collect(),
        item: item.clone(),
    };
    let scans: Vec<Arc<Scan>> = lock(&SCANS)
        .iter()
        .filter(|s| s.path.drive == item.drive)
        .cloned()
        .collect();
    for scan in scans {
        {
            let mut st = scan.state();
            if st.phase == Phase::Running {
                st.changes.push_back(change.clone());
                continue;
            }
        }
        {
            let _reading = lock(&scan.reading);
            scan.take_in(&change);
            scan.settle(HEIRS_WITHIN);
        }
        settle_later(&scan);
        save_later(&scan);
    }
    // Last, so that a scan saved meanwhile without this change does not lose it.
    saved::note(&change);
}

/// Saves a finished scan again in a moment, with what was taken in since.
fn save_later(scan: &Arc<Scan>) {
    {
        let mut st = scan.state();
        st.unsaved = true;
        if st.phase != Phase::Done || std::mem::replace(&mut st.saving, true) {
            return;
        }
    }
    let worker = scan.clone();
    let started = in_background("disk-space-save", move || loop {
        std::thread::sleep(SAVE_AFTER);
        {
            let mut st = worker.state();
            if st.settling {
                continue;
            }
            st.unsaved = false;
        }
        saved::keep(&worker);
        let mut st = worker.state();
        if !st.unsaved {
            st.saving = false;
            return;
        }
    });
    if let Err(e) = started {
        log::warn!(target: "ghost", "a disk space scan was not saved again after a change: {e}");
        scan.state().saving = false;
    }
}

/// Goes on in the background with changes a scan was opened with, and with [`Scan::settle`] when a change left more than
/// it could wait for.
fn settle_later(scan: &Arc<Scan>) {
    {
        let mut st = scan.state();
        if st.loose.is_empty() && st.changes.is_empty() || std::mem::replace(&mut st.settling, true) {
            return;
        }
    }
    let worker = scan.clone();
    let started = in_background("disk-space-settle", move || loop {
        {
            // In short turns, so that a change that comes meanwhile gets its own.
            let _reading = lock(&worker.reading);
            let change = worker.state().changes.pop_front();
            if let Some(c) = change {
                worker.take_in(&c);
            } else if worker.settle(WORK) {
                worker.state().settling = false;
                return;
            }
        }
        std::thread::sleep(PAUSE);
    });
    if let Err(e) = started {
        log::warn!(target: "ghost", "a disk space scan does not have all changes: {e}");
        let mut st = scan.state();
        st.loose.clear();
        st.changes.clear();
        st.settling = false;
        st.truncated = Some("what changed since could not be counted again".into());
    }
}

// --------------------------------------------------------------------------- looking at a scan

struct Row {
    entry: Entry,
    usage: Option<Usage>,
    /// A file that counts under another of its names, there or in another folder.
    elsewhere: bool,
}

/// Puts an item into an answer, if there is room for it.
fn fits(items: &mut Vec<Value>, bytes: &mut usize, v: Value) -> bool {
    *bytes += v.to_string().len();
    let fits = items.is_empty() || *bytes <= MAX_ANSWER;
    if fits {
        items.push(v);
    }
    fits
}

fn row_json(dir: &File, folder: &LocalPath, r: &Row) -> Value {
    let mut v = entry_json(dir, folder, &r.entry);
    let path = folder.child(&r.entry.name);
    let real_folder = r.entry.folder && !r.entry.link;
    v["usage"] = json!(r.usage.map(|u| u.json()));
    v["counted_elsewhere"] = json!(r.elsewhere);
    v["kept"] = json!(real_folder.then(|| kept_why(&path)).flatten());
    v["system"] = json!(real_folder.then(|| system_why(&path)).flatten());
    v
}

/// Sorts the rows of a folder; items without numbers come last whatever the direction.
fn sort_rows(rows: &mut [Row], sort: &str, desc: bool) {
    let number = |r: &Row| match sort {
        "size" => r.usage.map(|u| u.size),
        "files" => r.usage.map(|u| u.files),
        _ => r.usage.map(|u| u.allocated),
    };
    let name = |r: &Row| r.entry.name.to_lowercase();
    rows.sort_by_cached_key(name);
    let turn = |o: std::cmp::Ordering| if desc { o.reverse() } else { o };
    match sort {
        "name" if desc => rows.reverse(),
        "name" => {}
        "modified" => rows.sort_by(|a, b| turn(a.entry.modified.cmp(&b.entry.modified))),
        _ => rows.sort_by(|a, b| match (number(a), number(b)) {
            (Some(x), Some(y)) => turn(x.cmp(&y)),
            (x, y) => y.is_some().cmp(&x.is_some()),
        }),
    }
}

/// `files.scan_list`: one folder of the scan as it is now, with what each item takes up.
pub fn list(workspace_id: i64, p: &ScanListParams) -> Result<Value, Problem> {
    let scan = find(workspace_id, &p.scan_id)?;
    let path = scan.asked_path(p.path.as_deref())?;
    let dir = open_folder(&path)?;
    // As the disk has the names, however they were asked for.
    let path = final_path(&dir).filter(|p| p.within(&scan.path)).unwrap_or(path);
    let (entries, truncated) = enumerate(&dir).map_err(|e| io_fail(&path, e))?;
    let sizes: Vec<u64> = entries
        .iter()
        .map(|e| if e.folder || e.link { 0 } else { on_disk(&dir, e) })
        .collect();

    let parts = scan.below(&path).unwrap_or_default();
    let numbers = NameNumbers::of(&path);
    let in_windows = path.within(&scan.windows);
    let (usage, mut rows) = {
        let st = scan.state();
        let node = st.tree.find(&parts);
        let nodes: HashMap<&str, u32> = node
            .into_iter()
            .flat_map(|n| st.tree.children(n))
            .map(|(id, name)| (name, id))
            .collect();
        let rows: Vec<Row> = entries
            .into_iter()
            .zip(sizes)
            .map(|(e, allocated)| {
                let usage = if e.link {
                    Some(Usage {
                        links: 1,
                        ..Usage::default()
                    })
                } else if e.folder {
                    nodes.get(e.name.as_str()).and_then(|n| st.tree.known(*n))
                } else {
                    Some(Usage {
                        allocated,
                        size: e.size,
                        files: 1,
                        ..Usage::default()
                    })
                };
                let elsewhere = !e.folder
                    && !e.link
                    && scan.may_share(in_windows, &e, allocated)
                    && st.shared.elsewhere(e.id, numbers.number(&e.name));
                Row {
                    entry: e,
                    usage,
                    elsewhere,
                }
            })
            .collect();
        (node.and_then(|n| st.tree.known(n)), rows)
    };
    let sort = p.sort.as_deref().unwrap_or("allocated");
    sort_rows(&mut rows, sort, p.desc.unwrap_or(sort != "name"));
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let mut items: Vec<Value> = Vec::new();
    let mut bytes = 0;
    for r in rows.iter_mut().skip(p.offset).take(limit) {
        // A file with one name was renamed or moved here since: nothing else counts it.
        r.elsewhere = r.elsewhere && standard(&dir, &r.entry).is_none_or(|s| s.NumberOfLinks > 1);
        if !fits(&mut items, &mut bytes, row_json(&dir, &path, r)) {
            break;
        }
    }
    profile::mark(&dir, &path, &mut items);
    Ok(json!({
        "scan_id": scan.id,
        "path": path.display(),
        "parent": path.parent().filter(|_| !parts.is_empty()).map(|p| p.display()),
        "protected": protected(&path),
        "kept": kept_why(&path),
        "system": system_why(&path),
        "usage": usage.map(|u| u.json()),
        "items": items,
        "total": rows.len(),
        "offset": p.offset,
        "truncated": truncated,
    }))
}

/// `files.scan_largest`: the largest files in a folder of the scan and below it, as they are now.
pub fn largest(workspace_id: i64, p: &ScanListParams) -> Result<Value, Problem> {
    let scan = find(workspace_id, &p.scan_id)?;
    let path = scan.asked_path(p.path.as_deref())?;
    let limit = p.limit.unwrap_or(DEFAULT_LARGEST).clamp(1, MAX_LARGEST);
    let until = Instant::now() + LARGEST_WITHIN;
    let files: Vec<LargeFile> = {
        let st = scan.state();
        // A folder without a node counts in the nearest one above it.
        let mut parts = scan.below(&path).unwrap_or_default();
        let node = loop {
            match st.tree.find(&parts) {
                Some(n) => break n,
                None => parts.truncate(parts.len().saturating_sub(1)), // the root is always found
            }
        };
        st.largest.sorted(|f| st.tree.below(f.folder, node))
    };
    // The files are looked at again: one that is gone, or is no file anymore, is left out. A folder that somebody holds
    // open is not waited for, and neither is a slow disk for long: the server gives up after a minute.
    let mut folders: HashMap<(u32, String), Option<File>> = HashMap::new();
    let mut found: Vec<(u64, Value)> = Vec::new();
    let mut bytes = 0;
    let mut truncated = false;
    for f in files {
        if found.len() == limit {
            break;
        }
        if bytes > MAX_ANSWER || Instant::now() > until {
            truncated = true;
            break;
        }
        // One path at a time, as they can be very long.
        let mut folder = {
            let st = scan.state();
            if st.tree.gone(f.folder) {
                continue;
            }
            scan.path_of(&st.tree, f.folder)
        };
        let (above, name) = f.name.rsplit_once('\\').unwrap_or(("", &f.name));
        folder
            .parts
            .extend(above.split('\\').filter(|n| !n.is_empty()).map(str::to_string));
        if !folder.within(&path) {
            continue;
        }
        let Some(dir) = folders
            .entry((f.folder, above.to_string()))
            .or_insert_with(|| open_folder_within(&folder, Duration::ZERO).ok())
        else {
            continue;
        };
        let how = How {
            access: FILE_READ_ATTRIBUTES,
            share: SHARE_ALL,
            options: FILE_OPEN_REPARSE_POINT,
            disposition: FILE_OPEN,
        };
        let Ok(file) = nt_create_within(Some(dir), &utf16(name), how, Duration::ZERO) else {
            continue;
        };
        let (Ok(info), Ok(standard)) = (info_of(&file), query::<FILE_STANDARD_INFO>(&file, FileStandardInfo)) else {
            continue;
        };
        if info.directory || info.link() {
            continue;
        }
        let allocated = standard.AllocationSize.max(0) as u64;
        let row = Row {
            entry: Entry {
                name: name.to_string(),
                raw: None,
                folder: false,
                link: false,
                size: info.size,
                allocated,
                id: 0,
                modified: info.modified,
                created: info.created,
                changed: info.changed,
                attributes: info.attributes,
                tag: info.tag,
            },
            usage: Some(Usage {
                allocated,
                size: info.size,
                files: 1,
                ..Usage::default()
            }),
            elsewhere: false,
        };
        let v = row_json(dir, &folder, &row);
        bytes += v.to_string().len();
        found.push((allocated, v));
    }
    found.sort_by_key(|(allocated, _)| std::cmp::Reverse(*allocated));
    let items: Vec<Value> = found.into_iter().map(|(_, v)| v).collect();
    Ok(json!({ "scan_id": scan.id, "path": path.display(), "items": items, "truncated": truncated }))
}

/// `files.scan_places`: the folders of the scan that `files.empty` takes, and what is in them.
pub fn places(workspace_id: i64, id: &str) -> Result<Value, Problem> {
    let scan = find(workspace_id, id)?;
    let users = LocalPath::root(scan.windows.drive).child("Users");
    let st = scan.state();
    let node_at = |p: &LocalPath| scan.below(p).and_then(|parts| st.tree.find(&parts));
    let mut names: Vec<String> = match node_at(&users) {
        Some(n) => st.tree.children(n).map(|(_, name)| name.to_string()).collect(),
        None => Vec::new(),
    };
    if names.is_empty() && scan.path.within(&users) {
        names.extend(scan.path.parts.get(1).cloned()); // the scan is of one user's folder, or of something in it
    }
    let mut candidates = vec![
        scan.windows.child("Temp"),
        LocalPath::root(scan.path.drive).child("$Recycle.Bin"),
    ];
    candidates.extend(
        names
            .iter()
            .map(|n| users.child(n).child("AppData").child("Local").child("Temp")),
    );

    let mut found: Vec<(Usage, Value)> = Vec::new();
    for c in candidates {
        let Some(node) = node_at(&c) else { continue };
        let path = scan.path_of(&st.tree, node);
        let (Some(kind), Some(usage)) = (place(&path), st.tree.known(node)) else {
            continue;
        };
        let holds = match kind {
            Place::RecycleBin => st.tree.bin_holds_something(node),
            _ => usage.items() > 0,
        };
        if !holds {
            continue;
        }
        let user = (kind == Place::UserTemp).then(|| path.parts[1].clone());
        found.push((
            usage,
            json!({
                "path": path.display(),
                "kind": kind.name(),
                "user": user,
                "usage": usage.json(),
                "min_hours": kind.min_hours(),
            }),
        ));
    }
    found.sort_by_key(|(u, _)| std::cmp::Reverse(u.allocated));
    Ok(json!({
        "scan_id": scan.id,
        // What came after the scan began may not be in its numbers, so it is not emptied either.
        "seen_at": exact_time(scan.started_at),
        "places": found.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
    }))
}

/// What a folder held when it was scanned, for the progress of emptying it.
pub fn held(workspace_id: i64, path: &LocalPath) -> Option<Usage> {
    let scan = lock(&SCANS).iter().find(|s| s.workspace_id == workspace_id).cloned()?;
    let parts = scan.below(path)?;
    let st = scan.state();
    st.tree.find(&parts).and_then(|n| st.tree.known(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long(units: usize) -> LocalPath {
        LocalPath {
            drive: 'C',
            parts: vec!["\u{6f22}".repeat(units - 3)],
        }
    }

    #[test]
    fn an_answer_has_room_for_very_long_paths() {
        let p = long(MAX_PATH_UNITS);
        assert_eq!(p.length(), MAX_PATH_UNITS);
        let mut u = Unreadable::default();
        for _ in 0..200 {
            u.note(&p, "access is denied".into());
        }
        assert_eq!(u.count(), 200, "all are counted");
        assert!(u.list.len() < 40, "{}", u.list.len());
        let named = u.named().json();
        assert!(!named.as_array().unwrap().is_empty() && named.to_string().len() < 512 * 1024);
        // Forgetting makes room again.
        u.forget(|_| true);
        assert_eq!((u.list.len(), u.units), (0, 0));
        u.note(&long(20), "x".into());
        assert_eq!((u.list.len(), u.units), (1, 20));

        let (mut items, mut bytes) = (Vec::new(), 0);
        let item = json!({ "path": p.display() });
        let taken = (0..1000)
            .take_while(|_| fits(&mut items, &mut bytes, item.clone()))
            .count();
        assert!(taken == items.len() && taken > 5 && json!(items).to_string().len() < 3 * 1024 * 1024);
        // One item always fits, or nothing would ever be shown.
        let (mut items, mut bytes) = (Vec::new(), MAX_ANSWER);
        assert!(fits(&mut items, &mut bytes, item.clone()) && !fits(&mut items, &mut bytes, item));
    }
}
