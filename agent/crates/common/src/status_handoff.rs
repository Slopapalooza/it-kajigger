//! Handing the tray status from the service to the tray helpers so that one user cannot block it.
//!
//! `public\` is readable by every user. When the service replaced `status.json` by renaming a temporary file over
//! it, a user who opened `status.json` without sharing made that rename fail for as long as they held the file,
//! and every other user's tray kept showing an old status (not isolated, no technician at work, no previews).
//!
//! The service now writes each status as a new file, `status-<seq>.json`, with a sequence number that only goes
//! up. It creates the file through a handle it keeps open until the next status replaces it. That handle has read,
//! write, and delete access and shares only reading and deleting, so Windows refuses any later open that does not
//! share reading, writing, and deleting in turn: no user can stop the trays from reading the file or the service
//! from removing it. Nothing has to be renamed over a file a user may hold. A tray reads the file with the highest
//! sequence number.
//!
//! `status.json` is still written afterward, on a best-effort basis, for trays from before this change. A tray from
//! after it uses `status.json` only when no numbered file exists (a service from before this change) or when
//! `status.json` is newer than the newest numbered file (a service from before this change wrote it after a
//! downgrade); if it then cannot read `status.json`, it reads the numbered file. This service stamps its
//! `status.json` just before the numbered file it copies, so a tray never prefers it: a user who stalls that write
//! (with an opportunistic lock) could otherwise make it land late, holding an older status that looks newer.
//!
//! Who can wait on whom (measured with real handles and oplocks):
//! - A user can take a read or read-handle oplock on a guarded file, never one that makes a reader wait (the guard
//!   writes). Deleting a file under a read-handle oplock waits for the holder, so the service removes old files only
//!   with a delete that never waits (the caller supplies it), and leaves a file someone holds for a later pass.
//! - The tray reads through [`read_status_file`], which never waits on an oplock either: an unguarded file (the last
//!   one while the service is stopped, or `status.json`) can carry any oplock.
//! - A user may open `public\` itself without sharing, which makes listing it fail. The publisher holds the folder
//!   open (sharing everything) so that cannot start while it runs, numbers files after the clock as well as after
//!   what it lists, and a tray that cannot list keeps what it shows.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const PREFIX: &str = "status-";
const SUFFIX: &str = ".json";
/// Digits in the sequence number. Fixed so names sort like their numbers and so the tray accepts one exact form.
const SEQ_DIGITS: usize = 20;

/// `status-<seq>.json`.
pub fn status_file_name(seq: u64) -> String {
    format!("{PREFIX}{seq:0width$}{SUFFIX}", width = SEQ_DIGITS)
}

/// The sequence number when `name` is exactly `status-<20 digits>.json`.
pub fn status_seq_from_file_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if digits.len() != SEQ_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The numbered status files in `dir`, unordered. A missing folder has none; a folder that cannot be listed (someone
/// holds it without sharing) is an error, since what it holds is unknown.
fn numbered_files(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(entries
        .flatten()
        .filter_map(|entry| {
            let seq = status_seq_from_file_name(entry.file_name().to_str()?)?;
            Some((seq, entry.path()))
        })
        .collect())
}

fn newest_numbered(dir: &Path) -> std::io::Result<Option<(u64, PathBuf)>> {
    Ok(numbered_files(dir)?.into_iter().max_by_key(|(seq, _)| *seq))
}

/// Microseconds since 1970 by the clock. A floor for new sequence numbers: when the folder cannot be listed at start,
/// numbering still continues above what an earlier run wrote (unless the clock was set back as well).
fn clock_seq() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX / 2))
}

/// Holds `public\` open for listing, sharing everything: while this handle is open, nobody can open the folder
/// without sharing reading, so it can always be listed.
#[cfg(windows)]
fn guard_folder(dir: &Path) -> Option<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_LIST_DIRECTORY: u32 = 0x1;
    const SHARE_ALL: u32 = 0x7;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .ok()
}

#[cfg(not(windows))]
fn guard_folder(_dir: &Path) -> Option<File> {
    None
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Creates `path` and returns the handle that guards it (see the module documentation).
#[cfg(windows)]
fn create_guarded(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_DELETE: u32 = 0x4;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        // `create_new` never follows a link someone else planted under this name.
        .create_new(true)
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
}

#[cfg(not(windows))]
fn create_guarded(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

/// Removes a file; see [`StatusPublisher::publish_with`].
pub type Remove<'a> = &'a dyn Fn(&Path) -> std::io::Result<()>;

/// The service's side: writes numbered status files and holds the newest one open.
#[derive(Debug)]
pub struct StatusPublisher {
    dir: PathBuf,
    legacy: PathBuf,
    /// The highest sequence number used or seen.
    seq: u64,
    /// The newest file this publisher wrote, with the handle that guards it and the time it is stamped with.
    current: Option<(u64, PathBuf, File, SystemTime)>,
    /// `dir`, held open so nobody can hold it without sharing (see [`guard_folder`]); taken again when it failed.
    folder: Option<File>,
}

impl StatusPublisher {
    /// `dir` is the `public` folder; `legacy` is `status.json` in it. Numbering continues after the highest file
    /// already there and after the clock, so a restarted service never writes a number below one a tray has seen.
    pub fn new(dir: &Path, legacy: &Path) -> StatusPublisher {
        let folder = guard_folder(dir);
        let listed = newest_numbered(dir).ok().flatten().map_or(0, |(seq, _)| seq);
        StatusPublisher {
            dir: dir.to_path_buf(),
            legacy: legacy.to_path_buf(),
            seq: listed.max(clock_seq()),
            current: None,
            folder,
        }
    }

    /// The sequence number of the newest file this publisher wrote.
    pub fn current_seq(&self) -> Option<u64> {
        self.current.as_ref().map(|(seq, _, _, _)| *seq)
    }

    /// The time the newest file this publisher wrote is stamped with. `status.json` written with this status should
    /// be stamped earlier, so no tray prefers it (see the module documentation).
    pub fn current_modified(&self) -> Option<SystemTime> {
        self.current.as_ref().map(|(_, _, _, stamp)| *stamp)
    }

    /// [`StatusPublisher::publish_with`], removing the old file with `std::fs::remove_file`, which waits for a user
    /// who holds a read-handle oplock on it.
    pub fn publish(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.publish_with(bytes, &|path| std::fs::remove_file(path))
    }

    /// Writes `bytes` as the next numbered file, then removes the one it replaces with `remove`. The new file is
    /// guarded from the moment it exists; the old one loses its guard first, since `remove` may need the file to
    /// itself. A `remove` that never waits (an exclusive open, then deletion through that handle) keeps this from
    /// ever waiting on another user; a file it could not remove is left to [`StatusPublisher::remove_stale_with`].
    pub fn publish_with(&mut self, bytes: &[u8], remove: Remove) -> std::io::Result<()> {
        if self.folder.is_none() {
            self.folder = guard_folder(&self.dir);
        }
        let (seq, path, file) = self.create_next()?;
        let stamp = match self.fill(&file, bytes) {
            Ok(stamp) => stamp,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
        };
        if let Some((_, old_path, old_file, _)) = self.current.replace((seq, path, file, stamp)) {
            drop(old_file);
            let _ = remove(&old_path);
        }
        Ok(())
    }

    fn create_next(&mut self) -> std::io::Result<(u64, PathBuf, File)> {
        // A name that is already taken (only the service writes here, so only by an earlier run) is skipped.
        let mut last_error = None;
        for _ in 0..16 {
            self.seq = self
                .seq
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("status numbers exhausted"))?;
            let path = self.dir.join(status_file_name(self.seq));
            match create_guarded(&path) {
                Ok(file) => return Ok((self.seq, path, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_error.unwrap_or_else(|| std::io::Error::other("no free status file name")))
    }

    fn fill(&self, mut file: &File, bytes: &[u8]) -> std::io::Result<SystemTime> {
        file.write_all(bytes)?;
        // The tray prefers `status.json` only when it is newer than the newest numbered file. If the clock went
        // back since `status.json` was last written (by an older service), a fresh file must still count as newer.
        let mut stamp = SystemTime::now();
        if let Some(legacy) = modified(&self.legacy) {
            stamp = stamp.max(legacy + Duration::from_millis(1));
        }
        file.set_modified(stamp)?;
        file.sync_all()?;
        Ok(stamp)
    }

    /// Removes numbered files older than the newest one: those of an earlier run, and any whose removal failed
    /// before. Returns how many are still there. It may wait on a user who holds such a file (it has no guard any
    /// more); [`StatusPublisher::remove_stale_with`] takes a removal that does not.
    pub fn remove_stale(&self) -> usize {
        self.remove_stale_with(&|path| std::fs::remove_file(path))
    }

    /// [`StatusPublisher::remove_stale`] with `remove` doing each removal.
    pub fn remove_stale_with(&self, remove: Remove) -> usize {
        let Some(current) = self.current_seq() else {
            return 0;
        };
        Self::remove_older_than_with(&self.dir, current, remove)
    }

    /// [`StatusPublisher::remove_stale`] for a caller that does not own the publisher.
    pub fn remove_older_than(dir: &Path, seq: u64) -> usize {
        Self::remove_older_than_with(dir, seq, &|path| std::fs::remove_file(path))
    }

    fn remove_older_than_with(dir: &Path, seq: u64, remove: Remove) -> usize {
        // A folder that cannot be listed is tried again with the next status.
        numbered_files(dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|(n, _)| *n < seq)
            .filter(|(_, path)| remove(path).is_err())
            .count()
    }
}

/// What a tray finds when it looks for the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusRead<T> {
    /// The service has not written a status yet.
    NoFile,
    /// There is a status, but none of the candidates could be read or understood.
    Unreadable,
    Read(T),
}

/// The files that may hold the status, best first. Empty when there is none; an error when `dir` cannot be listed.
fn candidates(dir: &Path, legacy: &Path) -> std::io::Result<Vec<PathBuf>> {
    let legacy_exists = std::fs::symlink_metadata(legacy).is_ok();
    Ok(match newest_numbered(dir)? {
        None if legacy_exists => vec![legacy.to_path_buf()],
        None => Vec::new(),
        Some((_, newest)) => {
            let legacy_is_newer =
                legacy_exists && matches!((modified(legacy), modified(&newest)), (Some(l), Some(n)) if l > n);
            if legacy_is_newer {
                vec![legacy.to_path_buf(), newest]
            } else {
                vec![newest]
            }
        }
    })
}

/// The tray's side: reads the status that counts (see the module documentation). `read` reads one file (bounded,
/// and without waiting: [`read_status_file`]) and `parse` understands it; a candidate that fails either is passed
/// over for the next. The search runs twice, because the service may replace the newest file between the listing
/// and the read. A folder that cannot be listed is unreadable: falling back to `status.json` there would let whoever
/// holds the folder choose what the trays read.
pub fn read_newest_status<T>(
    dir: &Path,
    legacy: &Path,
    read: impl Fn(&Path) -> Option<Vec<u8>>,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> StatusRead<T> {
    for _ in 0..2 {
        let Ok(found) = candidates(dir, legacy) else {
            continue;
        };
        if found.is_empty() {
            return StatusRead::NoFile;
        }
        for path in &found {
            if let Some(value) = read(path).and_then(|bytes| parse(&bytes)) {
                return StatusRead::Read(value);
            }
        }
    }
    StatusRead::Unreadable
}

/// Reads a status file (at most `max` bytes) for a tray without ever waiting on an opportunistic lock. A plain open
/// waits until the holder of an oplock on the file lets go, and any user may take one on a file they can read that
/// nobody else holds (an old numbered file while the service is stopped, or `status.json`): every tray's interface
/// would hang on its next look. Here such a file is passed over at once (`FILE_COMPLETE_IF_OPLOCKED`); the tray
/// looks again a few seconds later. `None` when the file is missing, unreadable, held that way, or larger than `max`.
#[cfg(windows)]
pub fn read_status_file(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = nowait::open_for_reading(path)?;
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

#[cfg(not(windows))]
pub fn read_status_file(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(path).ok()?.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

#[cfg(windows)]
mod nowait {
    //! `NtCreateFile` with `FILE_COMPLETE_IF_OPLOCKED`. The agent has the same in `platform::win`
    //! (`open_without_waiting`); the tray, which uses this, has no access to that.
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;

    type Handle = *mut c_void;

    const STATUS_OPLOCK_BREAK_IN_PROGRESS: i32 = 0x108;
    const GENERIC_READ: u32 = 0x8000_0000;
    const SYNCHRONIZE: u32 = 0x10_0000;
    const SHARE_ALL: u32 = 0x7;
    const FILE_OPEN: u32 = 1;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
    const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x100;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Handle,
        object_name: *const UnicodeString,
        attributes: u32,
        security_descriptor: *const c_void,
        security_quality_of_service: *const c_void,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }

    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn NtCreateFile(
            file_handle: *mut Handle,
            desired_access: u32,
            object_attributes: *const ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *const i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *const c_void,
            ea_length: u32,
        ) -> i32;
    }

    /// `C:\dir\file` (or `\\?\C:\dir\file`) as `\??\C:\dir\file`; `None` for anything else.
    fn nt_name(path: &Path) -> Option<Vec<u16>> {
        let text = path.to_str()?;
        let text = text.strip_prefix(r"\\?\").unwrap_or(text);
        let b = text.as_bytes();
        let plain = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
        if !plain || text.contains('/') || text.split('\\').any(|c| c == "." || c == "..") || text.len() > 30_000 {
            return None;
        }
        Some(format!(r"\??\{text}").encode_utf16().collect())
    }

    /// Opens `path` to read, sharing everything; `None` when it cannot be opened or someone's oplock would have to
    /// be given up first. A path that is not a plain drive path is opened the ordinary way.
    pub fn open_for_reading(path: &Path) -> Option<File> {
        let Some(name) = nt_name(path) else {
            return File::open(path).ok();
        };
        let unicode = UnicodeString {
            length: (name.len() * 2) as u16,
            maximum_length: (name.len() * 2) as u16,
            buffer: name.as_ptr(),
        };
        let attributes = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: std::ptr::null_mut(),
            object_name: &unicode,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null(),
            security_quality_of_service: std::ptr::null(),
        };
        let mut handle: Handle = std::ptr::null_mut();
        let mut status_block = IoStatusBlock {
            status: 0,
            information: 0,
        };
        // SAFETY: every pointer refers to a live local (the name outlives the call); a returned handle is owned by
        // `File` below.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                GENERIC_READ | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                std::ptr::null(),
                0,
                SHARE_ALL,
                FILE_OPEN,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_COMPLETE_IF_OPLOCKED,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            return None;
        }
        // SAFETY: a successful create returned a handle that `File` now owns (and closes, also when it is not used).
        let file = unsafe { File::from_raw_handle(handle as _) };
        (status != STATUS_OPLOCK_BREAK_IN_PROGRESS).then_some(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::write_atomic;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-handoff-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn read_all(path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    fn as_text(bytes: &[u8]) -> Option<String> {
        String::from_utf8(bytes.to_vec()).ok()
    }

    fn read(dir: &Path) -> StatusRead<String> {
        read_newest_status(dir, &dir.join("status.json"), read_all, as_text)
    }

    /// A Windows open with the given share mode, as another user's program could make it.
    #[cfg(windows)]
    fn open_shared(path: &Path, share: u32) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(share).open(path)
    }

    #[test]
    fn names_are_one_exact_form() {
        assert_eq!(status_file_name(7), "status-00000000000000000007.json");
        assert_eq!(status_seq_from_file_name(&status_file_name(u64::MAX)), Some(u64::MAX));
        for bad in [
            "status.json",
            "status-7.json",
            "status-0000000000000000000a.json",
            "status-00000000000000000007.json.tmp",
            "Status-00000000000000000007.json",
            "status-+0000000000000000007.json",
            "status-000000000000000000007.json",
        ] {
            assert_eq!(status_seq_from_file_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_tray_reads_the_newest_file_and_old_ones_are_removed() {
        let dir = temp_dir();
        let legacy = dir.join("status.json");
        assert_eq!(read(&dir), StatusRead::NoFile);

        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"one").expect("publish");
        assert_eq!(read(&dir), StatusRead::Read("one".into()));
        publisher.publish(b"two").expect("publish");
        publisher.publish(b"three").expect("publish");
        assert_eq!(read(&dir), StatusRead::Read("three".into()));
        assert_eq!(
            numbered_files(&dir).expect("list").len(),
            1,
            "each new file removes the one before"
        );

        // A restarted service continues the numbering and clears what the earlier run left.
        let before = publisher.current_seq().expect("seq");
        drop(publisher);
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"four").expect("publish");
        assert!(publisher.current_seq().expect("seq") > before);
        assert_eq!(read(&dir), StatusRead::Read("four".into()));
        assert_eq!(publisher.remove_stale(), 0);
        assert_eq!(numbered_files(&dir).expect("list").len(), 1);
        drop(publisher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_json_alone_is_read_as_before() {
        let dir = temp_dir();
        std::fs::write(dir.join("status.json"), b"from an older service").expect("write");
        assert_eq!(read(&dir), StatusRead::Read("from an older service".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_newer_status_json_wins_and_an_unreadable_one_falls_back() {
        let dir = temp_dir();
        let legacy = dir.join("status.json");
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"numbered").expect("publish");
        // An older service, after a downgrade, writes only status.json, later.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&legacy, b"downgraded").expect("write");
        let newest = dir.join(status_file_name(publisher.current_seq().unwrap()));
        let later = modified(&newest).unwrap() + Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&legacy)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert_eq!(read(&dir), StatusRead::Read("downgraded".into()));

        // status.json that cannot be understood: the numbered file still counts.
        let picky = |bytes: &[u8]| as_text(bytes).filter(|t| t != "downgraded");
        assert_eq!(
            read_newest_status(&dir, &legacy, read_all, picky),
            StatusRead::Read("numbered".into())
        );

        // A new status is stamped after status.json even though the clock says otherwise.
        publisher.publish(b"newer").expect("publish");
        assert_eq!(read(&dir), StatusRead::Read("newer".into()));
        drop(publisher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_status_json_is_ignored() {
        let dir = temp_dir();
        let legacy = dir.join("status.json");
        std::fs::write(&legacy, b"stale").expect("write");
        let past = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&legacy)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"current").expect("publish");
        assert_eq!(read(&dir), StatusRead::Read("current".into()));
        drop(publisher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_newest_file_is_unreadable_not_an_older_one() {
        let dir = temp_dir();
        std::fs::write(dir.join(status_file_name(1)), b"old").expect("write");
        std::fs::write(dir.join(status_file_name(2)), b"\xff\xfe").expect("write");
        assert_eq!(read(&dir), StatusRead::Unreadable);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `public` held without sharing (any user may open a folder they can read that way): listing it fails. A tray
    /// keeps what it shows rather than reading `status.json` there, a publisher started meanwhile still numbers above
    /// what an earlier run left, and once a publisher runs nobody can start holding the folder that way.
    #[cfg(windows)]
    #[test]
    fn a_folder_held_without_sharing_misleads_nobody() {
        use std::os::windows::fs::OpenOptionsExt;
        let hold_folder = |dir: &Path| {
            std::fs::OpenOptions::new()
                .access_mode(0x1)
                .share_mode(0)
                .custom_flags(0x0200_0000)
                .open(dir)
        };
        let dir = temp_dir();
        let legacy = dir.join("status.json");
        // An earlier run's last file (numbered by that run's clock, so below this one's), and status.json.
        let leftover = dir.join(status_file_name(clock_seq() - 1_000));
        std::fs::write(&leftover, b"earlier run").expect("write");
        std::fs::write(&legacy, b"legacy").expect("write");
        let held = hold_folder(&dir).expect("hold the folder");
        assert!(numbered_files(&dir).is_err());
        assert_eq!(read(&dir), StatusRead::Unreadable, "not status.json");
        // Started while the folder cannot be listed: numbered after the clock, so above the leftover (numbered
        // after the listing alone, it was 1, and the trays read the earlier run's status).
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"now").expect("publish");
        drop(held);
        assert_eq!(read(&dir), StatusRead::Read("now".into()));
        drop(publisher);
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        assert!(
            hold_folder(&dir).is_err(),
            "the publisher keeps the folder open to everyone"
        );
        publisher.publish(b"after").expect("publish");
        assert_eq!(read(&dir), StatusRead::Read("after".into()));
        drop(publisher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The finding this module fixes, with real handles: another program that opens the files without sharing
    /// cannot keep the trays from the newest status, and cannot keep the service from removing old files.
    #[cfg(windows)]
    #[test]
    fn a_handle_held_without_sharing_blocks_nothing() {
        const SHARE_NONE: u32 = 0;
        const SHARE_READ: u32 = 0x1;
        const SHARE_ALL: u32 = 0x7;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let dir = temp_dir();
        let legacy = dir.join("status.json");
        write_atomic(&legacy, b"legacy one").expect("legacy");
        let mut publisher = StatusPublisher::new(&dir, &legacy);
        publisher.publish(b"one").expect("publish");
        let first = dir.join(status_file_name(publisher.current_seq().unwrap()));

        // Opening the guarded file without sharing, or without sharing deletion, is refused.
        for share in [SHARE_NONE, SHARE_READ] {
            let refused = open_shared(&first, share).expect_err("the guard refuses an open that does not share");
            assert_eq!(
                refused.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION),
                "share mode {share:#x}"
            );
        }
        // An open that shares everything, as the tray's and the standard library's do, is allowed and held.
        let held_numbered = open_shared(&first, SHARE_ALL).expect("a sharing reader is allowed");
        // status.json, which has no guard, is held without sharing, as in the finding.
        let held_legacy = open_shared(&legacy, SHARE_NONE).expect("status.json can be locked");

        publisher
            .publish(b"isolated")
            .expect("the next status is written despite both handles");
        assert_eq!(
            read(&dir),
            StatusRead::Read("isolated".into()),
            "trays see the new status"
        );
        // The replacement of status.json fails while it is held, as before; the trays no longer depend on it.
        assert!(write_atomic(&legacy, b"legacy two").is_err());
        assert_eq!(read(&dir), StatusRead::Read("isolated".into()));

        drop(held_numbered);
        drop(held_legacy);
        assert_eq!(publisher.remove_stale(), 0);
        assert_eq!(
            numbered_files(&dir).expect("list").len(),
            1,
            "nothing accumulates once the handles are gone"
        );
        drop(publisher);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
