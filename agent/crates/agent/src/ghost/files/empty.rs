//! `files.empty` (protocol 11.4): deletes what is in a temporary folder or the recycle bin, and keeps the folder itself.
//! A child of `win`: items are opened one by one relative to their folder, each as itself, never through a link.
//!
//! - Only the folders of [`super::super::path::place`] are taken.
//! - [`judge`] says what happens to an item. What is new stays, because the program that made it may still need it, and
//!   so does what came after the technician looked.
//! - A folder is held while it is gone through, so nobody can move it away with the rest of its content still to be
//!   deleted, and it is deleted through the same handle.
//! - Items in use are left without waiting for them.

use super::super::jobs::Job;
use super::super::path::Place;
use super::super::usage::is_user_id;
use super::super::{filetime, now, place, units, EmptyParams};
use super::tree::{never_deleted, Named, Tally};
use super::*;

const TICKS_PER_HOUR: i64 = 3_600 * 10_000_000;
/// A year: more is a mistake.
const MAX_HOURS: u32 = 8_760;
/// Most items of one folder that are taken in one go.
const MAX_ITEMS: usize = 1_000_000;
/// How long emptying waits for programs to let go of what they have open: hardly, as what is in use stays.
const WAITS: Waits = Waits {
    each: Duration::from_secs(1),
    left: Duration::from_secs(30),
};

/// What emptying did.
struct Emptied {
    tally: Tally,
    /// Items that are too new to go.
    newer: u64,
    failed: Named,
    left: Named,
    waits: Waits,
}

/// How the items of a folder are judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// By their own times. `sessions`: the temporary folder of a user, with a folder for every remote session.
    Aged { sessions: bool },
    /// The recycle bin: a folder for every user, which stays, and on a drive without permissions (FAT) the deleted
    /// items themselves.
    Bin,
    /// A user's folder in the recycle bin: by when they were deleted.
    User,
    /// In a folder that a user deleted long enough ago: everything goes with it.
    Deleted,
}

/// The times an item is judged by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Times {
    /// Created or last written, whichever is later. Programs that unpack or copy files set these back.
    made: i64,
    /// Last written: for a folder, when something in it was last made, renamed, or deleted.
    written: i64,
    /// When anything about it last changed, its name and its folder included. 0 where the drive has no such time.
    changed: i64,
}

impl Times {
    fn new(created: i64, modified: i64, changed: i64) -> Times {
        Times {
            made: created.max(modified),
            written: modified,
            changed,
        }
    }

    fn of(i: &Info) -> Times {
        Times::new(i.created, i.modified, i.changed)
    }

    fn latest(self) -> i64 {
        self.made.max(self.changed)
    }
}

/// An item of a folder's list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    name: Box<str>,
    /// The name as the disk has it, when it is not valid text.
    raw: Option<Box<[u16]>>,
    /// A folder, and not a link to one.
    folder: bool,
    times: Times,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// It belongs there, and there is nothing to say about it.
    Stays,
    Newer,
    Left(&'static str),
    /// A file or a link is deleted. A folder is gone through by the rules of `inside`, and is deleted as well if it
    /// `goes` and nothing is left in it.
    Goes {
        inside: Level,
        goes: bool,
    },
}

/// The two names of a deleted item in the recycle bin: `$RAB12CD.txt` is the item, `$IAB12CD.txt` the record of where
/// it was and when it was deleted. For one of them, which it is and what the other is called.
fn bin_pair(name: &str) -> Option<(bool, String)> {
    let rest = name.get(2..)?;
    match name.get(..2)? {
        "$R" | "$r" => Some((false, format!("$I{rest}"))),
        "$I" | "$i" => Some((true, format!("$R{rest}"))),
        _ => None,
    }
}

/// What happens to an item, when everything from `cutoff` on stays. `other` looks at another item of the same folder,
/// as it is now: `None` when there is none.
fn judge(level: Level, item: &Item, cutoff: i64, other: impl FnOnce(&str) -> Result<Option<Times>, i32>) -> Verdict {
    let old = item.times.latest() < cutoff;
    let gone_through = |inside, goes| Verdict::Goes { inside, goes };
    match level {
        Level::Aged { sessions } => {
            if !item.folder {
                return if old { gone_through(level, true) } else { Verdict::Newer };
            }
            // Changed lately, and not by what was done in it, which sets both times: it was moved in or renamed, with
            // everything in it. (Once something is done in it, there is no telling any longer.)
            if item.times.changed >= cutoff && (item.times.made < cutoff || item.times.changed > item.times.written) {
                return Verdict::Newer;
            }
            // Another folder is gone through whatever its age: what is in it may be older. Windows makes the folders
            // with a number for a user's remote sessions, and expects to find them.
            let session = sessions && item.name.bytes().all(|b| b.is_ascii_digit());
            gone_through(Level::Aged { sessions: false }, old && !session)
        }
        Level::Deleted => gone_through(level, true),
        Level::Bin if item.folder && is_user_id(&item.name) => gone_through(Level::User, false),
        Level::Bin | Level::User => {
            if !item.folder && item.name.eq_ignore_ascii_case("desktop.ini") {
                return Verdict::Stays;
            }
            if item.raw.is_some() {
                // Which of the others belongs to it cannot be asked by a name like that.
                return Verdict::Left("its name is not valid text");
            }
            match bin_pair(&item.name) {
                // Without its record, an item could not be restored.
                Some((true, content)) => match other(&content) {
                    Ok(None) if old => gone_through(Level::Deleted, true),
                    Ok(None) => Verdict::Newer,
                    _ => Verdict::Stays,
                },
                Some((false, record)) => {
                    let deleted_at = match other(&record) {
                        Ok(Some(t)) => Some(t.latest()),
                        // Moving it into the recycle bin changed it.
                        Ok(None) if item.times.changed != 0 => Some(item.times.latest()),
                        _ => None,
                    };
                    match deleted_at {
                        Some(t) if t < cutoff => gone_through(Level::Deleted, true),
                        Some(_) => Verdict::Newer,
                        None => Verdict::Left("there is no telling when it was deleted"),
                    }
                }
                None => Verdict::Left("Windows did not put it into the recycle bin"),
            }
        }
    }
}

struct Frame {
    /// Held so that the folder is neither moved nor deleted meanwhile.
    dir: File,
    level: Level,
    items: std::vec::IntoIter<Item>,
    /// Whether the folder goes when it is empty.
    goes: bool,
}

fn frame(dir: File, path: &LocalPath, level: Level, goes: bool, job: &Job, r: &mut Emptied) -> io::Result<Frame> {
    let mut items = Vec::new();
    let mut more = false;
    each_entry(&dir, |e| {
        more = items.len() == MAX_ITEMS;
        if !more {
            items.push(Item {
                folder: e.folder && !e.link,
                times: Times::new(e.created, e.modified, e.changed),
                name: e.name.into(),
                raw: e.raw,
            });
        }
        !more && !job.canceled()
    })?;
    if more {
        r.left
            .note(path, "it holds more than a million items: empty it again for the rest");
    }
    if matches!(level, Level::Bin | Level::User) {
        // The items before their records.
        items.sort_by_key(|i| bin_pair(&i.name).is_some_and(|(record, _)| record));
    }
    Ok(Frame {
        dir,
        level,
        items: items.into_iter(),
        goes,
    })
}

fn open_entry(dir: &File, name: &[u16], access: u32, share: u32) -> Result<File, i32> {
    let how = How {
        access: access | FILE_READ_ATTRIBUTES,
        share,
        options: FILE_OPEN_REPARSE_POINT,
        disposition: FILE_OPEN,
    };
    nt_create_within(Some(dir), name, how, Duration::ZERO)
}

/// The times of an item as they are now, if there is one with this name.
fn times_of(dir: &File, name: &str) -> Result<Option<Times>, i32> {
    match open_entry(dir, &utf16(name), 0, SHARE_ALL) {
        Ok(f) => info_of(&f)
            .map(|i| Some(Times::of(&i)))
            .map_err(|_| STATUS_ACCESS_DENIED),
        Err(s) if not_found(s) => Ok(None),
        Err(s) => Err(s),
    }
}

/// A folder to go through: nobody else may move or delete it from here on. When it `goes`, the handle can delete it,
/// unless a program works in it: then only its content goes. The status says so.
fn open_to_empty(dir: &File, name: &[u16], goes: bool) -> Result<(File, Option<i32>), i32> {
    let read = FILE_LIST_DIRECTORY | FILE_TRAVERSE;
    let share = SHARE_READ | SHARE_WRITE;
    if !goes {
        return open_entry(dir, name, read, share).map(|f| (f, None));
    }
    match open_entry(dir, name, read | DELETE, share) {
        Ok(f) => Ok((f, None)),
        Err(s @ (STATUS_SHARING_VIOLATION | STATUS_ACCESS_DENIED)) => {
            open_entry(dir, name, read, share).map(|f| (f, Some(s))).map_err(|_| s)
        }
        Err(s) => Err(s),
    }
}

/// Whether an open folder is where it was opened: `text` is the name it has now, `base` that of the folder that is
/// emptied, and `below` its path in there.
fn still_there(text: &str, base: &str, below: &[String]) -> bool {
    let mut expected = base.trim_end_matches('\\').to_string();
    for name in below {
        expected.push('\\');
        expected.push_str(name);
    }
    text.to_lowercase() == expected.to_lowercase()
}

/// Deletes what is in `root`, a place of the kind `place` at `at`, unless it came at or after `cutoff`. Whether it was
/// canceled.
fn empty_inside(root: File, at: &LocalPath, place: Place, cutoff: i64, job: &Job, r: &mut Emptied) -> io::Result<bool> {
    let level = match place {
        Place::RecycleBin => Level::Bin,
        Place::UserTemp => Level::Aged { sessions: true },
        Place::WindowsTemp => Level::Aged { sessions: false },
    };
    let base = final_text(&root).ok_or_else(|| io::Error::other("Windows does not say where the folder is"))?;
    let mut stack = vec![frame(root, at, level, false, job, r)?];
    // Where the folder on top of the stack is: one path for all, as folders may be nested thousands deep.
    let mut path = at.clone();
    while let Some(top) = stack.last_mut() {
        if job.canceled() {
            return Ok(true);
        }
        let Some(item) = top.items.next() else {
            let done = stack.pop().expect("a frame");
            if stack.is_empty() {
                break; // the place itself, which stays
            }
            if done.goes {
                match r.waits.delete(&done.dir) {
                    Ok(()) => {
                        r.tally.folders += 1;
                        job.item_done();
                    }
                    // What was left in it has been counted.
                    Err(e) if e.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY as i32) => {}
                    Err(e) => r.failed.note(&path, e.to_string()),
                }
            }
            path.parts.pop();
            continue;
        };
        let p = path.child(&item.name);
        job.at(p.display());
        let (inside, goes) = match judge(top.level, &item, cutoff, |name| times_of(&top.dir, name)) {
            Verdict::Stays => continue,
            Verdict::Newer => {
                r.newer += 1;
                continue;
            }
            Verdict::Left(why) => {
                r.left.note(&p, why);
                continue;
            }
            Verdict::Goes { inside, goes } => (inside, goes),
        };
        let name = units(&item.name, item.raw.as_deref());
        let opened = if item.folder {
            open_to_empty(&top.dir, &name, goes)
        } else {
            // Shared with nobody: what a program has open is in use, also when that program would let it go.
            open_entry(&top.dir, &name, DELETE, 0).map(|f| (f, None))
        };
        let (f, held) = match opened {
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
        if let Some(why) = never_deleted(&p, &info) {
            r.left.note(&p, why);
            continue;
        }
        let folder = info.directory && !info.link();
        if folder != item.folder {
            r.left.note(&p, "it changed while the folder was being emptied");
            continue;
        }
        // The list can be behind for a file that is being written, or for what a program did in a folder since. The item
        // itself is not, and what is deleted in a folder changes its times only later.
        let mut goes = goes;
        if let Level::Aged { .. } = top.level {
            let now = Item {
                times: Times::of(&info),
                ..item
            };
            match judge(top.level, &now, cutoff, |_| Ok(None)) {
                Verdict::Goes { goes: g, .. } => goes &= g,
                _ => {
                    r.newer += 1;
                    continue;
                }
            }
        }
        if folder {
            if !final_text(&f).is_some_and(|t| still_there(&t, &base, &p.parts[at.parts.len()..])) {
                r.left.note(&p, "it is not where it was anymore");
                continue;
            }
            if let Some(s) = held.filter(|_| goes) {
                r.failed.note(&p, status_text(s));
                goes = false;
            }
            match frame(f, &p, inside, goes, job, r) {
                Ok(next) => {
                    path = p;
                    stack.push(next);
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
    Ok(false)
}

/// The time from which on items stay: `hours` ago, or when the technician looked, whichever is earlier.
fn cutoff(place: Place, hours: u32, seen_at: &str) -> Result<i64, Problem> {
    if hours < place.min_hours() {
        return Err(Problem::Refused(format!(
            "items of the last {} hours stay in a temporary folder: a program that is installing or updating may still need them",
            place.min_hours()
        )));
    }
    if hours > MAX_HOURS {
        return Err(Problem::Failed(format!(
            "older_than_hours is at most {MAX_HOURS} (a year); nothing was changed"
        )));
    }
    let seen = filetime(seen_at).ok_or_else(|| {
        Problem::Failed("emptying needs the time at which its content was seen (seen_at); nothing was changed".into())
    })?;
    Ok(seen.min(now().saturating_sub(i64::from(hours) * TICKS_PER_HOUR)))
}

/// Which place a call is about, and from which time on items stay. It decides by the call alone and touches nothing
/// on the disk, so a call that is refused has opened nothing (and a test of the refusals cannot delete anything).
fn decide(path: &LocalPath, p: &EmptyParams, expect: &Expect) -> Result<(Place, i64), Problem> {
    let Some(kind) = place(path) else {
        return Err(Problem::Refused(format!(
            "{} is not a folder that is emptied: only temporary folders and the recycle bin are",
            path.display()
        )));
    };
    let cutoff = cutoff(kind, p.older_than_hours, &p.seen_at)?;
    require_expectation(expect)?;
    if expect.kind.as_deref() != Some("folder") {
        return Err(Problem::Failed("emptying expects a folder; nothing was changed".into()));
    }
    Ok((kind, cutoff))
}

/// A place, held so that it is neither moved nor deleted while it is emptied.
fn open_place(path: &LocalPath) -> Result<File, Problem> {
    let name = path
        .name()
        .ok_or_else(|| Problem::Refused("a drive is not emptied".into()))?;
    let (dir, _) = open_to_empty(&open_parent(path)?, &utf16(name), false).map_err(|s| fail(path, s))?;
    if info_of(&dir).map_err(|e| io_fail(path, e))?.link() {
        return Err(link_refusal(&dir, path));
    }
    Ok(dir)
}

/// `files.empty`: deletes what is in one of the places, except what is new or in use.
pub fn empty(path: &LocalPath, p: &EmptyParams, expect: &Expect, job: &Job) -> Result<Value, Problem> {
    let (kind, cutoff) = decide(path, p, expect)?;
    let dir = open_place(path)?;
    let info = info_of(&dir).map_err(|e| io_fail(path, e))?;
    if !expect.matches(Some(&info.facts()), None) {
        return Err(Problem::Stale(actual_json(Some(&info.facts()), None)));
    }
    // Wherever the name led, the folder itself has to be such a place.
    if final_path(&dir).and_then(|p| place(&p)) != Some(kind) {
        return Err(Problem::Refused(format!(
            "{} is not where it seems to be",
            path.display()
        )));
    }
    job.phase("deleting");
    empty_at(dir, path, kind, cutoff, job)
}

fn empty_at(dir: File, path: &LocalPath, kind: Place, cutoff: i64, job: &Job) -> Result<Value, Problem> {
    let mut r = Emptied {
        tally: Tally::default(),
        newer: 0,
        failed: Named::default(),
        left: Named::default(),
        waits: WAITS,
    };
    let canceled = empty_inside(dir, path, kind, cutoff, job, &mut r).map_err(|e| io_fail(path, e))?;
    let result = json!({
        "path": path.display(),
        "place": kind.name(),
        "deleted": r.tally.json(),
        "newer_count": r.newer,
        "failed": r.failed.json(),
        "failed_count": r.failed.count,
        "left": r.left.json(),
        "left_count": r.left.count,
        "canceled": canceled,
    });
    if canceled {
        let n = r.tally.items();
        return Err(Problem::Partial(
            format!("canceled: {n} items had been deleted; the rest is still there"),
            result,
        ));
    }
    Ok(result)
}

#[cfg(test)]
#[path = "empty_tests.rs"]
mod tests;
