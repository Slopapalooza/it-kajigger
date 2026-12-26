//! Emptying, in folders made for the test: never in the places of this computer. What is refused, and what happens to
//! an item, is tested on [`decide`] and [`judge`], which touch nothing on the disk, so not even a mistake in them could
//! empty a real folder.

use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::*;

const TEMP: Level = Level::Aged { sessions: false };
const USER_TEMP: Level = Level::Aged { sessions: true };

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("itkj-empty-{name}-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// A file created, last written, and last changed `days` ago.
    fn file(&self, rest: &str, days: u32) -> PathBuf {
        let p = self.0.join(rest);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"12345").unwrap();
        aged(&p, days);
        p
    }

    fn empty(&self, kind: Place, hours: u32) -> Value {
        let at = LocalPath::parse(self.0.to_str().unwrap()).unwrap();
        let cutoff = now() - i64::from(hours) * TICKS_PER_HOUR;
        empty_at(
            open_folder(&at).unwrap(),
            &at,
            kind,
            cutoff,
            &Job::detached("files.empty", "x"),
        )
        .unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::process::Command::new("cmd")
            .args(["/c", "rmdir", "/s", "/q"])
            .arg(&self.0)
            .output();
    }
}

/// Sets the times of a file or a folder (or of a link itself) back. Programs can only do that with those they `made`
/// it at; when it was changed is a time that only a test sets.
fn aged(p: &Path, days: u32) {
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(0x0200_0000 | 0x0020_0000) // a folder may be opened too, and a link as itself
        .open(p)
        .unwrap();
    let t = now() - i64::from(days) * 24 * TICKS_PER_HOUR;
    let times = FILE_BASIC_INFO {
        CreationTime: t,
        LastAccessTime: 0, // 0 leaves it as it is
        LastWriteTime: t,
        ChangeTime: t,
        FileAttributes: 0,
    };
    // SAFETY: plain struct of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle() as HANDLE,
            FileBasicInfo,
            &times as *const _ as *const c_void,
            std::mem::size_of_val(&times) as u32,
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
}

/// An item that was made and changed at these times. What is from 100 on stays.
fn item(name: &str, folder: bool, made: i64, changed: i64) -> Item {
    Item {
        name: name.into(),
        raw: None,
        folder,
        times: Times::new(0, made, changed),
    }
}

fn judged(level: Level, i: &Item) -> Verdict {
    judge(level, i, 100, |name| panic!("{name} was looked at"))
}

#[test]
fn a_temporary_item_goes_by_the_latest_of_its_times() {
    let goes = Verdict::Goes {
        inside: TEMP,
        goes: true,
    };
    assert_eq!(judged(TEMP, &item("a", false, 50, 50)), goes);
    assert_eq!(
        judged(TEMP, &item("a", false, 99, 0)),
        goes,
        "a drive without change times"
    );
    assert_eq!(judged(TEMP, &item("a", false, 100, 50)), Verdict::Newer);
    // Unpacked or moved there lately, with the times it had before.
    assert_eq!(judged(TEMP, &item("a", false, 50, 100)), Verdict::Newer);
    assert_eq!(
        judged(TEMP, &item("a", true, 50, 100)),
        Verdict::Newer,
        "with everything in it"
    );
    // A folder in which something was made lately stays, and what is old in it goes.
    let through = Verdict::Goes {
        inside: TEMP,
        goes: false,
    };
    assert_eq!(judged(TEMP, &item("a", true, 120, 120)), through);
    // Moved in after something was done in it, both lately: what is in it may be older than either.
    assert_eq!(judged(TEMP, &item("a", true, 120, 130)), Verdict::Newer);
    let made_and_moved = Item {
        times: Times::new(110, 50, 130),
        ..item("a", true, 0, 0)
    };
    assert_eq!(judged(TEMP, &made_and_moved), Verdict::Newer);
    assert_eq!(
        judged(TEMP, &item("a", true, 120, 0)),
        through,
        "a drive without change times"
    );
    assert_eq!(judged(TEMP, &item("a", true, 40, 60)), goes, "moved in long ago");
    assert_eq!(judged(TEMP, &item("a", true, 50, 50)), goes);
    // The folders of remote sessions stay, but only directly in a user's temporary folder.
    assert_eq!(judged(USER_TEMP, &item("12", true, 50, 50)), through);
    assert_eq!(judged(USER_TEMP, &item("1a", true, 50, 50)), goes);
    assert_eq!(judged(TEMP, &item("12", true, 50, 50)), goes);
    assert!(matches!(
        judged(USER_TEMP, &item("12", false, 50, 50)),
        Verdict::Goes { goes: true, .. }
    ));
}

#[test]
fn a_deleted_item_goes_by_its_record() {
    let goes = Verdict::Goes {
        inside: Level::Deleted,
        goes: true,
    };
    for level in [Level::Bin, Level::User] {
        let with = |i: Item, found: Result<Option<i64>, i32>| {
            let expected = match i.name.split_at(2) {
                ("$R", rest) => format!("$I{rest}"),
                (_, rest) => format!("$R{rest}"),
            };
            judge(level, &i, 100, |name| {
                assert_eq!(name, expected);
                found.map(|t| t.map(|made| Times::new(0, made, 0)))
            })
        };
        // The item: when it was written says nothing, and neither do its attributes.
        assert_eq!(with(item("$RAB.txt", false, 150, 150), Ok(Some(50))), goes);
        assert_eq!(with(item("$RAB", true, 150, 150), Ok(Some(50))), goes);
        assert_eq!(with(item("$RAB.txt", false, 5, 5), Ok(Some(100))), Verdict::Newer);
        // Without a record, it goes by when it was moved there, if the drive has that time.
        assert_eq!(with(item("$RAB.txt", false, 5, 50), Ok(None)), goes);
        assert_eq!(with(item("$RAB.txt", false, 5, 150), Ok(None)), Verdict::Newer);
        assert!(matches!(
            with(item("$RAB.txt", false, 5, 0), Ok(None)),
            Verdict::Left(_)
        ));
        assert!(matches!(with(item("$RAB.txt", false, 5, 5), Err(-1)), Verdict::Left(_)));
        // The record: only when what it is about is gone for certain.
        assert_eq!(with(item("$IAB.txt", false, 50, 50), Ok(None)), goes);
        assert_eq!(with(item("$IAB.txt", false, 50, 50), Ok(Some(1))), Verdict::Stays);
        assert_eq!(with(item("$IAB.txt", false, 50, 50), Err(-1)), Verdict::Stays);
        assert_eq!(with(item("$IAB.txt", false, 150, 150), Ok(None)), Verdict::Newer);
        // What else is there.
        assert_eq!(judged(level, &item("Desktop.ini", false, 5, 5)), Verdict::Stays);
        assert!(matches!(
            judged(level, &item("notes.txt", false, 5, 5)),
            Verdict::Left(_)
        ));
        assert!(matches!(judged(level, &item("é", true, 5, 5)), Verdict::Left(_)));
    }
    // A user's folder is gone through and stays, only directly in the recycle bin.
    let user = item("S-1-5-21-1-2-3-1001", true, 5, 5);
    let through = Verdict::Goes {
        inside: Level::User,
        goes: false,
    };
    assert_eq!(judged(Level::Bin, &user), through);
    assert!(matches!(judged(Level::User, &user), Verdict::Left(_)));
    // In a folder that was deleted long enough ago, nothing has a say of its own.
    for i in [
        item("S-1-5-18", true, 150, 150),
        item("$IAB", false, 150, 150),
        item("desktop.ini", false, 150, 150),
    ] {
        assert_eq!(judged(Level::Deleted, &i), goes);
    }
}

#[test]
fn a_deleted_item_whose_name_is_not_text_stays_with_its_record() {
    for name in ["$RAB12CD.\u{fffd}", "$IAB12CD.\u{fffd}"] {
        let odd = Item {
            raw: Some(
                name.encode_utf16()
                    .map(|c| if c == 0xFFFD { 0xD83D } else { c })
                    .collect(),
            ),
            ..item(name, false, 1, 1)
        };
        for level in [Level::Bin, Level::User] {
            let verdict = judge(level, &odd, 1_000, |_| panic!("it asked for another name"));
            assert_eq!(verdict, Verdict::Left("its name is not valid text"));
        }
    }
}

#[test]
fn a_folder_has_to_be_where_it_was_opened() {
    let below = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let base = r"C:\Windows\Temp";
    assert!(still_there(r"C:\Windows\Temp\a\B", base, &below(&["A", "b"])));
    assert!(still_there(
        r"D:\$RECYCLE.BIN\S-1-5-18",
        r"D:\$RECYCLE.BIN",
        &below(&["S-1-5-18"])
    ));
    assert!(!still_there(r"C:\Data\b", base, &below(&["a", "b"])));
    assert!(!still_there(r"C:\Windows\Temp2\a", base, &below(&["a"])));
    assert!(!still_there(r"C:\Windows\Temp\a", base, &below(&["a", "b"])));
}

#[test]
fn only_the_places_are_emptied_and_never_what_is_new() {
    let ask = |path: &str, hours: u32, seen_at: &str| {
        let p = EmptyParams {
            path: path.into(),
            older_than_hours: hours,
            seen_at: seen_at.into(),
        };
        let folder = Expect {
            kind: Some("folder".into()),
            ..Expect::default()
        };
        decide(&LocalPath::parse(path).unwrap(), &p, &folder)
    };
    let seen = "2026-12-26T08:00:00.0000000Z";
    for path in [
        r"C:\",
        r"C:\Windows",
        r"C:\Users\sam",
        r"C:\Users\sam\Downloads",
        r"C:\Windows\Temp\x",
        r"C:\Temp",
        r"D:\Windows\Temp",
    ] {
        match ask(path, 48, seen) {
            Err(Problem::Refused(e)) => assert!(e.contains("only temporary folders"), "{path}: {e}"),
            other => panic!("{path}: {other:?}"),
        }
    }
    // Refused by their age.
    for path in [r"C:\Windows\Temp", r"C:\Users\nobody-here\AppData\Local\Temp"] {
        assert!(
            matches!(ask(path, 23, seen), Err(Problem::Refused(e)) if e.contains("last 24 hours")),
            "{path}"
        );
        assert!(
            matches!(ask(path, 24, "just now"), Err(Problem::Failed(e)) if e.contains("seen_at")),
            "{path}"
        );
    }

    assert!(matches!(ask(r"C:\Windows\Temp", 24, seen), Ok((Place::WindowsTemp, _))));
    // No number of hours is so large that it means none.
    for hours in [8_761, 300_000_000, u32::MAX] {
        assert!(ask(r"C:\Windows\Temp", hours, seen).is_err(), "{hours}");
    }
    // Without saying that a folder was seen there, nothing is emptied.
    let p = EmptyParams {
        path: r"C:\Windows\Temp".into(),
        older_than_hours: 24,
        seen_at: seen.into(),
    };
    let file = Expect {
        kind: Some("file".into()),
        ..Expect::default()
    };
    for expect in [Expect::default(), file] {
        assert!(decide(&LocalPath::parse(r"C:\Windows\Temp").unwrap(), &p, &expect).is_err());
    }

    // Whichever is earlier: what the technician saw, or the age.
    let ago = |hours: i64| now() - hours * TICKS_PER_HOUR;
    let seen_hour_ago = exact_time(ago(1)).unwrap();
    assert_eq!(
        cutoff(Place::RecycleBin, 0, &seen_hour_ago).unwrap(),
        filetime(&seen_hour_ago).unwrap()
    );
    let day = cutoff(Place::WindowsTemp, 24, &seen_hour_ago).unwrap();
    assert!((day - ago(24)).abs() < TICKS_PER_HOUR / 60, "{day}");
}

#[test]
fn a_temporary_folder_loses_what_is_old_and_not_in_use() {
    let s = Scratch::new("temp");
    let old = s.file("old.txt", 9);
    let new = s.file("new.txt", 0);
    let x = s.file(r"gone\deep\x", 9);
    let kept_new = s.file(r"mixed\new", 0);
    let mixed_old = s.file(r"mixed\old", 9);
    let session = s.file(r"5\old", 9);
    let secret = s.file(r"app\Microsoft\Protect\key", 9);
    let held_path = s.file(r"busy\held", 9);
    let outside = Scratch::new("outside");
    let target = outside.file("stay.txt", 9);
    // An old folder that was moved in a moment ago.
    outside.file(r"moved\old", 9);
    aged(&outside.0.join("moved"), 9);
    std::fs::rename(outside.0.join("moved"), s.0.join("moved")).unwrap();
    // The same, with something done in it shortly before.
    outside.file(r"worked in\old", 9);
    std::fs::write(outside.0.join(r"worked in\new"), b"12345").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    std::fs::rename(outside.0.join("worked in"), s.0.join("worked in")).unwrap();
    let link = s.0.join("link");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside.0)
        .output()
        .unwrap();
    assert!(made.status.success());
    for d in [
        "link",
        r"gone\deep",
        "gone",
        "mixed",
        "5",
        r"app\Microsoft\Protect",
        r"app\Microsoft",
        "app",
        "busy",
    ] {
        aged(&s.0.join(d), 9);
    }
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&held_path)
        .unwrap();

    let began = Instant::now();
    let v = s.empty(Place::UserTemp, 24);
    assert!(began.elapsed() < PATIENCE, "an item in use is not waited for");
    assert!(
        !old.exists() && !x.exists() && !s.0.join("gone").exists() && !mixed_old.exists(),
        "{v}"
    );
    assert!(new.exists() && kept_new.exists(), "{v}");
    assert!(s.0.join(r"moved\old").exists(), "what was moved in lately stays: {v}");
    assert!(
        s.0.join(r"worked in\old").exists(),
        "also when something was done in it: {v}"
    );
    assert!(
        !session.exists() && s.0.join("5").is_dir(),
        "the folder of a remote session stays: {v}"
    );
    assert!(secret.exists() && held_path.exists(), "{v}");
    assert!(
        !link.exists() && target.exists(),
        "a link goes, what it points to stays: {v}"
    );
    assert_eq!(
        v["deleted"],
        json!({ "files": 4, "folders": 2, "links": 1, "bytes": 20 }),
        "{v}"
    );
    assert_eq!(v["newer_count"], 4, "{v}");
    assert_eq!(
        (v["failed_count"].as_u64(), v["left_count"].as_u64()),
        (Some(1), Some(1)),
        "{v}"
    );
    assert!(v["failed"][0]["path"].as_str().unwrap().ends_with(r"busy\held"), "{v}");
    assert!(v["left"][0]["why"].as_str().unwrap().contains("protected"), "{v}");
    assert_eq!(
        (v["canceled"].as_bool(), v["place"].as_str()),
        (Some(false), Some("user_temp")),
        "{v}"
    );

    // Once it is free it goes, and the folder it was in.
    drop(held);
    s.empty(Place::UserTemp, 24);
    assert!(!held_path.exists() && !s.0.join("busy").exists());
}

#[test]
fn the_recycle_bin_goes_by_when_things_were_deleted() {
    let s = Scratch::new("bin");
    let user = "S-1-5-21-1-2-3-1001";
    let at = |name: &str| s.0.join(user).join(name);
    let f = |name: &str, days: u32| s.file(&format!(r"{user}\{name}"), days);
    f("desktop.ini", 400);
    // Deleted 40 days ago, written this morning; and deleted today, written years ago.
    f("$IAAAAAA.txt", 40);
    f("$RAAAAAA.txt", 0);
    f("$IBBBBBB.txt", 0);
    f("$RBBBBBB.txt", 900);
    // A folder deleted 40 days ago goes with everything in it.
    f("$ICCCCCC", 40);
    f(r"$RCCCCCC\sub\recent.txt", 1);
    // One that is in use stays, and so does the record that says where it was.
    f("$IDDDDDD.txt", 40);
    f("$RDDDDDD.txt", 40);
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(at("$RDDDDDD.txt"))
        .unwrap();
    // The same for a folder with something in use in it.
    f("$IEEEEEE", 40);
    f(r"$REEEEEE\held", 40);
    let held_inside = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(at(r"$REEEEEE\held"))
        .unwrap();

    let v = s.empty(Place::RecycleBin, 30 * 24);
    for name in ["$IAAAAAA.txt", "$RAAAAAA.txt", "$ICCCCCC", "$RCCCCCC"] {
        assert!(!at(name).exists(), "{name}: {v}");
    }
    for name in [
        "desktop.ini",
        "$IBBBBBB.txt",
        "$RBBBBBB.txt",
        "$IDDDDDD.txt",
        "$RDDDDDD.txt",
        "$IEEEEEE",
        r"$REEEEEE\held",
    ] {
        assert!(at(name).exists(), "{name}: {v}");
    }
    assert_eq!(v["newer_count"], 1, "{v}");
    assert_eq!(v["failed_count"], 2, "{v}");
    assert_eq!(
        v["deleted"],
        json!({ "files": 4, "folders": 2, "links": 0, "bytes": 20 }),
        "{v}"
    );

    drop((held, held_inside));
    let v = s.empty(Place::RecycleBin, 0);
    assert_eq!(
        std::fs::read_dir(s.0.join(user)).unwrap().count(),
        1,
        "only desktop.ini stays: {v}"
    );
    assert_eq!(
        (v["newer_count"].as_u64(), v["failed_count"].as_u64()),
        (Some(0), Some(0)),
        "{v}"
    );
}

#[test]
fn emptying_can_be_canceled() {
    let s = Scratch::new("cancel");
    let old = s.file("old.txt", 9);
    let at = LocalPath::parse(s.0.to_str().unwrap()).unwrap();
    let job = Job::detached("files.empty", "x");
    job.cancel();
    match empty_at(open_folder(&at).unwrap(), &at, Place::WindowsTemp, now(), &job) {
        Err(Problem::Partial(e, v)) => assert!(e.contains("canceled") && v["canceled"] == true, "{e} {v}"),
        other => panic!("{other:?}"),
    }
    assert!(old.exists());
}

#[test]
fn a_folder_cannot_be_moved_while_it_is_gone_through() {
    let s = Scratch::new("held");
    s.file(r"a\old", 9);
    let dir = open_folder(&LocalPath::parse(s.0.to_str().unwrap()).unwrap()).unwrap();
    let (held, why) = open_to_empty(&dir, &utf16("a"), true).unwrap();
    assert!(why.is_none());
    assert!(std::fs::rename(s.0.join("a"), s.0.join("b")).is_err());
    drop(held);
    // A folder that a program works in is still gone through, and is not deleted itself.
    let works_in = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ | SHARE_WRITE)
        .custom_flags(0x0200_0000)
        .open(s.0.join("a"))
        .unwrap();
    aged(&s.0.join("a"), 9);
    let v = s.empty(Place::WindowsTemp, 24);
    assert!(!s.0.join(r"a\old").exists() && s.0.join("a").is_dir(), "{v}");
    assert_eq!(
        (v["failed_count"].as_u64(), &v["deleted"]["files"]),
        (Some(1), &json!(1)),
        "{v}"
    );
    drop(works_in);
}

#[test]
fn a_recycle_bin_without_folders_for_users_is_emptied_too() {
    // As on a USB stick, which has no permissions.
    let s = Scratch::new("fatbin");
    s.file("desktop.ini", 400);
    s.file("$IAAAAAA.txt", 40);
    s.file("$RAAAAAA.txt", 0);
    s.file("$IBBBBBB", 0);
    s.file(r"$RBBBBBB\sub\old.txt", 900);
    s.file(r"other\old.txt", 900);
    let v = s.empty(Place::RecycleBin, 30 * 24);
    assert!(
        !s.0.join("$IAAAAAA.txt").exists() && !s.0.join("$RAAAAAA.txt").exists(),
        "{v}"
    );
    for stays in ["desktop.ini", "$IBBBBBB", r"$RBBBBBB\sub\old.txt", r"other\old.txt"] {
        assert!(s.0.join(stays).exists(), "{stays}: {v}");
    }
    assert_eq!(
        (v["newer_count"].as_u64(), v["left_count"].as_u64()),
        (Some(1), Some(1)),
        "{v}"
    );
}
