//! Whose a folder is and whether it may go is tested on [`Profiles::look`] and [`decide`], which touch nothing. Removing
//! is tested on folders made for the test, with a stand-in for Windows' part: never on a profile of this computer.

use super::*;

const SAM: &str = "S-1-5-21-1-2-3-1001";
const ANA: &str = "S-1-12-1-11-22-33-44";

fn at(text: &str) -> LocalPath {
    LocalPath::parse(text).unwrap()
}

fn registered(key: &str, folder: &str, last_used: i64, loaded: bool) -> Registered {
    Registered {
        key: key.into(),
        folders: vec![at(folder)],
        record: Record {
            path: Some(folder.into()),
            loaded_at: None,
            unloaded_at: (last_used > 0).then_some(last_used),
        },
        loaded,
    }
}

fn keys(p: &Profile) -> Vec<&str> {
    p.keys.iter().map(|(k, _)| k.as_str()).collect()
}

fn profiles(registered: Vec<Registered>) -> Profiles {
    Profiles {
        folder: at(r"C:\Users"),
        shared: vec![at(r"C:\Users\Public"), at(r"C:\Users\Default")],
        registered,
        unclear: false,
    }
}

fn usual() -> Profiles {
    profiles(vec![
        registered("S-1-5-18", r"C:\Windows\system32\config\systemprofile", 0, true),
        registered(SAM, r"C:\Users\sam", 5_000, false),
        registered(ANA, r"C:\Users\Ana.CONTOSO", 9_000, true),
        registered("S-1-5-80-1-2-3-4-5", r"C:\Users\MSSQL$SITE", 0, false),
        registered("S-1-5-21-1-2-3-1009", r"C:\Users\itkjjit_0a1b2c3d", 0, false),
        registered("S-1-5-21-1-2-3-1010.bak", r"C:\Users\kim", 7_000, false),
        registered("S-1-5-21-1-2-3-1010", r"C:\Users\TEMP", 8_000, false),
    ])
}

#[test]
fn a_folder_is_whose_windows_says_it_is() {
    let p = usual();
    let look = |path: &str| p.look(&at(path), || panic!("{path} was looked into"));
    let sam = look(r"c:\users\SAM").unwrap();
    assert_eq!(
        (sam.sid.as_deref(), sam.last_used, sam.why),
        (Some(SAM), Some(5_000), None)
    );
    assert_eq!(keys(&sam), [SAM]);
    assert_eq!(sam.keys[0].1.path.as_deref(), Some(r"C:\Users\sam"));
    let ana = look(r"C:\Users\ana.contoso").unwrap();
    assert!(ana.sid.as_deref() == Some(ANA) && ana.why.unwrap().contains("signed in"));
    assert!(look(r"C:\Users\MSSQL$SITE").unwrap().why.unwrap().contains("service"));
    assert!(look(r"C:\Users\itkjjit_0a1b2c3d")
        .unwrap()
        .why
        .unwrap()
        .contains("temporary administrator"));
    // One that Windows set aside belongs to its user, and goes without their other one.
    let kim = look(r"C:\Users\kim").unwrap();
    assert_eq!((kim.sid.as_deref(), kim.why), (Some("S-1-5-21-1-2-3-1010"), None));
    assert_eq!(keys(&kim), ["S-1-5-21-1-2-3-1010.bak"]);
    // Nobody's, or not in the folder of the profiles.
    for path in [
        r"C:\Users\Public",
        r"C:\Users\default",
        r"C:\Users",
        r"C:\Users\sam\Documents",
        r"C:\Windows\system32\config\systemprofile",
        r"D:\Users\sam",
        r"C:\",
    ] {
        assert_eq!(look(path), None, "{path}");
    }
}

#[test]
fn a_folder_windows_does_not_know_is_a_leftover_only_when_it_looks_like_one() {
    let p = usual();
    assert_eq!(p.look(&at(r"C:\Users\Scans"), || false), None);
    let old = p.look(&at(r"C:\Users\old"), || true).unwrap();
    assert_eq!((old.sid.as_deref(), old.why, old.keys.len()), (None, None, 0));
    assert_eq!(old.json(None)["leftover"], true);
    // What is left of one that was removed is known by its name.
    let rest = p
        .look(&at(r"C:\Users\sam.removed-1a2b3c4d"), || panic!("it was looked into"))
        .unwrap();
    assert!(rest.sid.is_none() && rest.why.is_none());
    for name in [
        "sam.removed-",
        "sam.removed-1a2b3c4",
        "sam.removed-1a2b3c4dd",
        "sam.removed-1a2b3c4x",
        ".removed-1a2b3c4d",
        "removed-1a2b3c4d",
    ] {
        assert!(!is_removed(name), "{name}");
    }
    // Another user's profile inside it would go with it.
    let nested = profiles(vec![registered(SAM, r"C:\Users\old\sam", 1, false)]);
    assert!(nested.look(&at(r"C:\Users\old"), || true).unwrap().why.is_some());
    // While a record cannot be made out, it may be of any folder but one that is being removed.
    let unclear = Profiles {
        unclear: true,
        ..usual()
    };
    let why = |path: &str| unclear.look(&at(path), || true).unwrap().why;
    assert!(why(r"C:\Users\old").unwrap().contains("cannot be made out"));
    assert!(why(r"C:\Users\sam").is_none() && why(r"C:\Users\sam.removed-1a2b3c4d").is_none());
}

#[test]
fn a_recorded_folder_is_known_however_it_is_written() {
    for text in [
        r"C:\Users\sam",
        r"C:\Users\\sam",
        r"C:\Users\sam\",
        r"C:\Users\sam. ",
        r"C:/Users/./sam",
        r"C:\Users\kim\..\sam",
        r"\\?\C:\Users\sam",
    ] {
        assert_eq!(expand(text), Some(at(r"C:\Users\sam")), "{text}");
    }
    let windows = std::env::var("SystemRoot").unwrap();
    assert_eq!(expand(r"%SystemRoot%\Temp"), Some(at(&windows).child("Temp")));
    // Elsewhere, or relative to who knows what.
    for text in [
        "",
        "sam",
        r"Users\sam",
        r"\Users\sam",
        "C:sam",
        r"\\server\profiles\sam",
        r"\\?\UNC\server\sam",
        r"%no-such-name%\sam",
    ] {
        assert_eq!(expand(text), None, "{text}");
        assert_eq!(folders_of(text), (Vec::new(), false), "{text}");
    }
    // One that is not there is known by what is written; a link leads to where the folder is.
    let gone = at(r"C:\Users\nobody-here");
    assert_eq!(folders_of(r"C:\Users\nobody-here"), (vec![gone], true));
    let link = at(&std::env::var("SystemDrive").unwrap()).child("Documents and Settings");
    if let Ok(Some(real)) = really(&link) {
        assert_eq!(folders_of(&link.display()), (vec![link, real], true));
    }
    // The folder on the disk and the one in the record are the same user's.
    let short = Registered {
        folders: vec![at(r"C:\Users\ROBERT~1"), at(r"C:\Users\robert.long")],
        ..registered(SAM, r"C:\Users\ROBERT~1", 3_000, false)
    };
    let p = profiles(vec![short]);
    let found = p
        .look(&at(r"C:\Users\Robert.Long"), || panic!("it was looked into"))
        .unwrap();
    assert_eq!((found.sid.as_deref(), found.why), (Some(SAM), None));
}

#[test]
fn a_name_that_was_not_found_is_asked_for_again() {
    let sid = "S-1-5-21-9-9-9-4711";
    let ask = || names_of(vec![sid.to_string()]).remove(sid).flatten();
    let until = |name: Option<&str>, until: Instant| {
        let name = name.map(str::to_string);
        known_names().insert(sid.into(), Known { name, until })
    };
    let soon = Instant::now() + Duration::from_secs(600);
    until(Some(r"CONTOSO\kim"), soon);
    assert_eq!(ask().as_deref(), Some(r"CONTOSO\kim"));
    // This computer has no such account: the old name goes with the answer, and that is good for a minute at most.
    until(Some(r"CONTOSO\kim"), Instant::now());
    assert_eq!(ask(), None);
    let known = known_names();
    assert!(known[sid].until <= Instant::now() + NO_NAME_FOR);
}

#[test]
fn the_rights_for_removing_are_this_threads_and_end() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    let own_token = || {
        let mut h: HANDLE = null_mut();
        // SAFETY: asks for this thread's own token, if it has one, and closes it again.
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut h) != 0 && CloseHandle(h) != 0 }
    };
    assert!(!own_token());
    let on = Privileges::on().unwrap();
    assert!(own_token());
    assert!(!std::thread::spawn(move || {
        let mut h: HANDLE = null_mut();
        // SAFETY: as above.
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut h) != 0 && CloseHandle(h) != 0 }
    })
    .join()
    .unwrap());
    drop(on);
    assert!(!own_token());
}

#[test]
fn a_folder_of_two_accounts_is_nobodys_to_remove() {
    let p = profiles(vec![
        registered(SAM, r"C:\Users\sam", 1, false),
        registered(ANA, r"C:\Users\SAM", 2, false),
    ]);
    assert!(p
        .look(&at(r"C:\Users\sam"), || true)
        .unwrap()
        .why
        .unwrap()
        .contains("more than one"));
    let p = profiles(vec![
        registered(SAM, r"C:\Users\sam", 1, false),
        registered(ANA, r"C:\Users\sam\inner", 2, false),
    ]);
    assert!(p.look(&at(r"C:\Users\sam"), || true).unwrap().why.is_some());
    // The same user twice is one user, and signed in when either is.
    let p = profiles(vec![
        registered(SAM, r"C:\Users\sam", 1, false),
        registered(&format!("{SAM}.bak"), r"C:\Users\sam", 2, true),
    ]);
    let sam = p.look(&at(r"C:\Users\sam"), || true).unwrap();
    assert!(sam.keys.len() == 2 && sam.why.unwrap().contains("signed in"));
}

#[test]
fn a_profile_goes_only_as_the_technician_saw_it() {
    let p = usual();
    let folder = Expect {
        kind: Some("folder".into()),
        ..Expect::default()
    };
    let ask = |path: &str, sid: Option<&str>, last_used: Option<i64>, expect: &Expect| {
        let params = RemoveProfileParams {
            path: path.into(),
            sid: sid.map(str::to_string),
            last_used: last_used.and_then(exact_time),
        };
        decide(&at(path), &params, expect, &p, || path.ends_with("old"))
    };
    assert_eq!(
        keys(&ask(r"C:\Users\sam", Some(SAM), Some(5_000), &folder).unwrap()),
        [SAM]
    );
    assert!(ask(r"C:\Users\old", None, None, &folder).unwrap().keys.is_empty());
    // Used since, somebody else's by now, or known to Windows after all.
    for (sid, last_used) in [
        (Some(SAM), Some(4_000)),
        (Some(SAM), None),
        (Some(ANA), Some(5_000)),
        (None, Some(5_000)),
    ] {
        assert!(
            matches!(ask(r"C:\Users\sam", sid, last_used, &folder), Err(Problem::Stale(v)) if v["profile"]["sid"] == SAM)
        );
    }
    assert!(matches!(
        ask(r"C:\Users\old", Some(SAM), None, &folder),
        Err(Problem::Stale(_))
    ));
    assert!(
        matches!(ask(r"C:\Users\ana.contoso", Some(ANA), Some(9_000), &folder), Err(Problem::Refused(e)) if e.contains("signed in"))
    );
    for path in [
        r"C:\Users\Public",
        r"C:\Users\Scans",
        r"C:\Users",
        r"C:\Windows",
        r"C:\Users\sam\Desktop",
    ] {
        assert!(
            matches!(ask(path, None, None, &folder), Err(Problem::Refused(e)) if e.contains("not a user's profile")),
            "{path}"
        );
    }
    assert!(ask(r"C:\Users\sam", Some(SAM), Some(5_000), &Expect::default()).is_err());
}

#[test]
fn the_profiles_of_this_computer_are_read() {
    let p = Profiles::read().unwrap();
    assert!(p.registered.iter().any(|r| r.key == "S-1-5-18" && r.loaded), "{p:?}");
    assert!(p.shared.len() == 2 && p.shared.iter().all(|s| p.holds(s)), "{p:?}");
    // Everyone who is signed in is in use, and so are Windows' own accounts, wherever they are.
    for r in &p.registered {
        for f in r.folders.iter().filter(|f| p.holds(f)) {
            let found = p.look(f, || false).unwrap();
            assert!(!r.loaded || found.why.is_some(), "{found:?}");
        }
        assert_eq!(Record::now(&r.key).unwrap().as_ref(), Some(&r.record), "{r:?}");
    }
    assert_eq!(Record::now("S-1-5-21-1-2-3-1001").unwrap(), None);
    assert!(name_of(Some("S-1-5-18")).is_some());
    assert_eq!(name_of(Some("S-1-5-21-1-2-3-1001")), None);
    let none = Record::default();
    assert!(["..", "", ".bak"].iter().all(|key| remove_record(key, &none).is_err()));
    // A user who is signed in, and one whose record is not what it was, are not forgotten.
    let key = |key: &str| {
        vec![(
            key.to_string(),
            Record {
                path: Some("x".into()),
                ..Record::default()
            },
        )]
    };
    assert!(unchanged(&key("S-1-5-18")).unwrap_err().contains("signed in"));
    assert!(unchanged(&key("S-1-5-21-1-2-3-1001")).is_err() && unchanged(&[]).is_ok());
    assert!(is_guid("{0a1b2c3d-0000-1111-2222-0123456789ab}"));
    for bad in [
        "",
        "{}",
        "0a1b2c3d-0000-1111-2222-0123456789ab",
        "{0a1b2c3d-0000-1111-2222-0123456789a}",
        r"{..\..\..}",
    ] {
        assert!(!is_guid(bad), "{bad}");
    }
}

// ---------------------------------------------------------------- with folders made for the test

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("itkj-profile-{name}-{}", uuid::Uuid::new_v4().as_simple()));
        for (file, content) in [
            (r"sam\NTUSER.DAT", "hive"),
            (r"sam\Documents\plan.txt", "plan"),
            (r"sam\AppData\Roaming\Microsoft\Protect\key", "secret"),
        ] {
            let p = dir.join(file);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }
        Scratch(dir)
    }

    fn remove(&self, name: &str, forget: impl FnOnce() -> Result<(), String>, job: &Job) -> Result<Value, Problem> {
        let path = at(self.0.to_str().unwrap()).child(name);
        let parent = open_parent(&path).unwrap();
        let (held, _) = open_for_change(&parent, name, &path).unwrap().unwrap();
        remove_at(&parent, held, &path, forget, job)
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_removed_profile_is_gone_with_everything_in_it() {
    let s = Scratch::new("gone");
    let v = s
        .remove(
            "sam",
            || {
                // By the time Windows forgets it, nobody finds the folder under its name.
                assert!(!s.0.join("sam").exists() && is_removed(&s.names()[0]));
                Ok(())
            },
            &Job::detached("files.remove_profile", "x"),
        )
        .unwrap();
    assert!(s.names().is_empty(), "{v}");
    assert_eq!(
        v["deleted"],
        json!({ "files": 3, "folders": 6, "links": 0, "bytes": 14 }),
        "{v}"
    );
    assert!(
        v["left_behind"].is_null() && v["path"].as_str().unwrap().ends_with(r"\sam"),
        "{v}"
    );
}

#[test]
fn a_profile_stays_whole_when_it_cannot_go() {
    let s = Scratch::new("whole");
    let whole = || s.names() == ["sam"] && s.0.join(r"sam\AppData\Roaming\Microsoft\Protect\key").exists();
    let job = Job::detached("files.remove_profile", "x");
    // Something in it is open.
    let open = std::fs::File::open(s.0.join(r"sam\NTUSER.DAT")).unwrap();
    let e = s.remove("sam", || panic!("Windows was asked"), &job).unwrap_err();
    assert!(
        matches!(&e, Problem::Failed(t) if t.contains("nothing was changed")),
        "{e:?}"
    );
    drop(open);
    assert!(whole());
    // Windows does not let it go.
    let e = s.remove("sam", || Err("access is denied".into()), &job).unwrap_err();
    assert!(
        matches!(&e, Problem::Failed(t) if t.contains("access is denied") && t.contains("nothing was changed")),
        "{e:?}"
    );
    assert!(whole());
    job.cancel();
    assert!(s.remove("sam", || panic!("Windows was asked"), &job).is_err() && whole());
}

#[test]
fn a_removal_can_be_canceled_until_windows_is_asked() {
    let s = Scratch::new("cancel");
    // While it waits for something in the folder to be closed.
    let open = std::fs::File::open(s.0.join(r"sam\NTUSER.DAT")).unwrap();
    let job = Job::detached("files.remove_profile", "x");
    let stop = job.clone();
    let later = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        stop.cancel();
    });
    let began = Instant::now();
    let e = s.remove("sam", || panic!("Windows was asked"), &job).unwrap_err();
    assert!(
        matches!(&e, Problem::Failed(t) if t.contains("canceled before anything")),
        "{e:?}"
    );
    assert!(began.elapsed() < RENAME_WITHIN && s.names() == ["sam"]);
    later.join().unwrap();
    drop(open);
}

#[test]
fn what_keeps_being_added_does_not_keep_a_removal_going() {
    let s = Scratch::new("added");
    let folder = s.0.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = done.clone();
    let adding = std::thread::spawn(move || {
        let mut n = 0u32;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            for e in std::fs::read_dir(&folder).unwrap().flatten() {
                n += 1;
                let _ = std::fs::write(e.path().join(format!("more-{n}")), "x");
            }
        }
    });
    let result = s.remove("sam", || Ok(()), &Job::detached("files.remove_profile", "x"));
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    adding.join().unwrap();
    // It ended, whichever of the two was faster.
    assert!(matches!(result, Ok(_) | Err(Problem::Partial(..))), "{result:?}");
}

#[test]
fn what_is_left_of_a_profile_can_be_removed_again() {
    let s = Scratch::new("left");
    let job = Job::detached("files.remove_profile", "x");
    // Canceled once Windows has forgotten it.
    let stop = job.clone();
    let forget = move || {
        stop.cancel();
        Ok(())
    };
    let Err(Problem::Partial(e, v)) = s.remove("sam", forget, &job) else {
        panic!("it was not canceled")
    };
    assert!(e.contains("canceled") && v["canceled"] == true, "{e} {v}");
    let left = s.names();
    assert!(left.len() == 1 && is_removed(&left[0]), "{left:?}");
    assert!(v["left_behind"].as_str().unwrap().ends_with(&left[0]), "{v}");
    let v = s
        .remove(&left[0], || Ok(()), &Job::detached("files.remove_profile", "x"))
        .unwrap();
    assert!(s.names().is_empty() && v["left_behind"].is_null(), "{v}");
}
