//! Windows tests of the library on disk, in temporary folders only. Tests that need to write into folders closed to
//! users (as the service does) skip themselves when the test does not run elevated.

use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::disk;
use super::manifest::{Placed, Stamp};
use super::rules::Kind;
use crate::platform::win;
use crate::platform::DirAcl;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kajigger-lib-{tag}-{}", uuid::Uuid::new_v4().as_simple()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn elevated() -> bool {
    if crate::platform::is_elevated() {
        return true;
    }
    eprintln!("skipped: needs an elevated test run (writes into folders closed to users)");
    false
}

/// Whether the account running the tests is a member of Administrators (as the owner of what it creates, it then
/// passes the checks the way an administrator's files do).
fn administrator_member() -> bool {
    let token = std::process::Command::new("whoami")
        .arg("/user")
        .arg("/fo")
        .arg("csv")
        .arg("/nh")
        .output();
    let sid = token
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| t.trim().rsplit(',').next().map(|s| s.trim_matches('"').to_string()))
        .unwrap_or_default();
    let member = sid.starts_with("S-1-") && win::is_administrators_member(&sid);
    if !member {
        eprintln!("skipped: the test account is not a member of Administrators");
    }
    member
}

fn sha(data: &[u8]) -> String {
    super::hex(&Sha256::digest(data))
}

fn write(path: &Path, data: &[u8]) {
    let mut f = std::fs::File::create(path).expect("create");
    f.write_all(data).expect("write");
}

/// A folder whose files belong to whoever creates them (SYSTEM, Administrators, and the creator only), so a test
/// that does not run elevated can still create and change files whose rules let nobody else write.
fn owner_only_folder(tag: &str) -> (PathBuf, PathBuf) {
    let base = scratch(tag);
    let dir = base.join("files");
    win::create_dir_with_rules(&dir, DirAcl::UserDropbox).expect("folder with rules");
    (base, dir)
}

fn clean(base: &Path, files: &[PathBuf]) {
    for f in files {
        // Give a file closed to us back to its folder's rules first (the owner may always change the rules).
        if let Ok(h) = win::open_file_for_rules(f) {
            let _ = win::set_library_file_rules(&h, false);
        }
        let _ = std::fs::remove_file(f);
    }
    let _ = std::fs::remove_dir(base.join("files"));
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn a_folder_is_made_with_its_rules_from_the_first_moment() {
    let base = scratch("rules");
    let dir = base.join("IT");
    win::create_dir_with_rules(&dir, DirAcl::PublicRead).expect("create");
    let file = win::open_as_itself(&dir).expect("open");
    let (_, dacl) = win::owner_and_dacl(&file).expect("read");
    assert!(disk::same_rules(&dacl, win::dir_sddl(DirAcl::PublicRead)), "{dacl}");
    assert_eq!(
        disk::rules_differ(&dir, DirAcl::PublicRead).ok().flatten().is_some(),
        !elevated_quiet()
    );
    // Something with the name already: never replaced.
    let again = win::create_dir_with_rules(&dir, DirAcl::PublicRead).expect_err("exists");
    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
    drop(file);
    let _ = std::fs::remove_dir_all(&base);
}

/// Without elevation the folder belongs to the test account, which the agent's own folders never do.
fn elevated_quiet() -> bool {
    crate::platform::is_elevated()
}

#[test]
fn a_junction_in_place_of_the_folder_is_refused() {
    let base = scratch("junction");
    let target = base.join("target");
    std::fs::create_dir(&target).expect("target");
    write(&target.join("keep.txt"), b"keep");
    let link = base.join("IT");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .output()
        .expect("mklink");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let before = win::owner_and_dacl(&win::open_as_itself(&target).expect("open")).expect("read");

    assert_eq!(disk::look(&link).expect("look"), disk::Found::Link);
    let err = disk::make_folder(&link, DirAcl::PublicRead, true).expect_err("refused");
    assert!(err.contains("link or junction"), "{err}");
    // Neither the junction nor what it points to was touched.
    let after = win::owner_and_dacl(&win::open_as_itself(&target).expect("open")).expect("read");
    assert_eq!(before, after);
    assert!(target.join("keep.txt").exists());
    assert_eq!(disk::look(&link).expect("look"), disk::Found::Link);
    // A junction in the middle of the path is refused the same way.
    let err = disk::make_folder(&link.join("Library"), DirAcl::PublicRead, true).expect_err("refused");
    assert!(err.contains("link or junction"), "{err}");
    assert!(!target.join("Library").exists());

    std::fs::remove_dir(&link).expect("remove junction");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_file_in_its_place_is_refused_too() {
    let base = scratch("file");
    let path = base.join("IT");
    write(&path, b"not a folder");
    let err = disk::make_folder(&path, DirAcl::PublicRead, true).expect_err("refused");
    assert!(err.contains("is a file"), "{err}");
    assert_eq!(std::fs::read(&path).expect("kept"), b"not a folder");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_checked_file_is_held_against_writes_until_the_job_ends() {
    if !administrator_member() {
        return;
    }
    let (base, dir) = owner_only_folder("held");
    let path = dir.join("tool.exe");
    let data = b"MZ library tool".to_vec();
    write(&path, &data);

    let held = disk::check_file(&path, data.len() as u64, &sha(&data)).expect("checked");
    // While held: nobody can write to it, rename it, or delete it, its owner included.
    let write_open = std::fs::OpenOptions::new().write(true).open(&path);
    assert_eq!(
        write_open.expect_err("held").raw_os_error(),
        Some(32),
        "sharing violation"
    );
    assert!(std::fs::rename(&path, dir.join("other.exe")).is_err());
    assert!(std::fs::remove_file(&path).is_err());
    // Reading (and running) stays possible.
    assert_eq!(std::fs::read(&path).expect("read"), data);
    drop(held);

    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("free again");
    f.write_all(b"!").expect("append");
    drop(f);
    clean(&base, &[path]);
}

#[test]
fn a_changed_file_is_noticed() {
    if !administrator_member() {
        return;
    }
    let (base, dir) = owner_only_folder("changed");
    let path = dir.join("setup.msi");
    let data = b"installer bytes".to_vec();
    write(&path, &data);
    let stamp: Stamp = disk::stamp_at(&path).expect("stamp");
    let record = Placed {
        file_id: 12,
        version_id: 40,
        name: "setup.msi".into(),
        sha256: sha(&data),
        size: data.len() as u64,
        hidden: false,
        kind: Kind::File,
        configured_path: None,
        path: path.clone(),
        stamp: Some(stamp.clone()),
        unpacked: Vec::new(),
        placed_at: kajigger_common::timefmt::now_rfc3339(),
        checked_at: None,
        hashed_at: None,
        last_used_at: None,
    };
    super::quick_check(&record).expect("unchanged");
    drop(disk::check_file(&path, record.size, &record.sha256).expect("unchanged"));

    // Same size, other content, written later: the hourly check and the check before use both notice.
    std::thread::sleep(std::time::Duration::from_millis(20));
    write(&path, b"INSTALLER BYTES");
    assert!(super::quick_check(&record)
        .expect_err("changed")
        .contains("was changed"));
    let err = disk::check_file(&path, record.size, &record.sha256)
        .err()
        .expect("changed");
    assert!(err.contains("SHA-256"), "{err}");

    // Replaced by another file of the same name: another file ID.
    let moved = dir.join("moved.msi");
    std::fs::rename(&path, &moved).expect("rename");
    write(&path, &data);
    assert!(super::quick_check(&record).is_err());

    // Missing.
    std::fs::remove_file(&path).expect("remove");
    assert!(super::quick_check(&record).expect_err("missing").contains("missing"));
    assert!(disk::check_file(&path, record.size, &record.sha256)
        .err()
        .expect("missing")
        .contains("missing"));
    clean(&base, &[moved]);
}

#[test]
fn a_file_that_others_may_change_fails_its_check() {
    if !administrator_member() {
        return;
    }
    let base = scratch("open");
    let dir = base.join("files");
    // Users may change everything created here.
    std::fs::create_dir(&dir).expect("dir");
    let rules = std::process::Command::new("icacls")
        .arg(&dir)
        .args(["/grant", "*S-1-5-32-545:(OI)(CI)M"])
        .output()
        .expect("icacls");
    assert!(rules.status.success());
    let path = dir.join("tool.exe");
    write(&path, b"tool");
    let err = disk::check_file(&path, 4, &sha(b"tool")).err().expect("refused");
    assert!(err.contains("can be changed by"), "{err}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn library_file_rules_are_inherited_or_closed() {
    if !administrator_member() {
        return;
    }
    use std::os::windows::fs::OpenOptionsExt;
    let (base, dir) = owner_only_folder("filerules");
    let path = dir.join("tool.exe");
    write(&path, b"tool");
    // One handle for the whole test: once the file is closed to users, a test that does not run elevated could not
    // open it again (the service, as SYSTEM, can).
    let h = std::fs::OpenOptions::new()
        .access_mode(0x0002_0000 | 0x0004_0000 | 0x80) // READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES
        .share_mode(0x7)
        .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
        .open(&path)
        .expect("open");
    win::set_library_file_rules(&h, true).expect("hidden");
    let (_, dacl) = win::owner_and_dacl(&h).expect("read");
    assert!(disk::same_rules(&dacl, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"), "{dacl}");
    win::set_library_file_rules(&h, false).expect("inherited");
    let (_, dacl) = win::owner_and_dacl(&h).expect("read");
    drop(h);
    assert!(
        dacl.starts_with("D:AI") || dacl.starts_with("D:(") || !dacl.contains('P'),
        "{dacl}"
    );
    assert!(dacl.contains(";ID;"), "only inherited entries: {dacl}");
    assert!(!dacl.contains("BU"), "no Users entry from this folder: {dacl}");
    clean(&base, &[path]);
}

#[test]
fn placing_a_file_takes_the_library_rules() {
    if !elevated() {
        return;
    }
    let base = scratch("place");
    let library = base.join("Library");
    win::create_dir_with_rules(&library, DirAcl::PublicRead).expect("library");
    let staging = library.join(".staging");
    win::create_dir_with_rules(&staging, DirAcl::Private).expect("staging");
    for (name, hidden) in [("tool.exe", false), ("secret.cfg", true)] {
        let part = staging.join(format!("{name}.part"));
        write(&part, b"content");
        let dest = library.join(name);
        let placed = disk::place_file(&part, &dest, hidden, false).expect("placed");
        assert!(placed.stamp.is_some() && placed.leftover.is_none());
        let (_, dacl) = win::owner_and_dacl(&win::open_as_itself(&dest).expect("open")).expect("read");
        if hidden {
            assert!(disk::same_rules(&dacl, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"), "{dacl}");
        } else {
            assert!(dacl.contains("0x1200a9;;;BU") && dacl.contains(";ID;"), "{dacl}");
        }
        // Something not made by the library is never replaced.
        let part = staging.join("again.part");
        write(&part, b"other");
        let err = disk::place_file(&part, &dest, hidden, false).expect_err("not ours");
        assert!(err.contains("was not made by the file library"), "{err}");
        // A new version replaces the library's own.
        let placed = disk::place_file(&part, &dest, hidden, true).expect("replaced");
        assert!(placed.leftover.is_none());
        assert_eq!(std::fs::read(&dest).expect("read"), b"other");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_archive_unpacks_into_a_temporary_destination() {
    let base = scratch("unpack");
    let bytes = super::archive::tests::zip_of(
        &[("bin/", b""), ("bin/tool.exe", b"MZ tool"), ("readme.txt", b"read me")],
        zip::CompressionMethod::Deflated,
    );
    let zip_path = base.join("v7.part");
    std::fs::write(&zip_path, &bytes).expect("zip");
    let dest = base.join("Tool");
    std::fs::create_dir(&dest).expect("dest");
    let (mut archive, contents) = super::archive::scan(std::fs::File::open(&zip_path).expect("open")).expect("scan");
    let unpacked = super::archive::unpack(&mut archive, &contents, &dest, &|| false).expect("unpack");
    assert_eq!(unpacked.len(), 2);
    for u in &unpacked {
        let data = std::fs::read(dest.join(&u.rel)).expect("unpacked file");
        assert_eq!(u.sha256, sha(&data));
        assert_eq!(u.size, data.len() as u64);
    }
    assert!(dest.join("bin").join("tool.exe").is_file());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_archive_is_swapped_in_with_the_folder_rules() {
    if !elevated() {
        return;
    }
    let base = scratch("archive");
    if crate::platform::check_trusted_folder(&base).is_err() {
        eprintln!("skipped: the temporary folder does not pass the trust check");
        let _ = std::fs::remove_dir_all(&base);
        return;
    }
    let zip_path = base.join("v8.part");
    let bytes = super::archive::tests::zip_of(&[("a.txt", b"one")], zip::CompressionMethod::Stored);
    std::fs::write(&zip_path, &bytes).expect("zip");
    let dest = base.join("Tool");
    let placed = disk::place_archive(&zip_path, &dest, false, false, 0, &|| false).expect("placed");
    assert_eq!(placed.unpacked.len(), 1);
    assert_eq!(std::fs::read(dest.join("a.txt")).expect("read"), b"one");
    assert!(!zip_path.exists(), "the zip is deleted");
    let (_, dacl) = win::owner_and_dacl(&win::open_as_itself(&dest).expect("open")).expect("read");
    assert!(disk::same_rules(&dacl, win::dir_sddl(DirAcl::PublicRead)), "{dacl}");
    // A folder the library did not make is never touched.
    std::fs::write(&zip_path, &bytes).expect("zip");
    let err = disk::place_archive(&zip_path, &dest, false, false, 0, &|| false).expect_err("not ours");
    assert!(err.contains("was not made by the file library"), "{err}");
    // A new version replaces the whole folder; what was added to it is gone.
    std::fs::write(dest.join("added.txt"), b"x").expect("added");
    let placed = disk::place_archive(&zip_path, &dest, false, true, 0, &|| false).expect("replaced");
    assert!(placed.leftover.is_none());
    assert!(!dest.join("added.txt").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn foreign_items_are_listed_relative_to_the_it_folder() {
    let base = scratch("foreign");
    let library = base.join("Library");
    std::fs::create_dir_all(library.join(".staging")).expect("staging");
    write(&library.join("tool.exe"), b"x");
    write(&library.join("notes.txt"), b"x");
    write(&library.join("~itkj-0011.old"), b"x");
    let unpacked = base.join("Tools").join("Kit");
    std::fs::create_dir_all(unpacked.join("bin")).expect("kit");
    write(&unpacked.join("bin").join("kit.exe"), b"x");
    write(&unpacked.join("bin").join("extra.dll"), b"x");
    std::fs::create_dir_all(unpacked.join("logs")).expect("logs");
    let found = disk::foreign(
        &base,
        &["tool.exe".to_string()],
        &[(unpacked.clone(), vec![r"bin\kit.exe".to_string()])],
        50,
    );
    let mut found = found;
    found.sort();
    assert_eq!(
        found,
        vec![
            r"Library\notes.txt".to_string(),
            r"Tools\Kit\bin\extra.dll".to_string(),
            r"Tools\Kit\logs".to_string(),
        ]
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// A policy with a wallpaper configuration, with the file library or without it.
fn wallpaper_policy(library: bool) -> kajigger_common::policy::PolicyConfig {
    let file =
        serde_json::json!({ "file_id": 7, "version_id": 21, "name": "a.jpg", "sha256": "ab".repeat(32), "size": 5 });
    let mut policy = serde_json::json!({ "configurations": { "items": [{
        "id": 1, "configuration_id": 1, "revision": 1, "type": "wallpaper", "name": "Wallpaper", "scope": "machine",
        "settings": { "lock_screen": { "file": file } } }] } });
    if library {
        policy["library"] = serde_json::json!({ "folder": "C:\\IT", "files": [] });
    }
    serde_json::from_value(policy).expect("policy")
}

#[tokio::test(start_paused = true)]
async fn images_wait_until_the_it_folder_was_looked_at_after_a_start() {
    use crate::configs::desires::FileState as S;
    use std::time::Duration;
    let base = scratch("images");
    let library = super::Library::new(&kajigger_common::paths::Paths::new(&base));
    let state = |policy| library.image_states(policy).remove(&21).expect("the image");
    let (policy, without) = (wallpaper_policy(true), wallpaper_policy(false));
    assert!(
        matches!(state(&without), S::Failed(_)),
        "no library: nothing to wait for"
    );
    assert!(!library.lock_status().asked_too_early);

    // Nobody looked at the folder yet: that is no failure, and the pass is asked to come again.
    assert_eq!(state(&policy), S::Waiting);
    assert!(library.lock_status().asked_too_early);
    let t0 = tokio::time::Instant::now();
    library.folder_known(Duration::from_secs(30)).await;
    assert_eq!(t0.elapsed(), Duration::from_secs(30), "waits no longer than that");

    // A pass that waits goes on as soon as the folder was looked at.
    let t0 = tokio::time::Instant::now();
    let look = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        library.lock_status().usable = Some(base.clone());
        library.folder_looked_at.notify_waiters();
    };
    tokio::join!(library.folder_known(Duration::from_secs(30)), look);
    assert_eq!(t0.elapsed(), Duration::from_secs(3));
    assert_eq!(state(&policy), S::Waiting, "not placed yet");

    // A folder that cannot be used says why.
    {
        let mut status = library.lock_status();
        (status.usable, status.problem) = (None, Some("the drive is missing".into()));
    }
    library.folder_known(Duration::from_secs(30)).await;
    assert_eq!(t0.elapsed(), Duration::from_secs(3), "known already");
    let S::Failed(why) = state(&policy) else {
        panic!("a problem is a failure")
    };
    assert!(why.ends_with("the drive is missing"), "{why}");
    let _ = std::fs::remove_dir_all(base);
}
