//! The Files panel against this computer's file system: network refusal, credential stores, links, the state a change
//! expects, and size limits. Each test works in its own folder under the temporary folder.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::win::{self, classify_device, link_json, parse_reparse, Reparse, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK};
use super::{transfer, Expect, ListParams, LocalPath, Problem, MAX_TRANSFER_BYTES};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("itkj-files-{name}-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, rest: &str) -> PathBuf {
        if rest.is_empty() {
            self.0.clone()
        } else {
            self.0.join(rest)
        }
    }

    fn local(&self, rest: &str) -> LocalPath {
        LocalPath::parse(self.path(rest).to_str().unwrap()).unwrap()
    }

    fn text(&self, rest: &str) -> String {
        self.path(rest).to_str().unwrap().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::process::Command::new("cmd").args(["/c", "rmdir", "/s", "/q"]).arg(&self.0).output();
    }
}

fn list(path: &str) -> Result<Value, Problem> {
    win::list(&ListParams {
        path: path.into(),
        offset: 0,
        limit: Some(1000),
        sort: None,
        desc: false,
        q: None,
    })
}

fn item<'a>(listing: &'a Value, name: &str) -> &'a Value {
    listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == name)
        .unwrap_or_else(|| panic!("{name} not in {listing}"))
}

fn junction(link: &PathBuf, target: &PathBuf) {
    let out = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(out.status.success(), "mklink: {}", String::from_utf8_lossy(&out.stderr));
}

fn expect_of(facts: &super::Facts) -> Expect {
    Expect {
        kind: Some(facts.kind.to_string()),
        size: Some(facts.size),
        modified: facts.modified.clone(),
        ..Expect::default()
    }
}

#[test]
fn network_paths_and_drives_are_refused() {
    for p in [r"\\server\share", r"\\server\share\file.txt", r"\\?\UNC\server\share\x", r"//server/share"] {
        assert!(matches!(list(p), Err(Problem::Refused(_))), "{p}");
    }
    assert!(matches!(super::local_path(r"\\server\share"), Err(Problem::Refused(_))));
    assert_eq!(classify_device(r"\Device\HarddiskVolume3"), Ok(()));
    assert_eq!(classify_device(r"\Device\CdRom0"), Ok(()));
    assert!(classify_device(r"\Device\LanmanRedirector\;Z:000000000001a2b3\server\share")
        .unwrap_err()
        .contains("network"));
    assert!(classify_device(r"\Device\Mup\;Z:000000000001a2b3\server\share").unwrap_err().contains("network"));
    assert!(classify_device(r"\Device\WebDavRedirector\;W:0\host\dav").unwrap_err().contains("network"));
    assert!(classify_device(r"\??\C:\Projects").unwrap_err().contains("subst"));
    assert!(classify_device(r"\??\UNC\server\share").unwrap_err().contains("subst"));
    assert_eq!(classify_device(r"\Device\SomethingElse0"), Err("not a local disk"));
}

#[test]
fn drives_list_the_system_drive() {
    let drives = win::drives().unwrap();
    let c = drives["drives"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "C:\\")
        .unwrap_or_else(|| panic!("{drives}"));
    assert_eq!(c["ready"], true, "{c}");
    assert_eq!(c["kind"], "fixed");
    assert!(c["size"].as_u64().unwrap() > 0);
}

#[test]
fn credential_stores_are_listed_never_read() {
    // Listing the folder takes an administrator (the agent is SYSTEM); the refusals below never open anything.
    match list(r"C:\Windows\System32\config") {
        Ok(config) => {
            let sam = item(&config, "SAM");
            assert!(sam["protected"].as_str().is_some(), "{sam}");
            // The properties of a credential store say why its content is not read.
            let props = win::properties(&LocalPath::parse(r"C:\Windows\System32\config\SAM").unwrap()).unwrap();
            assert!(props["protected"].as_str().is_some(), "{props}");
            assert!(props["signature"].is_null() && props["version"].is_null());
        }
        Err(Problem::Failed(e)) if e.contains("access is denied") => {
            eprintln!("not elevated: listing System32\\config skipped");
        }
        Err(e) => panic!("{e:?}"),
    }
    for p in [r"C:\Windows\System32\config\SAM", r"c:/windows/system32/CONFIG/sam"] {
        let p = LocalPath::parse(p).unwrap();
        assert!(matches!(win::hash(&p), Err(Problem::Refused(_))), "{p:?}");
        assert!(matches!(win::open_for_download(&p), Err(Problem::Refused(_))), "{p:?}");
    }
    // A file whose other name is a credential store is not read through its harmless name either.
    let s = Scratch::new("links");
    std::fs::write(s.path("plain.bin"), b"secret").unwrap();
    std::fs::hard_link(s.path("plain.bin"), s.path("ntuser.dat")).unwrap();
    match win::hash(&s.local("plain.bin")) {
        Err(Problem::Refused(e)) => assert!(e.contains("ntuser.dat"), "{e}"),
        other => panic!("{other:?}"),
    }
    std::fs::write(s.path("other.bin"), b"fine").unwrap();
    assert!(win::hash(&s.local("other.bin")).is_ok());
}

#[test]
fn junctions_are_shown_with_their_target_and_never_followed() {
    let s = Scratch::new("junction");
    std::fs::create_dir(s.path("target")).unwrap();
    std::fs::write(s.path(r"target\inside.txt"), b"inside").unwrap();
    junction(&s.path("j"), &s.path("target"));

    let listing = list(&s.text("")).unwrap();
    let j = item(&listing, "j");
    assert_eq!(j["kind"], "link", "{j}");
    assert_eq!(j["link"]["type"], "junction", "{j}");
    assert_eq!(j["link"]["follow"], json!(s.text("target")), "{j}");

    // Nothing goes through it: not a listing, not a read, not a hash.
    match list(&s.text("j")) {
        Err(Problem::Refused(e)) => assert!(e.contains("is a link") && e.contains(&s.text("target")), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(win::hash(&s.local(r"j\inside.txt")), Err(Problem::Refused(_))));
    assert!(matches!(win::open_for_download(&s.local(r"j\inside.txt")), Err(Problem::Refused(_))));
    let props = win::properties(&s.local("j")).unwrap();
    assert_eq!(props["kind"], "link");
    assert_eq!(props["link"]["type"], "junction");

    // Deleting the link removes the link, not what it points to.
    let facts = win::facts_of(&s.local("j")).unwrap();
    assert_eq!(facts.kind, "link");
    win::delete(&s.local("j"), &expect_of(&facts)).unwrap();
    assert!(!s.path("j").exists());
    assert!(s.path(r"target\inside.txt").exists());
}

#[test]
fn symbolic_links_are_not_followed_either() {
    let s = Scratch::new("symlink");
    std::fs::write(s.path("real.txt"), b"real").unwrap();
    // Creating one needs a privilege (or Developer Mode); without it there is nothing to check here.
    if std::os::windows::fs::symlink_file(s.path("real.txt"), s.path("link.txt")).is_err() {
        eprintln!("skipped: this account cannot create symbolic links");
        return;
    }
    let listing = list(&s.text("")).unwrap();
    let l = item(&listing, "link.txt");
    assert_eq!(l["kind"], "link");
    assert_eq!(l["link"]["type"], "symlink");
    assert!(matches!(win::hash(&s.local("link.txt")), Err(Problem::Refused(_))));
}

#[test]
fn link_data_reads_and_resolves() {
    // A junction's REPARSE_DATA_BUFFER, built the way NTFS returns it.
    let sub: Vec<u8> = r"\??\C:\Data".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let print: Vec<u8> = r"C:\Data".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut data = Vec::new();
    data.extend((0u16).to_le_bytes());
    data.extend((sub.len() as u16).to_le_bytes());
    data.extend((sub.len() as u16 + 2).to_le_bytes());
    data.extend((print.len() as u16).to_le_bytes());
    data.extend(&sub);
    data.extend([0, 0]);
    data.extend(&print);
    data.extend([0, 0]);
    let mut buf = Vec::new();
    buf.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend((data.len() as u16).to_le_bytes());
    buf.extend([0, 0]);
    buf.extend(&data);
    let r = parse_reparse(&buf).unwrap();
    assert_eq!(r.substitute, r"\??\C:\Data");
    assert_eq!(r.print, r"C:\Data");

    let folder = LocalPath::parse(r"C:\Users\Public").unwrap();
    let none = |_: &str| None;
    let v = link_json(&folder, &r, none);
    assert_eq!((v["type"].as_str(), v["follow"].as_str()), (Some("junction"), Some(r"C:\Data")));

    let link = |tag, substitute: &str, relative| Reparse {
        tag,
        substitute: substitute.into(),
        print: String::new(),
        relative,
    };
    let v = link_json(&folder, &link(IO_REPARSE_TAG_SYMLINK, r"..\Shared\x.txt", true), none);
    assert_eq!(v["follow"], r"C:\Users\Shared\x.txt");
    let v = link_json(&folder, &link(IO_REPARSE_TAG_SYMLINK, r"\Tools", true), none);
    assert_eq!(v["follow"], r"C:\Tools");
    let v = link_json(&folder, &link(IO_REPARSE_TAG_SYMLINK, r"\??\UNC\server\share\x", false), none);
    assert!(v["follow"].is_null() && v["why_not"].as_str().unwrap().contains("network"), "{v}");
    let v = link_json(&folder, &link(IO_REPARSE_TAG_MOUNT_POINT, r"\??\Volume{1234}\", false), |_| Some('E'));
    assert_eq!((v["type"].as_str(), v["follow"].as_str()), (Some("mount"), Some(r"E:\")));
    let v = link_json(&folder, &link(IO_REPARSE_TAG_MOUNT_POINT, r"\??\Volume{1234}\", false), none);
    assert!(v["why_not"].as_str().unwrap().contains("without a drive letter"));
    let v = link_json(&folder, &link(0x9000_1018, "", false), none);
    assert_eq!(v["type"], "other");
}

#[test]
fn listing_pages_and_marks_what_it_shows() {
    let s = Scratch::new("list");
    std::fs::create_dir(s.path("folder")).unwrap();
    for i in 0..5 {
        std::fs::write(s.path(&format!("f{i}.txt")), vec![b'x'; i * 10]).unwrap();
    }
    let page = win::list(&ListParams {
        path: s.text(""),
        offset: 1,
        limit: Some(2),
        sort: Some("size".into()),
        desc: true,
        q: None,
    })
    .unwrap();
    assert_eq!(page["total"], 6);
    let names: Vec<&str> = page["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["f4.txt", "f3.txt"]);
    let f4 = &page["items"][0];
    assert_eq!(f4["size"], 40);
    assert!(f4["modified"].as_str().unwrap().ends_with('Z'));
    assert_eq!(f4["modified"].as_str().unwrap().len(), "2026-12-12T08:30:15.1234567Z".len());
    let props = win::properties(&s.local("f4.txt")).unwrap();
    assert_eq!(props["modified"], f4["modified"], "the listing and the properties show the same exact time");
    let hashed = win::hash(&s.local("f2.txt")).unwrap();
    let want = win::hex(&<sha2::Sha256 as sha2::Digest>::digest(vec![b'x'; 20]));
    assert_eq!(hashed["sha256"], json!(want));
    assert_eq!(hashed["size"], 20);
}

#[test]
fn a_windows_library_shows_its_version_and_signature() {
    let props = win::properties(&LocalPath::parse(r"C:\Windows\System32\kernel32.dll").unwrap()).unwrap();
    assert_eq!(props["kind"], "file");
    assert!(props["version"]["file_version"].as_str().unwrap().starts_with("10.0."), "{props}");
    assert_eq!(props["signature"]["state"], "valid", "{props}");
    assert!(props["owner"].as_str().is_some(), "{props}");
}

#[test]
fn changes_check_the_state_they_expect() {
    let s = Scratch::new("changes");
    std::fs::write(s.path("a.txt"), b"first").unwrap();
    let seen = win::facts_of(&s.local("a.txt")).unwrap();
    // The file is written again after the technician saw it: rename and delete leave it alone.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(s.path("a.txt"), b"second").unwrap();
    match win::rename(&s.local("a.txt"), "b.txt", &expect_of(&seen)) {
        Err(Problem::Stale(actual)) => assert_eq!(actual["size"], 6, "{actual}"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(win::delete(&s.local("a.txt"), &expect_of(&seen)), Err(Problem::Stale(_))));
    assert!(s.path("a.txt").exists());
    // Without any expectation nothing is changed either.
    assert!(matches!(win::delete(&s.local("a.txt"), &Expect::default()), Err(Problem::Failed(_))));

    // With what is there now, both work.
    let now = win::facts_of(&s.local("a.txt")).unwrap();
    win::rename(&s.local("a.txt"), "b.txt", &expect_of(&now)).unwrap();
    assert!(s.path("b.txt").exists() && !s.path("a.txt").exists());
    // A name that is taken is not overwritten.
    std::fs::write(s.path("c.txt"), b"c").unwrap();
    let b = win::facts_of(&s.local("b.txt")).unwrap();
    assert!(matches!(win::rename(&s.local("b.txt"), "c.txt", &expect_of(&b)), Err(Problem::Failed(_))));
    assert_eq!(std::fs::read(s.path("c.txt")).unwrap(), b"c");
    // Names Windows would trip over are refused.
    for bad in ["x\\y", "con", "LPT1.txt", "a.", "", ".."] {
        assert!(win::rename(&s.local("b.txt"), bad, &expect_of(&b)).is_err(), "{bad}");
    }
    // A hash expectation is checked too.
    let wrong = Expect {
        sha256: Some("00".repeat(32)),
        ..Expect::default()
    };
    assert!(matches!(win::delete(&s.local("b.txt"), &wrong), Err(Problem::Stale(_))));
    win::delete(&s.local("b.txt"), &expect_of(&b)).unwrap();
    assert!(!s.path("b.txt").exists());

    // Folders are deleted only when empty.
    std::fs::create_dir(s.path("full")).unwrap();
    std::fs::write(s.path(r"full\x"), b"x").unwrap();
    let full = win::facts_of(&s.local("full")).unwrap();
    match win::delete(&s.local("full"), &expect_of(&full)) {
        Err(Problem::Failed(e)) => assert!(e.contains("not empty"), "{e}"),
        other => panic!("{other:?}"),
    }
    std::fs::remove_file(s.path(r"full\x")).unwrap();
    let empty = win::facts_of(&s.local("full")).unwrap();
    win::delete(&s.local("full"), &expect_of(&empty)).unwrap();
    assert!(!s.path("full").exists());
}

#[test]
fn uploads_move_into_place_only_as_expected() {
    let s = Scratch::new("upload");
    let staging = s.path("staging");
    let absent = Expect {
        exists: Some(false),
        ..Expect::default()
    };

    // A new file.
    transfer::testing::stage(&staging, 7, "up-1", b"hello");
    let staged = transfer::take_staged(7, "up-1").unwrap();
    let v = win::place(&staged, &s.local("new.txt"), &absent, "up-1").unwrap();
    assert_eq!(v["replaced"], false);
    assert_eq!(std::fs::read(s.path("new.txt")).unwrap(), b"hello");
    drop(staged);
    assert!(std::fs::read_dir(&staging).unwrap().next().is_none(), "the staging file is gone");

    // Expected absent, but a file is there: stale, nothing changed.
    transfer::testing::stage(&staging, 7, "up-2", b"other");
    let staged = transfer::take_staged(7, "up-2").unwrap();
    assert!(matches!(win::place(&staged, &s.local("new.txt"), &absent, "up-2"), Err(Problem::Stale(_))));
    assert_eq!(std::fs::read(s.path("new.txt")).unwrap(), b"hello");

    // Replacing the file the technician saw.
    let seen = win::facts_of(&s.local("new.txt")).unwrap();
    transfer::testing::stage(&staging, 7, "up-3", b"replacement");
    let staged = transfer::take_staged(7, "up-3").unwrap();
    let v = win::place(&staged, &s.local("new.txt"), &expect_of(&seen), "up-3").unwrap();
    assert_eq!(v["replaced"], true);
    assert_eq!(std::fs::read(s.path("new.txt")).unwrap(), b"replacement");
    let leftovers: Vec<_> = std::fs::read_dir(s.path(""))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("~itkj-"))
        .collect();
    assert!(leftovers.is_empty(), "no temporary or old file is left");

    // Replacing a file that changed since: stale.
    transfer::testing::stage(&staging, 7, "up-4", b"late");
    let staged = transfer::take_staged(7, "up-4").unwrap();
    assert!(matches!(win::place(&staged, &s.local("new.txt"), &expect_of(&seen), "up-4"), Err(Problem::Stale(_))));
    assert_eq!(std::fs::read(s.path("new.txt")).unwrap(), b"replacement");

    // A staged upload belongs to its workspace and is used once.
    transfer::testing::stage(&staging, 7, "up-5", b"x");
    assert!(transfer::take_staged(8, "up-5").is_err());
    assert!(transfer::take_staged(7, "up-5").is_ok());
    assert!(transfer::take_staged(7, "up-5").is_err());
    transfer::end_workspace(7);
    assert!(!transfer::testing::exists("up-5"));

    // Credential stores are never written, and links are never replaced.
    transfer::testing::stage(&staging, 7, "up-6", b"x");
    let staged = transfer::take_staged(7, "up-6").unwrap();
    assert!(matches!(win::place(&staged, &s.local("NTUSER.DAT"), &absent, "up-6"), Err(Problem::Refused(_))));
    std::fs::create_dir(s.path("target")).unwrap();
    junction(&s.path("j"), &s.path("target"));
    assert!(matches!(win::place(&staged, &s.local(r"j\x.txt"), &absent, "up-6"), Err(Problem::Refused(_))));
    assert!(!s.path(r"target\x.txt").exists());
}

#[test]
fn a_new_folder_never_takes_the_place_of_an_item() {
    let s = Scratch::new("new-folder");
    let v = win::new_folder(&s.local("Reports 2027")).unwrap();
    assert_eq!((v["path"].as_str(), v["kind"].as_str()), (Some(s.text("Reports 2027").as_str()), Some("folder")));
    assert!(s.path("Reports 2027").is_dir());
    win::new_folder(&s.local(r"Reports 2027\Q1")).unwrap();
    assert!(s.path(r"Reports 2027\Q1").is_dir());

    // A name that is taken, by a folder or a file and in any case, is left as it is.
    std::fs::write(s.path("notes.txt"), b"keep").unwrap();
    for taken in ["Reports 2027", "REPORTS 2027", "notes.txt"] {
        match win::new_folder(&s.local(taken)) {
            Err(Problem::Failed(e)) => assert!(e.contains("already exists"), "{taken}: {e}"),
            other => panic!("{taken}: {other:?}"),
        }
    }
    assert!(s.path(r"Reports 2027\Q1").is_dir());
    assert_eq!(std::fs::read(s.path("notes.txt")).unwrap(), b"keep");

    // One folder at a time: the folder it goes into has to be there.
    assert!(matches!(win::new_folder(&s.local(r"missing\x")), Err(Problem::Failed(_))));
    assert!(!s.path("missing").exists());

    // Names Windows would trip over, a drive, credential stores, and the way through a link are refused.
    for bad in ["con", "LPT1.x", "a.", "a "] {
        assert!(win::new_folder(&s.local("").child(bad)).is_err(), "{bad}");
    }
    assert!(win::new_folder(&LocalPath::root('C')).is_err());
    assert!(matches!(win::new_folder(&s.local("NTDS")), Err(Problem::Refused(_))));
    std::fs::create_dir(s.path("target")).unwrap();
    junction(&s.path("j"), &s.path("target"));
    assert!(matches!(win::new_folder(&s.local(r"j\x")), Err(Problem::Refused(_))));
    assert!(!s.path(r"target\x").exists());
}

#[test]
fn an_empty_file_is_made_from_an_empty_upload() {
    let s = Scratch::new("new-file");
    let staging = s.path("staging");
    let absent = Expect {
        exists: Some(false),
        ..Expect::default()
    };
    // With an extension, another one, or none.
    for (i, name) in ["notes.txt", "settings.json", "hosts"].into_iter().enumerate() {
        let id = format!("new-{i}");
        transfer::testing::stage(&staging, 9, &id, b"");
        let staged = transfer::take_staged(9, &id).unwrap();
        let v = win::place(&staged, &s.local(name), &absent, &id).unwrap();
        assert_eq!((v["size"].as_u64(), v["replaced"].as_bool()), (Some(0), Some(false)));
        assert_eq!(std::fs::metadata(s.path(name)).unwrap().len(), 0, "{name}");
    }
}

#[test]
fn transfers_have_a_size_limit() {
    assert!(transfer::upload_limit(MAX_TRANSFER_BYTES).is_ok());
    assert!(transfer::upload_limit(MAX_TRANSFER_BYTES + 1).unwrap_err().contains("256 MiB"));
    let s = Scratch::new("big");
    let big = std::fs::File::create(s.path("big.bin")).unwrap();
    big.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
    drop(big);
    match win::open_for_download(&s.local("big.bin")) {
        Err(Problem::Refused(e)) => assert!(e.contains("256 MiB"), "{e}"),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a file over the limit was opened for download"),
    }
    std::fs::write(s.path("small.bin"), b"abc").unwrap();
    let (_, facts, name) = win::open_for_download(&s.local("small.bin")).unwrap();
    assert_eq!((facts.size, name.as_str()), (3, "small.bin"));
}

// ------------------------------------------------------------------ whole folders, copies, and moves

fn tree_expect(summary: &Value) -> Expect {
    Expect {
        kind: Some("folder".into()),
        files: summary["files"].as_u64(),
        folders: summary["folders"].as_u64(),
        links: summary["links"].as_u64(),
        bytes: summary["bytes"].as_u64(),
        ..Expect::default()
    }
}

/// `a` holds two files (3 and 5 bytes), the folders `b` and `empty`, and a junction `j` to a folder outside it.
fn sample_tree(s: &Scratch) {
    std::fs::create_dir_all(s.path(r"a\b")).unwrap();
    std::fs::create_dir_all(s.path(r"a\empty")).unwrap();
    std::fs::create_dir_all(s.path("outside")).unwrap();
    std::fs::write(s.path(r"a\f1.txt"), b"one").unwrap();
    std::fs::write(s.path(r"a\b\f2.txt"), b"two!!").unwrap();
    std::fs::write(s.path(r"outside\keep.txt"), b"must stay").unwrap();
    junction(&s.path(r"a\j"), &s.path("outside"));
}

#[test]
fn folders_are_counted_without_following_links() {
    let s = Scratch::new("summary");
    sample_tree(&s);
    let v = win::summary(&s.local("a")).unwrap();
    assert_eq!((v["files"].as_u64(), v["folders"].as_u64(), v["links"].as_u64(), v["bytes"].as_u64()), (Some(2), Some(2), Some(1), Some(8)), "{v}");
    assert_eq!(v["protected_count"], 0);
    assert!(v["kept"].is_null() && v["system"].is_null() && v["truncated"].is_null(), "{v}");
    // A credential store inside is named.
    std::fs::create_dir_all(s.path(r"a\Microsoft\Credentials")).unwrap();
    std::fs::write(s.path(r"a\Microsoft\Credentials\blob"), b"secret").unwrap();
    let v = win::summary(&s.local("a")).unwrap();
    assert_eq!(v["protected_count"], 2, "the folder and the file in it: {v}");
    assert!(v["protected"][0]["why"].as_str().unwrap().contains("credentials"), "{v}");
    // A file is not a folder.
    assert!(win::summary(&s.local(r"a\f1.txt")).is_err());
}

#[test]
fn a_folder_is_deleted_only_as_confirmed_and_links_only_as_links() {
    let s = Scratch::new("deltree");
    sample_tree(&s);
    let seen = win::summary(&s.local("a")).unwrap();
    let job = super::jobs::Job::detached("files.delete", "a");

    // Something was added after the technician looked: nothing is deleted, and the answer says what is there now.
    std::fs::write(s.path(r"a\b\late.txt"), b"late").unwrap();
    match win::delete_tree(&s.local("a"), &tree_expect(&seen), &job) {
        Err(Problem::Stale(now)) => assert_eq!((now["files"].as_u64(), now["bytes"].as_u64()), (Some(3), Some(12)), "{now}"),
        other => panic!("{other:?}"),
    }
    assert!(s.path(r"a\b\late.txt").exists());
    // Without the counts nothing is deleted either.
    let bare = Expect { kind: Some("folder".into()), ..Expect::default() };
    assert!(matches!(win::delete_tree(&s.local("a"), &bare, &job), Err(Problem::Failed(_))));

    let now = win::summary(&s.local("a")).unwrap();
    let v = win::delete_tree(&s.local("a"), &tree_expect(&now), &job).unwrap();
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["deleted"], json!({ "files": 3, "folders": 3, "links": 1, "bytes": 12 }), "{v}");
    assert!(!s.path("a").exists());
    // The junction went, what it pointed to stayed.
    assert_eq!(std::fs::read(s.path(r"outside\keep.txt")).unwrap(), b"must stay");
    assert_eq!(job.done_items.load(std::sync::atomic::Ordering::Relaxed), 7);
}

#[test]
fn a_folder_with_protected_or_busy_items_is_not_deleted_whole() {
    use std::os::windows::fs::OpenOptionsExt;
    let s = Scratch::new("delbusy");
    std::fs::create_dir_all(s.path(r"p\Microsoft\Protect")).unwrap();
    std::fs::write(s.path(r"p\Microsoft\Protect\key"), b"k").unwrap();
    let seen = win::summary(&s.local("p")).unwrap();
    let job = super::jobs::Job::detached("files.delete", "p");
    match win::delete_tree(&s.local("p"), &tree_expect(&seen), &job) {
        Err(Problem::Refused(e)) => assert!(e.contains("protected") && e.contains("nothing was deleted"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(s.path(r"p\Microsoft\Protect\key").exists());

    // A file another program holds without sharing delete stays; the rest goes, and the answer says what stayed.
    std::fs::create_dir_all(s.path(r"busy\sub")).unwrap();
    std::fs::write(s.path(r"busy\free.txt"), b"free").unwrap();
    std::fs::write(s.path(r"busy\sub\held.txt"), b"held").unwrap();
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(s.path(r"busy\sub\held.txt")).unwrap();
    let seen = win::summary(&s.local("busy")).unwrap();
    match win::delete_tree(&s.local("busy"), &tree_expect(&seen), &job) {
        Err(Problem::Partial(e, details)) => {
            assert!(e.contains("could not be"), "{e}");
            assert_eq!(details["failed_count"], 1, "{details}");
            assert_eq!(details["complete"], false);
        }
        other => panic!("{other:?}"),
    }
    assert!(!s.path(r"busy\free.txt").exists());
    assert!(s.path(r"busy\sub\held.txt").exists());
    drop(held);

    // Canceled before it starts: nothing is deleted.
    let seen = win::summary(&s.local("busy")).unwrap();
    let stopped = super::jobs::Job::detached("files.delete", "busy");
    stopped.cancel();
    assert!(matches!(win::delete_tree(&s.local("busy"), &tree_expect(&seen), &stopped), Err(Problem::Failed(e)) if e.contains("canceled")));
    assert!(s.path(r"busy\sub\held.txt").exists());
}

#[test]
fn kept_and_system_folders_are_refused_before_anything_is_opened() {
    let none = Expect::default();
    let job = super::jobs::Job::detached("files.delete", "x");
    for (path, word) in [(r"C:\Program Files", "never deleted"), (r"C:\Users", "never deleted"), (r"C:\Windows", "never deleted")] {
        match win::rename(&LocalPath::parse(path).unwrap(), "x", &none) {
            Err(Problem::Refused(e)) => assert!(e.contains(word), "{path}: {e}"),
            other => panic!("{path}: {other:?}"),
        }
    }
    match win::delete_tree(&LocalPath::parse(r"C:\Windows\System32\drivers").unwrap(), &none, &job) {
        Err(Problem::Refused(e)) => assert!(e.contains("Windows folder"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(win::delete(&LocalPath::parse(r"C:\ProgramData").unwrap(), &none), Err(Problem::Refused(_))));
}

#[test]
fn copies_take_their_name_only_when_complete() {
    let s = Scratch::new("copy");
    sample_tree(&s);
    std::fs::create_dir_all(s.path("dest")).unwrap();
    let job = super::jobs::Job::detached("files.copy", "a");
    let f1 = win::facts_of(&s.local(r"a\f1.txt")).unwrap();

    // A file, under another name.
    let v = win::copy(&s.local(r"a\f1.txt"), &s.local("dest"), "copy.txt", &expect_of(&f1), "t1", &job).unwrap();
    assert_eq!(v["path"], s.text(r"dest\copy.txt"));
    assert_eq!(std::fs::read(s.path(r"dest\copy.txt")).unwrap(), b"one");
    assert_eq!(win::facts_of(&s.local(r"dest\copy.txt")).unwrap().modified, f1.modified, "the time is kept");
    // Never over an existing item, and nothing temporary is left.
    match win::copy(&s.local(r"a\f1.txt"), &s.local("dest"), "copy.txt", &expect_of(&f1), "t2", &job) {
        Err(Problem::Failed(e)) => assert!(e.contains("already exists"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(!s.path(r"dest\~itkj-t2.tmp").exists());
    // A source that changed is not copied.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(s.path(r"a\f1.txt"), b"one, changed").unwrap();
    assert!(matches!(
        win::copy(&s.local(r"a\f1.txt"), &s.local("dest"), "c2.txt", &expect_of(&f1), "t3", &job),
        Err(Problem::Stale(_))
    ));
    std::fs::write(s.path(r"a\f1.txt"), b"one").unwrap();

    // A folder: its files and folders, not its link.
    let folder = Expect { kind: Some("folder".into()), ..Expect::default() };
    let v = win::copy(&s.local("a"), &s.local("dest"), "a", &folder, "t4", &job).unwrap();
    assert_eq!(v["copied"], json!({ "files": 2, "folders": 3, "links": 0, "bytes": 8 }), "{v}");
    assert_eq!(v["skipped_count"], 1, "{v}");
    assert_eq!(std::fs::read(s.path(r"dest\a\b\f2.txt")).unwrap(), b"two!!");
    assert!(s.path(r"dest\a\empty").is_dir());
    assert!(!s.path(r"dest\a\j").exists(), "links are not copied");
    assert!(!s.path(r"dest\~itkj-t4.partial").exists());
    // Not into itself.
    match win::copy(&s.local("a"), &s.local(r"a\b"), "a", &folder, "t5", &job) {
        Err(Problem::Refused(e)) => assert!(e.contains("into itself"), "{e}"),
        other => panic!("{other:?}"),
    }
    // A link itself is not copied.
    let j = win::facts_of(&s.local(r"a\j")).unwrap();
    assert!(matches!(win::copy(&s.local(r"a\j"), &s.local("dest"), "j", &expect_of(&j), "t6", &job), Err(Problem::Refused(_))));
    // A folder with a credential store in it is not copied at all.
    std::fs::create_dir_all(s.path(r"a\Microsoft\Vault")).unwrap();
    match win::copy(&s.local("a"), &s.local("dest"), "a2", &folder, "t7", &job) {
        Err(Problem::Refused(e)) => assert!(e.contains("protected"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(!s.path(r"dest\a2").exists() && !s.path(r"dest\~itkj-t7.partial").exists());
}

#[test]
fn a_canceled_folder_copy_leaves_nothing_behind() {
    let s = Scratch::new("copycancel");
    sample_tree(&s);
    std::fs::create_dir_all(s.path("dest")).unwrap();
    let job = super::jobs::Job::detached("files.copy", "a");
    job.cancel();
    let folder = Expect { kind: Some("folder".into()), ..Expect::default() };
    assert!(matches!(win::copy(&s.local("a"), &s.local("dest"), "a", &folder, "c1", &job), Err(Problem::Failed(e)) if e.contains("canceled")));
    assert_eq!(std::fs::read_dir(s.path("dest")).unwrap().count(), 0);
}

#[test]
fn moves_within_a_drive_are_renames_into_the_other_folder() {
    let s = Scratch::new("move");
    sample_tree(&s);
    std::fs::create_dir_all(s.path("dest")).unwrap();
    let job = super::jobs::Job::detached("files.move", "a");
    let f1 = win::facts_of(&s.local(r"a\f1.txt")).unwrap();
    let v = win::move_item(&s.local(r"a\f1.txt"), &s.local("dest"), "moved.txt", &expect_of(&f1), "m1", &job).unwrap();
    assert_eq!((v["across_drives"].as_bool(), v["complete"].as_bool()), (Some(false), Some(true)), "{v}");
    assert!(!s.path(r"a\f1.txt").exists());
    assert_eq!(std::fs::read(s.path(r"dest\moved.txt")).unwrap(), b"one");
    // A folder with what it holds, link included (it stays a link).
    let folder = win::facts_of(&s.local("a")).unwrap();
    win::move_item(&s.local("a"), &s.local("dest"), "a", &expect_of(&folder), "m2", &job).unwrap();
    assert!(!s.path("a").exists());
    assert_eq!(std::fs::read(s.path(r"dest\a\b\f2.txt")).unwrap(), b"two!!");
    assert_eq!(win::facts_of(&s.local(r"dest\a\j")).unwrap().kind, "link");
    // Never over an existing item, and never into itself.
    std::fs::write(s.path("x.txt"), b"x").unwrap();
    let x = win::facts_of(&s.local("x.txt")).unwrap();
    assert!(matches!(win::move_item(&s.local("x.txt"), &s.local("dest"), "moved.txt", &expect_of(&x), "m3", &job), Err(Problem::Failed(e)) if e.contains("already exists")));
    assert!(s.path("x.txt").exists());
    let dest = win::facts_of(&s.local("dest")).unwrap();
    assert!(matches!(win::move_item(&s.local("dest"), &s.local(r"dest\a"), "dest", &expect_of(&dest), "m4", &job), Err(Problem::Refused(_))));
}

// ------------------------------------------------------------------ what uses the space

/// The device holds only a few scans, so these tests take turns.
static SCANNING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Workspaces of these tests; their scans go when a test ends, also when it fails, and so do the threads that still
/// work on them.
struct Scans(&'static [i64], #[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

impl Scans {
    fn of(workspaces: &'static [i64]) -> Scans {
        Scans(workspaces, SCANNING.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// With a folder for saved scans; the other tests save none.
    fn saved_in(workspaces: &'static [i64], dir: &Scratch) -> Scans {
        let scans = Scans::of(workspaces);
        win::scan::saved::init(dir.path("saved"));
        scans
    }
}

impl Drop for Scans {
    fn drop(&mut self) {
        self.0.iter().for_each(|w| win::scan::end_workspace(*w));
        // A scan that changed is saved again a moment later, whether it was ended or not. That has to be over before
        // the next test names its folder for the saved scans, or the scan is saved there.
        let ended = win::scan::wait_for_threads(std::time::Duration::from_secs(60));
        win::scan::saved::forget();
        if !ended && !std::thread::panicking() {
            panic!("threads of this test's scans are still at work");
        }
    }
}

/// Waits until the workspace's scan is through and returns it.
fn scanned(workspace: i64) -> Value {
    for _ in 0..3000 {
        let scan = win::scan::status(workspace)["scan"].clone();
        if scan["state"] != "running" {
            return scan;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the scan did not finish");
}

fn scan(workspace: i64, path: &LocalPath) -> Value {
    win::scan::start(workspace, 1, path).unwrap();
    scanned(workspace)
}

fn ask(scan: &Value, path: Option<&str>) -> super::ScanListParams {
    super::ScanListParams {
        scan_id: scan["scan_id"].as_str().unwrap().into(),
        path: path.map(str::to_string),
        offset: 0,
        limit: None,
        sort: None,
        desc: None,
    }
}

fn names(v: &Value) -> Vec<&str> {
    v["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect()
}

const MIB: usize = 1024 * 1024;

#[test]
fn a_scan_sums_folders_and_follows_the_changes() {
    let _scans = Scans::of(&[7101]);
    let s = Scratch::new("scan");
    sample_tree(&s);
    std::fs::write(s.path(r"a\b\big.bin"), vec![1u8; 3 * MIB]).unwrap();
    std::fs::create_dir_all(s.path("z")).unwrap();
    std::fs::write(s.path(r"z\mid.bin"), vec![2u8; 2 * MIB]).unwrap();
    std::fs::hard_link(s.path(r"a\b\big.bin"), s.path(r"a\b\again.bin")).unwrap();

    let v = scan(7101, &s.local(""));
    assert_eq!((v["state"].as_str(), v["unreadable_count"].as_u64()), (Some("done"), Some(0)), "{v}");
    assert!(v["finished_at"].is_string() && v["current"].is_null() && v["truncated"].is_null(), "{v}");
    assert!(v["drive"]["size"].as_u64() > v["drive"]["free"].as_u64(), "{v}");
    let u = &v["usage"];
    // f1, f2, big (once, although it has two names), mid, and keep outside the junction, which is not followed.
    assert_eq!((u["files"].as_u64(), u["folders"].as_u64(), u["links"].as_u64()), (Some(5), Some(5), Some(1)), "{v}");
    assert_eq!(u["size"].as_u64(), Some((5 * MIB + 3 + 5 + 9) as u64), "{v}");
    assert!(u["allocated"].as_u64().unwrap() >= (5 * MIB) as u64, "{v}");
    assert_eq!(v["hard_links"]["files"], 1, "{v}");

    // Largest first, folders and files alike; a folder has the sum of everything below it.
    let root = win::scan::list(7101, &ask(&v, None)).unwrap();
    assert_eq!(names(&root)[..2], ["a", "z"], "{root}");
    assert!(root["parent"].is_null() && root["usage"] == *u, "{root}");
    assert_eq!(item(&root, "a")["usage"]["files"], 3, "{root}");
    assert_eq!(item(&root, "a")["kind"], "folder");
    let a = win::scan::list(7101, &ask(&v, Some(&s.text("a")))).unwrap();
    assert_eq!(a["parent"], s.text(""));
    assert_eq!(item(&a, "j")["kind"], "link");
    assert_eq!(item(&a, "j")["usage"]["allocated"], 0, "{a}");
    assert_eq!(item(&a, "f1.txt")["usage"]["size"], 3, "{a}");
    // In the same shape a change expects.
    assert_eq!(item(&a, "f1.txt")["modified"], json!(win::facts_of(&s.local(r"a\f1.txt")).unwrap().modified));
    let by_name = win::scan::list(7101, &super::ScanListParams { sort: Some("name".into()), limit: Some(2), offset: 1, ..ask(&v, None) }).unwrap();
    assert_eq!((names(&by_name), by_name["total"].as_u64()), (vec!["outside", "z"], Some(3)), "{by_name}");

    let l = win::scan::largest(7101, &ask(&v, None)).unwrap();
    assert_eq!(l["items"].as_array().unwrap().len(), 5, "{l}");
    assert_eq!(l["items"][1]["path"], s.text(r"z\mid.bin"), "{l}");
    let l = win::scan::largest(7101, &ask(&v, Some(&s.text("z")))).unwrap();
    assert_eq!(names(&l), ["mid.bin"], "{l}");

    // A folder made since has no numbers until a change of ours, or a new scan, takes it in.
    std::fs::create_dir_all(s.path("later")).unwrap();
    std::fs::write(s.path(r"later\x.bin"), vec![3u8; MIB]).unwrap();
    let root = win::scan::list(7101, &ask(&v, None)).unwrap();
    assert!(item(&root, "later")["usage"].is_null(), "{root}");
    assert_eq!(names(&root).last(), Some(&"later"), "{root}");

    let mid = win::facts_of(&s.local(r"z\mid.bin")).unwrap();
    win::delete(&s.local(r"z\mid.bin"), &expect_of(&mid)).unwrap();
    win::scan::changed(&[], &s.local(r"z\mid.bin"));
    let now = win::scan::status(7101)["scan"]["usage"].clone();
    assert_eq!(now["size"].as_u64(), Some((3 * MIB + 17) as u64), "{now}");
    let l = win::scan::largest(7101, &ask(&v, None)).unwrap();
    assert!(!names(&l).contains(&"mid.bin"), "{l}");

    // A whole folder: gone from the sums, and the folder made since is in them now.
    let seen = win::summary(&s.local("a")).unwrap();
    win::delete_tree(&s.local("a"), &tree_expect(&seen), &super::jobs::Job::detached("files.delete", "a")).unwrap();
    win::scan::changed(&[&s.local("a")], &s.local("a"));
    let now = win::scan::status(7101)["scan"]["usage"].clone();
    assert_eq!((now["size"].as_u64(), now["files"].as_u64(), now["folders"].as_u64()), (Some((MIB + 9) as u64), Some(2), Some(3)), "{now}");
    let again = scan(7101, &s.local(""));
    assert_eq!(again["usage"], now, "a new scan says the same: {again}");
    // The scan before is gone, and says so.
    match win::scan::list(7101, &ask(&v, None)) {
        Err(Problem::Partial(_, d)) => assert_eq!(d["gone"], true),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_scan_belongs_to_its_workspace_and_its_folder() {
    let _scans = Scans::of(&[7201, 7202, 7203, 7204]);
    let s = Scratch::new("scanown");
    sample_tree(&s);
    let v = scan(7201, &s.local("a"));
    assert!(win::scan::status(7202)["scan"].is_null());
    assert!(matches!(win::scan::list(7202, &ask(&v, None)), Err(Problem::Partial(_, d)) if d["gone"] == true));
    assert!(matches!(win::scan::list(7201, &ask(&v, Some(&s.text("outside")))), Err(Problem::Failed(e)) if e.contains("not in this scan")));
    assert!(matches!(win::scan::list(7201, &ask(&v, Some(r"\\server\share"))), Err(Problem::Refused(_))));
    // A folder that cannot be scanned leaves the scan before it alone.
    assert!(win::scan::start(7201, 1, &s.local(r"a\f1.txt")).is_err());
    assert!(matches!(win::scan::start(7201, 1, &s.local(r"a\j")), Err(Problem::Refused(e)) if e.contains("link")));
    assert_eq!(win::scan::status(7201)["scan"]["scan_id"], v["scan_id"]);
    assert_eq!(win::scan::cancel(7201, v["scan_id"].as_str().unwrap()).unwrap()["canceled"], false, "it is through");
    // One for each workspace, and only so many on the device.
    scan(7202, &s.local("a"));
    scan(7203, &s.local("a"));
    assert!(matches!(win::scan::start(7204, 1, &s.local("a")), Err(Problem::Refused(e)) if e.contains("already holds")));
    win::scan::start(7203, 1, &s.local("a")).unwrap();
    win::scan::end_workspace(7202);
    assert!(win::scan::status(7202)["scan"].is_null());
    // A call for a grant that was replaced meanwhile starts nothing, and ends only what it started itself.
    let newer = win::scan::start(7204, 5, &s.local("a")).unwrap();
    assert!(matches!(win::scan::start(7204, 4, &s.local("a")), Err(Problem::Refused(e)) if e.contains("newer")));
    super::end_scan(7204, &Value::Null);
    super::end_scan(7204, &v);
    super::end_scan(7201, &newer);
    assert_eq!(win::scan::status(7204)["scan"]["scan_id"], newer["scan"]["scan_id"]);
    super::end_scan(7204, &newer);
    assert!(win::scan::status(7204)["scan"].is_null());
}

/// Waits until the saved scans are as `ready` wants them.
fn saved_when(ready: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    for _ in 0..1000 {
        let saved = win::scan::status(0)["saved"].as_array().unwrap().clone();
        if ready(&saved) {
            return saved;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the saved scans did not get there: {}", win::scan::status(0)["saved"]);
}

/// Waits until the scans that changed are saved again: when nothing works on a scan anymore.
fn saved_again() {
    let ended = win::scan::wait_for_threads(std::time::Duration::from_secs(30));
    assert!(ended, "a scan is still at work");
}

/// Waits until everything that changed is in the workspace's scan.
fn settled(workspace: i64) -> Value {
    for _ in 0..1000 {
        let scan = win::scan::status(workspace)["scan"].clone();
        if scan["settling"] == false {
            return scan;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the scan did not settle");
}

fn files_in(dir: &Scratch) -> Vec<String> {
    let entries = std::fs::read_dir(dir.path("saved")).unwrap();
    entries.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
}

/// What an answer says apart from which scan it is from.
fn without_id(mut v: Value) -> Value {
    v.as_object_mut().unwrap().remove("scan_id");
    v
}

#[test]
fn a_finished_scan_outlives_its_workspace() {
    let store = Scratch::new("store");
    let _scans = Scans::saved_in(&[7301, 7302, 7303], &store);
    let s = Scratch::new("saved");
    std::fs::create_dir_all(s.path(r"a\b")).unwrap();
    std::fs::write(s.path(r"a\f1.bin"), vec![1u8; 2 * MIB]).unwrap();
    std::fs::write(s.path(r"a\b\f2.bin"), vec![2u8; 3 * MIB]).unwrap();
    std::fs::hard_link(s.path(r"a\f1.bin"), s.path(r"a\b\again.bin")).unwrap();

    assert!(matches!(win::scan::open(7301, 1, &s.local("")), Err(Problem::Failed(e)) if e.contains("no saved scan")));
    let v = scan(7301, &s.local(""));
    let saved = saved_when(|s| s.len() == 1);
    assert_eq!(saved[0]["path"], s.text(""));
    assert_eq!(saved[0]["usage"], v["usage"]);
    assert_eq!(saved[0]["finished_at"], v["finished_at"]);
    assert_eq!((&saved[0]["nightly"], &saved[0]["truncated"]), (&json!(false), &Value::Null));
    // While the workspace has the scan, opening it again changes nothing.
    assert_eq!(win::scan::open(7301, 1, &s.local("a")).unwrap()["scan"]["scan_id"], v["scan_id"]);
    let list = |w: i64, v: &Value, at: &str| without_id(win::scan::list(w, &ask(v, Some(&s.text(at)))).unwrap());
    let largest = |w: i64, v: &Value| without_id(win::scan::largest(w, &ask(v, None)).unwrap());
    let before = (list(7301, &v, ""), list(7301, &v, r"a\b"), largest(7301, &v));
    win::scan::end_workspace(7301);
    assert!(win::scan::status(7301)["scan"].is_null());

    // Another workspace opens it, also after the agent started anew, by any folder in it.
    win::scan::saved::init(store.path("saved"));
    let o = win::scan::open(7302, 1, &s.local(r"a\b")).unwrap()["scan"].clone();
    assert_ne!(o["scan_id"], v["scan_id"]);
    for same in ["path", "state", "started_at", "finished_at", "seconds", "usage", "hard_links", "cloud_only", "unreadable", "truncated"] {
        assert_eq!(o[same], v[same], "{same}");
    }
    assert_eq!((list(7302, &o, ""), list(7302, &o, r"a\b"), largest(7302, &o)), before);
    assert_eq!(o["hard_links"]["files"], 1);

    // What is deleted now is taken in, and the file follows: also for the name that counted a file with two.
    let file = store.path("saved").join(&files_in(&store)[0]);
    let first = std::fs::read(&file).unwrap();
    std::fs::remove_file(s.path(r"a\f1.bin")).unwrap();
    win::scan::changed(&[], &s.local(r"a\f1.bin"));
    let now = settled(7302);
    assert_eq!((&now["usage"]["files"], &now["hard_links"]["files"]), (&json!(2), &json!(0)));
    // The file counts under its other name now, so the numbers of the saved scan are the same as before, and do not
    // say when it was saved again.
    saved_again();
    assert_ne!(std::fs::read(&file).unwrap(), first, "the file was written again");
    let saved = saved_when(|s| s[0]["usage"] == now["usage"]);
    assert_eq!(saved[0]["finished_at"], v["finished_at"], "it is still the scan from then");
    win::scan::end_workspace(7302);

    // A change made while nobody has the scan waits for whoever opens it.
    std::fs::remove_dir_all(s.path(r"a\b")).unwrap();
    win::scan::changed(&[&s.local(r"a\b")], &s.local(r"a\b"));
    assert_eq!(win::scan::status(0)["saved"][0]["usage"], now["usage"]);
    win::scan::open(7303, 1, &s.local("")).unwrap();
    let now = settled(7303);
    assert_eq!((&now["usage"]["files"], &now["usage"]["folders"]), (&json!(0), &json!(1)));
    saved_when(|s| s[0]["usage"] == now["usage"]);
    assert_eq!(files_in(&store).len(), 1);
}

#[test]
fn only_whole_and_later_scans_are_saved() {
    let store = Scratch::new("store");
    let _scans = Scans::saved_in(&[7401, 7402], &store);
    let s = Scratch::new("later");
    for d in ["a", "b", "c", "d"] {
        std::fs::create_dir_all(s.path(d)).unwrap();
        std::fs::write(s.path(d).join("f.bin"), vec![1u8; 5000]).unwrap();
    }
    let paths = |saved: &[Value]| saved.iter().map(|v| v["path"].as_str().unwrap().to_string()).collect::<Vec<_>>();

    // Of folders, the last three.
    for d in ["a", "b", "c", "d"] {
        scan(7401, &s.local(d));
        saved_when(|v| paths(v).contains(&s.text(d)));
    }
    assert_eq!(paths(&saved_when(|v| v.len() == 3)), [s.text("d"), s.text("c"), s.text("b")]);
    // One of the folder they are in has all they have.
    let older = scan(7401, &s.local(""));
    assert_eq!(paths(&saved_when(|v| v.len() == 1)), [s.text("")]);
    // An older scan that changed does not take the place of a later one.
    let later = scan(7402, &s.local(""));
    let saved = saved_when(|v| v.len() == 1 && v[0]["started_at"] == later["started_at"]);
    std::fs::remove_file(s.path(r"a\f.bin")).unwrap();
    win::scan::end_workspace(7402);
    win::scan::changed(&[], &s.local(r"a\f.bin"));
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(win::scan::status(0)["saved"], json!(saved));
    // The workspace with the older one gets the later one when it asks.
    let o = win::scan::open(7401, 1, &s.local("")).unwrap()["scan"].clone();
    assert_eq!((&o["started_at"], &older["started_at"] == &o["started_at"]), (&later["started_at"], false));
    assert_eq!(settled(7401)["usage"]["files"], 3);

    // A file that was cut off, one of another version, and one that never got its place are deleted.
    saved_when(|v| v[0]["usage"]["files"] == 3);
    win::scan::end_workspace(7401);
    let file = store.path("saved").join(&files_in(&store)[0]);
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, &good[..good.len() - 1]).unwrap();
    std::fs::write(file.with_extension("new"), &good).unwrap();
    std::fs::write(file.with_file_name("other.scan"), b"ITKJDSK\x02whatever this is").unwrap();
    win::scan::saved::init(store.path("saved"));
    assert_eq!(files_in(&store).len(), 1);
    assert!(matches!(win::scan::open(7401, 1, &s.local("")), Err(Problem::Failed(e)) if e.contains("no saved scan")));
    assert!(files_in(&store).is_empty() && win::scan::status(0)["saved"] == json!([]));
}

#[test]
fn the_nightly_scan_makes_way_for_a_technician() {
    let store = Scratch::new("store");
    let _scans = Scans::saved_in(&[7501], &store);
    let s = Scratch::new("nightly");
    let drive = s.local("").drive;
    assert!(win::scan::nightly_drives().contains(&drive), "the temporary folder is on a disk of this computer");

    let night = win::scan::Nightly::start(drive).unwrap();
    assert_eq!(night.ended(), None);
    win::scan::purge();
    assert!(win::scan::status(7501)["scan"].is_null(), "it is no workspace's");
    // A scan of any folder on the drive ends it, and it is not saved.
    let v = scan(7501, &s.local(""));
    assert_eq!(night.ended(), Some(true));
    assert_eq!(v["nightly"], false);
    let saved = saved_when(|v| !v.is_empty());
    assert_eq!((saved.len(), &saved[0]["path"]), (1, &json!(s.text(""))));

    // A finished scan of a workspace is not in its way. It ends when nobody holds it.
    let night = win::scan::Nightly::start(drive).unwrap();
    assert_eq!(night.ended(), None);
    assert_eq!(win::scan::status(7501)["scan"]["scan_id"], v["scan_id"]);
    drop(night);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(files_in(&store).len(), 1);
}

/// The same numbers as a scan made now.
fn same_as_new(workspace: i64, s: &Scratch, what: &str) {
    let kept = win::scan::status(workspace)["scan"].clone();
    let new = scan(workspace + 1, &s.local(""));
    assert_eq!(kept["settling"], false, "{what}");
    for part in ["usage", "hard_links", "unreadable_count"] {
        assert_eq!(kept[part], new[part], "{what}: {part}");
    }
    let largest = |w: i64, v: &Value| {
        let l = win::scan::largest(w, &ask(v, None)).unwrap();
        l["items"].as_array().unwrap().iter().map(|i| i["usage"]["allocated"].as_u64().unwrap()).collect::<Vec<_>>()
    };
    assert_eq!(largest(workspace, &kept), largest(workspace + 1, &new), "{what}");
}

#[test]
fn a_scan_follows_what_moves_and_files_with_two_names() {
    let _scans = Scans::of(&[7801, 7802]);
    let s = Scratch::new("scanmove");
    for (path, mib) in [(r"one\big.bin", 3), (r"one\sub\more.bin", 2), (r"two\own.bin", 1)] {
        std::fs::create_dir_all(s.path(path).parent().unwrap()).unwrap();
        std::fs::write(s.path(path), vec![1u8; mib * MIB]).unwrap();
    }
    std::fs::hard_link(s.path(r"one\big.bin"), s.path(r"two\big too.bin")).unwrap();
    let v = scan(7801, &s.local(""));
    assert_eq!(v["hard_links"]["files"], 1, "{v}");
    same_as_new(7801, &s, "as it was");

    // Whichever name counted, the file is still there under the other one.
    std::fs::remove_file(s.path(r"one\big.bin")).unwrap();
    win::scan::changed(&[], &s.local(r"one\big.bin"));
    same_as_new(7801, &s, "without the first name");
    std::fs::hard_link(s.path(r"two\big too.bin"), s.path(r"one\big.bin")).unwrap();
    win::scan::changed(&[], &s.local(r"one\big.bin"));
    same_as_new(7801, &s, "with it again");
    std::fs::remove_file(s.path(r"two\big too.bin")).unwrap();
    win::scan::changed(&[], &s.local(r"two\big too.bin"));
    same_as_new(7801, &s, "without the second name");

    // A folder gets another name, and moves into another one.
    std::fs::rename(s.path("one"), s.path("three")).unwrap();
    win::scan::changed(&[&s.local("one"), &s.local("three")], &s.local("one"));
    same_as_new(7801, &s, "renamed");
    let root = win::scan::list(7801, &ask(&v, None)).unwrap();
    assert_eq!(names(&root), ["three", "two"], "{root}");
    std::fs::rename(s.path("three"), s.path(r"two\three")).unwrap();
    win::scan::changed(&[&s.local("three")], &s.local("three"));
    win::scan::changed(&[&s.local(r"two\three")], &s.local(r"two\three"));
    same_as_new(7801, &s, "moved");

    // A change in a folder that was made since the scan.
    std::fs::create_dir_all(s.path(r"new\er")).unwrap();
    std::fs::write(s.path(r"new\er\x.bin"), vec![1u8; MIB]).unwrap();
    win::scan::changed(&[], &s.local(r"new\er\x.bin"));
    same_as_new(7801, &s, "in a new folder");

    // The scan's own folder goes, with everything in it.
    let inner = scan(7801, &s.local("two"));
    assert_eq!(inner["usage"]["files"], 3, "{inner}");
    std::fs::rename(s.path("two"), s.path("elsewhere")).unwrap();
    win::scan::changed(&[&s.local("two")], &s.local("two"));
    let now = win::scan::status(7801)["scan"].clone();
    assert_eq!((now["usage"]["files"].as_u64(), now["usage"]["allocated"].as_u64()), (Some(0), Some(0)), "{now}");
}

#[test]
fn a_folder_that_gets_the_name_of_another_brings_its_own_numbers() {
    let _scans = Scans::of(&[7941, 7942]);
    let s = Scratch::new("scannames");
    for (path, mib) in [(r"Data\old.bin", 1), (r"Data.new\new.bin", 3), (r"Data.new\in\more.bin", 2), (r"Reports\r.bin", 1)] {
        std::fs::create_dir_all(s.path(path).parent().unwrap()).unwrap();
        std::fs::write(s.path(path), vec![1u8; mib * MIB]).unwrap();
        std::fs::write(s.path(path).with_extension("txt"), b"small").unwrap();
    }
    scan(7941, &s.local(""));
    let did = || Ok(Value::Null);
    // Both renames are made before the first is taken in, as while a scan runs.
    std::fs::rename(s.path("Data"), s.path("Data.old")).unwrap();
    std::fs::rename(s.path("Data.new"), s.path("Data")).unwrap();
    super::counted(&did(), &[&s.local("Data"), &s.local("Data.old")], &s.local("Data"));
    super::counted(&did(), &[&s.local("Data.new"), &s.local("Data")], &s.local("Data.new"));
    same_as_new(7941, &s, "two names changed");

    // Somebody else deleted the folder whose name another one gets.
    std::fs::remove_dir_all(s.path("Reports")).unwrap();
    std::fs::rename(s.path("Data"), s.path("Reports")).unwrap();
    super::counted(&did(), &[&s.local("Data"), &s.local("Reports")], &s.local("Data"));
    same_as_new(7941, &s, "the name was free again");
    let refused = Err(Problem::Refused("no".into()));
    super::counted(&refused, &[&s.local("Reports")], &s.local("Reports"));
    same_as_new(7941, &s, "nothing was changed");
}

#[test]
fn a_folder_with_something_open_in_it_says_so_and_keeps_its_name() {
    let s = Scratch::new("openinside");
    std::fs::create_dir_all(s.path(r"a\b")).unwrap();
    std::fs::create_dir_all(s.path("to")).unwrap();
    std::fs::write(s.path(r"a\b\f.txt"), b"x").unwrap();
    // As a scan opens it: shared with everyone.
    let open = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(7).custom_flags(0x0200_0000).open(s.path(r"a\b")).unwrap()
    };
    let expect = expect_of(&win::facts_of(&s.local("a")).unwrap());
    let says = |r: Result<Value, Problem>| assert!(matches!(&r, Err(Problem::Failed(e)) if e.contains("a scan is reading it")), "{r:?}");
    says(win::rename(&s.local("a"), "c", &expect));
    let job = super::jobs::Job::detached("files.move", "a");
    says(win::move_item(&s.local("a"), &s.local("to"), "a", &expect, "o1", &job));
    assert!(s.path(r"a\b\f.txt").exists());
    // It waits a moment for whoever lets go.
    let later = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(open);
    });
    win::rename(&s.local("a"), "c", &expect).unwrap();
    later.join().unwrap();
    assert!(s.path(r"c\b\f.txt").exists());
}

#[test]
fn a_file_renamed_since_the_scan_is_not_counted_elsewhere() {
    let _scans = Scans::of(&[7901]);
    let s = Scratch::new("scanrenamed");
    std::fs::create_dir_all(s.path("d")).unwrap();
    std::fs::write(s.path(r"d\one.bin"), vec![1u8; 2 * MIB]).unwrap();
    std::fs::write(s.path(r"d\two.bin"), vec![1u8; 2 * MIB]).unwrap();
    std::fs::hard_link(s.path(r"d\two.bin"), s.path("two again.bin")).unwrap();
    let v = scan(7901, &s.local(""));
    std::fs::rename(s.path(r"d\one.bin"), s.path(r"d\other.bin")).unwrap();
    let d = win::scan::list(7901, &ask(&v, Some(&s.text("d")))).unwrap();
    let root = win::scan::list(7901, &ask(&v, None)).unwrap();
    assert_eq!(item(&d, "other.bin")["counted_elsewhere"], false, "{d}");
    let twice = [item(&d, "two.bin"), item(&root, "two again.bin")];
    assert_eq!(twice.iter().filter(|i| i["counted_elsewhere"] == true).count(), 1, "{d} {root}");
}

#[test]
fn a_folder_that_only_says_it_is_offline_is_read() {
    let _scans = Scans::of(&[7911]);
    let s = Scratch::new("scanoffline");
    std::fs::create_dir_all(s.path("stash")).unwrap();
    std::fs::write(s.path(r"stash\big.bin"), vec![1u8; MIB]).unwrap();
    let out = std::process::Command::new("attrib").arg("+o").arg(s.path("stash")).output().unwrap();
    assert!(out.status.success());
    let v = scan(7911, &s.local(""));
    assert_eq!((v["usage"]["files"].as_u64(), v["cloud_only"]["folders"].as_u64()), (Some(1), Some(0)), "{v}");
    let root = win::scan::list(7911, &ask(&v, None)).unwrap();
    assert_eq!(item(&root, "stash")["cloud_only"], false, "{root}");
    assert!(super::cloud_folder(0x10 | 0x4_0000) && super::cloud_folder(0x10 | 0x40_0000) && !super::cloud_folder(0x1010));
}

#[test]
fn folders_nested_very_deep_are_counted_and_deleted() {
    let _scans = Scans::of(&[7921]);
    let s = Scratch::new("deep");
    // Two folders on every level, and a file at the end.
    const LEVELS: usize = 1_500;
    let mut at = format!(r"\\?\{}\d", s.text(""));
    std::fs::create_dir(&at).unwrap();
    for _ in 0..LEVELS {
        std::fs::create_dir(format!(r"{at}\a")).unwrap();
        at.push_str(r"\b");
        std::fs::create_dir(&at).unwrap();
    }
    std::fs::write(format!(r"{at}\end.txt"), b"end").unwrap();
    let v = scan(7921, &s.local(""));
    let folders = 1 + 2 * LEVELS as u64;
    assert_eq!((v["usage"]["files"].as_u64(), v["usage"]["folders"].as_u64()), (Some(1), Some(folders)), "{v}");
    let l = win::scan::largest(7921, &ask(&v, None)).unwrap();
    assert!(l["items"].as_array().unwrap().len() <= 1);
    let seen = win::summary(&s.local("d")).unwrap();
    assert_eq!((seen["files"].as_u64(), seen["folders"].as_u64()), (Some(1), Some(folders - 1)), "{seen}");
    let r = win::delete_tree(&s.local("d"), &tree_expect(&seen), &super::jobs::Job::detached("files.delete", "d")).unwrap();
    assert_eq!((r["complete"].as_bool(), s.path("d").exists()), (Some(true), false), "{r}");
}

#[test]
fn names_that_are_not_valid_text_are_counted_and_deleted() {
    use std::os::windows::ffi::OsStringExt;
    let _scans = Scans::of(&[7931]);
    let s = Scratch::new("names");
    let odd = std::ffi::OsString::from_wide(&[0x63, 0xD83D]);
    // Reads the same, and is another folder.
    let twin = s.path("d").join(std::ffi::OsString::from_wide(&[0x63, 0xD83E]));
    std::fs::create_dir_all(&twin).unwrap();
    std::fs::write(twin.join("x"), b"12").unwrap();
    let folder = s.path("d").join(&odd);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(&odd), b"1234").unwrap();
    let v = scan(7931, &s.local(""));
    assert_eq!((v["usage"]["files"].as_u64(), v["usage"]["size"].as_u64()), (Some(2), Some(6)), "{v}");
    assert_eq!(v["unreadable_count"], 0, "{v}");
    for _ in 0..2 {
        win::scan::changed(&[], &s.local(r"d\gone.txt"));
        assert_eq!(win::scan::status(7931)["scan"]["usage"], v["usage"]);
    }
    let seen = win::summary(&s.local("d")).unwrap();
    assert_eq!((seen["files"].as_u64(), seen["folders"].as_u64()), (Some(2), Some(2)), "{seen}");
    let r = win::delete_tree(&s.local("d"), &tree_expect(&seen), &super::jobs::Job::detached("files.delete", "d")).unwrap();
    assert_eq!((r["complete"].as_bool(), s.path("d").exists()), (Some(true), false), "{r}");
}

#[test]
fn a_stopped_scan_keeps_what_it_has() {
    let _scans = Scans::of(&[7301]);
    let started = win::scan::start(7301, 1, &LocalPath::parse(r"C:\Windows\WinSxS").unwrap()).unwrap()["scan"].clone();
    assert_eq!(started["state"], "running", "{started}");
    let id = started["scan_id"].as_str().unwrap();
    assert_eq!(win::scan::cancel(7301, id).unwrap()["canceled"], true);
    let v = scanned(7301);
    assert_eq!(v["state"], "canceled", "{v}");
    // The folder itself can still be looked at; what was not reached has no numbers.
    let root = win::scan::list(7301, &ask(&v, None)).unwrap();
    assert!(root["total"].as_u64().unwrap() > 0);
    assert_eq!(root["system"], "inside the Windows folder", "{}", root["system"]);
    assert!(root["items"].as_array().unwrap().iter().any(|i| i["kind"] == "folder" && i["usage"].is_null()));
}

#[test]
fn files_that_windows_compressed_count_what_they_take_up() {
    let _scans = Scans::of(&[7401]);
    let s = Scratch::new("scanwof");
    let text = b"The quick brown fox jumps over the lazy dog. ".repeat(100_000);
    std::fs::write(s.path("plain.txt"), &text).unwrap();
    std::fs::write(s.path("packed.txt"), &text).unwrap();
    let out = std::process::Command::new("compact").args(["/c", "/exe:xpress4k"]).arg(s.path("packed.txt")).output().unwrap();
    if !out.status.success() {
        eprintln!("skipped: this Windows does not compress files that way");
        return;
    }
    let v = scan(7401, &s.local(""));
    let root = win::scan::list(7401, &ask(&v, None)).unwrap();
    let size = text.len() as u64;
    let of = |n: &str| item(&root, n)["usage"]["allocated"].as_u64().unwrap();
    assert!(of("plain.txt") >= size, "{root}");
    assert!(of("packed.txt") > 0 && of("packed.txt") < size / 2, "{root}");
    assert_eq!(item(&root, "packed.txt")["usage"]["size"], size);
}

#[test]
fn the_places_of_a_scan_are_named() {
    let _scans = Scans::of(&[7501]);
    // Only looked at: the user's own temporary folder, where the test's folder makes sure there is something.
    let s = Scratch::new("places");
    std::fs::write(s.path("x"), b"x").unwrap();
    let temp = win::scan::start(7501, 1, &LocalPath::parse(std::env::temp_dir().to_str().unwrap()).unwrap()).unwrap();
    let id = temp["scan"]["scan_id"].as_str().unwrap().to_string();
    let path = LocalPath::parse(temp["scan"]["path"].as_str().unwrap()).unwrap();
    if super::place(&path).is_none() {
        eprintln!("skipped: the temporary folder {} is somewhere else", path.display());
        return;
    }
    let mut v = win::scan::places(7501, &id).unwrap();
    for _ in 0..500 {
        if v["places"].as_array().is_some_and(|p| !p.is_empty()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        v = win::scan::places(7501, &id).unwrap();
    }
    let p = &v["places"][0];
    assert_eq!((p["kind"].as_str(), p["min_hours"].as_u64()), (Some("user_temp"), Some(24)), "{v}");
    assert_eq!(p["path"], temp["scan"]["path"], "{v}");
    assert_eq!(p["user"], json!(path.parts[1]), "{v}");
    assert_eq!(v["seen_at"], temp["scan"]["started_at"], "{v}");
}

/// How long a whole drive takes, and what it comes to: `cargo test -p kajigger-agent whole_drive -- --ignored --nocapture`.
/// `ITKJ_SCAN` names a folder to scan instead, to compare with what other programs count there.
#[test]
#[ignore = "reads every folder of drive C:"]
fn a_whole_drive_is_scanned() {
    let _scans = Scans::of(&[7601]);
    let began = std::time::Instant::now();
    let path = std::env::var("ITKJ_SCAN").unwrap_or_else(|_| r"C:\".into());
    win::scan::start(7601, 1, &LocalPath::parse(&path).unwrap()).unwrap();
    let mut v = win::scan::status(7601)["scan"].clone();
    let mut said = 0;
    while v["state"] == "running" {
        std::thread::sleep(std::time::Duration::from_millis(500));
        v = win::scan::status(7601)["scan"].clone();
        if began.elapsed().as_secs() / 10 > said {
            said = began.elapsed().as_secs() / 10;
            println!("{} s: {} {} {}", said * 10, v["usage"], v["hard_links"], v["current"]);
        }
    }
    println!("{:.1?}: {:#}", began.elapsed(), v);
    println!("{:#}", win::scan::places(7601, v["scan_id"].as_str().unwrap()).unwrap()["places"]);
}
