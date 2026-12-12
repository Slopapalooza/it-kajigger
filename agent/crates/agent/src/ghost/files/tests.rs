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
