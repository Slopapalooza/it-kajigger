//! What the library placed, kept in the agent's data folder (`library.json`, SYSTEM and Administrators only), and the
//! decisions taken from it: what to download, what to keep, what to delete (protocol section 15.2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::rules::{Kind, Target};

/// Files a job used stay this long after their last use.
pub const KEEP_AFTER_USE: time::Duration = time::Duration::days(30);
/// Largest manifest the agent reads (an archive's records take about 200 bytes per file).
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;

/// One file's identity as the file system has it: when any of it changes, the file was replaced or written to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Stamp {
    pub volume: u64,
    /// The 128-bit file ID, as hex.
    pub file_id: String,
    pub size: u64,
    /// Last write time (100 ns units since 1601).
    pub modified: i64,
}

/// One file an archive unpacked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unpacked {
    /// Relative to the archive's folder, with `\`.
    pub rel: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub stamp: Option<Stamp>,
}

/// One library file on the device, at one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    pub file_id: i64,
    pub version_id: i64,
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub hidden: bool,
    pub kind: Kind,
    /// The `path` the archive's folder came from, as the setting reads (`unpack: "folder"` only).
    #[serde(default)]
    pub configured_path: Option<String>,
    /// The file, or the folder an archive was unpacked into.
    pub path: PathBuf,
    #[serde(default)]
    pub stamp: Option<Stamp>,
    #[serde(default)]
    pub unpacked: Vec<Unpacked>,
    pub placed_at: String,
    /// The last check that passed (quick or full).
    #[serde(default)]
    pub checked_at: Option<String>,
    /// The last time its SHA-256 was computed and matched.
    #[serde(default)]
    pub hashed_at: Option<String>,
    /// The last time a job (a script or `library_fetch`) used it.
    #[serde(default)]
    pub last_used_at: Option<String>,
}

impl Placed {
    /// Whether this record is the version and place a target asks for.
    pub fn matches(&self, target: &Target) -> bool {
        self.version_id == target.entry.version_id
            && self.sha256.eq_ignore_ascii_case(&target.entry.sha256)
            && self.size == target.entry.size
            && self.hidden == target.entry.hidden
            && self.kind == target.kind
            && super::rules::same_path(&self.path.to_string_lossy(), &target.path.to_string_lossy())
    }

    /// Whether a job used it within [`KEEP_AFTER_USE`] of `now`.
    pub fn used_recently(&self, now: OffsetDateTime) -> bool {
        self.last_used_at
            .as_deref()
            .and_then(kajigger_common::timefmt::parse_rfc3339)
            .is_some_and(|used| kajigger_common::timefmt::within(used, now, KEEP_AFTER_USE))
    }
}

/// The library's record, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Manifest {
    /// The IT folder the files are in, expanded. `None` until the library first made one usable.
    pub folder: Option<PathBuf>,
    /// The IT folder as the setting read when it was made usable.
    pub configured: String,
    /// Folders the library created (the IT folder, missing parents, an archive folder's missing parents), outermost
    /// first. Uninstall removes those that are empty then.
    pub created: Vec<PathBuf>,
    pub files: Vec<Placed>,
    /// Versions whose signature was reported (section 15.6: only the first time).
    pub signatures_sent: BTreeSet<i64>,
    /// Files and folders set aside that could not be deleted yet (held open), to delete later.
    pub leftovers: Vec<PathBuf>,
    /// The reason last reported in a `failed` event, per `file_id:version_id`.
    pub failures_reported: BTreeMap<String, String>,
    /// The folder problem last reported in an event.
    pub folder_problem_reported: Option<String>,
}

impl Manifest {
    /// Reads the manifest; a missing one is empty. One that cannot be read is set aside and the library starts
    /// over (it then treats what is on disk as not its own, which is the safe way round).
    pub fn load(path: &Path) -> Manifest {
        let read = std::fs::metadata(path).and_then(|m| {
            if m.len() > MAX_MANIFEST_BYTES {
                Err(std::io::Error::other("the file is too large"))
            } else {
                std::fs::read(path)
            }
        });
        match read {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(m) => m,
                Err(e) => {
                    log::error!(target: "library", "{} cannot be read ({e}); the library starts over", path.display());
                    let _ = std::fs::rename(path, path.with_extension("json.unreadable"));
                    Manifest::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Manifest::default(),
            Err(e) => {
                log::error!(target: "library", "{} cannot be read ({e})", path.display());
                Manifest::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        kajigger_common::files::write_json_atomic(path, self)
    }

    pub fn get(&self, file_id: i64) -> Option<&Placed> {
        self.files.iter().find(|p| p.file_id == file_id)
    }

    pub fn get_mut(&mut self, file_id: i64) -> Option<&mut Placed> {
        self.files.iter_mut().find(|p| p.file_id == file_id)
    }

    /// Puts a record in place of the one for the same file.
    pub fn put(&mut self, placed: Placed) {
        self.files.retain(|p| p.file_id != placed.file_id);
        self.files.push(placed);
        self.files.sort_by_key(|p| p.file_id);
    }

    pub fn remove(&mut self, file_id: i64) -> Option<Placed> {
        let index = self.files.iter().position(|p| p.file_id == file_id)?;
        Some(self.files.remove(index))
    }

    /// Notes a use by a job now.
    pub fn note_use(&mut self, file_id: i64, now: &str) {
        if let Some(p) = self.get_mut(file_id) {
            p.last_used_at = Some(now.to_string());
        }
    }
}

/// What a sync round does with the policy's files and the records.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// Files to download and place (missing, another version, or another place).
    pub place: Vec<Target>,
    /// Files in place at the right version: checked, not downloaded.
    pub check: Vec<i64>,
    /// Records to delete: no longer listed, not in use, not used by a job in the last 30 days.
    pub remove: Vec<i64>,
    /// Records kept only because a job used them recently.
    pub kept_for_jobs: Vec<i64>,
    /// Files to replace or delete later, when the job holding them ends.
    pub held: Vec<i64>,
}

/// Decides a sync round (section 15.2). `in_use` are the files running jobs hold.
pub fn plan(targets: &[Target], manifest: &Manifest, in_use: &BTreeSet<i64>, now: OffsetDateTime) -> Plan {
    let mut plan = Plan::default();
    for target in targets {
        match manifest.get(target.entry.file_id) {
            Some(placed) if placed.matches(target) => plan.check.push(target.entry.file_id),
            Some(_) if in_use.contains(&target.entry.file_id) => plan.held.push(target.entry.file_id),
            _ => plan.place.push(target.clone()),
        }
    }
    for placed in &manifest.files {
        if targets.iter().any(|t| t.entry.file_id == placed.file_id) {
            continue;
        }
        if in_use.contains(&placed.file_id) {
            plan.held.push(placed.file_id);
        } else if placed.used_recently(now) {
            plan.kept_for_jobs.push(placed.file_id);
        } else {
            plan.remove.push(placed.file_id);
        }
    }
    plan
}

/// Whether a record's place is wanted by a target of another file (so it must go before that one is placed).
pub fn in_the_way(placed: &Placed, target: &Target) -> bool {
    if placed.file_id == target.entry.file_id {
        return false;
    }
    let (a, b) = (placed.path.to_string_lossy(), target.path.to_string_lossy());
    if placed.kind.is_archive() || target.kind.is_archive() {
        super::rules::overlaps(&a, &b)
    } else {
        super::rules::same_path(&a, &b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::protocol::LibraryFileEntry;

    fn target(id: i64, version: i64, path: &str, kind: Kind) -> Target {
        Target {
            entry: LibraryFileEntry {
                file_id: id,
                version_id: version,
                name: format!("f{id}"),
                sha256: "ab".repeat(32),
                size: 10,
                hidden: false,
                unpack: if kind == Kind::File { "none" } else { "library" }.into(),
                path: None,
            },
            kind,
            path: PathBuf::from(path),
        }
    }

    fn placed(t: &Target, last_used_at: Option<&str>) -> Placed {
        Placed {
            file_id: t.entry.file_id,
            version_id: t.entry.version_id,
            name: t.entry.name.clone(),
            sha256: t.entry.sha256.clone(),
            size: t.entry.size,
            hidden: t.entry.hidden,
            kind: t.kind,
            configured_path: None,
            path: t.path.clone(),
            stamp: Some(Stamp {
                volume: 1,
                file_id: format!("{:032x}", 0xdead_beef_u128 << 64),
                size: 10,
                modified: 133_000_000_000_000_000,
            }),
            unpacked: vec![Unpacked {
                rel: r"bin\tool.exe".into(),
                size: 4,
                sha256: "cd".repeat(32),
                stamp: None,
            }],
            placed_at: "2026-12-01T00:00:00Z".into(),
            checked_at: None,
            hashed_at: None,
            last_used_at: last_used_at.map(str::to_string),
        }
    }

    fn at(text: &str) -> OffsetDateTime {
        kajigger_common::timefmt::parse_rfc3339(text).expect("time")
    }

    #[test]
    fn the_manifest_round_trips_through_its_file() {
        let dir = std::env::temp_dir().join(format!("kajigger-libmanifest-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("library.json");
        assert_eq!(Manifest::load(&file), Manifest::default(), "missing is empty");
        let t = target(12, 40, r"C:\IT\Library\setup.exe", Kind::File);
        let mut m = Manifest {
            folder: Some(PathBuf::from(r"C:\IT")),
            configured: r"%SystemDrive%\IT".into(),
            created: vec![PathBuf::from(r"C:\IT")],
            ..Manifest::default()
        };
        m.put(placed(&t, Some("2026-12-10T08:00:00Z")));
        m.signatures_sent.insert(40);
        m.leftovers.push(PathBuf::from(r"C:\IT\Library\~itkj-1.old"));
        m.failures_reported.insert("13:41".into(), "no space".into());
        m.folder_problem_reported = Some("x".into());
        m.save(&file).expect("save");
        assert_eq!(Manifest::load(&file), m);
        // A damaged file is set aside and the library starts over.
        std::fs::write(&file, b"{ not json").expect("write");
        assert_eq!(Manifest::load(&file), Manifest::default());
        assert!(dir.join("library.json.unreadable").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_are_put_found_and_removed_by_file() {
        let mut m = Manifest::default();
        let a = target(2, 20, r"C:\IT\Library\Tool", Kind::LibraryFolder);
        let b = target(1, 10, r"C:\IT\Library\b.exe", Kind::File);
        m.put(placed(&a, None));
        m.put(placed(&b, None));
        assert_eq!(m.files.iter().map(|p| p.file_id).collect::<Vec<_>>(), vec![1, 2]);
        let newer = target(1, 11, r"C:\IT\Library\b.exe", Kind::File);
        m.put(placed(&newer, None));
        assert_eq!(m.files.len(), 2);
        assert_eq!(m.get(1).map(|p| p.version_id), Some(11));
        m.note_use(2, "2026-12-16T00:00:00Z");
        assert_eq!(
            m.get(2).and_then(|p| p.last_used_at.as_deref()),
            Some("2026-12-16T00:00:00Z")
        );
        assert!(m.remove(2).is_some() && m.remove(2).is_none());
    }

    #[test]
    fn sync_decides_what_to_download_keep_and_delete() {
        let now = at("2026-12-16T12:00:00Z");
        let current = target(1, 10, r"C:\IT\Library\a.exe", Kind::File);
        let upgraded_old = target(2, 20, r"C:\IT\Library\b.exe", Kind::File);
        let upgraded_new = target(2, 21, r"C:\IT\Library\b.exe", Kind::File);
        let moved_old = target(3, 30, r"C:\IT\Library\Tool", Kind::LibraryFolder);
        let moved_new = target(3, 30, r"C:\Tools\Tool", Kind::Folder);
        let missing = target(4, 40, r"C:\IT\Library\d.exe", Kind::File);
        let held_old = target(5, 50, r"C:\IT\Library\e.exe", Kind::File);
        let held_new = target(5, 51, r"C:\IT\Library\e.exe", Kind::File);
        let dropped = target(6, 60, r"C:\IT\Library\f.exe", Kind::File);
        let used_lately = target(7, 70, r"C:\IT\Library\g.exe", Kind::File);
        let used_long_ago = target(8, 80, r"C:\IT\Library\h.exe", Kind::File);
        let dropped_but_held = target(9, 90, r"C:\IT\Library\i.exe", Kind::File);
        let mut hidden_now = current.clone();
        hidden_now.entry.file_id = 10;
        let hidden_before = hidden_now.clone();
        hidden_now.entry.hidden = true;

        let mut m = Manifest::default();
        for (t, used) in [
            (&current, None),
            (&upgraded_old, None),
            (&moved_old, None),
            (&held_old, None),
            (&dropped, None),
            (&used_lately, Some("2026-11-20T12:00:00Z")),
            (&used_long_ago, Some("2026-11-16T11:59:59Z")),
            (&dropped_but_held, None),
            (&hidden_before, None),
        ] {
            m.put(placed(t, used));
        }
        let in_use: BTreeSet<i64> = [5, 9].into_iter().collect();
        let p = plan(
            &[
                current.clone(),
                upgraded_new.clone(),
                moved_new.clone(),
                missing.clone(),
                held_new,
                hidden_now.clone(),
            ],
            &m,
            &in_use,
            now,
        );
        assert_eq!(p.check, vec![1]);
        let placing: Vec<(i64, i64)> = p.place.iter().map(|t| (t.entry.file_id, t.entry.version_id)).collect();
        assert_eq!(placing, vec![(2, 21), (3, 30), (4, 40), (10, 10)]);
        assert_eq!(
            p.held,
            vec![5, 9],
            "replaced or deleted only after the job holding them ends"
        );
        assert_eq!(p.kept_for_jobs, vec![7], "used within 30 days");
        assert_eq!(p.remove, vec![6, 8]);

        // `files: []` keeps nothing by policy.
        let p = plan(&[], &m, &BTreeSet::new(), now);
        assert_eq!(p.remove.len() + p.kept_for_jobs.len(), m.files.len());
        assert!(p.place.is_empty() && p.check.is_empty());
    }

    #[test]
    fn records_in_the_way_of_another_file_are_found() {
        let old = placed(&target(1, 10, r"C:\Tools\Scanner", Kind::Folder), None);
        assert!(in_the_way(&old, &target(2, 20, r"C:\Tools\Scanner\Sub", Kind::Folder)));
        assert!(in_the_way(&old, &target(2, 20, r"C:\Tools", Kind::Folder)));
        assert!(
            !in_the_way(&old, &target(1, 11, r"C:\Tools\Scanner", Kind::Folder)),
            "its own next version"
        );
        assert!(!in_the_way(&old, &target(2, 20, r"C:\Tools\Other", Kind::Folder)));
        let file = placed(&target(3, 30, r"C:\IT\Library\a.exe", Kind::File), None);
        assert!(in_the_way(&file, &target(4, 40, r"C:\IT\Library\A.EXE", Kind::File)));
    }
}
