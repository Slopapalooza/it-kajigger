//! What the JIT module manager needs from the machine, as traits: the module's program folder, its installer, and
//! its services ([`ModuleHost`]), and the downloads ([`BuildSource`]). The Windows implementation is in
//! `windows.rs`; tests use the fake in `fake.rs`.
//!
//! [`place_files`] is the one piece of file handling both share: it puts verified copies of a build's programs into
//! the program folder so that a running service or a loaded Credential Provider never blocks an update.

use std::io::Read;
use std::path::{Path, PathBuf};

use futures_util::future::BoxFuture;
use kajigger_common::policy::{JitComponent, JitPackage};
use kajigger_common::protocol::JitServiceState;
use kajigger_jit_common::consts::{BROKER_EXE, CREDPROV_DLL, ELEVPROV_DLL, UI_EXE};
use sha2::{Digest, Sha256};

use crate::safety::SystemChange;

/// One of the module's programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    Broker,
    Ui,
    CredProv,
    /// The elevation provider (protocol section 14.5), in builds from module version 0.1.26 only.
    ElevProv,
}

impl Component {
    /// Every program a build can have, in installation order. The broker comes first: it is the program that
    /// installs the rest.
    pub const ALL: [Component; 4] = [
        Component::Broker,
        Component::Ui,
        Component::CredProv,
        Component::ElevProv,
    ];

    /// The file name in the program folder (`docs/jit-admin.md` D20).
    pub fn file_name(self) -> &'static str {
        match self {
            Component::Broker => BROKER_EXE,
            Component::Ui => UI_EXE,
            Component::CredProv => CREDPROV_DLL,
            Component::ElevProv => ELEVPROV_DLL,
        }
    }

    /// The release component on the server (`agent_releases.component`).
    pub fn release_name(self) -> &'static str {
        match self {
            Component::Broker => "jit_broker",
            Component::Ui => "jit_ui",
            Component::CredProv => "jit_credprov",
            Component::ElevProv => "jit_elevprov",
        }
    }

    /// The program as the build lists it; `None` for the elevation provider of a build that has none.
    pub fn of(self, package: &JitPackage) -> Option<&JitComponent> {
        match self {
            Component::Broker => Some(&package.jit_broker),
            Component::Ui => Some(&package.jit_ui),
            Component::CredProv => Some(&package.jit_credprov),
            Component::ElevProv => package.jit_elevprov.as_ref(),
        }
    }

    /// The programs of `package`, in installation order: four when it lists the elevation provider, three for a
    /// build from before it (never a fourth the build does not list).
    pub fn of_build(package: &JitPackage) -> Vec<(Component, &JitComponent)> {
        Component::ALL
            .iter()
            .filter_map(|c| c.of(package).map(|part| (*c, part)))
            .collect()
    }
}

/// What `install` and `repair` are told to set up (their flags), and so what the install is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Setup {
    /// `--qr-login`: register the Credential Provider.
    pub qr_login: bool,
    /// `--native-uac`: register the elevation provider when the broker finds the native route certified. Only
    /// for a build that has the elevation provider; an older broker does not know the flag.
    pub native_uac: bool,
}

/// A downloaded and verified program waiting to be put into the program folder.
#[derive(Debug, Clone)]
pub struct Staged {
    pub component: Component,
    pub path: PathBuf,
    /// Lowercase hex SHA-256 the copy in the program folder must have.
    pub sha256: String,
}

/// The module on this machine. Everything that changes the machine takes a [`SystemChange`], so none of it can
/// happen in safe mode; the questions without a permit only look.
pub trait ModuleHost: Send + Sync {
    /// The broker program is in the program folder.
    fn is_installed(&self) -> bool;

    /// The program folder exists (with or without programs in it).
    fn program_dir_exists(&self) -> bool;

    /// SHA-256 (lowercase hex) of one program in the program folder; `None` when it is missing or unreadable.
    fn file_sha256(&self, component: Component) -> Option<String>;

    fn broker_state(&self) -> JitServiceState;
    fn supervisor_state(&self) -> JitServiceState;

    /// The Credential Provider is registered with Windows.
    fn credential_provider_registered(&self) -> bool;

    /// The elevation provider is registered with Windows.
    fn elevation_provider_registered(&self) -> bool;

    /// What the module's installer set up outside its program folder and is still there: its services, the
    /// Credential Provider and elevation provider registrations, the user interface's Run entry, the context menu,
    /// and the backstop task, each in plain words. Empty once `uninstall` has removed everything.
    fn leftovers(&self) -> Vec<&'static str>;

    /// What the installer sets up for an install with `setup` that is missing or not as it wrote it: the user
    /// interface's Run entry, the context menu, the backstop task, the install state, the Credential Provider
    /// registration (expected only with QR sign-in, and never on a domain controller), and the elevation provider
    /// registration (expected only with `native_uac`, while the install state says the broker registered it or that
    /// the route can be used now; it is registered only where the route is certified), each as a short sentence.
    /// Empty when the install is whole. The program files and the services are checked separately.
    fn install_gaps(&self, setup: Setup) -> Vec<&'static str>;

    /// Creates the program folder when needed, locks it to SYSTEM and Administrators (users may read and execute),
    /// and puts the staged programs into it (see [`place_files`]).
    fn place<'a>(&'a self, permit: &'a SystemChange, files: &'a [Staged]) -> BoxFuture<'a, Result<(), String>>;

    /// Runs the broker program in the program folder with `args` (`install` or `repair`, either with `--qr-login`
    /// and `--native-uac`, or `uninstall`) and waits for it. An exit code other than 0 is a failure; the error then carries the program's last words.
    fn run_broker<'a>(&'a self, permit: &'a SystemChange, args: &'a [&'a str]) -> BoxFuture<'a, Result<(), String>>;

    /// Deletes the program folder (files that are still in use are deleted at the next restart). Only after the
    /// broker's `uninstall` succeeded.
    fn remove_programs<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>>;

    /// Deletes replaced programs once the installer has restarted the services that ran them; one still in use
    /// (a Credential Provider that `LogonUI.exe` has loaded) is deleted at the next restart.
    fn tidy(&self, _permit: &SystemChange) {}
}

/// Where the module's programs come from.
pub trait BuildSource: Send + Sync {
    /// Downloads `component` into `dest` and checks its SHA-256. On failure nothing is left at `dest`.
    fn fetch<'a>(&'a self, component: &'a JitComponent, dest: &'a Path) -> BoxFuture<'a, Result<(), String>>;

    /// Checks the downloaded file's signature (protocol section 10). The error is why it is refused.
    fn verify<'a>(&'a self, component: &'a JitComponent, file: &'a Path) -> BoxFuture<'a, Result<(), String>>;
}

/// SHA-256 of a file as lowercase hex.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(crate::selfupdate::hex(&hasher.finalize()))
}

/// Suffix of a program's new copy while it is being put in place.
const NEW_SUFFIX: &str = ".new";
/// Suffix of a replaced program until it can be deleted.
const OLD_SUFFIX: &str = ".old";

/// Gives a new copy its own access rules before it is checked and put in place (`seal` of [`place_files`]); the
/// Windows host closes the two provider DLLs to users (see `windows.rs`).
pub type Seal = fn(Component, &Path) -> std::io::Result<()>;

/// Opens `path` so it can be renamed, and so nobody can open it afterward in a way that stops the rename: delete
/// access, every kind of sharing (a running service and a loaded DLL allow it). A handle someone else holds without
/// sharing delete refuses it, which is how a stuck rename shows before anything is renamed (security review F2).
#[cfg(windows)]
fn hold_for_rename(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const SHARE_READ_WRITE_DELETE: u32 = 0x0007;
    std::fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(SHARE_READ_WRITE_DELETE)
        .open(path)
}

#[cfg(not(windows))]
fn hold_for_rename(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Puts the staged programs into `dir` (which the caller has created and locked).
///
/// 1. Each program is copied next to its final name as `<name>.new`. A copy, not a move: the copy takes the folder's
///    access rules (users read and execute), where a moved file would keep the private rules of the agent's
///    temporary folder. `seal` may then give it rules of its own. Each copy is hashed again where it lies, so what
///    is installed is what was verified.
/// 2. Every file the next steps rename (the new copies, the installed programs, and a program of the module this
///    build does not have) is opened for renaming first and held until they are done. One that someone holds open
///    without sharing delete stops the update here, before anything is renamed, and nobody can open one that way
///    while they are held (security review F2).
/// 3. Each installed program is renamed to `<name>.old` (Windows lets a running program or a loaded library be
///    renamed, not deleted), and the new copy takes its name. If any step fails, the renames done so far are
///    undone and the new copies deleted, so the folder holds one complete build, never a mix; an undo that fails
///    is reported as such.
/// 4. A program of the module that this build does not have (the elevation provider, when a build from before it
///    replaces one with it) is moved aside the same way, so the folder holds one build.
/// 5. The old copies are deleted; one that is still in use is deleted at the next restart.
pub fn place_files(dir: &Path, files: &[Staged], seal: Seal) -> Result<(), String> {
    let new_path = |s: &Staged| crate::selfupdate::with_suffix(&dir.join(s.component.file_name()), NEW_SUFFIX);
    let discard_new = || {
        for s in files {
            let _ = std::fs::remove_file(new_path(s));
        }
    };
    for s in files {
        let new = new_path(s);
        let _ = std::fs::remove_file(&new);
        if let Err(e) = std::fs::copy(&s.path, &new) {
            discard_new();
            return Err(format!(
                "{} could not be copied into {}: {e}",
                s.component.file_name(),
                dir.display()
            ));
        }
        if let Err(e) = seal(s.component, &new) {
            discard_new();
            return Err(format!(
                "the access rules of the new {} could not be set: {e}",
                s.component.file_name()
            ));
        }
        match sha256_file(&new) {
            Ok(sum) if sum.eq_ignore_ascii_case(&s.sha256) => {}
            Ok(_) => {
                discard_new();
                return Err(format!(
                    "the copy of {} in {} does not have the expected SHA-256",
                    s.component.file_name(),
                    dir.display()
                ));
            }
            Err(e) => {
                discard_new();
                return Err(format!(
                    "the copy of {} could not be read back: {e}",
                    s.component.file_name()
                ));
            }
        }
    }

    // Every file about to be renamed is held first; nothing has changed yet if one cannot be.
    let extra: Vec<PathBuf> = Component::ALL
        .iter()
        .filter(|c| !files.iter().any(|s| s.component == **c))
        .map(|c| dir.join(c.file_name()))
        .filter(|p| p.is_file())
        .collect();
    let mut held = Vec::new();
    let to_hold = files
        .iter()
        .flat_map(|s| [new_path(s), dir.join(s.component.file_name())])
        .chain(extra.iter().cloned());
    for path in to_hold {
        if !path.exists() {
            continue;
        }
        match hold_for_rename(&path) {
            Ok(file) => held.push(file),
            Err(e) => {
                drop(held);
                discard_new();
                return Err(format!(
                    "{} is open in another program in a way that stops it from being replaced, so nothing was \
                     changed; the update is tried again later: {e}",
                    path.display()
                ));
            }
        }
    }

    // (final, parked old copy if there was one)
    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    // Puts back what was renamed; says what could not be (the folder may then hold a mix of builds).
    let undo = |swapped: &[(PathBuf, Option<PathBuf>)]| -> Option<String> {
        let mut failed = Vec::new();
        for (target, parked) in swapped.iter().rev() {
            if let Some(parked) = parked {
                let _ = std::fs::remove_file(target);
                if let Err(e) = std::fs::rename(parked, target) {
                    failed.push(format!("{}: {e}", target.display()));
                }
            } else {
                match std::fs::remove_file(target) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        failed.push(format!("{}: {e}", target.display()))
                    }
                    _ => {}
                }
            }
        }
        (!failed.is_empty()).then(|| failed.join("; "))
    };
    let fail = |swapped: &[(PathBuf, Option<PathBuf>)], what: String| -> String {
        let undone = undo(swapped);
        discard_new();
        match undone {
            None => what,
            Some(failed) => format!(
                "{what}; the earlier build could not be put back completely, so the module's programs may be a mix \
                 of two builds until the next update ({failed})"
            ),
        }
    };
    for s in files {
        let target = dir.join(s.component.file_name());
        let parked = if target.exists() {
            let parked =
                crate::selfupdate::with_suffix(&target, &format!(".{}{OLD_SUFFIX}", uuid::Uuid::new_v4().as_simple()));
            if let Err(e) = std::fs::rename(&target, &parked) {
                return Err(fail(
                    &swapped,
                    format!("{} could not be moved aside: {e}", target.display()),
                ));
            }
            Some(parked)
        } else {
            None
        };
        if let Err(e) = std::fs::rename(new_path(s), &target) {
            // This one is put back with the others.
            swapped.push((target.clone(), parked));
            return Err(fail(
                &swapped,
                format!("{} could not be put in place: {e}", target.display()),
            ));
        }
        swapped.push((target, parked));
    }
    for target in extra {
        let parked =
            crate::selfupdate::with_suffix(&target, &format!(".{}{OLD_SUFFIX}", uuid::Uuid::new_v4().as_simple()));
        if let Err(e) = std::fs::rename(&target, &parked) {
            log::warn!(target: "jit", "{} is not part of this build and could not be moved aside: {e}", target.display());
        }
    }
    drop(held);
    // The services still run the replaced programs; what cannot go yet goes after the installer ran (`tidy`).
    remove_old_copies(dir, false);
    Ok(())
}

/// Deletes replaced programs left in `dir` (`*.old`, and stray `*.new` copies). With `at_restart`, one that is still
/// in use is scheduled for deletion at the next restart.
pub fn remove_old_copies(dir: &Path, at_restart: bool) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !(name.ends_with(OLD_SUFFIX) || name.ends_with(NEW_SUFFIX)) {
            continue;
        }
        let path = entry.path();
        if entry.file_type().map(|t| t.is_file()).unwrap_or(false) && std::fs::remove_file(&path).is_err() && at_restart
        {
            if let Err(e) = delete_at_restart(&path) {
                log::debug!(target: "jit", "{} could not be deleted now or at the next restart: {e}", path.display());
            }
        }
    }
}

/// The name an in-use file is given before it is scheduled for deletion: `<name>.<id>.old`, unique, so the
/// deletion at the next restart can only ever hit this copy. A replaced program already has such a name.
fn retire_name(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let unique = name
        .strip_suffix(OLD_SUFFIX)
        .and_then(|rest| rest.rsplit('.').next())
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    if unique {
        return None;
    }
    Some(crate::selfupdate::with_suffix(
        path,
        &format!(".{}{OLD_SUFFIX}", uuid::Uuid::new_v4().as_simple()),
    ))
}

/// Schedules a file that is still in use for deletion at the next restart. Deletion at restart goes by path, so the
/// file is first renamed to a name of its own (Windows lets a running program or a loaded library be renamed):
/// a program installed later under the old name is never deleted at boot. A path already scheduled is not
/// scheduled again.
pub fn delete_at_restart(path: &Path) -> std::io::Result<()> {
    let path = match retire_name(path) {
        Some(unique) => {
            std::fs::rename(path, &unique)?;
            unique
        }
        None => path.to_path_buf(),
    };
    schedule_deletion(&path)
}

/// Schedules a file or an (by then empty) folder for deletion at the next restart, once.
pub fn schedule_deletion(path: &Path) -> std::io::Result<()> {
    if pending_deletions().iter().any(|p| same_path(p, path)) {
        return Ok(());
    }
    crate::platform::delete_on_reboot(path)
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

/// The paths Windows will delete at the next restart (`PendingFileRenameOperations`: pairs of source and target,
/// an empty target meaning "delete").
#[cfg(windows)]
fn pending_deletions() -> Vec<PathBuf> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    let Ok(key) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Control\Session Manager", KEY_READ)
    else {
        return Vec::new();
    };
    ["PendingFileRenameOperations", "PendingFileRenameOperations2"]
        .iter()
        .filter_map(|value| key.get_value::<Vec<String>, _>(value).ok())
        .flat_map(|entries| parse_pending(&entries))
        .collect()
}

#[cfg(not(windows))]
fn pending_deletions() -> Vec<PathBuf> {
    Vec::new()
}

/// The deletions in a `PendingFileRenameOperations` list.
fn parse_pending(entries: &[String]) -> Vec<PathBuf> {
    entries
        .chunks(2)
        .filter(|pair| pair.get(1).is_none_or(|target| target.is_empty()))
        .map(|pair| {
            let source = pair[0].as_str();
            PathBuf::from(source.strip_prefix(r"\??\").unwrap_or(source))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-jit-{tag}-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn an_in_use_file_is_scheduled_for_deletion_under_a_name_of_its_own() {
        let dir = Path::new(r"C:\Program Files\ITKJ\JIT");
        // A program or a stray new copy gets a unique name before it is scheduled ...
        for name in ["itkj_jit_credprov.dll", "itkj-jit-ui.exe.new"] {
            let unique = retire_name(&dir.join(name)).expect("renamed");
            let file = unique.file_name().expect("name").to_string_lossy().to_string();
            assert!(
                file.starts_with(name) && file.ends_with(".old") && file.len() == name.len() + 37,
                "{file}"
            );
            assert_ne!(retire_name(&dir.join(name)), Some(unique), "a new name every time");
        }
        // ... a replaced program already has one (an old copy without an ID does not).
        assert!(retire_name(&dir.join("itkj-jit-ui.exe.old")).is_some());
        assert_eq!(
            retire_name(&dir.join("itkj-jit-broker.exe.0f3c9a7e1b2d4c5f8a9b0c1d2e3f4a5b.old")),
            None
        );
    }

    #[test]
    fn pending_deletions_are_read_from_the_rename_list() {
        let entries = [
            r"\??\C:\Program Files\ITKJ\JIT\a.old",
            "",
            r"\??\C:\Temp\from",
            r"!\??\C:\Temp\to",
            r"\??\C:\Program Files\ITKJ\JIT",
            "",
        ]
        .map(String::from);
        let pending = parse_pending(&entries);
        assert_eq!(
            pending,
            [
                PathBuf::from(r"C:\Program Files\ITKJ\JIT\a.old"),
                PathBuf::from(r"C:\Program Files\ITKJ\JIT")
            ]
        );
        assert!(same_path(&pending[1], Path::new(r"c:\program files\itkj\jit")));
        assert!(parse_pending(&[]).is_empty());
    }

    fn no_seal(_: Component, _: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn stage(dir: &Path, component: Component, content: &[u8]) -> Staged {
        let path = dir.join(format!("{}.download", component.release_name()));
        std::fs::write(&path, content).expect("write");
        Staged {
            component,
            path,
            sha256: crate::selfupdate::hex(&Sha256::digest(content)),
        }
    }

    #[test]
    fn names_follow_the_contract() {
        assert_eq!(Component::Broker.file_name(), "itkj-jit-broker.exe");
        assert_eq!(Component::Ui.file_name(), "itkj-jit-ui.exe");
        assert_eq!(Component::CredProv.file_name(), "itkj_jit_credprov.dll");
        assert_eq!(Component::ElevProv.file_name(), "itkj_jit_elevprov.dll");
        assert_eq!(
            Component::ALL.map(Component::release_name),
            ["jit_broker", "jit_ui", "jit_credprov", "jit_elevprov"]
        );
        // The program folder the agent uses is the one the module's own constants name.
        let dir = kajigger_common::paths::jit::program_dir();
        assert_eq!(kajigger_jit_common::consts::PROGRAM_DIR, r"ITKJ\JIT");
        assert!(dir.ends_with(Path::new("ITKJ").join("JIT")));
    }

    #[test]
    fn files_are_placed_replaced_and_old_copies_removed() {
        let downloads = temp_dir("dl");
        let dir = temp_dir("prog");
        let v1: Vec<Staged> = Component::ALL
            .iter()
            .map(|c| stage(&downloads, *c, format!("v1 {}", c.file_name()).as_bytes()))
            .collect();
        place_files(&dir, &v1, no_seal).expect("first install");
        for c in Component::ALL {
            assert_eq!(
                std::fs::read(dir.join(c.file_name())).expect("read"),
                format!("v1 {}", c.file_name()).as_bytes()
            );
        }
        let v2: Vec<Staged> = Component::ALL
            .iter()
            .map(|c| stage(&downloads, *c, format!("v2 {}", c.file_name()).as_bytes()))
            .collect();
        place_files(&dir, &v2, no_seal).expect("update");
        let names: Vec<String> = std::fs::read_dir(&dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 4, "only the four programs remain: {names:?}");
        assert_eq!(
            std::fs::read(dir.join("itkj-jit-broker.exe")).expect("read"),
            b"v2 itkj-jit-broker.exe"
        );
        let _ = std::fs::remove_dir_all(&downloads);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_copy_leaves_the_installed_build_alone() {
        let downloads = temp_dir("dl");
        let dir = temp_dir("prog");
        let v1: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v1")).collect();
        place_files(&dir, &v1, no_seal).expect("first install");
        let mut v2: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v2")).collect();
        // The last file changed after it was verified.
        v2[2].sha256 = "00".repeat(32);
        let err = place_files(&dir, &v2, no_seal).expect_err("refused");
        assert!(err.contains("expected SHA-256"), "{err}");
        for c in Component::ALL {
            assert_eq!(std::fs::read(dir.join(c.file_name())).expect("read"), b"v1");
        }
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            4,
            "no new copies are left behind"
        );

        // A staged file that is missing: nothing changes either.
        let mut v3: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v3")).collect();
        v3[1].path = downloads.join("gone");
        assert!(place_files(&dir, &v3, no_seal).is_err());
        for c in Component::ALL {
            assert_eq!(std::fs::read(dir.join(c.file_name())).expect("read"), b"v1");
        }
        let _ = std::fs::remove_dir_all(&downloads);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F2: a file someone holds open without sharing delete stops the update before anything is renamed; a handle
    /// that shares delete (a running program, a loaded DLL) does not.
    #[cfg(windows)]
    #[test]
    fn a_file_held_open_stops_the_update_before_anything_changes() {
        use std::os::windows::fs::OpenOptionsExt;
        let downloads = temp_dir("dl");
        let dir = temp_dir("prog");
        let v1: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v1")).collect();
        place_files(&dir, &v1, no_seal).expect("first install");
        let v2: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v2")).collect();
        {
            // Read access, read sharing only: as a standard user could open the elevation provider.
            let _held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x1)
                .open(dir.join("itkj_jit_elevprov.dll"))
                .expect("open");
            let err = place_files(&dir, &v2, no_seal).expect_err("held");
            assert!(
                err.contains("itkj_jit_elevprov.dll is open in another program"),
                "{err}"
            );
        }
        for c in Component::ALL {
            assert_eq!(std::fs::read(dir.join(c.file_name())).expect("read"), b"v1");
        }
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            4,
            "no copies left behind"
        );
        {
            let _shared = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x7)
                .open(dir.join("itkj_jit_elevprov.dll"))
                .expect("open");
            place_files(&dir, &v2, no_seal).expect("a handle that shares delete does not stop it");
        }
        for c in Component::ALL {
            assert_eq!(std::fs::read(dir.join(c.file_name())).expect("read"), b"v2");
        }
        let _ = std::fs::remove_dir_all(&downloads);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_build_lists_three_or_four_programs() {
        let part = |sum: &str| JitComponent {
            url: format!("/{sum}"),
            sha256: sum.to_string(),
            signed: true,
        };
        let mut package = JitPackage {
            version: "0.1.25".into(),
            jit_broker: part("b"),
            jit_ui: part("u"),
            jit_credprov: part("c"),
            ..JitPackage::default()
        };
        let listed = |p: &JitPackage| Component::of_build(p).iter().map(|(c, _)| *c).collect::<Vec<_>>();
        assert_eq!(
            listed(&package),
            [Component::Broker, Component::Ui, Component::CredProv]
        );
        assert_eq!(Component::ElevProv.of(&package), None);
        package.jit_elevprov = Some(part("e"));
        assert_eq!(listed(&package), Component::ALL);
        assert_eq!(Component::ElevProv.of(&package).map(|p| p.sha256.as_str()), Some("e"));
    }

    #[test]
    fn a_build_without_the_elevation_provider_takes_it_out_of_the_folder() {
        // A step back to a build from before the elevation provider: its DLL does not stay behind as part of a mix.
        let downloads = temp_dir("dl");
        let dir = temp_dir("prog");
        let four: Vec<Staged> = Component::ALL.iter().map(|c| stage(&downloads, *c, b"v26")).collect();
        place_files(&dir, &four, no_seal).expect("four programs");
        assert!(dir.join("itkj_jit_elevprov.dll").is_file());
        let three: Vec<Staged> = Component::ALL[..3]
            .iter()
            .map(|c| stage(&downloads, *c, b"v25"))
            .collect();
        place_files(&dir, &three, no_seal).expect("three programs");
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["itkj-jit-broker.exe", "itkj-jit-ui.exe", "itkj_jit_credprov.dll"]
        );
        let _ = std::fs::remove_dir_all(&downloads);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
