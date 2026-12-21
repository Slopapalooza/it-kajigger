//! The file library on disk (Windows): folders made with their rules from the first moment, folders that were there
//! already, placing files and archives, checks before use, and what is reported about the IT folder. Everything here
//! blocks; callers run it on a blocking thread.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::manifest::{Stamp, Unpacked};
use crate::platform::win::{self, FileStamp, NoWaitOpen};
use crate::platform::{self, DirAcl};

pub use win::{free_space, rename_no_replace as rename};

/// SYSTEM, Administrators, and TrustedInstaller.
const TRUSTED_OWNERS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// How long a check before use waits for another program to let go of a file.
pub const HELD_PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);
/// Most items looked at in the IT folder for the inventory.
const MAX_WALK: usize = 20_000;

/// What is at a path, looked at as itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Missing,
    Link,
    File,
    /// A folder and its owner, and whether that owner is one an administrator's folder may have.
    Folder {
        owner: String,
        trusted: bool,
    },
}

/// Looks at `path` without following it.
pub fn look(path: &Path) -> std::io::Result<Found> {
    let file = match win::open_as_itself(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Found::Missing),
        Err(e) if e.raw_os_error() == Some(3) => return Ok(Found::Missing),
        Err(e) => return Err(e),
    };
    let stamp = win::stamp_of(&file)?;
    if stamp.reparse_point {
        return Ok(Found::Link);
    }
    if !stamp.directory {
        return Ok(Found::File);
    }
    let (owner, _) = win::owner_and_dacl(&file)?;
    let trusted = TRUSTED_OWNERS.contains(&owner.as_str()) || win::is_administrators_member(&owner);
    Ok(Found::Folder { owner, trusted })
}

/// What making a folder usable did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Made {
    /// Folders created, outermost first.
    pub created: Vec<PathBuf>,
    /// A folder a standard user owned, renamed out of the way: (where it was, where it is now).
    pub set_aside: Option<(PathBuf, PathBuf)>,
    /// The rules were set on a folder that was there (adopted, or set back after a change).
    pub rules_set: bool,
}

/// Whether a folder has exactly the rules `acl` gives (protected, the same entries) and an owner the agent sets
/// (SYSTEM or Administrators). `Err` when it cannot be read.
pub fn rules_differ(path: &Path, acl: DirAcl) -> std::io::Result<Option<String>> {
    let file = win::open_as_itself(path)?;
    let (owner, dacl) = win::owner_and_dacl(&file)?;
    if owner != "S-1-5-18" && owner != "S-1-5-32-544" {
        return Ok(Some(format!("its owner is {owner}")));
    }
    if !same_rules(&dacl, win::dir_sddl(acl)) {
        return Ok(Some("its permissions were changed".to_string()));
    }
    Ok(None)
}

/// Compares two DACLs in SDDL: protected in both, and the same entries in any order.
pub fn same_rules(actual: &str, expected: &str) -> bool {
    fn split(sddl: &str) -> Option<(bool, Vec<String>)> {
        let body = sddl.strip_prefix("D:")?;
        let (flags, aces) = body.split_at(body.find('(').unwrap_or(body.len()));
        let mut list: Vec<String> = aces
            .split(')')
            .filter(|a| !a.is_empty())
            .map(|a| a.trim_start_matches('(').to_ascii_uppercase())
            .collect();
        list.sort();
        Some((flags.contains('P'), list))
    }
    matches!((split(actual), split(expected)), (Some(a), Some(b)) if a.0 && b.0 && a.1 == b.1)
}

fn set_aside_name(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    Some(path.with_file_name(format!("{name}.untrusted-{}", uuid::Uuid::new_v4().as_simple())))
}

/// Creates the folders missing above `path` with the IT folder's rules, outermost first. One that is there must be a
/// real folder (the trust check of the whole path comes later).
pub fn make_parents(path: &Path, made: &mut Made) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut at = path.parent();
    while let Some(dir) = at {
        if dir.parent().is_none() {
            break;
        }
        match look(dir).map_err(|e| format!("{} cannot be looked at: {e}", dir.display()))? {
            Found::Missing => missing.push(dir.to_path_buf()),
            Found::Link => return Err(format!("{} is a link or junction; it is not used", dir.display())),
            Found::File => return Err(format!("{} is a file, not a folder", dir.display())),
            Found::Folder { .. } => break,
        }
        at = dir.parent();
    }
    for dir in missing.into_iter().rev() {
        match win::create_dir_with_rules(&dir, DirAcl::PublicRead) {
            Ok(()) => made.created.push(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if look(&dir).map_err(|e| e.to_string())? == Found::Link {
                    return Err(format!("{} is a link or junction; it is not used", dir.display()));
                }
            }
            Err(e) => return Err(format!("could not create {}: {e}", dir.display())),
        }
    }
    Ok(())
}

/// Makes `path` a folder with the rules `acl`: created with them when missing; a folder a standard user owns is
/// renamed to `<name>.untrusted-<random>` (when `set_aside` allows) and a new one made; an administrator's is
/// adopted (its rules set, which resets the permissions inherited below it); a link or a file is never used. The
/// whole path must then pass the trust check.
pub fn make_folder(path: &Path, acl: DirAcl, set_aside: bool) -> Result<Made, String> {
    let mut made = Made::default();
    make_parents(path, &mut made)?;
    for _ in 0..3 {
        match look(path).map_err(|e| format!("{} cannot be looked at: {e}", path.display()))? {
            Found::Missing => match win::create_dir_with_rules(path, acl) {
                Ok(()) => {
                    made.created.push(path.to_path_buf());
                    break;
                }
                // Someone made it meanwhile: look again.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("could not create {}: {e}", path.display())),
            },
            Found::Link => return Err(format!("{} is a link or junction; it is not used", path.display())),
            Found::File => return Err(format!("{} is a file, not a folder", path.display())),
            Found::Folder { owner, trusted: false } => {
                if !set_aside || made.set_aside.is_some() {
                    return Err(format!(
                        "{} belongs to {owner}, not to SYSTEM or an administrator",
                        path.display()
                    ));
                }
                let aside = set_aside_name(path).ok_or_else(|| "the folder has no name".to_string())?;
                win::rename_no_replace(path, &aside).map_err(|e| {
                    format!(
                        "{} belongs to {owner}, and it could not be moved out of the way: {e}",
                        path.display()
                    )
                })?;
                made.set_aside = Some((path.to_path_buf(), aside));
            }
            Found::Folder { trusted: true, .. } => {
                if rules_differ(path, acl)
                    .map_err(|e| format!("{} cannot be read: {e}", path.display()))?
                    .is_some()
                {
                    platform::restrict_dir(path, acl)
                        .map_err(|e| format!("could not set the permissions of {}: {e}", path.display()))?;
                    made.rules_set = true;
                }
                break;
            }
        }
    }
    if look(path).map_err(|e| e.to_string())? == Found::Missing {
        return Err(format!("{} could not be made", path.display()));
    }
    platform::check_trusted_folder(path).map_err(|e| e.to_string())?;
    Ok(made)
}

/// `.staging` in `Library`: SYSTEM and Administrators only, hidden.
pub fn make_staging(library: &Path) -> Result<PathBuf, String> {
    let staging = library.join(super::rules::STAGING_DIR);
    make_folder(&staging, DirAcl::Private, true)?;
    let _ = win::set_hidden(&staging);
    Ok(staging)
}

fn stamp(s: &FileStamp) -> Stamp {
    Stamp {
        volume: s.volume,
        file_id: format!("{:032x}", s.file_id),
        size: s.size,
        modified: s.modified,
    }
}

/// The stamp of what is at `path`, looked at as itself.
pub fn stamp_at(path: &Path) -> std::io::Result<Stamp> {
    let file = win::open_as_itself(path)?;
    let s = win::stamp_of(&file)?;
    if s.reparse_point || s.directory {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(stamp(&s))
}

/// SHA-256 and length of what `reader` holds.
pub fn sha256_of(mut reader: impl Read) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, super::hex(&hasher.finalize())))
}

fn already_exists(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(80 | 183)) || e.kind() == std::io::ErrorKind::AlreadyExists
}

/// Moves a file or folder of the library out of the way under a name of its own beside it (`~itkj-<random>.old` for
/// a file, `.<name>.itkj-old-<random>` for a folder) and deletes it. What cannot be deleted now (a program from it is
/// running) is scheduled for deletion at the next restart and returned, to be tried again later.
pub fn set_aside_and_delete(path: &Path, folder: bool) -> Result<Option<PathBuf>, String> {
    let id = uuid::Uuid::new_v4().as_simple().to_string();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let aside = if folder {
        path.with_file_name(format!(".{name}.itkj-old-{id}"))
    } else {
        path.with_file_name(format!("~itkj-{id}.old"))
    };
    match win::rename_no_replace(path, &aside) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{} could not be moved out of the way: {e}", path.display())),
    }
    Ok(delete_now_or_later(&aside))
}

/// Deletes a file or a folder tree, without scheduling anything; `true` when it is gone.
pub fn delete_quietly(path: &Path) -> bool {
    let gone = match look(path) {
        Ok(Found::Missing) => return true,
        Ok(Found::Folder { .. }) => std::fs::remove_dir_all(path),
        Ok(Found::Link) => std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path)),
        Ok(Found::File) | Err(_) => std::fs::remove_file(path),
    };
    gone.is_ok() || matches!(gone, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Deletes a file or a folder tree (a link inside is removed as a link); what cannot go now goes at the next restart
/// and is returned.
pub fn delete_now_or_later(path: &Path) -> Option<PathBuf> {
    let gone = match look(path) {
        Ok(Found::Missing) => return None,
        Ok(Found::Folder { .. }) => std::fs::remove_dir_all(path),
        Ok(Found::Link) => std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path)),
        Ok(Found::File) | Err(_) => std::fs::remove_file(path),
    };
    match gone {
        Ok(()) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            let _ = platform::delete_on_reboot(path);
            Some(path.to_path_buf())
        }
    }
}

/// What placing did besides putting the new version in.
#[derive(Debug, Default)]
pub struct Placed {
    pub stamp: Option<Stamp>,
    pub unpacked: Vec<Unpacked>,
    /// The previous version, set aside and still held by a program: deleted later.
    pub leftover: Option<PathBuf>,
}

/// Puts a downloaded, checked file (`part`, in `.staging`) at `dest`. `ours` says the library made what is at `dest`
/// now: anything else that has the name is never replaced. A previous version is renamed aside and deleted (later,
/// when a program from it still runs).
pub fn place_file(part: &Path, dest: &Path, hidden: bool, ours: bool) -> Result<Placed, String> {
    let mut placed = Placed::default();
    let existing = look(dest).map_err(|e| format!("{} cannot be looked at: {e}", dest.display()))?;
    match (&existing, ours) {
        (Found::Missing, _) => {}
        (Found::File, true) => {}
        _ => {
            return Err(format!(
                "{} already exists and was not made by the file library",
                dest.display()
            ))
        }
    }
    {
        // A hidden file is closed to users before it ever has its name in `Library`.
        let held = win::open_file_for_rules(part).map_err(|e| format!("{}: {e}", part.display()))?;
        if hidden {
            win::set_library_file_rules(&held, true)
                .map_err(|e| format!("could not set the file's permissions: {e}"))?;
        }
    }
    let mut old = None;
    if existing == Found::File {
        let aside = dest.with_file_name(format!("~itkj-{}.old", uuid::Uuid::new_v4().as_simple()));
        win::rename_no_replace(dest, &aside)
            .map_err(|e| format!("{} is in use and cannot be replaced now: {e}", dest.display()))?;
        old = Some(aside);
    }
    if let Err(e) = win::rename_no_replace(part, dest) {
        if let Some(aside) = &old {
            let _ = win::rename_no_replace(aside, dest);
        }
        return Err(if already_exists(&e) {
            format!("{} already exists and was not made by the file library", dest.display())
        } else {
            format!("could not move the file into place: {e}")
        });
    }
    if !hidden {
        let file = win::open_file_for_rules(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        win::set_library_file_rules(&file, false).map_err(|e| format!("could not set the file's permissions: {e}"))?;
    }
    placed.stamp = Some(stamp_at(dest).map_err(|e| format!("{}: {e}", dest.display()))?);
    if let Some(aside) = old {
        placed.leftover = delete_now_or_later(&aside);
    }
    Ok(placed)
}

/// Unpacks a downloaded, checked archive (`zip`) into `dest` (section 15.4): into a new folder beside it with its
/// rules set when it is made, then swapped in by rename. `ours` says the library made what is at `dest` now; the
/// parent must exist and pass the trust check (the caller made it). `min_free` is what must stay free on the drive.
pub fn place_archive(
    zip: &Path,
    dest: &Path,
    hidden: bool,
    ours: bool,
    min_free: u64,
    cancel: &dyn Fn() -> bool,
) -> Result<Placed, String> {
    let existing = look(dest).map_err(|e| format!("{} cannot be looked at: {e}", dest.display()))?;
    match (&existing, ours) {
        (Found::Missing, _) | (Found::Folder { .. }, true) => {}
        _ => {
            return Err(format!(
                "{} already exists and was not made by the file library",
                dest.display()
            ))
        }
    }
    let parent = dest
        .parent()
        .ok_or_else(|| format!("{} has no parent folder", dest.display()))?;
    platform::check_trusted_folder(parent).map_err(|e| e.to_string())?;
    let file = File::open(zip).map_err(|e| format!("{}: {e}", zip.display()))?;
    let (mut archive, contents) = super::archive::scan(std::io::BufReader::new(file))?;
    let free = win::free_space(parent).map_err(|e| format!("the free space of the drive cannot be read: {e}"))?;
    if free < contents.total.saturating_add(min_free) {
        return Err(format!(
            "unpacking it would leave less than {} GiB free on the drive",
            min_free / (1024 * 1024 * 1024)
        ));
    }
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let new = parent.join(format!(".{name}.itkj-new-{}", uuid::Uuid::new_v4().as_simple()));
    win::create_dir_with_rules(&new, if hidden { DirAcl::Private } else { DirAcl::PublicRead })
        .map_err(|e| format!("could not create {}: {e}", new.display()))?;
    let unpacked = super::archive::unpack(&mut archive, &contents, &new, cancel).and_then(|mut records| {
        for record in &mut records {
            record.stamp = Some(stamp_at(&new.join(&record.rel)).map_err(|e| format!("{}: {e}", record.rel))?);
        }
        Ok(records)
    });
    let unpacked = match unpacked {
        Ok(u) => u,
        Err(e) => {
            let _ = delete_now_or_later(&new);
            return Err(e);
        }
    };
    let mut old = None;
    if matches!(existing, Found::Folder { .. }) {
        let aside = parent.join(format!(".{name}.itkj-old-{}", uuid::Uuid::new_v4().as_simple()));
        if let Err(e) = win::rename_no_replace(dest, &aside) {
            let _ = delete_now_or_later(&new);
            return Err(format!("{} is in use and cannot be replaced now: {e}", dest.display()));
        }
        old = Some(aside);
    }
    if let Err(e) = win::rename_no_replace(&new, dest) {
        if let Some(aside) = &old {
            let _ = win::rename_no_replace(aside, dest);
        }
        let _ = delete_now_or_later(&new);
        return Err(format!("could not move the unpacked folder into place: {e}"));
    }
    let mut placed = Placed {
        unpacked,
        ..Placed::default()
    };
    if let Some(aside) = old {
        placed.leftover = delete_now_or_later(&aside);
    }
    let _ = std::fs::remove_file(zip);
    Ok(placed)
}

/// A file checked before use, held open so nobody can write to it, delete it, or rename it until the job ends.
pub struct Held {
    _file: File,
}

/// Checks one file before use (section 15.5, steps 2 to 4): opened as itself without waiting on anyone, a regular
/// file with one name, owned by SYSTEM, Administrators, or TrustedInstaller (one owned by a member of Administrators
/// is made SYSTEM's), whose rules let nobody else change it; its size and SHA-256, read through the handle that
/// keeps others from writing, must be the expected ones.
pub fn check_file(path: &Path, size: u64, sha256: &str) -> Result<Held, String> {
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, READ_CONTROL};
    let file = win::open_without_waiting(
        path,
        NoWaitOpen {
            access: GENERIC_READ | READ_CONTROL,
            share: FILE_SHARE_READ,
            folders: false,
            as_itself: true,
            patience: HELD_PATIENCE,
        },
    )
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::WouldBlock => format!("{} is held open for writing by another program", path.display()),
        std::io::ErrorKind::NotFound => format!("{} is missing", path.display()),
        _ if e.raw_os_error() == Some(3) => format!("{} is missing", path.display()),
        _ => format!("{}: {e}", path.display()),
    })?;
    let s = win::stamp_of(&file).map_err(|e| format!("{}: {e}", path.display()))?;
    if s.reparse_point || s.directory {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if s.links != 1 {
        return Err(format!("{} has more than one name", path.display()));
    }
    if let Some(who) = win::who_else_can_change(&file, false).map_err(|e| format!("{}: {e}", path.display()))? {
        return Err(format!("{} can be changed by {who}", path.display()));
    }
    let (owner, _) = win::owner_and_dacl(&file).map_err(|e| format!("{}: {e}", path.display()))?;
    if !TRUSTED_OWNERS.contains(&owner.as_str()) && platform::is_system() {
        // An administrator's own account: the service makes it its own (by a handle of its own, as itself).
        if let Ok(owned) = std::fs::OpenOptions::new()
            .access_mode(0x0008_0000 | 0x0002_0000)
            .share_mode(0x7)
            .custom_flags(0x0020_0000)
            .open(path)
        {
            let _ = win::make_system_owner(&owned);
        }
    }
    if s.size != size {
        return Err(format!(
            "{} is {} bytes, not the {} bytes it should be",
            path.display(),
            s.size,
            size
        ));
    }
    let (read, actual) = sha256_of(&file).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
    if read != size || !actual.eq_ignore_ascii_case(sha256) {
        return Err(format!("{} does not have the SHA-256 it should have", path.display()));
    }
    Ok(Held { _file: file })
}

use std::os::windows::fs::OpenOptionsExt;

/// Items in the IT folder whose own permissions let other accounts write (at most `limit`), relative to it. Links
/// are not followed; folders that keep rules of their own are listed and still looked into. `skip` are folders of
/// the agent's own (its data folder, when the IT folder is the vendor folder), not looked at.
pub fn writable_by_others(it_folder: &Path, skip: &[PathBuf], limit: usize) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![it_folder.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_WALK || found.len() >= limit {
                return found;
            }
            let path = entry.path();
            if skip
                .iter()
                .any(|s| super::rules::same_path(&s.to_string_lossy(), &path.to_string_lossy()))
            {
                continue;
            }
            let Ok(file) = win::open_as_itself(&path) else { continue };
            let Ok(s) = win::stamp_of(&file) else { continue };
            if s.reparse_point {
                continue;
            }
            if let Ok(Some(_)) = win::who_else_can_change(&file, s.directory) {
                if let Ok(rel) = path.strip_prefix(it_folder) {
                    found.push(rel.to_string_lossy().into_owned());
                }
            }
            if s.directory {
                stack.push(path);
            }
        }
    }
    found
}

/// Whether a name in `Library` is one the library uses for itself (staging, set-aside and unpacking folders).
pub fn own_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == super::rules::STAGING_DIR
        || lower == super::CONFIG_DIR
        || (lower.starts_with("~itkj-") && lower.ends_with(".old"))
        || (lower.starts_with('.') && (lower.contains(".itkj-new-") || lower.contains(".itkj-old-")))
}

/// Items in `Library` (and in archive folders) the library did not put there, relative to the IT folder or as full
/// paths outside it, at most `limit`.
pub fn foreign(
    it_folder: &Path,
    library_names: &[String],
    archives: &[(PathBuf, Vec<String>)],
    limit: usize,
) -> Vec<String> {
    let mut found = Vec::new();
    let shown = |path: &Path| match path.strip_prefix(it_folder) {
        Ok(rel) => rel.to_string_lossy().into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    };
    let library = it_folder.join(super::rules::LIBRARY_DIR);
    if let Ok(entries) = std::fs::read_dir(&library) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if own_name(&name) || library_names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                continue;
            }
            found.push(shown(&entry.path()));
            if found.len() >= limit {
                return found;
            }
        }
    }
    for (folder, rels) in archives {
        let known: std::collections::BTreeSet<String> = rels.iter().map(|r| r.to_lowercase()).collect();
        let mut stack = vec![folder.clone()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                seen += 1;
                if seen > MAX_WALK {
                    break;
                }
                let path = entry.path();
                let Ok(rel) = path.strip_prefix(folder) else { continue };
                let rel = rel.to_string_lossy().to_lowercase();
                let is_dir = entry.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink());
                if is_dir {
                    // A folder is the archive's when a file of it is inside.
                    let prefix = format!("{rel}\\");
                    if known.iter().any(|k| k.starts_with(&prefix)) {
                        stack.push(path);
                        continue;
                    }
                } else if known.contains(&rel) {
                    continue;
                }
                found.push(shown(&path));
                if found.len() >= limit {
                    return found;
                }
            }
        }
    }
    found
}

/// The Authenticode signature of a placed file, checked offline (section 15.6): `status` and `signer`. `Ok(None)` for
/// a file whose type cannot carry one; `Err` when it cannot be read now.
pub fn signature(path: &Path) -> Result<Option<serde_json::Value>, ()> {
    if !crate::ghost::signature_check::signable(&path.to_string_lossy()) {
        return Ok(None);
    }
    let file = File::open(path).map_err(drop)?;
    let v = crate::ghost::signature_check::check(&path.to_string_lossy(), &file);
    let status = match v["state"].as_str().unwrap_or("") {
        "valid" => "valid",
        "unsigned" => "unsigned",
        "untrusted" => "untrusted",
        _ => "invalid",
    };
    let mut out = serde_json::json!({ "status": status });
    if let Some(subject) = v["subject"].as_str() {
        out["signer"] = serde_json::json!(subject);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_compare_as_sets_and_need_protection() {
        let expected = win::dir_sddl(DirAcl::PublicRead);
        assert!(same_rules(
            "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)",
            expected
        ));
        assert!(!same_rules(
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
            expected
        ));
        assert!(!same_rules(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1301bf;;;BU)",
            expected
        ));
        assert!(!same_rules("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", expected));
    }

    #[test]
    fn the_library_knows_its_own_names() {
        for own in [
            ".staging",
            "~itkj-0123.old",
            ".Tool.itkj-new-ab12",
            ".Tool.itkj-old-ab12",
        ] {
            assert!(own_name(own), "{own}");
        }
        for other in ["notes.txt", "~itkj-x.tmp", "Tool", ".gitignore"] {
            assert!(!own_name(other), "{other}");
        }
    }
}
