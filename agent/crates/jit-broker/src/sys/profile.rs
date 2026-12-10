//! User profiles of temporary accounts.
//!
//! OWNER: identity subagent B. `LoadUserProfileW` / `UnloadUserProfile` / `DeleteProfileW` (userenv).

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Shell::{DeleteProfileW, LoadUserProfileW, UnloadUserProfile, PROFILEINFOW};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

use kajigger_jit_common::consts::TEMP_ACCOUNT_PREFIX;

use super::token::{context, enable_privilege};
use super::{err, wide, Handle};

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// `PI_NOUI`: no message boxes from profile loading.
const PI_NOUI: u32 = 1;

/// A loaded profile; [`LoadedProfile::unload`] (or drop) calls `UnloadUserProfile`.
pub struct LoadedProfile {
    pub(crate) token: Handle,
    pub(crate) profile: isize,
}

impl LoadedProfile {
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub fn unload(self) {
        drop(self)
    }
}

impl Drop for LoadedProfile {
    fn drop(&mut self) {
        if self.profile != 0 && self.token.is_valid() {
            // SAFETY: the token is the one the profile was loaded with; the registry handle came from
            // LoadUserProfileW and is unloaded exactly once.
            let ok = unsafe { UnloadUserProfile(self.token.raw(), self.profile as HANDLE) };
            if ok == 0 {
                log::warn!(target: "profile", "a temporary account's profile was not unloaded: {}", io::Error::last_os_error());
            }
            self.profile = 0;
        }
    }
}

/// Loads (creating on first use) the profile of the account the token belongs to (`PI_NOUI`, `lpUserName` =
/// `user_name`). Needs `SeBackupPrivilege` and `SeRestorePrivilege`, which this enables first. Keeps a duplicate of
/// the token for unloading. Refuses anything but a temporary account name. Creates the profile folder under
/// `C:\Users` and its `ProfileList` entry on first use, and mounts its registry hive under `HKEY_USERS`.
pub fn load(token: &Handle, user_name: &str) -> io::Result<LoadedProfile> {
    if !super::accounts::is_temp_account_name(user_name) {
        return Err(err("refused: not a temporary account name"));
    }
    enable_privilege("SeBackupPrivilege").map_err(|e| context("SeBackupPrivilege could not be enabled", e))?;
    enable_privilege("SeRestorePrivilege").map_err(|e| context("SeRestorePrivilege could not be enabled", e))?;
    let mut copy: HANDLE = null_mut();
    // SAFETY: both process handles are the current-process pseudo handle; `copy` is wrapped right after.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            token.raw(),
            GetCurrentProcess(),
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let copy = Handle(copy);
    let mut name_w = wide(user_name);
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: PROFILEINFOW = unsafe { std::mem::zeroed() };
    info.dwSize = std::mem::size_of::<PROFILEINFOW>() as u32;
    info.dwFlags = PI_NOUI;
    info.lpUserName = name_w.as_mut_ptr();
    // SAFETY: `info` is complete and its name buffer outlives the call.
    if unsafe { LoadUserProfileW(copy.raw(), &mut info) } == 0 {
        return Err(context(
            "the temporary account's profile could not be loaded",
            io::Error::last_os_error(),
        ));
    }
    Ok(LoadedProfile {
        token: copy,
        profile: info.hProfile as isize,
    })
}

/// What [`delete`] achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deletion {
    /// The `ProfileList` entry and the folder are gone.
    Done,
    /// The account is already deleted, but Windows still holds its registry hive, so the folder cannot be deleted
    /// until the next restart (the text says so for the closure). The folder was locked down to SYSTEM in place and
    /// its `ProfileList` entry kept, so a later [`delete`] (after the restart) finishes the job.
    ///
    /// This happens when a broker ended without `UnloadUserProfile` (it was killed): the User Profile Service still
    /// counts that broker's `LoadUserProfileW` and keeps the hive loaded, and `RegUnLoadKeyW` fails with
    /// `ERROR_ACCESS_DENIED`. The only documented way to drop that count is `UnloadUserProfile` with a token of the
    /// account, and the account is deleted by then (a token would also mean letting it sign in again), so nothing
    /// safe can unload it before the restart.
    AtRestart(String),
}

/// Deletes the profile of `sid` (`DeleteProfileW`: folder and `ProfileList` entry), then checks
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<sid>` is gone and the profile folder is gone.
/// `Ok(Deletion::Done)` only when neither is left; `Ok(Deletion::AtRestart)` in the one case described there.
///
/// The folder may hold links a process of the account planted (any process that ran as the temporary
/// administrator could also have opened its ACLs to the signed-in user). Before anything is deleted, the folder is
/// made SYSTEM's with a protected SYSTEM-only DACL and moved under a new name into a SYSTEM-only folder
/// ([`TRASH_DIR`] in the module's data folder), where no one else can find or open it by path; it is then removed
/// by [`super::fs::remove_tree_no_follow`], which never follows a link. `DeleteProfileW` then only has the
/// `ProfileList` entry to remove. When the folder cannot be moved (another volume, a file in use), it is deleted in
/// place after the same lock-down.
///
/// A hive still loaded for the SID (`HKU\<sid>`, `HKU\<sid>_Classes`: a broker that ended without unloading the
/// profile) is unloaded first, unless a session of that SID is still signed in. A folder `DeleteProfileW` left
/// behind (a file was in use) is removed again; if that fails the error names the folder. When the `ProfileList`
/// entry is already gone, the folder `<profiles folder>\<account_name>` is checked instead.
///
/// Refuses unless the profile folder's name starts with `itkjjit_`, the folder is directly in the profiles folder,
/// and, when the SID still resolves, the account is a temporary account, so a mistake elsewhere can never delete a
/// real user's profile or hive.
pub fn delete(sid: &str, account_name: &str) -> io::Result<Deletion> {
    if !crate::util::is_sid(sid) {
        return Err(err("refused: not a SID"));
    }
    if let Ok((name, _, _)) = super::accounts::lookup_sid(sid) {
        if !super::accounts::is_temp_account_name(&name) {
            return Err(err("refused: the SID is not a temporary account"));
        }
    }
    let listed: Option<String> = match profile_key(sid) {
        Some(key) => {
            let path: String = key
                .get_value("ProfileImagePath")
                .map_err(|e| context("the profile folder could not be read", e))?;
            if !is_temp_profile_folder(&path) {
                return Err(err("refused: the profile does not belong to a temporary account"));
            }
            Some(path)
        }
        None => None,
    };
    // The folder to check afterward: the listed one, or the account's name in the profiles folder.
    let folder = match &listed {
        Some(p) => Some(expand(p)?),
        None if is_temp_profile_folder(account_name) && !account_name.contains(['\\', '/']) => {
            profiles_dir().map(|d| d.join(account_name))
        }
        None => None,
    };
    // DeleteProfileW takes ownership of files with restrictive ACLs and backs up the hive; the lock-down sets the
    // owner: these must be enabled (and held by the service: see the required-privilege lists in install.rs).
    for p in ["SeTakeOwnershipPrivilege", "SeBackupPrivilege", "SeRestorePrivilege"] {
        let _ = enable_privilege(p);
    }
    let trash = trash_dir();
    if listed.is_some() {
        if let Unload::Held = unload_hives(sid)? {
            // Only for a deleted account: a live one is a plain failure (its closure is not done).
            if super::accounts::lookup_sid(sid).is_ok() {
                return Err(err("the account's registry hive could not be unloaded: it is in use"));
            }
            if let Some(f) = folder.as_ref().filter(|f| in_profiles_dir(f)) {
                if let Err(e) = super::fs::lock_down_dir(f, SDDL_LOCKED_DIR) {
                    log::warn!(target: "profile", "the profile folder could not be locked down: {e}");
                }
            }
            return Ok(Deletion::AtRestart(at_restart_text(ref_count(sid))));
        }
        let moved = match (&folder, &trash) {
            (Some(f), Some(t)) if in_profiles_dir(f) => move_to_trash(f, t, sid)?,
            _ => false,
        };
        // DeleteProfileW walks the folder by path, following whatever it finds; it never sees a folder. One that
        // could not be moved is removed in place first, by handle and without following links; while any of it is
        // left, the profile is not deleted (the closure retries).
        if !moved {
            match &folder {
                Some(f) => remove_leftover_folder(f)?,
                None => return Err(err("the profile folder is unknown; the profile was not deleted")),
            }
        }
        let sid_w = wide(sid);
        // SAFETY: the SID string is NUL-terminated; the path and computer name are left to Windows.
        if unsafe { DeleteProfileW(sid_w.as_ptr(), null(), null()) } == 0 {
            let e = io::Error::last_os_error();
            // With the folder gone, a "not found" leaves only the entry, which is removed here.
            let not_found = matches!(e.raw_os_error(), Some(2 | 3));
            if !(not_found && remove_profile_entry(sid).is_ok()) {
                return Err(context("the temporary account's profile could not be deleted", e));
            }
        }
        if exists(sid) {
            return Err(err("the temporary account's profile is still listed after deleting it"));
        }
    }
    if let Some(t) = &trash {
        empty_trash(t, sid)?;
    }
    if let Some(folder) = folder {
        remove_leftover_folder(&folder)?;
    }
    Ok(Deletion::Done)
}

/// The closure's words for [`Deletion::AtRestart`] (pure).
fn at_restart_text(ref_count: Option<u32>) -> String {
    let count = match ref_count {
        Some(n) => format!(
            " (the User Profile Service still counts {n} load{})",
            if n == 1 { "" } else { "s" }
        ),
        None => String::new(),
    };
    format!(
        "the deleted account's profile folder is removed at the next restart: Windows still holds its registry \
         hive{count}; the folder is locked to SYSTEM until then"
    )
}

/// `ProfileList\<sid>\RefCount`: how many loads the User Profile Service counts. Read-only.
fn ref_count(sid: &str) -> Option<u32> {
    profile_key(sid)?.get_value::<u32, _>("RefCount").ok()
}

/// The SYSTEM-only folder (in the module's data folder) profile folders are moved into before they are deleted.
pub const TRASH_DIR: &str = "trash";
const SDDL_SYSTEM_ONLY_DIR: &str = "D:P(A;OICI;FA;;;SY)";
/// A profile folder before deletion: SYSTEM only, on the folder itself (nothing inheritable, and nothing below it is
/// touched: a hard link inside could name a file elsewhere). Deletion opens everything with backup semantics.
const SDDL_LOCKED_DIR: &str = "D:P(A;;FA;;;SY)";

fn trash_dir() -> Option<std::path::PathBuf> {
    let dir = crate::paths::Paths::system().data.join(TRASH_DIR);
    super::fs::ensure_private_dir(&dir, SDDL_SYSTEM_ONLY_DIR).ok()?;
    Some(dir)
}

/// `<tag>.<random>`, 17 characters: `tag` is the first 8 hex digits of a SHA-256 of the SID (the SID itself stays out
/// of the path, which keeps deep profile trees as short as they were), `random` 8 hex digits no one can guess.
fn trash_name(sid: &str, random: &str) -> String {
    format!("{}.{}", trash_tag(sid), &random[..8.min(random.len())])
}

fn trash_tag(sid: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, format!("itkj-jit-trash:{sid}").as_bytes());
    crate::util::hex(&d.as_ref()[..4])
}

/// Whether a trash entry belongs to `sid` (pure): `<tag>.<8 hex>`, or `<sid>.<uuid>` as module 0.1.28 named them
/// (still recognized so its leftovers are removed by the next retry).
fn is_trash_of(name: &str, sid: &str) -> bool {
    let current = name.split_once('.').is_some_and(|(tag, random)| {
        tag == trash_tag(sid) && random.len() == 8 && random.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    });
    current
        || name
            .strip_prefix(sid)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(crate::util::is_uuid)
}

/// Locks the profile folder down and moves it into the trash. `Ok(false)` when it is not there or cannot be moved
/// (it is then deleted in place, already locked down); an error when it cannot even be locked down.
fn move_to_trash(folder: &std::path::Path, trash: &std::path::Path, sid: &str) -> io::Result<bool> {
    if std::fs::symlink_metadata(folder).is_err() {
        return Ok(false);
    }
    super::fs::lock_down_dir(folder, SDDL_LOCKED_DIR)
        .map_err(|e| context("the profile folder could not be locked down before deleting it", e))?;
    let to = trash.join(trash_name(sid, &crate::util::new_uuid()));
    match super::fs::move_dir(folder, &to) {
        Ok(()) => Ok(true),
        Err(e) => {
            log::warn!(target: "profile", "the profile folder was not moved before deleting it: {e}");
            Ok(false)
        }
    }
}

/// Removes every trash entry of `sid` without following links; an error names what is left.
fn empty_trash(trash: &std::path::Path, sid: &str) -> io::Result<()> {
    let Ok(entries) = std::fs::read_dir(trash) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !is_trash_of(&name, sid) {
            continue;
        }
        if let Err(err_) = super::fs::remove_tree_no_follow(&e.path()) {
            return Err(err(format!(
                "the profile folder (moved to {}) is left: {err_}",
                crate::util::clean_text_max(&e.path().display().to_string(), 200)
            )));
        }
    }
    Ok(())
}

/// Removes `ProfileList\<sid>` (only after `DeleteProfileW` found no folder to delete).
fn remove_profile_entry(sid: &str) -> io::Result<()> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(PROFILE_LIST, winreg::enums::KEY_ALL_ACCESS | KEY_WOW64_64KEY)?
        .delete_subkey_all(sid)
}

/// Whether a folder is directly in the profiles folder.
fn in_profiles_dir(folder: &std::path::Path) -> bool {
    match (folder.parent(), profiles_dir()) {
        (Some(parent), Some(dir)) => same_path(parent, &dir),
        _ => false,
    }
}

enum Unload {
    /// Nothing of the SID is loaded any more.
    Done,
    /// `RegUnLoadKeyW` failed with `ERROR_ACCESS_DENIED`: keys of the hive are still open (see
    /// [`Deletion::AtRestart`]).
    Held,
}

/// Unloads `HKU\<sid>_Classes` and `HKU\<sid>` when loaded (`RegUnLoadKeyW`). Refuses while a session of the SID
/// is signed in. Callers have checked the SID belongs to a temporary account.
fn unload_hives(sid: &str) -> io::Result<Unload> {
    use windows_sys::Win32::System::Registry::{RegUnLoadKeyW, HKEY_USERS};
    let users = RegKey::predef(winreg::enums::HKEY_USERS);
    let loaded = |name: &str| users.open_subkey_with_flags(name, KEY_READ).is_ok();
    let classes = format!("{sid}_Classes");
    if !loaded(sid) && !loaded(&classes) {
        return Ok(Unload::Done);
    }
    // Sessions that cannot be read may include one of the account's: the hive is not unloaded.
    if super::sessions::list()?
        .iter()
        .any(|s| s.user_sid.as_deref() == Some(sid))
    {
        return Err(err(
            "the profile is still in use: a session of the account is signed in",
        ));
    }
    for p in ["SeBackupPrivilege", "SeRestorePrivilege"] {
        let _ = enable_privilege(p);
    }
    for name in [classes.as_str(), sid] {
        if !loaded(name) {
            continue;
        }
        let name_w = wide(name);
        // SAFETY: the subkey name is NUL-terminated; HKEY_USERS is a predefined key.
        let rc = unsafe { RegUnLoadKeyW(HKEY_USERS, name_w.as_ptr()) };
        if rc == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
            return Ok(Unload::Held);
        }
        if rc != 0 {
            return Err(context(
                "the account's registry hive could not be unloaded",
                io::Error::from_raw_os_error(rc as i32),
            ));
        }
    }
    Ok(Unload::Done)
}

/// Removes a profile folder in place: one that could not be moved to the trash (before `DeleteProfileW`), or one
/// `DeleteProfileW` left behind. Only a folder named `itkjjit_...` directly in the profiles folder is touched; a link
/// there is removed as a link, never followed.
fn remove_leftover_folder(folder: &std::path::Path) -> io::Result<()> {
    let Ok(meta) = std::fs::symlink_metadata(folder) else {
        return Ok(());
    };
    let shown = folder.display().to_string();
    if !in_profiles_dir(folder) || !is_temp_profile_folder(&shown) {
        return Err(err(format!(
            "the profile folder {} is left; it is not where temporary profiles are kept, so it was not touched",
            crate::util::clean_text_max(&shown, 200)
        )));
    }
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let removed = if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
        std::fs::remove_dir(folder).or_else(|_| std::fs::remove_file(folder))
    } else {
        // Locked down first (owner SYSTEM, protected SYSTEM-only DACL), then removed without following links.
        let _ = super::fs::lock_down_dir(folder, SDDL_LOCKED_DIR);
        super::fs::remove_tree_no_follow(folder)
    };
    match removed {
        Ok(()) => Ok(()),
        Err(_) if std::fs::symlink_metadata(folder).is_err() => Ok(()),
        Err(e) => Err(err(format!(
            "the profile folder {} is left: {e}",
            crate::util::clean_text_max(&shown, 200)
        ))),
    }
}

/// `ProfilesDirectory` from `ProfileList`, expanded (normally `C:\Users`).
fn profiles_dir() -> Option<std::path::PathBuf> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(PROFILE_LIST, KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    let raw: String = key.get_value("ProfilesDirectory").ok()?;
    expand(&raw).ok()
}

/// Expands `%Variables%` in a registry path (`ExpandEnvironmentStringsW`).
fn expand(raw: &str) -> io::Result<std::path::PathBuf> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let src = wide(raw);
    let mut buf = vec![0u16; 1024];
    // SAFETY: `src` is NUL-terminated; `buf` has the length passed.
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return Err(err("a profile path could not be expanded"));
    }
    let text = String::from_utf16_lossy(&buf[..n - 1]);
    if text.contains('%') {
        return Err(err("a profile path could not be expanded"));
    }
    Ok(std::path::PathBuf::from(text))
}

/// Two folder paths name the same place (case-insensitive, trailing separators ignored).
fn same_path(a: &std::path::Path, b: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

/// Whether a `ProfileList` entry exists for `sid`. Read-only.
pub fn exists(sid: &str) -> bool {
    crate::util::is_sid(sid) && profile_key(sid).is_some()
}

fn profile_key(sid: &str) -> Option<RegKey> {
    // `sid` is checked by the callers to be `S-1-` and digits, so it cannot name another key.
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{PROFILE_LIST}\{sid}"), KEY_READ | KEY_WOW64_64KEY)
        .ok()
}

/// The last folder of a profile path starts with `itkjjit_` (`C:\Users\itkjjit_0a1b2c3d` or a
/// `itkjjit_0a1b2c3d.COMPUTER` variant).
fn is_temp_profile_folder(path: &str) -> bool {
    let last = path
        .trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("");
    last.len() > TEMP_ACCOUNT_PREFIX.len() && last.to_ascii_lowercase().starts_with(TEMP_ACCOUNT_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_profile_folders() {
        assert!(is_temp_profile_folder(r"C:\Users\itkjjit_0a1b2c3d"));
        assert!(is_temp_profile_folder(r"%SystemDrive%\Users\itkjjit_0a1b2c3d.PC-01"));
        assert!(is_temp_profile_folder(r"C:\Users\ITKJJIT_0a1b2c3d\"));
        assert!(!is_temp_profile_folder(r"C:\Users\alex"));
        assert!(!is_temp_profile_folder(r"C:\Users\itkjjit_"));
        assert!(!is_temp_profile_folder(r"C:\itkjjit_0a1b2c3d\Users\alex"));
        assert!(!is_temp_profile_folder(r"C:\Users\TEMP"));
        assert!(!is_temp_profile_folder(""));
    }

    #[test]
    fn trash_entries_belong_to_one_sid() {
        let id = crate::util::new_uuid();
        let sid = "S-1-5-21-1-2-3-1005";
        let name = trash_name(sid, &id);
        assert_eq!(name.len(), 17, "{name}");
        assert!(!name.contains(sid), "the SID stays out of the path");
        assert!(is_trash_of(&name, sid));
        // Another SID that starts the same way, or a name that is not ours.
        assert!(!is_trash_of(&name, "S-1-5-21-1-2-3-100"));
        assert!(!is_trash_of(&trash_name("S-1-5-21-1-2-3-10051", &id), sid));
        assert!(!is_trash_of(sid, sid));
        assert!(!is_trash_of(&format!("{sid}.not-a-uuid"), sid));
        assert!(!is_trash_of(&format!("{}.ABCDEF01", trash_tag(sid)), sid));
        assert!(!is_trash_of(&format!("{}.abcdef0", trash_tag(sid)), sid));
        assert!(!is_trash_of(&format!("{}.abcdef012", trash_tag(sid)), sid));
        // Entries named by module 0.1.28 (`<sid>.<uuid>`) are still recognized, for their SID only.
        let old = format!("{sid}.{id}");
        assert!(is_trash_of(&old, sid));
        assert!(!is_trash_of(&old, "S-1-5-21-1-2-3-100"));
    }

    #[test]
    fn a_held_hive_is_explained_in_the_closure() {
        let one = at_restart_text(Some(1));
        assert!(one.contains("next restart") && one.contains("counts 1 load)"), "{one}");
        assert!(!one.contains("  ") && !one.contains(char::is_control), "{one}");
        assert!(at_restart_text(Some(2)).contains("counts 2 loads"));
        assert!(!at_restart_text(None).contains("counts"));
        // Read-only: no profile entry, no count.
        assert_eq!(ref_count("S-1-5-21-1-2-3-999999"), None);
    }

    #[test]
    fn paths_compare_without_case_or_trailing_separators() {
        use std::path::Path;
        assert!(same_path(Path::new(r"C:\Users"), Path::new(r"c:\users\")));
        assert!(same_path(Path::new("C:/Users"), Path::new(r"C:\Users")));
        assert!(!same_path(Path::new(r"C:\Users\Public"), Path::new(r"C:\Users")));
        // Read-only: the profiles folder resolves to a real folder.
        let dir = profiles_dir().expect("ProfilesDirectory");
        assert!(dir.is_absolute() && dir.is_dir());
        assert!(!expand("%SystemDrive%").unwrap().to_string_lossy().contains('%'));
    }

    #[test]
    fn leftover_folders_outside_the_profiles_folder_are_never_touched() {
        // Read-only: a folder named like a temporary profile but elsewhere is refused before anything is removed.
        let dir = std::env::temp_dir().join(format!("itkjjit_{:08x}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(remove_leftover_folder(&dir).is_err());
        assert!(dir.exists());
        std::fs::remove_dir(&dir).unwrap();
        // Nothing there: nothing to do.
        assert!(remove_leftover_folder(&dir).is_ok());
    }

    #[test]
    fn read_only_profile_checks() {
        // Read-only: SYSTEM always has a ProfileList entry; malformed SIDs never do.
        assert!(exists("S-1-5-18"));
        assert!(!exists(r"S-1-5-18\..\S-1-5-19"));
        assert!(!exists("S-1-5-21-1-2-3-999999"));
        // Refused on the SID syntax alone, before anything is read or touched.
        assert!(delete("not a sid", "itkjjit_0a1b2c3d").is_err());
        // Refused: SYSTEM is not a temporary account (nothing is touched).
        assert!(delete("S-1-5-18", "itkjjit_0a1b2c3d").is_err());
    }
}
