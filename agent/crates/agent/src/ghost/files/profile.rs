//! Users' profile folders: whose they are, and removing one (`files.remove_profile`, protocol 11.4). A child of `win`.
//!
//! - Windows' own record (`ProfileList`, which only administrators can change) says which folder is whose. A folder
//!   that it does not know is a leftover when it looks like a profile, and nothing else is taken for one.
//! - A profile is removed as a whole or not at all: its folder first gets another name, which Windows refuses while
//!   anything in it is open. Then Windows forgets the profile, and only then are the files deleted, each as itself and
//!   never through a link. What cannot be deleted stays under the new name, and can be removed again.
//! - A user can give files permissions that leave Windows itself out. The backup and restore privileges get past them, on
//!   the removing thread only ([`Privileges`]).
//! - The user's account stays. When they sign in again, they start with a new profile.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{Mutex, MutexGuard, OnceLock};

use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};
use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
use windows_sys::Win32::UI::Shell::DeleteProfileW;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

use super::super::jobs::Job;
use super::super::{agent_folder_in, RemoveProfileParams};
use super::tree::{delete_inside, Removal, Tally};
use super::*;
use crate::proc::UserContext;

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// How long the names of accounts may take: a domain controller that cannot be reached is not waited for.
const NAMES_WITHIN: Duration = Duration::from_secs(3);
/// What the name of a folder being removed ends in, before eight hex digits.
const REMOVED: &str = ".removed-";
/// How often what is left of a profile is gone through again, unless a folder held more than one list.
const PASSES: u32 = 4;
/// How long the name of an account is good for, and how long it is that none was found: a domain controller may just
/// not have been reached.
const NAME_FOR: Duration = Duration::from_secs(60 * 60);
const NO_NAME_FOR: Duration = Duration::from_secs(60);
/// While a name is looked up, nobody else asks for it.
const ASKING_FOR: Duration = Duration::from_secs(5 * 60);

/// What tells one record under a key from a later one under the same key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Record {
    /// `ProfileImagePath`, as it is written there.
    path: Option<String>,
    loaded_at: Option<i64>,
    unloaded_at: Option<i64>,
}

impl Record {
    fn of(k: &RegKey) -> io::Result<Record> {
        let time = |name: &str| {
            let part = |end: &str| k.get_value::<u32, _>(format!("{name}{end}")).ok().map(i64::from);
            Some((part("High")? << 32) | part("Low")?).filter(|t| *t > 0)
        };
        Ok(Record {
            path: match k.get_value::<String, _>("ProfileImagePath") {
                Ok(p) => Some(p),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            },
            loaded_at: time("LocalProfileLoadTime"),
            unloaded_at: time("LocalProfileUnloadTime"),
        })
    }

    /// What Windows has under `key` now.
    fn now(key: &str) -> io::Result<Option<Record>> {
        match profile_list(KEY_READ)?.open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY) {
            Ok(k) => Record::of(&k).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// A profile as Windows has it on record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Registered {
    /// The key's name: the user's SID, or the SID and `.bak` when Windows set the profile aside.
    key: String,
    /// Its folder as the record has it, and where that really is, when it is written there in another way. None at all
    /// when the record names no folder.
    folders: Vec<LocalPath>,
    record: Record,
    /// Its registry is loaded: the user is signed in, or something runs as them.
    loaded: bool,
}

impl Registered {
    fn sid(&self) -> &str {
        sid_of(&self.key)
    }

    /// Loaded or unloaded last.
    fn last_used(&self) -> Option<i64> {
        self.record.loaded_at.max(self.record.unloaded_at)
    }

    fn is_at(&self, path: &LocalPath) -> bool {
        self.folders.iter().any(|f| same(f, path))
    }

    /// Whether its folder is at `path`, in there, or around it.
    fn is_around(&self, path: &LocalPath) -> bool {
        self.folders.iter().any(|f| f.within(path) || path.within(f))
    }
}

/// The SID in a key of `ProfileList`.
fn sid_of(key: &str) -> &str {
    key.strip_suffix(".bak").unwrap_or(key)
}

/// Whether a SID is a person's: of this computer or a domain, or of the cloud directory.
fn is_person(sid: &str) -> bool {
    UserContext::sid_is_valid(sid) && (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
}

/// Whether the registry of a user is loaded. Anything but "there is no such key" may mean that it is.
fn is_loaded(sid: &str) -> bool {
    !matches!(RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// The profiles of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Profiles {
    /// The folder they are in, normally `C:\Users`.
    folder: LocalPath,
    /// Folders that are nobody's: the public one, and the one new profiles are copied from.
    shared: Vec<LocalPath>,
    registered: Vec<Registered>,
    /// A person's record names a folder that could not be made out, so it could be any that nobody seems to have.
    unclear: bool,
}

/// Whose a folder is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Profile {
    /// The user's SID, or `None` for a leftover that Windows does not know.
    sid: Option<String>,
    last_used: Option<i64>,
    /// Why it cannot be removed (now).
    why: Option<&'static str>,
    /// Its keys in `ProfileList`, with what they held.
    keys: Vec<(String, Record)>,
}

impl Profile {
    fn json(&self, account: Option<&str>) -> Value {
        json!({
            "sid": self.sid,
            "account": account,
            "last_used": self.last_used.and_then(exact_time),
            "leftover": self.sid.is_none(),
            "why": self.why,
        })
    }
}

/// The path that a value of `ProfileList` names, spelled as Windows takes it: with variables put in, and without
/// doubled backslashes or dots and spaces at the end of a name. Nothing on the disk is looked at.
fn expand(text: &str) -> Option<LocalPath> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let from = wide(text);
    let mut buf = vec![0u16; 1024];
    // SAFETY: the source is NUL-terminated and the destination has the length passed.
    let n = unsafe { ExpandEnvironmentStringsW(from.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buf[..n - 1]);
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    // Only a full path on a drive: another one would be read against the agent's own folder.
    let b = text.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return None;
    }
    let from = wide(text);
    // SAFETY: as above; the part of the name is not asked for.
    let n = unsafe { GetFullPathNameW(from.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut()) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    LocalPath::parse(&String::from_utf16_lossy(&buf[..n])).ok()
}

/// Where a folder really is: with the long names of the disk, and where a link on the way leads. `None` when it is not
/// there. Only local drives are looked at.
fn really(path: &LocalPath) -> Result<Option<LocalPath>, Problem> {
    let mut at = path.clone();
    'link: for _ in 0..8 {
        let mut dir = open_root(at.drive, 0)?;
        let mut here = LocalPath::root(at.drive);
        for (i, name) in at.parts.iter().enumerate() {
            here.parts.push(name.clone());
            let how = How {
                access: FILE_READ_ATTRIBUTES,
                share: SHARE_ALL,
                options: FILE_OPEN_REPARSE_POINT,
                disposition: FILE_OPEN,
            };
            dir = match nt_create_within(Some(&dir), &utf16(name), how, Duration::ZERO) {
                Ok(f) => f,
                Err(s) if not_found(s) || s == STATUS_NOT_A_DIRECTORY => return Ok(None),
                Err(s) => return Err(fail(&here, s)),
            };
            if info_of(&dir).map_err(|e| io_fail(&here, e))?.link() {
                let folder = here.parent().unwrap_or_else(|| here.clone());
                let mut to = read_reparse(&dir)
                    .map_err(|e| io_fail(&here, e))
                    .and_then(|r| resolve_link(&folder, &r, volume_letter).map_err(Problem::Failed))?;
                to.parts.extend_from_slice(&at.parts[i + 1..]);
                at = to;
                continue 'link;
            }
        }
        return Ok(Some(final_path(&dir).unwrap_or(at)));
    }
    Err(Problem::Failed(format!("{}: too many links", path.display())))
}

/// The folder that a record names, as it is written there and as it really is, and whether that says all there is to
/// say. A folder whose short name cannot be made out may be any.
fn folders_of(text: &str) -> (Vec<LocalPath>, bool) {
    let Some(written) = expand(text) else {
        return (Vec::new(), false);
    };
    match really(&written) {
        Ok(Some(real)) if !same(&real, &written) => (vec![written, real], true),
        Ok(_) => (vec![written], true),
        Err(_) => {
            let short = written.parts.iter().any(|p| p.contains('~'));
            (vec![written], !short)
        }
    }
}

fn profile_list(access: u32) -> io::Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILE_LIST, access | KEY_WOW64_64KEY)
}

/// A folder that the record names for all users, as it really is.
fn named(list: &RegKey, value: &str) -> Option<LocalPath> {
    let text = list.get_value::<String, _>(value).ok()?;
    folders_of(&text).0.pop()
}

impl Profiles {
    fn read() -> io::Result<Profiles> {
        let list = profile_list(KEY_READ)?;
        let folder = named(&list, "ProfilesDirectory")
            .ok_or_else(|| io::Error::other("Windows does not say where the profiles are"))?;
        let mut registered = Vec::new();
        let mut unclear = false;
        for key in list.enum_keys() {
            // A record that cannot be read could be about any folder, so none is taken for a leftover then.
            let key = key?;
            let record = Record::of(&list.open_subkey_with_flags(&key, KEY_READ | KEY_WOW64_64KEY)?)?;
            // Without a path, the record is of no folder: the user would get a new one.
            let (folders, clear) = record.path.as_deref().map_or((Vec::new(), true), folders_of);
            unclear |= !clear && is_person(sid_of(&key));
            registered.push(Registered {
                loaded: is_loaded(sid_of(&key)),
                folders,
                record,
                key,
            });
        }
        Ok(Profiles {
            shared: ["Public", "Default"].iter().filter_map(|v| named(&list, v)).collect(),
            folder,
            registered,
            unclear,
        })
    }

    fn holds(&self, path: &LocalPath) -> bool {
        path.parent().is_some_and(|p| same(&p, &self.folder))
    }

    /// Whose the folder at `path` is, if it is a profile. `remains` says whether a folder that Windows does not know
    /// looks like one.
    fn look(&self, path: &LocalPath, remains: impl FnOnce() -> bool) -> Option<Profile> {
        let name = path.name()?;
        if !self.holds(path) || self.shared.iter().any(|s| same(s, path)) {
            return None;
        }
        let mine: Vec<&Registered> = self.registered.iter().filter(|r| r.is_at(path)).collect();
        let Some(first) = mine.first() else {
            let removed = is_removed(name);
            if !removed && !remains() {
                return None;
            }
            // A folder below this one, or one around it: whoever has it would lose it too.
            let why = if self.registered.iter().any(|r| r.is_around(path)) {
                Some("another profile is inside it")
            } else if self.unclear && !removed {
                Some("Windows has a profile here whose folder cannot be made out, and it may be this one")
            } else {
                None
            };
            return Some(Profile {
                sid: None,
                last_used: None,
                why,
                keys: Vec::new(),
            });
        };
        let others = self
            .registered
            .iter()
            .any(|r| r.sid() != first.sid() && r.is_around(path));
        let why = if !is_person(first.sid()) {
            Some("it belongs to Windows or a service")
        } else if crate::configs::sys::is_jit_account(name) {
            Some("it belongs to a temporary administrator account, which is removed by itself")
        } else if others {
            Some("more than one account uses it")
        } else if mine.iter().any(|r| r.loaded) {
            Some("the user is signed in, or something runs as them")
        } else {
            None
        };
        Some(Profile {
            sid: Some(first.sid().to_string()),
            last_used: mine.iter().filter_map(|r| r.last_used()).max(),
            why,
            keys: mine.iter().map(|r| (r.key.clone(), r.record.clone())).collect(),
        })
    }
}

fn same(a: &LocalPath, b: &LocalPath) -> bool {
    a.drive == b.drive && a.lower() == b.lower()
}

/// Whether this is what is left of a profile that was removed: `sam.removed-1a2b3c4d`.
fn is_removed(name: &str) -> bool {
    name.rsplit_once(REMOVED)
        .is_some_and(|(user, id)| !user.is_empty() && id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a folder has what every profile has: the user's registry file or their application data.
fn looks_like_a_profile(parent: &File, name: &str, path: &LocalPath) -> bool {
    let Ok(dir) = open_folder_in(parent, name, path, false) else {
        return false;
    };
    let how = How {
        access: FILE_READ_ATTRIBUTES,
        share: SHARE_ALL,
        options: FILE_OPEN_REPARSE_POINT,
        disposition: FILE_OPEN,
    };
    ["NTUSER.DAT", "AppData"]
        .iter()
        .any(|n| nt_create_within(Some(&dir), &utf16(n), how, Duration::ZERO).is_ok())
}

// --------------------------------------------------------------------------- names

/// The name of an account, or that none was found, and until when that is good.
struct Known {
    name: Option<String>,
    until: Instant,
}

/// What is known, by SID.
fn known_names() -> MutexGuard<'static, HashMap<String, Known>> {
    static NAMES: OnceLock<Mutex<HashMap<String, Known>>> = OnceLock::new();
    NAMES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// `DOMAIN\name` of a SID, which can ask a domain controller.
fn look_up_name(sid: &str) -> Option<String> {
    let text = wide(sid);
    let mut psid: PSID = null_mut();
    // SAFETY: on success `psid` must be freed with LocalFree.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut psid) } == 0 {
        return None;
    }
    let name = sid_to_account(psid);
    // SAFETY: `psid` came from ConvertStringSidToSidW.
    unsafe { LocalFree(psid as _) };
    (!name.is_empty() && !name.starts_with("S-1-")).then_some(name)
}

/// The names of accounts, as far as they are known within [`NAMES_WITHIN`]. The rest is there the next time.
fn names_of(sids: Vec<String>) -> HashMap<String, Option<String>> {
    let unknown: Vec<String> = {
        let mut known = known_names();
        let now = Instant::now();
        let ask: Vec<String> = sids
            .iter()
            .filter(|s| known.get(*s).is_none_or(|k| k.until <= now))
            .cloned()
            .collect();
        for sid in &ask {
            // Until there is an answer, the name it had is the best there is.
            let k = known.entry(sid.clone()).or_insert(Known { name: None, until: now });
            k.until = now + ASKING_FOR;
        }
        ask
    };
    if !unknown.is_empty() {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let _ = std::thread::Builder::new().name("account-names".into()).spawn(move || {
            for sid in unknown {
                let name = look_up_name(&sid);
                let until = Instant::now() + if name.is_some() { NAME_FOR } else { NO_NAME_FOR };
                known_names().insert(sid, Known { name, until });
            }
            drop(done);
        });
        let _ = wait.recv_timeout(NAMES_WITHIN);
    }
    let known = known_names();
    sids.into_iter()
        .filter_map(|s| known.get(&s).map(|k| k.name.clone()).map(|n| (s, n)))
        .collect()
}

fn name_of(sid: Option<&str>) -> Option<String> {
    let sid = sid?.to_string();
    names_of(vec![sid.clone()]).remove(&sid).flatten()
}

/// Adds `profile` to the folders of a listing, when it is one of the folder the profiles are in.
pub(super) fn mark(dir: &File, folder: &LocalPath, items: &mut [Value]) {
    // Every listing comes through here, and all but one end here.
    let of_profiles = profile_list(KEY_READ).ok().and_then(|l| named(&l, "ProfilesDirectory"));
    if !of_profiles.is_some_and(|f| same(&f, folder)) {
        return;
    }
    let Ok(profiles) = Profiles::read() else { return };
    let mut found: Vec<(&mut Value, Profile)> = Vec::new();
    for item in items.iter_mut().filter(|i| i["kind"] == "folder") {
        let Some(name) = item["name"].as_str().map(str::to_string) else {
            continue;
        };
        let path = folder.child(&name);
        if let Some(p) = profiles.look(&path, || looks_like_a_profile(dir, &name, &path)) {
            found.push((item, p));
        }
    }
    let names = names_of(found.iter().filter_map(|(_, p)| p.sid.clone()).collect());
    for (item, p) in found {
        let account = p.sid.as_ref().and_then(|s| names.get(s)).cloned().flatten();
        item["profile"] = p.json(account.as_deref());
    }
}

// --------------------------------------------------------------------------- removing

/// The profile a call is about, if it is the one the technician saw and nothing speaks against removing it. It decides
/// by what it is given and touches nothing.
fn decide(
    path: &LocalPath,
    p: &RemoveProfileParams,
    expect: &Expect,
    profiles: &Profiles,
    remains: impl FnOnce() -> bool,
) -> Result<Profile, Problem> {
    let Some(found) = profiles.look(path, remains) else {
        return Err(Problem::Refused(format!("{} is not a user's profile", path.display())));
    };
    if expect.kind.as_deref() != Some("folder") {
        return Err(Problem::Failed(
            "removing a profile expects a folder; nothing was changed".into(),
        ));
    }
    if let Some(why) = found.why {
        return Err(Problem::Refused(format!("{} is not removed: {why}", path.display())));
    }
    if found.sid != p.sid || found.last_used.and_then(exact_time) != p.last_used {
        return Err(Problem::Stale(
            json!({ "exists": true, "kind": "folder", "profile": found.json(None) }),
        ));
    }
    Ok(found)
}

/// `files.remove_profile`: removes a user's profile from Windows, and deletes its folder.
pub fn remove(asked: &LocalPath, p: &RemoveProfileParams, expect: &Expect, job: &Job) -> Result<Value, Problem> {
    let parent = open_parent(asked)?;
    let name = asked
        .name()
        .ok_or_else(|| Problem::Refused("a drive is not a profile".into()))?;
    let _privileges = Privileges::on().map_err(|e| {
        Problem::Failed(format!(
            "the agent did not get the rights it needs ({e}); nothing was changed"
        ))
    })?;
    let Some((held, info)) = open_for_change_with(&parent, name, asked, FILE_OPEN_FOR_BACKUP_INTENT)? else {
        return Err(Problem::Stale(actual_json(None, None)));
    };
    if info.link() || !info.directory {
        return Err(Problem::Stale(actual_json(Some(&info.facts()), None)));
    }
    // Whose it is goes by the name the folder really has, not by a short one or another way to it.
    let path = final_path(&held).ok_or_else(|| {
        Problem::Failed(format!(
            "{}: Windows does not say the folder's full name",
            asked.display()
        ))
    })?;
    let name = path.name().unwrap_or_default().to_string();
    let profiles = Profiles::read().map_err(|e| {
        Problem::Failed(format!(
            "the profiles of this device cannot be read ({e}); nothing was changed"
        ))
    })?;
    let profile = decide(&path, p, expect, &profiles, || {
        looks_like_a_profile(&parent, &name, &path)
    })?;
    if let Some(what) = agent_folder_in(&path) {
        return Err(Problem::Refused(format!(
            "{} holds {what}; nothing was changed",
            path.display()
        )));
    }
    let account = name_of(profile.sid.as_deref());
    let mut result = remove_at(&parent, held, &path, || forget(&profile.keys), job);
    if let Ok(v) | Err(Problem::Partial(_, v)) = &mut result {
        v["sid"] = json!(profile.sid);
        v["account"] = json!(account);
    }
    result
}

/// Removes the profile folder at `path` (held as `held`, in `parent`). `forget` makes Windows forget the profile, once
/// nobody can use the folder anymore.
fn remove_at(
    parent: &File,
    held: File,
    path: &LocalPath,
    forget: impl FnOnce() -> Result<(), String>,
    job: &Job,
) -> Result<Value, Problem> {
    let name = path.name().unwrap_or_default();
    let canceled_in_time = || Problem::Failed("canceled before anything was changed".into());
    if job.canceled() {
        return Err(canceled_in_time());
    }
    job.phase("removing the profile");
    let now_named = if is_removed(name) {
        name.to_string()
    } else {
        let id = uuid::Uuid::new_v4().as_simple().to_string();
        let to = format!("{name}{REMOVED}{}", &id[..8]);
        rename_in_time(&held, None, &to, RENAME_WITHIN, || job.canceled()).map_err(|e| {
            if job.canceled() {
                return canceled_in_time();
            }
            Problem::Failed(if is_open(&e) {
                format!(
                    "something in {} is open, so nothing was changed: the user or a program still uses it, or a scan is reading it",
                    path.display()
                )
            } else {
                format!("{}: {e}; nothing was changed", path.display())
            })
        })?;
        to
    };
    let at = path.parent().unwrap_or_else(|| path.clone()).child(&now_named);
    // The last moment to stop: from here on, the profile goes.
    let forgotten = if job.canceled() { None } else { Some(forget()) };
    if !matches!(forgotten, Some(Ok(()))) {
        let back = if at == *path {
            Ok(())
        } else {
            rename_in_time(&held, None, name, RENAME_WITHIN, || false)
        };
        let what = match forgotten {
            Some(Err(why)) => format!("Windows did not remove the profile ({why})"),
            _ => "canceled before the profile was removed".to_string(),
        };
        return Err(match back {
            Ok(()) if job.canceled() => canceled_in_time(),
            Ok(()) => Problem::Failed(format!("{what}; nothing was changed")),
            Err(e) => Problem::Failed(format!(
                "{what}, and its folder is now {}: its old name could not be given back ({e})",
                at.display()
            )),
        });
    }

    job.phase("deleting");
    let mut deleted = Tally::default();
    let mut canceled = false;
    let mut gone = false;
    let mut passes = PASSES;
    let mut r = Removal::default();
    // Again when something was in the way only for a moment, or a folder held more than one list.
    while !gone && !canceled {
        r = Removal {
            backup: true,
            waits: r.waits,
            ..Removal::default()
        };
        match open_folder_with(
            parent,
            &utf16(&now_named),
            &at,
            true,
            FILE_OPEN_FOR_BACKUP_INTENT,
            PATIENCE,
        ) {
            // Everything goes, credential stores included: they are this user's.
            Ok(dir) => canceled = delete_inside(dir, &at, job, &|_, _| None, &mut r),
            Err(p) => r.failed.note(&at, p.text()),
        }
        // A program that keeps adding files must not keep this going.
        passes -= u32::from(!r.more);
        let again = r.tally.items() > 0 && passes > 0;
        deleted.add_all(&r.tally);
        if canceled {
            break;
        }
        match r.waits.delete(&held) {
            Ok(()) => {
                deleted.folders += 1;
                gone = true;
            }
            Err(_) if again => {}
            Err(e) => {
                if r.failed.count + r.left.count == 0 {
                    r.failed.note(&at, e.to_string());
                }
                break;
            }
        }
    }
    if gone {
        r = Removal::default();
    }
    let result = json!({
        "path": path.display(),
        "deleted": deleted.json(),
        "failed": r.failed.json(),
        "failed_count": r.failed.count,
        "left": r.left.json(),
        "left_count": r.left.count,
        "left_behind": (!gone).then(|| at.display()),
        "canceled": canceled,
    });
    if gone {
        return Ok(result);
    }
    let rest = if canceled {
        "deleting its files was canceled".to_string()
    } else {
        let n = r.failed.count + r.left.count;
        let first = if r.failed.count > 0 {
            r.failed.first()
        } else {
            r.left.first()
        };
        format!("{n} items could not be deleted ({first})")
    };
    Err(Problem::Partial(
        format!(
            "the profile is removed from Windows, but {rest}; what is left is in {}",
            at.display()
        ),
        result,
    ))
}

/// Whether a profile's records are still what they were when it was decided to remove it: a user who signed in since has
/// changed them, or is about to.
fn unchanged(keys: &[(String, Record)]) -> Result<(), String> {
    for (key, was) in keys {
        if is_loaded(sid_of(key)) || Record::now(key).map_err(|e| e.to_string())?.as_ref() != Some(was) {
            return Err("the user signed in meanwhile".into());
        }
    }
    Ok(())
}

/// Makes Windows forget a profile, whose folder has another name by now.
fn forget(keys: &[(String, Record)]) -> Result<(), String> {
    unchanged(keys)?;
    let set_aside = |(key, _): &&(String, Record)| key.ends_with(".bak");
    // A record that was set aside first: Windows would take the user's other profile for it.
    for (key, was) in keys.iter().filter(set_aside) {
        remove_record(key, was).map_err(|e| e.to_string())?;
    }
    for (key, was) in keys.iter().filter(|k| !set_aside(k)) {
        let guid = guid_of(key);
        let sid = wide(key);
        // SAFETY: the SID is NUL-terminated; the folder and the computer are left to Windows.
        let ok = unsafe { DeleteProfileW(sid.as_ptr(), null(), null()) } != 0;
        let error = io::Error::last_os_error();
        // Without its folder, Windows may leave the record.
        if recorded(key) {
            if !ok && !matches!(error.raw_os_error(), Some(2 | 3)) {
                return Err(error.to_string());
            }
            remove_record(key, was).map_err(|e| e.to_string())?;
        }
        if let Some(guid) = guid {
            forget_guid(&guid, key);
        }
    }
    Ok(())
}

/// A domain account's profile is also listed by the account's GUID.
fn guid_of(key: &str) -> Option<String> {
    let k = profile_list(KEY_READ)
        .ok()?
        .open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    let guid: String = k.get_value("Guid").ok()?;
    is_guid(&guid).then_some(guid)
}

/// `{8-4-4-4-12}`, in hex digits.
fn is_guid(text: &str) -> bool {
    let Some(inner) = text.strip_prefix('{').and_then(|t| t.strip_suffix('}')) else {
        return false;
    };
    inner.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && inner.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

/// Removes that entry, if it is there and still about this user. It does no harm when it stays.
fn forget_guid(guid: &str, sid: &str) {
    let path = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileGuid\{guid}");
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let theirs = root
        .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>("SidString"));
    if theirs.is_ok_and(|s| s == sid) {
        if let Err(e) = root.delete_subkey_with_flags(&path, KEY_WOW64_64KEY) {
            log::warn!(target: "ghost", "the profile entry {guid} of a removed profile stays: {e}");
        }
    }
}

/// Whether Windows still has a record of a profile (or does not say).
fn recorded(key: &str) -> bool {
    !matches!(profile_list(KEY_READ).and_then(|l| l.open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)),
        Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Deletes a record that is still the one it `was`. Another one is of the profile that the user got by signing in just
/// now, and stays.
fn remove_record(key: &str, was: &Record) -> io::Result<()> {
    if !UserContext::sid_is_valid(sid_of(key)) {
        return Err(io::Error::other("not a user's record"));
    }
    if is_loaded(sid_of(key)) || Record::now(key)?.is_some_and(|r| r != *was) {
        log::info!(target: "ghost", "the user of a removed profile signed in again: their new record stays");
        return Ok(());
    }
    match profile_list(KEY_ALL_ACCESS)?.delete_subkey_all(key) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn RtlAdjustPrivilege(privilege: u32, enable: u8, current_thread: u8, was_enabled: *mut u8) -> i32;
}

/// The privileges that removing a profile needs (take ownership, backup, restore), on while this lives. They are this
/// thread's alone, on a copy of the process's token, so they neither help nor hinder what else the agent does.
struct Privileges(PhantomData<*const ()>);

impl Privileges {
    fn on() -> io::Result<Privileges> {
        // SAFETY: gives this thread a copy of the process's token, which `drop` takes back.
        if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let on = Privileges(PhantomData);
        for p in [9, 17, 18] {
            let mut was = 0u8;
            // SAFETY: changes this thread's token; the output is a local. Without a privilege, what needs it fails.
            unsafe { RtlAdjustPrivilege(p, 1, 1, &mut was) };
        }
        Ok(on)
    }
}

impl Drop for Privileges {
    fn drop(&mut self) {
        // SAFETY: back to the process's own token, on the thread that left it (this type stays on its thread).
        if unsafe { RevertToSelf() } == 0 {
            log::error!(target: "ghost", "a thread kept the rights for removing profiles: {}", io::Error::last_os_error());
        }
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
