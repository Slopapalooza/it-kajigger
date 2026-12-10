//! Finding and ending processes by account (lease closure, design 7.3 step 6).
//!
//! OWNER: identity subagent B. `CreateToolhelp32Snapshot` (or `EnumProcesses`), `OpenProcess` with
//! `PROCESS_QUERY_LIMITED_INFORMATION`, `OpenProcessToken(TOKEN_QUERY)`, `TerminateProcess`. Enables
//! `SeDebugPrivilege` first when the process holds it, so a process that changed its own DACL is still reached.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, FILETIME, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, ReOpenFile, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_OPENED,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSEnumerateProcessesExW, WTSFreeMemoryExW, WTSTypeProcessInfoLevel1, WTS_PROCESS_INFO_EXW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, PROCESS_NAME_FORMAT, PROCESS_NAME_NATIVE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

use super::launch::{image_of, windows_dir};
use super::token::{enable_privilege, is_service_account_sid, sid_to_string, token_user_sid};
use super::{err, Handle};
use crate::evidence::FileIdentity;

/// `WTS_ANY_SESSION`.
const WTS_ANY_SESSION: u32 = 0xFFFF_FFFE;
/// How long [`kill_user`] waits for terminated processes to exit.
const EXIT_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub session_id: u32,
    /// `None` when the token could not be read.
    pub user_sid: Option<String>,
    /// The user Windows reports for the process (`WTSEnumerateProcessesExW`): the fallback when the token cannot be
    /// read, as [`account_running`] and [`kill_user`] use it (W3V2-L4).
    pub reported_sid: Option<String>,
    /// Creation time (FILETIME as a number), 0 when it could not be read.
    pub created_at: u64,
    pub image: Option<PathBuf>,
}

/// Whose a listed process is, as far as can be told (W3V2-L4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// It runs as the account: by its token user, or, when the token cannot be read, by the user Windows reports.
    Account,
    /// Another user, PID 0 or 4, or a process in session 0 with no user either way (the kernel's own processes; a
    /// process of the account does not start in session 0 unless something with SYSTEM rights put it there).
    Other,
    /// No user either way, outside session 0 (or in a session that could not be read): it may be the account's.
    Untold,
}

impl ProcInfo {
    /// Whose this process is, for the account `sid`.
    pub fn owner(&self, sid: &str) -> Owner {
        owner_of(
            self.pid,
            self.user_sid.as_deref().or(self.reported_sid.as_deref()),
            self.session_id,
            sid,
        )
    }
}

/// [`ProcInfo::owner`], pure: `user` is the token user, else the reported one; `session` is `u32::MAX` when it could
/// not be read. The same rule as [`account_running`].
pub fn owner_of(pid: u32, user: Option<&str>, session: u32, sid: &str) -> Owner {
    match user {
        Some(u) if u.eq_ignore_ascii_case(sid) => Owner::Account,
        Some(_) => Owner::Other,
        None if pid == 0 || pid == 4 || session == 0 => Owner::Other,
        None => Owner::Untold,
    }
}

/// Whether process `pid` still runs. A process that exists but cannot be opened counts as running. Read-only.
pub fn is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: plain call; the handle is owned by `Handle`.
    let h = Handle(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) });
    if !h.is_valid() {
        return io::Error::last_os_error().raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32);
    }
    // SAFETY: `h` is a valid process handle with SYNCHRONIZE access.
    unsafe { WaitForSingleObject(h.raw(), 0) != WAIT_OBJECT_0 }
}

/// Every process with what could be read about it. Read-only (it enables `SeDebugPrivilege` in the broker's own
/// token, as [`account_running`] does). `session_id` is `u32::MAX` when it cannot be read. A process that ended
/// between the snapshot and its turn is left out ([`listed`]).
pub fn list() -> io::Result<Vec<ProcInfo>> {
    let _ = enable_privilege("SeDebugPrivilege");
    let reported = reported_users();
    Ok(snapshot_pids()?
        .into_iter()
        .filter_map(|pid| listed(pid, &reported))
        .collect())
}

/// One process of [`list`], with the user Windows reported for it (`reported`). `None` when it is gone by the time
/// it is opened (W3V4-M1), as [`account_running`] skips it: a process that ended is not one that still runs, needs
/// no ending, and is not the account at work. Listing it with no creation time and the user reported a moment
/// earlier made an approved program's helper that ended during the listing read as an older process of the
/// account (a false mismatch), and one with no user either way read as the account's (`Untold`). A process that
/// exists but cannot be opened is still listed, with what could be read, so nothing fails open. PID 0 (the idle
/// process) can never be opened and stays listed.
fn listed(pid: u32, reported: &HashMap<u32, Option<String>>) -> Option<ProcInfo> {
    let process = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Err(e) if pid != 0 && gone(&e) => return None,
        other => other.ok(),
    };
    Some(ProcInfo {
        pid,
        session_id: session_of(pid).unwrap_or(u32::MAX),
        user_sid: process.as_ref().and_then(|h| process_user(h.raw())),
        reported_sid: reported.get(&pid).cloned().flatten(),
        created_at: process.as_ref().and_then(|h| creation_time(h.raw())).unwrap_or(0),
        image: process.as_ref().and_then(|h| image_of(h.raw())),
    })
}

/// The creation time of an open process (`GetProcessTimes`, FILETIME as a number). Readable after the process ended,
/// while a handle is open.
fn creation_time(process: HANDLE) -> Option<u64> {
    // SAFETY: zero is a valid bit pattern for these plain-data structs.
    let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
        unsafe { std::mem::zeroed() };
    // SAFETY: four out values of the right type; the handle needs PROCESS_QUERY_LIMITED_INFORMATION.
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return None;
    }
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Whether any process runs as `sid`: by its token user, or, for a process whose token cannot be read, by the user
/// Windows reports for it. `None` when that cannot be told: the list cannot be read, or a process outside session 0
/// names no user either way. Read-only (it enables `SeDebugPrivilege` in the broker's own token, as `kill_user` does).
pub fn account_running(sid: &str) -> Option<bool> {
    let _ = enable_privilege("SeDebugPrivilege");
    // SAFETY: plain call.
    let own = unsafe { GetCurrentProcessId() };
    let reported = reported_users();
    let mut unknown = false;
    for pid in snapshot_pids().ok()? {
        if pid == 0 || pid == 4 || pid == own {
            continue;
        }
        let process = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
            Err(e) if gone(&e) => continue,
            other => other.ok(),
        };
        let user = process
            .as_ref()
            .and_then(|h| process_user(h.raw()))
            .or_else(|| reported.get(&pid).cloned().flatten());
        match owner_of(pid, user.as_deref(), session_of(pid).unwrap_or(u32::MAX), sid) {
            Owner::Account => return Some(true),
            Owner::Other => {}
            Owner::Untold => unknown = true,
        }
    }
    (!unknown).then_some(false)
}

#[derive(Debug, Clone, Default)]
pub struct KillReport {
    pub terminated: Vec<u32>,
    /// Processes of that user that could not be terminated.
    pub failed: Vec<u32>,
    /// Processes whose token could not be read and that Windows reports as another user's (not ruled out, but not
    /// the account's as far as Windows says).
    pub unknown: Vec<u32>,
    /// Processes outside session 0 (or in a session that could not be read) with no user either way: the token
    /// unreadable and no user reported ([`Owner::Untold`]). They may be the account's, so a closure that finds one
    /// cannot say the account's processes ended (W3V2-L4).
    pub untold: Vec<u32>,
}

/// Terminates every process whose token user is `sid`, waits up to 5 seconds for them to exit, and reports.
/// Processes whose token cannot be opened are listed in `untold` when no user is reported for them outside session
/// 0, and otherwise in `unknown` (excluding PIDs 0 and 4 and protected system processes whose image is under System32
/// and that run as SYSTEM/LocalService/NetworkService, which cannot be the account's).
///
/// The user is read from the same handle the process is terminated through, so a reused PID is never hit. For a
/// process whose token cannot be opened, the user Windows reports for it (`WTSEnumerateProcessesExW`) decides the
/// exclusions above; when that says it is the account's, it is listed in `failed`. A process still running after
/// the wait is listed in `failed`. Refuses the SIDs of SYSTEM, LocalService, and NetworkService. Never touches
/// PIDs 0 and 4 or this process.
pub fn kill_user(sid: &str) -> io::Result<KillReport> {
    if !crate::util::is_sid(sid) {
        return Err(err("refused: not a SID"));
    }
    if is_service_account_sid(sid) {
        return Err(err("refused: processes of a service account are never ended"));
    }
    let _ = enable_privilege("SeDebugPrivilege");
    // SAFETY: plain call.
    let own = unsafe { GetCurrentProcessId() };
    let system32 = windows_dir().join("System32");
    let reported = reported_users();
    let mut report = KillReport::default();
    let mut ending: Vec<(u32, Handle)> = Vec::new();

    for pid in snapshot_pids()? {
        if pid == 0 || pid == 4 || pid == own {
            continue;
        }
        let (process, can_terminate) = match open(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
        ) {
            Ok(h) => (Some(h), true),
            Err(e) if gone(&e) => continue,
            Err(_) => match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                Ok(h) => (Some(h), false),
                Err(e) if gone(&e) => continue,
                Err(_) => (None, false),
            },
        };
        let user = process.as_ref().and_then(|h| process_user(h.raw()));
        match (user, process) {
            (Some(user), Some(process)) => {
                if is_service_account_sid(&user) || user != sid {
                    continue;
                }
                // SAFETY: `process` was opened with PROCESS_TERMINATE when `can_terminate` is set.
                if can_terminate && unsafe { TerminateProcess(process.raw(), 1) } != 0 {
                    ending.push((pid, process));
                } else {
                    report.failed.push(pid);
                }
            }
            (_, process) => {
                let image = process.as_ref().and_then(|h| image_of(h.raw()));
                let wts = reported.get(&pid).and_then(|s| s.as_deref());
                match classify_unreadable(pid, wts, sid, image.as_deref(), session_of(pid), &system32) {
                    Unreadable::Excluded => {}
                    Unreadable::Target => report.failed.push(pid),
                    Unreadable::Unknown => report.unknown.push(pid),
                    Unreadable::Untold => report.untold.push(pid),
                }
            }
        }
    }

    let deadline = Instant::now() + EXIT_WAIT;
    for (pid, process) in ending {
        let ms = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
        // SAFETY: `process` was opened with SYNCHRONIZE.
        if unsafe { WaitForSingleObject(process.raw(), ms) } == WAIT_OBJECT_0 {
            report.terminated.push(pid);
        } else {
            report.failed.push(pid);
        }
    }
    Ok(report)
}

/// How long [`PendingHash::wait`] waits by default for an image's hash.
pub const IMAGE_HASH_LIMIT: Duration = Duration::from_secs(10);

/// A process's image file, identified from the process handle (section 11.5; prototype R2 rerun N1): what a native
/// lease compares with the file the broker held, and what a mismatch reports. Never found through a drive-letter
/// path: a drive letter can name different files in different logon sessions (a per-session `subst` or
/// `DefineDosDevice`), and a path read once can lead elsewhere a moment later (a renamed folder, a junction).
#[derive(Debug)]
pub struct ImageFile {
    /// The kernel's name of the image (`\Device\HarddiskVolume3\dir\app.exe`), the same in every logon session.
    pub nt_path: String,
    /// The opened file's own normalized NT path (`GetFinalPathNameByHandleW`, `FILE_NAME_NORMALIZED`: long names),
    /// formed as the held file's is, so the two compare (W3V2-M1). Through a hard link it is the link's path.
    pub normalized: String,
    /// Volume serial number and 128-bit file ID, read from the handle as the held file's are (`evidence`).
    pub identity: FileIdentity,
    /// The image, opened for attributes only.
    file: File,
}

impl ImageFile {
    /// Starts reading the SHA-256 of the file this handle names, through a reopen of the same handle for reading
    /// (`ReOpenFile`, never a path), on its own thread: someone holding an oplock on the file can delay the read but
    /// never the caller (see [`PendingHash::wait`]). Nobody may write the file while it is read.
    pub fn start_sha256(&self) -> io::Result<PendingHash> {
        let file = self.file.try_clone()?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new().name("image-hash".into()).spawn(move || {
            let _ = tx.send(hash_through(&file));
        })?;
        Ok(PendingHash(rx))
    }
}

/// A hash being read by [`ImageFile::start_sha256`].
#[derive(Debug)]
pub struct PendingHash(std::sync::mpsc::Receiver<io::Result<String>>);

impl PendingHash {
    /// The SHA-256 (lowercase hex), or `None` when the file could not be read whole within `limit` (the reading
    /// thread is then left to finish on its own).
    pub fn wait(self, limit: Duration) -> Option<String> {
        match self.0.recv_timeout(limit) {
            Ok(Ok(digest)) => Some(digest),
            Ok(Err(e)) => {
                log::warn!("an image's hash could not be read: {e}");
                None
            }
            Err(_) => {
                log::warn!("an image's hash was not read within {limit:?}");
                None
            }
        }
    }
}

/// Identifies a process's image from the process handle (needs `PROCESS_QUERY_LIMITED_INFORMATION`). Read-only.
///
/// The image's NT name (`QueryFullProcessImageNameW` with `PROCESS_NAME_NATIVE`) has no drive letter to resolve, and
/// stays readable after the process ended while a handle is open. It is the name the process started under: a
/// rename of the image or of a folder above it afterwards does not change it. Only a name on a local disk volume is
/// opened ([`is_local_disk_path`], W3V2-L1). It is opened through `\\?\GLOBALROOT` for attributes only, as itself when
/// the last component is a link; the opened file's own NT path (`GetFinalPathNameByHandleW`) must be that name,
/// ignoring case, either normalized or as opened. The opened form keeps an 8.3 short name the name was given with
/// (`C:\Users\JOHNDO~1\AppData\Local\Temp`, where installers start their elevated part). A junction along the path
/// usually changes both forms and is refused, but not always: in a folder marked case-sensitive, a junction `DIR` to
/// `dir` gives forms that differ from the name only by case, and they pass here. So this check never decides a
/// match: the caller compares the start name and the normalized path exactly with the held file's names
/// (`HeldFile::is`, W3V3-M1 and L2). A name whose image was renamed away and another file put in its place (a
/// rename, then a hard link) also opens that other file without complaint (W3V2-M1). The identity is the volume serial number and 128-bit file ID of that handle
/// (`FileIdInfo`).
pub fn image_identity(process: HANDLE) -> io::Result<ImageFile> {
    identify_nt_path(native_image_name(process)?)
}

/// Whether an NT name is on a local disk volume, `\Device\HarddiskVolumeN\...`, the only names the broker opens
/// (W3V2-L1): an image under a network redirector (`\Device\Mup`) or any other device is never opened as SYSTEM, so
/// the broker never authenticates to a name a decoy chose. A held file is always on a local fixed drive.
pub fn is_local_disk_path(nt_path: &str) -> bool {
    volume_tail(nt_path).is_some()
}

/// The part of a local disk NT name after its volume (`\dir\app.exe`), or `None` when it is not one.
fn volume_tail(nt_path: &str) -> Option<&str> {
    const PREFIX: &str = r"\Device\HarddiskVolume";
    let head = nt_path.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let rest = &nt_path[PREFIX.len()..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let tail = &rest[digits..];
    (digits > 0 && tail.len() > 1 && tail.starts_with('\\')).then_some(tail)
}

/// [`image_identity`] from an image's NT name on: also how the NT name a creation notice gave is checked against the
/// held file once the process is gone. A name that is not on a local disk volume is refused without opening it.
pub fn identify_nt_path(nt_path: String) -> io::Result<ImageFile> {
    if !is_local_disk_path(&nt_path) {
        return Err(err(format!(
            "the image is not on a local disk volume, so it is not opened ({})",
            crate::util::clean_text_max(&nt_path, 300)
        )));
    }
    let file = open_attributes(&nt_path)?;
    let normalized = crate::evidence::win::nt_path(&file)?;
    if !same_nt_path(&nt_path, &normalized) {
        let opened = opened_nt_path(&file)?;
        if !same_nt_path(&nt_path, &opened) {
            return Err(err(format!(
                "the image's path leads elsewhere now ({} is {})",
                crate::util::clean_text_max(&nt_path, 300),
                crate::util::clean_text_max(&normalized, 300)
            )));
        }
    }
    let identity = crate::evidence::win::file_facts(&file)?.identity;
    Ok(ImageFile {
        nt_path,
        normalized,
        identity,
        file,
    })
}

/// Whether a running image still has the name it started under (W3V2-M1, a second sign beside the path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrentName {
    /// `QueryFullProcessImageNameW` with flag 0 names the start name.
    Same,
    /// It names another file now: the image was renamed after it started, which no honest program does. Flag 0
    /// follows a rename of the image itself; tried here, it does not follow a rename of a folder above it, which the
    /// path comparison catches instead.
    Moved(String),
    /// The process has ended, and Windows no longer gives the name (tried here: `ERROR_GEN_FAILURE`). The path and
    /// the identity decide on their own.
    Ended,
}

/// `GetFinalPathNameByHandleW` with `FILE_NAME_OPENED | VOLUME_NAME_NT`: the file's NT path as it was opened, short
/// names kept, after any link along it was followed.
fn opened_nt_path(file: &File) -> io::Result<String> {
    let mut buffer = vec![0u16; 1100];
    loop {
        // SAFETY: the buffer is valid for its length and the handle for the life of `file`.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle() as HANDLE,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                FILE_NAME_OPENED | VOLUME_NAME_NT,
            )
        } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buffer.len() {
            return String::from_utf16(&buffer[..n]).map_err(|_| err("the path is not valid text"));
        }
        if n > 33_000 {
            return Err(err("the path is too long"));
        }
        buffer = vec![0u16; n + 1];
    }
}

/// What [`first_image`] found for a process the account started (section 11.5, decision 38 as revised).
#[derive(Debug)]
pub enum FirstImage {
    /// Identified through a handle to the process, running or already ended, with whether it still has its start
    /// name and the process's own creation time (FILETIME, read from the same handle).
    Identified(ImageFile, CurrentName, u64),
    /// Not asked to identify (no file was held, W3V2-L1): the kernel's name of the image, as text. Nothing was opened.
    Named(String),
    /// The process was there (a handle was had, or opening it was refused), but its image was not identified: not
    /// the account's, not on a local disk, its path leads elsewhere now, or something could not be read.
    Unidentified(io::Error),
    /// Gone before any handle: no process with that PID, the PID now belongs to a process created outside the
    /// notice's window ([`created_near`]), or no notice time was given.
    Gone,
}

/// Opens process `pid` and, when `identify`, identifies its image ([`first_image_of`]); a process that no longer
/// exists is [`FirstImage::Gone`]. `created_at` is the creation notice's `TIME_CREATED` (FILETIME; 0 when unknown,
/// which is gone). Read-only.
pub fn first_image(pid: u32, created_at: u64, sid: &str, identify: bool) -> FirstImage {
    match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(process) => first_image_of(process.raw(), created_at, sid, identify),
        Err(e) if gone(&e) => FirstImage::Gone,
        Err(e) => FirstImage::Unidentified(e),
    }
}

/// [`first_image`] without the tie by time: the process holding `pid` is identified whenever it was created. Only for
/// a notice whose tie failed with the wall clock changed near it, where the notice's `TIME_CREATED` and the process's
/// own creation time may lie on either side of the change (decision 80). The caller only asks whether the process is
/// the held file (untold) and judges anything else as gone, so this open never makes a match or a mismatch.
/// Read-only.
pub fn first_image_untied(pid: u32, sid: &str, identify: bool) -> FirstImage {
    match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(process) => identify_as(process.raw(), None, sid, identify),
        Err(e) if gone(&e) => FirstImage::Gone,
        Err(e) => FirstImage::Unidentified(e),
    }
}

/// How far after the creation notice's `TIME_CREATED` a process may have been created and still be the one the notice
/// was about (WS5 delta review D2, WS5b wiring review X1). `TIME_CREATED` is stamped at or after the real creation,
/// so this side only absorbs clock rounding. It is the side a reused process ID falls on (a later holder of the ID
/// was created after the noticed process), so it is kept small: a process that takes the ID within it still passes.
/// A starting value; the lab measures `TIME_CREATED` against the creation time on a busy device and sets it.
pub const NOTICE_AFTER_TOLERANCE: Duration = Duration::from_millis(100);

/// How far before the notice's `TIME_CREATED` a process may have been created and still be the one the notice was
/// about: the notice's stamp may lag the creation. Nothing that took the ID later can lie on this side, so it can be
/// generous. A starting value, for the lab like [`NOTICE_AFTER_TOLERANCE`].
pub const NOTICE_BEFORE_LIMIT: Duration = Duration::from_secs(10);

/// Whether a process created at `created` (FILETIME) is the one a notice stamped `notice` (FILETIME) was about (pure,
/// D2, X1): created at most [`NOTICE_AFTER_TOLERANCE`] after the notice's time and at most [`NOTICE_BEFORE_LIMIT`]
/// before it, both edges included. A notice time of 0 (unknown) matches nothing, and neither does a creation time of
/// 0. WS5b's canary applies the same rule to its own process, so a device whose stamps fall outside it refuses the
/// route instead of reading every first process as gone.
pub fn created_near(created: u64, notice: u64) -> bool {
    notice != 0
        && created != 0
        && created <= notice.saturating_add(filetime_ticks(NOTICE_AFTER_TOLERANCE))
        && notice.saturating_sub(created) <= filetime_ticks(NOTICE_BEFORE_LIMIT)
}

/// A duration in FILETIME ticks (100 ns).
fn filetime_ticks(d: Duration) -> u64 {
    u64::try_from(d.as_nanos() / 100).unwrap_or(u64::MAX)
}

/// Identifies the image of a process the caller holds a handle to (needs `PROCESS_QUERY_LIMITED_INFORMATION`), as
/// the first process of a creation notice stamped `created_at` (the notice's `TIME_CREATED`, a FILETIME). Its own
/// creation time must lie in the notice's window ([`created_near`]); otherwise the ID belongs to a later process now
/// and the notice's process is [`FirstImage::Gone`] (D2, X1). A `created_at` of 0
/// (unknown) is gone too: nothing ties the process to the notice, so it is never taken as the first.
///
/// It must also run as `sid`, by its token user read from the same handle; another user or one that cannot be read is
/// [`FirstImage::Unidentified`], which is a mismatch when a file was held (decision 66: the notice's stamp lags the
/// creation by up to about a second, so a later process that took the ID in that time still lies in the window).
/// Works after the process ended. Without `identify` only the kernel's name of the image is read
/// ([`FirstImage::Named`]); no file is opened.
pub fn first_image_of(process: HANDLE, created_at: u64, sid: &str, identify: bool) -> FirstImage {
    if created_at == 0 {
        return FirstImage::Gone;
    }
    identify_as(process, Some(created_at), sid, identify)
}

/// [`first_image_of`] after its notice-time check: tied to `notice` by [`created_near`] when given, not tied at all
/// when `None` ([`first_image_untied`]).
fn identify_as(process: HANDLE, notice: Option<u64>, sid: &str, identify: bool) -> FirstImage {
    let created = match creation_time(process) {
        Some(created) if notice.is_none_or(|n| created_near(created, n)) => created,
        Some(_) => return FirstImage::Gone,
        None => return FirstImage::Unidentified(err("the process's creation time cannot be read")),
    };
    match process_user(process) {
        Some(user) if user.eq_ignore_ascii_case(sid) => {}
        Some(_) => return FirstImage::Unidentified(err("the process does not run as the account")),
        None => return FirstImage::Unidentified(err("the process's user cannot be read")),
    }
    if !identify {
        return match native_image_name(process) {
            Ok(name) => FirstImage::Named(name),
            Err(e) => FirstImage::Unidentified(e),
        };
    }
    let image = match image_identity(process) {
        Ok(image) => image,
        Err(e) => return FirstImage::Unidentified(e),
    };
    match current_name(process, &image.nt_path) {
        Ok(current) => FirstImage::Identified(image, current, created),
        Err(e) => FirstImage::Unidentified(e),
    }
}

/// Whether the image still has its start name `start` (an NT name): `QueryFullProcessImageNameW` with flag 0 follows
/// a rename of the image file; [`CurrentName::Ended`] when it cannot say because the process has ended. A name that
/// cannot be read while the process runs is an error (fail closed).
fn current_name(process: HANDLE, start: &str) -> io::Result<CurrentName> {
    match image_name(process, 0) {
        Ok(now) if same_start_name(start, &now) => Ok(CurrentName::Same),
        Ok(now) => Ok(CurrentName::Moved(now)),
        Err(_) if has_ended(process) => Ok(CurrentName::Ended),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("the image's current name cannot be read: {e}"),
        )),
    }
}

/// Whether the image's current name (`now`, a Win32 name: `C:\dir\app.exe` or `\\?\Volume{...}\dir\app.exe`) names
/// the start name (`start`, `\Device\HarddiskVolumeN\dir\app.exe`): the same path after the volume, ignoring case
/// the way NTFS does. The volume itself cannot differ: a rename never leaves the volume. Both keep an 8.3 short name
/// the program was started with (tried here). Pure.
pub fn same_start_name(start: &str, now: &str) -> bool {
    let Some(start_tail) = volume_tail(start) else {
        return false;
    };
    let now = now.strip_prefix(r"\\?\").unwrap_or(now);
    let now_tail = match now.as_bytes() {
        [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic() => &now[2..],
        _ => match now.get(..7) {
            Some(v) if v.eq_ignore_ascii_case("Volume{") => match now.find('}') {
                Some(end) => &now[end + 1..],
                None => return false,
            },
            _ => return false,
        },
    };
    crate::evidence::parse::same_path(start_tail, now_tail)
}

/// Whether a process the caller holds a handle to has ended (`GetExitCodeProcess`). A process that exited with the
/// code 259 reads as running, so its name then counts as unreadable (fail closed).
fn has_ended(process: HANDLE) -> bool {
    let mut code = 0u32;
    // SAFETY: plain call with an out value; the handle needs PROCESS_QUERY_LIMITED_INFORMATION.
    unsafe { GetExitCodeProcess(process, &mut code) != 0 && code != STILL_ACTIVE as u32 }
}

/// `QueryFullProcessImageNameW` with `PROCESS_NAME_NATIVE`: `\Device\HarddiskVolume3\dir\app.exe`, the name the
/// process started under.
fn native_image_name(process: HANDLE) -> io::Result<String> {
    image_name(process, PROCESS_NAME_NATIVE)
}

/// `QueryFullProcessImageNameW` with `flags`.
fn image_name(process: HANDLE, flags: PROCESS_NAME_FORMAT) -> io::Result<String> {
    let mut buffer = vec![0u16; 32_768];
    let mut len = buffer.len() as u32;
    // SAFETY: the buffer is as long as `len` says.
    if unsafe { QueryFullProcessImageNameW(process, flags, buffer.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    String::from_utf16(&buffer[..len as usize]).map_err(|_| err("the image's name is not valid text"))
}

/// Opens an NT name through `\\?\GLOBALROOT` for attributes only (which waits on no one's oplock), as itself when
/// the last component is a link.
fn open_attributes(nt_path: &str) -> io::Result<File> {
    let wide: Vec<u16> = format!(r"\\?\GLOBALROOT{nt_path}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: plain CreateFileW call with a NUL-terminated name; the handle is owned by `File` below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle that `File` now owns and closes.
    Ok(unsafe { File::from_raw_handle(handle as _) })
}

/// Reads the SHA-256 of the file `file` names through a reopen of that handle for reading, sharing read only.
fn hash_through(file: &File) -> io::Result<String> {
    // SAFETY: plain call on a handle `file` owns; the new handle is owned by `File` below.
    let handle = unsafe { ReOpenFile(file.as_raw_handle() as HANDLE, GENERIC_READ, FILE_SHARE_READ, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle that `File` now owns and closes.
    let reopened = unsafe { File::from_raw_handle(handle as _) };
    let size = crate::evidence::win::file_facts(&reopened)?.size;
    crate::evidence::win::hash_file(&reopened, size).map(|(digest, _)| crate::util::hex(&digest))
}

/// Whether the opened file's NT path is the queried one: the same length, one character at a time ignoring case the
/// way NTFS does.
fn same_nt_path(queried: &str, final_path: &str) -> bool {
    crate::evidence::parse::same_path(queried, final_path)
}

/// PIDs whose token user is `sid`. Read-only.
#[allow(dead_code)] // Used by lab tests or kept for later callers.
pub fn of_user(sid: &str) -> io::Result<Vec<u32>> {
    Ok(list()?
        .into_iter()
        .filter(|p| p.user_sid.as_deref() == Some(sid))
        .map(|p| p.pid)
        .collect())
}

/// Ends every process whose image is exactly `image` (case-insensitive path comparison), for example the per-session
/// UI before uninstall removes its program. The image is read from the same handle the process is ended through.
/// Returns how many were ended. Never touches PIDs 0 and 4 or this process.
pub fn kill_image(image: &Path) -> io::Result<usize> {
    kill_images_where(|i| same_path(i, image))
}

/// Ends every process whose image path `pick` accepts (see [`kill_image`]). Returns how many were ended. Never
/// touches PIDs 0 and 4 or this process.
pub fn kill_images_where(pick: impl Fn(&Path) -> bool) -> io::Result<usize> {
    // SAFETY: plain call.
    let own = unsafe { GetCurrentProcessId() };
    let mut ended = 0;
    for pid in snapshot_pids()? {
        if pid == 0 || pid == 4 || pid == own {
            continue;
        }
        let Ok(process) = open(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
        ) else {
            continue;
        };
        if !image_of(process.raw()).is_some_and(|i| pick(&i)) {
            continue;
        }
        // SAFETY: `process` was opened with PROCESS_TERMINATE and SYNCHRONIZE.
        unsafe {
            if TerminateProcess(process.raw(), 0) != 0 {
                WaitForSingleObject(process.raw(), 5_000);
                ended += 1;
            }
        }
    }
    Ok(ended)
}

/// Whether a process with exactly this image path runs in `session_id` (case-insensitive path comparison).
/// Read-only.
pub fn image_running_in_session(image: &Path, session_id: u32) -> bool {
    let Ok(all) = list() else { return false };
    all.iter()
        .any(|p| p.session_id == session_id && p.image.as_deref().is_some_and(|i| same_path(i, image)))
}

// ------------------------------------------------------------------ helpers

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unreadable {
    /// Cannot be the account's (PID 0 or 4, or a system process of a service account under System32).
    Excluded,
    /// Windows reports it as the account's.
    Target,
    /// Windows reports another user (or a service account running something outside System32): not ruled out.
    Unknown,
    /// No user reported, outside session 0 or in a session that could not be read: it may be the account's
    /// ([`Owner::Untold`], W3V2-L4).
    Untold,
}

/// What to make of a process whose token could not be read, from the user Windows reports for it.
fn classify_unreadable(
    pid: u32,
    reported_user: Option<&str>,
    target: &str,
    image: Option<&Path>,
    session: Option<u32>,
    system32: &Path,
) -> Unreadable {
    if pid == 0 || pid == 4 {
        return Unreadable::Excluded;
    }
    match reported_user {
        Some(u) if u.eq_ignore_ascii_case(target) => Unreadable::Target,
        Some(u) if is_service_account_sid(u) => {
            let system_image = match image {
                Some(i) => is_under(i, system32),
                // Minimal system processes (Registry, Memory Compression, Secure System) have no image path.
                None => session == Some(0),
            };
            if system_image {
                Unreadable::Excluded
            } else {
                Unreadable::Unknown
            }
        }
        Some(_) => Unreadable::Unknown,
        None if session == Some(0) => Unreadable::Unknown,
        None => Unreadable::Untold,
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// `path` lies inside `dir` (case-insensitive, whole components).
fn is_under(path: &Path, dir: &Path) -> bool {
    let p = path.to_string_lossy().to_lowercase();
    let d = dir.to_string_lossy().to_lowercase();
    let d = d.trim_end_matches('\\');
    p.strip_prefix(d)
        .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1 && !rest.contains(r"\..\"))
}

/// The process has exited (or the PID is no longer used).
fn gone(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32)
}

fn open(pid: u32, access: u32) -> io::Result<Handle> {
    // SAFETY: the handle is checked and owned right after.
    let h = Handle(unsafe { OpenProcess(access, 0, pid) });
    if h.is_valid() {
        Ok(h)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The token user of an open process (needs `PROCESS_QUERY_LIMITED_INFORMATION`).
fn process_user(process: HANDLE) -> Option<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` is wrapped right after.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = Handle(token);
    token_user_sid(token.raw()).ok()
}

fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: plain out value.
    (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session)
}

fn snapshot_pids() -> io::Result<Vec<u32>> {
    // SAFETY: the handle is checked and owned right after.
    let snapshot = Handle::checked(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut out = Vec::new();
    // SAFETY: `entry` has its size set, as both calls require.
    let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
    while more {
        out.push(entry.th32ProcessID);
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
    }
    if out.is_empty() {
        return Err(err("the process list is empty"));
    }
    Ok(out)
}

/// The user Windows reports for each process (`WTSEnumerateProcessesExW` level 1), best effort.
fn reported_users() -> HashMap<u32, Option<String>> {
    let mut out = HashMap::new();
    let mut level = 1u32;
    let mut buffer: *mut u16 = null_mut();
    let mut count = 0u32;
    // SAFETY: on success `buffer` holds `count` WTS_PROCESS_INFO_EXW entries, freed below with WTSFreeMemoryExW.
    unsafe {
        if WTSEnumerateProcessesExW(null_mut(), &mut level, WTS_ANY_SESSION, &mut buffer, &mut count) == 0 {
            return out;
        }
        for p in std::slice::from_raw_parts(buffer as *const WTS_PROCESS_INFO_EXW, count as usize) {
            out.insert(p.ProcessId, sid_to_string(p.pUserSid).ok());
        }
        WTSFreeMemoryExW(WTSTypeProcessInfoLevel1, buffer as *const c_void, count);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_processes() {
        // Read-only.
        assert!(is_running(std::process::id()));
        assert!(!is_running(0));
        assert!(!is_running(0xFFFF_FFF0));
    }

    const T: &str = "S-1-5-21-1-2-3-1001";

    /// W3V4-M1: a process that ended before it is opened is not listed. Not with the user Windows reported for it a
    /// moment earlier (an approved program's helper that ended during the listing, which read as an older process of
    /// the account), and not with no user either way (which read as `Untold`, the account's). A running process is
    /// listed with its creation time, and the idle process stays listed. Starts `cmd.exe /c exit` and nothing else.
    /// Tests that list processes run alongside, and each listing holds every process open for a moment, which keeps
    /// an ended process's object (and its creation time) a little longer: this waits until no handle holds it.
    #[test]
    fn a_process_gone_when_opened_is_not_listed() {
        let mut child = std::process::Command::new(windows_dir().join(r"System32\cmd.exe"))
            .args(["/d", "/c", "exit"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let created = creation_time(child.as_raw_handle() as HANDLE).unwrap();
        child.wait().unwrap();
        // The last handle closes: the process is gone.
        drop(child);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        for reported in [
            HashMap::from([(pid, Some(T.to_string()))]),
            HashMap::from([(pid, None)]),
            HashMap::new(),
        ] {
            loop {
                match listed(pid, &reported) {
                    None => break,
                    // Never listed without its creation time.
                    Some(p) if p.created_at == 0 => panic!("{p:?}"),
                    // Still held open elsewhere: it exists, with its own time; wait for the handle to close.
                    Some(p) if p.created_at == created => {
                        assert!(std::time::Instant::now() < deadline, "still held open: {p:?}");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // The ID already reused: another process, created at another time.
                    Some(_) => break,
                }
            }
        }
        let me = listed(std::process::id(), &HashMap::new()).unwrap();
        assert_ne!(me.created_at, 0);
        assert!(me.user_sid.is_some());
        assert!(listed(0, &HashMap::new()).is_some(), "the idle process");
    }

    #[test]
    fn unreadable_processes() {
        let s32 = Path::new(r"C:\Windows\System32");
        let svc = Some(Path::new(r"C:\Windows\System32\svchost.exe"));
        assert_eq!(
            classify_unreadable(4, None, T, None, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(0, None, T, None, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(900, Some("S-1-5-18"), T, svc, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(900, Some("S-1-5-19"), T, svc, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(900, Some("S-1-5-20"), T, svc, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(120, Some("S-1-5-18"), T, None, Some(0), s32),
            Unreadable::Excluded
        );
        assert_eq!(
            classify_unreadable(120, Some("S-1-5-18"), T, None, Some(2), s32),
            Unreadable::Unknown
        );
        let elsewhere = Some(Path::new(r"C:\Users\x\AppData\evil.exe"));
        assert_eq!(
            classify_unreadable(900, Some("S-1-5-18"), T, elsewhere, Some(0), s32),
            Unreadable::Unknown
        );
        assert_eq!(
            classify_unreadable(900, Some(T), T, svc, Some(1), s32),
            Unreadable::Target
        );
        assert_eq!(
            classify_unreadable(900, Some("S-1-5-21-1-2-3-1002"), T, svc, Some(1), s32),
            Unreadable::Unknown
        );
        assert_eq!(
            classify_unreadable(900, None, T, svc, Some(0), s32),
            Unreadable::Unknown
        );
        // W3V2-L4: no user either way outside session 0, or in a session that could not be read, may be the account's.
        assert_eq!(classify_unreadable(900, None, T, svc, Some(1), s32), Unreadable::Untold);
        assert_eq!(classify_unreadable(900, None, T, None, None, s32), Unreadable::Untold);
        assert_eq!(classify_unreadable(4, None, T, None, None, s32), Unreadable::Excluded);
    }

    /// W3V2-L4: a listed process is the account's by its token user, else by the user Windows reports; with no user
    /// either way it may be the account's outside session 0, and is not in session 0 or as PID 0 or 4.
    #[test]
    fn whose_a_listed_process_is() {
        let p = |user: Option<&str>, reported: Option<&str>, session: u32| ProcInfo {
            pid: 900,
            session_id: session,
            user_sid: user.map(str::to_string),
            reported_sid: reported.map(str::to_string),
            created_at: 0,
            image: None,
        };
        assert_eq!(p(Some(T), None, 1).owner(T), Owner::Account);
        assert_eq!(p(Some(&T.to_lowercase()), None, 1).owner(T), Owner::Account);
        assert_eq!(
            p(None, Some(T), 1).owner(T),
            Owner::Account,
            "the reported user is the fallback"
        );
        assert_eq!(p(Some("S-1-5-18"), Some(T), 1).owner(T), Owner::Other, "the token wins");
        assert_eq!(p(None, Some("S-1-5-21-9-9-9-1002"), 1).owner(T), Owner::Other);
        assert_eq!(p(None, None, 1).owner(T), Owner::Untold);
        assert_eq!(
            p(None, None, u32::MAX).owner(T),
            Owner::Untold,
            "a session that cannot be read"
        );
        assert_eq!(p(None, None, 0).owner(T), Owner::Other, "session 0");
        assert_eq!(owner_of(4, None, 1, T), Owner::Other);
        assert_eq!(owner_of(0, None, u32::MAX, T), Owner::Other);
    }

    #[test]
    fn paths() {
        let s32 = Path::new(r"C:\Windows\System32");
        assert!(is_under(Path::new(r"c:\windows\system32\csrss.exe"), s32));
        assert!(!is_under(Path::new(r"C:\Windows\System32evil\x.exe"), s32));
        assert!(!is_under(Path::new(r"C:\Windows\System32\..\Temp\x.exe"), s32));
        assert!(!is_under(Path::new(r"C:\Windows\System32"), s32));
        assert!(same_path(
            Path::new(r"C:\Windows\NOTEPAD.EXE"),
            Path::new(r"c:\windows\notepad.exe")
        ));
        assert!(!same_path(
            Path::new(r"C:\Windows\notepad.exe"),
            Path::new(r"C:\Windows\notepad.exe2")
        ));
    }

    #[test]
    fn read_only_listing() {
        // Read-only: lists processes and finds this test process with its own user and session.
        let me = std::process::id();
        let all = list().unwrap();
        let mine = all.iter().find(|p| p.pid == me).unwrap();
        let sid = mine.user_sid.clone().unwrap();
        assert!(of_user(&sid).unwrap().contains(&me));
        let image = mine.image.clone().unwrap();
        assert!(image_running_in_session(&image, mine.session_id));
        assert!(!image_running_in_session(
            Path::new(r"C:\no\such\program.exe"),
            mine.session_id
        ));
        assert!(!reported_users().is_empty());
    }

    /// Prototype R2 rerun N1: the image is identified from the process handle (its NT name, opened through
    /// GLOBALROOT), and the identity is the one the evidence code reads for the same file. Read-only: this test
    /// process's own image.
    #[test]
    fn the_identity_comes_from_the_process_handle() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: the pseudo-handle needs no closing and is valid for this process.
        let image = image_identity(unsafe { GetCurrentProcess() }).unwrap();
        assert!(image.nt_path.starts_with(r"\Device\"), "{}", image.nt_path);
        let exe = File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(image.identity, crate::evidence::win::file_facts(&exe).unwrap().identity);
        assert!(same_nt_path(
            &image.nt_path,
            &crate::evidence::win::nt_path(&exe).unwrap()
        ));
        // The normalized path is formed as the held file's is.
        assert_eq!(image.normalized, crate::evidence::win::nt_path(&exe).unwrap());
        // The hash is read through the image's handle and is the file's.
        let size = crate::evidence::win::file_facts(&exe).unwrap().size;
        let expected = crate::util::hex(&crate::evidence::win::hash_file(&exe, size).unwrap().0);
        assert_eq!(
            image.start_sha256().unwrap().wait(Duration::from_secs(60)),
            Some(expected)
        );
        // By PID and creation time, only as the process's own user.
        let me = std::process::id();
        let mine = list().unwrap().into_iter().find(|p| p.pid == me).unwrap();
        let sid = mine.user_sid.unwrap();
        // SAFETY: the pseudo-handle needs no closing and is valid for this process.
        let created_at = creation_time(unsafe { GetCurrentProcess() }).unwrap();
        assert_ne!(created_at, 0);
        // Running, under its start name.
        let identified = |found: FirstImage| match found {
            FirstImage::Identified(i, CurrentName::Same, _) => Some(i.identity),
            _ => None,
        };
        assert_eq!(
            identified(first_image(me, created_at, &sid, true)),
            Some(image.identity)
        );
        assert_eq!(
            identified(first_image(me, created_at, &sid.to_ascii_lowercase(), true)),
            Some(image.identity)
        );
        // Not asked to identify: the kernel's name only.
        match first_image(me, created_at, &sid, false) {
            FirstImage::Named(name) => assert_eq!(name, image.nt_path),
            other => panic!("expected the name only: {other:?}"),
        }
        // Another user, with the creation time given: there but not the account's.
        assert!(matches!(
            first_image(me, created_at, "S-1-5-21-1-2-3-1001", true),
            FirstImage::Unidentified(_)
        ));
        // D2 and X1: this process is the notice's when it was created at most the after-tolerance after the notice's
        // time or at most the before-limit before it; outside, the ID is another process's now (PID reuse) and the
        // notice's process is gone. An unknown notice time is gone, whoever runs it.
        let after = filetime_ticks(NOTICE_AFTER_TOLERANCE);
        let before = filetime_ticks(NOTICE_BEFORE_LIMIT);
        for near in [created_at - after, created_at, created_at + before] {
            assert_eq!(identified(first_image(me, near, &sid, true)), Some(image.identity));
        }
        for far in [created_at - after - 1, created_at + before + 1] {
            assert!(matches!(first_image(me, far, &sid, true), FirstImage::Gone));
        }
        // Decision 77: untied, the process holding the ID is identified whenever it was created, with its own time
        // for the caller to tie; another user is still not the account's, and an ID nobody holds is gone.
        match first_image_untied(me, &sid, true) {
            FirstImage::Identified(i, CurrentName::Same, created) => {
                assert_eq!((i.identity, created), (image.identity, created_at));
                assert!(
                    !created_near(created, created_at + before + 1),
                    "the caller sees it is untied"
                );
            }
            other => panic!("not identified untied: {other:?}"),
        }
        assert!(matches!(
            first_image_untied(me, "S-1-5-21-1-2-3-1001", true),
            FirstImage::Unidentified(_)
        ));
        assert!(matches!(first_image_untied(0xFFFF_FFF0, &sid, true), FirstImage::Gone));
        match first_image(me, created_at, &sid, true) {
            FirstImage::Identified(_, _, created) => assert_eq!(created, created_at, "its own creation time"),
            other => panic!("not identified: {other:?}"),
        }
        assert!(matches!(first_image(me, 0, &sid, true), FirstImage::Gone));
        assert!(matches!(
            first_image(me, 0, "S-1-5-21-1-2-3-1001", true),
            FirstImage::Gone
        ));
        assert!(matches!(
            first_image(0xFFFF_FFF0, created_at, &sid, true),
            FirstImage::Gone
        ));
    }

    /// Decision 66: the process at a held ID is identified only when it runs as the lease's account. This process,
    /// created inside the notice's window, stands for a later process of another user that took the ID before the
    /// notice's stamp: against another account's SID it is unidentified at every notice time in the window, whether
    /// identifying or not, which is a mismatch when a file was held
    /// (`sidlease::tests::a_first_process_there_but_unidentified_is_a_mismatch`); against its own user's SID it is
    /// identified at the same times.
    #[test]
    fn another_users_process_at_the_notices_id_is_never_identified() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let me = std::process::id();
        // SAFETY: the pseudo-handle needs no closing and is valid for this process.
        let sid = process_user(unsafe { GetCurrentProcess() }).unwrap();
        // SAFETY: as above.
        let created_at = creation_time(unsafe { GetCurrentProcess() }).unwrap();
        let other = "S-1-5-21-1-2-3-1001";
        assert!(!sid.eq_ignore_ascii_case(other));
        let after = filetime_ticks(NOTICE_AFTER_TOLERANCE);
        let before = filetime_ticks(NOTICE_BEFORE_LIMIT);
        // The notice's stamp up to the after-tolerance before this process's creation, or up to the before-limit
        // after it; the lab saw stamps 13 to 968 ms after the creation.
        let ms = |n: u64| n * 10_000;
        let notices = [
            created_at - after,
            created_at,
            created_at + ms(13),
            created_at + ms(968),
            created_at + before,
        ];
        for notice in notices {
            assert!(created_near(created_at, notice));
            for identify in [true, false] {
                assert!(
                    matches!(first_image(me, notice, other, identify), FirstImage::Unidentified(_)),
                    "another user's process, notice at {notice}, identify {identify}"
                );
            }
            match first_image(me, notice, &sid, true) {
                FirstImage::Identified(_, _, created) => assert_eq!(created, created_at),
                found => panic!("the account's own process, notice at {notice}: {found:?}"),
            }
            assert!(matches!(first_image(me, notice, &sid, false), FirstImage::Named(_)));
        }
    }

    /// D2 with X1: the notice's time ties a process to the notice one-sidedly. Created after the notice's time by up
    /// to 100 ms (the side a reused ID falls on), or before it by up to 10 s (the stamp lags the creation); both edges
    /// included, one tick beyond either is gone. An unknown time ties nothing.
    #[test]
    fn a_process_is_the_notices_only_within_its_window() {
        let after = filetime_ticks(NOTICE_AFTER_TOLERANCE);
        let before = filetime_ticks(NOTICE_BEFORE_LIMIT);
        assert_eq!(after, 1_000_000, "100 ms in FILETIME units");
        assert_eq!(before, 100_000_000, "10 s in FILETIME units");
        let notice = 133_000_000_000_000_000;
        assert!(created_near(notice, notice));
        assert!(
            created_near(notice + after, notice),
            "created the tolerance after the notice's time"
        );
        assert!(
            !created_near(notice + after + 1, notice),
            "a later process with the same ID"
        );
        assert!(created_near(notice - before, notice), "created the limit before it");
        assert!(!created_near(notice - before - 1, notice));
        assert!(
            created_near(notice - after - 1, notice),
            "the before side is the wide one"
        );
        assert!(!created_near(notice, 0), "no notice time");
        assert!(!created_near(0, notice), "no creation time");
        assert!(!created_near(0, 0));
    }

    /// Decision 38 as revised, case 1: a process that already ended is identified through a handle still open to it
    /// (its image name stays readable), by PID and creation time while the handle keeps it, and is gone once the last
    /// handle closes. Starts `cmd.exe /c exit` and nothing else.
    #[test]
    fn an_ended_process_is_identified_through_a_handle_held() {
        let mut child = std::process::Command::new(windows_dir().join(r"System32\cmd.exe"))
            .args(["/d", "/c", "exit"])
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let pid = child.id();
        let handle = child.as_raw_handle() as HANDLE;
        let created = creation_time(handle).unwrap();
        let sid = process_user(handle).unwrap();
        let cmd = File::open(windows_dir().join(r"System32\cmd.exe")).unwrap();
        let cmd_identity = crate::evidence::win::file_facts(&cmd).unwrap().identity;
        // SAFETY: `handle` is a valid process handle owned by `child`.
        assert_eq!(
            unsafe { WaitForSingleObject(handle, 0) },
            WAIT_OBJECT_0,
            "the process ended"
        );
        // Its current name is no longer given once it ended: the path and the identity decide.
        match first_image_of(handle, created, &sid, true) {
            FirstImage::Identified(i, CurrentName::Ended, _) => {
                assert_eq!(i.identity, cmd_identity);
                assert!(
                    i.nt_path.to_ascii_lowercase().ends_with(r"\windows\system32\cmd.exe"),
                    "{}",
                    i.nt_path
                );
            }
            other => panic!("an ended process held open was not identified: {other:?}"),
        }
        match first_image(pid, created, &sid, true) {
            FirstImage::Identified(i, _, _) => assert_eq!(i.identity, cmd_identity),
            other => panic!("an ended process held open was not identified by PID: {other:?}"),
        }
        // A notice stamped more than the after-tolerance before this process's creation: not its notice.
        let beyond = filetime_ticks(NOTICE_AFTER_TOLERANCE) + 1;
        assert!(matches!(
            first_image(pid, created - beyond, &sid, true),
            FirstImage::Gone
        ));
        drop(child);
        // Our last handle is closed: gone, or the PID already reused by a process created at another time. Programs
        // that open every process (security software, process monitors) can keep the ended one openable for a while
        // (nit 6 of the final verification of 6474a08), so wait for it with a deadline. What the code promises holds
        // throughout: while the process can still be opened it is this one, never another.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match first_image(pid, created, &sid, true) {
                FirstImage::Gone => break,
                FirstImage::Identified(i, _, at) => {
                    assert_eq!((i.identity, at), (cmd_identity, created), "still this process");
                }
                FirstImage::Unidentified(_) => {}
                FirstImage::Named(n) => panic!("asked to identify, it only named the image: {n}"),
            }
            if Instant::now() >= deadline {
                eprintln!("process {pid} is still held open by another program; gone was not seen");
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// W3V2-M1, as the verification reproduced it: a running program renames its own image and hard-links another
    /// file (the "approved" one, held open as the broker holds it) under its start name. Its start name then opens
    /// the other file, with that file's identity; what tells them apart is the normalized path (the link's own path,
    /// not the held file's) and the current name (the renamed file). A folder renamed and put back the same way keeps
    /// the current name but not the path. Changes only a scratch folder of its own under the temporary folder, and
    /// starts copies of `PING.EXE` against 127.0.0.1, ended and removed after.
    #[test]
    fn a_renamed_image_with_another_file_linked_in_its_place_is_told_apart() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = std::env::temp_dir().join(format!("kajigger-procs-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("held")).unwrap();
        std::fs::create_dir_all(base.join("decoy")).unwrap();
        std::fs::write(base.join("held").join("approved.exe"), b"the approved file").unwrap();
        let ping = windows_dir().join(r"System32\PING.EXE");
        std::fs::copy(&ping, base.join("decoy").join("app.exe")).unwrap();
        std::fs::create_dir_all(base.join("dir")).unwrap();
        std::fs::copy(&ping, base.join("dir").join("app2.exe")).unwrap();
        let start = |exe: PathBuf| {
            std::process::Command::new(exe)
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut file_swap = start(base.join("decoy").join("app.exe"));
        let mut dir_swap = start(base.join("dir").join("app2.exe"));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Held as the broker holds it: read sharing only.
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(base.join("held").join("approved.exe"))
                .unwrap();
            let held_nt = crate::evidence::win::nt_path(&held).unwrap();
            let held_identity = crate::evidence::win::file_facts(&held).unwrap().identity;
            // The image renamed, the held file linked under its start name.
            std::fs::rename(base.join("decoy").join("app.exe"), base.join("decoy").join("moved.exe")).unwrap();
            std::fs::hard_link(
                base.join("held").join("approved.exe"),
                base.join("decoy").join("app.exe"),
            )
            .unwrap();
            let handle = file_swap.as_raw_handle() as HANDLE;
            let sid = process_user(handle).unwrap();
            match first_image_of(handle, creation_time(handle).unwrap(), &sid, true) {
                FirstImage::Identified(i, current, _) => {
                    assert_eq!(i.identity, held_identity, "the swap passes on identity alone");
                    assert!(
                        !same_nt_path(&i.normalized, &held_nt),
                        "{} is the link, not the held file",
                        i.normalized
                    );
                    assert!(
                        matches!(&current, CurrentName::Moved(now) if now.to_ascii_lowercase().ends_with(r"\decoy\moved.exe")),
                        "{current:?}"
                    );
                    // Rule 3's exception opens the creation notice's name the same way (`identify_nt_path`) once the
                    // process is gone: the held file's identity again, and only the path tells it apart (W3V2-M1
                    // there too, `HeldFile::is`).
                    let by_name = identify_nt_path(i.nt_path.clone()).unwrap();
                    assert_eq!(by_name.identity, held_identity);
                    assert!(!same_nt_path(&by_name.normalized, &held_nt), "{}", by_name.normalized);
                }
                other => panic!("the swapped image was not identified: {other:?}"),
            }
            // The folder renamed, and a folder of the old name made with the held file linked in.
            std::fs::rename(base.join("dir"), base.join("dir-moved")).unwrap();
            std::fs::create_dir_all(base.join("dir")).unwrap();
            std::fs::hard_link(
                base.join("held").join("approved.exe"),
                base.join("dir").join("app2.exe"),
            )
            .unwrap();
            let handle = dir_swap.as_raw_handle() as HANDLE;
            match first_image_of(handle, creation_time(handle).unwrap(), &sid, true) {
                FirstImage::Identified(i, current, _) => {
                    assert_eq!(i.identity, held_identity);
                    assert!(!same_nt_path(&i.normalized, &held_nt), "{}", i.normalized);
                    // Flag 0 does not follow a folder renamed above the image: the path is what tells.
                    assert_eq!(current, CurrentName::Same);
                }
                other => panic!("the image in a swapped folder was not identified: {other:?}"),
            }
        }));
        let _ = file_swap.kill();
        let _ = dir_swap.kill();
        let _ = file_swap.wait();
        let _ = dir_swap.wait();
        let _ = std::fs::remove_dir_all(&base);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    /// W3V3-M1 as the verification tried it, and a junction variant of it. In a folder marked case-sensitive, a
    /// decoy started from `DIR\setup.exe`, beside the approved `dir\setup.exe` that the broker holds, renames its
    /// folder away and puts the held file back under its start name:
    ///
    /// - (a) a new folder `DIR` with the held file hard-linked in: the held identity, and a normalized path equal to
    ///   the held one only when case is ignored;
    /// - (b) a junction `DIR` to `dir`: the held identity and the held normalized path exactly. Only the start name,
    ///   compared exactly with the names the hold had, tells it apart (`HeldFile::is`).
    ///
    /// Skipped where Windows will not mark the folder. Changes only a scratch folder of its own under the temporary
    /// folder, and starts a copy of `PING.EXE` against 127.0.0.1, ended and removed after.
    #[test]
    fn a_case_sensitive_folder_tells_only_by_exact_names() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = std::env::temp_dir().join(format!("kajigger-procs-case-{}", std::process::id()));
        let p = base.join("P");
        let _ = std::fs::remove_dir(p.join("DIR"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&p).unwrap();
        // The folder's long form: where the temporary folder's path has a short 8.3 name (as on build machines), the
        // decoy would be started by that name while the held file reports the long one, and the paths would differ
        // for a reason this test is not about.
        let base = std::path::PathBuf::from(
            crate::evidence::parse::plain_drive_text(std::fs::canonicalize(&base).unwrap().to_str().unwrap()).unwrap(),
        );
        let p = base.join("P");
        let marked = std::process::Command::new("fsutil.exe")
            .args(["file", "setCaseSensitiveInfo"])
            .arg(&p)
            .arg("enable")
            .output()
            .is_ok_and(|o| o.status.success());
        std::fs::create_dir(p.join("dir")).unwrap();
        if !marked || std::fs::create_dir(p.join("DIR")).is_err() {
            eprintln!("this folder could not be made case-sensitive here; the case was not run");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        std::fs::write(p.join("dir").join("setup.exe"), b"the approved file").unwrap();
        std::fs::copy(
            windows_dir().join(r"System32\PING.EXE"),
            p.join("DIR").join("setup.exe"),
        )
        .unwrap();
        let mut decoy = std::process::Command::new(p.join("DIR").join("setup.exe"))
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Held as the broker holds it: read sharing only.
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(p.join("dir").join("setup.exe"))
                .unwrap();
            let held_nt = crate::evidence::win::nt_path(&held).unwrap();
            let held_opened = opened_nt_path(&held).unwrap();
            let held_identity = crate::evidence::win::file_facts(&held).unwrap().identity;
            let handle = decoy.as_raw_handle() as HANDLE;
            let sid = process_user(handle).unwrap();
            let created = creation_time(handle).unwrap();
            // (a) The verification's route.
            std::fs::rename(p.join("DIR"), p.join("OLD")).unwrap();
            std::fs::create_dir(p.join("DIR")).unwrap();
            std::fs::hard_link(p.join("dir").join("setup.exe"), p.join("DIR").join("setup.exe")).unwrap();
            match first_image_of(handle, created, &sid, true) {
                FirstImage::Identified(i, _, _) => {
                    assert_eq!(i.identity, held_identity, "the swap passes on identity");
                    assert!(same_nt_path(&i.normalized, &held_nt), "{} {held_nt}", i.normalized);
                    assert_ne!(i.normalized, held_nt, "only the exact path tells (W3V3-M1)");
                    assert_ne!(i.nt_path, held_nt);
                    assert_ne!(i.nt_path, held_opened);
                }
                other => panic!("the swapped image was not identified: {other:?}"),
            }
            // (b) A junction where the decoy's folder was.
            std::fs::remove_file(p.join("DIR").join("setup.exe")).unwrap();
            std::fs::remove_dir(p.join("DIR")).unwrap();
            let linked = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(p.join("DIR"))
                .arg(p.join("dir"))
                .output()
                .is_ok_and(|o| o.status.success());
            if !linked {
                eprintln!("mklink /J failed here; the junction case was not run");
                return;
            }
            match first_image_of(handle, created, &sid, true) {
                FirstImage::Identified(i, _, _) => {
                    assert_eq!(i.identity, held_identity);
                    assert_eq!(
                        i.normalized, held_nt,
                        "through the junction the open is the held file itself"
                    );
                    assert!(same_nt_path(&i.nt_path, &held_nt), "{} {held_nt}", i.nt_path);
                    assert_ne!(i.nt_path, held_nt, "only the exact start name tells (W3V3-L2's rule)");
                    assert_ne!(i.nt_path, held_opened);
                }
                // Refused already (its path leads elsewhere): a mismatch too.
                FirstImage::Unidentified(e) => eprintln!("the junction case was refused when identified: {e}"),
                other => panic!("the image through the junction: {other:?}"),
            }
        }));
        let _ = decoy.kill();
        let _ = decoy.wait();
        let _ = std::fs::remove_dir(p.join("DIR"));
        let _ = std::fs::remove_dir_all(&base);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn the_current_name_is_compared_after_the_volume() {
        let start = r"\Device\HarddiskVolume3\Users\JOHNDO~1\AppData\Local\Temp\setup.exe";
        assert!(same_start_name(
            start,
            r"C:\Users\JOHNDO~1\AppData\Local\Temp\setup.exe"
        ));
        assert!(same_start_name(
            start,
            r"c:\users\johndo~1\appdata\local\temp\SETUP.EXE"
        ));
        assert!(same_start_name(
            start,
            r"\\?\C:\Users\JOHNDO~1\AppData\Local\Temp\setup.exe"
        ));
        assert!(same_start_name(
            start,
            r"\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\Users\JOHNDO~1\AppData\Local\Temp\setup.exe"
        ));
        // Renamed, or another form: not the start name.
        assert!(!same_start_name(
            start,
            r"C:\Users\JOHNDO~1\AppData\Local\Temp\moved.exe"
        ));
        assert!(!same_start_name(
            start,
            r"C:\Users\JOHNDO~1\AppData\Local\Temp\setup.exex"
        ));
        assert!(!same_start_name(
            start,
            r"\\server\share\Users\JOHNDO~1\AppData\Local\Temp\setup.exe"
        ));
        assert!(!same_start_name(start, r"Users\JOHNDO~1\AppData\Local\Temp\setup.exe"));
        assert!(!same_start_name(
            r"\Device\Mup\server\share\setup.exe",
            r"C:\server\share\setup.exe"
        ));
    }

    /// Decision 37 as revised: an image name given with an 8.3 short name (as installers started from
    /// `C:\Users\JOHNDO~1\AppData\Local\Temp` are) is the file it names: the opened form of the final path keeps the
    /// short name. Runs where the volume makes short names (the scratch folder gets one); otherwise it says so and
    /// checks nothing. Changes only a scratch folder of its own under the temporary folder, removed after.
    #[test]
    fn an_image_named_with_a_short_name_is_identified() {
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let base = std::env::temp_dir().join(format!("kajigger-procs-short-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let long_dir = base.join("A Long Folder Name For Short Names");
        std::fs::create_dir_all(&long_dir).unwrap();
        std::fs::write(long_dir.join("app.exe"), b"not a program").unwrap();
        let result = std::panic::catch_unwind(|| {
            let wide = super::super::wide(&long_dir);
            let mut buffer = vec![0u16; 1100];
            // SAFETY: NUL-terminated input; the output buffer's length is passed.
            let n = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
            let short_dir = String::from_utf16(&buffer[..n.min(buffer.len())]).unwrap();
            let short_name = short_dir.rsplit('\\').next().unwrap_or_default().to_string();
            if n == 0 || short_name.eq_ignore_ascii_case("A Long Folder Name For Short Names") {
                eprintln!("this volume makes no 8.3 short names here; the short-name case was not run");
                return;
            }
            let file = File::open(long_dir.join("app.exe")).unwrap();
            let long_nt = crate::evidence::win::nt_path(&file).unwrap();
            let identity = crate::evidence::win::file_facts(&file).unwrap().identity;
            let short_nt = long_nt.replacen(
                r"\A Long Folder Name For Short Names\app.exe",
                &format!(r"\{short_name}\app.exe"),
                1,
            );
            assert!(!same_nt_path(&short_nt, &long_nt), "{short_nt}");
            let through_short = identify_nt_path(short_nt).unwrap();
            assert_eq!(through_short.identity, identity);
            // Its normalized path is the long form, the held file's (W3V2-M1 keeps 8.3 names working).
            assert_eq!(through_short.normalized, long_nt);
            assert_eq!(identify_nt_path(long_nt).unwrap().identity, identity);
        });
        let _ = std::fs::remove_dir_all(&base);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    /// Whether the account still runs anything: this test's own user does; a made-up one does not (or it cannot be
    /// told). Read-only.
    #[test]
    fn whether_an_account_still_runs_something() {
        let me = std::process::id();
        let sid = list()
            .unwrap()
            .into_iter()
            .find(|p| p.pid == me)
            .unwrap()
            .user_sid
            .unwrap();
        // This test process is skipped as the broker's own, but the test runner's parent shell runs as this user.
        assert_eq!(account_running(&sid), Some(true));
        assert_ne!(account_running("S-1-5-21-1-2-3-1001"), Some(true));
    }

    #[test]
    fn nt_paths_compare_whole_and_ignoring_case() {
        let app = r"\Device\HarddiskVolume3\Program Files\App\app.exe";
        assert!(same_nt_path(app, r"\device\harddiskvolume3\PROGRAM FILES\app\APP.EXE"));
        assert!(!same_nt_path(app, r"\Device\HarddiskVolume3\Users\x\Decoy\app.exe"));
        assert!(!same_nt_path(app, r"\Device\HarddiskVolume4\Program Files\App\app.exe"));
        assert!(!same_nt_path(app, &format!("{app}x")));
        // Only a device path is opened.
        assert!(identify_nt_path(r"C:\Windows\notepad.exe".into()).is_err());
        assert!(identify_nt_path(r"\??\C:\Windows\notepad.exe".into()).is_err());
    }

    /// W3V2-L1: only a name on a local disk volume is opened; a share or any other device is refused before any open.
    #[test]
    fn only_names_on_a_local_disk_volume_are_opened() {
        assert!(is_local_disk_path(r"\Device\HarddiskVolume3\Windows\notepad.exe"));
        assert!(is_local_disk_path(r"\device\harddiskvolume12\a"));
        for name in [
            r"\Device\Mup\server\share\app.exe",
            r"\Device\LanmanRedirector\server\share\app.exe",
            r"\Device\CdRom0\app.exe",
            r"\Device\HarddiskVolume\app.exe",
            r"\Device\HarddiskVolumeX\app.exe",
            r"\Device\HarddiskVolume3",
            r"\Device\HarddiskVolume3\",
            r"\Device\HarddiskVolume3x\app.exe",
            r"\??\C:\app.exe",
        ] {
            assert!(!is_local_disk_path(name), "{name}");
        }
        let e = identify_nt_path(r"\Device\Mup\server\share\app.exe".into()).unwrap_err();
        assert!(e.to_string().contains("not on a local disk"), "{e}");
    }

    /// Prototype R2 rerun N1: a folder of the image's path replaced by a junction (to the real program's folder)
    /// after the process started is refused, though the file the junction leads to exists. Changes only a scratch
    /// folder of its own under the temporary folder, removed after.
    #[test]
    fn a_path_that_leads_elsewhere_now_is_refused() {
        let base = std::env::temp_dir().join(format!("kajigger-procs-junction-{}", std::process::id()));
        let _ = std::fs::remove_dir(base.join("link"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real").join("app.exe"), b"not a program").unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(base.join("link"))
            .arg(base.join("real"))
            .output()
            .is_ok_and(|o| o.status.success());
        // Run the checks so the scratch folder is removed whatever they find.
        let result = std::panic::catch_unwind(|| {
            let real_file = File::open(base.join("real").join("app.exe")).unwrap();
            let real_nt = crate::evidence::win::nt_path(&real_file).unwrap();
            let real_identity = crate::evidence::win::file_facts(&real_file).unwrap().identity;
            // The real path is identified as that file.
            assert_eq!(identify_nt_path(real_nt.clone()).unwrap().identity, real_identity);
            if !made {
                eprintln!("mklink /J failed here; the junction case was not run");
                return;
            }
            // The same file, reached through the junction: refused.
            let through_link = real_nt.replacen(r"\real\app.exe", r"\link\app.exe", 1);
            assert_ne!(through_link, real_nt);
            let e = identify_nt_path(through_link).unwrap_err();
            assert!(e.to_string().contains("leads elsewhere"), "{e}");
        });
        let _ = std::fs::remove_dir(base.join("link"));
        let _ = std::fs::remove_dir_all(&base);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn service_accounts_are_refused() {
        // Refused on the SID alone, before any process is opened.
        assert!(kill_user("S-1-5-18").is_err());
        assert!(kill_user("S-1-5-19").is_err());
        assert!(kill_user("S-1-5-20").is_err());
        assert!(kill_user("not a sid").is_err());
    }
}
