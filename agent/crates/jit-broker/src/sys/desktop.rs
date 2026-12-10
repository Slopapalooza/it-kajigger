//! Window station and desktop access for a lease's logon SID (D4).
//!
//! OWNER: identity subagent B.
//!
//! A service in session 0 cannot open another session's `WinSta0` by name (window stations live in a per-session
//! namespace), so the change is made by a short-lived copy of this program started as SYSTEM inside the target
//! session (`CreateProcessAsUserW` with a duplicate of the broker's own token whose `TokenSessionId` is set to
//! that session, desktop `WinSta0\Default`, `CREATE_NO_WINDOW`, no inherited handles). It runs
//! `itkj-jit-broker.exe desktop-acl <grant|revoke> <logon_sid>`, which opens `WinSta0` and its `Default` desktop
//! with `READ_CONTROL | WRITE_DAC` and adds (or removes) an allow ACE for exactly that SID. This is the broker's
//! own program doing a fixed operation, never a requested program.
//!
//! The new DACL is built by hand from the old one ([`rebuild_dacl`]): every ACE whose SID is the logon SID is
//! dropped (allow, deny, or any other type), every other ACE is kept byte for byte and in order, and for a grant
//! one plain allow ACE (no inheritance flags) is placed after the explicit ACEs and before any inherited ones.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo, SE_WINDOW_OBJECT};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, IsValidAcl, SetTokenInformation, TokenGroups, TokenOwner, TokenSessionId, ACL,
    DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, PSECURITY_DESCRIPTOR, SID_AND_ATTRIBUTES, TOKEN_DUPLICATE,
    TOKEN_GROUPS, TOKEN_OWNER, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, OpenDesktopW, OpenWindowStationW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, STARTUPINFOEXW,
};

use super::token::{context, duplicate_primary, enable_privilege, is_logon_sid, own_token, running_as_system};
use super::{err, wide, Handle};

/// Rights granted on `WinSta0`: what a desktop application needs (`WINSTA_ALL_ACCESS` without `WRITE_DAC`,
/// `WRITE_OWNER`, `DELETE`).
pub const WINSTA_RIGHTS: u32 = 0x0002_037F;
/// Rights granted on the `Default` desktop: `DESKTOP_ALL` without `WRITE_DAC`, `WRITE_OWNER`, `DELETE`.
pub const DESKTOP_RIGHTS: u32 = 0x0002_01FF;

/// How long the helper may take.
const HELPER_TIMEOUT_MS: u32 = 15_000;

/// Helper exit codes.
pub const HELPER_OK: i32 = 0;
pub const HELPER_USAGE: i32 = 2;
pub const HELPER_NOT_SYSTEM: i32 = 3;
pub const HELPER_WINSTA_FAILED: i32 = 4;
pub const HELPER_DESKTOP_FAILED: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclOp {
    Grant,
    Revoke,
}

impl AclOp {
    pub fn as_str(self) -> &'static str {
        match self {
            AclOp::Grant => "grant",
            AclOp::Revoke => "revoke",
        }
    }
}

/// Grants `logon_sid` access to `WinSta0` and `WinSta0\Default` in `session_id` through the helper; waits up to
/// 15 seconds for it and fails unless it exits with code 0. `broker_exe` is the absolute path of this program.
///
/// Needs `SeTcbPrivilege` (to place the helper in the session) and `SeAssignPrimaryTokenPrivilege` (LocalSystem
/// holds both). Refuses session 0 and anything but a logon SID.
pub fn grant(broker_exe: &std::path::Path, session_id: u32, logon_sid: &str) -> io::Result<()> {
    run_helper(broker_exe, session_id, AclOp::Grant, logon_sid)
}

/// Removes every ACE for `logon_sid` from both objects in `session_id` through the helper. `Ok` when the session
/// no longer exists; sessions that cannot be enumerated never count as gone (W3-L9).
pub fn revoke(broker_exe: &std::path::Path, session_id: u32, logon_sid: &str) -> io::Result<()> {
    let gone = || session_id != 0 && matches!(super::sessions::try_get(session_id), Ok(None));
    if gone() {
        return Ok(());
    }
    match run_helper(broker_exe, session_id, AclOp::Revoke, logon_sid) {
        Err(_) if gone() => Ok(()),
        other => other,
    }
}

/// The helper itself (`desktop-acl grant|revoke <sid>`), run inside the session. Refuses to do anything unless it
/// runs as SYSTEM and the SID is a logon SID (`S-1-5-5-x-y`). Returns the process exit code (0 on success).
///
/// `args` are the arguments after `desktop-acl`: exactly `["grant", <sid>]` or `["revoke", <sid>]`. For a revoke
/// both objects are tried even when the first fails; a grant that fails on the desktop takes the window station
/// grant back.
pub fn helper_main(args: &[String]) -> i32 {
    let Some((op, sid)) = parse_helper_args(args) else {
        return HELPER_USAGE;
    };
    if !running_as_system() {
        return HELPER_NOT_SYSTEM;
    }
    let Some(sid_bytes) = sid_bytes(sid) else {
        return HELPER_USAGE;
    };
    let mask = |rights: u32| match op {
        AclOp::Grant => Some(rights),
        AclOp::Revoke => None,
    };
    let winsta = edit_window_station(&sid_bytes, mask(WINSTA_RIGHTS));
    if winsta.is_err() && op == AclOp::Grant {
        return HELPER_WINSTA_FAILED;
    }
    let desktop = edit_desktop(&sid_bytes, mask(DESKTOP_RIGHTS));
    if desktop.is_err() && op == AclOp::Grant {
        // Never leave half a grant behind.
        let _ = edit_window_station(&sid_bytes, None);
    }
    match (winsta, desktop) {
        (Ok(()), Ok(())) => HELPER_OK,
        (Err(_), _) => HELPER_WINSTA_FAILED,
        (_, Err(_)) => HELPER_DESKTOP_FAILED,
    }
}

// ------------------------------------------------------------------ the broker side

fn run_helper(broker_exe: &Path, session_id: u32, op: AclOp, logon_sid: &str) -> io::Result<()> {
    if session_id == 0 {
        return Err(err("refused: session 0 has no user desktop"));
    }
    if !is_logon_sid(logon_sid) {
        return Err(err("refused: not a logon SID"));
    }
    let line = helper_command_line(broker_exe, op, logon_sid)?;
    let code = run_in_session(broker_exe, &line, session_id, HELPER_TIMEOUT_MS)
        .map_err(|e| context("the desktop helper failed", e))?;
    if code != HELPER_OK as u32 {
        return Err(err(format!(
            "the desktop helper failed ({} {}, exit code {code})",
            op.as_str(),
            logon_sid
        )));
    }
    Ok(())
}

/// Process mitigations every helper variant keeps: no legacy extension points (AppInit DLLs, global hooks, IMEs), no
/// images from remote shares or with a low integrity label, and System32 searched first for DLLs (module 0.1.28).
pub const HELPER_BASE_MITIGATIONS: u64 = (1 << 32) // EXTENSION_POINT_DISABLE_ALWAYS_ON
    | (1 << 52) // IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | (1 << 56) // IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
    | (1 << 60); // IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON
/// `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`: no executable memory can be made or changed.
pub const HELPER_NO_DYNAMIC_CODE: u64 = 1 << 36;
/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`: a helper cannot start any process.
pub const HELPER_CHILD_POLICY: u32 = 0x01;
/// `DETACHED_PROCESS`: no console at all. The broker is a console program; with a console (`CREATE_NO_WINDOW` still
/// makes one) Windows starts `conhost.exe` as the helper's child while kernelbase initializes, which the child
/// process restriction forbids, and the helper dies with `STATUS_DLL_INIT_FAILED` before its first line.
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// How a session helper is started: one rung of [`HELPER_VARIANTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperVariant {
    /// Named in logs and in the `helper_token_fallback` event.
    pub name: &'static str,
    /// Administrators and the service SIDs deny-only ([`helper_deny_only`]), default owner SYSTEM.
    pub deny_only: bool,
    pub mitigations: u64,
    pub child_restricted: bool,
    /// `DETACHED_PROCESS` instead of `CREATE_NO_WINDOW`.
    pub detached: bool,
}

/// The ways a helper is started, strongest first. Every one runs as SYSTEM with every privilege but
/// `SeChangeNotifyPrivilege` removed, `TokenSessionId` set, desktop `WinSta0\Default`, no inherited handles, and at
/// least [`HELPER_BASE_MITIGATIONS`]. A variant whose helper dies before its own code runs ([`is_startup_failure`])
/// is followed by the next one; the last is exactly what module 0.1.28 used (the floor).
pub const HELPER_VARIANTS: [HelperVariant; 5] = [
    HelperVariant {
        name: "hardened",
        deny_only: true,
        mitigations: HELPER_BASE_MITIGATIONS | HELPER_NO_DYNAMIC_CODE,
        child_restricted: true,
        detached: true,
    },
    HelperVariant {
        name: "children-allowed",
        deny_only: true,
        mitigations: HELPER_BASE_MITIGATIONS | HELPER_NO_DYNAMIC_CODE,
        child_restricted: false,
        detached: true,
    },
    HelperVariant {
        name: "dynamic-code-allowed",
        deny_only: true,
        mitigations: HELPER_BASE_MITIGATIONS,
        child_restricted: false,
        detached: true,
    },
    HelperVariant {
        name: "administrators-enabled",
        deny_only: false,
        mitigations: HELPER_BASE_MITIGATIONS,
        child_restricted: false,
        detached: true,
    },
    HelperVariant {
        name: "0.1.28",
        deny_only: false,
        mitigations: HELPER_BASE_MITIGATIONS,
        child_restricted: false,
        detached: false,
    },
];

/// Where the helpers start on [`HELPER_VARIANTS`].
struct Ladder {
    /// The variant that worked last (0 until a step down).
    start: usize,
    /// Interrupt time of the last step down (or of the last try at the strongest variant that failed again).
    since_ms: u64,
    /// The weaker variant last reported, so a step down to it is reported once per broker run.
    reported: Option<usize>,
}

static LADDER: Mutex<Ladder> = Mutex::new(Ladder {
    start: 0,
    since_ms: 0,
    reported: None,
});
/// A move down the ladder not yet reported: (variants that failed, variant that worked).
static HELPER_FALLBACK: Mutex<Option<(Vec<String>, &'static str)>> = Mutex::new(None);
/// A variant is given up only after this many startup failures in a row (one failure can be a passing shortage,
/// such as desktop heap, that a user could cause on purpose).
const HELPER_TRIES_PER_VARIANT: usize = 2;
/// After a step down, the strongest variant is tried again once this much time has passed.
const HELPER_RETRY_STRONGEST_MS: u64 = 3_600_000;

/// The variant to start from (pure): the last one that worked, or the strongest again an hour after a step down.
fn first_variant(start: usize, since_ms: u64, now_ms: u64) -> usize {
    if start > 0 && now_ms.saturating_sub(since_ms) >= HELPER_RETRY_STRONGEST_MS {
        0
    } else {
        start
    }
}

/// A helper's exit code that means it died before its own code ran (pure): any NTSTATUS error
/// (`0xC0000000` and up: `STATUS_DLL_INIT_FAILED` 0xC0000142, a missing DLL, a loader access violation). The
/// helpers' own codes are small numbers or the idle probe's range below `0x3000_0000`.
pub fn is_startup_failure(code: u32) -> bool {
    code >= 0xC000_0000
}

/// One try at a variant.
#[derive(Debug)]
enum Attempt {
    /// The helper ran its own code and exited with this code.
    Ran(u32),
    /// It could not be started, or died before its own code ran: the next variant is tried.
    StartFailed(String),
    /// It started but did not finish (or something else failed after the start): no other variant is tried.
    Failed(io::Error),
}

/// Tries the variants from `start` on until one runs (pure apart from `attempt`); a variant is left only after
/// [`HELPER_TRIES_PER_VARIANT`] startup failures in a row. Returns the exit code, the index of the variant that ran,
/// and the variants that failed to start. When every variant fails (a failure they all share, such as an exhausted
/// desktop heap), no variant ran and the caller changes nothing.
fn try_variants(
    start: usize,
    mut attempt: impl FnMut(usize) -> Attempt,
) -> (io::Result<u32>, Option<usize>, Vec<String>) {
    let mut failed = Vec::new();
    let first = start.min(HELPER_VARIANTS.len() - 1);
    for (i, v) in HELPER_VARIANTS.iter().enumerate().skip(first) {
        let mut last = String::new();
        for _ in 0..HELPER_TRIES_PER_VARIANT {
            match attempt(i) {
                Attempt::Ran(code) => return (Ok(code), Some(i), failed),
                Attempt::StartFailed(why) => last = why,
                Attempt::Failed(e) => return (Err(e), None, failed),
            }
        }
        failed.push(format!("{} ({last})", v.name));
    }
    let text = format!("the helper could not start with any token: {}", failed.join("; "));
    (Err(err(text)), None, failed)
}

/// A move down the variant ladder since the last call: the variants that failed and the one that worked. The broker
/// sends it as one `helper_token_fallback` warning.
pub fn take_helper_fallback() -> Option<(Vec<String>, &'static str)> {
    HELPER_FALLBACK.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// An attribute list holding a mitigation policy and, optionally, the child process policy.
struct MitigationList {
    /// Backing store of the opaque attribute list (`usize` keeps it pointer-aligned).
    buffer: Vec<usize>,
    /// Referenced by the attribute list until it is deleted (boxed: their addresses never move).
    policy: Box<u64>,
    child: Option<Box<u32>>,
    initialized: bool,
}

impl MitigationList {
    fn new(policy: u64, child: Option<u32>) -> io::Result<MitigationList> {
        let count: u32 = if child.is_some() { 2 } else { 1 };
        let mut size = 0usize;
        // SAFETY: a null list asks only for the size needed for the attributes.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = MitigationList {
            buffer: vec![0usize; size.div_ceil(std::mem::size_of::<usize>())],
            policy: Box::new(policy),
            child: child.map(Box::new),
            initialized: false,
        };
        // SAFETY: the buffer is at least `size` bytes; the values live as long as the list, which deletes the
        // attribute list before they go.
        unsafe {
            if InitializeProcThreadAttributeList(list.as_ptr(), count, 0, &mut size) == 0 {
                return Err(io::Error::last_os_error());
            }
            list.initialized = true;
            if UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                &*list.policy as *const u64 as *const c_void,
                std::mem::size_of::<u64>(),
                null_mut(),
                null(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let child = list.child.as_deref().map(|c| c as *const u32);
            if let Some(child) = child {
                if UpdateProcThreadAttribute(
                    list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                    child as *const c_void,
                    std::mem::size_of::<u32>(),
                    null_mut(),
                    null(),
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for MitigationList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: the list was initialized by InitializeProcThreadAttributeList and is deleted once.
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
        }
    }
}

/// Whether a group of the broker's token is kept only for deny in the helpers' token (pure): Administrators and the
/// service SIDs (`S-1-5-80-...`, the broker's own and "all services"). The helpers need neither: `WinSta0`, its
/// desktop, and `GetLastInputInfo` grant SYSTEM itself.
fn helper_deny_only(sid: &str) -> bool {
    sid == "S-1-5-32-544" || sid.starts_with("S-1-5-80-")
}

/// The groups of `token` that [`helper_deny_only`] picks.
fn deny_only_groups(token: HANDLE) -> io::Result<Vec<super::fs::OwnedSid>> {
    let buffer = super::fs::token_information(token, TokenGroups)?;
    let mut out = Vec::new();
    // SAFETY: `buffer` holds a TOKEN_GROUPS whose SIDs point into the same buffer, which outlives the loop; the
    // count comes from the structure itself.
    unsafe {
        let groups = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
        let list = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        for g in list {
            let sid = super::fs::sid_to_string(g.Sid)?;
            if helper_deny_only(&sid) {
                out.push(super::fs::OwnedSid::parse(&sid)?);
            }
        }
    }
    Ok(out)
}

/// The helper's token for a variant: a duplicate of the broker's own with every privilege but
/// `SeChangeNotifyPrivilege` deleted (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`; the user stays SYSTEM), with
/// the variant's deny-only groups and default owner SYSTEM, and `TokenSessionId` set to the session.
fn helper_token(v: &HelperVariant, session_id: u32) -> io::Result<Handle> {
    let own = own_token(TOKEN_DUPLICATE | TOKEN_QUERY)?;
    let full = duplicate_primary(own.raw())?;
    drop(own);
    let deny = if v.deny_only {
        deny_only_groups(full.raw())?
    } else {
        Vec::new()
    };
    let disable: Vec<SID_AND_ATTRIBUTES> = deny
        .iter()
        .map(|s| SID_AND_ATTRIBUTES {
            Sid: s.ptr(),
            Attributes: 0,
        })
        .collect();
    let mut restricted: HANDLE = null_mut();
    // SAFETY: `full` is a valid primary token; `disable` points at SIDs owned by `deny`, which outlives the call; no
    // SIDs are restricted; the new handle is owned below.
    let ok = unsafe {
        CreateRestrictedToken(
            full.raw(),
            DISABLE_MAX_PRIVILEGE,
            disable.len() as u32,
            if disable.is_empty() { null() } else { disable.as_ptr() },
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(context(
            "the helper's token could not be restricted",
            io::Error::last_os_error(),
        ));
    }
    let token = Handle(restricted);
    drop(full);
    if v.deny_only {
        // The default owner of what the helper creates is SYSTEM itself, never the deny-only Administrators group.
        let system = super::fs::OwnedSid::parse("S-1-5-18")?;
        let owner = TOKEN_OWNER { Owner: system.ptr() };
        // SAFETY: `token` is a primary token with full access; `owner` points at a SID that outlives the call.
        let ok = unsafe {
            SetTokenInformation(
                token.raw(),
                TokenOwner,
                &owner as *const TOKEN_OWNER as *const c_void,
                std::mem::size_of::<TOKEN_OWNER>() as u32,
            )
        };
        if ok == 0 {
            return Err(context(
                "the helper's token owner could not be set",
                io::Error::last_os_error(),
            ));
        }
    }
    // SAFETY: `token` is a primary token with full access; the buffer is one u32.
    let ok = unsafe {
        SetTokenInformation(
            token.raw(),
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if ok == 0 {
        return Err(context(
            "the helper could not be placed in the session",
            io::Error::last_os_error(),
        ));
    }
    Ok(token)
}

/// Starts the helper with one variant and waits for it.
fn spawn_helper(broker_exe: &Path, line: &str, session_id: u32, timeout_ms: u32, v: &HelperVariant) -> Attempt {
    let token = match helper_token(v, session_id) {
        Ok(t) => t,
        Err(e) => return Attempt::StartFailed(e.to_string()),
    };
    let exe_w = wide(broker_exe);
    let mut line_w = wide(line);
    let system32_w = wide(super::launch::windows_dir().join("System32"));
    let mut desktop_w = wide(r"WinSta0\Default");
    let mut mitigations = match MitigationList::new(v.mitigations, v.child_restricted.then_some(HELPER_CHILD_POLICY)) {
        Ok(m) => m,
        Err(e) => return Attempt::StartFailed(format!("process attributes: {e}")),
    };
    // SAFETY: zero is a valid bit pattern for both plain-data structs.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop_w.as_mut_ptr();
    startup.lpAttributeList = mitigations.as_ptr();
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let console = if v.detached { DETACHED_PROCESS } else { CREATE_NO_WINDOW };
    // SAFETY: every pointer refers to a live, NUL-terminated buffer; the attribute list lives until after the call;
    // no handles are inherited; the environment is this service's own.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            exe_w.as_ptr(),
            line_w.as_mut_ptr(),
            null(),
            null(),
            0,
            console | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            system32_w.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    drop(mitigations);
    if ok == 0 {
        return Attempt::StartFailed(format!("not started: {}", io::Error::last_os_error()));
    }
    let process = Handle(info.hProcess);
    drop(Handle(info.hThread));
    // SAFETY: `process` is a valid process handle with full access.
    unsafe {
        if WaitForSingleObject(process.raw(), timeout_ms) != WAIT_OBJECT_0 {
            TerminateProcess(process.raw(), 1);
            return Attempt::Failed(err("the helper did not finish in time"));
        }
        let mut code = 0u32;
        if GetExitCodeProcess(process.raw(), &mut code) == 0 {
            return Attempt::Failed(io::Error::last_os_error());
        }
        if is_startup_failure(code) {
            return Attempt::StartFailed(format!("exit code {code:#010x}"));
        }
        Attempt::Ran(code)
    }
}

/// Runs `broker_exe` with the command line `line` as SYSTEM inside `session_id` and returns its exit code, trying
/// the [`HELPER_VARIANTS`] from the one that worked last. A variant whose helper cannot start or dies before its own
/// code runs twice in a row is followed by the next; the one that works is kept, the strongest is tried again an
/// hour after a step down, and a step down is reported once per variant and broker run ([`take_helper_fallback`]).
/// When every variant fails alike, nothing is remembered. A helper still running after `timeout_ms` is ended
/// and the call fails. Used only for the broker's own fixed helpers (`desktop-acl`, `idle-probe`).
///
/// Needs `SeTcbPrivilege` and `SeAssignPrimaryTokenPrivilege` (LocalSystem holds both). Refuses session 0.
pub(super) fn run_in_session(broker_exe: &Path, line: &str, session_id: u32, timeout_ms: u32) -> io::Result<u32> {
    if session_id == 0 {
        return Err(err("refused: session 0 has no user desktop"));
    }
    if !broker_exe.is_absolute() {
        return Err(err("refused: the broker program path must be absolute"));
    }
    // The service has SeTcbPrivilege enabled by default; enabling it again is harmless, and SetTokenInformation
    // reports the real failure if it is missing.
    let _ = enable_privilege("SeTcbPrivilege");
    let now_ms = super::time::now().interrupt_ms;
    let (start, previous) = {
        let l = LADDER.lock().unwrap_or_else(|e| e.into_inner());
        (first_variant(l.start, l.since_ms, now_ms), l.start)
    };
    let (result, used, failed) = try_variants(start, |i| {
        spawn_helper(broker_exe, line, session_id, timeout_ms, &HELPER_VARIANTS[i])
    });
    // Nothing ran (every variant failed alike): nothing changes.
    if let Some(i) = used {
        let mut l = LADDER.lock().unwrap_or_else(|e| e.into_inner());
        if i != previous || start < previous {
            l.start = i;
            l.since_ms = now_ms;
            if i == 0 {
                log::info!("the session helpers run with the strongest token again");
            } else if i != previous {
                let name = HELPER_VARIANTS[i].name;
                log::warn!(
                    "the session helper runs with the weaker token \"{name}\"; these failed twice in a row: {}",
                    failed.join("; ")
                );
                if l.reported != Some(i) {
                    l.reported = Some(i);
                    *HELPER_FALLBACK.lock().unwrap_or_else(|e| e.into_inner()) = Some((failed, name));
                }
            }
        }
    }
    result
}

/// `"<broker_exe>" desktop-acl <grant|revoke> <logon_sid>`.
fn helper_command_line(broker_exe: &Path, op: AclOp, logon_sid: &str) -> io::Result<String> {
    let exe = broker_exe
        .to_str()
        .ok_or_else(|| err("refused: the broker path is not valid Unicode"))?;
    if exe.contains('"') || exe.contains('\0') || !is_logon_sid(logon_sid) {
        return Err(err("refused: bad helper arguments"));
    }
    Ok(format!("\"{exe}\" desktop-acl {} {logon_sid}", op.as_str()))
}

// ------------------------------------------------------------------ the helper side

/// Exactly `[grant|revoke, <logon SID>]`.
fn parse_helper_args(args: &[String]) -> Option<(AclOp, &str)> {
    let [op, sid] = args else { return None };
    let op = match op.as_str() {
        "grant" => AclOp::Grant,
        "revoke" => AclOp::Revoke,
        _ => return None,
    };
    is_logon_sid(sid).then_some((op, sid.as_str()))
}

fn edit_window_station(sid: &[u8], add: Option<u32>) -> io::Result<()> {
    let name = wide("WinSta0");
    // SAFETY: the name is NUL-terminated; the handle is closed below.
    let winsta = unsafe { OpenWindowStationW(name.as_ptr(), 0, READ_CONTROL | WRITE_DAC) };
    if winsta.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = edit_dacl(winsta as HANDLE, sid, add);
    // SAFETY: opened above, closed once.
    unsafe {
        CloseWindowStation(winsta);
    }
    result
}

fn edit_desktop(sid: &[u8], add: Option<u32>) -> io::Result<()> {
    let name = wide("Default");
    // SAFETY: the name is NUL-terminated; the desktop is looked up on this process's window station (WinSta0);
    // the handle is closed below.
    let desktop = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, READ_CONTROL | WRITE_DAC) };
    if desktop.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = edit_dacl(desktop as HANDLE, sid, add);
    // SAFETY: opened above, closed once.
    unsafe {
        CloseDesktop(desktop);
    }
    result
}

/// Reads the object's DACL, rebuilds it with [`rebuild_dacl`], and writes it back when it changed.
fn edit_dacl(object: HANDLE, sid: &[u8], add: Option<u32>) -> io::Result<()> {
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `descriptor` receives a LocalAlloc buffer freed below; `dacl` points into it.
    let rc = unsafe {
        GetSecurityInfo(
            object,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let old: Option<Vec<u8>> = if dacl.is_null() {
        None
    } else {
        // SAFETY: `dacl` points at a valid ACL inside the descriptor; `AclSize` is its full length.
        unsafe {
            let size = (*dacl).AclSize as usize;
            Some(std::slice::from_raw_parts(dacl as *const u8, size).to_vec())
        }
    };
    // SAFETY: allocated by GetSecurityInfo, freed once; `dacl` is not used after this.
    unsafe {
        LocalFree(descriptor as _);
    }
    let Some(new) = rebuild_dacl(old.as_deref(), sid, add)? else {
        return Ok(());
    };
    // u32 storage keeps the ACL aligned.
    let mut aligned = vec![0u32; new.len().div_ceil(4)];
    // SAFETY: `aligned` is at least `new.len()` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(new.as_ptr(), aligned.as_mut_ptr() as *mut u8, new.len());
    }
    let acl = aligned.as_ptr() as *const ACL;
    // SAFETY: `acl` points at a complete ACL of `new.len()` bytes.
    if unsafe { IsValidAcl(acl) } == 0 {
        return Err(err("the rebuilt access list is not valid"));
    }
    // SAFETY: as above; only the DACL is set.
    let rc = unsafe {
        SetSecurityInfo(
            object,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

// ------------------------------------------------------------------ pure ACL building

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const INHERITED_ACE: u8 = 0x10;
const ACL_REVISION: u8 = 2;
const ACE_OBJECT_TYPE_PRESENT: u32 = 1;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 2;

/// The binary form of a logon SID `S-1-5-5-x-y` (revision 1, three sub-authorities, authority 5).
fn sid_bytes(sid: &str) -> Option<Vec<u8>> {
    if !is_logon_sid(sid) {
        return None;
    }
    let mut parts = sid["S-1-5-5-".len()..].split('-').map(|p| p.parse::<u32>());
    let x = parts.next()?.ok()?;
    let y = parts.next()?.ok()?;
    let mut out = vec![1u8, 3, 0, 0, 0, 0, 0, 5];
    for sub in [5u32, x, y] {
        out.extend(sub.to_le_bytes());
    }
    Some(out)
}

/// The SID inside one ACE, `None` for ACE types without one at a known place (they are kept as they are).
fn ace_sid(ace: &[u8]) -> Option<&[u8]> {
    let ace_type = *ace.first()?;
    let start = match ace_type {
        // Allowed, denied, audit, alarm, their callback forms, label, resource attribute, scoped policy, trust
        // label, access filter: the SID follows the mask.
        0x0..=0x3 | 0x9 | 0xA | 0xD | 0xE | 0x11..=0x15 => 8,
        // Object ACEs: mask, flags, then up to two GUIDs.
        0x5..=0x8 | 0xB | 0xC | 0xF | 0x10 => {
            let flags = u32::from_le_bytes(ace.get(8..12)?.try_into().ok()?);
            let mut start = 12;
            if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                start += 16;
            }
            if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                start += 16;
            }
            start
        }
        _ => return None,
    };
    let count = *ace.get(start + 1)? as usize;
    ace.get(start..start + 8 + 4 * count)
}

/// Rebuilds a DACL (raw bytes, `None` for no DACL at all) without any ACE for `sid`, adding one allow ACE with
/// `add` when it is given. Returns `None` when nothing needs to change (a revoke that finds no ACE for `sid`).
/// Refuses to grant on an object without a DACL: replacing "everyone has access" with a one-entry list would lock
/// every other user out of the desktop.
fn rebuild_dacl(old: Option<&[u8]>, sid: &[u8], add: Option<u32>) -> io::Result<Option<Vec<u8>>> {
    let Some(old) = old else {
        return match add {
            None => Ok(None),
            Some(_) => Err(err("refused: the object has no access list")),
        };
    };
    if old.len() < 8 {
        return Err(err("the access list is truncated"));
    }
    let revision = old[0];
    let size = u16::from_le_bytes([old[2], old[3]]) as usize;
    let count = u16::from_le_bytes([old[4], old[5]]) as usize;
    if size < 8 || size > old.len() {
        return Err(err("the access list is truncated"));
    }
    let mut explicit: Vec<&[u8]> = Vec::new();
    let mut inherited: Vec<&[u8]> = Vec::new();
    let mut removed = 0usize;
    let mut offset = 8usize;
    for _ in 0..count {
        let header = old
            .get(offset..offset + 4)
            .ok_or_else(|| err("an access entry is truncated"))?;
        let ace_size = u16::from_le_bytes([header[2], header[3]]) as usize;
        if ace_size < 8 || !ace_size.is_multiple_of(4) || offset + ace_size > size {
            return Err(err("an access entry is malformed"));
        }
        let ace = &old[offset..offset + ace_size];
        if ace_sid(ace) == Some(sid) {
            removed += 1;
        } else if ace[1] & INHERITED_ACE != 0 {
            inherited.push(ace);
        } else {
            explicit.push(ace);
        }
        offset += ace_size;
    }
    if add.is_none() && removed == 0 {
        return Ok(None);
    }
    let added: Option<Vec<u8>> = add.map(|mask| {
        let ace_size = (8 + sid.len()) as u16;
        let mut ace = vec![ACCESS_ALLOWED_ACE_TYPE, 0];
        ace.extend(ace_size.to_le_bytes());
        ace.extend(mask.to_le_bytes());
        ace.extend(sid);
        ace
    });
    let entries: Vec<&[u8]> = explicit.into_iter().chain(added.as_deref()).chain(inherited).collect();
    let total = 8 + entries.iter().map(|a| a.len()).sum::<usize>();
    let total16 = u16::try_from(total).map_err(|_| err("the access list would be too large"))?;
    let count16 = u16::try_from(entries.len()).map_err(|_| err("the access list would be too large"))?;
    let mut out = Vec::with_capacity(total);
    out.push(revision.max(ACL_REVISION));
    out.push(0);
    out.extend(total16.to_le_bytes());
    out.extend(count16.to_le_bytes());
    out.extend([0, 0]);
    for ace in entries {
        out.extend_from_slice(ace);
    }
    Ok(Some(out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_mitigation_lists_build() {
        // Builds the attribute lists in memory only (nothing is started).
        for v in &HELPER_VARIANTS {
            let mut list = MitigationList::new(v.mitigations, v.child_restricted.then_some(HELPER_CHILD_POLICY))
                .unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert!(!list.as_ptr().is_null());
        }
        assert_eq!(HELPER_CHILD_POLICY, 1);
        assert_eq!(HELPER_NO_DYNAMIC_CODE, 1 << 36);
    }

    #[test]
    fn helper_variants_go_from_strongest_to_the_0_1_28_floor() {
        let first = HELPER_VARIANTS[0];
        assert!(first.deny_only && first.child_restricted && first.detached);
        assert_eq!(first.mitigations, HELPER_BASE_MITIGATIONS | HELPER_NO_DYNAMIC_CODE);
        // The floor is exactly what module 0.1.28 used.
        let floor = HELPER_VARIANTS[HELPER_VARIANTS.len() - 1];
        assert_eq!(
            (
                floor.deny_only,
                floor.mitigations,
                floor.child_restricted,
                floor.detached
            ),
            (false, HELPER_BASE_MITIGATIONS, false, false)
        );
        // Each rung gives up something and never takes anything back; every rung keeps the base mitigations.
        for pair in HELPER_VARIANTS.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            assert!(b.deny_only <= a.deny_only, "{}", b.name);
            assert!(b.child_restricted <= a.child_restricted, "{}", b.name);
            assert!(b.detached <= a.detached, "{}", b.name);
            assert_eq!(b.mitigations & !a.mitigations, 0, "{}", b.name);
            assert_ne!(a, b);
            assert_eq!(b.mitigations & HELPER_BASE_MITIGATIONS, HELPER_BASE_MITIGATIONS);
        }
        let names: Vec<&str> = HELPER_VARIANTS.iter().map(|v| v.name).collect();
        assert_eq!(
            names,
            [
                "hardened",
                "children-allowed",
                "dynamic-code-allowed",
                "administrators-enabled",
                "0.1.28"
            ]
        );
    }

    #[test]
    fn startup_failures_move_down_the_ladder_and_nothing_else_does() {
        assert!(is_startup_failure(0xC000_0142));
        assert!(is_startup_failure(0xC000_0135));
        for code in [0, 2, 3, 4, 5, 101, 0x2000_1234, 0x2FFF_FFFF] {
            assert!(!is_startup_failure(code), "{code:#x}");
        }
        // The first variant dies at startup twice in a row, the second runs: its code comes back, the first is named.
        let mut tries = [0usize; 5];
        let (r, used, failed) = try_variants(0, |i| {
            tries[i] += 1;
            match i {
                0 => Attempt::StartFailed("exit code 0xc0000142".into()),
                _ => Attempt::Ran(7),
            }
        });
        assert_eq!(r.unwrap(), 7);
        assert_eq!(used, Some(1));
        assert_eq!(tries[..2], [2, 1]);
        assert_eq!(failed, vec!["hardened (exit code 0xc0000142)".to_string()]);
        // One failure alone (a passing shortage) never steps down.
        let mut first = true;
        let (r, used, failed) = try_variants(0, |_| {
            if std::mem::take(&mut first) {
                Attempt::StartFailed("exit code 0xc0000142".into())
            } else {
                Attempt::Ran(0)
            }
        });
        assert!(r.is_ok() && used == Some(0) && failed.is_empty());
        // A remembered start skips the variants that already failed.
        let mut tried = Vec::new();
        let (r, used, _) = try_variants(3, |i| {
            tried.push(i);
            Attempt::Ran(0)
        });
        assert!(r.is_ok());
        assert_eq!((used, tried), (Some(3), vec![3]));
        // A helper that started but then failed (a timeout) is not retried with a weaker token.
        let mut tried = 0;
        let (r, used, failed) = try_variants(0, |_| {
            tried += 1;
            Attempt::Failed(err("the helper did not finish in time"))
        });
        assert!(r.is_err() && used.is_none() && failed.is_empty() && tried == 1);
        // Every variant fails: an error naming them all.
        let (r, used, failed) = try_variants(0, |_| Attempt::StartFailed("x".into()));
        assert!(used.is_none());
        assert_eq!(failed.len(), HELPER_VARIANTS.len());
        assert!(r.unwrap_err().to_string().contains("0.1.28 (x)"));
        // A start past the end still tries the floor.
        let (_, used, _) = try_variants(99, |_| Attempt::Ran(0));
        assert_eq!(used, Some(HELPER_VARIANTS.len() - 1));
    }

    #[test]
    fn the_strongest_variant_is_tried_again_an_hour_after_a_step_down() {
        assert_eq!(first_variant(0, 0, 10_000_000), 0);
        assert_eq!(first_variant(2, 1_000, 1_000 + HELPER_RETRY_STRONGEST_MS - 1), 2);
        assert_eq!(first_variant(2, 1_000, 1_000 + HELPER_RETRY_STRONGEST_MS), 0);
        assert_eq!(
            first_variant(4, 5_000, 1_000),
            4,
            "a clock that went back keeps the step down"
        );
    }

    #[test]
    fn administrators_and_service_sids_are_deny_only_in_helpers() {
        assert!(helper_deny_only("S-1-5-32-544"));
        assert!(helper_deny_only("S-1-5-80-0"));
        assert!(helper_deny_only(
            "S-1-5-80-1234567890-1234567890-1234567890-1234567890-1234567890"
        ));
        for keep in [
            "S-1-5-18",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-6",
            "S-1-16-16384",
        ] {
            assert!(!helper_deny_only(keep), "{keep}");
        }
        // Read-only: this process's own groups parse (a developer's token has Administrators deny-only or enabled).
        let own = own_token(TOKEN_QUERY).unwrap();
        assert!(deny_only_groups(own.raw()).is_ok());
    }

    const LOGON: &str = "S-1-5-5-0-704012";

    fn allow(flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let mut ace = vec![0u8, flags];
        ace.extend(((8 + sid.len()) as u16).to_le_bytes());
        ace.extend(mask.to_le_bytes());
        ace.extend(sid);
        ace
    }

    fn deny(mask: u32, sid: &[u8]) -> Vec<u8> {
        let mut ace = allow(0, mask, sid);
        ace[0] = 1;
        ace
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let size = 8 + aces.iter().map(Vec::len).sum::<usize>();
        let mut out = vec![2u8, 0];
        out.extend((size as u16).to_le_bytes());
        out.extend((aces.len() as u16).to_le_bytes());
        out.extend([0, 0]);
        for a in aces {
            out.extend(a);
        }
        out
    }

    /// `S-1-5-18` and `S-1-5-32-544` in binary form.
    fn system() -> Vec<u8> {
        vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
    }
    fn admins() -> Vec<u8> {
        vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]
    }

    #[test]
    fn logon_sid_bytes() {
        let b = sid_bytes(LOGON).unwrap();
        assert_eq!(b.len(), 20);
        assert_eq!(&b[..8], &[1, 3, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&b[8..12], &5u32.to_le_bytes());
        assert_eq!(&b[12..16], &0u32.to_le_bytes());
        assert_eq!(&b[16..20], &704_012u32.to_le_bytes());
        assert!(sid_bytes("S-1-5-18").is_none());
        assert!(sid_bytes("S-1-5-21-1-2-3-1001").is_none());
    }

    #[test]
    fn logon_sid_bytes_match_windows() {
        // Read-only: converts a SID string with Windows and compares.
        let parsed = super::super::token::LocalSid::parse(LOGON).unwrap();
        // SAFETY: a valid SID from ConvertStringSidToSidW is 8 + 4 * count bytes long.
        let native = unsafe {
            let p = parsed.as_psid() as *const u8;
            std::slice::from_raw_parts(p, 8 + 4 * *p.add(1) as usize).to_vec()
        };
        assert_eq!(sid_bytes(LOGON).unwrap(), native);
    }

    #[test]
    fn grant_adds_one_allow_ace_after_explicit_entries() {
        let me = sid_bytes(LOGON).unwrap();
        let old = acl(&[
            deny(0x1, &admins()),
            allow(0, 0xF037F, &system()),
            allow(INHERITED_ACE, 0x1, &admins()),
        ]);
        let new = rebuild_dacl(Some(&old), &me, Some(WINSTA_RIGHTS)).unwrap().unwrap();
        let expected = acl(&[
            deny(0x1, &admins()),
            allow(0, 0xF037F, &system()),
            allow(0, WINSTA_RIGHTS, &me),
            allow(INHERITED_ACE, 0x1, &admins()),
        ]);
        assert_eq!(new, expected);
    }

    #[test]
    fn grant_is_idempotent() {
        let me = sid_bytes(LOGON).unwrap();
        let old = acl(&[allow(0, 0xF037F, &system())]);
        let once = rebuild_dacl(Some(&old), &me, Some(DESKTOP_RIGHTS)).unwrap().unwrap();
        let twice = rebuild_dacl(Some(&once), &me, Some(DESKTOP_RIGHTS)).unwrap().unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn revoke_removes_every_ace_of_that_sid_only() {
        let me = sid_bytes(LOGON).unwrap();
        let other = sid_bytes("S-1-5-5-0-704013").unwrap();
        let old = acl(&[
            allow(0, 0xF037F, &system()),
            allow(0, WINSTA_RIGHTS, &me),
            deny(0x2, &me),
            allow(0x0B, 0xF01FF, &me),
            allow(0, WINSTA_RIGHTS, &other),
        ]);
        let new = rebuild_dacl(Some(&old), &me, None).unwrap().unwrap();
        assert_eq!(
            new,
            acl(&[allow(0, 0xF037F, &system()), allow(0, WINSTA_RIGHTS, &other)])
        );
        assert_eq!(rebuild_dacl(Some(&new), &me, None).unwrap(), None);
    }

    #[test]
    fn object_aces_are_matched_by_their_sid() {
        let me = sid_bytes(LOGON).unwrap();
        let mut object_ace = vec![5u8, 0];
        object_ace.extend(((12 + 16 + me.len()) as u16).to_le_bytes());
        object_ace.extend(1u32.to_le_bytes());
        object_ace.extend(ACE_OBJECT_TYPE_PRESENT.to_le_bytes());
        object_ace.extend([0xAB; 16]);
        object_ace.extend(&me);
        assert_eq!(ace_sid(&object_ace), Some(&me[..]));
        let old = acl(&[object_ace, allow(0, 1, &system())]);
        let new = rebuild_dacl(Some(&old), &me, None).unwrap().unwrap();
        assert_eq!(new, acl(&[allow(0, 1, &system())]));
    }

    #[test]
    fn no_dacl_is_never_replaced() {
        let me = sid_bytes(LOGON).unwrap();
        assert!(rebuild_dacl(None, &me, Some(WINSTA_RIGHTS)).is_err());
        assert_eq!(rebuild_dacl(None, &me, None).unwrap(), None);
    }

    #[test]
    fn malformed_acls_are_refused() {
        let me = sid_bytes(LOGON).unwrap();
        let mut bad = acl(&[allow(0, 1, &system())]);
        bad[4] = 2; // claims two entries
        assert!(rebuild_dacl(Some(&bad), &me, Some(1)).is_err());
        let mut bad = acl(&[allow(0, 1, &system())]);
        bad[10] = 0xFF; // entry size past the end
        assert!(rebuild_dacl(Some(&bad), &me, Some(1)).is_err());
        assert!(rebuild_dacl(Some(&[2, 0, 4]), &me, Some(1)).is_err());
    }

    #[test]
    fn rights_masks_leave_out_ownership_changes() {
        const DELETE: u32 = 0x1_0000;
        const WRITE_DAC_RIGHT: u32 = 0x4_0000;
        const WRITE_OWNER: u32 = 0x8_0000;
        for rights in [WINSTA_RIGHTS, DESKTOP_RIGHTS] {
            assert_eq!(rights & (DELETE | WRITE_DAC_RIGHT | WRITE_OWNER), 0);
            assert_ne!(rights & 0x2_0000, 0); // READ_CONTROL
        }
        assert_eq!(WINSTA_RIGHTS & 0xFFFF, 0x037F); // WINSTA_ALL_ACCESS specific rights
        assert_eq!(DESKTOP_RIGHTS & 0xFFFF, 0x01FF); // DESKTOP_ALL specific rights
    }

    #[test]
    fn helper_arguments() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_helper_args(&s(&["grant", LOGON])), Some((AclOp::Grant, LOGON)));
        assert_eq!(parse_helper_args(&s(&["revoke", LOGON])), Some((AclOp::Revoke, LOGON)));
        assert_eq!(parse_helper_args(&s(&["grant"])), None);
        assert_eq!(parse_helper_args(&s(&["grant", LOGON, "x"])), None);
        assert_eq!(parse_helper_args(&s(&["Grant", LOGON])), None);
        assert_eq!(parse_helper_args(&s(&["grant", "S-1-1-0"])), None);
        assert_eq!(parse_helper_args(&s(&["grant", "S-1-5-32-545"])), None);
        assert_eq!(parse_helper_args(&s(&["desktop-acl", "grant", LOGON])), None);
        assert_eq!(helper_main(&s(&["grant", "S-1-1-0"])), HELPER_USAGE);
    }

    #[test]
    fn helper_refuses_unless_system() {
        // Not SYSTEM in a normal test run: refused before any object is opened.
        if !running_as_system() {
            let args = vec!["grant".to_string(), LOGON.to_string()];
            assert_eq!(helper_main(&args), HELPER_NOT_SYSTEM);
        }
    }

    #[test]
    fn helper_command_lines() {
        let exe = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe");
        assert_eq!(
            helper_command_line(exe, AclOp::Grant, LOGON).unwrap(),
            format!(r#""C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe" desktop-acl grant {LOGON}"#)
        );
        assert!(helper_command_line(exe, AclOp::Revoke, "S-1-1-0").is_err());
        assert!(grant(exe, 0, LOGON).is_err());
        assert!(grant(Path::new("broker.exe"), 1, LOGON).is_err());
        assert!(grant(exe, 1, "S-1-1-0").is_err());
    }

    /// The installed broker program, whose `desktop-acl` command the lab tests use as the helper.
    pub(crate) fn lab_broker_exe() -> std::path::PathBuf {
        std::env::var_os("ITKJ_JIT_BROKER_EXE")
            .map(Into::into)
            .unwrap_or_else(|| {
                let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
                std::path::PathBuf::from(pf).join(r"ITKJ\JIT\itkj-jit-broker.exe")
            })
    }

    #[test]
    #[ignore]
    fn lab_grant_and_revoke() {
        // Lab: run as SYSTEM on the test VM with a user signed in. Grants a made-up logon SID on WinSta0 and Default
        // in that session through the installed broker's helper (`ITKJ_JIT_BROKER_EXE`, default
        // `%ProgramFiles%\ITKJ\JIT\itkj-jit-broker.exe`), checks the helper exits 0, revokes it, and checks a second
        // revoke also succeeds.
        let session = super::super::sessions::list()
            .unwrap()
            .into_iter()
            .find(|s| s.user_sid.is_some())
            .unwrap();
        let exe = lab_broker_exe();
        grant(&exe, session.id, LOGON).unwrap();
        revoke(&exe, session.id, LOGON).unwrap();
        revoke(&exe, session.id, LOGON).unwrap();
    }
}
