//! Starting a lease's program (D4, D8): suspended, inside a job object, then resumed.
//!
//! OWNER: identity subagent B.

use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetSystemWindowsDirectoryW};
use windows_sys::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, JOB_OBJECT_MSG_EXIT_PROCESS,
    JOB_OBJECT_MSG_NEW_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_DEFAULT_ERROR_MODE, CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED};

use super::token::{context, is_service_account_sid, token_user_sid};
use super::{err, from_wide, wide, Handle};

/// The fixed `PATH` of an elevated program: Windows folders only, never the user's.
pub fn fixed_path(windows_dir: &Path) -> String {
    let w = windows_dir.display();
    format!(r"{w}\System32;{w};{w}\System32\Wbem;{w}\System32\WindowsPowerShell\v1.0\")
}

/// The fixed `PSModulePath` of an elevated program: the Windows PowerShell modules that ship with Windows.
pub fn fixed_module_path(windows_dir: &Path) -> String {
    format!(r"{}\System32\WindowsPowerShell\v1.0\Modules", windows_dir.display())
}

pub struct LaunchSpec<'a> {
    /// The lease token (`token::LeaseToken::primary`).
    pub token: &'a Handle,
    /// Absolute image path; also the first, quoted, element of the command line.
    pub image: &'a Path,
    /// The full command line, built by the caller (`"<image>" <arguments exact>`).
    pub command_line: &'a str,
    pub working_dir: &'a Path,
    /// Desktop, normally `WinSta0\Default`.
    pub desktop: &'a str,
}

#[derive(Debug, Clone)]
pub struct Started {
    pub pid: u32,
    /// Process creation time (FILETIME as u64), with the PID the identity of the process (PIDs are reused).
    pub created_at: u64,
}

/// Starts the program:
/// - environment: `CreateEnvironmentBlock(token, bInherit = FALSE)` (the account's own environment, never the
///   broker's or the requesting user's), then `PATH` replaced with [`fixed_path`], and `PSModulePath` limited to
///   `%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules`;
/// - `CreateProcessAsUserW(token, image, command_line, no inherited handles, CREATE_SUSPENDED |
///   CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE | CREATE_DEFAULT_ERROR_MODE, env, working_dir,
///   STARTUPINFOW{lpDesktop = desktop})`;
/// - a new unnamed job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and neither `JOB_OBJECT_LIMIT_BREAKAWAY_OK`
///   nor `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`, associated with a new I/O completion port for job notifications;
/// - `AssignProcessToJobObject`, then `ResumeThread`. If assigning fails the process is terminated (it never ran)
///   and the error returned.
///
/// The returned [`Job`] owns the job handle: dropping it kills everything in the job.
///
/// Refused before anything is created: a token whose user is SYSTEM, LocalService, or NetworkService; a relative
/// image or working folder; a command line that does not start with the quoted image. The job and its port are
/// made before the process, so a failure there never leaves a suspended process behind. Needs
/// `SeAssignPrimaryTokenPrivilege` and `SeIncreaseQuotaPrivilege` (LocalSystem holds both).
#[allow(dead_code)] // Closure works by SID now; kept for the lab tests.
pub fn start_in_job(spec: &LaunchSpec) -> io::Result<(Started, Job)> {
    create_suspended_in_job(spec)?.resume()
}

/// A process created suspended inside its job, not yet running. Dropping it (or [`Suspended::abandon`]) ends it:
/// the job is kill-on-close.
pub struct Suspended {
    pub started: Started,
    pub job: Job,
    thread: Handle,
}

impl Suspended {
    /// Lets the program run.
    pub fn resume(self) -> io::Result<(Started, Job)> {
        // SAFETY: `thread` is the primary thread of the suspended process.
        if unsafe { ResumeThread(self.thread.raw()) } == u32::MAX {
            let e = io::Error::last_os_error();
            let _ = self.job.terminate(1);
            return Err(context("the program could not be resumed", e));
        }
        Ok((self.started, self.job))
    }

    /// Ends the process before it ever ran.
    pub fn abandon(self) {
        let _ = self.job.terminate(1);
    }
}

/// As [`start_in_job`], but the process stays suspended (in its job) until [`Suspended::resume`].
pub fn create_suspended_in_job(spec: &LaunchSpec) -> io::Result<Suspended> {
    let user = token_user_sid(spec.token.raw())?;
    if is_service_account_sid(&user) {
        return Err(err(
            "refused: a lease program is never started as SYSTEM or a service account",
        ));
    }
    if !spec.image.is_absolute() || !spec.working_dir.is_absolute() {
        return Err(err(
            "refused: the program and its working folder must be absolute paths",
        ));
    }
    if !command_line_starts_with_image(spec.command_line, spec.image) {
        return Err(err(
            "refused: the command line does not start with the quoted program path",
        ));
    }
    if spec.desktop.is_empty() || spec.desktop.contains('\0') || spec.command_line.contains('\0') {
        return Err(err("refused: NUL characters in the desktop or command line"));
    }

    let windows_dir = windows_dir();
    let vars = lease_environment(user_environment(spec.token)?, &windows_dir);
    let env = env_block(&vars);
    let job = Job::new()?;

    let image_w = wide(spec.image);
    let mut line_w = wide(spec.command_line);
    let cwd_w = wide(spec.working_dir);
    let mut desktop_w = wide(spec.desktop);
    // SAFETY: zero is a valid bit pattern for both plain-data structs.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.lpDesktop = desktop_w.as_mut_ptr();
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE | CREATE_DEFAULT_ERROR_MODE;
    // SAFETY: every pointer refers to a live, NUL-terminated buffer owned by this function; the command line buffer
    // is mutable as required; no handles are inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            spec.token.raw(),
            image_w.as_ptr(),
            line_w.as_mut_ptr(),
            null(),
            null(),
            0,
            flags,
            env.as_ptr() as *const c_void,
            cwd_w.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(context("the program could not be started", io::Error::last_os_error()));
    }
    let process = Handle(info.hProcess);
    let thread = Handle(info.hThread);

    let fail = |e: io::Error| -> io::Error {
        // SAFETY: `process` is a valid process handle with full access; it is still suspended and never ran.
        unsafe {
            TerminateProcess(process.raw(), 1);
            WaitForSingleObject(process.raw(), 5_000);
        }
        e
    };

    let created_at = process_created_at(process.raw()).map_err(fail)?;
    // SAFETY: both handles are valid.
    if unsafe { AssignProcessToJobObject(job.job.raw(), process.raw()) } == 0 {
        return Err(fail(context(
            "the program could not be placed in its job",
            io::Error::last_os_error(),
        )));
    }
    Ok(Suspended {
        started: Started {
            pid: info.dwProcessId,
            created_at,
        },
        job,
        thread,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEvent {
    NewProcess(u32),
    ExitProcess(u32),
    /// No process left in the job.
    ActiveZero,
}

/// A job object with its completion port. Kill-on-close: dropping it ends every process inside.
pub struct Job {
    pub(crate) job: Handle,
    pub(crate) port: Handle,
}

impl Job {
    /// A new unnamed kill-on-close job without breakaway, with its own completion port.
    pub(crate) fn new() -> io::Result<Job> {
        // SAFETY: default security, no name; the handle is checked and owned right after.
        let job = Handle::checked(unsafe { CreateJobObjectW(null(), null()) })?;
        // SAFETY: zero is a valid bit pattern for this plain-data struct.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = job_limit_flags();
        // SAFETY: the buffer is exactly one JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        let ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                &limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(context("the job limits could not be set", io::Error::last_os_error()));
        }
        // SAFETY: a new port not tied to any file; the handle is checked and owned right after.
        let port = Handle::checked(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) })?;
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: job.raw(),
            CompletionPort: port.raw(),
        };
        // SAFETY: the buffer is exactly one JOBOBJECT_ASSOCIATE_COMPLETION_PORT.
        let ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectAssociateCompletionPortInformation,
                &association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT as *const c_void,
                std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        };
        if ok == 0 {
            return Err(context(
                "the job's completion port could not be set",
                io::Error::last_os_error(),
            ));
        }
        Ok(Job { job, port })
    }

    /// Waits up to `timeout` for the next notification (`GetQueuedCompletionStatus` on the port). Notifications
    /// other than new process, process exit, and no process left are skipped.
    pub fn next_event(&self, timeout: Duration) -> Option<JobEvent> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let ms = remaining.as_millis().min(u32::MAX as u128 - 1) as u32;
            let mut message = 0u32;
            let mut key = 0usize;
            let mut overlapped: *mut OVERLAPPED = null_mut();
            // SAFETY: the port is valid; for job notifications `overlapped` carries the process ID, not a pointer,
            // and is never dereferenced.
            let ok = unsafe { GetQueuedCompletionStatus(self.port.raw(), &mut message, &mut key, &mut overlapped, ms) };
            if ok == 0 {
                return None;
            }
            if key == self.job.raw() as usize {
                if let Some(event) = job_event(message, overlapped as usize as u32) {
                    return Some(event);
                }
            }
            if remaining.is_zero() {
                return None;
            }
        }
    }

    /// `TerminateJobObject`.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: the job handle is valid.
        if unsafe { TerminateJobObject(self.job.raw(), exit_code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// PIDs still in the job (`JobObjectBasicProcessIdList`).
    pub fn pids(&self) -> io::Result<Vec<u32>> {
        let header = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
        let mut capacity = 64usize;
        loop {
            let bytes = header + capacity * std::mem::size_of::<usize>();
            let mut buffer = vec![0u64; bytes.div_ceil(8)];
            // SAFETY: the buffer is `bytes` long and aligned for the struct.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.job.raw(),
                    JobObjectBasicProcessIdList,
                    buffer.as_mut_ptr() as *mut c_void,
                    bytes as u32,
                    null_mut(),
                )
            };
            if ok == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(ERROR_MORE_DATA as i32) && capacity < 1 << 16 {
                    capacity *= 4;
                    continue;
                }
                return Err(e);
            }
            // SAFETY: the buffer holds the struct; the IDs follow the header and never exceed `capacity`.
            unsafe {
                let base = buffer.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST;
                let assigned = (*base).NumberOfAssignedProcesses as usize;
                let listed = ((*base).NumberOfProcessIdsInList as usize).min(capacity);
                if assigned > listed && capacity < 1 << 16 {
                    capacity = (assigned + 16).next_power_of_two();
                    continue;
                }
                let first = (buffer.as_ptr() as *const u8).add(header) as *const usize;
                return Ok(std::slice::from_raw_parts(first, listed)
                    .iter()
                    .map(|&p| p as u32)
                    .collect());
            }
        }
    }
}

/// The image path of a process (`QueryFullProcessImageNameW`), `None` when it cannot be opened. Read-only.
pub fn process_image(pid: u32) -> Option<PathBuf> {
    // SAFETY: the handle is checked and owned right after.
    let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if !process.is_valid() {
        return None;
    }
    image_of(process.raw())
}

// ------------------------------------------------------------------ helpers

/// The image path of an open process (needs `PROCESS_QUERY_LIMITED_INFORMATION`).
pub(crate) fn image_of(process: HANDLE) -> Option<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    let mut len = buffer.len() as u32;
    // SAFETY: the buffer is as long as `len` says.
    if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buffer[..len as usize])))
}

/// The Windows folder (`GetSystemWindowsDirectoryW`), `C:\Windows` when it cannot be read.
pub(crate) fn windows_dir() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer length is passed to the call.
    let len = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(from_wide(&buffer[..len]))
}

/// Kill on close; never breakaway.
const fn job_limit_flags() -> u32 {
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
}

const _: () = assert!(job_limit_flags() & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) == 0);

/// A job notification as an event; `None` for the ones the broker does not report.
fn job_event(message: u32, pid: u32) -> Option<JobEvent> {
    match message {
        JOB_OBJECT_MSG_NEW_PROCESS => Some(JobEvent::NewProcess(pid)),
        JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => Some(JobEvent::ExitProcess(pid)),
        JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => Some(JobEvent::ActiveZero),
        _ => None,
    }
}

/// `"<image>"` and then either nothing or a space.
fn command_line_starts_with_image(line: &str, image: &Path) -> bool {
    let Some(image) = image.to_str() else { return false };
    if image.contains('"') {
        return false;
    }
    let quoted = format!("\"{image}\"");
    line.strip_prefix(&quoted)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// How long ago process `pid` started (its creation time against the system clock, in milliseconds), or `None` when it
/// cannot be opened.
pub fn process_age_ms(pid: u32) -> Option<u64> {
    // SAFETY: the handle is checked and owned right after.
    let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if !process.is_valid() {
        return None;
    }
    let created = process_created_at(process.raw()).ok()?;
    let mut now = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: one plain out value.
    unsafe { GetSystemTimeAsFileTime(&mut now) };
    let now = ((now.dwHighDateTime as u64) << 32) | now.dwLowDateTime as u64;
    Some(now.saturating_sub(created) / 10_000)
}

fn process_created_at(process: HANDLE) -> io::Result<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: four plain out values.
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

/// A token's own environment (`CreateEnvironmentBlock(token, FALSE)`), never this process's.
pub(crate) fn user_environment(token: &Handle) -> io::Result<Vec<(String, String)>> {
    let mut block: *mut c_void = null_mut();
    // SAFETY: on success `block` is an environment block that is parsed and then released.
    unsafe {
        if CreateEnvironmentBlock(&mut block, token.raw(), 0) == 0 {
            return Err(context(
                "the account's environment could not be built",
                io::Error::last_os_error(),
            ));
        }
        let vars = parse_env_block(block as *const u16);
        DestroyEnvironmentBlock(block);
        Ok(vars)
    }
}

/// Parses a `CreateEnvironmentBlock` result (`NAME=value\0...\0\0`).
///
/// # Safety
/// `block` must point at a double-NUL-terminated UTF-16 environment block.
unsafe fn parse_env_block(block: *const u16) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = block;
    loop {
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        let entry = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        // Entries such as "=C:=C:\" start with '='; the name ends at the next one.
        let first = entry.chars().next().map(char::len_utf8).unwrap_or(0);
        if let Some(pos) = entry[first..].find('=') {
            let (name, value) = entry.split_at(first + pos);
            out.push((name.to_string(), value[1..].to_string()));
        }
        p = p.add(len + 1);
    }
    out
}

/// The account's variables with `PATH` and `PSModulePath` replaced by the fixed values.
fn lease_environment(mut vars: Vec<(String, String)>, windows_dir: &Path) -> Vec<(String, String)> {
    vars.retain(|(k, _)| !k.eq_ignore_ascii_case("PATH") && !k.eq_ignore_ascii_case("PSModulePath"));
    vars.push(("PATH".into(), fixed_path(windows_dir)));
    vars.push(("PSModulePath".into(), fixed_module_path(windows_dir)));
    vars
}

/// A `CREATE_UNICODE_ENVIRONMENT` block. Variables with a NUL in them are left out.
pub(crate) fn env_block(vars: &[(String, String)]) -> Vec<u16> {
    let mut block = Vec::new();
    for (key, value) in vars {
        if key.is_empty() || key.contains('\0') || value.contains('\0') {
            continue;
        }
        block.extend(key.encode_utf16());
        block.push(b'=' as u16);
        block.extend(value.encode_utf16());
        block.push(0);
    }
    block.push(0);
    if block.len() == 1 {
        block.push(0);
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_never_allows_breakaway() {
        let flags = job_limit_flags();
        assert_eq!(
            flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        );
        assert_eq!(
            flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK),
            0
        );
    }

    #[test]
    fn job_events() {
        assert_eq!(
            job_event(JOB_OBJECT_MSG_NEW_PROCESS, 42),
            Some(JobEvent::NewProcess(42))
        );
        assert_eq!(
            job_event(JOB_OBJECT_MSG_EXIT_PROCESS, 42),
            Some(JobEvent::ExitProcess(42))
        );
        assert_eq!(
            job_event(JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, 7),
            Some(JobEvent::ExitProcess(7))
        );
        assert_eq!(
            job_event(JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0),
            Some(JobEvent::ActiveZero)
        );
        assert_eq!(job_event(1, 0), None);
    }

    #[test]
    fn command_line_must_start_with_the_quoted_image() {
        let image = Path::new(r"C:\Program Files\App\app.exe");
        assert!(command_line_starts_with_image(
            r#""C:\Program Files\App\app.exe""#,
            image
        ));
        assert!(command_line_starts_with_image(
            r#""C:\Program Files\App\app.exe" /quiet"#,
            image
        ));
        assert!(!command_line_starts_with_image(
            r#"C:\Program Files\App\app.exe /quiet"#,
            image
        ));
        assert!(!command_line_starts_with_image(
            r#""C:\Program Files\App\app.exe"x"#,
            image
        ));
        assert!(!command_line_starts_with_image(
            r#""C:\Program Files\App\app.exe.bat""#,
            image
        ));
        assert!(!command_line_starts_with_image(
            r#""C:\Other.exe" "C:\Program Files\App\app.exe""#,
            image
        ));
    }

    #[test]
    fn environment_gets_fixed_paths() {
        let w = Path::new(r"C:\Windows");
        let vars = vec![
            ("Path".to_string(), r"C:\Users\evil\bin".to_string()),
            ("PSMODULEPATH".to_string(), r"C:\Users\evil\Modules".to_string()),
            ("USERPROFILE".to_string(), r"C:\Users\itkjjit_0a1b2c3d".to_string()),
        ];
        let out = lease_environment(vars, w);
        assert_eq!(out.iter().filter(|(k, _)| k.eq_ignore_ascii_case("path")).count(), 1);
        assert_eq!(
            out.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("psmodulepath"))
                .count(),
            1
        );
        let get = |n: &str| out.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(
            get("PATH"),
            r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\"
        );
        assert_eq!(
            get("PSModulePath"),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"
        );
        assert_eq!(get("USERPROFILE"), r"C:\Users\itkjjit_0a1b2c3d");
    }

    #[test]
    fn env_block_round_trip() {
        let vars = vec![
            ("A".to_string(), "1".to_string()),
            ("=C:".to_string(), r"C:\".to_string()),
        ];
        let block = env_block(&vars);
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        // SAFETY: `block` is double-NUL-terminated.
        let parsed = unsafe { parse_env_block(block.as_ptr()) };
        assert_eq!(parsed, vars);
        assert_eq!(env_block(&[]), vec![0, 0]);
    }

    #[test]
    fn read_only_process_queries() {
        // Read-only: this process's own image and the Windows folder.
        let me = process_image(std::process::id()).unwrap();
        assert_eq!(me.file_name(), std::env::current_exe().unwrap().file_name());
        assert!(windows_dir().join("System32").is_dir());
        assert!(process_image(u32::MAX - 3).is_none());
    }

    #[test]
    fn a_job_reports_nothing_while_empty() {
        // Creates only an empty job object owned by this test process (no process is placed in it).
        let job = Job::new().unwrap();
        assert!(job.pids().unwrap().is_empty());
        assert_eq!(job.next_event(Duration::from_millis(10)), None);
    }

    #[test]
    #[ignore]
    fn lab_full_lease() {
        // Lab: run as SYSTEM on the test VM with a test user signed in. Creates a temporary administrator,
        // signs it in elevated into an active session, loads its profile, grants its logon SID the desktop through the
        // installed broker's helper (`ITKJ_JIT_BROKER_EXE`), starts %SystemRoot%\System32\notepad.exe in a job (checks: not SYSTEM, elevated, in the job, NewProcess
        // event), terminates the job (ExitProcess and ActiveZero events, either order), revokes the desktop, kills anything left
        // of the account, disables it, removes its rights, deletes it, unloads and deletes its profile.
        use super::super::{accounts, desktop, procs, profile, sessions, token};
        use zeroize::Zeroizing;
        assert!(token::running_as_system());
        let session = sessions::list()
            .unwrap()
            .into_iter()
            .find(|s| s.state == sessions::ConnectState::Active)
            .unwrap()
            .id;
        let prefix = kajigger_jit_common::consts::TEMP_ACCOUNT_PREFIX;
        let name = format!(
            "{prefix}{}",
            crate::util::hex(&crate::util::random_bytes::<4>().unwrap())
        );
        let pw = Zeroizing::new(crate::util::hex(&crate::util::random_bytes::<32>().unwrap()) + "Aa!");
        let expires = time::OffsetDateTime::now_utc().unix_timestamp() + 3600;
        let sid = accounts::create_temp_admin(&name, &pw, "ITKJ JIT temporary account lab", expires).unwrap();
        // Whatever happens below (a failed assertion included), the account and its profile go. Declared before the
        // token and profile handles, so it runs after they are dropped.
        struct Cleanup {
            name: String,
            sid: String,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = accounts::disable_by_sid(&self.sid);
                let _ = accounts::remove_from_administrators(&self.sid);
                let _ = procs::kill_user(&self.sid);
                let _ = accounts::remove_rights(&self.sid);
                let _ = accounts::delete_by_sid(&self.sid);
                let _ = profile::delete(&self.sid, &self.name);
            }
        }
        let _cleanup = Cleanup {
            name: name.clone(),
            sid: sid.clone(),
        };
        let lease = token::logon_elevated(&name, &pw, session).unwrap();
        assert_eq!(lease.user_sid, sid);
        let loaded = profile::load(&lease.primary, &name).unwrap();
        let exe = super::super::desktop::tests::lab_broker_exe();
        desktop::grant(&exe, session, &lease.logon_sid).unwrap();
        let image = windows_dir().join(r"System32\notepad.exe");
        let line = format!("\"{}\"", image.display());
        let spec = LaunchSpec {
            token: &lease.primary,
            image: &image,
            command_line: &line,
            working_dir: &windows_dir(),
            desktop: r"WinSta0\Default",
        };
        let (started, job) = start_in_job(&spec).unwrap();
        assert!(job.pids().unwrap().contains(&started.pid));
        assert_eq!(
            job.next_event(Duration::from_secs(5)),
            Some(JobEvent::NewProcess(started.pid))
        );
        assert_eq!(procs::of_user(&sid).unwrap(), vec![started.pid]);
        job.terminate(1).unwrap();
        // Both events arrive, in either order (Windows may report the job empty first).
        let mut events = Vec::new();
        while events.len() < 2 {
            match job.next_event(Duration::from_secs(5)) {
                Some(e) => events.push(e),
                None => break,
            }
        }
        assert!(events.contains(&JobEvent::ExitProcess(started.pid)), "{events:?}");
        assert!(events.contains(&JobEvent::ActiveZero), "{events:?}");
        drop(job);
        desktop::revoke(&exe, session, &lease.logon_sid).unwrap();
        let report = procs::kill_user(&sid).unwrap();
        assert!(report.failed.is_empty());
        accounts::disable(&name).unwrap();
        drop(lease);
        loaded.unload();
        accounts::remove_rights(&sid).unwrap();
        accounts::delete(&name).unwrap();
        assert_eq!(profile::delete(&sid, &name).unwrap(), profile::Deletion::Done);
        assert!(!profile::exists(&sid));
        assert!(!accounts::sid_exists(&sid));
    }
}
