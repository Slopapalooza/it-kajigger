//! The Ghost Shell terminal: a pseudoconsole (ConPTY) the agent owns, running
//! a shell in the agent's own account (protocol 11.3).
//!
//! - Input reaches the shell only while the technician's lease is live.
//! - The shell and everything it starts run in a job object with a CPU and
//!   memory cap, no clipboard, and no way to create or switch desktops.
//! - Every half second the agent looks for visible windows owned by a process
//!   in the job and ends that process, with a note in the output: Ghost Shell
//!   shows no windows anywhere.
//! - "With the user's context" the shell is still SYSTEM. PowerShell's `HKCU:`
//!   is their registry and `ITKJ_USER*` variables name them and their folders.
//!   Nothing else comes from them: their PATH, module path, and other
//!   variables are theirs to change, so a SYSTEM shell never takes them. It
//!   starts in System32 like the plain terminal, not in their profile: the
//!   user can write there, and a program run from it may load a library they
//!   planted. Going to their folder is the technician's explicit choice.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use kajigger_common::protocol::{AgentMessage, GhostTermOut, GhostTermState};
use tokio::sync::mpsc;
use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{COORD, HPCON};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcess,
    QueryFullProcessImageNameW, ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES,
    STARTUPINFOEXW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowLongW, GetWindowThreadProcessId, GWL_STYLE, WS_CAPTION, WS_VISIBLE,
};

use crate::core::Core;
use crate::platform::win::{wide, Handle};
use crate::proc::UserContext;

/// Output is sent in chunks of at most this many bytes.
const CHUNK: usize = 32 * 1024;
/// After this much output the agent stops forwarding it.
const OUTPUT_CAP: u64 = 50 * 1024 * 1024;
const MAX_LEASE: Duration = Duration::from_secs(10);
const WINDOW_CHECK: Duration = Duration::from_millis(500);
/// Half of the machine's CPU, in hundredths of a percent.
const CPU_CAP: u32 = 5000;
const MEMORY_CAP: usize = 4 << 30;
const MAX_INPUT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    PowerShell,
    Cmd,
}

impl Shell {
    pub fn parse(s: Option<&str>) -> Shell {
        if s == Some("cmd") {
            Shell::Cmd
        } else {
            Shell::PowerShell
        }
    }

    /// The program and its command line. With the user's context the shell's first command shows a note naming the
    /// user's profile and, for PowerShell, points `HKCU:` at their registry; it does not move into the profile (see
    /// the module notes). Those commands are fixed text: everything about the user comes from `ITKJ_USER*` variables,
    /// so a user name can never become part of a command (one may contain `&` or `'`).
    fn command_line(self, user_context: bool) -> (String, String) {
        let system = crate::platform::win::system_dir();
        match self {
            Shell::PowerShell => {
                let exe = system
                    .join(r"WindowsPowerShell\v1.0\powershell.exe")
                    .to_string_lossy()
                    .into_owned();
                // Not -EncodedCommand: security tools flag encoded PowerShell started by a service.
                let line = if user_context {
                    format!("\"{exe}\" -NoLogo -NoProfile -NoExit -Command \"{POWERSHELL_USER_CONTEXT}\"")
                } else {
                    format!("\"{exe}\" -NoLogo -NoProfile")
                };
                (exe, line)
            }
            Shell::Cmd => {
                let exe = system.join("cmd.exe").to_string_lossy().into_owned();
                let line = if user_context {
                    format!("\"{exe}\" /K echo {CMD_USER_CONTEXT}")
                } else {
                    format!("\"{exe}\"")
                };
                (exe, line)
            }
        }
    }
}

/// PowerShell's first command with the user's context. No double quotes: it is one argument of the command line.
const POWERSHELL_USER_CONTEXT: &str = "Remove-PSDrive -Name HKCU -Force; \
New-PSDrive -Name HKCU -PSProvider Registry -Root ('HKEY_USERS\\' + $env:ITKJ_USER_SID) -Scope Global | Out-Null; \
Write-Host ('SYSTEM, with the context of ' + $env:ITKJ_USER + ': HKCU: is their registry. whoami still says SYSTEM. \
Their profile is ' + $env:ITKJ_USER_PROFILE + '; this shell starts in System32 because they can write to their \
folders (cd $env:ITKJ_USER_PROFILE to go there). Their folders: $env:ITKJ_USER_PROFILE, $env:ITKJ_USER_APPDATA, \
$env:ITKJ_USER_LOCALAPPDATA') -ForegroundColor DarkGray";

/// A folder on a drive of this computer (`C:\...`): not a share, not a device path, nothing that would make the SYSTEM
/// shell connect to another computer when it goes there.
pub fn is_local_folder(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3
        && b.len() <= 260
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !path.chars().any(char::is_control)
        && !path.split('\\').any(|part| part == "..")
}

/// The profile folder Windows registered for a user (`ProfileList`, which only administrators can change).
fn registered_profile(sid: &str) -> Option<String> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    if !UserContext::sid_is_valid(sid) {
        return None;
    }
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"),
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()?;
    let raw: String = key.get_value("ProfileImagePath").ok()?;
    let raw_w = wide(&raw);
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the source is NUL-terminated and the destination's length is passed.
    let len = unsafe { ExpandEnvironmentStringsW(raw_w.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len > buffer.len() {
        return None;
    }
    let expanded = String::from_utf16_lossy(&buffer[..len - 1]);
    is_local_folder(&expanded).then_some(expanded)
}

/// The signed-in user's context with folders the user cannot redirect. The context's paths come from the user's own
/// environment block, where they can redefine `USERPROFILE` and their application data folders. The technician goes
/// to these folders from the SYSTEM shell: pointed at `\\host\share` it would connect to that host and sign in to it as the
/// computer (which a relay attack can use), and pointed at a folder of the user's choosing it would find their
/// programs and libraries first. The profile therefore comes from `ProfileList`, and the other folders are passed on
/// only when they are on a drive of this computer.
fn trusted_context(mut context: UserContext, registered: Option<String>) -> Result<UserContext, String> {
    context.profile = registered.ok_or("the signed-in user's profile folder is not registered on this device")?;
    if !is_local_folder(&context.appdata) {
        context.appdata.clear();
    }
    if !is_local_folder(&context.local_appdata) {
        context.local_appdata.clear();
    }
    Ok(context)
}

/// cmd's note with the user's context. Only the SID (digits and dashes, checked) is expanded: a profile path may hold
/// `&`, which cmd would run as a second command.
const CMD_USER_CONTEXT: &str = "SYSTEM, with the signed-in user's context: their registry is HKU\\%ITKJ_USER_SID%. \
whoami still says SYSTEM. This shell starts in System32 because they can write to their folders. Type set ITKJ_ \
to see their folders; ITKJ_USER_PROFILE is their profile.";

enum Chunk {
    Data(Vec<u8>),
    Ended {
        state: GhostTermState,
        exit_code: Option<i64>,
        error: Option<String>,
    },
}

pub struct Terminal {
    pub workspace_id: i64,
    pub term_id: String,
    /// Whose context the shell has (`DOMAIN\name`), when it has one.
    pub user: Option<String>,
    hpc: Mutex<HPCON>,
    job: Handle,
    process: Handle,
    input: std::sync::mpsc::SyncSender<Vec<u8>>,
    lease_until: Mutex<Option<Instant>>,
    closed: AtomicBool,
    out: mpsc::Sender<Chunk>,
}

fn clamp_size(cols: Option<u16>, rows: Option<u16>) -> COORD {
    COORD {
        X: cols.unwrap_or(120).clamp(20, 500) as i16,
        Y: rows.unwrap_or(34).clamp(5, 200) as i16,
    }
}

fn pipe() -> std::io::Result<(Handle, Handle)> {
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    // SAFETY: both out-pointers are valid; the handles are wrapped (and closed) below.
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((Handle(read), Handle(write)))
}

fn set_job_limits(job: &Handle) {
    // SAFETY: each structure is plain data passed with its exact size.
    unsafe {
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.JobMemoryLimit = MEMORY_CAP;
        if SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of_val(&limits) as u32,
        ) == 0
        {
            log::warn!(target: "ghost", "could not set the terminal's memory limit: {}", std::io::Error::last_os_error());
        }
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        };
        if SetInformationJobObject(
            job.raw(),
            JobObjectBasicUIRestrictions,
            &ui as *const _ as *const c_void,
            std::mem::size_of_val(&ui) as u32,
        ) == 0
        {
            log::warn!(target: "ghost", "could not set the terminal's UI limits: {}", std::io::Error::last_os_error());
        }
        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
        cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu.Anonymous.CpuRate = CPU_CAP;
        if SetInformationJobObject(
            job.raw(),
            JobObjectCpuRateControlInformation,
            &cpu as *const _ as *const c_void,
            std::mem::size_of_val(&cpu) as u32,
        ) == 0
        {
            log::warn!(target: "ghost", "could not set the terminal's CPU limit: {}", std::io::Error::last_os_error());
        }
    }
}

/// The pseudoconsole functions. Windows has them from Windows 10 1809 and Windows Server 2019, so they are looked up
/// when a terminal first opens: imported directly, they kept the whole agent from starting on older Windows.
struct ConPty {
    create: CreateFn,
    resize: ResizeFn,
    close: CloseFn,
}

type CreateFn = unsafe extern "system" fn(COORD, HANDLE, HANDLE, u32, *mut HPCON) -> HRESULT;
type ResizeFn = unsafe extern "system" fn(HPCON, COORD) -> HRESULT;
type CloseFn = unsafe extern "system" fn(HPCON);
type AnyFn = unsafe extern "system" fn() -> isize;

const NEEDS_CONPTY: &str = "the terminal needs Windows 10 1809 or Windows Server 2019 or later";

fn conpty() -> Option<&'static ConPty> {
    static API: OnceLock<Option<ConPty>> = OnceLock::new();
    API.get_or_init(|| {
        let name = wide("kernel32.dll");
        // SAFETY: kernel32 is loaded in every process and never unloaded; each symbol is cast to the signature
        // Windows documents for it.
        unsafe {
            let kernel32 = GetModuleHandleW(name.as_ptr());
            if kernel32.is_null() {
                return None;
            }
            let create = GetProcAddress(kernel32, c"CreatePseudoConsole".as_ptr().cast())?;
            let resize = GetProcAddress(kernel32, c"ResizePseudoConsole".as_ptr().cast())?;
            let close = GetProcAddress(kernel32, c"ClosePseudoConsole".as_ptr().cast())?;
            Some(ConPty {
                create: std::mem::transmute::<AnyFn, CreateFn>(create),
                resize: std::mem::transmute::<AnyFn, ResizeFn>(resize),
                close: std::mem::transmute::<AnyFn, CloseFn>(close),
            })
        }
    })
    .as_ref()
}

/// Closes a pseudoconsole that `spawn` created (so the functions were found).
///
/// # Safety
/// `hpc` must be an open pseudoconsole, closed only this once.
unsafe fn close_pty(hpc: HPCON) {
    if let Some(api) = conpty() {
        // SAFETY: as the caller promises.
        unsafe { (api.close)(hpc) }
    }
}

/// Resizes a pseudoconsole that `spawn` created.
///
/// # Safety
/// `hpc` must be an open pseudoconsole.
unsafe fn resize_pty(hpc: HPCON, size: COORD) {
    if let Some(api) = conpty() {
        // SAFETY: as the caller promises.
        unsafe { (api.resize)(hpc, size) };
    }
}

/// Starts the shell in a new pseudoconsole, with the signed-in user's context when one is given. Returns the
/// process, its job, the pseudoconsole, and our pipe ends.
fn spawn(
    shell: Shell,
    size: COORD,
    context: Option<&UserContext>,
) -> Result<(Handle, Handle, HPCON, Handle, Handle), String> {
    // With a context the shell gets the agent's own environment plus the ITKJ_USER* names, never the user's own.
    let env = match context {
        Some(c) if !UserContext::sid_is_valid(&c.sid) => {
            return Err(format!("the signed-in user's SID looks wrong: {}", c.sid));
        }
        Some(c) => Some(
            crate::proc::own_env_block(&c.variables())
                .map_err(|e| format!("could not prepare the shell's environment: {e}"))?,
        ),
        None => None,
    };
    let api = conpty().ok_or(NEEDS_CONPTY)?;
    let (in_read, in_write) = pipe().map_err(|e| format!("could not create the input pipe: {e}"))?;
    let (out_read, out_write) = pipe().map_err(|e| format!("could not create the output pipe: {e}"))?;
    let mut hpc: HPCON = 0;
    // SAFETY: the pipe ends are valid; the pseudoconsole duplicates them.
    let hr = unsafe { (api.create)(size, in_read.raw(), out_write.raw(), 0, &mut hpc) };
    if hr != 0 {
        return Err(format!("could not create a pseudoconsole: 0x{:08x}", hr as u32));
    }
    // The pseudoconsole holds its own copies.
    drop(in_read);
    drop(out_write);

    let close_hpc = |hpc: HPCON| {
        // SAFETY: the pseudoconsole was created above and is closed once on this path.
        unsafe { close_pty(hpc) }
    };

    // SAFETY: zero is a valid STARTUPINFOEXW; the attribute list is filled in below.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    // Without this a child can end up with the agent's own standard handles instead of the pseudoconsole.
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;

    let mut size_needed = 0usize;
    // SAFETY: the first call only asks for the size of a one-attribute list.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size_needed) };
    let mut list = vec![0u64; size_needed.div_ceil(8).max(1)];
    let list_ptr = list.as_mut_ptr() as *mut c_void;
    // SAFETY: `list` is at least `size_needed` bytes and lives until DeleteProcThreadAttributeList.
    unsafe {
        if InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut size_needed) == 0 {
            close_hpc(hpc);
            return Err(format!(
                "could not prepare the process attributes: {}",
                std::io::Error::last_os_error()
            ));
        }
        if UpdateProcThreadAttribute(
            list_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const c_void,
            std::mem::size_of::<HPCON>(),
            null_mut(),
            null(),
        ) == 0
        {
            DeleteProcThreadAttributeList(list_ptr);
            close_hpc(hpc);
            return Err(format!(
                "could not attach the pseudoconsole: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    startup.lpAttributeList = list_ptr;

    let (program, line) = shell.command_line(context.is_some());
    let program_w = wide(&program);
    let mut line_w = wide(&line);
    // System32 either way: only administrators can write there, so nothing a user planted is run or loaded by name.
    let cwd_w = wide(crate::platform::win::system_dir());
    // SAFETY: zero is a valid PROCESS_INFORMATION.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer refers to a live, NUL-terminated buffer; handles are not inherited.
    let created = unsafe {
        CreateProcessW(
            program_w.as_ptr(),
            line_w.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ref().map_or(null(), |e| e.as_ptr() as *const c_void),
            cwd_w.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    let spawn_error = (created == 0).then(std::io::Error::last_os_error);
    // SAFETY: the list was initialized above and is no longer needed.
    unsafe { DeleteProcThreadAttributeList(list_ptr) };
    if let Some(e) = spawn_error {
        close_hpc(hpc);
        return Err(format!("could not start {program}: {e}"));
    }
    let process = Handle(info.hProcess);
    let thread = Handle(info.hThread);
    // SAFETY: plain calls on handles owned here.
    let job = unsafe { Handle(CreateJobObjectW(null(), null())) };
    if !job.is_valid() {
        // SAFETY: the process was created suspended and never ran.
        unsafe { TerminateProcess(process.raw(), 1) };
        close_hpc(hpc);
        return Err(format!(
            "could not create a job object: {}",
            std::io::Error::last_os_error()
        ));
    }
    set_job_limits(&job);
    // SAFETY: as above.
    unsafe {
        if AssignProcessToJobObject(job.raw(), process.raw()) == 0 {
            let e = std::io::Error::last_os_error();
            TerminateProcess(process.raw(), 1);
            close_hpc(hpc);
            return Err(format!("could not place the shell in its job object: {e}"));
        }
        ResumeThread(thread.raw());
    }
    Ok((process, job, hpc, in_write, out_read))
}

/// Room for process IDs on the first try; most terminals have a handful of processes.
const JOB_PIDS_FIRST: usize = 1023;
/// The most process IDs ever asked for (512 KiB of buffer). The job's 4 GiB cap ends a shell long before this.
const JOB_PIDS_MAX: usize = 65_535;

/// Process IDs currently in the job.
fn job_pids(job: &Handle) -> Vec<u32> {
    job_pids_from(job, JOB_PIDS_FIRST)
}

/// Room for the next try after `ERROR_MORE_DATA`: what the job holds now plus some, since it may grow in between.
fn next_job_pids_room(assigned: usize, room: usize) -> Option<usize> {
    let next = assigned.saturating_add(assigned / 4 + 16).min(JOB_PIDS_MAX);
    (next > room).then_some(next)
}

/// `job_pids` starting with room for `room` IDs. When the job holds more, the buffer is sized from
/// `NumberOfAssignedProcesses` and asked again; if the list keeps outgrowing it, the IDs that fit are used rather
/// than none, so the window check still covers most of the job.
fn job_pids_from(job: &Handle, mut room: usize) -> Vec<u32> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
    let mut tries = 0;
    loop {
        tries += 1;
        // Header (two u32, one usize on 64-bit) followed by `room` process IDs.
        let mut buffer = vec![0usize; 1 + room.max(1)];
        // SAFETY: the buffer is plain memory of the size given.
        let ok = unsafe {
            QueryInformationJobObject(
                job.raw(),
                JobObjectBasicProcessIdList,
                buffer.as_mut_ptr() as *mut c_void,
                (buffer.len() * std::mem::size_of::<usize>()) as u32,
                null_mut(),
            )
        };
        // SAFETY: GetLastError right after the call it describes.
        let more = ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA;
        if ok == 0 && !more {
            return Vec::new();
        }
        // SAFETY: the first eight bytes are NumberOfAssignedProcesses and NumberOfProcessIdsInList, filled in on
        // success and with ERROR_MORE_DATA.
        let (assigned, listed) = unsafe {
            let header = buffer.as_ptr() as *const u32;
            (*header as usize, *header.add(1) as usize)
        };
        let ids = || -> Vec<u32> {
            buffer[1..1 + listed.min(buffer.len() - 1)]
                .iter()
                .map(|p| *p as u32)
                .collect()
        };
        match next_job_pids_room(assigned, room) {
            Some(next) if more && tries < 4 => room = next,
            _ => return ids(),
        }
    }
}

/// A window a program shows to a person: marked visible, with a title bar. Tooltips, IME windows, and the hidden
/// helper windows that silent installers and .NET create do not match.
pub fn is_app_window(style: u32) -> bool {
    style & WS_VISIBLE != 0 && style & WS_CAPTION == WS_CAPTION
}

unsafe extern "system" fn collect_visible(hwnd: HWND, lparam: LPARAM) -> i32 {
    // SAFETY: `lparam` is the Vec passed by `visible_window_pids` for the duration of EnumWindows.
    let pids = &mut *(lparam as *mut Vec<u32>);
    // Not IsWindowVisible: on the service session's desktop, which is never displayed, Windows reports every
    // window as not visible. The window's own style still says what the program asked for.
    if is_app_window(GetWindowLongW(hwnd, GWL_STYLE) as u32) {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            pids.push(pid);
        }
    }
    1
}

/// Processes that own a top-level application window on this thread's desktop.
fn visible_window_pids() -> Vec<u32> {
    let mut pids: Vec<u32> = Vec::new();
    // SAFETY: the callback only touches `pids`, which outlives the call.
    unsafe { EnumWindows(Some(collect_visible), &mut pids as *mut Vec<u32> as LPARAM) };
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn image_name(pid: u32) -> String {
    // SAFETY: the handle is wrapped and closed; the buffer length is passed in characters.
    unsafe {
        let process = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !process.is_valid() {
            return format!("process {pid}");
        }
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        if QueryFullProcessImageNameW(process.raw(), 0, buffer.as_mut_ptr(), &mut len) == 0 {
            return format!("process {pid}");
        }
        let path = String::from_utf16_lossy(&buffer[..len as usize]);
        path.rsplit('\\').next().unwrap_or(&path).to_string()
    }
}

/// Ends process `pid` only if it is still in `job`, checked on the same handle that ends it (D3-13): the PID was
/// listed earlier, and by now it may belong to an unrelated process that reused the number.
fn end_process_in_job(pid: u32, job: &Handle) -> bool {
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    // SAFETY: the handle is wrapped and closed; `in_job` outlives the call.
    unsafe {
        let process = Handle(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !process.is_valid() {
            return false;
        }
        let mut in_job = 0;
        if IsProcessInJob(process.raw(), job.raw(), &mut in_job) == 0 || in_job == 0 {
            return false;
        }
        TerminateProcess(process.raw(), 1) != 0
    }
}

pub fn window_notice(program: &str) -> String {
    format!(
        "\r\n\x1b[95mGhost Shell: {program} opened a window. Ghost Shell can't show windows without using the \
         signed-in user's screen, so {program} was ended.\r\n  Instead: the matching Ghost Shell panel, remote control \
         with the user's OK, or a maintenance window.\x1b[0m\r\n"
    )
}

impl Terminal {
    /// Starts a shell and the threads and tasks around it. Must be called on a blocking thread.
    pub fn start(
        core: Arc<Core>,
        workspace_id: i64,
        term_id: String,
        shell: Shell,
        context: Option<UserContext>,
        cols: Option<u16>,
        rows: Option<u16>,
    ) -> Result<Arc<Terminal>, String> {
        let context = match context {
            Some(c) => {
                let registered = registered_profile(&c.sid);
                Some(trusted_context(c, registered)?)
            }
            None => None,
        };
        let (process, job, hpc, in_write, out_read) = spawn(shell, clamp_size(cols, rows), context.as_ref())?;
        let (out_tx, out_rx) = mpsc::channel::<Chunk>(64);
        let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(256);
        let terminal = Arc::new(Terminal {
            workspace_id,
            term_id,
            user: context.map(|c| c.user),
            hpc: Mutex::new(hpc),
            job,
            process,
            input: in_tx,
            lease_until: Mutex::new(None),
            closed: AtomicBool::new(false),
            out: out_tx.clone(),
        });

        // Writer: technician input to the pseudoconsole.
        std::thread::spawn(move || {
            while let Ok(bytes) = in_rx.recv() {
                let mut offset = 0usize;
                while offset < bytes.len() {
                    let mut written = 0u32;
                    // SAFETY: the slice is valid for its length; the handle lives in this thread.
                    let ok = unsafe {
                        WriteFile(
                            in_write.raw(),
                            bytes[offset..].as_ptr(),
                            (bytes.len() - offset) as u32,
                            &mut written,
                            null_mut(),
                        )
                    };
                    if ok == 0 || written == 0 {
                        return;
                    }
                    offset += written as usize;
                }
            }
        });

        // Reader: pseudoconsole output to the forwarder. Blocking sends give the shell backpressure.
        let reader_tx = out_tx.clone();
        let reader = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let mut read = 0u32;
                // SAFETY: the buffer is valid for its length; the handle lives in this thread.
                let ok = unsafe {
                    ReadFile(
                        out_read.raw(),
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    break;
                }
                if reader_tx
                    .blocking_send(Chunk::Data(buffer[..read as usize].to_vec()))
                    .is_err()
                {
                    break;
                }
            }
        });

        // Waiter: when the shell ends, close the pseudoconsole, drain the output, and report.
        let waiter_terminal = terminal.clone();
        let waiter_tx = out_tx.clone();
        std::thread::spawn(move || {
            let t = waiter_terminal;
            // SAFETY: the process handle stays valid while `t` lives.
            let exit_code = unsafe {
                WaitForSingleObject(t.process.raw(), INFINITE);
                let mut code = 0u32;
                GetExitCodeProcess(t.process.raw(), &mut code);
                code
            };
            t.close_pseudoconsole();
            let _ = reader.join();
            let ended = if t.closed.load(Ordering::SeqCst) {
                Chunk::Ended {
                    state: GhostTermState::Closed,
                    exit_code: None,
                    error: None,
                }
            } else {
                Chunk::Ended {
                    state: GhostTermState::Exited,
                    exit_code: Some(i64::from(exit_code)),
                    error: None,
                }
            };
            let _ = waiter_tx.blocking_send(ended);
        });

        // Forwarder: batches output into frames and removes the terminal when it ends.
        let forward_core = core.clone();
        let forward_terminal = terminal.clone();
        tokio::spawn(async move { forward(forward_core, forward_terminal, out_rx).await });

        // Window watcher.
        let watch_terminal = Arc::downgrade(&terminal);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(WINDOW_CHECK).await;
                let Some(t) = watch_terminal.upgrade() else { return };
                if t.closed.load(Ordering::SeqCst) {
                    return;
                }
                let found = {
                    let t = t.clone();
                    tokio::task::spawn_blocking(move || {
                        let in_job = job_pids(&t.job);
                        if in_job.is_empty() {
                            return Vec::new();
                        }
                        visible_window_pids()
                            .into_iter()
                            .filter(|pid| in_job.contains(pid))
                            .map(|pid| (image_name(pid), end_process_in_job(pid, &t.job)))
                            .collect::<Vec<_>>()
                    })
                    .await
                    .unwrap_or_default()
                };
                for (program, ended) in found {
                    log::info!(target: "ghost", "terminal {}: {program} showed a window and was ended ({ended})", t.term_id);
                    let _ = t.out.send(Chunk::Data(window_notice(&program).into_bytes())).await;
                }
            }
        });
        Ok(terminal)
    }

    pub fn renew_lease(&self, ms: u64) {
        let until = Instant::now() + Duration::from_millis(ms).min(MAX_LEASE);
        *self.lease_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(until);
    }

    pub fn lease_live(&self) -> bool {
        self.lease_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }

    /// Sends input to the shell; dropped without a live lease.
    pub fn input(&self, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() || bytes.len() > MAX_INPUT || !self.lease_live() || self.closed.load(Ordering::SeqCst) {
            return false;
        }
        self.input.try_send(bytes).is_ok()
    }

    pub fn resize(&self, cols: Option<u16>, rows: Option<u16>) {
        // The lock is held through the call: the waiter thread closes the pseudoconsole when the shell ends, and a
        // resize that arrives at that moment must not use the handle after it was closed.
        let hpc = self.hpc.lock().unwrap_or_else(|e| e.into_inner());
        if *hpc != 0 {
            // SAFETY: the pseudoconsole is open while the stored handle is not zero, and it cannot be closed while
            // the lock is held.
            unsafe { resize_pty(*hpc, clamp_size(cols, rows)) };
        }
    }

    fn close_pseudoconsole(&self) {
        // Taken under the lock (so no resize is using it), closed outside it: closing can wait for the output pipe
        // to drain, and a resize must not wait that long.
        let hpc = std::mem::replace(&mut *self.hpc.lock().unwrap_or_else(|e| e.into_inner()), 0);
        if hpc != 0 {
            // SAFETY: the stored handle is taken once, so it is closed once.
            unsafe { close_pty(hpc) };
        }
    }

    /// Ends the shell and everything in its job. The waiter reports `closed`.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // SAFETY: the job handle is valid while `self` lives.
        unsafe { TerminateJobObject(self.job.raw(), 1) };
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.close_pseudoconsole();
    }
}

async fn forward(core: Arc<Core>, terminal: Arc<Terminal>, mut rx: mpsc::Receiver<Chunk>) {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut seq = 0u64;
    let mut sent = 0u64;
    let mut capped = false;
    let frame = |seq: u64, data: String, state: Option<GhostTermState>, exit_code, error| {
        AgentMessage::GhostTermOut(GhostTermOut {
            workspace_id: terminal.workspace_id,
            term_id: terminal.term_id.clone(),
            seq,
            data,
            state,
            exit_code,
            error,
            user: None,
        })
    };
    let mut opened = frame(seq, String::new(), Some(GhostTermState::Open), None, None);
    if let AgentMessage::GhostTermOut(o) = &mut opened {
        o.user = terminal.user.clone();
    }
    core.send_volatile_wait(opened).await;
    let mut pending: Vec<u8> = Vec::new();
    let closed = || Chunk::Ended {
        state: GhostTermState::Closed,
        exit_code: None,
        error: None,
    };
    loop {
        let mut ended = None;
        match rx.recv().await {
            Some(Chunk::Data(bytes)) => pending.extend_from_slice(&bytes),
            Some(e) => ended = Some(e),
            None => ended = Some(closed()),
        }
        // A short pause lets fast output collect into one frame; typing echoes still feel immediate.
        if ended.is_none() {
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
        while ended.is_none() && pending.len() < CHUNK {
            match rx.try_recv() {
                Ok(Chunk::Data(bytes)) => pending.extend_from_slice(&bytes),
                Ok(e) => ended = Some(e),
                Err(_) => break,
            }
        }
        if !pending.is_empty() {
            for piece in pending.chunks(CHUNK) {
                if capped {
                    break;
                }
                sent += piece.len() as u64;
                seq += 1;
                core.send_volatile_wait(frame(seq, b64.encode(piece), None, None, None))
                    .await;
                if sent >= OUTPUT_CAP {
                    capped = true;
                    seq += 1;
                    let note = "\r\n[Ghost Shell: more than 50 MiB of output; the rest is not shown]\r\n";
                    core.send_volatile_wait(frame(seq, b64.encode(note), None, None, None))
                        .await;
                }
            }
            pending.clear();
        }
        if let Some(Chunk::Ended {
            state,
            exit_code,
            error,
        }) = ended
        {
            seq += 1;
            core.send_volatile_wait(frame(seq, String::new(), Some(state), exit_code, error))
                .await;
            break;
        }
    }
    core.ghost.forget_terminal(terminal.workspace_id, &terminal.term_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_windows_meant_for_a_person_count() {
        // Seen on a test device: charmap's dialog and Event Viewer's frame, as SYSTEM in session 0.
        assert!(is_app_window(0x94CA_004C));
        assert!(is_app_window(0x14CF_0000));
        // Tooltips, a hidden .NET broadcast window, and the same frame before it is shown.
        assert!(!is_app_window(0x8400_0001));
        assert!(!is_app_window(0x8400_0000));
        assert!(!is_app_window(0x04CF_0000));
    }

    #[test]
    fn sizes_are_clamped() {
        let c = clamp_size(Some(5), Some(900));
        assert_eq!((c.X, c.Y), (20, 200));
        let d = clamp_size(None, None);
        assert_eq!((d.X, d.Y), (120, 34));
    }

    #[test]
    fn the_window_notice_names_the_program_and_the_ways_forward() {
        let n = window_notice("mmc.exe");
        assert!(n.contains("mmc.exe opened a window"));
        assert!(n.contains("remote control"));
        assert!(n.contains("maintenance window"));
    }

    #[test]
    fn a_pseudoconsole_shell_starts_in_its_job_and_ends_with_it() {
        let (process, job, hpc, _input, _output) = spawn(Shell::Cmd, clamp_size(None, None), None).expect("cmd starts");
        std::thread::sleep(Duration::from_millis(300));
        // SAFETY: test-only calls on the handles returned above.
        let pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(process.raw()) };
        assert!(job_pids(&job).contains(&pid));
        unsafe {
            TerminateJobObject(job.raw(), 1);
            assert_eq!(WaitForSingleObject(process.raw(), 5000), 0);
            close_pty(hpc);
        }
    }

    #[test]
    fn a_job_with_more_processes_than_the_first_buffer_holds_is_listed_in_full() {
        use std::os::windows::io::AsRawHandle;
        // SAFETY: test-only job, ended below.
        let job = unsafe { Handle(CreateJobObjectW(null(), null())) };
        assert!(job.is_valid());
        let cmd = crate::platform::win::system_dir().join("cmd.exe");
        let mut children = Vec::new();
        for _ in 0..5 {
            // Waits on its standard input until the job is ended.
            let child = std::process::Command::new(&cmd)
                .args(["/c", "pause"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("cmd starts");
            // SAFETY: both handles are live.
            assert_ne!(
                unsafe { AssignProcessToJobObject(job.raw(), child.as_raw_handle() as HANDLE) },
                0
            );
            children.push(child);
        }
        let mut expected: Vec<u32> = children.iter().map(|c| c.id()).collect();
        expected.sort_unstable();
        for room in [1, 2, JOB_PIDS_FIRST] {
            let mut got = job_pids_from(&job, room);
            got.sort_unstable();
            assert_eq!(got, expected, "starting with room for {room}");
        }
        // SAFETY: test-only.
        unsafe { TerminateJobObject(job.raw(), 1) };
        for mut child in children {
            let _ = child.wait();
        }
    }

    #[test]
    fn the_process_list_buffer_grows_from_the_count_and_stops_at_a_cap() {
        assert_eq!(next_job_pids_room(1100, 1023), Some(1100 + 275 + 16));
        // The job shrank or the room already fits: use what was listed.
        assert_eq!(next_job_pids_room(10, 1023), None);
        assert_eq!(next_job_pids_room(usize::MAX, 1023), Some(JOB_PIDS_MAX));
        assert_eq!(next_job_pids_room(usize::MAX, JOB_PIDS_MAX), None);
    }

    #[test]
    fn a_plain_shell_has_no_first_command() {
        assert!(Shell::PowerShell.command_line(false).1.ends_with("-NoLogo -NoProfile"));
        assert!(Shell::Cmd.command_line(false).1.ends_with("cmd.exe\""));
    }

    #[test]
    fn the_users_context_is_fixed_text_around_itkj_variables() {
        let (_, ps) = Shell::PowerShell.command_line(true);
        assert!(!ps.contains("EncodedCommand"));
        let script = ps.split_once("-NoExit -Command \"").expect("a -Command argument").1;
        // The script is one quoted argument: its only double quote is the closing one.
        assert_eq!(script.matches('"').count(), 1);
        assert!(script.ends_with('"'));
        assert!(script.contains("-Root ('HKEY_USERS\\' + $env:ITKJ_USER_SID)"));
        // The shell stays in System32 and only names the profile.
        assert!(!script.contains("Set-Location") && !script.contains("cd \\"));
        assert!(script.contains("' + $env:ITKJ_USER_PROFILE + '"));

        let (_, cmd) = Shell::Cmd.command_line(true);
        let (start, note) = cmd.split_once(" /K echo ").expect("only a note");
        assert!(start.ends_with("cmd.exe\""));
        assert!(!cmd.contains("pushd") && !cmd.contains('&'));
        assert!(note.contains("ITKJ_USER_PROFILE"));
        // Nothing in the note is special to cmd, and only the SID is expanded there.
        assert!(!note.contains(['&', '|', '<', '>', '^', '(', ')', '"']));
        assert_eq!(note.matches('%').count(), 2);
        assert!(note.contains("HKU\\%ITKJ_USER_SID%"));
    }

    #[test]
    fn the_users_folders_stay_on_this_computer() {
        for good in [
            r"C:\Users\jsmith",
            r"D:\Profiles\j.smith",
            r"C:\Users\Jo Smith\AppData\Roaming",
        ] {
            assert!(is_local_folder(good), "{good}");
        }
        for bad in [
            r"\\attacker.example\share",
            r"\\?\C:\Users\x",
            r"\\.\pipe\x",
            "//attacker/share",
            "C:Users",
            r"C:\Users\..\..\Windows",
            r"relative\path",
            "",
        ] {
            assert!(!is_local_folder(bad), "{bad}");
        }
        let context = UserContext {
            user: r"PC\jo".into(),
            sid: "S-1-5-21-1-2-3-1001".into(),
            profile: r"\\attacker.example\share".into(),
            appdata: r"\\attacker.example\share\Roaming".into(),
            local_appdata: r"C:\Users\jo\AppData\Local".into(),
        };
        let fixed = trusted_context(context.clone(), Some(r"C:\Users\jo".into())).expect("registered");
        assert_eq!(
            fixed.profile, r"C:\Users\jo",
            "the registered folder, not the user's own variable"
        );
        assert_eq!(fixed.appdata, "", "a share is not passed on");
        assert_eq!(fixed.local_appdata, r"C:\Users\jo\AppData\Local");
        assert!(trusted_context(context, None).is_err());
    }

    #[test]
    fn this_users_profile_is_registered() {
        let mut token = null_mut();
        // SAFETY: GetCurrentProcess is a pseudo handle; the token is closed by `Handle`.
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut token,
            )
        };
        let token = Handle(token);
        let sid = crate::platform::win::token_user_sid(token.raw()).expect("sid");
        let profile = registered_profile(&sid).expect("registered");
        assert!(is_local_folder(&profile), "{profile}");
        assert!(std::path::Path::new(&profile).is_dir());
        assert_eq!(registered_profile("S-1-5-21-1-2-3-999999"), None);
        assert_eq!(registered_profile(r"S-1-5-18\..\x"), None);
    }

    /// The first commands run as written in both shells: the shell stays in System32 and the note names the profile.
    /// Uses this test's own account (not SYSTEM), which is enough for the commands themselves.
    #[test]
    fn a_shell_with_a_users_context_starts_in_system32_and_names_the_profile() {
        let mut token = null_mut();
        // SAFETY: GetCurrentProcess is a pseudo handle; the token is closed by `Handle`.
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut token,
            )
        };
        let token = Handle(token);
        let sid = crate::platform::win::token_user_sid(token.raw()).expect("sid");
        let profile = registered_profile(&sid).expect("registered");
        let context = UserContext {
            user: r"TEST\itkj-probe".into(),
            sid,
            profile: profile.clone(),
            appdata: String::new(),
            local_appdata: String::new(),
        };
        let system = crate::platform::win::system_dir().display().to_string().to_lowercase();

        let ps = run_with_context(Shell::PowerShell, &context, "'HERE=' + (Get-Location).Path; exit\r\n");
        assert!(
            ps.to_lowercase().contains(&format!("here={system}")),
            "starts in System32"
        );
        assert!(
            ps.contains(&format!("Their profile is {profile};")),
            "the note names the profile"
        );
        assert!(!ps.contains("Exception"), "the first command ran cleanly");

        let cmd = run_with_context(Shell::Cmd, &context, "cd & exit\r\n");
        assert!(cmd.contains("This shell starts in System32"), "the note is shown");
        assert!(cmd.contains(&format!("HKU\\{}", context.sid)));
        let after_probe = cmd
            .rsplit_once("cd & exit")
            .expect("the probe was echoed")
            .1
            .to_lowercase();
        assert!(after_probe.contains(&system), "starts in System32");
    }

    #[test]
    fn only_a_well_formed_sid_is_used() {
        assert!(UserContext::sid_is_valid(
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        ));
        assert!(UserContext::sid_is_valid("S-1-12-1-1111-2222-3333-4444"));
        for bad in [
            "",
            "S-1-",
            "S-1-5-",
            "S-1-5--21",
            "S-1-5-21 & calc",
            "s-1-5-21",
            "S-1-5-21-1x",
        ] {
            assert!(!UserContext::sid_is_valid(bad), "{bad}");
        }
    }

    /// Runs `probe` in a shell with the signed-in user's context and returns what the shell printed.
    fn run_with_context(shell: Shell, context: &UserContext, probe: &str) -> String {
        let (process, job, hpc, input, output) =
            spawn(shell, clamp_size(Some(220), Some(60)), Some(context)).expect("starts");
        let collected = Arc::new(Mutex::new(Vec::new()));
        let sink = collected.clone();
        let reader = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let mut read = 0u32;
                // SAFETY: test-only read into a live buffer.
                let ok = unsafe {
                    ReadFile(
                        output.raw(),
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buffer[..read as usize]);
            }
        });
        std::thread::sleep(Duration::from_secs(3));
        let mut written = 0u32;
        // SAFETY: test-only calls on the handles returned by spawn.
        unsafe {
            WriteFile(
                input.raw(),
                probe.as_ptr(),
                probe.len() as u32,
                &mut written,
                null_mut(),
            );
            let exited = WaitForSingleObject(process.raw(), 30_000) == 0;
            if !exited {
                TerminateJobObject(job.raw(), 1);
            }
            close_pty(hpc);
            assert!(exited, "the shell did not finish the probe");
        }
        let _ = reader.join();
        let text = String::from_utf8_lossy(&collected.lock().unwrap()).into_owned();
        println!("----- {shell:?}\n{text}\n-----");
        text
    }

    /// On a test device, as SYSTEM with someone signed in:
    /// `agent-*.exe --ignored --exact ghost::terminal::tests::a_shell_with_the_users_context_on_a_device --nocapture`
    #[test]
    #[ignore = "needs LocalSystem and a signed-in user"]
    fn a_shell_with_the_users_context_on_a_device() {
        let context = crate::proc::signed_in_user_context().expect("someone is signed in");
        println!("user {} sid {} profile {}", context.user, context.sid, context.profile);

        let ps = run_with_context(
            Shell::PowerShell,
            &context,
            "whoami; 'ROOT=' + (Get-PSDrive HKCU).Root; 'HERE=' + (Get-Location).Path; 'PATH-IS-OWN=' + ($env:Path -notlike '*' + $env:ITKJ_USER_PROFILE + '*'); exit\r\n",
        );
        assert!(ps.to_lowercase().contains("nt authority\\system"));
        assert!(ps.contains(&format!("ROOT=HKEY_USERS\\{}", context.sid)));
        let system = crate::platform::win::system_dir();
        assert!(ps.contains(&format!("HERE={}", system.display())), "starts in System32");
        assert!(ps.contains(&context.profile), "the note names the profile");
        assert!(ps.contains("PATH-IS-OWN=True"));

        // A program planted in the folder the shell is in must not run by name.
        let planted = std::env::temp_dir().join(format!("itkj-cwd-probe-{}", std::process::id()));
        std::fs::create_dir_all(&planted).unwrap();
        std::fs::write(planted.join("itkj_cwd_probe.bat"), "@echo PLANTED-RAN\r\n").unwrap();
        let cmd = run_with_context(
            Shell::Cmd,
            &context,
            &format!(
                "whoami & cd & cd /d \"{}\" & itkj_cwd_probe & exit\r\n",
                planted.display()
            ),
        );
        let _ = std::fs::remove_dir_all(&planted);
        assert!(cmd.to_lowercase().contains("nt authority\\system"));
        assert!(cmd.contains(&system.display().to_string()), "starts in System32");
        assert!(cmd.contains(&format!("HKU\\{}", context.sid)));
        assert!(
            !cmd.contains("PLANTED-RAN"),
            "cmd ran a program from its current folder"
        );
    }
}
