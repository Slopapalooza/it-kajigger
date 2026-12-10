//! Starting the observer for one prompt (section 11.3): the broker's own program, `observe`, as LocalSystem in the
//! requester's session on the prompt's desktop, its standard output read back through an anonymous pipe.
//!
//! The token is a copy of the broker's own with every privilege but `SeChangeNotifyPrivilege` removed
//! (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`; the user stays SYSTEM) and `TokenSessionId` set. The process gets
//! exactly one inherited handle, the pipe's write end (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), as its standard output
//! and standard error; it has no console (`DETACHED_PROCESS`); it is created suspended inside a kill-on-close job
//! object, so it ends when the broker stops waiting, whatever it does. The broker reads at most
//! [`MAX_OUTPUT`](super::MAX_OUTPUT) bytes and treats them as untrusted.

use std::ffi::c_void;
use std::io::{self, Read};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, TRUE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, SetTokenInformation, TokenSessionId, DISABLE_MAX_PRIVILEGE, SECURITY_ATTRIBUTES,
    TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList,
    ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::{RawReading, MAX_OUTPUT};
use crate::sys::token::{context, duplicate_primary, own_token};
use crate::sys::{err, wide, Handle};

/// The secure desktop, where the elevation prompt is.
const PROMPT_DESKTOP: &str = r"WinSta0\Winlogon";

/// Runs the observer for `host_pid`'s window in `session` and returns its reading.
pub fn run(
    broker_exe: &Path,
    session: u32,
    host_pid: u32,
    window: u64,
    open_details: bool,
    timeout: Duration,
) -> io::Result<RawReading> {
    if session == 0 {
        return Err(err("refused: session 0 has no prompt"));
    }
    let exe = broker_exe.display().to_string();
    if exe.contains('"') {
        return Err(err("refused: the broker's path holds a quote"));
    }
    let mut line = format!(
        "\"{exe}\" {} {session} {host_pid} {window}",
        kajigger_jit_common::consts::OBSERVE_MODE
    );
    if open_details {
        line.push_str(" --open-details");
    }
    let token = observer_token(session)?;
    let (read_end, write_end) = output_pipe()?;
    let job = kill_on_close_job()?;

    let exe_w = wide(broker_exe);
    let mut line_w = wide(&line);
    let system32_w = wide(crate::sys::launch::windows_dir().join("System32"));
    let mut desktop_w = wide(PROMPT_DESKTOP);
    let mut handles = HandleList::new(write_end.raw())?;
    // SAFETY: zero is a valid bit pattern for both plain-data structs.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop_w.as_mut_ptr();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_mut();
    startup.StartupInfo.hStdOutput = write_end.raw();
    startup.StartupInfo.hStdError = write_end.raw();
    startup.lpAttributeList = handles.as_ptr();
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer refers to a live, NUL-terminated buffer; the attribute list (which limits inheritance to
    // the pipe's write end) lives until after the call; the environment is this service's own.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            exe_w.as_ptr(),
            line_w.as_mut_ptr(),
            null(),
            null(),
            TRUE,
            DETACHED_PROCESS | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            system32_w.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    let created = io::Error::last_os_error();
    drop(handles);
    // Only the child holds the write end now, so the read ends when the child does.
    drop(write_end);
    if ok == 0 {
        return Err(context("the observer could not be started", created));
    }
    let process = Handle(info.hProcess);
    let thread = Handle(info.hThread);
    // SAFETY: valid job and process handles; a process never assigned is ended before it ran.
    unsafe {
        if AssignProcessToJobObject(job.raw(), process.raw()) == 0 {
            let e = io::Error::last_os_error();
            TerminateProcess(process.raw(), 1);
            return Err(context("the observer could not be placed in its job", e));
        }
        if ResumeThread(thread.raw()) == u32::MAX {
            let e = io::Error::last_os_error();
            TerminateProcess(process.raw(), 1);
            return Err(context("the observer could not be resumed", e));
        }
    }
    drop(thread);

    // Read on a helper thread, so a silent observer cannot hold the broker past the timeout.
    let (tx, rx) = std::sync::mpsc::channel();
    let raw_read = read_end.raw();
    std::mem::forget(read_end);
    // SAFETY: the pipe's read end, owned by this function until now; the File takes it over and closes it.
    let file = unsafe { std::fs::File::from_raw_handle(raw_read as _) };
    let reader = std::thread::Builder::new()
        .name("observer-output".into())
        .spawn(move || {
            let mut out = Vec::new();
            let r = file.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut out);
            let _ = tx.send(r.map(|_| out));
        })
        .map_err(|e| context("the observer's output could not be read", e))?;
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: valid process handle.
    let finished = unsafe { WaitForSingleObject(process.raw(), millis) } == WAIT_OBJECT_0;
    if !finished {
        // Ending the job ends the observer, which closes the pipe and ends the reader.
        drop(job);
        let _ = reader.join();
        return Err(err("the observer did not finish in time"));
    }
    let mut code = 0u32;
    // SAFETY: valid process handle and out pointer.
    unsafe { GetExitCodeProcess(process.raw(), &mut code) };
    let out = rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| err("the observer's output did not end"))??;
    drop(job);
    let _ = reader.join();
    if code != 0 {
        return Err(err(format!("the observer ended with {code:#x}")));
    }
    if out.len() > MAX_OUTPUT {
        return Err(err("the observer's output is too long"));
    }
    serde_json::from_slice(&out).map_err(|_| err("the observer's output is not a reading"))
}

/// The observer's token: SYSTEM, no privilege but `SeChangeNotifyPrivilege`, in `session`.
fn observer_token(session: u32) -> io::Result<Handle> {
    let own = own_token(TOKEN_DUPLICATE | TOKEN_QUERY)?;
    let full = duplicate_primary(own.raw())?;
    drop(own);
    let mut restricted: HANDLE = null_mut();
    // SAFETY: `full` is a valid primary token; nothing is disabled or restricted beyond the privileges.
    let ok = unsafe {
        CreateRestrictedToken(
            full.raw(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(context(
            "the observer's token could not be restricted",
            io::Error::last_os_error(),
        ));
    }
    let token = Handle(restricted);
    // SAFETY: a primary token with full access; the buffer is one u32.
    let ok = unsafe {
        SetTokenInformation(
            token.raw(),
            TokenSessionId,
            &session as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if ok == 0 {
        return Err(context(
            "the observer could not be placed in the session",
            io::Error::last_os_error(),
        ));
    }
    Ok(token)
}

/// An anonymous pipe: the read end stays here (not inheritable), the write end is inheritable for the child.
fn output_pipe() -> io::Result<(Handle, Handle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let (mut read, mut write): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: valid out pointers and attributes.
    if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
        return Err(context("no pipe for the observer", io::Error::last_os_error()));
    }
    let (read, write) = (Handle(read), Handle(write));
    // SAFETY: a valid handle this function owns.
    if unsafe { SetHandleInformation(read.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}

fn kill_on_close_job() -> io::Result<Handle> {
    // SAFETY: an unnamed job with default security.
    let job = Handle::checked(unsafe { CreateJobObjectW(null(), null()) })?;
    // SAFETY: zero is a valid bit pattern for the plain-data struct.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: valid job handle and a buffer of the stated size.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// A process attribute list naming the one handle the child inherits.
struct HandleList {
    buffer: Vec<usize>,
    /// Referenced by the list until it is deleted (boxed: its address never moves).
    handle: Box<HANDLE>,
    initialized: bool,
}

impl HandleList {
    fn new(handle: HANDLE) -> io::Result<HandleList> {
        let mut size = 0usize;
        // SAFETY: a null list asks only for the size needed.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = HandleList {
            buffer: vec![0usize; size.div_ceil(std::mem::size_of::<usize>())],
            handle: Box::new(handle),
            initialized: false,
        };
        // SAFETY: the buffer is at least `size` bytes; the handle value lives as long as the list.
        unsafe {
            if InitializeProcThreadAttributeList(list.as_ptr(), 1, 0, &mut size) == 0 {
                return Err(io::Error::last_os_error());
            }
            list.initialized = true;
            if UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                &*list.handle as *const HANDLE as *const c_void,
                std::mem::size_of::<HANDLE>(),
                null_mut(),
                null(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: initialized above and not yet deleted.
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
        }
    }
}
