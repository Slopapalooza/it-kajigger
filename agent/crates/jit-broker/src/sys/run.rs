//! Running a fixed Windows program as SYSTEM in session 0 with a timeout (Defender scan, task adapters).
//!
//! OWNER: evidence subagent A. Used by `evidence` (`MpCmdRun.exe`) and `adapters` (`ipconfig.exe`, `msiexec.exe`,
//! diagnostics tools).

use std::io;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RunOutput {
    /// `None` when the program was killed at the timeout.
    pub exit_code: Option<u32>,
    /// Standard output and error together, at most `max_output` bytes (the rest is dropped).
    pub output: Vec<u8>,
    pub timed_out: bool,
}

/// Runs `program` (absolute path; refused otherwise) with `args`, each quoted with the Windows command-line rules,
/// as this process's own account (SYSTEM for the services) with no window (`CREATE_NO_WINDOW`), standard input
/// empty, output captured through an anonymous pipe (the only handles inherited, through
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), working folder `working_dir`, environment: this process's environment with
/// `PATH` replaced by `launch::fixed_path`. The process is created suspended, placed in a kill-on-close job without
/// breakaway, then resumed; at `timeout` the job is terminated and `timed_out` set.
pub fn run(
    program: &Path,
    args: &[&str],
    working_dir: &Path,
    timeout: Duration,
    max_output: usize,
) -> io::Result<RunOutput> {
    imp::run(program, args, working_dir, timeout, max_output)
}

/// The command line: the program quoted as one argument, then each argument quoted.
pub fn command_line(program: &str, args: &[&str]) -> io::Result<String> {
    if program.contains('"') || program.chars().any(|c| c == '\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a NUL or quote in the command",
        ));
    }
    let mut line = format!("\"{program}\"");
    for arg in args {
        line.push(' ');
        quote_arg(arg, &mut line);
    }
    if line.encode_utf16().count() >= 32_767 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the command line is too long",
        ));
    }
    Ok(line)
}

/// This process's environment with every `PATH` (any case) replaced by `path`, sorted by name without regard to case
/// as Windows expects, as a UTF-16 environment block.
pub fn environment_block(vars: Vec<(String, String)>, path: &str) -> Vec<u16> {
    let mut vars: Vec<(String, String)> = vars
        .into_iter()
        // A name may start with `=` (`=C:`, the current folder of drive C) but contain none after that.
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("PATH") && !k.is_empty() && !k.chars().skip(1).any(|c| c == '=' || c == '\0')
        })
        .filter(|(_, v)| !v.contains('\0'))
        .collect();
    vars.push(("Path".to_string(), path.to_string()));
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block = Vec::new();
    for (key, value) in &vars {
        block.extend(key.encode_utf16());
        block.push(b'=' as u16);
        block.extend(value.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        SetHandleInformation, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList,
        ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW,
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;

    use super::RunOutput;
    use crate::evidence::win::{open_without_waiting, NoWaitOpen, FILE_EXECUTE_RIGHT, GENERIC_READ_RIGHT};
    use crate::sys::{wide, Handle};

    /// Inheritable handles exist only while this lock is held, so two programs started at the same time never
    /// inherit each other's pipes.
    static SPAWN_LOCK: Mutex<()> = Mutex::new(());

    const READ_CHUNK: usize = 16 * 1024;
    /// How long output is still collected after the program has exited (a child of it may still be writing).
    const DRAIN_GRACE: Duration = Duration::from_secs(2);
    /// How long the output reader is helped to end before it is left alone.
    const UNBLOCK_LIMIT: Duration = Duration::from_secs(5);
    /// How long the program file may be held by someone else (an oplock) before the start is given up.
    const PROGRAM_PATIENCE: Duration = Duration::from_secs(10);

    fn inheritable() -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        }
    }

    fn keep_private(handle: &Handle) -> io::Result<()> {
        // SAFETY: `handle` is a valid handle owned by this process.
        if unsafe { SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The exact handles the program inherits (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`): with inheritance switched on,
    /// `CreateProcess` would otherwise hand it every inheritable handle in this process at that moment.
    struct InheritList {
        /// Backing store of the opaque attribute list (`usize` keeps it pointer-aligned).
        buffer: Vec<usize>,
        /// Referenced by the attribute list until it is deleted.
        handles: Vec<HANDLE>,
        initialized: bool,
    }

    impl InheritList {
        fn new(handles: Vec<HANDLE>) -> io::Result<InheritList> {
            let mut size = 0usize;
            // SAFETY: a null list asks only for the size needed for one attribute.
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            }
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut list = InheritList {
                buffer: vec![0usize; size.div_ceil(std::mem::size_of::<usize>())],
                handles,
                initialized: false,
            };
            // SAFETY: the buffer is at least `size` bytes; the handle array lives (on the heap, unmoved) as long as
            // the list, which deletes the attribute list before it goes.
            unsafe {
                if InitializeProcThreadAttributeList(list.as_ptr(), 1, 0, &mut size) == 0 {
                    return Err(io::Error::last_os_error());
                }
                list.initialized = true;
                if UpdateProcThreadAttribute(
                    list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    list.handles.as_ptr() as *const c_void,
                    list.handles.len() * std::mem::size_of::<HANDLE>(),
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

    impl Drop for InheritList {
        fn drop(&mut self) {
            if self.initialized {
                // SAFETY: the list was initialized by InitializeProcThreadAttributeList and is deleted once.
                unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
            }
        }
    }

    /// An inheritable handle to the NUL device: standard input that is empty.
    fn null_input() -> io::Result<Handle> {
        let sa = inheritable();
        let name = wide("NUL");
        // SAFETY: plain CreateFileW call; the handle is wrapped at once.
        Handle::checked(unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        })
    }

    /// A job that kills every process in it when its last handle closes, and lets none break away.
    fn kill_on_close_job() -> io::Result<Handle> {
        // SAFETY: plain calls; the limit structure is a local of the size given.
        unsafe {
            let job = Handle::checked(CreateJobObjectW(null(), null()))?;
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                &limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    /// Opens the program the way starting it does, without waiting on anyone, and keeps it open while it starts:
    /// `CreateProcess` would otherwise wait for anyone holding an opportunistic lock on it (any user may take one on a
    /// file they can read) for as long as they like.
    fn hold_program(program: &Path) -> io::Result<std::fs::File> {
        let how = NoWaitOpen {
            access: GENERIC_READ_RIGHT | FILE_EXECUTE_RIGHT,
            share: FILE_SHARE_READ | FILE_SHARE_DELETE,
            folders: false,
            as_itself: false,
            patience: PROGRAM_PATIENCE,
        };
        open_without_waiting(program, how)
            .map_err(|e| io::Error::new(e.kind(), format!("{} was not started: {e}", program.display())))
    }

    struct Started {
        process: Handle,
        job: Handle,
        output: Handle,
    }

    fn start(program: &Path, args: &[&str], working_dir: &Path) -> io::Result<Started> {
        let program_text = program
            .to_str()
            .ok_or_else(|| io::Error::other("the program path is not valid text"))?;
        let mut line = wide(super::command_line(program_text, args)?);
        let program_w = wide(program);
        let cwd_w = wide(working_dir);
        let path = super::super::launch::fixed_path(&super::super::fs::windows_dir());
        let env = super::environment_block(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
            &path,
        );
        let job = kill_on_close_job()?;
        let _held = hold_program(program)?;

        let guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sa = inheritable();
        let mut read: HANDLE = null_mut();
        let mut write: HANDLE = null_mut();
        // SAFETY: both out-pointers are valid; the handles are wrapped at once.
        if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (out_read, out_write) = (Handle(read), Handle(write));
        keep_private(&out_read)?;
        let input = null_input()?;
        let mut inherit = InheritList::new(vec![input.raw(), out_write.raw()])?;

        // SAFETY: zero is a valid bit pattern for both plain-data structs.
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.lpAttributeList = inherit.as_ptr();
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = input.raw();
        startup.StartupInfo.hStdOutput = out_write.raw();
        startup.StartupInfo.hStdError = out_write.raw();
        // SAFETY: as above.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
        // SAFETY: every pointer refers to a live, NUL-terminated buffer owned by this function; the command line
        // buffer is mutable as required.
        let created = unsafe {
            CreateProcessW(
                program_w.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                env.as_ptr() as *const c_void,
                cwd_w.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        let spawn_error = (created == 0).then(io::Error::last_os_error);
        // The program's ends must be closed here, or the pipe never reports its end.
        drop(out_write);
        drop(input);
        drop(inherit);
        drop(guard);
        if let Some(e) = spawn_error {
            return Err(e);
        }
        let process = Handle(info.hProcess);
        let thread = Handle(info.hThread);
        // SAFETY: plain calls on handles owned by this function.
        unsafe {
            if AssignProcessToJobObject(job.raw(), process.raw()) == 0 {
                let e = io::Error::last_os_error();
                // Never run outside the job: it is what guarantees nothing is left behind.
                TerminateProcess(process.raw(), 1);
                return Err(e);
            }
            if ResumeThread(thread.raw()) == u32::MAX {
                let e = io::Error::last_os_error();
                TerminateJobObject(job.raw(), 1);
                return Err(e);
            }
        }
        Ok(Started {
            process,
            job,
            output: out_read,
        })
    }

    /// Reads the pipe until it ends, keeping at most `max` bytes and dropping the rest (the program never blocks on
    /// a full pipe).
    fn read_output(pipe: Arc<Handle>, buffer: Arc<Mutex<Vec<u8>>>, max: usize) {
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            let mut read = 0u32;
            // SAFETY: the buffer is valid for `READ_CHUNK` bytes and the handle is kept alive by the `Arc`.
            let ok = unsafe { ReadFile(pipe.raw(), chunk.as_mut_ptr(), READ_CHUNK as u32, &mut read, null_mut()) };
            if ok == 0 || read == 0 {
                break;
            }
            let mut out = buffer.lock().unwrap_or_else(|e| e.into_inner());
            let room = max.saturating_sub(out.len());
            out.extend_from_slice(&chunk[..(read as usize).min(room)]);
        }
    }

    fn wait(process: &Handle, limit: Duration) -> bool {
        let ms = limit.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: the handle is valid for the life of `process`.
        unsafe { WaitForSingleObject(process.raw(), ms) == WAIT_OBJECT_0 }
    }

    pub fn run(
        program: &Path,
        args: &[&str],
        working_dir: &Path,
        timeout: Duration,
        max_output: usize,
    ) -> io::Result<super::RunOutput> {
        if !program.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the program path must be absolute",
            ));
        }
        let deadline = Instant::now() + timeout;
        let started = start(program, args, working_dir)?;
        let pipe = Arc::new(started.output);
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let (pipe, buffer) = (pipe.clone(), buffer.clone());
            std::thread::spawn(move || read_output(pipe, buffer, max_output))
        };

        let exited = wait(&started.process, deadline.saturating_duration_since(Instant::now()));
        let mut exit_code = None;
        if exited {
            let mut code = 0u32;
            // SAFETY: the handle is valid; the process has ended.
            if unsafe { GetExitCodeProcess(started.process.raw(), &mut code) } != 0 {
                exit_code = Some(code);
            }
            // Give children still writing a moment, within the time allowed.
            let grace_end = (Instant::now() + DRAIN_GRACE).min(deadline.max(Instant::now()));
            while !reader.is_finished() && Instant::now() < grace_end {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Whatever is left in the job (the program at the timeout, or children it left behind) ends now.
        // SAFETY: the job handle is valid.
        unsafe {
            TerminateJobObject(started.job.raw(), 1);
        }
        if !exited {
            wait(&started.process, Duration::from_secs(5));
        }
        // Every writer was in the job, so the pipe ends; a read still waiting is canceled as a last resort.
        let unblock_end = Instant::now() + UNBLOCK_LIMIT;
        while !reader.is_finished() && Instant::now() < unblock_end {
            // SAFETY: the handle is kept alive by the `Arc`; canceling I/O on it is always allowed.
            unsafe {
                CancelIoEx(pipe.raw(), null());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if reader.is_finished() {
            let _ = reader.join();
        } else {
            log::warn!(target: "run", "an output reader did not end; it is left to end with its pipe");
        }
        drop(started.job);
        let output = std::mem::take(&mut *buffer.lock().unwrap_or_else(|e| e.into_inner()));
        Ok(RunOutput {
            exit_code: if exited { exit_code } else { None },
            output,
            timed_out: !exited,
        })
    }
}

/// Quotes one argument with the rules `CommandLineToArgvW` and the C runtime use. Pure, tested.
pub fn quote_arg(arg: &str, out: &mut String) {
    let needs = arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '"'));
    if !needs {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> String {
        let mut out = String::new();
        quote_arg(s, &mut out);
        out
    }

    #[test]
    fn quoting_follows_the_windows_rules() {
        assert_eq!(q("plain"), "plain");
        assert_eq!(q(""), "\"\"");
        assert_eq!(q("a b"), "\"a b\"");
        assert_eq!(q(r#"a"b"#), r#""a\"b""#);
        assert_eq!(q(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(
            q(r"C:\no\space\"),
            r"C:\no\space\",
            "backslashes double only before a quote"
        );
        assert_eq!(q("tab\there"), "\"tab\there\"");
        assert_eq!(q(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(q(r#"a\\" b"#), r#""a\\\\\" b""#);
        assert_eq!(q("x\u{b}y"), "\"x\u{b}y\"");
    }

    #[test]
    fn command_lines_quote_the_program_and_each_argument() {
        let line = command_line(
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            &["-File", r"C:\a b\x.exe"],
        )
        .unwrap();
        assert_eq!(
            line,
            r#""C:\Program Files\Windows Defender\MpCmdRun.exe" -File "C:\a b\x.exe""#
        );
        assert!(command_line(r#"C:\a"b.exe"#, &[]).is_err());
        assert!(command_line(r"C:\a.exe", &["x\0y"]).is_err());
        assert!(command_line(r"C:\a.exe", &[&"x".repeat(40_000)]).is_err());
    }

    #[test]
    fn the_environment_gets_the_fixed_path() {
        let vars = vec![
            ("PATH".to_string(), r"C:\Users\pat\bin".to_string()),
            ("Path".to_string(), r"C:\evil".to_string()),
            ("zeta".to_string(), "1".to_string()),
            ("=C:".to_string(), r"C:\".to_string()),
            ("Alpha".to_string(), "2".to_string()),
            ("bad=name".to_string(), "3".to_string()),
        ];
        let block = environment_block(vars, r"C:\Windows\System32");
        let text = String::from_utf16(&block).unwrap();
        let entries: Vec<&str> = text.split('\0').filter(|e| !e.is_empty()).collect();
        assert_eq!(entries, [r"=C:=C:\", "Alpha=2", r"Path=C:\Windows\System32", "zeta=1"]);
        assert!(block.ends_with(&[0, 0]));
    }

    // Lab: run on the test VM.
    #[test]
    #[ignore]
    fn runs_a_windows_program_and_captures_its_output() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let system = Path::new(&windows).join("System32");
        let out = run(
            &system.join("whoami.exe"),
            &[],
            &system,
            Duration::from_secs(30),
            64 * 1024,
        )
        .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);
        assert!(!out.output.is_empty());
        let out = run(
            &system.join("whoami.exe"),
            &["/all"],
            &system,
            Duration::from_secs(30),
            10,
        )
        .unwrap();
        assert_eq!(out.output.len(), 10, "output is cut at the limit");
        let out = run(
            &system.join("cmd.exe"),
            &["/c", "exit 7"],
            &system,
            Duration::from_secs(30),
            1024,
        )
        .unwrap();
        assert_eq!(out.exit_code, Some(7));
        let out = run(
            &system.join("cmd.exe"),
            &["/c", "echo %PATH%"],
            &system,
            Duration::from_secs(30),
            4096,
        )
        .unwrap();
        let path = String::from_utf8_lossy(&out.output).trim().to_string();
        assert_eq!(path, crate::sys::launch::fixed_path(Path::new(&windows)));
        assert!(
            run(Path::new("whoami.exe"), &[], &system, Duration::from_secs(5), 10).is_err(),
            "relative program"
        );
    }

    // Lab: run on the test VM. A program that outlives the timeout is killed with everything it started.
    #[test]
    #[ignore]
    fn the_timeout_kills_the_whole_job() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let system = Path::new(&windows).join("System32");
        let started = std::time::Instant::now();
        let out = run(
            &system.join("cmd.exe"),
            &["/c", "start /b ping -n 60 127.0.0.1 & ping -n 60 127.0.0.1"],
            &system,
            Duration::from_secs(2),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && out.exit_code.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the reader ended with the job"
        );
    }
}
