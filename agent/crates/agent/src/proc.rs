//! Child processes.
//!
//! Every program the agent starts goes through this module. Programs are
//! named by absolute path and receive an argument vector that is quoted here;
//! nothing is ever passed through a shell for parsing. Each child runs inside
//! a Windows Job Object so that a timeout or a cancel removes the whole
//! process tree, and its output arrives through pipes in bounded chunks.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

/// Which account a child runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAs {
    /// The account the agent itself runs under (LocalSystem for the service).
    Agent,
    /// The user signed in to the interactive session.
    ActiveUser,
    /// The user signed in to this session (desktop previews, which only look at the console session).
    #[cfg_attr(not(windows), allow(dead_code))]
    SessionUser(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Exited(i32),
    TimedOut,
    Canceled,
}

#[derive(Debug, Clone)]
pub struct Command {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Appended verbatim after the quoted arguments. Used only for
    /// `cmd.exe /s /c "<command>"`, where the text is the command the operator
    /// typed and cmd.exe defines its own quoting.
    pub raw_tail: Option<String>,
    /// Added to (or replacing entries of) the inherited environment.
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub run_as: RunAs,
    /// Bytes written to the child's standard input; `None` connects it to the null device.
    pub stdin: Option<Vec<u8>>,
    /// Send standard error to the same pipe as standard output.
    pub merge_stderr: bool,
    /// The output holds a secret (a BitLocker recovery password): every buffer it passes through is wiped once it
    /// has been handed on, instead of being freed with the secret still in it. The `env` values may hold one too (a
    /// VPN pre-shared key, protocol section 16.28): with this set, the agent's copies of them are wiped once the
    /// process has started.
    pub secret_output: bool,
    /// The program and everything it starts end with the run, however the run ends: also when it is dropped while the
    /// program is being started, and when the agent itself goes away. Without this, a program that has started
    /// something in the background leaves it running, and a run that is dropped before its program has started
    /// leaves the program running. A program that cannot be tied this way is not started.
    pub tied: bool,
}

impl Command {
    pub fn new(program: impl Into<PathBuf>) -> Command {
        Command {
            program: program.into(),
            args: Vec::new(),
            raw_tail: None,
            env: Vec::new(),
            cwd: None,
            run_as: RunAs::Agent,
            stdin: None,
            merge_stderr: false,
            secret_output: false,
            tied: false,
        }
    }
    pub fn arg(mut self, arg: impl Into<String>) -> Command {
        self.args.push(arg.into());
        self
    }
    pub fn args<I, S>(mut self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Command {
        self.env.push((key.into(), value.into()));
        self
    }
    pub fn stdin(mut self, bytes: Vec<u8>) -> Command {
        self.stdin = Some(bytes);
        self
    }
    pub fn merged(mut self) -> Command {
        self.merge_stderr = true;
        self
    }
    pub fn run_as(mut self, run_as: RunAs) -> Command {
        self.run_as = run_as;
        self
    }
    /// See [`Command::secret_output`].
    pub fn secret(mut self) -> Command {
        self.secret_output = true;
        self
    }
    /// See [`Command::tied`].
    pub fn tied(mut self) -> Command {
        self.tied = true;
        self
    }
}

/// A cancel signal shared between a job and whoever may stop it.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(Arc<(AtomicBool, Notify)>);

impl CancelFlag {
    pub fn new() -> CancelFlag {
        CancelFlag::default()
    }
    pub fn cancel(&self) {
        self.0 .0.store(true, Ordering::SeqCst);
        self.0 .1.notify_waiters();
    }
    pub fn is_canceled(&self) -> bool {
        self.0 .0.load(Ordering::SeqCst)
    }
    /// Completes once `cancel` has been called.
    pub async fn canceled(&self) {
        loop {
            let notified = self.0 .1.notified();
            if self.is_canceled() {
                return;
            }
            notified.await;
        }
    }
}

/// Appends one argument using the quoting rules of the Microsoft C runtime
/// (the rules `CommandLineToArgvW` and practically every program follow).
pub fn quote_arg(arg: &str, out: &mut String) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs_quotes {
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
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// Builds the full command line for a command.
pub fn command_line(cmd: &Command) -> io::Result<String> {
    let program = cmd.program.to_string_lossy();
    let mut line = String::new();
    // The program name is always quoted and cannot contain a quote itself.
    if program.contains('"') {
        return Err(io::Error::other("program path contains a quote"));
    }
    line.push('"');
    line.push_str(&program);
    line.push('"');
    for arg in &cmd.args {
        if arg.contains('\0') {
            return Err(io::Error::other("argument contains a NUL character"));
        }
        line.push(' ');
        quote_arg(arg, &mut line);
    }
    if let Some(tail) = &cmd.raw_tail {
        if tail.contains('\0') {
            return Err(io::Error::other("command contains a NUL character"));
        }
        line.push(' ');
        line.push_str(tail);
    }
    if line.encode_utf16().count() > 32_000 {
        return Err(io::Error::other("command line is too long"));
    }
    Ok(line)
}

/// Merges overrides into a base environment (names compare without case on
/// Windows) and returns it sorted by name.
pub fn merge_env(base: Vec<(String, String)>, overrides: &[(String, String)]) -> io::Result<Vec<(String, String)>> {
    let mut merged = base;
    for (key, value) in overrides {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(io::Error::other("invalid environment variable"));
        }
        match merged.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            Some(entry) => entry.1 = value.clone(),
            None => merged.push((key.clone(), value.clone())),
        }
    }
    merged.sort_by_key(|a| a.0.to_uppercase());
    Ok(merged)
}

/// Output collected by [`capture`].
#[derive(Debug, Default)]
pub struct Captured {
    /// `None` when the process was stopped because of the timeout.
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Captured {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
    pub fn stdout_text(&self) -> String {
        decode_output(&self.stdout)
    }
    pub fn stderr_text(&self) -> String {
        decode_output(&self.stderr)
    }
}

/// UTF-8 when valid, otherwise the console's OEM code page.
pub fn decode_output(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => crate::platform::decode_console(bytes),
    }
}

/// Runs a command to completion and keeps at most `max_bytes` of each stream.
pub async fn capture(cmd: Command, timeout: Duration, max_bytes: usize) -> io::Result<Captured> {
    let mut captured = Captured::default();
    let cancel = CancelFlag::new();
    let secret = cmd.secret_output;
    let ended = {
        let mut sink = |stream: Stream, data: &[u8]| {
            let buffer = match stream {
                Stream::Stdout => &mut captured.stdout,
                Stream::Stderr => &mut captured.stderr,
            };
            let room = max_bytes.saturating_sub(buffer.len());
            append(buffer, &data[..data.len().min(room)], secret);
        };
        run(cmd, timeout, &cancel, &mut sink).await?
    };
    captured.exit_code = match ended {
        Ended::Exited(code) => Some(code),
        Ended::TimedOut | Ended::Canceled => None,
    };
    Ok(captured)
}

/// Appends `data`. For a secret the buffer never grows in place: a bigger one is made, the bytes are copied, and
/// the old one is wiped, so no freed allocation keeps a copy.
fn append(buffer: &mut Vec<u8>, data: &[u8], secret: bool) {
    if secret && buffer.capacity() - buffer.len() < data.len() {
        let mut bigger = Vec::with_capacity((buffer.len() + data.len()).max(buffer.capacity() * 2));
        bigger.extend_from_slice(buffer);
        kajigger_common::secret::wipe_bytes(buffer);
        *buffer = bigger;
    }
    buffer.extend_from_slice(data);
}

/// Runs a command, feeding its output to `on_output` as it arrives. The whole
/// process tree is terminated when `timeout` elapses or `cancel` fires.
pub async fn run(
    cmd: Command,
    timeout: Duration,
    cancel: &CancelFlag,
    on_output: &mut (dyn FnMut(Stream, &[u8]) + Send),
) -> io::Result<Ended> {
    imp::run(cmd, timeout, cancel, on_output).await
}

/// Starts a program that outlives the agent (used to restart or remove the service).
pub fn spawn_detached(program: &std::path::Path, args: &[&str]) -> io::Result<()> {
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    command.spawn().map(|_| ())
}

#[cfg(windows)]
pub use imp::{own_env_block, signed_in_user_context, spawn_in_session};

/// See [`signed_in_user_context`].
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct UserContext {
    /// `DOMAIN\name`.
    pub user: String,
    /// `S-1-...`.
    pub sid: String,
    pub profile: String,
    pub appdata: String,
    pub local_appdata: String,
}

#[cfg(windows)]
impl UserContext {
    /// Variables a shell with this context gets on top of the agent's own environment.
    pub fn variables(&self) -> Vec<(String, String)> {
        let mut vars = vec![
            ("ITKJ_USER".to_string(), self.user.clone()),
            ("ITKJ_USER_SID".to_string(), self.sid.clone()),
            ("ITKJ_USER_PROFILE".to_string(), self.profile.clone()),
            // The technician may go to the user's folders, which the user can write to: never look in the current
            // folder for a command.
            ("NoDefaultCurrentDirectoryInExePath".to_string(), "1".to_string()),
        ];
        if !self.appdata.is_empty() {
            vars.push(("ITKJ_USER_APPDATA".to_string(), self.appdata.clone()));
        }
        if !self.local_appdata.is_empty() {
            vars.push(("ITKJ_USER_LOCALAPPDATA".to_string(), self.local_appdata.clone()));
        }
        vars
    }

    /// A SID as Windows writes it, so it can be named in a shell's command line.
    pub fn sid_is_valid(sid: &str) -> bool {
        sid.len() <= 184
            && sid.strip_prefix("S-1-").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .split('-')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub async fn run(
        _cmd: Command,
        _timeout: Duration,
        _cancel: &CancelFlag,
        _on_output: &mut (dyn FnMut(Stream, &[u8]) + Send),
    ) -> io::Result<Ended> {
        crate::platform::unsupported()
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::platform::win::{self, wide, Handle};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tokio::sync::mpsc;
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, ERROR_NO_TOKEN, ERROR_PRIVILEGE_NOT_HELD, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;

    /// Inheritable handles exist only while this lock is held, so two children
    /// started at the same time can never inherit each other's pipes.
    static SPAWN_LOCK: Mutex<()> = Mutex::new(());

    const READ_CHUNK: usize = 16 * 1024;
    /// How long output is still collected after the main process has exited
    /// (a background child may keep the pipe open).
    const DRAIN_GRACE: Duration = Duration::from_secs(2);
    /// How long a killed process may take to end before the run reports it stopped anyway (D3-12).
    const KILL_WAIT: Duration = Duration::from_secs(60);

    struct Child {
        process: Arc<Handle>,
        /// The only handle to the job object. Closing it ends the processes of a tied command ([`Command::tied`]).
        job: Handle,
        stdout: Option<Arc<Handle>>,
        stderr: Option<Arc<Handle>>,
        stdin: Option<Handle>,
    }

    fn inheritable() -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        }
    }

    /// Creates a pipe and returns (read end, write end), both inheritable.
    fn pipe() -> io::Result<(Handle, Handle)> {
        let sa = inheritable();
        let mut read: HANDLE = null_mut();
        let mut write: HANDLE = null_mut();
        // SAFETY: both out-pointers are valid; the handles are wrapped at once.
        if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((Handle(read), Handle(write)))
    }

    /// The exact handles a child inherits. With inheritance switched on, `CreateProcess` would otherwise hand the
    /// child every inheritable handle in the agent at that moment, including pipes that the standard library makes
    /// inheritable while it starts a process of its own (the update and recovery helpers): a child running as the
    /// signed-in user must never hold one of SYSTEM's handles.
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

    fn keep_private(handle: &Handle) -> io::Result<()> {
        // SAFETY: `handle` is a valid handle owned by this process.
        if unsafe { SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn null_device() -> io::Result<Handle> {
        let sa = inheritable();
        let name = wide("NUL");
        // SAFETY: plain CreateFileW call; the handle is wrapped at once.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(handle))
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
            // Entries such as "=C:=C:\" start with '='; the name ends at the
            // next one. The first character may be longer than one byte.
            let first = entry.chars().next().map(char::len_utf8).unwrap_or(0);
            if let Some(pos) = entry[first..].find('=') {
                let (name, value) = entry.split_at(first + pos);
                out.push((name.to_string(), value[1..].to_string()));
            }
            p = p.add(len + 1);
        }
        out
    }

    /// Zeroes a block that held a secret when dropped (see [`Command::secret_output`]).
    struct WipeOnDrop(*mut Vec<u16>, bool);

    impl Drop for WipeOnDrop {
        fn drop(&mut self) {
            if self.1 {
                // SAFETY: points at a local that outlives this guard (declared before it in the same scope).
                unsafe {
                    for x in (*self.0).iter_mut() {
                        std::ptr::write_volatile(x, 0);
                    }
                }
            }
        }
    }

    fn env_block(vars: &[(String, String)]) -> Vec<u16> {
        let mut block = Vec::new();
        for (key, value) in vars {
            block.extend(key.encode_utf16());
            block.push(b'=' as u16);
            block.extend(value.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block.push(0);
        block
    }

    fn user_environment(token: &Handle) -> Vec<(String, String)> {
        let mut block: *mut c_void = null_mut();
        // SAFETY: on success `block` is an environment block that is parsed
        // and then released with DestroyEnvironmentBlock.
        unsafe {
            if CreateEnvironmentBlock(&mut block, token.raw(), 0) == 0 {
                return Vec::new();
            }
            let vars = parse_env_block(block as *const u16);
            DestroyEnvironmentBlock(block);
            vars
        }
    }

    fn own_environment() -> Vec<(String, String)> {
        std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect()
    }

    /// Opens the signed-in user's token, mapping the two expected failures to
    /// the protocol's error text.
    fn active_user_token() -> io::Result<Handle> {
        active_session_token().map(|(_, token)| token)
    }

    fn active_session_token() -> io::Result<(u32, Handle)> {
        let session =
            win::interactive_session().ok_or_else(|| io::Error::other(kajigger_common::protocol::NO_USER_SIGNED_IN))?;
        Ok((session, session_user_token(session)?))
    }

    /// The token of the user signed in to one session, with the same error texts.
    fn session_user_token(session: u32) -> io::Result<Handle> {
        win::user_token(session).map_err(|e| match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_NO_TOKEN) => io::Error::other(kajigger_common::protocol::NO_USER_SIGNED_IN),
            Some(ERROR_PRIVILEGE_NOT_HELD) => {
                io::Error::other("running as the signed-in user requires the agent to run as LocalSystem")
            }
            _ => e,
        })
    }

    /// The agent's own environment as a block for `CreateProcessW`, with `extra` added or replaced.
    pub fn own_env_block(extra: &[(String, String)]) -> io::Result<Vec<u16>> {
        Ok(env_block(&merge_env(own_environment(), extra)?))
    }

    /// Who is signed in and where their folders are, for a Ghost Shell terminal "with the user's context". That
    /// shell still runs as SYSTEM with the agent's own environment: only these names and paths are passed on, under
    /// `ITKJ_` names that no program reads as its own settings. The user's PATH, module path, and other variables are
    /// theirs to change, so taking them would let them choose what a SYSTEM shell loads.
    pub fn signed_in_user_context() -> io::Result<UserContext> {
        let (session, token) = active_session_token()?;
        let sid = win::token_user_sid(token.raw())?;
        let user = win::user_sessions()
            .into_iter()
            .find(|s| s.id == session)
            .map(|s| s.user)
            .ok_or_else(|| io::Error::other(kajigger_common::protocol::NO_USER_SIGNED_IN))?;
        let env = user_environment(&token);
        let get = |name: &str| {
            env.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let profile = get("USERPROFILE");
        if profile.is_empty() {
            return Err(io::Error::other(
                "the signed-in user's profile folder could not be found",
            ));
        }
        Ok(UserContext {
            user,
            sid,
            profile,
            appdata: get("APPDATA"),
            local_appdata: get("LOCALAPPDATA"),
        })
    }

    /// How long a program the agent starts may be held by someone else before the start is given up.
    const PROGRAM_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

    /// Opens a program the way starting it does, without waiting on anyone, and keeps it open while it is started.
    ///
    /// `CreateProcess` opens the program file and waits for anyone holding an opportunistic lock on it to let go, and
    /// any user may take one on a file they can read (`powershell.exe`, `cmd.exe`) and never let go. That would hold
    /// the start, and with it the lock that serializes every start in the agent. Opened here first: someone who does
    /// not let go within [`PROGRAM_PATIENCE`] makes this start fail. While this handle is open nobody can take a lock
    /// that the start's own open would wait for (one that excludes other opens needs the file to themselves, and one
    /// that conflicts with the start's sharing would conflict with this handle's first). Any other failure is left
    /// to `CreateProcess` to report as before.
    fn hold_program(program: &std::path::Path) -> io::Result<Option<std::fs::File>> {
        const FILE_EXECUTE: u32 = 0x20;
        let how = win::NoWaitOpen {
            access: GENERIC_READ | FILE_EXECUTE,
            share: FILE_SHARE_READ | FILE_SHARE_DELETE,
            folders: false,
            as_itself: false,
            patience: PROGRAM_PATIENCE,
        };
        match win::open_without_waiting(program, how) {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} was not started: {e}", program.display()),
            )),
            Err(_) => Ok(None),
        }
    }

    fn spawn(cmd: &Command) -> io::Result<Child> {
        let line = command_line(cmd)?;
        let mut line_w = wide(&line);
        let program_w = wide(&cmd.program);
        let cwd_w = cmd.cwd.as_ref().map(wide);

        let token = match cmd.run_as {
            RunAs::Agent => None,
            RunAs::ActiveUser => Some(active_user_token()?),
            RunAs::SessionUser(session) => Some(session_user_token(session)?),
        };
        let base_env = match &token {
            Some(t) => user_environment(t),
            None => own_environment(),
        };
        // A SYSTEM child gets the service's private temporary folder, never `C:\Windows\Temp` (B-14).
        let mut overrides = cmd.env.clone();
        if token.is_none() {
            crate::systemp::add_to(&mut overrides);
        }
        let mut merged = merge_env(base_env, &overrides)?;
        let mut env = env_block(&merged);
        if cmd.secret_output {
            for (_, v) in overrides.iter_mut().chain(merged.iter_mut()) {
                kajigger_common::secret::wipe_string(v);
            }
        }
        // The block is wiped when this function ends, after the process has its own copy.
        let _wipe_env = WipeOnDrop(&mut env as *mut Vec<u16>, cmd.secret_output);
        let mut desktop = wide("winsta0\\default");

        // Outside the lock, so a program someone holds delays no other start; kept open until it has started.
        let _held = hold_program(&cmd.program)?;
        let guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let (out_read, out_write) = pipe()?;
        keep_private(&out_read)?;
        let (err_read, err_write) = if cmd.merge_stderr {
            (None, None)
        } else {
            let (r, w) = pipe()?;
            keep_private(&r)?;
            (Some(r), Some(w))
        };
        let (in_read, in_write) = if cmd.stdin.is_some() {
            let (r, w) = pipe()?;
            keep_private(&w)?;
            (r, Some(w))
        } else {
            (null_device()?, None)
        };

        let mut inherited = vec![in_read.raw(), out_write.raw()];
        if let Some(w) = &err_write {
            inherited.push(w.raw());
        }
        let mut inherit_list = InheritList::new(inherited)?;

        // SAFETY: zero is a valid bit pattern for both plain-data structs.
        let mut startup_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup_ex.lpAttributeList = inherit_list.as_ptr();
        let startup = &mut startup_ex.StartupInfo;
        startup.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = in_read.raw();
        startup.hStdOutput = out_write.raw();
        startup.hStdError = err_write.as_ref().map(|h| h.raw()).unwrap_or(out_write.raw());
        if token.is_some() {
            startup.lpDesktop = desktop.as_mut_ptr();
        }
        let startup: &STARTUPINFOW = &startup_ex.StartupInfo;
        // SAFETY: as above.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
        let cwd_ptr = cwd_w.as_ref().map(|w| w.as_ptr()).unwrap_or(null());

        // SAFETY: every pointer refers to a live, NUL-terminated buffer owned
        // by this function; the command line buffer is mutable as required.
        let created = unsafe {
            match &token {
                Some(t) => CreateProcessAsUserW(
                    t.raw(),
                    program_w.as_ptr(),
                    line_w.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr() as *const c_void,
                    cwd_ptr,
                    startup,
                    &mut info,
                ),
                None => CreateProcessW(
                    program_w.as_ptr(),
                    line_w.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr() as *const c_void,
                    cwd_ptr,
                    startup,
                    &mut info,
                ),
            }
        };
        let spawn_error = if created == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };

        // The child's ends must be closed here, or the pipes never report end of file.
        drop(out_write);
        drop(err_write);
        drop(in_read);
        drop(inherit_list);
        drop(guard);

        if let Some(e) = spawn_error {
            return Err(e);
        }
        let process = Handle(info.hProcess);
        let thread = Handle(info.hThread);

        // The program has not run yet (it was created suspended), so nothing it starts can be outside the job object.
        // SAFETY: plain calls on handles owned by this function; the limits are a plain-data struct of the given size.
        let job = unsafe {
            let job = Handle(CreateJobObjectW(null(), null()));
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ready = job.is_valid()
                && (!cmd.tied
                    || SetInformationJobObject(
                        job.raw(),
                        JobObjectExtendedLimitInformation,
                        std::ptr::from_ref(&limits).cast(),
                        std::mem::size_of_val(&limits) as u32,
                    ) != 0)
                && AssignProcessToJobObject(job.raw(), process.raw()) != 0;
            if !ready {
                let e = io::Error::last_os_error();
                if cmd.tied {
                    TerminateProcess(process.raw(), 1);
                    return Err(io::Error::new(
                        e.kind(),
                        format!("could not place it in a job object: {e}"),
                    ));
                }
                log::warn!(target: "proc", "could not place a child in a job object: {e}");
            }
            ResumeThread(thread.raw());
            job
        };

        Ok(Child {
            process: Arc::new(process),
            job,
            stdout: Some(Arc::new(out_read)),
            stderr: err_read.map(Arc::new),
            stdin: in_write,
        })
    }

    fn kill(child: &Child) {
        // SAFETY: both handles are valid for the lifetime of `child`.
        unsafe {
            if child.job.is_valid() {
                TerminateJobObject(child.job.raw(), 1);
            }
            TerminateProcess(child.process.raw(), 1);
        }
    }

    fn read_pipe(
        handle: Arc<Handle>,
        stream: Stream,
        tx: mpsc::Sender<(Stream, Vec<u8>)>,
        stop: &AtomicBool,
        secret: bool,
    ) {
        let mut buffer = vec![0u8; READ_CHUNK];
        read_chunks(&handle, stream, &tx, stop, &mut buffer);
        if secret {
            kajigger_common::secret::wipe_bytes(&mut buffer);
        }
    }

    fn read_chunks(
        handle: &Handle,
        stream: Stream,
        tx: &mpsc::Sender<(Stream, Vec<u8>)>,
        stop: &AtomicBool,
        buffer: &mut [u8],
    ) {
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let mut read = 0u32;
            // SAFETY: the buffer is valid for `READ_CHUNK` bytes and the
            // handle is kept alive by the `Arc`.
            let ok = unsafe {
                ReadFile(
                    handle.raw(),
                    buffer.as_mut_ptr(),
                    READ_CHUNK as u32,
                    &mut read,
                    null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                break;
            }
            if let Err(refused) = tx.blocking_send((stream, buffer[..read as usize].to_vec())) {
                // Nobody takes it any more; a secret chunk is not freed as it is.
                let (_, mut chunk) = refused.0;
                kajigger_common::secret::wipe_bytes(&mut chunk);
                break;
            }
        }
    }

    /// How long the reader threads of a finished run are helped to end before they are left alone.
    const UNBLOCK_LIMIT: Duration = Duration::from_secs(30);

    /// The threads reading a child's output. When the run is over (or abandoned) they are told to stop, and a read a
    /// background grandchild keeps waiting (it still holds the pipe) is canceled. One cancel is not enough: it only
    /// reaches a read already in progress, and a thread that is between reads (handing a chunk over) would start its
    /// next read just after it and wait until the grandchild exits. So the thread checks the stop flag before every
    /// read, and the cancel is repeated until every thread has ended: a thread past the check is in its read, or about
    /// to be, and the next cancel reaches it.
    #[derive(Default)]
    struct Readers {
        stop: Arc<AtomicBool>,
        threads: Vec<(Arc<Handle>, std::thread::JoinHandle<()>)>,
        /// The output holds a secret (see [`Command::secret_output`]).
        secret: bool,
    }

    impl Readers {
        fn spawn(&mut self, handle: Arc<Handle>, stream: Stream, tx: mpsc::Sender<(Stream, Vec<u8>)>) {
            let stop = self.stop.clone();
            let pipe = handle.clone();
            let secret = self.secret;
            let thread = std::thread::spawn(move || read_pipe(handle, stream, tx, &stop, secret));
            self.threads.push((pipe, thread));
        }
    }

    impl Drop for Readers {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let threads = std::mem::take(&mut self.threads);
            if threads.iter().all(|(_, thread)| thread.is_finished()) {
                return;
            }
            // On a thread of its own, so neither the end of a run nor a drop waits for it.
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                loop {
                    let mut running = false;
                    for (pipe, thread) in &threads {
                        if !thread.is_finished() {
                            running = true;
                            // SAFETY: the handle is kept alive by the `Arc`; canceling I/O on it is always allowed.
                            unsafe {
                                CancelIoEx(pipe.raw(), null());
                            }
                        }
                    }
                    if !running {
                        return;
                    }
                    if started.elapsed() > UNBLOCK_LIMIT {
                        log::warn!(target: "proc", "an output reader did not end; it is left to end with its pipe");
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }
    }

    fn write_pipe(handle: Handle, data: Vec<u8>) {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk = (data.len() - offset).min(64 * 1024) as u32;
            let mut written = 0u32;
            // SAFETY: the pointer and length stay inside `data`.
            let ok = unsafe { WriteFile(handle.raw(), data.as_ptr().add(offset), chunk, &mut written, null_mut()) };
            if ok == 0 || written == 0 {
                break;
            }
            offset += written as usize;
        }
        // Dropping the handle closes the pipe, which is the child's end of input.
    }

    fn wait_for_exit(process: Arc<Handle>) -> i32 {
        let mut code = 1u32;
        // SAFETY: the handle is kept alive by the `Arc`.
        unsafe {
            WaitForSingleObject(process.raw(), INFINITE);
            GetExitCodeProcess(process.raw(), &mut code);
        }
        code as i32
    }

    pub async fn run(
        mut cmd: Command,
        timeout: Duration,
        cancel: &CancelFlag,
        on_output: &mut (dyn FnMut(Stream, &[u8]) + Send),
    ) -> io::Result<Ended> {
        let stdin_data = cmd.stdin.take();
        let has_stdin = stdin_data.is_some();
        let cmd_secret = cmd.secret_output;
        let cmd_name = cmd
            .program
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // `spawn` only looks at whether input is wanted; the bytes are moved to the writer thread.
        cmd.stdin = if has_stdin { Some(Vec::new()) } else { None };
        let mut child = tokio::task::spawn_blocking(move || {
            let child = spawn(&cmd);
            if cmd.secret_output {
                for (_, v) in cmd.env.iter_mut() {
                    kajigger_common::secret::wipe_string(v);
                }
            }
            child
        })
            .await
            .map_err(|e| io::Error::other(format!("spawn task failed: {e}")))??;

        let (tx, mut rx) = mpsc::channel::<(Stream, Vec<u8>)>(32);
        // Declared after `rx`, so it is dropped first (on return or when this future is dropped) and a reader waiting
        // to hand over a chunk is released when `rx` goes right after.
        let secret = cmd_secret;
        let mut readers = Readers::default();
        readers.secret = secret;
        for (handle, stream) in [
            (child.stdout.take(), Stream::Stdout),
            (child.stderr.take(), Stream::Stderr),
        ] {
            if let Some(handle) = handle {
                readers.spawn(handle, stream, tx.clone());
            }
        }
        drop(tx);
        if let (Some(handle), Some(data)) = (child.stdin.take(), stdin_data) {
            std::thread::spawn(move || write_pipe(handle, data));
        }

        // If this future is dropped before the process has exited (the job
        // was abandoned, the agent is stopping), the process tree goes too.
        struct KillOnDrop<'a> {
            child: &'a Child,
            armed: bool,
        }
        impl Drop for KillOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    kill(self.child);
                }
            }
        }
        let mut guard = KillOnDrop {
            child: &child,
            armed: true,
        };

        let process = child.process.clone();
        let mut wait = tokio::task::spawn_blocking(move || wait_for_exit(process));
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        let grace = tokio::time::sleep(Duration::from_secs(365 * 24 * 3600));
        tokio::pin!(grace);
        // After a kill, how long the process may take to end (D3-12).
        let after_kill = tokio::time::sleep(Duration::from_secs(365 * 24 * 3600));
        tokio::pin!(after_kill);

        let mut exit_code: Option<i32> = None;
        let mut stopped: Option<Ended> = None;
        let mut pipes_open = true;

        loop {
            if exit_code.is_some() && !pipes_open {
                break;
            }
            tokio::select! {
                chunk = rx.recv(), if pipes_open => match chunk {
                    Some((stream, mut data)) => {
                        on_output(stream, &data);
                        if secret {
                            kajigger_common::secret::wipe_bytes(&mut data);
                        }
                    }
                    None => pipes_open = false,
                },
                code = &mut wait, if exit_code.is_none() => {
                    exit_code = Some(code.unwrap_or(1));
                    guard.armed = false;
                    grace.as_mut().reset(tokio::time::Instant::now() + DRAIN_GRACE);
                }
                _ = &mut deadline, if exit_code.is_none() && stopped.is_none() => {
                    stopped = Some(Ended::TimedOut);
                    kill(&child);
                    after_kill.as_mut().reset(tokio::time::Instant::now() + KILL_WAIT);
                }
                _ = cancel.canceled(), if exit_code.is_none() && stopped.is_none() => {
                    stopped = Some(Ended::Canceled);
                    kill(&child);
                    after_kill.as_mut().reset(tokio::time::Instant::now() + KILL_WAIT);
                }
                _ = &mut grace, if exit_code.is_some() => break,
                // A process stuck in kernel I/O that cannot be ended (D3-12): the job reports it stopped instead
                // of holding its slot until the agent restarts. The wait for its exit is left behind.
                _ = &mut after_kill, if exit_code.is_none() && stopped.is_some() => {
                    log::warn!(
                        target: "proc",
                        "{} did not end within {} s after it was stopped; it is no longer waited for",
                        cmd_name,
                        KILL_WAIT.as_secs()
                    );
                    break;
                }
            }
        }

        // Readers still waiting on a pipe held open by a process outside our control are ended.
        drop(readers);
        if secret {
            // Chunks nobody read (the run ended before the pipes closed) are not freed with a secret in them.
            rx.close();
            while let Ok((_, mut data)) = rx.try_recv() {
                kajigger_common::secret::wipe_bytes(&mut data);
            }
        }
        drop(rx);
        Ok(stopped.unwrap_or(Ended::Exited(exit_code.unwrap_or(1))))
    }

    /// Starts a windowed program (the tray helper) in a user's session,
    /// with that user's token and environment and no inherited handles.
    pub fn spawn_in_session(session_id: u32, program: &std::path::Path) -> io::Result<()> {
        let token = win::user_token(session_id)?;
        let _held = hold_program(program)?;
        let cmd = Command::new(program);
        let mut line_w = wide(command_line(&cmd)?);
        let program_w = wide(program);
        let env = env_block(&merge_env(user_environment(&token), &[])?);
        let mut desktop = wide("winsta0\\default");
        // SAFETY: zero is a valid bit pattern for both plain-data structs.
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        // SAFETY: as above.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer refers to a live, NUL-terminated buffer.
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                program_w.as_ptr(),
                line_w.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr() as *const c_void,
                null(),
                &startup,
                &mut info,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        drop(Handle(info.hProcess));
        drop(Handle(info.hThread));
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn env_block_round_trip() {
            let vars = vec![
                ("=C:".to_string(), "C:\\".to_string()),
                ("A".to_string(), "1=2".to_string()),
            ];
            let block = env_block(&vars);
            // SAFETY: `env_block` produces a double-NUL-terminated block.
            let parsed = unsafe { parse_env_block(block.as_ptr()) };
            assert_eq!(parsed, vars);
        }

        /// A reader that is handing a chunk over when the run ends is not in a read, so a cancel at that moment
        /// reaches nothing, and its next read waits for as long as a background grandchild (here: `write`) keeps the
        /// pipe open. A single cancel, as before, leaves the thread and its pipe handle behind; the stop flag and the
        /// repeated cancel end it.
        #[test]
        fn readers_end_even_when_the_cancel_comes_between_reads() {
            let start = |stop: Arc<AtomicBool>| {
                let (read, write) = pipe().expect("pipe");
                keep_private(&read).expect("private");
                let read = Arc::new(read);
                // A full channel: the reader reads a chunk and then waits to hand it over.
                let (tx, rx) = mpsc::channel::<(Stream, Vec<u8>)>(1);
                tx.try_send((Stream::Stdout, vec![0])).expect("fill");
                let mut written = 0u32;
                // SAFETY: one byte from a live buffer into a live pipe.
                assert!(unsafe { WriteFile(write.raw(), b"x".as_ptr(), 1, &mut written, null_mut()) } != 0);
                let reader = read.clone();
                let thread = std::thread::spawn(move || read_pipe(reader, Stream::Stdout, tx, &stop, false));
                std::thread::sleep(Duration::from_millis(300));
                (read, write, rx, thread)
            };
            let ended_within = |read: &Arc<Handle>, limit: Duration| {
                let started = std::time::Instant::now();
                while Arc::strong_count(read) > 1 && started.elapsed() < limit {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Arc::strong_count(read) == 1
            };

            // Before: one cancel while the reader hands its chunk over.
            let (read, write, mut rx, thread) = start(Arc::new(AtomicBool::new(false)));
            // SAFETY: the handle is alive.
            unsafe { CancelIoEx(read.raw(), null()) };
            let _ = rx.blocking_recv();
            assert!(
                !ended_within(&read, Duration::from_millis(500)),
                "a single cancel was expected to miss"
            );
            assert!(!thread.is_finished());
            drop(write);
            assert!(
                ended_within(&read, Duration::from_secs(5)),
                "ends once the grandchild lets go"
            );

            // Now: the run's readers are ended although the grandchild still holds the pipe.
            let mut readers = Readers::default();
            let (read, write, mut rx, thread) = start(readers.stop.clone());
            readers.threads.push((read.clone(), thread));
            drop(readers);
            let _ = rx.blocking_recv();
            assert!(
                ended_within(&read, Duration::from_secs(3)),
                "the reader and its pipe handle stayed"
            );
            drop(write);
        }

        /// A program someone holds an oplock on and never lets go of fails to start after a moment, instead of holding
        /// the start (and every other start behind the lock) for as long as they like.
        #[tokio::test]
        async fn a_program_held_by_an_oplock_does_not_stall_starts() {
            use crate::platform::win::test_oplock::{hold, HANDLE as H, READ as R, WRITE as W};
            let dir = std::env::temp_dir().join(format!("kajigger-proc-oplock-{}", uuid::Uuid::new_v4().as_simple()));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let program = dir.join("tool.exe");
            std::fs::copy(crate::platform::system_program("whoami.exe"), &program).expect("copy");
            let holder = hold(&program, R | W | H, GENERIC_READ | 0x4000_0000, 0x7).expect("oplock");
            let cancel = CancelFlag::new();
            let started = std::time::Instant::now();
            let err = run(Command::new(&program), Duration::from_secs(30), &cancel, &mut |_, _| {})
                .await
                .expect_err("held");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
            assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
            // Other starts meanwhile are not held up.
            let other = run(
                Command::new(crate::platform::system_program("whoami.exe")),
                Duration::from_secs(30),
                &cancel,
                &mut |_, _| {},
            )
            .await
            .expect("another program starts");
            assert!(matches!(other, Ended::Exited(0)));
            drop(holder);
            let ended = run(Command::new(&program), Duration::from_secs(30), &cancel, &mut |_, _| {})
                .await
                .expect("starts once nobody holds it");
            assert!(matches!(ended, Ended::Exited(0)));
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A child gets its three standard handles and nothing else, even while the agent holds other inheritable
        /// handles. Seen from here: once our end is closed, a pipe that the child does not also hold reports end of
        /// file at once, while the child is still running.
        #[tokio::test]
        async fn children_inherit_only_their_own_handles() {
            let (read, write) = pipe().expect("pipe");
            keep_private(&read).expect("private");
            let mut c = Command::new(crate::platform::system_program("cmd.exe")).args(["/d", "/s", "/c"]);
            c.raw_tail = Some("\"ping -n 8 127.0.0.1 >nul\"".to_string());
            let cancel = CancelFlag::new();
            let stopper = cancel.clone();
            let child = tokio::spawn(async move { run(c, Duration::from_secs(60), &cancel, &mut |_, _| {}).await });
            tokio::time::sleep(Duration::from_millis(700)).await;
            drop(write);
            let started = std::time::Instant::now();
            let eof = tokio::task::spawn_blocking(move || {
                let mut buffer = [0u8; 16];
                let mut n = 0u32;
                // SAFETY: the buffer is 16 bytes; the handle is alive for the call.
                unsafe { ReadFile(read.raw(), buffer.as_mut_ptr(), 16, &mut n, null_mut()) == 0 || n == 0 }
            })
            .await
            .expect("read");
            let waited = started.elapsed();
            stopper.cancel();
            let _ = child.await;
            assert!(eof);
            assert!(
                waited < Duration::from_secs(3),
                "the child held the agent's pipe open for {waited:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    /// Growing a secret buffer copies it to a new one; nothing is lost or reordered on the way.
    #[test]
    fn a_secret_buffer_keeps_its_bytes_as_it_grows() {
        let mut plain = Vec::new();
        let mut secret = Vec::new();
        for n in 0..200u32 {
            let chunk: Vec<u8> = (0..n).map(|i| (i * 7 + n) as u8).collect();
            super::append(&mut plain, &chunk, false);
            super::append(&mut secret, &chunk, true);
        }
        assert_eq!(plain, secret);
    }

    use super::*;

    fn quoted(arg: &str) -> String {
        let mut s = String::new();
        quote_arg(arg, &mut s);
        s
    }

    #[test]
    fn quoting_follows_the_c_runtime_rules() {
        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("two words"), "\"two words\"");
        assert_eq!(quoted("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quoted("C:\\dir\\"), "C:\\dir\\");
        assert_eq!(quoted("C:\\my dir\\"), "\"C:\\my dir\\\\\"");
        assert_eq!(quoted("a\\\"b"), "\"a\\\\\\\"b\"");
        // Shell metacharacters are not special to CreateProcess and stay as data.
        assert_eq!(quoted("a&b|c;d"), "a&b|c;d");
        assert_eq!(quoted("--params='/x y'"), "\"--params='/x y'\"");
    }

    #[test]
    fn command_line_quotes_program_and_arguments() {
        let cmd = Command::new("C:\\Program Files\\x.exe").arg("install").arg("a b");
        assert_eq!(
            command_line(&cmd).expect("line"),
            "\"C:\\Program Files\\x.exe\" install \"a b\""
        );
        let mut raw = Command::new("cmd.exe").args(["/d", "/s", "/c"]);
        raw.raw_tail = Some("\"echo hi & ver\"".to_string());
        assert_eq!(
            command_line(&raw).expect("line"),
            "\"cmd.exe\" /d /s /c \"echo hi & ver\""
        );
        assert!(command_line(&Command::new("x").arg("a\0b")).is_err());
        assert!(command_line(&Command::new("x\"y")).is_err());
        assert!(command_line(&Command::new("x").arg("y".repeat(40_000))).is_err());
    }

    #[test]
    fn environment_merge_is_case_insensitive_and_validated() {
        let base = vec![
            ("Path".to_string(), "C:\\Windows".to_string()),
            ("B".to_string(), "1".to_string()),
        ];
        let merged = merge_env(
            base.clone(),
            &[
                ("PATH".to_string(), "X".to_string()),
                ("A".to_string(), "2".to_string()),
            ],
        )
        .expect("merge");
        assert_eq!(
            merged,
            vec![
                ("A".to_string(), "2".to_string()),
                ("B".to_string(), "1".to_string()),
                ("Path".to_string(), "X".to_string())
            ]
        );
        assert!(merge_env(base.clone(), &[("A=B".to_string(), "x".to_string())]).is_err());
        assert!(merge_env(base.clone(), &[("A".to_string(), "x\0y".to_string())]).is_err());
        assert!(merge_env(base, &[(String::new(), "x".to_string())]).is_err());
    }

    #[test]
    fn decode_prefers_utf8() {
        assert_eq!(decode_output("héllo".as_bytes()), "héllo");
        assert_eq!(decode_output(&[0xEF, 0xBB, 0xBF, b'a']), "a");
    }

    #[cfg(windows)]
    mod windows {
        use super::super::*;
        use crate::platform::system_program;

        fn cmd() -> Command {
            Command::new(system_program("cmd.exe"))
        }

        #[tokio::test]
        async fn captures_output_and_exit_code() {
            let mut c = cmd().args(["/d", "/s", "/c"]);
            c.raw_tail = Some("\"echo out& echo err 1>&2& exit /b 3\"".to_string());
            let captured = capture(c, Duration::from_secs(30), 4096).await.expect("run");
            assert_eq!(captured.exit_code, Some(3));
            assert_eq!(captured.stdout_text().trim(), "out");
            assert_eq!(captured.stderr_text().trim(), "err");
        }

        #[tokio::test]
        async fn merges_stderr_when_asked() {
            let mut c = cmd().args(["/d", "/s", "/c"]).merged();
            c.raw_tail = Some("\"echo out& echo err 1>&2\"".to_string());
            let captured = capture(c, Duration::from_secs(30), 4096).await.expect("run");
            let text = captured.stdout_text();
            assert!(text.contains("out") && text.contains("err"), "{text}");
            assert!(captured.stderr.is_empty());
        }

        #[tokio::test]
        async fn passes_environment_and_arguments_as_data() {
            let mut c = cmd()
                .args(["/d", "/s", "/c"])
                .env("KJ_TEST_VALUE", "a&b \"quoted\" %PATH%");
            c.raw_tail = Some("\"set KJ_TEST_VALUE\"".to_string());
            let captured = capture(c, Duration::from_secs(30), 4096).await.expect("run");
            assert_eq!(captured.stdout_text().trim(), "KJ_TEST_VALUE=a&b \"quoted\" %PATH%");
        }

        #[tokio::test]
        async fn feeds_standard_input() {
            let c = Command::new(system_program("findstr.exe"))
                .arg("needle")
                .stdin(b"hay\r\nneedle 1\r\nhay\r\n".to_vec());
            let captured = capture(c, Duration::from_secs(30), 4096).await.expect("run");
            assert_eq!(captured.stdout_text().trim(), "needle 1");
        }

        #[tokio::test]
        async fn output_is_bounded() {
            let mut c = cmd().args(["/d", "/s", "/c"]);
            c.raw_tail = Some("\"for /l %i in (1,1,500) do @echo 0123456789\"".to_string());
            let captured = capture(c, Duration::from_secs(30), 100).await.expect("run");
            assert_eq!(captured.stdout.len(), 100);
            assert_eq!(captured.exit_code, Some(0));
        }

        #[tokio::test]
        async fn timeout_kills_the_process_tree() {
            // cmd starts a second cmd that starts ping; all three must go away.
            let mut c = cmd().args(["/d", "/s", "/c"]);
            c.raw_tail = Some("\"cmd /d /c ping -n 60 127.0.0.1 >nul\"".to_string());
            let started = std::time::Instant::now();
            let cancel = CancelFlag::new();
            let ended = run(c, Duration::from_millis(700), &cancel, &mut |_, _| {})
                .await
                .expect("run");
            assert_eq!(ended, Ended::TimedOut);
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "took {:?}",
                started.elapsed()
            );
        }

        #[tokio::test]
        async fn cancel_stops_the_process() {
            let mut c = cmd().args(["/d", "/s", "/c"]);
            c.raw_tail = Some("\"ping -n 60 127.0.0.1 >nul\"".to_string());
            let cancel = CancelFlag::new();
            let trigger = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                trigger.cancel();
            });
            let started = std::time::Instant::now();
            let ended = run(c, Duration::from_secs(120), &cancel, &mut |_, _| {})
                .await
                .expect("run");
            assert_eq!(ended, Ended::Canceled);
            assert!(started.elapsed() < Duration::from_secs(20));
        }

        /// A program that starts another one in the background and goes on itself; each leaves a file when it gets that
        /// far, and the first leaves one when it has started.
        fn two_programs(dir: &std::path::Path) -> Command {
            let script = concat!(
                "@echo off\r\n",
                "echo x> started.txt\r\n",
                "start \"\" /b cmd /d /c .\\child.cmd\r\n",
                "if \"%1\"==\"short\" exit /b 0\r\n",
                "ping -n 4 127.0.0.1 >nul\r\n",
                "echo x> own.txt\r\n",
            );
            std::fs::create_dir_all(dir).expect("mkdir");
            std::fs::write(dir.join("own.cmd"), script).expect("write");
            let child = "@echo off\r\nping -n 5 127.0.0.1 >nul\r\necho x> child.txt\r\n";
            std::fs::write(dir.join("child.cmd"), child).expect("write");
            let mut c = cmd().args(["/d", "/c", ".\\own.cmd"]);
            c.cwd = Some(dir.to_path_buf());
            c
        }

        /// How long both programs need when nobody ends them, with room to spare.
        const BOTH_DONE: Duration = Duration::from_secs(9);

        #[tokio::test]
        async fn a_tied_run_ends_with_everything_it_started() {
            let root = std::env::temp_dir().join(format!("kajigger-proc-tied-{}", uuid::Uuid::new_v4().as_simple()));
            let (cancel, long) = (CancelFlag::new(), Duration::from_secs(60));

            // Dropped while the program is being started. Several, because the moment differs.
            let starting: Vec<_> = (0..8).map(|n| root.join(format!("starting-{n}"))).collect();
            for dir in &starting {
                let mut quiet = |_: Stream, _: &[u8]| {};
                let run = run(two_programs(dir).tied(), long, &cancel, &mut quiet);
                assert!(
                    tokio::time::timeout(Duration::ZERO, run).await.is_err(),
                    "dropped at once"
                );
            }
            // Dropped while both programs run.
            let running = root.join("running");
            {
                let mut quiet = |_: Stream, _: &[u8]| {};
                let started = async {
                    while !running.join("started.txt").exists() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                };
                tokio::select! {
                    ended = run(two_programs(&running).tied(), long, &cancel, &mut quiet) => panic!("{ended:?}"),
                    () = started => {}
                }
            }
            // The program ends by itself, and what it left in the background ends with it. Without the tie that goes on.
            let (left, kept) = (root.join("left"), root.join("kept"));
            let (mut quiet, mut quiet2) = (|_: Stream, _: &[u8]| {}, |_: Stream, _: &[u8]| {});
            let (a, b) = tokio::join!(
                run(two_programs(&left).arg("short").tied(), long, &cancel, &mut quiet),
                run(two_programs(&kept).arg("short"), long, &cancel, &mut quiet2),
            );
            assert_eq!((a.expect("run"), b.expect("run")), (Ended::Exited(0), Ended::Exited(0)));

            tokio::time::sleep(BOTH_DONE).await;
            let went_on = |dir: &std::path::Path| dir.join("own.txt").exists() || dir.join("child.txt").exists();
            let count = starting.iter().filter(|dir| went_on(dir)).count();
            assert_eq!(count, 0, "of 8 programs dropped while they started, so many went on");
            assert!(!went_on(&running), "a running program or its child went on");
            assert!(!went_on(&left), "the child of a tied run went on");
            assert!(
                kept.join("child.txt").exists(),
                "a program that is not tied may leave something running"
            );
            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn missing_program_is_an_error() {
            let c = Command::new("C:\\definitely\\not\\here.exe");
            assert!(capture(c, Duration::from_secs(5), 10).await.is_err());
        }
    }
}
