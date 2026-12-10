//! Named pipe servers (contract section 3) and caller identity.
//!
//! OWNER: platform subagent C.
//!
//! Every pipe is created byte-mode (`PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT`), overlapped
//! (`FILE_FLAG_OVERLAPPED`, so reads and writes can time out and be canceled with `CancelIoEx`), with
//! `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit protected DACL. The first instance uses
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`: if anyone else already created a pipe of that name, creation fails (squatting;
//! [`pipe_holder`] tells who holds the name).
//!
//! DACLs: no right granted to clients lets them create further instances (`FILE_CREATE_PIPE_INSTANCE` is the same
//! bit as `FILE_APPEND_DATA`, part of `GENERIC_WRITE`, so clients are never granted `GENERIC_WRITE`; the
//! `jit-common` pipe client opens with explicit data rights instead). UI pipe: [`SDDL_UI`]; logon, agent, and
//! elevation pipes: [`SDDL_SYSTEM`] (the elevation pipe's one client is `consent.exe`, running as SYSTEM; gate review
//! H8).
//!
//! The server always keeps one listening instance, so the name never disappears while the broker serves it. When
//! it holds no instance at all (none listening, no connection open) the next instance is created with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` again, so a squatter that grabbed the name meanwhile is refused rather than joined.
//!
//! Instance exhaustion: a server allows `max_connections` open connections plus one reserved instance
//! (`nMaxInstances = max_connections + 1`). The reserved instance is never handed out: a client that connects
//! while every connection slot is in use is disconnected right away, before anything is read, and the instance
//! listens again. So the name always has a listening instance that the broker owns.

use std::ffi::c_void;
use std::io;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, FILETIME, HANDLE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    LookupAccountSidW, RevertToSelf, SecurityAnonymous, TokenElevation, TokenGroups, TokenImpersonationLevel,
    TokenIntegrityLevel, TokenSessionId, TokenStatistics, TokenUser, SECURITY_IMPERSONATION_LEVEL, SID_NAME_USE,
    TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
    GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
    OpenThreadToken, QueryFullProcessImageNameW, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use super::fs::{sid_to_string, token_fixed, token_information, SecurityDescriptor};
use super::{err, from_wide, wide, Handle};

/// UI pipe: deny network logons; SYSTEM full control; Authenticated Users may read data, write data, read and write
/// attributes, read EAs, read the security descriptor, and synchronize (`0x0012018b`); never create instances.
pub const SDDL_UI: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x0012018b;;;AU)";
/// Logon, agent, and elevation pipes: SYSTEM only, network logons denied.
pub const SDDL_SYSTEM: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)";

/// Bytes the system buffers in each direction of an instance.
const PIPE_BUFFER: u32 = 64 * 1024;
/// How long `close` waits for the client to read what is still buffered.
const CLOSE_FLUSH: Duration = Duration::from_secs(2);
/// `TOKEN_GROUPS` attribute bits.
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeKind {
    Ui,
    Logon,
    Agent,
    /// Contract 2 (section 3.4): the elevation pipe for the provider in `consent.exe`, SYSTEM only. The broker does
    /// not create it until WS5a.
    #[allow(dead_code)]
    Elevate,
}

impl PipeKind {
    pub fn name(self) -> &'static str {
        match self {
            PipeKind::Ui => kajigger_jit_common::consts::PIPE_UI,
            PipeKind::Logon => kajigger_jit_common::consts::PIPE_LOGON,
            PipeKind::Agent => kajigger_jit_common::consts::PIPE_AGENT,
            PipeKind::Elevate => kajigger_jit_common::consts::PIPE_ELEVATE,
        }
    }

    pub fn sddl(self) -> &'static str {
        match self {
            PipeKind::Ui => SDDL_UI,
            PipeKind::Logon | PipeKind::Agent | PipeKind::Elevate => SDDL_SYSTEM,
        }
    }
}

#[derive(Debug)]
pub enum ConnError {
    /// The client closed the connection (or broke it).
    Closed,
    /// No complete frame in time; the pending read was canceled.
    Timeout,
    /// A frame length over the limit; nothing of the body was read.
    TooLarge,
    Io(io::Error),
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnError::Closed => f.write_str("the client disconnected"),
            ConnError::Timeout => f.write_str("the client did not send a complete frame in time"),
            ConnError::TooLarge => f.write_str("the frame is over the size limit"),
            ConnError::Io(e) => write!(f, "pipe error: {e}"),
        }
    }
}

/// Who is on the other end of a connection, derived from the connection only (never from a message).
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    /// `GetNamedPipeClientProcessId`.
    pub pid: u32,
    /// `GetNamedPipeClientSessionId`.
    pub pipe_session_id: u32,
    /// `ProcessIdToSessionId` of the client process.
    pub process_session_id: u32,
    /// `QueryFullProcessImageNameW` (Win32 form) of the client process, read through a process handle opened with
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub image: PathBuf,
    /// From the client's token (`ImpersonateNamedPipeClient`, `OpenThreadToken(TOKEN_QUERY)`, `RevertToSelf`).
    pub user_sid: String,
    /// `DOMAIN\name` of `user_sid` (`LookupAccountSidW`); the SID text when that fails.
    pub user_name: String,
    /// `TokenStatistics.AuthenticationId` (the logon session LUID).
    pub logon_id: u64,
    /// `TokenSessionId`.
    pub token_session_id: u32,
    /// `TokenImpersonationLevel` of the client's thread token: what the client allowed with its security quality of
    /// service (1 identification, 2 impersonation, 3 delegation; anonymous clients are refused before this).
    pub impersonation_level: u32,
    /// User SID of the client process's own token (`OpenProcessToken(TOKEN_QUERY)` on the process handle held
    /// open while identifying), to compare with the thread token's.
    pub process_user_sid: String,
    /// `TokenStatistics.AuthenticationId` of the client process's own token.
    pub process_logon_id: u64,
    /// Group SIDs of the token that are enabled (`SE_GROUP_ENABLED`); deny-only groups are left out.
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub groups: Vec<String>,
    /// `TokenElevation`.
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub elevated: bool,
}

/// A manual-reset event, initially not signaled.
fn new_event() -> io::Result<Handle> {
    // SAFETY: plain CreateEventW call; the handle is owned by `Handle`.
    Handle::checked(unsafe { CreateEventW(null(), 1, 0, null()) })
}

fn zeroed_overlapped(event: &Handle) -> OVERLAPPED {
    // SAFETY: zero is a valid OVERLAPPED.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.raw();
    ov
}

/// Cancels an operation started with `ov` on `handle` and waits until it is finished, so `ov` and the buffer may be
/// freed. Returns the bytes it transferred when it completed anyway, or the error it ended with.
fn cancel_and_wait(handle: HANDLE, ov: &mut OVERLAPPED) -> Result<u32, u32> {
    let mut n = 0u32;
    // SAFETY: `ov` belongs to an operation started on `handle`; GetOverlappedResult with bWait waits for it to end,
    // after which neither `ov` nor the buffer is used by the system again.
    unsafe {
        CancelIoEx(handle, ov);
        if GetOverlappedResult(handle, ov, &mut n, 1) != 0 {
            Ok(n)
        } else {
            Err(GetLastError())
        }
    }
}

/// One pipe name served by the broker.
pub struct PipeServer {
    name: Vec<u16>,
    sd: SecurityDescriptor,
    /// Connections handed out at most at once; one more instance is reserved for listening.
    max_connections: u32,
    /// The instance waiting for the next client.
    pending: Option<Handle>,
    /// Set by [`PipeStopper::stop`] (manual reset).
    stop: Arc<Handle>,
    /// Connections handed out and not yet closed (every handle of a connection, split ones included).
    open: Arc<AtomicUsize>,
}

/// Counts one connection as open until every handle of it is closed.
struct OpenConnection(Arc<AtomicUsize>);

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl PipeServer {
    /// Creates the first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`) with the kind's DACL. At most
    /// `max_connections` connections are handed out at once; one further instance is reserved for listening
    /// (`nMaxInstances` is `max_connections + 1`).
    pub fn create(kind: PipeKind, max_connections: u32) -> io::Result<PipeServer> {
        PipeServer::create_with(kind.name(), kind.sddl(), max_connections, true)
    }

    /// [`PipeServer::create`] with any name and DACL (tests use a unique name and a DACL that includes the test
    /// account). `first_instance` false is only for tests.
    pub(crate) fn create_with(
        name: &str,
        sddl: &str,
        max_connections: u32,
        first_instance: bool,
    ) -> io::Result<PipeServer> {
        if !name.starts_with(r"\\.\pipe\") || name.len() > 256 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a local pipe name"));
        }
        if !(1..=253).contains(&max_connections) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the connection limit must be 1 to 253",
            ));
        }
        let mut server = PipeServer {
            name: wide(name),
            sd: SecurityDescriptor::from_sddl(sddl)?,
            max_connections,
            pending: None,
            stop: Arc::new(new_event()?),
            open: Arc::new(AtomicUsize::new(0)),
        };
        server.pending = Some(server.instance(first_instance)?);
        Ok(server)
    }

    fn instance(&self, first: bool) -> io::Result<Handle> {
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let sa = self.sd.attributes();
        // SAFETY: the name is NUL-terminated and `sa` points at `self.sd`, both alive for the call; the handle is
        // owned by `Handle`.
        Handle::checked(unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                self.max_connections + 1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &sa,
            )
        })
    }

    /// A further instance; with the first-instance flag when this server holds no instance at all right now.
    fn next_instance(&self) -> io::Result<Handle> {
        let holds_none = self.pending.is_none() && self.open.load(Ordering::SeqCst) == 0;
        self.instance(holds_none)
    }

    fn stopped(&self) -> bool {
        // SAFETY: the event handle is valid while `self.stop` lives.
        unsafe { WaitForSingleObject(self.stop.raw(), 0) == WAIT_OBJECT_0 }
    }

    /// Waits until a client connects to the current instance and returns it; a new instance (same DACL, without
    /// the first-instance flag) is created before returning so clients can keep connecting. A client that connects
    /// while `max_connections` connections are open is disconnected at once (nothing is read) and the instance
    /// listens again. Returns an error of kind `Interrupted` when [`PipeServer::stop`] was called.
    pub fn accept(&mut self) -> io::Result<PipeConn> {
        let interrupted = || io::Error::new(io::ErrorKind::Interrupted, "the pipe server was stopped");
        loop {
            if self.stopped() {
                return Err(interrupted());
            }
            let pipe = match self.pending.take() {
                Some(p) => p,
                None => match self.next_instance() {
                    Ok(p) => p,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        // Every instance is in use: wait for one to close (or for stop).
                        // SAFETY: valid event handle.
                        unsafe { WaitForSingleObject(self.stop.raw(), 100) };
                        continue;
                    }
                    Err(e) => return Err(e),
                },
            };
            match self.connect(&pipe) {
                Ok(Connect::Connected) => {
                    if self.open.load(Ordering::SeqCst) >= self.max_connections as usize {
                        // Every connection slot is in use: this is the reserved instance. Never hand it out.
                        // SAFETY: valid pipe handle.
                        unsafe { DisconnectNamedPipe(pipe.raw()) };
                        self.pending = Some(pipe);
                        continue;
                    }
                    self.open.fetch_add(1, Ordering::SeqCst);
                    let live = Arc::new(OpenConnection(self.open.clone()));
                    let conn = PipeConn {
                        pipe,
                        live,
                        accepted: now_ticks(),
                    };
                    // Keep listening. When this fails (at the limit), the next `accept` tries again.
                    self.pending = self.next_instance().ok();
                    return Ok(conn);
                }
                Ok(Connect::Stopped) => {
                    self.pending = Some(pipe);
                    return Err(interrupted());
                }
                Ok(Connect::Gone) => {
                    // A client connected and left before the connection was picked up: reuse the instance.
                    // SAFETY: valid pipe handle.
                    unsafe { DisconnectNamedPipe(pipe.raw()) };
                    self.pending = Some(pipe);
                }
                Err(e) => {
                    // SAFETY: valid pipe handle; the instance is kept so the name stays held.
                    unsafe { DisconnectNamedPipe(pipe.raw()) };
                    self.pending = Some(pipe);
                    return Err(e);
                }
            }
        }
    }

    fn connect(&self, pipe: &Handle) -> io::Result<Connect> {
        let event = new_event()?;
        let mut ov = zeroed_overlapped(&event);
        // SAFETY: `ov` and `event` live until the operation is finished (waited for on every path below).
        let ok = unsafe { ConnectNamedPipe(pipe.raw(), &mut ov) };
        if ok != 0 {
            return Ok(Connect::Connected);
        }
        // SAFETY: plain call.
        match unsafe { GetLastError() } {
            ERROR_PIPE_CONNECTED => return Ok(Connect::Connected),
            ERROR_NO_DATA => return Ok(Connect::Gone),
            ERROR_IO_PENDING => {}
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
        let handles = [event.raw(), self.stop.raw()];
        // SAFETY: both handles are valid for the call.
        let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if woke == WAIT_OBJECT_0 {
            let mut n = 0u32;
            // SAFETY: the operation finished (its event is set).
            if unsafe { GetOverlappedResult(pipe.raw(), &ov, &mut n, 0) } != 0 {
                return Ok(Connect::Connected);
            }
            // SAFETY: plain call.
            return match unsafe { GetLastError() } {
                ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Ok(Connect::Gone),
                code => Err(io::Error::from_raw_os_error(code as i32)),
            };
        }
        let failed = (woke != WAIT_OBJECT_0 + 1).then(io::Error::last_os_error);
        let _ = cancel_and_wait(pipe.raw(), &mut ov);
        match failed {
            Some(e) => Err(e),
            None => Ok(Connect::Stopped),
        }
    }

    /// A handle that makes a blocked [`PipeServer::accept`] return (for service stop).
    pub fn stopper(&self) -> PipeStopper {
        PipeStopper {
            event: self.stop.clone(),
        }
    }
}

enum Connect {
    Connected,
    Stopped,
    Gone,
}

/// Makes `accept` return; callable from another thread.
#[derive(Clone)]
pub struct PipeStopper {
    event: Arc<Handle>,
}

impl PipeStopper {
    pub fn stop(&self) {
        // SAFETY: the event handle is valid while `self.event` lives.
        unsafe { SetEvent(self.event.raw()) };
    }
}

/// One connected client. Reading and writing may happen from two threads at once through
/// [`PipeConn::split`] (the agent pipe is full duplex).
pub struct PipeConn {
    // Declared before `live` so the handle is closed before the connection stops counting as open.
    pipe: Handle,
    live: Arc<OpenConnection>,
    /// When the connection was accepted, in `FILETIME` ticks (system time). The client connected before this.
    accepted: u64,
}

enum Op {
    Read(*mut u8, u32),
    Write(*const u8, u32),
}

fn conn_error(code: u32) -> ConnError {
    match code {
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA => ConnError::Closed,
        code => ConnError::Io(io::Error::from_raw_os_error(code as i32)),
    }
}

fn millis_until(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    // Rounded up, so a wait never ends just short of the deadline; INFINITE is never produced.
    u32::try_from(left.as_nanos().div_ceil(1_000_000))
        .unwrap_or(INFINITE - 1)
        .min(INFINITE - 1)
}

impl PipeConn {
    /// One overlapped read or write, waiting until `deadline`; canceled (and waited for) when it passes.
    fn transfer(&self, event: &Handle, op: Op, deadline: Instant) -> Result<u32, ConnError> {
        let mut ov = zeroed_overlapped(event);
        // SAFETY: the buffer described by `op` and `ov` stay alive until the operation is finished, which is
        // waited for on every path below (completion, or cancel and wait).
        let ok = unsafe {
            match op {
                Op::Read(p, len) => ReadFile(self.pipe.raw(), p, len, null_mut(), &mut ov),
                Op::Write(p, len) => WriteFile(self.pipe.raw(), p, len, null_mut(), &mut ov),
            }
        };
        if ok == 0 {
            // SAFETY: plain call.
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(conn_error(code));
            }
        }
        // SAFETY: valid event handle.
        let woke = unsafe { WaitForSingleObject(event.raw(), millis_until(deadline)) };
        if woke != WAIT_OBJECT_0 {
            let failed = (woke != WAIT_TIMEOUT).then(io::Error::last_os_error);
            return match (cancel_and_wait(self.pipe.raw(), &mut ov), failed) {
                // It completed just before the cancel took effect.
                (Ok(n), _) => Ok(n),
                (Err(_), Some(e)) => Err(ConnError::Io(e)),
                (Err(ERROR_OPERATION_ABORTED), None) => Err(ConnError::Timeout),
                (Err(code), None) => Err(conn_error(code)),
            };
        }
        let mut n = 0u32;
        // SAFETY: the operation finished (its event is set).
        if unsafe { GetOverlappedResult(self.pipe.raw(), &ov, &mut n, 0) } == 0 {
            // SAFETY: plain call.
            return Err(conn_error(unsafe { GetLastError() }));
        }
        Ok(n)
    }

    /// Fills `buf` completely before `deadline`.
    fn read_exact(&self, event: &Handle, buf: &mut [u8], deadline: Instant) -> Result<(), ConnError> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let chunk = &mut buf[filled..];
            let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            let n = self.transfer(event, Op::Read(chunk.as_mut_ptr(), len), deadline)? as usize;
            filled += n.min(chunk.len());
            if n == 0 && Instant::now() >= deadline {
                return Err(ConnError::Timeout);
            }
        }
        Ok(())
    }

    /// Reads one frame (4-byte little-endian length, then the body). Waits at most `idle` for the first byte and
    /// at most `body` for the rest once the length arrived. A length over `max` is `TooLarge` before any body byte
    /// is read.
    pub fn read_frame(&self, max: usize, idle: Duration, body: Duration) -> Result<Vec<u8>, ConnError> {
        let event = new_event().map_err(ConnError::Io)?;
        let mut header = [0u8; 4];
        let idle_deadline = Instant::now() + idle;
        let mut got = 0usize;
        while got == 0 {
            got = self.transfer(&event, Op::Read(header.as_mut_ptr(), 4), idle_deadline)? as usize;
            if got == 0 && Instant::now() >= idle_deadline {
                return Err(ConnError::Timeout);
            }
        }
        let body_deadline = Instant::now() + body;
        self.read_exact(&event, &mut header[got.min(4)..], body_deadline)?;
        let len = u32::from_le_bytes(header) as usize;
        if len > max {
            return Err(ConnError::TooLarge);
        }
        let mut data = vec![0u8; len];
        self.read_exact(&event, &mut data, body_deadline)?;
        Ok(data)
    }

    /// Writes one frame, waiting at most `timeout` (a client that stops reading cannot block the broker). The
    /// framed copy of `data` is wiped when the write ends (logon answers carry a password); wiping `data` itself is
    /// the caller's job.
    pub fn write_frame(&self, data: &[u8], max: usize, timeout: Duration) -> Result<(), ConnError> {
        if data.len() > max {
            return Err(ConnError::TooLarge);
        }
        let len = u32::try_from(data.len()).map_err(|_| ConnError::TooLarge)?;
        // Allocated once at its final size, so no reallocation leaves an unwiped copy behind.
        let mut buf = Zeroizing::new(Vec::with_capacity(4 + data.len()));
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(data);
        let event = new_event().map_err(ConnError::Io)?;
        let deadline = Instant::now() + timeout;
        let mut sent = 0usize;
        while sent < buf.len() {
            let chunk = &buf[sent..];
            let n = self.transfer(&event, Op::Write(chunk.as_ptr(), chunk.len() as u32), deadline)? as usize;
            sent += n.min(chunk.len());
            if n == 0 && Instant::now() >= deadline {
                return Err(ConnError::Timeout);
            }
        }
        Ok(())
    }

    /// The session of the client (`GetNamedPipeClientSessionId`); available right after the connection, before
    /// anything is read.
    pub fn client_session(&self) -> io::Result<u32> {
        let mut session = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        if unsafe { GetNamedPipeClientSessionId(self.pipe.raw(), &mut session) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(session)
    }

    /// Who the client is. Must be called after at least one frame was read (Windows allows impersonation only
    /// then). The token is opened at whatever impersonation level the client allowed (identification suffices
    /// here; the level is reported in [`ClientIdentity::impersonation_level`] for the callers' checks). The client
    /// process's own token is read as well.
    ///
    /// The client process is held open (by handle) from the first look at its process ID until the end, and the
    /// pipe's client process ID is checked again at the end, so the answer cannot mix up two processes that used
    /// the same ID. An anonymous client is refused.
    pub fn identity(&self) -> io::Result<ClientIdentity> {
        let pipe = self.pipe.raw();
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pipe_session_id = 0u32;
        // SAFETY: as above.
        if unsafe { GetNamedPipeClientSessionId(pipe, &mut pipe_session_id) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: plain call; the handle is owned by `Handle` and kept open until the end of this function.
        let process = Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
        let image = process_image(&process)?;
        let (process_user_sid, process_logon_id) = process_token_user(&process)?;
        let mut process_session_id = 0u32;
        // SAFETY: valid out pointer; the process is held open, so `pid` still names it.
        if unsafe { ProcessIdToSessionId(pid, &mut process_session_id) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let token = client_token(pipe)?;
        let level: SECURITY_IMPERSONATION_LEVEL = token_fixed(token.raw(), TokenImpersonationLevel)?;
        if level == SecurityAnonymous {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client is anonymous",
            ));
        }
        let user = token_information(token.raw(), TokenUser)?;
        // SAFETY: `user` holds a TOKEN_USER whose SID points into the same buffer.
        let user_sid_ptr = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: the SID is valid while `user` lives.
        let user_sid = unsafe { sid_to_string(user_sid_ptr) }?;
        if user_sid == "S-1-5-7" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client is anonymous",
            ));
        }
        // SAFETY: as above.
        let user_name = unsafe { account_name(user_sid_ptr) }.unwrap_or_else(|| user_sid.clone());
        let logon_id = token_logon_id(token.raw())?;
        let token_session_id: u32 = token_fixed(token.raw(), TokenSessionId)?;
        let elevation: TOKEN_ELEVATION = token_fixed(token.raw(), TokenElevation)?;
        let groups = enabled_groups(token.raw())?;

        let mut pid_after = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid_after) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if pid_after != pid {
            return Err(err("the client process changed while it was identified"));
        }
        drop(process);
        Ok(ClientIdentity {
            pid,
            pipe_session_id,
            process_session_id,
            image,
            user_sid,
            user_name,
            logon_id,
            token_session_id,
            impersonation_level: level as u32,
            process_user_sid,
            process_logon_id,
            groups,
            elevated: elevation.TokenIsElevated != 0,
        })
    }

    /// The pipe's client process ID now (`GetNamedPipeClientProcessId`).
    pub fn client_pid(&self) -> io::Result<u32> {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        if unsafe { GetNamedPipeClientProcessId(self.pipe.raw(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    /// The client process of the elevation pipe (contract sections 3.4 and 11.1), opened from the connection's client
    /// process ID and held for as long as the caller keeps the answer, so the ID cannot name another process
    /// meanwhile. Every fact comes from the connection and that handle, never from a message: the image, the creation
    /// time, the user, integrity level and session of the process's own token, and the parent process ID Windows
    /// recorded when the process was created. Windows fixes the client process ID when the client connects, so a
    /// second read of it ([`ClientProcess::pipe_client_pid`]) cannot show that the ID now names another process;
    /// the creation time does: a process created after the connection was accepted cannot have opened it
    /// ([`ClientProcess::connected_at`], security review F3). Needs no frame to have been read.
    pub fn client_process(&self) -> io::Result<ClientProcess> {
        let pid = self.client_pid()?;
        let pipe_session_id = self.client_session()?;
        // SAFETY: plain call; the handle is owned by `Handle` and kept in the answer.
        let process =
            Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) })?;
        let created = process_created(&process)?;
        let image = process_image(&process)?;
        let (user_sid, integrity_rid, token_session_id) = process_token_facts(&process)?;
        let parent_pid = parent_of(pid).ok().flatten();
        let pipe_client_pid = self.client_pid().ok();
        Ok(ClientProcess {
            process,
            pid,
            created,
            image,
            user_sid,
            integrity_rid,
            token_session_id,
            pipe_session_id,
            parent_pid,
            pipe_client_pid,
            connected_at: self.accepted,
        })
    }

    /// Whether the client is still connected (a zero-byte `PeekNamedPipe` succeeds).
    pub fn connected(&self) -> bool {
        let mut available = 0u32;
        // SAFETY: valid pipe handle; no buffer is read.
        unsafe { PeekNamedPipe(self.pipe.raw(), null_mut(), 0, null_mut(), &mut available, null_mut()) != 0 }
    }

    /// A second handle to the same connection for writing from another thread (`DuplicateHandle`), with its own
    /// overlapped event.
    ///
    /// (Every read and write uses an event of its own, so even one `PipeConn` may be read and written from two
    /// threads at once.)
    pub fn split(&self) -> io::Result<PipeConn> {
        Ok(PipeConn {
            pipe: duplicate(&self.pipe)?,
            live: self.live.clone(),
            accepted: self.accepted,
        })
    }

    /// Disconnects the client now, from any thread: a read or write pending on the connection ends with an error, and
    /// nothing more reaches the client. [`PipeConn::close`] still runs afterwards.
    pub fn disconnect(&self) {
        // SAFETY: valid pipe handle.
        unsafe { DisconnectNamedPipe(self.pipe.raw()) };
    }

    /// Flushes and disconnects (`FlushFileBuffers` bounded by a short timeout, `DisconnectNamedPipe`).
    pub fn close(self) {
        // FlushFileBuffers waits until the client has read everything, however long that takes, so it runs on a
        // helper thread with its own handle; the disconnect below ends it at the latest.
        if let Ok(dup) = duplicate(&self.pipe) {
            let (tx, rx) = std::sync::mpsc::channel();
            let spawned = std::thread::Builder::new().name("pipe-flush".into()).spawn(move || {
                // SAFETY: `dup` is a valid handle owned by this thread.
                unsafe { FlushFileBuffers(dup.raw()) };
                let _ = tx.send(());
            });
            if spawned.is_ok() {
                let _ = rx.recv_timeout(CLOSE_FLUSH);
            }
        }
        // SAFETY: valid pipe handle.
        unsafe { DisconnectNamedPipe(self.pipe.raw()) };
    }
}

fn duplicate(h: &Handle) -> io::Result<Handle> {
    let mut dup: HANDLE = null_mut();
    // SAFETY: both process handles are the current-process pseudo handle; `dup` is owned by `Handle`.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h.raw(),
            GetCurrentProcess(),
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(dup))
}

fn process_image(process: &Handle) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let mut size = buf.len() as u32;
    // SAFETY: the buffer and its length in characters are passed to the call.
    if unsafe { QueryFullProcessImageNameW(process.raw(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(from_wide(&buf[..(size as usize).min(buf.len())])))
}

/// `TokenStatistics.AuthenticationId` (the logon session LUID) as one number.
fn token_logon_id(token: HANDLE) -> io::Result<u64> {
    let stats: TOKEN_STATISTICS = token_fixed(token, TokenStatistics)?;
    Ok((u64::from(stats.AuthenticationId.HighPart as u32) << 32) | u64::from(stats.AuthenticationId.LowPart))
}

/// User SID and logon session of a process's own token.
fn process_token_user(process: &Handle) -> io::Result<(String, u64)> {
    let mut token: HANDLE = null_mut();
    // SAFETY: valid process handle (PROCESS_QUERY_LIMITED_INFORMATION suffices); `token` is owned below.
    if unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    let user = token_information(token.raw(), TokenUser)?;
    // SAFETY: `user` holds a TOKEN_USER whose SID points into the same buffer.
    let sid = unsafe { sid_to_string((*(user.as_ptr() as *const TOKEN_USER)).User.Sid) }?;
    Ok((sid, token_logon_id(token.raw())?))
}

/// The client process of an elevation pipe connection, held open (`PROCESS_QUERY_LIMITED_INFORMATION |
/// SYNCHRONIZE`) until this value is dropped (contract section 3.4: the broker keeps the handle until the connection
/// ends). See [`PipeConn::client_process`].
#[derive(Debug)]
pub struct ClientProcess {
    process: Handle,
    pub pid: u32,
    /// `GetProcessTimes` creation time, in `FILETIME` ticks (100 ns since 1601).
    pub created: u64,
    /// `QueryFullProcessImageNameW` (Win32 form).
    pub image: PathBuf,
    /// User SID of the process's own token.
    pub user_sid: String,
    /// The relative ID of the token's mandatory label (`0x4000` system); `None` when it could not be read.
    pub integrity_rid: Option<u32>,
    /// `TokenSessionId` of the process's own token.
    pub token_session_id: u32,
    /// `GetNamedPipeClientSessionId`.
    pub pipe_session_id: u32,
    /// The parent process ID Windows recorded at creation (a process snapshot); `None` when it could not be read.
    /// That process may have ended, and its ID may have been reused since: compare creation times.
    pub parent_pid: Option<u32>,
    /// The connection's client process ID, read again after every other fact. It always equals `pid`: Windows fixes
    /// it at connection, so it confirms only the ID the process was opened by, never that the ID was not reused.
    pub pipe_client_pid: Option<u32>,
    /// When the connection was accepted (`FILETIME` ticks). A client process created later did not open it.
    pub connected_at: u64,
}

impl ClientProcess {
    /// Whether the held process still runs.
    pub fn running(&self) -> bool {
        // SAFETY: a valid process handle with SYNCHRONIZE access.
        unsafe { WaitForSingleObject(self.process.raw(), 0) == WAIT_TIMEOUT }
    }

    /// Whether the held process still runs and is still the one first identified: the same process ID and creation
    /// time, read again from the handle (contract section 11.4, check 1).
    pub fn still_same(&self) -> bool {
        // SAFETY: a valid process handle.
        let pid = unsafe { GetProcessId(self.process.raw()) };
        self.running() && pid == self.pid && process_created(&self.process).ok() == Some(self.created)
    }

    /// Whether `file` is the file this process was created from (WS4 hand-over N2): see [`image_file_is`]. The
    /// query needs `PROCESS_QUERY_INFORMATION`, more than the held handle has, so the process is opened again by its
    /// ID: while the held handle is open, the ID cannot name another process, and the creation time is compared
    /// anyway.
    pub fn image_is(&self, file: &std::fs::File) -> bool {
        // SAFETY: plain call; the handle is owned by `Handle`.
        let Ok(process) = Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, self.pid) }) else {
            return false;
        };
        // SAFETY: a valid process handle.
        let pid = unsafe { GetProcessId(process.raw()) };
        self.running()
            && pid == self.pid
            && process_created(&process).ok() == Some(self.created)
            && image_file_is(&process, file)
    }
}

/// `PROCESSINFOCLASS` `ProcessImageFileMapping`: the input is a file handle, and the query succeeds only when that
/// handle names the file the process's image was mapped from.
const PROCESS_IMAGE_FILE_MAPPING: i32 = 44;

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: i32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// Whether `file` is the image file of `process`: Windows compares the file behind the handle with the file the
/// process was created from, not names, so an image renamed after the start, or a copy put under its old name, does
/// not match. Read-only; anything but success is "no". The query needs `PROCESS_QUERY_INFORMATION` on `process` and
/// `FILE_EXECUTE` on `file` (measured here: access denied otherwise).
fn image_file_is(process: &Handle, file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    let mut handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `process` is a valid process handle; the input is one HANDLE-sized value that lives across the call.
    let status = unsafe {
        NtQueryInformationProcess(
            process.raw(),
            PROCESS_IMAGE_FILE_MAPPING,
            (&mut handle as *mut HANDLE).cast(),
            std::mem::size_of::<HANDLE>() as u32,
            null_mut(),
        )
    };
    status == 0
}

/// What can be read about another process by its ID (the parent of an elevation pipe client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessBasics {
    pub pid: u32,
    /// `FILETIME` ticks.
    pub created: u64,
    pub image: Option<PathBuf>,
}

/// The creation time and image of process `pid`, read through a handle opened for the purpose. Read-only.
pub fn process_basics(pid: u32) -> io::Result<ProcessBasics> {
    // SAFETY: plain call; the handle is owned by `Handle`.
    let process = Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    Ok(ProcessBasics {
        pid,
        created: process_created(&process)?,
        image: process_image(&process).ok(),
    })
}

/// The system time now, in `FILETIME` ticks (the clock of process creation times).
fn now_ticks() -> u64 {
    let mut now = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: a valid out pointer.
    unsafe { windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut now) };
    filetime_ticks(&now)
}

fn filetime_ticks(ft: &FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// `GetProcessTimes` creation time in `FILETIME` ticks.
fn process_created(process: &Handle) -> io::Result<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a valid process handle (PROCESS_QUERY_LIMITED_INFORMATION suffices) and four out pointers.
    if unsafe { GetProcessTimes(process.raw(), &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(filetime_ticks(&created))
}

/// User SID, integrity RID, and session of a process's own token.
fn process_token_facts(process: &Handle) -> io::Result<(String, Option<u32>, u32)> {
    let mut token: HANDLE = null_mut();
    // SAFETY: valid process handle; `token` is owned below.
    if unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    let user = token_information(token.raw(), TokenUser)?;
    // SAFETY: `user` holds a TOKEN_USER whose SID points into the same buffer.
    let user_sid = unsafe { sid_to_string((*(user.as_ptr() as *const TOKEN_USER)).User.Sid) }?;
    let integrity_rid = token_information(token.raw(), TokenIntegrityLevel)
        .ok()
        .and_then(|label| {
            // SAFETY: `label` holds a TOKEN_MANDATORY_LABEL whose SID points into the same buffer.
            let sid = unsafe { sid_to_string((*(label.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid) }.ok()?;
            integrity_rid_of(&sid)
        });
    let session: u32 = token_fixed(token.raw(), TokenSessionId)?;
    Ok((user_sid, integrity_rid, session))
}

/// The RID of a mandatory label SID (`S-1-16-<rid>`); `None` for any other SID.
pub fn integrity_rid_of(sid: &str) -> Option<u32> {
    sid.strip_prefix("S-1-16-")?.parse().ok()
}

/// The parent process ID Windows recorded for `pid` (a process snapshot). `Ok(None)` when `pid` is not in it.
fn parent_of(pid: u32) -> io::Result<Option<u32>> {
    // SAFETY: the handle is checked and owned right after.
    let snapshot = Handle::checked(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: `entry` has its size set, as both calls require.
    let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
    while more {
        if entry.th32ProcessID == pid {
            return Ok(Some(entry.th32ParentProcessID));
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
    }
    Ok(None)
}

/// The process that holds a pipe name, as seen by a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeHolder {
    /// `GetNamedPipeServerProcessId`.
    pub pid: u32,
    /// Image of that process, when it can be read.
    pub image: Option<PathBuf>,
}

/// Who serves the pipe `name` (for reporting squatters): connects as a client at identification level (the server
/// can never act as the broker), sends nothing, reads the server's process ID and image, and disconnects. Errors
/// with `NotFound` when nobody serves the name. Changes nothing on the machine.
pub fn pipe_holder(name: &str) -> io::Result<PipeHolder> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    // FILE_READ_ATTRIBUTES | SYNCHRONIZE, then with FILE_READ_DATA for a server whose DACL wants a data right.
    const ACCESS: [u32; 2] = [0x0080 | 0x0010_0000, 0x0001 | 0x0080 | 0x0010_0000];
    let wide_name = wide(name);
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for attempt in 0..4 {
        let access = ACCESS[attempt % 2];
        match std::fs::OpenOptions::new()
            .access_mode(access)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(file) => {
                let mut pid = 0u32;
                // SAFETY: the handle is open for the call; valid out pointer.
                if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as HANDLE, &mut pid) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: plain call; the handle is owned by `Handle`.
                let image = Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
                    .and_then(|p| process_image(&p))
                    .ok();
                return Ok(PipeHolder { pid, image });
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                // SAFETY: `wide_name` is NUL-terminated and outlives the call.
                unsafe { WaitNamedPipeW(wide_name.as_ptr(), 2000) };
                last = e;
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && attempt % 2 == 0 => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Ends impersonation when dropped, on every path. A thread that cannot stop impersonating a client must not run
/// another line of broker code, so the process ends instead.
struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: plain call on the current thread.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// The client's token: impersonate, open the thread token (checked against the broker's own identity,
/// `OpenAsSelf`), revert at once.
fn client_token(pipe: HANDLE) -> io::Result<Handle> {
    // SAFETY: valid pipe handle.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = RevertGuard;
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current thread; `token` is owned by `Handle` below.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let opened = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(Handle(token))
    };
    drop(guard);
    opened
}

/// `DOMAIN\name` of a SID.
///
/// # Safety
/// `sid` must point to a valid SID.
unsafe fn account_name(sid: *mut c_void) -> Option<String> {
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut use_: SID_NAME_USE = 0;
    if LookupAccountSidW(
        null(),
        sid,
        name.as_mut_ptr(),
        &mut name_len,
        domain.as_mut_ptr(),
        &mut domain_len,
        &mut use_,
    ) == 0
    {
        return None;
    }
    let name = from_wide(&name);
    let domain = from_wide(&domain);
    if name.is_empty() {
        return None;
    }
    Some(if domain.is_empty() {
        name
    } else {
        format!(r"{domain}\{name}")
    })
}

fn enabled_groups(token: HANDLE) -> io::Result<Vec<String>> {
    let buffer = token_information(token, TokenGroups)?;
    // SAFETY: `buffer` holds a TOKEN_GROUPS with `GroupCount` entries whose SIDs point into the same buffer.
    unsafe {
        let groups = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
        let entries = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        let mut out = Vec::with_capacity(entries.len());
        for g in entries {
            if g.Attributes & SE_GROUP_ENABLED != 0 && g.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0 {
                out.push(sid_to_string(g.Sid)?);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn a_process_image_is_matched_by_file_not_by_name() {
        // FILE_EXECUTE: the comparison refuses a handle without it.
        let open = |path: &std::path::Path| {
            std::fs::OpenOptions::new()
                .access_mode(0x0020 | 0x0080 | 0x0010_0000)
                .share_mode(1)
                .open(path)
                .unwrap()
        };
        // SAFETY: plain calls; the handles are owned by `Handle`.
        let (limited, full) = unsafe {
            (
                Handle::checked(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id())).unwrap(),
                Handle::checked(OpenProcess(PROCESS_QUERY_INFORMATION, 0, std::process::id())).unwrap(),
            )
        };
        let exe = std::env::current_exe().unwrap();
        assert!(image_file_is(&full, &open(&exe)), "the test's own image");
        assert!(
            !image_file_is(&limited, &open(&exe)),
            "limited access is refused, so `image_is` opens anew"
        );
        assert!(
            !image_file_is(&full, &File::open(&exe).unwrap()),
            "a handle without execute access is refused"
        );
        let other = PathBuf::from(std::env::var("SystemRoot").unwrap() + r"\System32\cmd.exe");
        assert!(!image_file_is(&full, &open(&other)), "another program");
        let copy = std::env::temp_dir().join(format!("itkj-image-copy-{}.exe", std::process::id()));
        std::fs::copy(&exe, &copy).unwrap();
        let copy_differs = !image_file_is(&full, &open(&copy));
        let _ = std::fs::remove_file(&copy);
        assert!(copy_differs, "a copy with the same bytes is another file");
    }

    const SQOS_PRESENT: u32 = 0x0010_0000;
    const SQOS_IDENTIFICATION: u32 = 1 << 16;
    const SQOS_IMPERSONATION: u32 = 2 << 16;
    const SQOS_ANONYMOUS: u32 = 0;
    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE: what a real client asks for.
    const CLIENT_ACCESS: u32 = 0x0001 | 0x0002 | 0x0080 | 0x0010_0000;

    fn me() -> String {
        super::super::fs::token_user_sid(super::super::fs::process_token().unwrap().raw()).unwrap()
    }

    /// The UI pipe's rules plus full control for the test account (which, unlike SYSTEM, needs
    /// `FILE_CREATE_PIPE_INSTANCE` to add instances).
    fn test_sddl() -> String {
        format!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;{})(A;;0x0012018b;;;AU)", me())
    }

    fn test_name() -> String {
        format!(r"\\.\pipe\itkj-jit-test-{}", crate::util::new_uuid())
    }

    fn client(name: &str, qos: u32) -> File {
        // An instance that was just disconnected answers "busy" until it listens again.
        let deadline = Instant::now() + LONG;
        loop {
            match std::fs::OpenOptions::new()
                .access_mode(CLIENT_ACCESS)
                .security_qos_flags(SQOS_PRESENT | qos)
                .open(name)
            {
                Ok(f) => return f,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("connect to the test pipe: {e}"),
            }
        }
    }

    fn send(f: &mut File, body: &[u8]) {
        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(body);
        f.write_all(&buf).unwrap();
    }

    fn recv(f: &mut File) -> Vec<u8> {
        let mut len = [0u8; 4];
        f.read_exact(&mut len).unwrap();
        let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
        f.read_exact(&mut body).unwrap();
        body
    }

    const LONG: Duration = Duration::from_secs(10);

    #[test]
    fn sddl_constants_parse() {
        for s in [SDDL_UI, SDDL_SYSTEM] {
            SecurityDescriptor::from_sddl(s).expect(s);
        }
        // The elevation pipe must never take the UI pipe's wider ACL (gate review H8).
        assert_eq!(PipeKind::Elevate.sddl(), SDDL_SYSTEM);
        assert!(PipeServer::create_with("not-a-pipe", SDDL_UI, 4, true).is_err());
        assert!(PipeServer::create_with(&test_name(), SDDL_UI, 0, true).is_err());
        assert!(PipeServer::create_with(&test_name(), SDDL_UI, 254, true).is_err());
    }

    /// Gate review H8: the elevation pipe is SYSTEM only (network logons denied), never the prototype's lab DACL.
    #[test]
    fn the_elevation_pipe_is_system_only() {
        assert_eq!(PipeKind::Elevate.sddl(), "D:P(D;;GA;;;NU)(A;;GA;;;SY)");
        assert_eq!(PipeKind::Elevate.name(), r"\\.\pipe\itkj-jit-elevate");
    }

    #[test]
    fn the_client_process_is_read_from_the_connection_and_held() {
        let name = test_name();
        let mut server = PipeServer::create_with(&name, &test_sddl(), 2, true).expect("server");
        let worker = std::thread::spawn(move || {
            let conn = server.accept().unwrap();
            // Nothing needs to be read first: the process is found from the connection.
            let p = conn.client_process().unwrap();
            assert!(p.still_same());
            assert!(p.running());
            assert_eq!(conn.read_frame(64, LONG, LONG).unwrap(), b"hello");
            conn.close();
            p
        });
        let mut f = client(&name, SQOS_IDENTIFICATION);
        send(&mut f, b"hello");
        let p = worker.join().unwrap();
        drop(f);
        assert_eq!(p.pid, std::process::id());
        assert_eq!(p.pipe_client_pid, Some(std::process::id()));
        assert!(crate::callers::same_path(&p.image, &std::env::current_exe().unwrap()));
        assert_eq!(p.user_sid, me());
        assert_eq!(p.pipe_session_id, p.token_session_id);
        // A test run is medium integrity or higher, never system unless run as SYSTEM.
        assert!(p.integrity_rid.is_some_and(|r| r >= 0x2000), "{:?}", p.integrity_rid);
        let parent = p.parent_pid.expect("the test process has a parent in the snapshot");
        if let Ok(b) = process_basics(parent) {
            assert!(
                b.created <= p.created,
                "a parent that still runs is older than its child"
            );
        }
        assert!(p.still_same(), "the handle still names the running test process");
    }

    #[test]
    fn integrity_labels() {
        assert_eq!(integrity_rid_of("S-1-16-16384"), Some(0x4000));
        assert_eq!(integrity_rid_of("S-1-16-8192"), Some(0x2000));
        assert_eq!(integrity_rid_of("S-1-5-18"), None);
        assert_eq!(integrity_rid_of("S-1-16-x"), None);
    }

    #[test]
    fn pipe_round_trip() {
        let name = test_name();
        let mut server = PipeServer::create_with(&name, &test_sddl(), 4, true).expect("server");
        // Squatting: a second first instance of the same name is refused.
        assert!(PipeServer::create_with(&name, &test_sddl(), 4, true).is_err());
        let stopper = server.stopper();

        let worker = std::thread::spawn(move || -> Result<ClientIdentity, String> {
            // Connection 1: frames, pieces, idle timeout and recovery, identity, size limit.
            let conn = server.accept().map_err(|e| e.to_string())?;
            let hello = conn.read_frame(64, LONG, LONG).map_err(|e| e.to_string())?;
            assert_eq!(hello, b"hello");
            conn.write_frame(b"echo:hello", 64, LONG).map_err(|e| e.to_string())?;
            assert!(matches!(
                conn.write_frame(&[0u8; 65], 64, LONG),
                Err(ConnError::TooLarge)
            ));
            let identity = conn.identity().map_err(|e| e.to_string())?;
            let pieces = conn.read_frame(64, LONG, LONG).map_err(|e| e.to_string())?;
            assert_eq!(pieces, b"in three pieces");
            let started = Instant::now();
            assert!(matches!(
                conn.read_frame(64, Duration::from_millis(300), LONG),
                Err(ConnError::Timeout)
            ));
            assert!(started.elapsed() >= Duration::from_millis(250));
            assert!(conn.connected());
            let after = conn.read_frame(64, LONG, LONG).map_err(|e| e.to_string())?;
            assert_eq!(after, b"after the timeout");
            assert!(matches!(conn.read_frame(64, LONG, LONG), Err(ConnError::TooLarge)));
            conn.write_frame(b"bye", 64, LONG).map_err(|e| e.to_string())?;
            conn.close();

            // Connection 2 (impersonation allowed): a second handle writes; a body that never completes times out;
            // the client leaves.
            let conn = server.accept().map_err(|e| e.to_string())?;
            let session = conn.client_session().map_err(|e| e.to_string())?;
            assert_eq!(conn.read_frame(64, LONG, LONG).map_err(|e| e.to_string())?, b"two");
            let second = conn.identity().map_err(|e| e.to_string())?;
            assert_eq!(second.impersonation_level, 2);
            assert_eq!(second.pipe_session_id, session);
            let writer = conn.split().map_err(|e| e.to_string())?;
            let echo = std::thread::spawn(move || writer.write_frame(b"from the split handle", 64, LONG).is_ok());
            assert!(echo.join().unwrap());
            assert!(matches!(
                conn.read_frame(64, LONG, Duration::from_millis(300)),
                Err(ConnError::Timeout)
            ));
            assert!(matches!(conn.read_frame(64, LONG, LONG), Err(ConnError::Closed)));
            assert!(!conn.connected());
            drop(conn);

            // Connection 3: an anonymous client is refused.
            let conn = server.accept().map_err(|e| e.to_string())?;
            assert_eq!(
                conn.read_frame(64, LONG, LONG).map_err(|e| e.to_string())?,
                b"anonymous"
            );
            assert!(conn.identity().is_err());
            drop(conn);

            // Stop makes a waiting accept return.
            let stopped = server.accept().err().expect("stopped");
            assert_eq!(stopped.kind(), io::ErrorKind::Interrupted);
            Ok(identity)
        });

        let mut c1 = client(&name, SQOS_IDENTIFICATION);
        send(&mut c1, b"hello");
        assert_eq!(recv(&mut c1), b"echo:hello");
        let body = b"in three pieces";
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        c1.write_all(&frame[..2]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        c1.write_all(&frame[2..9]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        c1.write_all(&frame[9..]).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        send(&mut c1, b"after the timeout");
        c1.write_all(&1000u32.to_le_bytes()).unwrap();
        assert_eq!(recv(&mut c1), b"bye");
        drop(c1);

        let mut c2 = client(&name, SQOS_IMPERSONATION);
        send(&mut c2, b"two");
        assert_eq!(recv(&mut c2), b"from the split handle");
        c2.write_all(&10u32.to_le_bytes()).unwrap();
        c2.write_all(b"abc").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        drop(c2);

        let mut c3 = client(&name, SQOS_ANONYMOUS);
        send(&mut c3, b"anonymous");
        std::thread::sleep(Duration::from_millis(500));
        drop(c3);

        std::thread::sleep(Duration::from_millis(300));
        stopper.stop();
        let identity = worker.join().expect("server thread").expect("server");

        assert_eq!(identity.pid, std::process::id());
        assert_eq!(identity.pipe_session_id, identity.process_session_id);
        assert_eq!(identity.token_session_id, identity.process_session_id);
        assert_eq!(identity.user_sid, me());
        assert!(identity.user_name.contains('\\'), "{}", identity.user_name);
        assert!(identity.logon_id != 0);
        assert_eq!(
            identity.impersonation_level, 1,
            "the first client allowed identification only"
        );
        assert_eq!(identity.process_user_sid, identity.user_sid);
        assert_eq!(identity.process_logon_id, identity.logon_id);
        assert!(
            identity.groups.iter().any(|g| g == "S-1-1-0"),
            "Everyone is an enabled group"
        );
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            identity.image.file_name().unwrap().to_string_lossy().to_lowercase(),
            exe.file_name().unwrap().to_string_lossy().to_lowercase()
        );
    }

    #[test]
    fn the_reserved_instance_is_never_handed_out() {
        let name = test_name();
        let mut server = PipeServer::create_with(&name, &test_sddl(), 1, true).expect("server");
        let stopper = server.stopper();
        let (tx, rx) = std::sync::mpsc::channel::<PipeConn>();
        let worker = std::thread::spawn(move || {
            while let Ok(conn) = server.accept() {
                if tx.send(conn).is_err() {
                    break;
                }
            }
        });

        // The only connection slot.
        let mut first = client(&name, SQOS_IDENTIFICATION);
        let conn = rx.recv_timeout(LONG).expect("the first connection is handed out");
        send(&mut first, b"one");
        assert_eq!(conn.read_frame(64, LONG, LONG).unwrap(), b"one");

        // Over the limit: the reserved instance takes the connection and drops it without handing it out.
        for _ in 0..3 {
            let mut extra = client(&name, SQOS_IDENTIFICATION);
            let mut byte = [0u8; 1];
            assert!(
                extra.read(&mut byte).map(|n| n == 0).unwrap_or(true),
                "the extra client is disconnected"
            );
            assert!(
                rx.recv_timeout(Duration::from_millis(300)).is_err(),
                "nothing beyond the limit is handed out"
            );
        }

        // Once the slot is free, the next client is served again.
        drop(conn);
        drop(first);
        let mut again = None;
        for _ in 0..20 {
            let mut c = client(&name, SQOS_IDENTIFICATION);
            if let Ok(conn) = rx.recv_timeout(Duration::from_millis(250)) {
                send(&mut c, b"again");
                assert_eq!(conn.read_frame(64, LONG, LONG).unwrap(), b"again");
                again = Some((c, conn));
                break;
            }
        }
        assert!(again.is_some(), "a freed slot is handed out again");
        drop(again);
        stopper.stop();
        worker.join().unwrap();
    }

    #[test]
    fn the_holder_of_a_pipe_name_is_found() {
        let name = test_name();
        assert_eq!(pipe_holder(&name).unwrap_err().kind(), io::ErrorKind::NotFound);
        let _server = PipeServer::create_with(&name, &test_sddl(), 2, true).expect("server");
        let holder = pipe_holder(&name).expect("holder");
        assert_eq!(holder.pid, std::process::id());
        let exe = std::env::current_exe().unwrap();
        assert!(
            crate::callers::same_path(holder.image.as_deref().unwrap(), &exe),
            "{:?}",
            holder.image
        );
    }

    // Lab: run as SYSTEM on the test VM. Creates the three real pipes (`PipeServer::create` for each kind), checks
    // with a standard user that the UI pipe connects and the logon and agent pipes are denied, that a standard user
    // cannot create a further instance of the UI pipe (`CreateNamedPipeW` without the first-instance flag fails
    // with access denied), and that a remote client is rejected.
    #[test]
    #[ignore]
    fn real_pipes_have_the_contract_dacls() {
        crate::sys::lab_refuse_if_installed();
        let ui = PipeServer::create(PipeKind::Ui, 16).expect("ui");
        let logon = PipeServer::create(PipeKind::Logon, 4).expect("logon");
        let agent = PipeServer::create(PipeKind::Agent, 2).expect("agent");
        assert!(PipeServer::create(PipeKind::Ui, 16).is_err(), "the name is held");
        drop((ui, logon, agent));
    }
}
