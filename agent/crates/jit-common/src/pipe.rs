//! A small blocking client for the broker's pipes, used by the UI and the Credential Provider.
//!
//! The client protects itself against a fake server that took the pipe name first (pipe squatting). Before it
//! sends anything (Windows lets a server impersonate a client only after reading from it), it requires:
//! - a server in session 0, where only services run;
//! - a server process that is the installed broker: either its image is
//!   `%ProgramFiles%\ITKJ\JIT\itkj-jit-broker.exe` (Program Files read from the registry's 64-bit view, never from
//!   the environment) and its token user is SYSTEM, or its process ID is the one the service manager reports for
//!   the running `ITKJJitBroker` service. The process is held open while it is looked at, and the server's process
//!   ID is read again at the end, so a reused process ID cannot slip in.
//!
//! The impersonation level the client allows (`SECURITY_SQOS_PRESENT` plus a level, never "effective only") depends
//! on the pipe: on the UI pipe the broker requires `SECURITY_IMPERSONATION`, which lets it check that the token a
//! caller presents is the caller process's own. On every other pipe the client allows identification only, so a
//! server can learn who the caller is but never act as the caller; this matters most inside `LogonUI.exe`, which
//! runs as SYSTEM.
//!
//! Callers run it on a worker thread: every call blocks until the broker answers.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::{consts, frame};

/// The SYSTEM account.
pub const SID_SYSTEM: &str = "S-1-5-18";

/// `SECURITY_IDENTIFICATION` and `SECURITY_IMPERSONATION` as `CreateFile` flags (`level << 16`).
const QOS_IDENTIFICATION: u32 = 1 << 16;
const QOS_IMPERSONATION: u32 = 2 << 16;

pub struct PipeClient {
    file: File,
    max: usize,
}

impl PipeClient {
    /// Connects to `name` (one of the `consts::PIPE_*` names), waiting up to `wait_ms` for a free instance, and
    /// refuses a server that is not the installed broker (module documentation).
    pub fn connect(name: &str, max: usize, wait_ms: u32) -> io::Result<PipeClient> {
        let file = imp::open(name, wait_ms, qos_level(name))?;
        let facts = imp::server_facts(&file)?;
        let program_files = imp::program_files();
        judge_server(&facts, program_files.as_deref())
            .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
        Ok(PipeClient { file, max })
    }

    /// Sends one message.
    pub fn send<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        frame::write_json(&mut self.file, msg, self.max)
    }

    /// Reads one message.
    pub fn recv<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        frame::read_json(&mut self.file, self.max)
    }

    /// Sends a request and reads its answer.
    pub fn call<Req: Serialize, Resp: DeserializeOwned>(&mut self, req: &Req) -> io::Result<Resp> {
        self.send(req)?;
        self.recv()
    }

    /// The underlying handle, for callers that need to split reading and writing across threads
    /// (`try_clone` on it gives a second handle to the same connection).
    pub fn file(&self) -> &File {
        &self.file
    }
}

/// The impersonation level the client allows on a pipe (pure): impersonation on the UI pipe, identification
/// everywhere else.
fn qos_level(name: &str) -> u32 {
    if name.eq_ignore_ascii_case(consts::PIPE_UI) {
        QOS_IMPERSONATION
    } else {
        QOS_IDENTIFICATION
    }
}

/// What the client learned about the process serving the pipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerFacts {
    /// `GetNamedPipeServerSessionId`.
    pub session_id: u32,
    /// `GetNamedPipeServerProcessId`, before looking at the process.
    pub pid: u32,
    /// `GetNamedPipeServerProcessId` again, after looking at the process (while it was still held open).
    pub pid_after: u32,
    /// `QueryFullProcessImageNameW` of the server process, when it could be opened.
    pub image: Option<PathBuf>,
    /// Token user SID of the server process, when its token could be read.
    pub user_sid: Option<String>,
    /// Process ID the service manager reports for the broker service, when it runs.
    pub broker_service_pid: Option<u32>,
}

/// The installed broker program under a Program Files folder.
pub fn broker_image(program_files: &Path) -> PathBuf {
    program_files.join(consts::PROGRAM_DIR).join(consts::BROKER_EXE)
}

/// Compares two Win32 paths: case-insensitive, `\\?\` prefix ignored, nothing else normalized (a differently
/// spelled path is refused, which is the safe direction).
fn same_path(a: &Path, b: &Path) -> bool {
    fn norm(p: &Path) -> String {
        let s = p.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase()
    }
    norm(a) == norm(b)
}

/// Whether the server is the installed broker (pure; module documentation). `program_files` is `None` when it
/// could not be read, and then only the service manager's process ID can vouch for the server.
pub fn judge_server(f: &ServerFacts, program_files: Option<&Path>) -> Result<(), &'static str> {
    if f.session_id != 0 {
        return Err("the pipe is not served by a service");
    }
    if f.pid == 0 || f.pid != f.pid_after {
        return Err("the pipe server changed while it was checked");
    }
    let installed_as_system = match (program_files, &f.image, &f.user_sid) {
        (Some(pf), Some(image), Some(sid)) => same_path(image, &broker_image(pf)) && sid == SID_SYSTEM,
        _ => false,
    };
    let the_broker_service = f.broker_service_pid == Some(f.pid);
    if installed_as_system || the_broker_service {
        Ok(())
    } else {
        Err("the pipe is not served by the installed broker")
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_BUSY, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, GetNamedPipeServerSessionId, WaitNamedPipeW};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::ServerFacts;
    use crate::consts;

    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    /// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`. Not `GENERIC_WRITE`: it includes
    /// `FILE_APPEND_DATA`, which on a pipe is the right to create further instances, and the broker's pipes never
    /// grant it to clients (so nobody can serve a fake instance of the broker's pipe).
    const PIPE_CLIENT_ACCESS: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0080 | 0x0010_0000;

    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    /// A kernel handle, closed on drop.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// A service manager handle, closed on drop.
    struct Sc(SC_HANDLE);

    impl Drop for Sc {
        fn drop(&mut self) {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    pub fn open(name: &str, wait_ms: u32, level: u32) -> io::Result<File> {
        let wide_name = wide(name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms as u64);
        loop {
            match OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .security_qos_flags(SECURITY_SQOS_PRESENT | level)
                .open(name)
            {
                Ok(f) => return Ok(f),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    let left = deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis() as u32;
                    if left == 0 {
                        return Err(e);
                    }
                    // SAFETY: `wide_name` is a NUL-terminated UTF-16 string that outlives the call.
                    unsafe { WaitNamedPipeW(wide_name.as_ptr(), left.max(1)) };
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn server_pid(pipe: HANDLE) -> io::Result<u32> {
        let mut pid = 0u32;
        // SAFETY: the handle is open for the duration of the call and `pid` is a valid out pointer.
        if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    fn image(process: &Owned) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32_768];
        let mut size = buf.len() as u32;
        // SAFETY: the buffer and its length in characters are passed to the call.
        if unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size) } == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..(size as usize).min(buf.len())],
        )))
    }

    fn token_user_sid(process: &Owned) -> Option<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: valid process handle; `token` is owned below.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let token = Owned(token);
        let mut needed = 0u32;
        // SAFETY: the first call only asks for the required size.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
        if needed == 0 || needed > 4096 {
            return None;
        }
        // u64 storage keeps the buffer aligned for TOKEN_USER.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: the buffer is at least `needed` bytes.
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        } == 0
        {
            return None;
        }
        // SAFETY: `buffer` holds a TOKEN_USER whose SID points into the same buffer.
        let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
        let mut text: *mut u16 = null_mut();
        // SAFETY: valid SID; `text` receives a LocalAlloc string freed below.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return None;
        }
        // SAFETY: `text` is a NUL-terminated string from the call.
        let s = unsafe {
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
        };
        // SAFETY: allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(text as *mut c_void) };
        Some(s)
    }

    /// The process ID of the running broker service (`QueryServiceStatusEx`, service manager opened with
    /// `SC_MANAGER_CONNECT` only).
    fn broker_service_pid() -> Option<u32> {
        // SAFETY: plain call; the handle is owned below.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return None;
        }
        let scm = Sc(scm);
        let name = wide(consts::BROKER_SERVICE);
        // SAFETY: valid manager handle and NUL-terminated name; the handle is owned below.
        let service = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if service.is_null() {
            return None;
        }
        let service = Sc(service);
        // SAFETY: zero is a valid SERVICE_STATUS_PROCESS.
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        // SAFETY: the buffer is one SERVICE_STATUS_PROCESS and its size is passed.
        let ok = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                &mut status as *mut SERVICE_STATUS_PROCESS as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        (ok != 0 && status.dwProcessId != 0).then_some(status.dwProcessId)
    }

    /// Looks at the server of a connected pipe. Nothing is sent to it.
    pub fn server_facts(file: &File) -> io::Result<ServerFacts> {
        let pipe = file.as_raw_handle() as HANDLE;
        let mut session_id = u32::MAX;
        // SAFETY: the handle is open for the duration of the call and `session_id` is a valid out pointer.
        if unsafe { GetNamedPipeServerSessionId(pipe, &mut session_id) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let pid = server_pid(pipe)?;
        // SAFETY: plain call; the handle (when opened) is owned by `Owned` and kept open until the end.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let process = (!process.is_null()).then_some(Owned(process));
        let image = process.as_ref().and_then(image);
        let user_sid = process.as_ref().and_then(token_user_sid);
        let broker_service_pid = broker_service_pid();
        let pid_after = server_pid(pipe)?;
        drop(process);
        Ok(ServerFacts {
            session_id,
            pid,
            pid_after,
            image,
            user_sid,
            broker_service_pid,
        })
    }

    /// `ProgramFilesDir` from `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` (64-bit view), never from the
    /// environment.
    pub fn program_files() -> Option<PathBuf> {
        let key = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion");
        let value = wide("ProgramFilesDir");
        let mut buf = vec![0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: the buffer and its size in bytes are passed; the strings are NUL-terminated.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            )
        };
        if status != 0 {
            return None;
        }
        let len = buf
            .iter()
            .take((bytes as usize) / 2)
            .position(|&c| c == 0)
            .unwrap_or((bytes as usize) / 2);
        let dir = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
        Path::new(&dir).is_absolute().then_some(dir)
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::PathBuf;

    use super::ServerFacts;

    pub fn open(_name: &str, _wait_ms: u32, _level: u32) -> io::Result<File> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported on this platform",
        ))
    }

    pub fn server_facts(_file: &File) -> io::Result<ServerFacts> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported on this platform",
        ))
    }

    pub fn program_files() -> Option<PathBuf> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PF: &str = r"C:\Program Files";

    fn broker() -> ServerFacts {
        ServerFacts {
            session_id: 0,
            pid: 4321,
            pid_after: 4321,
            image: Some(PathBuf::from(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe")),
            user_sid: Some(SID_SYSTEM.into()),
            broker_service_pid: None,
        }
    }

    fn judge(f: &ServerFacts) -> Result<(), &'static str> {
        judge_server(f, Some(Path::new(PF)))
    }

    #[test]
    fn the_installed_broker_as_system_is_accepted() {
        assert!(judge(&broker()).is_ok());
        let spelled = ServerFacts {
            image: Some(PathBuf::from(r"\\?\c:\PROGRAM FILES\itkj\jit\ITKJ-JIT-BROKER.EXE")),
            ..broker()
        };
        assert!(judge(&spelled).is_ok());
    }

    #[test]
    fn the_service_managers_process_is_accepted() {
        // A standard user cannot open the broker's process or token; the service manager vouches instead.
        let unreadable = ServerFacts {
            image: None,
            user_sid: None,
            broker_service_pid: Some(4321),
            ..broker()
        };
        assert!(judge(&unreadable).is_ok());
        assert!(judge_server(&unreadable, None).is_ok());
        assert!(judge(&ServerFacts {
            broker_service_pid: Some(4322),
            ..unreadable.clone()
        })
        .is_err());
        assert!(judge(&ServerFacts {
            broker_service_pid: None,
            ..unreadable
        })
        .is_err());
    }

    #[test]
    fn other_servers_are_refused() {
        // Another program, even as SYSTEM.
        assert!(judge(&ServerFacts {
            image: Some(PathBuf::from(r"C:\Temp\itkj-jit-broker.exe")),
            ..broker()
        })
        .is_err());
        assert!(judge(&ServerFacts {
            image: Some(PathBuf::from(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe")),
            ..broker()
        })
        .is_err());
        // The broker's program run by someone else.
        assert!(judge(&ServerFacts {
            user_sid: Some("S-1-5-21-1-2-3-1001".into()),
            ..broker()
        })
        .is_err());
        assert!(judge(&ServerFacts {
            user_sid: None,
            ..broker()
        })
        .is_err());
        // Not in session 0, even when everything else fits.
        assert!(judge(&ServerFacts {
            session_id: 1,
            broker_service_pid: Some(4321),
            ..broker()
        })
        .is_err());
        // The server's process ID changed while it was looked at.
        assert!(judge(&ServerFacts {
            pid_after: 4400,
            broker_service_pid: Some(4321),
            ..broker()
        })
        .is_err());
        assert!(judge(&ServerFacts {
            pid: 0,
            pid_after: 0,
            broker_service_pid: Some(0),
            ..broker()
        })
        .is_err());
        // Without the Program Files folder only the service manager can vouch.
        assert!(judge_server(&broker(), None).is_err());
        // A Program Files folder elsewhere does not match the image.
        assert!(judge_server(&broker(), Some(Path::new(r"D:\Program Files"))).is_err());
    }

    #[test]
    fn only_the_ui_pipe_allows_impersonation() {
        assert_eq!(qos_level(consts::PIPE_UI), QOS_IMPERSONATION);
        assert_eq!(qos_level(&consts::PIPE_UI.to_uppercase()), QOS_IMPERSONATION);
        assert_eq!(qos_level(consts::PIPE_LOGON), QOS_IDENTIFICATION);
        assert_eq!(qos_level(consts::PIPE_AGENT), QOS_IDENTIFICATION);
    }

    #[test]
    fn the_broker_image_is_under_program_files() {
        assert_eq!(
            broker_image(Path::new(PF)),
            PathBuf::from(r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn program_files_comes_from_the_registry() {
        // Read-only.
        let pf = imp::program_files().expect("ProgramFilesDir");
        assert!(pf.is_absolute());
        assert!(
            !pf.to_string_lossy().contains("(x86)"),
            "the 64-bit view: {}",
            pf.display()
        );
    }

    // Lab: on the test VM with the broker installed and running, as a standard user and as SYSTEM (LogonUI's
    // account): `PipeClient::connect(PIPE_UI, ...)` succeeds; then with the broker stopped and a squatter serving
    // `\\.\pipe\itkj-jit` from session 0 (a SYSTEM scheduled task running another program), it is refused.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn connects_only_to_the_installed_broker() {
        let mut c =
            PipeClient::connect(consts::PIPE_UI, consts::MAX_FRAME_UI, 2000).expect("the broker serves the UI pipe");
        let _ = c.call::<_, serde_json::Value>(&serde_json::json!({"id": 1, "op": "hello", "ui_version": "lab"}));
    }
}
