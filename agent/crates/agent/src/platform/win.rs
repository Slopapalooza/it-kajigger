//! Windows implementations of the platform helpers.
//!
//! All `unsafe` FFI outside process creation (`proc`) lives in this file and,
//! for signatures and certificate stores, in `authenticode.rs` beside it.

use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar, WideCharToMultiByte};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetAce, GetSecurityDescriptorDacl, GetTokenInformation, SecurityImpersonation, TokenElevation,
    TokenOwner, TokenPrimary, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_DELAY_UNTIL_REBOOT, OPEN_EXISTING, READ_CONTROL,
    WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfo, WTSSessionInfoEx, WTSUserName, WTSINFOEXW,
    WTSINFOW, WTS_INFO_CLASS, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, TerminateProcess, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Favorites, FOLDERID_Programs, FOLDERID_SendTo, FOLDERID_StartMenu,
    FOLDERID_Startup, FOLDERID_Templates, SHGetKnownFolderPath, KF_FLAG_CREATE, KF_FLAG_DONT_VERIFY, KNOWN_FOLDER_FLAG,
};

use super::{DirAcl, SessionInfo};

/// An owned kernel handle, closed on drop.
#[derive(Debug)]
pub struct Handle(pub HANDLE);

// SAFETY: kernel handles are process-wide and may be used from any thread.
unsafe impl Send for Handle {}
// SAFETY: the wrapped value is only ever passed to thread-safe Win32 calls.
unsafe impl Sync for Handle {}

impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// NUL-terminated UTF-16.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    OsString::from_wide(std::slice::from_raw_parts(p, len))
        .to_string_lossy()
        .into_owned()
}

// ----------------------------------------------------------------- DPAPI

fn dpapi(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let len = u32::try_from(data.len()).map_err(|_| io::Error::other("data too large"))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: `input` points at `data` for the duration of the call; `output`
    // receives a LocalAlloc buffer that is copied and freed below.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the output blob is valid for `cbData` bytes.
    let result = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    // SAFETY: the buffer was allocated by DPAPI with LocalAlloc.
    unsafe {
        LocalFree(output.pbData as *mut c_void);
    }
    Ok(result)
}

/// Encrypts with DPAPI in machine scope.
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, true)
}

pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, false)
}

// --------------------------------------------------------------- registry

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

fn hklm(path: &str) -> Option<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .ok()
}

pub fn machine_id() -> Option<String> {
    let key = hklm(r"SOFTWARE\Microsoft\Cryptography")?;
    let guid: String = key.get_value("MachineGuid").ok()?;
    let guid = guid.trim().to_string();
    if guid.is_empty() {
        None
    } else {
        Some(guid)
    }
}

pub fn last_user() -> Option<String> {
    let key = hklm(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI")?;
    let user: String = key.get_value("LastLoggedOnUser").ok()?;
    let user = user.trim();
    if user.is_empty() {
        return None;
    }
    // Local accounts are stored as ".\name".
    match user.strip_prefix(".\\") {
        Some(local) => Some(format!("{}\\{}", super::hostname(), local)),
        None => Some(user.to_string()),
    }
}

/// Registry markers for a pending restart: component servicing, Windows
/// Update, an update installer in progress, and a computer rename.
///
/// `PendingFileRenameOperations` is deliberately not one of them. On a test
/// machine it still listed two dozen printer driver files minutes after a
/// restart that had just installed updates, and anything that schedules a
/// file for deletion (this agent's own cleanup included) adds to it, so it
/// says "restart pending" almost permanently.
pub fn reboot_pending() -> bool {
    const SERVICING: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";
    for marker in ["RebootPending", "RebootInProgress", "PackagesPending"] {
        if hklm(&format!(r"{SERVICING}\{marker}")).is_some() {
            return true;
        }
    }
    if hklm(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired").is_some() {
        return true;
    }
    if let Some(key) = hklm(r"SOFTWARE\Microsoft\Updates") {
        if let Ok(n) = key.get_value::<u32, _>("UpdateExeVolatile") {
            if n != 0 {
                return true;
            }
        }
    }
    let active: Option<String> = hklm(r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName")
        .and_then(|k| k.get_value("ComputerName").ok());
    let pending: Option<String> = hklm(r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName")
        .and_then(|k| k.get_value("ComputerName").ok());
    if let (Some(a), Some(p)) = (active, pending) {
        if !a.eq_ignore_ascii_case(&p) {
            return true;
        }
    }
    false
}

// --------------------------------------------------------------- sessions

fn session_string(session_id: u32, class: WTS_INFO_CLASS) -> String {
    let mut buffer: *mut u16 = null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success the buffer is a NUL-terminated string that must be
    // released with WTSFreeMemory.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), session_id, class, &mut buffer, &mut bytes) == 0 {
            return String::new();
        }
        let s = from_wide_ptr(buffer);
        WTSFreeMemory(buffer as *mut c_void);
        s
    }
}

/// Whether the device runs on its battery. Not when Windows does not know.
pub fn on_battery() -> bool {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    // SAFETY: a zeroed plain structure Windows fills in.
    let mut status: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer.
    let ok = unsafe { GetSystemPowerStatus(&mut status) } != 0;
    ok && status.ACLineStatus == 0
}

/// Sessions that have a signed-in user (active or disconnected).
pub fn user_sessions() -> Vec<SessionInfo> {
    let mut out = Vec::new();
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    // SAFETY: on success `info` points at `count` entries owned by the system
    // until WTSFreeMemory is called.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) == 0 {
            return out;
        }
        let sessions = std::slice::from_raw_parts(info, count as usize);
        for s in sessions {
            if s.State != WTSActive && s.State != WTSDisconnected {
                continue;
            }
            let user = session_string(s.SessionId, WTSUserName);
            if user.is_empty() {
                continue;
            }
            let domain = session_string(s.SessionId, WTSDomainName);
            let name = if domain.is_empty() {
                user
            } else {
                format!("{domain}\\{user}")
            };
            out.push(SessionInfo {
                id: s.SessionId,
                user: name,
                active: s.State == WTSActive,
            });
        }
        WTSFreeMemory(info as *mut c_void);
    }
    out
}

/// The session a `run_as: "user"` job runs in: the console session when a user
/// is signed in there, otherwise the first active remote session.
pub fn interactive_session() -> Option<u32> {
    let sessions = user_sessions();
    // SAFETY: no arguments; returns 0xFFFFFFFF when there is no console session.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console != u32::MAX && sessions.iter().any(|s| s.id == console) {
        return Some(console);
    }
    sessions.iter().find(|s| s.active).map(|s| s.id)
}

/// The session attached to the physical console, signed in to or not.
pub fn console_session() -> Option<u32> {
    // SAFETY: no arguments; returns 0xFFFFFFFF when there is no console session.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    (console != u32::MAX).then_some(console)
}

/// When a session was last used, in milliseconds before now; `None` for what Windows does not say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionTimes {
    /// Its last input. Right for remote sessions only: for the console session Windows gives the time it was
    /// connected.
    pub last_input_ms: Option<u64>,
    pub disconnected_ms: Option<u64>,
}

/// Milliseconds between two Windows times (100-nanosecond steps); `None` when `then` was never set.
fn ms_before(now: i64, then: i64) -> Option<u64> {
    (then > 0 && now > 0).then(|| (now.saturating_sub(then).max(0) / 10_000) as u64)
}

pub fn session_times(session_id: u32) -> SessionTimes {
    let mut buffer: *mut u16 = null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success the buffer holds a WTSINFOW that must be released with WTSFreeMemory; its size is checked
    // before it is read.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), session_id, WTSSessionInfo, &mut buffer, &mut bytes) == 0 {
            return SessionTimes::default();
        }
        let mut times = SessionTimes::default();
        if !buffer.is_null() && bytes as usize >= std::mem::size_of::<WTSINFOW>() {
            let info = &*(buffer as *const WTSINFOW);
            times = SessionTimes {
                last_input_ms: ms_before(info.CurrentTime, info.LastInputTime),
                disconnected_ms: ms_before(info.CurrentTime, info.DisconnectTime),
            };
        }
        WTSFreeMemory(buffer as *mut c_void);
        times
    }
}

/// The session attached to the physical console, when a user is signed in there and it is connected. Desktop
/// previews (protocol section 13) look at this session only, never at remote sessions.
pub fn console_user_session() -> Option<SessionInfo> {
    let console = console_session()?;
    user_sessions().into_iter().find(|s| s.id == console && s.active)
}

/// Whether a session is locked. `None` when Windows does not say.
pub fn session_locked(session_id: u32) -> Option<bool> {
    let mut buffer: *mut u16 = null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success the buffer holds a WTSINFOEXW that must be released with WTSFreeMemory; its size is
    // checked before it is read.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), session_id, WTSSessionInfoEx, &mut buffer, &mut bytes) == 0 {
            return None;
        }
        let mut flags = None;
        if !buffer.is_null() && bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let info = &*(buffer as *const WTSINFOEXW);
            if info.Level == 1 {
                flags = Some(info.Data.WTSInfoExLevel1.SessionFlags);
            }
        }
        WTSFreeMemory(buffer as *mut c_void);
        match flags.map(|f| f as u32) {
            Some(WTS_SESSIONSTATE_LOCK) => Some(true),
            Some(WTS_SESSIONSTATE_UNLOCK) => Some(false),
            _ => None,
        }
    }
}

/// A primary token for the user signed in to `session_id`. Only LocalSystem can do this.
pub fn user_token(session_id: u32) -> io::Result<Handle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` receives a handle that is wrapped (and closed) below.
    if unsafe { WTSQueryUserToken(session_id, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    let mut primary: HANDLE = null_mut();
    // SAFETY: `token` is a valid token handle; `primary` receives a new handle.
    let ok = unsafe {
        DuplicateTokenEx(
            token.raw(),
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(primary))
}

fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is valid for the call; `text` receives a LocalAlloc string.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let s = from_wide_ptr(text);
        LocalFree(text as *mut c_void);
        Ok(s)
    }
}

/// A token's TOKEN_USER, in a buffer aligned for it (its SID points into the same buffer).
fn token_user(token: HANDLE) -> io::Result<Vec<u64>> {
    token_information(token, TokenUser)
}

/// One variable-size piece of token information (`TokenUser`, `TokenOwner`), in a buffer aligned for its struct.
fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: the first call only asks for the required size.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 4096 {
        return Err(io::Error::last_os_error());
    }
    // u64 storage keeps the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes and suitably aligned.
    unsafe {
        if GetTokenInformation(token, class, buffer.as_mut_ptr() as *mut c_void, needed, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(buffer)
}

/// The SID (as `S-1-...`) of the user a token belongs to.
pub fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let buffer = token_user(token)?;
    // SAFETY: `buffer` holds a TOKEN_USER filled in by GetTokenInformation.
    unsafe {
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid)
    }
}

fn process_token() -> io::Result<Handle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is wrapped below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(token))
}

pub fn is_system() -> bool {
    process_token()
        .and_then(|t| token_user_sid(t.raw()))
        .map(|sid| sid == "S-1-5-18")
        .unwrap_or(false)
}

pub fn is_elevated() -> bool {
    let Ok(token) = process_token() else { return false };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one TOKEN_ELEVATION.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

// ------------------------------------------------------------------- ACLs

/// Opens a file or folder to change its access rules. The last component is opened as itself, never followed:
/// a junction or link is refused, because the new rules would land on whatever it points to (a folder that users
/// may add files to, pointed at Program Files, would let them plant DLLs there). A file with more than one name is
/// refused too, since its rules are shared by every name.
fn open_for_security(path: &Path, directory: bool) -> io::Result<std::fs::File> {
    let path_w = wide(path);
    let (access, flags) = if directory {
        (
            READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        )
    } else {
        (READ_CONTROL | WRITE_DAC, FILE_FLAG_OPEN_REPARSE_POINT)
    };
    // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `File` below.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid handle that `File` now owns and closes.
    let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(format!(
            "{} is a link or junction; its permissions are not changed",
            path.display()
        )));
    }
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_dir != directory {
        return Err(io::Error::other(format!(
            "{} is not a {}",
            path.display(),
            if directory { "folder" } else { "file" }
        )));
    }
    if !directory && info.nNumberOfLinks != 1 {
        return Err(io::Error::other(format!("{} has more than one name", path.display())));
    }
    Ok(file)
}

/// Gives a folder of a test the rules in `sddl`.
#[cfg(test)]
pub fn set_folder_rules(path: &Path, sddl: &str) -> io::Result<()> {
    const WRITE_DACL: u32 = 0x4_0000;
    let handle = {
        let path_w = wide(path);
        // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `File` below.
        unsafe {
            CreateFileW(
                path_w.as_ptr(),
                READ_CONTROL | WRITE_DACL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        }
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid handle that `File` now owns and closes.
    set_dacl(&unsafe { std::fs::File::from_raw_handle(handle as _) }, sddl)
}

/// Replaces the DACL of an open file or folder (protected from inheritance).
fn set_dacl(file: &std::fs::File, sddl: &str) -> io::Result<()> {
    let sddl_w = wide(sddl);
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sd` receives a LocalAlloc security descriptor freed below; the
    // DACL pointer returned by GetSecurityDescriptorDacl points into it.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut ACL = null_mut();
        let result = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
            Err(io::Error::last_os_error())
        } else {
            let status = SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            );
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(status as i32))
            }
        };
        LocalFree(sd);
        result
    }
}

/// Makes the account this process runs as (SYSTEM for the service) the owner of an open file or folder. An owner
/// may always rewrite the access rules, so a folder that a user created before the agent was installed would stay
/// theirs to open up again whatever DACL the agent gives it.
/// Makes the token's default owner (what Windows gives new files) the owner: SYSTEM's for the service, and for an
/// administrator's run the Administrators group once `core::ownership::administrators_own_new_files` set it. Their
/// own account would be one the service does not trust.
fn take_ownership(file: &std::fs::File) -> io::Result<()> {
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let token = process_token()?;
    let buffer = token_information(token.raw(), TokenOwner)?;
    // SAFETY: `buffer` holds a TOKEN_OWNER whose SID points into the same buffer, which outlives the call.
    let status = unsafe {
        let owner = &*(buffer.as_ptr() as *const TOKEN_OWNER);
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner.Owner,
            null_mut(),
            null(),
            null(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

const SDDL_PRIVATE: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
// Users: read and execute.
const SDDL_PUBLIC: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
// Users may add files and open files by name (no listing, no deleting other
// people's files); whoever creates a file gets full control of that file.
const SDDL_DROPBOX: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a2;;;BU)(A;OIIO;FA;;;CO)";

/// Replaces the DACL of a directory (protected from inheritance) and makes this process's default owner its owner.
/// Refuses a junction or link in place of the directory.
pub fn restrict_dir(path: &Path, acl: DirAcl) -> io::Result<()> {
    let sddl = match acl {
        DirAcl::Private => SDDL_PRIVATE,
        DirAcl::PublicRead => SDDL_PUBLIC,
        DirAcl::UserDropbox => SDDL_DROPBOX,
    };
    let dir = open_for_security(path, true)?;
    set_dacl(&dir, sddl)?;
    take_ownership(&dir)
}

/// Gives a file a DACL of SYSTEM and Administrators only (protected from inheritance). Refuses a link in its place.
pub fn restrict_file_private(path: &Path) -> io::Result<()> {
    let file = open_for_security(path, false)?;
    set_dacl(&file, "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
}

fn is_sid_string(s: &str) -> bool {
    s.starts_with("S-1-") && s.len() <= 184 && s[2..].bytes().all(|c| c.is_ascii_digit() || c == b'-')
}

/// SID of a file's owner.
#[cfg(test)]
pub fn file_owner_sid(path: &Path) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    let path_w = wide(path);
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `owner` points into `sd`, which is freed after the SID is copied to a string.
    unsafe {
        let status = GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = sid_to_string(owner);
        LocalFree(sd);
        result
    }
}

/// Makes the account this process runs as the owner of a test's file or folder. Windows does that by itself for
/// what an ordinary account makes. What an elevated administrator makes belongs to the Administrators group
/// instead, so a test about an account's own files has none there unless it asks for them.
#[cfg(test)]
pub fn make_own(path: &Path) -> io::Result<()> {
    let path_w = wide(path);
    // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is closed by `Handle`.
    let handle = Handle(unsafe {
        CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL | WRITE_OWNER | READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    });
    if !handle.is_valid() {
        return Err(io::Error::last_os_error());
    }
    let user = token_user(process_token()?.raw())?;
    // SAFETY: `user` holds a TOKEN_USER whose SID points into the same buffer, which outlives the call. An account
    // may always name itself as the owner.
    let status = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            (*(user.as_ptr() as *const TOKEN_USER)).User.Sid,
            null_mut(),
            null(),
            null(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

/// Makes a file readable (and optionally deletable) by one user in addition to
/// SYSTEM and Administrators.
pub fn grant_file_to_sid(path: &Path, sid: &str, allow_delete: bool) -> io::Result<()> {
    if !is_sid_string(sid) {
        return Err(io::Error::other("not a SID"));
    }
    // 0x1200a9 = read and execute; 0x1301bf = modify (includes delete).
    let rights = if allow_delete { "0x1301bf" } else { "0x1200a9" };
    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;{rights};;;{sid})");
    // By handle, so the rules land on the file that was checked and not on a link's target or a second name.
    set_dacl(&open_for_security(path, false)?, &sddl)
}

// ------------------------------------------------------- trusted programs

const SID_SYSTEM: &str = "S-1-5-18";
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
const SID_TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Grants nothing on the object itself (only to whoever creates something inside it).
const SID_CREATOR_OWNER: &str = "S-1-3-0";
/// Limits what the owner may do; the owner is checked on its own.
const SID_OWNER_RIGHTS: &str = "S-1-3-4";

const ACE_ALLOWED: u8 = 0;
const ACE_DENIED: u8 = 1;
const ACE_DENIED_OBJECT: u8 = 6;
const ACE_ALLOWED_CALLBACK: u8 = 9;
const ACE_DENIED_CALLBACK: u8 = 10;
const ACE_DENIED_CALLBACK_OBJECT: u8 = 12;

const GENERIC_ALL_RIGHT: u32 = 0x1000_0000;
const GENERIC_WRITE_RIGHT: u32 = 0x4000_0000;
/// File: write data (folder: add a file), append data (folder: add a subfolder), write extended attributes, and
/// (folders) delete a child.
const WRITE_DATA: u32 = 0x2;
const APPEND_DATA: u32 = 0x4;
const WRITE_EA: u32 = 0x10;
const DELETE_CHILD: u32 = 0x40;
/// Rights that replace or re-permit the object itself.
const REPLACE: u32 = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL_RIGHT;
/// The program file: its content can be changed.
const FILE_CHANGES: u32 = REPLACE | WRITE_DATA | APPEND_DATA | WRITE_EA | GENERIC_WRITE_RIGHT;
/// The folder the program is in: new files there are DLLs the program may load.
const FOLDER_CHANGES: u32 = REPLACE | WRITE_DATA | APPEND_DATA | DELETE_CHILD | GENERIC_WRITE_RIGHT;
/// Folders further up: only removing or renaming what is inside them matters.
const ANCESTOR_CHANGES: u32 = REPLACE | DELETE_CHILD;

fn is_admin_sid(sid: &str) -> bool {
    matches!(sid, SID_SYSTEM | SID_ADMINISTRATORS | SID_TRUSTED_INSTALLER)
}

fn account_label(sid: &str) -> String {
    let name = match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-4" => "INTERACTIVE",
        _ => return sid.to_string(),
    };
    format!("{name} ({sid})")
}

/// Who, other than SYSTEM, Administrators, and TrustedInstaller, holds any of `rights` on an open file or folder (the
/// owner always may change the rules). `None` when nobody does. Read from the handle, so the answer is about the
/// object that was opened and not whatever a path names a moment later.
///
/// An owner who is not one of those three passes when `owner_is_administrator` says the account is a member of the
/// local Administrators group: where Windows makes an administrator's own account the owner of what they create
/// (the "object creator" owner policy, the built-in Administrator without Admin Approval Mode), an all-users Python,
/// Git, or Chocolatey is owned by the administrator who installed it. Rules for that same owner then grant nothing
/// the owner could not take anyway, so they pass too; rules for anyone else are judged as before.
fn untrusted_writer(
    file: &std::fs::File,
    rights: u32,
    owner_is_administrator: &mut dyn FnMut(&str) -> bool,
) -> io::Result<Option<String>> {
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `owner` and `dacl` point into `sd`, which is freed after they were read; every ACE pointer comes from
    // GetAce on that DACL, and allowed ACEs share the ACCESS_ALLOWED_ACE layout (header, mask, SID).
    unsafe {
        let status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = (|| {
            if owner.is_null() {
                return Ok(Some("nobody (the object has no owner)".to_string()));
            }
            let owner_sid = sid_to_string(owner)?;
            if !is_admin_sid(&owner_sid) && !owner_is_administrator(&owner_sid) {
                return Ok(Some(format!("its owner {}", account_label(&owner_sid))));
            }
            if dacl.is_null() {
                return Ok(Some("everyone (it has no access list)".to_string()));
            }
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ace: *mut c_void = null_mut();
                if GetAce(dacl, index, &mut ace) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let header = &*(ace as *const ACE_HEADER);
                if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                match header.AceType {
                    ACE_DENIED | ACE_DENIED_OBJECT | ACE_DENIED_CALLBACK | ACE_DENIED_CALLBACK_OBJECT => continue,
                    ACE_ALLOWED | ACE_ALLOWED_CALLBACK => {
                        let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                        if allowed.Mask & rights == 0 {
                            continue;
                        }
                        let sid = sid_to_string(std::ptr::addr_of!(allowed.SidStart) as PSID)?;
                        if is_admin_sid(&sid) || sid == owner_sid || sid == SID_CREATOR_OWNER || sid == SID_OWNER_RIGHTS
                        {
                            continue;
                        }
                        return Ok(Some(account_label(&sid)));
                    }
                    // Object ACEs belong to directory objects, not files; refuse what cannot be judged.
                    other => return Ok(Some(format!("an access rule of type {other}"))),
                }
            }
            Ok(None)
        })();
        LocalFree(sd);
        result
    }
}

/// `\\?\C:\dir\file` (what canonicalization returns) as `C:\dir\file`; `None` for anything not on a drive letter.
fn plain_drive_path(path: &Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    let b = text.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| PathBuf::from(text))
}

/// `GetDriveTypeW`: a hard disk (not removable, network, optical, or RAM).
const DRIVE_FIXED: u32 = 3;

const READ_ATTRIBUTES: u32 = 0x80;

/// Opens one component of a path as itself (a link or junction is opened, not followed). Only its attributes and
/// access rules are read, so the open takes no part in sharing checks: data access would fail whenever another
/// handle shares nothing, and any user may open a folder they can read (`C:\Program Files\ITKJ-Remote`) that way
/// and hold it, which would make the agent refuse a program it should run.
fn open_component(path: &Path) -> io::Result<(std::fs::File, BY_HANDLE_FILE_INFORMATION)> {
    let path_w = wide(path);
    // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `File` below.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL | READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid handle that `File` now owns and closes.
    let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((file, info))
}

/// Checks a resolved path and every folder above it. `first` is the set of rights that matter for the path itself.
///
/// Every component is opened from the drive down without following links, and each is judged by its handle.
/// Checking by path would follow links: a user who swaps a folder they created for a junction to an
/// administrators-only folder just while it is checked (an oplock makes that timing reliable), and back before the
/// program starts, would get their own program accepted. Here a link anywhere is refused, and a component passes only
/// when nobody but administrators can rename, remove, or replace it, so nobody else can swap it afterward either.
/// The last component must be a folder when `want_dir` is set and a file otherwise.
fn check_chain(plain: &Path, first: u32, want_dir: bool) -> io::Result<()> {
    let text = plain.to_string_lossy();
    let root = wide(text.get(..3).unwrap_or(""));
    // SAFETY: `root` is a NUL-terminated wide string.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(io::Error::other(format!(
            "{} is not on a fixed local drive",
            plain.display()
        )));
    }
    let components: Vec<&Path> = plain.ancestors().collect();
    let mut held = Vec::with_capacity(components.len());
    // Asked once per account for this check only; a later check asks again, so a removed membership counts at once.
    let mut members: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut owner_is_administrator = |sid: &str| {
        *members
            .entry(sid.to_string())
            .or_insert_with(|| is_administrators_member(sid))
    };
    for (depth, component) in components.iter().enumerate().rev() {
        let link_error = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", component.display()),
            )
        };
        let (file, info) = match open_component(component) {
            Ok(opened) => opened,
            // Some links refuse to be listed (`Documents and Settings`); say what it is rather than "access denied".
            Err(e) => {
                use std::os::windows::fs::MetadataExt;
                let is_link = std::fs::symlink_metadata(component)
                    .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
                return Err(if is_link { link_error() } else { e });
            }
        };
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(link_error());
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if depth == 0 && is_dir != want_dir {
            return Err(io::Error::other(format!(
                "{} is not a {}",
                component.display(),
                if want_dir { "folder" } else { "file" }
            )));
        }
        let rights = match depth {
            0 => first,
            1 if first == FILE_CHANGES => FOLDER_CHANGES,
            _ => ANCESTOR_CHANGES,
        };
        if let Some(who) = untrusted_writer(&file, rights, &mut owner_is_administrator)? {
            return Err(super::ChangeableBy::new(component, who).into());
        }
        held.push(file);
    }
    Ok(())
}

/// `path` with every link resolved, on a drive letter.
fn resolved(path: &Path) -> io::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)?;
    plain_drive_path(&canonical).ok_or_else(|| io::Error::other(format!("{} is not on a local drive", path.display())))
}

/// Resolves a program the agent is about to start (as SYSTEM, or as a user on SYSTEM's behalf) to its final path
/// on a fixed local drive, and checks that nobody but SYSTEM, Administrators, and TrustedInstaller (and an owner who is
/// a member of Administrators, see [`untrusted_writer`]) can replace it, change it, or add files next to it, and that
/// nobody else can rename or remove a folder above it. Programs found
/// through `PATH` or under `%ProgramData%` (where any user may create folders) could otherwise be planted by an
/// unprivileged user and run as SYSTEM. The returned path is the one to start: it has no links left in it, and no
/// component of it can be swapped by anyone but an administrator.
pub fn trusted_program_path(path: &Path) -> io::Result<PathBuf> {
    let plain = resolved(path)?;
    check_chain(&plain, FILE_CHANGES, false)?;
    Ok(plain)
}

/// As [`trusted_program_path`], for a folder whose contents the agent will run (and by the path given: a link in it
/// is refused, since the folder is later used by that path and not by its target): nobody but SYSTEM,
/// Administrators, and TrustedInstaller may add to it, change its rules, or rename or remove it or a folder above it.
pub fn check_trusted_folder(path: &Path) -> io::Result<()> {
    let plain = resolved(path)?;
    let given = path.to_string_lossy();
    let given = given.trim_end_matches('\\');
    if !plain.to_string_lossy().eq_ignore_ascii_case(given) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} leads somewhere else ({})", path.display(), plain.display()),
        ));
    }
    check_chain(&plain, FOLDER_CHANGES, true)
}

/// Checks every file and folder directly in `dir`: nobody but SYSTEM, Administrators, and TrustedInstaller (and an owner
/// who is a member of Administrators, see [`untrusted_writer`]) may own it, change it, or, for a folder, add to it. For
/// a folder another program filled before the agent uses it. [`check_trusted_folder`] goes first: it judges `dir` and
/// the folders above, and only once it passed can nobody else add an entry while this one looks.
///
/// A link is judged itself, and then by what it leads to: an administrator may have moved a folder to another drive.
pub fn check_folder_entries(dir: &Path) -> io::Result<()> {
    let mut members: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut owner_is_administrator = |sid: &str| {
        *members
            .entry(sid.to_string())
            .or_insert_with(|| is_administrators_member(sid))
    };
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let (file, info) = match open_component(&path) {
            Ok(opened) => opened,
            // Gone since the folder was listed.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("{} could not be checked ({e})", path.display()),
                ))
            }
        };
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let rights = if is_dir { FOLDER_CHANGES } else { FILE_CHANGES };
        if let Some(who) = untrusted_writer(&file, rights, &mut owner_is_administrator)? {
            return Err(super::ChangeableBy::new(&path, who).into());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            check_chain(&resolved(&path)?, rights, is_dir)?;
        }
    }
    Ok(())
}

/// Whether `path` is on a fixed local drive (`C:\...` with a hard disk behind the letter). Anything else, a network
/// path or a letter mapped to a share included, is not; the drive type is read without connecting anywhere.
pub fn on_fixed_drive(path: &Path) -> bool {
    let Some(plain) = plain_drive_path(path) else {
        return false;
    };
    let root = wide(plain.to_string_lossy().get(..3).unwrap_or(""));
    // SAFETY: `root` is a NUL-terminated wide string.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

/// Whether the account `sid` is a member of the local Administrators group, directly or through a group (a domain
/// group included), as Windows works out the groups of a sign-in by that account (`AuthzInitializeContextFromSid`).
/// Groups that only deny grant nothing and do not count. `false` whenever that cannot be worked out, for example a
/// domain account while no domain controller can be reached, or an account that no longer exists. Nothing is
/// remembered between calls: membership can be taken away at any time.
pub fn is_administrators_member(sid: &str) -> bool {
    use windows_sys::Win32::Foundation::LUID;
    use windows_sys::Win32::Security::Authorization::{
        AuthzContextInfoGroupsSids, AuthzFreeContext, AuthzFreeResourceManager, AuthzGetInformationFromContext,
        AuthzInitializeContextFromSid, AuthzInitializeResourceManager, ConvertStringSidToSidW, AUTHZ_RM_FLAG_NO_AUDIT,
    };
    use windows_sys::Win32::Security::{SID_AND_ATTRIBUTES, TOKEN_GROUPS};
    /// `SE_GROUP_USE_FOR_DENY_ONLY`.
    const DENY_ONLY: u32 = 0x10;
    if sid == SID_ADMINISTRATORS {
        return true;
    }
    if !is_sid_string(sid) {
        return false;
    }
    let sid_w = wide(sid);
    let mut psid: PSID = null_mut();
    // SAFETY: `psid` receives a LocalAlloc SID freed below; the resource manager and the context are freed below;
    // the group buffer is sized by the first call and aligned for TOKEN_GROUPS, and the SIDs it holds point into it.
    unsafe {
        if ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) == 0 {
            return false;
        }
        let mut manager = null_mut();
        if AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, None, None, None, null(), &mut manager) == 0 {
            LocalFree(psid as _);
            return false;
        }
        let mut context = null_mut();
        let made = AuthzInitializeContextFromSid(
            0,
            psid,
            manager,
            null(),
            LUID {
                LowPart: 0,
                HighPart: 0,
            },
            null(),
            &mut context,
        ) != 0;
        let mut member = false;
        if made {
            let mut needed = 0u32;
            AuthzGetInformationFromContext(context, AuthzContextInfoGroupsSids, 0, &mut needed, null_mut());
            if needed as usize >= std::mem::size_of::<TOKEN_GROUPS>() && needed <= 1 << 20 {
                let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
                if AuthzGetInformationFromContext(
                    context,
                    AuthzContextInfoGroupsSids,
                    needed,
                    &mut needed,
                    buffer.as_mut_ptr().cast(),
                ) != 0
                {
                    // The groups follow the count in the same buffer; the pointer to them is taken from the buffer,
                    // not from the one-element array the struct declares, and never covers more than the buffer.
                    let base = buffer.as_ptr() as *const TOKEN_GROUPS;
                    let first = std::ptr::addr_of!((*base).Groups) as *const SID_AND_ATTRIBUTES;
                    let offset = first as usize - base as usize;
                    let room = (buffer.len() * 8).saturating_sub(offset) / std::mem::size_of::<SID_AND_ATTRIBUTES>();
                    let count = ((*base).GroupCount as usize).min(room);
                    member = std::slice::from_raw_parts(first, count).iter().any(|g| {
                        g.Attributes & DENY_ONLY == 0 && sid_to_string(g.Sid).is_ok_and(|s| s == SID_ADMINISTRATORS)
                    });
                }
            }
            AuthzFreeContext(context);
        }
        AuthzFreeResourceManager(manager);
        LocalFree(psid as _);
        member
    }
}

// ------------------------------------------------- opens a user can stall

/// A create that would have had to wait for someone else's opportunistic lock to be given up returns this success
/// code, with a handle, instead of waiting (`FILE_COMPLETE_IF_OPLOCKED`).
const STATUS_OPLOCK_BREAK_IN_PROGRESS: i32 = 0x108;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;
const NT_FILE_OPEN: u32 = 1;
const NT_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const NT_NON_DIRECTORY_FILE: u32 = 0x40;
const NT_COMPLETE_IF_OPLOCKED: u32 = 0x100;
const NT_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;
const NT_OPEN_REPARSE_POINT: u32 = 0x20_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const SYNCHRONIZE_RIGHT: u32 = 0x10_0000;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

/// How [`open_without_waiting`] opens a path.
#[derive(Debug, Clone, Copy)]
pub struct NoWaitOpen {
    /// Access rights (`GENERIC_READ`, ...); `SYNCHRONIZE` and read-attributes are added.
    pub access: u32,
    /// `FILE_SHARE_*`.
    pub share: u32,
    /// Folders may be opened too (as `FILE_FLAG_BACKUP_SEMANTICS` does); otherwise only files.
    pub folders: bool,
    /// The last component is opened as itself when it is a link or junction (`FILE_FLAG_OPEN_REPARSE_POINT`).
    pub as_itself: bool,
    /// How long a cooperating holder (the search indexer, an antivirus scanner) is given to let go before the open
    /// is given up. Such holders let go within milliseconds; someone who never does costs exactly this long.
    pub patience: std::time::Duration,
}

/// `C:\dir\file` or `\\?\C:\dir\file` as the NT name `\??\C:\dir\file` (UTF-16, no NUL). Anything else, and anything
/// Win32 would have rewritten first (`/`, `.` or `..` components, empty components, a name ending in a dot or a
/// space), is refused rather than translated. Win32 drops a trailing dot or space where the NT name keeps it, so the
/// two would name different files: a caller that opens the NT name here and later hands the same text to a Win32
/// call (the icon pin and `PrivateExtractIconsW`, the program probe and `CreateProcess`) would check one file and use
/// another.
fn nt_name(path: &Path) -> io::Result<Vec<u16>> {
    let plain = path
        .to_str()
        .and_then(|t| plain_drive_path(Path::new(t)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a path on a drive letter"))?;
    let text = plain.to_string_lossy();
    let rest = &text[3..];
    let plain_component = |c: &str| !c.is_empty() && c != "." && c != ".." && !c.ends_with(['.', ' ']);
    if text.contains('/') || (!rest.is_empty() && !rest.split('\\').all(plain_component)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain path"));
    }
    let name: Vec<u16> = format!(r"\??\{text}").encode_utf16().collect();
    if name.len() > 32_000 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path is too long"));
    }
    Ok(name)
}

/// Opens a file (or folder) without ever waiting on someone else's opportunistic lock. A plain open waits until the
/// holder of an oplock on the file acknowledges the break, and a local user may take one on any file they can read
/// and never acknowledge, which would hold SYSTEM's open (and whatever it holds meanwhile: the hourly inventory, the
/// spool, the lock that serializes process starts) for as long as they like. Here the open returns at once
/// (`FILE_COMPLETE_IF_OPLOCKED`) and is retried until `patience` runs out; an open that conflicts with someone's
/// sharing is retried the same way, since waiting for a holder to let go is how such an open would stall too. The
/// error kind is `WouldBlock` when the time ran out.
pub fn open_without_waiting(path: &Path, how: NoWaitOpen) -> io::Result<std::fs::File> {
    let name = nt_name(path)?;
    let unicode = UnicodeString {
        length: (name.len() * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    let mut options = NT_SYNCHRONOUS_IO_NONALERT | NT_COMPLETE_IF_OPLOCKED;
    options |= if how.folders {
        NT_OPEN_FOR_BACKUP_INTENT
    } else {
        NT_NON_DIRECTORY_FILE
    };
    if how.as_itself {
        options |= NT_OPEN_REPARSE_POINT;
    }
    let deadline = std::time::Instant::now() + how.patience;
    loop {
        let mut handle: HANDLE = null_mut();
        let mut status_block = IoStatusBlock {
            status: 0,
            information: 0,
        };
        // SAFETY: every pointer refers to a live local (the name buffer outlives the call); the handle, when one is
        // returned, is owned by `Handle` or `File` below.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                how.access | SYNCHRONIZE_RIGHT | READ_ATTRIBUTES,
                &attributes,
                &mut status_block,
                null(),
                0,
                how.share,
                NT_FILE_OPEN,
                options,
                null(),
                0,
            )
        };
        let wait = match status {
            STATUS_OPLOCK_BREAK_IN_PROGRESS => {
                // The holder has been asked to let go; this handle is not used, the open is tried again.
                drop(Handle(handle));
                true
            }
            STATUS_SHARING_VIOLATION => true,
            s if s < 0 => {
                // SAFETY: plain conversion of a status code.
                return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(s) } as i32));
            }
            // SAFETY: a successful create returned a valid handle that `File` now owns.
            _ => return Ok(unsafe { std::fs::File::from_raw_handle(handle as _) }),
        };
        debug_assert!(wait);
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                if status == STATUS_SHARING_VIOLATION {
                    "another program has it open and does not share it"
                } else {
                    "another program holds an opportunistic lock on it and does not let go"
                },
            ));
        }
        std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(20)));
    }
}

// ------------------------------------------------------------------ files

/// Reads a file that an unprivileged user may have planted: refuses reparse
/// points (symbolic links, junctions), directories, hard-linked files, and
/// anything larger than `max_bytes`. The open never waits on an opportunistic
/// lock the user holds for longer than a moment (see [`open_without_waiting`]).
pub fn read_untrusted_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    read_untrusted_file_owned(path, max_bytes, false).map(|(data, _)| data)
}

/// [`read_untrusted_file`], plus the SID of the file's owner read from the same handle (B-11): the account a file
/// is charged to is the owner of the very file whose content was read, not of whatever the name leads to a moment
/// later. `with_owner` false skips the owner (an empty string).
pub fn read_untrusted_file_owned(path: &Path, max_bytes: u64, with_owner: bool) -> io::Result<(Vec<u8>, String)> {
    use std::io::Read;
    let file = open_without_waiting(
        path,
        NoWaitOpen {
            access: GENERIC_READ,
            share: FILE_SHARE_READ,
            folders: false,
            as_itself: true,
            patience: std::time::Duration::from_secs(1),
        },
    )?;
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(&file) as HANDLE;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::other("not a regular file"));
    }
    if info.nNumberOfLinks != 1 {
        return Err(io::Error::other("file has more than one link"));
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size > max_bytes {
        return Err(io::Error::other("file is too large"));
    }
    let owner = if with_owner { owner_of_handle(handle)? } else { String::new() };
    let mut data = Vec::with_capacity(size as usize);
    file.take(max_bytes + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err(io::Error::other("file is too large"));
    }
    Ok((data, owner))
}

/// The SID of a file's owner, read without waiting for anyone who holds the file (B-08): the open asks for
/// `READ_CONTROL` only, which no opportunistic lock holds up, and refuses a link in place of the file.
pub fn file_owner_sid_no_wait(path: &Path) -> io::Result<String> {
    let file = open_without_waiting(
        path,
        NoWaitOpen {
            access: READ_CONTROL,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            folders: false,
            as_itself: true,
            patience: std::time::Duration::from_millis(200),
        },
    )?;
    owner_of_handle(std::os::windows::io::AsRawHandle::as_raw_handle(&file) as HANDLE)
}

/// The SID of the owner of an open file (the handle needs `READ_CONTROL`, which `GENERIC_READ` includes).
fn owner_of_handle(handle: HANDLE) -> io::Result<String> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `owner` points into `sd`, which is freed after the SID is copied to a string.
    unsafe {
        let status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = sid_to_string(owner);
        LocalFree(sd);
        result
    }
}

/// A text that identifies one file as it is now: volume, file record, size, and time of the last
/// write. It changes when the file is deleted and created again (even with the same content and
/// name) or written to, which is how an installer's work can be told from no work at all.
pub fn file_identity(path: &Path) -> io::Result<String> {
    use std::os::windows::fs::OpenOptionsExt;
    // Attributes only: an open with data access would wait for anyone holding an opportunistic lock on the file
    // (any user may take one on a program they can read), and the identity needs nothing more.
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)?;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(std::os::windows::io::AsRawHandle::as_raw_handle(&file) as _, &mut info) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(format!(
        "{:08x}-{:08x}{:08x}-{:08x}{:08x}-{:08x}{:08x}",
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.nFileSizeHigh,
        info.nFileSizeLow,
        info.ftLastWriteTime.dwHighDateTime,
        info.ftLastWriteTime.dwLowDateTime
    ))
}

/// Schedules a file or empty directory for deletion at the next restart.
pub fn delete_on_reboot(path: &Path) -> io::Result<()> {
    let path_w = wide(path);
    // SAFETY: plain MoveFileExW call with a NUL-terminated path.
    if unsafe { MoveFileExW(path_w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The folders of an account that install scripts put shortcuts and files in: `[Environment]::GetFolderPath` and
/// Chocolatey's shortcut helpers read them.
const ACCOUNT_FOLDERS: [windows_sys::core::GUID; 8] = [
    FOLDERID_Desktop,
    FOLDERID_Documents,
    FOLDERID_Favorites,
    FOLDERID_Programs,
    FOLDERID_SendTo,
    FOLDERID_StartMenu,
    FOLDERID_Startup,
    FOLDERID_Templates,
];

/// Creates the folders of the account the agent runs as (SYSTEM) that install scripts expect ([`ACCOUNT_FOLDERS`]),
/// when missing, and returns the ones it created. Windows makes them only when something asks it to, so SYSTEM's
/// can be missing; `[Environment]::GetFolderPath` then returns an empty path, and a script that puts a shortcut
/// there fails ("Cannot bind argument to parameter 'Path' because it is an empty string"). A folder that is not on a
/// fixed local drive is left alone, so SYSTEM does not connect to another computer.
pub fn ensure_account_folders() -> Vec<PathBuf> {
    let mut created = Vec::new();
    for id in &ACCOUNT_FOLDERS {
        let Some(path) = known_folder(id, KF_FLAG_DONT_VERIFY) else {
            continue;
        };
        if !on_fixed_drive(&path) || path.is_dir() {
            continue;
        }
        if known_folder(id, KF_FLAG_CREATE).is_some() && path.is_dir() {
            created.push(path);
        }
    }
    created
}

/// The path of a known folder of the account the agent runs as.
fn known_folder(id: &windows_sys::core::GUID, flags: KNOWN_FOLDER_FLAG) -> Option<PathBuf> {
    let mut p: *mut u16 = null_mut();
    // SAFETY: `p` receives a CoTaskMemAlloc string that is copied and freed below (also on failure, per the API).
    let hr = unsafe { SHGetKnownFolderPath(id, flags as u32, null_mut(), &mut p) };
    // SAFETY: `p` is null or a NUL-terminated string from the call.
    let path = unsafe { from_wide_ptr(p) };
    // SAFETY: freeing null is allowed; otherwise the buffer came from the call.
    unsafe { CoTaskMemFree(p as *const c_void) };
    (hr >= 0 && Path::new(&path).is_absolute()).then(|| PathBuf::from(path))
}

// ------------------------------------------------------- the file library

/// A file's identity as the file system has it (protocol section 15.5): volume, 128-bit file ID, size, and last
/// write time, read from an open handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub volume: u64,
    pub file_id: u128,
    pub size: u64,
    pub modified: i64,
    pub links: u32,
    pub directory: bool,
    pub reparse_point: bool,
}

/// The stamp of an open file or folder.
pub fn stamp_of(file: &std::fs::File) -> io::Result<FileStamp> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_ID_INFO,
        FILE_STANDARD_INFO,
    };
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    // SAFETY: zero is a valid bit pattern for these plain-data structs; each call is given its struct's size and the
    // handle stays valid while `file` lives.
    unsafe {
        let mut id: FILE_ID_INFO = std::mem::zeroed();
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        let mut standard: FILE_STANDARD_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            &mut id as *mut _ as *mut c_void,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                &mut basic as *mut _ as *mut c_void,
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
            || GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                &mut standard as *mut _ as *mut c_void,
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(FileStamp {
            volume: id.VolumeSerialNumber,
            file_id: u128::from_le_bytes(id.FileId.Identifier),
            size: standard.EndOfFile.max(0) as u64,
            modified: basic.LastWriteTime,
            links: standard.NumberOfLinks,
            directory: standard.Directory != 0,
            reparse_point: basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        })
    }
}

/// Opens a file or folder as itself (a link is opened, never followed) to read its attributes and access rules. It
/// takes no part in sharing, so nobody can keep the agent from looking.
pub fn open_as_itself(path: &Path) -> io::Result<std::fs::File> {
    open_component(path).map(|(file, _)| file)
}

/// Who, other than SYSTEM, Administrators, TrustedInstaller, and an owner who is a member of Administrators, may
/// change an open file (its content, its rules, or delete it) or, for a folder, add to it or remove from it. `None`
/// when nobody may.
pub fn who_else_can_change(file: &std::fs::File, folder: bool) -> io::Result<Option<String>> {
    let rights = if folder { FOLDER_CHANGES } else { FILE_CHANGES };
    let mut members: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    untrusted_writer(file, rights, &mut |sid: &str| {
        *members
            .entry(sid.to_string())
            .or_insert_with(|| is_administrators_member(sid))
    })
}

/// The owner (`S-1-...`) and the access rules (SDDL, `D:PAI(...)`) of an open file or folder.
pub fn owner_and_dacl(file: &std::fs::File) -> io::Result<(String, String)> {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `owner` and `dacl` point into `sd`, which is freed once both were turned into text.
    unsafe {
        let status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = (|| {
            let owner = if owner.is_null() {
                String::new()
            } else {
                sid_to_string(owner)?
            };
            let mut text: *mut u16 = null_mut();
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let sddl = from_wide_ptr(text);
            LocalFree(text as *mut c_void);
            Ok((owner, sddl))
        })();
        LocalFree(sd);
        result
    }
}

/// The SDDL `restrict_dir` gives a folder with these rules.
pub fn dir_sddl(acl: DirAcl) -> &'static str {
    match acl {
        DirAcl::Private => SDDL_PRIVATE,
        DirAcl::PublicRead => SDDL_PUBLIC,
        DirAcl::UserDropbox => SDDL_DROPBOX,
    }
}

/// Creates one folder with protected rules from the first moment (no instant inherits from the folder above). The
/// owner is this process's default owner, as with `restrict_dir`. Fails with `AlreadyExists` when anything has the
/// name, a link included.
pub fn create_dir_with_rules(path: &Path, acl: DirAcl) -> io::Result<()> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let sddl_w = wide(dir_sddl(acl));
    let path_w = wide(path);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sd` receives a LocalAlloc security descriptor that outlives the CreateDirectoryW call and is freed.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(path_w.as_ptr(), &attributes);
        let result = if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        LocalFree(sd);
        result
    }
}

/// Sets the rules of an open library file: for a hidden file only SYSTEM and Administrators (protected); otherwise it
/// takes the rules of the folder it is in (inherited, nothing of its own).
pub fn set_library_file_rules(file: &std::fs::File, hidden: bool) -> io::Result<()> {
    if hidden {
        return set_dacl(file, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    }
    use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
    // "D:" is an empty access list that is present (never a missing one, which would let everyone in); with
    // UNPROTECTED, Windows adds what the folder passes down.
    set_dacl_with(
        file,
        "D:",
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
    )
}

fn set_dacl_with(file: &std::fs::File, sddl: &str, information: u32) -> io::Result<()> {
    let sddl_w = wide(sddl);
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: as in `set_dacl`.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut ACL = null_mut();
        let result = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
            || dacl.is_null()
        {
            Err(io::Error::other("the access list could not be built"))
        } else {
            let status = SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                information,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            );
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(status as i32))
            }
        };
        LocalFree(sd);
        result
    }
}

/// Opens a file as itself to change its rules (`WRITE_DAC`); a link or a file with more than one name is refused.
pub fn open_file_for_rules(path: &Path) -> io::Result<std::fs::File> {
    open_for_security(path, false)
}

/// Makes SYSTEM the owner of an open file or folder (opened with `WRITE_OWNER`).
pub fn make_system_owner(file: &std::fs::File) -> io::Result<()> {
    use windows_sys::Win32::Security::{CreateWellKnownSid, WinLocalSystemSid};
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file) as HANDLE;
    let mut sid = [0u8; 68];
    let mut size = sid.len() as u32;
    // SAFETY: `sid` is a writable buffer of `size` bytes, used while it lives; the handle is valid.
    let status = unsafe {
        if CreateWellKnownSid(WinLocalSystemSid, null_mut(), sid.as_mut_ptr() as PSID, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            sid.as_mut_ptr() as PSID,
            null_mut(),
            null(),
            null(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

/// Renames a file or folder, never over something that has the new name (`MoveFileExW` without replacing). A link
/// is renamed itself, never what it points to.
pub fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH;
    let (from_w, to_w) = (wide(from), wide(to));
    // SAFETY: plain MoveFileExW call with NUL-terminated paths.
    if unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Bytes free for this process on the drive of `path`.
pub fn free_space(path: &Path) -> io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let path_w = wide(path);
    let mut free = 0u64;
    // SAFETY: plain call with a NUL-terminated path; only the first output is asked for.
    if unsafe { GetDiskFreeSpaceExW(path_w.as_ptr(), &mut free, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(free)
}

/// Gives a file or folder the hidden attribute.
pub fn set_hidden(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
    let path_w = wide(path);
    // SAFETY: plain calls with a NUL-terminated path.
    unsafe {
        let current = GetFileAttributesW(path_w.as_ptr());
        if current == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        if SetFileAttributesW(path_w.as_ptr(), current | FILE_ATTRIBUTE_HIDDEN) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn system_dir() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer length is passed to the call.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(OsString::from_wide(&buffer[..len]))
}

// -------------------------------------------------------------- processes

/// Ends process `pid` only when its image path, read from the same handle that ends it, satisfies `matches` (D3-13: a
/// PID listed earlier may have been reused by an unrelated process since). Returns whether it was ended.
pub fn kill_process_if(pid: u32, matches: impl Fn(&Path) -> bool) -> io::Result<bool> {
    use windows_sys::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: the handle is wrapped and closed by `Handle`; the buffer length is passed in characters.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = Handle(handle);
        let mut buffer = vec![0u16; 32_768];
        let mut len = buffer.len() as u32;
        if QueryFullProcessImageNameW(handle.raw(), 0, buffer.as_mut_ptr(), &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
        let path = PathBuf::from(String::from_utf16_lossy(&buffer[..len as usize]));
        if !matches(&path) {
            return Ok(false);
        }
        if TerminateProcess(handle.raw(), 1) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }
}

pub fn kill_process(pid: u32) -> io::Result<()> {
    // SAFETY: the handle is wrapped and closed by `Handle`.
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = Handle(handle);
    // SAFETY: `handle` is a valid process handle with terminate access.
    if unsafe { TerminateProcess(handle.raw(), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ------------------------------------------------------------------- text

/// Encodes text in the OEM code page, the one cmd.exe reads a batch file in under the service (D3-05). `None` when a
/// character has no exact form in it (no best-fit replacement, no default character).
pub fn encode_oem(text: &str) -> Option<Vec<u8>> {
    /// `WC_NO_BEST_FIT_CHARS`.
    const NO_BEST_FIT: u32 = 0x400;
    if text.is_ascii() {
        return Some(text.as_bytes().to_vec());
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let len = i32::try_from(wide.len()).ok()?;
    // SAFETY: both calls are given the exact lengths of the buffers they use; `used` outlives them.
    unsafe {
        let cp = GetOEMCP();
        if cp == 65001 {
            // The machine runs with UTF-8 as its code page.
            return Some(text.as_bytes().to_vec());
        }
        let mut used = 0i32;
        let needed = WideCharToMultiByte(cp, NO_BEST_FIT, wide.as_ptr(), len, null_mut(), 0, null(), &mut used);
        if needed <= 0 || used != 0 {
            return None;
        }
        let mut out = vec![0u8; needed as usize];
        let written =
            WideCharToMultiByte(cp, NO_BEST_FIT, wide.as_ptr(), len, out.as_mut_ptr(), needed, null(), &mut used);
        if written <= 0 || used != 0 {
            return None;
        }
        out.truncate(written as usize);
        Some(out)
    }
}

/// The OEM code page's number (for messages).
pub fn oem_code_page() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetOEMCP() }
}

/// Decodes console output written in the OEM code page.
pub fn decode_oem(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let Ok(len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    // SAFETY: both calls are given the exact lengths of the buffers they use.
    unsafe {
        let cp = GetOEMCP();
        let needed = MultiByteToWideChar(cp, 0, bytes.as_ptr(), len, null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut buffer = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(cp, 0, bytes.as_ptr(), len, buffer.as_mut_ptr(), needed);
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&buffer[..written as usize])
    }
}

// ---------------------------------------------------------------- network

/// Byte and packet totals of the machine's network adapters since boot,
/// from the adapter drivers' own counters.
///
/// The interface table lists every adapter several times (once for the
/// adapter itself and once per filter driver layered on it) besides tunnels
/// and loopback. Only entries that are real connectors and are not filter
/// layers are counted: that is each physical or virtual-machine adapter once.
pub fn network_totals() -> Option<super::NetworkTotals> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const FILTER_INTERFACE: u8 = 0b0000_0010;
    const CONNECTOR_PRESENT: u8 = 0b0000_0100;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: on success the table holds `NumEntries` rows and is released
    // with FreeMibTable below; rows are only read.
    unsafe {
        if GetIfTable2(&mut table) != ERROR_SUCCESS || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut totals = super::NetworkTotals::default();
        for row in rows {
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let counted = flags & CONNECTOR_PRESENT != 0
                && flags & FILTER_INTERFACE == 0
                && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
                && row.OperStatus == IfOperStatusUp;
            if counted {
                totals.received = totals.received.saturating_add(row.InOctets);
                totals.sent = totals.sent.saturating_add(row.OutOctets);
                totals.packets = totals
                    .packets
                    .saturating_add(row.InUcastPkts)
                    .saturating_add(row.InNUcastPkts)
                    .saturating_add(row.OutUcastPkts)
                    .saturating_add(row.OutNUcastPkts);
            }
        }
        FreeMibTable(table as *const c_void);
        Some(totals)
    }
}

// -------------------------------------------------------------- time zone

/// Asks the ICU library that ships with Windows 10 1703 and later for the
/// IANA name of a Windows time zone. The library is loaded on demand from
/// System32 so that the agent still starts on systems without it.
fn iana_time_zone(windows_id: &[u16]) -> Option<String> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

    type Convert = unsafe extern "C" fn(*const u16, i32, *const u8, *mut u16, i32, *mut i32) -> i32;

    for library in ["icu.dll", "icuin.dll"] {
        let name = wide(library);
        // SAFETY: the library is loaded from System32 only and freed below;
        // the looked-up symbol has the documented C signature of
        // `ucal_getTimeZoneIDForWindowsID`, and all buffers carry their lengths.
        unsafe {
            let module = LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if module.is_null() {
                continue;
            }
            let mut result = None;
            if let Some(symbol) = GetProcAddress(module, c"ucal_getTimeZoneIDForWindowsID".as_ptr() as *const u8) {
                let convert: Convert = std::mem::transmute(symbol);
                let mut buffer = [0u16; 128];
                let mut status = 0i32;
                let len = convert(
                    windows_id.as_ptr(),
                    windows_id.len() as i32,
                    null(),
                    buffer.as_mut_ptr(),
                    buffer.len() as i32,
                    &mut status,
                );
                if status <= 0 && len > 0 && (len as usize) < buffer.len() {
                    let text = String::from_utf16_lossy(&buffer[..len as usize]);
                    if text.contains('/') || text == "UTC" {
                        result = Some(text);
                    }
                }
            }
            FreeLibrary(module);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

/// The time zone (IANA name when Windows can provide it, otherwise the
/// Windows name) and the current offset from UTC in minutes.
pub fn time_zone() -> super::TimeZone {
    use windows_sys::Win32::System::Time::{GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION};
    // SAFETY: zero is a valid bit pattern for this plain-data struct, and the
    // call fills it in.
    let (info, kind) = unsafe {
        let mut info: DYNAMIC_TIME_ZONE_INFORMATION = std::mem::zeroed();
        let kind = GetDynamicTimeZoneInformation(&mut info);
        (info, kind)
    };
    // 1 = standard time, 2 = daylight time, 0 = the zone has no daylight rule.
    let bias = info.Bias
        + match kind {
            1 => info.StandardBias,
            2 => info.DaylightBias,
            _ => 0,
        };
    let key_len = info
        .TimeZoneKeyName
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(info.TimeZoneKeyName.len());
    let key = &info.TimeZoneKeyName[..key_len];
    let windows_name = if key.is_empty() {
        let len = info
            .StandardName
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(info.StandardName.len());
        String::from_utf16_lossy(&info.StandardName[..len])
    } else {
        String::from_utf16_lossy(key)
    };
    let name = if key.is_empty() { None } else { iana_time_zone(key) }.unwrap_or(windows_name);
    super::TimeZone {
        name,
        utc_offset_minutes: -bias,
    }
}

#[cfg(test)]
pub(crate) mod test_oplock {
    //! Takes a real opportunistic lock, as a local user can on any file or folder they may open, and never
    //! acknowledges a break of it.
    use super::*;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

    pub const READ: u32 = 1;
    pub const HANDLE: u32 = 2;
    pub const WRITE: u32 = 4;
    const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;

    #[repr(C)]
    struct Input {
        version: u16,
        length: u16,
        level: u32,
        flags: u32,
    }

    #[repr(C)]
    struct Output {
        version: u16,
        length: u16,
        original: u32,
        new: u32,
        flags: u32,
        access: u32,
        share: u16,
    }

    /// The handle that holds the oplock; closing it gives the oplock up.
    pub struct Holder(#[allow(dead_code)] Handle);

    /// Opens `path` with `access` and `share` and requests an oplock of `level` on it.
    pub fn hold(path: &Path, level: u32, access: u32, share: u32) -> io::Result<Holder> {
        let path_w = wide(path);
        // SAFETY: plain CreateFileW call; the handle is owned by `Handle`.
        let handle = Handle(unsafe {
            CreateFileW(
                path_w.as_ptr(),
                access,
                share,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        });
        if !handle.is_valid() {
            return Err(io::Error::last_os_error());
        }
        let input = Input {
            version: 1,
            length: std::mem::size_of::<Input>() as u16,
            level,
            flags: 1,
        };
        // The request stays pending until the oplock breaks or the handle closes, and the system writes to these
        // then; they are leaked so they outlive it whatever the test does.
        // SAFETY: zero is a valid bit pattern for both plain-data structs.
        let output: &'static mut Output = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
        output.version = 1;
        output.length = std::mem::size_of::<Output>() as u16;
        // SAFETY: as above.
        let overlapped: &'static mut OVERLAPPED = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
        // SAFETY: the buffers are valid for their sizes and live for the rest of the process.
        let ok = unsafe {
            DeviceIoControl(
                handle.raw(),
                FSCTL_REQUEST_OPLOCK,
                &input as *const Input as *const c_void,
                std::mem::size_of::<Input>() as u32,
                output as *mut Output as *mut c_void,
                std::mem::size_of::<Output>() as u32,
                null_mut(),
                overlapped,
            )
        };
        // SAFETY: reads the calling thread's last error.
        if ok != 0 || unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(io::Error::other(format!(
                "oplock not granted: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Holder(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_times_count_back_from_windows_own_clock() {
        let now = 134_000_000_000_000_000;
        assert_eq!(ms_before(now, now - 600_000_000), Some(60_000), "100-nanosecond steps");
        assert_eq!(ms_before(now, now + 600_000_000), Some(0), "a clock set back is not a long time ago");
        assert_eq!(ms_before(now, 0), None, "never");
        assert_eq!(session_times(u32::MAX - 1), SessionTimes::default(), "no such session");
    }

    #[test]
    fn a_process_is_ended_only_when_its_image_still_matches() {
        let mut child = std::process::Command::new(system_dir().join("ping.exe"))
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start");
        let pid = child.id();
        let ping = |p: &Path| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("ping.exe"));
        assert!(!kill_process_if(pid, |p| !ping(p)).expect("open"), "another image is left alone");
        assert!(child.try_wait().expect("wait").is_none(), "still running");
        assert!(kill_process_if(pid, ping).expect("open"));
        let status = child.wait().expect("wait");
        assert!(!status.success());
    }

    #[test]
    fn network_counters_are_available() {
        let first = network_totals().expect("interface table");
        assert!(first.packets > 0, "a machine that builds this has used its network");
        let second = network_totals().expect("interface table");
        assert!(second.packets >= first.packets && second.received >= first.received);
    }

    #[test]
    fn account_folders_are_found_without_creating_them() {
        for id in &ACCOUNT_FOLDERS {
            let path = known_folder(id, KF_FLAG_DONT_VERIFY).expect("every account folder has a path");
            assert!(path.is_absolute(), "{}", path.display());
        }
        let programs = known_folder(&FOLDERID_Programs, KF_FLAG_DONT_VERIFY).expect("Start menu programs");
        assert!(programs.ends_with(r"Start Menu\Programs"), "{}", programs.display());
    }

    #[test]
    fn time_zone_is_reported() {
        let tz = time_zone();
        assert!(!tz.name.is_empty());
        assert!((-14 * 60..=14 * 60).contains(&tz.utc_offset_minutes), "{tz:?}");
    }

    #[test]
    fn known_windows_zone_maps_to_iana() {
        let id: Vec<u16> = "Eastern Standard Time".encode_utf16().collect();
        // ICU ships with every supported Windows 10 and 11 build.
        assert_eq!(iana_time_zone(&id).as_deref(), Some("America/New_York"));
        let bogus: Vec<u16> = "Not A Real Zone".encode_utf16().collect();
        assert_eq!(iana_time_zone(&bogus), None);
    }

    #[test]
    fn dpapi_round_trip() {
        let secret = b"kjd_42_not-a-real-key";
        let sealed = protect(secret).expect("protect");
        assert_ne!(sealed.as_slice(), secret.as_slice());
        assert_eq!(unprotect(&sealed).expect("unprotect"), secret);
        assert!(unprotect(b"garbage").is_err());
    }

    #[test]
    fn machine_id_is_present() {
        let id = machine_id().expect("MachineGuid");
        assert!(id.len() >= 32);
    }

    #[test]
    fn sid_strings() {
        assert!(is_sid_string("S-1-5-21-1-2-3-1001"));
        assert!(!is_sid_string("S-1-5-21)(A;;FA;;;WD"));
        assert!(!is_sid_string("BU"));
    }

    #[test]
    fn untrusted_reader_enforces_limits() {
        let dir = std::env::temp_dir().join(format!("kajigger-win-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("a.bin");
        std::fs::write(&file, vec![7u8; 100]).expect("write");
        assert_eq!(read_untrusted_file(&file, 100).expect("read").len(), 100);
        assert!(read_untrusted_file(&file, 99).is_err());
        assert!(read_untrusted_file(&dir, 100).is_err(), "directories are refused");
        let link = dir.join("b.bin");
        if std::fs::hard_link(&file, &link).is_ok() {
            assert!(read_untrusted_file(&file, 100).is_err(), "hard links are refused");
            assert!(read_untrusted_file(&link, 100).is_err(), "hard links are refused");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn whoami_lists_administrators() -> bool {
        let groups = std::process::Command::new(system_dir().join("whoami.exe"))
            .args(["/groups", "/fo", "csv", "/nh"])
            .output()
            .expect("whoami");
        // A filtered (not elevated) administrator lists the group for deny only; the membership is real.
        String::from_utf8_lossy(&groups.stdout).contains("S-1-5-32-544")
    }

    /// Membership as Windows works it out, for real accounts: this one (against `whoami`) and the machine's or
    /// domain's built-in Administrator and Guest.
    #[test]
    fn administrators_membership_is_worked_out_for_real_accounts() {
        assert!(is_administrators_member(SID_ADMINISTRATORS));
        assert!(!is_administrators_member("not a SID"));
        assert!(
            !is_administrators_member("S-1-5-21-1-2-3-424242"),
            "an account that does not exist"
        );
        assert!(!is_administrators_member("S-1-5-32-545"), "the Users group");
        let me = process_token().and_then(|t| token_user_sid(t.raw())).expect("own sid");
        assert_eq!(is_administrators_member(&me), whoami_lists_administrators(), "{me}");
        if let Some((domain, _)) = me.rsplit_once('-').filter(|_| me.starts_with("S-1-5-21-")) {
            assert!(!is_administrators_member(&format!("{domain}-501")), "Guest");
            assert!(is_administrators_member(&format!("{domain}-500")), "Administrator");
        }
    }

    /// An owner who is a member of Administrators passes, rules for that owner pass with it, and nothing else does.
    #[test]
    fn an_owner_in_the_administrators_group_is_trusted_and_nobody_else_more() {
        let dir = scratch_dir("owner");
        let path = dir.join("python.exe");
        std::fs::write(&path, b"MZ").expect("write");
        make_own(&path).expect("owner");
        let me = process_token().and_then(|t| token_user_sid(t.raw())).expect("own sid");
        let protect = |extra: &str| {
            let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me}){extra}");
            set_dacl(&open_for_security(&path, false).expect("open"), &sddl).expect("dacl");
            open_component(&path).expect("open").0
        };
        // The file belongs to this account, with full rights for it.
        let file = protect("");
        assert_eq!(untrusted_writer(&file, FILE_CHANGES, &mut |_| true).expect("acl"), None);
        // An owner that is not a member, or whose membership cannot be worked out, is refused as before.
        let refused = untrusted_writer(&file, FILE_CHANGES, &mut |_| false).expect("acl");
        assert!(refused.is_some_and(|who| who.contains("its owner")));
        // The real lookup agrees with what Windows lists for this account.
        let real = untrusted_writer(&file, FILE_CHANGES, &mut |sid| is_administrators_member(sid)).expect("acl");
        assert_eq!(real.is_none(), whoami_lists_administrators(), "{real:?}");
        // Anyone else who may change it is still refused, a group of users or another administrator's own account.
        drop(file);
        let file = protect("(A;;0x1301bf;;;BU)");
        let who = untrusted_writer(&file, FILE_CHANGES, &mut |_| true).expect("acl");
        assert!(who.is_some_and(|who| who.contains("Users")));
        drop(file);
        // The other administrator is the built-in Administrator. Where the tests run as that account, it is an
        // account made up in the same domain instead: a rule need not name an account that exists.
        let (other, ending) = match me.strip_suffix("-500") {
            Some(domain) => (format!("{domain}-424242"), "-424242"),
            None => ("LA".to_string(), "-500"),
        };
        let file = protect(&format!("(A;;FA;;;{other})"));
        let who = untrusted_writer(&file, FILE_CHANGES, &mut |_| true).expect("acl");
        assert!(
            who.is_some_and(|who| who.ends_with(ending)),
            "only the owner's own rules pass"
        );
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A user who holds an oplock and never lets go stalls a plain open for as long as they like; this open gives up
    /// after its patience, and works as soon as nobody holds the file.
    #[test]
    fn an_oplock_holder_cannot_stall_an_open() {
        use test_oplock::{hold, HANDLE as H, READ as R, WRITE as W};
        let dir = scratch_dir("oplock");
        let path = dir.join("request.json");
        std::fs::write(&path, b"{}").expect("write");
        let patient = |share| NoWaitOpen {
            access: GENERIC_READ,
            share,
            folders: false,
            as_itself: true,
            patience: std::time::Duration::from_millis(300),
        };
        let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let rw = GENERIC_READ | 0x4000_0000;
        // Read-write-handle (any other open must wait for the write part), and read-handle on a handle that writes
        // (an open that does not share writing must wait for the handle part).
        for (level, access) in [(R | W | H, rw), (R | H, rw)] {
            let holder = hold(&path, level, access, all).expect("oplock");
            let plain_path = path.clone();
            // The open `read_untrusted_file` made before: read access, shared for reading only.
            let plain = std::thread::spawn(move || {
                use std::os::windows::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(plain_path)
                    .map(drop)
            });
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert!(!plain.is_finished(), "level {level}: a plain open waits for the holder");
            let started = std::time::Instant::now();
            let err = open_without_waiting(&path, patient(FILE_SHARE_READ)).expect_err("held");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "level {level}: {err}");
            let err = read_untrusted_file(&path, 1024).expect_err("held");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "level {level}: {err}");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(3),
                "{:?}",
                started.elapsed()
            );
            drop(holder);
            let freed = std::time::Instant::now();
            while !plain.is_finished() && freed.elapsed() < std::time::Duration::from_secs(5) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(plain.is_finished(), "the plain open goes on once the holder lets go");
            let _ = plain.join();
            open_without_waiting(&path, patient(FILE_SHARE_READ)).expect("nobody holds it");
        }
        // A read oplock never makes anyone wait, so it costs nothing.
        let holder = hold(&path, R, GENERIC_READ, all).expect("oplock");
        assert_eq!(read_untrusted_file(&path, 1024).expect("read"), b"{}");
        drop(holder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What an open with each kind of access does while someone holds a read-write-handle oplock and never lets go:
    /// attributes and the access rules can be read at once, while data access (and changing the rules) waits.
    #[test]
    fn only_data_and_rule_changes_wait_for_an_oplock_holder() {
        use test_oplock::{hold, HANDLE as H, READ as R, WRITE as W};
        let dir = scratch_dir("waits");
        let path = dir.join("ITKJ-Remote.exe");
        std::fs::write(&path, b"MZ").expect("write");
        let before = file_identity(&path).expect("identity");
        for (access, waits) in [
            (READ_ATTRIBUTES, false),
            (READ_CONTROL | READ_ATTRIBUTES, false),
            (GENERIC_READ, true),
            (READ_CONTROL | WRITE_DAC, true),
        ] {
            let holder = hold(&path, R | W | H, GENERIC_READ | 0x4000_0000, 0x7).expect("oplock");
            let opened = path.clone();
            let open = std::thread::spawn(move || {
                let name = wide(&opened);
                // SAFETY: plain CreateFileW call; the handle is closed by `Handle`.
                Handle(unsafe { CreateFileW(name.as_ptr(), access, 0x7, null(), OPEN_EXISTING, 0, null_mut()) })
                    .is_valid()
            });
            std::thread::sleep(std::time::Duration::from_millis(400));
            assert_eq!(!open.is_finished(), waits, "access {access:#x}");
            if !waits {
                // `file_identity` (used on ITKJ Remote's program, which any user can read) is one of these.
                let started = std::time::Instant::now();
                assert_eq!(file_identity(&path).expect("identity"), before);
                assert!(started.elapsed() < std::time::Duration::from_secs(1));
            }
            drop(holder);
            let _ = open.join();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opens_that_cannot_be_made_plain_are_refused() {
        for bad in [
            r"\\server\share\x",
            r"relative\x",
            r"C:\a\..\b",
            r"C:\a/b",
            r"\\.\C:\x",
            // Win32 opens `C:\a\b` and `C:\dir\app.exe` for these, the NT name would not: the open here and a later
            // Win32 use of the same text would name different files.
            r"C:\a\b.",
            r"C:\a\b ",
            r"C:\dir.\app.exe",
            r"C:\dir \app.exe",
            r"C:\a\\b",
            r"C:\a\",
        ] {
            assert!(nt_name(Path::new(bad)).is_err(), "{bad}");
        }
        let name = nt_name(Path::new(r"\\?\C:\Windows\x")).expect("verbatim");
        assert_eq!(String::from_utf16_lossy(&name), r"\??\C:\Windows\x");
        let name = nt_name(Path::new(r"C:\Program Files\App 2\app.v1.exe")).expect("dots and spaces inside names");
        assert_eq!(
            String::from_utf16_lossy(&name),
            r"\??\C:\Program Files\App 2\app.v1.exe"
        );
        assert!(nt_name(Path::new(r"C:\")).is_ok(), "the drive's root");
        assert!(on_fixed_drive(&system_dir()));
        assert!(!on_fixed_drive(Path::new(r"\\server\share\x")));
        assert!(!on_fixed_drive(Path::new(r"B:\x")), "an unassigned letter");
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-{tag}-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn programs_that_ship_with_windows_are_trusted() {
        let cmd = system_dir().join("cmd.exe");
        let resolved = trusted_program_path(&cmd).expect("System32 is administrators only");
        assert!(resolved.eq_ignore_ascii_case_path(&cmd), "{}", resolved.display());
        assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
        check_trusted_folder(&system_dir()).expect("System32 is administrators only");
    }

    #[test]
    fn programs_a_user_can_replace_are_refused() {
        // A folder every user may add files to, as a planted program's folder is. (The test account may itself be
        // an administrator, whose own files now pass; the Users rule is what must be refused.)
        let dir = scratch_dir("planted");
        let me = process_token().and_then(|t| token_user_sid(t.raw())).expect("own sid");
        set_dacl(
            &open_for_security(&dir, true).expect("open"),
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;BU)"),
        )
        .expect("dacl");
        let exe = dir.join("choco.exe");
        std::fs::copy(system_dir().join("whoami.exe"), &exe).expect("copy");
        let err = trusted_program_path(&exe).expect_err("a user-owned program must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not an administrator"), "{err}");
        assert!(check_trusted_folder(&dir).is_err());
        assert!(trusted_program_path(&dir.join("missing.exe")).is_err());
        assert!(trusted_program_path(&dir).is_err(), "a folder is not a program");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every file and folder directly in a folder is judged on its own owner and rules, whatever the folder's rules
    /// are: an item that was there first keeps its own when an installer closes the folder around it.
    #[test]
    fn an_entry_a_user_can_change_is_found_in_a_closed_folder() {
        // With icacls, which an ordinary user may run on their own files: this test needs no elevation.
        let icacls = |path: &Path, args: &[&str]| {
            let out = std::process::Command::new(system_dir().join("icacls.exe"))
                .arg(path)
                .args(args)
                .output()
                .expect("icacls");
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        };
        let me = process_token().and_then(|t| token_user_sid(t.raw())).expect("own sid");
        let own = format!("*{me}:(OI)(CI)F");
        // The test's own files pass when its account is an administrator, and never when it is an ordinary user.
        let owner_passes = is_administrators_member(&me);
        for planted in ["choco.exe.config", "extensions"] {
            let dir = scratch_dir("entries");
            let closed = [
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                &own,
            ];
            icacls(&dir, &closed);
            // Every entry belongs to the test's account, also where that account is an elevated administrator.
            std::fs::create_dir(dir.join("helpers")).expect("mkdir");
            make_own(&dir.join("helpers")).expect("owner");
            std::fs::write(dir.join("LICENSE.txt"), b"x").expect("write");
            make_own(&dir.join("LICENSE.txt")).expect("owner");
            let before = check_folder_entries(&dir);
            assert_eq!(before.is_ok(), owner_passes, "{before:?}");

            let item = dir.join(planted);
            if planted.contains('.') {
                std::fs::write(&item, b"x").expect("write");
                make_own(&item).expect("owner");
                icacls(&item, &["/grant", "*S-1-5-32-545:M"]);
            } else {
                std::fs::create_dir(&item).expect("mkdir");
                make_own(&item).expect("owner");
                icacls(&item, &["/grant", "*S-1-5-32-545:(OI)(CI)M"]);
            }
            let err = check_folder_entries(&dir).expect_err("an item every user may change");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            assert!(err.to_string().contains("not an administrator"), "{err}");
            if owner_passes {
                assert!(err.to_string().contains(planted), "{err}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn the_entries_of_a_windows_folder_pass() {
        let dir = system_dir().join(r"WindowsPowerShell\v1.0");
        check_trusted_folder(&dir).expect("administrators only");
        check_folder_entries(&dir).expect("nothing in it belongs to a user");
    }

    /// `C:\Documents and Settings` is a junction to `C:\Users` on every Windows since Vista. A check that followed it
    /// would judge `C:\Users` instead, which is what a user who swaps their own folder for a junction relies on.
    #[test]
    fn a_junction_in_the_checked_path_is_refused_not_followed() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let junction = PathBuf::from(format!(r"{drive}\Documents and Settings"));
        if !junction.exists() {
            return;
        }
        let err = check_chain(&junction.join("Default"), FOLDER_CHANGES, true).expect_err("junction");
        assert!(err.to_string().contains("link or junction"), "{err}");
        let err = check_trusted_folder(&junction).expect_err("a folder that leads elsewhere");
        assert!(err.to_string().contains("leads somewhere else"), "{err}");
        // The folder it points to, by its own name, is judged on its own rules.
        let real = check_chain(&PathBuf::from(format!(r"{drive}\Users")), FOLDER_CHANGES, true);
        assert!(real.is_ok() || !real.unwrap_err().to_string().contains("link or junction"));
    }

    /// Any user may open a folder they can read and share nothing; the check must still be able to look at it.
    #[test]
    fn a_folder_someone_holds_exclusively_can_still_be_judged() {
        let dir = scratch_dir("exclusive");
        let path_w = wide(&dir);
        // SAFETY: plain CreateFileW call; the handle is closed by `Handle`.
        let held = Handle(unsafe {
            CreateFileW(
                path_w.as_ptr(),
                0x1, // list the folder
                0,   // share nothing
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        });
        assert!(held.is_valid(), "{}", io::Error::last_os_error());
        let (file, info) = open_component(&dir).expect("opened while someone else holds it");
        assert!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0);
        assert!(untrusted_writer(&file, FOLDER_CHANGES, &mut |_| false).is_ok());
        drop((file, held));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A program Windows stores compressed (`compact /exe`, Compact OS) is a reparse point on disk, but the overlay
    /// filter does not show it as one, so the check does not take it for a link.
    #[test]
    fn a_compressed_program_is_not_taken_for_a_link() {
        let dir = scratch_dir("compressed");
        let exe = dir.join("tool.exe");
        std::fs::write(&exe, vec![b'x'; 256 * 1024]).expect("write");
        let compacted = std::process::Command::new(system_dir().join("compact.exe"))
            .args(["/c", "/exe:xpress4k"])
            .arg(&exe)
            .output();
        if compacted.is_ok_and(|o| o.status.success()) {
            let (_file, info) = open_component(&exe).expect("open");
            assert_eq!(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT, 0);
            let err = check_chain(&exe, FILE_CHANGES, false).expect_err("user-owned");
            assert!(!err.to_string().contains("link or junction"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The owner `restrict_dir` sets is the token's default owner (Administrators in an elevated run, after
    /// `core::ownership::administrators_own_new_files`), not necessarily the account.
    #[test]
    fn restricted_folders_get_the_default_owner() {
        let dir = scratch_dir("owner");
        restrict_dir(&dir, DirAcl::Private).expect("restrict");
        let token = process_token().expect("token");
        let buffer = token_information(token.raw(), TokenOwner).expect("owner");
        // SAFETY: `buffer` holds a TOKEN_OWNER whose SID points into it.
        let expected = unsafe { sid_to_string((*(buffer.as_ptr() as *const TOKEN_OWNER)).Owner) }.expect("sid");
        assert_eq!(file_owner_sid(&dir).expect("owner"), expected);
        // The owner may always change the rules: give this account access back so the folder can be removed.
        let path_w = wide(&dir);
        // SAFETY: plain CreateFileW call; the handle is owned by `File` below.
        let raw = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            // SAFETY: `raw` is a valid handle that `File` now owns.
            let handle = unsafe { std::fs::File::from_raw_handle(raw as _) };
            let me = token_user_sid(token.raw()).expect("sid");
            let _ = set_dacl(&handle, &format!("D:P(A;OICI;FA;;;{me})"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn programs_on_other_drive_types_are_refused() {
        // Not a fixed drive in any test machine: an unassigned letter has drive type "no root directory".
        let err = check_chain(Path::new(r"B:\tools\python.exe"), FILE_CHANGES, false).expect_err("not fixed");
        assert!(err.to_string().contains("fixed local drive"), "{err}");
    }

    #[test]
    fn verbatim_paths_are_made_plain() {
        assert_eq!(
            plain_drive_path(Path::new(r"\\?\C:\Windows\cmd.exe")),
            Some(PathBuf::from(r"C:\Windows\cmd.exe"))
        );
        assert_eq!(plain_drive_path(Path::new(r"\\?\UNC\server\share\x.exe")), None);
        assert_eq!(plain_drive_path(Path::new(r"\\server\share\x.exe")), None);
    }

    #[test]
    fn permissions_are_never_applied_through_a_junction() {
        let dir = scratch_dir("junction");
        let target = dir.join("target");
        std::fs::create_dir_all(&target).expect("mkdir");
        let link = dir.join("link");
        let made = std::process::Command::new(system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));
        let err = restrict_dir(&link, DirAcl::UserDropbox).expect_err("a junction must be refused");
        assert!(err.to_string().contains("link or junction"), "{err}");
        // The target keeps the rules it inherited.
        let owner = file_owner_sid(&target).expect("owner");
        assert!(
            untrusted_writer(&open_component(&target).expect("open").0, FOLDER_CHANGES, &mut |_| {
                false
            })
            .expect("acl")
            .is_some(),
            "{owner}"
        );
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_permissions_refuse_second_names() {
        let dir = scratch_dir("grant");
        let file = dir.join("result.json");
        std::fs::write(&file, b"{}").expect("write");
        let me = process_token().and_then(|t| token_user_sid(t.raw())).expect("own sid");
        std::fs::hard_link(&file, dir.join("other.json")).expect("hard link");
        let err = grant_file_to_sid(&file, &me, true).expect_err("a file with two names must be refused");
        assert!(err.to_string().contains("more than one name"), "{err}");
        std::fs::remove_file(dir.join("other.json")).expect("unlink");
        grant_file_to_sid(&file, &me, true).expect("one name is fine");
        assert!(grant_file_to_sid(&dir, &me, true).is_err(), "a folder is not a file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    trait EqIgnoreCase {
        fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool;
    }
    impl EqIgnoreCase for PathBuf {
        fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool {
            self.to_string_lossy().eq_ignore_ascii_case(&other.to_string_lossy())
        }
    }

    #[test]
    fn oem_decoding_handles_ascii() {
        assert_eq!(decode_oem(b"hello"), "hello");
        assert_eq!(decode_oem(b""), "");
    }

    #[test]
    fn owner_of_own_file() {
        let file = std::env::temp_dir().join(format!("kajigger-owner-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&file, b"x").expect("write");
        let sid = file_owner_sid(&file).expect("owner");
        assert!(is_sid_string(&sid), "{sid}");
        let _ = std::fs::remove_file(&file);
    }
}
