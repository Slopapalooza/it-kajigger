//! Files, folders, access rules, DPAPI, and well-known locations.
//!
//! OWNER: platform subagent C. Signatures are the interface the rest of the broker codes against; keep them.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE,
    SDDL_REVISION_1, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation, TokenOwner, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileDispositionInfo, FileDispositionInfoEx, GetFileInformationByHandle, LockFileEx,
    MoveFileExW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, CREATE_NEW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
    WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use super::{err, from_wide, from_wide_ptr, wide, Handle};

/// The data folder and its subfolders: SYSTEM and Administrators full control, nothing for anyone else, not
/// inherited from the parent.
pub const SDDL_PRIVATE_DIR: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// A file only SYSTEM may read or write (the broker key, D3).
pub const SDDL_SYSTEM_ONLY_FILE: &str = "D:P(A;;FA;;;SY)";
/// A file SYSTEM and Administrators may read and write.
pub const SDDL_PRIVATE_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// The program folder: SYSTEM and Administrators full control, Users read and execute.
pub const SDDL_PROGRAM_DIR: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// A file in the program folder: the same rules, not inherited.
pub const SDDL_PROGRAM_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
/// The broker program: SYSTEM and Administrators full control, LocalService read and execute, nothing for users (so
/// none can hold it open to stop an update). LocalService is there for the native route's process watch, whose canary
/// is this program created by a thread acting as LocalService: Windows opens the image as that thread's user, and
/// without this entry every canary fails with "Access is denied" and the route refuses every prompt. The agent sets
/// the same rules when it places the file (`seal` in its `jit/windows.rs`): change both together.
pub const SDDL_BROKER_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;LS)";

/// Read and execute (`FILE_GENERIC_READ | FILE_EXECUTE`).
const READ_EXECUTE: u32 = 0x1200a9;

// ------------------------------------------------------------------ shared helpers (also used by `pipe`)

/// A self-relative security descriptor made from SDDL, freed with `LocalFree` on drop.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is immutable after creation and only read by Win32 calls, which may happen on any thread.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above; nothing writes to it after creation.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<SecurityDescriptor> {
        let sddl_w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl_w` is NUL-terminated; `sd` receives a LocalAlloc buffer owned by the returned value.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }

    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub(crate) fn ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// `SECURITY_ATTRIBUTES` pointing at this descriptor (not inheritable). Valid while `self` lives.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    /// The DACL inside the descriptor (an SDDL that names one always has one).
    fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = null_mut();
        // SAFETY: the descriptor is valid; the DACL pointer points into it and lives as long as `self`.
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(err("the access rules have no DACL"));
        }
        Ok(dacl)
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW and freed exactly once.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// `S-1-...` text of a SID.
///
/// # Safety
/// `sid` must point to a valid SID for the duration of the call.
pub(crate) unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut text) == 0 {
        return Err(io::Error::last_os_error());
    }
    let s = from_wide_ptr(text);
    LocalFree(text as *mut c_void);
    Ok(s)
}

/// A binary SID from its text form, freed with `LocalFree` on drop.
pub(crate) struct OwnedSid(PSID);

impl OwnedSid {
    pub(crate) fn parse(sid: &str) -> io::Result<OwnedSid> {
        if !crate::util::is_sid(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
        }
        let w = wide(sid);
        let mut p: PSID = null_mut();
        // SAFETY: `w` is NUL-terminated; `p` receives a LocalAlloc SID owned by the returned value.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedSid(p))
    }

    pub(crate) fn ptr(&self) -> PSID {
        self.0
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW and freed exactly once.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// One variable-size piece of token information (`TokenUser`, `TokenGroups`, ...), in a buffer aligned for its
/// struct (u64 storage).
pub(crate) fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: the first call only asks for the required size.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1 << 20 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes and aligned for any token information struct.
    if unsafe { GetTokenInformation(token, class, buffer.as_mut_ptr() as *mut c_void, needed, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// One fixed-size piece of token information (`TokenElevation`, `TokenSessionId`, `TokenStatistics`).
pub(crate) fn token_fixed<T: Copy>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut returned = 0u32;
    // SAFETY: the buffer is exactly one `T`, which the caller chose to match `class`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            class,
            value.as_mut_ptr() as *mut c_void,
            std::mem::size_of::<T>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zero-initialized and filled in by the call; the token structs are plain data.
    Ok(unsafe { value.assume_init() })
}

/// This process's token (`TOKEN_QUERY`).
pub(crate) fn process_token() -> io::Result<Handle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is owned by `Handle` below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(token))
}

/// The SID of the user a token belongs to.
#[allow(dead_code)] // Used by lab tests or kept for later callers.
pub(crate) fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let buffer = token_information(token, TokenUser)?;
    // SAFETY: `buffer` holds a TOKEN_USER whose SID points into the same buffer.
    unsafe { sid_to_string((*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid) }
}

// ------------------------------------------------------------------ DPAPI

fn dpapi(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let len = u32::try_from(data.len()).map_err(|_| err("data too large"))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: `input` points at `data` for the duration of the call; `output` receives a LocalAlloc buffer that is
    // copied and freed below.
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
    let out = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let result = out.to_vec();
    // SAFETY: the buffer was allocated by DPAPI with LocalAlloc. A decrypted secret is wiped before it is freed.
    unsafe {
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData as *mut c_void);
    }
    Ok(result)
}

/// Encrypts with DPAPI in machine scope (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`).
pub fn dpapi_protect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, true)
}

/// Decrypts a DPAPI blob. The returned buffer holds a secret: the caller zeroizes it.
pub fn dpapi_unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, false)
}

// ------------------------------------------------------------------ opening without following links

/// What [`open_no_follow`] expects to find.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    File,
    Dir,
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    Either,
}

/// Opens `path` itself (never a link's target, `FILE_FLAG_OPEN_REPARSE_POINT`), refuses a reparse point and, for a
/// file, more than one name. Returns the file and whether it is a folder.
fn open_no_follow(path: &Path, access: u32, expect: Expect) -> io::Result<(File, bool)> {
    let path_w = long_wide(path)?;
    // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `File` below.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            access,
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
    let file = unsafe { File::from_raw_handle(handle as _) };
    let info = file_info(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(err(format!("{} is a link or junction; it is not used", path.display())));
    }
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    match expect {
        Expect::Dir if !is_dir => return Err(err(format!("{} is not a folder", path.display()))),
        Expect::File if is_dir => return Err(err(format!("{} is not a file", path.display()))),
        _ => {}
    }
    if !is_dir && info.nNumberOfLinks != 1 {
        return Err(err(format!("{} has more than one name", path.display())));
    }
    Ok((file, is_dir))
}

fn file_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// Replaces the DACL of an open object (protected from inheritance).
fn apply_dacl(file: &File, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let dacl = sd.dacl()?;
    // SAFETY: the handle is open with WRITE_DAC; the DACL lives inside `sd`, which outlives the call.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Makes this process's default owner (`TokenOwner`: SYSTEM for the services) the owner of an open object.
fn take_ownership(file: &File) -> io::Result<()> {
    let token = process_token()?;
    let buffer = token_information(token.raw(), TokenOwner)?;
    // SAFETY: `buffer` holds a TOKEN_OWNER whose SID points into the same buffer, which outlives the call.
    let status = unsafe {
        let owner = &*(buffer.as_ptr() as *const TOKEN_OWNER);
        SetSecurityInfo(
            file.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner.Owner,
            null_mut(),
            null(),
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

// ------------------------------------------------------------------ public file functions

/// Creates `path` as a folder when missing (its parent must exist), refuses it when it is a junction or link (the
/// link itself is never followed), replaces its DACL with `sddl` (protected), and makes this process's default
/// owner (SYSTEM for the services) its owner. All by handle, opened without following links.
pub fn ensure_private_dir(path: &Path, sddl: &str) -> io::Result<()> {
    // Created with the final rules, so it is never open under the parent's rules even for a moment.
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.attributes();
    let path_w = long_wide(path)?;
    // SAFETY: NUL-terminated path; `sa` points at `sd`, which outlives the call.
    if unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) } == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(e);
        }
    }
    let (dir, _) = open_no_follow(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER, Expect::Dir)?;
    apply_dacl(&dir, sddl)?;
    take_ownership(&dir)
}

/// Makes this process (SYSTEM) the owner of an existing folder and replaces its DACL with `sddl` (protected), by
/// handle, without following a link (a link is refused). Only the folder itself changes: the DACL is set with
/// `SetKernelObjectSecurity`, which never propagates to what is inside (a hard link there could name a file
/// elsewhere). Needs `SeTakeOwnershipPrivilege` or `SeRestorePrivilege` enabled when the current DACL does not grant
/// `WRITE_OWNER` and `WRITE_DAC`.
pub fn lock_down_dir(path: &Path, sddl: &str) -> io::Result<()> {
    let (dir, _) = open_no_follow(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER, Expect::Dir)?;
    // Owner and DACL in one call that never touches anything inside (SetSecurityInfo, even for the owner alone,
    // rewrites the inherited entries of what is inside).
    let token = process_token()?;
    let owner = {
        let buffer = token_information(token.raw(), TokenOwner)?;
        // SAFETY: `buffer` holds a TOKEN_OWNER whose SID points into the same buffer, alive here.
        unsafe { sid_to_string((*(buffer.as_ptr() as *const TOKEN_OWNER)).Owner)? }
    };
    let dacl = sddl.strip_prefix("D:").ok_or_else(|| err("the rules must be a DACL"))?;
    let sd = SecurityDescriptor::from_sddl(&format!("O:{owner}D:{dacl}"))?;
    // SAFETY: the handle is open with WRITE_DAC and WRITE_OWNER; `sd` is valid and outlives the call.
    let ok = unsafe {
        windows_sys::Win32::Security::SetKernelObjectSecurity(
            dir.as_raw_handle() as HANDLE,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.ptr(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Renames a folder to `to` on the same volume (`MoveFileExW` without replacing: fails when `to` exists).
pub fn move_dir(from: &Path, to: &Path) -> io::Result<()> {
    let from_w = long_wide(from)?;
    let to_w = long_wide(to)?;
    // SAFETY: both paths are NUL-terminated.
    if unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Writes `data` to `path` atomically: a new temporary file in the same folder created with the security
/// descriptor `sddl` (so the content is never readable under weaker rules), written, flushed
/// (`FlushFileBuffers`), then moved over `path` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`.
pub fn write_file_atomic(path: &Path, data: &[u8], sddl: &str) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| err("the path has no folder"))?;
    let name = path.file_name().ok_or_else(|| err("the path has no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", crate::util::new_uuid()));
    let tmp = dir.join(tmp_name);

    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.attributes();
    let tmp_w = long_wide(&tmp)?;
    // SAFETY: NUL-terminated path; `sa` points at `sd`, which outlives the call; the handle is owned by `File`.
    let handle = unsafe {
        CreateFileW(
            tmp_w.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle that `File` now owns.
    let mut file = unsafe { File::from_raw_handle(handle as _) };
    let written = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| replace_file(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Moves `from` over `to` (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`).
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    let from_w = long_wide(from)?;
    let to_w = long_wide(to)?;
    // SAFETY: both paths are NUL-terminated.
    if unsafe {
        MoveFileExW(
            from_w.as_ptr(),
            to_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replaces the DACL of an existing file or folder (protected), by handle. Refuses a reparse point and a file with
/// more than one name.
pub fn set_dacl(path: &Path, sddl: &str) -> io::Result<()> {
    let (file, _) = open_no_follow(path, READ_CONTROL | WRITE_DAC, Expect::Either)?;
    apply_dacl(&file, sddl)
}

/// The owner SID (`S-1-...`) of a file or folder, opened without following links.
pub fn owner_sid(path: &Path) -> io::Result<String> {
    let path_w = long_wide(path)?;
    // SAFETY: plain CreateFileW call; the handle is owned by `Handle`.
    let handle = Handle::checked(unsafe {
        CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    })?;
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `owner` points into `sd`, which is freed after the SID is converted.
    unsafe {
        let status = GetSecurityInfo(
            handle.raw(),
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

/// Whether `path` itself (not its target) is a reparse point. `Ok(false)` when it does not exist.
pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0),
        Err(e) if is_not_found(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn is_not_found(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || matches!(e.raw_os_error(), Some(c) if c == ERROR_FILE_NOT_FOUND as i32 || c == ERROR_PATH_NOT_FOUND as i32)
}

/// Removes a folder tree without ever following a link: a junction or symbolic link inside is removed as a link,
/// never descended into. `Ok(())` when `path` does not exist.
///
/// Every entry is opened as itself (`FILE_FLAG_OPEN_REPARSE_POINT`) with `DELETE` access and without sharing
/// delete access, so while a folder is being emptied nobody can rename it and put a junction in its place; it is
/// then deleted through that same handle. Paths are extended-length (`\\?\`, see [`long_path`]), so entries
/// deeper than 260 characters are removed like any other. An entry the walk listed that then cannot be found is an
/// error (only a missing `path` itself is fine), so nothing is ever skipped silently.
pub fn remove_tree_no_follow(path: &Path) -> io::Result<()> {
    remove_entry(&long_path(path)?, 0)
}

fn remove_entry(path: &Path, depth: u32) -> io::Result<()> {
    if depth > 256 {
        return Err(err("the folder tree is too deep"));
    }
    let path_w = wide(path);
    // SAFETY: plain CreateFileW call; the handle is owned by `Handle`.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let e = io::Error::last_os_error();
        return match (depth, is_not_found(&e)) {
            (0, true) => Ok(()),
            (_, true) => Err(err(format!(
                "{} was listed but could not be opened ({e})",
                shown_path(path)
            ))),
            _ => Err(super::token::context(
                &format!("{} could not be opened", shown_path(path)),
                e,
            )),
        };
    }
    // SAFETY: a valid handle that `File` now owns.
    let file = unsafe { File::from_raw_handle(handle as _) };
    let info = file_info(&file)?;
    let is_link = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_dir && !is_link {
        // The folder is pinned by `file` (no one else may rename or delete it), so its entries are the ones inside it.
        for name in list_dir(path, &file)? {
            remove_entry(&path.join(name), depth + 1)?;
        }
    }
    delete_by_handle(&file).map_err(|e| super::token::context(&format!("{} could not be deleted", shown_path(path)), e))
}

/// The names in the folder `pinned` holds open (`.` and `..` left out), read through a second handle opened with
/// backup semantics (so the folder's own rules never hide its entries from SYSTEM) and checked to be the same folder.
fn list_dir(path: &Path, pinned: &File) -> io::Result<Vec<std::ffi::OsString>> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
    use windows_sys::Win32::Storage::FileSystem::{
        FileFullDirectoryInfo, GetFileInformationByHandleEx, FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY,
    };
    let path_w = wide(path);
    // SAFETY: plain CreateFileW call; the handle is owned by `File` below.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let e = io::Error::last_os_error();
        return Err(super::token::context(
            &format!("{} could not be listed", shown_path(path)),
            e,
        ));
    }
    // SAFETY: a valid handle that `File` now owns.
    let lister = unsafe { File::from_raw_handle(handle as _) };
    let (a, b) = (file_info(pinned)?, file_info(&lister)?);
    if (a.dwVolumeSerialNumber, a.nFileIndexHigh, a.nFileIndexLow)
        != (b.dwVolumeSerialNumber, b.nFileIndexHigh, b.nFileIndexLow)
    {
        return Err(err(format!("{} changed while it was being removed", shown_path(path))));
    }
    let name_at = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
    let mut buf = vec![0u64; 8192];
    let bytes = buf.len() * 8;
    let mut names = Vec::new();
    loop {
        // SAFETY: `buf` is a writable, 8-byte aligned buffer of `bytes` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                lister.as_raw_handle() as HANDLE,
                FileFullDirectoryInfo,
                buf.as_mut_ptr() as *mut c_void,
                bytes as u32,
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Ok(names);
            }
            return Err(super::token::context(
                &format!("{} could not be listed", shown_path(path)),
                e,
            ));
        }
        let base = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        loop {
            if offset + name_at > bytes {
                return Err(err("a folder listing was malformed"));
            }
            // SAFETY: the entry header lies inside `buf` (checked above); read unaligned to be safe.
            let info: FILE_FULL_DIR_INFO = unsafe { std::ptr::read_unaligned(base.add(offset) as *const _) };
            let len = info.FileNameLength as usize;
            if offset + name_at + len > bytes || !len.is_multiple_of(2) {
                return Err(err("a folder listing was malformed"));
            }
            let mut name = vec![0u16; len / 2];
            // SAFETY: the name lies inside `buf` (checked above); copied byte for byte.
            unsafe {
                std::ptr::copy_nonoverlapping(base.add(offset + name_at), name.as_mut_ptr() as *mut u8, len);
            }
            let dot = u16::from(b'.');
            if !(name == [dot] || name == [dot, dot]) && !name.is_empty() {
                names.push(std::ffi::OsString::from_wide(&name));
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
}

/// A path for an error message: without the `\\?\` prefix, at most its last 160 characters.
fn shown_path(path: &Path) -> String {
    let text = path.display().to_string();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let chars: Vec<char> = text.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(160)..].iter().collect();
    let shown = if chars.len() > 160 { format!("...{tail}") } else { tail };
    crate::util::clean_text_max(&shown, 200)
}

/// `path` as an absolute extended-length path (`\\?\C:\...` or `\\?\UNC\server\share\...`): normalized first
/// (`GetFullPathNameW`: `.`, `..`, and `/` resolved), so Windows takes it as it is and allows up to 32,767
/// characters instead of 260. A path that already starts with `\\?\` or `\\.\` is returned unchanged.
pub fn long_path(path: &Path) -> io::Result<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
    let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
    if is_device_or_verbatim(&raw) {
        return Ok(path.to_path_buf());
    }
    let src = wide(path);
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `src` is NUL-terminated; `buf` has the length passed.
        let n = unsafe { GetFullPathNameW(src.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut()) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            buf.truncate(n);
            break;
        }
        if n > 32_768 {
            return Err(err("the path is too long"));
        }
        buf = vec![0u16; n];
    }
    let long = verbatim_of_full(&buf)
        .ok_or_else(|| err(format!("{} is not an absolute local or UNC path", path.display())))?;
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&long)))
}

/// `long_path` as a NUL-terminated wide string.
fn long_wide(path: &Path) -> io::Result<Vec<u16>> {
    Ok(wide(&long_path(path)?))
}

fn is_device_or_verbatim(w: &[u16]) -> bool {
    let prefix = |p: &str| w.len() >= 4 && w[..4].iter().copied().eq(p.encode_utf16());
    prefix(r"\\?\") || prefix(r"\\.\") || prefix(r"\??\")
}

/// The extended-length form of a full path (pure): `C:\x` -> `\\?\C:\x`, `\\server\share\x` ->
/// `\\?\UNC\server\share\x`; `None` for anything else.
fn verbatim_of_full(full: &[u16]) -> Option<Vec<u16>> {
    let bs = u16::from(b'\\');
    if is_device_or_verbatim(full) {
        return Some(full.to_vec());
    }
    if full.len() >= 3 && full[0] == bs && full[1] == bs && full[2] != bs {
        let mut out: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
        out.extend_from_slice(&full[2..]);
        return Some(out);
    }
    let drive = full
        .first()
        .is_some_and(|c| (*c < 128) && (*c as u8).is_ascii_alphabetic());
    if full.len() >= 3 && drive && full[1] == u16::from(b':') && full[2] == bs {
        let mut out: Vec<u16> = r"\\?\".encode_utf16().collect();
        out.extend_from_slice(full);
        return Some(out);
    }
    None
}

fn delete_by_handle(file: &File) -> io::Result<()> {
    const FLAG_DELETE: u32 = 0x1;
    const FLAG_POSIX_SEMANTICS: u32 = 0x2;
    const FLAG_IGNORE_READONLY_ATTRIBUTE: u32 = 0x10;
    let handle = file.as_raw_handle() as HANDLE;
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FLAG_DELETE | FLAG_POSIX_SEMANTICS | FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: the buffer is one FILE_DISPOSITION_INFO_EX matching the class.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            &ex as *const _ as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    // File systems without the extended class (FAT): the classic disposition.
    let classic = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the buffer is one FILE_DISPOSITION_INFO matching the class.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            &classic as *const _ as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A whole-file lock (`LockFileEx`) held until dropped.
pub struct FileLock {
    #[allow(dead_code)]
    pub(crate) file: File,
}

/// Opens (creating when missing, `SDDL_PRIVATE_FILE`) and locks `path`. `exclusive` takes a write lock, otherwise a
/// shared one; `wait` false fails at once with `WouldBlock` when someone else holds a conflicting lock.
pub fn lock_file(path: &Path, exclusive: bool, wait: bool) -> io::Result<FileLock> {
    let sd = SecurityDescriptor::from_sddl(SDDL_PRIVATE_FILE)?;
    let sa = sd.attributes();
    let path_w = long_wide(path)?;
    // SAFETY: NUL-terminated path; `sa` points at `sd`, which outlives the call; the handle is owned by `File`.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle that `File` now owns.
    let file = unsafe { File::from_raw_handle(handle as _) };
    if file_info(&file)?.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(err(format!("{} is not a plain file", path.display())));
    }
    let mut flags = 0;
    if exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    if !wait {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }
    // SAFETY: zero is a valid OVERLAPPED (offset 0); the handle is synchronous, so the call completes before it
    // returns and the structure is not used afterward.
    let ok = unsafe {
        let mut overlapped: OVERLAPPED = std::mem::zeroed();
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            flags,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the file is locked by someone else",
            ));
        }
        return Err(e);
    }
    Ok(FileLock { file })
}

// ------------------------------------------------------------------ well-known locations

/// `%ProgramFiles%` from `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir` (64-bit view), never from
/// the environment.
pub fn program_files_dir() -> PathBuf {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY};
    let from_registry = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        )
        .and_then(|k| k.get_value::<String, _>("ProgramFilesDir"));
    match from_registry {
        Ok(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
        _ => drive_root(&windows_dir()).join("Program Files"),
    }
}

/// `%ProgramData%` from the known-folder API (`FOLDERID_ProgramData`), never from the environment.
pub fn program_data_dir() -> PathBuf {
    let mut p: *mut u16 = null_mut();
    // SAFETY: `p` receives a CoTaskMemAlloc string that is copied and freed below (also on failure, per the API).
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut p) };
    // SAFETY: `p` is null or a NUL-terminated string from the call.
    let path = unsafe { from_wide_ptr(p) };
    // SAFETY: freeing null is allowed; otherwise the buffer came from the call.
    unsafe { CoTaskMemFree(p as *const c_void) };
    if hr >= 0 && Path::new(&path).is_absolute() {
        PathBuf::from(path)
    } else {
        drive_root(&windows_dir()).join("ProgramData")
    }
}

fn drive_root(path: &Path) -> PathBuf {
    path.ancestors()
        .last()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(r"C:\"))
}

/// `%SystemRoot%\System32` (`GetSystemDirectoryW`).
pub fn system_dir() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer length is passed to the call.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(from_wide(&buffer[..len]))
}

/// `%SystemRoot%` (`GetSystemWindowsDirectoryW`).
pub fn windows_dir() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer length is passed to the call.
    let len = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(from_wide(&buffer[..len]))
}

/// Grants `sid` read and execute (`0x1200a9`) on a folder or file in addition to its current rules, by handle,
/// refusing reparse points and multi-name files. Used for the staging folder of a lease and diagnostics output.
pub fn add_read_execute(path: &Path, sid: &str, directory: bool) -> io::Result<()> {
    let trustee_sid = OwnedSid::parse(sid)?;
    let expect = if directory { Expect::Dir } else { Expect::File };
    let (file, _) = open_no_follow(path, READ_CONTROL | WRITE_DAC, expect)?;
    let handle = file.as_raw_handle() as HANDLE;

    let mut old_dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `old_dacl` points into `sd`, which is freed at the end of this function.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    struct LocalSd(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSd {
        fn drop(&mut self) {
            // SAFETY: allocated by GetSecurityInfo, freed once.
            unsafe { LocalFree(self.0) };
        }
    }
    let sd = LocalSd(sd);

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd.0` is a valid descriptor.
    if unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let protection = if control & SE_DACL_PROTECTED != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };

    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: READ_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: if directory {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        },
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: trustee_sid.ptr() as *mut u16,
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `access` and `old_dacl` are valid for the call; `new_dacl` receives a LocalAlloc ACL freed below.
    let status = unsafe { SetEntriesInAclW(1, &access, old_dacl, &mut new_dacl) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: the handle has WRITE_DAC; `new_dacl` is valid until freed right after.
    let status = unsafe {
        let s = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | protection,
            null_mut(),
            null_mut(),
            new_dacl,
            null(),
        );
        LocalFree(new_dacl as *mut c_void);
        s
    };
    drop(sd);
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unique temporary folder that is removed again (by the code under test).
    fn temp_folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("itkj-jit-test-{tag}-{}", crate::util::new_uuid()));
        std::fs::create_dir(&dir).expect("create the temporary folder");
        dir
    }

    fn me() -> String {
        token_user_sid(process_token().expect("token").raw()).expect("own SID")
    }

    /// Rules that keep the test account in (a developer's run is not elevated).
    fn sddl_with_me(inherit: bool) -> String {
        let flags = if inherit { "OICI" } else { "" };
        format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{})", me())
    }

    #[test]
    fn sddl_constants_parse() {
        for sddl in [
            SDDL_PRIVATE_DIR,
            SDDL_SYSTEM_ONLY_FILE,
            SDDL_PRIVATE_FILE,
            SDDL_PROGRAM_DIR,
            SDDL_PROGRAM_FILE,
            SDDL_BROKER_FILE,
        ] {
            let sd = SecurityDescriptor::from_sddl(sddl).expect(sddl);
            assert!(sd.dacl().is_ok(), "{sddl}");
        }
        assert!(SecurityDescriptor::from_sddl("D:P(A;;FA;;;nonsense)").is_err());
    }

    #[test]
    fn dpapi_round_trip() {
        let blob = dpapi_protect(b"not really a secret").expect("protect");
        assert_ne!(blob.as_slice(), b"not really a secret");
        assert_eq!(dpapi_unprotect(&blob).expect("unprotect"), b"not really a secret");
        assert!(dpapi_unprotect(b"garbage").is_err());
    }

    #[test]
    fn well_known_folders_are_absolute() {
        for dir in [program_files_dir(), program_data_dir(), system_dir(), windows_dir()] {
            assert!(dir.is_absolute(), "{}", dir.display());
            assert!(dir.is_dir(), "{}", dir.display());
        }
        assert!(system_dir().starts_with(windows_dir()));
    }

    #[test]
    fn private_dir_atomic_write_and_dacl() {
        let base = temp_folder("fs");
        let dir = base.join("private");
        let sddl = sddl_with_me(true);
        ensure_private_dir(&dir, &sddl).expect("create");
        ensure_private_dir(&dir, &sddl).expect("again: already there");
        assert_eq!(owner_sid(&dir).expect("owner"), owner_sid(&dir).expect("owner"));
        assert!(!is_reparse_point(&dir).unwrap());
        assert!(!is_reparse_point(&dir.join("missing")).unwrap());
        assert!(ensure_private_dir(&base.join("no").join("parent"), &sddl).is_err());

        let file = dir.join("state.json");
        let file_sddl = sddl_with_me(false);
        write_file_atomic(&file, b"one", &file_sddl).expect("write");
        write_file_atomic(&file, b"two", &file_sddl).expect("replace");
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "no temporary file is left behind");
        set_dacl(&file, &file_sddl).expect("set rules on a file");
        add_read_execute(&file, "S-1-5-32-545", false).expect("grant Users");
        add_read_execute(&dir, "S-1-5-32-545", true).expect("grant Users on the folder");
        assert!(add_read_execute(&file, "not a sid", false).is_err());
        assert!(
            add_read_execute(&file, "S-1-5-32-545", true).is_err(),
            "a file is not a folder"
        );

        // A second name for the file makes it unsafe to change by name.
        let link = dir.join("second-name.json");
        std::fs::hard_link(&file, &link).expect("hard link");
        assert!(set_dacl(&file, &file_sddl).is_err());
        remove_tree_no_follow(&base).expect("remove");
        assert!(!base.exists());
        remove_tree_no_follow(&base).expect("missing is fine");
    }

    #[test]
    fn locks_conflict_as_expected() {
        let base = temp_folder("lock");
        let path = base.join("journal.lock");
        // Made first so the test account can open it again (a new file gets SYSTEM and Administrators only).
        std::fs::write(&path, b"").unwrap();
        let shared1 = lock_file(&path, false, false).expect("shared");
        let shared2 = lock_file(&path, false, false).expect("a second shared lock");
        let e = lock_file(&path, true, false).err().expect("exclusive must wait");
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        drop(shared1);
        drop(shared2);
        let exclusive = lock_file(&path, true, false).expect("exclusive");
        assert_eq!(
            lock_file(&path, false, false).err().expect("conflict").kind(),
            io::ErrorKind::WouldBlock
        );
        drop(exclusive);
        lock_file(&path, true, true).expect("free again");
        remove_tree_no_follow(&base).expect("remove");
    }

    #[test]
    fn junctions_are_removed_as_links_and_refused() {
        let base = temp_folder("junction");
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"keep").unwrap();
        let tree = base.join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub").join("a.txt"), b"a").unwrap();
        let readonly = tree.join("readonly.txt");
        std::fs::write(&readonly, b"r").unwrap();
        let mut perms = std::fs::metadata(&readonly).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&readonly, perms).unwrap();
        let junction = tree.join("sub").join("link");
        let made = std::process::Command::new(system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));
        assert!(is_reparse_point(&junction).unwrap());
        assert!(
            set_dacl(&junction, SDDL_PRIVATE_DIR).is_err(),
            "the rules never land on a link's target"
        );
        assert!(ensure_private_dir(&junction, SDDL_PRIVATE_DIR).is_err());
        assert!(add_read_execute(&junction, "S-1-5-32-545", true).is_err());

        remove_tree_no_follow(&tree).expect("remove the tree");
        assert!(!tree.exists());
        assert_eq!(
            std::fs::read(target.join("keep.txt")).unwrap(),
            b"keep",
            "the junction target survives"
        );
        remove_tree_no_follow(&base).expect("clean up");
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// A handle that may read the rules of a file or folder, whatever they become while it is held.
    fn rules_handle(path: &Path) -> Handle {
        let path_w = long_wide(path).unwrap();
        // SAFETY: plain CreateFileW call; the handle is owned by `Handle`.
        Handle::checked(unsafe {
            CreateFileW(
                path_w.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        })
        .unwrap()
    }

    /// The DACL of a file or folder as SDDL (read-only).
    fn dacl_text(path: &Path) -> String {
        dacl_text_of(&rules_handle(path))
    }

    /// The DACL behind a handle from [`rules_handle`] as SDDL.
    fn dacl_text_of(handle: &Handle) -> String {
        use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
        let mut text: *mut u16 = null_mut();
        // The raw descriptor (GetKernelObjectSecurity), as stored; GetSecurityInfo may compute the inherited flags.
        let mut buf = vec![0u64; 1024];
        let mut needed = 0u32;
        // SAFETY: `buf` is writable for the length passed; `text` is freed with LocalFree after use.
        unsafe {
            assert_ne!(
                windows_sys::Win32::Security::GetKernelObjectSecurity(
                    handle.raw(),
                    DACL_SECURITY_INFORMATION,
                    buf.as_mut_ptr() as PSECURITY_DESCRIPTOR,
                    (buf.len() * 8) as u32,
                    &mut needed,
                ),
                0
            );
            let sd = buf.as_mut_ptr() as PSECURITY_DESCRIPTOR;
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    null_mut()
                ),
                0
            );
            let out = from_wide_ptr(text);
            LocalFree(text as *mut c_void);
            out
        }
    }

    #[test]
    fn lock_down_changes_the_folder_only() {
        // Only the test's own temporary folder changes; the rules keep the test account in so it can clean up.
        let base = temp_folder("lockdown");
        let dir = base.join("profile");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let own = dir.join("own.txt");
        std::fs::write(&own, b"x").unwrap();
        set_dacl(&own, &format!("{}(A;;0x1200a9;;;BU)", sddl_with_me(false))).unwrap();
        let inherited = dir.join("sub").join("inherited.txt");
        std::fs::write(&inherited, b"y").unwrap();
        let before = (dacl_text(&own), dacl_text(&inherited), dacl_text(&dir.join("sub")));

        lock_down_dir(&dir, &sddl_with_me(false)).unwrap();
        let top = dacl_text(&dir);
        assert!(top.starts_with("D:P"), "{top}");
        assert!(
            !top.contains("OICI") && !top.contains(";CI;") && !top.contains(";OI;"),
            "{top}"
        );
        assert_eq!(
            (dacl_text(&own), dacl_text(&inherited), dacl_text(&dir.join("sub"))),
            before,
            "nothing inside the folder changes"
        );
        // Removal still works through the locked folder.
        remove_tree_no_follow(&base).unwrap();
        assert!(std::fs::symlink_metadata(&base).is_err());
    }

    /// The broker program's rules as `install` and `repair` set them: LocalService may read and run the file (the
    /// process watch's canary is that program, opened as LocalService), and users get nothing.
    #[test]
    fn the_broker_programs_rules_keep_local_service_in_and_users_out() {
        let base = temp_folder("brokerfile");
        let file = base.join("broker.exe");
        std::fs::write(&file, b"x").unwrap();
        // Opened first: the rules leave a developer's own account out, so it could not open the file afterward.
        let held = rules_handle(&file);
        set_dacl(&file, SDDL_BROKER_FILE).unwrap();
        let rules = dacl_text_of(&held);
        drop(held);
        assert!(rules.starts_with("D:P"), "{rules}");
        assert!(rules.contains("(A;;0x1200a9;;;LS)"), "{rules}");
        assert!(
            rules.contains("(A;;FA;;;SY)") && rules.contains("(A;;FA;;;BA)"),
            "{rules}"
        );
        assert_eq!(rules.matches("(A;").count(), 3, "nobody else: {rules}");
        // The folder is the test's own, so the file can be removed from it whatever the file's rules say.
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&base).unwrap();
    }

    #[test]
    fn extended_length_forms() {
        assert_eq!(verbatim_of_full(&w(r"C:\Users\x")), Some(w(r"\\?\C:\Users\x")));
        assert_eq!(verbatim_of_full(&w(r"c:\")), Some(w(r"\\?\c:\")));
        assert_eq!(
            verbatim_of_full(&w(r"\\server\share\x")),
            Some(w(r"\\?\UNC\server\share\x"))
        );
        assert_eq!(verbatim_of_full(&w(r"\\?\C:\x")), Some(w(r"\\?\C:\x")));
        assert_eq!(verbatim_of_full(&w(r"\\.\pipe\x")), Some(w(r"\\.\pipe\x")));
        for bad in [r"C:x", r"x\y", r"\x", r"\\\x", "", "C:"] {
            assert_eq!(verbatim_of_full(&w(bad)), None, "{bad}");
        }
        // Relative paths and `..` are resolved before the prefix goes on.
        let here = std::env::current_dir().unwrap();
        let long = long_path(Path::new(r"a\..\b")).unwrap();
        assert_eq!(long, PathBuf::from(format!(r"\\?\{}", here.join("b").display())));
        assert_eq!(long_path(&long).unwrap(), long, "already extended: unchanged");
        assert_eq!(
            shown_path(Path::new(r"\\?\C:\Users\x")),
            r"C:\Users\x",
            "messages leave the prefix out"
        );
    }

    #[test]
    fn trees_deeper_than_260_characters_are_removed_completely() {
        // A profile-like tree well past 260 characters, a read-only file at the bottom, and a junction deep inside
        // (made at a short path and moved down, as `mklink` cannot take long paths). Only the test's own temporary
        // folder changes.
        let base = temp_folder("long");
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"keep").unwrap();
        let tree = base.join("tree");
        let mut deep = tree.clone();
        for i in 0..12 {
            deep = deep.join(format!("AppData-Local-Packages-Microsoft.Windows.Something_{i:02}"));
        }
        assert!(deep.as_os_str().len() > 600, "{}", deep.as_os_str().len());
        std::fs::create_dir_all(&deep).unwrap();
        let file = deep.join("NTUSER-like.dat");
        std::fs::write(&file, b"x").unwrap();
        let mut perms = std::fs::metadata(&file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&file, perms).unwrap();
        let short_link = base.join("j");
        let made = std::process::Command::new(system_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&short_link)
            .arg(&target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));
        let deep_link = deep.join("link");
        std::fs::rename(&short_link, &deep_link).expect("move the junction down");
        assert!(is_reparse_point(&deep_link).unwrap());
        // Reads by handle work on the long paths too.
        assert!(owner_sid(&deep).is_ok());
        assert!(owner_sid(&file).is_ok());

        remove_tree_no_follow(&tree).expect("remove the whole tree");
        assert!(std::fs::symlink_metadata(&tree).is_err(), "nothing is left");
        assert_eq!(
            std::fs::read(target.join("keep.txt")).unwrap(),
            b"keep",
            "the junction target survives"
        );
        remove_tree_no_follow(&base).expect("clean up");
    }
}
