//! Windows calls for evidence: opens that never follow a link or wait on someone's oplock, file identity and hashing
//! from one handle, the protected-location chain check, the staging copy, `Zone.Identifier`, and the version
//! resource. Copied and adapted from the agent (`agent/crates/agent/src/platform/win.rs`); the JIT crates do not
//! depend on the agent crate.
//!
//! Everything here only reads, except [`copy_and_hash`], which writes the staged copy into a folder the broker owns.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_PropertyW, CM_Get_Parent, CM_Locate_DevNodeW, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW, CM_LOCATE_DEVNODE_NORMAL,
    CR_NO_SUCH_VALUE, CR_SUCCESS, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_InLocalMachineContainer, DEVPKEY_Device_RemovalPolicy, DEVPROPTYPE, DEVPROP_TYPE_BOOLEAN,
    DEVPROP_TYPE_UINT32,
};
use windows_sys::Win32::Foundation::{
    LocalFree, DEVPROPKEY, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileIdInfo, GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFileVersionInfoExW, GetFileVersionInfoSizeExW, GetFinalPathNameByHandleW, GetFullPathNameW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, VerQueryValueW, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_NAME_OPENED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_VER_GET_NEUTRAL, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS,
    VOLUME_NAME_NT, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER,
    IOCTL_STORAGE_GET_HOTPLUG_INFO, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_NUMBER, STORAGE_HOTPLUG_INFO,
    STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::parse;
use super::FileIdentity;
use crate::sys::{from_wide, wide, Handle};
use crate::util::clean_text;
use crate::wire::VersionEvidence;

// ------------------------------------------------------------------ opens a user can stall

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
const READ_ATTRIBUTES: u32 = 0x80;

/// `GENERIC_READ`.
pub const GENERIC_READ_RIGHT: u32 = 0x8000_0000;
/// Read, write, and delete sharing: for opens that read only attributes.
pub const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// `FILE_EXECUTE`.
pub const FILE_EXECUTE_RIGHT: u32 = 0x20;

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

impl NoWaitOpen {
    /// Read access, read sharing only (nobody may write, delete, or rename the file while it is open), the file
    /// itself when it is a link.
    pub fn read_exclusive(patience: std::time::Duration) -> NoWaitOpen {
        NoWaitOpen {
            access: GENERIC_READ_RIGHT,
            share: FILE_SHARE_READ,
            folders: false,
            as_itself: true,
            patience,
        }
    }
}

/// `C:\dir\file` or `\\?\C:\dir\file` as the NT name `\??\C:\dir\file` (UTF-16, no NUL). Anything else, and anything
/// Win32 would have rewritten first (`/`, `.` or `..` components, empty components, a name ending in a dot or a
/// space), is refused rather than translated: Win32 drops a trailing dot or space where the NT name keeps it, so the
/// two would name different files.
fn nt_name(path: &Path) -> io::Result<Vec<u16>> {
    let text = path
        .to_str()
        .and_then(parse::plain_drive_text)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a path on a drive letter"))?;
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
/// and never acknowledge, which would hold SYSTEM's open for as long as they like. Here the open returns at once
/// (`FILE_COMPLETE_IF_OPLOCKED`) and is retried until `patience` runs out; an open that conflicts with someone's
/// sharing is retried the same way. The error kind is `WouldBlock` when the time ran out.
pub fn open_without_waiting(path: &Path, how: NoWaitOpen) -> io::Result<File> {
    let name = nt_name(path)?;
    nt_open(None, &name, how)
}

/// As [`open_without_waiting`], for a name relative to an open file: `:Zone.Identifier` opens that stream of
/// exactly the file `root` is (never whatever its path names a moment later).
pub fn open_relative(root: &File, name: &str, how: NoWaitOpen) -> io::Result<File> {
    let name: Vec<u16> = name.encode_utf16().collect();
    if name.is_empty() || name.len() > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad relative name"));
    }
    nt_open(Some(root.as_raw_handle() as HANDLE), &name, how)
}

fn nt_open(root: Option<HANDLE>, name: &[u16], how: NoWaitOpen) -> io::Result<File> {
    let unicode = UnicodeString {
        length: (name.len() * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: root.unwrap_or(null_mut()),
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
        match status {
            STATUS_OPLOCK_BREAK_IN_PROGRESS => {
                // The holder has been asked to let go; this handle is not used, the open is tried again.
                drop(Handle(handle));
            }
            STATUS_SHARING_VIOLATION => {}
            s if s < 0 => {
                // SAFETY: plain conversion of a status code.
                return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(s) } as i32));
            }
            // SAFETY: a successful create returned a valid handle that `File` now owns.
            _ => return Ok(unsafe { File::from_raw_handle(handle as _) }),
        }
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

// ------------------------------------------------------------------ names and identity

/// `GetFullPathNameW`.
pub fn full_path_name(path: &str) -> io::Result<String> {
    let path_w = wide(path);
    let mut buffer = vec![0u16; 1100];
    loop {
        // SAFETY: the buffer is valid for its length; no file part is asked for.
        let n = unsafe { GetFullPathNameW(path_w.as_ptr(), buffer.len() as u32, buffer.as_mut_ptr(), null_mut()) };
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if (n as usize) < buffer.len() {
            return Ok(from_wide(&buffer[..n as usize]));
        }
        if n as usize > 33_000 {
            return Err(io::Error::other("the path is too long"));
        }
        buffer = vec![0u16; n as usize + 1];
    }
}

/// `GetFinalPathNameByHandleW` (normalized, drive letter) as a plain `C:\...` path; an error for anything not on a
/// drive letter.
pub fn final_path(file: &File) -> io::Result<String> {
    let text = final_path_with(file, VOLUME_NAME_DOS)?;
    parse::plain_drive_text(&text)
        .map(str::to_string)
        .ok_or_else(|| io::Error::other("the file is not on a drive letter"))
}

/// The 8.3 short name of the entry `name` in the folder `folder` (a plain `C:\...` path, or `C:` for the root), as
/// the folder lists it (`FindFirstFileW`, `cAlternateFileName`). `None` when the entry has none (its long name is
/// already a short one, or the volume makes no short names), when it is not found, or when `name` holds a wildcard.
pub fn short_name_in(folder: &str, name: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
    if name.is_empty() || name.contains(['*', '?', '\\', '/']) {
        return None;
    }
    let query = wide(format!(r"\\?\{folder}\{name}"));
    // SAFETY: zeroed plain data, filled by the call.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-terminated input; `data` is valid for the call.
    let find = unsafe { FindFirstFileW(query.as_ptr(), &mut data) };
    if find == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: a find handle from the call above, closed once.
    unsafe { FindClose(find) };
    // A field without its NUL is not trusted: it reads as empty.
    let text = |field: &[u16]| field.iter().position(|&c| c == 0).map(|n| from_wide(&field[..n]));
    let long = text(&data.cFileName)?;
    let short = text(&data.cAlternateFileName)?;
    (parse::same_path(&long, name) && !short.is_empty()).then_some(short)
}

/// The NT name of the file an open handle names (`\Device\HarddiskVolume3\dir\file`): the volume as the kernel
/// names it, which no drive-letter mapping of a user changes (security review round 4, N7).
pub fn nt_path(file: &File) -> io::Result<String> {
    final_path_with(file, VOLUME_NAME_NT)
}

/// The NT name of the file an open handle names, as it was opened (`FILE_NAME_OPENED`): 8.3 short names along the
/// path are kept as they were given to the open, where [`nt_path`] expands them (WS3 review W3V3-L2).
pub fn nt_path_opened(file: &File) -> io::Result<String> {
    final_path_flags(file, FILE_NAME_OPENED | VOLUME_NAME_NT)
}

fn final_path_with(file: &File, volume: u32) -> io::Result<String> {
    final_path_flags(file, FILE_NAME_NORMALIZED | volume)
}

fn final_path_flags(file: &File, flags: u32) -> io::Result<String> {
    let handle = file.as_raw_handle() as HANDLE;
    let mut buffer = vec![0u16; 1100];
    loop {
        // SAFETY: the buffer is valid for its length and the handle for the life of `file`.
        let n = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags) };
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if (n as usize) < buffer.len() {
            return Ok(from_wide(&buffer[..n as usize]));
        }
        if n as usize > 33_000 {
            return Err(io::Error::other("the path is too long"));
        }
        buffer = vec![0u16; n as usize + 1];
    }
}

/// `GetDriveTypeW`: a hard disk (not removable, network, optical, or RAM).
const DRIVE_FIXED: u32 = 3;

/// Whether the drive of a plain `C:\...` path is a fixed local drive. The type is read without connecting anywhere.
pub fn on_fixed_drive(plain: &str) -> bool {
    let Some(root) = plain.get(..3) else {
        return false;
    };
    let root = wide(root);
    // SAFETY: `root` is a NUL-terminated wide string.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

// ------------------------------------------------------------------ volumes (contract D21)

/// Reads a wide string from a call that fills a buffer (given as pointer and length in characters) and reports
/// success with a nonzero `BOOL`.
fn wide_call(mut call: impl FnMut(*mut u16, u32) -> i32) -> io::Result<String> {
    let mut buffer = vec![0u16; 1100];
    if call(buffer.as_mut_ptr(), buffer.len() as u32) == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&buffer))
}

/// `GetVolumePathNameW`: the root of the volume `path` is on (`C:\`, or a folder a volume is mounted on).
fn volume_path_name(path: &str) -> io::Result<String> {
    let path_w = wide(path);
    // SAFETY: `path_w` is NUL-terminated; the buffer is valid for its length.
    wide_call(|buf, len| unsafe { GetVolumePathNameW(path_w.as_ptr(), buf, len) })
}

/// The `\\?\Volume{GUID}\` name of the volume `path` is on (`GetVolumeNameForVolumeMountPointW` on its root), the
/// same however the volume is reached.
fn volume_guid_of(path: &str) -> io::Result<String> {
    let mut root = volume_path_name(path)?;
    if !root.ends_with('\\') {
        root.push('\\');
    }
    let root_w = wide(&root);
    // SAFETY: `root_w` is NUL-terminated and ends with a backslash; the buffer is valid for its length.
    let name = wide_call(|buf, len| unsafe { GetVolumeNameForVolumeMountPointW(root_w.as_ptr(), buf, len) })?;
    if !(name.starts_with(r"\\?\Volume{") && name.ends_with("}\\")) {
        return Err(io::Error::other("the volume has no volume GUID name"));
    }
    Ok(name)
}

/// `GetSystemWindowsDirectoryW`: `%SystemRoot%` as Windows knows it (not the environment variable, which a caller
/// could change).
fn system_windows_dir() -> io::Result<String> {
    let mut buffer = vec![0u16; 1100];
    // SAFETY: the buffer is valid for its length.
    let n = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if n == 0 || n as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&buffer[..n as usize]))
}

/// Opens a volume (`\\?\Volume{GUID}\`) or a disk device interface with no access rights (query only) and read and
/// write sharing.
fn open_device(path: &str) -> io::Result<Handle> {
    let device = wide(path.trim_end_matches('\\'));
    // SAFETY: `device` is NUL-terminated; the handle is owned by `Handle` and closed when it drops.
    Handle::checked(unsafe {
        CreateFileW(
            device.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })
}

/// A synchronous `DeviceIoControl` that needs no access rights, with an optional storage property query as input.
/// Returns how many bytes of `out` were written.
fn device_ioctl(
    device: &Handle,
    code: u32,
    input: Option<&STORAGE_PROPERTY_QUERY>,
    out: &mut [u8],
) -> io::Result<usize> {
    let (in_ptr, in_len) = match input {
        Some(q) => (
            q as *const STORAGE_PROPERTY_QUERY as *const c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
        ),
        None => (null(), 0),
    };
    let mut returned = 0u32;
    // SAFETY: the handle is open; input and output buffers are valid for the stated lengths; synchronous call.
    let ok = unsafe {
        DeviceIoControl(
            device.raw(),
            code,
            in_ptr,
            in_len,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((returned as usize).min(out.len()))
}

/// What the storage stack under an open volume or disk says about the disk (`IOCTL_STORAGE_QUERY_PROPERTY` with
/// `StorageDeviceProperty`, and `IOCTL_STORAGE_GET_HOTPLUG_INFO`); each fact that cannot be read stays `None`.
fn storage_facts(device: &Handle) -> parse::DiskFacts {
    let mut facts = parse::DiskFacts::default();
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut descriptor = vec![0u8; 1024];
    match device_ioctl(device, IOCTL_STORAGE_QUERY_PROPERTY, Some(&query), &mut descriptor) {
        Ok(n) => {
            if let Some((bus, removable)) = parse::parse_device_descriptor(&descriptor[..n]) {
                facts.bus_type = Some(bus);
                facts.removable_media = Some(removable);
            }
        }
        Err(e) => log::warn!(target: "evidence", "storage device descriptor not read: {e}"),
    }
    let mut hotplug = [0u8; std::mem::size_of::<STORAGE_HOTPLUG_INFO>()];
    match device_ioctl(device, IOCTL_STORAGE_GET_HOTPLUG_INFO, None, &mut hotplug) {
        Ok(n) => {
            if let Some((media_removable, device_hotplug)) = parse::parse_hotplug_info(&hotplug[..n]) {
                facts.media_removable = Some(media_removable);
                facts.device_hotplug = Some(device_hotplug);
            }
        }
        Err(e) => log::warn!(target: "evidence", "hot-plug information not read: {e}"),
    }
    facts
}

/// The distinct disk numbers an open volume has extents on (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`). There is room
/// for 64 extents; a volume with more is not examined (`None`, so external).
fn volume_disk_numbers(volume: &Handle) -> Option<Vec<u32>> {
    let mut extents = vec![0u8; 8 + 24 * 64];
    match device_ioctl(volume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut extents) {
        Ok(n) => parse::parse_disk_extents(&extents[..n]),
        Err(e) => {
            log::warn!(target: "evidence", "volume disk extents not read: {e}");
            None
        }
    }
}

/// A SetupAPI device information set, destroyed on drop.
struct DevInfoSet(HDEVINFO);

impl Drop for DevInfoSet {
    fn drop(&mut self) {
        // SAFETY: the set came from `SetupDiGetClassDevsW` and is destroyed exactly once.
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

/// The device path and device node of one device interface in `set`.
fn interface_detail(set: &DevInfoSet, interface: &SP_DEVICE_INTERFACE_DATA) -> Option<(String, u32)> {
    let mut required = 0u32;
    // SAFETY: a size query: no output buffer, `required` receives the size.
    let ok = unsafe { SetupDiGetDeviceInterfaceDetailW(set.0, interface, null_mut(), 0, &mut required, null_mut()) };
    let header = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
    if ok != 0
        || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || (required as usize) < header
        || required > 64 * 1024
    {
        return None;
    }
    // `u32` elements keep the buffer aligned for the structure; `DevicePath` starts at offset 4.
    let mut buffer = vec![0u32; (required as usize).div_ceil(4)];
    let detail = buffer.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
    // SAFETY: the buffer is at least `header` bytes and suitably aligned.
    unsafe { (*detail).cbSize = header as u32 };
    let mut info = SP_DEVINFO_DATA {
        cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    };
    // SAFETY: `detail` points to `buffer.len() * 4` writable bytes; `info` has its size set.
    let ok = unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            interface,
            detail,
            (buffer.len() * 4) as u32,
            null_mut(),
            &mut info,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the bytes after the 4-byte `cbSize` are the UTF-16 path, inside the buffer and 2-byte aligned.
    let path = unsafe {
        std::slice::from_raw_parts(
            (buffer.as_ptr() as *const u8).add(4) as *const u16,
            (buffer.len() * 4 - 4) / 2,
        )
    };
    Some((from_wide(path), info.DevInst))
}

/// Every present disk device interface whose disk number is in `wanted`, as (disk number, (device node, what the
/// disk says about itself)). `None` when the disk interfaces could not be listed. An interface that cannot be read,
/// opened, or numbered is skipped: disk numbers are unique among present disks (`\\.\PhysicalDriveN`), so a skipped
/// interface can only leave a wanted disk without a match, which makes it external.
fn disk_interfaces(wanted: &[u32]) -> Option<Vec<(u32, (u32, parse::DiskFacts))>> {
    // SAFETY: a class GUID and flags only; the returned set is owned by `DevInfoSet`.
    let set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if set == INVALID_HANDLE_VALUE as HDEVINFO {
        log::warn!(target: "evidence", "disk interfaces not listed: {}", io::Error::last_os_error());
        return None;
    }
    let set = DevInfoSet(set);
    let mut found = Vec::new();
    for index in 0u32.. {
        let mut interface = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: the set is open; `interface` has its size set.
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, null(), &GUID_DEVINTERFACE_DISK, index, &mut interface) } == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                break;
            }
            log::warn!(target: "evidence", "disk interfaces not listed: {e}");
            return None;
        }
        let Some((path, devinst)) = interface_detail(&set, &interface) else {
            log::debug!(target: "evidence", "disk interface {index} not read");
            continue;
        };
        let device = match open_device(&path) {
            Ok(d) => d,
            Err(e) => {
                log::debug!(target: "evidence", "disk interface {index} not opened: {e}");
                continue;
            }
        };
        let mut number = [0u8; std::mem::size_of::<STORAGE_DEVICE_NUMBER>()];
        let Some(number) = device_ioctl(&device, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, &mut number)
            .ok()
            .and_then(|n| parse::parse_disk_number(&number[..n]))
        else {
            continue;
        };
        if wanted.contains(&number) {
            found.push((number, (devinst, storage_facts(&device))));
        }
    }
    Some(found)
}

/// Why a device-node property could not be used: it exists but could not be read or has another type.
#[derive(Debug)]
struct Unreadable;

/// One fixed-size device-node property of type `expected`; `Ok(None)` when the node has no such property.
fn node_property<const N: usize>(
    devinst: u32,
    key: &DEVPROPKEY,
    expected: DEVPROPTYPE,
) -> Result<Option<[u8; N]>, Unreadable> {
    let mut kind: DEVPROPTYPE = 0;
    let mut value = [0u8; N];
    let mut size = N as u32;
    // SAFETY: `value` is `size` writable bytes; `key` and `kind` are valid; reading only.
    let result = unsafe { CM_Get_DevNode_PropertyW(devinst, key, &mut kind, value.as_mut_ptr(), &mut size, 0) };
    match result {
        CR_SUCCESS if kind == expected && size as usize == N => Ok(Some(value)),
        CR_NO_SUCH_VALUE => Ok(None),
        _ => Err(Unreadable),
    }
}

/// What Plug and Play reports for one device node: `InLocalMachineContainer` (`DEVPROP_TRUE` or `DEVPROP_FALSE`;
/// anything else is unreadable) and `RemovalPolicy`.
fn node_facts(devinst: u32) -> Result<parse::NodeFacts, Unreadable> {
    let in_local_machine_container =
        match node_property::<1>(devinst, &DEVPKEY_Device_InLocalMachineContainer, DEVPROP_TYPE_BOOLEAN)? {
            None => None,
            Some([0]) => Some(false),
            Some([0xFF]) => Some(true),
            Some(_) => return Err(Unreadable),
        };
    let removal_policy =
        node_property::<4>(devinst, &DEVPKEY_Device_RemovalPolicy, DEVPROP_TYPE_UINT32)?.map(u32::from_le_bytes);
    Ok(parse::NodeFacts {
        in_local_machine_container,
        removal_policy,
    })
}

/// The facts of device node `devinst` and of each parent up to and including the root of the device tree
/// (`CM_Get_Parent`). `None` when the root is not reached (a parent not found, or more than
/// [`parse::MAX_DEVICE_DEPTH`] nodes) or a property exists but could not be read.
fn device_chain(devinst: u32) -> Option<Vec<parse::NodeFacts>> {
    let mut root = 0u32;
    // SAFETY: a null device ID locates the root of the device tree; reading only.
    if unsafe { CM_Locate_DevNodeW(&mut root, null(), CM_LOCATE_DEVNODE_NORMAL) } != CR_SUCCESS {
        log::warn!(target: "evidence", "root of the device tree not found");
        return None;
    }
    let mut chain = Vec::new();
    let mut node = devinst;
    while chain.len() < parse::MAX_DEVICE_DEPTH {
        match node_facts(node) {
            Ok(facts) => chain.push(facts),
            Err(Unreadable) => {
                log::warn!(target: "evidence", "a device property of a disk or its parent could not be read");
                return None;
            }
        }
        if node == root {
            return Some(chain);
        }
        let mut parent = 0u32;
        // SAFETY: `parent` receives the parent's device node; reading only.
        if unsafe { CM_Get_Parent(&mut parent, node, 0) } != CR_SUCCESS {
            log::warn!(target: "evidence", "the parent of a disk's device node was not found");
            return None;
        }
        node = parent;
    }
    log::warn!(target: "evidence", "a disk's device chain is too long");
    None
}

/// Everything [`parse::volume_disks_internal`] looks at for the volume `volume_guid` (`\\?\Volume{GUID}\`): what
/// the volume's storage stack says, then each disk it has extents on, matched to its disk device interface by disk
/// number, with what that disk says about itself and its device-node chain. Stops early, with the rest unknown,
/// once the volume's own facts already make it external.
fn volume_disks(volume_guid: &str) -> parse::VolumeDisks {
    let volume = match open_device(volume_guid) {
        Ok(h) => h,
        Err(e) => {
            log::warn!(target: "evidence", "volume not opened for its disk facts: {e}");
            return parse::VolumeDisks::default();
        }
    };
    let mut result = parse::VolumeDisks {
        volume: storage_facts(&volume),
        disks: None,
    };
    if !parse::internal_disk(&result.volume) {
        if result.volume.bus_type == Some(parse::bus_type::SPACES) {
            log::info!(target: "evidence", "Storage Spaces volume treated as external (pool disks not examined)");
        }
        return result;
    }
    let Some(numbers) = volume_disk_numbers(&volume) else {
        return result;
    };
    let Some(listed) = disk_interfaces(&numbers) else {
        return result;
    };
    let disks = numbers
        .iter()
        .map(|&number| match parse::unique_for_number(&listed, number) {
            Some(&(devinst, facts)) => parse::DiskEvidence {
                facts,
                nodes: device_chain(devinst),
            },
            None => {
                log::warn!(target: "evidence", "disk {number} under a volume did not match exactly one disk device");
                parse::DiskEvidence::default()
            }
        })
        .collect();
    result.disks = Some(disks);
    result
}

/// Contract D21: the kind of volume a plain path is on. The system volume (where `%SystemRoot%` is, compared by volume
/// GUID name) runs programs in place. Any other volume does only when [`parse::volume_disks_internal`] holds: fixed
/// buses with nothing removable or hot-pluggable, and every device node from each of its disks up to the root inside
/// the machine's own container with no removal expected. Anything else, and anything that cannot be worked out, is
/// [`parse::VolumeKind::External`]. Only reads; nothing is connected, mounted, or changed.
pub fn volume_kind(plain: &str) -> parse::VolumeKind {
    let volume = match volume_guid_of(plain) {
        Ok(v) => v,
        Err(e) => {
            log::warn!(target: "evidence", "volume not identified: {e}");
            return parse::VolumeKind::External;
        }
    };
    let on_system_volume = system_windows_dir()
        .and_then(|dir| volume_guid_of(&dir))
        .is_ok_and(|system| system.eq_ignore_ascii_case(&volume));
    parse::classify_volume(on_system_volume, || volume_disks(&volume))
}

/// `GetFileInformationByHandle`.
pub fn basic_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle stays valid while `file` is alive.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// Facts about an opened artifact.
#[derive(Debug, Clone, Copy)]
pub struct FileFacts {
    pub attributes: u32,
    pub links: u32,
    pub size: u64,
    pub identity: FileIdentity,
}

/// Attributes that make a file something other than plain local data: a link or placeholder, a folder, or content
/// that is somewhere else (offline, recalled on access).
const NOT_PLAIN: u32 = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | 0x1000 | 0x4_0000 | 0x40_0000;

impl FileFacts {
    pub fn is_plain(&self) -> bool {
        self.attributes & NOT_PLAIN == 0
    }
}

/// Attributes, link count, size, and 128-bit file ID with the volume serial number, all from the handle.
pub fn file_facts(file: &File) -> io::Result<FileFacts> {
    let info = basic_info(file)?;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut id: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the buffer is a FILE_ID_INFO of the size given; the handle stays valid while `file` is alive.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as HANDLE,
            FileIdInfo,
            &mut id as *mut FILE_ID_INFO as *mut c_void,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(FileFacts {
        attributes: info.dwFileAttributes,
        links: info.nNumberOfLinks,
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        identity: FileIdentity {
            volume_serial: id.VolumeSerialNumber,
            file_id: id.FileId.Identifier,
        },
    })
}

const CHUNK: usize = 1 << 20;

/// SHA-256 of the data stream read from `file` (by offset, so the file position does not matter), and its first 8
/// bytes. Fails when the data read is not exactly `size` bytes.
pub fn hash_file(file: &File, size: u64) -> io::Result<([u8; 32], Vec<u8>)> {
    hash_and_copy(file, size, None)
}

/// Reads `src` and writes the same bytes to `dst` while hashing them; returns the digest of what was written.
pub fn copy_and_hash(src: &File, size: u64, dst: &mut File) -> io::Result<[u8; 32]> {
    hash_and_copy(src, size, Some(dst)).map(|(digest, _)| digest)
}

fn hash_and_copy(file: &File, size: u64, mut dst: Option<&mut File>) -> io::Result<([u8; 32], Vec<u8>)> {
    use std::io::Write;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut head = Vec::with_capacity(8);
    let mut offset = 0u64;
    loop {
        let n = file.seek_read(&mut buffer, offset)?;
        if n == 0 {
            break;
        }
        if head.len() < 8 {
            let take = (8 - head.len()).min(n);
            head.extend_from_slice(&buffer[..take]);
        }
        hasher.update(&buffer[..n]);
        if let Some(out) = dst.as_deref_mut() {
            out.write_all(&buffer[..n])?;
        }
        offset += n as u64;
        if offset > size {
            break;
        }
    }
    if offset != size {
        return Err(io::Error::other("the file changed while it was read"));
    }
    Ok((hasher.finalize().into(), head))
}

/// Creates a new file in a folder only SYSTEM and Administrators can write to (it inherits that folder's rules), with
/// no sharing at all. Fails when the name exists.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

// ------------------------------------------------------------------ protected locations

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
pub const FILE_CHANGES: u32 = REPLACE | WRITE_DATA | APPEND_DATA | WRITE_EA | GENERIC_WRITE_RIGHT;
/// The folder the program is in: new files there are DLLs the program may load.
pub const FOLDER_CHANGES: u32 = REPLACE | WRITE_DATA | APPEND_DATA | DELETE_CHILD | GENERIC_WRITE_RIGHT;
/// Folders further up: only removing or renaming what is inside them matters.
pub const ANCESTOR_CHANGES: u32 = REPLACE | DELETE_CHILD;

fn is_admin_sid(sid: &str) -> bool {
    matches!(sid, SID_SYSTEM | SID_ADMINISTRATORS | SID_TRUSTED_INSTALLER)
}

fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is valid for the call; `text` receives a LocalAlloc string freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let s = crate::sys::from_wide_ptr(text);
        LocalFree(text as *mut c_void);
        Ok(s)
    }
}

/// Why an object is not protected.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Finding {
    /// Its owner is not SYSTEM, Administrators, TrustedInstaller, or a member of Administrators.
    Owner,
    /// Someone else holds one of the rights asked about (or the rules cannot be judged).
    Writer,
}

/// Whether anyone other than SYSTEM, Administrators, and TrustedInstaller holds any of `rights` on an open file or
/// folder (the owner always may change the rules). Read from the handle, so the answer is about the object that was
/// opened and not whatever a path names a moment later.
///
/// An owner who is not one of those three passes when `owner_is_administrator` says the account is a member of the
/// local Administrators group (an all-users program installed by an administrator whose own account became the
/// owner). Rules for that same owner then grant nothing the owner could not take anyway, so they pass too.
fn untrusted_writer(
    file: &File,
    rights: u32,
    owner_is_administrator: &mut dyn FnMut(&str) -> bool,
) -> io::Result<Option<Finding>> {
    let handle = file.as_raw_handle() as HANDLE;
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
                return Ok(Some(Finding::Owner));
            }
            let owner_sid = sid_to_string(owner)?;
            if !is_admin_sid(&owner_sid) && !owner_is_administrator(&owner_sid) {
                return Ok(Some(Finding::Owner));
            }
            if dacl.is_null() {
                // No access list: everyone may do everything.
                return Ok(Some(Finding::Writer));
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
                        return Ok(Some(Finding::Writer));
                    }
                    // Object ACEs belong to directory objects, not files; what cannot be judged does not pass.
                    _ => return Ok(Some(Finding::Writer)),
                }
            }
            Ok(None)
        })();
        LocalFree(sd);
        result
    }
}

/// Opens one component of a path as itself (a link or junction is opened, not followed). Only its attributes and
/// access rules are read, so the open takes no part in sharing checks and breaks no oplock.
fn open_component(path: &Path) -> io::Result<(File, BY_HANDLE_FILE_INFORMATION)> {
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
    let file = unsafe { File::from_raw_handle(handle as _) };
    let info = basic_info(&file)?;
    Ok((file, info))
}

/// Ends impersonation when dropped, on every path. A thread that cannot stop impersonating a user must not run
/// another line of broker code, so the process ends instead.
struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: plain call on the current thread.
        if unsafe { windows_sys::Win32::Security::RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// What the file a path names looks like to another user (security review F5, N7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenAs {
    pub identity: FileIdentity,
    pub size: u64,
    /// The NT name ([`nt_path`]).
    pub nt_path: String,
}

/// [`seen_as`] on a thread of its own, waiting at most `limit`: a path the user's mapping points at a network share
/// may block until the redirector gives up (N7). The thread gets its own copy of the token, so the caller's handle
/// may close while it runs; a thread that outlives the limit finishes on its own and its answer is dropped.
///
/// At most one reopen runs per logon session (`session`, the request's `requester.logon_id`) and at most
/// [`MAX_REOPENS`] in all, counting those that outlived their limit and are still blocked (verification V2). Past
/// that, nothing is spawned and the answer is an error, so the class is `file_unreadable`: a user who keeps a share
/// hanging cannot pile up threads in the broker.
pub fn seen_as_within(token: HANDLE, session: &str, path: &str, limit: std::time::Duration) -> io::Result<SeenAs> {
    let slot = ReopenSlot::take(session)
        .ok_or_else(|| io::Error::other("too many reopens are running; this one was not started"))?;
    let token = crate::sys::token::duplicate_primary(token)?;
    let path = path.to_string();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::Builder::new().name("itkj-seen-as".into()).spawn(move || {
        let _slot = slot;
        let _ = send.send(seen_as(token.raw(), &path));
    })?;
    receive.recv_timeout(limit).unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the reopen did not finish in time",
        ))
    })
}

/// The most reopen threads that may exist at once, blocked ones included (verification V2).
pub const MAX_REOPENS: usize = 4;

/// The logon sessions with a reopen thread running.
static REOPENS: std::sync::Mutex<Reopens> = std::sync::Mutex::new(Reopens { running: Vec::new() });

/// Who has a reopen running: at most one per logon session, at most [`MAX_REOPENS`] in all.
#[derive(Debug, Default)]
struct Reopens {
    running: Vec<String>,
}

impl Reopens {
    fn take(&mut self, session: &str) -> bool {
        let session = session.to_ascii_lowercase();
        if self.running.len() >= MAX_REOPENS || self.running.contains(&session) {
            return false;
        }
        self.running.push(session);
        true
    }

    fn release(&mut self, session: &str) {
        let session = session.to_ascii_lowercase();
        if let Some(i) = self.running.iter().position(|s| *s == session) {
            self.running.swap_remove(i);
        }
    }
}

/// A place in [`REOPENS`], given back when the reopen thread ends (or when it is never spawned).
struct ReopenSlot(String);

impl ReopenSlot {
    fn take(session: &str) -> Option<ReopenSlot> {
        let mut reopens = REOPENS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        reopens.take(session).then(|| ReopenSlot(session.to_string()))
    }
}

impl Drop for ReopenSlot {
    fn drop(&mut self) {
        REOPENS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release(&self.0);
    }
}

/// The identity, size, and NT name of the file `path` names for the user of `token` (security review F5, N7): the
/// path is opened while impersonating that user, so a drive letter resolves through that user's logon session, where
/// a standard user can define names. Only attributes are read, the open shares everything and does not follow a
/// link, and the impersonation ends before anything else runs.
fn seen_as(token: HANDLE, path: &str) -> io::Result<SeenAs> {
    let path_w = wide(path);
    let (handle, error) = {
        // SAFETY: plain call on the current thread; the guard reverts on every path.
        if unsafe { windows_sys::Win32::Security::ImpersonateLoggedOnUser(token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = RevertGuard;
        // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `File` below.
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        // Read before the guard reverts, which may set another error.
        (handle, io::Error::last_os_error())
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    // SAFETY: `handle` is a valid handle that `File` now owns and closes.
    let file = unsafe { File::from_raw_handle(handle as _) };
    let facts = file_facts(&file)?;
    Ok(SeenAs {
        identity: facts.identity,
        size: facts.size,
        nt_path: nt_path(&file)?,
    })
}

/// Why the chain check could not judge a path.
#[derive(Debug)]
pub enum ChainError {
    /// A component is a link, junction, mount point, or other reparse point (the text names it).
    Link(String),
    /// The last component is not the kind asked for (file or folder).
    WrongKind,
    Io(io::Error),
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainError::Link(name) => write!(f, "{name} is a link or junction"),
            ChainError::WrongKind => f.write_str("the path names the wrong kind of object"),
            ChainError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Whether the file's own access rules let nobody but SYSTEM, Administrators, and TrustedInstaller change or delete it,
/// and its owner is one of them (read from the open handle; an owner who is merely a member of Administrators does
/// not count here).
pub fn admin_only_file(file: &File) -> io::Result<bool> {
    Ok(untrusted_writer(file, FILE_CHANGES, &mut |_| false)?.is_none())
}

/// Every hard-link name of the file at `path` (`FindFirstFileNameW`/`FindNextFileNameW`), as full paths on the same
/// drive. `Ok(None)` when there are more than `max`.
pub fn hard_link_names(path: &str, max: usize) -> io::Result<Option<Vec<String>>> {
    use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_MORE_DATA};
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileNameW, FindNextFileNameW};
    let drive = parse::plain_drive_text(path)
        .and_then(|p| p.get(..2))
        .ok_or_else(|| io::Error::other("not a drive path"))?;
    let path_w = wide(path);
    let mut buf = vec![0u16; 1024];
    let mut names = Vec::new();
    let mut len = buf.len() as u32;
    // SAFETY: `path_w` is NUL-terminated; `buf` holds `len` characters; the find handle is closed below.
    let find = unsafe {
        let mut h = FindFirstFileNameW(path_w.as_ptr(), 0, &mut len, buf.as_mut_ptr());
        if h == INVALID_HANDLE_VALUE && io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32) {
            buf = vec![0u16; len as usize + 1];
            len = buf.len() as u32;
            h = FindFirstFileNameW(path_w.as_ptr(), 0, &mut len, buf.as_mut_ptr());
        }
        h
    };
    if find == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let find = FindGuard(find);
    loop {
        let name = from_wide(&buf);
        if !name.starts_with('\\') {
            return Err(io::Error::other("a hard-link name is not relative to the volume root"));
        }
        names.push(format!("{drive}{name}"));
        if names.len() > max {
            return Ok(None);
        }
        len = buf.len() as u32;
        // SAFETY: as above.
        let ok = unsafe { FindNextFileNameW(find.0, &mut len, buf.as_mut_ptr()) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(c) if c == ERROR_HANDLE_EOF as i32 => break,
                Some(c) if c == ERROR_MORE_DATA as i32 => {
                    buf = vec![0u16; len as usize + 1];
                    len = buf.len() as u32;
                    // SAFETY: as above, with the larger buffer.
                    if unsafe { FindNextFileNameW(find.0, &mut len, buf.as_mut_ptr()) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                _ => return Err(e),
            }
        }
    }
    struct FindGuard(HANDLE);
    impl Drop for FindGuard {
        fn drop(&mut self) {
            // SAFETY: a find handle from FindFirstFileNameW, closed once.
            unsafe {
                FindClose(self.0);
            }
        }
    }
    Ok(Some(names))
}

/// Checks a plain path and every folder above it, from the drive down, each opened without following links and
/// judged by its handle (agent `check_chain`, adapted to report every reason instead of stopping at the first).
/// `first` is the set of rights that matter for the path itself (`FILE_CHANGES` or `FOLDER_CHANGES`); the folder
/// right above a file is judged with `FOLDER_CHANGES`, everything further up with `ANCESTOR_CHANGES`. `leaf`, when
/// given, is an open handle to the path itself, judged instead of a new open.
///
/// Returns the reasons it is not protected (empty: protected): `untrusted_owner`, `user_writable_file` (or
/// `user_writable_folder`), `user_writable_parent`, `user_writable_ancestor`. A link anywhere is an error, never
/// followed: a user who swaps a folder for a junction just while it is checked would otherwise get their own file
/// judged by someone else's folder.
///
/// The volume rule of contract D21 is separate: see [`volume_kind`].
pub fn check_chain(
    plain: &Path,
    first: u32,
    want_dir: bool,
    leaf: Option<&File>,
) -> Result<Vec<&'static str>, ChainError> {
    chain(plain, first, want_dir, leaf, true)
}

/// [`check_chain`] without the trusted-owner allowance (D28, gate review H23): every component must be owned by
/// SYSTEM, Administrators, or TrustedInstaller themselves; an owner who is merely a member of Administrators is
/// `untrusted_owner`. For the native route, where the file was chosen by whoever asked for elevation.
pub fn check_chain_strict(
    plain: &Path,
    first: u32,
    want_dir: bool,
    leaf: Option<&File>,
) -> Result<Vec<&'static str>, ChainError> {
    chain(plain, first, want_dir, leaf, false)
}

fn chain(
    plain: &Path,
    first: u32,
    want_dir: bool,
    leaf: Option<&File>,
    member_owner_allowed: bool,
) -> Result<Vec<&'static str>, ChainError> {
    let text = plain.to_string_lossy();
    if parse::plain_drive_text(&text) != Some(&*text) {
        return Err(ChainError::Io(io::Error::other("not a path on a drive letter")));
    }
    if !on_fixed_drive(&text) {
        return Err(ChainError::Io(io::Error::other("not on a fixed local drive")));
    }
    let components: Vec<&Path> = plain.ancestors().collect();
    let mut held = Vec::with_capacity(components.len());
    // Asked once per account for this check only; a later check asks again, so a removed membership counts at once.
    let mut members: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut owner_is_administrator = |sid: &str| {
        member_owner_allowed
            && *members
                .entry(sid.to_string())
                .or_insert_with(|| is_administrators_member(sid))
    };
    let mut reasons: Vec<&'static str> = Vec::new();
    for (depth, component) in components.iter().enumerate().rev() {
        let link_error = || ChainError::Link(component.display().to_string());
        let (opened, attributes) = match (depth, leaf) {
            (0, Some(file)) => (None, basic_info(file).map_err(ChainError::Io)?.dwFileAttributes),
            _ => match open_component(component) {
                Ok((file, info)) => (Some(file), info.dwFileAttributes),
                // Some links refuse to be opened (`Documents and Settings`); say what it is rather than "access denied".
                Err(e) => {
                    use std::os::windows::fs::MetadataExt;
                    let is_link = std::fs::symlink_metadata(component)
                        .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
                    return Err(if is_link { link_error() } else { ChainError::Io(e) });
                }
            },
        };
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(link_error());
        }
        let is_dir = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if depth == 0 && is_dir != want_dir {
            return Err(ChainError::WrongKind);
        }
        let rights = match depth {
            0 => first,
            1 if first == FILE_CHANGES => FOLDER_CHANGES,
            _ => ANCESTOR_CHANGES,
        };
        let file = match (&opened, leaf) {
            (Some(f), _) => f,
            (None, Some(f)) => f,
            (None, None) => unreachable!("a component is always opened unless the leaf was given"),
        };
        let finding = untrusted_writer(file, rights, &mut owner_is_administrator).map_err(ChainError::Io)?;
        let reason = match (finding, depth) {
            (None, _) => None,
            (Some(Finding::Owner), 0) => Some("untrusted_owner"),
            (Some(Finding::Writer), 0) if want_dir => Some("user_writable_folder"),
            (Some(Finding::Writer), 0) => Some("user_writable_file"),
            (Some(_), 1) => Some("user_writable_parent"),
            (Some(_), _) => Some("user_writable_ancestor"),
        };
        if let Some(reason) = reason {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        if let Some(f) = opened {
            held.push(f);
        }
    }
    Ok(reasons)
}

/// Whether the account `sid` is a member of the local Administrators group, directly or through a group (a domain
/// group included), as Windows works out the groups of a sign-in by that account (`AuthzInitializeContextFromSid`).
/// Groups that only deny grant nothing and do not count. `false` whenever that cannot be worked out. Nothing is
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
    if !crate::util::is_sid(sid) {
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

// ------------------------------------------------------------------ Zone.Identifier

/// The `Zone.Identifier` stream of exactly the open file `file` (opened relative to its handle, read sharing only,
/// never waiting on an oplock): `None` when it has none, an error when it is larger than `max` bytes.
pub fn read_zone_identifier(file: &File, max: usize) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let stream = match open_relative(
        file,
        ":Zone.Identifier",
        NoWaitOpen::read_exclusive(std::time::Duration::from_secs(1)),
    ) {
        Ok(stream) => stream,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    (&stream).take(max as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::Error::other("the Zone.Identifier stream is too large"));
    }
    Ok(Some(data))
}

// ------------------------------------------------------------------ version resource

/// Largest version resource read.
const MAX_VERSION_INFO: u32 = 4 << 20;

/// The version resource strings of a file nobody but administrators can change (`GetFileVersionInfoExW` opens it by
/// path): `\StringFileInfo` of the first translation, each value cleaned. Empty when there is none.
pub fn version_info(path: &Path) -> VersionEvidence {
    let path_w = wide(path);
    let mut out = VersionEvidence::default();
    let mut ignored = 0u32;
    // SAFETY: the path is NUL-terminated; the buffer is sized by the first call and outlives every pointer
    // VerQueryValueW returns into it, each of which is checked to lie inside it before it is read.
    unsafe {
        let size = GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path_w.as_ptr(), &mut ignored);
        if size == 0 || size > MAX_VERSION_INFO {
            return out;
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let base = buffer.as_mut_ptr() as *mut c_void;
        if GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, path_w.as_ptr(), 0, size, base) == 0 {
            return out;
        }
        let start = base as usize;
        let end = start + size as usize;
        let query = |sub: &str| -> Option<(usize, u32)> {
            let sub_w = wide(sub);
            let mut ptr: *mut c_void = null_mut();
            let mut len = 0u32;
            if VerQueryValueW(base, sub_w.as_ptr(), &mut ptr, &mut len) == 0 || ptr.is_null() {
                return None;
            }
            let p = ptr as usize;
            (p >= start && p < end).then_some((p, len))
        };
        let translation = query(r"\VarFileInfo\Translation")
            .filter(|&(p, len)| len >= 4 && p + 4 <= end && p % 2 == 0)
            .map(|(p, _)| {
                let pair = std::slice::from_raw_parts(p as *const u16, 2);
                format!("{:04x}{:04x}", pair[0], pair[1])
            })
            .unwrap_or_else(|| "040904b0".to_string());
        let text = |key: &str| -> Option<String> {
            let (p, len) = query(&format!(r"\StringFileInfo\{translation}\{key}"))?;
            if p % 2 != 0 {
                return None;
            }
            let room = (end - p) / 2;
            let units = std::slice::from_raw_parts(p as *const u16, (len as usize).min(room).min(4096));
            Some(clean_text(&from_wide(units))).filter(|s| !s.is_empty())
        };
        out.product_name = text("ProductName");
        out.company_name = text("CompanyName");
        out.original_filename = text("OriginalFilename");
        out.file_version = text("FileVersion");
        out.description = text("FileDescription");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verification V2: one reopen per logon session, [`MAX_REOPENS`] in all, and a place comes back when its
    /// thread ends.
    #[test]
    fn reopens_are_capped() {
        let mut reopens = Reopens::default();
        assert!(reopens.take("0x00000000000A0001"));
        assert!(
            !reopens.take("0x00000000000a0001"),
            "one per logon session, whatever the case"
        );
        for i in 2..=MAX_REOPENS {
            assert!(reopens.take(&format!("0x00000000000a000{i}")));
        }
        assert!(!reopens.take("0x00000000000b0001"), "no more than MAX_REOPENS in all");
        reopens.release("0x00000000000a0001");
        assert!(reopens.take("0x00000000000b0001"));
        assert!(!reopens.take("0x00000000000a0001"));
    }

    pub fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("itkj-jit-evidence-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The temp folder may be reached through a short (8.3) name; use the long one.
        let canonical = std::fs::canonicalize(&dir).unwrap();
        std::path::PathBuf::from(parse::plain_drive_text(canonical.to_str().unwrap()).unwrap())
    }

    fn system32_file(name: &str) -> std::path::PathBuf {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        std::path::Path::new(&windows).join("System32").join(name)
    }

    #[test]
    fn hashes_and_identity_come_from_the_handle() {
        let dir = scratch_dir("hash");
        let path = dir.join("a.exe");
        std::fs::write(&path, b"MZ hello world").unwrap();
        let file = open_without_waiting(&path, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(1))).unwrap();
        let facts = file_facts(&file).unwrap();
        assert!(facts.is_plain());
        assert_eq!(facts.links, 1);
        assert_eq!(facts.size, 14);
        let (digest, head) = hash_file(&file, facts.size).unwrap();
        assert_eq!(
            crate::util::hex(&digest),
            crate::util::hex(&Sha256::digest(b"MZ hello world"))
        );
        assert_eq!(head, b"MZ hello");
        assert!(hash_file(&file, 13).is_err(), "a size that does not match is refused");
        assert!(parse::same_path(&final_path(&file).unwrap(), path.to_str().unwrap()));

        // Read sharing only: nobody can open it for writing while it is held.
        let writer = std::fs::OpenOptions::new().write(true).open(&path);
        assert!(writer.is_err());
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_hashes_like_the_original() {
        let dir = scratch_dir("copy");
        let src = dir.join("s.exe");
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        let file = open_without_waiting(&src, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(1))).unwrap();
        let mut out = create_private_file(&dir.join("d.exe")).unwrap();
        let digest = copy_and_hash(&file, data.len() as u64, &mut out).unwrap();
        drop(out);
        assert!(
            create_private_file(&dir.join("d.exe")).is_err(),
            "an existing name is never reused"
        );
        assert_eq!(digest.as_slice(), Sha256::digest(&data).as_slice());
        assert_eq!(std::fs::read(dir.join("d.exe")).unwrap(), data);
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zone_identifier_is_read_from_the_open_file() {
        let dir = scratch_dir("zone");
        let path = dir.join("z.exe");
        std::fs::write(&path, b"MZ").unwrap();
        let how = NoWaitOpen::read_exclusive(std::time::Duration::from_secs(1));
        let file = open_without_waiting(&path, how).unwrap();
        assert_eq!(read_zone_identifier(&file, 8192).unwrap(), None);
        drop(file);
        let stream = format!("{}:Zone.Identifier", path.display());
        std::fs::write(&stream, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        let file = open_without_waiting(&path, how).unwrap();
        let data = read_zone_identifier(&file, 8192).unwrap().unwrap();
        assert_eq!(parse::parse_zone_identifier(&data).zone_id, Some(3));
        assert!(read_zone_identifier(&file, 4).is_err(), "over the limit");
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_files_are_not_protected_and_windows_files_are() {
        let dir = scratch_dir("chain");
        let path = dir.join("c.exe");
        std::fs::write(&path, b"MZ").unwrap();
        let file = open_without_waiting(&path, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(1))).unwrap();
        let reasons = check_chain(&path, FILE_CHANGES, false, Some(&file)).unwrap();
        // Which reasons depends on the account running the test: an administrator's own files pass as owned by a
        // trusted owner, and only a folder further up is then writable by others.
        assert!(
            !reasons.is_empty(),
            "a file in the temp folder can be changed by its user"
        );
        let known = [
            "untrusted_owner",
            "user_writable_file",
            "user_writable_parent",
            "user_writable_ancestor",
        ];
        assert!(reasons.iter().all(|r| known.contains(r)), "{reasons:?}");
        drop(file);

        let whoami = system32_file("whoami.exe");
        let file =
            open_without_waiting(&whoami, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(2))).unwrap();
        assert_eq!(
            check_chain(&whoami, FILE_CHANGES, false, Some(&file)).unwrap(),
            Vec::<&str>::new()
        );
        assert_eq!(
            check_chain(&whoami, FILE_CHANGES, false, None).unwrap(),
            Vec::<&str>::new()
        );
        assert!(matches!(
            check_chain(&whoami, FOLDER_CHANGES, true, None),
            Err(ChainError::WrongKind)
        ));
        assert_eq!(
            check_chain(whoami.parent().unwrap(), FOLDER_CHANGES, true, None).unwrap(),
            Vec::<&str>::new()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_junction_in_the_path_is_refused_not_followed() {
        let dir = scratch_dir("junction");
        let link = dir.join("j");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(system32_file(""))
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed");
        let through = link.join("whoami.exe");
        assert!(matches!(
            check_chain(&through, FILE_CHANGES, false, None),
            Err(ChainError::Link(_))
        ));
        // Opening the file through the junction works (only the last component is opened as itself), but its final
        // path is elsewhere, which is how `collect` notices.
        let file =
            open_without_waiting(&through, NoWaitOpen::read_exclusive(std::time::Duration::from_secs(2))).unwrap();
        assert!(!parse::same_path(
            &final_path(&file).unwrap(),
            through.to_str().unwrap()
        ));
        drop(file);
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_names_only() {
        assert!(nt_name(Path::new(r"C:\x\y.exe")).is_ok());
        assert!(nt_name(Path::new(r"\\?\C:\x\y.exe")).is_ok());
        for p in [
            r"C:\x\..\y.exe",
            r"C:\x\y.exe.",
            r"\\server\s\y.exe",
            r"C:/x/y.exe",
            r"C:\x\\y.exe",
            r"y.exe",
        ] {
            assert!(nt_name(Path::new(p)).is_err(), "{p}");
        }
    }

    #[test]
    fn version_strings_of_a_windows_program() {
        let v = version_info(&system32_file("whoami.exe"));
        assert!(v.company_name.as_deref().unwrap_or("").contains("Microsoft"), "{v:?}");
        assert!(
            v.original_filename
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .starts_with("whoami"),
            "{v:?}"
        );
        assert!(v.file_version.is_some());
        let none = version_info(Path::new(r"C:\does\not\exist.exe"));
        assert!(none.product_name.is_none());
    }

    #[test]
    fn bus_types_match_windows() {
        use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_REMOVAL_POLICY_EXPECT_NO_REMOVAL;
        use windows_sys::Win32::Storage::FileSystem::{
            BusType1394, BusTypeAta, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme, BusTypeRAID, BusTypeSCM,
            BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUfs, BusTypeUnknown, BusTypeUsb,
            BusTypeVirtual, BusTypeiScsi, FILE_DEVICE_DISK,
        };
        assert_eq!(parse::bus_type::UNKNOWN, BusTypeUnknown);
        assert_eq!(parse::bus_type::SCSI, BusTypeScsi);
        assert_eq!(parse::bus_type::ATA, BusTypeAta);
        assert_eq!(parse::bus_type::IEEE_1394, BusType1394);
        assert_eq!(parse::bus_type::USB, BusTypeUsb);
        assert_eq!(parse::bus_type::RAID, BusTypeRAID);
        assert_eq!(parse::bus_type::ISCSI, BusTypeiScsi);
        assert_eq!(parse::bus_type::SAS, BusTypeSas);
        assert_eq!(parse::bus_type::SATA, BusTypeSata);
        assert_eq!(parse::bus_type::SD, BusTypeSd);
        assert_eq!(parse::bus_type::MMC, BusTypeMmc);
        assert_eq!(parse::bus_type::VIRTUAL, BusTypeVirtual);
        assert_eq!(parse::bus_type::FILE_BACKED_VIRTUAL, BusTypeFileBackedVirtual);
        assert_eq!(parse::bus_type::SPACES, BusTypeSpaces);
        assert_eq!(parse::bus_type::NVME, BusTypeNvme);
        assert_eq!(parse::bus_type::SCM, BusTypeSCM);
        assert_eq!(parse::bus_type::UFS, BusTypeUfs);
        assert_eq!(
            parse::REMOVAL_POLICY_EXPECT_NO_REMOVAL,
            CM_REMOVAL_POLICY_EXPECT_NO_REMOVAL
        );
        assert_eq!(parse::FILE_DEVICE_DISK, FILE_DEVICE_DISK);
    }

    /// Only reads: the system volume's identity and its disk's descriptor.
    #[test]
    fn the_system_volume_runs_in_place() {
        let windows = system_windows_dir().unwrap();
        let volume = volume_guid_of(&windows).unwrap();
        assert_eq!(
            volume_guid_of(&system32_file("whoami.exe").to_string_lossy()).unwrap(),
            volume
        );
        assert_eq!(volume_kind(&windows), parse::VolumeKind::System);
        assert_eq!(
            volume_kind(&system32_file("whoami.exe").to_string_lossy()),
            parse::VolumeKind::System
        );
        // The disk under it answers both queries (a virtual machine's or a laptop's disk alike).
        let facts = storage_facts(&open_device(&volume).unwrap());
        assert!(facts.bus_type.is_some() && facts.removable_media.is_some(), "{facts:?}");
        assert!(
            facts.media_removable.is_some() && facts.device_hotplug.is_some(),
            "{facts:?}"
        );
        // A volume that does not exist cannot be examined.
        assert_eq!(
            volume_disks(r"\?\Volume{00000000-0000-0000-0000-000000000000}\"),
            parse::VolumeDisks::default()
        );
        // A drive letter that names no volume is external.
        if let Some(free) = (b'D'..=b'Z')
            .map(|c| format!(r"{}:\", c as char))
            .find(|r| volume_guid_of(r).is_err())
        {
            assert_eq!(
                volume_kind(&format!(r"{free}nowhere\x.exe")),
                parse::VolumeKind::External
            );
        }
    }

    /// Only reads: the disks behind the system volume, their device interfaces, and each device-node chain up to the
    /// root. What they report depends on the machine (a virtual machine's disk may expect removal), so this only checks
    /// that every step returns.
    #[test]
    fn the_device_tree_walk_behind_the_system_volume_returns() {
        let volume = volume_guid_of(&system_windows_dir().unwrap()).unwrap();
        let numbers = volume_disk_numbers(&open_device(&volume).unwrap());
        let listed = numbers.as_deref().and_then(disk_interfaces);
        for &(number, (devinst, facts)) in listed.as_deref().unwrap_or_default() {
            let chain = device_chain(devinst);
            eprintln!("disk {number}: {facts:?}, chain {chain:?}");
        }
        eprintln!("{:?}", volume_disks(&volume));
        // A device node that does not exist is not walked.
        assert_eq!(device_chain(u32::MAX), None);
        // No disk has this number.
        assert_eq!(disk_interfaces(&[u32::MAX]).map(|found| found.is_empty()), Some(true));
    }

    /// Lab: run with an external USB disk that Windows reports as a fixed drive (`DRIVE_FIXED`), formatted NTFS; set
    /// `ITKJ_LAB_USB_FIXED_ROOT` to its root (for example `E:\`). It must be external, so programs on it are staged.
    #[test]
    #[ignore]
    fn lab_a_fixed_usb_disk_is_external() {
        let root = std::env::var("ITKJ_LAB_USB_FIXED_ROOT").expect("set ITKJ_LAB_USB_FIXED_ROOT");
        assert!(on_fixed_drive(&root), "the lab disk must report DRIVE_FIXED");
        let facts = storage_facts(&open_device(&volume_guid_of(&root).unwrap()).unwrap());
        assert_eq!(facts.bus_type, Some(parse::bus_type::USB), "{facts:?}");
        assert_eq!(volume_kind(&root), parse::VolumeKind::External);
    }

    /// Lab: run once for each carry-in disk, formatted NTFS with a drive letter: a Thunderbolt or USB4 NVMe enclosure,
    /// a disk on an eSATA port, a disk in a hot-swap SATA bay, and a Storage Spaces volume over USB disks. Set
    /// `ITKJ_LAB_EXTERNAL_ROOT` to its root (for example `E:\`). Each must be external, so programs on it are staged.
    #[test]
    #[ignore]
    fn lab_a_carry_in_disk_is_external() {
        let root = std::env::var("ITKJ_LAB_EXTERNAL_ROOT").expect("set ITKJ_LAB_EXTERNAL_ROOT");
        eprintln!("{:?}", volume_disks(&volume_guid_of(&root).unwrap()));
        assert_eq!(volume_kind(&root), parse::VolumeKind::External);
    }

    /// Lab: run with a second internal NVMe or SATA disk (not the system disk, on a motherboard slot or a port that
    /// is not hot-plug capable), formatted NTFS with a drive letter; set `ITKJ_LAB_INTERNAL_ROOT` to its root. It must
    /// be internal, so programs on it run in place.
    #[test]
    #[ignore]
    fn lab_a_second_internal_disk_runs_in_place() {
        let root = std::env::var("ITKJ_LAB_INTERNAL_ROOT").expect("set ITKJ_LAB_INTERNAL_ROOT");
        let disks = volume_disks(&volume_guid_of(&root).unwrap());
        eprintln!("{disks:?}");
        assert!(parse::volume_disks_internal(&disks), "{disks:?}");
        assert_eq!(volume_kind(&root), parse::VolumeKind::Internal);
    }

    #[test]
    fn full_path_names() {
        assert_eq!(full_path_name(r"C:\a\b.exe").unwrap(), r"C:\a\b.exe");
        assert_eq!(full_path_name(r"C:\a\..\b.exe").unwrap(), r"C:\b.exe");
    }
}
