//! The Files panel on Windows.
//!
//! Every path is opened one component at a time with `NtCreateFile`, relative to the folder before it, starting at
//! the drive's root and opening each component as itself (`FILE_OPEN_REPARSE_POINT`). A junction or a symbolic link
//! anywhere in a path is therefore seen as what it is, and the open stops there: no link is followed, not even one
//! that a user swaps in while the agent is on its way down. A link is shown with its target, and the technician opens
//! that target by its own path.
//!
//! Before a drive's root is opened, the device behind its letter is checked: only local disks are opened. A mapped
//! drive would make Windows sign in to that server as this computer.
//!
//! Content (hash, version, signature, download) is read only from files that are neither credential stores nor only
//! in the cloud, and never through a link. Changes take a handle that denies others writing and deleting, check that
//! the item is still what the technician saw, and change that handle's file, so the check and the change concern the
//! same file.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_OPERATION_ABORTED,
    HANDLE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, FileIdBothDirectoryInfo,
    FileIdBothDirectoryRestartInfo, FileIdInfo, FileStandardInfo, GetDiskFreeSpaceExW, GetDriveTypeW,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetLogicalDrives, GetVolumeInformationByHandleW,
    GetVolumePathNamesForVolumeNameW, QueryDosDeviceW, SetFileInformationByHandle, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_ID_BOTH_DIR_INFO,
    FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_RENAME_INFO, FILE_STANDARD_INFO, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::path::{self, LocalPath};
use super::pe::{self, ReadAt};
use super::{
    actual_json, attribute_names, cloud_folder, cloud_only, exact_time, local_path, not_kept, not_protected, protected, Entry, Expect,
    Facts, ListParams, Problem, MAX_ENTRIES, MAX_TRANSFER_BYTES,
};
use crate::ghost::winutil::{sid_to_account, wide};

#[path = "tree.rs"]
mod tree;
pub use tree::{copy, delete_tree, move_item, new_folder, summary};
#[path = "scan.rs"]
pub mod scan;
#[path = "empty.rs"]
mod empty;
pub use empty::empty;
#[path = "profile.rs"]
mod profile;
pub use profile::remove as remove_profile;
#[path = "watch.rs"]
mod watch;

// ------------------------------------------------------------------- native opens

const STATUS_OPLOCK_BREAK_IN_PROGRESS: i32 = 0x108;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
const STATUS_NO_MEDIA_IN_DEVICE: i32 = 0xC000_0178_u32 as i32;
const STATUS_IO_REPARSE_TAG_NOT_HANDLED: i32 = 0xC000_0279_u32 as i32;

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x100;
const FILE_OPEN_BY_FILE_ID: u32 = 0x2000;
/// Lets the backup and restore privileges count, where the thread has them on.
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x20_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

const FILE_READ_DATA: u32 = 0x1;
const FILE_LIST_DIRECTORY: u32 = 0x1;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_TRAVERSE: u32 = 0x20;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const READ_CONTROL: u32 = 0x2_0000;
const SYNCHRONIZE: u32 = 0x10_0000;

const SHARE_READ: u32 = 0x1;
const SHARE_WRITE: u32 = 0x2;
const SHARE_DELETE: u32 = 0x4;
const SHARE_ALL: u32 = SHARE_READ | SHARE_WRITE | SHARE_DELETE;

const ATTRIBUTE_READ_ONLY: u32 = 0x1;
const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATTRIBUTE_NORMAL: u32 = 0x80;
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const SYMLINK_FLAG_RELATIVE: u32 = 1;
/// Reparse tags with this bit stand for another name (junctions, symbolic links): those are links.
const NAME_SURROGATE: u32 = 0x2000_0000;

const FILE_RENAME_INFORMATION: u32 = 10;
const FILE_HARD_LINK_INFORMATION: u32 = 46;

/// How long deleting an item may wait for a program that was asked to let go of it.
const DELETE_WITHIN: Duration = Duration::from_secs(15);
/// The same for all items of a folder together.
const DELETE_ALL_WITHIN: Duration = Duration::from_secs(5 * 60);

/// How long renaming a folder may wait for whoever has something in it open.
const RENAME_WITHIN: Duration = Duration::from_secs(5);

/// How long an open waits for a cooperating holder (the search indexer, a scanner) to let go.
const PATIENCE: Duration = Duration::from_secs(2);
/// How long hashing may take: the server waits about five minutes for the answer.
const HASH_TIME: Duration = Duration::from_secs(240);
/// Larger files are not checked for a signature in the properties (it reads the whole file).
const MAX_SIGNATURE_BYTES: u64 = 256 * 1024 * 1024;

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
    fn NtQueryInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
    ) -> i32;
    fn NtSetInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IoStatusBlock,
        file_information: *const c_void,
        length: u32,
        file_information_class: u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy)]
struct How {
    access: u32,
    share: u32,
    options: u32,
    disposition: u32,
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `NtCreateFile` of `name`: relative to `root`, or a full NT name when there is none. Never waits on an
/// opportunistic lock (a user may take one on any file they can read and never let go); an open that has to is
/// retried, as is one that conflicts with someone's sharing, until [`PATIENCE`] runs out. Errors are NT statuses.
fn nt_create(root: Option<&File>, name: &[u16], how: How) -> Result<File, i32> {
    nt_create_within(root, name, how, PATIENCE)
}

/// [`nt_create`] with its own patience: none at all where items in use are simply left.
///
/// Below a folder, `name` is one name. Windows makes none with a separator in it, but another system may have written
/// one to the drive, and it would lead elsewhere, through links on the way as well: such an item is not opened.
fn nt_create_within(root: Option<&File>, name: &[u16], how: How, patience: Duration) -> Result<File, i32> {
    let separator = |c: &u16| [u16::from(b'\\'), u16::from(b'/'), u16::from(b':')].contains(c);
    if root.is_some() && how.options & FILE_OPEN_BY_FILE_ID == 0 && name.iter().any(separator) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    if name.len() * 2 > usize::from(u16::MAX) {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let unicode = UnicodeString {
        length: (name.len() * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
        buffer: name.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: root.map_or(null_mut(), |f| f.as_raw_handle() as HANDLE),
        object_name: &unicode,
        attributes: if how.options & FILE_OPEN_BY_FILE_ID != 0 { 0 } else { OBJ_CASE_INSENSITIVE },
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    let deadline = Instant::now() + patience;
    loop {
        let mut handle: HANDLE = null_mut();
        let mut status_block = IoStatusBlock {
            status: 0,
            information: 0,
        };
        // SAFETY: every pointer refers to a live local (the name outlives the call); a handle that is returned is
        // owned by the `File` made from it.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                how.access | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                null(),
                if how.disposition == FILE_CREATE { ATTRIBUTE_NORMAL } else { 0 },
                how.share,
                how.disposition,
                how.options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                null(),
                0,
            )
        };
        match status {
            STATUS_OPLOCK_BREAK_IN_PROGRESS => {
                // The holder was asked to let go; this handle is not used and the open is tried again.
                // SAFETY: the create returned a handle that nothing else owns.
                drop(unsafe { File::from_raw_handle(handle as _) });
            }
            STATUS_SHARING_VIOLATION => {}
            s if s < 0 => return Err(s),
            // SAFETY: a successful create returned a valid handle that `File` now owns.
            _ => return Ok(unsafe { File::from_raw_handle(handle as _) }),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(status);
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(20)));
    }
}

fn status_text(status: i32) -> String {
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => "not found".into(),
        STATUS_OBJECT_NAME_INVALID => "its name is not one that Windows makes".into(),
        STATUS_ACCESS_DENIED => "access is denied".into(),
        STATUS_SHARING_VIOLATION => "in use: another program has it open and does not share it".into(),
        STATUS_OPLOCK_BREAK_IN_PROGRESS => "another program holds a lock on it and does not let go".into(),
        STATUS_NOT_A_DIRECTORY => "not a folder".into(),
        STATUS_FILE_IS_A_DIRECTORY => "a folder, not a file".into(),
        STATUS_OBJECT_NAME_COLLISION => "an item with that name already exists".into(),
        STATUS_DELETE_PENDING => "it is being deleted".into(),
        STATUS_NO_MEDIA_IN_DEVICE => "there is no disk in the drive".into(),
        STATUS_IO_REPARSE_TAG_NOT_HANDLED => {
            "Windows has nothing on this device that opens this kind of file (its reparse point has no handler)".into()
        }
        // SAFETY: plain conversion of a status code.
        s => io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(s) } as i32).to_string(),
    }
}

fn fail(p: &LocalPath, status: i32) -> Problem {
    Problem::Failed(format!("{}: {}", p.display(), status_text(status)))
}

fn io_fail(p: &LocalPath, e: io::Error) -> Problem {
    Problem::Failed(format!("{}: {e}", p.display()))
}

fn not_found(status: i32) -> bool {
    matches!(status, STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
}

// --------------------------------------------------------------------------- facts

/// What a handle says about its file.
#[derive(Debug, Clone, Copy)]
pub struct Info {
    pub attributes: u32,
    pub tag: u32,
    pub size: u64,
    pub links: u32,
    pub directory: bool,
    pub created: i64,
    pub modified: i64,
    pub accessed: i64,
    /// When anything about it last changed, its name and its folder included; programs cannot set it as they can the
    /// other times. 0 where the file system has no such time.
    pub changed: i64,
}

impl Info {
    /// A junction, symbolic link, or another reparse point that stands for another name.
    pub fn link(&self) -> bool {
        self.attributes & ATTRIBUTE_REPARSE_POINT != 0 && self.tag & NAME_SURROGATE != 0
    }

    pub fn facts(&self) -> Facts {
        let kind = if self.link() {
            "link"
        } else if self.directory {
            "folder"
        } else {
            "file"
        };
        Facts {
            kind,
            size: if kind == "file" { self.size } else { 0 },
            modified: exact_time(self.modified),
        }
    }
}

fn query<T: Default>(f: &File, class: i32) -> io::Result<T> {
    let mut v = T::default();
    // SAFETY: `v` is a plain-data struct of the size passed; the handle is valid while `f` lives.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle() as HANDLE,
            class,
            &mut v as *mut T as *mut c_void,
            std::mem::size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(v)
}

pub fn info_of(f: &File) -> io::Result<Info> {
    let basic: FILE_BASIC_INFO = query(f, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = query(f, FileStandardInfo)?;
    let tag = if basic.FileAttributes & ATTRIBUTE_REPARSE_POINT != 0 {
        query::<FILE_ATTRIBUTE_TAG_INFO>(f, FileAttributeTagInfo)?.ReparseTag
    } else {
        0
    };
    Ok(Info {
        attributes: basic.FileAttributes,
        tag,
        size: standard.EndOfFile.max(0) as u64,
        links: standard.NumberOfLinks,
        directory: standard.Directory != 0,
        created: basic.CreationTime,
        modified: basic.LastWriteTime,
        accessed: basic.LastAccessTime,
        changed: basic.ChangeTime,
    })
}

fn file_id(f: &File) -> io::Result<(u64, [u8; 16])> {
    let id: FILE_ID_INFO = query(f, FileIdInfo)?;
    Ok((id.VolumeSerialNumber, id.FileId.Identifier))
}

/// The full name of an open file, on its drive letter, with long names (`C:\Windows\System32\config\SAM` also when it
/// was opened as `C:\WINDOWS\SYSTEM~1\config\SAM`).
fn final_path(f: &File) -> Option<LocalPath> {
    LocalPath::parse(&final_text(f)?).ok()
}

/// The same as text, also for a name that [`LocalPath::parse`] does not take.
fn final_text(f: &File) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: the buffer has the length passed; the handle is valid while `f` lives.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                f.as_raw_handle() as HANDLE,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        if n == 0 {
            return None;
        }
        if n >= buf.len() {
            if n > 40_000 {
                return None;
            }
            buf.resize(n + 1, 0);
            continue;
        }
        let text = String::from_utf16_lossy(&buf[..n]);
        return text.strip_prefix(r"\\?\").map(str::to_string);
    }
}

/// The other names of a file with more than one (hard links): each as a full path.
fn hard_link_names(f: &File) -> io::Result<Vec<LocalPath>> {
    let mut buf = vec![0u64; 8 * 1024];
    let mut status_block = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: the buffer has the length passed; the handle is valid while `f` lives.
    let status = unsafe {
        NtQueryInformationFile(
            f.as_raw_handle() as HANDLE,
            &mut status_block,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 8) as u32,
            FILE_HARD_LINK_INFORMATION,
        )
    };
    if status < 0 {
        return Err(io::Error::other(status_text(status)));
    }
    // SAFETY: the buffer is plain bytes of this length.
    let all = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
    let b = &all[..status_block.information.min(all.len())];
    let u32_at = |at: usize| b.get(at..at + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    let entries = u32_at(4).unwrap_or(0) as usize;
    let mut names = Vec::new();
    let mut at = 8usize;
    for _ in 0..entries.min(1024) {
        let next = u32_at(at).ok_or_else(|| io::Error::other("short link list"))? as usize;
        let parent = b.get(at + 8..at + 16).ok_or_else(|| io::Error::other("short link list"))?;
        let len = u32_at(at + 16).ok_or_else(|| io::Error::other("short link list"))? as usize;
        let name_bytes = b.get(at + 20..at + 20 + len * 2).ok_or_else(|| io::Error::other("short link list"))?;
        let name: Vec<u16> = name_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let id: Vec<u16> = parent.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let folder = nt_create(
            Some(f),
            &id,
            How {
                access: FILE_READ_ATTRIBUTES,
                share: SHARE_ALL,
                options: FILE_OPEN_BY_FILE_ID | FILE_DIRECTORY_FILE,
                disposition: FILE_OPEN,
            },
        )
        .map_err(|s| io::Error::other(status_text(s)))?;
        let folder = final_path(&folder).ok_or_else(|| io::Error::other("a folder of the file has no name"))?;
        names.push(folder.child(&String::from_utf16_lossy(&name)));
        if next == 0 {
            break;
        }
        at += next;
    }
    Ok(names)
}

/// Refuses content of an open file whose real name, or any other name it has, is a credential store.
fn check_names(f: &File, info: &Info, shown: &LocalPath) -> Result<(), Problem> {
    let real = final_path(f)
        .ok_or_else(|| Problem::Failed(format!("{}: Windows did not say the item's full name", shown.display())))?;
    not_protected(&real)?;
    if !info.directory && info.links > 1 {
        let names = hard_link_names(f).map_err(|e| {
            Problem::Refused(format!(
                "{} has {} names and they could not all be checked ({e}); its content is not read",
                shown.display(),
                info.links
            ))
        })?;
        for n in &names {
            not_protected(n)?;
        }
    }
    Ok(())
}

// --------------------------------------------------------------------------- drives

/// The device a drive letter stands for (`\Device\HarddiskVolume3`).
fn dos_device(letter: char) -> Option<String> {
    let name = wide(format!("{letter}:"));
    let mut buf = vec![0u16; 2048];
    // SAFETY: NUL-terminated name; the buffer has the length passed.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(n.min(buf.len()));
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Whether a drive's device is a local disk. Everything else is refused, network drives first of all: opening one
/// as SYSTEM signs in to its server as this computer.
pub fn classify_device(target: &str) -> Result<(), &'static str> {
    let t = target.to_ascii_lowercase();
    if t.starts_with(r"\??\") || t.starts_with(r"\dosdevices\") || t.starts_with(r"\global??\") {
        return Err("a substituted drive (subst); open the folder it stands for instead");
    }
    if ["mup", "redirector", "lanman", "webdav", "rdpdr", "netdrive", r"\device\csc"]
        .iter()
        .any(|n| t.contains(n))
    {
        return Err("a network drive");
    }
    if [r"\device\harddisk", r"\device\cdrom", r"\device\floppy"]
        .iter()
        .any(|p| t.starts_with(p))
    {
        return Ok(());
    }
    Err("not a local disk")
}

fn check_drive(letter: char) -> Result<(), Problem> {
    match dos_device(letter) {
        None => Err(Problem::Failed(format!("there is no drive {letter}: on this device"))),
        Some(device) => classify_device(&device)
            .map_err(|why| Problem::Refused(format!("{letter}: is {why}; only local drives are opened"))),
    }
}

/// A drive's root folder, after checking that the drive is a local disk.
fn open_root(letter: char, access: u32) -> Result<File, Problem> {
    check_drive(letter)?;
    let name = utf16(&format!(r"\??\{letter}:\"));
    nt_create(
        None,
        &name,
        How {
            access: access | FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            share: SHARE_ALL,
            options: FILE_DIRECTORY_FILE,
            disposition: FILE_OPEN,
        },
    )
    .map_err(|s| fail(&LocalPath::root(letter), s))
}

/// The label and the file system of the volume an open item is on.
fn volume_names(f: &File) -> Option<(String, String)> {
    let mut label = vec![0u16; 261];
    let mut fs = vec![0u16; 64];
    // SAFETY: the buffers have the lengths passed; the handle is valid while `f` lives.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            f.as_raw_handle() as HANDLE,
            label.as_mut_ptr(),
            label.len() as u32,
            null_mut(),
            null_mut(),
            null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    } != 0;
    let text = |b: &[u16]| {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf16_lossy(&b[..end])
    };
    ok.then(|| (text(&label), text(&fs)))
}

/// The volume's serial number, which it gets when it is formatted.
fn volume_serial(f: &File) -> Option<u32> {
    let mut serial = 0;
    // SAFETY: the output is a local; the handle is valid while `f` lives, and what is not asked for is null.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            f.as_raw_handle() as HANDLE,
            null_mut(),
            0,
            &mut serial,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        )
    } != 0;
    ok.then_some(serial)
}

/// The size of a local drive and what is free on it.
fn drive_space(letter: char) -> Option<(u64, u64)> {
    let root = wide(format!("{letter}:\\"));
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: NUL-terminated root path; the outputs are locals.
    let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, null_mut()) } != 0;
    ok.then_some((total, free))
}

/// `GetDriveTypeW`: a disk that stays in the device.
const DRIVE_FIXED: u32 = 3;

fn drive_json(letter: char) -> Value {
    let name = format!("{letter}:\\");
    let root_w = wide(&name);
    // SAFETY: NUL-terminated root path of a drive already found to be a local disk.
    let kind = match unsafe { GetDriveTypeW(root_w.as_ptr()) } {
        2 => "removable",
        DRIVE_FIXED => "fixed",
        5 => "cdrom",
        6 => "ram",
        _ => "other",
    };
    let root = match open_root(letter, 0) {
        Ok(r) => r,
        Err(Problem::Failed(e) | Problem::Refused(e) | Problem::Partial(e, _)) => {
            return json!({ "name": name, "path": name, "kind": kind, "ready": false, "error": e })
        }
        Err(Problem::Stale(_)) => return json!({ "name": name, "path": name, "kind": kind, "ready": false }),
    };
    let (label, fs) = volume_names(&root).unzip();
    let (total, free) = drive_space(letter).unzip();
    json!({
        "name": name,
        "path": name,
        "kind": kind,
        "ready": true,
        "label": label.filter(|l| !l.is_empty()),
        "file_system": fs.filter(|l| !l.is_empty()),
        "size": total,
        "free": free,
    })
}

/// `files.drives`: the local drives, and the drive letters that are refused with the reason.
pub fn drives() -> Result<Value, Problem> {
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    let mut refused = Vec::new();
    for i in 0..26u8 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let Some(device) = dos_device(letter) else {
            continue;
        };
        match classify_device(&device) {
            Ok(()) => drives.push(drive_json(letter)),
            Err(why) => refused.push(json!({ "name": format!("{letter}:\\"), "why": why })),
        }
    }
    Ok(json!({ "drives": drives, "refused": refused }))
}

// --------------------------------------------------------------------------- walking

/// A folder in a path, opened as itself relative to the one before it. A link is refused with its target. Folders on
/// the way are only passed through; `list` opens one to read its entries.
fn open_folder_in(parent: &File, name: &str, at: &LocalPath, list: bool) -> Result<File, Problem> {
    open_folder_with(parent, &utf16(name), at, list, 0, PATIENCE)
}

/// [`open_folder_in`] by the name the disk has, with further `options` and its own patience.
fn open_folder_with(
    parent: &File,
    name: &[u16],
    at: &LocalPath,
    list: bool,
    options: u32,
    patience: Duration,
) -> Result<File, Problem> {
    let how = How {
        access: if list { FILE_LIST_DIRECTORY } else { 0 } | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
        share: SHARE_ALL,
        options: FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | options,
        disposition: FILE_OPEN,
    };
    let f = nt_create_within(Some(parent), name, how, patience).map_err(|s| fail(at, s))?;
    let info = info_of(&f).map_err(|e| io_fail(at, e))?;
    if info.link() {
        return Err(link_refusal(&f, at));
    }
    Ok(f)
}

/// The folder that holds the last component of `p` (the root itself for a drive), each folder opened as itself.
fn open_parent(p: &LocalPath) -> Result<File, Problem> {
    open_parent_within(p, PATIENCE)
}

fn open_parent_within(p: &LocalPath, patience: Duration) -> Result<File, Problem> {
    let mut dir = open_root(p.drive, 0)?;
    let mut at = LocalPath::root(p.drive);
    for name in p.parts.iter().take(p.parts.len().saturating_sub(1)) {
        at.parts.push(name.clone());
        dir = open_folder_with(&dir, &utf16(name), &at, false, 0, patience)?;
    }
    Ok(dir)
}

/// The folder `p`, for listing.
fn open_folder(p: &LocalPath) -> Result<File, Problem> {
    open_folder_within(p, PATIENCE)
}

/// [`open_folder`] with its own patience for each folder on the way.
fn open_folder_within(p: &LocalPath, patience: Duration) -> Result<File, Problem> {
    let parent = open_parent_within(p, patience)?;
    match p.name() {
        None => Ok(parent),
        Some(name) => open_folder_with(&parent, &utf16(name), p, true, 0, patience),
    }
}

/// An item as itself (a link is the link), for its attributes and owner.
fn open_item_in(parent: &File, name: &str, p: &LocalPath, access: u32) -> Result<File, Problem> {
    open_entry_in(parent, &utf16(name), p, access)
}

fn open_entry_in(parent: &File, name: &[u16], p: &LocalPath, access: u32) -> Result<File, Problem> {
    nt_create(
        Some(parent),
        name,
        How {
            access: access | FILE_READ_ATTRIBUTES,
            share: SHARE_ALL,
            options: FILE_OPEN_REPARSE_POINT,
            disposition: FILE_OPEN,
        },
    )
    .map_err(|s| fail(p, s))
}

/// A file's content, for reading: never through a link, never a credential store (by any of its names), never a
/// file that is only in the cloud. `share` never includes delete unless the caller holds the file against deletion
/// itself: the name has to keep naming this file while the content is read.
fn open_data_in(parent: &File, name: &str, p: &LocalPath, share: u32) -> Result<(File, Info), Problem> {
    not_protected(p)?;
    let how = How {
        access: FILE_READ_DATA | FILE_READ_ATTRIBUTES,
        share,
        options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        disposition: FILE_OPEN,
    };
    let first = nt_create(Some(parent), &utf16(name), how).map_err(|s| fail(p, s))?;
    let info = info_of(&first).map_err(|e| io_fail(p, e))?;
    if info.link() {
        return Err(link_refusal(&first, p));
    }
    if cloud_only(info.attributes) {
        return Err(Problem::Refused(format!(
            "{} is only in the cloud: reading it would download it with the user's account",
            p.display()
        )));
    }
    let (file, info) = if info.attributes & ATTRIBUTE_REPARSE_POINT == 0 {
        (first, info)
    } else {
        // Another kind of reparse point (a compressed system file, a deduplicated or synchronized file): the content
        // is read through the driver that owns it. `first` keeps this name on this file meanwhile.
        let second = nt_create(
            Some(parent),
            &utf16(name),
            How {
                options: FILE_NON_DIRECTORY_FILE,
                ..how
            },
        )
        .map_err(|s| fail(p, s))?;
        let same = file_id(&first).map_err(|e| io_fail(p, e))? == file_id(&second).map_err(|e| io_fail(p, e))?;
        if !same {
            return Err(Problem::Failed(format!("{} changed while it was opened", p.display())));
        }
        let info = info_of(&second).map_err(|e| io_fail(p, e))?;
        (second, info)
    };
    check_names(&file, &info, p)?;
    Ok((file, info))
}

// --------------------------------------------------------------------------- links

/// What a reparse point holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reparse {
    pub tag: u32,
    /// The name Windows follows (`\??\C:\target`, `\??\Volume{...}\`, `..\x` for a relative link).
    pub substitute: String,
    /// The name shown for it (`C:\target`), may be empty.
    pub print: String,
    pub relative: bool,
}

/// Reads a `REPARSE_DATA_BUFFER`.
pub fn parse_reparse(b: &[u8]) -> Option<Reparse> {
    let u16_at = |b: &[u8], at: usize| b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let tag = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    let len = usize::from(u16_at(b, 4)?);
    let data = b.get(8..8 + len)?;
    let (header, flags) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => (8, 0),
        IO_REPARSE_TAG_SYMLINK => (12, u32::from_le_bytes(data.get(8..12)?.try_into().ok()?)),
        _ => {
            return Some(Reparse {
                tag,
                substitute: String::new(),
                print: String::new(),
                relative: false,
            })
        }
    };
    let (sub_off, sub_len) = (usize::from(u16_at(data, 0)?), usize::from(u16_at(data, 2)?));
    let (print_off, print_len) = (usize::from(u16_at(data, 4)?), usize::from(u16_at(data, 6)?));
    let names = data.get(header..)?;
    let text = |off: usize, len: usize| {
        let units: Vec<u16> = names
            .get(off..off + len)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    };
    Some(Reparse {
        tag,
        substitute: text(sub_off, sub_len)?,
        print: text(print_off, print_len)?,
        relative: flags & SYMLINK_FLAG_RELATIVE != 0,
    })
}

fn read_reparse(f: &File) -> io::Result<Reparse> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut returned = 0u32;
    // SAFETY: the output buffer has the length passed; the handle is valid while `f` lives.
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle() as HANDLE,
            FSCTL_GET_REPARSE_POINT,
            null(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    parse_reparse(&buf[..(returned as usize).min(buf.len())]).ok_or_else(|| io::Error::other("unreadable link data"))
}

/// Where a link points, as a path the panel can open (`follow`), or why it cannot be opened (`why_not`).
/// `volume_root` gives the drive letter of a volume (`Volume{...}`), when it has one.
pub fn link_json(folder: &LocalPath, r: &Reparse, volume_root: impl Fn(&str) -> Option<char>) -> Value {
    let to_volume = r.substitute.get(4..11).is_some_and(|s| s.eq_ignore_ascii_case("Volume{"));
    let kind = match r.tag {
        IO_REPARSE_TAG_MOUNT_POINT if to_volume => "mount",
        IO_REPARSE_TAG_MOUNT_POINT => "junction",
        IO_REPARSE_TAG_SYMLINK => "symlink",
        _ => "other",
    };
    let shown = if !r.print.is_empty() {
        r.print.clone()
    } else {
        r.substitute.strip_prefix(r"\??\").unwrap_or(&r.substitute).to_string()
    };
    let (follow, why_not) = match resolve_link(folder, r, volume_root) {
        Ok(p) => (Some(p.display()), None),
        Err(why) => (None, Some(why)),
    };
    json!({ "type": kind, "target": shown, "follow": follow, "why_not": why_not })
}

fn resolve_link(folder: &LocalPath, r: &Reparse, volume_root: impl Fn(&str) -> Option<char>) -> Result<LocalPath, String> {
    if r.tag != IO_REPARSE_TAG_MOUNT_POINT && r.tag != IO_REPARSE_TAG_SYMLINK {
        return Err("a kind of link the Files panel does not open".into());
    }
    let checked = |p: LocalPath| LocalPath::parse(&p.display()).map_err(|e| e.to_string());
    if r.tag == IO_REPARSE_TAG_SYMLINK && r.relative {
        // Relative to the folder that holds the link; `\x` starts at that drive's root.
        let target = r.substitute.replace('/', "\\");
        let mut parts = if target.starts_with('\\') {
            Vec::new()
        } else {
            folder.parts.clone()
        };
        for c in target.split('\\').filter(|c| !c.is_empty()) {
            match c {
                "." => {}
                ".." => {
                    parts.pop();
                }
                c => parts.push(c.to_string()),
            }
        }
        return checked(LocalPath {
            drive: folder.drive,
            parts,
        });
    }
    let Some(rest) = r.substitute.strip_prefix(r"\??\") else {
        return Err("it points outside the drives".into());
    };
    if rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("UNC\\")) {
        return Err("it points to a network path, which is never opened".into());
    }
    if rest.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("Volume{")) {
        let end = rest.find('}').ok_or("it points to a volume it does not name properly")?;
        let after = rest[end + 1..].trim_start_matches('\\');
        return match volume_root(&rest[..=end]) {
            Some(letter) => LocalPath::parse(&format!("{letter}:\\{after}")).map_err(|e| e.to_string()),
            None => Err("it points to a volume without a drive letter".into()),
        };
    }
    LocalPath::parse(rest).map_err(|e| e.to_string())
}

/// The drive letter of a volume named `Volume{...}`, when it has one.
fn volume_letter(volume: &str) -> Option<char> {
    let name = wide(format!(r"\\?\{volume}\"));
    let mut buf = vec![0u16; 4096];
    let mut needed = 0u32;
    // SAFETY: NUL-terminated name; the buffer has the length passed.
    let ok = unsafe { GetVolumePathNamesForVolumeNameW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut needed) };
    if ok == 0 {
        return None;
    }
    buf.split(|&c| c == 0).take_while(|s| !s.is_empty()).find_map(|s| {
        let s = String::from_utf16_lossy(s);
        let b = s.as_bytes();
        (b.len() == 3 && b[0].is_ascii_alphabetic() && &b[1..] == b":\\").then(|| (b[0] as char).to_ascii_uppercase())
    })
}

fn link_of(f: &File, at: &LocalPath) -> Value {
    let folder = at.parent().unwrap_or_else(|| at.clone());
    match read_reparse(f) {
        Ok(r) => link_json(&folder, &r, volume_letter),
        Err(e) => json!({ "type": "other", "target": null, "follow": null, "why_not": format!("its target could not be read: {e}") }),
    }
}

fn link_refusal(f: &File, at: &LocalPath) -> Problem {
    let link = link_of(f, at);
    let next = match link["follow"].as_str() {
        Some(t) => format!("; open its target, {t}, instead"),
        None => String::new(),
    };
    Problem::Refused(format!("{} is a link, and links are not followed{next}", at.display()))
}

// --------------------------------------------------------------------------- listing

/// The entries of a folder, and whether there were more than [`MAX_ENTRIES`].
fn enumerate(dir: &File) -> io::Result<(Vec<Entry>, bool)> {
    let mut out = Vec::new();
    let whole = each_entry(dir, |e| {
        if out.len() >= MAX_ENTRIES {
            return false;
        }
        out.push(e);
        true
    })?;
    Ok((out, !whole))
}

/// Hands every entry of a folder to `take` until it answers false. Whether the folder was read to its end.
fn each_entry(dir: &File, mut take: impl FnMut(Entry) -> bool) -> io::Result<bool> {
    let h = dir.as_raw_handle() as HANDLE;
    let mut buf = vec![0u64; 64 * 1024 / 8];
    // Some room past what is handed to Windows, so the fixed part of the last entry can always be copied.
    let usable = (buf.len() * 8 - 128) as u32;
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        let first = class == FileIdBothDirectoryRestartInfo;
        // SAFETY: the buffer is at least `usable` bytes; the handle is valid while `dir` lives.
        let ok = unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr() as *mut c_void, usable) };
        class = FileIdBothDirectoryInfo;
        if ok == 0 {
            // SAFETY: reads the thread's last error.
            let e = unsafe { GetLastError() };
            // An empty drive with FAT or exFAT has no entries at all, not even `.`, and says so this way.
            if e == ERROR_NO_MORE_FILES || (first && e == ERROR_FILE_NOT_FOUND) {
                break;
            }
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        let base = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        loop {
            if offset + std::mem::size_of::<FILE_ID_BOTH_DIR_INFO>() > buf.len() * 8 {
                break;
            }
            // SAFETY: Windows wrote a chain of entries into the buffer; `offset` stays inside it (checked above).
            let info: FILE_ID_BOTH_DIR_INFO = unsafe { std::ptr::read_unaligned(base.add(offset) as *const _) };
            let name_at = offset + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            let units = (info.FileNameLength as usize / 2).min((buf.len() * 8 - name_at) / 2);
            // SAFETY: the name lies inside the buffer (clamped above).
            let name_units: Vec<u16> = (0..units)
                .map(|i| unsafe { std::ptr::read_unaligned(base.add(name_at + i * 2) as *const u16) })
                .collect();
            let (name, raw) = match String::from_utf16(&name_units) {
                Ok(name) => (name, None),
                Err(_) => (String::from_utf16_lossy(&name_units), Some(name_units.into_boxed_slice())),
            };
            if name != "." && name != ".." {
                let reparse = info.FileAttributes & ATTRIBUTE_REPARSE_POINT != 0;
                let tag = if reparse { info.EaSize } else { 0 };
                let more = take(Entry {
                    name,
                    raw,
                    folder: info.FileAttributes & ATTRIBUTE_DIRECTORY != 0,
                    link: reparse && tag & NAME_SURROGATE != 0,
                    size: info.EndOfFile.max(0) as u64,
                    allocated: info.AllocationSize.max(0) as u64,
                    id: info.FileId,
                    modified: info.LastWriteTime,
                    created: info.CreationTime,
                    changed: info.ChangeTime,
                    attributes: info.FileAttributes,
                    tag,
                });
                if !more {
                    return Ok(false);
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
    Ok(true)
}

fn entry_json(dir: &File, folder: &LocalPath, e: &Entry) -> Value {
    let path = folder.child(&e.name);
    let mut v = json!({
        "name": e.name,
        "path": path.display(),
        "kind": e.kind(),
        "folder": e.folder,
        "size": (!e.folder && !e.link).then_some(e.size),
        "modified": exact_time(e.modified),
        "created": exact_time(e.created),
        "attributes": attribute_names(e.attributes),
        "cloud_only": if e.folder { cloud_folder(e.attributes) } else { cloud_only(e.attributes) },
        "protected": protected(&path),
        "link": null,
    });
    if e.link {
        v["link"] = match open_entry_in(dir, &e.units(), &path, 0) {
            Ok(f) => link_of(&f, &path),
            Err(Problem::Failed(why) | Problem::Refused(why) | Problem::Partial(why, _)) => {
                json!({ "type": "other", "target": null, "follow": null, "why_not": why })
            }
            Err(Problem::Stale(_)) => Value::Null,
        };
    }
    v
}

/// `files.list`: one page of a folder.
pub fn list(p: &ListParams) -> Result<Value, Problem> {
    let path = local_path(&p.path)?;
    let dir = open_folder(&path)?;
    let (entries, truncated) = enumerate(&dir).map_err(|e| io_fail(&path, e))?;
    let (page, total) = super::page(entries, p);
    let mut items: Vec<Value> = page.iter().map(|e| entry_json(&dir, &path, e)).collect();
    profile::mark(&dir, &path, &mut items);
    Ok(json!({
        "path": path.display(),
        "parent": path.parent().map(|p| p.display()),
        "protected": protected(&path),
        "items": items,
        "total": total,
        "offset": p.offset,
        "truncated": truncated,
    }))
}

// --------------------------------------------------------------------------- reading

fn owner_of(f: &File) -> Option<String> {
    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the outputs are locals; the descriptor is freed below.
    let rc = unsafe {
        GetSecurityInfo(
            f.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != 0 {
        return None;
    }
    let name = (!owner.is_null()).then(|| sid_to_account(owner));
    // SAFETY: allocated by GetSecurityInfo; `owner` points into it and is not used after this.
    unsafe { LocalFree(descriptor as _) };
    name.filter(|n| !n.is_empty())
}

/// SHA-256 of a file's content, read from its handle.
fn sha256_of(f: &File, p: &LocalPath, within: Duration) -> Result<String, Problem> {
    let deadline = Instant::now() + within;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut reader = f;
    loop {
        let n = reader.read(&mut buf).map_err(|e| io_fail(p, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if Instant::now() > deadline {
            return Err(Problem::Failed(format!("{}: hashing took too long and was stopped", p.display())));
        }
    }
    Ok(hex(&hasher.finalize()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `files.properties`.
pub fn properties(path: &LocalPath) -> Result<Value, Problem> {
    let parent = open_parent(path)?;
    let (item, name) = match path.name() {
        None => (open_root(path.drive, READ_CONTROL)?, path.display()),
        Some(name) => (open_item_in(&parent, name, path, READ_CONTROL)?, name.to_string()),
    };
    let info = info_of(&item).map_err(|e| io_fail(path, e))?;
    let facts = info.facts();
    let mut v = json!({
        "path": path.display(),
        "name": name,
        "kind": facts.kind,
        "size": (facts.kind == "file").then_some(info.size),
        "created": exact_time(info.created),
        "modified": exact_time(info.modified),
        "accessed": exact_time(info.accessed),
        "attributes": attribute_names(info.attributes),
        "cloud_only": cloud_only(info.attributes),
        "links": info.links,
        "owner": owner_of(&item),
        "protected": protected(path),
        "link": null,
        "version": null,
        "signature": null,
        "content": null,
    });
    if info.link() {
        v["link"] = link_of(&item, path);
        return Ok(v);
    }
    if facts.kind != "file" {
        return Ok(v);
    }
    if let Some(why) = protected(path) {
        v["content"] = json!(format!("{why}: listed, never read"));
        return Ok(v);
    }
    if cloud_only(info.attributes) {
        v["content"] = json!("only in the cloud: reading it would download it");
        return Ok(v);
    }
    if info.size == 0 {
        return Ok(v);
    }
    drop(item);
    match open_data_in(&parent, &name, path, SHARE_READ | SHARE_WRITE) {
        Ok((data, info)) => {
            if info.size >= 64 {
                v["version"] = pe::version_blob(&data, info.size)
                    .and_then(|b| pe::parse_version(&b))
                    .unwrap_or(Value::Null);
            }
            if super::signature::signable(&name) {
                v["signature"] = if info.size <= MAX_SIGNATURE_BYTES {
                    super::signature::check(&path.display(), &data)
                } else {
                    json!({ "state": "not_checked", "why": "the file is larger than 256 MiB" })
                };
            }
        }
        Err(Problem::Failed(e) | Problem::Refused(e) | Problem::Partial(e, _)) => v["content"] = json!(e),
        Err(Problem::Stale(_)) => {}
    }
    Ok(v)
}

/// `files.hash`.
pub fn hash(path: &LocalPath) -> Result<Value, Problem> {
    not_protected(path)?;
    let name = path
        .name()
        .ok_or_else(|| Problem::Failed("a drive has no content to hash".into()))?;
    let parent = open_parent(path)?;
    let (file, info) = open_data_in(&parent, name, path, SHARE_READ | SHARE_WRITE)?;
    let sha256 = sha256_of(&file, path, HASH_TIME)?;
    Ok(json!({
        "path": path.display(),
        "sha256": sha256,
        "size": info.size,
        "modified": exact_time(info.modified),
    }))
}

/// `files.download`: the file opened for streaming, with what it is and its name.
pub fn open_for_download(path: &LocalPath) -> Result<(File, Facts, String), Problem> {
    not_protected(path)?;
    let name = path
        .name()
        .ok_or_else(|| Problem::Failed("a drive cannot be downloaded; open it and pick a file".into()))?;
    let parent = open_parent(path)?;
    let (file, info) = open_data_in(&parent, name, path, SHARE_READ | SHARE_WRITE)?;
    if info.size > MAX_TRANSFER_BYTES {
        return Err(Problem::Refused(format!(
            "{} is {} MiB; downloads are limited to {} MiB",
            path.display(),
            info.size.div_ceil(1024 * 1024),
            MAX_TRANSFER_BYTES / (1024 * 1024)
        )));
    }
    Ok((file, info.facts(), name.to_string()))
}

// --------------------------------------------------------------------------- changing

/// The item a change acts on, as itself, held so nobody else writes to it, renames it, or deletes it meanwhile.
/// `Ok(None)` when nothing has that name.
fn open_for_change(parent: &File, name: &str, p: &LocalPath) -> Result<Option<(File, Info)>, Problem> {
    open_for_change_with(parent, name, p, 0)
}

fn open_for_change_with(
    parent: &File,
    name: &str,
    p: &LocalPath,
    options: u32,
) -> Result<Option<(File, Info)>, Problem> {
    let f = match nt_create(
        Some(parent),
        &utf16(name),
        How {
            access: DELETE | FILE_READ_ATTRIBUTES,
            share: SHARE_READ,
            options: FILE_OPEN_REPARSE_POINT | options,
            disposition: FILE_OPEN,
        },
    ) {
        Ok(f) => f,
        Err(s) if not_found(s) => return Ok(None),
        Err(s) => return Err(fail(p, s)),
    };
    let info = info_of(&f).map_err(|e| io_fail(p, e))?;
    Ok(Some((f, info)))
}

/// Checks what a change expects against the held item. A hash, when expected, is read through a second handle that
/// shares delete with the held one (which itself keeps everyone else from writing or deleting).
fn check_expect(parent: &File, name: &str, p: &LocalPath, held: Option<&Info>, expect: &Expect) -> Result<(), Problem> {
    let facts = held.map(Info::facts);
    let sha = match (&expect.sha256, &facts) {
        (Some(_), Some(f)) if f.kind == "file" => {
            let (data, _) = open_data_in(parent, name, p, SHARE_READ | SHARE_DELETE)?;
            Some(sha256_of(&data, p, HASH_TIME)?)
        }
        _ => None,
    };
    if expect.matches(facts.as_ref(), sha.as_deref()) {
        Ok(())
    } else {
        Err(Problem::Stale(actual_json(facts.as_ref(), sha.as_deref())))
    }
}

/// Changes that may overwrite or delete must say what they expect.
fn require_expectation(expect: &Expect) -> Result<(), Problem> {
    if expect.says_something() {
        Ok(())
    } else {
        Err(Problem::Failed(
            "the change does not say what it expects to find, so nothing was changed".into(),
        ))
    }
}

/// Renames the file of a handle within its folder (no other folder, never over an existing item). This is the native
/// call on purpose: given a bare name, it renames within the file's own folder, where the Windows API call of the same
/// name would read the name against the agent's current folder and move the file there.
fn rename_handle(f: &File, new_name: &str) -> io::Result<()> {
    rename_handle_in(f, None, new_name)
}

/// Renames the file of a handle to `new_name` in the folder `into` (its own folder when `None`), never over an
/// existing item. Across drives this fails with `ERROR_NOT_SAME_DEVICE`.
fn rename_handle_in(f: &File, into: Option<&File>, new_name: &str) -> io::Result<()> {
    let name = utf16(new_name);
    let name_at = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = (name_at + name.len() * 2).max(std::mem::size_of::<FILE_RENAME_INFO>());
    let mut buf = vec![0u64; size.div_ceil(8) + 1];
    let base = buf.as_mut_ptr() as *mut u8;
    // SAFETY: the buffer holds the struct and the name; the fields are written through raw pointers inside it.
    unsafe {
        let info = base as *mut FILE_RENAME_INFO;
        (*info).Anonymous.Flags = 0;
        (*info).RootDirectory = into.map_or(null_mut(), |d| d.as_raw_handle() as HANDLE);
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), base.add(name_at) as *mut u16, name.len());
    }
    let mut status_block = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: the buffer is `size` bytes of a FILE_RENAME_INFORMATION; the handle is valid while `f` lives.
    let status = unsafe {
        NtSetInformationFile(
            f.as_raw_handle() as HANDLE,
            &mut status_block,
            base as *const c_void,
            size as u32,
            FILE_RENAME_INFORMATION,
        )
    };
    if status < 0 {
        // SAFETY: plain conversion of a status code.
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    Ok(())
}

/// Whether an item was not renamed because it, or something in it, is open: with a lock, which its holder is asked to
/// give up, the call waits and is given up.
fn is_open(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5 | 32)) || e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32)
}

/// [`rename_handle_in`], again and again within `limit` while something in the folder is open, unless it is to `stop`.
/// Windows renames no folder then, and a scan of ours may be what is reading it.
fn rename_in_time(
    held: &File,
    into: Option<&File>,
    to: &str,
    limit: Duration,
    stop: impl Fn() -> bool,
) -> io::Result<()> {
    let until = Instant::now() + limit;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        // One attempt may wait as well, and nothing but its end lets this look at `stop`.
        match watch::within(left.min(Duration::from_secs(1)), || rename_handle_in(held, into, to)) {
            Err(e) if is_open(&e) && !left.is_zero() && !stop() => std::thread::sleep(Duration::from_millis(100)),
            other => return other,
        }
    }
}

/// Why an item was not renamed or moved. For a folder, Windows says no more than that access is denied.
fn not_renamed(p: &LocalPath, folder: bool, e: io::Error) -> Problem {
    if folder && is_open(&e) {
        Problem::Failed(format!(
            "something in {} is open, so nothing was changed: a program uses it, or a scan is reading it",
            p.display()
        ))
    } else {
        io_fail(p, e)
    }
}

/// Deletes the file (or empty folder, or link itself) of a handle opened with delete access.
fn delete_handle(f: &File) -> io::Result<()> {
    delete_handle_within(f, DELETE_WITHIN)
}

/// How long deleting the items of a folder may wait for programs that have them open: for each, and in all. When the
/// time is used up, an item that a program does not let go of at once is left.
#[derive(Debug, Clone, Copy)]
struct Waits {
    each: Duration,
    left: Duration,
}

impl Default for Waits {
    fn default() -> Waits {
        Waits {
            each: DELETE_WITHIN,
            left: DELETE_ALL_WITHIN,
        }
    }
}

impl Waits {
    /// Deleting takes this long also when nobody has the item open, so it neither counts nor is it cut short.
    const AT_ONCE: Duration = Duration::from_millis(50);

    fn limit(&self) -> Duration {
        self.each.min(self.left).max(Waits::AT_ONCE)
    }

    fn took(&mut self, time: Duration) {
        if time >= Waits::AT_ONCE {
            self.left = self.left.saturating_sub(time);
        }
    }

    /// How long opening an item may wait, which comes out of the same time.
    fn patience(&self) -> Duration {
        PATIENCE.min(self.left)
    }

    fn delete(&mut self, f: &File) -> io::Result<()> {
        let began = Instant::now();
        let done = delete_handle_within(f, self.limit());
        self.took(began.elapsed());
        done
    }
}

fn delete_handle_within(f: &File, limit: Duration) -> io::Result<()> {
    // A program that has the file open can be asked to let go, and nothing makes it answer.
    watch::within(limit, || mark_deleted(f)).map_err(|e| {
        if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) {
            io::Error::other("in use: another program has it open and does not let go")
        } else {
            e
        }
    })
}

fn mark_deleted(f: &File) -> io::Result<()> {
    let h = f.as_raw_handle() as HANDLE;
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: plain struct of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            h,
            FileDispositionInfoEx,
            &ex as *const _ as *const c_void,
            std::mem::size_of_val(&ex) as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    // Windows before 10 1809, and file systems without the newer call (FAT on a USB stick), take the older one.
    if matches!(e.raw_os_error(), Some(1 | 50 | 87)) {
        return mark_deleted_as_before(f);
    }
    Err(e)
}

/// [`mark_deleted`] with the call that every Windows and file system knows. It refuses what is read-only, as the
/// Desktop, Documents, and other such folders of every profile are, so that attribute is taken off first.
fn mark_deleted_as_before(f: &File) -> io::Result<()> {
    let info = query::<FILE_BASIC_INFO>(f, FileBasicInfo);
    let (was, changed) = info.map_or((0, 0), |i| (i.FileAttributes, i.ChangeTime));
    let names = query::<FILE_STANDARD_INFO>(f, FileStandardInfo).map_or(1, |s| s.NumberOfLinks);
    let writable = (was & ATTRIBUTE_READ_ONLY != 0)
        .then(|| {
            let how = How {
                access: FILE_WRITE_ATTRIBUTES,
                share: SHARE_ALL,
                options: FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT,
                disposition: FILE_OPEN,
            };
            // No name below the item itself: this is the item again.
            let again = nt_create_within(Some(f), &[], how, Duration::ZERO).ok()?;
            set_attributes(&again, was & !ATTRIBUTE_READ_ONLY, 0).ok()?;
            Some(again)
        })
        .flatten();
    let old = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: plain struct of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle() as HANDLE,
            FileDispositionInfo,
            &old as *const _ as *const c_void,
            std::mem::size_of_val(&old) as u32,
        )
    };
    let done = if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    // It stays, or the file stays under another name: then as it was, also in when it changed, which says whether it was
    // moved in lately (`empty.rs`).
    if let Some(again) = writable.filter(|_| done.is_err() || names > 1) {
        if let Err(e) = set_attributes(&again, was, changed) {
            log::warn!(target: "ghost", "an item that was not deleted is no longer read-only: {e}");
        }
    }
    done
}

/// Sets an item's attributes, and when it changed: with 0, Windows notes the time of this change.
fn set_attributes(f: &File, attributes: u32, changed: i64) -> io::Result<()> {
    let info = FILE_BASIC_INFO {
        // Zero leaves a time as it is, and would leave the attributes as well.
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: changed,
        FileAttributes: if attributes == 0 { ATTRIBUTE_NORMAL } else { attributes },
    };
    // SAFETY: plain struct of the size passed.
    let ok = unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle() as HANDLE,
            FileBasicInfo,
            &info as *const _ as *const c_void,
            std::mem::size_of_val(&info) as u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn already_exists(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(80 | 183))
}

/// `files.rename`: a new name in the same folder.
pub fn rename(path: &LocalPath, new_name: &str, expect: &Expect) -> Result<Value, Problem> {
    let name = path
        .name()
        .ok_or_else(|| Problem::Failed("a drive cannot be renamed".into()))?;
    path::check_new_name(new_name)?;
    let dest = path.parent().unwrap_or_else(|| path.clone()).child(new_name);
    not_protected(path)?;
    not_protected(&dest)?;
    not_kept(path)?;
    require_expectation(expect)?;
    let parent = open_parent(path)?;
    let Some((item, info)) = open_for_change(&parent, name, path)? else {
        return Err(Problem::Stale(actual_json(None, None)));
    };
    check_names(&item, &info, path)?;
    check_expect(&parent, name, path, Some(&info), expect)?;
    rename_in_time(&item, None, new_name, RENAME_WITHIN, || false).map_err(|e| {
        if already_exists(&e) {
            Problem::Failed(format!("an item named {new_name} already exists in that folder; nothing was changed"))
        } else {
            not_renamed(path, info.directory && !info.link(), e)
        }
    })?;
    Ok(json!({ "path": dest.display(), "old_path": path.display(), "kind": info.facts().kind }))
}

/// `files.delete`: a file, an empty folder, or a link itself (never what it points to).
pub fn delete(path: &LocalPath, expect: &Expect) -> Result<Value, Problem> {
    let name = path
        .name()
        .ok_or_else(|| Problem::Failed("a drive cannot be deleted".into()))?;
    not_protected(path)?;
    not_kept(path)?;
    require_expectation(expect)?;
    let parent = open_parent(path)?;
    let Some((item, info)) = open_for_change(&parent, name, path)? else {
        return Err(Problem::Stale(actual_json(None, None)));
    };
    check_names(&item, &info, path)?;
    check_expect(&parent, name, path, Some(&info), expect)?;
    delete_handle(&item).map_err(|e| {
        if e.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY as i32) {
            Problem::Failed(format!(
                "{} is not empty; only empty folders are deleted, so nothing was changed",
                path.display()
            ))
        } else {
            io_fail(path, e)
        }
    })?;
    Ok(json!({ "path": path.display(), "kind": info.facts().kind }))
}

/// Copies a staged upload into `to`, checking its size and hash on the way.
fn copy_staged(staged: &super::transfer::Staged, to: &File, p: &LocalPath) -> Result<(), Problem> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut offset = 0u64;
    let mut writer = to;
    while offset < staged.size {
        let n = (staged.size - offset).min(buf.len() as u64) as usize;
        staged
            .file
            .read_exact_at(offset, &mut buf[..n])
            .ok_or_else(|| Problem::Failed("the staged upload could not be read; nothing was changed".into()))?;
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).map_err(|e| io_fail(p, e))?;
        offset += n as u64;
    }
    if !hex(&hasher.finalize()).eq_ignore_ascii_case(&staged.sha256) {
        return Err(Problem::Failed(
            "the staged upload no longer has the hash it arrived with; nothing was changed".into(),
        ));
    }
    to.sync_all().map_err(|e| io_fail(p, e))
}

/// `files.upload`: moves a staged upload to `target` if `target` is still as expected. The content is first copied
/// into a temporary file in the target's folder (which gives it that folder's permissions); a file being replaced is
/// renamed aside, the new one takes its name, and the old one is deleted. When anything fails, the old file is put
/// back.
pub fn place(
    staged: &super::transfer::Staged,
    target: &LocalPath,
    expect: &Expect,
    transfer_id: &str,
) -> Result<Value, Problem> {
    let name = target
        .name()
        .ok_or_else(|| Problem::Failed("give the file's full path, not a drive".into()))?;
    path::check_new_name(name)?;
    not_protected(target)?;
    require_expectation(expect)?;
    let folder = target.parent().unwrap_or_else(|| target.clone());
    let parent = open_parent(target)?;
    let existing = open_for_change(&parent, name, target)?;
    if let Some((item, info)) = &existing {
        if info.link() {
            return Err(Problem::Failed(format!(
                "{} is a link; it is not replaced. Upload to the path it points to instead",
                target.display()
            )));
        }
        check_names(item, info, target)?;
    }
    check_expect(&parent, name, target, existing.as_ref().map(|(_, i)| i), expect)?;
    if let Some((_, info)) = &existing {
        if info.directory {
            return Err(Problem::Stale(actual_json(Some(&info.facts()), None)));
        }
    }

    let tmp_name = format!("~itkj-{transfer_id}.tmp");
    let tmp_path = folder.child(&tmp_name);
    let tmp = nt_create(
        Some(&parent),
        &utf16(&tmp_name),
        How {
            access: FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            share: 0,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: FILE_CREATE,
        },
    )
    .map_err(|s| fail(&tmp_path, s))?;
    let mut kept_old = None;
    let placed = (|| -> Result<(), Problem> {
        copy_staged(staged, &tmp, &tmp_path)?;
        match &existing {
            None => rename_handle(&tmp, name).map_err(|e| {
                if already_exists(&e) {
                    // Something took the name meanwhile: say what is there now.
                    let now = open_item_in(&parent, name, target, 0)
                        .ok()
                        .and_then(|f| info_of(&f).ok())
                        .map(|i| i.facts());
                    match now {
                        Some(f) => Problem::Stale(actual_json(Some(&f), None)),
                        None => Problem::Stale(json!({ "exists": true })),
                    }
                } else {
                    io_fail(target, e)
                }
            }),
            Some((old, _)) => {
                let old_name = format!("~itkj-{transfer_id}.old");
                rename_handle(old, &old_name).map_err(|e| io_fail(target, e))?;
                if let Err(e) = rename_handle(&tmp, name) {
                    let _ = rename_handle(old, name);
                    return Err(io_fail(target, e));
                }
                if delete_handle(old).is_err() {
                    kept_old = Some(folder.child(&old_name).display());
                }
                Ok(())
            }
        }
    })();
    if let Err(p) = placed {
        let _ = delete_handle(&tmp);
        return Err(p);
    }
    Ok(json!({
        "path": target.display(),
        "size": staged.size,
        "sha256": staged.sha256,
        "replaced": existing.is_some(),
        "kept_old": kept_old,
    }))
}

/// For tests: the facts of an item, opened as itself.
#[cfg(test)]
pub fn facts_of(path: &LocalPath) -> Result<Facts, Problem> {
    let parent = open_parent(path)?;
    let item = open_item_in(&parent, path.name().unwrap_or(""), path, 0)?;
    Ok(info_of(&item).map_err(|e| io_fail(path, e))?.facts())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_a_separator_is_not_opened_below_a_folder() {
        let windows = open_folder(&super::super::windows_folder()).unwrap();
        let how = How {
            access: FILE_READ_ATTRIBUTES,
            share: SHARE_ALL,
            options: FILE_OPEN_REPARSE_POINT,
            disposition: FILE_OPEN,
        };
        let open = |name: &str| nt_create(Some(&windows), &utf16(name), how).map(|_| ());
        assert_eq!(open("System32"), Ok(()));
        for name in [r"System32\drivers", "System32/drivers", "explorer.exe::$DATA", r"\"] {
            assert_eq!(open(name), Err(STATUS_OBJECT_NAME_INVALID), "{name}");
        }
        // The item itself, by no name.
        assert_eq!(open(""), Ok(()));
    }

    #[test]
    fn the_older_call_deletes_what_is_read_only_too() {
        let dir = std::env::temp_dir().join(format!("itkj-old-delete-{}", uuid::Uuid::new_v4().simple()));
        let root = LocalPath::parse(dir.to_str().unwrap()).unwrap();
        std::fs::create_dir_all(dir.join(r"Documents\sub")).unwrap();
        for name in ["file", "two"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::hard_link(dir.join("two"), dir.join("names")).unwrap();
        let read_only = |name: &str| std::fs::metadata(dir.join(name)).unwrap().permissions().readonly();
        for name in ["Documents", "file", "two"] {
            let mut p = std::fs::metadata(dir.join(name)).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(dir.join(name), p).unwrap();
        }
        let parent = open_folder(&root).unwrap();
        let mark = |name: &str| {
            let (f, _) = open_for_change(&parent, name, &root.child(name)).unwrap().unwrap();
            mark_deleted_as_before(&f)
        };
        let changed = || {
            let (f, _) = open_for_change(&parent, "Documents", &root.child("Documents")).unwrap().unwrap();
            query::<FILE_BASIC_INFO>(&f, FileBasicInfo).unwrap().ChangeTime
        };
        let before = changed();
        std::thread::sleep(Duration::from_millis(50));
        assert!(mark("Documents").is_err() && read_only("Documents"), "not empty: it stays as it was");
        assert_eq!(changed(), before);
        std::fs::remove_dir(dir.join(r"Documents\sub")).unwrap();
        for name in ["Documents", "file", "two"] {
            mark(name).unwrap();
            assert!(!dir.join(name).exists(), "{name}");
        }
        assert!(read_only("names"), "the file's other name keeps what it had");
        mark("names").unwrap();
        drop(parent);
        std::fs::remove_dir(&dir).unwrap();
    }
}
