//! Pure helpers for evidence: path syntax, staged file names, magic bytes, `Zone.Identifier`, `MpCmdRun` output,
//! signature states, and Defender platform versions. Nothing here calls Windows, so all of it is unit-tested.

use super::FileType;
use crate::util::{clean_text, clean_text_max};
use crate::wire::{scan_result, signature_state};

/// Longest requested path, in UTF-16 units (contract D6).
pub const MAX_PATH_UNITS: usize = 1024;
/// Largest artifact (4 GiB).
pub const MAX_FILE_SIZE: u64 = 4 << 30;
/// Largest `Zone.Identifier` stream read.
pub const MAX_ZONE_BYTES: usize = 8 * 1024;
/// Largest `MpCmdRun` output kept.
pub const MAX_SCAN_OUTPUT: usize = 64 * 1024;
/// Longest staged file name, extension included.
pub const MAX_STAGED_NAME: usize = 100;

/// `MZ`: a PE image.
const MAGIC_EXE: &[u8] = b"MZ";
/// The OLE compound file header every MSI package starts with.
const MAGIC_MSI: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Names Windows maps to devices, with or without an extension.
const RESERVED: [&str; 26] = [
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$", "CONOUT$",
];

/// Whether a file name (or the part of it before the first dot) is a device name such as `CON` or `nul.txt`.
pub fn is_reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end_matches([' ', '.']);
    RESERVED.iter().any(|r| base.eq_ignore_ascii_case(r))
        // `COM¹`, `LPT²`, `LPT³` are device names too.
        || (base.chars().count() == 4
            && (base.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("COM") || p.eq_ignore_ascii_case("LPT")))
            && base.ends_with(['\u{b9}', '\u{b2}', '\u{b3}']))
}

/// Checks the syntax of a requested artifact path (contract D6, step 1) and returns its file type. Accepts only
/// `X:\dir\name.exe` or `.msi`: no `\\?\`, `\\.\`, UNC, `/`, `.` or `..` components, empty components, `:` after the
/// drive (alternate data streams), wildcard or other characters Windows does not allow in names, control characters,
/// device names, components ending in a dot or a space, and at most [`MAX_PATH_UNITS`] UTF-16 units.
pub fn check_artifact_path(path: &str) -> Result<FileType, String> {
    let rest = check_drive_path(path)?;
    if rest.is_empty() {
        return Err("The path names a drive, not a file.".into());
    }
    let name = rest.rsplit('\\').next().unwrap_or("");
    file_type_of(name).ok_or_else(|| "Only .exe and .msi files can be requested.".to_string())
}

/// Checks the syntax of a requested working folder: the same rules as [`check_artifact_path`] without the extension.
/// A trailing backslash is allowed (`C:\Tools\`); the drive root alone is allowed too.
pub fn check_folder_path(path: &str) -> Result<(), String> {
    let trimmed = if path.len() > 3 {
        path.strip_suffix('\\').unwrap_or(path)
    } else {
        path
    };
    check_drive_path(trimmed).map(|_| ())
}

/// The common rules; returns the part after `X:\`.
fn check_drive_path(path: &str) -> Result<&str, String> {
    let units = path.encode_utf16().count();
    if units == 0 {
        return Err("No path was given.".into());
    }
    if units > MAX_PATH_UNITS {
        return Err(format!("The path is longer than {MAX_PATH_UNITS} characters."));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err("The path contains control characters.".into());
    }
    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err("Network paths and device paths (\\\\server, \\\\?\\, \\\\.\\) are not supported.".into());
    }
    if path.contains('/') {
        return Err("Use backslashes (\\) in the path.".into());
    }
    let b = path.as_bytes();
    if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return Err("The path must be a full path that starts with a drive letter, such as C:\\.".into());
    }
    let rest = &path[3..];
    if rest.is_empty() {
        return Ok(rest);
    }
    for component in rest.split('\\') {
        if component.is_empty() {
            return Err("The path contains an empty folder name (\\\\).".into());
        }
        if component == "." || component == ".." {
            return Err("The path must not contain . or .. folders.".into());
        }
        if component.ends_with(['.', ' ']) {
            return Err("A name in the path ends with a dot or a space.".into());
        }
        if component.contains(':') {
            return Err("Alternate data streams (a colon after the drive) are not supported.".into());
        }
        if component
            .chars()
            .any(|c| matches!(c, '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err("The path contains a character Windows does not allow in names.".into());
        }
        if is_reserved_name(component) {
            return Err("The path contains a device name such as CON or NUL.".into());
        }
    }
    Ok(rest)
}

/// Most hard-link names of one file that are listed and checked.
pub const MAX_LINK_NAMES: usize = 64;

/// Contract D6: a file with several hard-link names runs in place only when its own access rules let nobody but
/// SYSTEM, Administrators, and TrustedInstaller change or delete it and every one of its names is in a protected
/// location. `names` holds, for each listed name, whether its location is protected; `None` when the names could not
/// all be listed. Such a file is never staged: with any doubt it is refused.
pub fn hard_links_acceptable(links: u32, file_admin_only: bool, names: Option<&[bool]>) -> Result<(), String> {
    if links <= 1 {
        return Ok(());
    }
    if !file_admin_only {
        return Err(
            "The file has more than one name (hard link), and someone other than an administrator could change it."
                .into(),
        );
    }
    let Some(names) = names else {
        return Err("The file has more than one name (hard link), and its names could not all be checked.".into());
    };
    if names.len() != links as usize {
        return Err("The file has more than one name (hard link), and its names could not all be checked.".into());
    }
    if names.iter().any(|protected| !protected) {
        return Err(
            "The file has more than one name (hard link), and one of them is in a place others can change.".into(),
        );
    }
    Ok(())
}

/// `STORAGE_BUS_TYPE` values (`winioctl.h`). Only the buses in [`bus_type::INTERNAL`] can hold an internal disk
/// (contract D21); every other value, including ones Windows adds later, is external. `win.rs` tests that they match
/// `windows-sys`.
pub mod bus_type {
    pub const SCSI: i32 = 0x01;
    pub const ATA: i32 = 0x03;
    pub const RAID: i32 = 0x08;
    pub const SAS: i32 = 0x0A;
    pub const SATA: i32 = 0x0B;
    /// A Storage Spaces virtual disk. Its pool's physical disks cannot be listed reliably without the Storage
    /// Management API, so a Spaces disk is always external (contract D21), even when its pool is all internal.
    pub const SPACES: i32 = 0x10;
    pub const NVME: i32 = 0x11;
    pub const SCM: i32 = 0x12;
    pub const UFS: i32 = 0x13;

    // External buses, named for the tests only: the decision needs no list of them.
    #[cfg(test)]
    pub const UNKNOWN: i32 = 0x00;
    #[cfg(test)]
    pub const IEEE_1394: i32 = 0x04;
    #[cfg(test)]
    pub const USB: i32 = 0x07;
    #[cfg(test)]
    pub const ISCSI: i32 = 0x09;
    #[cfg(test)]
    pub const SD: i32 = 0x0C;
    #[cfg(test)]
    pub const MMC: i32 = 0x0D;
    #[cfg(test)]
    pub const VIRTUAL: i32 = 0x0E;
    #[cfg(test)]
    pub const FILE_BACKED_VIRTUAL: i32 = 0x0F;

    /// Buses a disk inside the machine sits on. Network storage (iSCSI, Fibre Channel), virtual and file-backed
    /// disks, Storage Spaces, and the carry-in buses are not here.
    pub const INTERNAL: [i32; 8] = [SCSI, ATA, RAID, SAS, SATA, NVME, SCM, UFS];
}

/// `CM_REMOVAL_POLICY_EXPECT_NO_REMOVAL`: the only removal policy an internal disk and its parents may report.
pub const REMOVAL_POLICY_EXPECT_NO_REMOVAL: u32 = 1;
/// `FILE_DEVICE_DISK`, the `STORAGE_DEVICE_NUMBER.DeviceType` of a disk.
pub const FILE_DEVICE_DISK: u32 = 7;
/// Most device nodes walked from a disk to the root of the device tree; a longer chain is not trusted.
pub const MAX_DEVICE_DEPTH: usize = 64;

/// What the disk under a volume says about itself (`IOCTL_STORAGE_QUERY_PROPERTY` with `StorageDeviceProperty`, and
/// `IOCTL_STORAGE_GET_HOTPLUG_INFO`). `None` for anything that could not be read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskFacts {
    /// `STORAGE_DEVICE_DESCRIPTOR.BusType`.
    pub bus_type: Option<i32>,
    /// `STORAGE_DEVICE_DESCRIPTOR.RemovableMedia`.
    pub removable_media: Option<bool>,
    /// `STORAGE_HOTPLUG_INFO.MediaRemovable`.
    pub media_removable: Option<bool>,
    /// `STORAGE_HOTPLUG_INFO.DeviceHotplug`.
    pub device_hotplug: Option<bool>,
}

/// Where a volume stands for running programs in place (contract D21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    /// The volume `%SystemRoot%` is on.
    System,
    /// Only internal disks: fixed buses, nothing removable or hot-pluggable, and every device node from each disk to
    /// the root inside the machine's own container with no removal expected ([`volume_disks_internal`]).
    Internal,
    /// Anything else, including a volume whose disk could not be examined: files are staged, working folders refused.
    External,
}

impl VolumeKind {
    /// Whether a program may run in place from this volume, and a working folder be used on it.
    pub fn runs_in_place(self) -> bool {
        matches!(self, VolumeKind::System | VolumeKind::Internal)
    }
}

/// The `location.reasons` entry for a file staged because its volume is not the system volume or an internal disk.
pub const REASON_EXTERNAL_VOLUME: &str = "external_volume";

/// Whether the storage stack calls a disk internal (contract D21): every fact was read, the bus is one of
/// [`bus_type::INTERNAL`] (so not USB, 1394, SD, MMC, iSCSI, Fibre Channel, virtual, file-backed, Storage Spaces, or
/// unknown), the media is not removable, and neither the media nor the device can be hot-plugged as Windows reports
/// it. Anything not known is external (fail closed). This alone does not make a disk internal: a Thunderbolt NVMe
/// enclosure or a hot-swap SATA bay passes it, so [`volume_disks_internal`] also checks the device tree.
pub fn internal_disk(facts: &DiskFacts) -> bool {
    let (Some(bus), Some(removable_media), Some(media_removable), Some(device_hotplug)) = (
        facts.bus_type,
        facts.removable_media,
        facts.media_removable,
        facts.device_hotplug,
    ) else {
        return false;
    };
    bus_type::INTERNAL.contains(&bus) && !removable_media && !media_removable && !device_hotplug
}

/// What Plug and Play reports for one device node (`CM_Get_DevNode_PropertyW`). `None` means the node has no such
/// property; a property that exists but could not be read makes the whole walk unknown instead (see [`DiskEvidence`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeFacts {
    /// `DEVPKEY_Device_InLocalMachineContainer`: the device is part of the computer itself, not a separate box
    /// (an enclosure, dock, or drive behind an external port has a container of its own).
    pub in_local_machine_container: Option<bool>,
    /// `DEVPKEY_Device_RemovalPolicy` (`CM_REMOVAL_POLICY_*`).
    pub removal_policy: Option<u32>,
}

/// One disk behind a volume.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskEvidence {
    /// What the disk device itself says (`IOCTL_STORAGE_QUERY_PROPERTY`, `IOCTL_STORAGE_GET_HOTPLUG_INFO`).
    pub facts: DiskFacts,
    /// The disk's device node first, then each parent up to and including the root of the device tree. `None` when
    /// the disk's device node was not found (no match or more than one for its disk number), a parent could not be
    /// found before the root, the chain was longer than [`MAX_DEVICE_DEPTH`], or a property could not be read.
    pub nodes: Option<Vec<NodeFacts>>,
}

/// Everything the volume decision looks at for a volume other than the system volume.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeDisks {
    /// What the volume's storage stack says (queried through the volume handle).
    pub volume: DiskFacts,
    /// Each distinct disk the volume has extents on (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`); `None` when they could
    /// not be read.
    pub disks: Option<Vec<DiskEvidence>>,
}

/// Whether a device-node chain (disk first, root last) is inside the machine and not removable (contract D21):
/// - every node, the root included, reports `InLocalMachineContainer` and it is true;
/// - the disk's own node reports a removal policy and it is `EXPECT_NO_REMOVAL`; a disk node without one is unknown,
///   so external;
/// - every parent that reports a removal policy reports `EXPECT_NO_REMOVAL`; a parent without one (some bus and
///   root nodes have none) is judged on its container flag alone.
///
/// An empty chain is external.
pub fn device_chain_internal(nodes: &[NodeFacts]) -> bool {
    let Some(disk) = nodes.first() else {
        return false;
    };
    disk.removal_policy == Some(REMOVAL_POLICY_EXPECT_NO_REMOVAL)
        && nodes.iter().all(|node| {
            node.in_local_machine_container == Some(true)
                && node
                    .removal_policy
                    .is_none_or(|policy| policy == REMOVAL_POLICY_EXPECT_NO_REMOVAL)
        })
}

/// Whether one disk behind a volume is internal: [`internal_disk`] on the disk's own facts (so a Storage Spaces
/// virtual disk is external) and [`device_chain_internal`] on its device-node chain, which must be known.
pub fn disk_evidence_internal(disk: &DiskEvidence) -> bool {
    internal_disk(&disk.facts) && disk.nodes.as_deref().is_some_and(device_chain_internal)
}

/// Whether a volume other than the system volume is on internal disks only (contract D21): the volume's own storage
/// facts pass [`internal_disk`], its disks are known, there is at least one, and every one passes
/// [`disk_evidence_internal`] (a volume spanning several disks needs all of them to pass).
pub fn volume_disks_internal(volume: &VolumeDisks) -> bool {
    internal_disk(&volume.volume)
        && volume
            .disks
            .as_deref()
            .is_some_and(|disks| !disks.is_empty() && disks.iter().all(disk_evidence_internal))
}

/// The volume decision: the system volume always runs in place; any other volume only when [`volume_disks_internal`]
/// holds. `disks` is only consulted for a volume other than the system one.
pub fn classify_volume(on_system_volume: bool, disks: impl FnOnce() -> VolumeDisks) -> VolumeKind {
    if on_system_volume {
        VolumeKind::System
    } else if volume_disks_internal(&disks()) {
        VolumeKind::Internal
    } else {
        VolumeKind::External
    }
}

/// The distinct disk numbers, in first-seen order, from the bytes `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` returned
/// (`VOLUME_DISK_EXTENTS`: the extent count at offset 0, then 24-byte `DISK_EXTENT` entries from offset 8 with
/// `DiskNumber` first). `None` when there are no extents or the bytes are too short for the count.
pub fn parse_disk_extents(bytes: &[u8]) -> Option<Vec<u32>> {
    let count = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
    if count == 0 {
        return None;
    }
    let end = count.checked_mul(24)?.checked_add(8)?;
    let mut disks = Vec::new();
    for entry in bytes.get(8..end)?.as_chunks::<24>().0 {
        let number = u32::from_le_bytes(entry[0..4].try_into().ok()?);
        if !disks.contains(&number) {
            disks.push(number);
        }
    }
    Some(disks)
}

/// The disk number from the bytes `IOCTL_STORAGE_GET_DEVICE_NUMBER` returned (`STORAGE_DEVICE_NUMBER`: `DeviceType`
/// at offset 0, `DeviceNumber` at 4); `None` when too short or the device is not a disk.
pub fn parse_disk_number(bytes: &[u8]) -> Option<u32> {
    let device_type = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?);
    let number = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?);
    (device_type == FILE_DEVICE_DISK).then_some(number)
}

/// The one item listed under `number`; `None` when there is none or more than one (an ambiguous match is unknown).
pub fn unique_for_number<T>(listed: &[(u32, T)], number: u32) -> Option<&T> {
    let mut matches = listed.iter().filter(|(n, _)| *n == number);
    let (_, found) = matches.next()?;
    matches.next().is_none().then_some(found)
}

/// `BusType` and `RemovableMedia` from the bytes `IOCTL_STORAGE_QUERY_PROPERTY` returned for a
/// `STORAGE_DEVICE_DESCRIPTOR` (`RemovableMedia` at offset 10, `BusType` at 28); `None` when too short.
pub fn parse_device_descriptor(bytes: &[u8]) -> Option<(i32, bool)> {
    let bus = i32::from_le_bytes(bytes.get(28..32)?.try_into().ok()?);
    Some((bus, *bytes.get(10)? != 0))
}

/// `MediaRemovable` and `DeviceHotplug` from the bytes `IOCTL_STORAGE_GET_HOTPLUG_INFO` returned for a
/// `STORAGE_HOTPLUG_INFO` (offsets 4 and 6); `None` when too short.
pub fn parse_hotplug_info(bytes: &[u8]) -> Option<(bool, bool)> {
    Some((*bytes.get(4)? != 0, *bytes.get(6)? != 0))
}

/// The file type from a name's extension (case-insensitive).
pub fn file_type_of(name: &str) -> Option<FileType> {
    let (_, ext) = name.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("exe") {
        Some(FileType::Exe)
    } else if ext.eq_ignore_ascii_case("msi") {
        Some(FileType::Msi)
    } else {
        None
    }
}

/// Whether the first bytes of a file match its type (`MZ`, or the OLE compound header for MSI).
pub fn magic_matches(file_type: FileType, head: &[u8]) -> bool {
    match file_type {
        FileType::Exe => head.starts_with(MAGIC_EXE),
        FileType::Msi => head.starts_with(MAGIC_MSI),
    }
}

/// Whether two Windows paths name the same thing, ignoring case the way NTFS does for common letters. Both must be
/// plain (`C:\...`, no `\\?\`).
pub fn same_path(a: &str, b: &str) -> bool {
    // One character at a time, as NTFS does: a letter whose uppercase form is longer (`ß`) is compared as it is.
    fn fold(c: char) -> char {
        let mut upper = c.to_uppercase();
        match (upper.next(), upper.next()) {
            (Some(u), None) => u,
            _ => c,
        }
    }
    a.chars().count() == b.chars().count() && a.chars().zip(b.chars()).all(|(x, y)| fold(x) == fold(y))
}

/// Whether `read` (a plain full path as read, which may hold 8.3 short names) names the entries of `final_long` (the
/// held handle's normalized final path, which never holds short names or links) one by one (decision 38 as revised).
/// The anchor is `final_long`: component by component, the component read is either the same name ([`same_path`])
/// or the short name of the final path's entry at that place, as `short_name(folder, name)` reads it from the folder
/// of the final path. Nothing in `read` is expanded on its own, so a name read can only stand for the one entry of
/// that folder that has it as its long or short name, and that entry is the final path's own. Any other difference
/// (a link that led elsewhere, another count of components) is `false`.
pub fn same_entries(final_long: &str, read: &str, short_name: impl Fn(&str, &str) -> Option<String>) -> bool {
    let finals: Vec<&str> = final_long.split('\\').collect();
    let reads: Vec<&str> = read.split('\\').collect();
    if finals.len() != reads.len() || finals.iter().any(|c| c.is_empty()) || reads.iter().any(|c| c.is_empty()) {
        return false;
    }
    if !same_path(finals[0], reads[0]) {
        return false;
    }
    (1..finals.len()).all(|i| {
        same_path(finals[i], reads[i])
            || short_name(&finals[..i].join("\\"), finals[i]).is_some_and(|short| same_path(&short, reads[i]))
    })
}

/// `\\?\C:\dir` (what `GetFinalPathNameByHandleW` returns) as `C:\dir`; `None` for anything not on a drive letter
/// (`\\?\UNC\...`, a volume GUID path).
pub fn plain_drive_text(text: &str) -> Option<&str> {
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    let b = text.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then_some(text)
}

/// The staged copy's file name: the original name with every run of characters outside `[A-Za-z0-9 ._()-]` replaced
/// by `-`, leading and trailing dots, spaces, and dashes removed from the stem, cut so the whole name is at most
/// [`MAX_STAGED_NAME`] characters, and the extension of `file_type` kept (lowercase). `None` when nothing usable is
/// left (no letter or digit) or the result is a device name.
pub fn staged_file_name(original: &str, file_type: FileType) -> Option<String> {
    let stem = match original.rsplit_once('.') {
        Some((stem, ext)) if file_type_of(&format!(".{ext}")) == Some(file_type) => stem,
        _ => return None,
    };
    let mut clean = String::with_capacity(stem.len());
    let mut replaced = false;
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '(' | ')' | '-') {
            // `_` is not in the allowed set; it becomes a dash like any other character.
            if c == '_' {
                if !replaced {
                    clean.push('-');
                    replaced = true;
                }
                continue;
            }
            clean.push(c);
            replaced = false;
        } else if !replaced {
            clean.push('-');
            replaced = true;
        }
    }
    let ext = format!(".{}", file_type.as_str());
    let trim = |s: &str| s.trim_matches(|c| matches!(c, '.' | ' ' | '-')).to_string();
    let mut stem = trim(&clean);
    if stem.len() > MAX_STAGED_NAME - ext.len() {
        stem.truncate(MAX_STAGED_NAME - ext.len());
        stem = trim(&stem);
    }
    if !stem.bytes().any(|c| c.is_ascii_alphanumeric()) || is_reserved_name(&stem) {
        return None;
    }
    Some(format!("{stem}{ext}"))
}

/// Text of a small file that may be UTF-16LE (with its byte order mark) or UTF-8/ANSI.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|p| u16::from_le_bytes(*p)).collect();
        return String::from_utf16_lossy(&units);
    }
    // Without a mark: UTF-16LE when most odd bytes are zero (what console programs write to a pipe in Unicode mode).
    if bytes.len() >= 4 {
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if odd_zeros * 2 > bytes.len() / 2 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// What a `Zone.Identifier` stream says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneInfo {
    pub zone_id: Option<i64>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

/// Parses a `Zone.Identifier` stream: `ZoneId`, `HostUrl`, and `ReferrerUrl` inside `[ZoneTransfer]`, first
/// occurrence of each. Anything over [`MAX_ZONE_BYTES`] is ignored, `ZoneId` must be 0 to 4, and URLs are cleaned.
pub fn parse_zone_identifier(bytes: &[u8]) -> ZoneInfo {
    let bytes = &bytes[..bytes.len().min(MAX_ZONE_BYTES)];
    let text = decode_text(bytes);
    let mut info = ZoneInfo::default();
    let mut in_section = false;
    // Whether ZoneId, HostUrl, and ReferrerUrl were seen: the first occurrence counts even when it is unusable.
    let mut seen = [false; 3];
    for line in text.split(['\r', '\n']) {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("ZoneId") && !seen[0] {
            seen[0] = true;
            info.zone_id = value.parse::<i64>().ok().filter(|z| (0..=4).contains(z));
        } else if key.eq_ignore_ascii_case("HostUrl") && !seen[1] {
            seen[1] = true;
            info.host_url = Some(clean_text(value)).filter(|v| !v.is_empty());
        } else if key.eq_ignore_ascii_case("ReferrerUrl") && !seen[2] {
            seen[2] = true;
            info.referrer_url = Some(clean_text(value)).filter(|v| !v.is_empty());
        }
    }
    info
}

/// The threat name in `MpCmdRun -Scan` output (`Threat : Virus:DOS/EICAR_Test_File`), cleaned and cut to 256
/// characters.
pub fn parse_threat(output: &[u8]) -> Option<String> {
    let output = &output[..output.len().min(MAX_SCAN_OUTPUT)];
    let text = decode_text(output);
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("Threat") else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '\t']);
        if let Some(value) = rest.strip_prefix(':') {
            let value = clean_text_max(value.trim_start(), 256);
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// The scan result from how `MpCmdRun` ended and what it printed: 0 `no_detection`, unless it printed nothing (a scan
/// that ran always reports what it scanned, so a silent 0 is not evidence of a completed scan, plan item 47), which is
/// `error`; 2 `detected`, unless it printed nothing ([`ended_without_scanning`]), which is `error`; killed at the
/// timeout `timeout`; anything else `error`.
pub fn scan_result_of(exit_code: Option<u32>, timed_out: bool, output: &[u8]) -> &'static str {
    if timed_out {
        return scan_result::TIMEOUT;
    }
    match exit_code {
        Some(0) if printed_nothing(output) => scan_result::ERROR,
        Some(0) => scan_result::NO_DETECTION,
        Some(2) if printed_nothing(output) => scan_result::ERROR,
        Some(2) => scan_result::DETECTED,
        _ => scan_result::ERROR,
    }
}

/// Whether `MpCmdRun` ended with 2 without scanning. Running as SYSTEM, it first takes a lock file in the SYSTEM
/// temporary folder; when another `MpCmdRun` holds it (two scans started together, or another SYSTEM job), it gives
/// up silently with exit code 2, the code for a detection. A scan that ran always prints (`Scan starting...`, then
/// the scanned path and what it found, and a detection lists the threat), so a 2 with no output is this failure and
/// never a detection. Any output at all keeps a 2 a detection.
pub fn ended_without_scanning(exit_code: Option<u32>, timed_out: bool, output: &[u8]) -> bool {
    !timed_out && exit_code == Some(2) && printed_nothing(output)
}

/// Nothing but white space and NULs (as UTF-8, or the bytes of UTF-16 white space).
fn printed_nothing(output: &[u8]) -> bool {
    output.iter().all(|b| b.is_ascii_whitespace() || *b == 0)
}

/// A Defender platform folder name (`4.18.26100.4-0`) as numbers for ordering; `None` for anything else
/// (`CurrentVersion`, a stray folder).
pub fn platform_version(name: &str) -> Option<Vec<u64>> {
    if name.is_empty() || name.len() > 40 {
        return None;
    }
    let parts: Vec<&str> = name.split(['.', '-']).collect();
    if parts.len() < 2 || parts.len() > 6 {
        return None;
    }
    parts
        .iter()
        .map(|p| {
            (!p.is_empty() && p.len() <= 10 && p.bytes().all(|c| c.is_ascii_digit()))
                .then(|| p.parse::<u64>().ok())
                .flatten()
        })
        .collect()
}

/// Platform folder names, newest first; names that are not versions are left out.
pub fn platforms_newest_first(names: &[String]) -> Vec<String> {
    let mut versions: Vec<(Vec<u64>, &String)> = names
        .iter()
        .filter_map(|n| platform_version(n).map(|v| (v, n)))
        .collect();
    versions.sort_by(|a, b| b.0.cmp(&a.0));
    versions.into_iter().map(|(_, n)| n.clone()).collect()
}

/// `WinVerifyTrust` results this module tells apart.
pub mod trust {
    pub const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
    pub const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    pub const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    pub const CERT_E_EXPIRED: u32 = 0x800B_0101;
    pub const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
    pub const CERT_E_CHAINING: u32 = 0x800B_010A;
    pub const CERT_E_REVOKED: u32 = 0x800B_010C;
    pub const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
    pub const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
    pub const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
}

/// The signature state for a `WinVerifyTrust` result: `trusted`, `untrusted_root`, `unsigned` (no signature; the
/// caller then looks for a catalog signature), `invalid`, or `error`. An expired signer certificate counts as invalid
/// only when the signature has no timestamp (with one, Windows judges it at the time of signing, and an expiry error
/// then means something else went wrong).
pub fn signature_state_of(result: u32, timestamped: bool) -> &'static str {
    use trust::*;
    match result {
        0 => signature_state::TRUSTED,
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING | CERT_E_UNTRUSTEDTESTROOT => signature_state::UNTRUSTED_ROOT,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => signature_state::UNSIGNED,
        TRUST_E_BAD_DIGEST | TRUST_E_EXPLICIT_DISTRUST | CERT_E_REVOKED => signature_state::INVALID,
        CERT_E_EXPIRED if !timestamped => signature_state::INVALID,
        _ => signature_state::ERROR,
    }
}

/// FILETIME (100 ns since 1601) as Unix seconds; `None` for zero or out of range.
/// The items of a Defender `Policy Manager` exclusion value (security review F6): separated by `|` (and by NUL for a
/// multi-string value), each trimmed, empty ones dropped.
pub fn policy_manager_items(value: &str) -> Vec<String> {
    value
        .split(['|', '\0'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    (ft > EPOCH_DIFF)
        .then(|| ((ft - EPOCH_DIFF) / 10_000_000) as i64)
        .filter(|&s| s < 253_402_300_800)
}

#[cfg(test)]
mod tests {
    #[test]
    fn policy_manager_items_split_on_bars() {
        assert_eq!(
            policy_manager_items("C:\\Tools| C:\\Temp\\x.exe ||\0D:\\Data\0"),
            vec![r"C:\Tools", r"C:\Temp\x.exe", r"D:\Data"]
        );
        assert!(policy_manager_items("").is_empty());
    }

    use super::*;

    #[test]
    fn plain_drive_paths_are_accepted() {
        assert_eq!(
            check_artifact_path(r"C:\Users\pat\Downloads\setup.exe"),
            Ok(FileType::Exe)
        );
        assert_eq!(check_artifact_path(r"d:\pkg\Tool.MSI"), Ok(FileType::Msi));
        assert_eq!(
            check_artifact_path(r"C:\Program Files (x86)\App 1.2\app-x64.exe"),
            Ok(FileType::Exe)
        );
        assert_eq!(
            check_artifact_path(r"C:\Users\Zoë\Téléchargements\outil.exe"),
            Ok(FileType::Exe)
        );
    }

    #[test]
    fn device_network_and_verbatim_paths_are_refused() {
        for p in [
            r"\\?\C:\x\setup.exe",
            r"\\.\C:\x\setup.exe",
            r"\\server\share\setup.exe",
            r"\\?\UNC\server\share\setup.exe",
            r"//server/share/setup.exe",
            r"C:/x/setup.exe",
            r"C:\x/setup.exe",
            r"setup.exe",
            r"x\setup.exe",
            r"C:setup.exe",
            r"\setup.exe",
            r"1:\setup.exe",
            r"C:\",
            "",
        ] {
            assert!(check_artifact_path(p).is_err(), "{p}");
        }
    }

    #[test]
    fn streams_dots_and_odd_names_are_refused() {
        for p in [
            r"C:\x\setup.exe:evil.exe",
            r"C:\x\setup.exe::$DATA",
            r"C:\x:y\setup.exe",
            r"C:\x\..\setup.exe",
            r"C:\x\.\setup.exe",
            r"C:\x\\setup.exe",
            r"C:\x\setup.exe.",
            r"C:\x\setup.exe ",
            r"C:\x.\setup.exe",
            r"C:\x \setup.exe",
            r"C:\x\set*up.exe",
            r"C:\x\set?up.exe",
            r#"C:\x\"setup".exe"#,
            r"C:\x\set<up.exe",
            r"C:\x\set|up.exe",
            "C:\\x\\set\nup.exe",
            "C:\\x\\set\u{0}up.exe",
            r"C:\x\NUL\setup.exe",
            r"C:\x\con.exe",
            r"C:\x\COM1.msi",
            "C:\\x\\LPT\u{b9}.exe",
        ] {
            assert!(check_artifact_path(p).is_err(), "{p:?}");
        }
    }

    #[test]
    fn only_exe_and_msi_are_accepted() {
        for p in [
            r"C:\x\setup.bat",
            r"C:\x\setup.ps1",
            r"C:\x\setup",
            r"C:\x\setup.exe.txt",
            r"C:\x\.exe.lnk",
        ] {
            assert!(check_artifact_path(p).is_err(), "{p}");
        }
        assert_eq!(
            check_artifact_path(r"C:\x\.exe"),
            Ok(FileType::Exe),
            "syntax only; staging refuses the name"
        );
    }

    #[test]
    fn length_is_limited_in_utf16_units() {
        let ok = format!(r"C:\{}.exe", "a".repeat(MAX_PATH_UNITS - 7));
        assert_eq!(ok.encode_utf16().count(), MAX_PATH_UNITS);
        assert!(check_artifact_path(&ok).is_ok());
        let long = format!(r"C:\{}.exe", "a".repeat(MAX_PATH_UNITS - 6));
        assert!(check_artifact_path(&long).is_err());
        // Characters outside the basic plane take two units each.
        let wide = format!(r"C:\{}.exe", "\u{1F600}".repeat(MAX_PATH_UNITS / 2));
        assert!(check_artifact_path(&wide).is_err());
    }

    #[test]
    fn folder_paths() {
        assert!(check_folder_path(r"C:\Tools").is_ok());
        assert!(check_folder_path(r"C:\Tools\").is_ok());
        assert!(check_folder_path(r"C:\").is_ok());
        assert!(check_folder_path(r"C:\Tools\\").is_err());
        assert!(check_folder_path(r"\\server\share").is_err());
        assert!(check_folder_path(r"C:\Tools\..").is_err());
        assert!(check_folder_path(r"C:\Tools:x").is_err());
        assert!(check_folder_path(r"C:").is_err());
    }

    #[test]
    fn staged_names_are_sanitized() {
        let n = |s: &str, t| staged_file_name(s, t);
        assert_eq!(
            n("Firefox Setup 120.0 (1).exe", FileType::Exe).as_deref(),
            Some("Firefox Setup 120.0 (1).exe")
        );
        assert_eq!(n("tool.EXE", FileType::Exe).as_deref(), Some("tool.exe"));
        assert_eq!(n("my_tool.msi", FileType::Msi).as_deref(), Some("my-tool.msi"));
        assert_eq!(n("café.exe", FileType::Exe).as_deref(), Some("caf.exe"));
        assert_eq!(n("a%20b$c.exe", FileType::Exe).as_deref(), Some("a-20b-c.exe"));
        assert_eq!(n("evil\u{202E}gpj.exe", FileType::Exe).as_deref(), Some("evil-gpj.exe"));
        assert_eq!(n("..\\..\\x.exe", FileType::Exe).as_deref(), Some("x.exe"));
        assert_eq!(n(" .hidden. .exe", FileType::Exe).as_deref(), Some("hidden.exe"));
        assert_eq!(n("setup.v2.exe", FileType::Exe).as_deref(), Some("setup.v2.exe"));
    }

    #[test]
    fn staged_names_keep_the_extension_and_length() {
        let long = format!("{}.exe", "a".repeat(300));
        let name = staged_file_name(&long, FileType::Exe).unwrap();
        assert_eq!(name.len(), MAX_STAGED_NAME);
        assert!(name.ends_with(".exe"));
        // A cut that ends in a dot or space is trimmed again.
        let tricky = format!("{}. {}.msi", "b".repeat(94), "c".repeat(50));
        let name = staged_file_name(&tricky, FileType::Msi).unwrap();
        assert!(name.len() <= MAX_STAGED_NAME && name.ends_with("b.msi"), "{name}");
        // The extension must be the one of the file type.
        assert!(staged_file_name("setup.msi", FileType::Exe).is_none());
        assert!(staged_file_name("setup", FileType::Exe).is_none());
    }

    #[test]
    fn staged_names_that_would_be_empty_or_devices_are_refused() {
        for s in [
            "日本語.exe",
            ".exe",
            "---.exe",
            " . .exe",
            "CON.exe",
            "nul.exe",
            "Com1.exe",
            "lpt9.exe",
            "aux.x.exe",
        ] {
            assert!(staged_file_name(s, FileType::Exe).is_none(), "{s}");
        }
        assert!(staged_file_name("console.exe", FileType::Exe).is_some());
    }

    #[test]
    fn magic_bytes_match_the_extension() {
        assert!(magic_matches(FileType::Exe, b"MZ\x90\x00"));
        assert!(!magic_matches(FileType::Exe, b"ZM"));
        assert!(!magic_matches(FileType::Exe, b"M"));
        assert!(!magic_matches(FileType::Exe, b""));
        assert!(magic_matches(
            FileType::Msi,
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0]
        ));
        assert!(!magic_matches(FileType::Msi, &[0xD0, 0xCF, 0x11, 0xE0]));
        assert!(!magic_matches(FileType::Msi, b"MZ"));
        assert!(!magic_matches(
            FileType::Exe,
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]
        ));
    }

    #[test]
    fn paths_compare_without_case() {
        assert!(same_path(r"C:\Users\Pat\x.exe", r"c:\users\pat\X.EXE"));
        assert!(same_path(r"C:\Ä\x.exe", r"C:\ä\x.exe"));
        assert!(!same_path(r"C:\Straße\x.exe", r"C:\STRASSE\x.exe"));
        assert!(!same_path(r"C:\a\x.exe", r"C:\b\x.exe"));
        assert!(!same_path(r"C:\PROGRA~1\x.exe", r"C:\Program Files\x.exe"));
        assert_eq!(plain_drive_text(r"\\?\C:\x"), Some(r"C:\x"));
        assert_eq!(plain_drive_text(r"\\?\UNC\s\x"), None);
        assert_eq!(plain_drive_text(r"\\?\Volume{0}\x"), None);
    }

    #[test]
    fn zone_identifier_is_parsed() {
        let z = parse_zone_identifier(
            b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/\r\nHostUrl=https://example.com/a.exe\r\n",
        );
        assert_eq!(z.zone_id, Some(3));
        assert_eq!(z.host_url.as_deref(), Some("https://example.com/a.exe"));
        assert_eq!(z.referrer_url.as_deref(), Some("https://example.com/"));

        let utf16: Vec<u8> = std::iter::once(0xFEFFu16)
            .chain("[ZoneTransfer]\nZoneId=4\n".encode_utf16())
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(parse_zone_identifier(&utf16).zone_id, Some(4));
        assert_eq!(parse_zone_identifier(b"").zone_id, None);
    }

    #[test]
    fn hostile_zone_identifiers_are_contained() {
        // Keys outside the section, bad zone numbers, repeated keys, control characters, and huge values.
        let z = parse_zone_identifier(b"ZoneId=2\n[Other]\nZoneId=1\n[zonetransfer]\nZoneId=99\nZoneId=1\n");
        assert_eq!(
            z.zone_id, None,
            "the first ZoneId in the section counts, and 99 is not a zone"
        );
        let z = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=-1\nHostUrl=a\x1b[31mb\x07c\n");
        assert_eq!(z.zone_id, None);
        assert_eq!(z.host_url.as_deref(), Some("a[31mbc"));
        let big = format!("[ZoneTransfer]\nHostUrl={}\n", "x".repeat(5000));
        assert_eq!(parse_zone_identifier(big.as_bytes()).host_url.unwrap().len(), 512);
        let beyond = format!("[ZoneTransfer]\n{}\nZoneId=3\n", " ".repeat(MAX_ZONE_BYTES));
        assert_eq!(
            parse_zone_identifier(beyond.as_bytes()).zone_id,
            None,
            "past the size limit"
        );
        let z = parse_zone_identifier(&[0xFF, 0xFE, 0x00]);
        assert_eq!(z, ZoneInfo::default());
        let z = parse_zone_identifier("[ZoneTransfer]\nHostUrl=\u{202E}exe.jpg\nReferrerUrl=   \n".as_bytes());
        assert_eq!(z.host_url.as_deref(), Some("exe.jpg"));
        assert_eq!(z.referrer_url, None);
        let _ = parse_zone_identifier(&[0xC3, 0x28, 0xFF, b'=', b'\n', 0x80]);
    }

    #[test]
    fn mpcmdrun_output_is_parsed() {
        let out = b"Scan starting...\r\nScan finished.\r\nScanning C:\\x\\eicar.com found 1 threats.\r\n\r\n\
<===========================LIST OF DETECTED THREATS==========================>\r\n\
----------------------------- Threat information ------------------------------\r\n\
Threat                  : Virus:DOS/EICAR_Test_File\r\n\
Resources               : 1 total\r\n    file                : C:\\x\\eicar.com\r\n";
        assert_eq!(parse_threat(out).as_deref(), Some("Virus:DOS/EICAR_Test_File"));
        assert_eq!(
            parse_threat(b"Scan starting...\nScan finished.\nScanning x found no threats.\n"),
            None
        );
        let utf16: Vec<u8> = "Threat : Trojan:Win32/Test\r\n"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(parse_threat(&utf16).as_deref(), Some("Trojan:Win32/Test"));
        let hostile = format!("Threat : {}\x1b[2J\n", "A".repeat(1000));
        assert_eq!(parse_threat(hostile.as_bytes()).unwrap().len(), 256);
        assert_eq!(parse_threat(b"Threat :   \nThreatening: no\n"), None);
        let late = format!("{}\nThreat : X\n", "y".repeat(MAX_SCAN_OUTPUT));
        assert_eq!(parse_threat(late.as_bytes()), None, "past the size limit");
    }

    #[test]
    fn scan_results() {
        let clean = b"Scan starting...\r\nScan finished.\r\nScanning C:\\x\\a.exe found no threats.\r\n";
        let found = b"Scan starting...\r\nScan finished.\r\nScanning C:\\x\\a.exe found 1 threats.\r\n";
        assert_eq!(scan_result_of(Some(0), false, clean), "no_detection");
        // Plan item 47: a 0 that printed nothing is not evidence of a completed scan.
        assert_eq!(scan_result_of(Some(0), false, b""), "error");
        assert_eq!(scan_result_of(Some(0), false, b"  \r\n\0"), "error");
        assert_eq!(scan_result_of(Some(2), false, found), "detected");
        assert_eq!(scan_result_of(Some(1), false, clean), "error");
        assert_eq!(scan_result_of(Some(0x8050_8023), false, b""), "error");
        assert_eq!(scan_result_of(None, true, b""), "timeout");
        assert_eq!(scan_result_of(None, false, b""), "error");
    }

    #[test]
    fn a_silent_exit_2_did_not_scan() {
        // Seen as SYSTEM on Windows 11 when another MpCmdRun holds its lock file: exit 2, no output at all.
        for silent in [&b""[..], b"\r\n", b" \t\r\n\0", b"\r\0\n\0"] {
            assert_eq!(scan_result_of(Some(2), false, silent), "error", "{silent:?}");
            assert!(ended_without_scanning(Some(2), false, silent));
        }
        // Any output keeps a 2 a detection: an unknown format, a hostile file name, a BOM, cut-off output.
        let utf16_bom = [0xFF, 0xFE, b'S', 0, b'c', 0];
        let long = "y".repeat(MAX_SCAN_OUTPUT);
        for printed in [
            &b"x"[..],
            b"CmdTool: Failed with hr = 0x80070020",
            &utf16_bom,
            long.as_bytes(),
        ] {
            assert_eq!(scan_result_of(Some(2), false, printed), "detected");
            assert!(!ended_without_scanning(Some(2), false, printed));
        }
        // Only an exit code of 2 that ran to the end counts.
        assert!(!ended_without_scanning(Some(0), false, b""));
        assert!(!ended_without_scanning(Some(1), false, b""));
        assert!(!ended_without_scanning(None, true, b""));
        assert!(!ended_without_scanning(Some(2), true, b""));
    }

    #[test]
    fn defender_platforms_newest_first() {
        let names: Vec<String> = [
            "4.18.26090.9-0",
            "CurrentVersion",
            "4.18.26100.4-0",
            "4.18.9999.1-0",
            "4.x",
            "",
            "10",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            platforms_newest_first(&names),
            ["4.18.26100.4-0", "4.18.26090.9-0", "4.18.9999.1-0"]
        );
        assert!(platform_version("4.18.1.1-0").is_some());
        assert!(platform_version("4..18").is_none());
        assert!(platform_version("99999999999.1").is_none());
    }

    #[test]
    fn signature_states_are_mapped() {
        use trust::*;
        assert_eq!(signature_state_of(0, false), "trusted");
        assert_eq!(signature_state_of(CERT_E_UNTRUSTEDROOT, false), "untrusted_root");
        assert_eq!(signature_state_of(CERT_E_CHAINING, true), "untrusted_root");
        assert_eq!(signature_state_of(TRUST_E_NOSIGNATURE, false), "unsigned");
        assert_eq!(signature_state_of(TRUST_E_SUBJECT_FORM_UNKNOWN, false), "unsigned");
        assert_eq!(signature_state_of(TRUST_E_PROVIDER_UNKNOWN, false), "unsigned");
        assert_eq!(signature_state_of(TRUST_E_BAD_DIGEST, true), "invalid");
        assert_eq!(signature_state_of(TRUST_E_EXPLICIT_DISTRUST, false), "invalid");
        assert_eq!(signature_state_of(CERT_E_REVOKED, false), "invalid");
        assert_eq!(signature_state_of(CERT_E_EXPIRED, false), "invalid");
        assert_eq!(signature_state_of(CERT_E_EXPIRED, true), "error");
        assert_eq!(signature_state_of(0x8009_2026, false), "error");
        assert_eq!(signature_state_of(5, false), "error");
    }

    #[test]
    fn filetimes() {
        assert_eq!(filetime_to_unix(116_444_736_000_000_000 + 10_000_000), Some(1));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(u64::MAX), None);
    }

    #[test]
    fn decoding() {
        assert_eq!(decode_text(b"\xEF\xBB\xBFabc"), "abc");
        assert_eq!(decode_text(b"abc"), "abc");
        assert_eq!(decode_text(&[b'a', 0, b'b', 0]), "ab");
    }

    #[test]
    fn hard_link_decisions() {
        assert!(hard_links_acceptable(1, false, None).is_ok());
        assert!(hard_links_acceptable(0, false, None).is_ok());
        assert!(hard_links_acceptable(2, true, Some(&[true, true])).is_ok());
        // Its own rules let someone else change it.
        assert!(hard_links_acceptable(2, false, Some(&[true, true]))
            .unwrap_err()
            .contains("could change"));
        // A name in a place a user can change.
        assert!(hard_links_acceptable(2, true, Some(&[true, false]))
            .unwrap_err()
            .contains("others can change"));
        // Names that could not all be listed (too many, or an error).
        assert!(hard_links_acceptable(3, true, Some(&[true, true])).is_err());
        assert!(hard_links_acceptable(2, true, None).is_err());
        assert!(hard_links_acceptable(2, true, Some(&[])).is_err());
    }

    fn disk(bus: i32) -> DiskFacts {
        DiskFacts {
            bus_type: Some(bus),
            removable_media: Some(false),
            media_removable: Some(false),
            device_hotplug: Some(false),
        }
    }

    #[test]
    fn internal_disks_are_fixed_buses_with_nothing_removable() {
        // SCSI, ATA, RAID, SAS, SATA, NVMe, SCM, UFS.
        for bus in [0x01, 0x03, 0x08, 0x0A, 0x0B, 0x11, 0x12, 0x13] {
            assert!(internal_disk(&disk(bus)), "{bus:#x}");
        }
        for bus in [
            bus_type::UNKNOWN,
            0x02, // ATAPI
            bus_type::IEEE_1394,
            0x05, // SSA
            0x06, // Fibre Channel
            bus_type::USB,
            bus_type::ISCSI,
            bus_type::SD,
            bus_type::MMC,
            bus_type::VIRTUAL,
            bus_type::FILE_BACKED_VIRTUAL,
            bus_type::SPACES,
            0x14, // a bus Windows adds later
            0x7F,
            -1,
        ] {
            assert!(!internal_disk(&disk(bus)), "{bus:#x}");
        }
        let nvme = disk(0x11);
        assert!(!internal_disk(&DiskFacts {
            removable_media: Some(true),
            ..nvme
        }));
        assert!(!internal_disk(&DiskFacts {
            media_removable: Some(true),
            ..nvme
        }));
        assert!(!internal_disk(&DiskFacts {
            device_hotplug: Some(true),
            ..nvme
        }));
    }

    #[test]
    fn a_disk_that_cannot_be_examined_is_external() {
        let nvme = disk(0x11);
        assert!(!internal_disk(&DiskFacts::default()));
        assert!(!internal_disk(&DiskFacts { bus_type: None, ..nvme }));
        assert!(!internal_disk(&DiskFacts {
            removable_media: None,
            ..nvme
        }));
        assert!(!internal_disk(&DiskFacts {
            media_removable: None,
            ..nvme
        }));
        assert!(!internal_disk(&DiskFacts {
            device_hotplug: None,
            ..nvme
        }));
    }

    const NO_REMOVAL: u32 = REMOVAL_POLICY_EXPECT_NO_REMOVAL;
    /// `CM_REMOVAL_POLICY_EXPECT_ORDERLY_REMOVAL` and `CM_REMOVAL_POLICY_EXPECT_SURPRISE_REMOVAL`.
    const ORDERLY: u32 = 2;
    const SURPRISE: u32 = 3;

    fn node(container: Option<bool>, policy: Option<u32>) -> NodeFacts {
        NodeFacts {
            in_local_machine_container: container,
            removal_policy: policy,
        }
    }

    /// A disk on a motherboard port or slot: disk, controller, PCI root port, PCI bus, ACPI, root.
    fn internal_chain() -> Vec<NodeFacts> {
        let mut chain = vec![node(Some(true), Some(NO_REMOVAL)); 5];
        // Some bus and root nodes report no removal policy.
        chain.push(node(Some(true), None));
        chain
    }

    fn evidence(bus: i32, nodes: Vec<NodeFacts>) -> DiskEvidence {
        DiskEvidence {
            facts: disk(bus),
            nodes: Some(nodes),
        }
    }

    fn volume(bus: i32, disks: Vec<DiskEvidence>) -> VolumeDisks {
        VolumeDisks {
            volume: disk(bus),
            disks: Some(disks),
        }
    }

    #[test]
    fn internal_sata_and_nvme_disks_pass() {
        for bus in [bus_type::SATA, bus_type::NVME] {
            assert!(device_chain_internal(&internal_chain()));
            assert!(disk_evidence_internal(&evidence(bus, internal_chain())), "{bus:#x}");
            assert!(
                volume_disks_internal(&volume(bus, vec![evidence(bus, internal_chain())])),
                "{bus:#x}"
            );
        }
        // A volume over two internal disks.
        let two = volume(
            bus_type::NVME,
            vec![
                evidence(bus_type::NVME, internal_chain()),
                evidence(bus_type::SATA, internal_chain()),
            ],
        );
        assert!(volume_disks_internal(&two));
        assert_eq!(classify_volume(false, || two.clone()), VolumeKind::Internal);
    }

    #[test]
    fn a_thunderbolt_nvme_enclosure_fails() {
        // The NVMe disk reports the NVMe bus and nothing hot-pluggable, but the enclosure is a container of its own:
        // the disk and controller are outside the machine's container, and the Thunderbolt bridge expects surprise
        // removal.
        let mut chain = internal_chain();
        chain[0] = node(Some(false), Some(NO_REMOVAL));
        chain[1] = node(Some(false), Some(SURPRISE));
        assert!(!device_chain_internal(&chain));
        assert!(!volume_disks_internal(&volume(
            bus_type::NVME,
            vec![evidence(bus_type::NVME, chain)]
        )));
        // Outside the machine's container even when every node expects no removal, and only on a parent.
        let mut chain = internal_chain();
        chain[2].in_local_machine_container = Some(false);
        assert!(!device_chain_internal(&chain));
        let mut chain = internal_chain();
        chain[0].in_local_machine_container = Some(false);
        assert!(!device_chain_internal(&chain));
    }

    #[test]
    fn a_hot_swap_or_esata_bay_fails() {
        for policy in [ORDERLY, SURPRISE, 0, 4] {
            // On the disk itself (a hot-plug-capable SATA port marks its disk removable).
            let mut chain = internal_chain();
            chain[0].removal_policy = Some(policy);
            assert!(!device_chain_internal(&chain), "{policy}");
            assert!(!volume_disks_internal(&volume(
                bus_type::SATA,
                vec![evidence(bus_type::SATA, chain)]
            )));
            // On a parent (the port or the controller).
            let mut chain = internal_chain();
            chain[1].removal_policy = Some(policy);
            assert!(!device_chain_internal(&chain), "{policy}");
        }
    }

    #[test]
    fn storage_spaces_fail() {
        // The Spaces virtual disk sits under a root-enumerated controller inside the machine, so its device chain
        // passes; the pool's physical disks (which may be USB) cannot be listed, so the bus alone makes it external.
        assert!(device_chain_internal(&internal_chain()));
        assert!(!disk_evidence_internal(&evidence(bus_type::SPACES, internal_chain())));
        let spaces = volume(bus_type::SPACES, vec![evidence(bus_type::SPACES, internal_chain())]);
        assert!(!volume_disks_internal(&spaces));
        assert_eq!(classify_volume(false, || spaces), VolumeKind::External);
        // A volume whose own stack reports an internal bus but whose disk is a Spaces disk.
        let mixed = volume(bus_type::NVME, vec![evidence(bus_type::SPACES, internal_chain())]);
        assert!(!volume_disks_internal(&mixed));
    }

    #[test]
    fn anything_unknown_fails() {
        // Missing properties.
        let mut chain = internal_chain();
        chain[0].removal_policy = None;
        assert!(!device_chain_internal(&chain), "a disk node without a removal policy");
        for i in 0..chain.len() {
            let mut chain = internal_chain();
            chain[i].in_local_machine_container = None;
            assert!(!device_chain_internal(&chain), "node {i} without a container flag");
        }
        assert!(!device_chain_internal(&[]));
        // A chain that could not be walked, a disk whose facts could not be read.
        assert!(!disk_evidence_internal(&DiskEvidence {
            facts: disk(bus_type::NVME),
            nodes: None
        }));
        assert!(!disk_evidence_internal(&DiskEvidence {
            facts: DiskFacts::default(),
            nodes: Some(internal_chain())
        }));
        assert!(!disk_evidence_internal(&DiskEvidence::default()));
        // Extents that could not be read, or none.
        assert!(!volume_disks_internal(&VolumeDisks {
            volume: disk(bus_type::NVME),
            disks: None
        }));
        assert!(!volume_disks_internal(&volume(bus_type::NVME, vec![])));
        assert!(!volume_disks_internal(&VolumeDisks::default()));
        // The volume's own facts are still required.
        assert!(!volume_disks_internal(&VolumeDisks {
            volume: DiskFacts::default(),
            disks: Some(vec![evidence(bus_type::NVME, internal_chain())]),
        }));
        // A spanned volume with one disk that fails.
        let spanned = volume(
            bus_type::NVME,
            vec![
                evidence(bus_type::NVME, internal_chain()),
                DiskEvidence {
                    facts: disk(bus_type::NVME),
                    nodes: None,
                },
            ],
        );
        assert!(!volume_disks_internal(&spanned));
        let spanned = volume(
            bus_type::SATA,
            vec![
                evidence(bus_type::SATA, internal_chain()),
                evidence(bus_type::USB, internal_chain()),
            ],
        );
        assert!(!volume_disks_internal(&spanned));
        assert_eq!(classify_volume(false, || spanned), VolumeKind::External);
    }

    #[test]
    fn the_system_volume_runs_in_place_without_asking_the_disk() {
        assert_eq!(classify_volume(true, || panic!("not consulted")), VolumeKind::System);
        assert_eq!(
            classify_volume(false, || volume(0x0B, vec![evidence(0x0B, internal_chain())])),
            VolumeKind::Internal
        );
        assert_eq!(
            classify_volume(false, || volume(
                bus_type::USB,
                vec![evidence(bus_type::USB, internal_chain())]
            )),
            VolumeKind::External
        );
        assert_eq!(classify_volume(false, VolumeDisks::default), VolumeKind::External);
        assert!(VolumeKind::System.runs_in_place() && VolumeKind::Internal.runs_in_place());
        assert!(!VolumeKind::External.runs_in_place());
    }

    #[test]
    fn disk_numbers_are_read_at_their_offsets() {
        let extents = |numbers: &[u32]| {
            let mut bytes = vec![0u8; 8 + 24 * numbers.len()];
            bytes[0..4].copy_from_slice(&(numbers.len() as u32).to_le_bytes());
            for (i, n) in numbers.iter().enumerate() {
                bytes[8 + 24 * i..12 + 24 * i].copy_from_slice(&n.to_le_bytes());
                // Offsets and lengths that must not be read as disk numbers.
                bytes[16 + 24 * i..24 + 24 * i].copy_from_slice(&0x0909_0909_0909_0909u64.to_le_bytes());
            }
            bytes
        };
        assert_eq!(parse_disk_extents(&extents(&[1])), Some(vec![1]));
        assert_eq!(parse_disk_extents(&extents(&[2, 0, 2])), Some(vec![2, 0]));
        assert_eq!(parse_disk_extents(&extents(&[])), None);
        let short = extents(&[1, 2]);
        assert_eq!(parse_disk_extents(&short[..short.len() - 1]), None);
        assert_eq!(parse_disk_extents(&[1, 0, 0]), None);
        let mut huge = extents(&[1]);
        huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_disk_extents(&huge), None);

        let number =
            |device_type: u32, n: u32| [device_type.to_le_bytes(), n.to_le_bytes(), 0u32.to_le_bytes()].concat();
        assert_eq!(parse_disk_number(&number(FILE_DEVICE_DISK, 3)), Some(3));
        assert_eq!(parse_disk_number(&number(0x02, 3)), None, "a CD-ROM");
        assert_eq!(parse_disk_number(&number(FILE_DEVICE_DISK, 3)[..7]), None);

        let listed = [(0, 'a'), (1, 'b'), (1, 'c'), (2, 'd')];
        assert_eq!(unique_for_number(&listed, 0), Some(&'a'));
        assert_eq!(unique_for_number(&listed, 2), Some(&'d'));
        assert_eq!(unique_for_number(&listed, 1), None, "ambiguous");
        assert_eq!(unique_for_number(&listed, 9), None, "not listed");
    }

    #[test]
    fn storage_structures_are_read_at_their_offsets() {
        let mut descriptor = [0u8; 40];
        descriptor[10] = 1;
        descriptor[28..32].copy_from_slice(&7i32.to_le_bytes());
        assert_eq!(parse_device_descriptor(&descriptor), Some((7, true)));
        descriptor[10] = 0;
        descriptor[28..32].copy_from_slice(&0x11i32.to_le_bytes());
        assert_eq!(parse_device_descriptor(&descriptor), Some((0x11, false)));
        assert_eq!(parse_device_descriptor(&descriptor[..31]), None);
        assert_eq!(parse_hotplug_info(&[8, 0, 0, 0, 1, 0, 0, 0]), Some((true, false)));
        assert_eq!(parse_hotplug_info(&[8, 0, 0, 0, 0, 1, 1, 0]), Some((false, true)));
        assert_eq!(parse_hotplug_info(&[8, 0, 0, 0, 0, 0]), None);
    }
}
