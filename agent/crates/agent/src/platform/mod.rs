//! Operating-system helpers behind one interface.
//!
//! Windows has real implementations in `win.rs`. Other platforms get stubs
//! that either do the obvious portable thing or report "unsupported on this
//! platform", so the rest of the agent compiles unchanged.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub mod authenticode;
#[cfg(windows)]
pub mod win;

/// Error text used by every stub.
pub const UNSUPPORTED: &str = "unsupported on this platform";

#[cfg_attr(windows, allow(dead_code))]
pub fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED))
}

/// A session with a signed-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u32,
    /// `DOMAIN\user`.
    pub user: String,
    pub active: bool,
}

/// The device's time zone as reported in `system` inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeZone {
    /// IANA name when it can be determined, otherwise the operating system's name.
    pub name: String,
    /// Current offset from UTC, for example -300.
    pub utc_offset_minutes: i32,
}

/// Network traffic totals since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkTotals {
    pub received: u64,
    pub sent: u64,
    /// Packets in both directions; lets the caller notice drivers that count
    /// packets but report no bytes.
    pub packets: u64,
}

/// Access rules for the agent's directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAcl {
    /// SYSTEM and Administrators only.
    Private,
    /// As `Private`, plus read access for Users.
    PublicRead,
    /// As `Private`, plus Users may add files; a file belongs to its creator.
    UserDropbox,
}

/// Why [`check_trusted_folder`], [`check_folder_entries`], or [`trusted_program_path`] refused something: the file or
/// folder that someone who is not an administrator can change. It travels inside the [`io::Error`], so whoever words
/// the refusal can say how to repair it ([`ChangeableBy::of`]).
#[derive(Debug)]
pub struct ChangeableBy {
    pub path: PathBuf,
    /// The account as the message names it, with its SID in it when it has one.
    pub who: String,
}

impl ChangeableBy {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn new(path: &Path, who: String) -> ChangeableBy {
        ChangeableBy {
            path: path.to_path_buf(),
            who,
        }
    }

    pub fn of(e: &io::Error) -> Option<&ChangeableBy> {
        e.get_ref()?.downcast_ref()
    }

    /// The SID of the account, for a command that takes its rules away.
    pub fn sid(&self) -> Option<&str> {
        let at = self.who.find("S-1-")?;
        let sid = self.who[at..].split(|c: char| c != '-' && c != 'S' && !c.is_ascii_digit()).next()?;
        (sid.len() > "S-1-".len()).then_some(sid)
    }
}

impl std::fmt::Display for ChangeableBy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} can be changed by {}, who is not an administrator",
            self.path.display(),
            self.who
        )
    }
}

impl std::error::Error for ChangeableBy {}

impl From<ChangeableBy> for io::Error {
    fn from(e: ChangeableBy) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, e)
    }
}

pub fn hostname() -> String {
    sysinfo::System::host_name().unwrap_or_else(|| "unknown".to_string())
}

pub fn os_family() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

// ------------------------------------------------------------- Windows

#[cfg(windows)]
pub use win::{
    check_folder_entries, check_trusted_folder, create_dir_with_rules, delete_on_reboot, ensure_account_folders, file_owner_sid_no_wait, grant_file_to_sid, is_elevated,
    is_system, kill_process, kill_process_if, last_user, machine_id, network_totals, on_fixed_drive, protect, read_untrusted_file, read_untrusted_file_owned,
    reboot_pending, restrict_dir, restrict_file_private, time_zone, trusted_program_path, unprotect, user_sessions,
};

/// Only tests read a file's owner by its name now: the agent reads it from the handle it read the file through.
#[cfg(all(windows, test))]
pub use win::file_owner_sid;

#[cfg(windows)]
pub fn decode_console(bytes: &[u8]) -> String {
    win::decode_oem(bytes)
}

/// Text in the console's (OEM) code page, as cmd.exe reads a batch file; `None` when a character has no form there.
#[cfg(windows)]
pub fn encode_console(text: &str) -> Option<Vec<u8>> {
    win::encode_oem(text)
}

#[cfg(windows)]
pub fn console_code_page() -> u32 {
    win::oem_code_page()
}

#[cfg(not(windows))]
pub fn encode_console(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}

#[cfg(not(windows))]
pub fn console_code_page() -> u32 {
    65001
}

#[cfg(windows)]
pub fn system_program(name: &str) -> PathBuf {
    win::system_dir().join(name)
}

#[cfg(windows)]
pub fn powershell_path() -> PathBuf {
    win::system_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

// --------------------------------------------------------- other systems

#[cfg(not(windows))]
mod other {
    use super::*;

    /// No machine-scope secret store here; the value is kept as is and the
    /// file permissions are the only protection.
    pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    pub fn machine_id() -> Option<String> {
        std::fs::read_to_string("/etc/machine-id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    pub fn last_user() -> Option<String> {
        None
    }
    pub fn reboot_pending() -> bool {
        Path::new("/var/run/reboot-required").exists()
    }
    pub fn user_sessions() -> Vec<SessionInfo> {
        Vec::new()
    }
    /// Totals of all interfaces since boot.
    pub fn network_totals() -> Option<NetworkTotals> {
        let networks = sysinfo::Networks::new_with_refreshed_list();
        let mut totals = NetworkTotals::default();
        for data in networks.list().values() {
            totals.received = totals.received.saturating_add(data.total_received());
            totals.sent = totals.sent.saturating_add(data.total_transmitted());
            totals.packets = totals
                .packets
                .saturating_add(data.total_packets_received())
                .saturating_add(data.total_packets_transmitted());
        }
        Some(totals)
    }
    /// The zone name from `/etc/timezone` when present; the offset is not
    /// determined on this platform yet.
    pub fn time_zone() -> TimeZone {
        let name = std::fs::read_to_string("/etc/timezone")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "UTC".to_string());
        TimeZone {
            name,
            utc_offset_minutes: 0,
        }
    }
    pub fn is_system() -> bool {
        false
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn restrict_dir(_path: &Path, _acl: DirAcl) -> io::Result<()> {
        unsupported()
    }
    pub fn restrict_file_private(_path: &Path) -> io::Result<()> {
        unsupported()
    }
    pub fn file_owner_sid(_path: &Path) -> io::Result<String> {
        unsupported()
    }
    pub fn file_owner_sid_no_wait(_path: &Path) -> io::Result<String> {
        unsupported()
    }
    pub fn grant_file_to_sid(_path: &Path, _sid: &str, _allow_delete: bool) -> io::Result<()> {
        unsupported()
    }
    pub fn read_untrusted_file_owned(path: &Path, max_bytes: u64, _with_owner: bool) -> io::Result<(Vec<u8>, String)> {
        read_untrusted_file(path, max_bytes).map(|d| (d, "local".to_string()))
    }
    pub fn read_untrusted_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        if meta.len() > max_bytes {
            return Err(io::Error::other("file is too large"));
        }
        std::fs::read(path)
    }
    /// No access rules are checked here; Windows is the only supported platform.
    pub fn trusted_program_path(path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }
    pub fn check_trusted_folder(_path: &Path) -> io::Result<()> {
        Ok(())
    }
    pub fn check_folder_entries(_dir: &Path) -> io::Result<()> {
        Ok(())
    }
    pub fn create_dir_with_rules(path: &Path, _acl: DirAcl) -> io::Result<()> {
        std::fs::create_dir(path)
    }
    pub fn on_fixed_drive(path: &Path) -> bool {
        path.is_absolute()
    }
    pub fn delete_on_reboot(_path: &Path) -> io::Result<()> {
        unsupported()
    }
    pub fn ensure_account_folders() -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn kill_process(_pid: u32) -> io::Result<()> {
        unsupported()
    }
    pub fn decode_console(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }
    pub fn system_program(name: &str) -> PathBuf {
        PathBuf::from("/usr/bin").join(name)
    }
    pub fn powershell_path() -> PathBuf {
        PathBuf::from("/usr/bin/pwsh")
    }
}

#[cfg(not(windows))]
pub use other::*;
