//! Which version an installer file holds, and which one a program on the device has, so the agent never installs an older
//! file over a newer program.

use std::cmp::Ordering;
use std::path::Path;

/// Chrome's key in Google Update's list of programs, in the 32-bit view of the registry. `pv` is the version Chrome has
/// now: Chrome updates itself, and Chocolatey does not notice.
#[cfg(windows)]
const CHROME: &str = r"SOFTWARE\Google\Update\Clients\{8A69D345-D564-463C-AFF1-A69D9E530F96}";

/// The numbers of a version such as `160.0.8195.45`. `None` when it is anything but numbers and dots.
fn numbers(version: &str) -> Option<Vec<u64>> {
    version.trim().split('.').map(|p| p.parse().ok()).collect()
}

/// Whether version `a` is older than `b`; `None` when one of them cannot be compared. Missing numbers count as 0.
pub fn older(a: &str, b: &str) -> Option<bool> {
    let (mut a, mut b) = (numbers(a)?, numbers(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b) == Ordering::Less)
}

/// The Chrome version in the comments of Google's MSI (`159.0.8154.113 Copyright 2026 Google LLC`). Its ProductVersion
/// is another number, made to fit Windows Installer's limits.
fn chrome_in(comments: &str) -> Option<String> {
    let first = comments.split_whitespace().next()?;
    numbers(first).filter(|n| n.len() == 4).map(|_| first.to_string())
}

/// The version of the program in `file`, an installer of `package`. `None` when the file does not say. Nothing in the
/// file runs.
pub fn of_file(file: &Path, package: &str) -> Option<String> {
    let extension = file.extension()?.to_string_lossy().to_ascii_lowercase();
    match extension.as_str() {
        "msi" if is_chrome(package) => chrome_in(&msi::comments(file)?),
        "msi" => msi::product_version(file),
        // Installers made without a version say 0.0.0.0.
        "exe" => crate::selfupdate::file_version(file)
            .filter(|v| v.iter().any(|n| *n != 0))
            .map(|v| v.map(|n| n.to_string()).join(".")),
        _ => None,
    }
}

pub fn is_chrome(package: &str) -> bool {
    package.eq_ignore_ascii_case("googlechrome")
}

/// The version of Chrome installed for all users, which it keeps itself.
#[cfg(windows)]
pub fn chrome_here() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_32KEY};
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(CHROME, KEY_QUERY_VALUE | KEY_WOW64_32KEY)
        .ok()?;
    let version: String = key.get_value("pv").ok()?;
    numbers(&version).map(|_| version.trim().to_string())
}

#[cfg(not(windows))]
pub fn chrome_here() -> Option<String> {
    None
}

/// Reads what an MSI says about itself, with Windows Installer's own functions. They open it as a database.
#[cfg(windows)]
mod msi {
    use std::path::Path;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiCloseHandle, MsiDatabaseOpenViewW, MsiGetSummaryInformationW, MsiOpenDatabaseW, MsiRecordGetStringW,
        MsiSummaryInfoGetPropertyW, MsiViewExecute, MsiViewFetch, MSIDBOPEN_READONLY, MSIHANDLE, PID_COMMENTS,
    };

    use crate::platform::win::wide;

    /// Closed when it goes out of scope.
    struct Handle(MSIHANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle Windows Installer gave, closed once.
            unsafe { MsiCloseHandle(self.0) };
        }
    }

    /// Runs `open`, which writes a handle on success.
    fn handle(open: impl FnOnce(*mut MSIHANDLE) -> u32) -> Option<Handle> {
        let mut h: MSIHANDLE = 0;
        (open(&mut h) == ERROR_SUCCESS && h != 0).then_some(Handle(h))
    }

    /// Runs `read`, which fills a buffer with text and takes and gives its length, a second time when the first buffer
    /// was too small.
    fn text(read: impl Fn(*mut u16, *mut u32) -> u32) -> Option<String> {
        let mut buffer = vec![0u16; 256];
        for _ in 0..2 {
            let mut len = buffer.len() as u32;
            match read(buffer.as_mut_ptr(), &mut len) {
                ERROR_SUCCESS => return Some(String::from_utf16_lossy(buffer.get(..len as usize)?)),
                // The length comes without the terminating null.
                ERROR_MORE_DATA if len < 65_536 => buffer = vec![0u16; len as usize + 1],
                _ => return None,
            }
        }
        None
    }

    /// Windows Installer does not take the `\\?\` form.
    fn path(file: &Path) -> Vec<u16> {
        let name = file.to_string_lossy();
        wide(name.strip_prefix(r"\\?\").unwrap_or(&name))
    }

    /// The comments in the file's summary.
    pub fn comments(file: &Path) -> Option<String> {
        let file = path(file);
        // SAFETY: `file` ends with a null and lives through the call; `h` is a place for a handle.
        let summary = handle(|h| unsafe { MsiGetSummaryInformationW(0, file.as_ptr(), 0, h) })?;
        let (mut kind, mut number) = (0u32, 0i32);
        let mut time = windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (kind, number, time) = (&raw mut kind, &raw mut number, &raw mut time);
        // SAFETY: the handle is open, the three values live through the calls, and `buffer` has `len` characters.
        text(|buffer, len| unsafe {
            MsiSummaryInfoGetPropertyW(summary.0, PID_COMMENTS, kind, number, time, buffer, len)
        })
    }

    /// The `ProductVersion` property, which becomes the version in the list of installed programs.
    pub fn product_version(file: &Path) -> Option<String> {
        let file = path(file);
        let query = wide("SELECT `Value` FROM `Property` WHERE `Property` = 'ProductVersion'");
        // SAFETY: both texts end with a null and live through the calls, each handle is open when it is used, and
        // `buffer` has `len` characters.
        unsafe {
            let database = handle(|h| MsiOpenDatabaseW(file.as_ptr(), MSIDBOPEN_READONLY, h))?;
            let view = handle(|h| MsiDatabaseOpenViewW(database.0, query.as_ptr(), h))?;
            if MsiViewExecute(view.0, 0) != ERROR_SUCCESS {
                return None;
            }
            let record = handle(|h| MsiViewFetch(view.0, h))?;
            text(|buffer, len| MsiRecordGetStringW(record.0, 1, buffer, len)).filter(|v| !v.is_empty())
        }
    }
}

#[cfg(not(windows))]
mod msi {
    use std::path::Path;

    pub fn comments(_file: &Path) -> Option<String> {
        None
    }
    pub fn product_version(_file: &Path) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_their_numbers() {
        for (a, b, expected) in [
            ("159.0.8154.113", "160.0.8195.19", Some(true)),
            ("160.0.8195.19", "159.0.8154.113", Some(false)),
            ("160.0.8195.9", "160.0.8195.45", Some(true)),
            ("160.0.8195.45", "160.0.8195.45", Some(false)),
            ("5.2", "5.2.0.0", Some(false)),
            ("5.2", "5.2.1", Some(true)),
            ("24.08", "24.8.0.0", Some(false)),
            ("ad 9.0.4", "9.0.5", None),
            ("9.0.4", "", None),
            ("1.0-beta", "1.0", None),
        ] {
            assert_eq!(older(a, b), expected, "{a} and {b}");
        }
    }

    #[test]
    fn chromes_version_comes_from_the_comments() {
        assert_eq!(
            chrome_in("159.0.8154.113 Copyright 2026 Google LLC").as_deref(),
            Some("159.0.8154.113")
        );
        for other in ["", "Copyright 2026 Google LLC", "159 Copyright", "159.0.8154 Google"] {
            assert_eq!(chrome_in(other), None, "{other}");
        }
    }

    /// Makes an MSI with nothing in it but a version and comments.
    #[cfg(windows)]
    fn make_msi(file: &Path, version: &str, comments: &str) {
        use std::ptr::null;
        use windows_sys::Win32::System::ApplicationInstallationAndServicing::*;
        let wide = |s: &str| crate::platform::win::wide(s);
        let path = crate::platform::win::wide(file);
        // SAFETY: every text ends with a null and lives through its call, and each handle is closed once, after its use.
        unsafe {
            let (mut database, mut summary) = (0, 0);
            assert_eq!(MsiOpenDatabaseW(path.as_ptr(), MSIDBOPEN_CREATE, &mut database), 0);
            for query in [
                "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL LOCALIZABLE PRIMARY KEY `Property`)"
                    .to_string(),
                format!("INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '{version}')"),
            ] {
                let mut view = 0;
                assert_eq!(MsiDatabaseOpenViewW(database, wide(&query).as_ptr(), &mut view), 0, "{query}");
                assert_eq!(MsiViewExecute(view, 0), 0, "{query}");
                MsiCloseHandle(view);
            }
            assert_eq!(MsiGetSummaryInformationW(database, null(), 1, &mut summary), 0);
            // 30: text (VT_LPSTR).
            let text = wide(comments);
            assert_eq!(
                MsiSummaryInfoSetPropertyW(summary, PID_COMMENTS, 30, 0, std::ptr::null_mut(), text.as_ptr()),
                0
            );
            assert_eq!(MsiSummaryInfoPersist(summary), 0);
            MsiCloseHandle(summary);
            assert_eq!(MsiDatabaseCommit(database), 0);
            MsiCloseHandle(database);
        }
    }

    #[cfg(windows)]
    #[test]
    fn an_msi_says_its_version() {
        let file = std::env::temp_dir().join(format!("itkj-version-{}.msi", std::process::id()));
        // Longer than the first buffer.
        let comments = format!("159.0.8154.113 Copyright 2026 Google LLC {}", "x".repeat(400));
        make_msi(&file, "71.0.15.4113", &comments);
        assert_eq!(of_file(&file, "app").as_deref(), Some("71.0.15.4113"));
        assert_eq!(of_file(&file, "GoogleChrome").as_deref(), Some("159.0.8154.113"));
        // As trusted paths come from Windows.
        let long = std::fs::canonicalize(&file).unwrap();
        assert!(long.to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(of_file(&long, "app").as_deref(), Some("71.0.15.4113"));
        assert_eq!(msi::comments(&file).as_deref(), Some(comments.as_str()));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_file_that_is_no_installer_has_no_version() {
        let file = std::env::temp_dir().join(format!("itkj-no-installer-{}.msi", std::process::id()));
        std::fs::write(&file, "not an MSI").unwrap();
        assert_eq!(of_file(&file, "app"), None);
        assert_eq!(of_file(&file, "GoogleChrome"), None);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(of_file(Path::new(r"C:\no\such\file.msi"), "app"), None);
        assert_eq!(of_file(Path::new(r"C:\no\such\file.zip"), "app"), None);
    }
}
