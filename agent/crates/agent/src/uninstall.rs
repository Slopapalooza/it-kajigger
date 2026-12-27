//! Removing an installed program with its own uninstaller (`software_replace`, protocol section 3).
//!
//! The server names a program the way the `software` inventory reported it (`DisplayName` and `DisplayVersion`).
//! The command always comes from this machine's uninstall registry keys, never from the server:
//! - A Windows Installer product is removed with `msiexec /x {product code} /qn /norestart`.
//! - Anything else needs a `QuietUninstallString`. Its program must be one nobody but administrators can change
//!   (see [`crate::platform::trusted_program_path`]): it runs as SYSTEM.
//! - A program installed for one user only (under `HKEY_USERS`) is not removed: its uninstaller works on the
//!   signed-in user's profile, not SYSTEM's.

use std::path::{Path, PathBuf};

use crate::proc::Command;

/// An uninstall registry entry matching the program the server named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The subkey's name: the product code for a Windows Installer product.
    pub key: String,
    pub per_user: bool,
    pub windows_installer: bool,
    pub quiet_uninstall: String,
    /// Who the program says made it.
    pub publisher: String,
    /// The version it is listed with; may be empty.
    pub version: String,
}

/// How an entry is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// `msiexec /x <product code> /qn /norestart`.
    Msi(String),
    /// A `QuietUninstallString`: the program, and the rest of the line as the program's own arguments.
    Quiet { program: String, tail: String },
}

/// Works out how to remove an entry, or why it cannot be removed here.
pub fn plan(entry: &Entry) -> Result<Plan, String> {
    if entry.per_user {
        return Err("it is installed for one user only; remove it while signed in as that user".to_string());
    }
    if entry.windows_installer && is_product_code(&entry.key) {
        return Ok(Plan::Msi(entry.key.to_ascii_uppercase()));
    }
    match split_command_line(&entry.quiet_uninstall) {
        Some((program, tail)) => Ok(Plan::Quiet { program, tail }),
        None => Err("it has no silent uninstall command; remove it by hand".to_string()),
    }
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
pub fn is_product_code(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Splits a command line into its program and the rest: a quoted program (`"C:\Program Files\x\un.exe" /S`), or an
/// unquoted one up to `.exe` (`C:\Program Files\x\un.exe /S`, as some installers write it). `None` for anything
/// else, an empty line included.
pub fn split_command_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.contains('\0') || line.len() > 4096 {
        return None;
    }
    let (program, rest) = if let Some(quoted) = line.strip_prefix('"') {
        let end = quoted.find('"')?;
        (&quoted[..end], &quoted[end + 1..])
    } else {
        let end = line.to_ascii_lowercase().find(".exe")? + 4;
        if !line[end..].is_empty() && !line[end..].starts_with(char::is_whitespace) {
            return None;
        }
        (&line[..end], &line[end..])
    };
    let program = program.trim();
    if program.is_empty() || program.contains('"') {
        return None;
    }
    Some((program.to_string(), rest.trim().to_string()))
}

/// Whether a program is Windows Installer named without a folder (`MsiExec.exe /X{...}` in a quiet uninstall string).
fn is_bare_msiexec(program: &str) -> bool {
    let p = program.to_ascii_lowercase();
    p == "msiexec" || p == "msiexec.exe"
}

/// The command for a plan. `system_dir` is System32; `trusted` checks a program before it runs as SYSTEM.
pub fn command(
    plan: &Plan,
    system_dir: &Path,
    trusted: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<Command, String> {
    let msiexec = system_dir.join("msiexec.exe");
    match plan {
        Plan::Msi(code) => Ok(Command::new(msiexec)
            .args(["/x", code.as_str(), "/qn", "/norestart"])
            .merged()),
        Plan::Quiet { program, tail } => {
            let path = if is_bare_msiexec(program) {
                msiexec
            } else {
                let path = PathBuf::from(program);
                if !path.is_absolute() {
                    return Err(format!("its uninstall command names {program} without a folder"));
                }
                trusted(&path).map_err(|e| format!("its uninstaller is not used: {e}"))?
            };
            let mut cmd = Command::new(path).merged();
            if !tail.is_empty() {
                cmd.raw_tail = Some(tail.clone());
            }
            Ok(cmd)
        }
    }
}

/// Windows Installer and uninstaller exit codes that mean "removed, restart to finish".
pub const RESTART_CODES: [i32; 2] = [1641, 3010];
/// `ERROR_UNKNOWN_PRODUCT`: Windows Installer no longer knows the product, so it is already gone.
pub const UNKNOWN_PRODUCT: i32 = 1605;

/// The uninstall entries for a program, by the name and version the inventory reported. Entries the inventory leaves
/// out (system components, updates of other products) are left out here too, so the program found is the one listed.
pub fn find(name: &str, version: Option<&str>) -> Vec<Entry> {
    search(|_, n, v| n == name && v == version)
}

/// The uninstall entries for a program by its registry key and name, whatever its version is now: a program that updated
/// itself keeps both.
pub fn find_key(key: &str, name: &str) -> Vec<Entry> {
    search(|k, n, _| k.eq_ignore_ascii_case(key) && n == name)
}

/// The uninstall entries whose key, name, and version `matches` accepts.
#[cfg(windows)]
fn search(matches: impl Fn(&str, &str, Option<&str>) -> bool) -> Vec<Entry> {
    use kajigger_common::validate::clean_text;
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use winreg::RegKey;

    const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut out: Vec<Entry> = Vec::new();
    let mut read = |parent: &RegKey, per_user: bool| {
        for key_name in parent.enum_keys().flatten().take(5000) {
            let Ok(key) = parent.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let text = |value: &str| key.get_value::<String, _>(value).unwrap_or_default();
            let name = clean_text(&text("DisplayName"), 256, false);
            let version = clean_text(&text("DisplayVersion"), 256, false);
            if name.is_empty() || !matches(&key_name, &name, (!version.is_empty()).then_some(version.as_str())) {
                continue;
            }
            if key.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 || !text("ParentKeyName").is_empty() {
                continue;
            }
            let entry = Entry {
                key: key_name.clone(),
                per_user,
                windows_installer: key.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1,
                quiet_uninstall: text("QuietUninstallString"),
                publisher: clean_text(&text("Publisher"), 256, false),
                version,
            };
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(parent) = hklm.open_subkey_with_flags(UNINSTALL, KEY_READ | view) {
            read(&parent, false);
        }
    }
    let users = RegKey::predef(HKEY_USERS);
    for sid in users.enum_keys().flatten() {
        if !crate::inventory::software::is_user_hive(&sid) {
            continue;
        }
        if let Ok(parent) = users.open_subkey_with_flags(format!("{sid}\\{UNINSTALL}"), KEY_READ) {
            read(&parent, true);
        }
    }
    out
}

#[cfg(not(windows))]
fn search(_matches: impl Fn(&str, &str, Option<&str>) -> bool) -> Vec<Entry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: &str, msi: bool, quiet: &str) -> Entry {
        Entry {
            key: key.into(),
            per_user: false,
            windows_installer: msi,
            quiet_uninstall: quiet.into(),
            publisher: String::new(),
            version: String::new(),
        }
    }

    #[test]
    fn product_codes() {
        assert!(is_product_code("{23170F69-40C1-2702-1900-000001000000}"));
        assert!(is_product_code("{23170f69-40c1-2702-1900-000001000000}"));
        assert!(!is_product_code("23170F69-40C1-2702-1900-000001000000"));
        assert!(!is_product_code("{23170F69-40C1-2702-1900-00000100000}"));
        assert!(!is_product_code("{23170F69_40C1-2702-1900-000001000000}"));
        assert!(!is_product_code("7-Zip"));
    }

    #[test]
    fn plans() {
        // An MSI product: by its product code, whatever its quiet uninstall string says.
        assert_eq!(
            plan(&entry("{23170f69-40c1-2702-1900-000001000000}", true, "cmd /c evil")),
            Ok(Plan::Msi("{23170F69-40C1-2702-1900-000001000000}".into()))
        );
        // An MSI flag on a key that is not a product code falls through to the quiet string.
        assert_eq!(
            plan(&entry("7-Zip", true, r#""C:\Program Files\7-Zip\Uninstall.exe" /S"#)),
            Ok(Plan::Quiet {
                program: r"C:\Program Files\7-Zip\Uninstall.exe".into(),
                tail: "/S".into()
            })
        );
        assert!(plan(&entry("7-Zip", false, "")).is_err());
        let mut user = entry("{23170F69-40C1-2702-1900-000001000000}", true, "");
        user.per_user = true;
        assert!(plan(&user).unwrap_err().contains("one user"));
    }

    #[test]
    fn command_lines_split() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\Foo\unins000.exe" /VERYSILENT /NORESTART"#),
            Some((
                r"C:\Program Files\Foo\unins000.exe".into(),
                "/VERYSILENT /NORESTART".into()
            ))
        );
        assert_eq!(
            split_command_line(r"C:\Program Files\Foo\uninst.exe /S"),
            Some((r"C:\Program Files\Foo\uninst.exe".into(), "/S".into()))
        );
        assert_eq!(
            split_command_line("MsiExec.exe /X{23170F69-40C1-2702-1900-000001000000} /qn"),
            Some((
                "MsiExec.exe".into(),
                "/X{23170F69-40C1-2702-1900-000001000000} /qn".into()
            ))
        );
        assert_eq!(split_command_line(r"C:\Foo\uninst.exec /S"), None);
        assert_eq!(split_command_line(r#""C:\Foo\uninst.exe"#), None);
        assert_eq!(split_command_line(""), None);
        assert_eq!(split_command_line("rundll32 something"), None);
    }

    #[test]
    fn commands() {
        let sys = Path::new(r"C:\Windows\System32");
        let ok = |p: &Path| Ok(p.to_path_buf());
        let msi = command(&Plan::Msi("{23170F69-40C1-2702-1900-000001000000}".into()), sys, ok).unwrap();
        assert_eq!(msi.program, PathBuf::from(r"C:\Windows\System32\msiexec.exe"));
        assert_eq!(
            msi.args,
            ["/x", "{23170F69-40C1-2702-1900-000001000000}", "/qn", "/norestart"]
        );
        // A bare MsiExec.exe is System32's.
        let bare = command(
            &Plan::Quiet {
                program: "MsiExec.exe".into(),
                tail: "/X{X} /qn".into(),
            },
            sys,
            ok,
        )
        .unwrap();
        assert_eq!(bare.program, PathBuf::from(r"C:\Windows\System32\msiexec.exe"));
        assert_eq!(bare.raw_tail.as_deref(), Some("/X{X} /qn"));
        // A program without a folder, or one the trust check refuses, is not run.
        assert!(command(
            &Plan::Quiet {
                program: "uninst.exe".into(),
                tail: String::new()
            },
            sys,
            ok
        )
        .is_err());
        let refuse = |_: &Path| Err(std::io::Error::other("users can change it"));
        let err = command(
            &Plan::Quiet {
                program: r"C:\Tools\un.exe".into(),
                tail: "/S".into(),
            },
            sys,
            refuse,
        )
        .unwrap_err();
        assert!(err.contains("users can change it"));
    }
}
