//! Packages that fail because of the file they install from, which the agent can put right:
//!
//! - **The download changed.** A package names the checksum of a file its publisher keeps replacing at one address
//!   (Google Chrome: the current version). From the day of a new version until the package follows, every device
//!   refuses the download. The agent accepts the file for what it is when the publisher signed it: a valid signature
//!   of the organization the installed program names as its publisher. It then has Chocolatey run again with that
//!   file's own checksum. It never switches checksums off. The file is not always newer: publishers also go back, as
//!   Google did in December 2026 from Chrome 160 to 159. One older than the program on the device is not installed.
//! - **The script names a file that is not there.** A package brings its installer (MSI) under another name than its
//!   script uses, and Windows Installer ends with 1619. The agent installs the one MSI the package brings, with the
//!   options the script gave.
//!
//! Anything that does not fit exactly stays a failure, with a reason people can act on.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::choco;
use crate::choco_apps;
use crate::installer_version;
use crate::proc::Command;
use crate::safety::SystemChange;
use crate::uninstall;

/// Windows Installer's "this installation package could not be opened": here, the file does not exist.
const NO_PACKAGE: &str = "'1619'";
/// Who signs the downloads of packages that always fetch the newest version, for devices that do not have the program
/// yet or list it under a name Chocolatey did not note.
const SIGNERS: [(&str, &str); 1] = [("googlechrome", "Google LLC")];

/// A download that does not have the checksum its package names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    pub file: PathBuf,
    /// Where it came from, as Chocolatey printed it.
    pub url: String,
}

/// The parts of a Windows path between its separators.
pub fn parts(path: &str) -> Vec<&str> {
    path.split(['\\', '/']).filter(|p| !p.is_empty()).collect()
}

/// `text` between the first `from` and the next `to` after it.
pub fn between<'a>(text: &'a str, from: &str, to: &str) -> Option<&'a str> {
    text.split_once(from)?.1.split_once(to).map(|(inside, _)| inside)
}

/// The download of `package` that Chocolatey refused: `Checksum for 'C:\...\GoogleChrome\160.0\x.msi' did not meet
/// 'd565...' for checksum type 'sha256'.`, with the address from the `from 'https://...'` line before it.
pub fn changed(output: &str, package: &str) -> Option<Changed> {
    let mut url = "";
    let mut found = None;
    for line in output.lines() {
        if let Some(from) = line.trim().strip_prefix("from '").and_then(|r| r.split('\'').next()) {
            url = from;
        }
        let Some(file) = between(line, "Checksum for '", "' did not meet '") else {
            continue;
        };
        // Chocolatey keeps downloads in <cache>\<package>\<version>\<file>.
        if let [.., id, _version, _name] = parts(file)[..] {
            if id.eq_ignore_ascii_case(package) {
                found = Some(Changed {
                    file: PathBuf::from(file),
                    url: url.to_string(),
                });
            }
        }
    }
    found
}

/// Whether `file` lies in `folder` and names it without detours.
pub fn is_in(file: &Path, folder: &Path) -> bool {
    let plain = |p: &Path| {
        !p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    };
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_ascii_lowercase());
    plain(file) && lower(file).starts_with(lower(folder)) && file != folder
}

/// A publisher's or signer's name for comparing: case, and dots and commas at the end, do not matter.
fn plain_name(name: &str) -> String {
    name.trim().trim_end_matches(['.', ',']).trim().to_lowercase()
}

/// Who signed a file, when that is one of the `expected`; else why the file is not used.
fn signer(status: &str, subject: &str, expected: &[String]) -> Result<String, String> {
    if status != "Valid" {
        return Err(if status == "NotSigned" {
            "nobody signed the new file, so the agent cannot tell whose it is".to_string()
        } else {
            format!("the new file's signature is not valid ({status})")
        });
    }
    let Some(by) = choco::dn_attribute(subject, "O").filter(|o| !plain_name(o).is_empty()) else {
        return Err("the new file's signature names no organization".to_string());
    };
    if expected.is_empty() {
        return Err(format!(
            "the agent cannot tell whether {by}, who signed the new file, is the program's publisher"
        ));
    }
    if expected.iter().any(|e| plain_name(e) == plain_name(&by)) {
        return Ok(by);
    }
    Err(format!(
        "the new file is signed by {by}, not by {}",
        expected.join(" or ")
    ))
}

/// The programs `package` installed on this device, as they are listed now.
fn programs(root: &Path, package: &str, installed: Option<&str>) -> Vec<uninstall::Entry> {
    installed
        .map(|v| choco_apps::programs_of(root, package, v))
        .unwrap_or_default()
        .iter()
        .flat_map(|p| uninstall::find_key(&p.key, &p.name))
        // A user can write their own list of programs, and any publisher into it.
        .filter(|e| !e.per_user)
        .collect()
}

/// The publishers of `programs`, and of [`SIGNERS`].
fn publishers(package: &str, programs: &[uninstall::Entry]) -> Vec<String> {
    let mut out: Vec<String> = SIGNERS
        .iter()
        .filter(|(id, _)| id.eq_ignore_ascii_case(package))
        .map(|(_, name)| name.to_string())
        .collect();
    for entry in programs {
        if !plain_name(&entry.publisher).is_empty() && !out.contains(&entry.publisher) {
            out.push(entry.publisher.clone());
        }
    }
    out
}

/// Why a changed download is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// To follow "and".
    Why(String),
    /// It holds an older version than the device has.
    Older { file: String, here: String },
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Refused::Why(why)
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Why(why) => write!(
                f,
                "the file it downloads has changed since the package was made, and {why}. This usually means a newer version \
                 is out and the package has not followed yet: the update works again once it has"
            ),
            Refused::Older { file, here } => write!(
                f,
                "its publisher now offers an older version ({file}) than this device has ({here}), so there is nothing to \
                 update to. Nothing was changed. The update works again once the publisher offers a newer version"
            ),
        }
    }
}

/// Refuses a file with an older version than one of those on the device. A version that is not known, or cannot be
/// compared, does not count.
fn not_older(file: Option<String>, here: &[String]) -> Result<(), Refused> {
    let Some(file) = file else { return Ok(()) };
    match here.iter().find(|h| installer_version::older(&file, h) == Some(true)) {
        Some(here) => Err(Refused::Older {
            file,
            here: here.clone(),
        }),
        None => Ok(()),
    }
}

/// A changed download the agent accepts.
pub struct Accepted {
    pub signer: String,
    pub sha256: String,
}

/// Looks at a changed download: `Err` says why it is not used.
pub async fn accept(
    changed: &Changed,
    root: &Path,
    package: &str,
    installed: Option<String>,
) -> Result<Accepted, Refused> {
    let elsewhere = || "it is not in the agent's own folder".to_string();
    let cache = crate::systemp::choco_cache().ok_or_else(elsewhere)?;
    if !is_in(&changed.file, &cache) {
        return Err(elsewhere().into());
    }
    if !changed.url.to_ascii_lowercase().starts_with("https://") {
        return Err("it did not come over a secure connection (https)".to_string().into());
    }
    // Nobody but SYSTEM and administrators can change it between the check and its use.
    let file = crate::platform::trusted_program_path(&changed.file).map_err(|e| format!("it cannot be used: {e}"))?;
    let signature = choco::signature_of(&file)
        .await
        .map_err(|e| format!("its signature could not be checked: {e:#}"))?;
    let (root, package) = (root.to_path_buf(), package.to_string());
    let looked = tokio::task::spawn_blocking(move || {
        let programs = programs(&root, &package, installed.as_deref());
        let by = signer(&signature.status, &signature.subject, &publishers(&package, &programs))?;
        let here: Vec<String> = if installer_version::is_chrome(&package) {
            installer_version::chrome_here().into_iter().collect()
        } else {
            programs.into_iter().map(|p| p.version).collect()
        };
        not_older(installer_version::of_file(&file, &package), &here)?;
        let sha256 = sha256_of(&file).map_err(|e| format!("it could not be read: {e}"))?;
        Ok(Accepted { signer: by, sha256 })
    });
    looked.await.map_err(|e| format!("it could not be checked: {e}"))?
}

fn sha256_of(file: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut from = std::fs::File::open(file)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        match from.read(&mut buffer)? {
            0 => break,
            n => hash.update(&buffer[..n]),
        }
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The options that make Chocolatey expect a file with this checksum instead of the package's.
pub fn checksum_options(sha256: &str) -> [String; 4] {
    [
        format!("--download-checksum={sha256}"),
        format!("--download-checksum-x64={sha256}"),
        "--download-checksum-type=sha256".to_string(),
        "--download-checksum-type-x64=sha256".to_string(),
    ]
}

/// The installer a package's script looked for, and what it told Windows Installer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// Its place in the package's folder (`tools\app.x64.msi`).
    pub place: PathBuf,
    /// `NAME=value` options, as the script gave them.
    pub options: Vec<String>,
}

/// Splits a command line at spaces outside quotes, and drops the quotes.
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut quoted, mut any) = (String::new(), false, false);
    for c in line.chars() {
        match c {
            '"' => (quoted, any) = (!quoted, true),
            ' ' if !quoted => {
                if any || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                any = false;
            }
            _ => word.push(c),
        }
    }
    if any || !word.is_empty() {
        out.push(word);
    }
    out
}

/// Whether an option is a plain `NAME=value` one. `TRANSFORMS` and `PATCH` name more files.
fn is_plain_option(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            && !["TRANSFORMS", "PATCH"].contains(&name)
            && value.chars().all(|c| c.is_ascii_alphanumeric() || "_.,-".contains(c))
    })
}

/// The installer of `package` that Windows Installer could not open, from Chocolatey's line about it: `Running
/// ["C:\Windows\System32\msiexec.exe" /i "C:\ProgramData\chocolatey\lib\app\tools\app.msi" /qn /norestart /l*v "..."]
/// was not successful. Exit code was '1619'.` `None` when the line is not exactly of that kind.
pub fn missing(output: &str, root: &Path, package: &str) -> Option<Missing> {
    let line = output.lines().rev().find(|l| {
        l.contains("was not successful. Exit code was ") && l.contains(NO_PACKAGE) && l.contains("Running [")
    })?;
    let mut words = words(between(line, "Running [", "] was not successful")?).into_iter();
    let program = words.next()?;
    if !parts(&program).last()?.eq_ignore_ascii_case("msiexec.exe") || !words.next()?.eq_ignore_ascii_case("/i") {
        return None;
    }
    let file = words.next()?;
    let folder = root.join("lib").join(package);
    let (file, folder) = (parts(&file), folder.to_string_lossy().into_owned());
    let folder = parts(&folder);
    let inside = file.len() > folder.len()
        && file.iter().zip(&folder).all(|(a, b)| a.eq_ignore_ascii_case(b))
        && !file.iter().any(|p| [".", ".."].contains(p));
    if !inside {
        return None;
    }
    let mut options = Vec::new();
    while let Some(word) = words.next() {
        let lower = word.to_ascii_lowercase();
        match lower.as_str() {
            "/qn" | "/quiet" | "/q" | "/norestart" => {}
            // The script's log: the next word is its file.
            l if l.starts_with("/l") => {
                words.next()?;
            }
            _ if is_plain_option(&word) => options.push(word),
            _ => return None,
        }
    }
    Some(Missing {
        place: file[folder.len()..].iter().collect(),
        options,
    })
}

/// The processor a file name says it is for: `app-1.2-win-x64.msi`.
fn processor(name: &str) -> Option<&'static str> {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find_map(|word| match word {
            "x64" | "amd64" | "win64" | "64bit" => Some("x64"),
            "arm64" | "aarch64" => Some("arm64"),
            "x86" | "win32" | "32bit" | "i386" | "ia32" => Some("x86"),
            _ => None,
        })
}

/// The one file that can stand in for `wanted`: for the same processor, or the only one when no name says which.
fn stand_in(wanted: &str, names: &[String]) -> Option<String> {
    let for_it: Vec<&String> = names.iter().filter(|n| processor(n) == processor(wanted)).collect();
    match (for_it[..].len(), names) {
        (1, _) => Some(for_it[0].clone()),
        (0, [only]) if processor(only).is_none() => Some(only.clone()),
        _ => None,
    }
}

/// The installer the package brings instead of the missing one, in the folder where Chocolatey keeps a package that
/// failed. `Ok(None)` when the named file is there: Windows Installer refused it for another reason.
pub fn find_installer(kept: &Path, missing: &Missing) -> Result<Option<PathBuf>, String> {
    let named = kept.join(&missing.place);
    if named.exists() {
        return Ok(None);
    }
    let folder = named.parent().unwrap_or(kept);
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .map_err(|e| format!("the package's folder cannot be read: {e}"))?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.to_ascii_lowercase().ends_with(".msi"))
        .collect();
    names.sort();
    let wanted = named.file_name().unwrap_or_default().to_string_lossy().into_owned();
    match stand_in(&wanted, &names) {
        Some(name) => Ok(Some(folder.join(name))),
        None if names.is_empty() => Err("the package brings no installer (MSI)".to_string()),
        None => Err(format!(
            "it is not clear which of the package's installers it means ({})",
            names.join(", ")
        )),
    }
}

/// `msiexec /i <file> /qn /norestart <options>`. The file is one Chocolatey unpacked, in a folder users cannot change.
pub fn msi_command(_permit: &SystemChange, system_dir: &Path, file: &Path, options: &[String]) -> Result<Command> {
    if !file.is_absolute() || file.extension().is_none_or(|e| !e.eq_ignore_ascii_case("msi")) {
        bail!("not an installer: {}", file.display());
    }
    if let Some(bad) = options.iter().find(|o| !is_plain_option(o)) {
        bail!("an option that cannot be passed on: {bad}");
    }
    let file = crate::platform::trusted_program_path(file).context("the package's installer is not used")?;
    // Windows Installer does not take the \\?\ form.
    let text = file.to_string_lossy().into_owned();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_string();
    Ok(Command::new(system_dir.join("msiexec.exe"))
        .args(["/i", text.as_str(), "/qn", "/norestart"])
        .args(options.iter().cloned())
        .merged())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGED: &str = concat!(
        "You have GoogleChrome v159.0.8154.34 installed. Version 160.0.8195.45 is available based on your source(s).\r\n",
        "GoogleChrome v160.0.8195.45 [Approved]\r\n",
        "Downloading googlechrome 64 bit\r\n",
        "  from 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'\r\n",
        "Download of googlechromestandaloneenterprise64.msi (150.2 MB) completed.\r\n",
        "Error - hashes do not match. Actual value was '530D3DEB'.\r\n",
        "ERROR: Checksum for 'C:\\ProgramData\\ITKJ\\Temp\\0a1b2c3d\\chocolatey\\GoogleChrome\\160.0.8195.45\\googlechromestandaloneenterprise64.msi' ",
        "did not meet 'd5659ce5' for checksum type 'sha256'. Consider passing the actual checksums through with --checksum\r\n",
        "The upgrade of GoogleChrome was NOT successful.\r\n",
    );

    const MISSING: &str = concat!(
        "paint.net v5.2.1 [Approved]\r\nInstalling 64-bit paint.net...\r\n",
        r#"ERROR: Running ["C:\WINDOWS\System32\msiexec.exe" /i "C:\ProgramData\chocolatey\lib\paint.net\tools\paint.net.5.2.1.winmsi.x64.msi" "#,
        r#"/qn /norestart /l*v "C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey\paint.net.5.2.1.MsiInstall.log"] was not successful. "#,
        "Exit code was '1619'. Exit code indicates the following: MSI could not be found\r\n",
    );

    #[test]
    fn a_changed_download_is_found_for_its_package() {
        let found = changed(CHANGED, "googlechrome").expect("the download");
        assert!(found
            .file
            .to_string_lossy()
            .ends_with(r"160.0.8195.45\googlechromestandaloneenterprise64.msi"));
        assert_eq!(
            found.url,
            "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"
        );
        assert_eq!(changed(CHANGED, "chrome"), None);
        assert_eq!(changed("Hashes match.\n", "googlechrome"), None);
    }

    #[test]
    fn only_the_publishers_own_signature_counts() {
        let google = r#"CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US"#;
        let expected = ["Google LLC".to_string()];
        assert_eq!(signer("Valid", google, &expected).as_deref(), Ok("Google LLC"));
        let dotted = ["Zoom Communications, Inc".to_string()];
        assert!(signer("Valid", r#"CN=Z, O="Zoom Communications, Inc.", C=US"#, &dotted).is_ok());
        for (status, subject, expected, why) in [
            ("NotSigned", "", &expected[..], "nobody signed"),
            ("HashMismatch", google, &expected[..], "not valid (HashMismatch)"),
            ("NotTrusted", google, &expected[..], "not valid"),
            ("Valid", "CN=Google LLC", &expected[..], "names no organization"),
            (
                "Valid",
                "CN=Google LLC, O=Someone Else",
                &expected[..],
                "signed by Someone Else, not by Google LLC",
            ),
            ("Valid", "CN=x, O=Not Google LLC", &expected[..], "signed by"),
            ("Valid", google, &[][..], "cannot tell"),
        ] {
            let got = signer(status, subject, expected).unwrap_err();
            assert!(got.contains(why), "{status} {subject}: {got}");
        }
    }

    #[test]
    fn an_older_file_does_not_replace_a_newer_program() {
        let here = |v: &[&str]| v.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let file = |v: &str| Some(v.to_string());
        let refused = not_older(file("159.0.8154.113"), &here(&["160.0.8195.19"])).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "its publisher now offers an older version (159.0.8154.113) than this device has (160.0.8195.19), so there is \
             nothing to update to. Nothing was changed. The update works again once the publisher offers a newer version"
        );
        assert!(not_older(file("5.1"), &here(&["", "5.2"])).is_err());
        for (new, old) in [
            (file("160.0.8195.45"), &["160.0.8195.19"][..]),
            (file("160.0.8195.19"), &["160.0.8195.19"][..]),
            // Nothing there yet, or nothing to compare.
            (file("159.0.8154.113"), &[][..]),
            (file("5.1"), &["", "five"][..]),
            (None, &["5.2"][..]),
        ] {
            assert_eq!(not_older(new.clone(), &here(old)), Ok(()), "{new:?} {old:?}");
        }
        let why = Refused::from("nobody signed the new file".to_string()).to_string();
        assert!(why.contains("since the package was made, and nobody signed the new file. This usually"));
    }

    #[test]
    fn downloads_outside_the_agents_folder_do_not_count() {
        let cache = Path::new(r"C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey");
        assert!(is_in(
            Path::new(r"c:\programdata\itkj\Temp\0A1B2C3D\chocolatey\App\1.0\a.msi"),
            cache
        ));
        for outside in [
            r"C:\Users\Public\App\1.0\a.msi",
            r"C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey-x\App\1.0\a.msi",
            r"C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey\..\App\1.0\a.msi",
            r"C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey",
        ] {
            assert!(!is_in(Path::new(outside), cache), "{outside}");
        }
    }

    #[test]
    fn a_missing_installer_is_read_from_the_line() {
        let root = Path::new(r"C:\ProgramData\chocolatey");
        let found = missing(MISSING, root, "Paint.NET").expect("the installer");
        assert_eq!(found.place, Path::new("tools").join("paint.net.5.2.1.winmsi.x64.msi"));
        assert!(found.options.is_empty());
        let with = |extra: &str| MISSING.replace("/norestart", &format!("/norestart {extra}"));
        let found = missing(&with("DESKTOPSHORTCUT=0 ALLUSERS=1"), root, "paint.net").expect("the installer");
        assert_eq!(found.options, ["DESKTOPSHORTCUT=0", "ALLUSERS=1"]);
        for other in [
            with("TRANSFORMS=x.mst"),
            with("/fa"),
            with(r#""DIR=C:\a b""#),
            MISSING.replace("'1619'", "'1603'"),
            MISSING.replace("msiexec.exe", "other.exe"),
            MISSING.replace(r"\lib\paint.net\tools", r"\lib\paint.net\..\x"),
            MISSING.replace(r"\lib\paint.net\", r"\lib\other\"),
        ] {
            assert_eq!(missing(&other, root, "paint.net"), None, "{other}");
        }
    }

    #[test]
    fn one_installer_stands_in() {
        let pick =
            |wanted: &str, names: &[&str]| stand_in(wanted, &names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        let wanted = "paint.net.5.2.1.winmsi.x64.msi";
        assert_eq!(
            pick(wanted, &["PaintDotNet.x64.msi"]).as_deref(),
            Some("PaintDotNet.x64.msi")
        );
        assert_eq!(
            pick(wanted, &["PaintDotNet.arm64.msi", "PaintDotNet.x64.msi"]).as_deref(),
            Some("PaintDotNet.x64.msi")
        );
        assert_eq!(pick("setup.msi", &["app.msi"]).as_deref(), Some("app.msi"));
        assert_eq!(pick(wanted, &["app.msi"]).as_deref(), Some("app.msi"));
        for names in [
            &["a.arm64.msi"][..],
            &["a.x64.msi", "b.x64.msi"],
            &["a.msi", "b.msi"],
            &[],
        ] {
            assert_eq!(pick(wanted, names), None, "{names:?}");
        }
    }

    #[test]
    fn the_installer_is_looked_for_beside_the_missing_one() {
        let dir = std::env::temp_dir().join(format!("kj-files-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(dir.join("tools")).unwrap();
        let wanted = Missing {
            place: Path::new("tools").join("app.1.0.x64.msi"),
            options: Vec::new(),
        };
        assert!(find_installer(&dir, &wanted)
            .unwrap_err()
            .contains("brings no installer"));
        std::fs::write(dir.join("tools").join("App.x64.msi"), b"x").unwrap();
        assert_eq!(
            find_installer(&dir, &wanted),
            Ok(Some(dir.join("tools").join("App.x64.msi")))
        );
        std::fs::write(dir.join("tools").join("Tool.x64.msi"), b"x").unwrap();
        assert!(find_installer(&dir, &wanted)
            .unwrap_err()
            .contains("App.x64.msi, Tool.x64.msi"));
        std::fs::write(dir.join("tools").join("app.1.0.x64.msi"), b"x").unwrap();
        assert_eq!(find_installer(&dir, &wanted), Ok(None));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checksums_are_replaced_never_ignored() {
        let options = checksum_options("ab12");
        assert!(options
            .iter()
            .all(|o| o.starts_with("--download-checksum") && !o.contains("ignore")));
        let file = std::env::temp_dir().join(format!("kj-sum-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(
            sha256_of(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(&file).unwrap();
    }
}
