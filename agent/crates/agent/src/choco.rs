//! Chocolatey: locating it, reading its package lists, building its command
//! lines, and installing it when missing.
//!
//! Package ids and versions are validated against narrow patterns and then
//! passed as separate arguments; they are never part of a shell string.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use kajigger_common::validate::{is_valid_package_id, is_valid_package_params, is_valid_package_version};

use crate::proc::{self, Command};
use crate::safety::SystemChange;

pub const INSTALL_SCRIPT_URL: &str = "https://community.chocolatey.org/install.ps1";
const INSTALL_SCRIPT_MAX_BYTES: usize = 1024 * 1024;

/// The folders Chocolatey may be installed in.
fn roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os("ChocolateyInstall").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("ProgramData").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(dir).join("chocolatey"));
    }
    roots.push(PathBuf::from(r"C:\ProgramData\chocolatey"));
    roots.retain(|r| r.is_absolute());
    roots
}

/// Picks the first candidate that exists and passes `trusted`. A candidate that exists but fails is never used, and
/// its error is returned when no other candidate is usable.
fn first_trusted(
    candidates: impl IntoIterator<Item = PathBuf>,
    trusted: impl Fn(&std::path::Path) -> std::io::Result<PathBuf>,
) -> Result<Option<PathBuf>> {
    let mut refused = None;
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        match trusted(&candidate) {
            Ok(path) => return Ok(Some(path)),
            Err(e) => {
                refused.get_or_insert_with(|| anyhow!("Chocolatey at {} is not used: {e}", candidate.display()));
            }
        }
    }
    refused.map_or(Ok(None), Err)
}

/// The Chocolatey executable, when installed. `%ProgramData%` lets any user create folders, so a `choco.exe` there
/// may have been planted by one; it is used only when nobody but administrators can change it (the real
/// `choco.exe`, not the `bin` shim, is preferred: the shim would start it by a path it chooses itself).
pub fn locate() -> Result<Option<PathBuf>> {
    let candidates = roots()
        .into_iter()
        .flat_map(|root| [root.join("choco.exe"), root.join("bin").join("choco.exe")]);
    first_trusted(candidates, crate::platform::trusted_program_path)
}

/// [`locate`] for the collectors: a refused executable counts as no Chocolatey, and says why in the log.
pub fn find() -> Option<PathBuf> {
    match locate() {
        Ok(found) => found,
        Err(e) => {
            log::warn!(target: "choco", "{e:#}");
            None
        }
    }
}

/// Before Chocolatey is installed by the agent: a Chocolatey folder that already exists must not be one an
/// unprivileged user created (and so could fill with what the installer and later every `choco` run loads).
pub fn check_install_folders() -> Result<()> {
    for root in roots() {
        if root.exists() {
            crate::platform::check_trusted_folder(&root)
                .map_err(|e| anyhow!("Chocolatey will not be installed into {}: {e}", root.display()))?;
        }
    }
    Ok(())
}

/// One line of `choco list --limit-output`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub id: String,
    pub version: String,
}

/// One line of `choco outdated --limit-output`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outdated {
    pub id: String,
    pub current: String,
    pub available: String,
    pub pinned: bool,
}

/// Parses `id|version` lines, ignoring everything else Chocolatey may print.
pub fn parse_list(output: &str) -> Vec<Package> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().split('|');
            let (id, version) = (parts.next()?, parts.next()?);
            if parts.next().is_some() || !is_valid_package_id(id) || !is_valid_package_version(version) {
                return None;
            }
            Some(Package {
                id: id.to_string(),
                version: version.to_string(),
            })
        })
        .collect()
}

/// Parses `id|current|available|pinned` lines.
pub fn parse_outdated(output: &str) -> Vec<Outdated> {
    output
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.trim().split('|').collect();
            if parts.len() != 4 {
                return None;
            }
            let pinned = match parts[3].to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => return None,
            };
            if !is_valid_package_id(parts[0])
                || !is_valid_package_version(parts[1])
                || !is_valid_package_version(parts[2])
            {
                return None;
            }
            Some(Outdated {
                id: parts[0].to_string(),
                current: parts[1].to_string(),
                available: parts[2].to_string(),
                pinned,
            })
        })
        .collect()
}

/// The major version from `choco --version` output.
pub fn parse_major_version(output: &str) -> Option<u32> {
    output
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .split('.')
        .next()?
        .parse()
        .ok()
}

async fn major_version(choco: &std::path::Path) -> Option<u32> {
    let out = proc::capture(Command::new(choco).arg("--version"), Duration::from_secs(60), 4096)
        .await
        .ok()?;
    parse_major_version(&out.stdout_text())
}

/// Installed packages, or `None` when Chocolatey is not installed.
pub async fn list_installed() -> Result<Option<Vec<Package>>> {
    let Some(choco) = find() else { return Ok(None) };
    let mut cmd = Command::new(&choco).args(["list", "--limit-output", "--no-color"]);
    // Before version 2, `list` searched the remote feed unless told otherwise.
    if major_version(&choco).await.is_some_and(|v| v < 2) {
        cmd = cmd.arg("--local-only");
    }
    let out = proc::capture(cmd, Duration::from_secs(180), 4 * 1024 * 1024)
        .await
        .context("could not run choco list")?;
    if out.exit_code.is_none() {
        bail!("choco list timed out");
    }
    Ok(Some(parse_list(&out.stdout_text())))
}

/// Packages with a newer version available, or `None` when Chocolatey is not installed.
pub async fn list_outdated() -> Result<Option<Vec<Outdated>>> {
    let Some(choco) = find() else { return Ok(None) };
    let cmd = Command::new(&choco).args(["outdated", "--limit-output", "--no-color", "--ignore-unfound"]);
    let out = proc::capture(cmd, Duration::from_secs(600), 4 * 1024 * 1024)
        .await
        .context("could not run choco outdated")?;
    if out.exit_code.is_none() {
        bail!("choco outdated timed out");
    }
    Ok(Some(parse_outdated(&out.stdout_text())))
}

const COMMON_FLAGS: [&str; 3] = ["--yes", "--no-progress", "--no-color"];

/// `choco install <package> [--version=..] [--package-parameters=..]`.
pub fn install_command(
    _permit: &SystemChange,
    choco: &std::path::Path,
    package: &str,
    version: Option<&str>,
    params: Option<&str>,
) -> Result<Command> {
    if !is_valid_package_id(package) {
        bail!("invalid package id");
    }
    let mut cmd = Command::new(choco).arg("install").arg(package).args(COMMON_FLAGS);
    if let Some(v) = version.filter(|v| !v.is_empty()) {
        if !is_valid_package_version(v) {
            bail!("invalid package version");
        }
        cmd = cmd.arg(format!("--version={v}"));
    }
    if let Some(p) = params.filter(|p| !p.is_empty()) {
        if !is_valid_package_params(p) {
            bail!("invalid package parameters");
        }
        cmd = cmd.arg(format!("--package-parameters={p}"));
    }
    Ok(cmd.merged())
}

/// `choco install <package> --force --force-dependencies`: installs an installed package again, with its
/// dependencies, so files another program's removal took are back (`software_replace`).
pub fn reinstall_command(_permit: &SystemChange, choco: &std::path::Path, package: &str) -> Result<Command> {
    if !is_valid_package_id(package) {
        bail!("invalid package id");
    }
    Ok(Command::new(choco)
        .arg("install")
        .arg(package)
        .args(COMMON_FLAGS)
        .args(["--force", "--force-dependencies"])
        .merged())
}

/// `choco uninstall <package>`.
pub fn uninstall_command(_permit: &SystemChange, choco: &std::path::Path, package: &str) -> Result<Command> {
    if !is_valid_package_id(package) {
        bail!("invalid package id");
    }
    Ok(Command::new(choco)
        .arg("uninstall")
        .arg(package)
        .args(COMMON_FLAGS)
        .merged())
}

/// `choco upgrade <packages...>` or `choco upgrade all`.
pub fn upgrade_command(
    _permit: &SystemChange,
    choco: &std::path::Path,
    packages: &[String],
    all: bool,
) -> Result<Command> {
    let mut cmd = Command::new(choco).arg("upgrade");
    if all {
        cmd = cmd.arg("all");
    } else {
        if packages.is_empty() {
            bail!("no packages given");
        }
        if packages.len() > 200 {
            bail!("too many packages");
        }
        for p in packages {
            if !is_valid_package_id(p) {
                bail!("invalid package id");
            }
            cmd = cmd.arg(p.as_str());
        }
    }
    Ok(cmd.args(COMMON_FLAGS).merged())
}

/// Checks the downloaded installer before it runs: it must carry a valid
/// Authenticode signature from Chocolatey Software.
const VERIFY_SCRIPT: &str = r#"
$sig = Get-AuthenticodeSignature -LiteralPath $env:KJ_FILE
$subject = ''
if ($sig.SignerCertificate) { $subject = [string]$sig.SignerCertificate.Subject }
@{ status = [string]$sig.Status; subject = $subject } | ConvertTo-Json -Compress
"#;

/// The value of one attribute (`O`, `CN`) of a distinguished name as .NET prints it
/// (`CN="Chocolatey Software, Inc", O="Chocolatey Software, Inc", L=Topeka, S=Kansas, C=US`).
fn dn_attribute(subject: &str, name: &str) -> Option<String> {
    let mut parts = Vec::new();
    let (mut current, mut quoted) = (String::new(), false);
    for c in subject.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ',' if !quoted => parts.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    parts.push(current);
    parts.iter().find_map(|part| {
        let (key, value) = part.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case(name) {
            return None;
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .map(|v| v.replace("\"\"", "\""))
            .unwrap_or_else(|| value.to_string());
        Some(value)
    })
}

/// Decides whether a signature check result is acceptable: a valid signature whose organization is exactly
/// Chocolatey Software (a subject that merely mentions the name, such as `O=Not Chocolatey Software Fans`, is not).
pub fn signature_is_trusted(status: &str, subject: &str) -> bool {
    status == "Valid"
        && dn_attribute(subject, "O").is_some_and(|o| {
            let o = o.trim_end_matches('.');
            o.eq_ignore_ascii_case("Chocolatey Software, Inc")
        })
}

/// Downloads the official install script over HTTPS (TLS 1.2 or newer; the
/// TLS library supports nothing older) into the agent's private directory,
/// verifies its signature, and returns the command that runs it.
pub async fn bootstrap_command(
    _permit: &SystemChange,
    http: &reqwest::Client,
    tmp_dir: &std::path::Path,
) -> Result<(Command, crate::jobs::script::TempFile)> {
    let response = http
        .get(INSTALL_SCRIPT_URL)
        .send()
        .await
        .context("could not download the Chocolatey installer")?;
    if !response.status().is_success() {
        bail!("the Chocolatey installer download returned {}", response.status());
    }
    let body = crate::net::read_body_limited(response, INSTALL_SCRIPT_MAX_BYTES).await?;
    if body.len() < 1024 {
        bail!("the Chocolatey installer download is unexpectedly small");
    }
    tokio::fs::create_dir_all(tmp_dir)
        .await
        .context("could not create the temporary directory")?;
    let path = tmp_dir.join(format!("choco-install-{}.ps1", uuid::Uuid::new_v4().as_simple()));
    // Deleted however this ends, also when the job is dropped at its deadline while the signature is checked.
    let file = crate::jobs::script::TempFile(path.clone());
    tokio::fs::write(&path, &body)
        .await
        .context("could not store the Chocolatey installer")?;

    #[derive(serde::Deserialize)]
    struct Signature {
        status: String,
        subject: String,
    }
    let verified: Result<Signature> = crate::ps::run_json(
        VERIFY_SCRIPT,
        &[("KJ_FILE", path.to_string_lossy().into_owned())],
        Duration::from_secs(120),
    )
    .await;
    let trusted = match &verified {
        Ok(sig) => signature_is_trusted(&sig.status, &sig.subject),
        Err(_) => false,
    };
    if !trusted {
        drop(file);
        return Err(match verified {
            Ok(sig) => anyhow!(
                "the Chocolatey installer signature is not trusted (status {})",
                sig.status
            ),
            Err(e) => e.context("the Chocolatey installer signature could not be checked"),
        });
    }
    let cmd = Command::new(crate::platform::powershell_path())
        .args(crate::ps::BASE_ARGS)
        .arg("-File")
        .arg(path.to_string_lossy().into_owned())
        .merged();
    Ok((cmd, file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;

    fn permit() -> SystemChange {
        SafeMode::new(false).authorize("test").expect("permit")
    }

    #[test]
    fn list_output() {
        let out = "Chocolatey v2.3.0\r\ngit|2.45.1\r\n7zip.install|24.8.0\r\nbad line\r\nx|1|2\r\nevil;id|1.0\r\n3 packages installed.\r\n";
        assert_eq!(
            parse_list(out),
            vec![
                Package {
                    id: "git".into(),
                    version: "2.45.1".into()
                },
                Package {
                    id: "7zip.install".into(),
                    version: "24.8.0".into()
                }
            ]
        );
    }

    #[test]
    fn outdated_output() {
        let out = "git|2.45.1|2.46.0|false\r\nnodejs|20.0.0|22.0.0|true\r\nnoise\r\na|b|c\r\nx|1|2|maybe\r\n";
        let parsed = parse_outdated(out);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0],
            Outdated {
                id: "git".into(),
                current: "2.45.1".into(),
                available: "2.46.0".into(),
                pinned: false
            }
        );
        assert!(parsed[1].pinned);
    }

    #[test]
    fn version_output() {
        assert_eq!(parse_major_version("2.3.0\r\n"), Some(2));
        assert_eq!(parse_major_version("\r\n1.4.0\r\n"), Some(1));
        assert_eq!(parse_major_version("Chocolatey"), None);
    }

    #[test]
    fn install_arguments_are_separate_and_validated() {
        let p = permit();
        let choco = std::path::Path::new(r"C:\ProgramData\chocolatey\bin\choco.exe");
        let cmd = install_command(
            &p,
            choco,
            "git",
            Some("2.45.1"),
            Some("/NoShellIntegration /Dir:C:\\Git"),
        )
        .expect("cmd");
        assert_eq!(
            cmd.args,
            vec![
                "install",
                "git",
                "--yes",
                "--no-progress",
                "--no-color",
                "--version=2.45.1",
                "--package-parameters=/NoShellIntegration /Dir:C:\\Git"
            ]
        );
        assert!(cmd.raw_tail.is_none());
        assert!(install_command(&p, choco, "git; calc", None, None).is_err());
        assert!(install_command(&p, choco, "git", Some("1.0 --force"), None).is_err());
        assert!(install_command(&p, choco, "git", None, Some("\"quote\"")).is_err());
        assert!(install_command(&p, choco, "--source=http://evil", None, None).is_err());
        assert!(install_command(&p, choco, "all", None, None).is_err());
    }

    #[test]
    fn uninstall_and_upgrade_arguments() {
        let p = permit();
        let choco = std::path::Path::new("choco.exe");
        assert_eq!(
            uninstall_command(&p, choco, "git").expect("cmd").args[..2],
            ["uninstall", "git"]
        );
        assert!(uninstall_command(&p, choco, "git|x").is_err());

        let cmd = upgrade_command(&p, choco, &["git".into(), "7zip".into()], false).expect("cmd");
        assert_eq!(cmd.args[..3], ["upgrade", "git", "7zip"]);
        let cmd = upgrade_command(&p, choco, &[], true).expect("cmd");
        assert_eq!(cmd.args[..2], ["upgrade", "all"]);
        assert!(upgrade_command(&p, choco, &[], false).is_err());
        assert!(upgrade_command(&p, choco, &["ok".into(), "not ok".into()], false).is_err());
        // "all" is only reachable through the explicit flag.
        assert!(upgrade_command(&p, choco, &["all".into()], false).is_err());
    }

    #[test]
    fn installer_signature_rules() {
        assert!(signature_is_trusted(
            "Valid",
            "CN=\"Chocolatey Software, Inc\", O=\"Chocolatey Software, Inc\", L=Topeka, S=Kansas, C=US"
        ));
        assert!(signature_is_trusted(
            "Valid",
            "CN=\"Chocolatey Software, Inc.\", O=\"Chocolatey Software, Inc.\", C=US"
        ));
        assert!(!signature_is_trusted("NotSigned", ""));
        assert!(!signature_is_trusted(
            "HashMismatch",
            "CN=\"Chocolatey Software, Inc\", O=\"Chocolatey Software, Inc\""
        ));
        assert!(!signature_is_trusted("Valid", "CN=Somebody Else"));
        // Any publisher with a trusted certificate could put the name somewhere in its subject.
        assert!(!signature_is_trusted(
            "Valid",
            "CN=\"Chocolatey Software, Inc\", O=Evil Corp, C=US"
        ));
        assert!(!signature_is_trusted(
            "Valid",
            "CN=Evil, O=\"Not Chocolatey Software, Inc Fans\", C=US"
        ));
        assert!(!signature_is_trusted(
            "Valid",
            "CN=Evil, OU=\"Chocolatey Software, Inc\", C=US"
        ));
    }

    #[test]
    fn untrusted_executables_are_never_picked() {
        let dir = std::env::temp_dir().join(format!("kajigger-choco-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let planted = dir.join("planted.exe");
        let real = dir.join("real.exe");
        std::fs::write(&planted, b"x").expect("write");
        std::fs::write(&real, b"x").expect("write");
        let judge = |p: &std::path::Path| {
            if p.ends_with("planted.exe") {
                Err(std::io::Error::other("can be changed by Users"))
            } else {
                Ok(p.to_path_buf())
            }
        };
        // A planted executable is skipped for a good one further down the list...
        assert_eq!(
            first_trusted([dir.join("missing.exe"), planted.clone(), real.clone()], judge).expect("ok"),
            Some(real.clone())
        );
        // ...and is an error, never a result, when it is the only one.
        let err = first_trusted([planted.clone()], judge).expect_err("refused");
        assert!(err.to_string().contains("is not used"), "{err}");
        assert_eq!(first_trusted([dir.join("missing.exe")], judge).expect("ok"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_choco_exe_any_user_could_have_planted_is_refused() {
        // Files this (unprivileged) test creates are owned by an ordinary user, like a planted choco.exe.
        let dir = std::env::temp_dir().join(format!("kajigger-choco-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(dir.join("bin")).expect("mkdir");
        std::fs::write(dir.join("choco.exe"), b"MZ").expect("write");
        let err = first_trusted([dir.join("choco.exe")], crate::platform::trusted_program_path).expect_err("refused");
        assert!(err.to_string().contains("not an administrator"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
