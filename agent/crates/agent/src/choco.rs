//! Chocolatey: locating it, reading its package lists, building its command
//! lines, and installing it when missing.
//!
//! Package ids and versions are validated against narrow patterns and then
//! passed as separate arguments; they are never part of a shell string.

use std::path::{Path, PathBuf};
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
/// `choco.exe`, not the `bin` shim, is preferred: the shim would start it by a path it chooses itself), and only when
/// that is true of everything directly in Chocolatey's folder too ([`check_folder`]).
pub fn locate() -> Result<Option<PathBuf>> {
    locate_in(roots(), crate::platform::trusted_program_path, check_folder)
}

/// [`locate`] in `roots`: `program` judges the executable and returns its resolved path, `folder` judges the
/// Chocolatey folder that path is in.
fn locate_in(
    roots: Vec<PathBuf>,
    program: impl Fn(&Path) -> std::io::Result<PathBuf>,
    folder: impl Fn(&Path) -> std::io::Result<()>,
) -> Result<Option<PathBuf>> {
    let candidates = roots
        .into_iter()
        .flat_map(|root| [root.join("choco.exe"), root.join("bin").join("choco.exe")]);
    first_trusted(candidates, |candidate| {
        let path = program(candidate)?;
        folder(folder_of(&path))?;
        Ok(path)
    })
}

/// The Chocolatey folder of a `choco.exe`: the folder it is in, or the one above when that is `bin`.
fn folder_of(choco: &Path) -> &Path {
    let dir = choco.parent().unwrap_or(choco);
    match dir.parent() {
        Some(above) if dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("bin")) => above,
        _ => dir,
    }
}

/// Whether Chocolatey may be installed into `root`, or used from it: nobody but administrators can change the folder,
/// or any file or folder directly in it.
///
/// The second half matters because Chocolatey's installer sets the owner and the rules of its own folder and leaves
/// those of what is already in it. `choco.exe` reads files beside it when it starts, and it loads scripts from
/// `helpers` and `extensions`, so an item there that belongs to an ordinary user is that user's code run as SYSTEM.
fn check_folder(root: &Path) -> std::io::Result<()> {
    crate::platform::check_trusted_folder(root)?;
    crate::platform::check_folder_entries(root)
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

/// The folder Chocolatey's installer puts Chocolatey in, which is where [`locate`] looks first:
/// `%ChocolateyInstall%` when set, else `%ProgramData%\chocolatey`.
pub fn install_folder() -> Option<PathBuf> {
    roots().into_iter().next()
}

/// Windows' list of program extensions, used when `PATHEXT` is not set.
const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

/// The extensions that make a file a program for PowerShell's `Get-Command -CommandType Application`, from `PATHEXT`.
pub fn program_extensions(pathext: Option<&str>) -> Vec<String> {
    let list = pathext.filter(|v| !v.trim().is_empty()).unwrap_or(DEFAULT_PATHEXT);
    list.split(';')
        .map(str::trim)
        .filter(|e| e.len() > 1 && e.starts_with('.') && !e.contains(['\\', '/', ':']))
        .map(str::to_string)
        .collect()
}

/// The `PATH` for Chocolatey's installer, and the folders left out because they hold a `choco` program.
///
/// The installer stops when `Get-Command choco` finds any `choco` program in `PATH` ("An existing Chocolatey
/// installation was detected"), and another product may put its own copy of Chocolatey there. The agent never runs a
/// `choco` from `PATH` ([`locate`] takes only its own folders), so for the installer those folders are left out and
/// the copy in them stays as it is. Folders that are not on a fixed local drive (`local` says which) are left out
/// without being opened, so SYSTEM does not sign in to another computer to look in them; the installer runs nothing
/// from them. The other entries keep their text and order.
pub fn installer_path(path: &str, extensions: &[String], local: impl Fn(&Path) -> bool) -> (String, Vec<String>) {
    let mut kept: Vec<&str> = Vec::new();
    let mut other_copies = Vec::new();
    for raw in path.split(';') {
        let dir = raw.trim().trim_matches('"');
        if dir.is_empty() || !local(Path::new(dir)) {
            continue;
        }
        if extensions
            .iter()
            .any(|ext| Path::new(dir).join(format!("choco{ext}")).is_file())
        {
            other_copies.push(dir.to_string());
            continue;
        }
        kept.push(raw);
    }
    (kept.join(";"), other_copies)
}

/// Before Chocolatey is installed by the agent: a Chocolatey folder that already exists must not be one an
/// unprivileged user created or put something in (which the installer and later every `choco` run would load). The
/// folder is not created here: Chocolatey's installer stops when it exists.
pub fn check_install_folders() -> Result<()> {
    check_before_install(&roots(), check_folder)
}

/// [`check_install_folders`] for `roots`, each judged by `folder` when it exists.
fn check_before_install(roots: &[PathBuf], folder: impl Fn(&Path) -> std::io::Result<()>) -> Result<()> {
    for root in roots {
        // Not `exists()`: a link that leads nowhere is something in the installer's way too.
        if std::fs::symlink_metadata(root).is_ok() {
            folder(root).map_err(|e| {
                anyhow!(
                    "Chocolatey will not be installed into {}: {e}. Have an administrator look at it and remove it, then try again",
                    root.display()
                )
            })?;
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

/// Two installed packages out of step: one requires a version of the other that is not the one installed (or not the
/// one being installed). Chocolatey 2 then refuses to install or update anything else on the device until they are back
/// in step, and names them in NuGet's words: `'crystaldiskinfo.portable 9.7.2' is not compatible with 'crystaldiskinfo
/// 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfStep {
    /// The package that requires the other: `crystaldiskinfo` `9.9.2`.
    pub package: String,
    pub version: String,
    /// The package it requires, the versions it accepts (`= 9.9.2`), and the version that is not one of them.
    pub dependency: String,
    pub requirement: String,
    pub found: String,
}

impl OutOfStep {
    /// "crystaldiskinfo 9.9.2 requires crystaldiskinfo.portable (= 9.9.2), which 9.7.2 does not meet".
    pub fn describe(&self) -> String {
        format!(
            "{} {} requires {} ({}), which {} does not meet",
            self.package, self.version, self.dependency, self.requirement, self.found
        )
    }
}

const NOT_COMPATIBLE: &str = "' is not compatible with '";

/// Whether a version requirement as NuGet prints it (`= 9.9.2`, `>= 8.0.0 && < 9.0.0`) is one to repeat in the job's
/// output and error.
fn is_requirement(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 60
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .,=<>&|-+".contains(&b))
}

/// The packages out of step that Chocolatey's output names, each pair once.
pub fn parse_out_of_step(output: &str) -> Vec<OutOfStep> {
    let mut found: Vec<OutOfStep> = Vec::new();
    for line in output.lines() {
        let mut rest = line;
        while let Some(at) = rest.find(NOT_COMPATIBLE) {
            let (before, after) = (&rest[..at], &rest[at + NOT_COMPATIBLE.len()..]);
            rest = after;
            let parsed = (|| {
                let (dependency, version_found) = before[before.rfind('\'')? + 1..].split_once(' ')?;
                let (head, constraint) = after[..after.find('\'')?].split_once(" constraint: ")?;
                let (package, version) = head.split_once(' ')?;
                let (named, requirement) = constraint.split_once(" (")?;
                let requirement = requirement.strip_suffix(')')?.trim();
                let valid = is_valid_package_id(dependency)
                    && is_valid_package_id(package)
                    && named.eq_ignore_ascii_case(dependency)
                    && is_valid_package_version(version_found)
                    && is_valid_package_version(version)
                    && is_requirement(requirement);
                valid.then(|| OutOfStep {
                    package: package.to_string(),
                    version: version.to_string(),
                    dependency: dependency.to_string(),
                    requirement: requirement.to_string(),
                    found: version_found.to_string(),
                })
            })();
            if let Some(pair) = parsed {
                let same = |p: &OutOfStep| {
                    p.package.eq_ignore_ascii_case(&pair.package) && p.dependency.eq_ignore_ascii_case(&pair.dependency)
                };
                if !found.iter().any(same) {
                    found.push(pair);
                }
            }
        }
    }
    found
}

/// One entry of the list Chocolatey prints under "Failures" at the end of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub package: String,
    /// Chocolatey refused it because two packages are out of step ([`OutOfStep`]), not because of the package itself.
    pub out_of_step: bool,
}

/// The packages a Chocolatey run lists under "Failures": ` - zoom (exited 1603) - Error while running ...` or
/// ` - 7zip - Unable to resolve dependency: ...`. Indented lines continue an entry; anything else ends the list.
pub fn parse_failures(output: &str) -> Vec<Failure> {
    let mut out: Vec<Failure> = Vec::new();
    let mut in_list = false;
    for line in output.lines() {
        if line.trim() == "Failures" {
            in_list = true;
            continue;
        }
        if !in_list || line.trim().is_empty() {
            continue;
        }
        let Some(entry) = line.trim_start().strip_prefix("- ") else {
            if !line.starts_with([' ', '\t']) {
                in_list = false;
            }
            continue;
        };
        let Some((package, rest)) = entry.split_once(' ') else { continue };
        if !is_valid_package_id(package) {
            continue;
        }
        let out_of_step = rest.contains(NOT_COMPATIBLE);
        match out.iter_mut().find(|f| f.package.eq_ignore_ascii_case(package)) {
            Some(f) => f.out_of_step = out_of_step,
            None => out.push(Failure {
                package: package.to_string(),
                out_of_step,
            }),
        }
    }
    out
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
    let mut cmd = Command::new(choco)
        .arg("install")
        .arg(package)
        .args(COMMON_FLAGS)
        .args(crate::systemp::choco_cache_arg());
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
        .args(crate::systemp::choco_cache_arg())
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
        .args(crate::systemp::choco_cache_arg())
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
    Ok(cmd
        .args(COMMON_FLAGS)
        .args(crate::systemp::choco_cache_arg())
        .merged())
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

/// The installer that [`bootstrap_command`] prepared.
pub struct Bootstrap {
    pub command: Command,
    /// The downloaded script, deleted when this is dropped.
    pub script: crate::jobs::script::TempFile,
    /// Folders in `PATH` with another product's `choco` program, which the installer does not get to see
    /// ([`installer_path`]).
    pub other_copies: Vec<String>,
}

/// Downloads the official install script over HTTPS (TLS 1.2 or newer; the
/// TLS library supports nothing older) into the agent's private directory,
/// verifies its signature, and returns the command that runs it, with the `PATH` of [`installer_path`].
pub async fn bootstrap_command(
    _permit: &SystemChange,
    http: &reqwest::Client,
    tmp_dir: &std::path::Path,
) -> Result<Bootstrap> {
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
    let extensions = program_extensions(std::env::var("PATHEXT").ok().as_deref());
    let current = std::env::var_os("PATH")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (search_path, other_copies) = installer_path(&current, &extensions, crate::platform::on_fixed_drive);
    let command = Command::new(crate::platform::powershell_path())
        .args(crate::ps::BASE_ARGS)
        .arg("-File")
        .arg(path.to_string_lossy().into_owned())
        .env("PATH", search_path)
        .merged();
    Ok(Bootstrap {
        command,
        script: file,
        other_copies,
    })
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

    /// A run Chocolatey 2.8 refused on a device where crystaldiskinfo 9.9.2 requires crystaldiskinfo.portable 9.9.2
    /// and 9.7.2 is installed (from a real job), with a package that failed on its own beside it.
    const REFUSED: &str = concat!(
        "Chocolatey v2.8.0\r\n",
        "Upgrading the following packages:\r\n",
        "7zip;GoogleChrome;notepadplusplus.install\r\n",
        "\r\n",
        "You have 7zip v24.9.0 installed. Version 26.6.0 is available based on your source(s).\r\n",
        "[NuGet] One or more unresolved package dependency constraints detected in the Chocolatey lib folder. All dependency constraints must be resolved to add or update packages. If these packages are being updated this message may be ignored, if not the following error(s) may be blocking the current package operation: 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'\r\n",
        "Unable to resolve dependency: Unable to resolve dependencies. 'crystaldiskinfo.portable 9.7.2' is not compatible with 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'.\r\n",
        "\r\n",
        "Chocolatey upgraded 0/3 packages. 3 packages failed.\r\n",
        " See the log for details (C:\\ProgramData\\chocolatey\\logs\\chocolatey.log).\r\n",
        "\r\n",
        "Warnings:\r\n",
        " - A pending system reboot request has been detected, however, this is\r\n",
        "   being ignored due to the current command being used 'upgrade'.\r\n",
        "\r\n",
        "Failures\r\n",
        " - 7zip - Unable to resolve dependency: Unable to resolve dependencies. 'crystaldiskinfo.portable 9.7.2' is not compatible with 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'.\r\n",
        " - GoogleChrome (exited -1) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\GoogleChrome\\tools\\chocolateyInstall.ps1'.\r\n",
        " See log for details.\r\n",
        " - notepadplusplus.install - Unable to resolve dependency: Unable to resolve dependencies. 'notepadplusplus.install 8.9.0' is not compatible with 'notepadplusplus 8.8.9 constraint: notepadplusplus.install (= 8.8.9)'.\r\n",
        "\r\n",
        "Did you know Pro / Business automatically syncs with Programs and\r\n",
        " - not a failure - this list ended at the line above\r\n",
    );

    #[test]
    fn out_of_step_packages() {
        let pairs = parse_out_of_step(REFUSED);
        assert_eq!(pairs.len(), 2, "{pairs:?}");
        assert_eq!(
            pairs[0],
            OutOfStep {
                package: "crystaldiskinfo".into(),
                version: "9.9.2".into(),
                dependency: "crystaldiskinfo.portable".into(),
                requirement: "= 9.9.2".into(),
                found: "9.7.2".into(),
            }
        );
        assert_eq!(
            pairs[0].describe(),
            "crystaldiskinfo 9.9.2 requires crystaldiskinfo.portable (= 9.9.2), which 9.7.2 does not meet"
        );
        assert_eq!(pairs[1].package, "notepadplusplus");
        assert_eq!(pairs[1].found, "8.9.0");

        let lower = "'dotnet 6.0.36' is not compatible with 'imageglass 9.6.1.807 constraint: dotnet (>= 8.0.0)'";
        assert_eq!(parse_out_of_step(lower)[0].requirement, ">= 8.0.0");
        // Names that are not package ids, a requirement for another package, or no requirement: not taken.
        for bad in [
            "'crystal disk 9.7.2' is not compatible with 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'",
            "'a.portable 1.0' is not compatible with 'a 1.1 constraint: b.portable (= 1.1)'",
            "'a.portable 1.0' is not compatible with 'a 1.1 constraint: a.portable'",
            "'a.portable 1.0' is not compatible with 'a 1.1 constraint: a.portable (= 1.1; rm -rf)'",
            "'a.portable 1.0' is not compatible with",
        ] {
            assert!(parse_out_of_step(bad).is_empty(), "{bad}");
        }
        assert!(parse_out_of_step("Chocolatey upgraded 1/1 packages.").is_empty());
    }

    #[test]
    fn failures_list() {
        let failures = parse_failures(REFUSED);
        let names: Vec<(&str, bool)> = failures.iter().map(|f| (f.package.as_str(), f.out_of_step)).collect();
        assert_eq!(
            names,
            [("7zip", true), ("GoogleChrome", false), ("notepadplusplus.install", true)]
        );
        assert!(parse_failures("Chocolatey upgraded 1/1 packages.\r\n").is_empty());
        // The pending-restart warning above the list is not a failure.
        assert!(parse_failures(" - A pending system reboot request has been detected").is_empty());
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
    fn program_extensions_come_from_pathext() {
        assert_eq!(program_extensions(None)[..2], [".COM", ".EXE"]);
        assert_eq!(program_extensions(Some("  ")).len(), 11);
        assert_eq!(
            program_extensions(Some(".EXE; .cmd;;exe;.;.\\x;.PS1")),
            [".EXE", ".cmd", ".PS1"]
        );
    }

    #[test]
    fn the_installer_does_not_see_other_copies_or_network_folders() {
        let dir = std::env::temp_dir().join(format!("kajigger-choco-{}", uuid::Uuid::new_v4().as_simple()));
        let other = dir.join(r"Other Product\bin");
        let script_copy = dir.join("scripts");
        let tools = dir.join("tools");
        let network = dir.join("share");
        for d in [&other, &script_copy, &tools, &network] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(other.join("choco.exe"), b"MZ").expect("write");
        std::fs::write(script_copy.join("CHOCO.cmd"), b"@echo").expect("write");
        std::fs::write(network.join("choco.exe"), b"MZ").expect("write");
        // A folder named like the program does not count, nor a program with another name.
        std::fs::create_dir_all(tools.join("choco.exe")).expect("mkdir");
        std::fs::write(tools.join("chocolatey.exe"), b"MZ").expect("write");

        let path = format!(
            "{};\"{}\";;{};{};{}",
            tools.display(),
            other.display(),
            script_copy.display(),
            network.display(),
            dir.join("missing").display()
        );
        let opened = std::cell::RefCell::new(Vec::new());
        let local = |p: &Path| {
            opened.borrow_mut().push(p.to_path_buf());
            p != network.as_path()
        };
        let extensions = program_extensions(Some(".EXE;.CMD"));
        let (kept, others) = installer_path(&path, &extensions, local);
        assert_eq!(kept, format!("{};{}", tools.display(), dir.join("missing").display()));
        assert_eq!(others, [other.display().to_string(), script_copy.display().to_string()]);
        // The network folder was asked about but left out, the quotes were not part of the folder.
        assert!(opened.borrow().contains(&network) && opened.borrow().contains(&other));
        assert_eq!(installer_path("", &extensions, |_| true), (String::new(), vec![]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn the_installer_path_keeps_local_folders_and_drops_network_ones() {
        let system = crate::platform::win::system_dir();
        let path = format!(r"{};\\server\share\bin", system.display());
        let (kept, others) = installer_path(&path, &program_extensions(None), crate::platform::on_fixed_drive);
        assert_eq!(kept, system.display().to_string());
        assert!(others.is_empty());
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

    /// A made-up Chocolatey folder with the items an installation has.
    fn made_up_folder() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-choco-{}", uuid::Uuid::new_v4().as_simple()));
        for sub in ["bin", "helpers", "lib"] {
            std::fs::create_dir_all(dir.join(sub)).expect("mkdir");
        }
        std::fs::write(dir.join("choco.exe"), b"MZ").expect("write");
        std::fs::write(dir.join("bin").join("choco.exe"), b"MZ").expect("write");
        dir
    }

    /// Judges a folder as [`check_folder`] does, by names: whatever is called `planted*` belongs to a user.
    fn no_planted_items(root: &Path) -> std::io::Result<()> {
        for entry in std::fs::read_dir(root)? {
            let path = entry?.path();
            if path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("planted"))
            {
                return Err(std::io::Error::other(format!(
                    "{} can be changed by a user",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn chocolatey_is_used_only_when_everything_in_its_folder_passes() {
        let dir = made_up_folder();
        let program = |p: &Path| Ok(p.to_path_buf());
        let found = locate_in(vec![dir.clone()], program, no_planted_items).expect("passes");
        assert_eq!(found, Some(dir.join("choco.exe")));
        // A file beside choco.exe counts like a folder of scripts, for the program in `bin` too.
        std::fs::write(dir.join("planted.config"), b"x").expect("write");
        let err = locate_in(vec![dir.clone()], program, no_planted_items).expect_err("refused");
        assert!(err.to_string().contains("planted.config"), "{err}");
        std::fs::remove_file(dir.join("choco.exe")).expect("remove");
        assert!(locate_in(vec![dir.clone()], program, no_planted_items).is_err());
        assert_eq!(folder_of(&dir.join("bin").join("choco.exe")), dir);
        assert_eq!(folder_of(&dir.join("choco.exe")), dir);
        // No Chocolatey at all is no error.
        assert_eq!(
            locate_in(vec![dir.join("lib")], program, no_planted_items).expect("ok"),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chocolatey_is_not_installed_into_a_folder_someone_prepared() {
        let dir = made_up_folder();
        let missing = dir.join("not-there");
        assert!(check_before_install(std::slice::from_ref(&missing), |_| panic!("nothing to judge")).is_ok());
        assert!(check_before_install(&[missing.clone(), dir.clone()], no_planted_items).is_ok());
        std::fs::create_dir(dir.join("planted")).expect("mkdir");
        let err = check_before_install(&[missing, dir.clone()], no_planted_items).expect_err("refused");
        let text = err.to_string();
        assert!(
            text.contains("will not be installed into") && text.contains("planted"),
            "{text}"
        );
        assert!(text.contains("remove it, then try again"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_any_user_could_have_made_is_refused() {
        // Its folder above is one an ordinary user can change, as this test's own temporary folder is.
        let dir = made_up_folder();
        assert!(check_folder(&dir).is_err());
        assert!(check_before_install(std::slice::from_ref(&dir), check_folder).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn the_items_in_the_folder_count_too() {
        // The Windows folder itself passes, but every user may add files to one of the folders in it (Temp).
        let system_file = crate::platform::system_program("kernel32.dll");
        let windows = system_file
            .ancestors()
            .nth(2)
            .expect("the Windows folder")
            .to_path_buf();
        crate::platform::check_trusted_folder(&windows).expect("the folder itself passes");
        assert!(check_folder(&windows).is_err());
        assert!(check_before_install(&[windows], check_folder).is_err());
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
