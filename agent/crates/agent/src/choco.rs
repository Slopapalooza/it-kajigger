//! Chocolatey: locating it, reading its package lists, building its command
//! lines, and installing it when missing.
//!
//! Package ids and versions are validated against narrow patterns and then
//! passed as separate arguments; they are never part of a shell string.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use kajigger_common::validate::{clean_text, is_valid_package_id, is_valid_package_params, is_valid_package_version};

use crate::choco_first::WorkArea;
use crate::choco_lib::{Left, Repair};
use crate::choco_proxy::Proxy;
use crate::platform::ChangeableBy;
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
                refused.get_or_insert_with(|| {
                    let repair = repair_hint(folder_of(&candidate), &e);
                    anyhow!("Chocolatey at {} is not used: {e}. {repair}", candidate.display())
                });
            }
        }
    }
    refused.map_or(Ok(None), Err)
}

/// What an administrator does about `e`, the reason the Chocolatey folder `root` is not used. The agent repairs nothing
/// itself: what someone else could change has to be looked at first.
///
/// An item in the folder gets the folder's own rules (`/reset`). The folder itself gets the rules Chocolatey's setup gives
/// it, all in one step. `/reset` would first give it, and every folder in it, the rules of the one above, which lets every
/// user add files; what is added deeper inside in that moment would stay, and the agent judges only the items directly
/// in the folder. No command names the account to take away: that does not work once the account was deleted.
///
/// The commands change the one file or folder they name and what inherits from it: whoever could change the item may
/// have put a link to another folder there, and `/T` would go through it. `/L` is for an item that is a link itself; the
/// step for the folder does not go through links either. The commands for an item work in a command prompt and in
/// PowerShell, the one for the folder only in Windows PowerShell. All need an administrator.
fn repair_hint(root: &Path, e: &std::io::Error) -> String {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    let Some(found) = ChangeableBy::of(e).filter(|c| lower(&c.path).starts_with(lower(root))) else {
        return "Have an administrator look at it, then try again".to_string();
    };
    let item = found.path.display();
    let owner = format!(r#"icacls "{item}" /setowner "*S-1-5-32-544" /L"#);
    let (place, commands) = if lower(&found.path) == lower(root) {
        // In single quotes PowerShell takes everything as it is, except the quote itself.
        let folder = item.to_string().replace('\'', "''");
        let close = format!(
            "$a = New-Object Security.AccessControl.DirectorySecurity; $a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', 'Access'); (Get-Item -LiteralPath '{folder}').SetAccessControl($a)"
        );
        (
            "in Windows PowerShell as administrator",
            format!("{owner}, then {close}"),
        )
    } else {
        (
            "as administrator",
            format!(r#"{owner}, then icacls "{item}" /reset /L"#),
        )
    };
    format!(
        "Have an administrator look at what is in it. If all of it belongs to Chocolatey, run {place}: {commands}. If in doubt, remove it and install Chocolatey again. Then try again"
    )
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
pub fn folder_of(choco: &Path) -> &Path {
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
pub fn check_folder(root: &Path) -> std::io::Result<()> {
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
/// folder is not created here: Chocolatey's installer stops when it exists ([`crate::choco_first`]).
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
                    "Chocolatey will not be installed into {}: {e}. {}",
                    root.display(),
                    repair_hint(root, &e)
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

impl Outdated {
    /// Chocolatey lists a package it found in no source with the installed version as the available one; a package
    /// that is up to date is not listed.
    fn not_found(&self) -> bool {
        self.current == self.available
    }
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

/// How many damaged package files one run puts right.
const MAX_DAMAGED: usize = 50;
/// How often, and after how long, a run looks again at a new file another Chocolatey may be writing.
const LOOKS_AGAIN: usize = 6;
const LOOK_AGAIN_AFTER: Duration = Duration::from_secs(5);

/// What a Chocolatey command that only reads printed, and why it could not do its work: a package file it cannot read,
/// and the reason the agent did not put that right.
struct ReadRun {
    out: proc::Captured,
    damaged: Option<String>,
}

/// Runs a Chocolatey command that only reads. Chocolatey stops at a damaged package file ([`crate::choco_lib`]); with
/// a `permit` the agent puts that file right and runs the command again. `say` gets a line about each one.
async fn run_reading(
    choco: &Path,
    args: &[&str],
    timeout: Duration,
    permit: Option<&SystemChange>,
    say: &(impl Fn(&str) + Sync),
) -> std::io::Result<ReadRun> {
    let run = || {
        let cmd = Command::new(choco).args(args.iter().copied());
        proc::capture(cmd, timeout, 4 * 1024 * 1024)
    };
    let repair = |package: String, again: bool| {
        let work = permit.map(|p| (p.again(), folder_of(choco).to_path_buf()));
        async move {
            let Some((permit, root)) = work else {
                return Err(Left::Because("the agent changes nothing here".to_string()));
            };
            tokio::task::spawn_blocking(move || crate::choco_lib::repair(&permit, &root, &package, again))
                .await
                .unwrap_or_else(|e| Err(Left::Because(e.to_string())))
        }
    };
    read_through(run, repair, say, LOOK_AGAIN_AFTER).await
}

/// [`run_reading`] with the command to `run` and the `repair` of a package's file (`true`: the file it made was refused as
/// well). A new file may only look damaged while another Chocolatey writes it: looked at again after `pause`.
async fn read_through<R, P>(
    run: impl Fn() -> R,
    repair: impl Fn(String, bool) -> P,
    say: &(impl Fn(&str) + Sync),
    pause: Duration,
) -> std::io::Result<ReadRun>
where
    R: std::future::Future<Output = std::io::Result<proc::Captured>>,
    P: std::future::Future<Output = Result<Repair, Left>>,
{
    let mut done: Vec<String> = Vec::new();
    let mut looked = 0;
    loop {
        let out = run().await?;
        let failed = !matches!(out.exit_code, Some(0 | 2));
        let text = format!("{}\n{}", out.stdout_text(), out.stderr_text());
        let Some(package) = crate::choco_lib::damaged(&text).filter(|_| failed) else {
            return Ok(ReadRun { out, damaged: None });
        };
        let times = done.iter().filter(|p| p.eq_ignore_ascii_case(&package)).count();
        let repaired = if times > 1 || done.len() >= MAX_DAMAGED {
            Err(Left::Because("the agent could not put it right".to_string()))
        } else {
            repair(package.clone(), times == 1).await
        };
        let why = match repaired {
            Ok(repair) => {
                say(&repair.describe(&package));
                done.push(package);
                continue;
            }
            Err(Left::New) if looked < LOOKS_AGAIN => {
                looked += 1;
                tokio::time::sleep(pause).await;
                continue;
            }
            Err(Left::New) => {
                "it was written less than 15 minutes ago, so another Chocolatey may still be working on it".to_string()
            }
            Err(Left::Because(why)) => why,
        };
        let damaged =
            format!("Chocolatey does nothing on this device, because its package file of {package} is damaged: {why}");
        return Ok(ReadRun {
            out,
            damaged: Some(damaged),
        });
    }
}

/// The permit to put damaged package files right while looking at the device; none in safe mode.
pub fn repair_permit(safe: crate::safety::SafeMode) -> Option<SystemChange> {
    if safe.is_enabled() {
        return None;
    }
    safe.authorize("repair of Chocolatey's package files").ok()
}

/// What [`check_packages`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packages {
    /// Chocolatey reads all of its packages.
    Readable,
    /// It does not work: a package file is damaged, and stays so.
    Damaged(String),
    /// It could not list its packages for another reason, which may not stop it from installing one.
    Unknown(String),
}

/// Looks whether Chocolatey can read its packages, and puts damaged package files right: before a job changes anything
/// on the device that only a working Chocolatey can complete.
pub async fn check_packages(permit: &SystemChange, choco: &Path, say: &(impl Fn(&str) + Sync)) -> Packages {
    let run = match run_reading(choco, &list_args(choco).await, LIST_TIMEOUT, Some(permit), say).await {
        Ok(run) => run,
        Err(e) => return Packages::Unknown(format!("Chocolatey could not be started ({e})")),
    };
    match (run.damaged, run.out.exit_code) {
        (Some(why), _) => Packages::Damaged(why),
        (None, Some(0 | 2)) => Packages::Readable,
        (None, None) => Packages::Unknown("Chocolatey did not finish listing its packages".to_string()),
        (None, Some(code)) => {
            let text = format!("{}\n{}", run.out.stdout_text(), run.out.stderr_text());
            let last = text.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default();
            let last = clean_text(last, 300, false);
            Packages::Unknown(format!(
                "Chocolatey could not list its packages (exit code {code}{}{last})",
                if last.is_empty() { "" } else { ": " }
            ))
        }
    }
}

const LIST_TIMEOUT: Duration = Duration::from_secs(180);

/// The arguments that list the installed packages.
async fn list_args(choco: &Path) -> Vec<&'static str> {
    let mut args = vec!["list", "--limit-output", "--no-color"];
    // Before version 2, `list` searched the remote feed unless told otherwise.
    if major_version(choco).await.is_some_and(|v| v < 2) {
        args.push("--local-only");
    }
    args
}

async fn major_version(choco: &std::path::Path) -> Option<u32> {
    let out = proc::capture(Command::new(choco).arg("--version"), Duration::from_secs(60), 4096)
        .await
        .ok()?;
    parse_major_version(&out.stdout_text())
}

/// For the collectors, which have no job's output to write to.
fn say_in_log(line: &str) {
    log::warn!(target: "choco", "{line}");
}

/// Installed packages, or `None` when Chocolatey is not installed. With a `permit`, damaged package files are put right.
pub async fn list_installed(permit: Option<&SystemChange>) -> Result<Option<Vec<Package>>> {
    let Some(choco) = find() else { return Ok(None) };
    let run = run_reading(&choco, &list_args(&choco).await, LIST_TIMEOUT, permit, &say_in_log)
        .await
        .context("could not run choco list")?;
    if let Some(why) = run.damaged {
        bail!("{why}");
    }
    if run.out.exit_code.is_none() {
        bail!("choco list timed out");
    }
    Ok(Some(parse_list(&run.out.stdout_text())))
}

/// Whether [`list_outdated`] could ask about every installed package. A list from a source that was not asked in full
/// must never read as "nothing else is outdated".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Every package source answered: a package that is not listed has no update.
    Complete,
    /// The packages listed have updates; whether others have is not known. With the reason, as a sentence without
    /// its period.
    Incomplete(String),
    /// Chocolatey is not installed, so nothing can say what is outdated.
    NotInstalled,
}

/// What [`list_outdated`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutdatedScan {
    pub packages: Vec<Outdated>,
    /// Installed packages that no source has, by id. An update of one of these may still be missing.
    pub not_found: Vec<String>,
    pub answer: Answer,
}

impl OutdatedScan {
    /// Nothing is known about any package, for this reason.
    pub fn unknown(reason: impl Into<String>) -> Self {
        OutdatedScan {
            packages: Vec::new(),
            not_found: Vec::new(),
            answer: Answer::Incomplete(reason.into()),
        }
    }
}

const OUTDATED_TIMEOUT: Duration = Duration::from_secs(600);
/// The longest reason sent to the server, in characters: room for the commands of [`repair_hint`].
pub const MAX_REASON: usize = 900;

/// Packages with a newer version available, and whether the package sources were all asked. With a `permit`, damaged
/// package files are put right first: Chocolatey finds no update at all while there is one.
pub async fn list_outdated(permit: Option<&SystemChange>, proxy: Option<&Proxy>) -> OutdatedScan {
    let choco = match locate() {
        Ok(Some(choco)) => choco,
        Ok(None) => {
            return OutdatedScan {
                packages: Vec::new(),
                not_found: Vec::new(),
                answer: Answer::NotInstalled,
            }
        }
        Err(e) => return OutdatedScan::unknown(format!("{e:#}")),
    };
    // Without `--ignore-unfound`: Chocolatey then lists the packages it found in no source, with the installed
    // version as the available one. A page that answers in place of a source (a filter, a guest network's sign-in)
    // gives no error at all, and this is the only sign of it.
    let through = proxy.map(Proxy::option);
    let mut args = vec!["outdated", "--limit-output", "--no-color"];
    args.extend(through.as_deref());
    let out = match run_reading(&choco, &args, OUTDATED_TIMEOUT, permit, &say_in_log).await {
        Ok(ReadRun { damaged: Some(why), .. }) => return OutdatedScan::unknown(why),
        Ok(run) => run.out,
        Err(e) => return OutdatedScan::unknown(format!("Chocolatey could not be started ({e})")),
    };
    let listed = parse_outdated(&out.stdout_text());
    let nothing_found = !listed.is_empty() && listed.iter().all(Outdated::not_found);
    // Only then does it matter how many packages there are, and `choco list` reads them from the disk.
    let installed = if nothing_found {
        list_installed(permit).await.ok().flatten().map(|list| list.len())
    } else {
        None
    };
    let output = format!("{}\n{}", out.stdout_text(), out.stderr_text());
    blame_proxy(read_outdated(out.exit_code, &output, installed), proxy, &output)
}

/// Says that the `proxy` is why a scan is incomplete, where Chocolatey's output does.
fn blame_proxy(mut scan: OutdatedScan, proxy: Option<&Proxy>, output: &str) -> OutdatedScan {
    if let Answer::Incomplete(reason) = &mut scan.answer {
        if let Some(why) = proxy.and_then(|p| p.problem(output)) {
            *reason = clean_text(&why, MAX_REASON, false);
        }
    }
    scan
}

/// Reads a `choco outdated --limit-output` run. Its exit code says little: it is 0 also when no source could be
/// reached, and only the text tells. `installed` is the number of installed packages, when known.
fn read_outdated(exit_code: Option<i32>, output: &str, installed: Option<usize>) -> OutdatedScan {
    let listed = parse_outdated(output);
    let (missing, packages): (Vec<Outdated>, Vec<Outdated>) = listed.into_iter().partition(Outdated::not_found);
    let problem = match exit_code {
        None => Some(format!(
            "Chocolatey did not finish looking for updates within {} minutes",
            OUTDATED_TIMEOUT.as_secs() / 60
        )),
        // 2 is "outdated packages were found", where the machine has Chocolatey's detailed exit codes on.
        Some(0 | 2) => source_problem(output),
        Some(code) => Some(source_problem(output).unwrap_or_else(|| format!("Chocolatey ended with exit code {code}"))),
    };
    let problem = problem.or_else(|| {
        // Not knowing how many are installed is no reason to trust it.
        (!missing.is_empty() && packages.is_empty() && installed.is_none_or(|n| missing.len() >= n)).then(|| {
            "None of the installed packages was found in the package sources, so something else may be answering for them"
                .to_string()
        })
    });
    OutdatedScan {
        packages,
        // The agent offers no update for a pinned package, so there is none to keep.
        not_found: missing.into_iter().filter(|p| !p.pinned).map(|p| p.id).collect(),
        answer: problem.map_or(Answer::Complete, |p| {
            Answer::Incomplete(clean_text(&p, MAX_REASON, false))
        }),
    }
}

/// What Chocolatey prints for a package it could not look up because a source gave no answer: the first three are from
/// version 2.6, the last two from reports about older versions.
const SOURCE_ERRORS: [&str; 5] = [
    "unable to connect to source ",
    "unable to load the service index for source ",
    "failed to fetch results from v2 feed at ",
    "not able to contact source ",
    "error retrieving packages from source ",
];

/// Why the package sources did not all answer, from Chocolatey's output; `None` when it reports no such error.
fn source_problem(output: &str) -> Option<String> {
    let lines: Vec<(&str, String)> = output.lines().map(|l| (l, l.to_ascii_lowercase())).collect();
    let source = lines.iter().find_map(|(line, lower)| {
        SOURCE_ERRORS
            .iter()
            .find_map(|e| lower.find(e).map(|at| source_name(&line[at + e.len()..])))
    })?;
    let source = source.map_or_else(
        || "a package source".to_string(),
        |name| format!("the package source {name}"),
    );
    const STATUS: &str = "does not indicate success: ";
    let status = lines.iter().find_map(|(line, lower)| {
        let code: String = line[lower.find(STATUS)? + STATUS.len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        code.parse::<u16>().ok()
    });
    Some(match status {
        Some(429) => format!("Chocolatey was turned away by {source}: too many requests from this network (HTTP 429)"),
        Some(code) => format!("Chocolatey got an error from {source} (HTTP {code})"),
        None => format!("Chocolatey could not reach {source}"),
    })
}

/// The source at the start of `text`, short enough for a sentence: the host of an address (an address may hold a user
/// name and password, or a key in its path), or a folder as it is.
fn source_name(text: &str) -> Option<String> {
    let text = text.trim_start();
    let source = match text.strip_prefix('\'') {
        Some(quoted) => quoted.split('\'').next()?,
        None => text.split_whitespace().next()?.trim_end_matches(['.', ':']),
    };
    if source.contains("://") {
        return reqwest::Url::parse(source).ok()?.host_str().map(str::to_string);
    }
    (!source.is_empty() && !source.contains('@')).then(|| source.to_string())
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

/// `choco upgrade <package> --version=<version> --skip-automation-scripts --source=<folder>`: Chocolatey records a
/// package as installed without running its scripts, from the package file in `folder`. For a package whose Windows app
/// the agent has installed itself ([`crate::choco_apps`]).
pub fn record_command(
    _permit: &SystemChange,
    choco: &std::path::Path,
    package: &str,
    version: &str,
    folder: &std::path::Path,
) -> Result<Command> {
    if !is_valid_package_id(package) {
        bail!("invalid package id");
    }
    if !is_valid_package_version(version) {
        bail!("invalid package version");
    }
    Ok(Command::new(choco)
        .arg("upgrade")
        .arg(package)
        .arg(format!("--version={version}"))
        .args(COMMON_FLAGS)
        .args(crate::systemp::choco_cache_arg())
        .arg("--skip-automation-scripts")
        .arg(format!("--source={}", folder.display()))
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

/// Reads a file's Authenticode signature: Chocolatey's own installer must carry a valid one from Chocolatey Software
/// before it runs, and a changed download one from its publisher ([`crate::choco_files`]).
const VERIFY_SCRIPT: &str = r#"
$sig = Get-AuthenticodeSignature -LiteralPath $env:KJ_FILE
$subject = ''
if ($sig.SignerCertificate) { $subject = [string]$sig.SignerCertificate.Subject }
@{ status = [string]$sig.Status; subject = $subject } | ConvertTo-Json -Compress
"#;

/// What a file's signature says: its status, and the signer's name.
#[derive(Debug, serde::Deserialize)]
pub struct Signature {
    pub status: String,
    pub subject: String,
}

pub async fn signature_of(file: &Path) -> Result<Signature> {
    let name = file.to_string_lossy().into_owned();
    crate::ps::run_json(VERIFY_SCRIPT, &[("KJ_FILE", name)], Duration::from_secs(120)).await
}

/// The value of one attribute (`O`, `CN`) of a distinguished name as .NET prints it
/// (`CN="Chocolatey Software, Inc", O="Chocolatey Software, Inc", L=Topeka, S=Kansas, C=US`).
pub fn dn_attribute(subject: &str, name: &str) -> Option<String> {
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
    /// The folder the installer installs into.
    pub target: PathBuf,
    /// The installer's own temporary folder, removed when this is dropped.
    pub area: WorkArea,
}

/// The command that runs Chocolatey's install script. Its own temporary folder tells the agent when it starts to
/// install ([`crate::choco_first`]), and `target` is named to it, so it installs into the folder the agent makes. It is
/// tied to its run: without the agent beside it, it would make that folder itself.
pub fn installer_command(script: &Path, search_path: String, temp: &Path, target: &Path) -> Command {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    Command::new(crate::platform::powershell_path())
        .args(crate::ps::BASE_ARGS)
        .arg("-File")
        .arg(text(script))
        .env("PATH", search_path)
        .env("TEMP", text(temp))
        .env("TMP", text(temp))
        .env("ChocolateyInstall", text(target))
        .merged()
        .tied()
}

/// Downloads the official install script over HTTPS (TLS 1.2 or newer; the
/// TLS library supports nothing older) into the agent's private directory,
/// verifies its signature, and returns the command that runs it, with the `PATH` of [`installer_path`] and the folders
/// of [`installer_command`]. With a `proxy`, both the download here and the installer's own go through it.
pub async fn bootstrap_command(
    _permit: &SystemChange,
    http: &reqwest::Client,
    proxy: Option<&Proxy>,
    tmp_dir: &std::path::Path,
) -> Result<Bootstrap> {
    let target = install_folder().context("this device has no folder for Chocolatey")?;
    let through = proxy.map(Proxy::http_client).transpose()?;
    let response = through
        .as_ref()
        .unwrap_or(http)
        .get(INSTALL_SCRIPT_URL)
        .send()
        .await
        .with_context(|| match proxy {
            Some(p) => format!("could not download the Chocolatey installer through the proxy {}", p.label()),
            None => "could not download the Chocolatey installer".to_string(),
        })?;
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

    let verified = signature_of(&path).await;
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
    let area = WorkArea::new(&crate::systemp::current().unwrap_or_else(|| tmp_dir.to_path_buf()))?;
    let mut command = installer_command(&path, search_path, area.dir(), &target);
    if let Some(p) = proxy {
        command = p.for_installer(command);
    }
    Ok(Bootstrap {
        command,
        script: file,
        other_copies,
        target,
        area,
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

    /// What Chocolatey 2.6 printed (exit code 0) when nothing answered at the source's address.
    const REFUSED_SOURCE: &str = concat!(
        "Unable to load the service index for source http://127.0.0.1:9/api/v2/.\r\n",
        "No connection could be made because the target machine actively refused it 127.0.0.1:9\r\n",
        "For more information on this issue and guidance in resolving the problem, see https://ch0.co/t/svcidx\r\n",
        "Unable to connect to source 'http://127.0.0.1:9/api/v2/':\r\n",
        " Object reference not set to an instance of an object.\r\n",
        "git|2.45.1|2.45.1|false\r\n",
        "Unable to connect to source 'http://127.0.0.1:9/api/v2/':\r\n",
        " Object reference not set to an instance of an object.\r\n",
        "7zip|24.8.0|24.8.0|false\r\n",
    );

    /// The same version when the source turned some packages away and answered for the others.
    const TURNED_AWAY: &str = concat!(
        "Unable to connect to source 'https://user:secret@packages.example.com/api/v2/':\r\n",
        " Failed to fetch results from V2 feed at 'https://user:secret@packages.example.com/api/v2/Packages()?$filter=(tolower(Id)%20eq%20'7zip')%20and%20IsLatestVersion&semVerLevel=2.0.0' with following message : Response status code does not indicate success: 429 (Too Many Requests).\r\n",
        "7zip|24.8.0|24.8.0|false\r\n",
        "git|2.45.1|2.46.0|false\r\n",
    );

    fn reason(scan: &OutdatedScan) -> &str {
        match &scan.answer {
            Answer::Incomplete(reason) => reason,
            other => panic!("expected an incomplete scan, got {other:?}"),
        }
    }

    #[test]
    fn a_source_that_does_not_answer_is_not_an_empty_list() {
        // Chocolatey ends with exit code 0 here, with nothing outdated.
        let scan = read_outdated(Some(0), REFUSED_SOURCE, Some(2));
        assert!(scan.packages.is_empty());
        assert_eq!(reason(&scan), "Chocolatey could not reach the package source 127.0.0.1");

        // What was found before or beside the failure still counts, and the address keeps its password to itself.
        let scan = read_outdated(Some(0), TURNED_AWAY, None);
        assert_eq!(scan.packages.len(), 1);
        assert_eq!(scan.packages[0].id, "git");
        assert_eq!(
            reason(&scan),
            "Chocolatey was turned away by the package source packages.example.com: too many requests from this network (HTTP 429)"
        );
        let blocked = TURNED_AWAY.replace("429 (Too Many Requests)", "403 (Forbidden)");
        assert_eq!(
            reason(&read_outdated(Some(0), &blocked, None)),
            "Chocolatey got an error from the package source packages.example.com (HTTP 403)"
        );
        let folder = "Unable to connect to source '\\\\files\\packages':\r\n The path '\\\\files\\packages' for the selected source could not be resolved.\r\n";
        assert_eq!(
            reason(&read_outdated(Some(0), folder, None)),
            "Chocolatey could not reach the package source \\\\files\\packages"
        );
    }

    #[test]
    fn a_scan_that_failed_at_the_proxy_says_so() {
        let policy = serde_json::json!({"chocolatey": {"proxy": {"address": "127.0.0.1", "port": 9}}});
        let policy = kajigger_common::policy::PolicyConfig::from_value(&policy).expect("policy");
        let proxy = Proxy::of(&policy);
        // The same output means the package source itself where there is no proxy.
        let scan = || read_outdated(Some(0), REFUSED_SOURCE, Some(2));
        assert_eq!(blame_proxy(scan(), None, REFUSED_SOURCE), scan());
        assert_eq!(
            reason(&blame_proxy(scan(), proxy.as_ref(), REFUSED_SOURCE)),
            "Chocolatey could not reach the proxy 127.0.0.1:9, set in this device's policy"
        );
        // A scan that found out everything stays complete.
        let complete = blame_proxy(read_outdated(Some(0), "", None), proxy.as_ref(), "");
        assert_eq!(complete.answer, Answer::Complete);
    }

    #[test]
    fn a_run_that_did_not_finish_is_not_an_empty_list() {
        assert_eq!(
            reason(&read_outdated(None, "git|2.45.1|2.46.0|false\r\n", None)),
            "Chocolatey did not finish looking for updates within 10 minutes"
        );
        assert_eq!(
            reason(&read_outdated(Some(1), "", None)),
            "Chocolatey ended with exit code 1"
        );
    }

    #[test]
    fn a_page_that_answers_for_the_source_is_not_an_empty_list() {
        // Without an error, but not one installed package was found: a filter's or a sign-in page answered.
        let nothing = "git|2.45.1|2.45.1|false\r\n7zip|24.8.0|24.8.0|false\r\n";
        let scan = read_outdated(Some(0), nothing, Some(2));
        assert!(scan.packages.is_empty());
        assert!(reason(&scan).starts_with("None of the installed packages was found"));
        // One package in no source is normal (one installed from a file, one taken down): the others were found.
        assert_eq!(read_outdated(Some(0), nothing, Some(3)).answer, Answer::Complete);
        // How many are installed could not be read: not known either.
        assert!(matches!(
            read_outdated(Some(0), nothing, None).answer,
            Answer::Incomplete(_)
        ));
    }

    #[test]
    fn a_complete_scan() {
        // Up to date: Chocolatey prints nothing.
        assert_eq!(
            read_outdated(Some(0), "", None),
            OutdatedScan {
                packages: vec![],
                not_found: vec![],
                answer: Answer::Complete
            }
        );
        // Exit code 2 is "updates found" with Chocolatey's detailed exit codes on.
        let scan = read_outdated(Some(2), "git|2.45.1|2.46.0|false\r\nold|1.0|1.0|false\r\n", None);
        assert_eq!(scan.answer, Answer::Complete);
        assert_eq!(
            scan.packages.len(),
            1,
            "a package that was not found has no update: {scan:?}"
        );
        assert_eq!(scan.not_found, ["old"]);
    }

    #[test]
    fn a_scan_names_the_packages_no_source_has() {
        // One of two sources is a web page, without an error: only the package from the other one was found.
        let out =
            "git|2.45.1|2.45.1|false\r\n7zip|24.8.0|24.8.0|false\r\nourapp|1.0|1.1|false\r\nheld|3.0|3.0|true\r\n";
        let scan = read_outdated(Some(0), out, Some(5));
        assert_eq!(scan.answer, Answer::Complete);
        assert_eq!(scan.packages.len(), 1);
        // A pinned package has no update to keep: the agent offers none for it.
        assert_eq!(scan.not_found, ["git", "7zip"]);
        // They count among the reasons for an incomplete search as before.
        assert_eq!(
            read_outdated(Some(0), REFUSED_SOURCE, Some(2)).not_found,
            ["git", "7zip"]
        );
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

    /// Runs [`read_through`] against a device whose damaged packages are `names`, in the order Chocolatey names them.
    /// `answer` is what the repair says; one that worked takes the package off the list, unless it is in `stubborn`.
    async fn read_with(
        names: &[&str],
        stubborn: &[&str],
        answer: impl Fn(usize, bool) -> Result<Repair, Left>,
    ) -> (ReadRun, Vec<(String, bool)>, Vec<String>) {
        use std::sync::Mutex;
        let left = Mutex::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        let (asked, said) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let run = || {
            let (exit_code, text) = match left.lock().unwrap().first() {
                Some(p) => (1, format!("'C:\\choco\\lib\\{p}\\{p}.nupkg' is not a valid nupkg file. Error: 'x'.\r\n")),
                None => (0, "git|2.45.1\r\n".to_string()),
            };
            async move {
                Ok(proc::Captured {
                    exit_code: Some(exit_code),
                    stdout: text.into_bytes(),
                    stderr: Vec::new(),
                })
            }
        };
        let repair = |package: String, again: bool| {
            let mut asked = asked.lock().unwrap();
            let result = answer(asked.len(), again);
            let gone = matches!(result, Ok(Repair::SetAside)) || !stubborn.contains(&package.as_str());
            if result.is_ok() && gone {
                left.lock().unwrap().retain(|p| *p != package);
            }
            asked.push((package, again));
            async move { result }
        };
        let say = |line: &str| said.lock().unwrap().push(line.to_string());
        let read = read_through(run, repair, &say, Duration::ZERO).await.unwrap();
        (read, asked.into_inner().unwrap(), said.into_inner().unwrap())
    }

    #[tokio::test]
    async fn damaged_package_files_are_put_right_one_after_the_other() {
        let made = || Ok(Repair::MadeAgain("1.0".into()));
        let (read, asked, said) = read_with(&["DotNet3.5", "zoom"], &[], |_, _| made()).await;
        assert_eq!(read.damaged, None);
        assert_eq!(parse_list(&read.out.stdout_text()).len(), 1, "the list of the last run");
        assert_eq!(asked, [("DotNet3.5".to_string(), false), ("zoom".to_string(), false)]);
        assert!(said.len() == 2 && said[0].contains("DotNet3.5 1.0"), "{said:?}");

        // Chocolatey refuses the new file as well: it is set aside.
        let answer = |_, again| if again { Ok(Repair::SetAside) } else { made() };
        let (read, asked, _) = read_with(&["zoom"], &["zoom"], answer).await;
        assert_eq!(read.damaged, None);
        assert_eq!(asked, [("zoom".to_string(), false), ("zoom".to_string(), true)]);

        // Nothing helps: it ends, and says so.
        let (read, asked, _) = read_with(&["zoom"], &["zoom"], |_, _| made()).await;
        assert_eq!(asked.len(), 2);
        assert!(read.damaged.is_some_and(|d| d.contains("zoom is damaged: the agent could not")));
    }

    #[tokio::test]
    async fn a_new_package_file_is_looked_at_again() {
        // Another Chocolatey finished writing it meanwhile.
        let made = || Ok(Repair::MadeAgain("1.0".into()));
        let (read, asked, _) = read_with(&["zoom"], &[], |n, _| if n < 2 { Err(Left::New) } else { made() }).await;
        assert_eq!((read.damaged, asked.len()), (None, 3));
        assert!(asked.iter().all(|(_, again)| !again));

        let (read, asked, said) = read_with(&["zoom"], &[], |_, _| Err(Left::New)).await;
        assert_eq!(asked.len(), LOOKS_AGAIN + 1);
        assert!(read.damaged.is_some_and(|d| d.contains("less than 15 minutes ago")));
        assert!(said.is_empty());

        // Safe mode, or a file someone else could change: left alone at once.
        let refused = |_, _| Err(Left::Because("no".to_string()));
        let (read, asked, _) = read_with(&["zoom"], &[], refused).await;
        assert_eq!(asked.len(), 1);
        assert!(read.damaged.is_some_and(|d| d.ends_with("is damaged: no")));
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

        let from = std::path::Path::new(r"C:\Temp\ab12");
        let cmd = record_command(&p, choco, "imageglass", "10.0.6.906", from).expect("cmd");
        assert_eq!(cmd.args[..3], ["upgrade", "imageglass", "--version=10.0.6.906"]);
        assert_eq!(
            cmd.args[cmd.args.len() - 2..],
            ["--skip-automation-scripts", r"--source=C:\Temp\ab12"]
        );
        assert!(record_command(&p, choco, "all", "1.0", from).is_err());
        assert!(record_command(&p, choco, "imageglass", "1.0 --force", from).is_err());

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
        assert!(text.contains("then try again"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refusal_says_how_to_repair_the_installation() {
        let dir = made_up_folder();
        let lib = dir.join("lib");
        let owner = "its owner S-1-5-21-1-2-3-1001";
        let refuse = |path: PathBuf, who: &'static str| {
            move |_: &Path| Err::<(), _>(std::io::Error::from(ChangeableBy::new(&path, who.to_string())))
        };
        // An item in the folder gets the folder's rules.
        let program = |p: &Path| Ok(p.to_path_buf());
        let used = locate_in(vec![dir.clone()], program, refuse(lib.clone(), owner)).expect_err("refused");
        let installed =
            check_before_install(std::slice::from_ref(&dir), refuse(lib.clone(), owner)).expect_err("refused");
        for text in [used.to_string(), installed.to_string()] {
            let (item, owner) = (lib.display(), format!("{} can be changed by {owner}", lib.display()));
            assert!(text.contains(&owner), "{text}");
            let commands = format!(r#"icacls "{item}" /setowner "*S-1-5-32-544" /L, then icacls "{item}" /reset /L. "#);
            assert!(text.contains(&commands), "{text}");
            assert!(text.contains("If in doubt, remove it"), "{text}");
        }
        // Not the folder itself: the one above it may let every user add files, so it gets its own rules in one step.
        let named = dir.join("the user's");
        let text = repair_hint(&named, &ChangeableBy::new(&named, owner.to_string()).into());
        let commands = format!(
            r#"run in Windows PowerShell as administrator: icacls "{}" /setowner "*S-1-5-32-544" /L, then $a = New-Object "#,
            named.display()
        );
        assert!(text.contains(&commands), "{text}");
        let close = format!(
            "(Get-Item -LiteralPath '{}').SetAccessControl($a). If in doubt",
            named.display().to_string().replace("the user's", "the user''s")
        );
        assert!(text.contains(&close), "{text}");
        assert!(!text.contains("/reset"), "{text}");
        // Something above the folder, or another reason: no command for that.
        let above = ChangeableBy::new(dir.parent().expect("parent"), "Users (S-1-5-32-545)".to_string());
        for e in [above.into(), std::io::Error::other("is a link or junction")] {
            assert_eq!(
                repair_hint(&dir, &e),
                "Have an administrator look at it, then try again"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Runs the commands of a repair text as they are, and calls `after` after each. `/setowner` needs an elevated prompt,
    /// which a test may not have.
    #[cfg(windows)]
    fn run_repair(text: &str, mut after: impl FnMut(&str)) {
        use std::os::windows::process::CommandExt;
        let (_, rest) = text.split_once(" as administrator: ").expect("the commands");
        let (commands, _) = rest.split_once(". If in doubt").expect("the end of the commands");
        let commands: Vec<&str> = commands.split(", then ").collect();
        assert!(commands.len() >= 2, "{text}");
        for command in commands {
            let run = if command.starts_with("icacls ") {
                std::process::Command::new(crate::platform::system_program("cmd.exe"))
                    .raw_arg(format!("/d /s /c \"{command}\""))
                    .output()
            } else {
                std::process::Command::new(crate::platform::powershell_path())
                    .args(["-NoProfile", "-NonInteractive", "-Command"])
                    .arg(format!("$ErrorActionPreference = 'Stop'; {command}"))
                    .output()
            };
            let out = run.expect("run");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success() || command.contains("/setowner"),
                "{command}: {said}"
            );
            after(command);
        }
    }

    #[cfg(windows)]
    fn rules_of(path: &Path) -> String {
        let folder = crate::platform::win::open_as_itself(path).expect("open");
        crate::platform::win::owner_and_dacl(&folder).expect("rules").1
    }

    #[cfg(windows)]
    fn link(link: &Path, to: &Path) {
        let out = std::process::Command::new(crate::platform::system_program("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .args([link, to])
            .output()
            .expect("mklink");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[cfg(windows)]
    #[test]
    fn the_repair_never_goes_through_a_link() {
        use crate::platform::win::set_folder_rules;
        let dir = made_up_folder();
        // Another program's folder, closed to users, and one that takes its rules from the folder above.
        let (closed, plain) = (dir.join("closed"), dir.join("plain"));
        let everyone = "D:P(A;OICI;FA;;;WD)";
        for folder in [&closed, &plain] {
            std::fs::create_dir_all(folder.join("inside")).expect("mkdir");
        }
        // What is inside has rules of its own: going through a link would replace those.
        for folder in [&closed, &closed.join("inside"), &plain.join("inside")] {
            set_folder_rules(folder, everyone).expect("rules");
        }
        let folders = [
            closed.clone(),
            closed.join("inside"),
            plain.clone(),
            plain.join("inside"),
        ];
        let before: Vec<String> = folders.iter().map(|f| rules_of(f)).collect();
        // Links to them in two items of the Chocolatey folder, and one item that is a link.
        for item in ["helpers", "lib"] {
            link(&dir.join(item).join("to-closed"), &closed);
            link(&dir.join(item).join("to-plain"), &plain);
        }
        link(&dir.join("extensions"), &closed);
        let someone = || "its owner S-1-5-21-1-2-3-1001".to_string();
        for item in ["helpers", "lib", "extensions"] {
            let text = repair_hint(&dir, &ChangeableBy::new(&dir.join(item), someone()).into());
            run_repair(&text, |_| {});
        }
        // The folder itself: here `helpers` plays its part, because the two others are in the made-up one. Then a link does.
        let root = dir.join("helpers");
        for folder in [&root, &dir.join("extensions")] {
            run_repair(
                &repair_hint(folder, &ChangeableBy::new(folder, someone()).into()),
                |_| {},
            );
        }
        let after: Vec<String> = folders.iter().map(|f| rules_of(f)).collect();
        assert_eq!(after, before, "the rules of a folder behind a link");
        for made in [&root, &closed] {
            set_folder_rules(made, everyone).expect("rules");
        }
        for made in [
            "helpers/to-closed",
            "helpers/to-plain",
            "lib/to-closed",
            "lib/to-plain",
            "extensions",
        ] {
            let _ = std::fs::remove_dir(dir.join(made));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn the_repair_works_for_an_account_that_was_deleted() {
        use crate::platform::win::{dir_sddl, set_folder_rules};
        // No computer has this account, so Windows finds no name for it, as for one that was deleted.
        let gone = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let dir = made_up_folder();
        let with_gone = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{gone})(A;OICI;0x1200a9;;;BU)");
        let sorted = |sddl: &str| {
            let mut entries: Vec<String> = sddl.split('(').skip(1).map(str::to_string).collect();
            entries.sort();
            entries
        };
        for folder in [&dir, &dir.join("lib")] {
            set_folder_rules(folder, &with_gone).expect("rules");
            assert!(rules_of(folder).contains(gone));
            run_repair(
                &repair_hint(&dir, &ChangeableBy::new(folder, gone.to_string()).into()),
                |_| {},
            );
            let now = rules_of(folder);
            assert!(!now.contains(gone), "{now}");
            if folder == &dir {
                // Exactly what the agent gives a new one.
                assert!(now.starts_with("D:P"), "{now}");
                assert_eq!(sorted(&now), sorted(dir_sddl(crate::platform::DirAcl::PublicRead)));
            }
        }
        set_folder_rules(&dir, "D:P(A;OICI;FA;;;WD)").expect("rules");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn the_repair_of_the_folder_opens_nothing_in_between() {
        use crate::platform::win::set_folder_rules;
        // The folder above lets everyone add files and passes that down, as `%ProgramData%` does.
        let everyone = "D:P(A;OICI;FA;;;WD)";
        let above = made_up_folder();
        set_folder_rules(&above, everyone).expect("rules");
        let root = above.join("the user's chocolatey");
        let folders = [root.clone(), root.join("extensions"), root.join("extensions").join("x")];
        std::fs::create_dir_all(&folders[2]).expect("mkdir");
        let open = |folder: &PathBuf| rules_of(folder).contains(";;;WD)");
        assert!(folders.iter().all(open), "open at first");
        let someone = "its owner S-1-5-21-1-2-3-1001".to_string();
        let text = repair_hint(&root, &ChangeableBy::new(&root, someone).into());
        run_repair(&text, |_| {});
        assert!(!folders.iter().any(open), "closed, with what is inside");
        // The same again on the closed folder: no command opens anything on its way.
        run_repair(&text, |command| {
            for folder in &folders {
                assert!(!open(folder), "{} is open after {command}", folder.display());
            }
        });
        for made in &folders {
            set_folder_rules(made, everyone).expect("rules");
        }
        let _ = std::fs::remove_dir_all(&above);
    }

    #[test]
    fn the_installer_is_told_its_folders() {
        let c = installer_command(Path::new("i.ps1"), "p".into(), Path::new("t"), Path::new("c"));
        let value = |k: &str| c.env.iter().find(|(name, _)| name == k).map(|(_, v)| v.as_str());
        assert_eq!(
            [value("PATH"), value("TEMP"), value("TMP")],
            [Some("p"), Some("t"), Some("t")]
        );
        assert_eq!(value("ChocolateyInstall"), Some("c"));
        assert!(c.tied, "it does not go on without the agent");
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
        // The check says which file or folder it was, which the repair needs.
        let exe = dir.join("choco.exe");
        let refused = crate::platform::trusted_program_path(&exe).expect_err("refused");
        let found = ChangeableBy::of(&refused).expect("names what was refused");
        assert!(exe.starts_with(&found.path), "{}", found.path.display());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
