//! `software_install`, `software_uninstall`, `software_upgrade`, and `software_replace` (Chocolatey).

use std::path::PathBuf;
use std::time::Duration;

use kajigger_common::protocol::{
    JobStatus, ProgramRef, Section, SoftwareInstallPayload, SoftwareReplacePayload, SoftwareUninstallPayload,
    SoftwareUpgradePayload, MAX_REPLACE_PROGRAMS,
};
use kajigger_common::validate::clean_text;
use serde_json::json;

use super::output::Outcome;
use super::{JobCtx, JobResult};
use crate::choco;
use crate::choco_apps;
use crate::choco_files;
use crate::choco_first;
use crate::choco_proxy;
use crate::msi_log;
use crate::proc::{Command, Ended};
use crate::safety::SystemChange;
use crate::uninstall;

/// Chocolatey exit codes that mean "done, restart needed".
const REBOOT_EXIT_CODES: [i32; 2] = [1641, 3010];

/// Interprets how a Chocolatey run ended.
pub fn choco_outcome(ended: Ended) -> Outcome {
    match ended {
        Ended::Exited(code) if REBOOT_EXIT_CODES.contains(&code) => Outcome {
            status: JobStatus::Success,
            exit_code: Some(code),
            error: None,
            result: None,
        }
        .with_result(json!({ "reboot_required": true })),
        other => Outcome::from_ended(other),
    }
}

/// Returns the Chocolatey executable, installing Chocolatey first when it is missing. One job at a time: another one that
/// needs it meanwhile waits, and then finds it.
async fn ensure_choco(ctx: &JobCtx, permit: &SystemChange) -> Result<PathBuf, JobResult> {
    // A choco.exe that a user could have planted is an error here: neither run it nor install over it.
    let locate = || choco::locate().map_err(|e| JobResult::failed(format!("{e:#}")));
    let waiting = || {
        ctx.reporter
            .line("Another job is looking for Chocolatey or installing it. Waiting for that job...")
    };
    // Looks again after the installation: that judges the folder and everything directly in it, now that Chocolatey is
    // in it, before the agent runs it.
    match choco_first::find_or_install(locate, install_choco(ctx, permit), waiting).await? {
        Some(path) => Ok(path),
        None => Err(JobResult::failed(format!(
            "Chocolatey's installer ended without an error, but {} has no choco.exe. The installer's own messages are in the job's output",
            choco::install_folder().unwrap_or_default().display()
        ))),
    }
}

/// Runs Chocolatey's installer. Only for [`ensure_choco`], which lets one job at a time do this.
async fn install_choco(ctx: &JobCtx, permit: &SystemChange) -> Result<(), JobResult> {
    if let Err(e) = choco::check_install_folders() {
        return Err(JobResult::failed(format!("{e:#}")));
    }
    let proxy = ctx.choco_proxy();
    ctx.reporter.line(&match &proxy {
        Some(p) => format!("Chocolatey is not installed. Installing it first, through the proxy {}...", p.label()),
        None => "Chocolatey is not installed. Installing it first...".to_string(),
    });
    let bootstrap = choco::bootstrap_command(permit, &ctx.core.http, proxy.as_ref(), &ctx.core.paths.tmp_dir())
        .await
        .map_err(|e| JobResult::failed(format!("could not prepare the Chocolatey installer: {e:#}")))?;
    let target = &bootstrap.target;
    if !bootstrap.other_copies.is_empty() {
        ctx.reporter.line(&format!(
            "Another copy of Chocolatey is in this device's PATH ({}). It stays as it is: IT-Kajigger installs its own in {} and uses only that one.",
            bootstrap.other_copies.join(", "),
            target.display()
        ));
    }
    // Again right before the installer runs: the download and the check of its signature took a while.
    if let Err(e) = choco::check_install_folders().and_then(|()| choco_first::check_free(target)) {
        return Err(JobResult::failed(format!("{e:#}")));
    }
    // The agent makes the folder while the installer prepares itself, closed from the first moment, and judges it before
    // the installer puts anything in it or runs anything from it.
    let ended = choco_first::run(
        target,
        &bootstrap.area.work_folder(),
        choco_first::make_closed,
        choco::check_folder,
        ctx.run_process(bootstrap.command),
    )
    .await;
    // Whatever way that ended. The installer's processes end with its run; without its script, one that should still be
    // starting has nothing to do.
    drop(bootstrap.script);
    match ended.map_err(|e| JobResult::failed(format!("Chocolatey was not installed: {e:#}")))? {
        Ok(Ended::Exited(0)) => {}
        Ok(other) => {
            let mut outcome = Outcome::from_ended(other);
            outcome.error = Some(format!(
                "installing Chocolatey failed ({})",
                outcome.error.as_deref().unwrap_or("unknown error")
            ));
            return Err(JobResult::done(outcome));
        }
        Err(e) => {
            return Err(JobResult::failed(format!(
                "could not run the Chocolatey installer: {e}"
            )))
        }
    }
    Ok(())
}

/// The installed Chocolatey for uninstall and upgrade, with the reason when one exists but is not used.
fn installed_choco() -> Result<PathBuf, JobResult> {
    match choco::locate() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(JobResult::failed("Chocolatey is not installed on this device")),
        Err(e) => Err(JobResult::failed(format!("{e:#}"))),
    }
}

/// Gets the device ready for a Chocolatey run that runs package scripts.
///
/// First Chocolatey itself: a damaged package file stops it whatever the job is about, so the agent puts that right
/// ([`crate::choco_lib`]), or fails the job here, before anything changed. `Ok(Some(problem))` when Chocolatey could not
/// list its packages for another reason: a job that removes something first must not go on then.
///
/// Then the folders of the account the agent runs as that install scripts put shortcuts in
/// ([`crate::platform::ensure_account_folders`]): a script fails when one is missing, and a failed package can block
/// every other install and update ([`run_choco_in_step`]). Then the Chocolatey for Business settings the job carries,
/// if any (`choco_setup`). A failure there fails the job: the settings may turn the community repository off, and
/// Chocolatey must not run without them.
async fn prepare(ctx: &JobCtx, permit: &SystemChange, choco: &std::path::Path) -> Result<Option<String>, JobResult> {
    let problem = match choco::check_packages(permit, choco, &|line: &str| ctx.reporter.line(line)).await {
        choco::Packages::Readable => None,
        choco::Packages::Damaged(why) => return Err(JobResult::failed(why)),
        choco::Packages::Unknown(why) => {
            log::warn!(target: "choco", "{why}");
            Some(why)
        }
    };
    let created = tokio::task::spawn_blocking(crate::platform::ensure_account_folders)
        .await
        .unwrap_or_default();
    if !created.is_empty() {
        let list = created
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        ctx.reporter.line(&format!(
            "Created folders that package scripts expect and this device was missing: {list}"
        ));
    }
    let Some(settings) = crate::choco_setup::from_payload(&ctx.job.payload) else {
        return Ok(problem);
    };
    crate::choco_setup::apply(ctx, permit, choco, &settings)
        .await
        .map_err(|e| JobResult::failed(format!("the Chocolatey settings could not be applied: {e}")))?;
    Ok(problem)
}

async fn run_choco(ctx: &JobCtx, cmd: anyhow::Result<Command>) -> JobResult {
    match run_choco_kept(ctx, cmd).await {
        Ok((outcome, _)) => JobResult::done(outcome),
        Err(r) => r,
    }
}

/// How much of a Chocolatey run's output is kept to read: its Failures list is at the end.
const KEEP_OUTPUT: usize = 1024 * 1024;
/// How many times one job puts packages back in step: each repair can bring the next pair to light.
const MAX_REPAIRS: usize = 3;
/// The line the agent writes before it runs Chocolatey again for the packages it refused. The server reads the
/// packages a run failed from the output, and a package named here counts by what the run after this line says
/// (docs/agent-protocol.md, section 3).
pub const AGAIN_LINE: &str = "Running Chocolatey again for the packages it refused: ";
/// The start of the line that says why a package's Windows app is not (fully) in place, before `<package>: <reason>`.
/// The server shows the reason for that package (docs/agent-protocol.md, section 3).
pub const APP_LINE: &str = "Windows app package: ";
/// The start of the line that says why a package failed, where the agent knows more than Chocolatey said, before
/// `<package>: <reason>` ([`choco_files`]). The server shows the reason, as for [`APP_LINE`].
pub const PACKAGE_LINE: &str = "Package problem: ";
/// The start of a job's error when the packages that block Chocolatey could not be put back in step.
pub const BLOCKED_ERROR: &str = "Chocolatey is blocked on this device: ";

/// The outcome of a Chocolatey run through `proxy`, with the reason in front when its `output` shows that the proxy was the
/// problem. An upgrade ends without an error then, with nothing updated: that is a failure too.
fn with_proxy_problem(mut outcome: Outcome, proxy: Option<&choco_proxy::Proxy>, output: &str) -> Outcome {
    let failed = outcome.status == JobStatus::Failed;
    if !failed && !(outcome.status == JobStatus::Success && choco_proxy::found_nothing(output)) {
        return outcome;
    }
    let Some(why) = proxy.and_then(|p| p.problem(output)) else {
        return outcome;
    };
    outcome.error = Some(match outcome.error.filter(|_| failed) {
        Some(e) => format!("{why} ({e})"),
        None => why,
    });
    outcome.status = JobStatus::Failed;
    outcome
}

/// Runs a Chocolatey command, through the proxy of the device's policy when it has one, and keeps the end of its output.
/// Every Chocolatey command of a job that may need the network runs here.
async fn run_choco_kept(ctx: &JobCtx, cmd: anyhow::Result<Command>) -> Result<(Outcome, String), JobResult> {
    let proxy = ctx.choco_proxy();
    let cmd = cmd.map_err(|e| JobResult::failed(format!("{e:#}")))?;
    let cmd = cmd.args(proxy.as_ref().map(|p| p.option()));
    match ctx.run_process_kept(cmd, KEEP_OUTPUT).await {
        Ok((ended, text)) => Ok((with_proxy_problem(choco_outcome(ended), proxy.as_ref(), &text), text)),
        Err(e) => Err(JobResult::failed(format!("could not start Chocolatey: {e}"))),
    }
}

fn reboot_required(outcome: &Outcome) -> bool {
    outcome
        .result
        .as_ref()
        .and_then(|r| r.get("reboot_required"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

/// The packages a repair updates: each out-of-step pair, both packages, once, leaving out ones updated before.
fn repair_packages(pairs: &[choco::OutOfStep], done: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pair in pairs {
        for id in [&pair.package, &pair.dependency] {
            let seen = |p: &String| p.eq_ignore_ascii_case(id);
            if !out.iter().any(seen) && !done.iter().any(seen) {
                out.push(id.clone());
            }
        }
    }
    out
}

/// What became of the packages of a run that failed because they install a Windows app ([`choco_apps`]), or because of the
/// file they install from ([`choco_files`]).
#[derive(Default)]
struct Apps {
    /// Packages that are in place now, and recorded by Chocolatey.
    fixed: Vec<String>,
    /// `<package>: <reason>` for each one that is not, or not fully.
    problems: Vec<String>,
    reboot: bool,
}

impl Apps {
    fn problem(&mut self, ctx: &JobCtx, package: &str, reason: String) {
        self.note(ctx, APP_LINE, package, reason);
    }
    fn package_problem(&mut self, ctx: &JobCtx, package: &str, reason: String) {
        self.note(ctx, PACKAGE_LINE, package, reason);
    }
    fn note(&mut self, ctx: &JobCtx, line: &str, package: &str, reason: String) {
        let text = format!("{package}: {}", reason.replace(['\r', '\n'], " "));
        ctx.reporter.line(&format!("{line}{text}"));
        self.problems.push(text);
    }
    fn is_fixed(&self, package: &str) -> bool {
        self.fixed.iter().any(|p| p.eq_ignore_ascii_case(package))
    }
    fn is_explained(&self, package: &str) -> bool {
        explains(&self.problems, package)
    }
}

/// Whether one of the `<package>: <reason>` problems is about `package`.
fn explains(problems: &[String], package: &str) -> bool {
    problems
        .iter()
        .any(|p| p.split_once(": ").is_some_and(|(id, _)| id.eq_ignore_ascii_case(package)))
}

/// Installs the Windows apps of the packages a run failed, for all users ([`choco_apps`] says why). Packages that
/// failed for another reason are left as they are.
async fn install_apps(
    ctx: &JobCtx,
    permit: &SystemChange,
    choco: &std::path::Path,
    failures: &[choco::Failure],
    output: &str,
) -> Result<Apps, JobResult> {
    let root = choco::folder_of(choco);
    let mut apps = Apps::default();
    for package in failures.iter().filter(|f| !f.out_of_step).map(|f| f.package.as_str()) {
        let Some(versions) = choco_apps::versions(output, package) else { continue };
        let Some(folder) = choco_apps::failed_folder(root, package, &versions.tried) else {
            continue;
        };
        let looked = {
            let folder = folder.clone();
            tokio::task::spawn_blocking(move || choco_apps::read_folder(&folder, choco_apps::architectures())).await
        };
        let app = match looked {
            Ok(choco_apps::Found::App(app)) => app,
            Ok(choco_apps::Found::Unusable(why)) => {
                apps.problem(
                    ctx,
                    package,
                    format!(
                        "it installs a Windows app for the user who is signed in, which Windows does not let the agent \
                         do, and the agent cannot install it for all users: {why}. Install it while signed in as the user"
                    ),
                );
                continue;
            }
            Ok(choco_apps::Found::NotAnApp) | Err(_) => continue,
        };
        ctx.reporter.line("");
        ctx.reporter.line(&format!(
            "{package} installs a Windows app for one user, which Windows does not allow for the system account the \
             agent uses. The agent installs the app for all users instead: {} {}.",
            app.identity.name, app.identity.version
        ));
        if let Err(e) = choco_apps::add_for_all_users(permit, &app).await {
            apps.problem(ctx, package, format!("Windows did not install its app for all users: {e:#}"));
            continue;
        }
        ctx.reporter
            .line("The app is installed. Users who are not signed in get it when they sign in.");
        if ctx.cancel.is_canceled() {
            return Err(JobResult::done(Outcome::from_ended(Ended::Canceled)));
        }
        // Read before Chocolatey changes the package: what the version installed until now put on the device.
        let old = match &versions.installed {
            Some(v) => choco_apps::programs_of(root, package, v),
            None => Vec::new(),
        };
        if let Err(why) = record_app(ctx, permit, choco, package, &versions.tried, &folder).await? {
            apps.problem(
                ctx,
                package,
                format!("its app is installed for all users, but Chocolatey did not record that: {why}"),
            );
            continue;
        }
        apps.fixed.push(package.to_string());
        remove_old_program(ctx, package, &old, &mut apps).await?;
    }
    Ok(apps)
}

/// Why Windows Installer failed `package` in a run, from the log it wrote ([`msi_log`]), with the log's lines about it in
/// the job's output. `None` when it did not fail there, or the log does not say.
async fn msi_reason(ctx: &JobCtx, output: &str, package: &str) -> Option<String> {
    let run = msi_log::failed(output, package)?;
    let cache = crate::systemp::choco_cache()?;
    let log = run.log.clone();
    let why = tokio::task::spawn_blocking(move || msi_log::read(&log, &cache))
        .await
        .ok()??;
    if !why.lines.is_empty() {
        ctx.reporter.line("");
        ctx.reporter
            .line(&format!("Windows Installer's log about {package}, up to the step that failed:"));
        for line in &why.lines {
            ctx.reporter.line(&format!("  {line}"));
        }
    }
    Some(format!(
        "Windows Installer ended with exit code {}: {}",
        run.exit_code, why.reason
    ))
}

/// Says why Windows Installer failed packages of a run that nothing else explained.
async fn explain_msi(ctx: &JobCtx, failures: &[choco::Failure], output: &str, apps: &mut Apps) {
    for package in failures.iter().filter(|f| !f.out_of_step).map(|f| f.package.as_str()) {
        if apps.is_fixed(package) || apps.is_explained(package) {
            continue;
        }
        if let Some(why) = msi_reason(ctx, output, package).await {
            apps.package_problem(ctx, package, why);
        }
    }
}

/// Installs the packages a run failed because of the file they install from, where that is safe ([`choco_files`] says when
/// and why), and explains the ones it leaves. `own` is the package the job is about, which `again` installs; `None` when
/// `again` takes any package.
#[allow(clippy::too_many_arguments)]
async fn fix_files(
    ctx: &JobCtx,
    permit: &SystemChange,
    choco: &std::path::Path,
    failures: &[choco::Failure],
    output: &str,
    own: Option<&str>,
    again: &impl Fn(&[String]) -> anyhow::Result<Command>,
    apps: &mut Apps,
) -> Result<(), JobResult> {
    let root = choco::folder_of(choco);
    for package in failures.iter().filter(|f| !f.out_of_step).map(|f| f.package.as_str()) {
        let Some(versions) = choco_apps::versions(output, package) else {
            continue;
        };
        if let Some(changed) = choco_files::changed(output, package) {
            let found = match choco_files::accept(&changed, root, package, versions.installed.clone()).await {
                Ok(f) => f,
                Err(why) => {
                    apps.package_problem(
                        ctx,
                        package,
                        format!(
                            "the file it downloads has changed since the package was made, and {why}. This usually means \
                             a newer version is out and the package has not followed yet: the update works again once it has"
                        ),
                    );
                    continue;
                }
            };
            ctx.reporter.line("");
            ctx.reporter.line(&format!(
                "{package} downloads a file that has changed since the package was made. The new file carries a valid \
                 signature of its publisher, {}, so the agent installs that one.",
                found.signer
            ));
            ctx.reporter.line(&format!("{AGAIN_LINE}{package}"));
            let names = [package.to_string()];
            let cmd = match own {
                Some(p) if !p.eq_ignore_ascii_case(package) => choco::upgrade_command(permit, choco, &names, false),
                _ => again(&names),
            };
            let cmd = cmd.map(|c| c.args(choco_files::checksum_options(&found.sha256)));
            let (outcome, text) = run_choco_kept(ctx, cmd).await?;
            apps.reboot |= reboot_required(&outcome);
            match outcome.status {
                JobStatus::Success => apps.fixed.push(package.to_string()),
                JobStatus::Failed => {
                    let why = match msi_reason(ctx, &text, package).await {
                        Some(why) => why,
                        None => outcome.error.unwrap_or_else(|| "Chocolatey failed".to_string()),
                    };
                    apps.package_problem(
                        ctx,
                        package,
                        format!("its publisher's new file did not install either: {why}"),
                    );
                }
                _ => return Err(JobResult::done(outcome)),
            }
            continue;
        }
        let Some(missing) = choco_files::missing(output, root, package) else {
            continue;
        };
        let Some(folder) = choco_apps::failed_folder(root, package, &versions.tried) else {
            continue;
        };
        let broken = "the package is broken: its script looks for an installer the package does not contain";
        let file = match choco_files::find_installer(&folder, &missing) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(why) => {
                apps.package_problem(
                    ctx,
                    package,
                    format!("{broken}, and {why}. A new version of the package has to fix that"),
                );
                continue;
            }
        };
        #[cfg(windows)]
        let system_dir = crate::platform::win::system_dir();
        #[cfg(not(windows))]
        let system_dir = PathBuf::from(r"C:\Windows\System32");
        ctx.reporter.line("");
        ctx.reporter.line(&format!(
            "The script of {package} looks for {}, which the package does not contain. The agent installs the installer it \
             does contain: {}.",
            missing.place.display(),
            file.file_name().unwrap_or_default().to_string_lossy()
        ));
        let cmd = match choco_files::msi_command(permit, &system_dir, &file, &missing.options) {
            Ok(c) => c,
            Err(e) => {
                apps.package_problem(ctx, package, format!("{broken}, and {e:#}"));
                continue;
            }
        };
        match ctx.run_process(cmd).await {
            Ok(Ended::Exited(0)) => {}
            Ok(Ended::Exited(code)) if REBOOT_EXIT_CODES.contains(&code) => apps.reboot = true,
            Ok(Ended::Exited(code)) => {
                apps.package_problem(
                    ctx,
                    package,
                    format!("{broken}, and the one it contains ended with exit code {code}"),
                );
                continue;
            }
            Ok(ended) => return Err(JobResult::done(Outcome::from_ended(ended)).refresh(&[Section::Software])),
            Err(e) => {
                apps.package_problem(
                    ctx,
                    package,
                    format!("{broken}, and the one it contains could not be started: {e}"),
                );
                continue;
            }
        }
        match record_app(ctx, permit, choco, package, &versions.tried, &folder).await? {
            Ok(()) => apps.fixed.push(package.to_string()),
            Err(why) => apps.package_problem(
                ctx,
                package,
                format!("it is installed, but Chocolatey did not record that: {why}"),
            ),
        }
    }
    Ok(())
}

/// Has Chocolatey record a package the agent installed itself. The package file is the one Chocolatey downloaded: a
/// copy, because Chocolatey clears the folder it is in when it works on the package again.
async fn record_app(
    ctx: &JobCtx,
    permit: &SystemChange,
    choco: &std::path::Path,
    package: &str,
    version: &str,
    folder: &std::path::Path,
) -> Result<Result<(), String>, JobResult> {
    let base = crate::systemp::current().unwrap_or_else(|| ctx.core.paths.tmp_dir());
    let area = match choco_first::WorkArea::new(&base) {
        Ok(a) => a,
        Err(e) => return Ok(Err(format!("{e:#}"))),
    };
    let from = folder.join(format!("{package}.nupkg"));
    let to = area.dir().join(format!("{package}.{version}.nupkg"));
    // Chocolatey keeps the scripts in it, and runs them when the package is updated or uninstalled.
    let copied = match crate::platform::trusted_program_path(&from) {
        Ok(file) => tokio::fs::copy(file, &to).await,
        Err(e) => Err(e),
    };
    if let Err(e) = copied {
        return Ok(Err(format!("{} could not be copied: {e}", from.display())));
    }
    ctx.reporter.line(&format!("{AGAIN_LINE}{package}"));
    let (outcome, _) = run_choco_kept(ctx, choco::record_command(permit, choco, package, version, area.dir())).await?;
    match outcome.status {
        JobStatus::Success => Ok(Ok(())),
        JobStatus::Failed => Ok(Err(outcome.error.unwrap_or_else(|| "Chocolatey failed".to_string()))),
        _ => Err(JobResult::done(outcome)),
    }
}

/// Removes the program an older version of a package installed, now that its app is in place. Only the one program
/// Chocolatey noted for that version: with more than one, which of them the app replaces is not certain.
async fn remove_old_program(
    ctx: &JobCtx,
    package: &str,
    old: &[choco_apps::Installed],
    apps: &mut Apps,
) -> Result<(), JobResult> {
    let listed = |p: &choco_apps::Installed| {
        let (key, name) = (p.key.clone(), p.name.clone());
        async move {
            tokio::task::spawn_blocking(move || uninstall::find_key(&key, &name))
                .await
                .unwrap_or_default()
                .into_iter()
                .find(|e| !e.per_user)
        }
    };
    let program = match old {
        [] => return Ok(()),
        [one] => one,
        several => {
            let names = several.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
            ctx.reporter.line(&format!(
                "The version before installed more than one program ({names}). They stay: remove the ones that are no longer needed."
            ));
            return Ok(());
        }
    };
    let Some(entry) = listed(program).await else {
        return Ok(());
    };
    let name = &program.name;
    ctx.reporter
        .line(&format!("Removing the program the app replaces: {name}..."));
    #[cfg(windows)]
    let system_dir = crate::platform::win::system_dir();
    #[cfg(not(windows))]
    let system_dir = PathBuf::from(r"C:\Windows\System32");
    let mut keeps = |why: String| {
        apps.problem(
            ctx,
            package,
            format!("the new version is installed as a Windows app for all users, but the old program {name} could not be removed: {why}"),
        )
    };
    let cmd = uninstall::plan(&entry)
        .and_then(|plan| uninstall::command(&plan, &system_dir, crate::platform::trusted_program_path));
    let cmd = match cmd {
        Ok(c) => c,
        Err(why) => {
            keeps(why);
            return Ok(());
        }
    };
    match ctx.run_process(cmd).await {
        Ok(Ended::Exited(0 | uninstall::UNKNOWN_PRODUCT)) => {}
        Ok(Ended::Exited(code)) if uninstall::RESTART_CODES.contains(&code) => apps.reboot = true,
        Ok(Ended::Exited(code)) => {
            keeps(format!("its uninstaller ended with exit code {code}"));
            return Ok(());
        }
        Ok(ended) => return Err(JobResult::done(Outcome::from_ended(ended)).refresh(&[Section::Software])),
        Err(e) => {
            keeps(format!("could not start its uninstaller: {e}"));
            return Ok(());
        }
    }
    // Some uninstallers hand over to a copy of themselves and return at once.
    for _ in 0..60 {
        if listed(program).await.is_none() {
            ctx.reporter.line(&format!("Removed {name}."));
            return Ok(());
        }
        if ctx.cancel.is_canceled() {
            return Err(JobResult::done(Outcome::from_ended(Ended::Canceled)));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    apps.problem(
        ctx,
        package,
        format!("the new version is installed as a Windows app for all users, but the old program {name} is still listed after its uninstaller finished"),
    );
    Ok(())
}

/// The outcome of a run with [`Apps::problems`]: failed, with those as its error, after Chocolatey's own error when
/// another package failed too (`failures`: the packages that are not fixed).
fn with_problems(outcome: Outcome, failures: &[choco::Failure], problems: &[String]) -> Outcome {
    let mut error = problems.join("; ");
    if failures.iter().any(|f| !explains(problems, &f.package)) {
        if let Some(first) = &outcome.error {
            error = format!("{first}; {error}");
        }
    }
    Outcome {
        status: JobStatus::Failed,
        error: Some(error),
        ..outcome
    }
}

/// Runs a Chocolatey install or upgrade (`first`), putting packages back in step when they block it, and installing what
/// Chocolatey could not: Windows apps ([`install_apps`]), and packages with a wrong installer file ([`fix_files`]). `own`
/// is the one package of an install job.
///
/// Chocolatey 2 refuses to install or update anything on a device while two installed packages are out of step
/// ([`choco::OutOfStep`]), whichever packages the job is about. The way out it names is updating those packages: so
/// the agent updates both packages of each pair Chocolatey names, then runs `again` for the packages it refused
/// (those it listed as failed because of the pair). A run's other failures still fail the job. When updating the pair
/// fails, the job fails with an error that names it ([`BLOCKED_ERROR`]).
async fn run_choco_in_step(
    ctx: &JobCtx,
    permit: &SystemChange,
    choco: &std::path::Path,
    own: Option<&str>,
    first: anyhow::Result<Command>,
    again: impl Fn(&[String]) -> anyhow::Result<Command>,
) -> JobResult {
    let mut cmd = first;
    let mut updated: Vec<String> = Vec::new();
    let mut reboot = false;
    // The first run's outcome when it also failed for reasons of its own: the job fails with it in the end.
    let mut failed_besides: Option<Outcome> = None;
    let finish = |mut outcome: Outcome, failed_besides: Option<Outcome>, reboot: bool| {
        if outcome.status == JobStatus::Success {
            if let Some(earlier) = failed_besides {
                outcome = earlier;
            }
        }
        if reboot || reboot_required(&outcome) {
            outcome.result = Some(json!({ "reboot_required": true }));
        }
        JobResult::done(outcome)
    };
    for round in 0..=MAX_REPAIRS {
        let (mut outcome, text) = match run_choco_kept(ctx, cmd).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        if outcome.status != JobStatus::Failed {
            return finish(outcome, failed_besides, reboot);
        }
        let mut failures = choco::parse_failures(&text);
        let mut apps = match install_apps(ctx, permit, choco, &failures, &text).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        if let Err(r) = fix_files(ctx, permit, choco, &failures, &text, own, &again, &mut apps).await {
            return r;
        }
        explain_msi(ctx, &failures, &text, &mut apps).await;
        reboot |= apps.reboot;
        failures.retain(|f| !apps.is_fixed(&f.package));
        if failures.is_empty() && !apps.fixed.is_empty() {
            // Nothing else failed in this run.
            outcome = Outcome::success();
        }
        if !apps.problems.is_empty() {
            outcome = with_problems(outcome, &failures, &apps.problems);
            failed_besides.get_or_insert_with(|| outcome.clone());
        }
        if outcome.status != JobStatus::Failed || round == MAX_REPAIRS {
            return finish(outcome, failed_besides, reboot);
        }
        let refused: Vec<String> = failures
            .iter()
            .filter(|f| f.out_of_step)
            .map(|f| f.package.clone())
            .collect();
        let pairs = choco::parse_out_of_step(&text);
        let fix = repair_packages(&pairs, &updated);
        if refused.is_empty() || fix.is_empty() {
            return finish(outcome, failed_besides, reboot);
        }
        if failures.iter().any(|f| !f.out_of_step) && failed_besides.is_none() {
            failed_besides = Some(outcome.clone());
        }
        let why = pairs
            .iter()
            .map(choco::OutOfStep::describe)
            .collect::<Vec<_>>()
            .join("; ");
        ctx.reporter.line("");
        ctx.reporter.line(&format!(
            "Chocolatey's packages on this device are out of step: {why}. Chocolatey installs and updates nothing else \
             here until they are back in step, so the agent updates {} first.",
            fix.join(" and ")
        ));
        let (repair, _) = match run_choco_kept(ctx, choco::upgrade_command(permit, choco, &fix, false)).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        reboot |= reboot_required(&repair);
        if repair.status != JobStatus::Success {
            let mut outcome = repair;
            if outcome.status == JobStatus::Failed {
                outcome.error = Some(format!(
                    "{BLOCKED_ERROR}{why}, and updating {} failed ({}). Chocolatey installs and updates nothing else \
                     here until they are back in step: fix or uninstall {}.",
                    fix.join(" and "),
                    outcome.error.as_deref().unwrap_or("Chocolatey failed"),
                    pairs.first().map_or("them", |p| p.package.as_str())
                ));
            }
            return finish(outcome, None, reboot);
        }
        updated.extend(fix);
        let retry: Vec<String> = refused
            .into_iter()
            .filter(|p| !updated.iter().any(|u| u.eq_ignore_ascii_case(p)))
            .collect();
        if retry.is_empty() {
            return finish(Outcome::success(), failed_besides, reboot);
        }
        ctx.reporter.line("");
        ctx.reporter.line(&format!("{AGAIN_LINE}{}", retry.join(", ")));
        cmd = again(&retry);
    }
    unreachable!("the last round returns")
}

pub async fn install(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareInstallPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Validate before Chocolatey itself might get installed for nothing.
    let probe = choco::install_command(
        permit,
        std::path::Path::new("choco.exe"),
        &payload.package,
        payload.version.as_deref(),
        payload.params.as_deref(),
    );
    if let Err(e) = probe {
        return JobResult::failed(format!("{e:#}"));
    }
    let choco = match ensure_choco(ctx, permit).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = prepare(ctx, permit, &choco).await {
        return r;
    }
    let install = |_: &[String]| {
        choco::install_command(
            permit,
            &choco,
            &payload.package,
            payload.version.as_deref(),
            payload.params.as_deref(),
        )
    };
    run_choco_in_step(ctx, permit, &choco, Some(&payload.package), install(&[]), install)
        .await
        .refresh(&[Section::Software])
}

pub async fn uninstall(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareUninstallPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let choco = match installed_choco() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = prepare(ctx, permit, &choco).await {
        return r;
    }
    // Read first: Chocolatey removes the folder.
    let app = match choco_apps::installed_folder(choco::folder_of(&choco), &payload.package) {
        Some(folder) => {
            let read = move || choco_apps::read_folder(&folder, choco_apps::architectures());
            match tokio::task::spawn_blocking(read).await {
                Ok(choco_apps::Found::App(app)) => Some(app.identity),
                _ => None,
            }
        }
        None => None,
    };
    let mut result = run_choco(ctx, choco::uninstall_command(permit, &choco, &payload.package)).await;
    if let Some(app) = app.filter(|_| result.outcome.status == JobStatus::Success) {
        // The package's own script removes a Windows app for the account it runs as, which never had it.
        ctx.reporter
            .line(&format!("Removing the Windows app {} for all users...", app.name));
        match choco_apps::remove_for_all_users(permit, &app).await {
            Ok(true) => ctx.reporter.line("Removed."),
            Ok(false) => ctx.reporter.line("It was not installed (any more)."),
            Err(e) => {
                result.outcome.status = JobStatus::Failed;
                result.outcome.error = Some(format!(
                    "the package is uninstalled, but its Windows app {} could not be removed for all users: {e:#}",
                    app.name
                ));
            }
        }
    }
    result.refresh(&[Section::Software])
}

pub async fn upgrade(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareUpgradePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let choco = match installed_choco() {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = prepare(ctx, permit, &choco).await {
        return r;
    }
    run_choco_in_step(
        ctx,
        permit,
        &choco,
        None,
        choco::upgrade_command(permit, &choco, &payload.packages, payload.all),
        |refused| choco::upgrade_command(permit, &choco, refused, false),
    )
    .await
    .refresh(&[Section::Software, Section::Patches])
}

/// A program named in a `software_replace` payload as people read it: "7-Zip 19.00 (x64 edition) 19.00.00.0".
fn program_label(p: &ProgramRef) -> String {
    match p.version.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => format!("{} {v}", p.name),
        None => p.name.clone(),
    }
}

/// Whether a payload's program names are ones the inventory could have reported (cleaned, at most 256 characters).
fn valid_program(p: &ProgramRef) -> bool {
    let clean = |s: &str| clean_text(s, 256, false) == s;
    !p.name.is_empty() && clean(&p.name) && p.version.as_deref().is_none_or(clean)
}

/// Whether a program is still listed for the whole machine (a per-user install of the same name does not count).
async fn machine_listed(program: &ProgramRef) -> bool {
    let (name, version) = (program.name.clone(), program.version.clone());
    tokio::task::spawn_blocking(move || uninstall::find(&name, version.as_deref()).iter().any(|e| !e.per_user))
        .await
        .unwrap_or(false)
}

/// Waits, at most five minutes, until a program whose uninstaller finished is no longer listed. Some uninstallers
/// start a copy of themselves and return at once; the package must not be installed while that copy still runs.
async fn wait_until_gone(ctx: &JobCtx, program: &ProgramRef) -> bool {
    for _ in 0..150 {
        if !machine_listed(program).await {
            return true;
        }
        if ctx.cancel.is_canceled() {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    !machine_listed(program).await
}

/// What happened to the programs a `software_replace` job removes.
#[derive(Default)]
struct Removals {
    removed: Vec<String>,
    gone: Vec<String>,
    failed: Vec<String>,
    reboot: bool,
}

/// `software_replace`: removes the named programs with their own uninstallers, then installs the package (or, when
/// it is installed already, installs it again with its dependencies, so files a removed program shared with it are
/// back). The package is installed even after a removal failed: a failed uninstaller may have taken files with it.
pub async fn replace(ctx: &JobCtx, permit: &SystemChange) -> JobResult {
    let payload: SoftwareReplacePayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let probe = choco::reinstall_command(permit, std::path::Path::new("choco.exe"), &payload.package);
    if let Err(e) = probe {
        return JobResult::failed(format!("{e:#}"));
    }
    if payload.remove.len() > MAX_REPLACE_PROGRAMS {
        return JobResult::failed(format!(
            "at most {MAX_REPLACE_PROGRAMS} programs can be removed at a time"
        ));
    }
    if let Some(bad) = payload.remove.iter().find(|p| !valid_program(p)) {
        return JobResult::failed(format!("not a program name the inventory reports: {:?}", bad.name));
    }
    // Chocolatey first: nothing is removed when the package could not be installed afterwards.
    let choco = match ensure_choco(ctx, permit).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match prepare(ctx, permit, &choco).await {
        Ok(None) => {}
        Ok(Some(problem)) => {
            return JobResult::failed(format!(
                "nothing was removed, because the package could not be installed afterwards: {problem}"
            ))
        }
        Err(r) => return r,
    }
    #[cfg(windows)]
    let system_dir = crate::platform::win::system_dir();
    #[cfg(not(windows))]
    let system_dir = PathBuf::from(r"C:\Windows\System32");

    let mut done = Removals::default();
    for program in &payload.remove {
        let label = program_label(program);
        let (name, version) = (program.name.clone(), program.version.clone());
        let entries = tokio::task::spawn_blocking(move || uninstall::find(&name, version.as_deref()))
            .await
            .unwrap_or_default();
        if entries.is_empty() {
            ctx.reporter.line(&format!("{label} is not installed (any more)."));
            done.gone.push(label);
            continue;
        }
        let (mut ran, mut failed, mut orphan) = (false, false, false);
        for entry in entries {
            let cmd = uninstall::plan(&entry)
                .and_then(|plan| uninstall::command(&plan, &system_dir, crate::platform::trusted_program_path));
            let cmd = match cmd {
                Ok(c) => c,
                Err(why) => {
                    ctx.reporter.line(&format!("{label} is not removed: {why}."));
                    done.failed.push(format!("{label}: {why}"));
                    failed = true;
                    continue;
                }
            };
            ctx.reporter.line(&format!("Removing {label}..."));
            match ctx.run_process(cmd).await {
                Ok(Ended::Exited(0)) => ran = true,
                Ok(Ended::Exited(code)) if uninstall::RESTART_CODES.contains(&code) => {
                    ran = true;
                    done.reboot = true;
                }
                Ok(Ended::Exited(uninstall::UNKNOWN_PRODUCT)) => orphan = true,
                Ok(Ended::Canceled) => return JobResult::done(Outcome::from_ended(Ended::Canceled)),
                Ok(Ended::TimedOut) => {
                    return JobResult::done(Outcome::from_ended(Ended::TimedOut)).refresh(&[Section::Software])
                }
                Ok(Ended::Exited(code)) => {
                    ctx.reporter
                        .line(&format!("Removing {label} ended with exit code {code}."));
                    done.failed
                        .push(format!("{label}: its uninstaller ended with exit code {code}"));
                    failed = true;
                }
                Err(e) => {
                    done.failed
                        .push(format!("{label}: could not start its uninstaller: {e}"));
                    failed = true;
                }
            }
        }
        if orphan && !ran && !failed {
            ctx.reporter.line(&format!(
                "Windows Installer no longer knows {label}: only its entry in the list of installed programs is left."
            ));
            done.gone.push(label.clone());
        }
        if ran && !failed {
            if wait_until_gone(ctx, program).await {
                done.removed.push(label);
            } else if ctx.cancel.is_canceled() {
                return JobResult::done(Outcome::from_ended(Ended::Canceled)).refresh(&[Section::Software]);
            } else {
                ctx.reporter.line(&format!(
                    "{label} is still listed five minutes after its uninstaller finished."
                ));
                done.failed
                    .push(format!("{label}: still listed after its uninstaller finished"));
            }
        }
    }

    ctx.reporter.line(&format!(
        "{} {} with Chocolatey...",
        if payload.force {
            "Installing again:"
        } else {
            "Installing"
        },
        payload.package
    ));
    let install = |_: &[String]| {
        if payload.force {
            choco::reinstall_command(permit, &choco, &payload.package)
        } else {
            choco::install_command(permit, &choco, &payload.package, None, None)
        }
    };
    let installed = run_choco_in_step(ctx, permit, &choco, Some(&payload.package), install(&[]), install).await;
    let mut outcome = installed.outcome;
    let reboot = done.reboot
        || outcome
            .result
            .as_ref()
            .and_then(|r| r.get("reboot_required"))
            .and_then(|v| v.as_bool())
            == Some(true);
    if outcome.status == JobStatus::Success && !done.failed.is_empty() {
        outcome.status = JobStatus::Failed;
        outcome.error = Some(format!("not removed: {}", done.failed.join("; ")));
    } else if outcome.status != JobStatus::Success {
        let why = outcome.error.take().unwrap_or_else(|| "Chocolatey failed".to_string());
        let mut error = format!("installing {} failed ({why})", payload.package);
        if !done.removed.is_empty() {
            error.push_str(&format!("; removed before that: {}", done.removed.join(", ")));
        }
        if !done.failed.is_empty() {
            error.push_str(&format!("; not removed: {}", done.failed.join("; ")));
        }
        outcome.error = Some(error);
    }
    outcome.result = Some(json!({
        "removed": done.removed,
        "not_installed": done.gone,
        "failed": done.failed,
        "reboot_required": reboot,
    }));
    JobResult::done(outcome).refresh(&[Section::Software, Section::Patches])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_that_failed_at_the_proxy_says_so() {
        let policy = json!({"chocolatey": {"proxy": {"address": "10.0.0.5", "port": 8080}}});
        let policy = kajigger_common::policy::PolicyConfig::from_value(&policy).expect("policy");
        let proxy = choco_proxy::Proxy::of(&policy);
        const WHY: &str = "Chocolatey could not reach the proxy 10.0.0.5:8080, set in this device's policy";
        // What Chocolatey 2.6.0 prints for an upgrade then. It ends with exit code 0, and nothing is updated.
        let refused = "No connection could be made because the target machine actively refused it 10.0.0.5:8080\r\nplainprobe was not found with the source(s) listed.\r\nChocolatey upgraded 0/1 packages.\r\n";
        let run = |code: i32, proxy: Option<&choco_proxy::Proxy>, output: &str| {
            with_proxy_problem(choco_outcome(Ended::Exited(code)), proxy, output)
        };

        let upgrade = run(0, proxy.as_ref(), refused);
        assert_eq!(upgrade.status, JobStatus::Failed);
        assert_eq!(upgrade.error.as_deref(), Some(WHY));
        let install = run(1, proxy.as_ref(), refused);
        assert_eq!(install.status, JobStatus::Failed);
        assert_eq!(install.error, Some(format!("{WHY} (exit code 1)")));

        // Without a proxy, and for a run that did its work, everything stays as it was.
        assert_eq!(run(0, None, refused).status, JobStatus::Success);
        assert_eq!(run(1, None, refused).error.as_deref(), Some("exit code 1"));
        let other_feed = refused.lines().next().unwrap_or_default();
        assert_eq!(run(0, proxy.as_ref(), other_feed).status, JobStatus::Success);
        assert_eq!(run(1, proxy.as_ref(), "Failures\r\n").error.as_deref(), Some("exit code 1"));
        let canceled = with_proxy_problem(choco_outcome(Ended::Canceled), proxy.as_ref(), refused);
        assert_eq!(canceled.status, JobStatus::Canceled);
    }

    #[test]
    fn restart_codes_count_as_success() {
        let o = choco_outcome(Ended::Exited(3010));
        assert_eq!(o.status, JobStatus::Success);
        assert_eq!(o.exit_code, Some(3010));
        assert_eq!(o.result, Some(json!({"reboot_required": true})));
        assert_eq!(choco_outcome(Ended::Exited(1641)).status, JobStatus::Success);
        assert_eq!(choco_outcome(Ended::Exited(0)).status, JobStatus::Success);
        assert_eq!(choco_outcome(Ended::Exited(1)).status, JobStatus::Failed);
        assert_eq!(choco_outcome(Ended::TimedOut).status, JobStatus::Timeout);
    }

    #[test]
    fn repairs_update_both_packages_of_each_pair_once() {
        let pair = |package: &str, dependency: &str| choco::OutOfStep {
            package: package.into(),
            version: "1.0".into(),
            dependency: dependency.into(),
            requirement: "= 1.0".into(),
            found: "0.9".into(),
        };
        let pairs = [
            pair("crystaldiskinfo", "crystaldiskinfo.portable"),
            pair("imageglass", "dotnet"),
            pair("dotnetapp", "DotNet"),
        ];
        assert_eq!(
            repair_packages(&pairs, &[]),
            [
                "crystaldiskinfo",
                "crystaldiskinfo.portable",
                "imageglass",
                "dotnet",
                "dotnetapp"
            ]
        );
        // Packages a repair of this job already updated are not updated again.
        assert_eq!(
            repair_packages(&pairs, &["CrystalDiskInfo".into(), "crystaldiskinfo.portable".into()]),
            ["imageglass", "dotnet", "dotnetapp"]
        );
    }

    #[test]
    fn app_problems_become_the_error() {
        let failure = |package: &str| choco::Failure {
            package: package.into(),
            out_of_step: false,
        };
        let run = || choco_outcome(Ended::Exited(1));
        let first = run().error.expect("an error");
        let problems = ["imageglass: Windows did not install its app for all users: no".to_string()];
        let alone = with_problems(run(), &[failure("ImageGlass")], &problems);
        assert_eq!(alone.status, JobStatus::Failed);
        assert_eq!(alone.error.as_deref(), Some(problems[0].as_str()));
        // Another package failed on its own: Chocolatey's error stays in front.
        let both = with_problems(run(), &[failure("imageglass"), failure("zoom")], &problems);
        assert_eq!(both.error, Some(format!("{first}; {}", problems[0])));
        // The app is in place and only the old program stayed: still a failure to look at.
        let old = with_problems(Outcome::success(), &[], &problems);
        assert_eq!(old.status, JobStatus::Failed);
        assert_eq!(old.error.as_deref(), Some(problems[0].as_str()));
    }

    #[test]
    fn replace_names_programs_as_listed() {
        let p = |name: &str, version: Option<&str>| ProgramRef {
            name: name.into(),
            version: version.map(Into::into),
        };
        assert_eq!(
            program_label(&p("7-Zip 19.00 (x64 edition)", Some("19.00.00.0"))),
            "7-Zip 19.00 (x64 edition) 19.00.00.0"
        );
        assert_eq!(program_label(&p("Foo", None)), "Foo");
        assert!(valid_program(&p("7-Zip 19.00 (x64 edition)", Some("19.00.00.0"))));
        assert!(!valid_program(&p("", None)));
        assert!(!valid_program(&p("Foo\nBar", None)));
        assert!(!valid_program(&p(&"x".repeat(300), None)));
    }
}
