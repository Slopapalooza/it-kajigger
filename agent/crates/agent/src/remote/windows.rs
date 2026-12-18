//! The module on a real Windows machine.
//!
//! The installed program is a GUI program: its command-line switches write
//! to standard output only when the caller supplies a pipe, which
//! [`crate::proc::capture`] does. Every call names the program by its full
//! path, passes each value as its own argument, shows no window, and is
//! stopped after a time limit. The command line is never logged; what is
//! logged is the switch's printable form, which leaves the password out.
//!
//! The time limit matters: started with an argument it does not know, the
//! program opens its whole user interface, invisibly when the caller is a
//! service, and never ends. Every child therefore runs in a job object, and
//! when its time is up the whole process tree is ended (`proc::run`). The
//! setup file hands its work to a program it unpacks; anything still running
//! from that folder afterward is ended when the folder is cleaned up.

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::BoxFuture;
use kajigger_common::paths::remote::{
    installed_exe, module_data_dir, setup_unpack_dir, EXE, SERVICE_DISPLAY_NAME, SERVICE_NAME,
};
use kajigger_common::protocol::RemoteServiceState;
use kajigger_common::validate::clean_text;
use windows_service::service::{
    ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::runner::{ModuleRunner, Switch};
use crate::platform;
use crate::proc::{self, Command};
use crate::safety::SystemChange;

/// Time limit for one switch.
const SWITCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Time limit for the setup file.
const SETUP_TIMEOUT: Duration = Duration::from_secs(300);
/// Time limit for the module's own uninstaller.
const UNINSTALL_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the service may take to report that it is running.
const SERVICE_START_TIMEOUT: Duration = Duration::from_secs(30);
/// The switches print one line; a failing installer prints one message.
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Arguments of the setup file: install without questions, without the remote printer, and without firewall rules.
/// Sessions need no rule (see [`REMOVE_FIREWALL_RULES_SCRIPT`]); the installer saves the choice for its own upgrades.
pub const SETUP_ARGS: [&str; 3] = ["--silent-install", "printer=0", "FIREWALLRULES=0"];
/// The name the module's installer gives the firewall rules it adds (`<app name> Service`, inbound and outbound).
pub const FIREWALL_RULE_NAME: &str = "ITKJ-Remote Service";
/// Time limit for removing those rules.
const FIREWALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Deletes the rules a module installer added for the installed program: those named `KJ_FW_RULE_NAME` in the local
/// store whose program is `KJ_FW_PROGRAM`, and no others (a rule an administrator made under the same name for
/// something else, or one from Group Policy, stays). Every session is started by the device (a TCP punch it makes
/// outward) or goes through the relay, so nothing has to reach the module from outside; the inbound rule only let
/// anyone on any network the device joins reach its direct-connection listener (review pass 2, F1).
const REMOVE_FIREWALL_RULES_SCRIPT: &str = r#"
$name = $env:KJ_FW_RULE_NAME
$program = $env:KJ_FW_PROGRAM
$mine = @(Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $name -ErrorAction SilentlyContinue |
    Where-Object { [string]($_ | Get-NetFirewallApplicationFilter).Program -ieq $program })
if ($mine.Count -gt 0) { $mine | Remove-NetFirewallRule }
@{ removed = $mine.Count } | ConvertTo-Json -Compress
"#;
/// The service's command line is `"<installed exe>" --service`.
pub const SERVICE_ARGUMENT: &str = "--service";
pub const UNINSTALL_ARGUMENT: &str = "--uninstall";

pub struct WindowsRunner {
    exe: PathBuf,
}

impl WindowsRunner {
    pub fn new() -> WindowsRunner {
        WindowsRunner { exe: installed_exe() }
    }
}

/// The module only obeys callers it counts as administrators: LocalSystem
/// (the agent's service) or an elevated process (`itkj-agent uninstall`).
fn require_rights() -> Result<(), String> {
    if platform::is_system() || platform::is_elevated() {
        Ok(())
    } else {
        Err("the agent is not running as LocalSystem or as an administrator".to_string())
    }
}

/// The installed program, when only SYSTEM and administrators can change it or add files beside it. The agent runs
/// it as SYSTEM and registers it as a LocalSystem service; a copy that was on the device before the agent (installed
/// some other way) may sit in a folder with looser rules, and then anyone who can write there would run as SYSTEM.
fn trusted_exe(exe: &Path) -> Result<PathBuf, String> {
    platform::trusted_program_path(exe).map_err(|e| format!("ITKJ Remote's program is not used: {e}"))
}

/// Whether `path` is inside `folder`, compared the way Windows compares file names (without regard to case).
fn is_inside(path: &Path, folder: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    lower(path).starts_with(lower(folder))
}

/// Runs a program to its end and returns its standard output. `stdin` is written to its standard input (which is
/// otherwise the null device).
async fn run_captured(
    program: &Path,
    args: &[String],
    stdin: Option<Vec<u8>>,
    timeout: Duration,
    what: &str,
) -> Result<String, String> {
    let mut command = Command::new(program).args(args.iter().cloned());
    if let Some(bytes) = stdin {
        command = command.stdin(bytes);
    }
    let captured = proc::capture(command, timeout, MAX_OUTPUT_BYTES)
        .await
        .map_err(|e| format!("{what} could not be started: {e}"))?;
    match captured.exit_code {
        Some(_) => Ok(captured.stdout_text()),
        None => Err(format!(
            "{what} did not finish within {} seconds and was stopped",
            timeout.as_secs()
        )),
    }
}

/// Ends every process that runs from `folder` and deletes the folder. A
/// setup program that never ended would otherwise stay for good, and its
/// files could not be deleted while it runs.
fn remove_unpacked(folder: &Path) -> Result<(), String> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    if !folder.exists() {
        return Ok(());
    }
    let mut last_error = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(2));
        }
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        for process in system.processes().values() {
            if process.exe().is_some_and(|exe| is_inside(exe, folder)) {
                log::warn!(
                    target: "remote",
                    "ending a process the ITKJ Remote setup file left running ({})",
                    process.pid().as_u32()
                );
                // Checked again on the handle that ends it: the PID may have been reused since the listing.
                let _ = platform::kill_process_if(process.pid().as_u32(), |exe| is_inside(exe, folder));
            }
        }
        match std::fs::remove_dir_all(folder) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last_error = format!("{}: {e}", folder.display()),
        }
    }
    Err(last_error)
}

fn query_service() -> RemoteServiceState {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return RemoteServiceState::Missing;
    };
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => match service.query_status() {
            Ok(status) if status.current_state == ServiceState::Running => RemoteServiceState::Running,
            _ => RemoteServiceState::Stopped,
        },
        Err(_) => RemoteServiceState::Missing,
    }
}

/// Creates the service when it is missing (automatic start, LocalSystem,
/// `"<installed exe>" --service`) and starts it. Returns true when it was created.
fn ensure_service(exe: &Path) -> Result<bool, String> {
    if !exe.is_file() {
        return Err("the program is not installed".to_string());
    }
    trusted_exe(exe)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("could not open the service manager: {e}"))?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START;
    let (service, created) = match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => (service, false),
        Err(_) => {
            let info = ServiceInfo {
                name: SERVICE_NAME.into(),
                display_name: SERVICE_DISPLAY_NAME.into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe.to_path_buf(),
                launch_arguments: vec![SERVICE_ARGUMENT.into()],
                dependencies: vec![],
                // LocalSystem.
                account_name: None,
                account_password: None,
            };
            let service = manager
                .create_service(&info, access)
                .map_err(|e| format!("could not create the service: {e}"))?;
            (service, true)
        }
    };
    let state = || {
        service
            .query_status()
            .map(|s| s.current_state)
            .map_err(|e| format!("could not query the service: {e}"))
    };
    if state()? != ServiceState::Running {
        // An error here usually means it is already starting.
        let started = service.start::<&str>(&[]);
        let deadline = std::time::Instant::now() + SERVICE_START_TIMEOUT;
        loop {
            if state()? == ServiceState::Running {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(match started {
                    Err(e) => format!("could not start the service: {e}"),
                    Ok(()) => "the service did not start in time".to_string(),
                });
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    Ok(created)
}

impl ModuleRunner for WindowsRunner {
    fn is_installed(&self) -> bool {
        self.exe.is_file()
    }

    fn installed_fingerprint(&self) -> Option<String> {
        platform::win::file_identity(&self.exe).ok()
    }

    fn service_state(&self) -> RemoteServiceState {
        query_service()
    }

    fn user_signed_in(&self) -> bool {
        platform::win::interactive_session().is_some()
    }

    fn run_switch<'a>(
        &'a self,
        _permit: &'a SystemChange,
        switch: &'a Switch,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            require_rights()?;
            let exe = trusted_exe(&self.exe)?;
            log::debug!(target: "remote", "running {EXE} {switch}");
            run_captured(
                &exe,
                &switch.args(),
                switch.stdin(),
                SWITCH_TIMEOUT,
                &format!("{EXE} {}", switch.name()),
            )
            .await
        })
    }

    fn run_setup<'a>(&'a self, _permit: &'a SystemChange, setup: &'a Path) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            require_rights()?;
            log::info!(target: "remote", "running the ITKJ Remote installer ({})", SETUP_ARGS.join(" "));
            let args: Vec<String> = SETUP_ARGS.iter().map(|a| a.to_string()).collect();
            let output = run_captured(setup, &args, None, SETUP_TIMEOUT, "the ITKJ Remote installer").await?;
            Ok(clean_text(&output, 2000, true))
        })
    }

    fn remove_firewall_rules<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<u32, String>> {
        Box::pin(async move {
            require_rights()?;
            #[derive(serde::Deserialize)]
            struct Report {
                removed: u32,
            }
            let program = self.exe.to_string_lossy().into_owned();
            let report: Report = crate::ps::run_json(
                REMOVE_FIREWALL_RULES_SCRIPT,
                &[("KJ_FW_RULE_NAME", FIREWALL_RULE_NAME.to_string()), ("KJ_FW_PROGRAM", program)],
                FIREWALL_TIMEOUT,
            )
            .await
            .map_err(|e| format!("{e:#}"))?;
            Ok(report.removed)
        })
    }

    fn remove_setup_leftovers<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            let Some(folder) = setup_unpack_dir() else {
                return Err("this account has no local application data folder".to_string());
            };
            tokio::task::spawn_blocking(move || remove_unpacked(&folder))
                .await
                .map_err(|e| format!("the cleanup task failed: {e}"))?
        })
    }

    fn remove_module_data<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            if self.exe.is_file() || query_service() != RemoteServiceState::Missing {
                return Err("the module is still installed".to_string());
            }
            let folder = module_data_dir();
            tokio::task::spawn_blocking(move || match std::fs::remove_dir_all(&folder) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("{}: {e}", folder.display())),
            })
            .await
            .map_err(|e| format!("the cleanup task failed: {e}"))?
        })
    }

    fn ensure_service<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            require_rights()?;
            let exe = self.exe.clone();
            tokio::task::spawn_blocking(move || ensure_service(&exe))
                .await
                .map_err(|e| format!("the service task failed: {e}"))?
        })
    }

    fn uninstall<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            let exe = trusted_exe(&self.exe)?;
            log::info!(target: "remote", "running {EXE} {UNINSTALL_ARGUMENT}");
            run_captured(
                &exe,
                &[UNINSTALL_ARGUMENT.to_string()],
                None,
                UNINSTALL_TIMEOUT,
                &format!("{EXE} {UNINSTALL_ARGUMENT}"),
            )
            .await
            .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;
    use crate::safety::SafeMode;

    /// The helper used for every call: output arrives through a pipe and a
    /// program that takes too long is stopped. Uses `cmd.exe`, which changes nothing.
    /// Review pass 2, F1: the installer adds no firewall rule, and the agent removes only the module's own.
    #[test]
    fn the_installer_adds_no_firewall_rules_and_only_the_modules_rules_are_removed() {
        assert_eq!(SETUP_ARGS, ["--silent-install", "printer=0", "FIREWALLRULES=0"]);
        // The installer names its rules `<app name> Service` (the module's upstream installer script).
        assert_eq!(FIREWALL_RULE_NAME, format!("{} Service", kajigger_common::paths::remote::APP_NAME));
        // Values reach the script as data, and it removes rules for the installed program from the local store only.
        assert!(REMOVE_FIREWALL_RULES_SCRIPT.contains("-DisplayName $name"));
        assert!(REMOVE_FIREWALL_RULES_SCRIPT.contains("-PolicyStore PersistentStore"));
        assert!(REMOVE_FIREWALL_RULES_SCRIPT.contains("-ieq $program"));
    }

    #[tokio::test]
    async fn output_is_captured_and_slow_programs_are_stopped() {
        let cmd = platform::system_program("cmd.exe");
        let args = |tail: &str| -> Vec<String> { ["/d", "/c", tail].iter().map(|s| s.to_string()).collect() };
        let out = run_captured(&cmd, &args("echo 123456789"), None, Duration::from_secs(30), "test")
            .await
            .expect("run");
        assert_eq!(super::super::parse::parse_id(&out).as_deref(), Ok("123456789"));

        // What --password-stdin relies on: the line written to standard input reaches the program.
        let out = run_captured(
            &cmd,
            &args("set /p line= & call echo got %line%"),
            Some(b"Pw-from-stdin\n".to_vec()),
            Duration::from_secs(30),
            "test",
        )
        .await
        .expect("run with stdin");
        assert!(out.contains("got Pw-from-stdin"), "{out}");

        let err = run_captured(
            &cmd,
            &args("ping -n 30 127.0.0.1 >nul"),
            None,
            Duration::from_secs(1),
            "ITKJ-Remote.exe --get-id",
        )
        .await
        .expect_err("timeout");
        assert_eq!(
            err,
            "ITKJ-Remote.exe --get-id did not finish within 1 seconds and was stopped"
        );

        let err = run_captured(
            Path::new(r"C:\definitely\not\here\ITKJ-Remote.exe"),
            &[],
            None,
            Duration::from_secs(5),
            "ITKJ-Remote.exe --get-id",
        )
        .await
        .expect_err("missing");
        assert!(
            err.starts_with("ITKJ-Remote.exe --get-id could not be started"),
            "{err}"
        );
    }

    /// Without administrative rights (which is how the tests run) the runner
    /// starts nothing, and its errors never repeat an argument.
    #[tokio::test]
    async fn an_unprivileged_agent_starts_nothing() {
        if platform::is_system() || platform::is_elevated() {
            return;
        }
        let permit = SafeMode::new(false).authorize("test").expect("permit");
        let runner = WindowsRunner {
            exe: PathBuf::from(r"C:\definitely\not\here\ITKJ-Remote.exe"),
        };
        assert!(!runner.is_installed());
        assert_eq!(runner.installed_fingerprint(), None);
        let secret = Switch::SetPassword(Secret::new("pw-that-must-not-leak"));
        let err = runner.run_switch(&permit, &secret).await.expect_err("refused");
        assert!(err.contains("not running as LocalSystem"), "{err}");
        assert!(!err.contains("pw-that-must-not-leak"));
        assert!(runner.run_setup(&permit, Path::new("x.exe")).await.is_err());
        assert!(runner.ensure_service(&permit).await.is_err());
        assert!(runner.uninstall(&permit).await.is_err());
    }

    #[test]
    fn leftovers_are_found_whatever_the_case() {
        let folder = Path::new(r"C:\Windows\System32\config\systemprofile\AppData\Local\itkj-remote");
        assert!(is_inside(
            Path::new(r"C:\WINDOWS\system32\config\systemprofile\AppData\Local\itkj-remote\ITKJ-Remote.exe"),
            folder
        ));
        assert!(!is_inside(
            Path::new(r"C:\Windows\System32\config\systemprofile\AppData\Local\itkj-remote-other\x.exe"),
            folder
        ));
        assert!(!is_inside(
            Path::new(r"C:\Program Files\ITKJ-Remote\ITKJ-Remote.exe"),
            folder
        ));
    }

    #[test]
    fn only_a_program_administrators_control_is_run() {
        // A program in a folder this (unprivileged) test account owns is refused.
        let dir = std::env::temp_dir().join(format!("kajigger-remote-exe-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let planted = dir.join(EXE);
        std::fs::write(&planted, b"MZ").expect("write");
        assert!(trusted_exe(&planted).unwrap_err().contains("not used"));
        let _ = std::fs::remove_dir_all(&dir);
        // A program Windows ships, in a folder only administrators change, is accepted.
        assert!(trusted_exe(&platform::system_program("cmd.exe")).is_ok());
    }

    #[test]
    fn a_file_is_recognized_until_it_is_replaced() {
        let dir = std::env::temp_dir().join(format!("kajigger-remote-id-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("program.exe");
        std::fs::write(&file, b"version 1").expect("write");
        let first = platform::win::file_identity(&file).expect("identity");
        assert_eq!(platform::win::file_identity(&file).expect("again"), first);
        // Same name, same size: still a different file.
        std::fs::remove_file(&file).expect("remove");
        std::fs::write(dir.join("other"), b"x").expect("write");
        std::fs::write(&file, b"version 2").expect("write");
        assert_ne!(platform::win::file_identity(&file).expect("identity"), first);
        assert!(platform::win::file_identity(&dir.join("missing.exe")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
