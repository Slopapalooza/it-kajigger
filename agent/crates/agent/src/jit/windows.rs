//! The JIT module on a real Windows machine: its program folder, its installer, its services, and the agent pipe.
//!
//! The broker program is run as SYSTEM, so it is only run from a folder that nobody but SYSTEM, Administrators, and
//! TrustedInstaller can change, by its full path, with each argument passed on its own, and stopped after a time
//! limit (the whole process tree, `proc::run`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::BoxFuture;
use kajigger_common::protocol::JitServiceState;
use kajigger_common::validate::clean_text;
use kajigger_jit_common::consts::{
    BACKSTOP_TASK, BROKER_EXE, BROKER_SERVICE, CONTEXT_VERB, CREDPROV_CLSID, CREDPROV_DLL, ELEVPROV_CLSID,
    ELEVPROV_DLL, PIPE_AGENT, SUPERVISOR_SERVICE, UI_EXE,
};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::host::{place_files, sha256_file, Component, ModuleHost, Setup, Staged};
use crate::platform::{self, DirAcl};
use crate::proc::{self, Command};
use crate::safety::SystemChange;

/// Time limit for `install` and `uninstall`: the broker waits up to 30 minutes for active leases to close
/// (`docs/jit-admin.md` 4.1), and then needs a little longer for its own work.
const BROKER_TIMEOUT: Duration = Duration::from_secs(40 * 60);
/// What is kept of the broker's output for an error message.
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const ERROR_CHARS: usize = 1000;

/// Where Windows lists Credential Providers (`docs/jit-admin.md` section 2), the elevation provider among them.
const CREDENTIAL_PROVIDERS_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers";
/// The per-session user interface's autostart value (written by the broker's installer).
const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "ITKJJitUI";
/// Where the context menu verb is registered.
const VERB_PARENTS: [&str; 2] = [r"SOFTWARE\Classes\exefile\shell", r"SOFTWARE\Classes\Msi.Package\shell"];

fn hklm_key(path: &str) -> Option<winreg::RegKey> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .ok()
}

/// Where Windows finds the Credential Provider's and the elevation provider's DLLs.
const CLSID_KEY: &str = r"SOFTWARE\Classes\CLSID";
/// The broker's install state: values `Version`, `QrLogin`, `NativeUac`, and `NativeUacReady` (`docs/jit-admin.md`
/// section 2).
const PRODUCT_KEY: &str = r"SOFTWARE\ITKJ\JIT";

fn hklm_text(path: &str, value: &str) -> Option<String> {
    hklm_key(path)?.get_value::<String, _>(value).ok()
}

/// Whether a registry path value names `expected` (quotes allowed around it), compared as the same file on disk
/// when both exist and otherwise as text, ignoring case.
fn names_file(value: &str, expected: &Path) -> bool {
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    if value.contains('"') || !Path::new(value).is_absolute() {
        return false;
    }
    match (std::fs::canonicalize(value), std::fs::canonicalize(expected)) {
        (Ok(a), Ok(b)) => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => value.eq_ignore_ascii_case(&expected.to_string_lossy()),
    }
}

/// Whether a command line is `"<expected>"<rest>`, as the broker's installer writes it.
fn runs_program(command: &str, expected: &Path, rest: &str) -> bool {
    let Some(quoted) = command.strip_prefix('"') else {
        return false;
    };
    let Some(end) = quoted.find('"') else {
        return false;
    };
    quoted[end + 1..] == *rest && names_file(&quoted[..end], expected)
}

/// Whether this computer is a domain controller, where the broker never registers the Credential Provider;
/// `None` when it cannot be told.
fn is_domain_controller() -> Option<bool> {
    let kind = hklm_text(r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType")?;
    if kind.eq_ignore_ascii_case("LanmanNt") {
        Some(true)
    } else if kind.eq_ignore_ascii_case("WinNT") || kind.eq_ignore_ascii_case("ServerNT") {
        Some(false)
    } else {
        None
    }
}

/// Whether a scheduled task is registered, as Task Scheduler itself answers (`schtasks /Query /TN`); `None` when it
/// could not be asked. Not by the file under `%SystemRoot%\System32\Tasks`: users may add files in that folder, so a
/// planted file would make a missing task look present (B-31).
fn task_exists(name: &str) -> Option<bool> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new(platform::win::system_dir().join("schtasks.exe"))
        .args(["/Query", "/TN", name])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .ok()?;
    Some(output.success())
}

pub struct WindowsHost {
    dir: PathBuf,
}

impl WindowsHost {
    pub fn new() -> WindowsHost {
        WindowsHost {
            dir: kajigger_common::paths::jit::program_dir(),
        }
    }
}

/// The module's programs only obey callers running as LocalSystem or elevated.
fn require_rights() -> Result<(), String> {
    if platform::is_system() || platform::is_elevated() {
        Ok(())
    } else {
        Err("the agent is not running as LocalSystem or as an administrator".to_string())
    }
}

/// The process ID of a running service, or `None` when it is missing, stopped, or cannot be asked.
fn service_pid(name: &str) -> Option<u32> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let status = manager
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .ok()?
        .query_status()
        .ok()?;
    if status.current_state == ServiceState::Running {
        status.process_id.filter(|pid| *pid != 0)
    } else {
        None
    }
}

fn query_service(name: &str) -> JitServiceState {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return JitServiceState::Missing;
    };
    match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
        Ok(service) => match service.query_status() {
            Ok(status) if status.current_state == ServiceState::Running => JitServiceState::Running,
            _ => JitServiceState::Stopped,
        },
        Err(_) => JitServiceState::Missing,
    }
}

/// The last lines of what the broker printed, cleaned for a report.
fn last_words(output: &str) -> String {
    let cleaned = clean_text(output.trim(), usize::MAX, false);
    let chars: Vec<char> = cleaned.chars().collect();
    let start = chars.len().saturating_sub(ERROR_CHARS);
    chars[start..].iter().collect::<String>().trim().to_string()
}

/// SYSTEM's SID: with [`platform::grant_file_to_sid`] it gives a file rules for SYSTEM and Administrators only.
const SID_SYSTEM: &str = "S-1-5-18";
/// LocalService's SID: with [`platform::grant_file_to_sid`] it adds read and execute for LocalService to those rules.
const SID_LOCAL_SERVICE: &str = "S-1-5-19";

/// The SID [`seal`] names for a component's file beside SYSTEM and Administrators; `None` leaves the folder's rules.
///
/// The two provider DLLs get rules for SYSTEM and Administrators only (security review F2): only `LogonUI.exe` and
/// `consent.exe` load them, both as SYSTEM, so a user can neither hold one open to stop an update nor load it into a
/// program of their own that shows a credential dialog. The broker program is closed to users too (B-30), so a user
/// cannot hold it open to stop every module update: SYSTEM runs it (its services, the backstop task, its helpers,
/// whose tokens keep the user SYSTEM) and administrators by hand. LocalService may read and run it as well: the
/// native route's process watch proves itself with a canary, the broker program created by a thread acting as
/// LocalService, and Windows opens the image as that thread's user. Without that entry every canary fails with
/// "Access is denied" and every request from a Windows prompt is refused. The broker's own `install` and `repair` set
/// the same rules (`SDDL_BROKER_FILE` in its `sys/fs.rs`): change both together. The UI keeps the folder's rules:
/// users run it.
fn sealed_for(component: Component) -> Option<&'static str> {
    match component {
        Component::CredProv | Component::ElevProv => Some(SID_SYSTEM),
        Component::Broker => Some(SID_LOCAL_SERVICE),
        Component::Ui => None,
    }
}

fn seal(component: Component, path: &Path) -> std::io::Result<()> {
    match sealed_for(component) {
        Some(sid) => platform::grant_file_to_sid(path, sid, false),
        None => Ok(()),
    }
}

impl ModuleHost for WindowsHost {
    fn is_installed(&self) -> bool {
        self.dir.join(BROKER_EXE).is_file()
    }

    fn program_dir_exists(&self) -> bool {
        self.dir.is_dir()
    }

    fn file_sha256(&self, component: Component) -> Option<String> {
        sha256_file(&self.dir.join(component.file_name())).ok()
    }

    fn broker_state(&self) -> JitServiceState {
        query_service(BROKER_SERVICE)
    }

    fn supervisor_state(&self) -> JitServiceState {
        query_service(SUPERVISOR_SERVICE)
    }

    fn credential_provider_registered(&self) -> bool {
        hklm_key(&format!(r"{CREDENTIAL_PROVIDERS_KEY}\{CREDPROV_CLSID}")).is_some()
    }

    fn elevation_provider_registered(&self) -> bool {
        hklm_key(&format!(r"{CREDENTIAL_PROVIDERS_KEY}\{ELEVPROV_CLSID}")).is_some()
    }

    fn leftovers(&self) -> Vec<&'static str> {
        let mut left = Vec::new();
        if query_service(BROKER_SERVICE) != JitServiceState::Missing {
            left.push("the ITKJJitBroker service");
        }
        if query_service(SUPERVISOR_SERVICE) != JitServiceState::Missing {
            left.push("the ITKJJitSupervisor service");
        }
        if self.credential_provider_registered() {
            left.push("the Credential Provider registration");
        }
        if self.elevation_provider_registered() {
            left.push("the elevation provider registration");
        }
        if hklm_key(RUN_KEY).is_some_and(|k| k.get_raw_value(RUN_VALUE).is_ok()) {
            left.push("the user interface's Run entry");
        }
        if VERB_PARENTS
            .iter()
            .any(|parent| hklm_key(&format!(r"{parent}\{CONTEXT_VERB}")).is_some())
        {
            left.push("the context menu entries");
        }
        // A task that cannot be asked about counts as remaining: removal is not confirmed.
        if task_exists(BACKSTOP_TASK) != Some(false) {
            left.push(r"the backstop task \ITKJ\JIT cleanup");
        }
        left
    }

    fn install_gaps(&self, setup: Setup) -> Vec<&'static str> {
        let qr_login = setup.qr_login;
        let ui = self.dir.join(UI_EXE);
        let mut gaps = Vec::new();
        if !hklm_text(RUN_KEY, RUN_VALUE).is_some_and(|v| runs_program(&v, &ui, "")) {
            gaps.push("the user interface's Run entry is missing or changed");
        }
        let verbs_ok = VERB_PARENTS.iter().all(|parent| {
            hklm_text(&format!(r"{parent}\{CONTEXT_VERB}\command"), "")
                .is_some_and(|v| runs_program(&v, &ui, r#" request "%1""#))
        });
        if !verbs_ok {
            gaps.push("the context menu entries are missing or changed");
        }
        if task_exists(BACKSTOP_TASK) != Some(true) {
            gaps.push(r"the backstop task \ITKJ\JIT cleanup is missing");
        }
        // On a domain controller the broker never registers the Credential Provider; when that cannot be told,
        // either answer is accepted.
        let expected = match is_domain_controller() {
            Some(dc) => Some(qr_login && !dc),
            None if !qr_login => Some(false),
            None => None,
        };
        let state_version = hklm_text(PRODUCT_KEY, "Version");
        let state_qr = hklm_key(PRODUCT_KEY).and_then(|k| k.get_value::<u32, _>("QrLogin").ok());
        let state_ok = state_version.is_some_and(|v| !v.trim().is_empty())
            && expected.is_none_or(|want| (state_qr.unwrap_or(0) != 0) == want);
        if !state_ok {
            gaps.push(r"the install state in HKLM\SOFTWARE\ITKJ\JIT is missing or does not match");
        }
        let registered = self.credential_provider_registered();
        match expected {
            Some(true) => {
                let dll = self.dir.join(CREDPROV_DLL);
                let server = hklm_text(&format!(r"{CLSID_KEY}\{CREDPROV_CLSID}\InprocServer32"), "");
                if !registered || !server.is_some_and(|v| names_file(&v, &dll)) {
                    gaps.push("the Credential Provider is not registered, or not with this module's DLL");
                }
            }
            Some(false) if registered => {
                gaps.push("the Credential Provider is registered although QR technician sign-in is off");
            }
            _ => {}
        }
        // The broker registers the elevation provider only where it finds the native route certified, and says so
        // in its install state; the agent cannot tell that itself, so it holds the registration to that record.
        let state_native = hklm_key(PRODUCT_KEY)
            .and_then(|k| k.get_value::<u32, _>("NativeUac").ok())
            .is_some_and(|v| v != 0);
        // The running broker sets this once the route can be used here, and never registers the provider itself.
        let state_ready = hklm_key(PRODUCT_KEY)
            .and_then(|k| k.get_value::<u32, _>("NativeUacReady").ok())
            .is_some_and(|v| v != 0);
        let registered = self.elevation_provider_registered();
        if setup.native_uac && state_native {
            let dll = self.dir.join(ELEVPROV_DLL);
            let server = hklm_text(&format!(r"{CLSID_KEY}\{ELEVPROV_CLSID}\InprocServer32"), "");
            if !registered || !server.is_some_and(|v| names_file(&v, &dll)) {
                gaps.push("the elevation provider is not registered, or not with this module's DLL");
            }
        } else if registered && !setup.native_uac {
            gaps.push("the elevation provider is registered although the native route is off");
        } else if registered {
            gaps.push(
                "the elevation provider is registered although the install state says the broker did not register it",
            );
        } else if setup.native_uac && state_ready {
            gaps.push(
                "the elevation provider is not registered although the native route can be used on this device now",
            );
        }
        gaps
    }

    fn place<'a>(&'a self, _permit: &'a SystemChange, files: &'a [Staged]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            let dir = self.dir.clone();
            let files = files.to_vec();
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(&dir).map_err(|e| format!("{} could not be created: {e}", dir.display()))?;
                // The rules go on before anything is written: SYSTEM and Administrators may change the folder,
                // users may read and run what is in it. This also takes the folder over from whoever made it and
                // refuses a junction in its place.
                platform::restrict_dir(&dir, DirAcl::PublicRead)
                    .map_err(|e| format!("the access rules of {} could not be set: {e}", dir.display()))?;
                platform::check_trusted_folder(&dir)
                    .map_err(|e| format!("{} is not used for the JIT admin module: {e}", dir.display()))?;
                place_files(&dir, &files, seal)
            })
            .await
            .map_err(|e| format!("the file task failed: {e}"))?
        })
    }

    fn run_broker<'a>(&'a self, _permit: &'a SystemChange, args: &'a [&'a str]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            let exe = platform::trusted_program_path(&self.dir.join(BROKER_EXE))
                .map_err(|e| format!("the JIT broker program is not run: {e}"))?;
            log::info!(target: "jit", "running {BROKER_EXE} {}", args.join(" "));
            let command = Command::new(&exe).args(args.iter().copied()).merged();
            let captured = proc::capture(command, BROKER_TIMEOUT, MAX_OUTPUT_BYTES)
                .await
                .map_err(|e| format!("{BROKER_EXE} could not be started: {e}"))?;
            let output = last_words(&captured.stdout_text());
            match captured.exit_code {
                Some(0) => {
                    if !output.is_empty() {
                        log::debug!(target: "jit", "{BROKER_EXE} {}: {output}", args.join(" "));
                    }
                    Ok(())
                }
                Some(code) if output.is_empty() => {
                    Err(format!("{BROKER_EXE} {} ended with exit code {code}", args.join(" ")))
                }
                Some(code) => Err(format!(
                    "{BROKER_EXE} {} ended with exit code {code}: {output}",
                    args.join(" ")
                )),
                None => Err(format!(
                    "{BROKER_EXE} {} did not finish within {} minutes and was stopped",
                    args.join(" "),
                    BROKER_TIMEOUT.as_secs() / 60
                )),
            }
        })
    }

    fn tidy(&self, _permit: &SystemChange) {
        if platform::check_trusted_folder(&self.dir).is_ok() {
            super::host::remove_old_copies(&self.dir, true);
        }
    }

    fn remove_programs<'a>(&'a self, _permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            require_rights()?;
            let dir = self.dir.clone();
            tokio::task::spawn_blocking(move || remove_dir(&dir))
                .await
                .map_err(|e| format!("the file task failed: {e}"))?
        })
    }
}

/// Deletes the program folder. A junction or link in its place is refused rather than followed. Files still in use
/// (a Credential Provider that `LogonUI.exe` has loaded) are renamed to names of their own and deleted at the next
/// restart, and the folder with them (if it is empty then: a module installed again meanwhile keeps it).
fn remove_dir(dir: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{} is not a plain folder and is left alone", dir.display()));
        }
    }
    if std::fs::remove_dir_all(dir).is_ok() {
        return Ok(());
    }
    let mut scheduled = 0;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false)
                && std::fs::remove_file(&path).is_err()
                && super::host::delete_at_restart(&path).is_ok()
            {
                scheduled += 1;
            }
        }
    }
    if std::fs::remove_dir(dir).is_ok() {
        return Ok(());
    }
    if scheduled > 0 && super::host::schedule_deletion(dir).is_ok() {
        log::warn!(
            target: "jit",
            "{scheduled} file(s) of the JIT admin module are still in use; they and {} are deleted at the next restart",
            dir.display()
        );
        return Ok(());
    }
    Err(format!("{} could not be deleted", dir.display()))
}

/// Connects to the broker's agent pipe and checks who serves it before anything is sent: the server must run in
/// session 0, be the process of the running `ITKJJitBroker` service, run as LocalSystem, and be the broker program
/// in the module's program folder. A program that took the pipe name first (pipe squatting), including another
/// service started from a copy of the broker program, gets nothing, not even `hello`. The pipe is opened for identification only, so the
/// broker can learn who the agent is but cannot act as it.
///
/// Overlapped, unlike `kajigger_jit_common::pipe::PipeClient`: the relay reads and writes at the same time, which a
/// synchronous pipe handle would serialize.
pub async fn connect_broker() -> std::io::Result<NamedPipeClient> {
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let client = loop {
        match ClientOptions::new().open(PIPE_AGENT) {
            Ok(client) => break client,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e),
        }
    };
    check_server(&client, &kajigger_common::paths::jit::program_dir().join(BROKER_EXE))?;
    Ok(client)
}

fn check_server(client: &NamedPipeClient, broker: &Path) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, GetNamedPipeServerSessionId};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let denied = |what: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, what);
    let handle = client.as_raw_handle() as HANDLE;
    let mut session = u32::MAX;
    // SAFETY: the handle is open for the duration of the call and `session` is a valid out pointer.
    if unsafe { GetNamedPipeServerSessionId(handle, &mut session) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if session != 0 {
        return Err(denied("the agent pipe is not served by a service".to_string()));
    }
    let mut pid = 0u32;
    // SAFETY: as above.
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    match service_pid(BROKER_SERVICE) {
        Some(service) if service == pid => {}
        Some(service) => {
            return Err(denied(format!(
                "the agent pipe is served by {} (process {pid}), not by the {BROKER_SERVICE} service (process {service})",
                process_image(pid)
            )))
        }
        None => {
            return Err(denied(format!(
                "the agent pipe is served by {} (process {pid}) while the {BROKER_SERVICE} service is not running",
                process_image(pid)
            )))
        }
    }
    // SAFETY: plain call; the handle is closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; the call writes at most that many and updates `len`.
    let ok = unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    let error = std::io::Error::last_os_error();
    let user = process_user_sid(process);
    // SAFETY: `process` was opened above and is closed once.
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return Err(error);
    }
    match user {
        Ok(sid) if sid == LOCAL_SYSTEM_SID => {}
        Ok(_) => {
            return Err(denied(format!(
                "the agent pipe server (process {pid}) does not run as LocalSystem"
            )))
        }
        Err(e) => return Err(e),
    }
    let image = String::from_utf16_lossy(&buf[..len as usize]);
    if !image.eq_ignore_ascii_case(&broker.to_string_lossy()) {
        return Err(denied(format!(
            "the agent pipe is served by {} (process {pid}), not by the JIT broker",
            clean_text(&image, 300, false)
        )));
    }
    Ok(())
}

const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// The program a process runs, for a report (cleaned); "an unknown program" when it cannot be read.
fn process_image(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: plain call; the handle is closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return "an unknown program".to_string();
    }
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; the call writes at most that many and updates `len`.
    let ok = unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `process` was opened above and is closed once.
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return "an unknown program".to_string();
    }
    clean_text(&String::from_utf16_lossy(&buf[..len as usize]), 300, false)
}

/// The SID of the user a process runs as.
fn process_user_sid(process: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<String> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut token = std::ptr::null_mut();
    // SAFETY: `process` is an open process handle; `token` is wrapped in an owned handle below.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = platform::win::Handle(token);
    platform::win::token_user_sid(token.raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The process watch's canary is the broker program opened as LocalService: sealed to SYSTEM and Administrators
    /// alone, every canary failed with "Access is denied" and every Windows prompt was refused (agents 0.1.42 to
    /// 0.1.53).
    #[test]
    fn the_broker_program_stays_open_to_local_service() {
        assert_eq!(sealed_for(Component::Broker), Some("S-1-5-19"));
        assert_eq!(sealed_for(Component::CredProv), Some(SID_SYSTEM));
        assert_eq!(sealed_for(Component::ElevProv), Some(SID_SYSTEM));
        assert_eq!(sealed_for(Component::Ui), None);
    }

    #[test]
    fn broker_output_is_cut_to_its_last_words() {
        let long = format!("{}\nfinal line: the journal cannot be written", "x".repeat(5000));
        let words = last_words(&long);
        assert!(words.chars().count() <= ERROR_CHARS);
        assert!(words.ends_with("the journal cannot be written"));
        assert_eq!(last_words("  \r\n"), "");
    }

    #[test]
    fn this_process_is_not_taken_for_local_system() {
        // The identity check reads the right token: a test runs as the signed-in user, never as LocalSystem.
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing.
        let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
        let sid = process_user_sid(me).expect("the SID of this process");
        assert!(sid.starts_with("S-1-5-"));
        assert_eq!(sid == LOCAL_SYSTEM_SID, platform::is_system());
    }

    #[test]
    fn nothing_here_is_installed_by_a_test() {
        // The real host only reads in tests; the program folder of this computer is never written.
        let host = WindowsHost::new();
        let _ = host.is_installed();
        let _ = host.broker_state();
        let _ = host.credential_provider_registered();
        let _ = host.elevation_provider_registered();
        let _ = host.leftovers();
        let _ = host.install_gaps(Setup {
            qr_login: true,
            native_uac: true,
        });
    }

    #[test]
    fn registry_values_must_name_the_module_s_own_programs() {
        let ui = Path::new(r"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe");
        assert!(runs_program(r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe""#, ui, ""));
        assert!(runs_program(r#""c:\program files\itkj\jit\ITKJ-JIT-UI.EXE""#, ui, ""));
        let rest = r#" request "%1""#;
        assert!(runs_program(
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe" request "%1""#,
            ui,
            rest
        ));
        // Another program, extra arguments, a missing quote, or nothing at all is a change.
        assert!(!runs_program(r#""C:\Users\Public\itkj-jit-ui.exe""#, ui, ""));
        assert!(!runs_program(
            r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe" request "%1" & calc"#,
            ui,
            rest
        ));
        assert!(!runs_program(r#"C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe"#, ui, ""));
        assert!(!runs_program(r#""C:\Program Files\ITKJ\JIT\itkj-jit-ui.exe"#, ui, ""));
        assert!(!runs_program("", ui, ""));
        // The DLL path is stored without quotes.
        let dll = Path::new(r"C:\Program Files\ITKJ\JIT\itkj_jit_credprov.dll");
        assert!(names_file(r"C:\Program Files\ITKJ\JIT\itkj_jit_credprov.dll", dll));
        assert!(!names_file(r"C:\Temp\itkj_jit_credprov.dll", dll));
        assert!(!names_file("", dll));
    }
}
