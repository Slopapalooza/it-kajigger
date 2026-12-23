//! `install` and `uninstall`.

#[cfg(not(windows))]
use anyhow::Result;

#[cfg(not(windows))]
pub fn install(_server: &str, _deploy: Option<&str>, _token: Option<&str>, _allow_http: bool) -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(not(windows))]
pub fn uninstall(_forget: bool) -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(not(windows))]
pub fn stop_tray_processes(_install_dir: &std::path::Path) {}

#[cfg(not(windows))]
pub fn launch_self_uninstall() -> Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

#[cfg(not(windows))]
pub fn refresh_apps_entry() {}

#[cfg(windows)]
pub(crate) use imp::{
    claim_data_folders, folder_found, register_service, remove_install_dir, require_elevation,
    set_aside_untrusted_data_folders, set_tray_autostart, stop_service_if_present, write_apps_entry,
};
#[cfg(all(test, windows))]
use imp::{folder_is_trusted, hand_to_administrators};
#[cfg(windows)]
pub use imp::{install, launch_self_uninstall, refresh_apps_entry, stop_tray_processes, uninstall};

/// What is found where the agent keeps something only SYSTEM and administrators may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Missing,
    /// A real folder owned by SYSTEM, Administrators, TrustedInstaller, or the account installing.
    Trusted,
    /// Anything else, and why.
    Untrusted(String),
}

/// Owners a folder may have that only SYSTEM and administrators could have made: SYSTEM,
/// Administrators, and TrustedInstaller.
pub const TRUSTED_OWNERS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Whether two server addresses name the same server (B-21): the same host, whatever the scheme and port (an agent
/// that moved to the server's https address, section 2.5, still counts as on the same server as its old install
/// command).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn same_server(a: &crate::config::ServerUrl, b: &crate::config::ServerUrl) -> bool {
    a.host().eq_ignore_ascii_case(b.host())
}

/// Decides about a folder from what the file system says about it (`None`: nothing there). `me`
/// is the account this process runs as: a folder it made itself is its own, whatever the policy
/// for the owner of an administrator's new folders says.
///
/// Every user may create folders under `%ProgramData%`. Whoever owns a folder can always change
/// its permissions again, so replacing the permissions of a folder someone else made keeps
/// nothing out; and a junction or link sends everything written "into" it somewhere else.
pub fn judge_folder(found: Option<(bool, bool)>, owner: Option<&str>, me: Option<&str>) -> Found {
    let Some((is_dir, is_link)) = found else {
        return Found::Missing;
    };
    if is_link {
        return Found::Untrusted("is a junction or link".to_string());
    }
    if !is_dir {
        return Found::Untrusted("is not a folder".to_string());
    }
    match owner {
        Some(owner) if TRUSTED_OWNERS.contains(&owner) || me == Some(owner) => Found::Trusted,
        Some(owner) => Found::Untrusted(format!("belongs to {owner}, not to SYSTEM or the administrators")),
        None => Found::Untrusted("has an owner that could not be read".to_string()),
    }
}

/// Where the uninstall helper is copied to: beside the install folder, in `%ProgramFiles%\ITKJ`,
/// which only SYSTEM and administrators can write to. Windows looks for most of the libraries a
/// program loads in the program's own folder first, so a folder that other users can add files to
/// (such as `%SystemRoot%\Temp`) would let them run code as SYSTEM.
pub fn uninstall_helper_path(install_dir: &std::path::Path, id: &str) -> Option<std::path::PathBuf> {
    install_dir
        .parent()
        .map(|vendor| vendor.join(format!("itkj-uninstall-{id}.exe")))
}

/// Removes the data folders an earlier `install` set aside (`<data folder>.untrusted-<id>`) inside the vendor
/// folder, which only SYSTEM and administrators can add to. They may hold an earlier `agent.json`, and nothing
/// uses them. `remove_dir_all` removes a link inside them as a link, never what it points to. A folder set aside
/// in the place of the vendor folder itself (`%ProgramData%\ITKJ.untrusted-<id>`) is left alone: it is in
/// `%ProgramData%`, where any user may create folders, and it belonged to whoever planted it. Returns problems.
pub fn remove_set_aside_data_folders(vendor: &std::path::Path, data_name: &str) -> Vec<String> {
    let prefix = format!("{}.untrusted-", data_name.to_ascii_lowercase());
    let Ok(entries) = std::fs::read_dir(vendor) else {
        return Vec::new();
    };
    let mut problems = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let ours = name
            .strip_prefix(&prefix)
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        if ours {
            if let Err(e) = std::fs::remove_dir_all(entry.path()) {
                problems.push(format!("could not remove {}: {e}", entry.path().display()));
            }
        }
    }
    problems
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use kajigger_common::paths::{
        install_dir, legacy, Paths, AGENT_EXE, PRODUCT_NAME, PUBLISHER, SERVICE_DISPLAY_NAME, SERVICE_NAME, TRAY_EXE,
        TRAY_RUN_VALUE, UNINSTALL_KEY,
    };
    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_SET_VALUE, KEY_WOW64_64KEY};
    use winreg::RegKey;

    use crate::config::{AgentConfig, Enrollment, Secret, ServerUrl};
    use crate::core::{apply_directory_acls, Core};
    use crate::enroll::EnrollError;
    use crate::platform;
    use crate::safety::SafeMode;

    const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const UNINSTALL_ROOT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const SERVICE_DESCRIPTION: &str =
        "Connects this computer to your IT provider's management server for monitoring, patching, and remote support.";

    /// The account this process runs as, as a SID string.
    fn own_sid() -> Option<String> {
        use windows_sys::Win32::Security::TOKEN_QUERY;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle; the token handle is closed by `Handle`.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let token = platform::win::Handle(token);
        platform::win::token_user_sid(token.raw()).ok()
    }

    /// An entry opened as itself (a junction or link is opened, not followed), with what it is and who
    /// owns it, all read through the one handle: nothing can be swapped in between the questions.
    struct Opened {
        handle: platform::win::Handle,
        is_dir: bool,
        is_link: bool,
        owner: Option<String>,
    }

    /// Opens what is at `path` without following it; `Ok(None)` when nothing is there. `write_owner`
    /// asks for the right to change its owner as well.
    fn open_entry(path: &Path, write_owner: bool) -> std::io::Result<Option<Opened>> {
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
            WRITE_OWNER,
        };
        let path_w = platform::win::wide(path);
        let access = READ_CONTROL | FILE_READ_ATTRIBUTES | if write_owner { WRITE_OWNER } else { 0 };
        // SAFETY: plain CreateFileW call with a NUL-terminated path; the handle is owned by `Handle` below.
        let raw = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::NotFound => Ok(None),
                _ => Err(e),
            };
        }
        let handle = platform::win::Handle(raw);
        // SAFETY: zero is a valid bit pattern for this plain-data struct; the handle is valid while `handle` lives.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `owner` points into `sd`, which is freed once the SID was copied into a string.
        let owner = unsafe {
            let status = GetSecurityInfo(
                handle.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            if status == ERROR_SUCCESS {
                let mut text: *mut u16 = std::ptr::null_mut();
                let owner = (ConvertSidToStringSidW(owner, &mut text) != 0).then(|| {
                    let s = platform::win::from_wide_ptr(text);
                    LocalFree(text as _);
                    s
                });
                LocalFree(sd as _);
                owner
            } else {
                None
            }
        };
        Ok(Some(Opened {
            handle,
            is_dir: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            is_link: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            owner,
        }))
    }

    /// Looks at what is at `path` without following a junction or link there.
    fn look_at(path: &Path) -> Result<super::Found> {
        let opened = open_entry(path, false).map_err(|e| anyhow!("could not look at {}: {e}", path.display()))?;
        Ok(match opened {
            None => super::Found::Missing,
            Some(entry) => super::judge_folder(
                Some((entry.is_dir, entry.is_link)),
                entry.owner.as_deref(),
                own_sid().as_deref(),
            ),
        })
    }

    /// Whether `path` is a real folder that only SYSTEM or an administrator could have made.
    #[cfg(test)]
    pub(crate) fn folder_is_trusted(path: &Path) -> Result<bool> {
        Ok(look_at(path)? == super::Found::Trusted)
    }

    /// What is at `path`, in one look: decide from this, not from a second look by name.
    pub(crate) fn folder_found(path: &Path) -> Result<super::Found> {
        look_at(path)
    }

    /// `%ProgramData%\ITKJ` (for the usual data folder only), outside the data folder.
    fn vendor_folder(paths: &Paths) -> Option<PathBuf> {
        paths
            .is_default()
            .then(|| paths.data_dir.parent().map(Path::to_path_buf))
            .flatten()
    }

    /// The vendor folder, the data folder, and the folders `Core::prepare_directories` makes in it,
    /// outermost first.
    fn data_folders(paths: &Paths) -> Vec<PathBuf> {
        let mut folders: Vec<PathBuf> = vendor_folder(paths).into_iter().collect();
        folders.extend([
            paths.data_dir.clone(),
            paths.log_dir(),
            paths.tmp_dir(),
            paths.outbox_dir(),
            paths.public_dir(),
            paths.spool_dir(),
            paths.tickets_dir(),
        ]);
        folders
    }

    /// Renames what is at `folder` out of the way. Renaming a junction renames the junction, not
    /// what it points to; administrators and SYSTEM may rename anything in `%ProgramData%`, whoever
    /// owns it.
    fn set_aside(folder: &Path, why: &str) -> Result<String> {
        let aside = crate::selfupdate::with_suffix(folder, &format!(".untrusted-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::rename(folder, &aside)
            .with_context(|| format!("{} {why}, and it could not be moved out of the way", folder.display()))?;
        let line = format!(
            "{} {why}; it was moved to {} and is not used",
            folder.display(),
            aside.display()
        );
        log::warn!(target: "install", "{line}");
        Ok(line)
    }

    /// Before anything goes into the data folder. Any user may create folders under
    /// `%ProgramData%`, also before the agent is installed, and whoever owns a folder can always
    /// change its permissions back; a junction sends whatever is written into it elsewhere. Such a
    /// folder in the place of `%ProgramData%\ITKJ` or the data folder would let that user rewrite
    /// the agent's configuration (its server, its publisher list) and so run code as SYSTEM.
    ///
    /// So: such a folder is renamed aside; `%ProgramData%\ITKJ` is made (if needed) and closed to
    /// ordinary users before anything is created inside it. Returns a line for each folder that
    /// was set aside. `claim_data_folders` checks the outcome once the folders are made.
    pub(crate) fn set_aside_untrusted_data_folders(paths: &Paths) -> Result<Vec<String>> {
        let mut done = Vec::new();
        if let Some(vendor) = vendor_folder(paths) {
            if let super::Found::Untrusted(why) = look_at(&vendor)? {
                done.push(set_aside(&vendor, &why)?);
            }
            match std::fs::create_dir(&vendor) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(anyhow!("could not create {}: {e}", vendor.display())),
            }
            if look_at(&vendor)? != super::Found::Trusted {
                bail!(
                    "{} was replaced while it was being made; run the command again",
                    vendor.display()
                );
            }
            platform::restrict_dir(&vendor, platform::DirAcl::PublicRead)
                .with_context(|| format!("could not set the permissions of {}", vendor.display()))?;
        }
        if let super::Found::Untrusted(why) = look_at(&paths.data_dir)? {
            done.push(set_aside(&paths.data_dir, &why)?);
        }
        Ok(done)
    }

    /// After the data folders were created and their permissions set: checks that they are the
    /// agent's own (nobody slipped in a folder of theirs while they were being made), then makes
    /// the Administrators group their owner, so they stay trusted whichever administrator installs
    /// next.
    pub(crate) fn claim_data_folders(paths: &Paths) -> Result<()> {
        for folder in data_folders(paths) {
            match look_at(&folder)? {
                super::Found::Trusted => {
                    if let Err(e) = give_to_administrators(&folder, true) {
                        log::warn!(target: "install", "could not make Administrators the owner of {}: {e}", folder.display());
                    }
                }
                super::Found::Missing => bail!("{} was not created", folder.display()),
                super::Found::Untrusted(why) => bail!(
                    "{} {why}; it was not made by the agent. Remove it and run the command again",
                    folder.display()
                ),
            }
        }
        Ok(())
    }

    /// Makes the Administrators group the owner of what is at `path`, by handle: the entry whose owner
    /// changes is the one that was checked, never a link's target. `folder` says what is expected there.
    fn give_to_administrators(path: &Path, folder: bool) -> std::io::Result<()> {
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
        use windows_sys::Win32::Security::Authorization::{ConvertStringSidToSidW, SetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};
        let Some(entry) = open_entry(path, true)? else {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        };
        if entry.is_link || entry.is_dir != folder {
            return Err(std::io::Error::other(
                "not what was expected (a link, or a file in place of a folder)",
            ));
        }
        let sid_text = platform::win::wide(TRUSTED_OWNER_ADMINISTRATORS);
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: `sid` receives a LocalAlloc SID that is freed below; the string is NUL-terminated and the
        // handle is valid while `entry` lives.
        unsafe {
            if ConvertStringSidToSidW(sid_text.as_ptr(), &mut sid) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let status = SetSecurityInfo(
                entry.handle.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                sid,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            );
            LocalFree(sid as _);
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(status as i32))
            }
        }
    }

    /// Hands what this process made its own in the data folders back to the Administrators group: the
    /// folders (`restrict_dir` makes the account that runs it their owner) and the files directly inside
    /// the ones whose content the service checks. The service trusts SYSTEM and Administrators, not the
    /// account of whichever administrator ran `install`, so without this an install that stopped half-way,
    /// or one run by a colleague, would leave folders and files the service refuses to start with.
    /// Best effort: what cannot be changed is logged, and the service's own check says the rest.
    pub(super) fn hand_to_administrators(paths: &Paths) {
        let Some(me) = own_sid() else { return };
        if super::TRUSTED_OWNERS.contains(&me.as_str()) {
            return;
        }
        let mine = |path: &Path| {
            open_entry(path, false)
                .ok()
                .flatten()
                .filter(|e| !e.is_link && e.owner.as_deref() == Some(me.as_str()))
                .map(|e| e.is_dir)
        };
        let folders = data_folders(paths);
        for folder in &folders {
            if mine(folder) == Some(true) {
                if let Err(e) = give_to_administrators(folder, true) {
                    log::warn!(target: "install", "could not make Administrators the owner of {}: {e}", folder.display());
                }
            }
        }
        // `spool\tickets` holds users' requests: their files stay theirs.
        let checked = [
            paths.data_dir.clone(),
            paths.log_dir(),
            paths.tmp_dir(),
            paths.outbox_dir(),
            paths.public_dir(),
            paths.spool_dir(),
        ];
        for dir in checked {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten().take(20_000) {
                let path = entry.path();
                if let Some(is_dir) = mine(&path) {
                    if let Err(e) = give_to_administrators(&path, is_dir) {
                        log::warn!(target: "install", "could not make Administrators the owner of {}: {e}", path.display());
                    }
                }
            }
        }
    }

    /// Runs `hand_to_administrators` when `install` returns, whichever way it returns.
    struct HandOver<'a>(&'a Paths);

    impl Drop for HandOver<'_> {
        fn drop(&mut self) {
            hand_to_administrators(self.0);
        }
    }

    const TRUSTED_OWNER_ADMINISTRATORS: &str = "S-1-5-32-544";

    pub(crate) fn require_elevation() -> Result<()> {
        if platform::is_elevated() {
            Ok(())
        } else {
            bail!("this command must be run from an elevated (administrator) prompt")
        }
    }

    fn wait_for_stop(service: &Service, limit: Duration) -> Result<()> {
        let deadline = Instant::now() + limit;
        loop {
            if service.query_status()?.current_state == ServiceState::Stopped {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("the service did not stop in time");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Stops the named service and returns it, or `None` when there is no such service.
    pub(crate) fn stop_service_if_present(manager: &ServiceManager, name: &str) -> Result<Option<Service>> {
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::DELETE;
        let Ok(service) = manager.open_service(name, access) else {
            return Ok(None);
        };
        if service.query_status()?.current_state != ServiceState::Stopped {
            // An error here usually means it is already stopping.
            let _ = service.stop();
            wait_for_stop(&service, Duration::from_secs(90))?;
        }
        Ok(Some(service))
    }

    fn copy_binaries(target_dir: &Path) -> Result<(PathBuf, Option<PathBuf>)> {
        let current = std::env::current_exe().context("could not find the agent's own path")?;
        let source_dir = current
            .parent()
            .ok_or_else(|| anyhow!("the agent's path has no directory"))?;
        std::fs::create_dir_all(target_dir).with_context(|| format!("could not create {}", target_dir.display()))?;
        let agent = target_dir.join(AGENT_EXE);
        if current != agent {
            std::fs::copy(&current, &agent)
                .with_context(|| format!("could not copy the agent to {}", agent.display()))?;
        }
        let tray_source = source_dir.join(TRAY_EXE);
        let tray = target_dir.join(TRAY_EXE);
        let tray = if tray_source.is_file() {
            if tray_source != tray {
                stop_tray_processes(target_dir);
                std::fs::copy(&tray_source, &tray)
                    .with_context(|| format!("could not copy the tray helper to {}", tray.display()))?;
            }
            Some(tray)
        } else {
            None
        };
        Ok((agent, tray))
    }

    pub(crate) fn register_service(manager: &ServiceManager, executable: &Path) -> Result<Service> {
        let info = ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: SERVICE_DISPLAY_NAME.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: executable.to_path_buf(),
            launch_arguments: vec!["service".into()],
            dependencies: vec![],
            // LocalSystem.
            account_name: None,
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::DELETE;
        let service = match manager.open_service(SERVICE_NAME, access) {
            Ok(existing) => {
                existing.change_config(&info).context("could not update the service")?;
                existing
            }
            Err(_) => manager
                .create_service(&info, access)
                .context("could not create the service")?,
        };
        service
            .set_description(SERVICE_DESCRIPTION)
            .context("could not set the service description")?;
        service
            .set_delayed_auto_start(true)
            .context("could not set delayed start")?;
        // Recovery: restart after one minute, every time.
        let restart = || ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(60),
        };
        service
            .update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
                reboot_msg: None,
                command: None,
                actions: Some(vec![restart(), restart(), restart()]),
            })
            .context("could not set the recovery options")?;
        service
            .set_failure_actions_on_non_crash_failures(true)
            .context("could not set the recovery options")?;
        Ok(service)
    }

    pub(crate) fn set_tray_autostart(tray: Option<&Path>) -> Result<()> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE | KEY_WOW64_64KEY)
            .context("could not open the Run registry key")?;
        // The entry made under the old name would start a second helper.
        let _ = key.delete_value(legacy::TRAY_RUN_VALUE);
        match tray {
            Some(path) => key
                .set_value(TRAY_RUN_VALUE, &format!("\"{}\"", path.display()))
                .context("could not register the tray helper")?,
            None => {
                let _ = key.delete_value(TRAY_RUN_VALUE);
            }
        }
        Ok(())
    }

    /// Lists the agent under Settings > Apps > Installed apps (and Programs and Features).
    pub(crate) fn write_apps_entry(agent: &Path, tray: Option<&Path>) -> Result<()> {
        let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .create_subkey_with_flags(
                format!(r"{UNINSTALL_ROOT}\{UNINSTALL_KEY}"),
                KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            )
            .context("could not create the installed apps entry")?;
        let dir = agent.parent().unwrap_or(agent);
        let uninstall = format!("\"{}\" uninstall", agent.display());
        let size_kb: u64 = [Some(agent), tray]
            .into_iter()
            .flatten()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len() / 1024)
            .sum();
        key.set_value("DisplayName", &PRODUCT_NAME)?;
        key.set_value("DisplayVersion", &kajigger_common::AGENT_VERSION)?;
        key.set_value("Publisher", &PUBLISHER)?;
        key.set_value("InstallLocation", &dir.display().to_string())?;
        key.set_value("DisplayIcon", &tray.unwrap_or(agent).display().to_string())?;
        key.set_value("UninstallString", &uninstall)?;
        key.set_value("QuietUninstallString", &uninstall)?;
        key.set_value("NoModify", &1u32)?;
        key.set_value("NoRepair", &1u32)?;
        key.set_value("EstimatedSize", &(size_kb.min(u64::from(u32::MAX)) as u32))?;
        Ok(())
    }

    fn remove_apps_entry() {
        if let Ok(root) =
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(UNINSTALL_ROOT, KEY_ALL_ACCESS | KEY_WOW64_64KEY)
        {
            let _ = root.delete_subkey_all(UNINSTALL_KEY);
        }
    }

    /// Keeps the installed apps entry current (its version changes with a self-update). Does nothing
    /// unless this program runs from the install directory.
    pub fn refresh_apps_entry() {
        let Ok(agent) = std::env::current_exe() else { return };
        let dir = install_dir();
        if !agent.starts_with(&dir) {
            return;
        }
        let tray = dir.join(TRAY_EXE);
        if let Err(e) = write_apps_entry(&agent, tray.is_file().then_some(tray.as_path())) {
            log::warn!(target: "service", "the installed apps entry was not updated: {e:#}");
        }
    }

    /// Ends the tray helpers that were started from the install directory
    /// (in every session). The service starts new ones.
    pub fn stop_tray_processes(install_dir: &Path) {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        for process in system.processes().values() {
            let name = process.name().to_string_lossy();
            let is_tray = (name.eq_ignore_ascii_case(TRAY_EXE) || name.eq_ignore_ascii_case(legacy::TRAY_EXE))
                && process.exe().is_none_or(|exe| exe.starts_with(install_dir));
            if is_tray {
                let _ = platform::kill_process(process.pid().as_u32());
            }
        }
    }

    /// `itkj-agent install --server <url> --deploy <deployment ID> [--allow-http]`, or `--token <kje_...>` in place
    /// of `--deploy` for an enrollment token.
    pub fn install(server: &str, deploy: Option<&str>, token: Option<&str>, allow_http: bool) -> Result<()> {
        require_elevation()?;
        let server = ServerUrl::parse(server)?;
        if let Some(refusal) = server.plain_http_refusal(allow_http) {
            bail!("{refusal}.");
        }
        if !server.is_tls() && !server.is_loopback() {
            println!(
                "Warning: {} uses plain http. Anyone on the network path can read and change what this agent receives.",
                server.as_str()
            );
        }
        let with = match (deploy.map(str::trim), token.map(str::trim)) {
            (Some(id), None) => {
                Enrollment::Deploy(kajigger_common::protocol::parse_deploy_id(id).ok_or_else(|| {
                    anyhow::anyhow!("--deploy needs a deployment ID (a GUID); copy it from Add device")
                })?)
            }
            (None, Some(token)) if !token.is_empty() => Enrollment::Token(Secret::new(token)),
            _ => bail!("give --deploy with a deployment ID (or --token with an enrollment token)"),
        };
        let paths = Paths::resolve(None);
        let target_dir = install_dir();

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("could not open the service manager")?;
        // An existing installation is upgraded in place.
        stop_service_if_present(&manager, SERVICE_NAME)?;
        // From here on folders and files become this administrator's own; they go to the Administrators
        // group on every way out, a failed install included.
        let _hand_over = HandOver(&paths);
        // A data folder somebody else prepared is not taken over.
        for line in set_aside_untrusted_data_folders(&paths)? {
            println!("Warning: {line}.");
        }
        // An installation made under the old names is replaced, keeping its data folder.
        crate::legacy::retire_before_install(&manager);

        println!("Installing to {}", target_dir.display());
        let (agent, tray) = copy_binaries(&target_dir)?;

        Core::prepare_directories(&paths)?;
        apply_directory_acls(&paths);
        claim_data_folders(&paths)?;
        crate::logging::init(Some(&paths.log_file()), false);

        // The installation this one replaces: its keys prove that this is the device the server knows (section 1.1).
        let previous = AgentConfig::load(&paths).ok().flatten();
        let kept = crate::reinstall::kept(&paths, &server);
        let proves = previous.is_some() || kept.is_some();
        let proof = crate::reinstall::proof(previous.as_ref(), &server, kept);
        // The server this device used before (B-21): a pin for it is kept when enrolling fails for a moment.
        let previous_server = previous.map(|c| c.server);
        // Enroll now so that a bad deployment ID or token is reported to the person installing.
        let mut config = AgentConfig::new(server.clone(), None);
        match &with {
            Enrollment::Deploy(id) => config.deploy_id = Some(id.clone()),
            Enrollment::Token(token) => config.enrollment_token = Some(token.clone()),
        }
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let http = crate::net::http_client()?;
        println!("Enrolling with {}", server.as_str());
        let mut it_folder = None;
        // Also when enrolling fails below: the service then proves with them.
        config.earlier_keys = proof.keep.clone();
        match runtime.block_on(crate::enroll::enroll(&http, &server, &with, false, &proof.offer)) {
            Ok(response) => {
                it_folder = response.it_folder.clone();
                config.adopt_key(&response);
                if response.claim {
                    println!(
                        "Waiting for approval as device {}: {}.",
                        response.device_id,
                        crate::enroll::CLAIM_NOTE
                    );
                } else {
                    println!("Enrolled as device {}.", response.device_id);
                }
                // Installing is the one place the publisher list pin is replaced (section 10).
                match crate::signing::pin_at_install(&paths, response.signing.as_ref()) {
                    Ok(Some(key)) => println!("Pinned the server's publisher list key {key}."),
                    Ok(None) => {
                        println!("The server sent no signed publisher list; the agent pins the first one it receives.")
                    }
                    Err(e) => bail!("the server's publisher list could not be pinned: {e}"),
                }
            }
            Err(EnrollError::Rejected { code, message }) => {
                bail!("the server refused enrollment ({code}): {message}");
            }
            Err(EnrollError::Transient(message)) => {
                println!("Could not enroll yet ({message}). The service will keep trying.");
                if previous_server.as_ref().is_some_and(|p| super::same_server(p, &server)) {
                    // The same server as before: the key this device trusts for it stays (B-21). Dropping it here
                    // would let whoever answers first in the server's place pin a key of their own.
                    println!("The publisher list key this device already trusts for this server is kept.");
                } else {
                    // Another server: the service pins the first signed publisher list it receives.
                    crate::signing::pin_at_install(&paths, None).map_err(|e| anyhow::anyhow!(e))?;
                }
            }
        }
        // The IT folder (protocol section 15.1), before the service starts, so a script that runs before the first
        // policy finds it ready. A problem does not stop the install: the service reports it.
        if let Some(folder) = it_folder.as_deref() {
            match crate::library::install_it_folder(&paths, folder) {
                Ok(line) => println!("{line}"),
                Err(e) => println!("The IT folder {folder} could not be prepared yet ({e}). The service reports it."),
            }
        }
        config.save(&paths)?;
        crate::reinstall::discard(&paths, proves);
        // Before the service starts and checks them.
        hand_to_administrators(&paths);

        let service = register_service(&manager, &agent)?;
        set_tray_autostart(tray.as_deref())?;
        if let Err(e) = write_apps_entry(&agent, tray.as_deref()) {
            println!("The installed apps entry could not be written: {e:#}");
        }
        service
            .start::<&str>(&[])
            .context("the service was installed but could not be started")?;
        println!("The {SERVICE_DISPLAY_NAME} service is installed and running.");
        Ok(())
    }

    pub(crate) fn remove_install_dir(dir: &Path) {
        // The running executable cannot be deleted, but it can be renamed.
        // It is moved out of the way and removed at the next restart.
        if let Ok(current) = std::env::current_exe() {
            if current.starts_with(dir) {
                let parked =
                    std::env::temp_dir().join(format!("itkj-removed-{}.exe", uuid::Uuid::new_v4().as_simple()));
                let moved = std::fs::rename(&current, &parked).is_ok();
                let leftover = if moved { parked } else { current };
                let _ = platform::delete_on_reboot(&leftover);
            }
        }
        if std::fs::remove_dir_all(dir).is_err() {
            let _ = platform::delete_on_reboot(dir);
        }
    }

    /// `itkj-agent uninstall`: reverses everything `install` did. Unless `forget`, the server ends the device's key, and
    /// the key stays in a file only administrators can read: for 30 days an agent installed again proves with it that
    /// it is the same device. The record of what configurations changed stays beside it: an uninstall does not undo them.
    pub fn uninstall(forget: bool) -> Result<()> {
        require_elevation()?;
        let paths = Paths::resolve(None);
        let target_dir = install_dir();
        let mut problems: Vec<String> = Vec::new();

        let mut agent_service = None;
        match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
            Ok(manager) => match stop_service_if_present(&manager, SERVICE_NAME) {
                Ok(service) => agent_service = service,
                Err(e) => problems.push(format!("could not stop the service: {e:#}")),
            },
            Err(e) => problems.push(format!("could not open the service manager: {e}")),
        }

        // The JIT admin module goes first, while the agent can still be put back: only the agent installs it and
        // relays for it, so an agent removed around a module that is still there (an open lease its uninstaller
        // could not close, for example) would leave it with nobody to finish the job. If it cannot be removed,
        // the agent stays installed and running, and the uninstall ends with the reason.
        match crate::jit::on_agent_uninstall(&paths) {
            Ok(Some(done)) => println!("{done}"),
            Ok(None) => {}
            Err(e) => {
                let restarted = agent_service.as_ref().is_some_and(|s| s.start::<&str>(&[]).is_ok());
                let next = if restarted {
                    "The agent was not removed and is running again, so the module keeps its connection to the server. Run the uninstall again later."
                } else {
                    r#"The agent was not removed. Start its service again, or remove the module with "%ProgramFiles%\ITKJ\JIT\itkj-jit-broker.exe" uninstall, then run the uninstall again."#
                };
                bail!("{e}. {next}");
            }
        }
        if let Some(service) = agent_service {
            if let Err(e) = service.delete() {
                problems.push(format!("could not remove the service: {e}"));
            }
        }

        if let Err(e) = set_tray_autostart(None) {
            problems.push(format!("{e:#}"));
        }
        stop_tray_processes(&target_dir);
        remove_apps_entry();
        // The task an interrupted update may have left behind.
        crate::recovery::remove_task();

        // Never leave a machine isolated with nobody left to release it.
        let state_exists = paths.lockdown_state_file().exists() || paths.lockdown_backup_file().exists();
        if state_exists {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let released = runtime.block_on(async {
                let manager = crate::runtime::lockdown_manager(&paths);
                // A state file alone only says that the device was isolated at
                // some point; there is something to undo when it still is, or
                // when a backup shows an attempt that never finished.
                if !manager.is_isolated() && !paths.lockdown_backup_file().exists() {
                    return Ok(false);
                }
                // Uninstalling is an explicit administrative action, not safe mode.
                let permit = SafeMode::new(false)
                    .authorize("release lockdown during uninstall")
                    .map_err(|e| e.to_string())?;
                tokio::task::spawn_blocking(move || manager.release(&permit))
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|()| true)
            });
            match released {
                Ok(true) => println!("Network isolation was released."),
                Ok(false) => {}
                Err(e) => problems.push(format!("network isolation could not be fully released: {e}")),
            }
        }

        // ITKJ Remote is closed, and removed when the agent installed it. This needs the agent's
        // state file, so it comes before the data folder goes.
        match crate::remote::on_agent_uninstall(&paths) {
            Ok(Some(done)) => println!("{done}"),
            Ok(None) => {}
            Err(e) => problems.push(e),
        }
        // The SNMP relay's firewall rule; its record is in the data folder too.
        match crate::snmp_relay::on_agent_uninstall(&paths) {
            Ok(Some(done)) => println!("{done}"),
            Ok(None) => {}
            Err(e) => problems.push(e),
        }
        // Certificates the agent added to the machine's trust stores go with it; its record of
        // them is in the data folder too.
        match crate::signing::on_agent_uninstall(&paths) {
            Ok(Some(done)) => println!("{done}"),
            Ok(None) => {}
            Err(e) => problems.push(e),
        }

        // The file library's folders: `Library`, unpacked folders, and the folders it made when they are empty.
        // Its record is in the data folder too.
        match crate::library::on_agent_uninstall(&paths) {
            Ok(Some(done)) => println!("{done}"),
            Ok(None) => {}
            Err(e) => problems.push(e),
        }

        let config = if forget {
            None
        } else {
            AgentConfig::load(&paths).ok().flatten()
        };
        let ended = config
            .filter(|c| !c.approved_keys().is_empty())
            .map(|c| (end_key(&c), c.server));
        // Read before the folder goes.
        let record = match &ended {
            Some((Ok(key), _)) => crate::configs::kept::read(&paths, key),
            _ => Ok(None),
        };
        if paths.data_dir.exists() {
            if let Err(e) = std::fs::remove_dir_all(&paths.data_dir) {
                problems.push(format!("could not remove {}: {e}", paths.data_dir.display()));
            }
        }
        if let Some((ended, server)) = ended {
            match ended.and_then(|key| keep_key(&paths, &server, &key).map(|()| key)) {
                Ok(key) => {
                    println!(
                        "Installed again on this computer within 30 days, the agent is recognized as the same device. The key it proves \
                         that with is in {}, for administrators only; the server accepts it for nothing else, and not at all after \
                         30 days. The next installation deletes the file. Without one it stays, and you can delete it.",
                        paths.reinstall_file().display()
                    );
                    match record.map_err(|e| anyhow!(e)).and_then(|r| keep_record(&paths, &server, &key, r)) {
                        Ok(true) => println!(
                            "What configurations changed on this computer stays as it is. The record of it is in {}, for an agent \
                             that is installed again and recognized.",
                            paths.kept_configurations_file().display()
                        ),
                        Ok(false) => {}
                        Err(e) => println!(
                            "What configurations changed on this computer stays as it is, but the record of it was not kept ({e:#}), \
                             so an agent installed again cannot undo it."
                        ),
                    }
                }
                Err(e) => println!(
                    "Nothing was kept to recognize this device by ({e:#}). A technician may have to confirm a new installation."
                ),
            }
        }
        // The SYSTEM children's temporary folder (B-14). Not a problem when something still holds a file in it.
        let system_temp = paths.system_temp_root();
        if system_temp.exists() {
            if let Err(e) = std::fs::remove_dir_all(&system_temp) {
                log::warn!(target: "install", "could not remove {}: {e}", system_temp.display());
            }
        }
        if let (Some(vendor), Some(name)) = (vendor_folder(&paths), paths.data_dir.file_name()) {
            problems.extend(super::remove_set_aside_data_folders(&vendor, &name.to_string_lossy()));
        }
        remove_install_dir(&target_dir);
        // Whatever an installation under the old names left behind goes too.
        crate::legacy::remove_leftovers();

        if problems.is_empty() {
            println!("{PRODUCT_NAME} was removed.");
            Ok(())
        } else {
            bail!("the agent was removed with problems: {}", problems.join("; "))
        }
    }

    /// Has the server end the device's key, and returns it.
    fn end_key(config: &AgentConfig) -> Result<Secret> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let http = crate::net::http_client()?;
        runtime
            .block_on(crate::enroll::uninstalled(
                &http,
                &config.server,
                &config.approved_keys(),
            ))
            .map_err(|e| anyhow!(e))
    }

    /// Leaves the file `crate::reinstall` describes in an otherwise empty data folder, closed to everyone but SYSTEM
    /// and administrators before the file is written.
    fn keep_key(paths: &Paths, server: &ServerUrl, ended: &Secret) -> Result<()> {
        set_aside_untrusted_data_folders(paths)?;
        std::fs::create_dir_all(&paths.data_dir)
            .with_context(|| format!("could not create {}", paths.data_dir.display()))?;
        platform::restrict_dir(&paths.data_dir, platform::DirAcl::Private)
            .with_context(|| format!("could not set the permissions of {}", paths.data_dir.display()))?;
        if look_at(&paths.data_dir)? != super::Found::Trusted {
            bail!("{} was replaced while it was being made", paths.data_dir.display());
        }
        crate::reinstall::keep(paths, server, ended)?;
        // Whichever administrator installs next trusts the folder.
        hand_to_administrators(paths);
        Ok(())
    }

    /// Leaves the record of what configurations changed beside the key ([`crate::configs::kept`]). `false` when there is
    /// nothing to keep.
    fn keep_record(
        paths: &Paths,
        server: &ServerUrl,
        ended: &Secret,
        record: Option<crate::configs::ledger::Ledger>,
    ) -> Result<bool> {
        let Some(record) = record else { return Ok(false) };
        crate::configs::kept::keep(paths, server, ended, record)?;
        hand_to_administrators(paths);
        Ok(true)
    }

    /// Used by the `uninstall_agent` job, which removes a device's record: the service cannot delete itself
    /// while it runs, so a copy of the agent outside the install directory
    /// does it.
    pub fn launch_self_uninstall() -> Result<()> {
        let current = std::env::current_exe().context("could not find the agent's own path")?;
        // Not %SystemRoot%\Temp: every user may add files there, and a library placed beside the
        // helper would be loaded into it (see `uninstall_helper_path`).
        let id = uuid::Uuid::new_v4().as_simple().to_string();
        let helper = super::uninstall_helper_path(&install_dir(), &id)
            .ok_or_else(|| anyhow!("the install folder has no parent folder"))?;
        if let Some(vendor) = helper.parent() {
            std::fs::create_dir_all(vendor).with_context(|| format!("could not create {}", vendor.display()))?;
        }
        std::fs::copy(&current, &helper).context("could not prepare the uninstall helper")?;
        let _ = platform::delete_on_reboot(&helper);
        crate::proc::spawn_detached(&helper, &["uninstall", "--forget"])
            .context("could not start the uninstall helper")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_server_is_the_same_host() {
        use crate::config::ServerUrl;
        let url = |s: &str| ServerUrl::parse(s).expect("url");
        assert!(same_server(&url("http://rmm.example.com:8080"), &url("https://RMM.example.com")));
        assert!(!same_server(&url("https://rmm.example.com"), &url("https://rmm.example.net")));
    }

    const ADMINISTRATORS: &str = "S-1-5-32-544";
    const USER: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    /// Uninstall removes the data folders install set aside, and only those: a link inside one goes as a link,
    /// and what it points to stays.
    #[test]
    fn set_aside_data_folders_go_with_the_agent() {
        let vendor = std::env::temp_dir().join(format!("kajigger-vendor-{}", uuid::Uuid::new_v4().as_simple()));
        let id = uuid::Uuid::new_v4().as_simple().to_string();
        let aside = vendor.join(format!("Endpoint Agent.untrusted-{id}"));
        std::fs::create_dir_all(aside.join("logs")).expect("mkdir");
        std::fs::write(aside.join("agent.json"), b"{}").expect("write");
        let keep = [
            vendor.join("Endpoint Agent"),
            vendor.join("Endpoint Agent.untrusted-notanid"),
            vendor.join(format!("Other.untrusted-{id}")),
        ];
        for dir in &keep {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let outside = vendor.with_extension("outside");
        std::fs::create_dir_all(&outside).expect("mkdir");
        std::fs::write(outside.join("precious.txt"), b"x").expect("write");
        #[cfg(windows)]
        {
            let made = std::process::Command::new(crate::platform::system_program("cmd.exe"))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(aside.join("link"))
                .arg(&outside)
                .output()
                .expect("mklink");
            assert!(made.status.success());
        }

        assert!(remove_set_aside_data_folders(&vendor, "Endpoint Agent").is_empty());
        assert!(!aside.exists());
        for dir in &keep {
            assert!(dir.exists(), "{} must stay", dir.display());
        }
        assert!(
            outside.join("precious.txt").exists(),
            "a link's target is never removed"
        );
        assert!(remove_set_aside_data_folders(&vendor.join("missing"), "Endpoint Agent").is_empty());
        let _ = std::fs::remove_dir_all(&vendor);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn only_folders_that_system_or_an_administrator_made_are_trusted() {
        assert_eq!(judge_folder(None, None, None), Found::Missing);
        for owner in TRUSTED_OWNERS {
            assert_eq!(
                judge_folder(Some((true, false)), Some(owner), Some(USER)),
                Found::Trusted
            );
        }
        // Made by the account that installs (an administrator, where policy makes the creator the owner).
        assert_eq!(
            judge_folder(Some((true, false)), Some(USER), Some(USER)),
            Found::Trusted
        );

        // Made by an ordinary user before the agent was installed: they could change its permissions back.
        assert!(matches!(
            judge_folder(Some((true, false)), Some(USER), Some(ADMINISTRATORS)),
            Found::Untrusted(why) if why.contains(USER)
        ));
        assert!(matches!(
            judge_folder(Some((true, false)), None, Some(USER)),
            Found::Untrusted(_)
        ));
        // A junction or link points elsewhere, whoever owns it; a file is not a folder.
        assert!(matches!(
            judge_folder(Some((true, true)), Some(ADMINISTRATORS), None),
            Found::Untrusted(why) if why.contains("junction")
        ));
        assert!(matches!(
            judge_folder(Some((false, false)), Some(ADMINISTRATORS), None),
            Found::Untrusted(why) if why.contains("not a folder")
        ));
    }

    /// Windows looks for most libraries in a program's own folder first: the helper that runs as
    /// SYSTEM must sit where only SYSTEM and administrators can add files, not in a temporary folder.
    #[test]
    fn the_uninstall_helper_is_copied_beside_the_install_folder() {
        let install = kajigger_common::paths::install_dir();
        let helper = uninstall_helper_path(&install, "abc").expect("helper");
        assert_eq!(helper.parent(), install.parent());
        assert!(
            !helper.starts_with(&install),
            "outside the folder the uninstall removes"
        );
        assert!(!helper.starts_with(std::env::temp_dir()));
        assert_eq!(
            helper.file_name().and_then(|n| n.to_str()),
            Some("itkj-uninstall-abc.exe")
        );
        if cfg!(windows) {
            let program_files = std::env::var_os("ProgramW6432")
                .or_else(|| std::env::var_os("ProgramFiles"))
                .map(std::path::PathBuf::from)
                .expect("Program Files");
            assert!(helper.starts_with(program_files), "{}", helper.display());
        }
    }

    /// The SIDs are the real ones: system files belong to TrustedInstaller.
    #[cfg(windows)]
    #[test]
    fn trusted_installer_is_known_by_its_real_sid() {
        let owner = crate::platform::file_owner_sid(&crate::platform::system_program("kernel32.dll")).expect("owner");
        assert!(TRUSTED_OWNERS.contains(&owner.as_str()), "{owner}");
    }

    /// The real file system: a folder this test made is trusted (its own account owns it); a
    /// junction is not, and is not followed.
    #[cfg(windows)]
    #[test]
    fn a_junction_is_never_taken_for_a_folder_of_the_agent() {
        let base = std::env::temp_dir().join(format!("kj-folder-trust-{}", uuid::Uuid::new_v4().as_simple()));
        let real = base.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        assert!(folder_is_trusted(&real).expect("look"));
        assert!(!folder_is_trusted(&base.join("missing")).expect("look"));

        let junction = base.join("junction");
        let made = std::process::Command::new(crate::platform::system_program("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));
        assert!(junction.is_dir(), "the junction leads to a folder");
        assert!(!folder_is_trusted(&junction).expect("look"));
        let file = base.join("file");
        std::fs::write(&file, b"x").expect("write");
        assert!(!folder_is_trusted(&file).expect("look"));
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// What an administrator's install made its own goes to the Administrators group (the service trusts
    /// that group, not the administrator's account); links are left alone. Without elevation the owner
    /// cannot be changed, and nothing breaks.
    #[cfg(windows)]
    #[test]
    fn what_an_install_made_goes_to_the_administrators() {
        let paths = kajigger_common::paths::Paths::new(
            std::env::temp_dir().join(format!("kj-hand-over-{}", uuid::Uuid::new_v4().as_simple())),
        );
        std::fs::create_dir_all(paths.tmp_dir()).expect("mkdir");
        std::fs::write(paths.config_file(), b"{}").expect("file");
        let me = crate::core::ownership::own_sid().expect("own sid");
        hand_to_administrators(&paths);
        let owner = |p: &std::path::Path| crate::platform::file_owner_sid(p).expect("owner");
        let expected = if TRUSTED_OWNERS.contains(&me.as_str()) || !crate::platform::is_elevated() {
            None
        } else {
            Some(ADMINISTRATORS.to_string())
        };
        if let Some(admins) = expected {
            assert_eq!(owner(&paths.data_dir), admins);
            assert_eq!(owner(&paths.tmp_dir()), admins);
            assert_eq!(owner(&paths.config_file()), admins);
        }
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
