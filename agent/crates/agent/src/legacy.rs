//! Moving an installation made before 0.1.6 to the current names.
//!
//! Until 0.1.6 the agent was installed as "IT-Kajigger Agent": service `KajiggerAgent`, programs in
//! `%ProgramFiles%\Kajigger`, data in `%ProgramData%\Kajigger`. A self-update only replaces the two
//! programs in place, so the first start of a newer version still happens under the old service, from
//! the old folder. That start hands over to `itkj-agent migrate-legacy`, which
//!
//! 1. stops the old service and its tray helpers,
//! 2. moves the data folder (the device keeps its identity, policy, and lockdown state),
//! 3. copies the programs to the new folder under their new names,
//! 4. registers and starts the new service, and only when that is running
//! 5. removes the old service, autostart entry, and folder.
//!
//! If the new service does not come up, the move is undone and the old service is started again.
//! After [`MAX_ATTEMPTS`] failures the agent stops trying and keeps working under the old names, so
//! a device is never left unmanaged because of a rename.

use kajigger_common::paths::Paths;

#[cfg(windows)]
pub use imp::{
    active_service_name, in_legacy_install, launch_migration, migrate, remove_leftovers, retire_before_install,
    should_migrate,
};

/// The data folder this process should use: the old one while it still runs from the old install
/// folder, otherwise the usual one.
pub fn active_paths() -> Paths {
    #[cfg(windows)]
    if in_legacy_install() {
        return Paths::new(kajigger_common::paths::legacy::data_dir());
    }
    Paths::resolve(None)
}

#[cfg(not(windows))]
pub fn active_service_name() -> &'static str {
    kajigger_common::paths::SERVICE_NAME
}

#[cfg(not(windows))]
pub fn migrate() -> anyhow::Result<()> {
    anyhow::bail!(crate::platform::UNSUPPORTED)
}

/// Decides what to do with the data folders. `Move` renames the old folder to the new place; a new
/// folder that holds no enrollment yet (only logs written by a helper) is set aside first.
#[derive(Debug, PartialEq, Eq)]
pub enum DataPlan {
    /// Nothing to move: there is no old folder, or the new one is already in use.
    Keep,
    Move {
        set_aside_new: bool,
    },
}

pub fn plan_data_move(old_exists: bool, new_exists: bool, new_is_enrolled: bool) -> DataPlan {
    match (old_exists, new_exists) {
        (false, _) => DataPlan::Keep,
        (true, false) => DataPlan::Move { set_aside_new: false },
        (true, true) if new_is_enrolled => DataPlan::Keep,
        (true, true) => DataPlan::Move { set_aside_new: true },
    }
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use kajigger_common::paths::{install_dir, legacy, Paths, AGENT_EXE, SERVICE_NAME, TRAY_EXE};
    use windows_service::service::{Service, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY};
    use winreg::RegKey;

    use super::{plan_data_move, DataPlan};
    use crate::core::{apply_directory_acls, Core};
    use crate::install;

    /// After this many failed moves the agent keeps running under the old names.
    pub const MAX_ATTEMPTS: u32 = 3;

    fn same_folder(path: &Path, dir: &Path) -> bool {
        let lower = |p: &Path| p.to_string_lossy().to_lowercase();
        path.parent().is_some_and(|parent| lower(parent) == lower(dir))
    }

    /// True when this program runs from the old install folder.
    pub fn in_legacy_install() -> bool {
        std::env::current_exe()
            .map(|exe| same_folder(&exe, &legacy::install_dir()))
            .unwrap_or(false)
    }

    /// The name of the service this process belongs to.
    pub fn active_service_name() -> &'static str {
        if in_legacy_install() {
            legacy::SERVICE_NAME
        } else {
            SERVICE_NAME
        }
    }

    fn attempts_file() -> PathBuf {
        legacy::install_dir().join("migrate-attempts")
    }

    fn attempts() -> u32 {
        std::fs::read_to_string(attempts_file())
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Whether another attempt at moving the installation should be made.
    pub fn should_migrate() -> bool {
        attempts() < MAX_ATTEMPTS
    }

    /// Counts an attempt and starts `migrate-legacy` as a process of its own (it has to outlive the
    /// service that starts it).
    pub fn launch_migration() -> Result<()> {
        let _ = std::fs::write(attempts_file(), (attempts() + 1).to_string());
        let exe = std::env::current_exe().context("could not find the agent's own path")?;
        crate::proc::spawn_detached(&exe, &["migrate-legacy"]).context("could not start the migration helper")
    }

    fn delete_legacy_run_value() {
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_SET_VALUE | KEY_WOW64_64KEY,
        ) {
            let _ = key.delete_value(legacy::TRAY_RUN_VALUE);
        }
    }

    /// Moves the data folder to its new place. Returns whether it was moved.
    ///
    /// The old folder is only taken when an installation made it: any user may create
    /// `%ProgramData%\Kajigger` (or a junction by that name), and moved into place it would be
    /// the new agent's data folder, with that user as its owner.
    fn move_data(old: &Path, new: &Path) -> Result<bool> {
        // One look decides: a folder that was missing when it was checked and is there a moment later (made
        // by a user in between) is not moved.
        let old_exists = match install::folder_found(old)? {
            install::Found::Missing => false,
            install::Found::Trusted => true,
            install::Found::Untrusted(why) => bail!(
                "{} {why}; an installation of the agent did not make it, so it is not used",
                old.display()
            ),
        };
        let enrolled = Paths::new(new).config_file().is_file();
        match plan_data_move(old_exists, new.exists(), enrolled) {
            DataPlan::Keep => Ok(false),
            DataPlan::Move { set_aside_new } => {
                if set_aside_new {
                    let aside = crate::selfupdate::with_suffix(new, &format!(".{}", uuid::Uuid::new_v4().as_simple()));
                    std::fs::rename(new, &aside).with_context(|| format!("could not set {} aside", new.display()))?;
                    let _ = std::fs::remove_dir_all(&aside);
                }
                if let Some(parent) = new.parent() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("could not create {}", parent.display()))?;
                }
                // A helper that is just exiting, or a scanner, may still hold a file in the folder
                // open for a moment; a folder cannot be renamed while that is so.
                let mut tries = 0;
                loop {
                    match std::fs::rename(old, new) {
                        Ok(()) => return Ok(true),
                        Err(e) if tries >= 30 => {
                            return Err(e)
                                .with_context(|| format!("could not move {} to {}", old.display(), new.display()));
                        }
                        Err(_) => {
                            tries += 1;
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
            }
        }
    }

    /// Copies the programs from the old folder into the new one under their new names.
    fn copy_programs(target: &Path) -> Result<(PathBuf, Option<PathBuf>)> {
        let current = std::env::current_exe().context("could not find the agent's own path")?;
        std::fs::create_dir_all(target).with_context(|| format!("could not create {}", target.display()))?;
        let agent = target.join(AGENT_EXE);
        std::fs::copy(&current, &agent).with_context(|| format!("could not copy the agent to {}", agent.display()))?;
        let old_tray = legacy::install_dir().join(legacy::TRAY_EXE);
        let tray = if old_tray.is_file() {
            let tray = target.join(TRAY_EXE);
            std::fs::copy(&old_tray, &tray)
                .with_context(|| format!("could not copy the tray helper to {}", tray.display()))?;
            Some(tray)
        } else {
            None
        };
        Ok((agent, tray))
    }

    fn wait_running(service: &Service) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if service.query_status()?.current_state == ServiceState::Running {
                break;
            }
            if Instant::now() >= deadline {
                bail!("the new service did not start in time");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        // A program that starts and dies right away is not a successful move.
        std::thread::sleep(Duration::from_secs(10));
        if service.query_status()?.current_state != ServiceState::Running {
            bail!("the new service did not stay up");
        }
        Ok(())
    }

    /// Registers and starts the new service from the new folder.
    fn start_new(manager: &ServiceManager, new_paths: &Paths) -> Result<()> {
        let (agent, tray) = copy_programs(&install_dir())?;
        Core::prepare_directories(new_paths)?;
        apply_directory_acls(new_paths);
        install::claim_data_folders(new_paths)?;
        let service = install::register_service(manager, &agent)?;
        install::set_tray_autostart(tray.as_deref())?;
        if let Err(e) = install::write_apps_entry(&agent, tray.as_deref()) {
            log::warn!(target: "migrate", "the installed apps entry was not written: {e:#}");
        }
        service.start::<&str>(&[]).context("could not start the new service")?;
        wait_running(&service)
    }

    /// Takes back a move that did not end with a running service.
    fn undo(manager: &ServiceManager, old_data: &Path, new_paths: &Paths, data_moved: bool) {
        if let Ok(Some(service)) = install::stop_service_if_present(manager, SERVICE_NAME) {
            let _ = service.delete();
        }
        let _ = install::set_tray_autostart(None);
        install::stop_tray_processes(&install_dir());
        if data_moved {
            log::logger().flush();
            if let Err(e) = std::fs::rename(&new_paths.data_dir, old_data) {
                log::error!(target: "migrate", "the data folder could not be moved back: {e}");
            }
        }
        let _ = std::fs::remove_dir_all(install_dir());
    }

    /// `itkj-agent migrate-legacy`: see the module documentation.
    pub fn migrate() -> Result<()> {
        install::require_elevation()?;
        if !in_legacy_install() {
            bail!("this installation already uses the current names");
        }
        let old_data = legacy::data_dir();
        let new_paths = Paths::resolve(None);
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("could not open the service manager")?;

        let old_service = install::stop_service_if_present(&manager, legacy::SERVICE_NAME)?;
        install::stop_tray_processes(&legacy::install_dir());

        // The data goes into a place no ordinary user prepared (see `install::set_aside_untrusted_data_folders`).
        let data_moved = match install::set_aside_untrusted_data_folders(&new_paths)
            .and_then(|_| move_data(&old_data, &new_paths.data_dir))
        {
            Ok(moved) => moved,
            Err(e) => {
                // Nothing has changed yet; the old service carries on.
                if let Some(service) = &old_service {
                    let _ = service.start::<&str>(&[]);
                }
                return Err(e);
            }
        };
        crate::logging::init(Some(&new_paths.log_file()), false);
        log::info!(target: "migrate", "moving the installation from {} to {}", legacy::install_dir().display(), install_dir().display());

        if let Err(e) = start_new(&manager, &new_paths) {
            log::error!(target: "migrate", "the move failed and is being undone: {e:#}");
            undo(&manager, &old_data, &new_paths, data_moved);
            if let Some(service) = &old_service {
                let _ = service.start::<&str>(&[]);
            }
            return Err(e);
        }

        if let Some(service) = old_service {
            service
                .delete()
                .map_err(|e| anyhow!("could not remove the old service: {e}"))?;
        }
        delete_legacy_run_value();
        log::info!(target: "migrate", "the agent now runs as {SERVICE_NAME} from {}", install_dir().display());
        log::logger().flush();
        install::remove_install_dir(&legacy::install_dir());
        Ok(())
    }

    /// Before a fresh install over an installation under the old names: the old service and tray
    /// helpers are removed and the data folder is carried over (logs and lockdown state; the
    /// install enrolls again).
    pub fn retire_before_install(manager: &ServiceManager) {
        let old_dir = legacy::install_dir();
        let had_service = match install::stop_service_if_present(manager, legacy::SERVICE_NAME) {
            Ok(Some(service)) => {
                let _ = service.delete();
                true
            }
            _ => false,
        };
        if !had_service && !old_dir.exists() && !legacy::data_dir().exists() {
            return;
        }
        println!("Replacing the installation in {}", old_dir.display());
        install::stop_tray_processes(&old_dir);
        delete_legacy_run_value();
        if let Err(e) = move_data(&legacy::data_dir(), &Paths::resolve(None).data_dir) {
            println!("The old data folder was left in place: {e:#}");
        }
        if !in_legacy_install() {
            install::remove_install_dir(&old_dir);
        }
    }

    /// During an uninstall: removes what an installation under the old names may have left.
    pub fn remove_leftovers() {
        if in_legacy_install() {
            return;
        }
        if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
            if let Ok(Some(service)) = install::stop_service_if_present(&manager, legacy::SERVICE_NAME) {
                let _ = service.delete();
            }
        }
        delete_legacy_run_value();
        let old_dir = legacy::install_dir();
        if old_dir.exists() {
            install::stop_tray_processes(&old_dir);
            install::remove_install_dir(&old_dir);
        }
        let old_data = legacy::data_dir();
        if old_data.exists() {
            let _ = std::fs::remove_dir_all(&old_data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_moved_only_when_the_new_folder_is_not_in_use() {
        assert_eq!(plan_data_move(false, false, false), DataPlan::Keep);
        assert_eq!(plan_data_move(false, true, true), DataPlan::Keep);
        assert_eq!(
            plan_data_move(true, false, false),
            DataPlan::Move { set_aside_new: false }
        );
        // A helper wrote a log into the new folder before the move: set it aside.
        assert_eq!(
            plan_data_move(true, true, false),
            DataPlan::Move { set_aside_new: true }
        );
        // Both exist and the new one is enrolled: never overwrite it.
        assert_eq!(plan_data_move(true, true, true), DataPlan::Keep);
    }
}
