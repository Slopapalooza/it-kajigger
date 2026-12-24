//! Where the agent keeps its files.

use std::path::{Path, PathBuf};

/// Development override for the data directory, honored by both binaries.
pub const DATA_DIR_ENV: &str = "KAJIGGER_DATA_DIR";

/// The name people see: in the services list, in installed apps, and in file properties.
pub const PRODUCT_NAME: &str = "ITKJ Endpoint Agent";
pub const PUBLISHER: &str = "ITKJ";
pub const SERVICE_NAME: &str = "ITKJEndpointAgent";
pub const SERVICE_DISPLAY_NAME: &str = PRODUCT_NAME;
pub const AGENT_EXE: &str = "itkj-agent.exe";
pub const TRAY_EXE: &str = "itkj-tray.exe";
pub const TRAY_RUN_VALUE: &str = "ITKJEndpointAgentTray";
/// Key under `HKLM\...\CurrentVersion\Uninstall` for the installed apps entry.
pub const UNINSTALL_KEY: &str = "ITKJEndpointAgent";

/// Folder names under Program Files, ProgramData, and a user's local app data:
/// `ITKJ\Endpoint Agent`.
const VENDOR_DIR: &str = "ITKJ";
const PRODUCT_DIR: &str = "Endpoint Agent";

/// `<base>\ITKJ\Endpoint Agent`.
pub fn product_dir(base: impl Into<PathBuf>) -> PathBuf {
    base.into().join(VENDOR_DIR).join(PRODUCT_DIR)
}

/// ITKJ Remote, the separate remote-control program the agent installs and arms (protocol section 9).
/// The module derives all of its own names from its application name.
pub mod remote {
    use std::path::PathBuf;

    /// The module's application name: its install folder, program, and Windows service carry it.
    pub const APP_NAME: &str = "ITKJ-Remote";
    pub const SERVICE_NAME: &str = APP_NAME;
    /// What the module's own installer calls the service.
    pub const SERVICE_DISPLAY_NAME: &str = "ITKJ-Remote Service";
    pub const EXE: &str = "ITKJ-Remote.exe";
    /// File name of the downloaded installer in the agent's private temporary folder. The module opens
    /// its install window when its file name ends in `install.exe` and reads server settings from a
    /// name that contains `=`, so this name must do neither.
    pub const SETUP_FILE: &str = "ITKJ-Remote-setup.exe";

    /// `%ProgramFiles%\ITKJ-Remote`.
    pub fn install_dir() -> PathBuf {
        super::program_files().join(APP_NAME)
    }

    /// `%ProgramFiles%\ITKJ-Remote\ITKJ-Remote.exe`. The module counts as installed when this file exists.
    pub fn installed_exe() -> PathBuf {
        install_dir().join(EXE)
    }

    /// Folder name the setup file unpacks itself into, under the local
    /// application data of the account that runs it.
    pub const SETUP_UNPACK_DIR: &str = "itkj-remote";

    /// `%LOCALAPPDATA%\itkj-remote` of the current account (for LocalSystem:
    /// `%SystemRoot%\System32\config\systemprofile\AppData\Local\itkj-remote`).
    /// `None` when the account has no usable local application data folder.
    pub fn setup_unpack_dir() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|base| base.is_absolute())
            .map(|base| base.join(SETUP_UNPACK_DIR))
    }

    /// Where the installed module keeps its ID, key pair, server settings, and logs: its service
    /// runs as LocalSystem but stores them in the LocalService profile,
    /// `%SystemRoot%\ServiceProfiles\LocalService\AppData\Roaming\ITKJ-Remote`.
    /// The module's uninstaller leaves this folder.
    pub fn module_data_dir() -> PathBuf {
        std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("ServiceProfiles")
            .join("LocalService")
            .join("AppData")
            .join("Roaming")
            .join(APP_NAME)
    }
}

/// The JIT admin module the agent installs (`docs/jit-admin.md` section 2).
pub mod jit {
    use std::path::PathBuf;

    /// `%ProgramFiles%\ITKJ\JIT` (the module's `consts::PROGRAM_DIR`): its three programs, writable only by SYSTEM
    /// and Administrators.
    pub fn program_dir() -> PathBuf {
        super::program_files().join(super::VENDOR_DIR).join("JIT")
    }
}

/// Names used before version 0.1.6, when the agent was installed as "IT-Kajigger Agent". They are only
/// read to move an existing installation to the current names.
pub mod legacy {
    use std::path::PathBuf;

    pub const SERVICE_NAME: &str = "KajiggerAgent";
    pub const AGENT_EXE: &str = "kajigger-agent.exe";
    pub const TRAY_EXE: &str = "kajigger-tray.exe";
    pub const TRAY_RUN_VALUE: &str = "KajiggerTray";
    pub const FIREWALL_GROUP: &str = "Kajigger Lockdown";
    const DIR: &str = "Kajigger";

    /// `%ProgramData%\Kajigger`.
    pub fn data_dir() -> PathBuf {
        super::program_data().join(DIR)
    }

    /// `%ProgramFiles%\Kajigger`.
    pub fn install_dir() -> PathBuf {
        super::program_files().join(DIR)
    }
}

fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn program_files() -> PathBuf {
    std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

/// `%ProgramData%\ITKJ\Endpoint Agent` (or `/var/lib/itkj-agent` elsewhere).
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        product_dir(program_data())
    } else {
        PathBuf::from("/var/lib/itkj-agent")
    }
}

/// `%ProgramFiles%\ITKJ\Endpoint Agent` (or `/opt/itkj-agent` elsewhere).
pub fn install_dir() -> PathBuf {
    if cfg!(windows) {
        product_dir(program_files())
    } else {
        PathBuf::from("/opt/itkj-agent")
    }
}

/// All paths below the data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub data_dir: PathBuf,
}

impl Paths {
    /// Explicit directory, then `KAJIGGER_DATA_DIR`, then the platform default.
    pub fn resolve(explicit: Option<&Path>) -> Paths {
        let data_dir = match explicit {
            Some(p) => p.to_path_buf(),
            None => match std::env::var_os(DATA_DIR_ENV).filter(|v| !v.is_empty()) {
                Some(v) => PathBuf::from(v),
                None => default_data_dir(),
            },
        };
        Paths { data_dir }
    }

    pub fn new(data_dir: impl Into<PathBuf>) -> Paths {
        Paths {
            data_dir: data_dir.into(),
        }
    }

    /// True when this is the real machine-wide location (not a development override).
    pub fn is_default(&self) -> bool {
        self.data_dir == default_data_dir()
    }

    pub fn config_file(&self) -> PathBuf {
        self.data_dir.join("agent.json")
    }
    /// The device's keys, left by `uninstall` for an installation that follows.
    pub fn reinstall_file(&self) -> PathBuf {
        self.data_dir.join("reinstall.json")
    }
    pub fn policy_file(&self) -> PathBuf {
        self.data_dir.join("policy.json")
    }
    /// Small persistent facts (seen threats, condition states, last version).
    pub fn state_file(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }
    /// Connection state written by the running agent for `itkj-agent status`.
    pub fn runtime_status_file(&self) -> PathBuf {
        self.data_dir.join("runtime-status.json")
    }
    /// Left by the restart helper when an updated agent did not stay up; read and
    /// removed by the agent that runs next.
    pub fn update_result_file(&self) -> PathBuf {
        self.data_dir.join("update-result.json")
    }
    /// Written by an agent when the server has welcomed it: the version that
    /// is running. The restart helper waits for it before it accepts an update.
    pub fn update_confirmed_file(&self) -> PathBuf {
        self.data_dir.join("update-confirmed")
    }
    /// Written by an agent right before it replaces its own binary, for the
    /// helper that a scheduled task runs if the machine restarts in the middle.
    pub fn update_recovery_file(&self) -> PathBuf {
        self.data_dir.join("update-recovery.json")
    }
    pub fn lockdown_backup_file(&self) -> PathBuf {
        self.data_dir.join("lockdown-backup.json")
    }
    pub fn lockdown_state_file(&self) -> PathBuf {
        self.data_dir.join("lockdown-state.json")
    }
    /// What the agent remembers about ITKJ Remote (installed version, applied configuration). No secrets.
    pub fn remote_state_file(&self) -> PathBuf {
        self.data_dir.join("remote-state.json")
    }
    /// What the agent remembers about the JIT admin module (installed version and how it was installed). No secrets.
    pub fn jit_state_file(&self) -> PathBuf {
        self.data_dir.join("jit-state.json")
    }
    /// The configurations ledger (protocol section 16.32): what configurations changed and what was there before. No
    /// passwords, but values that were there before can be anything.
    pub fn configurations_file(&self) -> PathBuf {
        self.data_dir.join("configurations.json")
    }
    /// The ledger an uninstall kept for an installation that follows, without anything secret.
    pub fn kept_configurations_file(&self) -> PathBuf {
        self.data_dir.join("configurations-kept.json")
    }
    /// The SNMP trap relay's settings as the server last sent them, and the firewall rule made for them. Not secret.
    /// Help requests each account sent in the last hour, so a restart does not reset the limit.
    pub fn help_quota_file(&self) -> PathBuf {
        self.data_dir.join("help-quota.json")
    }
    /// Server addresses the agent checked in the last day (agent-protocol section 2.5), so the daily limit survives
    /// a restart (B-20).
    pub fn relocation_checks_file(&self) -> PathBuf {
        self.data_dir.join("relocation-checks.json")
    }
    /// Help requests already answered, so one whose file could not be removed is never sent twice (B-09).
    pub fn help_answered_file(&self) -> PathBuf {
        self.data_dir.join("help-answered.json")
    }
    pub fn snmp_relay_file(&self) -> PathBuf {
        self.data_dir.join("snmp-relay.json")
    }
    /// The publishers whose builds the agent accepts, as the server last sent them. Not secret.
    pub fn signing_file(&self) -> PathBuf {
        self.data_dir.join("signing.json")
    }
    /// The pinned publisher list key and the number of the newest list accepted (section 10). Not secret.
    pub fn signing_pin_file(&self) -> PathBuf {
        self.data_dir.join("signing-pin.json")
    }
    /// Which certificates the agent added to the machine's trust stores, so it removes only those.
    pub fn signing_trust_file(&self) -> PathBuf {
        self.data_dir.join("signing-trust.json")
    }
    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn log_file(&self) -> PathBuf {
        self.log_dir().join("agent.log")
    }
    /// Private scratch space for script files (SYSTEM and Administrators only).
    pub fn tmp_dir(&self) -> PathBuf {
        self.data_dir.join("tmp")
    }
    /// The folder of the `TEMP` folders the service gives the programs it starts as SYSTEM (SYSTEM and Administrators
    /// only): `%ProgramData%\ITKJ\Temp` for the real data folder, a path without spaces, since package scripts
    /// often use `$env:TEMP` unquoted; `systemp` in any other data folder.
    pub fn system_temp_root(&self) -> PathBuf {
        match self.data_dir.parent().filter(|_| self.is_default()) {
            Some(vendor) => vendor.join("Temp"),
            None => self.data_dir.join("systemp"),
        }
    }
    /// Durable frames waiting for the server (final job updates and events).
    pub fn outbox_dir(&self) -> PathBuf {
        self.data_dir.join("outbox")
    }
    pub fn public_dir(&self) -> PathBuf {
        self.data_dir.join("public")
    }
    pub fn status_file(&self) -> PathBuf {
        self.public_dir().join("status.json")
    }
    pub fn spool_dir(&self) -> PathBuf {
        self.data_dir.join("spool")
    }
    pub fn tickets_dir(&self) -> PathBuf {
        self.spool_dir().join("tickets")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_protocol() {
        let p = Paths::new("data");
        assert_eq!(p.config_file(), Path::new("data").join("agent.json"));
        assert_eq!(p.status_file(), Path::new("data").join("public").join("status.json"));
        assert_eq!(p.tickets_dir(), Path::new("data").join("spool").join("tickets"));
        assert_eq!(p.lockdown_backup_file(), Path::new("data").join("lockdown-backup.json"));
        assert_eq!(p.log_file(), Path::new("data").join("logs").join("agent.log"));
    }

    #[test]
    fn remote_module_names() {
        let exe = remote::installed_exe();
        assert!(exe.ends_with(Path::new("ITKJ-Remote").join("ITKJ-Remote.exe")));
        assert_eq!(remote::SERVICE_NAME, "ITKJ-Remote");
        assert!(remote::module_data_dir().ends_with(
            Path::new("ServiceProfiles")
                .join("LocalService")
                .join("AppData")
                .join("Roaming")
                .join("ITKJ-Remote")
        ));
        if let Some(unpacked) = remote::setup_unpack_dir() {
            assert!(unpacked.is_absolute() && unpacked.ends_with("itkj-remote"));
        }
        // The installer's file name must not make the module open its install window or read settings from it.
        assert!(!remote::SETUP_FILE.to_ascii_lowercase().ends_with("install.exe"));
        assert!(!remote::SETUP_FILE.contains('='));
        assert!(remote::SETUP_FILE.ends_with(".exe"));
        assert_eq!(
            Paths::new("data").remote_state_file(),
            Path::new("data").join("remote-state.json")
        );
    }

    #[test]
    fn explicit_directory_wins() {
        let p = Paths::resolve(Some(Path::new("explicit")));
        assert_eq!(p.data_dir, PathBuf::from("explicit"));
        assert!(!p.is_default());
    }
}
