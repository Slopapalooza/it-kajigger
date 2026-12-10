//! What the manager needs from the machine, as traits: the installed
//! program and its service ([`ModuleRunner`]) and the package download
//! ([`PackageSource`]). The Windows implementations are in `windows.rs` and
//! `download.rs`; tests use the fake in `fake.rs`.

use std::fmt;
use std::path::Path;

use futures_util::future::BoxFuture;
use kajigger_common::policy::RemotePackage;
use kajigger_common::protocol::RemoteServiceState;

use crate::config::Secret;
use crate::safety::SystemChange;

/// One invocation of the installed program.
///
/// `Display` is what may be written to a log: it never contains the
/// password. [`Switch::args`] is the real argument vector and is only handed
/// to the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Switch {
    /// `--get-id`: prints the rendezvous ID.
    GetId,
    /// `--config "host=...,key=...,api=...,relay=..."`: sets the servers.
    Config(String),
    /// `--option <key> <value>`: writes an option.
    SetOption { key: &'static str, value: String },
    /// `--option <key>`: prints an option.
    GetOption(&'static str),
    /// `--password <text>`: sets the permanent password; empty clears it.
    SetPassword(Secret),
    /// `--password-stdin`, with the password as the first line of standard
    /// input (client patch 0052): sets it without putting it on a command
    /// line, where process auditing and security products would record it.
    SetPasswordStdin(Secret),
}

impl Switch {
    pub fn set(key: &'static str, value: &str) -> Switch {
        Switch::SetOption {
            key,
            value: value.to_string(),
        }
    }

    /// Clears the permanent password.
    pub fn clear_password() -> Switch {
        Switch::SetPassword(Secret::new(""))
    }

    /// The arguments the program is started with. For [`Switch::SetPassword`]
    /// this contains the password: never log the result.
    pub fn args(&self) -> Vec<String> {
        match self {
            Switch::GetId => vec!["--get-id".to_string()],
            Switch::Config(config) => vec!["--config".to_string(), config.clone()],
            Switch::SetOption { key, value } => {
                vec!["--option".to_string(), key.to_string(), value.clone()]
            }
            Switch::GetOption(key) => vec!["--option".to_string(), key.to_string()],
            Switch::SetPassword(password) => vec!["--password".to_string(), password.expose().to_string()],
            Switch::SetPasswordStdin(_) => vec!["--password-stdin".to_string()],
        }
    }

    /// What the program gets on standard input: the password line for
    /// [`Switch::SetPasswordStdin`], nothing for every other switch. Never
    /// log the result.
    pub fn stdin(&self) -> Option<Vec<u8>> {
        match self {
            Switch::SetPasswordStdin(password) => Some(format!("{}\n", password.expose()).into_bytes()),
            _ => None,
        }
    }

    /// A short name for error messages, without any value.
    pub fn name(&self) -> String {
        match self {
            Switch::GetId => "--get-id".to_string(),
            Switch::Config(_) => "--config".to_string(),
            Switch::SetOption { key, .. } | Switch::GetOption(key) => format!("--option {key}"),
            Switch::SetPassword(_) => "--password".to_string(),
            Switch::SetPasswordStdin(_) => "--password-stdin".to_string(),
        }
    }
}

impl fmt::Display for Switch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Switch::GetId => f.write_str("--get-id"),
            Switch::Config(config) => write!(f, "--config \"{config}\""),
            Switch::SetOption { key, value } if value.is_empty() => write!(f, "--option {key} \"\""),
            Switch::SetOption { key, value } => write!(f, "--option {key} {value}"),
            Switch::GetOption(key) => write!(f, "--option {key}"),
            Switch::SetPassword(password) if password.expose().is_empty() => f.write_str("--password \"\""),
            Switch::SetPassword(_) => f.write_str("--password ***"),
            Switch::SetPasswordStdin(_) => f.write_str("--password-stdin ***"),
        }
    }
}

/// The module on this machine.
///
/// Everything that starts the module's program or changes the machine takes
/// a [`SystemChange`], so none of it can happen in safe mode. The three
/// questions without a permit only look.
pub trait ModuleRunner: Send + Sync {
    /// Whether the installed program exists.
    fn is_installed(&self) -> bool;

    /// Identifies the installed program file, so that an upgrade can tell a
    /// replaced file from one that was left as it was. `None` when it does
    /// not exist.
    fn installed_fingerprint(&self) -> Option<String>;

    fn service_state(&self) -> RemoteServiceState;

    /// Whether a user is signed in who could accept a connection.
    fn user_signed_in(&self) -> bool;

    /// Runs the installed program with one switch and returns what it wrote
    /// to standard output. The exit code says nothing (it is always 0).
    fn run_switch<'a>(&'a self, permit: &'a SystemChange, switch: &'a Switch) -> BoxFuture<'a, Result<String, String>>;

    /// Runs the downloaded setup file (`--silent-install printer=0 FIREWALLRULES=0`) and
    /// returns what it printed.
    fn run_setup<'a>(&'a self, permit: &'a SystemChange, setup: &'a Path) -> BoxFuture<'a, Result<String, String>>;

    /// Removes the firewall rules a module installer added for the installed program (installers before agent
    /// 0.1.21 were not told to leave them out, and an older package may ignore that). Returns how many it removed.
    fn remove_firewall_rules<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<u32, String>>;

    /// Removes what the setup file leaves behind: the copy of the program
    /// it unpacked (about 80 MB in the local application data of the account
    /// that ran it), and any process still running from there.
    fn remove_setup_leftovers<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>>;

    /// Creates the module's service if it is missing and starts it. Returns
    /// true when the service had to be created.
    fn ensure_service<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<bool, String>>;

    /// Runs the installed program's own uninstaller. It leaves the module's data behind.
    fn uninstall<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>>;

    /// Removes the module's data (its ID, key pair, server settings, and
    /// logs), which its uninstaller leaves. Only for a module that is gone.
    fn remove_module_data<'a>(&'a self, permit: &'a SystemChange) -> BoxFuture<'a, Result<(), String>>;
}

/// Where the module's package comes from.
pub trait PackageSource: Send + Sync {
    /// Downloads `package` into `dest` and checks its SHA-256. On failure
    /// nothing is left at `dest`.
    fn fetch<'a>(&'a self, package: &'a RemotePackage, dest: &'a Path) -> BoxFuture<'a, Result<(), String>>;

    /// Checks the downloaded file's signature when the package is marked as
    /// signed (protocol section 10). The error is why it is refused.
    fn verify<'a>(&'a self, package: &'a RemotePackage, file: &'a Path) -> BoxFuture<'a, Result<(), String>>;

    /// Whether the agent's own server is plain `http` (development), where the module's report URL may be too.
    fn allows_plain_http(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_become_separate_arguments() {
        assert_eq!(Switch::GetId.args(), ["--get-id"]);
        assert_eq!(
            Switch::Config("host=a,key=b,api=c,relay=d".into()).args(),
            ["--config", "host=a,key=b,api=c,relay=d"]
        );
        assert_eq!(
            Switch::set("approve-mode", "password").args(),
            ["--option", "approve-mode", "password"]
        );
        assert_eq!(
            Switch::GetOption("custom-rendezvous-server").args(),
            ["--option", "custom-rendezvous-server"]
        );
        assert_eq!(
            Switch::SetPassword(Secret::new("pw one")).args(),
            ["--password", "pw one"]
        );
        // Clearing passes an empty argument, not no argument.
        assert_eq!(Switch::clear_password().args(), ["--password", ""]);
    }

    #[test]
    fn nothing_printable_contains_the_password() {
        let switch = Switch::SetPassword(Secret::new("Tr0ub4dor&3"));
        for text in [switch.to_string(), switch.name(), format!("{switch:?}")] {
            assert!(!text.contains("Tr0ub4dor"), "{text}");
        }
        assert_eq!(switch.to_string(), "--password ***");
        // From standard input: the password is in neither the arguments nor anything printable.
        let piped = Switch::SetPasswordStdin(Secret::new("Tr0ub4dor&3"));
        assert_eq!(piped.args(), ["--password-stdin"]);
        assert_eq!(piped.stdin().as_deref(), Some(&b"Tr0ub4dor&3\n"[..]));
        for text in [piped.to_string(), piped.name(), format!("{piped:?}")] {
            assert!(!text.contains("Tr0ub4dor"), "{text}");
        }
        assert_eq!(switch.stdin(), None);
        assert_eq!(Switch::GetId.stdin(), None);
        assert_eq!(Switch::clear_password().to_string(), "--password \"\"");
        assert_eq!(Switch::set("enable-audio", "N").to_string(), "--option enable-audio N");
        assert_eq!(Switch::set("enable-audio", "N").name(), "--option enable-audio");
    }
}
