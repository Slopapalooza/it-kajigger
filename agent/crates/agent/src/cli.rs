//! The command line (protocol section 8) plus developer commands.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "itkj-agent", version, about = "ITKJ Endpoint Agent")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Install to %ProgramFiles%\ITKJ\Endpoint Agent, register the service, enroll, start.
    Install {
        /// Server URL, for example https://rmm.example.com
        #[arg(long)]
        server: String,
        /// Deployment ID of the client or folder the device joins (Add device in the web app)
        #[arg(long, required_unless_present = "token", conflicts_with = "token")]
        deploy: Option<String>,
        /// Enrollment token (kje_...), from servers before deployment IDs
        #[arg(long)]
        token: Option<String>,
        /// Install against an http:// server. Anyone on the network path can then read and change what the
        /// agent receives; for test setups only.
        #[arg(long)]
        allow_http: bool,
    },
    /// Stop and remove the service, tray autostart, and data. One file stays, readable by administrators only: with
    /// the key in it, an installation within 30 days proves that it is the same device. The server accepts that key
    /// for nothing else, and not at all after 30 days.
    Uninstall {
        /// Leave no file: a later installation has to be confirmed by a technician. For a computer that becomes a
        /// disk image or goes to someone else.
        #[arg(long)]
        forget: bool,
    },
    /// Entry point used by the Windows service manager.
    Service,
    /// Run in the foreground (development).
    Run {
        /// Server URL; optional when the data directory is already configured
        #[arg(long)]
        server: Option<String>,
        /// Deployment ID of a client or folder; optional when already enrolled
        #[arg(long, conflicts_with = "token")]
        deploy: Option<String>,
        /// Enrollment token (kje_...); optional when already enrolled
        #[arg(long)]
        token: Option<String>,
        /// Data directory (default: KAJIGGER_DATA_DIR, then %ProgramData%\ITKJ\Endpoint Agent)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Refuse everything that changes system protection or installs software
        #[arg(long)]
        safe: bool,
    },
    /// Print connection and enrollment state.
    Status {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Developer command: run one inventory collector and print its JSON.
    Collect {
        section: CollectSection,
        /// For `patches`: only read what Windows Update already knows locally
        #[arg(long)]
        offline: bool,
    },
    /// Restart the service after a self-update (started by the agent itself).
    #[command(hide = true)]
    RestartService,
    /// Finish an update that a restart of the machine cut short (started by a scheduled task).
    #[command(hide = true)]
    RecoverUpdate,
    /// Move an installation made under the old names to the current ones (started by the agent itself).
    #[command(hide = true)]
    MigrateLegacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CollectSection {
    System,
    Software,
    Patches,
    Antivirus,
    Threats,
    /// BitLocker status per volume (recovery passwords are never printed)
    Encryption,
    Metrics,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("itkj-agent").chain(args.iter().copied()))
    }

    #[test]
    fn protocol_commands_parse() {
        match parse(&["install", "--server", "https://rmm.example.com", "--token", "kje_x"])
            .expect("install")
            .command
        {
            Command::Install {
                server,
                deploy,
                token,
                allow_http,
            } => {
                assert_eq!(server, "https://rmm.example.com");
                assert_eq!(token.as_deref(), Some("kje_x"));
                assert!(deploy.is_none() && !allow_http);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            parse(&["uninstall"]).expect("uninstall").command,
            Command::Uninstall { forget: false }
        ));
        assert!(matches!(
            parse(&["uninstall", "--forget"]).expect("uninstall").command,
            Command::Uninstall { forget: true }
        ));
        assert!(matches!(
            parse(&["service"]).expect("service").command,
            Command::Service
        ));
        assert!(matches!(
            parse(&["status"]).expect("status").command,
            Command::Status { data_dir: None }
        ));
        match parse(&[
            "run",
            "--server",
            "http://localhost:8080",
            "--token",
            "kje_x",
            "--data-dir",
            "d",
            "--safe",
        ])
        .expect("run")
        .command
        {
            Command::Run {
                server,
                token,
                data_dir,
                safe,
                ..
            } => {
                assert_eq!(server.as_deref(), Some("http://localhost:8080"));
                assert_eq!(token.as_deref(), Some("kje_x"));
                assert_eq!(data_dir, Some(PathBuf::from("d")));
                assert!(safe);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["run"]).expect("run without arguments").command {
            Command::Run {
                server,
                deploy,
                token,
                data_dir,
                safe,
            } => {
                assert!(deploy.is_none());
                assert!(server.is_none() && token.is_none() && data_dir.is_none() && !safe);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn install_requires_server_and_a_deployment_id_or_token() {
        assert!(parse(&["install"]).is_err());
        assert!(parse(&["install", "--server", "https://x"]).is_err());
        let id = "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10";
        assert!(parse(&["install", "--server", "https://x", "--deploy", id, "--token", "kje_x"]).is_err());
        match parse(&["install", "--server", "https://x", "--deploy", id])
            .expect("deploy")
            .command
        {
            Command::Install { deploy, token, .. } => {
                assert_eq!(deploy.as_deref(), Some(id));
                assert!(token.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["install", "--server", "http://x", "--token", "kje_x", "--allow-http"])
            .expect("install")
            .command
        {
            Command::Install { allow_http, .. } => assert!(allow_http),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn collect_sections() {
        for (name, expected) in [
            ("system", CollectSection::System),
            ("software", CollectSection::Software),
            ("patches", CollectSection::Patches),
            ("antivirus", CollectSection::Antivirus),
            ("threats", CollectSection::Threats),
            ("encryption", CollectSection::Encryption),
            ("metrics", CollectSection::Metrics),
        ] {
            match parse(&["collect", name]).expect(name).command {
                Command::Collect { section, offline } => {
                    assert_eq!(section, expected);
                    assert!(!offline);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(parse(&["collect", "secrets"]).is_err());
    }
}
