//! IT-Kajigger endpoint agent.
//!
//! See `docs/agent-protocol.md` for the contract with the server and
//! `agent/README.md` for how the pieces fit together.

mod backoff;
mod bitlocker;
mod choco;
mod choco_apps;
mod choco_files;
mod choco_first;
mod choco_lib;
mod choco_proxy;
mod choco_setup;
mod cli;
mod conditions;
mod config;
mod configs;
mod core;
mod defender;
mod desktop_preview;
mod disk_scan;
mod enroll;
mod ghost;
mod idle;
mod install;
mod installer_version;
mod inventory;
mod jit;
mod jobs;
mod legacy;
mod library;
mod lockdown;
mod logging;
mod msi_log;
mod net;
mod outbox;
mod platform;
mod proc;
mod ps;
mod recovery;
mod relocate;
mod reinstall;
mod remote;
mod runtime;
mod safety;
mod selfupdate;
mod service;
mod session;
mod signing;
mod snmp_relay;
mod spool;
mod status;
mod systemp;
mod tasks;
mod traylink;
mod uninstall;
mod update_commit;
mod update_failures;
mod updates;

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use kajigger_common::paths::Paths;
use kajigger_common::protocol::Section;

use crate::cli::{Cli, CollectSection, Command};
use crate::core::RunMode;
use crate::proc::CancelFlag;

fn async_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")
}

/// `run`: the agent in the foreground until Ctrl+C.
fn run_foreground(
    server: Option<String>,
    deploy: Option<String>,
    token: Option<String>,
    data_dir: Option<std::path::PathBuf>,
    safe: bool,
) -> Result<()> {
    let paths = Paths::resolve(data_dir.as_deref());
    logging::init(Some(&paths.log_file()), true);
    let runtime = async_runtime()?;
    let stop = CancelFlag::new();
    let on_signal = stop.clone();
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            log::info!(target: "runtime", "Ctrl+C received");
            on_signal.cancel();
        }
    });
    let options = runtime::RunOptions {
        paths,
        safe,
        mode: RunMode::Foreground,
        server,
        token,
        deploy,
        session_changed: Arc::new(tokio::sync::Notify::new()),
    };
    let result = runtime.block_on(runtime::run(options, stop)).map(|_| ());
    // Do not wait forever for helper threads that are still winding down.
    runtime.shutdown_timeout(std::time::Duration::from_secs(10));
    result
}

/// `collect <section>`: run one collector and print what it would send.
fn collect(section: CollectSection, offline: bool) -> Result<()> {
    logging::init(None, true);
    let runtime = async_runtime()?;
    let options = inventory::Options {
        online_patch_scan: !offline,
        third_party: true,
        choco_proxy: None,
        // A developer command prints to the console: key IDs only, never the passwords.
        escrow_recovery_keys: false,
        // It only looks.
        safe: safety::SafeMode::new(true),
    };
    let data = runtime.block_on(async {
        match section {
            CollectSection::Metrics => inventory::collect_metrics().await,
            CollectSection::System => inventory::collect(Section::System, options).await,
            CollectSection::Software => inventory::collect(Section::Software, options).await,
            CollectSection::Patches => inventory::collect(Section::Patches, options).await,
            CollectSection::Antivirus => inventory::collect(Section::Antivirus, options).await,
            CollectSection::Threats => inventory::collect(Section::Threats, options).await,
            CollectSection::Encryption => inventory::collect(Section::Encryption, options).await,
        }
    })?;
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Install {
            server,
            deploy,
            token,
            allow_http,
        } => install::install(&server, deploy.as_deref(), token.as_deref(), allow_http),
        Command::Uninstall { forget } => install::uninstall(forget),
        Command::Service => service::run_dispatcher(),
        Command::Run {
            server,
            deploy,
            token,
            data_dir,
            safe,
        } => run_foreground(server, deploy, token, data_dir, safe),
        Command::Status { data_dir } => status::print(&Paths::resolve(data_dir.as_deref())),
        Command::Collect { section, offline } => collect(section, offline),
        Command::RestartService => service::restart_after_update(),
        Command::RecoverUpdate => service::recover_update(),
        Command::MigrateLegacy => legacy::migrate(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            log::logger().flush();
            ExitCode::FAILURE
        }
    }
}
