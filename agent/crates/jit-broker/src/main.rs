//! ITKJ JIT broker, supervisor, backstop sweep, and installer (`docs/jit-admin.md`).
//!
//! Modes:
//! - `service broker` / `service supervisor`: the two services (started by the SCM only).
//! - `sweep`: the scheduled backstop.
//! - `install [--qr-login] [--native-uac]`, `repair [--qr-login] [--native-uac]`, `uninstall`, `prepare-update`,
//!   `status`: used by the agent.
//! - `desktop-acl grant|revoke <logon-sid>`, `idle-probe`: the broker's own helpers inside a user session (internal).
//! - `observe <session-id> <host-pid>`: reads a native elevation prompt in a user session (internal; WS5b, a stub).

mod adapters;
mod callers;
mod clock;
mod grant;
mod journal;
mod keys;
mod manifest;
mod outbox;
mod paths;
mod policy;
mod store;
mod util;
mod wire;

#[cfg(windows)]
mod broker;
#[cfg(windows)]
mod cleanup;
#[cfg(windows)]
mod evidence;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod logging;
#[cfg(windows)]
mod observer;
#[cfg(windows)]
mod supervisor;
#[cfg(windows)]
mod sys;
#[cfg(windows)]
mod trust;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    let code = match mode.as_slice() {
        ["service", "broker"] => service(sys::service::Which::Broker, broker::run),
        ["service", "supervisor"] => service(sys::service::Which::Supervisor, supervisor::run),
        ["sweep"] => supervisor::sweep(),
        ["install", flags @ ..] if install::parse_flags(flags).is_some() => {
            logging::init_stderr();
            let f = install::parse_flags(flags).unwrap_or_default();
            install::install(f.qr_login, f.native_uac)
        }
        ["repair", flags @ ..] if install::parse_flags(flags).is_some() => {
            logging::init_stderr();
            let f = install::parse_flags(flags).unwrap_or_default();
            install::repair(f.qr_login, f.native_uac)
        }
        ["uninstall"] => {
            logging::init_stderr();
            install::uninstall()
        }
        ["prepare-update"] => {
            logging::init_stderr();
            install::prepare_update()
        }
        ["status"] => install::status(),
        ["desktop-acl", ..] => sys::desktop::helper_main(&args[2..]),
        ["idle-probe", ..] => sys::idle::probe_main(&args[2..]),
        [m, ..] if *m == kajigger_jit_common::consts::OBSERVE_MODE => observer::main(&args[2..]),
        _ => {
            eprintln!(
                "itkj-jit-broker {}\nusage: itkj-jit-broker (service broker | service supervisor | sweep | install [--qr-login] [--native-uac] | repair [--qr-login] [--native-uac] | uninstall | prepare-update | status)",
                kajigger_jit_common::JIT_VERSION
            );
            2
        }
    };
    std::process::exit(code);
}

#[cfg(windows)]
fn service(
    which: sys::service::Which,
    body: fn(std::sync::mpsc::Receiver<sys::service::ServiceEvent>) -> anyhow::Result<()>,
) -> i32 {
    match sys::service::run(which, body) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("itkj-jit-broker runs on Windows only");
    std::process::exit(2);
}
