//! IT-Kajigger tray helper.
//!
//! Runs in each user session, shows a notification icon with "Request
//! support..." and "About", and exchanges files with the agent service
//! (`public\status.json` and `spool\tickets\`). It never talks to the server.
//! While the policy shows it, it also answers the service's questions about
//! the user's own printers, and says how long nobody has used the session,
//! over the tray link pipe (protocol section 7.1).
//!
//! Built for the Windows GUI subsystem: no console window appears.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod drives;
mod image;
mod printers;
mod spoolio;

#[cfg(windows)]
mod capture;
#[cfg(windows)]
mod idle;
#[cfg(windows)]
mod link;
#[cfg(windows)]
mod preview;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None => ui::run(),
        // One desktop preview to standard output, for the service (protocol section 13).
        Some(kajigger_common::preview::TRAY_PREVIEW_ARG) if args.next().is_none() => std::process::exit(preview::run()),
        // How long this session has had no input, for the service (protocol section 5).
        Some(kajigger_common::idle::TRAY_IDLE_ARG) if args.next().is_none() => std::process::exit(idle::run()),
        Some(_) => std::process::exit(kajigger_common::preview::exit::USAGE),
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("itkj-tray: unsupported on this platform");
    std::process::exit(1);
}
