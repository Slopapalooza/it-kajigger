//! ITKJ JIT admin per-session UI, `itkj-jit-ui.exe` (`docs/jit-admin.md` section 3.1).
//!
//! Runs as the signed-in standard user and talks only to the broker's UI pipe. It never decides authorization:
//! it shows what the broker says and sends only what the user explicitly chose.
//!
//! - No arguments: the resident instance (one per session): notification icon, Technician Mode hotkey, events.
//! - `request "<path>"`: the request form for one file (the Explorer context menu runs this).
//!
//! Built for the Windows GUI subsystem: no console window appears.

#![cfg_attr(windows, windows_subsystem = "windows")]

// The preview build answers from sample data instead of the broker (`preview.rs`): never in a release build.
#[cfg(all(feature = "preview", not(debug_assertions)))]
compile_error!("the preview feature is for screenshots only and must never be in a release build");

mod broker;
#[cfg(windows)]
mod dialog;
#[cfg(windows)]
mod layout;
mod model;
#[cfg(feature = "preview")]
mod preview;
mod text;
#[macro_use]
mod uilog;

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod theme;
#[cfg(windows)]
mod wnd;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Resident,
    Request(String),
    #[cfg(feature = "preview")]
    Preview(String),
    Usage,
}

fn parse_args(args: &[String]) -> Mode {
    match args {
        [] => Mode::Resident,
        [verb, path] if verb.eq_ignore_ascii_case("request") && !path.trim().is_empty() && path.len() <= 32_767 => {
            Mode::Request(path.clone())
        }
        #[cfg(feature = "preview")]
        [verb, scene] if verb == "preview" => Mode::Preview(scene.clone()),
        _ => Mode::Usage,
    }
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Mode::Resident => app::run_resident(),
        Mode::Request(path) => app::run_request(&path),
        #[cfg(feature = "preview")]
        Mode::Preview(scene) => app::run_preview(&scene),
        Mode::Usage => std::process::exit(2),
    }
}

#[cfg(not(windows))]
fn main() {
    // The shared logic builds everywhere for tests; the program itself is Windows only.
    let _ = (parse_args(&[]), broker::timeout_for, model::unavailable_text, text::now);
    eprintln!("itkj-jit-ui: unsupported on this platform");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&[]), Mode::Resident);
        assert_eq!(
            parse_args(&s(&["request", r"C:\x\setup.exe"])),
            Mode::Request(r"C:\x\setup.exe".into())
        );
        assert_eq!(parse_args(&s(&["REQUEST", "a.msi"])), Mode::Request("a.msi".into()));
        assert_eq!(parse_args(&s(&["request"])), Mode::Usage);
        assert_eq!(parse_args(&s(&["request", " "])), Mode::Usage);
        assert_eq!(parse_args(&s(&["request", "a", "b"])), Mode::Usage);
        assert_eq!(parse_args(&s(&["--install"])), Mode::Usage);
    }
}
