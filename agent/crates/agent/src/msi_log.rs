//! Why Windows Installer failed a package, from the log its script had Windows Installer write.
//!
//! Exit code 1603 only says that something went wrong; the log says what. It is in the agent's own temporary folder,
//! which is emptied when the agent starts again, so the agent reads it right after the run and puts what matters in the
//! job's output.

use std::io::Read;
use std::path::{Path, PathBuf};

use kajigger_common::validate::clean_text;

use crate::choco_files::{between, is_in, parts, words};

const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// The longest message repeated as the reason, in characters.
const MAX_REASON: usize = 300;
/// How many lines before the failing step are repeated, and how long each may be.
const LINES: usize = 12;
const MAX_LINE: usize = 400;

/// A run of Windows Installer that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub exit_code: String,
    pub log: PathBuf,
}

/// The failed run of `package` in Chocolatey's output: `Running ["C:\Windows\System32\msiexec.exe" /i "..." /quiet
/// /norestart /l*v "...\GoogleChrome.160.0.MsiInstall.log"] was not successful. Exit code was '1603'.`, before `The
/// upgrade of GoogleChrome was NOT successful.` `None` when it wrote no log.
pub fn failed(output: &str, package: &str) -> Option<Failed> {
    let mut run = None;
    let mut found = None;
    for line in output.lines() {
        if line.contains("Running [") && line.contains("] was not successful. Exit code was '") {
            run = Some(line);
        } else if let Some(name) = between(line, "The upgrade of ", " was NOT successful")
            .or_else(|| between(line, "The install of ", " was NOT successful"))
        {
            // What came before this line belongs to this package, also when it is not the one asked for.
            let last = run.take();
            if name.eq_ignore_ascii_case(package) {
                found = last;
            }
        }
    }
    let line = found?;
    let mut words = words(between(line, "Running [", "] was not successful")?).into_iter();
    if !parts(&words.next()?).last()?.eq_ignore_ascii_case("msiexec.exe") {
        return None;
    }
    words.find(|w| w.to_ascii_lowercase().starts_with("/l"))?;
    Some(Failed {
        exit_code: between(line, "Exit code was '", "'")?.to_string(),
        log: PathBuf::from(words.next()?),
    })
}

/// What a log says about the failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Why {
    /// In a few words, without a period at the end.
    pub reason: String,
    /// The lines of the log up to the step that failed.
    pub lines: Vec<String>,
}

/// Reads the log of a failed run. Only one in the agent's own download folder (`cache`), where no user can put a link.
pub fn read(log: &Path, cache: &Path) -> Option<Why> {
    if !is_in(log, cache) {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(log)
        .ok()?
        .take(MAX_LOG_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    why(&decode(&bytes))
}

/// Windows Installer writes UTF-16 with a byte order mark; `/l` with some options, the system's own code page.
fn decode(bytes: &[u8]) -> String {
    match bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some(wide) => {
            let units: Vec<u16> = wide.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
            String::from_utf16_lossy(&units)
        }
        None => crate::proc::decode_output(bytes),
    }
}

/// Whether a line may be repeated: command lines and properties can hold a password or a key.
fn may_be_shown(line: &str) -> bool {
    let lower = line.to_lowercase();
    !line.trim().is_empty()
        && !["property", "command line", "commandline"]
            .iter()
            .any(|w| lower.contains(w))
}

/// `Error 1722` and the like at the start of a message, in any language: a word, then the number.
fn is_numbered(message: &str) -> bool {
    message
        .split_whitespace()
        .nth(1)
        .map(|w| w.trim_end_matches(['.', ':']))
        .is_some_and(|w| (4..=5).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_digit()))
}

/// `Error 1720` to `Error 1723`: a step of the package failed. Windows Installer does not know why.
fn is_step_error(message: &str) -> bool {
    is_numbered(message)
        && message
            .split_whitespace()
            .nth(1)
            .is_some_and(|w| ["1720", "1721", "1722", "1723"].contains(&w.trim_end_matches(['.', ':'])))
}

fn why(log: &str) -> Option<Why> {
    let lines: Vec<&str> = log.lines().map(str::trim_end).collect();
    // "MSI (s) (A8:3C) [10:20:30:400]: Product: Google Chrome -- Error 1722. ...": what a person would have been shown.
    let messages: Vec<&str> = lines
        .iter()
        .filter_map(|l| Some(l.split_once("Product: ")?.1.split_once(" -- ")?.1.trim()))
        .collect();
    let numbered = messages.iter().find(|m| is_numbered(m));
    // The package's own words. Not the closing line, which only says that it failed.
    let own = messages.iter().find(|m| {
        !is_numbered(m)
            && ![
                "Installation ",
                "Configuration ",
                "Removal ",
                "Advertisement ",
                "Update ",
            ]
            .iter()
            .any(|w| m.starts_with(w))
    });
    // Google's MSI starts Chrome's setup as a step, and logs what that said while Windows Installer undoes the rest.
    let message = match numbered {
        Some(m) if is_step_error(m) => own.or(numbered),
        Some(_) => numbered,
        None => own,
    };
    // "CustomAction DoInstall returned actual error code -2147219198 (note this may not be ...)": its number says more
    // than the 1722 it becomes.
    let step = lines.iter().enumerate().find_map(|(i, l)| {
        let (name, rest) = l
            .split_once("CustomAction ")?
            .1
            .split_once(" returned actual error code ")?;
        let code: i64 = rest.split_whitespace().next()?.parse().ok()?;
        let code = match code {
            0 => return None,
            c if c < 0 => format!("{c} (0x{:08X})", c as u32),
            c => c.to_string(),
        };
        Some((i, format!("its step {name} ended with error {code}")))
    });
    // "Action ended 10:20:30: DoInstall. Return value 3.": the first one is the step itself, the later ones hold it.
    let ended = lines.iter().enumerate().find_map(|(i, l)| {
        let name = l.strip_suffix(". Return value 3.")?.rsplit(": ").next()?;
        Some((i, format!("its step {name} failed")))
    });
    let message = message.map(|m| {
        // The rest names the step's command line.
        let m = m.split_once(" Action ").map_or(*m, |(before, _)| before);
        clean_text(m, MAX_REASON, false).trim_end_matches('.').to_string()
    });
    let place = step.as_ref().or(ended.as_ref());
    let reason = match (message, &step, &ended) {
        (Some(m), Some((_, s)), _) => format!("{m} ({s})"),
        (Some(m), None, _) => m,
        (None, Some((_, s)), _) | (None, None, Some((_, s))) => s.clone(),
        (None, None, None) => return None,
    };
    let mut shown: Vec<String> = place
        .map(|(at, _)| {
            lines[..=*at]
                .iter()
                .rev()
                .filter(|l| may_be_shown(l))
                .take(LINES)
                .map(|l| clean_text(l, MAX_LINE, false))
                .collect()
        })
        .unwrap_or_default();
    shown.reverse();
    Some(Why { reason, lines: shown })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = concat!(
        "Installing other...\r\n",
        r#"ERROR: Running ["C:\Windows\System32\msiexec.exe" /i "C:\c\other\1.0\o.msi" /qn /l*v "C:\c\other.log"] was not successful. Exit code was '1618'. x"#,
        "\r\nThe upgrade of other was NOT successful.\r\n",
        "Installing googlechrome...\r\n",
        "WARNING: Generic MSI Error.\r\n",
        r#"ERROR: Running ["C:\Windows\System32\msiexec.exe" /i "C:\ProgramData\ITKJ\Temp\e58d1f22\chocolatey\GoogleChrome\160.0.8195.45\googlechromestandaloneenterprise64.msi" "#,
        r#"/quiet /norestart /l*v "C:\ProgramData\ITKJ\Temp\e58d1f22\chocolatey\GoogleChrome.160.0.8195.45.MsiInstall.log"] was not successful. "#,
        "Exit code was '1603'. Exit code indicates the following: Generic MSI Error.\r\n",
        "The upgrade of GoogleChrome was NOT successful.\r\n",
        "Error while running 'C:\\ProgramData\\chocolatey\\lib\\GoogleChrome\\tools\\chocolateyInstall.ps1'.\r\n",
    );

    /// The layout of a verbose log.
    const LOG: &str = concat!(
        "=== Verbose logging started: 12/26/2026  10:20:00  Build type: SHIP UNICODE 5.00.10011.00 ===\r\n",
        "MSI (s) (A8:3C) [10:20:29:000]: PROPERTY CHANGE: Adding LICENSE property. Its value is 'secret'.\r\n",
        "MSI (s) (A8:3C) [10:20:29:100]: Executing op: ActionStart(Name=DoInstall,,)\r\n",
        "MSI (s) (A8:3C) [10:20:29:200]: Command Line: KEY=secret\r\n",
        "CustomAction DoInstall returned actual error code -2147219198 (note this may not be 100% accurate if translation happened inside sandbox)\r\n",
        "MSI (s) (A8:3C) [10:20:30:400]: Product: Google Chrome -- Error 1722. There is a problem with this Windows Installer package. A program run as part of the setup did not finish as expected. Action DoInstall, location: C:\\x\\setup.exe, command: KEY=secret\r\n",
        "\r\n",
        "Action ended 10:20:31: InstallFinalize. Return value 3.\r\n",
        "Action ended 10:20:32: INSTALL. Return value 3.\r\n",
        "Property(S): LICENSE = secret\r\n",
        "MSI (s) (A8:3C) [10:20:33:000]: Product: Google Chrome -- Installation failed.\r\n",
        "MSI (s) (A8:3C) [10:20:33:100]: MainEngineThread is returning 1603\r\n",
    );

    #[test]
    fn the_run_that_failed_a_package() {
        let run = failed(RUN, "googlechrome").expect("the run");
        assert_eq!(run.exit_code, "1603");
        assert_eq!(
            run.log,
            Path::new(r"C:\ProgramData\ITKJ\Temp\e58d1f22\chocolatey\GoogleChrome.160.0.8195.45.MsiInstall.log")
        );
        assert_eq!(failed(RUN, "other").expect("the run").exit_code, "1618");
        for none in [
            RUN.replace(r"\msiexec.exe", r"\setup.exe"),
            RUN.replace("/l*v ", ""),
            RUN.replace("The upgrade of GoogleChrome was NOT successful.", ""),
        ] {
            assert_eq!(failed(&none, "googlechrome"), None, "{none}");
        }
    }

    #[test]
    fn the_log_says_why() {
        let found = why(LOG).expect("a reason");
        assert_eq!(
            found.reason,
            "Error 1722. There is a problem with this Windows Installer package. A program run as part of the setup did not \
             finish as expected (its step DoInstall ended with error -2147219198 (0x80040902))"
        );
        assert_eq!(found.lines.len(), 3, "{:?}", found.lines);
        assert!(found.lines[2].starts_with("CustomAction DoInstall returned"));
        assert!(!format!("{found:?}").contains("secret"));
    }

    #[test]
    fn the_packages_own_words_go_before_a_failed_step() {
        // As Google's MSI logs it when the device has a newer Chrome.
        let newer = |log: &str| {
            log.replace("error code -2147219198", "error code 4").replace(
                "Action ended 10:20:31",
                "MSI (s) (A8:3C) [10:20:30:900]: Product: Google Chrome -- This computer already has a more recent version of \
                 Google Chrome.\r\n\r\nAction ended 10:20:31",
            )
        };
        assert_eq!(
            why(&newer(LOG)).expect("a reason").reason,
            "This computer already has a more recent version of Google Chrome (its step DoInstall ended with error 4)"
        );
        // Another error of Windows Installer's own says more than any other message.
        let other = newer(LOG).replace(
            "Error 1722. There is a problem with this Windows Installer package.",
            "Error 1925. No rights.",
        );
        assert!(why(&other)
            .expect("a reason")
            .reason
            .starts_with("Error 1925. No rights."));
    }

    #[test]
    fn logs_that_say_less() {
        let without = |drop: &[&str]| {
            LOG.lines()
                .filter(|l| !drop.iter().any(|d| l.contains(d)))
                .collect::<Vec<_>>()
                .join("\r\n")
        };
        let reason = |log: &str| why(log).map(|w| w.reason);
        assert_eq!(
            reason(&without(&["Error 1722"])).as_deref(),
            Some("its step DoInstall ended with error -2147219198 (0x80040902)")
        );
        assert_eq!(
            reason(&without(&["Error 1722", "CustomAction"])).as_deref(),
            Some("its step InstallFinalize failed")
        );
        // The closing line alone says nothing.
        assert_eq!(reason(&without(&["Error 1722", "CustomAction", "Return value"])), None);
        // A message of the installer's own, without a number.
        let own = without(&["Error 1722", "CustomAction"]).replace(
            "Action ended 10:20:31",
            "MSI (s) (A8:3C) [10:20:30:400]: Product: App -- A newer version is already installed.\r\nAction ended 10:20:31",
        );
        assert_eq!(reason(&own).as_deref(), Some("A newer version is already installed"));
        assert_eq!(reason(""), None);
    }

    #[test]
    fn logs_are_read_from_the_agents_folder_only() {
        let dir = std::env::temp_dir().join(format!("kj-msi-{}", uuid::Uuid::new_v4().as_simple()));
        let cache = dir.join("chocolatey");
        std::fs::create_dir_all(&cache).unwrap();
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(LOG.encode_utf16().flat_map(u16::to_le_bytes));
        let (inside, outside) = (cache.join("a.log"), dir.join("a.log"));
        std::fs::write(&inside, &wide).unwrap();
        std::fs::write(&outside, &wide).unwrap();
        assert_eq!(read(&inside, &cache), why(LOG));
        assert_eq!(read(&outside, &cache), None);
        assert_eq!(read(&cache.join("none.log"), &cache), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
