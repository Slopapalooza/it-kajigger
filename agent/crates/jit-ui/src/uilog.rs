//! A small rotating log of what this UI did: start, the broker link, events received, notifications shown or
//! skipped (and why), windows opened, and errors. For support and the lab; nothing in it is needed to run.
//!
//! What is written is facts the broker already sends in the clear, by identifier: request IDs, kinds, states,
//! routes, event sequence numbers, Win32 results. Never a file name or path, a program name, a reason, a ticket,
//! arguments, a technician's name, notification text, or any other free text from the user or the broker; callers
//! pass only such facts, and every line is cleaned and cut here as well.
//!
//! The file is `%LOCALAPPDATA%\ITKJ\JIT\Logs\jit-ui.log` (per user, never shared between users). When it passes
//! [`MAX_BYTES`] it is renamed to `jit-ui.log.1`, replacing the previous one, so at most twice that is kept. Writing
//! never fails the caller: a log that cannot be written is skipped.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Size at which the log is rotated.
pub const MAX_BYTES: u64 = 512 * 1024;
/// The longest line kept.
pub const MAX_LINE: usize = 400;

static PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Starts logging to `dir\jit-ui.log`, creating the folder. Without a call (or if the folder cannot be made),
/// [`line`] does nothing.
pub fn init(dir: &Path) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    if let Ok(mut p) = PATH.lock() {
        *p = Some(dir.join("jit-ui.log"));
    }
}

/// The log folder for this user: `%LOCALAPPDATA%\ITKJ\JIT\Logs`. `None` without a usable `LOCALAPPDATA`.
pub fn default_dir() -> Option<PathBuf> {
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    base.is_absolute().then(|| base.join("ITKJ").join("JIT").join("Logs"))
}

/// Writes one line with a UTC timestamp and the thread's name.
pub fn line(msg: &str) {
    let Ok(guard) = PATH.lock() else { return };
    let Some(path) = guard.as_ref() else { return };
    let stamp = stamp(time::OffsetDateTime::now_utc());
    let thread = std::thread::current();
    let who = clean(thread.name().unwrap_or("?"), 24);
    let text = format!("{stamp} [{who}] {}\r\n", clean(msg, MAX_LINE));
    let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    if needs_rotation(size(path), text.len()) {
        // The rename replaces the older file; if it fails, the older file is kept.
        let _ = std::fs::rename(path, path.with_extension("log.1"));
        // Still too large (the rename failed: another program holds the file, or another instance of this UI
        // rotated at the same moment): skip the line rather than grow past the limit.
        if needs_rotation(size(path), text.len()) {
            return;
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(text.as_bytes());
    }
}

/// `format!` into [`line`].
#[macro_export]
macro_rules! ui_log {
    ($($arg:tt)*) => {
        $crate::uilog::line(&format!($($arg)*))
    };
}

pub fn needs_rotation(current: u64, adding: usize) -> bool {
    current.saturating_add(adding as u64) > MAX_BYTES
}

/// One line of plain text: control and invisible format characters become spaces, cut to `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_control() || crate::text::is_invisible_format(c) {
                ' '
            } else {
                c
            }
        })
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
    }
    out
}

/// `2026-12-09T12:43:48.123Z`.
pub fn stamp(t: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_one_line_and_bounded() {
        assert_eq!(clean("a\r\nb\u{2066}c", 10), "a  b c");
        let long = "x".repeat(MAX_LINE + 50);
        let c = clean(&long, MAX_LINE);
        assert_eq!(c.chars().count(), MAX_LINE);
        assert!(c.ends_with('…'));
        assert_eq!(clean("short", MAX_LINE), "short");
    }

    #[test]
    fn rotation_keeps_the_file_under_its_limit() {
        assert!(!needs_rotation(0, 100));
        assert!(!needs_rotation(MAX_BYTES - 100, 100));
        assert!(needs_rotation(MAX_BYTES - 100, 101));
        assert!(needs_rotation(u64::MAX, 1));
    }

    #[test]
    fn stamps_are_utc_with_milliseconds() {
        let t = time::OffsetDateTime::from_unix_timestamp(1_796_820_228).unwrap() + time::Duration::milliseconds(7);
        assert_eq!(stamp(t), "2026-12-09T12:43:48.007Z");
    }

    #[test]
    fn writes_and_rotates_in_a_folder() {
        let dir = std::env::temp_dir().join(format!("jit-ui-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        init(&dir);
        let file = dir.join("jit-ui.log");
        line("first");
        assert!(std::fs::read_to_string(&file).unwrap().contains("] first\r\n"));
        // Fill past the limit: the next line rotates the file.
        std::fs::write(&file, vec![b'.'; MAX_BYTES as usize]).unwrap();
        line("after rotation");
        assert!(std::fs::read_to_string(&file).unwrap().contains("after rotation"));
        assert_eq!(std::fs::metadata(dir.join("jit-ui.log.1")).unwrap().len(), MAX_BYTES);
        // A file that cannot be renamed (held open without delete sharing): the line is skipped, the file stays at
        // its limit (W6L-N4).
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::write(&file, vec![b'.'; MAX_BYTES as usize]).unwrap();
            // Read and write sharing, no delete sharing: appending would work, renaming cannot.
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&file)
                .unwrap();
            line("not written");
            drop(held);
            assert_eq!(std::fs::metadata(&file).unwrap().len(), MAX_BYTES);
        }
        if let Ok(mut p) = PATH.lock() {
            *p = None;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
