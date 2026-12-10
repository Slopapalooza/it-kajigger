//! Structured logging: one JSON object per line in `logs\agent.log`, rotated by size.
//!
//! Secrets are never passed to the logger. As a second line of defense every
//! line is scanned for device keys (`kjd_...`) and enrollment tokens
//! (`kje_...`) and those are masked before anything is written.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use log::{Level, LevelFilter, Log, Metadata, Record};

const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
const KEEP_FILES: u32 = 3;
const MAX_MESSAGE_BYTES: usize = 8 * 1024;
/// How long a refused log file stays refused before the folders are checked again. Without it every log line
/// repeats the checks while a link is in place.
const REFUSAL_MEMORY: Duration = Duration::from_secs(30);

struct Sink {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    /// Until when the last refusal holds.
    refused_until: Option<Instant>,
}

impl Sink {
    fn new(path: PathBuf) -> Sink {
        Sink {
            path,
            file: None,
            size: 0,
            refused_until: None,
        }
    }

    fn open(&mut self) {
        // Called for every line: an open file needs no check, and `is_system` reads the process token.
        if self.file.is_some() {
            return;
        }
        // The service logs from its first line on, before `Core::prepare_directories` has checked the data
        // folder, and also the message saying it refuses a folder someone else planted. Writing as SYSTEM
        // through a junction there (or into a hard link) would create or extend a file wherever it leads.
        self.open_at(crate::platform::is_system(), Instant::now());
    }

    fn open_at(&mut self, guarded: bool, now: Instant) {
        if self.file.is_some() || self.refused_until.is_some_and(|until| now < until) {
            return;
        }
        self.refused_until = None;
        if guarded && redirected_folder(&self.path) {
            self.refused_until = Some(now + REFUSAL_MEMORY);
            return;
        }
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match open_log(&self.path, guarded) {
            Ok(f) => {
                self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
                self.file = Some(f);
            }
            Err(e) if is_link_refusal(&e) => self.refused_until = Some(now + REFUSAL_MEMORY),
            // Anything else (a file another program holds, for one) may pass by the next line.
            Err(_) => {}
        }
    }

    fn rotate(&mut self) {
        self.file = None;
        rotate_files(&self.path, KEEP_FILES);
        self.size = 0;
        self.open();
    }

    fn write_line(&mut self, line: &str) {
        self.open();
        if self.size + line.len() as u64 > MAX_FILE_BYTES {
            self.rotate();
        }
        if let Some(f) = self.file.as_mut() {
            if f.write_all(line.as_bytes()).is_ok() {
                self.size += line.len() as u64;
            }
        }
    }
}

/// Whether the log folder or the folder above it is a junction or link.
fn redirected_folder(log_file: &Path) -> bool {
    log_file
        .ancestors()
        .skip(1)
        .take(2)
        .any(|dir| std::fs::symlink_metadata(dir).is_ok_and(|m| is_reparse_point(&m)))
}

#[cfg(windows)]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// The log file was refused because it is a link or has more than one name.
#[derive(Debug)]
struct LinkRefused;

impl std::fmt::Display for LinkRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the log file is a link")
    }
}

impl std::error::Error for LinkRefused {}

fn is_link_refusal(error: &std::io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<LinkRefused>())
}

/// Opens the log for appending. `guarded`: the entry is opened as itself, never followed, and refused when it
/// is a link or has more than one name.
#[cfg(windows)]
fn open_log(path: &Path, guarded: bool) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    if !guarded {
        return options.open(path);
    }
    let file = options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle belongs to `file`, which outlives the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.nNumberOfLinks != 1 {
        return Err(std::io::Error::other(LinkRefused));
    }
    Ok(file)
}

#[cfg(not(windows))]
fn open_log(path: &Path, _guarded: bool) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// `agent.log` becomes `agent.log.1`, `.1` becomes `.2`, and the oldest is dropped.
fn rotate_files(path: &Path, keep: u32) {
    let numbered = |n: u32| -> PathBuf {
        let mut s = path.as_os_str().to_os_string();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    };
    let _ = std::fs::remove_file(numbered(keep));
    for n in (1..keep).rev() {
        let _ = std::fs::rename(numbered(n), numbered(n + 1));
    }
    let _ = std::fs::rename(path, numbered(1));
}

struct Logger {
    sink: Mutex<Option<Sink>>,
    console: bool,
    level: LevelFilter,
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level && is_own_target(metadata.target(), metadata.level())
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let mut message = redact(&record.args().to_string());
        if message.len() > MAX_MESSAGE_BYTES {
            let mut cut = MAX_MESSAGE_BYTES;
            while !message.is_char_boundary(cut) {
                cut -= 1;
            }
            message.truncate(cut);
            message.push_str("...");
        }
        let ts = kajigger_common::timefmt::now_rfc3339();
        let level = record.level().as_str().to_ascii_lowercase();
        if self.console {
            eprintln!("{ts} {level:5} [{}] {message}", record.target());
        }
        let line = serde_json::json!({
            "ts": ts,
            "level": level,
            "target": record.target(),
            "msg": message,
        });
        if let Ok(mut guard) = self.sink.lock() {
            if let Some(sink) = guard.as_mut() {
                sink.write_line(&format!("{line}\n"));
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut guard) = self.sink.lock() {
            if let Some(f) = guard.as_mut().and_then(|s| s.file.as_mut()) {
                let _ = f.flush();
            }
        }
    }
}

/// Dependencies are only logged at warning level and above.
pub(crate) fn is_own_target(target: &str, level: Level) -> bool {
    level <= Level::Warn || target.starts_with("kajigger") || !target.contains("::")
}

/// Masks anything that looks like a device key or an enrollment token.
pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let next = match (rest.find("kjd_"), rest.find("kje_")) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let Some(pos) = next else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..pos + 4]);
        out.push_str("***");
        let tail = &rest[pos + 4..];
        let end = tail
            .char_indices()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-'))
            .map(|(i, _)| i)
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
}

/// Installs the global logger. `log_file` of `None` logs to the console only.
pub fn init(log_file: Option<&Path>, console: bool) {
    let level = match std::env::var("KAJIGGER_LOG").ok().as_deref() {
        Some("trace") => LevelFilter::Trace,
        Some("debug") => LevelFilter::Debug,
        Some("warn") => LevelFilter::Warn,
        Some("error") => LevelFilter::Error,
        _ => LevelFilter::Info,
    };
    let sink = log_file.map(|p| Sink::new(p.to_path_buf()));
    let logger = Logger {
        sink: Mutex::new(sink),
        console,
        level,
    };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(level);
    }
    std::panic::set_hook(Box::new(|info| {
        // A panic in a task is caught by its supervisor; record where it happened.
        log::error!(target: "panic", "{info}");
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_keys_and_tokens() {
        assert_eq!(redact("key kjd_42_AbC-dEf_123 end"), "key kjd_*** end");
        assert_eq!(redact("token=kje_secretvalue"), "token=kje_***");
        assert_eq!(redact("Bearer kjd_1_x, and kje_y."), "Bearer kjd_***, and kje_***.");
        assert_eq!(redact("nothing here"), "nothing here");
        assert_eq!(redact("kjd_"), "kjd_***");
        assert_eq!(redact("héllo kje_tökén"), "héllo kje_***ökén");
    }

    /// What the service does with a log path someone else prepared (`guarded`).
    #[cfg(windows)]
    #[test]
    fn a_planted_link_or_junction_is_never_written_through() {
        let dir = std::env::temp_dir().join(format!("kajigger-log-test-{}", uuid::Uuid::new_v4().as_simple()));
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("mkdir");

        // A hard link named agent.log to some other file.
        let other = elsewhere.join("other.txt");
        std::fs::write(&other, "not a log").expect("write");
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).expect("logs");
        let log = logs.join("agent.log");
        std::fs::hard_link(&other, &log).expect("hard link");
        assert!(
            open_log(&log, true).is_err_and(|e| is_link_refusal(&e)),
            "a hard link is refused"
        );
        // The service remembers the refusal for a while instead of checking again on every line.
        let start = Instant::now();
        let mut sink = Sink::new(log.clone());
        sink.open_at(true, start);
        assert!(sink.file.is_none() && sink.refused_until.is_some());
        assert!(open_log(&log, false).is_ok(), "a developer's own run is left alone");
        std::fs::remove_file(&log).expect("unlink");
        sink.open_at(true, start + Duration::from_secs(1));
        assert!(sink.file.is_none(), "still remembered");
        sink.open_at(true, start + REFUSAL_MEMORY);
        assert!(sink.file.is_some(), "checked again once the time is up");
        drop(sink);
        assert!(open_log(&log, true).is_ok(), "a plain new file is fine");
        assert!(!redirected_folder(&log));

        // The log folder is a junction to another folder.
        std::fs::remove_dir_all(&logs).expect("rm");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&logs)
            .arg(&elsewhere)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        assert!(redirected_folder(&logs.join("agent.log")));
        let mut sink = Sink::new(logs.join("agent.log"));
        sink.open_at(true, Instant::now());
        assert!(
            sink.file.is_none() && sink.refused_until.is_some(),
            "a junction is remembered too"
        );
        assert_eq!(std::fs::read_to_string(&other).expect("other"), "not a log");
        let _ = std::fs::remove_dir(&logs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_shifts_files() {
        let dir = std::env::temp_dir().join(format!("kajigger-log-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("agent.log");
        for generation in 0..5 {
            std::fs::write(&path, format!("generation {generation}")).expect("write");
            rotate_files(&path, 3);
        }
        assert!(!path.exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.log.1")).expect("1"),
            "generation 4"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.log.2")).expect("2"),
            "generation 3"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.log.3")).expect("3"),
            "generation 2"
        );
        assert!(!dir.join("agent.log.4").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sink_rotates_when_full() {
        let dir = std::env::temp_dir().join(format!("kajigger-log-test-{}", uuid::Uuid::new_v4().as_simple()));
        let path = dir.join("logs").join("agent.log");
        let mut sink = Sink::new(path.clone());
        sink.write_line("first\n");
        sink.size = MAX_FILE_BYTES;
        sink.write_line("second\n");
        drop(sink);
        assert_eq!(std::fs::read_to_string(&path).expect("current"), "second\n");
        let mut rotated = path.as_os_str().to_os_string();
        rotated.push(".1");
        assert_eq!(
            std::fs::read_to_string(PathBuf::from(rotated)).expect("rotated"),
            "first\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
