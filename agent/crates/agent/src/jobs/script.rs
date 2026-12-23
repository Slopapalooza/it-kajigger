//! `script` jobs.
//!
//! Script text is written to a file in the agent's private directory and the
//! interpreter is started with that file as an argument. Script variables
//! become environment variables. Their values are never logged.

use std::path::{Path, PathBuf};

use std::collections::BTreeMap;

use kajigger_common::protocol::ScriptPayload;
use kajigger_common::validate::{is_field_env_name, is_reserved_env_name, is_valid_env_name};
use serde_json::{json, Value};

use super::{JobCtx, JobResult};
use crate::platform;
use crate::proc::{Command, RunAs};

const MAX_SCRIPT_BYTES: usize = 2 * 1024 * 1024;
const MAX_VARIABLES: usize = 200;
const MAX_VARIABLE_BYTES: usize = 32 * 1024;
/// Custom field values one script gets; they do not count toward [`MAX_VARIABLES`].
const MAX_FIELDS: usize = 200;

/// A temporary file that is deleted when the job is over, however it ends.
pub struct TempFile(pub PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // A job dropped at its deadline ends its process tree as it goes, but Windows takes a moment to close
            // the files those processes held (cmd.exe keeps its script open). Tried again for a few seconds on a
            // thread of its own, so the drop never waits.
            Err(_) => {
                let path = std::mem::take(&mut self.0);
                std::thread::spawn(move || {
                    let mut last = None;
                    for _ in 0..40 {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        match std::fs::remove_file(&path) {
                            Ok(()) => return,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                            Err(e) => last = Some(e),
                        }
                    }
                    if let Some(e) = last {
                        log::warn!(target: "jobs", "could not delete {}: {e}", path.display());
                    }
                });
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    PowerShell,
    Cmd,
    Python,
    Bash,
}

impl Language {
    pub fn parse(s: &str) -> Option<Language> {
        match s {
            "powershell" => Some(Language::PowerShell),
            "cmd" => Some(Language::Cmd),
            "python" => Some(Language::Python),
            "bash" => Some(Language::Bash),
            _ => None,
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Language::PowerShell => "ps1",
            Language::Cmd => "cmd",
            Language::Python => "py",
            Language::Bash => "sh",
        }
    }
}

/// Checks script variables: plain names, no reserved names, bounded sizes.
pub fn validate_variables(
    variables: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, String> {
    if variables.len() > MAX_VARIABLES {
        return Err("too many script variables".to_string());
    }
    let mut out = Vec::with_capacity(variables.len());
    for (name, value) in variables {
        if !is_valid_env_name(name) {
            return Err(format!("invalid variable name {name:?}"));
        }
        if is_reserved_env_name(name) {
            return Err(format!("variable name {name} is reserved"));
        }
        if value.len() > MAX_VARIABLE_BYTES || value.contains('\0') {
            return Err(format!("the value of variable {name} is not acceptable"));
        }
        out.push((name.clone(), value.clone()));
    }
    Ok(out)
}

/// A custom field a script does without: its variable and why.
type SkippedField = (String, &'static str);

/// The custom field values of a job as environment variables, and the ones left out with the reason. Unlike a
/// variable the script declares, a field is there whether the script reads it or not, so one the agent cannot accept
/// never fails the job: it is left out and named.
pub fn field_variables(fields: &BTreeMap<String, Value>) -> (Vec<(String, String)>, Vec<SkippedField>) {
    let mut out = Vec::with_capacity(fields.len().min(MAX_FIELDS));
    let mut skipped = Vec::new();
    for (name, value) in fields {
        let reason = match value.as_str() {
            _ if !is_field_env_name(name) => "its name is not a custom field's",
            None => "its value is not text",
            Some(text) if text.contains('\0') => "its value holds a null character",
            Some(text) if text.len() > MAX_VARIABLE_BYTES => "its value is longer than 32 KB",
            Some(_) if out.len() >= MAX_FIELDS => "a script gets at most 200 custom fields",
            Some(text) => {
                out.push((name.clone(), text.to_string()));
                continue;
            }
        };
        skipped.push((name.clone(), reason));
    }
    (out, skipped)
}

/// The bytes written to the script file for a language. A cmd script is written in the console (OEM) code page, the
/// one cmd.exe reads a batch file in (D3-05): written as UTF-8, a path with an accented user name or a localized group
/// name became another string. A character that code page cannot hold fails the job, naming it.
pub fn file_bytes(language: Language, content: &str) -> Result<Vec<u8>, String> {
    Ok(match language {
        // Windows PowerShell reads a file without a byte order mark in the
        // system code page; the mark makes it read UTF-8.
        Language::PowerShell => {
            let mut bytes = vec![0xEF, 0xBB, 0xBF];
            bytes.extend_from_slice(content.as_bytes());
            bytes
        }
        // cmd.exe needs CRLF line ends for labels and multi-line blocks.
        Language::Cmd => {
            let text = content.replace("\r\n", "\n").replace('\n', "\r\n");
            platform::encode_console(&text).ok_or_else(|| {
                let bad = text
                    .chars()
                    .find(|c| platform::encode_console(&c.to_string()).is_none())
                    .map(|c| format!(" ({c:?}, U+{:04X})", c as u32))
                    .unwrap_or_default();
                format!(
                    "the script holds a character{bad} that cmd.exe cannot read on this device (code page {}); use PowerShell for it",
                    platform::console_code_page()
                )
            })?
        }
        Language::Python => content.as_bytes().to_vec(),
        // A carriage return would become part of every command.
        Language::Bash => content.replace("\r\n", "\n").into_bytes(),
    })
}

/// The first candidate that exists and that nobody but administrators can change (see
/// [`platform::trusted_program_path`]), as the path to start. A folder in the machine's `PATH` that users may write
/// to (an interpreter installed straight under `C:\`, for example) would otherwise let any user plant the program
/// the agent then runs as SYSTEM, or as another user. A refused candidate is skipped; when nothing else is found, the
/// first refusal is the error.
pub fn first_trusted(
    candidates: impl IntoIterator<Item = PathBuf>,
    trusted: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    let mut refused = None;
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        match trusted(&candidate) {
            Ok(path) => return Ok(Some(path)),
            Err(e) => {
                refused.get_or_insert_with(|| format!("{} is not used: {e}", candidate.display()));
            }
        }
    }
    refused.map_or(Ok(None), Err)
}

/// Whether a `PATH` entry is a plain folder on a drive letter (`C:\Tools`). Network paths (`\\server\share`),
/// device and verbatim paths (`\\.\`, `\\?\`), and relative or drive-relative entries are not: looking for a program
/// in a network folder makes SYSTEM sign in to that server with the computer's account before the trust check can
/// refuse what it finds there. Judged from the text alone, so nothing has touched the file system yet.
fn is_plain_drive_folder(dir: &Path) -> bool {
    let Some(text) = dir.to_str() else {
        return false;
    };
    let b = text.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && !text.contains('/')
}

/// Candidates for a program in the directories of `PATH`: plain folders on fixed local drives only.
fn path_candidates(names: &[&str]) -> Vec<PathBuf> {
    let Some(path) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    path_candidates_in(&path, names, platform::on_fixed_drive)
}

fn path_candidates_in(path: &std::ffi::OsStr, names: &[&str], fixed_drive: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in std::env::split_paths(path) {
        // `C:/Tools` names the same folder as `C:\Tools` and was used before the text check came in; a network
        // path written with slashes becomes `\\server\...` here and is refused below.
        let dir = match dir.to_str() {
            Some(text) if cfg!(windows) && text.contains('/') => PathBuf::from(text.replace('/', "\\")),
            _ => dir,
        };
        // A mapped network drive has a letter too; its type is known without connecting to it.
        let usable = if cfg!(windows) {
            is_plain_drive_folder(&dir) && fixed_drive(&dir)
        } else {
            dir.is_absolute()
        };
        if !usable {
            continue;
        }
        // The Store's app execution aliases are placeholders, not interpreters.
        if dir.to_string_lossy().to_ascii_lowercase().contains("\\windowsapps") {
            continue;
        }
        out.extend(names.iter().map(|name| dir.join(name)));
    }
    out
}

/// Finds a program in the directories of `PATH` that only administrators can change.
pub fn find_in_path(names: &[&str]) -> Result<Option<PathBuf>, String> {
    first_trusted(path_candidates(names), platform::trusted_program_path)
}

fn find_bash() -> Result<Option<PathBuf>, String> {
    if cfg!(windows) {
        let mut candidates: Vec<PathBuf> = ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|dir| PathBuf::from(dir).join("Git").join("bin").join("bash.exe"))
            .collect();
        // System32\bash.exe starts WSL, which a service account cannot use.
        let system = platform::system_program("bash.exe");
        candidates.extend(
            path_candidates(&["bash.exe"])
                .into_iter()
                .filter(|p| !p.as_os_str().eq_ignore_ascii_case(system.as_os_str())),
        );
        first_trusted(candidates, platform::trusted_program_path)
    } else {
        Ok(["/bin/bash", "/usr/bin/bash"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file()))
    }
}

/// Python 3 interpreters from the Python launcher's list (`py -0p`), the default (marked `*`) first. Older launchers
/// print ` -3.11-64 *  C:\...\python.exe`, newer ones ` -V:3.12 *  C:\...\python.exe`.
pub fn parse_py_list(output: &str) -> Vec<PathBuf> {
    let mut found: Vec<(bool, PathBuf)> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        let tag = line.split_whitespace().next().unwrap_or("");
        if !(tag.starts_with("-3") || tag.starts_with("-V:3")) {
            continue;
        }
        // The path starts at the drive letter; it may contain spaces.
        // A drive letter is one ASCII letter; checking it also keeps the slice below on a character boundary when
        // something else precedes the colon (the launcher prints what installations registered).
        let Some(start) = line
            .find(":\\")
            .and_then(|i| i.checked_sub(1))
            .filter(|&s| line.as_bytes()[s].is_ascii_alphabetic())
        else {
            continue;
        };
        let path = line[start..].trim();
        if !path.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        found.push((line[..start].contains('*'), PathBuf::from(path)));
    }
    found.sort_by_key(|(default, _)| !*default);
    found.into_iter().map(|(_, p)| p).collect()
}

/// A Python 3 interpreter: one in `PATH`, or else one the Python launcher knows. The launcher is asked only for its
/// list, and the chosen interpreter is checked and started directly, because the launcher itself would start
/// whichever installation it picks, including one that users can change.
async fn find_python() -> Result<PathBuf, String> {
    let names: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };
    let in_path = find_in_path(names);
    if let Ok(Some(python)) = in_path {
        return Ok(python);
    }
    let mut refusal = in_path.err();
    if let Ok(Some(launcher)) = find_in_path(&["py.exe"]) {
        let listed = crate::proc::capture(
            Command::new(launcher).arg("-0p"),
            std::time::Duration::from_secs(30),
            64 * 1024,
        )
        .await;
        if let Ok(out) = listed {
            match first_trusted(parse_py_list(&out.stdout_text()), platform::trusted_program_path) {
                Ok(Some(python)) => return Ok(python),
                Ok(None) => {}
                Err(e) => refusal = refusal.or(Some(e)),
            }
        }
    }
    Err(refusal.unwrap_or_else(|| "python is not installed on this device".to_string()))
}

/// `cmd.exe /d /s /c ""<path>""`: with `/s`, cmd removes the outer quotes
/// and runs the still-quoted path, whatever characters it contains.
fn cmd_file_command(file: &Path) -> Result<Command, String> {
    let text = file.to_string_lossy();
    if text.contains('"') || text.contains('%') {
        return Err("the script path contains characters cmd.exe cannot take".to_string());
    }
    let mut cmd = Command::new(platform::system_program("cmd.exe")).args(["/d", "/s", "/c"]);
    cmd.raw_tail = Some(format!("\"\"{text}\"\""));
    Ok(cmd)
}

/// The interpreter command for a script file.
pub async fn interpreter_command(language: Language, file: &Path) -> Result<Command, String> {
    let file_arg = file.to_string_lossy().into_owned();
    match language {
        Language::PowerShell => Ok(Command::new(platform::powershell_path())
            .args(crate::ps::BASE_ARGS)
            .arg("-File")
            .arg(file_arg)),
        Language::Cmd => cmd_file_command(file),
        Language::Python => Ok(Command::new(find_python().await?).arg(file_arg)),
        Language::Bash => match find_bash()? {
            Some(bash) => Ok(Command::new(bash).arg(file_arg)),
            None => Err("bash is not installed on this device".to_string()),
        },
    }
}

/// Writes the script into the private temporary directory. When the job
/// runs as the signed-in user, that one user is given read access to the file.
fn write_script(ctx: &JobCtx, language: Language, content: &str, account: RunAs) -> Result<(TempFile, RunAs), String> {
    let dir = ctx.core.paths.tmp_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("could not create the script directory: {e}"))?;
    let name = format!(
        "job-{}-{}.{}",
        ctx.job.job_id,
        uuid::Uuid::new_v4().as_simple(),
        language.extension()
    );
    let path = dir.join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("could not create the script file: {e}"))?;
    let temp = TempFile(path);
    let bytes = file_bytes(language, content)?;
    std::io::Write::write_all(&mut file, &bytes)
        .map_err(|e| format!("could not write the script file: {e}"))?;
    drop(file);
    let account = if account == RunAs::ActiveUser {
        // The script then runs in the session whose user was given the file, even if another user takes the
        // console in between: that user could otherwise read a script that was never meant for them.
        RunAs::SessionUser(grant_to_active_user(&temp.0)?)
    } else {
        account
    };
    Ok((temp, account))
}

/// Gives the signed-in user read access to the script and returns their session.
#[cfg(windows)]
fn grant_to_active_user(path: &Path) -> Result<u32, String> {
    use crate::platform::win;
    let session = win::interactive_session().ok_or_else(|| kajigger_common::protocol::NO_USER_SIGNED_IN.to_string())?;
    let token = win::user_token(session).map_err(|e| match e.raw_os_error() {
        // ERROR_NO_TOKEN
        Some(1008) => kajigger_common::protocol::NO_USER_SIGNED_IN.to_string(),
        _ => format!("could not open the signed-in user's token: {e}"),
    })?;
    let sid = win::token_user_sid(token.raw()).map_err(|e| format!("could not identify the signed-in user: {e}"))?;
    win::grant_file_to_sid(path, &sid, false).map_err(|e| format!("could not share the script with the user: {e}"))?;
    Ok(session)
}

#[cfg(not(windows))]
fn grant_to_active_user(_path: &Path) -> Result<u32, String> {
    Err(platform::UNSUPPORTED.to_string())
}

async fn run_file(ctx: &JobCtx, language: Language, content: &str, env: Vec<(String, String)>) -> JobResult {
    if content.len() > MAX_SCRIPT_BYTES {
        return JobResult::failed("the script is too large");
    }
    let (temp, account) = match write_script(ctx, language, content, ctx.process_account()) {
        Ok(t) => t,
        Err(e) => return JobResult::failed(e),
    };
    let mut cmd = match interpreter_command(language, &temp.0).await {
        Ok(c) => c,
        Err(e) => return JobResult::failed(e),
    };
    cmd.env = env;
    let outcome = ctx.run_to_outcome(cmd.merged().run_as(account)).await;
    drop(temp);
    JobResult::done(outcome)
}

/// `script`: run a stored script with its variables.
pub async fn run_script(ctx: &JobCtx) -> JobResult {
    let payload: ScriptPayload = match ctx.payload() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(language) = Language::parse(&payload.language) else {
        return JobResult::failed(format!("unsupported script language {:?}", payload.language));
    };
    let mut env = match validate_variables(&payload.variables) {
        Ok(e) => e,
        Err(e) => return JobResult::failed(e),
    };
    // Library files (protocol section 15.3): placed and checked before the script starts, and held until it ends.
    let files = match crate::library::for_script(ctx, &payload.files, &payload.variables).await {
        Ok(f) => f,
        Err(r) => return r,
    };
    if !ctx.core.safe.is_enabled() {
        env.extend(ctx.core.library.script_env());
    }
    if let Some(files) = &files {
        env.extend(files.env.iter().cloned());
    }
    let (fields, skipped) = field_variables(&payload.fields);
    env.extend(fields);
    for (name, reason) in &skipped {
        log::warn!(target: "jobs", "job {}: {name:?} was not passed to the script: {reason}", ctx.job.job_id);
    }
    let mut result = run_file(ctx, language, &payload.content, env).await;
    drop(files);
    if !skipped.is_empty() {
        let skipped: Vec<Value> = skipped
            .iter()
            .map(|(name, reason)| json!({ "name": name, "reason": reason }))
            .collect();
        result.outcome = result.outcome.with_result(json!({ "skipped_fields": skipped }));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;
    use crate::jobs::output::RecordingSink;
    use crate::jobs::run_job;
    use kajigger_common::protocol::{Job, JobStatus, JobUpdate, RunAs as WireRunAs};

    /// Only plain folders on fixed drives become candidates; the others are dropped before anything is opened (the
    /// drive check is only asked about entries that passed the text check).
    #[cfg(windows)]
    #[test]
    fn only_local_path_folders_are_searched() {
        let path = std::ffi::OsString::from(
            [
                r"C:\Tools",
                r"\\server\share\bin",
                r"\\?\C:\Verbatim",
                r"\\.\C:\Device",
                r"\\?\UNC\server\share",
                r"relative\bin",
                r"C:drive-relative",
                r"C:/forward/slashes",
                r"//server/share/bin",
                r"Z:\Mapped",
                r"C:\Users\me\AppData\Local\Microsoft\WindowsApps",
                r"D:\Other",
            ]
            .join(";"),
        );
        let asked = std::sync::Mutex::new(Vec::new());
        let found = path_candidates_in(&path, &["python.exe"], |dir| {
            asked.lock().unwrap().push(dir.to_path_buf());
            !dir.starts_with(r"Z:\")
        });
        assert_eq!(
            found,
            vec![
                PathBuf::from(r"C:\Tools\python.exe"),
                PathBuf::from(r"C:\forward\slashes\python.exe"),
                PathBuf::from(r"D:\Other\python.exe")
            ]
        );
        let asked = asked.into_inner().unwrap();
        assert!(asked.iter().all(|d| is_plain_drive_folder(d)), "{asked:?}");
        // The real drive check: the system drive is fixed, a UNC path never reaches it.
        assert!(platform::on_fixed_drive(&platform::system_program("cmd.exe")));
        assert!(!platform::on_fixed_drive(Path::new(r"\\server\share\x")));
    }

    /// A temporary file that is still open when its job is dropped (the interpreter is being ended) goes once it
    /// is closed, without the drop waiting for it.
    #[cfg(windows)]
    #[test]
    fn a_temporary_file_still_in_use_is_deleted_once_it_is_closed() {
        use std::os::windows::fs::OpenOptionsExt;
        let path = std::env::temp_dir().join(format!("kajigger-tempfile-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&path, b"echo hi").expect("write");
        // Open without delete sharing, as a running script holds its file.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1)
            .open(&path)
            .expect("open");
        let started = std::time::Instant::now();
        drop(TempFile(path.clone()));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "the drop must not wait"
        );
        assert!(path.exists(), "it cannot go while it is open");
        drop(held);
        for _ in 0..40 {
            if !path.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("{} was not deleted after it was closed", path.display());
    }
    use std::sync::Arc;

    fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn variables_are_validated() {
        assert_eq!(
            validate_variables(&vars(&[("API_KEY", "s3cr3t"), ("COUNT", "3")])).expect("ok"),
            vec![
                ("API_KEY".to_string(), "s3cr3t".to_string()),
                ("COUNT".to_string(), "3".to_string())
            ]
        );
        assert!(validate_variables(&vars(&[("BAD NAME", "x")])).is_err());
        assert!(validate_variables(&vars(&[("A=B", "x")])).is_err());
        assert!(validate_variables(&vars(&[("PATH", "C:\\evil")])).is_err());
        assert!(validate_variables(&vars(&[("ComSpec", "C:\\evil.exe")])).is_err());
        assert!(validate_variables(&vars(&[("OK", "a\0b")])).is_err());
        assert!(validate_variables(&vars(&[("OK", &"x".repeat(MAX_VARIABLE_BYTES + 1))])).is_err());
        // The error never echoes a value.
        let err = validate_variables(&vars(&[("OK", "hunter2\0")])).expect_err("bad value");
        assert!(!err.contains("hunter2"));
    }

    /// Custom field values come beside the script's own variables. One the agent cannot take is left out and named;
    /// the others still arrive.
    #[test]
    fn custom_fields_become_variables_and_bad_ones_are_named() {
        let fields = |v: Value| serde_json::from_value::<BTreeMap<String, Value>>(v).expect("fields");
        let (env, skipped) = field_variables(&fields(json!({
            "KJ_FIELD_ASSET_TAG": "A-1042", "KJ_CLIENT_FIELD_SITE_CODE": "HQ", "KJ_FIELD_EMPTY": ""
        })));
        assert_eq!(
            env,
            vec![
                ("KJ_CLIENT_FIELD_SITE_CODE".to_string(), "HQ".to_string()),
                ("KJ_FIELD_ASSET_TAG".to_string(), "A-1042".to_string()),
                ("KJ_FIELD_EMPTY".to_string(), String::new()),
            ]
        );
        assert!(skipped.is_empty());

        let (env, skipped) = field_variables(&fields(json!({
            "KJ_FIELD_OK": "x".repeat(MAX_VARIABLE_BYTES),
            "KJ_FIELD_LONG": "x".repeat(MAX_VARIABLE_BYTES + 1),
            "KJ_FIELD_NUL": "a\0b",
            "KJ_FIELD_NUMBER": 5,
            "KJ_FIELD_": "x",
            "KJ_FIELD_A=B": "x",
            "KJ_SERVER": "x",
            "PATH": "C:\\evil",
        })));
        assert_eq!(env.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["KJ_FIELD_OK"]);
        assert_eq!(
            skipped.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            [
                "KJ_FIELD_",
                "KJ_FIELD_A=B",
                "KJ_FIELD_LONG",
                "KJ_FIELD_NUL",
                "KJ_FIELD_NUMBER",
                "KJ_SERVER",
                "PATH"
            ]
        );

        let many: BTreeMap<String, Value> = (0..MAX_FIELDS + 2)
            .map(|i| (format!("KJ_FIELD_F{i:03}"), json!("x")))
            .collect();
        let (env, skipped) = field_variables(&many);
        assert_eq!((env.len(), skipped.len()), (MAX_FIELDS, 2));
        assert_eq!(skipped[1].0, "KJ_FIELD_F201");
    }

    #[test]
    fn file_encoding_per_language() {
        assert_eq!(&file_bytes(Language::PowerShell, "é").unwrap()[..3], &[0xEF, 0xBB, 0xBF]);
        assert_eq!(file_bytes(Language::Cmd, "a\nb\r\nc").unwrap(), b"a\r\nb\r\nc");
        assert_eq!(file_bytes(Language::Bash, "a\r\nb\n").unwrap(), b"a\nb\n");
        assert_eq!(file_bytes(Language::Python, "x = 1\n").unwrap(), b"x = 1\n");
        // D3-05: a cmd script is in the console code page, not UTF-8.
        if cfg!(windows) && platform::console_code_page() != 65001 {
            let encoded = file_bytes(Language::Cmd, "if exist \"C:\\Users\\Jürgen\" echo y").unwrap();
            assert_ne!(encoded, "if exist \"C:\\Users\\Jürgen\" echo y".as_bytes(), "not UTF-8");
            assert_eq!(platform::decode_console(&encoded), "if exist \"C:\\Users\\Jürgen\" echo y");
            let err = file_bytes(Language::Cmd, "echo \u{1F600}").unwrap_err();
            assert!(err.contains("U+1F600"), "{err}");
        }
    }

    #[test]
    fn languages() {
        assert_eq!(Language::parse("powershell"), Some(Language::PowerShell));
        assert_eq!(Language::parse("cmd"), Some(Language::Cmd));
        assert_eq!(Language::parse("python"), Some(Language::Python));
        assert_eq!(Language::parse("bash"), Some(Language::Bash));
        assert_eq!(Language::parse("perl"), None);
    }

    #[test]
    fn python_launcher_lists_are_read() {
        let old = " -3.11-64 *      C:\\Program Files\\Python311\\python.exe\r\n -3.10-64        C:\\Python310\\python.exe\r\n -2.7-64  C:\\Python27\\python.exe\r\n";
        assert_eq!(
            parse_py_list(old),
            vec![
                PathBuf::from("C:\\Program Files\\Python311\\python.exe"),
                PathBuf::from("C:\\Python310\\python.exe")
            ]
        );
        let new = " -V:3.12          C:\\Users\\me\\AppData\\Local\\Programs\\Python\\Python312\\python.exe\r\n -V:3.13 *        C:\\Program Files\\Python313\\python.exe\r\n";
        assert_eq!(
            parse_py_list(new),
            vec![
                PathBuf::from("C:\\Program Files\\Python313\\python.exe"),
                PathBuf::from("C:\\Users\\me\\AppData\\Local\\Programs\\Python\\Python312\\python.exe")
            ]
        );
        assert!(parse_py_list("No installed Pythons found!\r\n").is_empty());
        assert!(parse_py_list(" -V:3.12 *  python.exe\r\n").is_empty());
        // Not a drive letter before the colon (and not a character boundary there): skipped, no panic.
        assert!(parse_py_list(" -V:3.12 *  Ä:\\x\\python.exe\r\n -V:3.11  é:\\python.exe\r\n").is_empty());
    }

    #[test]
    fn interpreters_users_can_change_are_never_picked() {
        let judge = |p: &Path| {
            if p.to_string_lossy().contains("planted") {
                Err(std::io::Error::other("can be changed by Users"))
            } else {
                Ok(p.to_path_buf())
            }
        };
        let dir = std::env::temp_dir().join(format!("kajigger-interp-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (planted, good) = (dir.join("planted.exe"), dir.join("good.exe"));
        std::fs::write(&planted, b"x").expect("write");
        std::fs::write(&good, b"x").expect("write");
        assert_eq!(
            first_trusted([planted.clone(), good.clone()], judge),
            Ok(Some(good.clone()))
        );
        assert!(first_trusted([planted.clone()], judge)
            .expect_err("refused")
            .contains("is not used"));
        // With the real check: a program this unprivileged test wrote is one a user could have planted.
        #[cfg(windows)]
        assert!(first_trusted([planted.clone()], platform::trusted_program_path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn powershell_runs_with_the_required_switches() {
        let cmd = interpreter_command(Language::PowerShell, Path::new("C:\\tmp\\x.ps1"))
            .await
            .expect("cmd");
        assert_eq!(
            cmd.args,
            vec![
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                "C:\\tmp\\x.ps1"
            ]
        );
    }

    #[test]
    fn cmd_script_paths_are_quoted_for_cmd() {
        let cmd = cmd_file_command(Path::new("C:\\my dir\\a&b.cmd")).expect("cmd");
        assert_eq!(cmd.raw_tail.as_deref(), Some("\"\"C:\\my dir\\a&b.cmd\"\""));
        assert!(cmd_file_command(Path::new("C:\\100%\\x.cmd")).is_err());
    }

    fn job(id: u64, kind: &str, payload: serde_json::Value) -> Job {
        Job {
            job_id: id,
            kind: kind.into(),
            name: String::new(),
            run_as: WireRunAs::System,
            timeout_seconds: Some(120),
            payload,
        }
    }

    async fn run(core: &Arc<crate::core::Core>, job: Job) -> (Vec<JobUpdate>, String) {
        let sink = Arc::new(RecordingSink::default());
        run_job(core.clone(), job, sink.clone()).await;
        let frames = sink.frames();
        let output = frames.iter().map(|f| f.output.as_str()).collect();
        (frames, output)
    }

    fn leftover_scripts(core: &crate::core::Core) -> usize {
        std::fs::read_dir(core.paths.tmp_dir()).map(|d| d.count()).unwrap_or(0)
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn powershell_script_gets_variables_as_environment_and_is_deleted() {
        let core = testing::core(true);
        // The value would break out of any quoting if it were pasted into a command line.
        let hostile = "x'; Write-Output INJECTED; '\" & echo INJECTED & \"`$(1)";
        let (frames, output) = run(
            &core,
            job(
                1,
                "script",
                json!({
                    "language": "powershell",
                    "content": "Write-Output \"value=[$env:GREETING]\"\nWrite-Output \"unicode=é\"\nexit 0",
                    "variables": { "GREETING": hostile }
                }),
            ),
        )
        .await;
        let last = frames.last().expect("final");
        assert_eq!(last.status, JobStatus::Success, "{output}");
        assert_eq!(last.exit_code, Some(0));
        assert!(output.contains(&format!("value=[{hostile}]")), "{output}");
        assert!(
            !output.lines().any(|l| l.trim() == "INJECTED"),
            "the value is data, never code: {output}"
        );
        assert_eq!(leftover_scripts(&core), 0, "the script file is deleted afterward");
        testing::cleanup(&core);
    }

    /// The frame the server sends for a script on a device with custom fields (the server's test
    /// TestScriptFrameWithCustomFields checks the same file): the script runs and reads them. A field the agent cannot take is
    /// named in the result, and the script still runs.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_script_reads_the_custom_fields_the_server_sends() {
        let core = testing::core(true);
        let frame: Value =
            serde_json::from_str(include_str!("../../../../../docs/protocol-samples/script-job.json")).expect("frame");
        let from_server: Job = serde_json::from_value(frame).expect("job");
        let (frames, output) = run(&core, from_server.clone()).await;
        let last = frames.last().expect("final");
        assert_eq!(
            (last.status, last.exit_code),
            (JobStatus::Success, Some(0)),
            "{output} {:?}",
            last.error
        );
        assert!(
            output.contains("tag=[A-1042] site=[HQ & East] mode=[quiet]"),
            "{output}"
        );
        assert_eq!(last.result, None);

        let mut with_bad_field = from_server;
        with_bad_field.payload["fields"]["KJ_FIELD_NOTES"] = json!("secret-looking ".repeat(4000));
        let (frames, output) = run(&core, with_bad_field).await;
        let last = frames.last().expect("final");
        assert_eq!(last.status, JobStatus::Success, "{output}");
        assert!(output.contains("tag=[A-1042]"), "{output}");
        assert_eq!(
            last.result,
            Some(
                json!({ "skipped_fields": [{ "name": "KJ_FIELD_NOTES", "reason": "its value is longer than 32 KB" }] })
            )
        );
        testing::cleanup(&core);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cmd_script_reports_a_nonzero_exit_code_as_failure() {
        let core = testing::core(true);
        let (frames, output) = run(
            &core,
            job(
                2,
                "script",
                json!({
                    "language": "cmd",
                    // Delayed expansion prints the value without cmd parsing it again.
                    "content": "@echo off\nsetlocal EnableDelayedExpansion\necho name=!WHO!\nexit /b 5",
                    "variables": {"WHO": "a&b"}
                }),
            ),
        )
        .await;
        let last = frames.last().expect("final");
        assert_eq!((last.status, last.exit_code), (JobStatus::Failed, Some(5)), "{output}");
        assert!(output.contains("name=a&b"), "{output}");
        assert_eq!(leftover_scripts(&core), 0);
        testing::cleanup(&core);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn script_in_a_directory_with_spaces_runs() {
        let core = testing::core(true);
        // Make the temporary directory itself awkward.
        let odd = core.paths.data_dir.join("tmp");
        std::fs::create_dir_all(&odd).expect("mkdir");
        let file = odd.join("a b & c.cmd");
        std::fs::write(&file, "@echo off\r\necho ran-from-odd-path\r\n").expect("write");
        let cmd = cmd_file_command(&file).expect("cmd");
        let captured = crate::proc::capture(cmd, std::time::Duration::from_secs(30), 4096)
            .await
            .expect("run");
        assert_eq!(captured.stdout_text().trim(), "ran-from-odd-path");
        testing::cleanup(&core);
    }

    #[tokio::test]
    async fn bad_scripts_are_rejected_before_anything_runs() {
        let core = testing::core(true);
        for payload in [
            json!({"language": "perl", "content": "print 1"}),
            json!({"language": "cmd", "content": "ver", "variables": {"PATH": "x"}}),
            json!({"language": "cmd", "content": "ver", "variables": {"BAD-NAME": "x"}}),
        ] {
            let (frames, _) = run(&core, job(9, "script", payload)).await;
            assert_eq!(frames.last().expect("final").status, JobStatus::Failed);
        }
        assert_eq!(leftover_scripts(&core), 0);
        testing::cleanup(&core);
    }

    fn library_file(variable: &str, hidden: bool) -> serde_json::Value {
        json!({ "variable": variable, "file_id": 12, "version_id": 40, "name": "setup.exe", "sha256": "ab".repeat(32),
                "size": 10, "hidden": hidden, "unpack": "none" })
    }

    /// Scripts that name library files (protocol section 15.3): a broken `files` list fails as an invalid payload,
    /// safe mode refuses them, and nothing runs.
    #[tokio::test]
    async fn scripts_naming_library_files_are_checked_before_anything_runs() {
        let error = |frames: &[JobUpdate]| frames.last().and_then(|f| f.error.clone()).unwrap_or_default();
        let core = testing::core(false);
        for (files, variables, expected) in [
            (
                json!([library_file("Mode", false)]),
                json!({"Mode": "x"}),
                "both a variable and a library file",
            ),
            (
                json!([library_file("mode", false)]),
                json!({"MODE": "x"}),
                "both a variable and a library file",
            ),
            (
                json!([library_file("A", false), library_file("a", false)]),
                json!({}),
                "names two library files",
            ),
            (json!([library_file("ITKJ_LIBRARY", false)]), json!({}), "reserved"),
            (json!([library_file("BAD-NAME", false)]), json!({}), "not valid"),
            (
                json!((0..21)
                    .map(|i| library_file(&format!("F{i}"), false))
                    .collect::<Vec<_>>()),
                json!({}),
                "at most 20",
            ),
        ] {
            let payload = json!({ "language": "cmd", "content": "echo ran", "variables": variables, "files": files });
            let (frames, output) = run(&core, job(10, "script", payload)).await;
            assert_eq!(frames.last().expect("final").status, JobStatus::Failed);
            let text = error(&frames);
            assert!(
                text.starts_with("invalid payload: ") && text.contains(expected),
                "{text}"
            );
            assert!(!output.contains("ran"), "{output}");
        }
        // A file entry of the wrong shape is an invalid payload too, without repeating the value.
        let payload =
            json!({ "language": "cmd", "content": "echo ran", "files": [{ "variable": "A", "file_id": "x" }] });
        let (frames, _) = run(&core, job(11, "script", payload)).await;
        assert!(error(&frames).starts_with("invalid payload"), "{}", error(&frames));
        // A hidden file cannot be given to a script that runs as the signed-in user.
        let mut as_user = job(
            12,
            "script",
            json!({ "language": "cmd", "content": "echo ran",
                                                     "files": [library_file("Installer", true)] }),
        );
        as_user.run_as = WireRunAs::User;
        let (frames, _) = run(&core, as_user).await;
        assert!(error(&frames).contains("hidden from users"), "{}", error(&frames));
        testing::cleanup(&core);

        let safe = testing::core(true);
        let payload = json!({ "language": "cmd", "content": "echo ran", "files": [library_file("Installer", false)] });
        let (frames, output) = run(&safe, job(13, "script", payload)).await;
        assert_eq!(error(&frames), kajigger_common::protocol::SAFE_MODE_REFUSAL);
        assert!(!output.contains("ran"), "{output}");
        assert_eq!(leftover_scripts(&safe), 0);
        testing::cleanup(&safe);
    }

    /// Without the IT folder (no policy has named one yet) a script naming a file fails, naming the file.
    #[tokio::test]
    async fn a_library_file_without_an_it_folder_fails_the_job() {
        let core = testing::core(false);
        let payload = json!({ "language": "cmd", "content": "echo ran", "files": [library_file("Installer", false)] });
        let (frames, output) = run(&core, job(14, "script", payload)).await;
        let last = frames.last().expect("final");
        assert_eq!(last.status, JobStatus::Failed);
        let text = last.error.clone().unwrap_or_default();
        assert!(text.starts_with("setup.exe could not be placed"), "{text}");
        assert!(!output.contains("ran"), "{output}");
        testing::cleanup(&core);
    }
}
