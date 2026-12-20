//! Recovery of a self-update that a restart of the machine cut short.
//!
//! The restart helper (`service::restart_after_update`) is one process. A
//! restart of the machine or a power cut while it waits ends it, and then
//! nothing would put the previous binary back if the new one cannot start or
//! cannot reach the server. So before the agent replaces itself it writes a
//! small record and registers a scheduled task that runs at system start:
//! `<agent>.old recover-update`, the previous binary again, which is known to
//! work. That helper finishes what the lost one was doing. The record and the
//! task are removed when the update is settled, whichever way it went.
//!
//! Both are forced to disk when they are written. Windows keeps a new task in
//! memory for a few seconds otherwise, and a power cut right after the swap
//! (seen in testing) found no task at the next start.

use std::path::Path;

use kajigger_common::paths::Paths;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The scheduled task's name (in the root folder of the Task Scheduler).
pub const TASK_NAME: &str = "ITKJ Endpoint Agent update recovery";

/// What the agent wrote down right before it replaced its own binary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// The version being installed.
    pub version: String,
    /// The version that was running.
    pub from: String,
    /// SHA-256 of the new agent binary, to tell whether it is the one in place.
    pub sha256: String,
    /// SHA-256 of the agent binary that was running, to tell it from a new
    /// one that was damaged when the machine went down.
    pub from_sha256: String,
    pub armed_at: String,
}

impl Record {
    pub fn load(paths: &Paths) -> Option<Record> {
        let text = std::fs::read_to_string(paths.update_recovery_file()).ok()?;
        let record: Record = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        (!record.version.is_empty() && !record.sha256.is_empty()).then_some(record)
    }
}

/// What the helper started at system start has to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// No update is open, or the new binary never went into place: only tidy up.
    Nothing,
    /// Power was lost between the two renames of the swap: the agent binary is
    /// missing and the previous one is still beside it. Put it back.
    PutBack,
    /// The new binary is in place and was never confirmed: start it, wait for
    /// it to reach the server, and restore the previous one if it does not.
    Watch,
    /// The installed binary is neither the new one nor the previous one, and
    /// the previous one is intact beside it: the new file was damaged when the
    /// machine went down. Restore the previous one without trying this one.
    Restore,
}

/// Decides from what is on disk: the hashes of the installed agent binary and
/// of the previous one kept beside it, or nothing for a file that is missing.
pub fn plan(record: Option<&Record>, current_sha256: Option<&str>, old_sha256: Option<&str>) -> Plan {
    let Some(record) = record else {
        return Plan::Nothing;
    };
    let is =
        |sha: Option<&str>, wanted: &str| !wanted.is_empty() && sha.is_some_and(|s| s.eq_ignore_ascii_case(wanted));
    match current_sha256 {
        None if old_sha256.is_some() => Plan::PutBack,
        None => Plan::Nothing,
        Some(_) if is(current_sha256, &record.sha256) => Plan::Watch,
        // Still the previous version: the swap never happened.
        Some(_) if is(current_sha256, &record.from_sha256) => Plan::Nothing,
        Some(_) if is(old_sha256, &record.from_sha256) => Plan::Restore,
        Some(_) => Plan::Nothing,
    }
}

/// SHA-256 of a file as lowercase hex; nothing when the file does not exist.
pub fn file_sha256(path: &Path) -> std::io::Result<Option<String>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // sha2 0.11 hashers no longer implement io::Write, so feed it in chunks.
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match std::io::Read::read(&mut file, &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
    }
    Ok(Some(crate::selfupdate::hex(&hasher.finalize())))
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The task definition: at system start, as SYSTEM, also on battery power.
///
/// The previous binary is started through the command interpreter: the Task
/// Scheduler cannot start a program whose file name does not end in `.exe`
/// (the process ends at once with a fail-fast exit; seen in testing), and
/// `<agent>.old` is such a name.
fn task_xml(system_root: &Path, program: &Path) -> anyhow::Result<String> {
    let program = program.to_string_lossy();
    // Characters the command interpreter would act on inside the quotes.
    if program.contains(['"', '%', '^', '!']) {
        anyhow::bail!("the agent's path cannot be passed to the command interpreter safely");
    }
    let interpreter = system_root.join("System32").join("cmd.exe");
    let arguments = format!("/d /c \"\"{program}\" recover-update\"");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Restores the previous ITKJ Endpoint Agent version when an agent update was cut short by a restart. Removed by the agent when the update is settled.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>{}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        xml_escape(&interpreter.to_string_lossy()),
        xml_escape(&arguments)
    ))
}

#[cfg(windows)]
fn system_root() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .unwrap_or_else(|| r"C:\Windows".into())
        .into()
}

#[cfg(windows)]
fn schtasks(args: &[&str]) -> anyhow::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // By full path: nothing earlier on the search path gets to stand in for it.
    let exe = system_root().join("System32").join("schtasks.exe");
    let output = std::process::Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let said = crate::proc::decode_output(&output.stderr);
    anyhow::bail!("schtasks {}: {}", args.first().copied().unwrap_or(""), said.trim())
}

/// Called right before the agent binary is replaced: writes the record and
/// registers the task. `current` is the installed agent binary.
#[cfg(windows)]
pub fn arm(paths: &Paths, version: &str, sha256: &str, current: &Path) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write;
    let record = Record {
        version: version.to_string(),
        from: kajigger_common::AGENT_VERSION.to_string(),
        sha256: sha256.to_ascii_lowercase(),
        from_sha256: file_sha256(current)?.unwrap_or_default(),
        armed_at: kajigger_common::timefmt::now_rfc3339(),
    };
    let mut record_file =
        std::fs::File::create(paths.update_recovery_file()).context("could not write the recovery record")?;
    record_file.write_all(serde_json::to_string(&record)?.as_bytes())?;
    record_file.sync_all()?;
    // schtasks reads the definition as UTF-16 with a byte order mark.
    let xml = task_xml(&system_root(), &crate::selfupdate::with_suffix(current, ".old"))?;
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    let file = paths.data_dir.join("update-recovery-task.xml");
    std::fs::write(&file, bytes).context("could not write the task definition")?;
    let created = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &file.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&file);
    if created.is_err() {
        // Without the task the record means nothing.
        let _ = std::fs::remove_file(paths.update_recovery_file());
    }
    created.context("could not register the recovery task")?;
    if let Err(e) = flush_task() {
        log::warn!(target: "update", "the recovery task may not survive a power cut in the next seconds: {e:#}");
    }
    Ok(())
}

/// Forces the new task to disk: its definition file and the registry hive the
/// Task Scheduler keeps its index in.
#[cfg(windows)]
fn flush_task() -> anyhow::Result<()> {
    use anyhow::Context;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY};
    let definition = system_root().join("System32").join("Tasks").join(TASK_NAME);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&definition)
        .and_then(|file| file.sync_all())
        .with_context(|| format!("could not flush {}", definition.display()))?;
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache",
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        )
        .context("could not open the registry key of the Task Scheduler")?;
    // SAFETY: the handle is an open registry key that lives until the end of this function.
    let status = unsafe { windows_sys::Win32::System::Registry::RegFlushKey(key.raw_handle() as _) };
    if status != 0 {
        anyhow::bail!("the registry could not be flushed (error {status})");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn arm(_paths: &Paths, _version: &str, _sha256: &str, _current: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Removes the scheduled task, whether or not it exists.
pub fn remove_task() {
    #[cfg(windows)]
    {
        let _ = schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]);
    }
}

/// [`disarm`], unless the agent binary is missing (D3-02): an update whose renames failed halfway leaves only
/// `<agent>.old`, and the recovery task's `PutBack` plan is the one thing that puts it back at the next system start.
/// The installed binary is the one beside this process (`<agent>` for `<agent>.old`, see
/// [`crate::selfupdate::helper_paths`]).
pub fn disarm_if_installed(paths: &Paths) {
    let installed = std::env::current_exe()
        .map(|me| crate::selfupdate::helper_paths(&me).0)
        .is_ok_and(|current| current.is_file());
    if installed {
        disarm(paths);
    } else {
        log::error!(target: "update", "the agent binary is missing; the update recovery task stays armed to put the previous one back");
    }
}

/// The update is settled: removes the record and the task. Cheap when nothing
/// was armed, so it can be called on every start and every confirmation.
pub fn disarm(paths: &Paths) {
    let file = paths.update_recovery_file();
    if !file.exists() {
        return;
    }
    remove_task();
    let _ = std::fs::remove_file(file);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            version: "2.0.0".into(),
            from: "1.0.0".into(),
            sha256: "ab12".into(),
            from_sha256: "cd34".into(),
            armed_at: String::new(),
        }
    }

    #[test]
    fn the_helper_at_system_start_decides_from_what_is_on_disk() {
        let r = record();
        // Nothing was armed.
        assert_eq!(plan(None, Some("ab12"), Some("cd34")), Plan::Nothing);
        // The new binary is in place and nobody confirmed it.
        assert_eq!(plan(Some(&r), Some("AB12"), Some("cd34")), Plan::Watch);
        // The machine went down before the swap: the previous version is still the one installed,
        // with or without something older beside it.
        assert_eq!(plan(Some(&r), Some("cd34"), None), Plan::Nothing);
        assert_eq!(plan(Some(&r), Some("CD34"), Some("0000")), Plan::Nothing);
        // Between the two renames of the swap.
        assert_eq!(plan(Some(&r), None, Some("cd34")), Plan::PutBack);
        assert_eq!(plan(Some(&r), None, None), Plan::Nothing);
        // The new file was damaged; the previous one is intact beside it.
        assert_eq!(plan(Some(&r), Some("ffff"), Some("cd34")), Plan::Restore);
        // Something unknown is installed and nothing known is beside it: hands off.
        assert_eq!(plan(Some(&r), Some("ffff"), Some("0000")), Plan::Nothing);
        assert_eq!(plan(Some(&r), Some("ffff"), None), Plan::Nothing);
        // A record without the previous hash never asks for a restore.
        let bare = Record {
            from_sha256: String::new(),
            ..record()
        };
        assert_eq!(plan(Some(&bare), Some("ffff"), Some("")), Plan::Nothing);
    }

    #[test]
    fn the_record_survives_a_round_trip_and_an_empty_one_counts_as_none() {
        let dir = std::env::temp_dir().join(format!("kj-recovery-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::resolve(Some(&dir));
        assert_eq!(Record::load(&paths), None);
        std::fs::write(paths.update_recovery_file(), serde_json::to_string(&record()).unwrap()).unwrap();
        assert_eq!(Record::load(&paths), Some(record()));
        std::fs::write(paths.update_recovery_file(), "{}").unwrap();
        assert_eq!(Record::load(&paths), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_task_runs_the_previous_binary_at_system_start() {
        let root = Path::new(r"C:\Windows");
        let xml = task_xml(root, Path::new(r"C:\Program Files\A & B\itkj-agent.exe.old")).unwrap();
        assert!(xml.contains(r"<Command>C:\Windows\System32\cmd.exe</Command>"));
        assert!(xml.contains(
            r"<Arguments>/d /c &quot;&quot;C:\Program Files\A &amp; B\itkj-agent.exe.old&quot; recover-update&quot;</Arguments>"
        ));
        // Nothing the command interpreter would expand or end the quotes with.
        assert!(task_xml(root, Path::new(r"C:\%TEMP%\itkj-agent.exe.old")).is_err());
        assert!(task_xml(root, Path::new("C:\\a\"b\\itkj-agent.exe.old")).is_err());
        assert!(xml.contains("<BootTrigger>"));
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    }

    #[test]
    fn hashing_a_missing_file_is_not_an_error() {
        let dir = std::env::temp_dir();
        assert_eq!(file_sha256(&dir.join("kj-no-such-file.bin")).unwrap(), None);
        let file = dir.join(format!("kj-hash-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(
            file_sha256(&file).unwrap().as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let _ = std::fs::remove_file(&file);
    }
}
