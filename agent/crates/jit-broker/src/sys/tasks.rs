//! The scheduled backstop (contract section 2): `\ITKJ\JIT cleanup` and one-shot `\ITKJ\JIT lease <lease_id>` tasks.
//!
//! OWNER: platform subagent C. Implementation: write a Task Scheduler XML document into the private data folder
//! (`SDDL_PRIVATE_FILE`), run `%SystemRoot%\System32\schtasks.exe /Create /TN <name> /XML <file> /F` (no shell, the
//! program path absolute), delete the XML file. Principal `S-1-5-18` (SYSTEM), `HighestAvailable`, the action is the
//! broker program (absolute, quoted) with the argument `sweep`; no other argument text ever goes into a task.
//! Settings: start when available, run on batteries, no idle conditions, execution time limit 30 minutes, multiple
//! instances ignored (`IgnoreNew`).

use std::io;
use std::path::Path;
use std::process::Output;

use kajigger_jit_common::consts::{BACKSTOP_TASK, DATA_DIR, LEASE_TASK_PREFIX, TASK_FOLDER};

/// Escapes text for an XML element or attribute value.
pub(crate) fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The broker program as the task's command: absolute, plain text, quoted.
fn command_text(broker_exe: &Path) -> io::Result<String> {
    let s = broker_exe
        .to_str()
        .ok_or_else(|| super::err("the program path is not valid text"))?;
    if !broker_exe.is_absolute() || s.contains('"') || s.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program path is not a plain absolute path",
        ));
    }
    Ok(format!("\"{s}\""))
}

/// A UTC time as Task Scheduler wants it, with a `Z` suffix (`2026-12-06T18:00:00Z`).
pub(crate) fn task_time(unix: i64) -> io::Result<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the time is out of range"))?;
    if !(2000..=9999).contains(&t.year()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the time is out of range"));
    }
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

fn task_document(description: &str, triggers: &str, extra_settings: &str, command: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
  </RegistrationInfo>
  <Triggers>
{triggers}  </Triggers>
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
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
{extra_settings}  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>sweep</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        description = xml_escape(description),
        command = xml_escape(command),
    )
}

/// The `\ITKJ\JIT cleanup` definition (pure): at system startup and every 5 minutes indefinitely.
pub(crate) fn backstop_xml(broker_exe: &Path) -> io::Result<String> {
    let command = command_text(broker_exe)?;
    let triggers = "    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2000-01-01T00:00:00Z</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
";
    Ok(task_document(
        "ITKJ JIT admin backstop: ends expired temporary administrator access even when the broker is not running.",
        triggers,
        "",
        &command,
    ))
}

/// A `\ITKJ\JIT lease <lease_id>` definition (pure): one time at `run_at_unix` (UTC), expiring one day later and
/// deleted an hour after that.
pub(crate) fn lease_task_xml(lease_id: &str, run_at_unix: i64, broker_exe: &Path) -> io::Result<String> {
    if !crate::util::is_uuid(lease_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a lease ID"));
    }
    let command = command_text(broker_exe)?;
    let start = task_time(run_at_unix)?;
    let end = task_time(run_at_unix.saturating_add(86_400))?;
    let triggers = format!(
        "    <TimeTrigger>
      <StartBoundary>{start}</StartBoundary>
      <EndBoundary>{end}</EndBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
"
    );
    Ok(task_document(
        &format!("ITKJ JIT admin: ends lease {lease_id} if it is still active at its hard deadline."),
        &triggers,
        "    <DeleteExpiredTaskAfter>PT1H</DeleteExpiredTaskAfter>\n",
        &command,
    ))
}

/// Lease IDs in `schtasks /Query /FO CSV /NH` output (pure): the first CSV field of each row, kept when it is
/// `\ITKJ\JIT lease <uuid>`; duplicates removed, order kept.
pub(crate) fn parse_lease_tasks(csv: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in csv.lines() {
        let Some(name) = first_csv_field(line) else { continue };
        let Some(id) = name.strip_prefix(LEASE_TASK_PREFIX) else {
            continue;
        };
        if crate::util::is_uuid(id) && !out.iter().any(|x| x == id) {
            out.push(id.to_string());
        }
    }
    out
}

/// The first field of a CSV row: quoted (with `""` as an escaped quote) or bare.
fn first_csv_field(line: &str) -> Option<String> {
    let line = line.trim_start_matches('\u{feff}').trim_start();
    if line.is_empty() {
        return None;
    }
    let Some(rest) = line.strip_prefix('"') else {
        return Some(line.split(',').next().unwrap_or("").trim().to_string());
    };
    let mut field = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if chars.peek() == Some(&'"') {
                chars.next();
                field.push('"');
            } else {
                return Some(field);
            }
        } else {
            field.push(c);
        }
    }
    None
}

/// A task name this module may touch: in the `\ITKJ\` folder, plain text.
fn check_task_name(name: &str) -> io::Result<()> {
    let ok = name
        .strip_prefix(TASK_FOLDER)
        .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1)
        && name.len() <= 200
        && !name.chars().any(|c| c.is_control() || c == '"');
    if !ok {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a task of this module"));
    }
    Ok(())
}

/// Runs `%SystemRoot%\System32\schtasks.exe` with `args` (by absolute path, no shell, no window).
fn schtasks(args: &[&std::ffi::OsStr]) -> io::Result<Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(super::fs::system_dir().join("schtasks.exe"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn failure(what: &str, output: &Output) -> io::Error {
    let said = String::from_utf8_lossy(&output.stderr);
    let said = crate::util::clean_text_max(&said, 300);
    super::err(format!("schtasks {what} failed ({}): {said}", output.status))
}

/// Writes `xml` (UTF-16 with a byte order mark, as schtasks reads it) to the private data folder, registers it
/// as `name`, and removes the file.
fn register(name: &str, xml: &str) -> io::Result<()> {
    check_task_name(name)?;
    let dir = super::fs::program_data_dir().join(DATA_DIR);
    let file = dir.join(format!("task-{}.xml", crate::util::new_uuid()));
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    super::fs::write_file_atomic(&file, &bytes, super::fs::SDDL_PRIVATE_FILE)?;
    let result = schtasks(&[
        "/Create".as_ref(),
        "/TN".as_ref(),
        name.as_ref(),
        "/XML".as_ref(),
        file.as_os_str(),
        "/F".as_ref(),
    ]);
    let _ = std::fs::remove_file(&file);
    let output = result?;
    if !output.status.success() {
        return Err(failure("/Create", &output));
    }
    // Read back from Task Scheduler: a registration that did not take is an error, not a task assumed present (B-31).
    if !exists(name) {
        return Err(super::err(format!("the task {name} is not registered after /Create")));
    }
    Ok(())
}

/// Creates or replaces `\ITKJ\JIT cleanup`: SYSTEM, triggers at system startup and every 5 minutes indefinitely,
/// action `"<broker_exe>" sweep`.
pub fn create_backstop(broker_exe: &Path) -> io::Result<()> {
    register(BACKSTOP_TASK, &backstop_xml(broker_exe)?)
}

/// Creates or replaces `\ITKJ\JIT lease <lease_id>`: SYSTEM, one time trigger at `run_at_unix` (UTC, written with a
/// `Z` suffix), action `"<broker_exe>" sweep`, `EndBoundary` one day later and `DeleteExpiredTaskAfter` PT1H so a
/// forgotten task removes itself. `lease_id` must pass `util::is_uuid` (checked here too).
pub fn create_lease_task(lease_id: &str, run_at_unix: i64, broker_exe: &Path) -> io::Result<()> {
    let xml = lease_task_xml(lease_id, run_at_unix, broker_exe)?;
    register(&lease_task_name(lease_id), &xml)
}

/// Deletes a task by full name (`\ITKJ\JIT cleanup` or a lease task); `Ok(false)` when it did not exist.
pub fn delete(name: &str) -> io::Result<bool> {
    check_task_name(name)?;
    if !exists(name) {
        return Ok(false);
    }
    let output = schtasks(&["/Delete".as_ref(), "/TN".as_ref(), name.as_ref(), "/F".as_ref()])?;
    if output.status.success() {
        return Ok(true);
    }
    if !exists(name) {
        return Ok(false);
    }
    Err(failure("/Delete", &output))
}

/// Whether a task exists.
pub fn exists(name: &str) -> bool {
    if check_task_name(name).is_err() {
        return false;
    }
    schtasks(&["/Query".as_ref(), "/TN".as_ref(), name.as_ref()]).is_ok_and(|o| o.status.success())
}

/// Lease IDs of the existing `\ITKJ\JIT lease <lease_id>` tasks (`schtasks /Query /FO CSV /NH` filtered to the
/// `\ITKJ\` folder; only names whose suffix is a UUID).
pub fn lease_tasks() -> io::Result<Vec<String>> {
    let output = schtasks(&["/Query".as_ref(), "/FO".as_ref(), "CSV".as_ref(), "/NH".as_ref()])?;
    if !output.status.success() {
        return Err(failure("/Query", &output));
    }
    Ok(parse_lease_tasks(&String::from_utf8_lossy(&output.stdout)))
}

/// Full task name of a lease's one-shot task.
pub fn lease_task_name(lease_id: &str) -> String {
    format!("{}{}", kajigger_jit_common::consts::LEASE_TASK_PREFIX, lease_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\Program Files\ITKJ\JIT\itkj-jit-broker.exe";

    #[test]
    fn text_is_escaped() {
        assert_eq!(xml_escape(r#"a&b<c>d"e'f"#), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
        assert_eq!(xml_escape("plain"), "plain");
    }

    #[test]
    fn backstop_definition() {
        let xml = backstop_xml(Path::new(EXE)).unwrap();
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<BootTrigger>"));
        assert!(xml.contains("<Interval>PT5M</Interval>"));
        assert!(!xml.contains("<Duration>"), "repeats indefinitely");
        assert!(xml.contains(&format!("<Command>&quot;{EXE}&quot;</Command>")));
        assert!(xml.contains("<Arguments>sweep</Arguments>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT30M</ExecutionTimeLimit>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(!xml.contains("DeleteExpiredTaskAfter"));
        assert!(
            backstop_xml(Path::new("itkj-jit-broker.exe")).is_err(),
            "relative paths are refused"
        );
        assert!(backstop_xml(Path::new("C:\\x\"y\\b.exe")).is_err());
    }

    #[test]
    fn lease_definition() {
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let xml = lease_task_xml(id, 1_765_044_000, Path::new(EXE)).unwrap();
        assert!(
            xml.contains("<StartBoundary>2025-12-06T18:00:00Z</StartBoundary>"),
            "{xml}"
        );
        assert!(xml.contains("<EndBoundary>2025-12-07T18:00:00Z</EndBoundary>"));
        assert!(xml.contains("<DeleteExpiredTaskAfter>PT1H</DeleteExpiredTaskAfter>"));
        assert!(xml.contains("<Arguments>sweep</Arguments>"));
        assert!(xml.contains(id));
        assert!(lease_task_xml("not-a-uuid", 0, Path::new(EXE)).is_err());
        assert!(lease_task_xml(&id.to_uppercase(), 1_765_044_000, Path::new(EXE)).is_err());
        assert!(lease_task_xml("<x>", 1_765_044_000, Path::new(EXE)).is_err());
        assert!(
            lease_task_xml(id, -1, Path::new(EXE)).is_err(),
            "times before 2000 are refused"
        );
    }

    #[test]
    fn task_times_are_utc() {
        assert_eq!(task_time(0).ok(), None);
        assert_eq!(task_time(946_684_800).unwrap(), "2000-01-01T00:00:00Z");
    }

    #[test]
    fn task_names_are_confined_to_the_folder() {
        assert!(check_task_name(BACKSTOP_TASK).is_ok());
        assert!(check_task_name(&lease_task_name("0f8fad5b-d9cb-469f-a165-70867728950e")).is_ok());
        assert!(check_task_name(r"\Microsoft\Windows\Defrag\ScheduledDefrag").is_err());
        assert!(check_task_name(r"\ITKJX\y").is_err());
        assert!(check_task_name(r"\ITKJ\").is_err());
        assert!(!exists(r"\Microsoft\Windows\Defrag\ScheduledDefrag"), "never queried");
    }

    #[test]
    fn lease_tasks_are_parsed_from_csv() {
        let csv = "\r\n\
            \"TaskName\",\"Next Run Time\",\"Status\"\r\n\
            \"\\ITKJ\\JIT cleanup\",\"12/6/2026 6:05:00 PM\",\"Ready\"\r\n\
            \"\\ITKJ\\JIT lease 0f8fad5b-d9cb-469f-a165-70867728950e\",\"12/6/2026 8:00:00 PM\",\"Ready\"\r\n\
            \"\\ITKJ\\JIT lease 0f8fad5b-d9cb-469f-a165-70867728950e\",\"N/A\",\"Ready\"\r\n\
            \"\\ITKJ\\JIT lease 7c9e6679-7425-40de-944b-e07fc1f90ae7\",\"N/A\",\"Disabled\"\r\n\
            \"\\ITKJ\\JIT lease ../../evil\",\"N/A\",\"Ready\"\r\n\
            \"\\Other\\JIT lease 6ba7b810-9dad-41d1-80b4-00c04fd430c8\",\"N/A\",\"Ready\"\r\n\
            \"\\ITKJ\\JIT lease 6BA7B810-9DAD-41D1-80B4-00C04FD430C8\",\"N/A\",\"Ready\"\r\n\
            \"\\Odd \"\"quoted\"\" name\",\"N/A\",\"Ready\"\r\n\
            \"unterminated\r\n";
        assert_eq!(
            parse_lease_tasks(csv),
            vec![
                "0f8fad5b-d9cb-469f-a165-70867728950e",
                "7c9e6679-7425-40de-944b-e07fc1f90ae7"
            ]
        );
        assert_eq!(first_csv_field("\"a\"\"b\",c").as_deref(), Some("a\"b"));
        assert_eq!(first_csv_field("bare,c").as_deref(), Some("bare"));
        assert!(parse_lease_tasks("").is_empty());
    }

    // Lab: run as SYSTEM on the test VM. Registers the backstop and a lease task due in an hour, checks that
    // `exists` and `lease_tasks` see them and that Task Scheduler stored SYSTEM, HighestAvailable, the triggers and
    // the quoted command, then deletes both (a second delete answers `Ok(false)`).
    #[test]
    #[ignore]
    fn tasks_register_and_delete() {
        crate::sys::lab_refuse_if_installed();
        let exe = super::super::fs::program_files_dir().join(r"ITKJ\JIT\itkj-jit-broker.exe");
        create_backstop(&exe).unwrap();
        assert!(exists(BACKSTOP_TASK));
        let id = crate::util::new_uuid();
        let due = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 3600;
        create_lease_task(&id, due, &exe).unwrap();
        assert!(lease_tasks().unwrap().contains(&id));
        assert!(delete(&lease_task_name(&id)).unwrap());
        assert!(!delete(&lease_task_name(&id)).unwrap());
        assert!(delete(BACKSTOP_TASK).unwrap());
    }
}
