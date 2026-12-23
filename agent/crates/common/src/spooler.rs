//! The print spooler, as the agent reads it for the whole computer (protocol section 11.2) and the tray helper reads
//! it for its own user (section 7.1).
//!
//! A printer is opened only by a name the caller listed itself just before ([`plausible_printer_name`] and the
//! callers' checks): `OpenPrinter` with `\\host\printer` connects to that host and signs in to it as whoever
//! calls, which for the agent is the computer.

use serde::{Deserialize, Serialize};

/// Jobs read from one queue at most.
pub const MAX_JOBS: u32 = 500;

pub const PRINTER_ATTRIBUTE_SHARED: u32 = 0x8;
pub const PRINTER_ATTRIBUTE_WORK_OFFLINE: u32 = 0x400;

const PRINTER_STATUS: [(u32, &str); 25] = [
    (0x1, "paused"),
    (0x2, "error"),
    (0x4, "pending_deletion"),
    (0x8, "paper_jam"),
    (0x10, "paper_out"),
    (0x20, "manual_feed"),
    (0x40, "paper_problem"),
    (0x80, "offline"),
    (0x100, "io_active"),
    (0x200, "busy"),
    (0x400, "printing"),
    (0x800, "output_bin_full"),
    (0x1000, "not_available"),
    (0x2000, "waiting"),
    (0x4000, "processing"),
    (0x8000, "initializing"),
    (0x10000, "warming_up"),
    (0x20000, "toner_low"),
    (0x40000, "no_toner"),
    (0x80000, "page_punt"),
    (0x100000, "user_intervention"),
    (0x200000, "out_of_memory"),
    (0x400000, "door_open"),
    (0x800000, "server_unknown"),
    (0x1000000, "power_save"),
];

const JOB_STATUS: [(u32, &str); 15] = [
    (0x1, "paused"),
    (0x2, "error"),
    (0x4, "deleting"),
    (0x8, "spooling"),
    (0x10, "printing"),
    (0x20, "offline"),
    (0x40, "paper_out"),
    (0x80, "printed"),
    (0x100, "deleted"),
    (0x200, "blocked"),
    (0x400, "user_intervention"),
    (0x800, "restarting"),
    (0x1000, "complete"),
    (0x2000, "retained"),
    (0x4000, "rendering_locally"),
];

/// A printer's status flags and attributes as words; `ready` when no flag is set.
pub fn printer_status(status: u32, attributes: u32) -> Vec<&'static str> {
    let mut out: Vec<&str> = PRINTER_STATUS
        .iter()
        .filter(|(bit, _)| status & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE != 0 && !out.contains(&"offline") {
        out.push("offline");
    }
    if out.is_empty() {
        out.push("ready");
    }
    out
}

/// A job's status flags as words; `waiting` when no flag is set.
pub fn job_status(status: u32) -> Vec<&'static str> {
    let out: Vec<&str> = JOB_STATUS
        .iter()
        .filter(|(bit, _)| status & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if out.is_empty() {
        vec!["waiting"]
    } else {
        out
    }
}

/// A word [`printer_status`] can produce.
pub fn is_printer_status_word(word: &str) -> bool {
    word == "ready" || PRINTER_STATUS.iter().any(|(_, w)| *w == word)
}

/// A word [`job_status`] can produce.
pub fn is_job_status_word(word: &str) -> bool {
    word == "waiting" || JOB_STATUS.iter().any(|(_, w)| *w == word)
}

/// A name that can only mean one printer. OpenPrinter reads what follows a comma as a request for something else
/// (`,Job 5`, `,XcvPort ...`, `,XcvMonitor ...`), and Windows does not allow commas in printer names.
pub fn plausible_printer_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= 260 && !name.contains(',') && !name.chars().any(char::is_control)
}

/// What a job control asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobAction {
    Cancel,
    Pause,
    Resume,
    Restart,
}

impl JobAction {
    pub fn parse(s: &str) -> Option<JobAction> {
        match s {
            "cancel" => Some(JobAction::Cancel),
            "pause" => Some(JobAction::Pause),
            "resume" => Some(JobAction::Resume),
            "restart" => Some(JobAction::Restart),
            _ => None,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            JobAction::Cancel => "cancel",
            JobAction::Pause => "pause",
            JobAction::Resume => "resume",
            JobAction::Restart => "restart",
        }
    }
}

/// One print job, as `printers.jobs` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: u32,
    pub document: String,
    pub owner: String,
    pub pages: u32,
    pub pages_printed: u32,
    pub size: u32,
    pub submitted: Option<String>,
    pub status: Vec<String>,
    pub status_text: Option<String>,
    pub position: u32,
}

/// The state a job change expects (`expect` of `printers.job_control`): fields that are absent are not checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobExpect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted: Option<String>,
}

impl JobExpect {
    /// Whether `job` is still the job the technician saw.
    pub fn matches(&self, job: &Job) -> bool {
        self.document.as_ref().is_none_or(|d| *d == job.document)
            && self
                .submitted
                .as_ref()
                .is_none_or(|s| job.submitted.as_ref() == Some(s))
    }
}

/// One printer as the spooler lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterEntry {
    pub name: String,
    /// `\\server` for a printer connection; empty for a printer of this computer.
    pub server: String,
    pub status: Vec<&'static str>,
    pub jobs: u32,
    pub driver: String,
    pub port: String,
    pub attributes: u32,
    pub share_name: String,
    pub location: String,
    pub comment: String,
}

#[cfg(windows)]
pub use win::*;

#[cfg(windows)]
mod win {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, SYSTEMTIME,
    };
    use windows_sys::Win32::Graphics::Printing::{
        ClosePrinter, EnumJobsW, EnumPrintersW, GetDefaultPrinterW, GetJobW, OpenPrinterW, SetDefaultPrinterW, SetJobW,
        JOB_CONTROL_DELETE,
        JOB_CONTROL_PAUSE, JOB_CONTROL_RESTART, JOB_CONTROL_RESUME, JOB_INFO_2W, PRINTER_DEFAULTSW, PRINTER_HANDLE,
        PRINTER_INFO_2W,
    };

    use super::{job_status, printer_status, Job, JobAction, PrinterEntry, MAX_JOBS};

    pub use windows_sys::Win32::Graphics::Printing::{
        PRINTER_ACCESS_USE, PRINTER_ALL_ACCESS, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A string from a pointer that may be null.
    fn opt_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: callers pass pointers Windows returned to NUL-terminated strings.
        unsafe {
            while *p.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    /// A SYSTEMTIME in UTC as RFC 3339.
    fn systemtime_to_rfc3339(st: &SYSTEMTIME) -> Option<String> {
        let month = time::Month::try_from(st.wMonth as u8).ok()?;
        let date = time::Date::from_calendar_date(i32::from(st.wYear), month, st.wDay as u8).ok()?;
        let clock =
            time::Time::from_hms_milli(st.wHour as u8, st.wMinute as u8, st.wSecond as u8, st.wMilliseconds).ok()?;
        Some(crate::timefmt::format_rfc3339(
            time::PrimitiveDateTime::new(date, clock).assume_utc(),
        ))
    }

    /// A printer handle, closed on drop.
    pub struct Printer(PRINTER_HANDLE);

    impl Drop for Printer {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenPrinterW and is closed once.
            unsafe { ClosePrinter(self.0) };
        }
    }

    /// Opens a printer by the name the caller listed (see the module notes).
    pub fn open(name: &str, access: u32) -> Result<Printer, String> {
        let w = wide(name);
        let defaults = PRINTER_DEFAULTSW {
            pDatatype: null_mut(),
            pDevMode: null_mut(),
            DesiredAccess: access,
        };
        let mut handle = PRINTER_HANDLE { Value: null_mut() };
        // SAFETY: `w` and `defaults` outlive the call; `handle` receives the printer handle.
        if unsafe { OpenPrinterW(w.as_ptr(), &mut handle, &defaults) } == 0 {
            return Err(format!(
                "could not open printer {name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Printer(handle))
    }

    /// The printers `EnumPrinters` lists with `flags`, as the calling account sees them: for the agent the printers
    /// of the whole computer, for the tray helper with `PRINTER_ENUM_CONNECTIONS` its user's printer connections.
    pub fn enum_printers(flags: u32) -> Result<Vec<PrinterEntry>, String> {
        let mut needed = 0u32;
        let mut returned = 0u32;
        // SAFETY: the first call only asks for the size.
        unsafe { EnumPrintersW(flags, null(), 2, null_mut(), 0, &mut needed, &mut returned) };
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        // SAFETY: the buffer is at least `needed` bytes and aligned for PRINTER_INFO_2W.
        let ok = unsafe {
            EnumPrintersW(
                flags,
                null(),
                2,
                buffer.as_mut_ptr() as *mut u8,
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut returned,
            )
        };
        if ok == 0 && needed != 0 {
            return Err(format!("could not list printers: {}", std::io::Error::last_os_error()));
        }
        if ok == 0 {
            return Ok(Vec::new());
        }
        // SAFETY: on success the buffer starts with `returned` PRINTER_INFO_2W entries.
        let printers =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const PRINTER_INFO_2W, returned as usize) };
        Ok(printers
            .iter()
            .map(|p| PrinterEntry {
                name: opt_wide(p.pPrinterName),
                server: opt_wide(p.pServerName),
                status: printer_status(p.Status, p.Attributes),
                jobs: p.cJobs,
                driver: opt_wide(p.pDriverName),
                port: opt_wide(p.pPortName),
                attributes: p.Attributes,
                share_name: opt_wide(p.pShareName),
                location: opt_wide(p.pLocation),
                comment: opt_wide(p.pComment),
            })
            .collect())
    }

    /// The calling account's default printer (`GetDefaultPrinter`), when it has one.
    pub fn default_printer() -> Option<String> {
        let mut needed = 0u32;
        // SAFETY: the first call only asks for the size (in characters, with the terminating NUL).
        if unsafe { GetDefaultPrinterW(null_mut(), &mut needed) } == 0
            // SAFETY: plain call.
            && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        {
            return None;
        }
        if needed == 0 || needed > 4096 {
            return None;
        }
        let mut buffer = vec![0u16; needed as usize];
        // SAFETY: the buffer holds `needed` characters.
        if unsafe { GetDefaultPrinterW(buffer.as_mut_ptr(), &mut needed) } == 0 {
            return None;
        }
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..end])).filter(|s| !s.is_empty())
    }

    /// Makes a printer the calling user's default (protocol section 16.24).
    pub fn set_default_printer(name: &str) -> Result<(), String> {
        let w = wide(name);
        // SAFETY: a NUL-terminated name.
        if unsafe { SetDefaultPrinterW(w.as_ptr()) } == 0 {
            return Err(format!("Windows did not make {name} the default printer ({})", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn job_from(j: &JOB_INFO_2W) -> Job {
        Job {
            id: j.JobId,
            document: opt_wide(j.pDocument),
            owner: opt_wide(j.pUserName),
            pages: j.TotalPages,
            pages_printed: j.PagesPrinted,
            size: j.Size,
            submitted: systemtime_to_rfc3339(&j.Submitted),
            status: job_status(j.Status).into_iter().map(str::to_string).collect(),
            status_text: Some(opt_wide(j.pStatus)).filter(|s| !s.is_empty()),
            position: j.Position,
        }
    }

    /// The jobs in a printer's queue (at most [`MAX_JOBS`]). `name` is only for messages.
    pub fn jobs(p: &Printer, name: &str) -> Result<Vec<Job>, String> {
        let mut needed = 0u32;
        let mut returned = 0u32;
        // SAFETY: the first call only asks for the size.
        unsafe { EnumJobsW(p.0, 0, MAX_JOBS, 2, null_mut(), 0, &mut needed, &mut returned) };
        if needed == 0 {
            return Ok(Vec::new());
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: the buffer is at least `needed` bytes and aligned for JOB_INFO_2W.
        let ok = unsafe {
            EnumJobsW(
                p.0,
                0,
                MAX_JOBS,
                2,
                buffer.as_mut_ptr() as *mut u8,
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(format!(
                "could not list the jobs on {name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: on success the buffer starts with `returned` JOB_INFO_2W entries.
        let jobs = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const JOB_INFO_2W, returned as usize) };
        Ok(jobs.iter().map(job_from).collect())
    }

    /// One job as it is now, or `None` when it no longer exists.
    pub fn job(p: &Printer, job_id: u32) -> Result<Option<Job>, String> {
        let mut needed = 0u32;
        // SAFETY: the first call only asks for the size.
        unsafe { GetJobW(p.0, job_id, 2, null_mut(), 0, &mut needed) };
        if needed == 0 {
            // SAFETY: plain call.
            return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
                Ok(None)
            } else {
                Err(format!(
                    "could not read job {job_id}: {}",
                    std::io::Error::last_os_error()
                ))
            };
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: the buffer is at least `needed` bytes.
        let ok = unsafe {
            GetJobW(
                p.0,
                job_id,
                2,
                buffer.as_mut_ptr() as *mut u8,
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Ok(None);
        }
        // SAFETY: on success the buffer holds a JOB_INFO_2W.
        Ok(Some(job_from(unsafe { &*(buffer.as_ptr() as *const JOB_INFO_2W) })))
    }

    /// Cancels, pauses, resumes, or restarts a job.
    pub fn control_job(p: &Printer, job_id: u32, action: JobAction) -> Result<(), String> {
        let command = match action {
            JobAction::Cancel => JOB_CONTROL_DELETE,
            JobAction::Pause => JOB_CONTROL_PAUSE,
            JobAction::Resume => JOB_CONTROL_RESUME,
            JobAction::Restart => JOB_CONTROL_RESTART,
        };
        // SAFETY: level 0 with a null job buffer sends only the command.
        if unsafe { SetJobW(p.0, job_id, 0, null(), command) } == 0 {
            return Err(format!(
                "could not {} job {job_id}: {}",
                action.word(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_flags_read_as_words() {
        assert_eq!(printer_status(0, 0), vec!["ready"]);
        assert_eq!(printer_status(0x2 | 0x8, 0), vec!["error", "paper_jam"]);
        assert_eq!(printer_status(0, PRINTER_ATTRIBUTE_WORK_OFFLINE), vec!["offline"]);
        assert_eq!(job_status(0), vec!["waiting"]);
        assert_eq!(job_status(0x10 | 0x2), vec!["error", "printing"]);
        for w in printer_status(u32::MAX, PRINTER_ATTRIBUTE_WORK_OFFLINE) {
            assert!(is_printer_status_word(w), "{w}");
        }
        for w in job_status(u32::MAX) {
            assert!(is_job_status_word(w), "{w}");
        }
        assert!(is_printer_status_word("ready") && is_job_status_word("waiting"));
        assert!(!is_printer_status_word("on fire") && !is_job_status_word(""));
    }

    #[test]
    fn printer_names_that_mean_something_else_are_refused() {
        assert!(plausible_printer_name("HP LaserJet 4 (Front desk)"));
        assert!(plausible_printer_name(r"\\print01\Front desk"));
        for bad in [
            "",
            "Printer,Job 5",
            "Printer,XcvPort LPT1:",
            ",XcvMonitor Local Port",
            "a\nb",
            "a\0b",
        ] {
            assert!(!plausible_printer_name(bad), "{bad:?}");
        }
        assert!(!plausible_printer_name(&"p".repeat(261)));
        assert!(plausible_printer_name(&"p".repeat(260)));
    }

    #[test]
    fn job_actions_and_expectations() {
        for a in ["cancel", "pause", "resume", "restart"] {
            assert_eq!(JobAction::parse(a).unwrap().word(), a);
        }
        assert!(JobAction::parse("delete").is_none());
        let job = Job {
            id: 5,
            document: "Invoice.pdf".into(),
            owner: "jsmith".into(),
            pages: 1,
            pages_printed: 0,
            size: 100,
            submitted: Some("2026-12-12T10:00:00Z".into()),
            status: vec!["waiting".into()],
            status_text: None,
            position: 1,
        };
        assert!(JobExpect::default().matches(&job));
        let saw = JobExpect {
            document: Some("Invoice.pdf".into()),
            submitted: Some("2026-12-12T10:00:00Z".into()),
        };
        assert!(saw.matches(&job));
        let other = JobExpect {
            document: Some("Letter.docx".into()),
            ..Default::default()
        };
        assert!(!other.matches(&job));
        let no_time = Job {
            submitted: None,
            ..job.clone()
        };
        assert!(!saw.matches(&no_time));
    }

    #[cfg(windows)]
    #[test]
    fn this_computers_printers_read() {
        // Every Windows install has a spooler; an empty list is fine too.
        let printers = enum_printers(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS).expect("printer list");
        for p in &printers {
            assert!(!p.name.is_empty() && !p.status.is_empty());
        }
    }
}
