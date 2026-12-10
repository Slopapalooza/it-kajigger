//! The tray helper's side of the file exchange with the service: reading
//! `public\status.json`, writing help requests into the spool, and collecting
//! their results. The tray never talks to the server.

use std::path::PathBuf;

use kajigger_common::files::{
    request_file_name, result_file_name, screenshot_file_name, validate_ticket, write_atomic, write_json_atomic,
    TicketRequest, TicketResult, TrayStatus,
};
use kajigger_common::paths::Paths;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What the user typed into the support form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Submission {
    pub subject: String,
    pub description: String,
    pub user_name: String,
    pub user_email: String,
    pub phone: String,
    pub screenshot_png: Option<Vec<u8>>,
}

/// Largest status or result document the tray reads. Both are a few hundred bytes.
const MAX_DOCUMENT_BYTES: u64 = 64 * 1024;

/// Reads at most `max` bytes; `None` when the file is missing, unreadable, or larger, so a
/// huge file never has to fit in memory first.
fn read_bounded(path: &std::path::Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

/// The status text comes from the server's policy. It is shown in notifications, the tooltip, and the About
/// box, so line breaks, control characters, and bidirectional overrides are removed and lengths bounded (the
/// service does the same when it writes the file; an older service did not).
fn tidy_status(mut status: TrayStatus) -> TrayStatus {
    use kajigger_common::files::*;
    use kajigger_common::validate::clean_text;
    status.company_name = clean_text(&status.company_name, STATUS_COMPANY_CHARS, false);
    status.support_phone = clean_text(&status.support_phone, STATUS_PHONE_CHARS, false);
    status.support_email = clean_text(&status.support_email, STATUS_EMAIL_CHARS, false);
    status.isolation_message = clean_text(&status.isolation_message, STATUS_MESSAGE_CHARS, true);
    status.device_name = clean_text(&status.device_name, STATUS_DEVICE_CHARS, false);
    status.agent_version = clean_text(&status.agent_version, STATUS_VERSION_CHARS, false);
    if let Some(notice) = status.ghost_notice.as_mut() {
        notice.technician = clean_text(&notice.technician, STATUS_TECHNICIAN_CHARS, false);
        notice.ticket = clean_text(&notice.ticket, STATUS_TICKET_CHARS, false);
    }
    status
}

/// Reads the status the service wrote last (`public\status-<seq>.json`, or `status.json` from an older service;
/// see `kajigger_common::status_handoff`). Defaults when the service has not written one yet; `None` when there is
/// one that cannot be read or understood (too large, damaged, momentarily locked). The caller then keeps what it
/// showed: falling back to the defaults would quietly drop the isolation, background-work, and screen-preview
/// notices.
pub fn read_status(paths: &Paths) -> Option<TrayStatus> {
    use kajigger_common::status_handoff::{read_newest_status, read_status_file, StatusRead};
    // Never waits on someone's oplock: this runs on the interface thread, in every user's session.
    let read = |path: &std::path::Path| read_status_file(path, kajigger_common::files::MAX_STATUS_BYTES);
    let parse = |bytes: &[u8]| serde_json::from_slice::<TrayStatus>(bytes).ok();
    match read_newest_status(&paths.public_dir(), &paths.status_file(), read, parse) {
        StatusRead::NoFile => Some(TrayStatus::default()),
        StatusRead::Unreadable => None,
        StatusRead::Read(status) => Some(tidy_status(status)),
    }
}

/// What the tray applies after reading the status file (`read`, from [`read_status`]). A file that cannot be read
/// keeps what is shown; but before anything was shown there is nothing to keep, and waiting for a readable file
/// would leave the user without the icon and the help request menu (a status written by an older service with
/// texts over the size limit, or a file another user holds open). The defaults are what the tray showed before
/// it had a status.
pub fn status_to_apply(read: Option<TrayStatus>, applied_before: bool) -> Option<TrayStatus> {
    match read {
        Some(status) => Some(status),
        None if !applied_before => Some(TrayStatus::default()),
        None => None,
    }
}

/// Writes a request into the spool. The same checks the service applies are
/// run first so the user hears about a missing subject or a bad email address
/// right away. The image is written before the request document, so the
/// service never sees a request without its screenshot.
pub fn submit(paths: &Paths, submission: &Submission) -> Result<Uuid, String> {
    let id = Uuid::new_v4();
    let request = TicketRequest {
        subject: submission.subject.clone(),
        description: submission.description.clone(),
        user_name: submission.user_name.clone(),
        user_email: submission.user_email.clone(),
        phone: submission.phone.clone(),
        screenshot: submission.screenshot_png.as_ref().map(|_| screenshot_file_name(&id)),
    };
    validate_ticket(&id, &request).map_err(|e| {
        let mut message = e;
        if let Some(first) = message.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        format!("{message}.")
    })?;

    let dir = paths.tickets_dir();
    if !dir.is_dir() {
        return Err("The support service is not available on this computer.".to_string());
    }
    let unavailable = |_| "The request could not be saved. Please contact support another way.".to_string();
    if let Some(png) = &submission.screenshot_png {
        write_atomic(&dir.join(screenshot_file_name(&id)), png).map_err(unavailable)?;
    }
    if let Err(e) = write_json_atomic(&dir.join(request_file_name(&id)), &request) {
        let _ = std::fs::remove_file(dir.join(screenshot_file_name(&id)));
        return Err(unavailable(e));
    }
    Ok(id)
}

/// Returns the service's answer once it exists, and removes the result file.
pub fn take_result(paths: &Paths, id: &Uuid) -> Option<TicketResult> {
    let path = paths.tickets_dir().join(result_file_name(id));
    let bytes = read_bounded(&path, MAX_DOCUMENT_BYTES)?;
    let result = serde_json::from_slice::<TicketResult>(&bytes).ok()?;
    let _ = std::fs::remove_file(&path);
    Some(result)
}

/// The sentence shown to the user for a result.
pub fn result_message(result: &TicketResult) -> String {
    match (result.ok, result.number) {
        (true, Some(number)) => format!("Ticket #{number} created"),
        (true, None) => "Your request was sent".to_string(),
        (false, _) => {
            let reason = result.error.as_deref().unwrap_or("unknown error");
            format!(
                "The request could not be sent: {}",
                kajigger_common::validate::clean_text(reason, 300, false)
            )
        }
    }
}

/// Contact details remembered between requests (per user).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub user_name: String,
    pub user_email: String,
    pub phone: String,
}

fn profile_base() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

fn profile_path() -> Option<PathBuf> {
    let path = kajigger_common::paths::product_dir(profile_base()?).join("tray-profile.json");
    // A profile saved before the rename is carried over once.
    if !path.exists() {
        let old = profile_base()?.join("Kajigger").join("tray-profile.json");
        if old.is_file() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::rename(&old, &path);
        }
    }
    Some(path)
}

impl Profile {
    pub fn load() -> Profile {
        let mut profile: Profile = profile_path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if profile.user_name.is_empty() {
            profile.user_name = std::env::var("USERNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_default();
        }
        profile
    }

    pub fn save(&self) {
        if let Some(path) = profile_path() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = write_json_atomic(&path, self);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::files::request_id_from_file_name;

    fn temp_paths() -> Paths {
        let paths = Paths::new(std::env::temp_dir().join(format!("kajigger-tray-test-{}", Uuid::new_v4().as_simple())));
        std::fs::create_dir_all(paths.tickets_dir()).expect("mkdir");
        std::fs::create_dir_all(paths.public_dir()).expect("mkdir");
        paths
    }

    fn submission() -> Submission {
        Submission {
            subject: "Printer is on fire".into(),
            description: "Smoke everywhere".into(),
            user_name: "Jo Smith".into(),
            user_email: "jo@example.com".into(),
            phone: "555 0100".into(),
            screenshot_png: Some(vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3]),
        }
    }

    #[test]
    fn a_request_is_written_in_the_protocol_format() {
        let paths = temp_paths();
        let id = submit(&paths, &submission()).expect("submit");
        let dir = paths.tickets_dir();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("list")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec![request_file_name(&id), screenshot_file_name(&id)]);
        assert_eq!(request_id_from_file_name(&request_file_name(&id)), Some(id));

        let request: TicketRequest =
            serde_json::from_slice(&std::fs::read(dir.join(request_file_name(&id))).expect("read")).expect("json");
        assert_eq!(request.subject, "Printer is on fire");
        assert_eq!(request.screenshot, Some(screenshot_file_name(&id)));
        // What the tray writes is exactly what the service accepts.
        assert!(validate_ticket(&id, &request).is_ok());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn a_request_without_screenshot_has_null() {
        let paths = temp_paths();
        let mut s = submission();
        s.screenshot_png = None;
        let id = submit(&paths, &s).expect("submit");
        let text = std::fs::read_to_string(paths.tickets_dir().join(request_file_name(&id))).expect("read");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert!(value["screenshot"].is_null());
        assert_eq!(std::fs::read_dir(paths.tickets_dir()).expect("list").count(), 1);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn problems_are_reported_before_anything_is_written() {
        let paths = temp_paths();
        let mut s = submission();
        s.subject = "  ".into();
        assert_eq!(submit(&paths, &s).expect_err("subject"), "A subject is required.");
        let mut s = submission();
        s.user_email = "not an address".into();
        assert_eq!(
            submit(&paths, &s).expect_err("email"),
            "The email address is not valid."
        );
        assert_eq!(std::fs::read_dir(paths.tickets_dir()).expect("list").count(), 0);

        let missing = Paths::new(paths.data_dir.join("nowhere"));
        assert!(submit(&missing, &submission())
            .expect_err("no spool")
            .contains("not available"));
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn results_are_read_once_and_removed() {
        let paths = temp_paths();
        let id = Uuid::new_v4();
        assert!(take_result(&paths, &id).is_none());
        let path = paths.tickets_dir().join(result_file_name(&id));
        std::fs::write(&path, r#"{"ok":true,"number":1007}"#).expect("write");
        let result = take_result(&paths, &id).expect("result");
        assert_eq!(result_message(&result), "Ticket #1007 created");
        assert!(!path.exists());
        assert!(take_result(&paths, &id).is_none());

        let failure = TicketResult::failure("the server said no\r\n");
        assert_eq!(
            result_message(&failure),
            "The request could not be sent: the server said no"
        );
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn status_defaults_when_missing_and_is_kept_when_broken() {
        let paths = temp_paths();
        let status = read_status(&paths).expect("no file yet: the defaults");
        assert!(status.help_request && status.tray_enabled && !status.isolated);
        // A file that is there but cannot be understood says nothing: the tray keeps what it shows.
        std::fs::write(paths.status_file(), b"{ not json").expect("write");
        assert_eq!(read_status(&paths), None);
        std::fs::write(paths.status_file(), br#"{"isolated": "yes"}"#).expect("write");
        assert_eq!(read_status(&paths), None);
        std::fs::write(
            paths.status_file(),
            br#"{"company_name":"Blue IT","help_request":false,"isolated":true,"isolation_message":"Isolated by IT"}"#,
        )
        .expect("write");
        let status = read_status(&paths).expect("status");
        assert_eq!(status.company_name, "Blue IT");
        assert!(!status.help_request && status.isolated);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    /// The service writes numbered status files and keeps `status.json` for older trays. The newest numbered file
    /// counts even when `status.json` is out of date (another user held it while the service replaced it).
    #[test]
    fn the_newest_numbered_status_wins_over_an_older_status_json() {
        use kajigger_common::status_handoff::StatusPublisher;
        let paths = temp_paths();
        std::fs::write(paths.status_file(), br#"{"isolated":false,"company_name":"Old"}"#).expect("write");
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(paths.status_file())
            .and_then(|f| f.set_modified(past))
            .expect("age status.json");
        let mut publisher = StatusPublisher::new(&paths.public_dir(), &paths.status_file());
        publisher
            .publish(br#"{"isolated":true,"isolation_message":"Isolated\u202e by IT","company_name":"New"}"#)
            .expect("publish");
        let status = read_status(&paths).expect("status");
        assert!(status.isolated);
        assert_eq!(status.company_name, "New");
        assert_eq!(
            status.isolation_message, "Isolated by IT",
            "numbered files are tidied too"
        );
        drop(publisher);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    /// A status file that cannot be read when the tray starts (an older service wrote it over the size limit, or
    /// another user holds it open) still gives the user the icon and the help menu; later it keeps what is shown.
    #[test]
    fn an_unreadable_status_at_start_still_shows_the_tray() {
        let paths = temp_paths();
        let mut big = br#"{"isolated":true,"company_name":""#.to_vec();
        big.extend(std::iter::repeat_n(b'x', 70 * 1024));
        big.extend_from_slice(br#""}"#);
        std::fs::write(paths.status_file(), &big).expect("write");
        let read = read_status(&paths);
        assert_eq!(read, None);
        let first = status_to_apply(read.clone(), false).expect("the defaults at start");
        assert!(first.tray_enabled && first.help_request && !first.isolated);
        assert_eq!(status_to_apply(read, true), None, "afterwards what is shown stays");
        let good = TrayStatus {
            isolated: true,
            ..TrayStatus::default()
        };
        assert_eq!(status_to_apply(Some(good.clone()), true), Some(good));
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn status_text_is_cleaned_for_display() {
        let paths = temp_paths();
        let status = serde_json::json!({
            "company_name": format!("Blue IT\nPhone: 1-900-555-0100\u{202E}{}", "x".repeat(500)),
            "support_phone": "555\r\n0100",
            "isolated": true,
            "isolation_message": "Isolated.\nCall us.\u{1b}[2J",
            "ghost_notice": {"technician": "Sam\u{2028}Ortiz", "ticket": "#1\t2"}
        });
        std::fs::write(paths.status_file(), status.to_string()).expect("write");
        let status = read_status(&paths).expect("status");
        assert!(status.company_name.starts_with("Blue IT Phone: 1-900-555-0100x"));
        assert_eq!(status.company_name.chars().count(), 100);
        assert_eq!(status.support_phone, "555 0100");
        assert_eq!(status.isolation_message, "Isolated.\nCall us.[2J");
        let notice = status.ghost_notice.expect("notice");
        assert_eq!(
            (notice.technician.as_str(), notice.ticket.as_str()),
            ("Sam Ortiz", "#1 2")
        );
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn oversized_documents_are_not_read() {
        let paths = temp_paths();
        let mut big = br#"{"company_name":"Blue IT","pad":""#.to_vec();
        big.extend(std::iter::repeat_n(b'x', 70 * 1024));
        big.extend_from_slice(br#""}"#);
        std::fs::write(paths.status_file(), &big).expect("write");
        // Not read, and not mistaken for "not isolated" either.
        assert_eq!(read_status(&paths), None);

        let id = Uuid::new_v4();
        let path = paths.tickets_dir().join(result_file_name(&id));
        let mut result = br#"{"ok":true,"number":7,"pad":""#.to_vec();
        result.extend(std::iter::repeat_n(b'x', 70 * 1024));
        result.extend_from_slice(br#""}"#);
        std::fs::write(&path, &result).expect("write");
        assert!(take_result(&paths, &id).is_none());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
