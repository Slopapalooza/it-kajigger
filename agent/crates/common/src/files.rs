//! Files exchanged between the service and the tray helper (protocol section 7).

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::validate::clean_text;

/// Largest request document the service will read from the spool.
pub const MAX_REQUEST_JSON_BYTES: u64 = 64 * 1024;
/// Largest screenshot the service will upload.
pub const MAX_SCREENSHOT_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_SUBJECT_CHARS: usize = 200;
pub const MAX_DESCRIPTION_CHARS: usize = 10_000;
pub const MAX_NAME_CHARS: usize = 100;
pub const MAX_EMAIL_CHARS: usize = 254;
pub const MAX_PHONE_CHARS: usize = 40;

/// Longest texts `status.json` carries, in characters. The tray shows them in notifications, its tooltip, and its
/// About box.
pub const STATUS_COMPANY_CHARS: usize = 100;
pub const STATUS_PHONE_CHARS: usize = 40;
pub const STATUS_EMAIL_CHARS: usize = 254;
pub const STATUS_MESSAGE_CHARS: usize = 1000;
pub const STATUS_DEVICE_CHARS: usize = 255;
pub const STATUS_VERSION_CHARS: usize = 32;
pub const STATUS_TECHNICIAN_CHARS: usize = 100;
pub const STATUS_TICKET_CHARS: usize = 200;
/// Largest `status.json` the tray reads. With the limits above a status is a few kilobytes at most.
pub const MAX_STATUS_BYTES: u64 = 64 * 1024;

/// One line of status text, cleaned and cut as it is written.
fn status_line<const N: usize, S: serde::Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&clean_text(text, N, false))
}

fn status_lines<const N: usize, S: serde::Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&clean_text(text, N, true))
}

/// `public\status.json`, written by the service and read by the tray.
///
/// `tray_enabled` and `agent_version` are additions to the protocol's list;
/// both sides ignore fields they do not know.
///
/// The texts come from the policy (and so from the server) and are cleaned and cut when the file is written.
/// Unbounded, a long company name would make the file larger than the tray reads, and the tray would then stop
/// telling the user that the computer is isolated, that a technician is working in the background, or that
/// previews of the screen are taken.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrayStatus {
    #[serde(serialize_with = "status_line::<STATUS_COMPANY_CHARS, _>")]
    pub company_name: String,
    #[serde(serialize_with = "status_line::<STATUS_PHONE_CHARS, _>")]
    pub support_phone: String,
    #[serde(serialize_with = "status_line::<STATUS_EMAIL_CHARS, _>")]
    pub support_email: String,
    pub help_request: bool,
    pub isolated: bool,
    #[serde(serialize_with = "status_lines::<STATUS_MESSAGE_CHARS, _>")]
    pub isolation_message: String,
    #[serde(serialize_with = "status_line::<STATUS_DEVICE_CHARS, _>")]
    pub device_name: String,
    pub tray_enabled: bool,
    #[serde(serialize_with = "status_line::<STATUS_VERSION_CHARS, _>")]
    pub agent_version: String,
    /// Set while a Ghost Shell workspace whose policy asks for a notice is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ghost_notice: Option<GhostNotice>,
    /// Set while the policy takes desktop previews and asks the tray to say so (section 13).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_notice: Option<PreviewNotice>,
}

/// What the tray tells the user about desktop previews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PreviewNotice {
    pub interval_minutes: u64,
}

/// Who is working on the computer in the background, for the tray's notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GhostNotice {
    #[serde(serialize_with = "status_line::<STATUS_TECHNICIAN_CHARS, _>")]
    pub technician: String,
    #[serde(serialize_with = "status_line::<STATUS_TICKET_CHARS, _>")]
    pub ticket: String,
}

impl Default for TrayStatus {
    fn default() -> Self {
        TrayStatus {
            company_name: String::new(),
            support_phone: String::new(),
            support_email: String::new(),
            help_request: true,
            isolated: false,
            isolation_message: String::new(),
            device_name: String::new(),
            tray_enabled: true,
            agent_version: String::new(),
            ghost_notice: None,
            preview_notice: None,
        }
    }
}

/// `spool\tickets\<uuid>.json`, written by the tray. Every field is untrusted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TicketRequest {
    pub subject: String,
    pub description: String,
    pub user_name: String,
    pub user_email: String,
    pub phone: String,
    pub screenshot: Option<String>,
}

/// `spool\tickets\<uuid>.result.json`, written by the service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TicketResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TicketResult {
    pub fn success(number: i64) -> TicketResult {
        TicketResult {
            ok: true,
            number: Some(number),
            error: None,
        }
    }
    pub fn failure(error: impl Into<String>) -> TicketResult {
        TicketResult {
            ok: false,
            number: None,
            error: Some(error.into()),
        }
    }
}

/// A request that passed validation; all text is cleaned and bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidTicket {
    pub subject: String,
    pub description: String,
    pub user_name: String,
    pub user_email: Option<String>,
    pub phone: Option<String>,
    /// File name (never a path) of the image beside the request.
    pub screenshot: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Png,
    Jpeg,
}

impl ImageKind {
    pub fn mime(self) -> &'static str {
        match self {
            ImageKind::Png => "image/png",
            ImageKind::Jpeg => "image/jpeg",
        }
    }
    pub fn file_name(self) -> &'static str {
        match self {
            ImageKind::Png => "screenshot.png",
            ImageKind::Jpeg => "screenshot.jpg",
        }
    }
}

/// Recognizes PNG and JPEG by their leading bytes.
pub fn sniff_image(bytes: &[u8]) -> Option<ImageKind> {
    const PNG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() >= PNG.len() && bytes[..PNG.len()] == PNG {
        Some(ImageKind::Png)
    } else if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        Some(ImageKind::Jpeg)
    } else {
        None
    }
}

/// `<uuid>.json` for a request.
pub fn request_file_name(id: &Uuid) -> String {
    format!("{}.json", id.as_hyphenated())
}

/// `<uuid>.result.json` for its answer.
pub fn result_file_name(id: &Uuid) -> String {
    format!("{}.result.json", id.as_hyphenated())
}

/// `<uuid>.png` for its screenshot.
pub fn screenshot_file_name(id: &Uuid) -> String {
    format!("{}.png", id.as_hyphenated())
}

fn parse_strict_uuid(stem: &str) -> Option<Uuid> {
    if stem.len() != 36 || stem.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let id = Uuid::try_parse(stem).ok()?;
    // Reject anything that is not the canonical hyphenated form.
    if id.as_hyphenated().to_string() == stem {
        Some(id)
    } else {
        None
    }
}

/// Returns the request id when `name` is exactly `<uuid>.json`.
pub fn request_id_from_file_name(name: &str) -> Option<Uuid> {
    let stem = name.strip_suffix(".json")?;
    parse_strict_uuid(stem)
}

/// Returns the request id when `name` is exactly `<uuid>.result.json`.
pub fn result_id_from_file_name(name: &str) -> Option<Uuid> {
    let stem = name.strip_suffix(".result.json")?;
    parse_strict_uuid(stem)
}

fn looks_like_email(s: &str) -> bool {
    if s.len() > MAX_EMAIL_CHARS || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
        }
        None => false,
    }
}

/// Validates a spooled request. The screenshot, when present, must be named
/// after the request itself (`<uuid>.png`, `.jpg`, or `.jpeg`), which rules out
/// paths and other users' files.
pub fn validate_ticket(id: &Uuid, raw: &TicketRequest) -> Result<ValidTicket, String> {
    let subject = clean_text(&raw.subject, MAX_SUBJECT_CHARS, false);
    if subject.is_empty() {
        return Err("a subject is required".to_string());
    }
    let description = clean_text(&raw.description, MAX_DESCRIPTION_CHARS, true);
    let mut user_name = clean_text(&raw.user_name, MAX_NAME_CHARS, false);
    if user_name.is_empty() {
        user_name = "Unknown user".to_string();
    }
    let email = clean_text(&raw.user_email, MAX_EMAIL_CHARS + 1, false);
    let user_email = if email.is_empty() {
        None
    } else if looks_like_email(&email) {
        Some(email)
    } else {
        return Err("the email address is not valid".to_string());
    };
    let phone = clean_text(&raw.phone, MAX_PHONE_CHARS, false);
    let phone = if phone.is_empty() { None } else { Some(phone) };

    let screenshot = match raw.screenshot.as_deref() {
        None | Some("") => None,
        Some(name) => {
            let stem = id.as_hyphenated().to_string();
            let allowed = [format!("{stem}.png"), format!("{stem}.jpg"), format!("{stem}.jpeg")];
            if allowed.iter().any(|a| a == name) {
                Some(name.to_string())
            } else {
                return Err("the screenshot name is not valid".to_string());
            }
        }
    };
    Ok(ValidTicket {
        subject,
        description,
        user_name,
        user_email,
        phone,
        screenshot,
    })
}

/// Writes a file by creating a temporary sibling and renaming it into place,
/// so readers never see a half-written document.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_inner(path, bytes, None)
}

/// [`write_atomic`], with the file's time of last change set to `modified` before it takes the place of the old one
/// (so nobody ever sees it with another time).
pub fn write_atomic_stamped(path: &Path, bytes: &[u8], modified: std::time::SystemTime) -> std::io::Result<()> {
    write_atomic_inner(path, bytes, Some(modified))
}

fn write_atomic_inner(path: &Path, bytes: &[u8], modified: Option<std::time::SystemTime>) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("path has no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", Uuid::new_v4().as_simple()));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        // `create_new` never follows a link someone else planted under this name.
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        if let Some(modified) = modified {
            f.set_modified(modified)?;
        }
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Serializes `value` as pretty JSON and writes it atomically.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    write_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Uuid {
        Uuid::parse_str("0f8fad5b-d9cb-469f-a165-70867728950e").expect("uuid")
    }

    fn request() -> TicketRequest {
        TicketRequest {
            subject: "Printer is on fire".into(),
            description: "Smoke.\nLots of it.".into(),
            user_name: "Jo Smith".into(),
            user_email: "jo@example.com".into(),
            phone: "+1 555 0100".into(),
            screenshot: Some("0f8fad5b-d9cb-469f-a165-70867728950e.png".into()),
        }
    }

    #[test]
    fn accepts_a_normal_request() {
        let t = validate_ticket(&id(), &request()).expect("valid");
        assert_eq!(t.subject, "Printer is on fire");
        assert_eq!(t.description, "Smoke.\nLots of it.");
        assert_eq!(t.user_email.as_deref(), Some("jo@example.com"));
        assert_eq!(t.phone.as_deref(), Some("+1 555 0100"));
        assert_eq!(
            t.screenshot.as_deref(),
            Some("0f8fad5b-d9cb-469f-a165-70867728950e.png")
        );
    }

    #[test]
    fn requires_a_subject() {
        let mut r = request();
        r.subject = " \u{0}\r\n ".into();
        assert!(validate_ticket(&id(), &r).is_err());
    }

    #[test]
    fn cleans_and_bounds_text() {
        let mut r = request();
        r.subject = format!("Line one\nLine two{}", "x".repeat(500));
        r.description = "d".repeat(50_000);
        r.user_name = String::new();
        r.user_email = String::new();
        r.phone = "\u{1b}[31m555".into();
        r.screenshot = None;
        let t = validate_ticket(&id(), &r).expect("valid");
        assert_eq!(t.subject.chars().count(), MAX_SUBJECT_CHARS);
        assert!(!t.subject.contains('\n'));
        assert_eq!(t.description.chars().count(), MAX_DESCRIPTION_CHARS);
        assert_eq!(t.user_name, "Unknown user");
        assert_eq!(t.user_email, None);
        assert_eq!(t.phone.as_deref(), Some("[31m555"));
        assert_eq!(t.screenshot, None);
    }

    #[test]
    fn rejects_bad_email() {
        for bad in ["nope", "a@b", "a b@c.d", "@c.d", "a@", "a@@b.c"] {
            let mut r = request();
            r.user_email = bad.into();
            assert!(validate_ticket(&id(), &r).is_err(), "{bad}");
        }
    }

    #[test]
    fn screenshot_must_be_named_after_the_request() {
        for bad in [
            "..\\..\\Windows\\System32\\config\\SAM",
            "C:\\Windows\\win.ini",
            "other.png",
            "11111111-1111-1111-1111-111111111111.png",
            "0f8fad5b-d9cb-469f-a165-70867728950e.png\\..\\x",
            "0f8fad5b-d9cb-469f-a165-70867728950e.exe",
            "0F8FAD5B-D9CB-469F-A165-70867728950E.png",
            "sub/0f8fad5b-d9cb-469f-a165-70867728950e.png",
        ] {
            let mut r = request();
            r.screenshot = Some(bad.into());
            assert!(validate_ticket(&id(), &r).is_err(), "{bad}");
        }
        for ok in [
            "0f8fad5b-d9cb-469f-a165-70867728950e.jpg",
            "0f8fad5b-d9cb-469f-a165-70867728950e.jpeg",
        ] {
            let mut r = request();
            r.screenshot = Some(ok.into());
            assert!(validate_ticket(&id(), &r).is_ok(), "{ok}");
        }
    }

    #[test]
    fn file_names() {
        let id = id();
        assert_eq!(request_id_from_file_name(&request_file_name(&id)), Some(id));
        assert_eq!(result_id_from_file_name(&result_file_name(&id)), Some(id));
        // A result file is not a request.
        assert_eq!(request_id_from_file_name(&result_file_name(&id)), None);
        for bad in [
            "x.json",
            "0f8fad5bd9cb469fa16570867728950e.json",
            "0F8FAD5B-D9CB-469F-A165-70867728950E.json",
            "{0f8fad5b-d9cb-469f-a165-70867728950e}.json",
            "0f8fad5b-d9cb-469f-a165-70867728950e.json.tmp",
            "0f8fad5b-d9cb-469f-a165-70867728950e.png",
        ] {
            assert_eq!(request_id_from_file_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn sniffing() {
        assert_eq!(
            sniff_image(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0]),
            Some(ImageKind::Png)
        );
        assert_eq!(sniff_image(&[0xFF, 0xD8, 0xFF, 0xE0]), Some(ImageKind::Jpeg));
        assert_eq!(sniff_image(b"MZ\x90\x00"), None);
        assert_eq!(sniff_image(b""), None);
    }

    #[test]
    fn documents_round_trip() {
        let status: TrayStatus = serde_json::from_str(
            r#"{"company_name":"Blue IT","support_phone":"555","support_email":"a@b.c","help_request":false,
                "isolated":true,"isolation_message":"Isolated","device_name":"PC1","extra":1}"#,
        )
        .expect("status");
        assert!(!status.help_request && status.isolated);
        assert!(status.tray_enabled, "defaults to enabled when the field is absent");

        assert_eq!(
            serde_json::to_string(&TicketResult::success(1007)).expect("ok"),
            r#"{"ok":true,"number":1007}"#
        );
        assert_eq!(
            serde_json::to_string(&TicketResult::failure("nope")).expect("err"),
            r#"{"ok":false,"error":"nope"}"#
        );
        let req: TicketRequest = serde_json::from_str(r#"{"subject":"s","screenshot":null}"#).expect("request");
        assert_eq!(req.screenshot, None);
    }

    #[test]
    fn status_text_is_bounded_when_written() {
        // A policy may carry megabytes of tray text; the file the tray reads stays small whatever it says.
        let huge = "x".repeat(MAX_STATUS_BYTES as usize * 4);
        let status = TrayStatus {
            company_name: format!("Blue IT\r\nCall 1-900{huge}"),
            support_phone: huge.clone(),
            support_email: huge.clone(),
            isolated: true,
            isolation_message: format!("Line one\nLine two\u{202E}{huge}"),
            device_name: huge.clone(),
            agent_version: huge.clone(),
            ghost_notice: Some(GhostNotice {
                technician: huge.clone(),
                ticket: huge.clone(),
            }),
            ..TrayStatus::default()
        };
        let bytes = serde_json::to_vec_pretty(&status).expect("json");
        assert!((bytes.len() as u64) < MAX_STATUS_BYTES / 4, "{} bytes", bytes.len());
        let back: TrayStatus = serde_json::from_slice(&bytes).expect("read back");
        assert!(back.isolated);
        assert!(back.company_name.starts_with("Blue IT Call 1-900x"));
        assert_eq!(back.company_name.chars().count(), STATUS_COMPANY_CHARS);
        assert!(back.isolation_message.starts_with("Line one\nLine two"));
        assert_eq!(back.isolation_message.chars().count(), STATUS_MESSAGE_CHARS);
        assert_eq!(
            back.ghost_notice.expect("notice").ticket.chars().count(),
            STATUS_TICKET_CHARS
        );
        // Ordinary text is written as it is.
        let plain = TrayStatus {
            company_name: "Blue IT".into(),
            isolation_message: "Isolated.\nCall us.".into(),
            ..TrayStatus::default()
        };
        let again: TrayStatus = serde_json::from_slice(&serde_json::to_vec(&plain).expect("json")).expect("back");
        assert_eq!(again, plain);
    }

    /// The largest status the service can write: every text at its limit, in the characters that cost the most in
    /// JSON (four bytes in UTF-8, or a quote or backslash that is escaped), pretty-printed. It must stay readable.
    #[test]
    fn the_largest_status_fits_the_read_limit() {
        for heavy in ["\u{10348}", "\"", "\\"] {
            let text = heavy.repeat(5000);
            let lines = format!("{}\n", heavy).repeat(2500);
            let status = TrayStatus {
                company_name: text.clone(),
                support_phone: text.clone(),
                support_email: text.clone(),
                isolated: true,
                isolation_message: lines,
                device_name: text.clone(),
                agent_version: text.clone(),
                ghost_notice: Some(GhostNotice {
                    technician: text.clone(),
                    ticket: text.clone(),
                }),
                preview_notice: Some(PreviewNotice {
                    interval_minutes: u64::MAX,
                }),
                ..TrayStatus::default()
            };
            let bytes = serde_json::to_vec_pretty(&status).expect("json");
            assert!(
                (bytes.len() as u64) < MAX_STATUS_BYTES / 4,
                "{heavy:?}: {} bytes",
                bytes.len()
            );
            assert!(
                serde_json::from_slice::<TrayStatus>(&bytes)
                    .expect("read back")
                    .isolated
            );
        }
    }

    #[test]
    fn atomic_write_replaces() {
        let dir = std::env::temp_dir().join(format!("kajigger-common-test-{}", Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("status.json");
        write_atomic(&path, b"one").expect("first");
        write_atomic(&path, b"two").expect("second");
        assert_eq!(std::fs::read(&path).expect("read"), b"two");
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            1,
            "no temporary files left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
