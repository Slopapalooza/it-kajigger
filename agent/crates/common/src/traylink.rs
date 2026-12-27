//! The tray link (protocol section 7.1): a named pipe from each tray helper to the service, over which the service
//! asks a signed-in user's tray for what only that user can see. Today that is their own printers: a printer
//! connection a user made for themselves (`\\printserver\printer`) lives in their profile, and only a program
//! running as them can read its status and queue or change its jobs with their own sign-in to the print server.
//!
//! Frames are a 4-byte little-endian length and that many bytes of UTF-8 JSON, at most [`MAX_FRAME_BYTES`]. The
//! tray starts with [`TrayToAgent::Hello`]; after that the service sends requests and the tray answers each one
//! with the same `id`, in order. Everything a tray sends is untrusted: any program a user runs can connect and
//! speak for that user (never for another), so the service cleans and bounds every answer ([`clean_list`],
//! [`clean_jobs`], [`clean_job`]) before it goes anywhere.

use std::io::{Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::spooler::{is_job_status_word, is_printer_status_word, plausible_printer_name, Job, JobAction, JobExpect};
use crate::validate::clean_text;

/// The pipe the service serves and every tray helper connects to.
pub const PIPE_NAME: &str = r"\\.\pipe\ITKJEndpointAgent.tray";

/// What a tray opens the pipe with: read and write data, read attributes, read control (to check the pipe's owner),
/// synchronize. Never `GENERIC_WRITE`, which includes `FILE_CREATE_PIPE_INSTANCE`, a right users are not granted, so
/// no user can add an instance of the service's pipe.
pub const CLIENT_ACCESS: u32 = 0x0012_0083;

/// The owner of the service's pipe. A tray talks only to a pipe owned by LocalSystem (or, for an agent run by hand
/// for development, by its own user): nobody else can make an object theirs.
pub const SERVICE_OWNER_SID: &str = "S-1-5-18";

/// Largest frame either side sends or accepts.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// A tray that lists this in its hello answers [`PrintersRequest`]s.
pub const FEATURE_PRINTERS: &str = "printers";

/// A tray that lists this in its hello takes [`AgentToTray::SettingsChanged`] (protocol section 16.35).
pub const FEATURE_SETTINGS: &str = "settings";

/// A tray that lists this in its hello sets the desktop wallpaper from its user's registry when
/// [`AgentToTray::SettingsChanged`] says `wallpaper` (protocol section 16.11).
pub const FEATURE_WALLPAPER: &str = "wallpaper";

/// A tray that lists this in its hello connects and disconnects its user's mapped drives when told to
/// ([`AgentToTray::DrivesChanged`], protocol section 16.23).
pub const FEATURE_DRIVES: &str = "drives";

/// A tray that lists this in its hello sets its user's default printer when told to
/// ([`AgentToTray::SetDefaultPrinter`], protocol section 16.24).
pub const FEATURE_DEFAULT_PRINTER: &str = "default_printer";

/// A tray that lists this in its hello says how long its session has had no input ([`AgentToTray::IdleRequest`],
/// protocol section 5).
pub const FEATURE_IDLE: &str = "idle";

/// Printers a tray's list keeps at most.
pub const MAX_USER_PRINTERS: usize = 200;

/// Longest `error` kept from a tray.
pub const MAX_ERROR_CHARS: usize = 500;

/// Tray helper to service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrayToAgent {
    /// The first frame: the tray's version and what it can answer.
    Hello {
        version: String,
        #[serde(default)]
        features: Vec<String>,
    },
    PrintersAnswer(PrintersAnswer),
    /// The answer to [`AgentToTray::DrivesChanged`].
    DrivesResult(DrivesResult),
    /// The answer to [`AgentToTray::SetDefaultPrinter`].
    DefaultPrinterResult(DefaultPrinterResult),
    /// The answer to [`AgentToTray::IdleRequest`]: milliseconds since the last keyboard or mouse input in the tray's
    /// session, left out when Windows does not say.
    IdleResult {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idle_ms: Option<u64>,
    },
}

/// Service to tray helper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToTray {
    PrintersRequest(PrintersRequest),
    /// The service wrote values into the tray user's registry hive: the tray tells the session's windows
    /// (`WM_SETTINGCHANGE`) and answers nothing (protocol section 16.35). `wallpaper`: the desktop wallpaper values
    /// changed, so a tray with [`FEATURE_WALLPAPER`] applies them (16.11). Left out when false, so a tray without the
    /// feature reads the frame it always did.
    SettingsChanged {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        wallpaper: bool,
    },
    /// Mapped drives the service wrote or undid in the tray user's hive (16.23).
    DrivesChanged(DrivesChanged),
    /// Make a printer the tray user's default (16.24).
    SetDefaultPrinter(SetDefaultPrinter),
    /// How long the tray's session has had no input.
    IdleRequest { id: u64 },
}

/// `drives_changed`: the tray connects each letter in `connect` from its own user's `HKCU\Network\<letter>`
/// value `RemotePath` (never a path from the link), and disconnects each in `disconnect` only while it is connected
/// to that `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrivesChanged {
    pub id: u64,
    #[serde(default)]
    pub connect: Vec<String>,
    #[serde(default)]
    pub disconnect: Vec<DriveDisconnect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveDisconnect {
    pub letter: String,
    pub path: String,
}

/// `drives_result`: one entry per letter asked about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrivesResult {
    pub id: u64,
    #[serde(default)]
    pub results: Vec<DriveResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveResult {
    pub letter: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `set_default_printer`: only a printer already in the tray user's own list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDefaultPrinter {
    pub id: u64,
    pub printer: String,
}

/// `default_printer_result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultPrinterResult {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A drive letter as the link carries it: one of `D` to `Z`.
pub fn plausible_letter(l: &str) -> bool {
    matches!(l.as_bytes(), [b] if (b'D'..=b'Z').contains(&b.to_ascii_uppercase()))
}

/// A question about the tray user's own printers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrintersRequest {
    pub id: u64,
    pub request: PrintersOp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrintersOp {
    /// The user's printer connections and their default printer: [`ListResult`].
    List,
    /// The queue of one of them: [`JobsResult`].
    Jobs { printer: String },
    /// Cancel, pause, resume, or restart one job, if it is still the job the technician saw: `{}`, or with
    /// [`AnswerStatus::Stale`] the job as it is now (or `{ "id", "exists": false }`).
    JobControl {
        printer: String,
        job_id: u32,
        action: JobAction,
        #[serde(default)]
        expect: JobExpect,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerStatus {
    Ok,
    /// The job is not what the technician saw: nothing was changed.
    Stale,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrintersAnswer {
    pub id: u64,
    pub status: AnswerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub result: Value,
}

impl PrintersAnswer {
    pub fn ok(id: u64, result: Value) -> PrintersAnswer {
        PrintersAnswer {
            id,
            status: AnswerStatus::Ok,
            error: None,
            result,
        }
    }

    pub fn failed(id: u64, error: impl Into<String>) -> PrintersAnswer {
        PrintersAnswer {
            id,
            status: AnswerStatus::Failed,
            error: Some(error.into()),
            result: Value::Null,
        }
    }
}

/// One of the user's printer connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPrinter {
    /// `\\server\printer`.
    pub name: String,
    /// `\\server`.
    #[serde(default)]
    pub server: String,
    pub status: Vec<String>,
    pub jobs: u32,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub comment: String,
}

/// The answer to [`PrintersOp::List`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResult {
    pub printers: Vec<UserPrinter>,
    /// The user's default printer, which may also be one of the computer's.
    #[serde(default)]
    pub default: Option<String>,
}

/// The answer to [`PrintersOp::Jobs`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsResult {
    pub jobs: Vec<Job>,
}

/// `S-1-...`: what a SID looks like in text. Used to check a SID the server names before it is looked up.
pub fn plausible_sid(s: &str) -> bool {
    s.len() <= 184
        && s.starts_with("S-1-")
        && s[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn one_line(s: &str, max: usize) -> String {
    clean_text(s, max, false).trim().to_string()
}

/// A printer from a tray's list, cleaned; `None` when its name could not be a printer's.
pub fn clean_printer(p: UserPrinter) -> Option<UserPrinter> {
    if !plausible_printer_name(&p.name) || p.name != one_line(&p.name, 260) {
        return None;
    }
    let mut status: Vec<String> = p
        .status
        .into_iter()
        .filter(|w| is_printer_status_word(w))
        .take(32)
        .collect();
    status.dedup();
    if status.is_empty() {
        status.push("unknown".to_string());
    }
    Some(UserPrinter {
        name: p.name,
        server: one_line(&p.server, 260),
        status,
        jobs: p.jobs.min(100_000),
        driver: one_line(&p.driver, 260),
        port: one_line(&p.port, 260),
        location: one_line(&p.location, 260),
        comment: one_line(&p.comment, 512),
    })
}

/// A tray's printer list, cleaned: bad entries and repeated names left out, at most [`MAX_USER_PRINTERS`].
pub fn clean_list(r: ListResult) -> ListResult {
    let mut printers: Vec<UserPrinter> = Vec::new();
    for p in r.printers.into_iter().filter_map(clean_printer) {
        if printers.len() >= MAX_USER_PRINTERS {
            break;
        }
        if !printers.iter().any(|q| q.name.eq_ignore_ascii_case(&p.name)) {
            printers.push(p);
        }
    }
    ListResult {
        printers,
        default: r
            .default
            .filter(|d| plausible_printer_name(d) && *d == one_line(d, 260)),
    }
}

/// A job from a tray, cleaned.
pub fn clean_job(j: Job) -> Job {
    let mut status: Vec<String> = j
        .status
        .into_iter()
        .filter(|w| is_job_status_word(w))
        .take(16)
        .collect();
    status.dedup();
    if status.is_empty() {
        status.push("waiting".to_string());
    }
    Job {
        id: j.id,
        document: one_line(&j.document, 512),
        owner: one_line(&j.owner, 256),
        pages: j.pages,
        pages_printed: j.pages_printed,
        size: j.size,
        submitted: j
            .submitted
            .filter(|s| crate::timefmt::parse_rfc3339(s).is_some() && s.len() <= 40),
        status,
        status_text: j.status_text.map(|s| one_line(&s, 256)).filter(|s| !s.is_empty()),
        position: j.position,
    }
}

/// A tray's queue, cleaned: at most [`crate::spooler::MAX_JOBS`] jobs.
pub fn clean_jobs(r: JobsResult) -> JobsResult {
    JobsResult {
        jobs: r
            .jobs
            .into_iter()
            .take(crate::spooler::MAX_JOBS as usize)
            .map(clean_job)
            .collect(),
    }
}

/// An `error` from a tray, cleaned.
pub fn clean_error(e: Option<String>) -> Option<String> {
    e.map(|e| one_line(&e, MAX_ERROR_CHARS)).filter(|e| !e.is_empty())
}

// ------------------------------------------------------------------ frames

/// `msg` as one frame: the length, then the JSON.
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(msg).map_err(|e| format!("could not encode a tray link frame: {e}"))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(format!("a tray link frame of {} bytes is over the limit", body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// The length a frame header announces, when it is within the limit.
pub fn body_len(header: [u8; 4]) -> Result<usize, String> {
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("a tray link frame announces {len} bytes"));
    }
    Ok(len)
}

pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("could not read a tray link frame: {e}"))
}

/// Reads one frame's body from a blocking stream.
pub fn read_frame(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header)?;
    let len = body_len(header).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(body)
}

/// Writes one message as a frame to a blocking stream.
pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> std::io::Result<()> {
    let bytes = encode(msg).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    w.write_all(&bytes)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn messages_read_as_documented() {
        let hello: TrayToAgent =
            decode(br#"{"type":"hello","version":"0.1.32","features":["printers"]}"#).expect("hello");
        assert_eq!(
            hello,
            TrayToAgent::Hello {
                version: "0.1.32".into(),
                features: vec!["printers".into()]
            }
        );
        let req = AgentToTray::PrintersRequest(PrintersRequest {
            id: 7,
            request: PrintersOp::JobControl {
                printer: r"\\print01\Front desk".into(),
                job_id: 12,
                action: JobAction::Cancel,
                expect: JobExpect {
                    document: Some("Invoice.pdf".into()),
                    submitted: None,
                },
            },
        });
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            json!({ "type": "printers_request", "id": 7, "request": {
                "op": "job_control", "printer": r"\\print01\Front desk", "job_id": 12, "action": "cancel",
                "expect": { "document": "Invoice.pdf" } } })
        );
        let list = AgentToTray::PrintersRequest(PrintersRequest {
            id: 8,
            request: PrintersOp::List,
        });
        assert_eq!(
            serde_json::to_value(&list).unwrap(),
            json!({ "type": "printers_request", "id": 8, "request": { "op": "list" } })
        );
        let answer: TrayToAgent =
            decode(br#"{"type":"printers_answer","id":8,"status":"ok","result":{"printers":[],"default":null}}"#)
                .expect("answer");
        match answer {
            TrayToAgent::PrintersAnswer(a) => {
                assert_eq!((a.id, a.status), (8, AnswerStatus::Ok));
                let r: ListResult = serde_json::from_value(a.result).unwrap();
                assert!(r.printers.is_empty() && r.default.is_none());
            }
            other => panic!("{other:?}"),
        }
        assert!(decode::<TrayToAgent>(br#"{"type":"printers_answer","id":1,"status":"maybe"}"#).is_err());
        assert!(decode::<AgentToTray>(br#"{"type":"printers_request","id":1,"request":{"op":"format_c"}}"#).is_err());
    }

    #[test]
    fn frames_round_trip_and_oversized_ones_are_refused() {
        let msg = TrayToAgent::Hello {
            version: "0.1.32".into(),
            features: vec![],
        };
        let bytes = encode(&msg).unwrap();
        let mut cursor = std::io::Cursor::new(bytes.clone());
        let body = read_frame(&mut cursor).unwrap();
        assert_eq!(decode::<TrayToAgent>(&body).unwrap(), msg);
        let mut written = Vec::new();
        write_frame(&mut written, &msg).unwrap();
        assert_eq!(written, bytes);

        assert!(body_len(0u32.to_le_bytes()).is_err());
        assert!(body_len(((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()).is_err());
        assert_eq!(
            body_len((MAX_FRAME_BYTES as u32).to_le_bytes()).unwrap(),
            MAX_FRAME_BYTES
        );
        let mut huge = std::io::Cursor::new(u32::MAX.to_le_bytes().to_vec());
        assert!(read_frame(&mut huge).is_err());
        let big = TrayToAgent::Hello {
            version: "x".repeat(MAX_FRAME_BYTES),
            features: vec![],
        };
        assert!(encode(&big).is_err());
    }

    #[test]
    fn sids_are_checked_before_use() {
        assert!(plausible_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(plausible_sid("S-1-5-18"));
        for bad in [
            "",
            "S-1-",
            "S-1-5-",
            "S-1-5-x",
            r"S-1-5-21\..\x",
            "s-1-5-18",
            "S-1-5--18",
        ] {
            assert!(!plausible_sid(bad), "{bad:?}");
        }
        assert!(!plausible_sid(&format!("S-1-5-{}", "1".repeat(200))));
    }

    fn printer(name: &str) -> UserPrinter {
        UserPrinter {
            name: name.into(),
            server: r"\\print01".into(),
            status: vec!["ready".into()],
            jobs: 1,
            driver: "Driver".into(),
            port: "Port".into(),
            location: String::new(),
            comment: String::new(),
        }
    }

    #[test]
    fn what_a_tray_sends_is_cleaned_and_bounded() {
        let mut list = ListResult {
            printers: vec![
                printer(r"\\print01\Front desk"),
                printer(r"\\PRINT01\front desk"),
                printer(r"\\print01\a,XcvPort x"),
                printer("line\nbreak"),
                UserPrinter {
                    status: vec!["printing".into(), "on fire".into(), "printing".into()],
                    driver: format!("evil\u{202E}{}", "d".repeat(600)),
                    ..printer(r"\\print01\Back office")
                },
                UserPrinter {
                    status: vec!["nonsense".into()],
                    ..printer(r"\\print01\Lab")
                },
            ],
            default: Some(r"\\print01\Front desk".into()),
        };
        for i in 0..300 {
            list.printers.push(printer(&format!(r"\\print01\P{i}")));
        }
        let clean = clean_list(list);
        assert_eq!(clean.printers.len(), MAX_USER_PRINTERS);
        assert_eq!(clean.printers[0].name, r"\\print01\Front desk");
        assert_eq!(clean.printers[1].name, r"\\print01\Back office");
        assert_eq!(clean.printers[1].status, vec!["printing"]);
        assert!(!clean.printers[1].driver.contains('\u{202E}'));
        assert_eq!(clean.printers[1].driver.chars().count(), 260);
        assert_eq!(clean.printers[2].status, vec!["unknown"]);
        assert_eq!(clean.default.as_deref(), Some(r"\\print01\Front desk"));
        assert!(clean_list(ListResult {
            printers: vec![],
            default: Some("a,Job 5".into())
        })
        .default
        .is_none());

        let job = clean_job(Job {
            id: 3,
            document: "Q4\r\nreport".into(),
            owner: "o".repeat(400),
            pages: 2,
            pages_printed: 1,
            size: 10,
            submitted: Some("yesterday".into()),
            status: vec!["bogus".into()],
            status_text: Some(" ".into()),
            position: 1,
        });
        assert_eq!(job.document, "Q4 report");
        assert_eq!(job.owner.len(), 256);
        assert!(job.submitted.is_none() && job.status_text.is_none());
        assert_eq!(job.status, vec!["waiting"]);
        let many = JobsResult {
            jobs: (0..600).map(|i| Job { id: i, ..job.clone() }).collect(),
        };
        assert_eq!(clean_jobs(many).jobs.len(), crate::spooler::MAX_JOBS as usize);
        assert_eq!(clean_error(Some("a\nb".into())).as_deref(), Some("a b"));
        assert!(clean_error(Some("  ".into())).is_none());
    }
}
