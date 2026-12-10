//! Reading what the prompt shows (D28, contract section 11.3). WS5b.
//!
//! The broker starts its observer (`itkj-jit-broker.exe observe`, see `crate::observer`) in the requester's session,
//! on the prompt's desktop, for one reading. The observer reports the prompt's text blocks and revealed lines exactly
//! as UI Automation returned them (UTF-16 converted strictly, nothing cut); [`prompt_of`] finds the fields by structure
//! (known layouts only, H22) and the kind by a positive reading only (N10), and keeps every text exactly as read.
//!
//! The evidence class is decided in one place, WS4's `evidence::observed::read_native_prompt`: [`assess`] hands it
//! the reading exactly as read and nothing else. **A native prompt is `displayed` or `unidentified`, never
//! `identified`** (gate review, rerun ruling): the location line is the requesting program's own command line, which a
//! standard user's program can point at a file Windows does not start (rerun R2). When every check passes for the
//! file it names, the class is `displayed` with `location_from_requester`. That file is examined and held, and its
//! evidence goes with the request; the first-process comparison (section 11.5) is what catches a program that named
//! one file and started another.
//!
//! The requester's token (contract item 87, the coordinator's decision on WS5b review B3). `read_native_prompt` checks
//! that the path means the same file for the requester, by a token and its logon ID. The process that asked for
//! elevation cannot be named from the prompt (only `consent.exe`'s request block says which it is, and reading that is
//! out of bounds: plan 4.2, rerun ruling item 6), so the broker passes the prompt session's user token
//! (`WTSQueryUserToken`) with that token's own logon ID, as section 11.3 step 3 says: "the prompt's session user". The
//! location is then checked as the session user. What that cannot prove is round 4's N1: a user can open a second
//! logon session of their own with its own drive letters. Nothing decides on the path since the rerun ruling (the
//! class stays `displayed`), and the first-process comparison is the check on what runs. Without a session user the
//! token is `None`, and a path the broker opened is `displayed` / `file_unreadable`, with its evidence.

use std::sync::Arc;
use std::time::Duration;

use kajigger_jit_common::states::{ClassReason, EvidenceClass, PromptKind};

use crate::evidence::observed::{self as observed_evidence, Examined, RequesterToken};
use crate::observer::{self, RawReading};
use crate::wire::v2::Observation;
use crate::wire::Evidence;

/// How long one reading may take, the observer's start included (the prompt lives about two minutes).
pub const OBSERVER_TIMEOUT: Duration = Duration::from_secs(6);

/// The observer may open "Show more details" (U4, H21) only where the capability matrix certifies the opening (rerun
/// R6 and its other conditions), read per attempt.
pub fn may_open_details() -> bool {
    crate::broker::caps::may_open_details()
}

/// How long the scan of the examined file may take beside the prompt (the tile says "Checking" meanwhile; a prompt
/// lives about two minutes).
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(15);

/// What the prompt showed, exactly as read: the fields of WS4's `evidence::observed::RawReading`, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub read_at: String,
    /// The reading matched a layout the observer knows (H22). Without it no field below is set.
    pub layout_known: bool,
    pub kind: PromptKind,
    pub program_name: Option<String>,
    pub publisher: Option<String>,
    /// From the prompt's structure, never from its English wording. No structural marker of a verified publisher is
    /// known yet, so it is `None`, and a signed program's publisher reads as inconsistent until the lab finds one.
    pub publisher_verified: Option<bool>,
    pub origin: Option<String>,
    /// The program location line (the path, quoted when the prompt quotes it, and the command line after it), or an
    /// installer package's path.
    pub details_line: Option<String>,
    pub details_opened: bool,
    pub clsid: Option<String>,
}

/// Starts the observer for one reading of the prompt that host `host_pid` shows in `window`, in `session_id`. `None`
/// when it could not read (logged; the prompt is then `unidentified`).
#[cfg(windows)]
pub fn read(
    broker_exe: &std::path::Path,
    session_id: u32,
    host_pid: u32,
    window: u64,
    open_details: bool,
    limit: Duration,
) -> Option<RawReading> {
    match observer::launch::run(broker_exe, session_id, host_pid, window, open_details, limit) {
        // What became of the details is said once, in the attempt's own line (`evaluated_line`).
        Ok(r) if r.read => Some(r),
        Ok(r) => {
            log::warn!(
                "the observer could not read the prompt: {}",
                r.error.as_deref().unwrap_or("no reason given")
            );
            None
        }
        Err(e) => {
            log::warn!("the observer did not run: {e}");
            None
        }
    }
}

#[cfg(not(windows))]
pub fn read(
    _broker_exe: &std::path::Path,
    _session_id: u32,
    _host_pid: u32,
    _window: u64,
    _open_details: bool,
    _limit: Duration,
) -> Option<RawReading> {
    None
}

/// What became of the prompt's details on one reading, for the attempt's log line (lab 0.1.29): opened, after how many
/// readings of the guard, or why not, with what the guard saw. `asked`: the observer was allowed to open them.
pub fn details_said(raw: Option<&RawReading>, asked: bool) -> String {
    match raw {
        None => "not read: the observer could not read the prompt".into(),
        Some(r) if r.details_opened => match &r.guard_passed {
            Some(after) => format!("opened after {after}"),
            None => "opened".into(),
        },
        Some(r) => match &r.not_opened {
            Some(why) => format!("not opened: {why}"),
            None if !asked => "not opened: this configuration does not certify the opening".into(),
            None => "not needed: the prompt showed the location".into(),
        },
    }
}

/// One line per prompt the broker read (lab 0.1.29, Fable's ND-N1): from the device's own log, how the prompt was
/// identified and what the tile does about it. No name, path or command line: those are the requester's.
pub fn evaluated_line(
    attempt_id: &str,
    kind: PromptKind,
    class: EvidenceClass,
    reason: ClassReason,
    details: &str,
    file_held: bool,
    show: &str,
) -> String {
    format!(
        "native attempt {attempt_id}: kind {}, class {}, reason {}; details {details}; file {}; the tile shows {show}",
        wire_name(kind),
        wire_name(class),
        wire_name(reason),
        if file_held { "held" } else { "not held" },
    )
}

/// A value's name on the wire (`snake_case`).
fn wire_name(v: impl serde::Serialize) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "?".into(),
    }
}

/// The prompt's fields from a reading. `None` when nothing was read.
pub fn prompt_of(raw: &RawReading, read_at: String) -> Option<Prompt> {
    if !raw.read {
        return None;
    }
    // A damaged reading (a text not valid UTF-16, or too long to read whole) is an unknown layout: no field is set.
    let p = if raw.damaged {
        observer::Parsed::default()
    } else {
        observer::parse(raw)
    };
    let kind = observer::kind_of(&p);
    Some(Prompt {
        read_at,
        layout_known: p.known_layout,
        kind,
        program_name: p.program_name,
        publisher: p.publisher,
        publisher_verified: None,
        origin: p.origin,
        details_line: p.location.or(p.package),
        details_opened: raw.details_opened,
        clsid: p.clsid,
    })
}

/// What the broker made of a reading: the cleaned observation for storing and showing, the class and its reason
/// (never null on the wire), the evidence of the file the broker opened (whatever the class, N2), and that file, held
/// against writing and deleting until the first process is compared with it or the lease closes.
#[derive(Debug)]
pub struct Assessed {
    pub observation: Observation,
    pub class: EvidenceClass,
    pub reason: ClassReason,
    pub evidence: Option<Evidence>,
    pub examined: Option<Arc<Examined>>,
}

/// The prompt session's user token and that token's own logon ID (`0x` and 16 hex digits), for the same-file check
/// (contract item 87). `None` when nobody is signed in to the session or the token cannot be had (only LocalSystem
/// can ask for it).
pub fn session_user(session_id: u32) -> Option<(crate::sys::Handle, String)> {
    let token = crate::sys::sessions::user_token(session_id)
        .map_err(|e| log::info!("session {session_id}'s user token cannot be had: {e}"))
        .ok()?;
    let logon = crate::sys::token::token_logon_id(token.raw()).ok()?;
    Some((token, format!("0x{logon:016x}")))
}

/// Classes a reading through `evidence::observed::read_native_prompt`, the only place that decides it. A prompt that
/// could not be read goes in as an unknown layout (`unidentified` / `layout_unknown`). The examined file is scanned
/// here, within [`SCAN_TIMEOUT`], so the request carries the result (`scan` stays as the scanner left it on a
/// timeout).
pub fn assess(prompt: Option<&Prompt>, read_at: &str, requester: Option<RequesterToken>) -> Assessed {
    let unread = Prompt {
        read_at: read_at.to_string(),
        layout_known: false,
        kind: PromptKind::Unknown,
        program_name: None,
        publisher: None,
        publisher_verified: None,
        origin: None,
        details_line: None,
        details_opened: false,
        clsid: None,
    };
    let p = prompt.unwrap_or(&unread);
    let raw = observed_evidence::RawReading {
        read_at: p.read_at.clone(),
        reader: "uia",
        layout_known: p.layout_known,
        kind: p.kind,
        program_name: p.program_name.as_deref(),
        publisher: p.publisher.as_deref(),
        publisher_verified: p.publisher_verified,
        origin: p.origin.as_deref(),
        details_line: p.details_line.as_deref(),
        details_opened: p.details_opened,
        clsid: p.clsid.as_deref(),
    };
    // The session user's token: see the module documentation.
    let reading = observed_evidence::read_native_prompt(&raw, requester);
    if let Some(why) = reading.not_examined() {
        log::info!("the file the native prompt names was not examined: {why:?}");
    }
    let (observation, class, reason) = (reading.observation.clone(), reading.class, reading.reason);
    let examined = reading.into_examined().map(|mut e| {
        e.scan(SCAN_TIMEOUT);
        e
    });
    Assessed {
        observation,
        class,
        reason,
        evidence: examined.as_ref().map(|e| e.evidence().clone()),
        examined: examined.map(Arc::new),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "2026-12-08T10:00:00Z";

    fn raw(blocks: &[&str], details: &[&str]) -> RawReading {
        RawReading {
            read: true,
            anchor: true,
            blocks: blocks.iter().map(|s| s.to_string()).collect(),
            details: details.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn assessed(blocks: &[&str], details: &[&str]) -> Assessed {
        let prompt = prompt_of(&raw(blocks, details), AT.into());
        assess(prompt.as_ref(), AT, None)
    }

    /// Lab 0.1.29: each prompt says, in one line, how it was identified and what became of its details.
    #[test]
    fn each_prompt_says_how_it_was_identified() {
        assert_eq!(
            details_said(None, true),
            "not read: the observer could not read the prompt"
        );
        let mut r = raw(&["Q?"], &[]);
        assert_eq!(
            details_said(Some(&r), false),
            "not opened: this configuration does not certify the opening"
        );
        assert_eq!(
            details_said(Some(&r), true),
            "not needed: the prompt showed the location"
        );
        r.not_opened = Some("our tile is not the selected credential (list: 2 items)".into());
        assert_eq!(
            details_said(Some(&r), true),
            "not opened: our tile is not the selected credential (list: 2 items)"
        );
        r.not_opened = None;
        r.details_opened = true;
        r.guard_passed = Some("3 reading(s) of the guard, 420 ms after the observer started".into());
        assert_eq!(
            details_said(Some(&r), true),
            "opened after 3 reading(s) of the guard, 420 ms after the observer started"
        );
        let line = evaluated_line(
            "a1",
            PromptKind::Unknown,
            EvidenceClass::Displayed,
            ClassReason::PathNotShown,
            "not opened: x",
            false,
            "AskReason",
        );
        assert_eq!(
            line,
            concat!(
                "native attempt a1: kind unknown, class displayed, reason path_not_shown; details not opened: x; ",
                "file not held; the tile shows AskReason"
            )
        );
    }

    #[test]
    fn nothing_read_is_unidentified() {
        assert!(prompt_of(&RawReading::default(), AT.into()).is_none());
        let a = assess(None, AT, None);
        assert_eq!(
            (a.class, a.reason),
            (EvidenceClass::Unidentified, ClassReason::LayoutUnknown)
        );
        assert_eq!(a.observation.kind, PromptKind::Unknown);
        assert!(a.evidence.is_none() && a.examined.is_none());
    }

    #[test]
    fn an_unknown_or_damaged_layout_is_unidentified_and_shows_nothing() {
        let a = assessed(&["Q?", "a.exe"], &[]);
        assert_eq!(
            (a.class, a.reason),
            (EvidenceClass::Unidentified, ClassReason::LayoutUnknown)
        );
        assert_eq!(a.observation.program_name, None);
        assert_eq!(a.observation.kind, PromptKind::Unknown);

        // A text that was not valid UTF-16 or too long (WS4 N3).
        let mut r = raw(&["Q?", "Name", "Publisher: X"], &[]);
        r.damaged = true;
        let prompt = prompt_of(&r, AT.into()).expect("read");
        assert!(!prompt.layout_known);
        let a = assess(Some(&prompt), AT, None);
        assert_eq!(
            (a.class, a.reason),
            (EvidenceClass::Unidentified, ClassReason::LayoutUnknown)
        );
    }

    #[test]
    fn a_native_prompt_is_never_identified() {
        for (blocks, details) in [
            (
                &["Q?", "Program", "Verified publisher: Microsoft Windows"][..],
                &["Program location: \"C:\\itkj-test-missing\\a.exe\" /x"][..],
            ),
            (
                &[
                    "Q?",
                    "proto-target.exe",
                    "Publisher: Unknown",
                    "File origin: Hard drive",
                ][..],
                &[][..],
            ),
            (
                &["Q?", "File Operation", "Verified publisher: Microsoft Windows"][..],
                &["CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}"][..],
            ),
            (
                &["Q?", "C:\\itkj-test-missing\\a.msi", "Publisher: Unknown"][..],
                &["Program location: Install\n1.0\nLab\nEnglish\nC:\\itkj-test-missing\\a.msi"][..],
            ),
        ] {
            let a = assessed(blocks, details);
            assert_ne!(a.class, EvidenceClass::Identified, "{blocks:?} {details:?}");
            assert!(a.examined.is_none(), "no file exists to examine");
        }
    }

    #[test]
    fn the_fields_and_kind_come_from_the_layout() {
        let prompt = prompt_of(
            &raw(
                &[
                    "Q?",
                    "Microsoft Management Console",
                    "Verified publisher: Microsoft Windows",
                ],
                &["Program location: \"C:\\Windows\\System32\\mmc.exe\" services.msc"],
            ),
            AT.into(),
        )
        .expect("read");
        assert!(prompt.layout_known);
        assert_eq!(prompt.kind, PromptKind::Program);
        assert_eq!(prompt.program_name.as_deref(), Some("Microsoft Management Console"));
        assert_eq!(prompt.publisher.as_deref(), Some("Microsoft Windows"));
        assert_eq!(prompt.publisher_verified, None);
        assert_eq!(
            prompt.details_line.as_deref(),
            Some("\"C:\\Windows\\System32\\mmc.exe\" services.msc")
        );

        let com = prompt_of(
            &raw(
                &["Q?", "File Operation", "Verified publisher: Microsoft Windows"],
                &["CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}"],
            ),
            AT.into(),
        )
        .expect("read");
        assert_eq!(com.kind, PromptKind::ComClass);
        assert_eq!(com.clsid.as_deref(), Some("{3AD05575-8857-4850-9277-11B85BDB8E09}"));

        let msi = prompt_of(
            &raw(
                &["Q?", "C:\\pkg\\a.msi", "Publisher: Unknown"],
                &["Program location: Install\n1.0\nLab\nEnglish\nC:\\pkg\\a.msi"],
            ),
            AT.into(),
        )
        .expect("read");
        assert_eq!(msi.kind, PromptKind::InstallerPackage);
        assert_eq!(msi.details_line.as_deref(), Some("C:\\pkg\\a.msi"));
    }

    #[test]
    fn hostile_text_is_kept_raw_for_the_evidence_and_cleaned_for_showing() {
        let name = "a\u{202E}gpj.exe\u{0007}";
        let line = "\"C:\\itkj-test-missing\\a\u{200B}.exe\" /x";
        let prompt = prompt_of(
            &raw(&["Q?", name, "Publisher: X"], &[&format!("Program location: {line}")]),
            AT.into(),
        )
        .expect("read");
        // What the evidence step gets is exactly as read.
        assert_eq!(prompt.program_name.as_deref(), Some(name));
        assert_eq!(prompt.details_line.as_deref(), Some(line));
        // What is stored and shown has no direction or control characters.
        let a = assess(Some(&prompt), AT, None);
        let shown = a.observation.program_name.unwrap_or_default();
        assert!(!shown.contains('\u{202E}') && !shown.contains('\u{0007}'), "{shown:?}");
        assert_ne!(a.class, EvidenceClass::Identified);
    }
}
