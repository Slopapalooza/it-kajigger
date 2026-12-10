//! Evidence for the file a native prompt names (D28, contract section 11.3, gate review H22 to H25).
//!
//! One public way in: [`read_native_prompt`]. The observer (WS5b) hands it what the prompt showed exactly as read,
//! never cleaned, trimmed, or cut ([`RawReading`]). It takes the details line apart into the program path and the
//! command line without guessing, opens that path as read (never a cleaned copy of it), examines the file with a
//! handle that denies writing and deleting, decides the evidence class, and returns the cleaned copies for storing and
//! showing ([`NativeReading::observation`]) beside the class and the evidence. Cleaning applies only to what is
//! stored and shown; a reading that cleaning would change never passes (security review F1).
//!
//! **A prompt whose details were not read is `unidentified` / `details_not_read`** (contract item 107): with no
//! location line, package path or class ID read, its kind, location and command line are unknown and no file is
//! examined, so it is never `displayed`. Its name, publisher, marker and origin are kept as read.
//!
//! **A native prompt is `displayed` or `unidentified`, never `identified`** (gate review, rerun ruling). The prompt's
//! location line is the requesting program's own command line, and a standard user's program can make it name a file
//! Windows does not start (rerun R2, `docs/research/native-uac-prototype.md`). So when every check passes, the class
//! is `displayed` with the reason `location_from_requester`: the file the line names passed, and nothing shows that
//! Windows starts it. The reason is never `None`.
//!
//! Nothing here stages a copy: the broker examines the file the prompt names, in place, and keeps it held so that the
//! first process can be compared with it (section 11.5); that comparison is what catches a program that named one
//! file and started another. The location is judged as D6 judges it for a managed launch (`location.protected`), and
//! `location.owner_allowance` says whether that rests on the file's own trusted owner. Passing needs `protected`
//! true and `owner_allowance` false (gate review H23, security review round 2 N6); anything else is
//! `location_user_writable`. Whenever the broker opened the file, the request carries its evidence, whatever the
//! class ([`NativeReading::evidence`], N2), with `owner_allowance` always written (N14).
#![allow(dead_code)] // The native route (WS5b) calls into this module; see the WS4 hand-over.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use kajigger_jit_common::states::{ClassReason, EvidenceClass, ObservationLevel, PromptKind};
use unicode_general_category::{get_general_category, GeneralCategory};
use windows_sys::Win32::Foundation::HANDLE;

use super::win::{self, ChainError, NoWaitOpen};
use super::{
    arguments_evidence, authenticode, file_id_wire, parse, posture, scan_bound, signer, FileIdentity, FileType,
    OPEN_PATIENCE,
};
use crate::util::{clean_text, clean_text_max, hex, rfc3339};
use crate::wire::v2::Observation;
use crate::wire::{scan_result, Evidence, Location, OriginEvidence, ScanEvidence, VersionEvidence};

/// How long a command line reading may be (path and arguments, in characters) before it counts as cut, on a row that
/// does not certify long command lines (matrix section 2, security review round 2 N7).
pub const UNCERTIFIED_READING_MAX: usize = 256;

/// `location.reasons`: the file has other names that are not all administrators' alone.
const REASON_OTHER_NAMES: &str = "unprotected_hard_link";

/// The longest command line the parser takes, in UTF-16 units (Windows' own limit).
const MAX_COMMAND_LINE: usize = 32_767;

// ------------------------------------------------------------------ the entry point

/// What the observer read from a native prompt, exactly as read: no character removed, nothing trimmed or cut. Every
/// text is untrusted.
#[derive(Debug, Clone)]
pub struct RawReading<'a> {
    pub read_at: String,
    /// `uia`
    pub reader: &'a str,
    /// The observer knew the prompt's layout (H22). `false` makes the reading `unidentified` / `layout_unknown`.
    pub layout_known: bool,
    pub kind: PromptKind,
    pub program_name: Option<&'a str>,
    pub publisher: Option<&'a str>,
    /// From the prompt's automation state, never from its English wording (section 11.3).
    pub publisher_verified: Option<bool>,
    pub origin: Option<&'a str>,
    /// The program location line of "Show more details" (the program path, quoted when the prompt quotes it, and the
    /// command line after it), exactly as read. `None` when the prompt showed none.
    pub details_line: Option<&'a str>,
    /// The observer opened the prompt's own "Show more details" to read the line (U4, section 11.3).
    pub details_opened: bool,
    /// COM elevation only: the class ID the prompt shows.
    pub clsid: Option<&'a str>,
}

/// What [`read_native_prompt`] made of a reading.
#[derive(Debug)]
pub struct NativeReading {
    /// The cleaned copies, for storing and showing (`attempt.observation`). `arguments.exact` is the command line as
    /// read, never a cleaned one (H24 binds the exact command line); its `display` is cleaned.
    pub observation: Observation,
    /// `displayed` or `unidentified`; never `identified` (rerun ruling).
    pub class: EvidenceClass,
    /// Why (`native.class_reason`, never null): the first check that failed, or `location_from_requester` when all
    /// passed.
    pub reason: ClassReason,
    examined: Option<Result<Examined, NotExamined>>,
}

impl NativeReading {
    /// The evidence the request carries (contract 5.1, N2): the opened file's, whatever the class; `None` only when no
    /// file was opened. Its `location.owner_allowance` is always set (N14).
    pub fn evidence(&self) -> Option<Evidence> {
        self.examined().map(|e| e.evidence.clone())
    }

    /// The examined file, held against writing and deleting.
    pub fn examined(&self) -> Option<&Examined> {
        self.examined.as_ref().and_then(|r| r.as_ref().ok())
    }

    /// Why the path was not examined, for the log (never shown to the requester).
    pub fn not_examined(&self) -> Option<&NotExamined> {
        self.examined.as_ref().and_then(|r| r.as_ref().err())
    }

    /// The examined file, to keep until the first process is compared with it or the lease closes.
    pub fn into_examined(self) -> Option<Examined> {
        self.examined.and_then(Result::ok)
    }
}

/// Reads a native prompt (D28, section 11.3; security review F1, F3, F4, F5): the only way the native route turns
/// what a prompt showed into an evidence class.
///
/// - `raw` is what the observer read, exactly as read. The details line is taken apart here, and the path is opened
///   exactly as read; the observer never passes a cleaned or split copy.
/// - The class rules come from this device's certified matrix row (`broker::caps::class_rules`), read now.
/// - `requester` is the token of the process that asked for elevation, with the request's `requester.logon_id`. Before
///   `location_from_requester`, the token's logon session must be that logon ID, and the path, opened once more while
///   impersonating that token, must name the same file as the held handle: the same volume serial number, file ID,
///   size, and NT name. A drive letter resolves through the requester's own logon session first, where a standard user
///   can define names, and a user can have more than one logon session in a desktop session (F5, round 4 N1). The
///   reopen waits at most [`REOPEN_LIMIT`] (N7). Without a token, or on any difference or failure, the class is
///   `displayed` / `file_unreadable`.
///
/// The file is not scanned here (a scan can take minutes, a prompt lives about two): call [`Examined::scan`] beside
/// the prompt while the reading is held.
pub fn read_native_prompt(raw: &RawReading, requester: Option<RequesterToken>) -> NativeReading {
    read_with_rules(raw, crate::broker::caps::class_rules(), requester)
}

/// The process that asked for elevation (round 4, N1).
#[derive(Debug, Clone, Copy)]
pub struct RequesterToken<'a> {
    /// Its token, with at least `TOKEN_QUERY` and `TOKEN_DUPLICATE`. The broker duplicates it for the reopen and
    /// never keeps it.
    pub token: HANDLE,
    /// The request's `requester.logon_id` (`0x` and 16 hex digits).
    pub logon_id: &'a str,
}

/// How long the reopen as the requester may take (round 4, N7).
const REOPEN_LIMIT: Duration = Duration::from_secs(5);

/// Whether `path` names the examined file for the requester (F5, N1, N7).
fn same_for_requester(requester: &RequesterToken, path: &str, examined: &Examined) -> bool {
    let logon_matches = crate::sys::token::token_logon_id(requester.token)
        .is_ok_and(|id| format!("0x{id:016x}").eq_ignore_ascii_case(requester.logon_id));
    if !logon_matches {
        return false;
    }
    let Ok(seen) = win::seen_as_within(requester.token, requester.logon_id, path, REOPEN_LIMIT) else {
        return false;
    };
    seen.identity == examined.identity
        && seen.size == examined.evidence.size
        && win::nt_path(&examined.file).is_ok_and(|ours| ours.eq_ignore_ascii_case(&seen.nt_path))
}

fn read_with_rules(raw: &RawReading, rules: ClassRules, requester: Option<RequesterToken>) -> NativeReading {
    let assessed = assess(raw, rules, |path| {
        let examined = examine(path)?;
        let same_for_user = requester.is_some_and(|r| same_for_requester(&r, path, &examined));
        let facts = examined.facts(same_for_user);
        Ok((examined, facts))
    });
    let mut examined = assessed.examined;
    // The evidence carries the command line as read, the same as the observation (H24).
    if let (Some(Ok(e)), Some(arguments)) = (examined.as_mut(), assessed.observation.arguments.as_ref()) {
        e.evidence.arguments = arguments.clone();
    }
    NativeReading {
        observation: assessed.observation,
        class: assessed.class,
        reason: assessed.reason,
        examined,
    }
}

/// What the capability matrix row certifies for the class rules (`broker::caps::class_rules`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassRules {
    /// What the observer reads on this configuration (the report's `observation`). Anything above `displayed` needs
    /// `path` (security review F4).
    pub observation: ObservationLevel,
    /// The observer may open "Show more details" (all of its certification conditions are recorded).
    pub opening_certified: bool,
    /// Readings longer than [`UNCERTIFIED_READING_MAX`] were measured whole (check N7).
    pub long_command_lines: bool,
}

impl Default for ClassRules {
    /// Nothing certified.
    fn default() -> Self {
        ClassRules {
            observation: ObservationLevel::None,
            opening_certified: false,
            long_command_lines: false,
        }
    }
}

// ------------------------------------------------------------------ reading and classifying

/// Takes a command line as the prompt shows it apart into the program path and what follows (gate review H23): either
/// a quoted first token (`"C:\Program Files\App\app.exe" /quiet`), or a line that is one path with nothing after it.
/// No heuristic: an unquoted line is the path as a whole, so an unquoted line with arguments fails the path check
/// later. The command line is everything after the one space that follows the closing quote, kept as read (security
/// review F3: padding is not dropped, so it shows). `None` for an empty line, an unbalanced quote, a quote inside the
/// path, an empty quoted path, or text right after the closing quote without a space.
fn split_command_line(line: &str) -> Option<(&str, &str)> {
    if line.is_empty() || line.encode_utf16().count() > MAX_COMMAND_LINE {
        return None;
    }
    if let Some(rest) = line.strip_prefix('"') {
        let end = rest.find('"')?;
        let (path, after) = (&rest[..end], &rest[end + 1..]);
        if path.is_empty() || path.trim() != path {
            return None;
        }
        let arguments = match after.strip_prefix(' ') {
            Some(arguments) => arguments,
            None if after.is_empty() => "",
            None => return None,
        };
        return Some((path, arguments));
    }
    if line.contains('"') || line.trim() != line {
        return None;
    }
    Some((line, ""))
}

/// Characters that show as nothing, as a space that is not one, or change how the text around them shows: control
/// characters, line and paragraph separators, space look-alikes, direction marks and overrides, zero-width and other
/// format characters, the soft hyphen, fillers, blanks, variation selectors, tags, and the replacement character a
/// lossy conversion leaves. They have no place in text that passes (`location_from_requester`; security review F1, round 4 N3),
/// with one exception: ZWNJ inside a Persian word ([`plain_text`]).
fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00A0}'
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{1680}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{2000}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{205F}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3000}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFD}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Whether a character may stand in a path or command line that passes (round 4 N3, verification V1): an
/// allow-list by Unicode general category, because no deny-list of look-alikes is ever complete. Allowed: printable
/// ASCII and the space (U+0020); letters (`L*`), numbers (`N*`), punctuation (`P*`), and symbols (`S*`) of any script;
/// and the combining marks real names are written with (`Mn`, `Mc`; [`plain_text`] says where they may stand).
/// Refused: format characters (`Cf`, so ZWNJ too, which [`plain_text`] allows in one place), controls, every
/// separator but the plain space, enclosing marks, surrogates, private use, code points unassigned in the bundled
/// Unicode 16 table, the [`invisible`] list, and [`separator_look_alike`]. Anything refused makes the reading
/// `path_unparsed` or `command_line_incomplete`.
///
/// A look-alike that is allowed (a Cyrillic letter in a Latin name, say) is still opened exactly as read, so it names
/// its own file in its own folder, and the location check decides the class.
fn plain_char(c: char) -> bool {
    use GeneralCategory as G;
    if c == ' ' || c.is_ascii_graphic() {
        return true;
    }
    if c.is_ascii() || invisible(c) || separator_look_alike(c) {
        return false;
    }
    match get_general_category(c) {
        G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter => true,
        G::NonspacingMark | G::SpacingMark => true,
        G::DecimalNumber | G::LetterNumber | G::OtherNumber => true,
        G::ConnectorPunctuation
        | G::DashPunctuation
        | G::OpenPunctuation
        | G::ClosePunctuation
        | G::InitialPunctuation
        | G::FinalPunctuation
        | G::OtherPunctuation => true,
        G::MathSymbol | G::CurrencySymbol | G::ModifierSymbol | G::OtherSymbol => true,
        G::EnclosingMark
        | G::SpaceSeparator
        | G::LineSeparator
        | G::ParagraphSeparator
        | G::Control
        | G::Format
        | G::Surrogate
        | G::PrivateUse
        | G::Unassigned => false,
        // The enum is non-exhaustive: a category added later is refused until it is reviewed.
        _ => false,
    }
}

/// The plainest look-alikes of the characters that give a Windows path its shape (`\`, `/`, `:`), refused although
/// their categories are allowed: a name holding one reads as more folders, or as a drive, than it has. Not complete
/// and not the defense (the path is opened as read and the location check decides); it only keeps the most
/// misleading readings from passing.
fn separator_look_alike(c: char) -> bool {
    matches!(
        c,
        // Slashes and backslashes.
        '\u{0337}'
            | '\u{0338}'
            | '\u{2044}'
            | '\u{2215}'
            | '\u{2216}'
            | '\u{2571}'
            | '\u{2572}'
            | '\u{27CB}'
            | '\u{27CD}'
            | '\u{29F5}'
            | '\u{29F8}'
            | '\u{29F9}'
            | '\u{2F03}'
            | '\u{FE68}'
            | '\u{FF0F}'
            | '\u{FF3C}'
            // Colons.
            | '\u{02D0}'
            | '\u{02F8}'
            | '\u{0589}'
            | '\u{05C3}'
            | '\u{0703}'
            | '\u{0704}'
            | '\u{16EC}'
            | '\u{205A}'
            | '\u{2236}'
            | '\u{A789}'
            | '\u{FE13}'
            | '\u{FE55}'
            | '\u{FF1A}'
    )
}

/// ZERO WIDTH NON-JOINER. Persian writes it inside words (`می‌خواهم`, `نامه‌ها`), so a Persian file name holds it.
const ZWNJ: char = '\u{200C}';

/// The most combining marks one letter may carry. Real names need up to three (a Thai consonant with a vowel and a
/// tone mark, a decomposed Vietnamese letter); more is stacking that hides what is under it.
const MAX_MARKS: usize = 4;

/// Whether text is made of [`plain_char`] characters, placed the way real names place them (verification V1):
/// - a combining mark (`Mn`, `Mc`) follows a letter or another mark, at most [`MAX_MARKS`] of them on one letter, so
///   a decomposed (NFD) name is plain and a mark on a space, a digit, or a backslash is not;
/// - ZWNJ (U+200C) stands only between a Persian or Arabic letter that joins the letter after it
///   ([`joins_forward`]) and another Arabic-script letter. There it shows as the break in joining it is written for,
///   so two names that differ by it look different. Anywhere else it shows as nothing and is refused, as every other
///   format character is (Indic names that use it are `path_unparsed` or `command_line_incomplete`).
fn plain_text(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    let mut previous: Option<char> = None;
    let mut marks = 0usize;
    let mut on_letter = false;
    while let Some(c) = chars.next() {
        if c == ZWNJ {
            let after = chars.peek().copied();
            if !(previous.is_some_and(joins_forward) && after.is_some_and(arabic_letter)) {
                return false;
            }
            on_letter = false;
            marks = 0;
        } else if !plain_char(c) {
            return false;
        } else if matches!(
            get_general_category(c),
            GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark
        ) {
            marks += 1;
            if !on_letter || marks > MAX_MARKS {
                return false;
            }
        } else {
            on_letter = is_letter(c);
            marks = 0;
        }
        previous = Some(c);
    }
    true
}

fn is_letter(c: char) -> bool {
    use GeneralCategory as G;
    matches!(
        get_general_category(c),
        G::UppercaseLetter | G::LowercaseLetter | G::TitlecaseLetter | G::ModifierLetter | G::OtherLetter
    )
}

/// An Arabic-script letter in the Arabic block (U+0600 to U+06FF).
fn arabic_letter(c: char) -> bool {
    ('\u{0620}'..='\u{06FF}').contains(&c) && is_letter(c)
}

/// The Persian and Arabic letters that join the letter after them (dual-joining), where a ZWNJ after them is seen.
/// An allow-list: after a letter that never joins forward (alef, dal, reh, waw, ...) a ZWNJ changes nothing on
/// screen, so it is refused there.
fn joins_forward(c: char) -> bool {
    matches!(
        c,
        '\u{0626}'
            | '\u{0628}'
            | '\u{062A}'..='\u{062E}'
            | '\u{0633}'..='\u{063A}'
            | '\u{0641}'..='\u{0647}'
            | '\u{0649}'
            | '\u{064A}'
            | '\u{067E}'
            | '\u{0686}'
            | '\u{06A9}'
            | '\u{06AF}'
            | '\u{06CC}'
    )
}

/// Text that cleaning leaves as it is (nothing removed, trimmed, or cut at `max`) and that is [`plain_text`].
fn plain_as_read(text: &str, max: usize) -> bool {
    clean_text_max(text, max) == text && plain_text(text)
}

/// Whether text read from the prompt is the same once cleaned (nothing removed, trimmed, or cut at `max`) and holds
/// no invisible character.
fn clean_as_read(text: &str, max: usize) -> bool {
    clean_text_max(text, max) == text && !text.chars().any(invisible)
}

/// Whether an observation holds anything usable: a name, publisher, path, or class ID that is not empty (security
/// review F9: the kind alone is not something displayed).
/// Whether the broker read a details line from the prompt (contract item 107): the program location line, an installer
/// package's path, or a COM elevation's class ID, the lines "Show more details" reveals, whether the observer opened
/// them or the prompt already showed them.
fn details_read(raw: &RawReading) -> bool {
    raw.details_line.is_some_and(|l| !l.is_empty()) || raw.clsid.is_some_and(|c| !c.is_empty())
}

fn usable(observation: &Observation) -> bool {
    let some = |s: &Option<String>| s.as_deref().is_some_and(|s| !s.is_empty());
    some(&observation.program_name)
        || some(&observation.publisher)
        || some(&observation.path)
        || some(&observation.clsid)
}

/// What [`classify`] needs from an examined file.
#[derive(Debug, Clone)]
struct ExaminedFacts {
    /// The path that was examined, as read.
    path: String,
    file_type: FileType,
    /// `location.protected` true and `location.owner_allowance` false: nobody but SYSTEM, Administrators, or
    /// TrustedInstaller can change the file or a folder above it, on a disk that runs programs in place.
    protected: bool,
    /// The same path names the same file for the prompt's session user (F5).
    same_for_user: bool,
    /// The broker's signature state for it.
    state: String,
    /// The signer's subject name.
    subject: Option<String>,
}

struct Assessed<E> {
    observation: Observation,
    class: EvidenceClass,
    reason: ClassReason,
    examined: Option<Result<E, NotExamined>>,
}

/// Builds the cleaned observation, examines the path exactly as read when there is one to examine, and classifies.
/// `examine` is [`examine`] in the broker and a stand-in in the tests.
fn assess<E>(
    raw: &RawReading,
    rules: ClassRules,
    examine: impl FnOnce(&str) -> Result<(E, ExaminedFacts), NotExamined>,
) -> Assessed<E> {
    let text = |s: Option<&str>| s.map(clean_text).filter(|s| !s.is_empty());
    let line = raw.details_line.filter(|l| !l.is_empty());
    let split = line.and_then(split_command_line);
    let (path, arguments) = match (split, line) {
        (Some((path, arguments)), _) => (text(Some(path)), Some(arguments_evidence(arguments))),
        (None, line) => (text(line), None),
    };
    let observation = Observation {
        read_at: raw.read_at.clone(),
        reader: clean_text(raw.reader),
        // Item 107: only the details say what a prompt asks for; without them the kind is unknown, whatever was passed.
        kind: if details_read(raw) {
            raw.kind
        } else {
            PromptKind::Unknown
        },
        program_name: text(raw.program_name),
        publisher: text(raw.publisher),
        publisher_verified: raw.publisher_verified,
        origin: text(raw.origin),
        path,
        arguments,
        clsid: text(raw.clsid),
        details_opened: raw.details_opened,
    };

    // Only a path taken exactly as read is opened: never a cleaned copy, which may name another file.
    let examined = split
        .map(|(path, _)| path)
        .filter(|path| {
            raw.layout_known && raw.kind != PromptKind::ComClass && plain_as_read(path, crate::util::MAX_TEXT)
        })
        .map(examine);
    let (examined, facts) = match examined {
        Some(Ok((e, facts))) => (Some(Ok(e)), Some(Ok(facts))),
        Some(Err(not)) => (Some(Err(not.clone())), Some(Err(not))),
        None => (None, None),
    };
    let (class, reason) = classify(raw, &observation, rules, split, facts.as_ref());
    Assessed {
        observation,
        class,
        reason,
        examined,
    }
}

/// The evidence class of a native prompt and why (D28, section 11.3, rerun ruling): never `identified`, and always a
/// reason. In order:
/// - a prompt layout the observer did not know (H22): `unidentified` / `layout_unknown`;
/// - no details line read (no location line, package path, or class ID), whatever the reason: the opening not
///   certified, the guard's checks failed, or the opening or the reading after it failed: `unidentified` /
///   `details_not_read` (contract item 107). Its kind is `unknown` and nothing is examined;
/// - nothing usable: `unidentified` / `path_unparsed` (a details line was read and cleaning leaves nothing of it or of
///   the rest);
/// - COM elevation: `displayed` / `not_a_file` (H25: the program that receives the elevated object is not shown);
/// - a Windows Installer package, by the prompt's kind or by the file's content: `displayed` / `not_a_program` (H25,
///   F9: its hash does not cover the transforms and properties on its command line);
/// - a row that does not certify reading the path, or a path read by opening "Show more details" where the row does
///   not certify that: `displayed` / `path_not_shown` (F4, the only case left for that reason since item 107);
/// - a line that does not split strictly, or a path that cleaning would change or that holds an invisible character:
///   `displayed` / `path_unparsed` (F1);
/// - a path that could not be examined, or that names another file for the session user: `displayed` /
///   `file_unreadable` (F5);
/// - a file anyone but administrators could change, one protected only by its own trusted owner, or one on a disk that
///   can be carried away: `displayed` / `location_user_writable` (H23, N6);
/// - a command line that cleaning would change (padding, an invisible character), that was cut or redacted, or a
///   reading longer than [`UNCERTIFIED_READING_MAX`] where the row does not certify long ones (N7, F3): `displayed` /
///   `command_line_incomplete`;
/// - a publisher that cleaning would change, or that does not match what the broker verified: `displayed` /
///   `publisher_inconsistent`;
/// - otherwise `displayed` / `location_from_requester`: the file the line names passed every check, and the line is
///   the requesting program's own command line, so nothing shows that Windows starts that file (rerun R2).
///   `identified` is not used on the native route.
fn classify(
    raw: &RawReading,
    observation: &Observation,
    rules: ClassRules,
    split: Option<(&str, &str)>,
    examined: Option<&Result<ExaminedFacts, NotExamined>>,
) -> (EvidenceClass, ClassReason) {
    let displayed = |reason| (EvidenceClass::Displayed, reason);
    if !raw.layout_known {
        return (EvidenceClass::Unidentified, ClassReason::LayoutUnknown);
    }
    // Contract item 107: whether the details were read rests on what the user does in the prompt, so a prompt without
    // them is never `displayed`. After `layout_unknown`, before every other reason.
    if !details_read(raw) {
        return (EvidenceClass::Unidentified, ClassReason::DetailsNotRead);
    }
    if !usable(observation) {
        return (EvidenceClass::Unidentified, ClassReason::PathUnparsed);
    }
    match observation.kind {
        PromptKind::ComClass => return displayed(ClassReason::NotAFile),
        PromptKind::InstallerPackage => return displayed(ClassReason::NotAProgram),
        _ => {}
    }
    // A class ID with no location line on a prompt that is not COM elevation: no location was read (item 107).
    let Some(line) = raw.details_line.filter(|l| !l.is_empty()) else {
        return (EvidenceClass::Unidentified, ClassReason::DetailsNotRead);
    };
    if rules.observation != ObservationLevel::Path || (raw.details_opened && !rules.opening_certified) {
        return displayed(ClassReason::PathNotShown);
    }
    let Some((path, arguments)) = split.filter(|(path, _)| plain_as_read(path, crate::util::MAX_TEXT)) else {
        return displayed(ClassReason::PathUnparsed);
    };
    let facts = match examined {
        Some(Ok(facts)) => facts,
        Some(Err(not)) => return displayed(not.class_reason()),
        None => return displayed(ClassReason::FileUnreadable),
    };
    if facts.file_type == FileType::Msi {
        return displayed(ClassReason::NotAProgram);
    }
    if facts.path != path || !facts.same_for_user {
        return displayed(ClassReason::FileUnreadable);
    }
    if !facts.protected {
        return displayed(ClassReason::LocationUserWritable);
    }
    let shown = observation.arguments.as_ref();
    // The whole line too: a reading that ends in white space may have been cut there.
    if !plain_as_read(arguments, usize::MAX)
        || !plain_as_read(line, usize::MAX)
        || shown.is_none_or(|a| a.truncated || a.redacted > 0)
        || (!rules.long_command_lines && line.chars().count() > UNCERTIFIED_READING_MAX)
    {
        return displayed(ClassReason::CommandLineIncomplete);
    }
    if raw.publisher.is_some_and(|p| !clean_as_read(p, crate::util::MAX_TEXT))
        || !signer::publisher_consistent(
            observation.publisher_verified,
            observation.publisher.as_deref(),
            &facts.state,
            facts.subject.as_deref(),
        )
    {
        return displayed(ClassReason::PublisherInconsistent);
    }
    displayed(ClassReason::LocationFromRequester)
}

// ------------------------------------------------------------------ examining the file

/// A file the broker examined for a native prompt. The handle in it denies writing and deleting the file; keep this
/// value until the first process is compared with it or the lease closes. An exchange that ends `failed`, `unused`,
/// or `dropped` drops it at once. If the broker restarts in between, the handle is gone and the exchange is void:
/// never examine again and continue.
///
/// Its fields are private, so the evidence cannot change after the class was decided.
#[derive(Debug)]
pub struct Examined {
    evidence: Evidence,
    identity: FileIdentity,
    file: File,
}

impl Examined {
    /// The evidence as examined (and, after [`Examined::scan`], scanned).
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The file's identity on its volume.
    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    /// The held file's normalized NT path (`\Device\HarddiskVolume3\...`, [`win::nt_path`] of the held handle), read
    /// now. The first process matches only when its image's normalized NT path equals this one, its NT start name
    /// equals this one or [`Examined::nt_path_opened`], and its identity equals [`Examined::identity`]. Both path
    /// comparisons are exact, letter case included (section 11.5, WS3 review W3V2-M1). After a decoy renames itself
    /// and puts a hard link to this file under its old name, that name leads to this file but is not this path. While
    /// the handle is held the path cannot pass to another file, because the handle denies deleting, so renaming the
    /// file or a folder above it is refused. An error means the handle cannot say: no match.
    pub fn nt_path(&self) -> std::io::Result<String> {
        win::nt_path(&self.file)
    }

    /// The held file's NT path as it was opened ([`win::nt_path_opened`] of the held handle, `FILE_NAME_OPENED`),
    /// read now: 8.3 short names along the path stay as they were given (WS3 review W3V3-L2). Read it with
    /// [`Examined::nt_path`] when the hold begins; the first process's start name must equal one of the two. The two
    /// differ by letter case and by 8.3 short names only: [`examine`] accepts a short name only where it stands for
    /// the final path's own entry, and refuses every link ([`parse::same_entries`]).
    pub fn nt_path_opened(&self) -> std::io::Result<String> {
        win::nt_path_opened(&self.file)
    }

    /// Whether the held handle still names the file that was examined: identity, size, and the final path; and, for
    /// a file that is not protected without the trusted-owner allowance, the same content, hashed again through the
    /// held handle (security review F11, round 4 N4: there the deny-write handle is the only thing that kept it).
    pub fn still_same(&self) -> bool {
        let Ok(facts) = win::file_facts(&self.file) else {
            return false;
        };
        facts.identity == self.identity
            && facts.size == self.evidence.size
            && win::final_path(&self.file).is_ok_and(|p| parse::same_path(&p, &self.evidence.path_final))
            && ((self.evidence.location.protected && self.evidence.location.owner_allowance == Some(false))
                || win::hash_file(&self.file, facts.size).is_ok_and(|(digest, _)| hex(&digest) == self.evidence.sha256))
    }

    /// Scans the held file and binds the result to its content (D28, through the one helper every scan uses, F10).
    pub fn rescan(&self, timeout: Duration) -> ScanEvidence {
        scan_bound(
            Path::new(&self.evidence.path_final),
            &self.file,
            &self.evidence.sha256,
            self.identity,
            self.evidence.size,
            timeout,
        )
    }

    /// Scans the held file and records the result in its evidence (`scan`).
    pub fn scan(&mut self, timeout: Duration) {
        self.evidence.scan = self.rescan(timeout);
    }

    fn facts(&self, same_for_user: bool) -> ExaminedFacts {
        ExaminedFacts {
            path: self.evidence.path_requested.clone(),
            file_type: if self.evidence.file_type == FileType::Msi.as_str() {
                FileType::Msi
            } else {
                FileType::Exe
            },
            protected: self.evidence.location.protected && self.evidence.location.owner_allowance == Some(false),
            same_for_user,
            state: self.evidence.signature.state.clone(),
            subject: self.evidence.signature.subject.clone(),
        }
    }
}

/// Why a shown path was not examined. The text is for the log, never shown to the requester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotExamined {
    /// The path is not a plain full path to an `.exe` or `.msi` (`path_unparsed`).
    PathUnparsed(String),
    /// The path could not be opened or examined as D6 requires (`file_unreadable`).
    FileUnreadable(String),
}

impl NotExamined {
    pub fn class_reason(&self) -> ClassReason {
        match self {
            NotExamined::PathUnparsed(_) => ClassReason::PathUnparsed,
            NotExamined::FileUnreadable(_) => ClassReason::FileUnreadable,
        }
    }
}

/// Examines the file a native prompt names (D28, H23): the path must be in its plain full form on a fixed local drive
/// (`.exe` or `.msi`, the same syntax rules as [`super::collect`]); the file is opened once without following links,
/// with read access and read sharing only, never waiting on an oplock; it must be a plain file whose final path is
/// the path shown, where a component of the path shown may be the 8.3 short name of the final path's entry at that
/// place ([`parse::same_entries`], decision 38 as revised); its content must match its extension; the SHA-256 and the Authenticode check are both read through
/// that handle. The location is judged as D6 judges it for a managed launch, and `owner_allowance` records whether
/// that needed the trusted-owner allowance (the test without it, `win::check_chain_strict`, failed); a link anywhere in
/// the path is `file_unreadable`. A file with several names (Windows' own tools are hard links into the component
/// store) is protected only when it and every one of its names are administrators' alone, each judged without the
/// allowance (F14). Not scanned: see [`Examined::scan`].
fn examine(path: &str) -> Result<Examined, NotExamined> {
    let unreadable = |m: &str| NotExamined::FileUnreadable(m.to_string());
    let unparsed = |m: &str| NotExamined::PathUnparsed(m.to_string());

    let file_type = parse::check_artifact_path(path).map_err(|m| unparsed(&m))?;
    let resolved = win::full_path_name(path).map_err(|e| unparsed(&format!("not resolved: {e}")))?;
    if parse::plain_drive_text(&resolved) != Some(resolved.as_str()) || !parse::same_path(&resolved, path) {
        return Err(unparsed("not in its plain full form"));
    }
    if !win::on_fixed_drive(&resolved) {
        return Err(unreadable("not on a fixed local drive"));
    }

    let file = win::open_without_waiting(Path::new(&resolved), NoWaitOpen::read_exclusive(OPEN_PATIENCE))
        .map_err(|e| unreadable(&format!("not opened: {e}")))?;
    let facts = win::file_facts(&file).map_err(|e| unreadable(&format!("not examined: {e}")))?;
    if !facts.is_plain() {
        return Err(unreadable("a link or placeholder"));
    }
    if facts.size > parse::MAX_FILE_SIZE {
        return Err(unreadable("larger than 4 GiB"));
    }
    let path_final = win::final_path(&file).map_err(|e| unreadable(&format!("final path not read: {e}")))?;
    // The anchor is the held handle's final path: the path read must name its entries one by one, by their long
    // names or their 8.3 short names as the final path's own folders list them. Every component of the path read is
    // also opened by the chain check below, which refuses any reparse point (a junction reached by its short name
    // included).
    if !parse::same_entries(&path_final, &resolved, win::short_name_in) {
        return Err(unreadable("the path goes through a link"));
    }
    // The final path is used as a name later (the scan, the version strings, the other names, the signature call), and
    // it is stored and shown, so it must pass the same rules as the path read (WS4 8.3 review SN1). A short name can
    // stand for a long name those rules refuse: one ending in a space or a dot, which a plain open of the long name
    // takes to a sibling without them, or one holding an invisible character, or another extension.
    if parse::check_artifact_path(&path_final).ok() != Some(file_type)
        || !plain_as_read(&path_final, crate::util::MAX_TEXT)
    {
        return Err(unreadable("the long name breaks the path rules"));
    }

    let chain = |strict: bool| {
        let checked = if strict {
            win::check_chain_strict(Path::new(&resolved), win::FILE_CHANGES, false, Some(&file))
        } else {
            win::check_chain(Path::new(&resolved), win::FILE_CHANGES, false, Some(&file))
        };
        checked.map_err(|e| match e {
            ChainError::Link(_) => unreadable("a link in the path"),
            ChainError::WrongKind => unreadable("not a file"),
            ChainError::Io(e) => unreadable(&format!("location not checked: {e}")),
        })
    };
    let strict = chain(true)?;
    let mut reasons = if strict.is_empty() {
        strict.clone()
    } else {
        chain(false)?
    };
    // D6 passed only because of the file's own trusted owner.
    let allowance_used = !strict.is_empty() && reasons.is_empty();
    if !win::volume_kind(&resolved).runs_in_place() {
        reasons.push(parse::REASON_EXTERNAL_VOLUME);
    }
    if facts.links > 1 && super::hard_links(&file, &path_final, facts.links, reasons.is_empty(), true).is_err() {
        reasons.push(REASON_OTHER_NAMES);
    }
    // The name still leads to the file that was opened.
    match win::final_path(&file) {
        Ok(again) if parse::same_path(&again, &path_final) => {}
        _ => return Err(unreadable("the file moved while it was examined")),
    }

    let (digest, head) = win::hash_file(&file, facts.size).map_err(|e| unreadable(&format!("not read: {e}")))?;
    if !parse::magic_matches(file_type, &head) {
        return Err(unreadable("content does not match the extension"));
    }
    let sha256 = hex(&digest);

    let origin = match win::read_zone_identifier(&file, parse::MAX_ZONE_BYTES) {
        Ok(Some(data)) => {
            let zone = parse::parse_zone_identifier(&data);
            OriginEvidence {
                zone_id: zone.zone_id,
                host_url: zone.host_url,
                referrer_url: zone.referrer_url,
            }
        }
        _ => OriginEvidence::default(),
    };

    let final_path = Path::new(&path_final);
    let signature = authenticode::inspect(final_path, &file);
    let version = match file_type {
        FileType::Exe => win::version_info(final_path),
        FileType::Msi => VersionEvidence::default(),
    };

    let protected = reasons.is_empty();
    let owner_allowance = protected && allowance_used;
    let evidence = Evidence {
        path_requested: path.to_string(),
        path_resolved: resolved,
        path_final,
        file_id: file_id_wire(facts.identity),
        size: facts.size,
        sha256,
        location: Location {
            protected,
            // The file the prompt names is examined in place; there is never a copy. Windows may start another (R2).
            staged: false,
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
            owner_allowance: Some(owner_allowance),
        },
        signature: signature.evidence,
        version,
        origin,
        scan: ScanEvidence {
            engine: "none".into(),
            result: scan_result::UNAVAILABLE.into(),
            ..ScanEvidence::default()
        },
        posture: posture(),
        // Replaced by the command line as read (see `read_with_rules`); never stands for a shown one.
        arguments: arguments_evidence(""),
        working_dir: None,
        file_type: file_type.as_str().into(),
        collected_at: rfc3339(time::OffsetDateTime::now_utc()),
    };
    Ok(Examined {
        evidence,
        identity: facts.identity,
        file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = r"C:\Program Files\App\app.exe";
    const LINE: &str = r#""C:\Program Files\App\app.exe" /quiet"#;
    const SUBJECT: &str = "CN=Contoso Ltd., O=Contoso Ltd., C=US";

    fn raw(line: &str) -> RawReading<'_> {
        RawReading {
            read_at: "2026-12-08T00:00:00Z".into(),
            reader: "uia",
            layout_known: true,
            kind: PromptKind::Program,
            program_name: Some("App"),
            publisher: Some("Contoso Ltd."),
            publisher_verified: Some(true),
            origin: None,
            details_line: Some(line),
            details_opened: false,
            clsid: None,
        }
    }

    /// A row that certifies the path and the opening, not long command lines.
    fn rules() -> ClassRules {
        ClassRules {
            observation: ObservationLevel::Path,
            opening_certified: true,
            long_command_lines: false,
        }
    }

    /// A protected, trusted `.exe` signed by Contoso at `path`, the same file for the session user.
    fn facts(path: &str) -> ExaminedFacts {
        ExaminedFacts {
            path: path.to_string(),
            file_type: FileType::Exe,
            protected: true,
            same_for_user: true,
            state: "trusted".into(),
            subject: Some(SUBJECT.into()),
        }
    }

    /// The class with its reason as it goes on the wire (which also checks the enum's spelling), from a stand-in
    /// examination that reports `edit(facts(path))`.
    fn class_with(
        raw: &RawReading,
        rules: ClassRules,
        edit: impl FnOnce(&mut ExaminedFacts),
    ) -> (EvidenceClass, Option<String>) {
        let a = assess(raw, rules, |path| {
            let mut f = facts(path);
            edit(&mut f);
            Ok(((), f))
        });
        wire(a.class, a.reason)
    }

    fn class(raw: &RawReading, rules: ClassRules) -> (EvidenceClass, Option<String>) {
        class_with(raw, rules, |_| {})
    }

    /// The class when the file must not be opened at all.
    fn class_unopened(raw: &RawReading, rules: ClassRules) -> (EvidenceClass, Option<String>, Observation) {
        let a = assess::<()>(raw, rules, |path| panic!("opened {path:?}"));
        let (class, reason) = wire(a.class, a.reason);
        (class, reason, a.observation)
    }

    /// Every class a test here looks at goes through this, so each also checks the rerun ruling: never `identified`.
    fn wire(class: EvidenceClass, reason: ClassReason) -> (EvidenceClass, Option<String>) {
        assert_ne!(class, EvidenceClass::Identified, "a native prompt is never identified");
        (
            class,
            Some(serde_json::to_value(reason).unwrap().as_str().unwrap().to_string()),
        )
    }

    fn r(reason: &str) -> Option<String> {
        Some(reason.to_string())
    }

    /// Every check passed: the most a native prompt gets (rerun ruling).
    fn passed() -> (EvidenceClass, Option<String>) {
        (EvidenceClass::Displayed, r("location_from_requester"))
    }

    #[test]
    fn command_lines_split_strictly() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\App\app.exe" /quiet /x"#),
            Some((r"C:\Program Files\App\app.exe", "/quiet /x"))
        );
        assert_eq!(split_command_line(r#""C:\App\app.exe""#), Some((r"C:\App\app.exe", "")));
        assert_eq!(
            split_command_line(r"C:\Program Files\App\app.exe"),
            Some((r"C:\Program Files\App\app.exe", ""))
        );
        // Padding after the separating space is kept, so it shows (F3).
        assert_eq!(split_command_line(r#""C:\a.exe"   /c"#), Some((r"C:\a.exe", "  /c")));
        assert_eq!(split_command_line(r#""C:\a.exe" "#), Some((r"C:\a.exe", "")));
        assert_eq!(split_command_line(r#""C:\a.exe"  "#), Some((r"C:\a.exe", " ")));
        // An unquoted line is one path, never guessed apart; the path check then refuses it.
        assert_eq!(
            split_command_line(r"C:\Windows\System32\cmd.exe /c whoami"),
            Some((r"C:\Windows\System32\cmd.exe /c whoami", ""))
        );
        assert!(parse::check_artifact_path(r"C:\Windows\System32\cmd.exe /c whoami").is_err());
        for bad in [
            "",
            r#""C:\App\app.exe"#,
            r#""""#,
            r#""C:\App\app.exe"/x"#,
            r#"" C:\App\app.exe""#,
            r#"C:\App\"app".exe"#,
            r" C:\App\app.exe",
        ] {
            assert_eq!(split_command_line(bad), None, "{bad:?}");
        }
        let long = format!(r#""C:\a.exe" {}"#, "x".repeat(MAX_COMMAND_LINE));
        assert_eq!(split_command_line(&long), None);
    }

    /// Contract item 107: a prompt whose details were not read is `unidentified` / `details_not_read`, whatever the
    /// reason, with its kind unknown, nothing examined, no path, command line, or class ID, and the name, publisher,
    /// marker and origin as read.
    #[test]
    fn a_prompt_whose_details_were_not_read_is_unidentified() {
        use EvidenceClass::*;
        let unread = RawReading {
            details_line: None,
            ..raw(LINE)
        };
        // Not opened (the guard failed, or the row does not certify the opening), or opened and then not read.
        for (opened, row) in [
            (false, rules()),
            (
                false,
                ClassRules {
                    opening_certified: false,
                    ..rules()
                },
            ),
            (
                false,
                ClassRules {
                    observation: ObservationLevel::NamePublisher,
                    ..rules()
                },
            ),
            (true, rules()),
        ] {
            let r#in = RawReading {
                details_opened: opened,
                ..unread.clone()
            };
            let (c, why, o) = class_unopened(&r#in, row);
            assert_eq!((c, why), (Unidentified, r("details_not_read")), "{opened} {row:?}");
            // The kind came only from the details: unknown, whatever the reading passed.
            assert_eq!(o.kind, PromptKind::Unknown);
            assert!(o.path.is_none() && o.arguments.is_none() && o.clsid.is_none());
            assert_eq!(o.program_name.as_deref(), Some("App"));
            assert_eq!(o.publisher.as_deref(), Some("Contoso Ltd."));
            assert_eq!(o.publisher_verified, Some(true));
            assert_eq!(o.details_opened, opened);
        }
        // An empty line is no line.
        let empty_line = RawReading {
            details_line: Some(""),
            ..unread.clone()
        };
        assert_eq!(class_unopened(&empty_line, rules()).1, r("details_not_read"));
        // Before every reason but layout_unknown.
        let unknown_layout = RawReading {
            layout_known: false,
            ..unread.clone()
        };
        assert_eq!(class_unopened(&unknown_layout, rules()).1, r("layout_unknown"));
        // A COM elevation's class ID is a details line: read, so the prompt is classed on it (not_a_file).
        let com = RawReading {
            kind: PromptKind::ComClass,
            clsid: Some("{00000000-0000-0000-0000-000000000000}"),
            ..unread.clone()
        };
        let (c, why, o) = class_unopened(&com, rules());
        assert_eq!((c, why, o.kind), (Displayed, r("not_a_file"), PromptKind::ComClass));
        // A class ID on a prompt that is not COM elevation, with no location line: no location was read.
        let odd = RawReading {
            clsid: Some("{00000000-0000-0000-0000-000000000000}"),
            ..unread.clone()
        };
        assert_eq!(class_unopened(&odd, rules()).1, r("details_not_read"));
        // A details line read: classed on it as before (path_not_shown only for F4).
        let shown_unopened = RawReading {
            details_opened: false,
            ..raw(LINE)
        };
        assert_eq!(class(&shown_unopened, rules()), passed());
    }

    #[test]
    fn evidence_classes_follow_d28() {
        use EvidenceClass::*;
        assert_eq!(class(&raw(LINE), rules()), passed());

        // H22: a layout the observer did not know.
        let unknown_layout = RawReading {
            layout_known: false,
            ..raw(LINE)
        };
        assert_eq!(class_unopened(&unknown_layout, rules()).1, r("layout_unknown"));
        // Nothing usable: a kind alone is not something displayed (F9).
        let empty = RawReading {
            program_name: Some("  "),
            publisher: None,
            details_line: None,
            ..raw(LINE)
        };
        // The reason is never null on the native route (rerun ruling): the first check that fails, here that no
        // details were read (item 107).
        assert_eq!(class_unopened(&empty, rules()).0, Unidentified);
        assert_eq!(class_unopened(&empty, rules()).1, r("details_not_read"));
        let blank_line = RawReading {
            details_line: Some("\u{0007}"),
            ..empty.clone()
        };
        let (c, why, _) = class_unopened(&blank_line, rules());
        assert_eq!((c, why), (Unidentified, r("path_unparsed")));

        // COM elevation is never more than displayed, and nothing is opened.
        let com = RawReading {
            kind: PromptKind::ComClass,
            clsid: Some("{00000000-0000-0000-0000-000000000000}"),
            ..raw(LINE)
        };
        assert_eq!(class_unopened(&com, rules()).1, r("not_a_file"));
        // H25: an installer package is displayed at most, by the prompt's kind or by the file's content (F9).
        let msi = RawReading {
            kind: PromptKind::InstallerPackage,
            details_line: Some(r#""C:\Packages\app.msi""#),
            ..raw(LINE)
        };
        assert_eq!(class(&msi, rules()), (Displayed, r("not_a_program")));
        assert_eq!(
            class_with(&raw(r#""C:\Program Files\App\app.msi""#), rules(), |f| f.file_type =
                FileType::Msi),
            (Displayed, r("not_a_program"))
        );

        // A row that does not certify the path (F4), or an opening the row does not certify: path_not_shown, only with a
        // details line read (item 107).
        for level in [ObservationLevel::NamePublisher, ObservationLevel::None] {
            let row = ClassRules {
                observation: level,
                ..rules()
            };
            assert_eq!(class(&raw(LINE), row), (Displayed, r("path_not_shown")), "{level:?}");
        }
        let opened = RawReading {
            details_opened: true,
            ..raw(LINE)
        };
        let no_opening = ClassRules {
            opening_certified: false,
            ..rules()
        };
        assert_eq!(class(&opened, no_opening), (Displayed, r("path_not_shown")));
        assert_eq!(class(&raw(LINE), no_opening), passed());
        assert_eq!(class(&opened, rules()), passed());

        // Not examinable, or another file for the session user (F5).
        let a = assess::<()>(&raw(LINE), rules(), |_| Err(NotExamined::FileUnreadable("x".into())));
        assert_eq!(wire(a.class, a.reason), (Displayed, r("file_unreadable")));
        let a = assess::<()>(&raw(LINE), rules(), |_| Err(NotExamined::PathUnparsed("x".into())));
        assert_eq!(wire(a.class, a.reason), (Displayed, r("path_unparsed")));
        assert_eq!(
            class_with(&raw(LINE), rules(), |f| f.same_for_user = false),
            (Displayed, r("file_unreadable"))
        );
        assert_eq!(
            class_with(&raw(LINE), rules(), |f| f.path = r"C:\Other\app.exe".into()),
            (Displayed, r("file_unreadable"))
        );
        // H23: a file anyone but administrators could change is displayed, whatever its signature.
        assert_eq!(
            class_with(&raw(LINE), rules(), |f| f.protected = false),
            (Displayed, r("location_user_writable"))
        );

        // A redacted command line.
        assert_eq!(
            class(&raw(r#""C:\Program Files\App\app.exe" /password=x"#), rules()),
            (Displayed, r("command_line_incomplete"))
        );
        // A path with nothing after it: the reading showed the whole line, so the command line is empty, not absent.
        let bare = assess(&raw(r#""C:\Program Files\App\app.exe""#), rules(), |p| {
            Ok(((), facts(p)))
        });
        assert_eq!(wire(bare.class, bare.reason), passed());
        assert_eq!(bare.observation.arguments.map(|a| a.exact), Some(String::new()));
        // N7: a reading longer than 256 characters counts as cut until the row certifies long command lines.
        let long_line = format!("{LINE} {}", "x".repeat(UNCERTIFIED_READING_MAX));
        assert_eq!(
            class(&raw(&long_line), rules()),
            (Displayed, r("command_line_incomplete"))
        );
        let long_rows = ClassRules {
            long_command_lines: true,
            ..rules()
        };
        assert_eq!(class(&raw(&long_line), long_rows), passed());

        // Publisher consistency.
        assert_eq!(
            class_with(&raw(LINE), rules(), |f| f.subject =
                Some("CN=Fabrikam, O=Fabrikam".into())),
            (Displayed, r("publisher_inconsistent"))
        );
        assert_eq!(
            class_with(&raw(LINE), rules(), |f| f.state = "invalid".into()),
            (Displayed, r("publisher_inconsistent"))
        );
        let unverified = RawReading {
            publisher: None,
            publisher_verified: Some(false),
            ..raw(LINE)
        };
        let unsigned = |f: &mut ExaminedFacts| {
            f.state = "unsigned".into();
            f.subject = None;
        };
        assert_eq!(class_with(&unverified, rules(), unsigned), passed());
        assert_eq!(class(&unverified, rules()), (Displayed, r("publisher_inconsistent")));
        // F7: a signature the broker could not judge is not "no valid signature".
        assert_eq!(
            class_with(&unverified, rules(), |f| f.state = "error".into()),
            (Displayed, r("publisher_inconsistent"))
        );
        // Contract item 88: the marker not read (`None`) is "not checked", never inconsistent by itself; the name
        // shown is still compared with a trusted signer.
        let unknown = RawReading {
            publisher_verified: None,
            ..raw(LINE)
        };
        assert_eq!(class(&unknown, rules()), passed());
        assert_eq!(class_with(&unknown, rules(), unsigned), passed());
        assert_eq!(
            class_with(&unknown, rules(), |f| f.subject =
                Some("CN=Fabrikam, O=Fabrikam".into())),
            (Displayed, r("publisher_inconsistent"))
        );
        let shown_unknown = RawReading {
            publisher: Some("Unknown"),
            ..unknown.clone()
        };
        assert_eq!(class(&shown_unknown, rules()), (Displayed, r("publisher_inconsistent")));
        assert_eq!(class_with(&shown_unknown, rules(), unsigned), passed());
        assert_eq!(
            class_with(&unknown, rules(), |f| f.state = "error".into()),
            (Displayed, r("publisher_inconsistent"))
        );
        let hidden = RawReading {
            publisher: Some("Contoso\u{200E} Ltd."),
            ..raw(LINE)
        };
        assert_eq!(class(&hidden, rules()), (Displayed, r("publisher_inconsistent")));
    }

    /// Verification V1: real names in any script, decomposed or not, with the punctuation and symbols they use, are
    /// plain, so the file is opened and the location decides. ZWNJ only inside a Persian word; marks only on letters.
    #[test]
    fn names_in_any_script_are_plain() {
        use EvidenceClass::*;
        let names = [
            // Thai: a consonant carrying a vowel and a tone mark (two Mn).
            "\u{0E40}\u{0E04}\u{0E23}\u{0E37}\u{0E48}\u{0E2D}\u{0E07}\u{0E21}\u{0E37}\u{0E2D}",
            // Devanagari (Hindi): vowel signs (Mc) and a virama (Mn).
            "\u{0939}\u{093F}\u{0928}\u{094D}\u{0926}\u{0940}",
            // Persian with ZWNJ after heh, before the plural suffix (barnameh-ha), and after the prefix mi.
            "\u{0628}\u{0631}\u{0646}\u{0627}\u{0645}\u{0647}\u{200C}\u{0647}\u{0627}",
            "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}",
            // Decomposed (NFD): Société, and Vietnamese with two marks on one letter.
            "Socie\u{0301}te\u{0301}",
            "Tie\u{0302}\u{0301}ng Vie\u{0323}\u{0302}t",
            // Punctuation and symbols outside ASCII.
            "Caf\u{E9}\u{2019}s \u{AB}Notes\u{BB} \u{2013} Draft\u{2122} \u{20AC}5",
        ];
        for name in names {
            let line = format!("\"C:\\Program Files\\{name}\\app.exe\" /quiet");
            assert_eq!(class(&raw(&line), rules()), passed(), "{name}");
            let line = format!("{LINE} -File \"C:\\Program Files\\{name}\\run.ps1\"");
            assert_eq!(class(&raw(&line), rules()), passed(), "{name}");
        }
        let refused = [
            // ZWNJ after alef, which never joins forward, so it shows nothing.
            "\u{0628}\u{0627}\u{200C}\u{0647}\u{0627}",
            // ZWNJ in a Latin name, at the end, before a space, and twice.
            "Pro\u{200C}gram",
            "\u{0645}\u{06CC}\u{200C}",
            "\u{0645}\u{06CC}\u{200C} x",
            "\u{0645}\u{06CC}\u{200C}\u{200C}\u{062E}",
            // ZWNJ in Devanagari: refused, as every format character outside a Persian word is.
            "\u{0915}\u{094D}\u{200C}\u{0937}",
            // A combining mark after a space, a digit, or a backslash, and five on one letter.
            "App \u{0301}x",
            "App1\u{0301}",
            "\u{0301}App",
            "e\u{0301}\u{0302}\u{0303}\u{0304}\u{0305}",
            // ZWJ.
            "\u{0915}\u{094D}\u{200D}\u{0937}",
        ];
        for name in refused {
            let line = format!("\"C:\\Program Files\\{name}\\app.exe\" /quiet");
            assert_eq!(class_unopened(&raw(&line), rules()).1, r("path_unparsed"), "{name:?}");
            let line = format!("{LINE} -File \"C:\\Program Files\\{name}\\run.ps1\"");
            assert_eq!(
                class(&raw(&line), rules()),
                (Displayed, r("command_line_incomplete")),
                "{name:?}"
            );
        }
        // Four marks on one letter are the most.
        assert!(plain_text("e\u{0301}\u{0302}\u{0303}\u{0304}"));
    }

    /// Security review F1: a look-alike path is never the protected one. The path is opened exactly as read, so a
    /// character that cleaning removes, or any other invisible character, keeps it from being opened at all.
    #[test]
    fn look_alike_paths_never_pass() {
        use EvidenceClass::*;
        const DIRECTION: [char; 11] = [
            '\u{200E}', '\u{200F}', '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}',
            '\u{2067}', '\u{2068}',
        ];
        const OTHER: [char; 8] = [
            '\u{2069}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}', '\u{180E}',
        ];
        for c in DIRECTION.into_iter().chain(OTHER) {
            // A folder in the root of C: that looks like Program Files.
            let line = format!("\"C:\\Program Files{c}\\App\\app.exe\" /quiet");
            let (class, reason, observation) = class_unopened(&raw(&line), rules());
            assert_eq!((class, reason), (Displayed, r("path_unparsed")), "U+{:04X}", c as u32);
            // What is stored and shown is cleaned.
            assert!(observation
                .path
                .is_some_and(|p| !p.contains(c) || !DIRECTION.contains(&c)));
        }
        // A direction override in the command line: bound as read, never passes.
        let line = format!("{LINE} -File \"C:\\Program Files\u{202E}\\App\\run.ps1\"");
        let a = assess(&raw(&line), rules(), |p| Ok(((), facts(p))));
        assert_eq!(wire(a.class, a.reason), (Displayed, r("command_line_incomplete")));
        let arguments = a.observation.arguments.unwrap();
        assert!(
            arguments.exact.contains('\u{202E}'),
            "exact is the command line as read"
        );
        assert!(!arguments.display.contains('\u{202E}'), "display is cleaned");
        // A zero-width space in the command line.
        let line = format!("{LINE} -File C:\\Program\u{200B}Files\\run.ps1");
        assert_eq!(class(&raw(&line), rules()), (Displayed, r("command_line_incomplete")));
        // Round 4 N3 and V1: a space that is not U+0020, a line separator, a blank, what a lossy UTF-16 conversion
        // leaves, slash, backslash and colon look-alikes, private use, an unassigned code point, and an enclosing mark.
        for c in [
            '\u{00A0}', '\u{2007}', '\u{202F}', '\u{3000}', '\u{2028}', '\u{2800}', '\u{FFFD}', '\u{2215}', '\u{29F5}',
            '\u{FF3C}', '\u{A789}', '\u{E000}', '\u{0378}', '\u{20DD}',
        ] {
            let line = format!("{LINE} -File \"C:\\Program{c}Files\\App\\run.ps1\"");
            assert_eq!(
                class(&raw(&line), rules()),
                (Displayed, r("command_line_incomplete")),
                "U+{:04X}",
                c as u32
            );
            let line = format!("\"C:\\Program{c}Files\\App\\app.exe\" /quiet");
            assert_eq!(
                class_unopened(&raw(&line), rules()).1,
                r("path_unparsed"),
                "U+{:04X}",
                c as u32
            );
        }
        // Letters of any script are plain; the folder they name is then judged by its location.
        assert_eq!(
            class(&raw("\"C:\\Programme\\Soci\u{E9}t\u{E9}\\app.exe\" /quiet"), rules()),
            passed()
        );
        // A path of 600 characters: cleaning would cut it.
        let line = format!("\"C:\\{}.exe\"", "a".repeat(592));
        let (class, reason, observation) = class_unopened(&raw(&line), rules());
        assert_eq!((class, reason), (Displayed, r("path_unparsed")));
        assert_eq!(observation.path.map(|p| p.chars().count()), Some(crate::util::MAX_TEXT));
        // A path padded with spaces inside the quotes.
        assert_eq!(
            class_unopened(&raw(r#""C:\Program Files\App\app.exe " /quiet"#), rules()).1,
            r("path_unparsed")
        );
    }

    /// Security review F3: the reading is measured as read, so padding cannot hide a cut command line.
    #[test]
    fn padded_command_lines_count_as_cut() {
        use EvidenceClass::*;
        let program = r#""C:\Windows\System32\cmd.exe""#;
        let path = r"C:\Windows\System32\cmd.exe";
        let class = |line: &str| {
            let a = assess(&raw(line), rules(), |_| Ok(((), facts(path))));
            wire(a.class, a.reason)
        };
        assert_eq!(class(&format!("{program} /c dir")), passed());
        // Cut inside 5,000 spaces of padding: only spaces are left after the path.
        let cut = format!("{program} {}", " ".repeat(100));
        assert_eq!(class(&cut), (Displayed, r("command_line_incomplete")));
        // Padding before the arguments, or after them.
        assert_eq!(
            class(&format!("{program}   /c dir")),
            (Displayed, r("command_line_incomplete"))
        );
        assert_eq!(
            class(&format!("{program} /c dir ")),
            (Displayed, r("command_line_incomplete"))
        );
        assert_eq!(class(&format!("{program} ")), (Displayed, r("command_line_incomplete")));
        // The whole padded reading counts toward the limit.
        let padded = format!("{program} {}/c x.bat", " ".repeat(5000));
        assert_eq!(class(&padded), (Displayed, r("command_line_incomplete")));
        let a = assess(&raw(&padded), rules(), |_| Ok(((), facts(path))));
        assert_eq!(a.observation.arguments.map(|a| a.exact_length), Some(5008));
    }

    fn own_token() -> crate::sys::Handle {
        use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY};
        crate::sys::token::own_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE).unwrap()
    }

    /// The entry point on a real Windows file: held, hashed, signature from the catalog, protected without the
    /// trusted-owner allowance, the same file for the session user, and `location_from_requester` on a row that certifies it.
    #[test]
    fn reads_a_system_file_in_place() {
        use EvidenceClass::*;
        let system32 = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()) + r"\System32";
        let path = format!(r"{system32}\whoami.exe");
        let line = format!("\"{path}\" /all");
        let reading = RawReading {
            program_name: Some("whoami"),
            publisher: Some("Microsoft Windows"),
            ..raw(&line)
        };
        let token = own_token();
        let logon_id = format!("0x{:016x}", crate::sys::token::token_logon_id(token.raw()).unwrap());
        let me = Some(RequesterToken {
            token: token.raw(),
            logon_id: &logon_id,
        });
        let read = read_with_rules(&reading, rules(), me);
        assert_eq!(
            (read.class, read.reason),
            (Displayed, ClassReason::LocationFromRequester),
            "{:?}",
            read.not_examined()
        );
        let examined = read.examined().expect("whoami.exe is examined");
        let e = &examined.evidence;
        assert!(e.location.protected, "{:?}", e.location.reasons);
        assert_eq!(e.location.owner_allowance, Some(false));
        assert!(!e.location.staged);
        assert_eq!(e.sha256.len(), 64);
        assert_eq!(e.signature.source.as_deref(), Some("catalog"));
        assert_eq!(e.arguments.exact, "/all");
        assert_eq!(e.scan.result, scan_result::UNAVAILABLE);
        assert!(e.scan.sha256.is_none());
        assert!(examined.still_same());
        // W3V2-M1: the held file's NT path, for the first-process comparison.
        let nt = examined.nt_path().unwrap().to_ascii_lowercase();
        assert!(
            nt.starts_with(r"\device\") && nt.ends_with(r"\system32\whoami.exe"),
            "{nt}"
        );
        // W3V3-L2: opened by its long name, the as-opened path is the same path.
        let opened = examined.nt_path_opened().unwrap();
        assert!(opened.eq_ignore_ascii_case(&nt), "{opened} / {nt}");
        // N2, N14: the request carries the evidence, with `owner_allowance` written.
        assert!(read
            .evidence()
            .is_some_and(|e| e.location.owner_allowance == Some(false)));
        // The held handle denies writing.
        assert!(std::fs::OpenOptions::new().append(true).open(&path).is_err());
        drop(read);

        // F5: without the requester's token the path is not known to name the same file.
        let read = read_with_rules(&reading, rules(), None);
        assert_eq!((read.class, read.reason), (Displayed, ClassReason::FileUnreadable));
        assert!(read.evidence().is_some(), "N2: the opened file's evidence is carried");
        drop(read);
        // Round 4 N1: a token from another logon session than the request's.
        let other = Some(RequesterToken {
            token: token.raw(),
            logon_id: "0x00000000000003e7",
        });
        let read = read_with_rules(&reading, rules(), other);
        assert_eq!((read.class, read.reason), (Displayed, ClassReason::FileUnreadable));
        drop(read);

        // A copy in the user's own temporary folder is examined but not protected (H23: never passes).
        let dir = std::env::temp_dir().join(format!("itkj-observed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("whoami-copy.exe");
        std::fs::copy(&path, &copy).unwrap();
        // The real long path (the temporary folder may be given with a short name).
        let real = std::fs::canonicalize(&copy).unwrap().to_string_lossy().to_string();
        let full = real.strip_prefix(r"\\?\").unwrap_or(&real).to_string();
        if parse::check_artifact_path(&full).is_ok() && win::on_fixed_drive(&full) {
            let line = format!("\"{full}\"");
            let read = read_with_rules(&raw(&line), rules(), me);
            assert_eq!(
                (read.class, read.reason),
                (Displayed, ClassReason::LocationUserWritable)
            );
            let examined = read.examined().expect("the copy is examinable");
            assert!(!examined.evidence.location.protected);
            assert_eq!(examined.evidence.location.owner_allowance, Some(false));
            assert!(!examined.evidence.location.reasons.is_empty());
            // F11: for a file others can write, the content is hashed again.
            assert!(examined.still_same());
            assert!(read
                .evidence()
                .is_some_and(|e| !e.location.protected && e.location.owner_allowance == Some(false)));
        }
        let _ = std::fs::remove_dir_all(&dir);

        // A path with arguments in it, or a relative one, is not examined.
        for bad in [
            format!("{path} /all"),
            "whoami.exe".to_string(),
            format!(r"{system32}\.\whoami.exe"),
        ] {
            let read = read_with_rules(&raw(&bad), rules(), me);
            assert_eq!(read.reason, ClassReason::PathUnparsed, "{bad}");
            assert!(read.evidence().is_none(), "{bad}");
        }
    }

    /// Decision 38 as revised: the path read names the final path's entries one by one, by long or short name; any
    /// other difference fails.
    #[test]
    fn short_names_stand_only_for_their_own_entry() {
        let short = |folder: &str, name: &str| match (folder, name) {
            (r"C:\Users", "Johnathan Doe") => Some("JOHNAT~1".to_string()),
            (r"C:\Users\Johnathan Doe\AppData\Local\Temp", "Setup Files") => Some("SETUPF~1".to_string()),
            _ => None,
        };
        let long = r"C:\Users\Johnathan Doe\AppData\Local\Temp\Setup Files\setup.exe";
        assert!(parse::same_entries(long, long, short));
        assert!(parse::same_entries(long, &long.to_uppercase(), short));
        assert!(parse::same_entries(
            long,
            r"C:\Users\JOHNAT~1\AppData\Local\Temp\SETUPF~1\setup.exe",
            short
        ));
        assert!(parse::same_entries(
            long,
            r"C:\Users\johnat~1\AppData\Local\Temp\Setup Files\setup.exe",
            short
        ));
        for bad in [
            // A short name in another place, another entry's short name, or none to stand for.
            r"C:\Users\Johnathan Doe\AppData\Local\Temp\JOHNAT~1\setup.exe",
            r"C:\Users\JOHNAT~2\AppData\Local\Temp\Setup Files\setup.exe",
            r"C:\Users\Johnathan Doe\AppData\Local\Temp\Setup Files\SETUP~1.EXE",
            // Another count of components: a link that led elsewhere.
            r"C:\Users\JOHNAT~1\AppData\Local\Temp\setup.exe",
            r"C:\Users\JOHNAT~1\AppData\Local\Temp\Setup Files\x\setup.exe",
            r"D:\Users\JOHNAT~1\AppData\Local\Temp\SETUPF~1\setup.exe",
            r"C:\Users\JOHNAT~1\AppData\Local\Temp\SETUPF~1\\setup.exe",
        ] {
            assert!(!parse::same_entries(long, bad, short), "{bad}");
        }
    }

    /// A scratch folder of its own under the temporary folder, by its long path, created empty.
    fn short_scratch(tag: &str) -> std::path::PathBuf {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let tmp = tmp.to_string_lossy();
        let tmp = tmp.strip_prefix(r"\\?\").unwrap_or(&tmp).to_string();
        let base = std::path::PathBuf::from(tmp).join(format!("itkj-observed-{tag}-{}", std::process::id()));
        remove_scratch(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    /// Removes a scratch folder, names that end in a space or a dot included (`\\?\`), without following links.
    fn remove_scratch(base: &std::path::Path) {
        let _ = std::fs::remove_dir_all(format!(r"\\?\{}", base.display()));
    }

    /// `GetShortPathNameW` of a path.
    fn short_path(p: &std::path::Path) -> Option<String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buffer = vec![0u16; 1100];
        // SAFETY: NUL-terminated input; the output buffer's length is passed.
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        (n > 0 && n < buffer.len()).then(|| String::from_utf16(&buffer[..n]).unwrap())
    }

    /// Puts a copy of `whoami.exe` (a real program, so the content check passes) at `to`, by its `\\?\` name.
    fn whoami_to(to: &std::path::Path) {
        let system32 = std::env::var("SystemRoot").unwrap() + r"\System32";
        std::fs::copy(format!(r"{system32}\whoami.exe"), format!(r"\\?\{}", to.display())).unwrap();
    }

    /// WS3 review W3V3-L2, decision 38 as revised, and the WS4 8.3 review SN1: a path read with 8.3 short names (as an
    /// installer in a temporary folder is often started) is examined, and is the same file as its long path; the
    /// as-opened NT path keeps the short name, the normalized one expands it. A junction reached by its short name is
    /// refused, and so is a short name that stands for a long name the path rules refuse: one ending in a space or a
    /// dot (a plain open of it reaches a sibling), or one holding an invisible character. Runs where the volume makes
    /// short names, in a scratch folder of its own under the temporary folder, removed after; otherwise it says so
    /// and checks nothing. The symbolic link cases are the lab test `short_named_symbolic_links_are_refused`.
    #[test]
    fn short_names_are_examined_and_links_still_refused() {
        const LONG: &str = "A Long Folder Name For Short Names";
        let base = short_scratch("short");
        let long_dir = base.join(LONG);
        std::fs::create_dir_all(&long_dir).unwrap();
        let long_file = long_dir.join("app.exe");
        whoami_to(&long_file);
        let result = std::panic::catch_unwind(|| {
            let long_text = long_file.to_string_lossy().to_string();
            let Some(short_file) = short_path(&long_file).filter(|s| !s.contains(LONG)) else {
                eprintln!("this volume makes no 8.3 short names here; the short-name cases were not run");
                return;
            };
            let short_dir = short_file.rsplit('\\').nth(1).unwrap().to_string();

            // An honest path with a short name: examined, the same file as the long path.
            let by_long = examine(&long_text).expect("the long path is examined");
            let by_short = examine(&short_file).expect("the short path is examined");
            assert_eq!(by_short.identity(), by_long.identity());
            assert_eq!(by_short.evidence().sha256, by_long.evidence().sha256);
            assert!(parse::same_path(&by_short.evidence().path_final, &long_text));
            let opened = by_short.nt_path_opened().unwrap();
            let normalized = by_short.nt_path().unwrap();
            assert!(opened.starts_with(r"\Device\"), "{opened}");
            assert!(opened.ends_with(&format!(r"\{short_dir}\app.exe")), "{opened}");
            assert!(normalized.ends_with(&format!(r"\{LONG}\app.exe")), "{normalized}");
            assert!(by_long.nt_path_opened().unwrap().eq_ignore_ascii_case(&normalized));
            drop((by_long, by_short));

            // A junction reached by its own short name is refused.
            let junction = base.join("A Long Junction Name");
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&junction)
                .arg(&long_dir)
                .output()
                .is_ok_and(|o| o.status.success());
            assert!(made, "a junction can be made without privileges");
            let junction_short = short_path(&junction).filter(|s| !s.contains("A Long Junction Name"));
            let junction_short = junction_short.expect("the junction has a short name");
            let through = format!(r"{junction_short}\app.exe");
            assert!(
                matches!(examine(&through), Err(NotExamined::FileUnreadable(_))),
                "{through}"
            );
            let through_long = format!(r"{}\app.exe", junction.display());
            assert!(matches!(examine(&through_long), Err(NotExamined::FileUnreadable(_))));

            // SN1: a short name for a long name the path rules refuse. Each long name has a plain sibling that a
            // plain open of the long name would reach instead.
            let base_text = base.to_string_lossy().to_string();
            whoami_to(&base.join("setup.exe"));
            whoami_to(&base.join("setup.exe "));
            for folder in [
                "evil",
                "evil.",
                "Program\u{200B}Files Long",
                "Program\u{202E}Files Long",
            ] {
                std::fs::create_dir_all(format!(r"\\?\{}\{folder}", base.display())).unwrap();
                whoami_to(&base.join(folder).join("app.exe"));
            }
            for (long, rest) in [
                ("setup.exe ", ""),
                ("evil.", r"\app.exe"),
                ("Program\u{200B}Files Long", r"\app.exe"),
                ("Program\u{202E}Files Long", r"\app.exe"),
            ] {
                let alias = win::short_name_in(&base_text, long).expect("the long name has a short name");
                let through = format!(r"{base_text}\{alias}{rest}");
                match examine(&through) {
                    Err(NotExamined::FileUnreadable(m)) => assert!(m.contains("path rules"), "{long:?}: {m}"),
                    other => panic!(
                        "{long:?} through {through}: {:?}",
                        other.map(|e| e.evidence().path_final.clone())
                    ),
                }
            }
            // The plain siblings themselves are examined.
            assert!(examine(&format!(r"{base_text}\setup.exe")).is_ok());
            assert!(examine(&format!(r"{base_text}\evil\app.exe")).is_ok());
        });
        remove_scratch(&base);
        result.unwrap();
    }

    /// The WS4 8.3 review SN3: links reached by a short name are refused, a folder link by its short name and a file
    /// link whose name is short. Lab only, because making a symbolic link needs the right to (developer mode or an
    /// administrator); it fails, never skips, where it cannot make them or where the volume makes no short names.
    #[test]
    #[ignore = "lab: needs the right to make symbolic links (developer mode or an administrator) and 8.3 short names on the temporary folder's volume; fails without them"]
    fn short_named_symbolic_links_are_refused() {
        let base = short_scratch("short-links");
        let long_dir = base.join("A Long Folder Name For Short Names");
        std::fs::create_dir_all(&long_dir).unwrap();
        let long_file = long_dir.join("app.exe");
        whoami_to(&long_file);
        let result = std::panic::catch_unwind(|| {
            let folder_link = base.join("A Long Folder Link Name");
            std::os::windows::fs::symlink_dir(&long_dir, &folder_link).expect("a folder symbolic link is made");
            let short = short_path(&folder_link).filter(|s| !s.contains("A Long Folder Link Name"));
            let short = short.expect("the folder link has a short name");
            let through = format!(r"{short}\app.exe");
            assert!(
                matches!(examine(&through), Err(NotExamined::FileUnreadable(_))),
                "{through}"
            );
            let file_link = base.join("LINK.EXE");
            std::os::windows::fs::symlink_file(&long_file, &file_link).expect("a file symbolic link is made");
            let through = file_link.to_string_lossy().to_string();
            assert!(
                matches!(examine(&through), Err(NotExamined::FileUnreadable(_))),
                "{through}"
            );
            let long_file_link = base.join("A Long File Link Name.exe");
            std::os::windows::fs::symlink_file(&long_file, &long_file_link).expect("a file symbolic link is made");
            let short = short_path(&long_file_link).filter(|s| !s.contains("A Long File Link Name"));
            let short = short.expect("the file link has a short name");
            assert!(
                matches!(examine(&short), Err(NotExamined::FileUnreadable(_))),
                "{short}"
            );
        });
        remove_scratch(&base);
        result.unwrap();
    }
}
