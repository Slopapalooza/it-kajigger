//! The observer: `itkj-jit-broker.exe observe` (D28, `docs/jit-admin.md` section 11.3). WS5b.
//!
//! The broker starts it for one prompt as LocalSystem in the requester's session, on the prompt's desktop
//! (`WinSta0\Winlogon`, U5), to read what the elevation prompt shows through UI Automation (`crate::sys::uia`). It
//! answers once on its standard output with one [`RawReading`] as JSON and exits. It never sees a credential. It
//! reads first without operating any control. Only with `--open-details` (the first reading, at once after the
//! tile's selection; never later and never at release), only where the matrix row certifies it, and only if, read
//! from the prompt itself immediately before the action, our tile is the chosen credential ([`Chosen`]) and
//! keyboard focus is on our tile's item, it invokes the element with automation ID `ShowHideDetails` (found by ID
//! and control type, never by its text) once to read the path (`details_opened`). The prompt may settle after the
//! observer starts (lab 0.1.29: the guard never passed on its one reading), so it reads the guard again, reads only,
//! until it passes or [`GUARD_SETTLE`] after its own start ([`settle`]). If it never passes in that window it does not
//! open, then or later on that prompt, and says what it saw ([`GuardFacts`]); there is no second action and no
//! restoring of focus. It never types or sends
//! input; the only focus change it causes is the one Windows makes when the link is opened (D5, U4 as corrected by
//! the gate review, H21, H28, section 11.3). Fields found by position fail closed: a layout it does not know makes
//! the prompt `unidentified` (H22). The broker treats what it reports as untrusted text and decides the evidence
//! class itself.
//!
//! It first checks that the window the provider reported belongs to the verified `consent.exe` process, and it reads
//! only elements owned by that process. It reads first without operating any control. Only with `--open-details`
//! (the broker passes it for the first reading after `hello`, never at release, and only where the capability
//! matrix certifies the opening), when the path is not shown, and only if the prompt itself shows our tile as the
//! chosen credential ([`Chosen`]) with keyboard focus on its item, it invokes the prompt's own "Show more details"
//! (`ShowHideDetails`, found by automation ID and control type, never by its text) once and reads again
//! (gate review H21). If a check fails it does not open, and there is no retry. It operates no other control.
//!
//! [`parse`] turns a reading into the prompt's fields by structure: the text blocks before the details link, in
//! known layouts only (H22), and lines with a value shaped like a path or a class ID. Everything it returns is
//! untrusted text; the broker cleans and bounds it (`broker::native::observe`).

#[cfg(windows)]
pub mod launch;

#[cfg(test)]
mod h28;

use std::time::Duration;

use serde::{Deserialize, Serialize};

use kajigger_jit_common::states::PromptKind;

/// Control type IDs (UI Automation).
pub const TEXT: i32 = 50020;
pub const HYPERLINK: i32 = 50005;
pub const LIST: i32 = 50008;
pub const LIST_ITEM: i32 = 50007;

/// The prompt's details link: the anchor of every known layout.
pub const DETAILS_LINK_ID: &str = "ShowHideDetails";
/// Lines "Show more details" reveals.
pub const EXPANDED_LINE_ID: &str = "ExpandedTextLine";
/// The list of credential tiles under "More choices".
pub const CREDENTIALS_LIST_ID: &str = "CredentialsList";
/// Our tile's title field (`jit-elevprov` `FID_TITLE` = 2), as the prompt names it.
pub const OUR_TITLE_FIELD_ID: &str = "StaticTextField_2";
/// Our tile's title (`jit-elevprov` `fields::TITLE`). Our own text, so matching it is not reading Windows' wording.
pub const OUR_TITLE: &str = "Request access from IT";

/// "More choices": the chosen tile shows above it, in the prompt's main area.
pub const MORE_CHOICES_ID: &str = "ChooseAnotherOption";

/// How long after the observer's start the guard may still pass (lab 0.1.29): read again, reads only, every
/// [`GUARD_POLL`]. Fixed and short, so it is still at once after the selection (U8): it cannot keep the prompt open.
pub const GUARD_SETTLE: Duration = Duration::from_millis(1_500);
pub const GUARD_POLL: Duration = Duration::from_millis(150);

/// Bounds of one reading.
pub const MAX_NODES: usize = 1_500;
pub const MAX_DEPTH: usize = 40;
pub const MAX_CHILDREN: usize = 200;
/// The longest text of one element read whole (Windows' longest command line and its label); a longer one damages the
/// reading.
pub const MAX_NAME_CHARS: usize = 33_000;
/// Bytes the broker accepts from the observer.
pub const MAX_OUTPUT: usize = 512 * 1024;

/// What the observer read, as read. Untrusted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawReading {
    /// The window and the elements read belong to the host process, and the tree could be read.
    pub read: bool,
    /// Why nothing was read (for the log).
    #[serde(default)]
    pub error: Option<String>,
    /// The details link was found.
    #[serde(default)]
    pub anchor: bool,
    /// Text blocks at the link's level before it, in order, other than revealed lines.
    #[serde(default)]
    pub blocks: Vec<String>,
    /// Revealed lines (`ExpandedTextLine`) at the link's level before it, in order.
    #[serde(default)]
    pub details: Vec<String>,
    /// The observer opened "Show more details".
    #[serde(default)]
    pub details_opened: bool,
    /// Why it did not open them when asked to (for the log and the observation): the guard's failed check and what it
    /// saw ([`GuardFacts`]).
    #[serde(default)]
    pub not_opened: Option<String>,
    /// When it opened them: after how many readings of the guard, and how long after its start (for the log).
    #[serde(default)]
    pub guard_passed: Option<String>,
    /// A text of the prompt was not valid UTF-16 or was too long to read whole: the reading is an unknown layout
    /// (WS4 N3), never a lossy or cut copy.
    #[serde(default)]
    pub damaged: bool,
}

/// One element of the prompt, as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub depth: usize,
    pub control_type: i32,
    pub automation_id: String,
    pub name: String,
    /// `SelectionItem.IsSelected`, for list items.
    pub selected: Option<bool>,
    pub focused: bool,
    /// One of its texts was not valid UTF-16 or too long; it was left empty (see [`RawReading::damaged`]).
    pub damaged: bool,
}

/// The text blocks and revealed lines before the details link, at its level (siblings before it), as in
/// [`RawReading`]. `None` without a details link.
pub fn extract(nodes: &[Node]) -> Option<(Vec<String>, Vec<String>)> {
    let link = nodes
        .iter()
        .position(|n| n.automation_id == DETAILS_LINK_ID && n.control_type == HYPERLINK)?;
    let depth = nodes[link].depth;
    let mut blocks = Vec::new();
    let mut details = Vec::new();
    for n in nodes[..link].iter().rev() {
        if n.depth < depth {
            break;
        }
        if n.depth != depth || n.control_type != TEXT {
            continue;
        }
        // Blank blocks count too: a program name of white space must not move the publisher into its place.
        if n.automation_id == EXPANDED_LINE_ID {
            details.push(n.name.clone());
        } else {
            blocks.push(n.name.clone());
        }
    }
    blocks.reverse();
    details.reverse();
    Some((blocks, details))
}

/// Our tile's item in the credentials list: a list item of `CredentialsList` holding our title field with our
/// title.
pub fn our_item(nodes: &[Node]) -> Option<usize> {
    let list = nodes
        .iter()
        .position(|n| n.automation_id == CREDENTIALS_LIST_ID && n.control_type == LIST)?;
    let list_depth = nodes[list].depth;
    let mut item = None;
    for (i, n) in nodes.iter().enumerate().skip(list + 1) {
        if n.depth <= list_depth {
            break;
        }
        if n.depth == list_depth + 1 {
            item = (n.control_type == LIST_ITEM).then_some(i);
            continue;
        }
        if n.automation_id == OUR_TITLE_FIELD_ID && n.control_type == TEXT && n.name == OUR_TITLE {
            return item;
        }
    }
    None
}

/// How the prompt showed our tile as the chosen credential when the guard passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chosen {
    /// Our item of the credentials list reports itself selected (`SelectionItem.IsSelected`): the user picked it
    /// under "More choices" (the prototype's readings).
    Selected,
    /// No item of the list reports itself selected, and our tile is the one the prompt shows in its main area,
    /// before "More choices". A prompt that opens with our tile reads like this: Windows chose the tile, so the list
    /// marks nothing (first readings on a device, Windows 11 build 26300, domain-joined, broker 0.1.53: nine of nine
    /// readings in the guard's window).
    MainArea,
}

/// The guard right before opening "Show more details" (H21): our tile is the chosen credential ([`Chosen`]) and
/// keyboard focus is on its item of the credentials list, read from the prompt itself. `Err` names the check that
/// failed. An item whose selection cannot be read is not chosen, whatever else shows.
pub fn may_open(nodes: &[Node]) -> Result<Chosen, &'static str> {
    let item = our_item(nodes).ok_or("our tile is not in the credentials list")?;
    let chosen = match nodes[item].selected {
        Some(true) => Chosen::Selected,
        Some(false) => {
            let seen = guard_facts(nodes);
            if !seen.selected_items.is_empty() || !seen.in_main_area {
                return Err("our tile is not the selected credential");
            }
            Chosen::MainArea
        }
        None => return Err("our tile is not the selected credential"),
    };
    if !nodes[item].focused {
        return Err("keyboard focus is not on our tile");
    }
    Ok(chosen)
}

/// What the guard saw on one reading, for the log (lab 0.1.29): states, positions, control types and automation IDs,
/// never a name or a text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardFacts {
    /// The items of the credentials list (0 when it is not in the tree), our item's position (from 1), and the
    /// positions of the items that report themselves selected.
    pub items: usize,
    pub ours_at: Option<usize>,
    pub selected_items: Vec<usize>,
    /// Our item's `SelectionItem.IsSelected` (`None`: unreadable) and keyboard focus.
    pub selected: Option<bool>,
    pub focused: bool,
    /// Our title shows outside the list, before "More choices": the prototype's test of the chosen tile.
    pub in_main_area: bool,
    /// The element with keyboard focus: its control type, its automation ID (printable ASCII, at most 64), and
    /// whether it is our item or inside it.
    pub focus: Option<(i32, String, bool)>,
}

impl std::fmt::Display for GuardFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let yes = |b: bool| if b { "yes" } else { "no" };
        let selected = match self.selected {
            Some(b) => yes(b),
            None => "unreadable",
        };
        write!(f, "list: {} items, ours ", self.items)?;
        match self.ours_at {
            Some(i) => write!(f, "{i}")?,
            None => write!(f, "absent")?,
        }
        write!(
            f,
            ", selected {:?}; ours selected {selected}, focused {}; our title in the main area {}; focus ",
            self.selected_items,
            yes(self.focused),
            yes(self.in_main_area)
        )?;
        match &self.focus {
            Some((t, id, inside)) => write!(
                f,
                "control type {t} id {id:?}{}",
                if *inside { " (our item)" } else { "" }
            ),
            None => write!(f, "none read"),
        }
    }
}

/// What the guard sees in a reading ([`GuardFacts`]).
pub fn guard_facts(nodes: &[Node]) -> GuardFacts {
    let mut g = GuardFacts::default();
    let ours = our_item(nodes);
    let list = nodes
        .iter()
        .position(|n| n.automation_id == CREDENTIALS_LIST_ID && n.control_type == LIST);
    // The list's subtree: from the list to the next node at its depth or above.
    let list_range = list.map(|l| {
        let depth = nodes[l].depth;
        let end = nodes[l + 1..]
            .iter()
            .position(|n| n.depth <= depth)
            .map_or(nodes.len(), |i| l + 1 + i);
        (l, end)
    });
    if let Some((l, end)) = list_range {
        let depth = nodes[l].depth;
        for (i, n) in nodes[l + 1..end].iter().enumerate() {
            if n.depth != depth + 1 || n.control_type != LIST_ITEM {
                continue;
            }
            g.items += 1;
            if n.selected == Some(true) {
                g.selected_items.push(g.items);
            }
            if ours == Some(l + 1 + i) {
                g.ours_at = Some(g.items);
            }
        }
    }
    if let Some(i) = ours {
        g.selected = nodes[i].selected;
        g.focused = nodes[i].focused;
    }
    let more = nodes
        .iter()
        .position(|n| n.automation_id == MORE_CHOICES_ID)
        .unwrap_or(nodes.len());
    let in_list = |i: usize| list_range.is_some_and(|(l, end)| i >= l && i < end);
    g.in_main_area = nodes[..more].iter().enumerate().any(|(i, n)| {
        !in_list(i) && n.automation_id == OUR_TITLE_FIELD_ID && n.control_type == TEXT && n.name == OUR_TITLE
    });
    // Our item's subtree, for "inside our item".
    let ours_range = ours.map(|o| {
        let depth = nodes[o].depth;
        let end = nodes[o + 1..]
            .iter()
            .position(|n| n.depth <= depth)
            .map_or(nodes.len(), |i| o + 1 + i);
        (o, end)
    });
    g.focus = nodes.iter().position(|n| n.focused).map(|i| {
        let id: String = nodes[i]
            .automation_id
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(64)
            .collect();
        (
            nodes[i].control_type,
            id,
            ours_range.is_some_and(|(o, end)| i >= o && i < end),
        )
    });
    g
}

/// One check of the guard over successive fresh readings (lab 0.1.29): the first reading for which `check` passes,
/// or the last one and why it failed once `expired` says the window is over. It reads only; the caller acts at most
/// once, on the reading returned.
pub struct Settled<R> {
    pub reading: R,
    pub passed: Result<(), String>,
    /// How many readings were checked.
    pub readings: usize,
}

pub fn settle<R>(
    mut read: impl FnMut() -> R,
    check: impl Fn(&R) -> Result<(), String>,
    mut expired: impl FnMut() -> bool,
    mut pause: impl FnMut(),
) -> Settled<R> {
    let mut readings = 0;
    loop {
        let reading = read();
        readings += 1;
        match check(&reading) {
            Ok(()) => {
                return Settled {
                    reading,
                    passed: Ok(()),
                    readings,
                }
            }
            Err(why) if expired() => {
                return Settled {
                    reading,
                    passed: Err(why),
                    readings,
                }
            }
            Err(_) => pause(),
        }
    }
}

/// The guard's check with what it saw when it fails ([`may_open`], [`guard_facts`]).
pub fn guard_check(nodes: &[Node]) -> Result<(), String> {
    may_open(nodes)
        .map(|_| ())
        .map_err(|why| format!("{why} ({})", guard_facts(nodes)))
}

/// The prompt's fields, found by structure. Text exactly as read: nothing cleaned, trimmed or cut, apart from the one
/// space that separates a label from its value (`evidence::observed` decides what cleaning would change).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    /// The reading matched a known layout (H22). Without it no field below is set.
    pub known_layout: bool,
    pub program_name: Option<String>,
    pub publisher: Option<String>,
    pub origin: Option<String>,
    /// The program location line: a path, then the command line after it.
    pub location: Option<String>,
    /// A Windows Installer package's path (the last line of its multi-line location).
    pub package: Option<String>,
    /// A COM elevation's class ID.
    pub clsid: Option<String>,
}

/// Splits a labeled line ("Publisher: Contoso") at its first colon. The label is Windows' wording in the user's
/// language and decides nothing; a line without a plausible label has none. The value is kept exactly as read after
/// the one space that follows the colon: more white space, or white space at its end, stays, and counts as text the
/// prompt padded (security review F3).
pub fn split_label(line: &str) -> (Option<&str>, &str) {
    let Some((i, c)) = line.char_indices().find(|&(_, c)| c == ':' || c == '\u{ff1a}') else {
        return (None, line);
    };
    let label = line[..i].trim();
    let plausible =
        label.chars().count() >= 2 && label.chars().count() <= 40 && !label.contains(['\\', '"', '\n', '\r', '{']);
    if !plausible {
        return (None, line);
    }
    let value = &line[i + c.len_utf8()..];
    (Some(label), value.strip_prefix(' ').unwrap_or(value))
}

/// Whether a value starts like a full drive path, quoted or not (`"C:\...` or `C:\...`).
pub fn starts_with_drive_path(value: &str) -> bool {
    let v = value.strip_prefix('"').unwrap_or(value);
    let mut chars = v.chars();
    matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(d), Some(':'), Some('\\')) if d.is_ascii_alphabetic()
    )
}

/// A class ID, exactly `{8-4-4-4-12}` hexadecimal digits and nothing around it.
pub fn clsid_of(value: &str) -> Option<String> {
    let v = value;
    let inner = v.strip_prefix('{')?.strip_suffix('}')?;
    let groups: Vec<&str> = inner.split('-').collect();
    let shape = [8, 4, 4, 4, 12];
    let ok = groups.len() == shape.len()
        && groups
            .iter()
            .zip(shape)
            .all(|(g, n)| g.len() == n && g.chars().all(|c| c.is_ascii_hexdigit()));
    ok.then(|| v.to_string())
}

/// What a location value names: a program's command line (one line, kept whole), or an installer package (several
/// lines: the package's action, version, publisher, language, then its path). Either must start with a drive path
/// exactly as read.
fn location_of(value: &str) -> (Option<String>, Option<String>) {
    if !value.contains(['\n', '\r']) {
        return match starts_with_drive_path(value) {
            true => (Some(value.to_string()), None),
            false => (None, None),
        };
    }
    let lines: Vec<&str> = value
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.trim().is_empty())
        .collect();
    match lines.as_slice() {
        [_, .., last] if starts_with_drive_path(last) => (None, Some(last.to_string())),
        _ => (None, None),
    }
}

/// A location line taken apart as strictly as `evidence::observed` does (gate review H23): a quoted first token
/// followed by nothing or by one space and the command line, kept as read; or an unquoted line that is one path, with
/// an empty command line. `None` for anything else.
pub fn split_line(line: &str) -> Option<(&str, &str)> {
    if let Some(rest) = line.strip_prefix('"') {
        let end = rest.find('"')?;
        let (path, after) = (&rest[..end], &rest[end + 1..]);
        if path.is_empty() || path.trim() != path {
            return None;
        }
        return match after.strip_prefix(' ') {
            Some(arguments) => Some((path, arguments)),
            None if after.is_empty() => Some((path, "")),
            None => None,
        };
    }
    (!line.is_empty() && !line.contains('"') && line.trim() == line).then_some((line, ""))
}

/// The program path of a location line ([`split_line`]).
pub fn program_path(line: &str) -> Option<&str> {
    split_line(line).map(|(path, _)| path)
}

/// The prompt's kind, only from a positive reading, never by elimination (section 11.3, N10): a class ID is COM
/// elevation; an installer package's line, or a program path ending in `.msi`, is an installer package; a program
/// path ending in `.exe` is a program, or a packaged app under `\WindowsApps\`. Anything else is `unknown`.
pub fn kind_of(p: &Parsed) -> PromptKind {
    if !p.known_layout {
        return PromptKind::Unknown;
    }
    if p.clsid.is_some() {
        return PromptKind::ComClass;
    }
    if p.package.is_some() {
        return PromptKind::InstallerPackage;
    }
    let Some(path) = p.location.as_deref().and_then(program_path) else {
        return PromptKind::Unknown;
    };
    let lower = path.to_lowercase();
    if lower.ends_with(".msi") {
        PromptKind::InstallerPackage
    } else if lower.ends_with(".exe") && lower.contains("\\windowsapps\\") {
        PromptKind::PackagedApp
    } else if lower.ends_with(".exe") {
        PromptKind::Program
    } else {
        PromptKind::Unknown
    }
}

/// The prompt's fields from a reading. Known layouts (prototype readings on Windows 11 25H2), all anchored on the
/// details link:
/// - three blocks: the question, the program name, the publisher line;
/// - four blocks: the same, then the origin line or the program location line (a value that is a path).
///
/// The publisher, origin and location lines must carry a label. Anything else is an unknown layout (H22), and
/// nothing is taken from it. Revealed lines add the program location (a path value), an installer package's path,
/// or a class ID. Two different locations are an unknown layout too.
pub fn parse(r: &RawReading) -> Parsed {
    let unknown = Parsed::default();
    if !r.read || !r.anchor {
        return unknown;
    }
    let mut p = Parsed::default();
    let labeled = |line: &str| -> Option<String> {
        match split_label(line) {
            (Some(_), value) => Some(value.to_string()),
            (None, _) => None,
        }
    };
    match r.blocks.as_slice() {
        [_question, name, publisher] => {
            p.program_name = Some(name.clone());
            let Some(publisher) = labeled(publisher) else {
                return unknown;
            };
            p.publisher = Some(publisher);
        }
        [_question, name, publisher, fourth] => {
            p.program_name = Some(name.clone());
            let (Some(publisher), Some(fourth)) = (labeled(publisher), labeled(fourth)) else {
                return unknown;
            };
            p.publisher = Some(publisher);
            match location_of(&fourth) {
                (Some(location), _) => p.location = Some(location),
                (None, Some(_)) => return unknown,
                (None, None) => p.origin = Some(fourth),
            }
        }
        _ => return unknown,
    }
    for line in &r.details {
        let Some(value) = labeled(line) else { continue };
        if let Some(clsid) = clsid_of(&value) {
            if p.clsid.replace(clsid.clone()).is_some_and(|old| old != clsid) {
                return unknown;
            }
            continue;
        }
        match location_of(&value) {
            (Some(location), _) => {
                if p.location.as_ref().is_some_and(|old| *old != location) {
                    return unknown;
                }
                p.location = Some(location);
            }
            (None, Some(package)) => {
                if p.package.replace(package.clone()).is_some_and(|old| old != package) {
                    return unknown;
                }
            }
            (None, None) => {}
        }
    }
    if p.clsid.is_some() && (p.location.is_some() || p.package.is_some()) {
        return unknown;
    }
    p.known_layout = true;
    p
}

/// Whether the reading shows where the program is (so there is nothing to open "Show more details" for).
pub fn shows_location(r: &RawReading) -> bool {
    let p = parse(r);
    p.location.is_some() || p.package.is_some() || p.clsid.is_some()
}

/// `observe <session-id> <host-pid> <window> [--open-details]`.
pub fn main(args: &[String]) -> i32 {
    let parsed = match args {
        [session, pid, window, rest @ ..] if rest.len() <= 1 => (
            session.parse::<u32>().ok(),
            pid.parse::<u32>().ok(),
            window.parse::<u64>().ok(),
            match rest {
                [] => Some(false),
                [flag] if flag == "--open-details" => Some(true),
                _ => None,
            },
        ),
        _ => (None, None, None, None),
    };
    let (Some(session), Some(pid), Some(window), Some(open)) = parsed else {
        eprintln!("usage: itkj-jit-broker observe <session-id> <host-pid> <window> [--open-details]");
        return 2;
    };
    let reading = read(session, pid, window, open);
    match serde_json::to_string(&reading) {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(_) => 1,
    }
}

#[cfg(windows)]
fn read(session: u32, pid: u32, window: u64, open: bool) -> RawReading {
    crate::sys::uia::observe(session, pid, window, open)
}

#[cfg(not(windows))]
fn read(_session: u32, _pid: u32, _window: u64, _open: bool) -> RawReading {
    RawReading {
        error: Some("not supported on this platform".into()),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(depth: usize, control_type: i32, id: &str, name: &str) -> Node {
        Node {
            depth,
            control_type,
            automation_id: id.into(),
            name: name.into(),
            ..Default::default()
        }
    }

    /// The prompt of an unsigned program with "More choices" open and our tile selected (prototype dump
    /// `explore2-more.json`, trimmed).
    fn unsigned_prompt() -> Vec<Node> {
        let mut v = vec![
            n(0, 50032, "", "User Account Control"),
            n(1, TEXT, "", "User Account Control"),
            n(1, 50033, "", ""),
            n(
                2,
                TEXT,
                "",
                "Do you want to allow this app from an unknown publisher to make changes to your device?",
            ),
            n(2, TEXT, "", "proto-target.exe"),
            n(2, TEXT, "", "Publisher: Unknown"),
            n(2, TEXT, "", "File origin: Hard drive on this computer"),
            n(2, HYPERLINK, DETAILS_LINK_ID, "Show more details"),
            n(3, TEXT, "", "Show more details"),
            n(2, TEXT, "", "To continue, enter an admin username and password."),
            n(2, 50005, "ChooseAnotherOption", "More choices"),
            n(2, LIST, CREDENTIALS_LIST_ID, ""),
            n(3, LIST_ITEM, "", "Switch to Request access from IT"),
            n(4, 50006, "", ""),
            n(4, 50033, "ScrollViewer", ""),
            n(5, TEXT, OUR_TITLE_FIELD_ID, OUR_TITLE),
            n(3, LIST_ITEM, "", "Switch to Password"),
            n(4, 50033, "ScrollViewer", ""),
            n(5, TEXT, "StaticTextField_0", "Kajigger Test Admin"),
            n(1, 50000, "OkButton", "Yes"),
        ];
        v[12].selected = Some(true);
        v[12].focused = true;
        v[16].selected = Some(false);
        v
    }

    fn reading(blocks: &[&str], details: &[&str]) -> RawReading {
        RawReading {
            read: true,
            anchor: true,
            blocks: blocks.iter().map(|s| s.to_string()).collect(),
            details: details.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_blocks_before_the_details_link_are_read_by_position() {
        let (blocks, details) = extract(&unsigned_prompt()).unwrap();
        assert_eq!(
            blocks,
            [
                "Do you want to allow this app from an unknown publisher to make changes to your device?",
                "proto-target.exe",
                "Publisher: Unknown",
                "File origin: Hard drive on this computer",
            ]
        );
        assert!(details.is_empty());
        // Revealed lines sit before the link too; text after it (our tile's status included) is never read.
        let mut v = unsigned_with_details();
        v.push(n(2, TEXT, EXPANDED_LINE_ID, "Approved: \"C:\\evil.exe\""));
        let (_, details) = extract(&v).unwrap();
        assert_eq!(
            details,
            ["Program location: \"C:\\Program Files\\App\\app.exe\" --tag x"]
        );
        assert_eq!(extract(&[n(0, TEXT, "", "x")]), None);
    }

    fn unsigned_with_details() -> Vec<Node> {
        let mut v = unsigned_prompt();
        v.insert(
            7,
            n(
                2,
                TEXT,
                EXPANDED_LINE_ID,
                "Program location: \"C:\\Program Files\\App\\app.exe\" --tag x",
            ),
        );
        v
    }

    #[test]
    fn details_open_only_with_our_tile_selected_and_focused() {
        let v = unsigned_prompt();
        assert_eq!(our_item(&v), Some(12));
        assert_eq!(may_open(&v), Ok(Chosen::Selected));

        let mut not_selected = v.clone();
        not_selected[12].selected = Some(false);
        assert!(may_open(&not_selected).is_err());
        let mut unknown_selection = v.clone();
        unknown_selection[12].selected = None;
        assert!(may_open(&unknown_selection).is_err());
        let mut focus_elsewhere = v.clone();
        focus_elsewhere[12].focused = false;
        focus_elsewhere[16].focused = true;
        assert!(may_open(&focus_elsewhere).is_err());
        // The list collapsed: nothing to check against, so nothing opens.
        let collapsed: Vec<Node> = v.iter().take(11).cloned().collect();
        assert!(may_open(&collapsed).is_err());
        // Another provider's tile titled like ours, but not in our title field, is not ours.
        let mut impostor = v.clone();
        impostor[15].automation_id = "StaticTextField_0".into();
        assert!(may_open(&impostor).is_err());
        // The check the observer runs is exactly this guard, with what it saw added (lab 0.1.29).
        for x in [
            &v,
            &not_selected,
            &unknown_selection,
            &focus_elsewhere,
            &collapsed,
            &impostor,
        ] {
            assert_eq!(guard_check(x).is_ok(), may_open(x).is_ok());
        }
    }

    /// The prompt with no item of the list reporting itself selected; focus stays on our item.
    fn not_marked(v: &[Node]) -> Vec<Node> {
        let mut v = v.to_vec();
        v[12].selected = Some(false);
        v
    }

    /// A prompt that opens with our tile (first readings on a device, Windows 11 build 26300, domain-joined): the
    /// list marks no item as selected, our tile shows in the main area before "More choices", and keyboard focus is
    /// on our item. That is our tile chosen. The same list with another tile in the main area, or with another item
    /// marked, is not.
    #[test]
    fn a_tile_the_prompt_opened_with_is_chosen_by_the_main_area() {
        let mut opened = not_marked(&unsigned_prompt());
        opened.insert(9, n(2, TEXT, OUR_TITLE_FIELD_ID, OUR_TITLE));
        // The window reports keyboard focus too, as the device's reading did.
        opened[0].focused = true;
        assert_eq!(our_item(&opened), Some(13));
        assert_eq!(may_open(&opened), Ok(Chosen::MainArea));
        assert_eq!(guard_check(&opened), Ok(()));

        // Another tile's title in the main area: ours is not the one shown.
        let mut other_shown = opened.clone();
        other_shown[9] = n(2, TEXT, "StaticTextField_0", "Kajigger Test Admin");
        assert!(may_open(&other_shown).is_err());
        // Our title after "More choices" and outside the list is not the main area.
        let mut after_more = not_marked(&unsigned_prompt());
        after_more.push(n(2, TEXT, OUR_TITLE_FIELD_ID, OUR_TITLE));
        assert!(may_open(&after_more).is_err());
        // Another item marked selected: the list says which tile is chosen, and it is not ours.
        let mut other_marked = opened.clone();
        other_marked[17].selected = Some(true);
        assert!(may_open(&other_marked).is_err());
        // Our item's selection unreadable: not chosen, whatever the main area shows.
        let mut unreadable = opened.clone();
        unreadable[13].selected = None;
        assert!(may_open(&unreadable).is_err());
        // Focus elsewhere: the user moved on.
        let mut moved = opened.clone();
        moved[13].focused = false;
        moved[17].focused = true;
        assert_eq!(may_open(&moved), Err("keyboard focus is not on our tile"));
    }

    /// Lab 0.1.29: what the guard saw is said, with no name or text.
    #[test]
    fn the_guard_says_what_it_saw() {
        let v = unsigned_prompt();
        let g = guard_facts(&v);
        assert_eq!(
            (
                g.items,
                g.ours_at,
                g.selected_items.clone(),
                g.selected,
                g.focused,
                g.in_main_area
            ),
            (2, Some(1), vec![1], Some(true), true, false)
        );
        assert_eq!(g.focus, Some((LIST_ITEM, String::new(), true)));
        assert_eq!(guard_check(&v), Ok(()));
        // The chosen tile in the main area, the list not reporting it, focus on a field of the main area: chosen, but
        // focus is not on our item.
        let mut chosen = v.clone();
        chosen.insert(9, n(2, TEXT, OUR_TITLE_FIELD_ID, OUR_TITLE));
        chosen[13].selected = Some(false);
        chosen[13].focused = false;
        chosen[9].focused = true;
        let g = guard_facts(&chosen);
        assert!(g.in_main_area && g.selected_items.is_empty() && g.selected == Some(false));
        assert_eq!(g.focus, Some((TEXT, OUR_TITLE_FIELD_ID.into(), false)));
        let why = guard_check(&chosen).unwrap_err();
        assert!(why.starts_with("keyboard focus is not on our tile (list: 2 items, ours 1, selected []"));
        assert!(why.contains("our title in the main area yes"), "{why}");
        // Not chosen at all: the list marks nothing and the main area does not show our tile.
        let why = guard_check(&not_marked(&v)).unwrap_err();
        assert!(why.starts_with("our tile is not the selected credential (list: 2 items, ours 1, selected []"));
        assert!(why.contains("our title in the main area no"), "{why}");
        // A user's text never reaches the facts: names are not read, and an ID is cut to printable ASCII.
        let mut odd = v.clone();
        odd[12].automation_id = format!("{}{}{}", "x".repeat(70), char::from_u32(0x202e).unwrap(), "y");
        let g = guard_facts(&odd);
        assert_eq!(g.focus.unwrap().1.len(), 64);
        // Without the list nothing is said about it.
        let collapsed: Vec<Node> = v.iter().take(11).cloned().collect();
        assert_eq!(guard_facts(&collapsed).items, 0);
        assert!(guard_check(&collapsed).unwrap_err().contains("ours absent"));
    }

    /// Lab 0.1.29: the guard is read again until it passes or its window ends, and the caller gets one reading to act
    /// on.
    #[test]
    fn the_guard_settles_within_its_window_only() {
        let mut v = unsigned_prompt();
        v[12].selected = Some(false);
        let mut ok = unsigned_prompt();
        ok[0].name = "the reading that passed".into();
        // Passes on the third reading, before the window ends.
        let mut n = 0;
        let s = settle(
            || {
                n += 1;
                if n >= 3 {
                    ok.clone()
                } else {
                    v.clone()
                }
            },
            |r| guard_check(r),
            || false,
            || {},
        );
        assert_eq!((s.passed.clone(), s.readings), (Ok(()), 3));
        assert_eq!(s.reading[0].name, "the reading that passed");
        // Never passes: it stops when the window ends, with the last reading's reason.
        let mut checks = 0;
        let mut pauses = 0;
        let s = settle(
            || v.clone(),
            |r| guard_check(r),
            || {
                checks += 1;
                checks >= 4
            },
            || pauses += 1,
        );
        assert_eq!((s.readings, pauses), (4, 3));
        assert!(s
            .passed
            .unwrap_err()
            .starts_with("our tile is not the selected credential"));
        // A reading that passes after the window would have ended is never reached.
        let mut n = 0;
        let s = settle(
            || {
                n += 1;
                if n >= 3 {
                    ok.clone()
                } else {
                    v.clone()
                }
            },
            |r| guard_check(r),
            || true,
            || {},
        );
        assert_eq!(s.readings, 1);
        assert!(s.passed.is_err());
    }

    /// After a mouse pick (P's harness: the wheel scrolls the list, a click on the tile's center): the chosen tile
    /// shows in the main area, the list does not report our item selected, and keyboard focus is on the main area's
    /// tile, not on our list item. No device has shown this reading; the first device readings (build 26300) had
    /// focus on our list item ([`Chosen::MainArea`]), so a reading with focus anywhere else still opens nothing.
    fn mouse_pick() -> Vec<Node> {
        let mut v = unsigned_prompt();
        v.insert(9, n(2, TEXT, OUR_TITLE_FIELD_ID, OUR_TITLE));
        v[9].focused = true;
        v[13].selected = Some(false);
        v[13].focused = false;
        v
    }

    /// Lab 0.1.29 with P's answers: the reading sequences a mouse pick can give. The guard opens only on a reading
    /// that shows our tile chosen and our list item focused, never while another credential is (H21), and says what
    /// it saw otherwise.
    #[test]
    fn mouse_pick_sequences() {
        let run = |readings: Vec<Vec<Node>>, window: usize| {
            let mut i = 0;
            let mut checked = 0;
            settle(
                || {
                    let r = readings[i.min(readings.len() - 1)].clone();
                    i += 1;
                    r
                },
                |r| guard_check(r),
                || {
                    checked += 1;
                    checked >= window
                },
                || {},
            )
        };
        let pick = mouse_pick();
        // 1. The list never reports the pick, and focus stays in the main area: no opening within the window, and
        //    the facts show the pick in the main area with focus there.
        let s = run(vec![pick.clone()], 10);
        assert_eq!(s.readings, 10);
        let why = s.passed.unwrap_err();
        assert!(
            why.starts_with("keyboard focus is not on our tile (list: 2 items, ours 1, selected []"),
            "{why}"
        );
        assert!(
            why.contains("ours selected no, focused no; our title in the main area yes"),
            "{why}"
        );
        assert!(
            why.ends_with(&format!("focus control type {TEXT} id {OUR_TITLE_FIELD_ID:?})")),
            "{why}"
        );
        // The selection unreadable on our item: said as such.
        let mut unreadable = pick.clone();
        unreadable[13].selected = None;
        assert!(run(vec![unreadable], 3)
            .passed
            .unwrap_err()
            .contains("ours selected unreadable"));
        // 2. The list catches up on the third reading: it opens then, on that reading.
        let mut caught_up = pick.clone();
        caught_up[13].selected = Some(true);
        caught_up[13].focused = true;
        caught_up[9].focused = false;
        let s = run(vec![pick.clone(), pick.clone(), caught_up.clone()], 10);
        assert_eq!((s.passed, s.readings), (Ok(()), 3));
        assert_eq!(s.reading, caught_up);
        // 3. Selected, but focus stays in the main area: no opening.
        let mut unfocused = caught_up.clone();
        unfocused[13].focused = false;
        unfocused[9].focused = true;
        let why = run(vec![unfocused], 5).passed.unwrap_err();
        assert!(why.starts_with("keyboard focus is not on our tile"), "{why}");
        // 4. The user picked the password credential instead: never opened, whatever focus does (H21).
        let mut other = unsigned_prompt();
        other[12].selected = Some(false);
        other[12].focused = false;
        other[16].selected = Some(true);
        other[16].focused = true;
        let s = run(vec![other.clone(), other], 10);
        assert_eq!(s.readings, 10);
        let why = s.passed.unwrap_err();
        assert!(why.contains("selected [2]; ours selected no, focused no"), "{why}");
        // 5. Our item selected while focus is on the other credential's item: no opening.
        let mut split = unsigned_prompt();
        split[12].focused = false;
        split[16].focused = true;
        let why = run(vec![split], 3).passed.unwrap_err();
        assert!(why.starts_with("keyboard focus is not on our tile"), "{why}");
        assert!(
            why.ends_with(&format!("focus control type {LIST_ITEM} id \"\")")),
            "{why}"
        );
    }

    #[test]
    fn known_layouts_give_their_fields() {
        let unsigned = parse(&reading(
            &[
                "Q?",
                "proto-target.exe",
                "Publisher: Unknown",
                "File origin: Hard drive on this computer",
            ],
            &[],
        ));
        assert!(unsigned.known_layout);
        assert_eq!(unsigned.program_name.as_deref(), Some("proto-target.exe"));
        assert_eq!(unsigned.publisher.as_deref(), Some("Unknown"));
        assert_eq!(unsigned.origin.as_deref(), Some("Hard drive on this computer"));
        assert_eq!(unsigned.location, None);

        let windows = parse(&reading(
            &[
                "Q?",
                "Microsoft Management Console",
                "Verified publisher: Microsoft Windows",
            ],
            &["Program location: \"C:\\Windows\\System32\\mmc.exe\" services.msc"],
        ));
        assert!(windows.known_layout);
        assert_eq!(windows.publisher.as_deref(), Some("Microsoft Windows"));
        assert_eq!(
            windows.location.as_deref(),
            Some("\"C:\\Windows\\System32\\mmc.exe\" services.msc")
        );

        let location_shown = parse(&reading(
            &[
                "Q?",
                "Microsoft Management Console",
                "Verified publisher: Microsoft Windows",
                "Program location: \"C:\\Windows\\System32\\mmc.exe\" services.msc",
            ],
            &[],
        ));
        assert_eq!(location_shown.origin, None);
        assert!(location_shown.location.is_some());

        let package = parse(&reading(
            &[
                "Q?",
                "C:\\itkj\\pkg\\proto.msi",
                "Publisher: Unknown",
                "File origin: Hard drive on this computer",
            ],
            &["Program location: Install\n1.0.0.0\nITKJ Lab\nEnglish (United States)\nC:\\itkj\\pkg\\proto.msi"],
        ));
        assert_eq!(package.package.as_deref(), Some("C:\\itkj\\pkg\\proto.msi"));
        assert_eq!(package.location, None);

        let com = parse(&reading(
            &["Q?", "File Operation", "Verified publisher: Microsoft Windows"],
            &["CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}"],
        ));
        assert_eq!(com.clsid.as_deref(), Some("{3AD05575-8857-4850-9277-11B85BDB8E09}"));
        assert!(shows_location(&reading(
            &["Q?", "File Operation", "Verified publisher: Microsoft Windows"],
            &["CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}"],
        )));
    }

    #[test]
    fn unknown_layouts_give_nothing() {
        for r in [
            RawReading::default(),
            RawReading {
                anchor: false,
                ..reading(&["Q?", "a.exe", "Publisher: X"], &[])
            },
            reading(&["Q?", "a.exe"], &[]),
            reading(&["Q?", "a.exe", "Publisher: X", "Origin: Y", "Fifth: Z"], &[]),
            // A publisher line without a label.
            reading(&["Q?", "a.exe", "Contoso"], &[]),
            // Two different program locations.
            reading(
                &["Q?", "a.exe", "Publisher: X", "Program location: C:\\a.exe"],
                &["Program location: C:\\b.exe"],
            ),
            // A class ID and a program at once.
            reading(
                &["Q?", "a.exe", "Publisher: X"],
                &[
                    "Program location: C:\\a.exe",
                    "CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}",
                ],
            ),
        ] {
            assert_eq!(parse(&r), Parsed::default(), "{r:?}");
        }
    }

    #[test]
    fn hostile_text_cannot_move_a_field() {
        // A program name that imitates the publisher and location lines stays the program name: fields come from
        // their position, and the name block is never split.
        let p = parse(&reading(
            &[
                "Q?",
                "Publisher: Microsoft Windows\nProgram location: C:\\Windows\\System32\\cmd.exe",
                "Publisher: Unknown",
                "File origin: Hard drive on this computer",
            ],
            &[],
        ));
        assert!(p.known_layout);
        assert_eq!(p.publisher.as_deref(), Some("Unknown"));
        assert_eq!(p.location, None);
        // A drive letter is never taken for a label, and a quote ends any label.
        assert_eq!(split_label("C:\\a.exe"), (None, "C:\\a.exe"));
        assert_eq!(split_label("\"C:\\a b\\a.exe\" /x"), (None, "\"C:\\a b\\a.exe\" /x"));
        assert_eq!(
            split_label("Verified publisher: A: B"),
            (Some("Verified publisher"), "A: B")
        );
        assert_eq!(split_label("出版者\u{ff1a}Contoso"), (Some("出版者"), "Contoso"));
        assert_eq!(clsid_of("{3AD05575-8857-4850-9277-11B85BDB8E0}"), None);
        assert_eq!(clsid_of("{3AD05575-8857-4850-9277-11B85BDB8E0Z}"), None);
        assert!(!starts_with_drive_path("\\\\server\\share\\a.exe"));
        assert!(!starts_with_drive_path("1:\\a.exe"));
    }

    #[test]
    fn text_stays_as_read() {
        // Only the one space after the label goes; padding and a trailing space stay for the evidence check to see.
        assert_eq!(split_label("Publisher:  Contoso "), (Some("Publisher"), " Contoso "));
        let p = parse(&reading(
            &["Q?", " a.exe ", "Publisher: X"],
            &["Program location: \"C:\\a.exe\" /x "],
        ));
        assert_eq!(p.program_name.as_deref(), Some(" a.exe "));
        assert_eq!(p.location.as_deref(), Some("\"C:\\a.exe\" /x "));
        // A location padded in front is not a location.
        let padded = parse(&reading(
            &["Q?", "a.exe", "Publisher: X"],
            &["Program location:  C:\\a.exe"],
        ));
        assert_eq!(padded.location, None);
        // A class ID with anything around it is not a class ID.
        assert_eq!(clsid_of(" {3AD05575-8857-4850-9277-11B85BDB8E09}"), None);
        // A blank program name keeps its place, so the publisher cannot move into it.
        let mut v = unsigned_prompt();
        v[4].name = "   ".into();
        let (blocks, _) = extract(&v).unwrap();
        assert_eq!(blocks.len(), 4);
        let p = parse(&reading(&blocks.iter().map(String::as_str).collect::<Vec<_>>(), &[]));
        assert_eq!(p.program_name.as_deref(), Some("   "));
        assert_eq!(p.publisher.as_deref(), Some("Unknown"));
        // A blank publisher line has no label: an unknown layout.
        v[5].name = String::new();
        let (blocks, _) = extract(&v).unwrap();
        let p = parse(&reading(&blocks.iter().map(String::as_str).collect::<Vec<_>>(), &[]));
        assert!(!p.known_layout);
    }

    #[test]
    fn the_kind_comes_only_from_a_positive_reading() {
        let with = |details: &[&str]| parse(&reading(&["Q?", "a", "Publisher: X"], details));
        assert_eq!(
            kind_of(&with(&["Program location: \"C:\\Program Files\\A\\a.exe\" /x"])),
            PromptKind::Program
        );
        assert_eq!(kind_of(&with(&["Program location: C:\\A\\A.EXE"])), PromptKind::Program);
        assert_eq!(
            kind_of(&with(&[
                "Program location: \"C:\\Program Files\\WindowsApps\\P_1.0_x64__k\\a.exe\""
            ])),
            PromptKind::PackagedApp
        );
        assert_eq!(
            kind_of(&with(&["Program location: \"C:\\pkg\\a.msi\""])),
            PromptKind::InstallerPackage
        );
        assert_eq!(
            kind_of(&with(&["Program location: Install\n1.0\nX\nC:\\pkg\\a.msi"])),
            PromptKind::InstallerPackage
        );
        assert_eq!(
            kind_of(&with(&["CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}"])),
            PromptKind::ComClass
        );
        // Nothing shown, an unquoted line with arguments, a script, an unbalanced quote, text glued to the quote, or
        // an unknown layout: never `program` by elimination.
        for p in [
            with(&[]),
            with(&["Program location: C:\\A\\a.exe /x"]),
            with(&["Program location: \"C:\\A\\a.cmd\""]),
            with(&["Program location: \"C:\\A\\a.exe"]),
            with(&["Program location: \"C:\\A\\a.exe\"/x"]),
            with(&["Program location: \" C:\\A\\a.exe\""]),
            Parsed::default(),
        ] {
            assert_eq!(kind_of(&p), PromptKind::Unknown, "{p:?}");
        }
        assert_eq!(program_path("\"C:\\a b\\a.exe\" /x \"y\""), Some("C:\\a b\\a.exe"));
        assert_eq!(program_path("\"\""), None);
        assert_eq!(program_path(""), None);
    }

    #[test]
    fn observe_arguments_are_strict() {
        assert_eq!(main(&[]), 2);
        assert_eq!(main(&["1".into(), "x".into(), "3".into()]), 2);
        assert_eq!(main(&["1".into(), "2".into(), "3".into(), "--type".into()]), 2);
    }
}
