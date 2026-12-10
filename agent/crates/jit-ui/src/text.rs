//! Text handling that does not need Windows: cleaning untrusted text for display, times and countdowns, and the
//! Technician Mode hotkey. Everything here is covered by unit tests.

/// Longest text taken from the broker for one field. Branding, technician notes, and names are cut to this.
pub const MAX_NOTE: usize = 1000;
pub const MAX_NAME: usize = 200;
pub const MAX_LINE: usize = 300;

/// Characters that change how surrounding text is drawn without being visible: bidirectional overrides and
/// isolates (which can make `exe.txt` look like `txt.exe`), zero-width spaces, and the byte order mark.
pub fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200B}' | '\u{200C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// The bidirectional controls: embeddings and overrides (LRE, RLE, PDF, LRO, RLO), isolates (LRI, RLI, FSI, PDI),
/// and the marks (LRM, RLM, ALM). In untrusted text they are shown escaped, never applied: a file name holding RLO
/// is shown with `[U+202E]` in it, so the name reads as it really is and the trick is visible.
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Other characters that are invisible or break lines where nothing shows it: the soft hyphen, the combining
/// grapheme joiner, the line and paragraph separators, the deprecated format controls (U+206A to U+206F), and the
/// blank fillers. Like the bidi controls, untrusted text shows them escaped.
pub fn is_hidden_other(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{206A}'..='\u{206F}' | '\u{3164}' | '\u{FFA0}'
    )
}

/// Untrusted text as plain text for a multi-line field: control characters and the other invisible formatting
/// characters removed, bidirectional controls and [`is_hidden_other`] escaped as visible `[U+XXXX]` text, line
/// breaks kept (at most two in a row), cut to `max` characters with an ellipsis. Nothing is ever interpreted as
/// markup or a link; the controls that show it draw text only.
pub fn plain(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut breaks = 0;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut buf = [0u8; 4];
    for c in normalized.chars() {
        let escaped;
        let shown: &str = match c {
            '\n' => "\n",
            '\t' => " ",
            c if is_bidi_control(c) || is_hidden_other(c) => {
                escaped = format!("[U+{:04X}]", c as u32);
                &escaped
            }
            c if c.is_control() || is_invisible_format(c) => continue,
            c => c.encode_utf8(&mut buf),
        };
        for c in shown.chars() {
            if c == '\n' {
                breaks += 1;
                if breaks > 2 {
                    continue;
                }
            } else {
                breaks = 0;
            }
            if count == max {
                out.push('\u{2026}');
                return out.trim_end().to_string();
            }
            out.push(c);
            count += 1;
        }
    }
    out.trim().to_string()
}

/// Like [`plain`] but on one line (line breaks become spaces).
pub fn line(text: &str, max: usize) -> String {
    let one: String = plain(text, max)
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .collect();
    one.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The left-to-right mark (U+200E): a zero-width, strongly left-to-right character that every Windows text
/// renderer draws as nothing, the GDI ones (edit controls, `DrawText`) included. The isolates (U+2066 to U+2069)
/// would be the modern choice, but GDI shows them as boxes.
const LRM: char = '\u{200E}';

/// Separators of a path or command line: drawn left to right between the segments.
fn is_separator(c: char) -> bool {
    matches!(c, '\\' | '/' | ':' | ' ')
}

/// A file path or command line for display: cleaned like [`line`] (so any bidi control in it is shown escaped,
/// never applied), then laid out left to right whatever the segments' scripts. An LRM opens and closes it and sits
/// on each side of every run of separators (`\`, `/`, `:`, and the spaces between arguments). Two right-to-left
/// folders in a row (Persian, Arabic, Hebrew) then cannot join across the neutral backslash into one right-to-left
/// run and swap places, and the path does not mix with the sentence around it. Empty stays empty. Every path, file
/// name, or command line the UI shows goes through here.
pub fn path(text: &str, max: usize) -> String {
    let clean = line(text, max);
    if clean.is_empty() {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 16);
    out.push(LRM);
    let mut prev: Option<bool> = None;
    for c in clean.chars() {
        let sep = is_separator(c);
        if prev.is_some_and(|p| p != sep) {
            out.push(LRM);
        }
        prev = Some(sep);
        out.push(c);
    }
    out.push(LRM);
    out
}

/// Private-use characters that hold the marks of [`path`] while text is cleaned again (see [`keep_paths`]).
const MARK_OPEN: char = '\u{E000}';
const MARK_SEGMENT: char = '\u{E001}';
const MARK_POP: char = '\u{E002}';

/// The run of one kind (separators or not) at the start of `s` and its length in bytes, if an LRM ends it. `None`
/// for an empty run, a run that changes kind or holds any invisible formatting or a line break, or no LRM.
fn read_run(s: &str) -> Option<(bool, usize)> {
    let first = s.chars().next()?;
    let kind = is_separator(first);
    for (i, c) in s.char_indices() {
        if c == LRM && i > 0 {
            return Some((kind, i));
        }
        if is_invisible_format(c) || c == '\n' || is_separator(c) != kind {
            return None;
        }
    }
    None
}

/// The marked form of one path from [`path`], starting right after its opening LRM: runs that alternate between
/// segments and separators, each followed by an LRM, the last LRM closing the path. Returns the marked text and the
/// bytes used, or `None` if the text is not that shape, so input that only looks like a path keeps nothing.
fn mark_path(after: &str) -> Option<(String, usize)> {
    let mut marked = String::new();
    let mut at = 0;
    let mut prev: Option<bool> = None;
    while let Some((kind, len)) = read_run(&after[at..]) {
        if prev == Some(kind) {
            break;
        }
        if prev.is_some() {
            marked.push(MARK_SEGMENT);
        }
        marked.push_str(&after[at..at + len]);
        at += len + LRM.len_utf8();
        prev = Some(kind);
    }
    prev?;
    marked.push(MARK_POP);
    Some((marked, at))
}

/// Cleans text that may hold paths from [`path`] again (a notification, cut to its own limit), keeping their
/// marks: `clean` is [`plain`] or [`line`]. Only the exact shape [`path`] writes keeps its LRMs; every other bidi
/// control, from untrusted input or a broken shape, is escaped as `clean` escapes it. A path cut short by the length
/// limit still gets its closing LRM.
pub fn keep_paths(text: &str, max: usize, clean: fn(&str, usize) -> String) -> String {
    let input = text.replace([MARK_OPEN, MARK_SEGMENT, MARK_POP], "");
    let mut marked = String::new();
    let mut rest = input.as_str();
    while let Some(i) = rest.find(LRM) {
        marked.push_str(&rest[..i]);
        let after = &rest[i + LRM.len_utf8()..];
        match mark_path(after) {
            Some((path, used)) => {
                marked.push(MARK_OPEN);
                marked.push_str(&path);
                rest = &after[used..];
            }
            None => {
                // Not our shape: this LRM is left for `clean`, which escapes it.
                marked.push(LRM);
                rest = after;
            }
        }
    }
    marked.push_str(rest);
    let mut out = String::new();
    let mut open = false;
    for c in clean(&marked, max).chars() {
        match c {
            MARK_OPEN => {
                out.push(LRM);
                open = true;
            }
            MARK_SEGMENT if open => out.push(LRM),
            MARK_POP if open => {
                out.push(LRM);
                open = false;
            }
            MARK_SEGMENT | MARK_POP => {}
            c => out.push(c),
        }
    }
    if open {
        out.push(LRM);
    }
    out
}

/// Text for a Windows edit control, which needs CR LF line breaks.
pub fn crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// The file name part of a Windows path, for titles.
pub fn file_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['\\', '/']);
    trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed)
}

/// Seconds since the Unix epoch for an RFC 3339 time from the broker.
pub fn parse_time(text: &str) -> Option<i64> {
    let t = time::OffsetDateTime::parse(text.trim(), &time::format_description::well_known::Rfc3339).ok()?;
    Some(t.unix_timestamp())
}

/// The current wall-clock time in Unix seconds.
pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// "12 minutes", "1 hour 5 minutes", "less than a minute": how long is left, in words (no color needed to read it).
pub fn duration_words(seconds: i64) -> String {
    if seconds < 60 {
        return "less than a minute".to_string();
    }
    let minutes = (seconds + 59) / 60; // round up: "1 minute" left means it has not run out yet
    let (hours, minutes) = (minutes / 60, minutes % 60);
    let unit = |n: i64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    match (hours, minutes) {
        (0, m) => unit(m, "minute", "minutes"),
        (h, 0) => unit(h, "hour", "hours"),
        (h, m) => format!("{} {}", unit(h, "hour", "hours"), unit(m, "minute", "minutes")),
    }
}

/// The countdown line for running access. `clock` turns Unix seconds into the local time of day ("2:32 PM").
/// A timer reaching zero is not proof that access was removed (contract section 9), so it says what happens next.
pub fn countdown(deadline: i64, now: i64, clock: &dyn Fn(i64) -> String) -> String {
    let left = deadline - now;
    if left <= 0 {
        format!(
            "Time is up at {}. Access is being removed; this window updates when that is confirmed.",
            clock(deadline)
        )
    } else {
        format!("Ends at {} ({} left)", clock(deadline), duration_words(left))
    }
}

/// What a status window's timer counts down to. Each timer names its own object (design 11): the request, the
/// approval, or the running access. None of them reaching zero grants anything or proves access was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timer {
    /// The request's own expiry, while it waits for an answer.
    Request,
    /// The approval's redemption window ("approval expires"), apart from the request's expiry.
    Approval,
    /// Running access: the lease deadline.
    Access,
}

/// The timer line of a status window, updated once a second.
pub fn timer_line(timer: Timer, at: i64, now: i64, clock: &dyn Fn(i64) -> String) -> String {
    let left = at - now;
    match timer {
        Timer::Access => countdown(at, now, clock),
        Timer::Request if left > 0 => format!("Request expires at {} ({} left)", clock(at), duration_words(left)),
        Timer::Request => format!(
            "The request time ended at {}. If it was not approved, you can ask again.",
            clock(at)
        ),
        Timer::Approval if left > 0 => {
            format!("Approval expires at {} ({} left)", clock(at), duration_words(left))
        }
        Timer::Approval => format!(
            "The approval time ended at {}. If nothing started, you can ask again.",
            clock(at)
        ),
    }
}

/// Time left, short enough for the large figure of a status window: "12 min", "1 h 5 min", "< 1 min".
pub fn short_duration(seconds: i64) -> String {
    if seconds < 60 {
        return "< 1 min".to_string();
    }
    let minutes = (seconds + 59) / 60;
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// A timer split for display: the time left as a large figure, and the words beside it. Once the time has run out
/// there is no figure, only the sentence [`timer_line`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerParts {
    pub big: String,
    pub small: String,
}

pub fn timer_parts(timer: Timer, at: i64, now: i64, clock: &dyn Fn(i64) -> String) -> TimerParts {
    let left = at - now;
    if left <= 0 {
        return TimerParts {
            big: String::new(),
            small: timer_line(timer, at, now, clock),
        };
    }
    let small = match timer {
        Timer::Access => format!("left, ends at {}", clock(at)),
        Timer::Request => format!("left, the request expires at {}", clock(at)),
        Timer::Approval => format!("left to start it, the approval expires at {}", clock(at)),
    };
    TimerParts {
        big: short_duration(left),
        small,
    }
}

/// Details written as "Label: value" lines, with each short label set apart by a tab so the values line up in a
/// column. Other lines (sentences, a technician's note) stay as they are.
pub fn columns(details: &str) -> String {
    details
        .split('\n')
        .map(|line| match line.split_once(": ") {
            Some((label, value))
                if !label.is_empty()
                    && label.chars().count() <= 16
                    && label.split(' ').count() <= 3
                    && label.chars().next().is_some_and(char::is_uppercase)
                    && !label.contains(['.', ',', '(']) =>
            {
                format!("{label}\t{value}")
            }
            _ => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wraps text to `width` itself (`measure` gives a string's width, in the same units as `tab` and `width`), so a
/// "Label<tab>value" line from [`columns`] continues under its value, after a tab, rather than under the label.
/// Breaks go after spaces and backslashes, and inside a word only when it does not fit on a line by itself. Lines
/// are joined with CRLF, for an edit control.
pub fn hang(text: &str, tab: i32, width: i32, measure: &dyn Fn(&str) -> i32) -> String {
    let tab = tab.max(1);
    text.split('\n')
        .map(|line| {
            let line = line.trim_end_matches('\r');
            match line.split_once('\t') {
                Some((label, value)) => {
                    let lw = measure(label);
                    let start = if lw < tab { tab } else { (lw / tab + 1) * tab };
                    let pieces = wrap(value, width - start, measure);
                    format!("{label}\t{}", pieces.join("\r\n\t"))
                }
                None => wrap(line, width, measure).join("\r\n"),
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// Greedy line breaking of one paragraph (see [`hang`]).
fn wrap(text: &str, room: i32, measure: &dyn Fn(&str) -> i32) -> Vec<String> {
    let fits = |s: &str| measure(s.trim_end()) <= room;
    let mut tokens = Vec::new();
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if c == ' ' || c == '\\' {
            tokens.push(&text[start..i + c.len_utf8()]);
            start = i + c.len_utf8();
        }
    }
    if start < text.len() {
        tokens.push(&text[start..]);
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for tok in tokens {
        let joined = format!("{cur}{tok}");
        if fits(&joined) {
            cur = joined;
            continue;
        }
        if !cur.is_empty() {
            out.push(cur.trim_end().to_string());
            cur.clear();
        }
        if fits(tok) {
            cur = tok.to_string();
            continue;
        }
        for ch in tok.chars() {
            let next = format!("{cur}{ch}");
            if !cur.is_empty() && !fits(&next) {
                out.push(std::mem::take(&mut cur));
                cur.push(ch);
            } else {
                cur = next;
            }
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur.trim_end().to_string());
    }
    out
}

/// Modifier flags as `RegisterHotKey` takes them.
pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotkey {
    pub modifiers: u32,
    /// Virtual-key code.
    pub key: u32,
}

/// The default Technician Mode hotkey (design 13).
pub const DEFAULT_HOTKEY: &str = "Ctrl+Alt+Shift+F12";

/// Parses `Ctrl+Alt+Shift+F12` style text. At least two modifiers are required, at least one of them Ctrl or Alt,
/// so a policy cannot take over an ordinary key or a common shortcut.
pub fn parse_hotkey(text: &str) -> Option<Hotkey> {
    let mut modifiers = 0;
    let mut key = None;
    for part in text.split('+').map(str::trim) {
        let lower = part.to_ascii_lowercase();
        let flag = match lower.as_str() {
            "ctrl" | "control" => MOD_CONTROL,
            "alt" => MOD_ALT,
            "shift" => MOD_SHIFT,
            "win" | "windows" => MOD_WIN,
            _ => 0,
        };
        if flag != 0 {
            if modifiers & flag != 0 {
                return None;
            }
            modifiers |= flag;
            continue;
        }
        if key.is_some() {
            return None;
        }
        key = Some(virtual_key(&lower)?);
    }
    let key = key?;
    if modifiers.count_ones() < 2 || modifiers & (MOD_CONTROL | MOD_ALT) == 0 {
        return None;
    }
    Some(Hotkey { modifiers, key })
}

fn virtual_key(name: &str) -> Option<u32> {
    let bytes = name.as_bytes();
    if bytes.len() == 1 {
        let c = bytes[0].to_ascii_uppercase();
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            return Some(u32::from(c));
        }
        return None;
    }
    if let Some(n) = name.strip_prefix('f').and_then(|n| n.parse::<u32>().ok()) {
        if (1..=24).contains(&n) {
            return Some(0x70 + n - 1); // VK_F1 is 0x70
        }
    }
    match name {
        "pause" => Some(0x13),
        "insert" | "ins" => Some(0x2D),
        "home" => Some(0x24),
        "end" => Some(0x23),
        _ => None,
    }
}

/// A request ID passed between instances of the UI: a UUID, nothing else.
pub fn is_request_id(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && text.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_parts_split_the_figure_from_the_words() {
        let clock = |t: i64| format!("T{t}");
        assert_eq!(short_duration(59), "< 1 min");
        assert_eq!(short_duration(60), "1 min");
        assert_eq!(short_duration(61), "2 min");
        assert_eq!(short_duration(3600), "1 h");
        assert_eq!(short_duration(3900), "1 h 5 min");
        let p = timer_parts(Timer::Access, 1000, 280, &clock);
        assert_eq!((p.big.as_str(), p.small.as_str()), ("12 min", "left, ends at T1000"));
        let p = timer_parts(Timer::Approval, 1000, 990, &clock);
        assert_eq!(p.big, "< 1 min");
        assert!(p.small.contains("approval expires at T1000"));
        // Run out: no figure, the sentence that says what happens next.
        let p = timer_parts(Timer::Access, 1000, 1000, &clock);
        assert!(p.big.is_empty());
        assert_eq!(p.small, timer_line(Timer::Access, 1000, 1000, &clock));
    }

    #[test]
    fn long_values_wrap_under_their_column() {
        // Ten units a character; direction marks take no room.
        let m = |s: &str| (s.chars().filter(|c| *c != '\u{200E}').count() * 10) as i32;
        let t = hang(
            "Access\tElevated application (runs as a temporary administrator account)",
            100,
            400,
            &m,
        );
        assert_eq!(
            t,
            "Access\tElevated application (runs as\r\n\ta temporary administrator\r\n\taccount)"
        );
        // Short lines and lines without a label are kept, or wrapped at the full width.
        assert_eq!(
            hang("Status\tActive\nThe end.", 100, 400, &m),
            "Status\tActive\r\nThe end."
        );
        assert_eq!(
            hang("Contact Example Co. by phone or by email", 100, 200, &m),
            "Contact Example Co.\r\nby phone or by email"
        );
        // A label wider than the tab stop moves the value to the next stop.
        assert_eq!(hang("Program run time\tx", 100, 400, &m), "Program run time\tx");
        assert!(hang("Program run time\tone two three four five", 100, 400, &m).contains("\r\n\tfive"));
        // A word longer than a line breaks inside it.
        assert_eq!(hang("abcdefghij", 0, 40, &m), "abcd\r\nefgh\r\nij");
    }

    #[test]
    fn a_wrapped_path_loses_nothing_and_shows_no_marks() {
        let m = |s: &str| (s.chars().filter(|c| *c != '\u{200E}').count() * 10) as i32;
        let file = path(r"C:\Users\Public\Downloads\ContosoSetup.exe", 300);
        let t = hang(&format!("File\t{file}"), 100, 300, &m);
        let lines: Vec<&str> = t.split("\r\n").collect();
        assert!(lines.len() > 1, "{t:?}");
        for line in &lines {
            assert!(
                !line.chars().any(|c| ('\u{2066}'..='\u{2069}').contains(&c)),
                "{line:?}"
            );
            assert!(
                m(line.trim_start_matches(['F', 'i', 'l', 'e', '\t'])) <= 200,
                "{line:?}"
            );
        }
        assert!(lines[1..].iter().all(|l| l.starts_with('\t')));
        // Nothing of the path is lost.
        let plain: String = t
            .chars()
            .filter(|c| *c != '\u{200E}' && !"\r\n\t".contains(*c))
            .collect();
        assert_eq!(plain, r"FileC:\Users\Public\Downloads\ContosoSetup.exe");
    }

    #[test]
    fn details_line_up_in_columns() {
        let details = [
            "Program: Contoso Setup",
            "Request ID: 0f3c (number 12)",
            "",
            "Bayside IT:",
            "Note: call us",
            "If it was not approved, ask again: here.",
        ]
        .join("\n");
        let expected = [
            "Program\tContoso Setup",
            "Request ID\t0f3c (number 12)",
            "",
            "Bayside IT:",
            "Note\tcall us",
            "If it was not approved, ask again: here.",
        ]
        .join("\n");
        assert_eq!(columns(&details), expected);
    }

    #[test]
    fn timer_texts_name_what_ends_and_what_comes_next() {
        let clock = |t: i64| format!("T{t}");
        // Before the time.
        assert_eq!(
            timer_line(Timer::Request, 1000, 100, &clock),
            "Request expires at T1000 (15 minutes left)"
        );
        assert_eq!(
            timer_line(Timer::Approval, 1000, 970, &clock),
            "Approval expires at T1000 (less than a minute left)"
        );
        assert_eq!(
            timer_line(Timer::Access, 4600, 1000, &clock),
            "Ends at T4600 (1 hour left)"
        );
        // At or after the time: what happened and what to do, never a claim that access is gone.
        assert_eq!(
            timer_line(Timer::Request, 1000, 1000, &clock),
            "The request time ended at T1000. If it was not approved, you can ask again."
        );
        assert_eq!(
            timer_line(Timer::Approval, 1000, 2000, &clock),
            "The approval time ended at T1000. If nothing started, you can ask again."
        );
        assert!(
            timer_line(Timer::Access, 1000, 1001, &clock).starts_with("Time is up at T1000. Access is being removed")
        );
    }

    #[test]
    fn plain_text_drops_controls_and_shows_direction_tricks() {
        // A bidi control is shown, not applied: the name reads as it really is.
        assert_eq!(plain("a\u{202E}exe.txt\u{202C}", 100), "a[U+202E]exe.txt[U+202C]");
        for c in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202D}', '\u{2066}', '\u{2067}',
        ] {
            let shown = plain(&format!("x{c}y"), 100);
            assert_eq!(shown, format!("x[U+{:04X}]y", c as u32));
            assert!(!shown.chars().any(is_invisible_format));
        }
        // So are the other hidden characters.
        for c in ['\u{00AD}', '\u{2028}', '\u{2029}', '\u{206A}', '\u{206F}', '\u{3164}'] {
            assert_eq!(plain(&format!("x{c}y"), 100), format!("x[U+{:04X}]y", c as u32));
        }
        // The remaining invisible characters (zero-width spaces, the byte order mark) are dropped.
        assert_eq!(plain("\u{FEFF}a\u{200B}b", 100), "ab");
        assert_eq!(plain("one\r\ntwo\rthree\u{7}", 100), "one\ntwo\nthree");
        assert_eq!(plain("a\n\n\n\n\nb", 100), "a\n\nb");
        assert_eq!(plain("  <b>bold</b>  ", 100), "<b>bold</b>");
        assert_eq!(plain("abcdef", 3), "abc\u{2026}");
        // An escape counts toward the limit like the characters it is made of.
        assert_eq!(plain("ab\u{202E}cd", 5), "ab[U+\u{2026}");
        assert_eq!(plain("tab\there", 100), "tab here");
        assert_eq!(line("Call\n  us\nnow", 100), "Call us now");
        assert_eq!(crlf("a\nb"), "a\r\nb");
    }

    /// `path`'s layout written out: LRM, then the runs with an LRM between each, then LRM.
    fn marked(runs: &[&str]) -> String {
        format!("\u{200E}{}\u{200E}", runs.join("\u{200E}"))
    }

    #[test]
    fn a_plain_path_shows_no_marks() {
        let p = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe";
        let shown = path(p, 1024);
        // Only zero-width left-to-right marks are added: no isolate, embedding, or override, which GDI draws as boxes.
        assert!(!shown.chars().any(|c| is_invisible_format(c) && c != '\u{200E}'));
        assert_eq!(shown.replace('\u{200E}', ""), p);
        assert!(shown.starts_with('\u{200E}') && shown.ends_with('\u{200E}'));
        assert!(!shown.contains("[U+"));
    }

    #[test]
    fn paths_are_laid_out_left_to_right_segment_by_segment() {
        // Two Persian folders in a row ("folder", "document"): an LRM on each side of the backslash between them,
        // so it cannot join them into one right-to-left run that swaps their places.
        let p = r"C:\Users\x\Documents\پوشه\سند\setup.exe";
        let shown = path(p, 1024);
        assert_eq!(
            shown,
            marked(&[
                "C",
                ":\\",
                "Users",
                "\\",
                "x",
                "\\",
                "Documents",
                "\\",
                "پوشه",
                "\\",
                "سند",
                "\\",
                "setup.exe"
            ])
        );
        assert!(shown.contains("پوشه\u{200E}\\\u{200E}سند"));
        // A command line: the spaces between arguments are separators too; so is `/`.
        assert_eq!(
            path(r"C:\x\setup.exe /quiet پوشه", 1024),
            marked(&["C", ":\\", "x", "\\", "setup.exe", " /", "quiet", " ", "پوشه"])
        );
        assert_eq!(path("", 1024), "");
        assert_eq!(path("setup.exe", 200), marked(&["setup.exe"]));
        assert_eq!(path(r"\\server\share", 200), marked(&["\\\\", "server", "\\", "share"]));
        // Cut to the limit, it is still closed.
        let cut = path(p, 10);
        assert!(cut.contains('\u{2026}') && cut.ends_with('\u{200E}'));
    }

    #[test]
    fn a_name_with_rlo_shows_it_escaped_and_cannot_reorder_the_line() {
        // "gpj.exe" with RLO before it would draw as "exe.jpg".
        let shown = path("C:\\x\\photo\u{202E}gpj.exe", 1024);
        assert!(!shown.contains('\u{202E}'));
        assert_eq!(shown, marked(&["C", ":\\", "x", "\\", "photo[U+202E]gpj.exe"]));
        // Isolates, embeddings and marks in the input are shown, never taken for ours.
        let sneaky = "C:\\x\\\u{2069}\u{202E}gpj.exe\u{2066}\u{2068}\u{200E}";
        let shown = path(sneaky, 1024);
        assert!(shown.contains("[U+2069][U+202E]gpj.exe[U+2066][U+2068][U+200E]"));
        assert!(!shown.chars().any(|c| is_invisible_format(c) && c != '\u{200E}'));
        assert_eq!(shown.matches('\u{200E}').count(), 6);
    }

    #[test]
    fn notifications_keep_only_the_marks_paths_wrote() {
        let p = r"C:\Users\x\Documents\پوشه\سند\setup.exe";
        let body = format!("Approved: {} for you.", path(p, 1024));
        // The marks survive a notification's own cleaning.
        assert_eq!(keep_paths(&body, 255, plain), body);
        assert_eq!(keep_paths(&body, 255, line), body);
        // Cut inside the path: it is still closed.
        let cut = keep_paths(&body, 30, plain);
        assert!(cut.ends_with('\u{200E}') && cut.contains('\u{2026}'), "{cut:?}");

        // Bidi controls from untrusted input are escaped, inside or outside a path-like shape.
        assert_eq!(keep_paths("a\u{200E}b", 99, plain), "a[U+200E]b");
        assert_eq!(keep_paths("a\u{2069}b", 99, plain), "a[U+2069]b");
        assert_eq!(
            keep_paths("\u{200E}a\u{202E}b\u{200E}", 99, plain),
            "[U+200E]a[U+202E]b[U+200E]"
        );
        assert_eq!(
            keep_paths("\u{200E}a\u{200E}b\u{200E}", 99, plain),
            "\u{200E}a\u{200E}b[U+200E]"
        );
        assert_eq!(keep_paths("\u{E000}x\u{E001}y\u{E002}", 99, plain), "xy");
        // Text around a kept path still has its own controls escaped.
        let mixed = format!("\u{202E}{}\u{200F}", path("C:\\x", 99));
        assert_eq!(
            keep_paths(&mixed, 99, plain),
            format!("[U+202E]{}[U+200F]", path("C:\\x", 99))
        );
    }

    #[test]
    fn file_names() {
        assert_eq!(file_name(r"C:\Users\pat\Downloads\setup.exe"), "setup.exe");
        assert_eq!(file_name("setup.msi"), "setup.msi");
        assert_eq!(file_name(r"C:\dir\"), "dir");
    }

    #[test]
    fn times_and_countdowns() {
        let t = parse_time("2026-12-06T18:00:00Z").unwrap();
        assert_eq!(t, 1_796_580_000);
        assert_eq!(parse_time("2026-12-06T19:00:00+01:00"), Some(t));
        assert_eq!(parse_time("yesterday"), None);
        assert_eq!(duration_words(30), "less than a minute");
        assert_eq!(duration_words(60), "1 minute");
        assert_eq!(duration_words(61), "2 minutes");
        assert_eq!(duration_words(3600), "1 hour");
        assert_eq!(duration_words(3900), "1 hour 5 minutes");
        assert_eq!(duration_words(7200 + 60), "2 hours 1 minute");
        let clock = |_: i64| "6:00 PM".to_string();
        assert_eq!(countdown(t, t - 720, &clock), "Ends at 6:00 PM (12 minutes left)");
        assert!(countdown(t, t + 5, &clock).starts_with("Time is up at 6:00 PM. Access is being removed"));
    }

    #[test]
    fn hotkeys() {
        let h = parse_hotkey(DEFAULT_HOTKEY).unwrap();
        assert_eq!(
            h,
            Hotkey {
                modifiers: MOD_CONTROL | MOD_ALT | MOD_SHIFT,
                key: 0x7B
            }
        );
        assert_eq!(parse_hotkey("ctrl + alt + j").unwrap().key, u32::from(b'J'));
        assert!(parse_hotkey("F12").is_none());
        assert!(parse_hotkey("Shift+F12").is_none());
        assert!(parse_hotkey("Shift+Win+F12").is_none());
        assert!(parse_hotkey("Ctrl+Ctrl+F12").is_none());
        assert!(parse_hotkey("Ctrl+Alt").is_none());
        assert!(parse_hotkey("Ctrl+Alt+F25").is_none());
        assert!(parse_hotkey("Ctrl+Alt+F1+F2").is_none());
        assert!(parse_hotkey("").is_none());
    }

    #[test]
    fn request_ids() {
        assert!(is_request_id("0f3c2a10-5b1e-4d2a-9c3b-1a2b3c4d5e6f"));
        assert!(!is_request_id(""));
        assert!(!is_request_id("..\\x"));
        assert!(!is_request_id(&"a".repeat(65)));
    }
}
