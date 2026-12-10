//! Where things go, in 96-DPI units on a 4 px grid: window padding 16, 8 between cards, 16 inside a card, 20 px
//! lines of body text, 32 px buttons in a footer under a divider. The status window is laid out again whenever what
//! it shows changes (a timer appears, a message comes and goes), so no space is left empty and nothing is cut off.

/// Left, top, width, height.
pub type Rect = (i32, i32, i32, i32);

pub const PAD: i32 = 16;
pub const GAP: i32 = 8;
pub const INSET: i32 = 16;
pub const LINE: i32 = 20;
pub const BUTTON_H: i32 = 32;
/// The footer under the divider: padding, a row of buttons, padding.
pub const FOOTER_H: i32 = PAD + BUTTON_H + PAD;
pub const GLYPH: i32 = 40;

/// What a window draws itself around its controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decor {
    /// A card: a raised, rounded surface.
    Card(Rect),
    /// An information bar around control `ctl`, drawn only while that control is shown and has text. With `tone`,
    /// the bar's kind follows the window's status tone (a warning or an alert); otherwise it is informational.
    Bar { ctl: i32, rect: Rect, tone: bool },
    /// The status glyph in its circle.
    Glyph(Rect),
    /// The line above the footer, at this height, across the window.
    Divider(i32),
}

/// What the status window shows right now. Heights are measured text heights in 96-DPI units; 0 means absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusInput {
    pub width: i32,
    /// The large time-left figure.
    pub big: bool,
    pub small_h: i32,
    pub details_h: i32,
    pub note_h: i32,
    pub msg_h: i32,
    /// Button widths: the left one (Cancel request or End access), the action on the right (Run now), Close.
    pub left: Option<i32>,
    pub right: Option<i32>,
    pub close: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusPlan {
    pub hero: Rect,
    pub glyph: Rect,
    pub headline: Rect,
    pub subject: Rect,
    pub big: Option<Rect>,
    pub small: Option<Rect>,
    pub details_card: Option<Rect>,
    pub details: Option<Rect>,
    pub note_bar: Option<Rect>,
    pub note: Option<Rect>,
    pub msg_bar: Option<Rect>,
    pub msg: Option<Rect>,
    pub divider: i32,
    pub left: Option<Rect>,
    pub right: Option<Rect>,
    pub close: Rect,
    pub client: (i32, i32),
}

/// The most lines a box shows before it scrolls.
pub const DETAILS_MAX: i32 = 12 * LINE;
pub const NOTE_MAX: i32 = 6 * LINE;
pub const MSG_MAX: i32 = 4 * LINE;

/// An information bar for text of height `h` at `y`: the bar and the text inside it (right of the glyph).
pub fn bar(width: i32, y: i32, h: i32) -> (Rect, Rect) {
    let w = width - 2 * PAD;
    ((PAD, y, w, h + 24), (PAD + 44, y + 12, w - 44 - 12, h))
}

/// Buttons along the footer: `left` from the left edge in order, `right` from the right edge in order (the last one
/// is the rightmost). Returns their rectangles in the same order.
pub fn footer(width: i32, top: i32, left: &[i32], right: &[i32]) -> (Vec<Rect>, Vec<Rect>) {
    let y = top + PAD;
    let mut x = PAD;
    let lefts = left
        .iter()
        .map(|&w| {
            let r = (x, y, w, BUTTON_H);
            x += w + GAP;
            r
        })
        .collect();
    let mut x = width - PAD;
    let mut rights: Vec<Rect> = right
        .iter()
        .rev()
        .map(|&w| {
            x -= w;
            let r = (x, y, w, BUTTON_H);
            x -= GAP;
            r
        })
        .collect();
    rights.reverse();
    (lefts, rights)
}

/// A button's width for a label `text_w` wide: 12 on each side, at least 96.
pub fn button_width(text_w: i32) -> i32 {
    (text_w + 24).max(96)
}

/// The bottom of a window whose content ends at `top`: a message bar while there is a message (`msg_h` > 0), the
/// divider, and the footer with buttons of widths `left` (from the left edge) and `right` (from the right edge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    pub msg_bar: Option<Rect>,
    pub msg: Option<Rect>,
    pub divider: i32,
    pub left: Vec<Rect>,
    pub right: Vec<Rect>,
    pub client: (i32, i32),
}

pub fn tail(width: i32, top: i32, msg_h: i32, left: &[i32], right: &[i32]) -> Tail {
    let mut y = top;
    let (mut msg_bar, mut msg) = (None, None);
    if msg_h > 0 {
        y += GAP;
        let (b, t) = bar(width, y, msg_h.min(MSG_MAX));
        y += b.3;
        msg_bar = Some(b);
        msg = Some(t);
    }
    let divider = y + PAD;
    let (left, right) = footer(width, divider, left, right);
    Tail {
        msg_bar,
        msg,
        divider,
        left,
        right,
        client: (width, divider + FOOTER_H),
    }
}

pub fn status(input: &StatusInput) -> StatusPlan {
    let w = input.width;
    let inner = w - 2 * PAD - 2 * INSET;
    let x = PAD + INSET;
    // The status card: glyph, headline and subject, then the time left.
    let top = PAD + INSET;
    let glyph = (x, top, GLYPH, GLYPH);
    let text_x = x + GLYPH + 12;
    let headline = (text_x, top - 2, w - PAD - INSET - text_x, 28);
    let subject = (text_x, top + 26, w - PAD - INSET - text_x, 16);
    let mut y = top + 44;
    let mut big = None;
    if input.big {
        y += GAP;
        big = Some((x, y, inner, 36));
        y += 36;
    }
    let mut small = None;
    if input.small_h > 0 {
        if !input.big {
            y += GAP;
        }
        small = Some((x, y, inner, input.small_h));
        y += input.small_h;
    }
    let hero = (PAD, PAD, w - 2 * PAD, y + INSET - PAD);
    y += INSET;
    // The facts.
    let (mut details_card, mut details) = (None, None);
    if input.details_h > 0 {
        let h = input.details_h.min(DETAILS_MAX);
        y += GAP;
        details_card = Some((PAD, y, w - 2 * PAD, h + 24));
        details = Some((x, y + 12, inner, h));
        y += h + 24;
    }
    // What happens next, then a message about the last thing the user did.
    let (mut note_bar, mut note) = (None, None);
    if input.note_h > 0 {
        y += GAP;
        let (b, t) = bar(w, y, input.note_h.min(NOTE_MAX));
        y += b.3;
        note_bar = Some(b);
        note = Some(t);
    }
    let (mut msg_bar, mut msg) = (None, None);
    if input.msg_h > 0 {
        y += GAP;
        let (b, t) = bar(w, y, input.msg_h.min(MSG_MAX));
        y += b.3;
        msg_bar = Some(b);
        msg = Some(t);
    }
    let divider = y + PAD;
    let left: Vec<i32> = input.left.into_iter().collect();
    let right: Vec<i32> = input.right.into_iter().chain([input.close]).collect();
    let (lefts, rights) = footer(w, divider, &left, &right);
    StatusPlan {
        hero,
        glyph,
        headline,
        subject,
        big,
        small,
        details_card,
        details,
        note_bar,
        note,
        msg_bar,
        msg,
        divider,
        left: lefts.first().copied(),
        right: input.right.map(|_| rights[0]),
        close: *rights.last().unwrap_or(&(0, 0, 0, 0)),
        client: (w, divider + FOOTER_H),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> StatusInput {
        StatusInput {
            width: 440,
            big: true,
            small_h: LINE,
            details_h: 5 * LINE,
            note_h: 2 * LINE,
            msg_h: 0,
            left: Some(120),
            right: Some(100),
            close: 96,
        }
    }

    fn inside(inner: Rect, outer: Rect) -> bool {
        inner.0 >= outer.0
            && inner.1 >= outer.1
            && inner.0 + inner.2 <= outer.0 + outer.2
            && inner.1 + inner.3 <= outer.1 + outer.3
    }

    fn overlap(a: Rect, b: Rect) -> bool {
        a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
    }

    #[test]
    fn status_parts_stack_without_gaps_or_overlaps() {
        let p = status(&input());
        for r in [p.glyph, p.headline, p.subject, p.big.unwrap(), p.small.unwrap()] {
            assert!(inside(r, p.hero), "{r:?} outside {:?}", p.hero);
        }
        let card = p.details_card.unwrap();
        assert!(inside(p.details.unwrap(), card));
        assert_eq!(card.1, p.hero.1 + p.hero.3 + GAP);
        let bar = p.note_bar.unwrap();
        assert!(inside(p.note.unwrap(), bar));
        assert_eq!(bar.1, card.1 + card.3 + GAP);
        assert_eq!(p.divider, bar.1 + bar.3 + PAD);
        assert_eq!(p.client, (440, p.divider + FOOTER_H));
        for r in [p.hero, card, bar] {
            assert_eq!((r.0, r.2), (PAD, 440 - 2 * PAD));
        }
        // Everything is on the 4 px grid.
        for r in [p.hero, card, bar, p.close] {
            assert!([r.0, r.1, r.2, r.3].iter().all(|v| v % 4 == 0), "{r:?}");
        }
    }

    #[test]
    fn absent_parts_take_no_space() {
        let full = status(&input());
        let bare = status(&StatusInput {
            big: false,
            small_h: 0,
            note_h: 0,
            ..input()
        });
        assert!(bare.big.is_none() && bare.small.is_none() && bare.note.is_none() && bare.msg.is_none());
        assert_eq!(bare.hero.3, INSET + 44 + INSET);
        assert_eq!(full.client.1 - bare.client.1, (GAP + 36 + LINE) + (GAP + 2 * LINE + 24));
        // A message adds a bar.
        let msg = status(&StatusInput { msg_h: LINE, ..input() });
        assert_eq!(msg.client.1, full.client.1 + GAP + LINE + 24);
        // Long text scrolls instead of growing the window without end.
        let long = status(&StatusInput {
            details_h: 40 * LINE,
            ..input()
        });
        assert_eq!(long.details.unwrap().3, DETAILS_MAX);
    }

    #[test]
    fn a_message_bar_opens_above_the_footer_only_while_there_is_a_message() {
        let quiet = tail(480, 300, 0, &[100], &[120, 96]);
        assert!(quiet.msg.is_none() && quiet.msg_bar.is_none());
        assert_eq!(quiet.divider, 300 + PAD);
        assert_eq!(quiet.client, (480, 300 + PAD + FOOTER_H));
        assert_eq!(quiet.left, vec![(PAD, quiet.divider + PAD, 100, BUTTON_H)]);
        assert_eq!(quiet.right[1].0 + 96, 480 - PAD);
        let said = tail(480, 300, 2 * LINE, &[100], &[120, 96]);
        let bar = said.msg_bar.unwrap();
        assert_eq!(bar, (PAD, 300 + GAP, 480 - 2 * PAD, 2 * LINE + 24));
        assert_eq!(said.divider, bar.1 + bar.3 + PAD);
        assert_eq!(said.client.1 - quiet.client.1, GAP + 2 * LINE + 24);
    }

    #[test]
    fn footer_buttons_sit_left_and_right_without_touching() {
        let p = status(&input());
        let (left, right, close) = (p.left.unwrap(), p.right.unwrap(), p.close);
        assert_eq!(left.0, PAD);
        assert_eq!(close.0 + close.2, 440 - PAD);
        assert_eq!(right.0 + right.2 + GAP, close.0);
        assert!(!overlap(left, right) && !overlap(right, close));
        for r in [left, right, close] {
            assert_eq!((r.1, r.3), (p.divider + PAD, BUTTON_H));
        }
        // Close alone.
        let only = status(&StatusInput {
            left: None,
            right: None,
            ..input()
        });
        assert!(only.left.is_none() && only.right.is_none());
        assert_eq!(only.close, (440 - PAD - 96, only.divider + PAD, 96, BUTTON_H));
        assert_eq!(button_width(30), 96);
        assert_eq!(button_width(100), 124);
    }
}
