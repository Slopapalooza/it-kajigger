//! Questions and notices in the look of the other windows (light, dark, or high contrast). They are real dialogs
//! (built from a template in memory, so the system dialog class): screen readers read a dialog's text when it
//! opens, Enter presses the default button, which is always the safe one, and Esc answers no. The owner is disabled
//! until the dialog closes.

use std::cell::RefCell;
use std::ptr::null;

use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{NMHDR, NM_CUSTOMDRAW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::layout::{self, Decor};
use crate::wnd::{self, Built, Ctl, Font, Place};

/// The button that says yes. No is IDCANCEL, so Esc and the close box answer no.
const ID_YES: i32 = 100;
const ID_HEADING: i32 = 200;
const ID_BODY: i32 = 201;
const WIDTH: i32 = 440;
const DS_MODALFRAME: u32 = 0x80;
const DS_SETFOREGROUND: u32 = 0x200;
const DM_SETDEFID: u32 = WM_USER + 1;

struct Spec {
    title: String,
    heading: String,
    body: String,
    /// `(ID, label)`, from the left; the last one is the default.
    buttons: Vec<(i32, String)>,
    owner: HWND,
    built: Option<Built>,
    /// The dialog window, from its WM_INITDIALOG on (D3-16: with two dialogs open, each message is handled with its
    /// own dialog's spec, not the innermost one's).
    hwnd: HWND,
}

thread_local! {
    /// The dialogs open on this thread, innermost last.
    static OPEN: RefCell<Vec<Spec>> = const { RefCell::new(Vec::new()) };
}

/// Splits a message into a heading (its first paragraph, when short) and the rest.
pub fn split(text: &str) -> (&str, &str) {
    match text.split_once("\n\n") {
        Some((first, rest)) if first.chars().count() <= 100 && !first.contains('\n') => (first, rest),
        _ if text.chars().count() <= 100 && !text.contains('\n') => (text, ""),
        _ => ("", text),
    }
}

/// Asks a yes-or-no question. `yes` and `no` are the buttons' verbs (with `&` access keys); No is the default, so
/// Enter, Esc and the close box all answer no. True only when the user chose `yes`.
pub fn ask(owner: HWND, title: &str, question: &str, yes: &str, no: &str) -> bool {
    let (heading, body) = split(question);
    run(
        owner,
        title,
        heading,
        body,
        vec![(ID_YES, yes.to_string()), (IDCANCEL, no.to_string())],
    ) == ID_YES
}

/// Tells the user something, with an OK button. `warn` also plays the warning sound.
pub fn notice(owner: HWND, title: &str, text: &str, warn: bool) {
    if warn {
        // SAFETY: plays a system sound.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(MB_ICONWARNING);
        }
    }
    let (heading, body) = split(text);
    run(owner, title, heading, body, vec![(IDCANCEL, "OK".to_string())]);
}

fn run(owner: HWND, title: &str, heading: &str, body: &str, buttons: Vec<(i32, String)>) -> i32 {
    OPEN.with(|o| {
        o.borrow_mut().push(Spec {
            title: title.to_string(),
            heading: heading.to_string(),
            body: body.to_string(),
            buttons,
            owner,
            built: None,
            hwnd: std::ptr::null_mut(),
        })
    });
    // An empty template: the controls are made in WM_INITDIALOG. DLGTEMPLATE, then no menu, the default class and
    // an empty title, all 16-bit, on a 32-bit boundary.
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_SETFOREGROUND;
    let mut template = [0u32; 8];
    // SAFETY: the u16 view stays inside the zeroed buffer.
    let units = unsafe { std::slice::from_raw_parts_mut(template.as_mut_ptr() as *mut u16, 16) };
    units[0] = (style & 0xFFFF) as u16;
    units[1] = (style >> 16) as u16;
    units[7] = 10;
    units[8] = 10;
    // SAFETY: a modal dialog from a valid template; it ends before this returns.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr() as *const DLGTEMPLATE,
            owner,
            Some(dialog_proc),
            0,
        )
    };
    // This call's spec was pushed last and any dialog opened inside this one has ended, so it is the innermost again.
    OPEN.with(|o| o.borrow_mut().pop());
    if result == ID_YES as isize {
        ID_YES
    } else {
        IDCANCEL
    }
}

/// Places the heading, the text and the buttons for the dialog's DPI, and sizes the dialog around them.
fn arrange(built: &mut Built, heading: &str, body: &str, buttons: &[(i32, String)]) {
    let x = 24;
    let inner = WIDTH - 2 * x;
    let mut y = 20;
    let mut rects = Vec::new();
    let hh = wnd::measure(built, Font::Subtitle, heading, inner);
    if hh > 0 {
        rects.push((ID_HEADING, (x, y, inner, hh)));
        y += hh + 12;
    }
    let bh = wnd::measure(built, Font::Body, body, inner);
    if bh > 0 {
        rects.push((ID_BODY, (x, y, inner, bh)));
        y += bh;
    }
    let widths: Vec<i32> = buttons
        .iter()
        .map(|(_, t)| layout::button_width(wnd::text_width(built, Font::Body, &t.replace('&', ""))).max(96))
        .collect();
    let tail = layout::tail(WIDTH, y + 8, 0, &[], &widths);
    for ((id, _), r) in buttons.iter().zip(&tail.right) {
        rects.push((*id, *r));
    }
    wnd::relayout(built, &rects, &[], vec![Decor::Divider(tail.divider)], tail.client);
}

/// Centers the dialog on its owner (or the screen) and keeps it on the screen.
fn center(hwnd: HWND, owner: HWND) {
    // SAFETY: plain queries and a move of a window this thread owns.
    unsafe {
        let mut me: RECT = std::mem::zeroed();
        GetWindowRect(hwnd, &mut me);
        let (w, h) = (me.right - me.left, me.bottom - me.top);
        let mut over: RECT = std::mem::zeroed();
        let visible_owner = !owner.is_null() && IsWindowVisible(owner) != 0 && IsIconic(owner) == 0;
        if !visible_owner || GetWindowRect(owner, &mut over) == 0 {
            over = wnd::work_area(Place::Center);
        }
        let area = wnd::work_area(Place::Center);
        let x = (over.left + (over.right - over.left - w) / 2)
            .min(area.right - w)
            .max(area.left);
        let y = (over.top + (over.bottom - over.top - h) / 2)
            .min(area.bottom - h)
            .max(area.top);
        SetWindowPos(hwnd, std::ptr::null_mut(), x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    }
}

/// Runs `f` on the spec of dialog `hwnd`, taken out for the call (moving windows sends messages back here). In
/// WM_INITDIALOG the dialog is not known yet: it is the innermost spec without a window, which it then gets.
fn with_spec<T>(hwnd: HWND, init: bool, f: impl FnOnce(&mut Spec) -> T) -> Option<T> {
    let (index, mut spec) = OPEN.with(|o| {
        let mut open = o.borrow_mut();
        let index = find_spec(&open, hwnd, init)?;
        Some((index, open.remove(index)))
    })?;
    spec.hwnd = hwnd;
    let out = f(&mut spec);
    OPEN.with(|o| {
        let mut open = o.borrow_mut();
        let at = index.min(open.len());
        open.insert(at, spec);
    });
    Some(out)
}

/// The index of the spec of dialog `hwnd` (pure): the one with that window, else (only in its WM_INITDIALOG, `init`)
/// the innermost without a window yet.
fn find_spec(open: &[Spec], hwnd: HWND, init: bool) -> Option<usize> {
    open.iter()
        .position(|s| !s.hwnd.is_null() && s.hwnd == hwnd)
        .or_else(|| if init { open.iter().rposition(|s| s.hwnd.is_null()) } else { None })
}

unsafe extern "system" fn dialog_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> isize {
    // A dialog procedure returns TRUE when it handled the message; a result goes in DWLP_MSGRESULT.
    let result = |value: isize| {
        SetWindowLongPtrW(hwnd, DWLP_MSGRESULT as i32, value);
        1
    };
    match message {
        WM_INITDIALOG => {
            let ok = with_spec(hwnd, true, |spec| {
                SetWindowTextW(hwnd, wnd::wide(&spec.title).as_ptr());
                let z = (0, 0, 0, 0);
                let mut controls = vec![
                    Ctl {
                        text: spec.heading.clone(),
                        ..Ctl::headline(ID_HEADING, z)
                    },
                    Ctl {
                        text: spec.body.clone(),
                        ..Ctl::text(ID_BODY, z)
                    },
                ];
                let last = spec.buttons.len().saturating_sub(1);
                for (i, (id, label)) in spec.buttons.iter().enumerate() {
                    controls.push(Ctl::button(*id, label, z, i == last));
                }
                let mut built = wnd::populate(hwnd, GetModuleHandleW(null()), controls, Vec::new(), Place::Center);
                arrange(&mut built, &spec.heading, &spec.body, &spec.buttons);
                center(hwnd, spec.owner);
                let default = spec.buttons.last().map(|b| b.0).unwrap_or(IDCANCEL);
                SendMessageW(hwnd, DM_SETDEFID, default as WPARAM, 0);
                SetFocus(wnd::item(hwnd, default));
                crate::ui_log!("dialog shown: {}", wnd::facts(hwnd));
                spec.built = Some(built);
            });
            if ok.is_none() {
                EndDialog(hwnd, IDCANCEL as isize);
            }
            // The focus was set here.
            0
        }
        WM_PAINT => isize::from(wnd::paint(hwnd)),
        WM_ERASEBKGND => result(1),
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX | WM_CTLCOLORBTN | WM_CTLCOLORDLG => {
            // A dialog returns the brush itself.
            wnd::control_color(hwnd, wparam as _, lparam as HWND).unwrap_or(0)
        }
        WM_NOTIFY if (*(lparam as *const NMHDR)).code == NM_CUSTOMDRAW => match wnd::custom_draw(hwnd, lparam) {
            Some(r) => result(r),
            None => 0,
        },
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            wnd::theme_changed();
            0
        }
        WM_DPICHANGED => {
            let suggested = &*(lparam as *const RECT);
            with_spec(hwnd, false, |spec| {
                if let Some(built) = spec.built.as_mut() {
                    wnd::dpi_changed(built, (wparam & 0xFFFF) as u32, suggested);
                    arrange(built, &spec.heading, &spec.body, &spec.buttons);
                }
            });
            1
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            // Enter with no default button sends IDOK: that is no, too.
            let answer = if id == ID_YES { ID_YES } else { IDCANCEL };
            if id == ID_YES || id == IDCANCEL || id == IDOK {
                EndDialog(hwnd, answer as isize);
            }
            1
        }
        WM_DESTROY => {
            with_spec(hwnd, false, |spec| {
                if let Some(built) = spec.built.take() {
                    wnd::release(&built);
                }
            });
            0
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(hwnd: usize) -> Spec {
        Spec {
            title: String::new(),
            heading: String::new(),
            body: String::new(),
            buttons: Vec::new(),
            owner: std::ptr::null_mut(),
            built: None,
            hwnd: hwnd as HWND,
        }
    }

    #[test]
    fn each_dialog_finds_its_own_spec() {
        // An `ask` dialog (window 10) is open when a `notice` opens over it (no window yet).
        let open = vec![spec(10), spec(0)];
        assert_eq!(find_spec(&open, 10 as HWND, false), Some(0), "the first dialog's DPI change or close");
        assert_eq!(find_spec(&open, 20 as HWND, true), Some(1), "the new dialog's WM_INITDIALOG");
        assert_eq!(find_spec(&open, 20 as HWND, false), None, "never another dialog's spec");
        let open = vec![spec(10), spec(20)];
        assert_eq!(find_spec(&open, 20 as HWND, false), Some(1));
        assert_eq!(find_spec(&open, 30 as HWND, true), None);
    }

    #[test]
    fn the_first_short_paragraph_is_the_heading() {
        assert_eq!(
            split("End Technician Mode now?\n\nThe technician's access ends."),
            ("End Technician Mode now?", "The technician's access ends.")
        );
        assert_eq!(
            split("Cancel the request for Setup?"),
            ("Cancel the request for Setup?", "")
        );
        let long = "x".repeat(120);
        assert_eq!(split(&long), ("", long.as_str()));
        assert_eq!(split("One\ntwo"), ("", "One\ntwo"));
    }
}
