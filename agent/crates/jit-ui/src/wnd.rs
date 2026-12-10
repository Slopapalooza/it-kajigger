//! A small layer over Win32 for the UI's windows: each window is a list of standard controls laid out in 96-DPI
//! units, so the whole layout can be scaled again when the window moves to a monitor with a different DPI
//! (`WM_DPICHANGED`) and grows with the Windows text size setting.
//!
//! The look is Windows 11's: the window paints its own surface, cards, text-box frames, information bars and the
//! status glyph, gives each standard control the colors of the surface it sits on (`WM_CTLCOLOR*`), and draws
//! button faces through `NM_CUSTOMDRAW`. The controls themselves stay standard controls: buttons are push buttons,
//! text is in labels and read-only edit boxes, so keyboard use and screen readers work as they do in any dialog. With
//! a high contrast theme on, buttons draw themselves and every color comes from the theme.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMSBT_MAINWINDOW, DWMWA_CAPTION_COLOR, DWMWA_SYSTEMBACKDROP_TYPE,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::Controls::{
    SetWindowTheme, CDDS_PREPAINT, CDIS_DEFAULT, CDIS_DISABLED, CDIS_FOCUS, CDIS_HOT, CDIS_SELECTED,
    CDIS_SHOWKEYBOARDCUES, CDRF_DODEFAULT, CDRF_SKIPDEFAULT, DRAWITEMSTRUCT, NMCUSTOMDRAW, ODS_FOCUS, ODS_SELECTED,
};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow, SystemParametersInfoForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, IsWindowEnabled, SetFocus};
use windows_sys::Win32::UI::Shell::{
    SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::layout::{Decor, Rect};
use crate::model::Tone;
use crate::text;
use crate::theme::{self, Bar, Color, Palette};

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copies text into a fixed-size UTF-16 field, always NUL-terminated, never ending on half a surrogate pair.
pub fn fill(field: &mut [u16], text: &str) {
    let mut n = 0;
    for unit in text.encode_utf16() {
        if n + 1 >= field.len() {
            break;
        }
        field[n] = unit;
        n += 1;
    }
    if n > 0 && (0xD800..0xDC00).contains(&field[n - 1]) {
        n -= 1;
    }
    if !field.is_empty() {
        field[n] = 0;
    }
}

// Control styles and messages that are plain numbers in the Windows headers.
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_AUTOVSCROLL: u32 = 0x0040;
pub const ES_AUTOHSCROLL: u32 = 0x0080;
pub const ES_READONLY: u32 = 0x0800;
pub const BS_DEFPUSHBUTTON: u32 = 0x0001;
pub const SS_NOPREFIX: u32 = 0x0080;
pub const SS_EDITCONTROL: u32 = 0x2000;
pub const SS_ENDELLIPSIS: u32 = 0x4000;
pub const LBS_NOTIFY: u32 = 0x0001;
pub const LBS_OWNERDRAWFIXED: u32 = 0x0010;
pub const LBS_HASSTRINGS: u32 = 0x0040;
pub const LBS_NOINTEGRALHEIGHT: u32 = 0x0100;
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const EM_SETLIMITTEXT: u32 = 0x00C5;
pub const EM_SETTABSTOPS: u32 = 0x00CB;
pub const LB_ADDSTRING: u32 = 0x0180;
pub const LB_RESETCONTENT: u32 = 0x0184;
pub const LB_SETCURSEL: u32 = 0x0186;
pub const LB_GETCURSEL: u32 = 0x0188;
pub const LB_GETTEXT: u32 = 0x0189;
pub const LB_GETTEXTLEN: u32 = 0x018A;
pub const LB_SETITEMHEIGHT: u32 = 0x01A0;
pub const LBN_SELCHANGE: u32 = 1;
pub const LBN_DBLCLK: u32 = 2;
pub const CBN_SELCHANGE: u32 = 1;
pub const CB_ADDSTRING: u32 = 0x0143;
pub const CB_GETCURSEL: u32 = 0x0147;
pub const CB_RESETCONTENT: u32 = 0x014B;
pub const CB_SETCURSEL: u32 = 0x014E;
pub const EN_SETFOCUS: u32 = 0x0100;
pub const EN_KILLFOCUS: u32 = 0x0200;
pub const EN_CHANGE: u32 = 0x0300;
const ODS_NOFOCUSRECT: u32 = 0x0200;

/// The type ramp. Every size is the Windows message font scaled, so the Windows text size setting applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    /// 14 px body text.
    Body = 0,
    /// 14 px semibold.
    Strong,
    /// 20 px semibold: the state.
    Subtitle,
    /// 28 px semibold: time left.
    Title,
    /// 12 px: a line under the state.
    Caption,
    /// 16 px icons, for information bars and list rows.
    Icon,
    /// 18 px icons, for the status glyph.
    StatusIcon,
}

const FONTS: usize = 7;

/// One control: window class, text, styles, its rectangle in 96-DPI units, and how its text looks.
pub struct Ctl {
    pub id: i32,
    pub class: &'static str,
    pub text: String,
    pub style: u32,
    pub ex_style: u32,
    pub rect: Rect,
    pub font: Font,
    /// Secondary text color (helper lines, captions).
    pub muted: bool,
    /// A text box: the window draws its frame at `rect` and the control sits inside it.
    pub field: bool,
    /// For owner-drawn lists: lines per row.
    pub row_lines: u8,
}

impl Ctl {
    fn new(id: i32, class: &'static str, style: u32, rect: Rect) -> Ctl {
        Ctl {
            id,
            class,
            text: String::new(),
            style,
            ex_style: 0,
            rect,
            font: Font::Body,
            muted: false,
            field: false,
            row_lines: 0,
        }
    }
    /// A label. Labels written here may carry a `&` mnemonic that moves focus to the next control.
    pub fn label(id: i32, text: &str, rect: Rect) -> Ctl {
        Ctl {
            text: text.into(),
            ..Ctl::new(id, "STATIC", 0, rect)
        }
    }
    /// Text from the broker or the policy: `&` is shown as is.
    pub fn text(id: i32, rect: Rect) -> Ctl {
        Ctl::new(id, "STATIC", SS_NOPREFIX | SS_EDITCONTROL, rect)
    }
    /// The state, in the subtitle size.
    pub fn headline(id: i32, rect: Rect) -> Ctl {
        Ctl {
            font: Font::Subtitle,
            ..Ctl::text(id, rect)
        }
    }
    /// One line under the state, cut with an ellipsis when too long.
    pub fn caption(id: i32, rect: Rect) -> Ctl {
        Ctl {
            font: Font::Caption,
            muted: true,
            ..Ctl::new(id, "STATIC", SS_NOPREFIX | SS_ENDELLIPSIS, rect)
        }
    }
    /// Time left, in the title size.
    pub fn big(id: i32, rect: Rect) -> Ctl {
        Ctl {
            font: Font::Title,
            ..Ctl::new(id, "STATIC", SS_NOPREFIX, rect)
        }
    }
    /// Secondary text in the body size.
    pub fn muted(self) -> Ctl {
        Ctl { muted: true, ..self }
    }
    pub fn strong(self) -> Ctl {
        Ctl {
            font: Font::Strong,
            ..self
        }
    }
    /// Read-only, multi-line, focusable text without a border: screen readers read it and the request ID can be
    /// copied. Its scroll bar shows only when the text does not fit ([`fit_scroll`]).
    pub fn details(id: i32, rect: Rect) -> Ctl {
        Ctl::new(
            id,
            "EDIT",
            WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            rect,
        )
    }
    pub fn edit(id: i32, rect: Rect, multiline: bool) -> Ctl {
        let style = if multiline {
            WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL
        } else {
            WS_TABSTOP | ES_AUTOHSCROLL
        };
        Ctl {
            field: true,
            ..Ctl::new(id, "EDIT", style, rect)
        }
    }
    pub fn button(id: i32, text: &str, rect: Rect, default: bool) -> Ctl {
        let style = WS_TABSTOP | if default { BS_DEFPUSHBUTTON } else { 0 };
        Ctl {
            text: text.into(),
            ..Ctl::new(id, "BUTTON", style, rect)
        }
    }
    /// A list whose rows the window draws (`lines` lines each); each row keeps its text, which screen readers read.
    pub fn list(id: i32, rect: Rect, lines: u8) -> Ctl {
        Ctl {
            row_lines: lines.max(1),
            ..Ctl::new(
                id,
                "LISTBOX",
                WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                rect,
            )
        }
    }
    /// A drop-down list: the user can only pick one of the entries, never type.
    pub fn choices(id: i32, rect: Rect) -> Ctl {
        Ctl::new(id, "COMBOBOX", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, rect)
    }
}

/// Where a new window goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Centered on the monitor with the mouse pointer.
    Center,
    /// The lower right corner of that monitor's work area, near the notification area (running-access countdown).
    Corner,
}

/// A control as placed: its window, its rectangle in 96-DPI units, its font, and its control ID.
pub struct Placed {
    pub hwnd: HWND,
    pub rect: Rect,
    pub font: Font,
    pub id: i32,
    pub field: bool,
    pub row_lines: u8,
}

pub struct Built {
    pub hwnd: HWND,
    pub fonts: [HFONT; FONTS],
    pub dpi: u32,
    /// DPI times the text size setting: what 96-DPI units are multiplied by.
    pub zoom: u32,
    pub controls: Vec<Placed>,
    pub place: Place,
}

impl Built {
    pub fn px(&self, v: i32) -> i32 {
        scale(v, self.zoom)
    }
}

pub fn scale(v: i32, dpi: u32) -> i32 {
    (i64::from(v) * i64::from(dpi) / 96) as i32
}

/// The text size setting as a percentage: the message font's height at 96 DPI against its default of 12 px.
pub fn text_percent(message_font_height_96: i32) -> u32 {
    let h = message_font_height_96.unsigned_abs().max(1);
    (h * 100 / 12).clamp(100, 225)
}

// ------------------------------------------------------------------ fonts

thread_local! {
    /// Faces found on this computer: text, display, icons (Windows 11 faces, or Windows 10's).
    static FACES: RefCell<Option<[Vec<u16>; 3]>> = const { RefCell::new(None) };
    static PALETTE: Cell<Option<Palette>> = const { Cell::new(None) };
    static SKINS: RefCell<Vec<Skin>> = const { RefCell::new(Vec::new()) };
}

fn face_exists(name: &str) -> bool {
    // SAFETY: a font is created, selected into the screen DC, its face read back, and everything released.
    unsafe {
        let mut lf: LOGFONTW = std::mem::zeroed();
        lf.lfHeight = -14;
        fill(&mut lf.lfFaceName, name);
        let font = CreateFontIndirectW(&lf);
        if font.is_null() {
            return false;
        }
        let dc = GetDC(null_mut());
        let old = SelectObject(dc, font as HGDIOBJ);
        let mut got = [0u16; 32];
        let n = GetTextFaceW(dc, got.len() as i32, got.as_mut_ptr());
        SelectObject(dc, old);
        ReleaseDC(null_mut(), dc);
        DeleteObject(font as HGDIOBJ);
        n > 0 && String::from_utf16_lossy(&got[..(n as usize).saturating_sub(1)]).eq_ignore_ascii_case(name)
    }
}

/// The faces to use, given the message font's face: Segoe UI Variable where Windows 11 has it and the message font
/// is Segoe UI (another face, set by the user or a language, is kept).
fn faces(message_face: &str) -> [Vec<u16>; 3] {
    FACES.with(|f| {
        if let Some(found) = f.borrow().as_ref() {
            return found.clone();
        }
        let variable = message_face.eq_ignore_ascii_case("Segoe UI") && face_exists("Segoe UI Variable Text");
        let (text, display) = if variable {
            ("Segoe UI Variable Text", "Segoe UI Variable Display")
        } else {
            (message_face, message_face)
        };
        let icons = if face_exists("Segoe Fluent Icons") {
            "Segoe Fluent Icons"
        } else {
            "Segoe MDL2 Assets"
        };
        let found = [text, display, icons].map(|s| s.encode_utf16().collect::<Vec<u16>>());
        *f.borrow_mut() = Some(found.clone());
        found
    })
}

fn message_font(dpi: u32) -> Option<LOGFONTW> {
    // SAFETY: the metrics struct is zeroed, sized, and filled by the call.
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
        metrics.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        let ok = SystemParametersInfoForDpi(
            SPI_GETNONCLIENTMETRICS,
            metrics.cbSize,
            &mut metrics as *mut NONCLIENTMETRICSW as *mut c_void,
            0,
            dpi,
        );
        (ok != 0).then_some(metrics.lfMessageFont)
    }
}

/// The zoom for a DPI: the DPI times the text size setting.
fn zoom_for(dpi: u32) -> u32 {
    let percent = message_font(96).map(|lf| text_percent(lf.lfHeight)).unwrap_or(100);
    dpi * percent / 100
}

fn fonts(dpi: u32) -> [HFONT; FONTS] {
    let base = message_font(dpi);
    // SAFETY: fonts are created from a copy of the message font; the stock font is the fallback.
    unsafe {
        let Some(base) = base else {
            let stock = GetStockObject(DEFAULT_GUI_FONT) as HFONT;
            return [stock; FONTS];
        };
        let end = base
            .lfFaceName
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(base.lfFaceName.len());
        let [text, display, icons] = faces(&String::from_utf16_lossy(&base.lfFaceName[..end]));
        let h = base.lfHeight.abs().max(1);
        let make = |px: i32, weight: i32, face: &[u16]| {
            let mut lf = base;
            lf.lfHeight = -(h * px / 12);
            lf.lfWeight = weight;
            lf.lfFaceName = [0; 32];
            for (d, s) in lf.lfFaceName.iter_mut().zip(face.iter().take(31)) {
                *d = *s;
            }
            CreateFontIndirectW(&lf)
        };
        [
            make(14, 400, &text),
            make(14, 600, &text),
            make(20, 600, &display),
            make(28, 600, &display),
            make(12, 400, &text),
            make(16, 400, &icons),
            make(18, 400, &icons),
        ]
    }
}

fn free_fonts(fonts: &[HFONT; FONTS]) {
    // SAFETY: deleting fonts this module created; the stock font ignores DeleteObject.
    unsafe {
        for (i, f) in fonts.iter().enumerate() {
            if !fonts[..i].contains(f) {
                DeleteObject(*f as HGDIOBJ);
            }
        }
    }
}

// ------------------------------------------------------------------ the look of a window

/// Row text for an owner-drawn list beyond its own string: a glyph, a second line, and text on the right.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    pub title: String,
    pub detail: String,
    pub right: String,
    pub tone: Option<Tone>,
}

/// What a window draws itself: kept apart from the application state, because painting can happen while that
/// state is in use.
struct Skin {
    hwnd: HWND,
    zoom: u32,
    fonts: [HFONT; FONTS],
    decor: Vec<Decor>,
    tone: Tone,
    accent: Option<i32>,
    /// Every control with its rectangle (96-DPI units), whether it is a text box, and whether its text is muted.
    parts: Vec<(HWND, Rect, bool, bool)>,
    rows: Vec<(i32, Vec<Row>)>,
    brushes: Vec<(Color, HBRUSH)>,
}

impl Skin {
    fn px(&self, v: i32) -> i32 {
        scale(v, self.zoom)
    }
    fn rect(&self, r: Rect) -> RECT {
        RECT {
            left: self.px(r.0),
            top: self.px(r.1),
            right: self.px(r.0 + r.2),
            bottom: self.px(r.1 + r.3),
        }
    }
    fn brush(&mut self, color: Color) -> HBRUSH {
        if let Some((_, b)) = self.brushes.iter().find(|(c, _)| *c == color) {
            return *b;
        }
        // SAFETY: a solid brush, freed when the window goes.
        let b = unsafe { CreateSolidBrush(color) };
        self.brushes.push((color, b));
        b
    }
}

fn with_skin<T>(hwnd: HWND, f: impl FnOnce(&mut Skin) -> T) -> Option<T> {
    SKINS.with(|s| {
        let mut skins = s.try_borrow_mut().ok()?;
        skins.iter_mut().find(|k| k.hwnd == hwnd).map(f)
    })
}

/// The current colors, read from Windows the first time and again after [`theme_changed`].
pub fn palette() -> Palette {
    PALETTE.with(|p| match p.get() {
        Some(p) => p,
        None => {
            let current = theme::current();
            p.set(Some(current));
            current
        }
    })
}

/// The title bar: dark with the dark palette, rounded corners, and Mica on Windows 11 22H2 and later. Where Windows
/// has no Mica (Windows 11 21H2) the caption takes the window's own color; Windows 10 refuses both quietly.
fn apply_frame(hwnd: HWND, p: &Palette) {
    // SAFETY: plain attribute calls on a window this thread owns; each value lives for its call.
    unsafe {
        let set = |attr: i32, value: u32| {
            DwmSetWindowAttribute(hwnd, attr as u32, &value as *const u32 as *const c_void, 4) == 0
        };
        set(DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(p.dark_mode()));
        set(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND as u32);
        if p.custom() && !set(DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW as u32) {
            set(DWMWA_CAPTION_COLOR, p.base);
        }
    }
}

/// Dark scroll bars and drop-downs in dark mode (the themes Windows' own dark windows use); the normal theme
/// otherwise. A Windows without those themes keeps the normal one.
fn apply_control_theme(child: HWND, p: &Palette) {
    let mut class = [0u16; 16];
    // SAFETY: the class name is read into a sized buffer; the theme names are NUL-terminated.
    unsafe {
        let n = GetClassNameW(child, class.as_mut_ptr(), class.len() as i32);
        let class = String::from_utf16_lossy(&class[..n.max(0) as usize]);
        let name = match (p.dark_mode(), class.as_str()) {
            (true, "ComboBox") => Some("DarkMode_CFD"),
            (true, _) => Some("DarkMode_Explorer"),
            (false, _) => None,
        };
        match name {
            Some(n) => SetWindowTheme(child, wide(n).as_ptr(), null()),
            None => SetWindowTheme(child, null(), null()),
        };
    }
}

/// Windows' colors changed (light or dark, accent, high contrast): every window takes the new ones.
pub fn theme_changed() {
    let next = theme::current();
    if PALETTE.with(|p| p.replace(Some(next))) == Some(next) {
        return;
    }
    let windows: Vec<HWND> = SKINS.with(|s| s.borrow().iter().map(|k| k.hwnd).collect());
    for hwnd in windows {
        apply_frame(hwnd, &next);
        with_skin(hwnd, |k| {
            for (child, ..) in &k.parts {
                apply_control_theme(*child, &next);
            }
        });
        // SAFETY: a plain repaint request for a window this thread owns.
        unsafe {
            RedrawWindow(
                hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
            );
        }
    }
}

pub fn work_area(place: Place) -> RECT {
    // SAFETY: plain queries with valid out pointers.
    unsafe {
        let mut point = POINT { x: 0, y: 0 };
        GetCursorPos(&mut point);
        let monitor = MonitorFromPoint(
            point,
            if place == Place::Corner {
                MONITOR_DEFAULTTOPRIMARY
            } else {
                MONITOR_DEFAULTTONEAREST
            },
        );
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(monitor, &mut info) != 0 {
            info.rcWork
        } else {
            RECT {
                left: 0,
                top: 0,
                right: GetSystemMetrics(SM_CXSCREEN),
                bottom: GetSystemMetrics(SM_CYSCREEN),
            }
        }
    }
}

const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
const EX_STYLE: u32 = WS_EX_CONTROLPARENT | WS_EX_APPWINDOW;

/// Gives a new window (of `create`, or a dialog) its frame, fonts, look and `controls`, placed for its DPI.
pub fn populate(hwnd: HWND, instance: HINSTANCE, controls: Vec<Ctl>, decor: Vec<Decor>, place: Place) -> Built {
    let p = palette();
    // SAFETY: child windows are created on a window this thread owns; every pointer is valid for its call.
    unsafe {
        apply_frame(hwnd, &p);
        let dpi = GetDpiForWindow(hwnd).max(96);
        let mut built = Built {
            hwnd,
            fonts: fonts(dpi),
            dpi,
            zoom: zoom_for(dpi),
            controls: Vec::new(),
            place,
        };
        SKINS.with(|s| {
            s.borrow_mut().push(Skin {
                hwnd,
                zoom: built.zoom,
                fonts: built.fonts,
                decor,
                tone: Tone::Waiting,
                accent: None,
                parts: Vec::new(),
                rows: Vec::new(),
                brushes: Vec::new(),
            })
        });
        for c in controls {
            let child = CreateWindowExW(
                c.ex_style,
                wide(c.class).as_ptr(),
                wide(&c.text).as_ptr(),
                WS_CHILD | WS_VISIBLE | c.style,
                0,
                0,
                0,
                0,
                hwnd,
                c.id as isize as HMENU,
                instance,
                null(),
            );
            if child.is_null() {
                continue;
            }
            apply_control_theme(child, &p);
            with_skin(hwnd, |k| k.parts.push((child, c.rect, c.field, c.muted)));
            built.controls.push(Placed {
                hwnd: child,
                rect: c.rect,
                font: c.font,
                id: c.id,
                field: c.field,
                row_lines: c.row_lines,
            });
        }
        layout(&mut built, None);
        built
    }
}

/// Creates a top-level window of `class` with `controls` and `decor`, sized for the DPI of the monitor it opens on.
#[allow(clippy::too_many_arguments)] // each argument is a different part of the window; a struct would only rename them
pub fn create(
    instance: HINSTANCE,
    class: &str,
    title: &str,
    client: (i32, i32),
    controls: Vec<Ctl>,
    decor: Vec<Decor>,
    place: Place,
    activate: bool,
) -> Option<Built> {
    let area = work_area(place);
    // SAFETY: standard window creation; every pointer passed is valid for the duration of its call.
    unsafe {
        let hwnd = CreateWindowExW(
            EX_STYLE,
            wide(class).as_ptr(),
            wide(title).as_ptr(),
            STYLE,
            (area.left + area.right) / 2,
            (area.top + area.bottom) / 2,
            1,
            1,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return None;
        }
        let built = populate(hwnd, instance, controls, decor, place);
        let (w, h) = outer_size(&built, client);
        let margin = built.px(12);
        let (x, y) = match place {
            Place::Center => (
                area.left + ((area.right - area.left - w) / 2).max(0),
                area.top + ((area.bottom - area.top - h) / 2).max(0),
            ),
            Place::Corner => (
                (area.right - w - margin).max(area.left),
                (area.bottom - h - margin).max(area.top),
            ),
        };
        // Another of these windows already at that spot (several requests or leases at once): step down and right
        // (up and left in the corner) so each one shows its title bar.
        let taken = positions_of(class, hwnd);
        let step = if place == Place::Corner {
            -built.px(28)
        } else {
            built.px(28)
        };
        let (x, y) = cascade((x, y), (w, h), &area, step, &taken);
        SetWindowPos(hwnd, null_mut(), x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(hwnd, if activate { SW_SHOWNORMAL } else { SW_SHOWNOACTIVATE });
        if activate {
            SetForegroundWindow(hwnd);
        } else {
            bring_up_quietly(hwnd);
        }
        crate::ui_log!(
            "window shown ({}, {}): {}",
            if activate { "activated" } else { "not activated" },
            if place == Place::Corner { "corner" } else { "center" },
            facts(hwnd)
        );
        Some(built)
    }
}

/// The window size for a client area of `client` (96-DPI units).
fn outer_size(built: &Built, client: (i32, i32)) -> (i32, i32) {
    let mut outer = RECT {
        left: 0,
        top: 0,
        right: built.px(client.0),
        bottom: built.px(client.1),
    };
    // SAFETY: style queries and a pure computation into a local.
    unsafe {
        let style = GetWindowLongW(built.hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(built.hwnd, GWL_EXSTYLE) as u32;
        AdjustWindowRectExForDpi(&mut outer, style, 0, ex_style, built.dpi);
    }
    (outer.right - outer.left, outer.bottom - outer.top)
}

/// A text box's control sits inside the frame the window draws: 10 px from the sides, 6 from the top.
fn field_inset(r: Rect, multiline: bool) -> Rect {
    if multiline {
        (r.0 + 10, r.1 + 6, r.2 - 12, r.3 - 10)
    } else {
        (r.0 + 10, r.1 + 6, r.2 - 20, r.3 - 10)
    }
}

/// Places every control for the window's zoom and gives it its font. With `suggested` (from `WM_DPICHANGED`), the
/// window first takes the rectangle Windows suggests.
pub fn layout(built: &mut Built, suggested: Option<&RECT>) {
    // SAFETY: plain calls on windows this thread owns.
    unsafe {
        if let Some(r) = suggested {
            SetWindowPos(
                built.hwnd,
                null_mut(),
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        for c in &built.controls {
            let multiline = GetWindowLongW(c.hwnd, GWL_STYLE) as u32 & ES_MULTILINE != 0;
            let r = if c.field {
                field_inset(c.rect, multiline)
            } else {
                c.rect
            };
            SetWindowPos(
                c.hwnd,
                null_mut(),
                built.px(r.0),
                built.px(r.1),
                built.px(r.2),
                built.px(r.3),
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            SendMessageW(c.hwnd, WM_SETFONT, built.fonts[c.font as usize] as WPARAM, 1);
            fit(c.hwnd);
            if c.row_lines > 0 {
                let h = built.px(8 + 20 * i32::from(c.row_lines) + 4 * i32::from(c.row_lines - 1));
                SendMessageW(c.hwnd, LB_SETITEMHEIGHT, 0, h as LPARAM);
            }
        }
        let (zoom, fonts) = (built.zoom, built.fonts);
        with_skin(built.hwnd, |k| {
            k.zoom = zoom;
            k.fonts = fonts;
        });
        InvalidateRect(built.hwnd, null(), 1);
    }
}

/// Moves the controls named in `rects` (by ID), hides the IDs in `hidden`, takes new decor, and resizes the window to
/// `client`. A window in the corner keeps its lower edge; any other keeps its upper edge. Nothing happens when nothing
/// changed.
pub fn relayout(built: &mut Built, rects: &[(i32, Rect)], hidden: &[i32], decor: Vec<Decor>, client: (i32, i32)) {
    let mut changed = with_skin(built.hwnd, |k| k.decor != decor).unwrap_or(false);
    for (id, r) in rects {
        if let Some(c) = built.controls.iter_mut().find(|c| c.id == *id) {
            if c.rect != *r {
                c.rect = *r;
                changed = true;
            }
        }
    }
    for id in hidden {
        show(built.hwnd, *id, false);
    }
    let (w, h) = outer_size(built, client);
    // SAFETY: plain queries and moves on windows this thread owns.
    unsafe {
        let mut now: RECT = std::mem::zeroed();
        GetWindowRect(built.hwnd, &mut now);
        if !changed && now.right - now.left == w && now.bottom - now.top == h {
            return;
        }
        let parts: Vec<(HWND, Rect)> = built.controls.iter().map(|c| (c.hwnd, c.rect)).collect();
        with_skin(built.hwnd, |k| {
            k.decor = decor;
            for (hwnd, rect, ..) in k.parts.iter_mut() {
                if let Some((_, r)) = parts.iter().find(|(h, _)| h == hwnd) {
                    *rect = *r;
                }
            }
        });
        let area = work_area(built.place);
        let y = if built.place == Place::Corner {
            now.bottom - h
        } else {
            now.top
        };
        let y = y.min(area.bottom - h).max(area.top);
        SetWindowPos(built.hwnd, null_mut(), now.left, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    layout(built, None);
}

/// `WM_DPICHANGED`: new fonts and positions for the new DPI.
pub fn dpi_changed(built: &mut Built, dpi: u32, suggested: &RECT) {
    let old = built.fonts;
    built.dpi = dpi.max(96);
    built.zoom = zoom_for(built.dpi);
    built.fonts = fonts(built.dpi);
    layout(built, Some(suggested));
    free_fonts(&old);
}

/// Releases what `create` made besides the windows themselves.
pub fn release(built: &Built) {
    free_fonts(&built.fonts);
    SKINS.with(|s| {
        let mut skins = s.borrow_mut();
        if let Some(i) = skins.iter().position(|k| k.hwnd == built.hwnd) {
            let gone = skins.remove(i);
            for (_, b) in gone.brushes {
                // SAFETY: brushes this module created for that window.
                unsafe {
                    DeleteObject(b as HGDIOBJ);
                }
            }
        }
    });
}

/// The window's status tone (glyph and light) and the button drawn in the accent color, if any.
pub fn set_look(hwnd: HWND, tone: Tone, accent: Option<i32>) {
    let changed = with_skin(hwnd, |k| {
        let changed = k.tone != tone || k.accent != accent;
        k.tone = tone;
        k.accent = accent;
        changed
    });
    if changed == Some(true) {
        // SAFETY: a repaint request for a window this thread owns.
        unsafe {
            RedrawWindow(hwnd, null(), null_mut(), RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
        }
    }
}

/// Extra row text for an owner-drawn list.
pub fn set_rows(hwnd: HWND, id: i32, rows: Vec<Row>) {
    with_skin(hwnd, |k| match k.rows.iter_mut().find(|(i, _)| *i == id) {
        Some((_, r)) => *r = rows,
        None => k.rows.push((id, rows)),
    });
}

/// The height of `text` in `font` wrapped at `width` (96-DPI units), rounded up to the 4 px grid; 0 for no text.
pub fn measure(built: &Built, font: Font, text: &str, width: i32) -> i32 {
    if text.is_empty() {
        return 0;
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: a measuring call on the window's DC with a font this module owns; everything is released.
    let h = unsafe {
        let dc = GetDC(built.hwnd);
        let old = SelectObject(dc, built.fonts[font as usize] as HGDIOBJ);
        let mut r = RECT {
            left: 0,
            top: 0,
            right: built.px(width),
            bottom: 0,
        };
        DrawTextW(
            dc,
            units.as_ptr(),
            units.len() as i32,
            &mut r,
            DT_CALCRECT | DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX | DT_EXPANDTABS,
        );
        SelectObject(dc, old);
        ReleaseDC(built.hwnd, dc);
        r.bottom
    };
    let units96 = (h * 96 + built.zoom as i32 - 1) / built.zoom as i32;
    (units96 + 3) / 4 * 4
}

/// The width of a one-line label in `font`, in 96-DPI units, `&` mnemonics not counted.
pub fn text_width(built: &Built, font: Font, text: &str) -> i32 {
    let units: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: as in `measure`.
    let w = unsafe {
        let dc = GetDC(built.hwnd);
        let old = SelectObject(dc, built.fonts[font as usize] as HGDIOBJ);
        let mut r: RECT = std::mem::zeroed();
        DrawTextW(
            dc,
            units.as_ptr(),
            units.len() as i32,
            &mut r,
            DT_CALCRECT | DT_SINGLELINE,
        );
        SelectObject(dc, old);
        ReleaseDC(built.hwnd, dc);
        r.right
    };
    (w * 96 + built.zoom as i32 - 1) / built.zoom as i32
}

/// Sets a read-only box's tab stop, so "Label<tab>value" lines line up, at `units` (96-DPI units) from its left.
pub fn set_tab(built: &Built, id: i32, units: i32) {
    // SAFETY: plain queries and a message to an edit control.
    unsafe {
        // Tab stops are in dialog units: a quarter of the average character width of the control's font.
        let dc = GetDC(built.hwnd);
        let old = SelectObject(dc, built.fonts[Font::Body as usize] as HGDIOBJ);
        let mut tm: TEXTMETRICW = std::mem::zeroed();
        GetTextMetricsW(dc, &mut tm);
        SelectObject(dc, old);
        ReleaseDC(built.hwnd, dc);
        let avg = tm.tmAveCharWidth.max(1);
        let stop: u32 = (built.px(units) * 4 / avg) as u32;
        SendMessageW(item(built.hwnd, id), EM_SETTABSTOPS, 1, &stop as *const u32 as LPARAM);
    }
}

/// Shows a multiline text box's scroll bar only while its text does not fit. Other controls are left alone.
pub fn fit(ctl: HWND) {
    const EM_GETRECT: u32 = 0x00B2;
    const EM_GETLINECOUNT: u32 = 0x00BA;
    // SAFETY: plain queries and messages to a child control this thread owns; the DC is released.
    unsafe {
        let style = GetWindowLongW(ctl, GWL_STYLE) as u32;
        let mut class = [0u16; 8];
        let n = GetClassNameW(ctl, class.as_mut_ptr(), class.len() as i32);
        let edit = String::from_utf16_lossy(&class[..n.max(0) as usize]).eq_ignore_ascii_case("Edit");
        if !edit || style & (ES_MULTILINE | WS_VSCROLL) != ES_MULTILINE | WS_VSCROLL {
            return;
        }
        let scroll = windows_sys::Win32::UI::Controls::ShowScrollBar;
        scroll(ctl, SB_VERT, 0);
        let lines = SendMessageW(ctl, EM_GETLINECOUNT, 0, 0) as i32;
        let mut r: RECT = std::mem::zeroed();
        SendMessageW(ctl, EM_GETRECT, 0, &mut r as *mut RECT as LPARAM);
        let dc = GetDC(ctl);
        let font = SendMessageW(ctl, WM_GETFONT, 0, 0) as HGDIOBJ;
        let old = SelectObject(dc, font);
        let mut tm: TEXTMETRICW = std::mem::zeroed();
        GetTextMetricsW(dc, &mut tm);
        SelectObject(dc, old);
        ReleaseDC(ctl, dc);
        let fits = (r.bottom - r.top) / tm.tmHeight.max(1);
        if lines > fits {
            scroll(ctl, SB_VERT, 1);
        }
    }
}

/// The height of `lines` lines of body text, in 96-DPI units.
pub fn lines_height(built: &Built, lines: usize) -> i32 {
    // SAFETY: as in `measure`.
    let h = unsafe {
        let dc = GetDC(built.hwnd);
        let old = SelectObject(dc, built.fonts[Font::Body as usize] as HGDIOBJ);
        let mut tm: TEXTMETRICW = std::mem::zeroed();
        GetTextMetricsW(dc, &mut tm);
        SelectObject(dc, old);
        ReleaseDC(built.hwnd, dc);
        tm.tmHeight
    };
    (h * lines as i32 * 96 + built.zoom as i32 - 1) / built.zoom as i32
}

/// Wraps body text to `width` (96-DPI units) itself, so a "Label<tab>value" line whose value runs long continues
/// under the value, after a tab, instead of under the label. `tab`: the tab stop set with [`set_tab`]. Lines are
/// joined with CRLF, for an edit control.
pub fn hang(built: &Built, text: &str, tab: i32, width: i32) -> String {
    // SAFETY: measuring on the window's DC with a font this module owns; the DC is released.
    unsafe {
        let dc = GetDC(built.hwnd);
        let old = SelectObject(dc, built.fonts[Font::Body as usize] as HGDIOBJ);
        let measure = |s: &str| -> i32 {
            let units: Vec<u16> = s.encode_utf16().collect();
            let mut size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
            GetTextExtentPoint32W(dc, units.as_ptr(), units.len() as i32, &mut size);
            size.cx
        };
        let out = text::hang(text, built.px(tab), built.px(width), &measure);
        SelectObject(dc, old);
        ReleaseDC(built.hwnd, dc);
        out
    }
}

// ------------------------------------------------------------------ painting

fn round(dc: HDC, r: &RECT, radius: i32, fill: Color, stroke: Color, width: i32) {
    // SAFETY: a pen and a brush are made, used, and deleted.
    unsafe {
        let pen = CreatePen(PS_SOLID, width.max(1), stroke);
        let brush = CreateSolidBrush(fill);
        let (old_pen, old_brush) = (SelectObject(dc, pen as HGDIOBJ), SelectObject(dc, brush as HGDIOBJ));
        RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
        DeleteObject(pen as HGDIOBJ);
        DeleteObject(brush as HGDIOBJ);
    }
}

/// A rounded outline only, its pen inside `r`.
fn ring(dc: HDC, r: &RECT, radius: i32, color: Color, width: i32) {
    // SAFETY: a pen made, used, and deleted; the hollow brush is a stock object.
    unsafe {
        let pen = CreatePen(PS_INSIDEFRAME, width.max(1), color);
        let (old_pen, old_brush) = (
            SelectObject(dc, pen as HGDIOBJ),
            SelectObject(dc, GetStockObject(NULL_BRUSH)),
        );
        RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
        DeleteObject(pen as HGDIOBJ);
    }
}

fn solid(dc: HDC, r: &RECT, color: Color) {
    // SAFETY: a brush made, used, and deleted.
    unsafe {
        let brush = CreateSolidBrush(color);
        FillRect(dc, r, brush);
        DeleteObject(brush as HGDIOBJ);
    }
}

fn glyph(dc: HDC, font: HFONT, ch: char, r: &RECT, color: Color) {
    let mut units = [0u16; 2];
    let s = ch.encode_utf16(&mut units);
    let mut r = *r;
    // SAFETY: text drawn into a DC with a font this module owns.
    unsafe {
        let old = SelectObject(dc, font as HGDIOBJ);
        SetTextColor(dc, color);
        SetBkMode(dc, TRANSPARENT as _);
        DrawTextW(
            dc,
            s.as_ptr(),
            s.len() as i32,
            &mut r,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        SelectObject(dc, old);
    }
}

/// The kind of an information bar: one that follows the tone warns or alarms with it.
fn bar_kind(tone_follows: bool, tone: Tone) -> Bar {
    match (tone_follows, tone) {
        (true, Tone::Alert) => Bar::Error,
        (true, Tone::Warning) => Bar::Warning,
        _ => Bar::Info,
    }
}

fn has_text(hwnd: HWND) -> bool {
    // SAFETY: plain queries.
    unsafe { IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 }
}

/// `WM_PAINT` for a window this module dresses: the surface, cards, bars, text-box frames and the status glyph.
/// Returns false for a window it does not know.
pub fn paint(hwnd: HWND) -> bool {
    let p = palette();
    with_skin(hwnd, |k| {
        // SAFETY: standard painting into an off-screen bitmap, copied to the window at the end.
        unsafe {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let target = BeginPaint(hwnd, &mut ps);
            let mut client: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut client);
            let dc = CreateCompatibleDC(target);
            let bitmap = CreateCompatibleBitmap(target, client.right.max(1), client.bottom.max(1));
            let old_bitmap = SelectObject(dc, bitmap as HGDIOBJ);
            solid(dc, &client, p.base);
            let focus = GetFocus();
            for d in &k.decor {
                match *d {
                    Decor::Card(r) => round(dc, &k.rect(r), k.px(8), p.card, p.stroke, 1),
                    Decor::Divider(y) => {
                        let r = RECT {
                            left: 0,
                            top: k.px(y),
                            right: client.right,
                            bottom: k.px(y) + 1,
                        };
                        solid(dc, &r, p.stroke);
                    }
                    Decor::Bar { ctl, rect, tone } => {
                        if !has_text(GetDlgItem(hwnd, ctl)) {
                            continue;
                        }
                        let kind = bar_kind(tone, k.tone);
                        let (bg, icon) = theme::bar_colors(kind, &p);
                        let r = k.rect(rect);
                        round(dc, &r, k.px(4), bg, p.stroke, 1);
                        let g = RECT {
                            left: r.left + k.px(14),
                            top: r.top + k.px(12),
                            right: r.left + k.px(14 + 20),
                            bottom: r.top + k.px(12 + 20),
                        };
                        glyph(dc, k.fonts[Font::Icon as usize], theme::bar_glyph(kind), &g, icon);
                    }
                    Decor::Glyph(r) => {
                        let (fill, color) = theme::tone_colors(k.tone, &p);
                        let r = k.rect(r);
                        let stroke = if p.custom() { fill } else { p.text };
                        round(dc, &r, (r.right - r.left) / 2, fill, stroke, 1);
                        glyph(
                            dc,
                            k.fonts[Font::StatusIcon as usize],
                            theme::tone_glyph(k.tone),
                            &r,
                            color,
                        );
                    }
                }
            }
            for (child, rect, field, _) in &k.parts {
                if !*field || IsWindowVisible(*child) == 0 {
                    continue;
                }
                let r = k.rect(*rect);
                let focused = *child == focus;
                let fill = if focused { p.field_focused } else { p.control };
                round(dc, &r, k.px(4), fill, p.control_stroke, 1);
                let line = if focused { k.px(2).max(2) } else { 1 };
                let bottom = RECT {
                    left: r.left + k.px(4),
                    top: r.bottom - line,
                    right: r.right - k.px(4),
                    bottom: r.bottom,
                };
                solid(dc, &bottom, if focused { p.accent } else { p.control_bottom });
            }
            BitBlt(target, 0, 0, client.right, client.bottom, dc, 0, 0, SRCCOPY);
            SelectObject(dc, old_bitmap);
            DeleteObject(bitmap as HGDIOBJ);
            DeleteDC(dc);
            EndPaint(hwnd, &ps);
        }
    })
    .is_some()
}

fn inside(a: Rect, b: Rect) -> bool {
    a.0 >= b.0 && a.1 >= b.1 && a.0 + a.2 <= b.0 + b.2 && a.1 + a.3 <= b.1 + b.3
}

/// The color of the surface under a control: an information bar, a card, or the window itself.
fn surface(k: &Skin, child: HWND, p: &Palette) -> (Color, bool, bool) {
    let Some(&(_, rect, field, muted)) = k.parts.iter().find(|(h, ..)| *h == child) else {
        return (p.base, false, false);
    };
    let mut color = p.base;
    for d in &k.decor {
        match *d {
            // SAFETY: a plain lookup of a child window.
            Decor::Bar { ctl, rect: r, tone } if inside(rect, r) && has_text(unsafe { GetDlgItem(k.hwnd, ctl) }) => {
                return (theme::bar_colors(bar_kind(tone, k.tone), p).0, field, muted);
            }
            Decor::Card(r) if inside(rect, r) => color = p.card,
            _ => {}
        }
    }
    (color, field, muted)
}

/// `WM_CTLCOLOR*`: the text and background colors of a control, from the surface it sits on.
pub fn control_color(hwnd: HWND, dc: HDC, child: HWND) -> Option<LRESULT> {
    let p = palette();
    with_skin(hwnd, |k| {
        let (bg, field, muted) = surface(k, child, &p);
        // SAFETY: plain calls on the DC Windows passed for this control.
        unsafe {
            let bg = if field {
                if GetFocus() == child {
                    p.field_focused
                } else {
                    p.control
                }
            } else {
                bg
            };
            let enabled = IsWindowEnabled(child) != 0;
            SetTextColor(
                dc,
                match (enabled, muted) {
                    (false, _) => p.disabled,
                    (true, true) => p.text2,
                    (true, false) => p.text,
                },
            );
            SetBkColor(dc, bg);
            k.brush(bg) as LRESULT
        }
    })
}

/// `NM_CUSTOMDRAW` from a button: draws its face (rounded, the accent fill for the one action button, a focus ring
/// for the keyboard) and returns what the button should do. High contrast: the button draws itself.
pub fn custom_draw(hwnd: HWND, lparam: LPARAM) -> Option<LRESULT> {
    let p = palette();
    // SAFETY: Windows passes an NMCUSTOMDRAW with NM_CUSTOMDRAW.
    let nm = unsafe { &*(lparam as *const NMCUSTOMDRAW) };
    let button = nm.hdr.hwndFrom;
    let mut class = [0u16; 8];
    // SAFETY: the class name is read into a sized buffer.
    let n = unsafe { GetClassNameW(button, class.as_mut_ptr(), class.len() as i32) };
    if String::from_utf16_lossy(&class[..n.max(0) as usize]) != "Button" {
        return None;
    }
    if !p.custom() || nm.dwDrawStage != CDDS_PREPAINT {
        return Some(CDRF_DODEFAULT as LRESULT);
    }
    with_skin(hwnd, |k| {
        let id = nm.hdr.idFrom as i32;
        let state = nm.uItemState;
        let accent = k.accent == Some(id);
        let (behind, ..) = surface(k, button, &p);
        let disabled = state & CDIS_DISABLED != 0;
        let pressed = state & CDIS_SELECTED != 0;
        let hot = state & CDIS_HOT != 0;
        let cues = state & CDIS_SHOWKEYBOARDCUES != 0;
        let (fill, text) = match (accent, disabled) {
            (true, false) if pressed => (p.accent_pressed, p.accent_text),
            (true, false) if hot => (p.accent_hover, p.accent_text),
            (true, false) => (p.accent, p.accent_text),
            (_, true) => (p.control, p.disabled),
            (false, false) if pressed => (p.control_pressed, p.text2),
            (false, false) if hot => (p.control_hover, p.text),
            (false, false) => (p.control, p.text),
        };
        let (stroke, width) = if state & CDIS_FOCUS != 0 && cues {
            (p.text, 2)
        } else if state & CDIS_DEFAULT != 0 && !accent && !disabled {
            (p.accent, 1)
        } else if accent && !disabled {
            (fill, 1)
        } else {
            (p.control_stroke, 1)
        };
        let dc = nm.hdc;
        let r = nm.rc;
        solid(dc, &r, behind);
        round(dc, &r, k.px(4), fill, stroke, width);
        let mut label = [0u16; 128];
        // SAFETY: the text is read into a sized buffer and drawn with the button's own font.
        unsafe {
            let n = GetWindowTextW(button, label.as_mut_ptr(), label.len() as i32).max(0) as usize;
            let font = SendMessageW(button, WM_GETFONT, 0, 0) as HGDIOBJ;
            let old = SelectObject(dc, font);
            SetTextColor(dc, text);
            SetBkMode(dc, TRANSPARENT as _);
            let mut tr = r;
            let flags = DT_CENTER | DT_VCENTER | DT_SINGLELINE | if cues { 0 } else { DT_HIDEPREFIX };
            DrawTextW(dc, label.as_ptr(), n as i32, &mut tr, flags);
            SelectObject(dc, old);
        }
        CDRF_SKIPDEFAULT as LRESULT
    })
}

/// `WM_DRAWITEM` for an owner-drawn list: the row's surface, a rounded selection with an accent mark, a glyph,
/// and its text (a second line and text on the right where the window gave them).
pub fn draw_item(hwnd: HWND, lparam: LPARAM) -> bool {
    let p = palette();
    // SAFETY: Windows passes a DRAWITEMSTRUCT with WM_DRAWITEM.
    let di = unsafe { &*(lparam as *const DRAWITEMSTRUCT) };
    let index = di.itemID as i32;
    with_skin(hwnd, |k| {
        let dc = di.hDC;
        let r = di.rcItem;
        let (bg, ..) = surface(k, di.hwndItem, &p);
        solid(dc, &r, bg);
        if index < 0 {
            return;
        }
        let selected = di.itemState & ODS_SELECTED != 0;
        let pad = k.px(2);
        let row = RECT {
            left: r.left + pad,
            top: r.top + pad,
            right: r.right - pad,
            bottom: r.bottom - pad,
        };
        let text_color = if selected && !p.custom() { p.accent_text } else { p.text };
        if selected {
            let fill = if p.custom() { p.selection } else { p.accent };
            round(dc, &row, k.px(4), fill, fill, 1);
            if p.custom() {
                let mark = RECT {
                    left: row.left,
                    top: row.top + k.px(8),
                    right: row.left + k.px(3),
                    bottom: row.bottom - k.px(8),
                };
                round(dc, &mark, k.px(1), p.accent, p.accent, 1);
            }
        }
        // The row's own string, which screen readers read.
        let mut units = vec![0u16; 1024];
        // SAFETY: the text length is checked against the buffer before the copy.
        let own = unsafe {
            let len = SendMessageW(di.hwndItem, LB_GETTEXTLEN, index as WPARAM, 0);
            if (0..1023).contains(&len) {
                let n = SendMessageW(di.hwndItem, LB_GETTEXT, index as WPARAM, units.as_mut_ptr() as LPARAM);
                String::from_utf16_lossy(&units[..n.max(0) as usize])
            } else {
                String::new()
            }
        };
        let extra = k
            .rows
            .iter()
            .find(|(id, _)| *id == di.CtlID as i32)
            .and_then(|(_, rows)| rows.get(index as usize))
            .cloned();
        let row_data = extra.unwrap_or(Row {
            title: own,
            ..Row::default()
        });
        let mut x = row.left + k.px(12);
        if let Some(tone) = row_data.tone {
            let (_, color) = theme::tone_colors(tone, &p);
            let color = if selected && !p.custom() { text_color } else { color };
            let g = RECT {
                left: x,
                top: row.top,
                right: x + k.px(20),
                bottom: row.bottom,
            };
            glyph(dc, k.fonts[Font::Icon as usize], theme::tone_glyph(tone), &g, color);
            x += k.px(30);
        }
        let draw = |text: &str, font: Font, color: Color, r: RECT, flags: u32| {
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut r = r;
            // SAFETY: text drawn into the item's DC with a font this module owns.
            unsafe {
                let old = SelectObject(dc, k.fonts[font as usize] as HGDIOBJ);
                SetTextColor(dc, color);
                SetBkMode(dc, TRANSPARENT as _);
                DrawTextW(
                    dc,
                    units.as_ptr(),
                    units.len() as i32,
                    &mut r,
                    flags | DT_NOPREFIX | DT_SINGLELINE,
                );
                SelectObject(dc, old);
            }
        };
        let second = if selected && !p.custom() { text_color } else { p.text2 };
        let mut right_edge = row.right - k.px(12);
        if !row_data.right.is_empty() {
            let w = k.px(90);
            let rr = RECT {
                left: right_edge - w,
                top: row.top,
                right: right_edge,
                bottom: row.bottom,
            };
            draw(&row_data.right, Font::Caption, second, rr, DT_RIGHT | DT_VCENTER);
            right_edge -= w + k.px(8);
        }
        if row_data.detail.is_empty() {
            let tr = RECT {
                left: x,
                top: row.top,
                right: right_edge,
                bottom: row.bottom,
            };
            draw(
                &row_data.title,
                Font::Body,
                text_color,
                tr,
                DT_VCENTER | DT_END_ELLIPSIS,
            );
        } else {
            let mid = (row.top + row.bottom) / 2;
            let t1 = RECT {
                left: x,
                top: mid - k.px(20),
                right: right_edge,
                bottom: mid,
            };
            let t2 = RECT {
                left: x,
                top: mid,
                right: right_edge,
                bottom: mid + k.px(18),
            };
            draw(&row_data.title, Font::Body, text_color, t1, DT_BOTTOM | DT_END_ELLIPSIS);
            draw(&row_data.detail, Font::Caption, second, t2, DT_TOP | DT_END_ELLIPSIS);
        }
        // The focus indicator, shown as Windows decides (keyboard use): a ring in the text color, or the standard
        // dotted rectangle in high contrast.
        if di.itemState & ODS_FOCUS != 0 && di.itemState & ODS_NOFOCUSRECT == 0 {
            if p.custom() {
                ring(dc, &row, k.px(4), p.text, k.px(2).max(1));
            } else {
                // SAFETY: the standard focus rectangle.
                unsafe {
                    DrawFocusRect(dc, &row);
                }
            }
        }
    })
    .is_some()
}

/// A text box gained or lost the focus: its frame changes.
pub fn focus_changed(hwnd: HWND) {
    // SAFETY: a repaint request for a window this thread owns.
    unsafe {
        InvalidateRect(hwnd, null(), 0);
    }
}

pub fn item(hwnd: HWND, id: i32) -> HWND {
    // SAFETY: plain lookup of a child window.
    unsafe { GetDlgItem(hwnd, id) }
}

pub fn set_text(hwnd: HWND, id: i32, text: &str) {
    if get_text(hwnd, id) == text {
        return; // unchanged text is not set again, so screen readers do not re-announce it
    }
    // SAFETY: the string is NUL-terminated and outlives the call; the window repaints the bar around it, if any.
    unsafe {
        SetWindowTextW(item(hwnd, id), wide(text).as_ptr());
        InvalidateRect(hwnd, null(), 0);
        fit(item(hwnd, id));
    }
}

pub fn set_title(hwnd: HWND, text: &str) {
    // SAFETY: as above.
    unsafe {
        SetWindowTextW(hwnd, wide(text).as_ptr());
    }
}

pub fn get_text(hwnd: HWND, id: i32) -> String {
    // SAFETY: the buffer is sized from the reported length plus the terminator.
    unsafe {
        let control = item(hwnd, id);
        let len = GetWindowTextLengthW(control);
        if len <= 0 {
            return String::new();
        }
        let mut buffer = vec![0u16; len as usize + 1];
        let copied = GetWindowTextW(control, buffer.as_mut_ptr(), buffer.len() as i32);
        String::from_utf16_lossy(&buffer[..copied.max(0) as usize])
    }
}

pub fn enable(hwnd: HWND, id: i32, enabled: bool) {
    // SAFETY: plain call on a child control.
    unsafe {
        EnableWindow(item(hwnd, id), i32::from(enabled));
    }
}

pub fn show(hwnd: HWND, id: i32, visible: bool) {
    // SAFETY: plain call on a child control.
    unsafe {
        ShowWindow(item(hwnd, id), if visible { SW_SHOWNA } else { SW_HIDE });
        InvalidateRect(hwnd, null(), 0);
    }
}

/// Whether a control is shown (enabled or not).
pub fn is_shown(hwnd: HWND, id: i32) -> bool {
    // SAFETY: plain query.
    unsafe { IsWindowVisible(item(hwnd, id)) != 0 }
}

pub fn is_visible(hwnd: HWND, id: i32) -> bool {
    // SAFETY: plain query.
    unsafe { IsWindowVisible(item(hwnd, id)) != 0 && IsWindowEnabled(item(hwnd, id)) != 0 }
}

pub fn focus(hwnd: HWND, id: i32) {
    // SAFETY: plain call on a child control.
    unsafe {
        SetFocus(item(hwnd, id));
    }
}

pub fn limit(hwnd: HWND, id: i32, chars: usize) {
    // SAFETY: plain message to an edit control.
    unsafe {
        SendMessageW(item(hwnd, id), EM_SETLIMITTEXT, chars, 0);
    }
}

/// Replaces a list box's entries, keeping the selection position where possible.
pub fn set_list(hwnd: HWND, id: i32, rows: &[String], select: Option<usize>) {
    let control = item(hwnd, id);
    // SAFETY: plain messages to a list box; the strings outlive each call.
    unsafe {
        SendMessageW(control, LB_RESETCONTENT, 0, 0);
        for row in rows {
            SendMessageW(control, LB_ADDSTRING, 0, wide(row).as_ptr() as isize);
        }
        if let Some(i) = select.filter(|i| *i < rows.len()) {
            SendMessageW(control, LB_SETCURSEL, i, 0);
        }
    }
}

pub fn list_selection(hwnd: HWND, id: i32) -> Option<usize> {
    // SAFETY: plain message to a list box.
    let i = unsafe { SendMessageW(item(hwnd, id), LB_GETCURSEL, 0, 0) };
    usize::try_from(i).ok()
}

pub fn set_choices(hwnd: HWND, id: i32, rows: &[String]) {
    let control = item(hwnd, id);
    // SAFETY: plain messages to a combo box; the strings outlive each call.
    unsafe {
        SendMessageW(control, CB_RESETCONTENT, 0, 0);
        for row in rows {
            SendMessageW(control, CB_ADDSTRING, 0, wide(row).as_ptr() as isize);
        }
        if rows.len() == 1 {
            SendMessageW(control, CB_SETCURSEL, 0, 0);
        }
    }
}

pub fn select_choice(hwnd: HWND, id: i32, index: usize) {
    // SAFETY: plain message to a combo box.
    unsafe {
        SendMessageW(item(hwnd, id), CB_SETCURSEL, index, 0);
    }
}

pub fn choice(hwnd: HWND, id: i32) -> Option<usize> {
    // SAFETY: plain message to a combo box.
    let i = unsafe { SendMessageW(item(hwnd, id), CB_GETCURSEL, 0, 0) };
    usize::try_from(i).ok()
}

pub fn destroy(hwnd: HWND) {
    // SAFETY: destroying a window this thread owns.
    unsafe {
        DestroyWindow(hwnd);
    }
}

/// The top-left corners of the visible top-level windows of `class` other than `except`.
fn positions_of(class: &str, except: HWND) -> Vec<(i32, i32)> {
    let class = wide(class);
    let mut out = Vec::new();
    // SAFETY: plain queries; the class name outlives the calls.
    unsafe {
        let mut h = FindWindowExW(null_mut(), null_mut(), class.as_ptr(), null());
        while !h.is_null() && out.len() < 64 {
            if h != except && IsWindowVisible(h) != 0 && IsIconic(h) == 0 {
                let mut r: RECT = std::mem::zeroed();
                GetWindowRect(h, &mut r);
                out.push((r.left, r.top));
            }
            h = FindWindowExW(null_mut(), h, class.as_ptr(), null());
        }
    }
    out
}

/// Where to put a window of `size` whose place is `at`, so that it does not sit exactly on one of `taken`: the first
/// of up to ten steps of `step` (both axes) that is free and still inside `area`. With no free one, `at` itself.
pub fn cascade(at: (i32, i32), size: (i32, i32), area: &RECT, step: i32, taken: &[(i32, i32)]) -> (i32, i32) {
    for i in 0..10 {
        let p = (at.0 + i * step, at.1 + i * step);
        let inside = p.0 >= area.left && p.1 >= area.top && p.0 + size.0 <= area.right && p.1 + size.1 <= area.bottom;
        if i > 0 && !inside {
            break;
        }
        if !taken.contains(&p) {
            return p;
        }
    }
    at
}

/// Puts a window opened without taking focus above the other ordinary windows, still without taking focus, and
/// flashes its taskbar button until the user switches to it. Shown with `SW_SHOWNOACTIVATE` alone, a window an
/// event opens goes behind the window the user is working in, where nobody sees it (lab 0.1.29: two status windows
/// for late approvals were open, behind the foreground window, and were never seen). The topmost round trip moves it
/// to the top of the ordinary windows and leaves it ordinary: it never stays on top of everything. While Windows says
/// the user should not be interrupted (busy, a full-screen program, or presentation mode), the window stays where it
/// is and only its taskbar button flashes (W6F-N1).
pub fn bring_up_quietly(hwnd: HWND) {
    let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
    // SAFETY: plain calls on a window this thread owns and a query into a local; the struct is fully initialized.
    unsafe {
        let mut state = 0;
        let quiet = SHQueryUserNotificationState(&mut state) == 0 && do_not_interrupt(state);
        if !quiet {
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
        }
        if GetForegroundWindow() != hwnd {
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            FlashWindowEx(&info);
        }
    }
}

/// Windows' states in which a window must not jump in front of the user's work: busy, a full-screen program, or
/// presentation mode. Quiet time and the rest do not stop it: a status window the user asked for by acting is not a
/// promotional notification.
pub fn do_not_interrupt(state: i32) -> bool {
    matches!(state, QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE)
}

/// How many child windows (controls) a window has, for the log.
pub fn child_count(hwnd: HWND) -> usize {
    let mut n = 0;
    // SAFETY: plain queries on a window this thread owns.
    unsafe {
        let mut c = GetWindow(hwnd, GW_CHILD);
        while !c.is_null() && n < 1000 {
            n += 1;
            c = GetWindow(c, GW_HWNDNEXT);
        }
    }
    n
}

/// Where a window is and whether it can be seen, for the log: its rectangle, visible and minimized flags, the
/// monitor work area it is on, and whether it is the foreground window or above or below it.
pub fn facts(hwnd: HWND) -> String {
    // SAFETY: plain queries with valid out pointers.
    unsafe {
        let mut r: RECT = std::mem::zeroed();
        GetWindowRect(hwnd, &mut r);
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        let work = if !monitor.is_null() && GetMonitorInfoW(monitor, &mut info) != 0 {
            let w = info.rcWork;
            format!("({},{})-({},{})", w.left, w.top, w.right, w.bottom)
        } else {
            "none".to_string()
        };
        let foreground = GetForegroundWindow();
        let order = if foreground == hwnd {
            "is the foreground window"
        } else if foreground.is_null() {
            "no foreground window"
        } else {
            // Walk up from this window: meeting the foreground window means this one is below it.
            let mut h = GetWindow(hwnd, GW_HWNDPREV);
            let mut below = false;
            for _ in 0..2000 {
                if h.is_null() {
                    break;
                }
                if h == foreground {
                    below = true;
                    break;
                }
                h = GetWindow(h, GW_HWNDPREV);
            }
            if below {
                "below the foreground window"
            } else {
                "above the foreground window"
            }
        };
        format!(
            "rect ({},{})-({},{}) visible={} minimized={} controls={} monitor work area {work}, {order}",
            r.left,
            r.top,
            r.right,
            r.bottom,
            IsWindowVisible(hwnd) != 0,
            IsIconic(hwnd) != 0,
            child_count(hwnd)
        )
    }
}

pub fn raise(hwnd: HWND) {
    // SAFETY: plain calls on a window this thread owns.
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_at_the_same_spot_step_aside() {
        let area = RECT {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 800,
        };
        let size = (456, 479);
        // Free: where it was asked for.
        assert_eq!(cascade((412, 136), size, &area, 28, &[]), (412, 136));
        // Taken: the next free step down and right.
        assert_eq!(cascade((412, 136), size, &area, 28, &[(412, 136)]), (440, 164));
        assert_eq!(
            cascade((412, 136), size, &area, 28, &[(412, 136), (440, 164)]),
            (468, 192)
        );
        // In the corner, the steps go up and left.
        assert_eq!(cascade((812, 309), size, &area, -28, &[(812, 309)]), (784, 281));
        // Never off the work area: with no room left, the asked-for place.
        let tight = RECT {
            left: 0,
            top: 0,
            right: 460,
            bottom: 480,
        };
        assert_eq!(cascade((2, 0), size, &tight, 28, &[(2, 0)]), (2, 0));
    }

    #[test]
    fn windows_stay_put_only_while_the_user_must_not_be_interrupted() {
        use windows_sys::Win32::UI::Shell::{QUNS_ACCEPTS_NOTIFICATIONS, QUNS_APP, QUNS_NOT_PRESENT, QUNS_QUIET_TIME};
        for s in [QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, QUNS_PRESENTATION_MODE] {
            assert!(do_not_interrupt(s));
        }
        for s in [
            QUNS_ACCEPTS_NOTIFICATIONS,
            QUNS_NOT_PRESENT,
            QUNS_QUIET_TIME,
            QUNS_APP,
            0,
            99,
        ] {
            assert!(!do_not_interrupt(s));
        }
    }

    #[test]
    fn fixed_fields_are_truncated_and_terminated() {
        let mut field = [0xFFFFu16; 8];
        fill(&mut field, "hello world");
        assert_eq!(String::from_utf16_lossy(&field[..7]), "hello w");
        assert_eq!(field[7], 0);
        let mut field = [0xFFFFu16; 3];
        fill(&mut field, "a\u{1F600}");
        assert_eq!(&field[..2], &[b'a' as u16, 0]);
    }

    #[test]
    fn text_size_setting_scales_the_layout() {
        assert_eq!(text_percent(-12), 100);
        assert_eq!(text_percent(12), 100);
        assert_eq!(text_percent(-15), 125);
        assert_eq!(text_percent(-9), 100);
        assert_eq!(text_percent(-60), 225);
        // 150 % DPI with 125 % text: 96-DPI units times 1.875.
        assert_eq!(scale(16, 144 * 125 / 100), 30);
    }

    #[test]
    fn layout_scales_with_dpi() {
        assert_eq!(scale(100, 96), 100);
        assert_eq!(scale(100, 144), 150);
        assert_eq!(scale(24, 192), 48);
    }
}
