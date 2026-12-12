//! The tray helper's user interface, written directly against Win32 so the
//! result is one small self-contained executable: a notification icon with a
//! menu, the support request form, and the About box.
//!
//! All state lives in one thread-local value. Window procedures borrow it
//! only briefly and never across a call that can run a nested message loop
//! (menus, message boxes, destroying a window).

use std::cell::RefCell;
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use kajigger_common::files::{TicketResult, TrayStatus};
use kajigger_common::paths::Paths;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ALREADY_EXISTS, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, DeleteObject, EndPaint, FrameRect, GetStockObject, GetSysColorBrush,
    InvalidateRect, SetDIBitsToDevice, UpdateWindow, DEFAULT_GUI_FONT, DIB_RGB_COLORS, HFONT, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, SystemParametersInfoForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::capture;
use crate::image::Bitmap;
use crate::spoolio::{self, Profile, Submission};

const WM_TRAY: u32 = WM_APP + 1;
const TRAY_ICON_ID: u32 = 1;
const TIMER_STATUS: usize = 1;
const TIMER_RESULT: usize = 2;
const TIMER_SELFTEST: usize = 3;
const MENU_SUPPORT: usize = 100;
const MENU_ABOUT: usize = 101;

const IDC_SEND: i32 = 1; // IDOK, so Enter presses it
const IDC_CANCEL: i32 = 2; // IDCANCEL, so Esc presses it
const IDC_SUBJECT: i32 = 1001;
const IDC_DESCRIPTION: i32 = 1002;
const IDC_NAME: i32 = 1003;
const IDC_EMAIL: i32 = 1004;
const IDC_PHONE: i32 = 1005;
const IDC_ATTACH: i32 = 1006;
const IDC_STATUS: i32 = 1007;

// Control styles and messages that are plain numbers in the Windows headers.
const ES_MULTILINE: u32 = 0x0004;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_WANTRETURN: u32 = 0x1000;
const BS_DEFPUSHBUTTON: u32 = 0x0001;
const BS_AUTOCHECKBOX: u32 = 0x0003;
const EM_SETLIMITTEXT: u32 = 0x00C5;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
/// The status line shows text from the service (a server's error message); `&` there is text, not a mnemonic.
const SS_NOPREFIX: u32 = 0x0080;
const COLOR_3DFACE: i32 = 15;
const COLOR_3DSHADOW: i32 = 16;

/// How long the form waits for the service before saying "queued".
const RESULT_WAIT: Duration = Duration::from_secs(45);
const STATUS_POLL_MS: u32 = 5000;

const MAIN_CLASS: &str = "KajiggerTrayMain";
const FORM_CLASS: &str = "KajiggerTrayForm";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copies text into a fixed-size UTF-16 field, always NUL-terminated.
fn fill(field: &mut [u16], text: &str) {
    let mut n = 0;
    for unit in text.encode_utf16() {
        if n + 1 >= field.len() {
            break;
        }
        field[n] = unit;
        n += 1;
    }
    // Never end on half of a surrogate pair.
    if n > 0 && (0xD800..0xDC00).contains(&field[n - 1]) {
        n -= 1;
    }
    field[n] = 0;
}

struct Form {
    hwnd: HWND,
    font: HFONT,
    /// Full-resolution capture taken before the form opened.
    screenshot: Option<Bitmap>,
    /// The same picture scaled for the preview.
    thumbnail: Option<Bitmap>,
    thumbnail_rect: RECT,
    /// Request that was written to the spool and is waiting for its answer.
    waiting: Option<(Uuid, Instant)>,
    finished: bool,
}

struct App {
    instance: HINSTANCE,
    paths: Paths,
    main: HWND,
    icon: HICON,
    taskbar_created: u32,
    status: TrayStatus,
    /// A status has been applied at least once (see `spoolio::status_to_apply`).
    status_applied: bool,
    icon_shown: bool,
    isolation_announced: bool,
    ghost_announced: bool,
    preview_announced: bool,
    /// Requests whose answer had not arrived when their form closed.
    pending: Vec<Uuid>,
    form: Option<Form>,
    selftest: Option<SelfTest>,
}

/// Development aid (`KAJIGGER_TRAY_SELFTEST=<dir>`): opens the form with a
/// test pattern in place of the screen, fills it in, saves pictures of the
/// window, sends the request, plays the service's part by writing a result,
/// and exits.
struct SelfTest {
    dir: PathBuf,
    step: u32,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Runs `f` with the application state unless it is already borrowed (which
/// only happens when Windows re-enters a window procedure).
fn with_app<T>(f: impl FnOnce(&mut App) -> T) -> Option<T> {
    APP.with(|cell| cell.try_borrow_mut().ok().and_then(|mut guard| guard.as_mut().map(f)))
}

// ------------------------------------------------------------------- icon

fn notify_data(main: HWND) -> NOTIFYICONDATAW {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = main;
    data.uID = TRAY_ICON_ID;
    data
}

fn tooltip(status: &TrayStatus) -> String {
    let base = if status.company_name.trim().is_empty() {
        "IT support".to_string()
    } else {
        format!("{} IT support", status.company_name.trim())
    };
    if status.isolated {
        format!("{base} (network isolated)")
    } else if status.ghost_notice.is_some() {
        format!("{base} (working in the background)")
    } else if status.preview_notice.is_some() {
        format!("{base} (screen previews on)")
    } else {
        base
    }
}

/// Who the notices name: the company from the policy, or "Your IT provider".
fn provider(status: &TrayStatus) -> String {
    if status.company_name.trim().is_empty() {
        "Your IT provider".to_string()
    } else {
        status.company_name.trim().to_string()
    }
}

/// What the user is told about desktop previews (protocol section 13), when the policy asks for it.
fn preview_sentence(status: &TrayStatus) -> Option<String> {
    let notice = status.preview_notice.as_ref()?;
    let every = match notice.interval_minutes.max(1) {
        1 => "every minute".to_string(),
        minutes => format!("every {minutes} minutes"),
    };
    let who = if status.company_name.trim().is_empty() {
        "your IT provider".to_string()
    } else {
        status.company_name.trim().to_string()
    };
    Some(format!(
        "A small picture of this screen is sent to {who} {every} so they can see what the computer is doing. \
         None is taken while the computer is locked."
    ))
}

/// The notification shown once per sign-in while previews are on and the policy asks for a notice. Like the Ghost
/// Shell notice it takes no focus and nothing has to be clicked.
pub fn preview_balloon(status: &TrayStatus) -> Option<(String, String)> {
    let text = preview_sentence(status)?;
    Some((format!("{} can see previews of this screen", provider(status)), text))
}

/// The notice that someone is working on the computer in the background (Ghost Shell). It is an ordinary
/// notification: it takes no focus and nothing has to be clicked.
pub fn ghost_balloon(status: &TrayStatus) -> Option<(String, String)> {
    let notice = status.ghost_notice.as_ref()?;
    let who = if status.company_name.trim().is_empty() {
        "Your IT provider".to_string()
    } else {
        status.company_name.trim().to_string()
    };
    let title = format!("{who} is working on this computer");
    let mut text = "In the background".to_string();
    if !notice.ticket.trim().is_empty() {
        text.push_str(&format!(", for ticket {}", notice.ticket.trim()));
    }
    text.push_str(". You can keep working; nothing on your screen will change.");
    if !notice.technician.trim().is_empty() {
        text.push_str(&format!("\n{}", notice.technician.trim()));
    }
    Some((title, text))
}

fn show_icon(main: HWND, icon: HICON, status: &TrayStatus, modify: bool) -> bool {
    let mut data = notify_data(main);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    data.hIcon = icon;
    fill(&mut data.szTip, &tooltip(status));
    // SAFETY: `data` is fully initialized and outlives the call.
    unsafe { Shell_NotifyIconW(if modify { NIM_MODIFY } else { NIM_ADD }, &data) != 0 }
}

fn hide_icon(main: HWND) {
    let data = notify_data(main);
    // SAFETY: as above.
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &data);
    }
}

fn balloon(main: HWND, title: &str, text: &str, warning: bool) {
    let mut data = notify_data(main);
    data.uFlags = NIF_INFO;
    fill(&mut data.szInfoTitle, title);
    fill(&mut data.szInfo, text);
    data.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
    // SAFETY: as above.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

/// Brings the icon, tooltip, and notifications in line with `status.json`.
fn apply_status(app: &mut App, status: TrayStatus) {
    let wanted = status.tray_enabled;
    // A tray the policy turns off answers nothing about this user's printers either.
    crate::link::set_enabled(wanted);
    if wanted && !app.icon_shown {
        app.icon_shown = show_icon(app.main, app.icon, &status, false);
    } else if !wanted && app.icon_shown {
        hide_icon(app.main);
        app.icon_shown = false;
    } else if wanted && (tooltip(&status) != tooltip(&app.status)) {
        show_icon(app.main, app.icon, &status, true);
    }
    if status.isolated && !app.isolation_announced && app.icon_shown {
        let message = if status.isolation_message.trim().is_empty() {
            kajigger_common::policy::DEFAULT_LOCKDOWN_MESSAGE.to_string()
        } else {
            status.isolation_message.clone()
        };
        balloon(app.main, "This computer has been isolated", &message, true);
        app.isolation_announced = true;
    }
    if !status.isolated {
        app.isolation_announced = false;
    }
    if let Some((title, text)) = ghost_balloon(&status) {
        if !app.ghost_announced && app.icon_shown {
            balloon(app.main, &title, &text, false);
            app.ghost_announced = true;
        }
    } else {
        app.ghost_announced = false;
    }
    if let Some((title, text)) = preview_balloon(&status) {
        if !app.preview_announced && app.icon_shown {
            balloon(app.main, &title, &text, false);
            app.preview_announced = true;
        }
    } else {
        app.preview_announced = false;
    }
    app.status = status;
}

// ------------------------------------------------------------------- menu

fn show_menu(main: HWND, help_request: bool) {
    // SAFETY: the menu is created, shown, and destroyed here; no application
    // state is borrowed while the menu's message loop runs.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        if help_request {
            AppendMenuW(menu, MF_STRING, MENU_SUPPORT, wide("Request support...").as_ptr());
        }
        AppendMenuW(menu, MF_STRING, MENU_ABOUT, wide("About").as_ptr());
        let mut point = POINT { x: 0, y: 0 };
        GetCursorPos(&mut point);
        // Required so the menu closes when the user clicks elsewhere.
        SetForegroundWindow(main);
        TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            point.x,
            point.y,
            0,
            main,
            null(),
        );
        PostMessageW(main, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }
}

fn about_text(status: &TrayStatus) -> String {
    let mut lines = Vec::new();
    let company = status.company_name.trim();
    lines.push(if company.is_empty() {
        "IT support".to_string()
    } else {
        company.to_string()
    });
    lines.push(String::new());
    if !status.device_name.is_empty() {
        lines.push(format!("Device: {}", status.device_name));
    }
    let version = if status.agent_version.is_empty() {
        kajigger_common::AGENT_VERSION
    } else {
        &status.agent_version
    };
    lines.push(format!("Agent version: {version}"));
    if !status.support_phone.trim().is_empty() {
        lines.push(format!("Phone: {}", status.support_phone.trim()));
    }
    if !status.support_email.trim().is_empty() {
        lines.push(format!("Email: {}", status.support_email.trim()));
    }
    if let Some(previews) = preview_sentence(status) {
        lines.push(String::new());
        lines.push(previews);
    }
    if status.isolated {
        lines.push(String::new());
        lines.push(status.isolation_message.clone());
    }
    lines.join("\n")
}

fn show_about(status: &TrayStatus) {
    let text = wide(&about_text(status));
    let caption = wide("About");
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
        );
    }
}

// ------------------------------------------------------------------- form

struct Layout {
    dpi: u32,
}

impl Layout {
    fn px(&self, value: i32) -> i32 {
        (i64::from(value) * i64::from(self.dpi) / 96) as i32
    }
}

const CLIENT_WIDTH: i32 = 448;
const CLIENT_HEIGHT: i32 = 516;
const MARGIN: i32 = 16;
const THUMB_WIDTH: i32 = CLIENT_WIDTH - 2 * MARGIN;
const THUMB_HEIGHT: i32 = 116;

fn message_font(dpi: u32) -> HFONT {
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
        if ok != 0 {
            let font = CreateFontIndirectW(&metrics.lfMessageFont);
            if !font.is_null() {
                return font;
            }
        }
        GetStockObject(DEFAULT_GUI_FONT) as HFONT
    }
}

#[allow(clippy::too_many_arguments)]
fn child(
    parent: HWND,
    instance: HINSTANCE,
    font: HFONT,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    id: i32,
    rect: (i32, i32, i32, i32),
) -> HWND {
    // SAFETY: class and text are NUL-terminated; the parent is a live window.
    unsafe {
        let hwnd = CreateWindowExW(
            ex_style,
            wide(class).as_ptr(),
            wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            rect.0,
            rect.1,
            rect.2,
            rect.3,
            parent,
            id as isize as HMENU,
            instance,
            null(),
        );
        if !hwnd.is_null() {
            SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
        }
        hwnd
    }
}

fn item(form: HWND, id: i32) -> HWND {
    // SAFETY: plain lookup of a child window.
    unsafe { GetDlgItem(form, id) }
}

fn set_text(form: HWND, id: i32, text: &str) {
    // SAFETY: the string is NUL-terminated and outlives the call.
    unsafe {
        SetWindowTextW(item(form, id), wide(text).as_ptr());
    }
}

fn get_text(form: HWND, id: i32) -> String {
    // SAFETY: the buffer is sized from the reported length plus the terminator.
    unsafe {
        let control = item(form, id);
        let len = GetWindowTextLengthW(control);
        if len <= 0 {
            return String::new();
        }
        let mut buffer = vec![0u16; len as usize + 1];
        let copied = GetWindowTextW(control, buffer.as_mut_ptr(), buffer.len() as i32);
        String::from_utf16_lossy(&buffer[..copied.max(0) as usize])
    }
}

fn is_checked(form: HWND, id: i32) -> bool {
    // SAFETY: plain message to a child control.
    unsafe { SendMessageW(item(form, id), BM_GETCHECK, 0, 0) == 1 }
}

fn enable(form: HWND, id: i32, enabled: bool) {
    // SAFETY: plain call on a child control.
    unsafe {
        EnableWindow(item(form, id), i32::from(enabled));
    }
}

/// Creates the support form. `screenshot` was captured before this call, so
/// the form itself is not in the picture.
fn open_form(instance: HINSTANCE, screenshot: Option<Bitmap>, activate: bool) -> Option<Form> {
    // SAFETY: standard window creation; every pointer passed is valid for
    // the duration of its call.
    unsafe {
        let dpi = GetDpiForSystem().max(96);
        let layout = Layout { dpi };
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let ex_style = WS_EX_CONTROLPARENT;
        let mut outer = RECT {
            left: 0,
            top: 0,
            right: layout.px(CLIENT_WIDTH),
            bottom: layout.px(CLIENT_HEIGHT),
        };
        AdjustWindowRectExForDpi(&mut outer, style, 0, ex_style, dpi);
        let (width, height) = (outer.right - outer.left, outer.bottom - outer.top);
        let x = ((GetSystemMetrics(SM_CXSCREEN) - width) / 2).max(0);
        let y = ((GetSystemMetrics(SM_CYSCREEN) - height) / 2).max(0);
        let hwnd = CreateWindowExW(
            ex_style,
            wide(FORM_CLASS).as_ptr(),
            wide("Request support").as_ptr(),
            style,
            x,
            y,
            width,
            height,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return None;
        }
        let font = message_font(dpi);
        let p = |v: i32| layout.px(v);
        let full = CLIENT_WIDTH - 2 * MARGIN;
        let half = (full - 12) / 2;
        let right = MARGIN + half + 12;
        let edit = WS_TABSTOP | ES_AUTOHSCROLL;
        let label = |text: &str, x: i32, y: i32, w: i32| {
            child(
                hwnd,
                instance,
                font,
                "STATIC",
                text,
                0,
                0,
                -1,
                (p(x), p(y), p(w), p(18)),
            );
        };

        let mut y = MARGIN;
        label("Subject", MARGIN, y, full);
        y += 20;
        let subject = child(
            hwnd,
            instance,
            font,
            "EDIT",
            "",
            edit,
            WS_EX_CLIENTEDGE,
            IDC_SUBJECT,
            (p(MARGIN), p(y), p(full), p(24)),
        );
        y += 24 + 10;

        label("Describe the problem", MARGIN, y, full);
        y += 20;
        let description = child(
            hwnd,
            instance,
            font,
            "EDIT",
            "",
            WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
            WS_EX_CLIENTEDGE,
            IDC_DESCRIPTION,
            (p(MARGIN), p(y), p(full), p(90)),
        );
        y += 90 + 10;

        label("Your name", MARGIN, y, half);
        label("Email", right, y, half);
        y += 20;
        let name = child(
            hwnd,
            instance,
            font,
            "EDIT",
            "",
            edit,
            WS_EX_CLIENTEDGE,
            IDC_NAME,
            (p(MARGIN), p(y), p(half), p(24)),
        );
        let email = child(
            hwnd,
            instance,
            font,
            "EDIT",
            "",
            edit,
            WS_EX_CLIENTEDGE,
            IDC_EMAIL,
            (p(right), p(y), p(half), p(24)),
        );
        y += 24 + 10;

        label("Phone", MARGIN, y, half);
        y += 20;
        let phone = child(
            hwnd,
            instance,
            font,
            "EDIT",
            "",
            edit,
            WS_EX_CLIENTEDGE,
            IDC_PHONE,
            (p(MARGIN), p(y), p(half), p(24)),
        );
        let attach = child(
            hwnd,
            instance,
            font,
            "BUTTON",
            "Attach a screenshot",
            WS_TABSTOP | BS_AUTOCHECKBOX,
            0,
            IDC_ATTACH,
            (p(right), p(y), p(half), p(24)),
        );
        y += 24 + 12;

        let thumbnail_rect = RECT {
            left: p(MARGIN),
            top: p(y),
            right: p(MARGIN + THUMB_WIDTH),
            bottom: p(y + THUMB_HEIGHT),
        };
        y += THUMB_HEIGHT + 10;

        child(
            hwnd,
            instance,
            font,
            "STATIC",
            "",
            SS_NOPREFIX,
            0,
            IDC_STATUS,
            (p(MARGIN), p(y), p(full), p(36)),
        );
        y += 36 + 8;

        child(
            hwnd,
            instance,
            font,
            "BUTTON",
            "Send request",
            WS_TABSTOP | BS_DEFPUSHBUTTON,
            0,
            IDC_SEND,
            (p(CLIENT_WIDTH - MARGIN - 100 - 10 - 120), p(y), p(120), p(30)),
        );
        child(
            hwnd,
            instance,
            font,
            "BUTTON",
            "Cancel",
            WS_TABSTOP,
            0,
            IDC_CANCEL,
            (p(CLIENT_WIDTH - MARGIN - 100), p(y), p(100), p(30)),
        );

        // The same limits the service enforces.
        for (control, limit) in [
            (subject, 200usize),
            (description, 10_000),
            (name, 100),
            (email, 254),
            (phone, 40),
        ] {
            SendMessageW(control, EM_SETLIMITTEXT, limit, 0);
        }
        let profile = Profile::load();
        set_text(hwnd, IDC_NAME, &profile.user_name);
        set_text(hwnd, IDC_EMAIL, &profile.user_email);
        set_text(hwnd, IDC_PHONE, &profile.phone);

        let thumbnail = screenshot.as_ref().map(|s| {
            s.fit(
                (thumbnail_rect.right - thumbnail_rect.left - 2).max(1) as u32,
                (thumbnail_rect.bottom - thumbnail_rect.top - 2).max(1) as u32,
            )
        });
        if screenshot.is_some() {
            SendMessageW(attach, BM_SETCHECK, 1, 0);
        } else {
            EnableWindow(attach, 0);
            set_text(
                hwnd,
                IDC_STATUS,
                "A screenshot could not be taken, so none will be attached.",
            );
        }

        ShowWindow(hwnd, if activate { SW_SHOWNORMAL } else { SW_SHOWNOACTIVATE });
        if activate {
            SetForegroundWindow(hwnd);
            SetFocus(subject);
        }
        UpdateWindow(hwnd);
        Some(Form {
            hwnd,
            font,
            screenshot,
            thumbnail,
            thumbnail_rect,
            waiting: None,
            finished: false,
        })
    }
}

/// Opens the form unless one is already open (then that one comes forward).
fn request_support() {
    let existing = with_app(|app| app.form.as_ref().map(|f| f.hwnd)).flatten();
    if let Some(hwnd) = existing {
        // SAFETY: the handle is a live window owned by this thread.
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        return;
    }
    let Some((instance, selftest)) = with_app(|app| (app.instance, app.selftest.is_some())) else {
        return;
    };
    // Capture first: the form must not be in its own screenshot. The
    // self-test uses a synthetic picture and never reads the real screen.
    let screenshot = if selftest {
        Some(crate::image::test_pattern(1920, 1080))
    } else {
        capture::capture_all_monitors()
    };
    let Some(form) = open_form(instance, screenshot, !selftest) else {
        return;
    };
    with_app(|app| app.form = Some(form));
}

/// What the Send button should do, decided with the state borrowed and
/// carried out after the borrow ends.
enum SendPlan {
    Nothing,
    Close(HWND),
    Submit {
        form: HWND,
        screenshot: Option<Bitmap>,
        paths: Paths,
    },
}

fn on_send(form_hwnd: HWND) {
    let plan = with_app(|app| match app.form.as_ref() {
        Some(f) if f.finished => SendPlan::Close(f.hwnd),
        Some(f) if f.waiting.is_some() => SendPlan::Nothing,
        Some(f) => SendPlan::Submit {
            form: f.hwnd,
            screenshot: if is_checked(f.hwnd, IDC_ATTACH) {
                f.screenshot.clone()
            } else {
                None
            },
            paths: app.paths.clone(),
        },
        None => SendPlan::Nothing,
    })
    .unwrap_or(SendPlan::Nothing);

    let (form, screenshot, paths) = match plan {
        SendPlan::Nothing => return,
        SendPlan::Close(hwnd) => {
            // SAFETY: destroying a window this thread owns.
            unsafe {
                DestroyWindow(hwnd);
            }
            return;
        }
        SendPlan::Submit {
            form,
            screenshot,
            paths,
        } => (form, screenshot, paths),
    };
    debug_assert!(form == form_hwnd);

    let png = match screenshot.map(|s| s.to_spool_png()) {
        Some(Ok(png)) => Some(png),
        Some(Err(_)) | None => None,
    };
    let submission = Submission {
        subject: get_text(form, IDC_SUBJECT),
        description: get_text(form, IDC_DESCRIPTION),
        user_name: get_text(form, IDC_NAME),
        user_email: get_text(form, IDC_EMAIL).trim().to_string(),
        phone: get_text(form, IDC_PHONE),
        screenshot_png: png,
    };
    match spoolio::submit(&paths, &submission) {
        Err(message) => set_text(form, IDC_STATUS, &message),
        Ok(id) => {
            Profile {
                user_name: submission.user_name.trim().to_string(),
                user_email: submission.user_email.clone(),
                phone: submission.phone.trim().to_string(),
            }
            .save();
            for control in [
                IDC_SUBJECT,
                IDC_DESCRIPTION,
                IDC_NAME,
                IDC_EMAIL,
                IDC_PHONE,
                IDC_ATTACH,
                IDC_SEND,
            ] {
                enable(form, control, false);
            }
            set_text(form, IDC_STATUS, "Sending your request...");
            with_app(|app| {
                if let Some(f) = app.form.as_mut() {
                    f.waiting = Some((id, Instant::now()));
                }
            });
            // SAFETY: timer on a window this thread owns.
            unsafe {
                SetTimer(form, TIMER_RESULT, 500, None);
            }
        }
    }
}

/// Shows the final state of the form: a message and a single Close button.
fn finish_form(form: HWND, message: &str) {
    set_text(form, IDC_STATUS, message);
    // Cancel becomes Close (it already closes the window); Send goes away.
    set_text(form, IDC_CANCEL, "Close");
    // SAFETY: plain calls on child windows of a live form.
    unsafe {
        ShowWindow(item(form, IDC_SEND), SW_HIDE);
        KillTimer(form, TIMER_RESULT);
        SetFocus(item(form, IDC_CANCEL));
    }
}

fn on_result_timer(form_hwnd: HWND) {
    enum Step {
        Nothing,
        Done(String),
        Queued(Uuid),
    }
    let step = with_app(|app| {
        let paths = app.paths.clone();
        let Some(form) = app.form.as_mut() else {
            return Step::Nothing;
        };
        let Some((id, since)) = form.waiting else {
            return Step::Nothing;
        };
        if let Some(result) = spoolio::take_result(&paths, &id) {
            form.waiting = None;
            form.finished = true;
            return Step::Done(spoolio::result_message(&result));
        }
        if since.elapsed() >= RESULT_WAIT {
            form.waiting = None;
            form.finished = true;
            return Step::Queued(id);
        }
        Step::Nothing
    })
    .unwrap_or(Step::Nothing);
    match step {
        Step::Nothing => {}
        Step::Done(message) => finish_form(form_hwnd, &format!("{message}.")),
        Step::Queued(id) => {
            with_app(|app| app.pending.push(id));
            finish_form(
                form_hwnd,
                "Your request is saved and will be sent as soon as this computer can reach the support server.",
            );
        }
    }
}

fn paint_form(hwnd: HWND) {
    let info = with_app(|app| {
        app.form
            .as_ref()
            .filter(|f| f.hwnd == hwnd)
            .map(|f| (f.thumbnail_rect, f.thumbnail.clone()))
    })
    .flatten();
    // SAFETY: BeginPaint and EndPaint bracket all drawing; the pixel buffer
    // and its header describe the same dimensions.
    unsafe {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let dc = BeginPaint(hwnd, &mut paint);
        if let Some((rect, Some(thumbnail))) = info {
            if is_checked(hwnd, IDC_ATTACH) {
                let (w, h) = (thumbnail.width as i32, thumbnail.height as i32);
                let x = rect.left + ((rect.right - rect.left) - w) / 2;
                let y = rect.top + ((rect.bottom - rect.top) - h) / 2;
                let header = capture::bitmap_info(w, h);
                SetDIBitsToDevice(
                    dc,
                    x,
                    y,
                    w as u32,
                    h as u32,
                    0,
                    0,
                    0,
                    h as u32,
                    thumbnail.bgra.as_ptr() as *const c_void,
                    &header,
                    DIB_RGB_COLORS,
                );
                let frame = RECT {
                    left: x - 1,
                    top: y - 1,
                    right: x + w + 1,
                    bottom: y + h + 1,
                };
                FrameRect(dc, &frame, GetSysColorBrush(COLOR_3DSHADOW));
            }
        }
        EndPaint(hwnd, &paint);
    }
}

unsafe extern "system" fn form_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            // Only button clicks matter; edit controls send change notices here too.
            if code != BN_CLICKED {
                return DefWindowProcW(hwnd, message, wparam, lparam);
            }
            match id {
                IDC_SEND => on_send(hwnd),
                IDC_CANCEL => {
                    DestroyWindow(hwnd);
                }
                IDC_ATTACH => {
                    let rect = with_app(|app| app.form.as_ref().map(|f| f.thumbnail_rect)).flatten();
                    if let Some(rect) = rect {
                        let grown = RECT {
                            left: rect.left - 2,
                            top: rect.top - 2,
                            right: rect.right + 2,
                            bottom: rect.bottom + 2,
                        };
                        InvalidateRect(hwnd, &grown, 1);
                    }
                }
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == TIMER_RESULT => {
            on_result_timer(hwnd);
            0
        }
        WM_PAINT => {
            paint_form(hwnd);
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_RESULT);
            let closed = with_app(|app| {
                let form = app.form.take();
                if let Some((id, _)) = form.as_ref().and_then(|f| f.waiting) {
                    // The answer will be shown as a notification instead.
                    app.pending.push(id);
                }
                form
            })
            .flatten();
            if let Some(form) = closed {
                DeleteObject(form.font);
            }
            0
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

// ------------------------------------------------------------ main window

/// Periodic work: re-read the status file and look for answers to requests
/// whose form is no longer waiting.
fn on_status_timer() {
    let results: Vec<(HWND, TicketResult)> = with_app(|app| {
        // A status file that cannot be read keeps what is shown (see `read_status`), once something is shown.
        if let Some(status) = spoolio::status_to_apply(spoolio::read_status(&app.paths), app.status_applied) {
            apply_status(app, status);
            app.status_applied = true;
        }
        let paths = app.paths.clone();
        let main = app.main;
        let mut found = Vec::new();
        app.pending.retain(|id| match spoolio::take_result(&paths, id) {
            Some(result) => {
                found.push((main, result));
                false
            }
            None => true,
        });
        found
    })
    .unwrap_or_default();
    for (main, result) in results {
        balloon(main, "Support request", &spoolio::result_message(&result), !result.ok);
    }
}

unsafe extern "system" fn main_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_TRAY => {
            let event = (lparam & 0xFFFF) as u32;
            let help = with_app(|app| app.status.help_request).unwrap_or(true);
            match event {
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, help),
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    if help {
                        request_support();
                    } else {
                        show_menu(hwnd, help);
                    }
                }
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            match wparam & 0xFFFF {
                MENU_SUPPORT => {
                    // The policy may have changed while the menu was open.
                    if with_app(|app| app.status.help_request).unwrap_or(false) {
                        request_support();
                    }
                }
                MENU_ABOUT => {
                    if let Some(status) = with_app(|app| app.status.clone()) {
                        show_about(&status);
                    }
                }
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == TIMER_STATUS => {
            on_status_timer();
            0
        }
        WM_TIMER if wparam == TIMER_SELFTEST => {
            selftest_step(hwnd);
            0
        }
        WM_DESTROY => {
            hide_icon(hwnd);
            PostQuitMessage(0);
            0
        }
        _ => {
            // Explorer restarted: the notification area is new and empty.
            let recreated = with_app(|app| {
                if message == app.taskbar_created && app.taskbar_created != 0 {
                    app.icon_shown = false;
                    let status = app.status.clone();
                    apply_status(app, status);
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
            if recreated {
                0
            } else {
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
        }
    }
}

// --------------------------------------------------------------- self-test

fn save_png(path: &std::path::Path, bitmap: Option<Bitmap>) {
    if let Some(png) = bitmap.and_then(|b| b.to_png().ok()) {
        let _ = std::fs::write(path, png);
    }
}

fn selftest_step(main: HWND) {
    let Some((dir, step, form, paths)) = with_app(|app| {
        let test = app.selftest.as_mut()?;
        test.step += 1;
        Some((
            test.dir.clone(),
            test.step,
            app.form.as_ref().map(|f| f.hwnd),
            app.paths.clone(),
        ))
    })
    .flatten() else {
        return;
    };
    let note = |name: &str, text: &str| {
        let _ = std::fs::write(dir.join(name), text);
    };
    match (step, form) {
        (1, _) => {
            // The real capture path is exercised, but only its size is kept.
            let size = capture::capture_all_monitors().map(|b| format!("{}x{}", b.width, b.height));
            note("capture.txt", size.as_deref().unwrap_or("capture failed"));
            request_support();
        }
        (2, Some(form)) => {
            set_text(form, IDC_SUBJECT, "Printer in room 204 prints blank pages");
            set_text(
                form,
                IDC_DESCRIPTION,
                "Since this morning every page comes out blank.\r\nToner was replaced last week.",
            );
            set_text(form, IDC_NAME, "Jo Smith");
            set_text(form, IDC_EMAIL, "jo.smith@example.com");
            set_text(form, IDC_PHONE, "555 0100");
            // SAFETY: repainting a window this thread owns.
            unsafe {
                UpdateWindow(form);
            }
        }
        (3, Some(form)) => {
            save_png(&dir.join("form.png"), capture::snapshot_window(form));
            on_send(form);
        }
        (4, Some(form)) => {
            save_png(&dir.join("form-sending.png"), capture::snapshot_window(form));
            // Play the service's part: answer the request that was just
            // written. With KAJIGGER_TRAY_SELFTEST_REAL set, a running agent
            // service is expected to answer instead.
            let real_service = std::env::var_os("KAJIGGER_TRAY_SELFTEST_REAL").is_some();
            let waiting = with_app(|app| app.form.as_ref().and_then(|f| f.waiting.map(|(id, _)| id))).flatten();
            match waiting {
                Some(id) => {
                    note("request-id.txt", &id.to_string());
                    if !real_service {
                        let request = paths.tickets_dir().join(kajigger_common::files::request_file_name(&id));
                        note("request.json", &std::fs::read_to_string(&request).unwrap_or_default());
                        let result = paths.tickets_dir().join(kajigger_common::files::result_file_name(&id));
                        let _ = kajigger_common::files::write_json_atomic(&result, &TicketResult::success(1007));
                    }
                }
                None => note(
                    "error.txt",
                    &format!("nothing was submitted: {}", get_text(form, IDC_STATUS)),
                ),
            }
        }
        (5, _) => {}
        (n, Some(form)) => {
            // Wait for the answer (a real service needs a few seconds), at most about a minute.
            let finished = with_app(|app| app.form.as_ref().is_some_and(|f| f.finished)).unwrap_or(true);
            if !finished && n < 90 {
                return;
            }
            save_png(&dir.join("form-done.png"), capture::snapshot_window(form));
            note("status.txt", &get_text(form, IDC_STATUS));
            // SAFETY: destroying windows this thread owns.
            unsafe {
                DestroyWindow(form);
            }
        }
        _ => {
            note(
                "about.txt",
                &with_app(|app| about_text(&app.status)).unwrap_or_default(),
            );
            // SAFETY: as above; this ends the message loop.
            unsafe {
                KillTimer(main, TIMER_SELFTEST);
                DestroyWindow(main);
            }
        }
    }
}

// -------------------------------------------------------------------- run

fn register_class(instance: HINSTANCE, name: &str, proc: WNDPROC, icon: HICON) -> bool {
    let class_name = wide(name);
    // SAFETY: the class struct is fully initialized; the name outlives the call.
    unsafe {
        let mut class: WNDCLASSEXW = std::mem::zeroed();
        class.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        class.lpfnWndProc = proc;
        class.hInstance = instance;
        class.hIcon = icon;
        class.hIconSm = icon;
        class.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        class.hbrBackground = GetSysColorBrush(COLOR_3DFACE);
        class.lpszClassName = class_name.as_ptr();
        RegisterClassExW(&class) != 0
    }
}

fn load_icon(instance: HINSTANCE) -> HICON {
    // Resources are named by number: the "pointer" is the integer 1 (what
    // the MAKEINTRESOURCE macro produces), the icon the build script embeds.
    let resource = std::ptr::without_provenance::<u16>(1);
    // SAFETY: the stock application icon is the fallback when the resource is missing.
    unsafe {
        let size = GetSystemMetrics(SM_CXSMICON).max(16);
        let icon = LoadImageW(instance, resource, IMAGE_ICON, size, size, LR_DEFAULTCOLOR) as HICON;
        if icon.is_null() {
            LoadIconW(null_mut(), IDI_APPLICATION)
        } else {
            icon
        }
    }
}

/// Runs the tray helper until the session ends.
pub fn run() {
    let selftest_dir = std::env::var_os("KAJIGGER_TRAY_SELFTEST")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    // SAFETY: standard Win32 application setup and message loop on one thread.
    unsafe {
        // One helper per session.
        let mutex_name = wide(if selftest_dir.is_some() {
            "Local\\KajiggerTraySelfTest"
        } else {
            "Local\\KajiggerTray"
        });
        let mutex = CreateMutexW(null(), 0, mutex_name.as_ptr());
        if mutex.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }

        let instance: HINSTANCE = GetModuleHandleW(null());
        let icon = load_icon(instance);
        if !register_class(instance, MAIN_CLASS, Some(main_proc), icon)
            || !register_class(instance, FORM_CLASS, Some(form_proc), icon)
        {
            return;
        }
        let main = CreateWindowExW(
            0,
            wide(MAIN_CLASS).as_ptr(),
            wide("ITKJ Endpoint Agent").as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if main.is_null() {
            return;
        }

        let paths = Paths::resolve(None);
        let app = App {
            instance,
            paths,
            main,
            icon,
            taskbar_created: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            status: TrayStatus::default(),
            status_applied: false,
            icon_shown: false,
            isolation_announced: false,
            ghost_announced: false,
            preview_announced: false,
            pending: Vec::new(),
            form: None,
            selftest: selftest_dir.map(|dir| SelfTest { dir, step: 0 }),
        };
        let selftest = app.selftest.is_some();
        APP.with(|cell| *cell.borrow_mut() = Some(app));

        on_status_timer();
        SetTimer(main, TIMER_STATUS, STATUS_POLL_MS, None);
        if selftest {
            SetTimer(main, TIMER_SELFTEST, 700, None);
        } else {
            crate::link::start();
        }

        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            // Let the form handle Tab, Enter, and Esc like a dialog.
            let form = with_app(|app| app.form.as_ref().map(|f| f.hwnd)).flatten();
            if let Some(form) = form {
                if IsDialogMessageW(form, &message) != 0 {
                    continue;
                }
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        APP.with(|cell| cell.borrow_mut().take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_fields_are_truncated_and_terminated() {
        let mut field = [0xFFFFu16; 8];
        fill(&mut field, "hello world");
        assert_eq!(String::from_utf16_lossy(&field[..7]), "hello w");
        assert_eq!(field[7], 0);

        let mut field = [0xFFFFu16; 4];
        fill(&mut field, "ab");
        assert_eq!(&field[..3], &[b'a' as u16, b'b' as u16, 0]);

        // A surrogate pair that does not fit is dropped whole.
        let mut field = [0xFFFFu16; 3];
        fill(&mut field, "a\u{1F600}");
        assert_eq!(&field[..2], &[b'a' as u16, 0]);
    }

    #[test]
    fn tooltip_and_about_text() {
        let mut status = TrayStatus::default();
        assert_eq!(tooltip(&status), "IT support");
        status.company_name = "Blue IT".into();
        status.device_name = "PC-042".into();
        status.support_phone = "555 0100".into();
        status.agent_version = "0.1.0".into();
        assert_eq!(tooltip(&status), "Blue IT IT support");
        let about = about_text(&status);
        assert!(about.starts_with("Blue IT\n"));
        assert!(about.contains("Device: PC-042"));
        assert!(about.contains("Agent version: 0.1.0"));
        assert!(about.contains("Phone: 555 0100"));
        assert!(!about.contains("Email:"));
        status.isolated = true;
        status.isolation_message = "Isolated by IT".into();
        assert!(tooltip(&status).contains("isolated"));
        assert!(about_text(&status).ends_with("Isolated by IT"));
    }

    #[test]
    fn layout_scales_with_dpi() {
        assert_eq!(Layout { dpi: 96 }.px(100), 100);
        assert_eq!(Layout { dpi: 144 }.px(100), 150);
        assert_eq!(Layout { dpi: 192 }.px(24), 48);
    }
}

#[cfg(test)]
mod ghost_notice_tests {
    use super::*;

    #[test]
    fn the_ghost_notice_names_the_provider_ticket_and_technician() {
        let mut status = TrayStatus {
            company_name: "Bayside IT".into(),
            ..TrayStatus::default()
        };
        assert!(ghost_balloon(&status).is_none());
        assert!(!tooltip(&status).contains("background"));
        status.ghost_notice = Some(kajigger_common::files::GhostNotice {
            technician: "Sam Ortiz".into(),
            ticket: "#2214".into(),
        });
        let (title, text) = ghost_balloon(&status).unwrap();
        assert_eq!(title, "Bayside IT is working on this computer");
        assert!(
            text.contains("for ticket #2214")
                && text.contains("nothing on your screen will change")
                && text.ends_with("Sam Ortiz")
        );
        assert!(tooltip(&status).contains("working in the background"));
        status.company_name.clear();
        assert!(ghost_balloon(&status).unwrap().0.starts_with("Your IT provider"));
    }
}

#[cfg(test)]
mod preview_notice_tests {
    use super::*;

    #[test]
    fn the_preview_notice_says_who_and_how_often() {
        let mut status = TrayStatus {
            company_name: "Bayside IT".into(),
            ..TrayStatus::default()
        };
        assert!(preview_balloon(&status).is_none());
        assert!(!about_text(&status).contains("picture of this screen"));
        status.preview_notice = Some(kajigger_common::files::PreviewNotice { interval_minutes: 5 });
        let (title, text) = preview_balloon(&status).unwrap();
        assert_eq!(title, "Bayside IT can see previews of this screen");
        assert!(text.contains("sent to Bayside IT every 5 minutes") && text.contains("locked"));
        assert!(about_text(&status).contains("every 5 minutes"));
        assert_eq!(tooltip(&status), "Bayside IT IT support (screen previews on)");
        status.company_name.clear();
        status.preview_notice = Some(kajigger_common::files::PreviewNotice { interval_minutes: 1 });
        let (title, text) = preview_balloon(&status).unwrap();
        assert!(title.starts_with("Your IT provider"));
        assert!(text.contains("sent to your IT provider every minute"));
        // Isolation and Ghost Shell take the tooltip first.
        status.isolated = true;
        assert!(tooltip(&status).contains("isolated"));
    }
}
