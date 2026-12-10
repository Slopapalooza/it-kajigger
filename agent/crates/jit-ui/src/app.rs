//! The UI itself: the notification icon and its menu, the Technician Mode hotkey, the windows, and what happens when
//! the broker answers or sends an event.
//!
//! One thread owns every window. Calls to the broker run on worker threads (`broker::call`) and come back through a
//! channel plus a posted `WM_FEED`. All state lives in one thread-local value; window procedures borrow it briefly
//! and never across a call that can run a nested message loop (menus, message boxes, creating or destroying a
//! window), which is why most functions decide with the state borrowed and act after the borrow ends.
//!
//! The UI never decides authorization. It shows what the broker returns, sends only what the user explicitly
//! chose, and treats a missing answer as "no answer", never as a yes.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kajigger_jit_common::ui::{
    Branding, CatalogItemView, EventKind, RequestKind, RequestView, TechModeState, TechModeView, UiOp, UiResponse,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, SYSTEMTIME,
    WPARAM,
};
use windows_sys::Win32::Globalization::{GetDateFormatEx, GetTimeFormatEx, DATE_SHORTDATE, TIME_NOSECONDS};
use windows_sys::Win32::Graphics::Gdi::{GetSysColorBrush, HDC};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSRegisterSessionNotification, WTSSessionInfoEx,
    NOTIFY_FOR_THIS_SESSION, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::System::Time::SystemTimeToTzSpecificLocalTime;
use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{NMHDR, NM_CUSTOMDRAW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, RegisterHotKey, SetFocus, UnregisterHotKey};
use windows_sys::Win32::UI::Shell::{
    SHQueryUserNotificationState, SetCurrentProcessExplicitAppUserModelID, Shell_NotifyIconW, NIF_ICON, NIF_INFO,
    NIF_MESSAGE, NIF_REALTIME, NIF_TIP, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, QUNS_ACCEPTS_NOTIFICATIONS, QUNS_APP, QUNS_BUSY, QUNS_NOT_PRESENT,
    QUNS_PRESENTATION_MODE, QUNS_QUIET_TIME, QUNS_RUNNING_D3D_FULL_SCREEN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::broker::{self, Answer, CallError, Feed};
use crate::dialog;
use crate::layout::{self, Decor, StatusInput};
use crate::model::{self, Contact, Current, Notice, Phase, Presence, Primary, Queued, StatusContext, Subject};
use crate::text;
use crate::wnd::{self, Built, Ctl, Font, Place};

const WM_TRAY: u32 = WM_APP + 1;
const WM_FEED: u32 = WM_APP + 2;
const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;
/// The icon was chosen with the keyboard (Enter or Space after Win+B).
const NIN_SELECT: u32 = WM_USER;
const NIN_KEYSELECT: u32 = WM_USER + 1;
const TRAY_ICON_ID: u32 = 1;
const HOTKEY_ID: i32 = 1;
const MOD_NOREPEAT: u32 = 0x4000;
const TIMER_TICK: usize = 1;
/// The resident's request list refresh (see [`poll`]).
const TIMER_POLL: usize = 2;
/// How often the resident reads the request list where the native route is on. The broker sends no
/// `request_updated` for native requests (lab 0.1.29), so without this a native lease that starts, runs, and ends
/// is seen only at the next reconnect.
const POLL_MS: u32 = 15_000;

const MENU_REQUEST: usize = 200;
const MENU_MINE: usize = 201;
const MENU_CATALOG: usize = 202;
const MENU_TECH: usize = 203;
const MENU_ABOUT: usize = 204;

// Control IDs. IDOK and IDCANCEL let Enter and Esc work as in a dialog.
const ID_OK: i32 = 1;
const ID_CLOSE: i32 = 2;
const ID_HEADLINE: i32 = 100;
const ID_DETAILS: i32 = 101;
const ID_COUNTDOWN: i32 = 102;
const ID_NOTE: i32 = 103;
const ID_MSG: i32 = 104;
const ID_SUBJECT: i32 = 105;
const ID_SMALL: i32 = 106;
const ID_ACTION: i32 = 110;
const ID_ACTION2: i32 = 111;
/// The button that starts or ends something (Run now, Confirm, End access, Launch, Run). Never ID 1: Enter outside a
/// button sends ID 1, and in these windows that is Close.
const ID_PRIMARY: i32 = 112;
const ID_FILE: i32 = 120;
const ID_ARGS: i32 = 121;
const ID_REASON: i32 = 122;
const ID_TICKET: i32 = 123;
const ID_BROWSE: i32 = 124;
const ID_REASON_LABEL: i32 = 125;
const ID_INFO: i32 = 126;
const ID_LIST: i32 = 130;
const ID_DESC: i32 = 131;
const ID_CATEGORY_LABEL: i32 = 132;
const ID_CATEGORY: i32 = 133;
const ID_LIST_LABEL: i32 = 134;
const ID_PARAM_LABEL: i32 = 140;
const ID_PARAM: i32 = 150;
const ID_PARAM_LAST: i32 = ID_PARAM + model::MAX_PARAMS as i32 - 1;

const MAIN_CLASS: &str = "ItkjJitUiMain";
const WINDOW_CLASS: &str = "ItkjJitUiWindow";
/// The resident instance's hidden window title; `request` mode finds the resident by it.
const RESIDENT_TITLE: &str = "ITKJ Admin Access (resident)";
const MUTEX_NAME: &str = "Local\\ITKJJitUi";
/// The AppUserModelID notifications are shown under. The broker's installer registers its display name and icon
/// (`HKLM\SOFTWARE\Classes\AppUserModelId\ITKJ.JitAccess`); without that, Windows shows the ID itself.
const APP_ID: &str = kajigger_jit_common::consts::TOAST_APP_ID;
/// `WM_COPYDATA` tag for "show this request" from a `request` instance to the resident one.
const COPYDATA_SHOW_REQUEST: usize = 0x4A49_5455;
/// The hotkey sends at most one Technician Mode request in this period.
const HOTKEY_PAUSE: Duration = Duration::from_secs(10);

/// What a worker sends back to the window thread.
enum Msg {
    Feed(Feed),
    Done {
        tag: Tag,
        result: Result<Answer, CallError>,
        /// The event mark when the call was sent (see [`mark`]).
        since: u64,
    },
}

/// Window handles cross threads as numbers; they are only used again on the window thread.
#[derive(Clone, Copy, PartialEq, Eq)]
struct H(isize);

impl H {
    fn of(hwnd: HWND) -> H {
        H(hwnd as isize)
    }
    fn hwnd(self) -> HWND {
        self.0 as HWND
    }
}

/// Which window an answer belongs to and what it was for.
#[derive(Clone)]
enum Tag {
    Submit(H),
    Act(H),
    List(H),
    Catalog(H),
    RunTask(H),
    TechAsk(H),
    TechLaunch(H),
    TechEnd(H),
    Open(String),
    /// The resident's own refresh of the request list ([`poll`]).
    Poll,
}

enum Kind {
    /// The request form: the chosen file and, after a hand-off, the native attempt sent with the request.
    Form(model::FormState),
    Status {
        id: String,
    },
    List {
        ids: Vec<String>,
    },
    Catalog {
        items: Vec<CatalogItemView>,
        groups: Groups,
    },
    /// `shown`: the palette item whose settings the drop-downs show (so a refresh keeps the user's picks).
    Tech {
        shown: Option<String>,
        groups: Groups,
    },
}

/// A list of catalog or palette items grouped by category, and the category drop-down above it.
#[derive(Default)]
struct Groups {
    /// The drop-down's choices (`None`: all categories).
    filters: Vec<Option<usize>>,
    filter: Option<usize>,
    /// Item position for each list row.
    visible: Vec<usize>,
}

/// What to show after grouping: the drop-down (only when its choices changed) and the list rows.
struct GroupPlan {
    filter_labels: Option<Vec<String>>,
    filter_index: usize,
    rows: Vec<String>,
    any: bool,
}

impl Groups {
    /// Groups `items` by the categories in `known`, keeping the chosen category while it still has items.
    fn regroup(&mut self, items: &[CatalogItemView], known: &broker::Categories) -> GroupPlan {
        let cats: Vec<usize> = items
            .iter()
            .map(|i| model::category_index(known.get(&i.item_id).map(String::as_str)))
            .collect();
        let filters = model::category_filters(&cats);
        let keys: Vec<Option<usize>> = filters.iter().map(|(k, _)| *k).collect();
        if !keys.contains(&self.filter) {
            self.filter = None;
        }
        let changed = keys != self.filters;
        self.filters = keys;
        self.visible = model::visible_items(&cats, self.filter);
        let all = self.filter.is_none();
        GroupPlan {
            filter_labels: changed.then(|| filters.into_iter().map(|(_, label)| label).collect()),
            filter_index: self.filters.iter().position(|k| *k == self.filter).unwrap_or(0),
            rows: self
                .visible
                .iter()
                .map(|&i| model::grouped_line(&items[i], cats[i], all))
                .collect(),
            any: !items.is_empty(),
        }
    }

    fn item<'a>(&self, items: &'a [CatalogItemView], row: Option<usize>) -> Option<&'a CatalogItemView> {
        row.and_then(|r| self.visible.get(r)).and_then(|&i| items.get(i))
    }
}

/// Shows a grouping: the category drop-down (hidden while there are no items) and the list.
fn show_groups(hwnd: HWND, plan: GroupPlan, select: Option<usize>) {
    if let Some(labels) = &plan.filter_labels {
        wnd::set_choices(hwnd, ID_CATEGORY, labels);
        wnd::select_choice(hwnd, ID_CATEGORY, plan.filter_index);
    }
    wnd::show(hwnd, ID_CATEGORY_LABEL, plan.any);
    wnd::show(hwnd, ID_CATEGORY, plan.any);
    wnd::set_list(hwnd, ID_LIST, &plan.rows, select);
}

/// The category picked in a window's drop-down; regrouping happens on the next refresh.
fn pick_category(hwnd: HWND) {
    let index = wnd::choice(hwnd, ID_CATEGORY);
    with_app(|app| {
        let groups = match app.win_mut(hwnd).map(|w| &mut w.kind) {
            Some(Kind::Catalog { groups, .. }) | Some(Kind::Tech { groups, .. }) => groups,
            _ => return,
        };
        if let Some(filter) = index.and_then(|i| groups.filters.get(i)) {
            groups.filter = *filter;
        }
    });
}

struct Win {
    built: Built,
    kind: Kind,
    busy: bool,
    /// Focus to give back when the window is activated again.
    last_focus: HWND,
    /// A status window an event opened that the user has not switched to (see [`model::AutoClose`]).
    auto: bool,
    /// The clock that closes it after its request finished.
    closing: model::AutoClose,
    /// Where the message bar and the footer of a window with a fixed layout go.
    frame: Option<Frame>,
}

/// The bottom of a window with a fixed layout: its content ends at `top`; the message bar (while there is a
/// message), the divider and the footer buttons follow ([`fit_tail`]).
struct Frame {
    width: i32,
    top: i32,
    decor: Vec<Decor>,
    /// Footer buttons by ID with their widths, from the left edge and from the right edge.
    left: Vec<(i32, i32)>,
    right: Vec<(i32, i32)>,
    /// Buttons that take another button's place when that one is hidden.
    alias: Vec<(i32, i32)>,
}

/// A window's client size, its controls' places and its decoration.
type Initial = ((i32, i32), Vec<(i32, layout::Rect)>, Vec<Decor>);

impl Frame {
    /// The window's client size and every control's place with no message.
    fn initial(&self) -> Initial {
        let t = layout::tail(
            self.width,
            self.top,
            0,
            &self.left.iter().map(|b| b.1).collect::<Vec<_>>(),
            &self.right.iter().map(|b| b.1).collect::<Vec<_>>(),
        );
        let mut rects: Vec<(i32, layout::Rect)> = Vec::new();
        for ((id, _), r) in self.left.iter().zip(&t.left).chain(self.right.iter().zip(&t.right)) {
            rects.push((*id, *r));
        }
        for (id, of) in &self.alias {
            if let Some((_, r)) = rects.iter().find(|(i, _)| i == of).copied() {
                rects.push((*id, r));
            }
        }
        let mut decor = self.decor.clone();
        decor.push(Decor::Divider(t.divider));
        (t.client, rects, decor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Request(String),
    Techmode,
    /// The request form after a `native_handoff` event (fallback only, contract 11.9).
    Handoff(model::Handoff),
}

struct App {
    instance: HINSTANCE,
    main: HWND,
    /// The notification icon by [`model::TrayLight`], in its order (the first is the program icon).
    lights: [HICON; 5],
    resident: bool,
    taskbar_created: u32,
    icon_shown: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    hello: Option<UiResponse>,
    /// `None` until the broker answered or failed once.
    available: Option<bool>,
    fallback: Contact,
    device: String,
    requests: HashMap<String, RequestView>,
    /// Request IDs newest first, as the broker listed them (plus ones learned since).
    order: Vec<String>,
    /// The event mark at which an event last changed each request (see [`mark`]).
    touched: HashMap<String, u64>,
    techmode: Option<TechModeView>,
    techmode_touched: u64,
    /// Technician sessions whose running-access window was opened once already; closing it keeps it closed.
    auto_opened: HashSet<String>,
    /// Catalog and palette item categories by `item_id`, from every answer and event.
    categories: broker::Categories,
    tech_launches: Vec<String>,
    wins: Vec<Win>,
    /// The hotkey text and whether it is registered.
    hotkey: Option<(String, bool)>,
    last_hotkey: Option<Instant>,
    balloon_target: Option<Target>,
    /// What the notification on screen is about, to take it down once that has moved on.
    balloon_subject: Option<Subject>,
    /// General notices shown lately, so a repeated one (each policy revision) is shown once.
    recent_general: Vec<(String, Instant)>,
    /// Whether the session is locked or disconnected: no notifications then.
    presence: Presence,
    /// WTSRegisterSessionNotification succeeded.
    wts_registered: bool,
    /// Request and Technician Mode states when the session went away, to notify what changed once it is back.
    away_snapshot: Option<(HashMap<String, Phase>, Option<TechModeState>)>,
    /// `request` mode: submissions still waiting for an answer keep the process alive.
    pending_submits: usize,
    /// A request list refresh ([`poll`]) is out.
    polling: bool,
    /// An event asked for a refresh as soon as this batch is applied.
    poll_soon: bool,
    /// Native work was seen here (a lease warning without a request, a late approval, or a native request listed),
    /// so the refresh runs even while the broker's `features.native_uac` says no. The broker reports it on only where
    /// the native route is certified and the policy leaves it on (W6L-M1), so native work can outlast a no: a lease
    /// still running after the route or the policy turned it off (W8M2-N1).
    native_seen: bool,
    /// The `sent` number of the last request list applied (W6L-N2).
    last_list: u64,
    /// The last refresh failed; logged once until one succeeds (W6L-N4).
    poll_failing: bool,
    stop: Arc<AtomicBool>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    /// The resident's single-instance mutex, released at once when an update replaces this copy.
    static MUTEX: Cell<HANDLE> = const { Cell::new(std::ptr::null_mut()) };
    /// The way back from worker threads: the channel and the window that drains it. Kept apart from `APP` so a call
    /// can be sent even while `APP` is borrowed.
    static LINK: RefCell<Option<(Sender<Msg>, H)>> = const { RefCell::new(None) };
    /// Requests handed over by `request` instances, waiting to be looked up.
    static PENDING_OPEN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// Counts events applied on this thread. A call's answer is compared with the mark at the time it was sent to
    /// tell whether an event may be newer than the answer.
    static MARK: Cell<u64> = const { Cell::new(0) };
}

fn mark() -> u64 {
    MARK.with(Cell::get)
}

fn bump_mark() -> u64 {
    MARK.with(|m| {
        m.set(m.get() + 1);
        m.get()
    })
}

/// Runs `f` with the application state unless it is already borrowed (which only happens when Windows re-enters a
/// window procedure).
fn with_app<T>(f: impl FnOnce(&mut App) -> T) -> Option<T> {
    APP.with(|cell| cell.try_borrow_mut().ok().and_then(|mut guard| guard.as_mut().map(f)))
}

// ------------------------------------------------------------------ facts

impl App {
    fn branding(&self) -> Branding {
        self.hello.as_ref().and_then(|h| h.branding.clone()).unwrap_or_default()
    }

    fn contact(&self) -> Contact {
        let from_broker = self
            .hello
            .as_ref()
            .and_then(|h| h.branding.as_ref())
            .map(Contact::from_branding);
        from_broker.unwrap_or_default().or(&self.fallback)
    }

    /// Some administrator access runs now in this session.
    fn any_running(&self) -> bool {
        self.requests.values().any(|r| model::phase(r).running())
            || self
                .techmode
                .as_ref()
                .is_some_and(|t| matches!(t.state, TechModeState::Active | TechModeState::Paused))
    }

    fn features(&self) -> kajigger_jit_common::ui::Features {
        self.hello.as_ref().and_then(|h| h.features.clone()).unwrap_or_default()
    }

    fn win(&self, hwnd: HWND) -> Option<&Win> {
        self.wins.iter().find(|w| w.built.hwnd == hwnd)
    }

    fn win_mut(&mut self, hwnd: HWND) -> Option<&mut Win> {
        self.wins.iter_mut().find(|w| w.built.hwnd == hwnd)
    }

    fn status_win(&self, id: &str) -> Option<HWND> {
        self.wins
            .iter()
            .find(|w| matches!(&w.kind, Kind::Status { id: i } if i == id))
            .map(|w| w.built.hwnd)
    }

    /// Tells every status window what the UI knows about its request now, so an end that is gone again before the
    /// window's next tick is not missed (W6H-N1).
    fn note_status_wins(&mut self) {
        let requests = &self.requests;
        for w in &mut self.wins {
            if let Kind::Status { id } = &w.kind {
                w.closing.note(requests.get(id));
            }
        }
    }

    fn tech_win(&self) -> Option<HWND> {
        self.wins
            .iter()
            .find(|w| matches!(w.kind, Kind::Tech { .. }))
            .map(|w| w.built.hwnd)
    }

    /// Merges a request into the known ones (see [`model::merge_request`]); returns its previous phase.
    fn merge(&mut self, r: RequestView, older_possible: bool) -> Option<Phase> {
        let id = r.request_id.clone();
        if !text::is_request_id(&id) {
            return None;
        }
        let old = self.requests.get(&id);
        let old_state = old.map(model::phase);
        if let Some(merged) = model::merge_request(old, r, older_possible) {
            if self.requests.insert(id.clone(), merged).is_none() {
                self.order.insert(0, id);
                self.order.truncate(200);
            }
            self.note_status_wins();
        }
        old_state
    }

    /// Applies an event's view of a request: events arrive in order, so they always apply.
    fn apply_event(&mut self, r: RequestView) -> Option<Phase> {
        let id = r.request_id.clone();
        let old = self.merge(r, false);
        if self.requests.contains_key(&id) {
            self.touched.insert(id, bump_mark());
        }
        old
    }

    /// True when an event changed the request after `since`, so a snapshot taken then may be older.
    fn touched_after(&self, id: &str, since: Option<u64>) -> bool {
        since.is_some_and(|s| self.touched.get(id).is_some_and(|&t| t > s))
    }

    /// Applies an answer's request, request list, and Technician Mode state. `since`: the event mark when the call
    /// was sent; `None` for the event feed's own snapshots, which are newer than every event applied before them.
    fn absorb(&mut self, a: &Answer, since: Option<u64>) {
        self.learn_categories(&a.categories);
        // A list from a call sent before the last list applied is older than it: skip it (W6L-N2). Native requests
        // get no events, so `touched_after` cannot protect them.
        let stale_list = a.resp.requests.is_some() && a.sent < self.last_list;
        if a.resp.requests.is_some() && !stale_list {
            self.last_list = a.sent;
        }
        if let Some(list) = a.resp.requests.as_ref().filter(|_| !stale_list) {
            let mut requests = HashMap::new();
            let mut order = Vec::new();
            for r in list.iter().take(200) {
                let id = r.request_id.clone();
                if !text::is_request_id(&id) || requests.contains_key(&id) {
                    continue;
                }
                let older = self.touched_after(&id, since);
                let known = self.requests.get(&id);
                let Some(view) = model::merge_request(known, r.clone(), older).or_else(|| known.cloned()) else {
                    continue;
                };
                order.push(id.clone());
                requests.insert(id, view);
            }
            // A request an event brought in after the call was sent can be missing from the list, and a list cut to
            // fit (`more`) leaves the oldest out: keep those.
            let cut = a.resp.more == Some(true);
            let kept: Vec<String> = self
                .order
                .iter()
                .filter(|id| !requests.contains_key(*id) && (cut || self.touched_after(id, since)))
                .cloned()
                .collect();
            let kept: Vec<String> = kept
                .into_iter()
                .filter(|id| match self.requests.get(id) {
                    Some(r) => requests.insert(id.clone(), r.clone()).is_none(),
                    None => false,
                })
                .collect();
            // Newest first: requests from events are newer than the list, those cut off are older.
            if cut {
                order.extend(kept);
            } else {
                order.splice(0..0, kept);
            }
            if requests.values().any(model::is_native) {
                self.native_seen = true;
            }
            // Before the list replaces them: a finished request it drops still counts as finished (W6H-N1).
            self.note_status_wins();
            self.requests = requests;
            self.note_status_wins();
            self.order = order;
            let requests = &self.requests;
            self.touched.retain(|id, _| requests.contains_key(id));
        }
        if let Some(r) = &a.resp.request {
            let older = self.touched_after(&r.request_id, since);
            self.merge(r.clone(), older);
        }
        if let Some(t) = &a.resp.techmode {
            if !since.is_some_and(|s| self.techmode_touched > s) {
                self.techmode = Some(t.clone());
            }
        }
    }

    fn learn_categories(&mut self, found: &broker::Categories) {
        if self.categories.len() + found.len() > 2000 {
            self.categories.clear();
        }
        self.categories
            .extend(found.iter().map(|(k, v)| (k.clone(), v.clone())));
    }

    /// Running technician sessions whose window has not been opened yet; marks them opened.
    fn logins_to_open(&mut self) -> Vec<String> {
        if !self.resident {
            return Vec::new();
        }
        let ids: Vec<String> = self
            .requests
            .values()
            .filter(|r| r.kind == RequestKind::Login && model::running(r.state))
            .filter(|r| !self.auto_opened.contains(&r.request_id))
            .map(|r| r.request_id.clone())
            .collect();
        self.auto_opened.extend(ids.iter().cloned());
        ids
    }
}

fn clock(unix: i64) -> String {
    local_time(unix).unwrap_or_else(|| {
        time::OffsetDateTime::from_unix_timestamp(unix)
            .map(|t| format!("{:02}:{:02} UTC", t.hour(), t.minute()))
            .unwrap_or_default()
    })
}

/// "2:32 PM", or "12/7/2026 2:32 PM" when not today, in the user's own format and time zone.
fn local_time(unix: i64) -> Option<String> {
    let to_system = |t: time::OffsetDateTime| SYSTEMTIME {
        wYear: t.year() as u16,
        wMonth: u8::from(t.month()) as u16,
        wDayOfWeek: t.weekday().number_days_from_sunday() as u16,
        wDay: t.day() as u16,
        wHour: t.hour() as u16,
        wMinute: t.minute() as u16,
        wSecond: t.second() as u16,
        wMilliseconds: 0,
    };
    let utc = to_system(time::OffsetDateTime::from_unix_timestamp(unix).ok()?);
    let now = to_system(time::OffsetDateTime::now_utc());
    // SAFETY: valid SYSTEMTIME values in and out; buffers are sized and NUL-terminated by the calls.
    unsafe {
        let mut local: SYSTEMTIME = std::mem::zeroed();
        let mut local_now: SYSTEMTIME = std::mem::zeroed();
        if SystemTimeToTzSpecificLocalTime(null(), &utc, &mut local) == 0
            || SystemTimeToTzSpecificLocalTime(null(), &now, &mut local_now) == 0
        {
            return None;
        }
        let mut buf = [0u16; 64];
        let n = GetTimeFormatEx(
            null(),
            TIME_NOSECONDS,
            &local,
            null(),
            buf.as_mut_ptr(),
            buf.len() as i32,
        );
        if n <= 1 {
            return None;
        }
        let time_text = String::from_utf16_lossy(&buf[..n as usize - 1]);
        let same_day = (local.wYear, local.wMonth, local.wDay) == (local_now.wYear, local_now.wMonth, local_now.wDay);
        if same_day {
            return Some(time_text);
        }
        let mut dbuf = [0u16; 64];
        let n = GetDateFormatEx(
            null(),
            DATE_SHORTDATE,
            &local,
            null(),
            dbuf.as_mut_ptr(),
            dbuf.len() as i32,
            null(),
        );
        if n <= 1 {
            return Some(time_text);
        }
        Some(format!(
            "{} {}",
            String::from_utf16_lossy(&dbuf[..n as usize - 1]),
            time_text
        ))
    }
}

/// The support contact and device name from the agent's public status file, for when the broker cannot be reached.
/// The file is written by the agent service in a folder users can read but not change.
fn fallback_contact() -> (Contact, String) {
    use kajigger_common::files::{TrayStatus, MAX_STATUS_BYTES};
    use kajigger_common::status_handoff::{read_newest_status, read_status_file, StatusRead};
    let paths = kajigger_common::paths::Paths::resolve(None);
    let read = |path: &std::path::Path| read_status_file(path, MAX_STATUS_BYTES);
    let parse = |bytes: &[u8]| serde_json::from_slice::<TrayStatus>(bytes).ok();
    match read_newest_status(&paths.public_dir(), &paths.status_file(), read, parse) {
        StatusRead::Read(s) => (
            Contact::new(&s.company_name, &s.support_phone, &s.support_email),
            text::line(&s.device_name, text::MAX_NAME),
        ),
        _ => (Contact::default(), String::new()),
    }
}

fn computer_name() -> String {
    let mut buf = [0u16; 64];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer and its length are valid; the call writes at most `len` units.
    if unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) } != 0 {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
    }
}

// ------------------------------------------------------------------ calls

/// Hands a message to the window thread.
fn post(tx: &Sender<Msg>, main: H, msg: Msg) {
    let _ = tx.send(msg);
    // SAFETY: posting to a window handle is safe even if the window is gone.
    unsafe {
        PostMessageW(main.hwnd(), WM_FEED, 0, 0);
    }
}

/// Sends `op` to the broker on a worker thread; the answer comes back as `Msg::Done` with `tag`. If no thread can
/// be started, a "no answer" comes back the same way, so the window does not stay busy.
fn send(tag: Tag, op: UiOp) {
    let Some((tx, main)) = LINK.with(|link| link.borrow().clone()) else {
        return;
    };
    let since = mark();
    let fallback = tag.clone();
    let worker_tx = tx.clone();
    let spawned = std::thread::Builder::new().name("jit-call".into()).spawn(move || {
        let result = broker::call(op);
        post(&worker_tx, main, Msg::Done { tag, result, since });
    });
    if spawned.is_err() {
        post(
            &tx,
            main,
            Msg::Done {
                tag: fallback,
                result: Err(CallError::NoAnswer),
                since,
            },
        );
    }
}

fn error_message(e: &CallError, contact: &Contact) -> String {
    match e {
        CallError::Unavailable => model::unavailable_text(contact),
        CallError::NoAnswer => model::NO_ANSWER_TEXT.to_string(),
        CallError::Refused(body) => model::error_text(body),
        CallError::Protocol => {
            "The answer from Admin Access could not be read. Open My requests to see the current state.".to_string()
        }
    }
}

// ------------------------------------------------------------------ icon

fn notify_data(main: HWND) -> NOTIFYICONDATAW {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = main;
    data.uID = TRAY_ICON_ID;
    data
}

fn tray_state(app: &App) -> model::TrayState {
    model::tray_state(
        app.available,
        app.requests.values(),
        app.techmode.as_ref().map(|t| t.state),
        text::now(),
    )
}

fn update_icon(app: &mut App) {
    // While the session is locked or disconnected the icon stays removed (see [`on_session_change`]).
    if !app.resident || app.presence.away() {
        return;
    }
    let mut data = notify_data(app.main);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    // The crown takes the status light; the tooltip says the same in words.
    let state = tray_state(app);
    data.hIcon = app.lights[state.light() as usize - 1];
    wnd::fill(&mut data.szTip, state.tooltip());
    // SAFETY: `data` is fully initialized and outlives the call.
    unsafe {
        if app.icon_shown {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        } else {
            app.icon_shown = Shell_NotifyIconW(NIM_ADD, &data) != 0;
            if app.icon_shown {
                crate::ui_log!("notification icon added");
            } else {
                crate::ui_log!("notification icon not added: error {}", GetLastError());
            }
        }
    }
}

/// Shows one notification. `NIF_REALTIME` makes Windows discard it when it cannot be shown now (the user is away,
/// another one is on screen, quiet hours) instead of queuing it and showing it minutes later, when the request it
/// is about has moved on. Whatever it said stays in the tray tooltip and the windows.
fn balloon(app: &mut App, title: &str, body: &str, warning: bool, subject: Subject) {
    // The last check before Windows gets it: nothing is handed over while the session is locked or disconnected,
    // where Windows would keep it and show it on return.
    let present = app.resident && app.icon_shown && present_now(app);
    let about = subject_kind(&subject);
    if !present {
        crate::ui_log!(
            "notification {about} not shown: resident={} icon_shown={} presence={:?}",
            app.resident,
            app.icon_shown,
            app.presence
        );
        return;
    }
    let mut data = notify_data(app.main);
    data.uFlags = NIF_INFO | NIF_REALTIME;
    // Cleaned again, keeping the marks around file names and paths (see [`text::path`]).
    wnd::fill(&mut data.szInfoTitle, &text::keep_paths(title, 63, text::line));
    wnd::fill(&mut data.szInfo, &text::keep_paths(body, 255, text::plain));
    data.dwInfoFlags = NIIF_RESPECT_QUIET_TIME | if warning { NIIF_WARNING } else { NIIF_INFO };
    // SAFETY: as above.
    let (ok, error) = unsafe {
        let ok = Shell_NotifyIconW(NIM_MODIFY, &data) != 0;
        (ok, if ok { 0 } else { GetLastError() })
    };
    if ok {
        crate::ui_log!(
            "notification {about} handed to Windows: warning={warning} user_state={}",
            notification_state()
        );
    } else {
        crate::ui_log!(
            "notification {about} refused by Windows: error {error} user_state={}",
            notification_state()
        );
    }
    app.balloon_target = target_of(&subject);
    app.balloon_subject = Some(subject);
}

/// What a notification is about, for the log: identifiers and states only, never its text.
fn subject_kind(s: &Subject) -> String {
    match s {
        Subject::Request(id, phase) => format!("request {id} {phase:?}"),
        Subject::Running(id) => format!("countdown {id}"),
        Subject::Techmode(state) => format!("techmode {state:?}"),
        Subject::TechmodeRunning => "techmode countdown".into(),
        Subject::General(_) => "general".into(),
        Subject::AccessEnding(_) => "access ending".into(),
        Subject::LeaseEnding(_) => "lease countdown".into(),
    }
}

/// Whether Windows accepts notifications for this user right now (`SHQueryUserNotificationState`), for the log:
/// `accepts`, or why not (quiet time after a first sign-in, presentation mode, full screen, busy, not present).
fn notification_state() -> &'static str {
    let mut state = 0;
    // SAFETY: plain query into a local.
    if unsafe { SHQueryUserNotificationState(&mut state) } != 0 {
        return "unknown";
    }
    match state {
        QUNS_ACCEPTS_NOTIFICATIONS => "accepts",
        QUNS_NOT_PRESENT => "not_present",
        QUNS_BUSY => "busy",
        QUNS_RUNNING_D3D_FULL_SCREEN => "full_screen",
        QUNS_PRESENTATION_MODE => "presentation_mode",
        QUNS_QUIET_TIME => "quiet_time",
        QUNS_APP => "app",
        _ => "other",
    }
}

/// Takes down the notification on screen when what it is about has moved on (an empty text removes it).
fn drop_stale_balloon(app: &mut App) {
    let Some(subject) = app.balloon_subject.as_ref() else {
        return;
    };
    let lookup = |id: &str| app.requests.get(id).map(model::phase);
    let now = Current {
        request: &lookup,
        tech: app.techmode.as_ref().map(|t| t.state),
        any_running: app.any_running(),
    };
    if model::still_current(subject, &now) {
        return;
    }
    app.balloon_subject = None;
    app.balloon_target = None;
    if !app.resident || !app.icon_shown {
        return;
    }
    let mut data = notify_data(app.main);
    data.uFlags = NIF_INFO | NIF_REALTIME;
    // SAFETY: as above; `szInfo` stays empty.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

fn target_of(subject: &Subject) -> Option<Target> {
    match subject {
        Subject::Request(id, _) | Subject::Running(id) => Some(Target::Request(id.clone())),
        Subject::Techmode(_) | Subject::TechmodeRunning => Some(Target::Techmode),
        Subject::General(_) | Subject::AccessEnding(_) | Subject::LeaseEnding(_) => None,
    }
}

/// Shows at most one notification for a batch of events (see [`model::pick_notice`]) and returns the windows to
/// open. With nothing new to show, a notification on screen whose subject has moved on is taken down.
fn deliver(app: &mut App, queue: &[Queued]) -> Vec<Target> {
    if !app.resident || !present_now(app) {
        if !queue.is_empty() {
            crate::ui_log!(
                "{} notification(s) held: resident={} presence={:?}",
                queue.len(),
                app.resident,
                app.presence
            );
        }
        // Locked or disconnected: nothing now. What changed is notified once the session is back (see
        // [`on_session_change`]).
        return Vec::new();
    }
    let now = Instant::now();
    let keep = Duration::from_secs(model::GENERAL_REPEAT_S);
    app.recent_general.retain(|(_, at)| now.duration_since(*at) < keep);
    let recent: Vec<String> = app.recent_general.iter().map(|(t, _)| t.clone()).collect();
    let (pick, targets) = {
        let lookup = |id: &str| app.requests.get(id).map(model::phase);
        let current = Current {
            request: &lookup,
            tech: app.techmode.as_ref().map(|t| t.state),
            any_running: app.any_running(),
        };
        let pick = model::pick_notice(queue, &current, &recent);
        let mut targets: Vec<Target> = Vec::new();
        for t in model::opens(queue, &current).into_iter().filter_map(target_of) {
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        (pick, targets)
    };
    if !queue.is_empty() {
        crate::ui_log!(
            "{} notification(s) from events: picked {}, windows to open {}",
            queue.len(),
            pick.as_ref()
                .map(|q| subject_kind(&q.subject))
                .unwrap_or_else(|| "none".into()),
            targets.len()
        );
    }
    match pick {
        Some(q) => {
            if let Subject::General(t) | Subject::AccessEnding(t) = &q.subject {
                app.recent_general.push((t.clone(), now));
                if app.recent_general.len() > 32 {
                    app.recent_general.remove(0);
                }
            }
            balloon(app, &q.notice.title, &q.notice.text, q.notice.warning, q.subject);
        }
        None => drop_stale_balloon(app),
    }
    targets
}

// ------------------------------------------------------------------ hotkey

/// Registers the Technician Mode hotkey the broker names (or the default), or removes it when Technician Mode is
/// off. A hotkey another program holds is reported in About, nothing else.
fn sync_hotkey(app: &mut App) {
    if !app.resident {
        return;
    }
    let features = app.features();
    let wanted = if features.techmode {
        let t = text::line(&features.techmode_hotkey, 60);
        Some(if t.is_empty() {
            text::DEFAULT_HOTKEY.to_string()
        } else {
            t
        })
    } else {
        None
    };
    if app.hotkey.as_ref().map(|(k, _)| k) == wanted.as_ref() {
        return;
    }
    if app.hotkey.as_ref().is_some_and(|(_, registered)| *registered) {
        // SAFETY: unregistering a hotkey this window registered.
        unsafe {
            UnregisterHotKey(app.main, HOTKEY_ID);
        }
    }
    app.hotkey = wanted.map(|key| {
        let registered = text::parse_hotkey(&key)
            // SAFETY: plain registration for this thread's window.
            .map(|h| unsafe { RegisterHotKey(app.main, HOTKEY_ID, h.modifiers | MOD_NOREPEAT, h.key) } != 0)
            .unwrap_or(false);
        (key, registered)
    });
}

fn on_hotkey() {
    enum Step {
        Unavailable(Contact),
        TooSoon,
        Ask,
    }
    let step = with_app(|app| {
        if app.available != Some(true) {
            return Step::Unavailable(app.contact());
        }
        if app.last_hotkey.is_some_and(|t| t.elapsed() < HOTKEY_PAUSE) {
            return Step::TooSoon;
        }
        app.last_hotkey = Some(Instant::now());
        Step::Ask
    });
    match step {
        Some(Step::Unavailable(contact)) => {
            dialog::notice(
                null_mut(),
                model::UNAVAILABLE_TITLE,
                &model::unavailable_text(&contact),
                false,
            );
        }
        Some(Step::TooSoon) => {
            open_tech(true);
        }
        Some(Step::Ask) => {
            let hwnd = open_tech(true);
            if let Some(hwnd) = hwnd {
                set_busy(hwnd, true);
                set_msg(hwnd, "Asking for a technician...");
                send(Tag::TechAsk(H::of(hwnd)), UiOp::TechmodeRequest { note: String::new() });
            }
        }
        None => {}
    }
}

// ------------------------------------------------------------------ windows

fn instance() -> Option<HINSTANCE> {
    with_app(|app| app.instance)
}

fn add_win(built: Built, kind: Kind) -> HWND {
    add_framed(built, kind, None)
}

fn add_framed(built: Built, kind: Kind, frame: Option<Frame>) -> HWND {
    let hwnd = built.hwnd;
    with_app(|app| {
        app.wins.push(Win {
            built,
            kind,
            busy: false,
            last_focus: null_mut(),
            auto: false,
            closing: model::AutoClose::default(),
            frame,
        })
    });
    hwnd
}

/// Puts the controls named in `rects` at their places before the window is made.
fn place(controls: &mut [Ctl], rects: &[(i32, layout::Rect)]) {
    for (id, r) in rects {
        if let Some(c) = controls.iter_mut().find(|c| c.id == *id) {
            c.rect = *r;
        }
    }
}

/// Runs `f` on a window taken out of the state for the call: moving and resizing windows sends messages that
/// re-enter the window procedure, which must not find the state borrowed.
fn with_win<T>(hwnd: HWND, f: impl FnOnce(&mut Win) -> T) -> Option<T> {
    let mut win = with_app(|app| {
        let i = app.wins.iter().position(|w| w.built.hwnd == hwnd)?;
        Some(app.wins.remove(i))
    })
    .flatten()?;
    let out = f(&mut win);
    with_app(|app| app.wins.push(win));
    Some(out)
}

/// A message about the last thing the user did (or a call's result) in a window's message bar, which opens and
/// closes with it.
fn set_msg(hwnd: HWND, text: &str) {
    wnd::set_text(hwnd, ID_MSG, text);
    match kind_of(hwnd) {
        Some(1) => relayout_status(hwnd),
        Some(4) => relayout_tech(hwnd),
        _ => fit_tail(hwnd),
    }
}

/// Lays out the message bar and the footer of a window with a fixed layout for its current message.
fn fit_tail(hwnd: HWND) {
    with_win(hwnd, |win| apply_tail(hwnd, win, Vec::new()));
}

/// Lays out a window with a fixed layout: the controls at `content` (the parts above the tail that moved), then the
/// message bar and the footer for its current message.
fn apply_tail(hwnd: HWND, win: &mut Win, content: Vec<(i32, layout::Rect)>) {
    {
        let Some(frame) = &win.frame else { return };
        let msg = wnd::get_text(hwnd, ID_MSG);
        let (_, text_rect) = layout::bar(frame.width, 0, 0);
        let msg_h = wnd::measure(&win.built, Font::Body, &msg, text_rect.2);
        let t = layout::tail(
            frame.width,
            frame.top,
            msg_h,
            &frame.left.iter().map(|b| b.1).collect::<Vec<_>>(),
            &frame.right.iter().map(|b| b.1).collect::<Vec<_>>(),
        );
        let mut rects = content;
        let mut decor = frame.decor.clone();
        if let (Some(b), Some(m)) = (t.msg_bar, t.msg) {
            rects.push((ID_MSG, m));
            decor.push(Decor::Bar {
                ctl: ID_MSG,
                rect: b,
                tone: false,
            });
        }
        decor.push(Decor::Divider(t.divider));
        for ((id, _), r) in frame.left.iter().zip(&t.left).chain(frame.right.iter().zip(&t.right)) {
            rects.push((*id, *r));
        }
        for (id, of) in &frame.alias {
            if let Some((_, r)) = rects.iter().find(|(i, _)| i == of).copied() {
                rects.push((*id, r));
            }
        }
        wnd::relayout(&mut win.built, &rects, &[], decor, t.client);
        wnd::show(hwnd, ID_MSG, msg_h > 0);
    }
}

const TECH_W: i32 = 480;

/// The Technician Mode window's parts above its tail: the details take the room their text needs (`details_h`),
/// and the settings rows follow the list while the selected item has `params` of them. Returns the places, the
/// cards, and where the tail starts.
fn tech_parts(details_h: i32, params: i32) -> (Vec<(i32, layout::Rect)>, Vec<Decor>, i32) {
    use layout::{GAP, GLYPH, INSET, LINE, PAD};
    let w = TECH_W;
    let (x, inner) = (PAD + INSET, w - 2 * (PAD + INSET));
    let text_x = x + GLYPH + 12;
    let dh = details_h.clamp(LINE, layout::DETAILS_MAX);
    let card = 164 + dh + 24 + GAP;
    let list_y = card + 76;
    let first = list_y + 148 + 18;
    let mut rects = vec![
        (ID_HEADLINE, (text_x, 30, w - x - text_x, 28)),
        (ID_SUBJECT, (text_x, 58, w - x - text_x, 16)),
        (ID_COUNTDOWN, (x, 84, inner, 36)),
        (ID_SMALL, (x, 120, inner, 20)),
        (ID_DETAILS, (x, 176, inner, dh)),
        (ID_CATEGORY_LABEL, (x, card + 16, 120, 20)),
        (ID_CATEGORY, (160, card + 12, w - x - 160, 200)),
        (ID_LIST_LABEL, (x, card + 52, inner, 20)),
        (ID_LIST, (x - 8, list_y, inner + 16, 148)),
    ];
    for i in 0..model::MAX_PARAMS as i32 {
        rects.push((ID_PARAM_LABEL + i, (x, first + 6 + 36 * i, 120, 20)));
        rects.push((ID_PARAM + i, (160, first + 36 * i, w - x - 160, 200)));
    }
    let bottom = if params > 0 {
        first + 36 * (params - 1) + 32 + 16
    } else {
        list_y + 148 + 16
    };
    let decor = vec![
        Decor::Card((PAD, 16, w - 2 * PAD, 140)),
        Decor::Glyph((x, 32, GLYPH, GLYPH)),
        Decor::Card((PAD, 164, w - 2 * PAD, dh + 24)),
        Decor::Card((PAD, card, w - 2 * PAD, bottom - card)),
    ];
    (rects, decor, bottom)
}

/// Lays the Technician Mode window out for its details, the selected item's settings, and its message.
fn relayout_tech(hwnd: HWND) {
    let params = (0..model::MAX_PARAMS as i32)
        .filter(|i| wnd::is_shown(hwnd, ID_PARAM + i))
        .count() as i32;
    let details = wnd::get_text(hwnd, ID_DETAILS);
    with_win(hwnd, |win| {
        let (rects, decor, top) = tech_parts(details_height(&win.built, &details), params);
        if let Some(f) = win.frame.as_mut() {
            f.decor = decor;
            f.top = top;
        }
        apply_tail(hwnd, win, rects);
    });
}

/// Details as "Label<tab>value" lines wrapped to a details box of the window, values continuing under their
/// column (see [`text::hang`]).
fn details_text(hwnd: HWND, details: &str, width: i32) -> String {
    let text = text::columns(details);
    with_app(|app| app.win(hwnd).map(|w| wnd::hang(&w.built, &text, DETAILS_TAB, width)))
        .flatten()
        .unwrap_or_else(|| text::crlf(&text))
}

/// Where values start in a details box, from its left edge (96-DPI units).
const DETAILS_TAB: i32 = 96;
/// Room a details box keeps for its margins and a scroll bar.
const DETAILS_ROOM: i32 = 24;

/// The height of a details box's text, in 96-DPI units: its lines, as [`details_text`] wrapped them.
fn details_height(built: &Built, text: &str) -> i32 {
    if text.is_empty() {
        return 0;
    }
    wnd::lines_height(built, text.split("\r\n").count()) + 4
}

/// The large time left and the words beside it, or nothing.
fn set_timer(hwnd: HWND, timer: Option<(text::Timer, i64)>) {
    let parts = timer.map(|(t, at)| text::timer_parts(t, at, text::now(), &clock));
    wnd::set_text(hwnd, ID_COUNTDOWN, parts.as_ref().map(|p| p.big.as_str()).unwrap_or(""));
    wnd::set_text(hwnd, ID_SMALL, parts.as_ref().map(|p| p.small.as_str()).unwrap_or(""));
}

const STATUS_W: i32 = 440;

/// Lays the status window out for what it shows now: parts without text take no space, and the window grows or
/// shrinks to fit (a window in the corner keeps its lower edge).
fn relayout_status(hwnd: HWND) {
    with_win(hwnd, |win| {
        let b = &mut win.built;
        let get = |id: i32| wnd::get_text(hwnd, id);
        let w = STATUS_W;
        let inner = w - 2 * layout::PAD - 2 * layout::INSET;
        let (_, bar_text) = layout::bar(w, 0, 0);
        let big = !get(ID_COUNTDOWN).is_empty();
        let small_h = wnd::measure(b, Font::Body, &get(ID_SMALL), inner);
        let details_h = details_height(b, &get(ID_DETAILS));
        let note_h = wnd::measure(b, Font::Body, &get(ID_NOTE), bar_text.2 - 8);
        let msg_h = wnd::measure(b, Font::Body, &get(ID_MSG), bar_text.2);
        let width_of =
            |b: &Built, id: i32| layout::button_width(wnd::text_width(b, Font::Body, &get(id).replace('&', "")));
        let end_access = get(ID_PRIMARY) == Primary::EndAccess.label();
        let primary = wnd::is_shown(hwnd, ID_PRIMARY).then(|| width_of(b, ID_PRIMARY));
        let action = wnd::is_shown(hwnd, ID_ACTION).then(|| width_of(b, ID_ACTION));
        let (left, right, left_id) = if end_access {
            (
                primary.or(action),
                None,
                if primary.is_some() { ID_PRIMARY } else { ID_ACTION },
            )
        } else {
            (action, primary, ID_ACTION)
        };
        let plan = layout::status(&StatusInput {
            width: w,
            big,
            small_h,
            details_h,
            note_h,
            msg_h,
            left,
            right,
            close: width_of(b, ID_CLOSE),
        });
        let zero = (0, 0, 0, 0);
        let mut rects = vec![
            (ID_HEADLINE, plan.headline),
            (ID_SUBJECT, plan.subject),
            (ID_COUNTDOWN, plan.big.unwrap_or(zero)),
            (ID_SMALL, plan.small.unwrap_or(zero)),
            (ID_DETAILS, plan.details.unwrap_or(zero)),
            (ID_NOTE, plan.note.unwrap_or(zero)),
            (ID_MSG, plan.msg.unwrap_or(zero)),
            (ID_CLOSE, plan.close),
        ];
        if let Some(r) = plan.left {
            rects.push((left_id, r));
        }
        if let Some(r) = plan.right {
            rects.push((ID_PRIMARY, r));
        }
        let mut decor = vec![Decor::Card(plan.hero), Decor::Glyph(plan.glyph)];
        if let Some(c) = plan.details_card {
            decor.push(Decor::Card(c));
        }
        if let Some(r) = plan.note_bar {
            decor.push(Decor::Bar {
                ctl: ID_NOTE,
                rect: r,
                tone: true,
            });
        }
        if let Some(r) = plan.msg_bar {
            decor.push(Decor::Bar {
                ctl: ID_MSG,
                rect: r,
                tone: false,
            });
        }
        decor.push(Decor::Divider(plan.divider));
        wnd::relayout(b, &rects, &[], decor, plan.client);
        for (id, shown) in [
            (ID_COUNTDOWN, plan.big.is_some()),
            (ID_SMALL, plan.small.is_some()),
            (ID_DETAILS, plan.details.is_some()),
            (ID_NOTE, plan.note.is_some()),
            (ID_MSG, plan.msg.is_some()),
        ] {
            if wnd::is_shown(hwnd, id) != shown {
                wnd::show(hwnd, id, shown);
            }
        }
    });
}

/// Shows the "not available" message; true when the broker is known to be unreachable.
fn refuse_if_unavailable() -> bool {
    let Some((available, contact)) = with_app(|app| (app.available, app.contact())) else {
        return true;
    };
    if available == Some(false) {
        dialog::notice(
            null_mut(),
            model::UNAVAILABLE_TITLE,
            &model::unavailable_text(&contact),
            false,
        );
        return true;
    }
    false
}

/// The Windows file picker for programs and installers. `None` if the user canceled.
fn pick_file(owner: HWND) -> Option<String> {
    let filter: Vec<u16> = "Programs and installers (*.exe; *.msi)\0*.exe;*.msi\0"
        .encode_utf16()
        .chain([0])
        .collect();
    let title = wnd::wide("Choose the program or installer that needs administrator access");
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the struct is zeroed and sized; every pointer in it outlives the call.
    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buffer.as_mut_ptr();
        ofn.nMaxFile = buffer.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY | OFN_DONTADDTORECENT;
        if GetOpenFileNameW(&mut ofn) == 0 {
            return None;
        }
    }
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(0);
    let path = String::from_utf16_lossy(&buffer[..len]);
    (!path.is_empty()).then_some(path)
}

fn file_text(path: &str) -> String {
    if path.is_empty() {
        return "No program chosen yet.".to_string();
    }
    text::crlf(&format!(
        "{}\n{}",
        text::path(text::file_name(path), text::MAX_NAME),
        text::path(path, 1024)
    ))
}

/// The request form for `path`. `can_browse` offers choosing another file.
fn open_form(path: &str, can_browse: bool, handoff: Option<model::Handoff>) -> Option<HWND> {
    let existing = with_app(|app| {
        app.wins
            .iter()
            .find(|w| matches!(w.kind, Kind::Form(_)))
            .map(|w| w.built.hwnd)
    })
    .flatten();
    if let Some(hwnd) = existing {
        let shown = with_app(|app| {
            let request_text = app.branding().request_text;
            match app.win_mut(hwnd).map(|w| &mut w.kind) {
                Some(Kind::Form(f)) => {
                    *f = model::next_form(Some(f), path, handoff);
                    Some((f.path.clone(), model::form_info(f, &request_text)))
                }
                _ => None,
            }
        })
        .flatten();
        if let Some((path, info)) = shown {
            wnd::set_text(hwnd, ID_FILE, &file_text(&path));
            wnd::set_text(hwnd, ID_INFO, &info);
        }
        wnd::raise(hwnd);
        return Some(hwnd);
    }
    let form = model::next_form(None, path, handoff);
    let (reason_required, branding) = with_app(|app| (app.features().reason_required, app.branding()))?;
    let w = 480;
    let (x, inner) = (layout::PAD + layout::INSET, w - 2 * (layout::PAD + layout::INSET));
    let mut controls = vec![
        Ctl::label(-1, "Program", (x, 30, 200, 20)).strong(),
        Ctl::details(ID_FILE, (x, 64, inner, 66)),
    ];
    if can_browse {
        controls.push(Ctl::button(
            ID_BROWSE,
            "C&hoose a file...",
            (w - x - 132, 24, 132, 32),
            false,
        ));
    }
    // The explanation is a scrolling read-only box in an information bar: the hand-off text and a tenant's request
    // text are long, and larger Windows text sizes make them longer still.
    controls.extend([
        Ctl::label(-1, "&Arguments (optional)", (x, 168, inner, 20)),
        Ctl::edit(ID_ARGS, (x, 192, inner, 32), false),
        Ctl {
            text: "Exactly as the program needs them. The approval covers only these arguments.".into(),
            ..Ctl::caption(-1, (x, 228, inner, 16))
        },
        Ctl::label(
            ID_REASON_LABEL,
            if reason_required {
                "&Reason (required)"
            } else {
                "&Reason"
            },
            (x, 256, inner, 20),
        ),
        Ctl::edit(ID_REASON, (x, 280, inner, 72), true),
        Ctl::label(-1, "&Ticket number (optional)", (x, 364, inner, 20)),
        Ctl::edit(ID_TICKET, (x, 388, 180, 32), false),
        Ctl::details(ID_INFO, (60, 456, w - 92, 60)),
        Ctl::text(ID_MSG, (0, 0, 0, 0)),
        Ctl::button(ID_OK, "&Send request", (0, 0, 0, 0), true),
        Ctl::button(ID_CLOSE, "Cancel", (0, 0, 0, 0), false),
    ]);
    let frame = Frame {
        width: w,
        top: 528,
        decor: vec![
            Decor::Card((16, 16, w - 32, 128)),
            Decor::Card((16, 152, w - 32, 284)),
            Decor::Bar {
                ctl: ID_INFO,
                rect: (16, 444, w - 32, 84),
                tone: false,
            },
        ],
        left: vec![],
        right: vec![(ID_OK, 124), (ID_CLOSE, 96)],
        alias: vec![],
    };
    let (client, rects, decor) = frame.initial();
    place(&mut controls, &rects);
    let built = wnd::create(
        instance()?,
        WINDOW_CLASS,
        "Request administrator access",
        client,
        controls,
        decor,
        Place::Center,
        true,
    )?;
    let hwnd = built.hwnd;
    wnd::set_text(hwnd, ID_FILE, &file_text(&form.path));
    wnd::limit(hwnd, ID_ARGS, model::MAX_ARGUMENTS_UNITS);
    wnd::limit(hwnd, ID_REASON, model::MAX_REASON);
    wnd::limit(hwnd, ID_TICKET, model::MAX_TICKET);
    wnd::set_text(hwnd, ID_INFO, &model::form_info(&form, &branding.request_text));
    let empty = form.path.is_empty();
    wnd::set_look(hwnd, model::Tone::YourMove, Some(ID_OK));
    add_framed(built, Kind::Form(form), Some(frame));
    wnd::show(hwnd, ID_MSG, false);
    wnd::focus(hwnd, if empty && can_browse { ID_BROWSE } else { ID_REASON });
    Some(hwnd)
}

fn on_submit(hwnd: HWND) {
    let Some(Some((form, busy, reason_required))) = with_app(|app| {
        let required = app.features().reason_required;
        app.win(hwnd).and_then(|w| match &w.kind {
            Kind::Form(f) => Some((f.clone(), w.busy, required)),
            _ => None,
        })
    }) else {
        return;
    };
    if busy {
        return;
    }
    if let Some(why) = model::form_missing(&form) {
        set_msg(hwnd, why);
        wnd::focus(hwnd, ID_BROWSE);
        return;
    }
    let input = match model::check_form(
        &wnd::get_text(hwnd, ID_REASON),
        &wnd::get_text(hwnd, ID_TICKET),
        reason_required,
    ) {
        Ok(i) => i,
        Err(why) => {
            set_msg(hwnd, &why);
            wnd::focus(hwnd, ID_REASON);
            return;
        }
    };
    // The argument string is sent exactly as typed: the approval is bound to it.
    let arguments = wnd::get_text(hwnd, ID_ARGS);
    if let Err(why) = model::check_arguments(&arguments) {
        set_msg(hwnd, &why);
        wnd::focus(hwnd, ID_ARGS);
        return;
    }
    set_busy(hwnd, true);
    set_msg(
        hwnd,
        "Sending your request. Admin Access checks the file first; this can take a minute.",
    );
    with_app(|app| app.pending_submits += 1);
    send(
        Tag::Submit(H::of(hwnd)),
        UiOp::RequestApp {
            path: form.path,
            arguments,
            working_dir: None,
            reason: input.reason,
            ticket: input.ticket,
            handoff_attempt: form.handoff.and_then(|h| h.attempt),
        },
    );
}

/// Disables a window's action buttons while a call is out (Close always works).
fn set_busy(hwnd: HWND, busy: bool) {
    with_app(|app| {
        if let Some(w) = app.win_mut(hwnd) {
            w.busy = busy;
        }
    });
    for id in [ID_OK, ID_PRIMARY, ID_ACTION, ID_ACTION2, ID_BROWSE] {
        wnd::enable(hwnd, id, !busy);
    }
    if !busy {
        refresh(hwnd);
        update_catalog_run(hwnd);
    }
}

/// Opens (or refreshes and raises) the status window for a request.
fn open_status(id: &str, activate: bool) -> Option<HWND> {
    let (existing, ph) = with_app(|app| (app.status_win(id), app.requests.get(id).map(model::phase)))?;
    if let Some(hwnd) = existing {
        refresh(hwnd);
        if activate {
            wnd::raise(hwnd);
        } else {
            // An event asks to show it again: bring it up where it can be seen, without taking focus.
            wnd::bring_up_quietly(hwnd);
            crate::ui_log!("status window of request {id} brought up: {}", wnd::facts(hwnd));
        }
        return Some(hwnd);
    }
    let running = ph.is_some_and(Phase::running);
    let z = (0, 0, 0, 0);
    // Placed by `relayout_status` for what the window shows. The details come right after the headline, which
    // screen readers then read as their name (as before); the tab order runs from them to the buttons, left to right.
    let controls = vec![
        Ctl::headline(ID_HEADLINE, z),
        Ctl::details(ID_DETAILS, z),
        Ctl::caption(ID_SUBJECT, z),
        Ctl::big(ID_COUNTDOWN, z),
        Ctl::text(ID_SMALL, z).muted(),
        // What happens next: a scrolling read-only box, because the native notes run to four lines and larger
        // Windows text sizes make them longer.
        Ctl::details(ID_NOTE, z),
        Ctl::text(ID_MSG, z),
        Ctl::button(ID_ACTION, "&Cancel request", z, false),
        Ctl::button(ID_PRIMARY, "&Run now", z, false),
        Ctl::button(ID_CLOSE, "Close", z, true),
    ];
    let expected = controls.len();
    let built = wnd::create(
        instance()?,
        WINDOW_CLASS,
        "Admin Access",
        (STATUS_W, 260),
        controls,
        Vec::new(),
        if running { Place::Corner } else { Place::Center },
        activate,
    )?;
    wnd::set_tab(&built, ID_DETAILS, 96);
    let hwnd = add_win(built, Kind::Status { id: id.to_string() });
    // SAFETY: a timer on a window this thread owns.
    unsafe {
        SetTimer(hwnd, TIMER_TICK, 1000, None);
    }
    refresh(hwnd);
    // Start on the details, never on a button that starts or ends something.
    wnd::focus(hwnd, ID_DETAILS);
    if !activate {
        with_app(|app| {
            if let Some(w) = app.win_mut(hwnd) {
                w.auto = true;
            }
        });
    }
    crate::ui_log!(
        "status window of request {id} opened: {} controls of {} created",
        wnd::child_count(hwnd),
        expected
    );
    Some(hwnd)
}

fn status_context_parts(app: &App, id: &str) -> (Contact, String, Branding, Option<i64>) {
    (
        app.contact(),
        app.device.clone(),
        app.branding(),
        app.requests
            .get(id)
            .and_then(|r| r.cooldown_until.as_deref())
            .and_then(text::parse_time),
    )
}

/// Brings one window's contents in line with the state.
fn refresh(hwnd: HWND) {
    enum Plan {
        Nothing,
        Status {
            view: Option<model::StatusView>,
            busy: bool,
            available: bool,
        },
        List {
            rows: Vec<String>,
            looks: Vec<wnd::Row>,
        },
        Tech {
            view: model::TechView,
            groups: GroupPlan,
            busy: bool,
        },
    }
    let plan = with_app(|app| {
        let Some(win) = app.win(hwnd) else { return Plan::Nothing };
        let busy = win.busy;
        match &win.kind {
            Kind::Status { id } => {
                let (contact, device, branding, cooldown) = status_context_parts(app, id);
                let cx = StatusContext {
                    contact: &contact,
                    device: &device,
                    branding: &branding,
                    cooldown_until: cooldown,
                    clock: &clock,
                };
                Plan::Status {
                    view: app.requests.get(id).map(|r| model::status_view(r, &cx)),
                    busy,
                    available: app.available != Some(false),
                }
            }
            Kind::List { .. } => {
                let ids: Vec<String> = app
                    .order
                    .iter()
                    .filter(|id| app.requests.contains_key(*id))
                    .take(50)
                    .cloned()
                    .collect();
                let shown: Vec<&RequestView> = ids.iter().filter_map(|id| app.requests.get(id)).collect();
                let rows = shown.iter().map(|r| model::list_line(r, &clock)).collect();
                let looks = shown
                    .iter()
                    .map(|r| wnd::Row {
                        title: model::display_name(r),
                        detail: model::phase(r).short().to_string(),
                        right: text::parse_time(&r.created_at).map(clock).unwrap_or_default(),
                        tone: Some(model::status_tone(r)),
                    })
                    .collect();
                if let Some(Win {
                    kind: Kind::List { ids: stored },
                    ..
                }) = app.win_mut(hwnd)
                {
                    *stored = ids;
                }
                Plan::List { rows, looks }
            }
            Kind::Tech { .. } => {
                let items = app.techmode.as_ref().map(|t| t.items.clone()).unwrap_or_default();
                let known = std::mem::take(&mut app.categories);
                let groups = match app.win_mut(hwnd) {
                    Some(Win {
                        kind: Kind::Tech { groups, .. },
                        ..
                    }) => Some(groups.regroup(&items, &known)),
                    _ => None,
                };
                app.categories = known;
                let Some(groups) = groups else { return Plan::Nothing };
                let (contact, device, branding, _) = status_context_parts(app, "");
                let cx = StatusContext {
                    contact: &contact,
                    device: &device,
                    branding: &branding,
                    cooldown_until: None,
                    clock: &clock,
                };
                let launches: Vec<RequestView> = app
                    .tech_launches
                    .iter()
                    .filter_map(|id| app.requests.get(id))
                    .cloned()
                    .collect();
                let view = model::tech_view(app.techmode.as_ref(), &cx, &launches);
                Plan::Tech { view, groups, busy }
            }
            _ => Plan::Nothing,
        }
    })
    .unwrap_or(Plan::Nothing);
    match plan {
        Plan::Nothing => {}
        Plan::Status { view: None, .. } => {
            wnd::set_text(hwnd, ID_HEADLINE, "Looking up the request...");
            wnd::show(hwnd, ID_PRIMARY, false);
            wnd::show(hwnd, ID_ACTION, false);
            relayout_status(hwnd);
        }
        Plan::Status {
            view: Some(v),
            busy,
            available,
        } => {
            wnd::set_title(hwnd, &v.title);
            wnd::set_text(hwnd, ID_HEADLINE, &v.headline);
            wnd::set_text(hwnd, ID_SUBJECT, &v.subject);
            let inner = STATUS_W - 2 * (layout::PAD + layout::INSET);
            wnd::set_text(hwnd, ID_DETAILS, &details_text(hwnd, &v.details, inner - DETAILS_ROOM));
            wnd::set_text(hwnd, ID_NOTE, &text::crlf(&v.note));
            set_timer(hwnd, v.timer);
            match v.primary {
                Some(p) => {
                    wnd::set_text(hwnd, ID_PRIMARY, p.label());
                    wnd::show(hwnd, ID_PRIMARY, true);
                }
                None => wnd::show(hwnd, ID_PRIMARY, false),
            }
            wnd::show(hwnd, ID_ACTION, v.can_cancel);
            wnd::enable(hwnd, ID_PRIMARY, !busy && available);
            wnd::enable(hwnd, ID_ACTION, !busy && available);
            // The accent goes to the one step forward (Run now, Confirm), never to ending something.
            let accent = v.primary.filter(|p| *p != Primary::EndAccess).map(|_| ID_PRIMARY);
            wnd::set_look(hwnd, v.tone, accent);
            relayout_status(hwnd);
        }
        Plan::List { rows, looks } => {
            let selected = wnd::list_selection(hwnd, ID_LIST).or(Some(0));
            wnd::set_rows(hwnd, ID_LIST, looks);
            wnd::set_list(hwnd, ID_LIST, &rows, selected);
            wnd::set_text(
                hwnd,
                ID_NOTE,
                if rows.is_empty() {
                    "You have no Admin Access requests."
                } else {
                    ""
                },
            );
        }
        Plan::Tech { view, groups, busy } => {
            wnd::set_text(hwnd, ID_HEADLINE, &view.headline);
            wnd::set_text(hwnd, ID_SUBJECT, &view.subject);
            let inner = TECH_W - 2 * (layout::PAD + layout::INSET);
            wnd::set_text(
                hwnd,
                ID_DETAILS,
                &details_text(hwnd, &view.details, inner - DETAILS_ROOM),
            );
            set_timer(hwnd, view.deadline.map(|d| (text::Timer::Access, d)));
            wnd::set_look(hwnd, view.tone, None);
            relayout_tech(hwnd);
            // A new category starts at the top of its list; otherwise the selection stays.
            let selected = if groups.filter_labels.is_some() {
                None
            } else {
                wnd::list_selection(hwnd, ID_LIST)
            };
            show_groups(hwnd, groups, selected.or(Some(0)));
            wnd::show(hwnd, ID_PRIMARY, view.can_launch);
            wnd::show(hwnd, ID_ACTION, view.can_end);
            wnd::show(hwnd, ID_ACTION2, view.can_ask);
            for id in [ID_ACTION, ID_ACTION2] {
                wnd::enable(hwnd, id, !busy);
            }
            let runnable = sync_tech_params(hwnd, view.can_launch);
            let chosen = runnable && selected_palette_item(hwnd).is_some_and(|i| params_chosen(hwnd, &i));
            wnd::enable(hwnd, ID_PRIMARY, !busy && chosen);
        }
    }
}

fn refresh_all() {
    let hwnds: Vec<HWND> = with_app(|app| app.wins.iter().map(|w| w.built.hwnd).collect()).unwrap_or_default();
    for hwnd in hwnds {
        refresh(hwnd);
    }
}

/// The countdown line only, once a second.
fn tick(hwnd: HWND) {
    // A status window an event opened closes by itself a while after its request finished, if the user never
    // switched to it (lab 0.1.29: stale windows of ended leases stayed on the desktop).
    let close = with_app(|app| {
        let present = !app.presence.away();
        let finished = match &app.win(hwnd)?.kind {
            Kind::Status { id } => app.requests.get(id).map(|r| model::phase(r).finished()),
            _ => return None,
        };
        let w = app.win_mut(hwnd)?;
        let due = w.closing.tick(finished, present, text::now());
        Some(due && w.auto)
    })
    .flatten()
    .unwrap_or(false)
        // Never the window the user is in, behind the WM_ACTIVATE check (W6G-N1).
        && unsafe { GetForegroundWindow() } != hwnd;
    if close {
        crate::ui_log!("a status window opened by an event closes: its request ended a while ago");
        // SAFETY: a window this thread owns; its WM_DESTROY removes it from the state.
        unsafe {
            DestroyWindow(hwnd);
        }
        return;
    }
    let deadline = with_app(|app| {
        let win = app.win(hwnd)?;
        match &win.kind {
            Kind::Status { id } => model::status_timer(app.requests.get(id)?),
            Kind::Tech { .. } => app
                .techmode
                .as_ref()
                .filter(|t| matches!(t.state, TechModeState::Active | TechModeState::Paused))
                .and_then(|t| t.deadline.as_deref())
                .and_then(text::parse_time)
                .map(|d| (text::Timer::Access, d)),
            _ => None,
        }
    })
    .flatten();
    let status = with_app(|app| matches!(app.win(hwnd).map(|w| &w.kind), Some(Kind::Status { .. }))).unwrap_or(false);
    set_timer(hwnd, deadline);
    if status {
        relayout_status(hwnd);
    }
}

fn on_status_action(hwnd: HWND, primary: bool) {
    let Some(Some((r, busy))) = with_app(|app| match app.win(hwnd) {
        Some(Win {
            kind: Kind::Status { id },
            busy,
            ..
        }) => app.requests.get(id).cloned().map(|r| (r, *busy)),
        _ => None,
    }) else {
        return;
    };
    if busy || refuse_if_unavailable() {
        return;
    }
    let cx_parts = with_app(|app| status_context_parts(app, &r.request_id));
    let Some((contact, device, branding, cooldown)) = cx_parts else {
        return;
    };
    let cx = StatusContext {
        contact: &contact,
        device: &device,
        branding: &branding,
        cooldown_until: cooldown,
        clock: &clock,
    };
    // Decide from the current state, not from what the button said when it was drawn.
    let view = model::status_view(&r, &cx);
    let op = if primary {
        let Some(p) = view.primary else { return };
        let question = model::confirm_question(p, r.kind, &model::display_name(&r));
        let (yes, no) = model::confirm_buttons(p, r.kind);
        if !dialog::ask(hwnd, "Admin Access", &question, yes, no) {
            return;
        }
        match p {
            Primary::RunNow => UiOp::RunNow {
                request_id: r.request_id.clone(),
            },
            Primary::Confirm => UiOp::Confirm {
                request_id: r.request_id.clone(),
            },
            Primary::EndAccess => match r.lease_id.clone() {
                Some(lease_id) => UiOp::EndAccess { lease_id },
                None => return,
            },
        }
    } else {
        if !view.can_cancel {
            return;
        }
        let question = format!("Cancel the request for {}?", model::display_name(&r));
        if !dialog::ask(hwnd, "Admin Access", &question, "&Cancel request", "&Keep it") {
            return;
        }
        UiOp::Cancel {
            request_id: r.request_id.clone(),
        }
    };
    set_busy(hwnd, true);
    set_msg(hwnd, "Working...");
    send(Tag::Act(H::of(hwnd)), op);
}

fn open_list() {
    if refuse_if_unavailable() {
        return;
    }
    let existing = with_app(|app| {
        app.wins
            .iter()
            .find(|w| matches!(w.kind, Kind::List { .. }))
            .map(|w| w.built.hwnd)
    })
    .flatten();
    let hwnd = match existing {
        Some(h) => {
            wnd::raise(h);
            h
        }
        None => {
            let w = 480;
            let mut controls = vec![
                Ctl::label(-1, "&Your requests, newest first", (32, 28, w - 64, 20)),
                Ctl::list(ID_LIST, (24, 52, w - 48, 260), 2),
                Ctl::text(ID_NOTE, (32, 318, w - 64, 20)).muted(),
                Ctl::text(ID_MSG, (0, 0, 0, 0)),
                Ctl::button(ID_ACTION, "&Refresh", (0, 0, 0, 0), false),
                Ctl::button(ID_OK, "&Open", (0, 0, 0, 0), true),
                Ctl::button(ID_CLOSE, "Close", (0, 0, 0, 0), false),
            ];
            let frame = Frame {
                width: w,
                top: 356,
                decor: vec![Decor::Card((16, 16, w - 32, 340))],
                left: vec![(ID_ACTION, 104)],
                right: vec![(ID_OK, 96), (ID_CLOSE, 96)],
                alias: vec![],
            };
            let (client, rects, decor) = frame.initial();
            place(&mut controls, &rects);
            let Some(inst) = instance() else { return };
            let Some(built) = wnd::create(
                inst,
                WINDOW_CLASS,
                "My Admin Access requests",
                client,
                controls,
                decor,
                Place::Center,
                true,
            ) else {
                return;
            };
            wnd::set_look(built.hwnd, model::Tone::Waiting, Some(ID_OK));
            wnd::show(built.hwnd, ID_MSG, false);
            let h = add_framed(built, Kind::List { ids: Vec::new() }, Some(frame));
            refresh(h);
            wnd::focus(h, ID_LIST);
            h
        }
    };
    set_busy(hwnd, true);
    send(Tag::List(H::of(hwnd)), UiOp::ListRequests);
}

fn on_list_open(hwnd: HWND) {
    let Some(Some(id)) = with_app(|app| match app.win(hwnd) {
        Some(Win {
            kind: Kind::List { ids },
            ..
        }) => wnd::list_selection(hwnd, ID_LIST).and_then(|i| ids.get(i).cloned()),
        _ => None,
    }) else {
        return;
    };
    open_status(&id, true);
}

fn open_catalog() {
    if refuse_if_unavailable() {
        return;
    }
    let existing = with_app(|app| {
        app.wins
            .iter()
            .find(|w| matches!(w.kind, Kind::Catalog { .. }))
            .map(|w| w.built.hwnd)
    })
    .flatten();
    if let Some(h) = existing {
        wnd::raise(h);
        return;
    }
    let w = 640;
    let pane = (w - 2 * layout::PAD - layout::GAP) / 2;
    let (lx, rx) = (
        layout::PAD + layout::INSET,
        layout::PAD + pane + layout::GAP + layout::INSET,
    );
    let inner = pane - 2 * layout::INSET;
    let mut controls = vec![
        Ctl::label(ID_CATEGORY_LABEL, "Categor&y", (lx, 28, inner, 20)),
        Ctl::choices(ID_CATEGORY, (lx, 50, inner, 200)),
        Ctl::label(-1, "&Approved tasks and programs", (lx, 94, inner, 20)),
        Ctl::list(ID_LIST, (lx - 8, 118, inner + 16, 266), 1),
        Ctl::details(ID_DESC, (rx, 28, inner, 96)),
    ];
    // The selected item's settings: drop-downs of the choices policy allows, never free text.
    for i in 0..model::MAX_PARAMS as i32 {
        controls.push(Ctl::text(ID_PARAM_LABEL + i, (rx, 136 + 60 * i, inner, 20)));
        controls.push(Ctl::choices(ID_PARAM + i, (rx, 158 + 60 * i, inner, 200)));
    }
    controls.extend([
        Ctl::text(ID_MSG, (0, 0, 0, 0)),
        Ctl::button(ID_PRIMARY, "&Run", (0, 0, 0, 0), false),
        Ctl::button(ID_CLOSE, "Close", (0, 0, 0, 0), true),
    ]);
    let frame = Frame {
        width: w,
        top: 392,
        decor: vec![
            Decor::Card((layout::PAD, 16, pane, 376)),
            Decor::Card((layout::PAD + pane + layout::GAP, 16, pane, 376)),
        ],
        left: vec![],
        right: vec![(ID_PRIMARY, 96), (ID_CLOSE, 96)],
        alias: vec![],
    };
    let (client, rects, decor) = frame.initial();
    place(&mut controls, &rects);
    let Some(inst) = instance() else { return };
    let Some(built) = wnd::create(
        inst,
        WINDOW_CLASS,
        "Run an approved task",
        client,
        controls,
        decor,
        Place::Center,
        true,
    ) else {
        return;
    };
    wnd::set_look(built.hwnd, model::Tone::YourMove, Some(ID_PRIMARY));
    let hwnd = add_framed(
        built,
        Kind::Catalog {
            items: Vec::new(),
            groups: Groups::default(),
        },
        Some(frame),
    );
    regroup_catalog(hwnd, true);
    set_msg(hwnd, "Loading the list...");
    wnd::focus(hwnd, ID_LIST);
    set_busy(hwnd, true);
    send(Tag::Catalog(H::of(hwnd)), UiOp::Catalog);
}

/// Shows the selected item's description and one drop-down per parameter, choices only.
fn show_params(hwnd: HWND, item: Option<&CatalogItemView>) {
    wnd::set_text(
        hwnd,
        ID_DESC,
        &item
            .map(|i| text::crlf(&model::catalog_description(i)))
            .unwrap_or_default(),
    );
    show_param_rows(hwnd, item);
    update_catalog_run(hwnd);
}

/// The choices picked in the settings drop-downs, by position in the item's choices (`None`: still on the prompt).
fn read_picks(hwnd: HWND, item: &CatalogItemView) -> Vec<Option<usize>> {
    (0..item.params.len())
        .map(|i| model::pick_of_row(wnd::choice(hwnd, ID_PARAM + i as i32)))
        .collect()
}

/// True when the item can run with what is picked: every setting has a value from its choices.
fn params_chosen(hwnd: HWND, item: &CatalogItemView) -> bool {
    model::catalog_params(item, &read_picks(hwnd, item)).is_some()
}

/// Run is enabled only for a runnable item whose every setting has been picked.
fn update_catalog_run(hwnd: HWND) {
    let Some(busy) = with_app(|app| match app.win(hwnd) {
        Some(
            w @ Win {
                kind: Kind::Catalog { .. },
                ..
            },
        ) => Some(w.busy),
        _ => None,
    })
    .flatten() else {
        return; // other windows decide their own buttons
    };
    let ready = selected_item(hwnd).is_some_and(|i| params_chosen(hwnd, &i));
    wnd::enable(hwnd, ID_PRIMARY, !busy && ready);
}

/// One labeled drop-down per parameter of `item`, filled with the choices policy allows and nothing picked. True
/// when the item can be run from this window.
fn show_param_rows(hwnd: HWND, item: Option<&CatalogItemView>) -> bool {
    let runnable = item.is_some_and(|i| model::catalog_runnable(i).is_ok());
    for i in 0..model::MAX_PARAMS {
        let param = item.filter(|_| runnable).and_then(|it| it.params.get(i));
        let (label, combo) = (ID_PARAM_LABEL + i as i32, ID_PARAM + i as i32);
        match param {
            Some(p) => {
                wnd::set_text(hwnd, label, &text::line(&p.label, 60));
                // The prompt row first and selected: the user picks every value, nothing is preselected.
                wnd::set_choices(hwnd, combo, &model::choice_rows(p));
                wnd::select_choice(hwnd, combo, 0);
                wnd::show(hwnd, label, true);
                wnd::show(hwnd, combo, true);
            }
            None => {
                wnd::show(hwnd, label, false);
                wnd::show(hwnd, combo, false);
            }
        }
    }
    if kind_of(hwnd) == Some(4) {
        relayout_tech(hwnd);
    }
    runnable
}

/// The palette item selected in the Technician Mode window.
fn selected_palette_item(hwnd: HWND) -> Option<CatalogItemView> {
    with_app(|app| {
        let t = app.techmode.as_ref()?;
        match app.win(hwnd) {
            Some(Win {
                kind: Kind::Tech { groups, .. },
                ..
            }) => groups.item(&t.items, wnd::list_selection(hwnd, ID_LIST)).cloned(),
            _ => None,
        }
    })
    .flatten()
}

/// Shows the selected palette item's settings, refilling the drop-downs only when the selection changed so a
/// refresh keeps what the user picked. True when the item can be launched from this window.
fn sync_tech_params(hwnd: HWND, can_launch: bool) -> bool {
    let item = if can_launch { selected_palette_item(hwnd) } else { None };
    let id = item.as_ref().map(|i| i.item_id.clone());
    let changed = with_app(|app| match app.win_mut(hwnd) {
        Some(Win {
            kind: Kind::Tech { shown, .. },
            ..
        }) if *shown != id || id.is_none() => {
            *shown = id.clone();
            true
        }
        _ => false,
    })
    .unwrap_or(false);
    if changed {
        show_param_rows(hwnd, item.as_ref())
    } else {
        item.is_some_and(|i| model::catalog_runnable(&i).is_ok())
    }
}

fn selected_item(hwnd: HWND) -> Option<CatalogItemView> {
    with_app(|app| match app.win(hwnd) {
        Some(Win {
            kind: Kind::Catalog { items, groups },
            ..
        }) => groups.item(items, wnd::list_selection(hwnd, ID_LIST)).cloned(),
        _ => None,
    })
    .flatten()
}

/// Lists the catalog window's items for its category and shows the first one's settings. `reset`: the items were
/// just loaded (or the window opened), so the category drop-down is filled again.
fn regroup_catalog(hwnd: HWND, reset: bool) {
    let plan = with_app(|app| {
        let known = std::mem::take(&mut app.categories);
        let plan = match app.win_mut(hwnd) {
            Some(Win {
                kind: Kind::Catalog { items, groups },
                ..
            }) => {
                if reset {
                    groups.filters.clear();
                }
                Some(groups.regroup(items, &known))
            }
            _ => None,
        };
        app.categories = known;
        plan
    })
    .flatten();
    let Some(plan) = plan else { return };
    show_groups(hwnd, plan, Some(0));
    let item = selected_item(hwnd);
    show_params(hwnd, item.as_ref());
}

fn on_catalog_run(hwnd: HWND) {
    if with_app(|app| app.win(hwnd).is_some_and(|w| w.busy)).unwrap_or(true) || refuse_if_unavailable() {
        return;
    }
    let Some(item) = selected_item(hwnd) else {
        set_msg(hwnd, "Choose an item in the list first.");
        return;
    };
    let picks = read_picks(hwnd, &item);
    let Some(params) = model::catalog_params(&item, &picks) else {
        set_msg(hwnd, "Pick a choice for every setting first.");
        return;
    };
    set_busy(hwnd, true);
    set_msg(hwnd, "Sending...");
    send(
        Tag::RunTask(H::of(hwnd)),
        UiOp::RunTask {
            item_id: item.item_id,
            params,
        },
    );
}

/// The Technician Mode window (opened by the hotkey, the menu, and Technician Mode events).
fn open_tech(activate: bool) -> Option<HWND> {
    if let Some(h) = with_app(|app| app.tech_win()).flatten() {
        refresh(h);
        if activate {
            wnd::raise(h);
        } else {
            wnd::bring_up_quietly(h);
        }
        return Some(h);
    }
    let z = (0, 0, 0, 0);
    // The details right after the headline, which screen readers read as their name.
    let mut controls = vec![
        Ctl::headline(ID_HEADLINE, z),
        Ctl::details(ID_DETAILS, z),
        Ctl::caption(ID_SUBJECT, z),
        Ctl::big(ID_COUNTDOWN, z),
        Ctl::text(ID_SMALL, z).muted(),
        Ctl::label(ID_CATEGORY_LABEL, "Categor&y", z),
        Ctl::choices(ID_CATEGORY, z),
        Ctl::label(ID_LIST_LABEL, "A&pproved items for this session", z),
        Ctl::list(ID_LIST, z, 1),
    ];
    // The selected item's settings: drop-downs of the choices policy allows, never free text.
    for i in 0..model::MAX_PARAMS as i32 {
        controls.push(Ctl::text(ID_PARAM_LABEL + i, z));
        controls.push(Ctl::choices(ID_PARAM + i, z));
    }
    controls.extend([
        Ctl::text(ID_MSG, z),
        Ctl::button(ID_PRIMARY, "&Launch...", z, false),
        Ctl::button(ID_ACTION, "&End access", z, false),
        Ctl::button(ID_ACTION2, "Ask for a &technician", z, false),
        Ctl::button(ID_CLOSE, "Close", z, true),
    ]);
    let (content, decor, top) = tech_parts(3 * layout::LINE, 0);
    let frame = Frame {
        width: TECH_W,
        top,
        decor,
        left: vec![(ID_PRIMARY, 104), (ID_ACTION, 168)],
        right: vec![(ID_CLOSE, 96)],
        alias: vec![(ID_ACTION2, ID_ACTION)],
    };
    let (client, rects, decor) = frame.initial();
    place(&mut controls, &content);
    place(&mut controls, &rects);
    let built = wnd::create(
        instance()?,
        WINDOW_CLASS,
        "Technician Mode",
        client,
        controls,
        decor,
        Place::Corner,
        activate,
    )?;
    wnd::set_tab(&built, ID_DETAILS, 96);
    wnd::show(built.hwnd, ID_MSG, false);
    let hwnd = add_framed(
        built,
        Kind::Tech {
            shown: None,
            groups: Groups::default(),
        },
        Some(frame),
    );
    // SAFETY: a timer on a window this thread owns.
    unsafe {
        SetTimer(hwnd, TIMER_TICK, 1000, None);
    }
    refresh(hwnd);
    wnd::focus(hwnd, ID_DETAILS);
    Some(hwnd)
}

fn on_tech_command(hwnd: HWND, id: i32) {
    if with_app(|app| app.win(hwnd).is_some_and(|w| w.busy)).unwrap_or(true) || refuse_if_unavailable() {
        return;
    }
    match id {
        ID_PRIMARY => {
            let active = with_app(|app| app.techmode.as_ref().is_some_and(|t| t.state == TechModeState::Active));
            let Some(item) = selected_palette_item(hwnd).filter(|_| active == Some(true)) else {
                set_msg(hwnd, "Choose an item in the list first.");
                return;
            };
            if let Err(why) = model::catalog_runnable(&item) {
                set_msg(hwnd, &why);
                return;
            }
            let picks = read_picks(hwnd, &item);
            let Some(params) = model::catalog_params(&item, &picks) else {
                set_msg(hwnd, "Pick a choice for every setting first.");
                return;
            };
            let question = format!(
                "Start {} with administrator rights?",
                text::line(&item.title, text::MAX_NAME)
            );
            if !dialog::ask(hwnd, "Technician Mode", &question, "&Start", "&Not now") {
                return;
            }
            set_busy(hwnd, true);
            set_msg(hwnd, "Sending to the technician...");
            send(
                Tag::TechLaunch(H::of(hwnd)),
                UiOp::TechmodeLaunch {
                    item_id: item.item_id,
                    params,
                },
            );
        }
        ID_ACTION => {
            // Only the lease Technician Mode itself names; never a guess from other requests.
            let lease = with_app(|app| app.techmode.as_ref().and_then(|t| t.lease_id.clone())).flatten();
            let Some(lease_id) = lease else {
                set_msg(
                    hwnd,
                    "This computer did not say which access to end. Ask the technician to end Technician Mode from \
                     their portal.",
                );
                return;
            };
            let question = "End Technician Mode now?\n\nThe technician's access to this computer ends, and programs \
                            they started with administrator rights are closed.";
            if !dialog::ask(hwnd, "Technician Mode", question, "&End Technician Mode", "&Not now") {
                return;
            }
            set_busy(hwnd, true);
            set_msg(hwnd, "Ending access...");
            send(Tag::TechEnd(H::of(hwnd)), UiOp::EndAccess { lease_id });
        }
        ID_ACTION2 => {
            with_app(|app| app.last_hotkey = Some(Instant::now()));
            set_busy(hwnd, true);
            set_msg(hwnd, "Asking for a technician...");
            send(Tag::TechAsk(H::of(hwnd)), UiOp::TechmodeRequest { note: String::new() });
        }
        _ => {}
    }
}

fn show_about() {
    let Some(about) = with_app(|app| {
        let contact = app.contact();
        let hello = app.hello.as_ref();
        let native_uac = app.features().native_uac;
        model::about_text(&model::AboutFacts {
            contact: &contact,
            device: &app.device,
            ui_version: kajigger_jit_common::JIT_VERSION,
            broker_version: hello.and_then(|h| h.broker_version.as_deref()),
            user: hello.and_then(|h| h.user.as_ref()).map(|u| u.name.as_str()),
            available: app.available != Some(false),
            online: hello.and_then(|h| h.online),
            hotkey: app.hotkey.as_ref().map(|(k, r)| (k.as_str(), *r)),
            native_uac,
        })
    }) else {
        return;
    };
    dialog::notice(null_mut(), "About Admin Access", &about, false);
}

fn on_request_menu() {
    if refuse_if_unavailable() {
        return;
    }
    if let Some(path) = pick_file(null_mut()) {
        open_form(&path, true, None);
    }
}

// ------------------------------------------------------------------ worker results

/// Reads the request list and tells the user what changed (see [`POLL_MS`]): the resident only, where the native
/// route is on, while the broker answers and the session is present, one refresh at a time.
fn poll(force: bool) {
    let go = with_app(|app| {
        // Asks Windows too, so a missed lock or return is noticed here (W6L-N3).
        let present = app.resident && present_now(app);
        let go = present
            && !app.polling
            && app.available == Some(true)
            // A lease warning proves native work exists, whatever `native_uac` says (W6L-M1).
            && (force || app.features().native_uac || app.native_seen)
            // Back from a lock: the resync compares with the state at leaving; a refresh before it would tell the
            // same change twice (W6L-N1).
            && app.away_snapshot.is_none();
        if go {
            app.polling = true;
        }
        go
    })
    .unwrap_or(false);
    if go {
        send(Tag::Poll, UiOp::ListRequests);
    }
}

fn drain() {
    let opens: Vec<String> = PENDING_OPEN.with(|p| std::mem::take(&mut *p.borrow_mut()));
    for id in opens {
        send(Tag::Open(id), UiOp::ListRequests);
    }
    loop {
        let next = with_app(|app| app.rx.try_recv());
        let msg = match next {
            Some(Ok(msg)) => msg,
            Some(Err(_)) => return,
            None => {
                // The state is borrowed (a window procedure was re-entered): try again from the message loop.
                if let Some((_, main)) = LINK.with(|link| link.borrow().clone()) {
                    // SAFETY: posting to this thread's own window.
                    unsafe {
                        PostMessageW(main.hwnd(), WM_FEED, 0, 0);
                    }
                }
                return;
            }
        };
        match msg {
            Msg::Feed(feed) => on_feed(feed),
            Msg::Done { tag, result, since } => on_done(tag, result, since),
        }
    }
}

fn open_targets(targets: Vec<Target>) {
    for t in targets {
        crate::ui_log!(
            "opening {}",
            match &t {
                Target::Request(id) => format!("the status window of request {id}"),
                Target::Techmode => "the Technician Mode window".into(),
                Target::Handoff(_) => "the request form after a hand-off".into(),
            }
        );
        match t {
            Target::Request(id) => {
                open_status(&id, false);
            }
            Target::Techmode => {
                open_tech(false);
            }
            Target::Handoff(h) => {
                open_form("", true, Some(h));
            }
        }
    }
}

fn on_feed(feed: Feed) {
    match feed {
        Feed::Connected(a) if a.replace => exit_replaced(),
        Feed::Connected(a) => {
            crate::ui_log!(
                "broker connected: version {} session {:?} native_uac={}",
                a.resp
                    .broker_version
                    .as_deref()
                    .map(|v| if is_version(v) { v } else { "invalid" })
                    .unwrap_or("none"),
                a.resp.session_id,
                a.resp.features.as_ref().is_some_and(|f| f.native_uac)
            );
            with_app(|app| {
                app.hello = Some(*a.resp);
                app.available = Some(true);
                sync_hotkey(app);
                update_icon(app);
            });
            refresh_all();
        }
        Feed::Unavailable => {
            crate::ui_log!("broker not reachable");
            with_app(|app| {
                app.available = Some(false);
                update_icon(app);
            });
            refresh_all();
        }
        Feed::Synced {
            requests,
            techmode,
            reconnect,
        } => {
            crate::ui_log!(
                "state read: {} request(s), reconnect={reconnect}",
                requests
                    .as_ref()
                    .and_then(|a| a.resp.requests.as_ref())
                    .map_or(0, Vec::len)
            );
            let targets = with_app(|app| {
                let (before, tech_before) = match app.away_snapshot.take() {
                    // Back from a lock or disconnect: compare with the states the session left with.
                    Some(snapshot) if !app.presence.away() => snapshot,
                    kept => {
                        app.away_snapshot = kept;
                        let before: HashMap<String, Phase> = app
                            .requests
                            .iter()
                            .map(|(id, r)| (id.clone(), model::phase(r)))
                            .collect();
                        (before, app.techmode.as_ref().map(|t| t.state))
                    }
                };
                for a in requests.iter().chain(techmode.iter()) {
                    app.absorb(a, None);
                }
                let mut targets = Vec::new();
                if reconnect {
                    // Events were missed while the broker was away: tell the user what changed meanwhile.
                    targets = missed_notices(app, &before, tech_before);
                } else {
                    drop_stale_balloon(app);
                }
                targets.extend(app.logins_to_open().into_iter().map(Target::Request));
                update_icon(app);
                targets.into_iter().filter(|_| app.resident).collect::<Vec<_>>()
            })
            .unwrap_or_default();
            refresh_all();
            open_targets(targets);
        }
        Feed::Events(events, categories) => {
            let targets = with_app(|app| {
                app.learn_categories(&categories);
                // A hand-off opens the request form (resident only, and only where requests are allowed). The
                // newest one wins; it creates no request and no notification (contract 11.9).
                let handoff = model::handoff_of(&events, app.features().request).map(Target::Handoff);
                for e in &events {
                    crate::ui_log!("event {}", event_facts(e));
                }
                let queue: Vec<Queued> = events.into_iter().filter_map(|e| on_event(app, e)).collect();
                let mut targets = deliver(app, &queue);
                targets.extend(handoff);
                targets.extend(app.logins_to_open().into_iter().map(Target::Request));
                update_icon(app);
                // `request` mode shows only its own window; the resident opens windows for events.
                targets.into_iter().filter(|_| app.resident).collect::<Vec<_>>()
            })
            .unwrap_or_default();
            refresh_all();
            open_targets(targets);
            if with_app(|app| std::mem::take(&mut app.poll_soon)).unwrap_or(false) {
                poll(true);
            }
        }
    }
}

/// An event, for the log: its sequence number, kind, and the request's identifiers and states, never its text.
fn event_facts(e: &kajigger_jit_common::ui::UiEvent) -> String {
    let mut out = format!("{} {:?}", e.seq, e.kind);
    match &e.request {
        Some(r) => out.push_str(&format!(" {}", request_facts(r))),
        None => out.push_str(" without a request"),
    }
    if let Some(t) = &e.techmode {
        out.push_str(&format!(" techmode={:?}", t.state));
    }
    if e.text.is_some() {
        out.push_str(" with text");
    }
    out
}

/// A request, for the log: identifiers and states only.
fn request_facts(r: &RequestView) -> String {
    format!(
        "request {} kind={:?} state={:?} route={:?} lease_state={:?} attempt={:?} decision={:?} next={:?} phase={:?} deadline={}",
        log_id(&r.request_id),
        r.kind,
        r.state,
        r.route,
        r.lease_state,
        r.attempt,
        r.decision,
        r.next_action,
        model::phase(r),
        r.deadline.is_some()
    )
}

/// A version string from the broker, for the log: digits, letters, `.`, `-` and `+` only, at most 32.
fn is_version(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
}

/// A request ID from the broker, for the log: printed only when it has the form of one.
fn log_id(id: &str) -> &str {
    if text::is_request_id(id) {
        id
    } else {
        "invalid"
    }
}

/// Notices for changes found by comparing the state before and after a reconnect. Requests not known before are
/// notified only while the user can still act on them or they run, never for old, finished ones.
fn missed_notices(app: &mut App, before: &HashMap<String, Phase>, tech_before: Option<TechModeState>) -> Vec<Target> {
    let contact = app.contact();
    let branding = app.branding();
    let device = app.device.clone();
    let cx = StatusContext {
        contact: &contact,
        device: &device,
        branding: &branding,
        cooldown_until: None,
        clock: &clock,
    };
    let mut queue = Vec::new();
    if let (Some(old), Some(t)) = (tech_before, app.techmode.as_ref()) {
        if let Some(notice) = model::techmode_notice(Some(old), t, &cx) {
            queue.push(Queued {
                notice,
                subject: Subject::Techmode(t.state),
            });
        }
    }
    // Newest first in the list: queue the oldest first so the newest change is the one shown.
    for id in app.order.iter().rev() {
        let Some(r) = app.requests.get(id) else { continue };
        let old = before.get(id).copied();
        if old.is_none() && model::phase(r).finished() {
            continue;
        }
        if let Some(notice) = model::request_notice(old, r, &cx) {
            queue.push(Queued {
                notice,
                subject: Subject::Request(id.clone(), model::phase(r)),
            });
        }
    }
    deliver(app, &queue)
}

/// Applies one event and returns the notification it calls for. Nothing is shown here: the batch is applied first,
/// so a notification whose request moved on later in the same batch is dropped (see [`deliver`]).
fn on_event(app: &mut App, e: kajigger_jit_common::ui::UiEvent) -> Option<Queued> {
    let contact = app.contact();
    let branding = app.branding();
    let device = app.device.clone();
    match e.kind {
        EventKind::RequestUpdated | EventKind::LeaseEnded => {
            let r = e.request?;
            let id = r.request_id.clone();
            let old = app.apply_event(r);
            let r = app.requests.get(&id)?;
            let cooldown = r.cooldown_until.as_deref().and_then(text::parse_time);
            let cx = StatusContext {
                contact: &contact,
                device: &device,
                branding: &branding,
                cooldown_until: cooldown,
                clock: &clock,
            };
            let notice = model::request_notice(old, r, &cx)?;
            Some(Queued {
                notice,
                subject: Subject::Request(id, model::phase(r)),
            })
        }
        EventKind::CountdownWarning => {
            let id = e.request.as_ref().map(|r| r.request_id.clone());
            if let Some(r) = e.request {
                app.apply_event(r);
            }
            let body = e.text.as_deref().map(|t| text::plain(t, 255)).filter(|t| !t.is_empty());
            let body = body.unwrap_or_else(|| "Save your work. Administrator rights end soon.".to_string());
            let tech = app.techmode.as_ref().map(|t| t.state);
            let subject = model::countdown_subject(id.clone(), tech, &body);
            if matches!(subject, Subject::LeaseEnding(_)) {
                // A lease the UI cannot name: read the list so its window can show it.
                app.poll_soon = true;
                app.native_seen = true;
            }
            Some(Queued {
                notice: Notice {
                    title: "Administrator access ends soon".into(),
                    text: body,
                    warning: true,
                    open: id.is_some(),
                },
                subject,
            })
        }
        EventKind::TechmodeUpdated => {
            let mut queued = None;
            if let Some(t) = e.techmode {
                let old = app.techmode.as_ref().map(|t| t.state);
                let cx = StatusContext {
                    contact: &contact,
                    device: &device,
                    branding: &branding,
                    cooldown_until: None,
                    clock: &clock,
                };
                queued = model::techmode_notice(old, &t, &cx).map(|notice| Queued {
                    notice,
                    subject: Subject::Techmode(t.state),
                });
                app.techmode = Some(t);
                app.techmode_touched = bump_mark();
            }
            if let Some(r) = e.request {
                app.apply_event(r);
            }
            queued
        }
        // An approval that arrived after its Windows prompt closed (contract 11.6): it is used on the next attempt,
        // so the user starts the program again. With the request attached it is a request change like any other.
        EventKind::NativeRetry => {
            app.native_seen = true;
            let body = e.text.as_deref().map(|t| text::plain(t, 255)).filter(|t| !t.is_empty());
            let body = body.unwrap_or_else(|| model::NATIVE_RETRY_TEXT.to_string());
            let Some(r) = e.request else {
                return Some(Queued {
                    notice: Notice {
                        title: "Approved".into(),
                        text: body.clone(),
                        warning: false,
                        open: false,
                    },
                    subject: Subject::General(body),
                });
            };
            let id = r.request_id.clone();
            let old = app.apply_event(r);
            let r = app.requests.get(&id)?;
            let ph = model::phase(r);
            let cx = StatusContext {
                contact: &contact,
                device: &device,
                branding: &branding,
                cooldown_until: None,
                clock: &clock,
            };
            // Only a change is news: an earlier `request_updated` that already moved the request on was notified.
            let notice = model::request_notice(old, r, &cx)?;
            Some(Queued {
                notice,
                subject: Subject::Request(id, ph),
            })
        }
        // Handled with the batch (see [`on_feed`]): it opens the request form and shows no notification.
        EventKind::NativeHandoff => None,
        EventKind::Notice => {
            let t = e
                .text
                .as_deref()
                .map(|t| text::plain(t, 255))
                .filter(|t| !t.is_empty())?;
            Some(Queued {
                notice: Notice {
                    title: "Admin Access".into(),
                    text: t.clone(),
                    warning: false,
                    open: false,
                },
                subject: model::general_subject(&t),
            })
        }
    }
}

fn on_done(tag: Tag, result: Result<Answer, CallError>, since: u64) {
    // A refresh tells the user what changed since the state it started from, as a reconnect does.
    let before = matches!(tag, Tag::Poll)
        .then(|| {
            with_app(|app| {
                app.polling = false;
                let phases: HashMap<String, Phase> = app
                    .requests
                    .iter()
                    .map(|(id, r)| (id.clone(), model::phase(r)))
                    .collect();
                (phases, app.techmode.as_ref().map(|t| t.state))
            })
        })
        .flatten();
    let contact = with_app(|app| {
        if let Ok(a) = &result {
            app.absorb(a, Some(since));
            update_icon(app);
        }
        app.contact()
    })
    .unwrap_or_default();
    let alive = |h: H| with_app(|app| app.win(h.hwnd()).is_some()).unwrap_or(false);
    match tag {
        Tag::Submit(h) => {
            with_app(|app| app.pending_submits = app.pending_submits.saturating_sub(1));
            match result {
                Ok(a) => {
                    let id = a
                        .resp
                        .request
                        .as_ref()
                        .map(|r| r.request_id.clone())
                        .filter(|id| text::is_request_id(id));
                    match id {
                        Some(id) => {
                            if !handed_to_resident(&id) {
                                open_status(&id, true);
                            }
                            if alive(h) {
                                wnd::destroy(h.hwnd());
                            }
                        }
                        None if alive(h) => {
                            set_busy(h.hwnd(), false);
                            set_msg(h.hwnd(), &error_message(&CallError::Protocol, &contact));
                        }
                        None => {}
                    }
                }
                Err(e) => {
                    if alive(h) {
                        set_busy(h.hwnd(), false);
                        set_msg(h.hwnd(), &error_message(&e, &contact));
                    } else {
                        dialog::notice(null_mut(), "Admin Access", &error_message(&e, &contact), true);
                    }
                }
            }
            quit_if_done();
        }
        Tag::Act(h) | Tag::List(h) | Tag::TechEnd(h) | Tag::TechAsk(h) => {
            let asked = matches!(tag, Tag::TechAsk(_));
            if alive(h) {
                set_busy(h.hwnd(), false);
                let msg = match &result {
                    // The hotkey (or button) only asked; it gave nothing.
                    Ok(_) if asked => model::TECHMODE_ASKED.to_string(),
                    Ok(_) => String::new(),
                    Err(e) => error_message(e, &contact),
                };
                set_msg(h.hwnd(), &msg);
            }
            refresh_all();
        }
        Tag::Catalog(h) => {
            if !alive(h) {
                return;
            }
            set_busy(h.hwnd(), false);
            match result {
                Ok(a) => {
                    let cut = a.resp.more == Some(true);
                    let items: Vec<CatalogItemView> = a.resp.items.unwrap_or_default().into_iter().take(200).collect();
                    let empty = items.is_empty();
                    with_app(|app| {
                        if let Some(Win {
                            kind: Kind::Catalog { items: stored, .. },
                            ..
                        }) = app.win_mut(h.hwnd())
                        {
                            *stored = items;
                        }
                    });
                    regroup_catalog(h.hwnd(), true);
                    set_msg(
                        h.hwnd(),
                        if empty {
                            "There are no approved tasks for you on this computer."
                        } else if cut {
                            "Not every item fits in this list. If yours is missing, ask your IT provider to run it."
                        } else {
                            ""
                        },
                    );
                }
                Err(e) => {
                    show_params(h.hwnd(), None);
                    set_msg(h.hwnd(), &error_message(&e, &contact));
                }
            }
        }
        Tag::RunTask(h) => {
            if alive(h) {
                set_busy(h.hwnd(), false);
                let item = selected_item(h.hwnd());
                show_params(h.hwnd(), item.as_ref());
            }
            match result {
                Ok(a) => {
                    if alive(h) {
                        set_msg(h.hwnd(), "");
                    }
                    if let Some(r) = a.resp.request {
                        open_status(&r.request_id, true);
                    }
                }
                Err(e) if alive(h) => set_msg(h.hwnd(), &error_message(&e, &contact)),
                Err(_) => {}
            }
        }
        Tag::TechLaunch(h) => {
            if let Ok(a) = &result {
                if let Some(r) = &a.resp.request {
                    with_app(|app| {
                        app.tech_launches.retain(|id| id != &r.request_id);
                        app.tech_launches.insert(0, r.request_id.clone());
                        app.tech_launches.truncate(10);
                    });
                }
            }
            if alive(h) {
                set_busy(h.hwnd(), false);
                let msg = match &result {
                    Ok(_) => String::new(),
                    Err(e) => error_message(e, &contact),
                };
                set_msg(h.hwnd(), &msg);
            }
        }
        Tag::Open(id) => match result {
            Ok(_) if !id.is_empty() => {
                let known = with_app(|app| app.requests.contains_key(&id)).unwrap_or(false);
                if known {
                    open_status(&id, true);
                }
            }
            Ok(_) => {}
            Err(e) => {
                dialog::notice(null_mut(), "Admin Access", &error_message(&e, &contact), false);
            }
        },
        Tag::Poll => match result {
            Ok(_) => {
                let targets = with_app(|app| {
                    if std::mem::take(&mut app.poll_failing) {
                        crate::ui_log!("request list refresh works again");
                    }
                    let (phases, tech) = before.unwrap_or_default();
                    for (id, r) in &app.requests {
                        if phases.get(id) != Some(&model::phase(r)) {
                            crate::ui_log!("refresh found {}", request_facts(r));
                        }
                    }
                    let mut targets = missed_notices(app, &phases, tech);
                    targets.extend(app.logins_to_open().into_iter().map(Target::Request));
                    targets
                })
                .unwrap_or_default();
                refresh_all();
                open_targets(targets);
            }
            Err(e) => {
                if with_app(|app| !std::mem::replace(&mut app.poll_failing, true)).unwrap_or(false) {
                    crate::ui_log!(
                        "request list refresh failed ({}); logged again once it works",
                        broker::error_kind(&e)
                    );
                }
            }
        },
    }
}

/// `request` mode: when a resident instance runs in this session, it takes over showing the request, so one
/// process shows it. True if it did.
fn handed_to_resident(id: &str) -> bool {
    let resident = with_app(|app| app.resident).unwrap_or(true);
    if resident {
        return false;
    }
    // SAFETY: plain window lookup and a synchronous message with a buffer that outlives the call.
    unsafe {
        let target = FindWindowW(wnd::wide(MAIN_CLASS).as_ptr(), wnd::wide(RESIDENT_TITLE).as_ptr());
        if target.is_null() {
            return false;
        }
        let payload: Vec<u16> = id.encode_utf16().collect();
        let data = COPYDATASTRUCT {
            dwData: COPYDATA_SHOW_REQUEST,
            cbData: (payload.len() * 2) as u32,
            lpData: payload.as_ptr() as *mut core::ffi::c_void,
        };
        let mut result = 0usize;
        let sent = SendMessageTimeoutW(
            target,
            WM_COPYDATA,
            0,
            &data as *const COPYDATASTRUCT as LPARAM,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            3000,
            &mut result,
        );
        sent != 0 && result == 1
    }
}

/// The resident instance's side of [`handed_to_resident`]. The payload is untrusted: only a request ID is accepted,
/// and the broker decides whether this user may see that request. True only when the request was queued to be
/// shown; the lookup runs from the message loop, so it works even when this arrives while the state is borrowed.
fn on_copydata(main: HWND, lparam: LPARAM) -> bool {
    if lparam == 0 {
        return false;
    }
    // SAFETY: Windows passes a valid COPYDATASTRUCT for WM_COPYDATA, readable for the duration of the message.
    let id = unsafe {
        let data = &*(lparam as *const COPYDATASTRUCT);
        if data.dwData != COPYDATA_SHOW_REQUEST
            || data.cbData == 0
            || data.cbData > 128
            || !data.cbData.is_multiple_of(2)
            || data.lpData.is_null()
        {
            return false;
        }
        let units = std::slice::from_raw_parts(data.lpData as *const u16, data.cbData as usize / 2);
        String::from_utf16_lossy(units)
    };
    if !text::is_request_id(&id) {
        return false;
    }
    let queued = PENDING_OPEN.with(|p| {
        let Ok(mut pending) = p.try_borrow_mut() else {
            return false;
        };
        if pending.len() >= 20 {
            return false;
        }
        if !pending.contains(&id) {
            pending.push(id);
        }
        true
    });
    // SAFETY: posting to this thread's own window; `drain` sends the lookup.
    queued && unsafe { PostMessageW(main, WM_FEED, 0, 0) } != 0
}

fn quit_if_done() {
    let done = with_app(|app| !app.resident && app.wins.is_empty() && app.pending_submits == 0).unwrap_or(false);
    if done {
        // SAFETY: ends this thread's message loop.
        unsafe { PostQuitMessage(0) };
    }
}

// ------------------------------------------------------------------ window procedures

fn show_menu(main: HWND) {
    let Some((features, available, tech)) =
        with_app(|app| (app.features(), app.available, app.techmode.as_ref().map(|t| t.state)))
    else {
        return;
    };
    // When the broker is unreachable every item stays enabled and explains why it cannot work.
    let known = available == Some(true);
    let grayed = |on: bool| if known && !on { MF_GRAYED } else { 0 };
    // SAFETY: the menu is created, shown, and destroyed here; no application state is borrowed while it runs.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        AppendMenuW(
            menu,
            MF_STRING | grayed(features.request),
            MENU_REQUEST,
            wnd::wide("&Request administrator access...").as_ptr(),
        );
        AppendMenuW(menu, MF_STRING, MENU_MINE, wnd::wide("&My requests").as_ptr());
        AppendMenuW(
            menu,
            MF_STRING | grayed(features.catalog),
            MENU_CATALOG,
            wnd::wide("Run an &approved task...").as_ptr(),
        );
        if features.techmode || tech.is_some_and(|s| s != TechModeState::None) {
            AppendMenuW(menu, MF_STRING, MENU_TECH, wnd::wide("&Technician Mode").as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, MENU_ABOUT, wnd::wide("A&bout").as_ptr());
        let mut point = POINT { x: 0, y: 0 };
        GetCursorPos(&mut point);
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

unsafe extern "system" fn main_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            wnd::theme_changed();
            DefWindowProcW(hwnd, message, wparam, lparam)
        }
        WM_FEED => {
            drain();
            0
        }
        WM_WTSSESSION_CHANGE => {
            on_session_change(wparam as u32);
            0
        }
        WM_TRAY => {
            match (lparam & 0xFFFF) as u32 {
                WM_RBUTTONUP | WM_CONTEXTMENU | WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT => show_menu(hwnd),
                NIN_BALLOONUSERCLICK => {
                    let target = with_app(|app| {
                        app.balloon_subject = None;
                        app.balloon_target.take()
                    })
                    .flatten();
                    match target {
                        Some(Target::Request(id)) => {
                            open_status(&id, true);
                        }
                        Some(Target::Techmode) => {
                            open_tech(true);
                        }
                        Some(Target::Handoff(h)) => {
                            open_form("", true, Some(h));
                        }
                        None => {}
                    }
                }
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == TIMER_POLL => {
            poll(false);
            0
        }
        WM_HOTKEY if wparam == HOTKEY_ID as usize => {
            on_hotkey();
            0
        }
        WM_COMMAND => {
            match wparam & 0xFFFF {
                MENU_REQUEST => on_request_menu(),
                MENU_MINE => open_list(),
                MENU_CATALOG => open_catalog(),
                MENU_TECH => {
                    if !refuse_if_unavailable() {
                        open_tech(true);
                    }
                }
                MENU_ABOUT => show_about(),
                _ => {}
            }
            0
        }
        WM_COPYDATA => LRESULT::from(on_copydata(hwnd, lparam)),
        WM_DESTROY => {
            with_app(|app| {
                app.stop.store(true, Ordering::SeqCst);
                if app.icon_shown {
                    Shell_NotifyIconW(NIM_DELETE, &notify_data(app.main));
                }
            });
            PostQuitMessage(0);
            0
        }
        _ => {
            let recreated = with_app(|app| {
                if app.taskbar_created != 0 && message == app.taskbar_created {
                    crate::ui_log!("the taskbar was created again; adding the icon again");
                    app.icon_shown = false;
                    update_icon(app);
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

fn kind_of(hwnd: HWND) -> Option<u8> {
    with_app(|app| {
        app.win(hwnd).map(|w| match w.kind {
            Kind::Form(_) => 0,
            Kind::Status { .. } => 1,
            Kind::List { .. } => 2,
            Kind::Catalog { .. } => 3,
            Kind::Tech { .. } => 4,
        })
    })
    .flatten()
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT if wnd::paint(hwnd) => 0,
        // The window paints its whole surface itself.
        WM_ERASEBKGND => 1,
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX | WM_CTLCOLORBTN => {
            wnd::control_color(hwnd, wparam as HDC, lparam as HWND)
                .unwrap_or_else(|| DefWindowProcW(hwnd, message, wparam, lparam))
        }
        WM_NOTIFY if (*(lparam as *const NMHDR)).code == NM_CUSTOMDRAW => {
            wnd::custom_draw(hwnd, lparam).unwrap_or_else(|| DefWindowProcW(hwnd, message, wparam, lparam))
        }
        WM_DRAWITEM if wnd::draw_item(hwnd, lparam) => 1,
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            wnd::theme_changed();
            DefWindowProcW(hwnd, message, wparam, lparam)
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            if code == wnd::EN_SETFOCUS || code == wnd::EN_KILLFOCUS {
                wnd::focus_changed(hwnd);
            }
            if code == wnd::EN_CHANGE {
                wnd::fit(lparam as HWND);
            }
            let kind = kind_of(hwnd);
            if id == ID_CLOSE && code == BN_CLICKED {
                // Closing a window never cancels or ends anything.
                DestroyWindow(hwnd);
                return 0;
            }
            match (kind, id, code) {
                (Some(0), ID_OK, BN_CLICKED) => on_submit(hwnd),
                (Some(0), ID_BROWSE, BN_CLICKED) => {
                    if let Some(path) = pick_file(hwnd) {
                        open_form(&path, true, None);
                    }
                }
                // Enter outside a button: the default button of these windows is Close.
                (Some(1 | 3 | 4), ID_OK, BN_CLICKED) => {
                    DestroyWindow(hwnd);
                }
                (Some(1), ID_PRIMARY, BN_CLICKED) => {
                    if wnd::is_visible(hwnd, ID_PRIMARY) {
                        on_status_action(hwnd, true);
                    }
                }
                (Some(1), ID_ACTION, BN_CLICKED) => on_status_action(hwnd, false),
                (Some(2), ID_OK, BN_CLICKED) | (Some(2), ID_LIST, wnd::LBN_DBLCLK) => on_list_open(hwnd),
                (Some(2), ID_ACTION, BN_CLICKED) => {
                    set_busy(hwnd, true);
                    send(Tag::List(H::of(hwnd)), UiOp::ListRequests);
                }
                (Some(3), ID_LIST, wnd::LBN_SELCHANGE) => {
                    let item = selected_item(hwnd);
                    show_params(hwnd, item.as_ref());
                    set_msg(hwnd, "");
                }
                // Running something takes its button; a double-click in the list does not.
                (Some(3), ID_PRIMARY, BN_CLICKED) => on_catalog_run(hwnd),
                (Some(3), ID_PARAM..=ID_PARAM_LAST, wnd::CBN_SELCHANGE) => update_catalog_run(hwnd),
                (Some(4), ID_PARAM..=ID_PARAM_LAST, wnd::CBN_SELCHANGE) => refresh(hwnd),
                (Some(3), ID_CATEGORY, wnd::CBN_SELCHANGE) => {
                    pick_category(hwnd);
                    regroup_catalog(hwnd, false);
                    set_msg(hwnd, "");
                }
                (Some(4), ID_CATEGORY, wnd::CBN_SELCHANGE) => {
                    pick_category(hwnd);
                    // Empty the list first so the new category starts at its first item.
                    wnd::set_list(hwnd, ID_LIST, &[], None);
                    refresh(hwnd);
                    set_msg(hwnd, "");
                }
                (Some(4), ID_LIST, wnd::LBN_SELCHANGE) => {
                    refresh(hwnd);
                    set_msg(hwnd, "");
                }
                (Some(4), ID_PRIMARY | ID_ACTION | ID_ACTION2, BN_CLICKED) => {
                    if wnd::is_visible(hwnd, id) {
                        on_tech_command(hwnd, id);
                    }
                }
                _ => return DefWindowProcW(hwnd, message, wparam, lparam),
            }
            0
        }
        WM_TIMER if wparam == TIMER_TICK => {
            tick(hwnd);
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) as u32 == WA_INACTIVE {
                let focus = GetFocus();
                with_app(|app| {
                    if let Some(w) = app.win_mut(hwnd) {
                        w.last_focus = focus;
                    }
                });
            } else {
                // The user switched to it: it is theirs now and never closes by itself.
                if GetForegroundWindow() == hwnd {
                    with_app(|app| {
                        if let Some(w) = app.win_mut(hwnd) {
                            w.auto = false;
                        }
                    });
                }
                let focus = with_app(|app| app.win(hwnd).map(|w| w.last_focus)).flatten();
                if let Some(f) = focus.filter(|f| !f.is_null() && IsWindow(*f) != 0) {
                    SetFocus(f);
                    return 0;
                }
            }
            DefWindowProcW(hwnd, message, wparam, lparam)
        }
        WM_DPICHANGED => {
            let dpi = (wparam & 0xFFFF) as u32;
            let suggested = *(lparam as *const RECT);
            // Fonts and positions change on this thread's own windows; nothing re-enters the state here.
            let taken = with_app(|app| {
                let i = app.wins.iter().position(|w| w.built.hwnd == hwnd)?;
                Some(app.wins.remove(i))
            })
            .flatten();
            match taken {
                Some(mut win) => {
                    wnd::dpi_changed(&mut win.built, dpi, &suggested);
                    with_app(|app| app.wins.push(win));
                }
                None => {
                    let r = suggested;
                    SetWindowPos(
                        hwnd,
                        null_mut(),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_TICK);
            let gone = with_app(|app| {
                let i = app.wins.iter().position(|w| w.built.hwnd == hwnd)?;
                Some(app.wins.remove(i))
            })
            .flatten();
            if let Some(win) = gone {
                wnd::release(&win.built);
            }
            quit_if_done();
            0
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

// ------------------------------------------------------------------ run

fn register_class(instance: HINSTANCE, name: &str, proc: WNDPROC, icon: HICON) -> bool {
    let class_name = wnd::wide(name);
    // SAFETY: the class struct is fully initialized; the name outlives the call.
    unsafe {
        let mut class: WNDCLASSEXW = std::mem::zeroed();
        class.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        class.lpfnWndProc = proc;
        class.hInstance = instance;
        class.hIcon = icon;
        class.hIconSm = icon;
        class.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        class.hbrBackground = GetSysColorBrush(15); // COLOR_3DFACE: follows high contrast themes
        class.lpszClassName = class_name.as_ptr();
        RegisterClassExW(&class) != 0
    }
}

fn load_icon(instance: HINSTANCE) -> HICON {
    load_icon_id(instance, 1)
}

/// The notification icon for each light; the program icon stands in for one that is missing.
fn load_lights(instance: HINSTANCE, fallback: HICON) -> [HICON; 5] {
    [1u16, 2, 3, 4, 5].map(|id| {
        let icon = load_icon_id(instance, id);
        // SAFETY: comparing with the stock icon handle, which never needs freeing.
        if id > 1 && icon == unsafe { LoadIconW(null_mut(), IDI_APPLICATION) } {
            fallback
        } else {
            icon
        }
    })
}

fn load_icon_id(instance: HINSTANCE, id: u16) -> HICON {
    // Resources are named by number (MAKEINTRESOURCE): 1 is the program icon, 2 to 5 the notification icon's
    // lights, all embedded by the build script.
    let resource = std::ptr::without_provenance::<u16>(id as usize);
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

/// Sets up the classes, the hidden main window, and the state. `None` if Windows refused.
fn start(resident: bool) -> Option<HWND> {
    // SAFETY: standard Win32 application setup on this thread.
    unsafe {
        let instance: HINSTANCE = GetModuleHandleW(null());
        let icon = load_icon(instance);
        if !register_class(instance, MAIN_CLASS, Some(main_proc), icon)
            || !register_class(instance, WINDOW_CLASS, Some(window_proc), icon)
        {
            return None;
        }
        let title = if resident { RESIDENT_TITLE } else { "ITKJ Admin Access" };
        let main = CreateWindowExW(
            0,
            wnd::wide(MAIN_CLASS).as_ptr(),
            wnd::wide(title).as_ptr(),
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
            return None;
        }
        let (fallback, status_device) = fallback_contact();
        let device = if status_device.is_empty() {
            computer_name()
        } else {
            status_device
        };
        let (tx, rx) = mpsc::channel();
        LINK.with(|link| *link.borrow_mut() = Some((tx.clone(), H::of(main))));
        let app = App {
            instance,
            main,
            lights: load_lights(instance, icon),
            resident,
            taskbar_created: RegisterWindowMessageW(wnd::wide("TaskbarCreated").as_ptr()),
            icon_shown: false,
            tx,
            rx,
            hello: None,
            available: None,
            fallback,
            device,
            requests: HashMap::new(),
            order: Vec::new(),
            touched: HashMap::new(),
            techmode: None,
            techmode_touched: 0,
            auto_opened: HashSet::new(),
            categories: HashMap::new(),
            tech_launches: Vec::new(),
            wins: Vec::new(),
            hotkey: None,
            last_hotkey: None,
            balloon_target: None,
            balloon_subject: None,
            recent_general: Vec::new(),
            presence: Presence::default(),
            wts_registered: false,
            away_snapshot: None,
            pending_submits: 0,
            polling: false,
            poll_soon: false,
            native_seen: false,
            last_list: 0,
            poll_failing: false,
            stop: Arc::new(AtomicBool::new(false)),
        };
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        Some(main)
    }
}

/// Notifications are shown under [`APP_ID`] instead of an ID Windows makes up. Cosmetic: a failure changes nothing.
fn set_app_id() {
    // SAFETY: the string outlives the call.
    unsafe {
        SetCurrentProcessExplicitAppUserModelID(wnd::wide(APP_ID).as_ptr());
    }
}

/// Whether this session is locked or disconnected right now; `None` when Windows cannot say.
fn live_presence() -> Option<Presence> {
    let mut buffer: windows_sys::core::PWSTR = null_mut();
    let mut bytes = 0u32;
    // SAFETY: WTS allocates `buffer`; it is read only within the size it reports and freed once.
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        ) == 0
            || buffer.is_null()
        {
            return None;
        }
        let mut presence = None;
        if bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let info = &*(buffer as *const WTSINFOEXW);
            if info.Level == 1 {
                let l1 = info.Data.WTSInfoExLevel1;
                presence = Some(Presence {
                    locked: l1.SessionFlags as u32 == WTS_SESSIONSTATE_LOCK,
                    disconnected: l1.SessionState != WTSActive,
                });
            }
        }
        WTSFreeMemory(buffer as *mut _);
        presence
    }
}

/// `hello` answered `replace`: an update installed a newer UI. Leave at once and quietly: remove the icon, release
/// the single-instance mutex so the broker can start the installed UI in this session, and exit.
fn exit_replaced() -> ! {
    with_app(|app| {
        app.stop.store(true, Ordering::SeqCst);
        if app.icon_shown {
            // SAFETY: `notify_data` is fully initialized for this window.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &notify_data(app.main));
            }
            app.icon_shown = false;
        }
    });
    let mutex = MUTEX.with(|m| m.replace(std::ptr::null_mut()));
    if !mutex.is_null() {
        // SAFETY: the handle from `CreateMutexW`, closed once.
        unsafe {
            CloseHandle(mutex);
        }
    }
    std::process::exit(0)
}

/// The session was locked, unlocked, disconnected, or reconnected. While it is away nothing is shown: the icon is
/// removed, which also drops any notification Windows still holds for it. Once it is back, the icon returns, the
/// broker state is read again, and at most one notification about what changed meanwhile is shown, only if it still
/// applies.
fn on_session_change(code: u32) {
    with_app(|app| {
        let next = app.presence.after(code);
        set_presence(app, next);
    });
}

/// Moves to a new presence. Going away: snapshot the states, cancel any notification Windows still holds, and
/// remove the icon. Coming back: restore the icon, cancel anything held again, and read the broker state before
/// telling the user anything (the answer arrives as a resync, see [`spawn_resync`]).
fn set_presence(app: &mut App, next: Presence) {
    if next != app.presence {
        crate::ui_log!("session presence {:?} -> {:?}", app.presence, next);
    }
    let was_away = app.presence.away();
    app.presence = next;
    let away = next.away();
    if away && !was_away {
        let states = app
            .requests
            .iter()
            .map(|(id, r)| (id.clone(), model::phase(r)))
            .collect();
        app.away_snapshot = Some((states, app.techmode.as_ref().map(|t| t.state)));
        cancel_balloon(app);
        if app.icon_shown {
            // SAFETY: as in `update_icon`.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &notify_data(app.main));
            }
            app.icon_shown = false;
        }
    }
    if !away && was_away {
        update_icon(app);
        cancel_balloon(app);
        spawn_resync(app.tx.clone(), H::of(app.main), app.features().techmode);
    }
}

/// Reads the requests and Technician Mode state and hands them to the window thread as a resync, which shows at
/// most one notification about what changed since the session went away.
fn spawn_resync(tx: Sender<Msg>, main: H, techmode: bool) {
    let _ = std::thread::Builder::new().name("jit-resync".into()).spawn(move || {
        let requests = broker::call(UiOp::ListRequests).ok();
        let techmode = if techmode {
            broker::call(UiOp::TechmodeStatus).ok()
        } else {
            None
        };
        post(
            &tx,
            main,
            Msg::Feed(Feed::Synced {
                requests,
                techmode,
                reconnect: true,
            }),
        );
    });
}

/// Takes down the notification on screen and cancels one Windows still holds for the icon (an empty text).
fn cancel_balloon(app: &mut App) {
    app.balloon_subject = None;
    app.balloon_target = None;
    if !app.resident || !app.icon_shown {
        return;
    }
    let mut data = notify_data(app.main);
    data.uFlags = NIF_INFO;
    // SAFETY: as in `update_icon`; `szInfo` stays empty.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

/// Checks the session right before anything is shown, without relying only on WM_WTSSESSION_CHANGE (which can be
/// missed, for example when registration failed early at sign-in). Also retries that registration. True when the
/// session is active and unlocked and was already known to be; a return noticed only now shows nothing, because the
/// resync it starts decides the one notification to show.
fn present_now(app: &mut App) -> bool {
    if !app.wts_registered {
        // SAFETY: `main` is this thread's window.
        app.wts_registered = unsafe { WTSRegisterSessionNotification(app.main, NOTIFY_FOR_THIS_SESSION) } != 0;
    }
    let (next, show) = app.presence.check(live_presence());
    if next != app.presence {
        set_presence(app, next);
    }
    show
}

fn start_feed() {
    let Some((tx, main, stop)) = with_app(|app| (app.tx.clone(), H::of(app.main), app.stop.clone())) else {
        return;
    };
    broker::spawn_feed(stop, move |feed| post(&tx, main, Msg::Feed(feed)));
}

fn message_loop() {
    // SAFETY: the standard message loop on the thread that owns every window.
    unsafe {
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            // Tab, Enter, Esc, and Alt mnemonics work in every window as in a dialog.
            let root = GetAncestor(message.hwnd, GA_ROOT);
            let ours = !root.is_null() && with_app(|app| app.win(root).is_some()).unwrap_or(false);
            if ours && IsDialogMessageW(root, &message) != 0 {
                continue;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    with_app(|app| app.stop.store(true, Ordering::SeqCst));
    APP.with(|cell| cell.borrow_mut().take());
}

/// The resident instance: one per session, a notification icon, the hotkey, and the event feed.
pub fn run_resident() {
    // SAFETY: plain mutex creation; the handle stays open until the process ends or is replaced.
    unsafe {
        let mutex = CreateMutexW(null(), 0, wnd::wide(MUTEX_NAME).as_ptr());
        if mutex.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            // Another instance holds it (possibly an older one the broker is ending): leave quietly.
            return;
        }
        MUTEX.with(|m| m.set(mutex));
    }
    start_log("resident");
    set_app_id();
    if start(true).is_none() {
        crate::ui_log!("the main window could not be created: error {}", unsafe {
            GetLastError()
        });
        return;
    }
    with_app(|app| {
        // SAFETY: `main` is this thread's window; lock and connect changes arrive as WM_WTSSESSION_CHANGE. This
        // fails when called before Remote Desktop Services is ready at sign-in; [`present_now`] retries.
        app.wts_registered = unsafe { WTSRegisterSessionNotification(app.main, NOTIFY_FOR_THIS_SESSION) } != 0;
        // Started while the session is locked or disconnected (the broker restarts the UI after an update): stay
        // quiet until it is back.
        app.presence = live_presence().unwrap_or_default();
        if app.presence.away() {
            app.away_snapshot = Some((HashMap::new(), None));
        }
        crate::ui_log!(
            "presence {:?}, session notifications registered={}, notifications {}",
            app.presence,
            app.wts_registered,
            notification_state()
        );
        update_icon(app);
        // SAFETY: `main` is this thread's window.
        if unsafe { SetTimer(app.main, TIMER_POLL, POLL_MS, None) } == 0 {
            crate::ui_log!("the refresh timer could not be set");
        }
    });
    start_feed();
    message_loop();
    crate::ui_log!("resident instance ends");
}

/// Starts the log (see [`crate::uilog`]) and records who and what started.
fn start_log(mode: &str) {
    if let Some(dir) = crate::uilog::default_dir() {
        crate::uilog::init(&dir);
    }
    let mut session = 0u32;
    // SAFETY: plain query into a local.
    unsafe {
        windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut session);
    }
    crate::ui_log!(
        "{mode} instance starts: version {} pid {} session {session}",
        kajigger_jit_common::JIT_VERSION,
        std::process::id()
    );
}

/// `preview <scene>` (preview builds only): one window filled from sample answers, for screenshots. Scenes: `ready`,
/// `running`, `waiting`, `denied`, `unverified`, `list`, `tasks`, `tech`, `form`, `confirm`, `notice`.
#[cfg(feature = "preview")]
pub fn run_preview(scene: &str) {
    if start(false).is_none() {
        return;
    }
    for op in [
        UiOp::Hello {
            ui_version: kajigger_jit_common::JIT_VERSION.to_string(),
        },
        UiOp::ListRequests,
        UiOp::TechmodeStatus,
    ] {
        if let Ok(a) = broker::call(op) {
            with_app(|app| {
                if a.resp.features.is_some() {
                    app.hello = Some((*a.resp).clone());
                    app.available = Some(true);
                }
                app.absorb(&a, None);
            });
        }
    }
    use crate::preview as p;
    match scene {
        "ready" => drop(open_status(p::READY, true)),
        "running" => drop(open_status(p::RUNNING, true)),
        "waiting" => drop(open_status(p::WAITING, true)),
        "denied" => drop(open_status(p::DENIED, true)),
        "unverified" => drop(open_status(p::UNVERIFIED, true)),
        "override" => drop(open_status(p::OVERRIDE, true)),
        "tech" => drop(open_tech(true)),
        "form" => drop(open_form(r"C:\Users\Public\Downloads\ContosoSetup.exe", true, None)),
        "list" => open_list(),
        "tasks" => open_catalog(),
        "confirm" => {
            let name = "Contoso Setup";
            let question = model::confirm_question(Primary::RunNow, RequestKind::App, name);
            let (yes, no) = model::confirm_buttons(Primary::RunNow, RequestKind::App);
            dialog::ask(null_mut(), "Admin Access", &question, yes, no);
            return;
        }
        "notice" => {
            let contact = with_app(|app| app.contact()).unwrap_or_default();
            dialog::notice(
                null_mut(),
                model::UNAVAILABLE_TITLE,
                &model::unavailable_text(&contact),
                false,
            );
            return;
        }
        _ => return,
    }
    message_loop();
}

/// `request "<path>"`: the request form for one file, working with or without a resident instance.
pub fn run_request(path: &str) {
    start_log("request");
    set_app_id();
    if start(false).is_none() {
        return;
    }
    // Ask the broker first: with no broker there is nothing to fill in, only the message.
    match broker::call(UiOp::Hello {
        ui_version: kajigger_jit_common::JIT_VERSION.to_string(),
    }) {
        Ok(a) if a.replace => {
            // This copy is out of date and the broker replaces it: leave without a window.
            APP.with(|cell| cell.borrow_mut().take());
            return;
        }
        Ok(a) => {
            with_app(|app| {
                app.hello = Some(*a.resp);
                app.available = Some(true);
            });
        }
        Err(e) => {
            let contact = with_app(|app| app.contact()).unwrap_or_default();
            let text = match e {
                CallError::Refused(body) => model::error_text(&body),
                _ => model::unavailable_text(&contact),
            };
            dialog::notice(null_mut(), model::UNAVAILABLE_TITLE, &text, false);
            APP.with(|cell| cell.borrow_mut().take());
            return;
        }
    }
    let requests_allowed = with_app(|app| app.features().request).unwrap_or(false);
    if !requests_allowed {
        let contact = with_app(|app| app.contact()).unwrap_or_default();
        let mut text = "Asking for administrator access is turned off on this computer.".to_string();
        if let Some(line) = contact.support_line() {
            text.push_str(&format!("\n\n{line}."));
        }
        dialog::notice(null_mut(), model::UNAVAILABLE_TITLE, &text, false);
        APP.with(|cell| cell.borrow_mut().take());
        return;
    }
    if open_form(path, false, None).is_none() {
        APP.with(|cell| cell.borrow_mut().take());
        return;
    }
    start_feed();
    message_loop();
}
