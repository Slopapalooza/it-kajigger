//! Reading the elevation prompt through UI Automation (D28, section 11.3). WS5b.
//!
//! Used only by the observer process (`crate::observer`), running as SYSTEM in the requester's session on the
//! prompt's desktop. It checks that the reported window, and its top-level window, belong to the verified host
//! process; walks the raw view of that window (bounded); and keeps only elements the host process owns. It returns the
//! program name, publisher, verified-publisher marker, origin, and (when shown) the path and arguments or the class
//! ID of a COM elevation, as read. Fields are found by automation ID, control type and position, never by Windows'
//! English wording (`crate::observer::parse`); a layout of text blocks it does not know is reported as such, never
//! guessed (H22). Every string is bounded; nothing read here is trusted. Reading a property operates nothing. The one
//! control it may operate is the prompt's own "Show more details" (`ShowHideDetails`, found by automation ID and
//! control type), through its invoke pattern, once, and only after `crate::observer::may_open` passed on a fresh
//! reading taken right before: our tile is the chosen credential and keyboard focus is on our tile's item (H21,
//! section 11.3). The
//! guard is read again, reads only, until it passes or `observer::GUARD_SETTLE` after the observer's start (lab
//! 0.1.29); what it saw goes with the reading either way. No other control pattern is used, and nothing here sends
//! input or moves focus (H28).

use std::time::{Duration, Instant};

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern, IUIAutomationSelectionItemPattern,
    IUIAutomationTreeWalker, UIA_InvokePatternId, UIA_SelectionItemPatternId,
};
use windows::Win32::UI::WindowsAndMessaging::{GetAncestor, GetWindowThreadProcessId, GA_ROOT};

use crate::observer::{self, Node, RawReading, MAX_CHILDREN, MAX_DEPTH, MAX_NAME_CHARS, MAX_NODES};

/// How long to wait for the revealed lines after opening "Show more details".
const DETAILS_WAIT: Duration = Duration::from_millis(1_500);
const DETAILS_POLL: Duration = Duration::from_millis(150);

struct Uia {
    automation: IUIAutomation,
    walker: IUIAutomationTreeWalker,
}

impl Uia {
    fn new() -> Result<Uia, String> {
        // SAFETY: initializes COM for this thread (the observer's only thread that uses it).
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // SAFETY: the standard UI Automation client object.
        let automation: IUIAutomation = unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("UI Automation is not available: {e}"))?;
        // SAFETY: a plain property of the automation object.
        let walker = unsafe { automation.RawViewWalker() }.map_err(|e| format!("no tree walker: {e}"))?;
        Ok(Uia { automation, walker })
    }

    /// The elements under `root` that `pid` owns, depth first, with their elements (bounded).
    fn walk(&self, root: &IUIAutomationElement, pid: u32) -> Vec<(Node, IUIAutomationElement)> {
        let mut out = Vec::new();
        let mut stack = vec![(0usize, root.clone())];
        let mut visited = 0usize;
        while let Some((depth, e)) = stack.pop() {
            visited += 1;
            if visited > MAX_NODES {
                break;
            }
            // SAFETY: plain property read on a live element.
            let owner = unsafe { e.CurrentProcessId() }.unwrap_or(0);
            if u32::try_from(owner).ok() != Some(pid) {
                // Another process's element and everything under it is never read.
                continue;
            }
            if depth < MAX_DEPTH {
                let mut children = Vec::new();
                // SAFETY: tree walker calls on live elements.
                let mut next = unsafe { self.walker.GetFirstChildElement(&e) }.ok();
                while let Some(child) = next {
                    // SAFETY: as above.
                    next = unsafe { self.walker.GetNextSiblingElement(&child) }.ok();
                    children.push(child);
                    if children.len() >= MAX_CHILDREN {
                        break;
                    }
                }
                for child in children.into_iter().rev() {
                    stack.push((depth + 1, child));
                }
            }
            out.push((node(&e, depth), e));
        }
        out
    }
}

/// The properties the observer reads. Reading them operates nothing. Text is converted from UTF-16 strictly and never
/// cut: a lone surrogate, or a text longer than [`MAX_NAME_CHARS`], leaves the property empty and marks the node
/// damaged, which makes the whole reading an unknown layout (WS4 N3), never a lossy or shortened copy.
fn node(e: &IUIAutomationElement, depth: usize) -> Node {
    let damaged = std::cell::Cell::new(false);
    let text = |r: windows::core::Result<windows::core::BSTR>| -> String {
        match r.map(|b| String::from_utf16(&b)) {
            Ok(Ok(s)) if s.chars().count() <= MAX_NAME_CHARS => s,
            Ok(_) => {
                damaged.set(true);
                String::new()
            }
            Err(_) => String::new(),
        }
    };
    // SAFETY: plain property reads on a live element; an error leaves the value empty.
    unsafe {
        let control_type = e.CurrentControlType().map(|c| c.0).unwrap_or(0);
        let selected = (control_type == observer::LIST_ITEM)
            .then(|| {
                e.GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
                    .and_then(|p| p.CurrentIsSelected())
                    .map(|b| b.as_bool())
                    .ok()
            })
            .flatten();
        Node {
            depth,
            control_type,
            automation_id: text(e.CurrentAutomationId()),
            name: text(e.CurrentName()),
            selected,
            focused: e.CurrentHasKeyboardFocus().map(|b| b.as_bool()).unwrap_or(false),
            damaged: damaged.get(),
        }
    }
}

/// Whether our tile's list item still holds keyboard focus and, where the guard passed by the item's own selection,
/// is still selected, read now from the element itself (H21). Where the guard passed by the prompt's main area
/// ([`observer::Chosen::MainArea`]) the item never said it was selected, so focus is what is read again: a user who
/// went to another tile or field took it along.
fn still_chosen(e: &IUIAutomationElement, chosen: observer::Chosen) -> bool {
    // SAFETY: plain property reads on a live element; an error counts as no.
    unsafe {
        let selected = || {
            e.GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
                .and_then(|p| p.CurrentIsSelected())
                .is_ok_and(|b| b.as_bool())
        };
        e.CurrentHasKeyboardFocus().is_ok_and(|b| b.as_bool()) && (chosen == observer::Chosen::MainArea || selected())
    }
}

fn window_owner(h: HWND) -> u32 {
    let mut pid = 0u32;
    // SAFETY: plain call; a stale handle gives 0.
    unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
    pid
}

fn not_read(why: String) -> RawReading {
    RawReading {
        error: Some(why),
        ..Default::default()
    }
}

/// Reads the prompt in `window`, which must belong to `pid`, and opens "Show more details" once when `open` is set,
/// the location is not shown, and the guard passes.
pub fn observe(session: u32, pid: u32, window: u64, open: bool) -> RawReading {
    // The guard's window is counted from here, so it stays at once after the selection whatever the first walk takes.
    let started = Instant::now();
    let mut own_session = 0u32;
    // SAFETY: plain calls with a valid out pointer.
    let session_ok = unsafe {
        windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
            windows_sys::Win32::System::Threading::GetCurrentProcessId(),
            &mut own_session,
        )
    } != 0
        && own_session == session;
    if !session_ok {
        return not_read(format!("the observer is not in session {session}"));
    }
    let Ok(raw) = isize::try_from(window) else {
        return not_read("the window handle is not valid".into());
    };
    let h = HWND(raw as *mut core::ffi::c_void);
    // SAFETY: plain call; a stale handle gives a null window.
    let root = unsafe { GetAncestor(h, GA_ROOT) };
    if window == 0 || window_owner(h) != pid || window_owner(root) != pid {
        return not_read(format!("window {window:#x} does not belong to process {pid}"));
    }
    let uia = match Uia::new() {
        Ok(u) => u,
        Err(e) => return not_read(e),
    };
    // SAFETY: a window handle; UI Automation checks it.
    let element = match unsafe { uia.automation.ElementFromHandle(root) } {
        Ok(e) => e,
        Err(e) => return not_read(format!("the window could not be read: {e}")),
    };
    let first = uia.walk(&element, pid);
    let mut reading = reading_of(&first);
    if !open || !reading.read || observer::shows_location(&reading) {
        return reading;
    }
    // The guard, read from the prompt itself right before the one action (H21): fresh walks, not the first one, until
    // it passes or its window ends (lab 0.1.29: the prompt may settle after the observer starts). Reads only.
    let plain =
        |walked: &Vec<(Node, IUIAutomationElement)>| -> Vec<Node> { walked.iter().map(|(n, _)| n.clone()).collect() };
    let settled = observer::settle(
        || uia.walk(&element, pid),
        |walked| observer::guard_check(&plain(walked)),
        || started.elapsed() >= observer::GUARD_SETTLE,
        || std::thread::sleep(observer::GUARD_POLL),
    );
    let after = format!(
        "{} reading(s) of the guard, {} ms after the observer started",
        settled.readings,
        started.elapsed().as_millis()
    );
    if let Err(why) = settled.passed {
        reading.not_opened = Some(format!("{why}; {after}"));
        return reading;
    }
    let fresh = settled.reading;
    let nodes = plain(&fresh);
    // How that reading showed our tile as chosen (the same check, on the same reading).
    let Ok(chosen) = observer::may_open(&nodes) else {
        reading.not_opened = Some(format!("the guard did not pass; {after}"));
        return reading;
    };
    let after = match chosen {
        observer::Chosen::Selected => format!("{after}; our tile selected in the list"),
        observer::Chosen::MainArea => format!("{after}; our tile shown in the main area, no tile selected in the list"),
    };
    let Some((_, link)) = fresh
        .iter()
        .find(|(n, _)| n.automation_id == observer::DETAILS_LINK_ID && n.control_type == observer::HYPERLINK)
    else {
        reading.not_opened = Some("no details link".into());
        return reading;
    };
    let Some((_, item)) = observer::our_item(&nodes).and_then(|i| fresh.get(i)) else {
        reading.not_opened = Some("our tile is not in the credentials list".into());
        return reading;
    };
    // SAFETY: the invoke pattern of the prompt's own details link, found by automation ID and control type.
    let Ok(invoke) = (unsafe { link.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId) }) else {
        reading.not_opened = Some("the details link cannot be invoked".into());
        return reading;
    };
    // The guard's properties of our tile's own element once more, directly before the Invoke: nothing else lies
    // between them and the action (WS5b review B7). A user who moved on meanwhile keeps their focus.
    if !still_chosen(item, chosen) {
        reading.not_opened = Some("our tile lost the selection or keyboard focus".into());
        return reading;
    }
    // SAFETY: the pattern was taken from the prompt's own details link just above.
    let invoked = unsafe { invoke.Invoke() };
    if let Err(e) = invoked {
        reading.not_opened = Some(format!("the details link could not be invoked: {e}"));
        return reading;
    }
    // Read again until the revealed lines appear (no second action, whatever happens).
    let deadline = Instant::now() + DETAILS_WAIT;
    loop {
        std::thread::sleep(DETAILS_POLL);
        let mut again = reading_of(&uia.walk(&element, pid));
        again.details_opened = true;
        again.guard_passed = Some(after.clone());
        if !again.details.is_empty() || Instant::now() >= deadline {
            return again;
        }
    }
}

fn reading_of(nodes: &[(Node, IUIAutomationElement)]) -> RawReading {
    let plain: Vec<Node> = nodes.iter().map(|(n, _)| n.clone()).collect();
    match observer::extract(&plain) {
        Some((blocks, details)) => RawReading {
            read: true,
            anchor: true,
            blocks,
            details,
            damaged: plain.iter().any(|n| n.damaged),
            ..Default::default()
        },
        None => RawReading {
            read: !plain.is_empty(),
            error: plain.is_empty().then(|| "no element of the prompt was read".into()),
            ..Default::default()
        },
    }
}
