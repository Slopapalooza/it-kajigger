//! UI Automation, read only: element properties and a tree walk. Used by the observer (which never operates a
//! control, U4) and by the lab hand (which finds what to click, like a user's eyes).

use serde_json::{json, Value};
use windows::core::{Interface, BSTR};
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_BSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern, IUIAutomationSelectionItemPattern,
    IUIAutomationTreeWalker, IUIAutomationValuePattern, UIA_FullDescriptionPropertyId, UIA_InvokePatternId,
    UIA_SelectionItemPatternId, UIA_ValuePatternId,
};

pub struct Uia {
    pub a: IUIAutomation,
    walker: IUIAutomationTreeWalker,
}

pub struct Node {
    pub depth: usize,
    #[allow(dead_code)]
    pub el: IUIAutomationElement,
    pub props: Value,
}

fn s(r: windows::core::Result<BSTR>) -> String {
    r.map(|b| b.to_string()).unwrap_or_default()
}

impl Uia {
    pub fn new() -> Result<Uia, String> {
        // SAFETY: initializes COM for this thread (multithreaded apartment).
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // SAFETY: standard UI Automation client object.
        let a: IUIAutomation = unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }.map_err(|e| format!("CUIAutomation: {e}"))?;
        // SAFETY: plain property of the automation object.
        let walker = unsafe { a.RawViewWalker() }.map_err(|e| format!("RawViewWalker: {e}"))?;
        Ok(Uia { a, walker })
    }

    pub fn from_hwnd(&self, hwnd: isize) -> Result<IUIAutomationElement, String> {
        // SAFETY: a window handle; UI Automation checks it.
        unsafe { self.a.ElementFromHandle(HWND(hwnd as *mut _)) }.map_err(|e| format!("ElementFromHandle: {e}"))
    }

    pub fn focused(&self) -> Result<IUIAutomationElement, String> {
        // SAFETY: plain call.
        unsafe { self.a.GetFocusedElement() }.map_err(|e| format!("GetFocusedElement: {e}"))
    }

    /// Every property the prototype reads. Reading a property never operates a control.
    pub fn props(&self, e: &IUIAutomationElement) -> Value {
        // SAFETY: plain property reads on a live element; errors become empty values.
        unsafe {
            let r = e.CurrentBoundingRectangle().unwrap_or_default();
            let value = e
                .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                .ok()
                .and_then(|p| p.CurrentValue().ok())
                .map(|b| b.to_string());
            let full = e.GetCurrentPropertyValue(UIA_FullDescriptionPropertyId).ok().and_then(|mut v: VARIANT| {
                let t = (v.Anonymous.Anonymous.vt == VT_BSTR).then(|| v.Anonymous.Anonymous.Anonymous.bstrVal.to_string());
                let _ = VariantClear(&mut v);
                t.filter(|t| !t.is_empty())
            });
            json!({
                "name": s(e.CurrentName()),
                "automation_id": s(e.CurrentAutomationId()),
                "class": s(e.CurrentClassName()),
                "control_type": e.CurrentControlType().map(|c| c.0).unwrap_or(0),
                "localized_type": s(e.CurrentLocalizedControlType()),
                "framework": s(e.CurrentFrameworkId()),
                "help": s(e.CurrentHelpText()),
                "full_description": full,
                "value": value,
                "offscreen": e.CurrentIsOffscreen().map(|b| b.as_bool()).unwrap_or(false),
                "enabled": e.CurrentIsEnabled().map(|b| b.as_bool()).unwrap_or(false),
                "password": e.CurrentIsPassword().map(|b| b.as_bool()).unwrap_or(false),
                "focused": e.CurrentHasKeyboardFocus().map(|b| b.as_bool()).unwrap_or(false),
                "pid": e.CurrentProcessId().unwrap_or(0),
                "hwnd": e.CurrentNativeWindowHandle().map(|h| h.0 as isize).unwrap_or(0),
                "rect": [r.left, r.top, r.right, r.bottom],
            })
        }
    }

    /// Depth-first walk of the raw view under `root` (bounded).
    pub fn walk(&self, root: &IUIAutomationElement, max_depth: usize, max_nodes: usize) -> Vec<Node> {
        let mut out = Vec::new();
        let mut stack = vec![(0usize, root.clone())];
        while let Some((d, e)) = stack.pop() {
            if out.len() >= max_nodes {
                break;
            }
            let props = self.props(&e);
            if d < max_depth {
                let mut kids = Vec::new();
                // SAFETY: tree walker calls on live elements.
                let mut c = unsafe { self.walker.GetFirstChildElement(&e) }.ok();
                while let Some(k) = c {
                    // SAFETY: as above.
                    c = unsafe { self.walker.GetNextSiblingElement(&k) }.ok();
                    kids.push(k);
                    if kids.len() > 200 {
                        break;
                    }
                }
                for k in kids.into_iter().rev() {
                    stack.push((d + 1, k));
                }
            }
            out.push(Node { depth: d, el: e, props });
        }
        out
    }

    pub fn walk_json(&self, root: &IUIAutomationElement) -> Vec<Value> {
        self.walk(root, 40, 1500)
            .into_iter()
            .map(|n| {
                let mut p = n.props;
                p["depth"] = n.depth.into();
                p
            })
            .collect()
    }
}

/// Operates an element through its automation pattern ("select" or "invoke"). Only the lab's requester uses this, on
/// dialogs it opened itself (P2 attacker probes); the observer never does.
pub fn act(e: &IUIAutomationElement, action: &str) -> Result<(), String> {
    // SAFETY: plain COM calls on a live element.
    unsafe {
        match action {
            "select" => e
                .GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
                .and_then(|p| p.Select())
                .map_err(|x| format!("select: {x}")),
            _ => e
                .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                .and_then(|p| p.Invoke())
                .map_err(|x| format!("invoke: {x}")),
        }
    }
}

/// Keeps `Interface` in scope for callers that cast elements.
pub fn _cast<T: Interface>(e: &IUIAutomationElement) -> Option<T> {
    e.cast().ok()
}
