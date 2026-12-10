//! The observer (P3): a short-lived LocalSystem process on the prompt's desktop that reads the one window the tile
//! reported, after checking that the window belongs to the verified consent.exe. It reads properties through UI
//! Automation and never clicks, focuses or types (U4). The one exception, behind `--open-details` (plan Q1): once our
//! tile is selected it invokes "Show more details" and records what that changed. Its output is untrusted text.

use std::io::Read;

use itkj_native_uac_proto::{facts, log, verify};
use serde_json::{json, Value};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{GetAncestor, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId, GA_ROOT};

use crate::uia::Uia;

fn class_and_title(h: HWND) -> (String, String) {
    let mut c = [0u16; 256];
    let mut t = [0u16; 512];
    // SAFETY: valid buffers.
    let (nc, nt) = unsafe { (GetClassNameW(h, &mut c), GetWindowTextW(h, &mut t)) };
    (String::from_utf16_lossy(&c[..nc.max(0) as usize]), String::from_utf16_lossy(&t[..nt.max(0) as usize]))
}

pub fn run(hwnd: isize, pid: u32, out: &str, linger_ms: u64, open_details: bool) -> Value {
    let t0 = log::now_ms();
    let h = HWND(hwnd as *mut _);
    let mut wpid = 0u32;
    // SAFETY: plain call; a stale handle yields 0.
    unsafe { GetWindowThreadProcessId(h, Some(&mut wpid)) };
    // SAFETY: as above.
    let root = unsafe { GetAncestor(h, GA_ROOT) };
    let mut rpid = 0u32;
    // SAFETY: as above.
    unsafe { GetWindowThreadProcessId(root, Some(&mut rpid)) };
    let me = facts::this_process();
    let result = if wpid != pid || rpid != pid {
        json!({ "ok": false, "reason": format!("window {hwnd:#x} belongs to process {wpid} (root {rpid}), not {pid}"), "observer": me })
    } else {
        match Uia::new().and_then(|u| u.from_hwnd(root.0 as isize).map(|e| (u, e))) {
            Ok((u, e)) => {
                // Only elements UI Automation attributes to the verified process count.
                let read = |u: &Uia| -> Vec<Value> {
                    u.walk_json(&e).into_iter().filter(|n| n["pid"].as_u64() == Some(pid as u64)).collect()
                };
                let mut own = read(&u);
                let mut fields = extract(&own);
                let first = fields.clone();
                // Plan Q1 (lab switch): once our tile is selected the observer may open "Show more details" to read the
                // program's location. It operates no other control. What that changes on screen is recorded.
                let mut details = Value::Null;
                if open_details && fields["path"].is_null() {
                    details = open_details_link(&u, &e, pid, &own);
                    if details["invoked"] == true {
                        own = read(&u);
                        fields = extract(&own);
                    }
                }
                let (class, title) = class_and_title(root);
                json!({
                    "ok": true,
                    "ms": log::now_ms() - t0,
                    "window": { "reported": hwnd, "root": root.0 as isize, "class": class, "title": title },
                    "fields": fields,
                    "fields_before_details": if details.is_null() { Value::Null } else { first },
                    "opened_details": details,
                    "nodes": own,
                    "observer": me,
                })
            }
            Err(e) => json!({ "ok": false, "reason": e, "observer": me }),
        }
    };
    let _ = std::fs::write(out, serde_json::to_string(&result).unwrap_or_default());
    if linger_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(linger_ms));
    }
    result
}

/// Whether our tile is the selected choice: its title shows in the main area, above "More choices".
fn ours_selected(nodes: &[Value]) -> bool {
    let more = nodes.iter().position(|n| n["automation_id"] == "ChooseAnotherOption").unwrap_or(nodes.len());
    nodes[..more].iter().any(|n| n["name"] == "Request access from IT")
}

fn brief(v: &Value) -> Value {
    json!({ "automation_id": v["automation_id"], "name": v["name"], "class": v["class"], "control_type": v["control_type"], "rect": v["rect"] })
}

/// Invokes the "Show more details" link through UI Automation (no input, no focus call) and records focus, the
/// selected choice and the window's rectangle before and after.
fn open_details_link(u: &Uia, root: &windows::Win32::UI::Accessibility::IUIAutomationElement, pid: u32, own: &[Value]) -> Value {
    let focus = || u.focused().map(|f| brief(&u.props(&f))).unwrap_or(Value::Null);
    let before = json!({ "focus": focus(), "ours_selected": ours_selected(own), "rect": u.props(root)["rect"] });
    let Some(link) = u
        .walk(root, 40, 1500)
        .into_iter()
        .find(|n| n.props["automation_id"] == "ShowHideDetails" && n.props["pid"].as_u64() == Some(pid as u64))
    else {
        return json!({ "invoked": false, "reason": "no ShowHideDetails element", "before": before });
    };
    let t0 = log::now_ms();
    let r = crate::uia::act(&link.el, "invoke");
    std::thread::sleep(std::time::Duration::from_millis(600));
    let nodes: Vec<Value> = u.walk_json(root).into_iter().filter(|n| n["pid"].as_u64() == Some(pid as u64)).collect();
    let after = json!({ "focus": focus(), "ours_selected": ours_selected(&nodes), "rect": u.props(root)["rect"] });
    json!({
        "invoked": r.is_ok(),
        "error": r.err(),
        "t": t0,
        "before": before,
        "after": after,
        "focus_moved": before["focus"] != after["focus"],
        "selection_changed": before["ours_selected"] != after["ours_selected"],
        "window_moved_or_resized": before["rect"] != after["rect"],
    })
}

/// The prompt's fields from the element list. The dialog gives automation IDs to its controls (`ShowHideDetails`,
/// `ChooseAnotherOption`, `OkButton`, `CancelButton`, credential fields) and to the lines "Show more details" reveals
/// (`ExpandedTextLine`, placed above the link), but not to the text blocks that carry the program name, publisher and
/// origin. So those are found by position: the text blocks that are siblings before the link, other than expanded
/// lines, are in order the question, the program name, the publisher line and the origin line. Labeled lines
/// ("Publisher: X") are split at the first colon; the label is kept so the broker never relies on English text. Every
/// field says how it was found.
pub fn extract(nodes: &[Value]) -> Value {
    let Some(link) = nodes.iter().position(|n| n["automation_id"] == "ShowHideDetails") else {
        return json!({ "anchor": null });
    };
    let depth = nodes[link]["depth"].as_u64().unwrap_or(0);
    let text = |n: &Value| n["name"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let siblings = |range: Box<dyn Iterator<Item = usize>>| -> Vec<(usize, String)> {
        let mut v = Vec::new();
        for i in range {
            let d = nodes[i]["depth"].as_u64().unwrap_or(0);
            if d < depth {
                break;
            }
            if d == depth && nodes[i]["control_type"].as_i64() == Some(50020) && nodes[i]["automation_id"] != "ExpandedTextLine" {
                if let Some(t) = text(&nodes[i]) {
                    v.push((i, t));
                }
            }
        }
        v
    };
    let mut before = siblings(Box::new((0..link).rev()));
    before.reverse();
    let split = |t: &str| -> (Option<String>, String) {
        match t.find([':', '\u{ff1a}']) {
            Some(i) if !t[..i].contains('\\') && i < 40 => {
                let c = t[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                (Some(t[..i].trim().to_string()), t[i + c..].trim().to_string())
            }
            _ => (None, t.to_string()),
        }
    };
    let field = |slot: usize, labeled: bool| -> Value {
        match before.get(slot) {
            Some((i, t)) => {
                let (label, value) = if labeled { split(t) } else { (None, t.clone()) };
                json!({ "value": value, "label": label, "found_by": format!("text block {} of {} before ShowHideDetails", slot + 1, before.len()), "offscreen": nodes[*i]["offscreen"] })
            }
            None => Value::Null,
        }
    };
    // With details open, each revealed line is a text block with automation ID `ExpandedTextLine`.
    let details: Vec<Value> = nodes
        .iter()
        .filter(|n| n["automation_id"] == "ExpandedTextLine")
        .filter_map(|n| text(n))
        .map(|t| {
            let (l, v) = split(&t);
            json!({ "label": l, "value": v, "found_by": "automation id ExpandedTextLine" })
        })
        .collect();
    json!({
        "anchor": "ShowHideDetails",
        "texts_before_anchor": before.len(),
        "question": field(0, false),
        "program_name": field(1, false),
        "publisher": field(2, true),
        "origin": field(3, true),
        "details_open": !details.is_empty(),
        "path": path_from(&details),
        "details": details,
    })
}

/// With details open, the program location line holds the command line: a quoted path then arguments, or a bare path.
fn path_from(details: &[Value]) -> Value {
    for d in details {
        let v = d["value"].as_str().unwrap_or("").trim();
        if !v.contains(":\\") {
            continue;
        }
        let path = if let Some(rest) = v.strip_prefix('"') {
            rest.split('"').next().unwrap_or("").to_string()
        } else {
            let lower = v.to_ascii_lowercase();
            let end = [".exe", ".msi", ".msc", ".dll", ".cpl"]
                .iter()
                .filter_map(|x| lower.find(x).map(|i| i + x.len()))
                .min()
                .unwrap_or(v.len());
            v[..end].to_string()
        };
        return json!({ "value": path, "command_line": v, "label": d["label"], "found_by": "first details line holding a drive path" });
    }
    Value::Null
}

/// What the broker can verify itself from an observation: for an observed path, the file's SHA-256 and signer,
/// compared with the publisher the prompt showed. The evidence class follows plan S2.4 (U6).
pub fn evidence(obs: &Value) -> Value {
    let f = &obs["fields"];
    let name = f["program_name"]["value"].as_str();
    let publisher = f["publisher"]["value"].as_str();
    let path = f["path"]["value"].as_str().map(|p| p.trim_matches('"').to_string());
    let mut out = json!({ "name": name, "publisher_shown": publisher, "path_shown": path });
    let class = match path.as_deref() {
        Some(p) => {
            let file = std::fs::File::open(p).and_then(|mut fh| {
                let mut b = Vec::new();
                fh.read_to_end(&mut b).map(|_| b)
            });
            match file {
                Ok(bytes) => {
                    out["sha256"] = sha256(&bytes).into();
                    let signer = verify::signer_of(p);
                    out["signer"] = format!("{signer:?}").into();
                    let consistent = match (&signer, publisher) {
                        (Ok((s, _)), Some(pb)) => s == pb,
                        (Err(_), Some(pb)) => pb.to_ascii_lowercase().contains("unknown"),
                        _ => false,
                    };
                    out["publisher_consistent"] = consistent.into();
                    if consistent { "identified" } else { "displayed" }
                }
                Err(e) => {
                    out["open_error"] = e.to_string().into();
                    if name.is_some() { "displayed" } else { "unidentified" }
                }
            }
        }
        None if name.is_some() && publisher.is_some() => "displayed",
        _ => "unidentified",
    };
    out["class"] = class.into();
    out
}

fn sha256(b: &[u8]) -> String {
    use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
    let mut h = [0u8; 32];
    // SAFETY: the SHA-256 pseudo-handle, valid input and output buffers.
    let _ = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, b, &mut h) };
    h.iter().map(|x| format!("{x:02x}")).collect()
}
