//! Sample answers for looking at the windows without a broker (`cargo build --features preview`, then
//! `itkj-jit-ui preview <scene>`). Only in builds with the `preview` feature, which is off by default and never
//! part of a release: in such a build no call reaches the broker's pipe, every answer comes from here.

use kajigger_jit_common::ui::UiOp;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// A time `minutes` from now, as the broker writes times.
fn at(minutes: i64) -> String {
    (OffsetDateTime::now_utc() + Duration::minutes(minutes))
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// Request IDs of the sample requests, by scene name.
pub const READY: &str = "0a11-0001";
pub const RUNNING: &str = "0a11-0002";
pub const WAITING: &str = "0a11-0003";
pub const DENIED: &str = "0a11-0004";
pub const UNVERIFIED: &str = "0a11-0005";
/// A file name with a right-to-left override in it (U+202E), which would draw `Invoice<RLO>fdp.exe` as
/// `Invoiceexe.pdf` if it were applied.
pub const OVERRIDE: &str = "0a11-0006";

fn requests() -> Value {
    json!([
        {
            "request_id": READY, "kind": "app", "display_name": "Contoso Setup",
            "path": "C:\\Users\\Public\\Downloads\\ContosoSetup.exe", "state": "approved",
            "created_at": at(-6), "expires_at": at(54), "approval_expires_at": at(9),
            "correlation_id": "c1", "route": "managed_launch", "next_action": "run_now", "decision": "redeemable",
            "server_request_id": 4182
        },
        {
            "request_id": RUNNING, "kind": "app", "display_name": "Visual Studio Installer",
            "path": "C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\setup.exe", "state": "active",
            "created_at": at(-14), "deadline": at(47), "lease_id": "l2", "lease_state": "active",
            "correlation_id": "c2", "route": "managed_launch", "next_action": "end_access", "workload": "running",
            "server_request_id": 4179
        },
        {
            "request_id": WAITING, "kind": "task", "display_name": "Clear the print queue",
            "state": "awaiting_approval", "created_at": at(-2), "expires_at": at(58),
            "correlation_id": "c3", "route": "fixed_task", "next_action": "wait", "server_request_id": 4183
        },
        {
            "request_id": DENIED, "kind": "app", "display_name": "Free PDF Tools",
            "path": "C:\\Users\\Public\\Downloads\\pdftools.exe", "state": "denied",
            "user_message": "Please use the PDF editor from the company portal instead.",
            "created_at": at(-95), "correlation_id": "c4", "route": "managed_launch", "server_request_id": 4160
        },
        {
            "request_id": UNVERIFIED, "kind": "app", "display_name": "Printer driver update",
            "state": "closure_unverified", "lease_state": "closure_unverified", "lease_id": "l5",
            "created_at": at(-180), "correlation_id": "c5", "route": "managed_launch", "next_action": "contact_it",
            "server_request_id": 4141
        },
        {
            "request_id": OVERRIDE, "kind": "app", "display_name": "Invoice\u{202E}fdp.exe",
            "path": "C:\\Users\\Public\\Downloads\\Invoice\u{202E}fdp.exe", "state": "awaiting_approval",
            "created_at": at(-1), "expires_at": at(59), "correlation_id": "c6", "route": "managed_launch",
            "next_action": "wait", "server_request_id": 4184
        }
    ])
}

fn items() -> Value {
    let choice = |name: &str, label: &str, choices: &[&str]| json!({"name": name, "label": label, "choices": choices});
    json!([
        {"item_id": "i1", "kind": "task", "title": "Clear the print queue", "category": "tasks", "route": "fixed_task",
         "description": "Stops the print spooler, removes stuck print jobs and starts it again."},
        {"item_id": "i2", "kind": "task", "title": "Flush the DNS cache", "category": "diagnostics",
         "route": "fixed_task", "description": "Clears name lookups this computer remembers."},
        {"item_id": "i3", "kind": "app", "title": "Install a printer", "category": "settings", "route": "managed_launch",
         "description": "Adds one of the office printers with its driver.",
         "params": [choice("printer", "Printer", &["Front desk", "Second floor", "Warehouse"])]},
        {"item_id": "i4", "kind": "app", "title": "Update Contoso CRM", "category": "software",
         "route": "managed_launch", "needs_approval": true,
         "description": "Installs the latest approved version of the CRM client.",
         "params": [choice("channel", "Channel", &["Current", "Preview"])]},
        {"item_id": "i5", "kind": "app", "title": "Device Manager", "category": "applications",
         "route": "managed_launch", "description": "Opens Device Manager with administrator access."}
    ])
}

fn techmode() -> Value {
    json!({
        "state": "active", "technician": "Sam Rivera", "deadline": at(38), "request_id": "0a11-0009",
        "lease_id": "l9", "items": items()
    })
}

/// The answer the broker would give to `op`, with the request's `id`.
pub fn answer(id: u64, op: &UiOp) -> Value {
    let mut v = json!({"id": id, "ok": true});
    match op {
        UiOp::Hello { .. } => {
            v["broker_version"] = json!(kajigger_jit_common::JIT_VERSION);
            v["online"] = json!(true);
            v["user"] = json!({"sid": "S-1-5-21-0-0-0-1001", "name": "Alex"});
            v["branding"] = json!({"company_name": "Example Co.", "support_phone": "555-0100"});
            v["features"] = json!({
                "request": true, "catalog": true, "techmode": true, "techmode_hotkey": "Ctrl+Alt+Shift+F12",
                "reason_required": false, "native_uac": false
            });
        }
        UiOp::ListRequests => v["requests"] = requests(),
        UiOp::Catalog => v["items"] = items(),
        UiOp::TechmodeStatus => v["techmode"] = techmode(),
        UiOp::WaitEvents { .. } => {
            // Nothing ever happens: wait as a quiet broker would.
            std::thread::sleep(std::time::Duration::from_secs(25));
            v["events"] = json!([]);
        }
        _ => {}
    }
    v
}
