//! Product-neutral lab observer for the native UAC *product* tests (research/harness only).
//!
//! This binary carries only the lab hand (secure-desktop screenshots and input) and the requester
//! agent (launches elevation requests, reads windows) reused from the prototype's lab plumbing. It
//! contains no credential provider, no broker, and no temporary-account code, and it registers and
//! activates no JIT component. Its purpose is to drive and observe the real JIT product on the
//! throwaway product-lab VM, exactly as the prototype's lab/user agents drove the prototype.
//!
//! The lab and user modules are shared verbatim with the prototype bin (via `#[path]`), so the
//! observer behaves identically; only the JIT dispatch paths (`serve`, `probe-*`) are absent.
//!
//! ```text
//! lab-observer spawn-lab        (SYSTEM, session 0) start the lab hand on the console's secure desktop
//! lab-observer lab-agent        the lab hand on the secure desktop (lab only)
//! lab-observer user-agent       the requester in the signed-in user's session (lab only)
//! lab-observer observe --hwnd H --pid P --out F [--linger MS] [--open-details]
//! lab-observer call <lab|user> <json>   one request on a pipe, prints the reply
//! lab-observer verify-file <path>       Authenticode signer of a file
//! lab-observer self                     what this process looks like
//! ```

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}

#[cfg(windows)]
#[path = "../native-uac-proto/lab.rs"]
mod lab;
#[cfg(windows)]
#[path = "../native-uac-proto/observe.rs"]
mod observe;
#[cfg(windows)]
#[path = "../native-uac-proto/pipesrv.rs"]
mod pipesrv;
#[cfg(windows)]
#[path = "../native-uac-proto/spawn.rs"]
mod spawn;
#[cfg(windows)]
#[path = "../native-uac-proto/uia.rs"]
mod uia;
#[cfg(windows)]
#[path = "../native-uac-proto/user.rs"]
mod user;

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use itkj_native_uac_proto::proto::{self, LAB_PIPE, USER_PIPE};
    use itkj_native_uac_proto::{facts, log, verify};
    use serde_json::{json, Value};
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;

    pub fn main() {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        let out = match args.iter().position(|a| a == "--out") {
            Some(i) if i + 1 < args.len() && args.first().map(String::as_str) != Some("observe") => {
                let v = args.remove(i + 1);
                args.remove(i);
                Some(v)
            }
            _ => None,
        };
        let val = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
        let flag = |name: &str| args.iter().any(|a| a == name);
        let result = match args.first().map(String::as_str) {
            Some("spawn-lab") => spawn_lab(),
            Some("lab-agent") => crate::lab::agent(),
            Some("user-agent") => crate::user::agent(),
            Some("observe") => crate::observe::run(
                val("--hwnd").and_then(|v| v.parse().ok()).unwrap_or(0),
                val("--pid").and_then(|v| v.parse().ok()).unwrap_or(0),
                &val("--out").unwrap_or_default(),
                val("--linger").and_then(|v| v.parse().ok()).unwrap_or(0),
                flag("--open-details"),
            ),
            Some("call") if args.len() >= 3 => {
                let pipe = match args[1].as_str() {
                    "lab" => LAB_PIPE,
                    "user" => USER_PIPE,
                    _ => {
                        eprintln!("pipe must be lab or user");
                        std::process::exit(2);
                    }
                };
                let req: Value = serde_json::from_str(&args[2..].join(" ")).unwrap_or(Value::Null);
                let r = proto::call(pipe, &req).unwrap_or_else(|e| json!({ "ok": false, "error": e }));
                // Plain JSON only, for scripts.
                println!("{r}");
                return;
            }
            Some("verify-file") if args.len() == 2 => {
                json!({ "file": args[1], "signature": format!("{:?}", verify::signer_of(&args[1])) })
            }
            Some("self") => facts::this_process(),
            _ => {
                eprintln!("usage: see the comment at the top of src/bin/lab-observer/main.rs");
                std::process::exit(2);
            }
        };
        let text = serde_json::to_string_pretty(&json!({ "t": log::now(), "command": args, "result": result })).unwrap_or_default();
        println!("{text}");
        if let Some(path) = out {
            let _ = std::fs::write(path, text);
        }
    }

    fn spawn_lab() -> Value {
        // SAFETY: no arguments.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
        match crate::spawn::as_system(console, r"WinSta0\Winlogon", &format!("\"{exe}\" lab-agent")) {
            Ok(c) => json!({ "started": true, "pid": c.pid, "session": console }),
            Err(e) => json!({ "started": false, "error": e }),
        }
    }
}
