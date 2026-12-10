//! Lab tool for the native UAC prototype gates (research only).
//!
//! ```text
//! native-uac-proto serve                       stub broker: elevation pipe and lab control pipe (run as SYSTEM)
//! native-uac-proto observe --hwnd H --pid P --out F [--linger MS] [--open-details]
//!                                              the observer (started by the broker on the secure desktop)
//! native-uac-proto spawn-lab                   (SYSTEM, session 0) starts lab-agent on the console's secure desktop
//! native-uac-proto lab-agent                   the lab hand on the secure desktop (lab only)
//! native-uac-proto user-agent                  the requester in the signed-in user's session (lab only)
//! native-uac-proto call <elev|ctl|lab|user> <json>
//!                                              one request on a pipe, prints the reply
//! native-uac-proto probe-credui [--secure]     a generic Windows credential dialog (not UAC); reports any credential
//! native-uac-proto probe-release <attempt> <nonce>
//!                                              asks the broker to release an attempt from this process
//! native-uac-proto probe-load [--wait MS]      instantiates the provider in this process and submits its tile
//! native-uac-proto verify-file <path>          Authenticode signer of a file
//! native-uac-proto self                        what this process looks like
//! ```

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}

#[cfg(windows)]
mod accounts;
#[cfg(windows)]
mod broker;
#[cfg(windows)]
mod lab;
#[cfg(windows)]
mod lsa;
#[cfg(windows)]
mod observe;
#[cfg(windows)]
mod pipesrv;
#[cfg(windows)]
mod spawn;
#[cfg(windows)]
mod uia;
#[cfg(windows)]
mod user;

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::time::Duration;

    use itkj_native_uac_proto::proto::{self, CTL_PIPE, LAB_PIPE, PIPE_NAME, USER_PIPE};
    use itkj_native_uac_proto::{facts, log, verify, wipe, CLSID};
    use serde_json::{json, Value};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Graphics::Gdi::HBITMAP;
    use windows::Win32::Security::Credentials::{
        CredUIPromptForWindowsCredentialsW, CREDUIWIN_ENUMERATE_ADMINS, CREDUIWIN_FLAGS, CREDUIWIN_SECURE_PROMPT,
        CREDUI_INFOW,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
        COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows::Win32::UI::Shell::{
        ICredentialProvider, CPSI_NONE, CPUS_CREDUI, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
    };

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
            Some("serve") => crate::broker::serve(),
            Some("observe") => crate::observe::run(
                val("--hwnd").and_then(|v| v.parse().ok()).unwrap_or(0),
                val("--pid").and_then(|v| v.parse().ok()).unwrap_or(0),
                &val("--out").unwrap_or_default(),
                val("--linger").and_then(|v| v.parse().ok()).unwrap_or(0),
                flag("--open-details"),
            ),
            Some("spawn-lab") => spawn_lab(),
            Some("lab-agent") => crate::lab::agent(),
            Some("user-agent") => crate::user::agent(),
            Some("call") if args.len() >= 3 => {
                let pipe = match args[1].as_str() {
                    "elev" => PIPE_NAME,
                    "ctl" => CTL_PIPE,
                    "lab" => LAB_PIPE,
                    "user" => USER_PIPE,
                    _ => {
                        eprintln!("pipe must be elev, ctl, lab or user");
                        std::process::exit(2);
                    }
                };
                let req: Value = serde_json::from_str(&args[2..].join(" ")).unwrap_or(Value::Null);
                let r = proto::call(pipe, &req).unwrap_or_else(|e| json!({ "ok": false, "error": e }));
                // Plain JSON only, for scripts.
                println!("{r}");
                return;
            }
            Some("probe-credui") => probe_credui(flag("--secure")),
            Some("probe-release") if args.len() >= 3 => probe_release(&args[1], &args[2]),
            Some("probe-load") => probe_load(val("--wait").and_then(|v| v.parse().ok()).unwrap_or(4000)),
            Some("verify-file") if args.len() == 2 => {
                json!({ "file": args[1], "signature": format!("{:?}", verify::signer_of(&args[1])) })
            }
            Some("self") => facts::this_process(),
            _ => {
                eprintln!("usage: see the comment at the top of src/bin/native-uac-proto/main.rs");
                std::process::exit(2);
            }
        };
        let text = serde_json::to_string_pretty(&json!({ "t": log::now(), "command": args, "result": result })).unwrap_or_default();
        println!("{text}");
        if let Some(path) = out {
            let _ = std::fs::write(path, text);
        }
    }

    fn com() {
        // SAFETY: initializes COM for this thread once, at the start of a command.
        let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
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

    /// A generic credential dialog. If any tile returns a credential, the buffer is reported by size and wiped.
    fn probe_credui(secure: bool) -> Value {
        com();
        let caption = windows::core::HSTRING::from("ITKJ probe (not UAC)");
        let message = windows::core::HSTRING::from("A generic Windows credential dialog opened by native-uac-proto probe-credui.");
        let info = CREDUI_INFOW {
            cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
            pszMessageText: PCWSTR(message.as_ptr()),
            pszCaptionText: PCWSTR(caption.as_ptr()),
            hbmBanner: HBITMAP::default(),
            ..Default::default()
        };
        let mut flags = CREDUIWIN_ENUMERATE_ADMINS.0;
        if secure {
            flags |= CREDUIWIN_SECURE_PROMPT.0;
        }
        let mut package = 0u32;
        let mut out: *mut c_void = std::ptr::null_mut();
        let mut out_len = 0u32;
        // SAFETY: valid structures and out pointers.
        let r = unsafe {
            CredUIPromptForWindowsCredentialsW(Some(&info), 0, &mut package, None, 0, &mut out, &mut out_len, None, CREDUIWIN_FLAGS(flags))
        };
        let returned = out_len;
        if !out.is_null() {
            // Never read: wiped and freed.
            // SAFETY: the buffer CredUI allocated, `out_len` bytes long.
            unsafe {
                std::ptr::write_bytes(out as *mut u8, 0, out_len as usize);
                CoTaskMemFree(Some(out));
            }
        }
        json!({ "flags": format!("0x{flags:x}"), "result": r, "credential_bytes_returned": returned, "delivered": returned > 0, "caller": facts::this_process() })
    }

    fn probe_release(attempt: &str, nonce: &str) -> Value {
        let r = proto::call(PIPE_NAME, &json!({ "event": "release", "attempt": attempt, "nonce": nonce, "probe": true }));
        let summary = match r {
            Ok(mut v) => {
                let delivered = v["ok"] == true;
                if let Some(Value::String(p)) = v.get_mut("password") {
                    wipe(p);
                }
                json!({ "delivered": delivered, "ok": v["ok"], "reason": v["reason"] })
            }
            Err(e) => json!({ "delivered": false, "error": e }),
        };
        json!({ "answer": summary, "caller": facts::this_process() })
    }

    fn probe_load(wait_ms: u64) -> Value {
        com();
        // SAFETY: COM was initialized; the provider is the registered in-process server.
        let p: ICredentialProvider = match unsafe { CoCreateInstance(&CLSID, None, CLSCTX_INPROC_SERVER) } {
            Ok(p) => p,
            Err(e) => return json!({ "error": format!("CoCreateInstance: {e}"), "caller": facts::this_process() }),
        };
        // SAFETY: plain COM calls on the provider created above.
        let r = (|| -> windows::core::Result<Value> {
            unsafe {
                p.SetUsageScenario(CPUS_CREDUI, 0)?;
                let (mut count, mut def, mut auto) = (0u32, 0u32, windows::core::BOOL(0));
                p.GetCredentialCount(&mut count, &mut def, &mut auto)?;
                let c = p.GetCredentialAt(0)?;
                let _ = c.SetSelected();
                // The tile's worker says hello to the broker meanwhile.
                std::thread::sleep(Duration::from_millis(wait_ms));
                let mut out = Vec::new();
                for _ in 0..2 {
                    let mut resp = CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE::default();
                    let mut cs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
                    let mut text = PWSTR::null();
                    let mut icon = CPSI_NONE;
                    c.GetSerialization(&mut resp, &mut cs, &mut text, &mut icon)?;
                    let status = facts::pcwstr(PCWSTR(text.0));
                    if !text.is_null() {
                        CoTaskMemFree(Some(text.0 as *const c_void));
                    }
                    let bytes = cs.cbSerialization;
                    if !cs.rgbSerialization.is_null() {
                        std::ptr::write_bytes(cs.rgbSerialization, 0, bytes as usize);
                        CoTaskMemFree(Some(cs.rgbSerialization as *const c_void));
                    }
                    out.push(json!({ "response": resp.0, "serialization_bytes": bytes, "delivered": bytes > 0, "status_text": status }));
                    std::thread::sleep(Duration::from_millis(1500));
                }
                Ok(json!({ "credential_count": count, "submits": out }))
            }
        })();
        json!({ "provider": log::outcome(&r.map_err(|e| e.to_string())), "caller": facts::this_process() })
    }
}
