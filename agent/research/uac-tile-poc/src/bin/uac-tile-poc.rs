//! Lab tool for the UAC credential tile proof of concept (research only).
//!
//! ```text
//! uac-tile-poc serve                         stub broker: pipe server that checks who connects (run as SYSTEM)
//! uac-tile-poc elevate <file> [args]         asks Windows to run <file> elevated (triggers a UAC prompt)
//! uac-tile-poc probe-credui [--secure] [--admins]
//!                                            opens a generic Windows credential dialog (not UAC) in this process
//! uac-tile-poc probe-impostor                connects to the pipe and claims to be consent.exe
//! uac-tile-poc probe-load                    instantiates the provider in this process and submits its tile
//! uac-tile-poc verify-file <path>            prints the Authenticode signer of a file
//! uac-tile-poc self                          prints what this process looks like
//! ```
//! Every command also takes `--out <file>` to write its JSON result there (for runs as a scheduled task).

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::io::{Read, Write};
    use std::os::windows::io::FromRawHandle;

    use itkj_uac_tile_poc::proto::{self, MAX_LINE, PIPE_NAME, PIPE_SDDL};
    use itkj_uac_tile_poc::{facts, log, verify, CLSID};
    use serde_json::{json, Value};
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL};
    use windows::Win32::Graphics::Gdi::HBITMAP;
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::Credentials::{
        CredUIPromptForWindowsCredentialsW, CREDUIWIN_ENUMERATE_ADMINS, CREDUIWIN_FLAGS, CREDUIWIN_SECURE_PROMPT,
        CREDUI_INFOW,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
        COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows::Win32::System::Threading::GetProcessId;
    use windows::Win32::UI::Shell::{
        ICredentialProvider, ShellExecuteExW, CPSI_NONE, CPUS_CREDUI, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    pub fn main() {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        let out = match args.iter().position(|a| a == "--out") {
            Some(i) if i + 1 < args.len() => {
                let v = args.remove(i + 1);
                args.remove(i);
                Some(v)
            }
            _ => None,
        };
        let flag = |name: &str| args.iter().any(|a| a == name);
        let result = match args.first().map(String::as_str) {
            Some("serve") => serve(),
            Some("elevate") if args.len() >= 2 => elevate(&args[1], &args[2..].join(" ")),
            Some("probe-credui") => probe_credui(flag("--secure"), flag("--admins")),
            Some("probe-impostor") => probe_impostor(),
            Some("probe-load") => probe_load(),
            Some("verify-file") if args.len() == 2 => {
                json!({ "file": args[1], "signature": log::outcome(&verify::signer_of(&args[1]).map(|(s, how)| json!({"signer": s, "found_in": how}))) })
            }
            Some("self") => facts::this_process(),
            _ => {
                eprintln!("usage: see the comment at the top of src/bin/uac-tile-poc.rs");
                std::process::exit(2);
            }
        };
        let text = serde_json::to_string_pretty(&json!({ "t": log::now(), "command": args, "result": result }))
            .unwrap_or_default();
        println!("{text}");
        if let Some(path) = out {
            let _ = std::fs::write(path, text);
        }
    }

    fn com() {
        // SAFETY: initializes COM for this thread once, at the start of a command.
        let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    }

    /// Sendable raw handle for the per-connection thread.
    struct Pipe(usize);

    fn serve() -> Value {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: a constant SDDL string; the descriptor lives for the whole process.
        if let Err(e) =
            unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(PIPE_SDDL), 1, &mut sd, None) }
        {
            return json!({ "error": format!("security descriptor: {e}") });
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        log::write(
            "server.log",
            "start",
            json!({ "pipe": PIPE_NAME, "sddl": PIPE_SDDL, "server": facts::this_process() }),
        );
        let mut first = true;
        loop {
            let mode = if first {
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            };
            // SAFETY: valid name and security attributes.
            let h = unsafe {
                CreateNamedPipeW(
                    &HSTRING::from(PIPE_NAME),
                    mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    4096,
                    4096,
                    0,
                    Some(&sa),
                )
            };
            if h.is_invalid() {
                let e = windows::core::Error::from_win32();
                log::write(
                    "server.log",
                    "fatal",
                    json!({ "error": format!("CreateNamedPipeW: {e}") }),
                );
                // SAFETY: frees the descriptor allocated above.
                unsafe { LocalFree(Some(HLOCAL(sd.0))) };
                return json!({ "error": format!("CreateNamedPipeW: {e}") });
            }
            first = false;
            // SAFETY: valid pipe handle, synchronous connect.
            let connected = match unsafe { ConnectNamedPipe(h, None) } {
                Ok(()) => true,
                Err(e) => e.code() == ERROR_PIPE_CONNECTED.to_hresult(),
            };
            if !connected {
                // SAFETY: closes the instance created above.
                let _ = unsafe { CloseHandle(h) };
                continue;
            }
            let p = Pipe(h.0 as usize);
            std::thread::spawn(move || handle(p));
        }
    }

    fn handle(p: Pipe) {
        let raw = p.0 as *mut c_void;
        // SAFETY: the connected server end of the pipe; the File owns and closes it.
        let mut f = unsafe { std::fs::File::from_raw_handle(raw) };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.contains(&b'\n') && buf.len() <= MAX_LINE {
            match f.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let msg: Value = serde_json::from_str(text.lines().next().unwrap_or("")).unwrap_or(Value::Null);
        let (trusted, reasons, facts) = verify::check_client(HANDLE(raw));
        let verdict = if trusted { "trusted" } else { "refused" };
        let reply = json!({ "verdict": verdict, "reasons": reasons, "facts": facts });
        let _ = f.write_all(format!("{reply}\n").as_bytes());
        // SAFETY: valid handle; lets the client read the answer before the pipe closes.
        let _ = unsafe { FlushFileBuffers(HANDLE(raw)) };
        let entry = json!({ "request_event": msg["event"], "claimed_by_client": msg["claimed"], "verdict": verdict, "reasons": reasons, "verified_facts": facts });
        log::write("server.log", "connection", entry.clone());
        println!("{entry}");
    }

    fn elevate(file: &str, params: &str) -> Value {
        com();
        let wfile = HSTRING::from(file);
        let wparams = HSTRING::from(params);
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: windows::core::w!("runas"),
            lpFile: PCWSTR(wfile.as_ptr()),
            lpParameters: if params.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(wparams.as_ptr())
            },
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        // SAFETY: a fully initialized structure whose strings outlive the call.
        match unsafe { ShellExecuteExW(&mut sei) } {
            Ok(()) => {
                // SAFETY: the process handle ShellExecuteExW returned; closed right after.
                let pid = unsafe { GetProcessId(sei.hProcess) };
                // SAFETY: as above.
                let _ = unsafe { CloseHandle(sei.hProcess) };
                json!({ "elevated": true, "pid": pid, "requester": facts::this_process() })
            }
            Err(e) => {
                json!({ "elevated": false, "error": format!("0x{:08x} {}", e.code().0 as u32, e.message()), "requester": facts::this_process() })
            }
        }
    }

    fn probe_credui(secure: bool, admins: bool) -> Value {
        com();
        let caption = HSTRING::from("ITKJ probe (not UAC)");
        let message = HSTRING::from("A generic Windows credential dialog opened by uac-tile-poc.exe probe-credui.");
        let info = CREDUI_INFOW {
            cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
            pszMessageText: PCWSTR(message.as_ptr()),
            pszCaptionText: PCWSTR(caption.as_ptr()),
            hbmBanner: HBITMAP::default(),
            ..Default::default()
        };
        let mut flags = 0u32;
        if secure {
            flags |= CREDUIWIN_SECURE_PROMPT.0;
        }
        if admins {
            flags |= CREDUIWIN_ENUMERATE_ADMINS.0;
        }
        let mut package = 0u32;
        let mut out: *mut c_void = std::ptr::null_mut();
        let mut out_len = 0u32;
        // SAFETY: valid structures and out pointers.
        let r = unsafe {
            CredUIPromptForWindowsCredentialsW(
                Some(&info),
                0,
                &mut package,
                None,
                0,
                &mut out,
                &mut out_len,
                None,
                CREDUIWIN_FLAGS(flags),
            )
        };
        let returned = out_len;
        if !out.is_null() {
            // Never read: wiped and freed. (Only the password tile could have filled it.)
            // SAFETY: the buffer CredUI allocated, `out_len` bytes long.
            unsafe {
                std::ptr::write_bytes(out as *mut u8, 0, out_len as usize);
                CoTaskMemFree(Some(out));
            }
        }
        json!({
            "flags": format!("0x{flags:x}"),
            "result": r,
            "meaning": match r { 0 => "a credential was returned", 1223 => "canceled (ERROR_CANCELLED)", _ => "error" },
            "credential_bytes_returned": returned,
            "caller": facts::this_process(),
        })
    }

    fn probe_impostor() -> Value {
        // SAFETY: no arguments.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        let claim = json!({
            "event": "submit",
            "claimed": { "exe": verify::consent_path(), "user_sid": "S-1-5-18", "integrity": "system", "session": console, "thread_desktop": "Winlogon" },
        });
        let mut f = match proto::open() {
            Ok(f) => f,
            Err(e) => return json!({ "error": format!("open: {e}") }),
        };
        if let Err(e) = f.write_all(format!("{claim}\n").as_bytes()) {
            return json!({ "error": format!("write: {e}") });
        }
        let mut s = String::new();
        let _ = f.take(MAX_LINE as u64).read_to_string(&mut s);
        json!({ "sent": claim, "answer": serde_json::from_str::<Value>(s.lines().next().unwrap_or("")).unwrap_or(Value::Null), "caller": facts::this_process() })
    }

    fn probe_load() -> Value {
        com();
        // SAFETY: COM was initialized; the provider is the registered in-process server.
        let p: ICredentialProvider = match unsafe { CoCreateInstance(&CLSID, None, CLSCTX_INPROC_SERVER) } {
            Ok(p) => p,
            Err(e) => return json!({ "error": format!("CoCreateInstance: {e}") }),
        };
        // An arbitrary process claims the credential-dialog scenario.
        // SAFETY: plain COM calls on the provider created above.
        let r = (|| -> windows::core::Result<Value> {
            unsafe {
                p.SetUsageScenario(CPUS_CREDUI, 0)?;
                let (mut count, mut def, mut auto) = (0u32, 0u32, windows::core::BOOL(0));
                p.GetCredentialCount(&mut count, &mut def, &mut auto)?;
                let c = p.GetCredentialAt(0)?;
                let mut resp = CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE::default();
                let mut cs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
                let mut text = PWSTR::null();
                let mut icon = CPSI_NONE;
                c.GetSerialization(&mut resp, &mut cs, &mut text, &mut icon)?;
                let status = facts::pcwstr(PCWSTR(text.0));
                if !text.is_null() {
                    CoTaskMemFree(Some(text.0 as *const c_void));
                }
                Ok(json!({
                    "credential_count": count,
                    "get_serialization_response": resp.0,
                    "serialization_bytes": cs.cbSerialization,
                    "status_text": status,
                }))
            }
        })();
        json!({ "provider": log::outcome(&r.map_err(|e| e.to_string())), "caller": facts::this_process() })
    }
}
