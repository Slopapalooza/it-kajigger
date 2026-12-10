//! A small named-pipe server: one JSON line in, one JSON line out, one thread per connection.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::Arc;

use itkj_native_uac_proto::proto::MAX_LINE;
use itkj_native_uac_proto::wipe;
use serde_json::{json, Value};
use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

pub type Handler = Arc<dyn Fn(Value, HANDLE) -> Value + Send + Sync>;

struct Pipe(usize);

/// Serves `name` forever (returns only on a setup error).
pub fn serve(name: &str, sddl: &str, handler: Handler) -> String {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a constant SDDL string; the descriptor lives for the whole process.
    if let Err(e) = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), 1, &mut sd, None) } {
        return format!("security descriptor: {e}");
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let mut first = true;
    loop {
        let mode = if first { PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE } else { PIPE_ACCESS_DUPLEX };
        // SAFETY: valid name and security attributes.
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(name),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                Some(&sa),
            )
        };
        if h.is_invalid() {
            return format!("CreateNamedPipeW {name}: {}", windows::core::Error::from_win32());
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
        let handler = handler.clone();
        std::thread::spawn(move || handle(p, handler));
    }
}

fn handle(p: Pipe, handler: Handler) {
    let raw = p.0 as *mut c_void;
    // SAFETY: the connected server end of the pipe; the File owns and closes it.
    let mut f = unsafe { std::fs::File::from_raw_handle(raw) };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.contains(&b'\n') && buf.len() <= MAX_LINE {
        match f.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let msg: Value = serde_json::from_str(text.lines().next().unwrap_or("")).unwrap_or(Value::Null);
    let mut reply = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(msg, HANDLE(raw)))) {
        Ok(v) => v,
        Err(_) => json!({ "ok": false, "reason": "handler panicked" }),
    };
    let mut line = reply.to_string();
    line.push('\n');
    let _ = f.write_all(line.as_bytes());
    // SAFETY: valid handle; lets the client read the answer before the pipe closes.
    let _ = unsafe { FlushFileBuffers(HANDLE(raw)) };
    // The reply to `release` holds the password.
    wipe(&mut line);
    if let Some(Value::String(pw)) = reply.get_mut("password") {
        wipe(pw);
    }
}
