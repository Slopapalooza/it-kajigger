//! Pipes and the line protocol of the prototype: one JSON line each way per connection.
//!
//! Elevation pipe (tile to stub broker), messages as in plan S2.4: `hello` (instance nonce, owner window), `status`
//! (long poll), `submit`, `release`, `ack` (`returned` or `dropped`), `result`, `bye`. Every message carries the
//! attempt ID and the instance nonce after `hello`. The broker checks the connecting process on every connection and
//! ignores what the client says about itself. The credential exists only in the reply to `release`.

/// The stub broker's elevation pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\itkj-native-uac-proto";
/// Lab control pipe of the stub broker (approve, deny, config, list, cleanup). SYSTEM and Administrators only.
pub const CTL_PIPE: &str = r"\\.\pipe\itkj-native-uac-proto-ctl";
/// The lab hand on the secure desktop (lab only, never part of the product). SYSTEM and Administrators only.
pub const LAB_PIPE: &str = r"\\.\pipe\itkj-proto-lab";
/// The requester in the standard user's session (lab only).
pub const USER_PIPE: &str = r"\\.\pipe\itkj-proto-user";

/// Evidence folder (standard users may append: their own credential dialogs load the tile too in P2 runs).
pub const DATA_DIR: &str = r"C:\ProgramData\ITKJ-NativeUacProto";
/// Registry key for the lab switches (`HKLM`).
pub const CONFIG_KEY: &str = r"SOFTWARE\ITKJ-NativeUacProto";
/// Longest line either side accepts.
pub const MAX_LINE: usize = 256 * 1024;
/// `FILE_GENERIC_READ | FILE_WRITE_DATA`: what a client asks for and what the pipe's DACL grants non-SYSTEM callers.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_008B;
/// The elevation pipe's DACL in the lab: SYSTEM full control; authenticated users may connect, read and write (so the
/// P2 impostor probes reach the broker's check), but not create instances. The product grants SYSTEM only.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x0012008b;;;AU)";
/// SYSTEM and Administrators only.
pub const ADMIN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// SYSTEM, Administrators and interactive users (the requester runs as the signed-in standard user).
pub const USER_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)";

#[cfg(windows)]
pub use client::{call, exchange, open};

#[cfg(windows)]
mod client {
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::sync::mpsc;
    use std::time::Duration;

    use serde_json::Value;
    use windows::core::HSTRING;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;

    use super::{MAX_LINE, PIPE_CLIENT_ACCESS, PIPE_NAME};

    /// `SECURITY_IDENTIFICATION` for `security_qos_flags`: the server may identify this client but not act as it.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const ERROR_PIPE_BUSY: i32 = 231;

    /// Sends one request to the elevation pipe and waits at most `deadline` for the answer. The exchange runs on a
    /// helper thread so a stuck broker never holds the dialog's UI thread longer than the deadline.
    pub fn exchange(request: Value, deadline: Duration) -> Result<Value, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("native-uac-proto-pipe".into())
            .spawn(move || {
                // A reply that arrives after the deadline is dropped here; if it held a credential, wipe it.
                if let Err(mpsc::SendError(Ok(mut v))) = tx.send(exchange_now(PIPE_NAME, &request, true)) {
                    if let Some(Value::String(p)) = v.get_mut("password") {
                        crate::wipe(p);
                    }
                }
            })
            .map_err(|e| format!("thread: {e}"))?;
        match rx.recv_timeout(deadline) {
            Ok(r) => r,
            Err(_) => Err(format!("no answer within {} ms", deadline.as_millis())),
        }
    }

    /// One request on any of the prototype's pipes, on the calling thread (lab tools).
    pub fn call(pipe: &str, request: &Value) -> Result<Value, String> {
        exchange_now(pipe, request, false)
    }

    /// Opens a pipe with read and write-data rights only (no right to create pipe instances).
    pub fn open(pipe: &str) -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.access_mode(PIPE_CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION);
        let mut tries = 0;
        loop {
            match opts.open(pipe) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 5 => {
                    tries += 1;
                    // SAFETY: plain call with a valid string.
                    let _ = unsafe { WaitNamedPipeW(&HSTRING::from(pipe), 1000) };
                }
                r => return r,
            }
        }
    }

    fn exchange_now(pipe_name: &str, request: &Value, require_session0: bool) -> Result<Value, String> {
        let mut pipe = open(pipe_name).map_err(|e| format!("open {pipe_name}: {e}"))?;
        let mut server_pid = 0u32;
        let h = HANDLE(pipe.as_raw_handle());
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeServerProcessId(h, &mut server_pid) }.map_err(|e| format!("server pid: {e}"))?;
        // The broker is a service in session 0; a pipe server anywhere else is not it. (A tile hosted by a standard
        // user's process cannot read a SYSTEM process's session and goes on; the broker's own check decides then.)
        let mut server_session = u32::MAX;
        // SAFETY: valid out pointer.
        let known = unsafe { ProcessIdToSessionId(server_pid, &mut server_session) }.is_ok();
        if require_session0 && known && server_session != 0 {
            return Err(format!(
                "pipe server pid {server_pid} runs in session {server_session}, not 0: refused"
            ));
        }
        let mut line = request.to_string();
        line.push('\n');
        pipe.write_all(line.as_bytes()).map_err(|e| format!("write: {e}"))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = pipe.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.contains(&b'\n') || buf.len() > MAX_LINE {
                break;
            }
        }
        chunk.fill(0);
        let parsed = {
            let text = String::from_utf8_lossy(&buf);
            let first = text.lines().next().unwrap_or("");
            serde_json::from_str::<Value>(first).map_err(|e| format!("answer is not JSON: {e}"))
        };
        // The reply to `release` holds the password: wipe the raw bytes whatever happened.
        buf.fill(0);
        let mut v = parsed?;
        if v.is_object() {
            v["server_pid"] = server_pid.into();
        }
        Ok(v)
    }
}
