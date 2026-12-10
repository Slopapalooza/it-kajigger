//! The stub pipe protocol between the tile and the pipe server: one JSON line each way per connection.
//!
//! The tile sends `{"event": "hello" | "submit", "claimed": {...}}`. `claimed` is what the client says about itself
//! (its executable, process ID, token user...). The server ignores it for its decision and checks the connecting
//! process itself; it logs both side by side so an impostor's claims can be compared with what Windows reports. The
//! server answers `{"verdict": "trusted" | "refused", "reasons": [...], "facts": {...}}`.

/// The stub server's pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\itkj-uac-tile-poc";
/// Evidence folder (the install script makes it writable for standard users, whose credential dialogs load the
/// tile too).
pub const DATA_DIR: &str = r"C:\ProgramData\ITKJ-UacTilePoc";
/// Registry key for the experiment's switches (`HKLM`).
pub const CONFIG_KEY: &str = r"SOFTWARE\ITKJ-UacTilePoc";
/// Longest line either side accepts.
pub const MAX_LINE: usize = 16 * 1024;
/// `FILE_GENERIC_READ | FILE_WRITE_DATA`: what a client asks for and what the pipe's DACL grants non-SYSTEM callers.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_008B;
/// The pipe's DACL: SYSTEM full control; authenticated users may connect, read and write (so the impostor probes can
/// reach the server's check), but not create pipe instances. A real broker would grant SYSTEM only.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x0012008b;;;AU)";

#[cfg(windows)]
pub use client::{exchange, open};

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

    /// Sends one request and waits at most `deadline` for the answer. The exchange runs on a helper thread so a
    /// stuck server never holds the dialog's UI thread longer than the deadline.
    pub fn exchange(request: Value, deadline: Duration) -> Result<Value, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("uac-tile-poc-pipe".into())
            .spawn(move || {
                let _ = tx.send(exchange_now(&request));
            })
            .map_err(|e| format!("thread: {e}"))?;
        match rx.recv_timeout(deadline) {
            Ok(r) => r,
            Err(_) => Err(format!("no answer within {} ms", deadline.as_millis())),
        }
    }

    /// Opens the stub server's pipe with read and write-data rights only (no right to create pipe instances).
    pub fn open() -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.access_mode(PIPE_CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION);
        match opts.open(PIPE_NAME) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                // SAFETY: plain call with a valid string.
                let _ = unsafe { WaitNamedPipeW(&HSTRING::from(PIPE_NAME), 1000) };
                opts.open(PIPE_NAME)
            }
            r => r,
        }
    }

    fn exchange_now(request: &Value) -> Result<Value, String> {
        let mut pipe = open().map_err(|e| format!("open {PIPE_NAME}: {e}"))?;
        // The real broker would be a service in session 0; a pipe server anywhere else is not it.
        let mut server_pid = 0u32;
        let h = HANDLE(pipe.as_raw_handle());
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeServerProcessId(h, &mut server_pid) }.map_err(|e| format!("server pid: {e}"))?;
        // A tile hosted as SYSTEM (consent.exe) can read the server's session; a tile in a standard user's process
        // cannot read a SYSTEM process's session and goes on, so the server's own check is what the test shows.
        let mut server_session = u32::MAX;
        // SAFETY: valid out pointer.
        let known = unsafe { ProcessIdToSessionId(server_pid, &mut server_session) }.is_ok();
        if known && server_session != 0 {
            return Err(format!(
                "pipe server pid {server_pid} runs in session {server_session}, not 0: refused"
            ));
        }
        let mut line = request.to_string();
        line.push('\n');
        pipe.write_all(line.as_bytes()).map_err(|e| format!("write: {e}"))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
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
        let text = String::from_utf8_lossy(&buf);
        let first = text.lines().next().unwrap_or("");
        let mut v: Value = serde_json::from_str(first).map_err(|e| format!("answer is not JSON: {e}"))?;
        v["server_pid"] = server_pid.into();
        v["server_session"] = if known { server_session.into() } else { Value::Null };
        Ok(v)
    }
}
