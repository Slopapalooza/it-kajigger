//! The connection to the broker's logon pipe (`docs/jit-admin.md` section 3.2).
//!
//! Production always uses `PipeClient` from `jit-common`, which opens the pipe at the identification-only
//! impersonation level and refuses a server outside session 0. The `test-seam` cargo feature (never enabled in
//! release builds) lets the in-process smoke test install a fake broker instead.
//!
//! Every exchange has a deadline. `PipeClient` opens the pipe for blocking I/O, so a server that accepts and never
//! answers would otherwise hold the worker thread (and its pipe handle and module reference) for good. A one-shot
//! thread-pool timer cancels the pending I/O with `CancelIoEx` when the deadline passes, and keeps cancelling until
//! the exchange returns, so an I/O that starts just after the first cancel is also ended.

use std::io;
use std::time::Duration;

use kajigger_jit_common::consts::{MAX_FRAME_UI, PIPE_LOGON};
use kajigger_jit_common::frame;
use kajigger_jit_common::logon::{LogonOp, LogonRequest, LogonResponse};
use kajigger_jit_common::pipe::PipeClient;
use zeroize::Zeroizing;

/// How long to wait for a free pipe instance.
pub const CONNECT_WAIT_MS: u32 = 3_000;
/// Deadline for the answer to `begin`. The broker waits up to 15 s for the server to issue the challenge.
pub const BEGIN_DEADLINE: Duration = Duration::from_secs(25);
/// Deadline for `poll` and `cancel`, which the broker answers from memory.
pub const CALL_DEADLINE: Duration = Duration::from_secs(10);

pub trait Transport: Send {
    /// Sends one request and reads its answer.
    fn call(&mut self, req: &LogonRequest) -> io::Result<LogonResponse>;
}

pub type Connector = fn() -> io::Result<Box<dyn Transport>>;

/// Connects to the broker.
pub fn connect() -> io::Result<Box<dyn Transport>> {
    #[cfg(feature = "test-seam")]
    if let Some(c) = seam::get() {
        return c();
    }
    let client = PipeClient::connect(PIPE_LOGON, MAX_FRAME_UI, CONNECT_WAIT_MS)?;
    Ok(Box::new(PipeTransport(client)))
}

struct PipeTransport(PipeClient);

impl Transport for PipeTransport {
    fn call(&mut self, req: &LogonRequest) -> io::Result<LogonResponse> {
        let limit = match req.op {
            LogonOp::Begin { .. } => BEGIN_DEADLINE,
            _ => CALL_DEADLINE,
        };
        let file = self.0.file();
        let body = deadline::run(file, limit, || {
            let mut f = file;
            frame::write_json(&mut f, req, MAX_FRAME_UI)?;
            // The answer to a released credential holds the password in plain text: the raw frame is wiped as soon
            // as it is parsed, whether parsing worked or not.
            Ok(Zeroizing::new(frame::read_frame(&mut f, MAX_FRAME_UI)?))
        })?;
        parse(&body, req.id)
    }
}

#[cfg(windows)]
pub mod deadline {
    //! Ends blocking I/O on a handle after a deadline.
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Threading::{CreateTimerQueueTimer, DeleteTimerQueueTimer, WT_EXECUTEDEFAULT};
    use windows::Win32::System::IO::CancelIoEx;

    /// After the deadline the timer cancels again at this interval until the exchange returns.
    const RECANCEL_MS: u32 = 200;

    struct Watch {
        handle: HANDLE,
        fired: AtomicBool,
    }

    unsafe extern "system" fn on_deadline(ctx: *mut c_void, _fired: bool) {
        // SAFETY: `ctx` points to the `Watch` in `run`, which outlives the timer (the timer is deleted, waiting for
        // running callbacks, before `run` returns).
        let w = unsafe { &*(ctx as *const Watch) };
        w.fired.store(true, Ordering::SeqCst);
        // SAFETY: the handle stays open while the timer exists. Cancels every pending I/O of this process on it.
        let _ = unsafe { CancelIoEx(w.handle, None) };
    }

    /// Deletes the timer and waits for a running callback, also when `f` unwinds.
    struct Timer(HANDLE);

    impl Drop for Timer {
        fn drop(&mut self) {
            // SAFETY: a timer from CreateTimerQueueTimer on the default queue; INVALID_HANDLE_VALUE makes the call
            // wait until no callback is running.
            let _ = unsafe { DeleteTimerQueueTimer(None, self.0, Some(INVALID_HANDLE_VALUE)) };
        }
    }

    /// Runs `f`, which does blocking I/O on `file`, and cancels that I/O once `limit` passes. Returns a `TimedOut`
    /// error when the deadline cut the exchange short. Fails closed: no I/O happens without a deadline.
    pub fn run<T>(file: &File, limit: Duration, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let watch = Watch {
            handle: HANDLE(file.as_raw_handle()),
            fired: AtomicBool::new(false),
        };
        let due = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX).max(1);
        let mut timer = HANDLE::default();
        // SAFETY: `watch` outlives the timer, which `Timer`'s drop deletes before `watch` goes out of scope.
        unsafe {
            CreateTimerQueueTimer(
                &mut timer,
                None,
                Some(on_deadline),
                Some(&watch as *const Watch as *const c_void),
                due,
                RECANCEL_MS,
                WT_EXECUTEDEFAULT,
            )
        }
        .map_err(|_| io::Error::other("no timer for the pipe deadline"))?;
        let guard = Timer(timer);
        let r = f();
        drop(guard);
        match r {
            Err(_) if watch.fired.load(Ordering::SeqCst) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the access service did not answer in time",
            )),
            r => r,
        }
    }
}

#[cfg(not(windows))]
mod deadline {
    use std::fs::File;
    use std::io;
    use std::time::Duration;

    pub fn run<T>(_file: &File, _limit: Duration, _f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported on this platform",
        ))
    }
}

/// Parses an answer and checks that it answers `id`.
pub fn parse(body: &[u8], id: u64) -> io::Result<LogonResponse> {
    let resp: LogonResponse =
        serde_json::from_slice(body).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed answer"))?;
    if resp.id != id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "answer to another request"));
    }
    Ok(resp)
}

#[cfg(feature = "test-seam")]
pub mod seam {
    //! Test seam: replaces the pipe with a fake broker. Compiled only with the `test-seam` feature.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use super::Connector;

    static CONNECTOR: Mutex<Option<Connector>> = Mutex::new(None);
    static ALLOW_REMOTE: AtomicBool = AtomicBool::new(false);

    /// Lets the tile show in a remote session, so the smoke test also runs over Remote Desktop.
    pub fn allow_remote_session(allow: bool) {
        ALLOW_REMOTE.store(allow, Ordering::SeqCst);
    }

    pub fn remote_session_allowed() -> bool {
        ALLOW_REMOTE.load(Ordering::SeqCst)
    }

    pub fn set(c: Option<Connector>) {
        *CONNECTOR.lock().unwrap_or_else(|e| e.into_inner()) = c;
    }

    pub(super) fn get() -> Option<Connector> {
        *CONNECTOR.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_must_match_the_request_id() {
        assert!(parse(br#"{"id":7,"ok":true}"#, 7).is_ok());
        assert!(parse(br#"{"id":8,"ok":true}"#, 7).is_err());
        assert!(parse(b"not json", 7).is_err());
    }

    #[test]
    fn parse_errors_never_echo_the_body() {
        let body = br#"{"id":7,"ok":true,"credential":{"username":"u","domain":".","password":5}}"#;
        let e = parse(body, 7).unwrap_err();
        assert_eq!(e.to_string(), "malformed answer");
    }

    #[cfg(windows)]
    mod deadlines {
        use std::fs::{File, OpenOptions};
        use std::io::{self, Read, Write};
        use std::os::windows::io::FromRawHandle;
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::{Duration, Instant};

        use windows::core::HSTRING;
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT};

        use super::super::deadline;

        /// A private pipe in this process: (server end, client end opened for blocking I/O like `PipeClient`).
        fn pipe() -> (File, File) {
            static N: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                r"\\.\pipe\itkj-credprov-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            );
            // SAFETY: valid name; default security; the handle is owned by the returned File.
            let h = unsafe {
                CreateNamedPipeW(
                    &HSTRING::from(name.as_str()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    4096,
                    4096,
                    0,
                    None,
                )
            };
            assert!(!h.is_invalid(), "test pipe: {}", io::Error::last_os_error());
            // SAFETY: a fresh, owned handle.
            let server = unsafe { File::from_raw_handle(h.0) };
            let client = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name)
                .expect("open test pipe");
            (server, client)
        }

        fn read4(f: &File) -> io::Result<[u8; 4]> {
            let mut b = [0u8; 4];
            let mut r = f;
            r.read_exact(&mut b)?;
            Ok(b)
        }

        #[test]
        fn a_server_that_never_answers_is_cut_off_at_the_deadline() {
            let (_server, client) = pipe();
            let start = Instant::now();
            let e = deadline::run(&client, Duration::from_millis(300), || read4(&client)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
        }

        #[test]
        fn a_read_that_starts_after_the_deadline_is_still_ended() {
            let (_server, client) = pipe();
            let e = deadline::run(&client, Duration::from_millis(1), || {
                std::thread::sleep(Duration::from_millis(300));
                read4(&client)
            })
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        }

        #[test]
        fn an_answer_in_time_is_returned_and_nothing_fires_later() {
            let (mut server, client) = pipe();
            server.write_all(b"abcd").unwrap();
            let got = deadline::run(&client, Duration::from_millis(500), || read4(&client)).unwrap();
            assert_eq!(&got, b"abcd");
            // The timer is gone: a later blocking exchange on the same handle is not canceled by it.
            std::thread::sleep(Duration::from_millis(700));
            server.write_all(b"efgh").unwrap();
            assert_eq!(&read4(&client).unwrap(), b"efgh");
        }
    }
}
