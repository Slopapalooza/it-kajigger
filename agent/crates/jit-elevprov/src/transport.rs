//! The connection to the broker's elevation pipe (`docs/jit-admin.md` section 3.4).
//!
//! Production always uses `PipeClient` from `jit-common`, which opens the pipe at the identification-only
//! impersonation level and trusts it only when its server is the installed broker running as LocalSystem in session
//! 0 (gate review H5). The `test-seam` cargo feature (never enabled in release builds) lets the in-process smoke test
//! install a fake broker instead.
//!
//! Every exchange has a deadline. `PipeClient` opens the pipe for blocking I/O, so a broker that accepts and never
//! answers would otherwise hold the worker thread for good. A one-shot thread-pool timer cancels the pending I/O
//! with `CancelIoEx` when the deadline passes, and keeps cancelling until the exchange returns.

use std::io;
use std::time::Duration;

use kajigger_jit_common::consts::{MAX_FRAME_ELEVATE, PIPE_ELEVATE};
use kajigger_jit_common::elevate::{ElevRequest, ElevResponse};
#[cfg(windows)]
use kajigger_jit_common::frame;
#[cfg(windows)]
use kajigger_jit_common::pipe::PipeClient;
#[cfg(windows)]
use zeroize::Zeroizing;

/// How long to wait for a free pipe instance.
pub const CONNECT_WAIT_MS: u32 = 3_000;

pub trait Transport: Send {
    /// Sends one request and reads its answer, within `limit`.
    fn call(&mut self, req: &ElevRequest, limit: Duration) -> io::Result<ElevResponse>;
}

pub type Connector = fn() -> io::Result<Box<dyn Transport>>;

/// Connects to the broker.
pub fn connect() -> io::Result<Box<dyn Transport>> {
    #[cfg(feature = "test-seam")]
    if let Some(c) = seam::get() {
        return c();
    }
    connect_pipe()
}

#[cfg(windows)]
fn connect_pipe() -> io::Result<Box<dyn Transport>> {
    let client = PipeClient::connect(PIPE_ELEVATE, MAX_FRAME_ELEVATE, CONNECT_WAIT_MS)?;
    Ok(Box::new(PipeTransport(client)))
}

#[cfg(not(windows))]
fn connect_pipe() -> io::Result<Box<dyn Transport>> {
    let _ = (PIPE_ELEVATE, MAX_FRAME_ELEVATE);
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "unsupported on this platform",
    ))
}

#[cfg(windows)]
struct PipeTransport(PipeClient);

#[cfg(windows)]
impl Transport for PipeTransport {
    fn call(&mut self, req: &ElevRequest, limit: Duration) -> io::Result<ElevResponse> {
        let file = self.0.file();
        let body = deadline::run(file, limit, || {
            let mut f = file;
            frame::write_json(&mut f, req, MAX_FRAME_ELEVATE)?;
            // The answer to `release` holds the password in plain text: the raw frame is wiped as soon as it is
            // parsed, whether parsing worked or not.
            Ok(Zeroizing::new(frame::read_frame(&mut f, MAX_FRAME_ELEVATE)?))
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

/// Parses an answer and checks that it answers `id`.
pub fn parse(body: &[u8], id: u64) -> io::Result<ElevResponse> {
    let resp: ElevResponse =
        serde_json::from_slice(body).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed answer"))?;
    if resp.id != id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "answer to another request"));
    }
    Ok(resp)
}

#[cfg(feature = "test-seam")]
pub mod seam {
    //! Test seam: replaces the pipe with a fake broker, and lets the tile show outside `consent.exe`. Compiled only
    //! with the `test-seam` feature.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use super::Connector;

    static CONNECTOR: Mutex<Option<Connector>> = Mutex::new(None);
    static ANY_HOST: AtomicBool = AtomicBool::new(false);

    /// Offers the tile in any process, so the smoke test can load the provider into the test process.
    pub fn allow_any_host(allow: bool) {
        ANY_HOST.store(allow, Ordering::SeqCst);
    }

    pub fn any_host_allowed() -> bool {
        ANY_HOST.load(Ordering::SeqCst)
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
        assert!(parse(br#"{"id": 7, "ok": true}"#, 7).is_ok());
        assert_eq!(
            parse(br#"{"id": 8, "ok": true}"#, 7).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(parse(b"not json", 7).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
