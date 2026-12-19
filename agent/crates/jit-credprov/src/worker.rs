//! The worker thread: talks to the broker so LogonUI's thread never blocks.
//!
//! The worker holds only an `Arc<Shared>` (plain Rust, no COM pointers), so LogonUI may release the provider and
//! credential at any time. Each worker serves one generation of the tile; once the tile moves on (deselected, new
//! code, expired) the worker cancels its challenge and ends. On Windows the thread holds its own reference to this
//! DLL and ends with `FreeLibraryAndExitThread`, so the DLL cannot be unloaded under it.

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kajigger_jit_common::logon::{LogonOp, LogonRequest, Surface};

use crate::tile::{Tile, Verdict};
use crate::transport::{Connector, Transport};

/// Time between two polls.
pub const POLL_INTERVAL: Duration = Duration::from_millis(1_500);

/// The tile, shared by LogonUI's thread and the worker.
pub struct Shared {
    tile: Mutex<Tile>,
    wake: Condvar,
}

impl Shared {
    pub fn new(surface: Surface) -> Shared {
        Shared {
            tile: Mutex::new(Tile::new(surface)),
            wake: Condvar::new(),
        }
    }

    /// Locks the tile. A lock poisoned by a panic is recovered by wiping the tile (fail closed).
    pub fn lock(&self) -> MutexGuard<'_, Tile> {
        match self.tile.lock() {
            Ok(g) => g,
            Err(p) => {
                let mut g = p.into_inner();
                g.fault();
                self.tile.clear_poison();
                g
            }
        }
    }

    /// Wakes a waiting worker so it notices a change at once (for example to cancel after "Get a new code").
    pub fn notify(&self) {
        self.wake.notify_all();
    }

    /// Waits up to `timeout` while `generation` stays active. Returns whether it is still active.
    fn wait_active(&self, generation: u64, timeout: Duration) -> bool {
        let guard = self.lock();
        let mut guard = match self
            .wake
            .wait_timeout_while(guard, timeout, |t| t.is_active(generation))
        {
            Ok((g, _)) => g,
            Err(p) => {
                let (mut g, _) = p.into_inner();
                g.fault();
                self.tile.clear_poison();
                g
            }
        };
        guard.tick(Instant::now());
        guard.is_active(generation)
    }
}

/// Runs one challenge from `begin` to a final answer.
pub fn run(shared: &Shared, generation: u64, surface: Surface, session_id: u32, connect: Connector) {
    let mut t = match connect() {
        Ok(t) => t,
        Err(_) => {
            shared.lock().unreachable(generation);
            return;
        }
    };
    if !shared.lock().is_active(generation) {
        return;
    }
    let mut id = 1u64;
    let resp = match t.call(&LogonRequest {
        id,
        op: LogonOp::Begin { surface, session_id },
    }) {
        Ok(r) => r,
        Err(_) => {
            shared.lock().unreachable(generation);
            return;
        }
    };
    let kept = shared.lock().begun(generation, &resp, Instant::now());
    let Some(challenge_id) = resp.challenge_id else { return };
    if !kept {
        cancel(t.as_mut(), id + 1, &challenge_id);
        return;
    }
    loop {
        if !shared.wait_active(generation, POLL_INTERVAL) {
            cancel(t.as_mut(), id + 1, &challenge_id);
            return;
        }
        id += 1;
        let resp = match t.call(&LogonRequest {
            id,
            op: LogonOp::Poll {
                challenge_id: challenge_id.clone(),
            },
        }) {
            Ok(r) => r,
            Err(_) => {
                shared.lock().lost(generation);
                return;
            }
        };
        // `polled` takes the answer, so a credential it does not keep is wiped inside the lock.
        let verdict = shared.lock().polled(generation, resp, Instant::now());
        match verdict {
            Verdict::Continue => {}
            Verdict::Stop => return,
            Verdict::Cancel => {
                cancel(t.as_mut(), id + 1, &challenge_id);
                return;
            }
        }
    }
}

fn cancel(t: &mut dyn Transport, id: u64, challenge_id: &str) {
    let _ = t.call(&LogonRequest {
        id,
        op: LogonOp::Cancel {
            challenge_id: challenge_id.to_string(),
        },
    });
}

#[cfg(windows)]
pub use imp::spawn;

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::Arc;

    use kajigger_jit_common::logon::Surface;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE};
    use windows::Win32::System::LibraryLoader::{
        FreeLibraryAndExitThread, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    };
    use windows::Win32::System::Threading::{CreateThread, THREAD_CREATION_FLAGS};

    use super::Shared;

    struct Job {
        shared: Arc<Shared>,
        generation: u64,
        surface: Surface,
        session_id: u32,
        module: HMODULE,
    }

    /// Starts a worker for `generation`. Returns `false` if no thread could be started.
    pub fn spawn(shared: Arc<Shared>, generation: u64, surface: Surface, session_id: u32) -> bool {
        let mut module = HMODULE::default();
        // SAFETY: the address is a function in this module; the call adds a reference to the module that the worker
        // releases with FreeLibraryAndExitThread.
        let pinned = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                PCWSTR(worker_main as *const () as *const u16),
                &mut module,
            )
        };
        if pinned.is_err() {
            return false;
        }
        let job = Box::into_raw(Box::new(Job {
            shared,
            generation,
            surface,
            session_id,
            module,
        }));
        // SAFETY: `job` is a valid heap pointer handed to the thread, which takes ownership of it.
        match unsafe {
            CreateThread(
                None,
                0,
                Some(worker_main),
                Some(job as *const c_void),
                THREAD_CREATION_FLAGS(0),
                None,
            )
        } {
            Ok(h) => {
                // SAFETY: closing our handle does not stop the thread.
                let _ = unsafe { CloseHandle(h) };
                true
            }
            Err(_) => {
                // SAFETY: the thread did not start, so ownership of `job` is still ours.
                let job = unsafe { Box::from_raw(job) };
                let module = job.module;
                drop(job);
                // SAFETY: releases the reference taken above.
                let _ = unsafe { FreeLibrary(module) };
                false
            }
        }
    }

    unsafe extern "system" fn worker_main(param: *mut c_void) -> u32 {
        // SAFETY: `param` is the `Job` that `spawn` leaked for this thread.
        let job = unsafe { Box::from_raw(param as *mut Job) };
        let module = job.module;
        body(*job);
        // Everything Rust-owned is dropped inside `body`; this call does not return.
        // SAFETY: releases the module reference taken in `spawn` and ends the thread.
        unsafe { FreeLibraryAndExitThread(module, 0) }
    }

    fn body(job: Job) {
        let shared = job.shared.clone();
        let generation = job.generation;
        let run = catch_unwind(AssertUnwindSafe(|| {
            // Looked up here, so `GetSerialization` on LogonUI's thread never waits for LSA (D3-15).
            crate::pack::prefetch_package();
            super::run(
                &job.shared,
                job.generation,
                job.surface,
                job.session_id,
                crate::transport::connect,
            )
        }));
        if run.is_err() {
            let mut tile = shared.lock();
            if tile.generation() == generation {
                tile.fault();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex as StdMutex};

    use kajigger_jit_common::logon::{ChallengeState, LogonResponse};

    use super::*;
    use crate::tile::tests::{approved, begin_ok, poll};
    use crate::tile::{text, Phase};

    /// A scripted broker: answers `begin` with `begin`, then each `poll` with the next scripted answer, and records
    /// every op it saw.
    struct Fake {
        begin: Option<LogonResponse>,
        polls: Vec<LogonResponse>,
        log: Arc<StdMutex<Vec<String>>>,
    }

    impl Transport for Fake {
        fn call(&mut self, req: &LogonRequest) -> io::Result<LogonResponse> {
            let name = match &req.op {
                LogonOp::Begin { .. } => "begin",
                LogonOp::Poll { .. } => "poll",
                LogonOp::Cancel { .. } => "cancel",
            };
            self.log.lock().unwrap().push(name.into());
            let mut r = match &req.op {
                LogonOp::Begin { .. } => self.begin.take().ok_or_else(|| io::Error::other("closed"))?,
                LogonOp::Poll { .. } if !self.polls.is_empty() => self.polls.remove(0),
                LogonOp::Poll { .. } => poll(ChallengeState::Pending),
                LogonOp::Cancel { .. } => LogonResponse {
                    ok: true,
                    ..Default::default()
                },
            };
            r.id = req.id;
            Ok(r)
        }
    }

    static SCRIPT: StdMutex<Option<Fake>> = StdMutex::new(None);
    static LOCK: StdMutex<()> = StdMutex::new(());

    fn scripted() -> io::Result<Box<dyn Transport>> {
        SCRIPT
            .lock()
            .unwrap()
            .take()
            .map(|f| Box::new(f) as Box<dyn Transport>)
            .ok_or_else(|| io::Error::other("no"))
    }

    fn script(begin: LogonResponse, polls: Vec<LogonResponse>) -> Arc<StdMutex<Vec<String>>> {
        let log = Arc::new(StdMutex::new(Vec::new()));
        *SCRIPT.lock().unwrap() = Some(Fake {
            begin: Some(begin),
            polls,
            log: log.clone(),
        });
        log
    }

    #[test]
    fn approval_ends_with_a_held_credential() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log = script(
            begin_ok(),
            vec![poll(ChallengeState::Pending), approved("itkjjit_0a1b2c3d")],
        );
        let shared = Shared::new(Surface::Logon);
        let g = shared.lock().select(Instant::now()).unwrap();
        run(&shared, g, Surface::Logon, 1, scripted);
        assert!(shared.lock().autologon_ready());
        assert_eq!(*log.lock().unwrap(), ["begin", "poll", "poll"]);
    }

    #[test]
    fn deselecting_keeps_polling_until_the_approval() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log = script(
            begin_ok(),
            vec![poll(ChallengeState::Pending), approved("itkjjit_0a1b2c3d")],
        );
        let shared = Shared::new(Surface::Logon);
        let g = shared.lock().select(Instant::now()).unwrap();
        // Deselected before the worker even starts (the lock screen went back to its curtain).
        shared.lock().deselect();
        run(&shared, g, Surface::Logon, 1, scripted);
        assert!(shared.lock().autologon_ready());
        assert_eq!(*log.lock().unwrap(), ["begin", "poll", "poll"]);
    }

    #[test]
    fn stopping_cancels_the_challenge() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log = script(begin_ok(), vec![]);
        let shared = Arc::new(Shared::new(Surface::Logon));
        let g = shared.lock().select(Instant::now()).unwrap();
        let s2 = shared.clone();
        let h = std::thread::spawn(move || run(&s2, g, Surface::Logon, 1, scripted));
        std::thread::sleep(Duration::from_millis(200));
        shared.lock().stop();
        shared.notify();
        h.join().unwrap();
        assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("cancel"));
        assert_eq!(shared.lock().phase(), &Phase::Idle);
    }

    #[test]
    fn an_unreachable_broker_is_reported() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        *SCRIPT.lock().unwrap() = None;
        let shared = Shared::new(Surface::Logon);
        let g = shared.lock().select(Instant::now()).unwrap();
        run(&shared, g, Surface::Logon, 1, scripted);
        assert_eq!(shared.lock().view(Instant::now()).status, text::UNREACHABLE);
    }

    #[test]
    fn a_refused_credential_cancels_the_challenge() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log = script(begin_ok(), vec![approved("Administrator")]);
        let shared = Shared::new(Surface::Logon);
        let g = shared.lock().select(Instant::now()).unwrap();
        run(&shared, g, Surface::Logon, 1, scripted);
        assert!(!shared.lock().autologon_ready());
        assert_eq!(*log.lock().unwrap(), ["begin", "poll", "cancel"]);
    }

    #[test]
    fn a_malformed_begin_cancels_the_named_challenge() {
        let _l = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut b = begin_ok();
        b.match_code = Some("abc".into());
        let log = script(b, vec![]);
        let shared = Shared::new(Surface::Logon);
        let g = shared.lock().select(Instant::now()).unwrap();
        run(&shared, g, Surface::Logon, 1, scripted);
        assert_eq!(*log.lock().unwrap(), ["begin", "cancel"]);
        assert_eq!(shared.lock().view(Instant::now()).status, text::BAD_ANSWER);
    }
}
