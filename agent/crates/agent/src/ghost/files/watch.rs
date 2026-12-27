//! A time limit for a call into Windows that waits for another program. A child of `win`.
//!
//! Deleting a file can ask the program that has it open to give up a lock on it (an oplock break), and then waits for
//! the answer without a limit. [`within`] has the call given up after a while: it then fails with "operation aborted".

use std::collections::HashMap;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::{Condvar, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

/// The threads in such a call, by the number of their handle, and when the call is given up.
static WAITING: Mutex<Option<HashMap<usize, Instant>>> = Mutex::new(None);
static CHANGED: Condvar = Condvar::new();
static STARTED: Once = Once::new();

fn waiting() -> MutexGuard<'static, Option<HashMap<usize, Instant>>> {
    WAITING.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    /// A handle of this thread that other threads can use.
    static THIS_THREAD: Option<OwnedHandle> = this_thread();
}

fn this_thread() -> Option<OwnedHandle> {
    let mut h: HANDLE = null_mut();
    // SAFETY: duplicates the pseudo handle of this thread into a real one of this process, owned below.
    unsafe {
        let me = GetCurrentProcess();
        let ok = DuplicateHandle(me, GetCurrentThread(), me, &mut h, 0, 0, DUPLICATE_SAME_ACCESS);
        (ok != 0).then(|| OwnedHandle::from_raw_handle(h as _))
    }
}

fn watch() {
    let mut guard = waiting();
    loop {
        let calls = guard.get_or_insert_with(HashMap::new);
        let now = Instant::now();
        for (thread, until) in calls.iter_mut().filter(|(_, until)| **until <= now) {
            // The call takes itself off the list before its thread does anything else, and needs this lock for it. So
            // nothing but that call is given up. It may only just be starting to wait: then it is tried again.
            // SAFETY: the thread is on the list, so it is alive, and with it its handle.
            unsafe { CancelSynchronousIo(*thread as HANDLE) };
            *until = now + Duration::from_millis(250);
        }
        guard = match calls.values().min().copied() {
            None => CHANGED.wait(guard).unwrap_or_else(|e| e.into_inner()),
            Some(next) => {
                let pause = next.saturating_duration_since(now).max(Duration::from_millis(10));
                CHANGED.wait_timeout(guard, pause).unwrap_or_else(|e| e.into_inner()).0
            }
        };
    }
}

/// Takes a thread off the list, also when the call panics.
struct Listed(usize);

impl Drop for Listed {
    fn drop(&mut self) {
        if let Some(calls) = waiting().as_mut() {
            calls.remove(&self.0);
        }
    }
}

/// Makes a call that waits for another program for no longer than `limit`. `call` only makes calls into Windows that may
/// fail with `ERROR_OPERATION_ABORTED`.
pub fn within<T>(limit: Duration, call: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    THIS_THREAD.with(|h| {
        let Some(h) = h else { return call() };
        STARTED.call_once(|| {
            if let Err(e) = std::thread::Builder::new().name("io-limit".into()).spawn(watch) {
                log::warn!(target: "ghost", "file calls have no time limit: {e}");
            }
        });
        let key = h.as_raw_handle() as usize;
        let until = Instant::now() + limit;
        // The watching thread sleeps until the earliest end it knows of, or for good.
        let earliest = {
            let mut guard = waiting();
            let calls = guard.get_or_insert_with(HashMap::new);
            let earliest = calls.values().all(|u| *u > until);
            calls.insert(key, until);
            earliest
        };
        let _listed = Listed(key);
        if earliest {
            CHANGED.notify_one();
        }
        call()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_shorter_limit_counts_while_a_longer_one_runs() {
        let (mut long, held) = std::io::pipe().unwrap();
        let other = std::thread::spawn(move || {
            within(Duration::from_secs(20), || long.read(&mut [0u8; 1])).unwrap();
        });
        // The watching thread knows of the long one and sleeps.
        std::thread::sleep(Duration::from_millis(200));
        let (mut reader, writer) = std::io::pipe().unwrap();
        let began = Instant::now();
        within(Duration::from_millis(200), || reader.read(&mut [0u8; 1])).unwrap_err();
        assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());
        drop((held, writer));
        other.join().unwrap();
    }

    #[test]
    fn a_call_that_waits_is_given_up_and_others_are_left_alone() {
        // Reading from a pipe nobody writes to waits for good.
        let (mut reader, writer) = std::io::pipe().unwrap();
        let began = Instant::now();
        let e = within(Duration::from_millis(200), || reader.read(&mut [0u8; 1])).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(995), "{e}");
        assert!(began.elapsed() >= Duration::from_millis(200) && began.elapsed() < Duration::from_secs(20));
        // One that is quick is not touched, nor what the thread does after it.
        assert_eq!(within(Duration::from_millis(1), || Ok(7)).unwrap(), 7);
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            drop(writer);
        });
        assert_eq!(
            reader.read(&mut [0u8; 1]).unwrap(),
            0,
            "it waited until the pipe was closed"
        );
        late.join().unwrap();
        // Other tests may have calls on the list at the same time.
        let key = THIS_THREAD.with(|h| h.as_ref().unwrap().as_raw_handle() as usize);
        assert!(!waiting().as_ref().unwrap().contains_key(&key));
    }
}
