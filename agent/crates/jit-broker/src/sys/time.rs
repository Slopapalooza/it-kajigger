//! Clock readings and the boot ID (D15).
//!
//! OWNER: platform subagent C.

use std::io;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::WindowsProgramming::QueryInterruptTime;
use winreg::enums::{
    RegDisposition, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
    REG_OPTION_VOLATILE,
};
use winreg::RegKey;

use crate::clock::Now;

const BOOT_ID_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
const VOLATILE_SUBKEY: &str = "Volatile";
const BOOT_TIME_VALUE: &str = "BootTime";

/// Milliseconds of interrupt time since boot (`QueryInterruptTime`, 100 ns units / 10 000). Keeps counting through
/// sleep and hibernation. Never the "unbiased" variant.
pub fn interrupt_time_ms() -> u64 {
    let mut t = 0u64;
    // SAFETY: `t` is a valid out pointer.
    unsafe { QueryInterruptTime(&mut t) };
    t / 10_000
}

/// The wall clock (FILETIME, `GetSystemTimePreciseAsFileTime`) between two reads of the interrupt clock
/// (`QueryInterruptTimePrecise`, 100 ns units), for [`crate::clock::ClockWatch`] (decisions 77 and 81). Read-only.
pub fn precise_reading() -> crate::clock::Reading {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
    use windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise;
    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut before, mut after) = (0u64, 0u64);
    // SAFETY: plain reads into valid out pointers.
    unsafe {
        QueryInterruptTimePrecise(&mut before);
        GetSystemTimePreciseAsFileTime(&mut ft);
        QueryInterruptTimePrecise(&mut after);
    }
    crate::clock::Reading {
        before,
        wall: (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime),
        after,
    }
}

fn wall_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// The boot ID text from its two parts (pure).
pub(crate) fn format_boot_id(boot_counter: u32, boot_time_unix: i64) -> String {
    format!("{boot_counter:08x}{:016x}", boot_time_unix as u64)
}

/// The boot ID: the Windows boot counter (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory
/// Management\PrefetchParameters\BootId`, DWORD) combined with the boot time, as lowercase hex
/// `{boot_counter:08x}{boot_time_unix:016x}`.
///
/// The boot time is measured once per boot (wall clock minus interrupt time, in whole seconds) and kept in the
/// volatile registry key `HKLM\SOFTWARE\ITKJ\JIT\Volatile` (value `BootTime`, REG_QWORD), created with
/// `REG_OPTION_VOLATILE` so Windows discards it at restart; later wall-clock changes therefore do not change the
/// boot ID within a boot. Only the process that creates the volatile key (disposition `REG_CREATED_NEW_KEY`) writes
/// the value; others wait up to 2 seconds for it to appear. `HKLM\SOFTWARE\ITKJ\JIT` must be writable by SYSTEM
/// and Administrators only (inherits from `HKLM\SOFTWARE`).
///
/// Changes the machine: creates `HKLM\SOFTWARE\ITKJ\JIT` (non-volatile) and its `Volatile` subkey when missing.
pub fn boot_id() -> io::Result<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let counter: u32 = hklm
        .open_subkey_with_flags(BOOT_ID_KEY, KEY_QUERY_VALUE | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value("BootId"))?;

    // The product key is created non-volatile first: created in one step with the volatile subkey, it would be
    // volatile too, and a volatile key cannot hold the permanent account markers.
    let (product, _) =
        hklm.create_subkey_with_flags(super::reg::PRODUCT_KEY, KEY_READ | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY)?;
    let (volatile, disposition) = product.create_subkey_with_options_flags(
        VOLATILE_SUBKEY,
        REG_OPTION_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
    )?;
    if matches!(disposition, RegDisposition::REG_CREATED_NEW_KEY) {
        let boot_time = wall_now() - (interrupt_time_ms() / 1000) as i64;
        volatile.set_value(BOOT_TIME_VALUE, &(boot_time as u64))?;
        return Ok(format_boot_id(counter, boot_time));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match volatile.get_value::<u64, _>(BOOT_TIME_VALUE) {
            Ok(t) => return Ok(format_boot_id(counter, t as i64)),
            Err(e) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    e.kind(),
                    "the boot time was not recorded in the registry",
                ))
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Both clocks and the boot ID. The boot ID is read once per process and cached.
///
/// When the boot ID cannot be read, a random per-process stand-in is used (and the real one is tried again on the
/// next call): every deadline from another process or an earlier boot then counts as passed, which fails closed.
pub fn now() -> Now {
    static CACHED: OnceLock<String> = OnceLock::new();
    static FALLBACK: OnceLock<String> = OnceLock::new();
    static TRYING: Mutex<()> = Mutex::new(());

    let boot_id = match CACHED.get() {
        Some(id) => id.clone(),
        None => {
            let _one_at_a_time = TRYING.lock().unwrap_or_else(|p| p.into_inner());
            match CACHED.get() {
                Some(id) => id.clone(),
                None => match boot_id() {
                    Ok(id) => CACHED.get_or_init(|| id).clone(),
                    Err(e) => {
                        log::warn!(target: "time", "the boot ID could not be read: {e}");
                        FALLBACK
                            .get_or_init(|| {
                                let bytes = crate::util::random_bytes::<12>().unwrap_or([0; 12]);
                                format!("unknown-{}", crate::util::hex(&bytes))
                            })
                            .clone()
                    }
                },
            }
        }
    };
    Now {
        wall: wall_now(),
        interrupt_ms: interrupt_time_ms(),
        boot_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_time_is_monotonic() {
        let a = interrupt_time_ms();
        std::thread::sleep(Duration::from_millis(30));
        let b = interrupt_time_ms();
        assert!(a > 0);
        assert!(b >= a + 20, "{a} then {b}");
    }

    /// Decision 81: a real reading brackets the wall clock between two reads of the interrupt clock, and readings
    /// taken back to back never read as a change. Read-only.
    #[test]
    fn back_to_back_readings_are_not_a_change() {
        let mut w = crate::clock::ClockWatch::default();
        for _ in 0..200 {
            let r = precise_reading();
            assert!(r.before <= r.after && r.wall > 0, "{r:?}");
            assert!(!w.read(r), "{r:?}");
        }
    }

    #[test]
    fn boot_id_format() {
        assert_eq!(format_boot_id(0x2a, 0x6750_0000), "0000002a0000000067500000");
        assert_eq!(format_boot_id(1, 1_765_000_000).len(), 24);
    }

    /// Reads the boot counter only (no registry write).
    #[test]
    fn boot_counter_is_readable() {
        let counter: u32 = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(BOOT_ID_KEY, KEY_QUERY_VALUE | KEY_WOW64_64KEY)
            .and_then(|k| k.get_value("BootId"))
            .expect("BootId");
        assert!(counter > 0);
    }

    // Lab: run as SYSTEM on the test VM. Creates HKLM\SOFTWARE\ITKJ\JIT\Volatile and checks that the boot ID is
    // stable across calls and processes within a boot, has 24 hex digits, and changes after a restart.
    #[test]
    #[ignore]
    fn boot_id_is_stable_within_a_boot() {
        let a = boot_id().expect("boot id");
        let b = boot_id().expect("boot id");
        assert_eq!(a, b);
        assert!(crate::util::is_hex_of_len(&a, 12));
        assert_eq!(now().boot_id, a);
    }
}
