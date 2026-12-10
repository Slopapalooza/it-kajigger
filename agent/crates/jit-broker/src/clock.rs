//! Time and boot (D15).
//!
//! Every deadline is held on two clocks: the wall clock (UTC, can be changed by an administrator or by time sync)
//! and the interrupt-time clock (`QueryInterruptTime`: milliseconds since boot, keeps counting through sleep and
//! hibernation, cannot be set). A deadline has passed when either clock says so. Interrupt time means nothing in
//! another boot, so a deadline from an earlier boot counts as passed.
//!
//! This file is pure logic; `sys::time` reads the clocks.

use serde::{Deserialize, Serialize};

/// A wall clock that moved backward by more than this, relative to what the journal saw, is a rollback.
pub const ROLLBACK_TOLERANCE_S: i64 = 300;

/// One reading of both clocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Now {
    /// Unix seconds (UTC).
    pub wall: i64,
    /// Milliseconds of interrupt time since boot.
    pub interrupt_ms: u64,
    pub boot_id: String,
}

impl Now {
    pub fn wall_text(&self) -> String {
        crate::util::rfc3339_unix(self.wall)
    }
}

/// A deadline on both clocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deadline {
    pub wall: i64,
    pub interrupt_ms: u64,
    pub boot_id: String,
}

impl Deadline {
    /// `secs` from `now` on both clocks.
    pub fn after(now: &Now, secs: u64) -> Deadline {
        Deadline {
            wall: now.wall.saturating_add(secs.min(i64::MAX as u64) as i64),
            interrupt_ms: now.interrupt_ms.saturating_add(secs.saturating_mul(1000)),
            boot_id: now.boot_id.clone(),
        }
    }

    /// A deadline given as a wall-clock time by the server, received at `received`. The interrupt-time part is
    /// what was left on the wall clock at receipt (never negative), capped at `cap_s` when given, so a device clock
    /// that is behind the server's cannot stretch the window beyond what policy allows.
    pub fn from_wall(target_wall: i64, received: &Now, cap_s: Option<u64>) -> Deadline {
        let mut left = target_wall.saturating_sub(received.wall).max(0) as u64;
        if let Some(cap) = cap_s {
            left = left.min(cap);
        }
        Deadline {
            wall: target_wall,
            interrupt_ms: received.interrupt_ms.saturating_add(left.saturating_mul(1000)),
            boot_id: received.boot_id.clone(),
        }
    }

    /// True when either clock passed the deadline, or the machine restarted since it was set.
    pub fn passed(&self, now: &Now) -> bool {
        self.boot_id != now.boot_id || now.wall >= self.wall || now.interrupt_ms >= self.interrupt_ms
    }

    /// Seconds left by the stricter clock; 0 when passed.
    pub fn remaining_s(&self, now: &Now) -> u64 {
        if self.passed(now) {
            return 0;
        }
        let by_wall = (self.wall - now.wall).max(0) as u64;
        let by_interrupt = (self.interrupt_ms - now.interrupt_ms) / 1000;
        by_wall.min(by_interrupt)
    }

    /// The earlier of two deadlines (by each clock separately).
    pub fn earliest(&self, other: &Deadline) -> Deadline {
        if self.boot_id != other.boot_id {
            // Deadlines from another boot have passed; keep the one from the older boot so it reads as passed.
            return self.clone();
        }
        Deadline {
            wall: self.wall.min(other.wall),
            interrupt_ms: self.interrupt_ms.min(other.interrupt_ms),
            boot_id: self.boot_id.clone(),
        }
    }

    /// This deadline plus `secs` on both clocks (closure grace).
    pub fn plus(&self, secs: u64) -> Deadline {
        Deadline {
            wall: self.wall.saturating_add(secs as i64),
            interrupt_ms: self.interrupt_ms.saturating_add(secs.saturating_mul(1000)),
            boot_id: self.boot_id.clone(),
        }
    }

    pub fn wall_text(&self) -> String {
        crate::util::rfc3339_unix(self.wall)
    }
}

/// The last clock reading the journal holds, to detect a wall clock that moved backward (D15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockMark {
    pub wall: i64,
    pub interrupt_ms: u64,
    pub boot_id: String,
}

impl From<&Now> for ClockMark {
    fn from(n: &Now) -> Self {
        ClockMark {
            wall: n.wall,
            interrupt_ms: n.interrupt_ms,
            boot_id: n.boot_id.clone(),
        }
    }
}

/// Whether `now` shows the wall clock moved backward by more than the tolerance since `mark`.
///
/// In the same boot the expected wall time is the mark plus the interrupt time that passed since (time does not
/// stop while asleep). Across a restart only the wall clock is known, so it must not be earlier than the mark.
pub fn rolled_back(mark: &ClockMark, now: &Now) -> bool {
    let expected = if mark.boot_id == now.boot_id {
        let elapsed_s = (now.interrupt_ms.saturating_sub(mark.interrupt_ms) / 1000) as i64;
        mark.wall.saturating_add(elapsed_s)
    } else {
        mark.wall
    };
    now.wall < expected - ROLLBACK_TOLERANCE_S
}

/// The newer of two marks by wall time, for keeping a high-water mark.
pub fn later_mark(a: &ClockMark, b: &ClockMark) -> ClockMark {
    if b.wall >= a.wall {
        b.clone()
    } else {
        a.clone()
    }
}

/// The least a clock change moves the wall clock against the interrupt clock between two readings (decision 77).
pub const CLOCK_CHANGE_MIN_MS: u64 = 50;

/// Slewing (time sync bending the wall clock's rate, never a step) moves the wall clock against the interrupt clock by
/// at most one millisecond in this many between readings; more is a change (decision 77).
pub const CLOCK_SLEW_DIVISOR: u64 = 50;

/// How old a reading must be before the watch also compares new readings with it (decision 81, W3V8-L2), so a change
/// made in steps that each stay under the allowance adds up over a second.
pub const CLOCK_ANCHOR_MS: u64 = 1_000;

/// 100 ns units per millisecond (FILETIME and interrupt time).
const TICKS_PER_MS: u64 = 10_000;

/// One reading of both clocks for [`ClockWatch`] (decision 81, nit 3 of the final verification): the interrupt clock
/// read just `before` and just `after` the wall clock (`wall`, FILETIME), all in 100 ns units. A thread switched out
/// between two of the reads widens the reading instead of moving it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub before: u64,
    pub wall: u64,
    pub after: u64,
}

impl Reading {
    /// A reading with no time between its reads: the wall clock `wall_ft` (FILETIME) at `interrupt_ms`.
    #[cfg(test)]
    pub fn exact(wall_ft: u64, interrupt_ms: u64) -> Reading {
        let at = interrupt_ms.saturating_mul(TICKS_PER_MS);
        Reading {
            before: at,
            wall: wall_ft,
            after: at,
        }
    }

    /// The interrupt clock when the reading ended, in milliseconds.
    pub fn interrupt_ms(&self) -> u64 {
        self.after / TICKS_PER_MS
    }
}

/// A reading as the watch keeps it: the wall clock less the interrupt clock lies between `lo` (against the read
/// after) and `hi` (against the read before), in 100 ns units, at interrupt time `at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    lo: i128,
    hi: i128,
    at: u64,
}

impl Kept {
    fn of(r: Reading) -> Kept {
        let wall = i128::from(r.wall);
        Kept {
            lo: wall - i128::from(r.after),
            hi: wall - i128::from(r.before),
            at: r.after,
        }
    }

    /// Whether the clocks moved apart between `self` and the later `now` by more than [`CLOCK_CHANGE_MIN_MS`] plus
    /// the slewing allowance: the least movement both readings allow, so both bracketing reads must agree.
    fn changed_by(&self, now: &Kept) -> bool {
        let moved = (now.lo - self.hi).max(self.lo - now.hi).max(0);
        let allowed = CLOCK_CHANGE_MIN_MS * TICKS_PER_MS + now.at.saturating_sub(self.at) / CLOCK_SLEW_DIVISOR;
        moved > i128::from(allowed)
    }
}

/// Watches the wall clock against the interrupt clock, which cannot be set (decision 77, lab item 14): an administrator,
/// time sync or a program that steps the wall clock moves the one against the other, while both keep counting through
/// sleep. Pure: the broker feeds it readings ([`crate::sys::time::precise_reading`]) at each native lease's watcher
/// round and at each creation notice, so while a native lease runs the readings are a second apart at most.
///
/// A reading is a change when the clocks moved apart by more than [`CLOCK_CHANGE_MIN_MS`] plus the slewing allowance
/// ([`CLOCK_SLEW_DIVISOR`]) since the last reading, or since a kept reading at least [`CLOCK_ANCHOR_MS`] old, so small
/// steps add up (decision 81). Each reading brackets the wall clock between two reads of the interrupt clock, and only
/// a movement both brackets show counts, so a thread switch is never a change. A change is dated between the reading it
/// was seen against and the one that saw it, and the comparisons start again from there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClockWatch {
    last: Option<Kept>,
    /// A reading at least [`CLOCK_ANCHOR_MS`] old, once there is one.
    anchor: Option<Kept>,
    /// The reading that becomes the anchor once it is old enough.
    next_anchor: Option<Kept>,
    /// The latest change seen, on the interrupt clock in milliseconds: the reading it was seen against and the reading
    /// that saw it.
    change: Option<(u64, u64)>,
}

impl ClockWatch {
    /// Takes a reading; returns whether it saw a change.
    pub fn read(&mut self, r: Reading) -> bool {
        let now = Kept::of(r);
        let against = [self.last, self.anchor]
            .into_iter()
            .flatten()
            .filter(|k| k.changed_by(&now))
            .map(|k| k.at)
            .min();
        self.last = Some(now);
        if let Some(from) = against {
            self.change = Some((from / TICKS_PER_MS, now.at / TICKS_PER_MS));
            self.anchor = None;
            self.next_anchor = Some(now);
            return true;
        }
        match self.next_anchor {
            Some(n) if now.at.saturating_sub(n.at) >= CLOCK_ANCHOR_MS * TICKS_PER_MS => {
                self.anchor = Some(n);
                self.next_anchor = Some(now);
            }
            Some(_) => {}
            None => self.next_anchor = Some(now),
        }
        false
    }

    /// [`ClockWatch::read`] of an exact reading: the wall clock `wall_ft` (FILETIME) at `interrupt_ms`.
    #[cfg(test)]
    pub fn read_at(&mut self, wall_ft: u64, interrupt_ms: u64) -> bool {
        self.read(Reading::exact(wall_ft, interrupt_ms))
    }

    /// Whether the wall clock may have changed at or after `since_ms` on the interrupt clock: the latest change seen
    /// was seen then or later (it lies somewhere between the reading it was seen against and the one that saw it, so
    /// it may lie after `since_ms`).
    pub fn changed_since(&self, since_ms: u64) -> bool {
        self.change.is_some_and(|(_, seen)| seen >= since_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now(wall: i64, ms: u64) -> Now {
        Now {
            wall,
            interrupt_ms: ms,
            boot_id: "b1".into(),
        }
    }

    #[test]
    fn a_deadline_passes_on_either_clock() {
        let d = Deadline::after(&now(1000, 10_000), 60);
        assert!(!d.passed(&now(1059, 69_000)));
        // Wall clock set forward.
        assert!(d.passed(&now(1060, 20_000)));
        // Wall clock set back, but interrupt time kept counting (sleep).
        assert!(d.passed(&now(900, 70_000)));
        // Another boot.
        assert!(d.passed(&Now {
            wall: 1001,
            interrupt_ms: 11_000,
            boot_id: "b2".into()
        }));
        assert_eq!(d.remaining_s(&now(1030, 15_000)), 30);
    }

    #[test]
    fn a_server_deadline_is_capped_on_the_interrupt_clock() {
        // The device clock is an hour behind: the wall part says 3900 s left, the cap says 300.
        let received = now(1000, 0);
        let d = Deadline::from_wall(4900, &received, Some(300));
        assert!(d.passed(&now(1400, 300_000)));
        assert!(!d.passed(&now(1200, 200_000)));
        // A deadline already past at receipt has no time left at all.
        let late = Deadline::from_wall(900, &received, Some(300));
        assert!(late.passed(&received));
    }

    #[test]
    fn rollback_is_measured_against_elapsed_time() {
        let mark = ClockMark {
            wall: 10_000,
            interrupt_ms: 1_000_000,
            boot_id: "b1".into(),
        };
        // 10 minutes later by interrupt time, wall clock shows only 2 minutes later: 8 minutes back.
        assert!(rolled_back(&mark, &now(10_120, 1_600_000)));
        // 4 minutes of drift is within tolerance.
        assert!(!rolled_back(&mark, &now(10_360, 1_600_000)));
        // Across a restart only the wall clock counts.
        let other = Now {
            wall: 9_600,
            interrupt_ms: 5_000,
            boot_id: "b2".into(),
        };
        assert!(rolled_back(&mark, &other));
        let fine = Now {
            wall: 9_800,
            interrupt_ms: 5_000,
            boot_id: "b2".into(),
        };
        assert!(!rolled_back(&mark, &fine));
    }

    #[test]
    fn earliest_takes_each_clock_separately() {
        let a = Deadline {
            wall: 100,
            interrupt_ms: 9_000,
            boot_id: "b1".into(),
        };
        let b = Deadline {
            wall: 200,
            interrupt_ms: 5_000,
            boot_id: "b1".into(),
        };
        let e = a.earliest(&b);
        assert_eq!((e.wall, e.interrupt_ms), (100, 5_000));
    }

    /// 2026-12-08 in FILETIME (100 ns since 1601).
    const FT: u64 = 134_000_000_000_000_000;
    const MS: u64 = 10_000;

    #[test]
    fn a_stepped_wall_clock_is_a_change_and_slewing_is_not() {
        // Decision 77, lab item 14: the wall clock read against the interrupt clock, a second apart.
        let mut w = ClockWatch::default();
        assert!(!w.read_at(FT, 1_000), "the first reading has nothing to compare with");
        assert!(!w.read_at(FT + 1_000 * MS, 2_000), "steady");
        assert!(!w.changed_since(0));
        // Slewing: 60 ms over a second is within 50 ms plus 2 %.
        assert!(!w.read_at(FT + 2_060 * MS, 3_000));
        // The lab's step: the wall clock set back 5 s.
        assert!(w.read_at(FT + 3_060 * MS - 5_000 * MS, 4_000));
        assert!(
            w.changed_since(3_000) && w.changed_since(4_000),
            "it may lie anywhere after the reading before"
        );
        assert!(!w.changed_since(4_001));
        // Steady again in the new frame; the change stays dated.
        assert!(!w.read_at(FT + 4_060 * MS - 5_000 * MS, 5_000));
        assert!(w.changed_since(3_500) && !w.changed_since(5_000));
        // A forward step, and one just past the least change.
        assert!(w.read_at(FT + 15_060 * MS - 5_000 * MS, 6_000));
        assert!(w.changed_since(5_500));
        let mut w = ClockWatch::default();
        w.read_at(FT, 1_000);
        assert!(
            !w.read_at(FT + 1_070 * MS, 2_000),
            "70 ms over a second: 50 ms plus 20 ms of slewing"
        );
        assert!(
            w.read_at(FT + 2_141 * MS, 3_000),
            "71 ms more over the next second is a change"
        );
        // Readings far apart allow more slewing: a minute allows 1.25 s, two minutes 2.45 s.
        let mut w = ClockWatch::default();
        w.read_at(FT, 0);
        assert!(!w.read_at(FT + 61_000 * MS, 60_000));
        assert!(w.read_at(FT + 61_000 * MS + 120_000 * MS + 3_000 * MS, 180_000));
        // Sleep: both clocks keep counting, so no change.
        let mut w = ClockWatch::default();
        w.read_at(FT, 1_000);
        assert!(!w.read_at(FT + 3_600_000 * MS, 3_601_000));
    }

    /// Decision 81 (W3V8-L2): a change made in steps that each stay under the allowance between two readings adds up
    /// against a reading at least a second old.
    #[test]
    fn small_steps_add_up_over_a_second() {
        let mut w = ClockWatch::default();
        let mut seen_at = None;
        // A reading every 100 ms (the fast watcher round), the wall clock set back 40 ms at each.
        for t in 0..=30u64 {
            let wall = FT + t * 100 * MS - t * 40 * MS;
            if w.read_at(wall, 1_000 + t * 100) && seen_at.is_none() {
                seen_at = Some(t);
            }
        }
        let t = seen_at.expect("40 ms a step, every 100 ms, is a change");
        assert!(t <= 21, "seen within about two seconds, at step {t}");
        // Each step alone is within the allowance between two readings.
        let mut once = ClockWatch::default();
        once.read_at(FT, 1_000);
        assert!(!once.read_at(FT + 100 * MS - 40 * MS, 1_100));
        // Steady readings every 100 ms for minutes never are.
        let mut steady = ClockWatch::default();
        assert!((0..3_000u64).all(|t| !steady.read_at(FT + t * 100 * MS, 1_000 + t * 100)));
    }

    /// Decision 81 (nit 3 of the final verification): the wall clock is read between two reads of the interrupt
    /// clock, and a change counts only when both brackets show it, so a thread switched out between two reads is
    /// never a change; a real step is, however wide the bracket.
    #[test]
    fn a_thread_switch_between_the_reads_is_not_a_change() {
        let i = |ms: u64| ms * MS;
        let mut w = ClockWatch::default();
        assert!(!w.read(Reading::exact(FT, 1_000)));
        // Switched out for 80 ms between the first interrupt read and the wall read: the wall clock is 80 ms late
        // against `before`, on time against `after`.
        assert!(!w.read(Reading {
            before: i(2_000),
            wall: FT + 1_080 * MS,
            after: i(2_080),
        }));
        // Switched out between the wall read and the second interrupt read.
        assert!(!w.read(Reading {
            before: i(3_000),
            wall: FT + 2_000 * MS,
            after: i(3_090),
        }));
        assert!(!w.read(Reading::exact(FT + 3_000 * MS, 4_000)));
        assert!(!w.changed_since(0));
        // A 5 s step read with an 80 ms switch in it is a change.
        assert!(w.read(Reading {
            before: i(5_000),
            wall: FT + 4_000 * MS - 5_000 * MS,
            after: i(5_080),
        }));
        assert!(w.changed_since(5_000));
        assert_eq!(
            Reading {
                before: 1,
                wall: 2,
                after: 30_000
            }
            .interrupt_ms(),
            3
        );
    }
}
