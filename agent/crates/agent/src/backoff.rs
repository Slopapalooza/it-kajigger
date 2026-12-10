//! Reconnect backoff: 2 seconds doubling to 5 minutes, with jitter.

use std::time::Duration;

pub const BASE: Duration = Duration::from_secs(2);
pub const MAX: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct Backoff {
    attempt: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff::new()
    }
}

impl Backoff {
    pub fn new() -> Backoff {
        Backoff { attempt: 0 }
    }

    /// Call after a successful connection.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// The delay before the next attempt.
    pub fn next_delay(&mut self) -> Duration {
        let d = delay_for(self.attempt, fastrand::f64());
        self.attempt = self.attempt.saturating_add(1);
        d
    }
}

/// The delay without jitter for a zero-based attempt number.
pub fn nominal(attempt: u32) -> Duration {
    let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
    let secs = BASE.as_secs().saturating_mul(factor);
    Duration::from_secs(secs.min(MAX.as_secs()))
}

/// The delay for an attempt with `jitter` in `0.0..1.0` spreading it over
/// 75% to 125% of the nominal value, never above the maximum.
pub fn delay_for(attempt: u32, jitter: f64) -> Duration {
    let jitter = jitter.clamp(0.0, 1.0);
    let scaled = nominal(attempt).as_secs_f64() * (0.75 + 0.5 * jitter);
    Duration::from_secs_f64(scaled.min(MAX.as_secs_f64()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_from_two_seconds_to_five_minutes() {
        let expected = [2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300];
        for (attempt, secs) in expected.iter().enumerate() {
            assert_eq!(nominal(attempt as u32), Duration::from_secs(*secs), "attempt {attempt}");
        }
        assert_eq!(nominal(63), MAX);
        assert_eq!(nominal(64), MAX);
        assert_eq!(nominal(u32::MAX), MAX);
    }

    #[test]
    fn jitter_stays_in_bounds() {
        for attempt in 0..20 {
            let n = nominal(attempt).as_secs_f64();
            let low = delay_for(attempt, 0.0).as_secs_f64();
            let high = delay_for(attempt, 1.0).as_secs_f64();
            assert!((low - n * 0.75).abs() < 1e-6);
            assert!(high <= MAX.as_secs_f64() + 1e-9);
            assert!(high >= low);
        }
        assert_eq!(delay_for(0, 0.5), Duration::from_secs(2));
        // Out-of-range jitter is clamped.
        assert_eq!(delay_for(0, 7.0), delay_for(0, 1.0));
    }

    #[test]
    fn sequence_grows_and_resets() {
        let mut b = Backoff::new();
        let first = b.next_delay();
        assert!(first >= Duration::from_millis(1500) && first <= Duration::from_millis(2500));
        for _ in 0..20 {
            let d = b.next_delay();
            assert!(d <= MAX);
        }
        assert!(b.next_delay() >= Duration::from_secs(225));
        b.reset();
        assert!(b.next_delay() <= Duration::from_millis(2500));
    }
}
