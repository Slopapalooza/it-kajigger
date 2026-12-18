//! RFC 3339 UTC timestamps (the only time format on the wire).

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Current time as `2026-01-31T12:00:00Z`.
pub fn now_rfc3339() -> String {
    format_rfc3339(OffsetDateTime::now_utc())
}

/// Formats a timestamp with whole-second precision in UTC.
pub fn format_rfc3339(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    let t = t.replace_nanosecond(0).unwrap_or(t);
    t.format(&Rfc3339)
        .unwrap_or_else(|_| String::from("1970-01-01T00:00:00Z"))
}

/// Seconds since the Unix epoch to RFC 3339, or `None` when out of range.
pub fn unix_to_rfc3339(secs: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(secs).ok().map(format_rfc3339)
}

/// Parses an RFC 3339 timestamp.
pub fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

/// How far in the future a stored time may lie before it counts as written by a clock that ran ahead.
pub const FUTURE_TOLERANCE: time::Duration = time::Duration::minutes(10);

/// Whether at least `period` passed since the stored time `at` (D3-11). A time more than [`FUTURE_TOLERANCE`] in the
/// future was written while the clock ran ahead (later corrected): it counts as long past, so daily work is not held
/// back until the clock catches up with it.
pub fn period_passed(at: OffsetDateTime, now: OffsetDateTime, period: time::Duration) -> bool {
    now - at >= period || at - now > FUTURE_TOLERANCE
}

/// Whether the stored time `at` lies within `period` before `now` (and not far in the future, see [`period_passed`]).
pub fn within(at: OffsetDateTime, now: OffsetDateTime, period: time::Duration) -> bool {
    !period_passed(at, now, period)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_from_a_clock_that_ran_ahead_counts_as_long_past() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let day = time::Duration::hours(24);
        assert!(!period_passed(now - time::Duration::hours(23), now, day));
        assert!(period_passed(now - day, now, day));
        assert!(!period_passed(now + time::Duration::minutes(5), now, day), "small skew");
        assert!(period_passed(now + time::Duration::days(300), now, day), "a clock that ran ahead");
        assert!(within(now - time::Duration::hours(1), now, day));
        assert!(!within(now + time::Duration::days(300), now, day));
    }

    #[test]
    fn formats_whole_seconds_in_utc() {
        assert_eq!(unix_to_rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(unix_to_rfc3339(1_700_000_000).as_deref(), Some("2023-11-14T22:13:20Z"));
    }

    #[test]
    fn round_trips() {
        let now = now_rfc3339();
        let parsed = parse_rfc3339(&now).expect("parse");
        assert_eq!(format_rfc3339(parsed), now);
        assert!(parse_rfc3339("yesterday").is_none());
    }
}
