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

#[cfg(test)]
mod tests {
    use super::*;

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
