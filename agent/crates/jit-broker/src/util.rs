//! Small helpers shared by every part of the broker: text from untrusted sources, hex, IDs, and RFC 3339 times.

use ring::rand::{SecureRandom, SystemRandom};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Longest text taken from a file or a message (contract section 5.1).
pub const MAX_TEXT: usize = 512;

/// Cuts untrusted text to [`MAX_TEXT`] characters and removes control characters (newlines included), so it can
/// be shown or logged as plain text without forging lines or terminal sequences.
pub fn clean_text(s: &str) -> String {
    clean_text_max(s, MAX_TEXT)
}

pub fn clean_text_max(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Unicode direction overrides can make a file name read differently than it is (`gpj.exe` shown as `exe.jpg`).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Lowercase hex of exactly `len` bytes.
pub fn is_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len * 2 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_sha256_hex(s: &str) -> bool {
    is_hex_of_len(s, 32)
}

/// A fresh random UUID (version 4) in its hyphenated lowercase form.
pub fn new_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A UUID in exactly the hyphenated lowercase form [`new_uuid`] makes. IDs that end up in file names, task names,
/// and account comments are checked with this first.
pub fn is_uuid(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::parse_str(s).is_ok_and(|u| u.hyphenated().to_string() == s)
}

/// `N` bytes from the system's cryptographic random generator.
pub fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| anyhow::anyhow!("the random number generator failed"))?;
    Ok(out)
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn rfc3339_unix(secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(secs)
        .map(rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    if s.len() > 64 {
        return None;
    }
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

/// Unix seconds of an RFC 3339 time.
pub fn parse_unix(s: &str) -> Option<i64> {
    parse_rfc3339(s).map(|t| t.unix_timestamp())
}

/// `0x` and 16 hex digits (contract section 5: `requester.logon_id`).
pub fn logon_id_text(luid: u64) -> String {
    format!("0x{luid:016x}")
}

/// A SID in its `S-1-...` text form (plain syntax check, no lookup).
pub fn is_sid(s: &str) -> bool {
    s.len() <= 184
        && s.starts_with("S-1-")
        && s.len() > 4
        && s[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.len() <= 20 && part.bytes().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_is_cut_and_cleaned() {
        assert_eq!(clean_text("a\r\nb\u{1b}[31mc"), "ab[31mc");
        assert_eq!(clean_text("evil\u{202E}exe.jpg"), "evilexe.jpg");
        assert_eq!(clean_text(&"x".repeat(600)).len(), 512);
    }

    #[test]
    fn uuids_must_be_canonical() {
        let u = new_uuid();
        assert!(is_uuid(&u));
        assert!(!is_uuid(&u.to_uppercase()));
        assert!(!is_uuid("..\\..\\x"));
        assert!(!is_uuid(&format!("{{{u}}}")));
    }

    #[test]
    fn times_round_trip() {
        let t = parse_unix("2026-12-06T18:00:00Z").unwrap();
        assert_eq!(rfc3339_unix(t), "2026-12-06T18:00:00Z");
        assert!(parse_rfc3339("yesterday").is_none());
    }

    #[test]
    fn sid_syntax() {
        assert!(is_sid("S-1-5-21-1-2-3-1001"));
        assert!(is_sid("S-1-5-18"));
        assert!(!is_sid("S-1-5-"));
        assert!(!is_sid("S-1-5-x"));
        assert!(!is_sid("S-1-"));
    }

    #[test]
    fn logon_ids_have_16_digits() {
        assert_eq!(logon_id_text(0xa1b2c3), "0x0000000000a1b2c3");
    }

    #[test]
    fn hex_checks() {
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert_eq!(hex(&[0, 255]), "00ff");
    }
}
