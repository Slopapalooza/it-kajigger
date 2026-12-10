//! Pure rules for signature evidence (contract D28, plan decision 8): how a revocation check from the local cache
//! changes the signature state, where the signature came from, and how a signer's name compares with what a Windows
//! prompt showed as the verified publisher. Nothing here calls Windows, so all of it is unit-tested.

use crate::wire::signature_state;

/// `signature.revocation` (D28).
pub mod revocation {
    /// The local certificate cache says no certificate of the chain is revoked.
    pub const GOOD: &str = "good";
    /// A certificate of the chain is revoked; the signature is then `invalid`.
    pub const REVOKED: &str = "revoked";
    /// Revocation was not checked, because the signature was not otherwise valid (no chain to check).
    pub const NOT_CHECKED: &str = "not_checked";
    /// The local cache cannot tell, and the broker opens no network connection to ask (D1).
    pub const OFFLINE: &str = "offline";
}

/// `signature.source` (D28).
pub mod source {
    pub const EMBEDDED: &str = "embedded";
    pub const CATALOG: &str = "catalog";
}

/// `WinVerifyTrust` results of a revocation check.
pub mod codes {
    pub const CERT_E_REVOKED: u32 = 0x800B_010C;
    pub const CERT_E_REVOCATION_FAILURE: u32 = 0x800B_010E;
    pub const CRYPT_E_REVOKED: u32 = 0x8009_2010;
    pub const CRYPT_E_NO_REVOCATION_CHECK: u32 = 0x8009_2012;
    pub const CRYPT_E_REVOCATION_OFFLINE: u32 = 0x8009_2013;
}

/// Error bits of a chain element's trust status (`CERT_TRUST_STATUS.dwErrorStatus`) that speak about revocation.
pub mod chain_status {
    pub const IS_REVOKED: u32 = 0x0000_0004;
    pub const REVOCATION_STATUS_UNKNOWN: u32 = 0x0000_0040;
    pub const IS_OFFLINE_REVOCATION: u32 = 0x0100_0000;
}

/// What the certificate chains of a signature say about revocation, read from the chains themselves (security
/// review F2): Windows' default policy accepts a chain whose revocation status is unknown, so the result code alone
/// cannot tell `good` from "nobody checked".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainRevocation {
    /// Every certificate below the root has revocation information, and it says not revoked.
    Good,
    /// A certificate is revoked.
    Revoked,
    /// Anything else: no chain, no revocation information, or a status that is unknown or offline.
    Unknown,
}

/// One certificate of a chain below its root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainElement {
    /// `CERT_TRUST_STATUS.dwErrorStatus`.
    pub error_status: u32,
    /// `CERT_REVOCATION_INFO.dwRevocationResult`, when Windows recorded revocation information.
    pub revocation_result: Option<u32>,
}

/// What one chain's certificates below the root say about revocation. An empty list is `Unknown`.
pub fn chain_revocation(below_root: &[ChainElement]) -> ChainRevocation {
    use chain_status::*;
    if below_root.is_empty() {
        return ChainRevocation::Unknown;
    }
    let revoked = |e: &ChainElement| {
        e.error_status & IS_REVOKED != 0
            || matches!(
                e.revocation_result,
                Some(codes::CRYPT_E_REVOKED | codes::CERT_E_REVOKED)
            )
    };
    let good = |e: &ChainElement| {
        e.error_status & (REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION) == 0 && e.revocation_result == Some(0)
    };
    if below_root.iter().any(revoked) {
        ChainRevocation::Revoked
    } else if below_root.iter().all(good) {
        ChainRevocation::Good
    } else {
        ChainRevocation::Unknown
    }
}

/// Two chains together (the signer's and the timestamp's): revoked if either is, good only if both are.
pub fn both(a: ChainRevocation, b: ChainRevocation) -> ChainRevocation {
    use ChainRevocation::*;
    match (a, b) {
        (Revoked, _) | (_, Revoked) => Revoked,
        (Good, Good) => Good,
        _ => Unknown,
    }
}

/// What a second `WinVerifyTrust` pass, with revocation checked for the whole chain from the local cache only,
/// makes of a signature whose first pass (no revocation check) gave `base` (a [`signature_state`] value).
///
/// - Only a `trusted` signature is checked again; any other state keeps its value with `not_checked`, except that a
///   first pass that already reported a revoked certificate is `invalid` and `revoked`.
/// - `second` is the second pass's result code and what its chains say ([`chain_revocation`]); both count.
/// - `trusted`, a clean result, and chains that are `Good`: `trusted`, `good`.
/// - A revoked certificate, by the code or by a chain: `invalid`, `revoked` (D28: a revoked certificate makes the
///   signature invalid).
/// - The cache cannot tell, by the code or by a chain (a clean result with an unknown chain is Windows' default
///   offline policy at work, F2): `trusted`, `offline`. The signature is valid as far as the device can know;
///   approvers and rules see that revocation is unknown.
/// - Any other failure of the second pass, which the first pass did not report, means the two passes disagree about
///   the same open file: `error`, `not_checked`. Never `trusted`.
pub fn with_revocation(
    base: &'static str,
    base_result: u32,
    second: Option<(u32, ChainRevocation)>,
) -> (&'static str, &'static str) {
    use codes::*;
    if matches!(base_result, CERT_E_REVOKED | CRYPT_E_REVOKED) {
        return (signature_state::INVALID, revocation::REVOKED);
    }
    if base != signature_state::TRUSTED {
        return (base, revocation::NOT_CHECKED);
    }
    match second {
        Some((CERT_E_REVOKED | CRYPT_E_REVOKED, _)) | Some((_, ChainRevocation::Revoked)) => {
            (signature_state::INVALID, revocation::REVOKED)
        }
        Some((0, ChainRevocation::Good)) => (signature_state::TRUSTED, revocation::GOOD),
        Some((0, ChainRevocation::Unknown)) => (signature_state::TRUSTED, revocation::OFFLINE),
        Some((CERT_E_REVOCATION_FAILURE | CRYPT_E_NO_REVOCATION_CHECK | CRYPT_E_REVOCATION_OFFLINE, _)) => {
            (signature_state::TRUSTED, revocation::OFFLINE)
        }
        Some(_) | None => (signature_state::ERROR, revocation::NOT_CHECKED),
    }
}

/// The value of attribute `key` (`CN`, `O`, ...) in a certificate name as `CertNameToStrW` writes it with
/// `CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG` (`CN=Name, O="Org, Inc.", C=US`). Quoted values may hold commas
/// and doubled quotes. `None` when the attribute is absent, appears more than once, or the name does not parse.
pub fn name_attribute(name: &str, key: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for (k, v) in parse_name(name)? {
        if k.eq_ignore_ascii_case(key) {
            if found.is_some() {
                return None;
            }
            found = Some(v);
        }
    }
    found
}

/// Splits an X.500 name string into attributes. `None` when it does not parse.
fn parse_name(name: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut chars = name.chars().peekable();
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        loop {
            match chars.next()? {
                '=' => break,
                c if c.is_ascii_alphanumeric() || c == '.' => key.push(c),
                _ => return None,
            }
        }
        if key.is_empty() {
            return None;
        }
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        value.push('"');
                    }
                    '"' => break,
                    c => value.push(c),
                }
            }
            match chars.next() {
                None => {}
                Some(',') | Some(';') => {}
                Some(_) => return None,
            }
        } else {
            for c in chars.by_ref() {
                if c == ',' || c == ';' {
                    break;
                }
                value.push(c);
            }
            value = value.trim_end().to_string();
        }
        out.push((key, value));
    }
    Some(out)
}

/// Whether a signer is Windows itself: a `trusted` signature whose signer certificate's name is exactly
/// `CN=Microsoft Windows` with `O=Microsoft Corporation`. Used to tell Windows' own credential providers from others.
pub fn is_windows_signer(state: &str, subject: Option<&str>) -> bool {
    state == signature_state::TRUSTED
        && subject.is_some_and(|s| {
            name_attribute(s, "CN").as_deref() == Some("Microsoft Windows")
                && name_attribute(s, "O").as_deref() == Some("Microsoft Corporation")
        })
}

/// Compares a publisher name the prompt showed with the signer's common name: both cleaned like any text from a file,
/// runs of white space folded, then equal ignoring case. Empty names never match.
pub fn same_publisher(shown: &str, signer_cn: &str) -> bool {
    let norm = |s: &str| {
        crate::util::clean_text(s)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let (a, b) = (norm(shown), norm(signer_cn));
    !a.is_empty() && a == b
}

/// D28's publisher consistency for a native prompt, from what the prompt showed and what the broker verified on the
/// file it opened:
/// - Windows showed a verified publisher: the broker's signature is `trusted` and its signer's common name is the
///   publisher shown.
/// - Windows showed no verified publisher: the broker found no valid signature (`unsigned`, `invalid`, or
///   `untrusted_root`). A signature the broker could not judge (`error`) is not consistent with anything (security
///   review F7).
/// - Whether the publisher was verified was not read (`None`): not checked, so never inconsistent by itself (contract
///   item 88; WS5 review B3: the prompt's verified-publisher marker is not read yet). What can still be compared is:
///   where the broker found a `trusted` signature with a common name and the prompt showed a publisher name, the two
///   must be the same, so a prompt that shows another name (or its word for "unknown") for a signed file is
///   inconsistent. A signature the broker could not judge (`error`) stays inconsistent (F7). Not caught without the
///   marker: a file the broker found unsigned while the prompt shows a publisher (R2's signed copy naming an unsigned
///   file); the first-process comparison is what catches that.
///
/// `publisher_verified` comes from the prompt's automation state, never from its English wording (section 11.3).
pub fn publisher_consistent(
    publisher_verified: Option<bool>,
    publisher_shown: Option<&str>,
    state: &str,
    subject: Option<&str>,
) -> bool {
    let cn = || subject.and_then(|s| name_attribute(s, "CN"));
    match publisher_verified {
        Some(true) => {
            state == signature_state::TRUSTED
                && match (publisher_shown, cn()) {
                    (Some(shown), Some(cn)) => same_publisher(shown, &cn),
                    _ => false,
                }
        }
        Some(false) => matches!(
            state,
            signature_state::UNSIGNED | signature_state::INVALID | signature_state::UNTRUSTED_ROOT
        ),
        None => {
            let shown = publisher_shown.filter(|s| !crate::util::clean_text(s).is_empty());
            match (state, shown, cn()) {
                (signature_state::ERROR, _, _) => false,
                (signature_state::TRUSTED, Some(shown), Some(cn)) => same_publisher(shown, &cn),
                _ => true,
            }
        }
    }
}

/// The signature state of a first pass (the tests read it here rather than from `parse`).
#[cfg(test)]
pub fn state_of(result: u32, timestamped: bool) -> &'static str {
    super::parse::signature_state_of(result, timestamped)
}

#[cfg(test)]
mod tests {
    use super::codes::*;
    use super::*;
    use crate::evidence::parse::trust::{
        CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE,
    };

    /// F2: `good` only when every certificate below the root has revocation information that says so.
    #[test]
    fn chains_say_what_was_checked() {
        use chain_status::*;
        use ChainRevocation::*;
        let ok = ChainElement {
            error_status: 0,
            revocation_result: Some(0),
        };
        assert_eq!(chain_revocation(&[ok, ok]), Good);
        assert_eq!(chain_revocation(&[]), Unknown);
        let none = ChainElement {
            revocation_result: None,
            ..ok
        };
        assert_eq!(chain_revocation(&[ok, none]), Unknown);
        for bits in [REVOCATION_STATUS_UNKNOWN, IS_OFFLINE_REVOCATION] {
            let e = ChainElement {
                error_status: bits,
                ..ok
            };
            assert_eq!(chain_revocation(&[e, ok]), Unknown);
        }
        let offline = ChainElement {
            error_status: REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION,
            revocation_result: Some(CRYPT_E_REVOCATION_OFFLINE),
        };
        assert_eq!(chain_revocation(&[offline]), Unknown);
        let revoked = ChainElement {
            error_status: IS_REVOKED,
            revocation_result: None,
        };
        assert_eq!(chain_revocation(&[ok, revoked]), Revoked);
        let revoked_result = ChainElement {
            error_status: 0,
            revocation_result: Some(CRYPT_E_REVOKED),
        };
        assert_eq!(chain_revocation(&[revoked_result, offline]), Revoked);
        assert_eq!(both(Good, Good), Good);
        assert_eq!(both(Good, Unknown), Unknown);
        assert_eq!(both(Unknown, Revoked), Revoked);
    }

    /// Plan item 46: valid, invalid, unsigned, revoked and offline, each with its revocation value.
    #[test]
    fn signature_states_with_revocation() {
        let trusted = state_of(0, false);
        assert_eq!(trusted, "trusted");
        use ChainRevocation::{Good, Revoked, Unknown};
        assert_eq!(with_revocation(trusted, 0, Some((0, Good))), ("trusted", "good"));
        // F2: a clean result whose chain has no revocation answer is Windows' offline policy, not `good`.
        assert_eq!(with_revocation(trusted, 0, Some((0, Unknown))), ("trusted", "offline"));
        assert_eq!(with_revocation(trusted, 0, Some((0, Revoked))), ("invalid", "revoked"));
        for chain in [Good, Unknown] {
            assert_eq!(
                with_revocation(trusted, 0, Some((CERT_E_REVOKED, chain))),
                ("invalid", "revoked")
            );
            assert_eq!(
                with_revocation(trusted, 0, Some((CRYPT_E_REVOKED, chain))),
                ("invalid", "revoked")
            );
        }
        for offline in [
            CERT_E_REVOCATION_FAILURE,
            CRYPT_E_NO_REVOCATION_CHECK,
            CRYPT_E_REVOCATION_OFFLINE,
        ] {
            assert_eq!(
                with_revocation(trusted, 0, Some((offline, Unknown))),
                ("trusted", "offline")
            );
            assert_eq!(
                with_revocation(trusted, 0, Some((offline, Good))),
                ("trusted", "offline")
            );
        }
        // The second pass disagrees with the first on the same handle: never trusted.
        assert_eq!(
            with_revocation(trusted, 0, Some((TRUST_E_BAD_DIGEST, Good))),
            ("error", "not_checked")
        );
        assert_eq!(with_revocation(trusted, 0, None), ("error", "not_checked"));

        // Not otherwise valid: nothing to check revocation against.
        let invalid = state_of(TRUST_E_BAD_DIGEST, true);
        assert_eq!(invalid, "invalid", "altered content fails whatever the chain says");
        assert_eq!(
            with_revocation(invalid, TRUST_E_BAD_DIGEST, None),
            ("invalid", "not_checked")
        );
        let unsigned = state_of(TRUST_E_NOSIGNATURE, false);
        assert_eq!(
            with_revocation(unsigned, TRUST_E_NOSIGNATURE, None),
            ("unsigned", "not_checked")
        );
        let root = state_of(CERT_E_UNTRUSTEDROOT, false);
        assert_eq!(
            with_revocation(root, CERT_E_UNTRUSTEDROOT, Some((0, Good))),
            ("untrusted_root", "not_checked")
        );
        let expired = state_of(CERT_E_EXPIRED, false);
        assert_eq!(
            with_revocation(expired, CERT_E_EXPIRED, None),
            ("invalid", "not_checked")
        );
        assert_eq!(
            state_of(CERT_E_EXPIRED, true),
            "error",
            "a timestamped signature never expires by itself"
        );
        // A revoked certificate the first pass already saw (an explicitly distrusted chain).
        assert_eq!(
            with_revocation(state_of(CERT_E_REVOKED, false), CERT_E_REVOKED, None),
            ("invalid", "revoked")
        );
    }

    #[test]
    fn certificate_names_parse() {
        let windows = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
        assert_eq!(name_attribute(windows, "CN").as_deref(), Some("Microsoft Windows"));
        assert_eq!(name_attribute(windows, "o").as_deref(), Some("Microsoft Corporation"));
        assert!(is_windows_signer("trusted", Some(windows)));
        assert!(!is_windows_signer("untrusted_root", Some(windows)));
        assert!(!is_windows_signer(
            "trusted",
            Some("CN=Microsoft Corporation, O=Microsoft Corporation")
        ));
        assert!(!is_windows_signer("trusted", Some("CN=Microsoft Windows, O=Contoso")));
        assert!(!is_windows_signer(
            "trusted",
            Some("CN=Microsoft Windows, CN=x, O=Microsoft Corporation")
        ));
        assert!(!is_windows_signer("trusted", None));

        let quoted = r#"CN="Contoso, Ltd.", O="Contoso ""Tools"" Ltd.", C=GB"#;
        assert_eq!(name_attribute(quoted, "CN").as_deref(), Some("Contoso, Ltd."));
        assert_eq!(name_attribute(quoted, "O").as_deref(), Some(r#"Contoso "Tools" Ltd."#));
        assert_eq!(name_attribute(quoted, "OU"), None);
        for bad in [r#"CN="open"#, "=x", r#"CN="a"b"#, "C N=x"] {
            assert_eq!(name_attribute(bad, "CN"), None, "{bad}");
        }
    }

    #[test]
    fn publisher_consistency_follows_d28() {
        let signer = Some("CN=Contoso Ltd, O=Contoso Ltd, C=GB");
        // Verified publisher shown, matching signer.
        assert!(publisher_consistent(Some(true), Some("Contoso Ltd"), "trusted", signer));
        assert!(publisher_consistent(
            Some(true),
            Some("  contoso   LTD "),
            "trusted",
            signer
        ));
        // Verified publisher shown, but another signer, no valid signature, or nothing shown.
        assert!(!publisher_consistent(Some(true), Some("Fabrikam"), "trusted", signer));
        assert!(!publisher_consistent(
            Some(true),
            Some("Contoso Ltd"),
            "invalid",
            signer
        ));
        assert!(!publisher_consistent(Some(true), Some("Contoso Ltd"), "trusted", None));
        assert!(!publisher_consistent(Some(true), None, "trusted", signer));
        assert!(!publisher_consistent(Some(true), Some(""), "trusted", Some("CN=, O=x")));
        // No verified publisher shown: consistent only without a valid signature.
        for state in ["unsigned", "invalid", "untrusted_root"] {
            assert!(
                publisher_consistent(Some(false), Some("Unknown"), state, signer),
                "{state}"
            );
        }
        // F7: a signature the broker could not judge is not "no valid signature".
        assert!(!publisher_consistent(Some(false), Some("Unknown"), "error", signer));
        assert!(!publisher_consistent(Some(false), None, "trusted", signer));
    }

    /// Contract item 88 (WS5 review B3): `None` means "not checked", never inconsistent by itself; the text comparison
    /// with a trusted signer still applies.
    #[test]
    fn an_unread_marker_is_not_checked() {
        let signer = Some("CN=Contoso Ltd, O=Contoso Ltd, C=GB");
        // The name shown is the trusted signer's: consistent.
        assert!(publisher_consistent(None, Some("contoso  ltd"), "trusted", signer));
        // Nothing to compare: consistent, whatever the file's state.
        for state in ["trusted", "unsigned", "invalid", "untrusted_root"] {
            assert!(publisher_consistent(None, None, state, signer), "{state}");
            assert!(publisher_consistent(None, Some(" "), state, signer), "{state}");
        }
        assert!(publisher_consistent(None, Some("Contoso Ltd"), "trusted", None));
        // A file without a valid signature, whatever name the prompt shows (not checked without the marker).
        for state in ["unsigned", "invalid", "untrusted_root"] {
            assert!(publisher_consistent(None, Some("Unknown"), state, signer), "{state}");
        }
        // The text comparison still applies: another name, or the prompt's "unknown", for a trusted signed file.
        assert!(!publisher_consistent(None, Some("Fabrikam"), "trusted", signer));
        assert!(!publisher_consistent(None, Some("Unknown"), "trusted", signer));
        // F7 still holds: a signature the broker could not judge.
        assert!(!publisher_consistent(None, None, "error", signer));
        // `true` and `false` keep their meaning.
        assert!(!publisher_consistent(
            Some(true),
            Some("Contoso Ltd"),
            "unsigned",
            signer
        ));
        assert!(!publisher_consistent(
            Some(false),
            Some("Contoso Ltd"),
            "trusted",
            signer
        ));
    }
}
