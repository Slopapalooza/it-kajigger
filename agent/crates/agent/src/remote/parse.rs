//! What the module's command line prints, and the one string the agent
//! builds for it.
//!
//! The program always exits with code 0, so the text on standard output is
//! the only answer there is. Everything here is a pure function.

use kajigger_common::policy::RemoteServer;
use kajigger_common::validate::clean_text;

/// Printed by `--password` when the password was stored.
pub const DONE: &str = "Done!";
/// Printed when the caller is not elevated or the program is not installed.
pub const ERR_PRIVILEGES: &str = "Installation and administrative privileges required!";
/// Printed when the build has its settings locked.
pub const ERR_SETTINGS_DISABLED: &str = "Settings are disabled!";
/// Printed by `--password` when the build forbids changing the permanent password.
pub const ERR_PASSWORD_DISABLED: &str = "Changing permanent password is disabled!";

/// The option that shows whether `--config` took.
pub const RENDEZVOUS_OPTION: &str = "custom-rendezvous-server";

/// The option holding the key the module checks session tokens with
/// (client fork, pass 2: "the device checks the token").
pub const TOKEN_KEY_OPTION: &str = "itkj-token-key";

/// The token key from the policy as it is written to the module: empty (no
/// key, the module does not check tokens), or standard base64 of a 32-byte
/// Ed25519 public key, as the server's `/remote/v1/token-key` serves it.
pub fn token_key(server: &RemoteServer) -> Result<String, String> {
    use base64::Engine;
    let key = server.token_key.trim();
    if key.is_empty() {
        return Ok(String::new());
    }
    match base64::engine::general_purpose::STANDARD.decode(key) {
        Ok(bytes) if bytes.len() == 32 && key.len() == 44 => Ok(key.to_string()),
        _ => Err("the session token key in the policy is not valid".to_string()),
    }
}

/// The error texts the module is known to print, in plain words.
pub fn known_error(output: &str) -> Option<&'static str> {
    if output.contains(ERR_PRIVILEGES) {
        Some("ITKJ Remote refused: it is not installed properly or the agent lacks administrative rights")
    } else if output.contains(ERR_SETTINGS_DISABLED) {
        Some("ITKJ Remote refused: its settings are locked in this build")
    } else if output.contains(ERR_PASSWORD_DISABLED) {
        Some("ITKJ Remote refused: changing the password is disabled in this build")
    } else {
        None
    }
}

/// The first line with text, without control characters, at most 200 characters.
fn first_line(output: &str) -> String {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    clean_text(line, 200, false)
}

/// Parses the output of `--get-id`: the ID and nothing else, apart from
/// surrounding whitespace. The rendezvous server accepts IDs from 6
/// characters; the module's own are 9 or 10 digits.
pub fn parse_id(output: &str) -> Result<String, String> {
    let id = output.trim();
    if (6..=20).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_digit()) {
        return Ok(id.to_string());
    }
    if let Some(known) = known_error(output) {
        return Err(known.to_string());
    }
    if id.is_empty() {
        Err("ITKJ Remote did not report its ID".to_string())
    } else {
        Err("ITKJ Remote reported an ID that is not a number".to_string())
    }
}

/// Checks the output of a switch that writes a setting (`--config`,
/// `--option <key> <value>`): it prints nothing when it worked.
pub fn check_silent(switch: &str, output: &str) -> Result<(), String> {
    if output.trim().is_empty() {
        return Ok(());
    }
    match known_error(output) {
        Some(known) => Err(known.to_string()),
        None => Err(format!(
            "ITKJ Remote answered {switch} unexpectedly: {}",
            first_line(output)
        )),
    }
}

/// Checks the output of `--password`: `Done!` when the password was stored
/// or cleared. The program's own words are not passed on unless they are one
/// of the known texts, so nothing it might echo can reach a log.
pub fn check_done(output: &str) -> Result<(), String> {
    if let Some(known) = known_error(output) {
        return Err(known.to_string());
    }
    if output.lines().any(|line| line.trim() == DONE) {
        Ok(())
    } else if output.trim().is_empty() {
        Err("ITKJ Remote did not confirm the password change (is its service running?)".to_string())
    } else {
        Err("ITKJ Remote did not confirm the password change".to_string())
    }
}

/// The value printed by `--option <key>`: one line, or nothing when the option is not set.
pub fn option_value(output: &str) -> Result<String, String> {
    match known_error(output) {
        Some(known) => Err(known.to_string()),
        None => Ok(output.trim().to_string()),
    }
}

/// What the setup file said went wrong, if it said so. On every run it
/// prints a few lines about itself (the program it unpacked, the Windows
/// version), which mean nothing; a failure is the line `Failed with error: ...`.
pub fn installer_complaint(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| line.to_ascii_lowercase().starts_with("failed"))
        .map(|line| clean_text(line, 200, false))
}

fn is_address(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':' | b'[' | b']'))
}

fn is_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// The report URL carries the device's credential (an HMAC the server made for this device), so it travels over
/// `https` only; plain `http` only when the agent's own server is plain `http` too (development).
fn is_api_url(s: &str, allow_plain_http: bool) -> bool {
    (s.starts_with("https://") || (allow_plain_http && s.starts_with("http://")))
        && s.len() <= 1000
        && s.bytes().all(|c| c.is_ascii_graphic() && !matches!(c, b',' | b'"'))
}

/// Builds the argument of `--config` from the policy's server values.
///
/// The module splits the string at commas and takes each part by its
/// prefix, so a value with a comma could set another field. Every value is
/// therefore checked against what it is supposed to be before it is used;
/// the result is passed to the program as one argument, never through a shell.
pub fn config_string(server: &RemoteServer, allow_plain_http: bool) -> Result<String, String> {
    let rendezvous = server.rendezvous.trim();
    let relay = server.relay.trim();
    let key = server.key.trim();
    let api = server.api.trim();
    if !is_address(rendezvous) {
        return Err("the rendezvous address in the policy is not valid".to_string());
    }
    if !is_key(key) {
        return Err("the server key in the policy is not valid".to_string());
    }
    if !relay.is_empty() && !is_address(relay) {
        return Err("the relay address in the policy is not valid".to_string());
    }
    // Without a report address the module sends no reports and no heartbeat, so the server could neither see a
    // connection nor close one when a technician ends the session.
    if api.is_empty() {
        return Err("the policy has no report URL".to_string());
    }
    if !is_api_url(api, allow_plain_http) {
        return Err("the report URL in the policy is not valid".to_string());
    }
    let config = format!("host={rendezvous},key={key},api={api},relay={relay}");
    // The module treats its argument like a renamed program file and drops a trailing ".exe".
    if config.to_ascii_lowercase().ends_with(".exe") {
        return Err("the relay address in the policy is not valid".to_string());
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_with_stray_whitespace_is_accepted() {
        assert_eq!(parse_id("123456789").as_deref(), Ok("123456789"));
        assert_eq!(parse_id("123456789\n").as_deref(), Ok("123456789"));
        assert_eq!(parse_id("123456789\r\n").as_deref(), Ok("123456789"));
        assert_eq!(parse_id("  1234567890 \t\r\n\r\n").as_deref(), Ok("1234567890"));
        assert_eq!(parse_id("123456").as_deref(), Ok("123456"));
    }

    #[test]
    fn anything_but_digits_is_rejected() {
        for bad in [
            "",
            "   \r\n",
            "12345",
            "123456789012345678901",
            "123 456 789",
            "123456789\n987654321",
            "ID: 123456789",
            "123456789a",
            "-123456789",
            "１２３４５６７８９",
            "BLUE-APP01",
            "Installation and administrative privileges required!",
        ] {
            assert!(parse_id(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_id("").unwrap_err(), "ITKJ Remote did not report its ID");
        assert_eq!(
            parse_id("hostname-as-id").unwrap_err(),
            "ITKJ Remote reported an ID that is not a number"
        );
        assert!(parse_id("Installation and administrative privileges required!\r\n")
            .unwrap_err()
            .contains("administrative rights"));
    }

    #[test]
    fn writes_must_be_silent() {
        assert_eq!(check_silent("--config", ""), Ok(()));
        assert_eq!(check_silent("--option approve-mode", "\r\n"), Ok(()));
        assert!(check_silent(
            "--option approve-mode",
            "Installation and administrative privileges required!\r\n"
        )
        .unwrap_err()
        .contains("administrative rights"));
        assert!(check_silent("--option approve-mode", "Settings are disabled!\n")
            .unwrap_err()
            .contains("settings are locked"));
        let odd = check_silent("--option approve-mode", "\r\n  something\u{7} new  \r\nsecond line").unwrap_err();
        assert_eq!(
            odd,
            "ITKJ Remote answered --option approve-mode unexpectedly: something new"
        );
        assert!(check_silent("--config", &"x".repeat(5000)).unwrap_err().len() < 300);
    }

    #[test]
    fn password_changes_must_be_confirmed() {
        assert_eq!(check_done("Done!"), Ok(()));
        assert_eq!(check_done("Done!\r\n"), Ok(()));
        assert_eq!(check_done("\r\n  Done!  \r\n"), Ok(()));
        assert!(check_done("").unwrap_err().contains("is its service running"));
        assert!(check_done("Settings are disabled!").unwrap_err().contains("locked"));
        assert!(check_done("Changing permanent password is disabled!")
            .unwrap_err()
            .contains("disabled in this build"));
        assert!(check_done("Installation and administrative privileges required!").is_err());
        // "Done!" must be the whole line, and an error wins over it.
        assert!(check_done("Not Done! yet").is_err());
        assert!(check_done("Done!\nSettings are disabled!").is_err());
        // Whatever else the program says is not repeated.
        let err = check_done("Failed to set password hunter2-from-the-server").unwrap_err();
        assert_eq!(err, "ITKJ Remote did not confirm the password change");
    }

    #[test]
    fn option_values_are_trimmed() {
        assert_eq!(
            option_value("rmm.example.com:21116\r\n").as_deref(),
            Ok("rmm.example.com:21116")
        );
        assert_eq!(option_value("\r\n").as_deref(), Ok(""));
        assert!(option_value("Installation and administrative privileges required!").is_err());
    }

    #[test]
    fn installer_output_means_trouble() {
        assert_eq!(installer_complaint(""), None);
        assert_eq!(installer_complaint(" \r\n"), None);
        // What a successful run prints (seen on a real device).
        assert_eq!(
            installer_complaint(
                "executing C:\\WINDOWS\\system32\\config\\systemprofile\\AppData\\Local\\itkj-remote\\.\\ITKJ-Remote.exe\r\nWindows version: 10.0\r\nis windows7: false\r\n"
            ),
            None
        );
        assert_eq!(
            installer_complaint("executing x\r\nWindows version: 10.0\r\n  Failed with error: access denied\r\n")
                .as_deref(),
            Some("Failed with error: access denied")
        );
        assert_eq!(
            installer_complaint("Failed with error: access denied\r\n").as_deref(),
            Some("Failed with error: access denied")
        );
    }

    fn server() -> RemoteServer {
        RemoteServer {
            rendezvous: "rmm.example.com:21116".into(),
            relay: "rmm.example.com:21117".into(),
            key: "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=".into(),
            api: "https://rmm.example.com/remote/v1".into(),
            token_key: String::new(),
        }
    }

    #[test]
    fn token_keys_are_32_bytes_of_standard_base64() {
        let mut s = server();
        assert_eq!(token_key(&s).as_deref(), Ok(""));
        s.token_key = " OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw= ".into();
        assert_eq!(
            token_key(&s).as_deref(),
            Ok("OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=")
        );
        for bad in [
            "OeVuKk5nlHiXp-APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=", // URL-safe
            "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw",  // unpadded
            "S2V5",                                         // too short
            "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw= x",
            "a\u{0}b",
        ] {
            s.token_key = bad.into();
            assert!(token_key(&s).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_string_has_the_four_fields() {
        assert_eq!(
            config_string(&server(), false).as_deref(),
            Ok("host=rmm.example.com:21116,key=OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=,api=https://rmm.example.com/remote/v1,relay=rmm.example.com:21117")
        );
        // Addresses and IPv6 literals are fine; the relay may be left to the module.
        let mut s = server();
        s.rendezvous = "[2001:db8::10]:21116".into();
        s.relay = String::new();
        assert_eq!(
            config_string(&s, false).as_deref(),
            Ok("host=[2001:db8::10]:21116,key=OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=,api=https://rmm.example.com/remote/v1,relay=")
        );
        // The report URL may not: without it the module sends no reports, and "End session" could not reach it.
        s.api = String::new();
        assert_eq!(config_string(&s, false).unwrap_err(), "the policy has no report URL");
    }

    #[test]
    fn config_values_cannot_smuggle_other_fields() {
        type Setter = fn(&mut RemoteServer, String);
        let cases: [(&str, Setter); 4] = [
            ("rendezvous", |s, v| s.rendezvous = v),
            ("relay", |s, v| s.relay = v),
            ("key", |s, v| s.key = v),
            ("api", |s, v| s.api = v),
        ];
        for (field, set) in cases {
            for bad in [
                "a,relay=evil.example.com",
                "a b",
                "a\"b",
                "a\nb",
                "a\0b",
                "é.example.com",
            ] {
                let mut s = server();
                set(&mut s, bad.to_string());
                assert!(config_string(&s, false).is_err(), "{field} = {bad:?}");
            }
        }
        for (field, set) in [cases[0], cases[2]] {
            let mut s = server();
            set(&mut s, String::new());
            assert!(config_string(&s, false).is_err(), "{field} must not be empty");
        }
        let mut s = server();
        s.api = "ftp://rmm.example.com".into();
        assert!(config_string(&s, false).is_err());
        let mut s = server();
        s.rendezvous = "host=a".into();
        assert!(config_string(&s, false).is_err(), "no second host= inside the value");
        let mut s = server();
        s.relay = "relay.EXE".into();
        assert!(config_string(&s, false).is_err());
        let mut s = server();
        s.rendezvous = "a".repeat(256);
        assert!(config_string(&s, false).is_err());
    }

    #[test]
    fn the_report_url_needs_https_unless_the_agents_server_is_plain_http() {
        let mut s = server();
        s.api = "http://rmm.example.com/remote/v1/d/42.credential".into();
        assert!(
            config_string(&s, false).is_err(),
            "the credential would travel in the clear"
        );
        assert!(config_string(&s, true).is_ok(), "a development server without TLS");
        s.api = "HTTP://rmm.example.com/x".into();
        assert!(config_string(&s, true).is_err());
        assert!(config_string(&server(), false).is_ok());
    }
}
