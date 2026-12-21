//! Wi-Fi profiles (16.2): the WLAN profile XML the agent builds from typed fields, and the few fields it reads back.
//!
//! The XML is built here and nowhere else, with every text escaped, so nothing a technician typed can add
//! elements. It holds the key in plain text (Windows protects it when it stores the profile), so callers wipe it
//! after use and never log it.

use kajigger_common::configs::{wifi_password_is_key, WifiSecurity, WifiSettings};

/// Escapes text for an XML element.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    escape_into(&mut out, text);
    out
}

/// [`escape`], appended to `out`: the key goes straight into the profile, with no copy of its own.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

/// Room for any profile [`profile_xml`] builds (a 32-byte SSID and a 64-character key, both escaped, come to well
/// under this), so the text is never moved while it holds the key.
const PROFILE_CAPACITY: usize = 4096;

/// Reverses [`escape`] and numeric character references.
pub fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// What the agent compares besides the key: authentication, encryption, connection mode, and whether the network
/// is hidden.
pub fn fields_of(settings: &WifiSettings) -> String {
    let (auth, enc) = settings.security.auth_encryption();
    format!(
        "{auth}/{enc}/{}/{}",
        if settings.auto_connect { "auto" } else { "manual" },
        settings.hidden
    )
}

/// Builds the profile. `password` is needed for every security but `open`.
pub fn profile_xml(settings: &WifiSettings, password: Option<&str>) -> String {
    let name = escape(&settings.ssid);
    let hex: String = settings.ssid.bytes().map(|b| format!("{b:02X}")).collect();
    let (auth, enc) = settings.security.auth_encryption();
    let mode = if settings.auto_connect { "auto" } else { "manual" };
    let mut xml = String::with_capacity(PROFILE_CAPACITY);
    xml.push_str("<?xml version=\"1.0\"?>\r\n");
    xml.push_str("<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n");
    xml.push_str(&format!("<name>{name}</name>\r\n"));
    xml.push_str(&format!(
        "<SSIDConfig><SSID><hex>{hex}</hex><name>{name}</name></SSID><nonBroadcast>{}</nonBroadcast></SSIDConfig>\r\n",
        settings.hidden
    ));
    xml.push_str("<connectionType>ESS</connectionType>\r\n");
    xml.push_str(&format!("<connectionMode>{mode}</connectionMode>\r\n"));
    xml.push_str("<MSM><security>");
    xml.push_str(&format!(
        "<authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption><useOneX>false</useOneX></authEncryption>"
    ));
    if settings.security != WifiSecurity::Open {
        let key = password.unwrap_or("");
        let key_type = if wifi_password_is_key(key) { "networkKey" } else { "passPhrase" };
        xml.push_str("<sharedKey><keyType>");
        xml.push_str(key_type);
        xml.push_str("</keyType><protected>false</protected><keyMaterial>");
        escape_into(&mut xml, key);
        xml.push_str("</keyMaterial></sharedKey>");
    }
    xml.push_str("</security></MSM>\r\n</WLANProfile>\r\n");
    debug_assert!(xml.capacity() == PROFILE_CAPACITY, "the profile text was moved");
    xml
}

/// The text of the first `<tag>` element (unescaped), when there is one.
fn element(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(unescape(xml[start..end].trim()))
}

/// What a stored profile says, as far as the agent compares it.
#[derive(Debug, PartialEq, Eq)]
pub struct Stored {
    pub fields: String,
    /// The key in plain text, when the profile has one Windows handed out unprotected.
    pub key: Option<String>,
    /// The key is there but protected (the agent does not run as SYSTEM): it cannot be compared.
    pub key_protected: bool,
}

impl Drop for Stored {
    fn drop(&mut self) {
        if let Some(k) = self.key.as_mut() {
            kajigger_common::secret::wipe_string(k);
        }
    }
}

/// Reads a profile's XML as `WlanGetProfile` returns it.
pub fn read_profile(xml: &str) -> Stored {
    let auth = element(xml, "authentication").unwrap_or_default();
    let enc = element(xml, "encryption").unwrap_or_default();
    let mode = element(xml, "connectionMode").unwrap_or_else(|| "auto".into());
    let hidden = element(xml, "nonBroadcast").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let protected = element(xml, "protected").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let key = element(xml, "keyMaterial");
    Stored {
        fields: format!("{auth}/{enc}/{mode}/{hidden}"),
        key_protected: protected && key.is_some(),
        key: if protected { None } else { key },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(ssid: &str, security: WifiSecurity) -> WifiSettings {
        WifiSettings {
            ssid: ssid.into(),
            security,
            auto_connect: true,
            hidden: false,
        }
    }

    #[test]
    fn escaping_round_trips_and_stops_markup() {
        let nasty = "a<b>&\"c'</name><x>";
        assert_eq!(unescape(&escape(nasty)), nasty);
        assert!(!escape(nasty).contains('<'));
        assert_eq!(unescape("&#65;&#x42;&bogus; &"), "AB&bogus; &");
    }

    #[test]
    fn a_built_profile_reads_back_the_same() {
        let s = settings("Café & <Bar>", WifiSecurity::Wpa2Personal);
        let xml = profile_xml(&s, Some("pa<ss>&word"));
        assert!(xml.contains("<hex>436166C3A92026203C4261723E</hex>"), "{xml}");
        assert_eq!(xml.matches("<name>").count(), 2);
        let stored = read_profile(&xml);
        assert_eq!(stored.fields, fields_of(&s));
        assert_eq!(stored.key.as_deref(), Some("pa<ss>&word"));
        assert!(xml.contains("<keyType>passPhrase</keyType>"));
        let hexkey = "ab".repeat(32);
        assert!(profile_xml(&s, Some(&hexkey)).contains("<keyType>networkKey</keyType>"));
    }

    #[test]
    fn open_and_hidden_and_manual() {
        let mut s = settings("Guest", WifiSecurity::Open);
        s.hidden = true;
        s.auto_connect = false;
        let xml = profile_xml(&s, None);
        assert!(!xml.contains("sharedKey"));
        let stored = read_profile(&xml);
        assert_eq!(stored.fields, "open/none/manual/true");
        assert_eq!(stored.key, None);
        let wpa3 = settings("x", WifiSecurity::Wpa3Personal);
        assert!(profile_xml(&wpa3, Some("12345678")).contains("<authentication>WPA3SAE</authentication>"));
    }

    #[test]
    fn a_protected_key_is_not_compared() {
        let xml = "<WLANProfile><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF</keyMaterial></sharedKey></security></MSM></WLANProfile>";
        let stored = read_profile(xml);
        assert!(stored.key_protected);
        assert_eq!(stored.key, None);
        assert_eq!(stored.fields, "WPA2PSK/AES/auto/false");
    }
}
