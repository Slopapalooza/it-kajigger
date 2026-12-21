//! Wi-Fi profiles (16.2): the WLAN profile XML the agent builds from typed fields, and the few fields it reads back.
//!
//! The XML is built here and nowhere else, with every text escaped, so nothing a technician typed can add
//! elements. It holds the key in plain text (Windows protects it when it stores the profile), so callers wipe it
//! after use and never log it.

use kajigger_common::configs::{wifi_password_is_key, Eap, EapAuth, WifiSecurity, WifiSettings};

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
/// under this; an enterprise profile holds no key and may grow), so the text is never moved while it holds the key.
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
    let base = format!(
        "{auth}/{enc}/{}/{}",
        if settings.auto_connect { "auto" } else { "manual" },
        settings.hidden
    );
    match &settings.eap {
        Some(e) => format!("{base}/{}", eap_fields(e, settings.eap_mode())),
        None => base,
    }
}

/// The enterprise fields compared (16.26): authentication mode, server names, trusted roots.
fn eap_fields(e: &Eap, mode: &str) -> String {
    let mut roots = e.trusted_roots.clone();
    roots.sort();
    format!("{mode}/{}/{}/{}", e.server_names.join(";").to_ascii_lowercase(), roots.join(","), e.windows_sign_in)
}

/// The `authMode` a profile gets; `machine_or_user` works as `user` off a domain (16.26).
pub trait EapMode {
    fn eap_mode(&self) -> &'static str;
}

impl EapMode for WifiSettings {
    fn eap_mode(&self) -> &'static str {
        self.eap.as_ref().map(|e| e.authentication.profile_mode()).unwrap_or("")
    }
}

/// The enterprise settings as the device can use them: off a domain, `machine_or_user` becomes `user`.
pub fn for_device(settings: &WifiSettings, domain_joined: bool) -> WifiSettings {
    let mut s = settings.clone();
    if let Some(e) = s.eap.as_mut() {
        if !domain_joined && e.authentication == EapAuth::MachineOrUser {
            e.authentication = EapAuth::User;
        }
    }
    s
}

/// The `OneX` element of an enterprise profile: PEAP (EAP type 25) with EAP-MSCHAPv2 inside (26), server
/// validation without prompts.
fn onex(e: &Eap) -> String {
    let roots: String = e
        .trusted_roots
        .iter()
        .map(|t| {
            let spaced: Vec<String> = (0..t.len()).step_by(2).map(|i| t[i..i + 2].to_string()).collect();
            format!("<TrustedRootCA>{}</TrustedRootCA>", spaced.join(" "))
        })
        .collect();
    let common = "http://www.microsoft.com/provisioning/EapCommon";
    format!(
        "<OneX xmlns=\"http://www.microsoft.com/networking/OneX/v1\"><authMode>{mode}</authMode><EAPConfig>\
<EapHostConfig xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\"><EapMethod>\
<Type xmlns=\"{common}\">25</Type><VendorId xmlns=\"{common}\">0</VendorId><VendorType xmlns=\"{common}\">0</VendorType>\
<AuthorId xmlns=\"{common}\">0</AuthorId></EapMethod><Config xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\
<Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\"><Type>25</Type>\
<EapType xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1\"><ServerValidation>\
<DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation><ServerNames>{names}</ServerNames>{roots}\
</ServerValidation><FastReconnect>true</FastReconnect><InnerEapOptional>false</InnerEapOptional>\
<Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\"><Type>26</Type>\
<EapType xmlns=\"http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1\">\
<UseWinLogonCredentials>{winlogon}</UseWinLogonCredentials></EapType></Eap><EnableQuarantineChecks>false</EnableQuarantineChecks>\
<RequireCryptoBinding>false</RequireCryptoBinding><PeapExtensions>\
<PerformServerValidation xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2\">true</PerformServerValidation>\
<AcceptServerName xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2\">true</AcceptServerName>\
</PeapExtensions></EapType></Eap></Config></EapHostConfig></EAPConfig></OneX>",
        mode = e.authentication.profile_mode(),
        names = escape(&e.server_names.join(";")),
        winlogon = e.windows_sign_in,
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
    let one_x = settings.security.enterprise();
    xml.push_str(&format!(
        "<authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption><useOneX>{one_x}</useOneX></authEncryption>"
    ));
    if let (true, Some(e)) = (one_x, &settings.eap) {
        xml.push_str(&onex(e));
    } else if settings.security != WifiSecurity::Open {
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
    elements(xml, tag).into_iter().next()
}

/// The texts of every `<tag>` element, with or without a namespace prefix or attributes.
fn elements(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        let Some(end) = rest.find('>') else { break };
        let head = &rest[..end];
        let name = head.split_whitespace().next().unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if local == tag && !head.starts_with('/') && !head.ends_with('/') {
            let body = &rest[end + 1..];
            let close = format!("</{name}>");
            if let Some(stop) = body.find(&close) {
                out.push(unescape(body[..stop].trim()));
            }
        }
    }
    out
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
    let mut fields = format!("{auth}/{enc}/{mode}/{hidden}");
    if let Some(auth_mode) = element(xml, "authMode") {
        let names = element(xml, "ServerNames").unwrap_or_default().to_ascii_lowercase();
        let mut roots: Vec<String> =
            elements(xml, "TrustedRootCA").iter().map(|r| r.replace(' ', "").to_ascii_lowercase()).collect();
        roots.sort();
        let winlogon = element(xml, "UseWinLogonCredentials").is_none_or(|v| v.eq_ignore_ascii_case("true"));
        fields = format!("{fields}/{auth_mode}/{names}/{}/{winlogon}", roots.join(","));
    }
    Stored {
        fields,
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
            eap: None,
        }
    }

    #[test]
    fn an_enterprise_profile_reads_back_the_same() {
        let mut s = settings("Acme-Corp", WifiSecurity::Wpa2Enterprise);
        s.eap = Some(Eap {
            authentication: EapAuth::MachineOrUser,
            windows_sign_in: true,
            server_names: vec!["nps01.corp.example".into(), "nps02.corp.example".into()],
            trusted_roots: vec!["a1".repeat(20)],
        });
        let xml = profile_xml(&s, None);
        assert!(xml.contains("<useOneX>true</useOneX>") && !xml.contains("sharedKey"));
        assert!(xml.contains("<DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>"));
        assert!(xml.contains(&format!("<TrustedRootCA>{}</TrustedRootCA>", vec!["a1"; 20].join(" "))));
        assert_eq!(read_profile(&xml).fields, fields_of(&s));
        assert_eq!(for_device(&s, false).eap_mode(), "user");
        assert_eq!(for_device(&s, true).eap_mode(), "machineOrUser");
        // Windows may hand the profile back with prefixes.
        let prefixed = xml.replace("<ServerNames>", "<p:ServerNames>").replace("</ServerNames>", "</p:ServerNames>");
        assert_eq!(read_profile(&prefixed).fields, fields_of(&s));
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
