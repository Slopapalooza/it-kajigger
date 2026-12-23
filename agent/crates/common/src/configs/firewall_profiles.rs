//! Windows Firewall kept on (protocol section 16.37). As in the other later types, unknown fields are refused, and
//! nothing here can turn the firewall off.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::flag;
use super::stage2::only;

pub const CAPABILITY_FIREWALL_PROFILES: &str = "config.firewall_profiles";
/// Windows Firewall's service.
pub const FIREWALL_SERVICE: &str = "mpssvc";

/// A network profile of Windows Firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    Domain,
    Private,
    Public,
}

impl NetworkProfile {
    pub const ALL: [NetworkProfile; 3] = [NetworkProfile::Domain, NetworkProfile::Private, NetworkProfile::Public];

    pub fn as_str(self) -> &'static str {
        match self {
            NetworkProfile::Domain => "domain",
            NetworkProfile::Private => "private",
            NetworkProfile::Public => "public",
        }
    }

    pub fn parse(s: &str) -> Option<NetworkProfile> {
        NetworkProfile::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
    }

    pub fn key(self) -> String {
        format!("fwprofile:{}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallProfilesSettings {
    /// The profiles the firewall is kept on for, in the order of [`NetworkProfile::ALL`].
    pub profiles: Vec<NetworkProfile>,
    /// Inbound connections no rule allows are blocked; false: left alone.
    pub block_inbound: bool,
    /// Whether dropped packets are logged; `None`: left alone.
    pub log_dropped: Option<bool>,
}

impl FirewallProfilesSettings {
    pub fn keys(&self) -> Vec<String> {
        self.profiles.iter().map(|p| p.key()).collect()
    }
}

pub(super) fn parse_firewall_profiles(s: &Map<String, Value>) -> Result<FirewallProfilesSettings, String> {
    only(s, &["profiles", "block_inbound", "log_dropped"], "")?;
    let list = match s.get("profiles") {
        Some(Value::Array(l)) if (1..=3).contains(&l.len()) => l,
        _ => return Err("profiles must list 1 to 3 of \"domain\", \"private\", and \"public\"".into()),
    };
    let mut profiles = Vec::new();
    for (i, p) in list.iter().enumerate() {
        let p = NetworkProfile::ALL
            .into_iter()
            .find(|n| p.as_str() == Some(n.as_str()))
            .ok_or_else(|| format!("profiles[{i}] must be \"domain\", \"private\", or \"public\""))?;
        if profiles.contains(&p) {
            return Err(format!("profile {} is listed twice", p.as_str()));
        }
        profiles.push(p);
    }
    profiles.sort();
    let block_inbound = match flag(s, "block_inbound")? {
        Some(false) => return Err("block_inbound can only be true".into()),
        b => b == Some(true),
    };
    Ok(FirewallProfilesSettings {
        profiles,
        block_inbound,
        log_dropped: flag(s, "log_dropped")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: Value) -> Result<FirewallProfilesSettings, String> {
        parse_firewall_profiles(v.as_object().unwrap())
    }

    #[test]
    fn firewall_profile_rules() {
        let f =
            parse(json!({ "profiles": ["public", "domain"], "block_inbound": true, "log_dropped": false })).unwrap();
        assert_eq!(f.profiles, [NetworkProfile::Domain, NetworkProfile::Public]);
        assert!(f.block_inbound);
        assert_eq!(f.log_dropped, Some(false));
        assert_eq!(f.keys(), ["fwprofile:domain", "fwprofile:public"]);
        let f = parse(json!({ "profiles": ["private"] })).unwrap();
        assert_eq!((f.block_inbound, f.log_dropped), (false, None));

        for bad in [
            json!({}),
            json!({ "profiles": [] }),
            json!({ "profiles": "domain" }),
            json!({ "profiles": ["domain", "domain"] }),
            json!({ "profiles": ["domain", "private", "public", "domain"] }),
            json!({ "profiles": ["Domain"] }),
            json!({ "profiles": [1] }),
            json!({ "profiles": ["domain"], "block_inbound": false }),
            json!({ "profiles": ["domain"], "block_inbound": "yes" }),
            json!({ "profiles": ["domain"], "log_dropped": 1 }),
            json!({ "profiles": ["domain"], "enabled": false }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }
}
