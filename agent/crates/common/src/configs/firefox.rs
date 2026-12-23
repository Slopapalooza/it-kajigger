//! Firefox policies (protocol section 16.36): named as in the "Windows (GPO)" lines of Mozilla's policy list, nested
//! ones with backslashes (`Homepage\URL`). As in the other later types, unknown fields are refused.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::stage2::only;
use super::{policy_value, short, text, PolicyValue};

/// The policy key under `HKLM`.
pub const FIREFOX_POLICY_KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
pub const CAPABILITY_FIREFOX: &str = "config.firefox";
pub const MAX_FIREFOX_POLICIES: usize = 200;
pub const MAX_FIREFOX_JSON_CHARS: usize = 16384;
/// Levels in a policy's name, and in a JSON value.
const MAX_LEVELS: usize = 4;
const MAX_JSON_DEPTH: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirefoxPolicy {
    pub name: String,
    pub value: PolicyValue,
}

impl FirefoxPolicy {
    pub fn key(&self) -> String {
        format!("firefox:{}", self.name.to_lowercase())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirefoxSettings {
    pub policies: Vec<FirefoxPolicy>,
}

impl FirefoxSettings {
    pub fn keys(&self) -> Vec<String> {
        self.policies.iter().map(FirefoxPolicy::key).collect()
    }
}

/// One to four levels of letters and digits. A level of digits alone is refused: Firefox reads a key whose first entry
/// is named `1` as a list.
fn name_ok(name: &str) -> bool {
    let levels: Vec<&str> = name.split('\\').collect();
    levels.len() <= MAX_LEVELS
        && levels.iter().all(|l| {
            (1..=100).contains(&l.len())
                && l.chars().all(|c| c.is_ascii_alphanumeric())
                && l.chars().any(|c| c.is_ascii_alphabetic())
        })
}

/// The value with every object's keys in order, so the same value always gives the same text.
fn sorted(v: &Value, depth: usize) -> Result<Value, String> {
    if depth > MAX_JSON_DEPTH {
        return Err(format!("the value has more than {MAX_JSON_DEPTH} levels"));
    }
    Ok(match v {
        Value::Array(l) => Value::Array(l.iter().map(|x| sorted(x, depth + 1)).collect::<Result<_, _>>()?),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), sorted(&o[k], depth + 1)?);
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

fn value(name: &str, v: Option<&Value>) -> Result<PolicyValue, String> {
    let json = match v {
        Some(Value::Object(_)) => true,
        Some(Value::Array(l)) => !l.is_empty() && l.iter().all(Value::is_object),
        _ => false,
    };
    let Some(v) = v.filter(|_| json) else {
        return policy_value(name, v);
    };
    let t = sorted(v, 1).map_err(|e| format!("{name}: {e}"))?.to_string();
    if t.chars().count() > MAX_FIREFOX_JSON_CHARS {
        return Err(format!("{name}: the value is longer than {MAX_FIREFOX_JSON_CHARS} characters"));
    }
    Ok(PolicyValue::Json(t))
}

pub(super) fn parse_firefox(s: &Map<String, Value>) -> Result<FirefoxSettings, String> {
    only(s, &["policies"], "")?;
    let list = match s.get("policies") {
        Some(Value::Array(l)) => l,
        Some(_) => return Err("policies must be a list".into()),
        None => return Err("policies is missing".into()),
    };
    if list.is_empty() || list.len() > MAX_FIREFOX_POLICIES {
        return Err(format!("policies must hold 1 to {MAX_FIREFOX_POLICIES} entries"));
    }
    let mut seen = BTreeSet::new();
    let mut policies = Vec::with_capacity(list.len());
    for (i, entry) in list.iter().enumerate() {
        let entry = entry.as_object().ok_or_else(|| format!("policies[{i}] is not an object"))?;
        only(entry, &["name", "value"], &format!("policies[{i}]: "))?;
        let name = text(entry, "name")?.ok_or_else(|| format!("policies[{i}].name is missing"))?;
        if !name_ok(&name) {
            return Err(format!("policies[{i}].name \"{}\" is not a policy name", short(&name)));
        }
        if !seen.insert(name.to_lowercase()) {
            return Err(format!("policy {name} is listed twice"));
        }
        let value = value(&name, entry.get("value"))?;
        policies.push(FirefoxPolicy { name, value });
    }
    // Firefox takes a policy as one value or as a key with values below it; with both, the key wins silently.
    for p in &policies {
        let lower = p.name.to_lowercase();
        for (at, _) in lower.match_indices('\\') {
            if seen.contains(&lower[..at]) {
                return Err(format!("policy {} is inside {}, which is listed too", p.name, &p.name[..at]));
            }
        }
    }
    Ok(FirefoxSettings { policies })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(policies: Value) -> Result<FirefoxSettings, String> {
        parse_firefox(json!({ "policies": policies }).as_object().unwrap())
    }

    #[test]
    fn firefox_rules() {
        let f = parse(json!([
            { "name": r"Homepage\URL", "value": "https://intranet.example" },
            { "name": r"Homepage\Locked", "value": true },
            { "name": r"PopupBlocking\Allow", "value": ["https://a.example"] },
            { "name": "ExtensionSettings", "value": { "b@x": { "installation_mode": "blocked" }, "*": { "z": 1, "a": true } } },
            { "name": "ManagedBookmarks", "value": [{ "toplevel_name": "Acme" }] }
        ]))
        .unwrap();
        assert_eq!(f.keys()[0], r"firefox:homepage\url");
        assert_eq!(f.policies[2].value, PolicyValue::List(vec!["https://a.example".into()]));
        assert_eq!(
            f.policies[3].value,
            PolicyValue::Json(r#"{"*":{"a":true,"z":1},"b@x":{"installation_mode":"blocked"}}"#.into())
        );
        assert_eq!(f.policies[4].value, PolicyValue::Json(r#"[{"toplevel_name":"Acme"}]"#.into()));

        for name in ["", r"\Homepage", r"Homepage\", r"A\..\B", r"A\B\C\D\E", r"PopupBlocking\Allow\1", "A b", "A/B"] {
            assert!(parse(json!([{ "name": name, "value": 1 }])).is_err(), "{name}");
        }
        assert!(parse(json!([])).is_err());
        assert!(parse(json!([{ "name": "A", "value": 1 }, { "name": "a", "value": 2 }])).is_err());
        assert!(parse(json!([{ "name": r"Homepage\URL", "value": "x" }, { "name": "Homepage", "value": {} }])).is_err());
        assert!(parse(json!([{ "name": "A", "value": ["x", { "y": 1 }] }])).is_err());
        assert!(parse(json!([{ "name": "A", "value": 1, "level": "recommended" }])).is_err());
        assert!(parse(json!([{ "name": "A", "value": { "x": "a".repeat(16400) } }])).is_err());
        let deep = (0..10).fold(json!(1), |v, _| json!({ "a": v }));
        assert!(parse(json!([{ "name": "A", "value": { "a": deep } }])).is_err());
        assert!(parse(json!([{ "name": "A" }])).is_err());
    }
}
