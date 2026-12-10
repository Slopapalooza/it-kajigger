//! The firewall behind a small trait, and its Windows implementation
//! (NetSecurity cmdlets, with all values passed as data).

use serde::{Deserialize, Serialize};

use crate::safety::SystemChange;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Allow,
    Block,
    NotConfigured,
}

/// Whether a profile is switched on. "Not configured" is a real third state
/// in the local policy store and must be restored as such.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileEnabled {
    True,
    False,
    NotConfigured,
}

/// Saved state of one firewall profile (Domain, Private, or Public).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileState {
    pub name: String,
    pub enabled: ProfileEnabled,
    pub inbound: FirewallAction,
    pub outbound: FirewallAction,
}

pub use super::rules::RuleSet;

/// Every method that changes the firewall needs the safe-mode gate's permit.
pub trait Firewall: Send + Sync {
    fn read_profiles(&self) -> Result<Vec<ProfileState>, String>;
    /// Replaces the rule group with rules for `rules`.
    fn apply_rules(&self, permit: &SystemChange, rules: &RuleSet) -> Result<(), String>;
    /// Enables all profiles and sets inbound and outbound defaults to Block.
    fn block_all(&self, permit: &SystemChange) -> Result<(), String>;
    fn restore_profiles(&self, permit: &SystemChange, profiles: &[ProfileState]) -> Result<(), String>;
    fn remove_rules(&self, permit: &SystemChange) -> Result<(), String>;
    /// Why the lockdown rules would not be enforced right now (a Group Policy or MDM setting that switches a
    /// profile off or ignores local rules, which no local change overrides), or `None`. Changes nothing.
    fn enforcement_problem(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    /// [`Firewall::enforcement_problem`], together with the profiles of networks not in use now on which the lockdown
    /// would not hold either (it would lapse when the machine joins such a network). Changes nothing.
    fn enforcement(&self) -> Result<Enforcement, String> {
        self.enforcement_problem().map(|now| Enforcement {
            now,
            ..Enforcement::default()
        })
    }
    /// What of the lockdown is in the firewall now: how many rules its group has, and which profiles block
    /// outgoing traffic by default. `None` when this firewall cannot tell (fakes, other platforms); callers then
    /// trust their own records as before. Changes nothing.
    fn presence(&self) -> Result<Option<Presence>, String> {
        Ok(None)
    }
}

/// Whether the lockdown would be enforced, as a sentence for each problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforcement {
    /// On the networks in use now (all profiles, when those cannot be read): isolation does not hold.
    pub now: Option<String>,
    /// Only on profiles not in use now: isolation holds, but would lapse on such a network.
    pub elsewhere: Option<String>,
    /// False when the networks in use could not be read and `now` therefore counts every profile. That is the
    /// strict answer before isolating, but a check of a running isolation would report a lapse that may concern
    /// only networks the machine is not on.
    pub in_use_known: bool,
}

impl Default for Enforcement {
    /// Nothing wrong, and nothing guessed.
    fn default() -> Enforcement {
        Enforcement {
            now: None,
            elsewhere: None,
            in_use_known: true,
        }
    }
}

/// What of the lockdown the firewall holds (see [`Firewall::presence`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Presence {
    /// Rules in the lockdown's group (and the group used before the agent was renamed).
    pub rules: usize,
    /// Profiles whose default for outgoing traffic is Block.
    pub blocking: Vec<String>,
}

impl Presence {
    /// Nothing of the lockdown is left: no rules, and no profile blocks by default. This is what a finished
    /// release leaves, and what someone with administrator rights leaves who removed the lockdown by hand.
    pub fn is_gone(&self) -> bool {
        self.rules == 0 && self.blocking.is_empty()
    }

    /// The rules are gone but a profile still blocks by default: the agent's only way to the server is gone
    /// with them.
    pub fn is_cut_off(&self) -> bool {
        self.rules == 0 && !self.blocking.is_empty()
    }
}

/// A profile's effective settings (`Get-NetFirewallProfile -PolicyStore ActiveStore`).
#[derive(Debug, Deserialize)]
struct ActiveProfile {
    name: String,
    /// `True` or `False`.
    enabled: String,
    /// `AllowLocalFirewallRules`: `True`, `False`, or `NotConfigured` (which means true).
    local_rules: String,
}

/// The firewall profiles the machine's networks use now, from `Get-NetConnectionProfile`'s `NetworkCategory`
/// (`DomainAuthenticated`, `Private`, `Public`). Empty when nothing could be read.
fn profiles_in_use(categories: &[String]) -> Vec<&'static str> {
    let mut used: Vec<&'static str> = categories
        .iter()
        .filter_map(|c| match c.trim().to_ascii_lowercase().as_str() {
            "domainauthenticated" | "domain" => Some("Domain"),
            "private" => Some("Private"),
            "public" => Some("Public"),
            _ => None,
        })
        .collect();
    used.sort();
    used.dedup();
    used
}

/// The profiles on which the lockdown would not hold now, as a sentence, and separately the profiles not in use
/// now on which it would not hold either (it would lapse when the machine joins such a network).
///
/// Only profiles in use count against isolating: a domain machine whose Group Policy keeps the firewall off for
/// the Domain profile is still contained while it is on another network, and refusing it would leave a machine
/// with an active threat open everywhere. When the profiles in use are unknown, all of them count.
fn enforcement_problem_of(profiles: &[ActiveProfile], in_use: &[&str]) -> (Option<String>, Option<String>) {
    let counts = |p: &ActiveProfile| in_use.is_empty() || in_use.iter().any(|u| u.eq_ignore_ascii_case(p.name.trim()));
    let now: Vec<&ActiveProfile> = profiles.iter().filter(|p| counts(p)).collect();
    let later: Vec<&ActiveProfile> = profiles.iter().filter(|p| !counts(p)).collect();
    (describe_problem(&now), describe_problem(&later))
}

fn describe_problem(profiles: &[&ActiveProfile]) -> Option<String> {
    let names = |pick: &dyn Fn(&ActiveProfile) -> bool| -> Vec<String> {
        profiles
            .iter()
            .filter(|p| pick(p))
            .filter_map(|p| PROFILE_NAMES.iter().find(|n| n.eq_ignore_ascii_case(p.name.trim())))
            .map(|n| n.to_string())
            .collect()
    };
    let off = names(&|p| p.enabled.trim().eq_ignore_ascii_case("false"));
    let ignored = names(&|p| p.local_rules.trim().eq_ignore_ascii_case("false"));
    let mut problems = Vec::new();
    if !off.is_empty() {
        problems.push(format!(
            "a policy keeps the firewall off for the {} profile",
            off.join(", ")
        ));
    }
    if !ignored.is_empty() {
        problems.push(format!(
            "a policy makes the firewall ignore local rules (such as the lockdown rules) for the {} profile",
            ignored.join(", ")
        ));
    }
    (!problems.is_empty()).then(|| problems.join(", and "))
}

const PROFILE_NAMES: [&str; 3] = ["Domain", "Private", "Public"];

/// Raw profile as PowerShell reports it.
#[derive(Debug, Deserialize)]
struct RawProfile {
    name: String,
    /// `True`, `False`, or `NotConfigured`.
    enabled: String,
    inbound: String,
    outbound: String,
}

fn parse_action(text: &str) -> FirewallAction {
    match text {
        "Allow" => FirewallAction::Allow,
        "Block" => FirewallAction::Block,
        _ => FirewallAction::NotConfigured,
    }
}

fn parse_profiles(raw: Vec<RawProfile>) -> Result<Vec<ProfileState>, String> {
    let mut out = Vec::new();
    for name in PROFILE_NAMES {
        let p = raw
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("the {name} firewall profile was not reported"))?;
        out.push(ProfileState {
            name: name.to_string(),
            enabled: match p.enabled.to_ascii_lowercase().as_str() {
                "true" => ProfileEnabled::True,
                "false" => ProfileEnabled::False,
                _ => ProfileEnabled::NotConfigured,
            },
            inbound: parse_action(&p.inbound),
            outbound: parse_action(&p.outbound),
        });
    }
    Ok(out)
}

const READ_SCRIPT: &str = r#"
$profiles = @()
foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)) {
    $profiles += @{ name = [string]$p.Name; enabled = [string]$p.Enabled
                    inbound = [string]$p.DefaultInboundAction; outbound = [string]$p.DefaultOutboundAction }
}
@{ profiles = $profiles } | ConvertTo-Json -Depth 3 -Compress
"#;

/// Creates the rules of a [`RuleSet`]. The rules arrive as a JSON document in
/// a file inside the agent's private directory (address lists can be far
/// longer than an environment variable allows). Every field is checked
/// against a strict pattern before it reaches a cmdlet parameter, and
/// nothing from the document is ever evaluated.
///
/// The new rules are created before the old ones are removed, so there is
/// never a moment without the allow rules when the group is rebuilt while
/// the machine is isolated. Should the script fail halfway, every rule it
/// created is removed again and the previous group is left as it was.
const APPLY_SCRIPT: &str = r#"
$group = 'ITKJ Lockdown'
$doc = [System.IO.File]::ReadAllText($env:KJ_FW_RULES_FILE, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$addressPattern = '^[0-9a-fA-F:\.]{2,45}(/[0-9]{1,3}|-[0-9a-fA-F:\.]{2,45})?$'
$portPattern = '^[0-9]{1,5}(-[0-9]{1,5})?$'
$specs = @()
foreach ($r in @($doc.rules)) {
    $name = [string]$r.name
    if ($name -notmatch '^ITKJ Lockdown: [A-Za-z0-9 ()/]{1,80}$') { throw ('unexpected rule name: ' + $name) }
    $params = @{ Group = $group; DisplayName = $name; Profile = 'Any'; Enabled = 'True' }
    $params['Action'] = switch ([string]$r.action) { 'allow' { 'Allow' } 'block' { 'Block' } default { throw 'unexpected action' } }
    $params['Direction'] = switch ([string]$r.direction) { 'in' { 'Inbound' } 'out' { 'Outbound' } default { throw 'unexpected direction' } }
    if ($null -ne $r.protocol) {
        $protocol = [string]$r.protocol
        if ($protocol -notmatch '^(TCP|UDP|ICMPv4|ICMPv6|[0-9]{1,3})$') { throw ('unexpected protocol: ' + $protocol) }
        $params['Protocol'] = $protocol
    }
    $addresses = @($r.remote_addresses | ForEach-Object { [string]$_ })
    foreach ($a in $addresses) { if ($a -notmatch $addressPattern) { throw ('not an address: ' + $a) } }
    if ($addresses.Count -gt 0) { $params['RemoteAddress'] = $addresses }
    $remotePorts = @($r.remote_ports | ForEach-Object { [string]$_ })
    foreach ($p in $remotePorts) { if ($p -notmatch $portPattern) { throw ('not a port: ' + $p) } }
    if ($remotePorts.Count -gt 0) { $params['RemotePort'] = $remotePorts }
    $localPorts = @($r.local_ports | ForEach-Object { [string]$_ })
    foreach ($p in $localPorts) { if ($p -notmatch $portPattern) { throw ('not a port: ' + $p) } }
    if ($localPorts.Count -gt 0) { $params['LocalPort'] = $localPorts }
    # A block rule without addresses or protocol would cut the machine off completely.
    if ($params['Action'] -eq 'Block' -and ($addresses.Count -eq 0 -or -not $params.ContainsKey('Protocol'))) {
        throw ('refusing an unrestricted block rule: ' + $name)
    }
    $specs += @{ params = $params; optional = [bool]$r.optional }
}
if (@($specs | Where-Object { $_.params['Action'] -eq 'Allow' -and $_.params.ContainsKey('RemoteAddress') }).Count -eq 0) {
    throw 'no addresses to allow'
}
# Rules made before the agent was renamed (group 'Kajigger Lockdown') are replaced too.
$old = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue) + @(Get-NetFirewallRule -Group 'Kajigger Lockdown' -ErrorAction SilentlyContinue)
$created = @()
try {
    foreach ($s in $specs) {
        $p = $s.params
        try {
            $created += New-NetFirewallRule @p
        } catch {
            if (-not $s.optional) { throw }
        }
    }
} catch {
    if ($created.Count -gt 0) { $created | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    throw
}
if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }
@{ ok = $true; created = $created.Count; removed = $old.Count } | ConvertTo-Json -Compress
"#;

const BLOCK_SCRIPT: &str = r#"
Set-NetFirewallProfile -Name Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
@{ ok = $true } | ConvertTo-Json -Compress
"#;

const RESTORE_SCRIPT: &str = r#"
$doc = $env:KJ_FW_PROFILES | ConvertFrom-Json
foreach ($p in @($doc.profiles)) {
    $name = switch ([string]$p.name) { 'Domain' { 'Domain' } 'Private' { 'Private' } 'Public' { 'Public' } default { throw 'unknown profile' } }
    $enabledMap = @{ true = 'True'; false = 'False'; not_configured = 'NotConfigured' }
    $enabled = $enabledMap[[string]$p.enabled]
    if (-not $enabled) { throw 'unknown enabled state' }
    $map = @{ allow = 'Allow'; block = 'Block'; not_configured = 'NotConfigured' }
    $inbound = $map[[string]$p.inbound]
    $outbound = $map[[string]$p.outbound]
    if (-not $inbound -or -not $outbound) { throw 'unknown action' }
    Set-NetFirewallProfile -Name $name -Enabled $enabled -DefaultInboundAction $inbound -DefaultOutboundAction $outbound
}
@{ ok = $true } | ConvertTo-Json -Compress
"#;

/// The effective settings, after Group Policy and MDM. Read-only.
const ACTIVE_SCRIPT: &str = r#"
$profiles = @()
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
    $profiles += @{ name = [string]$p.Name; enabled = [string]$p.Enabled; local_rules = [string]$p.AllowLocalFirewallRules }
}
$inUse = @(@(KjTry { Get-NetConnectionProfile }) | Where-Object { $_ } | ForEach-Object { [string]$_.NetworkCategory })
@{ profiles = $profiles; in_use = $inUse } | ConvertTo-Json -Depth 3 -Compress
"#;

/// How much of the lockdown is in place. Read-only. A group with no rules is reported by `Get-NetFirewallRule` as an
/// `ObjectNotFound` error; any other error fails the script, so a firewall that cannot be read is never taken for
/// one without the lockdown.
const PRESENCE_SCRIPT: &str = r#"
$rules = 0
foreach ($g in @('ITKJ Lockdown', 'Kajigger Lockdown')) {
    $found = @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue -ErrorVariable fwErrors)
    foreach ($e in @($fwErrors)) {
        if ([string]$e.CategoryInfo.Category -ne 'ObjectNotFound') { throw $e }
    }
    $rules += $found.Count
}
$blocking = @()
foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)) {
    if ([string]$p.DefaultOutboundAction -eq 'Block') { $blocking += [string]$p.Name }
}
@{ rules = $rules; blocking = $blocking } | ConvertTo-Json -Compress
"#;

const REMOVE_SCRIPT: &str = r#"
Get-NetFirewallRule -Group 'ITKJ Lockdown' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -Group 'Kajigger Lockdown' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
@{ ok = $true } | ConvertTo-Json -Compress
"#;

/// Windows Firewall through the NetSecurity PowerShell module.
pub struct WindowsFirewall {
    runtime: tokio::runtime::Handle,
    /// The agent's private directory for the rule document.
    tmp_dir: std::path::PathBuf,
}

impl WindowsFirewall {
    /// Must be created inside the agent's runtime; its methods are then
    /// called from blocking threads.
    pub fn new(runtime: tokio::runtime::Handle, tmp_dir: std::path::PathBuf) -> WindowsFirewall {
        WindowsFirewall { runtime, tmp_dir }
    }

    fn run(&self, script: &'static str, env: &[(&str, String)]) -> Result<serde_json::Value, String> {
        // Creating a few dozen rules takes several seconds; long allow lists take longer.
        let timeout = std::time::Duration::from_secs(300);
        self.runtime
            .block_on(crate::ps::run_json::<serde_json::Value>(script, env, timeout))
            .map_err(|e| format!("{e:#}"))
    }
}

impl Firewall for WindowsFirewall {
    fn read_profiles(&self) -> Result<Vec<ProfileState>, String> {
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            profiles: Vec<RawProfile>,
        }
        let value = self.run(READ_SCRIPT, &[])?;
        let doc: Doc = serde_json::from_value(value).map_err(|e| e.to_string())?;
        parse_profiles(doc.profiles)
    }

    fn apply_rules(&self, _permit: &SystemChange, rules: &RuleSet) -> Result<(), String> {
        let json = serde_json::to_vec(rules).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&self.tmp_dir).map_err(|e| format!("could not create the temporary directory: {e}"))?;
        let file = self
            .tmp_dir
            .join(format!("lockdown-rules-{}.json", uuid::Uuid::new_v4().as_simple()));
        std::fs::write(&file, json).map_err(|e| format!("could not write the rule document: {e}"))?;
        let result = self.run(
            APPLY_SCRIPT,
            &[("KJ_FW_RULES_FILE", file.to_string_lossy().into_owned())],
        );
        let _ = std::fs::remove_file(&file);
        let report = result?;
        log::info!(
            target: "lockdown",
            "firewall rules applied: {} allow and {} block rules requested, {} created, {} old rules removed",
            rules.allow_rules().count(),
            rules.block_rules().count(),
            report["created"].as_u64().unwrap_or(0),
            report["removed"].as_u64().unwrap_or(0)
        );
        Ok(())
    }

    fn block_all(&self, _permit: &SystemChange) -> Result<(), String> {
        self.run(BLOCK_SCRIPT, &[]).map(|_| ())
    }

    fn restore_profiles(&self, _permit: &SystemChange, profiles: &[ProfileState]) -> Result<(), String> {
        let json = serde_json::json!({ "profiles": profiles }).to_string();
        self.run(RESTORE_SCRIPT, &[("KJ_FW_PROFILES", json)]).map(|_| ())
    }

    fn remove_rules(&self, _permit: &SystemChange) -> Result<(), String> {
        self.run(REMOVE_SCRIPT, &[]).map(|_| ())
    }

    fn enforcement_problem(&self) -> Result<Option<String>, String> {
        self.enforcement().map(|e| e.now)
    }

    fn enforcement(&self) -> Result<Enforcement, String> {
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            profiles: Vec<ActiveProfile>,
            #[serde(default)]
            in_use: Vec<String>,
        }
        let value = self.run(ACTIVE_SCRIPT, &[])?;
        let doc: Doc = serde_json::from_value(value).map_err(|e| e.to_string())?;
        if doc.profiles.is_empty() {
            return Err("the firewall reported no effective profiles".to_string());
        }
        let in_use = profiles_in_use(&doc.in_use);
        let (now, elsewhere) = enforcement_problem_of(&doc.profiles, &in_use);
        Ok(Enforcement {
            now,
            elsewhere,
            in_use_known: !in_use.is_empty(),
        })
    }

    fn presence(&self) -> Result<Option<Presence>, String> {
        #[derive(Deserialize)]
        struct Doc {
            rules: usize,
            #[serde(default)]
            blocking: Vec<String>,
        }
        let value = self.run(PRESENCE_SCRIPT, &[])?;
        let doc: Doc = serde_json::from_value(value).map_err(|e| e.to_string())?;
        // Profile names from the fixed list only; they end up in sentences.
        let blocking = PROFILE_NAMES
            .iter()
            .filter(|n| doc.blocking.iter().any(|b| b.trim().eq_ignore_ascii_case(n)))
            .map(|n| n.to_string())
            .collect();
        Ok(Some(Presence {
            rules: doc.rules,
            blocking,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(name: &str, enabled: &str, inbound: &str, outbound: &str) -> RawProfile {
        RawProfile {
            name: name.into(),
            enabled: enabled.into(),
            inbound: inbound.into(),
            outbound: outbound.into(),
        }
    }

    #[test]
    fn profiles_are_parsed_in_a_fixed_order() {
        let parsed = parse_profiles(vec![
            raw("Public", "True", "Block", "Allow"),
            raw("Domain", "False", "NotConfigured", "NotConfigured"),
            raw("Private", "True", "Allow", "Block"),
        ])
        .expect("profiles");
        assert_eq!(
            parsed.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            vec!["Domain", "Private", "Public"]
        );
        assert_eq!(parsed[0].enabled, ProfileEnabled::False);
        assert_eq!(parsed[1].enabled, ProfileEnabled::True);
        assert_eq!(parsed[0].inbound, FirewallAction::NotConfigured);
        assert_eq!(
            (parsed[1].inbound, parsed[1].outbound),
            (FirewallAction::Allow, FirewallAction::Block)
        );
    }

    #[test]
    fn a_missing_profile_is_an_error() {
        assert!(parse_profiles(vec![raw("Domain", "True", "Block", "Allow")]).is_err());
    }

    #[test]
    fn backup_format_round_trips_and_matches_the_restore_script() {
        let profiles = vec![ProfileState {
            name: "Domain".into(),
            enabled: ProfileEnabled::NotConfigured,
            inbound: FirewallAction::NotConfigured,
            outbound: FirewallAction::Allow,
        }];
        let json = serde_json::to_string(&profiles).expect("json");
        assert_eq!(
            json,
            r#"[{"name":"Domain","enabled":"not_configured","inbound":"not_configured","outbound":"allow"}]"#
        );
        assert_eq!(
            serde_json::from_str::<Vec<ProfileState>>(&json).expect("back"),
            profiles
        );
        for word in ["allow", "block", "not_configured", "true", "false"] {
            assert!(RESTORE_SCRIPT.contains(&format!("{word} = ")), "{word}");
        }
    }

    /// Reading is the one firewall operation that changes nothing, so it is
    /// the one that runs against the real Windows Firewall in tests. It also
    /// proves the path from a blocking thread through PowerShell and back.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_the_real_profiles_without_changing_anything() {
        let firewall = WindowsFirewall::new(tokio::runtime::Handle::current(), std::env::temp_dir());
        let profiles = tokio::task::spawn_blocking(move || firewall.read_profiles())
            .await
            .expect("join")
            .expect("profiles");
        let names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Domain", "Private", "Public"]);
    }

    fn active(name: &str, enabled: &str, local_rules: &str) -> ActiveProfile {
        ActiveProfile {
            name: name.into(),
            enabled: enabled.into(),
            local_rules: local_rules.into(),
        }
    }

    #[test]
    fn a_policy_that_overrides_the_lockdown_is_recognized() {
        let fine = [
            active("Domain", "True", "NotConfigured"),
            active("Private", "True", "True"),
            active("Public", "True", ""),
        ];
        assert_eq!(enforcement_problem_of(&fine, &[]), (None, None));

        let off = [
            active("Domain", "False", "True"),
            active("Private", "True", "True"),
            active("Public", "True", "False"),
        ];
        // The networks in use are unknown: every profile counts.
        let problem = enforcement_problem_of(&off, &[]).0.expect("problem");
        assert!(problem.contains("firewall off for the Domain profile"), "{problem}");
        assert!(
            problem.contains("ignore local rules") && problem.contains("Public profile"),
            "{problem}"
        );
        // Names come from the fixed list, never from the script's output.
        let odd = [active("Domain\nforged line", "False", "True")];
        assert_eq!(enforcement_problem_of(&odd, &[]), (None, None));
    }

    /// A common domain setup: Group Policy keeps the firewall off for the Domain profile. Away from the domain
    /// network the lockdown holds, so it is not refused there; on the domain network it would not hold.
    #[test]
    fn only_the_profiles_in_use_decide_whether_isolation_holds() {
        let domain_off = [
            active("Domain", "False", "NotConfigured"),
            active("Private", "True", "NotConfigured"),
            active("Public", "True", "NotConfigured"),
        ];
        let at_home = profiles_in_use(&["Public".into()]);
        assert_eq!(at_home, vec!["Public"]);
        let (now, later) = enforcement_problem_of(&domain_off, &at_home);
        assert_eq!(now, None);
        assert!(later.expect("later").contains("Domain profile"));

        let in_the_office = profiles_in_use(&["DomainAuthenticated".into(), "Public".into(), "nonsense".into()]);
        assert_eq!(in_the_office, vec!["Domain", "Public"]);
        let (now, later) = enforcement_problem_of(&domain_off, &in_the_office);
        assert!(now.expect("now").contains("firewall off for the Domain profile"));
        assert_eq!(later, None);

        // Nothing known about the networks in use: refused, as before.
        assert!(enforcement_problem_of(&domain_off, &profiles_in_use(&[])).0.is_some());
    }

    /// Read-only, like `reads_the_real_profiles_without_changing_anything`.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_the_effective_profiles_without_changing_anything() {
        let firewall = WindowsFirewall::new(tokio::runtime::Handle::current(), std::env::temp_dir());
        let result = tokio::task::spawn_blocking(move || firewall.enforcement_problem())
            .await
            .expect("join");
        assert!(result.is_ok(), "{result:?}");
    }

    /// Read-only, like `reads_the_real_profiles_without_changing_anything`. A machine that is not isolated has no
    /// lockdown rules; reading that must succeed (the "no such group" answer is not an error).
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_what_of_the_lockdown_is_in_place_without_changing_anything() {
        let firewall = WindowsFirewall::new(tokio::runtime::Handle::current(), std::env::temp_dir());
        let result = tokio::task::spawn_blocking(move || firewall.presence())
            .await
            .expect("join");
        let presence = result.expect("read").expect("known");
        assert!(presence.blocking.iter().all(|p| PROFILE_NAMES.contains(&p.as_str())));
    }

    #[test]
    fn what_is_left_of_a_lockdown_is_told_apart() {
        let gone = Presence::default();
        assert!(gone.is_gone() && !gone.is_cut_off());
        let cut_off = Presence {
            rules: 0,
            blocking: vec!["Public".into()],
        };
        assert!(!cut_off.is_gone() && cut_off.is_cut_off());
        let in_place = Presence {
            rules: 30,
            blocking: vec!["Domain".into(), "Private".into(), "Public".into()],
        };
        assert!(!in_place.is_gone() && !in_place.is_cut_off());
        // Block rules alone still contain the machine (the profiles were restored, the rules not yet removed).
        let rules_only = Presence {
            rules: 30,
            blocking: vec![],
        };
        assert!(!rules_only.is_gone() && !rules_only.is_cut_off());
    }

    #[test]
    fn whether_the_networks_in_use_were_known_is_reported() {
        assert!(Enforcement::default().in_use_known, "nothing guessed by default");
        // The trait's own answer, used by firewalls that cannot read the networks in use, guesses nothing either.
        struct Plain;
        impl Firewall for Plain {
            fn read_profiles(&self) -> Result<Vec<ProfileState>, String> {
                Ok(vec![])
            }
            fn apply_rules(&self, _: &SystemChange, _: &RuleSet) -> Result<(), String> {
                Ok(())
            }
            fn block_all(&self, _: &SystemChange) -> Result<(), String> {
                Ok(())
            }
            fn restore_profiles(&self, _: &SystemChange, _: &[ProfileState]) -> Result<(), String> {
                Ok(())
            }
            fn remove_rules(&self, _: &SystemChange) -> Result<(), String> {
                Ok(())
            }
            fn enforcement_problem(&self) -> Result<Option<String>, String> {
                Ok(Some("a problem".into()))
            }
        }
        let found = Plain.enforcement().expect("enforcement");
        assert_eq!(found.now.as_deref(), Some("a problem"));
        assert!(found.in_use_known);
        assert_eq!(
            Plain.presence(),
            Ok(None),
            "cannot tell, so callers trust their records"
        );
    }

    #[test]
    fn rule_group_name_is_consistent() {
        for script in [APPLY_SCRIPT, REMOVE_SCRIPT, PRESENCE_SCRIPT] {
            assert!(script.contains(super::super::RULE_GROUP));
        }
    }
}
