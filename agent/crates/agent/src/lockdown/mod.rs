//! Network isolation (protocol section 4.1).
//!
//! The sequence is: back up the firewall profile state, resolve what must
//! stay reachable, create the allow rules, block everything else, then prove
//! the server is still reachable. Any failure after the backup undoes every
//! change, because the agent must never strand a machine it can no longer
//! manage. The firewall, the resolver, and the reachability probe sit behind
//! traits so the whole sequence, including rollback, is unit-tested with fakes.

pub mod firewall;
pub mod ranges;
pub mod rules;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kajigger_common::files::write_json_atomic;
use kajigger_common::timefmt::now_rfc3339;
use kajigger_common::validate::clean_text;
use serde::{Deserialize, Serialize};

use crate::safety::SystemChange;
pub use firewall::{Firewall, ProfileState, RuleSet};

/// Name of the firewall rule group the agent owns (the firewall scripts
/// spell it out; a test keeps them in step).
#[cfg(test)]
pub const RULE_GROUP: &str = "ITKJ Lockdown";
/// Generation of the rule design (2 = allow rules plus block rules for the complement).
pub const RULE_FORMAT: u32 = 2;
/// How long the agent tries to reach the server before rolling back.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);
/// Most addresses and prefixes taken from the policy's allow list (after
/// resolving host names).
pub const MAX_ALLOW_ADDRESSES: usize = 500;
/// How often host names are resolved again while isolated.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// The broadest allow-list ranges accepted: a /8 for IPv4 (such as 10.0.0.0/8) and a /7 for IPv6 (fc00::/7,
/// unique local addresses). Anything broader would defeat isolation.
pub const MIN_PREFIX_V4: u8 = 8;
pub const MIN_PREFIX_V6: u8 = 7;
/// The most addresses all allow-list ranges together may cover: eight /8s for IPv4 and eight /7s for IPv6. Each
/// range alone may be acceptable while many of them together leave next to nothing blocked.
pub const MAX_ALLOWED_V4: u128 = 8 << 24;
pub const MAX_ALLOWED_V6: u128 = 8 << 121;
/// Entries of the policy's allow list looked at, and host names among them resolved. Each host name is a DNS
/// lookup, which can take seconds when DNS is blocked or down.
pub const MAX_ALLOW_ENTRIES: usize = 1000;
pub const MAX_ALLOW_HOSTS: usize = 64;
/// Addresses kept per host name.
pub const MAX_ADDRESSES_PER_HOST: usize = 32;
/// Most addresses kept of those the server says it has.
pub const MAX_TOLD_ADDRESSES: usize = 8;
/// How long all lookups of one round may take together; they run side by side. A name not answered by then counts
/// as not resolving (and keeps its last known addresses).
pub const RESOLVE_BUDGET: Duration = Duration::from_secs(20);

/// Turns host names into addresses.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str) -> Vec<IpAddr>;
}

/// Checks that the server can be reached through the firewall.
pub trait Probe: Send + Sync {
    fn reachable(&self, addresses: &[SocketAddr]) -> bool;
}

/// Uses the operating system's resolver.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        use std::net::ToSocketAddrs;
        match (host, 0u16).to_socket_addrs() {
            Ok(addrs) => {
                let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                ips.sort();
                ips.dedup();
                ips
            }
            Err(_) => Vec::new(),
        }
    }
}

/// Opens a TCP connection to the server's port.
pub struct TcpProbe;

impl Probe for TcpProbe {
    fn reachable(&self, addresses: &[SocketAddr]) -> bool {
        addresses
            .iter()
            .any(|a| std::net::TcpStream::connect_timeout(a, Duration::from_secs(5)).is_ok())
    }
}

/// One entry of the policy's `allow` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowEntry {
    /// An IP address or CIDR range in canonical form.
    Address(String),
    Host(String),
    Invalid,
}

/// Classifies an `allow` entry. Addresses and ranges are parsed and written
/// back in canonical form, so nothing else can reach the firewall commands.
pub fn classify_allow_entry(entry: &str) -> AllowEntry {
    let e = entry.trim();
    if e.is_empty() || e.len() > 253 {
        return AllowEntry::Invalid;
    }
    if let Ok(ip) = e.parse::<IpAddr>() {
        return AllowEntry::Address(ip.to_string());
    }
    if let Some((ip, prefix)) = e.split_once('/') {
        return match (ip.parse::<IpAddr>(), prefix.parse::<u8>()) {
            (Ok(ip), Ok(prefix))
                if prefix <= if ip.is_ipv4() { 32 } else { 128 } && prefix_is_plain(prefix_text(e)) =>
            {
                // A range such as 0.0.0.0/0 or 2000::/3 would leave nothing (or next to nothing) to block, so the
                // machine would be reported isolated while it is not.
                let shortest = if ip.is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
                if prefix < shortest {
                    return AllowEntry::Invalid;
                }
                AllowEntry::Address(format!("{ip}/{prefix}"))
            }
            _ => AllowEntry::Invalid,
        };
    }
    let valid_host = e.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    });
    // A dotted name made only of digits is a malformed address, not a host.
    let all_numeric = e.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    if valid_host && !all_numeric {
        AllowEntry::Host(e.to_ascii_lowercase())
    } else {
        AllowEntry::Invalid
    }
}

fn prefix_text(entry: &str) -> &str {
    entry.split_once('/').map(|(_, p)| p).unwrap_or_default()
}

fn prefix_is_plain(prefix: &str) -> bool {
    !prefix.is_empty() && prefix.len() <= 3 && prefix.bytes().all(|c| c.is_ascii_digit())
}

/// For a range [`classify_allow_entry`] refuses as too broad: the shortest prefix allowed for its family.
fn broader_than_allowed(entry: &str) -> Option<u8> {
    let (ip, prefix) = entry.trim().split_once('/')?;
    let ip = ip.parse::<IpAddr>().ok()?;
    let prefix = prefix_is_plain(prefix).then(|| prefix.parse::<u8>().ok()).flatten()?;
    let shortest = if ip.is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
    (prefix < shortest).then_some(shortest)
}

/// How many entries of an allow list are described by name in the isolation event, and how much of each.
const IGNORED_SHOWN: usize = 3;
const IGNORED_ENTRY_CHARS: usize = 48;

/// Allow-list entries a resolution left out. Each is logged on the device; the isolation event carries a short
/// sentence (see [`Ignored::sentence`]) so a technician can see why an address is unreachable.
#[derive(Debug, Default, PartialEq, Eq)]
struct Ignored {
    count: usize,
    /// The first few, in words.
    shown: Vec<String>,
    /// How many of `count` the words in `shown` account for.
    covered: usize,
}

impl Ignored {
    fn add(&mut self, entry: &str, why: &str) {
        let entry = clean_text(entry, IGNORED_ENTRY_CHARS, false);
        self.add_many(1, format!("\"{entry}\" ({why})"));
    }

    fn add_many(&mut self, n: usize, words: String) {
        self.count += n;
        if self.shown.len() < IGNORED_SHOWN {
            self.shown.push(words);
            self.covered += n;
        }
    }

    /// One bounded sentence, or `None` when nothing was left out.
    fn sentence(&self) -> Option<String> {
        if self.count == 0 {
            return None;
        }
        let mut s = format!(
            "{} allow-list {} ignored: {}",
            self.count,
            if self.count == 1 { "entry was" } else { "entries were" },
            self.shown.join("; ")
        );
        if self.count > self.covered {
            s.push_str(&format!("; and {} more", self.count - self.covered));
        }
        s.push('.');
        Some(s)
    }
}

/// Everything the manager needs to know to isolate the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub server_host: String,
    pub server_port: u16,
    pub allow: Vec<String>,
    pub allow_dns: bool,
    pub allow_dhcp: bool,
    pub reason: String,
}

/// Persisted in `lockdown-state.json` so isolation survives a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub isolated: bool,
    pub reason: String,
    pub since: String,
    /// Addresses currently allowed by the rule group.
    pub addresses: Vec<String>,
    /// Addresses of the server among them (used when DNS is unavailable later).
    pub server_addresses: Vec<String>,
    /// The addresses the server last said it has. They count while the server's name cannot be looked up.
    pub told_addresses: Vec<String>,
    /// Where the server last proved to be the server (see [`Manager::server_answered_at`]); empty when that was before
    /// the isolation. It stays allowed until the server does so at another address, whatever lookups and the server say.
    pub used_address: String,
    /// The agent isolated itself and the server has not confirmed it yet.
    pub awaiting_server: bool,
    /// The policy switches the current rules were built with.
    pub allow_dns: bool,
    pub allow_dhcp: bool,
    /// Which generation of the rule design the current rules follow; a
    /// newer agent rebuilds rules made by an older one.
    pub rule_format: u32,
    /// The addresses each host name of the allow list resolved to last. A host that does not resolve later (DNS
    /// blocked by the lockdown itself, or briefly down) keeps these instead of dropping out of the rules.
    pub hosts: BTreeMap<String, Vec<String>>,
    /// Written by a release together with "not isolated", and cleared once the backup is gone. A backup found next
    /// to it at startup is that release's leftover, not the trace of an isolation attempt that was cut short.
    pub released: bool,
}

/// What [`Manager::resolve_targets`] found.
struct Targets {
    /// Everything to allow, the server's addresses included.
    addresses: Vec<String>,
    /// The server's addresses; empty when the server cannot be resolved.
    server_ips: Vec<IpAddr>,
    /// The address in use, which may not be among them.
    used: Option<IpAddr>,
    /// The addresses each allow-list host name stands for now.
    hosts: BTreeMap<String, Vec<String>>,
    /// The allow-list entries left out.
    ignored: Ignored,
}

/// Windows' own defaults (firewall on, inbound blocked, outbound allowed), restored when the backup of the
/// profile state is missing or unreadable. Leaving the lockdown's outbound Block in place instead would cut the
/// agent off from the server for good.
fn default_profiles() -> Vec<ProfileState> {
    ["Domain", "Private", "Public"]
        .iter()
        .map(|name| ProfileState {
            name: name.to_string(),
            enabled: firewall::ProfileEnabled::True,
            inbound: firewall::FirewallAction::Block,
            outbound: firewall::FirewallAction::Allow,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolateError {
    /// Nothing on the machine was changed.
    NotAttempted(String),
    /// The firewall was changed and every change was undone.
    RolledBack(String),
}

impl std::fmt::Display for IsolateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IsolateError::NotAttempted(m) => write!(f, "lockdown was not applied: {m}"),
            IsolateError::RolledBack(m) => write!(f, "lockdown was rolled back: {m}"),
        }
    }
}

/// What the startup check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupOutcome {
    NotIsolated,
    /// Persisted isolation was applied again.
    Reapplied,
    /// A previous attempt was interrupted halfway and has been undone, or a release that was interrupted after it
    /// had restored the firewall was finished ([`Manager::startup_finished_release`] tells which).
    Recovered,
    Failed(String),
}

/// Whether the address can be another computer's: not loopback, link-local, multicast, or unspecified.
fn is_other_computer(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            let link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
            !(v6.is_unspecified() || v6.is_loopback() || link_local || v6.is_multicast())
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

/// Whether the address means another computer in another network: private IPv4 ranges, the range shared by carriers and
/// overlay networks (100.64.0.0/10), and unique local or site-local IPv6 addresses.
fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64),
        IpAddr::V6(v6) => v6.segments()[0] & 0xfe00 == 0xfc00 || v6.segments()[0] & 0xffc0 == 0xfec0,
    }
}

/// Resolves `hosts` side by side and waits at most `budget` for all of them. A name whose lookup has not finished
/// by then is missing from the result; its thread ends on its own when the lookup returns.
fn resolve_all(resolver: &Arc<dyn Resolver>, hosts: &[String], budget: Duration) -> BTreeMap<String, Vec<IpAddr>> {
    let (tx, rx) = std::sync::mpsc::channel::<(String, Vec<IpAddr>)>();
    let mut pending = 0usize;
    for host in hosts {
        let (tx, resolver, host) = (tx.clone(), resolver.clone(), host.clone());
        let spawned = std::thread::Builder::new()
            .name("lockdown-resolve".into())
            .spawn(move || {
                let ips = resolver.resolve(&host);
                let _ = tx.send((host, ips));
            });
        match spawned {
            Ok(_) => pending += 1,
            Err(e) => log::warn!(target: "lockdown", "could not start a lookup: {e}"),
        }
    }
    drop(tx);
    let deadline = Instant::now() + budget;
    let mut out = BTreeMap::new();
    while pending > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((host, mut ips)) => {
                pending -= 1;
                ips.sort();
                ips.dedup();
                ips.truncate(MAX_ADDRESSES_PER_HOST);
                out.insert(host, ips);
            }
            Err(_) => {
                log::warn!(target: "lockdown", "{pending} host name(s) did not resolve within {} seconds", budget.as_secs());
                break;
            }
        }
    }
    out
}

pub struct Manager {
    firewall: Box<dyn Firewall>,
    resolver: Arc<dyn Resolver>,
    probe: Box<dyn Probe>,
    backup_file: PathBuf,
    state_file: PathBuf,
    verify_timeout: Duration,
    verify_interval: Duration,
    resolve_budget: Duration,
    state: Mutex<State>,
    /// One change of the firewall at a time. Without it a refresh that resolved its host names before a release
    /// would create the block rules again after the release and record the machine as isolated once more.
    ops: Mutex<()>,
    /// The "not on other networks" warning last logged, so it is not repeated while nothing changed.
    warned_elsewhere: Mutex<Option<String>>,
    /// Set by a refresh that found the lockdown gone from the firewall without the agent removing it; reported
    /// once through [`Manager::enforcement`], so the server hears of it.
    gone: Mutex<Option<String>>,
    /// The allow-list entries the last isolation (or its re-application at startup) left out, as a sentence.
    ignored: Mutex<Option<String>>,
    /// The last `startup` finished an interrupted release rather than undoing an interrupted attempt.
    finished_release: AtomicBool,
    /// The server's end of the connection that is up now, once the server has proved to be the server on it.
    server_at: Mutex<Option<IpAddr>>,
}

/// What `refresh` and `startup` found and did when the firewall held nothing of a lockdown the agent records.
///
/// The lockdown is applied again rather than recorded as released. A release the agent made never gets here (its
/// memory follows the firewall, see `forget_isolation`), so what is left is someone with administrator rights
/// removing it, or a reading of the firewall that came back empty (the firewall service still starting at boot,
/// for one). Recording a release would tell the server the device was released (it clears the lockdown alert) and
/// leave it open until the server's next heartbeat check isolates it again; applying it again keeps a contained
/// machine contained, and a release the server wants follows on its own.
const LOCKDOWN_GONE: &str =
    "the lockdown had been removed from the firewall (no lockdown rules, and no firewall profile blocked \
     outgoing traffic), probably by someone with administrator rights on the device; the agent applied it again";

impl Manager {
    pub fn new(
        firewall: Box<dyn Firewall>,
        resolver: Box<dyn Resolver>,
        probe: Box<dyn Probe>,
        backup_file: PathBuf,
        state_file: PathBuf,
    ) -> Manager {
        let state = std::fs::read_to_string(&state_file)
            .ok()
            .and_then(|t| serde_json::from_str::<State>(&t).ok())
            .unwrap_or_default();
        Manager {
            firewall,
            resolver: Arc::from(resolver),
            probe,
            backup_file,
            state_file,
            verify_timeout: VERIFY_TIMEOUT,
            verify_interval: Duration::from_secs(3),
            resolve_budget: RESOLVE_BUDGET,
            state: Mutex::new(state),
            ops: Mutex::new(()),
            warned_elsewhere: Mutex::new(None),
            gone: Mutex::new(None),
            ignored: Mutex::new(None),
            finished_release: AtomicBool::new(false),
            server_at: Mutex::new(None),
        }
    }

    /// Shortens the verification window (tests).
    #[cfg(test)]
    pub fn with_verify_timing(mut self, timeout: Duration, interval: Duration) -> Manager {
        self.verify_timeout = timeout;
        self.verify_interval = interval;
        self
    }

    /// Shortens the time lookups may take (tests).
    #[cfg(test)]
    pub fn with_resolve_budget(mut self, budget: Duration) -> Manager {
        self.resolve_budget = budget;
        self
    }

    fn ops(&self) -> std::sync::MutexGuard<'_, ()> {
        self.ops.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> State {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn is_isolated(&self) -> bool {
        self.state().isolated
    }

    /// Runs `f` unless the machine is isolated (or an attempt that was cut short still waits to be undone), and holds
    /// back any isolation, release, or refresh meanwhile: they set and back up the same profiles. `false` when `f` did
    /// not run. Blocking.
    pub fn while_released(&self, f: &mut dyn FnMut()) -> bool {
        let _ops = self.ops();
        if self.is_isolated() || self.backup_file.exists() {
            return false;
        }
        f();
        true
    }

    /// Where to reach the server while the machine is isolated, without looking its name up: DNS may be blocked, by the
    /// lockdown itself for one. The address used last comes first, then those the agent found, then those the server
    /// told it. Empty when the machine is not isolated.
    pub fn server_addresses(&self) -> Vec<IpAddr> {
        let state = self.state();
        let mut out: Vec<IpAddr> = Vec::new();
        if state.isolated {
            let used = std::iter::once(&state.used_address);
            for a in used.chain(&state.server_addresses).chain(&state.told_addresses) {
                match a.parse() {
                    Ok(ip) if !out.contains(&ip) => out.push(ip),
                    _ => {}
                }
            }
        }
        out
    }

    /// Notes where the server is: the other end of a connection on which it proved to be the server, with its
    /// certificate (over https) and its welcome. When the server named that address itself, its list takes the place of
    /// what a lookup found earlier: those addresses may belong to somebody else by now. A lookup that works puts back
    /// what it finds. True when any of this is news to an isolated machine; a [`Manager::refresh`] then closes the
    /// addresses that nothing allows any more.
    pub fn server_answered_at(&self, address: IpAddr) -> bool {
        *self.server_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(address);
        let used = address.to_string();
        let state = self.state();
        let given_up = state.told_addresses.contains(&used)
            && state.server_addresses.iter().any(|a| !state.told_addresses.contains(a));
        if !state.isolated || !is_other_computer(&address) || (state.used_address == used && !given_up) {
            return false;
        }
        let kept = self.update_state(|s| {
            if s.isolated {
                s.used_address = used;
                if given_up {
                    s.server_addresses = s.told_addresses.clone();
                }
            }
        });
        if let Err(e) = &kept {
            log::warn!(target: "lockdown", "{e}");
        }
        kept.is_ok()
    }

    /// The connection has ended. An isolated machine keeps the address; the next one starts without it.
    pub fn server_gone(&self) {
        *self.server_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The server's end of the connection that is up now.
    pub fn server_at(&self) -> Option<IpAddr> {
        *self.server_at.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps the addresses the server says it has now. Only an isolated machine needs them, and only addresses another
    /// computer can have are kept. A private address is another computer in every network but the server's, so the
    /// server's word is not enough for one: only those the machine itself found or used for the server stay allowed.
    /// True when they are new; a [`Manager::refresh`] then brings the rules up to date.
    pub fn learn_server_addresses(&self, told: &[String]) -> bool {
        let state = self.state();
        let own = |ip: &IpAddr| {
            let ip = ip.to_string();
            state.used_address == ip || state.server_addresses.contains(&ip)
        };
        let mut told: Vec<String> = told
            .iter()
            .take(MAX_ADDRESSES_PER_HOST)
            .filter_map(|a| a.parse::<IpAddr>().ok())
            .filter(is_other_computer)
            .filter(|ip| {
                let take = !is_private(ip) || own(ip);
                if !take {
                    log::debug!(target: "lockdown", "the server names the private address {ip}, which this device has not used for it; not allowed");
                }
                take
            })
            .map(|ip| ip.to_string())
            .collect();
        told.sort();
        told.dedup();
        told.truncate(MAX_TOLD_ADDRESSES);
        if told.is_empty() || !state.isolated || told == state.told_addresses {
            return false;
        }
        let kept = self.update_state(|s| {
            if s.isolated {
                s.told_addresses = told;
            }
        });
        if let Err(e) = &kept {
            log::warn!(target: "lockdown", "{e}");
        }
        kept.is_ok()
    }

    /// Marks the machine isolated with these server addresses, without touching the firewall (tests of the connection).
    #[cfg(test)]
    pub fn pretend_isolated_with(&self, server_addresses: &[&str]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.isolated = true;
        state.server_addresses = server_addresses.iter().map(|a| a.to_string()).collect();
    }

    /// Marks the machine isolated without touching the firewall (tests of what waits for isolation to end).
    #[cfg(test)]
    pub fn pretend_isolated(&self, isolated: bool) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).isolated = isolated;
    }

    /// Whether the lockdown holds: a Group Policy or MDM setting that keeps it from holding, now or on other
    /// networks, and (once, after a refresh found it) a lockdown removed from the firewall by someone else.
    /// Read-only (one PowerShell run); call from a blocking thread. A refresh can report `elsewhere` turning into
    /// `now` when an isolated machine joins a network whose profile the policy keeps open.
    pub fn enforcement(&self) -> Result<firewall::Enforcement, String> {
        let gone = self.gone.lock().unwrap_or_else(|e| e.into_inner()).take();
        let found = match (self.policy_enforcement(), gone) {
            (found, None) => found?,
            (Err(e), Some(gone)) => {
                log::warn!(target: "lockdown", "could not check whether a policy overrides the firewall: {e}");
                return Ok(firewall::Enforcement {
                    now: Some(gone),
                    ..firewall::Enforcement::default()
                });
            }
            (Ok(mut found), Some(gone)) => {
                // The missing lockdown is certain whatever networks are in use; a policy problem is added only
                // when it is not a guess.
                found.now = Some(match found.now.take().filter(|_| found.in_use_known) {
                    Some(policy) => format!("{gone}; also, {policy}"),
                    None => gone,
                });
                found.in_use_known = true;
                found
            }
        };
        Ok(found)
    }

    /// What Group Policy and MDM do to the lockdown (see [`Manager::enforcement`]), without the one-time report of a
    /// removed lockdown, which belongs to the refresh that found it and not to a new isolation.
    fn policy_enforcement(&self) -> Result<firewall::Enforcement, String> {
        let found = self.firewall.enforcement()?;
        // The refresh asks every five minutes while isolated; the warning is worth one line per change, not
        // one per question.
        let mut warned = self.warned_elsewhere.lock().unwrap_or_else(|e| e.into_inner());
        if *warned != found.elsewhere {
            if let Some(elsewhere) = &found.elsewhere {
                log::warn!(target: "lockdown", "isolation holds on the networks in use now, but not on others: {elsewhere}");
            }
            *warned = found.elsewhere.clone();
        }
        Ok(found)
    }

    /// The allow-list entries the last isolation, or its re-application at startup, left out, as one bounded
    /// sentence for the isolation event (each entry is cleaned and clipped). After a startup that found the lockdown
    /// removed from the firewall, that finding comes first. `None` when there is nothing to add.
    pub fn ignored_entries(&self) -> Option<String> {
        self.ignored.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether the last [`StartupOutcome::Recovered`] finished a release that had been interrupted after it restored
    /// the firewall (and was recorded), rather than undoing an isolation attempt that was cut short.
    pub fn startup_finished_release(&self) -> bool {
        self.finished_release.load(Ordering::SeqCst)
    }

    fn note_ignored(&self, ignored: &Ignored) {
        *self.ignored.lock().unwrap_or_else(|e| e.into_inner()) = ignored.sentence();
    }

    /// Records a release whose firewall part is done: the released state (with its marker) first, then the backup
    /// goes, then the marker. Stopped in between, `startup` finds the backup next to the marker and finishes the
    /// release with it; the other way round it would find isolation without a backup and apply it again.
    fn record_release(&self) -> Result<(), String> {
        self.save_state(State {
            released: true,
            ..State::default()
        })?;
        let _ = std::fs::remove_file(&self.backup_file);
        if !self.backup_file.exists() {
            if let Err(e) = self.update_state(|s| s.released = false) {
                // Harmless on its own: `isolate` clears the marker before it writes a new backup.
                log::warn!(target: "lockdown", "{e}");
            }
        }
        Ok(())
    }

    /// The firewall no longer holds the lockdown but the state file could not say so: memory follows the firewall,
    /// so the agent reports what the machine does and a refresh cannot build the rules again on the strength of the
    /// old record. The file is corrected by the next change of the state, or at the next start (see `startup`).
    fn forget_isolation(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = State::default();
    }

    fn save_state(&self, state: State) -> Result<(), String> {
        self.update_state(|s| *s = state)
    }

    /// Changes the state on disk and in memory as one step, so changes made at the same time are not lost.
    fn update_state(&self, change: impl FnOnce(&mut State)) -> Result<(), String> {
        let mut held = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = held.clone();
        change(&mut next);
        write_json_atomic(&self.state_file, &next).map_err(|e| format!("could not save the lockdown state: {e}"))?;
        *held = next;
        Ok(())
    }

    /// Records whether the server has confirmed a self-initiated isolation.
    pub fn set_awaiting_server(&self, awaiting: bool) {
        if self.state().awaiting_server == awaiting {
            return;
        }
        if let Err(e) = self.update_state(|s| s.awaiting_server = awaiting) {
            log::warn!(target: "lockdown", "{e}");
        }
    }

    fn read_backup(&self) -> Option<Vec<ProfileState>> {
        let text = std::fs::read_to_string(&self.backup_file).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Resolves the server and the allow list.
    fn resolve_targets(&self, request: &Request, previous: &State) -> Targets {
        let mut ignored = Ignored::default();
        if request.allow.len() > MAX_ALLOW_ENTRIES {
            log::warn!(target: "lockdown", "the allow list has more than {MAX_ALLOW_ENTRIES} entries; the rest is ignored");
            let beyond = request.allow.len() - MAX_ALLOW_ENTRIES;
            ignored.add_many(beyond, format!("{beyond} beyond the first {MAX_ALLOW_ENTRIES}"));
        }
        let entries: Vec<(&str, AllowEntry)> = request
            .allow
            .iter()
            .take(MAX_ALLOW_ENTRIES)
            .map(|e| (e.as_str(), classify_allow_entry(e)))
            .collect();
        // Every lookup of this round, side by side and bounded in time.
        let server_ip = request.server_host.parse::<IpAddr>().ok();
        let mut names: Vec<String> = Vec::new();
        for (_, entry) in &entries {
            if let AllowEntry::Host(host) = entry {
                if !names.contains(host) {
                    if names.len() == MAX_ALLOW_HOSTS {
                        log::warn!(target: "lockdown", "the allow list has more than {MAX_ALLOW_HOSTS} host names; the rest is ignored");
                        break;
                    }
                    names.push(host.clone());
                }
            }
        }
        let mut lookups = names.clone();
        if server_ip.is_none() {
            lookups.push(request.server_host.clone());
        }
        let resolved = resolve_all(&self.resolver, &lookups, self.resolve_budget);

        let mut server_ips: Vec<IpAddr> = match server_ip {
            Some(ip) => vec![ip],
            None => resolved.get(&request.server_host).cloned().unwrap_or_default(),
        };
        let mut told: Vec<IpAddr> = Vec::new();
        if server_ips.is_empty() {
            // DNS may be unavailable; keep what worked last time, and add what the server says it has now.
            let parsed = |known: &[String]| known.iter().filter_map(|a| a.parse().ok()).collect();
            server_ips = parsed(&previous.server_addresses);
            told = parsed(&previous.told_addresses);
        }
        // The address in use stays allowed, also when a lookup or the server names others: they may be wrong, or early.
        let used: Option<IpAddr> = previous.used_address.parse().ok();
        let mut extra: Vec<String> = Vec::new();
        let mut hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut covered_v4: u128 = 0;
        let mut covered_v6: u128 = 0;
        for (text, entry) in entries {
            match entry {
                AllowEntry::Address(a) => {
                    // Overlaps are counted twice; that only errs toward refusing.
                    if let Some((family, span)) = ranges::parse_entry(&a) {
                        let size = (span.end - span.start).saturating_add(1);
                        let (covered, limit) = match family {
                            ranges::Family::V4 => (&mut covered_v4, MAX_ALLOWED_V4),
                            ranges::Family::V6 => (&mut covered_v6, MAX_ALLOWED_V6),
                        };
                        if covered.saturating_add(size) > limit {
                            log::warn!(target: "lockdown", "allow entry {a} is ignored: together with the ranges before it, it would leave too little to block");
                            ignored.add(&a, "together with the ranges before it, too little would stay blocked");
                            continue;
                        }
                        *covered += size;
                    }
                    extra.push(a)
                }
                AllowEntry::Host(host) if !names.contains(&host) => {
                    ignored.add(&host, &format!("beyond the first {MAX_ALLOW_HOSTS} host names"));
                }
                AllowEntry::Host(host) => {
                    if hosts.contains_key(&host) {
                        continue;
                    }
                    let mut ips: Vec<String> = resolved
                        .get(&host)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|ip| ip.to_string())
                        .collect();
                    if ips.is_empty() {
                        // The state file is the agent's own, but only well-formed addresses go to the firewall.
                        ips = previous
                            .hosts
                            .get(&host)
                            .map(|known| {
                                known
                                    .iter()
                                    .filter_map(|a| a.parse::<IpAddr>().ok())
                                    .map(|ip| ip.to_string())
                                    .take(MAX_ADDRESSES_PER_HOST)
                                    .collect()
                            })
                            .unwrap_or_default();
                        if ips.is_empty() {
                            log::warn!(target: "lockdown", "allow entry {host} does not resolve and is skipped for now");
                            ignored.add(&host, "does not resolve");
                        } else {
                            log::warn!(target: "lockdown", "allow entry {host} does not resolve; its last known addresses stay allowed");
                        }
                    }
                    if !ips.is_empty() {
                        hosts.insert(host, ips.clone());
                    }
                    extra.extend(ips);
                }
                AllowEntry::Invalid => {
                    log::warn!(target: "lockdown", "ignoring an invalid allow entry");
                    match broader_than_allowed(text) {
                        Some(shortest) => ignored.add(text, &format!("broader than /{shortest}")),
                        None => ignored.add(text, "not an address, range, or host name"),
                    }
                }
            }
        }
        // The cap applies to the allow list only; the server's own addresses
        // are always part of the result.
        extra.sort();
        extra.dedup();
        if extra.len() > MAX_ALLOW_ADDRESSES {
            log::warn!(target: "lockdown", "the allow list has more than {MAX_ALLOW_ADDRESSES} addresses; the rest is ignored");
            let beyond = extra.len() - MAX_ALLOW_ADDRESSES;
            ignored.add_many(
                beyond,
                format!("{beyond} addresses beyond the first {MAX_ALLOW_ADDRESSES}"),
            );
            extra.truncate(MAX_ALLOW_ADDRESSES);
        }
        let mut addresses: Vec<String> = server_ips.iter().chain(&told).chain(&used).map(|ip| ip.to_string()).collect();
        addresses.extend(extra);
        addresses.sort();
        addresses.dedup();
        Targets {
            addresses,
            server_ips,
            used,
            hosts,
            ignored,
        }
    }

    /// Restores the profiles, then removes the rule group. While the default action may still be Block, the
    /// allow rules are the agent's only way to the server, so they are removed only once the profiles are back.
    /// On failure the backup stays on disk so the next start can try again.
    fn undo(&self, permit: &SystemChange, backup: &[ProfileState]) -> Result<(), String> {
        if let Err(e) = self.firewall.restore_profiles(permit, backup) {
            return Err(format!(
                "restoring the firewall profiles failed: {e}; the lockdown rules were kept so the agent can still reach the server"
            ));
        }
        self.firewall
            .remove_rules(permit)
            .map_err(|e| format!("removing the lockdown rules failed: {e}"))?;
        let _ = std::fs::remove_file(&self.backup_file);
        Ok(())
    }

    fn rolled_back(&self, permit: &SystemChange, backup: &[ProfileState], cause: String) -> IsolateError {
        match self.undo(permit, backup) {
            Ok(()) => IsolateError::RolledBack(cause),
            Err(e) => {
                log::error!(target: "lockdown", "rollback incomplete: {e}");
                IsolateError::RolledBack(format!("{cause}; rollback incomplete: {e}"))
            }
        }
    }

    fn verify(&self, server: &[SocketAddr]) -> bool {
        let deadline = Instant::now() + self.verify_timeout;
        loop {
            if self.probe.reachable(server) {
                return true;
            }
            if Instant::now() + self.verify_interval > deadline {
                return false;
            }
            std::thread::sleep(self.verify_interval);
        }
    }

    /// Isolates the machine. Blocking; call from a blocking thread.
    pub fn isolate(&self, permit: &SystemChange, request: &Request, self_initiated: bool) -> Result<(), IsolateError> {
        let _ops = self.ops();
        let mut previous = self.state();
        if previous.isolated {
            return Ok(());
        }
        previous.used_address = match self.server_at().filter(is_other_computer) {
            Some(ip) => ip.to_string(),
            None => String::new(),
        };
        // A removed lockdown that was not reported yet belongs to the isolation that ended; this one starts afresh.
        self.gone.lock().unwrap_or_else(|e| e.into_inner()).take();

        // 2. Resolve first: without a server address nothing may be blocked.
        let Targets {
            addresses,
            server_ips,
            used,
            hosts,
            ignored,
        } = self.resolve_targets(request, &previous);
        self.note_ignored(&ignored);
        if server_ips.is_empty() {
            return Err(IsolateError::NotAttempted(format!(
                "the server host {} does not resolve",
                request.server_host
            )));
        }

        // A release's marker left behind (its last write failed) would make an attempt cut short after the next
        // step look like that release at startup.
        if previous.released {
            self.update_state(|s| s.released = false)
                .map_err(IsolateError::NotAttempted)?;
        }

        // 1. Save the profile state. An existing backup belongs to an earlier
        //    attempt and already holds the original state, so it is kept.
        let backup = match self.read_backup() {
            Some(existing) => existing,
            None => {
                let profiles = self
                    .firewall
                    .read_profiles()
                    .map_err(|e| IsolateError::NotAttempted(format!("could not read the firewall profiles: {e}")))?;
                if profiles.is_empty() {
                    return Err(IsolateError::NotAttempted(
                        "the firewall reported no profiles".to_string(),
                    ));
                }
                write_json_atomic(&self.backup_file, &profiles)
                    .map_err(|e| IsolateError::NotAttempted(format!("could not save the firewall backup: {e}")))?;
                profiles
            }
        };

        // 3. Allow rules for the allowed set, block rules for everything else.
        let rules = RuleSet::build(&addresses, request.allow_dns, request.allow_dhcp);
        if let Err(e) = self.firewall.apply_rules(permit, &rules) {
            return Err(self.rolled_back(permit, &backup, format!("could not create the firewall rules: {e}")));
        }

        // 4. Block everything else.
        if let Err(e) = self.firewall.block_all(permit) {
            return Err(self.rolled_back(permit, &backup, format!("could not set the firewall to block: {e}")));
        }
        // A Group Policy that switches a profile off or ignores local rules overrides everything above; the
        // machine would be reported isolated while it is not.
        match self.policy_enforcement().map(|e| e.now) {
            Ok(None) => {}
            Ok(Some(problem)) => return Err(self.rolled_back(permit, &backup, problem)),
            Err(e) => log::warn!(target: "lockdown", "could not check whether a policy overrides the firewall: {e}"),
        }

        // 5. Prove the server is still reachable.
        let server: Vec<SocketAddr> = server_ips
            .iter()
            .chain(&used)
            .map(|ip| SocketAddr::new(*ip, request.server_port))
            .collect();
        if !self.verify(&server) {
            return Err(self.rolled_back(
                permit,
                &backup,
                format!(
                    "the server was not reachable within {} seconds",
                    self.verify_timeout.as_secs()
                ),
            ));
        }

        // 6. Persist.
        let state = State {
            isolated: true,
            reason: request.reason.clone(),
            since: now_rfc3339(),
            addresses,
            server_addresses: server_ips.iter().map(|ip| ip.to_string()).collect(),
            told_addresses: Vec::new(),
            used_address: previous.used_address,
            awaiting_server: self_initiated,
            allow_dns: request.allow_dns,
            allow_dhcp: request.allow_dhcp,
            rule_format: RULE_FORMAT,
            hosts,
            released: false,
        };
        if let Err(e) = self.save_state(state) {
            return Err(self.rolled_back(permit, &backup, e));
        }
        Ok(())
    }

    /// Restores the saved profile state and removes the rule group.
    ///
    /// The rules are removed only after the profiles are restored: with the default action still Block, removing
    /// them first would cut the agent off from the server, and nothing could release the machine any more. A
    /// missing or unreadable backup is replaced by Windows' defaults for the same reason.
    pub fn release(&self, permit: &SystemChange) -> Result<(), String> {
        let _ops = self.ops();
        let state = self.state();
        let backup_on_disk = self.backup_file.exists();
        if !state.isolated && !backup_on_disk {
            return Ok(());
        }
        let (profiles, backup_lost) = match self.read_backup() {
            Some(profiles) => (profiles, false),
            None => (default_profiles(), true),
        };
        if let Err(e) = self.firewall.restore_profiles(permit, &profiles) {
            return Err(format!(
                "restoring the firewall profiles failed: {e}; the lockdown rules were kept so the agent can still reach the server"
            ));
        }
        // Still isolated in the state (and in effect, through the block rules) until the rules are gone.
        self.firewall
            .remove_rules(permit)
            .map_err(|e| format!("removing the lockdown rules failed: {e}"))?;
        if let Err(e) = self.record_release() {
            // The firewall is released all the same. Were the agent to go on believing it isolated, a refresh could
            // build the block rules again when an address changes, isolating a machine the server released.
            self.forget_isolation();
            return Err(format!(
                "the firewall was released, but {e}; the device is reported as not isolated"
            ));
        }
        if backup_lost {
            Err(
                "the saved firewall profile state was missing or unreadable, so Windows' defaults were restored \
                 (firewall on, inbound blocked, outbound allowed)"
                    .to_string(),
            )
        } else {
            Ok(())
        }
    }

    /// Resolves host names again and updates the rules when the result changed.
    pub fn refresh(&self, permit: &SystemChange, request: &Request) -> Result<bool, String> {
        let before = self.state();
        if !before.isolated {
            return Ok(false);
        }
        // Resolving can take a while; it happens before the firewall is held, and the state is looked at again
        // afterward: a release in between must not be undone by rules built for the isolation it ended.
        let Targets {
            addresses,
            server_ips,
            used: _,
            hosts,
            ignored: _,
        } = self.resolve_targets(request, &before);
        let _ops = self.ops();
        let state = self.state();
        if !state.isolated || state.since != before.since {
            return Ok(false);
        }
        if state.told_addresses != before.told_addresses
            || state.used_address != before.used_address
            || state.server_addresses != before.server_addresses
        {
            // The server's addresses arrived in the meantime; the refresh that follows them has them in its rules.
            return Ok(false);
        }
        // The firewall is asked what of the lockdown it still holds: rules alone, or all of it, may have to be put
        // back (see `LOCKDOWN_GONE`).
        let mut cut_off = false;
        let mut gone = false;
        match self.firewall.presence() {
            Ok(Some(found)) if found.is_gone() => {
                log::error!(target: "lockdown", "the lockdown was removed from the firewall; applying it again");
                gone = true;
            }
            Ok(Some(found)) if found.is_cut_off() => {
                // Without its rules the lockdown blocks the agent's own way to the server too.
                log::warn!(target: "lockdown", "the lockdown rules are gone while the firewall still blocks; creating them again");
                cut_off = true;
            }
            Ok(_) => {}
            Err(e) => log::warn!(target: "lockdown", "could not read what of the lockdown is in the firewall: {e}"),
        }
        let unchanged = !cut_off
            && !gone
            && addresses == state.addresses
            && request.allow_dns == state.allow_dns
            && request.allow_dhcp == state.allow_dhcp
            && state.rule_format == RULE_FORMAT;
        if server_ips.is_empty() {
            if gone {
                log::error!(target: "lockdown", "the removed lockdown was not applied again: the server host does not resolve");
            }
            return Ok(false);
        }
        let server_addresses: Vec<String> = server_ips.iter().map(|ip| ip.to_string()).collect();
        if unchanged {
            if hosts != state.hosts || server_addresses != state.server_addresses {
                // Same rules, but what each name stands for is worth remembering for a later DNS failure.
                self.update_state(|s| {
                    s.hosts = hosts;
                    s.server_addresses = server_addresses;
                })?;
            }
            return Ok(false);
        }
        let rules = RuleSet::build(&addresses, request.allow_dns, request.allow_dhcp);
        self.firewall.apply_rules(permit, &rules)?;
        if gone {
            self.firewall.block_all(permit)?;
            // Reported once by the next `enforcement` (the refresh task's lapse check), as the server must hear it.
            *self.gone.lock().unwrap_or_else(|e| e.into_inner()) = Some(LOCKDOWN_GONE.to_string());
        }
        self.update_state(|s| {
            s.addresses = addresses;
            s.server_addresses = server_addresses;
            s.allow_dns = request.allow_dns;
            s.allow_dhcp = request.allow_dhcp;
            s.rule_format = RULE_FORMAT;
            s.hosts = hosts;
        })?;
        Ok(true)
    }

    /// Run before connecting: applies persisted isolation again, or undoes an
    /// attempt that was interrupted before it completed.
    pub fn startup(&self, permit: &SystemChange, request: &Request) -> StartupOutcome {
        let _ops = self.ops();
        let state = self.state();
        self.finished_release.store(false, Ordering::SeqCst);
        if !state.isolated {
            // A backup without isolation means the agent stopped in the middle of an attempt (the machine may be half
            // blocked), or in a release after it restored the firewall (the marker says so). Either way the backup
            // puts the profiles back and the rules go.
            let outcome = match self.read_backup() {
                Some(backup) => match self.undo(permit, &backup) {
                    Ok(()) => StartupOutcome::Recovered,
                    Err(e) => StartupOutcome::Failed(e),
                },
                // A backup file that cannot be read still marks an interrupted attempt; as in `release`,
                // Windows' defaults stand in for it rather than leaving the firewall half blocked.
                None if self.backup_file.exists() => match self.undo(permit, &default_profiles()) {
                    Ok(()) => StartupOutcome::Recovered,
                    Err(e) => StartupOutcome::Failed(e),
                },
                None => StartupOutcome::NotIsolated,
            };
            if state.released {
                if outcome == StartupOutcome::Recovered {
                    self.finished_release.store(true, Ordering::SeqCst);
                }
                if !self.backup_file.exists() {
                    if let Err(e) = self.update_state(|s| s.released = false) {
                        log::warn!(target: "lockdown", "{e}");
                    }
                }
            }
            return outcome;
        }
        // Applied again whatever the firewall holds (see `LOCKDOWN_GONE`); when it held nothing of the lockdown, the
        // startup event says so.
        let removed = matches!(self.firewall.presence(), Ok(Some(found)) if found.is_gone());
        if removed {
            log::error!(target: "lockdown", "at startup the lockdown was found removed from the firewall; applying it again");
        }
        // Keep every address that was allowed before: at boot DNS may not
        // answer yet, and losing the server's address would strand the machine.
        let Targets {
            mut addresses,
            server_ips,
            used: _,
            hosts,
            ignored,
        } = self.resolve_targets(request, &state);
        self.note_ignored(&ignored);
        if removed {
            let mut note = self.ignored.lock().unwrap_or_else(|e| e.into_inner());
            let mut first = LOCKDOWN_GONE.to_string();
            if let Some(c) = first.get_mut(0..1) {
                c.make_ascii_uppercase();
            }
            *note = Some(match note.take() {
                Some(entries) => format!("{first}. {entries}"),
                None => first,
            });
        }
        addresses.extend(state.addresses.iter().cloned());
        addresses.sort();
        addresses.dedup();
        let rules = RuleSet::build(&addresses, request.allow_dns, request.allow_dhcp);
        if let Err(e) = self.firewall.apply_rules(permit, &rules) {
            return StartupOutcome::Failed(format!("could not re-create the firewall rules: {e}"));
        }
        if let Err(e) = self.firewall.block_all(permit) {
            return StartupOutcome::Failed(format!("could not set the firewall to block: {e}"));
        }
        let mut next = State {
            addresses,
            allow_dns: request.allow_dns,
            allow_dhcp: request.allow_dhcp,
            rule_format: RULE_FORMAT,
            hosts,
            ..state
        };
        if !server_ips.is_empty() {
            next.server_addresses = server_ips.iter().map(|ip| ip.to_string()).collect();
        }
        if let Err(e) = self.save_state(next) {
            return StartupOutcome::Failed(e);
        }
        if let Ok(Some(problem)) = self.policy_enforcement().map(|e| e.now) {
            // Rolling back here would release a machine the server wants isolated; the isolation stays (it may
            // still hold on some networks) and the error says it is not complete.
            return StartupOutcome::Failed(format!("isolation was applied again, but {problem}"));
        }
        StartupOutcome::Reapplied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockdown::firewall::{FirewallAction, ProfileEnabled};
    use crate::safety::SafeMode;
    use std::sync::Arc;

    #[derive(Default)]
    struct FakeState {
        profiles: Vec<ProfileState>,
        rules: Option<RuleSet>,
        calls: Vec<String>,
        fail_read: bool,
        fail_apply: bool,
        fail_block: bool,
        fail_restore: bool,
        /// What `enforcement_problem` reports.
        unenforced: Option<String>,
        /// `presence` answers "cannot tell", as the fakes elsewhere do.
        presence_unknown: bool,
    }

    #[derive(Clone)]
    struct FakeFirewall(Arc<Mutex<FakeState>>);

    impl FakeFirewall {
        fn new() -> FakeFirewall {
            let profiles = ["Domain", "Private", "Public"]
                .iter()
                .enumerate()
                .map(|(i, name)| ProfileState {
                    name: name.to_string(),
                    // A deliberately mixed starting point: Private is off
                    // and Public was never configured.
                    enabled: [
                        ProfileEnabled::True,
                        ProfileEnabled::False,
                        ProfileEnabled::NotConfigured,
                    ][i],
                    inbound: FirewallAction::Block,
                    outbound: FirewallAction::Allow,
                })
                .collect();
            FakeFirewall(Arc::new(Mutex::new(FakeState {
                profiles,
                ..FakeState::default()
            })))
        }
        fn get(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.0.lock().expect("fake lock")
        }
    }

    impl Firewall for FakeFirewall {
        fn read_profiles(&self) -> Result<Vec<ProfileState>, String> {
            let mut s = self.get();
            s.calls.push("read".into());
            if s.fail_read {
                return Err("read failed".into());
            }
            Ok(s.profiles.clone())
        }
        fn apply_rules(&self, _permit: &SystemChange, rules: &RuleSet) -> Result<(), String> {
            let mut s = self.get();
            s.calls.push("apply".into());
            if s.fail_apply {
                return Err("apply failed".into());
            }
            s.rules = Some(rules.clone());
            Ok(())
        }
        fn block_all(&self, _permit: &SystemChange) -> Result<(), String> {
            let mut s = self.get();
            s.calls.push("block".into());
            if s.fail_block {
                return Err("block failed".into());
            }
            for p in &mut s.profiles {
                p.enabled = ProfileEnabled::True;
                p.inbound = FirewallAction::Block;
                p.outbound = FirewallAction::Block;
            }
            Ok(())
        }
        fn restore_profiles(&self, _permit: &SystemChange, profiles: &[ProfileState]) -> Result<(), String> {
            let mut s = self.get();
            s.calls.push("restore".into());
            if s.fail_restore {
                return Err("restore failed".into());
            }
            s.profiles = profiles.to_vec();
            Ok(())
        }
        fn remove_rules(&self, _permit: &SystemChange) -> Result<(), String> {
            let mut s = self.get();
            s.calls.push("remove".into());
            s.rules = None;
            Ok(())
        }
        fn enforcement_problem(&self) -> Result<Option<String>, String> {
            Ok(self.get().unenforced.clone())
        }
        fn presence(&self) -> Result<Option<firewall::Presence>, String> {
            let s = self.get();
            if s.presence_unknown {
                return Ok(None);
            }
            Ok(Some(firewall::Presence {
                rules: s
                    .rules
                    .as_ref()
                    .map_or(0, |r| r.allow_rules().count() + r.block_rules().count()),
                blocking: s
                    .profiles
                    .iter()
                    .filter(|p| p.outbound == FirewallAction::Block)
                    .map(|p| p.name.clone())
                    .collect(),
            }))
        }
    }

    struct FakeResolver(Vec<(&'static str, Vec<IpAddr>)>);
    impl Resolver for FakeResolver {
        fn resolve(&self, host: &str) -> Vec<IpAddr> {
            self.0
                .iter()
                .find(|(h, _)| *h == host)
                .map(|(_, ips)| ips.clone())
                .unwrap_or_default()
        }
    }

    struct FakeProbe {
        reachable: bool,
        seen: Arc<Mutex<Vec<SocketAddr>>>,
    }
    impl Probe for FakeProbe {
        fn reachable(&self, addresses: &[SocketAddr]) -> bool {
            self.seen.lock().expect("probe lock").extend_from_slice(addresses);
            self.reachable
        }
    }

    struct Fixture {
        fw: FakeFirewall,
        manager: Manager,
        dir: PathBuf,
        probed: Arc<Mutex<Vec<SocketAddr>>>,
        original: Vec<ProfileState>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn fixture_in(dir: PathBuf, fw: FakeFirewall, reachable: bool) -> Fixture {
        std::fs::create_dir_all(&dir).expect("mkdir");
        let probed = Arc::new(Mutex::new(Vec::new()));
        let resolver = FakeResolver(vec![
            ("rmm.example.com", vec![ip("203.0.113.10"), ip("2001:db8::10")]),
            ("dc01.corp.local", vec![ip("10.1.1.5")]),
        ]);
        let original = fw.get().profiles.clone();
        let manager = Manager::new(
            Box::new(fw.clone()),
            Box::new(resolver),
            Box::new(FakeProbe {
                reachable,
                seen: probed.clone(),
            }),
            dir.join("lockdown-backup.json"),
            dir.join("lockdown-state.json"),
        )
        .with_verify_timing(Duration::from_millis(30), Duration::from_millis(10));
        Fixture {
            fw,
            manager,
            dir,
            probed,
            original,
        }
    }

    fn fixture(reachable: bool) -> Fixture {
        let dir = std::env::temp_dir().join(format!("kajigger-lockdown-test-{}", uuid::Uuid::new_v4().as_simple()));
        fixture_in(dir, FakeFirewall::new(), reachable)
    }

    fn request() -> Request {
        Request {
            server_host: "rmm.example.com".into(),
            server_port: 443,
            allow: vec![
                "198.51.100.7".into(),
                "10.0.0.0/8".into(),
                "dc01.corp.local".into(),
                "bad entry!".into(),
            ],
            allow_dns: true,
            allow_dhcp: false,
            reason: "Threat detected".into(),
        }
    }

    fn permit() -> SystemChange {
        SafeMode::new(false).authorize("test").expect("permit")
    }

    #[test]
    fn allow_entries() {
        assert_eq!(
            classify_allow_entry("203.0.113.10"),
            AllowEntry::Address("203.0.113.10".into())
        );
        assert_eq!(
            classify_allow_entry(" 10.0.0.0/8 "),
            AllowEntry::Address("10.0.0.0/8".into())
        );
        assert_eq!(
            classify_allow_entry("2001:DB8::1"),
            AllowEntry::Address("2001:db8::1".into())
        );
        assert_eq!(
            classify_allow_entry("2001:db8::/32"),
            AllowEntry::Address("2001:db8::/32".into())
        );
        assert_eq!(
            classify_allow_entry("DC01.corp.local"),
            AllowEntry::Host("dc01.corp.local".into())
        );
        assert_eq!(
            classify_allow_entry("fileserver"),
            AllowEntry::Host("fileserver".into())
        );
        for bad in [
            "",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "2001:db8::/129",
            "1.2.3",
            "999.1.1.1",
            "host name",
            "host;rm",
            "-bad.example",
            "a..b",
            "any",
            "10.0.0.1-10.0.0.9\"",
            "$(x)",
        ] {
            if bad == "any" {
                // A bare word is a valid host name; it is resolved, never passed to the firewall as a keyword.
                assert_eq!(classify_allow_entry(bad), AllowEntry::Host("any".into()));
            } else {
                assert_eq!(classify_allow_entry(bad), AllowEntry::Invalid, "{bad:?}");
            }
        }
    }

    #[test]
    fn isolates_in_the_documented_order() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");

        let fw = f.fw.get();
        assert_eq!(fw.calls, vec!["read", "apply", "block"]);
        let rules = fw.rules.clone().expect("rules");
        assert_eq!(
            rules.allowed,
            vec!["10.0.0.0/8", "10.1.1.5", "198.51.100.7", "2001:db8::10", "203.0.113.10"]
        );
        assert!(rules.allow_dns && !rules.allow_dhcp);
        assert!(fw.profiles.iter().all(|p| {
            p.enabled == ProfileEnabled::True
                && p.inbound == FirewallAction::Block
                && p.outbound == FirewallAction::Block
        }));
        drop(fw);

        let state = f.manager.state();
        assert!(state.isolated);
        assert_eq!(state.reason, "Threat detected");
        assert_eq!(state.server_addresses, vec!["203.0.113.10", "2001:db8::10"]);
        assert!(!state.awaiting_server);
        let backup: Vec<ProfileState> =
            serde_json::from_str(&std::fs::read_to_string(f.dir.join("lockdown-backup.json")).expect("backup"))
                .expect("json");
        assert_eq!(backup, f.original, "the backup holds the state from before the change");
        let probed = f.probed.lock().expect("probed");
        assert!(probed.contains(&SocketAddr::new(ip("203.0.113.10"), 443)));
    }

    #[test]
    fn unreachable_server_rolls_everything_back() {
        let f = fixture(false);
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(
            matches!(err, IsolateError::RolledBack(ref m) if m.contains("not reachable")),
            "{err:?}"
        );

        let fw = f.fw.get();
        assert_eq!(fw.calls, vec!["read", "apply", "block", "restore", "remove"]);
        assert_eq!(fw.profiles, f.original, "profiles are exactly as before");
        assert!(fw.rules.is_none(), "the rule group is gone");
        drop(fw);
        assert!(!f.manager.is_isolated());
        assert!(!f.dir.join("lockdown-backup.json").exists());
        assert!(!f.dir.join("lockdown-state.json").exists());
    }

    #[test]
    fn rule_failure_rolls_back_before_blocking() {
        let f = fixture(true);
        f.fw.get().fail_apply = true;
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(matches!(err, IsolateError::RolledBack(_)));
        let fw = f.fw.get();
        assert_eq!(fw.calls, vec!["read", "apply", "restore", "remove"]);
        assert!(
            !fw.calls.contains(&"block".to_string()),
            "the default action was never changed"
        );
        assert_eq!(fw.profiles, f.original);
        assert!(!f.dir.join("lockdown-backup.json").exists());
    }

    #[test]
    fn block_failure_rolls_back() {
        let f = fixture(true);
        f.fw.get().fail_block = true;
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(matches!(err, IsolateError::RolledBack(_)));
        let fw = f.fw.get();
        assert_eq!(fw.calls, vec!["read", "apply", "block", "restore", "remove"]);
        assert_eq!(fw.profiles, f.original);
        assert!(fw.rules.is_none());
        drop(fw);
        assert!(!f.manager.is_isolated());
    }

    #[test]
    fn nothing_is_touched_without_a_backup_or_a_server_address() {
        // The profiles cannot be read: no backup, so no change.
        let f = fixture(true);
        f.fw.get().fail_read = true;
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(matches!(err, IsolateError::NotAttempted(_)));
        assert_eq!(f.fw.get().calls, vec!["read"]);

        // The server does not resolve: the firewall is not even read.
        let f = fixture(true);
        let mut req = request();
        req.server_host = "unknown.example.org".into();
        let err = f.manager.isolate(&permit(), &req, false).expect_err("must fail");
        assert!(matches!(err, IsolateError::NotAttempted(ref m) if m.contains("does not resolve")));
        assert!(f.fw.get().calls.is_empty());
        assert!(!f.dir.join("lockdown-backup.json").exists());

        // The backup cannot be written (its path is a directory): no change.
        let f = fixture(true);
        std::fs::create_dir_all(f.dir.join("lockdown-backup.json")).expect("mkdir");
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(matches!(err, IsolateError::NotAttempted(_)), "{err:?}");
        assert_eq!(f.fw.get().calls, vec!["read"]);
        assert_eq!(f.fw.get().profiles, f.original);
    }

    #[test]
    fn failed_rollback_is_reported_and_retried_at_startup() {
        let f = fixture(false);
        f.fw.get().fail_restore = true;
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(
            matches!(err, IsolateError::RolledBack(ref m) if m.contains("rollback incomplete")),
            "{err:?}"
        );
        assert!(
            f.dir.join("lockdown-backup.json").exists(),
            "the backup is kept for another try"
        );
        assert!(!f.manager.is_isolated());
        assert!(
            f.fw.get().rules.is_some(),
            "with the profiles still blocking, the allow rules stay so the agent can reach the server"
        );

        // The next start finds a backup without isolation and finishes the rollback.
        f.fw.get().fail_restore = false;
        assert_eq!(f.manager.startup(&permit(), &request()), StartupOutcome::Recovered);
        assert_eq!(f.fw.get().profiles, f.original);
        assert!(f.fw.get().rules.is_none());
        assert!(!f.dir.join("lockdown-backup.json").exists());
    }

    #[test]
    fn isolating_twice_keeps_the_original_backup() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("first");
        f.manager
            .isolate(&permit(), &request(), false)
            .expect("second is a no-op");
        assert_eq!(f.fw.get().calls, vec!["read", "apply", "block"]);
        f.manager.release(&permit()).expect("release");
        assert_eq!(
            f.fw.get().profiles,
            f.original,
            "release restores the pre-lockdown state, not the blocked one"
        );
    }

    #[test]
    fn release_restores_and_cleans_up() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), true).expect("isolate");
        assert!(f.manager.state().awaiting_server);
        f.manager.release(&permit()).expect("release");
        let fw = f.fw.get();
        assert_eq!(fw.calls[3..], ["restore", "remove"]);
        assert_eq!(fw.profiles, f.original);
        assert!(fw.rules.is_none());
        drop(fw);
        assert_eq!(f.manager.state(), State::default());
        assert!(!f.dir.join("lockdown-backup.json").exists());

        // Releasing when nothing is isolated does not touch the firewall.
        let before = f.fw.get().calls.len();
        f.manager.release(&permit()).expect("no-op");
        assert_eq!(f.fw.get().calls.len(), before);
    }

    /// Removing the rules while the default action is still Block would leave the agent no way to the server,
    /// and nothing could release the machine any more.
    #[test]
    fn a_failed_restore_keeps_the_rules_and_the_isolation_until_a_retry() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        f.fw.get().fail_restore = true;
        let err = f.manager.release(&permit()).expect_err("restore fails");
        assert!(err.contains("rules were kept"), "{err}");
        let fw = f.fw.get();
        assert_eq!(fw.calls[3..], ["restore"], "the rules are not removed");
        assert!(fw.rules.is_some());
        drop(fw);
        assert!(
            f.manager.is_isolated(),
            "still isolated, so a later release tries again"
        );
        assert!(f.dir.join("lockdown-backup.json").exists());

        f.fw.get().fail_restore = false;
        f.manager.release(&permit()).expect("second release");
        assert_eq!(f.fw.get().profiles, f.original);
        assert!(f.fw.get().rules.is_none());
        assert!(!f.manager.is_isolated());
    }

    /// A release stopped after the released state was written but before the backup was removed is finished at
    /// the next start with the real backup, not re-applied and later released to Windows' defaults.
    #[test]
    fn a_release_cut_short_before_the_backup_is_removed_is_finished_at_startup() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let backup = std::fs::read(f.dir.join("lockdown-backup.json")).expect("backup");
        f.manager.release(&permit()).expect("release");
        // Put the firewall and the backup back as they were at the moment the agent stopped.
        std::fs::write(f.dir.join("lockdown-backup.json"), backup).expect("write");
        assert!(!f.manager.is_isolated(), "the released state was written first");
        assert_eq!(f.manager.startup(&permit(), &request()), StartupOutcome::Recovered);
        assert_eq!(f.fw.get().profiles, f.original, "restored from the real backup");
        assert!(!f.dir.join("lockdown-backup.json").exists());
    }

    #[test]
    fn a_lost_backup_releases_to_windows_defaults_instead_of_blocking_everything() {
        for damage in ["missing", "unreadable"] {
            let f = fixture(true);
            f.manager.isolate(&permit(), &request(), false).expect("isolate");
            let backup = f.dir.join("lockdown-backup.json");
            if damage == "missing" {
                std::fs::remove_file(&backup).expect("remove");
            } else {
                std::fs::write(&backup, "{ not json").expect("write");
            }
            let err = f.manager.release(&permit()).expect_err("reported");
            assert!(err.contains("Windows' defaults were restored"), "{err}");
            let fw = f.fw.get();
            assert!(fw.rules.is_none());
            assert!(
                fw.profiles.iter().all(|p| p.enabled == ProfileEnabled::True
                    && p.inbound == FirewallAction::Block
                    && p.outbound == FirewallAction::Allow),
                "outbound is open again, so the agent reaches the server ({damage})"
            );
            drop(fw);
            assert!(!f.manager.is_isolated());
            assert!(!backup.exists());
        }
    }

    #[test]
    fn an_unreadable_backup_of_an_interrupted_attempt_is_undone_at_startup() {
        let f = fixture(true);
        // The agent stopped after blocking, before it recorded the isolation; the backup is damaged.
        f.fw.get().rules = Some(RuleSet::build(&["203.0.113.10".to_string()], true, true));
        f.fw.block_all(&permit()).expect("block");
        std::fs::write(f.dir.join("lockdown-backup.json"), "garbage").expect("write");
        assert_eq!(f.manager.startup(&permit(), &request()), StartupOutcome::Recovered);
        let fw = f.fw.get();
        assert!(fw.rules.is_none());
        assert!(fw.profiles.iter().all(|p| p.outbound == FirewallAction::Allow));
        drop(fw);
        assert!(!f.dir.join("lockdown-backup.json").exists());
    }

    #[test]
    fn a_policy_that_overrides_the_firewall_rolls_the_lockdown_back() {
        let f = fixture(true);
        f.fw.get().unenforced = Some("a policy keeps the firewall off for the Domain profile".into());
        let err = f
            .manager
            .isolate(&permit(), &request(), false)
            .expect_err("not enforced");
        assert!(
            matches!(err, IsolateError::RolledBack(ref m) if m.contains("Domain profile")),
            "{err:?}"
        );
        assert!(!f.manager.is_isolated(), "never reported as isolated");
        assert_eq!(f.fw.get().profiles, f.original);
        assert!(f.fw.get().rules.is_none());
    }

    /// The read-only check a refresh can report from: what the firewall says, and nothing changed.
    #[test]
    fn the_enforcement_check_reports_without_changing_anything() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let calls_before = f.fw.get().calls.len();
        assert_eq!(
            f.manager.enforcement().expect("check"),
            firewall::Enforcement::default()
        );
        f.fw.get().unenforced = Some("a policy keeps the firewall off for the Domain profile".into());
        let found = f.manager.enforcement().expect("check");
        assert!(found.now.expect("now").contains("Domain profile"));
        assert_eq!(f.fw.get().calls.len(), calls_before, "no firewall change");
        assert!(f.manager.is_isolated());
    }

    #[test]
    fn allow_ranges_too_broad_to_isolate_anything_are_refused() {
        for broad in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/7", "::/0", "2000::/3", "::/6"] {
            assert_eq!(classify_allow_entry(broad), AllowEntry::Invalid, "{broad}");
        }
        for fine in ["10.0.0.0/8", "fc00::/7", "2001:db8::/32"] {
            assert!(matches!(classify_allow_entry(fine), AllowEntry::Address(_)), "{fine}");
        }
        let f = fixture(true);
        let mut req = request();
        req.allow = vec!["0.0.0.0/0".into(), "::/0".into()];
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(blocked_by_rules(&rules, "8.8.8.8"));
        assert!(blocked_by_rules(&rules, "2606:4700::1111"));
    }

    #[test]
    fn a_host_that_stops_resolving_keeps_its_last_known_addresses() {
        let f = fixture(true);
        let mut req = request();
        req.allow = vec!["dc01.corp.local".into()];
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        assert!(f.manager.state().addresses.contains(&"10.1.1.5".to_string()));
        assert_eq!(
            f.manager.state().hosts.get("dc01.corp.local"),
            Some(&vec!["10.1.1.5".to_string()])
        );

        // Later DNS answers for the server but not for the host (lockdown blocks DNS, or it is briefly down).
        let later = Manager::new(
            Box::new(f.fw.clone()),
            Box::new(FakeResolver(vec![(
                "rmm.example.com",
                vec![ip("203.0.113.10"), ip("2001:db8::10")],
            )])),
            Box::new(FakeProbe {
                reachable: true,
                seen: Arc::new(Mutex::new(Vec::new())),
            }),
            f.dir.join("lockdown-backup.json"),
            f.dir.join("lockdown-state.json"),
        );
        assert_eq!(later.refresh(&permit(), &req), Ok(false), "nothing to rebuild");
        assert!(later.state().addresses.contains(&"10.1.1.5".to_string()));
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(!blocked_by_rules(&rules, "10.1.1.5"), "the host stays reachable");

        // A host removed from the policy is dropped, remembered addresses or not.
        req.allow.clear();
        assert_eq!(later.refresh(&permit(), &req), Ok(true));
        assert!(!later.state().addresses.contains(&"10.1.1.5".to_string()));
        assert!(later.state().hosts.is_empty());
    }

    /// The server's name cannot be looked up during the lockdown and the server gets another address: it says so over
    /// the connection that is still up, and both addresses are allowed and tried from then on.
    #[test]
    fn the_server_tells_an_isolated_machine_its_new_address() {
        let f = fixture(true);
        let told = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert!(
            !f.manager.learn_server_addresses(&told(&["203.0.113.77"])),
            "a machine that is not isolated looks the name up"
        );
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let before = f.manager.server_addresses();
        assert_eq!(before, vec![ip("203.0.113.10"), ip("2001:db8::10")]);

        // DNS stops answering, as it does when the lockdown blocks it.
        let without_dns = || {
            Manager::new(
                Box::new(f.fw.clone()),
                Box::new(FakeResolver(vec![])),
                Box::new(FakeProbe {
                    reachable: true,
                    seen: f.probed.clone(),
                }),
                f.dir.join("lockdown-backup.json"),
                f.dir.join("lockdown-state.json"),
            )
        };
        let manager = without_dns();
        assert_eq!(manager.refresh(&permit(), &request()), Ok(false), "nothing new yet");
        let useless = told(&["127.0.0.1", "0.0.0.0", "169.254.1.1", "fe80::1", "224.0.0.1", "10.0.0.0/8", "nas", ""]);
        assert!(!manager.learn_server_addresses(&useless));
        assert!(manager.learn_server_addresses(&told(&["203.0.113.77", "203.0.113.10"])));
        assert!(!manager.learn_server_addresses(&told(&["203.0.113.10", "203.0.113.77"])), "known already");
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(!blocked_by_rules(&rules, "203.0.113.77") && !blocked_by_rules(&rules, "203.0.113.10"));
        assert!(blocked_by_rules(&rules, "203.0.113.78"), "nothing else is allowed");
        assert_eq!(manager.server_addresses(), [before.clone(), vec![ip("203.0.113.77")]].concat());

        // A restart keeps them. A longer list is cut.
        let manager = without_dns();
        assert_eq!(manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        assert!(manager.server_addresses().contains(&ip("203.0.113.77")));
        let many: Vec<String> = (1..=200).map(|i| format!("192.0.2.{i}")).collect();
        assert!(manager.learn_server_addresses(&many));
        assert_eq!(manager.state().told_addresses.len(), MAX_TOLD_ADDRESSES);

        // Once the name can be looked up, what the lookup says is allowed and nothing more.
        let manager = Manager::new(
            Box::new(f.fw.clone()),
            Box::new(FakeResolver(vec![
                ("rmm.example.com", vec![ip("203.0.113.77")]),
                ("dc01.corp.local", vec![ip("10.1.1.5")]),
            ])),
            Box::new(FakeProbe {
                reachable: true,
                seen: f.probed.clone(),
            }),
            f.dir.join("lockdown-backup.json"),
            f.dir.join("lockdown-state.json"),
        );
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(!blocked_by_rules(&rules, "203.0.113.77"));
        assert!(blocked_by_rules(&rules, "203.0.113.10") && blocked_by_rules(&rules, "192.0.2.1"));

        manager.release(&permit()).expect("release");
        assert!(manager.server_addresses().is_empty(), "not isolated: the name is looked up");
        assert!(manager.state().told_addresses.is_empty());
    }

    /// The agent after a restart, where the server's name stands for `lookup` (empty: no DNS).
    fn restarted(f: &Fixture, lookup: &[&str]) -> Manager {
        let names = match lookup {
            [] => vec![],
            found => vec![("rmm.example.com", found.iter().map(|a| ip(a)).collect())],
        };
        Manager::new(
            Box::new(f.fw.clone()),
            Box::new(FakeResolver(names)),
            Box::new(FakeProbe {
                reachable: true,
                seen: f.probed.clone(),
            }),
            f.dir.join("lockdown-backup.json"),
            f.dir.join("lockdown-state.json"),
        )
    }

    fn open(f: &Fixture, address: &str) -> bool {
        !blocked_by_rules(f.fw.get().rules.as_ref().expect("rules"), address)
    }

    /// The server's address changes twice, the second time by mistake or too early: the address in use stays open until
    /// the server has answered at another one. Then it closes.
    #[test]
    fn the_address_in_use_stays_open_until_the_server_answers_at_another() {
        let f = fixture(true);
        let told = |a: &str| vec![a.to_string()];
        assert!(!f.manager.server_answered_at(ip("203.0.113.10")), "not isolated");
        f.manager.isolate(&permit(), &request(), false).expect("isolate");

        let manager = restarted(&f, &[]);
        assert!(manager.learn_server_addresses(&told("203.0.113.77")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.10") && open(&f, "203.0.113.77"));
        assert!(manager.server_answered_at(ip("203.0.113.77")), "the server moved there");
        assert!(!manager.server_answered_at(ip("203.0.113.77")), "known already");
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.77") && !open(&f, "203.0.113.10"), "the first address is given up");

        // The name now stands for an address where the server is not.
        assert!(manager.learn_server_addresses(&told("203.0.113.99")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.77"), "the address in use was closed");
        assert!(open(&f, "203.0.113.99"));

        // Neither another change nor a restart closes it. The wrong address goes.
        assert!(manager.learn_server_addresses(&told("203.0.113.100")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.77") && open(&f, "203.0.113.100") && !open(&f, "203.0.113.99"));
        let manager = restarted(&f, &[]);
        assert_eq!(manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        assert_eq!(manager.server_addresses().first(), Some(&ip("203.0.113.77")), "tried first");
        assert_eq!(manager.refresh(&permit(), &request()), Ok(false), "nothing new");
        assert!(open(&f, "203.0.113.77"));

        // The server answers at the new address.
        assert!(manager.server_answered_at(ip("203.0.113.100")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.100") && !open(&f, "203.0.113.77"));

        // The same with DNS: the lookup is right about the future, or wrong.
        let manager = restarted(&f, &["203.0.113.55"]);
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.55") && open(&f, "203.0.113.100"));
        assert!(manager.server_answered_at(ip("203.0.113.55")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.55") && !open(&f, "203.0.113.100"));
    }

    /// The addresses found before the isolation close once the server has welcomed the device at one it named, without any
    /// lookup, and stay closed after a restart. One that the server still names stays open.
    #[test]
    fn addresses_found_earlier_close_when_the_server_answers_where_it_said() {
        let f = fixture(true);
        let list = |a: &[&str]| a.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let first = restarted(&f, &["203.0.113.10", "203.0.113.11", "203.0.113.77"]);
        first.server_answered_at(ip("203.0.113.10"));
        first.isolate(&permit(), &request(), false).expect("isolate");

        let manager = restarted(&f, &[]);
        assert!(manager.learn_server_addresses(&list(&["203.0.113.11", "203.0.113.77"])));
        manager.refresh(&permit(), &request()).expect("refresh");
        assert!(!manager.server_answered_at(ip("203.0.113.10")), "nothing new: the server is where it was");
        assert!(open(&f, "203.0.113.10") && open(&f, "203.0.113.11") && open(&f, "203.0.113.77"));

        assert!(manager.server_answered_at(ip("203.0.113.77")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(!open(&f, "203.0.113.10"), "the address the server gave up is still open");
        assert!(open(&f, "203.0.113.11") && open(&f, "203.0.113.77"));
        let manager = restarted(&f, &[]);
        assert_eq!(manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        assert_eq!(manager.refresh(&permit(), &request()), Ok(false));
        assert!(!open(&f, "203.0.113.10"));

        // The server gives up .11 while the device stays at .77: the next welcome there settles it.
        assert!(manager.learn_server_addresses(&list(&["203.0.113.77"])));
        manager.refresh(&permit(), &request()).expect("refresh");
        assert!(open(&f, "203.0.113.11"), "no welcome since");
        assert!(manager.server_answered_at(ip("203.0.113.77")));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.77") && !open(&f, "203.0.113.11"));
        assert!(!manager.server_answered_at(ip("203.0.113.77")), "settled");

        // A lookup that works decides again.
        let manager = restarted(&f, &["203.0.113.10", "203.0.113.77"]);
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.10") && open(&f, "203.0.113.77"));
    }

    /// The server names its public address to a device that uses the private one: the private one stays.
    #[test]
    fn a_private_address_in_use_outlives_the_servers_list() {
        let f = fixture(true);
        let first = restarted(&f, &["192.168.7.20"]);
        first.server_answered_at(ip("192.168.7.20"));
        first.isolate(&permit(), &request(), false).expect("isolate");
        for _ in 0..2 {
            let manager = restarted(&f, &[]);
            assert_eq!(manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
            manager.learn_server_addresses(&["203.0.113.77".to_string()]);
            assert!(!manager.server_answered_at(ip("192.168.7.20")));
            manager.refresh(&permit(), &request()).expect("refresh");
            assert!(open(&f, "192.168.7.20") && open(&f, "203.0.113.77"));
            assert_eq!(manager.server_addresses().first(), Some(&ip("192.168.7.20")));
        }
    }

    /// A lookup that finds the address in use beside the known ones changes no rule, but it counts when DNS is gone later.
    #[test]
    fn a_lookup_that_finds_the_address_in_use_is_remembered() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let manager = restarted(&f, &["203.0.113.10", "2001:db8::10", "203.0.113.77"]);
        assert!(manager.server_answered_at(ip("203.0.113.77")));
        manager.update_state(|s| s.addresses.push("203.0.113.77".into())).expect("state");
        manager.update_state(|s| s.addresses.sort()).expect("state");
        assert_eq!(manager.refresh(&permit(), &request()), Ok(false));
        let manager = restarted(&f, &[]);
        assert!(manager.server_answered_at(ip("203.0.113.10")));
        manager.refresh(&permit(), &request()).expect("refresh");
        assert!(manager.state().addresses.contains(&"203.0.113.77".to_string()));
    }

    /// The server names a private address, which in this device's network is some other computer.
    #[test]
    fn a_private_address_the_server_names_is_not_allowed() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let manager = restarted(&f, &[]);
        let private = ["192.168.1.20", "172.16.0.9", "100.64.3.4", "fd00::5", "::ffff:10.9.9.9"];
        let list = |more: &[&str]| private.iter().chain(more).map(|a| a.to_string()).collect::<Vec<_>>();
        assert!(!manager.learn_server_addresses(&list(&[])), "nothing to learn");
        assert!(manager.learn_server_addresses(&list(&["203.0.113.77"])));
        assert_eq!(manager.refresh(&permit(), &request()), Ok(true));
        assert!(open(&f, "203.0.113.77"));
        for a in private {
            assert!(!open(&f, a), "{a} was opened");
            assert!(!manager.server_addresses().contains(&ip(a)), "{a} would be tried");
        }
    }

    /// A server with private addresses: the device found one and was connected at another before it was isolated. Both
    /// keep working without DNS and after a restart, whatever the server says; a third one does not count.
    #[test]
    fn a_server_with_a_private_address_stays_reachable() {
        let f = fixture(true);
        let manager = restarted(&f, &["192.168.7.20"]);
        assert!(!manager.server_answered_at(ip("192.168.7.21")));
        manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(
            f.probed.lock().expect("probed").iter().any(|a| a.ip() == ip("192.168.7.21")),
            "the address in use counts when the agent checks that the server can be reached"
        );
        let all = ["192.168.7.20", "192.168.7.21", "192.168.7.99"].map(String::from);
        for manager in [restarted(&f, &[]), restarted(&f, &[])] {
            assert_eq!(manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
            manager.learn_server_addresses(&all);
            manager.refresh(&permit(), &request()).expect("refresh");
            assert!(open(&f, "192.168.7.20") && open(&f, "192.168.7.21") && !open(&f, "192.168.7.99"));
            assert_eq!(manager.server_addresses(), vec![ip("192.168.7.21"), ip("192.168.7.20")]);
        }
    }

    /// An address counts as in use only while the connection is up when the device is isolated.
    #[test]
    fn the_address_of_a_connection_that_ended_is_not_in_use() {
        let f = fixture(true);
        let manager = restarted(&f, &["203.0.113.10"]);
        manager.server_answered_at(ip("192.168.7.21"));
        manager.server_gone();
        manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(!open(&f, "192.168.7.21"));
        manager.release(&permit()).expect("release");
        manager.server_answered_at(ip("127.0.0.1"));
        manager.isolate(&permit(), &request(), false).expect("isolate");
        assert_eq!(manager.state().used_address, "", "a server on this computer needs no rule");
    }

    #[test]
    fn isolation_survives_a_restart() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let dir = f.dir.clone();
        let fw = f.fw.clone();
        // Simulate a restart during which something reset the firewall.
        fw.get().rules = None;
        fw.get().profiles[0].outbound = FirewallAction::Allow;
        fw.get().calls.clear();
        std::mem::forget(f);

        let again = fixture_in(dir, fw, true);
        assert!(again.manager.is_isolated(), "state is read back from disk");
        // DNS is down at boot: the resolver knows nothing this time.
        let mut req = request();
        req.server_host = "rmm.example.com".into();
        let manager = Manager::new(
            Box::new(again.fw.clone()),
            Box::new(FakeResolver(vec![])),
            Box::new(FakeProbe {
                reachable: true,
                seen: Arc::new(Mutex::new(Vec::new())),
            }),
            again.dir.join("lockdown-backup.json"),
            again.dir.join("lockdown-state.json"),
        );
        assert_eq!(manager.startup(&permit(), &req), StartupOutcome::Reapplied);
        let state = again.fw.get();
        assert_eq!(state.calls, vec!["apply", "block"]);
        let rules = state.rules.clone().expect("rules");
        assert!(
            rules.allowed.contains(&"203.0.113.10".to_string()),
            "the server stays allowed without DNS"
        );
        assert!(state.profiles.iter().all(|p| p.outbound == FirewallAction::Block));
    }

    #[test]
    fn startup_without_isolation_does_nothing() {
        let f = fixture(true);
        assert_eq!(f.manager.startup(&permit(), &request()), StartupOutcome::NotIsolated);
        assert!(f.fw.get().calls.is_empty());
    }

    #[test]
    fn refresh_updates_rules_only_when_addresses_change() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(false));
        assert_eq!(f.fw.get().calls, vec!["read", "apply", "block"]);

        let mut req = request();
        req.allow.push("192.0.2.99".into());
        assert_eq!(f.manager.refresh(&permit(), &req), Ok(true));
        assert!(f
            .fw
            .get()
            .rules
            .clone()
            .expect("rules")
            .allowed
            .contains(&"192.0.2.99".to_string()));
        assert!(f.manager.state().addresses.contains(&"192.0.2.99".to_string()));

        // Not isolated: refresh is a no-op.
        let g = fixture(true);
        assert_eq!(g.manager.refresh(&permit(), &request()), Ok(false));
        assert!(g.fw.get().calls.is_empty());
    }

    #[test]
    fn server_given_as_an_address_needs_no_dns() {
        let f = fixture(true);
        let mut req = request();
        req.server_host = "192.0.2.50".into();
        req.server_port = 8443;
        req.allow.clear();
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        assert_eq!(f.fw.get().rules.clone().expect("rules").allowed, vec!["192.0.2.50"]);
        assert_eq!(
            *f.probed.lock().expect("probed"),
            vec![SocketAddr::new(ip("192.0.2.50"), 8443)]
        );
    }

    /// True when a block rule of the applied set covers the address.
    fn blocked_by_rules(rules: &RuleSet, address: &str) -> bool {
        use crate::lockdown::ranges::parse_entry;
        let (family, target) = parse_entry(address).expect("address");
        rules.block_rules().any(|rule| {
            rule.remote_addresses.iter().any(|range| {
                let (start, end) = range.split_once('-').unwrap_or((range, range));
                let (range_family, first) = parse_entry(start).expect("start");
                let last = parse_entry(end).expect("end").1;
                range_family == family && first.start <= target.start && target.start <= last.end
            })
        })
    }

    #[test]
    fn the_applied_rules_block_everything_outside_the_allowed_set() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let rules = f.fw.get().rules.clone().expect("rules");

        assert!(rules.block_rules().count() >= 24, "block rules for IPv4 and IPv6");
        // The server (both of its addresses) and the allow list are outside every block rule.
        for allowed in [
            "203.0.113.10",
            "2001:db8::10",
            "198.51.100.7",
            "10.200.3.4",
            "10.1.1.5",
            "127.0.0.1",
            "::1",
        ] {
            assert!(!blocked_by_rules(&rules, allowed), "{allowed} must stay reachable");
        }
        // Their neighbors and the rest of the world are inside one.
        for other in [
            "203.0.113.9",
            "203.0.113.11",
            "198.51.100.8",
            "11.0.0.0",
            "9.255.255.255",
            "8.8.8.8",
            "192.168.1.1",
            "2001:db8::11",
            "2606:4700::1111",
        ] {
            assert!(blocked_by_rules(&rules, other), "{other} must be blocked");
        }
        // An IPv6 server address keeps neighbor discovery open.
        assert!(rules.allow_rules().any(|r| r.name.contains("neighbor discovery")));
    }

    #[test]
    fn rollback_removes_the_block_rules_too() {
        let f = fixture(false);
        let err = f.manager.isolate(&permit(), &request(), false).expect_err("must fail");
        assert!(matches!(err, IsolateError::RolledBack(_)));
        let fw = f.fw.get();
        // The fake stored the full rule set (allow and block) on "apply" and
        // drops all of it on "remove", like the real group removal.
        assert!(fw.rules.is_none(), "no rule of the group is left behind");
        assert_eq!(fw.profiles, f.original);
        assert_eq!(fw.calls.last().map(String::as_str), Some("remove"));
    }

    #[test]
    fn changing_the_dns_or_dhcp_switch_rebuilds_the_rules() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let before = f.fw.get().calls.len();

        let mut req = request();
        req.allow_dhcp = true;
        assert_eq!(f.manager.refresh(&permit(), &req), Ok(true));
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(rules.allow_dhcp);
        assert!(rules.allow_rules().any(|r| r.name.contains("DHCP")));
        assert_eq!(f.fw.get().calls.len(), before + 1);
        assert!(f.manager.state().allow_dhcp);
        assert_eq!(f.manager.refresh(&permit(), &req), Ok(false), "nothing changed since");
    }

    #[test]
    fn rules_made_by_an_older_agent_are_rebuilt() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        // Simulate state written by an agent that only created allow rules.
        let mut old = f.manager.state();
        old.rule_format = 0;
        f.manager.save_state(old).expect("save");
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(true));
        assert_eq!(f.manager.state().rule_format, RULE_FORMAT);
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(false));
    }

    /// Answers like `FakeResolver`, but the first lookup waits until the test lets it go, and every lookup is counted.
    struct GatedResolver {
        inner: FakeResolver,
        gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl Resolver for GatedResolver {
        fn resolve(&self, host: &str) -> Vec<IpAddr> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let gate = self.gate.lock().expect("gate").take();
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
            self.inner.resolve(host)
        }
    }

    fn gated_manager(
        fw: &FakeFirewall,
        dir: &std::path::Path,
        gate: Option<std::sync::mpsc::Receiver<()>>,
    ) -> (Manager, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let manager = Manager::new(
            Box::new(fw.clone()),
            Box::new(GatedResolver {
                inner: FakeResolver(vec![
                    ("rmm.example.com", vec![ip("203.0.113.10")]),
                    ("dc01.corp.local", vec![ip("10.1.1.5")]),
                ]),
                gate: Mutex::new(gate),
                calls: calls.clone(),
            }),
            Box::new(FakeProbe {
                reachable: true,
                seen: Arc::new(Mutex::new(Vec::new())),
            }),
            dir.join("lockdown-backup.json"),
            dir.join("lockdown-state.json"),
        )
        .with_verify_timing(Duration::from_millis(30), Duration::from_millis(10));
        (manager, calls)
    }

    /// A refresh resolves its host names before it changes anything. A release that happens meanwhile must stay
    /// released: rebuilding the rules afterward would isolate the machine again behind the server's back.
    #[test]
    fn a_refresh_that_overlaps_a_release_does_not_isolate_again() {
        let f = fixture(true);
        let (open, gate) = std::sync::mpsc::channel();
        let (manager, _) = gated_manager(&f.fw, &f.dir, None);
        manager.isolate(&permit(), &request(), false).expect("isolate");
        drop(manager);
        let (manager, _) = gated_manager(&f.fw, &f.dir, Some(gate));
        let manager = Arc::new(manager);
        let mut changed = request();
        changed.allow.push("192.0.2.99".into());
        let refreshing = {
            let manager = manager.clone();
            std::thread::spawn(move || manager.refresh(&permit(), &changed))
        };
        // The refresh is now waiting for its lookup; the server releases the machine.
        std::thread::sleep(Duration::from_millis(100));
        manager.release(&permit()).expect("release");
        open.send(()).expect("open");
        assert_eq!(refreshing.join().expect("join"), Ok(false));
        assert!(!manager.is_isolated());
        assert!(f.fw.get().rules.is_none(), "no rule came back after the release");
        let on_disk: State =
            serde_json::from_str(&std::fs::read_to_string(f.dir.join("lockdown-state.json")).expect("state"))
                .expect("json");
        assert_eq!(on_disk, State::default());
    }

    /// Lookups run side by side and end with the round's time budget; a name that does not answer keeps its last
    /// known addresses. Only a bounded number of names is looked up at all.
    #[test]
    fn host_name_lookups_are_bounded_in_number_and_time() {
        let f = fixture(true);
        let (_never, gate) = std::sync::mpsc::channel::<()>();
        let (manager, calls) = gated_manager(&f.fw, &f.dir, Some(gate));
        let manager = manager.with_resolve_budget(Duration::from_millis(200));
        let mut req = request();
        req.server_host = "192.0.2.50".into();
        req.allow = (0..2000).map(|i| format!("host{i}.example.com")).collect();
        let started = Instant::now();
        manager.isolate(&permit(), &req, false).expect("isolate");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        // The lookup threads may still be starting on a busy machine; count once they have.
        let count = || calls.load(std::sync::atomic::Ordering::SeqCst);
        let settle = Instant::now() + Duration::from_secs(10);
        while count() < MAX_ALLOW_HOSTS && Instant::now() < settle {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(), MAX_ALLOW_HOSTS, "only the first host names are looked up");
        assert_eq!(f.fw.get().rules.clone().expect("rules").allowed, vec!["192.0.2.50"]);
    }

    /// Each range alone is narrow enough, but together they would leave next to nothing to block.
    #[test]
    fn many_ranges_together_cannot_open_everything() {
        let f = fixture(true);
        let mut req = request();
        req.allow = (1..=223u32).map(|n| format!("{n}.0.0.0/8")).collect();
        req.allow.push("2001:db8::/32".into());
        req.allow.extend((0..128u32).map(|n| format!("{:x}::/7", n * 0x200)));
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(
            rules.allowed.contains(&"1.0.0.0/8".to_string()),
            "the first ranges are kept"
        );
        assert!(!blocked_by_rules(&rules, "1.2.3.4"));
        assert!(
            blocked_by_rules(&rules, "200.1.1.1"),
            "later ranges past the budget are ignored"
        );
        assert!(blocked_by_rules(&rules, "e000::1"));
        let v4: u128 = rules
            .allowed
            .iter()
            .filter_map(|a| ranges::parse_entry(a))
            .filter(|(family, _)| *family == ranges::Family::V4)
            .map(|(_, s)| s.end - s.start + 1)
            .sum();
        assert!(v4 <= MAX_ALLOWED_V4 + 1, "{v4}");
    }

    #[test]
    fn a_huge_allow_list_never_pushes_the_server_out() {
        let f = fixture(true);
        let mut req = request();
        // Addresses that all sort before the server's.
        req.allow = (0..2000u32)
            .map(|i| format!("10.{}.{}.{}", i / 60000, (i / 250) % 250, i % 250))
            .collect();
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        let rules = f.fw.get().rules.clone().expect("rules");
        assert!(rules.allowed.contains(&"203.0.113.10".to_string()));
        assert!(rules.allowed.contains(&"2001:db8::10".to_string()));
        assert_eq!(rules.allowed.len(), MAX_ALLOW_ADDRESSES + 2);
        assert!(!blocked_by_rules(&rules, "203.0.113.10"));
    }
    /// What someone with administrator rights leaves who takes the lockdown off by hand, and what a release leaves
    /// whose record could not be written: no rules, and the profiles back as they were.
    fn take_the_lockdown_off_by_hand(f: &Fixture) {
        let mut fw = f.fw.get();
        fw.rules = None;
        fw.profiles = f.original.clone();
        fw.calls.clear();
    }

    /// The release put the firewall back, but the released state could not be written (a full disk). The agent must
    /// not go on believing the machine isolated: a refresh would build the block rules again when an address
    /// changes, isolating a machine the server released.
    #[test]
    fn a_release_that_could_not_be_recorded_is_not_undone_by_a_refresh() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        // The state file's path becomes a folder: every later write of it fails.
        std::fs::remove_file(f.dir.join("lockdown-state.json")).expect("remove");
        std::fs::create_dir_all(f.dir.join("lockdown-state.json")).expect("mkdir");
        let err = f.manager.release(&permit()).expect_err("not recorded");
        assert!(err.contains("the firewall was released, but could not save"), "{err}");
        assert!(f.fw.get().rules.is_none());
        assert_eq!(f.fw.get().profiles, f.original);
        assert!(!f.manager.is_isolated(), "reported as what the firewall does");

        let mut changed = request();
        changed.allow.push("192.0.2.99".into());
        let calls = f.fw.get().calls.len();
        assert_eq!(f.manager.refresh(&permit(), &changed), Ok(false));
        assert_eq!(f.fw.get().calls.len(), calls, "no rule is built again");
        assert!(f.fw.get().rules.is_none());

        // A new isolation still works, from the backup that is still there.
        std::fs::remove_dir_all(f.dir.join("lockdown-state.json")).expect("rmdir");
        f.manager.isolate(&permit(), &request(), false).expect("isolate again");
        assert!(f.manager.is_isolated());
        f.manager.release(&permit()).expect("release");
        assert_eq!(
            f.fw.get().profiles,
            f.original,
            "the original profiles came back in the end"
        );
    }

    /// After a restart the agent only has its record. With nothing of the lockdown in the firewall (removed by
    /// hand, or a reading that came back empty at boot) it is applied again, fail closed, and the startup event's
    /// note says it had been removed; the backup of the original profiles is kept for the release.
    #[test]
    fn startup_applies_a_removed_lockdown_again_and_says_so() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        take_the_lockdown_off_by_hand(&f);
        let later = fixture_in(f.dir.clone(), f.fw.clone(), true);
        assert!(later.manager.is_isolated(), "the record says isolated");
        assert_eq!(later.manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        assert!(later.fw.get().rules.is_some());
        assert!(later
            .fw
            .get()
            .profiles
            .iter()
            .all(|p| p.outbound == FirewallAction::Block));
        assert!(later.manager.is_isolated());
        let note = later.manager.ignored_entries().expect("the event says so");
        assert!(
            note.starts_with("The lockdown had been removed from the firewall"),
            "{note}"
        );
        assert!(f.dir.join("lockdown-backup.json").exists());
        later.manager.release(&permit()).expect("release");
        assert_eq!(later.fw.get().profiles, f.original, "the original profiles come back");
        std::mem::forget(later);

        // Something of the lockdown left (here the profiles still block): applied again, as before.
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        f.fw.get().rules = None;
        let later = fixture_in(f.dir.clone(), f.fw.clone(), true);
        assert_eq!(later.manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        assert!(later.fw.get().rules.is_some());
        std::mem::forget(later);

        // A firewall that cannot tell: the record decides, as before.
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        take_the_lockdown_off_by_hand(&f);
        f.fw.get().presence_unknown = true;
        let later = fixture_in(f.dir.clone(), f.fw.clone(), true);
        assert_eq!(later.manager.startup(&permit(), &request()), StartupOutcome::Reapplied);
        std::mem::forget(later);
    }

    /// An isolated machine whose lockdown was removed from the firewall (by hand, or an empty reading) is not
    /// treated as released: the refresh applies all of it again, even with unchanged addresses, the device stays
    /// isolated, and the next check tells the server once.
    #[test]
    fn a_lockdown_removed_by_hand_is_rebuilt_and_reported() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        take_the_lockdown_off_by_hand(&f);
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(true));
        assert!(f.fw.get().rules.is_some());
        assert!(f.fw.get().profiles.iter().all(|p| p.outbound == FirewallAction::Block));
        assert!(f.manager.is_isolated());
        let found = f.manager.enforcement().expect("check");
        let now = found.now.expect("reported");
        // The refresh task puts "Isolation does not hold on the networks in use now: " before it.
        assert!(
            now.starts_with("the lockdown had been removed from the firewall"),
            "{now}"
        );
        assert!(now.ends_with("the agent applied it again"), "{now}");
        assert!(found.in_use_known, "certain, whatever networks are in use");
        assert_eq!(f.manager.enforcement().expect("again").now, None, "reported once");

        // A note not yet reported belongs to that isolation; a new one starts without it.
        take_the_lockdown_off_by_hand(&f);
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(true));
        f.manager.release(&permit()).expect("release");
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(f.manager.is_isolated());
        assert_eq!(f.manager.enforcement().expect("check").now, None);

        // A firewall that cannot tell: nothing is rebuilt on unchanged addresses, as before.
        take_the_lockdown_off_by_hand(&f);
        f.fw.get().presence_unknown = true;
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(false));
    }

    /// Without its rules the lockdown also blocks the agent's way to the server; a refresh puts them back.
    #[test]
    fn a_refresh_puts_missing_rules_back_while_the_firewall_blocks() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        f.fw.get().rules = None;
        assert_eq!(f.manager.refresh(&permit(), &request()), Ok(true));
        assert!(f.fw.get().rules.is_some());
        assert!(f.manager.is_isolated());
    }

    /// A release cut short after it recorded itself is finished at the next start and reported as such, not as an
    /// interrupted isolation attempt.
    #[test]
    fn startup_tells_a_finished_release_from_an_undone_attempt() {
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        let backup = std::fs::read(f.dir.join("lockdown-backup.json")).expect("backup");
        f.manager.release(&permit()).expect("release");
        // The agent stopped after the released state, before the backup was removed.
        std::fs::write(f.dir.join("lockdown-backup.json"), &backup).expect("write");
        let mut state = f.manager.state();
        state.released = true;
        f.manager.save_state(state).expect("save");
        let later = fixture_in(f.dir.clone(), f.fw.clone(), true);
        assert_eq!(later.manager.startup(&permit(), &request()), StartupOutcome::Recovered);
        assert!(later.manager.startup_finished_release());
        assert_eq!(later.manager.state(), State::default(), "the marker is cleared");
        assert!(!f.dir.join("lockdown-backup.json").exists());
        std::mem::forget(later);

        // An isolation attempt cut short after the backup: undone, and not called a release.
        let f = fixture(true);
        std::fs::write(f.dir.join("lockdown-backup.json"), &backup).expect("write");
        assert_eq!(f.manager.startup(&permit(), &request()), StartupOutcome::Recovered);
        assert!(!f.manager.startup_finished_release());

        // A marker left behind by a release whose last write failed is cleared before a new backup is written, so a
        // later attempt cut short is not taken for that release.
        let f = fixture(true);
        f.manager
            .save_state(State {
                released: true,
                ..State::default()
            })
            .expect("save");
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(!f.manager.state().released);
    }

    #[test]
    fn ignored_allow_entries_are_named_in_a_short_sentence() {
        let f = fixture(true);
        let mut req = request();
        req.allow = vec![
            "0.0.0.0/0".into(),
            "bad entry!\n forged line".into(),
            "nowhere.example".into(),
            "::/3".into(),
            "198.51.100.7".into(),
        ];
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        let note = f.manager.ignored_entries().expect("note");
        assert_eq!(
            note,
            "4 allow-list entries were ignored: \"0.0.0.0/0\" (broader than /8); \"bad entry!  forged line\" (not an \
             address, range, or host name); \"nowhere.example\" (does not resolve); and 1 more."
        );
        assert!(!note.contains('\n'));

        // Long lists stay short: counted, not listed.
        let f = fixture(true);
        let mut req = request();
        req.allow = (0..1500).map(|i| format!("{}{i}", "x".repeat(300))).collect();
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        let note = f.manager.ignored_entries().expect("note");
        assert!(
            note.starts_with("1500 allow-list entries were ignored: 500 beyond the first 1000; "),
            "{note}"
        );
        assert!(note.ends_with("and 998 more."), "{note}");
        assert!(note.len() < 400, "{}", note.len());

        // Nothing ignored, nothing said; an isolation that ignores nothing clears the last note.
        let f = fixture(true);
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(
            f.manager.ignored_entries().is_some(),
            "\"bad entry!\" in the usual request"
        );
        let f = fixture(true);
        let mut req = request();
        req.allow.pop();
        f.manager.isolate(&permit(), &req, false).expect("isolate");
        assert_eq!(f.manager.ignored_entries(), None);
    }

    #[test]
    fn others_set_the_profiles_only_while_the_machine_is_released() {
        let f = fixture(true);
        let runs = || {
            let mut ran = false;
            let allowed = f.manager.while_released(&mut || ran = true);
            assert_eq!(ran, allowed);
            ran
        };
        assert!(runs());
        f.manager.isolate(&permit(), &request(), false).expect("isolate");
        assert!(!runs());
        f.manager.release(&permit()).expect("release");
        assert!(runs());
        // A backup that is still there will be put back.
        std::fs::write(f.dir.join("lockdown-backup.json"), "[]").expect("write");
        assert!(!runs());
    }
}
