//! The stage 3 steps of a pass (16.18 to 16.31) that are not registry values: certificates, VPN connections, local
//! administrator passwords, local groups, firewall rules, the Remote Desktop rule group, printers, the device's name,
//! the domain join, and the restart decision.
//!
//! Secrets (the join password, the VPN pre-shared key, a generated administrator password) live only in
//! [`SecretText`], which wipes itself, and only for the call that needs them; nothing here logs, records, or reports
//! one.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::{json, Value};

use kajigger_common::configs::{
    x509, AdminAccount, AdminPasswordEscrow, AdminPasswordSet, AdminPasswordSettings, CertStore, Certificate,
    ConfigBody, ConfigItem, DomainJoinSettings, EscrowAccount, FirewallRule, GroupRef, ItemState, PrintersSettings,
    RestartMode, RotationReport, SecretText, SetResult, TcpPrinter, VpnSettings, DEFAULT_PRINTER_KEY, DEVICE_NAME_KEY, DOMAIN_JOIN_KEY, FIREWALL_GROUP,
    FIREWALL_RULE_PREFIX, PASSWORD_GROUPS, RDP_RULE_GROUP,
};
use kajigger_common::protocol::Severity;
use kajigger_common::validate::clean_text;

use super::super::ledger::{
    Backoff, JoinRecord, NameRecord, ObjectRecord, RestartWait, RotationPhase, RotationRecord, RotationStep, SetNotice,
};
use super::super::sys::{DomainInfo, fields_hold, fw_fields, is_jit_account, printer_fields, vpn_fields, Checked, Hive, Object, RegData, System};
use super::{now_text, restarted_since, short, Ev, Inputs, Pass, SecretError, TrayAsk};

/// A failed join or rename waits this long, doubling up to [`JOIN_BACKOFF_MAX`] (16.19).
pub const JOIN_BACKOFF_FIRST: i64 = 3600;
pub const JOIN_BACKOFF_MAX: i64 = 24 * 3600;
/// No domain controller found: tried again after this long, with no backoff.
pub const NO_DC_RETRY: i64 = 15 * 60;
/// A failed escrow waits this long, doubling up to [`ESCROW_BACKOFF_MAX`] (16.21).
pub const ESCROW_BACKOFF_FIRST: i64 = 15 * 60;
pub const ESCROW_BACKOFF_MAX: i64 = 6 * 3600;
/// At most one requested rotation per part in this long.
pub const ROTATE_REQUEST_EVERY: i64 = 300;
/// The slack when comparing a password's age with the time since the agent set it.
pub const PASSWORD_AGE_SLACK: i64 = 120;
/// How long the agent tries to reach the server before it adds outbound block rules (16.27).
pub const FIREWALL_BASELINE: Duration = Duration::from_secs(30);
/// How long it tries afterwards, with fresh connections, before it removes them again: longer than the time a dead
/// connection takes to be noticed (90 seconds at least).
pub const FIREWALL_VERIFY: Duration = Duration::from_secs(120);
const LOST_CONNECTION: &str = "removed again: the agent could not reach the server after adding them";
const STOPPED_DURING_CHECK: &str = "removed again: the agent stopped before it could check its connection after adding them";
const CUT_OFF_LATER: &str = "removed again: the agent could not reach the server while this part's outbound block rules were on";

pub(super) const DC_NO_ACCOUNTS: &str = "a domain controller has no local accounts";
pub(super) const LAPS_HANDLES: &str = "Windows' own local administrator password management handles this account here";

const ADMINISTRATORS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";

fn next_backoff(prev: Option<&Backoff>, first: i64, max: i64, now: i64, error: String) -> Backoff {
    let delay = prev.map(|b| (b.delay * 2).min(max)).unwrap_or(first);
    Backoff {
        next_at: now + delay,
        delay,
        error,
    }
}

/// Why an attempt failed and what comes next. After a refused sign-in (`refused`) waiting changes nothing: the server
/// gives that password to no device again until it is saved again (16.19), so no time is named.
fn retry_text(b: &Backoff, refused: bool) -> String {
    if refused {
        return format!("{}; waits until the join password is saved again", b.error);
    }
    format!("{}; tried again after {}", b.error, now_text(b.next_at).unwrap_or_default())
}

/// A password of `length` characters from [`PASSWORD_GROUPS`], at least one of each, not containing `avoid` (case
/// ignored, when it has 3 characters or more), drawn from the operating system's random source with rejection
/// sampling. Held only in a [`SecretText`].
pub fn generate_password(length: usize, avoid: &str) -> Option<SecretText> {
    use ring::rand::SecureRandom;
    let all: Vec<u8> = PASSWORD_GROUPS.iter().flat_map(|g| g.bytes()).collect();
    let n = all.len();
    let limit = (256 / n) * n;
    let rng = ring::rand::SystemRandom::new();
    let avoid = avoid.to_lowercase();
    for _ in 0..100 {
        let mut s = String::with_capacity(length);
        let mut buf = [0u8; 64];
        while s.len() < length {
            rng.fill(&mut buf).ok()?;
            for b in buf.iter().copied().filter(|b| (*b as usize) < limit) {
                if s.len() == length {
                    break;
                }
                s.push(all[b as usize % n] as char);
            }
        }
        buf.iter_mut().for_each(|b| *b = 0);
        let groups = PASSWORD_GROUPS.iter().all(|g| s.chars().any(|c| g.contains(c)));
        let clean = avoid.chars().count() < 3 || !s.to_lowercase().contains(&avoid);
        if groups && clean {
            return Some(SecretText::new(s));
        }
        kajigger_common::secret::wipe_string(&mut s);
    }
    None
}

/// Verifies a root certificate's self-signature with its own key (16.25).
pub fn verify_self_signed(f: &x509::CertFacts) -> Result<(), String> {
    use ring::signature as s;
    let alg: &dyn s::VerificationAlgorithm = match (f.key_algorithm.as_slice(), f.signature_algorithm.as_slice()) {
        (x509::OID_RSA, x509::OID_SHA256_RSA) => &s::RSA_PKCS1_2048_8192_SHA256,
        (x509::OID_RSA, x509::OID_SHA384_RSA) => &s::RSA_PKCS1_2048_8192_SHA384,
        (x509::OID_RSA, x509::OID_SHA512_RSA) => &s::RSA_PKCS1_2048_8192_SHA512,
        (x509::OID_EC, x509::OID_ECDSA_SHA256) if f.key_curve == x509::OID_P256 => &s::ECDSA_P256_SHA256_ASN1,
        (x509::OID_EC, x509::OID_ECDSA_SHA384) if f.key_curve == x509::OID_P256 => &s::ECDSA_P256_SHA384_ASN1,
        (x509::OID_EC, x509::OID_ECDSA_SHA256) if f.key_curve == x509::OID_P384 => &s::ECDSA_P384_SHA256_ASN1,
        (x509::OID_EC, x509::OID_ECDSA_SHA384) if f.key_curve == x509::OID_P384 => &s::ECDSA_P384_SHA384_ASN1,
        _ => return Err("its signature algorithm cannot be checked here".into()),
    };
    s::UnparsedPublicKey::new(alg, &f.key_bits)
        .verify(&f.tbs, &f.signature)
        .map_err(|_| "its signature does not verify with its own key, so it is not self-signed".to_string())
}

/// Whether a restart at `time` (local, `offset` seconds east of UTC) is due at `now` for a wait that began at
/// `since`: the latest `time` at or before `now` is after `since` and at most 15 minutes ago. A device that was off
/// then is restarted at the next day's `time`.
pub fn restart_due(time: (u8, u8), since: i64, now: i64, offset: i64) -> bool {
    let local = now + offset;
    let day = local.div_euclid(86400) * 86400;
    let mut last = day + i64::from(time.0) * 3600 + i64::from(time.1) * 60;
    if last > local {
        last -= 86400;
    }
    let last_utc = last - offset;
    last_utc >= since && now - last_utc <= 900
}

/// The firewall rule's unique name (16.27): the part and 16 hex digits of the SHA-256 of its name in lowercase.
pub fn rule_name(part: i64, name: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, name.to_lowercase().as_bytes());
    format!("{FIREWALL_RULE_PREFIX}{part}-{}", &crate::library::hex(d.as_ref())[..16])
}

/// Whether an outbound block rule could match the agent's own connections (16.27): TCP to the server, and TCP and
/// UDP to ITKJ Remote's servers while remote control is on. Protocol numbers count as their names (6 tcp, 17 udp).
pub fn blocks_agent(r: &FirewallRule, inputs: &Inputs) -> bool {
    let protocol = match r.protocol.as_str() {
        "6" => "tcp",
        "17" => "udp",
        p => p,
    };
    let (tcp, udp) = (protocol == "any" || protocol == "tcp", protocol == "any" || protocol == "udp");
    if r.direction != "out" || r.action != "block" || !(tcp || udp) {
        return false;
    }
    let agent_exe = inputs.agent_exe.as_str();
    if let Some(p) = &r.program {
        let expanded = p.to_ascii_lowercase();
        if !agent_exe.is_empty() && !expanded.ends_with(&agent_exe.rsplit('\\').next().unwrap_or("").to_ascii_lowercase()) {
            return false;
        }
    }
    let port_hits = |port: u16| r.remote_ports.is_empty() || r.remote_ports.iter().any(|p| port_in(p, port));
    let addr_hits = |ip: std::net::IpAddr| {
        r.remote_addresses.is_empty()
            || r.remote_addresses.iter().any(|a| match a.as_str() {
                "internet" => true,
                "local_subnet" | "intranet" | "dns" | "dhcp" | "default_gateway" => {
                    !matches!(ip, std::net::IpAddr::V4(v) if !v.is_private() && !v.is_loopback())
                }
                a => range_holds(a, ip),
            })
    };
    if tcp && inputs.server.is_empty() {
        // The server's address is not known: only a rule for another program can be told apart from the agent's.
        return true;
    }
    let mut targets: Vec<&std::net::SocketAddr> = Vec::new();
    if tcp {
        targets.extend(inputs.server.iter().chain(&inputs.remote_tcp));
    }
    if udp {
        targets.extend(&inputs.remote_udp);
    }
    targets.into_iter().any(|s| port_hits(s.port()) && addr_hits(s.ip()))
}

/// Why [`blocks_dhcp`] refuses a rule.
pub const BLOCKS_DHCP: &str = "this rule would block DHCP, so the device would lose its network address when it runs out; use tcp, or udp with remote ports other than 67 and 547";

/// Whether an outbound block rule could keep the device from getting or renewing its network address (16.27). Such a rule
/// is never added: it does no harm until the address runs out, so no check of the connection finds it in time.
///
/// Windows asks from port 68 to 67 (IPv6: 546 to 547), in `svchost.exe`, and at the latest when nobody renews the address
/// it asks every computer of the network. So a rule for certain addresses blocks it only when it holds that one.
pub fn blocks_dhcp(r: &FirewallRule) -> bool {
    if r.direction != "out" || r.action != "block" || !r.enabled || !matches!(r.protocol.as_str(), "any" | "udp" | "17") {
        return false;
    }
    if r.program.as_ref().is_some_and(|p| !p.to_ascii_lowercase().ends_with(r"\svchost.exe")) {
        return false;
    }
    let hits = |ports: &[String], port: u16| ports.is_empty() || ports.iter().any(|p| port_in(p, port));
    let everybody = [
        (68, 67, std::net::IpAddr::from(std::net::Ipv4Addr::BROADCAST)),
        (546, 547, std::net::IpAddr::from(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2))),
    ];
    everybody.iter().any(|(local, remote, ip)| {
        hits(&r.local_ports, *local)
            && hits(&r.remote_ports, *remote)
            && (r.remote_addresses.is_empty()
                || r.remote_addresses.iter().any(|a| match a.as_str() {
                    "dhcp" | "local_subnet" | "intranet" => true,
                    "internet" | "dns" | "default_gateway" => false,
                    a => range_holds(a, *ip),
                }))
    })
}

/// Whether a port, or a range such as `400-500`, holds `port`.
pub(super) fn port_in(entry: &str, port: u16) -> bool {
    match entry.split_once('-') {
        Some((a, b)) => a.parse::<u16>().is_ok_and(|a| a <= port) && b.parse::<u16>().is_ok_and(|b| port <= b),
        None => entry.parse::<u16>() == Ok(port),
    }
}

fn range_holds(a: &str, ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let bits = |x: IpAddr| -> u128 {
        match x {
            IpAddr::V4(v) => u128::from(u32::from(v)),
            IpAddr::V6(v) => u128::from(v),
        }
    };
    if let Some((net, len)) = a.split_once('/') {
        let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else { return false };
        if net.is_ipv4() != ip.is_ipv4() {
            return false;
        }
        let width = if net.is_ipv4() { 32 } else { 128 };
        if len == 0 {
            return true;
        }
        let shift = width - len.min(width);
        return (bits(net) >> shift) == (bits(ip) >> shift);
    }
    if let Some((x, y)) = a.split_once('-') {
        let (Ok(x), Ok(y)) = (x.parse::<IpAddr>(), y.parse::<IpAddr>()) else { return false };
        return x.is_ipv4() == ip.is_ipv4() && bits(x) <= bits(ip) && bits(ip) <= bits(y);
    }
    a.parse::<IpAddr>() == Ok(ip)
}

impl Pass<'_> {
    pub(super) fn record(&self, o: &Object) -> Option<ObjectRecord> {
        self.ledger.objects.iter().find(|r| r.object == *o).cloned()
    }

    pub(super) fn put_record(&mut self, rec: ObjectRecord) {
        match self.ledger.objects.iter_mut().find(|r| r.object == rec.object) {
            Some(slot) => *slot = rec,
            None => self.ledger.objects.push(rec),
        }
    }

    pub(super) fn drop_record(&mut self, o: &Object) {
        self.ledger.objects.retain(|r| r.object != *o);
    }

    /// Records not wanted any more, of one kind, whose owners are neither frozen nor held.
    pub(super) fn stale(&self, kind: impl Fn(&Object) -> bool, wanted: &[Object]) -> Vec<ObjectRecord> {
        self.ledger
            .objects
            .iter()
            .filter(|r| kind(&r.object) && !wanted.contains(&r.object))
            .filter(|r| !self.frozen.contains(&r.owner) && !self.held.contains(&(r.owner, r.key.clone())))
            .cloned()
            .collect()
    }

    /// Undoes stale records with `remove`; `Ok(false)` from it keeps the record (`removing`, with `wait`).
    fn undo_objects(
        &mut self,
        stale: Vec<ObjectRecord>,
        wait: &str,
        remove: &dyn Fn(&dyn super::super::sys::System, &ObjectRecord) -> std::io::Result<bool>,
    ) {
        for r in stale {
            if r.existed && r.prior.is_none() {
                self.drop_record(&r.object);
                let _ = self.save();
                continue;
            }
            match remove(self.sys, &r) {
                Ok(true) => {
                    self.drop_record(&r.object);
                    let _ = self.save();
                }
                Ok(false) => self.key_state(r.owner, &r.key, ItemState::Removing, wait.to_string()),
                Err(e) => self.key_state(r.owner, &r.key, ItemState::Removing, format!("could not undo: {}", short(&e))),
            }
        }
    }

    /// Makes sure a present-or-absent object is there: records what was there, adds it, and counts drift.
    fn ensure_present(
        &mut self,
        owner: i64,
        key: &str,
        object: Object,
        present: bool,
        add: &mut dyn FnMut(&dyn super::super::sys::System) -> std::io::Result<()>,
        items: &[ConfigItem],
    ) -> (ItemState, String) {
        let rec = self.record(&object);
        if present {
            let mut r = rec.unwrap_or(ObjectRecord {
                owner,
                key: key.to_string(),
                object: object.clone(),
                existed: true,
                prior: None,
                written: Value::Null,
                confirmed: true,
                secret_version: 0,
            });
            if r.owner != owner || r.key != key || !r.confirmed {
                r.owner = owner;
                r.key = key.to_string();
                r.confirmed = true;
                self.put_record(r);
                let _ = self.save();
            }
            return (ItemState::Applied, String::new());
        }
        let drift = rec.as_ref().is_some_and(|r| r.confirmed);
        let mut r = rec.unwrap_or(ObjectRecord {
            owner,
            key: key.to_string(),
            object: object.clone(),
            existed: false,
            prior: None,
            written: Value::Null,
            confirmed: false,
            secret_version: 0,
        });
        r.owner = owner;
        r.key = key.to_string();
        r.confirmed = false;
        self.put_record(r);
        if let Err(e) = self.save() {
            return (ItemState::Failed, format!("the change could not be recorded on the device: {}", short(&e)));
        }
        if let Err(e) = add(self.sys) {
            return (ItemState::Failed, short(&e));
        }
        if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object) {
            r.confirmed = true;
        }
        let _ = self.save();
        if drift {
            self.drifted(owner, key, "", items);
        }
        (ItemState::Applied, String::new())
    }

    // ------------------------------------------------------------------------------------------ certificates (16.25)

    pub(super) fn certificates(&mut self, items: &[ConfigItem]) {
        let mut wanted: Vec<(i64, Certificate)> = Vec::new();
        for item in items {
            let Ok(ConfigBody::Certificates(c)) = &item.body else { continue };
            for cert in &c.certificates {
                let key = cert.key();
                if item.skips(&key) || wanted.iter().any(|(_, w)| w.key() == key) {
                    continue;
                }
                wanted.push((item.id, cert.clone()));
            }
        }
        let objects: Vec<Object> = wanted
            .iter()
            .map(|(_, c)| Object::Cert { store: c.store, thumbprint: c.thumbprint.clone() })
            .collect();
        let stale = self.stale(|o| matches!(o, Object::Cert { .. }), &objects);
        self.undo_objects(stale, "", &|sys, r| match &r.object {
            Object::Cert { store, thumbprint } => sys.cert_delete(*store, thumbprint).map(|_| true),
            _ => Ok(true),
        });
        for ((owner, cert), object) in wanted.into_iter().zip(objects) {
            let key = cert.key();
            let label = cert
                .name
                .clone()
                .unwrap_or_else(|| format!("certificate {}", &cert.thumbprint[..8]));
            let facts = match x509::inspect(&cert.der) {
                Ok(f) => f,
                Err(e) => {
                    self.key_state(owner, &key, ItemState::Failed, format!("{label}: {e}"));
                    continue;
                }
            };
            let applied = self.record(&object).is_some_and(|r| r.confirmed);
            match x509::check(cert.store, &facts, self.now) {
                Ok(warnings) => {
                    for w in warnings {
                        self.warn(owner, w);
                    }
                }
                Err(e) if applied && facts.not_after < self.now => {
                    let _ = e;
                    let on = now_text(facts.not_after).unwrap_or_default();
                    self.warn(owner, format!("{label} expired on {}", on.get(..10).unwrap_or("")));
                }
                Err(e) => {
                    self.key_state(owner, &key, ItemState::Failed, format!("{label}: {e}"));
                    continue;
                }
            }
            if cert.store == CertStore::Root {
                if let Err(e) = verify_self_signed(&facts) {
                    self.key_state(owner, &key, ItemState::Failed, format!("{label}: {e}"));
                    continue;
                }
            }
            let present = match self.sys.cert_has(cert.store, &cert.thumbprint) {
                Ok(p) => p,
                Err(e) => {
                    self.key_state(owner, &key, ItemState::Failed, format!("could not read the certificate store: {}", short(&e)));
                    continue;
                }
            };
            let (store, der, name) = (cert.store, cert.der.clone(), cert.name.clone());
            let (state, detail) = self.ensure_present(
                owner,
                &key,
                object,
                present,
                &mut |sys| sys.cert_add(store, &der, name.as_deref()).map(|_| ()),
                items,
            );
            self.key_state(owner, &key, state, detail);
        }
    }

    // ----------------------------------------------------------------------------------------------------- VPN (16.28)

    pub(super) fn vpn(&mut self, items: &[ConfigItem]) {
        let mut wanted: Vec<(&ConfigItem, &VpnSettings)> = Vec::new();
        for item in items {
            let Ok(ConfigBody::Vpn(v)) = &item.body else { continue };
            if item.skips(&v.key()) || wanted.iter().any(|(_, w)| w.key() == v.key()) {
                continue;
            }
            wanted.push((item, v));
        }
        let objects: Vec<Object> = wanted.iter().map(|(_, v)| Object::Vpn { name: v.name.clone() }).collect();
        let stale = self.stale(|o| matches!(o, Object::Vpn { .. }), &objects);
        self.undo_objects(stale, "the connection is up; it is removed once it disconnects", &|sys, r| {
            let Object::Vpn { name } = &r.object else { return Ok(true) };
            match sys.vpn_read(name)? {
                None => Ok(true),
                Some(c) if c.get("connected").and_then(Value::as_bool) == Some(true) => Ok(false),
                Some(_) => sys.vpn_remove(name).map(|_| true),
            }
        });
        for ((item, v), object) in wanted.into_iter().zip(objects) {
            let (state, detail) = self.vpn_one(item, v, object, items);
            self.key_state(item.id, &v.key(), state, detail);
            if v.authentication == "MachineCertificate" && !self.sys.machine_client_cert() {
                self.warn(item.id, "no machine certificate for client authentication on this device".into());
            }
        }
    }

    fn vpn_one(&mut self, item: &ConfigItem, v: &VpnSettings, object: Object, items: &[ConfigItem]) -> (ItemState, String) {
        let fields = vpn_fields(v);
        let current = match self.sys.vpn_read(&v.name) {
            Ok(c) => c,
            Err(e) => return (ItemState::Failed, format!("could not read the VPN connection: {}", short(&e))),
        };
        let rec = self.record(&object);
        let psk_current = !v.needs_psk() || rec.as_ref().is_some_and(|r| r.secret_version == item.secret_version);
        let (create, drift) = match (&current, &rec) {
            (Some(c), Some(r)) => {
                if fields_hold(c, &fields) && psk_current {
                    if !r.confirmed || r.owner != item.id {
                        let mut r = r.clone();
                        r.confirmed = true;
                        r.owner = item.id;
                        self.put_record(r);
                        let _ = self.save();
                    }
                    return (ItemState::Applied, String::new());
                }
                (false, r.confirmed && r.written == fields)
            }
            (Some(_), None) => {
                if !v.replace_existing {
                    return (ItemState::Failed, format!("an all-users connection named {} already exists here", v.name));
                }
                self.warn(
                    item.id,
                    format!("the earlier connection {} was replaced; removing this part deletes it", v.name),
                );
                (true, false)
            }
            (None, r) => (true, r.as_ref().is_some_and(|r| r.confirmed)),
        };
        if current.as_ref().and_then(|c| c.get("connected")).and_then(Value::as_bool) == Some(true) {
            return (ItemState::WaitingNetwork, format!("{} is connected; it is changed once it disconnects", v.name));
        }
        let psk = if v.needs_psk() && (create || !psk_current) {
            match self.secrets.fetch_named(item.id, item.secret_version, "psk") {
                Ok(p) if kajigger_common::configs::psk_ok(p.expose()) => Some(p),
                Ok(_) => return (ItemState::Failed, "the pre-shared key the server sent does not meet the rules".into()),
                Err(SecretError::Unavailable) => {
                    return (ItemState::WaitingSecret, "waiting for the pre-shared key from the server".into())
                }
                Err(SecretError::Refused(e)) => {
                    return (ItemState::Failed, clean_text(&format!("the server sent no pre-shared key: {e}"), 300, false))
                }
            }
        } else {
            None
        };
        self.put_record(ObjectRecord {
            owner: item.id,
            key: v.key(),
            object: object.clone(),
            existed: false,
            prior: None,
            written: fields.clone(),
            confirmed: false,
            secret_version: rec.as_ref().map(|r| r.secret_version).unwrap_or(0),
        });
        if let Err(e) = self.save() {
            return (ItemState::Failed, format!("the change could not be recorded on the device: {}", short(&e)));
        }
        let result = self.sys.vpn_write(&fields, psk.as_ref(), create);
        let wrote_psk = psk.is_some();
        drop(psk);
        if let Err(e) = result {
            return (ItemState::Failed, format!("could not set the VPN connection: {}", short(&e)));
        }
        if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object) {
            r.confirmed = true;
            if wrote_psk || !v.needs_psk() {
                r.secret_version = item.secret_version;
            }
        }
        let _ = self.save();
        if drift {
            self.drifted(item.id, &v.key(), "", items);
        }
        (ItemState::Applied, String::new())
    }

    // ---------------------------------------------------------------------------------- admin password (16.21)

    pub(super) fn admin_passwords(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        // Acknowledged outcomes are done.
        for (id, rec) in self.ledger.rotations.iter_mut() {
            rec.unacked.retain(|n| !inputs.set_acks.contains(&(*id, n.id.clone())));
        }
        // Parts no longer sent: a rotation in flight is finished (settled and acknowledged); then the record goes.
        let gone: Vec<i64> = self
            .ledger
            .rotations
            .keys()
            .copied()
            .filter(|id| !items.iter().any(|i| i.id == *id && matches!(i.body, Ok(ConfigBody::AdminPassword(_)))))
            .collect();
        for id in gone {
            if self.frozen.contains(&id) {
                continue;
            }
            self.settle_rotation(id, false);
            let done = self.ledger.rotations.get(&id).is_some_and(|r| r.current.is_none() && r.unacked.is_empty());
            if done {
                self.ledger.rotations.remove(&id);
            } else {
                self.key_state(id, "rotation", ItemState::Removing, "a password rotation is being finished".into());
            }
        }
        let _ = self.save();
        let mut seen = BTreeSet::new();
        for item in items {
            let Ok(ConfigBody::AdminPassword(a)) = &item.body else { continue };
            if item.skips(&a.key()) || !seen.insert(a.key()) {
                continue;
            }
            let (state, detail) = self.admin_one(item, a, inputs, items);
            self.key_state(item.id, &a.key(), state, detail);
        }
    }

    /// Settles a rotation the ledger shows unfinished (the agent stopped in between, 16.21) and resends outcomes
    /// that wait for their acknowledgment. `rotate_after_unknown` asks for a new rotation after an `unknown`.
    fn settle_rotation(&mut self, id: i64, rotate_after_unknown: bool) {
        let (sys, now) = (self.sys, self.now);
        let Some(rec) = self.ledger.rotations.get_mut(&id) else { return };
        if let Some(step) = rec.current.take() {
            let result = match step.phase {
                RotationPhase::Escrowing => SetResult::NotSet,
                RotationPhase::Escrowed => SetResult::Unknown,
                // An account that exists now was created with the escrowed password: it is the agent's.
                RotationPhase::Creating => match sys.local_user(&rec.account) {
                    Ok(Some(u)) => {
                        rec.sid = u.sid;
                        rec.created = true;
                        rec.set_at = now;
                        SetResult::Set
                    }
                    Ok(None) => SetResult::NotSet,
                    Err(_) => SetResult::Unknown,
                },
            };
            if result == SetResult::Unknown && rotate_after_unknown {
                rec.due_now = Some("the outcome of the last rotation is unknown".into());
            }
            rec.unacked.push(SetNotice {
                id: step.id,
                result,
                error: Some("the agent stopped during the rotation".into()),
            });
        }
        let notices = rec.unacked.clone();
        let _ = self.save();
        for n in notices {
            self.secrets.send_set(&AdminPasswordSet {
                item_id: id,
                rotation_id: n.id,
                result: n.result,
                error: n.error,
            });
        }
    }

    fn admin_one(
        &mut self,
        item: &ConfigItem,
        a: &AdminPasswordSettings,
        inputs: &Inputs,
        items: &[ConfigItem],
    ) -> (ItemState, String) {
        let id = item.id;
        if self.sys.domain_controller() {
            return (ItemState::NotApplicable, DC_NO_ACCOUNTS.into());
        }
        let (name, builtin) = match &a.account {
            AdminAccount::Builtin => match self.sys.account(500) {
                Ok(Some(acc)) => (acc.name, true),
                Ok(None) => return (ItemState::Failed, "the built-in Administrator is not found".into()),
                Err(e) => return (ItemState::Failed, format!("the local accounts cannot be read: {}", short(&e))),
            },
            AdminAccount::Named(n) => (n.clone(), false),
        };
        if laps_manages(&self.reg, &name, builtin) {
            return (
                ItemState::NotApplicable,
                LAPS_HANDLES.into(),
            );
        }
        let user = match self.sys.local_user(&name) {
            Ok(u) => u,
            Err(e) => return (ItemState::Failed, format!("the local accounts cannot be read: {}", short(&e))),
        };
        // Settle what an earlier run left unfinished, then resend outcomes the server has not acknowledged.
        self.settle_rotation(id, true);
        let mut rec = self.ledger.rotations.get(&id).cloned().unwrap_or(RotationRecord {
            owner: id,
            builtin,
            ..Default::default()
        });
        if let Some(u) = &user {
            if !builtin {
                let rid = u.sid.rsplit('-').next().unwrap_or("");
                if u.sid.starts_with("S-1-5-21-") && (rid == "500" || rid == "501") {
                    return (ItemState::Failed, format!("{name} is a built-in account; use account: builtin"));
                }
                if is_jit_account(&u.name) {
                    return (ItemState::Failed, format!("{name} is a temporary account of the JIT module"));
                }
                let ours = rec.created && rec.sid == u.sid;
                if !ours && !a.take_over_existing {
                    return (
                        ItemState::Failed,
                        format!("an account named {name} already exists; this part does not take over existing accounts"),
                    );
                }
            }
            if u.microsoft {
                return (ItemState::Failed, format!("{name} is linked to a Microsoft account; its password is that account's"));
            }
        }
        // Another account (a new revision, or the account was replaced): start over with it.
        let account_changed = match &user {
            Some(u) => !rec.sid.is_empty() && rec.sid != u.sid,
            None => false,
        } || (!rec.account.is_empty() && !rec.account.eq_ignore_ascii_case(&name));
        if account_changed {
            rec.set_at = 0;
            rec.created = false;
            rec.due_now = Some("the account changed".into());
        }
        rec.account = name.clone();
        rec.builtin = builtin;
        // An account that does not exist yet has none: not the one of the account before it.
        rec.sid = user.as_ref().map(|u| u.sid.clone()).unwrap_or_default();
        let mut why: Option<String> = rec.due_now.clone();
        match &user {
            Some(u) => {
                if rec.set_at > 0 && u.password_age + PASSWORD_AGE_SLACK < self.now - rec.set_at {
                    why.get_or_insert_with(|| "the password was changed by someone else".into());
                    self.drifted(id, &a.key(), "", items);
                }
                // The named account stays enabled and an administrator.
                if !builtin {
                    if !u.enabled {
                        if let Err(e) = self.sys.enable_user(&name) {
                            return (ItemState::Failed, format!("could not enable {name}: {}", short(&e)));
                        }
                    }
                    match self.sys.group_members(ADMINISTRATORS) {
                        Ok(m) if m.iter().any(|s| s.eq_ignore_ascii_case(&u.sid)) => {}
                        Ok(_) => {
                            if let Err(e) = self.sys.group_add(ADMINISTRATORS, &u.sid) {
                                return (ItemState::Failed, format!("could not add {name} to Administrators: {}", short(&e)));
                            }
                        }
                        Err(e) => return (ItemState::Failed, format!("could not read Administrators: {}", short(&e))),
                    }
                }
            }
            None if builtin => return (ItemState::Failed, "the built-in Administrator is not found".into()),
            None => {
                why.get_or_insert_with(|| if rec.created { "the account was deleted".into() } else { "a new account".into() });
            }
        }
        if rec.set_at == 0 {
            why.get_or_insert_with(|| "the first rotation".into());
        } else if self.now - rec.set_at >= i64::from(a.every_days) * 86400 {
            why.get_or_insert_with(|| "due".into());
        }
        if inputs.rotate.contains(&id) && self.now - rec.last_request >= ROTATE_REQUEST_EVERY {
            rec.last_request = self.now;
            why.get_or_insert_with(|| "on request".into());
        }
        self.ledger.rotations.insert(id, rec.clone());
        let _ = self.save();
        let report = |rec: &RotationRecord, sys: &dyn super::super::sys::System| RotationReport {
            account: sys.account_of(&rec.sid).unwrap_or_else(|| rec.account.clone()),
            sid: rec.sid.clone(),
            rotated_at: (rec.set_at > 0).then(|| now_text(rec.set_at)).flatten(),
            due_at: (rec.set_at > 0).then(|| now_text(rec.set_at + i64::from(a.every_days) * 86400)).flatten(),
        };
        self.status(id).rotation = Some(report(&rec, self.sys));
        let Some(why) = why else { return (ItemState::Applied, String::new()) };
        if let Some(b) = rec.backoff.as_ref().filter(|b| b.next_at > self.now) {
            return (ItemState::Failed, retry_text(b, false));
        }
        if !self.secrets.online() {
            return if rec.set_at > 0 {
                (ItemState::Applied, String::new())
            } else {
                (ItemState::WaitingNetwork, "the rotation waits for the connection to the server".into())
            };
        }
        let state = self.rotate(id, a, &name, builtin, user.is_some(), &why, items);
        if let Some(rec) = self.ledger.rotations.get(&id) {
            let r = report(rec, self.sys);
            self.status(id).rotation = Some(r);
        }
        state
    }

    /// One rotation: escrow first, then set (16.21).
    #[allow(clippy::too_many_arguments)]
    fn rotate(
        &mut self,
        id: i64,
        a: &AdminPasswordSettings,
        name: &str,
        builtin: bool,
        exists: bool,
        why: &str,
        items: &[ConfigItem],
    ) -> (ItemState, String) {
        let Some(password) = generate_password(a.length, name) else {
            return (ItemState::Failed, "the random source failed".into());
        };
        let rotation_id = uuid::Uuid::new_v4().to_string();
        let sid = self.ledger.rotations.get(&id).map(|r| r.sid.clone()).unwrap_or_default();
        if let Some(rec) = self.ledger.rotations.get_mut(&id) {
            rec.current = Some(RotationStep { id: rotation_id.clone(), phase: RotationPhase::Escrowing, why: why.into() });
        }
        if let Err(e) = self.save() {
            if let Some(rec) = self.ledger.rotations.get_mut(&id) {
                rec.current = None;
            }
            return (ItemState::Failed, format!("the rotation could not be recorded on the device: {}", short(&e)));
        }
        let message = AdminPasswordEscrow {
            item_id: id,
            rotation_id: rotation_id.clone(),
            account: EscrowAccount { sid: sid.clone(), name: name.to_string(), builtin },
            password,
        };
        let escrowed = self.secrets.escrow(&message);
        let AdminPasswordEscrow { password, .. } = message;
        if let Err(e) = escrowed {
            drop(password);
            let error = match e {
                SecretError::Unavailable => "the server did not confirm that it stored the new password".to_string(),
                SecretError::Refused(e) => clean_text(&format!("the server did not store the new password: {e}"), 300, false),
            };
            let now = self.now;
            if let Some(rec) = self.ledger.rotations.get_mut(&id) {
                rec.current = None;
                rec.backoff = Some(next_backoff(rec.backoff.as_ref(), ESCROW_BACKOFF_FIRST, ESCROW_BACKOFF_MAX, now, error));
                // Nothing on the device changed, and the server has nothing to settle: no outcome is sent.
            }
            let _ = self.save();
            let b = self.ledger.rotations.get(&id).and_then(|r| r.backoff.clone()).expect("just set");
            return (ItemState::Failed, retry_text(&b, false));
        }
        if let Some(rec) = self.ledger.rotations.get_mut(&id) {
            if let Some(step) = rec.current.as_mut() {
                step.phase = RotationPhase::Escrowed;
            }
        }
        if let Err(e) = self.save() {
            // The escrow is stored, but the agent could not record it: it does not set a password it could not
            // account for after a crash. Sent as not set.
            drop(password);
            let notice = SetNotice {
                id: rotation_id,
                result: SetResult::NotSet,
                error: Some("the device could not record the rotation".into()),
            };
            if let Some(rec) = self.ledger.rotations.get_mut(&id) {
                rec.current = None;
                // Kept with the others, so it is sent again until acknowledged once the ledger can be saved.
                rec.unacked.push(notice.clone());
            }
            self.secrets.send_set(&AdminPasswordSet {
                item_id: id,
                rotation_id: notice.id,
                result: notice.result,
                error: notice.error,
            });
            return (ItemState::Failed, format!("the rotation could not be recorded on the device: {}", short(&e)));
        }
        let now = self.now;
        if !exists {
            // A new account: recorded as being created first, so an agent that stops now still knows the account
            // it finds is its own, with the escrowed password.
            if let Some(step) = self.ledger.rotations.get_mut(&id).and_then(|r| r.current.as_mut()) {
                step.phase = RotationPhase::Creating;
            }
            let _ = self.save();
        }
        let result = if exists {
            self.sys.set_password(name, &password).map(|_| None)
        } else {
            match self.sys.create_user(name, &password) {
                Ok(sid) => Ok(Some(sid)),
                // Created after all (only the reading of its SID failed): the agent's, with the escrowed password.
                Err(e) => match self.sys.local_user(name) {
                    Ok(Some(u)) => Ok(Some(u.sid)),
                    _ => Err(e),
                },
            }
        };
        drop(password);
        let mut admin_error = None;
        let (notice, state) = match result {
            Ok(new_sid) => {
                let new_account = new_sid.clone();
                if let Some(rec) = self.ledger.rotations.get_mut(&id) {
                    if let Some(s) = new_sid {
                        rec.sid = s;
                        rec.created = true;
                    }
                    rec.set_at = now;
                    rec.due_now = None;
                    rec.backoff = None;
                }
                // The new account joins Administrators; if that fails, the password is still set (the server
                // holds it), and the next pass adds it.
                if let Some(sid) = new_account {
                    if let Err(e) = self.sys.group_add(ADMINISTRATORS, &sid) {
                        admin_error = Some(format!("{name} was created, but could not be added to Administrators: {}", short(&e)));
                    }
                }
                let state = match &admin_error {
                    Some(e) => (ItemState::Failed, e.clone()),
                    None => (ItemState::Applied, String::new()),
                };
                (SetNotice { id: rotation_id.clone(), result: SetResult::Set, error: None }, state)
            }
            Err(e) => {
                let error = format!("Windows did not take the new password: {}", short(&e));
                // Tried again after the escrow backoff, not at every pass with a new escrow each time.
                if let Some(rec) = self.ledger.rotations.get_mut(&id) {
                    rec.backoff =
                        Some(next_backoff(rec.backoff.as_ref(), ESCROW_BACKOFF_FIRST, ESCROW_BACKOFF_MAX, now, error.clone()));
                }
                (
                    SetNotice { id: rotation_id.clone(), result: SetResult::NotSet, error: Some(error.clone()) },
                    (ItemState::Failed, error),
                )
            }
        };
        if let Some(rec) = self.ledger.rotations.get_mut(&id) {
            rec.current = None;
            rec.unacked.push(notice.clone());
        }
        let _ = self.save();
        self.secrets.send_set(&AdminPasswordSet {
            item_id: id,
            rotation_id: notice.id.clone(),
            result: notice.result,
            error: notice.error.clone(),
        });
        if notice.result == SetResult::Set {
            let item_name = self.name_of(id, items);
            let revision = items.iter().find(|i| i.id == id).map(|i| i.revision).unwrap_or(0);
            let detail = format!("{name}: {why}");
            self.outcome.events.push(Ev {
                severity: Severity::Info,
                message: format!("Configuration \"{item_name}\": the password of {name} was rotated ({why})"),
                data: json!({ "action": "rotated", "item_id": id, "configuration_id": self.bundle_of(id, items),
                              "revision": revision, "name": item_name, "key": a.key(), "detail": detail }),
            });
        }
        state
    }

    // ------------------------------------------------------------------------------------------ local groups (16.22)

    pub(super) fn local_groups(&mut self, items: &[ConfigItem]) {
        let parts: Vec<(&ConfigItem, &kajigger_common::configs::LocalGroupsSettings)> = items
            .iter()
            .filter_map(|i| match &i.body {
                Ok(ConfigBody::LocalGroups(g)) => Some((i, g)),
                _ => None,
            })
            .collect();
        let has_records = self.ledger.objects.iter().any(|r| matches!(r.object, Object::Member { .. }));
        if parts.is_empty() && !has_records {
            return;
        }
        if self.sys.domain_controller() {
            for (item, g) in &parts {
                for k in g.keys() {
                    self.key_state(item.id, &k, ItemState::NotApplicable, "a domain controller has no local groups".into());
                    self.held.insert((item.id, k));
                }
            }
            return;
        }
        let protected: BTreeSet<String> =
            self.ledger.rotations.values().map(|r| r.sid.to_uppercase()).filter(|s| !s.is_empty()).collect();
        // (group SID, member SID) -> (owner, key, add, member as written)
        let mut decided: BTreeMap<(String, String), (i64, String, bool, String)> = BTreeMap::new();
        let mut members_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut adds: Vec<Object> = Vec::new();
        let mut work: Vec<(i64, String, String, String, bool, String)> = Vec::new();
        for (item, g) in &parts {
            for change in &g.groups {
                let group_sid = match &change.group {
                    GroupRef::Sid(s) => Some(s.clone()),
                    GroupRef::Name(n) => self.sys.resolve(n).ok().flatten(),
                };
                let label = match &change.group {
                    GroupRef::Sid(s) => s.clone(),
                    GroupRef::Name(n) => n.clone(),
                };
                let group_name = match &group_sid {
                    Some(s) => self.sys.local_group(s).ok().flatten(),
                    None => None,
                };
                let entries = change.add.iter().map(|m| (m, true)).chain(change.remove.iter().map(|m| (m, false)));
                for (member, add) in entries {
                    let key = kajigger_common::configs::member_key(&change.group, member);
                    if item.skips(&key) {
                        continue;
                    }
                    let (Some(gsid), Some(_)) = (&group_sid, &group_name) else {
                        self.key_state(item.id, &key, ItemState::NotApplicable, format!("no group {label} on this device"));
                        self.held.insert((item.id, key));
                        continue;
                    };
                    let msid = if member.to_ascii_uppercase().starts_with("S-1-") {
                        Ok(Some(member.to_ascii_uppercase()))
                    } else {
                        self.sys.resolve(member)
                    };
                    let msid = match msid {
                        Ok(Some(s)) => s.to_uppercase(),
                        Ok(None) => {
                            self.key_state(item.id, &key, ItemState::Failed, format!("cannot find {member}"));
                            self.held.insert((item.id, key));
                            continue;
                        }
                        Err(e) => {
                            self.key_state(item.id, &key, ItemState::Failed, format!("cannot find {member}: {}", short(&e)));
                            self.held.insert((item.id, key));
                            continue;
                        }
                    };
                    let slot = (gsid.to_uppercase(), msid.clone());
                    if let Some((other, _, other_add, _)) = decided.get(&slot) {
                        if *other_add != add {
                            let verb = if *other_add { "adds" } else { "removes" };
                            self.key_state(item.id, &key, ItemState::Failed, format!("part {other} {verb} {member} to this group"));
                        }
                        continue;
                    }
                    decided.insert(slot.clone(), (item.id, key.clone(), add, member.clone()));
                    if add {
                        adds.push(Object::Member { group: slot.0.clone(), member: slot.1.clone() });
                    }
                    work.push((item.id, key, slot.0, slot.1, add, member.clone()));
                }
            }
        }
        // Members the agent added that nobody adds any more; removals are never undone. Taking a member out again
        // passes the same guards as a removal a part asks for.
        let stale = self.stale(|o| matches!(o, Object::Member { .. }), &adds);
        for r in stale {
            let Object::Member { group, member } = &r.object else { continue };
            if r.written == json!("removed") || (r.existed && r.prior.is_none()) {
                self.drop_record(&r.object);
                let _ = self.save();
                continue;
            }
            let current = match members_of.get(group) {
                Some(m) => m.clone(),
                None => match self.sys.group_members(group) {
                    Ok(m) => {
                        let m: Vec<String> = m.into_iter().map(|s| s.to_uppercase()).collect();
                        members_of.insert(group.clone(), m.clone());
                        m
                    }
                    Err(e) => {
                        self.key_state(r.owner, &r.key, ItemState::Removing, format!("could not read the group: {}", short(&e)));
                        continue;
                    }
                },
            };
            if !current.contains(member) {
                self.drop_record(&r.object);
                let _ = self.save();
                continue;
            }
            if let Some(why) = removal_refused(self.sys, group, member, &current, &protected) {
                self.key_state(r.owner, &r.key, ItemState::Removing, format!("left in the group: {why}"));
                continue;
            }
            match self.sys.group_remove(group, member) {
                Ok(()) => {
                    members_of.entry(group.clone()).or_default().retain(|s| s != member);
                    self.drop_record(&r.object);
                    let _ = self.save();
                }
                Err(e) => self.key_state(r.owner, &r.key, ItemState::Removing, format!("could not undo: {}", short(&e))),
            }
        }
        for (owner, key, group, member, add, written) in work {
            let current = match members_of.get(&group) {
                Some(m) => m.clone(),
                None => match self.sys.group_members(&group) {
                    Ok(m) => {
                        let m: Vec<String> = m.into_iter().map(|s| s.to_uppercase()).collect();
                        members_of.insert(group.clone(), m.clone());
                        m
                    }
                    Err(e) => {
                        self.key_state(owner, &key, ItemState::Failed, format!("could not read the group: {}", short(&e)));
                        continue;
                    }
                },
            };
            let present = current.contains(&member);
            let object = Object::Member { group: group.clone(), member: member.clone() };
            if add {
                let (g, m) = (group.clone(), member.clone());
                let (state, detail) =
                    self.ensure_present(owner, &key, object, present, &mut |sys| sys.group_add(&g, &m), items);
                self.key_state(owner, &key, state, detail);
                if state == ItemState::Applied && !present {
                    members_of.entry(group).or_default().push(member);
                }
                continue;
            }
            // Removal, with its guards.
            let refuse = if present { removal_refused(self.sys, &group, &member, &current, &protected) } else { None };
            if let Some(why) = refuse {
                self.key_state(owner, &key, ItemState::Failed, why);
                continue;
            }
            let rec = self.record(&object);
            if present {
                let drift = rec.as_ref().is_some_and(|r| r.confirmed);
                self.put_record(ObjectRecord {
                    owner,
                    key: key.clone(),
                    object: object.clone(),
                    existed: true,
                    prior: None,
                    written: json!("removed"),
                    confirmed: false,
                    secret_version: 0,
                });
                let _ = self.save();
                if let Err(e) = self.sys.group_remove(&group, &member) {
                    self.key_state(owner, &key, ItemState::Failed, format!("could not remove {written}: {}", short(&e)));
                    continue;
                }
                if drift {
                    self.drifted(owner, &key, "", items);
                }
                members_of.entry(group).or_default().retain(|s| *s != member);
            }
            if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object) {
                r.confirmed = true;
                r.owner = owner;
            } else {
                self.ledger.objects.push(ObjectRecord {
                    owner,
                    key: key.clone(),
                    object,
                    existed: true,
                    prior: None,
                    written: json!("removed"),
                    confirmed: true,
                    secret_version: 0,
                });
            }
            let _ = self.save();
            self.key_state(owner, &key, ItemState::Applied, String::new());
        }
    }

    // ---------------------------------------------------------------------------------------- firewall rules (16.27)

    pub(super) fn firewall(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        let mut wanted: Vec<(i64, String, String, &FirewallRule)> = Vec::new();
        let mut revisions: BTreeMap<String, i64> = BTreeMap::new();
        for item in items {
            let Ok(ConfigBody::FirewallRules(f)) = &item.body else { continue };
            for r in &f.rules {
                let key = format!("firewall:{}:{}", item.id, r.name.to_lowercase());
                if item.skips(&key) {
                    continue;
                }
                let name = rule_name(item.id, &r.name);
                revisions.insert(name.clone(), item.revision);
                wanted.push((item.id, key, name, r));
            }
        }
        // Outbound block rules a pass added but never saw the connection survive (the agent stopped during the
        // check), and the ones that cut the agent off later (firewall_watch.rs): they go first, and stay out until their
        // part changes.
        if !self.ledger.firewall_unverified.is_empty() {
            let cut_off = &self.ledger.firewall_watch.cut_off;
            let (later, stopped): (BTreeMap<_, _>, BTreeMap<_, _>) =
                self.ledger.firewall_unverified.clone().into_iter().partition(|(name, _)| cut_off.contains(name));
            for (rules, why) in [(later, CUT_OFF_LATER), (stopped, STOPPED_DURING_CHECK)] {
                if !rules.is_empty() {
                    self.roll_back_rules(rules, why);
                }
            }
        }
        // A rule removed again stays out until its part changes.
        let before = self.ledger.firewall_rolled_back.len();
        self.ledger.firewall_rolled_back.retain(|n, (rev, _)| revisions.get(n) == Some(rev));
        if self.ledger.firewall_rolled_back.len() != before {
            let _ = self.save();
        }
        let rolled_back = self.ledger.firewall_rolled_back.clone();
        let unverified = self.ledger.firewall_unverified.clone();
        wanted.retain(|(owner, key, name, _)| {
            if unverified.contains_key(name) {
                // Still waiting to be removed: reported by the rollback above.
                self.held.insert((*owner, key.clone()));
                return false;
            }
            let Some((_, why)) = rolled_back.get(name) else { return true };
            self.status(*owner).keys.insert(key.clone(), (ItemState::Failed, why.clone()));
            self.held.insert((*owner, key.clone()));
            false
        });
        // Not held, so one that is there already is deleted.
        wanted.retain(|(owner, key, _, rule)| {
            let refused = !blocks_agent(rule, inputs) && blocks_dhcp(rule);
            if refused {
                self.key_state(*owner, key, ItemState::Failed, BLOCKS_DHCP.into());
            }
            !refused
        });
        let objects: Vec<Object> = wanted.iter().map(|(_, _, n, _)| Object::FirewallRule { name: n.clone() }).collect();
        let stale = self.stale(|o| matches!(o, Object::FirewallRule { .. }), &objects);
        if wanted.is_empty() && stale.is_empty() {
            return;
        }
        if !self.sys.firewall_running() {
            for (owner, key, _, _) in &wanted {
                self.key_state(*owner, key, ItemState::Failed, "Windows Firewall is not running".into());
            }
            for r in &stale {
                self.key_state(r.owner, &r.key, ItemState::Removing, "Windows Firewall is not running".into());
            }
            return;
        }
        let current: BTreeMap<String, Value> = match self.sys.firewall_rules(FIREWALL_GROUP) {
            Ok(list) => list
                .into_iter()
                .filter_map(|v| v.get("name").and_then(Value::as_str).map(|n| (n.to_string(), v.clone())))
                .collect(),
            Err(e) => {
                for (owner, key, _, _) in &wanted {
                    self.key_state(*owner, key, ItemState::Failed, format!("could not read the firewall rules: {}", short(&e)));
                }
                return;
            }
        };
        // (owner, key, name, drift, outbound block, spec)
        let mut changes: Vec<(i64, String, String, bool, bool, Value)> = Vec::new();
        let mut online: Option<bool> = None;
        for (owner, key, name, rule) in &wanted {
            if blocks_agent(rule, inputs) {
                self.key_state(*owner, key, ItemState::Failed, "this rule would block the agent's connection to the server".into());
                self.held.insert((*owner, key.clone()));
                continue;
            }
            let fields = fw_fields(rule);
            let object = Object::FirewallRule { name: name.clone() };
            let rec = self.record(&object);
            if current.get(name).is_some_and(|c| fields_hold(c, &fields)) {
                if rec.as_ref().is_none_or(|r| !r.confirmed || r.owner != *owner) {
                    self.put_record(ObjectRecord {
                        owner: *owner,
                        key: key.clone(),
                        object,
                        existed: false,
                        prior: None,
                        written: fields,
                        confirmed: true,
                        secret_version: 0,
                    });
                }
                self.key_state(*owner, key, ItemState::Applied, String::new());
                continue;
            }
            let outbound_block = rule.direction == "out" && rule.action == "block";
            // An outbound block rule is added only while the agent reaches the server, so that it can tell
            // afterwards whether the rule cut it off.
            if outbound_block && !*online.get_or_insert_with(|| self.secrets.reaches_server(FIREWALL_BASELINE)) {
                self.key_state(*owner, key, ItemState::WaitingNetwork, "added once the agent reaches the server".into());
                self.held.insert((*owner, key.clone()));
                continue;
            }
            let drift = rec.as_ref().is_some_and(|r| r.confirmed && r.written == fields);
            let mut spec = fields.clone();
            spec["name"] = json!(name);
            spec["display"] = json!(rule.name);
            spec["description"] = json!(format!("IT-Kajigger configuration part {owner}"));
            self.put_record(ObjectRecord {
                owner: *owner,
                key: key.clone(),
                object,
                existed: false,
                prior: None,
                written: fields,
                confirmed: false,
                secret_version: 0,
            });
            changes.push((*owner, key.clone(), name.clone(), drift, outbound_block, spec));
        }
        let remove: Vec<String> = stale
            .iter()
            .filter_map(|r| match &r.object {
                Object::FirewallRule { name } if name.starts_with(FIREWALL_RULE_PREFIX) => Some(name.clone()),
                _ => None,
            })
            .collect();
        if changes.is_empty() && remove.is_empty() {
            let _ = self.save();
            self.firewall_merge_warnings(&wanted);
            return;
        }
        // Block rules are marked unverified before they are added: a pass that stops before the check removes them
        // at the next start.
        let mut checking: BTreeMap<String, (i64, String, i64)> = BTreeMap::new();
        for (owner, key, name, _, block, _) in &changes {
            if *block {
                checking.insert(name.clone(), (*owner, key.clone(), revisions.get(name).copied().unwrap_or(0)));
            }
        }
        self.ledger.firewall_unverified.extend(checking.clone());
        if let Err(e) = self.save() {
            for (owner, key, name, ..) in &changes {
                self.ledger.firewall_unverified.remove(name);
                self.key_state(*owner, key, ItemState::Failed, format!("the change could not be recorded: {}", short(&e)));
            }
            return;
        }
        let set: Vec<Value> = changes.iter().map(|c| c.5.clone()).collect();
        let errors: BTreeMap<String, String> = match self.sys.firewall_apply(&set, &remove) {
            Ok(list) => list.into_iter().collect(),
            Err(e) => {
                let why = format!("could not change the firewall rules: {}", short(&e));
                changes.iter().map(|c| (c.2.clone(), why.clone())).chain(remove.iter().map(|n| (n.clone(), why.clone()))).collect()
            }
        };
        for r in &stale {
            if let Object::FirewallRule { name } = &r.object {
                match errors.get(name) {
                    None => self.drop_record(&r.object),
                    Some(e) => self.key_state(r.owner, &r.key, ItemState::Removing, e.clone()),
                }
            }
        }
        for (owner, key, name, drift, _, _) in &changes {
            if let Some(e) = errors.get(name) {
                // Not added: nothing to check.
                checking.remove(name);
                self.ledger.firewall_unverified.remove(name);
                self.key_state(*owner, key, ItemState::Failed, e.clone());
                continue;
            }
            if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == (Object::FirewallRule { name: name.clone() })) {
                r.confirmed = true;
            }
            if *drift {
                self.drifted(*owner, key, "", items);
            }
            self.key_state(*owner, key, ItemState::Applied, String::new());
        }
        let _ = self.save();
        // The agent's own connection must survive new outbound block rules: a fresh connection to the server.
        if !checking.is_empty() {
            if self.secrets.reaches_server(FIREWALL_VERIFY) {
                for name in checking.keys() {
                    self.ledger.firewall_unverified.remove(name);
                }
                let _ = self.save();
            } else {
                self.roll_back_rules(checking, LOST_CONNECTION);
            }
        }
        self.firewall_merge_warnings(&wanted);
    }

    /// Removes outbound block rules again and keeps them out until their part changes. A rule that cannot be
    /// removed keeps its record and stays unverified, so the next pass tries again.
    fn roll_back_rules(&mut self, rules: BTreeMap<String, (i64, String, i64)>, why: &str) {
        let names: Vec<String> = rules.keys().cloned().collect();
        let errors: BTreeMap<String, String> = match self.sys.firewall_apply(&[], &names) {
            Ok(list) => list.into_iter().collect(),
            Err(e) => names.iter().map(|n| (n.clone(), short(&e))).collect(),
        };
        for (name, (owner, key, revision)) in rules {
            let detail = match errors.get(&name) {
                None => {
                    self.ledger.firewall_unverified.remove(&name);
                    self.ledger.firewall_watch.cut_off.remove(&name);
                    self.ledger.firewall_rolled_back.insert(name.clone(), (revision, why.to_string()));
                    self.drop_record(&Object::FirewallRule { name });
                    why.to_string()
                }
                Some(e) => format!("{why}, but it could not be removed: {e}"),
            };
            self.status(owner).keys.insert(key.clone(), (ItemState::Failed, detail));
            self.held.insert((owner, key));
        }
        let _ = self.save();
    }

    fn firewall_merge_warnings(&mut self, wanted: &[(i64, String, String, &FirewallRule)]) {
        let owners: BTreeSet<i64> = wanted.iter().map(|(o, ..)| *o).collect();
        for profile in ["Domain", "Private", "Public"] {
            let path = format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profile}Profile");
            if matches!(self.reg.get(&Hive::Machine, &path, "AllowLocalPolicyMerge"), Ok(Some(RegData::Dword(0)))) {
                for o in &owners {
                    self.warn(
                        *o,
                        format!("Group Policy makes the firewall ignore local rules on the {profile} profile; these rules do not apply there"),
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------------------- Remote Desktop rules (16.30)

    pub(super) fn rdp_firewall(&mut self, items: &[ConfigItem]) {
        let want = items.iter().find_map(|i| match &i.body {
            Ok(ConfigBody::RemoteDesktop(r)) if !i.skips("rdp:firewall") => r.firewall.map(|on| (i.id, on)),
            _ => None,
        });
        let home = super::super::desires3::home(&self.sys.edition());
        let records: Vec<ObjectRecord> = self
            .ledger
            .objects
            .iter()
            .filter(|r| matches!(r.object, Object::FirewallState { .. }))
            .cloned()
            .collect();
        let Some((owner, on)) = want.filter(|_| !home) else {
            if let Some((owner, _)) = want {
                self.key_state(owner, "rdp:firewall", ItemState::NotApplicable, "Windows Home cannot accept Remote Desktop connections".into());
            }
            // Each rule back to the state it had, while it still has the agent's.
            let back: Vec<(String, bool)> = records
                .iter()
                .filter(|r| !self.frozen.contains(&r.owner))
                .filter_map(|r| match (&r.object, r.prior.as_ref().and_then(Value::as_bool)) {
                    (Object::FirewallState { name }, Some(p)) => Some((name.clone(), p)),
                    _ => None,
                })
                .collect();
            if back.is_empty() {
                return;
            }
            let now: BTreeMap<String, bool> = self
                .sys
                .firewall_rules(RDP_RULE_GROUP)
                .unwrap_or_default()
                .iter()
                .filter_map(|v| Some((v.get("name")?.as_str()?.to_string(), v.get("enabled")?.as_bool()?)))
                .collect();
            let restore: Vec<(String, bool)> = back
                .into_iter()
                .filter(|(n, _)| {
                    let written = records.iter().find(|r| r.object == (Object::FirewallState { name: n.clone() })).and_then(|r| r.written.as_bool());
                    now.get(n).copied() == written
                })
                .collect();
            match self.sys.firewall_enable(&restore) {
                Ok(()) => self.ledger.objects.retain(|r| !matches!(r.object, Object::FirewallState { .. }) || self.frozen.contains(&r.owner)),
                Err(e) => {
                    for r in &records {
                        self.key_state(r.owner, &r.key, ItemState::Removing, format!("could not undo: {}", short(&e)));
                    }
                }
            }
            let _ = self.save();
            return;
        };
        let rules = match self.sys.firewall_rules(RDP_RULE_GROUP) {
            Ok(r) => r,
            Err(e) => {
                self.key_state(owner, "rdp:firewall", ItemState::Failed, format!("could not read the Remote Desktop rules: {}", short(&e)));
                return;
            }
        };
        let mut change = Vec::new();
        let mut drift = false;
        for v in &rules {
            let (Some(name), Some(enabled)) = (v.get("name").and_then(Value::as_str), v.get("enabled").and_then(Value::as_bool)) else {
                continue;
            };
            let object = Object::FirewallState { name: name.to_string() };
            let rec = self.record(&object);
            if rec.is_none() {
                self.ledger.objects.push(ObjectRecord {
                    owner,
                    key: "rdp:firewall".into(),
                    object,
                    existed: true,
                    prior: Some(json!(enabled)),
                    written: json!(on),
                    confirmed: false,
                    secret_version: 0,
                });
            } else if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object) {
                drift |= r.confirmed && r.written == json!(on) && enabled != on;
                r.owner = owner;
                r.written = json!(on);
            }
            if enabled != on {
                change.push((name.to_string(), on));
            }
        }
        if let Err(e) = self.save() {
            self.key_state(owner, "rdp:firewall", ItemState::Failed, format!("the change could not be recorded: {}", short(&e)));
            return;
        }
        if !change.is_empty() {
            if let Err(e) = self.sys.firewall_enable(&change) {
                self.key_state(owner, "rdp:firewall", ItemState::Failed, format!("could not change the Remote Desktop rules: {}", short(&e)));
                return;
            }
        }
        for r in self.ledger.objects.iter_mut().filter(|r| matches!(r.object, Object::FirewallState { .. })) {
            r.confirmed = true;
        }
        let _ = self.save();
        if drift {
            self.drifted(owner, "rdp:firewall", "", items);
        }
        self.key_state(owner, "rdp:firewall", ItemState::Applied, String::new());
    }

    // ---------------------------------------------------------------------------------------------- printers (16.24)

    pub(super) fn printers(&mut self, items: &[ConfigItem]) {
        let mut shared: Vec<(i64, String, String)> = Vec::new();
        let mut tcp: Vec<(i64, String, TcpPrinter)> = Vec::new();
        for item in items {
            let Ok(ConfigBody::Printers(p)) = &item.body else { continue };
            for path in &p.shared {
                let key = format!("printer:{}", path.to_lowercase());
                if !item.skips(&key) && !shared.iter().any(|(_, k, _)| *k == key) && !tcp.iter().any(|(_, k, _)| *k == key) {
                    shared.push((item.id, key, path.clone()));
                }
            }
            for t in &p.tcpip {
                let key = format!("printer:{}", t.name.to_lowercase());
                if !item.skips(&key) && !shared.iter().any(|(_, k, _)| *k == key) && !tcp.iter().any(|(_, k, _)| *k == key) {
                    tcp.push((item.id, key, t.clone()));
                }
            }
        }
        let objects: Vec<Object> = shared
            .iter()
            .map(|(_, _, p)| Object::SharedPrinter { path: p.to_lowercase() })
            .chain(tcp.iter().map(|(_, _, t)| Object::TcpPrinter { name: t.name.to_lowercase(), port: t.port_name() }))
            .collect();
        let kind = |o: &Object| matches!(o, Object::SharedPrinter { .. } | Object::TcpPrinter { .. });
        let stale = self.stale(kind, &objects);
        if objects.is_empty() && stale.is_empty() {
            return;
        }
        if !self.sys.spooler_running() {
            for (owner, key, _) in shared.iter().map(|(o, k, p)| (o, k, p.clone())).chain(tcp.iter().map(|(o, k, t)| (o, k, t.name.clone()))) {
                self.key_state(*owner, key, ItemState::NotApplicable, "the Print Spooler service is not running".into());
                self.held.insert((*owner, key.clone()));
            }
            for r in stale {
                self.held.insert((r.owner, r.key.clone()));
                self.key_state(r.owner, &r.key, ItemState::Removing, "the Print Spooler service is not running".into());
            }
            return;
        }
        self.undo_objects(stale, "", &|sys, r| match &r.object {
            Object::SharedPrinter { path } => sys.shared_printer_remove(path).map(|_| true),
            Object::TcpPrinter { name, port } => sys.tcp_printer_remove(name, port).map(|_| true),
            _ => Ok(true),
        });
        let connections: Vec<String> = match self.sys.shared_printers() {
            Ok(c) => c,
            Err(e) => {
                for (owner, key, _) in &shared {
                    self.key_state(*owner, key, ItemState::Failed, format!("could not read the printer connections: {}", short(&e)));
                }
                Vec::new()
            }
        };
        for (owner, key, path) in &shared {
            let present = connections.iter().any(|c| c.eq_ignore_ascii_case(path));
            let mut warning = None;
            let p = path.clone();
            let (state, detail) = self.ensure_present(
                *owner,
                key,
                Object::SharedPrinter { path: path.to_lowercase() },
                present,
                &mut |sys| {
                    warning = sys.shared_printer_add(&p)?;
                    Ok(())
                },
                items,
            );
            if let Some(w) = warning {
                self.warn(*owner, w);
            }
            self.key_state(*owner, key, state, detail);
        }
        for (owner, key, t) in &tcp {
            let (state, detail) = self.tcp_printer(*owner, key, t, items);
            self.key_state(*owner, key, state, detail);
        }
    }

    fn tcp_printer(&mut self, owner: i64, key: &str, t: &TcpPrinter, items: &[ConfigItem]) -> (ItemState, String) {
        let fields = printer_fields(t);
        let object = Object::TcpPrinter { name: t.name.to_lowercase(), port: t.port_name() };
        let rec = self.record(&object);
        let current = match self.sys.tcp_printer_read(&t.name) {
            Ok(c) => c,
            Err(e) => return (ItemState::Failed, format!("could not read the printer: {}", short(&e))),
        };
        let drift = match (&current, &rec) {
            (Some(c), None) => {
                let same = c.get("address").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case(&t.address))
                    && c.get("port_number").and_then(Value::as_u64) == Some(u64::from(t.port));
                if !same {
                    return (ItemState::Failed, format!("a printer named {} already exists here", t.name));
                }
                self.ledger.objects.push(ObjectRecord {
                    owner,
                    key: key.into(),
                    object,
                    existed: true,
                    prior: None,
                    written: fields,
                    confirmed: false,
                    secret_version: 0,
                });
                let _ = self.save();
                // Now taken: kept to the part's settings below.
                return self.tcp_printer(owner, key, t, items);
            }
            (Some(c), Some(r)) if r.existed => {
                // Taken as it was (never removed), but kept to the part's driver, location, and comment, on its own
                // port.
                let core = json!({ "name": fields["name"], "driver": fields["driver"], "location": fields["location"],
                                   "comment": fields["comment"] });
                if fields_hold(c, &core) {
                    if !r.confirmed || r.owner != owner {
                        let mut r = r.clone();
                        r.confirmed = true;
                        r.owner = owner;
                        self.put_record(r);
                        let _ = self.save();
                    }
                    return (ItemState::Applied, String::new());
                }
                let mut spec = fields.clone();
                if let Some(port) = c.get("port").filter(|p| p.as_str().is_some_and(|p| !p.is_empty())) {
                    spec["port"] = port.clone();
                }
                let drift = r.confirmed;
                if let Err(e) = self.sys.tcp_printer_write(&spec) {
                    return (ItemState::Failed, format!("could not change the printer: {}", short(&e)));
                }
                if drift {
                    self.drifted(owner, key, "", items);
                }
                return (ItemState::Applied, String::new());
            }
            (Some(c), Some(r)) if fields_hold(c, &fields) => {
                if !r.confirmed || r.owner != owner {
                    let mut r = r.clone();
                    r.confirmed = true;
                    r.owner = owner;
                    self.put_record(r);
                    let _ = self.save();
                }
                return (ItemState::Applied, String::new());
            }
            (_, r) => r.as_ref().is_some_and(|r| r.confirmed),
        };
        self.put_record(ObjectRecord {
            owner,
            key: key.into(),
            object: object.clone(),
            existed: false,
            prior: None,
            written: fields.clone(),
            confirmed: false,
            secret_version: 0,
        });
        if let Err(e) = self.save() {
            return (ItemState::Failed, format!("the change could not be recorded on the device: {}", short(&e)));
        }
        match self.sys.tcp_printer_write(&fields) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                self.drop_record(&object);
                let _ = self.save();
                return (ItemState::NotApplicable, "this Windows cannot add IPP printers by address".into());
            }
            Err(e) => return (ItemState::Failed, format!("could not add the printer: {}", short(&e))),
        }
        if let Some(r) = self.ledger.objects.iter_mut().find(|r| r.object == object) {
            r.confirmed = true;
        }
        let _ = self.save();
        if drift {
            self.drifted(owner, key, "", items);
        }
        (ItemState::Applied, String::new())
    }

    /// The default printer per user (16.24): `applied` once the tray set it at this revision, else
    /// `waiting_sign_in`; signed-in users' trays are asked after the pass. Never `failed`.
    pub(super) fn printer_users(&mut self, items: &[ConfigItem], inputs: &Inputs) {
        for r in inputs.tray_results.iter().filter(|r| r.key == DEFAULT_PRINTER_KEY) {
            match &r.error {
                None => {
                    let entry = self.ledger.default_printers.entry(r.item_id).or_insert((r.revision, BTreeSet::new()));
                    if entry.0 != r.revision {
                        *entry = (r.revision, BTreeSet::new());
                    }
                    entry.1.insert(r.sid.clone());
                }
                Some(e) => {
                    if items.iter().any(|i| i.id == r.item_id) {
                        self.warn(r.item_id, format!("the default printer could not be set for {}: {e}", r.account));
                    }
                }
            }
        }
        let wanted: BTreeSet<i64> = items
            .iter()
            .filter(|i| matches!(&i.body, Ok(ConfigBody::Printers(p)) if p.default_printer.is_some()))
            .map(|i| i.id)
            .collect();
        self.ledger.default_printers.retain(|id, _| wanted.contains(id));
        if wanted.is_empty() {
            return;
        }
        let profiles = self.sys.profiles().unwrap_or_default();
        let signed_in = self.sys.signed_in();
        for item in items {
            let Ok(ConfigBody::Printers(p)) = &item.body else { continue };
            let Some((printer, skip_admins)) = &p.default_printer else { continue };
            if item.skips(DEFAULT_PRINTER_KEY) || self.held.contains(&(item.id, printer_key(printer))) {
                continue;
            }
            let done = self
                .ledger
                .default_printers
                .get(&item.id)
                .filter(|(rev, _)| *rev == item.revision)
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
            let name = default_printer_name(p, printer);
            for profile in profiles.iter().filter(|p| !is_jit_account(&p.account)) {
                if *skip_admins && self.sys.is_admin(&profile.sid) {
                    continue;
                }
                let state = if done.contains(&profile.sid) {
                    ItemState::Applied
                } else {
                    if signed_in.iter().any(|(_, s)| *s == profile.sid) {
                        self.outcome.tray.push(TrayAsk::DefaultPrinter {
                            sid: profile.sid.clone(),
                            account: profile.account.clone(),
                            item_id: item.id,
                            revision: item.revision,
                            printer: name.clone(),
                        });
                    }
                    ItemState::WaitingSignIn
                };
                let users = &mut self.status(item.id).users;
                let slot = users.entry(profile.sid.clone()).or_insert((profile.account.clone(), state, String::new()));
                if state < slot.1 {
                    slot.1 = state;
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------- device name (16.20)

    /// Returns whether a new name waits for the restart (the join then uses it, 16.19).
    pub(super) fn device_name(&mut self, items: &[ConfigItem]) -> bool {
        let Some((item, d)) = items.iter().find_map(|i| match &i.body {
            Ok(ConfigBody::DeviceName(d)) if !i.skips(DEVICE_NAME_KEY) => Some((i, d)),
            _ => None,
        }) else {
            if self.ledger.device_name.as_ref().is_some_and(|r| !self.frozen.contains(&r.owner)) {
                self.ledger.device_name = None;
                let _ = self.save();
            }
            return false;
        };
        let id = item.id;
        let (state, detail, reason) = self.device_name_one(item, d, items);
        self.key_state(id, DEVICE_NAME_KEY, state, detail);
        if let Some(r) = reason {
            self.status(id).reasons.insert(DEVICE_NAME_KEY.into(), r);
        }
        matches!(self.sys.computer_names(), Ok((a, p)) if !a.eq_ignore_ascii_case(&p))
    }

    fn device_name_one(
        &mut self,
        item: &ConfigItem,
        d: &kajigger_common::configs::DeviceNameSettings,
        items: &[ConfigItem],
    ) -> (ItemState, String, Option<(String, Option<i64>)>) {
        if self.sys.domain_controller() {
            return (ItemState::NotApplicable, "a domain controller is never renamed here".into(), None);
        }
        // One that could not be worked out is tried again at every check: the client may have an abbreviation by now, or
        // the device an asset tag. `{random4}` stays what it was.
        let known = self.ledger.device_name.clone().filter(|r| r.owner == item.id && r.revision == item.revision);
        if known.as_ref().is_none_or(|r| !r.error.is_empty()) {
            let random4 = known.as_ref().map(|r| r.random4.clone()).filter(|r| r.len() == 4).unwrap_or_else(|| {
                use ring::rand::SecureRandom;
                const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ23456789";
                let mut out = String::new();
                let mut b = [0u8; 16];
                while out.len() < 4 {
                    if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
                        break;
                    }
                    for x in b.iter().filter(|x| (**x as usize) < (256 / SET.len()) * SET.len()) {
                        if out.len() < 4 {
                            out.push(SET[*x as usize % SET.len()] as char);
                        }
                    }
                }
                out
            });
            let (serial, asset) = self.sys.name_inputs().unwrap_or_default();
            let inputs = kajigger_common::configs::NameInputs { serial, asset, random4: random4.clone() };
            let (name, error) = match d.expand(&inputs) {
                Ok(n) => (n, String::new()),
                Err(e) => (String::new(), e),
            };
            let rec = NameRecord { owner: item.id, revision: item.revision, name, error, random4, ..Default::default() };
            if known.as_ref() != Some(&rec) {
                self.ledger.device_name = Some(rec);
                let _ = self.save();
            }
        }
        let rec = self.ledger.device_name.clone().expect("just set");
        if !rec.error.is_empty() {
            return (ItemState::Failed, rec.error, None);
        }
        let (active, pending) = match self.sys.computer_names() {
            Ok(n) => n,
            Err(e) => return (ItemState::Failed, format!("could not read the device's name: {}", short(&e)), None),
        };
        let waiting = |p: &Pass<'_>| p.waits_for_restart(rec.set_boot);
        if rec.done {
            return if active.eq_ignore_ascii_case(&rec.name) || !waiting(self) {
                (ItemState::Applied, String::new(), None)
            } else {
                (ItemState::WaitingRestart, format!("the device is named {} at the next restart", rec.name), None)
            };
        }
        let boot = self.sys.boot_id();
        let finish = |p: &mut Pass<'_>, restart: bool| {
            if let Some(r) = p.ledger.device_name.as_mut() {
                r.done = true;
                r.backoff = None;
                if restart {
                    r.set_boot = Some(boot);
                }
            }
            let _ = p.save();
        };
        if active.eq_ignore_ascii_case(&rec.name) {
            finish(self, false);
            return (ItemState::Applied, String::new(), None);
        }
        if pending.eq_ignore_ascii_case(&rec.name) {
            finish(self, true);
            return (ItemState::WaitingRestart, format!("the device is named {} at the next restart", rec.name), None);
        }
        // A new password for the join account (the bundle's domain join part) is tried at once.
        let join_secret = items.iter().find_map(|i| match &i.body {
            Ok(ConfigBody::DomainJoin(_)) if i.configuration_id == item.configuration_id => Some(i.secret_version),
            _ => None,
        });
        let mut rec = rec;
        if let Some(v) = join_secret.filter(|v| *v != rec.join_secret) {
            rec.join_secret = v;
            rec.backoff = None;
            if let Some(r) = self.ledger.device_name.as_mut() {
                r.join_secret = v;
                r.backoff = None;
            }
            let _ = self.save();
        }
        if let Some(b) = rec.backoff.as_ref().filter(|b| b.next_at > self.now) {
            return (ItemState::Failed, retry_text(b, rec.credentials_refused), None);
        }
        let info = self.sys.domain_info();
        if let Some(domain) = info.dns.clone() {
            let join = items.iter().find_map(|i| match &i.body {
                Ok(ConfigBody::DomainJoin(j))
                    if i.configuration_id == item.configuration_id && j.domain.eq_ignore_ascii_case(&domain) =>
                {
                    Some((i, j))
                }
                _ => None,
            });
            let Some((ji, j)) = join else {
                return (
                    ItemState::NotApplicable,
                    format!("this device is joined to {domain}; renaming it needs a domain join part for {domain} in this bundle"),
                    None,
                );
            };
            let password = match self.secrets.fetch_named(ji.id, ji.secret_version, "password") {
                Ok(p) => p,
                Err(SecretError::Unavailable) => {
                    return (ItemState::WaitingSecret, "waiting for the join account's password from the server".into(), None)
                }
                Err(SecretError::Refused(e)) => {
                    return (ItemState::Failed, clean_text(&format!("the server sent no password: {e}"), 300, false), None)
                }
            };
            let result = self.sys.rename_in_domain(&rec.name, &j.username, &password);
            drop(password);
            return match result {
                Ok(()) => {
                    finish(self, true);
                    (ItemState::WaitingRestart, format!("the device is named {} at the next restart", rec.name), None)
                }
                Err(e) => {
                    let now = self.now;
                    let b = next_backoff(rec.backoff.as_ref(), JOIN_BACKOFF_FIRST, JOIN_BACKOFF_MAX, now, format!("the domain refused the rename: {e}"));
                    let refused = e.credentials_refused();
                    if let Some(r) = self.ledger.device_name.as_mut() {
                        r.backoff = Some(b.clone());
                        r.credentials_refused = refused;
                    }
                    let _ = self.save();
                    let reason = refused.then(|| ("credentials_refused".to_string(), Some(ji.secret_version)));
                    (ItemState::Failed, retry_text(&b, refused), reason)
                }
            };
        }
        match self.sys.set_computer_name(&rec.name) {
            Ok(()) => {
                finish(self, true);
                (ItemState::WaitingRestart, format!("the device is named {} at the next restart", rec.name), None)
            }
            Err(e) => (ItemState::Failed, format!("Windows did not take the name {}: {}", rec.name, short(&e)), None),
        }
    }

    // ------------------------------------------------------------------------------------------- domain join (16.19)

    pub(super) fn domain_join(&mut self, items: &[ConfigItem], inputs: &Inputs, new_name: bool) {
        let Some((item, j)) = items.iter().find_map(|i| match &i.body {
            Ok(ConfigBody::DomainJoin(j)) if !i.skips(DOMAIN_JOIN_KEY) => Some((i, j)),
            _ => None,
        }) else {
            if self.ledger.join.as_ref().is_some_and(|r| !self.frozen.contains(&r.owner)) {
                // A goal state: the device stays joined; only the record goes.
                self.ledger.join = None;
                let _ = self.save();
            }
            return;
        };
        let (state, detail) = self.join_one(item, j, inputs, new_name);
        let refused = self
            .ledger
            .join
            .as_ref()
            .filter(|r| r.credentials_refused && state == ItemState::Failed)
            .map(|r| r.attempt_of.1);
        self.key_state(item.id, DOMAIN_JOIN_KEY, state, detail);
        if let Some(version) = refused {
            self.status(item.id).reasons.insert(DOMAIN_JOIN_KEY.into(), ("credentials_refused".into(), Some(version)));
        }
    }

    fn join_one(
        &mut self,
        item: &ConfigItem,
        j: &kajigger_common::configs::DomainJoinSettings,
        inputs: &Inputs,
        new_name: bool,
    ) -> (ItemState, String) {
        if self.sys.domain_controller() {
            return (ItemState::NotApplicable, "this device is a domain controller".into());
        }
        if super::super::desires3::home(&self.sys.edition()) {
            return (ItemState::NotApplicable, "Windows Home cannot join a domain".into());
        }
        let info = self.sys.domain_info();
        if let Some(dns) = &info.dns {
            if !joined_to(&info, j) {
                return (ItemState::NotApplicable, format!("joined to {dns}; left as is"));
            }
            let joined_boot = self.ledger.join.as_ref().filter(|r| r.owner == item.id).and_then(|r| r.joined_boot);
            return if self.waits_for_restart(joined_boot) {
                (ItemState::WaitingRestart, format!("joined to {}; Windows finishes it at the next restart", j.domain))
            } else {
                if let Some(r) = self.ledger.join.as_mut() {
                    r.joined_boot = None;
                    r.backoff = None;
                    r.credentials_refused = false;
                }
                (ItemState::Applied, String::new())
            };
        }
        if info.entra {
            return (ItemState::NotApplicable, "this device is joined to Entra ID; left as is".into());
        }
        let mut rec = self.ledger.join.clone().filter(|r| r.owner == item.id && r.domain == j.domain).unwrap_or(JoinRecord {
            owner: item.id,
            domain: j.domain.clone(),
            ..Default::default()
        });
        if rec.attempt_of != (item.revision, item.secret_version) {
            rec.backoff = None;
            rec.credentials_refused = false;
            rec.attempt_of = (item.revision, item.secret_version);
        }
        let retry_now = inputs.retry_scripts && self.now - rec.last_attempt >= 15 * 60;
        if let Some(b) = rec.backoff.as_ref().filter(|b| b.next_at > self.now && !retry_now) {
            let text = retry_text(b, rec.credentials_refused);
            self.ledger.join = Some(rec);
            return (ItemState::Failed, text);
        }
        if rec.no_dc_at > 0 && self.now - rec.no_dc_at < NO_DC_RETRY {
            let detail = rec.no_dc_detail.clone();
            self.ledger.join = Some(rec);
            return (ItemState::WaitingNetwork, detail);
        }
        let dc = match self.sys.find_dc(&j.domain, rec.no_dc_at > 0) {
            Ok(Some(dc)) => dc,
            Ok(None) => {
                let servers = self.sys.dns_servers();
                rec.no_dc_at = self.now;
                rec.no_dc_detail = format!(
                    "no domain controller for {} found through DNS; DNS servers in use: {}",
                    j.domain,
                    if servers.is_empty() { "none".to_string() } else { servers.join(", ") }
                );
                let detail = rec.no_dc_detail.clone();
                self.ledger.join = Some(rec);
                let _ = self.save();
                return (ItemState::WaitingNetwork, detail);
            }
            Err(e) => {
                self.ledger.join = Some(rec);
                return (ItemState::Failed, format!("could not look for a domain controller: {}", short(&e)));
            }
        };
        rec.no_dc_at = 0;
        let password = match self.secrets.fetch_named(item.id, item.secret_version, "password") {
            Ok(p) => p,
            Err(SecretError::Unavailable) => {
                self.ledger.join = Some(rec);
                return (ItemState::WaitingSecret, "waiting for the join account's password from the server".into());
            }
            Err(SecretError::Refused(e)) => {
                self.ledger.join = Some(rec);
                return (ItemState::Failed, clean_text(&format!("the server sent no password: {e}"), 300, false));
            }
        };
        rec.last_attempt = self.now;
        let name = self.sys.computer_names().map(|(a, p)| if new_name { p } else { a }).unwrap_or_default();
        let failed = |p: &mut Pass<'_>, mut rec: JoinRecord, e: super::super::sys::NetError, what: &str| {
            let refused = e.credentials_refused();
            rec.credentials_refused = refused;
            let b = next_backoff(rec.backoff.as_ref(), JOIN_BACKOFF_FIRST, JOIN_BACKOFF_MAX, p.now, format!("{what}: {e}"));
            rec.backoff = Some(b.clone());
            p.ledger.join = Some(rec);
            let _ = p.save();
            (ItemState::Failed, retry_text(&b, refused))
        };
        if !j.reuse_existing_account {
            match self.sys.computer_account_exists(&dc, &j.username, &password, &name) {
                Ok(false) => {}
                Ok(true) => {
                    drop(password);
                    self.ledger.join = Some(rec);
                    let _ = self.save();
                    return (
                        ItemState::Failed,
                        format!(
                            "a computer account named {name} already exists in {}; nothing was changed. Delete it, or allow reusing it",
                            j.domain
                        ),
                    );
                }
                Err(e) => {
                    drop(password);
                    return failed(self, rec, e, "the domain could not be checked for an account of this name");
                }
            }
        }
        let result = self.sys.join_domain(&j.domain, &dc, j.ou.as_deref(), &j.username, &password, new_name);
        drop(password);
        match result {
            Ok(()) => {
                rec.joined_boot = Some(self.sys.boot_id());
                rec.backoff = None;
                rec.credentials_refused = false;
                self.ledger.join = Some(rec);
                let _ = self.save();
                (ItemState::WaitingRestart, format!("joined to {}; Windows finishes it at the next restart", j.domain))
            }
            Err(e) if e.code == 2732 => failed(self, rec, e, "the domain refused to reuse the existing computer account"),
            Err(e) => failed(self, rec, e, "the domain refused the join"),
        }
    }

    // ---------------------------------------------------------------------------------------------- restart (16.18)

    pub(super) fn restart_decision(&mut self, items: &[ConfigItem]) {
        let boot = self.sys.boot_id();
        if self.ledger.restart.as_ref().is_some_and(|w| restarted_since(boot, w.boot)) {
            self.ledger.restart = None;
        }
        let waiting: Vec<(&ConfigItem, &kajigger_common::configs::Restart)> = items
            .iter()
            .filter_map(|i| match &i.body {
                Ok(ConfigBody::DomainJoin(j)) => Some((i, &j.restart, DOMAIN_JOIN_KEY)),
                Ok(ConfigBody::DeviceName(d)) => Some((i, &d.restart, DEVICE_NAME_KEY)),
                _ => None,
            })
            .filter(|(i, _, key)| {
                self.status.get(&i.id).and_then(|s| s.keys.get(*key)).is_some_and(|(s, _)| *s == ItemState::WaitingRestart)
            })
            .map(|(i, r, _)| (i, r))
            .collect();
        let decider = waiting.iter().find(|(_, r)| r.mode != RestartMode::None);
        let Some((_, r)) = decider else {
            if self.ledger.restart.take().is_some() {
                let _ = self.save();
            }
            return;
        };
        let ids: Vec<i64> = waiting.iter().map(|(i, _)| i.id).collect();
        let now = self.now;
        let w = self.ledger.restart.get_or_insert_with(|| RestartWait {
            boot,
            mode: r.mode,
            time: r.time,
            message: r.message.clone(),
            item_ids: ids.clone(),
            since: now,
            started_at: None,
        });
        w.mode = r.mode;
        w.time = r.time;
        w.message = r.message.clone();
        w.item_ids = ids;
        let _ = self.save();
    }
}

/// Whether Windows' own local administrator password management handles this account (16.21).
pub(super) fn laps_manages(reg: &Checked<'_>, account: &str, builtin: bool) -> bool {
    let m = Hive::Machine;
    for key in [r"SOFTWARE\Microsoft\Policies\LAPS", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"] {
        let on = matches!(reg.get(&m, key, "BackupDirectory"), Ok(Some(RegData::Dword(d))) if d != 0);
        if !on {
            continue;
        }
        match reg.get(&m, key, "AdministratorAccountName") {
            Ok(Some(RegData::Sz(n))) if !n.is_empty() => {
                if n.eq_ignore_ascii_case(account) {
                    return true;
                }
            }
            _ if builtin => return true,
            _ => {}
        }
    }
    matches!(
        reg.get(&m, r"SOFTWARE\Policies\Microsoft Services\AdmPwd", "AdmPwdEnabled"),
        Ok(Some(RegData::Dword(1)))
    )
}

/// Why a member must stay in a group (16.22), whoever asks to remove it: a part, or the undo of one.
pub(super) fn removal_refused(
    sys: &dyn System,
    group: &str,
    member: &str,
    current: &[String],
    protected: &BTreeSet<String>,
) -> Option<String> {
    let account = sys.account_of(member).unwrap_or_default();
    if member.starts_with("S-1-5-21-") && member.ends_with("-500") {
        Some("the built-in Administrator is never removed here".to_string())
    } else if is_jit_account(&account) {
        Some("the JIT module's temporary accounts are never removed here".into())
    } else if protected.contains(member) {
        Some("this account's password is managed by an admin_password part".into())
    } else if group == USERS && (member == "S-1-5-4" || member == "S-1-5-11") {
        Some("sign-in depends on this member of Users".into())
    } else if group == ADMINISTRATORS {
        let others = current.iter().filter(|s| s.as_str() != member).any(|s| {
            let name = sys.account_of(s).unwrap_or_default();
            !is_jit_account(&name) && sys.local_enabled(s) != Some(false)
        });
        (!others).then(|| "removing it would leave no enabled local administrator".to_string())
    } else {
        None
    }
}

/// A printer as the user's printer list names it: a shared printer by its path, a TCP/IP printer by its name.
pub(super) fn default_printer_name(p: &PrintersSettings, printer: &str) -> String {
    p.tcpip
        .iter()
        .find(|t| t.name.eq_ignore_ascii_case(printer))
        .map(|t| t.name.clone())
        .or_else(|| p.shared.iter().find(|s| s.eq_ignore_ascii_case(printer)).cloned())
        .unwrap_or_else(|| printer.to_string())
}

/// Whether the domain the device is joined to is the part's.
pub(super) fn joined_to(info: &DomainInfo, j: &DomainJoinSettings) -> bool {
    let Some(dns) = &info.dns else { return false };
    let netbios = j.username.split_once('\\').map(|(d, _)| d.to_lowercase());
    dns.eq_ignore_ascii_case(&j.domain)
        || info.netbios.as_ref().is_some_and(|n| netbios.as_ref() == Some(n) && dns.ends_with(&j.domain))
}

fn printer_key(printer: &str) -> String {
    format!("printer:{}", printer.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_meet_the_rules() {
        for len in [16, 24, 64] {
            let p = generate_password(len, "itkj-admin").unwrap();
            let s = p.expose();
            assert_eq!(s.len(), len);
            assert!(PASSWORD_GROUPS.iter().all(|g| s.chars().any(|c| g.contains(c))), "{len}");
            assert!(s.chars().all(|c| PASSWORD_GROUPS.iter().any(|g| g.contains(c))));
            assert!(!format!("{p:?}").contains(s), "Debug never shows it");
        }
    }

    #[test]
    fn restart_times() {
        // 02:00 local at UTC+1 is 01:00 UTC.
        let day = 1_800_000_000 - 1_800_000_000 % 86400;
        let at = day + 3600;
        assert!(restart_due((2, 0), at - 10, at + 60, 3600));
        assert!(!restart_due((2, 0), at - 10, at - 60, 3600), "not yet");
        assert!(!restart_due((2, 0), at + 10, at + 60, 3600), "the wait began after it");
        assert!(!restart_due((2, 0), at - 10, at + 1000, 3600), "missed: the next day");
        assert!(restart_due((2, 0), at - 10, at + 86400 + 60, 3600));
    }

    #[test]
    fn rule_names_and_the_agent_connection() {
        let n = rule_name(7, "App");
        assert!(n.starts_with("ITKJCfg-7-") && n.len() == "ITKJCfg-7-".len() + 16);
        assert_eq!(n, rule_name(7, "app"));
        let mut inputs = Inputs {
            server: vec!["203.0.113.5:443".parse().unwrap()],
            agent_exe: r"C:\Program Files\IT-Kajigger\itkj-agent.exe".into(),
            ..Default::default()
        };
        let rule = |remote_ports: &[&str], addrs: &[&str], protocol: &str| FirewallRule {
            name: "x".into(),
            direction: "out".into(),
            action: "block".into(),
            protocol: protocol.into(),
            local_ports: vec![],
            remote_ports: remote_ports.iter().map(|s| s.to_string()).collect(),
            remote_addresses: addrs.iter().map(|s| s.to_string()).collect(),
            program: None,
            profiles: vec!["public".into()],
            enabled: true,
        };
        assert!(blocks_agent(&rule(&[], &[], "any"), &inputs));
        assert!(blocks_agent(&rule(&["400-500"], &["internet"], "tcp"), &inputs));
        assert!(blocks_agent(&rule(&["443"], &["203.0.113.0/24"], "tcp"), &inputs));
        assert!(blocks_agent(&rule(&["443"], &["203.0.113.0/24"], "6"), &inputs), "protocol 6 is tcp");
        assert!(!blocks_agent(&rule(&["445"], &["internet"], "tcp"), &inputs));
        assert!(!blocks_agent(&rule(&[], &["10.0.0.0/8"], "tcp"), &inputs));
        assert!(!blocks_agent(&rule(&[], &[], "udp"), &inputs));
        assert!(!blocks_agent(&rule(&[], &[], "17"), &inputs));
        // ITKJ Remote's rendezvous server takes UDP as well.
        inputs.remote_udp = vec!["198.51.100.9:21116".parse().unwrap()];
        assert!(blocks_agent(&rule(&["21116"], &[], "17"), &inputs));
        // A program's rule is told apart from the agent's; without one, and without the server's address, refused.
        let mut other = rule(&[], &[], "tcp");
        other.program = Some(r"C:\Tools\game.exe".into());
        inputs.server.clear();
        assert!(!blocks_agent(&other, &inputs));
        assert!(blocks_agent(&rule(&["445"], &["10.1.2.3"], "tcp"), &inputs));
    }

    #[test]
    fn test_roots_verify() {
        let der = kajigger_common::configs::base64_decode(include_str!("../../../../common/testdata/certs/root.b64")).unwrap();
        assert!(verify_self_signed(&x509::inspect(&der).unwrap()).is_ok());
        let ec = kajigger_common::configs::base64_decode(include_str!("../../../../common/testdata/certs/ecroot.b64")).unwrap();
        assert!(verify_self_signed(&x509::inspect(&ec).unwrap()).is_ok());
        let inter = kajigger_common::configs::base64_decode(include_str!("../../../../common/testdata/certs/inter.b64")).unwrap();
        assert!(verify_self_signed(&x509::inspect(&inter).unwrap()).is_err(), "signed by the root, not itself");
    }
}
