//! Watches that outbound block rules leave the agent's connection alone (16.27).
//!
//! The check right after adding them finds a rule that blocks the connection or its name lookup. A rule can also cut the
//! agent off later: when a lease or a ticket runs out, or on another network. Nobody could undo that from the server, so
//! the agent does: after a while without the server it looks whether its own rules are the reason.
//!
//! A test turns rules off, which the ones that keep data in must not suffer for nothing. So only rules that could cut the
//! agent off are tested, each test makes the next one wait longer, and a rule is off no longer than its test takes.

use super::stage3::port_in;
use super::*;
use crate::configs::ledger::ObjectRecord;
use crate::configs::sys::{Object, Switched};

/// How many looks in a row without the server (one every 5 minutes) before the rules are put to the test: 30 minutes.
pub const WATCH_FIRST: u32 = 6;
/// The most looks between two tests: a day.
pub const WATCH_LONGEST: u32 = 288;

/// What the agent's way to the server depends on, besides the network.
pub struct Way<'a> {
    pub port: u16,
    pub agent_exe: &'a str,
}

/// What a look leaves to its caller.
#[derive(Debug, Default)]
pub struct Looked {
    /// A pass has rules to delete.
    pub pass_due: bool,
    /// The server can be reached now: a session that waits for its next try can connect at once.
    pub reached: bool,
    pub events: Vec<Ev>,
}

/// The first look after a start: rules that a test left off, because the agent stopped, go back on. No test.
pub fn restore_firewall(
    _permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: &mut dyn FnMut(&Ledger) -> io::Result<()>,
    clock: &dyn Fn() -> i64,
) -> Looked {
    let mut watch = Watch::new(sys, ledger, persist, clock);
    watch.restore();
    watch.looked
}

/// One look, every 5 minutes. `reaches` tells whether a new connection to the server works.
///
/// The test turns off the rules that could cut the agent off. When the server is still not reached, they are not the
/// reason and go back on. When it is, they go on again part by part. A part that cuts the connection, and does so again
/// when it is tried once more, stays off: the next pass deletes its rules and reports it.
///
/// The next test comes after twice the time without a connection, whatever this one found, until the rules change. Each
/// day with a connection halves that again. That never brings tests closer together, however someone changes networks: a
/// day is longer than all the time that halving can save.
#[allow(clippy::too_many_arguments)]
pub fn watch_firewall(
    _permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: &mut dyn FnMut(&Ledger) -> io::Result<()>,
    way: &Way<'_>,
    clock: &dyn Fn() -> i64,
    connected: bool,
    reaches: &mut dyn FnMut() -> bool,
) -> Looked {
    let mut watch = Watch::new(sys, ledger, persist, clock);
    let mut answered = false;
    let reaches = &mut || {
        answered = reaches();
        answered
    };
    watch.restore();
    if watch.count(way, connected) && sys.firewall_running() {
        if reaches() {
            // The way is open with the rules in place: the connection comes back by itself.
            watch.ledger.firewall_watch.missed = 0;
            let _ = watch.save();
        } else {
            watch.test(way, reaches);
        }
    }
    // Rules that cut the agent off were found with the server answering, and stay off.
    watch.looked.reached = answered || watch.looked.pass_due;
    watch.looked
}

/// Whether an outbound block rule, as the agent wrote it, could cut the agent off from its server or its name lookup. Not
/// by the rule's addresses: the server's and the name servers' can change. Rules that block DHCP are never added
/// ([`super::blocks_dhcp`]).
fn could_cut_off(rule: &Value, way: &Way<'_>) -> bool {
    let file = |path: &str| path.rsplit('\\').next().unwrap_or("").to_lowercase();
    let (program, agent) = (file(rule["program"].as_str().unwrap_or("")), file(way.agent_exe));
    // Windows looks names up in svchost.exe.
    let on_the_way = agent.is_empty() || ["", "svchost.exe", "system", agent.as_str()].contains(&program.as_str());
    let ports: Vec<&str> = rule["remote_ports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let hits = |list: &[u16]| ports.is_empty() || ports.iter().any(|p| list.iter().any(|port| port_in(p, *port)));
    on_the_way
        && match rule["protocol"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
            "any" | "icmpv6" | "58" => true,
            "tcp" | "6" => hits(&[way.port, 53]),
            "udp" | "17" => hits(&[53]),
            _ => false,
        }
}

/// The rules in the ledger that could cut the agent off, but not the ones a test already found.
fn candidates<'l>(ledger: &'l Ledger, way: &Way<'_>) -> Vec<(&'l ObjectRecord, &'l String)> {
    let mut out = Vec::new();
    for r in &ledger.objects {
        let Object::FirewallRule { name } = &r.object else {
            continue;
        };
        let w = &r.written;
        let blocks = w["direction"] == "Outbound" && w["action"] == "Block" && w["enabled"] == true;
        if blocks && !ledger.firewall_watch.cut_off.contains(name) && could_cut_off(w, way) {
            out.push((r, name));
        }
    }
    out
}

/// Tells whether these rules are still the ones a pause was set for; empty without any.
fn fingerprint(ledger: &Ledger, way: &Way<'_>) -> String {
    let mut rules: Vec<String> = candidates(ledger, way)
        .iter()
        .map(|(r, name)| format!("{name} {}", r.written))
        .collect();
    if rules.is_empty() {
        return String::new();
    }
    rules.sort();
    let d = ring::digest::digest(&ring::digest::SHA256, rules.join("\n").as_bytes());
    crate::library::hex(d.as_ref())[..16].to_string()
}

/// What turning a part's rules on and off showed.
#[derive(PartialEq, Eq)]
enum Verdict {
    CutsOff,
    Harmless,
    /// The server was not reached without the rules either.
    NoNetwork,
}

struct Watch<'a> {
    sys: &'a dyn System,
    ledger: &'a mut Ledger,
    persist: &'a mut dyn FnMut(&Ledger) -> io::Result<()>,
    clock: &'a dyn Fn() -> i64,
    looked: Looked,
}

impl<'a> Watch<'a> {
    fn new(
        sys: &'a dyn System,
        ledger: &'a mut Ledger,
        persist: &'a mut dyn FnMut(&Ledger) -> io::Result<()>,
        clock: &'a dyn Fn() -> i64,
    ) -> Watch<'a> {
        Watch {
            sys,
            ledger,
            persist,
            clock,
            looked: Looked::default(),
        }
    }

    fn save(&mut self) -> io::Result<()> {
        (self.persist)(self.ledger)
    }

    /// Counts this look. Returns whether a test is due.
    fn count(&mut self, way: &Way<'_>, connected: bool) -> bool {
        let print = fingerprint(self.ledger, way);
        let any = !print.is_empty();
        let w = &mut self.ledger.firewall_watch;
        let before = w.clone();
        if w.rules != print {
            (w.rules, w.missed, w.wait, w.connected) = (print, 0, 0, 0);
        }
        if connected || !any {
            w.missed = 0;
        } else {
            w.missed += 1;
        }
        if connected && w.wait != 0 {
            w.connected += 1;
            if w.connected >= WATCH_LONGEST {
                w.connected = 0;
                w.wait = if w.wait / 2 > WATCH_FIRST { w.wait / 2 } else { 0 };
            }
        }
        let due = w.missed >= w.wait.max(WATCH_FIRST);
        // A count that cannot be kept starts no test: the pause after it could not be kept either.
        let kept = *w == before || self.save().is_ok();
        due && kept
    }

    fn test(&mut self, way: &Way<'_>, reaches: &mut dyn FnMut() -> bool) {
        // The pause is recorded together with the rules that go off: an interrupted test is not started again at once.
        let w = &mut self.ledger.firewall_watch;
        w.missed = 0;
        w.wait = (w.wait.max(WATCH_FIRST) * 2).min(WATCH_LONGEST);
        let mut parts: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for (r, name) in candidates(self.ledger, way) {
            // In force: set by a pass, or its check was not finished.
            if r.confirmed || self.ledger.firewall_unverified.contains_key(name) {
                parts.entry(r.owner).or_default().push(name.clone());
            }
        }
        let started = (self.clock)();
        let all: Vec<String> = parts.values().flatten().cloned().collect();
        log::warn!(target: "configs", "no connection to the server for a while: looking whether outbound block rules of configurations are the reason ({} could be)", all.len());
        let off = self.turn_off(&all);
        for names in parts.values_mut() {
            names.retain(|n| off.contains(n));
        }
        parts.retain(|_, names| !names.is_empty());
        if parts.is_empty() {
            let _ = self.save();
            return;
        }
        let mut result = "not_the_reason";
        if reaches() {
            result = "unclear";
            for (owner, names) in &parts {
                match self.judge(names, reaches) {
                    Verdict::Harmless => {}
                    Verdict::NoNetwork => break,
                    Verdict::CutsOff => {
                        log::warn!(target: "configs", "the outbound block rules of configuration part {owner} cut the agent off from the server; they are removed");
                        self.condemn(*owner, names);
                        self.looked.pass_due = true;
                        result = "removed";
                    }
                }
            }
        }
        let left: Vec<String> = self.ledger.firewall_watch.testing.iter().cloned().collect();
        self.turn_on(&left);
        // Without the rules just found: the pause holds for the ones that stay.
        self.ledger.firewall_watch.rules = fingerprint(self.ledger, way);
        self.report(result, started, &parts);
        let _ = self.save();
    }

    /// Two rounds, each with the part's rules on and off: a server that only answers now and then condemns no rule.
    fn judge(&mut self, names: &[String], reaches: &mut dyn FnMut() -> bool) -> Verdict {
        for _ in 0..2 {
            if !self.turn_on(names) || reaches() {
                return Verdict::Harmless;
            }
            if self.turn_off(names).len() < names.len() || !reaches() {
                return Verdict::NoNetwork;
            }
        }
        Verdict::CutsOff
    }

    /// Rules that a test left off, or that did not go on again after one: tried at every look until they are on.
    fn restore(&mut self) {
        if self.ledger.firewall_watch.testing.is_empty() {
            return;
        }
        // A rule that is gone from the ledger or turned off there since then is left to the passes.
        let mut parts: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for r in &self.ledger.objects {
            if let Object::FirewallRule { name } = &r.object {
                if self.ledger.firewall_watch.testing.contains(name) && r.written["enabled"] == true {
                    parts.entry(r.owner).or_default().push(name.clone());
                }
            }
        }
        let names: Vec<String> = parts.values().flatten().cloned().collect();
        let since = self.ledger.firewall_watch.off_since.unwrap_or_else(self.clock);
        self.ledger.firewall_watch.testing.retain(|n| names.contains(n));
        if self.turn_on(&names) && !names.is_empty() {
            self.report("restored", since, &parts);
        }
        let _ = self.save();
    }

    fn confirm(&mut self, names: &[String], confirmed: bool) {
        for r in &mut self.ledger.objects {
            if matches!(&r.object, Object::FirewallRule { name } if names.contains(name)) {
                r.confirmed = confirmed;
            }
        }
    }

    /// Turns rules off and returns the ones that are off now, without those that do not exist. Recorded first: a pass sets
    /// a rule that is not confirmed again, and does not take it for one that somebody turned off.
    fn turn_off(&mut self, names: &[String]) -> Vec<String> {
        if names.is_empty() {
            return Vec::new();
        }
        let now = (self.clock)();
        self.confirm(names, false);
        let w = &mut self.ledger.firewall_watch;
        w.testing.extend(names.iter().cloned());
        w.off_since.get_or_insert(now);
        let mut off = Vec::new();
        if self.save().is_ok() {
            match self.switch(names, false) {
                Ok(s) => off.extend(names.iter().filter(|n| !s.missing.contains(n) && !s.failed(n)).cloned()),
                Err(e) => log::warn!(target: "configs", "firewall rules could not be turned off: {e}"),
            }
        }
        let others: Vec<String> = names.iter().filter(|n| !off.contains(n)).cloned().collect();
        self.turn_on(&others);
        off
    }

    /// Turns rules on again. One that does not go on is kept in `testing`, for the next look. Returns whether all are on; a
    /// rule that does not exist any more is for the next pass, which sets it again.
    fn turn_on(&mut self, names: &[String]) -> bool {
        let on: Vec<String> = match self.switch(names, true) {
            Ok(s) => names.iter().filter(|n| !s.failed(n)).cloned().collect(),
            Err(e) => {
                log::warn!(target: "configs", "firewall rules could not be turned on again: {e}");
                Vec::new()
            }
        };
        self.confirm(&on, true);
        let w = &mut self.ledger.firewall_watch;
        w.testing.retain(|n| !on.contains(n));
        if w.testing.is_empty() {
            w.off_since = None;
        }
        on.len() == names.len()
    }

    fn switch(&self, names: &[String], on: bool) -> io::Result<Switched> {
        if names.is_empty() {
            return Ok(Switched::default());
        }
        let list: Vec<(String, bool)> = names.iter().map(|n| (n.clone(), on)).collect();
        let done = self.sys.firewall_switch(&list)?;
        for (name, e) in &done.errors {
            log::warn!(target: "configs", "firewall rule {name} could not be turned {}: {e}", if on { "on" } else { "off" });
        }
        Ok(done)
    }

    /// Leaves a part's rules off, for the next pass to delete.
    fn condemn(&mut self, owner: i64, names: &[String]) {
        let revision = self.ledger.items.get(&owner).map_or(0, |m| m.revision);
        for r in &self.ledger.objects {
            if let Object::FirewallRule { name } = &r.object {
                if names.contains(name) {
                    self.ledger
                        .firewall_unverified
                        .insert(name.clone(), (owner, r.key.clone(), revision));
                    self.ledger.firewall_watch.testing.remove(name);
                    self.ledger.firewall_watch.cut_off.insert(name.clone());
                }
            }
        }
    }

    /// Tells the server about rules that were off, and why (16.35).
    fn report(&mut self, result: &str, since: i64, parts: &BTreeMap<i64, Vec<String>>) {
        let seconds = ((self.clock)() - since).max(0);
        let w = &self.ledger.firewall_watch;
        let mut names: Vec<String> = Vec::new();
        let mut off = false;
        let list: Vec<Value> = parts
            .iter()
            .map(|(owner, rules)| {
                let meta = self.ledger.items.get(owner);
                let name = meta.map(|m| m.name.clone()).unwrap_or_default();
                let state = if rules.iter().any(|n| w.cut_off.contains(n)) {
                    "removed"
                } else if rules.iter().any(|n| w.testing.contains(n)) {
                    off = true;
                    "off"
                } else {
                    "on"
                };
                if !names.contains(&name) {
                    names.push(name.clone());
                }
                json!({ "item_id": owner, "configuration_id": meta.map_or(0, |m| m.configuration_id), "name": name,
                        "rules": rules.len(), "state": state })
            })
            .collect();
        let more = names.len().saturating_sub(3);
        let mut whose = names
            .iter()
            .take(3)
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(", ");
        if more > 0 {
            whose = format!("{whose} and {more} more");
        }
        let at = now_text(since).unwrap_or_default();
        let test = format!("The device could not reach the server, so at {at} outbound block rules of {whose} were turned off for {seconds} seconds to see whether they are the reason");
        let mut message = match result {
            "removed" => format!("{test}. Rules that cut the connection are removed"),
            "not_the_reason" => format!("{test}. They are not"),
            "restored" => format!("Outbound block rules of {whose} are on again. They had been off for {seconds} seconds since {at}, after a test of the connection"),
            _ => format!("{test}. The connection came back during the test, and no rule was found to be the reason"),
        };
        if off {
            message += ". Some could not be turned on again yet; the agent tries every 5 minutes";
        }
        let warn = off || matches!(result, "removed" | "restored");
        self.looked.events.push(Ev {
            severity: if warn { Severity::Warning } else { Severity::Info },
            message,
            data: json!({ "action": "firewall_test", "result": result, "started_at": now_text(since), "seconds": seconds,
                          "parts": list.into_iter().take(50).collect::<Vec<_>>() }),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_that_could_cut_the_agent_off() {
        let way = Way {
            port: 8443,
            agent_exe: r"C:\Program Files\IT-Kajigger\itkj-agent.exe",
        };
        let could = |protocol: &str, ports: &[&str], program: &str| {
            could_cut_off(
                &json!({ "protocol": protocol, "remote_ports": ports, "program": program }),
                &way,
            )
        };
        for (protocol, ports) in [
            ("Any", [].as_slice()),
            ("TCP", &[]),
            ("TCP", &["8443"]),
            ("6", &["8000-9000"]),
            ("TCP", &["25", "53"]),
            ("UDP", &[]),
            ("UDP", &["53"]),
            ("17", &["50-60"]),
            ("ICMPv6", &[]),
            ("58", &[]),
        ] {
            for program in [
                "",
                r"C:\Program Files\IT-Kajigger\ITKJ-Agent.exe",
                r"%SystemRoot%\System32\svchost.exe",
                "System",
            ] {
                assert!(could(protocol, ports, program), "{protocol} {ports:?} {program}");
            }
            assert!(!could(protocol, ports, r"C:\Apps\tool.exe"), "{protocol} {ports:?}");
            assert!(
                !could(protocol, ports, r"C:\Apps\not-itkj-agent.exe"),
                "{protocol} {ports:?}"
            );
        }
        for (protocol, ports) in [
            ("TCP", ["445"].as_slice()),
            ("TCP", &["25", "80-442"]),
            ("UDP", &["443"]),
            ("UDP", &["67", "547"]),
            ("17", &["137-139"]),
            ("ICMPv4", &[]),
            ("47", &[]),
        ] {
            assert!(!could(protocol, ports, ""), "{protocol} {ports:?}");
        }
    }
}
