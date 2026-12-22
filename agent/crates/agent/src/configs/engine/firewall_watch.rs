//! Watches that outbound block rules leave the agent's connection alone (16.27).
//!
//! The check right after adding them finds a rule that blocks the connection or its name lookup. A rule can also cut the
//! agent off later: when a lease or a ticket runs out, or on another network. Nobody could undo that from the server, so
//! the agent does: after a while without the server it looks whether its own rules are the reason.

use super::*;
use crate::configs::ledger::FirewallWatch;
use crate::configs::sys::Object;

/// How many looks in a row without the server (one every 5 minutes) before the rules are put to the test: 30 minutes.
pub const WATCH_FIRST: u32 = 6;
/// The most looks between two tests, while the reason is another one: a day.
pub const WATCH_LONGEST: u32 = 288;

/// One look, every 5 minutes. `reaches` tells whether a new connection to the server works. Returns whether a pass has
/// something to put right.
///
/// The test turns the outbound block rules off. When the server is still not reached, they are not the reason: they go
/// back on, and the next test comes after twice the time. When it is, they go on again part by part, and a part that
/// cuts the connection stays off: the next pass deletes its rules and reports it.
pub fn watch_firewall(
    _permit: &crate::safety::SystemChange,
    sys: &dyn System,
    ledger: &mut Ledger,
    persist: &mut dyn FnMut(&Ledger) -> io::Result<()>,
    connected: bool,
    reaches: &mut dyn FnMut() -> bool,
) -> bool {
    let rules = block_rules(ledger);
    if connected || rules.is_empty() {
        let w = &mut ledger.firewall_watch;
        if w.missed != 0 || w.wait != 0 || !w.testing.is_empty() {
            (w.missed, w.wait) = (0, 0);
            w.testing.clear();
            let _ = persist(ledger);
        }
        return false;
    }
    let mut watch = Watch { sys, ledger, persist };
    if !watch.ledger.firewall_watch.testing.is_empty() {
        // The agent stopped during a test.
        let state = &watch.ledger.firewall_watch;
        let left: Vec<String> = state.testing.difference(&state.cut_off).cloned().collect();
        watch.put_back(&left);
        watch.ledger.firewall_watch.testing.clear();
    }
    let state = &mut watch.ledger.firewall_watch;
    state.missed += 1;
    let wait = state.wait.max(WATCH_FIRST);
    let due = state.missed >= wait;
    if watch.save().is_err() || !due || !sys.firewall_running() {
        return false;
    }
    if reaches() {
        // The way is open with the rules in place: the connection comes back by itself.
        watch.finish(0);
        return false;
    }
    let all: Vec<String> = rules.values().flatten().cloned().collect();
    log::warn!(target: "configs", "no connection to the server for a while: looking whether the {} outbound block rules of configurations are the reason", all.len());
    if !watch.turn_off(&all) {
        return false;
    }
    if !reaches() {
        watch.put_back(&all);
        watch.finish((wait * 2).min(WATCH_LONGEST));
        return false;
    }
    let mut cut_off = false;
    let mut parts = rules.iter();
    while let Some((owner, names)) = parts.next() {
        watch.put_back(names);
        if reaches() {
            continue;
        }
        // Without this part again: otherwise the network itself went away in the meantime, and the test says nothing.
        if watch.turn_off(names) && reaches() {
            log::warn!(target: "configs", "the outbound block rules of configuration part {owner} cut the agent off from the server; they are removed");
            watch.condemn(*owner, names);
            cut_off = true;
        } else {
            watch.put_back(names);
            for (_, rest) in parts.by_ref() {
                watch.put_back(rest);
            }
        }
    }
    watch.finish(0);
    cut_off
}

/// The outbound block rules in force, by part: the ones a pass set, and the ones whose check it did not finish.
fn block_rules(ledger: &Ledger) -> BTreeMap<i64, Vec<String>> {
    let mut out: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for r in &ledger.objects {
        let Object::FirewallRule { name } = &r.object else {
            continue;
        };
        let blocks =
            r.written["direction"] == "Outbound" && r.written["action"] == "Block" && r.written["enabled"] == true;
        let watch = &ledger.firewall_watch;
        let there = r.confirmed || watch.testing.contains(name) || ledger.firewall_unverified.contains_key(name);
        if blocks && there && !watch.cut_off.contains(name) {
            out.entry(r.owner).or_default().push(name.clone());
        }
    }
    out
}

struct Watch<'a> {
    sys: &'a dyn System,
    ledger: &'a mut Ledger,
    persist: &'a mut dyn FnMut(&Ledger) -> io::Result<()>,
}

impl Watch<'_> {
    fn save(&mut self) -> io::Result<()> {
        (self.persist)(self.ledger)
    }

    fn confirm(&mut self, names: &[String], confirmed: bool) {
        for r in &mut self.ledger.objects {
            if matches!(&r.object, Object::FirewallRule { name } if names.contains(name)) {
                r.confirmed = confirmed;
            }
        }
    }

    /// Turns rules off. Recorded first: a pass sets a rule that is not confirmed again, and does not take it for one that
    /// somebody turned off.
    fn turn_off(&mut self, names: &[String]) -> bool {
        self.confirm(names, false);
        self.ledger.firewall_watch.testing.extend(names.iter().cloned());
        let off = self.save().is_ok() && self.set(names, false);
        if !off {
            self.put_back(names);
        }
        off
    }

    /// Turns rules on again. One that does not go on stays unconfirmed, for the next pass.
    fn put_back(&mut self, names: &[String]) {
        if self.set(names, true) {
            self.confirm(names, true);
        }
    }

    fn set(&mut self, names: &[String], on: bool) -> bool {
        let list: Vec<(String, bool)> = names.iter().map(|n| (n.clone(), on)).collect();
        match self.sys.firewall_enable(&list) {
            Ok(()) => true,
            Err(e) => {
                log::warn!(target: "configs", "firewall rules could not be turned {}: {e}", if on { "on" } else { "off" });
                false
            }
        }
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
                    self.ledger.firewall_watch.cut_off.insert(name.clone());
                }
            }
        }
    }

    /// Ends a test (or a wait): the next one comes after `wait` more looks.
    fn finish(&mut self, wait: u32) {
        let cut_off = std::mem::take(&mut self.ledger.firewall_watch.cut_off);
        self.ledger.firewall_watch = FirewallWatch {
            wait,
            cut_off,
            ..FirewallWatch::default()
        };
        let _ = self.save();
    }
}
