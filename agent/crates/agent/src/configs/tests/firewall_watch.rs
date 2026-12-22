//! The watch over the agent's connection while outbound block rules are in place (16.27), against the fake machine.

use super::stage3::{key, machine, part, Live};
use super::*;
use crate::configs::engine::firewall_watch::{watch_firewall, WATCH_FIRST, WATCH_LONGEST};
use crate::configs::engine::rule_name;

const NAMES: [&str; 3] = ["Block A", "Block B", "Block C"];

/// Parts 1 to 3, one outbound block rule each, and an inbound one in part 1. Part 2 has the given revision.
fn parts(revision: i64) -> Vec<ConfigItem> {
    let rule = |i: usize| json!({ "name": NAMES[i], "direction": "out", "action": "block", "remote_addresses": ["198.51.100.7"] });
    items(json!([
        part(
            1,
            1,
            "firewall_rules",
            json!({ "rules": [rule(0), { "name": "App", "direction": "in", "action": "allow" }] })
        ),
        part(2, revision, "firewall_rules", json!({ "rules": [rule(1)] })),
        part(3, 1, "firewall_rules", json!({ "rules": [rule(2)] })),
    ]))
}

fn rig() -> Rig {
    let mut rig = Rig::new(machine());
    let o = rig.pass_with(&parts(1), &Live::new());
    for id in 1..=3 {
        assert_eq!(report(&o, id).state, ItemState::Applied, "{:?}", report(&o, id));
    }
    rig
}

fn is_on(fake: &Fake, part: usize) -> Option<bool> {
    let name = rule_name(part as i64, NAMES[part - 1]);
    fake.s3.borrow().rules.get(&name).map(|r| r["enabled"] == true)
}

/// Looks `times` times without a connection. `open` says whether the server can be reached with the rules as they are.
/// Returns after how many looks the first test came, and whether a pass is asked for.
fn look(rig: &mut Rig, times: u32, open: impl Fn(&Fake) -> bool) -> (Option<u32>, bool) {
    let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
    let (mut tested, mut asked) = (None, false);
    for n in 1..=times {
        let mut tries = 0;
        let fake = &rig.fake;
        let mut reaches = || {
            tries += 1;
            open(fake)
        };
        asked |= watch_firewall(&permit, fake, &mut rig.ledger, &mut |_| Ok(()), false, &mut reaches);
        if tries > 0 && tested.is_none() {
            tested = Some(n);
        }
    }
    (tested, asked)
}

#[test]
fn a_part_that_cuts_the_agent_off_later_goes_and_the_others_stay() {
    let mut rig = rig();
    let open = |f: &Fake| is_on(f, 2) != Some(true);
    assert_eq!(
        look(&mut rig, WATCH_FIRST - 1, open),
        (None, false),
        "not at the first lost connection"
    );
    assert_eq!(is_on(&rig.fake, 2), Some(true));
    assert_eq!(look(&mut rig, 1, open), (Some(1), true));
    assert_eq!(
        [1, 2, 3].map(|p| is_on(&rig.fake, p)),
        [Some(true), Some(false), Some(true)]
    );

    // Connected again: the pass deletes the part's rule and says why. The others were never changed by anyone.
    let o = rig.pass_with(&parts(1), &Live::new());
    assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true), None, Some(true)]);
    assert_eq!(report(&o, 2).state, ItemState::Failed);
    let detail = &key(&o, 2, "firewall:2:block b").detail;
    assert!(detail.contains("could not reach the server while"), "{detail}");
    assert_eq!([1, 3].map(|p| report(&o, p).state), [ItemState::Applied; 2]);
    assert!(o.events.iter().all(|e| e.data["item_id"] == 2), "{:?}", o.events);
    // It stays out until its part changes.
    rig.pass_with(&parts(1), &Live::new());
    assert_eq!(is_on(&rig.fake, 2), None);
    rig.pass_with(&parts(2), &Live::new());
    assert_eq!(is_on(&rig.fake, 2), Some(true));
    assert_eq!(rig.ledger.firewall_watch, Default::default());
}

#[test]
fn rules_go_back_on_when_they_are_not_the_reason() {
    let mut rig = rig();
    let calls = rig.fake.s3.borrow().firewall_calls;
    let mut wait = WATCH_FIRST;
    for _ in 0..8 {
        assert_eq!(
            look(&mut rig, wait, |_| false),
            (Some(wait), false),
            "the server is down"
        );
        assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true); 3]);
        wait = (wait * 2).min(WATCH_LONGEST);
    }
    // Back again: nothing to put right, and nobody changed the rules.
    let o = rig.pass_with(&parts(1), &Live::new());
    assert!(o.events.is_empty(), "{:?}", o.events);
    assert_eq!(rig.fake.s3.borrow().firewall_calls, calls);
}

#[test]
fn only_looks_in_a_row_without_the_server_count_also_across_restarts() {
    let mut rig = rig();
    look(&mut rig, WATCH_FIRST - 1, |_| false);
    let stored = serde_json::to_string(&rig.ledger).expect("json");
    rig.ledger = serde_json::from_str(&stored).expect("ledger");
    assert_eq!(look(&mut rig, 1, |_| false).0, Some(1));

    look(&mut rig, WATCH_FIRST - 1, |_| false);
    let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
    let mut never = || panic!("no check while connected");
    assert!(!watch_firewall(
        &permit,
        &rig.fake,
        &mut rig.ledger,
        &mut |_| Ok(()),
        true,
        &mut never
    ));
    assert_eq!(
        look(&mut rig, WATCH_FIRST, |_| false).0,
        Some(WATCH_FIRST),
        "counted from the start"
    );
    // A server that answers while the rules are on: no rule is touched.
    let mut rig = self::rig();
    assert_eq!(
        look(&mut rig, WATCH_FIRST, |f| is_on(f, 1) == Some(true)),
        (Some(WATCH_FIRST), false)
    );
}

#[test]
fn a_network_that_goes_away_during_the_test_condemns_no_rule() {
    let mut rig = rig();
    // Reached once, with every rule off; then never again.
    let answers = RefCell::new(vec![false, true]);
    let open = |_: &Fake| {
        let mut a = answers.borrow_mut();
        !a.is_empty() && a.remove(0)
    };
    assert_eq!(look(&mut rig, WATCH_FIRST, open), (Some(WATCH_FIRST), false));
    assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true); 3]);
    assert!(rig.ledger.firewall_unverified.is_empty());
    assert!(rig.pass_with(&parts(1), &Live::new()).events.is_empty());
}

#[test]
fn rules_left_off_by_a_stopped_agent_go_back_on() {
    let stopped = || {
        let mut rig = rig();
        for p in 1..=3 {
            let name = rule_name(p, NAMES[p as usize - 1]);
            rig.fake.s3.borrow_mut().rules.get_mut(&name).expect("a rule")["enabled"] = json!(false);
            for r in &mut rig.ledger.objects {
                r.confirmed &= r.object != (crate::configs::sys::Object::FirewallRule { name: name.clone() });
            }
            rig.ledger.firewall_watch.testing.insert(name);
        }
        rig
    };
    // Still without a connection: at the next look.
    let mut rig = stopped();
    look(&mut rig, 1, |_| false);
    assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true); 3]);
    // Connected: by the pass, which does not say that somebody had turned them off.
    let mut rig = stopped();
    let o = rig.pass_with(&parts(1), &Live::new());
    assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true); 3]);
    assert!(o.events.is_empty(), "{:?}", o.events);
}

/// The agent stopped between adding a rule and its check, and the rule does cut it off: no pass runs without a
/// connection, so the watch is what finds it.
#[test]
fn a_rule_that_was_never_checked_is_found_without_a_connection() {
    let mut rig = rig();
    let name = rule_name(3, NAMES[2]);
    rig.ledger
        .firewall_unverified
        .insert(name, (3, "firewall:3:block c".into(), 1));
    assert_eq!(
        look(&mut rig, WATCH_FIRST, |f| is_on(f, 3) != Some(true)),
        (Some(WATCH_FIRST), true)
    );
    let o = rig.pass_with(&parts(1), &Live::new());
    assert_eq!([1, 2, 3].map(|p| is_on(&rig.fake, p)), [Some(true), Some(true), None]);
    assert!(key(&o, 3, "firewall:3:block c")
        .detail
        .contains("could not reach the server while"));
}

/// The watch can hold the ledger for minutes; the task that starts the passes must go on meanwhile.
#[test]
fn a_ledger_in_use_is_not_waited_for() {
    let dir = std::env::temp_dir().join(format!("kajigger-watch-{}", uuid::Uuid::new_v4().as_simple()));
    let configs = std::sync::Arc::new(crate::configs::Configs::new(&kajigger_common::paths::Paths::new(
        dir.clone(),
    )));
    let ledger = configs.ledger.clone();
    let held = ledger.lock().expect("the ledger");
    let (tell, answer) = std::sync::mpsc::channel();
    let asked = configs.clone();
    std::thread::spawn(move || tell.send(asked.ledger_unread()));
    let unread = answer.recv_timeout(std::time::Duration::from_secs(10));
    drop(held);
    assert_eq!(unread, Ok(false));
    let _ = std::fs::remove_dir_all(&dir);
}
