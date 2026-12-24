//! The watch over the agent's connection while outbound block rules are in place (16.27), against the fake machine.

use std::cell::Cell;

use super::stage3::{key, machine, part, Live};
use super::*;
use crate::configs::engine::firewall_watch::{
    restore_firewall, watch_firewall, Looked, Way, WATCH_FIRST, WATCH_LONGEST,
};
use crate::configs::engine::rule_name;

const NAMES: [&str; 3] = ["Block A", "Block B", "Block C"];
const WAY: Way<'static> = Way {
    port: 443,
    agent_exe: r"C:\Program Files\IT-Kajigger\itkj-agent.exe",
};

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

fn rig_with(items: &[ConfigItem]) -> Rig {
    let mut rig = Rig::new(machine());
    let o = rig.pass_with(items, &Live::new());
    for item in items {
        assert_eq!(
            report(&o, item.id).state,
            ItemState::Applied,
            "{:?}",
            report(&o, item.id)
        );
    }
    rig
}

fn rig() -> Rig {
    rig_with(&parts(1))
}

fn is_on(fake: &Fake, part: usize) -> Option<bool> {
    rule_is_on(fake, part as i64, NAMES[part - 1])
}

fn rule_is_on(fake: &Fake, part: i64, name: &str) -> Option<bool> {
    fake.s3
        .borrow()
        .rules
        .get(&rule_name(part, name))
        .map(|r| r["enabled"] == true)
}

fn all_on(rig: &Rig) -> [Option<bool>; 3] {
    [1, 2, 3].map(|p| is_on(&rig.fake, p))
}

/// What a number of looks came to.
#[derive(Debug, Default)]
struct Seen {
    /// The looks that turned rules off, from 1.
    tests: Vec<u32>,
    /// The looks that tried the server.
    tried: Vec<u32>,
    /// How often the server was tried in all.
    tries: u32,
    pass_due: bool,
    /// Whether the last look left the server within reach.
    reached: bool,
    events: Vec<Ev>,
}

/// Looks `times` times. `connected` says for each look whether the agent has a connection, `open` whether the server can
/// be reached with the rules as they are. A try that fails takes 60 seconds, one that works takes one.
fn looks(rig: &mut Rig, times: u32, connected: impl Fn(u32) -> bool, mut open: impl FnMut(&Fake) -> bool) -> Seen {
    let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
    let mut seen = Seen::default();
    let clock = Cell::new(rig.now);
    for n in 1..=times {
        let (fake, before) = (&rig.fake, seen.tries);
        let mut reaches = || {
            seen.tries += 1;
            let yes = open(fake);
            clock.set(clock.get() + if yes { 1 } else { 60 });
            yes
        };
        let now = || clock.get();
        let mut keep = |_: &Ledger| Ok(());
        let looked = watch_firewall(
            &permit,
            fake,
            &mut rig.ledger,
            &mut keep,
            &WAY,
            &now,
            connected(n),
            &mut reaches,
        );
        if seen.tries > before {
            seen.tried.push(n);
        }
        let tested = |e: &Ev| e.data["action"] == "firewall_test" && e.data["result"] != "restored";
        if looked.events.iter().any(tested) {
            seen.tests.push(n);
        }
        seen.pass_due |= looked.pass_due;
        seen.reached = looked.reached;
        seen.events.extend(looked.events);
    }
    rig.now = clock.get();
    seen
}

/// Looks without a connection.
fn look(rig: &mut Rig, times: u32, open: impl FnMut(&Fake) -> bool) -> Seen {
    looks(rig, times, |_| false, open)
}

/// The first look after a start of the agent.
fn start(rig: &mut Rig) -> Looked {
    let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
    let now = rig.now;
    restore_firewall(&permit, &rig.fake, &mut rig.ledger, &mut |_| Ok(()), &|| now)
}

/// The server's answers in this order, the last one for good.
fn answers(list: &[bool]) -> impl FnMut(&Fake) -> bool {
    let mut list = list.to_vec();
    move |_| if list.len() > 1 { list.remove(0) } else { list[0] }
}

fn results(events: &[Ev]) -> Vec<&str> {
    events.iter().filter_map(|e| e.data["result"].as_str()).collect()
}

#[test]
fn a_part_that_cuts_the_agent_off_later_goes_and_the_others_stay() {
    let mut rig = rig();
    let open = |f: &Fake| is_on(f, 2) != Some(true);
    let seen = look(&mut rig, WATCH_FIRST - 1, open);
    assert_eq!(seen.tries, 0, "not at the first lost connection");
    assert_eq!(is_on(&rig.fake, 2), Some(true));
    let started = rig.now;
    let seen = look(&mut rig, 1, open);
    assert!(seen.pass_due);
    assert!(seen.reached, "the session need not wait out its pause");
    assert_eq!(all_on(&rig), [Some(true), Some(false), Some(true)]);

    // The server is told which rules were off, since when, for how long, and what came of it.
    let [e] = seen.events.as_slice() else {
        panic!("{:?}", seen.events)
    };
    assert_eq!(e.severity, kajigger_common::protocol::Severity::Warning);
    assert_eq!(
        (&e.data["action"], &e.data["result"]),
        (&json!("firewall_test"), &json!("removed"))
    );
    assert_eq!(
        e.data["started_at"],
        json!(kajigger_common::timefmt::unix_to_rfc3339(started + 60))
    );
    let seconds = e.data["seconds"].as_i64().expect("seconds");
    assert!(
        (120..200).contains(&seconds),
        "two failed tries with the rules of the part on: {seconds}"
    );
    let states: Vec<_> = e.data["parts"]
        .as_array()
        .expect("parts")
        .iter()
        .map(|p| (&p["item_id"], &p["state"]))
        .collect();
    assert_eq!(
        states,
        [
            (&json!(1), &json!("on")),
            (&json!(2), &json!("removed")),
            (&json!(3), &json!("on"))
        ]
    );
    assert_eq!(e.data["parts"][1]["name"], "Bundle: firewall_rules");
    assert!(
        e.message.contains(&format!("turned off for {seconds} seconds")),
        "{}",
        e.message
    );
    assert!(
        e.message.contains("Rules that cut the connection are removed"),
        "{}",
        e.message
    );

    // Connected again: the pass deletes the part's rule and says why. The others were never changed by anyone.
    let o = rig.pass_with(&parts(1), &Live::new());
    assert_eq!(all_on(&rig), [Some(true), None, Some(true)]);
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
    // The changed part is tested after the first interval again, although the last test was just now.
    assert_eq!(look(&mut rig, 20, |f| is_on(f, 2) != Some(true)).tests, [WATCH_FIRST]);
}

#[test]
fn rules_go_back_on_when_they_are_not_the_reason() {
    let mut rig = rig();
    let calls = rig.fake.s3.borrow().firewall_calls;
    let mut wait = WATCH_FIRST;
    for _ in 0..8 {
        let seen = look(&mut rig, wait, |_| false);
        assert_eq!(
            (seen.tests.as_slice(), seen.pass_due),
            ([wait].as_slice(), false),
            "the server is down"
        );
        assert!(!seen.reached);
        assert_eq!(all_on(&rig), [Some(true); 3]);
        assert_eq!(results(&seen.events), ["not_the_reason"]);
        let e = &seen.events[0];
        assert_eq!(
            (&e.data["seconds"], e.severity),
            (&json!(60), kajigger_common::protocol::Severity::Info)
        );
        assert!(
            e.data["parts"]
                .as_array()
                .expect("parts")
                .iter()
                .all(|p| p["state"] == "on"),
            "{e:?}"
        );
        wait = (wait * 2).min(WATCH_LONGEST);
    }
    // Back again: nothing to put right, and nobody changed the rules.
    let o = rig.pass_with(&parts(1), &Live::new());
    assert!(o.events.is_empty(), "{:?}", o.events);
    assert_eq!(rig.fake.s3.borrow().firewall_calls, calls);
}

#[test]
fn a_server_that_answers_again_is_reached_without_a_test() {
    let mut rig = rig();
    let seen = look(&mut rig, WATCH_FIRST - 1, |_| true);
    assert_eq!((seen.tries, seen.reached), (0, false), "nobody asked it yet");
    let seen = look(&mut rig, 1, |_| true);
    assert_eq!((seen.tests.len(), seen.pass_due, seen.reached), (0, false, true));
}

#[test]
fn only_looks_in_a_row_without_the_server_count_also_across_restarts() {
    let mut rig = rig();
    look(&mut rig, WATCH_FIRST - 1, |_| false);
    let stored = serde_json::to_string(&rig.ledger).expect("json");
    rig.ledger = serde_json::from_str(&stored).expect("ledger");
    assert_eq!(look(&mut rig, 1, |_| false).tests, [1]);

    let mut rig = self::rig();
    look(&mut rig, WATCH_FIRST - 1, |_| false);
    assert_eq!(
        looks(&mut rig, 1, |_| true, |_| panic!("no try while connected")).tries,
        0
    );
    assert_eq!(
        look(&mut rig, WATCH_FIRST, |_| false).tests,
        [WATCH_FIRST],
        "counted from the start"
    );
    // A server that answers while the rules are on: no rule is touched.
    let mut rig = self::rig();
    let seen = look(&mut rig, WATCH_FIRST, |f| is_on(f, 1) == Some(true));
    assert_eq!(
        (seen.tried.as_slice(), seen.events.len()),
        ([WATCH_FIRST].as_slice(), 0)
    );
}

/// Rules for another program, file shares, and mail cannot cut the agent off. They stay on, also while others of their
/// own part are tested.
#[test]
fn rules_that_cannot_cut_the_agent_off_are_never_turned_off() {
    let harmless = [
        json!({ "name": "One program", "direction": "out", "action": "block", "program": r"C:\Apps\tool.exe" }),
        json!({ "name": "File shares", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["445"] }),
        json!({ "name": "Mail", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["25"] }),
    ];
    let names = ["One program", "File shares", "Mail"];
    let mut rig = rig_with(&items(json!([part(
        1,
        1,
        "firewall_rules",
        json!({ "rules": harmless })
    )])));
    let calls = rig.fake.s3.borrow().switch_calls;
    let seen = look(&mut rig, 7 * WATCH_LONGEST, |_| false);
    assert_eq!(
        (seen.tries, seen.events.len()),
        (0, 0),
        "a week offline, and nothing to test"
    );
    assert_eq!(rig.fake.s3.borrow().switch_calls, calls);

    let mut rules = harmless.to_vec();
    rules.push(json!({ "name": "Name lookups", "direction": "out", "action": "block", "protocol": "udp", "remote_ports": ["53"] }));
    let all = items(json!([part(1, 1, "firewall_rules", json!({ "rules": rules }))]));
    let mut rig = rig_with(&all);
    let seen = look(&mut rig, WATCH_FIRST, |f| {
        for name in names {
            assert_eq!(rule_is_on(f, 1, name), Some(true), "{name} during the test");
        }
        rule_is_on(f, 1, "Name lookups") != Some(true)
    });
    assert_eq!(results(&seen.events), ["removed"]);
    rig.pass_with(&all, &Live::new());
    assert_eq!(names.map(|n| rule_is_on(&rig.fake, 1, n)), [Some(true); 3]);
    assert_eq!(rule_is_on(&rig.fake, 1, "Name lookups"), None);
}

/// However someone changes networks, no test comes sooner than on a device that simply stays without the server.
#[test]
fn changing_networks_never_brings_tests_closer_together() {
    const DAYS: u32 = 4 * WATCH_LONGEST;
    let offline = look(&mut rig(), DAYS, |_| false).tests;
    assert_eq!(offline[..6], [6, 18, 42, 90, 186, 378], "five on the first day");
    assert_eq!(offline[7] - offline[6], WATCH_LONGEST, "then one a day");
    // A connection for one look after each test.
    let mut rig = rig();
    let mut tests = 0;
    let mut n = 0;
    while n < WATCH_LONGEST {
        n += 1;
        if !look(&mut rig, 1, |_| false).tests.is_empty() {
            tests += 1;
            looks(&mut rig, 1, |_| true, |_| true);
            n += 1;
        }
    }
    assert_eq!(tests, 5);
    // So many looks with a connection, then so many without, over and over; also when the server answers now and then at
    // the moment a test is due.
    for with in [1, 12, 48, 288] {
        for without in [6, 12, 13, 24, 96] {
            for lucky in [false, true] {
                let mut tries = 0;
                let mut rig = self::rig();
                let online = |n: u32| (n - 1) % (with + without) >= without;
                let tests = looks(&mut rig, DAYS, online, |f| {
                    tries += 1;
                    lucky && tries % 3 == 0 && is_on(f, 1) == Some(true)
                })
                .tests;
                assert!(
                    tests.len() <= offline.len(),
                    "{with} with, {without} without: {tests:?}"
                );
                for (i, (t, o)) in tests.iter().zip(&offline).enumerate() {
                    assert!(
                        t >= o,
                        "{with} with, {without} without: test {i} at {t}, not before {o}"
                    );
                }
            }
        }
    }
}

#[test]
fn days_with_a_connection_shorten_the_pause_again() {
    let mut rig = rig();
    look(&mut rig, 42, |_| false);
    assert_eq!(rig.ledger.firewall_watch.wait, 48, "after three tests");
    for wait in [24, 12, 0, 0] {
        looks(&mut rig, WATCH_LONGEST, |_| true, |_| true);
        assert_eq!(rig.ledger.firewall_watch.wait, wait);
    }
    assert_eq!(look(&mut rig, WATCH_FIRST, |_| false).tests, [WATCH_FIRST]);
}

/// A server that answers now and then, at the worst moments for the first comparison.
#[test]
fn a_server_that_answers_now_and_then_condemns_no_rule() {
    for list in [
        [false, true, false, true, true, true].as_slice(),
        [false, true, false, true, false, false].as_slice(),
        [false, true, false].as_slice(),
        [false, true, true].as_slice(),
    ] {
        let mut rig = rig();
        let seen = look(&mut rig, WATCH_FIRST, answers(list));
        assert_eq!(results(&seen.events), ["unclear"], "{list:?}");
        assert_eq!(all_on(&rig), [Some(true); 3], "{list:?}");
        assert!(!seen.pass_due && rig.ledger.firewall_unverified.is_empty(), "{list:?}");
        assert!(rig.pass_with(&parts(1), &Live::new()).events.is_empty(), "{list:?}");
    }
}

/// The computer goes off in the middle of a test, four times in a row: each start turns the rules on again first, and the
/// next test waits its time.
#[test]
fn a_start_after_an_interrupted_test_turns_the_rules_on_first() {
    let permit = crate::safety::SafeMode::new(false).authorize("test").expect("permit");
    let mut rig = rig();
    let mut wait = WATCH_FIRST;
    for round in 1..=4 {
        assert_eq!(
            look(&mut rig, wait - 1, |_| false).tries,
            0,
            "no test before its time, round {round}"
        );
        // The state on disk and in Windows at the moment the rules are off.
        let (saved, cut) = (RefCell::new(rig.ledger.clone()), RefCell::new(None));
        let mut reaches = || {
            if is_on(&rig.fake, 1) == Some(false) && cut.borrow().is_none() {
                *cut.borrow_mut() = Some((saved.borrow().clone(), rig.fake.s3.borrow().rules.clone()));
            }
            false
        };
        let mut keep = |l: &Ledger| {
            *saved.borrow_mut() = l.clone();
            Ok(())
        };
        let now = rig.now;
        watch_firewall(
            &permit,
            &rig.fake,
            &mut rig.ledger,
            &mut keep,
            &WAY,
            &|| now,
            false,
            &mut reaches,
        );
        let (ledger, rules) = cut.into_inner().expect("a test");
        rig.ledger = ledger;
        rig.fake.s3.borrow_mut().rules = rules;
        assert_eq!(all_on(&rig), [Some(false); 3]);

        rig.now += 600;
        let looked = start(&mut rig);
        assert_eq!(all_on(&rig), [Some(true); 3], "round {round}");
        assert_eq!(results(&looked.events), ["restored"]);
        assert_eq!(looked.events[0].data["seconds"], 600);
        assert!(start(&mut rig).events.is_empty(), "said once");
        wait = (wait * 2).min(WATCH_LONGEST);
    }
    assert!(rig.pass_with(&parts(1), &Live::new()).events.is_empty());
}

/// Turning rules on fails (PowerShell takes too long): it is tried again at every look, also without a connection.
#[test]
fn a_rule_that_does_not_go_on_again_is_tried_at_every_look() {
    let mut rig = rig();
    look(&mut rig, WATCH_FIRST - 1, |_| false);
    rig.fake.s3.borrow_mut().switch_on_fails = 4;
    let seen = look(&mut rig, 1, |_| false);
    assert_eq!(all_on(&rig), [Some(false); 3]);
    let e = &seen.events[0];
    assert_eq!(
        (&e.data["result"], &e.data["parts"][0]["state"]),
        (&json!("not_the_reason"), &json!("off"))
    );
    assert!(e.message.contains("tries every 5 minutes"), "{}", e.message);
    let failing = rig.fake.s3.borrow().switch_on_fails as u32;
    assert!(failing > 0);
    // A pass without the server cannot help.
    let mut offline = Live::new();
    offline.set_reachable(false);
    rig.pass_with(&parts(1), &offline);
    assert_eq!(all_on(&rig), [Some(false); 3]);
    let seen = look(&mut rig, failing, |_| false);
    assert_eq!((all_on(&rig), seen.events.len()), ([Some(false); 3], 0));
    let seen = look(&mut rig, 1, |_| false);
    assert_eq!(all_on(&rig), [Some(true); 3]);
    assert_eq!((results(&seen.events), seen.tries), (vec!["restored"], 0));
    assert!(rig.ledger.firewall_watch.testing.is_empty() && rig.ledger.firewall_watch.off_since.is_none());
}

/// A rule that somebody deleted, or that Windows does not change, does not hide the one that cuts the agent off.
#[test]
fn a_missing_rule_does_not_stop_the_watch() {
    for stuck in [false, true] {
        let mut rig = rig();
        let first = rule_name(1, NAMES[0]);
        if stuck {
            rig.fake.s3.borrow_mut().firewall_fails.insert(first);
        } else {
            rig.fake.s3.borrow_mut().rules.remove(&first);
        }
        let seen = look(&mut rig, WATCH_FIRST, |f| is_on(f, 2) != Some(true));
        assert_eq!(
            (results(&seen.events), seen.pass_due),
            (vec!["removed"], true),
            "stuck: {stuck}"
        );
        assert_eq!(is_on(&rig.fake, 3), Some(true));
        rig.fake.s3.borrow_mut().firewall_fails.clear();
        rig.pass_with(&parts(1), &Live::new());
        assert_eq!(
            all_on(&rig),
            [Some(true), None, Some(true)],
            "the pass sets the missing one again"
        );
    }
}

#[test]
fn a_day_with_a_missing_rule_has_no_more_tests_than_others() {
    let mut rig = rig();
    rig.fake.s3.borrow_mut().rules.remove(&rule_name(1, NAMES[0]));
    let calls = rig.fake.s3.borrow().switch_calls;
    let seen = look(&mut rig, WATCH_LONGEST, |_| false);
    assert_eq!((seen.tests.len(), seen.tries), (5, 10));
    let calls = rig.fake.s3.borrow().switch_calls - calls;
    assert!(calls <= 15, "{calls} calls to turn rules on or off");
    // No rule can be turned off at all: nothing to compare, and the next try waits as well.
    let mut rig = self::rig();
    for p in 1..=3 {
        rig.fake
            .s3
            .borrow_mut()
            .firewall_fails
            .insert(rule_name(p, NAMES[p as usize - 1]));
    }
    let seen = look(&mut rig, WATCH_LONGEST, |_| false);
    assert_eq!((seen.tried.len(), seen.tries), (5, 5));
    assert_eq!(all_on(&rig), [Some(true); 3]);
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
    let seen = look(&mut rig, WATCH_FIRST, |f| is_on(f, 3) != Some(true));
    assert_eq!((seen.tests.as_slice(), seen.pass_due), ([WATCH_FIRST].as_slice(), true));
    let o = rig.pass_with(&parts(1), &Live::new());
    assert_eq!(all_on(&rig), [Some(true), Some(true), None]);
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
