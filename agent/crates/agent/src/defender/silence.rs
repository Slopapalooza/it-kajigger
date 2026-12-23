//! What happens to an antivirus report while Microsoft Defender gives no answer.
//!
//! Defender does not answer for some minutes while it starts or updates itself. Such a report is held back: the server
//! keeps the one it has. The agent asks once more after 20 minutes, whatever the inventory interval is, and what it gets
//! then goes out as it is. After a start of the computer the 20 minutes begin again, because Defender starts again too.
//! After a sleep they go on: a laptop that is opened for a quarter of an hour at a time must reach their end as well.

use std::future::Future;
use std::pin::Pin;

use anyhow::Result;
use serde_json::Value;

/// Seconds between a report that is held back and the second question.
const ASK_AGAIN_AFTER: i64 = 20 * 60;
/// The second question comes up to this many seconds later, so that computers switched on together do not all report in
/// the same second.
const SPREAD: i64 = 5 * 60;
/// [`Silence::tick`] runs twice a minute. A gap of more seconds than this means that the computer slept.
const ASLEEP: i64 = 5 * 60;
/// After a sleep the second question comes this many seconds later at the earliest: Defender may be updating itself.
const AFTER_WAKING: i64 = 5 * 60;

/// An answer to the question about the antivirus.
#[derive(Debug, Clone)]
pub enum Answer {
    Report(Value),
    /// Defender is there and gave no answer, and no other product is on.
    Silent {
        /// The report that says so.
        report: Value,
        reason: String,
    },
}

/// Where the answers and the time come from; tests put a fake here.
pub trait Source: Send + Sync {
    fn ask(&self) -> Pin<Box<dyn Future<Output = Result<Answer>> + Send + '_>>;
    /// Unix seconds.
    fn now(&self) -> i64;
    /// Seconds since the computer started.
    fn uptime(&self) -> i64;
}

/// This machine.
pub struct Machine;

impl Source for Machine {
    fn ask(&self) -> Pin<Box<dyn Future<Output = Result<Answer>> + Send + '_>> {
        Box::pin(super::ask_antivirus())
    }
    fn now(&self) -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }
    fn uptime(&self) -> i64 {
        i64::try_from(sysinfo::System::uptime()).unwrap_or(i64::MAX)
    }
}

fn again_from(start: i64) -> i64 {
    start.saturating_add(ASK_AGAIN_AFTER + fastrand::i64(0..=SPREAD))
}

/// Decides whether a silent answer goes out. When to ask again (`again`, Unix seconds) belongs to the agent's stored
/// state, so a restart of the agent does not put it off.
#[derive(Debug)]
pub struct Silence {
    /// The server knows about this silence: while it lasts, every inventory says so.
    told: bool,
    /// The last look at the clock.
    seen: i64,
}

impl Silence {
    /// At the start of the agent. A question left over from before the computer started waits until it has been up
    /// for a while.
    pub fn started(now: i64, uptime: i64, again: &mut Option<i64>) -> Silence {
        if let Some(at) = again {
            *at = (*at).max(again_from(now.saturating_sub(uptime)));
        }
        let mut silence = Silence { told: false, seen: now };
        silence.tick(now, again);
        silence
    }

    /// Looks at the clock: the time asleep does not count as waiting, and a clock that was set back does not make the wait
    /// longer.
    pub fn tick(&mut self, now: i64, again: &mut Option<i64>) {
        if let Some(at) = again {
            let gap = now.saturating_sub(self.seen);
            if gap > ASLEEP {
                *at = at.saturating_add(gap).max(now.saturating_add(AFTER_WAKING));
            }
            if at.saturating_sub(now) > ASK_AGAIN_AFTER + SPREAD {
                *at = again_from(now);
            }
        }
        self.seen = now;
    }

    /// Whether it is time to ask again.
    pub fn due(&mut self, now: i64, again: &mut Option<i64>) -> bool {
        self.tick(now, again);
        again.is_some_and(|at| now >= at)
    }

    /// There was an answer.
    pub fn answered(&mut self, again: &mut Option<i64>) {
        self.told = false;
        *again = None;
    }

    /// There was no answer. `None`: the report goes out. Otherwise it is held back, and the agent asks again at that time.
    pub fn silent(&mut self, now: i64, again: &mut Option<i64>) -> Option<i64> {
        if self.due(now, again) {
            self.told = true;
        }
        if self.told {
            *again = None;
            return None;
        }
        Some(*again.get_or_insert_with(|| again_from(now)))
    }

    /// The question itself failed. When it was the second one, the next inventory asks: one repeat, not a loop.
    pub fn failed(&mut self, now: i64, again: &mut Option<i64>) {
        if self.due(now, again) {
            *again = None;
        }
    }
}

#[cfg(test)]
pub mod fake {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    #[derive(Default)]
    struct Inner {
        now: i64,
        uptime: i64,
        /// The answers to come; the last one stays.
        answers: VecDeque<Option<Answer>>,
        asked: Vec<i64>,
        /// When the computer last woke up, and how long Defender gives no answer after that.
        woke: i64,
        busy: i64,
    }

    /// A made-up computer with a clock of its own. Without answers every question fails.
    #[derive(Clone, Default)]
    pub struct FakeSource(Arc<Mutex<Inner>>);

    impl FakeSource {
        /// Up for a day.
        pub fn new(answers: &[Option<Answer>]) -> FakeSource {
            let source = FakeSource::default();
            source.with(|i| {
                (i.now, i.uptime) = (1_800_000_000, 86_400);
                i.answers = answers.iter().cloned().collect();
            });
            source
        }
        fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
            f(&mut self.0.lock().expect("fake antivirus"))
        }
        pub fn pass(&self, seconds: i64) {
            self.with(|i| (i.now, i.uptime) = (i.now + seconds, i.uptime + seconds));
        }
        /// The computer was off for a while and has just started.
        pub fn restart(&self, off: i64) {
            self.with(|i| (i.now, i.uptime) = (i.now + off, 60));
        }
        /// The computer sleeps, and the agent with it.
        pub fn sleep(&self, seconds: i64) {
            self.pass(seconds);
            self.with(|i| i.woke = i.now);
        }
        /// Defender gives no answer for the first `seconds` after each waking.
        pub fn busy_after_waking(self, seconds: i64) -> FakeSource {
            self.with(|i| (i.woke, i.busy) = (i.now, seconds));
            self
        }
        /// When the questions were asked.
        pub fn asked(&self) -> Vec<i64> {
            self.with(|i| i.asked.clone())
        }
    }

    impl Source for FakeSource {
        fn ask(&self) -> Pin<Box<dyn Future<Output = Result<Answer>> + Send + '_>> {
            Box::pin(async {
                self.with(|i| {
                    i.asked.push(i.now);
                    if i.now < i.woke + i.busy {
                        return Ok(silent().expect("an answer"));
                    }
                    let answer = if i.answers.len() > 1 {
                        i.answers.pop_front()
                    } else {
                        i.answers.front().cloned()
                    };
                    answer.flatten().ok_or_else(|| anyhow::anyhow!("the question failed"))
                })
            })
        }
        fn now(&self) -> i64 {
            self.with(|i| i.now)
        }
        fn uptime(&self) -> i64 {
            self.with(|i| i.uptime)
        }
    }

    pub fn on() -> Option<Answer> {
        Some(Answer::Report(json!({ "status": { "realtime_enabled": true } })))
    }
    pub fn silent() -> Option<Answer> {
        Some(Answer::Silent {
            report: json!({ "status": null, "status_error": "0x800106ba" }),
            reason: "0x800106ba".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 1_800_000_000;
    const MINUTE: i64 = 60;

    /// An agent that has been running for a day, with a report held back at `START`.
    fn held_back() -> (Silence, Option<i64>) {
        let mut again = None;
        let mut silence = Silence::started(START, 86_400, &mut again);
        let at = silence.silent(START, &mut again).expect("held back");
        assert_eq!(again, Some(at));
        (silence, again)
    }

    /// Lets the time pass from `from` to `to` as the agent sees it, twice a minute.
    fn awake(silence: &mut Silence, again: &mut Option<i64>, from: i64, to: i64) {
        for now in (from..=to).step_by(30) {
            silence.tick(now, again);
        }
    }

    #[test]
    fn the_second_question_comes_20_to_25_minutes_later_and_not_at_the_same_second_everywhere() {
        let times: std::collections::BTreeSet<i64> =
            (0..200).map(|_| held_back().1.expect("a time") - START).collect();
        assert!(times.iter().all(|t| (20 * MINUTE..=25 * MINUTE).contains(t)), "{times:?}");
        assert!(times.len() > 50, "{times:?}");
    }

    #[test]
    fn the_second_answer_goes_out_and_there_is_no_third_question() {
        let (mut silence, mut again) = held_back();
        let at = again.expect("a time");
        awake(&mut silence, &mut again, START, at - 1);
        assert!(!silence.due(at - 1, &mut again));
        assert_eq!(silence.silent(at - 1, &mut again), Some(at), "an inventory in between changes nothing");
        assert!(silence.due(at, &mut again));
        assert_eq!(silence.silent(at, &mut again), None, "the server is told");
        assert_eq!(again, None);
        awake(&mut silence, &mut again, at, at + 60 * MINUTE);
        assert!(!silence.due(at + 60 * MINUTE, &mut again));
        assert_eq!(silence.silent(at + 60 * MINUTE, &mut again), None, "the next inventory says so too");
        silence.answered(&mut again);
        assert!(silence.silent(at + 61 * MINUTE, &mut again).is_some(), "a new silence is held back again");
    }

    #[test]
    fn an_answer_in_between_ends_the_wait() {
        let (mut silence, mut again) = held_back();
        silence.answered(&mut again);
        awake(&mut silence, &mut again, START, START + 60 * MINUTE);
        assert!(!silence.due(START + 60 * MINUTE, &mut again));
    }

    #[test]
    fn a_question_that_fails_is_not_repeated_over_and_over() {
        let (mut silence, mut again) = held_back();
        let at = again.expect("a time");
        silence.failed(START + MINUTE, &mut again);
        assert_eq!(again, Some(at), "it was not the second question");
        awake(&mut silence, &mut again, START + MINUTE, at);
        silence.failed(at, &mut again);
        assert_eq!(again, None);
    }

    #[test]
    fn a_restart_of_the_agent_keeps_the_time() {
        let (_, mut again) = held_back();
        let at = again;
        let mut silence = Silence::started(START + 10 * MINUTE, 86_400, &mut again);
        assert_eq!(again, at);
        // It was not running when the time came.
        let mut late = Silence::started(START + 40 * MINUTE, 86_400, &mut again);
        assert!(late.due(START + 40 * MINUTE, &mut again));
        assert_eq!(silence.silent(START + 11 * MINUTE, &mut at.clone()), at);
    }

    #[test]
    fn after_a_start_of_the_computer_defender_gets_its_time_again() {
        // The computer was off for a night and has been up for a minute.
        let (_, mut again) = held_back();
        let morning = START + 14 * 60 * MINUTE;
        let mut silence = Silence::started(morning, MINUTE, &mut again);
        let at = again.expect("not lost");
        assert!((19 * MINUTE..=24 * MINUTE).contains(&(at - morning)), "{}", at - morning);
        assert!(silence.silent(morning + MINUTE, &mut again).is_some(), "it may only be starting");
    }

    #[test]
    fn a_sleep_does_not_count_and_does_not_start_the_wait_again() {
        let morning = START + 14 * 60 * MINUTE;
        // Awake for 5 minutes, or for 19: the rest is left, but never less than 5 minutes.
        for (before, least, most) in [(5, 15, 20), (19, 5, 6)] {
            let (mut silence, mut again) = held_back();
            awake(&mut silence, &mut again, START, START + before * MINUTE);
            assert!(!silence.due(morning, &mut again));
            let at = again.expect("not lost");
            assert!((least * MINUTE..=most * MINUTE).contains(&(at - morning)), "{before}: {}", at - morning);
            awake(&mut silence, &mut again, morning, at);
            assert_eq!(silence.silent(at, &mut again), None);
        }
    }

    #[test]
    fn a_clock_that_is_set_back_does_not_put_the_question_off() {
        let (mut silence, mut again) = held_back();
        let yesterday = START - 86_400;
        silence.tick(yesterday, &mut again);
        let at = again.expect("not lost");
        assert!((20 * MINUTE..=25 * MINUTE).contains(&(at - yesterday)), "{}", at - yesterday);
    }
}
