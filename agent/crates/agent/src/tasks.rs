//! Background loops of the running agent: Defender policy and threat
//! polling, agent-evaluated conditions, lockdown upkeep, and the tray helper.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kajigger_common::protocol::{
    AgentMessage, ConditionEventData, ConditionState, Event, Inventory, IsolationEventData, IsolationSource, Section,
    Severity, ThreatEventData,
};
use kajigger_common::timefmt::parse_rfc3339;
use serde_json::json;

use crate::conditions::{self, Condition, EdgeDetector};
use crate::core::Core;
use crate::defender::Threat;

/// Waits for `duration`, a policy change, or shutdown. Returns false on shutdown.
async fn wait(core: &Core, duration: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => true,
        _ = core.policy_changed.notified() => true,
        _ = core.stop.canceled() => false,
    }
}

/// Waits for `duration` or shutdown only.
async fn sleep(core: &Core, duration: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => true,
        _ = core.stop.canceled() => false,
    }
}

// ------------------------------------------------------- Defender policy

/// Whether the Defender preferences should be applied now: after a policy change, and once a day to correct drift. When
/// Defender did not take them (`failures` times in a row), 10 minutes later, then after 20, 40, and so on up to a day:
/// where Defender is off for good, that ends as the daily correction.
pub fn antivirus_apply_due(
    manage: bool,
    policy_version: u64,
    applied_version: Option<u64>,
    applied_at: Option<&str>,
    failures: u32,
    now: time::OffsetDateTime,
) -> bool {
    if !manage {
        return false;
    }
    if applied_version != Some(policy_version) {
        return true;
    }
    match applied_at.and_then(parse_rfc3339) {
        Some(at) => {
            let day = time::Duration::hours(24);
            let wait = match failures {
                0 => day,
                n => time::Duration::minutes(10_i64 << (n - 1).min(8)).min(day),
            };
            kajigger_common::timefmt::period_passed(at, now, wait)
        }
        None => true,
    }
}

pub async fn antivirus_policy(core: Arc<Core>) {
    loop {
        if core.is_approved() && !core.safe.is_enabled() {
            let policy = core.policy();
            let (version, at, failures) = {
                let state = core.state.lock().unwrap_or_else(|e| e.into_inner());
                (state.av_applied_version, state.av_applied_at.clone(), state.av_apply_failures)
            };
            if antivirus_apply_due(
                policy.config.antivirus.manage,
                policy.version,
                version,
                at.as_deref(),
                failures,
                time::OffsetDateTime::now_utc(),
            ) {
                core.apply_antivirus_policy().await;
                // A policy that came meanwhile woke nobody: this loop was not waiting. It does not have to wait 10 minutes.
                if core.policy().version != policy.version && !core.stop.is_canceled() {
                    continue;
                }
            }
        }
        if !wait(&core, Duration::from_secs(600)).await {
            return;
        }
    }
}

/// Asks for the antivirus once more after a report that was held back (section 4.4), and for nothing else.
pub async fn antivirus_again(core: Arc<Core>) {
    let mut asking = None;
    while sleep(&core, Duration::from_secs(30)).await {
        antivirus_round(&core, &mut asking);
    }
}

/// One look at the clock. It does not wait for the question it starts: a gap between two looks means that the computer
/// slept. Without a connection nothing is asked, and the question stays due.
fn antivirus_round(core: &Arc<Core>, asking: &mut Option<tokio::task::JoinHandle<()>>) {
    if core.antivirus_due() && asking.as_ref().is_none_or(|t| t.is_finished()) {
        let core = core.clone();
        *asking = Some(tokio::spawn(async move {
            core.send_inventory(&[Section::Antivirus]).await
        }));
    }
}

// --------------------------------------------------------- threat polling

/// Active threats that have not been reported before.
pub fn new_active_threats<'a>(threats: &'a [Threat], seen: &BTreeSet<String>) -> Vec<&'a Threat> {
    threats
        .iter()
        .filter(|t| t.status == "active" && !seen.contains(&t.threat_key))
        .collect()
}

/// The reported-threat memory after a poll: everything active now, so a
/// threat that goes away and comes back later is reported again.
pub fn remember_threats(threats: &[Threat]) -> BTreeSet<String> {
    threats
        .iter()
        .filter(|t| t.status == "active")
        .map(|t| t.threat_key.clone())
        .take(2000)
        .collect()
}

/// Every detection with its status, to compare one poll with the next.
pub fn threat_states(threats: &[Threat]) -> BTreeSet<String> {
    threats
        .iter()
        .take(2000)
        .map(|t| format!("{}|{}", t.threat_key, t.status))
        .collect()
}

fn threat_severity(severity: &str) -> Severity {
    match severity {
        "severe" | "high" => Severity::Error,
        _ => Severity::Warning,
    }
}

/// Consecutive failed threat polls. A poll that keeps failing also disables threat-triggered lockdown, so it
/// must show in the log, but not with a line every minute.
#[derive(Debug, Default)]
pub struct FailureStreak {
    count: u32,
}

impl FailureStreak {
    /// Failures before the first warning.
    const WARN_AFTER: u32 = 3;
    /// Then one warning per this many failures (about an hour at the default poll interval).
    const WARN_EVERY: u32 = 60;

    /// Notes a failure; true when this one should be logged as a warning.
    pub fn failed(&mut self) -> bool {
        self.count = self.count.saturating_add(1);
        self.count == Self::WARN_AFTER
            || (self.count > Self::WARN_AFTER && (self.count - Self::WARN_AFTER).is_multiple_of(Self::WARN_EVERY))
    }

    /// Notes a success; returns how many failures came before it, when they were warned about.
    pub fn succeeded(&mut self) -> Option<u32> {
        let before = std::mem::take(&mut self.count);
        (before >= Self::WARN_AFTER).then_some(before)
    }
}

async fn poll_threats(core: &Arc<Core>, streak: &mut FailureStreak) {
    let threats = match crate::defender::detections().await {
        Ok(Some(t)) => t,
        // Defender is not present on this machine.
        Ok(None) => return,
        Err(e) => {
            if streak.failed() {
                log::warn!(
                    target: "defender",
                    "threat polling has failed {} times in a row, so new threats are not reported and do not trigger lockdown: {e:#}",
                    streak.count
                );
            } else {
                log::debug!(target: "defender", "threat poll failed: {e:#}");
            }
            return;
        }
    };
    if let Some(failures) = streak.succeeded() {
        log::info!(target: "defender", "threat polling works again after {failures} failed polls");
    }
    let seen = core
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .seen_threats
        .clone();
    let fresh = new_active_threats(&threats, &seen);
    let remembered = remember_threats(&threats);
    let states = threat_states(&threats);
    let states_changed = core.state.lock().unwrap_or_else(|e| e.into_inner()).threat_states != states;
    if fresh.is_empty() {
        if states_changed {
            // Something changed that is not a new active threat: Defender
            // quarantined a detection on its own, or an action took effect.
            // The server should not have to wait for the hourly inventory.
            core.send_volatile(AgentMessage::Inventory(Inventory {
                section: Section::Threats,
                data: json!({ "items": threats }),
            }));
            log::info!(target: "defender", "the detection list changed; threats inventory sent");
        }
        if states_changed || remembered != seen {
            core.with_state(|s| {
                s.seen_threats = remembered;
                s.threat_states = states;
            });
        }
        return;
    }

    let rule = core.policy().config.antivirus.on_threat.lockdown;
    let mut isolate_for: Option<String> = None;
    for threat in &fresh {
        core.emit_event(Event::threat_detected(
            threat_severity(&threat.severity),
            format!("Threat detected: {}", threat.name),
            &ThreatEventData {
                threat_key: threat.threat_key.clone(),
                name: threat.name.clone(),
                severity: threat.severity.clone(),
            },
        ));
        if isolate_for.is_none() && rule.matches(&threat.severity) {
            isolate_for = Some(threat.name.clone());
        }
    }
    // The event is followed at once by the full list. Both take the durable
    // path, which keeps them in this order.
    core.send_durable(AgentMessage::Inventory(Inventory {
        section: Section::Threats,
        data: json!({ "items": threats }),
    }));
    core.with_state(|s| {
        s.seen_threats = remembered;
        s.threat_states = states;
    });

    if let Some(name) = isolate_for {
        // Policy says: isolate now, without waiting for the server.
        core.set_isolation(true, IsolationSource::Policy, &format!("Threat detected: {name}"))
            .await;
    }
}

pub async fn threat_poller(core: Arc<Core>) {
    // Let the session come up first.
    if !sleep(&core, Duration::from_secs(20)).await {
        return;
    }
    let mut streak = FailureStreak::default();
    loop {
        if core.is_approved() {
            poll_threats(&core, &mut streak).await;
        }
        let interval = core.policy().config.agent.threat_poll();
        if !sleep(&core, interval).await {
            return;
        }
    }
}

// -------------------------------------------------------------- conditions

async fn evaluate_conditions(core: &Arc<Core>, detector: &mut EdgeDetector) {
    let policy = core.policy();
    let specs = &policy.config.conditions;
    detector.sync(specs);
    if specs.is_empty() {
        return;
    }
    let parsed: Vec<(usize, Condition)> = conditions::usable(specs);

    let needs_processes = parsed.iter().any(|(_, c)| matches!(c, Condition::Process { .. }));
    let process_names = if needs_processes {
        tokio::task::spawn_blocking(conditions::running_process_names)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let event_conditions: Vec<(String, Condition)> = parsed
        .iter()
        .filter(|(_, c)| matches!(c, Condition::EventLog { .. }))
        .map(|(i, c)| (specs[*i].id.clone(), c.clone()))
        .collect();
    let event_counts = conditions::event_counts(&event_conditions).await;

    let now = Instant::now();
    let mut changed = false;
    for (index, condition) in &parsed {
        let spec = &specs[*index];
        let (observation, description) = match condition {
            Condition::Service { name, state, .. } => {
                let name_for_thread = name.clone();
                let status = tokio::task::spawn_blocking(move || conditions::service_status(&name_for_thread))
                    .await
                    .unwrap_or_else(|_| "unknown".to_string());
                if status == "unknown" {
                    continue;
                }
                (
                    conditions::observe_service(state, &status),
                    format!("Service {name} is {status}"),
                )
            }
            Condition::Process { name, running, .. } => {
                let is_running = process_names.iter().any(|p| conditions::process_name_matches(name, p));
                let text = if is_running { "running" } else { "not running" };
                (
                    conditions::observe_process(*running, is_running),
                    format!("Process {name} is {text}"),
                )
            }
            Condition::EventLog {
                log,
                count,
                window_minutes,
                ..
            } => {
                // A log that could not be read says nothing either way.
                let Some(Some(found)) = event_counts.get(&spec.id).copied() else {
                    continue;
                };
                (
                    conditions::observe_event_count(*count, found),
                    format!("{found} matching events in the {log} log in the last {window_minutes} minutes"),
                )
            }
        };
        if let Some(edge) = detector.observe(spec, &observation, conditions::hold_time(condition), now) {
            changed = true;
            let (severity, message) = match edge.state {
                ConditionState::Triggered => (Severity::Warning, description),
                ConditionState::Reset => (Severity::Success, format!("{description} (condition reset)")),
            };
            core.emit_event(Event::condition(
                severity,
                message,
                &ConditionEventData {
                    condition_id: edge.condition_id,
                    state: edge.state,
                    value: edge.value,
                },
            ));
        }
    }
    let triggered = detector.triggered();
    if changed
        || core
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .triggered_conditions
            != triggered
    {
        core.with_state(|s| s.triggered_conditions = triggered);
    }
}

pub async fn condition_monitor(core: Arc<Core>) {
    let mut detector = EdgeDetector::default();
    {
        let saved = core
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .triggered_conditions
            .clone();
        detector.restore(&saved, &core.policy().config.conditions);
    }
    loop {
        if core.is_approved() {
            evaluate_conditions(&core, &mut detector).await;
        }
        if !sleep(&core, conditions::CHECK_INTERVAL).await {
            return;
        }
    }
}

// ---------------------------------------------------------------- lockdown

/// Whether the refresh should report that isolation stopped holding: once when a policy starts keeping it from
/// holding on the networks in use (the machine joined a network whose firewall profile Group Policy keeps off,
/// for example), not again every five minutes, and again after it held in between. `reported` is the problem last
/// reported: a different one (a lockdown removed by hand on top of a policy problem already reported, which the
/// lockdown says only once) is reported too, not taken for the one already known.
pub fn lapse_to_report(reported: &mut Option<String>, problem_now: Option<&str>) -> Option<String> {
    match problem_now {
        Some(problem) if reported.as_deref() != Some(problem) => {
            *reported = Some(problem.to_string());
            Some(format!("Isolation does not hold on the networks in use now: {problem}"))
        }
        Some(_) => None,
        None => {
            *reported = None;
            None
        }
    }
}

/// Resolves host names again every five minutes while isolated.
pub async fn lockdown_refresh(core: Arc<Core>) {
    let mut lapse_reported: Option<String> = None;
    loop {
        if !wait(&core, crate::lockdown::REFRESH_INTERVAL).await {
            return;
        }
        if !core.lockdown.is_isolated() {
            lapse_reported = None;
            continue;
        }
        if !core.refresh_lockdown().await {
            continue;
        }
        // Isolation was allowed because the policy that keeps a firewall profile open applied only to networks not
        // in use; on such a network now, containment has lapsed, and the server must hear it.
        let manager = core.lockdown.clone();
        if let Ok(Ok(found)) = tokio::task::spawn_blocking(move || manager.enforcement()).await {
            // When the networks in use could not be read, every profile was counted, and a problem found that
            // way is a guess: this round reports nothing and leaves what was already reported as it is.
            let lapse = if found.in_use_known {
                lapse_to_report(&mut lapse_reported, found.now.as_deref())
            } else {
                None
            };
            if let Some(message) = lapse {
                log::error!(target: "lockdown", "{message}");
                core.emit_event(Event::isolation_changed(
                    Severity::Error,
                    message.clone(),
                    &IsolationEventData {
                        isolated: core.isolation_actual(),
                        source: IsolationSource::Server,
                        reason: message,
                    },
                ));
            }
        }
        core.write_tray_status();
    }
}

// -------------------------------------------------------------------- tray

/// Starts the tray helper in every user session that does not have one
/// (service mode only; at start, when a session appears, and once a minute).
#[cfg(windows)]
pub async fn tray_launcher(core: Arc<Core>) {
    use kajigger_common::paths::TRAY_EXE;
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    // Without the optional tray helper this task waits, looking again every few minutes, instead of returning: the
    // task supervisor would start it again every 5 seconds and fill the log (D3-10).
    let mut told = false;
    let tray = loop {
        match std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(TRAY_EXE)))
        {
            Some(p) if p.is_file() => break p,
            _ => {
                if !told {
                    log::info!(target: "tray", "the tray helper is not installed next to the agent");
                    told = true;
                }
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {}
                    _ = core.stop.canceled() => return,
                }
            }
        }
    };
    loop {
        if core.policy().config.tray.enabled {
            let tray_path = tray.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut system = System::new();
                system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
                let sessions_with_tray: Vec<u32> = system
                    .processes()
                    .values()
                    .filter(|p| p.name().to_string_lossy().eq_ignore_ascii_case(TRAY_EXE))
                    .filter_map(|p| p.session_id().map(|s| s.as_u32()))
                    .collect();
                for session in crate::platform::user_sessions() {
                    if !session.active || sessions_with_tray.contains(&session.id) {
                        continue;
                    }
                    match crate::proc::spawn_in_session(session.id, &tray_path) {
                        Ok(()) => log::info!(target: "tray", "started the tray helper in session {}", session.id),
                        Err(e) => {
                            log::warn!(target: "tray", "could not start the tray helper in session {}: {e}", session.id)
                        }
                    }
                }
            })
            .await;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = core.session_changed.notified() => {
                // The shell needs a moment before a notification icon can be added.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            _ = core.stop.canceled() => return,
        }
    }
}

#[cfg(not(windows))]
pub async fn tray_launcher(_core: Arc<Core>) {}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::defender::silence::fake::{off, on, silent, FakeSource};
    use kajigger_common::protocol::AgentMessage;

    fn connect(core: &Core) {
        core.set_connected(true);
        core.set_approval(kajigger_common::protocol::Approval::Approved);
    }

    /// Everything the core sent since the last look.
    async fn sent(core: &Core) -> Vec<AgentMessage> {
        let mut queue = core.volatile_rx.lock().await;
        std::iter::from_fn(|| queue.try_recv().ok()).collect()
    }

    /// A connected agent whose task for the second question runs.
    fn agent(source: &FakeSource, prepare: impl FnOnce(&kajigger_common::paths::Paths)) -> Arc<Core> {
        let core = crate::core::testing::core_with_antivirus(source.clone(), prepare);
        connect(&core);
        tokio::spawn(antivirus_again(core.clone()));
        core
    }

    fn stop(core: &Core) {
        core.stop.cancel();
        crate::core::testing::cleanup(core);
    }

    /// Lets `minutes` pass, for the made-up computer and for the agent.
    async fn minutes(source: &FakeSource, minutes: i64) {
        for _ in 0..minutes * 2 {
            source.pass(30);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    /// The one antivirus report among what was sent, and nothing else.
    fn only_antivirus(sent: &[AgentMessage]) -> serde_json::Value {
        match sent {
            [AgentMessage::Inventory(i)] if i.section == Section::Antivirus => i.data.clone(),
            other => panic!("sent {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_back_antivirus_report_is_asked_for_once_more_and_sent_as_it_is() {
        for (second, on) in [(on(), true), (silent(), false)] {
            let source = FakeSource::new(&[silent(), second]);
            let core = agent(&source, |_| {});
            core.send_inventory(&[Section::Antivirus]).await;
            assert!(sent(&core).await.is_empty(), "held back");
            minutes(&source, 19).await;
            assert!(sent(&core).await.is_empty() && source.asked().len() == 1, "too early");
            minutes(&source, 7).await;
            let report = only_antivirus(&sent(&core).await);
            assert_eq!(report["status"]["realtime_enabled"] == true, on, "{report}");
            assert_eq!(report["status_error"].is_string(), !on, "{report}");
            minutes(&source, 24 * 60).await;
            assert!(sent(&core).await.is_empty(), "one repeat, not a loop");
            assert_eq!(source.asked().len(), 2);
            stop(&core);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_defender_that_says_it_is_not_running_is_asked_again_5_minutes_later() {
        for (second, running) in [(on(), true), (off(), false)] {
            let source = FakeSource::new(&[on(), off(), second]);
            let core = agent(&source, |_| {});
            core.send_inventory(&[Section::Antivirus]).await;
            only_antivirus(&sent(&core).await);
            core.send_inventory(&[Section::Antivirus]).await;
            minutes(&source, 4).await;
            assert!(sent(&core).await.is_empty() && source.asked().len() == 2, "held back");
            minutes(&source, 2).await;
            let report = only_antivirus(&sent(&core).await);
            assert_eq!(report["status"]["running_mode"] != "Not running", running, "{report}");
            // One repeat, and from then on every inventory says so at once.
            minutes(&source, 24 * 60).await;
            assert!(sent(&core).await.is_empty() && source.asked().len() == 3);
            core.send_inventory(&[Section::Antivirus]).await;
            only_antivirus(&sent(&core).await);
            stop(&core);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_antivirus_question_waits_for_the_connection() {
        let source = FakeSource::new(&[silent()]);
        let core = agent(&source, |_| {});
        core.send_inventory(&[Section::Antivirus]).await;
        core.set_connected(false);
        minutes(&source, 90).await;
        assert_eq!(source.asked().len(), 1);
        connect(&core);
        minutes(&source, 1).await;
        assert!(only_antivirus(&sent(&core).await)["status"].is_null());

        // Lost while the answer was on its way: the inventory of the next connection says so at once.
        core.set_connected(false);
        connect(&core);
        core.send_inventory(&[Section::Antivirus]).await;
        assert!(only_antivirus(&sent(&core).await)["status"].is_null());
        stop(&core);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_antivirus_question_survives_a_restart() {
        // The agent alone starts again after 10 minutes, or the computer after a night.
        for (off, wait) in [(0, 10), (14 * 3600, 19)] {
            let source = FakeSource::new(&[silent()]);
            let before = agent(&source, |_| {});
            before.send_inventory(&[Section::Antivirus]).await;
            minutes(&source, 10).await;
            if off > 0 {
                source.restart(off);
            }
            let state = before.paths.state_file();
            let core = agent(&source, |paths| {
                std::fs::copy(&state, paths.state_file()).expect("the stored state");
            });
            stop(&before);
            minutes(&source, wait - 1).await;
            assert!(sent(&core).await.is_empty(), "too early");
            minutes(&source, 8).await;
            assert!(only_antivirus(&sent(&core).await)["status"].is_null());
            stop(&core);
        }
    }

    /// A day of a laptop that is opened for `awake` minutes every hour: at each waking it connects and sends an
    /// inventory. Returns the antivirus reports with the number of the waking.
    async fn a_day_in_pieces(source: &FakeSource, awake: i64) -> Vec<(i64, serde_json::Value)> {
        let core = agent(source, |_| {});
        let mut reports = Vec::new();
        for waking in 1..=24 {
            connect(&core);
            core.send_inventory(&[Section::Antivirus]).await;
            minutes(source, awake).await;
            for message in sent(&core).await {
                reports.push((waking, only_antivirus(&[message])));
            }
            core.set_connected(false);
            source.sleep((60 - awake) * 60);
        }
        stop(&core);
        reports
    }

    #[tokio::test(start_paused = true)]
    async fn a_laptop_opened_for_minutes_at_a_time_reports_a_stopped_defender() {
        // Opened for a quarter of an hour, for 20 minutes, and for 8.
        for (awake, latest) in [(15, 2), (20, 2), (8, 4)] {
            let reports = a_day_in_pieces(&FakeSource::new(&[silent()]), awake).await;
            let first = reports.first().map(|r| r.0);
            assert!(first.is_some_and(|w| w <= latest), "{awake} minutes: first reported at waking {first:?}");
            assert!(reports.iter().all(|(_, report)| report["status"].is_null()));
            assert_eq!(reports.last().map(|r| r.0), Some(24), "each inventory says so after that");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_defender_that_needs_minutes_after_each_waking_is_not_reported_as_silent() {
        for awake in [8, 15, 20] {
            let source = FakeSource::new(&[on()]).busy_after_waking(4 * 60);
            let reports = a_day_in_pieces(&source, awake).await;
            assert!(!reports.is_empty(), "{awake} minutes: its answer goes out");
            for (waking, report) in reports {
                assert_eq!(report["status"]["realtime_enabled"], true, "{awake} minutes, waking {waking}");
            }
        }
    }

    /// A lapse of isolation is reported once, not at every five-minute refresh, and again after it held in between.
    #[test]
    fn a_lapse_of_isolation_is_reported_once() {
        let mut reported = None;
        assert_eq!(lapse_to_report(&mut reported, None), None);
        let first = lapse_to_report(
            &mut reported,
            Some("a policy keeps the firewall off for the Domain profile"),
        );
        assert!(first.expect("reported").contains("Domain profile"));
        assert_eq!(
            lapse_to_report(
                &mut reported,
                Some("a policy keeps the firewall off for the Domain profile")
            ),
            None
        );
        assert_eq!(lapse_to_report(&mut reported, None), None);
        assert!(lapse_to_report(&mut reported, Some("again")).is_some());

        // A lockdown removed by hand while a policy problem was already reported: the lockdown says so once, and
        // that report must not be taken for the one already made.
        let policy = "a policy keeps the firewall off for the Public profile";
        let mut reported = None;
        assert!(lapse_to_report(&mut reported, Some(policy)).is_some());
        let gone = format!("the lockdown was removed from the firewall; also, {policy}");
        let message = lapse_to_report(&mut reported, Some(&gone)).expect("the removal is reported");
        assert!(message.contains("removed"));
        assert_eq!(lapse_to_report(&mut reported, Some(&gone)), None);
    }

    #[test]
    fn a_failing_threat_poll_is_warned_about_but_not_every_minute() {
        let mut streak = FailureStreak::default();
        let warned: Vec<u32> = (1..=200u32).filter(|_| streak.failed()).collect();
        assert_eq!(warned, vec![3, 63, 123, 183]);
        assert_eq!(streak.succeeded(), Some(200), "the recovery is noted");
        assert_eq!(streak.succeeded(), None);
        assert!(!streak.failed() && !streak.failed());
        assert_eq!(streak.succeeded(), None, "two failures were never warned about");
    }

    fn threat(key: &str, status: &str, severity: &str) -> Threat {
        Threat {
            threat_key: key.into(),
            name: format!("Threat {key}"),
            severity: severity.into(),
            category: "trojan".into(),
            status: status.into(),
            resources: vec![],
            process_name: String::new(),
            user_name: String::new(),
            action: "quarantine".into(),
            detected_at: None,
        }
    }

    #[test]
    fn only_new_active_threats_are_reported() {
        let threats = vec![
            threat("1:a", "active", "severe"),
            threat("2:b", "quarantined", "high"),
            threat("3:c", "active", "low"),
            threat("4:d", "removed", "severe"),
        ];
        let mut seen = BTreeSet::new();
        let fresh: Vec<&str> = new_active_threats(&threats, &seen)
            .iter()
            .map(|t| t.threat_key.as_str())
            .collect();
        assert_eq!(fresh, vec!["1:a", "3:c"]);

        seen = remember_threats(&threats);
        assert!(
            new_active_threats(&threats, &seen).is_empty(),
            "nothing is reported twice"
        );

        // 1:a is cleaned and later becomes active again: it is new again.
        let cleaned = vec![threat("1:a", "quarantined", "severe"), threat("3:c", "active", "low")];
        seen = remember_threats(&cleaned);
        assert_eq!(seen.len(), 1);
        assert_eq!(new_active_threats(&threats, &seen).len(), 1);
    }

    #[test]
    fn status_changes_are_noticed_between_polls() {
        let first = vec![threat("1:a", "active", "severe")];
        let quarantined = vec![threat("1:a", "quarantined", "severe")];
        let more = vec![
            threat("1:a", "quarantined", "severe"),
            threat("2:b", "quarantined", "low"),
        ];
        assert_ne!(
            threat_states(&first),
            threat_states(&quarantined),
            "same detection, new status"
        );
        assert_ne!(
            threat_states(&quarantined),
            threat_states(&more),
            "a detection Defender already dealt with"
        );
        assert_eq!(threat_states(&more), threat_states(&more.clone()));
        assert!(threat_states(&[]).is_empty());
    }

    #[test]
    fn defender_policy_schedule() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let stamp = |hours_ago: i64| kajigger_common::timefmt::format_rfc3339(now - time::Duration::hours(hours_ago));
        assert!(
            !antivirus_apply_due(false, 5, None, None, 0, now),
            "never when manage is off"
        );
        assert!(antivirus_apply_due(true, 5, None, None, 0, now), "first time");
        assert!(
            antivirus_apply_due(true, 5, Some(4), Some(&stamp(1)), 0, now),
            "policy changed"
        );
        assert!(
            !antivirus_apply_due(true, 5, Some(5), Some(&stamp(1)), 0, now),
            "applied recently"
        );
        assert!(
            antivirus_apply_due(true, 5, Some(5), Some(&stamp(25)), 0, now),
            "daily drift correction"
        );
        assert!(antivirus_apply_due(true, 5, Some(5), Some("garbage"), 0, now));

        // Defender did not take them: soon again, then less and less often.
        let minutes = |m: i64| (now - time::Duration::minutes(m)).format(&time::format_description::well_known::Rfc3339).expect("a time");
        for (failures, wait) in [(1, 10), (2, 20), (3, 40), (7, 640), (8, 1280), (9, 1440), (4_000_000_000, 1440)] {
            assert!(!antivirus_apply_due(true, 5, Some(5), Some(&minutes(wait - 1)), failures, now), "{failures}");
            assert!(antivirus_apply_due(true, 5, Some(5), Some(&minutes(wait)), failures, now), "{failures}");
        }
    }

    #[test]
    fn threat_event_severity() {
        assert_eq!(threat_severity("severe"), Severity::Error);
        assert_eq!(threat_severity("high"), Severity::Error);
        assert_eq!(threat_severity("low"), Severity::Warning);
        assert_eq!(threat_severity("unknown"), Severity::Warning);
    }
}
