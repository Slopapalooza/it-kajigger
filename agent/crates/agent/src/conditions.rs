//! Agent-evaluated conditions (protocol section 4.3): services, processes,
//! and event log counts, checked once a minute with triggered/reset edges.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use kajigger_common::policy::ConditionSpec;
use kajigger_common::protocol::ConditionState;
use kajigger_common::validate::{
    is_valid_event_log_name, is_valid_event_source, is_valid_process_name, is_valid_service_name,
};
use serde::Deserialize;
use serde_json::Value;

pub const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// A condition after validation.
#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    Service {
        name: String,
        state: String,
        duration: Duration,
    },
    Process {
        name: String,
        running: bool,
        duration: Duration,
    },
    EventLog {
        log: String,
        source: String,
        event_ids: Vec<u32>,
        count: u64,
        window_minutes: u64,
    },
}

#[derive(Deserialize)]
struct ServiceParams {
    name: String,
    #[serde(default = "default_stopped")]
    state: String,
    #[serde(default)]
    duration_minutes: u64,
}

fn default_stopped() -> String {
    "stopped".to_string()
}

#[derive(Deserialize)]
struct ProcessParams {
    name: String,
    state: String,
    #[serde(default)]
    duration_minutes: u64,
}

#[derive(Deserialize)]
struct EventLogParams {
    log: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    event_ids: Vec<u32>,
    #[serde(default = "one")]
    count: u64,
    #[serde(default = "sixty")]
    window_minutes: u64,
}

fn one() -> u64 {
    1
}
fn sixty() -> u64 {
    60
}

const MAX_MINUTES: u64 = 7 * 24 * 60;
/// Conditions evaluated per check. Each one costs a service query or a part of an event log
/// query every minute; a policy can list more only by mistake.
pub const MAX_CONDITIONS: usize = 256;

/// Validates one condition from the policy.
pub fn parse(spec: &ConditionSpec) -> Result<Condition, String> {
    if spec.id.is_empty() || spec.id.len() > 128 {
        return Err("invalid condition id".to_string());
    }
    let bad = |e: serde_json::Error| format!("invalid parameters: {e}");
    match spec.kind.as_str() {
        "service" => {
            let p: ServiceParams = serde_json::from_value(spec.params.clone()).map_err(bad)?;
            if !is_valid_service_name(&p.name) {
                return Err("invalid service name".to_string());
            }
            if !matches!(p.state.as_str(), "stopped" | "running") {
                return Err("service state must be stopped or running".to_string());
            }
            Ok(Condition::Service {
                name: p.name,
                state: p.state,
                duration: Duration::from_secs(p.duration_minutes.min(MAX_MINUTES) * 60),
            })
        }
        "process" => {
            let p: ProcessParams = serde_json::from_value(spec.params.clone()).map_err(bad)?;
            if !is_valid_process_name(&p.name) {
                return Err("invalid process name".to_string());
            }
            let running = match p.state.as_str() {
                "running" => true,
                "not_running" => false,
                _ => return Err("process state must be running or not_running".to_string()),
            };
            Ok(Condition::Process {
                name: p.name,
                running,
                duration: Duration::from_secs(p.duration_minutes.min(MAX_MINUTES) * 60),
            })
        }
        "event_log" => {
            let p: EventLogParams = serde_json::from_value(spec.params.clone()).map_err(bad)?;
            if !is_valid_event_log_name(&p.log) {
                return Err("invalid event log name".to_string());
            }
            if !is_valid_event_source(&p.source) {
                return Err("invalid event source".to_string());
            }
            if p.event_ids.len() > 50 {
                return Err("too many event ids".to_string());
            }
            // Event ids are 16-bit. A larger number would make the query script fail as a whole, and
            // with it every other event log condition.
            if p.event_ids.iter().any(|id| *id > u32::from(u16::MAX)) {
                return Err("event ids must be between 0 and 65535".to_string());
            }
            Ok(Condition::EventLog {
                log: p.log,
                source: p.source,
                event_ids: p.event_ids,
                count: p.count.max(1),
                window_minutes: p.window_minutes.clamp(1, MAX_MINUTES),
            })
        }
        other => Err(format!("unknown condition type {other:?}")),
    }
}

/// The policy's conditions that can be evaluated, with their index in `specs`: valid ones, each id
/// once (two conditions with one id would share one state and report an edge every minute), and at
/// most [`MAX_CONDITIONS`].
pub fn usable(specs: &[ConditionSpec]) -> Vec<(usize, Condition)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        if out.len() >= MAX_CONDITIONS {
            log::warn!(target: "conditions", "the policy lists more than {MAX_CONDITIONS} conditions; the rest are not checked");
            break;
        }
        match parse(spec) {
            Ok(_) if !seen.insert(spec.id.as_str()) => {
                log::warn!(target: "conditions", "condition id {:?} is used more than once; only the first is checked", spec.id);
            }
            Ok(c) => out.push((i, c)),
            Err(e) => log::debug!(target: "conditions", "condition {} is not usable: {e}", spec.id),
        }
    }
    out
}

/// What one check observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// Whether the watched situation holds right now.
    pub matched: bool,
    /// What was seen, for the event's `value`.
    pub value: String,
}

/// An edge to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub condition_id: String,
    pub state: ConditionState,
    pub value: String,
}

#[derive(Debug, Clone)]
struct Track {
    fingerprint: String,
    matched_since: Option<Instant>,
    triggered: bool,
}

/// Remembers each condition's state and reports only changes.
#[derive(Debug, Default)]
pub struct EdgeDetector {
    tracks: HashMap<String, Track>,
}

impl EdgeDetector {
    /// Restores which conditions were triggered before a restart, so they
    /// are not reported a second time.
    pub fn restore(&mut self, triggered: &BTreeMap<String, bool>, specs: &[ConditionSpec]) {
        for spec in specs {
            if triggered.get(&spec.id).copied().unwrap_or(false) {
                self.tracks.insert(
                    spec.id.clone(),
                    Track {
                        fingerprint: fingerprint(spec),
                        matched_since: None,
                        triggered: true,
                    },
                );
            }
        }
    }

    /// The ids that are currently triggered.
    pub fn triggered(&self) -> BTreeMap<String, bool> {
        self.tracks
            .iter()
            .filter(|(_, t)| t.triggered)
            .map(|(id, _)| (id.clone(), true))
            .collect()
    }

    /// Forgets conditions that are no longer in the policy and resets those
    /// whose definition changed.
    pub fn sync(&mut self, specs: &[ConditionSpec]) {
        let current: HashMap<&str, String> = specs.iter().map(|s| (s.id.as_str(), fingerprint(s))).collect();
        self.tracks
            .retain(|id, track| current.get(id.as_str()).is_some_and(|f| *f == track.fingerprint));
    }

    /// Feeds one observation. `hold` is how long the situation must last
    /// before the condition triggers. Returns an edge when the state changed.
    pub fn observe(
        &mut self,
        spec: &ConditionSpec,
        observation: &Observation,
        hold: Duration,
        now: Instant,
    ) -> Option<Edge> {
        let track = self.tracks.entry(spec.id.clone()).or_insert_with(|| Track {
            fingerprint: fingerprint(spec),
            matched_since: None,
            triggered: false,
        });
        if observation.matched {
            let since = *track.matched_since.get_or_insert(now);
            if !track.triggered && now.duration_since(since) >= hold {
                track.triggered = true;
                return Some(Edge {
                    condition_id: spec.id.clone(),
                    state: ConditionState::Triggered,
                    value: observation.value.clone(),
                });
            }
            None
        } else {
            track.matched_since = None;
            if track.triggered {
                track.triggered = false;
                return Some(Edge {
                    condition_id: spec.id.clone(),
                    state: ConditionState::Reset,
                    value: observation.value.clone(),
                });
            }
            None
        }
    }
}

fn fingerprint(spec: &ConditionSpec) -> String {
    format!("{}|{}", spec.kind, spec.params)
}

/// How long a condition must hold before it triggers.
pub fn hold_time(condition: &Condition) -> Duration {
    match condition {
        Condition::Service { duration, .. } | Condition::Process { duration, .. } => *duration,
        // The window is part of the query itself.
        Condition::EventLog { .. } => Duration::ZERO,
    }
}

/// Compares a process name the way the policy means it: without case and
/// with or without the `.exe` suffix.
pub fn process_name_matches(wanted: &str, actual: &str) -> bool {
    let strip = |s: &str| s.to_ascii_lowercase().trim_end_matches(".exe").to_string();
    strip(wanted) == strip(actual)
}

/// Evaluates a service condition from the service's current status
/// (`running`, `stopped`, ..., or `not_found`).
pub fn observe_service(wanted_state: &str, status: &str) -> Observation {
    Observation {
        matched: status == wanted_state,
        value: status.to_string(),
    }
}

pub fn observe_process(want_running: bool, is_running: bool) -> Observation {
    Observation {
        matched: want_running == is_running,
        value: if is_running { "running" } else { "not_running" }.to_string(),
    }
}

pub fn observe_event_count(threshold: u64, count: u64) -> Observation {
    Observation {
        matched: count >= threshold,
        value: count.to_string(),
    }
}

// ------------------------------------------------------------ live probes

/// Current status of a Windows service.
#[cfg(windows)]
pub fn service_status(name: &str) -> String {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown".to_string();
    };
    let Ok(service) = manager.open_service(name, ServiceAccess::QUERY_STATUS) else {
        return "not_found".to_string();
    };
    match service.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Running) => "running",
        Ok(ServiceState::Stopped) => "stopped",
        Ok(ServiceState::StartPending) => "start_pending",
        Ok(ServiceState::StopPending) => "stop_pending",
        Ok(ServiceState::Paused) => "paused",
        Ok(ServiceState::PausePending) => "pause_pending",
        Ok(ServiceState::ContinuePending) => "continue_pending",
        Err(_) => "unknown",
    }
    .to_string()
}

#[cfg(not(windows))]
pub fn service_status(_name: &str) -> String {
    "unknown".to_string()
}

/// Names of all running processes.
pub fn running_process_names() -> Vec<String> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    system
        .processes()
        .values()
        .map(|p| p.name().to_string_lossy().into_owned())
        .collect()
}

const EVENT_COUNT_SCRIPT: &str = r#"
$doc = $env:KJ_EVENT_QUERIES | ConvertFrom-Json
$counts = @{}
foreach ($q in @($doc.queries)) {
    $filter = @{ LogName = [string]$q.log; StartTime = (Get-Date).AddMinutes(-[int]$q.window_minutes) }
    if ([string]$q.source) { $filter['ProviderName'] = [string]$q.source }
    $ids = @($q.event_ids | ForEach-Object { [int]$_ })
    if ($ids.Count -gt 0) { $filter['Id'] = $ids }
    $n = 0
    try {
        $n = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 10000 -ErrorAction Stop).Count
    } catch {
        # "No events were found" is the normal empty answer; anything else is unknown.
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $n = -1 }
    }
    $counts[[string]$q.id] = $n
}
@{ counts = $counts } | ConvertTo-Json -Depth 3 -Compress
"#;

/// Counts matching events for every event log condition in one query run.
/// A count of `None` means the log could not be read.
pub async fn event_counts(conditions: &[(String, Condition)]) -> HashMap<String, Option<u64>> {
    let queries: Vec<Value> = conditions
        .iter()
        .filter_map(|(id, c)| match c {
            Condition::EventLog {
                log,
                source,
                event_ids,
                window_minutes,
                ..
            } => Some(serde_json::json!({
                "id": id, "log": log, "source": source, "event_ids": event_ids, "window_minutes": window_minutes,
            })),
            _ => None,
        })
        .collect();
    if queries.is_empty() {
        return HashMap::new();
    }
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        counts: HashMap<String, i64>,
    }
    let env = [(
        "KJ_EVENT_QUERIES",
        serde_json::json!({ "queries": queries }).to_string(),
    )];
    match crate::ps::run_json::<Doc>(EVENT_COUNT_SCRIPT, &env, Duration::from_secs(120)).await {
        Ok(doc) => doc
            .counts
            .into_iter()
            .map(|(id, n)| (id, u64::try_from(n).ok()))
            .collect(),
        Err(e) => {
            log::warn!(target: "conditions", "event log query failed: {e:#}");
            HashMap::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(id: &str, kind: &str, params: Value) -> ConditionSpec {
        ConditionSpec {
            id: id.into(),
            kind: kind.into(),
            params,
        }
    }

    fn seen(matched: bool) -> Observation {
        Observation {
            matched,
            value: if matched { "stopped" } else { "running" }.into(),
        }
    }

    #[test]
    fn parses_the_protocol_examples() {
        let c = parse(&spec(
            "c1a2",
            "service",
            json!({"name": "Spooler", "state": "stopped", "duration_minutes": 2}),
        ))
        .expect("service");
        assert_eq!(
            c,
            Condition::Service {
                name: "Spooler".into(),
                state: "stopped".into(),
                duration: Duration::from_secs(120)
            }
        );
        let c = parse(&spec(
            "d3b4",
            "process",
            json!({"name": "backup.exe", "state": "not_running", "duration_minutes": 5}),
        ))
        .expect("process");
        assert_eq!(
            c,
            Condition::Process {
                name: "backup.exe".into(),
                running: false,
                duration: Duration::from_secs(300)
            }
        );
        let c = parse(&spec(
            "e5c6",
            "event_log",
            json!({"log": "System", "source": "disk", "event_ids": [7, 11], "count": 3, "window_minutes": 60}),
        ))
        .expect("event log");
        assert_eq!(
            c,
            Condition::EventLog {
                log: "System".into(),
                source: "disk".into(),
                event_ids: vec![7, 11],
                count: 3,
                window_minutes: 60
            }
        );
    }

    #[test]
    fn rejects_bad_conditions() {
        assert!(parse(&spec("x", "service", json!({"name": "a\"; calc", "state": "stopped"}))).is_err());
        assert!(parse(&spec("x", "service", json!({"name": "Spooler", "state": "exploded"}))).is_err());
        assert!(parse(&spec("x", "process", json!({"name": "..\\x.exe", "state": "running"}))).is_err());
        assert!(parse(&spec("x", "process", json!({"name": "x.exe", "state": "maybe"}))).is_err());
        assert!(parse(&spec("x", "event_log", json!({"log": "System'; x", "count": 1}))).is_err());
        assert!(parse(&spec("x", "event_log", json!({"log": "System", "event_ids": ["a"]}))).is_err());
        assert!(parse(&spec("x", "cpu", json!({}))).is_err());
        assert!(parse(&spec(
            "x",
            "event_log",
            json!({"log": "System", "event_ids": [7, 65536]})
        ))
        .is_err());
        assert!(parse(&spec(
            "x",
            "event_log",
            json!({"log": "System", "event_ids": [4294967295u32]})
        ))
        .is_err());
        assert!(parse(&spec(
            "x",
            "event_log",
            json!({"log": "System", "event_ids": [0, 65535]})
        ))
        .is_ok());
        assert!(parse(&spec("", "service", json!({"name": "Spooler"}))).is_err());
    }

    #[test]
    fn duplicate_ids_bad_entries_and_excess_are_left_out() {
        let specs = vec![
            spec("a", "service", json!({"name": "Spooler"})),
            spec("b", "cpu", json!({})),
            spec("a", "service", json!({"name": "Other"})),
            spec("c", "process", json!({"name": "x.exe", "state": "running"})),
        ];
        let ids: Vec<usize> = usable(&specs).iter().map(|(i, _)| *i).collect();
        assert_eq!(ids, vec![0, 3]);

        let many: Vec<ConditionSpec> = (0..MAX_CONDITIONS + 10)
            .map(|n| spec(&format!("c{n}"), "service", json!({"name": "Spooler"})))
            .collect();
        assert_eq!(usable(&many).len(), MAX_CONDITIONS);
    }

    #[test]
    fn triggers_only_after_the_hold_time_and_only_once() {
        let s = spec("c1", "service", json!({"name": "Spooler"}));
        let hold = Duration::from_secs(120);
        let t0 = Instant::now();
        let mut d = EdgeDetector::default();

        assert_eq!(d.observe(&s, &seen(true), hold, t0), None, "just started matching");
        assert_eq!(
            d.observe(&s, &seen(true), hold, t0 + Duration::from_secs(60)),
            None,
            "not long enough"
        );
        let edge = d
            .observe(&s, &seen(true), hold, t0 + Duration::from_secs(120))
            .expect("triggered");
        assert_eq!(
            edge,
            Edge {
                condition_id: "c1".into(),
                state: ConditionState::Triggered,
                value: "stopped".into()
            }
        );
        for minute in 3..10 {
            assert_eq!(
                d.observe(&s, &seen(true), hold, t0 + Duration::from_secs(60 * minute)),
                None,
                "no repeats"
            );
        }
        let edge = d
            .observe(&s, &seen(false), hold, t0 + Duration::from_secs(600))
            .expect("reset");
        assert_eq!(edge.state, ConditionState::Reset);
        assert_eq!(edge.value, "running");
        assert_eq!(
            d.observe(&s, &seen(false), hold, t0 + Duration::from_secs(660)),
            None,
            "reset is reported once"
        );
    }

    #[test]
    fn a_brief_match_never_triggers() {
        let s = spec("c1", "service", json!({"name": "Spooler"}));
        let hold = Duration::from_secs(120);
        let t0 = Instant::now();
        let mut d = EdgeDetector::default();
        assert_eq!(d.observe(&s, &seen(true), hold, t0), None);
        assert_eq!(
            d.observe(&s, &seen(false), hold, t0 + Duration::from_secs(60)),
            None,
            "no reset without a trigger"
        );
        // The clock starts again from the next match.
        assert_eq!(d.observe(&s, &seen(true), hold, t0 + Duration::from_secs(120)), None);
        assert_eq!(d.observe(&s, &seen(true), hold, t0 + Duration::from_secs(180)), None);
        assert!(d
            .observe(&s, &seen(true), hold, t0 + Duration::from_secs(240))
            .is_some());
    }

    #[test]
    fn zero_hold_triggers_immediately() {
        let s = spec("e1", "event_log", json!({"log": "System"}));
        let mut d = EdgeDetector::default();
        let now = Instant::now();
        assert!(d.observe(&s, &observe_event_count(3, 5), Duration::ZERO, now).is_some());
        assert_eq!(d.observe(&s, &observe_event_count(3, 6), Duration::ZERO, now), None);
        let reset = d
            .observe(&s, &observe_event_count(3, 2), Duration::ZERO, now)
            .expect("reset");
        assert_eq!((reset.state, reset.value.as_str()), (ConditionState::Reset, "2"));
    }

    #[test]
    fn conditions_are_tracked_independently() {
        let a = spec("a", "service", json!({"name": "A"}));
        let b = spec("b", "service", json!({"name": "B"}));
        let mut d = EdgeDetector::default();
        let now = Instant::now();
        assert!(d.observe(&a, &seen(true), Duration::ZERO, now).is_some());
        assert_eq!(d.observe(&b, &seen(false), Duration::ZERO, now), None);
        assert!(d.observe(&b, &seen(true), Duration::ZERO, now).is_some());
        assert_eq!(d.triggered().len(), 2);
    }

    #[test]
    fn policy_changes_reset_tracking() {
        let a = spec("a", "service", json!({"name": "A"}));
        let mut d = EdgeDetector::default();
        let now = Instant::now();
        assert!(d.observe(&a, &seen(true), Duration::ZERO, now).is_some());

        // Unchanged definition: still triggered, no repeat.
        d.sync(std::slice::from_ref(&a));
        assert_eq!(d.observe(&a, &seen(true), Duration::ZERO, now), None);

        // Changed definition: evaluated from scratch.
        let changed = spec("a", "service", json!({"name": "Other"}));
        d.sync(std::slice::from_ref(&changed));
        assert!(d.observe(&changed, &seen(true), Duration::ZERO, now).is_some());

        // Removed: forgotten without an event.
        d.sync(&[]);
        assert!(d.triggered().is_empty());
    }

    #[test]
    fn triggered_state_survives_a_restart() {
        let a = spec("a", "service", json!({"name": "A"}));
        let mut first = EdgeDetector::default();
        let now = Instant::now();
        assert!(first.observe(&a, &seen(true), Duration::ZERO, now).is_some());
        let saved = first.triggered();

        let mut second = EdgeDetector::default();
        second.restore(&saved, std::slice::from_ref(&a));
        assert_eq!(
            second.observe(&a, &seen(true), Duration::ZERO, now),
            None,
            "not reported again after a restart"
        );
        assert_eq!(
            second.observe(&a, &seen(false), Duration::ZERO, now).map(|e| e.state),
            Some(ConditionState::Reset)
        );
    }

    #[test]
    fn observations() {
        assert!(observe_service("stopped", "stopped").matched);
        assert!(!observe_service("stopped", "running").matched);
        assert!(
            !observe_service("stopped", "not_found").matched,
            "a missing service is not a stopped service"
        );
        assert!(observe_process(false, false).matched);
        assert!(!observe_process(false, true).matched);
        assert_eq!(observe_process(true, true).value, "running");
        assert!(observe_event_count(3, 3).matched);
        assert!(!observe_event_count(3, 2).matched);
        assert!(process_name_matches("backup.exe", "Backup.EXE"));
        assert!(process_name_matches("backup", "backup.exe"));
        assert!(!process_name_matches("backup.exe", "backup2.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn live_probes_work() {
        assert_eq!(service_status("KajiggerNoSuchService"), "not_found");
        let status = service_status("EventLog");
        assert!(status == "running" || status == "unknown", "{status}");
        assert!(!running_process_names().is_empty());
    }
}
