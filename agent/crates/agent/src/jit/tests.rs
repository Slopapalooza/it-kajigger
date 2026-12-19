//! Tests of the JIT module manager against the fake host, and of its wiring into the running agent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kajigger_common::policy::JitPolicy;
use kajigger_common::protocol::{AgentMessage, JitInventory, JitServiceState};
use serde_json::json;

use super::fake::{Call, FakeHost, FakeSource};
use super::manager::{
    Manager, Timing, FOREGROUND_DOES_NOT_INSTALL, NO_BUILD, SAFE_MODE_MESSAGE, SERVICES_KEEP_STOPPING,
};
use super::state::StateFile;
use crate::safety::SafeMode;

struct Rig {
    host: FakeHost,
    source: FakeSource,
    manager: Manager,
    reports: Arc<Mutex<Vec<JitInventory>>>,
    dir: std::path::PathBuf,
}

impl Rig {
    fn new(safe: bool) -> Rig {
        let dir = std::env::temp_dir().join(format!("kajigger-jit-mgr-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(dir.join("tmp")).expect("mkdir");
        let host = FakeHost::absent();
        let source = FakeSource::default();
        let manager = Manager::with_timing(
            Box::new(host.clone()),
            Box::new(source.clone()),
            SafeMode::new(safe),
            dir.join("jit-state.json"),
            dir.join("tmp"),
            Timing::default(),
        );
        let reports = Arc::new(Mutex::new(Vec::new()));
        let sink = reports.clone();
        manager.set_sink(Box::new(move |inv| sink.lock().expect("reports").push(inv)));
        Rig {
            host,
            source,
            manager,
            reports,
            dir,
        }
    }

    fn last(&self) -> JitInventory {
        self.reports.lock().expect("reports").last().cloned().expect("a report")
    }

    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.host.state().calls)
    }

    fn policy(&self, version: &str, qr_login: bool) -> JitPolicy {
        JitPolicy {
            enabled: true,
            qr_login,
            native_uac: false,
            package: self.source.publish(version, "build"),
        }
    }

    /// A policy with a build that has the elevation provider (module version 0.1.26 and later).
    fn policy_four(&self, version: &str, qr_login: bool, native_uac: bool) -> JitPolicy {
        JitPolicy {
            enabled: true,
            qr_login,
            native_uac,
            package: self.source.publish_four(version, "build"),
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn names() -> Vec<String> {
    ["itkj-jit-broker.exe", "itkj-jit-ui.exe", "itkj_jit_credprov.dll"]
        .map(String::from)
        .to_vec()
}

fn names_four() -> Vec<String> {
    let mut names = names();
    names.push("itkj_jit_elevprov.dll".into());
    names
}

fn args(a: &[&str]) -> Call {
    Call::Broker(a.iter().map(|s| s.to_string()).collect())
}

#[tokio::test(start_paused = true)]
async fn installs_one_build_then_leaves_it_alone() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), 3);
    let inv = rig.last();
    assert!(inv.installed);
    assert_eq!(inv.version.as_deref(), Some("0.1.22"));
    assert_eq!(inv.broker, JitServiceState::Running);
    assert_eq!(inv.supervisor, JitServiceState::Running);
    assert!(!inv.credential_provider);
    assert_eq!(inv.error, None);
    // The staging folder is gone.
    assert_eq!(std::fs::read_dir(rig.dir.join("tmp")).expect("tmp").count(), 0);

    // Nothing to do the second time, and nothing new is reported.
    let reported = rig.reports.lock().expect("reports").len();
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.reports.lock().expect("reports").len(), reported);

    // The state survives a restart of the agent.
    let again = Manager::new(
        Box::new(rig.host.clone()),
        Box::new(rig.source.clone()),
        SafeMode::new(false),
        rig.dir.join("jit-state.json"),
        rig.dir.join("tmp"),
    );
    again.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn qr_sign_in_changes_rerun_the_installer_without_downloading() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    let fetched = rig.source.fetched.lock().expect("fetched").len();

    let qr = JitPolicy {
        qr_login: true,
        ..policy.clone()
    };
    rig.manager.reconcile(&qr, true).await;
    assert_eq!(rig.calls(), [args(&["install", "--qr-login"])]);
    assert!(rig.last().credential_provider);
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    assert!(!rig.last().credential_provider);
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), fetched);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_service_is_started_without_the_installer() {
    // Lab pass 0.1.33: stopping only the supervisor made the agent run the installer, which drains leases (new
    // requests refused for up to 30 minutes) and restarts the broker too. `repair` starts just what stopped.
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", true);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    let fetched = rig.source.fetched.lock().expect("fetched").len();
    rig.host.state().supervisor = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--qr-login"])]);
    assert_eq!(rig.last().supervisor, JitServiceState::Running);
    assert_eq!(rig.last().error, None);
    rig.host.state().broker = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--qr-login"])]);
    assert_eq!(rig.last().broker, JitServiceState::Running);
    assert_eq!(
        rig.source.fetched.lock().expect("fetched").len(),
        fetched,
        "nothing downloaded"
    );
}

#[tokio::test(start_paused = true)]
async fn services_that_keep_stopping_are_reported() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    for n in 1..=3 {
        rig.host.state().broker = JitServiceState::Stopped;
        rig.manager.reconcile(&policy, true).await;
        assert_eq!(rig.calls(), [args(&["repair"])], "start {n}");
        let want = (n == 3).then_some(SERVICES_KEEP_STOPPING);
        assert_eq!(rig.last().error.as_deref(), want, "after start {n}");
        tokio::time::advance(Duration::from_secs(600)).await;
    }
    // Still started every time (never the installer), and reported until an hour has passed since the third start.
    rig.host.state().supervisor = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(rig.last().error.as_deref(), Some(SERVICES_KEEP_STOPPING));
    tokio::time::advance(Duration::from_secs(3601)).await;
    let inventory = rig.manager.inventory().await.expect("inventory");
    assert_eq!(inventory.error, None);

    // Turning the module off forgets the starts.
    for _ in 0..3 {
        rig.host.state().broker = JitServiceState::Stopped;
        rig.manager.reconcile(&policy, true).await;
    }
    assert_eq!(rig.last().error.as_deref(), Some(SERVICES_KEEP_STOPPING));
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn a_start_keeps_the_registration_repairs_pause() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    // A registration repair that fails waits 10 minutes before it is tried again...
    rig.host.state().registrations = false;
    rig.host.state().repair_error = Some("itkj-jit-broker.exe repair ended with exit code 1: access denied".into());
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(rig.last().error.is_some());
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    // ...and a stopped service in between is started (its registration error left to that repair), without the
    // installer and without cutting the pause short.
    rig.host.state().supervisor = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(rig.last().supervisor, JitServiceState::Running);
    let error = rig.last().error.expect("the missing registrations stay reported");
    assert!(error.contains("still incomplete"), "{error}");
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "the failed repair still waits");
    assert!(rig.last().error.is_some());
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.host.state().repair_error = None;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(rig.host.state().registrations);
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn a_service_that_repair_does_not_start_gets_the_installer() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    // An older broker whose `repair` starts nothing: the installer runs in the same pass.
    rig.host.state().repair_starts_nothing = true;
    rig.host.state().supervisor = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
    assert_eq!(rig.last().supervisor, JitServiceState::Running);
    assert_eq!(rig.last().error, None);

    // A failed `repair` too.
    rig.host.state().repair_starts_nothing = false;
    rig.host.state().broker = JitServiceState::Stopped;
    rig.host.state().fail_broker = Some("itkj-jit-broker.exe repair ended with exit code 1".into());
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
    assert_eq!(rig.last().broker, JitServiceState::Running);

    // A missing service is a reinstall right away.
    rig.host.state().supervisor = JitServiceState::Missing;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);

    // When neither brings the services up, both wait for the installer's pause: no `repair` every minute.
    rig.host.state().repair_starts_nothing = true;
    rig.host.state().install_leaves_stopped = true;
    rig.host.state().supervisor = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
    assert!(rig.last().error.is_some());
    tokio::time::advance(Duration::from_secs(60)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "not before 90 seconds");
    tokio::time::advance(Duration::from_secs(31)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
}

#[tokio::test(start_paused = true)]
async fn a_partly_removed_install_is_repaired_without_a_reinstall() {
    // Lab pass 2: the Run entry, the context menu, the backstop task, and the Credential Provider were removed
    // while the files and services stayed. The agent runs `repair`, which never drains or stops the services.
    let rig = Rig::new(false);
    let qr = rig.policy("0.1.22", true);
    rig.manager.reconcile(&qr, true).await;
    rig.calls();
    let fetched = rig.source.fetched.lock().expect("fetched").len();

    rig.host.state().registrations = false;
    rig.manager.reconcile(&qr, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--qr-login"])]);
    assert!(rig.host.state().registrations);
    assert_eq!(rig.last().error, None);

    // The Credential Provider is expected while QR sign-in is on...
    rig.host.state().credential_provider = false;
    rig.manager.reconcile(&qr, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--qr-login"])]);
    assert!(rig.last().credential_provider);

    // ...and only then. Turning QR sign-in off is a policy change: the installer runs.
    let off = JitPolicy {
        qr_login: false,
        ..qr.clone()
    };
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    rig.host.state().credential_provider = true;
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(!rig.last().credential_provider);

    // A whole install is left alone, and a repair downloads nothing.
    rig.manager.reconcile(&off, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), fetched);

    // A stopped service with a registration missing: `repair` starts the service and rewrites the registration.
    rig.host.state().registrations = false;
    rig.host.state().broker = JitServiceState::Stopped;
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(rig.host.state().registrations);
    assert_eq!(rig.last().broker, JitServiceState::Running);
}

#[tokio::test(start_paused = true)]
async fn repairs_slow_down_after_three_in_a_day_until_the_policy_reinstalls() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    let slowed = Some(super::manager::REPAIRS_SLOWED);

    // Three repairs within 24 hours are made at once...
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(3600)).await;
        rig.host.state().registrations = false;
        rig.manager.reconcile(&policy, true).await;
        assert_eq!(rig.calls(), [args(&["repair"])]);
        assert_eq!(rig.last().error, None);
    }
    // ...the fourth waits until 6 hours after the third, and the inventory says why (the server raises an alert).
    tokio::time::advance(Duration::from_secs(3600)).await;
    rig.host.state().registrations = false;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.last().error.as_deref(), slowed);
    assert!(
        StateFile::load(&rig.dir.join("jit-state.json")).repairs_slowed,
        "the slow mode is saved"
    );
    tokio::time::advance(Duration::from_secs(5 * 3600 - 1)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(rig.host.state().registrations);
    assert_eq!(
        rig.last().error.as_deref(),
        slowed,
        "a slow repair keeps the error reported"
    );

    // The next one is again 6 hours away.
    rig.host.state().registrations = false;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());

    // An agent that restarts keeps the slow mode. This one's clock reads hours earlier than the saved repair
    // times (the test clock is paused and moved by hand, like a clock set back): such times do not hold a repair
    // back, but its own do.
    let again = Manager::with_timing(
        Box::new(rig.host.clone()),
        Box::new(rig.source.clone()),
        SafeMode::new(false),
        rig.dir.join("jit-state.json"),
        rig.dir.join("tmp"),
        Timing::default(),
    );
    again.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(again.inventory().await.expect("inventory").error.as_deref(), slowed);
    rig.host.state().registrations = false;
    again.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(again.inventory().await.expect("inventory").error.as_deref(), slowed);
    tokio::time::advance(Duration::from_secs(24 * 3600)).await;
    again.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(again.inventory().await.expect("inventory").error.as_deref(), slowed);

    // Days later the agent is still slowed down, and says so while nothing is missing.
    tokio::time::advance(Duration::from_secs(2 * 24 * 3600)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(
        rig.manager.inventory().await.expect("inventory").error.as_deref(),
        slowed
    );
    rig.host.state().registrations = false;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(rig.last().error.as_deref(), slowed);

    // Starting a stopped service is neither held back by the slow mode nor a policy reinstall: the slow mode stands.
    rig.host.state().broker = JitServiceState::Stopped;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(rig.last().error.as_deref(), slowed);
    rig.host.state().registrations = false;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.last().error.as_deref(), slowed);

    // Reinstalling through the policy (here: QR sign-in turned on) starts counting again.
    let qr = JitPolicy {
        qr_login: true,
        ..policy.clone()
    };
    rig.manager.reconcile(&qr, true).await;
    assert_eq!(rig.calls(), [args(&["install", "--qr-login"])]);
    assert_eq!(rig.last().error, None);
    rig.host.state().registrations = false;
    rig.manager.reconcile(&qr, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--qr-login"])]);
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn a_failed_slow_repair_backs_off_and_keeps_the_slow_pace() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(3600)).await;
        rig.host.state().registrations = false;
        rig.manager.reconcile(&policy, true).await;
    }
    assert_eq!(rig.calls().len(), 3, "three repairs");
    assert_eq!(rig.last().error.as_deref(), Some(super::manager::REPAIRS_SLOWED));

    // The slow repair is due, but fails: its own error is reported and it is tried again after the regular pause.
    tokio::time::advance(Duration::from_secs(5 * 3600)).await;
    rig.host.state().fail_broker = Some("itkj-jit-broker.exe repair ended with exit code 1".into());
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    let error = rig.last().error.expect("error");
    assert!(error.starts_with("the JIT admin module's repair failed: "), "{error}");
    rig.host.state().fail_broker = None;
    tokio::time::advance(Duration::from_secs(599)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert_eq!(rig.last().error.as_deref(), Some(super::manager::REPAIRS_SLOWED));

    // That success set the 6 hours going again.
    rig.host.state().registrations = false;
    tokio::time::advance(Duration::from_secs(6 * 3600 - 1)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
}

#[tokio::test(start_paused = true)]
async fn repairs_spread_over_more_than_a_day_continue() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(9 * 3600)).await;
        rig.host.state().registrations = false;
        rig.manager.reconcile(&policy, true).await;
        assert_eq!(rig.calls(), [args(&["repair"])]);
        assert_eq!(rig.last().error, None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_repair_backs_off_and_is_not_counted() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    rig.calls();

    // A broker without the command (or any other failure) is reported and tried again after the regular pause.
    rig.host.state().registrations = false;
    rig.host.state().fail_broker = Some("itkj-jit-broker.exe repair ended with exit code 2: unknown command".into());
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    let error = rig.last().error.expect("error");
    assert!(error.starts_with("the JIT admin module's repair failed: "), "{error}");
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());

    // A repair that ends well but fixes nothing is a failure too.
    rig.host.state().install_skips_registrations = true;
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    let error = rig.last().error.expect("error");
    assert!(
        error.contains("still incomplete: the backstop task is missing"),
        "{error}"
    );
    tokio::time::advance(Duration::from_secs(1199)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "the pause doubles");

    // None of those counted: three successful repairs are still allowed.
    rig.host.state().install_skips_registrations = false;
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..3 {
        rig.host.state().registrations = false;
        rig.manager.reconcile(&policy, true).await;
        assert_eq!(rig.calls(), [args(&["repair"])]);
        assert_eq!(rig.last().error, None);
    }
}

#[tokio::test(start_paused = true)]
async fn an_install_that_stays_incomplete_backs_off() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.host.state().install_skips_registrations = true;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    let error = rig.last().error.expect("error");
    assert!(
        error.starts_with("the JIT admin module's installer finished, but its install is incomplete: "),
        "{error}"
    );
    assert!(error.contains("the backstop task is missing"), "{error}");
    assert_eq!(
        rig.last().version,
        None,
        "an incomplete install is not reported as installed"
    );

    // The regular pause: nothing for 10 minutes, then 20.
    tokio::time::advance(Duration::from_secs(599)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    tokio::time::advance(Duration::from_secs(1199)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());

    rig.host.state().install_skips_registrations = false;
    tokio::time::advance(Duration::from_secs(2)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    assert_eq!(rig.last().error, None);
    assert_eq!(rig.last().version.as_deref(), Some("0.1.22"));
}

#[tokio::test(start_paused = true)]
async fn updates_and_downgrades() {
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();

    rig.manager.reconcile(&rig.policy("0.1.23", false), true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    assert_eq!(rig.last().version.as_deref(), Some("0.1.23"));

    // An older build is refused unless the server asks for it.
    let mut older = rig.policy("0.1.22", false);
    rig.manager.reconcile(&older, true).await;
    assert!(rig.calls().is_empty());
    let error = rig.last().error.expect("refused");
    assert!(error.contains("older than the installed 0.1.23"), "{error}");
    older.package.allow_downgrade = true;
    rig.manager.reconcile(&older, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    assert_eq!(rig.last().version.as_deref(), Some("0.1.22"));
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn a_refused_signature_installs_nothing_and_backs_off() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    // The Credential Provider (checked last) is not signed by a known publisher.
    rig.source
        .refuse
        .lock()
        .expect("refuse")
        .push(policy.package.jit_credprov.sha256.clone());
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "nothing was placed or run");
    let inv = rig.last();
    assert!(!inv.installed);
    let error = inv.error.expect("error");
    assert!(
        error.contains("itkj_jit_credprov.dll of the JIT admin module was refused"),
        "{error}"
    );
    assert_eq!(
        std::fs::read_dir(rig.dir.join("tmp")).expect("tmp").count(),
        0,
        "no download is left behind"
    );

    // Not tried again at once...
    let fetched = rig.source.fetched.lock().expect("fetched").len();
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), fetched);
    // ...but after the pause.
    rig.source.refuse.lock().expect("refuse").clear();
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn installer_failures_are_reported_and_retried_later() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.host.state().fail_broker =
        Some("itkj-jit-broker.exe install ended with exit code 3: the journal cannot be written".into());
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install"])]);
    let error = rig.last().error.expect("error");
    assert!(
        error.starts_with("the JIT admin module's installer failed: "),
        "{error}"
    );
    assert!(error.contains("the journal cannot be written"), "{error}");
    assert_eq!(
        rig.last().version,
        None,
        "a build is not reported as installed before its installer succeeded"
    );

    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy, true).await;
    // The files are already in place: only the installer runs again.
    assert_eq!(rig.calls(), [args(&["install"])]);
    assert_eq!(rig.last().version.as_deref(), Some("0.1.22"));

    // An installer that ends well but leaves the services stopped is a failure too, tried again within minutes.
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.host.state().install_leaves_stopped = true;
    rig.manager.reconcile(&policy, true).await;
    let error = rig.last().error.expect("error");
    assert!(
        error.contains("services are not running (broker stopped, supervisor stopped)"),
        "{error}"
    );
    assert!(rig.manager.services_down());
    rig.calls();
    tokio::time::advance(Duration::from_secs(60)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "not before 90 seconds");
    tokio::time::advance(Duration::from_secs(31)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    // Then after 3 minutes, and never more than the regular 10.
    tokio::time::advance(Duration::from_secs(179)).await;
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    rig.host.state().install_leaves_stopped = false;
    tokio::time::advance(Duration::from_secs(361)).await;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [args(&["install"])]);
    assert_eq!(rig.last().error, None);
    assert!(!rig.manager.services_down());
}

#[tokio::test(start_paused = true)]
async fn turning_it_off_uninstalls_but_not_before_the_first_policy() {
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", true), true).await;
    rig.calls();

    // No policy yet (a fresh start that has not heard from the server): nothing is removed.
    rig.manager.reconcile(&JitPolicy::default(), false).await;
    assert!(rig.calls().is_empty());

    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"]), Call::RemovePrograms]);
    assert_eq!(rig.last(), JitInventory::default());
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert!(rig.calls().is_empty());

    // A failed uninstall is reported, left in place, and tried again after a pause.
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();
    rig.host.state().fail_broker = Some("leases are still active".into());
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"])]);
    let inv = rig.last();
    assert!(inv.installed);
    assert!(inv
        .error
        .expect("error")
        .contains("uninstaller failed: leases are still active"));
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert!(rig.calls().is_empty());
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"]), Call::RemovePrograms]);
}

#[tokio::test(start_paused = true)]
async fn an_incomplete_build_is_not_installed() {
    let rig = Rig::new(false);
    let policy = JitPolicy {
        enabled: true,
        ..JitPolicy::default()
    };
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.last().error.as_deref(), Some(NO_BUILD));

    let mut policy = rig.policy("0.1.22", false);
    policy.package.jit_ui.sha256 = "not a digest".into();
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert!(rig.last().error.expect("error").contains("not valid"));
}

#[tokio::test(start_paused = true)]
async fn safe_mode_and_foreground_runs_change_nothing() {
    let rig = Rig::new(true);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.last().error.as_deref(), Some(SAFE_MODE_MESSAGE));

    let rig = Rig::new(false);
    rig.manager.forbid_install();
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    assert!(rig.calls().is_empty());
    assert_eq!(rig.last().error.as_deref(), Some(FOREGROUND_DOES_NOT_INSTALL));
}

#[tokio::test(start_paused = true)]
async fn agent_uninstall_removes_the_module() {
    let rig = Rig::new(false);
    assert_eq!(rig.manager.retire().await, Ok(None));
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();
    assert_eq!(
        rig.manager.retire().await,
        Ok(Some("The JIT admin module was removed."))
    );
    assert_eq!(rig.calls(), [args(&["uninstall"]), Call::RemovePrograms]);

    // An uninstaller that cannot finish (exit code 3: a lease could not be closed) is an error for the person
    // uninstalling, and the programs stay so the module's backstop and a later attempt can still run.
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();
    rig.host.state().fail_broker = Some("ended with exit code 3".into());
    let error = rig.manager.retire().await.expect_err("a failed removal");
    assert!(error.contains("exit code 3"), "{error}");
    assert_eq!(rig.calls(), [args(&["uninstall"])]);
    assert!(rig.host.state().dir_exists);
}

/// Removal succeeds only when nothing of the module is left; a missing broker program is put back from the build
/// last installed so its uninstaller can remove what remains.
#[tokio::test(start_paused = true)]
async fn a_removal_with_something_left_is_not_a_success() {
    // The program folder is gone, but the services and registrations remain: the pinned build is put back first.
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", true), true).await;
    rig.calls();
    {
        let mut s = rig.host.state();
        s.files.clear();
        s.dir_exists = false;
    }
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(
        rig.calls(),
        [Call::Place(names()), args(&["uninstall"]), Call::RemovePrograms]
    );
    assert_eq!(rig.last(), JitInventory::default());
    assert!(rig.host.leftovers_for_test().is_empty());

    // The folder is there but without its broker program, and the build can no longer be downloaded: the failure
    // is reported, nothing is deleted, and it is tried again later.
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();
    rig.host.state().files.remove("itkj-jit-broker.exe");
    rig.source.content.lock().expect("content").clear();
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), []);
    let error = rig.last().error.expect("error");
    assert!(
        error.contains("broker program is missing, and it could not be put back to remove the broker service"),
        "{error}"
    );
    assert!(rig.host.state().dir_exists);
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [], "still nothing to put back");

    // Without a record of the installed build there is nothing to put back: reported, left in place.
    let rig = Rig::new(false);
    {
        let mut s = rig.host.state();
        s.broker = JitServiceState::Stopped;
        s.registrations = true;
    }
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), []);
    let error = rig.last().error.expect("error");
    assert!(error.contains("no record of the installed build"), "{error}");
    assert!(
        rig.manager.retire().await.is_err(),
        "agent uninstall does not go on either"
    );

    // The uninstaller exits 0 but its services are still there: the programs stay for the next attempt.
    let rig = Rig::new(false);
    rig.manager.reconcile(&rig.policy("0.1.22", false), true).await;
    rig.calls();
    rig.host.state().uninstall_leaves_services = true;
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"])]);
    let error = rig.last().error.expect("error");
    assert!(
        error.contains("uninstaller finished, but the broker service and the supervisor service remain"),
        "{error}"
    );
    assert!(rig.last().installed);
    rig.host.state().uninstall_leaves_services = false;
    tokio::time::advance(Duration::from_secs(601)).await;
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"]), Call::RemovePrograms]);
    assert_eq!(rig.last().error, None);
}

// ------------------------------------------------------------------------------- the native route (contract 2)

#[tokio::test(start_paused = true)]
async fn a_build_with_the_elevation_provider_is_installed_with_all_four_programs() {
    let rig = Rig::new(false);
    let policy = rig.policy_four("0.1.26", false, false);
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names_four()), args(&["install"])]);
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), 4);
    let inv = rig.last();
    assert_eq!(inv.version.as_deref(), Some("0.1.26"));
    assert!(!inv.elevation_provider);
    assert_eq!(inv.error, None);
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "a whole four-program install is left alone");

    // The fourth program is checked like the others: a damaged one is no update at all.
    rig.host.state().files.insert("itkj_jit_elevprov.dll", "00".repeat(32));
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names_four()), args(&["install"])]);

    // A four-program build whose elevation provider is not signed by a known publisher installs nothing.
    let rig = Rig::new(false);
    let policy = rig.policy_four("0.1.26", false, true);
    let elevprov = policy.package.jit_elevprov.clone().expect("fourth program");
    rig.source.refuse.lock().expect("refuse").push(elevprov.sha256.clone());
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty(), "nothing was placed or run");
    let error = rig.last().error.expect("error");
    assert!(
        error.contains("itkj_jit_elevprov.dll of the JIT admin module was refused"),
        "{error}"
    );

    // Nor does one whose elevation provider is listed without a valid SHA-256.
    let rig = Rig::new(false);
    let mut policy = rig.policy_four("0.1.26", false, false);
    policy.package.jit_elevprov.as_mut().expect("fourth program").sha256 = "not a digest".into();
    rig.manager.reconcile(&policy, true).await;
    assert!(rig.calls().is_empty());
    assert!(rig.last().error.expect("error").contains("not valid"));
}

#[tokio::test(start_paused = true)]
async fn a_build_from_before_the_elevation_provider_is_complete_with_three() {
    // An older module version has no fourth program: none is asked for, and `--native-uac` (which its broker does
    // not know) is never passed, even while the policy turns the native route on.
    let rig = Rig::new(false);
    let mut policy = rig.policy("0.1.25", true);
    policy.native_uac = true;
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.calls(), [Call::Place(names()), args(&["install", "--qr-login"])]);
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), 3);
    assert_eq!(rig.last().error, None);
    rig.manager.reconcile(&policy, true).await;
    assert!(
        rig.calls().is_empty(),
        "no reinstall over a switch this build cannot follow"
    );

    // The next build with the elevation provider is an update with all four, and the flag.
    let next = JitPolicy {
        package: rig.source.publish_four("0.1.26", "build"),
        ..policy.clone()
    };
    rig.manager.reconcile(&next, true).await;
    assert_eq!(
        rig.calls(),
        [
            Call::Place(names_four()),
            args(&["install", "--qr-login", "--native-uac"])
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_native_route_switch_passes_its_flag_and_reinstalls_when_it_changes() {
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    let on = rig.policy_four("0.1.26", false, true);
    rig.manager.reconcile(&on, true).await;
    assert_eq!(
        rig.calls(),
        [Call::Place(names_four()), args(&["install", "--native-uac"])]
    );
    assert!(rig.last().elevation_provider);
    let fetched = rig.source.fetched.lock().expect("fetched").len();

    // Both switches: both flags.
    let both = JitPolicy {
        qr_login: true,
        ..on.clone()
    };
    rig.manager.reconcile(&both, true).await;
    assert_eq!(rig.calls(), [args(&["install", "--qr-login", "--native-uac"])]);
    assert!(rig.last().credential_provider && rig.last().elevation_provider);

    // Turning the native route off removes the registration first, with `repair` (the installer may wait for leases
    // first), then runs the installer again; nothing is downloaded.
    let off = JitPolicy {
        native_uac: false,
        ..on.clone()
    };
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
    assert!(!rig.last().elevation_provider);
    assert_eq!(rig.source.fetched.lock().expect("fetched").len(), fetched);
    rig.manager.reconcile(&off, true).await;
    assert!(rig.calls().is_empty());

    // Changing the switch is a policy change: it ends the slow repair mode.
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(3600)).await;
        rig.host.state().registrations = false;
        rig.manager.reconcile(&off, true).await;
    }
    assert_eq!(rig.calls().len(), 3);
    assert_eq!(rig.last().error.as_deref(), Some(super::manager::REPAIRS_SLOWED));
    rig.manager.reconcile(&on, true).await;
    assert_eq!(rig.calls(), [args(&["install", "--native-uac"])]);
    assert_eq!(rig.last().error, None);
}

#[tokio::test(start_paused = true)]
async fn repair_holds_the_elevation_provider_to_what_the_broker_registered() {
    // Certified here: the broker registered the elevation provider, so a removed registration is a gap `repair`
    // fills, with the flag.
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    let on = rig.policy_four("0.1.26", false, true);
    rig.manager.reconcile(&on, true).await;
    rig.calls();
    rig.host.state().elevation_provider = false;
    rig.manager.reconcile(&on, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--native-uac"])]);
    assert!(rig.last().elevation_provider);
    assert_eq!(rig.last().error, None);

    // Not certified: the broker registers nothing and says so, and nothing is missing.
    let rig = Rig::new(false);
    let on = rig.policy_four("0.1.26", false, true);
    rig.manager.reconcile(&on, true).await;
    assert_eq!(
        rig.calls(),
        [Call::Place(names_four()), args(&["install", "--native-uac"])]
    );
    assert!(!rig.last().elevation_provider);
    assert_eq!(rig.last().error, None);
    rig.manager.reconcile(&on, true).await;
    assert!(
        rig.calls().is_empty(),
        "no repair for a registration the broker never made"
    );

    // A registration nobody asked for is a gap too: `repair` removes it.
    rig.host.state().elevation_provider = true;
    rig.manager.reconcile(&on, true).await;
    assert_eq!(rig.calls(), [args(&["repair", "--native-uac"])]);
    assert!(!rig.last().elevation_provider);
    let off = JitPolicy {
        native_uac: false,
        ..on.clone()
    };
    rig.manager.reconcile(&off, true).await;
    rig.calls();
    rig.host.state().elevation_provider = true;
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(!rig.last().elevation_provider);
}

/// F1: "delete the bad build and turn the route off" removes the provider's registration too, though no complete build
/// is published any more.
#[tokio::test(start_paused = true)]
async fn the_elevation_provider_goes_when_the_route_is_off_and_no_build_is_published() {
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    let on = rig.policy_four("0.1.26", false, true);
    rig.manager.reconcile(&on, true).await;
    rig.calls();
    assert!(rig.host.state().elevation_provider);
    let off_without_build = JitPolicy {
        native_uac: false,
        package: Default::default(),
        ..on.clone()
    };
    rig.manager.reconcile(&off_without_build, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    assert!(!rig.host.state().elevation_provider);
    assert_eq!(rig.last().error.as_deref(), Some(NO_BUILD));
}

#[tokio::test(start_paused = true)]
async fn the_elevation_provider_registration_must_be_gone_for_a_removal() {
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    rig.manager
        .reconcile(&rig.policy_four("0.1.26", false, true), true)
        .await;
    rig.calls();
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(rig.calls(), [args(&["uninstall"]), Call::RemovePrograms]);
    assert!(!rig.last().elevation_provider);
    assert_eq!(rig.last(), JitInventory::default());

    // The programs are gone, but the registration is not: the build is put back so its uninstaller removes it.
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    rig.manager
        .reconcile(&rig.policy_four("0.1.26", false, true), true)
        .await;
    rig.calls();
    {
        let mut s = rig.host.state();
        s.files.clear();
        s.dir_exists = false;
        s.broker = JitServiceState::Missing;
        s.supervisor = JitServiceState::Missing;
        s.registrations = false;
    }
    assert_eq!(rig.host.leftovers_for_test(), ["the elevation provider registration"]);
    rig.manager.reconcile(&JitPolicy::default(), true).await;
    assert_eq!(
        rig.calls(),
        [Call::Place(names_four()), args(&["uninstall"]), Call::RemovePrograms]
    );
    assert!(rig.host.leftovers_for_test().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_step_back_to_a_build_without_the_elevation_provider_unregisters_it_first() {
    // The newer build is withdrawn: its broker removes the registration before the older build, whose broker does
    // not know it, is put in place.
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    rig.manager
        .reconcile(&rig.policy_four("0.1.26", false, true), true)
        .await;
    rig.calls();
    assert!(rig.last().elevation_provider);
    let mut older = rig.policy("0.1.25", false);
    older.native_uac = true;
    older.package.allow_downgrade = true;
    rig.manager.reconcile(&older, true).await;
    assert_eq!(
        rig.calls(),
        [args(&["repair"]), Call::Place(names()), args(&["install"])]
    );
    let inv = rig.last();
    assert!(!inv.elevation_provider);
    assert_eq!(inv.version.as_deref(), Some("0.1.25"));
    assert_eq!(inv.error, None);
    assert!(
        !rig.host.state().files.contains_key("itkj_jit_elevprov.dll"),
        "a program the older build does not have leaves the folder"
    );
}

#[tokio::test(start_paused = true)]
async fn turning_the_native_route_off_removes_the_registration_even_when_the_installer_fails() {
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    let on = rig.policy_four("0.1.26", false, true);
    rig.manager.reconcile(&on, true).await;
    rig.calls();
    let off = JitPolicy {
        native_uac: false,
        ..on.clone()
    };
    // `repair` removes it; the installer after it fails and backs off.
    rig.host.state().install_leaves_stopped = true;
    rig.manager.reconcile(&off, true).await;
    assert_eq!(rig.calls(), [args(&["repair"]), args(&["install"])]);
    assert!(!rig.last().elevation_provider);
    assert!(rig.last().error.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_step_back_waits_while_the_registration_cannot_be_removed() {
    let rig = Rig::new(false);
    rig.host.state().route_certified = true;
    rig.manager
        .reconcile(&rig.policy_four("0.1.26", false, true), true)
        .await;
    rig.calls();
    let mut older = rig.policy("0.1.25", false);
    older.package.allow_downgrade = true;
    // The first step fails: the older build, whose broker does not know the registration, is not installed.
    rig.host.state().repair_error = Some("access denied".into());
    rig.manager.reconcile(&older, true).await;
    assert_eq!(rig.calls(), [args(&["repair"])]);
    let inv = rig.last();
    assert!(inv.elevation_provider);
    assert_eq!(inv.version.as_deref(), Some("0.1.26"));
    assert!(inv
        .error
        .as_deref()
        .is_some_and(|e| e.contains("has no elevation provider")));
    // The next reconcile tries the first step again, and the step back goes on once it works.
    rig.host.state().repair_error = None;
    rig.manager.reconcile(&older, true).await;
    assert_eq!(
        rig.calls(),
        [args(&["repair"]), Call::Place(names()), args(&["install"])]
    );
    let inv = rig.last();
    assert!(!inv.elevation_provider);
    assert_eq!(inv.version.as_deref(), Some("0.1.25"));
    assert_eq!(inv.error, None);
}

// ------------------------------------------------------------------------------------------------ wiring

mod wiring {
    use super::*;
    use crate::core::testing;
    use kajigger_common::protocol::{Approval, Section};

    #[tokio::test]
    async fn the_inventory_section_comes_from_the_manager() {
        let core = testing::core(false);
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        let data = core.collect_and_send(Section::Jit).await.expect("jit section");
        assert_eq!(
            data,
            json!({"installed": false, "version": null, "broker": "missing", "supervisor": "missing",
                   "credential_provider": false, "elevation_provider": false, "error": null})
        );
        testing::cleanup(&core);
    }

    #[test]
    fn jit_up_waits_for_approval() {
        assert!(!crate::core::allowed_while_pending(&AgentMessage::JitUp(
            kajigger_common::protocol::JitFrame { payload: json!({}) }
        )));
    }

    /// Frames the broker sent while the device was offline go out in order once it is connected and approved.
    #[tokio::test]
    async fn buffered_up_frames_go_out_when_online() {
        let core = testing::core(false);
        for n in 0..3 {
            core.jit.relay.push_up(json!({ "n": n }), 8);
        }
        let task = tokio::spawn(super::super::up_task(core.clone()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(core.jit.relay.buffered(), 3, "nothing is sent while offline");

        core.set_connected(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            core.jit.relay.buffered(),
            3,
            "nothing is sent while approval is pending"
        );

        core.set_approval(Approval::Approved);
        let mut got = Vec::new();
        for _ in 0..200 {
            while let Ok(frame) = core.volatile_rx.lock().await.try_recv() {
                if let AgentMessage::JitUp(f) = frame {
                    got.push(f.payload);
                }
            }
            if got.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(got, [json!({"n": 0}), json!({"n": 1}), json!({"n": 2})]);
        core.stop.cancel();
        task.await.expect("up task ends");
        testing::cleanup(&core);
    }

    #[test]
    fn hello_announces_jit_only_when_it_can_relay() {
        let core = testing::core(false);
        assert!(!core.jit.announce());
        assert!(!core.jit.announced());
        testing::cleanup(&core);
    }
}

/// B-33: a program that took the broker's pipe is reported in the inventory, and the report clears once the agent
/// links to the broker again.
#[tokio::test(start_paused = true)]
async fn a_refused_broker_pipe_is_reported() {
    let rig = Rig::new(false);
    let policy = rig.policy("0.1.22", false);
    rig.manager.reconcile(&policy, true).await;
    assert_eq!(rig.last().error, None);
    rig.manager
        .set_link_refused(Some("the agent pipe is served by C:\\Users\\x\\a.exe (process 42)".into()))
        .await;
    let error = rig.last().error.expect("error");
    assert!(error.contains("refuses the JIT broker's pipe") && error.contains("process 42"), "{error}");
    let count = rig.reports.lock().expect("reports").len();
    rig.manager
        .set_link_refused(Some("the agent pipe is served by C:\\Users\\x\\a.exe (process 42)".into()))
        .await;
    assert_eq!(rig.reports.lock().expect("reports").len(), count, "reported once");
    rig.manager.set_link_refused(None).await;
    assert_eq!(rig.last().error, None);
}
