//! The state machine against the fake module. The clock is paused in every
//! test, so waiting costs nothing and time only moves when a test sleeps.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kajigger_common::paths::remote::SETUP_FILE;
use kajigger_common::policy::{RemoteAccess, RemotePackage, RemotePolicy, RemoteServer};
use kajigger_common::protocol::{
    RemoteInventory, RemoteMode, RemoteServiceState, RemoteState, RemoteStatus, SessionPassword,
    NOBODY_SIGNED_IN_TO_ACCEPT, SAFE_MODE_REFUSAL, SAFE_MODE_REMOTE_MESSAGE,
};
use tokio::time::Instant;

use super::fake::{captured_log, Call, FakeModule};
use super::manager::{ArmRequest, Manager, Outgoing, BUSY, PROMPT_NEEDS_PASSWORD};
use super::runner::Switch;
use super::state::StateFile;
use crate::config::Secret;
use crate::safety::SafeMode;

const VERSION: &str = "1.5.3-itkj.1";
const ID: &str = "123456789";

struct Rig {
    manager: Arc<Manager>,
    fake: FakeModule,
    sent: Arc<Mutex<Vec<Outgoing>>>,
    dir: PathBuf,
}

impl Rig {
    fn new(fake: FakeModule, safe: bool) -> Rig {
        let dir = std::env::temp_dir().join(format!("kajigger-remote-test-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        Rig::in_dir(fake, safe, dir)
    }

    /// A manager over an existing data folder, as after an agent restart.
    fn in_dir(fake: FakeModule, safe: bool, dir: PathBuf) -> Rig {
        let manager = Manager::new(
            Box::new(fake.clone()),
            Box::new(fake.clone()),
            SafeMode::new(safe),
            dir.join("remote-state.json"),
            dir.join("tmp"),
        );
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sink = sent.clone();
        manager.set_sink(Box::new(move |outgoing| sink.lock().expect("lock").push(outgoing)));
        Rig {
            manager,
            fake,
            sent,
            dir,
        }
    }

    /// A machine on which the agent has installed and configured the module.
    async fn ready() -> Rig {
        let rig = Rig::new(FakeModule::absent(), false);
        rig.manager.reconcile(&policy()).await;
        assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));
        rig.forget();
        rig
    }

    /// Forgets what was recorded so far.
    fn forget(&self) {
        self.fake.state().calls.clear();
        self.sent.lock().expect("lock").clear();
    }

    fn outline(&self) -> Vec<String> {
        self.fake.state().outline()
    }

    fn states(&self) -> Vec<RemoteState> {
        self.sent
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|o| match o {
                Outgoing::State(s) => Some(s.clone()),
                Outgoing::Inventory(_) => None,
            })
            .collect()
    }

    fn inventories(&self) -> Vec<RemoteInventory> {
        self.sent
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|o| match o {
                Outgoing::Inventory(i) => Some(i.clone()),
                Outgoing::State(_) => None,
            })
            .collect()
    }

    fn stored(&self) -> StateFile {
        StateFile::load(&self.dir.join("remote-state.json"))
    }

    /// What the module's option is right now (stored, fixed by the build, or its default).
    fn option(&self, key: &str) -> Option<String> {
        self.fake.state().effective(key)
    }

    fn password(&self) -> Option<String> {
        self.fake.state().password.clone()
    }

    /// The module accepts nobody: password approval, permanent password only, and none set.
    fn assert_disarmed(&self) {
        assert_eq!(self.option("approve-mode").as_deref(), Some("password"));
        assert_eq!(
            self.option("verification-method").as_deref(),
            Some("use-permanent-password")
        );
        assert_eq!(self.password(), None);
    }

    async fn arm(&self, session: &str, mode: RemoteMode, password: &str, ttl: u64) -> RemoteState {
        self.manager.arm(&policy(), request(session, mode, password, ttl)).await
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn policy() -> RemotePolicy {
    RemotePolicy {
        enabled: true,
        access: RemoteAccess::Unattended,
        // (the sign-in rule of `prompt_if_signed_in` has its own test)
        clipboard: true,
        file_transfer: true,
        audio: false,
        server: RemoteServer {
            rendezvous: "rmm.example.com:21116".into(),
            relay: "rmm.example.com:21117".into(),
            key: "S2V5PQ==".into(),
            api: "https://rmm.example.com/remote/v1".into(),
            token_key: String::new(),
        },
        package: RemotePackage {
            version: VERSION.into(),
            sha256: "ab".repeat(32),
            url: "/agent/v1/download/remote?os=windows&arch=x86_64".into(),
            signed: false,
            allow_downgrade: false,
        },
    }
}

fn disabled() -> RemotePolicy {
    RemotePolicy {
        enabled: false,
        ..policy()
    }
}

fn request(session: &str, mode: RemoteMode, password: &str, ttl: u64) -> ArmRequest {
    ArmRequest {
        session_id: session.to_string(),
        mode,
        password: SessionPassword::new(password),
        ttl_seconds: ttl,
        received: Instant::now(),
    }
}

/// What configuring runs, for the test policy.
fn configure_outline() -> Vec<String> {
    [
        "--config \"host=rmm.example.com:21116,key=S2V5PQ==,api=https://rmm.example.com/remote/v1,relay=rmm.example.com:21117\"",
        // No session token key in the test policy: the module's is cleared and read back.
        "--option itkj-token-key \"\"",
        "--option itkj-token-key",
        // Each permission is written and read back.
        "--option enable-clipboard Y",
        "--option enable-clipboard",
        "--option enable-file-transfer Y",
        "--option enable-file-transfer",
        "--option enable-audio N",
        "--option enable-audio",
        // The permissions that are always off, the same way.
        "--option enable-terminal N",
        "--option enable-terminal",
        "--option enable-tunnel N",
        "--option enable-tunnel",
        "--option enable-camera N",
        "--option enable-camera",
        "--option enable-remote-printer N",
        "--option enable-remote-printer",
        "--option enable-remote-restart N",
        "--option enable-remote-restart",
        "--option enable-record-session N",
        "--option enable-record-session",
        "--option enable-block-input N",
        "--option enable-block-input",
        "--option direct-server N",
        "--option allow-auto-update N",
        "--option allow-remote-config-modification N",
        "--option custom-rendezvous-server",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(disarm_outline())
    .collect()
}

/// Disarming: both options written and read back, then the password cleared.
fn disarm_outline() -> Vec<String> {
    words(&[
        "--option approve-mode password",
        "--option approve-mode",
        "--option verification-method use-permanent-password",
        "--option verification-method",
        "--password \"\"",
    ])
}

/// Arming without a prompt: the disarmed options confirmed, the password set, the ID read.
fn arm_outline() -> Vec<String> {
    words(&[
        "--option approve-mode password",
        "--option approve-mode",
        "--option verification-method use-permanent-password",
        "--option verification-method",
        "--password ***",
        "--get-id",
    ])
}

fn sequence(parts: &[&[String]]) -> Vec<String> {
    parts.iter().flat_map(|p| p.iter().cloned()).collect()
}

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

// ------------------------------------------------------------- reconcile

#[tokio::test(start_paused = true)]
async fn installs_first_then_configures_and_leaves_the_module_disarmed() {
    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.reconcile(&policy()).await;

    assert_eq!(
        rig.outline(),
        sequence(&[
            &words(&["fetch 1.5.3-itkj.1", "setup ITKJ-Remote-setup.exe"]),
            &configure_outline(),
            // The ID for the inventory report.
            &words(&["--get-id"]),
        ])
    );
    rig.assert_disarmed();
    assert_eq!(
        rig.option("custom-rendezvous-server").as_deref(),
        Some("rmm.example.com:21116")
    );
    assert_eq!(rig.option("relay-server").as_deref(), Some("rmm.example.com:21117"));
    assert_eq!(rig.option("enable-audio").as_deref(), Some("N"));
    assert_eq!(rig.option("direct-server").as_deref(), Some("N"));
    assert_eq!(rig.option("allow-auto-update").as_deref(), Some("N"));

    let stored = rig.stored();
    assert_eq!(stored.package_version.as_deref(), Some(VERSION));
    assert!(stored.installed_by_agent);
    assert!(stored.config_hash.is_some());
    assert_eq!(stored.last_error, None);
    assert!(
        !rig.dir.join("tmp").join(SETUP_FILE).exists(),
        "the setup file is deleted after it ran"
    );
    assert_eq!(
        rig.fake.state().leftovers_removed,
        1,
        "and so is the copy of the program it unpacked"
    );

    assert_eq!(
        rig.inventories(),
        [RemoteInventory {
            installed: true,
            version: Some(VERSION.into()),
            id: Some(ID.into()),
            service: RemoteServiceState::Running,
            configured: true,
            error: None,
        }]
    );
    assert!(rig.states().is_empty());
}

#[tokio::test(start_paused = true)]
async fn nothing_is_done_again_while_the_policy_stays_the_same() {
    let rig = Rig::ready().await;
    rig.manager.reconcile(&policy()).await;
    // Parts of the policy that are not written into the module change nothing either.
    let mut other = policy();
    other.access = RemoteAccess::PromptIfSignedIn;
    other.package.url = "/agent/v1/download/remote?os=windows&arch=x86_64&again=1".into();
    rig.manager.reconcile(&other).await;

    assert!(rig.outline().is_empty(), "{:?}", rig.outline());
    assert!(
        rig.sent.lock().expect("lock").is_empty(),
        "nothing changed, nothing is reported"
    );

    // The same holds after a restart of the agent: the state file remembers.
    let again = Rig::in_dir(rig.fake.clone(), false, rig.dir.clone());
    again.manager.reconcile(&policy()).await;
    assert_eq!(again.outline(), ["--get-id"], "only the first report of the new run");
    assert_eq!(again.inventories().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_older_package_is_installed_only_when_the_server_asks_for_a_downgrade() {
    let rig = Rig::ready().await;
    let _ = rig.outline();
    let mut older = policy();
    older.package.version = "1.5.3-itkj.0".into();
    older.package.sha256 = "cd".repeat(32);
    rig.manager.reconcile(&older).await;
    let outline = rig.outline();
    assert!(!outline.iter().any(|step| step.starts_with("fetch")), "{outline:?}");
    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));

    older.package.allow_downgrade = true;
    rig.manager.reconcile(&older).await;
    assert_eq!(rig.stored().package_version.as_deref(), Some("1.5.3-itkj.0"));
}

/// Review pass 3: a refused downgrade does not hold back the module's settings. Turning the device token check off
/// (an empty token key) must reach the module before the rendezvous server is rolled back, whatever the package.
#[tokio::test(start_paused = true)]
async fn a_refused_downgrade_still_applies_the_settings() {
    let rig = Rig::ready().await;
    rig.manager.reconcile(&with_token_key(TOKEN_KEY)).await;
    assert_eq!(rig.option("itkj-token-key").as_deref(), Some(TOKEN_KEY));
    rig.forget();
    // The module build in use was deleted on the server without being withdrawn (an older server), and the device
    // token check was turned off.
    let mut older = policy();
    older.package.version = "1.5.3-itkj.0".into();
    older.package.sha256 = "cd".repeat(32);
    rig.manager.reconcile(&older).await;
    let outline = rig.outline();
    assert!(!outline.iter().any(|step| step.starts_with("fetch")), "nothing installed: {outline:?}");
    assert_eq!(rig.option("itkj-token-key"), None, "the key is cleared anyway: {outline:?}");
    rig.assert_disarmed();
    let stored = rig.stored();
    assert_eq!(stored.package_version.as_deref(), Some(VERSION), "the installed module stays");
    assert_eq!(stored.config_hash.as_deref(), Some(super::state::config_hash(&older).as_str()));
    assert!(
        stored.last_error.as_deref().is_some_and(|e| e.contains("did not ask for a downgrade")),
        "the refusal is still reported: {:?}",
        stored.last_error
    );

    // Nothing to configure any more: the refusal stays the error, and nothing else runs.
    rig.forget();
    rig.manager.reconcile(&older).await;
    let outline = rig.outline();
    assert!(!outline.iter().any(|step| step.starts_with("--config") || step.starts_with("fetch")), "{outline:?}");
    assert!(rig.stored().last_error.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_foreground_run_does_not_install_the_module() {
    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.forbid_install();
    rig.manager.reconcile(&policy()).await;
    let outline = rig.outline();
    assert!(!outline.iter().any(|step| step.starts_with("fetch")), "{outline:?}");
    assert_eq!(
        rig.stored().last_error.as_deref(),
        Some(super::manager::FOREGROUND_DOES_NOT_INSTALL)
    );
}

#[test]
fn module_versions_order_like_semantic_versions() {
    use super::manager::module_version_older as older;
    assert!(older("1.5.3-itkj.9", "1.5.3-itkj.10"));
    assert!(!older("1.5.3-itkj.10", "1.5.3-itkj.9"));
    assert!(!older("1.5.3-itkj.3", "1.5.3-itkj.3"));
    assert!(older("1.5.3-itkj.3", "1.5.3"));
    assert!(older("1.5.3-itkj.9", "1.5.4-itkj.1"));
    assert!(older("1.5.3-itkj.2", "1.5.3-itkj.2.1"));
    assert!(older("1.5.3-1", "1.5.3-alpha"));
    assert!(older("nonsense", "1.5.3"), "unreadable counts as older");
}

#[tokio::test(start_paused = true)]
async fn the_password_goes_to_standard_input_from_release_itkj_7_on() {
    // Installed from the policy before that release: the password is an argument, as older modules need.
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "Old-Arg-Pw", 120).await;
    assert!(
        rig.outline().contains(&"--password ***".to_string()),
        "{:?}",
        rig.outline()
    );

    for (version, piped) in [
        ("1.5.3-itkj.6.1", false),
        ("1.5.3-itkj.7", true),
        ("1.5.4-itkj.1", true),
    ] {
        let rig = Rig::ready().await;
        let mut release = policy();
        release.package.version = version.into();
        release.package.sha256 = "cd".repeat(32);
        rig.manager.reconcile(&release).await;
        assert_eq!(rig.stored().package_version.as_deref(), Some(version));
        rig.forget();

        for (session, mode, password) in [
            ("7e0c-b", RemoteMode::Unattended, "Unatt3nded-Pw"),
            ("7e0c-c", RemoteMode::Prompt, "Pr0mpt-Pw-c"),
        ] {
            let state = rig.arm(session, mode, password, 120).await;
            assert_eq!(state.status, RemoteStatus::Armed, "{version} {mode:?}");
            assert_eq!(rig.password().as_deref(), Some(password));
            let switch = if piped {
                "--password-stdin ***"
            } else {
                "--password ***"
            };
            assert!(
                rig.outline().contains(&switch.to_string()),
                "{version}: {:?}",
                rig.outline()
            );
            let calls = rig.fake.state().calls.clone();
            for call in calls {
                if let Call::Switch(s) = call {
                    let on_the_command_line = s.args().iter().any(|a| a.contains(password));
                    assert_eq!(
                        on_the_command_line,
                        !piped && s.name() == "--password",
                        "{version}: {s}"
                    );
                }
            }
            rig.forget();
        }
        // Clearing has nothing to hide and stays an argument.
        rig.manager.disarm("7e0c-c").await;
        assert!(
            rig.outline().contains(&"--password \"\"".to_string()),
            "{:?}",
            rig.outline()
        );
        rig.assert_disarmed();
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_package_version_is_installed_and_configured_again() {
    let rig = Rig::ready().await;
    let mut newer = policy();
    newer.package.version = "1.5.4-itkj.1".into();
    newer.package.sha256 = "cd".repeat(32);
    rig.manager.reconcile(&newer).await;

    assert_eq!(
        rig.outline(),
        sequence(&[
            &words(&["fetch 1.5.4-itkj.1", "setup ITKJ-Remote-setup.exe"]),
            &configure_outline(),
            &words(&["--get-id"]),
        ])
    );
    assert_eq!(rig.fake.state().copy, 2);
    let stored = rig.stored();
    assert_eq!(stored.package_version.as_deref(), Some("1.5.4-itkj.1"));
    assert!(stored.installed_by_agent);
    assert_eq!(
        rig.inventories().last().and_then(|i| i.version.clone()).as_deref(),
        Some("1.5.4-itkj.1")
    );
    rig.assert_disarmed();
}

#[tokio::test(start_paused = true)]
async fn a_changed_server_address_or_permission_is_applied_without_reinstalling() {
    let rig = Rig::ready().await;
    let mut moved = policy();
    moved.server.rendezvous = "remote.example.com:21116".into();
    rig.manager.reconcile(&moved).await;

    let outline = rig.outline();
    assert!(!outline.iter().any(|c| c.starts_with("fetch") || c.starts_with("setup")));
    assert_eq!(
        outline[0],
        "--config \"host=remote.example.com:21116,key=S2V5PQ==,api=https://rmm.example.com/remote/v1,relay=rmm.example.com:21117\""
    );
    assert_eq!(outline[1..configure_outline().len()], configure_outline()[1..]);
    assert_eq!(
        rig.option("custom-rendezvous-server").as_deref(),
        Some("remote.example.com:21116")
    );
    rig.assert_disarmed();

    rig.forget();
    moved.clipboard = false;
    rig.manager.reconcile(&moved).await;
    assert!(rig.outline().contains(&"--option enable-clipboard N".to_string()));
    assert_eq!(rig.option("enable-clipboard").as_deref(), Some("N"));

    rig.forget();
    rig.manager.reconcile(&moved).await;
    assert!(rig.outline().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_installer_may_finish_after_it_returned() {
    let fake = FakeModule::absent();
    fake.state().setup_lag = 4;
    let rig = Rig::new(fake, false);
    let started = Instant::now();
    rig.manager.reconcile(&policy()).await;

    assert!(started.elapsed() >= Duration::from_secs(8), "it was waited for");
    assert!(started.elapsed() < Duration::from_secs(120));
    assert!(!rig.fake.state().calls.contains(&Call::EnsureService));
    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));
    assert_eq!(rig.inventories().last().expect("report").error, None);
}

#[tokio::test(start_paused = true)]
async fn a_service_the_installer_did_not_create_is_created_by_the_agent() {
    let fake = FakeModule::absent();
    fake.state().service_after_setup = RemoteServiceState::Missing;
    let rig = Rig::new(fake, false);
    let started = Instant::now();
    rig.manager.reconcile(&policy()).await;

    // The installer got a minute to start the service itself, not the whole five.
    assert!(started.elapsed() >= Duration::from_secs(60) && started.elapsed() < Duration::from_secs(120));
    assert_eq!(
        rig.outline(),
        sequence(&[
            &words(&["fetch 1.5.3-itkj.1", "setup ITKJ-Remote-setup.exe", "ensure-service"]),
            &configure_outline(),
            &words(&["--get-id"]),
        ])
    );
    let report = rig.inventories().pop().expect("report");
    assert_eq!(report.service, RemoteServiceState::Running);
    assert!(report.configured);
    assert_eq!(report.error, None);

    // A service that cannot be started is a failed installation, and the files that are
    // there now are remembered as the agent's.
    let fake = FakeModule::absent();
    fake.state().service_after_setup = RemoteServiceState::Missing;
    fake.state().service_error = Some("could not create the service: access is denied".into());
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("ITKJ Remote was installed but its service could not be started: could not create the service: access is denied")
    );
    assert!(report.installed && !report.configured);
    assert_eq!(report.service, RemoteServiceState::Missing);
    assert!(rig.stored().installed_by_agent);
    assert_eq!(rig.stored().package_version, None);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_service_is_started_again() {
    let rig = Rig::ready().await;
    rig.fake.state().service = RemoteServiceState::Stopped;
    rig.manager.reconcile(&policy()).await;
    assert_eq!(rig.outline(), ["ensure-service", "--get-id"]);
    assert_eq!(rig.fake.state().service, RemoteServiceState::Running);
}

#[tokio::test(start_paused = true)]
async fn install_failures_are_reported_in_plain_words() {
    // The download fails.
    let fake = FakeModule::absent();
    fake.state().fetch_error = Some("the SHA-256 of the download does not match (got 00)".into());
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("the ITKJ Remote package could not be downloaded: the SHA-256 of the download does not match (got 00)")
    );
    assert!(!report.installed && !report.configured);
    assert_eq!(report.service, RemoteServiceState::Missing);
    assert_eq!(rig.outline(), ["fetch 1.5.3-itkj.1"], "nothing was run");
    assert_eq!(rig.stored().last_error, report.error);

    // The setup file runs, says why it failed, and installs nothing.
    let fake = FakeModule::absent();
    fake.state().setup_installs = false;
    fake.state().setup_output = "Failed with error: access denied\r\n".into();
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("the ITKJ Remote installer finished but the program is not installed (it reported: Failed with error: access denied)")
    );
    assert!(!rig.dir.join("tmp").join(SETUP_FILE).exists());
    assert!(!rig.stored().installed_by_agent);
    assert_eq!(
        rig.fake.state().leftovers_removed,
        1,
        "what a failed setup unpacked is deleted too"
    );

    // The setup file cannot be run at all.
    let fake = FakeModule::absent();
    fake.state().setup_error =
        Some("the ITKJ Remote installer did not finish within 300 seconds and was stopped".into());
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("the ITKJ Remote installer failed: the ITKJ Remote installer did not finish within 300 seconds and was stopped")
    );
    assert!(!rig.dir.join("tmp").join(SETUP_FILE).exists());

    // An upgrade that leaves the old program in place is not taken for the new version.
    let rig = Rig::ready().await;
    rig.fake.state().setup_installs = false;
    let mut newer = policy();
    newer.package.version = "1.5.4-itkj.1".into();
    rig.manager.reconcile(&newer).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("the ITKJ Remote installer finished but the installed program was not replaced")
    );
    assert_eq!(report.version.as_deref(), Some(VERSION));
    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));

    // Package details that are not what they should be are not acted on.
    let rig = Rig::new(FakeModule::absent(), false);
    let mut odd = policy();
    odd.package.sha256 = "not a hash".into();
    rig.manager.reconcile(&odd).await;
    assert!(rig.outline().is_empty());
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("the ITKJ Remote package details in the policy are not valid")
    );
}

#[tokio::test(start_paused = true)]
async fn a_signed_package_is_checked_before_it_is_run() {
    let mut signed = policy();
    signed.package.signed = true;

    // Accepted: the check sits between the download and the setup file.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.reconcile(&signed).await;
    assert_eq!(
        rig.outline()[..3],
        words(&[
            "fetch 1.5.3-itkj.1",
            "verify 1.5.3-itkj.1",
            "setup ITKJ-Remote-setup.exe"
        ])[..]
    );
    assert_eq!(rig.inventories().pop().expect("report").error, None);

    // Refused: the setup file is deleted without having been run, and the reason is reported.
    let fake = FakeModule::absent();
    fake.state().verify_error = Some(
        "the file is signed by CN=Somebody Else (certificate 0123456789abcdef...), which is not a publisher this server named"
            .into(),
    );
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&signed).await;
    assert_eq!(rig.outline(), ["fetch 1.5.3-itkj.1", "verify 1.5.3-itkj.1"]);
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("the ITKJ Remote package was refused: the file is signed by CN=Somebody Else (certificate 0123456789abcdef...), which is not a publisher this server named")
    );
    assert!(!report.installed);
    assert!(!rig.dir.join("tmp").join(SETUP_FILE).exists());
    assert_eq!(rig.stored().last_error, report.error);
    // Like any failed install, it is not tried again at once.
    rig.manager.reconcile(&signed).await;
    assert_eq!(rig.outline().len(), 2);

    // A package the server did not mark as signed is not checked at all.
    let fake = FakeModule::absent();
    fake.state().verify_error = Some("would be refused".into());
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;
    assert!(!rig.outline().iter().any(|c| c.starts_with("verify")));
    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));
}

#[tokio::test(start_paused = true)]
async fn a_failed_install_is_not_repeated_at_once() {
    let fake = FakeModule::absent();
    fake.state().fetch_error = Some("the download returned 503 Service Unavailable".into());
    let rig = Rig::new(fake, false);
    let fetches = |rig: &Rig| {
        rig.fake
            .state()
            .calls
            .iter()
            .filter(|c| matches!(c, Call::Fetch(_)))
            .count()
    };

    rig.manager.reconcile(&policy()).await;
    rig.manager.reconcile(&policy()).await;
    assert_eq!(fetches(&rig), 1);
    assert!(
        rig.stored().last_error.is_some(),
        "the error stays while the agent waits"
    );

    tokio::time::sleep(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy()).await;
    assert_eq!(fetches(&rig), 2);
    // The wait doubles.
    tokio::time::sleep(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy()).await;
    assert_eq!(fetches(&rig), 2);
    tokio::time::sleep(Duration::from_secs(601)).await;
    rig.manager.reconcile(&policy()).await;
    assert_eq!(fetches(&rig), 3);

    // Another package is tried right away, and success clears the error.
    rig.fake.state().fetch_error = None;
    let mut newer = policy();
    newer.package.version = "1.5.4-itkj.1".into();
    rig.manager.reconcile(&newer).await;
    assert_eq!(fetches(&rig), 4);
    assert_eq!(rig.stored().last_error, None);
    assert_eq!(rig.inventories().pop().expect("report").error, None);
}

#[tokio::test(start_paused = true)]
async fn configuration_that_does_not_take_is_an_error() {
    // The module answers a write with its "not allowed" text.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().answer(
        "--config",
        u32::MAX,
        Ok("Installation and administrative privileges required!\r\n"),
    );
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("ITKJ Remote could not be configured: ITKJ Remote refused: it is not installed properly or the agent lacks administrative rights")
    );
    assert!(report.installed && !report.configured);
    assert_eq!(rig.stored().config_hash, None);
    // It was tried three times, and the module was closed each time all the same.
    let outline = rig.outline();
    assert_eq!(outline.iter().filter(|c| c.starts_with("--config")).count(), 3);
    assert_eq!(outline.iter().filter(|c| *c == "--password \"\"").count(), 3);
    rig.assert_disarmed();

    // The module is silent but does not keep the address.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().answer(
        "--option custom-rendezvous-server",
        u32::MAX,
        Ok("rs-ny.rustdesk.com\r\n"),
    );
    rig.manager.reconcile(&policy()).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("ITKJ Remote could not be configured: it did not keep the server address (it reports \"rs-ny.rustdesk.com\")")
    );

    // A build that fixes the pinned options itself may refuse to have them written: that is fine.
    let rig = Rig::new(FakeModule::absent(), false);
    for pinned in [
        "--option direct-server",
        "--option allow-auto-update",
        "--option allow-remote-config-modification",
    ] {
        rig.fake
            .state()
            .answer(pinned, u32::MAX, Ok("This option cannot be changed\r\n"));
    }
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(report.error, None);
    assert!(report.configured);
    assert_eq!(
        rig.outline().iter().filter(|c| c.starts_with("--config")).count(),
        1,
        "no second attempt"
    );
    // The permission switches are not optional.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().answer(
        "--option enable-file-transfer",
        u32::MAX,
        Ok("This option cannot be changed\r\n"),
    );
    rig.manager.reconcile(&policy()).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("ITKJ Remote could not be configured: ITKJ Remote answered --option enable-file-transfer unexpectedly: This option cannot be changed")
    );

    // Right after an install the module may not answer yet; the second try works.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().answer("--password", 1, Ok(""));
    let started = Instant::now();
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(report.error, None);
    assert!(report.configured);
    assert!(started.elapsed() >= Duration::from_secs(5));

    // Server values that could set other fields are refused before anything is run.
    let rig = Rig::ready().await;
    let mut hostile = policy();
    hostile.server.relay = "relay.example.com,api=https://evil.example.net".into();
    rig.manager.reconcile(&hostile).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("ITKJ Remote was not configured: the relay address in the policy is not valid")
    );
    assert_eq!(rig.outline()[..5], disarm_outline()[..], "only closed");
    assert_eq!(rig.option("relay-server").as_deref(), Some("rmm.example.com:21117"));
}

// ------------------------------------------------------------------- arm

#[tokio::test(start_paused = true)]
async fn arming_unattended_sets_the_password_and_reports_the_id() {
    let rig = Rig::ready().await;
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 120).await;

    assert_eq!(state, RemoteState::armed("7e0c-a", ID.into()));
    assert_eq!(rig.states(), [state]);
    assert_eq!(rig.outline(), arm_outline());
    assert!(rig
        .fake
        .state()
        .switches()
        .contains(&Switch::SetPassword(Secret::new("Sess1on-Pw"))));
    assert_eq!(rig.password().as_deref(), Some("Sess1on-Pw"));
    assert_eq!(rig.option("approve-mode").as_deref(), Some("password"));
    assert!(rig.inventories().is_empty(), "the inventory did not change");
}

#[tokio::test(start_paused = true)]
async fn the_id_is_read_again_for_every_session() {
    let rig = Rig::ready().await;
    rig.fake.state().id_output = " 1987654321\r\n".into();
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-1", 120).await;
    assert_eq!(state.id.as_deref(), Some("1987654321"));
    assert_eq!(
        rig.inventories().pop().and_then(|i| i.id).as_deref(),
        Some("1987654321"),
        "and the changed ID is reported"
    );
}

#[tokio::test(start_paused = true)]
async fn arming_with_a_prompt_needs_somebody_to_accept() {
    let rig = Rig::ready().await;
    rig.fake.state().signed_in = false;
    let state = rig.arm("7e0c-a", RemoteMode::Prompt, "Pr0mpt-Pw-0", 120).await;

    assert_eq!(state.status, RemoteStatus::Failed);
    assert_eq!(
        state.error.as_deref(),
        Some("nobody is signed in to accept the connection")
    );
    assert_eq!(state.error.as_deref(), Some(NOBODY_SIGNED_IN_TO_ACCEPT));
    assert_eq!(state.id, None);
    assert!(rig.outline().is_empty(), "the module was not touched");
    rig.assert_disarmed();

    // With somebody signed in, but without a password: the module refuses every connection in click mode
    // without one, so the session is refused and the module is not touched.
    rig.fake.state().signed_in = true;
    let state = rig.arm("7e0c-b", RemoteMode::Prompt, "", 120).await;
    assert_eq!(state, RemoteState::failed("7e0c-b", PROMPT_NEEDS_PASSWORD));
    assert!(rig.outline().is_empty(), "the module was not touched");
    rig.assert_disarmed();

    // With a password: it is set first, then click approval, so the password of a session this one replaces
    // never brings up the prompt.
    let state = rig.arm("7e0c-b", RemoteMode::Prompt, "Pr0mpt-Pw-b", 120).await;
    assert_eq!(state, RemoteState::armed("7e0c-b", ID.into()));
    assert_eq!(
        rig.outline(),
        [
            "--password ***",
            "--option approve-mode click",
            "--option approve-mode",
            "--get-id"
        ]
    );
    assert_eq!(rig.option("approve-mode").as_deref(), Some("click"));
    assert_eq!(rig.password().as_deref(), Some("Pr0mpt-Pw-b"));
    rig.manager.disarm("7e0c-b").await;
    rig.forget();

    // The module asks the viewer for the password before the user is asked.
    let state = rig.arm("7e0c-d", RemoteMode::Prompt, "Pr0mpt-Pw-1", 120).await;
    assert_eq!(state.status, RemoteStatus::Armed);
    assert_eq!(rig.option("approve-mode").as_deref(), Some("click"));
    assert_eq!(rig.password().as_deref(), Some("Pr0mpt-Pw-1"));
    // Disarming removes it again.
    rig.manager.disarm("7e0c-d").await;
    assert_eq!(rig.password(), None);

    // Unattended sessions are not affected by who is signed in.
    rig.fake.state().signed_in = false;
    let state = rig.arm("7e0c-c", RemoteMode::Unattended, "pw-c", 120).await;
    assert_eq!(state.status, RemoteStatus::Armed);
}

#[tokio::test(start_paused = true)]
async fn the_time_limit_disarms() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 120).await;
    rig.forget();

    tokio::time::sleep(Duration::from_secs(119)).await;
    assert_eq!(rig.password().as_deref(), Some("Sess1on-Pw"), "still open");
    assert!(rig.states().is_empty());

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(rig.states(), [RemoteState::disarmed("7e0c-a")]);
    assert_eq!(rig.outline(), disarm_outline());
    rig.assert_disarmed();

    // The prompt goes away the same way.
    rig.arm("7e0c-b", RemoteMode::Prompt, "Pr0mpt-Pw-0", 30).await;
    assert_eq!(rig.option("approve-mode").as_deref(), Some("click"));
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(rig.states().last(), Some(&RemoteState::disarmed("7e0c-b")));
    rig.assert_disarmed();
}

#[tokio::test(start_paused = true)]
async fn a_session_without_a_time_limit_gets_the_default_and_limits_are_bounded() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 0).await;
    tokio::time::sleep(Duration::from_secs(119)).await;
    assert!(rig.password().is_some());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(rig.password(), None);

    // A week is cut to an hour.
    rig.arm("7e0c-b", RemoteMode::Unattended, "pw-b", 7 * 24 * 3600).await;
    tokio::time::sleep(Duration::from_secs(3599)).await;
    assert!(rig.password().is_some());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(rig.password(), None);
}

#[tokio::test(start_paused = true)]
async fn a_disarm_message_disarms() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 120).await;
    rig.forget();

    let state = rig.manager.disarm("7e0c-a").await;
    assert_eq!(state, RemoteState::disarmed("7e0c-a"));
    assert_eq!(rig.states(), [state]);
    assert_eq!(rig.outline(), disarm_outline());
    rig.assert_disarmed();

    // The session's timer has nothing left to do.
    rig.forget();
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(rig.outline().is_empty());
    assert!(rig.states().is_empty());

    // A disarm with nothing armed closes the module again; it does no harm.
    let state = rig.manager.disarm("7e0c-zz").await;
    assert_eq!(state, RemoteState::disarmed("7e0c-zz"));
    assert_eq!(rig.outline(), disarm_outline());
}

#[tokio::test(start_paused = true)]
async fn a_second_arm_replaces_the_first() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "pw-first", 60).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    rig.arm("7e0c-b", RemoteMode::Unattended, "pw-second", 600).await;

    assert_eq!(
        rig.states(),
        [
            RemoteState::armed("7e0c-a", ID.into()),
            RemoteState::disarmed("7e0c-a"),
            RemoteState::armed("7e0c-b", ID.into()),
        ]
    );
    assert_eq!(rig.password().as_deref(), Some("pw-second"));

    // The first session's time limit passes: the second stays armed.
    rig.forget();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(rig.password().as_deref(), Some("pw-second"));
    assert!(rig.outline().is_empty());

    // A late disarm for the first session is answered and changes nothing.
    assert_eq!(rig.manager.disarm("7e0c-a").await, RemoteState::disarmed("7e0c-a"));
    assert_eq!(rig.password().as_deref(), Some("pw-second"));
    assert!(rig.outline().is_empty());

    // The second one ends at its own time.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(rig.states().last(), Some(&RemoteState::disarmed("7e0c-b")));
    rig.assert_disarmed();
}

/// The server opens file transfer for a connected session by arming the device again for that same session ID with
/// a new password (lab run of review pass 3, finding 2). That works after the session's time limit has disarmed the
/// module, and while it is still armed; the old password stops working, and the new time limit counts from the new arm.
#[tokio::test(start_paused = true)]
async fn the_same_session_can_be_armed_again_with_a_new_password() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "pw-launch", 120).await;
    tokio::time::sleep(Duration::from_secs(121)).await;
    rig.assert_disarmed();
    rig.forget();

    // Long after the time limit: armed again, with the new password.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-transfer-1", 120).await;
    assert_eq!(state, RemoteState::armed("7e0c-a", ID.into()));
    assert_eq!(rig.states(), [state]);
    assert_eq!(rig.outline(), arm_outline());
    assert_eq!(rig.password().as_deref(), Some("pw-transfer-1"));

    // Again while still armed: no "disarmed" for the session in between, and the earlier timer no longer applies.
    tokio::time::sleep(Duration::from_secs(100)).await;
    rig.forget();
    let state = rig.arm("7e0c-a", RemoteMode::Prompt, "pw-transfer-2", 120).await;
    assert_eq!(rig.states(), [state]);
    assert_eq!(rig.password().as_deref(), Some("pw-transfer-2"));
    assert_eq!(rig.option("approve-mode").as_deref(), Some("click"));
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        rig.password().as_deref(),
        Some("pw-transfer-2"),
        "the first re-arm's time limit has passed, not this one's"
    );
    tokio::time::sleep(Duration::from_secs(91)).await;
    assert_eq!(rig.states().last(), Some(&RemoteState::disarmed("7e0c-a")));
    rig.assert_disarmed();
}

#[tokio::test(start_paused = true)]
async fn requests_the_policy_does_not_allow_are_refused_before_anything_runs() {
    let rig = Rig::ready().await;
    let refused = |state: RemoteState| {
        assert_eq!(state.status, RemoteStatus::Failed);
        state.error.unwrap_or_default()
    };

    let state = rig
        .manager
        .arm(&disabled(), request("7e0c-a", RemoteMode::Unattended, "pw", 120))
        .await;
    assert_eq!(refused(state), "remote access is not enabled for this device");

    let mut prompt_only = policy();
    prompt_only.access = RemoteAccess::Prompt;
    let state = rig
        .manager
        .arm(&prompt_only, request("7e0c-a", RemoteMode::Unattended, "pw", 120))
        .await;
    assert_eq!(
        refused(state),
        "this device's policy requires the signed-in user to accept the connection"
    );

    // The server judges "signed in" from a heartbeat that can be a minute old; the device knows.
    let mut ask_when_signed_in = policy();
    ask_when_signed_in.access = RemoteAccess::PromptIfSignedIn;
    rig.fake.state().signed_in = true;
    let state = rig
        .manager
        .arm(
            &ask_when_signed_in,
            request("7e0c-a", RemoteMode::Unattended, "pw", 120),
        )
        .await;
    assert_eq!(refused(state), super::manager::SIGNED_IN_USER_MUST_ACCEPT);

    assert_eq!(
        refused(rig.arm("7e0c-a", RemoteMode::Unattended, "", 120).await),
        "the server sent no usable password for an unattended session"
    );
    assert_eq!(
        refused(
            rig.arm("7e0c-a", RemoteMode::Unattended, "pw\nwith a line break", 120)
                .await
        ),
        "the server sent no usable password for an unattended session"
    );
    assert_eq!(
        refused(rig.arm("7e0c-a", RemoteMode::Unknown, "pw", 120).await),
        "the requested mode is not supported by this agent"
    );
    // A prompt session whose password was sent but cannot be set is refused, not armed with the prompt alone.
    for unusable in ["pw\nwith a line break", &"p".repeat(129)] {
        assert_eq!(
            refused(rig.arm("7e0c-a", RemoteMode::Prompt, unusable, 120).await),
            "the server sent a password for this session that cannot be used"
        );
    }
    assert!(rig.outline().is_empty());
    rig.assert_disarmed();

    let rig = Rig::new(FakeModule::absent(), false);
    assert_eq!(
        refused(rig.arm("7e0c-a", RemoteMode::Unattended, "pw", 120).await),
        "ITKJ Remote is not installed on this device"
    );
    assert!(rig.outline().is_empty(), "an arm request never installs");
}

#[tokio::test(start_paused = true)]
async fn a_module_that_is_not_configured_yet_is_configured_before_it_is_armed() {
    // Installed by someone else, service stopped, and the agent has no record of it.
    let fake = FakeModule::installed();
    fake.state().service = RemoteServiceState::Stopped;
    let rig = Rig::new(fake, false);
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;

    assert_eq!(state, RemoteState::armed("7e0c-a", ID.into()));
    assert_eq!(
        rig.outline(),
        sequence(&[&words(&["ensure-service"]), &configure_outline(), &arm_outline(),])
    );
    assert_eq!(rig.password().as_deref(), Some("pw-a"));
    assert!(rig.stored().config_hash.is_some());
    assert!(!rig.stored().installed_by_agent);
}

#[tokio::test(start_paused = true)]
async fn module_failures_while_arming_are_answered_as_failed_and_the_module_is_closed() {
    let failed = |state: &RemoteState| {
        assert_eq!(state.status, RemoteStatus::Failed);
        assert_eq!(state.id, None);
        state.error.clone().unwrap_or_default()
    };

    // The password is not confirmed (the module's session process is not up).
    let rig = Rig::ready().await;
    rig.fake.state().answer("--password", 1, Ok(""));
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(
        failed(&state),
        "ITKJ Remote did not confirm the password change (is its service running?)"
    );
    assert_eq!(rig.states(), [state]);
    assert_eq!(
        rig.outline()[5..],
        disarm_outline()[..],
        "closed again after the failure"
    );
    rig.assert_disarmed();

    // The module refuses the caller.
    let rig = Rig::ready().await;
    rig.fake.state().answer(
        "--option approve-mode",
        1,
        Ok("Installation and administrative privileges required!\r\n"),
    );
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(
        failed(&state),
        "ITKJ Remote refused: it is not installed properly or the agent lacks administrative rights"
    );
    assert_eq!(rig.password(), None, "the password was never set");

    // The build has its settings locked.
    let rig = Rig::ready().await;
    rig.fake
        .state()
        .answer("--password", 1, Ok("Settings are disabled!\r\n"));
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(
        failed(&state),
        "ITKJ Remote refused: its settings are locked in this build"
    );

    // The ID is not a number: the session cannot be reached, so it is closed.
    let rig = Rig::ready().await;
    rig.fake.state().id_output = "BLUE-APP01\r\n".into();
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(failed(&state), "ITKJ Remote reported an ID that is not a number");
    rig.assert_disarmed();

    // The program hangs and is stopped by the runner.
    let rig = Rig::ready().await;
    rig.fake.state().answer(
        "--get-id",
        1,
        Err("ITKJ-Remote.exe --get-id did not finish within 30 seconds and was stopped"),
    );
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(
        failed(&state),
        "ITKJ-Remote.exe --get-id did not finish within 30 seconds and was stopped"
    );
    rig.assert_disarmed();

    // The service is down and cannot be started.
    let rig = Rig::ready().await;
    rig.fake.state().service = RemoteServiceState::Stopped;
    rig.fake.state().service_error = Some("the service did not start in time".into());
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(
        failed(&state),
        "the ITKJ Remote service is not running and could not be started: the service did not start in time"
    );

    // No timer was left behind by any of them.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(rig.states().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_arm_request_does_not_wait_for_a_running_install() {
    let fake = FakeModule::absent();
    fake.state().fetch_delay = Duration::from_secs(300);
    let rig = Rig::new(fake, false);
    let manager = rig.manager.clone();
    let install = tokio::spawn(async move { manager.reconcile(&policy()).await });
    tokio::time::sleep(Duration::from_secs(1)).await;

    let started = Instant::now();
    let state = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    assert_eq!(state, RemoteState::failed("7e0c-a", BUSY));
    assert!(
        started.elapsed() >= Duration::from_secs(25) && started.elapsed() < Duration::from_secs(26),
        "answered while the server still waits"
    );
    // The inventory does not wait for it either.
    assert_eq!(rig.manager.inventory().await, None);

    install.await.expect("install");
    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));
    assert_eq!(rig.states(), [state], "nothing was armed afterward");
    rig.assert_disarmed();
    assert!(rig.manager.inventory().await.expect("now").configured);

    // A request that has already waited too long in the queue is not started at all.
    let mut late = request("7e0c-b", RemoteMode::Unattended, "pw-b", 120);
    tokio::time::sleep(Duration::from_secs(60)).await;
    late.received = Instant::now() - Duration::from_secs(40);
    rig.forget();
    let state = rig.manager.arm(&policy(), late).await;
    assert_eq!(state.status, RemoteStatus::Failed);
    assert!(rig.outline().iter().all(|c| !c.starts_with("--password ***")));
    rig.assert_disarmed();
}

#[tokio::test(start_paused = true)]
async fn settings_are_read_back_because_a_silent_write_proves_nothing() {
    // A build that does not store a value equal to its default and leaves the stored one
    // alone: after a prompted session, writing approve-mode password changes nothing.
    let rig = Rig::ready().await;
    rig.fake.state().default_writes_ignored = true;
    rig.arm("7e0c-a", RemoteMode::Prompt, "Pr0mpt-Pw-0", 600).await;
    assert_eq!(rig.option("approve-mode").as_deref(), Some("click"));
    rig.forget();
    assert_eq!(rig.manager.disarm("7e0c-a").await, RemoteState::disarmed("7e0c-a"));
    assert_eq!(
        rig.outline(),
        [
            "--option approve-mode password",
            "--option approve-mode",
            // Still click: remove the stored value, which leaves the default.
            "--option approve-mode \"\"",
            "--option approve-mode",
            "--option verification-method use-permanent-password",
            "--option verification-method",
            "--password \"\"",
        ]
    );
    rig.assert_disarmed();

    // A build that fixes approve-mode to something else cannot be disarmed, and says so.
    let rig = Rig::ready().await;
    rig.fake.state().pinned.insert("approve-mode".into(), "click".into());
    let state = rig.manager.disarm("7e0c-a").await;
    assert_eq!(
        state,
        RemoteState::failed(
            "7e0c-a",
            "ITKJ Remote could not be disarmed: ITKJ Remote did not keep approve-mode password"
        )
    );
    assert_eq!(rig.inventories().pop().expect("report").error, state.error);

    // A prompt that cannot be switched on is a failed arm, not a session nobody is asked about.
    let rig = Rig::ready().await;
    rig.fake.state().pinned.insert("approve-mode".into(), "password".into());
    let state = rig.arm("7e0c-a", RemoteMode::Prompt, "Pr0mpt-Pw-0", 120).await;
    assert_eq!(
        state,
        RemoteState::failed(
            "7e0c-a",
            "ITKJ Remote did not keep approve-mode click (it reports \"password\")"
        )
    );
    rig.assert_disarmed();

    // A permission the policy grants but the build withholds, and the other way around.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake
        .state()
        .pinned
        .insert("enable-file-transfer".into(), "N".into());
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("ITKJ Remote could not be configured: ITKJ Remote did not keep enable-file-transfer Y (it reports \"N\")")
    );
    assert!(!report.configured);
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().pinned.insert("enable-audio".into(), "Y".into());
    rig.manager.reconcile(&policy()).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("ITKJ Remote could not be configured: ITKJ Remote did not keep enable-audio N (it reports \"Y\")")
    );

    // A tunnel or the terminal that someone turned on in the module's settings is off again
    // after the next configuration.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.reconcile(&policy()).await;
    rig.fake.state().options.insert("enable-tunnel".into(), "Y".into());
    rig.fake.state().options.insert("enable-terminal".into(), "Y".into());
    let mut changed = policy();
    changed.server.relay = "relay2.example.com:21117".into();
    rig.manager.reconcile(&changed).await;
    assert_eq!(rig.inventories().pop().expect("report").error, None);
    assert_eq!(rig.option("enable-tunnel").as_deref(), Some("N"));
    assert_eq!(rig.option("enable-terminal").as_deref(), Some("N"));
    // A module that keeps a tunnel on is not left configured.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.fake.state().pinned.insert("enable-tunnel".into(), "Y".into());
    rig.manager.reconcile(&policy()).await;
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("ITKJ Remote could not be configured: ITKJ Remote did not keep enable-tunnel N (it reports \"Y\")")
    );
    assert!(!report.configured);

    // The three options the build pins itself read N whatever is written; that is as wanted.
    let rig = Rig::ready().await;
    assert_eq!(rig.option("direct-server").as_deref(), Some("N"));
    assert_eq!(rig.option("allow-auto-update").as_deref(), Some("N"));
    assert!(
        !rig.fake.state().options.contains_key("direct-server"),
        "nothing was stored"
    );
}

// ----------------------------------------------- startup, policy, uninstall

#[tokio::test(start_paused = true)]
async fn the_module_is_disarmed_when_the_agent_starts() {
    // A previous run of the agent ended while a session was armed.
    let fake = FakeModule::installed();
    {
        let mut state = fake.state();
        state.password = Some("left-over".into());
        state.options.insert("approve-mode".into(), "click".into());
    }
    let rig = Rig::new(fake, false);
    rig.manager.startup().await;
    assert_eq!(rig.outline(), disarm_outline());
    rig.assert_disarmed();

    // Once per run.
    rig.forget();
    rig.manager.startup().await;
    assert!(rig.outline().is_empty());

    // Nothing installed: nothing to do.
    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.startup().await;
    assert!(rig.outline().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_policy_that_turns_remote_access_off_disarms_and_removes_the_module() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 600).await;
    rig.forget();

    rig.manager.reconcile(&disabled()).await;
    assert_eq!(rig.outline(), sequence(&[&disarm_outline(), &words(&["uninstall"])]));
    assert_eq!(rig.states(), [RemoteState::disarmed("7e0c-a")]);
    assert_eq!(rig.password(), None);
    assert!(!rig.fake.state().installed);
    assert_eq!(rig.stored(), StateFile::default());
    assert_eq!(rig.inventories(), [RemoteInventory::default()]);
    assert!(
        !rig.fake.state().data_left,
        "the module's ID, keys, and settings go with a module the agent installed"
    );

    // Nothing more happens while it stays off, and the old session's timer is gone.
    rig.forget();
    rig.manager.reconcile(&disabled()).await;
    tokio::time::sleep(Duration::from_secs(700)).await;
    assert!(rig.outline().is_empty());
    assert!(rig.sent.lock().expect("lock").is_empty());

    // Turned on again: installed again.
    rig.manager.reconcile(&policy()).await;
    assert!(rig.fake.state().installed);
    assert!(rig.stored().installed_by_agent);
}

#[tokio::test(start_paused = true)]
async fn a_module_the_agent_did_not_install_is_disarmed_but_not_removed() {
    // Somebody installed the module by hand; the policy then enables remote access.
    let rig = Rig::new(FakeModule::installed(), false);
    rig.manager.reconcile(&policy()).await;
    assert!(
        !rig.stored().installed_by_agent,
        "upgrading a copy does not make it the agent's"
    );
    rig.arm("7e0c-a", RemoteMode::Prompt, "Pr0mpt-Pw-0", 600).await;
    rig.forget();

    rig.manager.reconcile(&disabled()).await;
    assert_eq!(rig.outline()[..5], disarm_outline()[..]);
    assert!(!rig.fake.state().calls.contains(&Call::Uninstall));
    assert!(rig.fake.state().installed);
    assert!(rig.fake.state().data_left, "its data is not the agent's to delete");
    assert_eq!(rig.states(), [RemoteState::disarmed("7e0c-a")]);
    rig.assert_disarmed();
    let report = rig.inventories().pop().expect("report");
    assert!(report.installed && !report.configured);
    assert_eq!(report.error, None);

    // And then it is left alone.
    rig.forget();
    rig.manager.reconcile(&disabled()).await;
    assert!(rig.outline().is_empty());

    // A copy the agent never touched is not touched by a policy that is off.
    let rig = Rig::new(FakeModule::installed(), false);
    rig.manager.reconcile(&disabled()).await;
    assert!(rig.outline().iter().all(|c| c == "--get-id"), "{:?}", rig.outline());
}

#[tokio::test(start_paused = true)]
async fn removal_that_fails_is_reported() {
    let rig = Rig::ready().await;
    rig.fake.state().uninstall_removes = false;
    let started = Instant::now();
    rig.manager.reconcile(&disabled()).await;
    assert!(
        started.elapsed() >= Duration::from_secs(60),
        "the files were waited for"
    );
    let report = rig.inventories().pop().expect("report");
    assert_eq!(
        report.error.as_deref(),
        Some("the ITKJ Remote uninstaller finished but the program is still installed")
    );
    assert!(report.installed);
    assert!(rig.stored().installed_by_agent, "so that it is tried again");
    rig.assert_disarmed();

    rig.fake.state().uninstall_removes = true;
    rig.manager.reconcile(&disabled()).await;
    assert_eq!(rig.inventories().pop().expect("report"), RemoteInventory::default());
}

#[tokio::test(start_paused = true)]
async fn a_module_that_cannot_be_closed_is_tried_again() {
    let rig = Rig::ready().await;
    rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 600).await;
    // The module's service stops: its password can no longer be changed.
    rig.fake.state().service = RemoteServiceState::Stopped;
    rig.forget();

    let state = rig.manager.disarm("7e0c-a").await;
    assert_eq!(state.status, RemoteStatus::Failed);
    assert_eq!(
        state.error.as_deref(),
        Some("ITKJ Remote could not be disarmed: ITKJ Remote did not confirm the password change (is its service running?)")
    );
    let report = rig.inventories().pop().expect("report");
    assert_eq!(report.error, state.error);
    assert_eq!(report.service, RemoteServiceState::Stopped);
    assert!(rig.manager.retry_close().await, "still owed");

    // The next look at the policy starts the service and closes the module.
    rig.manager.reconcile(&policy()).await;
    rig.assert_disarmed();
    assert!(!rig.manager.retry_close().await);
    assert_eq!(rig.inventories().pop().expect("report").error, None);

    // Without a policy round, the retry alone does it once the service is back.
    rig.arm("7e0c-b", RemoteMode::Unattended, "pw-b", 600).await;
    rig.fake.state().service = RemoteServiceState::Stopped;
    rig.manager.disarm("7e0c-b").await;
    rig.fake.state().service = RemoteServiceState::Running;
    assert!(!rig.manager.retry_close().await);
    rig.assert_disarmed();
    assert_eq!(rig.inventories().pop().expect("report").error, None);
}

#[tokio::test(start_paused = true)]
async fn the_stopping_agent_disarms_an_armed_module() {
    let rig = Rig::ready().await;
    rig.manager.shutdown().await;
    assert!(rig.outline().is_empty(), "nothing armed, nothing to do");

    rig.arm("7e0c-a", RemoteMode::Unattended, "Sess1on-Pw", 600).await;
    rig.forget();
    rig.manager.shutdown().await;
    assert_eq!(rig.outline(), disarm_outline());
    assert_eq!(rig.states(), [RemoteState::disarmed("7e0c-a")]);
    rig.assert_disarmed();
}

#[tokio::test(start_paused = true)]
async fn uninstalling_the_agent_takes_its_module_along() {
    let rig = Rig::ready().await;
    rig.fake.state().password = Some("left-over".into());
    // A fresh manager over the same data folder, as `itkj-agent uninstall` builds it.
    let uninstall = Rig::in_dir(rig.fake.clone(), false, rig.dir.clone());
    assert_eq!(uninstall.manager.retire().await, Ok(Some("ITKJ Remote was removed.")));
    assert_eq!(
        uninstall.outline(),
        sequence(&[&disarm_outline(), &words(&["uninstall"])])
    );
    assert!(!rig.fake.state().installed);
    assert_eq!(uninstall.manager.retire().await, Ok(None), "nothing left to do");

    // A module that was there before the agent is closed and stays.
    let fake = FakeModule::installed();
    fake.state().password = Some("left-over".into());
    let rig = Rig::new(fake, false);
    assert_eq!(
        rig.manager.retire().await,
        Ok(Some(
            "ITKJ Remote was disarmed and left installed (the agent did not install it)."
        ))
    );
    assert!(rig.fake.state().installed);
    rig.assert_disarmed();

    // A failing uninstaller is a problem the person uninstalling gets to see.
    let rig = Rig::ready().await;
    rig.fake.state().uninstall_error =
        Some("ITKJ-Remote.exe --uninstall could not be started: access is denied".into());
    assert_eq!(
        rig.manager.retire().await,
        Err(
            "ITKJ Remote could not be removed: ITKJ-Remote.exe --uninstall could not be started: access is denied"
                .to_string()
        )
    );
}

// -------------------------------------------------------------- safe mode

#[tokio::test(start_paused = true)]
async fn safe_mode_never_starts_the_module_or_changes_it() {
    // Installed, with a password left behind: even that is left as it is.
    let fake = FakeModule::installed();
    fake.state().password = Some("left-over".into());
    let rig = Rig::new(fake, true);

    rig.manager.startup().await;
    rig.manager.reconcile(&policy()).await;
    let armed = rig.arm("7e0c-a", RemoteMode::Unattended, "pw-a", 120).await;
    let prompted = rig.arm("7e0c-b", RemoteMode::Prompt, "", 120).await;
    let disarmed = rig.manager.disarm("7e0c-a").await;
    assert!(!rig.manager.retry_close().await);
    rig.manager.shutdown().await;
    tokio::time::sleep(Duration::from_secs(900)).await;

    for state in [&armed, &prompted, &disarmed] {
        assert_eq!(state.status, RemoteStatus::Failed);
        assert_eq!(state.error.as_deref(), Some("refused: agent is in safe mode"));
        assert_eq!(state.error.as_deref(), Some(SAFE_MODE_REFUSAL));
    }
    // The inventory says what is there and why the agent does nothing about it.
    let expected = RemoteInventory {
        installed: true,
        version: None,
        id: None,
        service: RemoteServiceState::Running,
        configured: false,
        error: Some("remote access skipped: agent is in safe mode".into()),
    };
    assert_eq!(expected.error.as_deref(), Some(SAFE_MODE_REMOTE_MESSAGE));
    assert_eq!(rig.inventories(), std::slice::from_ref(&expected));
    assert_eq!(rig.manager.inventory().await, Some(expected.clone()));

    // With remote access off, a copy the agent never touched is left alone anyway: nothing is withheld.
    rig.manager.reconcile(&disabled()).await;
    assert_eq!(
        rig.inventories().pop(),
        Some(RemoteInventory {
            error: None,
            ..expected
        })
    );

    assert!(rig.fake.state().calls.is_empty(), "{:?}", rig.outline());
    assert_eq!(rig.password().as_deref(), Some("left-over"));
    assert!(!rig.dir.join("remote-state.json").exists());
    assert!(!rig.dir.join("tmp").exists(), "nothing was downloaded");

    // Not installed and asked to install: refused, and reported as such.
    let rig = Rig::new(FakeModule::absent(), true);
    rig.manager.reconcile(&policy()).await;
    assert!(rig.fake.state().calls.is_empty());
    assert_eq!(
        rig.inventories(),
        [RemoteInventory {
            error: Some(SAFE_MODE_REMOTE_MESSAGE.into()),
            ..RemoteInventory::default()
        }]
    );
    // With remote access off there is nothing the agent was kept from doing.
    rig.manager.reconcile(&disabled()).await;
    assert_eq!(rig.inventories().pop(), Some(RemoteInventory::default()));
    assert_eq!(rig.manager.retire().await, Ok(None));
}

// ------------------------------------------------------------ the password

#[tokio::test(start_paused = true)]
async fn the_session_password_reaches_the_module_and_nothing_else() {
    let log = captured_log();
    const FIRST: &str = "Zq7-first-session-pw-41c9";
    const SECOND: &str = "Zq7-second-session-pw-8a2e";
    const THIRD: &str = "Zq7-third-session-pw-f00d";

    let rig = Rig::new(FakeModule::absent(), false);
    rig.manager.startup().await;
    rig.manager.reconcile(&policy()).await;

    // Armed, replaced, ended by its time limit.
    let first = request("7e0c-a", RemoteMode::Unattended, FIRST, 60);
    let printed_request = format!("{first:?}");
    rig.manager.arm(&policy(), first).await;
    rig.arm("7e0c-b", RemoteMode::Unattended, SECOND, 60).await;
    tokio::time::sleep(Duration::from_secs(61)).await;
    // A failing module that repeats the password in what it prints.
    rig.fake
        .state()
        .answer("--password", 1, Ok("Failed to store Zq7-third-session-pw-f00d\r\n"));
    let failed = rig.arm("7e0c-c", RemoteMode::Unattended, THIRD, 60).await;
    assert_eq!(failed.status, RemoteStatus::Failed);
    // A hanging module, a refusal, a disarm, a changed policy, and the end.
    rig.fake.state().answer(
        "--password",
        1,
        Err("ITKJ-Remote.exe --password did not finish within 30 seconds and was stopped"),
    );
    rig.arm("7e0c-d", RemoteMode::Unattended, THIRD, 60).await;
    rig.arm("7e0c-e", RemoteMode::Unattended, THIRD, 60).await;
    rig.manager.disarm("7e0c-e").await;
    rig.arm("7e0c-f", RemoteMode::Unattended, THIRD, 60).await;
    let mut moved = policy();
    moved.server.rendezvous = "remote.example.com:21116".into();
    rig.manager.reconcile(&moved).await;
    rig.arm("7e0c-g", RemoteMode::Unattended, THIRD, 60).await;
    rig.manager.reconcile(&disabled()).await;

    // The module did get every password, as an argument.
    let given: Vec<String> = rig
        .fake
        .state()
        .switches()
        .iter()
        .filter_map(|s| match s {
            Switch::SetPassword(p) if !p.expose().is_empty() => Some(p.expose().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(given, [FIRST, SECOND, THIRD, THIRD, THIRD, THIRD, THIRD]);

    let mut places: Vec<(String, String)> = Vec::new();
    for line in rig.fake.state().logged.iter() {
        places.push(("what the runner logs".into(), line.clone()));
    }
    for line in log.lines() {
        places.push(("the agent's log".into(), line));
    }
    for outgoing in rig.sent.lock().expect("lock").iter() {
        let text = match outgoing {
            Outgoing::State(s) => serde_json::to_string(s).expect("json"),
            Outgoing::Inventory(i) => serde_json::to_string(i).expect("json"),
        };
        places.push(("what is sent to the server".into(), text));
    }
    places.push(("a printed request".into(), printed_request));
    places.push(("the outline of calls".into(), rig.outline().join("\n")));
    fn files(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else {
                out.push((
                    format!("the file {}", path.display()),
                    String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default()).into_owned(),
                ));
            }
        }
    }
    files(&rig.dir, &mut places);

    assert!(places.iter().any(|(place, _)| place == "the agent's log"));
    assert!(places.iter().any(|(place, _)| place.starts_with("the file")));
    assert!(
        places.iter().any(|(_, text)| text.contains("--password ***")),
        "the redacted form is what is logged"
    );
    for (place, text) in &places {
        for password in [FIRST, SECOND, THIRD, "Zq7-"] {
            assert!(!text.contains(password), "a password appears in {place}: {text}");
        }
    }
}

const TOKEN_KEY: &str = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=";

fn with_token_key(key: &str) -> RemotePolicy {
    let mut p = policy();
    p.server.token_key = key.to_string();
    p
}

/// The session token key goes into the module with the rest of the
/// configuration, is read back exactly, is written again when it changes,
/// and is cleared when the server stops sending it.
#[tokio::test(start_paused = true)]
async fn the_token_key_is_written_read_back_and_cleared() {
    let rig = Rig::ready().await;
    assert_eq!(rig.option("itkj-token-key"), None);

    rig.manager.reconcile(&with_token_key(TOKEN_KEY)).await;
    assert_eq!(rig.option("itkj-token-key").as_deref(), Some(TOKEN_KEY));
    let outline = rig.outline();
    let at = outline
        .iter()
        .position(|c| *c == format!("--option itkj-token-key {TOKEN_KEY}"))
        .unwrap_or_else(|| panic!("the key is not written: {outline:?}"));
    assert_eq!(outline[at + 1], "--option itkj-token-key", "and read back");
    assert_eq!(rig.stored().last_error, None);
    assert!(rig.stored().config_hash.is_some());
    rig.assert_disarmed();

    // Unchanged: nothing is written again.
    rig.forget();
    rig.manager.reconcile(&with_token_key(TOKEN_KEY)).await;
    assert!(rig.outline().is_empty(), "{:?}", rig.outline());

    // The server stops sending it (the rendezvous server was rolled back): the module's key goes.
    rig.manager.reconcile(&policy()).await;
    assert_eq!(rig.option("itkj-token-key"), None);
    assert!(rig.outline().contains(&"--option itkj-token-key \"\"".to_string()));
}

/// Settings written into the module are reported at once even though the
/// section reads the same, because the server counts the device as having
/// taken them only when a report arrives after the change (lab run of review
/// pass 3: the count of devices still to confirm stayed at 1 for the hour until
/// the next periodic inventory).
#[tokio::test(start_paused = true)]
async fn rewritten_settings_are_reported_even_when_the_section_reads_the_same() {
    let rig = Rig::ready().await;

    rig.manager.reconcile(&with_token_key(TOKEN_KEY)).await;
    let sent = rig.inventories();
    assert_eq!(sent.len(), 1, "the key was written: reported");
    assert!(sent[0].installed && sent[0].configured);

    rig.forget();
    rig.manager.reconcile(&policy()).await;
    assert_eq!(rig.option("itkj-token-key"), None);
    assert_eq!(rig.inventories().len(), 1, "the key was cleared: reported");

    rig.forget();
    rig.manager.reconcile(&policy()).await;
    assert!(rig.sent.lock().expect("lock").is_empty(), "nothing written, nothing reported");
}

/// A key the module does not keep, or one that is not a key, fails the
/// configuration and leaves the module disarmed.
#[tokio::test(start_paused = true)]
async fn a_token_key_that_does_not_take_is_an_error() {
    let rig = Rig::ready().await;
    // A build that ignores the write (or has the option fixed).
    rig.fake.state().pinned.insert("itkj-token-key".into(), String::new());
    rig.manager.reconcile(&with_token_key(TOKEN_KEY)).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some(format!("ITKJ Remote could not be configured: ITKJ Remote did not keep itkj-token-key {TOKEN_KEY} (it reports \"\")").as_str())
    );
    assert_eq!(rig.stored().config_hash, None);
    rig.assert_disarmed();

    // Not 32 bytes of standard base64: nothing is applied, and the module is closed.
    let rig = Rig::ready().await;
    rig.manager.reconcile(&with_token_key("S2V5PQ==")).await;
    assert_eq!(
        rig.inventories().pop().expect("report").error.as_deref(),
        Some("ITKJ Remote was not configured: the session token key in the policy is not valid")
    );
    assert!(!rig.outline().iter().any(|c| c.starts_with("--config")));
    rig.assert_disarmed();
}

// ------------------------------------------------------- firewall rules

#[tokio::test(start_paused = true)]
async fn rules_an_older_installer_added_are_removed_once_per_run() {
    let rig = Rig::ready().await;
    // Installed before agent 0.1.21, whose installer added its rules; then the new agent starts.
    rig.fake.state().firewall_rules = 2;
    let removals = rig.fake.state().firewall_removals;
    let again = Rig::in_dir(rig.fake.clone(), false, rig.dir.clone());
    again.manager.reconcile(&policy()).await;
    assert_eq!(rig.fake.state().firewall_rules, 0);
    assert_eq!(rig.fake.state().firewall_removals, removals + 1);

    // Looked for once in a run of the agent, not at every reconcile.
    again.manager.reconcile(&policy()).await;
    assert_eq!(rig.fake.state().firewall_removals, removals + 1);
    // Nothing else was done: the only call is the ID for the first report of the new run.
    assert_eq!(again.outline(), ["--get-id"]);
    assert_eq!(again.inventories().last().and_then(|i| i.error.clone()), None);
}

#[tokio::test(start_paused = true)]
async fn the_installer_is_asked_for_no_rules_and_rules_it_adds_anyway_are_removed() {
    let fake = FakeModule::absent();
    // An older package that does not know FIREWALLRULES=0.
    fake.state().setup_adds_firewall_rules = true;
    let rig = Rig::new(fake, false);
    rig.manager.reconcile(&policy()).await;

    assert_eq!(rig.stored().package_version.as_deref(), Some(VERSION));
    assert_eq!(rig.fake.state().firewall_rules, 0);
    assert!(rig
        .fake
        .state()
        .logged
        .iter()
        .any(|line| line.ends_with("(--silent-install printer=0 FIREWALLRULES=0)")));

    // An upgrade by the same kind of package: its rules go as well.
    let mut newer = policy();
    newer.package.version = "1.5.3-itkj.2".into();
    rig.manager.reconcile(&newer).await;
    assert_eq!(rig.stored().package_version.as_deref(), Some("1.5.3-itkj.2"));
    assert_eq!(rig.fake.state().firewall_rules, 0);
}

#[tokio::test(start_paused = true)]
async fn safe_mode_leaves_the_firewall_rules_alone_without_reporting_a_refusal() {
    let rig = Rig::ready().await;
    rig.fake.state().firewall_rules = 2;
    let removals = rig.fake.state().firewall_removals;
    let safe = Rig::in_dir(rig.fake.clone(), true, rig.dir.clone());
    safe.manager.reconcile(&policy()).await;

    assert_eq!(rig.fake.state().firewall_rules, 2);
    assert_eq!(rig.fake.state().firewall_removals, removals);
    assert_eq!(safe.inventories().last().and_then(|i| i.error.clone()), None);
}

#[tokio::test(start_paused = true)]
async fn rules_that_cannot_be_removed_are_tried_again_only_at_the_next_start() {
    let rig = Rig::ready().await;
    rig.fake.state().firewall_rules = 2;
    rig.fake.state().firewall_error = Some("Access is denied.".into());
    let removals = rig.fake.state().firewall_removals;
    let again = Rig::in_dir(rig.fake.clone(), false, rig.dir.clone());
    again.manager.reconcile(&policy()).await;
    again.manager.reconcile(&policy()).await;

    assert_eq!(rig.fake.state().firewall_removals, removals + 1);
    assert_eq!(rig.fake.state().firewall_rules, 2);
    // Sessions do not depend on it, so the module reports no error.
    assert_eq!(again.inventories().last().and_then(|i| i.error.clone()), None);

    // The next start of the agent tries again.
    rig.fake.state().firewall_error = None;
    let later = Rig::in_dir(rig.fake.clone(), false, rig.dir.clone());
    later.manager.reconcile(&policy()).await;
    assert_eq!(rig.fake.state().firewall_rules, 0);
}
