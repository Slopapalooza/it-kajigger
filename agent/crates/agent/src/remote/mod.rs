//! ITKJ Remote (protocol section 9): the separate remote-control program
//! the agent installs, configures, arms for one session at a time, and
//! reports on. The agent never streams a screen itself.
//!
//! - `runner` describes what the agent needs from the machine as traits;
//!   `windows` and `download` are the real implementations.
//! - `parse` reads what the module's command line prints.
//! - `state` is the small file the agent keeps between runs.
//! - `manager` is the state machine.
//! - This file connects the manager to the running agent: the message
//!   queue, the two background tasks, and agent uninstall.

mod download;
mod manager;
mod parse;
mod runner;
mod state;
#[cfg(windows)]
mod windows;

#[cfg(test)]
pub mod fake;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use kajigger_common::paths::Paths;
use kajigger_common::protocol::{RemoteAction, RemoteMessage};
use tokio::sync::mpsc;
use tokio::time::Instant;

pub use download::ServerPackages;
pub use manager::{ArmRequest, Manager, Outgoing};
pub use runner::{ModuleRunner, PackageSource};

use crate::core::Core;
use crate::safety::SafeMode;

/// How often the machine is compared with the policy when nothing else prompts it.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(600);
/// How soon a module that could not be disarmed is tried again.
const CLOSE_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// How long the stopping agent spends on disarming an armed module.
pub const SHUTDOWN_BUDGET: Duration = Duration::from_secs(15);
/// `remote` messages waiting to be handled; more than this is a flood.
const QUEUE_LENGTH: usize = 32;

/// The module on this machine.
#[cfg(windows)]
pub fn system_runner() -> Box<dyn ModuleRunner> {
    Box::new(windows::WindowsRunner::new())
}

#[cfg(not(windows))]
pub fn system_runner() -> Box<dyn ModuleRunner> {
    use futures_util::future::BoxFuture;
    use kajigger_common::protocol::RemoteServiceState;

    use crate::platform::UNSUPPORTED;
    use crate::safety::SystemChange;
    use runner::Switch;

    struct Unsupported;
    impl ModuleRunner for Unsupported {
        fn is_installed(&self) -> bool {
            false
        }
        fn installed_fingerprint(&self) -> Option<String> {
            None
        }
        fn service_state(&self) -> RemoteServiceState {
            RemoteServiceState::Missing
        }
        fn user_signed_in(&self) -> bool {
            false
        }
        fn run_switch<'a>(&'a self, _: &'a SystemChange, _: &'a Switch) -> BoxFuture<'a, Result<String, String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn run_setup<'a>(
            &'a self,
            _: &'a SystemChange,
            _: &'a std::path::Path,
        ) -> BoxFuture<'a, Result<String, String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn remove_setup_leftovers<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn ensure_service<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<bool, String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn uninstall<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn remove_module_data<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
    }
    Box::new(Unsupported)
}

struct Queued {
    message: RemoteMessage,
    received: Instant,
}

/// The manager plus the queue of `remote` messages. Messages are handled
/// one at a time in the order they arrived, so an `arm` and the `disarm`
/// that follows it can never change places.
pub struct Remote {
    pub manager: Arc<Manager>,
    queue_tx: mpsc::Sender<Queued>,
    queue_rx: tokio::sync::Mutex<mpsc::Receiver<Queued>>,
}

impl Remote {
    pub fn new(manager: Arc<Manager>) -> Remote {
        let (queue_tx, queue_rx) = mpsc::channel(QUEUE_LENGTH);
        Remote {
            manager,
            queue_tx,
            queue_rx: tokio::sync::Mutex::new(queue_rx),
        }
    }

    /// Takes a `remote` message from the session. Never waits.
    pub fn accept(&self, message: RemoteMessage) {
        let queued = Queued {
            message,
            received: Instant::now(),
        };
        if self.queue_tx.try_send(queued).is_err() {
            log::warn!(target: "remote", "too many remote access messages are waiting; one was dropped");
        }
    }
}

/// A session id the agent is willing to repeat in an answer and in its log
/// (the server sends UUIDs).
pub fn is_session_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

async fn handle(core: &Core, queued: Queued) {
    let Queued { message, received } = queued;
    if !is_session_id(&message.session_id) {
        log::warn!(target: "remote", "ignoring a remote access message without a usable session id");
        return;
    }
    match message.action {
        RemoteAction::Arm => {
            // An arm can wait in the queue behind another one for up to half a minute; a device whose approval was
            // withdrawn meanwhile (the server reconnects it as pending) is not opened. Disarming always goes ahead.
            if !core.is_approved() {
                log::warn!(target: "remote", "remote session {} was not armed: the device is not approved now", message.session_id);
                return;
            }
            let policy = core.policy();
            let request = ArmRequest {
                session_id: message.session_id,
                mode: message.mode,
                password: message.password,
                ttl_seconds: message.ttl_seconds,
                received,
            };
            core.remote.manager.arm(&policy.config.remote, request).await;
        }
        RemoteAction::Disarm => {
            core.remote.manager.disarm(&message.session_id).await;
        }
        RemoteAction::Unknown => {
            log::debug!(target: "remote", "ignoring a remote access message with an unknown action");
        }
    }
}

/// Handles `remote` messages until the agent stops.
pub async fn message_task(core: Arc<Core>) {
    let mut queue = core.remote.queue_rx.lock().await;
    loop {
        let queued = tokio::select! {
            queued = queue.recv() => match queued {
                Some(queued) => queued,
                None => return,
            },
            _ = core.stop.canceled() => return,
        };
        handle(&core, queued).await;
    }
}

/// Disarms the module once at startup, then keeps the machine in line with
/// the policy: when a policy arrives, when the device is approved, and every
/// ten minutes. Like the Defender policy, nothing is installed or removed
/// while the agent is not connected and approved.
pub async fn upkeep_task(core: Arc<Core>) {
    let manager = core.remote.manager.clone();
    manager.startup().await;
    loop {
        // Listen before looking, so a policy that arrives while this round
        // is still working starts the next round at once.
        let policy_changed = core.policy_changed.notified();
        tokio::pin!(policy_changed);
        policy_changed.as_mut().enable();

        if core.is_approved() {
            let policy = core.policy();
            manager.reconcile(&policy.config.remote).await;
        }
        let pause = if manager.retry_close().await {
            CLOSE_RETRY_INTERVAL
        } else {
            RECONCILE_INTERVAL
        };
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = &mut policy_changed => {}
            // A session ended but the module could not be disarmed: do not leave that until the next
            // regular round.
            _ = manager.close_failed.notified() => {
                tokio::select! {
                    _ = tokio::time::sleep(CLOSE_RETRY_INTERVAL) => {}
                    _ = core.stop.canceled() => return,
                }
            }
            _ = core.stop.canceled() => return,
        }
    }
}

/// For `itkj-agent uninstall`, before the data folder goes: disarms the
/// module and removes it when the agent installed it. Returns a line for the
/// person uninstalling, or `None` when the module is not on this machine.
pub fn on_agent_uninstall(paths: &Paths) -> Result<Option<&'static str>, String> {
    struct NoPackages;
    impl PackageSource for NoPackages {
        fn fetch<'a>(
            &'a self,
            _: &'a kajigger_common::policy::RemotePackage,
            _: &'a std::path::Path,
        ) -> futures_util::future::BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err("nothing is installed during uninstall".to_string()) })
        }
        fn verify<'a>(
            &'a self,
            _: &'a kajigger_common::policy::RemotePackage,
            _: &'a std::path::Path,
        ) -> futures_util::future::BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err("nothing is installed during uninstall".to_string()) })
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not start the async runtime: {e}"))?;
    // Uninstalling is an explicit administrative action, not safe mode.
    let manager = Manager::new(
        system_runner(),
        Box::new(NoPackages),
        SafeMode::new(false),
        paths.remote_state_file(),
        paths.tmp_dir(),
    );
    runtime.block_on(manager.retire())
}

#[cfg(test)]
mod wiring_tests {
    use super::*;
    use crate::core::testing;
    use fake::{Call, FakeModule};
    use kajigger_common::protocol::{
        AgentMessage, Approval, RemoteInventory, RemoteMode, RemoteState, RemoteStatus, Section, SessionPassword,
    };
    use serde_json::json;

    #[test]
    fn session_ids() {
        assert!(is_session_id("7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f"));
        assert!(is_session_id("7e0c"));
        for bad in ["", "a b", "a\nb", "id\"; rm", "é", &"a".repeat(65)] {
            assert!(!is_session_id(bad), "{bad:?}");
        }
    }

    fn remote_policy(enabled: bool) -> serde_json::Value {
        json!({"remote": {
            "enabled": enabled, "access": "unattended", "clipboard": true, "file_transfer": true, "audio": true,
            "server": {"rendezvous": "rmm.example.com:21116", "relay": "rmm.example.com:21117", "key": "S2V5PQ==",
                       "api": "https://rmm.example.com/remote/v1"},
            "package": {"version": "1.5.3-itkj.1", "sha256": "ab".repeat(32),
                        "url": "/agent/v1/download/remote?os=windows&arch=x86_64"}
        }})
    }

    fn message(action: RemoteAction, session: &str, password: &str) -> RemoteMessage {
        RemoteMessage {
            action,
            session_id: session.to_string(),
            mode: if action == RemoteAction::Arm {
                RemoteMode::Unattended
            } else {
                RemoteMode::Unknown
            },
            password: SessionPassword::new(password),
            ttl_seconds: 120,
        }
    }

    /// Frames the agent queued for the server, as (remote states, remote inventories).
    async fn frames(core: &Core) -> (Vec<RemoteState>, Vec<RemoteInventory>) {
        let mut states = Vec::new();
        let mut inventories = Vec::new();
        let mut queue = core.volatile_rx.lock().await;
        while let Ok(frame) = queue.try_recv() {
            match frame {
                AgentMessage::RemoteState(state) => states.push(state),
                AgentMessage::Inventory(inventory) if inventory.section == Section::Remote => {
                    inventories.push(serde_json::from_value(inventory.data).expect("remote inventory"))
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
        (states, inventories)
    }

    /// Lets the background tasks run until `done` holds.
    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..10_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out waiting until {what}");
    }

    /// The whole path inside the agent: a policy makes the upkeep task
    /// configure the module, queued messages are answered in order as frames
    /// for the server, and a policy that turns remote access off removes it.
    #[tokio::test(start_paused = true)]
    async fn policy_and_messages_reach_the_module_and_answers_reach_the_server() {
        let module = FakeModule::installed();
        // The agent installed this version earlier, so nothing needs to be downloaded.
        let core = testing::core_with(false, module.clone(), |paths| {
            std::fs::write(
                paths.remote_state_file(),
                r#"{"package_version": "1.5.3-itkj.1", "installed_by_agent": true}"#,
            )
            .expect("state file");
        });
        core.set_connected(true);
        core.set_approval(Approval::Approved);
        core.accept_policy(4, remote_policy(true)).await;

        let upkeep = tokio::spawn(upkeep_task(core.clone()));
        let messages = tokio::spawn(message_task(core.clone()));
        until("the module is configured", || {
            module.state().options.contains_key("custom-rendezvous-server")
        })
        .await;
        until("the upkeep task has reported", || {
            module.state().calls.last() == Some(&Call::Switch(runner::Switch::GetId))
        })
        .await;
        let (states, inventories) = frames(&core).await;
        assert!(states.is_empty());
        assert_eq!(inventories.len(), 1);
        assert!(inventories[0].installed && inventories[0].configured);
        assert_eq!(inventories[0].id.as_deref(), Some("123456789"));
        // The periodic inventory asks the manager, not a collector.
        let collected = core.collect_and_send(Section::Remote).await.expect("remote section");
        assert_eq!(collected["service"], "running");
        assert_eq!(collected["version"], "1.5.3-itkj.1");
        frames(&core).await;

        // An arm and its disarm, sent back to back, are handled in that order.
        core.remote.accept(message(RemoteAction::Arm, "7e0c-a", "wire-pw-1"));
        core.remote.accept(message(RemoteAction::Disarm, "7e0c-a", ""));
        core.remote
            .accept(message(RemoteAction::Arm, "not a session id", "wire-pw-2"));
        core.remote.accept(message(RemoteAction::Unknown, "7e0c-b", ""));
        core.remote.accept(message(RemoteAction::Arm, "7e0c-c", "wire-pw-3"));
        until("the last message is answered", || {
            module.state().password.as_deref() == Some("wire-pw-3")
        })
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (states, _) = frames(&core).await;
        assert_eq!(
            states,
            [
                RemoteState::armed("7e0c-a", "123456789".into()),
                RemoteState::disarmed("7e0c-a"),
                RemoteState::armed("7e0c-c", "123456789".into()),
            ]
        );

        // The policy turns remote access off: the session ends and the module goes.
        core.accept_policy(5, remote_policy(false)).await;
        until("the module is removed", || !module.state().installed).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (states, inventories) = frames(&core).await;
        assert_eq!(states, [RemoteState::disarmed("7e0c-c")]);
        assert_eq!(inventories.last(), Some(&RemoteInventory::default()));
        assert_eq!(module.state().password, None);

        // An arm request now is refused without touching anything.
        core.remote.accept(message(RemoteAction::Arm, "7e0c-d", "wire-pw-4"));
        until("the refusal is queued", || {
            !core.volatile_rx.try_lock().is_ok_and(|q| q.is_empty())
        })
        .await;
        let (states, _) = frames(&core).await;
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].status, RemoteStatus::Failed);
        assert_eq!(
            states[0].error.as_deref(),
            Some("remote access is not enabled for this device")
        );

        core.stop.cancel();
        upkeep.await.expect("upkeep ends");
        messages.await.expect("messages end");
        testing::cleanup(&core);
    }

    /// While approval is pending the agent does nothing with the module, and
    /// nothing about it is sent.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_installed_or_reported_before_approval() {
        let module = FakeModule::absent();
        let core = testing::core_with(false, module.clone(), |_| {});
        core.set_connected(true);
        core.accept_policy(4, remote_policy(true)).await;
        let upkeep = tokio::spawn(upkeep_task(core.clone()));
        tokio::time::sleep(Duration::from_secs(1800)).await;
        assert!(module.state().calls.is_empty());
        assert!(core.volatile_rx.lock().await.try_recv().is_err());
        core.stop.cancel();
        upkeep.await.expect("upkeep ends");
        testing::cleanup(&core);
    }
}
