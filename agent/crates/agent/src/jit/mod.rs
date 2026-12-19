//! Just-in-time admin (JIT admin, `docs/jit-admin.md`; protocol section 14): the agent is the module's installer
//! and its communications worker (D1, D2). The privileged work happens in the module's own services; the agent
//! never takes part in a decision.
//!
//! - `host` describes what the manager needs from the machine; `windows` and `download` are the real
//!   implementations, `fake` the one tests use.
//! - `manager` installs, updates, and removes the module as the policy says, and reports the `jit` inventory section.
//! - `relay` carries opaque frames between the server (`jit_down`, `jit_up`) and the broker's agent pipe.
//! - This file connects them to the running agent: three background tasks and agent uninstall.

mod download;
pub mod host;
mod manager;
pub mod relay;
mod state;
#[cfg(windows)]
mod windows;

#[cfg(test)]
pub mod fake;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kajigger_common::paths::Paths;
use kajigger_common::protocol::{AgentMessage, JitFrame};

pub use download::ServerBuilds;
pub use host::ModuleHost;
pub use manager::Manager;
pub use relay::Relay;

use crate::core::Core;
use crate::safety::SafeMode;

/// How often the machine is compared with the policy when nothing else prompts it.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(600);
/// How often the module's two services are looked at between those rounds; a stopped one starts a round at once.
const SERVICE_WATCH: Duration = Duration::from_secs(60);
/// How often the relay looks whether the module has appeared, when nothing else prompts it.
const INSTALLED_RECHECK: Duration = Duration::from_secs(30);
/// Pauses between attempts to reach the broker: 2 seconds, doubling to 30.
const LINK_RETRY_MIN: Duration = Duration::from_secs(2);
const LINK_RETRY_MAX: Duration = Duration::from_secs(30);

/// The manager, the relay, and what the last `hello` said.
pub struct Jit {
    pub manager: Arc<Manager>,
    pub relay: Relay,
    /// The `hello` of the current connection announced the `jit` capability.
    announced: AtomicBool,
    /// Signaled after the manager looked at the machine, so the relay notices a new install at once.
    reconciled: tokio::sync::Notify,
}

impl Jit {
    pub fn new(manager: Manager) -> Jit {
        Jit {
            manager: Arc::new(manager),
            relay: Relay::new(),
            announced: AtomicBool::new(false),
            reconciled: tokio::sync::Notify::new(),
        }
    }

    /// For `hello`: whether the agent can relay to the broker (its relay is linked, or the module is installed and
    /// the relay links whenever the broker runs). Remembered for this connection.
    pub fn announce(&self) -> bool {
        let yes = self.relay.is_linked() || self.manager.is_installed();
        self.announced.store(yes, Ordering::SeqCst);
        yes
    }

    pub fn announced(&self) -> bool {
        self.announced.load(Ordering::SeqCst)
    }
}

/// The module on this machine.
#[cfg(windows)]
pub fn system_host() -> Box<dyn ModuleHost> {
    Box::new(windows::WindowsHost::new())
}

#[cfg(not(windows))]
pub fn system_host() -> Box<dyn ModuleHost> {
    use futures_util::future::BoxFuture;
    use kajigger_common::protocol::JitServiceState;

    use crate::platform::UNSUPPORTED;
    use crate::safety::SystemChange;
    use host::{Component, Setup, Staged};

    struct Unsupported;
    impl ModuleHost for Unsupported {
        fn is_installed(&self) -> bool {
            false
        }
        fn program_dir_exists(&self) -> bool {
            false
        }
        fn file_sha256(&self, _: Component) -> Option<String> {
            None
        }
        fn broker_state(&self) -> JitServiceState {
            JitServiceState::Missing
        }
        fn supervisor_state(&self) -> JitServiceState {
            JitServiceState::Missing
        }
        fn credential_provider_registered(&self) -> bool {
            false
        }
        fn elevation_provider_registered(&self) -> bool {
            false
        }
        fn leftovers(&self) -> Vec<&'static str> {
            Vec::new()
        }
        fn install_gaps(&self, _: Setup) -> Vec<&'static str> {
            Vec::new()
        }
        fn place<'a>(&'a self, _: &'a SystemChange, _: &'a [Staged]) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn run_broker<'a>(&'a self, _: &'a SystemChange, _: &'a [&'a str]) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
        fn remove_programs<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err(UNSUPPORTED.to_string()) })
        }
    }
    Box::new(Unsupported)
}

/// Keeps the machine in line with the policy: when a policy arrives, when the device is approved, every ten
/// minutes, and within a minute of the module's broker or supervisor service stopping (it is then started again with
/// the module's `repair`, or the install is run again when that does not work, and retried within minutes if they
/// still do not run). Like ITKJ Remote, nothing is installed or removed
/// while the agent is not connected and approved.
pub async fn upkeep_task(core: Arc<Core>) {
    core.jit.manager.startup();
    let mut due = true;
    let mut last_round = tokio::time::Instant::now();
    loop {
        // Listen before looking, so a policy that arrives while this round is still working starts the next round.
        let policy_changed = core.policy_changed.notified();
        tokio::pin!(policy_changed);
        policy_changed.as_mut().enable();

        due = due || last_round.elapsed() >= RECONCILE_INTERVAL || core.jit.manager.services_down();
        if due && core.is_approved() {
            let policy = core.policy();
            core.jit.manager.reconcile(&policy.config.jit, policy.version > 0).await;
            core.jit.reconciled.notify_waiters();
            due = false;
            last_round = tokio::time::Instant::now();
        }
        tokio::select! {
            _ = tokio::time::sleep(SERVICE_WATCH) => {}
            _ = &mut policy_changed => due = true,
            _ = core.stop.canceled() => return,
        }
    }
}

/// Sends the broker's buffered `up` frames as `jit_up` while the device is connected and approved, oldest first.
pub async fn up_task(core: Arc<Core>) {
    loop {
        let changed = core.link_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        while core.is_connected() && core.is_approved() {
            let Some(up) = core.jit.relay.take_up() else { break };
            let frame = AgentMessage::JitUp(JitFrame {
                payload: up.payload.clone(),
            });
            if !core.send_volatile_wait(frame).await {
                core.jit.relay.put_back(up);
                break;
            }
        }
        tokio::select! {
            _ = core.jit.relay.up_ready.notified() => {}
            _ = &mut changed => {}
            // A frame put back because the send queue stayed full is tried again.
            _ = tokio::time::sleep(INSTALLED_RECHECK) => {}
            _ = core.stop.canceled() => return,
        }
    }
}

/// Keeps the agent pipe to the broker connected while the module is installed: connects, checks who serves the pipe,
/// and serves the link until it ends (the broker restarted or was updated), then connects again.
#[cfg(windows)]
pub async fn relay_task(core: Arc<Core>) {
    use kajigger_jit_common::link::LinkFrame;

    if core.mode != crate::core::RunMode::Service {
        // The broker only accepts the installed agent service; a foreground run does not try.
        return;
    }
    let mut failures = 0u32;
    loop {
        if core.stop.is_canceled() {
            return;
        }
        let device_id = core.config().device_id;
        if !core.jit.manager.is_installed() || device_id.is_none() {
            failures = 0;
            core.jit.manager.set_link_refused(None).await;
            tokio::select! {
                _ = tokio::time::sleep(INSTALLED_RECHECK) => {}
                _ = core.jit.reconciled.notified() => {}
                _ = core.stop.canceled() => return,
            }
            continue;
        }
        let pipe = match windows::connect_broker().await {
            Ok(pipe) => pipe,
            Err(e) => {
                failures = failures.saturating_add(1);
                // Another program serves the pipe (the check of who serves it failed): reported in the `jit`
                // inventory once it lasts, since the broker cannot say so itself (B-33).
                if e.kind() == std::io::ErrorKind::PermissionDenied && failures >= 3 {
                    core.jit.manager.set_link_refused(Some(e.to_string())).await;
                }
                // Expected for a moment while the broker starts or restarts; worth a warning once it lasts.
                if failures == 5 || failures.is_multiple_of(120) {
                    log::warn!(target: "jit", "the JIT broker cannot be reached ({failures} attempts): {e}");
                } else {
                    log::debug!(target: "jit", "the JIT broker cannot be reached: {e}");
                }
                let pause = LINK_RETRY_MIN
                    .saturating_mul(1u32 << failures.min(5))
                    .min(LINK_RETRY_MAX);
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = core.stop.canceled() => return,
                }
                continue;
            }
        };
        failures = 0;
        core.jit.manager.set_link_refused(None).await;
        log::info!(target: "jit", "linked to the JIT broker");
        // The server learns from `hello` that this agent relays; a module installed after this connection began
        // is announced by connecting again (once: the next `hello` sees the installed module).
        if core.is_connected() && !core.jit.announced() {
            core.jit.relay.reannounce.notify_one();
        }
        let config = core.config();
        let hello = LinkFrame::Hello {
            agent_version: kajigger_common::AGENT_VERSION.to_string(),
            device_id: device_id.unwrap_or_default(),
            server_url: config.server.as_str().to_string(),
        };
        let online = || core.is_connected() && core.is_approved();
        let reason = relay::serve(
            &core.jit.relay,
            pipe,
            relay::Link {
                hello,
                online: &online,
                changed: &core.link_changed,
                stop: &core.stop,
            },
        )
        .await;
        log::info!(target: "jit", "the link to the JIT broker ended: {reason}");
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = core.stop.canceled() => return,
        }
    }
}

#[cfg(not(windows))]
pub async fn relay_task(_core: Arc<Core>) {}

/// For `itkj-agent uninstall`, before the data folder goes: removes the module (only the agent installs it).
/// Returns a line for the person uninstalling, or `None` when the module is not on this machine.
pub fn on_agent_uninstall(paths: &Paths) -> Result<Option<&'static str>, String> {
    struct NoBuilds;
    impl host::BuildSource for NoBuilds {
        fn fetch<'a>(
            &'a self,
            _: &'a kajigger_common::policy::JitComponent,
            _: &'a std::path::Path,
        ) -> futures_util::future::BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err("nothing is installed during uninstall".to_string()) })
        }
        fn verify<'a>(
            &'a self,
            _: &'a kajigger_common::policy::JitComponent,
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
        system_host(),
        Box::new(NoBuilds),
        SafeMode::new(false),
        paths.jit_state_file(),
        paths.tmp_dir(),
    );
    runtime
        .block_on(manager.retire())
        .map_err(|e| format!("the JIT admin module could not be removed: {e}"))
}

#[cfg(test)]
mod tests;
