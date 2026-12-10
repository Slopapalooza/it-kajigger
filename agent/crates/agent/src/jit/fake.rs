//! A JIT module host and build source in memory, for tests.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use kajigger_common::policy::{JitComponent, JitPackage};
use kajigger_common::protocol::JitServiceState;
use sha2::{Digest, Sha256};

use super::host::{BuildSource, Component, ModuleHost, Setup, Staged};
use crate::safety::SystemChange;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Place(Vec<String>),
    Broker(Vec<String>),
    RemovePrograms,
}

#[derive(Debug, Default)]
pub struct FakeState {
    pub dir_exists: bool,
    /// Program file name -> SHA-256 of what is in the program folder.
    pub files: BTreeMap<&'static str, String>,
    pub broker: JitServiceState,
    pub supervisor: JitServiceState,
    pub credential_provider: bool,
    pub elevation_provider: bool,
    /// The install state's `NativeUac`: the broker registered the elevation provider.
    pub native_uac_state: bool,
    /// The broker finds the native route certified on this machine, so `--native-uac` registers the elevation
    /// provider.
    pub route_certified: bool,
    /// The backstop task and the Run entry (set up by `install`, removed by a successful `uninstall`).
    pub registrations: bool,
    /// `install` and `repair` succeed but set up neither the backstop task nor the Run entry.
    pub install_skips_registrations: bool,
    /// `uninstall` exits 0 but leaves the services behind.
    pub uninstall_leaves_services: bool,
    /// The next broker run fails with this text.
    pub fail_broker: Option<String>,
    /// `install` succeeds but leaves the services stopped.
    pub install_leaves_stopped: bool,
    /// `repair` starts no stopped service (an older broker build, or a service that does not start).
    pub repair_starts_nothing: bool,
    /// `repair` starts the services but writes no registration and fails with this text.
    pub repair_error: Option<String>,
    pub calls: Vec<Call>,
}

#[derive(Clone, Default)]
pub struct FakeHost(pub Arc<Mutex<FakeState>>);

impl FakeHost {
    pub fn absent() -> FakeHost {
        FakeHost::default()
    }

    pub fn leftovers_for_test(&self) -> Vec<&'static str> {
        ModuleHost::leftovers(self)
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ModuleHost for FakeHost {
    fn is_installed(&self) -> bool {
        self.state().files.contains_key(Component::Broker.file_name())
    }
    fn program_dir_exists(&self) -> bool {
        self.state().dir_exists
    }
    fn file_sha256(&self, component: Component) -> Option<String> {
        self.state().files.get(component.file_name()).cloned()
    }
    fn broker_state(&self) -> JitServiceState {
        self.state().broker
    }
    fn supervisor_state(&self) -> JitServiceState {
        self.state().supervisor
    }
    fn credential_provider_registered(&self) -> bool {
        self.state().credential_provider
    }
    fn elevation_provider_registered(&self) -> bool {
        self.state().elevation_provider
    }
    fn leftovers(&self) -> Vec<&'static str> {
        let s = self.state();
        let mut left = Vec::new();
        if s.broker != JitServiceState::Missing {
            left.push("the broker service");
        }
        if s.supervisor != JitServiceState::Missing {
            left.push("the supervisor service");
        }
        if s.credential_provider {
            left.push("the Credential Provider registration");
        }
        if s.elevation_provider {
            left.push("the elevation provider registration");
        }
        if s.registrations {
            left.push("the backstop task");
        }
        left
    }
    fn install_gaps(&self, setup: Setup) -> Vec<&'static str> {
        let s = self.state();
        let mut gaps = Vec::new();
        if !s.registrations {
            gaps.push("the backstop task is missing");
        }
        match (setup.qr_login, s.credential_provider) {
            (true, false) => gaps.push("the Credential Provider is not registered"),
            (false, true) => gaps.push("the Credential Provider is registered although QR technician sign-in is off"),
            _ => {}
        }
        match (setup.native_uac && s.native_uac_state, s.elevation_provider) {
            (true, false) => gaps.push("the elevation provider is not registered"),
            (false, true) => gaps.push("the elevation provider is registered although it should not be"),
            _ => {}
        }
        gaps
    }
    fn place<'a>(&'a self, _: &'a SystemChange, files: &'a [Staged]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut s = self.state();
            s.calls.push(Call::Place(
                files.iter().map(|f| f.component.file_name().to_string()).collect(),
            ));
            for f in files {
                let actual = super::host::sha256_file(&f.path).map_err(|e| e.to_string())?;
                if actual != f.sha256 {
                    return Err("staged file changed".into());
                }
            }
            s.dir_exists = true;
            for f in files {
                s.files.insert(f.component.file_name(), f.sha256.clone());
            }
            // As `place_files` does: a program the build does not have leaves the folder.
            for c in Component::ALL {
                if !files.iter().any(|f| f.component == c) {
                    s.files.remove(c.file_name());
                }
            }
            Ok(())
        })
    }
    fn run_broker<'a>(&'a self, _: &'a SystemChange, args: &'a [&'a str]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut s = self.state();
            s.calls.push(Call::Broker(args.iter().map(|a| a.to_string()).collect()));
            if let Some(e) = s.fail_broker.take() {
                return Err(e);
            }
            match args.first().copied() {
                Some("install") => {
                    let state = if s.install_leaves_stopped {
                        JitServiceState::Stopped
                    } else {
                        JitServiceState::Running
                    };
                    s.broker = state;
                    s.supervisor = state;
                    s.credential_provider = args.contains(&"--qr-login");
                    s.registrations = !s.install_skips_registrations;
                    s.native_uac_state = args.contains(&"--native-uac") && s.route_certified;
                    s.elevation_provider = s.native_uac_state && !s.install_skips_registrations;
                }
                Some("repair") => {
                    if s.broker == JitServiceState::Missing || s.supervisor == JitServiceState::Missing {
                        return Err("a service is not installed; run install".into());
                    }
                    if !s.repair_starts_nothing {
                        s.broker = JitServiceState::Running;
                        s.supervisor = JitServiceState::Running;
                    }
                    if let Some(e) = s.repair_error.clone() {
                        return Err(e);
                    }
                    s.credential_provider = args.contains(&"--qr-login");
                    s.registrations = !s.install_skips_registrations;
                    s.native_uac_state = args.contains(&"--native-uac") && s.route_certified;
                    s.elevation_provider = s.native_uac_state && !s.install_skips_registrations;
                }
                Some("uninstall") => {
                    if !s.uninstall_leaves_services {
                        s.broker = JitServiceState::Missing;
                        s.supervisor = JitServiceState::Missing;
                    }
                    s.credential_provider = false;
                    s.elevation_provider = false;
                    s.native_uac_state = false;
                    s.registrations = false;
                }
                _ => return Err("unknown command".into()),
            }
            Ok(())
        })
    }
    fn remove_programs<'a>(&'a self, _: &'a SystemChange) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut s = self.state();
            s.calls.push(Call::RemovePrograms);
            s.files.clear();
            s.dir_exists = false;
            Ok(())
        })
    }
}

/// Serves builds by SHA-256 from memory.
#[derive(Clone, Default)]
pub struct FakeSource {
    pub content: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    /// SHA-256 values whose signature check fails.
    pub refuse: Arc<Mutex<Vec<String>>>,
    pub fetched: Arc<Mutex<Vec<String>>>,
}

impl FakeSource {
    /// A build of `version` whose three programs (from before the elevation provider) are made up from the version
    /// and `tag`; the source serves them.
    pub fn publish(&self, version: &str, tag: &str) -> JitPackage {
        let part = |c: Component| {
            let bytes = format!("{version} {tag} {}", c.file_name()).into_bytes();
            let sum = crate::selfupdate::hex(&Sha256::digest(&bytes));
            self.content.lock().expect("content").insert(sum.clone(), bytes);
            JitComponent {
                url: format!(
                    "/agent/v1/download/{}?os=windows&arch=x86_64&version={version}",
                    c.release_name()
                ),
                sha256: sum,
                signed: true,
            }
        };
        JitPackage {
            version: version.to_string(),
            allow_downgrade: false,
            jit_broker: part(Component::Broker),
            jit_ui: part(Component::Ui),
            jit_credprov: part(Component::CredProv),
            jit_elevprov: None,
        }
    }

    /// The same with the fourth program, the elevation provider (module version 0.1.26 and later).
    pub fn publish_four(&self, version: &str, tag: &str) -> JitPackage {
        let mut package = self.publish(version, tag);
        let bytes = format!("{version} {tag} {}", Component::ElevProv.file_name()).into_bytes();
        let sum = crate::selfupdate::hex(&Sha256::digest(&bytes));
        self.content.lock().expect("content").insert(sum.clone(), bytes);
        package.jit_elevprov = Some(JitComponent {
            url: format!("/agent/v1/download/jit_elevprov?os=windows&arch=x86_64&version={version}"),
            sha256: sum,
            signed: true,
        });
        package
    }
}

impl BuildSource for FakeSource {
    fn fetch<'a>(&'a self, component: &'a JitComponent, dest: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.fetched.lock().expect("fetched").push(component.sha256.clone());
            let bytes = self
                .content
                .lock()
                .expect("content")
                .get(&component.sha256)
                .cloned()
                .ok_or_else(|| "the download returned 404 Not Found".to_string())?;
            std::fs::write(dest, bytes).map_err(|e| e.to_string())
        })
    }
    fn verify<'a>(&'a self, component: &'a JitComponent, _: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.refuse.lock().expect("refuse").contains(&component.sha256) {
                Err("its signature is not by a publisher this server named".into())
            } else {
                Ok(())
            }
        })
    }
}
