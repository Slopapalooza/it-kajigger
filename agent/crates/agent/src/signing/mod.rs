//! Code signing (protocol section 10): the agent accepts a downloaded
//! build that the server marked as signed only when its Authenticode
//! signature is intact and its signer is one of the publishers the server
//! named. This comes on top of the SHA-256 check, which stays.
//!
//! - `decide` is the decision as a pure function; `subject` compares
//!   certificate subjects.
//! - `pin` keeps the publisher list pinned to the server's list key, so a
//!   list can only be replaced by one that key signed.
//! - `trust` keeps self-issued publisher certificates in the machine's
//!   trust stores, and removes only what the agent added.
//! - `windows` asks Windows (through `platform::authenticode`).
//! - This file holds the publisher list and connects the rest to the agent.

pub mod decide;
pub mod pin;
pub mod subject;
pub mod trust;
#[cfg(windows)]
mod windows;

#[cfg(test)]
pub mod fake;
#[cfg(all(test, windows))]
mod real_files;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use kajigger_common::files::write_json_atomic;
use kajigger_common::paths::Paths;
use kajigger_common::protocol::Signing;

use crate::safety::SafeMode;
use decide::FileSignature;
use pin::{Outcome, Pin};
use trust::{TrustState, TrustStore};

/// Whether Windows may go to the network while it looks at a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// Only what is on the machine. The answer is the same online and offline.
    Offline,
    /// Windows may download issuer and root certificates it is missing.
    FetchCertificates,
}

/// Reads a file's embedded signature.
pub trait Inspector: Send + Sync {
    /// What Windows says about the file's signature. An error means the
    /// question could not even be asked (the file is gone, for example).
    fn inspect(&self, path: &Path, lookup: Lookup) -> Result<FileSignature, String>;
}

/// The two things signing needs from the machine.
pub struct Backends {
    pub inspector: Arc<dyn Inspector>,
    pub store: Box<dyn TrustStore>,
}

/// Windows itself.
#[cfg(windows)]
pub fn system_backends() -> Backends {
    Backends {
        inspector: Arc::new(windows::WindowsInspector),
        store: Box::new(windows::MachineStores),
    }
}

#[cfg(not(windows))]
pub fn system_backends() -> Backends {
    use crate::platform::UNSUPPORTED;
    use crate::safety::SystemChange;
    use trust::{CertificateFacts, StoreName};

    struct Unsupported;
    impl Inspector for Unsupported {
        fn inspect(&self, _: &Path, _: Lookup) -> Result<FileSignature, String> {
            Err(UNSUPPORTED.to_string())
        }
    }
    impl TrustStore for Unsupported {
        fn facts(&self, _: &[u8]) -> Result<CertificateFacts, String> {
            Err(UNSUPPORTED.to_string())
        }
        fn contains(&self, _: StoreName, _: &str) -> Result<bool, String> {
            Err(UNSUPPORTED.to_string())
        }
        fn add(&self, _: &SystemChange, _: StoreName, _: &[u8]) -> Result<bool, String> {
            Err(UNSUPPORTED.to_string())
        }
        fn remove(&self, _: &SystemChange, _: StoreName, _: &str) -> Result<bool, String> {
            Err(UNSUPPORTED.to_string())
        }
    }
    Backends {
        inspector: Arc::new(Unsupported),
        store: Box::new(Unsupported),
    }
}

/// The publisher list and what is done with it.
pub struct Service {
    inspector: Arc<dyn Inspector>,
    store: Box<dyn TrustStore>,
    safe: SafeMode,
    /// Only the installed service changes the machine's trust stores.
    manage_trust: bool,
    list_file: PathBuf,
    pin_file: PathBuf,
    trust_file: PathBuf,
    current: RwLock<Signing>,
    pin: RwLock<Option<Pin>>,
    /// The last refusal that was logged, so a server that keeps sending the same list is reported once.
    last_refusal: Mutex<Option<String>>,
    /// One round of trust store changes at a time.
    trust_gate: Mutex<()>,
    skip_logged: AtomicBool,
    /// Why the pin or the list on disk could not be read (B-19); `None` while both are fine.
    unreadable: Mutex<Unreadable>,
}

/// Files of the signing state that exist but could not be read. Neither counts as missing: an unreadable pin refuses
/// every list until it can be read, and an unreadable list refuses every build until the server's list is stored.
#[derive(Default)]
struct Unreadable {
    pin: Option<String>,
    list: Option<String>,
}

/// The list on disk: the default (no publishers) only when there is no file.
fn read_list(path: &Path) -> Result<Signing, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Signing::default()),
        Err(e) => return Err(format!("{} could not be read ({e})", path.display())),
    };
    serde_json::from_str(&text).map_err(|_| format!("{} is damaged", path.display()))
}

/// Writes a file of the signing state, trying twice more when a write fails for a moment (a scanner holding the
/// file).
fn write_with_retries(what: impl Fn() -> Result<(), String>) -> Result<(), String> {
    let mut saved = what();
    for _ in 0..2 {
        if saved.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
        saved = what();
    }
    saved
}

impl Service {
    /// `manage_trust` is true only for the installed service; a foreground
    /// run never changes the machine's trust stores.
    pub fn new(backends: Backends, safe: SafeMode, manage_trust: bool, paths: &Paths) -> Arc<Service> {
        let list_file = paths.signing_file();
        let pin_file = paths.signing_pin_file();
        let mut unreadable = Unreadable::default();
        let pin = Pin::read(&pin_file).unwrap_or_else(|e| {
            log::error!(target: "signing", "the pinned list key: {e}; publisher lists are refused until it can be read");
            unreadable.pin = Some(e);
            None
        });
        let list = read_list(&list_file).unwrap_or_else(|e| {
            log::error!(target: "signing", "the publisher list: {e}; builds are refused until the server's list is stored again");
            unreadable.list = Some(e);
            Signing::default()
        });
        Arc::new(Service {
            inspector: backends.inspector,
            store: backends.store,
            safe,
            manage_trust,
            current: RwLock::new(list),
            pin: RwLock::new(pin),
            unreadable: Mutex::new(unreadable),
            last_refusal: Mutex::new(None),
            list_file,
            pin_file,
            trust_file: paths.signing_trust_file(),
            trust_gate: Mutex::new(()),
            skip_logged: AtomicBool::new(false),
        })
    }

    /// The list as the server last sent it.
    pub fn current(&self) -> Signing {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The pinned list key, if any.
    #[cfg(test)]
    pub fn pin(&self) -> Option<Pin> {
        self.pin.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Takes a list from the server (`pin::judge` decides whether it may
    /// replace the one held) and stores it. Returns true when the list
    /// changed. A refused list leaves everything as it was.
    pub fn accept(&self, incoming: Signing) -> Result<bool, Refusal> {
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        let mut pin = self.pin.write().unwrap_or_else(|e| e.into_inner());
        let mut unreadable = self.unreadable.lock().unwrap_or_else(|e| e.into_inner());
        // A pin that could not be read is read again; until it can be, every list is refused (B-19).
        if unreadable.pin.is_some() {
            match Pin::read(&self.pin_file) {
                Ok(read) => {
                    log::info!(target: "signing", "the pinned list key can be read again");
                    *pin = read;
                    unreadable.pin = None;
                }
                Err(e) => {
                    let reason = format!("the pinned list key cannot be read ({e}); publisher lists are refused until it can");
                    let mut last = self.last_refusal.lock().unwrap_or_else(|e| e.into_inner());
                    let new = last.as_deref() != Some(reason.as_str());
                    if new {
                        log::warn!(target: "signing", "refused a publisher list: {reason}");
                        *last = Some(reason.clone());
                    }
                    return Err(Refusal { reason, new });
                }
            }
        }
        let held = current.publishers.clone();
        let next = match pin::judge(pin.as_ref(), &current, &incoming) {
            Err(reason) => {
                let mut last = self.last_refusal.lock().unwrap_or_else(|e| e.into_inner());
                let new = last.as_deref() != Some(reason.as_str());
                if new {
                    log::warn!(
                        target: "signing",
                        "refused a publisher list: {reason}; the agent keeps the {} publisher(s) it holds",
                        held.len()
                    );
                    *last = Some(reason.clone());
                }
                return Err(Refusal { reason, new });
            }
            Ok(Outcome::Same) => Signing {
                install_trust: incoming.install_trust,
                ..current.clone()
            },
            Ok(Outcome::Unsigned(publishers)) => Signing {
                install_trust: incoming.install_trust,
                publishers,
                list: None,
            },
            Ok(Outcome::Adopt(verified)) | Ok(Outcome::Newer(verified)) => {
                let adopting = pin.is_none();
                let next_pin = Pin {
                    key: verified.key,
                    seq: verified.seq,
                };
                // The pin is written first: a list on disk is never newer than the pin beside it. A pin that is
                // not on disk would be gone at the next start, and the agent would then take a list signed by
                // any key; so the list is refused and taken when the server sends it again. That can be days
                // away on a connection that stays up, so a write that fails for a moment (a scanner holding the
                // file) is tried twice more first.
                if let Err(e) = write_with_retries(|| next_pin.save(&self.pin_file)) {
                    let reason = format!("the pinned list key could not be stored ({e})");
                    log::warn!(target: "signing", "refused a publisher list: {reason}");
                    return Err(Refusal { reason, new: true });
                }
                if adopting {
                    log::info!(
                        target: "signing",
                        "pinned the server's publisher list key {} (list {}); from now on only lists signed with it are accepted",
                        next_pin.fingerprint(),
                        next_pin.seq
                    );
                }
                *pin = Some(next_pin);
                Signing {
                    install_trust: incoming.install_trust,
                    publishers: verified.publishers,
                    list: incoming.list,
                }
            }
        };
        let changed = *current != next;
        if changed || unreadable.list.is_some() {
            // The list on disk must be the one in use: one held only in memory would be gone at the next start, and
            // the agent would then hold an older list than its pin (B-19). A list that cannot be stored is refused
            // and taken when the server sends it again; a pin stored above stays, and the list under its number
            // is then still taken (`pin::judge`).
            if let Err(e) = write_with_retries(|| {
                write_json_atomic(&self.list_file, &next).map_err(|e| format!("could not write {}: {e}", self.list_file.display()))
            }) {
                let reason = format!("the publisher list could not be stored ({e})");
                log::warn!(target: "signing", "refused a publisher list: {reason}");
                return Err(Refusal { reason, new: true });
            }
            unreadable.list = None;
            if next.publishers != held {
                log::info!(
                    target: "signing",
                    "the server names {} publisher(s) for signed builds{}",
                    next.publishers.len(),
                    if next.publishers.is_empty() { ": downloads are checked by SHA-256 alone" } else { "" }
                );
            }
        }
        *self.last_refusal.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *current = next;
        Ok(changed)
    }

    /// Checks a downloaded file before it is installed or run.
    ///
    /// While the agent holds no publishers, a build passes on its SHA-256
    /// alone, which the caller has already checked. Once it holds some,
    /// every build must be marked as signed and carry an intact signature
    /// by one of them. The error is the reason in plain words; the caller
    /// deletes the file and reports it.
    pub async fn check(self: &Arc<Self>, path: &Path, marked_signed: bool) -> Result<(), String> {
        if let Some(e) = self.unreadable.lock().unwrap_or_else(|e| e.into_inner()).list.clone() {
            return Err(format!(
                "the agent's publisher list cannot be used ({e}); builds are refused until the server's list is stored again"
            ));
        }
        let publishers = self.current().publishers;
        if !publishers.is_empty() && !marked_signed {
            return Err(
                "this server signs its builds, but this one is not marked as signed; publish a signed build"
                    .to_string(),
            );
        }
        if !marked_signed {
            return Ok(());
        }
        if publishers.is_empty() {
            log::warn!(
                target: "signing",
                "{} is marked as signed, but the server named no publishers; it is checked by SHA-256 alone",
                path.display()
            );
            return Ok(());
        }
        let signature = self.inspect(path, Lookup::Offline).await?;
        let verdict = match decide::decide(&signature, &publishers) {
            // A publicly trusted signer whose root this machine has never
            // needed before: let Windows fetch it and look once more.
            Err(_) if decide::certificates_may_be_missing(&signature, &publishers) => {
                log::info!(
                    target: "signing",
                    "{}: the signer's certificate chain is incomplete on this computer; letting Windows fetch it",
                    path.display()
                );
                decide::decide(&self.inspect(path, Lookup::FetchCertificates).await?, &publishers)
            }
            verdict => verdict,
        };
        let accepted = verdict?;
        log::info!(target: "signing", "{} is {accepted}", path.display());
        Ok(())
    }

    async fn inspect(self: &Arc<Self>, path: &Path, lookup: Lookup) -> Result<FileSignature, String> {
        let service = self.clone();
        let file = path.to_path_buf();
        tokio::task::spawn_blocking(move || service.inspector.inspect(&file, lookup))
            .await
            .map_err(|e| format!("the signature check failed: {e}"))?
            .map_err(|e| format!("the signature could not be checked: {e}"))
    }

    /// Makes the machine's trust stores match the list. Blocking; call it
    /// from a blocking thread. Does nothing outside the installed service
    /// and nothing in safe mode.
    pub fn sync_trust(&self) {
        // One at a time, and the list is read inside the gate: a caller that waited applies the newest
        // list, never the one that was current when it started waiting.
        let _gate = self.trust_gate.lock().unwrap_or_else(|e| e.into_inner());
        let signing = self.current();
        let wants = signing.install_trust
            && signing
                .publishers
                .iter()
                .any(|p| p.self_issued && !p.certificate.trim().is_empty());
        if !wants && TrustState::load(&self.trust_file).added.is_empty() {
            return;
        }
        if !self.manage_trust {
            if !self.skip_logged.swap(true, Ordering::SeqCst) {
                log::info!(
                    target: "signing",
                    "the machine's trust stores are only changed by the installed service; they are left as they are"
                );
            }
            return;
        }
        let Ok(permit) = self.safe.authorize("change the machine's trusted certificate stores") else {
            return;
        };
        let outcome = trust::sync(self.store.as_ref(), &permit, &signing, &self.trust_file);
        for change in &outcome.changes {
            log::info!(target: "signing", "{change}");
        }
        for problem in &outcome.problems {
            log::warn!(target: "signing", "{problem}");
        }
    }
}

/// Why a publisher list was refused. `new` is false when the same reason
/// was already logged for the list before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub new: bool,
}

/// For `itkj-agent install`: the one place a pin is replaced. An
/// installation with an enrollment token is an administrator's decision on
/// the device itself, and it is how a device is brought back after the
/// server's list key was lost. The list from the enrollment answer is
/// pinned when it verifies; otherwise the pin is dropped and the service
/// pins the first signed list it receives. Returns the pinned key's
/// fingerprint.
pub fn pin_at_install(paths: &Paths, enrolled: Option<&Signing>) -> Result<Option<String>, String> {
    let pin_file = paths.signing_pin_file();
    let list_file = paths.signing_file();
    let verified = enrolled.and_then(|s| s.list.as_ref()).map(pin::verify).transpose()?;
    let Some(verified) = verified else {
        for file in [&pin_file, &list_file] {
            match std::fs::remove_file(file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("could not remove {}: {e}", file.display())),
            }
        }
        return Ok(None);
    };
    let held = Pin {
        key: verified.key.clone(),
        seq: verified.seq,
    };
    held.save(&pin_file)?;
    let list = Signing {
        install_trust: false,
        publishers: verified.publishers,
        list: enrolled.and_then(|s| s.list.clone()),
    };
    write_json_atomic(&list_file, &list).map_err(|e| format!("could not write {}: {e}", list_file.display()))?;
    Ok(Some(held.fingerprint()))
}

/// For `itkj-agent uninstall`, before the data folder goes: removes the
/// certificates the agent added to the machine's trust stores. Returns a
/// line for the person uninstalling, or `None` when there was nothing to remove.
pub fn on_agent_uninstall(paths: &Paths) -> Result<Option<&'static str>, String> {
    let trust_file = paths.signing_trust_file();
    if TrustState::load(&trust_file).added.is_empty() {
        return Ok(None);
    }
    // Uninstalling is an explicit administrative action, not safe mode.
    let permit = SafeMode::new(false)
        .authorize("remove the agent's certificates from the trust stores")
        .map_err(|e| e.to_string())?;
    let outcome = trust::remove_all(system_backends().store.as_ref(), &permit, &trust_file);
    if outcome.problems.is_empty() {
        Ok(Some(
            "The publisher certificate the agent had added to this computer's trust stores was removed.",
        ))
    } else {
        Err(outcome.problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::decide::{CERT_E_UNTRUSTEDROOT, TRUSTED, TRUST_E_NOSIGNATURE};
    use crate::signing::fake::{certificate, signed_by, FakeInspector, FakeStore};
    use crate::signing::trust::StoreName;
    use kajigger_common::protocol::Publisher;

    struct Rig {
        service: Arc<Service>,
        inspector: FakeInspector,
        store: FakeStore,
        paths: Paths,
    }

    impl Rig {
        fn new(safe: bool, manage_trust: bool) -> Rig {
            let paths = Paths::new(
                std::env::temp_dir().join(format!("kajigger-signing-test-{}", uuid::Uuid::new_v4().as_simple())),
            );
            std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
            Rig::over(safe, manage_trust, paths, FakeStore::default())
        }

        fn over(safe: bool, manage_trust: bool, paths: Paths, store: FakeStore) -> Rig {
            let inspector = FakeInspector::default();
            let service = Service::new(
                Backends {
                    inspector: Arc::new(inspector.clone()),
                    store: Box::new(store.clone()),
                },
                SafeMode::new(safe),
                manage_trust,
                &paths,
            );
            Rig {
                service,
                inspector,
                store,
                paths,
            }
        }

        fn file(&self, name: &str) -> PathBuf {
            let path = self.paths.data_dir.join(name);
            std::fs::write(&path, b"MZ").expect("write");
            path
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.paths.data_dir);
        }
    }

    fn list(install_trust: bool, publishers: Vec<Publisher>) -> Signing {
        Signing {
            install_trust,
            publishers,
            list: None,
        }
    }

    #[tokio::test]
    async fn builds_are_checked_only_when_marked_signed_and_publishers_are_named() {
        let rig = Rig::new(false, false);
        let file = rig.file("download.exe");
        let (ours, _) = certificate("ours", true, true);

        // No publishers: as before signing existed, whatever the build says.
        assert_eq!(rig.service.check(&file, true).await, Ok(()));
        assert_eq!(rig.service.check(&file, false).await, Ok(()));
        assert_eq!(rig.inspector.count(), 0, "the file was not even looked at");

        rig.service.accept(list(false, vec![ours.clone()])).expect("accepted");
        // Not marked signed while publishers are named: refused without looking.
        let err = rig.service.check(&file, false).await.expect_err("unsigned");
        assert!(err.contains("not marked as signed"), "{err}");
        assert_eq!(rig.inspector.count(), 0);

        // Marked signed: now the signature decides.
        rig.inspector.answer(&file, Ok(signed_by("ours", CERT_E_UNTRUSTEDROOT)));
        assert_eq!(rig.service.check(&file, true).await, Ok(()));
        rig.inspector.answer(&file, Ok(signed_by("theirs", TRUSTED)));
        let err = rig.service.check(&file, true).await.expect_err("foreign signer");
        assert!(err.contains("is not a publisher this server named"), "{err}");
        let unsigned = FileSignature {
            trust_result: TRUST_E_NOSIGNATURE,
            object_error: TRUST_E_NOSIGNATURE,
            signature_error: 0,
            signer: None,
        };
        rig.inspector.answer(&file, Ok(unsigned));
        assert_eq!(
            rig.service.check(&file, true).await,
            Err("the file is not signed".to_string())
        );
        rig.inspector.answer(&file, Err("the file does not exist".to_string()));
        assert_eq!(
            rig.service.check(&file, true).await,
            Err("the signature could not be checked: the file does not exist".to_string())
        );
        assert_eq!(rig.inspector.count(), 4);
        assert_eq!(
            rig.inspector.fetches(),
            0,
            "a pinned certificate never needs the network"
        );
    }

    #[tokio::test]
    async fn windows_may_fetch_missing_certificates_for_a_named_subject() {
        use crate::signing::decide::CERT_E_CHAINING;
        let rig = Rig::new(false, false);
        let file = rig.file("download.exe");
        rig.service
            .accept(list(
                false,
                vec![Publisher {
                    kind: kajigger_common::protocol::PublisherMatch::Subject,
                    subject: "CN=Example MSP".into(),
                    ..Publisher::default()
                }],
            ))
            .expect("accepted");

        // Offline the chain ends nowhere; with the root fetched it is fine.
        rig.inspector
            .answer(&file, Ok(signed_by("Example MSP", CERT_E_CHAINING)));
        rig.inspector
            .answer_when_fetching(&file, Ok(signed_by("Example MSP", TRUSTED)));
        assert_eq!(rig.service.check(&file, true).await, Ok(()));
        assert_eq!((rig.inspector.count(), rig.inspector.fetches()), (2, 1));

        // Fetching did not help (a self-made certificate with the publisher's name): refused.
        rig.inspector
            .answer_when_fetching(&file, Ok(signed_by("Example MSP", CERT_E_UNTRUSTEDROOT)));
        let err = rig.service.check(&file, true).await.expect_err("untrusted");
        assert!(
            err.contains("does not lead to a certificate authority that Windows trusts"),
            "{err}"
        );
        // Another signer altogether: no second look.
        rig.inspector
            .answer(&file, Ok(signed_by("Somebody Else", CERT_E_UNTRUSTEDROOT)));
        assert!(rig.service.check(&file, true).await.is_err());
        assert_eq!((rig.inspector.count(), rig.inspector.fetches()), (5, 2));
    }

    #[test]
    fn the_latest_list_is_kept_across_restarts() {
        let rig = Rig::new(false, false);
        assert_eq!(rig.service.current(), Signing::default());
        let (ours, _) = certificate("ours", true, true);
        let first = list(true, vec![ours.clone()]);
        assert_eq!(rig.service.accept(first.clone()), Ok(true));
        assert_eq!(
            rig.service.accept(first.clone()),
            Ok(false),
            "the same list again is no change"
        );
        assert!(rig.paths.signing_file().exists());

        let again = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(again.service.current(), first);
        // Unpinned (a server that does not sign its lists): an empty list replaces the old one.
        assert_eq!(again.service.accept(Signing::default()), Ok(true));
        let third = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(third.service.current(), Signing::default());
        // A damaged file is no list, and builds are refused until the server's list is stored again (B-19).
        std::fs::write(rig.paths.signing_file(), b"{ nonsense").expect("write");
        let fourth = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(fourth.service.current(), Signing::default());
        let build = fourth.file("build.exe");
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let refused = rt.block_on(fourth.service.check(&build, false)).expect_err("refused");
        assert!(refused.contains("is damaged"), "{refused}");
        assert_eq!(fourth.service.accept(Signing::default()), Ok(false));
        assert!(rt.block_on(fourth.service.check(&build, false)).is_ok());
        assert_eq!(read_list(&rig.paths.signing_file()), Ok(Signing::default()));
    }

    /// B-19: a pin that cannot be read refuses every list (a list signed by any key would otherwise be taken), and
    /// is read again when the next list comes.
    #[test]
    fn a_damaged_pin_refuses_lists_until_it_can_be_read() {
        use crate::signing::pin::testing::ListKey;
        let rig = Rig::new(false, false);
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        assert_eq!(rig.service.accept(key.sign(3, std::slice::from_ref(&ours))), Ok(true));
        let good = std::fs::read(rig.paths.signing_pin_file()).expect("pin");
        std::fs::write(rig.paths.signing_pin_file(), b"{ nonsense").expect("damage");
        let damaged = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        let (theirs, _) = certificate("theirs", true, true);
        let refused = damaged
            .service
            .accept(ListKey::new().sign(1, std::slice::from_ref(&theirs)))
            .expect_err("refused");
        assert!(refused.reason.contains("cannot be read"), "{}", refused.reason);
        assert!(damaged.service.accept(list(false, vec![theirs.clone()])).is_err(), "an unsigned one too");
        std::fs::write(rig.paths.signing_pin_file(), good).expect("repair");
        assert!(damaged.service.accept(ListKey::new().sign(1, std::slice::from_ref(&theirs))).is_err());
        assert_eq!(damaged.service.accept(key.sign(4, std::slice::from_ref(&theirs))), Ok(true));
    }

    /// B-19: a list that cannot be stored after its pin was is refused, and the list under the pinned number is
    /// taken when it comes again (it is not "a different list under the same number").
    #[test]
    fn a_list_whose_write_failed_after_its_pin_is_taken_when_it_comes_again() {
        use crate::signing::pin::testing::ListKey;
        let rig = Rig::new(false, false);
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        std::fs::create_dir_all(rig.paths.signing_file()).expect("a folder where the list belongs");
        let refused = rig
            .service
            .accept(key.sign(3, std::slice::from_ref(&ours)))
            .expect_err("refused");
        assert!(refused.reason.contains("list could not be stored"), "{}", refused.reason);
        assert_eq!(rig.service.pin().map(|p| p.seq), Some(3), "the pin was stored");
        assert!(rig.service.current().publishers.is_empty());
        std::fs::remove_dir(rig.paths.signing_file()).expect("rmdir");
        // After a restart too: the pin is ahead of the list on disk.
        let again = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(again.service.accept(key.sign(3, std::slice::from_ref(&ours))), Ok(true));
        assert_eq!(again.service.current().publishers, vec![ours]);
    }

    #[test]
    fn trust_stores_change_only_in_the_installed_service_and_never_in_safe_mode() {
        let (ours, der) = certificate("ours", true, true);
        let wanted = list(true, vec![ours.clone()]);

        // A foreground run, and safe mode even if it were the service: nothing.
        for (safe, manage_trust) in [(false, false), (true, false), (true, true)] {
            let rig = Rig::new(safe, manage_trust);
            rig.service.accept(wanted.clone()).expect("accepted");
            rig.service.sync_trust();
            rig.service.sync_trust();
            assert!(rig.store.changes().is_empty(), "safe {safe}, service {manage_trust}");
            assert!(!rig.paths.signing_trust_file().exists());
        }

        // The installed service: both stores, recorded.
        let rig = Rig::new(false, true);
        rig.service.accept(wanted).expect("accepted");
        rig.service.sync_trust();
        let sha = decide::pinned_sha256(&ours).expect("pin");
        for store in StoreName::ALL {
            assert!(rig.store.holds(store, &sha), "{store:?}");
        }
        assert_eq!(rig.store.added_der(), vec![der.clone(), der]);
        assert_eq!(TrustState::load(&rig.paths.signing_trust_file()).added.len(), 2);

        // Turned off: removed again. With nothing wanted and nothing recorded, nothing is even asked.
        rig.service.accept(list(false, vec![ours])).expect("accepted");
        rig.service.sync_trust();
        for store in StoreName::ALL {
            assert!(!rig.store.holds(store, &sha));
        }
        assert!(TrustState::load(&rig.paths.signing_trust_file()).added.is_empty());
        let before = rig.store.changes().len();
        rig.service.sync_trust();
        assert_eq!(rig.store.changes().len(), before);
    }

    /// A scanner that holds the pin file for a moment does not cost the device the new list until the server
    /// next sends it (on a connection that stays up, that can be days).
    #[cfg(windows)]
    #[test]
    fn a_pin_file_held_for_a_moment_does_not_refuse_the_list() {
        use crate::signing::pin::testing::ListKey;
        use std::os::windows::fs::OpenOptionsExt;
        let rig = Rig::new(false, false);
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        assert_eq!(rig.service.accept(key.sign(3, std::slice::from_ref(&ours))), Ok(true));
        // Open with no sharing at all, as a scanner might: replacing the file fails until it is closed.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(rig.paths.signing_pin_file())
            .expect("open");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            drop(held);
        });
        let (other, _) = certificate("other", true, true);
        assert_eq!(rig.service.accept(key.sign(4, &[ours, other])), Ok(true));
        release.join().expect("thread");
        assert_eq!(rig.service.pin().map(|p| p.seq), Some(4));
    }

    /// A pin held in memory only would be gone at the next start, and then a list signed by any key
    /// would be taken: a list whose pin cannot be written is refused, and taken once it can be.
    #[test]
    fn a_list_is_not_taken_when_its_pin_cannot_be_stored() {
        use crate::signing::pin::testing::ListKey;
        let rig = Rig::new(false, false);
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        // A folder where the pin file belongs: writing it fails.
        std::fs::create_dir_all(rig.paths.signing_pin_file()).expect("mkdir");
        let refused = rig
            .service
            .accept(key.sign(3, std::slice::from_ref(&ours)))
            .expect_err("refused");
        assert!(refused.reason.contains("could not be stored"), "{}", refused.reason);
        assert_eq!(rig.service.pin(), None);
        assert!(rig.service.current().publishers.is_empty());
        assert!(!rig.paths.signing_file().exists(), "no list on disk without its pin");

        std::fs::remove_dir(rig.paths.signing_pin_file()).expect("rmdir");
        assert_eq!(rig.service.accept(key.sign(3, std::slice::from_ref(&ours))), Ok(true));
        assert_eq!(rig.service.pin().map(|p| p.seq), Some(3));
    }

    #[test]
    fn a_pinned_list_is_only_replaced_by_one_its_key_signed() {
        use crate::signing::pin::testing::ListKey;
        let rig = Rig::new(false, false);
        let key = ListKey::new();
        let (ours, _) = certificate("ours", true, true);
        let (next, _) = certificate("next", true, true);
        let (theirs, _) = certificate("theirs", true, true);

        // Adopted once, from the statement (not from the unsigned field beside it).
        let mut first = key.sign(3, std::slice::from_ref(&ours));
        first.publishers = vec![theirs.clone()];
        assert_eq!(rig.service.accept(first), Ok(true));
        assert_eq!(rig.service.current().publishers, vec![ours.clone()]);
        assert_eq!(rig.service.pin().map(|p| p.seq), Some(3));

        // Refused, reported once per reason, and nothing changes.
        let unsigned = list(true, vec![theirs.clone()]);
        assert!(matches!(
            rig.service.accept(unsigned.clone()),
            Err(Refusal { new: true, .. })
        ));
        assert!(matches!(rig.service.accept(unsigned), Err(Refusal { new: false, .. })));
        assert!(
            rig.service.accept(Signing::default()).is_err(),
            "an empty unsigned list"
        );
        assert!(rig.service.accept(key.sign(4, &[])).is_err(), "an empty signed list");
        assert!(rig
            .service
            .accept(ListKey::new().sign(9, std::slice::from_ref(&theirs)))
            .is_err());
        assert!(rig.service.accept(key.sign(2, std::slice::from_ref(&theirs))).is_err());
        assert_eq!(rig.service.current().publishers, vec![ours.clone()]);

        // The certificate is replaced: a newer list with the same key. install_trust follows the message.
        let mut rotated = key.sign(4, std::slice::from_ref(&next));
        rotated.install_trust = true;
        assert_eq!(rig.service.accept(rotated), Ok(true));
        assert_eq!(rig.service.current().publishers, vec![next.clone()]);
        assert!(rig.service.current().install_trust);

        // Kept across a restart: the pin and the list.
        let again = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(again.service.pin().map(|p| p.seq), Some(4));
        assert_eq!(again.service.current().publishers, vec![next.clone()]);
        assert!(again.service.accept(key.sign(3, std::slice::from_ref(&ours))).is_err());

        // Installing again with a token replaces the pin with the enrollment answer's list.
        let other = ListKey::new();
        assert!(
            pin_at_install(&rig.paths, Some(&other.sign(1, std::slice::from_ref(&theirs))))
                .expect("pinned")
                .is_some()
        );
        let reinstalled = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(reinstalled.service.pin().map(|p| p.key), Some(other.public()));
        assert_eq!(reinstalled.service.current().publishers, vec![theirs.clone()]);
        // Without a signed list in the answer, nothing is pinned and the next signed list is adopted.
        assert_eq!(pin_at_install(&rig.paths, None), Ok(None));
        let fresh = Rig::over(false, false, rig.paths.clone(), FakeStore::default());
        assert_eq!(fresh.service.pin(), None);
        assert_eq!(fresh.service.accept(key.sign(7, std::slice::from_ref(&ours))), Ok(true));
        // A damaged list in the answer stops the install rather than pinning nothing.
        let mut damaged = key.sign(8, &[ours]);
        if let Some(l) = damaged.list.as_mut() {
            l.signature = other.sign(8, &[]).list.expect("list").signature;
        }
        assert!(pin_at_install(&rig.paths, Some(&damaged)).is_err());
    }
}
