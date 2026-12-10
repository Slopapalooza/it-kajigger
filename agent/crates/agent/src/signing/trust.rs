//! Publisher certificates in the machine's trust stores.
//!
//! With `install_trust`, a self-issued publisher certificate is added to
//! Trusted Root Certification Authorities and to Trusted Publishers, so
//! Windows shows a verified publisher for the instance's builds. The agent
//! keeps a record (`signing-trust.json`) of what it added and removes only
//! that: when a certificate leaves the list, when the setting is turned off,
//! and when the agent is uninstalled. A certificate that was already in a
//! store is somebody else's and is never recorded or removed.
//!
//! Adding to a trust store is a system change: every changing call needs a
//! [`SystemChange`]. The rules run against the [`TrustStore`] trait, and
//! tests only ever give them a store in memory.

use std::path::Path;

use kajigger_common::files::write_json_atomic;
use kajigger_common::protocol::{Publisher, Signing};
use serde::{Deserialize, Serialize};

use super::decide::{certificate_der, pinned_sha256};
use crate::safety::SystemChange;

/// The two stores, in the order they are filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreName {
    /// Trusted Root Certification Authorities.
    Root,
    /// Trusted Publishers.
    TrustedPublisher,
}

impl StoreName {
    pub const ALL: [StoreName; 2] = [StoreName::Root, StoreName::TrustedPublisher];

    pub fn label(self) -> &'static str {
        match self {
            StoreName::Root => "Trusted Root Certification Authorities",
            StoreName::TrustedPublisher => "Trusted Publishers",
        }
    }
}

/// What the agent checks about a certificate before it trusts it machine-wide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateFacts {
    /// Lowercase hex SHA-256 of the DER encoding.
    pub sha256: String,
    pub subject_text: String,
    /// Subject and issuer are the same name.
    pub self_issued: bool,
    /// The certificate names its purposes and code signing is the only one.
    pub code_signing_only: bool,
    /// The certificate could issue other certificates (a certificate authority, or nothing in it says
    /// it cannot). In the root store it would make the whole machine trust whatever it signs.
    pub can_issue: bool,
    /// An RSA key of at least 2048 bits or an elliptic-curve key of at least 256 bits.
    pub strong_key: bool,
}

/// The machine's certificate stores.
pub trait TrustStore: Send + Sync {
    /// Reads a certificate. No store is involved.
    fn facts(&self, der: &[u8]) -> Result<CertificateFacts, String>;
    fn contains(&self, store: StoreName, sha256: &str) -> Result<bool, String>;
    /// Adds the certificate unless it is already there. Returns true when it was added.
    fn add(&self, permit: &SystemChange, store: StoreName, der: &[u8]) -> Result<bool, String>;
    /// Removes the certificate. Returns false when it was not there.
    fn remove(&self, permit: &SystemChange, store: StoreName, sha256: &str) -> Result<bool, String>;
}

/// One certificate the agent added to one store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    pub store: StoreName,
    pub sha256: String,
    /// For people reading the file.
    #[serde(default)]
    pub subject: String,
}

/// `signing-trust.json`: what the agent added, and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustState {
    pub added: Vec<Added>,
}

impl TrustState {
    pub fn load(path: &Path) -> TrustState {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// The record must reach the disk: a certificate without a record
    /// would never be removed again.
    fn save(&self, path: &Path) -> Result<(), String> {
        write_json_atomic(path, self).map_err(|e| format!("could not write {}: {e}", path.display()))
    }

    fn has(&self, store: StoreName, sha256: &str) -> bool {
        self.added.iter().any(|a| a.store == store && a.sha256 == sha256)
    }
}

/// A certificate the list asks the agent to trust.
struct Wanted {
    sha256: String,
    der: Vec<u8>,
    subject: String,
}

/// Picks the certificates to trust from the list, checking each one:
/// marked self-issued, present, the certificate the publisher pins, really
/// its own issuer, good for code signing only, unable to issue other
/// certificates, and with a strong key. A certificate for any other purpose
/// in the root store would be trusted for that purpose too, and one that can
/// issue certificates would make the machine trust whatever it signs.
fn wanted(store: &dyn TrustStore, signing: &Signing, problems: &mut Vec<String>) -> Vec<Wanted> {
    let mut out: Vec<Wanted> = Vec::new();
    if !signing.install_trust {
        return out;
    }
    for publisher in signing.publishers.iter().filter(|p| p.self_issued) {
        let Some(der) = certificate_der(publisher) else {
            continue;
        };
        let label = describe(publisher);
        let facts = match store.facts(&der) {
            Ok(facts) => facts,
            Err(e) => {
                problems.push(format!("the certificate of {label} cannot be read: {e}"));
                continue;
            }
        };
        if pinned_sha256(publisher).as_deref() != Some(facts.sha256.as_str()) {
            problems.push(format!(
                "the certificate of {label} is not the one its SHA-256 names; it was not added to the trust stores"
            ));
        } else if !facts.self_issued {
            problems.push(format!(
                "the certificate of {label} is not self-issued; it was not added to the trust stores"
            ));
        } else if !facts.code_signing_only {
            problems.push(format!(
                "the certificate of {label} is not limited to code signing; it was not added to the trust stores"
            ));
        } else if facts.can_issue {
            problems.push(format!(
                "the certificate of {label} could issue other certificates; it was not added to the trust stores"
            ));
        } else if !facts.strong_key {
            problems.push(format!(
                "the certificate of {label} has a weak or unknown key; it was not added to the trust stores"
            ));
        } else if !out.iter().any(|w| w.sha256 == facts.sha256) {
            out.push(Wanted {
                sha256: facts.sha256,
                der,
                subject: facts.subject_text,
            });
        }
    }
    out
}

fn describe(publisher: &Publisher) -> String {
    if publisher.subject.trim().is_empty() {
        "a publisher".to_string()
    } else {
        kajigger_common::validate::clean_text(&publisher.subject, 200, false)
    }
}

/// What a round of [`sync`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Lines for the log: what was added and removed.
    pub changes: Vec<String>,
    pub problems: Vec<String>,
}

/// Makes the stores match the list: adds what is wanted and missing,
/// removes what the agent added earlier and is no longer wanted. The record
/// is written after every single change.
pub fn sync(store: &dyn TrustStore, permit: &SystemChange, signing: &Signing, state_file: &Path) -> Outcome {
    let mut outcome = Outcome::default();
    let mut state = TrustState::load(state_file);
    let wanted = wanted(store, signing, &mut outcome.problems);

    for name in StoreName::ALL {
        for certificate in &wanted {
            let present = match store.contains(name, &certificate.sha256) {
                Ok(present) => present,
                Err(e) => {
                    outcome
                        .problems
                        .push(format!("{} could not be read: {e}", name.label()));
                    continue;
                }
            };
            if present {
                // Ours from an earlier round, or somebody else's: either way nothing to do.
                continue;
            }
            // Recorded before it is added: a record without a certificate
            // is harmless, a certificate without a record would stay forever.
            let recorded_before = state.has(name, &certificate.sha256);
            if !recorded_before {
                state.added.push(Added {
                    store: name,
                    sha256: certificate.sha256.clone(),
                    subject: certificate.subject.clone(),
                });
                if let Err(e) = state.save(state_file) {
                    state.added.pop();
                    outcome.problems.push(e);
                    continue;
                }
            }
            match store.add(permit, name, &certificate.der) {
                Ok(true) => outcome.changes.push(format!(
                    "added the certificate of {} to {}",
                    certificate.subject,
                    name.label()
                )),
                Ok(false) => {
                    // Someone added it in this very moment; it is theirs.
                    if !recorded_before {
                        state.added.pop();
                        let _ = state.save(state_file);
                    }
                }
                Err(e) => {
                    if !recorded_before {
                        state.added.pop();
                        let _ = state.save(state_file);
                    }
                    outcome.problems.push(format!(
                        "the certificate of {} could not be added to {}: {e}",
                        certificate.subject,
                        name.label()
                    ));
                }
            }
        }
    }

    let unwanted: Vec<Added> = state
        .added
        .iter()
        .filter(|a| !wanted.iter().any(|w| w.sha256 == a.sha256))
        .cloned()
        .collect();
    remove_recorded(store, permit, &mut state, &unwanted, state_file, &mut outcome);
    outcome
}

/// Removes every certificate the agent added (agent uninstall).
pub fn remove_all(store: &dyn TrustStore, permit: &SystemChange, state_file: &Path) -> Outcome {
    let mut outcome = Outcome::default();
    let mut state = TrustState::load(state_file);
    let all = state.added.clone();
    remove_recorded(store, permit, &mut state, &all, state_file, &mut outcome);
    outcome
}

fn remove_recorded(
    store: &dyn TrustStore,
    permit: &SystemChange,
    state: &mut TrustState,
    entries: &[Added],
    state_file: &Path,
    outcome: &mut Outcome,
) {
    for entry in entries {
        match store.remove(permit, entry.store, &entry.sha256) {
            Ok(removed) => {
                if removed {
                    outcome.changes.push(format!(
                        "removed the certificate of {} from {}",
                        entry.subject,
                        entry.store.label()
                    ));
                }
                // Gone either way; the record goes too.
                state.added.retain(|a| a != entry);
                if let Err(e) = state.save(state_file) {
                    outcome.problems.push(e);
                }
            }
            // The record stays, so the next round tries again.
            Err(e) => outcome.problems.push(format!(
                "the certificate of {} could not be removed from {}: {e}",
                entry.subject,
                entry.store.label()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::SafeMode;
    use crate::signing::fake::{certificate, FakeStore};
    use std::path::PathBuf;

    struct Rig {
        store: FakeStore,
        permit: SystemChange,
        dir: PathBuf,
    }

    impl Rig {
        fn new() -> Rig {
            let dir = std::env::temp_dir().join(format!("kajigger-trust-test-{}", uuid::Uuid::new_v4().as_simple()));
            std::fs::create_dir_all(&dir).expect("mkdir");
            Rig {
                store: FakeStore::default(),
                permit: SafeMode::new(false).authorize("test").expect("permit"),
                dir,
            }
        }

        fn file(&self) -> PathBuf {
            self.dir.join("signing-trust.json")
        }

        fn sync(&self, install_trust: bool, publishers: &[&Publisher]) -> Outcome {
            let signing = Signing {
                install_trust,
                publishers: publishers.iter().map(|p| (*p).clone()).collect(),
                list: None,
            };
            sync(&self.store, &self.permit, &signing, &self.file())
        }

        fn recorded(&self) -> Vec<(StoreName, String)> {
            TrustState::load(&self.file())
                .added
                .into_iter()
                .map(|a| (a.store, a.sha256))
                .collect()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_self_issued_publisher_goes_into_both_stores_and_is_recorded() {
        let rig = Rig::new();
        let (ours, _) = certificate("Example MSP", true, true);
        let outcome = rig.sync(true, &[&ours]);
        assert_eq!(
            outcome.changes,
            [
                "added the certificate of CN=Example MSP to Trusted Root Certification Authorities",
                "added the certificate of CN=Example MSP to Trusted Publishers",
            ]
        );
        assert!(outcome.problems.is_empty());
        assert_eq!(
            rig.store.changes(),
            ["add root Example MSP", "add publishers Example MSP"]
        );
        assert_eq!(
            rig.recorded(),
            [
                (StoreName::Root, ours.sha256.clone()),
                (StoreName::TrustedPublisher, ours.sha256.clone())
            ]
        );
        // The record names stores and certificates and holds nothing else.
        let text = std::fs::read_to_string(rig.file()).expect("state");
        assert!(
            text.contains("\"root\"") && text.contains("\"trusted_publisher\""),
            "{text}"
        );

        // Again: nothing to do.
        assert_eq!(rig.sync(true, &[&ours]), Outcome::default());
        assert_eq!(rig.store.changes().len(), 2);
    }

    #[test]
    fn what_was_already_there_is_never_recorded_and_never_removed() {
        let rig = Rig::new();
        let (ours, der) = certificate("Example MSP", true, true);
        // An administrator (or group policy) put the certificate into the root store.
        rig.store.preload(StoreName::Root, &der);

        rig.sync(true, &[&ours]);
        assert_eq!(rig.store.changes(), ["add publishers Example MSP"]);
        assert_eq!(rig.recorded(), [(StoreName::TrustedPublisher, ours.sha256.clone())]);

        // Turned off, then the agent uninstalled: only the agent's own addition goes.
        rig.sync(false, &[&ours]);
        assert!(rig.store.holds(StoreName::Root, &ours.sha256));
        assert!(!rig.store.holds(StoreName::TrustedPublisher, &ours.sha256));
        assert!(rig.recorded().is_empty());
        let outcome = remove_all(&rig.store, &rig.permit, &rig.file());
        assert_eq!(outcome, Outcome::default());
        assert!(rig.store.holds(StoreName::Root, &ours.sha256));
        assert_eq!(
            rig.store.changes(),
            ["add publishers Example MSP", "remove publishers Example MSP"]
        );
    }

    /// A certificate an earlier agent added under the rules of that time, and that the current rules refuse
    /// (it could issue certificates), is taken out again by the first round after the update: left in the root
    /// store, it would keep the very trust the rule exists to prevent. Builds still verify by the pinned
    /// certificate, which does not need the root store.
    #[test]
    fn a_certificate_added_under_older_rules_that_now_fails_them_is_removed() {
        let rig = Rig::new();
        let (authority, der) = certificate("Signing issuing-ca", true, true);
        for name in StoreName::ALL {
            rig.store.preload(name, &der);
        }
        TrustState {
            added: StoreName::ALL
                .iter()
                .map(|&store| Added {
                    store,
                    sha256: authority.sha256.clone(),
                    subject: "CN=Signing issuing-ca".into(),
                })
                .collect(),
        }
        .save(&rig.file())
        .expect("state");

        let outcome = rig.sync(true, &[&authority]);
        assert!(outcome
            .problems
            .iter()
            .any(|p| p.contains("could issue other certificates")));
        for name in StoreName::ALL {
            assert!(!rig.store.holds(name, &authority.sha256), "{name:?}");
        }
        assert!(rig.recorded().is_empty());
    }

    #[test]
    fn a_certificate_that_leaves_the_list_is_removed() {
        let rig = Rig::new();
        let (old, _) = certificate("Old", true, true);
        let (new, _) = certificate("New", true, true);
        rig.sync(true, &[&old]);
        // The instance replaced its certificate; both are named for a while, then only the new one.
        rig.sync(true, &[&old, &new]);
        assert!(rig.store.holds(StoreName::Root, &old.sha256) && rig.store.holds(StoreName::Root, &new.sha256));
        let outcome = rig.sync(true, &[&new]);
        assert_eq!(
            outcome.changes,
            [
                "removed the certificate of CN=Old from Trusted Root Certification Authorities",
                "removed the certificate of CN=Old from Trusted Publishers",
            ]
        );
        for store in StoreName::ALL {
            assert!(!rig.store.holds(store, &old.sha256));
            assert!(rig.store.holds(store, &new.sha256));
        }
        assert_eq!(rig.recorded().len(), 2);

        // An empty list (the instance stopped signing) removes the rest.
        rig.sync(true, &[]);
        assert!(rig.recorded().is_empty());
        assert!(!rig.store.holds(StoreName::Root, &new.sha256));
    }

    #[test]
    fn uninstalling_removes_everything_the_agent_added() {
        let rig = Rig::new();
        let (ours, _) = certificate("Example MSP", true, true);
        let (_, foreign) = certificate("Somebody Else", true, true);
        rig.store.preload(StoreName::Root, &foreign);
        rig.sync(true, &[&ours]);

        let outcome = remove_all(&rig.store, &rig.permit, &rig.file());
        assert_eq!(outcome.changes.len(), 2);
        assert!(outcome.problems.is_empty());
        for store in StoreName::ALL {
            assert!(!rig.store.holds(store, &ours.sha256));
        }
        assert!(rig.recorded().is_empty());
        assert_eq!(
            rig.store
                .changes()
                .iter()
                .filter(|c| c.contains("Somebody Else"))
                .count(),
            0
        );
        // Nothing recorded: nothing is touched.
        assert_eq!(remove_all(&rig.store, &rig.permit, &rig.file()), Outcome::default());
    }

    #[test]
    fn only_certificates_that_are_what_they_should_be_are_trusted() {
        let rig = Rig::new();
        // Not marked self-issued: pinned for verification, never installed.
        let (mut uploaded, _) = certificate("Enterprise CA issued", true, true);
        uploaded.self_issued = false;
        // Marked self-issued by the server, but the certificate says otherwise.
        let (mut issued, _) = certificate("Issued", false, true);
        issued.self_issued = true;
        // Good for more than code signing: in the root store it would be trusted for that too.
        let (wide, _) = certificate("Any purpose", true, false);
        // The SHA-256 names a different certificate than the one sent along.
        let (mut swapped, _) = certificate("Swapped", true, true);
        swapped.sha256 = certificate("Another", true, true).0.sha256;
        // Not a certificate at all, and a subject match with no certificate.
        let mut garbage = certificate("Garbage", true, true).0;
        garbage.certificate = "bm90IGEgY2VydGlmaWNhdGU=".into();
        let named = Publisher {
            kind: kajigger_common::protocol::PublisherMatch::Subject,
            subject: "CN=Example".into(),
            self_issued: true,
            ..Publisher::default()
        };
        // Code signing only, but able to issue certificates: in the root store it would make the machine
        // trust whatever it signs. And one with a weak key.
        let (authority, _) = certificate("Signing issuing-ca", true, true);
        let (weak, _) = certificate("Signing weak-key", true, true);

        let outcome = rig.sync(
            true,
            &[&uploaded, &issued, &wide, &swapped, &garbage, &named, &authority, &weak],
        );
        assert!(rig.store.changes().is_empty(), "{:?}", rig.store.changes());
        assert!(rig.recorded().is_empty());
        assert_eq!(
            outcome.problems,
            [
                "the certificate of CN=Issued is not self-issued; it was not added to the trust stores",
                "the certificate of CN=Any purpose is not limited to code signing; it was not added to the trust stores",
                "the certificate of CN=Swapped is not the one its SHA-256 names; it was not added to the trust stores",
                "the certificate of CN=Garbage cannot be read: this is not a certificate",
                "the certificate of CN=Signing issuing-ca could issue other certificates; it was not added to the trust stores",
                "the certificate of CN=Signing weak-key has a weak or unknown key; it was not added to the trust stores",
            ]
        );
    }

    #[test]
    fn failures_are_reported_and_tried_again() {
        let rig = Rig::new();
        let (ours, _) = certificate("Example MSP", true, true);
        rig.store.fail_adds(Some("access is denied"));
        let outcome = rig.sync(true, &[&ours]);
        assert_eq!(
            outcome.problems,
            [
                "the certificate of CN=Example MSP could not be added to Trusted Root Certification Authorities: access is denied",
                "the certificate of CN=Example MSP could not be added to Trusted Publishers: access is denied",
            ]
        );
        assert!(rig.recorded().is_empty(), "nothing is recorded that was not added");

        rig.store.fail_adds(None);
        assert_eq!(rig.sync(true, &[&ours]).changes.len(), 2);

        // A removal that fails keeps its record, so it is not forgotten.
        rig.store.fail_removes(Some("access is denied"));
        let outcome = rig.sync(false, &[&ours]);
        assert_eq!(outcome.problems.len(), 2);
        assert_eq!(rig.recorded().len(), 2);
        assert!(rig.store.holds(StoreName::Root, &ours.sha256));
        rig.store.fail_removes(None);
        assert_eq!(rig.sync(false, &[&ours]).changes.len(), 2);
        assert!(rig.recorded().is_empty());
    }

    /// Seen on a fresh Windows: the root store took the certificate and
    /// Trusted Publishers refused it. The certificate is then not done: the
    /// next round (the next start, or the next list from the server) adds
    /// what is missing.
    #[test]
    fn a_store_that_refused_is_tried_again_while_the_other_is_left_alone() {
        let rig = Rig::new();
        let (ours, _) = certificate("Example MSP", true, true);
        rig.store
            .fail_adds_to(Some((StoreName::TrustedPublisher, "Access is denied.")));
        let outcome = rig.sync(true, &[&ours]);
        assert_eq!(
            outcome.changes,
            ["added the certificate of CN=Example MSP to Trusted Root Certification Authorities"]
        );
        assert_eq!(
            outcome.problems,
            ["the certificate of CN=Example MSP could not be added to Trusted Publishers: Access is denied."]
        );
        assert_eq!(rig.recorded(), [(StoreName::Root, ours.sha256.clone())]);
        assert!(!rig.store.holds(StoreName::TrustedPublisher, &ours.sha256));

        // Still refused: reported again, nothing else changes.
        let outcome = rig.sync(true, &[&ours]);
        assert!(outcome.changes.is_empty());
        assert_eq!(outcome.problems.len(), 1);
        assert_eq!(rig.recorded().len(), 1);

        // The store accepts it now: only the missing half is added, and both are recorded.
        rig.store.fail_adds_to(None);
        let outcome = rig.sync(true, &[&ours]);
        assert_eq!(
            outcome.changes,
            ["added the certificate of CN=Example MSP to Trusted Publishers"]
        );
        assert!(outcome.problems.is_empty());
        assert_eq!(
            rig.store.changes(),
            ["add root Example MSP", "add publishers Example MSP"]
        );
        assert_eq!(
            rig.recorded(),
            [
                (StoreName::Root, ours.sha256.clone()),
                (StoreName::TrustedPublisher, ours.sha256.clone())
            ]
        );
        // And both go again when the certificate is no longer wanted.
        assert_eq!(rig.sync(false, &[&ours]).changes.len(), 2);
        assert!(rig.recorded().is_empty());
    }

    #[test]
    fn a_certificate_someone_removed_is_put_back_and_recorded_once() {
        let rig = Rig::new();
        let (ours, _) = certificate("Example MSP", true, true);
        rig.sync(true, &[&ours]);
        rig.store.take_out(StoreName::Root, &ours.sha256);
        let outcome = rig.sync(true, &[&ours]);
        assert_eq!(outcome.changes.len(), 1);
        assert!(rig.store.holds(StoreName::Root, &ours.sha256));
        assert_eq!(rig.recorded().len(), 2);
        // Removed by hand while it was no longer wanted: the record is simply dropped.
        rig.store.take_out(StoreName::TrustedPublisher, &ours.sha256);
        let outcome = rig.sync(false, &[&ours]);
        assert_eq!(outcome.changes.len(), 1);
        assert!(outcome.problems.is_empty());
        assert!(rig.recorded().is_empty());
    }
}
