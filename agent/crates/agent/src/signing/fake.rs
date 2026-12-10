//! Stand-ins for Windows in tests: an inspector that answers what a test
//! tells it to, and certificate stores that exist only in memory. No test
//! ever opens a real certificate store.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use kajigger_common::protocol::{Publisher, PublisherMatch};
use sha2::{Digest, Sha256};

use super::decide::{FileSignature, Signer};
use super::subject::SubjectName;
use super::trust::{CertificateFacts, StoreName, TrustStore};
use super::{Backends, Inspector, Lookup};
use crate::safety::SystemChange;

fn sha256_hex(bytes: &[u8]) -> String {
    crate::selfupdate::hex(&Sha256::digest(bytes))
}

/// A pretend certificate and the publisher entry that pins it. The bytes
/// are text the fake store can read back: who it is for and what it claims.
pub fn certificate(name: &str, self_issued: bool, code_signing_only: bool) -> (Publisher, Vec<u8>) {
    let der = format!(
        "certificate|{name}|{}|{}",
        if self_issued { "self-issued" } else { "issued-by-ca" },
        if code_signing_only {
            "code-signing"
        } else {
            "any-purpose"
        }
    )
    .into_bytes();
    let publisher = Publisher {
        kind: PublisherMatch::Certificate,
        sha256: sha256_hex(&der),
        subject: format!("CN={name}"),
        subject_sha256: subject_sha256(name),
        certificate: base64::engine::general_purpose::STANDARD.encode(&der),
        self_issued,
    };
    (publisher, der)
}

/// The SHA-256 of the pretend subject name of `certificate(name, ..)`.
pub fn subject_sha256(name: &str) -> String {
    sha256_hex(format!("subject name|{name}").as_bytes())
}

/// What Windows would say about a file signed with `certificate(name, true, true)`.
pub fn signed_by(name: &str, trust_result: u32) -> FileSignature {
    let (publisher, _) = certificate(name, true, true);
    FileSignature {
        trust_result,
        object_error: 0,
        signature_error: 0,
        signer: Some(Signer {
            certificate_sha256: publisher.sha256,
            subject_sha256: publisher.subject_sha256,
            subject: SubjectName::parse(&publisher.subject).expect("subject"),
            subject_text: publisher.subject,
            timestamped: false,
        }),
    }
}

#[derive(Default)]
struct InspectorState {
    answers: HashMap<PathBuf, Result<FileSignature, String>>,
    /// Answers when Windows may fetch certificates; otherwise the same as offline.
    fetched_answers: HashMap<PathBuf, Result<FileSignature, String>>,
    count: usize,
    fetches: usize,
}

/// Answers for the files a test names; an error for every other file.
#[derive(Clone, Default)]
pub struct FakeInspector(Arc<Mutex<InspectorState>>);

impl FakeInspector {
    pub fn answer(&self, path: &Path, answer: Result<FileSignature, String>) {
        self.0.lock().expect("lock").answers.insert(path.to_path_buf(), answer);
    }

    /// What Windows says once it may fetch missing certificates.
    pub fn answer_when_fetching(&self, path: &Path, answer: Result<FileSignature, String>) {
        self.0
            .lock()
            .expect("lock")
            .fetched_answers
            .insert(path.to_path_buf(), answer);
    }

    /// How many times a file was inspected.
    pub fn count(&self) -> usize {
        self.0.lock().expect("lock").count
    }

    /// How many of those were allowed to fetch certificates.
    pub fn fetches(&self) -> usize {
        self.0.lock().expect("lock").fetches
    }
}

impl Inspector for FakeInspector {
    fn inspect(&self, path: &Path, lookup: Lookup) -> Result<FileSignature, String> {
        let mut state = self.0.lock().expect("lock");
        state.count += 1;
        let fetched = if lookup == Lookup::FetchCertificates {
            state.fetches += 1;
            state.fetched_answers.get(path).cloned()
        } else {
            None
        };
        fetched
            .or_else(|| state.answers.get(path).cloned())
            .unwrap_or_else(|| Err("the test set no answer for this file".to_string()))
    }
}

#[derive(Default)]
struct StoreState {
    stores: BTreeMap<(StoreName, String), Vec<u8>>,
    /// Every add and remove, in order, as `add root <name>` and so on.
    changes: Vec<String>,
    added_der: Vec<Vec<u8>>,
    add_error: Option<String>,
    /// Adds to this one store fail.
    add_error_in: Option<(StoreName, String)>,
    remove_error: Option<String>,
}

/// Certificate stores in memory.
#[derive(Clone, Default)]
pub struct FakeStore(Arc<Mutex<StoreState>>);

fn store_word(store: StoreName) -> &'static str {
    match store {
        StoreName::Root => "root",
        StoreName::TrustedPublisher => "publishers",
    }
}

fn name_of(der: &[u8]) -> String {
    String::from_utf8_lossy(der)
        .split('|')
        .nth(1)
        .unwrap_or("?")
        .to_string()
}

impl FakeStore {
    /// Puts a certificate into a store the way somebody other than the agent would.
    pub fn preload(&self, store: StoreName, der: &[u8]) {
        self.0
            .lock()
            .expect("lock")
            .stores
            .insert((store, sha256_hex(der)), der.to_vec());
    }

    /// Takes a certificate out behind the agent's back.
    pub fn take_out(&self, store: StoreName, sha256: &str) {
        self.0.lock().expect("lock").stores.remove(&(store, sha256.to_string()));
    }

    pub fn holds(&self, store: StoreName, sha256: &str) -> bool {
        self.0
            .lock()
            .expect("lock")
            .stores
            .contains_key(&(store, sha256.to_string()))
    }

    pub fn changes(&self) -> Vec<String> {
        self.0.lock().expect("lock").changes.clone()
    }

    pub fn added_der(&self) -> Vec<Vec<u8>> {
        self.0.lock().expect("lock").added_der.clone()
    }

    pub fn fail_adds(&self, error: Option<&str>) {
        self.0.lock().expect("lock").add_error = error.map(str::to_string);
    }

    /// Makes adds to one store fail (`None` ends that).
    pub fn fail_adds_to(&self, store: Option<(StoreName, &str)>) {
        self.0.lock().expect("lock").add_error_in = store.map(|(name, error)| (name, error.to_string()));
    }

    pub fn fail_removes(&self, error: Option<&str>) {
        self.0.lock().expect("lock").remove_error = error.map(str::to_string);
    }
}

impl TrustStore for FakeStore {
    fn facts(&self, der: &[u8]) -> Result<CertificateFacts, String> {
        let text = String::from_utf8_lossy(der);
        let parts: Vec<&str> = text.split('|').collect();
        if parts.len() != 4 || parts[0] != "certificate" {
            return Err("this is not a certificate".to_string());
        }
        Ok(CertificateFacts {
            sha256: sha256_hex(der),
            subject_text: format!("CN={}", parts[1]),
            self_issued: parts[2] == "self-issued",
            code_signing_only: parts[3] == "code-signing",
            // Names that say so stand for a certificate authority or a weak key.
            can_issue: parts[1].contains("issuing-ca"),
            strong_key: !parts[1].contains("weak-key"),
        })
    }

    fn contains(&self, store: StoreName, sha256: &str) -> Result<bool, String> {
        Ok(self.holds(store, sha256))
    }

    fn add(&self, _: &SystemChange, store: StoreName, der: &[u8]) -> Result<bool, String> {
        let mut state = self.0.lock().expect("lock");
        if let Some(error) = state.add_error.clone() {
            return Err(error);
        }
        if let Some((failing, error)) = state.add_error_in.clone() {
            if failing == store {
                return Err(error);
            }
        }
        let key = (store, sha256_hex(der));
        if state.stores.contains_key(&key) {
            return Ok(false);
        }
        state.stores.insert(key, der.to_vec());
        state
            .changes
            .push(format!("add {} {}", store_word(store), name_of(der)));
        state.added_der.push(der.to_vec());
        Ok(true)
    }

    fn remove(&self, _: &SystemChange, store: StoreName, sha256: &str) -> Result<bool, String> {
        let mut state = self.0.lock().expect("lock");
        if let Some(error) = state.remove_error.clone() {
            return Err(error);
        }
        match state.stores.remove(&(store, sha256.to_string())) {
            Some(der) => {
                state
                    .changes
                    .push(format!("remove {} {}", store_word(store), name_of(&der)));
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// Backends for a test core: nothing is signed and the stores are empty and in memory.
pub fn backends() -> Backends {
    Backends {
        inspector: Arc::new(FakeInspector::default()),
        store: Box::new(FakeStore::default()),
    }
}
