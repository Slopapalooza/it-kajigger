//! The broker's side of the cross-side wire test (contract 2).
//!
//! `cross_down` reads the frames the server's real builders wrote (docs/jit-samples/generated/down, made by
//! server/internal/jit/cross_down_test.go) and runs each through what the broker does with it: the pins through
//! `keys::take_pins`, the policy through `policy::verify`, every grant through `grant::verify`, the rotation through
//! `keys::rotate`, and every unsigned frame through the parse `server::handle_down` makes of its kind. A fixed-task
//! grant must also bind the broker's own record of its request and attempt (`grant::check_binding`, `check_attempt`),
//! and a palette launch of a task must match no task rule in the bundle (decision 87, `palette_task`).
//!
//! `cross_up` writes the upstream envelopes with the broker's own builders and outbox (docs/jit-samples/generated/up);
//! server/internal/jit/cross_up_test.go feeds each to the server's handlers.
//!
//! Both sides use the same fixed test keys, device, boot, and clock. A generated file that differs from the committed
//! one fails the test; `KAJIGGER_UPDATE_CROSS=1 cargo test -p kajigger-jit-broker cross` rewrites them.
//!
//! Known gaps: a frame listed in [`DOWN_GAPS`] or [`REASON_GAPS`] must still fail as listed; one that starts passing
//! fails the test until its entry is removed. Every frame not listed must pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ring::signature::KeyPair;
use serde_json::{json, Value};

use kajigger_jit_common::signed::{self, Signed};
use kajigger_jit_common::states::{AttemptState, GrantFate, Route, RouteState};
use kajigger_jit_common::ui::{ReasonCode, RequestState};

use crate::clock::{Deadline, Now};
use crate::journal::{AccountPlan, JournalState, LeaseKind, LeaseOpen, Rec, Step};
use crate::keys::{self, BrokerKey, Pins};
use crate::outbox::Outbox;
use crate::store::{test_dir, Store, TestStore};
use crate::wire::{self, v2};
use crate::{grant, policy};

use super::model::{ReqKind, Request};

/// The broker key's seed (the server's tests use the same: cross_world_test.go, crossBrokerPriv). Test only.
const BROKER_SEED: [u8; 32] = [0x42; 32];
/// The server's policy and grant key seeds (crossPolicyPriv, crossGrantPriv). Test only.
const POLICY_SEED: [u8; 32] = [0x50; 32];
const GRANT_SEED: [u8; 32] = [0x47; 32];
const NOW: &str = "2026-12-01T12:00:00Z";
const BOOT_ID: &str = "0b0075ed-5eed-4c00-8000-000000000001";
const DEVICE_ID: i64 = 4201;
const OS_BUILD: &str = "10.0.26200.7840";
const UPDATE: &str = "KAJIGGER_UPDATE_CROSS";

/// Down frames (and the `palette_task` case) that fail today, by finding: (finding, case, the error the broker gives).
const DOWN_GAPS: &[(&str, &str, &str)] = &[];

/// Reason codes the server sends in a `decision` frame that the broker cannot carry back (finding, code, error).
const REASON_GAPS: &[(&str, &str, &str)] = &[];

fn generated(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../docs/jit-samples/generated")
        .join(sub)
}

fn now() -> Now {
    Now {
        wall: crate::util::parse_unix(NOW).expect("NOW parses"),
        interrupt_ms: 7_200_000,
        boot_id: BOOT_ID.into(),
    }
}

/// The broker key from [`BROKER_SEED`], loaded the way the broker loads its own (a sealed PKCS#8 v2 document).
fn broker_key(dir: &Path) -> BrokerKey {
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&BROKER_SEED).expect("seed");
    let mut pkcs8 = vec![
        0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    pkcs8.extend_from_slice(&BROKER_SEED);
    pkcs8.extend_from_slice(&[0xa1, 0x23, 0x03, 0x21, 0x00]);
    pkcs8.extend_from_slice(pair.public_key().as_ref());
    let path = dir.join("broker.key");
    std::fs::write(&path, TestStore.seal(&pkcs8).expect("seal")).expect("write the key");
    let (key, origin) = keys::load_or_create(&path, &TestStore).expect("load the key");
    assert_eq!(origin, keys::KeyOrigin::Loaded, "the fixed broker key did not load");
    key
}

fn public_of(seed: &[u8; 32]) -> Vec<u8> {
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("seed");
    pair.public_key().as_ref().to_vec()
}

/// The pins a broker holds after taking the server's `pins` frame for the fixed server keys.
fn fixed_pins(key: &BrokerKey, now: &Now) -> Pins {
    let (p, g) = (public_of(&POLICY_SEED), public_of(&GRANT_SEED));
    let body = wire::PinsBody {
        policy_key: signed::b64_encode(&p),
        policy_key_id: signed::key_id(&p),
        grant_key: signed::b64_encode(&g),
        grant_key_id: signed::key_id(&g),
    };
    keys::take_pins(None, &body, &key.key_id, now.wall).expect("the fixed pins")
}

/// Generated files, compared with the committed ones (or written with `KAJIGGER_UPDATE_CROSS=1`).
struct Fixtures {
    dir: PathBuf,
    files: BTreeMap<String, Vec<u8>>,
}

impl Fixtures {
    fn new(sub: &str) -> Fixtures {
        Fixtures {
            dir: generated(sub),
            files: BTreeMap::new(),
        }
    }

    fn put(&mut self, name: &str, v: &Value) {
        let mut bytes = serde_json::to_vec_pretty(v).expect("json");
        bytes.push(b'\n');
        assert!(
            self.files.insert(name.to_string(), bytes).is_none(),
            "{name} generated twice"
        );
    }

    fn check(&self) {
        // A lab-certification build reports the lab matrix revision ("2026.12.1-lab") in `register`, so that frame is
        // not the committed one: such a build never writes the fixtures and skips only that frame's comparison (the
        // default build, which CI runs, compares it).
        let lab = cfg!(feature = "lab-certification");
        if std::env::var(UPDATE).as_deref() == Ok("1") {
            assert!(
                !lab,
                "regenerate the fixtures with the default build, not with lab-certification"
            );
            std::fs::create_dir_all(&self.dir).expect("create the fixture folder");
            for p in json_files(&self.dir) {
                if !self.files.contains_key(&name_of(&p)) {
                    std::fs::remove_file(&p).expect("remove an old fixture");
                }
            }
            for (n, b) in &self.files {
                std::fs::write(self.dir.join(n), b).expect("write a fixture");
            }
            return;
        }
        let mut stale: Vec<String> = self
            .files
            .iter()
            .filter(|(n, _)| !(lab && n.as_str() == "register.json"))
            .filter(|(n, b)| {
                std::fs::read(self.dir.join(n)).map(|h| strip_cr(&h)).ok().as_deref() != Some(b.as_slice())
            })
            .map(|(n, _)| n.clone())
            .collect();
        for p in json_files(&self.dir) {
            if !self.files.contains_key(&name_of(&p)) {
                stale.push(format!("{} (no longer generated)", name_of(&p)));
            }
        }
        assert!(
            stale.is_empty(),
            "the committed fixtures in {} differ from what the broker builds now: {}\nregenerate with: cd agent && \
             {UPDATE}=1 cargo test -p kajigger-jit-broker cross",
            self.dir.display(),
            stale.join(", ")
        );
    }
}

fn strip_cr(b: &[u8]) -> Vec<u8> {
    b.iter().copied().filter(|&c| c != b'\r').collect()
}

fn name_of(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    v.retain(|p| p.extension().is_some_and(|e| e == "json"));
    v.sort();
    v
}

fn read_json(p: &Path) -> Value {
    let bytes = std::fs::read(p).unwrap_or_else(|e| {
        panic!(
            "{} is missing ({e}); generate it with: cd server && {UPDATE}=1 go test ./internal/jit/ -run Cross",
            p.display()
        )
    });
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// What the broker does with one downstream frame, short of acting on it: Ok, or the refusal.
enum Seen {
    Ok(String),
    Refused(String),
}

/// The checks of one down run: the pinned keys and the policy in force, in the order the server sends them.
struct Down {
    key: BrokerKey,
    now: Now,
    pins: Option<Pins>,
    policy: Option<policy::ActivePolicy>,
}

impl Down {
    /// Decision 87 (D29, delegation item 105): the bundle in force (policy.json, from `buildPolicyV2`) carries the
    /// task rule r-32 for catalog task c-3, and a palette launch of c-3 must match no rule. The input is built as
    /// `ui::decide` builds it for a palette task (`techmode` → `ui::new_task_request` with `ReqKind::TechmodeLaunch` →
    /// `decide(.., EvalKind::Task)` → `ui::eval_kind`); a catalog task request for the same item is the control.
    fn palette_task(&self) -> Seen {
        let Some(active) = self.policy.as_ref() else {
            return Seen::Refused("no policy in force".into());
        };
        let has_rule = active
            .policy
            .auto_rules
            .iter()
            .any(|r| r.id == "r-32" && r.kind == "task" && r.matches.item_id.iter().any(|i| i == "c-3"));
        if !has_rule {
            return Seen::Refused("the bundle carries no task rule r-32 for c-3".into());
        }
        let item = policy::catalog_item(&active.policy, "c-3");
        let launches = BTreeMap::new();
        let decide = |req: ReqKind| {
            let kind = super::ui::eval_kind(req, policy::EvalKind::Task);
            policy::evaluate(&policy::EvalInput {
                policy: Some(active),
                control_halt: false,
                key_approved: true,
                online: true,
                is_vm: false,
                rollback: false,
                kind,
                route_off: false,
                evidence: None,
                scan_identity: None,
                arguments: "",
                item,
                now: &self.now,
                arguments_altered: false,
                technician_only: item.is_some_and(policy::unpinned_app),
                convenience: None,
                offline_launches: &launches,
            })
        };
        match decide(ReqKind::Task) {
            policy::Decision::Auto(a) if a.rule_id == "r-32" => {}
            other => return Seen::Refused(format!("the control fails: a task request for c-3 is {other:?}")),
        }
        match decide(ReqKind::TechmodeLaunch) {
            policy::Decision::Auto(a) => Seen::Refused(format!("a palette launch of c-3 is approved by {}", a.rule_id)),
            policy::Decision::Deny { rule_id: Some(r), .. } => {
                Seen::Refused(format!("a palette launch of c-3 is denied by {r}"))
            }
            d => Seen::Ok(format!("a palette launch of c-3 matches no rule ({d:?})")),
        }
    }

    /// A fixed-task grant against what the broker recorded for its request and attempt (C1): `operation.params` is an
    /// object, and `grant::check_binding` and `grant::check_attempt` pass with the manifest digest the broker computes
    /// for the item and params (`ManifestV2::task`, as `ui::new_task_request` does). The request's kind and params are
    /// the broker's own record (the server's fixtures: c-4 with a service, c-3 with none, from the catalog or the
    /// palette), never read from the grant.
    fn task_binding(&self, name: &str, g: &wire::Grant) -> Result<String, String> {
        let op = g.operation.as_ref().ok_or("the grant names no operation")?;
        match &op.params {
            Some(Value::Object(_)) => {}
            other => return Err(format!("operation.params is {}, not an object (C1)", json!(other))),
        }
        let item = op.item_id.as_deref().ok_or("the grant names no item")?;
        let params = match item {
            "c-4" => json!({"service": "Spooler"}),
            _ => json!({}),
        };
        let kind = if name.contains("palette") {
            "techmode_launch"
        } else {
            "task"
        };
        let digest = crate::manifest::ManifestV2::task(kind, None, item, &params).digest();
        let binding = grant::Binding {
            local_id: g.local_id.as_deref().unwrap_or_default(),
            server_request_id: g.request_id,
            requester_sid: SID,
            logon_id: LOGON,
            session_id: 1,
            manifest_digest: &digest,
            sha256: None,
            arguments: "",
            working_dir: None,
            item_id: Some(item),
            params: Some(&params),
        };
        grant::check_binding(g, &binding).map_err(|e| {
            format!(
                "binding refused: {} ({e:?}; the broker's manifest digest {digest})",
                e.text()
            )
        })?;
        let facts = grant::AttemptFacts {
            attempt_id: g.attempt_id.as_deref().unwrap_or_default(),
            slot_id: g.slot_id.as_deref().unwrap_or_default(),
            route: Route::FixedTask,
            manifest_digest: &digest,
            evidence_at: self.now.wall,
            scan: None,
            sha256: None,
            class: None,
        };
        grant::check_attempt(g, &facts, self.now.wall)
            .map_err(|e| format!("attempt check refused: {} ({e:?})", e.text()))?;
        Ok(format!("bound to {kind} {item} {params}"))
    }

    fn frame(&mut self, name: &str, payload: Value) -> Seen {
        // server::handle_down, first step.
        let frame: wire::DownFrame = match serde_json::from_value(payload) {
            Ok(f) => f,
            Err(e) => return Seen::Refused(format!("an unreadable frame: {e}")),
        };
        let body = frame.body;
        fn parse<T: serde::de::DeserializeOwned>(kind: &str, body: Value) -> Result<T, String> {
            serde_json::from_value::<T>(body).map_err(|e| format!("a malformed {kind}: {e}"))
        }
        let r: Result<String, String> = match frame.kind.as_str() {
            "ack" => parse::<wire::AckBody>("ack", body).map(|a| format!("seq {}", a.seq)),
            "pins" => parse::<wire::PinsBody>("pins", body).and_then(|b| {
                keys::take_pins(self.pins.as_ref(), &b, &self.key.key_id, self.now.wall)
                    .map(|p| {
                        let ids = format!("policy key {}, grant key {}", p.policy_key_id, p.grant_key_id);
                        self.pins = Some(p);
                        ids
                    })
                    .map_err(|e| format!("pins refused: {e}"))
            }),
            "key_status" => parse::<wire::KeyStatusBody>("key_status", body).map(|b| format!("{:?}", b.state)),
            "rotate" => {
                let signed = serde_json::from_value::<wire::SignedBody>(body.clone())
                    .map(|b| b.signed)
                    .or_else(|_| serde_json::from_value::<Signed>(body))
                    .map_err(|e| format!("a malformed rotation: {e}"));
                signed.and_then(|s| {
                    let pins = self.pins.clone().ok_or("no pins")?;
                    keys::rotate(&pins, &s)
                        .map(|next| format!("grant key {} replaces {}", next.grant_key_id, pins.grant_key_id))
                        .map_err(|e| format!("rotation refused: {e}"))
                })
            }
            "policy" => parse::<wire::SignedBody>("policy", body).and_then(|b| {
                match policy::verify(
                    &b.signed,
                    self.pins.as_ref(),
                    &self.key.key_id,
                    Some(DEVICE_ID),
                    self.policy.as_ref(),
                    (0, None),
                    &self.now,
                ) {
                    // A rule's and a catalog item's fields (all required, decision 83) are checked only on the
                    // entries a bundle carries: the fixture must have one of each.
                    Ok(policy::Verified::New(p)) if p.policy.auto_rules.is_empty() || p.policy.catalog.is_empty() => {
                        Err("the policy fixture carries no automatic rule or no catalog item".into())
                    }
                    Ok(policy::Verified::New(p)) => {
                        let what = format!(
                            "revision {}, {} automatic rules, {} catalog items",
                            p.revision(),
                            p.policy.auto_rules.len(),
                            p.policy.catalog.len()
                        );
                        self.policy = Some(*p);
                        Ok(what)
                    }
                    Ok(policy::Verified::Same) => Ok("the same policy".into()),
                    Err(e) => Err(format!("policy refused: {} ({e:?})", e.status())),
                }
            }),
            "grant" => parse::<wire::SignedBody>("grant", body).and_then(|b| {
                let grant_key = self.pins.as_ref().map(|p| p.grant_key_bytes());
                let env = grant::GrantEnv {
                    grant_key: grant_key.as_deref(),
                    our_key_id: &self.key.key_id,
                    device_id: Some(DEVICE_ID),
                    now: &self.now,
                    received: &self.now,
                    policy: self.policy.as_ref(),
                    control_halt: false,
                    key_approved: true,
                    rollback: false,
                    is_consumed: &|_, _| false,
                    is_revoked: &|_| false,
                    os_build: OS_BUILD,
                    route_state: &|_| RouteState::Certified,
                };
                let checked =
                    grant::verify(&b.signed, &env).map_err(|e| format!("grant refused: {} ({e:?})", e.text()))?;
                let g = &checked.grant;
                let bound = match g.kind {
                    wire::GrantType::Task => format!(", {}", self.task_binding(name, g)?),
                    _ => String::new(),
                };
                Ok(format!("{:?} grant {}{bound}", g.kind, g.grant_id))
            }),
            "request_state" => parse::<wire::RequestStateBody>("request_state", body).map(|b| b.local_id),
            "decision" => parse::<v2::Decision>("decision", body).map(|d| d.local_id),
            "launch_intent" => parse::<v2::LaunchIntent>("launch_intent", body).map(|i| i.intent_id),
            "grant_query" => parse::<v2::GrantQuery>("grant_query", body).map(|q| q.grant_id),
            "attempt_state" => parse::<v2::AttemptStateBody>("attempt_state", body).map(|b| b.attempt_id),
            "login_challenge" => parse::<wire::LoginChallengeBody>("login_challenge", body).map(|_| String::new()),
            "login_challenge_state" => {
                parse::<wire::LoginChallengeStateBody>("login_challenge_state", body).map(|_| String::new())
            }
            "revoke" => parse::<wire::RevokeBody>("revoke", body).map(|b| format!("{b:?}")),
            "halt" => parse::<wire::HaltBody>("halt", body).map(|b| format!("{b:?}")),
            other => Err(format!("{name}: a frame kind the broker ignores: {other}")),
        };
        match r {
            Ok(s) => Seen::Ok(s),
            Err(e) => Seen::Refused(e),
        }
    }
}

/// The order the server sends frames in on a reconnect: pins before the policy, the policy before grants, the
/// rotation after everything signed with the old key.
fn down_order(name: &str) -> u8 {
    match name {
        n if n.starts_with("key_status") => 0,
        n if n.starts_with("pins") => 1,
        n if n.starts_with("policy") => 2,
        n if n.starts_with("grant_") && !n.starts_with("grant_query") => 3,
        n if n.starts_with("rotate") => 5,
        _ => 4,
    }
}

#[test]
fn cross_down() {
    let dir = generated("down");
    let tmp = test_dir("cross-down");
    let key = broker_key(&tmp);
    let ctx = read_json(&dir.join("context.json"));
    assert_eq!(
        ctx["broker_key_id"],
        json!(key.key_id),
        "the broker key IDs differ between the sides"
    );
    assert_eq!(ctx["policy_key_id"], json!(signed::key_id(&public_of(&POLICY_SEED))));
    assert_eq!(ctx["grant_key_id"], json!(signed::key_id(&public_of(&GRANT_SEED))));
    assert_eq!(
        (ctx["device_id"].as_i64(), ctx["boot_id"].as_str()),
        (Some(DEVICE_ID), Some(BOOT_ID))
    );
    assert_eq!(ctx["now"].as_str(), Some(NOW));
    let mut down = Down {
        key,
        now: now(),
        pins: None,
        policy: None,
    };
    let mut files: Vec<PathBuf> = json_files(&dir)
        .into_iter()
        .filter(|p| !matches!(name_of(p).as_str(), "context.json" | "decision_reasons.json"))
        .collect();
    files.sort_by_key(|p| (down_order(&name_of(p)), name_of(p)));
    assert!(
        files.iter().any(|p| name_of(p) == "policy.json"),
        "no policy frame in {}",
        dir.display()
    );
    let mut failures = Vec::new();
    let mut report = Vec::new();
    let mut cases: Vec<(String, Seen)> = Vec::new();
    for p in &files {
        let name = name_of(p);
        let seen = down.frame(&name, read_json(p));
        cases.push((name, seen));
    }
    cases.push(("palette_task".into(), down.palette_task()));
    for (name, seen) in cases {
        let gap = DOWN_GAPS.iter().find(|(_, f, _)| *f == name);
        match (seen, gap) {
            (Seen::Ok(s), None) => report.push(format!("{name}: accepted ({s})")),
            (Seen::Refused(e), None) => failures.push(format!("{name}: {e}")),
            (Seen::Ok(_), Some((finding, _, _))) => {
                failures.push(format!("{name} passes now: remove its {finding} entry from DOWN_GAPS"))
            }
            (Seen::Refused(e), Some((finding, _, want))) if e.contains(want) => {
                report.push(format!("{name}: known gap {finding}: {e}"))
            }
            (Seen::Refused(e), Some((finding, _, want))) => failures.push(format!(
                "{name} ({finding}) fails differently now: {e} (listed: {want})"
            )),
        }
    }
    println!("{}", report.join("\n"));
    assert!(failures.is_empty(), "down frames:\n{}", failures.join("\n"));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The upstream envelopes, signed and numbered by the broker's outbox.
struct Up {
    key: BrokerKey,
    outbox: Outbox,
    now: Now,
    out: Fixtures,
}

impl Up {
    fn push(&mut self, name: &str, kind: &str, body: Value) -> Value {
        let signed = self
            .outbox
            .push(&self.key, &TestStore, kind, body, &self.now)
            .expect("push an envelope");
        let statement: Value =
            serde_json::from_slice(&signed::b64_decode(&signed.statement).expect("base64")).expect("statement");
        // The frame as the agent relays it (`{"payload": signed}`), with the statement decoded for readers.
        let frame = json!({"payload": signed, "statement": statement});
        if !name.is_empty() {
            self.out.put(name, &frame);
        }
        frame
    }
}

const LOCAL_MANAGED: &str = "1a0ca1a0-0000-4000-8000-000000000501";
const LOCAL_NATIVE: &str = "1a0ca1a0-0000-4000-8000-000000000510";
const ATTEMPT_MANAGED: &str = "a77e3970-0000-4000-8000-000000000601";
const ATTEMPT_NATIVE: &str = "a77e3970-0000-4000-8000-000000000610";
const LOCAL_NATIVE_UNREAD: &str = "1a0ca1a0-0000-4000-8000-000000000511";
const ATTEMPT_NATIVE_UNREAD: &str = "a77e3970-0000-4000-8000-000000000611";
const SLOT: &str = "5107a0a0-0000-4000-8000-000000000001";
const GRANT_MANAGED: &str = "62a47000-0000-4000-8000-000000000601";
const LEASE_MANAGED: &str = "1e450000-0000-4000-8000-000000000802";
const LEASE_NATIVE: &str = "1e450000-0000-4000-8000-000000000810";
const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
const LOGON: &str = "0x00000000000a1b2c";
const SHA: &str = "4f2c8f0d9a7b3e1c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4";
const DIGEST: &str = "9d1e0c7b6a5f4e3d2c1b0a99887766554433221100ffeeddccbbaa9988776655";

fn requester() -> wire::Requester {
    wire::Requester {
        sid: SID.into(),
        name: "pat".into(),
        logon_id: LOGON.into(),
        session_id: 1,
    }
}

/// The capability report of the fixed device: Windows 11 25H2 workstation, everything installed, matched against the
/// lab certification of the first candidate row (every route certified).
fn capabilities() -> Value {
    use super::caps::{compute, Facts, Install, NativeRow, NATIVE_ROWS};
    use crate::sys::platform::ProductType;
    use crate::wire::v2::{CredentialProviderFacts, LogonRightFacts, ScanProvider, SecurityFacts, UacFacts};
    const CERTIFIED: &[NativeRow] = &[NativeRow {
        certified: true,
        opening_certified: true,
        ..NATIVE_ROWS[0]
    }];
    let facts = Facts {
        build: OS_BUILD.into(),
        feature_release: Some("25H2".into()),
        product_type: ProductType::Workstation,
        arch: "x64".into(),
        security: SecurityFacts {
            admin_protection: false,
            uac: UacFacts {
                enabled: true,
                user_prompt: "credential".into(),
                secure_desktop: true,
                enumerate_admins: false,
            },
            app_control: "off".into(),
            applocker: "off".into(),
            credential_guard: Some(false),
            lsa_protection: None,
            hvci: Some(true),
            join: "workgroup".into(),
            credential_providers: CredentialProviderFacts {
                third_party: 0,
                filters: 0,
            },
            logon_rights: LogonRightFacts {
                temp_account_interactive: "allowed".into(),
                smartcard_required: false,
            },
        },
        scan: ScanProvider {
            engine: "defender".into(),
            on_demand: true,
        },
        is_vm: false,
        install: Install {
            credprov_registered: true,
            qr_login: Some(true),
            elevprov_registered: true,
        },
    };
    serde_json::to_value(compute(&facts, &[], CERTIFIED)).expect("capabilities")
}

/// File evidence: a staged copy of a download (managed launch), or the file in place (`protected`, native prompt).
fn evidence(protected: bool) -> wire::Evidence {
    let (path, location) = if protected {
        (
            r"C:\Program Files\Contoso\setup.exe",
            json!({"protected": true, "staged": false, "reasons": [], "owner_allowance": false}),
        )
    } else {
        (
            r"C:\ProgramData\ITKJ\JIT\staging\1a0ca1a0\setup.exe",
            json!({"protected": false, "staged": true, "reasons": ["user_writable_parent"], "owner_allowance": false}),
        )
    };
    serde_json::from_value(json!({
        "path_requested": r"C:\Users\pat\Downloads\setup.exe",
        "path_resolved": r"C:\Users\pat\Downloads\setup.exe",
        "path_final": path,
        "file_id": {"volume_serial": "5e2f1a0c", "file_id": "000000000001a2b3"},
        "size": 1048576,
        "sha256": SHA,
        "location": location,
        "signature": {"state": "trusted", "subject": "CN=Contoso Ltd., O=Contoso Ltd., C=US",
            "thumbprint": "8f43288ad272f3103b6fb1428485ea3014c0bcfe8f43288ad272f3103b6fb142",
            "issuer": "CN=Example Code Signing CA", "timestamp": "2026-10-01T12:00:00Z", "revocation": "not_checked",
            "source": "embedded"},
        "version": {"product_name": "Contoso Setup", "company_name": "Contoso Ltd.", "original_filename": "setup.exe",
            "file_version": "4.2.0.0", "description": "Contoso Setup"},
        "origin": {"zone_id": 3, "host_url": "https://downloads.contoso.example/setup.exe", "referrer_url": null},
        "scan": {"engine": "defender", "result": "no_detection", "threat": null, "engine_version": "1.1.24090.11",
            "signatures_version": "1.421.12.0", "at": "2026-12-01T11:59:40Z", "sha256": SHA,
            "file_id": {"volume_serial": "5e2f1a0c", "file_id": "000000000001a2b3"}},
        "posture": {"defender_active": true, "realtime": true, "quarantined": null},
        "arguments": {"exact": "/quiet", "display": "/quiet", "redacted": 0, "truncated": false, "exact_length": 6},
        "working_dir": r"C:\Users\pat\Downloads",
        "file_type": "exe",
        "collected_at": "2026-12-01T11:59:41Z",
    }))
    .expect("evidence")
}

fn managed_request() -> Request {
    let evidence = evidence(false);
    let now = now();
    Request {
        local_id: LOCAL_MANAGED.into(),
        server_request_id: None,
        kind: ReqKind::App,
        state: RequestState::Evaluating,
        requester: requester(),
        display_name: "setup.exe".into(),
        path: r"C:\Users\pat\Downloads\setup.exe".into(),
        arguments: "/quiet".into(),
        working_dir: None,
        reason: "Install the label printer driver".into(),
        ticket: Some("T-1042".into()),
        item_id: None,
        params: None,
        collected: Some(Box::new(crate::evidence::Collected {
            evidence,
            launch_path: r"C:\ProgramData\ITKJ\JIT\staging\1a0ca1a0\setup.exe".into(),
            launch_dir: r"C:\Users\pat\Downloads".into(),
            file_type: crate::evidence::FileType::Exe,
            staged: true,
            identity: crate::evidence::FileIdentity {
                volume_serial: 0x5e2f_1a0c,
                file_id: [0; 16],
            },
        })),
        evidence_at: Some(now.clone()),
        manifest_digest: Some(DIGEST.into()),
        lease_id: LEASE_MANAGED.into(),
        authorization: None,
        auto_run: false,
        user_message: None,
        reason_code: None,
        attempts: 1,
        created: now.clone(),
        expires: Deadline::after(&now, 1800),
        correlation_id: "c0ffee00-0000-4000-8000-000000000501".into(),
        parent_lease: None,
        reported: false,
        cooldown_until: None,
        decision: None,
        attempt: None,
    }
}

fn host() -> v2::HostFacts {
    v2::HostFacts {
        image: r"C:\Windows\System32\consent.exe".into(),
        pid: 4242,
        created_at: "2026-12-01T11:59:50Z".into(),
        session_id: 1,
        user_sid: "S-1-5-18".into(),
        integrity: "system".into(),
        signer: Some("Microsoft Windows".into()),
        parent_image: Some(r"C:\Windows\System32\svchost.exe".into()),
        parent_service: Some("Appinfo".into()),
        verified: true,
    }
}

/// What the prompt showed: a program whose publisher line the reader could not confirm (`publisher_verified` null).
fn observation() -> v2::Observation {
    v2::Observation {
        read_at: "2026-12-01T11:59:55Z".into(),
        reader: "uia".into(),
        kind: kajigger_jit_common::states::PromptKind::Program,
        program_name: Some("setup.exe".into()),
        publisher: Some("Contoso Ltd.".into()),
        publisher_verified: None,
        origin: Some("Hard drive on this computer".into()),
        path: None,
        arguments: None,
        clsid: None,
        details_opened: false,
    }
}

/// A lease record set: opened, the account created, closed (verified) with no further step.
fn closed_lease(
    lease_id: &str,
    kind: LeaseKind,
    route: Route,
    grant_id: &str,
    local_id: &str,
    attempt_id: &str,
) -> JournalState {
    let now = now();
    let recs = vec![
        Rec::LeaseOpen(LeaseOpen {
            lease_id: lease_id.into(),
            kind,
            local_id: Some(local_id.into()),
            grant_id: Some(grant_id.into()),
            requester_sid: Some(SID.into()),
            session_id: Some(1),
            account: Some(AccountPlan {
                name: "itkjjit_0a1b2c3d".into(),
                comment: "ITKJ JIT temporary account".into(),
            }),
            deadline: Deadline::after(&now, 900),
            grace_s: 60,
            technician: None,
            parent_lease: None,
            opened_wall: now.wall - 600,
            route: Some(route),
            attempt_id: Some(attempt_id.into()),
        }),
        Rec::LeaseStep {
            lease_id: lease_id.into(),
            step: Step::AccountCreated {
                sid: "S-1-5-21-1004336348-1177238915-682003330-2001".into(),
            },
            actor: None,
        },
        Rec::LeaseStep {
            lease_id: lease_id.into(),
            step: Step::Closed {
                verified: true,
                details: vec!["The temporary account was removed.".into()],
                checks: vec![],
            },
            actor: None,
        },
    ];
    let mut st = JournalState::default();
    for r in &recs {
        st.apply(r);
    }
    st
}

#[test]
fn cross_up() {
    let tmp = test_dir("cross-up");
    let key = broker_key(&tmp);
    std::fs::create_dir_all(tmp.join("outbox")).expect("outbox folder");
    let outbox = Outbox::open(&tmp.join("outbox"), &key.key_id, &TestStore).expect("open the outbox");
    let now = now();
    let pins = fixed_pins(&key, &now);
    let mut up = Up {
        key,
        outbox,
        now: now.clone(),
        out: Fixtures::new("up"),
    };

    // register (server::register_json, the body register_body sends).
    let os = crate::sys::platform::OsInfo {
        build: OS_BUILD.into(),
        product_type: crate::sys::platform::ProductType::Workstation,
        arch: "x64".into(),
    };
    let body = super::server::register_json(&up.key.public_b64(), &os, capabilities(), Some(&pins));
    up.push("register.json", wire::up::REGISTER, body);

    // A managed request (ui::request_json, the body report_request sends).
    let body = super::ui::request_json(&managed_request(), Value::Null);
    up.push("request_managed.json", wire::up::REQUEST, body);

    // A native request and its attempt (the wire types the native route serializes).
    let native = v2::NativeRequest {
        attempt_id: ATTEMPT_NATIVE.into(),
        prompt_id: "9e0b0000-0000-4000-8000-000000000610".into(),
        evidence_class: kajigger_jit_common::states::EvidenceClass::Displayed,
        class_reason: Some(kajigger_jit_common::states::ClassReason::LocationFromRequester),
        observation: observation(),
        host: host(),
        requester_basis: "session_user".into(),
        initiator: "unknown".into(),
        sent_by_user: true,
    };
    let body = v2::RequestBody {
        local_id: LOCAL_NATIVE.into(),
        requester: requester(),
        kind: "app".into(),
        route: Route::NativeUac,
        manifest_version: kajigger_jit_common::states::MANIFEST_VERSION,
        manifest_digest: DIGEST.into(),
        evidence: Some(evidence(true)),
        reason: "Install the label printer driver".into(),
        ticket: None,
        item_id: None,
        params: None,
        local_decision: None,
        attempts: 1,
        native: Some(native.clone()),
        handoff_attempt: None,
    };
    up.push(
        "request_native.json",
        wire::up::REQUEST,
        serde_json::to_value(body).expect("json"),
    );
    let body = v2::NativeAttempt {
        attempt_id: ATTEMPT_NATIVE.into(),
        prompt_id: native.prompt_id.clone(),
        local_id: Some(LOCAL_NATIVE.into()),
        requester: requester(),
        host: host(),
        state: AttemptState::Waiting,
        evidence_class: native.evidence_class,
        observation: observation(),
        preview: kajigger_jit_common::elevate::TilePhase::Sent,
        reason_code: None,
        at: now.wall_text(),
    };
    up.push(
        "native_attempt.json",
        wire::up::NATIVE_ATTEMPT,
        serde_json::to_value(body).expect("json"),
    );

    // attempt_update: a managed attempt ready, and a local automatic approval (runnow::local_attempt_body).
    let body = v2::AttemptUpdate {
        attempt_id: ATTEMPT_MANAGED.into(),
        local_id: LOCAL_MANAGED.into(),
        state: AttemptState::Ready,
        reason_code: None,
        message: None,
        grant_id: Some(GRANT_MANAGED.into()),
        lease_id: Some(LEASE_MANAGED.into()),
        at: now.wall_text(),
    };
    up.push(
        "attempt_update.json",
        wire::up::ATTEMPT_UPDATE,
        serde_json::to_value(body).expect("json"),
    );
    let body = super::runnow::local_attempt_body(LOCAL_MANAGED, LEASE_MANAGED, &now);
    up.push(
        "attempt_update_local.json",
        wire::up::ATTEMPT_UPDATE,
        serde_json::to_value(body).expect("json"),
    );

    // grant_state: the managed grant consumed.
    let body = v2::GrantStateBody {
        grant_id: GRANT_MANAGED.into(),
        attempt_id: Some(ATTEMPT_MANAGED.into()),
        slot_id: Some(SLOT.into()),
        state: GrantFate::Consumed,
        reason_code: None,
        at: now.wall_text(),
    };
    up.push(
        "grant_state.json",
        wire::up::GRANT_STATE,
        serde_json::to_value(body).expect("json"),
    );

    // Lease reports (lease::lease_body from the journal's facts, lease::no_record_body).
    let st = closed_lease(
        LEASE_MANAGED,
        LeaseKind::App,
        Route::ManagedLaunch,
        GRANT_MANAGED,
        LOCAL_MANAGED,
        ATTEMPT_MANAGED,
    );
    let body = super::lease::lease_body(&st.leases[LEASE_MANAGED], None, now.wall);
    up.push(
        "lease_managed.json",
        wire::up::LEASE,
        serde_json::to_value(body).expect("json"),
    );
    let st = closed_lease(
        LEASE_NATIVE,
        LeaseKind::Native,
        Route::NativeUac,
        "62a47000-0000-4000-8000-000000000610",
        LOCAL_NATIVE,
        ATTEMPT_NATIVE,
    );
    let body = super::lease::lease_body(&st.leases[LEASE_NATIVE], None, now.wall);
    up.push(
        "lease_native_before_exchange.json",
        wire::up::LEASE,
        serde_json::to_value(body).expect("json"),
    );
    let body = super::lease::no_record_body(
        "1e450000-0000-4000-8000-000000000899",
        &["The broker has no record of this lease.".to_string()],
    );
    up.push("lease_no_record.json", wire::up::LEASE, body);

    // Every reason code the server can send in a decision frame (decision_reasons.json, collected from the server's
    // code), carried back in an attempt's end and a grant's void.
    let reasons = read_json(&generated("down").join("decision_reasons.json"));
    let mut carried = serde_json::Map::new();
    let mut failures = Vec::new();
    for code in reasons["codes"]
        .as_array()
        .expect("codes")
        .iter()
        .filter_map(Value::as_str)
    {
        let gap = REASON_GAPS.iter().find(|(_, c, _)| *c == code);
        // A code the broker reads as another one (a fallback) counts as one it cannot carry.
        let parsed = serde_json::from_value::<ReasonCode>(json!(code))
            .map_err(|e| e.to_string())
            .and_then(|rc| match serde_json::to_value(rc) {
                Ok(v) if v == json!(code) => Ok(rc),
                Ok(v) => Err(format!("read as {v}")),
                Err(e) => Err(e.to_string()),
            });
        match (parsed, gap) {
            (Ok(rc), None) => {
                let end = v2::AttemptUpdate {
                    attempt_id: ATTEMPT_MANAGED.into(),
                    local_id: LOCAL_MANAGED.into(),
                    state: AttemptState::Stale,
                    reason_code: Some(rc),
                    message: Some("The approval was withdrawn.".into()),
                    grant_id: None,
                    lease_id: None,
                    at: now.wall_text(),
                };
                let void = v2::GrantStateBody {
                    grant_id: GRANT_MANAGED.into(),
                    attempt_id: Some(ATTEMPT_MANAGED.into()),
                    slot_id: Some(SLOT.into()),
                    state: GrantFate::Void,
                    reason_code: Some(rc),
                    at: now.wall_text(),
                };
                let a = up.push("", wire::up::ATTEMPT_UPDATE, serde_json::to_value(end).expect("json"));
                let g = up.push("", wire::up::GRANT_STATE, serde_json::to_value(void).expect("json"));
                carried.insert(code.to_string(), json!({"attempt_update": a, "grant_state": g}));
            }
            (Err(e), None) => failures.push(format!("{code}: the broker has no such reason code ({e})")),
            (Ok(_), Some((finding, _, _))) => failures.push(format!(
                "{code} parses now: remove its {finding} entry from REASON_GAPS"
            )),
            (Err(e), Some((_, _, want))) if e.contains(want) => {}
            (Err(e), Some((finding, _, want))) => failures.push(format!(
                "{code} ({finding}) fails differently now: {e} (listed: {want})"
            )),
        }
    }
    up.out.put("reasons.json", &Value::Object(carried));

    // A native request whose details the broker did not read (class_reason details_not_read, the coordinator's decision
    // of 2026-12-09 from Fable's ND-H1): unidentified, no evidence, the prompt kind unknown, and only the name and
    // publisher read. Pushed last, so the frames above keep their sequence numbers.
    let unread = v2::NativeRequest {
        attempt_id: ATTEMPT_NATIVE_UNREAD.into(),
        prompt_id: "9e0b0000-0000-4000-8000-000000000611".into(),
        evidence_class: kajigger_jit_common::states::EvidenceClass::Unidentified,
        class_reason: Some(kajigger_jit_common::states::ClassReason::DetailsNotRead),
        observation: v2::Observation {
            kind: kajigger_jit_common::states::PromptKind::Unknown,
            ..observation()
        },
        host: host(),
        requester_basis: "session_user".into(),
        initiator: "unknown".into(),
        sent_by_user: true,
    };
    let body = v2::RequestBody {
        local_id: LOCAL_NATIVE_UNREAD.into(),
        requester: requester(),
        kind: "app".into(),
        route: Route::NativeUac,
        manifest_version: kajigger_jit_common::states::MANIFEST_VERSION,
        manifest_digest: DIGEST.into(),
        evidence: None,
        reason: "Install the label printer driver".into(),
        ticket: None,
        item_id: None,
        params: None,
        local_decision: None,
        attempts: 1,
        native: Some(unread),
        handoff_attempt: None,
    };
    up.push(
        "request_native_details_not_read.json",
        wire::up::REQUEST,
        serde_json::to_value(body).expect("json"),
    );
    assert!(failures.is_empty(), "decision reason codes:\n{}", failures.join("\n"));
    up.out.check();
    let _ = std::fs::remove_dir_all(&tmp);
}
