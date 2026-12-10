//! The request a native prompt sends, its manifest, and what local policy says before it goes (contract sections
//! 5.1, 11.2 and 11.7). WS5a. Pure.

use serde_json::{json, Value};

use kajigger_jit_common::states::{ClassReason, EvidenceClass, PromptKind, Route};
use kajigger_jit_common::ui::ReasonCode;

use super::attempts::Attempt;
use super::tile::Show;
use crate::manifest::ManifestV2;
use crate::wire::v2::{NativeAttempt, NativeRequest, Observation, RequestBody};
use crate::wire::{NativeDisplayed, NativeUnidentified, Settings};

/// `requester_basis` of every native request: the prompt's session user (the initiator is not known).
pub const REQUESTER_BASIS: &str = "session_user";
pub const INITIATOR_UNKNOWN: &str = "unknown";
/// The longest reason the tile accepts, in characters.
pub const MAX_REASON_CHARS: usize = kajigger_jit_common::elevate::MAX_REASON_CHARS;

/// The native manifest v2 (section 5.1), from the one manifest v2 builder (`manifest::ManifestV2::native`): `sha256`
/// is the file's when the broker measured one (N2); the path and the exact command line whenever the prompt showed
/// them (M7). `.digest()` gives the request's `manifest_digest`.
pub fn manifest(observation: &Observation, class: EvidenceClass, sha256: Option<&str>) -> ManifestV2 {
    ManifestV2::native(
        class,
        observation.kind,
        observation.program_name.as_deref(),
        observation.publisher.as_deref(),
        observation.path.as_deref(),
        observation.arguments.as_ref().map(|a| a.exact.as_str()),
        sha256,
    )
}

/// What a prompt shows when nothing could be read (the observer is WS5b): `unidentified`, kind `unknown`.
pub fn unread_observation(read_at: String) -> Observation {
    Observation {
        read_at,
        reader: "uia".into(),
        kind: PromptKind::Unknown,
        program_name: None,
        publisher: None,
        publisher_verified: None,
        origin: None,
        path: None,
        arguments: None,
        clsid: None,
        details_opened: false,
    }
}

/// Local policy for a prompt (section 11.7), once its host is verified and its observation classed. Automatic rules
/// never approve a native prompt (rerun ruling item 5: no rule covers one, `auto_rules` is `off` on every row), so
/// every prompt the policy allows goes to a technician and the tile never shows `allowed`. `auto` adds the
/// automatic-continuation sentence where it can apply (section 11.4). `native_displayed: deny` refuses a `displayed`
/// prompt unless the file its location line names passed every check (`class_reason` `location_from_requester`, the
/// prompts that were `identified` before the rerun ruling; contract item 65).
pub fn evaluate(settings: &Settings, kind: PromptKind, class: EvidenceClass, reason: ClassReason, auto: bool) -> Show {
    if kind == PromptKind::ComClass {
        return Show::Denied(ReasonCode::UnsupportedRoute);
    }
    match class {
        EvidenceClass::Unidentified if settings.native_unidentified != NativeUnidentified::Technician => {
            Show::Denied(ReasonCode::ProgramUnidentified)
        }
        EvidenceClass::Displayed
            if settings.native_displayed == NativeDisplayed::Deny && reason != ClassReason::LocationFromRequester =>
        {
            Show::Denied(ReasonCode::ProgramUnexamined)
        }
        _ => Show::AskReason { auto },
    }
}

/// The reason the user typed, as it is sent: cleaned of control and direction characters. `None` when it is over
/// [`MAX_REASON_CHARS`] characters (the provider never sends more).
pub fn clean_reason(reason: &str) -> Option<String> {
    (reason.chars().count() <= MAX_REASON_CHARS)
        .then(|| crate::util::clean_text_max(reason, MAX_REASON_CHARS).trim().to_string())
}

/// The `request` for a native attempt (route `native_uac`). `evidence` is the opened file's, whatever the class, and
/// null only when no file was opened (N2, N14).
pub fn body(a: &Attempt, local_id: &str, digest: &str, reason: &str, sent_by_user: bool) -> RequestBody {
    RequestBody {
        local_id: local_id.to_string(),
        requester: a.requester.clone(),
        kind: "app".into(),
        route: Route::NativeUac,
        manifest_version: 2,
        manifest_digest: digest.to_string(),
        evidence: a.evidence.clone(),
        reason: reason.to_string(),
        ticket: None,
        item_id: None,
        params: None,
        local_decision: None,
        attempts: 1,
        native: Some(NativeRequest {
            attempt_id: a.attempt_id.clone(),
            prompt_id: a.prompt_id.clone(),
            evidence_class: a.evidence_class,
            class_reason: a.class_reason,
            observation: a
                .observation
                .clone()
                .unwrap_or_else(|| unread_observation(a.facts.created_at.clone())),
            host: a.facts.clone(),
            requester_basis: REQUESTER_BASIS.into(),
            initiator: INITIATOR_UNKNOWN.into(),
            sent_by_user,
        }),
        handoff_attempt: None,
    }
}

/// The `native_attempt` for a verified prompt (section 4.3), with the tile's first phase as `preview`.
pub fn native_attempt(a: &Attempt, at: String) -> NativeAttempt {
    NativeAttempt {
        attempt_id: a.attempt_id.clone(),
        prompt_id: a.prompt_id.clone(),
        local_id: a.local_id.clone(),
        requester: a.requester.clone(),
        host: a.facts.clone(),
        state: a.state,
        evidence_class: a.evidence_class,
        observation: a.observation.clone().unwrap_or_else(|| unread_observation(at.clone())),
        preview: a.preview.unwrap_or_else(|| a.show.phase()),
        reason_code: a.reason_code,
        at,
    }
}

/// The body of the `native_consumer_refused` event (section 3.4): the process, its image, and every failed check.
pub fn refused_event(pid: u32, image: &str, failed: &[&str]) -> Value {
    json!({ "pid": pid, "image": image, "failed_checks": failed })
}

/// The body of the `native_requester_refused` event (section 3.4, Fable's W5F-N2): the session of the prompt, and the
/// SID of its user, a temporary account of the module.
pub fn requester_refused_event(session_id: u32, account_sid: &str) -> Value {
    json!({ "session_id": session_id, "account_sid": account_sid })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::v2::HostFacts;

    #[test]
    fn a_refused_requester_is_reported_by_session_and_account() {
        assert_eq!(
            requester_refused_event(3, "S-1-5-21-1-2-3-1010"),
            json!({"session_id": 3, "account_sid": "S-1-5-21-1-2-3-1010"})
        );
    }

    macro_rules! sample {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "../../../../../../docs/jit-samples/",
                $name
            )))
            .unwrap()
        };
    }

    #[test]
    fn the_native_manifest_matches_the_shared_vector() {
        let v = sample!("manifest-v2-native.json");
        let req = sample!("up-request-native.json");
        let observation: Observation = serde_json::from_value(req["native"]["observation"].clone()).unwrap();
        let m = manifest(&observation, EvidenceClass::Displayed, None);
        assert_eq!(m.to_value(), v["manifest"]);
        assert_eq!(m.to_value().as_object().unwrap().len(), 16);
        assert_eq!(m.canonical(), v["canonical"].as_str().unwrap());
        assert_eq!(m.digest(), v["digest"].as_str().unwrap());
        assert_eq!(m.digest(), req["manifest_digest"].as_str().unwrap());
    }

    #[test]
    fn the_details_not_read_sample_keeps_what_was_read_in_its_digest() {
        // Contract item 107: a prompt whose details were not read is unidentified with kind unknown, no path, no
        // command line, and no file; the name and publisher it showed stay in the manifest.
        let req = sample!("up-request-native-details-not-read.json");
        let observation: Observation = serde_json::from_value(req["native"]["observation"].clone()).unwrap();
        assert_eq!(req["native"]["evidence_class"], "unidentified");
        assert_eq!(req["native"]["class_reason"], "details_not_read");
        assert!(req["evidence"].is_null() && observation.path.is_none() && observation.arguments.is_none());
        assert_eq!(observation.kind, PromptKind::Unknown);
        assert!(observation.program_name.is_some() && observation.publisher.is_some());
        let m = manifest(&observation, EvidenceClass::Unidentified, None);
        assert_eq!(m.digest(), req["manifest_digest"].as_str().unwrap());
    }

    /// Contract item 107, the broker's side: a prompt that showed its name, publisher, marker and origin and whose
    /// details were not read, as the broker classes it, is the sample: the same observation, class, reason, no
    /// evidence, and the same digest.
    #[test]
    fn an_unread_prompt_is_sent_as_the_details_not_read_sample() {
        let req = sample!("up-request-native-details-not-read.json");
        let shown = &req["native"]["observation"];
        let text = |k: &str| shown[k].as_str().map(str::to_string);
        for opened in [false, true] {
            let prompt = super::super::observe::Prompt {
                read_at: text("read_at").unwrap(),
                layout_known: true,
                // Whatever the reading passed, the kind comes only from the details.
                kind: PromptKind::Program,
                program_name: text("program_name"),
                publisher: text("publisher"),
                publisher_verified: shown["publisher_verified"].as_bool(),
                origin: text("origin"),
                details_line: None,
                details_opened: opened,
                clsid: None,
            };
            let a = super::super::observe::assess(Some(&prompt), &prompt.read_at, None);
            assert_eq!(
                (a.class, a.reason),
                (EvidenceClass::Unidentified, ClassReason::DetailsNotRead)
            );
            assert!(a.evidence.is_none() && a.examined.is_none());
            let mut expected = shown.clone();
            expected["details_opened"] = Value::Bool(opened);
            assert_eq!(serde_json::to_value(&a.observation).unwrap(), expected);
            assert_eq!(serde_json::to_value(a.class).unwrap(), req["native"]["evidence_class"]);
            assert_eq!(serde_json::to_value(a.reason).unwrap(), req["native"]["class_reason"]);
            if !opened {
                let m = manifest(&a.observation, a.class, None);
                assert_eq!(m.digest(), req["manifest_digest"].as_str().unwrap());
            }
        }
    }

    #[test]
    fn what_was_shown_changes_the_digest_and_null_never_equals_empty() {
        let req = sample!("up-request-native.json");
        let base: Observation = serde_json::from_value(req["native"]["observation"].clone()).unwrap();
        let d0 = manifest(&base, EvidenceClass::Displayed, None).digest();
        let mut empty_args = base.clone();
        empty_args.arguments = Some(crate::wire::ArgumentsEvidence {
            exact: String::new(),
            display: String::new(),
            redacted: 0,
            truncated: false,
            exact_length: 0,
        });
        let mut with_path = base.clone();
        with_path.path = Some(r"C:\Program Files\Contoso\setup.exe".into());
        let mut other_publisher = base.clone();
        other_publisher.publisher = Some("Contoso Inc.".into());
        let others = [
            manifest(&empty_args, EvidenceClass::Displayed, None).digest(),
            manifest(&with_path, EvidenceClass::Displayed, None).digest(),
            manifest(&other_publisher, EvidenceClass::Displayed, None).digest(),
            manifest(&base, EvidenceClass::Identified, None).digest(),
            manifest(&base, EvidenceClass::Displayed, Some(&"a".repeat(64))).digest(),
        ];
        for d in &others {
            assert_ne!(d, &d0);
        }
        // Details opened or not, and when it was read, are not part of what was approved.
        let mut later = base.clone();
        later.read_at = "2026-12-07T18:05:00Z".into();
        later.details_opened = true;
        later.origin = Some("Downloaded from the Internet".into());
        assert_eq!(manifest(&later, EvidenceClass::Displayed, None).digest(), d0);
    }

    #[test]
    fn local_policy_for_native_prompts() {
        let mut s = Settings::default();
        use kajigger_jit_common::states::ClassReason as R;
        use EvidenceClass::*;
        // Defaults: unidentified is denied, displayed goes to a technician.
        assert_eq!(
            evaluate(&s, PromptKind::Unknown, Unidentified, R::PathUnparsed, false),
            Show::Denied(ReasonCode::ProgramUnidentified)
        );
        assert_eq!(
            evaluate(&s, PromptKind::Program, Displayed, R::PathUnparsed, true),
            Show::AskReason { auto: true }
        );
        // Identified goes to a technician too: automatic rules are off for the route (C1).
        assert_eq!(
            evaluate(&s, PromptKind::Program, Identified, R::LocationFromRequester, false),
            Show::AskReason { auto: false }
        );
        for kind in [PromptKind::InstallerPackage, PromptKind::PackagedApp] {
            assert_eq!(
                evaluate(&s, kind, Displayed, R::PathUnparsed, false),
                Show::AskReason { auto: false }
            );
        }
        assert_eq!(
            evaluate(&s, PromptKind::ComClass, Identified, R::LocationFromRequester, false),
            Show::Denied(ReasonCode::UnsupportedRoute)
        );
        s.native_unidentified = NativeUnidentified::Technician;
        assert_eq!(
            evaluate(&s, PromptKind::Unknown, Unidentified, R::PathUnparsed, false),
            Show::AskReason { auto: false }
        );
        assert_eq!(
            evaluate(&s, PromptKind::ComClass, Unidentified, R::PathUnparsed, false),
            Show::Denied(ReasonCode::UnsupportedRoute)
        );
        s.native_displayed = NativeDisplayed::Deny;
        assert_eq!(
            evaluate(&s, PromptKind::Program, Displayed, R::PathUnparsed, false),
            Show::Denied(ReasonCode::ProgramUnexamined)
        );
        // The file the location line names passed every check: the same prompts pass as before the rerun ruling.
        assert_eq!(
            evaluate(&s, PromptKind::Program, Displayed, R::LocationFromRequester, false),
            Show::AskReason { auto: false }
        );
        for r in [
            R::FileUnreadable,
            R::LocationUserWritable,
            R::CommandLineIncomplete,
            R::PublisherInconsistent,
        ] {
            assert_eq!(
                evaluate(&s, PromptKind::Program, Displayed, r, false),
                Show::Denied(ReasonCode::ProgramUnexamined),
                "{r:?}"
            );
        }
    }

    #[test]
    fn reasons_are_cleaned_and_bounded() {
        assert_eq!(
            clean_reason("  printer\u{202e} driver\u{0007} ").as_deref(),
            Some("printer driver")
        );
        assert_eq!(
            clean_reason(&"a".repeat(MAX_REASON_CHARS)).map(|r| r.len()),
            Some(MAX_REASON_CHARS)
        );
        assert_eq!(clean_reason(&"a".repeat(MAX_REASON_CHARS + 1)), None);
        assert_eq!(clean_reason("").as_deref(), Some(""));
    }

    #[test]
    fn the_request_and_native_attempt_match_the_samples() {
        use super::super::attempts::{HostKey, NewAttempt, Registry};
        let req = sample!("up-request-native.json");
        let na = sample!("up-native-attempt.json");
        let host: HostFacts = serde_json::from_value(req["native"]["host"].clone()).unwrap();
        let observation: Observation = serde_json::from_value(req["native"]["observation"].clone()).unwrap();
        let mut r = Registry::default();
        let now = std::time::Instant::now();
        let mut ids = vec![
            na["prompt_id"].as_str().unwrap().to_string(),
            na["attempt_id"].as_str().unwrap().to_string(),
        ];
        let b = r
            .begin(
                NewAttempt {
                    instance: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
                    conn: 1,
                    host: HostKey { pid: 4242, created: 1 },
                    facts: host,
                    requester: serde_json::from_value(req["requester"].clone()).unwrap(),
                    window: 0x1234,
                    provider_version: "0.1.26".into(),
                },
                now,
                || ids.pop().unwrap(),
            )
            .unwrap();
        let a = r.get_mut(&b.attempt_id).unwrap();
        a.observation = Some(observation);
        a.evidence_class = EvidenceClass::Displayed;
        a.class_reason = Some(kajigger_jit_common::states::ClassReason::PathNotShown);
        r.set_show(&b.attempt_id, Show::AskReason { auto: false });
        let a = r.get(&b.attempt_id).unwrap();
        assert_eq!(
            serde_json::to_value(native_attempt(a, "2026-12-07T18:00:02Z".into())).unwrap(),
            na
        );
        let d = manifest(a.observation.as_ref().unwrap(), a.evidence_class, None).digest();
        let reason = clean_reason(req["reason"].as_str().unwrap()).unwrap();
        let body = body(a, req["local_id"].as_str().unwrap(), &d, &reason, true);
        assert_eq!(serde_json::to_value(body).unwrap(), req);
    }
}
