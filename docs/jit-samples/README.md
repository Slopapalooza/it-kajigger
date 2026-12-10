# JIT admin contract samples

Normative JSON samples for the contract of the JIT admin module (`docs/jit-admin.md`). Each file is one example of a
frame, record, or pipe message the contract defines.

Both implementations parse every sample here, write it back, and compare the result with the sample:

- Rust: `agent/crates/jit-broker/src/wire.rs` (relay frames, grants, policy, manifest vectors) and
  `agent/crates/jit-common/src/{ui,elevate}.rs` (endpoint pipes).
- Go: `server/internal/jit/wire/wire_test.go` (everything that crosses the agent relay, manifest vectors).

Relay samples carry every field of their type, with `null` where a value is absent, so a field that one side drops
or renames fails both test suites. The endpoint pipe answers (`ui-*`, `elevate-*`) are the exception: there an absent
optional field is left out, as on the pipe (contract section 3), and the samples show it that way. Change a sample
only together with the contract text and both sets of types.

Values are illustrative: file hashes, keys, and IDs are made up, and the password in `elevate-release-answer.json` is
not a real credential. The manifest digests are real: each is the digest of the matching `manifest-v2-*.json`, and
`up-request-native-details-not-read.json` carries the digest of the native one with `evidence_class` `unidentified` and
`prompt_kind` `unknown`. The signed-statement test vectors are in `docs/jit-admin.md` section 4.2, not here.

`up-request-native.json` predates item 107 of `docs/jit-admin.md`: a broker no longer sends `displayed` with
`path_not_shown` for a prompt whose details were not read (no path and `details_opened` false), and a prompt's kind
comes only from its details line. It stays as the frame's shape and as the request that `manifest-v2-native.json` and
`up-native-attempt.json` pin.

| File | What | Contract |
| --- | --- | --- |
| `up-register.json` | `register` with capabilities v2 and `proto` 2 | 4.3, 12 |
| `up-request-managed.json`, `up-request-native.json` | `request` for a managed launch and for a native prompt | 4.3, 11 |
| `up-request-native-details-not-read.json` | `request` for a native prompt whose details were not read: `unidentified`, `class_reason` `details_not_read`, kind `unknown`, no evidence | 5.1, 11.3, item 107 |
| `up-attempt-managed.json`, `up-attempt-native.json` | `attempt` (Run now; a fresh native prompt) | 4.3, D23 |
| `up-attempt-update.json` | `attempt_update` | 4.3 |
| `up-grant-state.json` | `grant_state` (void) | 4.3, D23 |
| `up-native-attempt.json` | `native_attempt` | 4.3, 11 |
| `up-lease-managed.json`, `up-lease-native.json` | `lease` v2: access closure and disposal apart; exchange and workload | 4.3, D25 |
| `down-decision.json` | `decision` | 4.4, D23 |
| `down-launch-intent.json` | `launch_intent` | 4.4 |
| `down-grant-query.json` | `grant_query` | 4.4 |
| `down-attempt-state.json` | `attempt_state` | 4.4 |
| `grant-launch.json`, `grant-native-release.json` | Grant v2 statements (`launch`, `native_release`) | 5 |
| `policy.json` | Policy bundle v2 | 6 |
| `manifest-v2-managed.json`, `manifest-v2-native.json` | Manifest v2: the object, its canonical form, its digest | 5.1, D24 |
| `ui-request-view.json`, `ui-features.json`, `ui-event-native-retry.json`, `ui-event-native-handoff.json` | UI pipe: request view, `hello.features`, events (`native_handoff` names its `attempt_id`) | 3.1 |
| `elevate-*.json` | Elevation pipe: every request and answer | 3.4 |
