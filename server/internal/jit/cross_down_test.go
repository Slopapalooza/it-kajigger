package jit

// TestCrossDown builds every downstream frame the broker receives with the server's real builders and senders, on
// the fake database (cross_pg_test.go), and writes them to docs/jit-samples/generated/down. The broker's acceptance
// test (agent/crates/jit-broker/src/cross.rs) verifies and parses each one.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/jit/wire"
)

const crossBrokerCols = `device_id int8, public_key bytea, key_id text, state text, highest_seq int8, pending_public_key bytea,
	pending_key_id text, pending_highest_seq int8, boot_id text, broker_version text, os jsonb, capabilities jsonb, policy_revision_sent int8,
	policy_revision_acked int8, policy_digest text, policy_statement bytea, policy_signature bytea, policy_key_id text, policy_dirty bool,
	last_state_at timestamptz, last_state jsonb, policy_issued_at timestamptz, rejected_key_ids text[], pins jsonb, acked_settings jsonb,
	first_use_after_retire bool, capabilities_rev int8, proto int4, policy_gen int8, policy_gen_built int8`

// world answers what every run reads: the server keys, the device, its broker, the technician, and empty policy
// tables (no settings rows, guardrails, exceptions, blocklist entries, rules, or halts).
func (e *crossEnv) world() {
	f := e.pg
	seal := func(k []byte) []byte {
		s, err := e.vault.Seal(crossB64(k))
		if err != nil {
			e.t.Fatal(err)
		}
		return s
	}
	f.on(`select purpose, key_id, public_key, key_enc, state from jit_keys where state in ('active', 'retiring')`,
		"purpose text, key_id text, public_key bytea, key_enc bytea, state text",
		[]any{"policy", KeyID(crossPub(crossPolicyPriv)), []byte(crossPub(crossPolicyPriv)), seal(crossSeed(0x50)), "active"},
		[]any{"grant", KeyID(crossPub(crossGrantPriv)), []byte(crossPub(crossGrantPriv)), seal(crossSeed(0x47)), "active"})
	f.on(`from devices d join clients c on c.id = d.client_id where d.id`,
		"client_id int8, name text, hostname text, serial text, approval text, is_virtual bool, isolation_desired bool, threats int8, folders int8[]",
		[]any{crossClientID, "Contoso", "PC-4201", "", "approved", false, false, int64(0), []int64{}})
	// handleUp reads the device's current client (a device moved since its agent connected; contract section 6).
	f.on(`select client_id from devices where id`, "client_id int8", []any{crossClientID})
	f.onFn(`select device_id, public_key, key_id, state, highest_seq, pending_public_key`, func(string) crossResult {
		return crossResult{cols: crossColList(crossBrokerCols), rows: [][]any{e.brokerRow()}}
	})
	f.on(`select proto, capabilities, os from jit_brokers where device_id`, "proto int4, capabilities jsonb, os jsonb",
		[]any{int32(wire.Proto), json.RawMessage(crossCaps), json.RawMessage(crossOS)})
	f.on(`from settings where key =`, "value jsonb")
	f.on(`from settings where key = 'jit.instance_id'`, "value jsonb", []any{crossJSON(crossInstance)})
	f.on(`select body from jit_settings`, "body jsonb")
	f.on(`from jit_guardrails`, "scope_type text, scope_id int8, body jsonb")
	f.on(`from jit_exceptions`, "id int8, scope_type text, scope_id int8, restriction text, sha256 text")
	f.on(`from jit_blocklist_entries`, "id int8, revision int4, match jsonb, category text, user_message text")
	f.on(`from jit_blocked_digests`, "id int8, sha256 text")
	f.on(`from users u join roles r on r.id = u.role_id`,
		"id int8, email text, name text, role text, permissions text[], all_clients bool, clients int8[]",
		[]any{crossTechID, "avery@example.test", "Avery Tech", "Technician", []string{"jit.approve", "jit.technician", "jit.security"}, true, []int64{}})
	f.on(`from jit_technician_suspensions`, "exists bool", []any{false})
	f.on(`from jit_rules r join jit_rule_revisions v`, "id int8, body jsonb, item_hashes jsonb, pilot_until timestamptz")
	f.on(`from jit_catalog_items where enabled and (client_id is null or client_id =`,
		"id int8, kind text, title text, adapter text, allowed jsonb, auto bool, techmode_only bool, client_id int8",
		[]any{int64(3), "task", "Restart the print spooler", "print.restart_spooler", crossJSON(map[string]any{}), false, false, nil},
		[]any{int64(4), "task", "Restart a service", "service.restart", crossJSON(map[string]any{"services": []string{"Spooler", "wuauserv"}}), false, false, nil},
		[]any{int64(5), "app", "Event Viewer", "", crossJSON(map[string]any{"path": `C:\Windows\System32\eventvwr.exe`, "sha256": crossSHA}), false, true, nil})
	f.on(`select scope_type from jit_halts where resumed_at is null`, "scope_type text")
	f.on(`select exists(select 1 from jit_halts where resumed_at is null`, "exists bool", []any{false})
	f.on(`from jit_reputation where sha256 =`, "state text, reason text, malicious int4, suspicious int4, harmless int4, undetected int4, "+
		"last_analysis_at timestamptz, fetched_at timestamptz, expires_at timestamptz")
	f.on(`from jit_native_holds`, "id int8, held_at timestamptz, reason text, request_id int8, lease_uid text, image text, sha256 text, alert_key text")
	f.on(`select state, key_id from jit_brokers where device_id`, "state text, key_id text", []any{"approved", KeyID(crossPub(crossBrokerPriv))})
	f.on(`select exists(select 1 from jit_blocked_digests where sha256`, "exists bool", []any{false})
	f.on(`select seq, hash from jit_event_heads where device_id`, "seq int8, hash text", []any{int64(0), genesisHash})
	f.on(`select policy_revision_sent, key_id, policy_gen from jit_brokers where device_id`,
		"policy_revision_sent int8, key_id text, policy_gen int8", []any{crossRevision, KeyID(crossPub(crossBrokerPriv)), int64(0)})
}

// brokerRow is the device's jit_brokers row (brokerColumns): approved, registered with contract 2, the policy at
// crossRevision acknowledged, the server keys pinned.
func (e *crossEnv) brokerRow() []any {
	pins := crossJSON(map[string]any{"policy_key_id": KeyID(crossPub(crossPolicyPriv)), "grant_key_id": KeyID(crossPub(crossGrantPriv))})
	return []any{crossDeviceID, []byte(crossPub(crossBrokerPriv)), KeyID(crossPub(crossBrokerPriv)), "approved", e.highest, nil, "", int64(0),
		crossBootID, "0.1.28", json.RawMessage(crossOS), json.RawMessage(crossCaps), crossRevision, crossRevision, "", nil, nil,
		KeyID(crossPub(crossPolicyPriv)), false, nil, nil, nil, []string{}, pins, nil, false, int64(1), int32(wire.Proto), int64(0), int64(0)}
}

func crossColList(cols string) []string {
	var out []string
	for _, c := range splitTrim(cols) {
		out = append(out, crossNorm(c))
	}
	return out
}

func splitTrim(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, crossNorm(s[start:i]))
			start = i + 1
		}
	}
	return out
}

const (
	crossSID     = "S-1-5-21-1004336348-1177238915-682003330-1001"
	crossLogon   = "0x00000000000a1b2c"
	crossSHA     = "4f2c8f0d9a7b3e1c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4"
	crossDigest  = "9d1e0c7b6a5f4e3d2c1b0a99887766554433221100ffeeddccbbaa9988776655"
	crossLocal   = "1a0ca1a0-0000-4000-8000-000000000001"
	crossAttempt = "a77e3970-0000-4000-8000-000000000001"
	crossSlot    = "5107a0a0-0000-4000-8000-000000000001"
)

// The manifest digests the broker computes for the task requests (ManifestV2::task, agent/crates/jit-broker/src/
// manifest.rs), as its request reports them. cross.rs computes them again from the item and params and checks that the
// grants bind them (grant::check_binding and check_attempt).
const (
	crossTaskC4Digest    = "898b7ab38dfff98cde937d66e0e464a38849cb9b9ebfc8e705b7df3e8942fb73" // task c-4 {"service": "Spooler"}
	crossTaskC3Digest    = "c0df9cdfcaadd0a75b673268dd656b953fb9d09d0b3c55fc59eca0bc8296cae7" // task c-3 {}
	crossPaletteC3Digest = "2f9e0775444082a1b75ba41fca5b700127c444971823e494bcaa32308163093f" // techmode_launch c-3 {}
)

// crossRequest is a jit_requests row as buildRequest reads it.
type crossRequest struct {
	kind, sha, manifest, route, source string
	item                               *string
	params, evidence, native           json.RawMessage
	decisionID                         int64
}

func (e *crossEnv) request(id int64, r crossRequest) {
	result := crossJSON(map[string]any{"action": "support_approval", "child_policy": "none", "required_enforcement": "baseline"})
	var item any
	if r.item != nil {
		item = *r.item
	}
	var params, evidence, native any
	if r.params != nil {
		params = r.params
	}
	if r.evidence != nil {
		evidence = r.evidence
	}
	if r.native != nil {
		native = r.native
	}
	e.pg.on(`select state, kind, sha256, manifest_digest ... from jit_requests where id = '`+itoa(id)+`'`,
		`state text, kind text, sha256 text, manifest_digest text, requester_sid text, logon_id text, local_id text, boot_id text, route text,
		decision_id int8, version int4, item_id text, params_raw jsonb, evidence jsonb, eval_result jsonb, native jsonb, session_id int4,
		local_ids text[], needs_security bool, source text`,
		[]any{"approved", r.kind, r.sha, r.manifest, crossSID, crossLogon, crossLocalOf(id), crossBootID, r.route, r.decisionID, int32(2), item,
			params, evidence, result, native, int32(1), []string{}, false, r.source})
}

// crossLocalOf is the broker's local id of request id; crossAttemptOf the id of the attempt that redeems decision id.
func crossLocalOf(id int64) string   { return fmt.Sprintf("1a0ca1a0-0000-4000-8000-%012d", id) }
func crossAttemptOf(id int64) string { return fmt.Sprintf("a77e3970-0000-4000-8000-%012d", id) }

// attempt is the attempt that redeems dec for request requestID.
func attempt(dec *decisionRec, requestID int64, route wire.Route, digest string) *attemptBind {
	return &attemptBind{AttemptID: crossAttemptOf(dec.ID), LocalID: crossLocalOf(requestID), SlotID: *dec.SlotID, ManifestDigest: digest,
		Route: route, Original: true}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// approval is an approval of request requestID by the technician, redeemable for ten minutes.
func approval(id, requestID int64, route wire.Route) *decisionRec {
	state, until, slot, rt := "redeemable", crossNow.Add(10*time.Minute), crossSlot, string(route)
	reqID, ver, uid, minutes := requestID, 1, crossTechID, 30
	return &decisionRec{ID: id, ClientID: crossClientID, DeviceID: crossDeviceID, Kind: "request", RequestID: &reqID, RequestVersion: &ver,
		ActorType: "technician", UserID: &uid, UserName: "Avery Tech", Action: "approve", Minutes: &minutes, GrantState: "none",
		State: &state, RedeemUntil: &until, SlotID: &slot, Route: &rt}
}

// grant issues dec's grant through issueAttemptTx (build, finalCheck, record) and sends it as the server does once the
// attempt's transaction holds (sendCommittedGrant). It returns the grant frame.
func (e *crossEnv) grant(dec *decisionRec, att *attemptBind) json.RawMessage {
	e.t.Helper()
	tx, err := e.m.a.DB.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	g, signed, err := e.m.issuer.issueAttemptTx(e.ctx, tx, dec, att)
	if err != nil {
		_ = tx.Rollback(e.ctx)
		e.t.Fatalf("issue %s: %v (unanswered statements: %v)", dec.Kind, err, e.pg.misses)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	e.pg.on(`select state from jit_grants where id = '`+g.GrantID+`'`, "state text", []any{"issued"})
	e.m.sendCommittedGrant(e.ctx, dec.DeviceID, g.GrantID, signed)
	return e.one("grant")
}

func strp2(s string) *string { return &s }

// crossEvidence is the managed launch's file evidence as the server stored it from the request.
func crossEvidence(path, args string) json.RawMessage {
	return crossJSON(map[string]any{"path_final": path, "sha256": crossSHA, "size": 1048576,
		"location": map[string]any{"protected": true}, "signature": map[string]any{"state": "trusted", "subject": "CN=Contoso Ltd"},
		"scan":      map[string]any{"engine": "defender", "result": "no_detection"},
		"arguments": map[string]any{"exact": args, "display": args}, "working_dir": `C:\Program Files\Contoso`})
}

const (
	crossTechmodeID   = int64(701)
	crossTechmodeUID  = "7ec40000-0000-4000-8000-000000000701"
	crossChallenge    = "c4a11e90-0000-4000-8000-000000000001"
	crossChallengeUnl = "c4a11e90-0000-4000-8000-000000000002"
	crossLoginLease   = "1e450000-0000-4000-8000-000000000801"
	crossAppLease     = "1e450000-0000-4000-8000-000000000802"
)

// techmodeWorld answers the Technician Mode lease 701: starting (for its own grant) and active (for palette launches),
// with the three catalog items.
func (e *crossEnv) techmodeWorld() {
	f := e.pg
	f.on(`select t.lease_uid, t.state, t.items ... from jit_techmode_leases t left join jit_requests r`,
		"lease_uid text, state text, items text[], convenience bool, deadline timestamptz, request_id int8, sid text, logon text, session_id int4, local_id text, local_ids text[]",
		[]any{crossTechmodeUID, "starting", []string{"c-3", "c-4", "c-5"}, false, crossNow.Add(time.Hour), int64(520), crossSID, crossLogon,
			int32(1), crossLocalOf(520), []string{}})
	f.on(`select lease_uid, deadline, presence_lost_at from jit_techmode_leases where device_id`,
		"lease_uid text, deadline timestamptz, presence_lost_at timestamptz", []any{crossTechmodeUID, crossNow.Add(time.Hour), nil})
	f.on(`select coalesce(r.requester_sid, ''), coalesce(r.logon_id, ''), r.session_id, t.items from jit_techmode_leases t`,
		"sid text, logon text, session_id int4, items text[]", []any{crossSID, crossLogon, int32(1), []string{"c-3", "c-4", "c-5"}})
	// Started by the technician who confirms the launches.
	f.on(`select technician_id from jit_techmode_leases where id`, "technician_id int8", []any{crossTechID})
}

// challenge answers the QR sign-in challenge id for surface (logon or unlock), approved by the technician.
func (e *crossEnv) challenge(id, surface string) {
	e.pg.on(`select local_challenge_id, surface, state, boot_id, session_id, approved_by, expires_at from jit_qr_challenges`,
		"local_challenge_id text, surface text, state text, boot_id text, session_id int4, approved_by int8, expires_at timestamptz",
		[]any{"10ca1c4a-0000-4000-8000-" + id[len(id)-12:], surface, "approved", crossBootID, int32(1), crossTechID, crossNow.Add(time.Minute)})
	e.pg.on(`select state from jit_qr_challenges where id`, "state text", []any{"approved"})
}

// decision is a technician's decision of kind on the device (no request).
func decision(id int64, kind string) *decisionRec {
	uid, minutes := crossTechID, 15
	return &decisionRec{ID: id, ClientID: crossClientID, DeviceID: crossDeviceID, Kind: kind, ActorType: "technician", UserID: &uid,
		UserName: "Avery Tech", Action: "approve", Minutes: &minutes, GrantState: "none"}
}

// grants writes every grant type the issuer builds.
func (e *crossEnv) grants(out *crossFixtures) {
	t := e.t
	// launch: an endpoint request for a program (managed launch).
	e.request(501, crossRequest{kind: "app", sha: crossSHA, manifest: crossDigest, route: "managed_launch", decisionID: 601,
		evidence: crossEvidence(`C:\Program Files\Contoso\setup.exe`, "/quiet")})
	dec := approval(601, 501, wire.RouteManagedLaunch)
	out.put(t, "grant_launch.json", e.grant(dec, attempt(dec, 501, wire.RouteManagedLaunch, "")))

	// task: a catalog task with parameters, requested on the device.
	e.request(502, crossRequest{kind: "task", manifest: crossTaskC4Digest, route: "fixed_task", decisionID: 602, item: strp2("c-4"),
		params: crossJSON(map[string]any{"service": "Spooler"})})
	dec = approval(602, 502, wire.RouteFixedTask)
	out.put(t, "grant_task_catalog.json", e.grant(dec, attempt(dec, 502, wire.RouteFixedTask, "")))

	// task: a catalog task that takes no parameters.
	e.request(503, crossRequest{kind: "task", manifest: crossTaskC3Digest, route: "fixed_task", decisionID: 603, item: strp2("c-3")})
	dec = approval(603, 503, wire.RouteFixedTask)
	out.put(t, "grant_task_no_params.json", e.grant(dec, attempt(dec, 503, wire.RouteFixedTask, "")))

	// Technician Mode palette launches: a task item and a program item, confirmed by the technician.
	e.techmodeWorld()
	e.request(504, crossRequest{kind: "techmode_launch", manifest: crossPaletteC3Digest, route: "fixed_task", decisionID: 604,
		item: strp2("c-3"), source: "portal"})
	dec = approval(604, 504, wire.RouteFixedTask)
	dec.Kind, dec.TechmodeID = "techmode_launch", ptr(crossTechmodeID)
	out.put(t, "grant_task_palette.json", e.grant(dec, attempt(dec, 504, wire.RouteFixedTask, crossPaletteC3Digest)))

	e.request(505, crossRequest{kind: "techmode_launch", sha: crossSHA, manifest: crossDigest, route: "managed_launch", decisionID: 605,
		item: strp2("c-5"), evidence: crossEvidence(`C:\Windows\System32\eventvwr.exe`, "")})
	dec = approval(605, 505, wire.RouteManagedLaunch)
	dec.Kind, dec.TechmodeID = "techmode_launch", ptr(crossTechmodeID)
	out.put(t, "grant_launch_palette.json", e.grant(dec, attempt(dec, 505, wire.RouteManagedLaunch, "")))

	// Technician Mode itself.
	dec = decision(606, "techmode")
	dec.TechmodeID = ptr(crossTechmodeID)
	out.put(t, "grant_techmode.json", e.grant(dec, nil))

	// QR sign-in and unlock.
	e.challenge(crossChallenge, "logon")
	dec = decision(607, "login")
	dec.ChallengeID = strp2(crossChallenge)
	out.put(t, "grant_login.json", e.grant(dec, nil))

	e.challenge(crossChallengeUnl, "unlock")
	e.pg.on(`select lease_uid, kind, state, account, deadline, presence_lost_at, session_id, technician_id from jit_leases`,
		"lease_uid text, kind text, state text, account jsonb, deadline timestamptz, presence_lost_at timestamptz, session_id int4, technician_id int8",
		[]any{crossLoginLease, "login", "active", crossJSON(map[string]any{"sid": "S-1-5-21-1004336348-1177238915-682003330-2001", "state": "enabled"}),
			crossNow.Add(20 * time.Minute), nil, int32(1), crossTechID})
	dec = decision(608, "unlock")
	dec.ChallengeID, dec.LeaseID = strp2(crossChallengeUnl), ptr(int64(801))
	out.put(t, "grant_unlock.json", e.grant(dec, nil))

	// A renewal of the managed launch's lease.
	e.pg.on(`select l.lease_uid, l.kind, l.state ... from jit_leases l left join jit_techmode_leases t`,
		"lease_uid text, kind text, state text, route text, started timestamptz, deadline timestamptz, presence_lost_at timestamptz, request_id int8, techmode_id int8, workload text, max_deadline timestamptz",
		[]any{crossAppLease, "app", "active", "managed_launch", crossNow.Add(-10 * time.Minute), crossNow.Add(5 * time.Minute), nil, int64(501), nil, "", nil})
	e.pg.on(`select sha256, kind, requester_sid, item_id, evidence, eval_result, route, native from jit_requests where id`,
		"sha256 text, kind text, requester_sid text, item_id text, evidence jsonb, eval_result jsonb, route text, native jsonb",
		[]any{crossSHA, "app", crossSID, nil, crossEvidence(`C:\Program Files\Contoso\setup.exe`, "/quiet"),
			crossJSON(map[string]any{"action": "support_approval"}), "managed_launch", nil})
	dec = decision(609, "renewal")
	dec.LeaseID = ptr(int64(802))
	out.put(t, "grant_renewal.json", e.grant(dec, nil))

	// native_release: a Windows prompt the broker verified, approved by the technician.
	host := wire.HostFacts{Image: `C:\Windows\System32\consent.exe`, PID: 4242, CreatedAt: "2026-12-01T11:59:50Z", SessionID: 1,
		UserSID: "S-1-5-18", Integrity: "system", Verified: true}
	reason := wire.ClassLocationFromRequester
	native := wire.NativeRequest{AttemptID: crossAttemptOf(610), PromptID: "9e0b0000-0000-4000-8000-000000000610", EvidenceClass: wire.EvidenceDisplayed,
		ClassReason: &reason, Host: host, RequesterBasis: "prompt_session", Initiator: "user", SentByUser: true,
		Observation: wire.Observation{ReadAt: "2026-12-01T11:59:55Z", Reader: "uia", Kind: wire.PromptProgram, ProgramName: strp2("setup.exe"),
			Publisher: strp2("Contoso Ltd"), PublisherVerified: ptr(true), Path: strp2(`C:\Users\pat\Downloads\setup.exe`)}}
	e.request(510, crossRequest{kind: "app", manifest: crossDigest, route: "native_uac", decisionID: 610, native: crossJSON(native)})
	dec = approval(610, 510, wire.RouteNativeUAC)
	att := attempt(dec, 510, wire.RouteNativeUAC, "")
	att.Native = &wire.AttemptNative{PromptID: native.PromptID, EvidenceClass: native.EvidenceClass, Host: host}
	out.put(t, "grant_native_release.json", e.grant(dec, att))
}

func TestCrossDown(t *testing.T) {
	out := newCrossFixtures("down")
	crossRun(t, 1, func(e *crossEnv) {
		e.world()
		out.put(t, "context.json", map[string]any{"device_id": crossDeviceID, "boot_id": crossBootID, "now": crossNow.Format(time.RFC3339),
			"broker_key_id": KeyID(crossPub(crossBrokerPriv)), "policy_key_id": KeyID(crossPub(crossPolicyPriv)),
			"grant_key_id": KeyID(crossPub(crossGrantPriv)), "os_build": "10.0.26200.7840"})
		e.grants(out)
		crossTaskParams(e.t, out)
		e.reconnect(out)
		e.unsigned(out)
		e.rotation(out) // last: the grant key changes
	})
	codes, dynamic := crossDecisionReasons(t)
	out.put(t, "decision_reasons.json", map[string]any{"codes": codes, "dynamic": dynamic})
	// The server's own reason list must have every code it can send.
	for _, c := range codes {
		gap, listed := crossReasonGaps[c]
		known := slices.Contains(wire.ReasonCodes, wire.ReasonCode(c))
		switch {
		case !known && !listed:
			t.Errorf("finding: the server can send the decision reason %q, and wire.ReasonCodes does not list it", c)
		case known && listed:
			t.Errorf("%s: %q is in wire.ReasonCodes now: remove it from crossReasonGaps", gap, c)
		case !known:
			t.Logf("known gap %s: %q is not in wire.ReasonCodes (a broker's report of it reads as internal)", gap, c)
		}
	}
	out.check(t)
}

// crossParamsGaps are task grants whose operation.params is not an object, by finding (none since WS1's C1 fix,
// b9841a9). Contract (C1): a task grant's params is always an object, {} when the item takes none.
var crossParamsGaps = map[string]string{}

// crossTaskParams checks every task grant written so far against C1's params rule.
func crossTaskParams(t *testing.T, out *crossFixtures) {
	t.Helper()
	names := make([]string, 0, len(out.files))
	for n := range out.files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		var frame struct {
			Body struct {
				Signed Signed `json:"signed"`
			} `json:"body"`
		}
		if !strings.HasPrefix(name, "grant_") || json.Unmarshal(out.files[name], &frame) != nil || frame.Body.Signed.Statement == "" {
			continue
		}
		st, err := base64.StdEncoding.DecodeString(frame.Body.Signed.Statement)
		if err != nil {
			t.Fatal(err)
		}
		var g struct {
			Type      string `json:"type"`
			Operation struct {
				Params json.RawMessage `json:"params"`
			} `json:"operation"`
		}
		if err := json.Unmarshal(st, &g); err != nil {
			t.Fatal(err)
		}
		if g.Type != "task" {
			continue
		}
		object := strings.HasPrefix(strings.TrimSpace(string(g.Operation.Params)), "{")
		gap, listed := crossParamsGaps[name]
		switch {
		case !object && !listed:
			t.Errorf("%s: operation.params is %s, not an object (C1)", name, g.Operation.Params)
		case object && listed:
			t.Errorf("%s: operation.params is an object now: remove its %s entry from crossParamsGaps", name, gap)
		case !object:
			t.Logf("known gap %s: %s: operation.params is %s, not {}", gap, name, g.Operation.Params)
		}
	}
}

// crossReasonGaps are decision reasons the server can send that its own reason list lacks, by finding.
var crossReasonGaps = map[string]string{}

// reconnect runs the server's reconnect path (AgentConnected): key status, pins, halt, policy, revocations, open
// decisions, launch intents, and grant queries.
func (e *crossEnv) reconnect(out *crossFixtures) {
	f := e.pg
	f.on(`select exists(select 1 from jit_halts where resumed_at is null`, "exists bool", []any{true})
	f.on(`from jit_rules r join jit_rule_revisions v`, "id int8, body jsonb, item_hashes jsonb, pilot_until timestamptz",
		[]any{int64(31), crossJSON(map[string]any{"id": 31, "revision": 2, "name": "Contoso setup", "purpose": "Printer driver installs",
			"scope_type": "client", "scope_id": crossClientID, "kind": "app", "routes": []string{"managed_launch"},
			"match": map[string]any{"sha256": []string{crossSHA}, "arguments_exact": "/quiet"}, "requester_sids": []string{},
			"privilege_mode": "elevated_app", "action": "auto_approve", "child_policy": "none", "require_scan": true}), nil, nil},
		// Decision 87: a task rule for catalog task c-3, bound to the item's content (crossPaletteTask).
		[]any{int64(32), crossJSON(map[string]any{"id": 32, "revision": 1, "name": "Spooler restarts", "purpose": "Print queue fixes",
			"scope_type": "client", "scope_id": crossClientID, "kind": "task", "routes": []string{"fixed_task"},
			"match": map[string]any{"item_ids": []string{"c-3"}}, "requester_sids": []string{}, "privilege_mode": "task",
			"action": "auto_approve", "child_policy": "none"}),
			crossJSON(map[string]string{"c-3": itemContentHash("task", "print.restart_spooler", map[string]any{}, nil, false)}), nil})
	f.on(`from jit_keys k join jit_keys old`, "key_id text, rotate_statement bytea, rotate_signature bytea, replaces_key_id text")
	f.on(`select key_id, statement, signature from jit_grants where device_id`, "key_id text, statement bytea, signature bytea")
	f.on(`select lease_uid, coalesce(revoke_reason, ''), revoke_urgent from jit_leases`, "lease_uid text, reason text, urgent bool",
		[]any{crossAppLease, "The technician ended the access.", true})
	f.on(`select id, intent_id is not null from jit_decisions where device_id`, "id int8, intent bool",
		[]any{int64(611), false}, []any{int64(612), true})
	decisionCols := `device_id int8, client_id int8, request_id int8, state text, route text, actor_type text, user_name text, local_id text,
		user_message text, local_ids text[], approved_at timestamptz, redeem_until timestamptz, slot_id text, reason_code text, user_id int8,
		minutes int4, eval_result jsonb`
	result := crossJSON(map[string]any{"action": "support_approval", "child_policy": "none", "max_seconds": 1200})
	f.on(`r.id = d.request_id where d.id = '611'`, decisionCols, []any{crossDeviceID, crossClientID, int64(501), "redeemable",
		"managed_launch", "technician", "Avery Tech", crossLocalOf(501), "", []string{}, crossNow.Add(-time.Minute), crossNow.Add(10 * time.Minute),
		crossSlot, nil, crossTechID, int32(30), result})
	f.on(`r.id = d.request_id where d.id = '612'`, decisionCols, []any{crossDeviceID, crossClientID, int64(504), "redeemable",
		"fixed_task", "technician", "Avery Tech", crossLocalOf(504), "", []string{}, crossNow.Add(-time.Minute), crossNow.Add(10 * time.Minute),
		"5107a0a0-0000-4000-8000-000000000612", nil, crossTechID, nil, result})
	f.on(`join jit_techmode_leases t on t.id = d.techmode_id where d.id = '612'`,
		`device_id int8, intent_id text, local_id text, request_id int8, decision_id int8, slot_id text, lease_uid text, item_id text,
		params jsonb, user_id int8, user_name text, created_at timestamptz, redeem_until timestamptz`,
		[]any{crossDeviceID, "1e7e0000-0000-4000-8000-000000000612", crossLocalOf(504), int64(504), int64(612),
			"5107a0a0-0000-4000-8000-000000000612", crossTechmodeUID, "c-3", nil, crossTechID, "Avery Tech", crossNow.Add(-time.Minute),
			crossNow.Add(10 * time.Minute)})
	f.on(`update jit_grants set queried_at = now()`, "id text, device_id int8, attempt_id text, slot_id text",
		[]any{"62a47000-0000-4000-8000-000000000699", crossDeviceID, crossAttemptOf(699), "5107a0a0-0000-4000-8000-000000000699"})
	// The bundle carries every list section 6 shows, so every level is checked (crossPolicyKeys): a blocklist entry and
	// an emergency block (hard denies), the rule above (an automatic rule), the catalog (world), and a route override
	// for builds above this device's.
	f.on(`from jit_blocklist_entries`, "id int8, revision int4, match jsonb, category text, user_message text",
		[]any{int64(12), int32(3), crossJSON(map[string]any{"original_filename": []string{"mshta.exe"},
			"signer_subject_sha256": []string{strings.Repeat("c3", 32)}}), "script_host",
			"Script hosts cannot be run with administrator rights."})
	f.on(`from jit_blocked_digests`, "id int8, sha256 text", []any{int64(9), strings.Repeat("e1", 32)})
	f.on(`select body from jit_settings`, "body jsonb", []any{crossJSON(map[string]any{"route_overrides": []map[string]any{{
		"route": "native_uac", "min_build": "10.0.26200.8000", "max_build": nil, "reason": "A Windows update changed the elevation prompt."}}})})

	old := instance
	instance = e.m
	AgentConnected(crossDeviceID)
	synctest.Wait()
	instance = old
	e.paletteTask()
	f.on(`select exists(select 1 from jit_halts where resumed_at is null`, "exists bool", []any{false})
	f.on(`from jit_blocklist_entries`, "id int8, revision int4, match jsonb, category text, user_message text")
	f.on(`from jit_blocked_digests`, "id int8, sha256 text")
	f.on(`select body from jit_settings`, "body jsonb")

	names := map[string][]string{"key_status": {"key_status.json"}, "pins": {"pins.json"}, "halt": {"halt.json"},
		"policy": {"policy.json"}, "revoke": {"revoke_lease.json"}, "decision": {"decision_redeemable.json", "decision_palette.json"},
		"launch_intent": {"launch_intent.json"}, "grant_query": {"grant_query.json"}}
	var order []string
	for _, raw := range e.take() {
		var k struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(raw, &k)
		order = append(order, k.Kind)
		list := names[k.Kind]
		if len(list) == 0 {
			e.t.Fatalf("an unexpected %s frame on reconnect", k.Kind)
		}
		if k.Kind == "policy" {
			crossPolicyKeys(e.t, raw)
		}
		out.put(e.t, list[0], raw)
		names[k.Kind] = list[1:]
	}
	for kind, left := range names {
		if len(left) > 0 {
			e.t.Errorf("reconnect sent no %s frame for %v (unanswered statements: %v)", kind, left, e.pg.misses)
		}
	}
	// What takes access away goes first, then the policy, the grant queries, and the approvals (review W1T3-N5).
	at := func(kind string) int { return slices.Index(order, kind) }
	if r := at("revoke"); r < 0 || r > at("policy") || at("policy") > at("grant_query") || at("grant_query") > at("decision") {
		e.t.Errorf("reconnect order %v: want the revoke, then the policy, the grant query, and the approvals", order)
	}
}

// paletteTask is decision 87 (D29, delegation item 105) on the server: the bundle carries the published task rule r-32
// for catalog task c-3, yet a palette launch of c-3 (kind techmode_launch) matches no rule. The same item asked for as
// a task matches it, so the rule is live. The broker's side is cross.rs (`palette_task`), on the same bundle.
func (e *crossEnv) paletteTask() {
	t := e.t
	d, err := e.m.loadDevice(e.ctx, crossDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.m.loadBroker(e.ctx, crossDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := e.m.loadConfig(e.ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	p := buildPolicyV2(d, b, cfg)
	if !slices.ContainsFunc(p.AutoRules, func(r wire.AutoRule) bool {
		return r.ID == "r-32" && r.Kind == "task" && slices.Contains(r.Match.ItemID, "c-3")
	}) {
		t.Fatalf("decision 87: the bundle carries no task rule for c-3: %+v", p.AutoRules)
	}
	ask := func(kind string) EvalResult {
		return evaluate(d, b, cfg, evalRequest{Kind: kind, RequesterSID: crossSID, ItemID: "c-3", Route: wire.RouteFixedTask,
			CollectedAt: time.Now()}, time.Now())
	}
	if res := ask("task"); res.Action != "auto_approve" || res.RuleID != 32 {
		t.Errorf("decision 87 (server): a task request for c-3 is %s by rule %d, not auto_approve by r-32: the control fails", res.Action,
			res.RuleID)
	}
	res := ask("techmode_launch")
	if res.RuleID != 0 || len(res.Rules) > 0 || res.Action == "auto_approve" || res.Action == "user_confirm" {
		t.Errorf("decision 87 (server): a palette launch of c-3 matched rules %v (%s)", res.Rules, res.Action)
	}
}

// crossPolicyKeys checks the bundle buildPolicyV2 built against section 6's sample (docs/jit-samples/policy.json),
// as decision 83 (delegation item 102) requires: every key the sample shows is there at every level, null only where
// item 102 accepts it (crossNullable), every list of objects the sample fills is filled here too so its entries are
// checked, and every hard deny's match names a list that is not empty. A catalog item's `allowed`
// is its adapter's own shape, so only its presence is checked. Keys the sample lacks are not checked.
func crossPolicyKeys(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var frame struct {
		Body struct {
			Signed Signed `json:"signed"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil {
		t.Fatal(err)
	}
	st, err := base64.StdEncoding.DecodeString(frame.Body.Signed.Statement)
	if err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile(filepath.Join(crossDir, "..", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if json.Unmarshal(sample, &want) != nil || json.Unmarshal(st, &got) != nil {
		t.Fatal("the policy sample or the built bundle is not JSON")
	}
	var bad []string
	var walk func(path string, w, g any)
	walk = func(path string, w, g any) {
		if g == nil && !crossNullable(path) {
			bad = append(bad, path+": null, which item 102 does not accept for this field")
			return
		}
		switch wv := w.(type) {
		case map[string]any:
			gv, ok := g.(map[string]any)
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: %v where the sample has an object", path, g))
				return
			}
			if strings.HasPrefix(path, ".catalog[") && strings.HasSuffix(path, ".allowed") {
				return
			}
			for k, sub := range wv {
				gsub, ok := gv[k]
				if !ok {
					bad = append(bad, path+"."+k+": missing")
					continue
				}
				walk(path+"."+k, sub, gsub)
			}
		case []any:
			if len(wv) == 0 {
				return
			}
			if _, objects := wv[0].(map[string]any); !objects {
				return
			}
			gl, _ := g.([]any)
			if len(gl) == 0 {
				bad = append(bad, path+": empty, so its entries go unchecked (the cross fixture must carry one)")
			}
			for i, x := range gl {
				walk(fmt.Sprintf("%s[%d]", path, i), wv[0], x)
			}
		}
	}
	walk("", want, got)
	denies, _ := got.(map[string]any)["hard_denies"].([]any)
	for i, h := range denies {
		match, _ := h.(map[string]any)["match"].(map[string]any)
		named := false
		for _, v := range match {
			if l, ok := v.([]any); ok && len(l) > 0 {
				named = true
			}
		}
		if !named {
			bad = append(bad, fmt.Sprintf(".hard_denies[%d].match: names no list (every list empty)", i))
		}
	}
	slices.Sort(bad)
	if len(bad) > 0 {
		t.Errorf("the bundle from buildPolicyV2 does not carry what section 6 shows:\n%s", strings.Join(bad, "\n"))
	}
}

// crossNullable is decision 83's list (delegation item 102, WS3's 9331585): the only fields of the policy bundle the
// broker takes as null. They are the bundle's client_id; a route override's min_build, max_build and reason; a rule's
// working_dir, until, start_by, finish_by and max_launches; any field of a match (arguments_exact and path, and the
// match lists, which read as empty); and a catalog item's adapter and route. A null anywhere else makes the bundle
// malformed. path is crossPolicyKeys' form, such as ".auto_rules[0].match.path".
func crossNullable(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "."), ".")
	head, _, _ := strings.Cut(parts[0], "[")
	last := parts[len(parts)-1]
	switch {
	case path == ".client_id":
		return true
	case len(parts) == 3 && parts[1] == "match":
		return head == "hard_denies" || head == "auto_rules"
	case len(parts) != 2:
		return false
	case head == "route_overrides":
		return slices.Contains([]string{"min_build", "max_build", "reason"}, last)
	case head == "auto_rules":
		return slices.Contains([]string{"working_dir", "until", "start_by", "finish_by", "max_launches"}, last)
	case head == "catalog":
		return slices.Contains([]string{"adapter", "route"}, last)
	}
	return false
}

// TestCrossNullable pins crossNullable to item 102's list, so the null check in crossPolicyKeys can fail.
func TestCrossNullable(t *testing.T) {
	for _, p := range []string{".client_id", ".route_overrides[0].min_build", ".route_overrides[0].max_build",
		".route_overrides[0].reason", ".auto_rules[0].working_dir", ".auto_rules[0].until", ".auto_rules[0].start_by",
		".auto_rules[0].finish_by", ".auto_rules[0].max_launches", ".auto_rules[0].match.arguments_exact",
		".auto_rules[0].match.path", ".auto_rules[0].match.sha256", ".hard_denies[0].match.arguments_exact",
		".hard_denies[0].match.path", ".hard_denies[0].match.original_filename", ".catalog[0].adapter", ".catalog[0].route"} {
		if !crossNullable(p) {
			t.Errorf("%s may be null (item 102), but crossNullable says no", p)
		}
	}
	for _, p := range []string{".revision", ".device_id", ".aud", ".halt", ".settings.techmode", ".settings.warn_before_s",
		".settings.presence_loss_close_s.login", ".guardrails.require_scan", ".offline.max_lease_s", ".route_overrides[0].route",
		".hard_denies[0].id", ".hard_denies[0].category", ".hard_denies[0].user_message", ".auto_rules[0].routes",
		".auto_rules[0].max_s", ".auto_rules[0].user_confirm", ".auto_rules[0].child_policy", ".catalog[0].techmode_only",
		".catalog[0].allowed", ".catalog[0].item_id", ".branding.company_name", ".settings.match"} {
		if crossNullable(p) {
			t.Errorf("%s may not be null (item 102), but crossNullable says yes", p)
		}
	}
}

// unsigned writes the remaining unsigned frames through their senders.
func (e *crossEnv) unsigned(out *crossFixtures) {
	f, t := e.pg, e.t
	// A decision that ended with a reason code (sendDecision of a revoked approval).
	f.on(`r.id = d.request_id where d.id = '613'`, `device_id int8, client_id int8, request_id int8, state text, route text, actor_type text,
		user_name text, local_id text, user_message text, local_ids text[], approved_at timestamptz, redeem_until timestamptz, slot_id text,
		reason_code text, user_id int8, minutes int4, eval_result jsonb`,
		[]any{crossDeviceID, crossClientID, int64(503), "revoked", "fixed_task", "technician", "Avery Tech", crossLocalOf(503),
			"The approval was withdrawn.", []string{}, crossNow.Add(-5 * time.Minute), crossNow.Add(5 * time.Minute),
			"5107a0a0-0000-4000-8000-000000000613", "policy_denied", crossTechID, nil, crossJSON(map[string]any{"action": "support_approval"})})
	e.m.sendDecision(e.ctx, 613)
	out.put(t, "decision_revoked.json", e.one("decision"))

	f.on(`select id::text from jit_grants where device_id`, "id text", []any{"62a47000-0000-4000-8000-000000000698"})
	e.m.resendGrantRevocations(e.ctx, crossDeviceID)
	out.put(t, "revoke_grant.json", e.one("revoke"))

	f.on(`select device_id, local_id, local_ids, state, user_message, reason_code, cooldown_until, expires_at from jit_requests`,
		"device_id int8, local_id text, local_ids text[], state text, user_message text, reason_code text, cooldown_until timestamptz, expires_at timestamptz",
		[]any{crossDeviceID, crossLocalOf(506), []string{}, "denied", "Your IT provider denied this request.", "policy_denied",
			crossNow.Add(5 * time.Minute), crossNow.Add(30 * time.Minute)})
	e.m.sendRequestState(e.ctx, 506)
	out.put(t, "request_state.json", e.one("request_state"))

	e.m.sendAttemptState(crossDeviceID, crossAttemptOf(601), crossLocalOf(501), wire.AttemptEndExpired, "approval_expired",
		"The approval was not used in time.")
	out.put(t, "attempt_state.json", e.one("attempt_state"))

	challenge := crossChallenge
	e.m.sendChallengeState(crossDeviceID, "10ca1c4a-0000-4000-8000-000000000001", &challenge, "approved", "")
	out.put(t, "login_challenge_state.json", e.one("login_challenge_state"))

	// ack: an envelope the server already has (seq at or below highest_seq) is answered with the highest seq.
	e.highest = 3
	st, _ := json.Marshal(envelope{V: 1, Seq: 2, Kind: "state", At: crossNow.Format(time.RFC3339), BootID: crossBootID, Body: json.RawMessage(`{}`)})
	frame, _ := json.Marshal(map[string]any{"payload": Sign(domainUp, st, crossBrokerPriv)})
	if err := e.m.handleUp(e.ctx, crossDeviceID, crossClientID, frame); err != nil {
		t.Fatal(err)
	}
	e.highest = 0
	out.put(t, "ack.json", e.one("ack"))
}

// rotation rotates the grant key through the server's handler (rotateKey), which signs the statement with the old key
// and sends it to the devices that pinned it (sendRotations).
func (e *crossEnv) rotation(out *crossFixtures) {
	f := e.pg
	sealed, err := e.vault.Seal(crossB64(crossSeed(0x47)))
	if err != nil {
		e.t.Fatal(err)
	}
	f.on(`select count(*) from jit_keys where purpose = 'grant' and state = 'retiring'`, "count int8", []any{int64(0)})
	f.on(`select key_id, public_key, key_enc from jit_keys where purpose = 'grant' and state = 'active' for update`,
		"key_id text, public_key bytea, key_enc bytea", []any{KeyID(crossPub(crossGrantPriv)), []byte(crossPub(crossGrantPriv)), sealed})
	var rot []any
	f.onFn(`insert into jit_keys(purpose, key_id, public_key, key_enc, replaces_key_id, rotate_statement, rotate_signature)`,
		func(sql string) crossResult {
			l := crossLiterals(sql) // purpose, key_id, public_key, key_enc, replaces_key_id, rotate_statement, rotate_signature
			st, err1 := hex.DecodeString(strings.TrimPrefix(l[5], `\x`))
			sig, err2 := hex.DecodeString(strings.TrimPrefix(l[6], `\x`))
			if len(l) != 7 || err1 != nil || err2 != nil {
				return crossResult{err: "cross: the rotation insert has unexpected values"}
			}
			rot = []any{l[1], st, sig, l[4]}
			return crossResult{tag: "INSERT 0 1"}
		})
	f.on(`select device_id from jit_brokers where state = 'approved' and pins->>`, "device_id int8", []any{crossDeviceID})
	f.onFn(`from jit_keys k join jit_keys old`, func(string) crossResult {
		return crossResult{cols: []string{"key_id text", "rotate_statement bytea", "rotate_signature bytea", "replaces_key_id text"},
			rows: [][]any{rot}}
	})
	u := &auth.User{ID: crossTechID, Name: "Avery Tech", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true,
		SecondFactor: "totp"}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/jit/keys/rotate", strings.NewReader(`{"purpose":"grant"}`))
	r = r.WithContext(auth.WithUser(e.ctx, u))
	w := httptest.NewRecorder()
	if err := e.m.rotateKey(w, r); err != nil {
		e.t.Fatalf("rotate: %v (unanswered statements: %v)", err, e.pg.misses)
	}
	out.put(e.t, "rotate.json", e.one("rotate"))
}
