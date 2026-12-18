package jit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Requests from the broker (section 4.3 "request", section 7).

type requester struct {
	SID       string `json:"sid"`
	Name      string `json:"name"`
	LogonID   string `json:"logon_id"`
	SessionID *int   `json:"session_id"`
}

// requestBody is the contract 2 request (docs/jit-admin.md section 4.3). A broker below proto 2 is refused before
// its body is read further.
type requestBody struct {
	LocalID         string          `json:"local_id"`
	Requester       requester       `json:"requester"`
	Kind            string          `json:"kind"`
	Route           string          `json:"route"`
	ManifestVersion int             `json:"manifest_version"`
	Evidence        *Evidence       `json:"evidence"`
	ManifestDigest  string          `json:"manifest_digest"`
	Reason          string          `json:"reason"`
	Ticket          *string         `json:"ticket"`
	ItemID          *string         `json:"item_id"`
	Params          json.RawMessage `json:"params"`
	LocalDecision   *struct {
		Action       string          `json:"action"`
		RuleID       json.RawMessage `json:"rule_id"`
		RuleRevision int             `json:"rule_revision"`
	} `json:"local_decision"`
	Attempts       int             `json:"attempts"`
	Source         string          `json:"source"` // optional: where on the endpoint the request started
	Native         json.RawMessage `json:"native"`
	HandoffAttempt *string         `json:"handoff_attempt"`
}

// requestSources are the sources a device may report. "portal" is not one: only the server sets it, for launches a
// technician chose in the portal (the issuer then trusts the item binding), so a device claiming it gets the default.
var requestSources = []string{"context_menu", "session_ui", "techmode_palette", "catalog", "credential_provider"}

// requestSource is the broker's source when it sends a known one, otherwise what the kind implies (an app request
// can come from the context menu or the session UI, so it stays unknown).
func requestSource(sent, kind string) string {
	if slices.Contains(requestSources, sent) {
		return sent
	}
	return map[string]string{"techmode_launch": "techmode_palette", "task": "catalog"}[kind]
}

var (
	localIDRe = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,64}$`)
	logonIDRe = regexp.MustCompile(`^0x[0-9a-fA-F]{16}$`)
)

// pendingStates are the states a request can still be decided in.
var pendingStates = []string{"captured", "evaluating", "awaiting_approval", "awaiting_confirmation"}

func isPending(state string) bool { return slices.Contains(pendingStates, state) }

// isTerminal: the request can no longer change. An approved request follows its decision instead.
func isTerminal(state string) bool {
	return slices.Contains([]string{"denied", "canceled", "expired", "superseded"}, state)
}

// requestRoutes are the routes each request kind may name: an app request is a managed launch or a native prompt, a
// task runs as the broker's task, and a Technician Mode launch is a managed launch or a task (its item decides).
var requestRoutes = map[string][]wire.Route{
	"app":             {wire.RouteManagedLaunch, wire.RouteNativeUAC},
	"task":            {wire.RouteFixedTask},
	"techmode_launch": {wire.RouteManagedLaunch, wire.RouteFixedTask},
}

// reasonCode is a reason code from the broker as the server stores it: a known code, or "internal".
func reasonCode(s string) string {
	if s == "" {
		return ""
	}
	if slices.Contains(wire.ReasonCodes, wire.ReasonCode(s)) {
		return s
	}
	return "internal"
}

// fingerprint is the dedupe identity of D24: client, device, requester SID, logon ID, kind, route, manifest digest.
func fingerprint(clientID, deviceID int64, sid, logonID, kind, route, manifest string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("itkj-jit-fp-v2\n%d\n%d\n%s\n%s\n%s\n%s\n%s", clientID, deviceID, sid, strings.ToLower(logonID),
		kind, route, manifest)))
	return hex.EncodeToString(sum[:])
}

// refuseUpdateRequired answers a request from a broker below proto 2 (D31): nothing is recorded or granted. kind is
// the event recorded for it (request.refused, techmode.request_refused).
func (m *module) refuseUpdateRequired(ctx context.Context, u *upCtx, localID, kind string) {
	m.event(ctx, u.DeviceID, u.ClientID, 0, kind, brokerActor, map[string]any{"local_id": clip(localID, 64),
		"reason_code": "update_required"})
	if localIDRe.MatchString(localID) {
		m.send(u.DeviceID, "request_state", map[string]any{"local_id": localID, "request_id": nil, "state": "canceled",
			"user_message": userText("update_required"), "reason_code": "update_required", "cooldown_until": nil, "expires_at": nil})
	}
}

func (m *module) onRequest(ctx context.Context, u *upCtx) error {
	var body requestBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		// A body that does not parse at all is still acknowledged: resending the same envelope cannot help.
		m.event(ctx, u.DeviceID, u.ClientID, 0, "request.malformed", brokerActor, map[string]any{"why": "body"})
		return nil
	}
	reject := func(why string) error {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "request.malformed", brokerActor, map[string]any{"local_id": clip(body.LocalID, 64), "why": why})
		if localIDRe.MatchString(body.LocalID) {
			m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "canceled",
				"user_message": "The request could not be read.", "reason_code": "bad_request", "cooldown_until": nil, "expires_at": nil})
		}
		return nil // acknowledged: resending the same envelope cannot help
	}
	if !localIDRe.MatchString(body.LocalID) {
		return reject("local_id")
	}
	// D31: no dual protocol. A broker that did not register with proto 2 gets update_required and nothing else.
	bv, err := loadBrokerV2(ctx, m.a.DB, u.DeviceID)
	if err != nil {
		return err
	}
	if bv.needsUpdate() {
		m.refuseUpdateRequired(ctx, u, body.LocalID, "request.refused")
		return nil
	}
	if body.ManifestVersion != 2 {
		return reject("manifest_version")
	}
	routes, ok := requestRoutes[body.Kind]
	if !ok {
		return reject("kind")
	}
	route := wire.Route(body.Route)
	if !slices.Contains(routes, route) {
		return reject("route")
	}
	if !sidRe.MatchString(body.Requester.SID) || !logonIDRe.MatchString(body.Requester.LogonID) || body.Requester.SessionID == nil ||
		*body.Requester.SessionID < 0 {
		return reject("requester")
	}
	// Digests and the requester are echoed in grants exactly as sent: validated, never rewritten.
	if !isSHA256(body.ManifestDigest) {
		return reject("manifest_digest")
	}
	itemID := ""
	if body.ItemID != nil {
		itemID = *body.ItemID
		if !itemRe.MatchString(itemID) {
			return reject("item_id")
		}
	}
	var native *wire.NativeRequest
	if route == wire.RouteNativeUAC {
		// A native prompt carries what the observer read and what the broker verified about the prompt's host, and file
		// evidence whenever the broker opened the file the prompt named (contract 719e30e), whatever the class.
		if len(body.Native) == 0 || string(body.Native) == "null" {
			return reject("native")
		}
		native = &wire.NativeRequest{}
		if err := json.Unmarshal(body.Native, native); err != nil {
			return reject("native")
		}
		switch {
		case !isUUID(native.AttemptID):
			return reject("native.attempt_id")
		case !promptIDRe.MatchString(native.PromptID):
			return reject("native.prompt_id")
		case nativeClassValid(native) != "": // displayed or unidentified, with a class_reason (native_class.go)
			return reject(nativeClassValid(native))
		case native.Observation.Kind == "":
			return reject("native.observation")
		case native.RequesterBasis != nativeRequesterBasis: // fixed values (section 11.1), stored and shown as sent: review L2
			return reject("native.requester_basis")
		case native.Initiator != nativeInitiator:
			return reject("native.initiator")
		case itemID != "", len(body.Params) > 0 && string(body.Params) != "null":
			return reject("native")
		}
		if why := observationValid(&native.Observation); why != "" {
			return reject(why)
		}
		sanitizeNative(native)
	} else if len(body.Native) > 0 && string(body.Native) != "null" {
		return reject("native")
	}
	if body.Evidence != nil {
		if why := body.Evidence.exactValid(native != nil); why != "" {
			return reject(why)
		}
		body.Evidence.sanitize()
	}
	// The class and class reason held to what the server can see (nativeClassChecked): a prompt whose details were not
	// read is unidentified, and location_from_requester keeps the reason of the first step that fails, before joining,
	// evaluation, and storage read them.
	classWhy := ""
	if native != nil {
		classWhy = nativeClassChecked(native, body.Evidence)
	}
	switch {
	case route == wire.RouteManagedLaunch && body.Kind == "app" && (body.Evidence == nil || body.Evidence.SHA256 == ""):
		return reject("evidence")
	case body.Kind == "task" && itemID == "":
		return reject("item_id")
	case body.Kind == "techmode_launch" && itemID == "" && (body.Evidence == nil || body.Evidence.SHA256 == ""):
		return reject("item_id")
	}
	var params []byte
	if len(body.Params) > 0 && string(body.Params) != "null" {
		// A task's params are an object (C1); anything else could never match the manifest the grant binds.
		if len(body.Params) > 16<<10 || !json.Valid(body.Params) || (route == wire.RouteFixedTask && !isJSONObject(body.Params)) {
			return reject("params")
		}
		params = body.Params
	}
	handoff := ""
	if body.HandoffAttempt != nil {
		if !isUUID(*body.HandoffAttempt) || route != wire.RouteManagedLaunch {
			return reject("handoff_attempt")
		}
		handoff = *body.HandoffAttempt
	}
	body.Requester.Name = clip(body.Requester.Name, 200)
	ticketRef := clip(derefS(body.Ticket), 40)
	body.Reason = clip(body.Reason, 2000)

	// The same broker request again: answer with its state.
	var existing int64
	err = m.a.DB.QueryRow(ctx, `select id from jit_requests where device_id = $1 and (local_id = $2 or $2 = any(local_ids))`,
		u.DeviceID, body.LocalID).Scan(&existing)
	if err == nil {
		m.sendRequestState(ctx, existing)
		m.sendRequestDecision(ctx, existing)
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if native != nil {
		// What the broker verified about the prompt's host must hold: the prompt runs in the requester's session and
		// its host is the expected consumer (D27). The broker sends only verified prompts; anything else is refused.
		if !native.Host.Verified || int(native.Host.SessionID) != *body.Requester.SessionID {
			m.event(ctx, u.DeviceID, u.ClientID, 0, "request.refused", brokerActor, map[string]any{"local_id": body.LocalID,
				"route": route, "reason_code": "consumer_unverified"})
			m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "denied",
				"user_message": userText("consumer_unverified"), "reason_code": "consumer_unverified", "cooldown_until": nil, "expires_at": nil})
			return nil
		}
	}
	// The device's policy turns admin access off (contract 4.1): the request ends as the waiting ones do. A request the
	// broker already approved locally from its signed policy may be running: it is recorded (so its lease is linked to
	// it) and taken back below, like a local approval the server no longer allows.
	localApproval := body.LocalDecision != nil && (body.LocalDecision.Action == "approve" || body.LocalDecision.Action == "auto_approve")
	if localApproval && native != nil {
		// Decision 1 of contract 2: there is no local native release. The approval is ignored and the request is
		// decided here like any other; nothing ran on its word.
		m.event(ctx, u.DeviceID, u.ClientID, 0, "request.local_decision_ignored", brokerActor, map[string]any{"local_id": body.LocalID,
			"route": route})
		body.LocalDecision, localApproval = nil, false
	}
	off := adminAccessOff(ctx, u.DeviceID)
	if off && !localApproval {
		m.refuseRequestOff(ctx, u, body.LocalID, body.Kind)
		return nil
	}

	d, err := m.loadDevice(ctx, u.DeviceID)
	if err != nil {
		return err
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		if localApproval && ctx.Err() == nil {
			// Fail safe (N5, failsafe.go): the server cannot check an approval the device made by itself, so it takes it
			// back. The request is not recorded; the device reports the revocation.
			m.send(d.ID, "revoke", map[string]any{"scope": "request", "id": body.LocalID,
				"reason": "the server cannot check this approval now", "urgent": true})
		}
		return err
	}
	fp := fingerprint(d.ClientID, d.ID, body.Requester.SID, body.Requester.LogonID, body.Kind, string(route), body.ManifestDigest)

	// A native prompt joins or attaches only to a request with the same evidence class, and one the route's own rules
	// refuse (a COM prompt, or a class the tenant settings deny) never joins or attaches at all: it is decided below,
	// where those rules deny it. Otherwise such a prompt would ride an approval given for a program that was read.
	evidenceClass := ""
	joinable := true
	var nls lifeSettings
	held := false // a mismatch holds the device's native route (native_hold.go)
	if native != nil {
		evidenceClass = string(native.EvidenceClass)
		nls = m.loadLifeSettings(ctx, d.ClientID)
		held = m.nativeHeld(ctx, d.ID)
		joinable = !held && nativeGuard(EvalResult{Action: "support_approval"}, native, nls).Action != "deny"
	}
	// A native prompt also shares its class reason and its verified publisher with what it joins or attaches to, so
	// it never rides on an approval given without an acknowledgment it needs.
	joinKey := nativeJoinKey(native)

	// An equivalent pending request: one more attempt on it. The expiry does not move and nobody is notified again.
	var joined int64
	if joinable {
		err = m.a.DB.QueryRow(ctx, `update jit_requests set attempts = attempts + 1, last_seen_at = now(),
				local_ids = (array_append(local_ids, $2::text))[greatest(1, cardinality(local_ids) - 18):], updated_at = now()
			where id = (select id from jit_requests where fingerprint = $1 and state = any($3) and expires_at > now()
				and coalesce(evidence_class, '') = $4 and ($5 = '' or `+nativeJoinKeySQL("native")+` = $5) order by id desc limit 1)
			returning id`, fp, body.LocalID, pendingStates, evidenceClass, joinKey).Scan(&joined)
		if err == nil {
			m.sendRequestState(ctx, joined)
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	// An approval of the same thing that can still be redeemed: the request attaches to it (D23, gap 7), with no new
	// queue item and no notification. The broker learns the decision for the new local id and redeems it with an
	// attempt of its own, which the attempt checks bind to this request's manifest and requester. A local approval
	// is a record of what already ran and never attaches.
	if body.LocalDecision == nil && !off && joinable {
		var decisionID int64
		err = m.a.DB.QueryRow(ctx, `update jit_requests set attempts = attempts + 1, last_seen_at = now(),
				local_ids = (array_append(local_ids, $2::text))[greatest(1, cardinality(local_ids) - 18):], updated_at = now()
			where id = (select r.id from jit_requests r join jit_decisions d on d.id = r.decision_id
				where r.fingerprint = $1 and r.state = 'approved' and d.state in ('redeemable', 'reserved') and d.redeem_until > now()
				and coalesce(r.evidence_class, '') = $3 and ($4 = '' or `+nativeJoinKeySQL("r.native")+` = $4) order by r.id desc limit 1)
			returning id, decision_id`, fp, body.LocalID, evidenceClass, joinKey).Scan(&joined, &decisionID)
		if err == nil {
			m.event(ctx, d.ID, d.ClientID, joined, "request.attached", brokerActor, map[string]any{"local_id": body.LocalID,
				"decision_id": decisionID, "route": route})
			m.sendRequestState(ctx, joined)
			m.sendDecision(ctx, decisionID)
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}

	// A manual denial of the same thing is still cooling down.
	var cooldown time.Time
	err = m.a.DB.QueryRow(ctx, `select cooldown_until from jit_requests where fingerprint = $1 and state = 'denied' and cooldown_until > now()
		order by id desc limit 1`, fp).Scan(&cooldown)
	if err == nil {
		m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "denied",
			"user_message": "This request was declined recently. Please wait before asking again, or contact your IT support team.",
			"reason_code":  "cooldown", "cooldown_until": cooldown.UTC(), "expires_at": nil})
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	// Rate limits per requester and per device (design 10.4).
	var perUser, perDevice int
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where requester_sid = $2), count(*) from jit_requests
		where device_id = $1 and created_at > now() - interval '1 hour' and kind <> 'techmode'`, d.ID, body.Requester.SID).Scan(&perUser, &perDevice); err != nil {
		return err
	}
	if perUser >= cfg.Settings.RequestRatePerHour || perDevice >= 3*cfg.Settings.RequestRatePerHour {
		m.mu.Lock()
		logIt := time.Since(m.rateLogged[d.ID]) > 10*time.Minute
		if logIt {
			m.rateLogged[d.ID] = time.Now()
		}
		m.mu.Unlock()
		if logIt {
			m.event(ctx, d.ID, d.ClientID, 0, "request.rate_limited", brokerActor, map[string]any{"requester_sid": body.Requester.SID,
				"per_user": perUser, "per_device": perDevice})
		}
		m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "denied",
			"user_message": "Too many requests in the last hour. Please contact your IT support team.", "reason_code": "rate_limited",
			"cooldown_until": nil, "expires_at": nil})
		return nil
	}

	req := evalRequest{Kind: body.Kind, Evidence: body.Evidence, RequesterSID: body.Requester.SID, ItemID: itemID, Route: route, Native: native}
	display := ""
	if body.Evidence != nil {
		req.SHA256 = body.Evidence.SHA256
		if t, err := time.Parse(time.RFC3339, body.Evidence.CollectedAt); err == nil {
			req.CollectedAt = t
		}
		display = body.Evidence.displayName()
		// Section 10: wait at most 5 seconds; a later answer updates this request's evidence when it arrives. A request
		// policy already denies is not looked up (it would only spend the quota).
		if req.SHA256 != "" && !u.Pending && !off && evaluate(d, u.Broker, cfg, req, time.Now()).Action != "deny" {
			rep := m.reputationForRequest(ctx, req.SHA256, d.ClientID, d.ID)
			body.Evidence.Reputation = &rep
			req.Reputation = &rep
		}
	}
	if native != nil {
		display = nativeDisplay(native)
	}
	if display == "" && itemID != "" {
		for _, c := range cfg.Catalog {
			if c.ItemID == itemID {
				display = c.Title
			}
		}
	}
	if display == "" {
		display = itemID
	}
	res := evaluate(d, u.Broker, cfg, req, time.Now())
	if native != nil {
		if classWhy != "" {
			res.Trace = append([]TraceStep{{Step: "guardrail", Subject: "class_reason", Result: "downgraded", Detail: classWhy}}, res.Trace...)
		}
		res = nativeGuard(res, native, nls)
		if argsHidden(native.Observation.Arguments) && !slices.Contains(res.Flags, "arguments_redacted") {
			// D21: the prompt's command line is cut or redacted for an approver without jit.security, so only jit.security
			// approves it (needs_security below), as for a file's arguments.
			res.Flags = append(res.Flags, "arguments_redacted")
		}
	}
	if res.Action != "deny" {
		// D26: work on a route the device does not report certified is refused, whatever the rules say.
		_, certified := bv.certified(route)
		why := "the device does not report this route certified"
		if certified && route == wire.RouteNativeUAC && !rmmPolicyNative(ctx, d.ID) {
			certified, why = false, "the device's RMM policy does not turn the native route on (jit.native_uac)"
		}
		if !certified {
			res = EvalResult{Action: "deny", ReasonCode: "unsupported_route", ChildPolicy: "none", RequiredEnforcement: "baseline",
				UserMessage: userText("unsupported_route"), Flags: res.Flags,
				Trace: append(res.Trace, TraceStep{Step: "route", Subject: string(route), Result: "deny", Detail: why})}
		}
	}
	if held {
		// Section 11.5: after a mismatch every native request from the device is denied until the hold is cleared.
		res = EvalResult{Action: "deny", ReasonCode: "native_route_held", ChildPolicy: "none", RequiredEnforcement: "baseline",
			UserMessage: userText("native_route_held"), Flags: res.Flags, EvidenceClass: res.EvidenceClass, Route: res.Route,
			Trace: append(res.Trace, TraceStep{Step: "native", Subject: "native_hold", Result: "deny",
				Detail: "the device's native route is on hold after a mismatch until a technician with jit.security clears it"})}
	}
	if u.Pending {
		// A pending key's request: identity already failed in evaluation (the registered key is not this one).
		res = EvalResult{Action: "deny", ReasonCode: "authentication_required", ChildPolicy: "none", RequiredEnforcement: "baseline",
			UserMessage: "This device's admin access module needs to be confirmed by your IT support team.",
			Trace: []TraceStep{{Step: "identity", Subject: "broker_key", Result: "deny", Detail: "signed with a changed key that is not accepted yet"},
				{Step: "result", Subject: "deny", Result: "deny", Detail: "authentication_required"}}}
	}
	flags := requestFlags(body.Evidence, res, req.CollectedAt, cfg.Settings.EvidenceMaxAgeS)
	if body.LocalDecision != nil {
		flags = append(flags, "local_decision")
	}
	if body.Kind == "techmode_launch" {
		flags = append(flags, "techmode")
	}
	var nativeRaw []byte
	if native != nil {
		flags = append(flags, "native", string(native.EvidenceClass))
		nativeRaw, _ = json.Marshal(native)
	}
	if handoff != "" {
		flags = append(flags, "handoff")
	}
	state := map[string]string{"deny": "denied", "support_approval": "awaiting_approval", "security_review": "awaiting_approval",
		"user_confirm": "awaiting_confirmation", "auto_approve": "evaluating"}[res.Action]
	if body.Kind == "techmode_launch" && state == "awaiting_approval" {
		if tm := m.convenienceLease(ctx, d.ID, itemID); tm != 0 && body.LocalDecision != nil {
			state = "approved" // the broker ran a convenience item of an active lease itself
			flags = append(flags, "convenience")
		}
	}
	var localDecision []byte
	localState := "" // the local decision's record: spent (it ran) or revoked (taken back)
	if ld := body.LocalDecision; ld != nil && !u.Pending {
		localDecision, _ = json.Marshal(ld)
		switch ld.Action {
		case "deny":
			// The device refused it from its signed policy: a denial, recorded as one; nothing to take back.
			state = "denied"
			if res.Action != "deny" {
				res.ReasonCode, res.UserMessage = "policy_denied", "Refused by this device's admin access policy."
			}
		case "approve", "auto_approve":
			// Judge the device's approval as of when it made it (the envelope's time), not when it arrived: an offline
			// or delayed report must not be revoked for transport delay. Take it back only when it is genuinely no
			// longer allowed, and record that as a revoked decision.
			at := localDecisionTime(u.Env.At)
			atRes := evaluate(d, u.Broker, cfg, req, at)
			ok := atRes.Action == "auto_approve" || atRes.Action == "user_confirm" || slices.Contains(flags, "convenience")
			if !ok && atRes.Action != "deny" {
				ok = localRuleCurrent(cfg, ld.RuleID, ld.RuleRevision, req, at)
			}
			res = atRes
			switch {
			case off:
				// The device's policy turns admin access off: taken back however the policy judged it.
				state, localState = "canceled", "revoked"
				res.ReasonCode, res.UserMessage = "policy_denied", canceledOffMessage
				flags = append(flags, "local_decision_revoked")
			case ok:
				state, localState = "approved", "spent"
			default:
				state, localState = "canceled", "revoked"
				if res.ReasonCode == "" {
					res.ReasonCode = "policy_denied"
				}
				res.UserMessage = "Administrator access is no longer allowed for this program."
				flags = append(flags, "local_decision_revoked")
			}
		default:
			localDecision = nil // unknown: treated as no local decision
		}
	}
	traceRaw, _ := json.Marshal(res.Trace)
	resultRaw, _ := json.Marshal(res)
	evRaw, _ := json.Marshal(body.Evidence)
	if body.Evidence == nil {
		evRaw = []byte("{}")
	}
	// Where the request started: a native prompt's tile is the elevation provider, a hand-off from a closed prompt is
	// the session UI (both set by the server); otherwise the broker's own source when it is a known one.
	source := requestSource(body.Source, body.Kind)
	switch {
	case native != nil:
		source = "elevation_provider"
	case body.HandoffAttempt != nil:
		source = "session_ui"
	}
	ticketID := m.ticketByRef(ctx, d.ClientID, ticketRef)
	var linkedFrom int64
	if ticketID == nil && native != nil {
		// A second prompt for the same thing is a second request on the same ticket (U7): one decision, one release.
		var tid *int64
		if m.a.DB.QueryRow(ctx, `select id, ticket_id from jit_requests where fingerprint = $1 and ticket_id is not null
			and created_at > now() - interval '24 hours' order by id desc limit 1`, fp).Scan(&linkedFrom, &tid) == nil {
			ticketID = tid
		}
	}
	reasonCode := res.ReasonCode
	userMsg := res.UserMessage
	if state == "awaiting_approval" {
		userMsg = "Your request is waiting for a technician."
	}
	if state == "approved" && userMsg == "" {
		userMsg = "Approved by your organization's policy."
	}
	var id, localDecisionID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `insert into jit_requests(client_id, device_id, local_id, kind, requester_sid, requester_name, logon_id, session_id,
				manifest_digest, fingerprint, display_name, sha256, item_id, params, params_raw, reason, ticket_ref, ticket_id, evidence, trace, eval_result,
				local_decision, state, reason_code, user_message, flags, needs_security, attempts, boot_id, expires_at, source, route, manifest_version,
				native, evidence_class, linked_from)
			values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,nullif($13,''),$14::text::jsonb,$14,$15,$16,$17,$18::text::jsonb,$19::text::jsonb,$20::text::jsonb,
				$21::text::jsonb,$22,nullif($23,''),$24,$25,$26,$27,$28, now() + $29::int * interval '1 second', nullif($30, ''), $31, 2,
				$32::text::jsonb, nullif($33, ''), nullif($34, 0))
			returning id`,
			d.ClientID, d.ID, body.LocalID, body.Kind, body.Requester.SID, body.Requester.Name, body.Requester.LogonID,
			body.Requester.SessionID, body.ManifestDigest, fp, display, req.SHA256, itemID, nullJSON(params), body.Reason, ticketRef, ticketID,
			string(evRaw), string(traceRaw), string(resultRaw), nullJSON(localDecision), state, reasonCode, userMsg, flags,
			res.Action == "security_review" || slices.Contains(res.Flags, "arguments_redacted"), max(1, min(body.Attempts, 1000)), u.Env.BootID,
			cfg.Settings.PendingLifetimeS, source, string(route), nullJSON(nativeRaw),
			evidenceClass, linkedFrom).Scan(&id); err != nil {
			return err
		}
		if localState != "" {
			// What the broker decided locally is a decision like any other: spent when it ran, revoked when the server
			// takes it back. Neither has a slot; nothing is issued for it.
			kind := "request"
			if body.Kind == "techmode_launch" {
				kind = "techmode_launch"
			}
			action := "auto_approve"
			if body.LocalDecision.Action == "approve" {
				action = "user_confirm"
			}
			var err error
			localDecisionID, err = insertDecision(ctx, tx, newDecision{ClientID: d.ClientID, DeviceID: d.ID, RequestID: id, RequestVersion: 1,
				Kind: kind, ActorType: "rule", UserName: "Device policy", Action: action, RuleID: localRuleID(body.LocalDecision.RuleID),
				RuleRevision: body.LocalDecision.RuleRevision, Minutes: max(1, res.MaxSeconds/60), State: localState, Route: string(route)})
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update jit_requests set decision_id = $2 where id = $1`, id, localDecisionID); err != nil {
				return err
			}
		}
		if native != nil {
			// The native attempt this request was filed from, if the broker already reported it, now belongs to it.
			if _, err := tx.Exec(ctx, `update jit_attempts set request_id = $3, local_id = coalesce(local_id, $4), updated_at = now()
				where device_id = $1 and attempt_id = $2 and request_id is null`, d.ID, native.AttemptID, id, body.LocalID); err != nil {
				return err
			}
		}
		if handoff != "" {
			if _, err := tx.Exec(ctx, `update jit_attempts set request_id = $3, updated_at = now()
				where device_id = $1 and attempt_id = $2 and route = 'native_uac' and request_id is null`, d.ID, handoff, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	ev := map[string]any{"local_id": body.LocalID, "kind": body.Kind, "route": route, "requester_sid": body.Requester.SID,
		"manifest_digest": body.ManifestDigest, "sha256": req.SHA256, "item_id": itemID, "result": res.Action, "reason_code": res.ReasonCode,
		"rule_id": res.RuleID, "state": state}
	if native != nil {
		ev["attempt_id"], ev["prompt_id"], ev["evidence_class"] = native.AttemptID, native.PromptID, native.EvidenceClass
	}
	if linkedFrom > 0 {
		ev["linked_from"] = linkedFrom
	}
	if handoff != "" {
		ev["handoff_attempt"] = handoff
	}
	m.event(ctx, d.ID, d.ClientID, id, "request.created", brokerActor, ev)
	if localDecisionID > 0 {
		m.event(ctx, d.ID, d.ClientID, id, "decision.recorded", actor{Type: "rule", ID: res.RuleID},
			map[string]any{"decision_id": localDecisionID, "action": body.LocalDecision.Action, "local": true, "state": localState})
	}
	if localState == "revoked" {
		reason := "the server does not allow this request"
		if off {
			reason = offReason
		}
		m.send(d.ID, "revoke", map[string]any{"scope": "request", "id": body.LocalID, "reason": reason, "urgent": true})
	}
	switch {
	case state == "evaluating" && res.Action == "auto_approve":
		return m.autoDecide(ctx, id, res, "auto_approve")
	case state == "awaiting_approval":
		m.announce(ctx, id, d, display, body.Requester.Name, res.Action == "security_review")
	}
	m.sendRequestState(ctx, id)
	return nil
}

// nativeDisplay is what a native request is called in the queue: the program name the prompt showed, else the file
// name of the path it showed. Untrusted text, shown as read.
func nativeDisplay(n *wire.NativeRequest) string {
	o := n.Observation
	if o.ProgramName != nil && strings.TrimSpace(*o.ProgramName) != "" {
		return clip(strings.TrimSpace(*o.ProgramName), 200)
	}
	if o.Path != nil && *o.Path != "" {
		p := *o.Path
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			p = p[i+1:]
		}
		return clip(p, 200)
	}
	return "A program (Windows prompt)"
}

// localRuleID is the rule a local decision names ("r-<id>" or a number) as a rule id, or 0.
func localRuleID(raw json.RawMessage) int64 {
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return max(0, n)
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if v, err := strconv.ParseInt(strings.TrimPrefix(s, "r-"), 10, 64); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

// sendRequestDecision resends the decision of an approved request (a broker asking about it again).
func (m *module) sendRequestDecision(ctx context.Context, requestID int64) {
	var decisionID *int64
	if m.a.DB.QueryRow(ctx, `select r.decision_id from jit_requests r join jit_decisions d on d.id = r.decision_id
		where r.id = $1 and r.state = 'approved' and d.state is not null`, requestID).Scan(&decisionID) == nil && decisionID != nil {
		m.sendDecision(ctx, *decisionID)
	}
}

func nullJSON(b []byte) *string {
	if b == nil {
		return nil
	}
	s := string(b)
	return &s
}

// isJSONObject reports whether raw is one JSON object (leading and trailing whitespace allowed).
func isJSONObject(raw []byte) bool {
	var m map[string]json.RawMessage
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{' && json.Unmarshal(t, &m) == nil
}

// localDecisionTime is when the broker made a local decision: the envelope's time, never in the future and never
// more than a week back.
func localDecisionTime(at string) time.Time {
	now := time.Now()
	t, err := time.Parse(time.RFC3339, at)
	if err != nil || t.After(now) {
		return now
	}
	if t.Before(now.Add(-7 * 24 * time.Hour)) {
		return now.Add(-7 * 24 * time.Hour)
	}
	return t
}

// localRuleCurrent reports whether a local approval still stands when current policy would not approve it
// automatically: the rule it names ("r-<id>") is still published at that revision, still bound to its items, matches
// this very request (as of the decision time), and no deny or security_review rule matches it.
func localRuleCurrent(cfg *config, raw json.RawMessage, revision int, req evalRequest, at time.Time) bool {
	var ref string
	if json.Unmarshal(raw, &ref) != nil {
		var n int64
		if json.Unmarshal(raw, &n) != nil {
			return false
		}
		ref = fmt.Sprintf("r-%d", n)
	}
	named := false
	for _, r := range cfg.Rules {
		if !ruleInForce(r, cfg.Catalog) {
			continue
		}
		hit, _ := r.matches(req, at)
		if hit && (r.Action == "deny" || r.Action == "security_review") {
			return false
		}
		// The named rule must also allow the working folder (reviews W1T3a-L3, W1T3d2-L1): matching ignores the folder.
		if fmt.Sprintf("r-%d", r.ID) == ref && r.Revision == revision && (r.Action == "auto_approve" || r.Action == "user_confirm") && hit &&
			r.allowsFolder(req) {
			named = true
		}
	}
	return named
}

// requestFlags are the evidence and decision markers the queue filters on.
func requestFlags(e *Evidence, res EvalResult, collected time.Time, maxAge int) []string {
	flags := append([]string{}, res.Flags...)
	if e != nil {
		switch e.scanResult() {
		case "no_detection":
		case "detected":
			flags = append(flags, "detected")
		default:
			flags = append(flags, "scan_unavailable")
		}
		if e.Signature.State != "trusted" {
			flags = append(flags, "unsigned")
		}
		if !e.Location.Protected {
			flags = append(flags, "user_writable")
		}
		if collected.IsZero() || time.Since(collected) > time.Duration(maxAge)*time.Second {
			flags = append(flags, "stale_evidence")
		}
	}
	slices.Sort(flags)
	return slices.Compact(flags)
}

var problemFlags = []string{"detected", "scan_unavailable", "unsigned", "stale_evidence", "rule_conflict", "local_decision_revoked", "reputation_flagged",
	"arguments_redacted"}

// autoDecide records a rule's approval as a redeemable decision (D23): the device redeems it with an attempt, and
// only that attempt gets a grant.
func (m *module) autoDecide(ctx context.Context, requestID int64, res EvalResult, action string) error {
	var decisionID, deviceID, clientID int64
	if err := m.a.DB.QueryRow(ctx, `select device_id, client_id from jit_requests where id = $1`, requestID).Scan(&deviceID, &clientID); err != nil {
		return err
	}
	s, err := m.loadSettings(ctx, clientID)
	if err != nil {
		return err
	}
	ls := m.loadLifeSettings(ctx, clientID)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Lock order everywhere: broker row, decision, request.
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		var version int
		var state, route string
		var nativeRaw []byte
		if err := tx.QueryRow(ctx, `select version, state, route, native from jit_requests where id = $1 for update`, requestID).
			Scan(&version, &state, &route, &nativeRaw); err != nil {
			return err
		}
		if state != "evaluating" && state != "awaiting_confirmation" {
			return errConflict("the request is no longer waiting", "stale_state")
		}
		b, err := m.loadBroker(ctx, deviceID)
		if err != nil {
			return err
		}
		continuation := ""
		if route == string(wire.RouteNativeUAC) {
			var n wire.NativeRequest
			if json.Unmarshal(nativeRaw, &n) != nil {
				return errors.New("jit: stored native request does not parse")
			}
			bv, err := loadBrokerV2(ctx, tx, deviceID)
			if err != nil {
				return err
			}
			continuation = string(nativeContinuation(ls, bv, &n))
		}
		decisionID, err = insertDecision(ctx, tx, newDecision{ClientID: clientID, DeviceID: deviceID, RequestID: requestID,
			RequestVersion: version, Kind: "request", ActorType: "rule", UserName: "Rule", Action: action, RuleID: res.RuleID,
			RuleRevision: res.RuleRevision, Minutes: max(1, res.MaxSeconds/60), State: "redeemable", Route: route,
			RedeemS: redeemSeconds(s, b), Continuation: continuation})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update jit_requests set state = 'approved', decision_id = $2, version = version + 1, updated_at = now(),
			reason_code = null, user_message = $3 where id = $1`, requestID, decisionID, nonEmpty(res.UserMessage, "Approved by your organization's policy."))
		return err
	})
	if err != nil {
		return err
	}
	m.event(ctx, deviceID, clientID, requestID, "decision.recorded", actor{Type: "rule", ID: res.RuleID},
		map[string]any{"decision_id": decisionID, "action": action, "rule_id": res.RuleID, "rule_revision": res.RuleRevision, "state": "redeemable"})
	_, err = m.afterApproval(ctx, requestID, decisionID, actor{Type: "rule", ID: res.RuleID})
	return err
}

// afterApproval checks a new redeemable decision against the issuer once, so an approval that could never be
// redeemed (the route is not certified, the guardrail refuses it) ends now rather than at Run now, and tells the
// device. A refusal revokes the decision and cancels the request; the refusal is returned for the technician. The
// attempt is checked in full again when it comes: nothing here authorizes anything.
func (m *module) afterApproval(ctx context.Context, requestID, decisionID int64, who actor) (*refusal, error) {
	err := m.issuer.Precheck(ctx, decisionID)
	var ref *refusal
	if errors.As(err, &ref) {
		return ref, m.endDecision(ctx, decisionID, "revoked", ref.Code, ref.UserMessage(), who)
	}
	if err != nil {
		slog.Warn("jit approval precheck failed", "decision", decisionID, "err", err)
	}
	m.sendRequestState(ctx, requestID)
	m.sendDecision(ctx, decisionID)
	return nil, nil
}

// issueAndReport issues the grant for a decision that is not about a request (Technician Mode, a sign-in, a renewal);
// a refusal ends the request, if there is one, with the reason. A refusal because the device's policy turns admin
// access off cancels it instead (contract 4.1) and also returns the 409 admin_access_off, for endpoints that answer a
// technician.
func (m *module) issueAndReport(ctx context.Context, requestID, decisionID int64) (string, error) {
	_, err := m.issuer.Issue(ctx, decisionID)
	var ref *refusal
	if errors.As(err, &ref) {
		if requestID > 0 {
			m.failApproved(ctx, requestID, ref.Code, ref.UserMessage(), !ref.adminOff)
		}
		if ref.adminOff {
			return ref.Message, errAdminAccessOff()
		}
		return ref.Message, nil
	}
	if err != nil {
		slog.Warn("jit grant issue failed", "decision", decisionID, "err", err)
		if requestID > 0 {
			m.failApproved(ctx, requestID, "internal", "Something went wrong. Please try again.", true)
		}
		return "", err
	}
	if requestID > 0 {
		m.sendRequestState(ctx, requestID)
	}
	return "", nil
}

// auditIssued records a technician action that asks the grant issuer once the issuer has answered (review A2-30):
// action with done when a grant was issued, or action+"_refused" with tried and the reason when none was.
func (m *module) auditIssued(r *http.Request, action, entityType string, id any, clientID int64, done, tried string, err error) {
	if err == nil {
		m.a.Audit(r, action, entityType, id, clientID, done)
		return
	}
	why := "the grant could not be issued"
	var ref *refusal
	if errors.As(err, &ref) && ref.Message != "" {
		why = ref.Message
	}
	m.a.Audit(r, action+"_refused", entityType, id, clientID, tried+"; refused: "+why)
}

// refusedWith is a refusal carrying only its message, for auditIssued.
func refusedWith(msg string) error { return &refusal{Message: msg} }

// failApproved cancels an approved request whose grant could not be issued; failed marks a failure rather than a
// cancellation (contract 2 has no "failed" request state).
func (m *module) failApproved(ctx context.Context, requestID int64, code, msg string, failed bool) {
	_, _ = m.a.DB.Exec(ctx, `update jit_requests set state = 'canceled', reason_code = $2, user_message = $3, version = version + 1,
		flags = case when $4 then array(select distinct unnest(array_append(flags, 'failed'))) else flags end, updated_at = now()
		where id = $1 and state = 'approved'`, requestID, code, msg, failed)
	m.sendRequestState(ctx, requestID)
}

// announce tells technicians about a request waiting for them (once per request).
func (m *module) announce(ctx context.Context, requestID int64, d *deviceCtx, display, who string, security bool) {
	s, err := m.loadSettings(ctx, d.ClientID)
	if err != nil || !s.NotifyNewRequests {
		return
	}
	title := "Admin access requested"
	if security {
		title = "Admin access request needs security review"
	}
	msg := fmt.Sprintf("%s asks for administrator access for %s.", nonEmpty(who, "A user"), nonEmpty(display, "a program"))
	m.notify(Notice{Severity: "moderate", Title: title, Message: msg, Device: d.Hostname, ClientID: d.ClientID, DeviceID: d.ID,
		Link: fmt.Sprintf("/c/%d/jit/requests/%d", d.ClientID, requestID)})
	if err := m.push.RequestWaiting(ctx, d.ClientID, requestID); err != nil {
		slog.Warn("jit push", "err", err)
	}
}

// convenienceLease returns the active convenience Technician Mode lease that lists the item, or 0.
func (m *module) convenienceLease(ctx context.Context, deviceID int64, itemID string) int64 {
	if itemID == "" {
		return 0
	}
	var id int64
	_ = m.a.DB.QueryRow(ctx, `select id from jit_techmode_leases where device_id = $1 and state <> 'ended' and convenience
		and deadline > now() and $2 = any(items) and presence_lost_at is null order by id desc limit 1`, deviceID, itemID).Scan(&id)
	return id
}

// ticketByRef finds the ticket a user typed ("12345" or "#12345") within the request's client.
func (m *module) ticketByRef(ctx context.Context, clientID int64, ref string) *int64 {
	ref = strings.TrimPrefix(strings.TrimSpace(ref), "#")
	n, err := strconv.ParseInt(ref, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	var id int64
	if m.a.DB.QueryRow(ctx, `select id from tickets where number = $1 and client_id = $2`, n, clientID).Scan(&id) != nil {
		return nil
	}
	return &id
}

// brokerState maps a server state to the states the endpoint UI knows.
func brokerState(s string) string {
	switch s {
	case "captured":
		return "evaluating"
	case "superseded":
		return "canceled"
	}
	return s
}

// sendRequestState tells the broker where a request stands, for every local id that joined it. A request without a
// message of its own sends user_message null: an empty string would replace the text the device shows (gate review,
// suspected item, confirmed).
func (m *module) sendRequestState(ctx context.Context, id int64) {
	var deviceID int64
	var local, state, msg string
	var locals []string
	var reason *string
	var cooldown *time.Time
	var expires time.Time
	err := m.a.DB.QueryRow(ctx, `select device_id, local_id, local_ids, state, user_message, reason_code, cooldown_until, expires_at
		from jit_requests where id = $1`, id).Scan(&deviceID, &local, &locals, &state, &msg, &reason, &cooldown, &expires)
	if err != nil {
		return
	}
	if cooldown != nil { // UTC like every other time on the wire, whatever the server's time zone
		u := cooldown.UTC()
		cooldown = &u
	}
	ids := append([]string{local}, locals...)
	slices.Sort(ids)
	for _, l := range slices.Compact(ids) {
		m.send(deviceID, "request_state", map[string]any{"local_id": l, "request_id": id, "state": brokerState(state),
			"user_message": nilIfEmpty(msg), "reason_code": reason, "cooldown_until": cooldown, "expires_at": expires.UTC()})
	}
}

type requestUpdateBody struct {
	LocalID    string `json:"local_id"`
	State      string `json:"state"`
	ReasonCode string `json:"reason_code"`
	Message    string `json:"message"`
	Attempts   int    `json:"attempts"`
}

// onRequestUpdate takes the broker's word on a request it holds: the user canceled it or confirmed it, it expired
// there, or a final check refused it. Execution is reported by attempts, grant states, and leases (contract 2), never
// here. An approval ends only while it is redeemable: a reserved slot is settled by its grant's state alone.
func (m *module) onRequestUpdate(ctx context.Context, u *upCtx) error {
	var body requestUpdateBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return nil // acknowledged: resending the same envelope cannot help
	}
	if !localIDRe.MatchString(body.LocalID) {
		return nil
	}
	body.ReasonCode, body.Message = reasonCode(clip(body.ReasonCode, 40)), clip(body.Message, 1000)
	var id, clientID int64
	var state string
	var decisionID *int64
	var decisionState *string
	err := m.a.DB.QueryRow(ctx, `select r.id, r.client_id, r.state, r.decision_id, d.state from jit_requests r
			left join jit_decisions d on d.id = r.decision_id
		where r.device_id = $1 and (r.local_id = $2 or $2 = any(r.local_ids)) order by r.id desc limit 1`, u.DeviceID, body.LocalID).
		Scan(&id, &clientID, &state, &decisionID, &decisionState)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// The broker joined an identical request to this one: one more attempt, the requester was seen again. The count
	// only grows (capped), the expiry does not move, and nobody is notified again.
	if body.Attempts > 1 && isPending(state) && !u.Pending {
		if _, err := m.a.DB.Exec(ctx, `update jit_requests set attempts = least($2, 10000), last_seen_at = now(), updated_at = now()
			where id = $1 and attempts < least($2, 10000)`, id, body.Attempts); err != nil {
			return err
		}
	}
	if body.State == "confirmed" {
		if state != "awaiting_confirmation" || u.Pending {
			return nil
		}
		if adminAccessOff(ctx, u.DeviceID) {
			// Nothing may be granted while the policy turns admin access off: the request ends now, not at the next pass.
			m.cancelOff(ctx, u.DeviceID)
			return nil
		}
		var res EvalResult
		var raw []byte
		if err := m.a.DB.QueryRow(ctx, `select eval_result from jit_requests where id = $1`, id).Scan(&raw); err != nil {
			return err
		}
		_ = json.Unmarshal(raw, &res)
		m.event(ctx, u.DeviceID, clientID, id, "request.confirmed", brokerActor, map[string]any{"local_id": body.LocalID})
		return m.autoDecide(ctx, id, res, "user_confirm")
	}
	next, failed := "", false
	switch body.State {
	case "canceled", "expired", "denied":
		next = body.State
	case "failed":
		next, failed = "canceled", true
	default:
		return nil
	}
	if next == "canceled" && body.ReasonCode == "policy_denied" && adminAccessOff(ctx, u.DeviceID) {
		// The broker cancels what it holds when the module is removed, often a moment before the server's own pass
		// (contract 4.1): the request then says why, as the server's cancel would have. A user's own cancel stays.
		body.Message = canceledOffMessage
	}
	if state == "approved" {
		// The broker gave up on an approval it was to redeem. Only a redeemable decision ends here; one whose slot is
		// reserved ends with its grant's state.
		if decisionID == nil || decisionState == nil || *decisionState != "redeemable" {
			return nil
		}
		end, code := "revoked", nonEmpty(body.ReasonCode, "policy_denied")
		if next == "expired" {
			end, code = "expired", "approval_expired"
		}
		m.event(ctx, u.DeviceID, clientID, id, "request.updated", brokerActor, map[string]any{"local_id": body.LocalID, "state": body.State,
			"reason_code": body.ReasonCode})
		return m.endDecision(ctx, *decisionID, end, code, nonEmpty(body.Message, "The request was ended on the device."), brokerActor)
	}
	if !isPending(state) {
		return nil
	}
	// Only from the state this was decided on: a technician's decision that landed meanwhile stands.
	tag, err := m.a.DB.Exec(ctx, `update jit_requests set state = $2, reason_code = coalesce(nullif($3, ''), reason_code),
			user_message = case when $4 <> '' then $4 else user_message end, version = version + 1, updated_at = now(),
			flags = case when $6 then array(select distinct unnest(array_append(flags, 'failed'))) else flags end
		where id = $1 and state = $5`, id, next, body.ReasonCode, body.Message, state, failed)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	m.event(ctx, u.DeviceID, clientID, id, "request.updated", brokerActor, map[string]any{"local_id": body.LocalID, "state": body.State,
		"reason_code": body.ReasonCode})
	if next == "canceled" {
		m.ticketNote(ctx, id, fmt.Sprintf("Admin access request #%d was %s on the device.", id, map[bool]string{true: "not completed", false: "canceled"}[failed]))
	}
	return nil
}
