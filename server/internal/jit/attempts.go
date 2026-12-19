package jit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Contract 2 attempts, grant states and native attempts (docs/jit-admin.md D23, D27, sections 5.2 and 11).
//
// An attempt against a redeemable decision reserves its slot and gets one attempt-bound grant (native_release on the
// native route, one release per decision). The slot is freed only by the broker's grant_state for the grant that
// holds the reservation, and the first grant_state for a grant is final. A second grant for an attempt is issued only
// after the first was recorded void. A grant with no answer after redeem_by is queried (grant_query); with none by
// the decision's redeem_until, the decision ends spent with execution_unconfirmed. A fresh native attempt may use a
// redeemable decision when its manifest digest, requester, and verified host are right.

// liveAttemptStates are the attempt states that can still change.
var liveAttemptStates = []string{"observed", "verified", "waiting", "ready", "released"}

func endedAttemptState(s string) bool {
	return s == "canceled" || s == "stale" || s == "expired"
}

// ---------------------------------------------------------------- attempt

// attemptAnswer is what the server tells the device about an attempt it did not grant.
type attemptAnswer struct {
	State  wire.AttemptEnd
	Reason string
	Msg    string
}

// attemptRefused records a refused attempt. The request number comes from the device, so the event is filed under it
// only when it is one of this device's requests; otherwise under none, with the number kept in the data (review B-23).
func (m *module) attemptRefused(ctx context.Context, deviceID, clientID int64, a wire.Attempt, state wire.AttemptEnd, reason, detail string) {
	data := map[string]any{"attempt_id": a.AttemptID, "decision_id": a.DecisionID, "state": state, "reason_code": reason, "detail": detail}
	requestID := a.RequestID
	if requestID != 0 {
		var own bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_requests where id = $1 and device_id = $2)`, requestID, deviceID).
			Scan(&own); err != nil || !own {
			data["claimed_request_id"], requestID = requestID, 0
		}
	}
	m.event(ctx, deviceID, clientID, requestID, "attempt.refused", systemActor, data)
}

func stale(reason, format string, args ...any) *attemptAnswer {
	return &attemptAnswer{State: wire.AttemptEndStale, Reason: reason, Msg: fmt.Sprintf(format, args...)}
}

// grantOut is a grant to queue to the device while the issuing transaction holds the broker row.
type grantOut struct {
	ID     string
	Signed Signed
}

func (m *module) onAttempt(ctx context.Context, u *upCtx) error {
	var a wire.Attempt
	if err := json.Unmarshal(u.Env.Body, &a); err != nil {
		// An unknown route or state is refused by the shared types; the attempt cannot be read, so it gets no grant.
		var loose struct {
			AttemptID string `json:"attempt_id"`
			LocalID   string `json:"local_id"`
		}
		_ = json.Unmarshal(u.Env.Body, &loose)
		m.event(ctx, u.DeviceID, u.ClientID, 0, "attempt.malformed", brokerActor, map[string]any{"attempt_id": clip(loose.AttemptID, 64),
			"why": clip(err.Error(), 200)})
		if promptIDRe.MatchString(loose.AttemptID) && localIDRe.MatchString(loose.LocalID) {
			m.sendAttemptState(u.DeviceID, loose.AttemptID, loose.LocalID, wire.AttemptEndCanceled, "bad_request", "")
		}
		return nil // acknowledged: resending the same envelope cannot help
	}
	if !promptIDRe.MatchString(a.AttemptID) || !localIDRe.MatchString(a.LocalID) {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "attempt.malformed", brokerActor, map[string]any{"attempt_id": clip(a.AttemptID, 64), "why": "ids"})
		return nil
	}
	answer := func(ans *attemptAnswer) error {
		m.sendAttemptState(u.DeviceID, a.AttemptID, a.LocalID, ans.State, ans.Reason, "")
		m.attemptRefused(ctx, u.DeviceID, u.ClientID, a, ans.State, ans.Reason, ans.Msg)
		return nil
	}
	switch {
	case !isUUID(a.SlotID), a.ManifestVersion != wire.ManifestVersion, !isSHA256(a.ManifestDigest), a.RequestID <= 0, a.DecisionID <= 0,
		!sidRe.MatchString(a.Requester.SID), !logonIDRe.MatchString(a.Requester.LogonID):
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "the attempt is malformed"})
	case a.IntentID != nil && !isUUID(*a.IntentID):
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "the intent id is malformed"})
	case a.Route == wire.RouteNativeUAC && (a.Native == nil || !promptIDRe.MatchString(a.Native.PromptID)):
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "a native attempt names no prompt"})
	case a.Route == wire.RouteNativeUAC && !nativeAttemptClassValid(a.Native.EvidenceClass):
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "a native attempt's evidence class is displayed or unidentified"})
	case a.Route != wire.RouteNativeUAC && a.Native != nil:
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "only a native attempt names a prompt"})
	}
	if a.Native != nil {
		sanitizeHost(&a.Native.Host)
	}
	b := u.Broker
	if b == nil { // handleUp always sets it; a caller that did not gets the stored record
		var err error
		if b, err = m.loadBroker(ctx, u.DeviceID); err != nil {
			return err
		}
	}
	switch {
	case b == nil:
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "the device has no registered admin access module"})
	case b.updateRequired():
		// Answered at once: a broker that needs an update is sent no bundle, so it would wait for an acknowledgment that
		// never comes (D31). redeemAttempt checks the same under the broker's lock.
		return answer(&attemptAnswer{State: wire.AttemptEndCanceled, Reason: "update_required", Msg: refusedModuleText(b)})
	}
	if !m.policyCurrent(ctx, u.DeviceID) {
		// A rebuild still pending goes out now (awaitPolicyAck would send it first anyway).
		m.syncPolicy(ctx, u.DeviceID, false)
	}
	if !m.policyCurrent(ctx, u.DeviceID) {
		// D26: a grant waits for the device to acknowledge the newest policy, for at most policyAckWait. That
		// acknowledgment comes on this device's own connection, behind this envelope, so waiting here would only ever
		// time out: the attempt is answered from a goroutine of its own once the device holds the policy, or ended
		// when the wait runs out (the decision stays as it was, so a fresh attempt can redeem it).
		uc := *u
		go m.safely("jit attempt after policy acknowledgment", func() {
			bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), grantAckWait+time.Minute)
			defer cancel()
			why, err := m.awaitPolicyAck(bg, uc.DeviceID, grantAckWait)
			switch {
			case err == nil && why == "":
				err = m.redeemAttempt(bg, &uc, a)
			case err == nil:
				m.attemptRefused(bg, uc.DeviceID, uc.ClientID, a, wire.AttemptEndStale, "connectivity_required", why)
				m.sendAttemptState(uc.DeviceID, a.AttemptID, a.LocalID, wire.AttemptEndStale, "connectivity_required", "")
			}
			if err != nil {
				slog.Warn("jit attempt after policy acknowledgment", "device", uc.DeviceID, "attempt", a.AttemptID, "err", err)
			}
		})
		return nil
	}
	return m.redeemAttempt(ctx, u, a)
}

// sendCommittedGrant sends a grant whose row is committed (review L3): a grant is never on the device before the
// server has a row for it, so a failed commit leaves nothing to take back. A revocation that committed between this
// grant's commit and its frame may have sent its revoke frame first; so the grant's state is read again after the
// frame is queued, and a grant taken back meanwhile is revoked once more, after it. A state that cannot be read
// counts as taken back (fail closed).
func (m *module) sendCommittedGrant(ctx context.Context, deviceID int64, grantID string, signed Signed) {
	m.send(deviceID, "grant", map[string]any{"signed": signed})
	var state string
	err := m.a.DB.QueryRow(context.WithoutCancel(ctx), `select state from jit_grants where id = $1::text::uuid`, grantID).Scan(&state)
	if err != nil || state == "invalidated" {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": grantID, "reason": "the grant was taken back", "urgent": true})
	}
}

// grantAckWait is how long a grant waits for the device to acknowledge the newest policy (D26, policyAckWait); a
// variable so tests can shorten it.
var grantAckWait = policyAckWait

// policyCurrent says whether the device holds the newest policy the server sent it, built from the current generation
// of its configuration (no rebuild pending, Tier 3d-4). A device
// without a broker record has nothing to wait for: the attempt is refused on its own terms.
func (m *module) policyCurrent(ctx context.Context, deviceID int64) bool {
	var sent, acked int64
	var dirty bool
	err := m.a.DB.QueryRow(ctx, `select policy_revision_sent, policy_revision_acked, `+policyStaleSQL+` from jit_brokers where device_id = $1`,
		deviceID).Scan(&sent, &acked, &dirty)
	if errors.Is(err, pgx.ErrNoRows) {
		return true
	}
	ok, _ := ackState(sent, acked, dirty)
	return err == nil && ok
}

// redeemAttempt checks an attempt against its decision and, when everything holds, reserves the slot and issues the
// grant (section 5.2). The attempt was read and validated by onAttempt.
func (m *module) redeemAttempt(ctx context.Context, u *upCtx, a wire.Attempt) error {
	answer := func(ans *attemptAnswer) error {
		m.sendAttemptState(u.DeviceID, a.AttemptID, a.LocalID, ans.State, ans.Reason, "")
		m.attemptRefused(ctx, u.DeviceID, u.ClientID, a, ans.State, ans.Reason, ans.Msg)
		return nil
	}
	var out *grantOut
	var ans *attemptAnswer
	var de *decisionEnd
	var dec *decisionRec
	var g *wire.Grant
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		out, ans, de, dec, g = nil, nil, nil, nil, nil
		// The broker row first (lock order), then the attempt, the decision, and the request.
		var proto int
		var keyState, matrixRev string
		if err := tx.QueryRow(ctx, `select proto, state, coalesce(capabilities->>'matrix_rev', '') from jit_brokers where device_id = $1 for update`,
			u.DeviceID).Scan(&proto, &keyState, &matrixRev); err != nil {
			return err
		}
		if proto != wire.Proto || labRefusedRev(matrixRev) {
			ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: "update_required", Msg: "the module speaks an older contract or is a refused lab build"}
			return nil
		}
		if keyState != "approved" {
			ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: "authentication_required", Msg: "the broker key is not approved"}
			return nil
		}
		var prior struct {
			found             bool
			decisionID        *int64
			grantID, state    string
			grantState, fate  string
			promptID, localID string
		}
		err := tx.QueryRow(ctx, `select a.decision_id, coalesce(a.grant_id::text, ''), a.state, coalesce(g.state, ''), coalesce(g.fate, ''),
				coalesce(a.prompt_id, ''), coalesce(a.local_id, '')
			from jit_attempts a left join jit_grants g on g.id = a.grant_id where a.device_id = $1 and a.attempt_id = $2 for update of a`,
			u.DeviceID, a.AttemptID).Scan(&prior.decisionID, &prior.grantID, &prior.state, &prior.grantState, &prior.fate, &prior.promptID, &prior.localID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			prior.found = true
		}
		if prior.found {
			switch {
			case prior.decisionID != nil && *prior.decisionID != a.DecisionID:
				ans = stale("stale_attempt", "the attempt already belongs to decision %d", *prior.decisionID)
				return nil
			case endedAttemptState(prior.state):
				ans = &attemptAnswer{State: wire.AttemptEnd(prior.state), Reason: "stale_attempt", Msg: "the attempt already ended"}
				return nil
			case prior.grantID != "" && prior.fate == "" && prior.grantState == "issued":
				// The same attempt again (a lost grant, or a resend): the grant it already holds, not a second one.
				var keyID string
				var st, sig []byte
				if err := tx.QueryRow(ctx, `select key_id, statement, signature from jit_grants where id = $1::text::uuid`, prior.grantID).
					Scan(&keyID, &st, &sig); err != nil {
					return err
				}
				out = &grantOut{ID: prior.grantID, Signed: Signed{KeyID: keyID, Statement: base64.StdEncoding.EncodeToString(st),
					Signature: base64.StdEncoding.EncodeToString(sig)}}
				m.send(u.DeviceID, "grant", map[string]any{"signed": out.Signed})
				return nil
			case prior.grantID != "" && prior.fate == "consumed":
				ans = stale("already_consumed", "the attempt's grant was consumed")
				return nil
			case prior.grantID != "" && prior.fate != "void":
				// The server took the grant back (invalidated) or gave up on it: the decision decides below.
			}
			if prior.promptID != "" && a.Native != nil && prior.promptID != a.Native.PromptID {
				ans = stale("stale_attempt", "the attempt belongs to another prompt")
				return nil
			}
		}

		dec, err = scanDecision(tx.QueryRow(ctx, `select `+decisionColumns+` from jit_decisions where id = $1 and device_id = $2 for update`,
			a.DecisionID, u.DeviceID))
		if errors.Is(err, pgx.ErrNoRows) {
			ans = stale("stale_attempt", "no such decision on this device")
			return nil
		}
		if err != nil {
			return err
		}
		if !dec.redeemedByAttempt() || dec.State == nil || dec.RequestID == nil || *dec.RequestID != a.RequestID {
			ans = stale("stale_attempt", "the decision is not an approval of this request")
			return nil
		}
		switch *dec.State {
		case "reserved":
			ans = stale("stale_attempt", "the decision's slot is reserved by another grant")
			return nil
		case "spent":
			ans = stale("already_consumed", "the decision was used")
			return nil
		case "expired":
			ans = &attemptAnswer{State: wire.AttemptEndExpired, Reason: "approval_expired", Msg: "the approval expired"}
			return nil
		case "revoked":
			// The device is told why the approval was withdrawn (native_route_held, update_required...), policy_denied
			// when the record names no reason.
			var reason string
			if err := tx.QueryRow(ctx, `select coalesce(reason_code, '') from jit_decisions where id = $1`, dec.ID).Scan(&reason); err != nil {
				return err
			}
			ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: nonEmpty(reason, "policy_denied"), Msg: "the approval was withdrawn"}
			return nil
		}
		if dec.RedeemUntil == nil || !time.Now().Before(*dec.RedeemUntil) {
			de, err = m.endDecisionTx(ctx, tx, dec.ID, "expired", "approval_expired", "")
			ans = &attemptAnswer{State: wire.AttemptEndExpired, Reason: "approval_expired", Msg: "the approval expired"}
			return err
		}
		switch {
		case dec.SlotID == nil || !strings.EqualFold(*dec.SlotID, a.SlotID):
			ans = stale("stale_attempt", "the attempt names another slot")
			return nil
		case dec.Route == nil || *dec.Route != string(a.Route):
			ans = stale("stale_attempt", "the attempt's route is not the approval's")
			return nil
		case derefS(dec.IntentID) != derefS(a.IntentID):
			ans = stale("stale_attempt", "the attempt does not answer the approval's launch intent")
			return nil
		}

		var r struct {
			state, manifest, sid, logon, local, route, class string
			decisionID                                       *int64
			session                                          *int
			locals                                           []string
			native                                           []byte
		}
		if err := tx.QueryRow(ctx, `select state, manifest_digest, requester_sid, logon_id, local_id, route, coalesce(evidence_class, ''), decision_id,
				session_id, local_ids, native from jit_requests where id = $1 and device_id = $2 for update`, a.RequestID, u.DeviceID).
			Scan(&r.state, &r.manifest, &r.sid, &r.logon, &r.local, &r.route, &r.class, &r.decisionID, &r.session, &r.locals, &r.native); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				ans = stale("stale_attempt", "no such request on this device")
				return nil
			}
			return err
		}
		ownLocal := a.LocalID == r.local
		for _, l := range r.locals {
			ownLocal = ownLocal || a.LocalID == l
		}
		switch {
		case r.state != "approved" || r.decisionID == nil || *r.decisionID != dec.ID:
			ans = stale("stale_attempt", "the request is %s", r.state)
			return nil
		case !ownLocal:
			ans = stale("stale_attempt", "the attempt names another request")
			return nil
		case r.manifest != "" && r.manifest != a.ManifestDigest:
			ans = stale("changed_artifact", "the manifest digest is not the approval's")
			return nil
		case r.manifest == "" && dec.IntentID == nil:
			ans = stale("stale_attempt", "the approval names no manifest")
			return nil
		case a.Requester.SID != r.sid || !strings.EqualFold(a.Requester.LogonID, r.logon) || r.session == nil ||
			int64(a.Requester.SessionID) != int64(*r.session):
			ans = stale("changed_session", "the attempt is from another user, logon, or session")
			return nil
		}
		original := true
		if a.Route == wire.RouteNativeUAC {
			var n wire.NativeRequest
			if json.Unmarshal(r.native, &n) != nil {
				ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: "bad_request", Msg: "the stored native prompt is unreadable"}
				return nil
			}
			original = a.AttemptID == n.AttemptID
			switch {
			case !a.Native.Host.Verified:
				ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: "consumer_unverified", Msg: "the prompt's host is not verified"}
				return nil
			case a.Native.Host.SessionID != a.Requester.SessionID:
				ans = stale("changed_session", "the prompt is in another session")
				return nil
			case string(a.Native.EvidenceClass) != r.class || a.Native.EvidenceClass != n.EvidenceClass:
				ans = stale("evidence_changed", "the prompt's evidence class is not the approval's")
				return nil
			case original && a.Native.PromptID != n.PromptID:
				ans = stale("stale_attempt", "the attempt names another prompt")
				return nil
			}
		}
		if r.manifest == "" {
			// A portal launch (launch_intent): the digest is the one the broker measured for the intent (section 5.2).
			if _, err := tx.Exec(ctx, `update jit_requests set manifest_digest = $2, updated_at = now() where id = $1`, a.RequestID, a.ManifestDigest); err != nil {
				return err
			}
		}
		att := &attemptBind{AttemptID: a.AttemptID, LocalID: a.LocalID, SlotID: strings.ToLower(a.SlotID), ManifestDigest: a.ManifestDigest,
			Route: a.Route, Native: a.Native, Original: original}
		grant, signed, err := m.issuer.issueAttemptTx(ctx, tx, dec, att)
		var ref *refusal
		if errors.As(err, &ref) {
			// The decision stays as it was (section 5.2); the attempt ends with the reason.
			ans = &attemptAnswer{State: wire.AttemptEndCanceled, Reason: ref.Code, Msg: ref.Message}
			return m.saveAttemptTx(ctx, tx, u, &a, dec, "", "canceled", ref.Code)
		}
		if err != nil {
			return err
		}
		g = grant
		if _, err := tx.Exec(ctx, `update jit_decisions set state = 'reserved', slot_grant_id = $2::text::uuid, grant_state = 'issued'
			where id = $1 and state = 'redeemable'`, dec.ID, grant.GrantID); err != nil {
			return err
		}
		if err := m.saveAttemptTx(ctx, tx, u, &a, dec, grant.GrantID, "waiting", ""); err != nil {
			return err
		}
		// Sent once committed (sendCommittedGrant), never before: the device holds no grant the server has no row for.
		out = &grantOut{ID: grant.GrantID, Signed: signed}
		return nil
	})
	if err != nil {
		return err
	}
	if g != nil {
		m.sendCommittedGrant(ctx, u.DeviceID, out.ID, out.Signed)
	}
	m.reportEnd(ctx, de, systemActor)
	if ans != nil {
		return answer(ans)
	}
	if g != nil {
		m.event(ctx, u.DeviceID, u.ClientID, a.RequestID, "attempt.created", brokerActor, map[string]any{"attempt_id": a.AttemptID,
			"decision_id": a.DecisionID, "route": a.Route, "manifest_digest": a.ManifestDigest, "grant_id": g.GrantID})
		m.issuer.issued(ctx, dec, g)
		m.sendDecision(ctx, dec.ID)
	}
	return nil
}

// saveAttemptTx records an attempt against a decision: a new row, or the row a native_attempt or an earlier attempt
// made, which keeps what it observed.
func (m *module) saveAttemptTx(ctx context.Context, tx pgx.Tx, u *upCtx, a *wire.Attempt, dec *decisionRec, grantID, state, reason string) error {
	var promptID, class *string
	var host []byte
	if a.Native != nil {
		promptID, class = &a.Native.PromptID, ptr(string(a.Native.EvidenceClass))
		host, _ = json.Marshal(a.Native.Host)
	}
	_, err := tx.Exec(ctx, `insert into jit_attempts(attempt_id, device_id, client_id, request_id, decision_id, local_id, route, slot_id, state,
			manifest_digest, requester_sid, logon_id, session_id, intent_id, grant_id, prompt_id, evidence_class, host, reason_code, created_at,
			expires_at)
		values($1, $2, $3, $4, $5, $6, $7, $8::text::uuid, $9, $10, $11, $12, $13, $14::text::uuid, nullif($15, '')::uuid, $16, $17,
			$18::text::jsonb, nullif($19, ''), $20, $21)
		on conflict (device_id, attempt_id) do update set request_id = excluded.request_id, decision_id = excluded.decision_id,
			local_id = excluded.local_id, route = excluded.route, slot_id = excluded.slot_id, state = excluded.state,
			manifest_digest = excluded.manifest_digest, requester_sid = excluded.requester_sid, logon_id = excluded.logon_id,
			session_id = excluded.session_id, intent_id = excluded.intent_id, grant_id = coalesce(excluded.grant_id, jit_attempts.grant_id),
			prompt_id = coalesce(jit_attempts.prompt_id, excluded.prompt_id), evidence_class = coalesce(excluded.evidence_class, jit_attempts.evidence_class),
			host = coalesce(excluded.host, jit_attempts.host), reason_code = excluded.reason_code,
			created_at = coalesce(jit_attempts.created_at, excluded.created_at), expires_at = excluded.expires_at, updated_at = now()`,
		a.AttemptID, u.DeviceID, u.ClientID, a.RequestID, dec.ID, a.LocalID, string(a.Route), strings.ToLower(a.SlotID), state, a.ManifestDigest,
		a.Requester.SID, a.Requester.LogonID, int64(a.Requester.SessionID), a.IntentID, grantID, promptID, class, nullJSON(host), reason,
		parseTime(&a.CreatedAt), parseTime(&a.ExpiresAt))
	return err
}

// ---------------------------------------------------------------- grant_state

func (m *module) onGrantState(ctx context.Context, u *upCtx) error {
	var gs wire.GrantState
	if err := json.Unmarshal(u.Env.Body, &gs); err != nil || !isUUID(gs.GrantID) {
		why := "grant_id"
		if err != nil {
			why = clip(err.Error(), 200)
		}
		m.event(ctx, u.DeviceID, u.ClientID, 0, "grant.state_malformed", brokerActor, map[string]any{"why": why})
		return nil // acknowledged: the same envelope again cannot be read either
	}
	// The ids the report names go into the record, so they are checked first (review L2); a report that names an
	// attempt or slot other than the grant's own is recorded as such below.
	if (gs.AttemptID != nil && !promptIDRe.MatchString(*gs.AttemptID)) || (gs.SlotID != nil && !isUUID(*gs.SlotID)) {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "grant.state_malformed", brokerActor, map[string]any{"grant_id": gs.GrantID, "why": "attempt_id or slot_id"})
		return nil
	}
	reason := ""
	if gs.ReasonCode != nil {
		reason = string(*gs.ReasonCode)
	}
	var de *decisionEnd
	var freed, spent bool
	var repeat bool
	var use provenUse
	var proof string
	var g struct {
		decisionID, clientID       int64
		requestID                  *int64
		typ, state, fate, leaseUID string
		attemptID                  string
		slotID                     *string
	}
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		de, freed, spent, repeat, use, proof = nil, false, false, false, provenUse{}, ""
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, u.DeviceID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `select decision_id, coalesce(client_id, 0), request_id, type, state, coalesce(fate, ''), coalesce(lease_uid, ''),
				slot_id::text, coalesce(attempt_id, '') from jit_grants where id = $1::text::uuid and device_id = $2 for update`, gs.GrantID, u.DeviceID).
			Scan(&g.decisionID, &g.clientID, &g.requestID, &g.typ, &g.state, &g.fate, &g.leaseUID, &g.slotID, &g.attemptID)
		if errors.Is(err, pgx.ErrNoRows) {
			g.decisionID = 0
			return nil
		}
		if err != nil {
			return err
		}
		// The first grant_state for a grant is final: a later one, in either order, is recorded and changes nothing, except
		// a consumed after a void: the device used a grant it had given up, so the approval ran (review L5).
		if g.fate != "" {
			repeat = true
			if g.fate == string(wire.GrantVoid) && gs.State == wire.GrantConsumed {
				proof = "consumed after void"
				de, use, err = m.useProvenTx(ctx, tx, g.decisionID, gs.GrantID, false)
			}
			return err
		}
		// A native release whose lease shows the credential used cannot free its slot by a void (review L5): the void
		// is recorded, and the approval is spent.
		if g.typ == wire.GrantTypeNativeRelease && gs.State == wire.GrantVoid {
			var xstate string
			if err := tx.QueryRow(ctx, `select coalesce(exchange->>'state', '') from jit_leases where device_id = $1 and grant_id = $2::text::uuid
				order by id desc limit 1`, u.DeviceID, gs.GrantID).Scan(&xstate); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if nativeUsed(&wire.ExchangeReport{State: wire.ExchangeState(xstate)}) ||
				(xstate == string(wire.ExchangeReleased) && reason != "credential_dropped") {
				proof = "void after the credential was used (" + xstate + ")"
			}
		}
		next := g.state
		if g.state == "issued" {
			next = map[wire.GrantFate]string{wire.GrantConsumed: "consumed", wire.GrantVoid: "invalidated"}[gs.State]
		}
		if _, err := tx.Exec(ctx, `update jit_grants set fate = $2, fate_reason = nullif($3, ''), fate_at = now(), state = $4,
				redeemed_at = case when $2 = 'consumed' then coalesce(redeemed_at, now()) else redeemed_at end
			where id = $1::text::uuid`, gs.GrantID, string(gs.State), reason, next); err != nil {
			return err
		}
		// Only the grant that holds the slot's reservation changes the slot.
		var decState string
		var holder bool
		if err := tx.QueryRow(ctx, `select coalesce(state, ''), slot_grant_id is not distinct from $2::text::uuid from jit_decisions
			where id = $1 for update`, g.decisionID, gs.GrantID).Scan(&decState, &holder); err != nil {
			return err
		}
		if !holder || decState != "reserved" || g.slotID == nil {
			return nil
		}
		if proof != "" {
			use.contradicted = true
			de, err = m.endDecisionTx(ctx, tx, g.decisionID, "spent", "grant_reused", "")
			spent = de != nil
			return err
		}
		if gs.State == wire.GrantConsumed {
			de, err = m.endDecisionTx(ctx, tx, g.decisionID, "spent", "", "")
			spent = de != nil
			return err
		}
		// Void: the slot is free again, and the decision redeemable until its window passes.
		var until time.Time
		if err := tx.QueryRow(ctx, `update jit_decisions set state = 'redeemable', slot_grant_id = null where id = $1 and state = 'reserved'
			returning redeem_until`, g.decisionID).Scan(&until); err != nil {
			return err
		}
		freed = true
		if !time.Now().Before(until) {
			de, err = m.endDecisionTx(ctx, tx, g.decisionID, "expired", "approval_expired", "")
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if g.decisionID == 0 {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "grant.state_unknown", brokerActor, map[string]any{"grant_id": gs.GrantID, "state": gs.State})
		return nil
	}
	requestID := deref(g.requestID)
	if derefS(gs.AttemptID) != g.attemptID || derefS(gs.SlotID) != derefS(g.slotID) {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "grant.state_mismatch", brokerActor, map[string]any{"grant_id": gs.GrantID,
			"state": gs.State, "attempt_id": gs.AttemptID, "slot_id": gs.SlotID, "grant_attempt_id": nilIfEmpty(g.attemptID), "grant_slot_id": g.slotID})
	}
	if proof != "" {
		m.afterUseProven(ctx, u, requestID, g.decisionID, gs.GrantID, use, proof)
	}
	if repeat {
		m.reportEnd(ctx, de, brokerActor)
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "grant.state_repeat", brokerActor, map[string]any{"grant_id": gs.GrantID,
			"state": gs.State, "recorded": g.fate, "reason_code": nilIfEmpty(reason)})
		return nil
	}
	kind := map[wire.GrantFate]string{wire.GrantConsumed: "grant.consumed", wire.GrantVoid: "grant.void"}[gs.State]
	m.event(ctx, u.DeviceID, u.ClientID, requestID, kind, brokerActor, map[string]any{"grant_id": gs.GrantID, "decision_id": g.decisionID,
		"type": g.typ, "attempt_id": gs.AttemptID, "slot_id": gs.SlotID, "reason_code": nilIfEmpty(reason), "slot_freed": freed})
	if g.typ == wire.GrantTypeNativeRelease && gs.State == wire.GrantConsumed {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "native.released", brokerActor, map[string]any{"grant_id": gs.GrantID,
			"attempt_id": gs.AttemptID})
		m.ticketNote(ctx, requestID, fmt.Sprintf("Admin access request #%d: the temporary administrator's credential was released to the Windows prompt.", requestID))
	}
	if g.typ == wire.GrantTypeNativeRelease && gs.State == wire.GrantVoid && reason == "credential_dropped" {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "native.credential_dropped", brokerActor, map[string]any{"grant_id": gs.GrantID,
			"attempt_id": gs.AttemptID})
	}
	if g.typ == "techmode" && gs.State == wire.GrantVoid {
		// Technician Mode never started on the device: the lease the server started for it ends.
		_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = 'the device did not use the grant'
			where lease_uid = (select (statement::jsonb->'techmode'->>'lease_id') from jit_grants where id = $1::text::uuid) and device_id = $2
				and state <> 'ended'`, gs.GrantID, u.DeviceID)
		m.closeEndedTechmode(ctx, u.DeviceID)
	}
	m.reportEnd(ctx, de, brokerActor)
	if freed && de == nil {
		m.sendDecision(ctx, g.decisionID)
	}
	if spent {
		m.sendRequestState(ctx, requestID)
	}
	return nil
}

// ---------------------------------------------------------------- attempt_update

var attemptRank = map[wire.AttemptState]int{wire.AttemptObserved: 0, wire.AttemptVerified: 1, wire.AttemptWaiting: 2, wire.AttemptReady: 3,
	wire.AttemptReleased: 4, wire.AttemptCanceled: 5, wire.AttemptStale: 5, wire.AttemptExpired: 5}

// localAttemptID reports whether an attempt ID is the one a local automatic approval reports for its own request
// (section 5.2): `local:` and the request's local ID (C9).
func localAttemptID(attemptID, localID string) bool {
	return localIDRe.MatchString(localID) && attemptID == "local:"+localID
}

func (m *module) onAttemptUpdate(ctx context.Context, u *upCtx) error {
	var b wire.AttemptUpdate
	if err := json.Unmarshal(u.Env.Body, &b); err != nil || !localIDRe.MatchString(b.LocalID) ||
		!(promptIDRe.MatchString(b.AttemptID) || localAttemptID(b.AttemptID, b.LocalID)) {
		why := "ids"
		if err != nil {
			why = clip(err.Error(), 200)
		}
		m.event(ctx, u.DeviceID, u.ClientID, 0, "attempt.update_malformed", brokerActor, map[string]any{"why": why})
		return nil
	}
	reason := ""
	if b.ReasonCode != nil {
		reason = string(*b.ReasonCode)
	}
	msg := ""
	if b.Message != nil {
		msg = clip(*b.Message, 1000)
	}
	lease := ""
	if b.LeaseID != nil && localIDRe.MatchString(*b.LeaseID) {
		lease = *b.LeaseID
	}
	grantID := ""
	if b.GrantID != nil && isUUID(*b.GrantID) {
		grantID = *b.GrantID
	}
	var requestID int64
	var prev string
	err := m.a.DB.QueryRow(ctx, `select coalesce(request_id, 0), state from jit_attempts where device_id = $1 and attempt_id = $2`,
		u.DeviceID, b.AttemptID).Scan(&requestID, &prev)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// A local automatic approval reports its own attempt here (section 5.2): no server decision, no grant. So does a
		// native request's attempt (its ID came with the request) whose prompt closed before any attempt reached the
		// server: recorded, it keeps a later attempt for that prompt from getting a grant.
		var route string
		if m.a.DB.QueryRow(ctx, `select id, route from jit_requests where device_id = $1 and (local_id = $2 or $2 = any(local_ids))
			order by id desc limit 1`, u.DeviceID, b.LocalID).Scan(&requestID, &route) != nil {
			m.event(ctx, u.DeviceID, u.ClientID, 0, "attempt.update_unknown", brokerActor, map[string]any{"attempt_id": b.AttemptID})
			return nil
		}
		if _, err := m.a.DB.Exec(ctx, `insert into jit_attempts(attempt_id, device_id, client_id, request_id, local_id, route, state, reason_code,
				message, lease_uid) values($1, $2, $3, $4, $5, $6, $7, nullif($8, ''), nullif($9, ''), nullif($10, ''))
			on conflict (device_id, attempt_id) do nothing`, b.AttemptID, u.DeviceID, u.ClientID, requestID, b.LocalID, route, string(b.State),
			reason, msg, lease); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		// An attempt moves forward only; an ended one stays ended. The grant it names must be the attempt's own.
		if attemptRank[wire.AttemptState(prev)] > attemptRank[b.State] || endedAttemptState(prev) {
			return nil
		}
		if _, err := m.a.DB.Exec(ctx, `update jit_attempts set state = $3, reason_code = coalesce(nullif($4, ''), reason_code),
				message = coalesce(nullif($5, ''), message), lease_uid = coalesce(lease_uid, nullif($6, '')), updated_at = now()
			where device_id = $1 and attempt_id = $2 and (nullif($7, '') is null or grant_id is null or grant_id::text = $7)`,
			u.DeviceID, b.AttemptID, string(b.State), reason, msg, lease, grantID); err != nil {
			return err
		}
	}
	if prev != string(b.State) && (endedAttemptState(string(b.State)) || b.State == wire.AttemptReleased) {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "attempt.ended", brokerActor, map[string]any{"attempt_id": b.AttemptID,
			"state": b.State, "reason_code": nilIfEmpty(reason), "grant_id": nilIfEmpty(grantID), "lease_id": nilIfEmpty(lease)})
		if b.State == wire.AttemptCanceled && reason == "prompt_closed" {
			m.ticketNote(ctx, requestID, fmt.Sprintf("Admin access request #%d: the Windows prompt closed before the approval was used.", requestID))
		}
	}
	return nil
}

// ---------------------------------------------------------------- native_attempt

func (m *module) onNativeAttempt(ctx context.Context, u *upCtx) error {
	var n wire.NativeAttempt
	if err := json.Unmarshal(u.Env.Body, &n); err != nil || !promptIDRe.MatchString(n.AttemptID) || !promptIDRe.MatchString(n.PromptID) ||
		!sidRe.MatchString(n.Requester.SID) || !logonIDRe.MatchString(n.Requester.LogonID) {
		why := "ids"
		if err != nil {
			why = clip(err.Error(), 200)
		}
		m.event(ctx, u.DeviceID, u.ClientID, 0, "native.attempt_malformed", brokerActor, map[string]any{"why": why})
		return nil
	}
	if why := observationValid(&n.Observation); why != "" {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "native.attempt_malformed", brokerActor, map[string]any{"why": why})
		return nil
	}
	if !nativeAttemptClassValid(n.EvidenceClass) {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "native.attempt_malformed", brokerActor, map[string]any{"why": "native.evidence_class"})
		return nil
	}
	sanitizeObservation(&n.Observation)
	sanitizeHost(&n.Host)
	var requestID int64
	local := ""
	if n.LocalID != nil && localIDRe.MatchString(*n.LocalID) {
		local = *n.LocalID
		_ = m.a.DB.QueryRow(ctx, `select id from jit_requests where device_id = $1 and (local_id = $2 or $2 = any(local_ids)) order by id desc limit 1`,
			u.DeviceID, local).Scan(&requestID)
	}
	reason := ""
	if n.ReasonCode != nil {
		reason = string(*n.ReasonCode)
	}
	obs, _ := json.Marshal(n.Observation)
	host, _ := json.Marshal(n.Host)
	var prev string
	err := m.a.DB.QueryRow(ctx, `with old as (select state from jit_attempts where device_id = $2 and attempt_id = $1)
		insert into jit_attempts(attempt_id, device_id, client_id, request_id, local_id, route, state, prompt_id, evidence_class, host, observation,
			preview, reason_code, requester_sid, logon_id, session_id)
		values($1, $2, $3, nullif($4, 0), nullif($5, ''), 'native_uac', $6, $7, $8, $9::text::jsonb, $10::text::jsonb, $11, nullif($12, ''),
			$13, $14, $15)
		on conflict (device_id, attempt_id) do update set
			request_id = coalesce(jit_attempts.request_id, excluded.request_id), local_id = coalesce(jit_attempts.local_id, excluded.local_id),
			state = case when jit_attempts.state in ('canceled', 'stale', 'expired', 'released') then jit_attempts.state else excluded.state end,
			observation = excluded.observation, host = coalesce(jit_attempts.host, excluded.host), preview = excluded.preview,
			reason_code = coalesce(excluded.reason_code, jit_attempts.reason_code), updated_at = now()
		where jit_attempts.route = 'native_uac' and jit_attempts.prompt_id is not distinct from excluded.prompt_id
		returning coalesce((select state from old), '')`,
		n.AttemptID, u.DeviceID, u.ClientID, requestID, local, string(n.State), n.PromptID, string(n.EvidenceClass), string(host), string(obs),
		string(n.Preview), reason, n.Requester.SID, n.Requester.LogonID, int64(n.Requester.SessionID)).Scan(&prev)
	if errors.Is(err, pgx.ErrNoRows) {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "native.attempt_conflict", brokerActor, map[string]any{"attempt_id": n.AttemptID})
		return nil
	}
	if err != nil {
		return err
	}
	if prev == "" {
		m.event(ctx, u.DeviceID, u.ClientID, requestID, "native.attempt", brokerActor, map[string]any{"attempt_id": n.AttemptID,
			"prompt_id": n.PromptID, "state": n.State, "evidence_class": n.EvidenceClass, "prompt_kind": n.Observation.Kind,
			"preview": n.Preview, "verified": n.Host.Verified, "reason_code": nilIfEmpty(reason), "local_id": nilIfEmpty(local)})
	}
	return nil
}

// ---------------------------------------------------------------- workers: queries, unconfirmed, expiry

// queryGrants asks devices what became of attempt-bound grants that passed redeem_by without a grant_state (section
// 5.2 step 6): at most once a minute per grant, and for every such grant of a device when it reconnects (deviceID >
// 0, every set). A grant outlives its device (0153): one whose device was deleted has nobody to ask and is left out,
// since its null device_id would fail the scan, and a failed scan closes the rows, so every grant after it would go
// unasked.
func (m *module) queryGrants(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `update jit_grants set queried_at = now()
		where state = 'issued' and fate is null and slot_id is not null and redeem_by <= now() and device_id is not null
			and (($1::bigint = 0 and (queried_at is null or queried_at < now() - interval '1 minute')) or device_id = $1)
		returning id::text, device_id, attempt_id, slot_id::text`, deviceID)
	if err != nil {
		slog.Warn("jit grant queries", "err", err)
		return
	}
	type q struct {
		id, attempt, slot string
		device            int64
	}
	var list []q
	for rows.Next() {
		var x q
		var attempt, slot *string
		if rows.Scan(&x.id, &x.device, &attempt, &slot) == nil {
			x.attempt, x.slot = derefS(attempt), derefS(slot)
			list = append(list, x)
		}
	}
	rows.Close()
	for _, x := range list {
		m.send(x.device, wire.DownGrantQuery, wire.GrantQuery{GrantID: x.id, AttemptID: nilStr(x.attempt), SlotID: nilStr(x.slot)})
	}
}

func nilStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// expireDecisions ends decisions whose redemption window passed: a redeemable one expires (approval_expired); a
// reserved one whose grant never got an answer ends spent with execution_unconfirmed (section 5.2), and its grant
// counts as expired. A late grant_state is still recorded on the grant.
func (m *module) expireDecisions(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select id, coalesce(device_id, 0), state from jit_decisions
		where state in ('redeemable', 'reserved') and redeem_until <= now() order by id limit 500`)
	if err != nil {
		slog.Warn("jit decision expiry", "err", err)
		return
	}
	type d struct {
		id, device int64
		state      string
	}
	var list []d
	for rows.Next() {
		var x d
		if rows.Scan(&x.id, &x.device, &x.state) == nil {
			list = append(list, x)
		}
	}
	rows.Close()
	for _, x := range list {
		var de *decisionEnd
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			de = nil
			if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, x.device); err != nil {
				return err
			}
			var state string
			var until time.Time
			var holder *string
			if err := tx.QueryRow(ctx, `select coalesce(state, ''), redeem_until, slot_grant_id::text from jit_decisions where id = $1 for update`, x.id).
				Scan(&state, &until, &holder); err != nil {
				return err
			}
			if time.Now().Before(until) {
				return nil
			}
			var err error
			switch state {
			case "redeemable":
				de, err = m.endDecisionTx(ctx, tx, x.id, "expired", "approval_expired", "")
			case "reserved":
				if holder != nil {
					if _, err := tx.Exec(ctx, `update jit_grants set state = 'expired' where id = $1::text::uuid and state = 'issued' and fate is null`,
						*holder); err != nil {
						return err
					}
				}
				de, err = m.endDecisionTx(ctx, tx, x.id, "spent", "execution_unconfirmed", "")
			}
			return err
		})
		if err != nil {
			slog.Warn("jit decision expiry", "decision", x.id, "err", err)
			continue
		}
		m.reportEnd(ctx, de, systemActor)
	}
}
