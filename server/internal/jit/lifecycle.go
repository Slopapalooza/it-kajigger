package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Contract 2 lifecycle (docs/jit-admin.md D23, D31, sections 5.2 and 11; docs/api/jit.md "Contract 2").
//
// An approval is a decision, not a grant: it is redeemable until redeem_until and has one slot. A grant is issued
// only for an attempt the device sends against the decision (attempts.go), and at most one unanswered grant holds the
// slot. The broker's grant_state is the only thing that gives the slot back; the first one for a grant is final.
//
// The request follows its decision: it stays "approved" while the decision is redeemable, reserved, or spent; a
// decision that expires unused makes it "expired" (approval_expired); a decision taken back makes it "canceled".
//
// Lock order, everywhere a decision changes: the broker row, then the decision, then the request.

// ---------------------------------------------------------------- the broker's contract and routes

// brokerV2 is what the server knows of a broker's contract (D31) and its capability report v2 (section 12).
type brokerV2 struct {
	Proto  int
	Caps   wire.Capabilities
	CapsOK bool // the stored report parsed as a capability report v2
	Lab    bool // the stored report is a lab certification build's and the server refuses lab builds (review B1)
}

// needsUpdate says whether the broker is issued nothing until it is replaced: it does not speak contract 2 (D31), or
// it is a lab build the server refuses (review B1). The checks under the broker's lock use it, as broker.updateRequired
// is used elsewhere.
func (bv brokerV2) needsUpdate() bool { return bv.Proto != wire.Proto || bv.Lab }

// refusalText is why the broker needs an update, for technicians.
func (bv brokerV2) refusalText() string {
	if bv.Proto == wire.Proto && bv.Lab {
		return "the device's admin access module is a lab certification build (matrix_rev " + bv.Caps.MatrixRev +
			"); this server refuses lab builds, so a release build must be installed"
	}
	return fmt.Sprintf("the device's admin access module speaks contract %d; it needs an update", bv.Proto)
}

type rowQueryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func loadBrokerV2(ctx context.Context, q rowQueryer, deviceID int64) (brokerV2, error) {
	var bv brokerV2
	var raw, osRaw []byte
	err := q.QueryRow(ctx, `select proto, capabilities, os from jit_brokers where device_id = $1`, deviceID).Scan(&bv.Proto, &raw, &osRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return bv, nil
	}
	if err != nil {
		return bv, err
	}
	if bv.Proto == wire.Proto {
		// The report as the policy code reads it (capabilities.go): only a readable v2 report certifies anything; an
		// unknown value that carries authority (a route state, an identity) or a missing route makes it unreadable.
		var os brokerOS
		_ = json.Unmarshal(osRaw, &os)
		caps, v, ok := readCapabilities(raw, os)
		bv.Caps, bv.CapsOK = caps, ok && v == 2
		bv.Lab = labRefusedRev(caps.MatrixRev)
	}
	return bv, nil
}

// routeIdentity is the identity each route runs as (D22). A device reporting another one is not trusted for it.
var routeIdentity = map[wire.Route]wire.Identity{
	wire.RouteFixedTask:       wire.IdentityBrokerTask,
	wire.RouteManagedLaunch:   wire.IdentityTempAccount,
	wire.RouteNativeUAC:       wire.IdentityTempAccount,
	wire.RouteTechnicianLogin: wire.IdentityTempLogin,
}

// certified returns the device's report for a route when the device speaks contract 2, is not a refused lab build, and
// reports the route certified, with an adapter revision and the route's own identity.
func (bv brokerV2) certified(r wire.Route) (wire.RouteReport, bool) {
	if bv.needsUpdate() || !bv.CapsOK {
		return wire.RouteReport{}, false
	}
	var rep wire.RouteReport
	switch r {
	case wire.RouteFixedTask:
		rep = bv.Caps.Routes.FixedTask
	case wire.RouteManagedLaunch:
		rep = bv.Caps.Routes.ManagedLaunch
	case wire.RouteNativeUAC:
		rep = bv.Caps.Routes.NativeUAC
	case wire.RouteTechnicianLogin:
		rep = bv.Caps.Routes.TechnicianLogin
	default:
		return rep, false
	}
	return rep, rep.State == wire.RouteCertified && rep.AdapterRev > 0 && rep.Identity == routeIdentity[r]
}

// childPolicyEnforced says whether the route can enforce a child policy on this device: only under the strict
// enforcement profile, and never on the native route, where Windows starts the program (section 5).
func (bv brokerV2) childPolicyEnforced(r wire.Route) bool {
	return bv.CapsOK && bv.Caps.Providers.Enforcement.Strict && r != wire.RouteNativeUAC
}

// sanitizeCapsRaw cuts the text of a v2 capability report to size before it is stored (the report is shown in the
// portal). Anything that is not a readable v2 report is passed on unchanged, and the store marks it unreadable. The
// report is re-encoded with the v2 type, so no v2 field is lost.
func sanitizeCapsRaw(raw json.RawMessage) json.RawMessage {
	var c wire.Capabilities
	if len(raw) == 0 || len(raw) > maxCapabilitiesBytes || json.Unmarshal(raw, &c) != nil || c.V != wire.CapabilitiesVersion {
		return raw
	}
	// A lab build stays one whatever the length of its matrix_rev (review W1B1-N2): "-lab" is tested before the cut.
	lab := isLabRev(c.MatrixRev)
	c.MatrixRev = clip(c.MatrixRev, 64)
	if lab && !isLabRev(c.MatrixRev) {
		c.MatrixRev = clip(c.MatrixRev, 60) + "-lab"
	}
	for _, rep := range []*wire.RouteReport{&c.Routes.FixedTask, &c.Routes.ManagedLaunch, &c.Routes.NativeUAC, &c.Routes.TechnicianLogin} {
		if rep.Reason != nil {
			rep.Reason = ptr(clip(*rep.Reason, 64))
		}
	}
	if len(c.Surfaces) > 64 {
		c.Surfaces = c.Surfaces[:64]
	}
	for i := range c.Surfaces {
		s := &c.Surfaces[i]
		s.Surface, s.Detected, s.Evidence = clip(s.Surface, 64), clip(s.Detected, 64), clip(s.Evidence, 64)
		if s.Alternative != nil {
			s.Alternative = ptr(clip(*s.Alternative, 64))
		}
	}
	c.Security.AppControl, c.Security.AppLocker, c.Security.Join = clip(c.Security.AppControl, 32), clip(c.Security.AppLocker, 32),
		clip(c.Security.Join, 32)
	c.Providers.Scan.Engine, c.Providers.Enforcement.Profile = clip(c.Providers.Scan.Engine, 32), clip(c.Providers.Enforcement.Profile, 32)
	out, err := json.Marshal(c)
	if err != nil {
		return raw
	}
	return out
}

// ---------------------------------------------------------------- contract 2 settings

// lifeSettings are the contract 2 settings the lifecycle needs (docs/jit-admin.md section 7.2), taken from the
// tenant's settings (config.go validates and clamps them; an unknown enumeration value reads as the strict choice).
type lifeSettings struct {
	AttemptGrantS      int
	NativeWaitS        int
	NativeAuthS        int
	NativeQuietS       int
	NativeUnidentified wire.NativeUnidentified
	NativeDisplayed    wire.NativeDisplayed
	NativeAutoContinue wire.NativeAutoContinue
}

func lifeSettingsOf(s Settings) lifeSettings {
	return lifeSettings{AttemptGrantS: s.AttemptGrantS, NativeWaitS: s.NativeWaitS, NativeAuthS: s.NativeAuthS, NativeQuietS: s.NativeQuietS,
		NativeUnidentified: s.NativeUnidentified, NativeDisplayed: s.NativeDisplayed, NativeAutoContinue: s.NativeAutoContinue}
}

func defaultLifeSettings() lifeSettings { return lifeSettingsOf(defaultSettings()) }

// strictLifeSettings is used when the settings cannot be read: every native choice at its strictest.
func strictLifeSettings() lifeSettings {
	s := defaultLifeSettings()
	s.NativeUnidentified, s.NativeDisplayed, s.NativeAutoContinue = wire.NativeUnidentifiedDeny, wire.NativeDisplayedDeny, wire.NativeAutoContinueOff
	return s
}

func (m *module) loadLifeSettings(ctx context.Context, clientID int64) lifeSettings {
	s, err := m.loadSettings(ctx, clientID)
	if err != nil {
		return strictLifeSettings()
	}
	return lifeSettingsOf(s)
}

// ---------------------------------------------------------------- decisions

// newDecision is a decision about a request. State is "redeemable" for an approval the device redeems with an
// attempt, "spent" for an approval the broker already acted on (a local decision), and "" for a denial.
type newDecision struct {
	ClientID, DeviceID, RequestID int64
	RequestVersion                int
	Kind                          string // request | techmode_launch
	TechmodeID                    *int64
	ActorType                     string // technician | rule | system
	UserID                        *int64
	UserName                      string
	Action                        string
	RuleID                        int64
	RuleRevision                  int
	Minutes                       int
	UserNote, InternalNote        string
	Idem                          *string
	State                         string
	Route                         string
	RedeemS                       int
	Continuation                  string // native route: user_yes | auto
	IntentID                      string // a Technician Mode launch chosen in the portal
}

func insertDecision(ctx context.Context, tx pgx.Tx, d newDecision) (int64, error) {
	var id int64
	err := tx.QueryRow(ctx, `insert into jit_decisions(client_id, device_id, kind, request_id, request_version, techmode_id, actor_type, user_id,
			user_name, action, rule_id, rule_revision, minutes, user_note, internal_note, idempotency_key, state, route, approved_at, redeem_until,
			slot_id, continuation, intent_id, ended_at)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, nullif($11, 0), nullif($12, 0), nullif($13, 0), $14, $15, $16, nullif($17, ''),
			nullif($18, ''), case when $17 <> '' then now() end,
			case when $17 = 'redeemable' then now() + $19::int * interval '1 second' end,
			case when $17 = 'redeemable' then gen_random_uuid() end, nullif($20, ''), nullif($21, '')::uuid,
			case when $17 in ('spent', 'revoked') then now() end)
		returning id`,
		d.ClientID, d.DeviceID, d.Kind, d.RequestID, d.RequestVersion, d.TechmodeID, d.ActorType, d.UserID, d.UserName, d.Action,
		d.RuleID, d.RuleRevision, d.Minutes, d.UserNote, d.InternalNote, d.Idem, d.State, d.Route, max(30, d.RedeemS), d.Continuation,
		d.IntentID).Scan(&id)
	return id, err
}

// redeemSeconds is how long an approval stays redeemable: the tenant's redeem_s, never more than the device
// acknowledged in its bundle.
func redeemSeconds(s Settings, b *broker) int {
	r := s.RedeemS
	if b != nil && b.AckedSettings != nil && b.AckedSettings.RedeemS > 0 && b.AckedSettings.RedeemS < r {
		r = b.AckedSettings.RedeemS
	}
	return r
}

// attemptGrantSeconds is how long after issue an attempt's grant may be redeemed: the tenant's attempt_grant_s, never
// more than the device acknowledged in its bundle, which it enforces (C14).
func attemptGrantSeconds(ls lifeSettings, b *broker) int {
	r := ls.AttemptGrantS
	if b != nil && b.AckedSettings != nil && b.AckedSettings.AttemptGrantS > 0 && b.AckedSettings.AttemptGrantS < r {
		r = b.AckedSettings.AttemptGrantS
	}
	return r
}

// endedAttempt is an attempt the server ended; the broker is told with attempt_state.
type endedAttempt struct {
	AttemptID, LocalID string
	State              wire.AttemptEnd
	Reason             string
}

// decisionEnd is what changed when a decision ended, to report once the transaction commits.
type decisionEnd struct {
	DecisionID, RequestID, DeviceID, ClientID int64
	State, Reason                             string
	RequestChanged                            bool
	Attempts                                  []endedAttempt
}

// endDecisionTx ends an open decision inside tx, whose caller holds the device's broker row. "expired" ends a
// redeemable decision whose window passed; "revoked" takes back a redeemable or reserved one; "spent" ends a reserved
// one (its grant was consumed, or its outcome never reported). The request follows (expired or canceled; a spent
// decision leaves it approved), and the decision's live attempts end. It returns nil when the decision was not open.
func (m *module) endDecisionTx(ctx context.Context, tx pgx.Tx, decisionID int64, state, reason, userMsg string) (*decisionEnd, error) {
	from := map[string][]string{"expired": {"redeemable"}, "revoked": {"redeemable", "reserved"}, "spent": {"redeemable", "reserved"}}[state]
	if from == nil {
		return nil, fmt.Errorf("jit: cannot end a decision as %q", state)
	}
	de := &decisionEnd{DecisionID: decisionID, State: state, Reason: reason}
	var requestID *int64
	err := tx.QueryRow(ctx, `update jit_decisions set state = $2, reason_code = nullif($3, ''), ended_at = now()
		where id = $1 and state = any($4) returning request_id, coalesce(device_id, 0), coalesce(client_id, 0)`, decisionID, state, reason, from).
		Scan(&requestID, &de.DeviceID, &de.ClientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	de.RequestID = deref(requestID)
	if de.RequestID > 0 && state != "spent" {
		next, code, msg := "expired", "approval_expired", "The approval was not used in time."
		if state == "revoked" {
			next, code, msg = "canceled", nonEmpty(reason, "policy_denied"), nonEmpty(userMsg, "The approval was withdrawn.")
		}
		tag, err := tx.Exec(ctx, `update jit_requests set state = $3, reason_code = $4, user_message = $5, version = version + 1, updated_at = now()
			where id = $1 and decision_id = $2 and state = 'approved'`, de.RequestID, decisionID, next, code, msg)
		if err != nil {
			return nil, err
		}
		de.RequestChanged = tag.RowsAffected() > 0
	}
	if state != "spent" {
		end, code := wire.AttemptEndExpired, "approval_expired"
		if state == "revoked" {
			end, code = wire.AttemptEndCanceled, nonEmpty(reason, "policy_denied")
		}
		rows, err := tx.Query(ctx, `update jit_attempts set state = $2, reason_code = $3, updated_at = now()
			where decision_id = $1 and state in ('observed', 'verified', 'waiting', 'ready') returning attempt_id, coalesce(local_id, '')`,
			decisionID, string(end), code)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			a := endedAttempt{State: end, Reason: code}
			if err := rows.Scan(&a.AttemptID, &a.LocalID); err != nil {
				rows.Close()
				return nil, err
			}
			de.Attempts = append(de.Attempts, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return de, nil
}

// reportEnd tells the device and the event trail what endDecisionTx changed. Call it after the commit.
func (m *module) reportEnd(ctx context.Context, de *decisionEnd, who actor) {
	if de == nil {
		return
	}
	kind := map[string]string{"expired": "decision.expired", "revoked": "decision.revoked", "spent": "decision.spent"}[de.State]
	if de.State == "spent" && de.Reason == "execution_unconfirmed" {
		kind = "decision.unconfirmed"
	}
	m.event(ctx, de.DeviceID, de.ClientID, de.RequestID, kind, who, map[string]any{"decision_id": de.DecisionID, "reason_code": nilIfEmpty(de.Reason)})
	m.sendDecision(ctx, de.DecisionID)
	for _, a := range de.Attempts {
		m.sendAttemptState(de.DeviceID, a.AttemptID, a.LocalID, a.State, a.Reason, "")
		m.event(ctx, de.DeviceID, de.ClientID, de.RequestID, "attempt.ended", who, map[string]any{"attempt_id": a.AttemptID,
			"state": a.State, "reason_code": a.Reason})
	}
	if de.RequestChanged {
		m.sendRequestState(ctx, de.RequestID)
		switch de.State {
		case "expired":
			m.ticketNote(ctx, de.RequestID, fmt.Sprintf("The approval of admin access request #%d expired before it was used.", de.RequestID))
		case "revoked":
			m.ticketNote(ctx, de.RequestID, fmt.Sprintf("The approval of admin access request #%d was withdrawn (%s).", de.RequestID,
				nonEmpty(de.Reason, "policy_denied")))
		}
	}
	if de.State == "spent" && de.Reason == "execution_unconfirmed" {
		m.ticketNote(ctx, de.RequestID, fmt.Sprintf("The device never said whether the approved work for request #%d ran; it may have run.",
			de.RequestID))
	}
}

// endDecision ends one decision in a transaction of its own (broker row, decision, request) and reports it.
func (m *module) endDecision(ctx context.Context, decisionID int64, state, reason, userMsg string, who actor) error {
	var deviceID int64
	if err := m.a.DB.QueryRow(ctx, `select coalesce(device_id, 0) from jit_decisions where id = $1`, decisionID).Scan(&deviceID); err != nil {
		return err
	}
	var de *decisionEnd
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		var err error
		de, err = m.endDecisionTx(ctx, tx, decisionID, state, reason, userMsg)
		return err
	})
	if err != nil {
		return err
	}
	m.reportEnd(ctx, de, who)
	return nil
}

// sendDecision tells the broker where a decision stands (section 4.4 "decision"), once for every local id of its
// request. It authorizes nothing: only a signed grant does.
func (m *module) sendDecision(ctx context.Context, decisionID int64) {
	var deviceID, clientID, requestID int64
	var state, route, actorType, userName, local, userMsg string
	var locals []string
	var approvedAt, redeemUntil *time.Time
	var slotID, reason *string
	var userID *int64
	var minutes *int
	var resRaw []byte
	err := m.a.DB.QueryRow(ctx, `select d.device_id, r.client_id, r.id, d.state, coalesce(d.route, r.route), d.actor_type, d.user_name, r.local_id,
			r.user_message, r.local_ids, d.approved_at, d.redeem_until, d.slot_id::text, d.reason_code, d.user_id, d.minutes, r.eval_result
		from jit_decisions d join jit_requests r on r.id = d.request_id where d.id = $1 and d.state is not null`, decisionID).
		Scan(&deviceID, &clientID, &requestID, &state, &route, &actorType, &userName, &local, &userMsg, &locals, &approvedAt, &redeemUntil,
			&slotID, &reason, &userID, &minutes, &resRaw)
	if err != nil {
		return
	}
	var res EvalResult
	_ = json.Unmarshal(resRaw, &res)
	s, err := m.loadSettings(ctx, clientID)
	if err != nil {
		return
	}
	exec := s.AppMaxS
	if res.MaxSeconds > 0 {
		exec = min(exec, res.MaxSeconds)
	}
	if minutes != nil && *minutes > 0 {
		exec = min(exec, *minutes*60)
	}
	bv, _ := loadBrokerV2(ctx, m.a.DB, deviceID)
	ds := wire.DecisionState(state)
	f := wire.Decision{RequestID: requestID, DecisionID: decisionID, State: ds, Route: wire.Route(route),
		ApprovedAt: rfc3339(approvedAt), RedeemUntil: rfc3339(redeemUntil), SlotID: slotID, Actor: actorType,
		Limits: wire.DecisionLimits{ExecutionSeconds: exec, ChildPolicy: nonEmpty(res.ChildPolicy, "none"),
			// Enforced only when the device can (strict profile, not the native route) and evaluation said so too.
			ChildPolicyEnforced: bv.childPolicyEnforced(wire.Route(route)) && res.ChildPolicyEnforced, MaxLaunches: 1}}
	if actorType == "technician" && userID != nil {
		f.Approver = &wire.Technician{ID: *userID, Name: userName}
	}
	if reason != nil {
		rc := wire.ReasonCode(*reason)
		f.ReasonCode = &rc
	}
	if userMsg != "" {
		f.UserMessage = &userMsg
	}
	ids := append([]string{local}, locals...)
	slices.Sort(ids)
	for _, l := range slices.Compact(ids) {
		f.LocalID = l
		m.send(deviceID, wire.DownDecision, f)
	}
}

func rfc3339(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// sendAttemptState ends an attempt on the device (section 4.4 "attempt_state"). It can only end one.
func (m *module) sendAttemptState(deviceID int64, attemptID, localID string, state wire.AttemptEnd, reason, msg string) {
	f := wire.AttemptStateFrame{AttemptID: attemptID, LocalID: localID, State: state}
	if reason != "" {
		rc := wire.ReasonCode(reason)
		f.ReasonCode = &rc
	}
	if msg != "" {
		f.Message = &msg
	}
	m.send(deviceID, wire.DownAttemptState, f)
}

// ---------------------------------------------------------------- the native route's rules

// nativeGuard applies the native route's rules (D28, section 11.7) on top of evaluation, whatever the rules say: a
// COM prompt and a class the route does not use are refused; unidentified and displayed prompts follow the tenant
// settings (native_class.go); and no automatic outcome stands, because automatic rules do not apply to the native
// route whatever the device reports (gate review C1 and its rerun ruling), so every native approval is a
// technician's.
func nativeGuard(res EvalResult, n *wire.NativeRequest, ls lifeSettings) EvalResult {
	nativeDetailsChecked(n) // a record stored before the server read unread details as unidentified
	step := func(subject, result, detail string) {
		res.Trace = append(res.Trace, TraceStep{Step: "native", Subject: subject, Result: result, Detail: detail})
	}
	if res.Action == "deny" {
		return res
	}
	denyWith := func(code, msg, subject, detail string) EvalResult {
		step(subject, "deny", detail)
		res.Action, res.ReasonCode, res.UserMessage = "deny", code, msg
		res.Trace = append(res.Trace, TraceStep{Step: "result", Subject: "deny", Result: "deny", Detail: code})
		return res
	}
	switch {
	case n.Observation.Kind == wire.PromptComClass:
		return denyWith("unsupported_route", "This kind of Windows prompt cannot be approved through Admin Access.", "com_class",
			"COM elevation is refused on the native route")
	case nativeClassValid(n) != "":
		return denyWith("program_unidentified", "Admin Access could not tell which program this prompt is for.", "evidence_class",
			"the class is not one the native route uses, or it has no class_reason")
	case n.EvidenceClass == wire.EvidenceUnidentified && ls.NativeUnidentified != wire.NativeUnidentifiedTechnician:
		return denyWith("program_unidentified", "Admin Access could not tell which program this prompt is for.", "native_unidentified",
			"the prompt is unidentified and native_unidentified is deny")
	case n.EvidenceClass == wire.EvidenceDisplayed && !nativeDisplayedAllowed(n, ls.NativeDisplayed):
		return denyWith("program_unexamined", "Admin Access could not examine this program, and your organization requires that.",
			"native_displayed", "the prompt is displayed, its class reason is not location_from_requester, and native_displayed is deny")
	}
	if res.Action == "auto_approve" || res.Action == "user_confirm" {
		step("native_auto_rules_off", "downgraded", "automatic approval is off for the native route: support approval")
		res.Action = "support_approval"
		res.Flags = append(res.Flags, "auto_blocked")
	}
	return res
}

// nativeContinuation is what the approver is told about how a native prompt continues (section 11.4): "auto" only
// when the tenant turned it on, the device reports it, and the user's own Yes sent the request.
func nativeContinuation(ls lifeSettings, bv brokerV2, n *wire.NativeRequest) wire.Continuation {
	rep, ok := bv.certified(wire.RouteNativeUAC)
	if ok && n != nil && n.SentByUser && ls.NativeAutoContinue == wire.NativeAutoContinueOn && rep.Continuation != nil &&
		*rep.Continuation == wire.ContinuationAuto {
		return wire.ContinuationAuto
	}
	return wire.ContinuationUserYes
}

// argsHidden says whether a command line is not wholly visible to an approver without jit.security (D21): cut,
// redacted, or displayed differently from the exact text.
func argsHidden(a *wire.ArgumentsEvidence) bool {
	return a != nil && (a.Redacted > 0 || a.Truncated || a.Display != a.Exact)
}

// nativeApproveSecurity says why approving a native prompt (raw, the stored record) needs a technician with
// jit.security, or "" when it does not:
//   - the record cannot be read;
//   - the prompt is unidentified, whatever its class reason, also when the server reads it that way because its
//     details were not read (nativeDetailsChecked, Fable's assessment ND-H1): nothing past its name says what it
//     starts;
//   - its command line was not read (observation.arguments null, ND-M1), which hides it from every approver; or it is
//     cut, redacted, or displayed differently from the exact text (D21).
func nativeApproveSecurity(raw []byte) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var n wire.NativeRequest
	if json.Unmarshal(raw, &n) != nil {
		return "the stored prompt cannot be read"
	}
	nativeDetailsChecked(&n)
	switch a := n.Observation.Arguments; {
	case n.EvidenceClass != wire.EvidenceDisplayed:
		return "nothing identifies the program this prompt is for"
	case a == nil:
		return "the prompt's command line was not read"
	case argsHidden(a):
		return "the prompt's command line is cut or redacted"
	}
	return ""
}

// approveSecurityWhy says why approving a request needs a technician with jit.security, from what was recorded with
// it, or "" when it does not: it was sent to security review (needsSecurity), or its native prompt (native, the stored
// record) needs it (nativeApproveSecurity), also for a request recorded before needs_security or these rules covered
// it. The approve handler (decideRequest) and the issuer refuse on it, and request rows show it as
// approve_needs_security (addApproveNeedsSecurity), so the three cannot drift. What current policy says when the
// grant is built (security_review) is checked by the issuer only: a row cannot know it without evaluating again.
func approveSecurityWhy(needsSecurity bool, native []byte) string {
	if needsSecurity {
		return "this request needs a technician with admin access security"
	}
	if why := nativeApproveSecurity(native); why != "" {
		return why + "; a technician with admin access security must approve it"
	}
	return ""
}

// approveNeedsSecurity is approveSecurityWhy as a yes or no.
func approveNeedsSecurity(needsSecurity bool, native []byte) bool {
	return approveSecurityWhy(needsSecurity, native) != ""
}

// sanitizeNative cuts the untrusted text of a native request (what the observer read from the prompt) to size.
func sanitizeNative(n *wire.NativeRequest) {
	sanitizeObservation(&n.Observation)
	sanitizeHost(&n.Host) // class_reason is a strict enumeration (wire.ClassReason): the parse already refused anything else
}

func sanitizeObservation(o *wire.Observation) {
	o.ReadAt, o.Reader = clip(o.ReadAt, 40), clip(o.Reader, 16)
	for _, p := range []**string{&o.ProgramName, &o.Publisher, &o.Origin, &o.Path, &o.CLSID} {
		if *p != nil {
			*p = ptr(clip(**p, 512))
		}
	}
	if a := o.Arguments; a != nil {
		a.Display = clip(a.Display, 4096) // exact is bound by grants: observationValid checks it, nothing changes it
	}
}

// The requester of a native prompt is the user signed in to its session, and the process that asked for elevation
// is not known (section 11.1): the only values a native request may carry.
const (
	nativeRequesterBasis = "session_user"
	nativeInitiator      = "unknown"
)

// nativeCommandLineMax is the longest command line a native request may carry, in UTF-16 units: Windows' own limit,
// which the contract names (docs/jit-admin.md section 11.3) and the broker's parser takes whole (review C15). It
// applies to the prompt's exact command line and to the file evidence of a native request, which carries the same
// line (H24), so a request the broker could read is never refused for its length after its native_attempt was taken.
const nativeCommandLineMax = 32767

// utf16Len is the length of s in UTF-16 units, as Windows measures a command line (valid UTF-8 assumed: an invalid
// byte counts as one unit, and the callers refuse invalid UTF-8 anyway).
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}

// observationValid checks the prompt's exact command line without changing it (review L1). A grant binds it, so a
// value the server could not store or compare as sent is refused, never rewritten: over the size limit, not valid
// UTF-8, or with a NUL (which no jsonb column takes, so it would stop the device's envelopes behind it).
func observationValid(o *wire.Observation) string {
	if a := o.Arguments; a != nil && (utf16Len(a.Exact) > nativeCommandLineMax || !utf8.ValidString(a.Exact) || strings.ContainsRune(a.Exact, 0)) {
		return "native.observation.arguments.exact"
	}
	return ""
}

func sanitizeHost(h *wire.HostFacts) {
	h.Image, h.CreatedAt, h.UserSID, h.Integrity = clip(h.Image, 512), clip(h.CreatedAt, 40), clip(h.UserSID, 100), clip(h.Integrity, 16)
	for _, p := range []**string{&h.Signer, &h.ParentImage, &h.ParentService} {
		if *p != nil {
			*p = ptr(clip(**p, 512))
		}
	}
}

// promptIDRe is the shape of attempt and prompt ids from the broker (UUIDs, but any short opaque id is accepted).
var promptIDRe = localIDRe

func isUUID(s string) bool { return uuidRe.MatchString(strings.ToLower(s)) && s == strings.ToLower(s) }
