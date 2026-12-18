package jit

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/jit/wire"
)

// Issuer is the only code that signs grants (section 5). It accepts nothing but the id of a decision record that is
// already committed, and re-checks everything right before signing: the approver's permission and client access
// (read again from the database), technician suspension, the broker key state, contract and boot, the halt switch,
// the current policy (hard denies, guardrails, rules that deny), platform refusals (D18), and the route the grant
// needs: certified on the device, with the adapter, identity, and enforcement profile the device reported (D22, D26).
// Every grant is a contract 2 grant, signed under itkj-jit-grant-v2; a module that did not register with proto 2 gets none (D31).
type Issuer struct{ m *module }

// refusal is a reason the issuer would not sign. Code is a reason category of section 3.1.
type refusal struct {
	Code    string
	Message string // for technicians
	// adminOff: the device's policy turns admin access off (contract 4.1). Endpoints answer 409 admin_access_off.
	adminOff bool
}

func (r *refusal) Error() string { return r.Message }

// UserMessage is the safe text for the endpoint.
func (r *refusal) UserMessage() string {
	if r.adminOff {
		return canceledOffMessage
	}
	switch r.Code {
	case "halted":
		return "Administrator access is paused by your IT support team."
	case "malware_detected":
		return "Administrator access is blocked while a threat is active."
	case "enforcement_unavailable":
		return "This device cannot enforce the controls this access needs."
	case "expired_grant", "changed_session", "approval_expired", "stale_attempt":
		return "The approval can no longer be used. Please ask again."
	case "update_required":
		return "The admin access module on this device needs an update. Please contact your IT support team."
	case "unsupported_route":
		return "This kind of administrator access is not available on this device."
	case "consumer_unverified":
		return "This Windows prompt could not be verified. Please contact your IT support team."
	case "program_unidentified", "program_unexamined":
		return "IT cannot approve this program from this prompt. Please contact your IT support team."
	case "native_route_held":
		return "Asking IT from a Windows prompt is paused on this device until IT checks it. Please contact your IT support team."
	}
	return "Administrator access could not be granted. Please contact your IT support team."
}

// userText is the endpoint text for a reason code the server refuses with.
func userText(code string) string { return (&refusal{Code: code}).UserMessage() }

func refuse(code, format string, args ...any) error {
	return &refusal{Code: code, Message: fmt.Sprintf(format, args...)}
}

type decisionRec struct {
	ID             int64
	ClientID       int64
	DeviceID       int64
	Kind           string
	RequestID      *int64
	RequestVersion *int
	TechmodeID     *int64
	ChallengeID    *string
	LeaseID        *int64
	ActorType      string
	UserID         *int64
	UserName       string
	Action         string
	RuleID         *int64
	RuleRevision   *int
	Minutes        *int
	Params         map[string]any
	GrantState     string
	// Contract 2 (D23): set for approvals of requests, which attempts redeem.
	State        *string
	RedeemUntil  *time.Time
	SlotID       *string
	Route        *string
	SlotGrantID  *string
	Continuation *string
	IntentID     *string
}

const decisionColumns = `id, coalesce(client_id, 0), coalesce(device_id, 0), kind, request_id, request_version, techmode_id,
	challenge_id::text, lease_id, actor_type, user_id, user_name, action, rule_id, rule_revision, minutes, params, grant_state,
	state, redeem_until, slot_id::text, route, slot_grant_id::text, continuation, intent_id::text`

func scanDecision(row pgx.Row) (*decisionRec, error) {
	dec := &decisionRec{}
	var params []byte
	if err := row.Scan(&dec.ID, &dec.ClientID, &dec.DeviceID, &dec.Kind, &dec.RequestID, &dec.RequestVersion, &dec.TechmodeID, &dec.ChallengeID,
		&dec.LeaseID, &dec.ActorType, &dec.UserID, &dec.UserName, &dec.Action, &dec.RuleID, &dec.RuleRevision, &dec.Minutes, &params,
		&dec.GrantState, &dec.State, &dec.RedeemUntil, &dec.SlotID, &dec.Route, &dec.SlotGrantID, &dec.Continuation, &dec.IntentID); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(params, &dec.Params)
	return dec, nil
}

// redeemedByAttempt reports whether a decision is an approval that the device redeems with an attempt (D23).
func (dec *decisionRec) redeemedByAttempt() bool {
	return dec.Kind == "request" || dec.Kind == "techmode_launch"
}

// attemptBind is the attempt a grant answers (D23): its id, the request local id it names, the decision's slot, its
// route and manifest digest, and on the native route the prompt and its verified host.
type attemptBind struct {
	AttemptID, LocalID, SlotID, ManifestDigest string
	Route                                      wire.Route
	Native                                     *wire.AttemptNative
	// Original: the attempt the request itself named (native: the prompt whose Yes sent the request), as opposed to a
	// fresh attempt that reuses the decision (section 11.6). Only the original may continue automatically.
	Original bool
}

// portalApp is what the broker binds for a portal launch of an application item (C13): the item's pinned digest
// (lowercase; "" when it pins none) and its exact arguments. ok is false when no application item has the ID.
func portalApp(cfg *config, itemID string) (sum, args string, ok bool) {
	for _, c := range cfg.Catalog {
		if c.ItemID != itemID || c.Kind != "app" {
			continue
		}
		if s, _ := c.Allowed["sha256"].(string); isSHA256(strings.ToLower(s)) {
			sum = strings.ToLower(s)
		}
		args, _ = c.Allowed["arguments"].(string)
		return sum, args, true
	}
	return "", "", false
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func ptr[T any](v T) *T { return &v }

// instanceID names this server installation in grants ("issuer").
func (m *module) instanceID(ctx context.Context) string {
	var id string
	if ok, _ := m.a.GetSetting(ctx, "jit.instance_id", &id); ok && id != "" {
		return id
	}
	id = newUUID()
	_, _ = m.a.DB.Exec(ctx, `insert into settings(key, value, updated_at) values('jit.instance_id', to_jsonb($1::text), now())
		on conflict (key) do nothing`, id)
	_, _ = m.a.GetSetting(ctx, "jit.instance_id", &id)
	return id
}

// requiredPerm is the permission a decision's technician must still hold when the grant is signed.
func requiredPerm(kind string) string {
	switch kind {
	case "request":
		return "jit.approve"
	case "renewal":
		return "" // decided by the lease's kind in buildRenewal
	}
	return "jit.technician"
}

// Issue signs and sends the grant for a committed decision that no attempt redeems: Technician Mode, sign-in,
// unlock, and renewal. It returns a *refusal when a check fails; the decision is then marked refused and never
// retried. Approvals of requests are redeemed through attempts (attempts.go, issueAttemptTx).
func (is *Issuer) Issue(ctx context.Context, decisionID int64) (string, error) {
	m := is.m
	var deviceID int64
	if err := m.a.DB.QueryRow(ctx, `select coalesce(device_id, 0) from jit_decisions where id = $1`, decisionID).Scan(&deviceID); err != nil {
		return "", err
	}
	// D26: the grant waits for the device to acknowledge the newest policy, at most policyAckWait, before anything is
	// locked or signed. Issue runs from a technician's request, never from the device's own connection.
	why, err := m.awaitPolicyAck(ctx, deviceID, grantAckWait)
	if err != nil {
		return "", err
	}
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The broker row first (the lock order of the lifecycle): a halt, key change, digest block, or cancellation that
	// revokes grants takes the same lock, so it either waits for this grant and revokes it, or commits first and is
	// seen by the final check below.
	if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
		return "", err
	}
	dec, err := scanDecision(tx.QueryRow(ctx, `select `+decisionColumns+` from jit_decisions where id = $1 for update`, decisionID))
	if err != nil {
		return "", err
	}
	if dec.DeviceID != deviceID {
		return "", errors.New("jit: the decision's device changed while it was issued")
	}
	if dec.redeemedByAttempt() {
		return "", errors.New("jit: an approval of a request is redeemed by an attempt, not issued directly")
	}
	if dec.GrantState != "none" {
		return "", refuse("already_consumed", "this decision already has a grant outcome (%s)", dec.GrantState)
	}
	if dec.RequestID != nil {
		if _, err := tx.Exec(ctx, `select 1 from jit_requests where id = $1 for update`, *dec.RequestID); err != nil {
			return "", err
		}
	}
	g, after, err := is.build(ctx, dec, nil)
	if err == nil {
		err = is.finalCheck(ctx, tx, dec, g)
	}
	if err == nil && why != "" {
		err = refuse("connectivity_required", "%s", why)
	}
	var ref *refusal
	if errors.As(err, &ref) {
		if _, err := tx.Exec(ctx, `update jit_decisions set grant_state = 'refused', grant_refusal = $2 where id = $1`, dec.ID, ref.Message); err != nil {
			return "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return "", err
		}
		m.event(ctx, dec.DeviceID, dec.ClientID, deref(dec.RequestID), "grant.refused", systemActor,
			map[string]any{"decision_id": dec.ID, "kind": dec.Kind, "code": ref.Code, "reason": ref.Message})
		return "", ref
	}
	if err != nil {
		return "", err
	}
	signed, err := is.record(ctx, tx, dec, g)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `update jit_decisions set grant_state = 'issued' where id = $1`, dec.ID); err != nil {
		return "", err
	}
	if after != nil {
		if err := after(tx); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	m.sendCommittedGrant(ctx, dec.DeviceID, g.GrantID, signed)
	is.issued(ctx, dec, g)
	return g.GrantID, nil
}

// issueAttemptTx builds, checks, signs, and records the grant that answers an attempt (D23, section 5.2), inside the
// caller's transaction, which holds the broker row, the decision, and the request. The caller sends the grant before
// it commits. A *refusal leaves everything as it was: the decision stays redeemable.
func (is *Issuer) issueAttemptTx(ctx context.Context, tx pgx.Tx, dec *decisionRec, att *attemptBind) (*wire.Grant, Signed, error) {
	g, _, err := is.build(ctx, dec, att)
	if err == nil {
		err = is.finalCheck(ctx, tx, dec, g)
	}
	if err != nil {
		return nil, Signed{}, err
	}
	signed, err := is.record(ctx, tx, dec, g)
	if err != nil {
		return nil, Signed{}, err
	}
	return g, signed, nil
}

// Precheck runs the issuer's checks for an approval of a request right after it is recorded, so the approver learns
// at once when no grant could be issued for it. It signs nothing.
func (is *Issuer) Precheck(ctx context.Context, decisionID int64) error {
	m := is.m
	dec, err := scanDecision(m.a.DB.QueryRow(ctx, `select `+decisionColumns+` from jit_decisions where id = $1`, decisionID))
	if err != nil {
		return err
	}
	g, _, err := is.build(ctx, dec, nil)
	if err != nil {
		return err
	}
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return is.finalCheck(ctx, tx, dec, g)
}

// record signs a grant under the grant v2 domain with the key the broker pinned and stores it.
func (is *Issuer) record(ctx context.Context, tx pgx.Tx, dec *decisionRec, g *wire.Grant) (Signed, error) {
	m := is.m
	b, err := m.loadBroker(ctx, dec.DeviceID)
	if err != nil {
		return Signed{}, err
	}
	gk, err := m.signingKey(ctx, "grant", b) // the key the broker pinned, until it takes a rotation
	if err != nil {
		return Signed{}, err
	}
	statement, err := json.Marshal(g)
	if err != nil {
		return Signed{}, err
	}
	signed := Sign(domainGrantV2, statement, gk.Priv)
	sig, _ := base64.StdEncoding.DecodeString(signed.Signature)
	redeemBy, err := time.Parse(time.RFC3339, g.RedeemBy)
	if err != nil {
		return Signed{}, err
	}
	var techID *int64
	if g.Technician != nil {
		techID = &g.Technician.ID
	}
	route := ""
	if g.Route != nil {
		route = string(*g.Route)
	}
	if _, err := tx.Exec(ctx, `insert into jit_grants(id, decision_id, client_id, device_id, request_id, type, aud, boot_id, key_id, statement,
			signature, execution_seconds, redeem_by, lease_uid, technician_id, v, attempt_id, slot_id, route)
		values($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18::text::uuid, nullif($19, ''))`,
		g.GrantID, dec.ID, dec.ClientID, dec.DeviceID, g.RequestID, g.Type, g.Aud, g.BootID, gk.KeyID, statement, sig,
		g.ExecutionSeconds, redeemBy, g.LeaseID, techID, g.V, g.AttemptID, g.SlotID, route); err != nil {
		return Signed{}, err
	}
	return signed, nil
}

// issued records the event of a grant that was committed.
func (is *Issuer) issued(ctx context.Context, dec *decisionRec, g *wire.Grant) {
	is.m.event(ctx, dec.DeviceID, dec.ClientID, deref(dec.RequestID), "grant.issued", systemActor, map[string]any{"grant_id": g.GrantID,
		"decision_id": dec.ID, "type": g.Type, "execution_seconds": g.ExecutionSeconds, "redeem_by": g.RedeemBy, "aud": g.Aud,
		"boot_id": g.BootID, "policy_revision": g.PolicyRevision, "lease_id": g.LeaseID, "attempt_id": g.AttemptID, "slot_id": g.SlotID,
		"route": g.Route, "v": g.V})
}

// finalCheck re-reads, inside the issuing transaction, what can change at any moment: the broker key, halts, digest
// denies (emergency blocks and VirusTotal detections), and a QR sign-in challenge's state.
func (is *Issuer) finalCheck(ctx context.Context, tx pgx.Tx, dec *decisionRec, g *wire.Grant) error {
	// The challenge row stays locked until the grant is recorded: a cancellation from the device either lands first
	// and is refused here, or waits and then finds (and revokes) the issued grant.
	if dec.ChallengeID != nil {
		var state string
		if err := tx.QueryRow(ctx, `select state from jit_qr_challenges where id = $1::text::uuid and device_id = $2 for update`,
			*dec.ChallengeID, dec.DeviceID).Scan(&state); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return refuse("expired_grant", "the sign-in challenge no longer exists")
			}
			return err
		}
		if state != "approved" {
			return refuse("already_consumed", "the sign-in challenge is %s", state)
		}
	}
	var state, keyID string
	if err := tx.QueryRow(ctx, `select state, key_id from jit_brokers where device_id = $1`, dec.DeviceID).Scan(&state, &keyID); err != nil {
		return err
	}
	if state != "approved" || keyID != g.Aud {
		return refuse("authentication_required", "the device's JIT broker key changed")
	}
	var halted bool
	if err := tx.QueryRow(ctx, `select exists(select 1 from jit_halts where resumed_at is null and
		(scope_type = 'global' or (scope_type = 'client' and scope_id = $1) or (scope_type = 'device' and scope_id = $2)))`,
		dec.ClientID, dec.DeviceID).Scan(&halted); err != nil {
		return err
	}
	if halted {
		return refuse("halted", "admin access was halted")
	}
	// A hold on the device's native route (a mismatch, or first processes repeatedly unseen): no native release, and no
	// renewal of a native lease (review VN1), until a technician clears the hold (section 11.5).
	if g.Type == wire.GrantTypeNativeRelease || (g.Type == "renewal" && g.Route != nil && *g.Route == wire.RouteNativeUAC) {
		hold, err := nativeHoldOf(ctx, tx, dec.DeviceID)
		if err != nil {
			return err
		}
		if hold != nil {
			return refuse("native_route_held", "%s", nativeHeldIssueMessage(hold.Reason))
		}
	}
	if g.Operation != nil && g.Operation.SHA256 != nil {
		sum := *g.Operation.SHA256
		var blocked bool
		if err := tx.QueryRow(ctx, `select exists(select 1 from jit_blocked_digests where sha256 = $1 and (client_id is null or client_id = $2))`,
			sum, dec.ClientID).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return refuse("policy_denied", "the program was blocked")
		}
		if s, on := is.m.vtConfig(ctx); on {
			var flagged bool
			if err := tx.QueryRow(ctx, `select exists(select 1 from jit_reputation where sha256 = $1 and state = 'found' and malicious >= $2)`,
				sum, s.DenyAtMalicious).Scan(&flagged); err != nil {
				return err
			}
			if flagged && !is.m.repWaived(ctx, dec.DeviceID, sum) {
				return refuse("malware_detected", "VirusTotal flags the program as malicious")
			}
		}
	}
	return nil
}

// stillAllowed is the check every grant goes through, whatever produced it: the device is not isolated and has no
// active threat, nothing is halted, and when the grant names an operation, the current policy does not deny it (hard
// denies including identity blocklist entries, deny rules, blocked digests).
func stillAllowed(d *deviceCtx, b *broker, cfg *config, req *evalRequest, now time.Time) error {
	switch {
	case d.Isolated:
		return refuse("policy_denied", "the device is isolated")
	case d.ActiveThreats > 0:
		return refuse("malware_detected", "a threat is active on the device")
	case cfg.Halted:
		return refuse("halted", "admin access is halted (%s)", cfg.HaltScope)
	}
	if req != nil {
		if cur := evaluate(d, b, cfg, *req, now); cur.Action == "deny" {
			return refuse(nonEmpty(cur.ReasonCode, "policy_denied"), "current policy denies this (%s)", nonEmpty(cur.ReasonCode, "policy_denied"))
		}
	}
	return nil
}

// permissiveness orders evaluation results; a grant needs the current result to be at least as permissive as the one
// the decision was made on.
var permissiveness = map[string]int{"deny": 0, "security_review": 1, "support_approval": 2, "user_confirm": 3, "auto_approve": 4}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// grantEvidenceMaxAge and grantScanMaxAge bound, in a v2 grant, how old the evidence may be at the broker's last check
// and how old a scan of the exact content may be (section 5). The broker measures again for every attempt, so the
// evidence is minutes old at most; the native route's observation is read again at release.
const (
	grantEvidenceMaxAge       = 600
	grantNativeEvidenceMaxAge = 120
	grantScanMaxAge           = 600
)

// build runs the checks and assembles the grant. after runs inside the issuing transaction (deadline updates). For an
// approval of a request, att is the attempt the grant answers; nil only for Precheck, which signs nothing.
func (is *Issuer) build(ctx context.Context, dec *decisionRec, att *attemptBind) (*wire.Grant, func(pgx.Tx) error, error) {
	m := is.m
	if !slices.Contains([]string{"approve", "auto_approve", "user_confirm"}, dec.Action) {
		return nil, nil, refuse("policy_denied", "the decision does not approve anything")
	}
	d, err := m.loadDevice(ctx, dec.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, refuse("authentication_required", "the device no longer exists")
	}
	if err != nil {
		return nil, nil, err
	}
	if d.ClientID != dec.ClientID {
		return nil, nil, refuse("authentication_required", "the device moved to another client after the decision")
	}
	if d.Approval != "approved" {
		return nil, nil, refuse("authentication_required", "the device is not approved")
	}
	b, err := m.loadBroker(ctx, d.ID)
	if err != nil {
		return nil, nil, err
	}
	if b == nil || b.State != "approved" {
		return nil, nil, refuse("authentication_required", "the device's JIT broker key is not approved")
	}
	// Nothing is granted while the device's policy turns admin access off (contract 4.1), whatever the grant type.
	// Issue holds the broker row; the policy is not part of it, so a flip after this read is a known, narrow window.
	if adminAccessOff(ctx, d.ID) {
		return nil, nil, &refusal{Code: "policy_denied", Message: adminAccessOffMessage, adminOff: true}
	}
	// A module that speaks an older contract gets nothing until it is updated (D31).
	bv, err := loadBrokerV2(ctx, m.a.DB, d.ID)
	if err != nil {
		return nil, nil, err
	}
	if bv.needsUpdate() {
		return nil, nil, refuse("update_required", "%s", bv.refusalText())
	}
	if b.BootID == "" {
		return nil, nil, refuse("connectivity_required", "the device has not reported its boot yet")
	}
	if b.RevisionAcked <= 0 {
		return nil, nil, refuse("connectivity_required", "the device has not acknowledged a policy yet")
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Halted {
		return nil, nil, refuse("halted", "admin access is halted (%s)", cfg.HaltScope)
	}
	// Never beyond what the device enforces: a maximum raised since its acknowledged bundle would make it refuse.
	capToAcked(&cfg.Settings, b.AckedSettings)
	s := cfg.Settings

	var tech *auth.User
	switch dec.ActorType {
	case "technician":
		if dec.UserID == nil {
			return nil, nil, refuse("outside_technician_scope", "the approving technician no longer exists")
		}
		tech, err = auth.LoadUser(ctx, m.a.DB, *dec.UserID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, refuse("outside_technician_scope", "the approving technician is disabled or removed")
		}
		if err != nil {
			return nil, nil, err
		}
		if p := requiredPerm(dec.Kind); p != "" && !tech.Can(p) {
			return nil, nil, refuse("outside_technician_scope", "the approving technician no longer has %s", requiredPerm(dec.Kind))
		}
		if !tech.ClientAllowed(d.ClientID) {
			return nil, nil, refuse("outside_technician_scope", "the approving technician has no access to this client")
		}
		if m.suspended(ctx, tech.ID) {
			return nil, nil, refuse("outside_technician_scope", "the approving technician is suspended from admin access")
		}
	case "rule":
		if dec.Kind != "request" {
			return nil, nil, refuse("policy_denied", "only requests can be approved by a rule")
		}
	default:
		return nil, nil, refuse("policy_denied", "unknown decision actor")
	}

	now := time.Now().UTC()
	clientID, decisionID := d.ClientID, dec.ID
	g := &wire.Grant{V: wire.GrantVersion, GrantID: newUUID(), Nonce: randomB64(16), Issuer: m.instanceID(ctx), Aud: b.KeyID, DeviceID: d.ID,
		ClientID: &clientID, BootID: b.BootID, DecisionID: &decisionID, PolicyRevision: b.RevisionAcked, IssuedAt: now.Format(time.RFC3339),
		RedeemBy: now.Add(time.Duration(s.RedeemS) * time.Second).Format(time.RFC3339), ClosureGraceSeconds: s.ClosureGraceS,
		MaxLaunches: 1, ChildPolicy: ptr("none"), RequiredEnforcement: "baseline", Login: json.RawMessage("null"),
		Techmode: json.RawMessage("null")}
	if tech != nil {
		g.Technician = &wire.Technician{ID: tech.ID, Name: tech.Name}
	}
	minutes := 0
	if dec.Minutes != nil {
		minutes = *dec.Minutes
	}
	var after func(pgx.Tx) error

	if err := stillAllowed(d, b, cfg, nil, now); err != nil {
		return nil, nil, err
	}
	switch dec.Kind {
	case "request", "techmode_launch":
		// An approval of a request (or of a Technician Mode launch the technician confirmed or picked in the portal).
		if err := is.buildRequest(ctx, dec, d, b, bv, cfg, tech, g, minutes, now, att); err != nil {
			return nil, nil, err
		}
	case "techmode":
		if err := is.buildTechmode(ctx, dec, b, cfg, g, now); err != nil {
			return nil, nil, err
		}
		after = func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `update jit_techmode_leases set state = 'active' where id = $1 and state = 'starting'`, *dec.TechmodeID)
			return err
		}
	case "login", "unlock":
		if err := is.buildLogin(ctx, dec, b, cfg, tech, g, minutes, now); err != nil {
			return nil, nil, err
		}
	case "renewal":
		var err error
		if after, err = is.buildRenewal(ctx, dec, d, b, cfg, tech, g, minutes, now); err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, refuse("policy_denied", "unknown decision kind")
	}
	// The route must be certified on this device, with the adapter, identity, and enforcement profile it reported
	// (D22, D26); the grant binds all of them.
	if g.Route == nil {
		return nil, nil, refuse("unsupported_route", "the grant names no route")
	}
	rep, ok := bv.certified(*g.Route)
	if !ok {
		return nil, nil, refuse("unsupported_route", "the device does not report the %s route certified", *g.Route)
	}
	if *g.Route == wire.RouteNativeUAC && !rmmPolicyNative(ctx, dec.DeviceID) {
		return nil, nil, refuse("unsupported_route", "the device's RMM policy does not turn the native route on (jit.native_uac)")
	}
	adapter, identity, enforcement := rep.AdapterRev, rep.Identity, bv.Caps.Providers.Enforcement.Rev
	g.AdapterRev, g.Identity, g.EnforcementRev = &adapter, &identity, &enforcement
	g.ChildPolicyEnforced = bv.childPolicyEnforced(*g.Route)
	// A tenant that requires strict enforcement gets it on every grant, sign-ins and Technician Mode included (gap 41),
	// and the native route, where Windows starts the program, can never offer it.
	if cfg.Guard.RequireStrictDescendants {
		g.RequiredEnforcement = "strict"
	}
	if g.RequiredEnforcement == "strict" && (!bv.Caps.Providers.Enforcement.Strict || *g.Route == wire.RouteNativeUAC) {
		return nil, nil, refuse("enforcement_unavailable", "strict enforcement is required and the device cannot provide it on the %s route", *g.Route)
	}
	if g.ExecutionSeconds < 60 {
		return nil, nil, refuse("expired_grant", "less than a minute of access would remain")
	}
	return g, after, nil
}

func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (m *module) suspended(ctx context.Context, userID int64) bool {
	var on bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_technician_suspensions where user_id = $1 and lifted_at is null)`, userID).Scan(&on); err != nil {
		return true // unknown is not "allowed"
	}
	return on
}

func sessionOf(p *int) uint32 {
	if p == nil || *p < 0 {
		return 0
	}
	return uint32(*p)
}

// buildRequest builds the grant for an approval of a request: launch (managed_launch), task (fixed_task), or
// native_release (native_uac), bound to the attempt it answers (D23). With att nil (Precheck) it checks the approval
// without an attempt.
func (is *Issuer) buildRequest(ctx context.Context, dec *decisionRec, d *deviceCtx, b *broker, bv brokerV2, cfg *config, tech *auth.User,
	g *wire.Grant, minutes int, now time.Time, att *attemptBind) error {
	m := is.m
	if dec.RequestID == nil || dec.RequestVersion == nil {
		return refuse("policy_denied", "the decision names no request")
	}
	if dec.State == nil || *dec.State != "redeemable" {
		return refuse("already_consumed", "the approval is %s", derefS(dec.State))
	}
	if dec.RedeemUntil == nil || !now.Before(*dec.RedeemUntil) {
		return refuse("approval_expired", "the approval's redemption window has passed")
	}
	var r struct {
		state, kind, sha, manifest, sid, logon, local, bootID, route string
		decisionID                                                   *int64
		version                                                      int
		item                                                         *string
		params, evidence, result, native                             []byte
		session                                                      *int
		locals                                                       []string
		security                                                     bool
		source                                                       string
	}
	if err := m.a.DB.QueryRow(ctx, `select state, kind, sha256, manifest_digest, requester_sid, logon_id, local_id, boot_id, route, decision_id,
			version, item_id, params_raw, evidence, eval_result, native, session_id, local_ids, needs_security, coalesce(source, '')
		from jit_requests where id = $1`, *dec.RequestID).Scan(&r.state, &r.kind, &r.sha, &r.manifest, &r.sid, &r.logon, &r.local, &r.bootID,
		&r.route, &r.decisionID, &r.version, &r.item, &r.params, &r.evidence, &r.result, &r.native, &r.session, &r.locals, &r.security,
		&r.source); err != nil {
		return err
	}
	if r.state != "approved" || r.decisionID == nil || *r.decisionID != dec.ID || r.version != *dec.RequestVersion+1 {
		return refuse("already_consumed", "the request changed after the decision")
	}
	if dec.Route == nil || *dec.Route != r.route {
		return refuse("stale_attempt", "the decision's route is not the request's")
	}
	if tech != nil && !tech.Can("jit.security") {
		// approveSecurityWhy: security review, an unidentified prompt, or a command line not wholly shown (D21), also for
		// a request recorded before needs_security or those rules covered it.
		if why := approveSecurityWhy(r.security, r.native); why != "" {
			return refuse("outside_technician_scope", "%s", why)
		}
	}
	if r.bootID != "" && r.bootID != b.BootID {
		return refuse("changed_session", "the device restarted after the request")
	}
	route := wire.Route(r.route)
	var ev *Evidence
	if len(r.evidence) > 2 {
		ev = &Evidence{}
		if json.Unmarshal(r.evidence, ev) != nil {
			return refuse("bad_request", "the stored evidence is unreadable")
		}
	}
	var native *wire.NativeRequest
	if route == wire.RouteNativeUAC {
		native = &wire.NativeRequest{}
		if len(r.native) == 0 || json.Unmarshal(r.native, native) != nil {
			return refuse("bad_request", "the stored native prompt is unreadable")
		}
	}
	// Policy now, not policy then: a newer deny, halt, block, or guardrail wins over an older approval.
	// A portal launch is the catalog item itself (no evidence from the device to match against it).
	// The recheck sees the request as evaluation first did: its route, and for a native prompt the broker's report with
	// the opened file's evidence and digest (when the broker opened one).
	req := evalRequest{Kind: r.kind, SHA256: r.sha, Evidence: ev, RequesterSID: r.sid, ItemID: derefS(r.item), CollectedAt: now,
		FromCatalog: r.source == "portal", Route: route, Native: native}
	if r.sha != "" {
		if rep, ok := m.cachedReputation(ctx, r.sha); ok {
			req.Reputation = &rep // the latest answer, not the one stored with the request
		} else if ev != nil {
			req.Reputation = ev.Reputation
		}
	}
	ls := m.loadLifeSettings(ctx, d.ClientID)
	ls.AttemptGrantS = attemptGrantSeconds(ls, b)
	cur := evaluate(d, b, cfg, req, now)
	if native != nil {
		cur = nativeGuard(cur, native, ls)
	}
	if cur.Action == "deny" {
		return refuse(nonEmpty(cur.ReasonCode, "policy_denied"), "current policy denies this request (%s)", nonEmpty(cur.ReasonCode, "policy_denied"))
	}
	var orig EvalResult
	_ = json.Unmarshal(r.result, &orig)
	// The current result must allow at least what the decision relied on.
	switch dec.ActorType {
	case "rule":
		// A rule's decision stands only while the same revision of the same rule still approves it automatically.
		if (cur.Action != "auto_approve" && cur.Action != "user_confirm") || dec.RuleID == nil || dec.RuleRevision == nil ||
			cur.RuleID != *dec.RuleID || cur.RuleRevision != *dec.RuleRevision {
			return refuse("policy_denied", "the rule that approved this is no longer in force as it was (now: %s)", cur.Action)
		}
	case "technician":
		if cur.Action == "security_review" && (tech == nil || !tech.Can("jit.security")) {
			return refuse("outside_technician_scope", "current policy sends this to security review; the approver needs admin access security")
		}
		if permissiveness[cur.Action] < permissiveness["security_review"] {
			return refuse("policy_denied", "current policy no longer allows approving this")
		}
	}
	maxS := cfg.Settings.AppMaxS
	if orig.MaxSeconds > 0 {
		maxS = min(maxS, orig.MaxSeconds)
	}
	if cur.MaxSeconds > 0 {
		maxS = min(maxS, cur.MaxSeconds)
	}
	exec := maxS
	if minutes > 0 {
		exec = min(exec, minutes*60)
	}
	g.ChildPolicy = ptr(nonEmpty(orig.ChildPolicy, "none"))
	g.RequiredEnforcement = nonEmpty(orig.RequiredEnforcement, "baseline")
	if cur.RequiredEnforcement == "strict" || cfg.Guard.RequireStrictDescendants {
		g.RequiredEnforcement = "strict"
	}
	// A catalog item's kind fixes its route: an application item is a managed launch, a task item a fixed task.
	if r.item != nil {
		for i := range cfg.Catalog {
			if c := cfg.Catalog[i]; c.ItemID == *r.item {
				if want := map[string]wire.Route{"app": wire.RouteManagedLaunch, "task": wire.RouteFixedTask}[c.Kind]; want != route {
					return refuse("policy_denied", "the request's route does not match its catalog item")
				}
			}
		}
	}
	g.Route = &route
	switch route {
	case wire.RouteManagedLaunch:
		if why := b.platformRefused(); why != "" {
			return refuse("enforcement_unavailable", "%s", why)
		}
		g.Type, g.PrivilegeMode = "launch", "elevated_app"
	case wire.RouteFixedTask:
		g.Type, g.PrivilegeMode = "task", "task"
	case wire.RouteNativeUAC:
		if why := b.platformRefused(); why != "" {
			return refuse("enforcement_unavailable", "%s", why)
		}
		if r.kind != "app" {
			return refuse("unsupported_route", "only a program can be approved on the native route")
		}
		if hold, err := nativeHoldOf(ctx, is.m.a.DB, dec.DeviceID); err != nil {
			return err
		} else if hold != nil {
			return refuse("native_route_held", "%s", nativeHeldIssueMessage(hold.Reason))
		}
		g.Type, g.PrivilegeMode = wire.GrantTypeNativeRelease, "elevated_app"
	default:
		return refuse("unsupported_route", "requests cannot use the %s route", route)
	}
	if r.kind == "techmode_launch" {
		if route == wire.RouteNativeUAC {
			return refuse("unsupported_route", "a Technician Mode launch cannot use the native route")
		}
		lease, remaining, err := is.activeTechmode(ctx, dec.DeviceID, deref(dec.TechmodeID))
		if err != nil {
			return err
		}
		// The launch belongs to the lease: same user, logon, and session as the lease's request, and an item it lists.
		if err := is.matchesLease(ctx, deref(dec.TechmodeID), r.sid, r.logon, r.session, derefS(r.item)); err != nil {
			return err
		}
		// And it is confirmed by the technician who started Technician Mode, or by admin access security (review A2-17).
		var owner *int64
		if err := is.m.a.DB.QueryRow(ctx, `select technician_id from jit_techmode_leases where id = $1`, deref(dec.TechmodeID)).Scan(&owner); err != nil {
			return err
		}
		if tech == nil || (owner == nil || *owner != tech.ID) && !tech.Can("jit.security") {
			return refuse("outside_technician_scope", "only the technician who started this Technician Mode session, or admin access security, can launch in it")
		}
		exec = min(exec, remaining)
		g.LeaseID = &lease
	}
	g.ExecutionSeconds = exec
	requestVersion := int64(*dec.RequestVersion)
	g.RequestID, g.RequestVersion = dec.RequestID, &requestVersion
	local := r.local
	if len(r.locals) > 0 {
		local = r.locals[len(r.locals)-1]
	}
	if att != nil {
		local = att.LocalID // the caller checked that it is one of the request's
	}
	g.LocalID = &local
	g.Requester = &wire.GrantRequester{SID: r.sid, LogonID: r.logon, SessionID: sessionOf(r.session)}
	digest := r.manifest
	if digest == "" && att != nil {
		digest = att.ManifestDigest // a portal launch: the digest the broker measured for the intent (section 5.2)
	}
	op := &wire.Operation{ManifestVersion: wire.ManifestVersion, ItemID: r.item, Params: json.RawMessage("null")}
	if digest != "" {
		op.ManifestDigest = ptr(digest)
	}
	if r.sha != "" {
		op.SHA256 = ptr(r.sha)
	}
	switch {
	case native != nil:
		// What the manifest holds: the arguments whenever the prompt showed them; the working directory is the caller's.
		if native.Observation.Arguments != nil {
			op.Arguments = ptr(native.Observation.Arguments.Exact)
		}
	case ev != nil:
		op.Arguments = ptr(ev.Arguments.Exact)
		if ev.WorkingDir != "" {
			op.WorkingDir = ptr(ev.WorkingDir)
		}
	}
	// A portal launch of an application item (C13): the broker measured the catalog item itself, with the catalog's
	// arguments and no working folder, and binds the digest it found, so the grant names the item's pinned digest, its
	// arguments, and no working folder. An item without a pinned digest gives the server no digest to sign: it is
	// proposed from the Technician Mode palette instead, where the technician sees the file the device measured.
	if r.source == "portal" && route == wire.RouteManagedLaunch {
		sum, args, ok := portalApp(cfg, derefS(r.item))
		switch {
		case !ok:
			return refuse("policy_denied", "the catalog item is no longer available as an application")
		case sum == "":
			return refuse("unsupported_artifact", "an application item without a pinned digest is proposed from the Technician Mode palette, not launched from the portal")
		case r.sha != "" && sum != r.sha:
			return refuse("changed_artifact", "the catalog item's digest changed since the launch")
		}
		op.SHA256, op.Arguments, op.WorkingDir = ptr(sum), ptr(args), nil
	}
	// A task's params are always an object, {} when the item takes none; every other grant's are null (C1). The
	// manifest binds them that way, so a task signed with null would never match what the broker measures.
	if route == wire.RouteFixedTask {
		op.Params = json.RawMessage("{}")
		if len(r.params) > 0 && string(r.params) != "null" {
			if !isJSONObject(r.params) {
				return refuse("policy_denied", "the task's params are not an object")
			}
			op.Params = r.params
		}
	}
	g.Operation = op
	switch {
	case native != nil:
		// The guardrail's scan applies where a native prompt's file passed every check (delegation item 65 reads
		// identified as class_reason location_from_requester).
		class := native.EvidenceClass
		checked := native.ClassReason != nil && *native.ClassReason == wire.ClassLocationFromRequester
		g.Evidence = &wire.GrantEvidence{MaxAgeS: grantNativeEvidenceMaxAge, ScanMaxAgeS: grantScanMaxAge,
			RequireScan: cfg.Guard.RequireScan && checked, Class: &class}
	case route == wire.RouteManagedLaunch:
		g.Evidence = &wire.GrantEvidence{MaxAgeS: grantEvidenceMaxAge, ScanMaxAgeS: grantScanMaxAge, RequireScan: cfg.Guard.RequireScan}
	case route == wire.RouteFixedTask:
		// The attempt measures the catalog item, not a file the broker scans: max_age_s bounds that measurement, no
		// scan is required, and there is no class (C1). A package a task installs is scanned by the broker's adapter
		// under the signed policy's guardrails, not on the grant's word.
		g.Evidence = &wire.GrantEvidence{MaxAgeS: grantEvidenceMaxAge, ScanMaxAgeS: grantScanMaxAge}
	}
	if att == nil {
		return nil // Precheck: everything that does not depend on the attempt
	}
	if att.Route != route {
		return refuse("stale_attempt", "the attempt's route is not the approval's")
	}
	attemptID, slotID := att.AttemptID, att.SlotID
	g.AttemptID, g.SlotID = &attemptID, &slotID
	// redeem_by: at most attempt_grant_s after issue, never past the decision's redemption window (section 5.2).
	redeemBy := now.Add(time.Duration(ls.AttemptGrantS) * time.Second)
	if dec.RedeemUntil.Before(redeemBy) {
		redeemBy = *dec.RedeemUntil
	}
	g.RedeemBy = redeemBy.UTC().Format(time.RFC3339)
	if native != nil {
		if att.Native == nil || !att.Native.Host.Verified {
			return refuse("consumer_unverified", "the prompt's host process is not verified")
		}
		// auto only while everything that allowed it at approval still does (review L4): the tenant setting and the
		// device's report are read again here, not taken from the decision.
		cont := wire.ContinuationUserYes
		if dec.Continuation != nil && *dec.Continuation == string(wire.ContinuationAuto) && att.Original &&
			nativeContinuation(ls, bv, native) == wire.ContinuationAuto {
			cont = wire.ContinuationAuto
		}
		h := att.Native.Host
		g.Native = &wire.GrantNative{PromptID: att.Native.PromptID, EvidenceClass: native.EvidenceClass, AuthS: ls.NativeAuthS,
			QuietS: ls.NativeQuietS, Continuation: cont,
			Consumer: wire.NativeConsumer{Image: h.Image, PID: h.PID, CreatedAt: h.CreatedAt, SessionID: h.SessionID}}
		g.LeaseID, g.MaxLaunches = nil, 1
	}
	return nil
}

func derefS(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// matchesLease refuses a Technician Mode launch whose requester or item is not the lease's.
func (is *Issuer) matchesLease(ctx context.Context, techmodeID int64, sid, logon string, session *int, itemID string) error {
	var lsid, llogon string
	var lsession *int
	var items []string
	if err := is.m.a.DB.QueryRow(ctx, `select coalesce(r.requester_sid, ''), coalesce(r.logon_id, ''), r.session_id, t.items
		from jit_techmode_leases t left join jit_requests r on r.id = t.request_id where t.id = $1`, techmodeID).
		Scan(&lsid, &llogon, &lsession, &items); err != nil {
		return err
	}
	sameSession := (session == nil) == (lsession == nil) && (session == nil || *session == *lsession)
	if lsid == "" || sid != lsid || !strings.EqualFold(logon, llogon) || !sameSession {
		return refuse("changed_session", "the launch is not from the Technician Mode lease's session")
	}
	if itemID == "" || !slices.Contains(items, itemID) {
		return refuse("outside_technician_scope", "the item is not part of this Technician Mode lease")
	}
	return nil
}

// activeTechmode returns the usable Technician Mode lease of a device (a specific one when id > 0) and its remaining
// seconds. A lease whose device stopped reporting presence cannot be used.
func (is *Issuer) activeTechmode(ctx context.Context, deviceID, id int64) (string, int, error) {
	var uid string
	var deadline time.Time
	var lost *time.Time
	err := is.m.a.DB.QueryRow(ctx, `select lease_uid, deadline, presence_lost_at from jit_techmode_leases
		where device_id = $1 and state = 'active' and ($2 = 0 or id = $2) and deadline > now() order by id desc limit 1`, deviceID, id).
		Scan(&uid, &deadline, &lost)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, refuse("expired_grant", "no active Technician Mode lease on the device")
	}
	if err != nil {
		return "", 0, err
	}
	if lost != nil {
		return "", 0, refuse("connectivity_required", "the device stopped reporting presence; Technician Mode is on hold")
	}
	return uid, int(time.Until(deadline).Seconds()), nil
}

func (is *Issuer) buildTechmode(ctx context.Context, dec *decisionRec, b *broker, cfg *config, g *wire.Grant, now time.Time) error {
	if dec.TechmodeID == nil {
		return refuse("policy_denied", "the decision names no Technician Mode lease")
	}
	if !cfg.Settings.Techmode {
		return refuse("policy_denied", "Technician Mode is turned off for this client")
	}
	if why := b.platformRefused(); why != "" {
		return refuse("enforcement_unavailable", "%s", why)
	}
	var uid, state, sid, logon string
	var session *int
	var items []string
	var convenience bool
	var deadline time.Time
	var requestID *int64
	var local string
	var locals []string
	err := is.m.a.DB.QueryRow(ctx, `select t.lease_uid, t.state, t.items, t.convenience, t.deadline, t.request_id,
			coalesce(r.requester_sid, ''), coalesce(r.logon_id, ''), r.session_id, coalesce(r.local_id, ''), coalesce(r.local_ids, '{}')
		from jit_techmode_leases t left join jit_requests r on r.id = t.request_id where t.id = $1`, *dec.TechmodeID).
		Scan(&uid, &state, &items, &convenience, &deadline, &requestID, &sid, &logon, &session, &local, &locals)
	if err != nil {
		return err
	}
	if state != "starting" {
		return refuse("already_consumed", "the Technician Mode lease is %s", state)
	}
	if convenience && !cfg.Settings.TechmodeConvenienceOK {
		return refuse("policy_denied", "the shared desktop convenience is not allowed for this client")
	}
	if !sidRe.MatchString(sid) {
		return refuse("changed_session", "the Technician Mode request has no valid requesting session")
	}
	g.Type, g.PrivilegeMode = "techmode", "technician_mode"
	g.Route = ptr(wire.RouteManagedLaunch) // Technician Mode runs as a temporary administrator with managed launches (D22)
	g.ExecutionSeconds = min(int(deadline.Sub(now).Seconds()), cfg.Settings.TechmodeMaxS)
	g.LeaseID = &uid
	g.RequestID = requestID
	// The hotkey request's local_id and requester (with its logon ID) are echoed (contract 4.3 techmode_request).
	if len(locals) > 0 {
		local = locals[len(locals)-1]
	}
	if local != "" {
		g.LocalID = &local
	}
	g.Requester = &wire.GrantRequester{SID: sid, LogonID: logon, SessionID: sessionOf(session)}
	if items == nil {
		items = []string{}
	}
	g.Techmode, _ = json.Marshal(map[string]any{"lease_id": uid, "items": items, "convenience": convenience, "pause_on_lock": true,
		"inactivity_seconds": cfg.Settings.InactivityS})
	return nil
}

func (is *Issuer) buildLogin(ctx context.Context, dec *decisionRec, b *broker, cfg *config, tech *auth.User, g *wire.Grant, minutes int, now time.Time) error {
	if dec.ChallengeID == nil {
		return refuse("policy_denied", "the decision names no sign-in challenge")
	}
	if !cfg.Settings.QRLogin {
		return refuse("policy_denied", "QR sign-in is turned off for this client")
	}
	if !rmmPolicyQR(ctx, b.DeviceID) {
		return refuse("policy_denied", "the device's RMM policy does not turn on QR sign-in")
	}
	if why := b.platformRefused(); why != "" {
		return refuse("enforcement_unavailable", "%s", why)
	}
	var local, surface, state, bootID string
	var session *int
	var approvedBy *int64
	var expires time.Time
	if err := is.m.a.DB.QueryRow(ctx, `select local_challenge_id, surface, state, boot_id, session_id, approved_by, expires_at
		from jit_qr_challenges where id = $1::text::uuid and device_id = $2`, *dec.ChallengeID, dec.DeviceID).
		Scan(&local, &surface, &state, &bootID, &session, &approvedBy, &expires); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse("expired_grant", "the sign-in challenge no longer exists")
		}
		return err
	}
	if state != "approved" || approvedBy == nil || dec.UserID == nil || *approvedBy != *dec.UserID {
		return refuse("already_consumed", "the sign-in challenge is %s", state)
	}
	if !now.Before(expires) {
		return refuse("expired_grant", "the sign-in challenge expired")
	}
	if bootID != b.BootID {
		return refuse("changed_session", "the device restarted after the challenge")
	}
	if surface != map[string]string{"login": "logon", "unlock": "unlock"}[dec.Kind] {
		return refuse("policy_denied", "the challenge surface does not match the decision")
	}
	g.RedeemBy = now.Add(time.Duration(cfg.Settings.QRLogonS) * time.Second).Format(time.RFC3339)
	g.PrivilegeMode = "technician_login"
	g.Route = ptr(wire.RouteTechnicianLogin)
	if dec.Kind == "login" {
		exec := cfg.Settings.LoginDefaultS
		if minutes > 0 {
			exec = minutes * 60
		}
		if exec > cfg.Settings.LoginMaxS {
			return refuse("policy_denied", "the sign-in may last at most %d minutes", cfg.Settings.LoginMaxS/60)
		}
		g.Type, g.ExecutionSeconds = "login", exec
		g.Login, _ = json.Marshal(map[string]any{"challenge_id": *dec.ChallengeID, "local_challenge_id": local, "surface": "logon",
			"session_id": session, "rights": []string{"interactive"}})
		return nil
	}
	// Unlock: only the existing temporary account of an active sign-in lease, never extending it.
	if dec.LeaseID == nil {
		return refuse("policy_denied", "unlock needs an active temporary sign-in")
	}
	var leaseUID, kind, state2 string
	var account []byte
	var deadline *time.Time
	var lost *time.Time
	var leaseSession *int
	var leaseTech *int64
	if err := is.m.a.DB.QueryRow(ctx, `select lease_uid, kind, state, account, deadline, presence_lost_at, session_id, technician_id from jit_leases
		where id = $1 and device_id = $2`, *dec.LeaseID, dec.DeviceID).Scan(&leaseUID, &kind, &state2, &account, &deadline, &lost, &leaseSession, &leaseTech); err != nil {
		return err
	}
	// Only the technician the sign-in belongs to unlocks it, or someone with admin access security (a takeover).
	if tech == nil || ((leaseTech == nil || *leaseTech != tech.ID) && !tech.Can("jit.security")) {
		return refuse("outside_technician_scope", "only the technician of this sign-in, or admin access security, can unlock it")
	}
	var acct struct {
		SID   string `json:"sid"`
		State string `json:"state"`
	}
	_ = json.Unmarshal(account, &acct)
	if kind != "login" || state2 != "active" || deadline == nil || !deadline.After(now) || !sidRe.MatchString(acct.SID) {
		return refuse("expired_grant", "the temporary sign-in is not active")
	}
	if lost != nil {
		return refuse("connectivity_required", "the device stopped reporting presence")
	}
	if session != nil && leaseSession != nil && *session != *leaseSession {
		return refuse("changed_session", "the locked session is not the temporary sign-in's session")
	}
	g.Type = "unlock"
	g.ExecutionSeconds = int(deadline.Sub(now).Seconds())
	g.LeaseID = &leaseUID
	g.Login, _ = json.Marshal(map[string]any{"challenge_id": *dec.ChallengeID, "local_challenge_id": local, "surface": "unlock",
		"lease_id": leaseUID, "account_sid": acct.SID, "session_id": session,
		// Approved by someone other than the sign-in's technician (with jit.security): the broker accepts it only so marked.
		"takeover": leaseTech == nil || *leaseTech != tech.ID})
	return nil
}

func (is *Issuer) buildRenewal(ctx context.Context, dec *decisionRec, d *deviceCtx, b *broker, cfg *config, tech *auth.User, g *wire.Grant,
	minutes int, now time.Time) (func(pgx.Tx) error, error) {
	if dec.LeaseID == nil || minutes <= 0 {
		return nil, refuse("policy_denied", "a renewal needs a lease and a duration")
	}
	var uid, kind, state, route, workload string
	var serverStart time.Time
	var deadline, techmodeMax *time.Time
	var lost *time.Time
	var requestID, techmodeID *int64
	// The cumulative cap counts from when the server first heard of the lease (or started the Technician Mode lease),
	// not from a start time the device reports (renewStartSQL).
	if err := is.m.a.DB.QueryRow(ctx, `select l.lease_uid, l.kind, l.state, coalesce(l.route, ''), `+renewStartSQL+`, l.deadline,
			l.presence_lost_at, l.request_id, l.techmode_id, coalesce(l.workload->>'state', ''), t.max_deadline
		from jit_leases l left join jit_techmode_leases t on t.id = l.techmode_id where l.id = $1 and l.device_id = $2`, *dec.LeaseID, dec.DeviceID).
		Scan(&uid, &kind, &state, &route, &serverStart, &deadline, &lost, &requestID, &techmodeID, &workload, &techmodeMax); err != nil {
		return nil, err
	}
	if err := renewBlocked(kind, state, workload); err != nil {
		return nil, err
	}
	// The hold on the device's native route covers renewals of its native leases too (review VN1).
	if kind == "native" || route == string(wire.RouteNativeUAC) {
		if hold, err := nativeHoldOf(ctx, is.m.a.DB, dec.DeviceID); err != nil {
			return nil, err
		} else if hold != nil {
			return nil, refuse("native_route_held", "%s", nativeHeldIssueMessage(hold.Reason))
		}
	}
	if lost != nil {
		return nil, refuse("connectivity_required", "the device stopped reporting presence")
	}
	// Renewing elevated work needs jit.approve; renewing a technician sign-in or Technician Mode needs jit.technician.
	need := map[string]string{"app": "jit.approve", "native": "jit.approve", "login": "jit.technician",
		"techmode": "jit.technician"}[kind]
	if tech == nil || need == "" || !tech.Can(need) {
		return nil, refuse("outside_technician_scope", "renewing this access needs %s", nonEmpty(need, "a technician"))
	}
	if kind == "login" || kind == "techmode" {
		// Still offered, still certified on this platform, and only by the technician it belongs to (or jit.security).
		if kind == "login" && !cfg.Settings.QRLogin {
			return nil, refuse("policy_denied", "QR sign-in is turned off for this client")
		}
		if kind == "login" && !rmmPolicyQR(ctx, dec.DeviceID) {
			return nil, refuse("policy_denied", "the device's RMM policy does not turn on QR sign-in")
		}
		if kind == "techmode" && !cfg.Settings.Techmode {
			return nil, refuse("policy_denied", "Technician Mode is turned off for this client")
		}
		if why := b.platformRefused(); why != "" {
			return nil, refuse("enforcement_unavailable", "%s", why)
		}
		var owner *int64
		if err := is.m.a.DB.QueryRow(ctx, `select coalesce(l.technician_id, t.technician_id) from jit_leases l
			left join jit_techmode_leases t on t.id = l.techmode_id where l.id = $1`, *dec.LeaseID).Scan(&owner); err != nil {
			return nil, err
		}
		if (owner == nil || *owner != tech.ID) && !tech.Can("jit.security") {
			return nil, refuse("outside_technician_scope", "only the technician this access belongs to, or admin access security, can renew it")
		}
	}
	// Elevated work: still allowed for its program, and never beyond the maximum the original decision allowed
	// (renewLimit, from evalResult).
	var evalResult []byte
	if requestID != nil && (kind == "app" || kind == "task" || kind == "native") {
		var sum, rkind, sid, rroute string
		var item *string
		var evRaw, nativeRaw []byte
		if err := is.m.a.DB.QueryRow(ctx, `select sha256, kind, requester_sid, item_id, evidence, eval_result, route, native
			from jit_requests where id = $1`, *requestID).Scan(&sum, &rkind, &sid, &item, &evRaw, &evalResult, &rroute, &nativeRaw); err != nil {
			return nil, err
		}
		var ev *Evidence
		if len(evRaw) > 2 {
			ev = &Evidence{}
			_ = json.Unmarshal(evRaw, ev)
		}
		req := &evalRequest{Kind: rkind, SHA256: sum, Evidence: ev, RequesterSID: sid, ItemID: derefS(item), CollectedAt: now,
			Route: wire.Route(rroute)}
		if req.Route == wire.RouteNativeUAC {
			req.Native = &wire.NativeRequest{}
			if len(nativeRaw) == 0 || json.Unmarshal(nativeRaw, req.Native) != nil {
				return nil, refuse("bad_request", "the stored native prompt is unreadable")
			}
		}
		if rep, ok := is.m.cachedReputation(ctx, sum); ok && sum != "" {
			req.Reputation = &rep
		}
		if err := stillAllowed(d, b, cfg, req, now); err != nil {
			return nil, err
		}
	}
	limit, err := renewLimit(kind, cfg.Settings, evalResult, serverStart, techmodeMax)
	if err != nil {
		return nil, err
	}
	exec := minutes * 60
	if used := int(now.Sub(serverStart).Seconds()); used+exec > limit {
		return nil, refuse("policy_denied", "the renewal would pass the maximum of %d minutes for this access", limit/60)
	}
	// A renewal only extends: it never ends access earlier than the deadline the device reported.
	if deadline != nil && now.Add(time.Duration(exec)*time.Second).Before(*deadline) {
		return nil, refuse("policy_denied", "the renewal would end the access earlier than its current deadline")
	}
	// A renewal runs on the lease's own route. On the native route it extends only the deadline of the work already
	// running: it never re-enables the account, sets or releases a credential, or needs a prompt (section 11.5).
	want, err := renewRoute(kind, route)
	if err != nil {
		return nil, err
	}
	g.Route = &want
	g.Type, g.PrivilegeMode = "renewal", map[string]string{"app": "elevated_app", "native": "elevated_app",
		"login": "technician_login", "techmode": "technician_mode"}[kind]
	g.ExecutionSeconds, g.LeaseID, g.RequestID = exec, &uid, requestID
	// The lease's deadline changes when the device reports it applied the renewal (lease report), not here.
	return func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update jit_leases set renewed_seconds = renewed_seconds + $2, updated_at = now() where id = $1`, *dec.LeaseID, exec)
		return err
	}, nil
}
