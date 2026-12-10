package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Turning admin access off (contract D3, sections 4.1 and 4.3). When a device's effective RMM policy turns admin
// access off, the agent uninstalls the module: the server cancels what can no longer happen there, refuses new
// approvals, and accepts the broker's "retire" so that the next installation is trusted on first use.

// adminAccess is what the device's effective RMM policy says about admin access ("jit.enabled").
type adminAccess int

const (
	accessUnknown adminAccess = iota // no RMM bridge, or the policy could not be resolved
	accessOn
	accessOff
)

// adminAccessOffMessage is the 409 message (code admin_access_off) for approvals, Technician Mode, and renewals.
const adminAccessOffMessage = "Admin access is turned off for this device in its policy."

// canceledOffMessage is what the user sees on a request canceled because admin access was turned off.
const canceledOffMessage = "Admin access was turned off for this device."

// retiredDenyMessage is evaluation's answer for a device whose broker retired its key.
const retiredDenyMessage = "The admin access module was removed from this device."

// retiredLeaseDetails is the outcome of a lease the server still showed open when the broker retired.
const retiredLeaseDetails = "The admin access module was removed while the server still showed this lease open."

// offReason is the reason in events and revocations for what turning admin access off ended.
const offReason = "admin access was turned off for this device"

// accessFrom reads the PolicyJIT hook's answer: on or off only when the hook exists and answered without an error.
func accessFrom(hookSet, enabled bool, err error) adminAccess {
	switch {
	case !hookSet || err != nil:
		return accessUnknown
	case enabled:
		return accessOn
	}
	return accessOff
}

// policyAccess resolves the device's effective RMM policy through the bridge.
func policyAccess(ctx context.Context, deviceID int64) adminAccess {
	h := getHooks()
	if h.PolicyJIT == nil {
		return accessFrom(false, false, nil)
	}
	p, err := h.PolicyJIT(ctx, deviceID)
	return accessFrom(true, p.Enabled, err)
}

// adminAccessOff reports whether the device's policy is known to turn admin access off. An unknown policy counts as
// on: nothing is canceled or refused on a guess.
func adminAccessOff(ctx context.Context, deviceID int64) bool {
	return policyAccess(ctx, deviceID) == accessOff
}

// errAdminAccessOff is the 409 for approving, starting Technician Mode, and renewing while admin access is off.
func errAdminAccessOff() error {
	return errConflict(adminAccessOffMessage, "admin_access_off")
}

// ---------------------------------------------------------------- canceling (contract 4.1)

// offRequest is one request canceled because admin access was turned off.
type offRequest struct {
	ID, ClientID int64
}

// offScope is what cancelOffTx takes back: everything when admin access is off, only the native route's work when
// the policy turns jit.native_uac off (D27, review M2), or everything when the device moves to another client.
type offScope struct {
	route   wire.Route // "" for every route
	code    string     // the reason code of the requests it cancels and the approvals it revokes (a literal, see below)
	message string     // what the user sees on a canceled request
	why     string     // the reason in events and in what the server stores
	notice  string     // the reason a revoke frame carries: the device shows it to the user, so a phrase, never a code
	// keepClient, when set, takes back only requests and approvals of another client than this one (movedFrom).
	keepClient int64
}

// An offScope's code is a literal where the scope is declared: the cross test collects the reason codes a decision
// frame can carry from those literals (crossDecisionReasons).
var (
	allOff    = offScope{code: "policy_denied", message: canceledOffMessage, why: offReason, notice: offReason}
	nativeOff = offScope{route: wire.RouteNativeUAC, code: "policy_denied", message: nativeOffMessage, why: nativeOffReason,
		notice: nativeOffReason}
)

// nativeOffMessage is what the user sees on a native request canceled because the policy turned the route off.
const nativeOffMessage = "Approving from the Windows prompt was turned off for this device."

// nativeOffApproveMessage is the 409 for approving a native request while the policy keeps the route off.
const nativeOffApproveMessage = "Approving from the Windows prompt is turned off in this device's policy (jit.native_uac), so this request cannot be approved."

// nativeOffReason is the reason in events and revocations for what turning jit.native_uac off ended.
const nativeOffReason = "approval from the Windows prompt (jit.native_uac) was turned off for this device"

// cancelOffTx cancels, inside tx, the device's waiting requests and its approved Technician Mode requests whose grant
// is still unanswered, revokes its open approvals (redeemable or reserved decisions: their requests are canceled and
// their live attempts end), invalidates the unanswered grants of those requests, and ends the Technician Mode leases
// those requests started. The caller holds the broker row. It returns the canceled requests, the invalidated grants,
// and the ended decisions to report.
func (m *module) cancelOffTx(ctx context.Context, tx pgx.Tx, deviceID int64, scope offScope) ([]offRequest, []string, []*decisionEnd, error) {
	rows, err := tx.Query(ctx, `update jit_requests r set state = 'canceled', reason_code = $5, user_message = $2,
			version = version + 1, updated_at = now()
		where r.device_id = $1 and ($4::text = '' or r.route = $4) and ($6::int8 = 0 or r.client_id <> $6) and (r.state = any($3)
			or (r.state = 'approved' and exists(select 1 from jit_grants g where g.request_id = r.id and g.state = 'issued' and g.type = 'techmode')))
		returning r.id, r.client_id`, deviceID, scope.message, pendingStates, string(scope.route), scope.code, scope.keepClient)
	if err != nil {
		return nil, nil, nil, err
	}
	reqs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (offRequest, error) {
		var o offRequest
		return o, row.Scan(&o.ID, &o.ClientID)
	})
	if err != nil {
		return nil, nil, nil, err
	}
	ids := make([]int64, len(reqs))
	for i, r := range reqs {
		ids[i] = r.ID
	}
	rows, err = tx.Query(ctx, `select id, request_id from jit_decisions where device_id = $1 and state in ('redeemable', 'reserved')
		and ($2::text = '' or route = $2) and ($3::int8 = 0 or client_id <> $3) order by id`, deviceID, string(scope.route), scope.keepClient)
	if err != nil {
		return nil, nil, nil, err
	}
	type open struct{ id, request int64 }
	decisions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (open, error) {
		var o open
		var rid *int64
		err := row.Scan(&o.id, &rid)
		o.request = deref(rid)
		return o, err
	})
	if err != nil {
		return nil, nil, nil, err
	}
	var ends []*decisionEnd
	for _, d := range decisions {
		de, err := m.endDecisionTx(ctx, tx, d.id, "revoked", scope.code, scope.message)
		if err != nil {
			return nil, nil, nil, err
		}
		if de != nil {
			ends = append(ends, de)
			if d.request > 0 {
				ids = append(ids, d.request)
			}
		}
	}
	if len(ids) == 0 {
		return reqs, nil, ends, nil
	}
	rows, err = tx.Query(ctx, `update jit_grants set state = 'invalidated' where request_id = any($1) and state = 'issued' returning id::text`, ids)
	if err != nil {
		return nil, nil, nil, err
	}
	grants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, nil, err
	}
	// A Technician Mode lease started for a canceled request never began on the device.
	if _, err := tx.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = $2
		where request_id = any($1) and state <> 'ended'`, ids, scope.why); err != nil {
		return nil, nil, nil, err
	}
	return reqs, grants, ends, nil
}

// afterCancelOff tells the device what cancelOffTx ended and records it.
func (m *module) afterCancelOff(ctx context.Context, deviceID int64, reqs []offRequest, grants []string, ends []*decisionEnd, scope offScope) {
	for _, id := range grants {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": scope.notice, "urgent": true})
	}
	for _, r := range reqs {
		m.event(ctx, deviceID, r.ClientID, r.ID, "request.canceled", systemActor, map[string]any{"reason_code": scope.code,
			"why": scope.why})
		m.sendRequestState(ctx, r.ID)
	}
	for _, de := range ends {
		m.reportEnd(ctx, de, systemActor)
	}
}

// cancelOff cancels what can no longer happen on a device whose policy turns admin access off. It takes the broker
// row lock the grant issuer holds while it signs, so a grant being issued right now is either revoked here or
// refused by the issuer's final check (the request version moved). It returns how many requests it canceled.
func (m *module) cancelOff(ctx context.Context, deviceID int64) int {
	return m.cancelOffScope(ctx, deviceID, allOff)
}

// cancelOffScope is cancelOff for one scope: everything, or only the native route's work.
func (m *module) cancelOffScope(ctx context.Context, deviceID int64, scope offScope) int {
	var reqs []offRequest
	var grants []string
	var ends []*decisionEnd
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		var err error
		reqs, grants, ends, err = m.cancelOffTx(ctx, tx, deviceID, scope)
		return err
	})
	if err != nil {
		slog.Warn("jit cancel while admin access is off", "device", deviceID, "route", scope.route, "err", err)
		return 0
	}
	m.afterCancelOff(ctx, deviceID, reqs, grants, ends, scope)
	return len(reqs) + len(ends)
}

// offPassCap is the most devices one worker pass resolves the policy of. A pass continues after the last device the
// previous one checked, so every device is reached when more have waiting requests.
const offPassCap = 200

// cancelWhereOff is the worker pass of contract 4.1: for each device with waiting requests or unredeemed grants, it
// resolves the policy and, when the policy turns admin access off, cancels the requests and revokes every unredeemed
// grant (renewals and sign-ins included, not only those of a request).
func (m *module) cancelWhereOff(ctx context.Context) {
	m.mu.Lock()
	after := m.offCursor
	m.mu.Unlock()
	rows, err := m.a.DB.Query(ctx, `select device_id from (
			select device_id from jit_requests where state = any($2)
			union
			select device_id from jit_grants where state = 'issued' and device_id is not null
			union
			select device_id from jit_decisions where state in ('redeemable', 'reserved') and device_id is not null
		) x where device_id > $1 order by device_id limit $3`, after, pendingStates, offPassCap)
	if err != nil {
		slog.Warn("jit admin access off pass", "err", err)
		return
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		slog.Warn("jit admin access off pass", "err", err)
		return
	}
	next := int64(0) // start over next time
	if len(devices) == offPassCap {
		next = devices[len(devices)-1]
	}
	m.mu.Lock()
	m.offCursor = next
	m.mu.Unlock()
	unknown := 0
	for _, id := range devices {
		if ctx.Err() != nil {
			return
		}
		if m.applyPolicyOff(ctx, id) {
			unknown++
		}
	}
	if unknown > 0 && getHooks().PolicyJIT != nil {
		slog.Warn("jit admin access off pass: some device policies could not be resolved; their requests stay", "devices", unknown)
	}
}

// applyPolicyOff takes back what the device's policy no longer allows: everything when it turns admin access off, the
// native route's waiting requests and open approvals when it turns only jit.native_uac off (D27, review M2). It
// reports whether the policy could not be resolved; then nothing is canceled on a guess.
func (m *module) applyPolicyOff(ctx context.Context, deviceID int64) (unknown bool) {
	h := getHooks()
	if h.PolicyJIT == nil {
		return true
	}
	p, err := h.PolicyJIT(ctx, deviceID)
	switch accessFrom(true, p.Enabled, err) {
	case accessOff:
		m.cancelOff(ctx, deviceID)
		m.revokeGrants(ctx, deviceID, 0, 0, offReason)
	case accessUnknown:
		return true
	default:
		if !p.NativeUAC {
			m.cancelOffScope(ctx, deviceID, nativeOff)
		}
	}
	return false
}

// refuseRequestOff answers a request that arrived from a device whose policy turns admin access off: canceled, as
// the waiting ones are. It is not recorded as a request; the event names it.
func (m *module) refuseRequestOff(ctx context.Context, u *upCtx, localID, kind string) {
	m.event(ctx, u.DeviceID, u.ClientID, 0, "request.canceled", brokerActor, map[string]any{"local_id": localID, "kind": kind,
		"reason_code": "policy_denied", "why": "admin access is turned off in the device's policy"})
	m.send(u.DeviceID, "request_state", map[string]any{"local_id": localID, "request_id": nil, "state": "canceled",
		"user_message": canceledOffMessage, "reason_code": "policy_denied", "cooldown_until": nil, "expires_at": nil})
}

// ---------------------------------------------------------------- retire (contract 4.3)

type retireBody struct {
	Reason string `json:"reason"`
}

// retireCheck judges a retire envelope by the broker record alone: "accept" (the policy is checked next), "ignore"
// (the broker already retired), or "refuse" with why.
func retireCheck(state string, hasPendingKey, fromPendingKey bool, reason string) (verdict, why string) {
	switch {
	case fromPendingKey:
		return "refuse", "signed with a changed key that is not accepted yet"
	case state == "retired":
		return "ignore", ""
	case state != "approved":
		return "refuse", "the broker key is " + state
	case hasPendingKey:
		return "refuse", "a changed key is waiting for a technician"
	case reason != "uninstall":
		return "refuse", "unknown reason"
	}
	return "accept", ""
}

// retireMaxSkew is how far a retire's "at" may be from the server's clock. Its key is deleted right after, so nothing
// later consumes its seq: a withheld retire must not stay acceptable.
const retireMaxSkew = 10 * time.Minute

// retireRecent reports whether a retire envelope's time is present, RFC 3339, and within retireMaxSkew of now.
func retireRecent(at string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return false
	}
	d := now.Sub(t)
	return d <= retireMaxSkew && d >= -retireMaxSkew
}

// retirePolicyRefusal says why the policy refuses a retire, or "": only a policy known to turn admin access off
// accepts it.
func retirePolicyRefusal(a adminAccess) string {
	switch a {
	case accessOff:
		return ""
	case accessOn:
		return "the device's policy turns admin access on"
	}
	return "the device's policy could not be read"
}

// retiredLease is a lease the server still showed open when the broker retired.
type retiredLease struct {
	ID, ClientID          int64
	RequestID, TechmodeID *int64
	UID, Kind, Prev       string
}

// onRetire handles a broker's retire envelope. Accepted, the broker record becomes retired, and what the module
// held on the device ends: waiting requests are canceled, issued grants revoked, leases the server still shows open
// closed as unverified, and Technician Mode leases ended. The server answers key_status retired before handleUp
// acknowledges the envelope. A refused retire is acknowledged and recorded; a repeated one is acknowledged only.
func (m *module) onRetire(ctx context.Context, u *upCtx) error {
	var body retireBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	body.Reason = clip(body.Reason, 40)
	b := u.Broker
	refuse := func(why string) error {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.retire_refused", brokerActor, map[string]any{"reason": why,
			"retire_reason": body.Reason, "key_id": b.KeyID, "pending_key": u.Pending})
		return nil
	}
	verdict, why := retireCheck(b.State, b.PendingKeyID != "", u.Pending, body.Reason)
	switch {
	case verdict == "ignore":
		return nil
	case !retireRecent(u.Env.At, time.Now()):
		return refuse("the retire is not recent")
	case verdict == "refuse":
		return refuse(why)
	}
	// The policy is read before the broker row is locked and is not part of it: a flip in between is a known, narrow window.
	if why := retirePolicyRefusal(policyAccess(ctx, u.DeviceID)); why != "" {
		return refuse(why)
	}

	var reqs []offRequest
	var grants []string
	var ends []*decisionEnd
	var leases []retiredLease
	var techmodeEnded int
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// The issuer holds this row while it signs: once the record is retired, nothing more is issued.
		var state, keyID, pendingKeyID string
		if err := tx.QueryRow(ctx, `select state, key_id, coalesce(pending_key_id, '') from jit_brokers where device_id = $1 for update`,
			u.DeviceID).Scan(&state, &keyID, &pendingKeyID); err != nil {
			return err
		}
		if keyID != b.KeyID {
			return errRetireRefused("the broker key changed meanwhile")
		}
		switch verdict, why := retireCheck(state, pendingKeyID != "", false, body.Reason); verdict {
		case "ignore":
			return errRetireIgnored
		case "refuse":
			return errRetireRefused(why)
		}
		if _, err := tx.Exec(ctx, `update jit_brokers set state = 'retired', retired_at = now(), first_use_after_retire = true, updated_at = now()
			where device_id = $1`, u.DeviceID); err != nil {
			return err
		}
		var err error
		if reqs, grants, ends, err = m.cancelOffTx(ctx, tx, u.DeviceID, allOff); err != nil {
			return err
		}
		outcome, _ := json.Marshal(map[string]any{"verified": false, "details": retiredLeaseDetails})
		rows, err := tx.Query(ctx, `with old as (select id, state from jit_leases where device_id = $1 and state in ('starting', 'active', 'closing')
				for update)
			update jit_leases l set state = 'closure_unverified', closed_at = coalesce(l.closed_at, now()), verified = false, outcome = $2::text::jsonb,
				disposal_state = 'intervention', disposal_since = coalesce(l.disposal_since, now()), updated_at = now()
			from old where l.id = old.id
			returning l.id, l.client_id, l.request_id, l.techmode_id, l.lease_uid, l.kind, old.state`, u.DeviceID, string(outcome))
		if err != nil {
			return err
		}
		if leases, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (retiredLease, error) {
			var l retiredLease
			return l, row.Scan(&l.ID, &l.ClientID, &l.RequestID, &l.TechmodeID, &l.UID, &l.Kind, &l.Prev)
		}); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = coalesce(ended_at, now()),
			end_reason = coalesce(end_reason, 'the admin access module was removed') where device_id = $1 and state <> 'ended'`, u.DeviceID)
		techmodeEnded = int(tag.RowsAffected())
		return err
	})
	var refused retireRefused
	switch {
	case errors.Is(err, errRetireIgnored):
		return nil
	case errors.As(err, &refused):
		return refuse(string(refused))
	case err != nil:
		return err
	}
	// Grants not tied to a canceled request (sign-ins, renewals, launches): the module that could redeem them is gone.
	m.revokeGrants(ctx, u.DeviceID, 0, 0, "the admin access module was removed")
	m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.retired", brokerActor, map[string]any{"key_id": b.KeyID, "reason": body.Reason,
		"requests_canceled": len(reqs), "grants_revoked": len(grants), "leases_closed": len(leases), "techmode_ended": techmodeEnded})
	m.afterCancelOff(ctx, u.DeviceID, reqs, grants, ends, allOff)
	for _, l := range leases {
		m.eventLease(ctx, u.DeviceID, l.ClientID, deref(l.RequestID), l.UID, "lease.closure_unverified", systemActor, map[string]any{"lease_id": l.UID,
			"kind": l.Kind, "verified": false, "retired": true, "previous_state": l.Prev, "details": retiredLeaseDetails})
		if l.RequestID != nil {
			m.ticketNote(ctx, *l.RequestID, fmt.Sprintf("Admin access for request #%d was closed without verified cleanup: the admin access module was removed from the device.", *l.RequestID))
		}
		m.resolveAlert(ctx, u.DeviceID, staleAlertKey(l.UID), "The admin access module was removed")
	}
	if len(leases) > 0 {
		var device string
		_ = m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname) from devices where id = $1`, u.DeviceID).Scan(&device)
		m.notify(Notice{Severity: "warning", Title: "Admin access leases closed without verified cleanup",
			Message: fmt.Sprintf("The admin access module was removed from %s while the server still showed %d lease(s) open. They are closed as unverified; "+
				"check the device for a leftover temporary administrator.", nonEmpty(device, "a device"), len(leases)),
			Device: device, ClientID: u.ClientID, DeviceID: u.DeviceID, Link: fmt.Sprintf("/c/%d/jit/leases", u.ClientID)})
	}
	m.resolveAlert(ctx, u.DeviceID, "jit:supervisor", "The admin access module was removed")
	m.resolveAlert(ctx, u.DeviceID, "jit:presence", "The admin access module was removed")
	m.resolveAlert(ctx, u.DeviceID, policyAlertKey, "The admin access module was removed")        // review W1T2-N1
	m.resolveAlert(ctx, u.DeviceID, labAlertKey, "The admin access module was removed")           // review W1B1-L1
	m.resolveAlert(ctx, u.DeviceID, staleLocalCapAlertKey, "The admin access module was removed") // review W1T3d4c-N2
	m.send(u.DeviceID, "key_status", map[string]any{"state": "retired"})
	return nil
}

// stalePins returns the server keys a broker's pins name that can no longer sign for it: neither active nor retiring
// in jit_keys (states, by key ID), so retired or unknown. An empty pin names no key. Each key is listed once.
func stalePins(policyKeyID, grantKeyID string, states map[string]string) []string {
	var stale []string
	for _, id := range []string{policyKeyID, grantKeyID} {
		if id == "" || slices.Contains(stale, id) {
			continue
		}
		if s := states[id]; s != "active" && s != "retiring" {
			stale = append(stale, id)
		}
	}
	return stale
}

// stalePinnedKeys reads the pins a register body names (JSON {policy_key_id, grant_key_id}; anything else names no
// key) and returns those stalePins finds.
func (m *module) stalePinnedKeys(ctx context.Context, q pgx.Tx, pinsJSON string) ([]string, error) {
	var p struct {
		PolicyKeyID string `json:"policy_key_id"`
		GrantKeyID  string `json:"grant_key_id"`
	}
	if json.Unmarshal([]byte(pinsJSON), &p) != nil || (p.PolicyKeyID == "" && p.GrantKeyID == "") {
		return nil, nil
	}
	rows, err := q.Query(ctx, `select key_id, state from jit_keys where key_id = any($1)`, []string{p.PolicyKeyID, p.GrantKeyID})
	if err != nil {
		return nil, err
	}
	states := map[string]string{}
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			rows.Close()
			return nil, err
		}
		states[id] = state
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return stalePins(p.PolicyKeyID, p.GrantKeyID, states), nil
}

// retireRefused carries why a retire was refused out of the transaction that found it.
type retireRefused string

func (r retireRefused) Error() string { return string(r) }

func errRetireRefused(why string) error { return retireRefused(why) }

var errRetireIgnored = errors.New("the broker already retired")
