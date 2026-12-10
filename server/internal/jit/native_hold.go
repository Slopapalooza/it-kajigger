package jit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The native route hold (gate review's rerun ruling; docs/jit-admin.md section 11.5, delegation item 68): after a
// native_mismatch, or a second native_first_process_unseen on a program prompt within 7 days (native_unseen.go), the
// server denies the device's native requests (native_route_held), issues no native_release grant and renews no native
// lease on it (VN1), and refuses to approve its waiting native requests, until a technician with jit.security clears
// the hold with a note. Setting the hold also takes back the device's issued native_release grants and revokes its
// open native approvals (redeemable or reserved; review V1), so no decision made before it can still be redeemed,
// during the hold or after it is cleared. Waiting requests stay: they may be approved after the clear.

const (
	holdReasonMismatch = "native_mismatch"
	holdReasonUnseen   = "first_process_unseen_repeated"
)

// holdCause says why a device's native route is held, for the technician's messages.
func holdCause(reason string) string {
	switch reason {
	case holdReasonMismatch:
		return "after a different program ran as administrator"
	case holdReasonUnseen:
		return "after the module twice within 7 days did not see which program ran as administrator"
	}
	return "until a technician checks the device"
}

// nativeHeldApproveMessage answers an approval while the device is held.
func nativeHeldApproveMessage(reason string) string {
	return "Windows prompts on this device are on hold " + holdCause(reason) +
		"; a technician with admin access security must check the device and clear the hold first"
}

// nativeHeldIssueMessage is the issuer's refusal while the device is held.
func nativeHeldIssueMessage(reason string) string {
	return "the device's native route is on hold " + holdCause(reason)
}

// nativeHeldRenewMessage answers a native lease's renewal while the device is held.
func nativeHeldRenewMessage(reason string) string {
	return "Windows prompts on this device are on hold " + holdCause(reason) +
		"; a technician with admin access security must check the device and clear the hold before a native lease is renewed"
}

// nativeHold is the open hold on a device's native route.
type nativeHold struct {
	ID        int64
	Since     time.Time
	Reason    string
	RequestID *int64
	LeaseUID  *string
	Image     *string
	SHA256    *string
	AlertKey  *string
}

// nativeHoldOf returns the device's open hold, or nil when its native route is not held.
func nativeHoldOf(ctx context.Context, q rowQueryer, deviceID int64) (*nativeHold, error) {
	h := &nativeHold{}
	err := q.QueryRow(ctx, `select id, held_at, reason, request_id, lease_uid, image, sha256, alert_key from jit_native_holds
		where device_id = $1 and cleared_at is null`, deviceID).
		Scan(&h.ID, &h.Since, &h.Reason, &h.RequestID, &h.LeaseUID, &h.Image, &h.SHA256, &h.AlertKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return h, nil
}

// nativeHeld says whether the device's native route is held. A database error counts as held (fail closed).
func (m *module) nativeHeld(ctx context.Context, deviceID int64) bool {
	h, err := nativeHoldOf(ctx, m.a.DB, deviceID)
	return err != nil || h != nil
}

// holdSpec is what a hold records: its reason, the lease and request that set it, what ran (a mismatch only), and the
// key of the alert that says why. OwnGrant is the mismatched lease's grant, which the mismatch spends rather than the
// hold.
type holdSpec struct {
	Reason    string
	RequestID int64
	LeaseUID  string
	OwnGrant  string
	Image     string
	SHA256    string
	AlertKey  string
}

// holdResult is what setting a hold changed: the hold's id (0 when the device was held already or the lease set a
// hold before), the native_release grants taken back, and the decisions revoked.
type holdResult struct {
	holdID  int64
	revoked []string
	ends    []*decisionEnd
}

// setHoldTx puts the hold on the device's native route inside the caller's transaction, which holds the broker row
// lock. When it sets the hold it takes back the native_release grants the device was issued and has not used, and
// revokes the device's open native decisions (native_route_held), other than the lease's own grant and decision, which
// a mismatch spends: the issuer refuses new grants while the hold stands.
func (m *module) setHoldTx(ctx context.Context, tx pgx.Tx, deviceID, clientID int64, h holdSpec) (holdResult, error) {
	var res holdResult
	// A lease sets the hold once: a hold a technician cleared is not set again by the same lease's later reports.
	err := tx.QueryRow(ctx, `insert into jit_native_holds(device_id, client_id, reason, request_id, lease_uid, image, sha256, alert_key)
		select $1, $2, $8, nullif($3, 0), nullif($4, ''), nullif($5, ''), nullif($6, ''), nullif($7, '')
		where $4 = '' or not exists (select 1 from jit_native_holds where device_id = $1 and lease_uid = $4)
		on conflict (device_id) where cleared_at is null do nothing returning id`,
		deviceID, clientID, h.RequestID, h.LeaseUID, h.Image, h.SHA256, h.AlertKey, h.Reason).Scan(&res.holdID)
	if errors.Is(err, pgx.ErrNoRows) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where device_id = $1 and type = 'native_release'
		and state = 'issued' and id::text <> $2 returning id::text`, deviceID, h.OwnGrant)
	if err != nil {
		return res, err
	}
	if res.revoked, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return res, err
	}
	// Review V1: an approval given before the hold must not be redeemable after it is cleared either.
	rows, err = tx.Query(ctx, `select id from jit_decisions where device_id = $1 and route = 'native_uac' and state in ('redeemable', 'reserved')
		and id not in (select decision_id from jit_grants where id::text = $2 and decision_id is not null) order by id`, deviceID, h.OwnGrant)
	if err != nil {
		return res, err
	}
	open, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return res, err
	}
	for _, id := range open {
		de, err := m.endDecisionTx(ctx, tx, id, "revoked", "native_route_held", userText("native_route_held"))
		if err != nil {
			return res, err
		}
		if de != nil {
			res.ends = append(res.ends, de)
		}
	}
	return res, nil
}

// reportHold sends what setting the hold changed, once its transaction committed: the revokes of the grants taken
// back, the event native.hold_set, and the ends of the decisions revoked. It reports whether a hold was set.
func (m *module) reportHold(ctx context.Context, deviceID, clientID int64, h holdSpec, res holdResult) bool {
	for _, id := range res.revoked {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": "Windows prompts on this device are on hold", "urgent": true})
	}
	if res.holdID == 0 {
		return false
	}
	ended := make([]int64, 0, len(res.ends))
	for _, de := range res.ends {
		ended = append(ended, de.DecisionID)
	}
	m.event(ctx, deviceID, clientID, h.RequestID, "native.hold_set", systemActor, map[string]any{"hold_id": res.holdID,
		"lease_id": nilIfEmpty(h.LeaseUID), "reason_code": h.Reason, "image": nilIfEmpty(h.Image), "sha256": nilIfEmpty(h.SHA256),
		"revoked": res.revoked, "decisions_revoked": ended})
	for _, de := range res.ends {
		m.reportEnd(ctx, de, systemActor)
	}
	return true
}

// holdFailed says loudly that a hold could not be recorded: the issuer and decide read it from the database.
func (m *module) holdFailed(ctx context.Context, deviceID int64, h holdSpec) {
	why := "A different program ran as administrator on this device"
	if h.Reason == holdReasonUnseen {
		why = "Twice within 7 days the module did not see which program ran as administrator from a Windows prompt on this device"
	}
	m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: "jit:native-hold-failed", Kind: "jit", Severity: "critical",
		Title:   "Admin access could not hold Windows prompts on this device",
		Message: why + ", and the server could not put its Windows prompts on hold. Check the device.",
		Notify:  true, Data: map[string]any{"lease_id": nilIfEmpty(h.LeaseUID), "reason_code": h.Reason}})
}

// holdNativeRoute puts the hold on the device's native route after a mismatch (or keeps the one already set); see
// setHoldTx. It reports whether this call set the hold.
func (m *module) holdNativeRoute(ctx context.Context, u *upCtx, requestID int64, leaseUID, ownGrant, image, sum, alertKey string) bool {
	h := holdSpec{Reason: holdReasonMismatch, RequestID: requestID, LeaseUID: leaseUID, OwnGrant: ownGrant, Image: image, SHA256: sum,
		AlertKey: alertKey}
	var res holdResult
	// Retried once on a deadlock with a client change or a delete of the device (review W1M2-N1): the alert below is
	// for a hold the server really could not store.
	err := beginRetried(ctx, m.a.DB, "native hold", func(tx pgx.Tx) error {
		res = holdResult{}
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, u.DeviceID); err != nil {
			return err
		}
		var err error
		res, err = m.setHoldTx(ctx, tx, u.DeviceID, u.ClientID, h)
		return err
	})
	if err != nil {
		m.holdFailed(ctx, u.DeviceID, h)
		return false
	}
	return m.reportHold(ctx, u.DeviceID, u.ClientID, h, res)
}

// nativeHoldJSON is the device's native_hold for GET /jit/devices/{id}: null, or {since, reason, request_id?,
// lease_id?, image?, sha256?, alert_id?}. alert_id is the mismatch alert's id while one with its key exists.
func (m *module) nativeHoldJSON(ctx context.Context, deviceID int64) (any, error) {
	h, err := nativeHoldOf(ctx, m.a.DB, deviceID)
	if err != nil || h == nil {
		return nil, err
	}
	out := map[string]any{"since": h.Since, "reason": h.Reason}
	if h.RequestID != nil {
		out["request_id"] = *h.RequestID
	}
	if h.LeaseUID != nil {
		out["lease_id"] = *h.LeaseUID
	}
	if h.Image != nil {
		out["image"] = *h.Image
	}
	if h.SHA256 != nil {
		out["sha256"] = *h.SHA256
	}
	if h.AlertKey != nil {
		var alertID int64
		if m.a.DB.QueryRow(ctx, `select id from alerts where device_id = $1 and condition_key = $2 order by id desc limit 1`,
			deviceID, *h.AlertKey).Scan(&alertID) == nil {
			out["alert_id"] = alertID
		}
	}
	return out, nil
}

// POST /jit/devices/{id}/native-hold/clear {note} [security]: clears the hold on the device's native route, whatever
// set it (a native_mismatch, or first_process_unseen_repeated). 409 when no hold is set. Audited (jit.native_hold_clear, with the note) and recorded as the event
// native.hold_cleared; the alert that set it stays open until it is resolved as usual. Answers as GET.
func (m *module) clearNativeHold(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Note string `json:"note"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Note = strings.TrimSpace(clip(in.Note, 2000))
	if in.Note == "" {
		return httpx.BadRequest("say what you checked on the device in note")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, false); err != nil {
		return err
	}
	if !u.Can("jit.security") {
		return httpx.Forbidden("clearing the hold needs a technician with admin access security")
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	var holdID, clientID int64
	var lease *string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, id); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `update jit_native_holds set cleared_at = now(), cleared_by = $2, cleared_by_name = $3, clear_note = $4
			where device_id = $1 and cleared_at is null returning id, client_id, lease_uid`, id, u.ID, u.Name, in.Note).Scan(&holdID, &clientID, &lease)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("Windows prompts on this device are not on hold", "no_native_hold")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.native_hold_clear", "device", id, clientID, fmt.Sprintf("Cleared the hold on Windows prompts (lease %s): %s",
		derefS(lease), in.Note))
	m.event(ctx, id, clientID, 0, "native.hold_cleared", techActor(u), map[string]any{"hold_id": holdID, "lease_id": lease, "note": in.Note})
	return m.getDevice(w, r)
}
