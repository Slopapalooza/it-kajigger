package jit

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

// clientChangedReason is why moving a device to another client ended its admin access: the reason code of the requests
// the move canceled and the approvals it revoked (on the wire too), and the reason in events, on the ended Technician
// Mode leases, and as a flag on the canceled requests.
const clientChangedReason = "device_client_changed"

// clientChangedNotice is the reason the move's revoke frames carry, and the revoke reason an open lease stores (sent
// again when the agent reconnects): the device shows it to the user, as in "Administrator access ends in 60 seconds
// (this device was moved to another organization).", so it is a phrase, never the code (review W1P3-N3).
const clientChangedNotice = "this device was moved to another organization"

// clientChangedMessage is what the user sees on a request the move canceled or an approval it withdrew.
const clientChangedMessage = "This device was moved to another client, so its admin access requests and approvals ended."

// clientMoved is cancelOffTx's scope for a move: everything, on every route.
var clientMoved = offScope{code: "device_client_changed", message: clientChangedMessage, why: clientChangedReason,
	notice: clientChangedNotice}

// movedFrom is cancelOffTx's scope for what a move left open (review W1P3-N2): clientMoved, for requests and approvals
// of another client than the device's current one only.
func movedFrom(current int64) offScope {
	s := clientMoved
	s.keepClient = current
	return s
}

// ClientChange is what moving a device to another client ended, for AfterClientChange to send and record once the
// transaction that moved the device commits.
type ClientChange struct {
	deviceID, from, to int64
	reqs               []offRequest
	grants             []string // every grant the device held unredeemed
	ends               []*decisionEnd
	leases             []movedLease
	techmode           []movedLease
}

type movedLease struct {
	uid     string
	request int64
}

// DeviceClientChanged ends, inside tx, the admin access a device holds under the client it leaves: approvals, rules,
// and sessions of one client never carry over to another (contract section 6, "Device moves"). The caller moved the
// device from client from to client to in tx, and holds its row. It cancels the device's open requests and revokes
// its open approvals with their live attempts (cancelOffTx), invalidates every grant the device holds unredeemed,
// ends its open Technician Mode leases, asks every open lease to end (not urgent), flags the requests it ended
// device_client_changed, and marks the device, so its next bundle is built from the new client's rules and settings
// and no grant is issued until the device holds it. A move to another folder of the same client is MarkDevices alone.
func DeviceClientChanged(ctx context.Context, tx pgx.Tx, deviceID, from, to int64) (*ClientChange, error) {
	if from == to {
		return nil, errors.New("jit: a device moved within its client is marked, not ended")
	}
	m := instance
	if m == nil {
		m = &module{} // the work inside tx needs no module state
	}
	cc := &ClientChange{deviceID: deviceID, from: from, to: to}
	// The issuer holds the broker row while it signs: with the row locked here, nothing more is issued under the old
	// client, and a grant being signed now is either invalidated below or refused by the issuer's checks.
	if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
		return nil, err
	}
	var err error
	if cc.reqs, cc.grants, cc.ends, err = m.cancelOffTx(ctx, tx, deviceID, clientMoved); err != nil {
		return nil, err
	}
	if err := flagClientChanged(ctx, tx, cc.reqs, cc.ends); err != nil {
		return nil, err
	}
	// Every other grant still waiting to be redeemed: renewals, sign-ins, and grants of approvals already spent.
	rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where device_id = $1 and state = 'issued' returning id::text`, deviceID)
	if err != nil {
		return nil, err
	}
	more, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	cc.grants = append(cc.grants, more...)
	collect := func(rows pgx.Rows, err error) ([]movedLease, error) {
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (movedLease, error) {
			var l movedLease
			return l, row.Scan(&l.uid, &l.request)
		})
	}
	if cc.techmode, err = collect(tx.Query(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = $2
		where device_id = $1 and state <> 'ended' returning lease_uid, coalesce(request_id, 0)`, deviceID, clientChangedReason)); err != nil {
		return nil, err
	}
	// A lease already asked to end keeps when and why it was first asked, and whether that was urgent: the in-use
	// alert counts from the first request (revokeHeld), and its closure grace too (closureGrace; review W1P3-N5).
	if cc.leases, err = collect(tx.Query(ctx, `update jit_leases set revoke_requested_at = coalesce(revoke_requested_at, now()),
			revoke_reason = coalesce(revoke_reason, $2), updated_at = now()
		where device_id = $1 and state in ('starting', 'active', 'closing') returning lease_uid, coalesce(request_id, 0)`,
		deviceID, clientChangedNotice)); err != nil {
		return nil, err
	}
	if err := MarkDevices(ctx, tx, []int64{deviceID}); err != nil {
		return nil, err
	}
	return cc, nil
}

// AfterClientChange tells the device what DeviceClientChanged ended and records it. Call it once the move commits.
// The revocations are stored, so a device that is offline gets them when its agent reconnects (resendTakebacks).
func AfterClientChange(ctx context.Context, cc *ClientChange) {
	m := instance
	if m == nil || cc == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	m.afterCancelOff(ctx, cc.deviceID, cc.reqs, cc.grants, cc.ends, clientMoved)
	for _, t := range cc.techmode {
		delivered := m.send(cc.deviceID, "revoke", map[string]any{"scope": "lease", "id": t.uid, "reason": clientChangedNotice, "urgent": false})
		m.event(ctx, cc.deviceID, cc.from, t.request, "techmode.revoked", systemActor, map[string]any{"lease_id": t.uid,
			"why": clientChangedReason, "delivered": delivered})
	}
	for _, l := range cc.leases {
		delivered := m.send(cc.deviceID, "revoke", map[string]any{"scope": "lease", "id": l.uid, "reason": clientChangedNotice, "urgent": false})
		m.eventLease(ctx, cc.deviceID, cc.from, l.request, l.uid, "lease.revoke_requested", systemActor, map[string]any{"lease_id": l.uid,
			"reason": clientChangedReason, "urgent": false, "delivered": delivered})
	}
	m.event(ctx, cc.deviceID, cc.from, 0, "device.client_changed", systemActor, map[string]any{"from_client_id": cc.from,
		"to_client_id": cc.to, "requests_canceled": len(cc.reqs), "approvals_revoked": len(cc.ends), "grants_revoked": len(cc.grants),
		"leases_revoked": len(cc.leases), "techmode_ended": len(cc.techmode)})
	go m.syncDirty()
}

// flagClientChanged flags device_client_changed, inside tx, on the requests a move ended: the canceled ones and those
// of the approvals it revoked.
func flagClientChanged(ctx context.Context, tx pgx.Tx, reqs []offRequest, ends []*decisionEnd) error {
	ids := make([]int64, 0, len(reqs)+len(ends))
	for _, r := range reqs {
		ids = append(ids, r.ID)
	}
	for _, de := range ends {
		if de.RequestChanged {
			ids = append(ids, de.RequestID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `update jit_requests set flags = array(select distinct unnest(array_append(flags, $2::text)))
		where id = any($1)`, ids, clientChangedReason)
	return err
}

// revokeMoved asks a lease that started from another client's approval to end, not urgent, the first time the server
// sees it after its device moved (review W1P3-N1): the move asked every lease it knew of, and this one it did not (its
// first report was handled just after the move, on an approval already used). It returns false when the lease was
// already asked to end: the caller then judges it as any lease the server took back.
func (m *module) revokeMoved(ctx context.Context, u *upCtx, leaseRow, requestID int64, uid string) bool {
	tag, err := m.a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = now(), revoke_reason = $2, updated_at = now()
		where id = $1 and revoke_requested_at is null`, leaseRow, clientChangedNotice)
	if err != nil || tag.RowsAffected() == 0 {
		return false
	}
	delivered := m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": uid, "reason": clientChangedNotice, "urgent": false})
	m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, uid, "lease.revoke_requested", systemActor, map[string]any{"lease_id": uid,
		"reason": clientChangedReason, "urgent": false, "delivered": delivered})
	return true
}

// movedPassCap is the most devices one pass of movedLeftovers reaches. A pass continues after the last device the
// previous one reached (review W1M-N2), so a device whose transaction keeps failing has one turn a round and cannot
// crowd out the others.
const movedPassCap = 100

// movedLeftovers closes what a device's move to another client left open under the old client: a request stored while
// the move committed (its evaluation read the device just before), and its approval (review W1P3-N2); and a lease whose
// report was read before the move and stored after it, under the old client, which the move did not ask to end and
// which, if it never reports again, nothing else would (review W1M-N1). The issuer already refuses to issue under
// another client than the device's current one; this ends the requests and approvals as the move would have, flagged
// device_client_changed, asks the leases to end as the move does (not urgent, clientChangedNotice), and tells the
// device. It runs with the worker pass, once a minute.
func (m *module) movedLeftovers(ctx context.Context) { m.movedLeftoversUpTo(ctx, movedPassCap) }

// sweptLease is a lease of the old client that movedLeftovers asked to end.
type sweptLease struct {
	uid             string
	request, client int64
}

func (m *module) movedLeftoversUpTo(ctx context.Context, pageSize int) {
	m.mu.Lock()
	after := m.movedCursor
	m.mu.Unlock()
	// Three branches, each on its own index (open requests by state, open approvals by the partial index, leases by
	// state), so the pass reads only what is open; in device order, after the cursor.
	rows, err := m.a.DB.Query(ctx, `select device_id from (
			select r.device_id from jit_requests r join devices d on d.id = r.device_id
				where r.state = any($1) and r.client_id <> d.client_id
			union
			select x.device_id from jit_decisions x join devices d on d.id = x.device_id
				where x.state in ('redeemable', 'reserved') and x.client_id <> d.client_id
			union
			select l.device_id from jit_leases l join devices d on d.id = l.device_id
				where l.state in ('starting', 'active', 'closing') and l.revoke_requested_at is null and l.client_id <> d.client_id
		) x where device_id > $2 order by device_id limit $3`, pendingStates, after, pageSize)
	if err != nil {
		slog.Warn("jit requests left open by a client change", "err", err)
		return
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		slog.Warn("jit requests left open by a client change", "err", err)
		return
	}
	next := int64(0) // start over next time
	if len(devices) == pageSize {
		next = devices[len(devices)-1]
	}
	m.mu.Lock()
	m.movedCursor = next
	m.mu.Unlock()
	for _, deviceID := range devices {
		if ctx.Err() != nil {
			return
		}
		var reqs []offRequest
		var grants []string
		var ends []*decisionEnd
		var leases []sweptLease
		var scope offScope
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			reqs, grants, ends, leases = nil, nil, nil, nil
			// The device row, then the broker row: the move's order. A move in progress is waited for, and the client read
			// is the one it committed.
			var current int64
			if err := tx.QueryRow(ctx, `select client_id from devices where id = $1 for no key update`, deviceID).Scan(&current); err != nil {
				return err // a device deleted since the query is skipped below: its requests went with it
			}
			if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
				return err
			}
			scope = movedFrom(current)
			var err error
			if reqs, grants, ends, err = m.cancelOffTx(ctx, tx, deviceID, scope); err != nil {
				return err
			}
			if err := flagClientChanged(ctx, tx, reqs, ends); err != nil {
				return err
			}
			// Only a lease never asked to end: one the move asked keeps when and why (revokeHeld, closureGrace).
			rows, err := tx.Query(ctx, `update jit_leases set revoke_requested_at = now(), revoke_reason = $3, updated_at = now()
				where device_id = $1 and client_id <> $2 and state in ('starting', 'active', 'closing') and revoke_requested_at is null
				returning lease_uid, coalesce(request_id, 0), client_id`, deviceID, current, clientChangedNotice)
			if err != nil {
				return err
			}
			leases, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (sweptLease, error) {
				var l sweptLease
				return l, row.Scan(&l.uid, &l.request, &l.client)
			})
			return err
		})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			slog.Warn("jit requests left open by a client change", "device", deviceID, "err", err)
			continue
		}
		m.afterCancelOff(ctx, deviceID, reqs, grants, ends, scope)
		// Recorded under the lease's own client, as the move records the leases it asks to end.
		for _, l := range leases {
			delivered := m.send(deviceID, "revoke", map[string]any{"scope": "lease", "id": l.uid, "reason": clientChangedNotice, "urgent": false})
			m.eventLease(ctx, deviceID, l.client, l.request, l.uid, "lease.revoke_requested", systemActor, map[string]any{"lease_id": l.uid,
				"reason": clientChangedReason, "urgent": false, "delivered": delivered})
		}
	}
}
