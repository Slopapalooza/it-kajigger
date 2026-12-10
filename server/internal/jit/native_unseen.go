package jit

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// The floor for native_first_process_unseen (the coordinator's decision on the Fable verification of WS3; section
// 11.5, N11). The broker sends this warning when the account a Windows prompt released signed in but its first process
// was not seen. For a program prompt that may be a decoy written to exit before the process watch opens it, so the
// warning is never only a history entry:
//   - each one raises the major alert jit:native-unseen:<device>;
//   - a second one on the same device within 7 days holds the device's native route (reason
//     first_process_unseen_repeated) and raises the critical alert jit:native-unseen-repeated:<device>. The hold is
//     cleared with the same endpoint as a mismatch hold.
//
// Each warning is recorded once per lease (jit_native_unseen), so a resent warning is not counted twice. Both alerts
// are keyed by the device, so the device cannot multiply them, and neither counts against the endpoint alert caps.

// nativeUnseenAlert and nativeUnseenHoldAlert are the two alerts' keys for a device.
func nativeUnseenAlert(deviceID int64) string { return fmt.Sprintf("jit:native-unseen:%d", deviceID) }
func nativeUnseenHoldAlert(deviceID int64) string {
	return fmt.Sprintf("jit:native-unseen-repeated:%d", deviceID)
}

const nativeUnseenMessage = "A program started from a Windows prompt on this device ran as administrator, but the module did not see " +
	"its first process. A program written to exit at once does this. Check the device."

const nativeUnseenHoldMessage = "Twice within 7 days a program started from a Windows prompt on this device ran as administrator " +
	"without the module seeing its first process. Windows prompts on this device are on hold until a technician with admin " +
	"access security checks the device and clears the hold."

// unseenOnProgram says whether a native_first_process_unseen warning falls under the floor. It does for a program
// prompt and, failing closed, for one the server cannot place: a lease it does not know (yet), a prompt of kind
// unknown, or a database error. A lease the server knows that is not on the native route, or whose prompt was an
// installer package, a COM class, or a packaged app, keeps the warning as an event only: there the module compares no
// first process.
func (m *module) unseenOnProgram(ctx context.Context, deviceID int64, leaseUID string) bool {
	if leaseUID == "" {
		return true
	}
	var native bool
	var kind string
	err := m.a.DB.QueryRow(ctx, `select coalesce(l.route = 'native_uac' or l.kind = 'native', false),
			coalesce(a.observation->>'kind', r.native->'observation'->>'kind', '')
		from jit_leases l
		left join jit_attempts a on a.device_id = l.device_id and a.attempt_id = l.attempt_id
		left join jit_requests r on r.id = coalesce(l.request_id, a.request_id)
		where l.device_id = $1 and l.lease_uid = $2`, deviceID, leaseUID).Scan(&native, &kind)
	if err != nil {
		return true
	}
	if !native {
		return false
	}
	switch wire.PromptKind(kind) {
	case wire.PromptInstallerPackage, wire.PromptComClass, wire.PromptPackagedApp:
		return false
	}
	return true
}

// nativeFirstProcessUnseen applies the floor to one native_first_process_unseen warning. leaseUID is the lease the
// warning named (empty when it named none in a valid form); requestID is that lease's request, when known.
func (m *module) nativeFirstProcessUnseen(ctx context.Context, u *upCtx, requestID int64, leaseUID string) {
	if !m.unseenOnProgram(ctx, u.DeviceID, leaseUID) {
		return
	}
	data := map[string]any{"lease_id": nilIfEmpty(leaseUID)}
	if requestID > 0 {
		data["request_id"] = requestID
	}
	// Raised before the warning is recorded: an open alert with the key is not raised twice.
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: nativeUnseenAlert(u.DeviceID), Kind: "jit", Severity: "major",
		Title: "Admin access did not see what ran as administrator", Message: nativeUnseenMessage, Notify: true, Data: data})
	h := holdSpec{Reason: holdReasonUnseen, RequestID: requestID, LeaseUID: leaseUID, AlertKey: nativeUnseenHoldAlert(u.DeviceID)}
	var res holdResult
	var recent int
	// Retried once on a deadlock with a client change or a delete of the device (review W1M2-N1).
	err := beginRetried(ctx, m.a.DB, "unseen prompt", func(tx pgx.Tx) error {
		res, recent = holdResult{}, 0
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, u.DeviceID); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `insert into jit_native_unseen(device_id, client_id, lease_uid, request_id)
			values($1, $2, nullif($3, ''), nullif($4, 0))
			on conflict (device_id, lease_uid) where lease_uid is not null do nothing returning id`,
			u.DeviceID, u.ClientID, leaseUID, requestID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // this lease's warning was counted before
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select count(*) from jit_native_unseen where device_id = $1 and seen_at > now() - interval '7 days'`,
			u.DeviceID).Scan(&recent); err != nil {
			return err
		}
		if recent < 2 {
			return nil
		}
		res, err = m.setHoldTx(ctx, tx, u.DeviceID, u.ClientID, h)
		return err
	})
	if err != nil {
		// The warning could not be counted, so whether it is the second one is unknown: say so loudly, as for a hold.
		m.holdFailed(ctx, u.DeviceID, h)
		return
	}
	if recent < 2 {
		return
	}
	// The second within 7 days: critical, whether this warning set the hold or the device was held already. Its data is
	// a copy: the major alert's was handed over already.
	held := maps.Clone(data)
	held["unseen_within_7_days"] = recent
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: h.AlertKey, Kind: "jit", Severity: "critical",
		Title: "Admin access put Windows prompts on hold on this device", Message: nativeUnseenHoldMessage, Notify: true, Data: held})
	if m.reportHold(ctx, u.DeviceID, u.ClientID, h, res) {
		m.ticketNote(ctx, requestID, fmt.Sprintf("Admin access request #%d: %s", requestID, nativeUnseenHoldMessage))
	}
}
