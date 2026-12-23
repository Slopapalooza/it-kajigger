package rmm

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// What enrollment does with a lockdown (docs/agent-protocol.md section 1.1). The lockdown a technician or the policy
// ordered belongs to the device's record; the firewall rules are on a computer. An installation, a decision about a
// computer that waits, or an uninstall can part the two. None of them ends a lockdown by itself, and where a computer may
// be out of one, technicians are told.

const (
	// lockdownLostKey is the alert that a device's lockdown may not reach its computer any more. It is resolved when the
	// device is in lockdown again or a technician releases it.
	lockdownLostKey = "lockdown_lost"
	// keptLockdown is the reason of a lockdown that a computer brought along.
	keptLockdown = "The computer was in lockdown already when it enrolled as a new device"
)

// keepLockdown is called when a computer that says it is in lockdown connects and its record orders none. The first
// time an agent connects to a record, nobody has decided about that yet: the computer was in lockdown as another device
// (it became a separate one, or its record was removed or lost in a restore). The lockdown stays until a technician
// releases it. For any other record the lockdown was released, and the agent is told so.
func (m *module) keepLockdown(ctx context.Context, dev *agentDevice) {
	reason := keptLockdown
	tag, err := m.a.DB.Exec(ctx, `update devices set isolation_desired = true, isolation_reason = $3, isolation_changed_at = now(), isolation_changed_by = null
		where id = $1 and agent_key_hash = $2 and not isolation_desired and isolation_changed_at is null and key_used_at is null and previous_key_hash is null`,
		dev.ID, dev.keyHash, reason)
	if err != nil {
		slog.Warn("keep the lockdown of a new device", "device", dev.ID, "err", err)
		return
	}
	if tag.RowsAffected() == 0 {
		return
	}
	dev.Isolation, dev.IsoReason = true, &reason
	m.a.LogActivity(ctx, app.Activity{ClientID: dev.ClientID, DeviceID: dev.ID, Kind: "lockdown.engaged", Severity: "warning",
		Message: dev.Hostname + " was in lockdown already when it enrolled as a new device. It stays in lockdown until a technician releases it."})
	m.noteClaims(ctx, dev.ID)
}

// noteLockdownAtConnect settles the alerts of a device whose agent says at connect that it is in lockdown, as ordered.
// Being in lockdown raises its alert when it begins; one that a new device brought along began before, so its alert is
// raised here, once, as soon as the device is approved.
func (m *module) noteLockdownAtConnect(ctx context.Context, dev *agentDevice) {
	m.lockdownFound(ctx, dev.ID, "The device is in lockdown")
	if dev.IsoReason == nil || *dev.IsoReason != keptLockdown {
		return
	}
	var had bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = 'lockdown')`, dev.ID).Scan(&had); err != nil || had {
		return
	}
	m.raiseAlert(ctx, alertInput{DeviceID: dev.ID, Key: "lockdown", Kind: "lockdown", Severity: "critical", Title: "Device is in lockdown",
		Message: keptLockdown + ". It stays in lockdown until a technician releases it.", Notify: true})
}

// lockdownLost records that a device's lockdown may not reach its computer any more, and tells technicians. other is the
// device that may be the computer now, 0 for none. A device in maintenance, or one that is not approved, gets no alert now;
// the activity then says that one waits, and sweepLockdownLost raises it when that has ended.
func (m *module) lockdownLost(ctx context.Context, deviceID, other int64, otherName, message string) {
	data := map[string]any{}
	if other != 0 {
		data["other_device_id"], data["other_device_name"] = other, otherName
	}
	if !m.raiseLockdownLost(ctx, deviceID, message, data) {
		data[lostAlertWaits] = true
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "lockdown.failed", Severity: "warning", Message: message, Data: data})
}

// raiseLockdownLost opens the alert, or brings the open one up to date. It reports whether there is one now.
func (m *module) raiseLockdownLost(ctx context.Context, deviceID int64, message string, data map[string]any) (open bool) {
	if m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: lockdownLostKey, Kind: "lockdown", Severity: "critical",
		Title: "The lockdown may not hold any more", Message: message, Data: data, Notify: true, Refresh: true}) {
		return true
	}
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved')`,
		deviceID, lockdownLostKey).Scan(&open); err != nil {
		slog.Warn("look for the alert about a lost lockdown", "device", deviceID, "err", err)
	}
	return
}

// lostAlertWaits marks, in the data of an activity, a lost lockdown whose alert could not be raised yet.
const lostAlertWaits = "alert_waits"

// lostAlertSettled takes that mark away: the alert is there, or not needed any more.
func (m *module) lostAlertSettled(ctx context.Context, deviceID int64) {
	if _, err := m.a.DB.Exec(ctx, `update activities set data = data - $2::text where device_id = $1 and kind = 'lockdown.failed' and data ? $2::text`,
		deviceID, lostAlertWaits); err != nil {
		slog.Warn("settle the alert about a lost lockdown", "device", deviceID, "err", err)
	}
}

// lockdownFound ends what lockdownLost began: the device is in lockdown again, or it is not to be in one.
func (m *module) lockdownFound(ctx context.Context, deviceID int64, note string) {
	m.resolveAlert(ctx, deviceID, lockdownLostKey, note)
	m.lostAlertSettled(ctx, deviceID)
}

// sweepLockdownLost raises the alerts about lost lockdowns that waited for the end of a maintenance window or for the
// device's approval. What an agent reports again by itself needs no such sweep; a lost lockdown is noticed once.
func (m *module) sweepLockdownLost(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select distinct on (d.id) d.id, a.message, a.data - $1::text from devices d
			join activities a on a.device_id = d.id and a.kind = 'lockdown.failed' and a.data ? $1::text
		where d.isolation_desired and d.approval = 'approved' and (d.maintenance_until is null or d.maintenance_until < now())
		order by d.id, a.id desc`, lostAlertWaits)
	if err != nil {
		slog.Warn("sweep lost lockdowns", "err", err)
		return
	}
	type lost struct {
		id      int64
		message string
		data    map[string]any
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (l lost, err error) {
		err = row.Scan(&l.id, &l.message, &l.data)
		return
	})
	if err != nil {
		slog.Warn("sweep lost lockdowns", "err", err)
		return
	}
	for _, l := range list {
		if m.raiseLockdownLost(ctx, l.id, l.message, l.data) {
			m.lostAlertSettled(ctx, l.id)
		}
	}
}

// newComputer is a computer whose record was made just now, or whose serial number just became known.
type newComputer struct {
	ID, ClientID int64
	Hostname     string
	Serial       string
	Virtual      bool
}

// noteNewBesideLockdown is called for a new record. Its computer may be one that is to be in lockdown: installed anew,
// Windows usually has another machine ID, and what the server knows is the serial number; installed again under another
// name soon after it was connected, it has the machine ID of the known device (sharedID, else ""). The new record is not
// in lockdown, so technicians are told, on the device that is. At most one alert comes from one new record.
func (m *module) noteNewBesideLockdown(ctx context.Context, n newComputer, sharedID string) {
	// There is one chance: the next enrollment is of a known device. It must not depend on who is still connected.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if sharedID != "" && m.noteSeparateFromLockdown(ctx, n, sharedID) {
		return
	}
	m.noteSerialInLockdown(ctx, n)
}

// noteSeparateFromLockdown looks at the device in lockdown whose machine ID the new one reports. It returns true when that
// settles the matter: another serial number says that it is another computer, and leaves it to the serial numbers.
func (m *module) noteSeparateFromLockdown(ctx context.Context, n newComputer, machineID string) bool {
	var id int64
	var decided bool // a technician added this computer as a separate device
	if err := m.a.DB.QueryRow(ctx, `select d.id, exists (select 1 from enrollment_claims c where c.device_id = d.id and c.state = 'separate' and lower(c.hostname) = lower($3))
		from devices d where d.client_id = $1 and d.machine_id = $2 and d.isolation_desired
			and (coalesce(trim(d.serial), '') = '' or trim($4) = '' or lower(trim(d.serial)) = lower(trim($4)))`,
		n.ClientID, machineID, n.Hostname, n.Serial).Scan(&id, &decided); err != nil {
		return false
	}
	if !decided && !m.hub.online(id) {
		m.lockdownLost(ctx, id, n.ID, n.Hostname, fmt.Sprintf("%s enrolled as a device of its own with the Windows machine ID of this device, shortly after this device was last connected. "+
			"If it is the same computer under another name, the lockdown of this device does not apply to it.", n.Hostname))
	}
	return true
}

// maxSerialDevices is on how many other devices a serial number still says which computer it is. A computer that was
// installed anew a few times leaves that many records behind.
const maxSerialDevices = 3

// noteSerialInLockdown looks for a device in lockdown of the same client with the serial number of a new one.
func (m *module) noteSerialInLockdown(ctx context.Context, n newComputer) {
	serial := tellingSerial(n.Serial)
	if serial == "" || n.Virtual {
		return
	}
	// The others with this serial number, of any client: only whether they show that it is not one computer's.
	rows, err := m.a.DB.Query(ctx, `select id, client_id = $3 and isolation_desired and not is_virtual from devices
		where id <> $1 and lower(trim(serial)) = $2 order by last_seen_at desc nulls last, id desc limit $4`, n.ID, serial, n.ClientID, maxSerialDevices+1)
	if err != nil {
		slog.Warn("look for a device in lockdown with this serial number", "device", n.ID, "err", err)
		return
	}
	var id, other int64
	var locked bool
	count, connected := 0, false
	if _, err := pgx.ForEachRow(rows, []any{&other, &locked}, func() error {
		count++
		connected = connected || m.hub.online(other)
		if locked && id == 0 {
			id = other
		}
		return nil
	}); err != nil {
		slog.Warn("look for a device in lockdown with this serial number", "device", n.ID, "err", err)
		return
	}
	if id == 0 || connected || count > maxSerialDevices {
		return
	}
	var name string
	if err := m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname) from devices where id = $1`, id).Scan(&name); err != nil {
		return
	}
	m.lockdownLost(ctx, id, n.ID, n.Hostname, fmt.Sprintf("%s enrolled as a new device with the serial number of this device (%s). It is probably this computer after Windows was installed again. "+
		"The lockdown of this device does not apply to it: lock down the new device if the computer has to stay in lockdown.", n.Hostname, strings.TrimSpace(n.Serial)))
	m.a.LogActivity(ctx, app.Activity{ClientID: n.ClientID, DeviceID: n.ID, Kind: "lockdown.failed", Severity: "warning",
		Message: "This computer has the serial number of " + name + ", which is to be in lockdown. That lockdown does not apply to this device.",
		Data:    map[string]any{"other_device_id": id, "other_device_name": name}})
}

// tellingSerial returns a serial number in the form it is compared in, or "" when it does not say which computer it is:
// none, a text the manufacturer never replaced, or digits anyone would fill in.
func tellingSerial(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "to be filled by o.e.m.", "to be filled by oem", "default string", "default", "system serial number", "chassis serial number", "serial number",
		"not specified", "none specified", "not applicable", "not available", "not set", "undefined", "unknown", "invalid", "invalid serial", "serialnumber",
		"none", "empty", "o.e.m.", "0123456789abcdef":
		return ""
	}
	bare := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
	if len(bare) < 4 || strings.Trim(bare, bare[:1]) == "" || strings.Contains("01234567890123456789", bare) {
		return ""
	}
	return s
}

// lockdownWanted reports whether a device is to be in lockdown.
func (m *module) lockdownWanted(ctx context.Context, deviceID int64) (wanted bool) {
	if err := m.a.DB.QueryRow(ctx, `select isolation_desired from devices where id = $1`, deviceID).Scan(&wanted); err != nil {
		slog.Warn("look whether a device is in lockdown", "device", deviceID, "err", err)
	}
	return
}

// claimLockdown is what the alert about computers that wait says about lockdown, and whether one of them may be this
// device out of its lockdown.
func claimLockdown(wanted bool, claims []deviceClaim) (text string, atLarge bool) {
	if !wanted {
		return "", false
	}
	for _, c := range claims {
		atLarge = atLarge || c.Isolated == nil || !*c.Isolated
	}
	if !atLarge {
		return " The device is in lockdown, and the computer that waits says that it is too.", false
	}
	return " The device is in lockdown. That does not reach a computer that waits: only one that is accepted is locked down again.", true
}

// decidedLockdown is what a decision about a computer that waits means for the lockdown of the device, for the record.
func decidedLockdown(decision string, wanted bool) string {
	switch {
	case !wanted:
		return ""
	case decision == "accept":
		return ". The device's lockdown applies to it from its next connection"
	default:
		return ". The device's lockdown does not apply to that computer"
	}
}
