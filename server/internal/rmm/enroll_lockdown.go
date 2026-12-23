package rmm

import (
	"context"
	"fmt"
	"log/slog"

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
}

// noteLockdownAtConnect settles the alerts of a device whose agent says at connect that it is in lockdown, as ordered.
// Being in lockdown raises its alert when it begins; one that a new device brought along began before, so its alert is
// raised here, once, as soon as the device is approved.
func (m *module) noteLockdownAtConnect(ctx context.Context, dev *agentDevice) {
	m.resolveAlert(ctx, dev.ID, lockdownLostKey, "The device is in lockdown")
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

// lockdownLost records that a device's lockdown may not reach its computer any more.
func (m *module) lockdownLost(ctx context.Context, deviceID int64, message string) {
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "lockdown.failed", Severity: "warning", Message: message})
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: lockdownLostKey, Kind: "lockdown", Severity: "critical",
		Title: "The lockdown may not hold any more", Message: message, Notify: true, Refresh: true})
}

// noteSeparateFromLockdown is called when a computer got a record of its own without a technician, because it reports the
// machine ID of a known device under another host name. When that device is in lockdown and its agent is gone, it may be
// the same computer under another name. Another serial number says that it is not, and so did a technician who added it
// as a separate device.
func (m *module) noteSeparateFromLockdown(ctx context.Context, clientID int64, machineID, hostname, serial string) {
	var id int64
	if err := m.a.DB.QueryRow(ctx, `select d.id from devices d where d.client_id = $1 and d.machine_id = $2 and d.isolation_desired
			and (coalesce(trim(d.serial), '') = '' or trim($4) = '' or lower(trim(d.serial)) = lower(trim($4)))
			and not exists (select 1 from enrollment_claims c where c.device_id = d.id and c.state = 'separate' and lower(c.hostname) = lower($3))`,
		clientID, machineID, hostname, serial).Scan(&id); err != nil || m.hub.online(id) {
		return
	}
	m.lockdownLost(ctx, id, fmt.Sprintf("%s enrolled as a device of its own with the Windows machine ID of this device, shortly after this device was last connected. "+
		"If it is the same computer under another name, the lockdown of this device does not apply to it.", hostname))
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
		return " The device is in lockdown, and so is the computer that waits.", false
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
