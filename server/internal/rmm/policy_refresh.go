package rmm

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// Refresh policy. Every policy change reaches online devices at once, so this is not about sending changes: it has a
// device do again, now, what it otherwise does by the hour or after a failure's wait. The device gets its policy again
// although it has not changed, which makes the agent apply all of it; its configurations run (also a script that failed
// before); and BitLocker is looked at again, from a fresh report of the drive.

// bitlockerForceFor is how long a refresh counts for the drive report it asked for.
const bitlockerForceFor = 15 * time.Minute

// refreshTarget is the connection of a device whose policy can be refreshed now, or why it cannot.
func (m *module) refreshTarget(ctx context.Context, id int64) (*agentConn, error) {
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return nil, err
	}
	if dev.Approval != "approved" {
		return nil, httpx.Conflict("the device is not approved")
	}
	c := m.hub.get(id)
	if c == nil || !c.approved {
		return nil, httpx.Conflict("the device is offline; it gets its policy when it connects")
	}
	return c, nil
}

// refreshDevicePolicy has one connected device apply its policy again.
func (m *module) refreshDevicePolicy(ctx context.Context, c *agentConn) error {
	sent, err := m.sendPolicy(ctx, c, true)
	if err != nil {
		return err
	}
	if !sent {
		return httpx.Conflict("the connection to the device is busy; try again")
	}
	m.pushSigning(ctx, c)
	if c.caps["configurations"] {
		c.push(map[string]any{"type": "configurations_retry", "ids": []int64{}})
	}
	if err := m.recheckBitlocker(ctx, c.deviceID); err != nil {
		slog.Warn("refresh policy: bitlocker", "device", c.deviceID, "err", err)
	}
	return nil
}

// refreshDevicePolicies does it for many devices, in the background: a few at a time, so a large fleet does not report
// back in the same moment.
func (m *module) refreshDevicePolicies(conns []*agentConn) {
	go func() {
		for _, c := range conns {
			select {
			case <-c.done:
				continue
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), policyRefreshLimit)
			if err := m.refreshDevicePolicy(ctx, c); err != nil {
				slog.Warn("refresh policy", "device", c.deviceID, "err", err)
			}
			cancel()
			time.Sleep(50 * time.Millisecond)
		}
	}()
}

// recheckBitlocker looks at a device's bitlocker parts without the wait after a failure. What the server knows about
// the drive may be an hour old, so the device also reports it again, and that report counts the same way.
func (m *module) recheckBitlocker(ctx context.Context, deviceID int64) error {
	applies, err := m.evalBitlocker(ctx, deviceID, true)
	if err != nil || !applies {
		return err
	}
	c := m.hub.get(deviceID)
	if c == nil || !c.approved {
		return nil
	}
	c.bitlockerForce.Store(time.Now().Unix())
	_, err = m.createJob(ctx, jobSpec{DeviceID: deviceID, Kind: "inventory", Name: "Refresh inventory (encryption)",
		Payload: map[string]any{"sections": []string{"encryption"}}, Source: "policy", Timeout: 300, ExpiresIn: bitlockerForceFor})
	return err
}

// takeBitlockerForce says whether the drive report that just came in is the one a refresh asked for. It counts once.
func (c *agentConn) takeBitlockerForce(now time.Time) bool {
	asked := c.bitlockerForce.Swap(0)
	return asked != 0 && now.Sub(time.Unix(asked, 0)) < bitlockerForceFor
}

// POST /rmm/policies/{id}/refresh: every online device the policy applies to, among the technician's clients.
func (m *module) refreshPolicyDevices(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from policies where id = $1`, id).Scan(&name); err != nil {
		return notFoundErr(err, "policy")
	}
	folders, classes, err := m.policyReach(ctx, id)
	if err != nil {
		return err
	}
	args := []any{folders, classes}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	rows, err := m.a.DB.Query(ctx, `select d.id from devices d
		where d.approval = 'approved' and (`+deviceFolderSQL+`, `+deviceClassSQL+`) in (select * from unnest($1::bigint[], $2::text[])) and `+cond+`
		order by d.id`, args...)
	if err != nil {
		return err
	}
	var conns []*agentConn
	offline := 0
	for rows.Next() {
		var did int64
		if err := rows.Scan(&did); err != nil {
			rows.Close()
			return err
		}
		if c := m.hub.get(did); c != nil && c.approved {
			conns = append(conns, c)
		} else {
			offline++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	m.refreshDevicePolicies(conns)
	m.a.Audit(r, "run", "policy", id, 0, fmt.Sprintf("Refreshed the policy %s on %d online device(s)", name, len(conns)))
	httpx.OK(w, map[string]any{"sent": len(conns), "offline": offline})
	return nil
}
