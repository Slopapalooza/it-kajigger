package rmm

// Sessions that reconnect by themselves (docs/remote-access.md, "Reconnecting"). When the device's user signs out or
// another user signs in, ITKJ Remote's service starts its program again in the new Windows session, and the
// connection drops. The viewer tries again on its own, with the password and token of its launch link, so:
//   - while a session is connected, the device stays armed with that session's password (armed again for an hour
//     at a time, keepArmed), so the new program takes the viewer back as soon as it runs;
//   - the launch token lasts as long as a session may (remoteMaxConnected);
//   - a session whose connection was lost, or closed by the device without IT-Kajigger ending it, may take a new
//     connection for remoteReconnectWindow; then the device is disarmed and the password forgotten (sweepReconnects).
// A session a technician ended is disarmed at once, as before. One session is armed on a device at a time, so a
// newer session of the device is never replaced by an older one being armed again.

import (
	"context"
	"log/slog"
	"time"

	"kajigger/internal/app"
)

const (
	// remoteKeepArmedSeconds is how long each arm of a connected session lasts on the device (the agent's longest).
	remoteKeepArmedSeconds = 3600
	// remoteRearmEvery is when a connected session is armed again, well before its arm runs out.
	remoteRearmEvery = 40 * time.Minute
	// remoteReconnectWindow is how long a session that lost its connection may take a new one.
	remoteReconnectWindow = 3 * time.Minute
)

// remoteNewerActive is true when the session's device has a newer session that is still going: that one is the
// device's armed session now, and this one must not take its place.
const remoteNewerActive = `exists (select 1 from remote_sessions o where o.device_id = s.device_id and o.id <> s.id
	and o.created_at > s.created_at and o.status in ('arming', 'armed', 'launched', 'connected'))`

// keepArmed arms the device again for a connected session, with the session's own password, so a dropped connection
// can come back. Nothing happens when the session is not connected, has no password kept, has a newer session on its
// device, or its device is offline (it is tried again by the sweep).
func (m *module) keepArmed(ctx context.Context, sessionID string) {
	m.armAgain(ctx, sessionID, "connected", remoteKeepArmedSeconds)
}

// armAgain arms the device again for a session in this status, with the session's own password, for ttl seconds.
func (m *module) armAgain(ctx context.Context, sessionID, status string, ttl int) {
	var deviceID int64
	var mode string
	var sealed []byte
	var endsAt *time.Time
	// A support session has no device to arm: its app keeps the password for the whole request (remote_support.go).
	err := m.a.DB.QueryRow(ctx, `select s.device_id, s.mode, s.password_enc, s.ends_at from remote_sessions s
		where s.id = $1::text::uuid and s.status = $2 and s.password_enc is not null and s.device_id is not null
			and not `+remoteNewerActive,
		sessionID, status).Scan(&deviceID, &mode, &sealed, &endsAt)
	if err != nil {
		return // not in that status any more, nothing kept, a newer session, or gone
	}
	if endsAt != nil {
		// A guest session is never armed past its time limit (remote_guest.go). The agent takes 10 seconds at least.
		left := int(time.Until(*endsAt).Seconds())
		if left < 10 {
			return
		}
		ttl = min(ttl, left)
	}
	password, err := m.a.Vault.Open(sealed)
	if err != nil {
		slog.Warn("remote reconnect: open the session password", "session", sessionID, "err", err)
		return
	}
	frame := map[string]any{"type": "remote", "action": "arm", "session_id": sessionID, "mode": mode,
		"ttl_seconds": ttl, "password": password}
	// The agent's "armed" answer sets rearmed_at, or armed_at before the session is connected (onRemoteState). Until
	// rearmed_at is set, the sweep sends this again.
	m.hub.sendTo(deviceID, frame)
}

// sessionArming is true while the session waits for its first arm answer.
func (m *module) sessionArming(ctx context.Context, sessionID string) bool {
	var arming bool
	_ = m.a.DB.QueryRow(ctx, `select status = 'arming' from remote_sessions where id = $1::text::uuid`, sessionID).Scan(&arming)
	return arming
}

// sweepReconnects arms connected sessions again before their arm runs out, and closes the reconnect window of sessions
// whose connection did not come back: their device is disarmed and the password is forgotten.
func (m *module) sweepReconnects(ctx context.Context) {
	// Due: armed long enough ago, or never armed again since connecting (that arm failed or went unanswered).
	rows, err := m.a.DB.Query(ctx, `select s.id::text from remote_sessions s
		where s.status = 'connected' and s.password_enc is not null and s.device_id is not null
			and (s.rearmed_at < now() - make_interval(secs => $1::int)
				or (s.rearmed_at is null and coalesce(s.connected_at, s.created_at) < now() - interval '1 minute'))`,
		int(remoteRearmEvery.Seconds()))
	if err == nil {
		var due []string
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				due = append(due, id)
			}
		}
		rows.Close()
		for _, id := range due {
			m.keepArmed(ctx, id)
		}
	}

	type closed struct {
		id       string
		deviceID int64
		clientID *int64
	}
	rows, err = m.a.DB.Query(ctx, `update remote_sessions set password_enc = null
		where status = 'ended' and reconnect_until is not null and reconnect_until <= now() and password_enc is not null
			and device_id is not null
		returning id::text, device_id, client_id`)
	if err != nil {
		return
	}
	var done []closed
	for rows.Next() {
		var c closed
		if rows.Scan(&c.id, &c.deviceID, &c.clientID) == nil {
			done = append(done, c)
		}
	}
	rows.Close()
	for _, c := range done {
		// A disarm for a session that is no longer the device's armed one changes nothing there (agent protocol 9.3).
		m.hub.sendTo(c.deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": c.id})
		var client int64
		if c.clientID != nil {
			client = *c.clientID
		}
		m.a.LogActivity(ctx, app.Activity{ClientID: client, DeviceID: c.deviceID, Kind: "remote.ended",
			Message: "Remote control did not reconnect within 3 minutes, so the device was closed to it",
			Data:    map[string]any{"session_id": c.id}})
	}
}
