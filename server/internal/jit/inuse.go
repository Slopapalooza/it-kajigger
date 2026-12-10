package jit

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// revokeHeldFor is how long a device's agent must have been demonstrably connected to this server since a lease's revoke
// (revokeHeld) before a lease still in use counts as used after the revocation (review W1T3d4c-L1, W1T3d4c3-L1, L2). A
// broker ends a lease at once on an urgent revoke, and within closure_grace_s (at most 60 seconds) on another, so three
// minutes leaves room for its close to reach the server.
const revokeHeldFor = 3 * time.Minute

// inUseRepeat is how often the worker pass acts again on one lease still in use after its revocation: it resends the
// revoke and raises the alert again (the alert stays one open alert per lease; a resolved one opens again).
const inUseRepeat = 10 * time.Minute

// maxPresenceSpans bounds the connections remembered for one device. Older ones are dropped once the newer ones add up
// to revokeHeldFor (they can no longer change revokeHeld). Past the bound the oldest goes anyway, and its time is carried
// into the oldest one kept (review W1AT-L2), so an agent that reconnects hundreds of times, each connection carrying
// under a second of frames, still adds up, and is not remembered without end.
const maxPresenceSpans = 256

// catchUpLimit is how long after a connect a broker that has not sent its state may still be catching up (review
// W1T3d4c3-N1, W1AT-L1): a hard limit per connection, however much the broker sends. A broker sends its outbox in order
// and without pause after a reconnect, then its state.
const catchUpLimit = 90 * time.Second

// catchUpMaxDelay is the most that catching up holds off the in-use alert for one lease, in all, from the first time
// the alert would have been raised (review W1AT-L1): a broker that reconnects every minute, or never says it caught
// up, still raises it.
const catchUpMaxDelay = 3 * time.Minute

// presence is what a device's agent showed of itself to this server process (review W1T3d4c3-L1, L2): one span per
// connection, from its connect to the last frame the server read on it, oldest first; the last is the current
// connection.
type presence struct {
	spans     []presenceSpan
	connected time.Time // when the current connection opened
	// caughtUp: the last state the broker sent on the current connection says it is online. A broker sends its state
	// after everything it had queued when the connection opened, so reports before it may be old ones replayed.
	caughtUp bool
	lastUp   time.Time // when the server last read a broker envelope on the current connection
}

type presenceSpan struct{ from, to time.Time }

// noteConnected records that a device's agent connected to this server process: a new span, and a broker not known to
// have caught up. An earlier span is cut at at (review W1AT-N1): a frame read on the old connection after the new one
// took its time counts up to the connect, not past it.
func (m *module) noteConnected(deviceID int64, at time.Time) {
	m.presMu.Lock()
	defer m.presMu.Unlock()
	if m.presence == nil {
		m.presence = map[int64]*presence{}
	}
	p := m.presence[deviceID]
	if p == nil {
		p = &presence{}
		m.presence[deviceID] = p
	}
	kept := p.spans[:0]
	for _, s := range p.spans {
		if s.to.After(at) {
			s.to = at
		}
		// A connection with nothing read after its connect counts for no revoke.
		if s.to.After(s.from) {
			kept = append(kept, s)
		}
	}
	p.spans = kept
	var sum time.Duration
	for i := len(p.spans) - 1; i >= 0; i-- {
		if sum >= revokeHeldFor {
			p.spans = append([]presenceSpan(nil), p.spans[i+1:]...)
			break
		}
		if len(p.spans)-i > maxPresenceSpans-1 {
			// Past the bound: the older spans go, and their time moves the oldest kept span's start back (review W1AT-L2).
			var carried time.Duration
			for _, s := range p.spans[:i+1] {
				carried += s.to.Sub(s.from)
			}
			p.spans = append([]presenceSpan(nil), p.spans[i+1:]...)
			p.spans[0].from = p.spans[0].from.Add(-carried)
			break
		}
		sum += p.spans[i].to.Sub(p.spans[i].from)
	}
	p.spans = append(p.spans, presenceSpan{from: at, to: at})
	p.connected, p.caughtUp, p.lastUp = at, false, time.Time{}
}

// noteFrame records a frame the server read from a device's agent: its current connection was there at least until at.
func (m *module) noteFrame(deviceID int64, at time.Time) {
	m.presMu.Lock()
	defer m.presMu.Unlock()
	if p := m.presence[deviceID]; p != nil && len(p.spans) > 0 && at.After(p.spans[len(p.spans)-1].to) {
		p.spans[len(p.spans)-1].to = at
	}
}

// noteEnvelope records a broker envelope the server read on a device's current connection (review W1T3d4c3-N1).
func (m *module) noteEnvelope(deviceID int64, at time.Time) {
	m.presMu.Lock()
	defer m.presMu.Unlock()
	if p := m.presence[deviceID]; p != nil && at.After(p.lastUp) {
		p.lastUp = at
	}
}

// noteState records a stored broker state read on a device's current connection (review W1T3d4c3-N1, W1AT-N2). One that
// says the broker is online ends its replay. One that says offline was queued while its agent was away (a broker queues
// one within a second of losing its connection), so the replay goes on, whatever an earlier state on the connection
// said: an online state sent just before the drop and replayed first.
func (m *module) noteState(deviceID int64, online bool) {
	m.presMu.Lock()
	defer m.presMu.Unlock()
	if p := m.presence[deviceID]; p != nil {
		p.caughtUp = online
	}
}

// catchingUp says whether a device's broker may still be replaying what it queued while its agent was away (review
// W1T3d4c3-N1): it sent envelopes on the current connection, opened less than catchUpLimit ago (review W1AT-L1), and
// not yet its state. A lease shown in use then may have its close further back in the queue. A broker that sends
// nothing is not catching up, so a broker that stopped answering is still counted.
func (m *module) catchingUp(deviceID int64, now time.Time) bool {
	m.presMu.Lock()
	defer m.presMu.Unlock()
	p := m.presence[deviceID]
	return p != nil && !p.caughtUp && !p.lastUp.IsZero() && now.Sub(p.connected) < catchUpLimit
}

// alertHeld says whether the in-use alert for a lease waits because its device's broker is catching up (catchingUp).
// It waits at most catchUpMaxDelay in all, from the first time it waited (review W1AT-L1), whatever the connections do.
// The revoke is sent all the same.
func (m *module) alertHeld(deviceID int64, leaseUID string, now time.Time) bool {
	if !m.catchingUp(deviceID, now) {
		return false
	}
	key := fmt.Sprintf("%d/%s", deviceID, leaseUID)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inUseHeld == nil {
		m.inUseHeld = map[string]time.Time{}
	}
	first, ok := m.inUseHeld[key]
	if !ok {
		m.inUseHeld[key] = now
		return true
	}
	return now.Sub(first) < catchUpMaxDelay
}

// revokeHeld says whether a device's agent has been demonstrably connected to this server for revokeHeldFor since a
// lease revoke asked at requestedAt (review W1T3d4c-L1, N1, W1T3d4c3-L1, L2), by the server's clock only: over every
// connection since the ask, the time from the later of its connect and the ask to the last frame the server read on
// it, added up. A reconnect resets nothing, and a connection that went silent stops counting at its last frame (the
// gateway notices a silent agent only after 210 seconds). Heartbeats, every 60 seconds, keep a live connection
// counting when the broker says nothing. Device clocks and the times in a replayed report play no part. A device
// whose agent has not connected since this server started never counts: the revoke reaches it at its next connect.
func (m *module) revokeHeld(deviceID int64, requestedAt time.Time) bool {
	if requestedAt.IsZero() {
		return false
	}
	m.presMu.Lock()
	defer m.presMu.Unlock()
	p := m.presence[deviceID]
	if p == nil {
		return false
	}
	var held time.Duration
	for _, s := range p.spans {
		from := s.from
		if requestedAt.After(from) {
			from = requestedAt
		}
		if s.to.After(from) {
			held += s.to.Sub(from)
		}
	}
	return held >= revokeHeldFor
}

// raiseRevokedInUse raises the alert for a lease in use after its revocation reached the device. The reason is the
// lease's revoke reason: the server's own words for a take-back, a technician's for a lease they ended.
func (m *module) raiseRevokedInUse(ctx context.Context, deviceID int64, leaseUID, reason string) {
	reason = strings.TrimRight(strings.TrimSpace(reason), ".")
	m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: staleAlertKey(leaseUID), Kind: "jit", Severity: "major", Title: "Admin access in use after it was revoked",
		Message: fmt.Sprintf("Lease %s is still in use on the device after the server asked it to end (reason: %s). The revocation was sent "+
			"again; check the device's Admin access tab.", leaseUID, nonEmpty(reason, "revoked")),
		Notify: true, Data: map[string]any{"lease_id": leaseUID}})
}

// inUsePage is how many leases one query of the in-use pass reads. The pass reads every page.
const inUsePage = 500

// revokedInUse is the worker pass of review W1T3d4c-L1: a broker reports a lease only when its state changes, so a
// lease it keeps in use after its revoke may never be reported again. The pass takes every lease still starting or
// active (a native lease can show starting for its whole life) whose device's agent has been there for revokeHeldFor
// since its revoke (revokeHeld), unless its broker is still catching up after a reconnect (alertHeld), makes its
// revoke urgent (it is past any closure grace), resends it while the device is connected, and raises the alert. It
// acts on one lease at most every inUseRepeat. now is the server's clock.
//
// Only devices whose agent connected since the server started can count (revokeHeld), so only their leases are read,
// and all of them, page by page: leases left open on devices long gone cannot crowd out a current one.
func (m *module) revokedInUse(ctx context.Context, now time.Time) {
	m.presMu.Lock()
	devices := make([]int64, 0, len(m.presence))
	for id := range m.presence {
		devices = append(devices, id)
	}
	m.presMu.Unlock()
	m.mu.Lock()
	if m.inUseActed == nil {
		m.inUseActed = map[string]time.Time{}
	}
	for key, at := range m.inUseActed {
		if now.Sub(at) > time.Hour {
			delete(m.inUseActed, key)
		}
	}
	for key, at := range m.inUseHeld {
		if now.Sub(at) > time.Hour {
			delete(m.inUseHeld, key)
		}
	}
	m.mu.Unlock()
	if len(devices) == 0 {
		return
	}
	type lease struct {
		id, device, client, request int64
		uid, reason                 string
		requestedAt                 time.Time
	}
	var afterAt time.Time
	var afterID int64
	for {
		rows, err := m.a.DB.Query(ctx, `select l.id, l.device_id, l.client_id, coalesce(l.request_id, 0), l.lease_uid, l.revoke_requested_at,
				coalesce(l.revoke_reason, '')
			from jit_leases l
			where l.device_id = any($2) and l.state in ('starting', 'active') and l.revoke_requested_at <= $1
				and (l.revoke_requested_at, l.id) > ($3, $4)
			order by l.revoke_requested_at, l.id limit $5`, now.Add(-revokeHeldFor), devices, afterAt, afterID, inUsePage)
		if err != nil {
			slog.Warn("jit leases in use after their revocation", "err", err)
			return
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (lease, error) {
			var l lease
			return l, row.Scan(&l.id, &l.device, &l.client, &l.request, &l.uid, &l.requestedAt, &l.reason)
		})
		if err != nil {
			slog.Warn("jit leases in use after their revocation", "err", err)
			return
		}
		for _, l := range list {
			if !m.revokeHeld(l.device, l.requestedAt) || m.alertHeld(l.device, l.uid, now) {
				continue
			}
			online := m.online(l.device)
			key := fmt.Sprintf("%d/%s", l.device, l.uid)
			m.mu.Lock()
			last, acted := m.inUseActed[key]
			due := !acted || now.Sub(last) >= inUseRepeat
			if due {
				m.inUseActed[key] = now
			}
			m.mu.Unlock()
			if !due {
				continue
			}
			// Past its closure grace, the lease gets no more: the revoke is urgent from here on, at every resend.
			tag, err := m.a.DB.Exec(ctx, `update jit_leases set revoke_urgent = true, updated_at = now() where id = $1 and not revoke_urgent`, l.id)
			if err != nil {
				slog.Warn("jit leases in use after their revocation", "device", l.device, "lease", l.uid, "err", err)
			}
			delivered := online && m.send(l.device, "revoke", map[string]any{"scope": "lease", "id": l.uid, "reason": l.reason, "urgent": true})
			if err == nil && tag.RowsAffected() == 1 {
				// The step to urgent, once on the timeline (review W1GR-N2).
				m.eventLease(ctx, l.device, l.client, l.request, l.uid, "lease.revoke_requested", systemActor, map[string]any{"lease_id": l.uid,
					"reason": l.reason, "urgent": true, "escalated": true, "delivered": delivered})
			}
			m.raiseRevokedInUse(ctx, l.device, l.uid, l.reason)
		}
		if len(list) < inUsePage {
			return
		}
		afterAt, afterID = list[len(list)-1].requestedAt, list[len(list)-1].id
	}
}

// resolveStaleLocalCap closes the alert for passing maxStaleLocalLeases once the device is back under the bound
// (review W1T3d4c-N2).
func (m *module) resolveStaleLocalCap(ctx context.Context, deviceID int64) {
	var n int
	if err := m.a.DB.QueryRow(ctx, staleLocalOpenSQL, deviceID).Scan(&n); err != nil || n >= maxStaleLocalLeases {
		return
	}
	m.resolveAlert(ctx, deviceID, staleLocalCapAlertKey, fmt.Sprintf("The device has fewer than %d leases open under local approvals the server took back", maxStaleLocalLeases))
}
