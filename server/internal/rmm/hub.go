package rmm

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

// agentConn is one connected agent.
type agentConn struct {
	deviceID  int64
	clientID  int64
	approved  bool
	safeMode  bool
	version   string          // the agent version from the hello of this connection
	caps      map[string]bool // capabilities from the agent's hello; read-only after connect
	policyVer atomic.Int64    // policy version the agent last reported
	// signingVer identifies the signing publishers this connection was last sent (0 = nothing yet, or
	// it could not be read: the next heartbeat tries again).
	signingVer  atomic.Uint64
	updateCheck atomic.Int64 // unix time the device was last considered for an agent update
	// offer is the agent update this connection was last sent (agentupdate.go, openOffer). offerMu has one offer decided
	// and sent before the next is considered.
	offerMu sync.Mutex
	offer   atomic.Pointer[updateOffer]
	// bitlockerForce is the unix time a technician asked to look at BitLocker again (policy_refresh.go), until the drive
	// report asked for then has come in.
	bitlockerForce atomic.Int64
	// serverURL is the server address the agent uses, from its hello ("" before agent 0.1.26).
	serverURL    string
	addressOffer atomic.Int64 // unix time the agent was last told the server's https address
	send         chan []byte  // frames queued for the writer goroutine
	done         chan struct{}
	closeOnce    sync.Once
	connected    time.Time
	// revoked is set when the key this connection signed in with was replaced: nothing it sends counts any more, and
	// nothing is sent to it.
	revoked atomic.Bool
	// addressesTold is the unix time the server last looked its own addresses up for this agent, which was isolated
	// then (isolated_address.go).
	addressesTold atomic.Int64
	// iconsWanted holds the software icon hashes this connection was asked for and has not sent yet.
	iconMu      sync.Mutex
	iconsWanted map[string]bool
}

func (c *agentConn) close() { c.closeOnce.Do(func() { close(c.done) }) }

// revoke ends a connection whose key was replaced. The final frames, if any, still go out: they take something back.
func (c *agentConn) revoke(final ...any) {
	if c.revoked.Swap(true) {
		return
	}
	if len(final) == 0 {
		c.close()
		return
	}
	for _, v := range final {
		if b, err := json.Marshal(v); err == nil {
			select {
			case c.send <- b:
			default:
			}
		}
	}
	time.AfterFunc(time.Second, c.close) // the writer sends what is queued first
}

// push queues a frame; it drops the connection instead of blocking when the agent stops reading.
func (c *agentConn) push(v any) bool {
	if c.revoked.Load() {
		return false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	select {
	case c.send <- b:
		return true
	case <-c.done:
		return false
	default:
		c.close()
		return false
	}
}

// hub tracks connected agents and per-device condition state.
type hub struct {
	mu    sync.RWMutex
	conns map[int64]*agentConn
	// breach[deviceID][conditionID] = when the condition first became true (for "for N minutes" rules). It holds
	// only readings of the current connection: a device's entries go when it connects or disconnects, so a high
	// reading before it went offline does not count toward one after it returns (review D1-13). A pending restart
	// is counted in the database instead (devices.reboot_pending_since), across disconnects and server restarts.
	breach map[int64]map[string]time.Time
}

func newHub() *hub {
	return &hub{conns: map[int64]*agentConn{}, breach: map[int64]map[string]time.Time{}}
}

// add registers a connection, closing any previous one for the same device.
func (h *hub) add(c *agentConn) {
	h.mu.Lock()
	if old := h.conns[c.deviceID]; old != nil {
		old.close()
	}
	h.conns[c.deviceID] = c
	delete(h.breach, c.deviceID)
	h.mu.Unlock()
}

// remove unregisters c if it is still the current connection; it reports whether it was.
func (h *hub) remove(c *agentConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[c.deviceID] == c {
		delete(h.conns, c.deviceID)
		delete(h.breach, c.deviceID)
		return true
	}
	return false
}

func (h *hub) get(deviceID int64) *agentConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[deviceID]
}

func (h *hub) online(deviceID int64) bool { return h.get(deviceID) != nil }

func (h *hub) all() []*agentConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*agentConn, 0, len(h.conns))
	for _, c := range h.conns {
		out = append(out, c)
	}
	return out
}

// sendTo queues a frame for a device; false when it is offline.
func (h *hub) sendTo(deviceID int64, v any) bool {
	if c := h.get(deviceID); c != nil {
		return c.push(v)
	}
	return false
}

// breachSince records that a condition is currently true and returns when it first became true.
func (h *hub) breachSince(deviceID int64, condID string, now time.Time) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.breach[deviceID]
	if m == nil {
		m = map[string]time.Time{}
		h.breach[deviceID] = m
	}
	if t, ok := m[condID]; ok {
		return t
	}
	m[condID] = now
	return now
}

func (h *hub) clearBreach(deviceID int64, condID string) {
	h.mu.Lock()
	if m := h.breach[deviceID]; m != nil {
		delete(m, condID)
	}
	h.mu.Unlock()
}
