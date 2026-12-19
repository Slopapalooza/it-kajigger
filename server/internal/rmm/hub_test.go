package rmm

import (
	"testing"
	"time"
)

// A device's "for N minutes" readings belong to one connection: a high reading before it went offline does not count
// toward one after it returns (review D1-13).
func TestHubBreachClearedPerConnection(t *testing.T) {
	h := newHub()
	start := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	c := &agentConn{deviceID: 7, done: make(chan struct{})}
	h.add(c)
	if got := h.breachSince(7, "cpu-high", start); !got.Equal(start) {
		t.Fatalf("first breach: %v", got)
	}
	if got := h.breachSince(7, "cpu-high", start.Add(5*time.Minute)); !got.Equal(start) {
		t.Fatalf("breach kept within a connection: %v", got)
	}
	h.remove(c)
	next := start.Add(22 * time.Hour)
	if got := h.breachSince(7, "cpu-high", next); !got.Equal(next) {
		t.Errorf("breach after a disconnect starts over: %v", got)
	}
	// A new connection that replaces the old one starts over too.
	h.add(&agentConn{deviceID: 7, done: make(chan struct{})})
	later := next.Add(time.Minute)
	if got := h.breachSince(7, "cpu-high", later); !got.Equal(later) {
		t.Errorf("breach after a reconnect starts over: %v", got)
	}
}
