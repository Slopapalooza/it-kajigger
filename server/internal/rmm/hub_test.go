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

// The offline check reads each offline device's offline condition from a cache that a policy change clears (review
// D1-15).
func TestOfflineConditionCache(t *testing.T) {
	m := &module{policies: &policyCache{m: map[int64]cachedPolicy{}}}
	m.policies.m[1] = cachedPolicy{at: time.Now(), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{
		{ID: "cpu", Type: "cpu"}, {ID: "off-disabled", Type: "offline", Disabled: true}, {ID: "off", Type: "offline", Name: "Offline"},
	}}}}
	m.policies.m[2] = cachedPolicy{at: time.Now(), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{{ID: "cpu", Type: "cpu"}}}}}
	if c, err := m.offlineCondition(t.Context(), 1); err != nil || c == nil || c.ID != "off" {
		t.Fatalf("device 1: %v %v", c, err)
	}
	if c, err := m.offlineCondition(t.Context(), 2); err != nil || c != nil {
		t.Fatalf("device 2 has none: %v %v", c, err)
	}
	// Cached: a changed policy is not read again until the cache is cleared.
	m.policies.m[2] = cachedPolicy{at: time.Now(), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{{ID: "off", Type: "offline"}}}}}
	if c, _ := m.offlineCondition(t.Context(), 2); c != nil {
		t.Fatalf("device 2 read again before the cache expired: %v", c)
	}
	m.policies.clear()
	m.policies.m[2] = cachedPolicy{at: time.Now(), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{{ID: "off", Type: "offline"}}}}}
	if c, _ := m.offlineCondition(t.Context(), 2); c == nil || c.ID != "off" {
		t.Errorf("device 2 after a policy change: %v", c)
	}
}
