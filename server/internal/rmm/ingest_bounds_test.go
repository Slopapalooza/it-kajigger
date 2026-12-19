package rmm

import (
	"strings"
	"testing"
	"time"
)

func TestBoundEventData(t *testing.T) {
	small := map[string]any{"action": "pushed", "name": "tool.exe"}
	if got := boundEventData(small); got["name"] != "tool.exe" {
		t.Fatalf("small data changed: %v", got)
	}
	if boundEventData(nil) != nil {
		t.Fatal("nil data")
	}
	big := map[string]any{"blob": strings.Repeat("x", maxEventData)}
	got := boundEventData(big)
	if got["truncated"] != true || got["blob"] != nil {
		t.Fatalf("large data kept: %v", len(got))
	}
}

func TestSyncNetBoxDebounced(t *testing.T) {
	m := &module{}
	now := time.Now()
	id := int64(-424242)
	netBoxSyncs.mu.Lock()
	if netBoxSyncs.last == nil {
		netBoxSyncs.last = map[int64]time.Time{}
	}
	netBoxSyncs.last[id] = now // as if one had just started; within the window nothing starts (no database needed)
	netBoxSyncs.mu.Unlock()
	if m.syncNetBoxDebounced(id, now.Add(time.Minute)) {
		t.Fatal("a second sync within the window started")
	}
}
