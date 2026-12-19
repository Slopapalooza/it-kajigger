package rmm

import (
	"encoding/json"
	"sync"
	"time"
)

// What one agent frame can make the server store (review B-05). The websocket frame limit is 4 MiB; an event's data
// and a system inventory section are a few KiB in practice.
const (
	maxEventData     = 16 << 10
	maxSystemSection = 64 << 10
	// netBoxSyncEvery is how often a device's own inventory reports start a NetBox synchronization. Enrollment and
	// technician changes synchronize at once.
	netBoxSyncEvery = 10 * time.Minute
)

// boundEventData returns data, or a note of its size when it is larger than maxEventData.
func boundEventData(data map[string]any) map[string]any {
	if data == nil {
		return nil
	}
	b, err := json.Marshal(data)
	if err != nil || len(b) <= maxEventData {
		return data
	}
	return map[string]any{"truncated": true, "bytes": len(b)}
}

var netBoxSyncs struct {
	mu   sync.Mutex
	last map[int64]time.Time
}

// syncNetBoxDebounced starts a NetBox synchronization for a device unless its inventory started one in the last
// netBoxSyncEvery.
func (m *module) syncNetBoxDebounced(deviceID int64, now time.Time) bool {
	netBoxSyncs.mu.Lock()
	if netBoxSyncs.last == nil || len(netBoxSyncs.last) > 100000 {
		netBoxSyncs.last = map[int64]time.Time{}
	}
	if t, ok := netBoxSyncs.last[deviceID]; ok && now.Sub(t) < netBoxSyncEvery {
		netBoxSyncs.mu.Unlock()
		return false
	}
	netBoxSyncs.last[deviceID] = now
	netBoxSyncs.mu.Unlock()
	go m.syncNetBox(deviceID)
	return true
}
