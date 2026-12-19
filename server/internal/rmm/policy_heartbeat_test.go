package rmm

import "testing"

// TestPolicyHeartbeatFloor: the API refuses a heartbeat below 15 seconds, as the UI does (review D3-08).
func TestPolicyHeartbeatFloor(t *testing.T) {
	m := &module{}
	for _, hb := range []any{float64(15), float64(60), 3600, nil} {
		if err := m.validatePolicyConfig(map[string]any{"agent": map[string]any{"heartbeat_seconds": hb}}); err != nil {
			t.Errorf("heartbeat %v refused: %v", hb, err)
		}
	}
	for _, hb := range []any{float64(14), float64(10), 0, -5, "often"} {
		if err := m.validatePolicyConfig(map[string]any{"agent": map[string]any{"heartbeat_seconds": hb}}); err == nil {
			t.Errorf("heartbeat %v accepted", hb)
		}
	}
	for _, cfg := range []map[string]any{{}, {"agent": map[string]any{"inventory_minutes": float64(60)}}} {
		if err := m.validatePolicyConfig(cfg); err != nil {
			t.Errorf("%v refused: %v", cfg, err)
		}
	}
}
