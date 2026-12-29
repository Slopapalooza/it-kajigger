//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

// What a device's agent is sent, built with a real database (only read here; TestMain is in fields_integration_test.go).
func TestChocoProxyInTheAgentsPolicy(t *testing.T) {
	requireTestDB(t)
	m := &module{a: testApp, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	build := func(cfg map[string]any) *effectivePolicy {
		t.Helper()
		ep, err := m.buildEffective(context.Background(), 1, "test", cfg)
		mustDo(t, err)
		return ep
	}
	without := mustJSON(t, `{"third_party": {"enabled": false}}`)
	office := mustJSON(t, `{"third_party": {"enabled": false, "proxy": {"address": "proxy.example.com", "port": 8080}}}`)

	// The proxy counts also while third-party updates are off.
	sent, err := json.Marshal(build(office).AgentCfg)
	mustDo(t, err)
	got := mustJSON(t, string(sent))["chocolatey"]
	if want := sampleFrame(t, "policy-chocolatey-proxy.json")["chocolatey"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}

	// Without one the agent gets the same policy, under the same version, as before there was such a setting.
	plain := build(without)
	if _, sent := plain.AgentCfg["chocolatey"]; sent {
		t.Fatal("a policy without a proxy has a chocolatey section")
	}
	removed := build(mergeConfig(office, mustJSON(t, `{"third_party": {"proxy": {"address": "", "port": 0}}}`)))
	if plain.AgentVer != removed.AgentVer || plain.AgentVer == build(office).AgentVer {
		t.Fatalf("policy versions: without %d, removed %d, with %d", plain.AgentVer, removed.AgentVer, build(office).AgentVer)
	}
}
