package rmm

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestBackgroundActivitySettings(t *testing.T) {
	s := mustNormalize(t, "background_activity", `{"error_reporting_off": true, "search_indexing_off": false, "xbox_off": null}`)
	if len(s) != 2 || s["error_reporting_off"] != true || s["search_indexing_off"] != false {
		t.Errorf("settings: %v", s)
	}
	want := `background:error_reporting_off service:wersvc registry:hklm:software\policies\microsoft\windows\windows error reporting|disabled service:wsearch`
	if got := strings.Join(conflictKeys("background_activity", s), " "); got != want {
		t.Errorf("keys: %s", got)
	}
	for _, bad := range []string{`{}`, `{"xbox_off": null}`, `{"xbox_off": "yes"}`, `{"wuauserv_off": true}`, `{"services": ["WerSvc"]}`} {
		if _, err := normalizeSettings(cfgTypes["background_activity"], json.RawMessage(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// TestBackgroundActivityShares: no key belongs to two switches, and each switch stays within what the types it shares
// keys with may manage.
func TestBackgroundActivityShares(t *testing.T) {
	seen := map[string]string{}
	for _, sw := range backgroundSwitches {
		keys := backgroundActivityKeys(map[string]any{sw.name: true})
		if len(keys) == 0 {
			t.Errorf("%s touches nothing", sw.name)
		}
		for _, k := range keys {
			if seen[k] != "" {
				t.Errorf("%s: %s and %s", k, seen[k], sw.name)
			}
			seen[k] = sw.name
		}
		for _, name := range sw.services {
			mustNormalize(t, "features_services", `{"services": [{"name": "`+name+`", "startup": "disabled"}]}`)
		}
		for _, p := range sw.policies {
			path, name, _ := strings.Cut(p, "|")
			if why := registryRefusal("machine", path, name); why != "" {
				t.Error(why)
			}
		}
	}
	for other, want := range map[string]string{
		`{"type": "features_services", "settings": {"services": [{"name": "wersvc", "startup": "manual"}]}}`: "both set service:wersvc",
		`{"type": "registry", "settings": {"hive": "machine", "values": [{"path": "SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting",
			"name": "Disabled", "type": "dword", "data": 1}]}}`: "both set registry:hklm",
	} {
		var in []cfgPartInput
		if err := json.Unmarshal([]byte(`[{"type": "background_activity", "settings": {"error_reporting_off": true}}, `+other+`]`), &in); err != nil {
			t.Fatal(err)
		}
		if _, err := applyParts(nil, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", other, err, want)
		}
	}
}

// TestBackgroundActivityMatchesAgent: the agent's list names the same switches, services, and policies. A difference
// would let two configurations manage the same thing on a device.
func TestBackgroundActivityMatchesAgent(t *testing.T) {
	raw, err := os.ReadFile("../../../agent/crates/common/src/configs/background_activity.rs")
	if err != nil {
		t.Skip("the agent's source is not here")
	}
	src, _, _ := strings.Cut(string(raw), "#[cfg(test)]")
	for _, sw := range backgroundSwitches {
		want := []string{sw.name}
		want = append(want, sw.services...)
		for _, p := range sw.policies {
			path, name, _ := strings.Cut(p, "|")
			want = append(want, name)
			if path+"|" != appCompatPolicy {
				want = append(want, path)
			}
		}
		for _, w := range want {
			if strings.Count(src, `"`+w+`"`) != 1 {
				t.Errorf("%s: the agent does not name %q once", sw.name, w)
			}
		}
	}
	if n := strings.Count(src, `_off",`); n != len(backgroundSwitches) {
		t.Errorf("the agent has %d switches, the server %d", n, len(backgroundSwitches))
	}
}

func TestBackgroundActivityNeedsItsAgent(t *testing.T) {
	m := &module{hub: newHub()}
	if _, typeOK := m.configSupport(-1, "0.1.47"); typeOK("background_activity") || !typeOK("firewall_profiles") {
		t.Error("an offline 0.1.47 has the other types, not this one")
	}
	if _, typeOK := m.configSupport(-1, configBackgroundMinAgent); !typeOK("background_activity") {
		t.Error("its own version has it")
	}
	if got := partMinAgent("background_activity", nil); got != configBackgroundMinAgent {
		t.Errorf("a device that is too old is told %s", got)
	}
	if !slices.Contains(cfgTypeNames(), "background_activity") {
		t.Error("the type is not offered")
	}
}
