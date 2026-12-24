package rmm

import (
	"reflect"
	"testing"
)

func TestStackLayers(t *testing.T) {
	levels := []folderLevel{
		{ID: 1, Kind: "global", Policies: []levelPolicy{{ID: 10, Name: "Global WS", DeviceClass: "windows_workstation", Enabled: true}}},
		{ID: 2, Kind: "client", Name: "Acme", ReplaceInherited: true, Policies: []levelPolicy{
			{ID: 20, Name: "Acme servers", DeviceClass: "windows_server", Enabled: true}}},
		{ID: 3, Kind: "folder", Name: "Workstations", Policies: []levelPolicy{
			{ID: 30, Name: "Top", DeviceClass: "all", Enabled: true},
			{ID: 31, Name: "Off", DeviceClass: "windows_workstation", Enabled: false},
			{ID: 32, Name: "Low", DeviceClass: "windows_workstation", Enabled: true}}},
	}
	type got struct {
		id     int64
		folder string
		ok     bool
		reason string
	}
	summarize := func(ls []policyLayer) []got {
		var out []got
		for _, l := range ls {
			out = append(out, got{l.PolicyID, l.FolderName, l.Applied, l.Reason})
		}
		return out
	}
	// A workstation: the client root has nothing for it, so it does not replace the global level.
	want := []got{{30, "Acme › Workstations", true, ""}, {31, "Acme › Workstations", false, "disabled"}, {32, "Acme › Workstations", true, ""},
		{20, "Acme", false, "other_class"}, {10, "All clients", true, ""}}
	if g := summarize(stackLayers(levels, "windows_workstation")); !reflect.DeepEqual(g, want) {
		t.Errorf("workstation:\n got  %v\n want %v", g, want)
	}
	// A server: the client root applies to it and replaces the global level.
	want = []got{{30, "Acme › Workstations", true, ""}, {31, "Acme › Workstations", false, "disabled"}, {32, "Acme › Workstations", false, "other_class"},
		{20, "Acme", true, ""}, {10, "All clients", false, "replaced"}}
	if g := summarize(stackLayers(levels, "windows_server")); !reflect.DeepEqual(g, want) {
		t.Errorf("server:\n got  %v\n want %v", g, want)
	}
	if g := stackLayers(nil, "linux"); g == nil || len(g) != 0 {
		t.Errorf("no levels: %v, want an empty list", g)
	}
}

func TestTrackSources(t *testing.T) {
	src := map[string]int{}
	// Weakest first, as effectiveForFolder calls it.
	trackSources(src, map[string]any{
		"patching":    map[string]any{"enabled": true, "approvals": map[string]any{"critical": "approve"}},
		"third_party": map[string]any{"exclude": []any{"a"}},
		"conditions":  []any{map[string]any{"id": "c1"}, map[string]any{"id": "c2"}},
		"reboot":      map[string]any{"mode": "never"},
	}, "", 2)
	trackSources(src, map[string]any{
		"patching":    map[string]any{"approvals": map[string]any{"low": "approve"}},
		"third_party": map[string]any{"exclude": []any{"b"}},
		"conditions":  []any{map[string]any{"id": "c2"}},
		"reboot":      "off", // a whole value replaces the object below it
	}, "", 1)
	want := map[string]int{"patching.enabled": 2, "patching.approvals.critical": 2, "patching.approvals.low": 1,
		"third_party.exclude": 1, "conditions[c1]": 2, "conditions[c2]": 1, "reboot": 1}
	if !reflect.DeepEqual(src, want) {
		t.Errorf("sources:\n got  %v\n want %v", src, want)
	}
	ep := &effectivePolicy{Sources: src, Layers: []policyLayer{{Kind: "overrides"}, {PolicyName: "Strong"}, {PolicyName: "Weak"}}}
	if l := ep.sourceOf("patching"); l == nil || l.PolicyName != "Strong" {
		t.Errorf("sourceOf(patching) = %v, want the strongest layer under it", l)
	}
	if l := ep.sourceOf("conditions[c1]"); l == nil || l.PolicyName != "Weak" {
		t.Errorf("sourceOf(conditions[c1]) = %v", l)
	}
	if ep.sourceOf("antivirus") != nil {
		t.Error("a section nobody sets has a source")
	}
	// An empty list of items with ids keeps the weaker layers' items (mergeByID does), so their sources stay. An empty
	// list over a whole value, or over nothing, replaces it.
	trackSources(src, map[string]any{"conditions": []any{}, "reboot": []any{}, "files": []any{}}, "", 0)
	if src["conditions[c1]"] != 2 || src["conditions[c2]"] != 1 || src["reboot"] != 0 || src["files"] != 0 {
		t.Errorf("empty lists: %v", src)
	}
	merged := mergeConfig(map[string]any{"conditions": []any{map[string]any{"id": "c1"}}}, map[string]any{"conditions": []any{}})
	if len(merged["conditions"].([]any)) != 1 {
		t.Errorf("mergeByID no longer keeps items under an empty list: %v", merged)
	}
}
