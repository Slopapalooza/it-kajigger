package rmm

import (
	"encoding/json"
	"reflect"
	"testing"
)

// A new panel goes into each list a policy has: "write" only for a panel that can change things by default, never
// twice, and a list the policy leaves to the policy above it stays unset.
func TestAddGhostPanels(t *testing.T) {
	section := func(s string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, c := range []struct {
		name, in, want string
		add            []string
		changed        bool
	}{
		{"both lists", `{"read": ["events", "services"], "write": ["services"]}`, `{"read": ["events", "services", "registry", "files"], "write": ["services", "registry", "files"]}`,
			[]string{"registry", "files"}, true},
		{"read only", `{"enabled": true, "read": ["events"]}`, `{"enabled": true, "read": ["events", "registry"]}`, []string{"registry"}, true},
		{"no lists", `{"enabled": false, "terminal": "off"}`, `{"enabled": false, "terminal": "off"}`, []string{"registry", "files"}, false},
		{"already there", `{"read": ["registry", "files"], "write": ["files"]}`, `{"read": ["registry", "files"], "write": ["files", "registry"]}`,
			[]string{"registry", "files"}, true},
		{"view only by default", `{"read": [], "write": []}`, `{"read": ["events"], "write": []}`, []string{"events"}, true},
	} {
		got := section(c.in)
		if changed := addGhostPanels(got, c.add); changed != c.changed {
			t.Errorf("%s: changed = %v, want %v", c.name, changed, c.changed)
		}
		if want := section(c.want); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", c.name, got, want)
		}
	}
}
