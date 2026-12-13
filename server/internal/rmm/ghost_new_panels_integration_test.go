//go:build integration

// New Ghost Shell panels come on in existing policies, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'GhostNewPanels' -v
package rmm

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// TestGhostNewPanels: an install from before 0.1.6 gets Registry and Files in each policy that lists its panels,
// once. A policy that turns a panel off afterwards keeps it off, a fresh install only writes the record, and the
// change is in the audit log with the policies' names.
func TestGhostNewPanels(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var before json.RawMessage
	hadSetting, err := a.GetSetting(ctx, ghostPanelsAddedKey, &before)
	mustDo(t, err)
	ids := map[string]int64{}
	policy := func(name, ghost string) {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values($1||' '||$2, 'windows_workstation', $3::text::jsonb) returning id`,
			name, stamp, `{"ghost": `+ghost+`}`).Scan(&id))
		ids[name] = id
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, id := range ids {
			_, _ = a.DB.Exec(bg, `delete from policies where id = $1`, id)
		}
		if hadSetting {
			_ = a.SetSetting(bg, ghostPanelsAddedKey, before)
		} else {
			_, _ = a.DB.Exec(bg, `delete from settings where key = $1`, ghostPanelsAddedKey)
		}
	})
	policy("Panels both", `{"enabled": true, "read": ["events", "services", "printers", "processes"], "write": ["services", "printers", "processes"]}`)
	policy("Panels read", `{"read": ["events"]}`)
	policy("Panels none", `{"enabled": true}`)
	lists := func(name string) (read, write []string, hasWrite bool) {
		var g struct {
			Read  []string  `json:"read"`
			Write *[]string `json:"write"`
		}
		var raw []byte
		mustDo(t, a.DB.QueryRow(ctx, `select coalesce(config -> 'ghost', '{}') from policies where id = $1`, ids[name]).Scan(&raw))
		mustDo(t, json.Unmarshal(raw, &g))
		if g.Write != nil {
			return g.Read, *g.Write, true
		}
		return g.Read, nil, false
	}

	// An install from before 0.1.6.
	mustExec(t, ctx, a.DB, `delete from settings where key = $1`, ghostPanelsAddedKey)
	mustDo(t, m.addNewGhostPanels(ctx, false))
	if r, w, _ := lists("Panels both"); !slices.Contains(r, "registry") || !slices.Contains(r, "files") || !slices.Contains(w, "registry") || !slices.Contains(w, "files") {
		t.Fatalf("both lists: read %v, write %v", r, w)
	}
	if r, _, hasWrite := lists("Panels read"); !slices.Equal(r, []string{"events", "registry", "files"}) || hasWrite {
		t.Fatalf("read only: read %v, write set %v", r, hasWrite)
	}
	if r, _, hasWrite := lists("Panels none"); r != nil || hasWrite {
		t.Fatalf("no lists: read %v, write set %v", r, hasWrite)
	}
	var done []string
	if _, err := a.GetSetting(ctx, ghostPanelsAddedKey, &done); err != nil || !slices.Equal(done, ghostPanels) {
		t.Fatalf("record: %v %v", done, err)
	}
	var summary string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where action = 'update' and entity_type = 'policy' and user_name = 'System'
		order by id desc limit 1`).Scan(&summary))
	if !strings.Contains(summary, "Registry, Files") || !strings.Contains(summary, "Panels both "+stamp) || strings.Contains(summary, "Panels none "+stamp) {
		t.Fatalf("audit: %q", summary)
	}

	// Turned off afterwards: stays off.
	mustExec(t, ctx, a.DB, `update policies set config = jsonb_set(config, '{ghost,read}', '["events"]') where id = $1`, ids["Panels read"])
	mustDo(t, m.addNewGhostPanels(ctx, false))
	if r, _, _ := lists("Panels read"); !slices.Equal(r, []string{"events"}) {
		t.Fatalf("turned off afterwards: read %v", r)
	}

	// A fresh install: the record only.
	mustExec(t, ctx, a.DB, `delete from settings where key = $1`, ghostPanelsAddedKey)
	mustDo(t, m.addNewGhostPanels(ctx, true))
	if r, _, _ := lists("Panels read"); !slices.Equal(r, []string{"events"}) {
		t.Fatalf("fresh install changed a policy: read %v", r)
	}
	done = nil
	if _, err := a.GetSetting(ctx, ghostPanelsAddedKey, &done); err != nil || !slices.Equal(done, ghostPanels) {
		t.Fatalf("fresh record: %v %v", done, err)
	}
}
