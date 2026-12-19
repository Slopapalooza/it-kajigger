//go:build integration

// The device approval a new client starts with (review B-01). Needs a migrated test database (kajigger_features or a
// kajigger_cr_* copy); it puts the client_defaults setting back afterward.
package core

import (
	"context"
	"testing"
)

func TestNewClientApproval(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	var saved []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'client_defaults'`).Scan(&saved)
	t.Cleanup(func() {
		if saved == nil {
			_, _ = a.DB.Exec(context.Background(), `delete from settings where key = 'client_defaults'`)
		} else {
			_, _ = a.DB.Exec(context.Background(), `update settings set value = $1 where key = 'client_defaults'`, saved)
		}
	})
	for setting, want := range map[string]string{"automatic": "automatic", "manual": "manual"} {
		if err := a.SetSetting(ctx, "client_defaults", map[string]any{"device_approval": setting}); err != nil {
			t.Fatal(err)
		}
		if got := m.newClientApproval(ctx); got != want {
			t.Errorf("setting %s: got %s, want %s", setting, got, want)
		}
	}
	if _, err := a.DB.Exec(ctx, `delete from settings where key = 'client_defaults'`); err != nil {
		t.Fatal(err)
	}
	if got := m.newClientApproval(ctx); got != "manual" {
		t.Errorf("without the setting: got %s, want manual", got)
	}
}
