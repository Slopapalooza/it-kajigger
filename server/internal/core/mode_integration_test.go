//go:build integration

// Switching between MSP and single company mode. Needs a migrated test database (kajigger_features or a
// kajigger_cr_* copy). The test archives clients for a while and puts everything back: the clients that were
// active, the mode setting, and the clients it created.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestModeSwitching(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}

	// Remember what to put back.
	rows, err := a.DB.Query(ctx, `select id from clients where archived_at is null`)
	if err != nil {
		t.Fatal(err)
	}
	active, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		t.Fatal(err)
	}
	var savedMode []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'mode'`).Scan(&savedMode)
	var created []int64
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `update clients set archived_at = null where id = any($1)`, active)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'setting' and entity_id = 'mode' and user_name = 'Mode Test'`)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, created)
		if savedMode == nil {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = 'mode'`)
		} else {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1 where key = 'mode'`, savedMode)
		}
	})
	newClient := func(name string) int64 {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		created = append(created, id)
		return id
	}
	var adminID int64 // a real user, so the audit entries can be written (and are removed afterward)
	if err := a.DB.QueryRow(ctx, `select min(id) from users`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	admin := &auth.User{ID: adminID, Name: "Mode Test", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	put := func(mode string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/mode", strings.NewReader(`{"mode":"`+mode+`"}`))
		req = req.WithContext(auth.WithUser(req.Context(), admin))
		rec := httptest.NewRecorder()
		if err := m.putMode(rec, req); err != nil {
			var he *httpx.Error
			if !errors.As(err, &he) {
				t.Fatalf("PUT mode %s: %v", mode, err)
			}
			return he.Status, map[string]any{"error": he.Message, "code": he.Code}
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Start from MSP mode, whatever the database was in (put back by the cleanup).
	if err := a.SaveMode(ctx, app.Mode{Mode: app.ModeMSP}); err != nil {
		t.Fatal(err)
	}

	// Two or more active clients: refused.
	first := newClient("Mode Test One")
	newClient("Mode Test Two")
	if status, out := put(app.ModeSingle); status != http.StatusConflict || out["code"] != "too_many_clients" {
		t.Fatalf("switch with several clients = %d %v, want 409", status, out)
	}
	if a.SingleCompany(ctx) {
		t.Fatal("a refused switch changed the mode")
	}

	// Exactly one active client: it becomes the company.
	if _, err := a.DB.Exec(ctx, `update clients set archived_at = now() where archived_at is null and id <> $1`, first); err != nil {
		t.Fatal(err)
	}
	if status, out := put(app.ModeSingle); status != http.StatusOK || out["mode"] != "single" || out["company_client_id"] != float64(first) {
		t.Fatalf("switch with one client = %d %v, want single with company %d", status, out, first)
	}
	if md := a.GetMode(ctx); !md.Single() || md.CompanyClientID != first {
		t.Fatalf("mode after the switch = %+v", md)
	}

	// Back to MSP mode: always allowed, the company is remembered, no client changes.
	if status, out := put(app.ModeMSP); status != http.StatusOK || out["mode"] != "msp" {
		t.Fatalf("switch back = %d %v", status, out)
	}
	if md := a.GetMode(ctx); md.Single() || md.CompanyClientID != first {
		t.Fatalf("mode after switching back = %+v, want MSP remembering %d", md, first)
	}
	var n int
	_ = a.DB.QueryRow(ctx, `select count(*) from clients where archived_at is null`).Scan(&n)
	if n != 1 {
		t.Fatalf("active clients after switching back = %d, want 1 (switching changes no clients)", n)
	}

	// No active client: one is created from the company name.
	if _, err := a.DB.Exec(ctx, `update clients set archived_at = now() where id = $1`, first); err != nil {
		t.Fatal(err)
	}
	status, out := put(app.ModeSingle)
	if status != http.StatusOK || out["mode"] != "single" {
		t.Fatalf("switch with no clients = %d %v", status, out)
	}
	id := int64(out["company_client_id"].(float64))
	created = append(created, id)
	if id == first {
		t.Fatal("an archived client became the company")
	}
	var name string
	_ = a.DB.QueryRow(ctx, `select name from clients where id = $1`, id).Scan(&name)
	if name == "" {
		t.Fatal("the created company has no name")
	}
}
