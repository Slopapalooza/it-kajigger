//go:build integration

// The saved NetBox token goes only to the address it was saved for, and connection tests are audited (review
// A2-22). Needs a migrated test database (kajigger_features or a kajigger_cr_* copy); it puts the NetBox settings
// back afterward.
package netbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

func testApp(t *testing.T) *app.App {
	t.Helper()
	if err := os.Chdir("../.."); err == nil {
		t.Cleanup(func() { _ = os.Chdir("internal/netbox") })
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "kajigger_features") && !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database (kajigger_features or a kajigger_cr_* copy); refusing to use another")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	return &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}}
}

func TestStoredTokenStaysWithItsHost(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	var savedCfg, savedTok []byte
	_ = a.DB.QueryRow(ctx, `select value, value_enc from settings where key = $1`, settingKey).Scan(&savedCfg, new([]byte))
	_ = a.DB.QueryRow(ctx, `select value_enc from settings where key = $1`, secretKey).Scan(&savedTok)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from settings where key in ($1, $2)`, settingKey, secretKey)
		if savedCfg != nil {
			_, _ = a.DB.Exec(bg, `insert into settings(key, value) values($1, $2)`, settingKey, savedCfg)
		}
		if savedTok != nil {
			_, _ = a.DB.Exec(bg, `insert into settings(key, value_enc) values($1, $2)`, secretKey, savedTok)
		}
		_, _ = a.DB.Exec(bg, `delete from audit_log where entity_type = 'setting' and entity_id = $1 and user_name = 'token origin test'`, settingKey)
	})

	var gotAuth []string
	netbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"netbox-version":"4.2.0"}`))
	}))
	t.Cleanup(netbox.Close)
	if err := a.SetSetting(ctx, settingKey, Config{URL: netbox.URL, VerifyTLS: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSecret(ctx, secretKey, "stored-token"); err != nil {
		t.Fatal(err)
	}
	admin := &auth.User{ID: 0, Name: "token origin test", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	call := func(h func(http.ResponseWriter, *http.Request) error, method string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/", bytes.NewReader(b))
		req = req.WithContext(auth.WithUser(req.Context(), admin))
		rec := httptest.NewRecorder()
		if err := h(rec, req); err != nil {
			var out map[string]any
			b, _ := json.Marshal(err)
			_ = json.Unmarshal(b, &out)
			return 400, out
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// A test against a new host without a token never sends the stored one.
	other := "https://elsewhere.invalid"
	if _, out := call(m.testConnection, http.MethodPost, map[string]any{"url": other}); out["ok"] != false ||
		!strings.Contains(out["error"].(string), "API token again") {
		t.Errorf("test against a new host: %v", out)
	}
	// Saving a new host without a token is refused; the same host is fine.
	if code, _ := call(m.putConfig, http.MethodPut, map[string]any{"url": other}); code != 400 {
		t.Errorf("save a new host without a token: %d", code)
	}
	if code, out := call(m.putConfig, http.MethodPut, map[string]any{"url": netbox.URL + "/api"}); code != 200 {
		t.Errorf("save the same host without a token: %d", code)
	} else if w, _ := out["warning"].(string); !strings.Contains(w, "4.2.0") || out["configured"] != true {
		t.Errorf("saving an old NetBox should warn: %v", out)
	}
	if tok, _ := a.GetSecret(ctx, secretKey); tok != "stored-token" {
		t.Errorf("stored token changed: %q", tok)
	}
	// A test of the saved settings reaches the saved host and is audited with it.
	if _, out := call(m.testConnection, http.MethodPost, map[string]any{}); out["ok"] != true {
		t.Errorf("test the saved settings: %v", out)
	} else if w, _ := out["warning"].(string); !strings.Contains(w, "4.2.0") {
		t.Errorf("testing an old NetBox should warn: %v", out)
	}
	// Saving checks the version, and the test asks for it again.
	if len(gotAuth) != 2 || gotAuth[0] != "Token stored-token" || gotAuth[1] != "Token stored-token" {
		t.Errorf("NetBox saw %v", gotAuth)
	}
	var n int
	_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'test' and entity_id = $1 and summary like '%' || $2 || '%'`,
		settingKey, strings.TrimPrefix(netbox.URL, "http://")).Scan(&n)
	if n != 1 {
		t.Errorf("audit entries for the test: %d", n)
	}
}
