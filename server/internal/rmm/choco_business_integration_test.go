//go:build integration

// Chocolatey for Business settings, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'ChocoBusiness' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestChocoBusiness: sources and the license are kept, shown without their secrets, and handed to Chocolatey jobs
// opened; a password is kept when left out and cleared with ""; before anything is set up, jobs carry nothing.
func TestChocoBusiness(t *testing.T) {
	ctx, m, _ := reviewDB(t)
	a := m.a
	clear := func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from settings where key = $1 or key like 'choco_business.%'`, chocoBizKey)
	}
	clear()
	t.Cleanup(clear)
	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	if p, err := m.chocoSettingsPayload(ctx); err != nil || p != nil {
		t.Fatalf("never set up: %v %v", p, err)
	}

	user := &auth.User{ID: userID, Name: "Choco test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/b", httpx.H(m.getChocoBusiness))
	r.Put("/b", httpx.H(m.putChocoBusiness))
	r.Put("/b/license", httpx.H(m.putChocoLicense))
	r.Delete("/b/license", httpx.H(m.deleteChocoLicense))
	call := func(method, path, body string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	for _, c := range []struct{ body, want string }{
		{`{"sources":[{"name":"bad name","url":"https://x"}]}`, "letters, digits"},
		{`{"sources":[{"name":"chocolatey","url":"https://x"}]}`, "Chocolatey's own source"},
		{`{"sources":[{"name":"a","url":"ftp://x"}]}`, "http or https"},
		{`{"sources":[{"name":"a","url":"https://x","priority":101}]}`, "priority"},
		{`{"sources":[{"name":"a","url":"https://x"},{"name":"A","url":"https://y"}]}`, "two sources"},
	} {
		if st, body := call("PUT", "/b", c.body); st != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", c.body, st, body)
		}
	}
	st, body := call("PUT", "/b", `{"community":false,"sources":[{"name":"internal","url":"https://repo.example.com/choco/","priority":1,"username":"svc","password":"s3cret"}]}`)
	if st != 200 || strings.Contains(body, "s3cret") || !strings.Contains(body, `"has_password":true`) {
		t.Fatalf("put: %d %s", st, body)
	}
	if st, body := call("PUT", "/b/license", `{"license":"<license/>"}`); st != 400 || !strings.Contains(body, "signature") {
		t.Errorf("bad license: %d %s", st, body)
	}
	lic, _ := json.Marshal(map[string]string{"license": testChocoLicense})
	if st, body := call("PUT", "/b/license", string(lic)); st != 200 || !strings.Contains(body, `"name":"Example Company"`) || strings.Contains(body, "SignatureValue") {
		t.Errorf("license: %d %s", st, body)
	}
	st, body = call("GET", "/b", "")
	if st != 200 || strings.Contains(body, "s3cret") || strings.Contains(body, "SignatureValue") || !strings.Contains(body, `"community":false`) ||
		!strings.Contains(body, `"type":"Business"`) {
		t.Errorf("get: %d %s", st, body)
	}

	// Jobs carry the license and the opened password.
	p, err := m.chocoSettingsPayload(ctx)
	mustDo(t, err)
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"password":"s3cret"`) || !strings.Contains(string(raw), "SignatureValue") || !strings.Contains(string(raw), `"community":false`) {
		t.Errorf("payload: %s", raw)
	}

	// Left out, the password stays; "" clears it.
	call("PUT", "/b", `{"community":false,"sources":[{"name":"internal","url":"https://repo.example.com/choco/","priority":2,"username":"svc"}]}`)
	p, _ = m.chocoSettingsPayload(ctx)
	raw, _ = json.Marshal(p)
	if !strings.Contains(string(raw), `"password":"s3cret"`) || !strings.Contains(string(raw), `"priority":2`) {
		t.Errorf("kept password: %s", raw)
	}
	call("PUT", "/b", `{"sources":[{"name":"internal","url":"https://repo.example.com/choco/","priority":2,"username":"svc","password":""}]}`)
	p, _ = m.chocoSettingsPayload(ctx)
	raw, _ = json.Marshal(p)
	if !strings.Contains(string(raw), `"password":""`) || !strings.Contains(string(raw), `"community":true`) {
		t.Errorf("cleared password: %s", raw)
	}

	// Removing the license: jobs carry no license, so devices remove theirs.
	if st, _ := call("DELETE", "/b/license", ""); st != 200 {
		t.Errorf("delete: %d", st)
	}
	p, _ = m.chocoSettingsPayload(ctx)
	if p == nil || p["license"] != "" {
		t.Errorf("after removing the license: %v", p)
	}
}
