//go:build integration

package psa

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// Portal access is its own grant: "Edit documentation" edits contacts but cannot give portal access or redirect a
// portal contact's sign-in links; changing a contact's email ends its portal sessions.
func TestContactPortalGrant(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := newModule(a)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, portalContact, plainContact, techID int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Portal grant "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email, portal_access, portal_password_hash) values ($1, 'Pat', $2, true, 'x') returning id`,
		clientID, "pat"+stamp+"@grant.test").Scan(&portalContact))
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email) values ($1, 'Sam', $2) returning id`, clientID, "sam"+stamp+"@grant.test").Scan(&plainContact))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from contacts where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})

	docsOnly := &auth.User{ID: techID, Name: "Docs Tech", Role: "technician", AllClients: true, Perms: map[string]bool{"docs.view": true, "docs.edit": true}}
	manager := &auth.User{ID: techID, Name: "Client Manager", Role: "technician", AllClients: true,
		Perms: map[string]bool{"docs.view": true, "docs.edit": true, "clients.edit": true}}
	var current *auth.User
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), current)))
		})
	})
	r.Route("/contacts", func(cr chi.Router) { m.contactResource().Mount(cr, a) })
	srv := httptest.NewServer(r)
	defer srv.Close()
	do := func(u *auth.User, method, path, body string) (int, string) {
		t.Helper()
		current = u
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		must(err)
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	contact := func(id int64) string { return fmt.Sprintf("/contacts/%d", id) }

	// Without "Manage clients": no new portal contact, no grant, no new role, no redirected sign-in links.
	if st, body := do(docsOnly, "POST", "/contacts/", fmt.Sprintf(`{"client_id":%d,"name":"Mallory","email":"m%s@evil.test","portal_access":true,"portal_role":"manager"}`, clientID, stamp)); st != 403 {
		t.Errorf("create a portal manager with docs.edit: %d %s", st, body)
	}
	if st, _ := do(docsOnly, "PATCH", contact(plainContact), `{"portal_access":true}`); st != 403 {
		t.Errorf("grant portal access with docs.edit: %d", st)
	}
	if st, _ := do(docsOnly, "PATCH", contact(portalContact), `{"portal_role":"manager"}`); st != 403 {
		t.Errorf("make a portal manager with docs.edit: %d", st)
	}
	if st, _ := do(docsOnly, "PATCH", contact(portalContact), `{"email":"attacker`+stamp+`@evil.test"}`); st != 403 {
		t.Errorf("change a portal contact's email with docs.edit: %d", st)
	}
	if st, _ := do(docsOnly, "PATCH", contact(portalContact), `{"is_billing":true}`); st != 403 {
		t.Errorf("make a portal contact a billing contact with docs.edit: %d", st)
	}
	// Ordinary edits still work, also when the form sends the portal fields unchanged.
	var email string
	must(a.DB.QueryRow(ctx, `select email::text from contacts where id = $1`, portalContact).Scan(&email))
	if st, body := do(docsOnly, "PATCH", contact(portalContact), fmt.Sprintf(`{"title":"Office manager","email":%q,"portal_access":true,"portal_role":"user","is_billing":false}`,
		strings.ToUpper(email))); st != 200 {
		t.Errorf("ordinary edit with docs.edit: %d %s", st, body)
	}
	if st, body := do(docsOnly, "PATCH", contact(plainContact), `{"email":"sam.new`+stamp+`@grant.test","is_billing":true}`); st != 200 {
		t.Errorf("edit a contact without portal access: %d %s", st, body)
	}
	if st, body := do(docsOnly, "POST", "/contacts/", fmt.Sprintf(`{"client_id":%d,"name":"New Person","portal_access":false}`, clientID)); st != 201 {
		t.Errorf("create an ordinary contact: %d %s", st, body)
	}

	// With "Manage clients" the grant works and is audited with the role and the address.
	if st, body := do(manager, "PATCH", contact(plainContact), `{"portal_access":true,"portal_role":"manager"}`); st != 200 {
		t.Fatalf("grant with clients.edit: %d %s", st, body)
	}
	var summary string
	must(a.DB.QueryRow(ctx, `select summary from audit_log where action = 'portal_grant' and entity_id = $1 order by id desc limit 1`, fmt.Sprint(plainContact)).Scan(&summary))
	if !strings.Contains(summary, "manager") || !strings.Contains(summary, "sam.new"+stamp+"@grant.test") {
		t.Errorf("grant audit: %q", summary)
	}

	// A new email ends the old address's sessions, links, and password.
	_, err := a.DB.Exec(ctx, `insert into portal_sessions (id, contact_id, expires_at) values ($1, $2, now() + interval '1 day')`, "s"+stamp, portalContact)
	must(err)
	_, err = a.DB.Exec(ctx, `insert into portal_tokens (hash, contact_id, expires_at) values ($1, $2, now() + interval '1 day')`, "t"+stamp, portalContact)
	must(err)
	if st, body := do(manager, "PATCH", contact(portalContact), `{"email":"pat.new`+stamp+`@grant.test"}`); st != 200 {
		t.Fatalf("change email with clients.edit: %d %s", st, body)
	}
	var sessions, tokens int
	var hash *string
	must(a.DB.QueryRow(ctx, `select (select count(*) from portal_sessions where contact_id = $1), (select count(*) from portal_tokens where contact_id = $1),
		(select portal_password_hash from contacts where id = $1)`, portalContact).Scan(&sessions, &tokens, &hash))
	if sessions != 0 || tokens != 0 || hash != nil {
		t.Errorf("after an email change: %d sessions, %d links, password kept %v", sessions, tokens, hash != nil)
	}
	var out map[string]any
	_, body := do(manager, "GET", contact(portalContact), "")
	_ = json.Unmarshal([]byte(body), &out)
	if out["email"] != "pat.new"+stamp+"@grant.test" {
		t.Errorf("email after change: %v", out["email"])
	}
}
