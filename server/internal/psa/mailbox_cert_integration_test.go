//go:build integration

// Certificates for Microsoft 365 ticket mailboxes, against a fake Microsoft that knows only the certificates
// "uploaded" to it:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/psa -run MailboxCertificate -v
package psa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/mail"
)

func TestMailboxCertificate(t *testing.T) {
	requireTestDB(t)
	ctx, a := context.Background(), testApp
	m := newModule(a)
	lockMailSettings(t)

	var mu sync.Mutex
	accepted := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		hdr, _ := base64.RawURLEncoding.DecodeString(strings.Split(r.PostForm.Get("client_assertion"), ".")[0])
		var h map[string]string
		_ = json.Unmarshal(hdr, &h)
		mu.Lock()
		ok := accepted[h["x5t#S256"]]
		mu.Unlock()
		if !ok {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS700027: Client assertion failed signature validation.","error_codes":[700027]}`)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
	})
	mux.HandleFunc("/v1.0/users/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"inbox","displayName":"Inbox","unreadItemCount":0}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mail.SetTestEndpoints(&mail.TestEndpoints{GraphToken: srv.URL + "/token", GraphBase: srv.URL + "/v1.0"})
	t.Cleanup(func() { mail.SetTestEndpoints(nil) })

	stamp := time.Now().Format("150405.000000")
	secret, _ := a.Vault.Seal("old-secret")
	var id int64
	if err := a.DB.QueryRow(ctx, `insert into mailboxes (name, kind, address, graph_tenant_id, graph_client_id, graph_secret_enc, enabled)
		values ($1, 'graph', $2, 'contoso.onmicrosoft.com', '1950a258-227b-4e31-a9cf-717495945fc2', $3, false) returning id`,
		"Cert test "+stamp, "cert-"+stamp+"@msp.test", secret).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(ctx, `delete from mailboxes where id = $1`, id) })

	r := chi.NewRouter()
	r.Route("/mailboxes", m.mailboxRoutes)
	admin := &auth.User{ID: 0, Email: "admin@msp.test", Name: "Admin", Role: "admin", Perms: map[string]bool{auth.Admin: true}}
	call := func(method, path string, body any) (int, map[string]any, string) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rd).WithContext(auth.WithUser(ctx, admin))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out, w.Body.String()
	}
	thumb := func(c map[string]any) string {
		blk, _ := pem.Decode([]byte(c["pem"].(string)))
		sum := sha256.Sum256(blk.Bytes)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	base := fmt.Sprintf("/mailboxes/%d", id)

	// 1. The first certificate is used at once; the private key never comes back.
	code, row, body := call("POST", base+"/certificate", nil)
	cert1, _ := row["graph_certificate"].(map[string]any)
	if code != 200 || cert1 == nil || strings.Contains(body, "PRIVATE KEY") || row["has_graph_secret"] != true {
		t.Fatalf("first certificate: %d %s", code, body)
	}
	if code, row, _ = call("PATCH", base, map[string]any{"graph_auth": "certificate"}); code != 200 || row["graph_auth"] != "certificate" {
		t.Fatalf("switch to the certificate: %d %v", code, row)
	}
	// Not uploaded yet: Microsoft refuses, and the error says what to do.
	if _, res, _ := call("POST", base+"/test", nil); res["ok"] != false || !strings.Contains(res["error"].(string), "Upload IT-Kajigger's certificate") {
		t.Fatalf("test before upload: %v", res)
	}
	mu.Lock()
	accepted[thumb(cert1)] = true
	mu.Unlock()
	if _, res, _ := call("POST", base+"/test", nil); res["ok"] != true {
		t.Fatalf("test after upload: %v", res)
	}

	// 2. A second certificate waits until a test with it succeeds.
	_, row, _ = call("POST", base+"/certificate", nil)
	next, _ := row["graph_next_certificate"].(map[string]any)
	if next == nil || row["graph_certificate"].(map[string]any)["thumbprint"] != cert1["thumbprint"] {
		t.Fatalf("second certificate: %v", row)
	}
	if g, err := mail.MailboxGraph(ctx, a, id, false); err != nil || g.SignIn(ctx) != nil {
		t.Fatalf("the mailbox must keep signing in with the old certificate: %v", err)
	}
	if _, res, _ := call("POST", base+"/test", nil); res["ok"] != false || !strings.Contains(res["error"].(string), "new certificate") {
		t.Fatalf("test with the new certificate before upload: %v", res)
	}
	mu.Lock()
	accepted[thumb(next)] = true
	mu.Unlock()
	if _, res, _ := call("POST", base+"/test", nil); res["ok"] != true || res["certificate_switched"] != true {
		t.Fatalf("test with the uploaded new certificate: %v", res)
	}
	_, list, _ := call("GET", "/mailboxes", nil)
	for _, it := range list["items"].([]any) {
		mb := it.(map[string]any)
		if mb["id"] == float64(id) {
			if mb["graph_next_certificate"] != nil || mb["graph_certificate"].(map[string]any)["thumbprint"] != next["thumbprint"] {
				t.Errorf("after the switch: %v", mb)
			}
		}
	}

	// 3. A mailbox that outgoing email sends through cannot be deleted.
	var savedCfg []byte
	_ = a.DB.QueryRow(ctx, `select value::text::bytea from settings where key = 'mail'`).Scan(&savedCfg)
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from settings where key = 'mail'`)
		if savedCfg != nil {
			_, _ = a.DB.Exec(ctx, `insert into settings(key, value) values('mail', $1::text::jsonb)`, string(savedCfg))
		}
	})
	if err := a.SetSetting(ctx, "mail", mail.Config{Method: mail.MethodMicrosoft365, GraphMailboxID: id}); err != nil {
		t.Fatal(err)
	}
	if code, _, body := call("DELETE", base, nil); code != 409 {
		t.Errorf("deleting the mailbox outgoing email uses: %d %s", code, body)
	}
	if got := mail.FromAddress(ctx, a); got != "cert-"+stamp+"@msp.test" {
		t.Errorf("from address %q", got)
	}
	// Not in use any more (SMTP chosen): it can go, and the settings forget it.
	_ = a.SetSetting(ctx, "mail", mail.Config{Method: mail.MethodSMTP, GraphMailboxID: id})
	if code, _, body := call("DELETE", base, nil); code != 200 {
		t.Fatalf("delete: %d %s", code, body)
	}
	var cfg mail.Config
	_, _ = a.GetSetting(ctx, "mail", &cfg)
	if cfg.GraphMailboxID != 0 {
		t.Error("the deleted mailbox is still in the outgoing email settings")
	}
}
