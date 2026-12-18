//go:build integration

// Outgoing email settings end to end, against fake Microsoft and Google endpoints (no real tenant):
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/billing -run OutgoingEmail -v
//
// The test saves the instance's outgoing email settings first and puts them back when it ends.
package billing

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

// fakeProviders stands in for Microsoft's and Google's token and mail endpoints.
type fakeProviders struct {
	srv        *httptest.Server
	mu         sync.Mutex
	graphSent  map[string][]string // mailbox -> messages
	gmailSent  []string
	assertions []string // Microsoft client assertions seen
	acceptCert map[string]bool
}

func newFakeProviders(t *testing.T) *fakeProviders {
	f := &fakeProviders{graphSent: map[string][]string{}, acceptCert: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/ms/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		if a := r.PostForm.Get("client_assertion"); a != "" {
			f.assertions = append(f.assertions, a)
			hdr, _ := base64.RawURLEncoding.DecodeString(strings.Split(a, ".")[0])
			var h map[string]string
			_ = json.Unmarshal(hdr, &h)
			if !f.acceptCert[h["x5t#S256"]] {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS700027: Client assertion failed signature validation.","error_codes":[700027]}`)
				return
			}
		} else if r.PostForm.Get("client_secret") != "graph-secret-value" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.","error_codes":[7000215]}`)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"ms-token","expires_in":3600}`)
	})
	mux.HandleFunc("/graph/users/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ms-token" || !strings.HasSuffix(r.URL.Path, "/sendMail") {
			w.WriteHeader(401)
			return
		}
		box := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/graph/users/"), "/sendMail")
		b, _ := io.ReadAll(r.Body)
		raw, _ := base64.StdEncoding.DecodeString(string(b))
		f.mu.Lock()
		f.graphSent[box] = append(f.graphSent[box], string(raw))
		f.mu.Unlock()
		w.WriteHeader(202)
	})
	mux.HandleFunc("/google/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || r.PostForm.Get("assertion") == "" {
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"g-token","expires_in":3600}`)
	})
	mux.HandleFunc("/gmail/upload/gmail/v1/users/me/messages/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer g-token" || r.Header.Get("Content-Type") != "message/rfc822" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.gmailSent = append(f.gmailSent, string(b))
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"id":"1"}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mail.SetTestEndpoints(&mail.TestEndpoints{GraphToken: f.srv.URL + "/ms/token", GraphBase: f.srv.URL + "/graph",
		GoogleToken: f.srv.URL + "/google/token", GmailBase: f.srv.URL + "/gmail"})
	t.Cleanup(func() { mail.SetTestEndpoints(nil) })
	return f
}

func (f *fakeProviders) graph(box string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.graphSent[box]...)
}

func (f *fakeProviders) gmail() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.gmailSent...)
}

// lockMailSettings makes tests that change the outgoing email settings wait for each other, also across packages
// (go test runs packages at the same time, and they share the database).
func lockMailSettings(t *testing.T, a *app.App) {
	t.Helper()
	ctx := context.Background()
	conn, err := a.DB.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock(7277011)`); err != nil {
		conn.Release()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), `select pg_advisory_unlock(7277011)`)
		conn.Release()
	})
}

// keepMailSettings saves every outgoing email setting and secret and restores them when the test ends.
func keepMailSettings(t *testing.T, a *app.App) {
	t.Helper()
	ctx := context.Background()
	type row struct {
		key        string
		value, enc []byte
	}
	rows, err := a.DB.Query(ctx, `select key, value::text::bytea, value_enc from settings where key = 'mail' or key like 'mail.%'`)
	if err != nil {
		t.Fatal(err)
	}
	var saved []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.key, &r.value, &r.enc); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, r)
	}
	rows.Close()
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from settings where key = 'mail' or key like 'mail.%'`)
		for _, r := range saved {
			var v *string
			if r.value != nil {
				s := string(r.value)
				v = &s
			}
			_, _ = a.DB.Exec(ctx, `insert into settings(key, value, value_enc, updated_at) values($1, $2::text::jsonb, $3, now())`, r.key, v, r.enc)
		}
	})
	_, _ = a.DB.Exec(ctx, `delete from settings where key = 'mail' or key like 'mail.%'`)
}

func googleKeyJSON(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	b, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "kj-mail", "private_key_id": "k1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "kj-mail@kj-mail.iam.gserviceaccount.com", "client_id": "109876543210"})
	return string(b)
}

func TestOutgoingEmailMethods(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	lockMailSettings(t, a)
	keepMailSettings(t, a)
	f := newFakeProviders(t)
	stamp := time.Now().Format("150405.000")
	admin := &auth.User{ID: 0, Email: "admin-" + stamp + "@msp.test", Name: "Mail Test Admin", Role: "admin"}
	call := func(method, path string, h func(http.ResponseWriter, *http.Request) error, body any) (int, map[string]any, string) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		r := httptest.NewRequest(method, path, rd).WithContext(auth.WithUser(ctx, admin))
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		if err := h(w, r); err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return he.Status, nil, he.Message
			}
			t.Fatalf("%s %s: %v", method, path, err)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out, w.Body.String()
	}
	auditCount := func(like string) int {
		var n int
		_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'setting' and entity_id = 'mail' and summary like $1
			and ts > now() - interval '5 minutes'`, like).Scan(&n)
		return n
	}

	// Nothing set up: SMTP, not configured.
	_, view, _ := call("GET", "/settings-mail", m.getMail, nil)
	if view["method"] != "smtp" || view["configured"] != false {
		t.Fatalf("fresh settings %v", view)
	}

	// 1. Microsoft 365 cannot be switched on half-finished.
	code, _, msg := call("PUT", "/settings-mail", m.putMail, map[string]any{"method": "microsoft365", "graph_tenant_id": "contoso.onmicrosoft.com",
		"graph_client_id": "1950a258-227b-4e31-a9cf-717495945fc2", "graph_sender": "support@msp.test", "graph_auth": "secret"})
	if code != 400 || !strings.Contains(msg, "Microsoft 365 cannot send yet") {
		t.Fatalf("half-finished switch: %d %s", code, msg)
	}

	// 2. Saved with its secret while SMTP stays in use; the secret never comes back.
	_, view, body := call("PUT", "/settings-mail", m.putMail, map[string]any{"graph_tenant_id": "contoso.onmicrosoft.com",
		"graph_client_id": "1950a258-227b-4e31-a9cf-717495945fc2", "graph_sender": "support@msp.test", "graph_auth": "secret",
		"graph_secret": "graph-secret-value", "from_name": "MSP Support"})
	if view["method"] != "smtp" || view["has_graph_secret"] != true || strings.Contains(body, "graph-secret-value") {
		t.Fatalf("saved Microsoft 365 fields: %s", body)
	}

	// 3. A test through Microsoft 365 before switching, then the switch.
	_, res, _ := call("POST", "/settings-mail/test", m.testMail, map[string]any{"method": "microsoft365"})
	if res["ok"] != true {
		t.Fatalf("Microsoft 365 test: %v", res)
	}
	sent := f.graph("support@msp.test")
	if len(sent) != 1 || !strings.Contains(sent[0], "To: "+admin.Email) || !strings.Contains(sent[0], `From: "MSP Support" <support@msp.test>`) ||
		!strings.Contains(sent[0], "sent through Microsoft 365") {
		t.Fatalf("Graph got %q", sent)
	}
	_, view, _ = call("PUT", "/settings-mail", m.putMail, map[string]any{"method": "microsoft365"})
	if view["method"] != "microsoft365" || view["configured"] != true || view["from"] != "support@msp.test" {
		t.Fatalf("after the switch: %v", view)
	}
	if auditCount("%now goes out through Microsoft 365%") == 0 || auditCount("%new Microsoft 365 client secret%") == 0 {
		t.Error("the switch and the new secret are not in the audit log")
	}
	if !mail.Configured(ctx, a) {
		t.Error("mail.Configured is false with Microsoft 365 set up")
	}

	// 4. An invoice email goes out through Microsoft 365.
	var clientID, invoiceID int64
	if err := a.DB.QueryRow(ctx, `insert into clients (name, billing_email) values ($1, 'ap@client.test') returning id`, "Mail methods "+stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from invoices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	key, _ := auth.NewToken("")
	if err := a.DB.QueryRow(ctx, `insert into invoices (client_id, public_key, total) values ($1, $2, 125) returning id`, clientID, key).Scan(&invoiceID); err != nil {
		t.Fatal(err)
	}
	if to, err := m.emailInvoice(ctx, invoiceID); err != nil || len(to) != 1 {
		t.Fatalf("invoice email: %v %v", to, err)
	}
	if sent = f.graph("support@msp.test"); len(sent) != 2 || !strings.Contains(sent[1], "To: ap@client.test") {
		t.Fatalf("the invoice did not go through Graph: %d messages", len(sent))
	}

	// 5. A certificate instead of the secret. The first certificate is used at once.
	_, view, body = call("POST", "/settings-mail/certificate", m.createMailCertificate, nil)
	cert1, _ := view["graph_certificate"].(map[string]any)
	if cert1 == nil || cert1["thumbprint"] == "" || !strings.Contains(cert1["pem"].(string), "BEGIN CERTIFICATE") || strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("first certificate: %s", body)
	}
	thumb256 := func(certPEM string) string {
		blk, _ := pem.Decode([]byte(certPEM))
		sum := sha256.Sum256(blk.Bytes)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	f.mu.Lock()
	f.acceptCert[thumb256(cert1["pem"].(string))] = true // "uploaded to the app registration"
	f.mu.Unlock()
	_, view, _ = call("PUT", "/settings-mail", m.putMail, map[string]any{"graph_auth": "certificate"})
	if view["configured"] != true {
		t.Fatalf("certificate sign-in: %v", view)
	}
	if _, res, _ = call("POST", "/settings-mail/test", m.testMail, nil); res["ok"] != true || len(f.assertions) == 0 {
		t.Fatalf("test with the certificate: %v", res)
	}

	// 6. A new certificate waits: the test fails until it is uploaded, the old one keeps sending, then it takes over.
	_, view, _ = call("POST", "/settings-mail/certificate", m.createMailCertificate, nil)
	next, _ := view["graph_next_certificate"].(map[string]any)
	if next == nil || view["graph_certificate"].(map[string]any)["thumbprint"] != cert1["thumbprint"] {
		t.Fatalf("second certificate must wait: %v", view)
	}
	if _, res, _ = call("POST", "/settings-mail/test", m.testMail, nil); res["ok"] != false || !strings.Contains(res["error"].(string), "new certificate") {
		t.Fatalf("test with an unknown new certificate: %v", res)
	}
	before := len(f.graph("support@msp.test"))
	if err := mail.Send(ctx, a, []string{"pat@client.test"}, "Still working", "The old certificate still sends."); err != nil {
		t.Fatalf("sending with the old certificate while the new one waits: %v", err)
	}
	if len(f.graph("support@msp.test")) != before+1 {
		t.Fatal("the message did not go out")
	}
	f.mu.Lock()
	f.acceptCert[thumb256(next["pem"].(string))] = true
	f.mu.Unlock()
	if _, res, _ = call("POST", "/settings-mail/test", m.testMail, nil); res["ok"] != true || res["certificate_switched"] != true {
		t.Fatalf("test with the uploaded new certificate: %v", res)
	}
	_, view, _ = call("GET", "/settings-mail", m.getMail, nil)
	if view["graph_next_certificate"] != nil || view["graph_certificate"].(map[string]any)["thumbprint"] != next["thumbprint"] {
		t.Fatalf("the new certificate did not take over: %v", view)
	}

	// 7. Google Workspace: the key file is read and sealed, and a test goes through the Gmail API.
	code, _, msg = call("PUT", "/settings-mail", m.putMail, map[string]any{"google_key": `{"type":"authorized_user"}`})
	if code != 400 || !strings.Contains(msg, "service account") {
		t.Fatalf("a non-service-account file: %d %s", code, msg)
	}
	_, view, body = call("PUT", "/settings-mail", m.putMail, map[string]any{"google_key": googleKeyJSON(t), "google_sender": "helpdesk@msp.test"})
	cfg := view["config"].(map[string]any)
	if view["has_google_key"] != true || cfg["google_client_email"] != "kj-mail@kj-mail.iam.gserviceaccount.com" || cfg["google_client_id"] != "109876543210" ||
		strings.Contains(body, "PRIVATE KEY") || view["method"] != "microsoft365" {
		t.Fatalf("Google key upload: %s", body)
	}
	if _, res, _ = call("POST", "/settings-mail/test", m.testMail, map[string]any{"method": "google"}); res["ok"] != true || len(f.gmail()) != 1 {
		t.Fatalf("Google test: %v", res)
	}
	_, view, _ = call("PUT", "/settings-mail", m.putMail, map[string]any{"method": "google"})
	if view["method"] != "google" || view["from"] != "helpdesk@msp.test" {
		t.Fatalf("after switching to Google: %v", view)
	}
	if to, err := m.emailInvoice(ctx, invoiceID); err != nil || len(to) != 1 {
		t.Fatalf("invoice through Google: %v", err)
	}
	if g := f.gmail(); len(g) != 2 || !strings.Contains(g[1], "To: ap@client.test") || !strings.Contains(g[1], "<helpdesk@msp.test>") {
		t.Fatalf("Gmail got %d messages", len(g))
	}

	// 8. Back to SMTP: the SMTP fields were never touched, so nothing is set up there.
	_, view, _ = call("PUT", "/settings-mail", m.putMail, map[string]any{"method": "smtp"})
	if view["method"] != "smtp" || view["configured"] != false || mail.Configured(ctx, a) {
		t.Fatalf("back to SMTP: %v", view)
	}
	if err := mail.Send(ctx, a, []string{"pat@client.test"}, "x", "y"); err == nil {
		t.Error("sent with nothing set up")
	}
}
