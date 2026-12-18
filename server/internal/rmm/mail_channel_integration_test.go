//go:build integration

// Alert email channels that send through the outgoing email settings (here Google Workspace, against a fake Gmail):
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/rmm -run AlertEmailThroughOutgoing -v
package rmm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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

func TestAlertEmailThroughOutgoing(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx, a := context.Background(), testApp
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}

	// Tests that change the outgoing email settings wait for each other, also across packages.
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
	// Keep the instance's outgoing email settings and put them back afterwards.
	type kept struct {
		key        string
		value, enc []byte
	}
	var saved []kept
	rows, err := a.DB.Query(ctx, `select key, value::text::bytea, value_enc from settings where key = 'mail' or key like 'mail.%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k kept
		_ = rows.Scan(&k.key, &k.value, &k.enc)
		saved = append(saved, k)
	}
	rows.Close()
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from settings where key = 'mail' or key like 'mail.%'`)
		for _, k := range saved {
			var v *string
			if k.value != nil {
				s := string(k.value)
				v = &s
			}
			_, _ = a.DB.Exec(ctx, `insert into settings(key, value, value_enc) values($1, $2::text::jsonb, $3)`, k.key, v, k.enc)
		}
	})

	var mu sync.Mutex
	var sent []string
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"g","expires_in":3600}`)
	})
	mux.HandleFunc("/upload/gmail/v1/users/me/messages/send", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, string(b))
		mu.Unlock()
		_, _ = io.WriteString(w, `{"id":"1"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mail.SetTestEndpoints(&mail.TestEndpoints{GoogleToken: srv.URL + "/token", GmailBase: srv.URL})
	t.Cleanup(func() { mail.SetTestEndpoints(nil) })

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := a.SetSetting(ctx, "mail", mail.Config{Method: mail.MethodGoogle, GoogleClientEmail: "kj@kj.iam.gserviceaccount.com",
		GoogleSender: "alerts@msp.test"}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSecret(ctx, mail.SecretGoogleKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))); err != nil {
		t.Fatal(err)
	}

	// 1. A channel that sends through outgoing email needs only its recipients.
	ch := channel{Name: "Email", Type: "email", Config: map[string]any{"send_via": "outgoing", "to": "oncall@msp.test, boss@msp.test"}}
	if err := m.deliver(ctx, ch, notification{Severity: "major", Title: "Server backup failed", Message: "The nightly backup did not finish."}); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "To: oncall@msp.test, boss@msp.test") || !strings.Contains(sent[0], "From: alerts@msp.test\r\n") ||
		!strings.Contains(sent[0], "Server backup failed") {
		t.Fatalf("Gmail got %q", sent)
	}
	// A channel saved before send_via existed has an SMTP host and keeps using it.
	if v := channelSendVia(map[string]any{"host": "smtp.msp.test", "to": "x@msp.test"}); v != "smtp" {
		t.Errorf("an existing SMTP channel would send via %q", v)
	}

	// 2. A webhook channel turned into an email channel that sends through outgoing email needs no secret, and the old
	//    webhook URL is dropped (it must never be used as an SMTP password later).
	stamp := time.Now().Format("150405.000000")
	enc, _ := a.Vault.Seal("https://hooks.example.test/secret-path")
	var id int64
	if err := a.DB.QueryRow(ctx, `insert into notification_channels(name, type, config, config_enc, enabled) values($1, 'webhook', '{}', $2, false) returning id`,
		"Mail channel "+stamp, enc).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(ctx, `delete from notification_channels where id = $1`, id) })
	body, _ := json.Marshal(map[string]any{"type": "email", "config": map[string]any{"send_via": "outgoing", "to": "oncall@msp.test"}})
	req := httptest.NewRequest("PATCH", "/x", bytes.NewReader(body))
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", fmt.Sprint(id))
	req = req.WithContext(auth.WithUser(context.WithValue(req.Context(), chi.RouteCtxKey, rc), &auth.User{ID: 0, Email: "admin@msp.test", Role: "admin", Perms: map[string]bool{auth.Admin: true}}))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if err := m.saveChannel(w, req); err != nil {
		t.Fatalf("turning a webhook channel into an email channel: %v", err)
	}
	var hasSecret bool
	_ = a.DB.QueryRow(ctx, `select config_enc is not null from notification_channels where id = $1`, id).Scan(&hasSecret)
	if hasSecret {
		t.Error("the webhook URL is still stored with the email channel")
	}
}
