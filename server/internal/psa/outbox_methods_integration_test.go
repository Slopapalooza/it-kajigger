//go:build integration

// Ticket email by the outgoing email method (here Microsoft 365 with an app registration of its own), against a fake
// Graph that first asks to slow down:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/psa -run OutboxOutgoing -v
package psa

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/mail"
)

func TestOutboxOutgoingMethodAndThrottling(t *testing.T) {
	requireTestDB(t)
	ctx, a := context.Background(), testApp
	m := newModule(a)

	lockMailSettings(t)
	// Keep the instance's outgoing email settings and put them back afterwards.
	var savedCfg, savedSecret []byte
	_ = a.DB.QueryRow(ctx, `select value::text::bytea from settings where key = 'mail'`).Scan(&savedCfg)
	_ = a.DB.QueryRow(ctx, `select value_enc from settings where key = 'mail.graph_secret'`).Scan(&savedSecret)
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from settings where key in ('mail', 'mail.graph_secret')`)
		if savedCfg != nil {
			_, _ = a.DB.Exec(ctx, `insert into settings(key, value) values('mail', $1::text::jsonb)`, string(savedCfg))
		}
		if savedSecret != nil {
			_, _ = a.DB.Exec(ctx, `insert into settings(key, value_enc) values('mail.graph_secret', $1)`, savedSecret)
		}
	})

	var mu sync.Mutex
	throttle := true
	var sent []string
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
	})
	mux.HandleFunc("/v1.0/users/notify@msp.test/sendMail", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if throttle {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":{"code":"ErrorExceededMessageLimit","message":"Message rate limit exceeded."}}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		raw, _ := base64.StdEncoding.DecodeString(string(b))
		sent = append(sent, string(raw))
		w.WriteHeader(202)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mail.SetTestEndpoints(&mail.TestEndpoints{GraphToken: srv.URL + "/token", GraphBase: srv.URL + "/v1.0"})
	t.Cleanup(func() { mail.SetTestEndpoints(nil) })
	if err := a.SetSetting(ctx, "mail", mail.Config{Method: mail.MethodMicrosoft365, GraphTenantID: "contoso.onmicrosoft.com",
		GraphClientID: "1950a258-227b-4e31-a9cf-717495945fc2", GraphAuth: mail.AuthSecret, GraphSender: "notify@msp.test", FromName: "MSP Notices"}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSecret(ctx, mail.SecretGraphSecret, "secret"); err != nil {
		t.Fatal(err)
	}

	stamp := time.Now().Format("150405.000000")
	ids := make([]int64, 3)
	for i := range ids {
		created := "now()"
		if i == 2 {
			created = "now() - interval '25 hours'" // held back for more than a day: fails instead of waiting again
		}
		if err := a.DB.QueryRow(ctx, `insert into email_outbox (kind, to_addrs, subject, body, message_id, refs, created_at)
			values ('tech_assigned', '{pat@client.test}', '[#4242] Printer', 'Hello', $1, '{kj-ticket-4242@msp.test}', `+created+`) returning id`,
			"outbox-"+stamp+"-"+string(rune('a'+i))+"@msp.test").Scan(&ids[i]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(ctx, `delete from email_outbox where id = any($1)`, ids) })
	// Only these rows are due (anything else queued is pushed back for the test and restored after).
	var others []int64
	rows, _ := a.DB.Query(ctx, `update email_outbox set next_attempt_at = next_attempt_at + interval '100 years'
		where status = 'queued' and id <> all($1) returning id`, ids)
	for rows.Next() {
		var id int64
		_ = rows.Scan(&id)
		others = append(others, id)
	}
	rows.Close()
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `update email_outbox set next_attempt_at = next_attempt_at - interval '100 years' where id = any($1)`, others)
	})

	// 1. Throttled: nothing is sent, no attempt is used up, the messages wait about two minutes, and the one queued
	//    more than a day ago fails.
	if err := m.sendOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	type state struct {
		status, lastErr string
		attempts        int
		wait            float64
	}
	read := func(id int64) state {
		var s state
		var le *string
		if err := a.DB.QueryRow(ctx, `select status, attempts, last_error, extract(epoch from next_attempt_at - now())::float8 from email_outbox where id = $1`,
			id).Scan(&s.status, &s.attempts, &le, &s.wait); err != nil {
			t.Fatal(err)
		}
		if le != nil {
			s.lastErr = *le
		}
		return s
	}
	for i, id := range ids[:2] {
		s := read(id)
		if s.status != "queued" || s.attempts != 0 || s.wait < 100 || s.wait > 130 || !strings.Contains(s.lastErr, "Microsoft 365 is limiting how fast notify@msp.test can send") {
			t.Errorf("message %d after throttling: %+v", i, s)
		}
	}
	if s := read(ids[2]); s.status != "failed" {
		t.Errorf("a message held back for more than a day: %+v", s)
	}
	if len(sent) != 0 {
		t.Fatalf("%d messages sent while throttled", len(sent))
	}

	// 2. The provider accepts again: both go out from the outgoing mailbox with their threading headers.
	mu.Lock()
	throttle = false
	mu.Unlock()
	if _, err := a.DB.Exec(ctx, `update email_outbox set next_attempt_at = now() where id = any($1)`, ids[:2]); err != nil {
		t.Fatal(err)
	}
	if err := m.sendOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[:2] {
		if s := read(id); s.status != "sent" {
			t.Errorf("after throttling ended: %+v", s)
		}
	}
	if len(sent) != 2 || !strings.Contains(sent[0], `From: "MSP Notices" <notify@msp.test>`) || !strings.Contains(sent[0], "References: <kj-ticket-4242@msp.test>") ||
		!strings.Contains(sent[0], "Subject: [#4242] Printer") {
		t.Fatalf("Graph got %d messages: %q", len(sent), sent)
	}
}
