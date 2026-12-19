//go:build integration

package psa

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/mail"
)

func TestPortal(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	portalLimiter.Lock()
	portalLimiter.hits = map[string][]time.Time{} // runs with -count share the limiter
	portalLimiter.Unlock()
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	a.Auth = &auth.Service{DB: a.DB}
	m := newModule(a)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	lockMailSettings(t)
	// Settings restored afterwards.
	var mailBefore, portalBefore []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'mail'`).Scan(&mailBefore)
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'portal'`).Scan(&portalBefore)
	restore := func(key string, v []byte) {
		if v == nil {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, key)
		} else {
			_, _ = a.DB.Exec(ctx, `update settings set value = $2::text::jsonb where key = $1`, key, string(v))
		}
	}
	t.Cleanup(func() { restore("mail", mailBefore); restore("portal", portalBefore) })
	sink := newSMTPSink(t)
	host, port, _ := net.SplitHostPort(sink.ln.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	must(a.SetSetting(ctx, "mail", mail.Config{Host: host, Port: p, From: "support@msp.test", TLS: "none"}))
	must(a.SetSetting(ctx, "portal", portalSettings{Enabled: true, Title: "MSP portal", NewTickets: true, ShowInvoices: true, ShowQuotes: true, ShowArticles: true, PaymentMethods: true}))

	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, alice, bob, otherTicket, docShared, docHidden int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Portal "+stamp).Scan(&clientID))
	aliceEmail, bobEmail := "alice"+stamp+"@portal.test", "bob"+stamp+"@portal.test"
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email, portal_access) values ($1, 'Alice Client', $2, true) returning id`, clientID, aliceEmail).Scan(&alice))
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email, portal_access, portal_role) values ($1, 'Bob Boss', $2, true, 'manager') returning id`, clientID, bobEmail).Scan(&bob))
	must(a.DB.QueryRow(ctx, `insert into tickets (client_id, contact_id, subject) values ($1, $2, 'Bob''s laptop') returning id`, clientID, bob).Scan(&otherTicket))
	must(a.DB.QueryRow(ctx, `insert into documents (client_id, title, content, portal_visible) values ($1, 'How to reset your password', 'Steps', true) returning id`, clientID).Scan(&docShared))
	must(a.DB.QueryRow(ctx, `insert into documents (client_id, title, content) values ($1, 'Firewall admin notes', 'secret') returning id`, clientID).Scan(&docHidden))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from tickets where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from documents where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from files where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from contacts where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})

	r := chi.NewRouter()
	r.Route("/api/v1", func(api chi.Router) { m.mountPortal(api) })
	srv := httptest.NewServer(r)
	defer srv.Close()
	a.Cfg.PublicURL = srv.URL

	type client struct{ c *http.Client }
	newClient := func() client {
		jar, _ := cookiejar.New(nil)
		return client{&http.Client{Jar: jar}}
	}
	do := func(cl client, method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+"/api/v1/portal"+path, strings.NewReader(body))
		req.Header.Set("X-Requested-With", "kajigger")
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.c.Do(req)
		must(err)
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}
	signIn := func(email string) client {
		t.Helper()
		cl := newClient()
		if st, _ := do(cl, "POST", "/auth/request", `{"email":"`+email+`"}`); st != 200 {
			t.Fatalf("request link: %d", st)
		}
		// The link is sent in the background (so a known address answers as fast as an unknown one): wait for it.
		var link string
		for wait := 0; link == "" && wait < 50; wait++ {
			for _, msg := range sink.take() {
				if m := regexp.MustCompile(`token=(kjp_[A-Za-z0-9_-]+)`).FindStringSubmatch(msg.Text); m != nil {
					link = m[1]
				}
			}
			if link == "" {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if link == "" {
			t.Fatal("no sign-in link was emailed")
		}
		if st, _ := do(cl, "POST", "/auth/token", `{"token":"`+link+`"}`); st != 200 {
			t.Fatalf("use token: %d", st)
		}
		if st, _ := do(cl, "POST", "/auth/token", `{"token":"`+link+`"}`); st != 401 {
			t.Errorf("a link worked twice: %d", st)
		}
		return cl
	}

	// An unknown address gets the same answer and no email.
	if st, _ := do(newClient(), "POST", "/auth/request", `{"email":"nobody`+stamp+`@portal.test"}`); st != 200 || len(sink.take()) != 0 {
		t.Errorf("unknown address: %d", st)
	}
	// Without the CSRF header writes are refused.
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/portal/auth/request", strings.NewReader(`{"email":"x@y.z"}`))
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("write without the header: %d", resp.StatusCode)
	}

	al := signIn(aliceEmail)
	if st, s := do(al, "GET", "/status", ""); st != 200 || s["user"] == nil || s["features"].(map[string]any)["invoices"] != false {
		t.Errorf("status: %d %v", st, s)
	}
	// Alice (user role) opens a ticket, sees only her own, cannot open Bob's, and cannot see invoices.
	st, created := do(al, "POST", "/tickets", `{"subject":"Printer offline","details":"Since this morning","priority":"high"}`)
	if st != 201 {
		t.Fatalf("new ticket: %d %v", st, created)
	}
	aliceTicket := int64(created["id"].(float64))
	var source string
	var contact *int64
	_ = a.DB.QueryRow(ctx, `select source, contact_id from tickets where id = $1`, aliceTicket).Scan(&source, &contact)
	if source != "portal" || contact == nil || *contact != alice {
		t.Errorf("portal ticket source %s contact %v", source, contact)
	}
	_, list := do(al, "GET", "/tickets", "")
	if n := int(list["total"].(float64)); n != 1 {
		t.Errorf("alice sees %d tickets, want 1", n)
	}
	if st, _ := do(al, "GET", fmt.Sprintf("/tickets/%d", otherTicket), ""); st != 404 {
		t.Errorf("alice opened bob's ticket: %d", st)
	}
	if st, _ := do(al, "GET", "/invoices", ""); st != 403 {
		t.Errorf("alice read invoices: %d", st)
	}
	// An internal note never reaches the portal; a public reply does, and her reply reopens a resolved ticket.
	_, _ = a.DB.Exec(ctx, `insert into ticket_replies (ticket_id, kind, author_name, body) values ($1, 'internal', 'Tech', 'driver is broken, do not tell'),
		($1, 'public', 'Tech', 'Please restart the printer.')`, aliceTicket)
	_, _ = a.DB.Exec(ctx, `update tickets set status = 'resolved', resolved_at = now() where id = $1`, aliceTicket)
	_, detail := do(al, "GET", fmt.Sprintf("/tickets/%d", aliceTicket), "")
	replies := detail["replies"].([]any)
	if len(replies) != 1 || !strings.Contains(fmt.Sprint(replies[0]), "restart the printer") {
		t.Errorf("portal replies: %v", replies)
	}
	// A file sent with an internal note stays with the technicians: not listed, not served. A public one is both.
	publicFile, err := SaveFile(ctx, a, FileInput{ClientID: clientID, EntityType: "ticket", EntityID: aliceTicket, Name: "steps.txt",
		Content: strings.NewReader("restart steps " + stamp)})
	must(err)
	internalFile, err := SaveFile(ctx, a, FileInput{ClientID: clientID, EntityType: "ticket", EntityID: aliceTicket, Name: "driver-dump.txt",
		Content: strings.NewReader("internal dump " + stamp), Internal: true})
	must(err)
	_, detail = do(al, "GET", fmt.Sprintf("/tickets/%d", aliceTicket), "")
	if att := fmt.Sprint(detail["attachments"]); !strings.Contains(att, "steps.txt") || strings.Contains(att, "driver-dump") {
		t.Errorf("portal attachments: %v", att)
	}
	if st, _ := do(al, "GET", fmt.Sprintf("/files/%d", publicFile), ""); st != 200 {
		t.Errorf("public attachment download: %d", st)
	}
	if st, _ := do(al, "GET", fmt.Sprintf("/files/%d", internalFile), ""); st != 404 {
		t.Errorf("internal attachment download: %d, want 404", st)
	}
	if st, _ := do(al, "POST", fmt.Sprintf("/tickets/%d/replies", aliceTicket), `{"body":"Still offline after a restart."}`); st != 201 {
		t.Errorf("reply: %d", st)
	}
	var status string
	_ = a.DB.QueryRow(ctx, `select status from tickets where id = $1`, aliceTicket).Scan(&status)
	if status != "open" {
		t.Errorf("after the client's reply the ticket is %s, want open", status)
	}
	// Articles: only the shared one.
	_, arts := do(al, "GET", "/articles", "")
	if n := int(arts["total"].(float64)); n < 1 || strings.Contains(fmt.Sprint(arts["items"]), "Firewall admin notes") {
		t.Errorf("articles: %v", arts["items"])
	}
	if st, _ := do(al, "GET", fmt.Sprintf("/articles/%d", docHidden), ""); st != 404 {
		t.Errorf("hidden article: %d", st)
	}
	if st, _ := do(al, "GET", fmt.Sprintf("/articles/%d", docShared), ""); st != 200 {
		t.Errorf("shared article: %d", st)
	}

	// Bob (manager) sees every ticket of the client and the invoices.
	bo := signIn(bobEmail)
	_, list = do(bo, "GET", "/tickets", "")
	if n := int(list["total"].(float64)); n != 2 {
		t.Errorf("manager sees %d tickets, want 2", n)
	}
	if st, inv := do(bo, "GET", "/invoices", ""); st != 200 || inv["items"] == nil {
		t.Errorf("manager invoices: %d %v", st, inv)
	}
	// The payment method page: a user can't see it; a manager can, and without Stripe online payments are off.
	if st, _ := do(al, "GET", "/billing", ""); st != 403 {
		t.Errorf("user payment method: %d", st)
	}
	if st, b := do(bo, "GET", "/billing", ""); st != 200 || b["enabled"] != false || b["saved"] != nil {
		t.Errorf("manager payment method: %d %v", st, b)
	}
	if st, _ := do(bo, "POST", "/billing/setup", ""); st != 409 {
		t.Errorf("setup without Stripe: %d", st)
	}
	if st, _ := do(bo, "POST", "/billing/method", `{"setup_intent_id":"nope"}`); st != 400 {
		t.Errorf("save with a bad id: %d", st)
	}
	if st, _ := do(bo, "DELETE", "/billing/method", ""); st != 200 {
		t.Errorf("remove with nothing saved: %d", st)
	}
	// Signing out ends the session.
	do(bo, "POST", "/auth/logout", "")
	if st, _ := do(bo, "GET", "/tickets", ""); st != 401 {
		t.Errorf("after sign-out: %d", st)
	}
	// A password set in the portal works for the next sign-in.
	if st, _ := do(al, "POST", "/me/password", `{"password":"correct horse battery"}`); st != 200 {
		t.Errorf("set password: %d", st)
	}
	if st, _ := do(newClient(), "POST", "/auth/password", `{"email":"`+aliceEmail+`","password":"correct horse battery"}`); st != 200 {
		t.Errorf("password sign-in: %d", st)
	}
	if st, _ := do(newClient(), "POST", "/auth/password", `{"email":"`+aliceEmail+`","password":"wrong password here"}`); st != 401 {
		t.Errorf("wrong password: %d", st)
	}
	// A sign-in link is not sent again while one from the last few minutes is unused; the answer is the same.
	for range 2 {
		if st, _ := do(newClient(), "POST", "/auth/request", `{"email":"`+bobEmail+`"}`); st != 200 {
			t.Errorf("request a link again: %d", st)
		}
		time.Sleep(time.Second)
	}
	links := 0
	for _, msg := range sink.take() {
		if strings.Contains(msg.Text, "token=kjp_") {
			links++
		}
	}
	if links != 1 {
		t.Errorf("%d links sent for two requests, want 1", links)
	}
	// Addresses longer than any real one are refused before they reach the limiter.
	long := strings.Repeat("a", 300) + "@portal.test"
	if st, _ := do(newClient(), "POST", "/auth/password", `{"email":"`+long+`","password":"correct horse battery"}`); st != 401 {
		t.Errorf("long address, password: %d", st)
	}
	if st, _ := do(newClient(), "POST", "/auth/request", `{"email":"`+long+`"}`); st != 400 {
		t.Errorf("long address, link: %d", st)
	}
	// Turning the portal off shuts out sessions that are already signed in.
	if st, _ := do(al, "GET", "/tickets", ""); st != 200 {
		t.Fatalf("signed-in contact before the portal is turned off: %d", st)
	}
	must(a.SetSetting(ctx, "portal", portalSettings{Enabled: false}))
	if st, _ := do(al, "GET", "/tickets", ""); st != 403 {
		t.Errorf("signed-in contact after the portal is turned off: %d, want 403", st)
	}
}
