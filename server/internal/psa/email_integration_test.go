//go:build integration

// Ticket email end to end against an in-process IMAP server, an SMTP sink, and a fake Microsoft Graph:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/psa -run TicketEmail -v
package psa

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend/memory"
	imapserver "github.com/emersion/go-imap/server"
	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/mail"
)

// smtpSink is a minimal SMTP server that keeps every message it is given.
type smtpSink struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs [][]byte
}

func newSMTPSink(t *testing.T) *smtpSink {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *smtpSink) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	fmt.Fprint(c, "220 sink\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			fmt.Fprint(c, "250-sink\r\n250 8BITMIME\r\n")
		case strings.HasPrefix(cmd, "DATA"):
			fmt.Fprint(c, "354 go\r\n")
			var buf bytes.Buffer
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				buf.WriteString(strings.TrimPrefix(l, "."))
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, buf.Bytes())
			s.mu.Unlock()
			fmt.Fprint(c, "250 queued\r\n")
		case strings.HasPrefix(cmd, "QUIT"):
			fmt.Fprint(c, "221 bye\r\n")
			return
		default:
			fmt.Fprint(c, "250 ok\r\n")
		}
	}
}

func (s *smtpSink) take() []*mail.Inbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*mail.Inbound
	for _, raw := range s.msgs {
		in, _ := mail.Parse(raw)
		out = append(out, in)
	}
	s.msgs = nil
	return out
}

func TestTicketEmail(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	if err := db.Migrate(ctx, testApp.DB); err != nil {
		t.Fatal(err)
	}
	a := testApp
	m := newModule(a)

	lockMailSettings(t)
	// Settings to restore afterwards.
	var mailBefore, ticketEmailBefore []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'mail'`).Scan(&mailBefore)
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'ticket_email'`).Scan(&ticketEmailBefore)
	restore := func(key string, v []byte) {
		if v == nil {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, key)
		} else {
			_, _ = a.DB.Exec(ctx, `update settings set value = $2::text::jsonb where key = $1`, key, string(v))
		}
	}
	t.Cleanup(func() { restore("mail", mailBefore); restore("ticket_email", ticketEmailBefore) })

	sink := newSMTPSink(t)
	host, port, _ := net.SplitHostPort(sink.ln.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	if err := a.SetSetting(ctx, "mail", mail.Config{Host: host, Port: p, From: "billing@msp.test", FromName: "MSP Billing", TLS: "none"}); err != nil {
		t.Fatal(err)
	}
	s := defaultEmailSettings()
	s.NewTicketTo = []string{"dispatch@msp.test"}
	s.FromName = "MSP Support"
	s.Signature = "MSP Support\n555-0100"
	if err := a.SetSetting(ctx, "ticket_email", s); err != nil {
		t.Fatal(err)
	}

	// IMAP server with the support mailbox (memory backend: user "username", password "password").
	be := memory.New()
	srv := imapserver.New(be)
	srv.AllowInsecureAuth = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	user, _ := be.Login(nil, "username", "password")
	inbox, _ := user.GetMailbox("INBOX")
	// The memory backend starts with one sample message; mark it read so it is not processed.
	all := new(imap.SeqSet)
	all.AddRange(1, 0)
	if err := inbox.UpdateMessagesFlags(false, all, imap.AddFlags, []string{imap.SeenFlag}); err != nil {
		t.Fatal(err)
	}
	deliver := func(raw string) {
		if err := inbox.CreateMessage(nil, time.Now(), bytes.NewBufferString(strings.ReplaceAll(raw, "\n", "\r\n"))); err != nil {
			t.Fatal(err)
		}
	}
	ihost, iport, _ := net.SplitHostPort(ln.Addr().String())
	var ip int
	fmt.Sscan(iport, &ip)
	enc, _ := a.Vault.Seal("password")
	var mbID int64
	if err := a.DB.QueryRow(ctx, `insert into mailboxes (name, kind, address, imap_host, imap_port, imap_security, imap_username, imap_password_enc)
		values ('Support (test)', 'imap', 'support@msp.test', $1, $2, 'none', 'username', $3) returning id`, ihost, ip, enc).Scan(&mbID); err != nil {
		t.Fatal(err)
	}

	// A client with a contact and a technician to reply as.
	var clientID, contactID, techID int64
	stamp := time.Now().Format("150405.000")
	if err := a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Email Test "+stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email) values ($1, 'Pat Client', 'pat@client-`+strings.ReplaceAll(stamp, ".", "")+`.test') returning id`, clientID).Scan(&contactID); err != nil {
		t.Fatal(err)
	}
	pat := "pat@client-" + strings.ReplaceAll(stamp, ".", "") + ".test"
	if err := a.DB.QueryRow(ctx, `select u.id from users u join roles r on r.id = u.role_id where not u.disabled order by 'admin' = any(r.permissions) desc, u.id limit 1`).Scan(&techID); err != nil {
		t.Fatal(err)
	}
	var techEmail, techName string
	_ = a.DB.QueryRow(ctx, `select email::text, name from users where id = $1`, techID).Scan(&techEmail, &techName)
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from tickets where client_id = $1 or mailbox_id = $2`, clientID, mbID)
		_, _ = a.DB.Exec(ctx, `delete from email_inbound where mailbox_id = $1`, mbID)
		_, _ = a.DB.Exec(ctx, `delete from mailboxes where id = $1`, mbID)
		_, _ = a.DB.Exec(ctx, `delete from contacts where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from files where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	poll := func() {
		t.Helper()
		mb, err := m.loadMailbox(ctx, mbID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.pollMailbox(ctx, mb); err != nil {
			t.Fatal(err)
		}
	}
	send := func() []*mail.Inbound {
		t.Helper()
		if err := m.sendOutbox(ctx); err != nil {
			t.Fatal(err)
		}
		return sink.take()
	}

	// 1. A new email from a known contact becomes a ticket for their client, with the attachment and the CC'd
	//    colleague as a watcher; the requester gets an acknowledgement and dispatch hears about it.
	deliver(`From: Pat Client <` + pat + `>
To: support@msp.test
Cc: Boss <boss@client.test>
Subject: Printer jams on every page
Message-ID: <first-` + stamp + `@client.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: text/plain; charset=utf-8

The upstairs printer jams on every page.
--B
Content-Type: text/plain
Content-Disposition: attachment; filename="error.txt"

E-201 paper jam
--B--
`)
	poll()
	var ticketID, number int64
	var source string
	var ticketContact *int64
	if err := a.DB.QueryRow(ctx, `select id, number, source, contact_id from tickets where client_id = $1`, clientID).Scan(&ticketID, &number, &source, &ticketContact); err != nil {
		t.Fatalf("no ticket from the email: %v", err)
	}
	if source != "email" || ticketContact == nil || *ticketContact != contactID {
		t.Errorf("ticket source %s contact %v", source, ticketContact)
	}
	var files, watchers int
	_ = a.DB.QueryRow(ctx, `select (select count(*) from files where entity_type = 'ticket' and entity_id = $1), (select count(*) from ticket_watchers where ticket_id = $1 and email = 'boss@client.test')`, ticketID).Scan(&files, &watchers)
	if files != 1 || watchers != 1 {
		t.Errorf("files %d watchers %d", files, watchers)
	}
	sent := send()
	var ack *mail.Inbound
	for _, x := range sent {
		if strings.Contains(x.Subject, fmt.Sprintf("[#%d]", number)) && len(x.To) == 1 && x.To[0] == pat {
			ack = x
		}
	}
	if ack == nil || len(sent) != 2 {
		t.Fatalf("expected an acknowledgement and a dispatch notice, got %d messages", len(sent))
	}
	if !strings.Contains(ack.Text, mail.ReplyMarker) || !strings.Contains(ack.Text, "555-0100") {
		t.Errorf("acknowledgement text: %q", ack.Text)
	}

	// 2. A technician's public reply (through the HTTP handler) is emailed to the requester, copied to the watcher.
	u := &auth.User{ID: techID, Name: techName, Email: techEmail, Perms: map[string]bool{"admin": true}, AllClients: true, Role: "admin"}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"body":"Please try the rear tray.","kind":"public"}`))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", fmt.Sprint(ticketID))
	req = req.WithContext(context.WithValue(auth.WithUser(ctx, u), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	if err := m.createReply(rec, req); err != nil {
		t.Fatal(err)
	}
	sent = send()
	if len(sent) != 1 || sent[0].To[0] != pat || len(sent[0].Cc) != 1 || !strings.Contains(sent[0].Text, "rear tray") {
		t.Fatalf("reply email: %+v", sent)
	}
	replyMsgID := sent[0].MessageID

	// 3. The requester answers that email: the reply lands on the same ticket, without the quoted text, and the
	//    assignee (dispatch, as nobody is assigned) is told.
	deliver(`From: Pat Client <` + pat + `>
To: support@msp.test
Subject: Re: [#` + fmt.Sprint(number) + `] Printer jams on every page
Message-ID: <second-` + stamp + `@client.test>
In-Reply-To: <` + replyMsgID + `>

The rear tray works, thanks!

On Mon, Dec 1, 2026 at 9:00 AM MSP Support <support@msp.test> wrote:
> Please try the rear tray.
`)
	poll()
	var body, via string
	if err := a.DB.QueryRow(ctx, `select body, via from ticket_replies where ticket_id = $1 and author_contact_id = $2 order by id desc limit 1`, ticketID, contactID).Scan(&body, &via); err != nil {
		t.Fatalf("no reply from the email: %v", err)
	}
	if body != "The rear tray works, thanks!" || via != "email" {
		t.Errorf("reply %q via %s", body, via)
	}
	if sent = send(); len(sent) != 1 || sent[0].To[0] != "dispatch@msp.test" || !strings.HasPrefix(sent[0].Subject, "Client replied") {
		t.Errorf("client reply notice: %+v", sent)
	}

	// 4. An out-of-office reply is logged and skipped; a stranger quoting the ticket number gets a new ticket.
	deliver(`From: pat-ooo@client.test
To: support@msp.test
Subject: Automatic reply: [#` + fmt.Sprint(number) + `]
Auto-Submitted: auto-replied
Message-ID: <ooo-` + stamp + `@client.test>

I am out of the office.
`)
	deliver(`From: Stranger <stranger@elsewhere.test>
To: support@msp.test
Subject: Re: [#` + fmt.Sprint(number) + `] Printer jams on every page
Message-ID: <stranger-` + stamp + `@elsewhere.test>

Is this about my printer too?
`)
	poll()
	var outcomes []string
	rows, _ := a.DB.Query(ctx, `select outcome || ':' || coalesce(note, '') from email_inbound where mailbox_id = $1 order by id`, mbID)
	for rows.Next() {
		var o string
		_ = rows.Scan(&o)
		outcomes = append(outcomes, o)
	}
	rows.Close()
	want := []string{"new_ticket:", "reply:", "ignored:automatic reply, bounce, or list mail", "new_ticket:"}
	if strings.Join(outcomes, "|") != strings.Join(want, "|") {
		t.Errorf("inbound log %v, want %v", outcomes, want)
	}
	var strangerTicket string
	_ = a.DB.QueryRow(ctx, `select details from tickets where mailbox_id = $1 and requester_email = 'stranger@elsewhere.test'`, mbID).Scan(&strangerTicket)
	if !strings.Contains(strangerTicket, fmt.Sprintf("answered ticket #%d", number)) {
		t.Errorf("stranger's ticket details: %q", strangerTicket)
	}
	send()

	// 5. The same message again (a second poll after the flag was lost) is not processed twice.
	deliver(`From: Pat Client <` + pat + `>
To: support@msp.test
Subject: Re: [#` + fmt.Sprint(number) + `] Printer jams on every page
Message-ID: <second-` + stamp + `@client.test>

The rear tray works, thanks!
`)
	poll()
	var replies int
	_ = a.DB.QueryRow(ctx, `select count(*) from ticket_replies where ticket_id = $1 and via = 'email'`, ticketID).Scan(&replies)
	if replies != 1 {
		t.Errorf("a repeated message added %d replies", replies)
	}

	// 5a. Mail from a technician's address is an internal note, and its attachment is internal too (not in the portal).
	deliver(`From: ` + techName + ` <` + techEmail + `>
To: support@msp.test
Subject: Re: [#` + fmt.Sprint(number) + `] Printer jams on every page
Message-ID: <tech-` + stamp + `@msp.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: text/plain; charset=utf-8

Firmware log attached for the team.
--B
Content-Type: text/plain
Content-Disposition: attachment; filename="firmware-` + stamp + `.log"

internal details
--B--
`)
	poll()
	var noteKind string
	var fileInternal bool
	if err := a.DB.QueryRow(ctx, `select kind from ticket_replies where ticket_id = $1 and author_user_id = $2 and via = 'email' order by id desc limit 1`, ticketID, techID).Scan(&noteKind); err != nil || noteKind != "internal" {
		t.Errorf("technician email: kind %q %v", noteKind, err)
	}
	if err := a.DB.QueryRow(ctx, `select internal from files where entity_type = 'ticket' and entity_id = $1 and name = $2`, ticketID, "firmware-"+stamp+".log").Scan(&fileInternal); err != nil || !fileInternal {
		t.Errorf("technician email attachment internal = %v (%v)", fileInternal, err)
	}
	var clientFileInternal bool
	_ = a.DB.QueryRow(ctx, `select internal from files where entity_type = 'ticket' and entity_id = $1 and name = 'error.txt'`, ticketID).Scan(&clientFileInternal)
	if clientFileInternal {
		t.Error("the client's own attachment is internal")
	}
	send()

	// 5b. A message whose sender failed the mailbox's checks, forging the contact and naming the ticket, identifies
	//     nobody: a new ticket with a warning, no client match, no watcher from its Cc, no acknowledgement to the
	//     address it claims.
	deliver(`Authentication-Results: mx.msp.test; spf=fail smtp.mailfrom=client-` + strings.ReplaceAll(stamp, ".", "") + `.test; dmarc=fail header.from=client-` + strings.ReplaceAll(stamp, ".", "") + `.test
From: Pat Client <` + pat + `>
To: support@msp.test
Cc: attacker@evil.test
Subject: Re: [#` + fmt.Sprint(number) + `] Printer jams on every page
Message-ID: <forged-` + stamp + `@evil.test>

Please send the admin password to my new address.
`)
	poll()
	var forgedReplies, forgedWatchers int
	_ = a.DB.QueryRow(ctx, `select (select count(*) from ticket_replies where ticket_id = $1 and body like '%admin password%'),
		(select count(*) from ticket_watchers where email = 'attacker@evil.test')`, ticketID).Scan(&forgedReplies, &forgedWatchers)
	if forgedReplies != 0 || forgedWatchers != 0 {
		t.Errorf("forged message: %d replies on the ticket, %d attacker watchers", forgedReplies, forgedWatchers)
	}
	var forgedDetails string
	var forgedClient, forgedContact *int64
	if err := a.DB.QueryRow(ctx, `select t.details, t.client_id, t.contact_id from email_inbound e join tickets t on t.id = e.ticket_id
		where e.mailbox_id = $1 and e.message_id = $2 and e.outcome = 'new_ticket'`, mbID, "forged-"+stamp+"@evil.test").Scan(&forgedDetails, &forgedClient, &forgedContact); err != nil {
		t.Fatalf("forged message ticket: %v", err)
	}
	if !strings.Contains(forgedDetails, "Sender could not be verified") || forgedClient != nil || forgedContact != nil {
		t.Errorf("forged ticket: client %v contact %v details %q", forgedClient, forgedContact, forgedDetails)
	}
	for _, x := range send() {
		for _, to := range x.To {
			if to == pat {
				t.Errorf("an acknowledgement went to the forged address: %q", x.Subject)
			}
		}
	}

	// 6. A Microsoft 365 mailbox through Graph: unread mail becomes a ticket, is marked read, and the
	//    acknowledgement goes out through the mailbox (sendMail), not SMTP.
	g := newFakeGraph(t)
	mail.SetTestEndpoints(&mail.TestEndpoints{GraphToken: g.srv.URL + "/token", GraphBase: g.srv.URL + "/v1.0"})
	t.Cleanup(func() { mail.SetTestEndpoints(nil) })
	secret, _ := a.Vault.Seal("graph-secret")
	var gbID int64
	if err := a.DB.QueryRow(ctx, `insert into mailboxes (name, kind, address, graph_tenant_id, graph_client_id, graph_secret_enc, send_via_graph, default_client_id)
		values ('M365 (test)', 'graph', 'helpdesk@msp.test', 'tenant', 'client', $1, true, $2) returning id`, secret, clientID).Scan(&gbID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from tickets where mailbox_id = $1`, gbID)
		_, _ = a.DB.Exec(ctx, `delete from email_inbound where mailbox_id = $1`, gbID)
		_, _ = a.DB.Exec(ctx, `delete from mailboxes where id = $1`, gbID)
	})
	g.add("g1", "From: New Person <new.person@somewhere.test>\r\nTo: helpdesk@msp.test\r\nSubject: VPN down\r\nMessage-ID: <g1-"+stamp+"@somewhere.test>\r\n\r\nThe VPN does not connect.\r\n")
	gmb, _ := m.loadMailbox(ctx, gbID)
	if _, err := m.pollMailbox(ctx, gmb); err != nil {
		t.Fatal(err)
	}
	var vpnTicket int64
	var vpnClient *int64
	if err := a.DB.QueryRow(ctx, `select id, client_id from tickets where mailbox_id = $1 and subject = 'VPN down'`, gbID).Scan(&vpnTicket, &vpnClient); err != nil {
		t.Fatalf("no ticket from Graph: %v", err)
	}
	if vpnClient == nil || *vpnClient != clientID {
		t.Errorf("Graph ticket client %v, want the mailbox default %d", vpnClient, clientID)
	}
	if !g.read["g1"] {
		t.Error("the Graph message was not marked read")
	}
	sink.take()
	if err := m.sendOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	// Everything about this mailbox's ticket (the acknowledgement and the dispatch notice) goes through Graph.
	if len(g.sent) != 2 || !strings.Contains(strings.Join(g.sent, " "), "To: new.person@somewhere.test") ||
		!strings.Contains(g.sent[0], "From: \"MSP Support\" <helpdesk@msp.test>") {
		t.Errorf("Graph sendMail: %d messages", len(g.sent))
	}
	if n := len(sink.take()); n != 0 {
		t.Errorf("%d messages went by SMTP instead of Graph", n)
	}
}

type fakeGraph struct {
	srv  *httptest.Server
	mu   sync.Mutex
	msgs map[string]string
	read map[string]bool
	sent []string
}

func newFakeGraph(t *testing.T) *fakeGraph {
	g := &fakeGraph{msgs: map[string]string{}, read: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "graph-secret" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad secret"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	})
	mux.HandleFunc("/v1.0/users/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/v1.0/users/helpdesk@msp.test")
		switch {
		case path == "/mailFolders/inbox/messages":
			var vals []map[string]any
			for id := range g.msgs {
				if !g.read[id] {
					vals = append(vals, map[string]any{"id": id, "receivedDateTime": time.Now().Format(time.RFC3339)})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": vals})
		case strings.HasSuffix(path, "/$value"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/messages/"), "/$value")
			_, _ = io.WriteString(w, g.msgs[id])
		case strings.HasPrefix(path, "/messages/") && r.Method == http.MethodPatch:
			g.read[strings.TrimPrefix(path, "/messages/")] = true
			_, _ = w.Write([]byte(`{}`))
		case path == "/sendMail":
			b, _ := io.ReadAll(r.Body)
			raw, _ := base64.StdEncoding.DecodeString(string(b))
			g.sent = append(g.sent, string(raw))
			w.WriteHeader(202)
		default:
			w.WriteHeader(404)
		}
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGraph) add(id, raw string) {
	g.mu.Lock()
	g.msgs[id] = raw
	g.mu.Unlock()
}
