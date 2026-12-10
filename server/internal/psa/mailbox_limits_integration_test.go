//go:build integration

package psa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// A message too large to read whole is logged and left alone, and a second message with an already filed
// Message-ID leaves a log row instead of disappearing.
func TestInboundLimits(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	if err := db.Migrate(ctx, testApp.DB); err != nil {
		t.Fatal(err)
	}
	a := testApp
	m := newModule(a)
	stamp := time.Now().Format("150405.000000")
	var mbID int64
	if err := a.DB.QueryRow(ctx, `insert into mailboxes (name, kind, address, imap_host, imap_port, imap_security, imap_username)
		values ($1, 'imap', $2, 'imap.invalid', 993, 'tls', 'u') returning id`, "Limits "+stamp, "limits-"+stamp+"@msp.test").Scan(&mbID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from tickets where mailbox_id = $1`, mbID)
		_, _ = a.DB.Exec(ctx, `delete from email_inbound where mailbox_id = $1`, mbID)
		_, _ = a.DB.Exec(ctx, `delete from mailboxes where id = $1`, mbID)
	})
	mb, err := m.loadMailbox(ctx, mbID)
	if err != nil {
		t.Fatal(err)
	}
	rows := func(note string) int {
		var n int
		if err := a.DB.QueryRow(ctx, `select count(*) from email_inbound where mailbox_id = $1 and outcome = 'ignored' and note like '%' || $2 || '%'`,
			mbID, note).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	big := "From: Someone <someone@else.test>\r\nTo: limits@msp.test\r\nSubject: Huge scan\r\nMessage-ID: <big-" + stamp + "@else.test>\r\n\r\nstart of a long message"
	if err := m.processInbound(ctx, mb, []byte(big), true); err != nil {
		t.Fatal(err)
	}
	if rows("larger than 50 MB") != 1 {
		t.Error("an oversized message was not logged as ignored")
	}

	raw := "From: Someone <someone@else.test>\r\nTo: limits@msp.test\r\nSubject: Printer\r\nMessage-ID: <dup-" + stamp + "@else.test>\r\n\r\nThe printer jams.\r\n"
	for i := 0; i < 2; i++ {
		if err := m.processInbound(ctx, mb, []byte(raw), false); err != nil {
			t.Fatal(err)
		}
	}
	if rows("same Message-ID") != 1 {
		t.Error("the second message with the same Message-ID left no log row")
	}
}

// An attachment of a ticket that has no client is not a general file: a technician limited to selected clients
// cannot list or open it, while one with every client can. Unknown entity types are refused on upload.
func TestFileScope(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	a := testApp
	m := newModule(a)
	var ticketID, fileID int64
	if err := a.DB.QueryRow(ctx, `insert into tickets (subject) values ('Review test no client') returning id`).Scan(&ticketID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from files where entity_type = 'ticket' and entity_id = $1`, ticketID)
		_, _ = a.DB.Exec(ctx, `delete from tickets where id = $1`, ticketID)
	})
	fileID, err := SaveFile(ctx, a, FileInput{EntityType: "ticket", EntityID: ticketID, Name: "scan.txt", Content: strings.NewReader("hello")})
	if err != nil {
		t.Fatal(err)
	}
	req := func(u *auth.User) *http.Request {
		return httptest.NewRequest("GET", "/", nil).WithContext(auth.WithUser(ctx, u))
	}
	limited := &auth.User{ID: 1, Role: "technician", Perms: map[string]bool{"tickets.view": true}, ClientIDs: []int64{-1}}
	everyone := &auth.User{ID: 1, Role: "technician", Perms: map[string]bool{"tickets.view": true}, AllClients: true}
	if err := m.fileAllowed(req(limited), fileID, false); err == nil {
		t.Error("a limited technician reached a client-less ticket's file")
	}
	if err := m.fileAllowed(req(everyone), fileID, false); err != nil {
		t.Errorf("an all-clients technician was refused: %v", err)
	}
	bad := "device"
	if err := m.checkFileLinks(ctx, &fileMeta{entityType: &bad, entityID: &ticketID}); err == nil {
		t.Error("an unknown entity_type was accepted")
	}
}
