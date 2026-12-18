//go:build integration

package psa

import (
	"context"
	"strings"
	"testing"
	"time"

	"kajigger/internal/db"
)

// TestTrayAckAllowed: a help request from the tray is acknowledged only to a contact's address or domain, and at
// most maxTrayAcksPerDeviceHour times an hour per device (B-04).
func TestTrayAckAllowed(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("needs the kajigger_features database or a kajigger_cr_* copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := newModule(a)
	stamp := strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	var clientID, deviceID, contactID int64
	if err := a.DB.QueryRow(ctx, `insert into clients(name) values('Tray ack '||$1) returning id`, stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from clients where id = $1`, clientID) })
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'ta-'||$2, 'x', 'TA-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into contacts(client_id, name, email) values($1, 'Pat', 'pat@'||$2||'.example.com') returning id`,
		clientID, stamp).Scan(&contactID); err != nil {
		t.Fatal(err)
	}
	ticket := func(email string) int64 {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into tickets(client_id, device_id, subject, status, priority, source, requester_email)
			values($1, $2, 'help', 'new', 'medium', 'agent', $3) returning id`, clientID, deviceID, email).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	same := "lee@" + stamp + ".example.com"
	if !m.trayAckAllowed(ctx, ticket(same), same) {
		t.Fatal("an address with a contact's domain was not acknowledged")
	}
	stranger := "victim@elsewhere.example.net"
	if m.trayAckAllowed(ctx, ticket(stranger), stranger) {
		t.Fatal("an unknown address was acknowledged")
	}
	for i := 0; i < maxTrayAcksPerDeviceHour; i++ {
		if _, err := a.DB.Exec(ctx, `insert into email_outbox(ticket_id, kind, to_addrs, subject, body, message_id)
			values($1::bigint, 'requester_created', array[$2::text], 's', 'b', 'tray-ack-'||$3::text||'-'||$1::bigint::text)`, ticket(same), same, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if m.trayAckAllowed(ctx, ticket(same), same) {
		t.Fatal("the per-device hourly cap was not applied")
	}
}
