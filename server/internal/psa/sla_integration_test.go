//go:build integration

package psa

import (
	"context"
	"strings"
	"testing"
	"time"

	"kajigger/internal/db"
)

// SLA due times, pausing on hold, and breach flags against the database.
func TestSLA(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := newModule(a)
	stamp := time.Now().Format("150405.000")

	// A 24x7 policy (no calendar): response 30 minutes, resolution 4 hours for high priority.
	var policyID, clientID int64
	if err := a.DB.QueryRow(ctx, `insert into sla_policies (name, response_high, resolve_high, pause_on_hold, escalate_to)
		values ($1, 30, 240, true, '{boss@msp.test}') returning id`, "SLA test "+stamp).Scan(&policyID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into clients (name, sla_policy_id) values ($1, $2) returning id`, "SLA client "+stamp, policyID).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from tickets where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from sla_policies where id = $1`, policyID)
	})
	cid := clientID
	id, _, err := CreateTicket(ctx, a, TicketInput{ClientID: cid, Subject: "Server down", Priority: "high", Source: "technician", CreatedBy: 0})
	if err != nil {
		t.Fatal(err)
	}
	var created time.Time
	var resp, res *time.Time
	var pol *int64
	read := func() {
		t.Helper()
		if err := a.DB.QueryRow(ctx, `select created_at, response_due_at, resolve_due_at, sla_policy_id from tickets where id = $1`, id).Scan(&created, &resp, &res, &pol); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if pol == nil || *pol != policyID || resp == nil || res == nil {
		t.Fatalf("ticket got policy %v due %v / %v", pol, resp, res)
	}
	if d := resp.Sub(created); d != 30*time.Minute {
		t.Errorf("response due after %v, want 30m", d)
	}
	if d := res.Sub(created); d != 4*time.Hour {
		t.Errorf("resolution due after %v, want 4h", d)
	}

	// On hold for 90 minutes pushes resolution back by 90 minutes; the response target does not move.
	if _, err := a.DB.Exec(ctx, `update tickets set status = 'on_hold' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := m.slaSync(ctx, a.DB, id, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec(ctx, `update tickets set status = 'open', sla_paused_at = now() - interval '90 minutes' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := m.slaSync(ctx, a.DB, id, false); err != nil {
		t.Fatal(err)
	}
	read()
	if d := res.Sub(created); d < 5*time.Hour+29*time.Minute || d > 5*time.Hour+31*time.Minute {
		t.Errorf("after 90 minutes on hold resolution is due after %v, want about 5h30m", d)
	}
	if d := resp.Sub(created); d != 30*time.Minute {
		t.Errorf("response moved to %v", d)
	}

	// Lowering the priority to one without targets removes the due times; raising it again restores them.
	if _, err := a.DB.Exec(ctx, `update tickets set priority = 'low' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)
	read()
	if resp != nil || res != nil {
		t.Errorf("low priority has no targets but due times stayed: %v %v", resp, res)
	}
	if _, err := a.DB.Exec(ctx, `update tickets set priority = 'high' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)

	// A ticket created long ago with no reply has missed its response target: flagged once, noted, and emailed
	// with the escalation address copied.
	if _, err := a.DB.Exec(ctx, `update tickets set created_at = now() - interval '2 hours', sla_paused_minutes = 0 where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)
	if err := m.checkBreaches(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.checkBreaches(ctx); err != nil { // a second pass does nothing more
		t.Fatal(err)
	}
	var respBreached, resBreached bool
	var notes, emails int
	_ = a.DB.QueryRow(ctx, `select sla_response_breached, sla_resolve_breached,
			(select count(*) from ticket_replies where ticket_id = $1 and kind = 'system' and body like 'First response target missed%'),
			(select count(*) from email_outbox where ticket_id = $1 and kind = 'tech_sla_breach' and 'boss@msp.test' = any(cc_addrs || to_addrs))
		from tickets where id = $1`, id).Scan(&respBreached, &resBreached, &notes, &emails)
	if !respBreached || resBreached || notes != 1 {
		t.Errorf("response breached %v, resolution breached %v, notes %d", respBreached, resBreached, notes)
	}
	if emails != 1 {
		t.Errorf("breach emails with the escalation address: %d", emails)
	}
	// Answering does not clear a flag that was earned; moving the target into the future does.
	if _, err := a.DB.Exec(ctx, `update tickets set created_at = now() where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)
	_ = a.DB.QueryRow(ctx, `select sla_response_breached from tickets where id = $1`, id).Scan(&respBreached)
	if respBreached {
		t.Error("a target moved into the future should clear the breach flag")
	}

	// Putting a ticket on hold after its resolution target was missed does not stop the clock or undo the breach.
	if _, err := a.DB.Exec(ctx, `update tickets set created_at = now() - interval '6 hours', sla_paused_minutes = 0, sla_paused_at = null,
		status = 'open' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)
	if err := m.checkBreaches(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec(ctx, `update tickets set status = 'on_hold' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_ = m.slaSync(ctx, a.DB, id, false)
	var pausedAt *time.Time
	_ = a.DB.QueryRow(ctx, `select sla_resolve_breached, sla_paused_at from tickets where id = $1`, id).Scan(&resBreached, &pausedAt)
	if !resBreached || pausedAt != nil {
		t.Errorf("hold after a missed target: breached %v, paused at %v; want breached and not paused", resBreached, pausedAt)
	}
}
