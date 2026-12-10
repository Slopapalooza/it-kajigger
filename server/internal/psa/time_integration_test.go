//go:build integration

package psa

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

func TestReplyTimeAndTimers(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	clientID := testClient(t)
	var ticketID, replyID int64
	u := &auth.User{}
	if err := a.DB.QueryRow(ctx, `select id, name from users order by id limit 1`).Scan(&u.ID, &u.Name); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into tickets (client_id, subject) values ($1, 'time test') returning id`, clientID).Scan(&ticketID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from timers where user_id = $1`, u.ID)
		_, _ = a.DB.Exec(ctx, `delete from tickets where id = $1`, ticketID)
	})
	if err := a.DB.QueryRow(ctx, `insert into ticket_replies (ticket_id, kind, author_user_id, author_name, body, minutes_worked) values ($1, 'public', $2, $3, 'x', 30) returning id`,
		ticketID, u.ID, u.Name).Scan(&replyID); err != nil {
		t.Fatal(err)
	}
	sync := func(minutes int64) error {
		return pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { return syncReplyTime(ctx, tx, replyID, ticketID, u, minutes, nil) })
	}
	entryMinutes := func() int {
		var n int
		_ = a.DB.QueryRow(ctx, `select coalesce(sum(minutes), 0) from time_entries where reply_id = $1`, replyID).Scan(&n)
		return n
	}
	if err := sync(30); err != nil || entryMinutes() != 30 {
		t.Fatalf("create: %v, %d minutes", err, entryMinutes())
	}
	var wt *string
	_ = a.DB.QueryRow(ctx, `select w.name from time_entries e join work_types w on w.id = e.work_type_id where e.reply_id = $1`, replyID).Scan(&wt)
	if wt == nil || *wt != "Remote support" {
		t.Errorf("work type %v, want the default", wt)
	}
	if err := sync(45); err != nil || entryMinutes() != 45 {
		t.Fatalf("change: %v, %d minutes", err, entryMinutes())
	}
	// Once invoiced, the minutes cannot change and the reply cannot lose its time.
	var invoiceID int64
	if err := a.DB.QueryRow(ctx, `select id from invoices order by id limit 1`).Scan(&invoiceID); err != nil {
		t.Skip("no invoice to borrow")
	}
	_, _ = a.DB.Exec(ctx, `update time_entries set invoice_id = $2 where reply_id = $1`, replyID, invoiceID)
	if err := sync(60); err == nil {
		t.Error("changed invoiced time")
	}
	if err := sync(45); err != nil {
		t.Errorf("saving the same minutes again must be allowed: %v", err)
	}
	var billed bool
	_ = pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { billed = replyNotBilled(ctx, tx, replyID) != nil; return nil })
	if !billed {
		t.Error("a reply with invoiced time could be deleted")
	}
	_, _ = a.DB.Exec(ctx, `update time_entries set invoice_id = null where reply_id = $1`, replyID)
	if err := sync(0); err != nil || entryMinutes() != 0 {
		t.Fatalf("remove: %v, %d minutes", err, entryMinutes())
	}

	// A timer started 90 minutes ago becomes a 90-minute entry on the ticket.
	if _, err := a.DB.Exec(ctx, `insert into timers (user_id, ticket_id, started_at) values ($1, $2, now() - interval '90 minutes')
		on conflict (user_id) do update set ticket_id = excluded.ticket_id, started_at = excluded.started_at`, u.ID, ticketID); err != nil {
		t.Fatal(err)
	}
	var id *int64
	if err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		var err error
		id, err = stopTimerTx(ctx, tx, u, nil, nil, false)
		return err
	}); err != nil || id == nil {
		t.Fatalf("stop: %v", err)
	}
	var minutes int
	var tid *int64
	_ = a.DB.QueryRow(ctx, `select minutes, ticket_id from time_entries where id = $1`, *id).Scan(&minutes, &tid)
	if minutes != 90 || tid == nil || *tid != ticketID {
		t.Errorf("timer entry: %d minutes on ticket %v", minutes, tid)
	}
}
