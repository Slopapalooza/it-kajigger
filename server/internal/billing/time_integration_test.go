//go:build integration

// Time entries through billing against a real database:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/billing -run TimeBilling -v
package billing

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

func testApp(t *testing.T) *app.App {
	t.Helper()
	if err := os.Chdir("../.."); err == nil {
		t.Cleanup(func() { _ = os.Chdir("internal/billing") })
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "kajigger_features") && !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, _ := vault.New(cfg.MasterKey)
	return &app.App{Cfg: cfg, DB: pool, Vault: v}
}

func TestTimeBilling(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	s, err := m.settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.TimeIncrement = 15
	stamp := time.Now().Format("150405.000")

	var clientID, ticketID, userID, remote, afterHours, internal int64
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.DB.QueryRow(ctx, `insert into clients (name, hourly_rate) values ($1, 100) returning id`, "Time billing "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into tickets (client_id, subject, billable) values ($1, 'Rebuild the file server', true) returning id`, clientID).Scan(&ticketID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	must(a.DB.QueryRow(ctx, `select id from work_types where name = 'Remote support'`).Scan(&remote))
	must(a.DB.QueryRow(ctx, `select id from work_types where name = 'After hours'`).Scan(&afterHours))
	must(a.DB.QueryRow(ctx, `select id from work_types where name = 'Internal'`).Scan(&internal))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from time_entries where ticket_id = $1 or client_id = $2`, ticketID, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoice_items where invoice_id in (select id from invoices where client_id = $1)`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from tickets where id = $1`, ticketID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	entry := func(ticket *int64, client *int64, wt int64, minutes int) int64 {
		var id int64
		must(a.DB.QueryRow(ctx, `insert into time_entries (user_id, ticket_id, client_id, work_type_id, minutes) values ($1, $2, $3, $4, $5) returning id`,
			userID, ticket, client, wt, minutes).Scan(&id))
		return id
	}
	e1 := entry(&ticketID, nil, remote, 50) // with e2: 80 minutes of remote work, billed as 1.5 h at 100
	e2 := entry(&ticketID, nil, remote, 30)
	e3 := entry(&ticketID, nil, afterHours, 20) // 0.5 h at 150
	e4 := entry(nil, &clientID, remote, 60)     // time without a ticket: 1 h at 100
	_ = entry(&ticketID, nil, internal, 45)     // internal work: never billed

	groups, err := unbilledGroups(ctx, a.DB, s, groupFilter{ClientID: clientID})
	must(err)
	if len(groups) != 3 {
		t.Fatalf("groups: %+v", groups)
	}
	want := map[string][3]string{"remote": {"1.50", "100.00", "150.00"}, "after": {"0.50", "150.00", "75.00"}, "none": {"1.00", "100.00", "100.00"}}
	for _, g := range groups {
		k := "remote"
		if g.TicketID == nil {
			k = "none"
		} else if *g.WorkTypeID == afterHours {
			k = "after"
		}
		if got := [3]string{g.Hours, g.Rate, g.Amount}; got != want[k] {
			t.Errorf("%s group: hours/rate/amount %v, want %v", k, got, want[k])
		}
	}

	// Sweep: one invoice with three time lines; every billable entry is marked, the internal one is not.
	var invoiceID int64
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		res, err := m.sweep(ctx, tx, s, clientID, sweepOpts{Time: true}, userID)
		invoiceID = res.InvoiceID
		return err
	}))
	if invoiceID == 0 {
		t.Fatal("nothing was invoiced")
	}
	var subtotal string
	var lines, billed int
	must(a.DB.QueryRow(ctx, `select subtotal::text, (select count(*) from invoice_items where invoice_id = $1 and kind = 'time'),
		(select count(*) from time_entries where invoice_id = $1) from invoices where id = $1`, invoiceID).Scan(&subtotal, &lines, &billed))
	if subtotal != "325.00" || lines != 3 || billed != 4 {
		t.Errorf("invoice subtotal %s, time lines %d, billed entries %d", subtotal, lines, billed)
	}
	var desc string
	must(a.DB.QueryRow(ctx, `select description from invoice_items where invoice_id = $1 and work_type_id = $2`, invoiceID, afterHours).Scan(&desc))
	if !strings.Contains(desc, "(After hours)") {
		t.Errorf("after-hours line: %q", desc)
	}

	// Editing the lines: dropping the after-hours line releases exactly that entry.
	items := []itemInput{}
	rows, err := a.DB.Query(ctx, `select kind, ticket_id, description, quantity::text, unit_price::text, time_entry_ids, work_type_id from invoice_items
		where invoice_id = $1 and work_type_id is distinct from $2 order by position`, invoiceID, afterHours)
	must(err)
	for rows.Next() {
		var it itemInput
		var qty, price string
		must(rows.Scan(&it.Kind, &it.TicketID, &it.Description, &qty, &price, &it.TimeEntryIDs, &it.WorkTypeID))
		it.Quantity, it.UnitPrice = json.Number(qty), json.Number(price)
		items = append(items, it)
	}
	rows.Close()
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { return writeItems(ctx, tx, invoiceID, false, items) }))
	var e3inv *int64
	must(a.DB.QueryRow(ctx, `select invoice_id from time_entries where id = $1`, e3).Scan(&e3inv))
	if e3inv != nil {
		t.Errorf("the removed after-hours line kept its entry on invoice %d", *e3inv)
	}
	for _, id := range []int64{e1, e2, e4} {
		var inv *int64
		must(a.DB.QueryRow(ctx, `select invoice_id from time_entries where id = $1`, id).Scan(&inv))
		if inv == nil || *inv != invoiceID {
			t.Errorf("entry %d lost its invoice", id)
		}
	}

	// Void releases everything; reopening takes back exactly what the remaining lines billed.
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update time_entries set invoice_id = null where invoice_id = $1`, invoiceID)
		return err
	}))
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { return reclaimWork(ctx, tx, invoiceID) }))
	must(a.DB.QueryRow(ctx, `select count(*) from time_entries where invoice_id = $1`, invoiceID).Scan(&billed))
	if billed != 3 {
		t.Errorf("after reopen %d entries are billed, want 3", billed)
	}
	// If one of them was billed elsewhere meanwhile, reopening is refused.
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update time_entries set invoice_id = null where invoice_id = $1`, invoiceID)
		return err
	}))
	var other int64
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		var err error
		other, err = m.newInvoice(ctx, tx, s, invoiceInput{ClientID: clientID}, "draft", 0, userID)
		return err
	}))
	_, _ = a.DB.Exec(ctx, `update time_entries set invoice_id = $1 where id = $2`, other, e4)
	err = pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { return reclaimWork(ctx, tx, invoiceID) })
	if err == nil || !strings.Contains(err.Error(), "billed on another invoice") {
		t.Errorf("reopen with time billed elsewhere: %v", err)
	}
}

// The company time zone decides what "today" is in SQL (current_date, column defaults) and in Go.
func TestBusinessTimeZone(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	t.Cleanup(func() { db.SetTimeZone("") })
	for _, zone := range []string{"Pacific/Kiritimati", "Pacific/Pago_Pago"} { // UTC+14 and UTC-11: never the same date
		if err := db.ValidTimeZone(ctx, a.DB, zone); err != nil {
			t.Fatal(err)
		}
		db.SetTimeZone(zone)
		var today string
		if err := a.DB.QueryRow(ctx, `select current_date::text`).Scan(&today); err != nil {
			t.Fatal(err)
		}
		if want := time.Now().In(db.Location()).Format("2006-01-02"); today != want || db.Today().Format("2006-01-02") != want {
			t.Fatalf("%s: database says %s, Go says %s, want %s", zone, today, db.Today().Format("2006-01-02"), want)
		}
	}
	if err := db.ValidTimeZone(ctx, a.DB, "Mars/Olympus_Mons"); err == nil {
		t.Fatal("an unknown zone must be refused")
	}
}
