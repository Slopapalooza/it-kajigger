//go:build integration

package billing

import (
	"os"
	"testing"
	"time"

	kdb "kajigger/internal/db"
)

// otherDayZone is a time zone whose calendar date differs from the date in UTC right now.
func otherDayZone() string {
	if time.Now().UTC().Hour() < 11 {
		return "Pacific/Pago_Pago" // UTC-11: still yesterday
	}
	return "Pacific/Kiritimati" // UTC+14: already tomorrow
}

// inZone runs the rest of the test in a business time zone.
func inZone(t *testing.T, name string) {
	was := kdb.TimeZoneName()
	kdb.SetTimeZone(name)
	t.Cleanup(func() { kdb.SetTimeZone(was) })
}

// agreementRow inserts an agreement of the fixture's client that covers all billable labor.
func (f *moneyFixture) agreementRow(db dbtx, status string, starts time.Time, ends *time.Time) int64 {
	f.t.Helper()
	var id int64
	f.must(db.QueryRow(f.ctx, `insert into agreements (client_id, name, status, starts_on, ends_on, covers_time) values ($1, 'Managed services', $2, $3::date, $4::date, true) returning id`,
		f.clientID, status, starts, ends).Scan(&id))
	return id
}

// labor inserts billable time at noon of a day, covered by an agreement or by none (0).
func (f *moneyFixture) labor(db dbtx, day time.Time, minutes int, agreement int64) int64 {
	f.t.Helper()
	var id int64
	f.must(db.QueryRow(f.ctx, `insert into time_entries (user_id, client_id, work_type_id, minutes, started_at, agreement_id)
		values ($1, $2, (select id from work_types where name = 'Remote support'), $3, $4, nullif($5, 0)) returning id`,
		f.user.ID, f.clientID, minutes, kdb.Midnight(day).Add(12*time.Hour), agreement).Scan(&id))
	return id
}

func (f *moneyFixture) coveredBy(db dbtx, entry int64) (agreement int64, byHand bool) {
	f.t.Helper()
	f.must(db.QueryRow(f.ctx, `select coalesce(agreement_id, 0), bill_by_hand from time_entries where id = $1`, entry).Scan(&agreement, &byHand))
	return
}

func (f *moneyFixture) endsOn(db dbtx, agreement int64) string {
	f.t.Helper()
	var d string
	f.must(db.QueryRow(f.ctx, `select coalesce(ends_on::text, 'none') from agreements where id = $1`, agreement).Scan(&d))
	return d
}

// Ending an agreement without an end date ends it today in the company's time zone. Labor through that day stays
// covered, and later labor is billable.
func TestEndingAnAgreement(t *testing.T) {
	f := newMoneyFixture(t, "Ending")
	inZone(t, otherDayZone())
	db, today := f.m.a.DB, kdb.Today()
	day := func(n int) time.Time { return today.AddDate(0, 0, n) }
	date := func(n int) string { return day(n).Format("2006-01-02") }
	if today.Equal(time.Now().UTC().Truncate(24 * time.Hour)) {
		t.Fatal("the test needs a time zone with another date than UTC")
	}
	save := func(id int64, body map[string]any) {
		t.Helper()
		if c, msg := f.call(f.m.saveAgreement, id, body); c != 200 {
			t.Fatalf("saving %v: %d %s", body, c, msg)
		}
	}

	id := f.agreementRow(db, "active", day(-90), nil)
	before := f.labor(db, day(-1), 30, 0)
	// The editor sends clear_ends_on when the end date is empty.
	save(id, map[string]any{"status": "ended", "clear_ends_on": true})
	if d := f.endsOn(db, id); d != date(0) {
		t.Errorf("ended without a date: ends on %s, want %s", d, date(0))
	}
	if a, _ := f.coveredBy(db, before); a != id {
		t.Error("labor before the end is not covered")
	}

	// Three days later: saving it again keeps the day it ended, and labor since then is billable.
	_, err := db.Exec(f.ctx, `update agreements set ends_on = $2::date where id = $1`, id, day(-3))
	f.must(err)
	last, after := f.labor(db, day(-3), 30, 0), f.labor(db, day(-2), 30, 0)
	save(id, map[string]any{"notes": "Moved away", "clear_ends_on": true})
	if d := f.endsOn(db, id); d != date(-3) {
		t.Errorf("saving an ended agreement moved its end to %s, want %s", d, date(-3))
	}
	if a, _ := f.coveredBy(db, last); a != id {
		t.Error("labor on the last day is not covered")
	}
	if a, _ := f.coveredBy(db, after); a != 0 {
		t.Error("labor after the end is covered")
	}

	// Active again: it goes on, and covers labor again.
	save(id, map[string]any{"status": "active"})
	if d := f.endsOn(db, id); d != "none" {
		t.Errorf("active again, but ends on %s", d)
	}
	if a, _ := f.coveredBy(db, after); a != id {
		t.Error("labor is not covered after the agreement was made active again")
	}

	// An end date that was given counts, also a later one.
	save(id, map[string]any{"status": "ended", "ends_on": date(5)})
	if d := f.endsOn(db, id); d != date(5) {
		t.Errorf("ends on %s, want the given %s", d, date(5))
	}
	if a, _ := f.coveredBy(db, after); a != id {
		t.Error("labor before a later end is not covered")
	}
	_, err = db.Exec(f.ctx, `delete from agreements where id = $1`, id)
	f.must(err)

	// Ended before it started: no end date, and nothing is covered. The status counts, not the missing date.
	future := f.agreementRow(db, "active", day(10), nil)
	save(future, map[string]any{"status": "ended", "clear_ends_on": true})
	if d := f.endsOn(db, future); d != "none" {
		t.Errorf("ended before its start, but ends on %s", d)
	}
	_, err = db.Exec(f.ctx, `update agreements set starts_on = $2::date where id = $1`, future, day(-10))
	f.must(err)
	f.must(refreshCoverage(f.ctx, db, f.clientID))
	if a, _ := f.coveredBy(db, after); a != 0 {
		t.Error("an ended agreement without an end date covers labor")
	}
}

// Migration 0322 gives agreements that were ended without a date the day of their last change, and the labor they
// covered since then goes to the agreement that covers it now, or to the unbilled list for billing by hand.
func TestAgreementEndDatesMigration(t *testing.T) {
	f := newMoneyFixture(t, "End dates")
	const zone = "America/Chicago"
	inZone(t, zone)
	sql, err := os.ReadFile("internal/db/migrations/0322_agreement_end_dates.sql") // testApp runs from server/
	f.must(err)
	s, err := f.m.settings(f.ctx)
	f.must(err)
	tx, err := f.m.a.DB.Begin(f.ctx)
	f.must(err)
	defer tx.Rollback(f.ctx) //nolint:errcheck // the test leaves nothing behind
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(f.ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// The database as it was before the migration, which runs in UTC whatever the company's time zone is.
	exec(`alter table agreements drop column release_labor`)
	exec(`alter table time_entries drop column bill_by_hand`)
	exec(`insert into settings (key, value) values ('company', jsonb_build_object('timezone', $1::text)) on conflict (key) do update set value = excluded.value`, zone)
	today := kdb.Today()
	day := func(n int) time.Time { return today.AddDate(0, 0, n) }
	date := func(n int) string { return day(n).Format("2006-01-02") }
	changed := func(id int64, at time.Time) {
		t.Helper()
		exec(`update agreements set updated_at = $2 where id = $1`, id, at)
	}

	// Ended 100 days ago at 9 PM, which is the next day in UTC.
	ended := f.agreementRow(tx, "ended", day(-400), nil)
	changed(ended, kdb.Midnight(day(-100)).Add(21*time.Hour))
	dated := day(-200)
	kept := f.agreementRow(tx, "ended", day(-400), &dated)
	unstarted := f.agreementRow(tx, "ended", day(-50), nil)
	changed(unstarted, kdb.Midnight(day(-60)))
	// The agreement that took over 80 days ago, with 60 minutes each month (its first period is day -80 on).
	next := f.agreementRow(tx, "active", day(-80), nil)
	exec(`update agreements set included_minutes = 60 where id = $1`, next)
	lastDay := f.labor(tx, day(-100), 10, ended)
	between := f.labor(tx, day(-90), 20, ended)
	fits := f.labor(tx, day(-79), 45, ended)
	over := f.labor(tx, day(-78), 30, ended)
	early := f.labor(tx, day(-90), 15, unstarted)
	invoiced := f.labor(tx, day(-95), 25, 0)
	uncovered := f.labor(tx, day(-95), 5, 0)
	var inv int64
	f.must(tx.QueryRow(f.ctx, `insert into invoices (client_id, status, public_key) values ($1, 'sent', $2) returning id`, f.clientID, "end-dates-"+f.stamp).Scan(&inv))
	exec(`update time_entries set invoice_id = $2 where id = $1`, invoiced, inv)

	exec(`set local time zone 'UTC'`)
	exec(string(sql))
	exec(`set local time zone '` + zone + `'`)
	for id, want := range map[int64]string{ended: date(-100), kept: date(-200), unstarted: "none", next: "none"} {
		if got := f.endsOn(tx, id); got != want {
			t.Errorf("agreement %d ends on %s, want %s", id, got, want)
		}
	}

	for run := 1; run <= 2; run++ {
		f.must(applyCoverage(f.ctx, tx, f.clientID))
		for name, c := range map[string]struct {
			entry, agreement int64
			byHand           bool
		}{
			"on the last day":                    {lastDay, ended, false},
			"between the agreements":             {between, 0, true},
			"in the next agreement's hours":      {fits, next, false},
			"beyond the next agreement's hours":  {over, 0, true},
			"of an agreement that never started": {early, 0, true},
			"on an invoice":                      {invoiced, 0, false},
			"that was not covered":               {uncovered, 0, false},
		} {
			if a, h := f.coveredBy(tx, c.entry); a != c.agreement || h != c.byHand {
				t.Errorf("run %d: labor %s is covered by %d, by hand %v; want %d, %v", run, name, a, h, c.agreement, c.byHand)
			}
		}
		var told, invoices int
		f.must(tx.QueryRow(f.ctx, `select count(*) from activities where client_id = $1 and kind = 'billing.labor_released'`, f.clientID).Scan(&told))
		f.must(tx.QueryRow(f.ctx, `select count(*) from invoices where client_id = $1`, f.clientID).Scan(&invoices))
		if told != 2 || invoices != 1 {
			t.Errorf("run %d: %d notices and %d invoices, want one notice for each of 2 agreements and only the invoice from before", run, told, invoices)
		}
	}

	// Automatic billing takes only the labor that was never covered; a technician sees the rest and bills it.
	groups, err := unbilledGroups(f.ctx, tx, s, groupFilter{ClientID: f.clientID})
	f.must(err)
	if len(groups) != 1 || groups[0].Minutes != 70 || !groups[0].ByHand {
		t.Errorf("the unbilled list has %+v, want 70 minutes marked for billing by hand", groups)
	}
	minutes := func(o sweepOpts) (n int) {
		t.Helper()
		sp, err := tx.Begin(f.ctx)
		f.must(err)
		defer sp.Rollback(f.ctx) //nolint:errcheck // only looks
		res, err := f.m.sweep(f.ctx, sp, s, f.clientID, o, 0)
		f.must(err)
		f.must(sp.QueryRow(f.ctx, `select coalesce(sum(minutes), 0) from time_entries where invoice_id = $1`, res.InvoiceID).Scan(&n))
		return n
	}
	if n := minutes(sweepOpts{Time: true, Automatic: true}); n != 5 {
		t.Errorf("automatic billing takes %d minutes, want 5", n)
	}
	if n := minutes(sweepOpts{Time: true}); n != 70 {
		t.Errorf("billing by hand takes %d minutes, want 70", n)
	}
}
