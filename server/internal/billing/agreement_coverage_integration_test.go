//go:build integration

package billing

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	kdb "kajigger/internal/db"
)

// set changes columns of an agreement directly.
func (f *moneyFixture) set(db dbtx, agreement int64, assignments string, args ...any) {
	f.t.Helper()
	if _, err := db.Exec(f.ctx, `update agreements set `+assignments+` where id = $1`, append([]any{agreement}, args...)...); err != nil {
		f.t.Fatalf("%s: %v", assignments, err)
	}
}

// automatic is how much labor automatic billing would take now.
func (f *moneyFixture) automatic() (n int) {
	f.t.Helper()
	f.must(pgx.BeginFunc(f.ctx, f.m.a.DB, func(tx pgx.Tx) error {
		n = f.sweepMinutes(tx, sweepOpts{Automatic: true})
		return nil
	}))
	return n
}

// wantCovered checks what covers an entry (0: nothing) and whether it waits for billing by hand.
func (f *moneyFixture) wantCovered(db dbtx, what string, entry, agreement int64, byHand bool) {
	f.t.Helper()
	if a, h := f.coveredBy(db, entry); a != agreement || h != byHand {
		f.t.Errorf("%s: covered by %d, by hand %v; want %d, %v", what, a, h, agreement, byHand)
	}
}

func dayFromToday(n int) time.Time { return kdb.Today().AddDate(0, 0, n) }

// Labor in an older period of a monthly agreement keeps its cover while the client also has an annual one, whichever
// comes first, and also when the monthly one has fewer hours by now.
func TestAgreementsWithDifferentPeriods(t *testing.T) {
	for _, annualStarts := range []int{-390, -500} {
		t.Run(fmt.Sprintf("annual from day %d", annualStarts), func(t *testing.T) {
			f := newMoneyFixture(t, "Periods")
			db := f.m.a.DB
			monthly := f.agreementRow(db, "active", dayFromToday(-400), nil)
			annual := f.agreementRow(db, "active", dayFromToday(annualStarts), nil)
			f.set(db, annual, `frequency = 'annual', included_minutes = 0`)
			old, recent := f.labor(db, dayFromToday(-150), 60, monthly), f.labor(db, dayFromToday(-1), 60, 0)
			for range 2 {
				f.must(refreshCoverage(f.ctx, db, f.clientID))
				f.wantCovered(db, "labor of 150 days ago", old, monthly, false)
				f.wantCovered(db, "labor of yesterday", recent, monthly, false)
			}
			if n := f.automatic(); n != 0 {
				t.Errorf("automatic billing takes %d minutes of covered labor", n)
			}
			f.saveAgreement(monthly, map[string]any{"included_minutes": 30})
			f.must(refreshCoverage(f.ctx, db, f.clientID))
			f.wantCovered(db, "labor of 150 days ago, with fewer hours now", old, monthly, false)
		})
	}
}

// Labor that no longer fits in the included hours of an annual agreement goes to a monthly one that includes it, also in a
// period that is over. Without another agreement it is billed as usual, because it is beyond the included hours.
func TestLaborBeyondTheHoursOfAnAnnualAgreement(t *testing.T) {
	f := newMoneyFixture(t, "Beyond")
	db := f.m.a.DB
	annual := f.agreementRow(db, "active", dayFromToday(-500), nil)
	f.set(db, annual, `frequency = 'annual', included_minutes = 60`)
	later := f.labor(db, dayFromToday(-150), 60, annual)
	earlier := f.labor(db, dayFromToday(-160), 60, 0) // entered after it
	f.must(refreshCoverage(f.ctx, db, f.clientID))
	f.wantCovered(db, "the earlier labor", earlier, annual, false)
	f.wantCovered(db, "the later labor", later, 0, false)
	if n := f.automatic(); n != 60 {
		t.Errorf("automatic billing takes %d minutes beyond the included hours, want 60", n)
	}
	monthly := f.agreementRow(db, "active", dayFromToday(-400), nil)
	_, err := db.Exec(f.ctx, `update time_entries set agreement_id = case when id = $2 then $3::bigint end where client_id = $1`, f.clientID, later, annual)
	f.must(err)
	f.must(refreshCoverage(f.ctx, db, f.clientID))
	f.wantCovered(db, "the later labor with a monthly agreement", later, monthly, false)
}

// When a person changes what an agreement covers, labor that loses its cover waits for billing by hand, and one activity says
// so. Labor in older periods keeps its cover. Taking the change back covers the labor again.
func TestChangedAgreements(t *testing.T) {
	onsite := "Onsite"
	for _, c := range []struct {
		name         string
		change, back map[string]any
	}{
		{"fewer hours", map[string]any{"included_minutes": 30}, map[string]any{"unlimited": true}},
		{"other work types", map[string]any{"covered_work_type_ids": onsite}, map[string]any{"covered_work_type_ids": []int64{}}},
		{"no labor any longer", map[string]any{"covers_time": false}, map[string]any{"covers_time": true}},
		{"a draft again", map[string]any{"status": "draft"}, map[string]any{"status": "active"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newMoneyFixture(t, "Changed "+c.name)
			db := f.m.a.DB
			if c.change["covered_work_type_ids"] == onsite {
				var id int64
				f.must(db.QueryRow(f.ctx, `select id from work_types where name = $1`, onsite).Scan(&id))
				c.change["covered_work_type_ids"] = []int64{id}
			}
			id := f.agreementRow(db, "active", dayFromToday(-400), nil)
			old, recent := f.labor(db, dayFromToday(-150), 60, id), f.labor(db, dayFromToday(-1), 60, id)
			f.saveAgreement(id, map[string]any{"notes": "Nothing about labor"})
			f.wantCovered(db, c.name+", before", recent, id, false)
			f.saveAgreement(id, c.change)
			for range 2 {
				f.wantCovered(db, c.name+", recent labor", recent, 0, true)
				f.wantCovered(db, c.name+", older labor", old, id, false)
				if n := f.automatic(); n != 0 { // it works out the coverage again
					t.Errorf("%s: automatic billing takes %d minutes", c.name, n)
				}
				f.must(refreshCoverage(f.ctx, db, f.clientID))
			}
			told := f.activities(db, "billing.labor_released")
			if len(told) != 1 || !strings.Contains(told[0], "was changed") || !strings.Contains(told[0], "1 h 0 min") {
				t.Errorf("%s: activities %q, want one with 1 hour", c.name, told)
			}
			f.saveAgreement(id, c.back)
			f.wantCovered(db, c.name+", changed back", recent, id, false)
			if told := f.activities(db, "billing.labor_released"); len(told) != 1 {
				t.Errorf("%s: changing it back adds an activity: %q", c.name, told)
			}
		})
	}
}

// A longer billing period has more labor for the same hours, and a later start does not concern the labor before it.
func TestChangedPeriods(t *testing.T) {
	f := newMoneyFixture(t, "Changed period")
	db := f.m.a.DB
	id := f.agreementRow(db, "active", dayFromToday(-500), nil)
	f.set(db, id, `included_minutes = 60`)
	first, middle, second := f.labor(db, dayFromToday(-110), 60, id), f.labor(db, dayFromToday(-70), 60, id), f.labor(db, dayFromToday(-1), 60, id)
	f.saveAgreement(id, map[string]any{"frequency": "annual"})
	f.wantCovered(db, "annual, the first labor", first, id, false)
	f.wantCovered(db, "annual, labor beyond the hours", middle, 0, true)
	f.wantCovered(db, "annual, later labor beyond the hours", second, 0, true)
	if n := f.automatic(); n != 0 {
		t.Errorf("annual: automatic billing takes %d minutes", n)
	}
	f.saveAgreement(id, map[string]any{"frequency": "monthly"})
	f.wantCovered(db, "monthly again, labor of 70 days ago", middle, id, false)
	f.wantCovered(db, "monthly again, recent labor", second, id, false)

	// A start that moves to a later day (a renewal) leaves the labor before it alone.
	f.saveAgreement(id, map[string]any{"starts_on": dayFromToday(-10).Format("2006-01-02")})
	f.must(refreshCoverage(f.ctx, db, f.clientID))
	f.wantCovered(db, "a later start, labor before it", first, id, false)
	f.wantCovered(db, "a later start, labor after it", second, id, false)
	if n := f.automatic(); n != 0 {
		t.Errorf("a later start: automatic billing takes %d minutes", n)
	}
}

// Deleting an agreement leaves its labor for billing by hand, unless another agreement without a limit includes it.
func TestDeletedAgreement(t *testing.T) {
	for _, other := range []bool{false, true} {
		t.Run(fmt.Sprintf("another agreement %v", other), func(t *testing.T) {
			f := newMoneyFixture(t, "Deleted")
			db := f.m.a.DB
			id := f.agreementRow(db, "active", dayFromToday(-400), nil)
			entries := []int64{f.labor(db, dayFromToday(-150), 60, id), f.labor(db, dayFromToday(-1), 60, id)}
			var takes int64
			if other {
				takes = f.agreementRow(db, "active", dayFromToday(-300), nil)
			}
			if c, msg := f.call(f.m.deleteAgreement, id, nil); c >= 300 {
				t.Fatalf("deleting: %d %s", c, msg)
			}
			for _, e := range entries {
				if a, h := f.coveredBy(db, e); a != takes || (!other && !h) {
					t.Errorf("other agreement %v: covered by %d, by hand %v; want %d", other, a, h, takes)
				}
			}
			if n := f.automatic(); n != 0 {
				t.Errorf("other agreement %v: automatic billing takes %d minutes", other, n)
			}
			if told := f.activities(db, "billing.labor_released"); len(told) != map[bool]int{false: 1, true: 0}[other] {
				t.Errorf("other agreement %v: activities %q", other, told)
			}
		})
	}
}

// Labor that comes to a client with its ticket is not covered by an agreement of the client it was for.
func TestLaborOfAMovedTicket(t *testing.T) {
	f := newMoneyFixture(t, "Moved ticket")
	tx, err := f.m.a.DB.Begin(f.ctx)
	f.must(err)
	defer tx.Rollback(f.ctx) //nolint:errcheck // the test leaves nothing behind
	id := f.agreementRow(tx, "active", dayFromToday(-400), nil)
	var other, ticket int64
	f.must(tx.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "Moved to "+f.stamp).Scan(&other))
	f.must(tx.QueryRow(f.ctx, `insert into tickets (client_id, subject, billable) values ($1, 'Printer', true) returning id`, f.clientID).Scan(&ticket))
	entry := f.labor(tx, dayFromToday(-150), 60, id)
	_, err = tx.Exec(f.ctx, `update time_entries set ticket_id = $2, client_id = null where id = $1`, entry, ticket)
	f.must(err)
	f.must(applyCoverage(f.ctx, tx, f.clientID))
	f.wantCovered(tx, "before the move", entry, id, false)
	_, err = tx.Exec(f.ctx, `update tickets set client_id = $2 where id = $1`, ticket, other)
	f.must(err)
	f.must(applyCoverage(f.ctx, tx, other))
	f.wantCovered(tx, "after the move", entry, 0, false)
}

// A past end date on an agreement that stays active releases labor after it, as ending it does.
func TestPastEndOfAnActiveAgreement(t *testing.T) {
	f := newMoneyFixture(t, "Past end")
	db := f.m.a.DB
	id := f.agreementRow(db, "active", dayFromToday(-400), nil)
	kept := f.labor(db, dayFromToday(-130), 60, id)
	after := []int64{f.labor(db, dayFromToday(-100), 60, id), f.labor(db, dayFromToday(-1), 60, id)}
	f.saveAgreement(id, map[string]any{"ends_on": dayFromToday(-120).Format("2006-01-02")})
	f.wantCovered(db, "labor before the end", kept, id, false)
	for _, e := range after {
		f.wantCovered(db, "labor after the end", e, 0, true)
	}
	if n := f.automatic(); n != 0 {
		t.Errorf("automatic billing takes %d minutes", n)
	}
	if told := f.activities(db, "billing.labor_released"); len(told) != 1 || !strings.Contains(told[0], "2 h 0 min") {
		t.Errorf("activities %q, want one with 2 hours", told)
	}
	// A new agreement with included hours does not use them for labor that waits.
	if c, msg := f.call(f.m.saveAgreement, 0, map[string]any{"client_id": f.clientID, "name": "New", "starts_on": dayFromToday(-20).Format("2006-01-02"),
		"covers_time": true, "included_minutes": 60}); c >= 300 {
		t.Fatalf("creating an agreement: %d %s", c, msg)
	}
	f.wantCovered(db, "labor that waits, with a new agreement", after[1], 0, true)
	f.saveAgreement(id, map[string]any{"clear_ends_on": true})
	for _, e := range after {
		f.wantCovered(db, "labor after the end was removed", e, id, false)
	}
}

// Releasing labor and billing the same client at the same moment take turns.
func TestReleaseWhileBilling(t *testing.T) {
	f := newMoneyFixture(t, "Release and bill")
	db := f.m.a.DB
	s, err := f.m.settings(f.ctx)
	f.must(err)
	end := dayFromToday(-60)
	id := f.agreementRow(db, "ended", dayFromToday(-400), &end)
	f.labor(db, dayFromToday(-1), 60, id)
	f.set(db, id, `release_labor = true, next_bill_on = current_date`)
	cover, err := db.Begin(f.ctx)
	f.must(err)
	defer cover.Rollback(f.ctx) //nolint:errcheck // after the commit
	f.must(lockCoverage(f.ctx, cover, f.clientID))
	// The sweep locks the client and waits for the coverage run, which then adds an activity for the client.
	swept := make(chan error, 1)
	go func() {
		swept <- pgx.BeginFunc(f.ctx, db, func(tx pgx.Tx) error {
			_, err := f.m.sweep(f.ctx, tx, s, f.clientID, sweepOpts{Time: true}, 0)
			return err
		})
	}()
	time.Sleep(500 * time.Millisecond)
	if err := applyCoverage(f.ctx, cover, f.clientID); err != nil {
		t.Errorf("coverage run: %v", err)
		_ = cover.Rollback(f.ctx)
	} else {
		f.must(cover.Commit(f.ctx))
	}
	if err := <-swept; err != nil {
		t.Errorf("sweep: %v", err)
	}
	if told := f.activities(db, "billing.labor_released"); len(told) != 1 {
		t.Errorf("activities %q, want one", told)
	}
}

// An agreement that is ended without a date ends on the last day that is invoiced, so labor in days the client has paid for
// is not billed.
func TestEndingInAnInvoicedPeriod(t *testing.T) {
	f := newMoneyFixture(t, "Invoiced period")
	db := f.m.a.DB
	date := func(d time.Time) string { return d.Format("2006-01-02") }
	s, err := f.m.settings(f.ctx)
	f.must(err)
	starts := dayFromToday(-10)
	id := f.agreementRow(db, "active", starts, nil)
	_, err = db.Exec(f.ctx, `insert into agreement_items (agreement_id, kind, description, quantity, unit_price) values ($1, 'fixed', 'Fee', 1, 100)`, id)
	f.must(err)
	f.must(pgx.BeginFunc(f.ctx, db, func(tx pgx.Tx) error {
		_, _, err := f.m.billAgreement(f.ctx, tx, s, id, f.user.ID, false)
		return err
	}))
	invoiced := advanceOn(starts, "monthly", starts.Day()).AddDate(0, 0, -1)
	through := func() string {
		t.Helper()
		row, err := f.m.a.QueryMap(f.ctx, `select x.invoiced_through::text as day from (`+agreementSelect+`) x where x.id = $1`, id)
		f.must(err)
		return fmt.Sprint(row["day"])
	}
	if d := through(); d != date(invoiced) {
		t.Errorf("invoiced through %s, want %s", d, date(invoiced))
	}
	f.saveAgreement(id, map[string]any{"status": "ended"})
	if d := f.endsOn(db, id); d != date(invoiced) {
		t.Errorf("ends on %s, want the last invoiced day %s", d, date(invoiced))
	}
	entry := f.labor(db, kdb.Today(), 60, 0)
	if n := f.automatic(); n != 0 {
		t.Errorf("automatic billing takes %d minutes in the invoiced period", n)
	}
	// Active again: it goes on after the invoiced days.
	f.saveAgreement(id, map[string]any{"status": "active"})
	if d := f.endsOn(db, id); d != "none" {
		t.Errorf("active again, but ends on %s", d)
	}
	// It was to end later: it ends on the last invoiced day.
	f.saveAgreement(id, map[string]any{"ends_on": date(dayFromToday(300))})
	f.saveAgreement(id, map[string]any{"status": "ended"})
	if d := f.endsOn(db, id); d != date(invoiced) {
		t.Errorf("with a later end date: ends on %s, want %s", d, date(invoiced))
	}
	// Today can be chosen. Moving the date back covers what was worked since.
	f.saveAgreement(id, map[string]any{"status": "ended", "ends_on": date(dayFromToday(-1))})
	if d := f.endsOn(db, id); d != date(dayFromToday(-1)) {
		t.Errorf("ends on %s, want the chosen day", d)
	}
	f.wantCovered(db, "labor after the chosen day", entry, 0, true)
	f.saveAgreement(id, map[string]any{"ends_on": date(invoiced)})
	f.wantCovered(db, "labor through the invoiced day", entry, id, false)
	// The next invoice was moved to a day that is already invoiced, to invoice it again: only the days before it count.
	f.set(db, id, `status = 'active', ends_on = null, next_bill_on = current_date - 5`)
	if d := through(); d != date(dayFromToday(-6)) {
		t.Errorf("invoiced through %s, want %s", d, date(dayFromToday(-6)))
	}
	f.saveAgreement(id, map[string]any{"status": "ended"})
	if d := f.endsOn(db, id); d != date(kdb.Today()) {
		t.Errorf("ends on %s, want today", d)
	}
}

// Migration 0322 looks once for labor in past periods that lost its cover, covers it again when that is certain, and leaves
// the rest for billing by hand. It also notes the last invoiced day of each agreement, and releases labor after a past end.
func TestPastLaborMigration(t *testing.T) {
	f := newMoneyFixture(t, "Past labor")
	inZone(t, "America/Chicago")
	sql, err := os.ReadFile("internal/db/migrations/0322_agreement_end_dates.sql") // testApp runs from server/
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
	exec(`alter table agreements drop column release_labor, drop column check_past, drop column billed_through`)
	exec(`alter table time_entries drop column bill_by_hand`)
	exec(`insert into settings (key, value) values ('company', '{"timezone": "America/Chicago"}') on conflict (key) do update set value = excluded.value`)

	const never = 9999
	const covered, waits, automatic = "covered", "waits", "automatic"
	type labor struct {
		day     int
		entered int // the day it was entered or changed last
		want    string
	}
	rows := []struct {
		name     string
		saved    int  // the day the monthly agreement was saved last, by its audit log
		included *int // its included minutes
		other    string
		invoiced int // the day of labor that is on an invoice
		labor    []labor
		says     []string // in the activity; none for no activity
	}{
		{name: "not changed since", saved: -300, other: "annual", invoiced: -145,
			labor: []labor{{-150, -150, covered}, {-1, -1, covered}}, says: []string{"1 h 0 min of it counts as covered again."}},
		{name: "no record of a change", saved: never, other: "annual", invoiced: never,
			labor: []labor{{-150, -150, waits}, {-1, -1, covered}}, says: []string{"1 h 0 min of it waits"}},
		{name: "changed since", saved: -5, other: "annual", invoiced: never,
			labor: []labor{{-150, -150, waits}, {-140, -140, waits}, {-1, -1, covered}}, says: []string{"2 h 0 min of it waits"}},
		{name: "changed between two of them", saved: -150, other: "annual", invoiced: never,
			labor: []labor{{-300, -300, waits}, {-100, -100, covered}}, says: []string{"1 h 0 min of it counts", "1 h 0 min of it waits"}},
		{name: "entered later", saved: -300, other: "annual", invoiced: never,
			labor: []labor{{-150, -3, waits}}, says: []string{"1 h 0 min of it waits"}},
		{name: "beyond the included hours", saved: -300, included: new(60), other: "annual", invoiced: never,
			labor: []labor{{-150, -150, covered}, {-150, -150, automatic}}, says: []string{"1 h 0 min of it counts"}},
		{name: "included hours and invoiced labor", saved: -300, included: new(60), other: "annual", invoiced: -150,
			labor: []labor{{-150, -150, waits}}, says: []string{"1 h 0 min of it waits"}},
		{name: "an earlier agreement was deleted", saved: -300, other: "deleted", invoiced: never,
			labor: []labor{{-150, -150, covered}}, says: []string{"1 h 0 min of it counts"}},
		{name: "one agreement", saved: -300, invoiced: never,
			labor: []labor{{-150, -150, automatic}, {-1, -1, covered}}},
	}
	first := f.clientID
	defer func() { f.clientID = first }()
	clients, ids, entries := make([]int64, len(rows)), make([]int64, len(rows)), make([][]int64, len(rows))
	noon := func(n int) time.Time { return kdb.Midnight(dayFromToday(n)).Add(12 * time.Hour) }
	for i, r := range rows {
		f.must(tx.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "Past "+r.name+" "+f.stamp).Scan(&clients[i]))
		f.clientID = clients[i]
		ids[i] = f.agreementRow(tx, "active", dayFromToday(-400), nil)
		f.set(tx, ids[i], `included_minutes = $2`, r.included)
		switch r.other {
		case "annual":
			f.set(tx, f.agreementRow(tx, "active", dayFromToday(-390), nil), `frequency = 'annual', included_minutes = 0`)
		case "deleted":
			exec(`insert into audit_log (ts, client_id, action, entity_type, entity_id) values ($2, $1, 'delete', 'agreement', '1')`, f.clientID, noon(-20))
		}
		if r.saved != never {
			exec(`insert into audit_log (ts, client_id, action, entity_type, entity_id) values ($3, $1, 'update', 'agreement', $2::bigint::text), ($3::timestamptz - interval '9 days', $1, 'update', 'agreement', $2::bigint::text)`,
				f.clientID, ids[i], noon(r.saved))
		}
		for _, l := range r.labor {
			e := f.labor(tx, dayFromToday(l.day), 60, 0)
			exec(`update time_entries set created_at = $2, updated_at = $2 where id = $1`, e, noon(l.entered))
			entries[i] = append(entries[i], e)
		}
		if r.invoiced != never {
			var inv int64
			f.must(tx.QueryRow(f.ctx, `insert into invoices (client_id, status, public_key) values ($1, 'sent', $2) returning id`, f.clientID, fmt.Sprintf("past-%d-%s", i, f.stamp)).Scan(&inv))
			exec(`update time_entries set invoice_id = $2 where id = $1`, f.labor(tx, dayFromToday(r.invoiced), 60, 0), inv)
		}
	}

	// Active agreements with an invoice, and one with a past end and labor after it.
	f.clientID = first
	type billed struct {
		frequency        string
		last, next, want time.Time
	}
	month := func(d time.Time, n int) time.Time { return d.AddDate(0, n, 0) }
	base := time.Date(kdb.Today().Year(), kdb.Today().Month(), 5, 0, 0, 0, 0, time.UTC)
	bills := []billed{
		{"monthly", base, month(base, 1), month(base, 1).AddDate(0, 0, -1)},
		{"annual", base, month(base, 12), month(base, 12).AddDate(0, 0, -1)},
		{"quarterly", base, month(base, 3), month(base, 3).AddDate(0, 0, -1)},
		{"monthly", base, month(base, 6), month(base, 1).AddDate(0, 0, -1)},  // the next invoice was moved to a later day
		{"monthly", base, month(base, -2), month(base, 1).AddDate(0, 0, -1)}, // to an earlier one
		{"monthly", time.Time{}, month(base, 1), time.Time{}},                // never invoiced
		{"monthly", base, base.AddDate(0, 0, 10), base.AddDate(0, 0, 9)},     // into the invoiced period
	}
	var billIDs []int64
	for _, b := range bills {
		id := f.agreementRow(tx, "active", month(base, -24), nil)
		var last *time.Time
		if !b.last.IsZero() {
			last = &b.last
		}
		f.set(tx, id, `frequency = $2, last_billed_on = $3::date, next_bill_on = $4::date, covers_time = false`, b.frequency, last, b.next)
		billIDs = append(billIDs, id)
	}
	var pastClient int64
	f.must(tx.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "Past end "+f.stamp).Scan(&pastClient))
	f.clientID = pastClient
	end := dayFromToday(-100)
	past := f.agreementRow(tx, "active", dayFromToday(-400), &end)
	before, after := f.labor(tx, dayFromToday(-100), 60, past), f.labor(tx, dayFromToday(-90), 60, past)

	exec(`set local time zone 'UTC'`)
	exec(string(sql))
	exec(`set local time zone 'America/Chicago'`)

	for i, b := range bills {
		var got *time.Time
		f.must(tx.QueryRow(f.ctx, `select billed_through from agreements where id = $1`, billIDs[i]).Scan(&got))
		if (got == nil) != b.want.IsZero() || (got != nil && !got.Equal(b.want)) {
			t.Errorf("%s, invoiced %s, next %s: invoiced through %v, want %s", b.frequency, b.last, b.next, got, b.want)
		}
	}
	for run := 1; run <= 2; run++ {
		for i, r := range rows {
			f.clientID = clients[i]
			f.must(applyCoverage(f.ctx, tx, f.clientID))
			auto := 0
			for k, l := range r.labor {
				id := ids[i]
				if l.want != covered {
					id = 0
				}
				if l.want == automatic {
					auto += 60
				}
				f.wantCovered(tx, fmt.Sprintf("run %d, %s, day %d", run, r.name, l.day), entries[i][k], id, l.want == waits)
			}
			if n := f.sweepMinutes(tx, sweepOpts{Automatic: true}); n != auto {
				t.Errorf("run %d, %s: automatic billing takes %d minutes, want %d", run, r.name, n, auto)
			}
			told := f.activities(tx, "billing.coverage_checked")
			if len(told) != min(1, len(r.says)) || slices.ContainsFunc(r.says, func(s string) bool { return !strings.Contains(told[0], s) }) {
				t.Errorf("run %d, %s: activities %q, want one with %q", run, r.name, told, r.says)
			}
		}
	}
	f.clientID = pastClient
	f.must(applyCoverage(f.ctx, tx, f.clientID))
	f.wantCovered(tx, "active with a past end, labor on its last day", before, past, false)
	f.wantCovered(tx, "active with a past end, labor after it", after, 0, true)
	if told := f.activities(tx, "billing.labor_released"); len(told) != 1 {
		t.Errorf("active with a past end: activities %q, want one", told)
	}
}

// Labor of a monthly agreement that an earlier version gave to a later agreement goes back once, so that the included hours of
// the later one are free for its own labor. When it is not certain whose labor it is, it waits for billing by hand, and
// automatic billing takes nothing. It stays where it is when it takes no hours from other labor.
func TestIncludedHoursAreGivenBack(t *testing.T) {
	const long, lately = -300, -5 // when the monthly agreement was saved last
	const first, second, waits, open = "first", "second", "waits", "open"
	type labor struct {
		what    string
		day     int  // in the period of the case
		covered bool // by the second agreement, before the check
		want    string
	}
	for _, c := range []struct {
		name          string
		saved         int
		limit         *int   // included minutes of the monthly agreement
		types         string // its work type; "" for all
		frequency     string // of the second agreement
		hours         *int   // its included minutes
		secondType    string // its work type; "" for all
		old           bool   // the labor is in a period that the second agreement does not decide about any longer
		late          int    // so many entries, from the first on, were entered lately
		changed       bool   // a person changes the monthly agreement while the check runs
		labor         []labor
		says, notSaid []string
	}{
		{name: "certain", saved: long, types: "Remote support", frequency: "annual", hours: new(120),
			labor: []labor{{"Remote support", 1, true, first}, {"Remote support", 2, true, first}, {"Onsite", 3, false, second}},
			says:  []string{"2 h 0 min of it moved back"}, notSaid: []string{"waits"}},
		{name: "not certain", saved: lately, types: "Remote support", frequency: "annual", hours: new(120),
			labor: []labor{{"Remote support", 1, true, waits}, {"Remote support", 2, true, waits}, {"Onsite", 3, false, second}},
			says:  []string{"2 h 0 min of it waits"}, notSaid: []string{"covered again", "moved"}},
		{name: "not certain, no limit", saved: lately, types: "Remote support", frequency: "annual",
			labor: []labor{{"Remote support", 1, true, second}, {"Onsite", 3, true, second}}},
		{name: "certain, in an old period", saved: long, types: "Remote support", frequency: "quarterly", hours: new(120), old: true,
			labor: []labor{{"Remote support", 1, true, first}, {"Remote support", 2, true, first}, {"Onsite", 3, false, second}},
			says:  []string{"1 h 0 min of it counts as covered again", "2 h 0 min of it moved back"}},
		{name: "not certain, in an old period", saved: lately, types: "Remote support", frequency: "quarterly", hours: new(120), old: true,
			labor: []labor{{"Remote support", 1, true, waits}, {"Remote support", 2, true, waits}, {"Onsite", 3, false, second}},
			says:  []string{"1 h 0 min of it counts as covered again", "2 h 0 min of it waits"}},
		{name: "not certain, in an old period without other labor", saved: lately, types: "Remote support", frequency: "quarterly", hours: new(120), old: true,
			labor: []labor{{"Remote support", 1, true, second}, {"Remote support", 2, true, second}}},
		{name: "hours of the monthly agreement", saved: lately, limit: new(60), frequency: "annual", secondType: "Onsite",
			labor: []labor{{"Onsite", 1, true, second}, {"Remote support", 2, false, waits}},
			says:  []string{"1 h 0 min of it waits"}},
		{name: "no more waits than the monthly agreement includes", saved: lately, limit: new(60), frequency: "annual", hours: new(2400),
			labor: []labor{{"Remote support", 1, true, waits}, {"Remote support", 2, true, second}, {"Remote support", 3, true, second}},
			says:  []string{"1 h 0 min of it waits"}},
		{name: "beyond the hours of the monthly agreement", saved: long, limit: new(60), types: "Remote support", frequency: "annual", hours: new(60),
			labor: []labor{{"Remote support", 1, true, first}, {"Remote support", 2, false, second}, {"Onsite", 3, false, open}},
			says:  []string{"1 h 0 min of it moved back"}},
		{name: "entered late", saved: long, limit: new(60), types: "Remote support", frequency: "annual", secondType: "Onsite", late: 2,
			labor: []labor{{"Remote support", 1, false, waits}, {"Remote support", 2, false, open}, {"Remote support", 3, false, first}, {"Remote support", 4, false, open}},
			says:  []string{"1 h 0 min of it counts as covered again", "1 h 0 min of it waits"}},
		{name: "changed now", saved: long, limit: new(60), types: "Remote support", frequency: "annual", secondType: "Onsite", changed: true,
			labor: []labor{{"Remote support", 1, false, waits}, {"Remote support", 2, false, open}},
			says:  []string{"1 h 0 min of it waits"}, notSaid: []string{"covered again"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newMoneyFixture(t, "Given back")
			db := f.m.a.DB
			types := func(name string) []int64 {
				ids := []int64{}
				if name != "" {
					f.must(db.QueryRow(f.ctx, `select array_agg(id) from work_types where name = $1`, name).Scan(&ids))
				}
				return ids
			}
			monthly := f.agreementRow(db, "active", dayFromToday(-400), nil)
			f.set(db, monthly, `included_minutes = $2, covered_work_type_ids = $3, check_past = true`, c.limit, types(c.types))
			other := f.agreementRow(db, "active", dayFromToday(-390), nil)
			f.set(db, other, `frequency = $2, included_minutes = $3, covered_work_type_ids = $4, check_past = true`, c.frequency, c.hours, types(c.secondType))
			noon := func(day time.Time) time.Time { return kdb.Midnight(day).Add(12 * time.Hour) }
			for id, saved := range map[int64]int{monthly: c.saved, other: long} {
				_, err := db.Exec(f.ctx, `insert into audit_log (ts, client_id, action, entity_type, entity_id) values ($1, $2, 'update', 'agreement', $3::bigint::text)`,
					noon(dayFromToday(saved)), f.clientID, id)
				f.must(err)
			}
			// The labor is in one period of each agreement: a past one of the monthly agreement.
			of := monthly
			if c.old {
				of = other
			}
			a, err := loadAgreement(f.ctx, db, of)
			f.must(err)
			start, _ := a.periodOf(dayFromToday(-200))
			var entries []int64
			for i, l := range c.labor {
				by := int64(0)
				if l.covered {
					by = other
				}
				day := start.AddDate(0, 0, l.day)
				e := f.labor(db, day, 60, by)
				entered := noon(day)
				if i < c.late {
					entered = noon(dayFromToday(lately))
				}
				_, err := db.Exec(f.ctx, `update time_entries set work_type_id = $2, created_at = $3, updated_at = $3 where id = $1`, e, types(l.what)[0], entered)
				f.must(err)
				entries = append(entries, e)
			}
			for run := 1; run <= 2; run++ {
				if c.changed && run == 1 {
					now, err := loadAgreement(f.ctx, db, monthly)
					f.must(err)
					f.must(pgx.BeginFunc(f.ctx, db, func(tx pgx.Tx) error {
						return decideCoverage(f.ctx, tx, f.clientID, &coverChange{agreement: now})
					}))
				} else {
					f.must(refreshCoverage(f.ctx, db, f.clientID))
				}
				auto := 0
				for i, l := range c.labor {
					if l.want == open {
						auto += 60
					}
					f.wantCovered(db, fmt.Sprintf("run %d, %s of day %d", run, l.what, l.day), entries[i], map[string]int64{first: monthly, second: other}[l.want], l.want == waits)
				}
				if n := f.automatic(); n != auto {
					t.Errorf("run %d: automatic billing takes %d minutes, want %d", run, n, auto)
				}
				told := f.activities(db, "billing.coverage_checked")
				if len(told) != min(1, len(c.says)) {
					t.Fatalf("run %d: activities %q, want one with %q", run, told, c.says)
				}
				for _, s := range c.says {
					if !strings.Contains(told[0], s) {
						t.Errorf("run %d: the activity %q does not say %q", run, told[0], s)
					}
				}
				for _, s := range c.notSaid {
					if strings.Contains(told[0], s) {
						t.Errorf("run %d: the activity %q says %q", run, told[0], s)
					}
				}
			}
		})
	}
}
