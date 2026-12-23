//go:build integration

package billing

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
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

// save sends an agreement's form.
func (f *moneyFixture) saveAgreement(id int64, body map[string]any) {
	f.t.Helper()
	if c, msg := f.call(f.m.saveAgreement, id, body); c != http.StatusOK {
		f.t.Fatalf("saving %v: %d %s", body, c, msg)
	}
}

// activities returns the client's activity messages of a kind, oldest first.
func (f *moneyFixture) activities(db dbtx, kind string) []string {
	f.t.Helper()
	var out []string
	f.must(db.QueryRow(f.ctx, `select coalesce(array_agg(message order by id), '{}') from activities where client_id = $1 and kind = $2`, f.clientID, kind).Scan(&out))
	return out
}

// sweepMinutes is how much labor an invoice made now would have. It leaves nothing behind.
func (f *moneyFixture) sweepMinutes(db pgx.Tx, o sweepOpts) (n int) {
	f.t.Helper()
	s, err := f.m.settings(f.ctx)
	f.must(err)
	sp, err := db.Begin(f.ctx)
	f.must(err)
	defer sp.Rollback(f.ctx) //nolint:errcheck // only looks
	o.Time = true
	res, err := f.m.sweep(f.ctx, sp, s, f.clientID, o, 0)
	f.must(err)
	f.must(sp.QueryRow(f.ctx, `select coalesce(sum(minutes), 0) from time_entries where invoice_id = $1`, res.InvoiceID).Scan(&n))
	return n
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
	save := f.saveAgreement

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

	// An end date that was given with it counts, also a later one. The list says that it still covers labor.
	covering := func() (found bool, count int64) {
		t.Helper()
		r := httptest.NewRequest("GET", fmt.Sprintf("/?still_covering=1&client_id=%d", f.clientID), nil)
		w := httptest.NewRecorder()
		f.must(f.m.listAgreements(w, r.WithContext(auth.WithUser(f.ctx, f.user))))
		var l struct {
			Items []struct{ ID int64 }
			Count int64 `json:"still_covering_count"`
		}
		f.must(json.Unmarshal(w.Body.Bytes(), &l))
		return len(l.Items) == 1 && l.Items[0].ID == id, l.Count
	}
	save(id, map[string]any{"status": "ended", "ends_on": date(5)})
	if d := f.endsOn(db, id); d != date(5) {
		t.Errorf("ends on %s, want the given %s", d, date(5))
	}
	if a, _ := f.coveredBy(db, after); a != id {
		t.Error("labor before a later end is not covered")
	}
	if found, n := covering(); !found || n != 1 {
		t.Errorf("an ended agreement that still covers labor is listed: %v, count %d", found, n)
	}
	// Its last period was billed: it ends on schedule.
	_, err = db.Exec(f.ctx, `update agreements set next_bill_on = $2::date where id = $1`, id, day(6))
	f.must(err)
	if found, n := covering(); found || n != 0 {
		t.Errorf("an agreement that ends on schedule is listed: %v, count %d", found, n)
	}

	// Ended early, before the end date it has: it ends today. One that has come stays.
	for have, want := range map[int]int{300: 0, -3: -3} {
		_, err = db.Exec(f.ctx, `update agreements set status = 'active', ends_on = $2::date where id = $1`, id, day(have))
		f.must(err)
		save(id, map[string]any{"status": "ended"})
		if d := f.endsOn(db, id); d != date(want) {
			t.Errorf("ended with an end date of %s: ends on %s, want %s", date(have), d, date(want))
		}
	}
}

// An agreement that never ran covers nothing when it is ended, whatever dates it has, and also after later edits.
func TestEndingWhatNeverRan(t *testing.T) {
	f := newMoneyFixture(t, "Never ran")
	db := f.m.a.DB
	day := func(n int) time.Time { return kdb.Today().AddDate(0, 0, n) }
	date := func(n int) string { return day(n).Format("2006-01-02") }
	entry := f.labor(db, day(-1), 60, 0)
	check := func(what string, id int64) {
		t.Helper()
		if d := f.endsOn(db, id); d != "none" {
			t.Errorf("%s: ends on %s, want no end date", what, d)
		}
		f.must(refreshCoverage(f.ctx, db, f.clientID))
		if a, _ := f.coveredBy(db, entry); a != 0 {
			t.Errorf("%s: it covers labor", what)
		}
	}
	later := day(300)
	for what, ends := range map[string]*time.Time{"a draft": nil, "a draft with an end date": &later} {
		id := f.agreementRow(db, "draft", day(-40), ends)
		body := map[string]any{"status": "ended", "clear_ends_on": true}
		if ends != nil {
			body = map[string]any{"status": "ended", "ends_on": date(300)} // a page that sends all it has
		}
		f.saveAgreement(id, body)
		check(what, id)
		f.saveAgreement(id, map[string]any{"status": "ended", "notes": "Declined", "clear_ends_on": true})
		check(what+", edited", id)
	}
	id := f.agreementRow(db, "active", day(10), &later)
	f.saveAgreement(id, map[string]any{"status": "ended"})
	check("ended before its start", id)
	// Its start passes, and somebody edits it.
	_, err := db.Exec(f.ctx, `update agreements set starts_on = $2::date, next_bill_on = $2::date where id = $1`, id, day(-10))
	f.must(err)
	check("its start has passed", id)
	f.saveAgreement(id, map[string]any{"status": "ended", "notes": "Typo", "clear_ends_on": true})
	check("ended before its start, edited after it", id)
}

// Moving the end of an agreement to an earlier day releases labor of every period since then, for billing by hand, and
// moving it to a later day, or making the agreement active again, covers that labor again within the included hours.
func TestMovingTheEnd(t *testing.T) {
	f := newMoneyFixture(t, "Moving")
	db := f.m.a.DB
	day := func(n int) time.Time { return kdb.Today().AddDate(0, 0, n) }
	date := func(n int) string { return day(n).Format("2006-01-02") }
	id := f.agreementRow(db, "active", day(-400), nil)
	days := []int{-130, -100, -70, -1}
	var entries []int64
	for _, d := range days {
		entries = append(entries, f.labor(db, day(d), 60, id))
	}
	check := func(what string, covered ...int) {
		t.Helper()
		for i, d := range days {
			a, h := f.coveredBy(db, entries[i])
			if want := slices.Contains(covered, d); (a == id) != want || h == want {
				t.Errorf("%s: labor of %s is covered by %d, by hand %v; want covered %v", what, date(d), a, h, want)
			}
		}
	}
	f.saveAgreement(id, map[string]any{"status": "ended", "ends_on": date(-120)})
	check("ended 120 days back", -130)
	told := f.activities(db, "billing.labor_released")
	if len(told) != 1 || !strings.Contains(told[0], "3 h 0 min") || !strings.Contains(told[0], day(-120).Format("January 2, 2006")) {
		t.Errorf("activities: %q, want one with the date and 3 hours", told)
	}
	f.must(pgx.BeginFunc(f.ctx, db, func(tx pgx.Tx) error {
		if n := f.sweepMinutes(tx, sweepOpts{Automatic: true}); n != 0 {
			t.Errorf("automatic billing takes %d minutes of released labor", n)
		}
		if n := f.sweepMinutes(tx, sweepOpts{}); n != 180 {
			t.Errorf("billing by hand takes %d minutes, want 180", n)
		}
		return nil
	}))
	f.saveAgreement(id, map[string]any{"ends_on": date(-80)})
	check("moved to 80 days back", -130, -100)
	f.saveAgreement(id, map[string]any{"status": "active"})
	check("active again", days...)
	f.saveAgreement(id, map[string]any{"status": "ended", "ends_on": date(-120), "included_minutes": 45})
	check("ended again", -130)
	f.saveAgreement(id, map[string]any{"ends_on": date(-60)})
	check("moved to a later day with fewer included hours", -130)
}

// Labor that waited for a person and gets no included hours, because other labor was worked before it, goes on waiting.
func TestCoveredAgainWithoutHoursLeft(t *testing.T) {
	f := newMoneyFixture(t, "No hours left")
	db := f.m.a.DB
	day := func(n int) time.Time { return kdb.Today().AddDate(0, 0, n) }
	id := f.agreementRow(db, "active", day(-10), nil)
	_, err := db.Exec(f.ctx, `update agreements set included_minutes = 60 where id = $1`, id)
	f.must(err)
	waiting := f.labor(db, day(-2), 60, id)
	f.saveAgreement(id, map[string]any{"status": "ended", "ends_on": day(-5).Format("2006-01-02")})
	logged := f.labor(db, day(-3), 60, 0) // entered after that, for an earlier day
	f.saveAgreement(id, map[string]any{"status": "active"})
	if a, _ := f.coveredBy(db, logged); a != id {
		t.Errorf("the earlier labor is covered by %d, want the agreement", a)
	}
	if a, h := f.coveredBy(db, waiting); a != 0 || !h {
		t.Errorf("the labor that waited is covered by %d, by hand %v; want none, by hand", a, h)
	}
}

// Labor that is released waits for a person also when another agreement runs. It takes no included hours of that
// agreement, whose own labor would lose its cover and be billed by itself.
func TestReleasedLaborAndRunningAgreements(t *testing.T) {
	f := newMoneyFixture(t, "Running")
	tx, err := f.m.a.DB.Begin(f.ctx)
	f.must(err)
	defer tx.Rollback(f.ctx) //nolint:errcheck // the test leaves nothing behind
	day := func(n int) time.Time { return kdb.Today().AddDate(0, 0, n) }
	end := day(-12)
	ended := f.agreementRow(tx, "ended", day(-400), &end)
	running := f.agreementRow(tx, "active", day(-10), nil)
	_, err = tx.Exec(f.ctx, `update agreements set included_minutes = 120, release_labor = id = $2 where id = any($1)`, []int64{ended, running}, ended)
	f.must(err)
	mine, theirs := f.labor(tx, day(-9), 60, ended), f.labor(tx, day(-8), 120, running)
	for run := 1; run <= 2; run++ {
		f.must(applyCoverage(f.ctx, tx, f.clientID))
		if a, h := f.coveredBy(tx, mine); a != 0 || !h {
			t.Errorf("run %d: released labor is covered by %d, by hand %v", run, a, h)
		}
		if a, h := f.coveredBy(tx, theirs); a != running || h {
			t.Errorf("run %d: labor of the running agreement is covered by %d, by hand %v", run, a, h)
		}
	}
	if n := f.sweepMinutes(tx, sweepOpts{Automatic: true}); n != 0 {
		t.Errorf("automatic billing takes %d minutes", n)
	}

	// An agreement without a limit takes it, because that changes no invoice. If it stops doing so, the labor still waits.
	_, err = tx.Exec(f.ctx, `update agreements set included_minutes = null where id = $1`, running)
	f.must(err)
	f.must(applyCoverage(f.ctx, tx, f.clientID))
	if a, _ := f.coveredBy(tx, mine); a != running {
		t.Errorf("released labor is covered by %d, want the agreement without a limit", a)
	}
	_, err = tx.Exec(f.ctx, `update agreements set covers_time = false where id = $1`, running)
	f.must(err)
	changed, err := loadAgreement(f.ctx, tx, running)
	f.must(err)
	f.must(decideCoverage(f.ctx, tx, f.clientID, &coverChange{agreement: changed}))
	if a, h := f.coveredBy(tx, mine); a != 0 || !h {
		t.Errorf("released labor that lost its cover again is covered by %d, by hand %v", a, h)
	}
}

// Migration 0322 gives agreements that were ended without a date the earliest day the data supports, says so, and takes
// the labor after that day off them for billing by hand.
func TestAgreementEndDatesMigration(t *testing.T) {
	f := newMoneyFixture(t, "End dates")
	const zone = "America/Chicago"
	inZone(t, zone)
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
	// The database as it was before the migration, which runs in UTC whatever the company's time zone is.
	exec(`alter table agreements drop column release_labor, drop column check_past, drop column billed_through`)
	exec(`alter table time_entries drop column bill_by_hand`)
	exec(`insert into settings (key, value) values ('company', jsonb_build_object('timezone', $1::text)) on conflict (key) do update set value = excluded.value`, zone)
	today := kdb.Today()
	day := func(n int) time.Time { return today.AddDate(0, 0, n) }

	const none = 9999 // no date
	at := func(n int) *int { return &n }
	type labor struct{ day, minutes int }
	rows := []struct {
		name, status       string
		starts, ends       int
		lastBilled, nextOn *int
		lines              bool
		changed            int // the day of the last change, at 9 PM, which is the next day in UTC
		noLabor            bool
		wantEnds           int
		says               string // in its activity; "" for no activity
		covered, released  []labor
	}{
		{name: "not touched since it was ended", status: "ended", starts: -400, ends: none, lastBilled: at(-130), nextOn: at(-90), lines: true, changed: -100,
			wantEnds: -100, says: "the day of its last change", covered: []labor{{-100, 10}}, released: []labor{{-99, 20}, {-3, 30}}},
		{name: "edited long after it was ended", status: "ended", starts: -400, ends: none, lastBilled: at(-180), nextOn: at(-150), lines: true, changed: -5,
			wantEnds: -151, says: "the day before its next invoice was due", covered: []labor{{-160, 10}, {-151, 10}}, released: []labor{{-150, 40}, {-100, 600}, {-2, 30}}},
		{name: "paid ahead", status: "ended", starts: -400, ends: none, lastBilled: at(-10), nextOn: at(20), lines: true, changed: -4,
			wantEnds: -4, says: "the day of its last change", covered: []labor{{-4, 10}}, released: []labor{{-3, 15}}},
		{name: "next invoice moved back to the start", status: "ended", starts: -400, ends: none, lastBilled: at(-40), nextOn: at(-400), lines: true, changed: -20,
			wantEnds: -20, says: "the day of its last change", covered: []labor{{-30, 10}}, released: []labor{{-19, 15}}},
		{name: "moved here from another system, never billed", status: "ended", starts: -400, ends: none, nextOn: at(-60), lines: true, changed: -7,
			wantEnds: -61, says: "the day before its next invoice was due", covered: []labor{{-61, 10}}, released: []labor{{-60, 15}}},
		{name: "without lines", status: "ended", starts: -90, ends: none, nextOn: at(-90), changed: -30,
			wantEnds: -30, says: "the day of its last change", covered: []labor{{-50, 10}}, released: []labor{{-29, 15}}},
		{name: "a draft that was ended", status: "ended", starts: -40, ends: none, nextOn: at(-40), lines: true, changed: -30,
			wantEnds: none, says: "never ran", released: []labor{{-35, 25}, {-1, 25}}},
		{name: "ended before its start", status: "ended", starts: -50, ends: none, nextOn: at(-50), lines: true, changed: -60,
			wantEnds: none, says: "before it started", released: []labor{{-45, 15}}},
		{name: "without labor", status: "ended", starts: -400, ends: none, lastBilled: at(-130), nextOn: at(-99), lines: true, changed: -100, noLabor: true,
			wantEnds: -100, says: "It now ends on"},
		{name: "ended on schedule", status: "ended", starts: -400, ends: -200, lastBilled: at(-230), nextOn: at(-199), lines: true, changed: -230,
			wantEnds: -200, covered: []labor{{-200, 10}}, released: []labor{{-199, 5}}},
		{name: "ended early with a later end date", status: "ended", starts: -400, ends: 200, lastBilled: at(-130), nextOn: at(-100), lines: true, changed: -110,
			wantEnds: 200, covered: []labor{{-50, 10}}},
		{name: "a draft", status: "draft", starts: -40, ends: none, nextOn: at(-40), lines: true, changed: -30, wantEnds: none},
	}
	// Each agreement has its own client, because agreements of one client take labor from each other.
	ids, clients := make([]int64, len(rows)), make([]int64, len(rows))
	entries := map[string][]int64{}
	first := f.clientID
	defer func() { f.clientID = first }()
	for i, r := range rows {
		f.must(tx.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "End dates "+r.name+" "+f.stamp).Scan(&clients[i]))
		f.clientID = clients[i]
		var ends *time.Time
		if r.ends != none {
			e := day(r.ends)
			ends = &e
		}
		date := func(n *int) *time.Time {
			if n == nil {
				return nil
			}
			d := day(*n)
			return &d
		}
		ids[i] = f.agreementRow(tx, r.status, day(r.starts), ends)
		exec(`update agreements set name = $2, last_billed_on = $3::date, next_bill_on = $4::date, updated_at = $5, covers_time = $6 where id = $1`,
			ids[i], r.name, date(r.lastBilled), date(r.nextOn), kdb.Midnight(day(r.changed)).Add(21*time.Hour), !r.noLabor)
		if r.lines {
			exec(`insert into agreement_items (agreement_id, position, kind, description, quantity, unit_price) values ($1, 0, 'fixed', 'Fee', 1, 100)`, ids[i])
		}
		for _, l := range append(slices.Clone(r.covered), r.released...) {
			entries[r.name] = append(entries[r.name], f.labor(tx, day(l.day), l.minutes, ids[i]))
		}
	}
	// On an invoice, and never covered.
	f.clientID = first
	invoiced, uncovered := f.labor(tx, day(-95), 25, 0), f.labor(tx, day(-350), 5, 0)
	var inv int64
	f.must(tx.QueryRow(f.ctx, `insert into invoices (client_id, status, public_key) values ($1, 'sent', $2) returning id`, f.clientID, "end-dates-"+f.stamp).Scan(&inv))
	exec(`update time_entries set invoice_id = $2 where id = $1`, invoiced, inv)

	exec(`set local time zone 'UTC'`)
	exec(string(sql))
	exec(`set local time zone '` + zone + `'`)
	for i, r := range rows {
		f.clientID = clients[i]
		said := f.activities(tx, "billing.agreement_end_date")
		want := "none"
		if r.wantEnds != none {
			want = day(r.wantEnds).Format("2006-01-02")
		}
		if got := f.endsOn(tx, ids[i]); got != want {
			t.Errorf("%s: ends on %s, want %s", r.name, got, want)
		}
		switch {
		case r.says == "" && len(said) != 0:
			t.Errorf("%s: it was not changed, but there is an activity: %q", r.name, said)
		case r.says == "":
		case len(said) != 1 || !strings.HasPrefix(said[0], "The agreement "+r.name+" was ended") || !strings.Contains(said[0], r.says) ||
			(r.wantEnds != none && !strings.Contains(said[0], day(r.wantEnds).Format("January 2, 2006"))):
			t.Errorf("%s: activities %q, want one with the date and %q", r.name, said, r.says)
		}
	}

	for run := 1; run <= 2; run++ {
		for i, r := range rows {
			f.clientID = clients[i]
			f.must(applyCoverage(f.ctx, tx, f.clientID))
			for k, e := range entries[r.name] {
				a, h := f.coveredBy(tx, e)
				if k < len(r.covered) && (a != ids[i] || h) {
					t.Errorf("run %d, %s: labor of day %d is covered by %d, by hand %v; want its agreement", run, r.name, r.covered[k].day, a, h)
				}
				if k >= len(r.covered) && (a != 0 || !h) {
					t.Errorf("run %d, %s: labor of day %d is covered by %d, by hand %v; want none, by hand", run, r.name, r.released[k-len(r.covered)].day, a, h)
				}
			}
		}
	}

	// Nothing is billed by itself: automatic billing takes no released labor, and a technician sees all of it and is told.
	for i, r := range rows {
		f.clientID = clients[i]
		minutes := 0
		for _, l := range r.released {
			minutes += l.minutes
		}
		if n := f.sweepMinutes(tx, sweepOpts{Automatic: true}); n != 0 {
			t.Errorf("%s: automatic billing takes %d minutes of released labor", r.name, n)
		}
		if n := f.sweepMinutes(tx, sweepOpts{}); n != minutes {
			t.Errorf("%s: billing by hand takes %d minutes, want %d", r.name, n, minutes)
		}
		if told := f.activities(tx, "billing.labor_released"); len(told) != min(1, minutes) {
			t.Errorf("%s: %d notices of released labor (%d minutes), want one if there is any: %q", r.name, len(told), minutes, told)
		}
		var invoices int
		f.must(tx.QueryRow(f.ctx, `select count(*) from invoices where client_id = $1`, f.clientID).Scan(&invoices))
		if invoices != 0 {
			t.Errorf("%s: %d invoices were made", r.name, invoices)
		}
	}

	// The client without agreements: labor on an invoice, and labor that automatic billing takes as before.
	f.clientID = first
	f.must(applyCoverage(f.ctx, tx, f.clientID))
	if a, h := f.coveredBy(tx, invoiced); a != 0 || h {
		t.Errorf("invoiced labor changed: covered by %d, by hand %v", a, h)
	}
	if n := f.sweepMinutes(tx, sweepOpts{Automatic: true}); n != 5 {
		t.Errorf("automatic billing takes %d minutes, want 5", n)
	}
	if a, h := f.coveredBy(tx, uncovered); a != 0 || h {
		t.Errorf("labor that was never covered is covered by %d, by hand %v", a, h)
	}
}
