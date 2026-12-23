//go:build integration

package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

// moneyFixture is a client of its own with a technician to act as, removed with everything it billed.
type moneyFixture struct {
	t        *testing.T
	m        *module
	ctx      context.Context
	clientID int64
	user     *auth.User
	stamp    string
}

func newMoneyFixture(t *testing.T, name string) *moneyFixture {
	t.Helper()
	a := testApp(t)
	f := &moneyFixture{t: t, m: &module{a: a}, ctx: context.Background(), stamp: time.Now().Format("150405.000000")}
	var userID int64
	f.must(a.DB.QueryRow(f.ctx, `select id from users order by id limit 1`).Scan(&userID))
	f.user = &auth.User{ID: userID, Name: "Billing test", Role: "admin", AllClients: true}
	f.must(a.DB.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, name+" "+f.stamp).Scan(&f.clientID))
	t.Cleanup(func() {
		for _, q := range []string{
			`delete from time_entries where client_id = $1`,
			`delete from payments where client_id = $1`,
			`delete from invoice_items where invoice_id in (select id from invoices where client_id = $1)`,
			`delete from invoices where client_id = $1`,
			`delete from recurring_invoices where client_id = $1`,
			`delete from agreements where client_id = $1`,
			`delete from activities where client_id = $1`,
			`delete from audit_log where client_id = $1`,
			`delete from clients where id = $1`,
		} {
			if _, err := a.DB.Exec(f.ctx, q, f.clientID); err != nil {
				t.Logf("cleanup %q: %v", q, err)
			}
		}
	})
	return f
}

func (f *moneyFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

// invoice makes an invoice of the fixture's client with one line of the given price, in the given status.
func (f *moneyFixture) invoice(status, price string) int64 {
	f.t.Helper()
	var id int64
	f.must(pgx.BeginFunc(f.ctx, f.m.a.DB, func(tx pgx.Tx) error {
		key, _ := auth.NewToken("")
		if err := tx.QueryRow(f.ctx, `insert into invoices (client_id, status, public_key, sent_at) values ($1, $2, $3, case when $2 <> 'draft' then now() end) returning id`,
			f.clientID, status, key).Scan(&id); err != nil {
			return err
		}
		return writeItems(f.ctx, tx, id, true, []itemInput{{Description: "Work", Quantity: json.Number("1"), UnitPrice: json.Number(price)}})
	}))
	return id
}

// call runs a handler as the fixture's technician with an {id} route parameter and returns the status code.
func (f *moneyFixture) call(h func(http.ResponseWriter, *http.Request) error, id int64, body any) (int, string) {
	f.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest("POST", "/", rd)
	r.Header.Set("Content-Type", "application/json")
	rctx := chi.NewRouteContext()
	if id != 0 { // 0: a new record
		rctx.URLParams.Add("id", strconv.FormatInt(id, 10))
	}
	r = r.WithContext(context.WithValue(auth.WithUser(f.ctx, f.user), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	if err := h(w, r); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he.Status, he.Message
		}
		f.t.Fatalf("handler: %v", err)
	}
	return w.Code, w.Body.String()
}

func (f *moneyFixture) invoiceState(id int64) (status, paid string) {
	f.t.Helper()
	f.must(f.m.a.DB.QueryRow(f.ctx, `select status, amount_paid::text from invoices where id = $1`, id).Scan(&status, &paid))
	return
}

// D1-01: a check recorded while an ACH debit for the same invoice is processing must not make the client pay twice.
func TestManualPaymentWhileOnlinePending(t *testing.T) {
	f := newMoneyFixture(t, "Pending payment")
	inv := f.invoice("sent", "1000")
	var pendingID int64
	f.must(f.m.a.DB.QueryRow(f.ctx, `insert into payments (invoice_id, client_id, amount, method, status, source, stripe_payment_intent_id)
		values ($1, $2, 1000, 'ach', 'pending', 'online', $3) returning id`, inv, f.clientID, "pi_test_pending_"+f.stamp).Scan(&pendingID))

	if code, msg := f.call(f.m.recordPayment, inv, map[string]any{"amount": "1000", "method": "check"}); code != http.StatusConflict {
		t.Fatalf("a check for the full amount while an ACH debit is processing: %d %s", code, msg)
	}
	// Only part of the invoice is processing online: the rest can be recorded, and no more.
	_, _ = f.m.a.DB.Exec(f.ctx, `update payments set amount = 400 where id = $1`, pendingID)
	if code, msg := f.call(f.m.recordPayment, inv, map[string]any{"amount": "600", "method": "check"}); code != http.StatusOK {
		t.Fatalf("a check for the rest: %d %s", code, msg)
	}
	if code, _ := f.call(f.m.recordPayment, inv, map[string]any{"amount": "0.01", "method": "cash"}); code != http.StatusConflict {
		t.Errorf("a payment beyond the balance less the processing debit: %d", code)
	}
	if st, paid := f.invoiceState(inv); st != "partial" || paid != "600.00" {
		t.Errorf("after the check: %s, paid %s", st, paid)
	}
	// Voiding waits for the debit too.
	if code, _ := f.call(f.m.invoiceAction("void"), inv, nil); code != http.StatusConflict {
		t.Errorf("void with payments: %d", code)
	}
	// The debit clears: the invoice is paid exactly once.
	_, _ = f.m.a.DB.Exec(f.ctx, `update payments set status = 'succeeded' where id = $1`, pendingID)
	_, _ = f.m.a.DB.Exec(f.ctx, `select recalc_invoice($1)`, inv)
	if st, paid := f.invoiceState(inv); st != "paid" || paid != "1000.00" {
		t.Errorf("after the debit cleared: %s, paid %s", st, paid)
	}

	// Deleting the recorded check takes the payment lock and reopens the balance.
	var checkID int64
	f.must(f.m.a.DB.QueryRow(f.ctx, `select id from payments where invoice_id = $1 and source = 'manual'`, inv).Scan(&checkID))
	if code, msg := f.call(f.m.deletePayment, checkID, nil); code != http.StatusOK {
		t.Fatalf("delete the check: %d %s", code, msg)
	}
	if st, paid := f.invoiceState(inv); st != "partial" || paid != "400.00" {
		t.Errorf("after deleting the check: %s, paid %s", st, paid)
	}
	if code, _ := f.call(f.m.deletePayment, pendingID, nil); code != http.StatusConflict {
		t.Errorf("an online payment was deleted: %d", code)
	}

	// Two checks for the full balance at the same moment: one is recorded.
	inv2 := f.invoice("sent", "250")
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = f.call(f.m.recordPayment, inv2, map[string]any{"amount": "250", "method": "check"})
		}()
	}
	wg.Wait()
	if st, paid := f.invoiceState(inv2); st != "paid" || paid != "250.00" {
		t.Errorf("two checks at once: %v, invoice %s paid %s", codes, st, paid)
	}
}

// D1-09: an invoice that owes nothing is paid once sent, not open and overdue for good.
func TestZeroAndCreditInvoicesArePaid(t *testing.T) {
	f := newMoneyFixture(t, "Zero invoice")
	for _, price := range []string{"0", "-50"} {
		inv := f.invoice("sent", price)
		if st, _ := f.invoiceState(inv); st != "paid" {
			t.Errorf("sent invoice of %s: status %s, want paid", price, st)
		}
	}
	draft := f.invoice("draft", "0")
	var paidAt *time.Time
	f.must(f.m.a.DB.QueryRow(f.ctx, `select paid_at from invoices where id = $1`, draft).Scan(&paidAt))
	if st, _ := f.invoiceState(draft); st != "draft" || paidAt != nil {
		t.Errorf("a $0 draft: %s, paid_at %v", st, paidAt)
	}
	if code, msg := f.call(f.m.invoiceAction("send"), draft, map[string]any{"email": false}); code != http.StatusOK {
		t.Fatalf("send: %d %s", code, msg)
	}
	if st, _ := f.invoiceState(draft); st != "paid" {
		t.Errorf("a $0 invoice after sending: %s, want paid", st)
	}
	// A positive invoice is unchanged: sent until paid.
	if st, _ := f.invoiceState(f.invoice("sent", "10")); st != "sent" {
		t.Errorf("a $10 invoice: %s", st)
	}
	// Automatic billing does not charge an invoice that owes nothing. (D1-05: the client has no billing email, so the
	// email fails, and that is logged as an error activity.)
	zero := f.invoice("sent", "0")
	out := f.m.afterSweep(f.ctx, f.clientID, zero, true, true, "automatic billing", 0)
	if out["charge_skipped"] == nil || out["charge_attempted"] != nil {
		t.Errorf("autopay on a $0 invoice: %v", out)
	}
	if out["email_error"] == nil {
		t.Errorf("email to a client without an address: %v", out)
	}
	var n int
	f.must(f.m.a.DB.QueryRow(f.ctx, `select count(*) from activities where client_id = $1 and kind = 'billing.invoice_email_failed' and severity = 'error'
		and (data->>'invoice_id')::bigint = $2`, f.clientID, zero).Scan(&n))
	if n != 1 {
		t.Errorf("email failure activities: %d, want 1", n)
	}
}

// D1-03: coverage runs for one client take turns, and time invoiced meanwhile is never marked covered.
func TestCoverageTakesTurns(t *testing.T) {
	f := newMoneyFixture(t, "Coverage")
	a := f.m.a
	var remote, agreementID int64
	f.must(a.DB.QueryRow(f.ctx, `select id from work_types where name = 'Remote support'`).Scan(&remote))
	monthStart := time.Date(time.Now().Year(), time.Now().Month(), 1, 0, 0, 0, 0, time.UTC)
	f.must(a.DB.QueryRow(f.ctx, `insert into agreements (client_id, name, starts_on, covers_time, included_minutes, next_bill_on, status)
		values ($1, 'Covered hours', $2, true, 120, $2, 'active') returning id`, f.clientID, monthStart).Scan(&agreementID))
	base := time.Now().Add(-2 * time.Hour)
	if base.Before(monthStart) {
		t.Skip("run this test after the second hour of the month")
	}
	var entries []int64
	for i := range 6 {
		var id int64
		f.must(a.DB.QueryRow(f.ctx, `insert into time_entries (user_id, client_id, work_type_id, minutes, started_at) values ($1, $2, $3, 30, $4) returning id`,
			f.user.ID, f.clientID, remote, base.Add(time.Duration(i)*time.Minute)).Scan(&id))
		entries = append(entries, id)
	}
	// Many runs at once never cover more than the allowance.
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = refreshCoverage(f.ctx, a.DB, f.clientID)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		f.must(err)
	}
	covered := func() int {
		var n int
		f.must(a.DB.QueryRow(f.ctx, `select coalesce(sum(minutes), 0) from time_entries where agreement_id = $1`, agreementID).Scan(&n))
		return n
	}
	if n := covered(); n != 120 {
		t.Fatalf("covered minutes after concurrent runs: %d, want 120", n)
	}

	// A sweep that holds the client's coverage lock and invoices an entry: a run waiting for the lock does not mark it.
	inv := f.invoice("draft", "0")
	tx, err := a.DB.Begin(f.ctx)
	f.must(err)
	defer tx.Rollback(f.ctx) //nolint:errcheck
	_, err = tx.Exec(f.ctx, `select pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, coverageLockClass, f.clientID)
	f.must(err)
	done := make(chan error, 1)
	go func() { done <- refreshCoverage(f.ctx, a.DB, f.clientID) }()
	select {
	case err := <-done:
		t.Fatalf("a coverage run did not wait for the lock (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	_, err = tx.Exec(f.ctx, `update time_entries set agreement_id = null, invoice_id = $2 where id = $1`, entries[0], inv)
	f.must(err)
	f.must(tx.Commit(f.ctx))
	f.must(<-done)
	var agr *int64
	f.must(a.DB.QueryRow(f.ctx, `select agreement_id from time_entries where id = $1`, entries[0]).Scan(&agr))
	if agr != nil {
		t.Errorf("an invoiced entry was marked covered by agreement %d", *agr)
	}
	if n := covered(); n != 120 {
		t.Errorf("covered minutes after the sweep: %d, want 120", n)
	}
	_, _ = a.DB.Exec(f.ctx, `update time_entries set invoice_id = null where client_id = $1`, f.clientID)
}

// D1-04: an event whose handling fails leaves no claim behind, so Stripe's retry is processed; a handled event is
// claimed once.
func TestStripeEventClaim(t *testing.T) {
	f := newMoneyFixture(t, "Stripe events")
	a := f.m.a
	bad := "evt_test_bad_" + f.stamp
	good := "evt_test_good_" + f.stamp
	t.Cleanup(func() { _, _ = a.DB.Exec(f.ctx, `delete from stripe_events where id = any($1)`, []string{bad, good}) })
	claimed := func(id string) bool {
		var ok bool
		f.must(a.DB.QueryRow(f.ctx, `select exists (select 1 from stripe_events where id = $1)`, id).Scan(&ok))
		return ok
	}
	ev := &stripe.Event{ID: bad, Type: "payment_intent.succeeded", Data: &stripe.EventData{Raw: json.RawMessage(`{"id": 5`)}}
	if err := f.m.processEvent(f.ctx, ev); err == nil {
		t.Fatal("a malformed event was processed")
	}
	if claimed(bad) {
		t.Error("a failed event kept its claim; Stripe's retry would be ignored")
	}
	ok := &stripe.Event{ID: good, Type: "customer.created", Data: &stripe.EventData{Raw: json.RawMessage(`{}`)}}
	f.must(f.m.processEvent(f.ctx, ok))
	if !claimed(good) {
		t.Error("a handled event was not recorded")
	}
	f.must(f.m.processEvent(f.ctx, ok)) // a second delivery is accepted and does nothing
	// A canceled request (Stripe hung up) does not leave a claim either.
	cctx, cancel := context.WithCancel(f.ctx)
	cancel()
	ev.ID = bad
	_ = f.m.processEvent(cctx, ev)
	if claimed(bad) {
		t.Error("a canceled delivery kept its claim")
	}
}

// D1-02: a recurring invoice on the 31st keeps the month's end, through the database path (the stored anchor day).
func TestRecurringKeepsMonthEnd(t *testing.T) {
	f := newMoneyFixture(t, "Month end")
	a := f.m.a
	// Saving with a first date on the 31st stores the anchor day.
	code, body := f.call(f.m.saveRecurring, 0, map[string]any{"client_id": f.clientID, "name": "Monthly", "frequency": "monthly", "next_run": "2026-01-31",
		"items": []map[string]any{{"description": "Service", "quantity": "1", "unit_price": "100"}}})
	if code != http.StatusOK {
		t.Fatalf("save recurring: %d %s", code, body)
	}
	var id int64
	var anchor *int
	f.must(a.DB.QueryRow(f.ctx, `select id, anchor_day from recurring_invoices where client_id = $1`, f.clientID).Scan(&id, &anchor))
	if anchor == nil || *anchor != 31 {
		t.Fatalf("anchor day %v, want 31", anchor)
	}
	// The worker runs on a clamped date (Feb 28 of this year): the next date is the end of the following month
	// after today, not the 28th.
	today := kdb.Today()
	feb := time.Date(today.Year(), 2, 28, 0, 0, 0, 0, time.UTC)
	if feb.After(today) {
		feb = feb.AddDate(-1, 0, 0)
	}
	_, err := a.DB.Exec(f.ctx, `update recurring_invoices set next_run = $2 where id = $1`, id, feb)
	f.must(err)
	g, err := f.m.generate(f.ctx, id, false, 0)
	f.must(err)
	if g.InvoiceID == 0 || g.ClientID != f.clientID {
		t.Errorf("generated %+v", g)
	}
	want := time.Date(today.Year(), today.Month(), daysIn(today.Year(), today.Month()), 0, 0, 0, 0, time.UTC)
	if !want.After(today) {
		next := time.Date(today.Year(), today.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		want = time.Date(next.Year(), next.Month(), daysIn(next.Year(), next.Month()), 0, 0, 0, 0, time.UTC)
	}
	var next time.Time
	f.must(a.DB.QueryRow(f.ctx, `select next_run from recurring_invoices where id = $1`, id).Scan(&next))
	if !next.Equal(want) {
		t.Errorf("next run %s, want %s", next.Format("2006-01-02"), want.Format("2006-01-02"))
	}
	// Moving the date by hand moves the anchor with it.
	code, body = f.call(f.m.saveRecurringPatch(id), id, map[string]any{"next_run": "2027-03-15"})
	if code != http.StatusOK {
		t.Fatalf("patch recurring: %d %s", code, body)
	}
	f.must(a.DB.QueryRow(f.ctx, `select anchor_day from recurring_invoices where id = $1`, id).Scan(&anchor))
	if anchor == nil || *anchor != 15 {
		t.Errorf("anchor day after moving the date %v, want 15", anchor)
	}
}

// saveRecurringPatch calls saveRecurring as a PATCH.
func (m *module) saveRecurringPatch(id int64) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		r.Method = http.MethodPatch
		return m.saveRecurring(w, r)
	}
}
