//go:build integration

// Integration tests for the sync engine (with a fake accounting system), matching and its decisions, the setup
// checklist, and a simulated QuickBooks Web Connector session. Opt-in, against kajigger_features only:
//
//	go test -tags integration ./internal/accounting
package accounting

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

var testApp *app.App

func TestMain(m *testing.M) {
	if err := os.Chdir("../.."); err != nil {
		panic(err)
	}
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		panic(err)
	}
	testApp = &app.App{Cfg: cfg, DB: pool, Vault: v}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

func featuresOnly(t *testing.T) {
	t.Helper()
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	if err := db.Migrate(context.Background(), testApp.DB); err != nil {
		t.Fatal(err)
	}
}

type fakeRemote struct {
	calls     []string
	failInv   error
	lastPlan  *payoutPlan
	lastLines []billLine
	lastFrom  Ref
}

func (f *fakeRemote) customer(_ context.Context, c *customer) (string, string, bool, error) {
	f.calls = append(f.calls, "customer")
	return "C-1", c.Name, false, nil
}
func (f *fakeRemote) invoice(_ context.Context, inv *invoice, cust, existing string) (string, string, string, error) {
	f.calls = append(f.calls, "invoice:"+cust+":"+existing)
	if f.failInv != nil {
		return "", "", "", f.failInv
	}
	return "I-1", inv.Number, "", nil
}
func (f *fakeRemote) void(_ context.Context, id string) error {
	f.calls = append(f.calls, "void:"+id)
	return nil
}
func (f *fakeRemote) payment(_ context.Context, p *payment, cust, inv string) (string, error) {
	f.calls = append(f.calls, "payment:"+inv)
	return "P-1", nil
}
func (f *fakeRemote) surcharge(_ context.Context, p *payment, cust string) (string, error) {
	f.calls = append(f.calls, "surcharge:"+p.Surcharge)
	return "S-1", nil
}
func (f *fakeRemote) vendor(_ context.Context, v *vendorRec) (string, string, bool, error) {
	f.calls = append(f.calls, "vendor")
	return "V-1", v.Name, false, nil
}
func (f *fakeRemote) bill(_ context.Context, pu *purchase, lines []billLine, vendorID, existing string) (string, string, error) {
	f.calls = append(f.calls, "bill:"+vendorID+":"+existing)
	f.lastLines = lines
	return "B-1", pu.Number, nil
}
func (f *fakeRemote) voidBill(_ context.Context, id string) error {
	f.calls = append(f.calls, "voidbill:"+id)
	return nil
}
func (f *fakeRemote) billPayment(_ context.Context, pu *purchase, vendorID, billID string, from Ref, group string) (string, error) {
	f.calls = append(f.calls, "billpay:"+billID)
	f.lastFrom = from
	return "BP-1", nil
}
func (f *fakeRemote) payout(_ context.Context, pl *payoutPlan) (string, error) {
	f.calls = append(f.calls, "payout:"+pl.StripeID)
	f.lastPlan = pl
	return "J-1", nil
}
func (f *fakeRemote) catalog(context.Context) ([]entry, error) { return nil, nil }
func (f *fakeRemote) company(context.Context) (string, error)  { return "Test", nil }
func (f *fakeRemote) take() string                             { s := strings.Join(f.calls, ","); f.calls = nil; return s }

// fixture makes a client with an invoice issued in 2030 and a payment on it, so nothing else in the database is
// in the period the tests sync.
func fixture(t *testing.T, stamp string) (clientID, invoiceID, paymentID int64) {
	t.Helper()
	ctx := context.Background()
	a := testApp
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.DB.QueryRow(ctx, `insert into clients(name) values('Accounting Test '||$1) returning id`, stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into invoices(client_id, status, subtotal, total, public_key, issue_date, due_date)
		values($1, 'sent', 150, 150, 'acct-'||$2, '2030-01-01', '2030-01-31') returning id`, clientID, stamp).Scan(&invoiceID))
	_, err := a.DB.Exec(ctx, `insert into invoice_items(invoice_id, position, description, quantity, unit_price, amount)
		values($1, 0, 'Managed services', 1, 100, 100), ($1, 1, 'Remote support', 0.5, 100, 50)`, invoiceID)
	must(err)
	must(a.DB.QueryRow(ctx, `insert into payments(invoice_id, client_id, amount, method, paid_at) values($1, $2, 40, 'check', '2030-01-05')
		returning id`, invoiceID, clientID).Scan(&paymentID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from accounting_sync where (entity = 'client' and local_id = $1)
			or (entity = 'invoice' and local_id in (select id from invoices where client_id = $1))
			or (entity in ('payment', 'surcharge') and local_id in (select id from payments where client_id = $1))`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from payments where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	return
}

// keepState restores the accounting settings and catalog after the test.
func keepState(t *testing.T) {
	ctx := context.Background()
	rows, err := testApp.DB.Query(ctx, `select key, value::text, value_enc from settings where key like 'accounting%'`)
	if err != nil {
		t.Fatal(err)
	}
	type kept struct {
		key   string
		value *string
		enc   []byte
	}
	var saved []kept
	for rows.Next() {
		var k kept
		if rows.Scan(&k.key, &k.value, &k.enc) == nil {
			saved = append(saved, k)
		}
	}
	rows.Close()
	cols := []string{"provider", "kind", "external_id", "name", "code", "type", "detail", "email", "tax_id", "account_id", "expense_account_id", "parent", "fetched_at"}
	crows, err := testApp.DB.Query(ctx, `select `+strings.Join(cols, ", ")+` from accounting_catalog`)
	if err != nil {
		t.Fatal(err)
	}
	var catalogRows [][]any
	for crows.Next() {
		vals, err := crows.Values()
		if err != nil {
			t.Fatal(err)
		}
		catalogRows = append(catalogRows, vals)
	}
	crows.Close()
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = testApp.DB.Exec(ctx, `delete from settings where key like 'accounting%'`)
		for _, k := range saved {
			_, _ = testApp.DB.Exec(ctx, `insert into settings(key, value, value_enc) values($1, $2::text::jsonb, $3)`, k.key, k.value, k.enc)
		}
		_, _ = testApp.DB.Exec(ctx, `delete from accounting_catalog`)
		if _, err := testApp.DB.CopyFrom(ctx, pgx.Identifier{"accounting_catalog"}, cols, pgx.CopyFromRows(catalogRows)); err != nil {
			t.Errorf("restore the catalog: %v", err)
		}
	})
}

func stampNow() string { return strings.ReplaceAll(time.Now().Format("150405.000"), ".", "") }

func TestSyncEngine(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	a := testApp
	keepState(t)
	_, invoiceID, _ := fixture(t, stampNow())
	cfg := &Settings{Provider: "qbo", SyncFrom: "2030-01-01", SyncPayments: true, NewCustomers: "create", NewVendors: "create",
		Map: map[string]Ref{"income.default": {ID: "1"}}}
	f := &fakeRemote{}
	p := newPusher(a, cfg, f, &catalog{byKey: map[string]*entry{}})

	st, err := p.pass(ctx)
	if got := f.take(); err != nil || st.Invoices != 1 || st.Payments != 1 || got != "customer,invoice:C-1:,payment:I-1" {
		t.Fatalf("first pass: %+v %v %v", st, err, got)
	}
	if st, _ := p.pass(ctx); st != (Stats{}) || len(f.calls) != 0 {
		t.Errorf("second pass sent again: %+v %v", st, f.calls)
	}
	// A payment changes the invoice's updated_at but not what was sent: nothing is sent.
	if _, err := a.DB.Exec(ctx, `update invoices set amount_paid = 40, status = 'partial', updated_at = now() where id = $1`, invoiceID); err != nil {
		t.Fatal(err)
	}
	if p.pass(ctx); len(f.calls) != 0 {
		t.Errorf("a payment-only change was sent: %v", f.calls)
	}
	// A changed line is sent as an update of the same invoice.
	if _, err := a.DB.Exec(ctx, `update invoice_items set description = 'Managed services (December)' where invoice_id = $1 and position = 0`, invoiceID); err != nil {
		t.Fatal(err)
	}
	_, _ = a.DB.Exec(ctx, `update invoices set updated_at = now() where id = $1`, invoiceID)
	if p.pass(ctx); f.take() != "invoice:C-1:I-1" {
		t.Errorf("update")
	}
	// A failure is recorded and waits for its retry time.
	f.failInv = errors.New("QuickBooks Online: Duplicate Document Number Error")
	_, _ = a.DB.Exec(ctx, `update invoice_items set description = 'Managed services (Dec)' where invoice_id = $1 and position = 0`, invoiceID)
	_, _ = a.DB.Exec(ctx, `update invoices set updated_at = now() where id = $1`, invoiceID)
	if st, _ := p.pass(ctx); st.Failed != 1 {
		t.Errorf("failure not counted: %+v", st)
	}
	rec, _ := getRecord(ctx, a, "qbo", "invoice", invoiceID)
	if rec == nil || rec.Status != "failed" || rec.ExternalID != "I-1" || rec.Attempts != 1 {
		t.Errorf("failed record: %+v", rec)
	}
	f.calls = nil
	if p.pass(ctx); len(f.calls) != 0 {
		t.Errorf("retried before its time: %v", f.calls)
	}
	_, _ = a.DB.Exec(ctx, `update accounting_sync set next_try_at = now() where provider = 'qbo' and entity = 'invoice' and local_id = $1`, invoiceID)
	f.failInv = nil
	if p.pass(ctx); f.take() != "invoice:C-1:I-1" {
		t.Errorf("retry")
	}
	// Voiding the invoice voids it in the accounting system once.
	_, _ = a.DB.Exec(ctx, `update invoices set status = 'void', updated_at = now() where id = $1`, invoiceID)
	if p.pass(ctx); f.take() != "void:I-1" {
		t.Errorf("void")
	}
	if p.pass(ctx); len(f.calls) != 0 {
		t.Errorf("voided twice: %v", f.calls)
	}
}

// A client with no link under the "wait" rule, or with a likely match under the "create" rule, waits; its records
// fail naming the link, and go as soon as it is decided.
func TestCustomerLinks(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	a := testApp
	keepState(t)
	stamp := stampNow()
	clientID, invoiceID, _ := fixture(t, stamp)
	m := &module{a: a}
	cfg := &Settings{Provider: "qbo", SyncFrom: "2030-01-01", SyncPayments: true, NewCustomers: "wait", NewVendors: "create",
		Map: map[string]Ref{"income.default": {ID: "1"}}}
	if err := a.SetSetting(ctx, keySettings, cfg); err != nil {
		t.Fatal(err)
	}
	f := &fakeRemote{}
	pass := func() string { _, _ = newPusher(a, cfg, f, nil).pass(ctx); return f.take() }

	if got := pass(); got != "" {
		t.Fatalf("sent without a link: %s", got)
	}
	var errText, missing string
	if err := a.DB.QueryRow(ctx, `select error, missing from accounting_sync where provider = 'qbo' and entity = 'invoice' and local_id = $1`, invoiceID).
		Scan(&errText, &missing); err != nil || missing != fmt.Sprint("link:client:", clientID) || !strings.Contains(errText, "Accounting Test "+stamp) ||
		!strings.Contains(errText, "Customers") {
		t.Fatalf("waiting record: %q %q %v", errText, missing, err)
	}
	// Nothing is retried on a timer while it waits.
	if got := pass(); got != "" {
		t.Errorf("waiting record retried: %s", got)
	}

	// The catalog has a likely match (same name apart from "LLC"): under "create" it still waits.
	cfg.NewCustomers = "create"
	_ = a.SetSetting(ctx, keySettings, cfg)
	if err := saveCatalog(ctx, a, "qbo", []string{"customer"}, []entry{{Kind: "customer", ID: "QC-7", Name: "Accounting Test " + stamp + " LLC"},
		{Kind: "customer", ID: "QC-8", Name: "Somebody Else"}}); err != nil {
		t.Fatal(err)
	}
	_ = retryMissing(ctx, a, "qbo", "")
	if got := pass(); got != "" {
		t.Fatalf("a likely duplicate was created: %s", got)
	}
	_ = a.DB.QueryRow(ctx, `select error from accounting_sync where provider = 'qbo' and entity = 'invoice' and local_id = $1`, invoiceID).Scan(&errText)
	if !strings.Contains(errText, "may already be in QuickBooks Online") || !strings.Contains(errText, "LLC") {
		t.Errorf("likely match error: %s", errText)
	}

	// The matching screen suggests it, and linking it sends the invoice to that customer.
	rows, counts, err := review(ctx, a, "qbo", "client")
	if err != nil {
		t.Fatal(err)
	}
	var row *matchRow
	for i := range rows {
		if rows[i].LocalID == clientID {
			row = &rows[i]
		}
	}
	if row == nil || row.State != "undecided" || len(row.Suggestions) == 0 || row.Suggestions[0].ID != "QC-7" || row.Suggestions[0].Score != scoreNormName || counts.Likely < 1 {
		t.Fatalf("review: %+v %+v", row, counts)
	}
	call(t, m.decide, "POST", `{"kind":"client","items":[{"local_id":`+fmt.Sprint(clientID)+`,"action":"link","external_id":"QC-7"}]}`)
	if got := pass(); got != "invoice:QC-7:,payment:I-1" {
		t.Errorf("after linking: %s", got)
	}
	var by string
	_ = a.DB.QueryRow(ctx, `select matched_by from accounting_sync where provider = 'qbo' and entity = 'client' and local_id = $1`, clientID).Scan(&by)
	if by != "manual" {
		t.Errorf("matched by %q", by)
	}

	// Skipping a client keeps its records out.
	call(t, m.decide, "POST", `{"kind":"client","items":[{"local_id":`+fmt.Sprint(clientID)+`,"action":"skip"}]}`)
	_, _ = a.DB.Exec(ctx, `update invoices set updated_at = now(), notes = 'changed' where id = $1`, invoiceID)
	if got := pass(); got != "" {
		t.Errorf("a skipped client's invoice was sent: %s", got)
	}
	var list struct {
		Items  []matchRow    `json:"items"`
		Counts *reviewCounts `json:"counts"`
	}
	_ = json.Unmarshal(call(t, m.matches, "GET", "kind=client&state=skipped&q="+stamp), &list)
	if len(list.Items) != 1 || list.Items[0].State != "skipped" {
		t.Errorf("skipped list: %+v", list.Items)
	}
	_, _ = a.DB.Exec(ctx, `delete from accounting_catalog where provider = 'qbo' and external_id in ('QC-7', 'QC-8')`)
}

// call runs a handler as an administrator would and returns the body; a GET's body is its query string.
func call(t *testing.T, h httpx.Handler, method, body string) []byte {
	t.Helper()
	var req *http.Request
	if method == "GET" {
		req = httptest.NewRequest(method, "/accounting/x?"+body, nil)
	} else {
		req = httptest.NewRequest(method, "/accounting/x", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	httpx.H(h).ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%s %s: %d %s", method, body, rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

// Purchases go as bills on the mapped accounts, payments follow from the payment method's account, and a canceled
// purchase's bill is voided; card surcharges and Stripe payouts go to their mapped accounts.
func TestPayablesSurchargesPayouts(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	a := testApp
	keepState(t)
	stamp := stampNow()
	clientID, _, paymentID := fixture(t, stamp)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var vendorID, pmID, purchaseID, payoutID int64
	must(a.DB.QueryRow(ctx, `insert into vendors(name, email) values('Acct Vendor '||$1, 'ar@vendor.example') returning id`, stamp).Scan(&vendorID))
	must(a.DB.QueryRow(ctx, `insert into purchase_payment_methods(name, kind, last4) values('Test Visa '||$1, 'card', '4242') returning id`, stamp).Scan(&pmID))
	must(a.DB.QueryRow(ctx, `insert into purchases(po_number, vendor_id, client_id, status, order_date, subtotal, shipping, tax, total, payment_method_id)
		values('PO-T'||$1, $2, $3, 'ordered', '2030-01-02', 100, 10, 5, 115, $4) returning id`, stamp, vendorID, clientID, pmID).Scan(&purchaseID))
	_, err := a.DB.Exec(ctx, `insert into purchase_items(purchase_id, position, description, quantity, unit_cost, amount) values($1, 0, 'Switch', 1, 100, 100)`, purchaseID)
	must(err)
	// The check payment also carried a card fee (as if it were a card payment), to send a surcharge.
	_, err = a.DB.Exec(ctx, `update payments set method = 'card', fee_amount = 1.50 where id = $1`, paymentID)
	must(err)
	must(a.DB.QueryRow(ctx, `insert into accounting_payouts(stripe_payout_id, arrival_date, currency, amount, parts)
		values('po_test_'||$1, '2030-01-10', 'USD', 94.20, '[{"bucket":"card","gross":8000,"fee":566},{"bucket":"ach","gross":2000,"fee":14}]') returning id`,
		stamp).Scan(&payoutID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from accounting_sync where (entity in ('purchase', 'purchase_payment') and local_id = $1) or (entity = 'vendor' and local_id = $2)
			or (entity = 'payout' and local_id = $3)`, purchaseID, vendorID, payoutID)
		_, _ = a.DB.Exec(ctx, `delete from accounting_payouts where id = $1`, payoutID)
		_, _ = a.DB.Exec(ctx, `delete from purchases where id = $1`, purchaseID)
		_, _ = a.DB.Exec(ctx, `delete from purchase_payment_methods where id = $1`, pmID)
		_, _ = a.DB.Exec(ctx, `delete from vendors where id = $1`, vendorID)
	})
	cfg := &Settings{Provider: "qbo", SyncFrom: "2030-01-01", SyncPayments: true, SyncPurchases: true, SyncPayouts: true, NewCustomers: "create", NewVendors: "create",
		Map: map[string]Ref{"income.default": {ID: "1"}, "income.surcharge": {ID: "2"}, "expense.default": {ID: "E"}, "expense.parts": {ID: "COGS"},
			"expense.shipping": {ID: "SHIP"}, "deposit.stripe_card": {ID: "CLR"}, "deposit.stripe_ach": {ID: "CLR"}, "stripe.payout_bank": {ID: "BANK"}, "stripe.fees": {ID: "FEES"}}}
	f := &fakeRemote{}
	p := newPusher(a, cfg, f, &catalog{byKey: map[string]*entry{}})
	st, err := p.pass(ctx)
	got := f.take()
	if err != nil || !strings.Contains(got, "vendor,bill:V-1:") || !strings.Contains(got, "payment:I-1") || !strings.Contains(got, "surcharge:1.50") ||
		!strings.Contains(got, "payout:po_test_"+stamp) || st.Purchases != 1 || st.Surcharges != 1 || st.Payouts != 1 {
		t.Fatalf("first pass: %+v %v %s", st, err, got)
	}
	var lines []string
	for _, l := range f.lastLines {
		lines = append(lines, l.Account.ID+"="+l.Amount)
	}
	// The purchase was bought for a client: its line goes to part orders (cost of goods sold); tax has no account
	// of its own and takes the default.
	if strings.Join(lines, ",") != "COGS=100.00,SHIP=10.00,E=5.00" {
		t.Errorf("bill lines: %v", lines)
	}
	// The payout: card and ACH share one clearing account, so both parts come out of it together.
	if pl := f.lastPlan; pl == nil || pl.Net != 9420 || pl.FeeTotal != 580 || len(pl.Parts) != 1 || pl.Parts[0].Clearing.ID != "CLR" || pl.Parts[0].Gross != 10000 {
		t.Errorf("payout plan: %+v", f.lastPlan)
	}
	// Marked paid: the bill payment needs the card's account.
	_, _ = a.DB.Exec(ctx, `update purchases set paid = true, paid_date = '2030-01-03' where id = $1`, purchaseID)
	if st, _ := p.pass(ctx); st.Failed != 1 || len(f.calls) != 0 {
		t.Fatalf("bill payment without an account: %+v %v", st, f.calls)
	}
	var missing string
	_ = a.DB.QueryRow(ctx, `select missing from accounting_sync where provider = 'qbo' and entity = 'purchase_payment' and local_id = $1`, purchaseID).Scan(&missing)
	if missing != fmt.Sprint("paid_from.", pmID) {
		t.Errorf("missing: %q", missing)
	}
	cfg.Map[fmt.Sprint("paid_from.", pmID)] = Ref{ID: "VISA"}
	_ = retryMissing(ctx, a, "qbo", "")
	if p.pass(ctx); f.take() != "billpay:B-1" || f.lastFrom.ID != "VISA" {
		t.Errorf("bill payment after mapping: %v", f.lastFrom)
	}
	// Canceled: the bill is voided once.
	_, _ = a.DB.Exec(ctx, `update purchases set status = 'canceled', paid = false, updated_at = now() where id = $1`, purchaseID)
	if p.pass(ctx); f.take() != "voidbill:B-1" {
		t.Errorf("void bill")
	}
	if p.pass(ctx); len(f.calls) != 0 {
		t.Errorf("voided twice: %v", f.calls)
	}
}

// The checklist reads the real billing data and blocks until the required mappings exist.
func TestChecklistFromDatabase(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	keepState(t)
	m := &module{a: testApp}
	cfg := &Settings{Provider: "xero", SyncPayments: true, Map: map[string]Ref{}}
	ck, err := m.checklistFor(ctx, cfg, &Connection{})
	if err != nil {
		t.Fatal(err)
	}
	if ck.Ready || !strings.Contains(strings.Join(ck.blocking(), "|"), "Connect to Xero") || !strings.Contains(strings.Join(ck.blocking(), "|"), "Confirm the first date") {
		t.Errorf("checklist: %+v", ck.blocking())
	}
	f, err := loadFacts(ctx, testApp)
	if err != nil {
		t.Fatal(err)
	}
	rows := mapRows(cfg, f, nil)
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Key] {
			t.Errorf("duplicate mapping key %s", r.Key)
		}
		seen[r.Key] = true
		if !validKey(r.Key) {
			t.Errorf("mapping row with a key save refuses: %s", r.Key)
		}
	}
}

// soap sends one Web Connector call and returns the inner result text.
func soap(t *testing.T, m *module, method, inner string) string {
	t.Helper()
	body := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<` + method + ` xmlns="http://developer.intuit.com/">` + inner + `</` + method + `></soap:Body></soap:Envelope>`
	rec := httptest.NewRecorder()
	httpx.GuardBodies(http.HandlerFunc(m.qbwc)).ServeHTTP(rec, httptest.NewRequest("POST", "/public/accounting/qbwc", strings.NewReader(body))) // as the server does
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", method, rec.Code, rec.Body.String())
	}
	var env struct {
		Body struct {
			Resp struct {
				Result struct {
					Inner   string   `xml:",innerxml"`
					Strings []string `xml:"string"`
				} `xml:",any"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if s := env.Body.Resp.Result.Strings; len(s) == 2 {
		return s[0] + "|" + s[1]
	}
	var text string
	_ = xml.Unmarshal([]byte("<x>"+env.Body.Resp.Result.Inner+"</x>"), &text)
	return text
}

func TestWebConnectorSession(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	a := testApp
	keepState(t)
	stamp := stampNow()
	clientID, invoiceID, paymentID := fixture(t, stamp)
	m := &module{a: a}
	cfg := Settings{Provider: "qbd", SyncFrom: "2030-01-01", SyncPayments: true, NewCustomers: "create", NewVendors: "create",
		Map: map[string]Ref{"income.default": {ID: "80000001-1"}, "income.surcharge": {ID: "80000001-1"}, "deposit.default": {ID: "80000002-1"}}}
	if err := a.SetSetting(ctx, keySettings, cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSetting(ctx, keyConnection, Connection{}); err != nil {
		t.Fatal(err)
	}
	_, _ = a.DB.Exec(ctx, `delete from accounting_catalog where provider = 'qbd'`)
	if err := a.SetSecret(ctx, keyQBDPass, "web-connector-pass"); err != nil {
		t.Fatal(err)
	}
	if got := soap(t, m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>wrong</strPassword>`); !strings.HasSuffix(got, "|nvu") {
		t.Errorf("wrong password: %q", got)
	}
	got := soap(t, m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>web-connector-pass</strPassword>`)
	ticket, status, _ := strings.Cut(got, "|")
	if ticket == "" || status != "" {
		t.Fatalf("authenticate: %q", got)
	}
	send := func() string {
		return soap(t, m, "sendRequestXML", `<ticket>`+ticket+`</ticket><strHCPResponse></strHCPResponse><strCompanyFileName>C:\co.qbw</strCompanyFileName>`+
			`<qbXMLCountry>US</qbXMLCountry><qbXMLMajorVers>16</qbXMLMajorVers><qbXMLMinorVers>0</qbXMLMinorVers>`)
	}
	receive := func(resp string) string {
		var b strings.Builder
		// Larger than a call without a running session's ticket may be.
		_ = xml.EscapeText(&b, []byte(`<?xml version="1.0" ?><QBXML><QBXMLMsgsRs>`+resp+strings.Repeat(" ", 2*qbwcMaxSmall)+`</QBXMLMsgsRs></QBXML>`))
		return soap(t, m, "receiveResponseXML", `<ticket>`+ticket+`</ticket><response>`+b.String()+`</response><hresult></hresult><message></message>`)
	}
	expect := func(req, contains string) {
		t.Helper()
		if !strings.Contains(req, contains) {
			t.Fatalf("expected a request with %s, got %s", contains, req)
		}
	}
	// 1. The catalog.
	req := send()
	expect(req, `<?qbxml version="13.0"?>`)
	for _, q := range []string{"<ItemQueryRq", "<AccountQueryRq", "<CustomerQueryRq", "<VendorQueryRq"} {
		expect(req, q)
	}
	if p := receive(`<ItemQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><ItemServiceRet><ListID>80000001-1</ListID>` +
		`<FullName>Services</FullName><SalesOrPurchase><AccountRef><ListID>80000009-1</ListID></AccountRef></SalesOrPurchase></ItemServiceRet>` +
		`<ItemSalesTaxRet><ListID>8000000A-1</ListID><Name>County</Name></ItemSalesTaxRet></ItemQueryRs>` +
		`<AccountQueryRs requestID="2" statusCode="0" statusSeverity="Info" statusMessage="OK"><AccountRet><ListID>80000002-1</ListID>` +
		`<FullName>Checking</FullName><AccountType>Bank</AccountType></AccountRet><AccountRet><ListID>80000009-1</ListID><FullName>Sales</FullName>` +
		`<AccountType>Income</AccountType></AccountRet></AccountQueryRs>` +
		`<CustomerQueryRs requestID="3" statusCode="0" statusSeverity="Info" statusMessage="OK"><CustomerRet><ListID>8000000B-1</ListID>` +
		`<FullName>Bluewater Dental</FullName></CustomerRet></CustomerQueryRs>` +
		`<VendorQueryRs requestID="4" statusCode="1" statusSeverity="Info" statusMessage="No match"/>`); p != "50" {
		t.Errorf("progress after the catalog: %q", p)
	}
	cat, _ := loadCatalog(ctx, a, "qbd")
	if e := cat.get("item", "80000001-1"); e == nil || e.AccountID != "80000009-1" || cat.get("tax_code", "8000000A-1") == nil || cat.get("customer", "8000000B-1") == nil ||
		cat.accountGroupOf("80000002-1") != "bank" {
		t.Errorf("catalog: %+v", cat.byKey)
	}
	// 2. The customer: its name is taken, so it is looked up.
	expect(send(), "<CustomerAddRq")
	receive(`<CustomerAddRs requestID="1" statusCode="3100" statusSeverity="Error" statusMessage="The name is already in use."/>`)
	expect(send(), "<CustomerQueryRq")
	receive(`<CustomerQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><CustomerRet><ListID>8000000C-1</ListID>` +
		`<FullName>Accounting Test</FullName></CustomerRet></CustomerQueryRs>`)
	// 3. The invoice, then 4. the payment.
	req = send()
	expect(req, "<InvoiceAddRq")
	expect(req, "<ListID>8000000C-1</ListID>")
	expect(req, "<ItemRef><ListID>80000001-1</ListID></ItemRef>")
	receive(`<InvoiceAddRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><InvoiceRet><TxnID>1A-1</TxnID>` +
		`<RefNumber>INV-1</RefNumber></InvoiceRet></InvoiceAddRs>`)
	req = send()
	expect(req, "<ReceivePaymentAddRq")
	expect(req, "<TxnID>1A-1</TxnID>")
	expect(req, "<DepositToAccountRef><ListID>80000002-1</ListID>")
	if p := receive(`<ReceivePaymentAddRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><ReceivePaymentRet>` +
		`<TxnID>1B-1</TxnID></ReceivePaymentRet></ReceivePaymentAddRs>`); p != "100" {
		t.Errorf("progress at the end: %q", p)
	}
	for _, c := range []struct {
		entity string
		id     int64
		ext    string
	}{{"client", clientID, "8000000C-1"}, {"invoice", invoiceID, "1A-1"}, {"payment", paymentID, "1B-1"}} {
		rec, _ := getRecord(ctx, a, "qbd", c.entity, c.id)
		if rec == nil || rec.Status != "synced" || rec.ExternalID != c.ext {
			t.Errorf("%s record: %+v", c.entity, rec)
		}
	}
	if got := soap(t, m, "closeConnection", `<ticket>`+ticket+`</ticket>`); got != "OK" {
		t.Errorf("close: %q", got)
	}
	// Nothing left: the next session has nothing to do.
	if got := soap(t, m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>web-connector-pass</strPassword>`); !strings.HasSuffix(got, "|none") {
		t.Errorf("second session: %q", got)
	}
	// With a required mapping removed, a session that reads the catalog stops there and says why.
	cfg.Map = map[string]Ref{}
	_ = a.SetSetting(ctx, keySettings, cfg)
	conn, _ := loadConnection(ctx, a)
	conn.QBDRefresh = true
	_ = a.SetSetting(ctx, keyConnection, conn)
	got = soap(t, m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>web-connector-pass</strPassword>`)
	ticket, status, _ = strings.Cut(got, "|")
	if status != "" {
		t.Fatalf("refresh session: %q", got)
	}
	expect(send(), "<ItemQueryRq")
	if p := receive(`<ItemQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><ItemServiceRet><ListID>80000001-1</ListID>` +
		`<FullName>Services</FullName></ItemServiceRet></ItemQueryRs>`); p != "100" {
		t.Errorf("progress with the setup incomplete: %q", p)
	}
	if last := soap(t, m, "getLastError", `<ticket>`+ticket+`</ticket>`); !strings.Contains(last, "setup checklist") || !strings.Contains(last, "Map invoice lines") {
		t.Errorf("last error: %q", last)
	}
	conn, _ = loadConnection(ctx, a)
	if conn.QBDRefresh {
		t.Error("the refresh request was not cleared")
	}
}
