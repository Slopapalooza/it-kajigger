package accounting

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testInvoice() *invoice {
	return &invoice{ID: 7, ClientID: 3, Number: "INV-1001", IssueDate: "2026-12-01", DueDate: "2026-12-31", Currency: "USD",
		Subtotal: "150.00", TaxTotal: "8.25", Total: "158.25", Lines: []line{
			{Description: "Managed services", Quantity: "1.000", UnitPrice: "100.00", Amount: "100.00", TaxAmount: "8.25", ProductID: 4, TaxRateID: 2, Kind: "item"},
			{Description: "Remote support", Quantity: "0.333", UnitPrice: "150.00", Amount: "50.00", TaxAmount: "0.00", Kind: "time", WorkTypeID: 3, WorkType: "Remote"},
		}}
}

func testPurchase() *purchase {
	return &purchase{ID: 9, Number: "PO-1001", Reference: "SO-55", Date: "2026-12-02", VendorID: 5, VendorName: "Ingram", Subtotal: "300.00",
		Shipping: "12.00", Tax: "6.00", Total: "318.00", Currency: "USD", Paid: true, PaidDate: "2026-12-03", PayMethodID: 2, PayMethodKind: "card",
		PayMethodName: "Company Visa", Lines: []purchaseLine{
			{Description: "Laptop", Quantity: "1.000", UnitCost: "250.00", Amount: "250.00", PartOrder: true},
			{Description: "Spare drives", Quantity: "2.000", UnitCost: "25.00", Amount: "50.00", Stocked: true},
		}}
}

func TestLineValues(t *testing.T) {
	inv := testInvoice()
	if q, p := lineValues(inv.Lines[0]); q != "1.000" || p != "100.00" {
		t.Errorf("exact line: %s x %s", q, p)
	}
	if q, p := lineValues(inv.Lines[1]); q != "1" || p != "50.00" {
		t.Errorf("rounded line: %s x %s", q, p)
	}
	if w := totalWarning("X", "158.25", "158.24"); !strings.Contains(w, "158.24") {
		t.Errorf("warning: %q", w)
	}
	if w := totalWarning("X", "158.25", "158.25"); w != "" {
		t.Errorf("no warning expected: %q", w)
	}
}

func TestIncomeKeys(t *testing.T) {
	inv := &invoice{}
	cases := []struct {
		inv  *invoice
		l    line
		want string
	}{
		{inv, line{Kind: "time", WorkTypeID: 3, Amount: "10.00"}, "income.labor.3,income.labor,income.default"},
		{&invoice{Source: "recurring"}, line{Kind: "item", ProductID: 8, ProductKind: "service", Category: " Managed  Services", Amount: "99.00"},
			"product.8,income.category.managed services,income.recurring,income.default"},
		{&invoice{Source: "project"}, line{Kind: "material", Amount: "5.00"}, "income.materials,income.products,income.project,income.default"},
		{inv, line{Kind: "item", ProductKind: "part", Amount: "-20.00"}, "discount,income.products,income.default"},
	}
	for _, c := range cases {
		if got := strings.Join(incomeKeys(c.inv, c.l), ","); got != c.want {
			t.Errorf("%+v: %s, want %s", c.l, got, c.want)
		}
	}
	cfg := &Settings{Map: map[string]Ref{"income.labor": {ID: "L"}, "income.default": {ID: "D"}, "income.category.managed services": {ID: "M"}}}
	if r, _ := cfg.incomeRef("qbo", inv, line{Kind: "time", WorkTypeID: 3}); r.ID != "L" {
		t.Errorf("labor falls back to Labor: %v", r)
	}
	if r, _ := cfg.incomeRef("qbo", inv, line{Kind: "item", Category: "managed services"}); r.ID != "M" {
		t.Errorf("category: %v", r)
	}
	delete(cfg.Map, "income.default")
	_, err := cfg.incomeRef("qbo", inv, line{Kind: "item", Description: "Widget"})
	if missingKey(err) != "income.default" || !strings.Contains(err.Error(), `"Widget"`) || !strings.Contains(err.Error(), "Administration > Accounting > Mapping") {
		t.Errorf("missing mapping error: %v", err)
	}
	// Payments go to the account for their method, else the default.
	cfg.Map = map[string]Ref{"deposit.stripe_ach": {ID: "A"}, "deposit.default": {ID: "D"}}
	if d := cfg.depositRef(&payment{Method: "ach", Stripe: true}); d.ID != "A" {
		t.Errorf("Stripe ACH deposit: %v", d)
	}
	if d := cfg.depositRef(&payment{Method: "card", Stripe: true}); d.ID != "D" {
		t.Errorf("Stripe card falls back: %v", d)
	}
}

func TestBillLines(t *testing.T) {
	cfg := &Settings{Map: map[string]Ref{"expense.default": {ID: "E"}, "expense.parts": {ID: "COGS"}, "expense.stock": {ID: "INV"}, "expense.tax": {ID: "TAX"}}}
	lines, err := cfg.billLines(testPurchase())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range lines {
		got = append(got, l.Account.ID+"="+l.Amount)
	}
	if strings.Join(got, ",") != "COGS=250.00,INV=50.00,E=12.00,TAX=6.00" || !strings.Contains(lines[1].Description, "(2 × 25.00)") {
		t.Errorf("bill lines: %v %q", got, lines[1].Description)
	}
	if from, err := cfg.paidFrom(testPurchase()); err == nil || missingKey(err) != "paid_from.2" || from.ID != "" {
		t.Errorf("unmapped payment method: %v", err)
	}
	delete(cfg.Map, "expense.default")
	if _, err := cfg.billLines(testPurchase()); missingKey(err) != "expense.shipping" {
		t.Errorf("shipping with no account: %v", err)
	}
}

// fakeAPI records requests and answers from a table of path prefixes.
type fakeAPI struct {
	t        *testing.T
	answers  map[string]string // "METHOD path-prefix" -> JSON body
	requests []string
	bodies   map[string]map[string]any
	headers  map[string]http.Header
}

func newFake(t *testing.T, answers map[string]string) *fakeAPI {
	return &fakeAPI{t: t, answers: answers, bodies: map[string]map[string]any{}, headers: map[string]http.Header{}}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Method + " " + r.URL.Path
	f.requests = append(f.requests, key+"?"+r.URL.RawQuery)
	f.headers[key] = r.Header.Clone()
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		f.bodies[key] = m
	}
	best := ""
	for prefix := range f.answers {
		if strings.HasPrefix(key, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	if best != "" {
		ans := f.answers[best]
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(ans, "!") {
			w.WriteHeader(http.StatusBadRequest)
			ans = ans[1:]
		}
		_, _ = io.WriteString(w, ans)
		return
	}
	f.t.Errorf("unexpected request %s", key)
	w.WriteHeader(http.StatusNotFound)
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func TestQBOInvoiceAndPayment(t *testing.T) {
	f := newFake(t, map[string]string{
		"GET /v3/company/123/query":     `{"QueryResponse":{}}`,
		"POST /v3/company/123/customer": `{"Customer":{"Id":"58","DisplayName":"Bluewater"}}`,
		"POST /v3/company/123/invoice":  `{"Invoice":{"Id":"130","SyncToken":"0","DocNumber":"INV-1001","TotalAmt":158.25}}`,
		"GET /v3/company/123/invoice/":  `{"Invoice":{"Id":"130","SyncToken":"3"}}`,
		"POST /v3/company/123/payment":  `{"Payment":{"Id":"140"}}`,
	})
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := &Settings{USSalesTax: true, Map: map[string]Ref{"income.default": {ID: "1", Name: "Services"}, "income.labor.3": {ID: "7", Name: "Remote labor"},
		"deposit.default": {ID: "35"}, "deposit.check": {ID: "36"}, "product.4": {ID: "9", Name: "Managed"}, "tax.2": {ID: "5", Name: "County"}}}
	q := &qbo{c: srv.Client(), base: srv.URL, realm: "123", cfg: cfg}
	ctx := context.Background()

	id, name, existing, err := q.customer(ctx, &customer{Name: "Bluewater", Email: "ap@bluewater.example"})
	if err != nil || id != "58" || name != "Bluewater" || existing {
		t.Fatalf("customer: %s %s %v %v", id, name, existing, err)
	}
	if !strings.Contains(f.requests[0], "minorversion=75") || !strings.Contains(f.requests[0], "DisplayName") {
		t.Errorf("customer lookup: %s", f.requests[0])
	}
	extID, num, warn, err := q.invoice(ctx, testInvoice(), "58", "")
	if err != nil || extID != "130" || num != "INV-1001" || warn != "" {
		t.Fatalf("invoice: %s %s %q %v", extID, num, warn, err)
	}
	body := f.bodies["POST /v3/company/123/invoice"]
	first, second := dig(body, "Line", 0, "SalesItemLineDetail"), dig(body, "Line", 1, "SalesItemLineDetail")
	if dig(first, "ItemRef", "value") != "9" || dig(first, "TaxCodeRef", "value") != "TAX" || dig(second, "ItemRef", "value") != "7" ||
		dig(second, "TaxCodeRef", "value") != "NON" || dig(second, "Qty") != 1.0 {
		t.Errorf("invoice lines: %v", body["Line"])
	}
	if dig(body, "TxnTaxDetail", "TxnTaxCodeRef", "value") != "5" || body["DocNumber"] != "INV-1001" {
		t.Errorf("invoice body: %v", body)
	}
	// An update reads the current SyncToken first.
	if _, _, _, err := q.invoice(ctx, testInvoice(), "58", "130"); err != nil {
		t.Fatal(err)
	}
	if b := f.bodies["POST /v3/company/123/invoice"]; b["Id"] != "130" || b["SyncToken"] != "3" || b["sparse"] != true {
		t.Errorf("update body: %v", b)
	}
	pid, err := q.payment(ctx, &payment{Amount: "40.00", PaidOn: "2026-12-02", Ref: "1234", Method: "check"}, "58", "130")
	if err != nil || pid != "140" {
		t.Fatalf("payment: %s %v", pid, err)
	}
	if pb := f.bodies["POST /v3/company/123/payment"]; dig(pb, "DepositToAccountRef", "value") != "36" || pb["PaymentRefNum"] != "1234" {
		t.Errorf("payment body: %v", pb)
	}

	f.answers["POST /v3/company/123/invoice"] = `!{"Fault":{"Error":[{"Message":"Duplicate Document Number Error","Detail":"You must specify a different number.","code":"6140"}],"type":"ValidationFault"}}`
	if _, _, _, err := q.invoice(ctx, testInvoice(), "58", ""); err == nil || !strings.Contains(err.Error(), "Duplicate Document Number") {
		t.Errorf("fault: %v", err)
	}
	delete(cfg.Map, "income.default")
	if _, err := q.invoiceBody(&invoice{Lines: []line{{Description: "x", Quantity: "1", UnitPrice: "1", Amount: "1"}}}, "58"); missingKey(err) != "income.default" {
		t.Errorf("an unmapped line without a default item: %v", err)
	}
	// Outside the US, every line needs its mapped tax code.
	cfg.USSalesTax = false
	cfg.Map["income.default"] = Ref{ID: "1"}
	if _, err := q.invoiceBody(testInvoice(), "58"); missingKey(err) != "tax.0" {
		t.Errorf("untaxed line without a tax code: %v", err)
	}
}

func TestQBOPayables(t *testing.T) {
	f := newFake(t, map[string]string{
		"GET /v3/company/123/query":         `{"QueryResponse":{"Vendor":[{"Id":"77","DisplayName":"Ingram Micro"}]}}`,
		"POST /v3/company/123/bill":         `{"Bill":{"Id":"300","SyncToken":"0","DocNumber":"SO-55"}}`,
		"GET /v3/company/123/bill/":         `{"Bill":{"Id":"300","SyncToken":"2"}}`,
		"POST /v3/company/123/billpayment":  `{"BillPayment":{"Id":"301"}}`,
		"POST /v3/company/123/salesreceipt": `{"SalesReceipt":{"Id":"302"}}`,
		"POST /v3/company/123/journalentry": `{"JournalEntry":{"Id":"303"}}`,
	})
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := &Settings{USSalesTax: true, Map: map[string]Ref{"ap": {ID: "33"}, "income.surcharge": {ID: "12", Name: "Card fees"}, "deposit.stripe_card": {ID: "90"}}}
	q := &qbo{c: srv.Client(), base: srv.URL, realm: "123", cfg: cfg}
	ctx := context.Background()

	id, _, existing, err := q.vendor(ctx, &vendorRec{Name: "Ingram Micro"})
	if err != nil || id != "77" || !existing {
		t.Fatalf("vendor found by name: %s %v %v", id, existing, err)
	}
	pu := testPurchase()
	lines := []billLine{{Account: Ref{ID: "60"}, Amount: "300.00", Description: "Parts"}, {Account: Ref{ID: "61"}, Amount: "18.00", Description: "Shipping"}}
	bid, num, err := q.bill(ctx, pu, lines, "77", "")
	if err != nil || bid != "300" || num != "SO-55" {
		t.Fatalf("bill: %s %s %v", bid, num, err)
	}
	b := f.bodies["POST /v3/company/123/bill"]
	if dig(b, "VendorRef", "value") != "77" || dig(b, "APAccountRef", "value") != "33" || dig(b, "Line", 1, "AccountBasedExpenseLineDetail", "AccountRef", "value") != "61" ||
		dig(b, "Line", 0, "Amount") != 300.0 || b["DocNumber"] != "SO-55" {
		t.Errorf("bill body: %v", b)
	}
	if _, err := q.billPayment(ctx, pu, "77", "300", Ref{ID: "41"}, "card"); err != nil {
		t.Fatal(err)
	}
	bp := f.bodies["POST /v3/company/123/billpayment"]
	if bp["PayType"] != "CreditCard" || dig(bp, "CreditCardPayment", "CCAccountRef", "value") != "41" || dig(bp, "Line", 0, "LinkedTxn", 0, "TxnId") != "300" ||
		bp["TotalAmt"] != 318.0 {
		t.Errorf("bill payment: %v", bp)
	}
	if _, err := q.billPayment(ctx, pu, "77", "300", Ref{ID: "42"}, "bank"); err != nil {
		t.Fatal(err)
	}
	if bp := f.bodies["POST /v3/company/123/billpayment"]; bp["PayType"] != "Check" || dig(bp, "CheckPayment", "BankAccountRef", "value") != "42" {
		t.Errorf("check bill payment: %v", bp)
	}
	// A canceled purchase's bill is deleted with its current SyncToken.
	if err := q.voidBill(ctx, "300"); err != nil {
		t.Fatal(err)
	}
	if last := f.requests[len(f.requests)-1]; !strings.Contains(last, "operation=delete") || f.bodies["POST /v3/company/123/bill"]["SyncToken"] != "2" {
		t.Errorf("delete: %s %v", last, f.bodies["POST /v3/company/123/bill"])
	}
	sid, err := q.surcharge(ctx, &payment{ID: 4, Surcharge: "3.20", PaidOn: "2026-12-04", InvoiceNumber: "INV-1001", Method: "card", Stripe: true}, "58")
	if err != nil || sid != "302" {
		t.Fatalf("surcharge: %s %v", sid, err)
	}
	sr := f.bodies["POST /v3/company/123/salesreceipt"]
	if dig(sr, "DepositToAccountRef", "value") != "90" || dig(sr, "Line", 0, "SalesItemLineDetail", "ItemRef", "value") != "12" || dig(sr, "Line", 0, "Amount") != 3.2 {
		t.Errorf("sales receipt: %v", sr)
	}
	plan := &payoutPlan{ID: 1, StripeID: "po_1", Date: "2026-12-05", Net: 9420, FeeTotal: 580, Bank: Ref{ID: "B"}, Fees: Ref{ID: "F"},
		Parts: []planPart{{Clearing: Ref{ID: "C"}, Gross: 8000, Fee: 500}, {Clearing: Ref{ID: "A"}, Gross: 2000, Fee: 80}}}
	if _, err := q.payout(ctx, plan); err != nil {
		t.Fatal(err)
	}
	je := f.bodies["POST /v3/company/123/journalentry"]
	var debit, credit float64
	for i := 0; dig(je, "Line", i) != nil; i++ {
		amt := dig(je, "Line", i, "Amount").(float64)
		if dig(je, "Line", i, "JournalEntryLineDetail", "PostingType") == "Debit" {
			debit += amt
		} else {
			credit += amt
		}
	}
	if debit != 100 || credit != 100 || dig(je, "Line", 0, "JournalEntryLineDetail", "AccountRef", "value") != "B" || dig(je, "Line", 0, "Amount") != 94.2 {
		t.Errorf("journal entry (debits %v, credits %v): %v", debit, credit, je)
	}
}

func TestQBOCatalog(t *testing.T) {
	// One answer per entity, chosen by the query text.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(query, "from Account"):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Account":[{"Id":"1","Name":"Sales","FullyQualifiedName":"Sales","AccountType":"Income","AcctNum":"4000"},`+
				`{"Id":"2","Name":"Stripe","FullyQualifiedName":"Stripe","AccountType":"Bank"}]}}`)
		case strings.Contains(query, "from Item"):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Item":[{"Id":"10","Name":"Labor","Type":"Service","IncomeAccountRef":{"value":"1"}},{"Id":"11","Name":"Hardware","Type":"Category"}]}}`)
		case strings.Contains(query, "from Vendor"):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Vendor":[{"Id":"30","DisplayName":"Ingram","TaxIdentifier":"XXXXX6789","PrimaryEmailAddr":{"Address":"ar@ingram.example"}}]}}`)
		case strings.Contains(query, "from Customer"):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Customer":[{"Id":"20","DisplayName":"Acme","FullyQualifiedName":"Acme"}]}}`)
		default:
			_, _ = io.WriteString(w, `{"QueryResponse":{}}`)
		}
	}))
	defer srv.Close()
	q := &qbo{c: srv.Client(), base: srv.URL, realm: "123", cfg: &Settings{}}
	got, err := q.catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range got {
		kinds[e.Kind]++
		if e.ID == "10" && e.AccountID != "1" {
			t.Errorf("item income account: %+v", e)
		}
		if e.ID == "30" && (e.TaxID != "XXXXX6789" || e.Email != "ar@ingram.example") {
			t.Errorf("vendor: %+v", e)
		}
	}
	if kinds["account"] != 2 || kinds["item"] != 1 || kinds["customer"] != 1 || kinds["vendor"] != 1 {
		t.Errorf("catalog kinds: %v", kinds)
	}
	if g := accountGroup("qbo", "Other Current Asset", ""); g != "asset" {
		t.Errorf("group: %s", g)
	}
}

func TestXeroInvoiceAndPayment(t *testing.T) {
	f := newFake(t, map[string]string{
		"GET /api.xro/2.0/Contacts":  `{"Contacts":[{"ContactID":"c-1","Name":"Bluewater"}]}`,
		"POST /api.xro/2.0/Invoices": `{"Invoices":[{"InvoiceID":"i-1","InvoiceNumber":"INV-1001","Total":158.25}]}`,
		"PUT /api.xro/2.0/Payments":  `{"Payments":[{"PaymentID":"p-1"}]}`,
	})
	srv := httptest.NewServer(f)
	defer srv.Close()
	old := xeroAPI
	xeroAPI = srv.URL
	defer func() { xeroAPI = old }()
	cfg := &Settings{Map: map[string]Ref{"income.default": {ID: "a-1", Code: "200"}, "income.labor": {ID: "a-2", Code: "210"}, "deposit.default": {ID: "bank-1"},
		"product.4": {ID: "x", Code: "MSP"}, "tax.2": {ID: "TAX001"}, "tax.0": {ID: "NONE"}}}
	cat := &catalog{byKey: map[string]*entry{"item:x": {Kind: "item", ID: "x", Code: "MSP", AccountID: "220"}}, loaded: true}
	x := &xero{c: srv.Client(), tenant: "t-1", cfg: cfg, cat: cat}
	ctx := context.Background()
	id, _, existing, err := x.customer(ctx, &customer{Name: `Blue "water"`})
	if err != nil || id != "c-1" || !existing {
		t.Fatalf("customer: %s %v", id, err)
	}
	if !strings.Contains(f.requests[0], "where=Name%3D%3D%22Blue+%5C%22water%5C%22%22") {
		t.Errorf("contact lookup: %s", f.requests[0])
	}
	extID, _, warn, err := x.invoice(ctx, testInvoice(), "c-1", "")
	if err != nil || extID != "i-1" || warn != "" {
		t.Fatalf("invoice: %s %q %v", extID, warn, err)
	}
	inv := dig(f.bodies["POST /api.xro/2.0/Invoices"], "Invoices", 0).(map[string]any)
	l0, l1 := dig(inv, "LineItems", 0).(map[string]any), dig(inv, "LineItems", 1).(map[string]any)
	// The product's Xero item has its own sales account (220); the labor line takes the labor account (210).
	if inv["Type"] != "ACCREC" || inv["Status"] != "AUTHORISED" || l0["ItemCode"] != "MSP" || l0["AccountCode"] != "220" || l0["TaxType"] != "TAX001" ||
		l1["TaxType"] != "NONE" || l1["AccountCode"] != "210" || l1["Quantity"] != 1.0 {
		t.Errorf("invoice: %v", inv)
	}
	if _, err := x.payment(ctx, &payment{Amount: "40.00", PaidOn: "2026-12-02", Method: "check"}, "c-1", "i-1"); err != nil {
		t.Fatal(err)
	}
	pay := dig(f.bodies["PUT /api.xro/2.0/Payments"], "Payments", 0).(map[string]any)
	if dig(pay, "Account", "AccountID") != "bank-1" || pay["Amount"] != 40.0 {
		t.Errorf("payment: %v", pay)
	}
	f.answers["POST /api.xro/2.0/Invoices"] = `!{"Elements":[{"ValidationErrors":[{"Message":"Account code '200' is not a valid code for this document."}]}]}`
	if _, _, _, err := x.invoice(ctx, testInvoice(), "c-1", ""); err == nil || !strings.Contains(err.Error(), "not a valid code") {
		t.Errorf("validation error: %v", err)
	}
	delete(cfg.Map, "tax.2")
	if _, err := x.invoiceBody(testInvoice(), "c-1", ""); missingKey(err) != "tax.2" {
		t.Errorf("an unmapped taxed line: %v", err)
	}
	delete(cfg.Map, "deposit.default")
	if _, err := x.payment(ctx, &payment{Amount: "1.00", Method: "cash"}, "c-1", "i-1"); missingKey(err) != "deposit.cash" {
		t.Errorf("Xero payment without a deposit account: %v", err)
	}
}

func TestXeroPayablesAndPayout(t *testing.T) {
	f := newFake(t, map[string]string{
		"GET /api.xro/2.0/Contacts":         `{"Contacts":[]}`,
		"POST /api.xro/2.0/Contacts":        `{"Contacts":[{"ContactID":"stripe-1","Name":"Stripe"}]}`,
		"POST /api.xro/2.0/Invoices":        `{"Invoices":[{"InvoiceID":"b-1","InvoiceNumber":"SO-55"}]}`,
		"PUT /api.xro/2.0/Payments":         `{"Payments":[{"PaymentID":"bp-1"}]}`,
		"PUT /api.xro/2.0/BankTransfers":    `{"BankTransfers":[{"BankTransferID":"t-1"}]}`,
		"PUT /api.xro/2.0/BankTransactions": `{"BankTransactions":[{"BankTransactionID":"s-1"}]}`,
	})
	srv := httptest.NewServer(f)
	defer srv.Close()
	old := xeroAPI
	xeroAPI = srv.URL
	defer func() { xeroAPI = old }()
	cfg := &Settings{Map: map[string]Ref{"income.surcharge": {ID: "a-9", Code: "260"}, "deposit.stripe_card": {ID: "stripe-bank"}}}
	x := &xero{c: srv.Client(), tenant: "t-1", cfg: cfg, cat: &catalog{byKey: map[string]*entry{}}}
	ctx := context.Background()
	pu := testPurchase()
	if _, _, err := x.bill(ctx, pu, []billLine{{Account: Ref{ID: "e", Name: "Parts"}, Amount: "318.00"}}, "v-1", ""); missingKey(err) != keyExpenseDefault {
		t.Errorf("an account without a code: %v", err)
	}
	bid, _, err := x.bill(ctx, pu, []billLine{{Account: Ref{ID: "e", Code: "310"}, Amount: "318.00", Description: "Parts"}}, "v-1", "")
	if err != nil || bid != "b-1" {
		t.Fatalf("bill: %s %v", bid, err)
	}
	b := dig(f.bodies["POST /api.xro/2.0/Invoices"], "Invoices", 0).(map[string]any)
	if b["Type"] != "ACCPAY" || b["LineAmountTypes"] != "NoTax" || b["Reference"] != "PO-1001" || dig(b, "LineItems", 0, "AccountCode") != "310" {
		t.Errorf("bill: %v", b)
	}
	if _, err := x.billPayment(ctx, pu, "v-1", "b-1", Ref{ID: "visa"}, "card"); err != nil {
		t.Fatal(err)
	}
	if p := dig(f.bodies["PUT /api.xro/2.0/Payments"], "Payments", 0); dig(p, "Account", "AccountID") != "visa" || dig(p, "Amount") != 318.0 {
		t.Errorf("bill payment: %v", p)
	}
	if _, err := x.surcharge(ctx, &payment{ID: 4, Surcharge: "3.20", PaidOn: "2026-12-04", InvoiceNumber: "INV-1001", Method: "card", Stripe: true}, "c-1"); err != nil {
		t.Fatal(err)
	}
	st := dig(f.bodies["PUT /api.xro/2.0/BankTransactions"], "BankTransactions", 0)
	if dig(st, "Type") != "RECEIVE" || dig(st, "BankAccount", "AccountID") != "stripe-bank" || dig(st, "LineItems", 0, "AccountCode") != "260" || dig(st, "LineAmountTypes") != "NoTax" {
		t.Errorf("surcharge: %v", st)
	}
	plan := &payoutPlan{ID: 6, StripeID: "po_1", Date: "2026-12-05", Net: 9500, FeeTotal: 500, Bank: Ref{ID: "bank"}, Fees: Ref{ID: "f", Code: "404"},
		Parts: []planPart{{Clearing: Ref{ID: "stripe-bank"}, Gross: 10000, Fee: 500}}}
	ext, err := x.payout(ctx, plan)
	if err != nil || ext != "t-1,s-1" {
		t.Fatalf("payout: %s %v", ext, err)
	}
	tr := dig(f.bodies["PUT /api.xro/2.0/BankTransfers"], "BankTransfers", 0)
	if dig(tr, "FromBankAccount", "AccountID") != "stripe-bank" || dig(tr, "ToBankAccount", "AccountID") != "bank" || dig(tr, "Amount") != 95.0 {
		t.Errorf("transfer: %v", tr)
	}
	if k := f.headers["PUT /api.xro/2.0/BankTransfers"].Get("Idempotency-Key"); k != "kajigger-payout-6-0-transfer" {
		t.Errorf("idempotency key: %q", k)
	}
	fees := dig(f.bodies["PUT /api.xro/2.0/BankTransactions"], "BankTransactions", 0)
	if dig(fees, "Type") != "SPEND" || dig(fees, "Contact", "ContactID") != "stripe-1" || dig(fees, "LineItems", 0, "UnitAmount") != 5.0 {
		t.Errorf("fees: %v", fees)
	}
}

func TestQBXML(t *testing.T) {
	cfg := &Settings{Map: map[string]Ref{"income.default": {ID: "80000001"}, "tax.2": {ID: "8000000A"}, "deposit.default": {ID: "80000005"},
		"ar": {ID: "8000000R"}, "ap": {ID: "8000000P"}, "income.surcharge": {ID: "8000000S"}}}
	x, err := invoiceAddXML(testInvoice(), "8000000C", cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"<CustomerRef><ListID>8000000C</ListID></CustomerRef><ARAccountRef><ListID>8000000R</ListID></ARAccountRef><TxnDate>2026-12-01</TxnDate><RefNumber>INV-1001</RefNumber><DueDate>2026-12-31</DueDate>",
		"<ItemSalesTaxRef><ListID>8000000A</ListID></ItemSalesTaxRef>", "<FullName>Tax</FullName>", "<FullName>Non</FullName>"}
	for _, w := range want {
		if !strings.Contains(x, w) {
			t.Errorf("invoice qbXML lacks %s:\n%s", w, x)
		}
	}
	p := &payment{ID: 3, Amount: "40.00", PaidOn: "2026-12-02", Method: "card", Stripe: true, Surcharge: "1.50", InvoiceNumber: "INV-1001"}
	if px := paymentAddXML(p, "8000000C", "1A-1", cfg); !strings.Contains(px, "</CustomerRef><ARAccountRef><ListID>8000000R</ListID></ARAccountRef><TxnDate>") ||
		!strings.Contains(px, "<DepositToAccountRef><ListID>80000005</ListID></DepositToAccountRef><AppliedToTxnAdd>") {
		t.Errorf("payment qbXML: %s", px)
	}
	sr, err := salesReceiptAddXML(p, "8000000C", cfg)
	if err != nil || !strings.Contains(sr, "<Memo>Card surcharge on the payment for INV-1001</Memo><DepositToAccountRef><ListID>80000005</ListID></DepositToAccountRef><SalesReceiptLineAdd><ItemRef><ListID>8000000S</ListID>") {
		t.Errorf("sales receipt qbXML: %s %v", sr, err)
	}
	pu := testPurchase()
	bx := billAddXML(pu, []billLine{{Account: Ref{ID: "E1"}, Amount: "300.00", Description: "Parts"}}, "8000000V", cfg)
	if !strings.Contains(bx, "<VendorRef><ListID>8000000V</ListID></VendorRef><APAccountRef><ListID>8000000P</ListID></APAccountRef><TxnDate>2026-12-02</TxnDate><DueDate>2026-12-02</DueDate><RefNumber>SO-55</RefNumber><Memo>") ||
		!strings.Contains(bx, "<ExpenseLineAdd><AccountRef><ListID>E1</ListID></AccountRef><Amount>300.00</Amount><Memo>Parts</Memo></ExpenseLineAdd>") {
		t.Errorf("bill qbXML: %s", bx)
	}
	if cc := billPaymentXML(pu, "8000000V", "B-1", Ref{ID: "CC"}, "card", cfg); !strings.Contains(cc, "<BillPaymentCreditCardAdd><PayeeEntityRef><ListID>8000000V</ListID></PayeeEntityRef><APAccountRef>") ||
		!strings.Contains(cc, "<TxnDate>2026-12-03</TxnDate><CreditCardAccountRef><ListID>CC</ListID></CreditCardAccountRef><Memo>") {
		t.Errorf("credit card bill payment: %s", cc)
	}
	if ck := billPaymentXML(pu, "8000000V", "B-1", Ref{ID: "BK"}, "bank", cfg); !strings.Contains(ck, "<BillPaymentCheckAdd>") || !strings.Contains(ck, "<BankAccountRef><ListID>BK</ListID></BankAccountRef>") {
		t.Errorf("check bill payment: %s", ck)
	}
	je := journalEntryXML(&payoutPlan{StripeID: "po_1ABCDEFGHIJKL", Date: "2026-12-05", Net: 950, FeeTotal: 50, Bank: Ref{ID: "BK"}, Fees: Ref{ID: "FE"},
		Parts: []planPart{{Clearing: Ref{ID: "CL"}, Gross: 1000, Fee: 50}}})
	if !strings.Contains(je, "<TxnDate>2026-12-05</TxnDate><RefNumber>1ABCDEFGHIJ</RefNumber><JournalDebitLine><AccountRef><ListID>BK</ListID></AccountRef><Amount>9.50</Amount>") ||
		!strings.Contains(je, "<JournalCreditLine><AccountRef><ListID>CL</ListID></AccountRef><Amount>10.00</Amount>") {
		t.Errorf("journal entry qbXML: %s", je)
	}
	c := customerAddXML(&customer{Name: "Smith & Sons <Plumbing>", Email: "a@b.example"})
	if !strings.Contains(c, "<Name>Smith &amp; Sons &lt;Plumbing&gt;</Name>") {
		t.Errorf("customer qbXML: %s", c)
	}
	rs, err := parseQBXML(`<?xml version="1.0" ?><QBXML><QBXMLMsgsRs><InvoiceAddRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="Status OK">` +
		`<InvoiceRet><TxnID>12-345</TxnID><RefNumber>INV-1001</RefNumber></InvoiceRet></InvoiceAddRs></QBXMLMsgsRs></QBXML>`)
	if err != nil || len(rs) != 1 || rs[0].err() != nil || rs[0].Rets[0].TxnID != "12-345" {
		t.Fatalf("parse: %+v %v", rs, err)
	}
	rs, _ = parseQBXML(`<QBXML><QBXMLMsgsRs><CustomerAddRs requestID="1" statusCode="3100" statusSeverity="Error" statusMessage="The name is already in use."/></QBXMLMsgsRs></QBXML>`)
	if len(rs) != 1 || rs[0].StatusCode != "3100" || rs[0].err() == nil {
		t.Errorf("error response: %+v", rs)
	}
	// Catalog records carry their accounts.
	rs, _ = parseQBXML(`<QBXML><QBXMLMsgsRs><ItemQueryRs statusCode="0" statusSeverity="Info"><ItemServiceRet><ListID>I1</ListID><FullName>Labor</FullName>` +
		`<SalesOrPurchase><AccountRef><ListID>A1</ListID></AccountRef></SalesOrPurchase></ItemServiceRet><ItemInventoryRet><ListID>I2</ListID><FullName>Drive</FullName>` +
		`<IncomeAccountRef><ListID>A2</ListID></IncomeAccountRef><COGSAccountRef><ListID>A3</ListID></COGSAccountRef></ItemInventoryRet></ItemQueryRs>` +
		`<VendorQueryRs statusCode="0" statusSeverity="Info"><VendorRet><ListID>V1</ListID><Name>Ingram</Name><Email>ar@ingram.example</Email><VendorTaxIdent>12-3456789</VendorTaxIdent></VendorRet></VendorQueryRs></QBXMLMsgsRs></QBXML>`)
	if len(rs) != 2 || rs[0].Rets[0].SalesAccount != "A1" || rs[0].Rets[1].IncomeAccount != "A2" || rs[0].Rets[1].COGSAccount != "A3" || rs[1].Rets[0].VendorTaxIdent != "12-3456789" {
		t.Errorf("catalog parse: %+v", rs)
	}
}

func TestMatching(t *testing.T) {
	if got := strings.Join(nameTokens("The Smith & Sons, L.L.C."), " "); got != "smith sons" {
		t.Errorf("tokens: %q", got)
	}
	if d, masked := taxDigits("XXXXX6789"); !masked || last4(d) != "6789" {
		t.Errorf("masked tax ID: %s %v", d, masked)
	}
	cat := []*entry{
		{Kind: "customer", ID: "1", Name: "Acme Widgets, Inc."},
		{Kind: "customer", ID: "2", Name: "Bluewater Dental", Email: "billing@bluewater.example"},
		{Kind: "customer", ID: "3", Name: "Contoso"},
		{Kind: "customer", ID: "4", Name: "Contoso Pharmacy"},
		{Kind: "vendor", ID: "5", Name: "Ingram Micro", TaxID: "XXXXX6789"},
		{Kind: "customer", ID: "6", Name: "Northwind Traders", TaxID: "12-3456789"},
	}
	mt := newMatcher(cat)
	mt.linked["3"], mt.names[99] = 99, "Contoso Ltd"
	best := func(p party) candidate {
		cs := mt.match(&p)
		if len(cs) == 0 {
			return candidate{}
		}
		return cs[0]
	}
	if c := best(party{ID: 1, Name: "Acme Widgets LLC"}); c.ID != "1" || c.Score != scoreNormName {
		t.Errorf("normalized name: %+v", c)
	}
	if c := best(party{ID: 2, Name: "Bluewater Family Dental", Emails: []string{"Billing@Bluewater.example"}}); c.ID != "2" || c.Score != scoreEmail {
		t.Errorf("email: %+v", c)
	}
	if c := best(party{ID: 3, Name: "NW Traders", TaxID: "123456789"}); c.ID != "6" || c.Score != scoreTaxID {
		t.Errorf("tax ID: %+v", c)
	}
	if c := best(party{ID: 4, Name: "Ingram", TaxID: "98-7656789"}); c.ID != "5" || c.Score != scoreTaxLast4 {
		t.Errorf("masked tax ID: %+v", c)
	}
	cs := mt.match(&party{ID: 5, Name: "Contoso"})
	if len(cs) != 2 || cs[0].ID != "3" || cs[0].Score != scoreExactName || cs[0].LinkedTo != "Contoso Ltd" || cs[1].ID != "4" || cs[1].Score >= scoreLikely {
		t.Errorf("exact name linked elsewhere, plus a similar one: %+v", cs)
	}
	if strongMatch(cs, scoreAutoLink) != nil {
		t.Error("a match already linked to another client was offered for linking by itself")
	}
	if c := best(party{ID: 7, Name: "Acme Widgets West"}); c.ID != "1" || c.Score != scoreContains || c.Score < scoreLikely {
		t.Errorf("one name contains the other: %+v", c)
	}
	if containsName(nameTokens("Apple"), nameTokens("Apple Valley Dental")) || containsName(nameTokens("Acme Widgets"), nameTokens("Widgets Acme")) {
		t.Error("contains: one word, or the same words, is not a containing name")
	}
	if c := best(party{ID: 6, Name: "Fabrikam"}); c.ID != "" {
		t.Errorf("no match expected: %+v", c)
	}
}

func TestChecklist(t *testing.T) {
	f := &facts{TaxRates: []named{{ID: 2, Name: "State (6%)"}}, PayMethods: []payMethod{{ID: 1, Name: "Visa", Kind: "card"}, {ID: 2, Name: "Net 30", Kind: "terms"}},
		Billing: billingFacts{CardEnabled: true, ACHEnabled: true, CardFeeEnabled: true, StripeKey: true}}
	cfg := &Settings{Provider: "xero", SyncFrom: "2026-12-01", SyncPayments: true, SyncPurchases: true, SyncPayouts: true, Map: map[string]Ref{}}
	cat := &catalog{byKey: map[string]*entry{"account:bank": {Kind: "account", ID: "bank", Group: "bank"}, "account:cur": {Kind: "account", ID: "cur", Group: "asset"}}, loaded: true}
	conn := &Connection{}
	left := func(ck *checklist) string { return strings.Join(ck.blocking(), " | ") }
	ck := buildChecklist(cfg, true, conn, cat, mapRows(cfg, f, cat), f, &reviewCounts{Likely: 2}, &reviewCounts{})
	if ck.Ready {
		t.Fatal("ready with nothing mapped")
	}
	for _, want := range []string{"Map invoice lines to revenue accounts", "Map tax rates", "Choose where payments are deposited", "Map Stripe payouts and fees",
		"Map purchases to expense", "Choose the accounts purchase payment methods pay from"} {
		if !strings.Contains(left(ck), want) {
			t.Errorf("checklist lacks %q: %s", want, left(ck))
		}
	}
	for _, it := range ck.Items {
		if it.Key == "customers" && (it.Required || it.Done) {
			t.Errorf("customer review: %+v", it)
		}
		if it.Key == "paid_from" && strings.Contains(it.Detail, "Net 30") {
			t.Errorf("a terms method needs no account: %s", it.Detail)
		}
	}
	m := map[string]Ref{"income.default": {ID: "r", Code: "200"}, "income.surcharge": {ID: "r", Code: "200"}, "tax.2": {ID: "T"}, "tax.0": {ID: "N"},
		"deposit.default": {ID: "bank"}, "deposit.stripe_card": {ID: "cur"}, "deposit.stripe_ach": {ID: "bank"}, "stripe.payout_bank": {ID: "bank"},
		"stripe.fees": {ID: "fee"}, "expense.default": {ID: "e"}, "paid_from.default": {ID: "bank"}, "paid_from.1": {ID: "bank"}}
	cfg.Map = m
	for _, id := range []string{"r", "fee", "e"} {
		cat.byKey["account:"+id] = &entry{Kind: "account", ID: id}
	}
	cat.byKey["tax_code:T"], cat.byKey["tax_code:N"] = &entry{Kind: "tax_code", ID: "T"}, &entry{Kind: "tax_code", ID: "N"}
	ck = buildChecklist(cfg, true, conn, cat, mapRows(cfg, f, cat), f, &reviewCounts{}, &reviewCounts{})
	if ck.Ready || left(ck) != "Use a Xero bank account for Stripe" {
		t.Errorf("Xero clearing account that is not a bank account: %s", left(ck))
	}
	m["deposit.stripe_card"] = Ref{ID: "bank"}
	ck = buildChecklist(cfg, true, conn, cat, mapRows(cfg, f, cat), f, &reviewCounts{}, &reviewCounts{})
	if !ck.Ready {
		t.Errorf("not ready: %s", left(ck))
	}
	// A mapping to something the accounting system no longer has blocks again.
	delete(cat.byKey, "account:e")
	ck = buildChecklist(cfg, true, conn, cat, mapRows(cfg, f, cat), f, &reviewCounts{}, &reviewCounts{})
	if ck.Ready || !strings.Contains(left(ck), "Map purchases") {
		t.Errorf("stale mapping: %s", left(ck))
	}
}

func TestLegacySettings(t *testing.T) {
	var s Settings
	if err := json.Unmarshal([]byte(`{"provider":"qbo","default_item":{"id":"1","name":"Services"},"deposit_account":{"id":"35"},
		"items":{"4":{"id":"9"}},"taxes":{"2":{"id":"5"},"0":{"id":""}}}`), &s); err != nil {
		t.Fatal(err)
	}
	s.normalize()
	if s.ref("income.default").ID != "1" || s.ref("deposit.default").ID != "35" || s.ref("product.4").ID != "9" || s.ref("tax.2").ID != "5" || s.has("tax.0") ||
		s.LegacyItems != nil || s.NewCustomers != "create" {
		t.Errorf("legacy settings: %+v", s)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "default_item") {
		t.Errorf("legacy fields written back: %s", b)
	}
	for _, k := range []string{"income.labor.3", "income.category.shipping & handling", "paid_from.7", "deposit.check", "tax.0", "vendor.default"} {
		if !validKey(k) {
			t.Errorf("valid key refused: %s", k)
		}
	}
	for _, k := range []string{"income.labor.x", "deposit.bitcoin", "paid_from.", "whatever"} {
		if validKey(k) {
			t.Errorf("invalid key accepted: %s", k)
		}
	}
}

// fakeStripe answers the payout and balance transaction lists.
func TestReadPayouts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/payouts":
			if r.URL.Query().Get("status") != "paid" || r.URL.Query().Get("arrival_date[gte]") == "" {
				t.Errorf("payout list query: %s", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"object":"list","has_more":false,"data":[`+
				`{"id":"po_new","object":"payout","amount":9420,"arrival_date":1764892800,"currency":"usd","automatic":true,"status":"paid"},`+
				`{"id":"po_old","object":"payout","amount":100,"arrival_date":1764806400,"currency":"usd","automatic":true,"status":"paid"},`+
				`{"id":"po_manual","object":"payout","amount":5000,"arrival_date":1764806400,"currency":"usd","automatic":false,"status":"paid"}]}`)
		case "/v1/balance_transactions":
			if r.URL.Query().Get("payout") != "po_new" {
				t.Errorf("balance transactions for %s", r.URL.Query().Get("payout"))
			}
			_, _ = io.WriteString(w, `{"object":"list","has_more":false,"data":[`+
				`{"id":"txn_1","object":"balance_transaction","amount":8000,"fee":262,"net":7738,"type":"charge","source":"ch_card"},`+
				`{"id":"txn_2","object":"balance_transaction","amount":2000,"fee":14,"net":1986,"type":"charge","source":"py_ach"},`+
				`{"id":"txn_3","object":"balance_transaction","amount":-304,"fee":0,"net":-304,"type":"stripe_fee","source":null},`+
				`{"id":"txn_4","object":"balance_transaction","amount":-9420,"fee":0,"net":-9420,"type":"payout","source":"po_new"}]}`)
		default:
			t.Errorf("unexpected Stripe request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	old := stripeBackendURL
	stripeBackendURL = srv.URL
	defer func() { stripeBackendURL = old }()
	got, err := readPayouts(context.Background(), stripeClient("sk_test_fake"), time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC),
		func(id string) bool { return id == "po_old" }, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "po_new" || got[0].Arrival != "2025-12-05" || got[0].Currency != "USD" {
		t.Fatalf("payouts: %+v", got)
	}
	parts := map[string]payoutPart{}
	var net int64
	for _, p := range got[0].Parts {
		parts[p.Bucket] = p
		net += p.Gross - p.Fee
	}
	if parts["card"].Gross != 8000 || parts["card"].Fee != 262+304 || parts["ach"].Gross != 2000 || parts["ach"].Fee != 14 || net != 9420 {
		t.Errorf("parts: %+v", got[0].Parts)
	}
	if len(got[1].Parts) != 1 || got[1].Parts[0].Gross != 5000 || got[1].Parts[0].Fee != 0 {
		t.Errorf("manual payout: %+v", got[1])
	}
}
