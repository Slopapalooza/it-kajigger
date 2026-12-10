package accounting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// QuickBooks Online: OAuth 2.0 and the Accounting API (minor version 75, the lowest Intuit accepts since August 2025).

var (
	qboAuthURL    = "https://appcenter.intuit.com/connect/oauth2"
	qboTokenURL   = "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer"
	qboAPI        = "https://quickbooks.api.intuit.com"
	qboSandboxAPI = "https://sandbox-quickbooks.api.intuit.com"
)

func qboBase(sandbox bool) string {
	if sandbox {
		return qboSandboxAPI
	}
	return qboAPI
}

type qbo struct {
	c     *http.Client
	base  string
	realm string
	cfg   *Settings
}

func (q *qbo) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if query == nil {
		query = url.Values{}
	}
	query.Set("minorversion", "75")
	if method == http.MethodPost {
		// QuickBooks Online answers a repeated requestid with the original response (see idempotency.go).
		if k := requestKey(ctx, method, path+"?"+query.Get("operation"), 50); k != "" {
			query.Set("requestid", k)
		}
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, q.base+"/v3/company/"+url.PathEscape(q.realm)+"/"+path+"?"+query.Encode(), rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := q.c.Do(req)
	if err != nil {
		return fmt.Errorf("QuickBooks Online: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errDisconnected
	case resp.StatusCode == http.StatusTooManyRequests:
		return errors.New("QuickBooks Online: too many requests; it will be tried again")
	case resp.StatusCode >= 400:
		return qboError(resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("QuickBooks Online: unexpected answer: %w", err)
		}
	}
	return nil
}

func qboError(status int, data []byte) error {
	var f struct {
		Fault struct {
			Error []struct {
				Message string `json:"Message"`
				Detail  string `json:"Detail"`
				Code    string `json:"code"`
			} `json:"Error"`
		} `json:"Fault"`
	}
	if json.Unmarshal(data, &f) == nil && len(f.Fault.Error) > 0 {
		var parts []string
		for _, e := range f.Fault.Error {
			p := e.Message
			if e.Detail != "" && e.Detail != e.Message {
				p += ": " + e.Detail
			}
			parts = append(parts, p)
		}
		return errors.New("QuickBooks Online: " + strings.Join(parts, "; "))
	}
	return fmt.Errorf("QuickBooks Online answered %d", status)
}

// qboQuote escapes a value for a QuickBooks query string literal.
func qboQuote(s string) string { return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) }

func (q *qbo) query(ctx context.Context, sql string, out any) error {
	return q.do(ctx, http.MethodGet, "query", url.Values{"query": {sql}}, nil, out)
}

type qboRef struct {
	Value string `json:"value"`
	Name  string `json:"name,omitempty"`
}

func (q *qbo) company(ctx context.Context) (string, error) {
	var res struct {
		CompanyInfo struct {
			CompanyName string `json:"CompanyName"`
		} `json:"CompanyInfo"`
	}
	err := q.do(ctx, http.MethodGet, "companyinfo/"+url.PathEscape(q.realm), nil, nil, &res)
	return res.CompanyInfo.CompanyName, err
}

// qboFind looks a customer or vendor up by its exact display name.
func (q *qbo) qboFind(ctx context.Context, entity, name string) (id, display string, err error) {
	var found struct {
		QueryResponse map[string]json.RawMessage `json:"QueryResponse"`
	}
	if err := q.query(ctx, "select Id, DisplayName from "+entity+" where DisplayName = '"+qboQuote(name)+"'", &found); err != nil {
		return "", "", err
	}
	var list []struct {
		ID          string `json:"Id"`
		DisplayName string `json:"DisplayName"`
	}
	if raw, ok := found.QueryResponse[entity]; ok {
		if err := json.Unmarshal(raw, &list); err != nil {
			return "", "", fmt.Errorf("QuickBooks Online: unexpected %s list: %w", entity, err)
		}
	}
	if len(list) > 0 {
		return list[0].ID, list[0].DisplayName, nil
	}
	return "", "", nil
}

func (q *qbo) customer(ctx context.Context, c *customer) (string, string, bool, error) {
	name := trunc(c.Name, 100)
	if id, display, err := q.qboFind(ctx, "Customer", name); err != nil || id != "" {
		return id, display, id != "", err
	}
	body := map[string]any{"DisplayName": name, "CompanyName": name}
	if c.Email != "" {
		body["PrimaryEmailAddr"] = map[string]string{"Address": trunc(c.Email, 100)}
	}
	if c.Phone != "" {
		body["PrimaryPhone"] = map[string]string{"FreeFormNumber": trunc(c.Phone, 30)}
	}
	if c.Address != "" || c.City != "" {
		body["BillAddr"] = map[string]string{"Line1": trunc(c.Address, 500), "City": trunc(c.City, 255), "CountrySubDivisionCode": trunc(c.State, 255),
			"PostalCode": trunc(c.PostalCode, 30), "Country": trunc(c.Country, 255)}
	}
	var created struct {
		Customer struct {
			ID          string `json:"Id"`
			DisplayName string `json:"DisplayName"`
		} `json:"Customer"`
	}
	err := q.do(ctx, http.MethodPost, "customer", nil, body, &created)
	return created.Customer.ID, created.Customer.DisplayName, false, err
}

func (q *qbo) vendor(ctx context.Context, v *vendorRec) (string, string, bool, error) {
	name := trunc(v.Name, 100)
	if id, display, err := q.qboFind(ctx, "Vendor", name); err != nil || id != "" {
		return id, display, id != "", err
	}
	body := map[string]any{"DisplayName": name, "CompanyName": name}
	if v.Email != "" {
		body["PrimaryEmailAddr"] = map[string]string{"Address": trunc(v.Email, 100)}
	}
	if v.Phone != "" {
		body["PrimaryPhone"] = map[string]string{"FreeFormNumber": trunc(v.Phone, 30)}
	}
	if v.Account != "" {
		body["AcctNum"] = trunc(v.Account, 100)
	}
	var created struct {
		Vendor struct {
			ID          string `json:"Id"`
			DisplayName string `json:"DisplayName"`
		} `json:"Vendor"`
	}
	err := q.do(ctx, http.MethodPost, "vendor", nil, body, &created)
	return created.Vendor.ID, created.Vendor.DisplayName, false, err
}

// lineValues returns the quantity and unit price to send: the line's own when they multiply to its amount, otherwise
// 1 times the amount (so a rounded amount never fails the accounting system's check).
func lineValues(l line) (qty, price json.Number) {
	q, err1 := strconv.ParseFloat(l.Quantity, 64)
	p, err2 := strconv.ParseFloat(l.UnitPrice, 64)
	a, err3 := strconv.ParseFloat(l.Amount, 64)
	if err1 == nil && err2 == nil && err3 == nil && math.Abs(q*p-a) < 0.005 {
		return json.Number(l.Quantity), json.Number(l.UnitPrice)
	}
	return json.Number("1"), json.Number(l.Amount)
}

// totalWarning notes when the accounting system's total differs from the invoice's (usually a tax mapping).
func totalWarning(system, ours, theirs string) string {
	a, err1 := strconv.ParseFloat(ours, 64)
	b, err2 := strconv.ParseFloat(theirs, 64)
	if err1 != nil || err2 != nil || math.Abs(a-b) < 0.005 {
		return ""
	}
	return fmt.Sprintf("%s computed a total of %.2f; the invoice's total is %.2f. Check the tax mapping.", system, b, a)
}

// taxCode returns a line's QuickBooks Online tax code: TAX or NON with US sales tax, otherwise the mapped code.
func (q *qbo) taxCode(l line) (string, error) {
	if q.cfg.USSalesTax {
		if l.taxed() {
			return "TAX", nil
		}
		return "NON", nil
	}
	t := q.cfg.ref(taxKey(l))
	if t.ID == "" {
		return "", missingf(taxKey(l), "No QuickBooks tax code for the tax on %q: map it %s", trunc(l.Description, 60), mapHint)
	}
	return t.ID, nil
}

func (q *qbo) invoiceBody(inv *invoice, customerID string) (map[string]any, error) {
	var lines []any
	var txnTax *Ref
	for _, l := range inv.Lines {
		item, err := q.cfg.incomeRef("qbo", inv, l)
		if err != nil {
			return nil, err
		}
		qty, price := lineValues(l)
		code, err := q.taxCode(l)
		if err != nil {
			return nil, err
		}
		if q.cfg.USSalesTax && l.taxed() && txnTax == nil {
			if t := q.cfg.ref(taxKey(l)); t.ID != "" {
				txnTax = &t
			}
		}
		detail := map[string]any{"ItemRef": qboRef{Value: item.ID, Name: item.Name}, "Qty": qty, "UnitPrice": price, "TaxCodeRef": qboRef{Value: code}}
		lines = append(lines, map[string]any{"DetailType": "SalesItemLineDetail", "Amount": json.Number(l.Amount),
			"Description": trunc(l.Description, 4000), "SalesItemLineDetail": detail})
	}
	if len(lines) == 0 {
		return nil, errors.New("the invoice has no lines")
	}
	body := map[string]any{"CustomerRef": qboRef{Value: customerID}, "DocNumber": trunc(inv.Number, 21), "TxnDate": inv.IssueDate,
		"DueDate": inv.DueDate, "Line": lines}
	if inv.Notes != "" {
		body["CustomerMemo"] = map[string]string{"value": trunc(inv.Notes, 1000)}
	}
	if txnTax != nil {
		body["TxnTaxDetail"] = map[string]any{"TxnTaxCodeRef": qboRef{Value: txnTax.ID}}
	}
	return body, nil
}

type qboTxn struct {
	ID        string      `json:"Id"`
	SyncToken string      `json:"SyncToken"`
	DocNumber string      `json:"DocNumber"`
	TotalAmt  json.Number `json:"TotalAmt"`
}

// current reads a transaction's SyncToken (entity "Invoice" or "Bill").
func (q *qbo) current(ctx context.Context, entity, id string) (*qboTxn, error) {
	var cur map[string]json.RawMessage
	if err := q.do(ctx, http.MethodGet, strings.ToLower(entity)+"/"+url.PathEscape(id), nil, nil, &cur); err != nil {
		return nil, err
	}
	var t qboTxn
	if raw, ok := cur[entity]; ok {
		if err := json.Unmarshal(raw, &t); err != nil {
			return nil, fmt.Errorf("QuickBooks Online: unexpected %s: %w", entity, err)
		}
	}
	return &t, nil
}

func (q *qbo) invoice(ctx context.Context, inv *invoice, customerID, existingID string) (string, string, string, error) {
	body, err := q.invoiceBody(inv, customerID)
	if err != nil {
		return "", "", "", err
	}
	if existingID != "" {
		cur, err := q.current(ctx, "Invoice", existingID)
		if err != nil {
			return "", "", "", err
		}
		body["Id"], body["SyncToken"], body["sparse"] = existingID, cur.SyncToken, true
	}
	var res struct {
		Invoice qboTxn `json:"Invoice"`
	}
	if err := q.do(ctx, http.MethodPost, "invoice", nil, body, &res); err != nil {
		return "", "", "", err
	}
	return res.Invoice.ID, res.Invoice.DocNumber, totalWarning("QuickBooks Online", inv.Total, string(res.Invoice.TotalAmt)), nil
}

func (q *qbo) void(ctx context.Context, id string) error {
	cur, err := q.current(ctx, "Invoice", id)
	if err != nil {
		return err
	}
	return q.do(ctx, http.MethodPost, "invoice", url.Values{"operation": {"void"}}, map[string]any{"Id": id, "SyncToken": cur.SyncToken}, nil)
}

func (q *qbo) payment(ctx context.Context, p *payment, customerID, invoiceID string) (string, error) {
	body := map[string]any{"CustomerRef": qboRef{Value: customerID}, "TotalAmt": json.Number(p.Amount), "TxnDate": p.PaidOn,
		"Line": []any{map[string]any{"Amount": json.Number(p.Amount), "LinkedTxn": []any{map[string]string{"TxnId": invoiceID, "TxnType": "Invoice"}}}}}
	if p.Ref != "" {
		body["PaymentRefNum"] = trunc(p.Ref, 21)
	}
	if d := q.cfg.depositRef(p); d.ID != "" {
		body["DepositToAccountRef"] = qboRef{Value: d.ID}
	}
	var res struct {
		Payment qboTxn `json:"Payment"`
	}
	err := q.do(ctx, http.MethodPost, "payment", nil, body, &res)
	return res.Payment.ID, err
}

// surcharge records a card fee as a sales receipt of the surcharge item, deposited with its payment.
func (q *qbo) surcharge(ctx context.Context, p *payment, customerID string) (string, error) {
	item := q.cfg.ref(keySurcharge)
	if item.ID == "" {
		return "", missingf(keySurcharge, "No QuickBooks item for card surcharges: map it %s", mapHint)
	}
	code := "NON"
	if !q.cfg.USSalesTax {
		t := q.cfg.ref("tax.0")
		if t.ID == "" {
			return "", missingf("tax.0", "No QuickBooks tax code for lines without tax: map it %s", mapHint)
		}
		code = t.ID
	}
	body := map[string]any{"CustomerRef": qboRef{Value: customerID}, "TxnDate": p.PaidOn,
		"PrivateNote": "Card surcharge on the payment for " + p.InvoiceNumber,
		"Line": []any{map[string]any{"DetailType": "SalesItemLineDetail", "Amount": json.Number(p.Surcharge),
			"Description": "Card processing fee, invoice " + p.InvoiceNumber,
			"SalesItemLineDetail": map[string]any{"ItemRef": qboRef{Value: item.ID, Name: item.Name}, "Qty": 1, "UnitPrice": json.Number(p.Surcharge),
				"TaxCodeRef": qboRef{Value: code}}}}}
	if d := q.cfg.depositRef(p); d.ID != "" {
		body["DepositToAccountRef"] = qboRef{Value: d.ID}
	}
	var res struct {
		SalesReceipt qboTxn `json:"SalesReceipt"`
	}
	err := q.do(ctx, http.MethodPost, "salesreceipt", nil, body, &res)
	return res.SalesReceipt.ID, err
}

func (q *qbo) bill(ctx context.Context, pu *purchase, lines []billLine, vendorID, existingID string) (string, string, error) {
	var ls []any
	for _, l := range lines {
		ls = append(ls, map[string]any{"DetailType": "AccountBasedExpenseLineDetail", "Amount": json.Number(l.Amount), "Description": trunc(l.Description, 4000),
			"AccountBasedExpenseLineDetail": map[string]any{"AccountRef": qboRef{Value: l.Account.ID}}})
	}
	body := map[string]any{"VendorRef": qboRef{Value: vendorID}, "TxnDate": pu.Date, "DueDate": pu.Date, "DocNumber": trunc(billNumber(pu), 21),
		"PrivateNote": trunc(billMemo(pu), 4000), "Line": ls}
	if ap := q.cfg.ref(keyAP); ap.ID != "" {
		body["APAccountRef"] = qboRef{Value: ap.ID}
	}
	if existingID != "" {
		cur, err := q.current(ctx, "Bill", existingID)
		if err != nil {
			return "", "", err
		}
		body["Id"], body["SyncToken"], body["sparse"] = existingID, cur.SyncToken, true
	}
	var res struct {
		Bill qboTxn `json:"Bill"`
	}
	if err := q.do(ctx, http.MethodPost, "bill", nil, body, &res); err != nil {
		return "", "", err
	}
	return res.Bill.ID, res.Bill.DocNumber, nil
}

// voidBill deletes the bill: QuickBooks Online has no void for bills.
func (q *qbo) voidBill(ctx context.Context, id string) error {
	cur, err := q.current(ctx, "Bill", id)
	if err != nil {
		return err
	}
	return q.do(ctx, http.MethodPost, "bill", url.Values{"operation": {"delete"}}, map[string]any{"Id": id, "SyncToken": cur.SyncToken}, nil)
}

func (q *qbo) billPayment(ctx context.Context, pu *purchase, vendorID, billID string, from Ref, fromGroup string) (string, error) {
	body := map[string]any{"VendorRef": qboRef{Value: vendorID}, "TxnDate": pu.PaidDate, "TotalAmt": json.Number(pu.Total),
		"PrivateNote": trunc("IT-Kajigger purchase "+pu.Number, 4000),
		"Line":        []any{map[string]any{"Amount": json.Number(pu.Total), "LinkedTxn": []any{map[string]string{"TxnId": billID, "TxnType": "Bill"}}}}}
	if fromGroup == "card" {
		body["PayType"] = "CreditCard"
		body["CreditCardPayment"] = map[string]any{"CCAccountRef": qboRef{Value: from.ID}}
	} else {
		body["PayType"] = "Check"
		body["CheckPayment"] = map[string]any{"BankAccountRef": qboRef{Value: from.ID}}
	}
	if ap := q.cfg.ref(keyAP); ap.ID != "" {
		body["APAccountRef"] = qboRef{Value: ap.ID}
	}
	var res struct {
		BillPayment qboTxn `json:"BillPayment"`
	}
	err := q.do(ctx, http.MethodPost, "billpayment", nil, body, &res)
	return res.BillPayment.ID, err
}

func (q *qbo) payout(ctx context.Context, pl *payoutPlan) (string, error) {
	var ls []any
	for _, l := range pl.journal() {
		side := "Credit"
		if l.Debit {
			side = "Debit"
		}
		ls = append(ls, map[string]any{"DetailType": "JournalEntryLineDetail", "Amount": json.Number(money(l.Cents)), "Description": l.Memo,
			"JournalEntryLineDetail": map[string]any{"PostingType": side, "AccountRef": qboRef{Value: l.Account.ID}}})
	}
	body := map[string]any{"TxnDate": pl.Date, "DocNumber": trunc(pl.StripeID, 21), "PrivateNote": "Stripe payout " + pl.StripeID, "Line": ls}
	var res struct {
		JournalEntry qboTxn `json:"JournalEntry"`
	}
	err := q.do(ctx, http.MethodPost, "journalentry", nil, body, &res)
	return res.JournalEntry.ID, err
}

// queryAll pages through a query, 1000 records at a time.
func (q *qbo) queryAll(ctx context.Context, entity, where string, each func(json.RawMessage) error) error {
	for start := 1; start < 200000; start += 1000 {
		var res struct {
			QueryResponse map[string]json.RawMessage `json:"QueryResponse"`
		}
		if err := q.query(ctx, fmt.Sprintf("select * from %s %s startposition %d maxresults 1000", entity, where, start), &res); err != nil {
			return err
		}
		var list []json.RawMessage
		if raw, ok := res.QueryResponse[entity]; ok {
			if err := json.Unmarshal(raw, &list); err != nil {
				return fmt.Errorf("QuickBooks Online: unexpected %s list: %w", entity, err)
			}
		}
		for _, r := range list {
			if err := each(r); err != nil {
				return err
			}
		}
		if len(list) < 1000 {
			return nil
		}
	}
	return nil
}

type qboCatalogRec struct {
	ID                 string `json:"Id"`
	Name               string `json:"Name"`
	DisplayName        string `json:"DisplayName"`
	FullyQualifiedName string `json:"FullyQualifiedName"`
	AcctNum            string `json:"AcctNum"`
	AccountType        string `json:"AccountType"`
	AccountSubType     string `json:"AccountSubType"`
	Type               string `json:"Type"`
	TaxIdentifier      string `json:"TaxIdentifier"`
	PrimaryEmailAddr   struct {
		Address string `json:"Address"`
	} `json:"PrimaryEmailAddr"`
	ParentRef         *qboRef `json:"ParentRef"`
	IncomeAccountRef  *qboRef `json:"IncomeAccountRef"`
	ExpenseAccountRef *qboRef `json:"ExpenseAccountRef"`
}

func refValue(r *qboRef) string {
	if r == nil {
		return ""
	}
	return r.Value
}

// catalog reads the active accounts, items, tax codes, customers, and vendors.
func (q *qbo) catalog(ctx context.Context) ([]entry, error) {
	var out []entry
	read := func(entity, kind string, fn func(r qboCatalogRec) *entry) error {
		return q.queryAll(ctx, entity, "where Active = true", func(raw json.RawMessage) error {
			var r qboCatalogRec
			if err := json.Unmarshal(raw, &r); err != nil {
				return fmt.Errorf("QuickBooks Online: unexpected %s: %w", entity, err)
			}
			if e := fn(r); e != nil {
				e.Kind = kind
				out = append(out, *e)
			}
			return nil
		})
	}
	if err := read("Account", "account", func(r qboCatalogRec) *entry {
		return &entry{ID: r.ID, Name: nonEmpty(r.FullyQualifiedName, r.Name), Code: r.AcctNum, Type: r.AccountType, Detail: r.AccountSubType}
	}); err != nil {
		return nil, err
	}
	if err := read("Item", "item", func(r qboCatalogRec) *entry {
		if r.Type == "Category" {
			return nil
		}
		return &entry{ID: r.ID, Name: nonEmpty(r.FullyQualifiedName, r.Name), Type: r.Type, AccountID: refValue(r.IncomeAccountRef),
			ExpenseAccountID: refValue(r.ExpenseAccountRef)}
	}); err != nil {
		return nil, err
	}
	if err := read("TaxCode", "tax_code", func(r qboCatalogRec) *entry { return &entry{ID: r.ID, Name: r.Name} }); err != nil {
		return nil, err
	}
	if err := read("Customer", "customer", func(r qboCatalogRec) *entry {
		parent := ""
		if r.ParentRef != nil {
			parent = r.ParentRef.Name
		}
		return &entry{ID: r.ID, Name: nonEmpty(r.FullyQualifiedName, r.DisplayName), Email: r.PrimaryEmailAddr.Address, Parent: parent}
	}); err != nil {
		return nil, err
	}
	if err := read("Vendor", "vendor", func(r qboCatalogRec) *entry {
		return &entry{ID: r.ID, Name: r.DisplayName, Email: r.PrimaryEmailAddr.Address, TaxID: r.TaxIdentifier, Code: r.AcctNum}
	}); err != nil {
		return nil, err
	}
	return out, nil
}
