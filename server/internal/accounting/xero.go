package accounting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Xero: OAuth 2.0 and the Accounting API. Apps created since March 2026 must ask for the granular scopes below
// (bank transactions and transfers record card surcharges and Stripe payouts); older apps can set
// accounting.transactions instead in the settings.

var (
	xeroAuthURL  = "https://login.xero.com/identity/connect/authorize"
	xeroTokenURL = "https://identity.xero.com/connect/token"
	xeroAPI      = "https://api.xero.com"
)

const xeroDefaultScopes = "offline_access accounting.contacts accounting.invoices accounting.payments accounting.banktransactions accounting.settings.read"

func nowUTC() time.Time { return time.Now().UTC() }

type xero struct {
	c      *http.Client
	tenant string
	cfg    *Settings
	cat    *catalog
}

// xeroTenant returns the first organization the authorization covers.
func xeroTenant(ctx context.Context, c *http.Client) (id, name string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, xeroAPI+"/connections", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("Xero connections: %d", resp.StatusCode)
	}
	var list []struct {
		TenantID   string `json:"tenantId"`
		TenantName string `json:"tenantName"`
		TenantType string `json:"tenantType"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", "", err
	}
	for _, t := range list {
		if t.TenantType == "ORGANISATION" {
			return t.TenantID, t.TenantName, nil
		}
	}
	return "", "", errors.New("the authorization covers no Xero organization")
}

func (x *xero) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := xeroAPI + "/api.xro/2.0/" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("xero-tenant-id", x.tenant)
	if k, ok := ctx.Value(idemKey{}).(string); ok && k != "" {
		req.Header.Set("Idempotency-Key", k)
	} else if method != http.MethodGet {
		if k := requestKey(ctx, method, path, 128); k != "" {
			req.Header.Set("Idempotency-Key", k) // see idempotency.go
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := x.c.Do(req)
	if err != nil {
		return fmt.Errorf("Xero: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return errDisconnected
	case resp.StatusCode == http.StatusTooManyRequests:
		return errors.New("Xero: the rate limit was reached; it will be tried again")
	case resp.StatusCode >= 400:
		return xeroError(resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("Xero: unexpected answer: %w", err)
		}
	}
	return nil
}

func xeroError(status int, data []byte) error {
	var e struct {
		Message  string `json:"Message"`
		Detail   string `json:"Detail"`
		Elements []struct {
			ValidationErrors []struct {
				Message string `json:"Message"`
			} `json:"ValidationErrors"`
		} `json:"Elements"`
	}
	if json.Unmarshal(data, &e) == nil {
		var parts []string
		for _, el := range e.Elements {
			for _, v := range el.ValidationErrors {
				parts = append(parts, v.Message)
			}
		}
		if len(parts) > 0 {
			return errors.New("Xero: " + strings.Join(parts, "; "))
		}
		if e.Detail != "" {
			return errors.New("Xero: " + e.Detail)
		}
		if e.Message != "" {
			return errors.New("Xero: " + e.Message)
		}
	}
	return fmt.Errorf("Xero answered %d", status)
}

func (x *xero) company(ctx context.Context) (string, error) {
	var res struct {
		Organisations []struct {
			Name string `json:"Name"`
		} `json:"Organisations"`
	}
	if err := x.do(ctx, http.MethodGet, "Organisation", nil, nil, &res); err != nil {
		return "", err
	}
	if len(res.Organisations) == 0 {
		return "", errors.New("Xero returned no organization")
	}
	return res.Organisations[0].Name, nil
}

type xeroContact struct {
	ContactID string `json:"ContactID"`
	Name      string `json:"Name"`
}

// idemKey carries an Idempotency-Key for one Xero request, so a retried payout does not record twice.
type idemKey struct{}

func withIdem(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, idemKey{}, key)
}

// findContact looks a contact up by its exact name.
func (x *xero) findContact(ctx context.Context, name string) (*xeroContact, error) {
	var found struct {
		Contacts []xeroContact `json:"Contacts"`
	}
	where := `Name=="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
	if err := x.do(ctx, http.MethodGet, "Contacts", url.Values{"where": {where}}, nil, &found); err != nil {
		return nil, err
	}
	if len(found.Contacts) > 0 {
		return &found.Contacts[0], nil
	}
	return nil, nil
}

func (x *xero) createContact(ctx context.Context, ct map[string]any) (string, string, error) {
	var created struct {
		Contacts []xeroContact `json:"Contacts"`
	}
	if err := x.do(ctx, http.MethodPost, "Contacts", nil, map[string]any{"Contacts": []any{ct}}, &created); err != nil {
		return "", "", err
	}
	if len(created.Contacts) == 0 {
		return "", "", errors.New("Xero did not return the new contact")
	}
	return created.Contacts[0].ContactID, created.Contacts[0].Name, nil
}

func (x *xero) customer(ctx context.Context, c *customer) (string, string, bool, error) {
	name := trunc(c.Name, 255)
	if f, err := x.findContact(ctx, name); err != nil || f != nil {
		if f == nil {
			return "", "", false, err
		}
		return f.ContactID, f.Name, true, nil
	}
	ct := map[string]any{"Name": name}
	if c.Email != "" {
		ct["EmailAddress"] = trunc(c.Email, 255)
	}
	if c.Phone != "" {
		ct["Phones"] = []any{map[string]string{"PhoneType": "DEFAULT", "PhoneNumber": trunc(c.Phone, 50)}}
	}
	if c.Address != "" || c.City != "" {
		ct["Addresses"] = []any{map[string]string{"AddressType": "POBOX", "AddressLine1": trunc(c.Address, 500), "City": trunc(c.City, 255),
			"Region": trunc(c.State, 255), "PostalCode": trunc(c.PostalCode, 50), "Country": trunc(c.Country, 50)}}
	}
	id, got, err := x.createContact(ctx, ct)
	return id, got, false, err
}

func (x *xero) vendor(ctx context.Context, v *vendorRec) (string, string, bool, error) {
	name := trunc(v.Name, 255)
	if f, err := x.findContact(ctx, name); err != nil || f != nil {
		if f == nil {
			return "", "", false, err
		}
		return f.ContactID, f.Name, true, nil
	}
	ct := map[string]any{"Name": name}
	if v.Email != "" {
		ct["EmailAddress"] = trunc(v.Email, 255)
	}
	if v.Phone != "" {
		ct["Phones"] = []any{map[string]string{"PhoneType": "DEFAULT", "PhoneNumber": trunc(v.Phone, 50)}}
	}
	id, got, err := x.createContact(ctx, ct)
	return id, got, false, err
}

func (x *xero) invoiceBody(inv *invoice, customerID, existingID string) (map[string]any, error) {
	var lines []any
	for _, l := range inv.Lines {
		qty, price := lineValues(l)
		account, item, err := x.cfg.xeroIncome(inv, l, x.cat)
		if err != nil {
			return nil, err
		}
		li := map[string]any{"Description": trunc(l.Description, 4000), "Quantity": qty, "UnitAmount": price, "AccountCode": account}
		if item != "" {
			li["ItemCode"] = item
		}
		if t := x.cfg.ref(taxKey(l)); t.ID != "" {
			li["TaxType"] = t.ID
		} else if l.taxed() {
			return nil, missingf(taxKey(l), "No Xero tax rate for the tax on %q: map it %s", trunc(l.Description, 60), mapHint)
		}
		lines = append(lines, li)
	}
	if len(lines) == 0 {
		return nil, errors.New("the invoice has no lines")
	}
	body := map[string]any{"Type": "ACCREC", "Contact": map[string]string{"ContactID": customerID}, "InvoiceNumber": trunc(inv.Number, 255),
		"Date": inv.IssueDate, "DueDate": inv.DueDate, "Status": "AUTHORISED", "LineAmountTypes": "Exclusive", "CurrencyCode": inv.Currency,
		"LineItems": lines}
	if existingID != "" {
		body["InvoiceID"] = existingID
	}
	return body, nil
}

type xeroInvoice struct {
	InvoiceID     string      `json:"InvoiceID"`
	InvoiceNumber string      `json:"InvoiceNumber"`
	Total         json.Number `json:"Total"`
}

func (x *xero) invoice(ctx context.Context, inv *invoice, customerID, existingID string) (string, string, string, error) {
	body, err := x.invoiceBody(inv, customerID, existingID)
	if err != nil {
		return "", "", "", err
	}
	var res struct {
		Invoices []xeroInvoice `json:"Invoices"`
	}
	if err := x.do(ctx, http.MethodPost, "Invoices", nil, map[string]any{"Invoices": []any{body}}, &res); err != nil {
		return "", "", "", err
	}
	if len(res.Invoices) == 0 {
		return "", "", "", errors.New("Xero did not return the invoice")
	}
	got := res.Invoices[0]
	return got.InvoiceID, got.InvoiceNumber, totalWarning("Xero", inv.Total, string(got.Total)), nil
}

func (x *xero) void(ctx context.Context, id string) error {
	return x.do(ctx, http.MethodPost, "Invoices/"+url.PathEscape(id), nil,
		map[string]any{"Invoices": []any{map[string]string{"InvoiceID": id, "Status": "VOIDED"}}}, nil)
}

// deposit returns the Xero account a payment goes to; Xero has no Undeposited Funds, so one is required.
func (x *xero) deposit(p *payment) (Ref, error) {
	if d := x.cfg.depositRef(p); d.ID != "" {
		return d, nil
	}
	return Ref{}, missingf(depositKeys(p)[0], "No Xero account for %s payments: choose it, or the default deposit account, %s", p.Method, mapHint)
}

func (x *xero) payment(ctx context.Context, p *payment, customerID, invoiceID string) (string, error) {
	dep, err := x.deposit(p)
	if err != nil {
		return "", err
	}
	pay := map[string]any{"Invoice": map[string]string{"InvoiceID": invoiceID}, "Account": map[string]string{"AccountID": dep.ID},
		"Date": p.PaidOn, "Amount": json.Number(p.Amount)}
	if p.Ref != "" {
		pay["Reference"] = trunc(p.Ref, 255)
	}
	var res struct {
		Payments []struct {
			PaymentID string `json:"PaymentID"`
		} `json:"Payments"`
	}
	if err := x.do(ctx, http.MethodPut, "Payments", nil, map[string]any{"Payments": []any{pay}}, &res); err != nil {
		return "", err
	}
	if len(res.Payments) == 0 {
		return "", errors.New("Xero did not return the payment")
	}
	return res.Payments[0].PaymentID, nil
}

// bankTxn records "receive money" or "spend money" on a Xero bank account.
func (x *xero) bankTxn(ctx context.Context, typ, contactID, bankID, date, reference string, lines []map[string]any) (string, error) {
	txn := map[string]any{"Type": typ, "Contact": map[string]string{"ContactID": contactID}, "BankAccount": map[string]string{"AccountID": bankID},
		"Date": date, "LineAmountTypes": "NoTax", "LineItems": lines}
	if reference != "" {
		txn["Reference"] = trunc(reference, 255)
	}
	var res struct {
		BankTransactions []struct {
			BankTransactionID string `json:"BankTransactionID"`
		} `json:"BankTransactions"`
	}
	if err := x.do(ctx, http.MethodPut, "BankTransactions", nil, map[string]any{"BankTransactions": []any{txn}}, &res); err != nil {
		return "", err
	}
	if len(res.BankTransactions) == 0 {
		return "", errors.New("Xero did not return the bank transaction")
	}
	return res.BankTransactions[0].BankTransactionID, nil
}

// surcharge records a card fee as money received into the payment's (bank) account, coded to the surcharge account.
func (x *xero) surcharge(ctx context.Context, p *payment, customerID string) (string, error) {
	acct := x.cfg.ref(keySurcharge)
	if acct.ID == "" || acct.Code == "" {
		return "", missingf(keySurcharge, "No Xero revenue account (with a code) for card surcharges: map it %s", mapHint)
	}
	dep, err := x.deposit(p)
	if err != nil {
		return "", err
	}
	return x.bankTxn(withIdem(ctx, fmt.Sprint("kajigger-surcharge-", p.ID)), "RECEIVE", customerID, dep.ID, p.PaidOn, "Card fee "+p.InvoiceNumber,
		[]map[string]any{{"Description": "Card processing fee, invoice " + p.InvoiceNumber, "Quantity": 1, "UnitAmount": json.Number(p.Surcharge),
			"AccountCode": acct.Code}})
}

func (x *xero) bill(ctx context.Context, pu *purchase, lines []billLine, vendorID, existingID string) (string, string, error) {
	var ls []any
	for _, l := range lines {
		if l.Account.Code == "" {
			return "", "", missingf(keyExpenseDefault, "The Xero account %q has no code, and Xero bill lines need one: give it a code in Xero, refresh the lists, and map it again", l.Account.Name)
		}
		ls = append(ls, map[string]any{"Description": trunc(l.Description, 4000), "Quantity": 1, "UnitAmount": json.Number(l.Amount), "AccountCode": l.Account.Code})
	}
	body := map[string]any{"Type": "ACCPAY", "Contact": map[string]string{"ContactID": vendorID}, "InvoiceNumber": trunc(billNumber(pu), 255),
		"Reference": trunc(pu.Number, 255), "Date": pu.Date, "DueDate": pu.Date, "Status": "AUTHORISED", "LineAmountTypes": "NoTax",
		"CurrencyCode": pu.Currency, "LineItems": ls}
	if existingID != "" {
		body["InvoiceID"] = existingID
	}
	var res struct {
		Invoices []xeroInvoice `json:"Invoices"`
	}
	if err := x.do(ctx, http.MethodPost, "Invoices", nil, map[string]any{"Invoices": []any{body}}, &res); err != nil {
		return "", "", err
	}
	if len(res.Invoices) == 0 {
		return "", "", errors.New("Xero did not return the bill")
	}
	return res.Invoices[0].InvoiceID, res.Invoices[0].InvoiceNumber, nil
}

func (x *xero) voidBill(ctx context.Context, id string) error { return x.void(ctx, id) }

func (x *xero) billPayment(ctx context.Context, pu *purchase, vendorID, billID string, from Ref, fromGroup string) (string, error) {
	pay := map[string]any{"Invoice": map[string]string{"InvoiceID": billID}, "Account": map[string]string{"AccountID": from.ID},
		"Date": pu.PaidDate, "Amount": json.Number(pu.Total), "Reference": trunc("IT-Kajigger purchase "+pu.Number, 255)}
	var res struct {
		Payments []struct {
			PaymentID string `json:"PaymentID"`
		} `json:"Payments"`
	}
	if err := x.do(withIdem(ctx, fmt.Sprint("kajigger-billpay-", pu.ID)), http.MethodPut, "Payments", nil, map[string]any{"Payments": []any{pay}}, &res); err != nil {
		return "", err
	}
	if len(res.Payments) == 0 {
		return "", errors.New("Xero did not return the payment")
	}
	return res.Payments[0].PaymentID, nil
}

// payout records a Stripe payout: for each clearing bank account, a transfer of its net to the bank and "spend
// money" for Stripe's fees. Each request carries an idempotency key, so a retry after a partial failure does not
// record the same part twice.
func (x *xero) payout(ctx context.Context, pl *payoutPlan) (string, error) {
	var ids []string
	var stripeID string
	for i, p := range pl.Parts {
		net := p.Gross - p.Fee
		if net != 0 {
			from, to := p.Clearing, pl.Bank
			if net < 0 {
				from, to = to, from
			}
			tr := map[string]any{"FromBankAccount": map[string]string{"AccountID": from.ID}, "ToBankAccount": map[string]string{"AccountID": to.ID},
				"Amount": json.Number(money(abs(net))), "Date": pl.Date, "Reference": trunc("Stripe payout "+pl.StripeID, 255)}
			var res struct {
				BankTransfers []struct {
					BankTransferID string `json:"BankTransferID"`
				} `json:"BankTransfers"`
			}
			if err := x.do(withIdem(ctx, fmt.Sprintf("kajigger-payout-%d-%d-transfer", pl.ID, i)), http.MethodPut, "BankTransfers", nil,
				map[string]any{"BankTransfers": []any{tr}}, &res); err != nil {
				return "", err
			}
			if len(res.BankTransfers) > 0 {
				ids = append(ids, res.BankTransfers[0].BankTransferID)
			}
		}
		if p.Fee > 0 {
			if pl.Fees.Code == "" {
				return "", missingf(keyStripeFees, "The Xero account %q for Stripe fees has no code: give it one in Xero, refresh the lists, and map it again", pl.Fees.Name)
			}
			if stripeID == "" {
				var err error
				if stripeID, err = x.stripeContact(ctx); err != nil {
					return "", err
				}
			}
			id, err := x.bankTxn(withIdem(ctx, fmt.Sprintf("kajigger-payout-%d-%d-fees", pl.ID, i)), "SPEND", stripeID, p.Clearing.ID, pl.Date,
				"Stripe fees "+pl.StripeID, []map[string]any{{"Description": "Stripe fees, payout " + pl.StripeID, "Quantity": 1,
					"UnitAmount": json.Number(money(p.Fee)), "AccountCode": pl.Fees.Code}})
			if err != nil {
				return "", err
			}
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ","), nil
}

// stripeContact finds or makes the "Stripe" contact that fee transactions name.
func (x *xero) stripeContact(ctx context.Context) (string, error) {
	if f, err := x.findContact(ctx, "Stripe"); err != nil || f != nil {
		if f == nil {
			return "", err
		}
		return f.ContactID, nil
	}
	id, _, err := x.createContact(ctx, map[string]any{"Name": "Stripe"})
	return id, err
}

// catalog reads the active accounts, items, tax rates, and contacts (customers and suppliers alike).
func (x *xero) catalog(ctx context.Context) ([]entry, error) {
	var out []entry
	var accounts struct {
		Accounts []struct {
			AccountID, Code, Name, Type, Status, BankAccountType string
			EnablePaymentsToAccount                              bool
		} `json:"Accounts"`
	}
	if err := x.do(ctx, http.MethodGet, "Accounts", nil, nil, &accounts); err != nil {
		return nil, err
	}
	for _, a := range accounts.Accounts {
		if a.Status != "ACTIVE" {
			continue
		}
		detail := a.BankAccountType
		if detail == "" && a.EnablePaymentsToAccount {
			detail = "PAYMENTS"
		}
		out = append(out, entry{Kind: "account", ID: a.AccountID, Code: a.Code, Name: a.Name, Type: a.Type, Detail: detail})
	}
	var items struct {
		Items []struct {
			ItemID, Code, Name string
			SalesDetails       struct{ AccountCode string }
			PurchaseDetails    struct{ AccountCode, COGSAccountCode string }
		} `json:"Items"`
	}
	if err := x.do(ctx, http.MethodGet, "Items", nil, nil, &items); err != nil {
		return nil, err
	}
	for _, it := range items.Items {
		out = append(out, entry{Kind: "item", ID: it.ItemID, Code: it.Code, Name: nonEmpty(it.Name, it.Code), AccountID: it.SalesDetails.AccountCode,
			ExpenseAccountID: nonEmpty(it.PurchaseDetails.COGSAccountCode, it.PurchaseDetails.AccountCode)})
	}
	var taxes struct {
		TaxRates []struct {
			Name, TaxType, Status string
			CanApplyToRevenue     bool
		} `json:"TaxRates"`
	}
	if err := x.do(ctx, http.MethodGet, "TaxRates", nil, nil, &taxes); err != nil {
		return nil, err
	}
	for _, t := range taxes.TaxRates {
		if t.Status == "ACTIVE" && t.CanApplyToRevenue {
			out = append(out, entry{Kind: "tax_code", ID: t.TaxType, Name: t.Name})
		}
	}
	// Contacts come in pages; read until a page is empty.
	for page := 1; page <= 500; page++ {
		var contacts struct {
			Contacts []struct {
				ContactID, Name, EmailAddress, TaxNumber string
			} `json:"Contacts"`
		}
		q := url.Values{"page": {fmt.Sprint(page)}, "pageSize": {"1000"}, "where": {`ContactStatus=="ACTIVE"`}}
		if err := x.do(ctx, http.MethodGet, "Contacts", q, nil, &contacts); err != nil {
			return nil, err
		}
		if len(contacts.Contacts) == 0 {
			break
		}
		for _, c := range contacts.Contacts {
			out = append(out, entry{Kind: "contact", ID: c.ContactID, Name: c.Name, Email: c.EmailAddress, TaxID: c.TaxNumber})
		}
	}
	return out, nil
}

// nonEmpty returns the first value that is not empty.
func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
