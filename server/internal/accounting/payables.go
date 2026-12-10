package accounting

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"kajigger/internal/app"
)

// Payables: a purchase that is ordered or received goes to the accounting system as a bill from its vendor, with
// each line on the mapped expense, cost, or asset account, plus shipping and tax lines. When the purchase is
// marked paid, a bill payment follows from the account its payment method pays from (a credit card or bank
// account); purchases on terms, or with no payment method, are paid from the "bills paid later" account. A bill
// plus a payment gives the same books as a direct expense and matches the card or bank feed in the same way.
// A canceled purchase's bill is voided (Xero, QuickBooks Desktop) or deleted (QuickBooks Online cannot void
// bills).

type vendorRec struct {
	ID                                 int64
	Name, Email, Phone, Account, TaxID string
}

type purchaseLine struct {
	Description, Quantity, UnitCost, Amount string
	ProductID                               int64
	// What the expense mapping looks at; not part of the hash.
	Category  string `json:"-"`
	Stocked   bool   `json:"-"`
	PartOrder bool   `json:"-"` // fulfills a ticket's part order
}

type purchase struct {
	ID                             int64
	Number, Reference, Date, Notes string
	VendorID                       int64
	VendorName                     string
	Subtotal, Shipping, Tax, Total string
	Currency                       string
	Lines                          []purchaseLine
	ForClient                      bool      `json:"-"` // bought for a client
	UpdatedAt                      time.Time `json:"-"`
	Paid                           bool      `json:"-"`
	PaidDate                       string    `json:"-"`
	PayMethodID                    int64     `json:"-"`
	PayMethodKind, PayMethodName   string    `json:"-"`
}

// billLine is a line of a bill: an account and an amount.
type billLine struct {
	Account     Ref
	Amount      string
	Description string
}

func loadVendor(ctx context.Context, a *app.App, id int64) (*vendorRec, error) {
	v := &vendorRec{ID: id}
	err := a.DB.QueryRow(ctx, `select name, coalesce(email, ''), coalesce(phone, ''), coalesce(account_number, ''), coalesce(tax_id, '')
		from vendors where id = $1`, id).Scan(&v.Name, &v.Email, &v.Phone, &v.Account, &v.TaxID)
	return v, err
}

func loadPurchase(ctx context.Context, a *app.App, id int64) (*purchase, error) {
	pu := &purchase{ID: id}
	var currency *string
	err := a.DB.QueryRow(ctx, `select p.po_number, coalesce(p.reference, ''), coalesce(p.order_date, p.received_date, p.created_at::date)::text, coalesce(p.notes, ''),
			coalesce(p.vendor_id, 0), coalesce(v.name, p.vendor_name, ''), p.subtotal::text, p.shipping::text, p.tax::text, p.total::text,
			p.client_id is not null, p.updated_at, p.paid, coalesce(p.paid_date, current_date)::text, coalesce(p.payment_method_id, 0),
			coalesce(pm.kind, ''), coalesce(pm.name, ''), (select upper(value->>'currency') from settings where key = 'billing')
		from purchases p
		left join vendors v on v.id = p.vendor_id
		left join purchase_payment_methods pm on pm.id = p.payment_method_id
		where p.id = $1`, id).Scan(&pu.Number, &pu.Reference, &pu.Date, &pu.Notes, &pu.VendorID, &pu.VendorName, &pu.Subtotal, &pu.Shipping, &pu.Tax,
		&pu.Total, &pu.ForClient, &pu.UpdatedAt, &pu.Paid, &pu.PaidDate, &pu.PayMethodID, &pu.PayMethodKind, &pu.PayMethodName, &currency)
	if err != nil {
		return nil, err
	}
	pu.Currency = nonEmpty(deref(currency), "USD")
	rows, err := a.DB.Query(ctx, `select pi.description, pi.quantity::text, pi.unit_cost::text, pi.amount::text, coalesce(pi.product_id, 0),
			coalesce(trim(pr.category), ''), coalesce(pr.is_stocked, false), pi.ticket_material_id is not null
		from purchase_items pi left join products pr on pr.id = pi.product_id
		where pi.purchase_id = $1 order by pi.position, pi.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l purchaseLine
		if err := rows.Scan(&l.Description, &l.Quantity, &l.UnitCost, &l.Amount, &l.ProductID, &l.Category, &l.Stocked, &l.PartOrder); err != nil {
			return nil, err
		}
		pu.Lines = append(pu.Lines, l)
	}
	return pu, rows.Err()
}

// expenseKeys are the accounts a purchase line can go to, most specific first.
func expenseKeys(pu *purchase, l purchaseLine) []string {
	var keys []string
	if l.Category != "" {
		keys = append(keys, keyExpenseCategory+categoryKey(l.Category))
	}
	if l.Stocked && !l.PartOrder {
		keys = append(keys, keyExpenseStock)
	}
	if l.PartOrder || pu.ForClient {
		keys = append(keys, keyExpenseParts)
	}
	return append(keys, keyExpenseDefault)
}

func (s *Settings) firstRef(keys ...string) Ref {
	for _, k := range keys {
		if r := s.Map[k]; r.ID != "" {
			return r
		}
	}
	return Ref{}
}

// qtyText drops a quantity's trailing zeros ("2.500" -> "2.5").
func qtyText(q string) string {
	if strings.Contains(q, ".") {
		q = strings.TrimRight(strings.TrimRight(q, "0"), ".")
	}
	return q
}

func zero(amount string) bool { return strings.Trim(strings.TrimSpace(amount), "0.-") == "" }

// billLines turns a purchase into bill lines on the mapped accounts.
func (s *Settings) billLines(pu *purchase) ([]billLine, error) {
	var out []billLine
	for _, l := range pu.Lines {
		if zero(l.Amount) {
			continue
		}
		acct := s.firstRef(expenseKeys(pu, l)...)
		if acct.ID == "" {
			return nil, missingf(keyExpenseDefault, "No account for the purchase line %q: map it, or the default for purchase lines, %s", trunc(l.Description, 60), mapHint)
		}
		desc := l.Description
		if q := qtyText(l.Quantity); q != "1" {
			desc = fmt.Sprintf("%s (%s × %s)", l.Description, q, l.UnitCost)
		}
		out = append(out, billLine{Account: acct, Amount: l.Amount, Description: desc})
	}
	for _, extra := range []struct{ amount, key, label string }{{pu.Shipping, keyExpenseShipping, "Shipping"}, {pu.Tax, keyExpenseTax, "Tax"}} {
		if zero(extra.amount) {
			continue
		}
		acct := s.firstRef(extra.key, keyExpenseDefault)
		if acct.ID == "" {
			return nil, missingf(extra.key, "No account for %s on purchases: map it, or the default for purchase lines, %s", strings.ToLower(extra.label), mapHint)
		}
		out = append(out, billLine{Account: acct, Amount: extra.amount, Description: extra.label})
	}
	if len(out) == 0 {
		return nil, errors.New("the purchase has no lines with an amount")
	}
	return out, nil
}

// paidFrom returns the account a purchase is paid from.
func (s *Settings) paidFrom(pu *purchase) (Ref, error) {
	if pu.PayMethodID != 0 && pu.PayMethodKind != "terms" {
		key := fmt.Sprint("paid_from.", pu.PayMethodID)
		if r := s.Map[key]; r.ID != "" {
			return r, nil
		}
		return Ref{}, missingf(key, "No account for the purchase payment method %q: choose the card or bank account it pays from %s", pu.PayMethodName, mapHint)
	}
	if r := s.Map[keyPaidFromDefault]; r.ID != "" {
		return r, nil
	}
	return Ref{}, missingf(keyPaidFromDefault, "No account for bills paid later: choose the bank account they are paid from %s", mapHint)
}

// vendorID returns the purchase's vendor in the accounting system, creating it when the decision or rule says so.
func (p *pusher) vendorID(ctx context.Context, pu *purchase) (string, error) {
	if pu.VendorID == 0 {
		if r := p.cfg.Map[keyVendorDefault]; r.ID != "" {
			return r.ID, nil
		}
		who := ""
		if pu.VendorName != "" {
			who = fmt.Sprintf(" (written as %q)", pu.VendorName)
		}
		return "", missingf(keyVendorDefault, "Purchase %s has no vendor on file%s: choose a vendor on the purchase, or map a vendor for such purchases %s", pu.Number, who, mapHint)
	}
	id, create, err := p.rv.target(ctx, "vendor", pu.VendorID)
	if err != nil || !create {
		return id, err
	}
	v, err := loadVendor(ctx, p.a, pu.VendorID)
	if err != nil {
		return "", err
	}
	id, name, existing, err := p.r.vendor(ctx, v)
	if err != nil {
		failed(ctx, p.a, p.provider, "vendor", v.ID, err, nil)
		return "", fmt.Errorf("vendor %s: %w", v.Name, err)
	}
	return id, p.rv.created(ctx, "vendor", v.ID, id, name, v.Email, existing)
}

func (p *pusher) pushPurchase(ctx context.Context, id int64) error {
	pu, err := loadPurchase(ctx, p.a, id)
	if err != nil {
		return err
	}
	rec, err := getRecord(ctx, p.a, p.provider, "purchase", id)
	if err != nil {
		return err
	}
	h := hashOf(pu)
	if rec != nil && rec.Status == "synced" && rec.Hash == h {
		_, err := p.a.DB.Exec(ctx, `update accounting_sync set local_updated_at = $3 where provider = $1 and entity = 'purchase' and local_id = $2`,
			p.provider, id, pu.UpdatedAt)
		return err
	}
	existing := ""
	if rec != nil {
		existing = rec.ExternalID
	}
	ctx = withRecordKey(ctx, fmt.Sprintf("%s-purchase-%d-%s", p.provider, id, h))
	lines, err := p.cfg.billLines(pu)
	if err == nil {
		var vendID string
		vendID, err = p.vendorID(ctx, pu)
		if errors.Is(err, errSkipped) {
			return nil
		}
		if err == nil {
			var extID, number string
			if extID, number, err = p.r.bill(ctx, pu, lines, vendID, existing); err == nil {
				return synced(ctx, p.a, p.provider, "purchase", id, "synced", extID, number, h, "", &pu.UpdatedAt)
			}
		}
	}
	failed(ctx, p.a, p.provider, "purchase", id, err, nil)
	return err
}

func (p *pusher) pushPurchaseVoid(ctx context.Context, id int64) error {
	rec, err := getRecord(ctx, p.a, p.provider, "purchase", id)
	if err != nil || rec == nil {
		return err
	}
	if err := p.r.voidBill(ctx, rec.ExternalID); err != nil {
		failed(ctx, p.a, p.provider, "purchase", id, fmt.Errorf("void: %w", err), nil)
		return err
	}
	return synced(ctx, p.a, p.provider, "purchase", id, "voided", "", "", "", "", nil)
}

func (p *pusher) pushBillPayment(ctx context.Context, id int64) error {
	pu, err := loadPurchase(ctx, p.a, id)
	if err != nil {
		return err
	}
	bill, err := getRecord(ctx, p.a, p.provider, "purchase", id)
	if err != nil || bill == nil || bill.ExternalID == "" {
		return err
	}
	from, err := p.cfg.paidFrom(pu)
	if err == nil {
		var vendID string
		vendID, err = p.vendorID(ctx, pu)
		if errors.Is(err, errSkipped) {
			return nil
		}
		if err == nil {
			var extID string
			if extID, err = p.r.billPayment(ctx, pu, vendID, bill.ExternalID, from, p.cat.accountGroupOf(from.ID)); err == nil {
				return synced(ctx, p.a, p.provider, "purchase_payment", id, "synced", extID, pu.Total, "", "", nil)
			}
		}
	}
	failed(ctx, p.a, p.provider, "purchase_payment", id, err, nil)
	return err
}

// billMemo is what a bill says about its purchase.
func billMemo(pu *purchase) string {
	memo := "IT-Kajigger purchase " + pu.Number
	if pu.Notes != "" {
		memo += ": " + pu.Notes
	}
	return memo
}

// billNumber is the bill's number: the vendor's invoice or order number, else the PO number.
func billNumber(pu *purchase) string { return nonEmpty(pu.Reference, pu.Number) }
