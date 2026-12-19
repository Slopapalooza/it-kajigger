package accounting

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// The records sent to the accounting system, read from the billing tables. Amounts stay decimal text as the
// database holds them, so nothing is rounded on the way.

type customer struct {
	ID                                        int64
	Name, Email, Phone                        string
	Address, City, State, PostalCode, Country string
}

type line struct {
	Description                            string
	Quantity, UnitPrice, Amount, TaxAmount string
	ProductID, TaxRateID                   int64
	// What the income mapping looks at. Not part of the hash: a mapping change never sends an invoice again.
	Kind        string `json:"-"` // item | time | material
	WorkTypeID  int64  `json:"-"`
	WorkType    string `json:"-"`
	Product     string `json:"-"`
	ProductKind string `json:"-"` // service | part
	Category    string `json:"-"`
}

type invoice struct {
	ID, ClientID               int64
	Number, IssueDate, DueDate string
	Currency, Notes            string
	Subtotal, TaxTotal, Total  string
	Lines                      []line
	UpdatedAt                  time.Time `json:"-"`
	Source                     string    `json:"-"` // recurring (agreement or recurring invoice) | project (from a quote) | ""
}

type payment struct {
	ID, InvoiceID, ClientID     int64
	Amount, PaidOn, Method, Ref string
	Stripe                      bool   // paid online through Stripe
	Surcharge                   string // the card fee collected on top, less its refunded share
	InvoiceNumber               string
}

func loadCustomer(ctx context.Context, a *app.App, id int64) (*customer, error) {
	c := &customer{ID: id}
	err := a.DB.QueryRow(ctx, `select name, coalesce(nullif(billing_email::text, ''), email, ''), coalesce(phone, ''), coalesce(address, ''), coalesce(city, ''),
			coalesce(state, ''), coalesce(postal_code, ''), coalesce(country, '')
		from clients where id = $1`, id).Scan(&c.Name, &c.Email, &c.Phone, &c.Address, &c.City, &c.State, &c.PostalCode, &c.Country)
	return c, err
}

func loadInvoice(ctx context.Context, a *app.App, id int64) (*invoice, error) {
	inv := &invoice{ID: id}
	err := a.DB.QueryRow(ctx, `select client_id, prefix || number, issue_date::text, due_date::text, upper(currency), coalesce(notes, ''),
			subtotal::text, tax_total::text, total::text, updated_at,
			case when agreement_id is not null or recurring_id is not null then 'recurring' when quote_id is not null then 'project' else '' end
		from invoices where id = $1`, id).Scan(&inv.ClientID, &inv.Number, &inv.IssueDate, &inv.DueDate, &inv.Currency, &inv.Notes,
		&inv.Subtotal, &inv.TaxTotal, &inv.Total, &inv.UpdatedAt, &inv.Source)
	if err != nil {
		return nil, err
	}
	rows, err := a.DB.Query(ctx, `select it.description, it.quantity::text, it.unit_price::text, it.amount::text, it.tax_amount::text,
			coalesce(it.product_id, 0), coalesce(it.tax_rate_id, 0), it.kind, coalesce(it.work_type_id, 0), coalesce(wt.name, ''),
			coalesce(p.name, ''), coalesce(p.kind, ''), coalesce(trim(p.category), '')
		from invoice_items it
		left join work_types wt on wt.id = it.work_type_id
		left join products p on p.id = it.product_id
		where it.invoice_id = $1 order by it.position, it.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l line
		if err := rows.Scan(&l.Description, &l.Quantity, &l.UnitPrice, &l.Amount, &l.TaxAmount, &l.ProductID, &l.TaxRateID, &l.Kind,
			&l.WorkTypeID, &l.WorkType, &l.Product, &l.ProductKind, &l.Category); err != nil {
			return nil, err
		}
		inv.Lines = append(inv.Lines, l)
	}
	return inv, rows.Err()
}

func loadPayment(ctx context.Context, a *app.App, id int64) (*payment, error) {
	p := &payment{ID: id}
	err := a.DB.QueryRow(ctx, `select y.invoice_id, y.client_id, (y.amount - y.refunded_amount)::text, y.paid_at::date::text /* the business time zone's date (the connection's TimeZone) */, y.method,
			coalesce(y.reference, ''), y.stripe_payment_intent_id is not null,
			(y.fee_amount - round(y.fee_amount * y.refunded_amount / y.amount, 2))::text, i.prefix || i.number
		from payments y join invoices i on i.id = y.invoice_id where y.id = $1`, id).Scan(&p.InvoiceID, &p.ClientID, &p.Amount, &p.PaidOn, &p.Method,
		&p.Ref, &p.Stripe, &p.Surcharge, &p.InvoiceNumber)
	return p, err
}

// hash identifies what a record looks like when sent; a change to it (not a payment) sends it again.
func hashOf(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

func (inv *invoice) hash() string { return hashOf(inv) }

// taxed reports whether a line carries tax.
func (l line) taxed() bool { return l.TaxRateID != 0 && l.TaxAmount != "0.00" && l.TaxAmount != "0" }

// ---------------------------------------------------------------- sync records

type record struct {
	Status, ExternalID, ExternalNumber, Hash string
	LocalUpdatedAt                           *time.Time
	Attempts                                 int
}

func getRecord(ctx context.Context, a *app.App, provider, entity string, id int64) (*record, error) {
	r := &record{}
	var ext, num, hash *string
	err := a.DB.QueryRow(ctx, `select status, external_id, external_number, hash, local_updated_at, attempts from accounting_sync
		where provider = $1 and entity = $2 and local_id = $3`, provider, entity, id).Scan(&r.Status, &ext, &num, &hash, &r.LocalUpdatedAt, &r.Attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.ExternalID, r.ExternalNumber, r.Hash = deref(ext), deref(num), deref(hash)
	return r, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nullIf(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// synced records a successful push.
func synced(ctx context.Context, a *app.App, provider, entity string, id int64, status, extID, extNumber, hash, warning string, localUpdated *time.Time) error {
	// The remote record exists now; record that even if the request or the server is shutting down.
	ctx = context.WithoutCancel(ctx)
	_, err := a.DB.Exec(ctx, `insert into accounting_sync(provider, entity, local_id, status, external_id, external_number, hash, warning,
			local_updated_at, error, missing, attempts, next_try_at, synced_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,null,null,0,null,now(),now())
		on conflict (provider, entity, local_id) do update set status = excluded.status,
			external_id = coalesce(excluded.external_id, accounting_sync.external_id),
			external_number = coalesce(excluded.external_number, accounting_sync.external_number),
			hash = coalesce(excluded.hash, accounting_sync.hash), warning = excluded.warning,
			local_updated_at = coalesce(excluded.local_updated_at, accounting_sync.local_updated_at),
			error = null, missing = null, attempts = 0, next_try_at = null, sending_at = null, synced_at = now(), updated_at = now()`,
		provider, entity, id, status, nullIf(extID), nullIf(extNumber), nullIf(hash), nullIf(warning), localUpdated)
	return err
}

// backoff is the wait before automatic retry number n; after the last one a failure waits for a manual retry.
var backoff = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 12 * time.Hour}

// failed records a failed push and when to try again. A failure that waits for a mapping or link keeps what it
// waits for and is tried again when that changes, not on a timer.
func failed(ctx context.Context, a *app.App, provider, entity string, id int64, cause error, localUpdated *time.Time) {
	ctx = context.WithoutCancel(ctx)
	msg := trunc(cause.Error(), 1000)
	miss := missingKey(cause)
	var attempts int
	_ = a.DB.QueryRow(ctx, `select attempts from accounting_sync where provider = $1 and entity = $2 and local_id = $3`,
		provider, entity, id).Scan(&attempts)
	attempts++
	var next *time.Time
	if attempts <= len(backoff) && miss == "" {
		t := time.Now().Add(backoff[attempts-1])
		next = &t
	}
	// A client or vendor set to "create new" keeps that decision when creating it fails; the error shows beside it.
	_, err := a.DB.Exec(ctx, `insert into accounting_sync(provider, entity, local_id, status, error, missing, attempts, next_try_at, local_updated_at, updated_at)
		values($1,$2,$3,'failed',$4,$5,$6,$7,$8,now())
		on conflict (provider, entity, local_id) do update set
			status = case when accounting_sync.status = 'create' then 'create' else 'failed' end, error = excluded.error, missing = excluded.missing,
			attempts = excluded.attempts, next_try_at = excluded.next_try_at,
			local_updated_at = coalesce(excluded.local_updated_at, accounting_sync.local_updated_at), updated_at = now()`,
		provider, entity, id, msg, nullIf(miss), attempts, next, localUpdated)
	if err != nil {
		slog.Warn("record accounting failure", "entity", entity, "id", id, "err", err)
	}
}

// ---------------------------------------------------------------- what to send

// work lists what a provider still needs to receive.
type work struct {
	Invoices, Voids, Payments, Surcharges []int64
	Purchases, PurchaseVoids, BillPays    []int64
	Payouts                               []int64
}

func (w *work) count() int {
	return len(w.Invoices) + len(w.Voids) + len(w.Payments) + len(w.Surcharges) + len(w.Purchases) + len(w.PurchaseVoids) + len(w.BillPays) + len(w.Payouts)
}

// due is a record never sent, or one that failed and is due for a retry.
// A record marked in flight (QuickBooks Desktop, sending_at) is never due: its answer is awaited or looked up first.
const due = `(s.local_id is null or (s.status = 'failed' and s.next_try_at <= now() and s.sending_at is null))`

func pending(ctx context.Context, a *app.App, provider string, cfg *Settings, limit int) (*work, error) {
	w := &work{}
	from := cfg.syncFrom()
	ids := func(sql string, args ...any) ([]int64, error) {
		rows, err := a.DB.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	// Records of skipped clients and vendors are never sent.
	skippedClient := func(col string) string {
		return `not exists (select 1 from accounting_sync k where k.provider = $1 and k.entity = 'client' and k.local_id = ` + col + ` and k.status = 'skipped')`
	}
	var err error
	// Invoices never sent, changed since (updates are skipped for QuickBooks Desktop), or due for a retry.
	update := "(s.status = 'synced' and i.updated_at > s.local_updated_at)"
	if provider == "qbd" {
		update = "false"
	}
	if w.Invoices, err = ids(`select i.id from invoices i
		left join accounting_sync s on s.provider = $1 and s.entity = 'invoice' and s.local_id = i.id
		where i.status not in ('draft', 'void') and i.issue_date >= $2::text::date and `+skippedClient("i.client_id")+`
			and (s.local_id is null or `+update+` or (s.status = 'failed' and s.next_try_at <= now() and s.sending_at is null))
		order by i.id limit $3`, provider, from, limit); err != nil {
		return nil, err
	}
	if w.Voids, err = ids(`select i.id from invoices i
		join accounting_sync s on s.provider = $1 and s.entity = 'invoice' and s.local_id = i.id
		where i.status = 'void' and s.external_id is not null and s.status <> 'voided'
			and (s.status = 'synced' or s.next_try_at <= now())
		order by i.id limit $2`, provider, limit); err != nil {
		return nil, err
	}
	if cfg.SyncPayments {
		paid := `from payments y
			join accounting_sync si on si.provider = $1 and si.entity = 'invoice' and si.local_id = y.invoice_id and si.external_id is not null
				and si.status <> 'voided'
			left join accounting_sync s on s.provider = $1 and s.entity = '%s' and s.local_id = y.id
			where y.status = 'succeeded' and y.amount > y.refunded_amount and y.paid_at >= $2::text::date and ` + due
		if w.Payments, err = ids(`select y.id `+fmt.Sprintf(paid, "payment")+` order by y.id limit $3`, provider, from, limit); err != nil {
			return nil, err
		}
		// A card surcharge goes once its payment has gone.
		if w.Surcharges, err = ids(`select y.id `+fmt.Sprintf(paid, "surcharge")+` and y.fee_amount > 0
				and exists (select 1 from accounting_sync sp where sp.provider = $1 and sp.entity = 'payment' and sp.local_id = y.id and sp.status = 'synced')
			order by y.id limit $3`, provider, from, limit); err != nil {
			return nil, err
		}
	}
	if cfg.SyncPurchases {
		updateP := "(s.status = 'synced' and p.updated_at > s.local_updated_at)"
		if provider == "qbd" {
			updateP = "false"
		}
		skippedVendor := `not exists (select 1 from accounting_sync k where k.provider = $1 and k.entity = 'vendor' and k.local_id = p.vendor_id and k.status = 'skipped')`
		if w.Purchases, err = ids(`select p.id from purchases p
			left join accounting_sync s on s.provider = $1 and s.entity = 'purchase' and s.local_id = p.id
			where p.status in ('ordered', 'received') and coalesce(p.order_date, p.created_at::date) >= $2::text::date and `+skippedVendor+`
				and (s.local_id is null or `+updateP+` or (s.status = 'failed' and s.next_try_at <= now() and s.sending_at is null))
			order by p.id limit $3`, provider, from, limit); err != nil {
			return nil, err
		}
		if w.PurchaseVoids, err = ids(`select p.id from purchases p
			join accounting_sync s on s.provider = $1 and s.entity = 'purchase' and s.local_id = p.id
			where p.status = 'canceled' and s.external_id is not null and s.status <> 'voided'
				and (s.status = 'synced' or s.next_try_at <= now())
			order by p.id limit $2`, provider, limit); err != nil {
			return nil, err
		}
		if w.BillPays, err = ids(`select p.id from purchases p
			join accounting_sync sb on sb.provider = $1 and sb.entity = 'purchase' and sb.local_id = p.id and sb.external_id is not null
				and sb.status = 'synced'
			left join accounting_sync s on s.provider = $1 and s.entity = 'purchase_payment' and s.local_id = p.id
			where p.paid and p.status in ('ordered', 'received') and p.total > 0 and `+due+`
			order by p.id limit $2`, provider, limit); err != nil {
			return nil, err
		}
	}
	if cfg.SyncPayouts {
		if w.Payouts, err = ids(`select o.id from accounting_payouts o
			left join accounting_sync s on s.provider = $1 and s.entity = 'payout' and s.local_id = o.id
			where o.arrival_date >= $2::text::date and `+due+`
			order by o.arrival_date, o.id limit $3`, provider, from, limit); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// ---------------------------------------------------------------- pushing through an API (QuickBooks Online, Xero)

// remote is an accounting system with an API.
type remote interface {
	// customer finds the client's customer by its exact name or creates it; existing reports a find.
	customer(ctx context.Context, c *customer) (id, name string, existing bool, err error)
	// invoice creates the invoice, or updates it when existingID is set. warning notes a total that differs.
	invoice(ctx context.Context, inv *invoice, customerID, existingID string) (id, number, warning string, err error)
	void(ctx context.Context, externalID string) error
	payment(ctx context.Context, p *payment, customerID, invoiceID string) (id string, err error)
	// surcharge records a card fee collected with a payment as income, deposited with the payment.
	surcharge(ctx context.Context, p *payment, customerID string) (id string, err error)
	vendor(ctx context.Context, v *vendorRec) (id, name string, existing bool, err error)
	// bill creates the purchase's bill, or updates it when existingID is set.
	bill(ctx context.Context, pu *purchase, lines []billLine, vendorID, existingID string) (id, number string, err error)
	// voidBill voids (Xero) or deletes (QuickBooks Online, which cannot void a bill) a canceled purchase's bill.
	voidBill(ctx context.Context, externalID string) error
	billPayment(ctx context.Context, pu *purchase, vendorID, billID string, from Ref, fromGroup string) (id string, err error)
	payout(ctx context.Context, po *payoutPlan) (id string, err error)
	catalog(ctx context.Context) ([]entry, error)
	company(ctx context.Context) (string, error)
}

// Stats counts what a pass did.
type Stats struct {
	Invoices   int `json:"invoices"`
	Voids      int `json:"voids"`
	Payments   int `json:"payments"`
	Surcharges int `json:"surcharges"`
	Purchases  int `json:"purchases"`
	BillPays   int `json:"bill_payments"`
	Payouts    int `json:"payouts"`
	Failed     int `json:"failed"`
}

type pusher struct {
	a        *app.App
	provider string
	cfg      *Settings
	r        remote
	rv       *resolver
	cat      *catalog
}

func newPusher(a *app.App, cfg *Settings, r remote, cat *catalog) *pusher {
	return &pusher{a: a, provider: cfg.Provider, cfg: cfg, r: r, rv: newResolver(a, cfg.Provider, cfg), cat: cat}
}

// customerID returns the client's customer in the accounting system, creating it when the decision or rule says so.
func (p *pusher) customerID(ctx context.Context, clientID int64) (string, error) {
	id, create, err := p.rv.target(ctx, "client", clientID)
	if err != nil || !create {
		return id, err
	}
	c, err := loadCustomer(ctx, p.a, clientID)
	if err != nil {
		return "", err
	}
	id, name, existing, err := p.r.customer(ctx, c)
	if err != nil {
		failed(ctx, p.a, p.provider, "client", clientID, err, nil)
		return "", fmt.Errorf("customer %s: %w", c.Name, err)
	}
	return id, p.rv.created(ctx, "client", clientID, id, name, c.Email, existing)
}

func (p *pusher) pushInvoice(ctx context.Context, id int64) error {
	inv, err := loadInvoice(ctx, p.a, id)
	if err != nil {
		return err
	}
	rec, err := getRecord(ctx, p.a, p.provider, "invoice", id)
	if err != nil {
		return err
	}
	h := inv.hash()
	if rec != nil && rec.Status == "synced" && rec.Hash == h {
		_, err := p.a.DB.Exec(ctx, `update accounting_sync set local_updated_at = $4 where provider = $1 and entity = 'invoice' and local_id = $2
			and status = $3`, p.provider, id, "synced", inv.UpdatedAt)
		return err
	}
	existing := ""
	if rec != nil {
		existing = rec.ExternalID
	}
	ctx = withRecordKey(ctx, fmt.Sprintf("%s-invoice-%d-%s", p.provider, id, h))
	custID, err := p.customerID(ctx, inv.ClientID)
	if errors.Is(err, errSkipped) {
		return nil
	}
	if err == nil {
		var extID, number, warning string
		extID, number, warning, err = p.r.invoice(ctx, inv, custID, existing)
		if err == nil {
			return synced(ctx, p.a, p.provider, "invoice", id, "synced", extID, number, h, warning, &inv.UpdatedAt)
		}
	}
	failed(ctx, p.a, p.provider, "invoice", id, err, nil)
	return err
}

func (p *pusher) pushVoid(ctx context.Context, id int64) error {
	rec, err := getRecord(ctx, p.a, p.provider, "invoice", id)
	if err != nil || rec == nil {
		return err
	}
	if err := p.r.void(ctx, rec.ExternalID); err != nil {
		failed(ctx, p.a, p.provider, "invoice", id, fmt.Errorf("void: %w", err), nil)
		return err
	}
	return synced(ctx, p.a, p.provider, "invoice", id, "voided", "", "", "", "", nil)
}

func (p *pusher) pushPayment(ctx context.Context, id int64) error {
	pay, err := loadPayment(ctx, p.a, id)
	if err != nil {
		return err
	}
	inv, err := getRecord(ctx, p.a, p.provider, "invoice", pay.InvoiceID)
	if err != nil || inv == nil || inv.ExternalID == "" {
		return err
	}
	custID, err := p.customerID(ctx, pay.ClientID)
	if errors.Is(err, errSkipped) {
		return nil
	}
	if err == nil {
		var extID string
		if extID, err = p.r.payment(ctx, pay, custID, inv.ExternalID); err == nil {
			return synced(ctx, p.a, p.provider, "payment", id, "synced", extID, pay.Ref, "", "", nil)
		}
	}
	failed(ctx, p.a, p.provider, "payment", id, err, nil)
	return err
}

func (p *pusher) pushSurcharge(ctx context.Context, id int64) error {
	pay, err := loadPayment(ctx, p.a, id)
	if err != nil {
		return err
	}
	if negative(pay.Surcharge) || strings.Trim(pay.Surcharge, "0.") == "" {
		return synced(ctx, p.a, p.provider, "surcharge", id, "synced", "", "", "", "", nil) // refunded: nothing to send
	}
	custID, err := p.customerID(ctx, pay.ClientID)
	if errors.Is(err, errSkipped) {
		return nil
	}
	if err == nil {
		var extID string
		if extID, err = p.r.surcharge(ctx, pay, custID); err == nil {
			return synced(ctx, p.a, p.provider, "surcharge", id, "synced", extID, pay.Surcharge, "", "", nil)
		}
	}
	failed(ctx, p.a, p.provider, "surcharge", id, err, nil)
	return err
}

// pass sends everything pending, at most 100 of each kind. Failures are recorded on their records.
func (p *pusher) pass(ctx context.Context) (Stats, error) {
	var st Stats
	w, err := pending(ctx, p.a, p.provider, p.cfg, 100)
	if err != nil {
		return st, err
	}
	run := func(kind string, ids []int64, push func(context.Context, int64) error, n *int) error {
		for _, id := range ids {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Pushes of records that change (invoices, bills) replace this key with one that adds their content hash.
			err := push(withRecordKey(ctx, fmt.Sprintf("%s-%s-%d", p.provider, kind, id)), id)
			if errors.Is(err, errDisconnected) {
				return err
			}
			if err != nil {
				st.Failed++
			} else {
				*n++
			}
		}
		return nil
	}
	if err := run("invoice", w.Invoices, p.pushInvoice, &st.Invoices); err != nil {
		return st, err
	}
	if err := run("void", w.Voids, p.pushVoid, &st.Voids); err != nil {
		return st, err
	}
	if err := run("purchase", w.Purchases, p.pushPurchase, &st.Purchases); err != nil {
		return st, err
	}
	if err := run("purchase_void", w.PurchaseVoids, p.pushPurchaseVoid, &st.Purchases); err != nil {
		return st, err
	}
	// Payments, surcharges, and bill payments whose invoice, payment, or bill was just sent are picked up by the
	// next query.
	if p.cfg.SyncPayments || p.cfg.SyncPurchases {
		if w, err = pending(ctx, p.a, p.provider, p.cfg, 100); err != nil {
			return st, err
		}
		if err := run("payment", w.Payments, p.pushPayment, &st.Payments); err != nil {
			return st, err
		}
		if err := run("bill_payment", w.BillPays, p.pushBillPayment, &st.BillPays); err != nil {
			return st, err
		}
		if w, err = pending(ctx, p.a, p.provider, p.cfg, 100); err != nil {
			return st, err
		}
		if err := run("surcharge", w.Surcharges, p.pushSurcharge, &st.Surcharges); err != nil {
			return st, err
		}
	}
	if err := run("payout", w.Payouts, p.pushPayout, &st.Payouts); err != nil {
		return st, err
	}
	return st, nil
}

// errDisconnected means the accounting system no longer accepts the stored authorization.
// errBusy: another pass holds the lock (this server or another).
var errBusy = errors.New("a sync is already running")

var errDisconnected = errors.New("the connection to the accounting system has expired or was revoked; connect again")

// trunc shortens s to n characters (the accounting systems limit names and numbers).
func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
