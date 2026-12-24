package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

// itemInput is one invoice line as sent by the UI. Numbers arrive as JSON numbers or strings and are
// passed to PostgreSQL as text so no precision is lost.
type itemInput struct {
	ProductID  *int64 `json:"product_id"`
	TicketID   *int64 `json:"ticket_id"`
	MaterialID *int64 `json:"material_id"` // the ticket material a line bills; send it back unchanged when editing
	// The time entries a time line bills, and their work type; send them back unchanged when editing.
	TimeEntryIDs []int64     `json:"time_entry_ids"`
	WorkTypeID   *int64      `json:"work_type_id"`
	Kind         string      `json:"kind"`
	Description  string      `json:"description"`
	Quantity     json.Number `json:"quantity"`
	UnitPrice    json.Number `json:"unit_price"`
	TaxRateID    *int64      `json:"tax_rate_id"`
}

func decimalText(n json.Number, def string, what string, allowNegative bool) (string, error) {
	s := strings.TrimSpace(n.String())
	if s == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f > 1e9 || f < -1e9 || (!allowNegative && f < 0) {
		return "", httpx.BadRequest(what + " is not a valid amount")
	}
	return strconv.FormatFloat(f, 'f', -1, 64), nil
}

// amountText writes an amount for an email the way the template samples show it: "USD 1,250.00".
func amountText(currency string, v float64) string {
	c := int64(math.Round(v * 100))
	sign := ""
	if c < 0 {
		sign, c = "-", -c
	}
	whole := strconv.FormatInt(c/100, 10)
	for i := len(whole) - 3; i > 0; i -= 3 {
		whole = whole[:i] + "," + whole[i:]
	}
	return fmt.Sprintf("%s %s%s.%02d", strings.ToUpper(currency), sign, whole, c%100)
}

// centsText parses a positive money amount and rounds it to cents ("12.345" -> "12.35").
func centsText(n json.Number) (string, error) {
	s, err := decimalText(n, "", "amount", false)
	if err != nil || s == "" {
		return "", errors.New("not an amount")
	}
	f, _ := strconv.ParseFloat(s, 64)
	c := math.Round(f * 100)
	if c <= 0 {
		return "", errors.New("not an amount")
	}
	return strconv.FormatFloat(c/100, 'f', 2, 64), nil
}

// writeItems replaces an invoice's lines and recalculates its totals.
func writeItems(ctx context.Context, tx pgx.Tx, invoiceID int64, taxExempt bool, items []itemInput) error {
	if len(items) > 500 {
		return httpx.BadRequest("an invoice is limited to 500 lines")
	}
	if _, err := tx.Exec(ctx, `delete from invoice_items where invoice_id = $1`, invoiceID); err != nil {
		return err
	}
	for i, it := range items {
		desc := strings.TrimSpace(it.Description)
		if desc == "" {
			return httpx.BadRequest(fmt.Sprintf("line %d needs a description", i+1))
		}
		qty, err := decimalText(it.Quantity, "1", fmt.Sprintf("line %d quantity", i+1), false)
		if err != nil {
			return err
		}
		// Negative unit prices are allowed so a line can be a discount or credit.
		price, err := decimalText(it.UnitPrice, "0", fmt.Sprintf("line %d price", i+1), true)
		if err != nil {
			return err
		}
		// Line amounts are numeric(12,2); a bigger product would fail in the database instead of here.
		q, _ := strconv.ParseFloat(qty, 64)
		p, _ := strconv.ParseFloat(price, 64)
		if math.Abs(q*p) >= 1e9 {
			return httpx.BadRequest(fmt.Sprintf("line %d amount is too large", i+1))
		}
		kind := "item"
		switch {
		case it.Kind == "time" && (it.TicketID != nil || len(it.TimeEntryIDs) > 0):
			kind = "time"
		case it.Kind == "material" && it.MaterialID != nil:
			kind = "material"
		}
		// A line keeps its material link only while that material is billed on this invoice.
		// A time line keeps the entries it bills that are billed on this invoice (an old client that sends only the
		// ticket gets that ticket's entries on this invoice).
		var entryIDs []int64
		if kind == "time" {
			entryIDs = it.TimeEntryIDs
		}
		if _, err := tx.Exec(ctx, `insert into invoice_items(invoice_id, position, kind, product_id, ticket_id, description, quantity, unit_price, tax_rate_id, tax_percent, material_id,
				time_entry_ids, work_type_id)
			values($1,$2,$3,$4,$5,$6,$7::text::numeric,$8::text::numeric,$9,
				case when $10 then 0 else coalesce((select percent from tax_rates where id = $9), 0) end,
				(select tm.id from ticket_materials tm where tm.id = $11 and tm.invoice_id = $1),
				case when $3 <> 'time' then null
					when $12::bigint[] is not null then (select array_agg(e.id order by e.id) from time_entries e where e.id = any($12) and e.invoice_id = $1)
					else (select array_agg(e.id order by e.id) from time_entries e where e.invoice_id = $1 and e.ticket_id = $5) end,
				case when $3 = 'time' then $13::bigint end)`,
			invoiceID, i, kind, it.ProductID, it.TicketID, desc, qty, price, it.TaxRateID, taxExempt, it.MaterialID, entryIDs, it.WorkTypeID); err != nil {
			return err
		}
	}
	// A line's ticket shows its number on the invoice; it must be one of the invoice's client's tickets.
	var foreign bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from invoice_items it join invoices i on i.id = it.invoice_id join tickets t on t.id = it.ticket_id
		where it.invoice_id = $1 and t.client_id <> i.client_id)`, invoiceID).Scan(&foreign); err != nil {
		return err
	}
	if foreign {
		return httpx.BadRequest("a line refers to another client's ticket")
	}
	// Time and materials whose lines were removed go back to the unbilled list.
	if _, err := tx.Exec(ctx, `update time_entries set invoice_id = null, updated_at = now() where invoice_id = $1
		and id not in (select unnest(time_entry_ids) from invoice_items where invoice_id = $1 and kind = 'time' and time_entry_ids is not null)`, invoiceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `update ticket_materials set invoice_id = null, updated_at = now() where invoice_id = $1
		and id not in (select material_id from invoice_items where invoice_id = $1 and material_id is not null)`, invoiceID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `select recalc_invoice($1)`, invoiceID)
	return err
}

// reclaimWork puts a reopened invoice's time and materials back on it. It fails if any of that work has been
// billed on another invoice since the void.
func reclaimWork(ctx context.Context, tx pgx.Tx, invoiceID int64) error {
	if _, err := tx.Exec(ctx, `update ticket_materials set invoice_id = $1, updated_at = now() where invoice_id is null
		and id in (select material_id from invoice_items where invoice_id = $1 and material_id is not null)`, invoiceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `update time_entries set invoice_id = $1, updated_at = now() where invoice_id is null
		and id in (select unnest(time_entry_ids) from invoice_items where invoice_id = $1 and kind = 'time' and time_entry_ids is not null)`, invoiceID); err != nil {
		return err
	}
	var taken bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from invoice_items it join ticket_materials tm on tm.id = it.material_id
			where it.invoice_id = $1 and tm.invoice_id is distinct from $1)
		or exists (select 1 from invoice_items it cross join unnest(it.time_entry_ids) x(id) join time_entries e on e.id = x.id
			where it.invoice_id = $1 and it.kind = 'time' and e.invoice_id is distinct from $1)`, invoiceID).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return httpx.Conflict("some of this invoice's time or materials have since been billed on another invoice; duplicate it and adjust the lines instead")
	}
	return nil
}

const invoiceCols = `i.id, i.number, i.prefix, i.prefix || i.number as display_number, i.client_id, i.status, i.issue_date, i.due_date, i.currency,
	i.subtotal, i.tax_total, i.total, i.amount_paid, (i.total - i.amount_paid) as balance, i.recurring_id, i.sent_at, i.viewed_at, i.paid_at,
	i.voided_at, i.created_at, i.updated_at,
	(i.status in ('sent','viewed','partial') and i.due_date < current_date) as overdue,
	c.name as client_name`

// GET /billing/invoices
func (m *module) listInvoices(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("i.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "recurring_id"); ok {
		add("i.recurring_id = ?", v)
	}
	switch v := q.Get("status"); v {
	case "":
	case "open":
		where = append(where, "i.status in ('sent','viewed','partial')")
	case "overdue":
		where = append(where, "i.status in ('sent','viewed','partial') and i.due_date < current_date")
	default:
		add("i.status = any(string_to_array(?, ','))", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(c.name ilike '%' || ? || '%' or (i.prefix || i.number) ilike '%' || ? || '%' or i.notes ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "i.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from invoices i join clients c on c.id = i.client_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	order := "i.number desc"
	sorts := map[string]string{"number": "i.number", "client": "c.name", "issue_date": "i.issue_date", "due_date": "i.due_date", "total": "i.total", "balance": "(i.total - i.amount_paid)", "status": "i.status"}
	if s := q.Get("sort"); s != "" {
		dir := "asc"
		if strings.HasPrefix(s, "-") {
			dir, s = "desc", s[1:]
		}
		if expr, ok := sorts[s]; ok {
			order = expr + " " + dir + ", i.number desc"
		}
	}
	items, err := m.a.QueryMaps(r.Context(), "select "+invoiceCols+" from invoices i join clients c on c.id = i.client_id where "+cond+
		" order by "+order+" limit "+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /billing/summary?client_id=: headline numbers for the billing pages.
func (m *module) summary(w http.ResponseWriter, r *http.Request) error {
	cid, _ := httpx.QInt64(r, "client_id")
	row, err := m.a.QueryMap(r.Context(), `select
		coalesce(sum(total - amount_paid) filter (where status in ('sent','viewed','partial')), 0) as outstanding,
		coalesce(sum(total - amount_paid) filter (where status in ('sent','viewed','partial') and due_date < current_date), 0) as overdue,
		count(*) filter (where status in ('sent','viewed','partial')) as open_count,
		count(*) filter (where status in ('sent','viewed','partial') and due_date < current_date) as overdue_count,
		count(*) filter (where status = 'draft') as draft_count,
		(select coalesce(sum(p.amount - p.refunded_amount), 0) from payments p where p.status = 'succeeded' and p.paid_at > now() - interval '30 days' and ($1 = 0 or p.client_id = $1) and ($2::bigint[] is null or p.client_id = any($2))) as paid_30d,
		(select count(*) from payments p where p.status = 'pending' and ($1 = 0 or p.client_id = $1) and ($2::bigint[] is null or p.client_id = any($2))) as payments_pending,
		(select count(distinct coalesce(e.ticket_id, -coalesce(t.client_id, e.client_id))) from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			where `+unbilledEntries+` and ($1 = 0 or coalesce(t.client_id, e.client_id) = $1) and ($2::bigint[] is null or coalesce(t.client_id, e.client_id) = any($2))) as unbilled_tickets,
		(select count(*) from ticket_materials tm where tm.billable and tm.invoice_id is null and ($1 = 0 or tm.client_id = $1) and ($2::bigint[] is null or tm.client_id = any($2))) as unbilled_materials,
		(select count(*) from ticket_materials tm where tm.status = 'requested' and tm.purchase_item_id is null and not tm.from_stock
			and ($1 = 0 or tm.client_id = $1) and ($2::bigint[] is null or tm.client_id = any($2))) as parts_to_order,
		(select count(*) from purchases pu where pu.status = 'ordered' and ($1 = 0 or pu.client_id = $1) and ($2::bigint[] is null or pu.client_id = any($2))) as purchases_on_order,
		(select coalesce(sum(pu.total), 0) from purchases pu where pu.status <> 'canceled' and not pu.paid and ($1 = 0 or pu.client_id = $1) and ($2::bigint[] is null or pu.client_id = any($2))) as purchases_unpaid
		from invoices where ($1 = 0 or client_id = $1) and ($2::bigint[] is null or client_id = any($2))`, cid, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func (m *module) publicURL(key string) string { return m.a.PublicURL() + "/pay/" + key }

// invoiceDetail loads an invoice with its lines, payments, and client billing details.
func (m *module) invoiceDetail(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, "select "+invoiceCols+`, i.notes, i.internal_note, i.public_key,
			c.billing_email, c.email as client_email, c.tax_exempt, c.card_fee_exempt, c.autopay_method, (c.autopay_method_id is not null) as has_autopay,
			c.address as client_address, c.city as client_city, c.state as client_state, c.postal_code as client_postal_code, c.country as client_country,
			(select u.name from users u where u.id = i.created_by) as created_by_name,
			(select ri.name from recurring_invoices ri where ri.id = i.recurring_id) as recurring_name,
			not exists (select 1 from payments p where p.invoice_id = i.id and p.status in ('pending','succeeded')) and i.status <> 'void' as editable
		from invoices i join clients c on c.id = i.client_id where i.id = $1`, id)
	if err != nil {
		return nil, err
	}
	items, err := m.a.QueryMaps(ctx, `select it.id, it.position, it.kind, it.product_id, it.ticket_id, it.description, it.quantity, it.unit_price, it.tax_rate_id,
			it.tax_percent, it.amount, it.tax_amount, it.material_id, it.time_entry_ids, it.work_type_id, (select t.number from tickets t where t.id = it.ticket_id) as ticket_number,
			(select p.unit from products p where p.id = it.product_id) as unit
		from invoice_items it where it.invoice_id = $1 order by it.position, it.id`, id)
	if err != nil {
		return nil, err
	}
	payments, err := m.a.QueryMaps(ctx, paymentSelect+` where p.invoice_id = $1 order by p.paid_at desc, p.id desc`, id)
	if err != nil {
		return nil, err
	}
	row["items"], row["payments"] = items, payments
	row["public_url"] = m.publicURL(row["public_key"].(string))
	delete(row, "public_key")
	return row, nil
}

func (m *module) getInvoice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.invoiceDetail(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

type invoiceInput struct {
	ClientID     int64        `json:"client_id"`
	IssueDate    *string      `json:"issue_date"`
	DueDate      *string      `json:"due_date"`
	Notes        *string      `json:"notes"`
	InternalNote *string      `json:"internal_note"`
	Items        *[]itemInput `json:"items"`
}

// newInvoice inserts an invoice with its lines inside tx and returns its id.
func (m *module) newInvoice(ctx context.Context, tx pgx.Tx, s Settings, in invoiceInput, status string, recurringID, userID int64) (int64, error) {
	var taxExempt bool
	var clientNet *int
	if err := tx.QueryRow(ctx, `select tax_exempt, net_days from clients where id = $1 and archived_at is null`, in.ClientID).Scan(&taxExempt, &clientNet); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, httpx.BadRequest("choose a client")
		}
		return 0, err
	}
	net := s.NetDays
	if clientNet != nil {
		net = *clientNet
	}
	key, _ := auth.NewToken("")
	var id int64
	err := tx.QueryRow(ctx, `insert into invoices(prefix, client_id, status, issue_date, due_date, currency, notes, internal_note, public_key, recurring_id, created_by, sent_at)
		values($1,$2,$3, coalesce($4::text::date, current_date),
			coalesce($5::text::date, coalesce($4::text::date, current_date) + $6::int), $7, $8, $9, $10, nullif($11,0), nullif($12,0),
			case when $3 = 'sent' then now() end)
		returning id`, s.InvoicePrefix, in.ClientID, status, in.IssueDate, in.DueDate, net, s.Currency, in.Notes, in.InternalNote, key, recurringID, userID).Scan(&id)
	if err != nil {
		return 0, err
	}
	var items []itemInput
	if in.Items != nil {
		items = *in.Items
	}
	if err := writeItems(ctx, tx, id, taxExempt, items); err != nil {
		return 0, err
	}
	return id, nil
}

// POST /billing/invoices
func (m *module) createInvoice(w http.ResponseWriter, r *http.Request) error {
	var in invoiceInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	s, err := m.settings(r.Context())
	if err != nil {
		return err
	}
	var id int64
	err = pgx.BeginFunc(r.Context(), m.a.DB, func(tx pgx.Tx) error {
		var e error
		id, e = m.newInvoice(r.Context(), tx, s, in, "draft", 0, auth.From(r.Context()).ID)
		return e
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "invoice", id, in.ClientID, "Created invoice")
	row, err := m.invoiceDetail(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// PATCH /billing/invoices/{id}: dates, notes, and lines. Lines can change only while nothing has been paid.
func (m *module) updateInvoice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in invoiceInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var status string
		var taxExempt, hasPayments bool
		if err := tx.QueryRow(ctx, `select i.status, i.client_id, c.tax_exempt,
				exists (select 1 from payments p where p.invoice_id = i.id and p.status in ('pending','succeeded'))
			from invoices i join clients c on c.id = i.client_id where i.id = $1 for update of i`, id).Scan(&status, &clientID, &taxExempt, &hasPayments); err != nil {
			return err
		}
		if status == "void" {
			return httpx.Conflict("a void invoice cannot be changed; reopen it first")
		}
		if in.Items != nil && hasPayments {
			return httpx.Conflict("this invoice has payments, so its lines can no longer change")
		}
		if _, err := tx.Exec(ctx, `update invoices set issue_date = coalesce($2::text::date, issue_date), due_date = coalesce($3::text::date, due_date),
			notes = case when $4::boolean then $5 else notes end, internal_note = case when $6::boolean then $7 else internal_note end, updated_at = now() where id = $1`,
			id, in.IssueDate, in.DueDate, in.Notes != nil, in.Notes, in.InternalNote != nil, in.InternalNote); err != nil {
			return err
		}
		if in.Items != nil {
			return writeItems(ctx, tx, id, taxExempt, *in.Items)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "invoice", id, clientID, "Updated invoice")
	return m.getInvoice(w, r)
}

// DELETE /billing/invoices/{id}: drafts only (anything sent is voided instead, to keep the numbering auditable).
func (m *module) deleteInvoice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var clientID int64
	err = m.a.DB.QueryRow(r.Context(), `delete from invoices where id = $1 and status = 'draft'
		and not exists (select 1 from payments p where p.invoice_id = $1) returning client_id`, id).Scan(&clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Conflict("only draft invoices without payments can be deleted; void a sent invoice instead")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "invoice", id, clientID, "Deleted draft invoice")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// recipients returns where an invoice should be emailed: the client's billing email, else its billing
// contacts, else its primary contact.
func (m *module) recipients(ctx context.Context, clientID int64) []string {
	var billing *string
	_ = m.a.DB.QueryRow(ctx, `select billing_email::text from clients where id = $1`, clientID).Scan(&billing)
	if billing != nil && strings.Contains(*billing, "@") {
		return []string{*billing}
	}
	rows, err := m.a.DB.Query(ctx, `select email::text from contacts where client_id = $1 and archived_at is null and email is not null
		and (is_billing or is_primary) order by is_billing desc, is_primary desc limit 3`, clientID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if rows.Scan(&e) == nil && strings.Contains(e, "@") {
			out = append(out, e)
		}
	}
	return out
}

// emailInvoice sends the "view and pay" link. It returns who it went to, or why it did not go.
func (m *module) emailInvoice(ctx context.Context, id int64) (to []string, err error) {
	var number, key, currency, clientName string
	var clientID int64
	var total, balance float64
	var due time.Time
	if err = m.a.DB.QueryRow(ctx, `select i.prefix || i.number, i.public_key, i.currency, c.name, i.client_id, i.total::float8, (i.total - i.amount_paid)::float8, i.due_date
		from invoices i join clients c on c.id = i.client_id where i.id = $1`, id).Scan(&number, &key, &currency, &clientName, &clientID, &total, &balance, &due); err != nil {
		return nil, err
	}
	to = m.recipients(ctx, clientID)
	if len(to) == 0 {
		return nil, errors.New("the client has no billing email address")
	}
	subject, body, err := mail.RenderEmail(ctx, m.a, "invoice", map[string]string{
		"invoice_number": number, "client_name": clientName, "amount_due": amountText(currency, balance),
		"invoice_total": amountText(currency, total), "due_date": due.Format("January 2, 2006"), "invoice_link": m.publicURL(key),
	})
	if err != nil {
		return nil, err
	}
	return to, mail.Send(ctx, m.a, to, subject, body)
}

// POST /billing/invoices/{id}/{action}: send | void | reopen | duplicate | charge
func (m *module) invoiceAction(action string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		var status string
		var clientID int64
		var paid, total float64
		if err := m.a.DB.QueryRow(ctx, `select status, client_id, amount_paid::float8, total::float8 from invoices where id = $1`, id).Scan(&status, &clientID, &paid, &total); err != nil {
			return err
		}
		out := map[string]any{"ok": true}
		switch action {
		case "send":
			if status == "void" {
				return httpx.Conflict("a void invoice cannot be sent")
			}
			if err := needsLines(ctx, m.a.DB, "invoice_items", "invoice_id", id, "invoice"); err != nil {
				return err
			}
			var in struct {
				Email *bool `json:"email"`
			}
			if r.ContentLength != 0 {
				_ = httpx.Decode(r, &in)
			}
			if _, err := m.a.DB.Exec(ctx, `update invoices set status = case when status = 'draft' then 'sent' else status end,
				sent_at = now(), updated_at = now() where id = $1`, id); err != nil {
				return err
			}
			// An invoice that owes nothing (a zero or credit total) is paid as soon as it is sent.
			if _, err := m.a.DB.Exec(ctx, `select recalc_invoice($1)`, id); err != nil {
				return err
			}
			if in.Email == nil || *in.Email {
				to, err := m.emailInvoice(ctx, id)
				out["emailed"] = err == nil
				out["to"] = to
				if err != nil {
					out["email_error"] = err.Error()
				}
			}
		case "void":
			// Under the payment lock, so a payment the client is making right now either finishes first (and is
			// seen here) or waits and then finds the invoice void.
			err := m.withPaymentLock(ctx, id, func(ctx context.Context) error {
				// The time and materials it billed go back to the unbilled list.
				return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
					// Read inside the transaction with the invoice locked, so a payment recorded meanwhile is seen.
					var paidNow float64
					var pending bool
					if err := tx.QueryRow(ctx, `select amount_paid::float8, exists (select 1 from payments where invoice_id = $1 and status = 'pending')
						from invoices where id = $1 for update`, id).Scan(&paidNow, &pending); err != nil {
						return err
					}
					if paidNow > 0 {
						return httpx.Conflict("this invoice has payments; refund them before voiding it")
					}
					if pending {
						return httpx.Conflict("a payment for this invoice is still processing")
					}
					if _, err := tx.Exec(ctx, `update invoices set status = 'void', voided_at = now(), updated_at = now() where id = $1`, id); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, `update time_entries set invoice_id = null, updated_at = now() where invoice_id = $1`, id); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, `update ticket_materials set invoice_id = null, updated_at = now() where invoice_id = $1`, id)
					return err
				})
			})
			if err != nil {
				return err
			}
		case "reopen":
			if status != "void" {
				return httpx.Conflict("only a void invoice can be reopened")
			}
			err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `update invoices set status = 'draft', voided_at = null, updated_at = now() where id = $1`, id); err != nil {
					return err
				}
				return reclaimWork(ctx, tx, id)
			})
			if err != nil {
				return err
			}
		case "duplicate":
			s, err := m.settings(ctx)
			if err != nil {
				return err
			}
			var newID int64
			err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
				key, _ := auth.NewToken("")
				if err := tx.QueryRow(ctx, `insert into invoices(prefix, client_id, status, issue_date, due_date, currency, notes, internal_note, public_key, created_by)
					select $2, client_id, 'draft', current_date, current_date + (due_date - issue_date), currency, notes, internal_note, $3, $4 from invoices where id = $1
					returning id`, id, s.InvoicePrefix, key, auth.From(ctx).ID).Scan(&newID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `insert into invoice_items(invoice_id, position, kind, product_id, description, quantity, unit_price, tax_rate_id, tax_percent)
					select $2, position, 'item', product_id, description, quantity, unit_price, tax_rate_id, tax_percent from invoice_items where invoice_id = $1`, id, newID); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `select recalc_invoice($1)`, newID)
				return err
			})
			if err != nil {
				return err
			}
			out["id"] = newID
		case "charge":
			res, err := m.chargeSaved(ctx, id, "autopay", auth.From(ctx).ID)
			if err != nil {
				return err
			}
			out["payment"] = res
		}
		m.a.Audit(r, action, "invoice", id, clientID, strings.ToUpper(action[:1])+action[1:]+" invoice")
		httpx.OK(w, out)
		return nil
	}
}

// ---------------------------------------------------------------- payments

const paymentSelect = `select p.id, p.invoice_id, p.client_id, p.amount, p.fee_amount, p.refunded_amount, p.method, p.status, p.source, p.reference, p.note,
	p.paid_at, p.method_detail, p.failure_message, (p.stripe_payment_intent_id is not null) as online, p.created_at,
	(select i.prefix || i.number from invoices i where i.id = p.invoice_id) as invoice_number,
	(select c.name from clients c where c.id = p.client_id) as client_name,
	(select u.name from users u where u.id = p.created_by) as created_by_name
	from payments p`

// GET /billing/payments
func (m *module) listPayments(w http.ResponseWriter, r *http.Request) error {
	cid, _ := httpx.QInt64(r, "client_id")
	status, q := r.URL.Query().Get("status"), strings.TrimSpace(r.URL.Query().Get("q"))
	clients := access.Clients(r)
	cond := ` where ($1 = 0 or p.client_id = $1) and ($2 = '' or p.status = $2) and ($4::bigint[] is null or p.client_id = any($4))
		and ($3 = '' or p.reference ilike '%' || $3 || '%' or exists (select 1 from clients c where c.id = p.client_id and c.name ilike '%' || $3 || '%')
			or exists (select 1 from invoices i where i.id = p.invoice_id and (i.prefix || i.number) ilike '%' || $3 || '%'))`
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from payments p"+cond, cid, status, q, clients).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), paymentSelect+cond+" order by p.paid_at desc, p.id desc limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), cid, status, q, clients)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// POST /billing/invoices/{id}/payments: record a payment received outside Stripe (check, cash, transfer).
func (m *module) recordPayment(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Amount    json.Number `json:"amount"`
		Method    string      `json:"method"`
		Reference string      `json:"reference"`
		Note      string      `json:"note"`
		PaidAt    *string     `json:"paid_at"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if !map[string]bool{"check": true, "cash": true, "bank_transfer": true, "card": true, "ach": true, "other": true}[in.Method] {
		return httpx.BadRequest("choose how the payment was made")
	}
	amount, err := centsText(in.Amount)
	if err != nil {
		return httpx.BadRequest("enter the amount received")
	}
	ctx := r.Context()
	var clientID, payID int64
	// Under the payment lock, so a card payment the client is making right now finishes first and is counted here.
	err = m.withPaymentLock(ctx, id, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var status string
			var tooMuch, pending bool
			// An online payment that is still processing (an ACH debit takes days) counts against the balance:
			// recording the same money by hand as well would have the client pay twice when it clears.
			if err := tx.QueryRow(ctx, `select status, client_id,
					$2::text::numeric > (total - amount_paid - coalesce((select sum(p.amount) from payments p where p.invoice_id = invoices.id and p.status = 'pending'), 0)),
					exists (select 1 from payments p where p.invoice_id = invoices.id and p.status = 'pending')
				from invoices where id = $1 for update`, id, amount).Scan(&status, &clientID, &tooMuch, &pending); err != nil {
				return err
			}
			if status == "draft" || status == "void" {
				return httpx.Conflict("send the invoice before recording a payment")
			}
			if tooMuch && pending {
				return &httpx.Error{Status: http.StatusConflict, Code: "payment_pending",
					Message: "an online payment for this invoice is still processing; the amount is more than what remains due besides it"}
			}
			if tooMuch {
				return httpx.BadRequest("the amount is more than the balance due")
			}
			if err := tx.QueryRow(ctx, `insert into payments(invoice_id, client_id, amount, method, status, source, reference, note, paid_at, created_by)
				values($1,$2,$3::text::numeric,$4,'succeeded','manual',nullif($5,''),nullif($6,''),coalesce($7::text::timestamptz, now()),$8) returning id`,
				id, clientID, amount, in.Method, strings.TrimSpace(in.Reference), strings.TrimSpace(in.Note), in.PaidAt, auth.From(ctx).ID).Scan(&payID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `select recalc_invoice($1)`, id)
			return err
		})
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "payment", payID, clientID, "Recorded a "+in.Method+" payment of "+amount)
	return m.getInvoice(w, r)
}

// DELETE /billing/payments/{id}: remove a manually recorded payment (online payments are refunded instead).
func (m *module) deletePayment(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var invoiceID, clientID int64
	if err := m.a.DB.QueryRow(ctx, `select invoice_id from payments where id = $1`, id).Scan(&invoiceID); err != nil {
		return err
	}
	err = m.withPaymentLock(ctx, invoiceID, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `delete from payments where id = $1 and stripe_payment_intent_id is null returning client_id`, id).Scan(&clientID)
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.Conflict("online payments cannot be deleted; refund them instead")
			}
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `select recalc_invoice($1)`, invoiceID)
			return err
		})
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "payment", id, clientID, "Deleted a recorded payment")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
