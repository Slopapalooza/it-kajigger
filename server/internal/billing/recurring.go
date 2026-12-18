package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

var frequencyInterval = map[string]bool{"weekly": true, "monthly": true, "quarterly": true, "semiannual": true, "annual": true}

const recurringSelect = `select ri.*, c.name as client_name, (c.autopay_method_id is not null) as client_has_autopay, c.autopay_method,
	(select count(*) from invoices i where i.recurring_id = ri.id) as invoice_count,
	(select coalesce(sum(round((x->>'quantity')::numeric * (x->>'unit_price')::numeric, 2)), 0) from jsonb_array_elements(ri.items) x) as amount
	from recurring_invoices ri join clients c on c.id = ri.client_id`

func (m *module) listRecurring(w http.ResponseWriter, r *http.Request) error {
	cid, _ := httpx.QInt64(r, "client_id")
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	items, err := m.a.QueryMaps(r.Context(), recurringSelect+` where ($1 = 0 or ri.client_id = $1) and ($3::bigint[] is null or ri.client_id = any($3))
		and ($2 = '' or ri.name ilike '%' || $2 || '%' or c.name ilike '%' || $2 || '%') order by ri.enabled desc, ri.next_run, ri.id`, cid, q, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) getRecurring(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), recurringSelect+` where ri.id = $1`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

type recurringInput struct {
	ClientID  *int64       `json:"client_id"`
	Name      *string      `json:"name"`
	Frequency *string      `json:"frequency"`
	NextRun   *string      `json:"next_run"`
	NetDays   optionalInt  `json:"net_days"` // null clears the override
	Items     *[]itemInput `json:"items"`
	Notes     *string      `json:"notes"`
	AutoSend  *bool        `json:"auto_send"`
	Autopay   *bool        `json:"autopay"`
	Enabled   *bool        `json:"enabled"`
}

// optionalInt tells a field that was left out from one sent as null.
type optionalInt struct {
	Set   bool
	Value *int
}

func (o *optionalInt) UnmarshalJSON(b []byte) error {
	o.Set = true
	return json.Unmarshal(b, &o.Value)
}

// normalizeItems validates template lines and stores numbers as plain decimal strings.
func normalizeItems(items []itemInput) (string, error) {
	if len(items) == 0 {
		return "", httpx.BadRequest("add at least one line")
	}
	out := make([]map[string]any, 0, len(items))
	for i, it := range items {
		desc := strings.TrimSpace(it.Description)
		if desc == "" {
			return "", httpx.BadRequest(fmt.Sprintf("line %d needs a description", i+1))
		}
		qty, err := decimalText(it.Quantity, "1", fmt.Sprintf("line %d quantity", i+1), false)
		if err != nil {
			return "", err
		}
		price, err := decimalText(it.UnitPrice, "0", fmt.Sprintf("line %d price", i+1), true)
		if err != nil {
			return "", err
		}
		out = append(out, map[string]any{"product_id": it.ProductID, "description": desc, "quantity": json.Number(qty), "unit_price": json.Number(price), "tax_rate_id": it.TaxRateID})
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// POST /billing/recurring and PATCH /billing/recurring/{id}
func (m *module) saveRecurring(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if r.Method == http.MethodPatch {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
	}
	var in recurringInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Frequency != nil && !frequencyInterval[*in.Frequency] {
		return httpx.BadRequest("frequency must be weekly, monthly, quarterly, semiannual, or annual")
	}
	if in.NetDays.Value != nil && (*in.NetDays.Value < 0 || *in.NetDays.Value > 365) {
		return httpx.BadRequest("payment terms must be between 0 and 365 days")
	}
	var items *string
	if in.Items != nil {
		s, err := normalizeItems(*in.Items)
		if err != nil {
			return err
		}
		items = &s
	}
	ctx := r.Context()
	if id == 0 {
		if in.ClientID == nil || in.Name == nil || strings.TrimSpace(*in.Name) == "" || in.NextRun == nil || items == nil {
			return httpx.BadRequest("client, name, first invoice date, and at least one line are required")
		}
		if err := access.Allowed(r, in.ClientID, false); err != nil {
			return err
		}
		if err := m.a.DB.QueryRow(ctx, `insert into recurring_invoices(client_id, name, frequency, next_run, net_days, items, notes, auto_send, autopay, enabled, created_by)
			values($1,$2,coalesce($3,'monthly'),$4::text::date,$5,$6::text::jsonb,$7,coalesce($8,false),coalesce($9,false),coalesce($10,true),$11) returning id`,
			*in.ClientID, strings.TrimSpace(*in.Name), in.Frequency, *in.NextRun, in.NetDays.Value, *items, in.Notes, in.AutoSend, in.Autopay, in.Enabled,
			auth.From(ctx).ID).Scan(&id); err != nil {
			return err
		}
		m.a.Audit(r, "create", "recurring_invoice", id, *in.ClientID, *in.Name)
	} else {
		var clientID int64
		err := m.a.DB.QueryRow(ctx, `update recurring_invoices set name = coalesce($2, name), frequency = coalesce($3, frequency),
				next_run = coalesce($4::text::date, next_run), net_days = case when $5::boolean then $6 else net_days end,
				items = coalesce($7::text::jsonb, items), notes = case when $8::boolean then $9 else notes end,
				auto_send = coalesce($10, auto_send), autopay = coalesce($11, autopay), enabled = coalesce($12, enabled), updated_at = now()
			where id = $1 returning client_id`, id, in.Name, in.Frequency, in.NextRun, in.NetDays.Set, in.NetDays.Value, items,
			in.Notes != nil, in.Notes, in.AutoSend, in.Autopay, in.Enabled).Scan(&clientID)
		if err != nil {
			return err
		}
		m.a.Audit(r, "update", "recurring_invoice", id, clientID, "Updated recurring invoice")
	}
	row, err := m.a.QueryMap(ctx, recurringSelect+` where ri.id = $1`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func (m *module) deleteRecurring(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var clientID int64
	if err := m.a.DB.QueryRow(r.Context(), `delete from recurring_invoices where id = $1 returning client_id`, id).Scan(&clientID); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "recurring_invoice", id, clientID, "Deleted recurring invoice")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /billing/recurring/{id}/run: generate the next invoice now (the schedule moves forward as usual).
func (m *module) runRecurringNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	invoiceID, err := m.generate(r.Context(), id, true, auth.From(r.Context()).ID)
	if err != nil {
		return err
	}
	m.a.Audit(r, "run", "recurring_invoice", id, 0, "Generated an invoice from a recurring invoice")
	httpx.OK(w, map[string]any{"invoice_id": invoiceID})
	return nil
}

// generate creates the next invoice from a recurring template and advances its schedule. Claiming the
// schedule row first makes it safe if two servers run the worker. force ignores the due date.
func (m *module) generate(ctx context.Context, recurringID int64, force bool, userID int64) (int64, error) {
	s, err := m.settings(ctx)
	if err != nil {
		return 0, err
	}
	var (
		invoiceID, clientID int64
		autoSend, autopay   bool
		name                string
	)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var frequency string
		var rawItems []byte
		var notes *string
		var net *int
		var runDate time.Time
		err := tx.QueryRow(ctx, `select client_id, name, frequency, items, notes, net_days, auto_send, autopay, next_run from recurring_invoices
			where id = $1 and (enabled or $2) and (next_run <= current_date or $2) for update`, recurringID, force).
			Scan(&clientID, &name, &frequency, &rawItems, &notes, &net, &autoSend, &autopay, &runDate)
		if err != nil {
			return err
		}
		var items []itemInput
		if err := json.Unmarshal(rawItems, &items); err != nil {
			return err
		}
		today := kdb.Today()
		issue := today.Format("2006-01-02")
		in := invoiceInput{ClientID: clientID, IssueDate: &issue, Notes: notes, Items: &items}
		if net != nil {
			due := today.AddDate(0, 0, *net).Format("2006-01-02")
			in.DueDate = &due
		}
		status := "draft"
		if autoSend {
			status = "sent"
		}
		if invoiceID, err = m.newInvoice(ctx, tx, s, in, status, recurringID, userID); err != nil {
			return err
		}
		// Advance from the scheduled date (not from today) so a late run does not shift the cycle, and skip
		// past any cycles missed during downtime instead of invoicing them all at once. A manual run before
		// the due date leaves the schedule alone.
		next := runDate
		for !next.After(today) {
			next = advance(next, frequency)
		}
		_, err = tx.Exec(ctx, `update recurring_invoices set last_run = current_date, next_run = $2, updated_at = now() where id = $1`, recurringID, next)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, httpx.NotFound("recurring invoice that is due")
	}
	if err != nil {
		return 0, err
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.invoice", Message: "Recurring invoice generated: " + name, Data: map[string]any{"invoice_id": invoiceID}})
	if autoSend {
		if _, err := m.emailInvoice(ctx, invoiceID); err != nil {
			slog.Warn("recurring invoice email not sent", "invoice", invoiceID, "err", err)
		}
	}
	if autopay && autoSend {
		if _, err := m.chargeSaved(ctx, invoiceID, "autopay", 0); err != nil {
			slog.Warn("autopay failed", "invoice", invoiceID, "err", err)
			m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.autopay_failed", Severity: "error",
				Message: "Autopay failed for " + name + ": " + err.Error(), Data: map[string]any{"invoice_id": invoiceID}})
		}
	}
	return invoiceID, nil
}

func advance(d time.Time, frequency string) time.Time {
	switch frequency {
	case "daily":
		return d.AddDate(0, 0, 1)
	case "weekly":
		return d.AddDate(0, 0, 7)
	case "quarterly":
		return d.AddDate(0, 3, 0)
	case "semiannual":
		return d.AddDate(0, 6, 0)
	case "annual":
		return d.AddDate(1, 0, 0)
	}
	return d.AddDate(0, 1, 0)
}

// runWorker generates recurring invoices and runs automatic billing as they come due.
func (m *module) runWorker(ctx context.Context) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	first := time.After(90 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-first:
		case <-tick.C:
		}
		if m.a.Maint.Active() { // maintenance mode: no background work
			continue
		}
		if m.a.SingleCompany(ctx) { // no invoicing in single company mode: recurring invoices and agreements wait
			continue
		}
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("billing worker panicked", "panic", rec)
				}
			}()
			rows, err := m.a.DB.Query(ctx, `select id from recurring_invoices where enabled and next_run <= current_date order by next_run limit 200`)
			m.syncStalePending(ctx)
			if err != nil {
				return
			}
			var ids []int64
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
			for _, id := range ids {
				if _, err := m.generate(ctx, id, false, 0); err != nil {
					slog.Warn("recurring invoice not generated", "recurring", id, "err", err)
				}
			}
			m.autoBillDue(ctx)
			m.billDueAgreements(ctx)
		}()
	}
}
