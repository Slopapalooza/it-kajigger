package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

// Unbilled work and automatic billing.
//
// Time is billed per reply: every ticket reply with minutes worked carries the invoice that billed it, so an
// open ticket can be billed for the work so far and billed again later for the rest. Materials carry their
// invoice the same way. A sweep gathers a client's unbilled time and materials into one invoice, either on
// request or on the client's automatic billing schedule.

// hoursExpr is the billable hours for a sum of minutes, rounded up to the time increment in $inc.
const hoursExpr = `round((case when %[2]s::int > 0 then ceil(%[1]s / %[2]s::int::numeric) * %[2]s::int else %[1]s end) / 60.0, 2)`

func (s Settings) rateText() string { return strconv.FormatFloat(s.DefaultHourlyRate, 'f', 2, 64) }

// materialStatuses lists the material statuses that are ready to bill.
func (s Settings) materialStatuses() []string {
	if s.MaterialsBillOn == "ordered" {
		return []string{"ordered", "received", "used"}
	}
	return []string{"received", "used"}
}

// GET /billing/unbilled?client_id=&resolved_only=1: unbilled time (one row per ticket) in items, unbilled
// materials, and a per-client roll-up.
func (m *module) listUnbilled(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cid, _ := httpx.QInt64(r, "client_id")
	resolvedOnly := r.URL.Query().Get("resolved_only") == "1"
	allowed := access.Clients(r)
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	// Covered time must be current before it is left out.
	covRows, err := m.a.DB.Query(ctx, `select distinct client_id from agreements where ((covers_time and status <> 'draft') or release_labor) and ($1 = 0 or client_id = $1)`, cid)
	if err != nil {
		return err
	}
	covClients, err := pgx.CollectRows(covRows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, c := range covClients {
		if err := refreshCoverage(ctx, m.a.DB, c); err != nil {
			return err
		}
	}
	groups, err := unbilledGroups(ctx, m.a.DB, s, groupFilter{ClientID: cid, ResolvedOnly: resolvedOnly, Allowed: allowed})
	if err != nil {
		return err
	}
	times, err := m.timeRows(ctx, groups)
	if err != nil {
		return err
	}
	materials, err := m.a.QueryMaps(ctx, `select x.*, (x.status = any($3)) as ready from (`+materialSelect+`
		where m.billable and m.invoice_id is null and ($1 = 0 or m.client_id = $1) and (not $2 or t.status in ('resolved','closed')) and ($4::bigint[] is null or m.client_id = any($4))) x
		order by x.client_name, x.ticket_number, x.id limit 2000`, cid, resolvedOnly, s.materialStatuses(), allowed)
	if err != nil {
		return err
	}
	clients, err := m.a.QueryMaps(ctx, `with ma as (select m.client_id, count(*) as materials, sum(round(m.quantity * m.unit_price, 2)) as amount,
				count(*) filter (where m.status = any($3)) as materials_ready
			from ticket_materials m join tickets t on t.id = m.ticket_id
			where m.billable and m.invoice_id is null and ($1 = 0 or m.client_id = $1) and (not $2 or t.status in ('resolved','closed'))
			group by m.client_id)
		select c.id as client_id, c.name as client_name, coalesce(c.hourly_rate, $5::text::numeric) as rate,
			coalesce(ma.materials, 0) as materials, coalesce(ma.materials_ready, 0) as materials_ready, coalesce(ma.amount, 0) as materials_amount,
			c.auto_bill, c.auto_bill_next, c.auto_bill_last
		from clients c left join ma on ma.client_id = c.id
		where (ma.client_id is not null or c.id = any($6)) and ($4::bigint[] is null or c.id = any($4)) order by c.name`,
		cid, resolvedOnly, s.materialStatuses(), allowed, s.rateText(), groupClients(groups))
	if err != nil {
		return err
	}
	addTimeRollup(clients, groups)
	httpx.OK(w, map[string]any{"items": times, "total": len(times), "materials": materials, "clients": clients})
	return nil
}

// sweepOpts says what a sweep gathers.
type sweepOpts struct {
	Time, Materials bool
	ResolvedOnly    bool    // only tickets that are resolved or closed
	TicketIDs       []int64 // limit time to these tickets
	TimeEntryIDs    []int64 // limit time to these entries
	MaterialIDs     []int64 // limit materials to these; a hand-picked material is billed whatever its status
	Status          string  // status of the new invoice: draft or sent
	Automatic       bool    // on the client's schedule: leaves out time kept for billing by hand
}

type sweepResult struct {
	InvoiceID int64 `json:"invoice_id"`
	Tickets   int   `json:"tickets"`   // tickets with time on the invoice
	Materials int   `json:"materials"` // material lines on the invoice
}

// sweep builds one invoice from a client's unbilled time and materials and marks them billed. It returns a
// zero InvoiceID when there is nothing to bill.
func (m *module) sweep(ctx context.Context, tx pgx.Tx, s Settings, clientID int64, o sweepOpts, userID int64) (sweepResult, error) {
	var res sweepResult
	// Locking the client keeps two sweeps from billing the same work twice. "No key" lets a coverage run, which this one then
	// waits for, add its activity for the client.
	var taxExempt bool
	if err := tx.QueryRow(ctx, `select tax_exempt from clients where id = $1 and archived_at is null for no key update`, clientID).Scan(&taxExempt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return res, httpx.BadRequest("choose a client")
		}
		return res, err
	}
	type group struct {
		time      []itemInput
		materials []itemInput
	}
	groups := map[int64]*group{} // by ticket number
	at := func(number int64) *group {
		if groups[number] == nil {
			groups[number] = &group{}
		}
		return groups[number]
	}
	var timeEntryIDs, materialIDs []int64

	if o.Time {
		if err := applyCoverage(ctx, tx, clientID); err != nil {
			return res, err
		}
		groups, err := unbilledGroups(ctx, tx, s, groupFilter{ClientID: clientID, TicketIDs: o.TicketIDs, EntryIDs: o.TimeEntryIDs,
			ResolvedOnly: o.ResolvedOnly, Automatic: o.Automatic, Lock: true})
		if err != nil {
			return res, err
		}
		perTicket := map[int64]int{}
		for _, g := range groups {
			if g.TicketID != nil {
				perTicket[*g.TicketID]++
			}
		}
		subjects := map[int64][2]any{}
		if len(perTicket) > 0 {
			ids := make([]int64, 0, len(perTicket))
			for id := range perTicket {
				ids = append(ids, id)
			}
			rows, err := tx.Query(ctx, `select id, number, subject from tickets where id = any($1)`, ids)
			if err != nil {
				return res, err
			}
			for rows.Next() {
				var id, number int64
				var subject string
				if err := rows.Scan(&id, &number, &subject); err != nil {
					rows.Close()
					return res, err
				}
				subjects[id] = [2]any{number, subject}
			}
			rows.Close()
		}
		var noTicket []itemInput
		for _, g := range groups {
			wt := ""
			if g.WorkType != nil {
				wt = *g.WorkType
			}
			item := itemInput{Kind: "time", Quantity: json.Number(g.Hours), UnitPrice: json.Number(g.Rate), TaxRateID: s.LaborTaxRateID,
				TimeEntryIDs: g.EntryIDs, WorkTypeID: g.WorkTypeID}
			timeEntryIDs = append(timeEntryIDs, g.EntryIDs...)
			if g.TicketID == nil {
				item.Description = "Time without a ticket"
				if wt != "" {
					item.Description += ": " + wt
				}
				noTicket = append(noTicket, item)
				continue
			}
			info := subjects[*g.TicketID]
			number, _ := info[0].(int64)
			subject, _ := info[1].(string)
			item.TicketID = g.TicketID
			item.Description = fmt.Sprintf("Ticket #%d: %s", number, subject)
			if wt != "" && (!g.DefaultType || perTicket[*g.TicketID] > 1) {
				item.Description += " (" + wt + ")"
			}
			grp := at(number)
			grp.time = append(grp.time, item)
			if perTicket[*g.TicketID] > 0 {
				res.Tickets++
				perTicket[*g.TicketID] = -1 // count each ticket once
			}
		}
		if len(noTicket) > 0 {
			at(1 << 62).time = noTicket // after every ticket
		}
	}
	if o.Materials {
		rows, err := tx.Query(ctx, `select tm.id, tm.ticket_id, t.number, tm.product_id, tm.description, tm.quantity::text, tm.unit_price::text, tm.tax_rate_id
			from ticket_materials tm join tickets t on t.id = tm.ticket_id
			where tm.client_id = $1 and tm.billable and tm.invoice_id is null
				and (case when $2::bigint[] is null then tm.status = any($3) else tm.id = any($2) end)
				and (not $4 or t.status in ('resolved','closed'))
			order by t.number, tm.id for update of tm`, clientID, o.MaterialIDs, s.materialStatuses(), o.ResolvedOnly)
		if err != nil {
			return res, err
		}
		for rows.Next() {
			var id, tid, number int64
			var product, taxRate *int64
			var desc, qty, price string
			if err := rows.Scan(&id, &tid, &number, &product, &desc, &qty, &price, &taxRate); err != nil {
				rows.Close()
				return res, err
			}
			g := at(number)
			g.materials = append(g.materials, itemInput{TicketID: &tid, MaterialID: &id, ProductID: product, Kind: "material",
				Description: fmt.Sprintf("%s (ticket #%d)", desc, number), Quantity: json.Number(qty), UnitPrice: json.Number(price), TaxRateID: taxRate})
			materialIDs = append(materialIDs, id)
			res.Materials++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return res, err
		}
	}
	if len(groups) == 0 {
		return res, nil
	}
	numbers := make([]int64, 0, len(groups))
	for n := range groups {
		numbers = append(numbers, n)
	}
	sort.Slice(numbers, func(i, j int) bool { return numbers[i] < numbers[j] })
	var items []itemInput
	for _, n := range numbers {
		items = append(items, groups[n].time...)
		items = append(items, groups[n].materials...)
	}
	status := "draft"
	if o.Status == "sent" {
		status = "sent"
	}
	id, err := m.newInvoice(ctx, tx, s, invoiceInput{ClientID: clientID}, status, 0, userID)
	if err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `update time_entries set invoice_id = $1, updated_at = now() where id = any($2)`, id, timeEntryIDs); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `update ticket_materials set invoice_id = $1, updated_at = now() where id = any($2)`, id, materialIDs); err != nil {
		return res, err
	}
	if err := writeItems(ctx, tx, id, taxExempt, items); err != nil {
		return res, err
	}
	res.InvoiceID = id
	return res, nil
}

// POST /billing/unbilled/invoice {client_id, ticket_ids, material_ids}: a draft invoice for the hand-picked
// tickets' unbilled time and the hand-picked materials.
func (m *module) invoiceUnbilled(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ClientID     int64   `json:"client_id"`
		TicketIDs    []int64 `json:"ticket_ids"`
		TimeEntryIDs []int64 `json:"time_entry_ids"`
		MaterialIDs  []int64 `json:"material_ids"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ClientID <= 0 || len(in.TicketIDs)+len(in.TimeEntryIDs)+len(in.MaterialIDs) == 0 {
		return httpx.BadRequest("choose a client and at least one ticket or material")
	}
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var res sweepResult
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var e error
		o := sweepOpts{Time: len(in.TicketIDs)+len(in.TimeEntryIDs) > 0, Materials: len(in.MaterialIDs) > 0, MaterialIDs: in.MaterialIDs}
		if len(in.TimeEntryIDs) > 0 {
			o.TimeEntryIDs = in.TimeEntryIDs
		} else {
			o.TicketIDs = in.TicketIDs
		}
		res, e = m.sweep(ctx, tx, s, in.ClientID, o, auth.From(ctx).ID)
		if e == nil && res.InvoiceID == 0 {
			return httpx.Conflict("nothing in that selection is unbilled for this client")
		}
		return e
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "invoice", res.InvoiceID, in.ClientID, fmt.Sprintf("Invoiced unbilled work: time from %d ticket(s), %d material(s)", res.Tickets, res.Materials))
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": res.InvoiceID, "invoice_id": res.InvoiceID, "tickets": res.Tickets, "materials": res.Materials})
	return nil
}

// afterSweep emails a sent invoice and charges the saved payment method when asked to. what names the invoice's
// origin in activity entries ("automatic billing", "agreement Managed services"). userID is the technician who
// started it (0 for the billing worker); a charge they start is recorded as theirs. A failed email or charge is
// logged as an error activity, because the invoice is already marked sent and nobody may be watching.
func (m *module) afterSweep(ctx context.Context, clientID, invoiceID int64, send, autopay bool, what string, userID int64) map[string]any {
	out := map[string]any{}
	if !send {
		return out
	}
	to, err := m.emailInvoice(ctx, invoiceID)
	out["emailed"], out["to"] = err == nil, to
	if err != nil {
		out["email_error"] = err.Error()
		slog.Warn("automatic invoice email not sent", "invoice", invoiceID, "err", err)
		var number string
		_ = m.a.DB.QueryRow(ctx, `select prefix || number from invoices where id = $1`, invoiceID).Scan(&number)
		m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.invoice_email_failed", Severity: "error",
			Message: fmt.Sprintf("Invoice %s (%s) is marked sent but was not emailed: %s. Send it again from the invoice.", number, what, err.Error()),
			Data:    map[string]any{"invoice_id": invoiceID}})
	}
	if autopay {
		// An invoice that owes nothing (a zero or credit total) is not charged.
		var due bool
		if err := m.a.DB.QueryRow(ctx, `select total - amount_paid > 0 from invoices where id = $1`, invoiceID).Scan(&due); err == nil && !due {
			out["charge_skipped"] = "nothing is due"
			return out
		}
		out["charge_attempted"] = true
		res, err := m.chargeSaved(ctx, invoiceID, "autopay", userID)
		if err != nil {
			out["autopay_error"] = err.Error()
			m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.autopay_failed", Severity: "error",
				Message: "Autopay failed for " + what + ": " + err.Error(), Data: map[string]any{"invoice_id": invoiceID}})
		} else {
			out["charged"], out["charge"] = true, res
		}
	}
	return out
}

// auditCharge records the charge afterSweep made (or tried) for a technician's request.
func (m *module) auditCharge(r *http.Request, clientID, invoiceID int64, out map[string]any) {
	if out["charge_attempted"] != true {
		return
	}
	if e, failed := out["autopay_error"].(string); failed {
		m.a.Audit(r, "charge", "invoice", invoiceID, clientID, "Charging the saved payment method failed: "+e)
		return
	}
	summary := "Charged the saved payment method"
	if res, ok := out["charge"].(map[string]any); ok {
		if cents, ok := res["total_cents"].(int64); ok {
			summary += " " + money(cents, "")
		}
		if st, _ := res["status"].(string); st != "" && st != "succeeded" {
			summary += " (" + st + ")"
		}
	}
	m.a.Audit(r, "charge", "invoice", invoiceID, clientID, summary)
}

// POST /billing/clients/{id}/sweep {time, materials, resolved_only, send}: bill the client's unbilled work
// now. Options left out fall back to the client's automatic billing choices. The schedule is not touched.
func (m *module) sweepClient(w http.ResponseWriter, r *http.Request) error {
	clientID, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Time         *bool `json:"time"`
		Materials    *bool `json:"materials"`
		ResolvedOnly *bool `json:"resolved_only"`
		Send         bool  `json:"send"`
		Autopay      bool  `json:"autopay"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var res sweepResult
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		o := sweepOpts{}
		if err := tx.QueryRow(ctx, `select auto_bill_time, auto_bill_materials, auto_bill_resolved_only from clients where id = $1`, clientID).
			Scan(&o.Time, &o.Materials, &o.ResolvedOnly); err != nil {
			return err
		}
		if in.Time != nil {
			o.Time = *in.Time
		}
		if in.Materials != nil {
			o.Materials = *in.Materials
		}
		if in.ResolvedOnly != nil {
			o.ResolvedOnly = *in.ResolvedOnly
		}
		if in.Send {
			o.Status = "sent"
		}
		var e error
		res, e = m.sweep(ctx, tx, s, clientID, o, auth.From(ctx).ID)
		return e
	})
	if err != nil {
		return err
	}
	if res.InvoiceID == 0 {
		httpx.OK(w, map[string]any{"invoice_id": nil, "tickets": 0, "materials": 0})
		return nil
	}
	m.a.Audit(r, "create", "invoice", res.InvoiceID, clientID, fmt.Sprintf("Swept unbilled work: time from %d ticket(s), %d material(s)", res.Tickets, res.Materials))
	out := m.afterSweep(ctx, clientID, res.InvoiceID, in.Send, in.Autopay, "swept unbilled work", auth.From(ctx).ID)
	m.auditCharge(r, clientID, res.InvoiceID, out)
	out["invoice_id"], out["tickets"], out["materials"] = res.InvoiceID, res.Tickets, res.Materials
	httpx.JSON(w, http.StatusCreated, out)
	return nil
}

// ---------------------------------------------------------------- per-client billing profile

var autoBillFrequency = map[string]bool{"off": true, "daily": true, "weekly": true, "monthly": true, "quarterly": true}

// firstAutoBillDate is the first billing date for a newly enabled schedule: tomorrow, next Monday, the first
// of next month, or the first day of next quarter.
func firstAutoBillDate(now time.Time, frequency string) time.Time {
	d := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch frequency {
	case "daily":
		return d.AddDate(0, 0, 1)
	case "weekly":
		days := (8 - int(d.Weekday())) % 7
		if days == 0 {
			days = 7
		}
		return d.AddDate(0, 0, days)
	case "quarterly":
		return time.Date(d.Year(), time.Month(((int(d.Month())-1)/3+1)*3+1), 1, 0, 0, 0, 0, time.UTC)
	}
	return time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, time.UTC)
}

// GET /billing/clients/{id}: the client's billing terms (with the defaults they fall back to), automatic
// billing choices, saved payment method, and what is waiting to be billed.
func (m *module) clientProfile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(ctx, `select c.id as client_id, c.name as client_name, c.billing_email::text as billing_email, c.tax_exempt, c.card_fee_exempt,
			c.net_days, coalesce(c.net_days, $2::int) as effective_net_days, $2::int as default_net_days,
			c.payment_terms, coalesce(nullif(c.payment_terms, ''), $3) as effective_payment_terms, $3 as default_payment_terms,
			c.hourly_rate, coalesce(c.hourly_rate, $4::text::numeric) as effective_hourly_rate, $4::text::numeric as default_hourly_rate,
			c.autopay_method, (c.autopay_method_id is not null) as has_autopay,
			c.auto_bill, c.auto_bill_time, c.auto_bill_materials, c.auto_bill_resolved_only, c.auto_bill_send, c.auto_bill_autopay, c.auto_bill_next, c.auto_bill_last,
			(select coalesce(sum(e.minutes), 0) from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
				where coalesce(t.client_id, e.client_id) = c.id and `+unbilledEntries+`) as unbilled_minutes,
			(select count(*) from ticket_materials tm where tm.client_id = c.id and tm.billable and tm.invoice_id is null) as unbilled_materials,
			(select coalesce(sum(round(tm.quantity * tm.unit_price, 2)), 0) from ticket_materials tm where tm.client_id = c.id and tm.billable and tm.invoice_id is null) as unbilled_materials_amount,
			(select coalesce(sum(i.total - i.amount_paid), 0) from invoices i where i.client_id = c.id and i.status in ('sent','viewed','partial')) as outstanding
		from clients c where c.id = $1`, id, s.NetDays, s.PaymentTerms, s.rateText())
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// PATCH /billing/clients/{id}/auto-billing: set the client's automatic billing schedule and what it sweeps.
func (m *module) putAutoBilling(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		AutoBill     *string `json:"auto_bill"`
		Time         *bool   `json:"auto_bill_time"`
		Materials    *bool   `json:"auto_bill_materials"`
		ResolvedOnly *bool   `json:"auto_bill_resolved_only"`
		Send         *bool   `json:"auto_bill_send"`
		Autopay      *bool   `json:"auto_bill_autopay"`
		Next         *string `json:"auto_bill_next"` // the next billing date; left out, a new schedule starts at the next period boundary
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.AutoBill != nil && !autoBillFrequency[*in.AutoBill] {
		return httpx.BadRequest("automatic billing must be off, daily, weekly, monthly, or quarterly")
	}
	if in.Next != nil {
		d, err := time.Parse("2006-01-02", *in.Next)
		if err != nil {
			return httpx.BadRequest("the next billing date must look like 2026-01-31")
		}
		if d.Before(kdb.Today()) {
			return httpx.BadRequest("the next billing date cannot be in the past")
		}
	}
	ctx := r.Context()
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var current string
		var timeOn, materialsOn bool
		if err := tx.QueryRow(ctx, `select auto_bill, auto_bill_time, auto_bill_materials from clients where id = $1 for update`, id).Scan(&current, &timeOn, &materialsOn); err != nil {
			return err
		}
		frequency := current
		if in.AutoBill != nil {
			frequency = *in.AutoBill
		}
		if in.Time != nil {
			timeOn = *in.Time
		}
		if in.Materials != nil {
			materialsOn = *in.Materials
		}
		if frequency != "off" && !timeOn && !materialsOn {
			return httpx.BadRequest("choose time, materials, or both for automatic billing to sweep")
		}
		next := in.Next
		if frequency != "off" && next == nil && frequency != current {
			d := firstAutoBillDate(kdb.Today(), frequency).Format("2006-01-02")
			next = &d
		}
		_, err := tx.Exec(ctx, `update clients set auto_bill = $2, auto_bill_time = coalesce($3, auto_bill_time), auto_bill_materials = coalesce($4, auto_bill_materials),
				auto_bill_resolved_only = coalesce($5, auto_bill_resolved_only), auto_bill_send = coalesce($6, auto_bill_send),
				auto_bill_autopay = coalesce($7, auto_bill_autopay),
				auto_bill_next = case when $2 = 'off' then null else coalesce($8::text::date, auto_bill_next) end,
				auto_bill_anchor_day = case when $2 <> 'off' and $8::text::date is not null then extract(day from $8::text::date) else auto_bill_anchor_day end,
				updated_at = now()
			where id = $1`, id, frequency, in.Time, in.Materials, in.ResolvedOnly, in.Send, in.Autopay, next)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "client", id, id, "Updated automatic billing")
	return m.clientProfile(w, r)
}

// ---------------------------------------------------------------- the schedule

// autoBill runs one client's automatic billing if it is due and moves the schedule forward. Claiming the
// client row first makes it safe if two servers run the worker.
func (m *module) autoBill(ctx context.Context, clientID int64) (sweepResult, error) {
	var res sweepResult
	s, err := m.settings(ctx)
	if err != nil {
		return res, err
	}
	var send, autopay bool
	var name string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var frequency string
		var due time.Time
		var anchorDay *int
		o := sweepOpts{Automatic: true}
		if err := tx.QueryRow(ctx, `select name, auto_bill, auto_bill_time, auto_bill_materials, auto_bill_resolved_only, auto_bill_send, auto_bill_autopay, auto_bill_next,
				auto_bill_anchor_day
			from clients where id = $1 and archived_at is null and auto_bill <> 'off' and auto_bill_next <= current_date for no key update`, clientID).
			Scan(&name, &frequency, &o.Time, &o.Materials, &o.ResolvedOnly, &send, &autopay, &due, &anchorDay); err != nil {
			return err
		}
		if send {
			o.Status = "sent"
		}
		var e error
		if res, e = m.sweep(ctx, tx, s, clientID, o, 0); e != nil {
			return e
		}
		// Advance from the scheduled date so a late run does not shift the cycle; missed cycles are skipped
		// (the sweep already picked up everything that was waiting).
		next := nextAfter(due, kdb.Today(), frequency, derefInt(anchorDay))
		_, e = tx.Exec(ctx, `update clients set auto_bill_last = current_date, auto_bill_next = $2 where id = $1`, clientID, next)
		return e
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return res, nil // not due (or another server took it)
	}
	if err != nil || res.InvoiceID == 0 {
		return res, err
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.invoice",
		Message: fmt.Sprintf("Automatic billing invoiced %s: time from %d ticket(s), %d material(s)", name, res.Tickets, res.Materials),
		Data:    map[string]any{"invoice_id": res.InvoiceID}})
	m.afterSweep(ctx, clientID, res.InvoiceID, send, autopay, "automatic billing", 0)
	return res, nil
}

// autoBillDue runs automatic billing for every client whose billing date has arrived.
func (m *module) autoBillDue(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select id from clients where archived_at is null and auto_bill <> 'off' and auto_bill_next <= current_date order by auto_bill_next limit 500`)
	if err != nil {
		slog.Warn("automatic billing: could not list clients", "err", err)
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
		if _, err := m.autoBill(ctx, id); err != nil {
			slog.Warn("automatic billing failed", "client", id, "err", err)
		}
	}
}

// POST /billing/auto-billing/run: run the automatic billing that is due right now instead of waiting for the
// next worker pass (admin).
func (m *module) runAutoBilling(w http.ResponseWriter, r *http.Request) error {
	m.autoBillDue(r.Context())
	m.a.Audit(r, "run", "setting", "billing", 0, "Ran automatic billing")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// timeRows turns time groups into the unbilled list's rows: one per ticket (or per client for time without a
// ticket), with the work types it holds.
func (m *module) timeRows(ctx context.Context, groups []timeGroup) ([]map[string]any, error) {
	type key struct{ client, ticket int64 }
	rows := map[key]map[string]any{}
	var order []key
	var ticketIDs []int64
	for _, g := range groups {
		k := key{g.ClientID, 0}
		if g.TicketID != nil {
			k.ticket = *g.TicketID
		}
		row := rows[k]
		if row == nil {
			row = map[string]any{"ticket_id": g.TicketID, "client_id": g.ClientID, "minutes": int64(0), "hours": 0.0, "amount": 0.0,
				"entry_ids": []int64{}, "work_types": []map[string]any{}, "last_worked_at": g.LastWorkedAt, "bill_by_hand": false}
			rows[k] = row
			order = append(order, k)
			if g.TicketID != nil {
				ticketIDs = append(ticketIDs, *g.TicketID)
			}
		}
		h, _ := strconv.ParseFloat(g.Hours, 64)
		a, _ := strconv.ParseFloat(g.Amount, 64)
		row["minutes"] = row["minutes"].(int64) + g.Minutes
		row["hours"] = round2(row["hours"].(float64) + h)
		row["amount"] = round2(row["amount"].(float64) + a)
		row["entry_ids"] = append(row["entry_ids"].([]int64), g.EntryIDs...)
		row["work_types"] = append(row["work_types"].([]map[string]any), map[string]any{"work_type_id": g.WorkTypeID, "name": g.WorkType,
			"minutes": g.Minutes, "hours": g.Hours, "rate": g.Rate, "amount": g.Amount})
		if g.ByHand {
			row["bill_by_hand"] = true
		}
		if g.LastWorkedAt > row["last_worked_at"].(string) {
			row["last_worked_at"] = g.LastWorkedAt
		}
	}
	info := map[int64]map[string]any{}
	if len(ticketIDs) > 0 {
		list, err := m.a.QueryMaps(ctx, `select t.id, t.number, t.subject, t.status, t.resolved_at, t.closed_at, (t.status in ('resolved','closed')) as resolved
			from tickets t where t.id = any($1)`, ticketIDs)
		if err != nil {
			return nil, err
		}
		for _, t := range list {
			info[t["id"].(int64)] = t
		}
	}
	names := map[int64]map[string]any{}
	clientRows, err := m.a.QueryMaps(ctx, `select id, name, hourly_rate from clients where id = any($1)`, groupClients(groups))
	if err != nil {
		return nil, err
	}
	for _, c := range clientRows {
		names[c["id"].(int64)] = c
	}
	out := make([]map[string]any, 0, len(order))
	for _, k := range order {
		row := rows[k]
		if c := names[k.client]; c != nil {
			row["client_name"], row["hourly_rate"] = c["name"], c["hourly_rate"]
		}
		if t := info[k.ticket]; t != nil {
			for _, f := range []string{"number", "subject", "status", "resolved_at", "closed_at", "resolved"} {
				row[f] = t[f]
			}
		} else {
			row["number"], row["subject"], row["status"], row["resolved"] = nil, "Time without a ticket", nil, true
		}
		if h := row["hours"].(float64); h > 0 {
			row["rate"] = round2(row["amount"].(float64) / h) // the average when work types differ
		}
		out = append(out, row)
	}
	return out, nil
}

func groupClients(groups []timeGroup) []int64 {
	seen := map[int64]bool{}
	out := []int64{}
	for _, g := range groups {
		if !seen[g.ClientID] {
			seen[g.ClientID] = true
			out = append(out, g.ClientID)
		}
	}
	return out
}

// addTimeRollup adds each client's unbilled time to the per-client rows.
func addTimeRollup(clients []map[string]any, groups []timeGroup) {
	type sum struct {
		tickets       map[int64]bool
		minutes       int64
		hours, amount float64
	}
	by := map[int64]*sum{}
	for _, g := range groups {
		x := by[g.ClientID]
		if x == nil {
			x = &sum{tickets: map[int64]bool{}}
			by[g.ClientID] = x
		}
		if g.TicketID != nil {
			x.tickets[*g.TicketID] = true
		} else {
			x.tickets[0] = true
		}
		h, _ := strconv.ParseFloat(g.Hours, 64)
		a, _ := strconv.ParseFloat(g.Amount, 64)
		x.minutes += g.Minutes
		x.hours += h
		x.amount += a
	}
	for _, c := range clients {
		x := by[c["client_id"].(int64)]
		if x == nil {
			x = &sum{tickets: map[int64]bool{}}
		}
		c["tickets"], c["minutes"], c["hours"], c["time_amount"] = len(x.tickets), x.minutes, round2(x.hours), round2(x.amount)
		mat := 0.0
		switch v := c["materials_amount"].(type) {
		case float64:
			mat = v
		case pgtype.Numeric: // what pgx returns for a numeric column; fmt.Sprint of it does not parse
			if f, err := v.Float64Value(); err == nil && f.Valid {
				mat = f.Float64
			}
		default:
			mat, _ = strconv.ParseFloat(fmt.Sprint(v), 64)
		}
		c["amount"] = round2(x.amount + mat)
	}
}
