package billing

// Agreements. Each period (billed in advance on next_bill_on) produces one invoice: flat-fee lines, a line per managed
// device count, a line per contact count. Covered time (applyCoverage) carries the agreement's id and is left out of
// time and materials billing; the included hours of a period are used in the order the work was done, and time
// beyond them stays billable.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

func (m *module) agreementRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listAgreements))
	r.Post("/", h(m.saveAgreement))
	r.Get("/{id}", h(m.getAgreement))
	r.Patch("/{id}", h(m.saveAgreement))
	r.Delete("/{id}", h(m.deleteAgreement))
	r.Get("/{id}/preview", h(m.previewAgreement))
	r.Post("/{id}/bill", h(m.billAgreementNow))
}

type agreement struct {
	ID, ClientID       int64
	Name, Status, Freq string
	StartsOn           time.Time
	EndsOn, NextBillOn *time.Time
	AutoSend, Autopay  bool
	CoversTime         bool
	CoveredTypes       []int64
	IncludedMinutes    *int
}

var errNotDue = errors.New("not due")

func loadAgreement(ctx context.Context, db dbtx, id int64) (*agreement, error) {
	a := &agreement{}
	err := db.QueryRow(ctx, `select id, client_id, name, status, frequency, starts_on, ends_on, next_bill_on, auto_send, autopay,
			covers_time, covered_work_type_ids, included_minutes from agreements where id = $1`, id).
		Scan(&a.ID, &a.ClientID, &a.Name, &a.Status, &a.Freq, &a.StartsOn, &a.EndsOn, &a.NextBillOn, &a.AutoSend, &a.Autopay,
			&a.CoversTime, &a.CoveredTypes, &a.IncludedMinutes)
	return a, err
}

// next returns the start of the period after the one starting on start. Periods keep the day of the month the
// agreement started on (the last day of shorter months).
func (a *agreement) next(start time.Time) time.Time {
	return advanceOn(start, a.Freq, a.StartsOn.Day())
}

// periodOf returns the start and end (exclusive) of the agreement period containing day.
func (a *agreement) periodOf(day time.Time) (time.Time, time.Time) {
	start := a.StartsOn
	for {
		next := a.next(start)
		if day.Before(next) || !next.After(start) {
			return start, next
		}
		start = next
	}
}

// periodLabel names the period that starts on start.
func (a *agreement) periodLabel(start time.Time) string {
	end := a.next(start).AddDate(0, 0, -1)
	switch a.Freq {
	case "quarterly":
		return fmt.Sprintf("%s to %s", start.Format("Jan 2006"), end.Format("Jan 2006"))
	case "annual":
		return fmt.Sprintf("%s to %s", start.Format("Jan 2, 2006"), end.Format("Jan 2, 2006"))
	}
	if start.Day() == 1 {
		return start.Format("January 2006")
	}
	return fmt.Sprintf("%s to %s", start.Format("Jan 2"), end.Format("Jan 2, 2006"))
}

// coverageLockClass is the first key of the advisory lock that makes coverage runs for one client take turns.
const coverageLockClass = 727279

// refreshCoverage runs applyCoverage in its own transaction.
func refreshCoverage(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, clientID int64) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return applyCoverage(ctx, tx, clientID) })
}

// applyCoverage recomputes which unbilled time of a client the client's agreements cover, for the current and the
// previous period of each agreement. Older time keeps what it had. It runs inside tx and holds the client's coverage
// lock until tx ends, so two runs (two technicians, the worker, a sweep) never both hand out the same allowance.
func applyCoverage(ctx context.Context, db pgx.Tx, clientID int64) error {
	if _, err := db.Exec(ctx, `select pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, coverageLockClass, clientID); err != nil {
		return err
	}
	rows, err := db.Query(ctx, `select id from agreements where client_id = $1 and status <> 'draft' and covers_time order by starts_on, id`, clientID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	today := kdb.Today()
	var windows [][2]time.Time
	type entry struct {
		id       int64
		started  time.Time
		minutes  int
		workType *int64
	}
	// Reset the coverage of unbilled time in the windows being recomputed, then cover it again in order.
	for _, aid := range ids {
		a, err := loadAgreement(ctx, db, aid)
		if err != nil {
			return err
		}
		cur, curEnd := a.periodOf(today)
		prevStart := cur
		if cur.After(a.StartsOn) {
			prevStart, _ = a.periodOf(cur.AddDate(0, 0, -1))
		}
		windows = append(windows, [2]time.Time{prevStart, curEnd})
	}
	if len(windows) == 0 {
		_, err := db.Exec(ctx, `update time_entries e set agreement_id = null from tickets t
			where e.agreement_id is not null and e.invoice_id is null and t.id = e.ticket_id and t.client_id = $1`, clientID)
		if err == nil {
			_, err = db.Exec(ctx, `update time_entries set agreement_id = null where agreement_id is not null and invoice_id is null and client_id = $1`, clientID)
		}
		return err
	}
	for _, w := range windows {
		if _, err := db.Exec(ctx, `update time_entries e set agreement_id = null
			where e.agreement_id is not null and e.invoice_id is null and e.started_at >= $2 and e.started_at < $3
				and coalesce((select t.client_id from tickets t where t.id = e.ticket_id), e.client_id) = $1`, clientID, kdb.Midnight(w[0]), kdb.Midnight(w[1])); err != nil {
			return err
		}
	}
	for _, aid := range ids {
		a, err := loadAgreement(ctx, db, aid)
		if err != nil {
			return err
		}
		cur, curEnd := a.periodOf(today)
		periods := [][2]time.Time{{cur, curEnd}}
		if cur.After(a.StartsOn) {
			ps, pe := a.periodOf(cur.AddDate(0, 0, -1))
			periods = append([][2]time.Time{{ps, pe}}, periods...)
		}
		for _, p := range periods {
			from, to := p[0], p[1]
			if from.Before(a.StartsOn) {
				from = a.StartsOn
			}
			if a.EndsOn != nil && to.After(a.EndsOn.AddDate(0, 0, 1)) {
				to = a.EndsOn.AddDate(0, 0, 1)
			}
			if !to.After(from) {
				continue
			}
			// Time already covered in this period (by this agreement, possibly invoiced lines are never covered) counts first.
			var used int
			if err := db.QueryRow(ctx, `select coalesce(sum(minutes), 0) from time_entries where agreement_id = $1 and started_at >= $2 and started_at < $3`,
				a.ID, kdb.Midnight(from), kdb.Midnight(to)).Scan(&used); err != nil {
				return err
			}
			rows, err := db.Query(ctx, `select e.id, e.started_at, e.minutes, e.work_type_id from time_entries e
				left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
				where coalesce(t.client_id, e.client_id) = $1 and e.invoice_id is null and e.agreement_id is null and e.billable
					and coalesce(wt.billable, true) and e.started_at >= $2 and e.started_at < $3
					and (cardinality($4::bigint[]) = 0 or e.work_type_id = any($4))
				order by e.started_at, e.id`, clientID, kdb.Midnight(from), kdb.Midnight(to), a.CoveredTypes)
			if err != nil {
				return err
			}
			list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (entry, error) {
				var x entry
				err := r.Scan(&x.id, &x.started, &x.minutes, &x.workType)
				return x, err
			})
			if err != nil {
				return err
			}
			var covered []int64
			for _, x := range list {
				if a.IncludedMinutes != nil && used+x.minutes > *a.IncludedMinutes {
					break // the allowance is used up; this and later time is billable
				}
				used += x.minutes
				covered = append(covered, x.id)
			}
			if len(covered) > 0 {
				// Only time that is still unbilled and uncovered: an entry invoiced meanwhile is never marked covered.
				if _, err := db.Exec(ctx, `update time_entries set agreement_id = $1 where id = any($2) and invoice_id is null and agreement_id is null`, a.ID, covered); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// agreementLines computes the invoice lines of one period, counting devices and contacts now.
func (m *module) agreementLines(ctx context.Context, db dbtx, s Settings, a *agreement, periodStart time.Time) ([]itemInput, error) {
	var devices, workstations, servers, contacts int64
	if err := db.QueryRow(ctx, `select
			(select count(*) from devices where client_id = $1 and approval = 'approved'),
			(select count(*) from devices where client_id = $1 and approval = 'approved' and role = 'workstation'),
			(select count(*) from devices where client_id = $1 and approval = 'approved' and role = 'server'),
			(select count(*) from contacts where client_id = $1 and archived_at is null)`, a.ClientID).Scan(&devices, &workstations, &servers, &contacts); err != nil {
		return nil, err
	}
	rows, err := db.Query(ctx, `select kind, description, quantity::text, unit_price::text, device_role, product_id, tax_rate_id
		from agreement_items where agreement_id = $1 order by position, id`, a.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	label := a.periodLabel(periodStart)
	var out []itemInput
	for rows.Next() {
		var kind, desc, qty, price, role string
		var product, tax *int64
		if err := rows.Scan(&kind, &desc, &qty, &price, &role, &product, &tax); err != nil {
			return nil, err
		}
		switch kind {
		case "per_device":
			n := devices
			switch role {
			case "workstation":
				n = workstations
			case "server":
				n = servers
			}
			qty = strconv.FormatInt(n, 10)
		case "per_contact":
			qty = strconv.FormatInt(contacts, 10)
		}
		out = append(out, itemInput{Kind: "item", ProductID: product, TaxRateID: tax, Description: fmt.Sprintf("%s (%s)", desc, label),
			Quantity: json.Number(qty), UnitPrice: json.Number(price)})
	}
	return out, rows.Err()
}

// billAgreement creates the invoice for the agreement's next period and moves next_bill_on one period on.
// dueOnly (the worker) bills only when that period has started, checked after taking the lock, so an agreement
// billed meanwhile by "Bill next period now" or another server is not billed a second time.
func (m *module) billAgreement(ctx context.Context, tx pgx.Tx, s Settings, id, userID int64, dueOnly bool) (int64, *agreement, error) {
	var due bool
	if err := tx.QueryRow(ctx, `select coalesce(next_bill_on, starts_on) <= current_date from agreements where id = $1 for update`, id).Scan(&due); err != nil {
		return 0, nil, err
	}
	if dueOnly && !due {
		return 0, nil, errNotDue
	}
	a, err := loadAgreement(ctx, tx, id)
	if err != nil {
		return 0, nil, err
	}
	if a.Status != "active" {
		return 0, a, httpx.Conflict("only an active agreement is billed")
	}
	start := a.StartsOn
	if a.NextBillOn != nil {
		start = *a.NextBillOn
	}
	if a.EndsOn != nil && start.After(*a.EndsOn) {
		return 0, a, httpx.Conflict("the agreement has ended")
	}
	items, err := m.agreementLines(ctx, tx, s, a, start)
	if err != nil {
		return 0, a, err
	}
	if len(items) == 0 {
		return 0, a, httpx.Conflict("the agreement has no lines to bill")
	}
	status := "draft"
	if a.AutoSend {
		status = "sent"
	}
	issue := start.Format("2006-01-02")
	if today := kdb.Today(); start.After(today) {
		issue = today.Format("2006-01-02")
	}
	note := a.Name + ", " + a.periodLabel(start)
	invID, err := m.newInvoice(ctx, tx, s, invoiceInput{ClientID: a.ClientID, IssueDate: &issue, Items: &items, InternalNote: &note}, status, 0, userID)
	if err != nil {
		return 0, a, err
	}
	next := a.next(start)
	if _, err := tx.Exec(ctx, `update invoices set agreement_id = $2 where id = $1`, invID, a.ID); err != nil {
		return 0, a, err
	}
	if _, err := tx.Exec(ctx, `update agreements set next_bill_on = $2, last_billed_on = $3,
			status = case when ends_on is not null and $2 > ends_on then 'ended' else status end, updated_at = now() where id = $1`,
		a.ID, next, start); err != nil {
		return 0, a, err
	}
	return invID, a, nil
}

// billDueAgreements bills every active agreement whose next period has started (run by the billing worker).
func (m *module) billDueAgreements(ctx context.Context) {
	s, err := m.settings(ctx)
	if err != nil {
		return
	}
	rows, err := m.a.DB.Query(ctx, `select id from agreements where status = 'active' and coalesce(next_bill_on, starts_on) <= current_date order by id limit 200`)
	if err != nil {
		return
	}
	ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	for _, id := range ids {
		var invID int64
		var a *agreement
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var err error
			invID, a, err = m.billAgreement(ctx, tx, s, id, 0, true)
			return err
		})
		if errors.Is(err, errNotDue) {
			continue
		}
		if err != nil {
			slog.Warn("agreement not billed", "agreement", id, "err", err)
			continue
		}
		m.afterSweep(ctx, a.ClientID, invID, a.AutoSend, a.AutoSend && a.Autopay, "agreement "+a.Name, 0)
	}
	// Coverage follows new time even when nobody opens billing.
	rows, err = m.a.DB.Query(ctx, `select distinct client_id from agreements where covers_time and status <> 'draft'`)
	if err != nil {
		return
	}
	clients, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	for _, c := range clients {
		if err := refreshCoverage(ctx, m.a.DB, c); err != nil {
			slog.Warn("agreement coverage", "client", c, "err", err)
		}
	}
}

// ---------------------------------------------------------------- HTTP

const agreementSelect = `select a.*, c.name as client_name,
	(select count(*) from devices d where d.client_id = a.client_id and d.approval = 'approved') as device_count,
	(select count(*) from contacts k where k.client_id = a.client_id and k.archived_at is null) as contact_count,
	(select coalesce(sum(case it.kind
		when 'per_device' then it.unit_price * (select count(*) from devices d where d.client_id = a.client_id and d.approval = 'approved'
			and (it.device_role = 'any' or d.role = it.device_role))
		when 'per_contact' then it.unit_price * (select count(*) from contacts k where k.client_id = a.client_id and k.archived_at is null)
		else it.unit_price * it.quantity end), 0) from agreement_items it where it.agreement_id = a.id) as period_amount,
	(select count(*) from invoices i where i.agreement_id = a.id) as invoice_count
	from agreements a join clients c on c.id = a.client_id`

func (m *module) listAgreements(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	qs := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("a.client_id = ?", v)
	}
	if v := qs.Get("status"); v != "" {
		add("a.status = ?", v)
	}
	if v := strings.TrimSpace(qs.Get("q")); v != "" {
		add("(a.name ilike '%' || ? || '%' or c.name ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "a.client_id", &args, false))
	cond := strings.Join(where, " and ")
	ctx := r.Context()
	// The headline numbers cover every agreement in view, not just this page: active ones and their monthly value.
	var total, active int64
	var monthly float64
	if err := m.a.DB.QueryRow(ctx, `select count(*), count(*) filter (where x.status = 'active'),
			coalesce(sum(x.period_amount / case x.frequency when 'quarterly' then 3 when 'annual' then 12 else 1 end) filter (where x.status = 'active'), 0)::float8
		from (`+agreementSelect+` where `+cond+`) x`, args...).Scan(&total, &active, &monthly); err != nil {
		return err
	}
	order := "a.status = 'active' desc, c.name, a.name"
	sorts := map[string]string{"name": "a.name", "client": "c.name", "frequency": "a.frequency", "next_bill_on": "a.next_bill_on", "status": "a.status"}
	if v := qs.Get("sort"); v != "" {
		dir := "asc"
		if strings.HasPrefix(v, "-") {
			dir, v = "desc", v[1:]
		}
		if expr, ok := sorts[v]; ok {
			order = expr + " " + dir + " nulls last, a.id"
		}
	}
	items, err := m.a.QueryMaps(ctx, agreementSelect+` where `+cond+` order by `+order+
		` limit `+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+` offset `+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": items, "total": total, "active_count": active, "monthly_amount": round2(monthly)})
	return nil
}

func (m *module) getAgreement(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	row, err := m.a.QueryMap(ctx, agreementSelect+` where a.id = $1`, id)
	if err != nil {
		return err
	}
	if row["items"], err = m.a.QueryMaps(ctx, `select id, position, kind, description, quantity, unit_price, device_role, product_id, tax_rate_id
		from agreement_items where agreement_id = $1 order by position, id`, id); err != nil {
		return err
	}
	// Use of the included hours in the current period.
	a, err := loadAgreement(ctx, m.a.DB, id)
	if err != nil {
		return err
	}
	if a.CoversTime {
		_ = refreshCoverage(ctx, m.a.DB, a.ClientID)
		from, to := a.periodOf(kdb.Today())
		from, to = kdb.Midnight(from), kdb.Midnight(to)
		var used, overage int
		_ = m.a.DB.QueryRow(ctx, `select coalesce(sum(minutes), 0) from time_entries where agreement_id = $1 and started_at >= $2 and started_at < $3`, id, from, to).Scan(&used)
		_ = m.a.DB.QueryRow(ctx, `select coalesce(sum(e.minutes), 0) from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			where coalesce(t.client_id, e.client_id) = $1 and e.agreement_id is null and e.billable and coalesce(wt.billable, true)
				and e.started_at >= $2 and e.started_at < $3 and (cardinality($4::bigint[]) = 0 or e.work_type_id = any($4))`,
			a.ClientID, from, to, a.CoveredTypes).Scan(&overage)
		row["usage"] = map[string]any{"period_start": from.Format("2006-01-02"), "period_end": to.AddDate(0, 0, -1).Format("2006-01-02"),
			"included_minutes": a.IncludedMinutes, "covered_minutes": used, "billable_minutes": overage}
	}
	row["invoices"], err = m.a.QueryMaps(ctx, `select id, prefix || number as number, status, issue_date, total from invoices where agreement_id = $1 order by id desc limit 24`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

type agreementItem struct {
	Kind        string      `json:"kind"`
	Description string      `json:"description"`
	Quantity    json.Number `json:"quantity"`
	UnitPrice   json.Number `json:"unit_price"`
	DeviceRole  string      `json:"device_role"`
	ProductID   *int64      `json:"product_id"`
	TaxRateID   *int64      `json:"tax_rate_id"`
}

func (m *module) saveAgreement(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	var in struct {
		ClientID        *int64           `json:"client_id"`
		Name            *string          `json:"name"`
		Status          *string          `json:"status"`
		StartsOn        *string          `json:"starts_on"`
		EndsOn          *string          `json:"ends_on"`
		ClearEndsOn     bool             `json:"clear_ends_on"`
		Frequency       *string          `json:"frequency"`
		NextBillOn      *string          `json:"next_bill_on"`
		AutoSend        *bool            `json:"auto_send"`
		Autopay         *bool            `json:"autopay"`
		CoversTime      *bool            `json:"covers_time"`
		CoveredTypes    *[]int64         `json:"covered_work_type_ids"`
		IncludedMinutes *int             `json:"included_minutes"`
		Unlimited       bool             `json:"unlimited"`
		Notes           *string          `json:"notes"`
		Items           *[]agreementItem `json:"items"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if in.Status != nil && !slices.Contains([]string{"draft", "active", "ended"}, *in.Status) {
		return httpx.BadRequest("status must be draft, active, or ended")
	}
	if in.Frequency != nil && !slices.Contains([]string{"monthly", "quarterly", "annual"}, *in.Frequency) {
		return httpx.BadRequest("frequency must be monthly, quarterly, or annual")
	}
	if in.Items != nil {
		for i, it := range *in.Items {
			if strings.TrimSpace(it.Description) == "" {
				return httpx.BadRequest(fmt.Sprintf("line %d needs a description", i+1))
			}
			if !slices.Contains([]string{"fixed", "per_device", "per_contact"}, it.Kind) {
				return httpx.BadRequest("line kind must be fixed, per_device, or per_contact")
			}
		}
	}
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if id == 0 {
			if in.ClientID == nil || in.Name == nil || strings.TrimSpace(*in.Name) == "" {
				return httpx.BadRequest("client_id and name are required")
			}
			if err := access.Allowed(r, in.ClientID, false); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `insert into agreements (client_id, name, starts_on) values ($1, $2, coalesce($3::text::date, current_date)) returning id`,
				*in.ClientID, strings.TrimSpace(*in.Name), in.StartsOn).Scan(&id); err != nil {
				return err
			}
		}
		included := in.IncludedMinutes
		if _, err := tx.Exec(ctx, `update agreements set
				name = coalesce(nullif(trim($2), ''), name), status = coalesce($3, status), starts_on = coalesce($4::text::date, starts_on),
				ends_on = case when $5 then null else coalesce($6::text::date, ends_on) end, frequency = coalesce($7, frequency),
				next_bill_on = coalesce($8::text::date, next_bill_on), auto_send = coalesce($9, auto_send), autopay = coalesce($10, autopay),
				covers_time = coalesce($11, covers_time), covered_work_type_ids = coalesce($12, covered_work_type_ids),
				included_minutes = case when $13 then null else coalesce($14, included_minutes) end, notes = coalesce($15, notes), updated_at = now()
			where id = $1`, id, in.Name, in.Status, in.StartsOn, in.ClearEndsOn, in.EndsOn, in.Frequency, in.NextBillOn, in.AutoSend, in.Autopay,
			in.CoversTime, in.CoveredTypes, in.Unlimited, included, in.Notes); err != nil {
			return err
		}
		// A new agreement bills its first period from its start.
		if _, err := tx.Exec(ctx, `update agreements set next_bill_on = starts_on where id = $1 and next_bill_on is null`, id); err != nil {
			return err
		}
		if in.Items != nil {
			if _, err := tx.Exec(ctx, `delete from agreement_items where agreement_id = $1`, id); err != nil {
				return err
			}
			for i, it := range *in.Items {
				qty, err := decimalText(it.Quantity, "1", fmt.Sprintf("line %d quantity", i+1), false)
				if err != nil {
					return err
				}
				price, err := decimalText(it.UnitPrice, "0", fmt.Sprintf("line %d price", i+1), true)
				if err != nil {
					return err
				}
				role := it.DeviceRole
				if role == "" {
					role = "any"
				}
				if _, err := tx.Exec(ctx, `insert into agreement_items (agreement_id, position, kind, description, quantity, unit_price, device_role, product_id, tax_rate_id)
					values ($1, $2, $3, $4, $5::text::numeric, $6::text::numeric, $7, $8, $9)`, id, i, it.Kind, strings.TrimSpace(it.Description), qty, price, role, it.ProductID, it.TaxRateID); err != nil {
					return err
				}
			}
		}
		var clientID int64
		if err := tx.QueryRow(ctx, `select client_id from agreements where id = $1`, id).Scan(&clientID); err != nil {
			return err
		}
		return applyCoverage(ctx, tx, clientID)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "agreement", id, derefID(in.ClientID), "Saved an agreement")
	r = r.WithContext(ctx)
	rctx := chi.RouteContext(r.Context())
	if rctx != nil && chi.URLParam(r, "id") == "" {
		rctx.URLParams.Add("id", strconv.FormatInt(id, 10))
	}
	return m.getAgreement(w, r)
}

func (m *module) deleteAgreement(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var invoices int
	var clientID int64
	if err := m.a.DB.QueryRow(r.Context(), `select client_id, (select count(*) from invoices where agreement_id = $1) from agreements where id = $1`, id).Scan(&clientID, &invoices); err != nil {
		return err
	}
	if invoices > 0 {
		return httpx.Conflict("this agreement has invoices; end it instead")
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from agreements where id = $1`, id); err != nil {
		return err
	}
	_ = refreshCoverage(r.Context(), m.a.DB, clientID)
	m.a.Audit(r, "delete", "agreement", id, clientID, "Deleted an agreement")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// GET /billing/agreements/{id}/preview: the lines the next invoice would have, with today's counts.
func (m *module) previewAgreement(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	a, err := loadAgreement(ctx, m.a.DB, id)
	if err != nil {
		return err
	}
	start := a.StartsOn
	if a.NextBillOn != nil {
		start = *a.NextBillOn
	}
	items, err := m.agreementLines(ctx, m.a.DB, s, a, start)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"period_start": start.Format("2006-01-02"), "period": a.periodLabel(start), "items": items})
	return nil
}

// POST /billing/agreements/{id}/bill: invoice the next period now.
func (m *module) billAgreementNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var invID int64
	var a *agreement
	if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var err error
		invID, a, err = m.billAgreement(ctx, tx, s, id, auth.From(ctx).ID, false)
		return err
	}); err != nil {
		return err
	}
	m.a.Audit(r, "create", "invoice", invID, a.ClientID, "Billed agreement "+a.Name)
	out := m.afterSweep(ctx, a.ClientID, invID, a.AutoSend, a.AutoSend && a.Autopay, "agreement "+a.Name, auth.From(ctx).ID)
	out["invoice_id"] = invID
	m.auditCharge(r, a.ClientID, invID, out)
	httpx.JSON(w, http.StatusCreated, out)
	return nil
}
