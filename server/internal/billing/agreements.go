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

// lockCoverage takes the client's coverage lock until tx ends. Whoever also locks an agreement takes this one first.
func lockCoverage(ctx context.Context, tx pgx.Tx, clientID int64) error {
	_, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, coverageLockClass, clientID)
	return err
}

// applyCoverage recomputes which unbilled time of a client the client's agreements cover, for the current and the
// previous period of each agreement. Older time keeps what it had. It runs inside tx and holds the client's coverage
// lock until tx ends, so two runs (two technicians, the worker, a sweep) never both hand out the same allowance.
func applyCoverage(ctx context.Context, db pgx.Tx, clientID int64) error {
	if err := lockCoverage(ctx, db, clientID); err != nil {
		return err
	}
	// An ended agreement covers labor through its end date. One without a date never ran.
	rows, err := db.Query(ctx, `select id from agreements where client_id = $1 and covers_time
		and (status = 'active' or (status = 'ended' and ends_on is not null)) order by starts_on, id`, clientID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if err := releaseLabor(ctx, db, clientID, ids); err != nil {
		return err
	}
	today := kdb.Today()
	var windows [][2]time.Time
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
			if err := coverPeriod(ctx, db, a, clientID, p[0], p[1], nil, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// coverPeriod marks the client's unbilled time in one period of an agreement (from up to, not including, to) as covered,
// in the order it was worked, until the included hours are used up. only limits it to these entries; nil is all of them.
// Labor kept for billing by hand never takes included hours (other labor would lose them and be billed by itself), so
// an agreement with included hours leaves it alone unless byHand says otherwise.
func coverPeriod(ctx context.Context, db pgx.Tx, a *agreement, clientID int64, from, to time.Time, only []int64, byHand bool) error {
	if from.Before(a.StartsOn) {
		from = a.StartsOn
	}
	if a.EndsOn != nil && to.After(a.EndsOn.AddDate(0, 0, 1)) {
		to = a.EndsOn.AddDate(0, 0, 1)
	}
	if !to.After(from) {
		return nil
	}
	// Time already covered in this period (by this agreement, possibly invoiced lines are never covered) counts first.
	var used int
	if err := db.QueryRow(ctx, `select coalesce(sum(minutes), 0) from time_entries where agreement_id = $1 and started_at >= $2 and started_at < $3`,
		a.ID, kdb.Midnight(from), kdb.Midnight(to)).Scan(&used); err != nil {
		return err
	}
	rows, err := db.Query(ctx, `select e.id, e.minutes from time_entries e
		left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
		where coalesce(t.client_id, e.client_id) = $1 and e.invoice_id is null and e.agreement_id is null and e.billable
			and coalesce(wt.billable, true) and e.started_at >= $2 and e.started_at < $3
			and (cardinality($4::bigint[]) = 0 or e.work_type_id = any($4)) and ($5::bigint[] is null or e.id = any($5))
			and ($6 or not e.bill_by_hand)
		order by e.started_at, e.id`, clientID, kdb.Midnight(from), kdb.Midnight(to), a.CoveredTypes, only, byHand || a.IncludedMinutes == nil)
	if err != nil {
		return err
	}
	type entry struct {
		id      int64
		minutes int
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (entry, error) {
		var x entry
		err := r.Scan(&x.id, &x.minutes)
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
	if len(covered) == 0 {
		return nil
	}
	// Only time that is still unbilled and uncovered: an entry invoiced meanwhile is never marked covered.
	_, err = db.Exec(ctx, `update time_entries set agreement_id = $1 where id = any($2) and invoice_id is null and agreement_id is null`, a.ID, covered)
	return err
}

// coverFrom covers these entries under the agreement from a day on, period by period up to today.
func coverFrom(ctx context.Context, db pgx.Tx, a *agreement, clientID int64, from time.Time, entries []int64, byHand bool) error {
	if from.Before(a.StartsOn) {
		from = a.StartsOn
	}
	for start, end := a.periodOf(from); !start.After(kdb.Today()) && end.After(start); start, end = end, a.next(end) {
		if err := coverPeriod(ctx, db, a, clientID, start, end, entries, byHand); err != nil {
			return err
		}
	}
	return nil
}

// releaseLabor takes labor after the end off the client's ended agreements that are marked for it: by migration 0322,
// or because their end was moved to an earlier day. It stays marked for billing by hand, because it can be months of work
// that the client does not expect on the next automatic invoice: it waits under Unbilled work for a person. Only another
// agreement that covers labor without a limit takes it, since that changes no invoice. It runs once each time an
// agreement is marked, under the client's coverage lock.
func releaseLabor(ctx context.Context, db pgx.Tx, clientID int64, covering []int64) error {
	rows, err := db.Query(ctx, `select id from agreements where client_id = $1 and release_labor order by id for update`, clientID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		ended, err := loadAgreement(ctx, db, id)
		if err != nil {
			return err
		}
		var after *time.Time // nil: it never ran, so nothing is covered
		if ended.EndsOn != nil {
			t := kdb.Midnight(ended.EndsOn.AddDate(0, 0, 1))
			after = &t
		}
		var released []int64
		var first *time.Time
		if err := db.QueryRow(ctx, `with x as (update time_entries set agreement_id = null, bill_by_hand = true
				where agreement_id = $1 and invoice_id is null and ($2::timestamptz is null or started_at >= $2) returning id, started_at)
			select coalesce(array_agg(id), '{}'), min(started_at) from x`, id, after).Scan(&released, &first); err != nil {
			return err
		}
		if first != nil {
			for _, aid := range covering {
				a, err := loadAgreement(ctx, db, aid)
				if err != nil {
					return err
				}
				if err := coverFrom(ctx, db, a, clientID, kdb.DateOf(*first), released, false); err != nil {
					return err
				}
			}
		}
		if _, err := db.Exec(ctx, `update agreements set release_labor = false where id = $1`, id); err != nil {
			return err
		}
		// What is ready to bill now is worth telling; time that is not billable anyway is not.
		var minutes int
		if err := db.QueryRow(ctx, `select coalesce(sum(e.minutes), 0) from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			where e.id = any($1) and e.agreement_id is null and e.billable and coalesce(wt.billable, true) and (t.id is null or t.billable)`, released).Scan(&minutes); err != nil {
			return err
		}
		if minutes == 0 {
			continue
		}
		msg := fmt.Sprintf("The agreement %s never ran, but labor counted as covered by it.", ended.Name)
		if ended.EndsOn != nil {
			msg = fmt.Sprintf("The agreement %s ended on %s, but later labor still counted as covered by it.", ended.Name, ended.EndsOn.Format("January 2, 2006"))
		}
		msg += fmt.Sprintf(" %d h %d min of that labor is back under Unbilled work. Automatic billing leaves it out: check whether another agreement includes it, and bill the rest by hand.", minutes/60, minutes%60)
		if _, err := db.Exec(ctx, `insert into activities(client_id, kind, severity, message) values($1, 'billing.labor_released', 'warning', $2)`, clientID, msg); err != nil {
			return err
		}
	}
	return nil
}

// coverAgain gives an agreement whose end was moved to a later day, or that is active again, the labor back that waits
// for billing by hand since the day after its earlier end, within its included hours. It returns all the labor it looked at:
// the caller marks what is not covered in the end for billing by hand again (keepByHand).
func coverAgain(ctx context.Context, db pgx.Tx, clientID, id int64, was *time.Time) ([]int64, error) {
	a, err := loadAgreement(ctx, db, id)
	if err != nil || !a.CoversTime {
		return nil, err
	}
	from := a.StartsOn
	if was != nil {
		from = was.AddDate(0, 0, 1)
	}
	var entries []int64
	if err := db.QueryRow(ctx, `select coalesce(array_agg(e.id), '{}') from time_entries e left join tickets t on t.id = e.ticket_id
		where coalesce(t.client_id, e.client_id) = $1 and e.bill_by_hand and e.invoice_id is null and e.agreement_id is null and e.started_at >= $2`,
		clientID, kdb.Midnight(from)).Scan(&entries); err != nil || len(entries) == 0 {
		return nil, err
	}
	if err := coverFrom(ctx, db, a, clientID, from, entries, true); err != nil {
		return nil, err
	}
	_, err = db.Exec(ctx, `update time_entries set bill_by_hand = false where id = any($1) and agreement_id = $2`, entries, id)
	return entries, err
}

// keepByHand marks the labor of these entries that no agreement covers for billing by hand.
func keepByHand(ctx context.Context, db pgx.Tx, entries []int64) error {
	_, err := db.Exec(ctx, `update time_entries set bill_by_hand = true where id = any($1) and agreement_id is null and invoice_id is null`, entries)
	return err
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
	rows, err = m.a.DB.Query(ctx, `select distinct client_id from agreements where (covers_time and status <> 'draft') or release_labor`)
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
	(select count(*) from invoices i where i.agreement_id = a.id) as invoice_count,
	` + stillCovering + ` as still_covering
	from agreements a join clients c on c.id = a.client_id`

// stillCovering is the condition for an agreement that was ended early with a later end date: it is not billed, but
// covers labor until that date. One that ends on schedule had its last period billed, so its next one is after the end.
const stillCovering = `(a.status = 'ended' and a.covers_time and a.ends_on > current_date and coalesce(a.next_bill_on, a.starts_on) <= a.ends_on)`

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
	if qs.Get("still_covering") == "1" {
		where = append(where, stillCovering)
	}
	where = append(where, access.FilterArgs(r, "a.client_id", &args, false))
	cond := strings.Join(where, " and ")
	ctx := r.Context()
	// The headline numbers cover every agreement in view, not just this page: active ones and their monthly value.
	var total, active, covering int64
	var monthly float64
	if err := m.a.DB.QueryRow(ctx, `select count(*), count(*) filter (where x.status = 'active'), count(*) filter (where x.still_covering),
			coalesce(sum(x.period_amount / case x.frequency when 'quarterly' then 3 when 'annual' then 12 else 1 end) filter (where x.status = 'active'), 0)::float8
		from (`+agreementSelect+` where `+cond+`) x`, args...).Scan(&total, &active, &covering, &monthly); err != nil {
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
	httpx.OK(w, map[string]any{"items": items, "total": total, "active_count": active, "still_covering_count": covering, "monthly_amount": round2(monthly)})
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
		var clientID int64
		var again []int64 // labor that waited for billing by hand and may be covered again
		var before struct {
			status string // "new" for one that is created now
			endsOn *time.Time
		}
		if id == 0 {
			if in.ClientID == nil || in.Name == nil || strings.TrimSpace(*in.Name) == "" {
				return httpx.BadRequest("client_id and name are required")
			}
			if err := access.Allowed(r, in.ClientID, false); err != nil {
				return err
			}
			clientID, before.status = *in.ClientID, "new"
			if err := tx.QueryRow(ctx, `insert into agreements (client_id, name, starts_on) values ($1, $2, coalesce($3::text::date, current_date)) returning id`,
				clientID, strings.TrimSpace(*in.Name), in.StartsOn).Scan(&id); err != nil {
				return err
			}
		} else {
			if err := tx.QueryRow(ctx, `select client_id from agreements where id = $1`, id).Scan(&clientID); err != nil {
				return err
			}
			if err := lockCoverage(ctx, tx, clientID); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `select status, ends_on from agreements where id = $1 for update`, id).Scan(&before.status, &before.endsOn); err != nil {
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
		// An ended agreement covers labor through its end date, so ending one that is active sets that date: the one in the
		// request, or today (in the company's time zone), also when it was to end later. One that never ran (a draft, or one
		// that has not started) gets no date and covers nothing. One that already ended keeps what it has.
		given := in.EndsOn
		if in.ClearEndsOn {
			given = nil
		}
		if _, err := tx.Exec(ctx, `update agreements set ends_on = case
				when $2 = 'active' and starts_on <= current_date then coalesce($3::text::date, least($4::date, current_date))
				when $2 = 'ended' then coalesce($3::text::date, $4::date)
				when $2 = 'new' then $3::text::date
				end
			where id = $1 and status = 'ended'`, id, before.status, given, before.endsOn); err != nil {
			return err
		}
		if before.status == "ended" {
			// Making it active again takes back an end that has come, unless this request sets one.
			if given == nil {
				if _, err := tx.Exec(ctx, `update agreements set ends_on = null where id = $1 and status = 'active' and ends_on <= current_date`, id); err != nil {
					return err
				}
			}
			var longer bool
			if err := tx.QueryRow(ctx, `select status = 'active' or (status = 'ended' and ends_on is not null and ($2::date is null or ends_on > $2::date)) from agreements where id = $1`,
				id, before.endsOn).Scan(&longer); err != nil {
				return err
			}
			if longer {
				var err error
				if again, err = coverAgain(ctx, tx, clientID, id, before.endsOn); err != nil {
					return err
				}
			}
		}
		// Coverage is worked out again only for the current and the previous period, so labor after an earlier end is
		// released here.
		if _, err := tx.Exec(ctx, `update agreements a set release_labor = true where a.id = $1 and a.status = 'ended' and exists (select 1 from time_entries e
			where e.agreement_id = a.id and e.invoice_id is null and (a.ends_on is null or e.started_at >= (a.ends_on + 1)::timestamptz))`, id); err != nil {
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
		if err := applyCoverage(ctx, tx, clientID); err != nil {
			return err
		}
		return keepByHand(ctx, tx, again)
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
