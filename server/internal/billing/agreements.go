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
	"maps"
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

// window is the time an agreement's coverage is decided again for: its previous period (from, up to current) and its
// current one (current, up to to). An agreement in its first period has no previous one: from is current.
func (a *agreement) window() (from, current, to time.Time) {
	current, to = a.periodOf(kdb.Today())
	from = current
	if current.After(a.StartsOn) {
		from, _ = a.periodOf(current.AddDate(0, 0, -1))
	}
	return from, current, to
}

// covers reports whether the agreement covers labor. An ended one does through its end date; one without a date never ran.
func (a *agreement) covers() bool {
	return a.CoversTime && (a.Status == "active" || (a.Status == "ended" && a.EndsOn != nil))
}

// coversSame reports whether two versions of an agreement cover the same labor.
func (a *agreement) coversSame(b *agreement) bool {
	if !a.covers() || !b.covers() {
		return a.covers() == b.covers()
	}
	return a.Freq == b.Freq && a.StartsOn.Equal(b.StartsOn) && sameDay(a.EndsOn, b.EndsOn) &&
		slices.Equal(slices.Sorted(slices.Values(a.CoveredTypes)), slices.Sorted(slices.Values(b.CoveredTypes))) &&
		(a.IncludedMinutes == nil) == (b.IncludedMinutes == nil) && (a.IncludedMinutes == nil || *a.IncludedMinutes == *b.IncludedMinutes)
}

func sameDay(a, b *time.Time) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Equal(*b))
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

// coveringAgreements returns the client's agreements that cover labor, in the order they hand it out.
func coveringAgreements(ctx context.Context, db pgx.Tx, clientID int64) ([]*agreement, error) {
	rows, err := db.Query(ctx, `select id from agreements where client_id = $1 and covers_time
		and (status = 'active' or (status = 'ended' and ends_on is not null)) order by starts_on, id`, clientID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	list := make([]*agreement, len(ids))
	for i, id := range ids {
		if list[i], err = loadAgreement(ctx, db, id); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// applyCoverage recomputes which unbilled time of a client the client's agreements cover, for the current and the
// previous period of each agreement. Older time keeps what it had. It runs inside tx and holds the client's coverage
// lock until tx ends, so two runs (two technicians, the worker, a sweep) never both hand out the same allowance.
func applyCoverage(ctx context.Context, db pgx.Tx, clientID int64) error {
	return decideCoverage(ctx, db, clientID, nil)
}

// coverChange is a change that a person made to what an agreement covers.
type coverChange struct {
	agreement *agreement // as it is now
	waited    []int64    // labor that waited for billing by hand until the change
}

// decideCoverage is applyCoverage, also for the run right after a person changed an agreement (nil: nobody did). Time that
// loses its cover because the included hours went to earlier work is billable. Time that loses it because of the change waits
// for billing by hand.
func decideCoverage(ctx context.Context, db pgx.Tx, clientID int64, change *coverChange) error {
	if err := lockCoverage(ctx, db, clientID); err != nil {
		return err
	}
	covering, err := coveringAgreements(ctx, db, clientID)
	if err != nil {
		return err
	}
	if err := releaseLabor(ctx, db, clientID, covering); err != nil {
		return err
	}
	past, err := checkPast(ctx, db, clientID, covering, change)
	if err != nil {
		return err
	}
	// Take the cover off what is decided again: the unbilled time of each agreement in its own two periods. Agreements can have
	// periods of different length, and time in the older periods of a monthly one is not covered again only because it is
	// still in the period of an annual one.
	decide := covering
	if change != nil && !change.agreement.covers() {
		decide = append(slices.Clone(covering), change.agreement) // it covers nothing any longer
	}
	var cleared []int64
	for _, a := range decide {
		from, _, to := a.window()
		var list []int64
		if err := db.QueryRow(ctx, `with x as (update time_entries e set agreement_id = null
				where e.agreement_id = $1 and e.invoice_id is null and e.started_at >= $2 and e.started_at < $3
					and coalesce((select t.client_id from tickets t where t.id = e.ticket_id), e.client_id) = $4 returning e.id)
			select coalesce(array_agg(id), '{}') from x`, a.ID, kdb.Midnight(from), kdb.Midnight(to), clientID).Scan(&list); err != nil {
			return err
		}
		cleared = append(cleared, list...)
	}
	// Time that moved here with its ticket still has the agreement of its earlier client.
	var oldest *time.Time
	for _, a := range covering {
		if from, _, _ := a.window(); oldest == nil || from.Before(*oldest) {
			oldest = &from
		}
	}
	if oldest != nil {
		t := kdb.Midnight(*oldest)
		oldest = &t
	}
	if _, err := db.Exec(ctx, `update time_entries e set agreement_id = null
		where e.agreement_id in (select id from agreements where client_id <> $1) and e.invoice_id is null and ($2::timestamptz is null or e.started_at >= $2)
			and coalesce((select t.client_id from tickets t where t.id = e.ticket_id), e.client_id) = $1`, clientID, oldest); err != nil {
		return err
	}
	for _, a := range covering {
		from, current, to := a.window()
		for _, p := range [][2]time.Time{{from, current}, {current, to}} {
			if _, err := coverPeriod(ctx, db, a, clientID, p[0], p[1], nil, false); err != nil {
				return err
			}
		}
	}
	if err := past.tell(ctx, db, clientID); err != nil {
		return err
	}
	// What lost its cover can be older than the two periods of another agreement that includes it.
	lost, first, err := uncovered(ctx, db, cleared)
	if err != nil || len(lost) == 0 {
		return err
	}
	for _, a := range covering {
		from, _, _ := a.window()
		if err := coverFrom(ctx, db, a, clientID, first, from, lost, false); err != nil {
			return err
		}
	}
	if change == nil {
		return nil
	}
	return letWait(ctx, db, clientID, covering, lost, change.waited,
		fmt.Sprintf("The agreement %s was changed and no longer covers some labor that it covered.", change.agreement.Name))
}

// uncovered returns which of these time entries no agreement covers and no invoice has, and the day of the first one.
func uncovered(ctx context.Context, db pgx.Tx, entries []int64) (list []int64, first time.Time, err error) {
	if len(entries) == 0 {
		return nil, first, nil
	}
	var at *time.Time
	if err = db.QueryRow(ctx, `select coalesce(array_agg(id), '{}'), min(started_at) from time_entries
		where id = any($1) and agreement_id is null and invoice_id is null`, entries).Scan(&list, &at); err == nil && at != nil {
		first = kdb.DateOf(*at)
	}
	return list, first, err
}

// coverPeriod marks the client's unbilled time in one period of an agreement (from up to, not including, to) as covered,
// in the order it was worked, until the included hours are used up. only limits it to these entries; nil is all of them.
// Labor kept for billing by hand never takes included hours (other labor would lose them and be billed by itself), so
// an agreement with included hours leaves it alone unless byHand says otherwise. It returns the time it covered.
func coverPeriod(ctx context.Context, db pgx.Tx, a *agreement, clientID int64, from, to time.Time, only []int64, byHand bool) ([]int64, error) {
	if from.Before(a.StartsOn) {
		from = a.StartsOn
	}
	if a.EndsOn != nil && to.After(a.EndsOn.AddDate(0, 0, 1)) {
		to = a.EndsOn.AddDate(0, 0, 1)
	}
	if !to.After(from) {
		return nil, nil
	}
	// Time already covered in this period (by this agreement, possibly invoiced lines are never covered) counts first.
	var used int
	if err := db.QueryRow(ctx, `select coalesce(sum(minutes), 0) from time_entries where agreement_id = $1 and started_at >= $2 and started_at < $3`,
		a.ID, kdb.Midnight(from), kdb.Midnight(to)).Scan(&used); err != nil {
		return nil, err
	}
	rows, err := db.Query(ctx, `select e.id, e.minutes from time_entries e
		left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
		where coalesce(t.client_id, e.client_id) = $1 and e.invoice_id is null and e.agreement_id is null and e.billable
			and coalesce(wt.billable, true) and e.started_at >= $2 and e.started_at < $3
			and (cardinality($4::bigint[]) = 0 or e.work_type_id = any($4)) and ($5::bigint[] is null or e.id = any($5))
			and ($6 or not e.bill_by_hand)
		order by e.started_at, e.id`, clientID, kdb.Midnight(from), kdb.Midnight(to), a.CoveredTypes, only, byHand || a.IncludedMinutes == nil)
	if err != nil {
		return nil, err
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
		return nil, err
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
		return nil, nil
	}
	// Only time that is still unbilled and uncovered: an entry invoiced meanwhile is never marked covered.
	rows, err = db.Query(ctx, `update time_entries set agreement_id = $1 where id = any($2) and invoice_id is null and agreement_id is null returning id`, a.ID, covered)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// coverFrom covers these entries under the agreement, period by period from the one of day from up to those that start
// before until.
func coverFrom(ctx context.Context, db pgx.Tx, a *agreement, clientID int64, from, until time.Time, entries []int64, byHand bool) error {
	if from.Before(a.StartsOn) {
		from = a.StartsOn
	}
	for start, end := a.periodOf(from); start.Before(until) && end.After(start); start, end = end, a.next(end) {
		if _, err := coverPeriod(ctx, db, a, clientID, start, end, entries, byHand); err != nil {
			return err
		}
	}
	return nil
}

// releaseLabor takes labor after the end off the client's agreements that are marked for it: by migration 0322, or
// because their end was moved to an earlier day. It then waits for billing by hand. It runs once each time an agreement is
// marked, under the client's coverage lock.
func releaseLabor(ctx context.Context, db pgx.Tx, clientID int64, covering []*agreement) error {
	rows, err := db.Query(ctx, `select id from agreements where client_id = $1 and release_labor order by id for update`, clientID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		a, err := loadAgreement(ctx, db, id)
		if err != nil {
			return err
		}
		var after *time.Time // nil: it never ran, so nothing is covered
		reason := fmt.Sprintf("The agreement %s never ran, but labor counted as covered by it.", a.Name)
		if a.EndsOn != nil {
			t := kdb.Midnight(a.EndsOn.AddDate(0, 0, 1))
			after = &t
			reason = fmt.Sprintf("The agreement %s ended on %s, but later labor still counted as covered by it.", a.Name, a.EndsOn.Format("January 2, 2006"))
		}
		if _, err := db.Exec(ctx, `update agreements set release_labor = false where id = $1`, id); err != nil {
			return err
		}
		released, err := takeOff(ctx, db, id, after)
		if err != nil {
			return err
		}
		if err := letWait(ctx, db, clientID, covering, released, nil, reason); err != nil {
			return err
		}
	}
	return nil
}

// takeOff takes unbilled labor off an agreement, from a moment on or all of it (nil), and returns it.
func takeOff(ctx context.Context, db pgx.Tx, id int64, from *time.Time) (list []int64, err error) {
	err = db.QueryRow(ctx, `with x as (update time_entries set agreement_id = null
			where agreement_id = $1 and invoice_id is null and ($2::timestamptz is null or started_at >= $2) returning id)
		select coalesce(array_agg(id), '{}') from x`, id, from).Scan(&list)
	return list, err
}

// letWait marks labor that lost its cover for billing by hand, because it can be months of work that the client does not
// expect on the next automatic invoice: it waits under Unbilled work for a person. Only another agreement that covers labor
// without a limit takes it, since that changes no invoice. One activity tells the reason and the time, except of labor that
// waited before.
func letWait(ctx context.Context, db pgx.Tx, clientID int64, covering []*agreement, entries, before []int64, reason string) error {
	list, first, err := uncovered(ctx, db, entries)
	if err != nil || len(list) == 0 {
		return err
	}
	if _, err := db.Exec(ctx, `update time_entries set bill_by_hand = true where id = any($1)`, list); err != nil {
		return err
	}
	for _, a := range covering {
		if err := coverFrom(ctx, db, a, clientID, first, kdb.Today().AddDate(0, 0, 1), list, false); err != nil {
			return err
		}
	}
	list = slices.DeleteFunc(list, func(id int64) bool { return slices.Contains(before, id) })
	minutes, err := billableMinutes(ctx, db, list)
	if err != nil || minutes == 0 {
		return err
	}
	_, err = db.Exec(ctx, `insert into activities(client_id, kind, severity, message) values($1, 'billing.labor_released', 'warning', $2)`, clientID,
		reason+" "+hoursText(minutes)+" of that labor is back under Unbilled work. Automatic billing leaves it out: check whether another agreement includes it, and bill the rest by hand.")
	return err
}

// billableMinutes adds up the time of these entries that is ready to bill. Time that is not billable anyway is not worth telling.
func billableMinutes(ctx context.Context, db pgx.Tx, entries []int64) (n int, err error) {
	err = db.QueryRow(ctx, `select coalesce(sum(e.minutes), 0) from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
		where e.id = any($1) and `+unbilledEntries, entries).Scan(&n)
	return n, err
}

func hoursText(minutes int) string { return fmt.Sprintf("%d h %d min", minutes/60, minutes%60) }

// pastLabor is what checkPast did with labor in past periods.
type pastLabor struct {
	again []int64 // it was not covered, and is again
	moved []int64 // it goes from a later agreement back to the one that includes it first
	wait  []int64 // it is not certain which agreement includes it, so it waits for billing by hand
}

// checkPast looks once, after migration 0322, for labor in the past periods of an agreement that the agreement includes, but
// does not cover. An earlier version took the cover off such labor when the client had another agreement with longer periods.
// Then nothing covered it, or a later agreement did, whose included hours it used up. The agreement gets it back when it is
// certain to have included it (pastIsSure). Other labor waits for billing by hand, unless a later agreement covers it and that
// takes no hours from other labor.
func checkPast(ctx context.Context, db pgx.Tx, clientID int64, covering []*agreement, change *coverChange) (found pastLabor, err error) {
	rows, err := db.Query(ctx, `update agreements set check_past = false where client_id = $1 and check_past returning id`, clientID)
	if err != nil {
		return found, err
	}
	marked, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(marked) == 0 {
		return found, err
	}
	var candidates []int64
	if err := db.QueryRow(ctx, `select coalesce(array_agg(e.id), '{}') from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
		where coalesce(t.client_id, e.client_id) = $1 and not e.bill_by_hand and `+unbilledEntries, clientID).Scan(&candidates); err != nil {
		return found, err
	}
	for i, a := range covering {
		if !slices.Contains(marked, a.ID) {
			continue
		}
		held, err := heldByLater(ctx, db, a, covering[i+1:])
		if err != nil {
			return found, err
		}
		offered := slices.AppendSeq(slices.Clone(candidates), maps.Keys(held))
		free, from, err := uncovered(ctx, db, offered)
		if err != nil {
			return found, err
		}
		if len(free) == 0 {
			continue
		}
		if from.Before(a.StartsOn) {
			from = a.StartsOn
		}
		changing := change != nil && change.agreement.ID == a.ID // then nothing is certain
		until, _, _ := a.window()
		for start, end := a.periodOf(from); start.Before(until) && end.After(start); start, end = end, a.next(end) {
			before := len(found.wait)
			for {
				list, err := coverPeriod(ctx, db, a, clientID, start, end, offered, false)
				if err != nil {
					return found, err
				}
				var sure, back []int64
				if len(list) > 0 && !changing {
					if sure, err = pastIsSure(ctx, db, a, clientID, start, end, list); err != nil {
						return found, err
					}
				}
				for _, id := range list {
					h, covered := held[id]
					switch certain := slices.Contains(sure, id); {
					case certain && covered:
						found.moved = append(found.moved, id)
						delete(held, id)
					case certain:
						found.again = append(found.again, id)
					case covered:
						takes, err := h.takesHours(ctx, db, candidates)
						if err != nil {
							return found, err
						}
						if takes { // it keeps its hours here until the period is done, so that no more waits than the agreement includes
							found.wait = append(found.wait, id)
							delete(held, id)
						} else {
							back = append(back, id)
						}
					default:
						found.wait = append(found.wait, id)
					}
				}
				if len(back) == 0 {
					break
				}
				// This labor does not stay here, so there can be hours for other labor of the period.
				if _, err := db.Exec(ctx, `update time_entries set agreement_id = null where id = any($1)`, back); err != nil {
					return found, err
				}
				offered = slices.DeleteFunc(offered, func(id int64) bool { return slices.Contains(back, id) })
			}
			waits := found.wait[before:]
			if len(waits) == 0 || a.IncludedMinutes == nil {
				continue
			}
			// Labor that waits uses no included hours. They go to labor that is certain and would be billed otherwise.
			if _, err := db.Exec(ctx, `update time_entries set agreement_id = null where id = any($1)`, waits); err != nil {
				return found, err
			}
			waiting := func(id int64) bool { return slices.Contains(waits, id) }
			offered, candidates = slices.DeleteFunc(offered, waiting), slices.DeleteFunc(candidates, waiting)
			if changing {
				continue
			}
			sure, err := pastIsSure(ctx, db, a, clientID, start, end, offered)
			if err != nil {
				return found, err
			}
			list, err := coverPeriod(ctx, db, a, clientID, start, end, sure, false)
			if err != nil {
				return found, err
			}
			for _, id := range list {
				if _, covered := held[id]; covered {
					found.moved = append(found.moved, id)
					delete(held, id)
				} else {
					found.again = append(found.again, id)
				}
			}
		}
		// The rest stays where it was.
		for id, h := range held {
			if _, err := db.Exec(ctx, `update time_entries set agreement_id = $2 where id = $1 and agreement_id is null and invoice_id is null`, id, h.by.ID); err != nil {
				return found, err
			}
		}
	}
	_, err = db.Exec(ctx, `update time_entries set agreement_id = null, bill_by_hand = true where id = any($1)`, found.wait)
	return found, err
}

// heldLabor is labor that an agreement covers.
type heldLabor struct {
	by  *agreement
	day time.Time
}

// heldByLater takes the unbilled labor that agreement a includes in its past periods off the agreements after it, and returns
// it by its ID.
func heldByLater(ctx context.Context, db pgx.Tx, a *agreement, later []*agreement) (map[int64]heldLabor, error) {
	held := map[int64]heldLabor{}
	until, _, _ := a.window()
	for _, b := range later {
		rows, err := db.Query(ctx, `update time_entries e set agreement_id = null from time_entries x left join tickets t on t.id = x.ticket_id
			where x.id = e.id and e.agreement_id = $1 and e.invoice_id is null and e.billable and not e.bill_by_hand and (t.id is null or t.billable)
				and coalesce(t.client_id, x.client_id) = $2 and e.started_at >= $3 and e.started_at < $4 and (cardinality($5::bigint[]) = 0 or e.work_type_id = any($5))
			returning e.id, e.started_at`, b.ID, a.ClientID, kdb.Midnight(a.StartsOn), kdb.Midnight(until), a.CoveredTypes)
		if err != nil {
			return nil, err
		}
		var id int64
		var at time.Time
		if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error { held[id] = heldLabor{by: b, day: kdb.DateOf(at)}; return nil }); err != nil {
			return nil, err
		}
	}
	return held, nil
}

// takesHours reports whether the labor takes included hours from other labor: in the periods that are still decided, where
// labor can follow, or in an older one with open (uncovered) labor that the agreement includes.
func (h heldLabor) takesHours(ctx context.Context, db pgx.Tx, open []int64) (yes bool, err error) {
	if h.by.IncludedMinutes == nil {
		return false, nil
	}
	start, end := h.by.periodOf(h.day)
	if from, _, _ := h.by.window(); !start.Before(from) {
		return true, nil
	}
	err = db.QueryRow(ctx, `select exists (select 1 from time_entries where id = any($1) and agreement_id is null and started_at >= $2 and started_at < $3
		and (cardinality($4::bigint[]) = 0 or work_type_id = any($4)))`, open, kdb.Midnight(start), kdb.Midnight(end), h.by.CoveredTypes).Scan(&yes)
	return yes, err
}

// tell adds one activity about past labor. It runs after the coverage is decided, because another agreement without a limit
// can cover labor that waits.
func (p pastLabor) tell(ctx context.Context, db pgx.Tx, clientID int64) error {
	var again, moved, waiting int
	if err := db.QueryRow(ctx, `select coalesce(sum(minutes) filter (where id = any($1)), 0), coalesce(sum(minutes) filter (where id = any($2)), 0),
			coalesce(sum(minutes) filter (where id = any($3) and agreement_id is null), 0)
		from time_entries where id = any($1) or id = any($2) or id = any($3)`, p.again, p.moved, p.wait).Scan(&again, &moved, &waiting); err != nil || again+moved+waiting == 0 {
		return err
	}
	msg, severity := "Labor in past periods was checked once, because an earlier version could take it off the agreement that includes it.", "info"
	if again > 0 {
		msg += " " + hoursText(again) + " of it counts as covered again."
	}
	if moved > 0 {
		msg += " " + hoursText(moved) + " of it moved back from another agreement."
	}
	if waiting > 0 {
		msg += " " + hoursText(waiting) + " of it waits under Unbilled work, because it is not certain which agreement includes it. Automatic billing leaves it out: check it, and bill by hand what the client owes."
		severity = "warning"
	}
	_, err := db.Exec(ctx, `insert into activities(client_id, kind, severity, message) values($1, 'billing.coverage_checked', $2, $3)`, clientID, severity, msg)
	return err
}

// pastIsSure returns which of these entries an agreement certainly included in its past period from start up to end. The
// period was decided for the last time on the last day of the period after it. Since then nobody saved the agreement (the
// audit log is only ever shortened from its oldest entry on, so its last entry is the last change) or the entry. With
// included hours, no labor of that period is on an invoice either: that labor may be what the hours were for.
func pastIsSure(ctx context.Context, db pgx.Tx, a *agreement, clientID int64, start, end time.Time, entries []int64) (sure []int64, err error) {
	err = db.QueryRow(ctx, `select coalesce(array_agg(e.id), '{}') from time_entries e where e.id = any($1) and greatest(e.created_at, e.updated_at) < $2
			and (select max(l.ts) from audit_log l where l.entity_type = 'agreement' and l.entity_id = $3::bigint::text and l.action = 'update') < $2
			and ($4 or not exists (select 1 from time_entries x left join tickets t on t.id = x.ticket_id
				where coalesce(t.client_id, x.client_id) = $5 and x.invoice_id is not null and x.started_at >= $6 and x.started_at < $7
					and (cardinality($8::bigint[]) = 0 or x.work_type_id = any($8))))`,
		entries, kdb.Midnight(a.next(end)), a.ID, a.IncludedMinutes == nil, clientID, kdb.Midnight(start), kdb.Midnight(end), a.CoveredTypes).Scan(&sure)
	return sure, err
}

// coverAgain gives an agreement that covers more after a change the labor back that waits for billing by hand, from a day on
// and within its included hours. It returns all the labor it looked at.
func coverAgain(ctx context.Context, db pgx.Tx, a *agreement, from time.Time) ([]int64, error) {
	var entries []int64
	if err := db.QueryRow(ctx, `select coalesce(array_agg(e.id), '{}') from time_entries e left join tickets t on t.id = e.ticket_id
		where coalesce(t.client_id, e.client_id) = $1 and e.bill_by_hand and e.invoice_id is null and e.agreement_id is null and e.started_at >= $2`,
		a.ClientID, kdb.Midnight(from)).Scan(&entries); err != nil || len(entries) == 0 {
		return nil, err
	}
	if err := coverFrom(ctx, db, a, a.ClientID, from, kdb.Today().AddDate(0, 0, 1), entries, true); err != nil {
		return nil, err
	}
	_, err := db.Exec(ctx, `update time_entries set bill_by_hand = false where id = any($1) and agreement_id = $2`, entries, a.ID)
	return entries, err
}

// coversMoreFrom returns the day from which an agreement can cover more than before a change: nil when it cannot. A new one
// never had the labor that waits, so it takes no included hours for it.
func (a *agreement) coversMoreFrom(before *agreement) *time.Time {
	if !a.covers() || before.Status == "new" {
		return nil
	}
	if !before.covers() {
		return &a.StartsOn
	}
	var day *time.Time
	if a.Freq != before.Freq || a.StartsOn.Before(before.StartsOn) ||
		(before.IncludedMinutes != nil && (a.IncludedMinutes == nil || *a.IncludedMinutes > *before.IncludedMinutes)) ||
		(len(before.CoveredTypes) > 0 && (len(a.CoveredTypes) == 0 ||
			slices.ContainsFunc(a.CoveredTypes, func(t int64) bool { return !slices.Contains(before.CoveredTypes, t) }))) {
		// The change before this one can have released labor of the longer window.
		from, _, _ := a.window()
		if was, _, _ := before.window(); was.Before(from) {
			from = was
		}
		day = &from
	}
	if before.EndsOn != nil && (a.EndsOn == nil || a.EndsOn.After(*before.EndsOn)) {
		if next := before.EndsOn.AddDate(0, 0, 1); day == nil || next.Before(*day) {
			day = &next
		}
	}
	return day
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
	if _, err := tx.Exec(ctx, `update agreements set next_bill_on = $2, last_billed_on = $3, billed_through = $2::date - 1,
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
	` + invoicedThrough + ` as invoiced_through, ` + stillCovering + ` as still_covering
	from agreements a join clients c on c.id = a.client_id`

// invoicedThrough is the last day that an invoice of an agreement covers, or null. When the next invoice was moved to a
// day before that, the days from there on are invoiced again, so they do not count.
const invoicedThrough = `(case when a.billed_through >= a.next_bill_on then a.next_bill_on - 1 else a.billed_through end)`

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
		before := &agreement{Status: "new"} // one that is created now
		if id == 0 {
			if in.ClientID == nil || in.Name == nil || strings.TrimSpace(*in.Name) == "" {
				return httpx.BadRequest("client_id and name are required")
			}
			if err := access.Allowed(r, in.ClientID, false); err != nil {
				return err
			}
			clientID = *in.ClientID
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
			if _, err := tx.Exec(ctx, `select 1 from agreements where id = $1 for update`, id); err != nil {
				return err
			}
			var err error
			if before, err = loadAgreement(ctx, tx, id); err != nil {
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
		// request, or the last day that is invoiced, or today (in the company's time zone) when that is later. An earlier end date
		// that it has stays. One that never ran (a draft, or one that has not started) gets no date and covers nothing. One
		// that already ended keeps what it has.
		given := in.EndsOn
		if in.ClearEndsOn {
			given = nil
		}
		if _, err := tx.Exec(ctx, `update agreements a set ends_on = case
				when $2 = 'active' and starts_on <= current_date then coalesce($3::text::date, least($4::date, greatest(current_date, `+invoicedThrough+`)))
				when $2 = 'ended' then coalesce($3::text::date, $4::date)
				when $2 = 'new' then $3::text::date
				end
			where id = $1 and status = 'ended'`, id, before.Status, given, before.EndsOn); err != nil {
			return err
		}
		// Making an ended one active again takes back an end that has come, or that leaves no period to invoice, unless this
		// request sets one.
		if before.Status == "ended" && given == nil {
			if _, err := tx.Exec(ctx, `update agreements a set ends_on = null
				where id = $1 and status = 'active' and ends_on <= greatest(current_date, `+invoicedThrough+`)`, id); err != nil {
				return err
			}
		}
		// Coverage is worked out again only for the current and the previous period, so labor after an earlier end is
		// released here. The end can also be a past day of an agreement that stays active.
		if _, err := tx.Exec(ctx, `update agreements a set release_labor = exists (select 1 from time_entries e
				where e.agreement_id = a.id and e.invoice_id is null and ((a.status = 'ended' and a.ends_on is null) or e.started_at >= (a.ends_on + 1)::timestamptz))
			where a.id = $1 and a.status <> 'draft'`, id); err != nil {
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
		now, err := loadAgreement(ctx, tx, id)
		if err != nil {
			return err
		}
		if now.coversSame(before) {
			return applyCoverage(ctx, tx, clientID)
		}
		change := &coverChange{agreement: now}
		if from := now.coversMoreFrom(before); from != nil {
			if change.waited, err = coverAgain(ctx, tx, now, *from); err != nil {
				return err
			}
		}
		return decideCoverage(ctx, tx, clientID, change)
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
	ctx := r.Context()
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `select client_id from agreements where id = $1`, id).Scan(&clientID); err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := lockCoverage(ctx, tx, clientID); err != nil {
			return err
		}
		var name string
		if err := tx.QueryRow(ctx, `select name from agreements where id = $1 for update`, id).Scan(&name); err != nil {
			return err
		}
		var invoiced bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from invoices where agreement_id = $1)`, id).Scan(&invoiced); err != nil {
			return err
		}
		if invoiced {
			return httpx.Conflict("this agreement has invoices; end it instead")
		}
		// Labor that it covered waits for billing by hand, unless another agreement takes it.
		labor, err := takeOff(ctx, tx, id, nil)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from agreements where id = $1`, id); err != nil {
			return err
		}
		covering, err := coveringAgreements(ctx, tx, clientID)
		if err != nil {
			return err
		}
		if err := letWait(ctx, tx, clientID, covering, labor, nil, fmt.Sprintf("The agreement %s was deleted, and labor counted as covered by it.", name)); err != nil {
			return err
		}
		return applyCoverage(ctx, tx, clientID)
	})
	if err != nil {
		return err
	}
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
