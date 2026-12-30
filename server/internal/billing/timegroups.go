package billing

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type dbtx interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// timeGroup is unbilled billable time of one ticket (or, with no ticket, one client) and one work type: one invoice line.
type timeGroup struct {
	ClientID     int64   `json:"client_id"`
	TicketID     *int64  `json:"ticket_id"`
	WorkTypeID   *int64  `json:"work_type_id"`
	WorkType     *string `json:"work_type_name"`
	DefaultType  bool    `json:"-"`
	EntryIDs     []int64 `json:"entry_ids"`
	Minutes      int64   `json:"minutes"`
	Hours        string  `json:"hours"`  // rounded up to the time increment
	Rate         string  `json:"rate"`   // the work type's rate, or the client's rate times its multiplier
	Amount       string  `json:"amount"` // hours x rate
	LastWorkedAt string  `json:"last_worked_at"`
	ByHand       bool    `json:"bill_by_hand"` // some of it is left out of automatic billing (migration 0322)
}

type groupFilter struct {
	ClientID     int64   // 0 = every client
	TicketIDs    []int64 // nil = all
	EntryIDs     []int64 // nil = all
	ResolvedOnly bool    // ticket time only from resolved or closed tickets (time without a ticket always counts)
	Allowed      []int64 // nil = every client (client access)
	Automatic    bool    // without the time kept for billing by hand
	Lock         bool    // lock the entries (a sweep)
}

// unbilledEntries is the condition for time that is ready to bill. $1 is unused here; callers add their own.
const unbilledEntries = `e.invoice_id is null and e.agreement_id is null and e.billable and coalesce(wt.billable, true) and (t.id is null or t.billable)
	and coalesce(t.client_id, e.client_id) is not null`

// UnbilledTimeSQL is unbilledEntries for the dashboard's Unbilled time card, over the same aliases: e time_entries, t its
// ticket, wt its work type (both left joins).
const UnbilledTimeSQL = unbilledEntries

// unbilledGroups returns the unbilled time grouped into invoice lines, ordered by client, ticket number, and work type.
func unbilledGroups(ctx context.Context, db dbtx, s Settings, f groupFilter) ([]timeGroup, error) {
	lock := ""
	if f.Lock {
		lock = " for update of e"
	}
	// Lock first, then group (FOR UPDATE cannot be combined with GROUP BY).
	if f.Lock {
		if _, err := db.Exec(ctx, `select e.id from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			where `+unbilledEntries+` and ($1 = 0 or coalesce(t.client_id, e.client_id) = $1)`+lock, f.ClientID); err != nil {
			return nil, err
		}
	}
	rows, err := db.Query(ctx, `with x as (
			select e.id, e.minutes, e.started_at, e.bill_by_hand, e.ticket_id, t.number, coalesce(t.client_id, e.client_id) as client_id, e.work_type_id
			from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			where `+unbilledEntries+`
				and ($1 = 0 or coalesce(t.client_id, e.client_id) = $1)
				and ($2::bigint[] is null or e.ticket_id = any($2))
				and ($3::bigint[] is null or e.id = any($3))
				and (not $4 or t.id is null or t.status in ('resolved','closed'))
				and ($5::bigint[] is null or coalesce(t.client_id, e.client_id) = any($5))
				and not ($8 and e.bill_by_hand)
		)
		select x.client_id, x.ticket_id, x.work_type_id, wt.name, coalesce(wt.is_default, false), array_agg(x.id order by x.id), sum(x.minutes),
			`+fmt.Sprintf(hoursExpr, "sum(x.minutes)", "$6")+`::text,
			round(coalesce(wt.rate, coalesce(c.hourly_rate, $7::text::numeric) * coalesce(wt.rate_multiplier, 1)), 2)::text,
			to_char(max(x.started_at) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), bool_or(x.bill_by_hand)
		from x join clients c on c.id = x.client_id left join work_types wt on wt.id = x.work_type_id
		group by x.client_id, x.ticket_id, x.number, x.work_type_id, wt.name, wt.is_default, wt.rate, wt.rate_multiplier, c.hourly_rate
		order by x.client_id, x.number nulls last, wt.is_default desc nulls last, wt.name`,
		f.ClientID, f.TicketIDs, f.EntryIDs, f.ResolvedOnly, f.Allowed, s.TimeIncrement, s.rateText(), f.Automatic)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []timeGroup
	for rows.Next() {
		var g timeGroup
		if err := rows.Scan(&g.ClientID, &g.TicketID, &g.WorkTypeID, &g.WorkType, &g.DefaultType, &g.EntryIDs, &g.Minutes, &g.Hours, &g.Rate, &g.LastWorkedAt, &g.ByHand); err != nil {
			return nil, err
		}
		h, _ := strconv.ParseFloat(g.Hours, 64)
		r, _ := strconv.ParseFloat(g.Rate, 64)
		g.Amount = strconv.FormatFloat(round2(h*r), 'f', 2, 64)
		out = append(out, g)
	}
	return out, rows.Err()
}

func round2(v float64) float64 {
	if v < 0 {
		return -round2(-v)
	}
	return float64(int64(v*100+0.5)) / 100
}
