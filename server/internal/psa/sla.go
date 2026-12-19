package psa

// Service level agreements. A ticket gets an SLA policy when it is created (its client's, else the default), and
// slaSync keeps its due times right after every change: first response is due a number of business minutes after
// creation, resolution likewise plus the business time it spent on hold (when the policy pauses on hold). The
// worker flags missed targets, adds a note to the ticket, and emails the assignee and the policy's escalation list.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

type slaPolicy struct {
	ID          int64
	Name        string
	PauseOnHold bool
	EscalateTo  []string
	response    map[string]*int
	resolve     map[string]*int
	cal         *calendar
}

func loadPolicy(ctx context.Context, db dbtx, id int64) (*slaPolicy, error) {
	p := &slaPolicy{ID: id, response: map[string]*int{}, resolve: map[string]*int{}}
	var rl, rm, rh, rc, sl, sm, sh, sc *int
	var tz *string
	var hours []byte
	var holidays []string
	err := db.QueryRow(ctx, `select p.name, p.pause_on_hold, p.escalate_to,
			p.response_low, p.response_medium, p.response_high, p.response_critical,
			p.resolve_low, p.resolve_medium, p.resolve_high, p.resolve_critical,
			c.timezone, c.hours, coalesce((select array_agg(h::text) from unnest(c.holidays) h), '{}')
		from sla_policies p left join business_calendars c on c.id = p.calendar_id where p.id = $1`, id).
		Scan(&p.Name, &p.PauseOnHold, &p.EscalateTo, &rl, &rm, &rh, &rc, &sl, &sm, &sh, &sc, &tz, &hours, &holidays)
	if err != nil {
		return nil, err
	}
	p.response = map[string]*int{"low": rl, "medium": rm, "high": rh, "critical": rc}
	p.resolve = map[string]*int{"low": sl, "medium": sm, "high": sh, "critical": sc}
	if tz != nil {
		if p.cal, err = parseCalendar(*tz, hours, holidays); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// slaSync recomputes a ticket's SLA due times. assign gives a ticket without a policy its client's or the default
// (done when a ticket is created; later, a policy only changes when someone picks one).
func (m *module) slaSync(ctx context.Context, db dbtx, id int64, assign bool) error {
	var created time.Time
	var priority, status string
	var policyID *int64
	var pausedAt, oldResolveDue *time.Time
	var pausedMin int
	var resolveBreached bool
	err := db.QueryRow(ctx, `select t.created_at, t.priority, t.status,
			case when t.sla_policy_id is not null or not $2 then t.sla_policy_id
				else coalesce(c.sla_policy_id, (select p.id from sla_policies p where p.is_default)) end,
			t.sla_paused_at, t.sla_paused_minutes, t.resolve_due_at, t.sla_resolve_breached
		from tickets t left join clients c on c.id = t.client_id where t.id = $1`, id, assign).
		Scan(&created, &priority, &status, &policyID, &pausedAt, &pausedMin, &oldResolveDue, &resolveBreached)
	if err != nil {
		return err
	}
	if policyID == nil {
		_, err := db.Exec(ctx, `update tickets set response_due_at = null, resolve_due_at = null, sla_paused_at = null,
			sla_response_breached = false, sla_resolve_breached = false where id = $1 and sla_policy_id is null`, id)
		return err
	}
	p, err := loadPolicy(ctx, db, *policyID)
	if err != nil {
		return err
	}
	now := time.Now()
	// Holding a ticket stops the resolution clock only while the target is still ahead: time on hold after a missed
	// target must not move the target past now and so undo the breach.
	missed := resolveBreached || (oldResolveDue != nil && !oldResolveDue.After(now))
	if p.PauseOnHold && status == "on_hold" && pausedAt == nil && !missed {
		pausedAt = &now
	}
	if pausedAt != nil && (status != "on_hold" || !p.PauseOnHold) {
		pausedMin += p.cal.businessMinutes(*pausedAt, now)
		pausedAt = nil
	}
	var respDue, resDue *time.Time
	if v := p.response[priority]; v != nil {
		t := p.cal.addBusiness(created, *v)
		respDue = &t
	}
	if v := p.resolve[priority]; v != nil {
		t := p.cal.addBusiness(created, *v+pausedMin)
		resDue = &t
	}
	_, err = db.Exec(ctx, `update tickets set sla_policy_id = $2, response_due_at = $3, resolve_due_at = $4, sla_paused_at = $5,
			sla_paused_minutes = $6,
			sla_response_breached = case when $3::timestamptz is null or $3 > now() then false else sla_response_breached end,
			sla_resolve_breached = case when $4::timestamptz is null or $4 > now() then false else sla_resolve_breached end
		where id = $1`, id, *policyID, respDue, resDue, pausedAt, pausedMin)
	return err
}

// syncSLA is slaSync for callers that must not fail because of it.
func (m *module) syncSLA(ctx context.Context, db dbtx, id int64, assign bool) {
	if err := m.slaSync(ctx, db, id, assign); err != nil {
		slog.Warn("ticket SLA", "ticket_id", id, "err", err)
	}
}

// checkBreaches flags missed targets on open tickets and tells the people who need to know.
func (m *module) checkBreaches(ctx context.Context) error {
	for _, which := range []string{"response", "resolve"} {
		cond := `first_response_at is null and response_due_at < now() and not sla_response_breached`
		set := "sla_response_breached = true"
		if which == "resolve" {
			cond = `sla_paused_at is null and resolve_due_at < now() and not sla_resolve_breached`
			set = "sla_resolve_breached = true"
		}
		rows, err := m.a.DB.Query(ctx, `update tickets set `+set+` where status not in ('resolved', 'closed') and `+cond+`
			returning id, coalesce(`+which+`_due_at, now()), sla_policy_id`)
		if err != nil {
			return err
		}
		type hit struct {
			id     int64
			due    time.Time
			policy *int64
		}
		hits, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (hit, error) {
			var h hit
			err := r.Scan(&h.id, &h.due, &h.policy)
			return h, err
		})
		if err != nil {
			return err
		}
		for _, h := range hits {
			what := "First response"
			if which == "resolve" {
				what = "Resolution"
			}
			note := fmt.Sprintf("%s target missed (was due %s)", what, h.due.In(kdb.Location()).Format("Jan 2, 15:04 MST"))
			// The flag is already set, so a failure here must not skip the other tickets' notes and emails.
			if err := addSystemReply(ctx, m.a.DB, h.id, nil, note); err != nil {
				slog.Warn("SLA breach note", "ticket_id", h.id, "err", err)
			}
			var escalate []string
			if h.policy != nil {
				_ = m.a.DB.QueryRow(ctx, `select escalate_to from sla_policies where id = $1`, *h.policy).Scan(&escalate)
			}
			m.notifySLABreach(ctx, h.id, what, h.due, escalate)
		}
	}
	return nil
}

// ---------------------------------------------------------------- calendars and policies (administration)

func (m *module) slaRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/calendars", h(m.listCalendars))
	r.Get("/policies", h(m.listPolicies))
	admin := r.With(auth.RequireAdmin)
	admin.Post("/calendars", h(m.saveCalendar))
	admin.Patch("/calendars/{id}", h(m.saveCalendar))
	admin.Delete("/calendars/{id}", h(m.deleteSLAThing("business_calendars", "calendar")))
	admin.Post("/policies", h(m.savePolicy))
	admin.Patch("/policies/{id}", h(m.savePolicy))
	admin.Delete("/policies/{id}", h(m.deleteSLAThing("sla_policies", "SLA policy")))
}

func (m *module) listCalendars(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select c.id, c.name, c.timezone, c.hours, coalesce((select array_agg(h::text order by h) from unnest(c.holidays) h), '{}') as holidays,
			(select count(*) from sla_policies p where p.calendar_id = c.id) as policies, c.updated_at
		from business_calendars c order by lower(c.name)`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) saveCalendar(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	var in struct {
		Name     *string                 `json:"name"`
		Timezone *string                 `json:"timezone"`
		Hours    *map[string][][2]string `json:"hours"`
		Holidays *[]string               `json:"holidays"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var cur struct {
		name, tz string
		hours    []byte
		holidays []string
	}
	if id != 0 {
		if err := m.a.DB.QueryRow(ctx, `select name, timezone, hours, coalesce((select array_agg(h::text) from unnest(holidays) h), '{}') from business_calendars where id = $1`, id).
			Scan(&cur.name, &cur.tz, &cur.hours, &cur.holidays); err != nil {
			return notFound(err, "calendar")
		}
	} else {
		cur.tz, cur.hours = "UTC", []byte("{}")
	}
	if in.Name != nil {
		cur.name = strings.TrimSpace(*in.Name)
	}
	if cur.name == "" {
		return httpx.BadRequest("name is required")
	}
	if in.Timezone != nil {
		cur.tz = strings.TrimSpace(*in.Timezone)
	}
	if in.Hours != nil {
		clean := map[string][][2]string{}
		for k, v := range *in.Hours {
			if !strings.Contains(strings.Join(dayKeys[:], ","), k) {
				return httpx.BadRequest("unknown day " + k)
			}
			if len(v) > 0 {
				clean[k] = v
			}
		}
		b, _ := jsonMarshal(clean)
		cur.hours = b
	}
	if in.Holidays != nil {
		cur.holidays = []string{}
		for _, d := range *in.Holidays {
			if _, err := time.Parse("2006-01-02", strings.TrimSpace(d)); err != nil {
				return httpx.BadRequest("holidays must be dates like 2026-12-25")
			}
			cur.holidays = append(cur.holidays, strings.TrimSpace(d))
		}
	}
	if _, err := parseCalendar(cur.tz, cur.hours, cur.holidays); err != nil {
		return httpx.BadRequest(err.Error())
	}
	if id == 0 {
		if err := m.a.DB.QueryRow(ctx, `insert into business_calendars (name, timezone, hours, holidays) values ($1, $2, $3::text::jsonb, $4::text[]::date[]) returning id`,
			cur.name, cur.tz, string(cur.hours), cur.holidays).Scan(&id); err != nil {
			return err
		}
		m.a.Audit(r, "create", "business_calendar", id, 0, cur.name)
	} else {
		if _, err := m.a.DB.Exec(ctx, `update business_calendars set name = $2, timezone = $3, hours = $4::text::jsonb, holidays = $5::text[]::date[], updated_at = now() where id = $1`,
			id, cur.name, cur.tz, string(cur.hours), cur.holidays); err != nil {
			return err
		}
		m.a.Audit(r, "update", "business_calendar", id, 0, cur.name)
		m.resyncOpen(ctx, `sla_policy_id in (select id from sla_policies where calendar_id = $1)`, id)
	}
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

func (m *module) listPolicies(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select p.*, c.name as calendar_name,
			(select count(*) from clients cl where cl.sla_policy_id = p.id and cl.archived_at is null) as clients,
			(select count(*) from tickets t where t.sla_policy_id = p.id and t.status not in ('resolved','closed')) as open_tickets
		from sla_policies p left join business_calendars c on c.id = p.calendar_id order by p.is_default desc, lower(p.name)`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

var slaTargets = []string{"response_low", "response_medium", "response_high", "response_critical", "resolve_low", "resolve_medium", "resolve_high", "resolve_critical"}

func (m *module) savePolicy(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	set := &setter{}
	if in.has("name") || id == 0 {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name is required")
		}
		set.set("name", name)
	}
	if in.has("description") {
		set.set("description", in.text("description"))
	}
	if in.has("calendar_id") {
		set.set("calendar_id", in.id("calendar_id"))
	}
	for _, k := range slaTargets {
		if in.has(k) {
			v := in.integer(k)
			if v != nil && (*v < 1 || *v > 60*24*365) {
				return httpx.BadRequest(k + " must be between 1 minute and a year")
			}
			set.set(k, v)
		}
	}
	if in.has("pause_on_hold") {
		set.set("pause_on_hold", in.flag("pause_on_hold"))
	}
	if in.has("escalate_to") {
		var list []string
		if arr, ok := in.m["escalate_to"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					list = append(list, s)
				}
			}
		}
		set.set("escalate_to", cleanAddrs(list))
	}
	makeDefault := in.has("is_default") && in.flag("is_default")
	if in.has("is_default") && !makeDefault {
		set.set("is_default", false)
	}
	if in.err != nil {
		return in.err
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if makeDefault {
			if _, err := tx.Exec(ctx, `update sla_policies set is_default = false where is_default and id <> $1`, id); err != nil {
				return err
			}
			set.set("is_default", true)
		}
		if id == 0 {
			cols, vals := []string{}, []string{}
			for _, s := range set.sets {
				c, v, _ := strings.Cut(s, " = ")
				cols, vals = append(cols, c), append(vals, v)
			}
			return tx.QueryRow(ctx, "insert into sla_policies ("+strings.Join(cols, ", ")+") values ("+strings.Join(vals, ", ")+") returning id", set.args...).Scan(&id)
		}
		if set.empty() {
			return httpx.BadRequest("no fields provided")
		}
		set.raw("updated_at = now()")
		return set.exec(ctx, tx, "sla_policies", id)
	})
	if err != nil {
		return err
	}
	// Policies apply to every client (no client of their own): the entry names the policy.
	var policy string
	_ = m.a.DB.QueryRow(ctx, `select name from sla_policies where id = $1`, id).Scan(&policy)
	m.a.Audit(r, "update", "sla_policy", id, 0, "Saved the SLA policy "+policy)
	m.resyncOpen(ctx, `sla_policy_id = $1`, id)
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

// resyncOpen recomputes the due times of open tickets matching cond ($1 = arg) after their policy or calendar changed.
func (m *module) resyncOpen(ctx context.Context, cond string, arg any) {
	rows, err := m.a.DB.Query(ctx, `select id from tickets where status not in ('resolved', 'closed') and `+cond, arg)
	if err != nil {
		slog.Warn("SLA resync", "err", err)
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	// Each ticket under its row lock, like every other SLA change, so a hold or resume saved at the same moment
	// is not overwritten with the state read before it.
	for _, id := range ids {
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			if _, err := lockTicket(ctx, tx, id); err != nil {
				return err
			}
			return m.slaSync(ctx, tx, id, false)
		})
		if err != nil {
			slog.Warn("SLA resync", "ticket_id", id, "err", err)
		}
	}
}

func (m *module) deleteSLAThing(table, what string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		if table == "business_calendars" {
			var n int
			_ = m.a.DB.QueryRow(r.Context(), `select count(*) from sla_policies where calendar_id = $1`, id).Scan(&n)
			if n > 0 {
				return httpx.Conflict("SLA policies use this calendar; change them first")
			}
		}
		tag, err := m.a.DB.Exec(r.Context(), "delete from "+table+" where id = $1", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.NotFound(what)
		}
		m.a.Audit(r, "delete", strings.ReplaceAll(what, " ", "_"), id, 0, "Deleted "+what)
		httpx.OK(w, map[string]any{"ok": true})
		return nil
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
