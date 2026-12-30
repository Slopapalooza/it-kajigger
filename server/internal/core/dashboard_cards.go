package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/devices"
	"kajigger/internal/httpx"
)

// The dashboard's cards. GET /dashboard and /clients/{id}/overview feed the cards of the built-in layout; the cards
// below are the others a technician can add. The page asks for all of the ones it shows in one request, so only those
// are worked out.

// cardRows is how many rows a list card gets. A card shows fewer (its own setting) and says how many there are in all.
const cardRows = 20

type cardQuery struct {
	ctx context.Context
	m   *module
	// clients is what the card may count: nil for every client, else the technician's clients or the one asked for.
	clients []int64
	me      *auth.User
}

type dashCard struct {
	perm string
	load func(q cardQuery) (map[string]any, error)
}

// list runs a select (without order by and limit) and returns its first rows with the number of all of them. $1 is the
// clients; more arguments follow from $2.
func (q cardQuery) list(sel, order string, args ...any) (map[string]any, error) {
	rows, err := q.m.a.QueryMaps(q.ctx, fmt.Sprintf(`with q as (%s) select q.*, count(*) over () as full_count from q order by %s limit %d`, sel, order, cardRows),
		append([]any{q.clients}, args...)...)
	if err != nil {
		return nil, err
	}
	var total any = 0
	for _, r := range rows {
		total = r["full_count"]
		delete(r, "full_count")
	}
	return map[string]any{"items": rows, "total": total}, nil
}

const (
	cardDevice = `d.id as device_id, coalesce(d.display_name, d.hostname) as device_name, d.client_id, c.name as client_name`
	// Approved devices of the clients asked for.
	cardDevices = ` from devices d join clients c on c.id = d.client_id where d.approval = 'approved' and ($1::bigint[] is null or d.client_id = any($1))`

	cardTicket = `select t.id, t.number, t.subject, t.status, t.priority, t.client_id, t.created_at, t.updated_at,
			(select c.name from clients c where c.id = t.client_id) as client_name,
			(select u.name from users u where u.id = t.assigned_to) as assigned_name`
	cardOpenTickets = ` from tickets t where t.status not in ('resolved', 'closed') and ($1::bigint[] is null or t.client_id = any($1))`

	// ticketTarget is the first moment an open ticket is late: its own due date, or an SLA target that still counts.
	ticketTarget = `least(t.due_at, case when t.first_response_at is null then t.response_due_at end, case when t.sla_paused_at is null then t.resolve_due_at end)`
)

var dashCards = map[string]dashCard{
	"my_tickets": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		return q.list(cardTicket+cardOpenTickets+` and t.assigned_to = $2`,
			`array_position(array['critical', 'high', 'medium', 'low'], q.priority), q.updated_at desc`, q.me.ID)
	}},
	"unassigned_tickets": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		return q.list(cardTicket+cardOpenTickets+` and t.assigned_to is null`, `q.created_at, q.id`)
	}},
	// Late, or late within two hours (the ticket list's "due soon").
	"late_tickets": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		return q.list(cardTicket+`, `+ticketTarget+` as target_at`+cardOpenTickets+` and `+ticketTarget+` < now() + interval '2 hours'`, `q.target_at, q.id`)
	}},
	// On hold tickets by how long nobody has written to or from the customer.
	"waiting_tickets": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		return q.list(cardTicket+`, coalesce((select max(r.created_at) from ticket_replies r where r.ticket_id = t.id and r.kind = 'public'), t.created_at) as waiting_since`+
			cardOpenTickets+` and t.status = 'on_hold'`, `q.waiting_since, q.id`)
	}},
	"ticket_trend": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		// Days are in the business time zone, which every connection uses.
		days, err := q.m.a.QueryMaps(q.ctx, `with mine as (select created_at, coalesce(resolved_at, closed_at) as done_at, status from tickets
				where ($1::bigint[] is null or client_id = any($1)) and (created_at >= current_date - 29 or coalesce(resolved_at, closed_at) >= current_date - 29))
			select to_char(g.day, 'YYYY-MM-DD') as day,
				(select count(*) from mine where created_at::date = g.day) as opened,
				(select count(*) from mine where status in ('resolved', 'closed') and done_at::date = g.day) as closed
			from (select current_date - n as day from generate_series(0, 29) n) g order by g.day`, q.clients)
		return map[string]any{"days": days}, err
	}},
	// The technician's own time, whatever clients it was for.
	"my_time": {"tickets.view", func(q cardQuery) (map[string]any, error) {
		out, err := q.m.a.QueryMap(q.ctx, `select
				(select coalesce(sum(minutes), 0)::bigint from time_entries where user_id = $1 and started_at >= current_date and started_at < current_date + 1) as today,
				(select coalesce(sum(minutes), 0)::bigint from time_entries where user_id = $1 and started_at >= date_trunc('week', now()) and started_at < current_date + 1) as week,
				(select started_at from timers where user_id = $1) as timer_started_at`, q.me.ID)
		if err != nil {
			return nil, err
		}
		out["days"], err = q.m.a.QueryMaps(q.ctx, `select to_char(g.day, 'YYYY-MM-DD') as day,
				(select coalesce(sum(minutes), 0)::bigint from time_entries where user_id = $1 and started_at >= g.day and started_at < g.day + 1) as minutes
			from (select current_date - n as day from generate_series(0, 6) n) g order by g.day`, q.me.ID)
		return out, err
	}},
	"unbilled_time": {"billing.view", func(q cardQuery) (map[string]any, error) {
		const from = ` from time_entries e left join tickets t on t.id = e.ticket_id left join work_types wt on wt.id = e.work_type_id
			join clients c on c.id = coalesce(t.client_id, e.client_id) where ` + billing.UnbilledTimeSQL + ` and ($1::bigint[] is null or c.id = any($1))`
		out, err := q.list(`select c.id as client_id, c.name as client_name,
			sum(e.minutes)::bigint as minutes, min(e.started_at) as oldest_at`+from+` group by c.id`, `q.minutes desc, q.client_id`)
		if err != nil {
			return nil, err
		}
		var minutes int64
		err = q.m.a.DB.QueryRow(q.ctx, `select coalesce(sum(e.minutes), 0)::bigint`+from, q.clients).Scan(&minutes)
		out["minutes"] = minutes
		return out, err
	}},

	"alerts": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select a.id, a.title, a.severity, a.status, a.triggered_at, a.device_id, a.client_id,
				(select coalesce(d.display_name, d.hostname) from devices d where d.id = a.device_id) as device_name,
				(select c.name from clients c where c.id = a.client_id) as client_name
			from alerts a where a.status <> 'resolved' and ($1::bigint[] is null or a.client_id = any($1))`, `q.triggered_at desc, q.id desc`)
	}},
	"servers_offline": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select `+cardDevice+`, d.last_seen_at, d.maintenance_until > now() as in_maintenance`+cardDevices+` and d.role = 'server' and not d.online`,
			`q.last_seen_at nulls first, q.device_id`)
	}},
	"stale_devices": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select `+cardDevice+`, d.last_seen_at`+cardDevices+` and not d.online and coalesce(d.last_seen_at, d.created_at) < now() - interval '30 days'`,
			`q.last_seen_at nulls first, q.device_id`)
	}},
	"full_disks": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select x.*, 100 * (1 - x.free / x.total) as used_percent from (
				select `+cardDevice+`, d.online, v.value->>'name' as volume, `+devices.JSONNumber("v.value", "free")+` as free, `+devices.JSONNumber("v.value", "total")+` as total
				from devices d join clients c on c.id = d.client_id cross join lateral `+devices.MonitoredVolumesSQL+` v
				where d.approval = 'approved' and ($1::bigint[] is null or d.client_id = any($1))) x
			where x.total > 0 and x.free >= 0 and x.free <= x.total * 0.1`, `q.used_percent desc, q.device_id, q.volume`)
	}},
	"restarts": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select `+cardDevice+`, d.online, d.reboot_pending_since`+cardDevices+` and d.reboot_pending`, `q.reboot_pending_since nulls last, q.device_id`)
	}},
	"new_devices": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select `+cardDevice+`, d.created_at, d.os_name from devices d join clients c on c.id = d.client_id
			where d.approval = 'pending' and ($1::bigint[] is null or d.client_id = any($1))`, `q.created_at, q.device_id`)
	}},
	"device_types": {"devices.view", func(q cardQuery) (map[string]any, error) {
		types, err := q.m.a.QueryMaps(q.ctx, `select `+devices.TypeSQL+` as type, count(*) as devices`+cardDevices+` group by 1 order by 2 desc, 1`, q.clients)
		if err != nil {
			return nil, err
		}
		systems, err := q.m.a.QueryMaps(q.ctx, `select coalesce(nullif(d.os_name, ''), 'Unknown') as name, count(*) as devices`+cardDevices+` group by 1 order by 2 desc, 1 limit 8`, q.clients)
		return map[string]any{"types": types, "systems": systems}, err
	}},
	"agent_versions": {"devices.view", func(q cardQuery) (map[string]any, error) {
		versions, err := q.m.a.QueryMaps(q.ctx, `select coalesce(nullif(d.agent_version, ''), 'unknown') as version, count(*) as devices`+cardDevices+` group by 1 order by 2 desc, 1`, q.clients)
		if err != nil {
			return nil, err
		}
		// The newest Windows build the server offers, and its rollout. Builds are the same for every client.
		latest, err := q.m.a.QueryMaps(q.ctx, `select a.version, r.state as rollout_state, r.stage as rollout_stage, r.halted_reason
			from agent_releases a left join agent_rollouts r on r.version = a.version and r.os = a.os and r.arch = a.arch
			where a.component = 'agent' and a.active and a.os = 'windows' and a.version ~ '^\d{1,6}(\.\d{1,6}){0,3}(-|$)'
			order by string_to_array(split_part(a.version, '-', 1), '.')::int[] desc, a.version !~ '-' desc, a.created_at desc limit 1`)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"versions": versions, "latest": nil}
		if len(latest) > 0 {
			out["latest"] = latest[0]
		}
		return out, nil
	}},
	// One row per update that failed, with how many devices it failed on; device_* only when it is one.
	"failed_updates": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select x.*, case when x.devices = 1 then (select coalesce(d.display_name, d.hostname) from devices d where d.id = x.any_device) end as device_name,
				case when x.devices = 1 then x.any_device end as device_id, case when x.devices = 1 then (select d.client_id from devices d where d.id = x.any_device) end as client_id
			from (select p.kind, p.update_id, max(p.title) as title, max(p.kb) as kb, max(p.failure_code) as failure_code, count(*) as devices, min(p.device_id) as any_device,
					max(coalesce(p.failure_at, p.last_failed_at, p.updated_at)) as failed_at
				from device_patches p join devices d on d.id = p.device_id
				where p.status = 'failed' and ($1::bigint[] is null or d.client_id = any($1)) group by p.kind, p.update_id) x`, `q.devices desc, q.failed_at desc, q.update_id`)
	}},
	"most_updates": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select `+cardDevice+`, d.online, n.pending from devices d join clients c on c.id = d.client_id
				join (select device_id, count(*) as pending from device_patches where status in ('pending', 'approved') group by device_id) n on n.device_id = d.id
			where d.approval = 'approved' and ($1::bigint[] is null or d.client_id = any($1))`, `q.pending desc, q.device_id`)
	}},
	"threats": {"devices.view", func(q cardQuery) (map[string]any, error) {
		out, err := q.list(`select `+cardDevice+`, h.id, h.name, h.severity, h.detected_at from device_threats h join devices d on d.id = h.device_id
				join clients c on c.id = d.client_id where h.status = 'active' and ($1::bigint[] is null or d.client_id = any($1))`, `q.detected_at desc, q.id desc`)
		if err != nil {
			return nil, err
		}
		locked, err := q.list(`select `+cardDevice+`, d.isolation_changed_at, d.isolation_reason from devices d join clients c on c.id = d.client_id
			where d.isolation_actual and ($1::bigint[] is null or d.client_id = any($1))`, `q.isolation_changed_at desc nulls last, q.device_id`)
		out["locked"] = locked
		return out, err
	}},
	"remote_sessions": {"devices.view", func(q cardQuery) (map[string]any, error) {
		// A support session has no device: its client is its own, and its computer's name is what the app reported.
		const client = `(case when s.device_id is null then s.client_id else d.client_id end)`
		return q.list(`select s.id::text as id, s.device_id, coalesce(d.display_name, d.hostname, sr.computer_name) as device_name, `+client+` as client_id,
				(select c.name from clients c where c.id = `+client+`) as client_name, coalesce((select u.name from users u where u.id = s.user_id), s.user_name) as user_name,
				(select l.guest_name from remote_guest_links l where l.id = s.guest_link_id) as guest_name, s.connected_at
			from remote_sessions s left join devices d on d.id = s.device_id left join remote_support_requests sr on sr.id = s.support_request_id
			where s.status = 'connected' and ($1::bigint[] is null or `+client+` = any($1))`, `q.connected_at, q.id`)
	}},
	"backup_problems": {"devices.view", func(q cardQuery) (map[string]any, error) {
		out, err := q.list(`select b.id, b.name, b.health, b.health_reason, b.last_success_at, b.last_result_at, b.client_id, c.name as client_name
			from backup_monitors b join clients c on c.id = b.client_id
			where b.enabled and b.health in ('failed', 'blocked', 'missed', 'warning') and ($1::bigint[] is null or b.client_id = any($1))`,
			`array_position(array['failed', 'blocked', 'missed', 'warning'], q.health), q.last_success_at nulls first, q.id`)
		if err != nil {
			return nil, err
		}
		var monitors int64
		err = q.m.a.DB.QueryRow(q.ctx, `select count(*) from backup_monitors b where b.enabled and ($1::bigint[] is null or b.client_id = any($1))`, q.clients).Scan(&monitors)
		out["monitors"] = monitors
		return out, err
	}},
	"configuration_failures": {"devices.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select g.id, g.name, count(distinct dc.device_id) as devices, max(dc.state_since) as since
			from device_configurations dc join configurations g on g.id = dc.configuration_id join devices d on d.id = dc.device_id
			where dc.state = 'failed' and not dc.acknowledged and ($1::bigint[] is null or d.client_id = any($1)) group by g.id, g.name`, `q.devices desc, q.name`)
	}},

	"admin_requests": {"jit.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select r.id, r.kind, r.display_name, r.requester_name, r.reason, r.needs_security, r.created_at, r.expires_at, `+cardDevice+`
			from jit_requests r join devices d on d.id = r.device_id join clients c on c.id = d.client_id
			where r.state in ('awaiting_approval', 'awaiting_confirmation') and r.expires_at > now() and ($1::bigint[] is null or r.client_id = any($1))`, `q.created_at, q.id`)
	}},

	// The same records and dates as GET /expirations.
	"renewals": {"docs.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select e.kind, e.id, e.name, e.expires_at, e.client_id, c.name as client_name from (
				select 'domain' as kind, id, name, client_id, expires_at::timestamp at time zone 'UTC' as expires_at from domains where archived_at is null
				union all select 'certificate', id, name, client_id, expires_at from certificates where archived_at is null
				union all select 'software', id, name, client_id, expires_at::timestamp at time zone 'UTC' from software where archived_at is null
			) e join clients c on c.id = e.client_id and c.archived_at is null
			where e.expires_at < now() + interval '45 days' and ($1::bigint[] is null or e.client_id = any($1))`, `q.expires_at, q.kind, q.id`)
	}},
	"contacts": {"docs.view", func(q cardQuery) (map[string]any, error) {
		return q.list(`select k.id, k.name, k.title, k.email::text as email, coalesce(nullif(k.phone, ''), k.mobile) as phone, k.extension, k.is_primary, k.is_billing, k.is_technical,
				k.is_important, k.client_id, c.name as client_name
			from contacts k join clients c on c.id = k.client_id and c.archived_at is null
			where k.archived_at is null and ($1::bigint[] is null or k.client_id = any($1))`, `q.is_primary desc, q.is_important desc, q.is_technical desc, lower(q.name), q.id`)
	}},

	// What the server's own card cannot read elsewhere: email that did not go out. The page asks /system/update,
	// /system/backups/problem, and /system/health for the rest.
	"server": {auth.Admin, func(q cardQuery) (map[string]any, error) {
		return q.m.a.QueryMap(q.ctx, `select count(*) filter (where status = 'failed' and created_at > now() - interval '7 days') as email_failed,
			count(*) filter (where status = 'queued' and attempts > 0) as email_retrying from email_outbox`)
	}},
}

// GET /dashboard/cards?cards=my_tickets,full_disks&client_id=: what the named cards show, by name. A card the
// technician's role may not see is left out, and so is one this server does not know (a layout saved by a newer version).
// One card that fails does not take the others with it: its answer is {"error": true}.
func (m *module) dashboardCards(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	q := cardQuery{ctx: ctx, m: m, clients: access.Clients(r), me: auth.From(ctx)}
	if v := r.URL.Query().Get("client_id"); v != "" {
		id, ok := httpx.QInt64(r, "client_id")
		if !ok || id <= 0 {
			return httpx.BadRequest("client_id must be a number")
		}
		if err := access.Allowed(r, &id, false); err != nil {
			return err
		}
		q.clients = []int64{id}
	}
	out := map[string]any{}
	for _, name := range strings.Split(r.URL.Query().Get("cards"), ",") {
		card, known := dashCards[name]
		if _, done := out[name]; !known || done || !q.me.Can(card.perm) {
			continue
		}
		data, err := card.load(q)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Error("dashboard card", "card", name, "err", err)
			data = map[string]any{"error": true}
		}
		out[name] = data
	}
	httpx.OK(w, map[string]any{"cards": out})
	return nil
}

// ---------------------------------------------------------------- the default layout

// dashboardSetting holds the layouts of technicians who have not arranged their own: {"all": layout, "client": layout},
// each absent or null for the built-in one. A technician's own layouts are in their preferences.
const dashboardSetting = "dashboard"

// dashboardColumns is the width of the dashboard's grid (web/src/lib/dashboardLayout.ts).
const dashboardColumns = 15

var cardName = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func checkDashboardSetting(v map[string]any) error {
	for name, layout := range v {
		if name != "all" && name != "client" {
			return httpx.BadRequest("the dashboard setting has only the layouts all and client")
		}
		if layout == nil {
			continue
		}
		raw, err := json.Marshal(layout)
		if err != nil {
			return err
		}
		var in struct {
			Cards []struct {
				ID   string         `json:"id"`
				X    int            `json:"x"`
				W    int            `json:"w"`
				H    *int           `json:"h"`
				Opts map[string]int `json:"opts"`
			} `json:"cards"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil || in.Cards == nil || len(in.Cards) > 100 {
			return httpx.BadRequest("the " + name + " layout is not a list of up to 100 cards")
		}
		seen := map[string]bool{}
		for _, c := range in.Cards {
			if !cardName.MatchString(c.ID) || seen[c.ID] || c.X < 0 || c.W < 1 || c.X+c.W > dashboardColumns || c.H != nil && (*c.H < 1 || *c.H > 200) || len(c.Opts) > 5 {
				return httpx.BadRequest("the " + name + " layout has a card that is not valid: " + c.ID)
			}
			seen[c.ID] = true
		}
	}
	return nil
}
