package core

import (
	"net/http"
	"strings"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// allowedClients is nil for technicians with every client (SQL: $n::bigint[] is null), otherwise their clients.
func allowedClients(r *http.Request) []int64 {
	u := auth.From(r.Context())
	if u == nil || u.AllClients {
		return nil
	}
	if u.ClientIDs == nil {
		return []int64{}
	}
	return u.ClientIDs
}

// GET /clients/{id}/overview: everything the client dashboard shows in one call.
func (m *module) clientOverview(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	counts, err := m.a.QueryMap(ctx, `select
		(select count(*) from contacts where client_id = $1 and archived_at is null) as contacts,
		(select count(*) from tickets where client_id = $1 and status not in ('resolved','closed')) as open_tickets,
		(select count(*) from tickets where client_id = $1 and status not in ('resolved','closed') and assigned_to is null) as unassigned_tickets,
		(select count(*) from tickets where client_id = $1 and status = 'new') as new_tickets,
		(select count(*) from tickets where client_id = $1 and status not in ('resolved','closed') and due_at < now()) as overdue_tickets,
		(select count(*) from credentials where client_id = $1 and archived_at is null) as credentials,
		(select count(*) from documents where client_id = $1 and archived_at is null) as documents,
		(select count(*) from domains where client_id = $1 and archived_at is null) as domains,
		(select count(*) from certificates where client_id = $1 and archived_at is null) as certificates,
		(select count(*) from software where client_id = $1 and archived_at is null) as software,
		(select count(*) from devices where client_id = $1 and approval = 'approved') as devices,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and online) as devices_online,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and role = 'server' and not online) as servers_offline,
		(select count(*) from devices where client_id = $1 and approval = 'pending') as devices_pending,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and health = 'unhealthy') as devices_unhealthy,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and health = 'attention') as devices_attention,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and health = 'unknown') as devices_unknown,
		(select count(*) from devices where client_id = $1 and approval = 'approved' and reboot_pending) as devices_reboot_pending,
		(select count(*) from devices where client_id = $1 and isolation_actual) as devices_isolated,
		(select count(*) from alerts where client_id = $1 and status <> 'resolved') as open_alerts,
		(select count(*) from device_threats th join devices d on d.id = th.device_id where d.client_id = $1 and th.status = 'active') as active_threats,
		(select count(*) from device_patches p join devices d on d.id = p.device_id where d.client_id = $1 and p.status in ('pending','approved')) as patches_pending,
		(select count(*) from device_patches p join devices d on d.id = p.device_id where d.client_id = $1 and p.status = 'failed') as patches_failed`, id)
	if err != nil {
		return err
	}
	// Renewals: anything expired or expiring within 45 days.
	expiring, err := m.a.QueryMaps(ctx, `
		select 'domain' as kind, id, name, expires_at::timestamptz as expires_at from domains
			where client_id = $1 and archived_at is null and expires_at < now() + interval '45 days'
		union all
		select 'certificate', id, name, expires_at from certificates
			where client_id = $1 and archived_at is null and expires_at < now() + interval '45 days'
		union all
		select 'software', id, name, expires_at::timestamptz from software
			where client_id = $1 and archived_at is null and expires_at < now() + interval '45 days'
		order by expires_at limit 50`, id)
	if err != nil {
		return err
	}
	tickets, err := m.a.QueryMaps(ctx, `select t.id, t.number, t.subject, t.status, t.priority, t.updated_at,
			(select u.name from users u where u.id = t.assigned_to) as assigned_name
		from tickets t where t.client_id = $1 and t.status not in ('resolved','closed') order by t.updated_at desc limit 8`, id)
	if err != nil {
		return err
	}
	activity, err := m.a.QueryMaps(ctx, `select a.id, a.ts, a.kind, a.severity, a.message, a.device_id,
			(select coalesce(d.display_name, d.hostname) from devices d where d.id = a.device_id) as device_name
		from activities a where a.client_id = $1 order by a.ts desc limit 15`, id)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	// Each count, list, and renewal goes only to roles that may see what it counts.
	hide := func(keys ...string) {
		for _, k := range keys {
			delete(counts, k)
		}
	}
	if !u.Can("devices.view") {
		activity = []map[string]any{}
		hide("devices", "devices_online", "servers_offline", "devices_pending", "devices_unhealthy", "devices_attention", "devices_unknown", "devices_reboot_pending",
			"devices_isolated", "open_alerts", "active_threats", "patches_pending", "patches_failed")
	}
	if !u.Can("tickets.view") {
		tickets = []map[string]any{}
		hide("open_tickets", "unassigned_tickets", "new_tickets", "overdue_tickets")
	}
	if !u.Can("docs.view") {
		hide("contacts", "documents", "domains", "certificates", "software")
		expiring = []map[string]any{} // domains, certificates, and software licenses
	}
	if !u.Can("credentials.view") {
		hide("credentials")
	}
	httpx.OK(w, map[string]any{"counts": counts, "expiring": expiring, "tickets": tickets, "activity": activity})
	return nil
}

// GET /dashboard: system-wide health for the MSP home page.
func (m *module) dashboard(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	clients := allowedClients(r)
	counts, err := m.a.QueryMap(ctx, `select
		(select count(*) from clients where archived_at is null and ($1::bigint[] is null or id = any($1))) as clients,
		(select count(*) from devices where approval = 'approved' and ($1::bigint[] is null or client_id = any($1))) as devices,
		(select count(*) from devices where approval = 'approved' and online and ($1::bigint[] is null or client_id = any($1))) as devices_online,
		(select count(*) from devices where approval = 'approved' and role = 'server' and not online and ($1::bigint[] is null or client_id = any($1))) as servers_offline,
		(select count(*) from devices where approval = 'pending' and ($1::bigint[] is null or client_id = any($1))) as devices_pending,
		(select count(*) from devices where approval = 'approved' and health = 'healthy' and ($1::bigint[] is null or client_id = any($1))) as health_healthy,
		(select count(*) from devices where approval = 'approved' and health = 'attention' and ($1::bigint[] is null or client_id = any($1))) as health_attention,
		(select count(*) from devices where approval = 'approved' and health = 'unhealthy' and ($1::bigint[] is null or client_id = any($1))) as health_unhealthy,
		(select count(*) from devices where approval = 'approved' and health = 'unknown' and ($1::bigint[] is null or client_id = any($1))) as health_unknown,
		(select count(*) from devices where approval = 'approved' and reboot_pending and ($1::bigint[] is null or client_id = any($1))) as reboot_pending,
		(select count(*) from devices where isolation_actual and ($1::bigint[] is null or client_id = any($1))) as isolated,
		(select count(*) from devices where maintenance_until > now() and ($1::bigint[] is null or client_id = any($1))) as in_maintenance,
		(select count(*) from alerts where status <> 'resolved' and ($1::bigint[] is null or client_id = any($1))) as open_alerts,
		(select count(*) from device_threats where status = 'active' and device_id in (select id from devices where $1::bigint[] is null or client_id = any($1))) as active_threats,
		(select count(*) from device_patches where status in ('pending','approved') and kind = 'os' and device_id in (select id from devices where $1::bigint[] is null or client_id = any($1))) as os_patches_pending,
		(select count(*) from device_patches where status in ('pending','approved') and kind = 'software' and device_id in (select id from devices where $1::bigint[] is null or client_id = any($1))) as software_patches_pending,
		(select count(*) from device_patches where status = 'failed' and device_id in (select id from devices where $1::bigint[] is null or client_id = any($1))) as patches_failed,
		(select count(*) from jobs where status in ('queued','sent','running') and device_id in (select id from devices where $1::bigint[] is null or client_id = any($1))) as jobs_running,
		(select count(*) from tickets where status not in ('resolved','closed') and ($1::bigint[] is null or client_id = any($1))) as open_tickets,
		(select count(*) from tickets where status = 'new' and ($1::bigint[] is null or client_id = any($1))) as new_tickets,
		(select count(*) from tickets where status not in ('resolved','closed') and assigned_to is null and ($1::bigint[] is null or client_id = any($1))) as unassigned_tickets,
		(select count(*) from tickets where status not in ('resolved','closed') and due_at < now() and ($1::bigint[] is null or client_id = any($1))) as overdue_tickets`, clients)
	if err != nil {
		return err
	}
	clientRows, err := m.a.QueryMaps(ctx, `select c.id, c.name,
			(select count(*) from devices d where d.client_id = c.id and d.approval = 'approved') as devices,
			(select count(*) from devices d where d.client_id = c.id and d.approval = 'approved' and d.health = 'unhealthy') as unhealthy,
			(select count(*) from devices d where d.client_id = c.id and d.approval = 'approved' and d.health = 'attention') as attention,
			(select count(*) from alerts a where a.client_id = c.id and a.status <> 'resolved') as open_alerts,
			(select count(*) from tickets k where k.client_id = c.id and k.status not in ('resolved','closed')) as open_tickets,
			(select count(*) from devices d where d.client_id = c.id and d.approval = 'approved' and d.health = 'unknown') as unknown
		from clients c where c.archived_at is null and ($1::bigint[] is null or c.id = any($1)) order by 4 desc, 5 desc, 6 desc, c.name limit 200`, clients)
	if err != nil {
		return err
	}
	alerts, err := m.a.QueryMaps(ctx, `select a.id, a.title, a.severity, a.status, a.triggered_at, a.device_id, a.client_id,
			(select coalesce(d.display_name, d.hostname) from devices d where d.id = a.device_id) as device_name,
			(select c.name from clients c where c.id = a.client_id) as client_name
		from alerts a where a.status <> 'resolved' and ($1::bigint[] is null or a.client_id = any($1)) order by a.triggered_at desc limit 12`, clients)
	if err != nil {
		return err
	}
	activity, err := m.a.QueryMaps(ctx, `select a.id, a.ts, a.kind, a.severity, a.message, a.device_id, a.client_id,
			(select coalesce(d.display_name, d.hostname) from devices d where d.id = a.device_id) as device_name,
			(select c.name from clients c where c.id = a.client_id) as client_name
		from activities a where ($1::bigint[] is null or a.client_id = any($1)) order by a.ts desc limit 20`, clients)
	if err != nil {
		return err
	}
	// Roles without device access see no device numbers, alerts, or device activity; without tickets, no ticket numbers.
	u := auth.From(ctx)
	if !u.Can("devices.view") {
		for k := range counts {
			if !strings.Contains(k, "ticket") && k != "clients" {
				delete(counts, k)
			}
		}
		for _, c := range clientRows {
			delete(c, "devices")
			delete(c, "unhealthy")
			delete(c, "attention")
			delete(c, "unknown")
			delete(c, "open_alerts")
		}
		alerts, activity = []map[string]any{}, []map[string]any{}
	}
	if !u.Can("tickets.view") {
		for k := range counts {
			if strings.Contains(k, "ticket") {
				delete(counts, k)
			}
		}
		for _, c := range clientRows {
			delete(c, "open_tickets")
		}
	}
	httpx.OK(w, map[string]any{"counts": counts, "clients": clientRows, "alerts": alerts, "activity": activity})
	return nil
}

// GET /search?q=: global search across the main record types. Returns up to 6 hits per type.
func (m *module) search(w http.ResponseWriter, r *http.Request) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		httpx.OK(w, map[string]any{"results": []any{}})
		return nil
	}
	u := auth.From(r.Context())
	clients := allowedClients(r)
	items, err := m.a.QueryMaps(r.Context(), `
		(select 'client' as type, id, name as title, coalesce(type, '') as subtitle, id as client_id from clients
			where archived_at is null and ($2::bigint[] is null or id = any($2)) and (name ilike '%'||$1||'%' or abbreviation ilike '%'||$1||'%') order by name limit 6)
		union all
		(select 'device', d.id, coalesce(d.display_name, d.hostname), concat_ws(' · ', c.name, d.os_name, d.last_user), d.client_id
			from devices d join clients c on c.id = d.client_id
			where $3 and ($2::bigint[] is null or d.client_id = any($2)) and (d.hostname ilike '%'||$1||'%' or d.display_name ilike '%'||$1||'%' or d.serial ilike '%'||$1||'%'
				or d.last_user ilike '%'||$1||'%' or $1 = any(d.local_ips)) order by d.hostname limit 6)
		union all
		(select 'ticket', t.id, '#' || t.number || ' ' || t.subject, concat_ws(' · ', c.name, t.status), t.client_id
			from tickets t left join clients c on c.id = t.client_id
			where $4 and ($2::bigint[] is null or t.client_id = any($2)) and (t.subject ilike '%'||$1||'%' or t.number::text = ltrim($1, '#')) order by t.updated_at desc limit 6)
		union all
		(select 'contact', k.id, k.name, concat_ws(' · ', c.name, k.email::text), k.client_id
			from contacts k join clients c on c.id = k.client_id
			where $5 and ($2::bigint[] is null or k.client_id = any($2)) and k.archived_at is null and (k.name ilike '%'||$1||'%' or k.email::text ilike '%'||$1||'%' or k.phone ilike '%'||$1||'%')
			order by k.name limit 6)
		union all
		(select 'document', d.id, d.title, coalesce(c.name, 'Knowledge base'), d.client_id
			from documents d left join clients c on c.id = d.client_id
			where $5 and ($2::bigint[] is null or d.client_id is null or d.client_id = any($2)) and d.archived_at is null and (d.title ilike '%'||$1||'%' or d.content ilike '%'||$1||'%') order by d.updated_at desc limit 6)
		union all
		(select 'credential', k.id, k.name, c.name, k.client_id from credentials k join clients c on c.id = k.client_id
			where $6 and ($2::bigint[] is null or k.client_id = any($2)) and k.archived_at is null and (k.name ilike '%'||$1||'%' or k.uri ilike '%'||$1||'%') order by k.name limit 6)
		union all
		(select 'domain', k.id, k.name, c.name, k.client_id from domains k join clients c on c.id = k.client_id
			where $5 and ($2::bigint[] is null or k.client_id = any($2)) and k.archived_at is null and k.name ilike '%'||$1||'%' order by k.name limit 6)
		union all
		(select 'script', id, name, category, null::bigint from scripts
			where $3 and archived_at is null and (name ilike '%'||$1||'%' or description ilike '%'||$1||'%') order by name limit 6)
		union all
		(select 'policy', id, name, device_class, null::bigint from policies where $3 and name ilike '%'||$1||'%' order by name limit 6)`,
		q, clients, u.Can("devices.view"), u.Can("tickets.view"), u.Can("docs.view"), u.Can("credentials.view"))
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"results": items})
	return nil
}
