package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/antivirus"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	"kajigger/internal/devices"
	"kajigger/internal/httpx"
	"kajigger/internal/jit"
	"kajigger/internal/netbox"
)

// What a device looks like, and the type it shows (internal/devices).
const (
	deviceDetectedTypeSQL = devices.DetectedTypeSQL
	deviceTypeSQL         = devices.TypeSQL
)

// deviceTypes are the types a technician can choose for a device.
var deviceTypes = map[string]bool{"laptop": true, "desktop": true, "tablet": true, "server": true, "vm": true}

// avRealtimeSQL is Defender's real-time protection as last reported; null when that is not known, also because the
// antivirus report is overdue (av_report.go).
var avRealtimeSQL = `(case when ` + antivirus.CountsSQL + ` then ` + antivirus.RealtimeSQL + ` end)`

// avReportCols are when a device last reported its antivirus, whether that report is too old to count, what that means
// (setAvState completes it), when the device was last online if the answer is from then, and the other product known instead.
var avReportCols = `d.av_reported_at, not ` + antivirus.CountsSQL + ` as av_report_overdue, ` + antivirus.AnswerStateSQL + ` as av_report_state,
	` + antivirus.LastOnlineSQL + ` as av_last_online_at, ` + antivirus.AnswerStandInSQL + ` as av_known_product, ` + antivirus.AnswerStandInAtSQL + ` as av_known_product_at`

// Columns returned in device lists (the heavy inventory/av documents are left out).
var deviceListCols = `d.id, d.client_id, d.hostname, d.display_name, d.description, d.role, d.os_family, d.os_name, d.os_version, d.os_build, d.arch,
	d.type_override, ` + deviceTypeSQL + ` as device_type, ` + deviceDetectedTypeSQL + ` as device_type_detected,
	d.domain, d.manufacturer, d.model, d.serial, d.is_virtual, d.cpu_model, d.cpu_cores, d.ram_bytes, d.last_user, d.public_ip, d.local_ips,
	d.agent_version, d.last_boot_at, d.last_seen_at, d.online, d.approval, ` + deviceFolderSQL + ` as folder_id, d.reboot_pending, d.health,
	d.maintenance_until, d.maintenance_reason, d.isolation_desired, d.isolation_actual, d.isolation_reason, d.metrics, d.patch_summary,
	d.netbox_object_type, d.netbox_object_id, d.tags, d.created_at,
	(d.maintenance_until is not null and d.maintenance_until > now()) as in_maintenance,
	(select c.name from clients c where c.id = d.client_id) as client_name,
	(select count(*) from alerts a where a.device_id = d.id and a.status <> 'resolved') as open_alerts,
	(select count(*) from enrollment_claims e where e.device_id = d.id and e.state = 'waiting') as claims_waiting,
	(select count(*) from device_threats t where t.device_id = d.id and t.status in ('active','failed')) as active_threats,
	` + avRealtimeSQL + ` as av_realtime,
	d.av ->> 'product' as av_product,
	(select array_agg(x.volume order by lower(x.volume)) from device_volume_exclusions x where x.device_id = d.id) as unmonitored_volumes, ` + remoteDeviceCols

// deviceWhere turns list filters into SQL. Used by GET /rmm/devices, groups, and scheduled-task targeting.
func (m *module) deviceWhere(ctx context.Context, q url.Values) (string, []any, error) {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	// A saved group contributes its filters; explicit parameters override them.
	if gid, err := strconv.ParseInt(q.Get("group_id"), 10, 64); err == nil && gid > 0 {
		var raw []byte
		// A technician sees shared groups and their own; a server task (a rollout's pilot group) sees every group.
		var uid int64
		admin := true
		if u := auth.From(ctx); u != nil {
			uid, admin = u.ID, u.IsAdmin()
		}
		if err := m.a.DB.QueryRow(ctx, `select filters from device_groups t where t.id = $3 and `+groupVisible, uid, admin, gid).Scan(&raw); err != nil {
			return "", nil, httpx.NotFound("device group")
		}
		var saved map[string]any
		_ = json.Unmarshal(raw, &saved)
		merged := url.Values{}
		for k, v := range saved {
			merged.Set(k, fmt.Sprint(v))
		}
		for k, v := range q {
			if k != "group_id" && len(v) > 0 && v[0] != "" {
				merged.Set(k, v[0])
			}
		}
		q = merged
	}
	boolFilter := func(param, expr string) {
		switch q.Get(param) {
		case "true", "1":
			where = append(where, expr)
		case "false", "0":
			where = append(where, "not ("+expr+")")
		}
	}
	if v, err := strconv.ParseInt(q.Get("client_id"), 10, 64); err == nil {
		add("d.client_id = ?", v)
	}
	switch v := q.Get("approval"); v {
	case "":
		where = append(where, "d.approval = 'approved'")
	case "all":
	default:
		add("d.approval = ?", v)
	}
	if v := q.Get("role"); v != "" {
		add("d.role = ?", v)
	}
	if v := q.Get("health"); v != "" {
		add("d.health = any(string_to_array(?, ','))", v)
	}
	if v := q.Get("os"); v != "" {
		add("d.os_name ilike '%' || ? || '%'", v)
	}
	if v, err := strconv.ParseInt(q.Get("folder_id"), 10, 64); err == nil && v > 0 {
		// The folder and its subfolders (the global root: every device).
		add(`(exists (select 1 from device_folders g where g.id = ? and g.kind = 'global') or `+deviceFolderSQL+` in (
			with recursive sub as (select id from device_folders where id = ? union all
				select f.id from device_folders f join sub on f.parent_id = sub.id) select id from sub))`, v)
	}
	if v, err := strconv.ParseInt(q.Get("policy_id"), 10, 64); err == nil {
		// Devices the policy applies to (on their folder path, for their device class, not replaced).
		folders, classes, err := m.policyReach(ctx, v)
		if err != nil {
			return "", nil, err
		}
		args = append(args, folders, classes)
		where = append(where, fmt.Sprintf("(%s, %s) in (select * from unnest($%d::bigint[], $%d::text[]))", deviceFolderSQL, deviceClassSQL, len(args)-1, len(args)))
	}
	if v := q.Get("tag"); v != "" {
		add("? = any(d.tags)", v)
	}
	if v := q.Get("software"); v != "" {
		add("exists (select 1 from device_software s where s.device_id = d.id and s.name ilike '%' || ? || '%')", v)
	}
	if v := q.Get("missing_software"); v != "" {
		add("not exists (select 1 from device_software s where s.device_id = d.id and s.name ilike '%' || ? || '%')", v)
	}
	if v := q.Get("patch"); v != "" { // devices that still need a given update
		add("exists (select 1 from device_patches p where p.device_id = d.id and p.update_id = ? and p.status <> 'installed')", v)
	}
	// Technicians limited to selected clients see only those clients' devices (no user: a server task).
	if u := auth.From(ctx); u != nil && !u.AllClients {
		add("d.client_id = any(?::bigint[])", u.ClientIDs)
	}
	boolFilter("online", "d.online")
	boolFilter("reboot_pending", "d.reboot_pending")
	boolFilter("isolated", "(d.isolation_actual or d.isolation_desired)")
	boolFilter("maintenance", "(d.maintenance_until is not null and d.maintenance_until > now())")
	boolFilter("virtual", "d.is_virtual")
	boolFilter("threats", "exists (select 1 from device_threats t where t.device_id = d.id and t.status in ('active','failed'))")
	boolFilter("alerts", "exists (select 1 from alerts a where a.device_id = d.id and a.status <> 'resolved')")
	boolFilter("patches_pending", "exists (select 1 from device_patches p where p.device_id = d.id and p.status in ('pending','approved'))")
	boolFilter("claims", "exists (select 1 from enrollment_claims e where e.device_id = d.id and e.state = 'waiting')")
	boolFilter("patches_failed", "exists (select 1 from device_patches p where p.device_id = d.id and p.status = 'failed')")
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add(`(d.hostname ilike '%' || ? || '%' or d.display_name ilike '%' || ? || '%' or d.serial ilike '%' || ? || '%'
			or d.last_user ilike '%' || ? || '%' or d.model ilike '%' || ? || '%' or d.os_name ilike '%' || ? || '%'
			or d.description ilike '%' || ? || '%' or ? = any(d.local_ips) or d.public_ip = ?)`, v)
	}
	return strings.Join(where, " and "), args, nil
}

var deviceSorts = map[string]string{
	"hostname": "coalesce(d.display_name, d.hostname)", "client": "client_name", "os": "d.os_name", "last_seen_at": "d.last_seen_at",
	"health": "case d.health when 'unhealthy' then 0 when 'attention' then 1 when 'unknown' then 2 else 3 end", "last_user": "d.last_user",
	"role": "d.role", "created_at": "d.created_at",
	// The list's meters and Updates column, computed as the list shows them from the last heartbeat and the patch summary.
	"cpu": jsonNumber("d.metrics", "cpu_percent"),
	"mem": "coalesce(" + jsonNumber("d.metrics", "mem_used") + ", 0) / nullif(" + jsonNumber("d.metrics", "mem_total") + ", 0)",
	"disk": `(select max((` + jsonNumber("v", "total") + ` - ` + jsonNumber("v", "free") + `) / nullif(` + jsonNumber("v", "total") + `, 0))
		from jsonb_array_elements(case when jsonb_typeof(d.metrics->'volumes') = 'array' then d.metrics->'volumes' else '[]' end) v
		where jsonb_typeof(v) = 'object' and not exists (select 1 from device_volume_exclusions x where x.device_id = d.id
			and lower(x.volume) = lower(coalesce(nullif(rtrim(btrim(v->>'name'), '\/'), ''), btrim(v->>'name')))))`,
	"patches": "coalesce(" + jsonNumber("d.patch_summary", "pending") + ", 0) + coalesce(" + jsonNumber("d.patch_summary", "failed") + ", 0)",
}

// jsonNumber is a number in a jsonb object as float8, or null when it is missing or not a number. jsonb holds numbers that
// float8 refuses, so one far too large or too close to zero is brought within bounds first.
func jsonNumber(object, key string) string {
	return "(case when jsonb_typeof(" + object + "->'" + key + "') = 'number' then round(least(greatest((" + object + "->>'" + key + "')::numeric, -1e30), 1e30), 20)::float8 end)"
}

// GET /rmm/devices
func (m *module) listDevices(w http.ResponseWriter, r *http.Request) error {
	cond, args, err := m.deviceWhere(r.Context(), r.URL.Query())
	if err != nil {
		return err
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from devices d where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	order := deviceSorts["health"] + ", " + deviceSorts["hostname"]
	if s := r.URL.Query().Get("sort"); s != "" {
		dir := "asc"
		if strings.HasPrefix(s, "-") {
			dir, s = "desc", s[1:]
		}
		if expr, ok := deviceSorts[s]; ok {
			order = expr + " " + dir + " nulls last, d.id"
		}
	}
	items, err := m.a.QueryMaps(r.Context(), "select "+deviceListCols+" from devices d where "+cond+" order by "+order+
		" limit "+strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 1000))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	for _, it := range items {
		fitRow(it)
	}
	m.decorateRemote(r.Context(), items...)
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/devices/{id}
func (m *module) getDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	row, err := m.a.QueryMap(ctx, "select "+deviceListCols+`, d.machine_id, d.mac_addresses, d.timezone, d.last_inventory_at, d.notes, d.av, `+avReportCols+`, d.policy_overrides,
		d.inventory, d.policy_version_applied, d.isolation_changed_at,
		(select u.name from users u where u.id = d.isolation_changed_by) as isolation_changed_by_name,
		(select count(*) from device_software s where s.device_id = d.id) as software_count,
		(select count(*) from device_patches p where p.device_id = d.id and p.status = 'pending') as patches_pending,
		(select count(*) from device_patches p where p.device_id = d.id and p.status = 'approved') as patches_approved,
		(select count(*) from device_patches p where p.device_id = d.id and p.status = 'failed') as patches_failed,
		(select count(*) from jobs j where j.device_id = d.id and j.status in ('queued','sent','running')) as jobs_active,
		(select count(*) from tickets t where t.device_id = d.id and t.status not in ('resolved','closed')) as open_tickets,
		(select count(*) from credentials c where c.device_id = d.id and c.archived_at is null) as credential_count
		from devices d where d.id = $1`, id)
	if err != nil {
		return err
	}
	crud.Scrub(row)
	fitRow(row)
	m.decorateRemote(ctx, row)
	m.setAvState(row, id)
	row["connected"] = m.hub.online(id)
	if c := m.hub.get(id); c != nil {
		row["safe_mode"] = c.safeMode
		row["connected_since"] = c.connected
	}
	ep, err := m.resolvePolicy(ctx, id)
	if err == nil {
		applied := 0
		for _, l := range ep.Layers {
			if l.Applied && l.PolicyID != 0 {
				applied++
			}
		}
		row["effective_policy"] = map[string]any{"id": nilIfZero(ep.PolicyID), "name": ep.PolicyName, "policies": applied, "agent_version": ep.AgentVer}
	}
	row["admin_password"] = m.adminPasswordSummary(ctx, id, ep)
	if fid, ok := row["folder_id"].(int64); ok {
		row["folder_path"] = m.folderPath(ctx, fid)
	}
	row["agent_update"] = m.deviceUpdateState(ctx, id)
	if row["claims"], err = m.waitingClaims(ctx, id); err != nil {
		return err
	}
	if row["volume_exclusions"], err = m.volumeExclusions(ctx, id); err != nil {
		return err
	}
	if t, _ := row["netbox_object_type"].(string); t != "" {
		if nid, ok := row["netbox_object_id"].(int64); ok {
			row["netbox_url"] = netbox.ObjectURL(ctx, m.a, t, nid)
		}
	}
	httpx.OK(w, row)
	return nil
}

// PATCH /rmm/devices/{id}
func (m *module) updateDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in map[string]json.RawMessage
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	type col struct{ name, cast string }
	allowed := map[string]col{"display_name": {"display_name", ""}, "description": {"description", ""}, "notes": {"notes", ""},
		"role": {"role", ""}, "folder_id": {"folder_id", "::bigint"}, "client_id": {"client_id", "::bigint"}, "tags": {"tags", "::text[]"},
		"netbox_object_type": {"netbox_object_type", ""}, "netbox_object_id": {"netbox_object_id", "::bigint"},
		"policy_overrides": {"policy_overrides", "::text::jsonb"}, "type_override": {"type_override", ""}}
	var sets []string
	var args []any
	for k, raw := range in {
		c, ok := allowed[k]
		if !ok {
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return httpx.BadRequest("invalid value for " + k)
		}
		switch k {
		case "tags":
			var tags []string
			if err := json.Unmarshal(raw, &tags); err != nil {
				return httpx.BadRequest("tags must be a list of strings")
			}
			v = tags
		case "role":
			if v != "workstation" && v != "server" {
				return httpx.BadRequest("role must be workstation or server")
			}
		case "type_override":
			// Only the icon: the role decides which policies apply. Null (or "") goes back to the detected type.
			if v == "" {
				v = nil
			}
			if s, _ := v.(string); v != nil && !deviceTypes[s] {
				return httpx.BadRequest("type_override must be laptop, desktop, tablet, server, vm, or null")
			}
		case "client_id":
			if v == nil {
				return httpx.BadRequest("client_id cannot be empty")
			}
		case "policy_overrides":
			o, ok := v.(map[string]any)
			if v != nil && !ok {
				return httpx.BadRequest("policy_overrides must be an object")
			}
			if o == nil {
				o = map[string]any{}
			}
			if err := m.validateOverrides(o); err != nil {
				return err
			}
			if err := m.checkOverridePermission(r, id, o); err != nil {
				return err
			}
			b, _ := json.Marshal(pruneEmpty(o))
			v = string(b)
		default:
			if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
				v = nil
			}
		}
		if f, ok := v.(float64); ok {
			v = int64(f)
		}
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d%s", c.name, len(args), c.cast))
	}
	if len(sets) == 0 {
		return httpx.BadRequest("no editable fields provided")
	}
	// The folder must belong to the device's client (its new one when the client changes too), and a device moving to
	// another client without a folder lands where a new device of its class would. Both are settled in the update's
	// transaction, under the device's row lock (review W1P3-N4): two updates at once, one of the client and one of the
	// folder, cannot leave the device in a folder of another client.
	var folderID, newClient int64
	if raw, ok := in["folder_id"]; ok {
		var fid *int64
		_ = json.Unmarshal(raw, &fid)
		if fid == nil {
			return httpx.BadRequest("folder_id cannot be empty")
		}
		folderID = *fid
	}
	if rc, ok := in["client_id"]; ok {
		_ = json.Unmarshal(rc, &newClient)
		if err := access.Allowed(r, &newClient, false); err != nil {
			return err
		}
	}
	// A device that moves to another folder or client gets its admin access policy rebuilt: rules and guardrails are
	// scoped by folder and client, so the device is marked in the update's own transaction (review W1T3d4-L1). A device
	// that moves to another client also loses the admin access it holds under the old one, in the same transaction:
	// approvals, rules, and sessions never carry over to another client (jit.DeviceClientChanged).
	_, folderSet := in["folder_id"]
	_, clientSet := in["client_id"]
	moved := folderSet || clientSet
	found := false
	var cc *jit.ClientChange
	// The row lock is only as strong as the update needs (review W1M-L1). A folder change takes FOR NO KEY UPDATE, as
	// the update itself does: FOR UPDATE would also block the key-share lock that an insert into any JIT table takes on
	// the device's row (they all reference devices), and the JIT paths take it while holding the device's broker row,
	// which marking the device then waits for. A client change takes FOR UPDATE: client_id is in the unique key
	// (client_id, machine_id), so the update takes it anyway.
	lock := "for no key update"
	if clientSet {
		lock = "for update"
	}
	update := func(tx pgx.Tx) error {
		found, cc = false, nil
		sets, args := append([]string(nil), sets...), append([]any(nil), args...)
		var from, to int64
		if moved {
			// Read under the row lock: the client the device leaves is the one it had when it moved, and the folder is
			// checked against the client it ends up with.
			err := tx.QueryRow(r.Context(), `select client_id from devices where id = $1 `+lock, id).Scan(&from)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			target := from
			if clientSet {
				target = newClient
			}
			switch {
			case folderSet:
				if err := m.checkDeviceFolder(r.Context(), target, folderID); err != nil {
					return err
				}
			case target != from:
				fid, err := m.placeDevice(r.Context(), target, id)
				if err != nil {
					return err
				}
				args = append(args, fid)
				sets = append(sets, fmt.Sprintf("folder_id = $%d::bigint", len(args)))
			}
		}
		args = append(args, id)
		err := tx.QueryRow(r.Context(), "update devices set "+strings.Join(sets, ", ")+", updated_at = now() where id = $"+strconv.Itoa(len(args))+
			" returning client_id", args...).Scan(&to)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		// Stored local administrator passwords follow the device's client, name, and serial (configurations_adminpw.go),
		// so technicians of the client it left can no longer find or reveal them.
		if err := refreshAdminPasswordDevice(r.Context(), tx, id); err != nil {
			return err
		}
		switch {
		case clientSet && to != from:
			cc, err = jit.DeviceClientChanged(r.Context(), tx, id, from, to)
			return err
		case moved:
			return jit.MarkDevices(r.Context(), tx, []int64{id})
		}
		return nil
	}
	// A client change holds the device's row FOR UPDATE, then locks its broker row (jit.DeviceClientChanged), while a
	// JIT path may hold that broker row and wait to insert a row for the device: PostgreSQL ends the cycle by failing
	// one side (review W1M-L1). No order of the two locks avoids every cycle: taking the broker row first would cycle
	// with the sweep and the folder moves, which hold the device's row and then the broker's, and with any transaction
	// that has inserted a row for the device before it marks the device. So the update is retried once when it is the
	// side that failed: the JIT side then holds what it waited for, and the retry waits for it to finish.
	for attempt := 1; ; attempt++ {
		err = pgx.BeginFunc(r.Context(), m.a.DB, update)
		if attempt == 1 && isDeadlock(err) {
			slog.Info("device update retried after a deadlock", "device", id)
			continue
		}
		break
	}
	if err != nil {
		return err
	}
	if !found {
		return httpx.NotFound("device")
	}
	if cc != nil {
		jit.AfterClientChange(r.Context(), cc)
	} else if moved {
		jit.SyncMarked()
	}
	dev, _ := m.deviceBrief(r.Context(), id)
	if dev != nil {
		m.a.Audit(r, "update", "device", id, dev.ClientID, dev.Name)
	}
	if _, ok := in["folder_id"]; ok {
		m.policies.clear()
		if c := m.hub.get(id); c != nil {
			m.pushPolicy(r.Context(), c)
			m.pushSigning(r.Context(), c) // the policy decides whether the device trusts the signing certificate
		}
	}
	if _, ok := in["policy_overrides"]; ok {
		m.policies.clear()
		if c := m.hub.get(id); c != nil {
			m.pushPolicy(r.Context(), c)
			m.pushSigning(r.Context(), c) // the policy decides whether the device trusts the signing certificate
			m.considerUpdate(r.Context(), c)
		}
	}
	if _, ok := in["role"]; ok {
		m.policies.clear()
		if c := m.hub.get(id); c != nil {
			m.pushPolicy(r.Context(), c)
			m.pushSigning(r.Context(), c) // the policy decides whether the device trusts the signing certificate
		}
	}
	for _, k := range []string{"folder_id", "client_id", "role"} {
		if _, ok := in[k]; ok {
			m.reconcileGhost(r.Context(), id) // open Ghost Shell workspaces keep only what the device's policy allows now
			break
		}
	}
	return m.getDevice(w, r)
}

// DELETE /rmm/devices/{id}?uninstall=1
func (m *module) deleteDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	dev, err := m.deviceBrief(r.Context(), id)
	if err != nil {
		return err
	}
	if r.URL.Query().Get("uninstall") == "1" {
		// Best effort: tell a connected agent to remove itself before its record (and key) disappear.
		if m.hub.sendTo(id, map[string]any{"type": "job", "job_id": 0, "kind": "uninstall_agent", "name": "Uninstall agent", "run_as": "system", "timeout_seconds": 300, "payload": map[string]any{}}) {
			time.Sleep(500 * time.Millisecond)
		}
	}
	// The delete holds the device's row strongly and then, through the cascade, removes its broker row, while a JIT
	// path may hold that broker row and wait to store a row for the device: PostgreSQL fails one side (review W1M2-N2).
	// As for a client change, the delete is retried once when it is the side that failed; what follows runs once.
	// Remember the removal, so the agent of a device deleted without uninstalling it does not enroll itself again.
	if _, err := m.a.DB.Exec(r.Context(), `insert into removed_devices(client_id, machine_id, hostname)
		select client_id, machine_id, hostname from devices where id = $1
		on conflict (client_id, machine_id) do update set hostname = excluded.hostname, removed_at = now()`, id); err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		_, err = m.a.DB.Exec(r.Context(), `delete from devices where id = $1`, id)
		if attempt == 1 && isDeadlock(err) {
			slog.Info("device delete retried after a deadlock", "device", id)
			continue
		}
		break
	}
	if err != nil {
		return err
	}
	if c := m.hub.get(id); c != nil {
		c.close()
	}
	m.claims.closeWhere(func(c *claimConn) bool { return c.deviceID == id })
	m.a.Audit(r, "delete", "device", id, dev.ClientID, dev.Name)
	m.a.LogActivity(r.Context(), app.Activity{ClientID: dev.ClientID, UserID: auth.From(r.Context()).ID, Kind: "device.deleted", Severity: "warning", Message: "Device removed: " + dev.Name})
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// setApproval approves or rejects a pending device.
func (m *module) setApproval(ctx context.Context, r *http.Request, id int64, approval string) error {
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update devices set approval = $2, updated_at = now() where id = $1`, id, approval); err != nil {
		return err
	}
	m.a.Audit(r, approval, "device", id, dev.ClientID, dev.Name)
	m.a.LogActivity(ctx, app.Activity{DeviceID: id, UserID: auth.From(ctx).ID, Kind: "device." + approval, Message: "Device " + approval + ": " + dev.Name})
	if approval != "approved" {
		m.reconcileGhost(ctx, id) // a device that is not approved has no Ghost Shell workspace
	}
	// Reconnect so the session picks up the new approval state.
	if c := m.hub.get(id); c != nil {
		c.close()
	}
	m.recomputeHealth(ctx, id)
	return nil
}

// maxMaintenanceHours bounds a maintenance window given in hours (a year); larger values overflow a time.Duration.
const maxMaintenanceHours = 24 * 366

// validChocoVersion accepts an empty version (the newest) or a package version: letters, digits, dot, dash, plus,
// starting with a letter or digit (the agent's rule in agent/crates/common/src/validate.rs).
func validChocoVersion(s string) bool {
	if len(s) > 64 {
		return false
	}
	if s != "" {
		if c := s[0]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	for _, r := range s {
		if !(r == '.' || r == '-' || r == '+' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// setMaintenance starts (until non-nil) or ends maintenance mode.
func (m *module) setMaintenance(ctx context.Context, r *http.Request, id int64, until *time.Time, reason string) error {
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update devices set maintenance_until = $2, maintenance_reason = nullif($3,'') where id = $1`, id, until, reason); err != nil {
		return err
	}
	msg := "Maintenance mode ended"
	if until != nil {
		msg = "Maintenance mode until " + until.UTC().Format("2006-01-02 15:04 UTC")
		if reason != "" {
			msg += ": " + reason
		}
	}
	m.a.Audit(r, "maintenance", "device", id, dev.ClientID, dev.Name+": "+msg)
	m.a.LogActivity(ctx, app.Activity{DeviceID: id, UserID: auth.From(ctx).ID, Kind: "device.maintenance", Message: msg})
	return nil
}

// setIsolation changes the desired lockdown state and tells a connected agent.
func (m *module) setIsolation(ctx context.Context, r *http.Request, id int64, isolate bool, reason string) error {
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	if _, err := m.a.DB.Exec(ctx, `update devices set isolation_desired = $2, isolation_reason = case when $2 then nullif($3,'') else null end,
		isolation_changed_at = now(), isolation_changed_by = $4 where id = $1`, id, isolate, reason, u.ID); err != nil {
		return err
	}
	verb := "Lockdown release requested"
	if isolate {
		verb = "Lockdown requested"
	}
	m.a.Audit(r, map[bool]string{true: "isolate", false: "release"}[isolate], "device", id, dev.ClientID, dev.Name+": "+nonEmpty(reason, verb))
	m.a.LogActivity(ctx, app.Activity{DeviceID: id, UserID: u.ID, Kind: "lockdown.requested", Severity: "warning",
		Message: fmt.Sprintf("%s by %s%s", verb, u.Name, map[bool]string{true: ": " + reason, false: ""}[reason != ""])})
	m.hub.sendTo(id, map[string]any{"type": "state", "isolation_desired": isolate, "isolation_reason": reason})
	if !isolate {
		m.lockdownFound(ctx, id, "The lockdown was released")
	}
	if isolate {
		m.endGuestSessions(context.WithoutCancel(ctx), guestEndFilter{deviceID: id}, "The device was isolated, which ends guest sessions.")
	}
	m.noteClaims(ctx, id) // the alert about computers that wait says whether the device is in lockdown
	return nil
}

// deviceAction queues one of the built-in actions. It returns the job id.
func (m *module) deviceAction(ctx context.Context, deviceID, userID int64, action string, p map[string]any) (int64, error) {
	str := func(k string) string { s, _ := p[k].(string); return strings.TrimSpace(s) }
	num := func(k string, def int) int {
		if f, ok := p[k].(float64); ok {
			return int(f)
		}
		return def
	}
	spec := jobSpec{DeviceID: deviceID, CreatedBy: userID, Kind: action}
	switch action {
	case "reboot", "shutdown":
		spec.Name = map[string]string{"reboot": "Restart", "shutdown": "Shut down"}[action]
		spec.Payload = map[string]any{"delay_seconds": num("delay_seconds", 60), "message": str("message"), "force": true}
		spec.ExpiresIn = time.Hour
	case "inventory":
		spec.Name, spec.Payload = "Refresh inventory", map[string]any{"sections": []string{}}
	case "policy_refresh":
		c, err := m.refreshTarget(ctx, deviceID)
		if err != nil {
			return 0, err
		}
		return 0, m.refreshDevicePolicy(ctx, c)
	case "patch_scan":
		spec.Name, spec.Timeout = "Scan for updates", 3600
	case "patch_install":
		ep, _ := m.resolvePolicy(ctx, deviceID)
		var only []int64
		if ids, ok := p["ids"].([]any); ok {
			for _, v := range ids {
				if f, ok := v.(float64); ok {
					only = append(only, int64(f))
				}
			}
		}
		if only == nil {
			only = []int64{}
		}
		n, err := m.installApproved(ctx, deviceID, ep, "manual", userID, true, true, only)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, httpx.BadRequest("there are no approved updates to install on this device")
		}
		return 0, nil
	case "av_scan":
		t := str("scan_type")
		if t != "full" && t != "custom" {
			t = "quick"
		}
		spec.Name, spec.Timeout = "Antivirus "+t+" scan", 6*3600
		spec.Payload = map[string]any{"scan_type": t, "path": str("path")}
	case "av_update":
		spec.Name, spec.Timeout = "Update antivirus definitions", 1800
	case "av_threat_action":
		act := str("action")
		if act != "remove" && act != "quarantine" && act != "allow" {
			return 0, httpx.BadRequest("action must be remove, quarantine, or allow")
		}
		spec.Name = "Threat action: " + act
		spec.Payload = map[string]any{"threat_key": str("threat_key"), "action": act}
	case "av_enable":
		features, all, err := avEnableParams(p)
		if err != nil {
			return 0, err
		}
		spec.Name, spec.Timeout = avEnableName(features, all), 600
		spec.Payload = map[string]any{"features": features, "all": all}
	case "software_install", "software_uninstall":
		pkg := str("package")
		if !validPackageID(pkg) {
			return 0, httpx.BadRequest("package must be a Chocolatey package id (letters, digits, dot, dash, underscore)")
		}
		// The version reaches choco's command line on the device; allow only what a package version can hold.
		if v := str("version"); !validChocoVersion(v) {
			return 0, httpx.BadRequest("version must be a Chocolatey package version such as 1.2.3 or 1.2.3-beta")
		}
		spec.Name = map[string]string{"software_install": "Install ", "software_uninstall": "Uninstall "}[action] + pkg
		spec.Timeout = 3600
		spec.Payload = map[string]any{"package": pkg, "version": str("version")}
	case "software_upgrade":
		var pkgs []string
		if list, ok := p["packages"].([]any); ok {
			for _, v := range list {
				if s, ok := v.(string); ok && validPackageID(s) {
					pkgs = append(pkgs, s)
				}
			}
		}
		all, _ := p["all"].(bool)
		if len(pkgs) == 0 && !all {
			return 0, httpx.BadRequest("packages or all is required")
		}
		spec.Name, spec.Timeout = "Install third-party updates", 2*3600
		spec.Payload = map[string]any{"packages": pkgs, "all": all}
	case "process_kill":
		spec.Name, spec.Payload, spec.ExpiresIn = fmt.Sprintf("End process %d", num("pid", 0)), map[string]any{"pid": num("pid", 0)}, 5*time.Minute
	case "list_processes":
		spec.Name, spec.ExpiresIn, spec.Timeout = "List processes", 2*time.Minute, 60
	default:
		return 0, httpx.BadRequest("unknown action " + action)
	}
	return m.createJob(ctx, spec)
}

// POST /rmm/devices/{id}/{verb}: approve | reject | isolate | release | maintenance | actions | netbox-sync
func (m *module) deviceVerb(verb string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		var in map[string]any
		if r.ContentLength != 0 {
			if err := httpx.Decode(r, &in); err != nil {
				return err
			}
		}
		str := func(k string) string { s, _ := in[k].(string); return strings.TrimSpace(s) }
		out := map[string]any{"ok": true}
		switch verb {
		case "approve":
			err = m.setApproval(ctx, r, id, "approved")
		case "reject":
			err = m.setApproval(ctx, r, id, "rejected")
		case "isolate":
			err = m.setIsolation(ctx, r, id, true, str("reason"))
		case "release":
			err = m.setIsolation(ctx, r, id, false, "")
		case "maintenance":
			if r.Method == http.MethodDelete {
				err = m.setMaintenance(ctx, r, id, nil, "")
				break
			}
			var until time.Time
			if s := str("until"); s != "" {
				if until, err = time.Parse(time.RFC3339, s); err != nil {
					return httpx.BadRequest("until must be an RFC 3339 timestamp")
				}
			} else if h, ok := in["hours"].(float64); ok && h > 0 {
				if h > maxMaintenanceHours {
					return httpx.BadRequest(fmt.Sprintf("maintenance mode lasts at most %d hours", maxMaintenanceHours))
				}
				until = time.Now().Add(time.Duration(h * float64(time.Hour)))
			} else {
				return httpx.BadRequest("until or hours is required")
			}
			err = m.setMaintenance(ctx, r, id, &until, str("reason"))
		case "actions":
			params, _ := in["params"].(map[string]any)
			if params == nil {
				params = map[string]any{}
			}
			var dev *deviceBrief
			if dev, err = m.deviceBrief(ctx, id); err != nil {
				return err
			}
			var jobID int64
			if jobID, err = m.deviceAction(ctx, id, auth.From(ctx).ID, str("action"), params); err == nil {
				out["job_id"], out["online"] = jobID, m.hub.online(id)
				summary := str("action") + " on " + dev.Name
				if str("action") == "policy_refresh" {
					summary = "Refreshed the policy on " + dev.Name
				}
				if str("action") == "av_enable" {
					features, all, _ := avEnableParams(params)
					summary = avEnableName(features, all) + " on " + dev.Name
					if all {
						summary += " (every protection that is off)"
					} else if len(features) > 1 {
						summary += " (" + strings.Join(features, ", ") + ")"
					}
					// The job is queued either way; a policy that turns the protection off again is worth saying.
					if warnings, werr := m.avPolicyWarnings(ctx, id, features, all); werr == nil && len(warnings) > 0 {
						out["warnings"] = warnings
					}
				}
				m.a.Audit(r, "run", "device", id, dev.ClientID, summary)
			}
		case "netbox-sync":
			if err = m.syncNetBoxNow(ctx, id); err != nil {
				if errors.Is(err, netbox.ErrNotConfigured) || errors.Is(err, netbox.ErrNoTenant) {
					return httpx.Conflict(err.Error())
				}
			}
		}
		if err != nil {
			return err
		}
		httpx.OK(w, out)
		return nil
	}
}

// bulkPermission returns the permission a bulk action needs: the one the single-device route for the same action
// needs. The route table lets /rmm/devices/bulk through on any one of devices.manage, devices.run, and devices.isolate,
// so bulkDevices checks the one the action needs.
// Anything not listed creates a job (or is refused as unknown) and needs what /actions and /run need.
func bulkPermission(action string) (perm, refusal string) {
	switch action {
	case "approve", "reject", "maintenance", "end_maintenance", "move_folder", "update_agent":
		return "devices.manage", "this needs the Manage devices permission"
	case "isolate", "release":
		return "devices.isolate", "locking devices down and releasing them needs the Isolate devices permission"
	default:
		return "devices.run", "running scripts and device actions needs the Run on devices permission"
	}
}

// POST /rmm/devices/bulk {device_ids, action, params}
func (m *module) bulkDevices(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		DeviceIDs []int64        `json:"device_ids"`
		Action    string         `json:"action"`
		Params    map[string]any `json:"params"`
		Run       *runRequest    `json:"run"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 2000 {
		return httpx.BadRequest("device_ids must list between 1 and 2,000 devices")
	}
	if in.Params == nil {
		in.Params = map[string]any{}
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if perm, refusal := bulkPermission(in.Action); !u.Can(perm) {
		return httpx.Forbidden(refusal)
	}
	if allowed := access.Clients(r); allowed != nil {
		var outside int
		if err := m.a.DB.QueryRow(ctx, `select count(*) from devices where id = any($1) and not (client_id = any($2))`, in.DeviceIDs, allowed).Scan(&outside); err != nil {
			return err
		}
		if outside > 0 {
			return httpx.Forbidden("some of these devices belong to clients you do not have access to")
		}
	}
	str := func(k string) string { s, _ := in.Params[k].(string); return strings.TrimSpace(s) }
	done, failed, warned := 0, []map[string]any{}, []map[string]any{}
	var doneIDs []int64
	var refresh []*agentConn
	runName := ""
	for _, id := range in.DeviceIDs {
		var err error
		switch in.Action {
		case "run":
			if in.Run == nil {
				return httpx.BadRequest("run is required for the run action")
			}
			var spec jobSpec
			if spec, err = m.buildRun(ctx, in.Run, id, u.ID); err == nil {
				_, err = m.createJob(ctx, spec)
				runName = spec.Name
			}
		case "approve":
			err = m.setApproval(ctx, r, id, "approved")
		case "reject":
			err = m.setApproval(ctx, r, id, "rejected")
		case "isolate":
			err = m.setIsolation(ctx, r, id, true, str("reason"))
		case "release":
			err = m.setIsolation(ctx, r, id, false, "")
		case "maintenance":
			hours, _ := in.Params["hours"].(float64)
			if hours <= 0 {
				return httpx.BadRequest("params.hours is required")
			}
			if hours > maxMaintenanceHours {
				return httpx.BadRequest(fmt.Sprintf("maintenance mode lasts at most %d hours", maxMaintenanceHours))
			}
			until := time.Now().Add(time.Duration(hours * float64(time.Hour)))
			err = m.setMaintenance(ctx, r, id, &until, str("reason"))
		case "end_maintenance":
			err = m.setMaintenance(ctx, r, id, nil, "")
		case "update_agent":
			_, err = m.requestUpdate(ctx, r, id, str("version"))
		case "policy_refresh":
			var c *agentConn
			if c, err = m.refreshTarget(ctx, id); err == nil {
				refresh = append(refresh, c)
			}
		case "move_folder":
			f, _ := in.Params["folder_id"].(float64)
			if f <= 0 {
				return httpx.BadRequest("params.folder_id is required")
			}
			err = m.moveDevice(ctx, id, int64(f))
		default:
			_, err = m.deviceAction(ctx, id, u.ID, in.Action, in.Params)
		}
		if err != nil {
			var he *httpx.Error
			if errors.As(err, &he) && he.Status == http.StatusBadRequest && done == 0 && len(failed) == 0 && in.Action != "patch_install" {
				return err // the request itself is wrong; do not repeat the same error per device
			}
			failed = append(failed, map[string]any{"device_id": id, "error": err.Error()})
			continue
		}
		done++
		doneIDs = append(doneIDs, id)
		if in.Action == "av_enable" {
			features, all, _ := avEnableParams(in.Params)
			if warnings, werr := m.avPolicyWarnings(ctx, id, features, all); werr == nil && len(warnings) > 0 {
				warned = append(warned, map[string]any{"device_id": id, "warning": strings.Join(warnings, " ")})
			}
		}
	}
	if in.Action == "move_folder" {
		m.policies.clear()
		m.refreshPolicies()
	}
	if len(refresh) > 0 {
		m.refreshDevicePolicies(refresh)
	}
	what := in.Action
	switch in.Action {
	case "policy_refresh":
		what = "Refreshed the policy"
	case "av_enable":
		features, all, _ := avEnableParams(in.Params)
		what = avEnableName(features, all)
	case "run":
		what = "Ran " + nonEmpty(runName, "a script")
	}
	m.auditBulk(r, in.Action, what, doneIDs)
	out := map[string]any{"ok": true, "done": done, "failed": failed}
	if len(warned) > 0 {
		out["warnings"] = warned
	}
	httpx.OK(w, out)
	return nil
}

// auditBulk records a bulk device action with one entry per client, naming its devices, so each client's audit
// view shows what was done to its devices (review A2-32). meta lists the device ids.
func (m *module) auditBulk(r *http.Request, action, what string, ids []int64) {
	if len(ids) == 0 {
		m.a.Audit(r, "bulk", "device", "", 0, what+" on 0 device(s)")
		return
	}
	rows, err := m.a.DB.Query(r.Context(), `select client_id, array_agg(id order by id), array_agg(coalesce(display_name, hostname) order by id)
		from devices where id = any($1) group by client_id order by client_id`, ids)
	if err != nil {
		m.a.Audit(r, "bulk", "device", "", 0, fmt.Sprintf("%s on %d device(s)", what, len(ids)))
		return
	}
	type group struct {
		clientID int64
		ids      []int64
		names    []string
	}
	var groups []group
	for rows.Next() {
		var g group
		if rows.Scan(&g.clientID, &g.ids, &g.names) == nil {
			groups = append(groups, g)
		}
	}
	rows.Close()
	for _, g := range groups {
		names := g.names
		more := ""
		if len(names) > 20 {
			more = fmt.Sprintf(" and %d more", len(names)-20)
			names = names[:20]
		}
		summary := fmt.Sprintf("%s on %d device(s): %s%s", what, len(g.ids), strings.Join(names, ", "), more)
		m.a.AuditMeta(r, "bulk", "device", "", g.clientID, summary, map[string]any{"action": action, "device_ids": g.ids})
	}
}

// ---------------------------------------------------------------- device tabs

// GET /rmm/devices/{id}/software: one row per app (software_apps.go).
func (m *module) deviceSoftware(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	apps, err := m.deviceApps(r.Context(), id)
	if err != nil {
		return err
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	items := []swApp{}
	for _, a := range apps {
		if a.matches(q) {
			items = append(items, a)
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// GET /rmm/devices/{id}/metrics?hours=24
func (m *module) deviceMetrics(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	hours := httpx.QInt(r, "hours", 24, 1, 24*14)
	// Bucket so charts get at most ~300 points regardless of the range.
	bucket := max(60, hours*3600/300)
	items, err := m.a.QueryMaps(r.Context(), `select to_timestamp(floor(extract(epoch from ts) / $3) * $3) as ts,
			round(avg(cpu_percent)::numeric, 1)::float8 as cpu, round(avg(mem_percent)::numeric, 1)::float8 as mem,
			round(avg(disk_percent)::numeric, 1)::float8 as disk, avg(net_rx_bps)::bigint as rx, avg(net_tx_bps)::bigint as tx
		from device_metrics where device_id = $1 and ts > now() - make_interval(hours => $2) group by 1 order by 1`, id, hours, bucket)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// GET /rmm/devices/{id}/threats (also GET /rmm/threats for all devices)
func (m *module) listThreats(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	if id, err := httpx.ID(r, "id"); err == nil {
		add("t.device_id = ?", id)
	} else if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("t.device_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	switch v := r.URL.Query().Get("status"); v {
	case "":
	case "active":
		where = append(where, "t.status in ('active','failed')")
	default:
		add("t.status = any(string_to_array(?, ','))", v)
	}
	if v := strings.TrimSpace(r.URL.Query().Get("q")); v != "" {
		add("(t.name ilike '%' || ? || '%' or d.hostname ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from device_threats t join devices d on d.id = t.device_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select t.*, coalesce(d.display_name, d.hostname) as device_name, d.client_id, d.online as device_online,
			d.isolation_actual, (select c.name from clients c where c.id = d.client_id) as client_name
		from device_threats t join devices d on d.id = t.device_id where `+cond+`
		order by (t.status in ('active','failed')) desc, t.detected_at desc limit `+strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 500))+
		" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/antivirus: one row per device with its antivirus status (the Antivirus page). defender_managed says
// whether the device's policy manages Microsoft Defender; the page shows Defender's settings only then or while
// Defender is the device's active antivirus.
func (m *module) listAntivirus(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	cond, args, err := m.deviceWhere(r.Context(), q)
	if err != nil {
		return err
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from devices d where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select d.id, d.client_id, coalesce(d.display_name, d.hostname) as device_name, d.online, d.role, d.health,
			d.isolation_actual, d.isolation_desired, d.av ->> 'product' as product, d.av -> 'status' as status, d.av -> 'other_products' as other_products,
			jsonb_build_object('cloud_protection', d.av #> '{preferences,cloud_protection}', 'pua_protection', d.av #> '{preferences,pua_protection}',
				'network_protection', d.av #> '{preferences,network_protection}') as preferences, d.av -> 'policy_locks' as policy_locks,
			d.av ->> 'status_error' as status_error, `+avReportCols+`,
			(select c.name from clients c where c.id = d.client_id) as client_name,
			(select count(*) from device_threats t where t.device_id = d.id and t.status in ('active','failed')) as active_threats,
			(select count(*) from device_threats t where t.device_id = d.id) as total_threats,
			`+deviceFolderSQL+` as stack_folder_id, `+deviceClassSQL+` as stack_class, (d.policy_overrides #>> '{antivirus,manage}')::boolean as manage_override
		from devices d where `+cond+` order by active_threats desc, (`+antivirus.AnswerStateSQL+` = '`+avStateOverdue+`' and not d.online) or `+antivirus.AnswerStateSQL+` in ('`+avStateOther+`', '`+avStateOldAgent+`'),
			`+avRealtimeSQL+` nulls first, 3
		limit `+strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 1000))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	// A page of devices shares a handful of folders: resolve each folder and device class once.
	stacks := m.newStackCache()
	for _, it := range items {
		folderID, _ := it["stack_folder_id"].(int64)
		class, _ := it["stack_class"].(string)
		ep, err := stacks.get(r.Context(), folderID, class)
		if err != nil {
			return err
		}
		av, _ := ep.Raw["antivirus"].(map[string]any)
		on := av != nil && av["manage"] == true
		delete(it, "stack_folder_id")
		delete(it, "stack_class")
		if o, ok := it["manage_override"].(bool); ok {
			on = o
		}
		it["defender_managed"] = on
		delete(it, "manage_override")
		fitRow(it)
		if id, ok := it["id"].(int64); ok {
			m.setAvState(it, id)
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/software: installed software across devices, one row per title.
func (m *module) listSoftwareInventory(w http.ResponseWriter, r *http.Request) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	clientID, _ := httpx.QInt64(r, "client_id")
	base := `from device_software s join devices d on d.id = s.device_id
		where d.approval = 'approved' and ($1 = 0 or d.client_id = $1) and ($3::bigint[] is null or d.client_id = any($3))
			and ($2 = '' or s.name ilike '%' || $2 || '%' or s.publisher ilike '%' || $2 || '%')`
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(distinct lower(s.name)) "+base, clientID, q, access.Clients(r)).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select min(s.name) as name, max(s.publisher) as publisher, count(distinct s.device_id) as devices,
			count(distinct s.version) as versions, array_agg(distinct s.version) filter (where s.version <> '') as all_versions,
			max(s.package_id) as package_id,
			mode() within group (order by s.icon_hash) filter (where s.icon_hash is not null) as icon_hash `+base+`
		group by lower(s.name) order by `+softwareInventoryOrder(r.URL.Query().Get("sort"))+` limit `+strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 1000))+
		" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), clientID, q, access.Clients(r))
	if err != nil {
		return err
	}
	// The newest version installed anywhere, compared the way people read versions (10.0 after 9.9), which
	// max() over text does not do.
	for _, it := range items {
		var latest string
		if list, ok := it["all_versions"].([]any); ok {
			for _, v := range list {
				if s, ok := v.(string); ok && (latest == "" || cmpNatural(s, latest) > 0) {
					latest = s
				}
			}
		}
		delete(it, "all_versions")
		if latest == "" {
			it["latest_version"] = nil
		} else {
			it["latest_version"] = latest
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// cmpNatural compares two version strings piece by piece: runs of digits by their numeric value, everything else
// as text. "10.0.1" sorts after "9.12", and "1.10" after "1.9".
func cmpNatural(a, b string) int {
	for a != "" && b != "" {
		da, db := digitRun(a), digitRun(b)
		switch {
		case da > 0 && db > 0:
			x, y := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if len(x) != len(y) {
				return cmpInt(len(x), len(y))
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
			a, b = a[da:], b[db:]
		case da > 0 || db > 0:
			// A number sorts after text in the same place ("1.0" after "1.beta").
			return cmpInt(da, db)
		default:
			if a[0] != b[0] {
				return cmpInt(int(a[0]), int(b[0]))
			}
			a, b = a[1:], b[1:]
		}
	}
	return cmpInt(len(a), len(b))
}

func digitRun(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

func cmpInt(x, y int) int {
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// softwareInventoryOrder turns ?sort= into an ORDER BY over the select's columns (1 name, 2 publisher, 3 devices).
// Only these keys are accepted; anything else falls back to most installed first.
func softwareInventoryOrder(sort string) string {
	switch sort {
	case "name":
		return "lower(min(s.name)), 3 desc"
	case "-name":
		return "lower(min(s.name)) desc, 3 desc"
	case "publisher":
		return "lower(max(s.publisher)) nulls last, lower(min(s.name))"
	case "-publisher":
		return "lower(max(s.publisher)) desc nulls last, lower(min(s.name))"
	case "devices":
		return "3, lower(min(s.name))"
	default:
		return "3 desc, lower(min(s.name))"
	}
}

// GET /rmm/software/devices?name=: which devices have a given title.
func (m *module) softwareDevices(w http.ResponseWriter, r *http.Request) error {
	name := r.URL.Query().Get("name")
	if name == "" {
		return httpx.BadRequest("name is required")
	}
	clientID, _ := httpx.QInt64(r, "client_id")
	items, err := m.a.QueryMaps(r.Context(), `select d.id as device_id, coalesce(d.display_name, d.hostname) as device_name, d.client_id, d.online,
			(select c.name from clients c where c.id = d.client_id) as client_name, s.version, s.install_date, s.source, s.package_id
		from device_software s join devices d on d.id = s.device_id
		where lower(s.name) = lower($1) and ($2 = 0 or d.client_id = $2) and ($3::bigint[] is null or d.client_id = any($3)) order by 2 limit 2000`, name, clientID, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// ---------------------------------------------------------------- NetBox link

// syncNetBox finds or creates the NetBox record for a device. Errors are logged, not returned: the
// integration being unconfigured must never block agent traffic.
func (m *module) syncNetBox(deviceID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Unconfigured, or the client has no tenant: the normal state for many clients, not worth a log line.
	if err := m.syncNetBoxNow(ctx, deviceID); err != nil && !errors.Is(err, netbox.ErrNotConfigured) && !errors.Is(err, netbox.ErrNoTenant) {
		slog.Warn("NetBox device sync", "device", deviceID, "err", err)
	}
}

func (m *module) syncNetBoxNow(ctx context.Context, deviceID int64) error {
	f := netbox.DeviceFacts{}
	var host string
	var display, manufacturer, model, serial, osName, osVersion, objType *string
	var cores *int
	var ram, objID *int64
	var approval string
	err := m.a.DB.QueryRow(ctx, `select client_id, hostname, display_name, role, is_virtual, manufacturer, model, serial, os_name, os_version,
			cpu_cores, ram_bytes, local_ips, mac_addresses, netbox_object_type, netbox_object_id, approval,
			least(greatest((select sum(`+jsonNumber("v", "size")+`) from jsonb_array_elements(case when jsonb_typeof(inventory #> '{system,disks}') = 'array'
				then inventory #> '{system,disks}' else '[]' end) v), 0), 1e18)::bigint
		from devices where id = $1`, deviceID).Scan(&f.ClientID, &host, &display, &f.Role, &f.IsVirtual, &manufacturer, &model, &serial,
		&osName, &osVersion, &cores, &ram, &f.LocalIPs, &f.MACs, &objType, &objID, &approval, &f.DiskBytes)
	if err != nil {
		return err
	}
	if approval != "approved" {
		return nil
	}
	f.Hostname, f.Manufacturer, f.Model, f.Serial = host, deref(manufacturer), deref(model), deref(serial)
	f.OSName, f.OSVersion = deref(osName), deref(osVersion)
	if cores != nil {
		f.CPUCores = *cores
	}
	if ram != nil {
		f.RAMBytes = *ram
	}
	if objType != nil && objID != nil {
		f.ObjectType, f.ObjectID = *objType, *objID
	}
	t, id, err := netbox.EnsureDevice(ctx, m.a, f)
	if err != nil {
		return err
	}
	_, err = m.a.DB.Exec(ctx, `update devices set netbox_object_type = $2, netbox_object_id = $3, netbox_synced_at = now() where id = $1`, deviceID, t, id)
	return err
}

// isDeadlock reports whether err is PostgreSQL ending a deadlock by failing this transaction (deadlock_detected).
func isDeadlock(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "40P01"
}
