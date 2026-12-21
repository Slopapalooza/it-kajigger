package rmm

// Configurations per device: the state the API shows (agent reports combined with what the server resolves: pending,
// overridden, unsupported), a configuration's devices, a device's configurations, and Retry.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// dcReport is a device's last report for one configuration.
type dcReport struct {
	Revision         int
	State            string
	Detail           string
	Warnings         []string
	Keys             []map[string]any
	Users            []map[string]any
	AppliedAt        *time.Time
	CheckedAt        *time.Time
	DriftCorrections int
	LastDriftAt      *time.Time
}

const dcReportCols = `dc.revision, dc.state, dc.detail, dc.warnings::text, dc.keys::text, dc.users::text, dc.applied_at, dc.checked_at,
	dc.drift_corrections, dc.last_drift_at`

func scanDCReport(scan func(dest ...any) error, extra ...any) (*dcReport, error) {
	var rep dcReport
	var warnings, keys, users string
	dest := append(extra, &rep.Revision, &rep.State, &rep.Detail, &warnings, &keys, &users, &rep.AppliedAt, &rep.CheckedAt,
		&rep.DriftCorrections, &rep.LastDriftAt)
	if err := scan(dest...); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(warnings), &rep.Warnings)
	_ = json.Unmarshal([]byte(keys), &rep.Keys)
	_ = json.Unmarshal([]byte(users), &rep.Users)
	return &rep, nil
}

// cfgDeviceState combines what the server resolved for a device (rc, nil when its policy no longer applies the
// configuration) with what its agent reported (rep, nil when it has not).
func cfgDeviceState(rc *resolvedConfig, rep *dcReport) (state, detail string) {
	switch {
	case rc == nil && rep == nil:
		return "", ""
	case rc == nil:
		if rep.State == "removing" {
			return "removing", rep.Detail
		}
		return "removing", "Being removed from the device"
	case rc.Unsupported:
		return "unsupported", fmt.Sprintf("Needs agent %s or later", configMinAgent)
	case rc.Overridden:
		var names []string
		for _, o := range rc.OverriddenBy {
			if !containsString(names, o.Name) {
				names = append(names, o.Name)
			}
		}
		return "overridden", "Overridden by " + strings.Join(names, ", ")
	case rep == nil:
		return "pending", "Waiting for the device to report"
	case rep.Revision < rc.Revision:
		return "pending", fmt.Sprintf("Waiting for the device to apply revision %d", rc.Revision)
	}
	return rep.State, rep.Detail
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// cfgStateGroup is the group a state counts in: applied, waiting, failed, or other.
func cfgStateGroup(state string) string {
	switch state {
	case "applied":
		return "applied"
	case "failed":
		return "failed"
	case "pending", "waiting_sign_in", "waiting_secret", "removing":
		return "waiting"
	}
	return "other"
}

func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// GET /rmm/configurations/{id}/devices
//
// The state of a device that has not reported comes from its resolved policy. Devices share a few folders, so the
// policy stack is resolved once per folder and class, and the configurations once per folder, class, client, and
// agent support; only a device whose own overrides list configurations is resolved on its own.
func (m *module) configurationDevices(w http.ResponseWriter, r *http.Request) error {
	ctx, q := r.Context(), r.URL.Query()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	want := q.Get("state")
	if want != "" && want != "applied" && want != "waiting" && want != "failed" && want != "other" {
		return httpx.BadRequest("state must be applied, waiting, failed, or other")
	}
	args := []any{id}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	if v := q.Get("client_id"); v != "" {
		cid, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpx.BadRequest("client_id must be a number")
		}
		args = append(args, cid)
		cond += fmt.Sprintf(" and d.client_id = $%d", len(args))
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s)+"%")
		cond += fmt.Sprintf(" and coalesce(d.display_name, d.hostname) ilike $%d", len(args))
	}
	// Candidates: every device that reported it, and approved Windows devices of the clients and the device class the
	// configuration is for (whose policy may apply it).
	rows, err := m.a.DB.Query(ctx, `with cfg as (select id, all_clients, device_class from configurations where id = $1)
		select d.id, coalesce(d.display_name, d.hostname), d.client_id, c.name, coalesce(d.agent_version, ''),
			`+deviceFolderSQL+`, `+deviceClassSQL+`, coalesce(d.policy_overrides ? 'configurations', false),
			dc.configuration_id is not null, `+dcReportCols+`
		from devices d join clients c on c.id = d.client_id cross join cfg
		left join device_configurations dc on dc.device_id = d.id and dc.configuration_id = $1
		where `+cond+` and (dc.configuration_id is not null or d.approval = 'approved' and c.archived_at is null and d.os_family = 'windows'
			and (cfg.device_class = 'all' or (cfg.device_class = 'server') = coalesce(d.role = 'server', false))
			and (cfg.all_clients or exists(select 1 from configuration_clients cc where cc.configuration_id = $1 and cc.client_id = d.client_id)))
		order by lower(c.name), lower(coalesce(d.display_name, d.hostname)), d.id`, args...)
	if err != nil {
		return err
	}
	type cand struct {
		id, clientID, folderID int64
		name, client, ver      string
		class                  string
		ownCfgs                bool
		rep                    *dcReport
	}
	var cands []cand
	for rows.Next() {
		var c cand
		var folder *int64
		var reported bool
		var rev, corrections *int
		var state, detail, warnings, keys, users *string
		var applied, checked, drift *time.Time
		if err := rows.Scan(&c.id, &c.name, &c.clientID, &c.client, &c.ver, &folder, &c.class, &c.ownCfgs, &reported, &rev, &state, &detail,
			&warnings, &keys, &users, &applied, &checked, &corrections, &drift); err != nil {
			rows.Close()
			return err
		}
		c.folderID = deref64(folder)
		if reported {
			rep := &dcReport{Revision: *rev, State: *state, Detail: *detail, AppliedAt: applied, CheckedAt: checked,
				DriftCorrections: *corrections, LastDriftAt: drift}
			_ = json.Unmarshal([]byte(*warnings), &rep.Warnings)
			_ = json.Unmarshal([]byte(*keys), &rep.Keys)
			_ = json.Unmarshal([]byte(*users), &rep.Users)
			c.rep = rep
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	stacks := m.newStackCache()
	resolved := map[string][]resolvedConfig{}
	resolve := func(c cand) *resolvedConfig {
		if c.ownCfgs {
			if ep, err := m.cachedPolicy(ctx, c.id); err == nil {
				return ep.configFor(id)
			}
			return nil
		}
		ep, err := stacks.get(ctx, c.folderID, c.class)
		if err != nil {
			return nil
		}
		supported, typeOK := m.configSupport(c.id, c.ver)
		key := fmt.Sprintf("%d|%s|%d|%t", c.folderID, c.class, c.clientID, supported)
		for _, t := range cfgTypeNames() {
			key += fmt.Sprintf("|%t", typeOK(t))
		}
		list, ok := resolved[key]
		if !ok {
			list = m.resolveConfigs(ctx, ep, c.clientID, c.class, typeOK, supported)
			resolved[key] = list
		}
		for i := range list {
			if list[i].ID == id {
				return &list[i]
			}
		}
		return nil
	}
	items := []map[string]any{}
	for _, c := range cands {
		rc := resolve(c)
		state, detail := cfgDeviceState(rc, c.rep)
		if state == "" || want != "" && cfgStateGroup(state) != want {
			continue
		}
		row := map[string]any{"device_id": c.id, "device_name": c.name, "client_id": c.clientID, "client_name": c.client,
			"online": m.hub.online(c.id), "state": state, "detail": detail, "revision": nil, "warnings": []string{},
			"keys": []map[string]any{}, "users": []map[string]any{}, "applied_at": nil, "checked_at": nil, "drift_corrections": 0,
			"last_drift_at": nil, "sources": []cfgSource{},
			"agent_supported": c.ver != "" && cmpVersion(c.ver, configMinAgent) >= 0}
		if c.rep != nil {
			row["revision"], row["warnings"], row["keys"], row["users"] = c.rep.Revision, emptyIfNil(c.rep.Warnings), emptyIfNil(c.rep.Keys), emptyIfNil(c.rep.Users)
			row["applied_at"], row["checked_at"], row["drift_corrections"], row["last_drift_at"] = c.rep.AppliedAt, c.rep.CheckedAt, c.rep.DriftCorrections, c.rep.LastDriftAt
		}
		if rc != nil {
			row["sources"] = emptyIfNil(rc.Sources)
		}
		items = append(items, row)
	}
	total := len(items)
	offset, limit := httpx.QInt(r, "offset", 0, 0, 1<<30), httpx.QInt(r, "limit", 200, 1, 1000)
	offset = min(offset, len(items))
	items = items[offset:min(len(items), offset+limit)]
	httpx.OK(w, httpx.List{Items: items, Total: int64(total)})
	return nil
}

// GET /rmm/devices/{id}/configurations
func (m *module) deviceConfigurations(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var clientID int64
	var reportedAt *time.Time
	if err := m.a.DB.QueryRow(ctx, `select client_id, configurations_reported_at from devices where id = $1`, id).Scan(&clientID, &reportedAt); err != nil {
		return notFoundErr(err, "device")
	}
	if err := access.Allowed(r, &clientID, false); err != nil {
		return err
	}
	ep, err := m.resolvePolicy(ctx, id)
	if err != nil {
		return err
	}
	reports := map[int64]*dcReport{}
	names := map[int64][3]string{} // name, type, current revision (as text) of configurations only reported
	rows, err := m.a.DB.Query(ctx, `select dc.configuration_id, c.name, c.type, c.revision, `+dcReportCols+`
		from device_configurations dc join configurations c on c.id = dc.configuration_id where dc.device_id = $1`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid int64
		var name, typ string
		var cur int
		rep, err := scanDCReport(rows.Scan, &cid, &name, &typ, &cur)
		if err != nil {
			rows.Close()
			return err
		}
		reports[cid] = rep
		names[cid] = [3]string{name, typ, strconv.Itoa(cur)}
	}
	rows.Close()
	items := []map[string]any{}
	add := func(cid int64, name, typ string, current int, rc *resolvedConfig) {
		rep := reports[cid]
		state, detail := cfgDeviceState(rc, rep)
		scope := ""
		if t := cfgTypes[typ]; t != nil {
			scope = t.Scope
		}
		item := map[string]any{"configuration_id": cid, "name": name, "type": typ, "scope": scope, "state": state, "detail": detail,
			"revision": nil, "current_revision": current, "warnings": []string{}, "keys": []map[string]any{}, "users": []map[string]any{},
			"applied_at": nil, "checked_at": nil, "drift_corrections": 0, "last_drift_at": nil, "sources": []cfgSource{},
			"skipped_keys": []string{}, "overridden_by": []cfgOverride{}}
		if rep != nil {
			item["revision"], item["warnings"], item["keys"], item["users"] = rep.Revision, emptyIfNil(rep.Warnings), emptyIfNil(rep.Keys), emptyIfNil(rep.Users)
			item["applied_at"], item["checked_at"], item["drift_corrections"], item["last_drift_at"] = rep.AppliedAt, rep.CheckedAt, rep.DriftCorrections, rep.LastDriftAt
		}
		if rc != nil {
			item["sources"], item["skipped_keys"], item["overridden_by"] = emptyIfNil(rc.Sources), emptyIfNil(rc.Skip), emptyIfNil(rc.OverriddenBy)
		}
		items = append(items, item)
	}
	for i := range ep.Configs {
		rc := &ep.Configs[i]
		add(rc.ID, rc.Name, rc.Type, rc.Revision, rc)
	}
	for cid, n := range names {
		if ep.configFor(cid) == nil {
			cur, _ := strconv.Atoi(n[2])
			add(cid, n[0], n[1], cur, nil)
		}
	}
	httpx.OK(w, map[string]any{"supported": ep.ConfigsSupported, "items": items, "reported_at": reportedAt})
	return nil
}

// POST /rmm/configurations/{id}/retry {device_ids}
func (m *module) retryConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var in struct {
		DeviceIDs []int64 `json:"device_ids"`
	}
	if err := decodeOptional(r, &in); err != nil {
		return err
	}
	if len(in.DeviceIDs) > 500 {
		return httpx.BadRequest("at most 500 devices at a time")
	}
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from configurations where id = $1`, id).Scan(&name); err != nil {
		return notFoundErr(err, "configuration")
	}
	args := []any{id}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	var sql string
	if len(in.DeviceIDs) == 0 {
		sql = `select d.id, coalesce(d.display_name, d.hostname) from device_configurations dc join devices d on d.id = dc.device_id
			where dc.configuration_id = $1 and dc.state = 'failed' and ` + cond
	} else {
		args = append(args, in.DeviceIDs)
		sql = fmt.Sprintf(`select d.id, coalesce(d.display_name, d.hostname) from devices d where d.id = any($%d) and $1::bigint > 0 and %s`, len(args), cond)
	}
	rows, err := m.a.DB.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	found := map[int64]string{}
	var order []int64
	for rows.Next() {
		var did int64
		var dn string
		if rows.Scan(&did, &dn) == nil {
			found[did] = dn
			order = append(order, did)
		}
	}
	rows.Close()
	skipped := []map[string]any{}
	for _, did := range in.DeviceIDs {
		if _, ok := found[did]; !ok {
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": "", "reason": "device not found"})
		}
	}
	sent := 0
	for _, did := range order {
		c := m.hub.get(did)
		switch {
		case c == nil:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "offline"})
		case !c.approved:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "not approved"})
		case !c.caps["configurations"]:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did],
				"reason": fmt.Sprintf("its agent is older than %s", configMinAgent)})
		case c.push(map[string]any{"type": "configurations_retry", "ids": []int64{id}}):
			sent++
		default:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "the connection is busy; try again"})
		}
	}
	m.a.Audit(r, "retry", "configuration", id, 0, fmt.Sprintf("Asked %d devices to apply the configuration %s again", sent, name))
	httpx.OK(w, map[string]any{"sent": sent, "skipped": skipped})
	return nil
}
