package rmm

// Configurations per device: the state the API shows per part (agent reports combined with what the server resolves:
// pending, overridden, unsupported) and per configuration (its worst part), a configuration's devices, a device's
// configurations, and Retry.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// dcReport is a device's last report for one part.
type dcReport struct {
	PartID           int64
	Type             string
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
	Rotation         map[string]any // admin_password parts (16.34); nil for others
	Mode             string         // apply | report, as reported
	Acked            bool           // it failed only for reasons a technician acknowledged (configurations_ack.go)
}

const dcReportCols = `dc.part_id, dc.type, dc.revision, dc.state, dc.detail, dc.warnings::text, dc.keys::text, dc.users::text, dc.applied_at,
	dc.checked_at, dc.drift_corrections, dc.last_drift_at, dc.rotation::text, dc.mode, dc.acknowledged`

func scanDCReport(scan func(dest ...any) error, extra ...any) (*dcReport, error) {
	var rep dcReport
	var warnings, keys, users string
	var rotation *string
	dest := append(extra, &rep.PartID, &rep.Type, &rep.Revision, &rep.State, &rep.Detail, &warnings, &keys, &users, &rep.AppliedAt,
		&rep.CheckedAt, &rep.DriftCorrections, &rep.LastDriftAt, &rotation, &rep.Mode, &rep.Acked)
	if err := scan(dest...); err != nil {
		return nil, err
	}
	for _, at := range []**time.Time{&rep.AppliedAt, &rep.CheckedAt, &rep.LastDriftAt} {
		if *at != nil && !plausibleTime(**at, deviceTimeAhead) {
			*at = nil // stored before validTimestamp checked the year: one JSON cannot hold would fail the whole page
		}
	}
	_ = json.Unmarshal([]byte(warnings), &rep.Warnings)
	_ = json.Unmarshal([]byte(keys), &rep.Keys)
	_ = json.Unmarshal([]byte(users), &rep.Users)
	if rotation != nil {
		_ = json.Unmarshal([]byte(*rotation), &rep.Rotation)
	}
	return &rep, nil
}

// cfgDeviceState combines what the server resolved for a part on a device (rp, nil when the device's policy no longer
// applies it; rc its configuration) with what its agent reported (rep, nil when it has not).
func cfgDeviceState(rc *resolvedConfig, rp *resolvedPart, rep *dcReport) (state, detail string) {
	switch {
	case rp == nil && rep == nil:
		return "", ""
	case rp == nil:
		// Nothing to undo for a part this server applied itself: the row goes with the next look at the device.
		if t := cfgTypes[rep.Type]; t != nil && t.serverSide {
			return "", ""
		}
		if rep.State == "removing" {
			return "removing", rep.Detail
		}
		return "removing", "Being removed from the device"
	case rp.Unsupported:
		return "unsupported", fmt.Sprintf("Needs agent %s or later", partMinAgent(rp.Type, rp.Settings))
	case rp.Problem != "":
		return "failed", rp.Problem
	case rp.Overridden:
		var names []string
		for _, o := range rp.OverriddenBy {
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

// cfgStateGroup is the group a state counts in: applied, waiting, differs, failed, or other.
func cfgStateGroup(state string) string {
	switch state {
	case "applied":
		return "applied"
	case "failed":
		return "failed"
	case "differs":
		return "differs"
	case "pending", "in_progress", "waiting_sign_in", "waiting_secret", "waiting_download", "waiting_network", "waiting_restart", "removing":
		return "waiting"
	}
	return "other"
}

// cfgStateRank orders part states from best to worst, so a configuration shows its worst part: failed, then differs, then
// waiting, then applied, then the other states (which the device counts leave to "other" as well).
func cfgStateRank(state string) int {
	switch cfgStateGroup(state) {
	case "failed":
		return 30
	case "differs":
		return 25
	case "waiting":
		return 20
	case "applied":
		return 10
	}
	switch state {
	case "acknowledged":
		return 4
	case "unsupported":
		return 3
	case "overridden":
		return 2
	case "not_applicable":
		return 1
	}
	return 0
}

func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// cfgPartsView builds the per-part rows of one configuration on one device: the parts the server resolved (rc, nil
// when none apply), in bundle order, then parts only the agent still reports (being removed). It returns them with the
// configuration's state (its worst part's), that part's detail, and the lowest revision the agent reported. A part that
// failed only for reasons a technician acknowledged (acks, by part) shows as acknowledged.
func cfgPartsView(rc *resolvedConfig, reports map[int64]*dcReport, acks map[int64]*cfgAck, labels map[int64]string) (parts []map[string]any, state, detail string, revision *int) {
	parts = []map[string]any{}
	worst := -1
	add := func(partID int64, typ, label string, rp *resolvedPart) {
		rep := reports[partID]
		st, det := cfgDeviceState(rc, rp, rep)
		if st == "" {
			return
		}
		row := map[string]any{"part_id": partID, "type": typ, "label": label, "state": st, "detail": det, "revision": nil,
			"warnings": []string{}, "keys": []map[string]any{}, "users": []map[string]any{}, "applied_at": nil, "checked_at": nil,
			"drift_corrections": 0, "last_drift_at": nil, "skipped_keys": []string{}, "overridden_by": []cfgOverride{}}
		if st == "failed" {
			from := rep
			if rp != nil && rp.Problem != "" {
				from = nil
			}
			if ack := acks[partID]; ack.covers(cfgFailReasons(det, from)) {
				st = "acknowledged"
				row["state"], row["acknowledged"] = st, map[string]any{"at": ack.At, "by_name": ack.By, "note": ack.Note}
			}
		}
		if rep != nil {
			row["revision"], row["warnings"], row["keys"], row["users"] = rep.Revision, emptyIfNil(rep.Warnings), emptyIfNil(rep.Keys), emptyIfNil(rep.Users)
			row["applied_at"], row["checked_at"], row["drift_corrections"], row["last_drift_at"] = rep.AppliedAt, rep.CheckedAt, rep.DriftCorrections, rep.LastDriftAt
			if rep.Rotation != nil {
				row["rotation"] = rep.Rotation
			}
			if revision == nil || rep.Revision < *revision {
				r := rep.Revision
				revision = &r
			}
		}
		if rp != nil {
			row["skipped_keys"], row["overridden_by"] = emptyIfNil(rp.Skip), emptyIfNil(rp.OverriddenBy)
		}
		if names := groupPolicyKeyLabels(rp, rep); names != nil {
			row["key_labels"] = names
		}
		if rank := cfgStateRank(st); rank > worst {
			worst, state, detail = rank, st, det
			if label != "" {
				detail = label + ": " + det
			}
		}
		parts = append(parts, row)
	}
	known := map[int64]bool{}
	if rc != nil {
		for i := range rc.Parts {
			rp := &rc.Parts[i]
			known[rp.ID] = true
			add(rp.ID, rp.Type, rp.Label, rp)
		}
	}
	var gone []int64
	for pid := range reports {
		if !known[pid] {
			gone = append(gone, pid)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i] < gone[j] })
	for _, pid := range gone {
		rep := reports[pid]
		label := labels[pid]
		if label == "" {
			label = partLabel(rep.Type, nil)
		}
		add(pid, rep.Type, label, nil)
	}
	// One part needs no label in front of its detail.
	if len(parts) == 1 {
		detail, _ = parts[0]["detail"].(string)
	}
	return parts, state, detail, revision
}

// cfgPartLabels reads the labels of a configuration's parts as they are stored now (for parts a device still reports
// that its policy no longer applies).
func (m *module) cfgPartLabels(r *http.Request, ids []int64) (map[int64]string, error) {
	rows, err := m.a.DB.Query(r.Context(), `select part_id, type, settings::text from configuration_everyone_parts where configuration_id = any($1)
		union all select id, type, settings::text from configuration_parts where configuration_id = any($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var typ, settings string
		if rows.Scan(&id, &typ, &settings) == nil {
			out[id] = partLabel(typ, decodeSettings([]byte(settings)))
		}
	}
	return out, rows.Err()
}

// cfgDevice is what the configurations of a device depend on.
type cfgDevice struct {
	id, clientID, folderID int64
	class, ver             string
	ownCfgs                bool // the device's own overrides list configurations
}

// errPolicyUnread: the policy of a device could not be put together, so nobody knows which configurations it should have.
var errPolicyUnread = errors.New("the device's policy cannot be read")

// cfgResolver resolves the configurations of many devices. Devices share a few folders, so the policy stack is resolved
// once per folder and class, and the configurations once per folder, class, client, pilots, and agent support; only a
// device whose own overrides list configurations is resolved on its own.
type cfgResolver struct {
	m        *module
	pilots   []cfgPilot
	members  map[int64]map[int64]bool
	stacks   *stackCache
	resolved map[string][]resolvedConfig
}

func (m *module) newCfgResolver(ctx context.Context) (*cfgResolver, error) {
	pilots, members, err := m.cfgPilotSets(ctx)
	if err != nil {
		return nil, err
	}
	return &cfgResolver{m: m, pilots: pilots, members: members, stacks: m.newStackCache(), resolved: map[string][]resolvedConfig{}}, nil
}

// resolve returns the configurations the device should have, strongest first. The list is shared: do not change it.
func (cr *cfgResolver) resolve(ctx context.Context, c cfgDevice) ([]resolvedConfig, error) {
	if c.ownCfgs {
		ep, err := cr.m.cachedPolicy(ctx, c.id)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errPolicyUnread, err)
		}
		return ep.Configs, nil
	}
	ep, err := cr.stacks.get(ctx, c.folderID, c.class)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPolicyUnread, err)
	}
	supported, typeOK := cr.m.configSupport(c.id, c.ver)
	key := fmt.Sprintf("%d|%s|%d|%t", c.folderID, c.class, c.clientID, supported)
	for _, t := range cfgTypeNames() {
		key += fmt.Sprintf("|%t", typeOK(t))
	}
	key += fmt.Sprintf("|%t", typeOK("report"))
	// Which running pilots the device is in decides what it gets as well.
	inPilot := func(p cfgPilot) bool { return cfgPilotBucketed(c.id, p) || cr.members[p.ID][c.id] }
	for _, p := range cr.pilots {
		key += fmt.Sprintf("|%t", inPilot(p))
	}
	list, ok := cr.resolved[key]
	if !ok {
		list, err = cr.m.resolveConfigs(ctx, ep, c.clientID, c.class, typeOK, supported,
			func(p cfgPilot) (bool, error) { return inPilot(p), nil })
		if err != nil {
			return nil, err
		}
		cr.resolved[key] = list
	}
	return list, nil
}

// configIn finds a configuration in a resolved list, or nil.
func configIn(list []resolvedConfig, id int64) *resolvedConfig {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

// GET /rmm/configurations/{id}/devices
//
// One row per device, with the configuration's state on it (its worst part) and its parts. The state of a device that
// has not reported comes from its resolved policy.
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
	switch want {
	case "", "applied", "waiting", "differs", "failed", "acknowledged", "other":
	default:
		return httpx.BadRequest("state must be applied, waiting, differs, failed, acknowledged, or other")
	}
	wantPilot := q.Get("pilot")
	if wantPilot != "" && wantPilot != "true" && wantPilot != "false" {
		return httpx.BadRequest("pilot must be true or false")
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
	// Candidates: every device that reported a part of it, and approved Windows devices of the clients and the device
	// class the configuration is for (whose policy may apply it).
	rows, err := m.a.DB.Query(ctx, `with cfg as (select id, all_clients, device_class from configurations where id = $1)
		select d.id, coalesce(d.display_name, d.hostname), d.client_id, c.name, coalesce(d.agent_version, ''),
			`+deviceFolderSQL+`, `+deviceClassSQL+`, coalesce(d.policy_overrides ? 'configurations', false)
		from devices d join clients c on c.id = d.client_id cross join cfg
		where `+cond+` and (exists(select 1 from device_configurations dc where dc.device_id = d.id and dc.configuration_id = $1)
			or d.approval = 'approved' and c.archived_at is null and d.os_family = 'windows'
			and (cfg.device_class = 'all' or (cfg.device_class = 'server') = coalesce(d.role = 'server', false))
			and (cfg.all_clients or exists(select 1 from configuration_clients cc where cc.configuration_id = $1 and cc.client_id = d.client_id)))
		order by lower(c.name), lower(coalesce(d.display_name, d.hostname)), d.id`, args...)
	if err != nil {
		return err
	}
	type cand struct {
		cfgDevice
		name, client string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		var folder *int64
		if err := rows.Scan(&c.id, &c.name, &c.clientID, &c.client, &c.ver, &folder, &c.class, &c.ownCfgs); err != nil {
			rows.Close()
			return err
		}
		c.folderID = deref64(folder)
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	reports := map[int64]map[int64]*dcReport{} // device -> part -> report
	rrows, err := m.a.DB.Query(ctx, `select dc.device_id, `+dcReportCols+` from device_configurations dc where dc.configuration_id = $1`, id)
	if err != nil {
		return err
	}
	for rrows.Next() {
		var did int64
		rep, err := scanDCReport(rrows.Scan, &did)
		if err != nil {
			rrows.Close()
			return err
		}
		if reports[did] == nil {
			reports[did] = map[int64]*dcReport{}
		}
		reports[did][rep.PartID] = rep
	}
	rrows.Close()
	acks, err := m.loadCfgAcks(ctx, "a.configuration_id = $1", id)
	if err != nil {
		return err
	}
	labels, err := m.cfgPartLabels(r, []int64{id})
	if err != nil {
		return err
	}
	resolver, err := m.newCfgResolver(ctx)
	if err != nil {
		return err
	}
	items := []map[string]any{}
	for _, c := range cands {
		// A device whose policy cannot be read shows what it reported.
		list, err := resolver.resolve(ctx, c.cfgDevice)
		if err != nil && !errors.Is(err, errPolicyUnread) {
			return err
		}
		rc := configIn(list, id)
		parts, state, detail, revision := cfgPartsView(rc, reports[c.id], acks[c.id], labels)
		if state == "" {
			continue
		}
		if want == "acknowledged" {
			if !slices.ContainsFunc(parts, func(p map[string]any) bool { return p["state"] == "acknowledged" }) {
				continue
			}
		} else if want != "" && cfgStateGroup(state) != want {
			continue
		}
		pilot := rc != nil && rc.Pilot
		if wantPilot != "" && pilot != (wantPilot == "true") {
			continue
		}
		row := map[string]any{"device_id": c.id, "device_name": c.name, "client_id": c.clientID, "client_name": c.client,
			"online": m.hub.online(c.id), "state": state, "detail": detail, "revision": revision, "parts": parts,
			"sources": []cfgSource{}, "agent_supported": c.ver != "" && cmpVersion(c.ver, configMinAgent) >= 0, "pilot": pilot, "mode": "apply"}
		if rc != nil {
			row["sources"], row["mode"] = emptyIfNil(rc.Sources), rc.Mode
			// A configuration this server applies itself does not wait for a newer agent.
			if !slices.ContainsFunc(rc.Parts, func(p resolvedPart) bool { return !p.ServerSide }) {
				row["agent_supported"] = true
			}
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
	reports := map[int64]map[int64]*dcReport{} // configuration -> part -> report
	type cfgInfo struct {
		name    string
		current int
	}
	reportedOnly := map[int64]cfgInfo{}
	var order []int64
	rows, err := m.a.DB.Query(ctx, `select dc.configuration_id, c.name, c.revision, `+dcReportCols+`
		from device_configurations dc join configurations c on c.id = dc.configuration_id where dc.device_id = $1
		order by lower(c.name), c.id`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid int64
		var info cfgInfo
		rep, err := scanDCReport(rows.Scan, &cid, &info.name, &info.current)
		if err != nil {
			rows.Close()
			return err
		}
		if reports[cid] == nil {
			reports[cid] = map[int64]*dcReport{}
			order = append(order, cid)
		}
		reports[cid][rep.PartID] = rep
		reportedOnly[cid] = info
	}
	rows.Close()
	acks, err := m.loadCfgAcks(ctx, "a.device_id = $1", id)
	if err != nil {
		return err
	}
	labels, err := m.cfgPartLabels(r, order)
	if err != nil {
		return err
	}
	items := []map[string]any{}
	add := func(cid int64, name string, current int, rc *resolvedConfig) {
		parts, state, detail, revision := cfgPartsView(rc, reports[cid], acks[id], labels)
		if state == "" {
			return
		}
		item := map[string]any{"configuration_id": cid, "name": name, "state": state, "detail": detail, "revision": revision,
			"current_revision": current, "sources": []cfgSource{}, "parts": parts, "pilot": false, "mode": "apply"}
		if rc != nil {
			item["sources"], item["pilot"], item["mode"] = emptyIfNil(rc.Sources), rc.Pilot, rc.Mode
		}
		items = append(items, item)
	}
	for i := range ep.Configs {
		rc := &ep.Configs[i]
		add(rc.ID, rc.Name, rc.Revision, rc)
	}
	for _, cid := range order {
		if ep.configFor(cid) == nil {
			add(cid, reportedOnly[cid].name, reportedOnly[cid].current, nil)
		}
	}
	httpx.OK(w, map[string]any{"supported": ep.ConfigsSupported, "items": items, "reported_at": reportedAt})
	return nil
}

// POST /rmm/configurations/{id}/retry {device_ids}
//
// Asks the devices to apply every part of the configuration again (configurations_retry names part ids).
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
	var partIDs []int64
	var viaAgent, viaServer bool
	if err := m.a.DB.QueryRow(ctx, `select name, coalesce((select array_agg(x order by x) from (select id as x from configuration_parts where configuration_id = c.id
			union select part_id from configuration_everyone_parts where configuration_id = c.id
			union select part_id from device_configurations where configuration_id = c.id) s), '{}'),
			exists(select 1 from configuration_parts where configuration_id = c.id and not (type = any($2))),
			exists(select 1 from configuration_parts where configuration_id = c.id and type = any($2))
		from configurations c where id = $1`, id, cfgServerTypes()).Scan(&name, &partIDs, &viaAgent, &viaServer); err != nil {
		return notFoundErr(err, "configuration")
	}
	args := []any{id}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	var sql string
	if len(in.DeviceIDs) == 0 {
		sql = `select distinct d.id, coalesce(d.display_name, d.hostname) from device_configurations dc join devices d on d.id = dc.device_id
			where dc.configuration_id = $1 and dc.state = 'failed' and not dc.acknowledged and ` + cond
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
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	skipped := []map[string]any{}
	for _, did := range in.DeviceIDs {
		if _, ok := found[did]; !ok {
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": "", "reason": "device not found"})
		}
	}
	sent := 0
	for _, did := range order {
		c := m.hub.get(did)
		// Parts this server applies: look at the device now, without the wait after a failure.
		if viaServer {
			if err := m.recheckBitlocker(ctx, did); err != nil {
				slog.Warn("retry bitlocker", "device", did, "err", err)
			}
			if !viaAgent && c != nil && c.approved {
				sent++
				continue
			}
		}
		switch {
		case c == nil:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "offline"})
		case !c.approved:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "not approved"})
		case !c.caps["configurations"]:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did],
				"reason": fmt.Sprintf("its agent is older than %s", configMinAgent)})
		case c.push(map[string]any{"type": "configurations_retry", "ids": partIDs}):
			sent++
		default:
			skipped = append(skipped, map[string]any{"device_id": did, "device_name": found[did], "reason": "the connection is busy; try again"})
		}
	}
	m.a.Audit(r, "retry", "configuration", id, 0, fmt.Sprintf("Asked %d devices to apply the configuration %s again", sent, name))
	httpx.OK(w, map[string]any{"sent": sent, "skipped": skipped})
	return nil
}
