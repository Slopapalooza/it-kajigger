package rmm

// Configurations (docs/api/rmm.md "Configurations", docs/plans/configurations.md): named bundles of Windows settings a
// technician defines once and policies apply. A bundle holds parts of different types (configurations_types.go), each
// with settings and sealed secrets that are never returned; the bundle has numbered revisions and a scope of clients. The agent side is configurations_agent.go and section 16 of
// docs/agent-protocol.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// cfgRevisionsKept is how many revisions of each configuration are kept.
const cfgRevisionsKept = 20

func (m *module) mountConfigurations(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listConfigurations))
	r.Post("/", h(m.createConfiguration))
	r.Get("/{id}", h(m.getConfiguration))
	r.Patch("/{id}", h(m.updateConfiguration))
	r.Delete("/{id}", h(m.deleteConfiguration))
	r.Get("/{id}/revisions", h(m.configurationRevisions))
	r.Post("/{id}/revisions/{revision}/restore", h(m.restoreConfigurationRevision))
	r.Get("/{id}/devices", h(m.configurationDevices))
	r.Post("/{id}/retry", h(m.retryConfiguration))
	r.Post("/{id}/acknowledge", h(m.acknowledgeConfiguration))
	r.Post("/{id}/unacknowledge", h(m.unacknowledgeConfiguration))
	r.Post("/{id}/copy", h(m.copyConfiguration))
	r.Post("/{id}/rollout/release", h(m.releaseConfiguration))
	r.Post("/{id}/rollout/undo", h(m.undoConfigurationPilot))
	r.Post("/{id}/policies", h(m.addConfigurationToPolicy))
	r.Delete("/{id}/policies/{policy_id}", h(m.removeConfigurationFromPolicy))
}

// ---------------------------------------------------------------- scope

// cfgScopeSQL limits configurations to those a technician limited to selected clients may see: available to every
// client, or to one of theirs.
func cfgScopeSQL(r *http.Request, args *[]any) string {
	u := auth.From(r.Context())
	if u == nil || u.AllClients {
		return "true"
	}
	clients := u.ClientIDs
	if clients == nil {
		clients = []int64{}
	}
	*args = append(*args, clients)
	return fmt.Sprintf("(c.all_clients or exists(select 1 from configuration_clients cc where cc.configuration_id = c.id and cc.client_id = any($%d::bigint[])))", len(*args))
}

// cfgVisible refuses a configuration the technician may not see (404, as if it did not exist).
func (m *module) cfgVisible(r *http.Request, id int64) error {
	args := []any{id}
	cond := cfgScopeSQL(r, &args)
	var ok bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists(select 1 from configurations c where c.id = $1 and `+cond+`)`, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.NotFound("configuration")
	}
	return nil
}

// ---------------------------------------------------------------- reading

// cfgWorstSQL ranks a device's reports for one configuration by its worst part: 4 failed, 3 differs (a report-only
// part), 2 waiting (including a part reported at an older revision than the device should have), 1 applied, 0 other (an
// acknowledged failure among them).
const cfgWorstSQL = `max(case when dc.state = 'failed' and dc.acknowledged then 0 when dc.state = 'failed' then 4
		when dc.state in ('waiting_sign_in', 'waiting_secret', 'waiting_download', 'waiting_network', 'waiting_restart', 'in_progress', 'removing')
			or dc.state in ('applied', 'differs') and dc.revision < case when c.rollout_stage = 'pilot' and not dc.pilot
				then coalesce(c.everyone_revision, c.revision) else c.revision end then 2
		when dc.state = 'differs' then 3
		when dc.state = 'applied' then 1 else 0 end)`

// cfgCountsSQL counts a configuration's devices by their worst part, limited to the technician's clients (deviceCond, which
// may hold further conditions on dc). acknowledged counts devices with an acknowledged failure, whichever group they are in.
func cfgCountsSQL(deviceCond string) string {
	return `(select jsonb_build_object('applied', count(*) filter (where w.g = 1), 'waiting', count(*) filter (where w.g = 2),
			'differs', count(*) filter (where w.g = 3), 'failed', count(*) filter (where w.g = 4), 'other', count(*) filter (where w.g = 0),
			'acknowledged', count(*) filter (where w.acknowledged))
		from (select ` + cfgWorstSQL + ` as g, bool_or(dc.acknowledged) as acknowledged from device_configurations dc join devices d on d.id = dc.device_id
			where dc.configuration_id = c.id and ` + deviceCond + ` group by dc.device_id) w)`
}

func cfgSelect(deviceCond string) string {
	return `select c.id, c.name, c.description, c.all_clients, c.device_class, c.mode, c.revision, c.created_at, c.updated_at,
	c.rollout_stage, c.pilot_percent, c.pilot_group_id, c.pilot_group_name, c.pilot_release_hours, c.pilot_started_at, c.pilot_hold,
	c.everyone_revision, c.everyone_mode, case when c.rollout_stage = 'pilot' then ` + cfgCountsSQL("dc.pilot and "+deviceCond) + ` end as pilot_devices,
	(select u.name from users u where u.id = c.created_by) as created_by_name,
	(select u.name from users u where u.id = c.updated_by) as updated_by_name,
	coalesce((select jsonb_agg(jsonb_build_object('id', cl.id, 'name', cl.name) order by lower(cl.name)) from configuration_clients cc
		join clients cl on cl.id = cc.client_id where cc.configuration_id = c.id), '[]'::jsonb) as clients,
	coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'type', p.type, 'settings', p.settings, 'secret_version', p.secret_version,
		'secrets_stored', p.secrets_enc is not null,
		'refused', case when p.refused_secret_version = p.secret_version then jsonb_build_object('secret_version', p.refused_secret_version,
			'at', p.refused_at, 'detail', p.refused_detail, 'device', (select jsonb_build_object('id', d.id, 'name', coalesce(d.display_name, d.hostname))
				from devices d where d.id = p.refused_device_id and ` + deviceCond + `)) end) order by p.position, p.id)
		from configuration_parts p where p.configuration_id = c.id), '[]'::jsonb)::text as parts_text,
	` + cfgCountsSQL(deviceCond) + ` as devices
	from configurations c`
}

// shapePart gives a stored part its API shape: settings, its label, which secrets are stored (never their values), what
// the server reads from the settings (details), and a domain's refusal of the join password (credentials_refused).
func shapePart(id int64, typ string, settings map[string]any, secretVersion int, stored bool, refused map[string]any) map[string]any {
	fields := []string{}
	has := map[string]bool{}
	scope := ""
	if t := cfgTypes[typ]; t != nil {
		scope = partScope(typ, settings)
		fields = append(fields, t.Secrets...)
		// Every type has at most one secret, so "a secret is stored" is "this one is stored".
		for _, f := range t.Secrets {
			has[f] = stored
		}
	}
	out := map[string]any{"id": id, "type": typ, "label": partLabel(typ, settings), "scope": scope, "settings": settings,
		"secret_fields": fields, "secrets_needed": emptyIfNil(partSecretsNeeded(typ, settings)), "has_secrets": has,
		"secret_version": secretVersion, "credentials_refused": nil}
	if typ == "certificates" {
		out["details"] = map[string]any{"certificates": certificateDetails(settings)}
	}
	if len(refused) > 0 {
		out["credentials_refused"] = refused
	}
	return out
}

// shapeCfgRow turns a selected row into its API shape.
func shapeCfgRow(row map[string]any, uses map[int64][]cfgUse) {
	id, _ := row["id"].(int64)
	text, _ := row["parts_text"].(string)
	delete(row, "parts_text")
	var stored []struct {
		ID            int64           `json:"id"`
		Type          string          `json:"type"`
		Settings      json.RawMessage `json:"settings"`
		SecretVersion int             `json:"secret_version"`
		SecretsStored bool            `json:"secrets_stored"`
		Refused       map[string]any  `json:"refused"`
	}
	_ = json.Unmarshal([]byte(text), &stored)
	parts := []map[string]any{}
	types := []string{}
	for _, p := range stored {
		parts = append(parts, shapePart(p.ID, p.Type, decodeSettings(p.Settings), p.SecretVersion, p.SecretsStored, p.Refused))
		if !slices.Contains(types, p.Type) {
			types = append(types, p.Type)
		}
	}
	row["parts"] = parts
	row["types"] = types
	shapeRollout(row)
	n := 0
	for _, u := range uses[id] {
		if !u.Disabled {
			n++
		}
	}
	row["used_by_count"] = n
}

// cfgUse is a policy that lists a configuration.
type cfgUse struct {
	PolicyID   int64  `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	Disabled   bool   `json:"disabled"`
}

// cfgUses finds, per configuration, the policies that list it (disabled when every item naming it there is).
func (m *module) cfgUses(ctx context.Context) (map[int64][]cfgUse, error) {
	rows, err := m.a.DB.Query(ctx, `select id, name, config -> 'configurations' from policies where jsonb_typeof(config -> 'configurations') = 'array'
		order by lower(name), id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]cfgUse{}
	for rows.Next() {
		var id int64
		var name string
		var raw []byte
		if rows.Scan(&id, &name, &raw) != nil {
			continue
		}
		var items []PolicyConfiguration
		if json.Unmarshal(raw, &items) != nil {
			continue
		}
		state := map[int64]bool{} // configuration -> some item naming it is enabled
		var order []int64
		for _, it := range items {
			if it.ConfigurationID <= 0 {
				continue
			}
			if _, seen := state[it.ConfigurationID]; !seen {
				order = append(order, it.ConfigurationID)
			}
			state[it.ConfigurationID] = state[it.ConfigurationID] || !it.Disabled
		}
		for _, cid := range order {
			out[cid] = append(out[cid], cfgUse{PolicyID: id, PolicyName: name, Disabled: !state[cid]})
		}
	}
	return out, rows.Err()
}

var cfgSorts = map[string]string{"name": "lower(c.name)", "updated_at": "c.updated_at",
	"type": "(select p.type from configuration_parts p where p.configuration_id = c.id order by p.position, p.id limit 1)"}

// GET /rmm/configurations
func (m *module) listConfigurations(w http.ResponseWriter, r *http.Request) error {
	ctx, q := r.Context(), r.URL.Query()
	args := []any{}
	conds := []string{cfgScopeSQL(r, &args)}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s)+"%")
		conds = append(conds, fmt.Sprintf("(c.name ilike $%d or c.description ilike $%d)", len(args), len(args)))
	}
	switch q.Get("mode") {
	case "":
	case "apply", "report":
		args = append(args, q.Get("mode"))
		conds = append(conds, fmt.Sprintf("c.mode = $%d", len(args)))
	default:
		return httpx.BadRequest("mode must be apply or report")
	}
	switch q.Get("stage") {
	case "":
	case "all", "pilot":
		args = append(args, q.Get("stage"))
		conds = append(conds, fmt.Sprintf("c.rollout_stage = $%d", len(args)))
	default:
		return httpx.BadRequest("stage must be all or pilot")
	}
	if t := q.Get("type"); t != "" {
		args = append(args, t)
		conds = append(conds, fmt.Sprintf("exists(select 1 from configuration_parts p where p.configuration_id = c.id and p.type = $%d)", len(args)))
	}
	if v := q.Get("client_id"); v != "" {
		cid, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpx.BadRequest("client_id must be a number")
		}
		args = append(args, cid)
		conds = append(conds, fmt.Sprintf("(c.all_clients or exists(select 1 from configuration_clients cc where cc.configuration_id = c.id and cc.client_id = $%d))", len(args)))
	}
	// The device counts are limited to the technician's clients; the count of rows needs that argument only when it
	// filters on failing devices.
	countArgs := len(args)
	deviceCond := access.FilterArgs(r, "d.client_id", &args, false)
	failedExpr := `(select count(distinct dc.device_id) from device_configurations dc join devices d on d.id = dc.device_id where dc.configuration_id = c.id
		and dc.state = 'failed' and not dc.acknowledged and ` + deviceCond + `)`
	switch q.Get("state") {
	case "":
	case "failed":
		conds = append(conds, failedExpr+" > 0")
		countArgs = len(args)
	default:
		return httpx.BadRequest("state must be failed")
	}
	order := "lower(c.name), c.id"
	if s := q.Get("sort"); s != "" {
		key := strings.TrimPrefix(s, "-")
		col, ok := cfgSorts[key]
		if key == "failed" {
			col, ok = failedExpr, true
		}
		if ok {
			order = col
			if strings.HasPrefix(s, "-") {
				order += " desc nulls last"
			}
			order += ", lower(c.name), c.id"
		}
	}
	where := strings.Join(conds, " and ")
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from configurations c where `+where, args[:countArgs]...).Scan(&total); err != nil {
		return err
	}
	limit, offset := httpx.QInt(r, "limit", 100, 1, 500), httpx.QInt(r, "offset", 0, 0, 1<<30)
	rows, err := m.a.QueryMaps(ctx, cfgSelect(deviceCond)+` where `+where+` order by `+order+fmt.Sprintf(" limit %d offset %d", limit, offset), args...)
	if err != nil {
		return err
	}
	uses, err := m.cfgUses(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		shapeCfgRow(row, uses)
	}
	httpx.OK(w, httpx.List{Items: rows, Total: total})
	return nil
}

// cfgRow reads one configuration's row, with its device counts limited to the technician's clients.
func (m *module) cfgRow(r *http.Request, id int64) (map[string]any, error) {
	args := []any{id}
	deviceCond := access.FilterArgs(r, "d.client_id", &args, false)
	row, err := m.a.QueryMap(r.Context(), cfgSelect(deviceCond)+` where c.id = $1`, args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("configuration")
	}
	if err != nil {
		return nil, err
	}
	uses, err := m.cfgUses(r.Context())
	if err != nil {
		return nil, err
	}
	shapeCfgRow(row, uses)
	return row, nil
}

// GET /rmm/configurations/{id}
func (m *module) getConfiguration(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	uses, err := m.cfgUses(r.Context())
	if err != nil {
		return err
	}
	used := uses[id]
	if used == nil {
		used = []cfgUse{}
	}
	row["used_by"] = used
	overrides, err := m.cfgOverrides(r, id)
	if err != nil {
		return err
	}
	row["overrides"] = overrides
	httpx.OK(w, row)
	return nil
}

// cfgOverrides lists the devices (of the technician's clients; all with r nil) whose overrides name a configuration.
func (m *module) cfgOverrides(r *http.Request, id int64) ([]map[string]any, error) {
	args := []any{fmt.Sprintf(`[{"configuration_id": %d}]`, id)}
	cond := "true"
	var ctx context.Context = context.Background()
	if r != nil {
		ctx = r.Context()
		cond = access.FilterArgs(r, "d.client_id", &args, false)
	}
	rows, err := m.a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.policy_overrides -> 'configurations' from devices d
		where d.policy_overrides -> 'configurations' @> $1::text::jsonb and `+cond+` order by lower(coalesce(d.display_name, d.hostname)), d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var did int64
		var name string
		var raw []byte
		if rows.Scan(&did, &name, &raw) != nil {
			continue
		}
		var items []PolicyConfiguration
		_ = json.Unmarshal(raw, &items)
		disabled := true
		for _, it := range items {
			if it.ConfigurationID == id && !it.Disabled {
				disabled = false
			}
		}
		out = append(out, map[string]any{"device_id": did, "device_name": name, "disabled": disabled})
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- create, change, delete

// cfgMaxParts is how many parts one configuration may hold.
const cfgMaxParts = 50

// cfgPartInput is a part as a request gives it: id for a part the configuration has, none for a new one.
type cfgPartInput struct {
	ID       *int64             `json:"id"`
	Type     string             `json:"type"`
	Settings json.RawMessage    `json:"settings"`
	Secrets  map[string]*string `json:"secrets"`
}

type cfgInput struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	AllClients  *bool           `json:"all_clients"`
	ClientIDs   *[]int64        `json:"client_ids"`
	DeviceClass *string         `json:"device_class"`
	Mode        *string         `json:"mode"` // apply | report (agent protocol 16.38)
	Parts       *[]cfgPartInput `json:"parts"`
	Note        *string         `json:"note"`
	// Who gets the change: absent, everyone (or the pilot devices while a pilot runs).
	Rollout *cfgRolloutInput `json:"rollout"`
}

// cfgPart is a part of a configuration while a change is checked. ID 0 is a part not stored yet.
type cfgPart struct {
	ID            int64
	Type          string
	Settings      map[string]any
	Secrets       map[string]string
	SecretVersion int
	SecretChanged bool // its secrets differ from what is stored (or it is new with secrets)
}

func (p *cfgPart) label() string { return partLabel(p.Type, p.Settings) }

// cfgState is a configuration while a change is checked.
type cfgState struct {
	Name, Description, DeviceClass string
	Mode                           string
	AllClients                     bool
	ClientIDs                      []int64
	Parts                          []cfgPart
	Revision                       int
}

// clone copies s deeply enough for apply to change the copy.
func (s *cfgState) clone() cfgState {
	next := *s
	next.ClientIDs = slices.Clone(s.ClientIDs)
	next.Parts = make([]cfgPart, len(s.Parts))
	for i, p := range s.Parts {
		p.Secrets = maps.Clone(p.Secrets)
		p.SecretChanged = false
		next.Parts[i] = p
	}
	return next
}

// apply copies what the input sets onto s, checks the result, and reports whether devices get something else: the mode,
// or the parts (settings, secrets, parts added, removed, or moved).
func (in *cfgInput) apply(s *cfgState) (changed bool, err error) {
	if in.Name != nil {
		s.Name = strings.TrimSpace(*in.Name)
	}
	if s.Name == "" {
		return false, httpx.BadRequest("name is required")
	}
	if utf8Len(s.Name) > 200 || hasControl(s.Name) {
		return false, httpx.BadRequest("name: at most 200 characters, on one line")
	}
	if in.Description != nil {
		s.Description = strings.TrimSpace(*in.Description)
	}
	if utf8Len(s.Description) > 2000 {
		return false, httpx.BadRequest("description: at most 2,000 characters")
	}
	if in.AllClients != nil {
		s.AllClients = *in.AllClients
	}
	if in.ClientIDs != nil {
		s.ClientIDs = slices.Compact(slices.Sorted(slices.Values(*in.ClientIDs)))
	}
	if s.AllClients {
		s.ClientIDs = nil
	} else if len(s.ClientIDs) == 0 {
		return false, httpx.BadRequest("choose the clients this configuration is available to, or all clients")
	}
	if in.DeviceClass != nil {
		s.DeviceClass = *in.DeviceClass
	}
	if s.DeviceClass == "" {
		s.DeviceClass = "workstation"
	}
	if s.DeviceClass != "workstation" && s.DeviceClass != "server" && s.DeviceClass != "all" {
		return false, httpx.BadRequest("device_class must be workstation, server, or all")
	}
	was := nonEmpty(s.Mode, "apply")
	if in.Mode != nil {
		s.Mode = *in.Mode
	}
	if s.Mode == "" {
		s.Mode = "apply"
	}
	if s.Mode != "apply" && s.Mode != "report" {
		return false, httpx.BadRequest("mode must be apply or report")
	}
	changed = s.Mode != was
	if in.Parts == nil {
		if len(s.Parts) == 0 {
			return false, httpx.BadRequest("parts: a configuration holds at least one part")
		}
		return changed, nil
	}
	parts, err := applyParts(s.Parts, *in.Parts)
	if err != nil {
		return false, err
	}
	changed = changed || len(parts) != len(s.Parts)
	for i := range parts {
		if parts[i].SecretChanged || i >= len(s.Parts) || !samePart(&s.Parts[i], &parts[i]) {
			changed = true
		}
	}
	s.Parts = parts
	return changed, nil
}

// samePart reports whether two parts are the same part with the same settings.
func samePart(a, b *cfgPart) bool {
	if a.ID != b.ID || a.Type != b.Type {
		return false
	}
	x, _ := json.Marshal(a.Settings)
	y, _ := json.Marshal(b.Settings)
	return string(x) == string(y)
}

// applyParts builds a configuration's new parts list from the current one and the list a request gives: a part with a
// known id keeps its stored secrets unless the request gives new ones; a part without an id is new; a part left out
// is removed.
func applyParts(cur []cfgPart, in []cfgPartInput) ([]cfgPart, error) {
	if len(in) == 0 || len(in) > cfgMaxParts {
		return nil, httpx.BadRequest(fmt.Sprintf("parts: a configuration holds 1 to %d parts", cfgMaxParts))
	}
	byID := map[int64]*cfgPart{}
	for i := range cur {
		byID[cur[i].ID] = &cur[i]
	}
	seen := map[int64]bool{}
	out := make([]cfgPart, 0, len(in))
	for i, pi := range in {
		at := fmt.Sprintf("parts[%d]", i)
		p := cfgPart{Type: pi.Type, Secrets: map[string]string{}}
		var old *cfgPart
		if pi.ID != nil {
			old = byID[*pi.ID]
			if old == nil {
				return nil, httpx.BadRequest(fmt.Sprintf("%s.id: this configuration has no part %d; leave id out for a new part", at, *pi.ID))
			}
			if seen[old.ID] {
				return nil, httpx.BadRequest(fmt.Sprintf("%s.id: part %d is listed twice", at, old.ID))
			}
			seen[old.ID] = true
			if p.Type == "" {
				p.Type = old.Type
			}
			if p.Type != old.Type {
				return nil, httpx.BadRequest(fmt.Sprintf("%s.type: a part's type cannot change; remove the part and add a new one", at))
			}
			p.ID, p.Settings, p.SecretVersion = old.ID, old.Settings, old.SecretVersion
			p.Secrets = maps.Clone(old.Secrets)
			if p.Secrets == nil {
				p.Secrets = map[string]string{}
			}
		}
		t := cfgTypes[p.Type]
		if t == nil {
			return nil, httpx.BadRequest(fmt.Sprintf("%s.type must be one of %s", at, strings.Join(cfgTypeNames(), ", ")))
		}
		if len(pi.Settings) > 0 {
			settings, err := normalizeSettings(t, pi.Settings)
			if err != nil {
				return nil, httpx.BadRequest(at + "." + err.Error())
			}
			p.Settings = settings
		} else if old == nil {
			return nil, httpx.BadRequest(at + ".settings: required")
		}
		next := maps.Clone(p.Secrets)
		for k, v := range pi.Secrets {
			if !slices.Contains(t.Secrets, k) {
				return nil, httpx.BadRequest(fmt.Sprintf("%s.secrets.%s: a %s has no such secret", at, k, t.Label))
			}
			if v != nil && *v != "" {
				next[k] = *v
			}
		}
		if t.checkSecrets != nil {
			if err := t.checkSecrets(p.Settings, next); err != nil {
				return nil, httpx.BadRequest(at + "." + err.Error())
			}
		}
		// A part whose settings use no secret keeps none (a Wi-Fi network that became open or enterprise, a VPN
		// connection that is no longer L2TP).
		if len(partSecretsNeeded(p.Type, p.Settings)) == 0 {
			next = map[string]string{}
		}
		// A domain join part whose password is entered (even the same one again) or whose domain or join account changes
		// gets a new secret_version: that ends a domain's refusal of it (16.33) and has devices try again.
		rejoin := false
		if p.Type == "domain_join" && old != nil {
			if v := pi.Secrets["password"]; v != nil && *v != "" {
				rejoin = true
			}
			if !strings.EqualFold(fmt.Sprint(old.Settings["domain"]), fmt.Sprint(p.Settings["domain"])) ||
				fmt.Sprint(old.Settings["username"]) != fmt.Sprint(p.Settings["username"]) {
				rejoin = true
			}
		}
		if rejoin || !mapsEqual(p.Secrets, next) {
			p.SecretChanged = true
			p.SecretVersion++
		}
		p.Secrets = next
		out = append(out, p)
	}
	// One part per type unless the type allows several, and no conflict key twice in one configuration.
	firstOf := map[string]int{}
	claimed := map[string]int{}
	for i := range out {
		p := &out[i]
		if j, ok := firstOf[p.Type]; ok && !cfgTypes[p.Type].Multiple {
			return nil, httpx.BadRequest(fmt.Sprintf("parts[%d] and parts[%d] are both %s; a configuration holds one", j, i, cfgTypes[p.Type].Label))
		} else if !ok {
			firstOf[p.Type] = i
		}
		// Keys that hold the part's id never meet another part's; new parts have no id yet, so their place stands in.
		for _, k := range partKeys(int64(-1-i), p.Type, p.Settings) {
			lk := strings.ToLower(k)
			if j, ok := claimed[lk]; ok {
				return nil, httpx.BadRequest(fmt.Sprintf("parts[%d] (%s) and parts[%d] (%s) both set %s", j, out[j].label(), i, p.label(), k))
			}
			claimed[lk] = i
		}
	}
	if err := checkEnterpriseRoots(out); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	size := 0
	for i := range out {
		b, _ := json.Marshal(out[i].Settings)
		size += len(b)
	}
	if size > cfgSettingsMax {
		return nil, httpx.BadRequest(fmt.Sprintf("parts: the settings take %.1f MiB together; a configuration may take at most 1 MiB "+
			"(shorten its scripts or values, or split it into several configurations)", float64(size)/(1<<20)))
	}
	return out, nil
}

// cfgSettingsMax is the most a configuration's settings may take, serialized (all parts together), so a few of them
// fit into one device's policy.
const cfgSettingsMax = 1 << 20

func utf8Len(s string) int { return len([]rune(s)) }

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// loadCfgState reads a configuration with its parts' secrets opened; with lock, the row stays locked for the transaction.
func (m *module) loadCfgState(ctx context.Context, q pgx.Tx, id int64, lock bool) (*cfgState, error) {
	sql := `select name, description, device_class, mode, all_clients, revision,
		coalesce((select array_agg(client_id order by client_id) from configuration_clients where configuration_id = c.id), '{}')
		from configurations c where id = $1`
	if lock {
		sql += " for update"
	}
	var s cfgState
	if err := q.QueryRow(ctx, sql, id).Scan(&s.Name, &s.Description, &s.DeviceClass, &s.Mode, &s.AllClients, &s.Revision, &s.ClientIDs); err != nil {
		return nil, notFoundErr(err, "configuration")
	}
	rows, err := q.Query(ctx, `select id, type, settings::text, secrets_enc, secret_version from configuration_parts
		where configuration_id = $1 order by position, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p cfgPart
		var settings string
		var enc []byte
		if err := rows.Scan(&p.ID, &p.Type, &settings, &enc, &p.SecretVersion); err != nil {
			return nil, err
		}
		p.Settings = decodeSettings([]byte(settings))
		secrets, err := m.openConfigSecrets(enc)
		if err != nil {
			return nil, fmt.Errorf("open the secrets of configuration part %d: %w", p.ID, err)
		}
		if secrets == nil {
			secrets = map[string]string{}
		}
		p.Secrets = secrets
		s.Parts = append(s.Parts, p)
	}
	return &s, rows.Err()
}

// saveParts stores a configuration's parts: removes the parts left out, updates the others in their new places, and
// inserts the new ones, giving them their ids (never one used before).
func (m *module) saveParts(ctx context.Context, tx pgx.Tx, id int64, parts []cfgPart) error {
	kept := []int64{}
	for _, p := range parts {
		if p.ID > 0 {
			kept = append(kept, p.ID)
		}
	}
	if _, err := tx.Exec(ctx, `delete from configuration_parts where configuration_id = $1 and not (id = any($2))`, id, kept); err != nil {
		return err
	}
	for i := range parts {
		p := &parts[i]
		var enc []byte
		if p.SecretChanged || p.ID == 0 {
			var err error
			if enc, err = m.sealConfigSecrets(p.Secrets); err != nil {
				return err
			}
		}
		b, _ := json.Marshal(p.Settings)
		if p.ID > 0 {
			// A new secret ends a domain's refusal of the old one (16.33).
			if _, err := tx.Exec(ctx, `update configuration_parts set position = $3, settings = $4::text::jsonb,
					secrets_enc = case when $5 then $6 else secrets_enc end, secret_version = $7,
					refused_secret_version = case when $5 then null else refused_secret_version end,
					refused_device_id = case when $5 then null else refused_device_id end,
					refused_at = case when $5 then null else refused_at end,
					refused_detail = case when $5 then '' else refused_detail end, updated_at = now()
				where id = $1 and configuration_id = $2`, p.ID, id, i, string(b), p.SecretChanged, enc, p.SecretVersion); err != nil {
				return err
			}
			continue
		}
		if err := tx.QueryRow(ctx, `insert into configuration_parts(configuration_id, position, type, settings, secrets_enc, secret_version)
			values($1, $2, $3, $4::text::jsonb, $5, $6) returning id`, id, i, p.Type, string(b), enc, p.SecretVersion).Scan(&p.ID); err != nil {
			return err
		}
	}
	return nil
}

// checkPartFiles checks the library files wallpaper parts name (16.11): each must exist, have a version, be an image
// of at most 50 MiB, and be available to every client the configuration is available to.
func (m *module) checkPartFiles(ctx context.Context, s *cfgState) error {
	for i := range s.Parts {
		p := &s.Parts[i]
		if p.Type != "wallpaper" {
			continue
		}
		for _, f := range wallpaperFiles(p.Settings) {
			at := fmt.Sprintf("parts[%d].settings.%s.file", i, f.Field)
			var name, fileName string
			var all bool
			var clients []int64
			var size *int64
			err := m.a.DB.QueryRow(ctx, `select f.name, f.file_name, f.all_clients,
					coalesce((select array_agg(client_id) from library_file_clients where file_id = f.id), '{}'),
					(select v.size from library_versions v where v.id = f.current_version_id)
				from library_files f where f.id = $1`, f.FileID).Scan(&name, &fileName, &all, &clients, &size)
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.BadRequest(fmt.Sprintf("%s: the file library has no file %d", at, f.FileID))
			}
			if err != nil {
				return err
			}
			if size == nil {
				return httpx.BadRequest(fmt.Sprintf("%s: %s has no version yet", at, name))
			}
			if problem := wallpaperFileProblem(fileName, *size); problem != "" {
				return httpx.BadRequest(at + ": " + problem)
			}
			if all {
				continue
			}
			if s.AllClients {
				return httpx.BadRequest(fmt.Sprintf("%s: %s is not available to all clients, and this configuration is", at, name))
			}
			for _, c := range s.ClientIDs {
				if !slices.Contains(clients, c) {
					return httpx.BadRequest(fmt.Sprintf("%s: %s is not available to every client of this configuration", at, name))
				}
			}
		}
	}
	return nil
}

func cfgWriteError(err error, name string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return httpx.Conflict(fmt.Sprintf("a configuration named %q already exists", name))
	}
	return err
}

func setCfgClients(ctx context.Context, tx pgx.Tx, id int64, clients []int64) error {
	if _, err := tx.Exec(ctx, `delete from configuration_clients where configuration_id = $1`, id); err != nil {
		return err
	}
	if len(clients) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `insert into configuration_clients(configuration_id, client_id) select $1, unnest($2::bigint[])`, id, clients)
	return err
}

// cfgRevisionPart is a part as a revision keeps it: settings only, never secrets.
type cfgRevisionPart struct {
	ID            int64           `json:"id"`
	Type          string          `json:"type"`
	Settings      json.RawMessage `json:"settings"`
	SecretChanged bool            `json:"secret_changed"`
}

// saveRevision records a revision's parts (after saveParts gave new parts their ids) and keeps the newest cfgRevisionsKept.
func saveRevision(ctx context.Context, tx pgx.Tx, id int64, s *cfgState, note string, userID int64) error {
	parts := make([]cfgRevisionPart, len(s.Parts))
	for i, p := range s.Parts {
		b, _ := json.Marshal(p.Settings)
		parts[i] = cfgRevisionPart{ID: p.ID, Type: p.Type, Settings: b, SecretChanged: p.SecretChanged}
	}
	b, _ := json.Marshal(parts)
	if _, err := tx.Exec(ctx, `insert into configuration_revisions(configuration_id, revision, parts, note, changed_by, mode)
		values($1, $2, $3::text::jsonb, $4, nullif($5, 0), $6)`, id, s.Revision, string(b), cutRunes(note, 500), userID, s.Mode); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `delete from configuration_revisions where configuration_id = $1 and revision <= $2`, id, s.Revision-cfgRevisionsKept)
	return err
}

func userIDOf(r *http.Request) int64 {
	if u := auth.From(r.Context()); u != nil {
		return u.ID
	}
	return 0
}

// cfgAuditClient is the client an audit record names: the only client of a configuration scoped to one.
func cfgAuditClient(s *cfgState) int64 {
	if !s.AllClients && len(s.ClientIDs) == 1 {
		return s.ClientIDs[0]
	}
	return 0
}

// partList names parts for people: "Wi-Fi network Office, Chrome and Edge".
func partList(parts []cfgPart) string {
	names := make([]string, len(parts))
	for i := range parts {
		p := &parts[i]
		if p.Type == "wifi" {
			names[i] = "Wi-Fi network " + p.label()
		} else {
			names[i] = p.label()
		}
	}
	return strings.Join(names, ", ")
}

// POST /rmm/configurations
func (m *module) createConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in cfgInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	s := &cfgState{}
	if _, err := in.apply(s); err != nil {
		return err
	}
	if err := m.checkClientsExist(ctx, s.ClientIDs); err != nil {
		return err
	}
	if err := m.checkPartFiles(ctx, s); err != nil {
		return err
	}
	plan, err := m.planRollout(ctx, in.Rollout)
	if err != nil {
		return err
	}
	s.Revision = 1
	uid := userIDOf(r)
	var id int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if id, err = m.insertConfiguration(ctx, tx, s, deref(in.Note), uid); err != nil {
			return err
		}
		if plan != nil && plan.in.Stage == "pilot" {
			return startPilot(ctx, tx, id, plan, false)
		}
		return nil
	})
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("Created the configuration %s (%s) for %s", s.Name, partList(s.Parts), m.describeScope(ctx, s.AllClients, s.ClientIDs))
	if s.Mode == "report" {
		summary += ", report only"
	}
	if plan != nil && plan.in.Stage == "pilot" {
		summary += ", as a pilot for " + plan.describe()
	}
	m.a.Audit(r, "create", "configuration", id, cfgAuditClient(s), summary)
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// describeCfgChanges says what a change did, for the audit log (secrets only as "changed").
func (m *module) describeCfgChanges(ctx context.Context, a, b *cfgState) string {
	var parts []string
	if a.Name != b.Name {
		parts = append(parts, fmt.Sprintf("renamed from %s", a.Name))
	}
	if a.Description != b.Description {
		parts = append(parts, "description changed")
	}
	if a.AllClients != b.AllClients || !slices.Equal(a.ClientIDs, b.ClientIDs) {
		parts = append(parts, fmt.Sprintf("clients: %s -> %s", m.describeScope(ctx, a.AllClients, a.ClientIDs), m.describeScope(ctx, b.AllClients, b.ClientIDs)))
	}
	if a.DeviceClass != b.DeviceClass {
		parts = append(parts, fmt.Sprintf("devices: %s -> %s", a.DeviceClass, b.DeviceClass))
	}
	if a.Mode != b.Mode {
		if b.Mode == "report" {
			parts = append(parts, "report only from now on")
		} else {
			parts = append(parts, "applied from now on, not only reported")
		}
	}
	before := map[int64]*cfgPart{}
	for i := range a.Parts {
		before[a.Parts[i].ID] = &a.Parts[i]
	}
	after := map[int64]bool{}
	var added, removed []cfgPart
	for i := range b.Parts {
		p := &b.Parts[i]
		after[p.ID] = true
		old := before[p.ID]
		if old == nil {
			added = append(added, *p)
			continue
		}
		var changed []string
		keys := map[string]bool{}
		for k := range old.Settings {
			keys[k] = true
		}
		for k := range p.Settings {
			keys[k] = true
		}
		for k := range keys {
			x, _ := json.Marshal(old.Settings[k])
			y, _ := json.Marshal(p.Settings[k])
			if string(x) != string(y) {
				changed = append(changed, k)
			}
		}
		sort.Strings(changed)
		if len(changed) > 0 {
			parts = append(parts, fmt.Sprintf("%s: settings changed (%s)", partList([]cfgPart{*old}), strings.Join(changed, ", ")))
		}
		if p.SecretChanged {
			if len(p.Secrets) == 0 {
				parts = append(parts, partList([]cfgPart{*p})+": stored password removed")
			} else {
				parts = append(parts, partList([]cfgPart{*p})+": password changed")
			}
		}
	}
	for _, p := range a.Parts {
		if !after[p.ID] {
			removed = append(removed, p)
		}
	}
	if len(added) > 0 {
		parts = append(parts, "added "+partList(added))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed "+partList(removed))
	}
	if len(parts) == 0 {
		return "no change"
	}
	return strings.Join(parts, "; ")
}

// PATCH /rmm/configurations/{id}
func (m *module) updateConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var in cfgInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ClientIDs != nil {
		if err := m.checkClientsExist(ctx, *in.ClientIDs); err != nil {
			return err
		}
	}
	plan, err := m.planRollout(ctx, in.Rollout)
	if err != nil {
		return err
	}
	uid := userIDOf(r)
	var before, after *cfgState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		cur, err := m.loadCfgState(ctx, tx, id, true)
		if err != nil {
			return err
		}
		before = cur
		next := cur.clone()
		changed, err := in.apply(&next)
		if err != nil {
			return err
		}
		// Library files are checked when what they are checked against changes, so a file whose scope narrowed later
		// does not block a rename.
		if changed || next.AllClients != cur.AllClients || !slices.Equal(next.ClientIDs, cur.ClientIDs) {
			if err := m.checkPartFiles(ctx, &next); err != nil {
				return err
			}
		}
		// Before anything is stored: a pilot that starts here keeps the stored parts for the other devices.
		if err := applyRollout(ctx, tx, id, plan, changed); err != nil {
			return err
		}
		if changed {
			next.Revision++
		}
		if _, err := tx.Exec(ctx, `update configurations set name = $2, description = $3, all_clients = $4, device_class = $5, revision = $6,
				updated_by = nullif($7, 0), updated_at = now(), mode = $8
			where id = $1`, id, next.Name, next.Description, next.AllClients, next.DeviceClass, next.Revision, uid, next.Mode); err != nil {
			return cfgWriteError(err, next.Name)
		}
		if err := setCfgClients(ctx, tx, id, next.ClientIDs); err != nil {
			return err
		}
		if changed {
			if err := m.saveParts(ctx, tx, id, next.Parts); err != nil {
				return err
			}
			if err := saveRevision(ctx, tx, id, &next, deref(in.Note), uid); err != nil {
				return err
			}
		}
		after = &next
		return nil
	})
	if err != nil {
		return err
	}
	summary := "Changed the configuration " + after.Name + ": " + m.describeCfgChanges(ctx, before, after)
	if plan != nil && plan.in.Stage == "pilot" {
		summary += "; pilot for " + plan.describe()
	} else if plan != nil {
		summary += "; for every device"
	}
	m.a.Audit(r, "update", "configuration", id, cfgAuditClient(after), summary)
	return m.afterCfgChange(w, r, id, http.StatusOK)
}

// DELETE /rmm/configurations/{id}
func (m *module) deleteConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var name string
	var all bool
	var clients []int64
	if err := m.a.DB.QueryRow(ctx, `select name, all_clients, coalesce((select array_agg(client_id) from configuration_clients where configuration_id = c.id), '{}')
		from configurations c where id = $1`, id).Scan(&name, &all, &clients); err != nil {
		return notFoundErr(err, "configuration")
	}
	uses, err := m.cfgUses(ctx)
	if err != nil {
		return err
	}
	// Every device's overrides count here, not only the technician's: deleting would break them all.
	overrides, err := m.cfgOverrides(nil, id)
	if err != nil {
		return err
	}
	if used := uses[id]; len(used) > 0 || len(overrides) > 0 {
		if used == nil {
			used = []cfgUse{}
		}
		visible, err := m.cfgOverrides(r, id)
		if err != nil {
			return err
		}
		return &httpx.Error{Status: http.StatusConflict, Code: "InUse",
			Message: fmt.Sprintf("%s is still listed by %d policies and %d device overrides; remove it from them first", name, len(used), len(overrides)),
			Fields:  map[string]any{"used_by": used, "overrides": visible}}
	}
	// Devices still undoing it would lose their progress with its reports: wait for parts being removed (from devices
	// that reported in the last 30 days) and for devices that reported within the hour but not its removal yet.
	var removing int
	if err := m.a.DB.QueryRow(ctx, `select count(distinct device_id) from device_configurations where configuration_id = $1
		and updated_at > now() - interval '30 days' and (state = 'removing' or updated_at > now() - interval '1 hour')`, id).Scan(&removing); err != nil {
		return err
	}
	if removing > 0 {
		return &httpx.Error{Status: http.StatusConflict, Code: "StillRemoving",
			Message: fmt.Sprintf("%s is still being removed from %d devices; delete it once they have reported it removed (usually within the hour)", name, removing),
			Fields:  map[string]any{"devices": removing}}
	}
	if _, err := m.a.DB.Exec(ctx, `delete from configurations where id = $1`, id); err != nil {
		return err
	}
	s := &cfgState{AllClients: all, ClientIDs: clients}
	m.a.Audit(r, "delete", "configuration", id, cfgAuditClient(s), "Deleted the configuration "+name)
	m.policies.clear()
	m.refreshPolicies()
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- revisions

// GET /rmm/configurations/{id}/revisions
func (m *module) configurationRevisions(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	rows, err := m.a.QueryMaps(r.Context(), `select v.revision, v.mode, v.parts::text as parts_text, v.note, v.changed_at,
			(select u.name from users u where u.id = v.changed_by) as changed_by_name
		from configuration_revisions v where v.configuration_id = $1 order by v.revision desc`, id)
	if err != nil {
		return err
	}
	for _, row := range rows {
		text, _ := row["parts_text"].(string)
		delete(row, "parts_text")
		var stored []cfgRevisionPart
		_ = json.Unmarshal([]byte(text), &stored)
		parts := []map[string]any{}
		secretChanged := false
		for _, p := range stored {
			settings := decodeSettings(p.Settings)
			parts = append(parts, map[string]any{"id": p.ID, "type": p.Type, "label": partLabel(p.Type, settings), "settings": settings,
				"secret_changed": p.SecretChanged})
			secretChanged = secretChanged || p.SecretChanged
		}
		row["parts"] = parts
		row["secret_changed"] = secretChanged
	}
	httpx.OK(w, httpx.List{Items: rows, Total: int64(len(rows))})
	return nil
}

// POST /rmm/configurations/{id}/revisions/{revision}/restore
//
// The revision's parts list comes back. A part that still exists keeps its stored secrets; a part removed since is
// added again with a new id, which a part that needs a secret cannot be (revisions keep no secrets).
func (m *module) restoreConfigurationRevision(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	rev, err := strconv.Atoi(chi.URLParam(r, "revision"))
	if err != nil || rev <= 0 {
		return httpx.BadRequest("revision must be a number")
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	uid := userIDOf(r)
	var after *cfgState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		cur, err := m.loadCfgState(ctx, tx, id, true)
		if err != nil {
			return err
		}
		var text string
		if err := tx.QueryRow(ctx, `select parts::text from configuration_revisions where configuration_id = $1 and revision = $2`, id, rev).
			Scan(&text); err != nil {
			return notFoundErr(err, "revision")
		}
		if rev == cur.Revision {
			return httpx.BadRequest("that revision is the current one")
		}
		var stored []cfgRevisionPart
		if err := json.Unmarshal([]byte(text), &stored); err != nil {
			return err
		}
		exists := map[int64]bool{}
		for _, p := range cur.Parts {
			exists[p.ID] = true
		}
		parts := make([]cfgPartInput, len(stored))
		for i, p := range stored {
			parts[i] = cfgPartInput{Type: p.Type, Settings: p.Settings}
			if exists[p.ID] {
				pid := p.ID
				parts[i].ID = &pid
				continue
			}
			// Removed since: it comes back as a new part, without the secret it had.
			if t := cfgTypes[p.Type]; t != nil && t.checkSecrets != nil {
				if settings, err := normalizeSettings(t, p.Settings); err == nil && t.checkSecrets(settings, map[string]string{}) != nil {
					return httpx.BadRequest(fmt.Sprintf("revision %d cannot be restored: its part %s was removed since, and revisions keep no %s; "+
						"add the part again with its %s instead", rev, partLabel(p.Type, settings), strings.Join(t.Secrets, " or "), strings.Join(t.Secrets, " and ")))
				}
			}
		}
		in := cfgInput{Parts: &parts}
		next := cur.clone()
		changed, err := in.apply(&next)
		if err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return httpx.BadRequest(fmt.Sprintf("revision %d cannot be restored as it is: %s", rev, he.Message))
			}
			return err
		}
		if !changed {
			return httpx.BadRequest("that revision has the current settings")
		}
		if err := m.checkPartFiles(ctx, &next); err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return httpx.BadRequest(fmt.Sprintf("revision %d cannot be restored as it is: %s", rev, he.Message))
			}
			return err
		}
		// While a pilot runs, the restored settings go to the pilot devices.
		if err := applyRollout(ctx, tx, id, nil, true); err != nil {
			return err
		}
		next.Revision++
		if _, err := tx.Exec(ctx, `update configurations set revision = $2, updated_by = nullif($3, 0), updated_at = now() where id = $1`,
			id, next.Revision, uid); err != nil {
			return err
		}
		if err := m.saveParts(ctx, tx, id, next.Parts); err != nil {
			return err
		}
		after = &next
		return saveRevision(ctx, tx, id, &next, fmt.Sprintf("Restored revision %d", rev), uid)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "restore", "configuration", id, cfgAuditClient(after), fmt.Sprintf("Restored revision %d of the configuration %s as revision %d",
		rev, after.Name, after.Revision))
	m.policies.clear()
	m.refreshPolicies()
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- policies

// cfgItemID is the item id the configuration page gives a configuration in a policy's list: the same in every policy,
// so a stronger policy that lists it with disabled: true cancels the weaker one's.
func cfgItemID(id int64) string { return "cfg-" + strconv.FormatInt(id, 10) }

// editPolicyConfigurations changes a policy's configurations list in a transaction.
func (m *module) editPolicyConfigurations(ctx context.Context, policyID int64, edit func(items []any) ([]any, error)) (string, error) {
	var name string
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `select name, config from policies where id = $1 for update`, policyID).Scan(&name, &raw); err != nil {
			return notFoundErr(err, "policy")
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg == nil {
			cfg = map[string]any{}
		}
		items, _ := cfg["configurations"].([]any)
		items, err := edit(items)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			delete(cfg, "configurations")
		} else {
			cfg["configurations"] = items
		}
		b, _ := json.Marshal(cfg)
		_, err = tx.Exec(ctx, `update policies set config = $2::text::jsonb, version = version + 1, updated_at = now() where id = $1`, policyID, string(b))
		return err
	})
	return name, err
}

func itemNames(it any, id int64) bool {
	mp, ok := it.(map[string]any)
	if !ok {
		return false
	}
	switch v := mp["configuration_id"].(type) {
	case float64:
		return int64(v) == id
	case json.Number:
		n, _ := v.Int64()
		return n == id
	}
	return false
}

// POST /rmm/configurations/{id}/policies {policy_id}
func (m *module) addConfigurationToPolicy(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var in struct {
		PolicyID int64 `json:"policy_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.PolicyID <= 0 {
		return httpx.BadRequest("policy_id is required")
	}
	var cfgName string
	if err := m.a.DB.QueryRow(ctx, `select name from configurations where id = $1`, id).Scan(&cfgName); err != nil {
		return notFoundErr(err, "configuration")
	}
	policyName, err := m.editPolicyConfigurations(ctx, in.PolicyID, func(items []any) ([]any, error) {
		switchedOn := false
		for _, it := range items {
			if !itemNames(it, id) {
				continue
			}
			mp := it.(map[string]any)
			if d, _ := mp["disabled"].(bool); !d {
				return nil, httpx.Conflict("the policy already applies this configuration")
			}
		}
		for _, it := range items {
			if itemNames(it, id) {
				delete(it.(map[string]any), "disabled")
				switchedOn = true
			}
		}
		if switchedOn {
			return items, nil
		}
		taken := map[string]bool{}
		for _, it := range items {
			if mp, ok := it.(map[string]any); ok {
				if s, _ := mp["id"].(string); s != "" {
					taken[s] = true
				}
			}
		}
		itemID := cfgItemID(id)
		for n := 2; taken[itemID]; n++ {
			itemID = fmt.Sprintf("%s-%d", cfgItemID(id), n)
		}
		return append(items, map[string]any{"id": itemID, "configuration_id": id}), nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "add_to_policy", "configuration", id, 0, fmt.Sprintf("Added the configuration %s to the policy %s", cfgName, policyName))
	m.a.Audit(r, "update", "policy", in.PolicyID, 0, fmt.Sprintf("%s: added the configuration %s", policyName, cfgName))
	return m.afterPolicyListChange(w, r, id)
}

// DELETE /rmm/configurations/{id}/policies/{policy_id}
func (m *module) removeConfigurationFromPolicy(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	policyID, err := httpx.ID(r, "policy_id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var cfgName string
	if err := m.a.DB.QueryRow(ctx, `select name from configurations where id = $1`, id).Scan(&cfgName); err != nil {
		return notFoundErr(err, "configuration")
	}
	policyName, err := m.editPolicyConfigurations(ctx, policyID, func(items []any) ([]any, error) {
		out := items[:0]
		for _, it := range items {
			if !itemNames(it, id) {
				out = append(out, it)
			}
		}
		return out, nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "remove_from_policy", "configuration", id, 0, fmt.Sprintf("Removed the configuration %s from the policy %s", cfgName, policyName))
	m.a.Audit(r, "update", "policy", policyID, 0, fmt.Sprintf("%s: removed the configuration %s", policyName, cfgName))
	return m.afterPolicyListChange(w, r, id)
}

func (m *module) afterPolicyListChange(w http.ResponseWriter, r *http.Request, id int64) error {
	m.policies.clear()
	m.refreshPolicies()
	uses, err := m.cfgUses(r.Context())
	if err != nil {
		return err
	}
	used := uses[id]
	if used == nil {
		used = []cfgUse{}
	}
	httpx.OK(w, map[string]any{"used_by": used})
	return nil
}

// validatePolicyConfigurations checks a policy's (or device overrides') configurations list: unique item ids, and each
// enabled item names a configuration that exists.
func (m *module) validatePolicyConfigurations(items []PolicyConfiguration) error {
	if len(items) > 200 {
		return httpx.BadRequest("Configurations: at most 200 entries")
	}
	seen := map[string]bool{}
	var ids []int64
	for _, it := range items {
		if it.ID == "" || seen[it.ID] {
			return httpx.BadRequest("each configuration in the Configurations section needs a unique id")
		}
		seen[it.ID] = true
		if it.ConfigurationID < 0 || it.ConfigurationID == 0 && !it.Disabled {
			return httpx.BadRequest("Configurations: choose a configuration")
		}
		if it.ConfigurationID > 0 && !it.Disabled && !slices.Contains(ids, it.ConfigurationID) {
			ids = append(ids, it.ConfigurationID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfgQueryTimeout)
	defer cancel()
	var found int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from configurations where id = any($1)`, ids).Scan(&found); err != nil {
		return err
	}
	if found != len(ids) {
		return httpx.BadRequest("Configurations names a configuration that does not exist")
	}
	return nil
}
