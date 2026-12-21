package rmm

// Configurations (docs/api/rmm.md "Configurations", docs/plans/configurations.md): Windows settings a technician
// defines once and policies apply. Each has a type (configurations_types.go), settings, sealed secrets that are never
// returned, numbered revisions, and a scope of clients. The agent side is configurations_agent.go and section 16 of
// docs/agent-protocol.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// cfgCountsSQL counts a configuration's device reports, limited to the technician's clients (deviceCond).
func cfgCountsSQL(deviceCond string) string {
	return `(select jsonb_build_object(
		'applied', count(*) filter (where dc.state = 'applied' and dc.revision >= c.revision),
		'waiting', count(*) filter (where dc.state in ('waiting_sign_in', 'waiting_secret', 'removing') or dc.state = 'applied' and dc.revision < c.revision),
		'failed', count(*) filter (where dc.state = 'failed'),
		'other', count(*) filter (where dc.state = 'not_applicable'))
		from device_configurations dc join devices d on d.id = dc.device_id where dc.configuration_id = c.id and ` + deviceCond + `)`
}

func cfgSelect(deviceCond string) string {
	return `select c.id, c.name, c.description, c.type, c.all_clients, c.device_class, c.settings::text as settings_text,
	c.secrets_enc is not null as secrets_stored, c.secret_version, c.revision, c.created_at, c.updated_at,
	(select u.name from users u where u.id = c.created_by) as created_by_name,
	(select u.name from users u where u.id = c.updated_by) as updated_by_name,
	coalesce((select jsonb_agg(jsonb_build_object('id', cl.id, 'name', cl.name) order by lower(cl.name)) from configuration_clients cc
		join clients cl on cl.id = cc.client_id where cc.configuration_id = c.id), '[]'::jsonb) as clients,
	` + cfgCountsSQL(deviceCond) + ` as devices
	from configurations c`
}

// shapeCfgRow turns a selected row into its API shape.
func shapeCfgRow(row map[string]any, uses map[int64][]cfgUse) {
	id, _ := row["id"].(int64)
	text, _ := row["settings_text"].(string)
	delete(row, "settings_text")
	row["settings"] = decodeSettings([]byte(text))
	typ, _ := row["type"].(string)
	stored := row["secrets_stored"] == true
	delete(row, "secrets_stored")
	fields := []string{}
	has := map[string]bool{}
	if t := cfgTypes[typ]; t != nil {
		row["scope"] = t.Scope
		fields = append(fields, t.Secrets...)
		// Every stage 1 type has at most one secret, so "a secret is stored" is "this one is stored".
		for _, f := range t.Secrets {
			has[f] = stored
		}
	}
	row["secret_fields"] = fields
	row["has_secrets"] = has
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

var cfgSorts = map[string]string{"name": "lower(c.name)", "type": "c.type", "updated_at": "c.updated_at"}

// GET /rmm/configurations
func (m *module) listConfigurations(w http.ResponseWriter, r *http.Request) error {
	ctx, q := r.Context(), r.URL.Query()
	args := []any{}
	conds := []string{cfgScopeSQL(r, &args)}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s)+"%")
		conds = append(conds, fmt.Sprintf("(c.name ilike $%d or c.description ilike $%d)", len(args), len(args)))
	}
	if t := q.Get("type"); t != "" {
		args = append(args, t)
		conds = append(conds, fmt.Sprintf("c.type = $%d", len(args)))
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
	failedExpr := `(select count(*) from device_configurations dc join devices d on d.id = dc.device_id where dc.configuration_id = c.id
		and dc.state = 'failed' and ` + deviceCond + `)`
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

type cfgInput struct {
	Name        *string            `json:"name"`
	Description *string            `json:"description"`
	Type        *string            `json:"type"`
	AllClients  *bool              `json:"all_clients"`
	ClientIDs   *[]int64           `json:"client_ids"`
	DeviceClass *string            `json:"device_class"`
	Settings    json.RawMessage    `json:"settings"`
	Secrets     map[string]*string `json:"secrets"`
	Note        *string            `json:"note"`
}

// cfgState is a configuration's settings while a change is checked.
type cfgState struct {
	Name, Description, Type, DeviceClass string
	AllClients                           bool
	ClientIDs                            []int64
	Settings                             map[string]any
	Secrets                              map[string]string
	Revision, SecretVersion              int
}

// apply copies what the input sets onto s, checks the result, and reports whether settings or secrets changed.
func (in *cfgInput) apply(s *cfgState) (settingsChanged, secretsChanged bool, err error) {
	if in.Name != nil {
		s.Name = strings.TrimSpace(*in.Name)
	}
	if s.Name == "" {
		return false, false, httpx.BadRequest("name is required")
	}
	if utf8Len(s.Name) > 200 || hasControl(s.Name) {
		return false, false, httpx.BadRequest("name: at most 200 characters, on one line")
	}
	if in.Description != nil {
		s.Description = strings.TrimSpace(*in.Description)
	}
	if utf8Len(s.Description) > 2000 {
		return false, false, httpx.BadRequest("description: at most 2,000 characters")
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
		return false, false, httpx.BadRequest("choose the clients this configuration is available to, or all clients")
	}
	if in.DeviceClass != nil {
		s.DeviceClass = *in.DeviceClass
	}
	if s.DeviceClass == "" {
		s.DeviceClass = "workstation"
	}
	if s.DeviceClass != "workstation" && s.DeviceClass != "server" && s.DeviceClass != "all" {
		return false, false, httpx.BadRequest("device_class must be workstation, server, or all")
	}
	t := cfgTypes[s.Type]
	if t == nil {
		return false, false, httpx.BadRequest("type must be one of " + strings.Join(cfgTypeNames(), ", "))
	}
	if len(in.Settings) > 0 {
		settings, err := normalizeSettings(t, in.Settings)
		if err != nil {
			return false, false, httpx.BadRequest(err.Error())
		}
		before, _ := json.Marshal(s.Settings)
		after, _ := json.Marshal(settings)
		settingsChanged = string(before) != string(after)
		s.Settings = settings
	} else if s.Settings == nil {
		return false, false, httpx.BadRequest("settings: required")
	}
	next := map[string]string{}
	for k, v := range s.Secrets {
		next[k] = v
	}
	for k, v := range in.Secrets {
		if !slices.Contains(t.Secrets, k) {
			return false, false, httpx.BadRequest(fmt.Sprintf("secrets.%s: a %s has no such secret", k, t.Label))
		}
		if v != nil && *v != "" {
			next[k] = *v
		}
	}
	if t.checkSecrets != nil {
		if err := t.checkSecrets(s.Settings, next); err != nil {
			return false, false, httpx.BadRequest(err.Error())
		}
	}
	// A Wi-Fi network that became open keeps no password.
	if s.Type == "wifi" && s.Settings["security"] == "open" {
		next = map[string]string{}
	}
	secretsChanged = !mapsEqual(s.Secrets, next)
	s.Secrets = next
	return settingsChanged, secretsChanged, nil
}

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

// loadCfgState reads a configuration with its secrets opened; with lock, the row stays locked for the transaction.
func (m *module) loadCfgState(ctx context.Context, q pgx.Tx, id int64, lock bool) (*cfgState, error) {
	sql := `select name, description, type, device_class, all_clients, settings::text, secrets_enc, revision, secret_version,
		coalesce((select array_agg(client_id order by client_id) from configuration_clients where configuration_id = c.id), '{}')
		from configurations c where id = $1`
	if lock {
		sql += " for update"
	}
	var s cfgState
	var settings string
	var enc []byte
	if err := q.QueryRow(ctx, sql, id).Scan(&s.Name, &s.Description, &s.Type, &s.DeviceClass, &s.AllClients, &settings, &enc,
		&s.Revision, &s.SecretVersion, &s.ClientIDs); err != nil {
		return nil, notFoundErr(err, "configuration")
	}
	s.Settings = decodeSettings([]byte(settings))
	secrets, err := m.openConfigSecrets(enc)
	if err != nil {
		return nil, fmt.Errorf("open the configuration's secrets: %w", err)
	}
	if secrets == nil {
		secrets = map[string]string{}
	}
	s.Secrets = secrets
	return &s, nil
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

// saveRevision records a revision's settings and keeps the newest cfgRevisionsKept.
func saveRevision(ctx context.Context, tx pgx.Tx, id int64, s *cfgState, secretChanged bool, note string, userID int64) error {
	b, _ := json.Marshal(s.Settings)
	if _, err := tx.Exec(ctx, `insert into configuration_revisions(configuration_id, revision, settings, secret_changed, note, changed_by)
		values($1, $2, $3::text::jsonb, $4, $5, nullif($6, 0))`, id, s.Revision, string(b), secretChanged, cutRunes(note, 500), userID); err != nil {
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

// POST /rmm/configurations
func (m *module) createConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in cfgInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Type == nil {
		return httpx.BadRequest("type must be one of " + strings.Join(cfgTypeNames(), ", "))
	}
	s := &cfgState{Type: *in.Type, Secrets: map[string]string{}}
	if _, _, err := in.apply(s); err != nil {
		return err
	}
	if err := m.checkClientsExist(ctx, s.ClientIDs); err != nil {
		return err
	}
	enc, err := m.sealConfigSecrets(s.Secrets)
	if err != nil {
		return err
	}
	if enc != nil {
		s.SecretVersion = 1
	}
	s.Revision = 1
	uid := userIDOf(r)
	var id int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		b, _ := json.Marshal(s.Settings)
		if err := tx.QueryRow(ctx, `insert into configurations(name, description, type, all_clients, device_class, settings, secrets_enc, secret_version,
				revision, created_by, updated_by)
			values($1, $2, $3, $4, $5, $6::text::jsonb, $7, $8, 1, nullif($9, 0), nullif($9, 0)) returning id`,
			s.Name, s.Description, s.Type, s.AllClients, s.DeviceClass, string(b), enc, s.SecretVersion, uid).Scan(&id); err != nil {
			return cfgWriteError(err, s.Name)
		}
		if err := setCfgClients(ctx, tx, id, s.ClientIDs); err != nil {
			return err
		}
		return saveRevision(ctx, tx, id, s, enc != nil, deref(in.Note), uid)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "configuration", id, cfgAuditClient(s), fmt.Sprintf("Created the %s configuration %s for %s",
		cfgTypes[s.Type].Label, s.Name, m.describeScope(ctx, s.AllClients, s.ClientIDs)))
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// describeCfgChanges says what a change did, for the audit log (secrets only as "changed").
func (m *module) describeCfgChanges(ctx context.Context, a, b *cfgState, settingsChanged, secretsChanged bool) string {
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
	if settingsChanged {
		var changed []string
		keys := map[string]bool{}
		for k := range a.Settings {
			keys[k] = true
		}
		for k := range b.Settings {
			keys[k] = true
		}
		for k := range keys {
			x, _ := json.Marshal(a.Settings[k])
			y, _ := json.Marshal(b.Settings[k])
			if string(x) != string(y) {
				changed = append(changed, k)
			}
		}
		sort.Strings(changed)
		parts = append(parts, "settings changed ("+strings.Join(changed, ", ")+")")
	}
	if secretsChanged {
		if len(b.Secrets) == 0 {
			parts = append(parts, "stored password removed")
		} else {
			parts = append(parts, "password changed")
		}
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
	uid := userIDOf(r)
	var before, after *cfgState
	var settingsChanged, secretsChanged bool
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		cur, err := m.loadCfgState(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if in.Type != nil && *in.Type != cur.Type {
			return httpx.BadRequest("type cannot change; create a new configuration instead")
		}
		before = cur
		next := *cur
		next.Secrets = map[string]string{}
		for k, v := range cur.Secrets {
			next.Secrets[k] = v
		}
		next.ClientIDs = slices.Clone(cur.ClientIDs)
		if settingsChanged, secretsChanged, err = in.apply(&next); err != nil {
			return err
		}
		var enc []byte
		if secretsChanged {
			if enc, err = m.sealConfigSecrets(next.Secrets); err != nil {
				return err
			}
			next.SecretVersion++
		}
		if settingsChanged || secretsChanged {
			next.Revision++
		}
		b, _ := json.Marshal(next.Settings)
		if _, err := tx.Exec(ctx, `update configurations set name = $2, description = $3, all_clients = $4, device_class = $5, settings = $6::text::jsonb,
				secrets_enc = case when $7 then $8 else secrets_enc end, secret_version = $9, revision = $10, updated_by = nullif($11, 0), updated_at = now()
			where id = $1`, id, next.Name, next.Description, next.AllClients, next.DeviceClass, string(b), secretsChanged, enc,
			next.SecretVersion, next.Revision, uid); err != nil {
			return cfgWriteError(err, next.Name)
		}
		if err := setCfgClients(ctx, tx, id, next.ClientIDs); err != nil {
			return err
		}
		if settingsChanged || secretsChanged {
			if err := saveRevision(ctx, tx, id, &next, secretsChanged, deref(in.Note), uid); err != nil {
				return err
			}
		}
		after = &next
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "configuration", id, cfgAuditClient(after), "Changed the configuration "+after.Name+": "+
		m.describeCfgChanges(ctx, before, after, settingsChanged, secretsChanged))
	m.policies.clear()
	m.refreshPolicies()
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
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
	rows, err := m.a.QueryMaps(r.Context(), `select v.revision, v.settings::text as settings_text, v.secret_changed, v.note, v.changed_at,
			(select u.name from users u where u.id = v.changed_by) as changed_by_name
		from configuration_revisions v where v.configuration_id = $1 order by v.revision desc`, id)
	if err != nil {
		return err
	}
	for _, row := range rows {
		text, _ := row["settings_text"].(string)
		delete(row, "settings_text")
		row["settings"] = decodeSettings([]byte(text))
	}
	httpx.OK(w, httpx.List{Items: rows, Total: int64(len(rows))})
	return nil
}

// POST /rmm/configurations/{id}/revisions/{revision}/restore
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
		var settings string
		if err := tx.QueryRow(ctx, `select settings::text from configuration_revisions where configuration_id = $1 and revision = $2`, id, rev).
			Scan(&settings); err != nil {
			return notFoundErr(err, "revision")
		}
		if rev == cur.Revision {
			return httpx.BadRequest("that revision is the current one")
		}
		in := cfgInput{Settings: json.RawMessage(settings)}
		next := *cur
		changed, secretsChanged, err := in.apply(&next)
		if err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return httpx.BadRequest(fmt.Sprintf("revision %d cannot be restored as it is: %s", rev, he.Message))
			}
			return err
		}
		if !changed && !secretsChanged {
			return httpx.BadRequest("that revision has the current settings")
		}
		var enc []byte
		if secretsChanged {
			if enc, err = m.sealConfigSecrets(next.Secrets); err != nil {
				return err
			}
			next.SecretVersion++
		}
		next.Revision++
		b, _ := json.Marshal(next.Settings)
		if _, err := tx.Exec(ctx, `update configurations set settings = $2::text::jsonb, revision = $3, secret_version = $4,
				secrets_enc = case when $5 then $6 else secrets_enc end, updated_by = nullif($7, 0), updated_at = now() where id = $1`,
			id, string(b), next.Revision, next.SecretVersion, secretsChanged, enc, uid); err != nil {
			return err
		}
		after = &next
		return saveRevision(ctx, tx, id, &next, secretsChanged, fmt.Sprintf("Restored revision %d", rev), uid)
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
