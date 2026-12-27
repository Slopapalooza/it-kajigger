package rmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	"kajigger/internal/httpx"
)

// ---------------------------------------------------------------- scripts

// GET /rmm/scripts
func (m *module) listScripts(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	items, err := m.a.QueryMaps(r.Context(), `select s.id, s.name, s.description, s.category, s.language, s.os, s.default_run_as, s.timeout_seconds,
			s.variables, s.builtin, s.updated_at, s.archived_at, (select u.name from users u where u.id = s.updated_by) as updated_by_name,
			(select count(*) from jobs j where j.script_id = s.id and j.created_at > now() - interval '30 days') as runs_30d,
			(select max(j.created_at) from jobs j where j.script_id = s.id) as last_run_at
		from scripts s
		where (($1 = '1' and s.archived_at is not null) or ($1 <> '1' and s.archived_at is null))
			and ($2 = '' or s.category = $2) and ($3 = '' or s.language = $3)
			and ($4 = '' or s.name ilike '%' || $4 || '%' or s.description ilike '%' || $4 || '%' or s.content ilike '%' || $4 || '%')
		order by s.category, lower(s.name)`, q.Get("archived"), q.Get("category"), q.Get("language"), strings.TrimSpace(q.Get("q")))
	if err != nil {
		return err
	}
	for _, row := range items {
		maskScriptDefaults(row)
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// maskScriptDefaults shows the placeholder for the stored default of each secret variable of a script row: the
// default is sealed at rest and never returned (review A2-08).
func maskScriptDefaults(row map[string]any) {
	list, ok := row["variables"].([]any)
	if !ok {
		return
	}
	out := make([]any, len(list))
	for i, it := range list {
		out[i] = it
		v, ok := it.(map[string]any)
		if !ok || v["type"] != "secret" {
			continue
		}
		if d, _ := v["default"].(string); d != "" {
			c := make(map[string]any, len(v))
			for k, x := range v {
				c[k] = x
			}
			c["default"] = secretPlaceholder
			out[i] = c
		}
	}
	row["variables"] = out
}

// sealScriptDefaults prepares the variables of a script being saved: the default of a secret variable is sealed, and
// the placeholder keeps the default stored for the same variable (stored is nil for a new script). A value in the
// sealed format from the client is refused.
func (m *module) sealScriptDefaults(vars []scriptVar, stored []scriptVar) error {
	for i := range vars {
		v := &vars[i]
		if v.Default == secretPlaceholder {
			v.Default = ""
			if v.Type == "secret" {
				for _, st := range stored {
					if st.Name == v.Name && st.Type == "secret" {
						v.Default = st.Default
					}
				}
			}
			if v.Default == "" {
				continue
			}
		} else if sealedLike(v.Default) {
			return httpx.BadRequest("the default of " + v.Name + " may not start with kjsealed:")
		}
		if v.Type == "secret" {
			sealed, err := m.sealValue(v.Default)
			if err != nil {
				return err
			}
			v.Default = sealed
		} else if isSealed(v.Default) {
			v.Default = "" // a kept secret default does not become another type's plain default
		}
	}
	return nil
}

// GET /rmm/scripts/{id}
func (m *module) getScript(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), `select s.*, (select u.name from users u where u.id = s.updated_by) as updated_by_name,
		(select u.name from users u where u.id = s.created_by) as created_by_name from scripts s where s.id = $1`, id)
	if err != nil {
		return err
	}
	maskScriptDefaults(row)
	httpx.OK(w, row)
	return nil
}

type scriptInput struct {
	Name           *string      `json:"name"`
	Description    *string      `json:"description"`
	Category       *string      `json:"category"`
	Language       *string      `json:"language"`
	OS             *string      `json:"os"`
	Content        *string      `json:"content"`
	DefaultRunAs   *string      `json:"default_run_as"`
	TimeoutSeconds *int         `json:"timeout_seconds"`
	Variables      *[]scriptVar `json:"variables"`
}

func (in *scriptInput) validate() error {
	if in.Language != nil && !map[string]bool{"powershell": true, "cmd": true, "bash": true, "python": true}[*in.Language] {
		return httpx.BadRequest("language must be powershell, cmd, bash, or python")
	}
	if in.OS != nil && !map[string]bool{"windows": true, "linux": true, "macos": true, "any": true}[*in.OS] {
		return httpx.BadRequest("os must be windows, linux, macos, or any")
	}
	if in.DefaultRunAs != nil && *in.DefaultRunAs != "system" && *in.DefaultRunAs != "user" {
		return httpx.BadRequest("default_run_as must be system or user")
	}
	if in.TimeoutSeconds != nil && (*in.TimeoutSeconds < 5 || *in.TimeoutSeconds > 86400) {
		return httpx.BadRequest("timeout_seconds must be between 5 and 86400")
	}
	if in.Content != nil && len(*in.Content) > 1<<20 {
		return httpx.BadRequest("script content is limited to 1 MiB")
	}
	if in.Variables != nil {
		seen := map[string]bool{}
		for _, v := range *in.Variables {
			if !validEnvName(v.Name) {
				return httpx.BadRequest("variable names must start with a letter or underscore and contain only letters, digits, and underscores")
			}
			if seen[strings.ToUpper(v.Name)] {
				return httpx.BadRequest("duplicate variable name " + v.Name)
			}
			seen[strings.ToUpper(v.Name)] = true
			if !map[string]bool{"": true, "string": true, "integer": true, "decimal": true, "checkbox": true, "date": true, "dropdown": true, "ip": true, "secret": true, "file": true}[v.Type] {
				return httpx.BadRequest("unknown variable type " + v.Type)
			}
			if v.Type == "file" {
				if d := strings.TrimSpace(v.Default); d != "" {
					if n, err := strconv.ParseInt(d, 10, 64); err != nil || n <= 0 {
						return httpx.BadRequest("the default of " + v.Name + " must be a library file")
					}
				}
			}
		}
	}
	return nil
}

// POST /rmm/scripts and PATCH /rmm/scripts/{id}
func (m *module) saveScript(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if r.Method == http.MethodPatch {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
	}
	var in scriptInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	u := auth.From(r.Context())
	ctx := r.Context()
	var vars *string
	if in.Variables != nil {
		var stored []scriptVar
		if id > 0 {
			var raw []byte
			if err := m.a.DB.QueryRow(ctx, `select variables from scripts where id = $1`, id).Scan(&raw); err == nil {
				_ = json.Unmarshal(raw, &stored)
			}
		}
		if err := m.sealScriptDefaults(*in.Variables, stored); err != nil {
			return err
		}
		b, _ := json.Marshal(*in.Variables)
		s := string(b)
		vars = &s
	}
	if id == 0 {
		if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
			return httpx.BadRequest("name is required")
		}
		err := m.a.DB.QueryRow(ctx, `insert into scripts(name, description, category, language, os, content, default_run_as, timeout_seconds, variables, created_by, updated_by)
			values($1,$2,coalesce(nullif($3,''),'General'),coalesce($4,'powershell'),coalesce($5,'windows'),coalesce($6,''),coalesce($7,'system'),coalesce($8,900),
				coalesce($9::text::jsonb,'[]'),$10,$10) returning id`,
			strings.TrimSpace(*in.Name), in.Description, deref(in.Category), in.Language, in.OS, in.Content, in.DefaultRunAs, in.TimeoutSeconds, vars, u.ID).Scan(&id)
		if err != nil {
			return err
		}
		m.a.Audit(r, "create", "script", id, 0, *in.Name)
	} else {
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var old string
			if err := tx.QueryRow(ctx, `select content from scripts where id = $1 for update`, id).Scan(&old); err != nil {
				return err
			}
			if in.Content != nil && *in.Content != old {
				if _, err := tx.Exec(ctx, `insert into script_versions(script_id, content, created_by) values($1,$2,(select updated_by from scripts where id = $1))`, id, old); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, `update scripts set name = coalesce($2, name), description = coalesce($3, description), category = coalesce(nullif($4,''), category),
				language = coalesce($5, language), os = coalesce($6, os), content = coalesce($7, content), default_run_as = coalesce($8, default_run_as),
				timeout_seconds = coalesce($9, timeout_seconds), variables = coalesce($10::text::jsonb, variables), updated_by = $11, updated_at = now()
				where id = $1`, id, in.Name, in.Description, deref(in.Category), in.Language, in.OS, in.Content, in.DefaultRunAs, in.TimeoutSeconds, vars, u.ID)
			return err
		})
		if err != nil {
			return err
		}
		m.a.Audit(r, "update", "script", id, 0, deref(in.Name))
	}
	row, err := m.a.QueryMap(ctx, `select * from scripts where id = $1`, id)
	if err != nil {
		return err
	}
	maskScriptDefaults(row)
	httpx.OK(w, row)
	return nil
}

// DELETE /rmm/scripts/{id} archives; POST /rmm/scripts/{id}/restore brings it back.
func (m *module) archiveScript(restore bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		q := `update scripts set archived_at = now() where id = $1`
		if restore {
			q = `update scripts set archived_at = null where id = $1`
		}
		tag, err := m.a.DB.Exec(r.Context(), q, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.NotFound("script")
		}
		m.a.Audit(r, map[bool]string{true: "restore", false: "archive"}[restore], "script", id, 0, "")
		httpx.OK(w, map[string]any{"ok": true})
		return nil
	}
}

// GET /rmm/scripts/{id}/versions
func (m *module) scriptVersions(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select v.id, v.content, v.created_at, (select u.name from users u where u.id = v.created_by) as created_by_name
		from script_versions v where v.script_id = $1 order by v.created_at desc limit 50`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// ---------------------------------------------------------------- policies

var policyClasses = map[string]bool{"all": true, "windows_workstation": true, "windows_server": true, "linux": true, "macos": true}

// GET /rmm/policies: every policy, with where it is assigned and how many devices it applies to.
func (m *module) listPolicies(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	items, err := m.a.QueryMaps(ctx, `select p.id, p.name, p.description, p.device_class, p.parent_id, p.enabled, p.version, p.updated_at,
			(select pp.name from policies pp where pp.id = p.parent_id) as parent_name,
			(select count(*) from policies c where c.parent_id = p.id) as children,
			(select count(*) from folder_policies fp where fp.policy_id = p.id) as assignments,
			exists(select 1 from folder_policies fp join device_folders f on f.id = fp.folder_id where fp.policy_id = p.id and f.kind = 'global') as global
		from policies p order by p.device_class, p.parent_id nulls first, lower(p.name)`)
	if err != nil {
		return err
	}
	counts, err := m.policyDeviceCounts(ctx, true)
	if err != nil {
		return err
	}
	for _, it := range items {
		id, _ := it["id"].(int64)
		it["devices"] = counts.devices[id]
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// GET /rmm/policies/{id}: the policy's own config, the merged result, and what is inherited.
func (m *module) getPolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), `select p.*, (select pp.name from policies pp where pp.id = p.parent_id) as parent_name from policies p where p.id = $1`, id)
	if err != nil {
		return err
	}
	ep, err := m.effectiveByID(r.Context(), id)
	if err != nil {
		return err
	}
	own, _ := row["config"].(map[string]any)
	row["inherited_sections"] = inheritedKeys(own, ep.Raw)
	var parentRaw map[string]any
	if pid, ok := row["parent_id"].(int64); ok {
		if parent, err := m.effectiveByID(r.Context(), pid); err == nil {
			parentRaw = parent.Raw
		}
	}
	// Secret script variable values are never returned; the placeholder shows that one is set.
	masked := m.maskConfigs(r.Context(), own, ep.Raw, parentRaw)
	row["config"], row["effective"] = masked[0], masked[1]
	if parentRaw != nil {
		row["parent_effective"] = masked[2]
	}
	// Where the policy is assigned: the global level, client roots, and folders (the ones this technician may see).
	args := []any{id}
	assigned, err := m.a.QueryMaps(r.Context(), `select f.id as folder_id, f.kind, f.client_id, fp.position,
			(select count(*) from folder_policies o where o.folder_id = f.id) as level_policies
		from folder_policies fp join device_folders f on f.id = fp.folder_id
		where fp.policy_id = $1 and `+access.FilterArgs(r, "f.client_id", &args, true)+` order by f.kind = 'global' desc, f.client_id, f.id`, args...)
	if err != nil {
		return err
	}
	for _, a := range assigned {
		fid, _ := a["folder_id"].(int64)
		a["folder_name"] = m.folderPath(r.Context(), fid)
	}
	row["assignments"] = assigned
	httpx.OK(w, row)
	return nil
}

type policyInput struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	DeviceClass *string         `json:"device_class"`
	ParentID    *int64          `json:"parent_id"`
	ClearParent bool            `json:"clear_parent"`
	Config      *map[string]any `json:"config"`
	Enabled     *bool           `json:"enabled"`
}

var hhmm = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// minHeartbeatSeconds is the shortest heartbeat a policy may set, as in the UI (review D3-08): the agent closes a
// connection on which nothing arrived for three heartbeats, and the server pings only every 30 seconds.
const minHeartbeatSeconds = 15

// validAgentSection checks the policy's agent section where the server must: a heartbeat_seconds that is set is a
// number of at least minHeartbeatSeconds.
func validAgentSection(v any) error {
	sec, _ := v.(map[string]any)
	hb, ok := sec["heartbeat_seconds"]
	if !ok || hb == nil {
		return nil
	}
	b, _ := json.Marshal(hb)
	var n float64
	if json.Unmarshal(b, &n) != nil || n < minHeartbeatSeconds {
		return httpx.BadRequest(fmt.Sprintf("agent.heartbeat_seconds must be a number of seconds, at least %d", minHeartbeatSeconds))
	}
	return nil
}

// validatePolicyConfig checks the parts of a config the server acts on, so a typo cannot silently disable monitoring.
func (m *module) validatePolicyConfig(cfg map[string]any) error {
	b, _ := json.Marshal(cfg)
	var pc PolicyConfig
	if err := json.Unmarshal(b, &pc); err != nil {
		return httpx.BadRequest("policy config has an invalid shape: " + err.Error())
	}
	if err := validUpdatePolicy(cfg["agent_update"]); err != nil {
		return err
	}
	if err := validAgentSection(cfg["agent"]); err != nil {
		return err
	}
	checkSchedule := func(what string, s Schedule) error {
		switch s.Type {
		case "", "manual", "onboarding":
		case "interval":
			if s.EveryMinutes < 5 {
				return httpx.BadRequest(what + ": interval schedules must be at least 5 minutes")
			}
		case "daily", "weekly", "monthly":
			if !hhmm.MatchString(s.Time) {
				return httpx.BadRequest(what + ": time must be HH:MM (24-hour)")
			}
			if s.Type == "weekly" && len(s.Days) == 0 {
				return httpx.BadRequest(what + ": pick at least one day of the week")
			}
			for _, d := range s.Days {
				if d < 0 || d > 6 {
					return httpx.BadRequest(what + ": days of the week are 0 (Sunday) to 6 (Saturday)")
				}
			}
			if s.Type == "monthly" && (s.DayOfMonth < 0 || s.DayOfMonth > 28) {
				return httpx.BadRequest(what + ": the day of the month must be 1 to 28, or 0 for the last day")
			}
		case "once":
			if _, err := time.Parse(time.RFC3339, s.At); err != nil {
				return httpx.BadRequest(what + ": a run-once schedule needs a valid date and time")
			}
		default:
			return httpx.BadRequest(what + ": unknown schedule type " + s.Type)
		}
		return nil
	}
	ids := map[string]bool{}
	for _, c := range pc.Conditions {
		if c.ID == "" || ids["c:"+c.ID] {
			return httpx.BadRequest("each condition needs a unique id")
		}
		ids["c:"+c.ID] = true
		if !map[string]bool{"cpu": true, "memory": true, "disk_free": true, "offline": true, "reboot_pending": true, "uptime": true,
			"av_health": true, "patch_failed": true, "service": true, "process": true, "event_log": true, "script": true, "custom_field": true}[c.Type] {
			return httpx.BadRequest("unknown condition type " + c.Type)
		}
		if err := validateFieldConditions(c); err != nil {
			return err
		}
		if c.Type == "patch_failed" && !validFailedSeverity(c) {
			return httpx.BadRequest("condition " + nonEmpty(c.Name, c.ID) + ": min_severity must be critical, important, moderate, low, or unspecified")
		}
		if _, ok := severityRank[c.Severity]; !ok {
			return httpx.BadRequest("condition " + nonEmpty(c.Name, c.ID) + ": invalid severity")
		}
	}
	for _, s := range pc.Scripts {
		if s.ID == "" || ids["s:"+s.ID] {
			return httpx.BadRequest("each scheduled script needs a unique id")
		}
		ids["s:"+s.ID] = true
		if s.ScriptID <= 0 && !s.Disabled {
			return httpx.BadRequest("scheduled script " + nonEmpty(s.Name, s.ID) + ": choose a script")
		}
		if err := checkSchedule("scheduled script "+nonEmpty(s.Name, s.ID), s.Schedule); err != nil {
			return err
		}
	}
	for _, p := range pc.Software.Packages {
		if p.ID == "" || ids["p:"+p.ID] {
			return httpx.BadRequest("each managed package needs a unique id")
		}
		ids["p:"+p.ID] = true
		if !validPackageID(p.Package) {
			return httpx.BadRequest("package id " + p.Package + " is not a valid Chocolatey package id")
		}
		if !validChocoVersion(p.Version) {
			return httpx.BadRequest("package " + p.Package + ": version must be a Chocolatey package version such as 1.2.3")
		}
		if p.Action != "install" && p.Action != "uninstall" {
			return httpx.BadRequest("package " + p.Package + ": action must be install or uninstall")
		}
	}
	var fileIDs []int64
	for _, f := range pc.Files {
		if f.ID == "" || ids["f:"+f.ID] {
			return httpx.BadRequest("each library file in the Files section needs a unique id")
		}
		ids["f:"+f.ID] = true
		if f.FileID < 0 || f.FileID == 0 && !f.Disabled {
			return httpx.BadRequest("Files: choose a library file")
		}
		if f.FileID > 0 && !f.Disabled {
			fileIDs = append(fileIDs, f.FileID)
		}
	}
	if len(fileIDs) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var found int
		if err := m.a.DB.QueryRow(ctx, `select count(distinct id) from library_files where id = any($1)`, fileIDs).Scan(&found); err != nil {
			return err
		}
		distinct := map[int64]bool{}
		for _, id := range fileIDs {
			distinct[id] = true
		}
		if found != len(distinct) {
			return httpx.BadRequest("Files names a library file that does not exist")
		}
	}
	if err := m.validatePolicyConfigurations(pc.Configurations); err != nil {
		return err
	}
	if err := validateASR(pc.Antivirus.ASRRules); err != nil {
		return err
	}
	if err := pc.DesktopPreview.validate(); err != nil {
		return err
	}
	if err := pc.Ghost.validate(); err != nil {
		return err
	}
	if err := pc.ThirdParty.Proxy.validate(); err != nil {
		return err
	}
	if err := validApprovals(pc.Patching.Approvals); err != nil {
		return err
	}
	if err := validReboot(pc.Patching.Reboot); err != nil {
		return err
	}
	if raw, ok := cfg["agent"].(map[string]any); ok {
		if v, set := raw["trust_signing_certificate"]; set && v != nil {
			if _, isBool := v.(bool); !isBool {
				return httpx.BadRequest("agent.trust_signing_certificate must be true or false")
			}
		}
	}
	if raw, ok := cfg["remote"].(map[string]any); ok {
		if access, set := raw["access"]; set && access != nil {
			if s, _ := access.(string); !remoteAccessModes[s] {
				return httpx.BadRequest("remote access must be unattended, prompt, or prompt_if_signed_in")
			}
		}
	}
	for what, s := range map[string]Schedule{"patch scan schedule": pc.Patching.ScanSchedule, "patch install schedule": pc.Patching.InstallSchedule, "software update schedule": pc.ThirdParty.Schedule} {
		if err := checkSchedule(what, s); err != nil {
			return err
		}
	}
	return nil
}

// POST /rmm/policies and PATCH /rmm/policies/{id}
func (m *module) savePolicy(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if r.Method == http.MethodPatch {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
	}
	var in policyInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.DeviceClass != nil && !policyClasses[*in.DeviceClass] {
		return httpx.BadRequest("invalid device_class")
	}
	var cfg *string
	if in.Config != nil {
		if err := m.validatePolicyConfig(*in.Config); err != nil {
			return err
		}
		if err := m.sealPolicyInput(r.Context(), id, in.ParentID, in.ClearParent, *in.Config); err != nil {
			return err
		}
		b, _ := json.Marshal(*in.Config)
		s := string(b)
		cfg = &s
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if id == 0 {
			if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
				return httpx.BadRequest("name is required")
			}
			if err := tx.QueryRow(ctx, `insert into policies(name, description, device_class, parent_id, config, enabled)
				values($1,$2,coalesce($3,'windows_workstation'),$4,coalesce($5::text::jsonb,'{}'),coalesce($6,true)) returning id`,
				strings.TrimSpace(*in.Name), in.Description, in.DeviceClass, in.ParentID, cfg, in.Enabled).Scan(&id); err != nil {
				return err
			}
		} else {
			// Policy tree changes take turns, so two edits that each look fine (A under B, B under A) cannot
			// together make a loop.
			if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext('kajigger:policy-tree'))`); err != nil {
				return err
			}
			var oldClass string
			if err := tx.QueryRow(ctx, `select device_class from policies where id = $1`, id).Scan(&oldClass); err != nil {
				return err // no rows: 404
			}
			if in.ParentID != nil {
				// Refuse cycles: the new parent must not be this policy or one of its descendants. "union" (not
				// "union all") ends the walk even if a loop already exists.
				var cyc bool
				if err := tx.QueryRow(ctx, `with recursive down as (select id from policies where id = $1
					union select p.id from policies p join down d on p.parent_id = d.id) select exists(select 1 from down where id = $2)`, id, *in.ParentID).Scan(&cyc); err != nil {
					return err
				}
				if cyc {
					return httpx.BadRequest("a policy cannot inherit from itself or from one of its children")
				}
			}
			// A policy in use keeps its device class: clients and devices that use it would otherwise get a policy
			// written for another kind of machine.
			if in.DeviceClass != nil && *in.DeviceClass != oldClass {
				var inUse bool
				if err := tx.QueryRow(ctx, `select exists(select 1 from folder_policies where policy_id = $1)
					or exists(select 1 from folder_template_policies where policy_id = $1)`, id).Scan(&inUse); err != nil {
					return err
				}
				if inUse {
					return httpx.Conflict("this policy is assigned to folders; duplicate it to make one for another device class")
				}
			}
			tag, err := tx.Exec(ctx, `update policies set name = coalesce($2, name), description = coalesce($3, description),
				device_class = coalesce($4, device_class), parent_id = case when $8 then null else coalesce($5, parent_id) end,
				config = coalesce($6::text::jsonb, config), enabled = coalesce($7, enabled), version = version + 1, updated_at = now() where id = $1`,
				id, in.Name, in.Description, in.DeviceClass, in.ParentID, cfg, in.Enabled, in.ClearParent)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return httpx.NotFound("policy")
			}
		}
		// A child must share its parent's device class.
		var mismatch bool
		if err := tx.QueryRow(ctx, `select exists(select 1 from policies c join policies p on p.id = c.parent_id
			where (c.id = $1 or p.id = $1) and c.device_class <> p.device_class)`, id).Scan(&mismatch); err != nil {
			return err
		}
		if mismatch {
			return httpx.BadRequest("a policy and its parent must have the same device class")
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, map[bool]string{true: "create", false: "update"}[r.Method == http.MethodPost], "policy", id, 0, deref(in.Name))
	m.policies.clear()
	m.refreshPolicies()
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

// DELETE /rmm/policies/{id}
func (m *module) deletePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var children int
	err = m.a.DB.QueryRow(r.Context(), `select (select count(*) from policies where parent_id = $1) from policies where id = $1`, id).Scan(&children)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("policy")
	}
	if err != nil {
		return err
	}
	if children > 0 {
		return httpx.Conflict(fmt.Sprintf("%d policies inherit from this one; move or delete them first", children))
	}
	// Folders that list it lose it (folder_policies cascades); their devices keep the other policies on their path.
	tag, err := m.a.DB.Exec(r.Context(), `delete from policies where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("policy")
	}
	m.a.Audit(r, "delete", "policy", id, 0, "Deleted policy")
	m.policies.clear()
	m.refreshPolicies()
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /rmm/policies/{id}/duplicate {name}
func (m *module) duplicatePolicy(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct{ Name string }
	_ = httpx.Decode(r, &in)
	var newID int64
	err = m.a.DB.QueryRow(r.Context(), `insert into policies(name, description, device_class, parent_id, config, enabled)
		select coalesce(nullif($2,''), name || ' (copy)'), description, device_class, parent_id, config, enabled from policies where id = $1 returning id`,
		id, strings.TrimSpace(in.Name)).Scan(&newID)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "policy", newID, 0, "Duplicated policy")
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": newID})
	return nil
}

// ---------------------------------------------------------------- enrollment tokens

func (m *module) listTokens(w http.ResponseWriter, r *http.Request) error {
	clientID, _ := httpx.QInt64(r, "client_id")
	items, err := m.a.QueryMaps(r.Context(), `select t.id, t.name, t.token_prefix, t.client_id, t.device_role, t.folder_id, t.netbox_site_id, t.expires_at,
			t.max_uses, t.uses, t.revoked_at, t.created_at, (select c.name from clients c where c.id = t.client_id) as client_name,
			(select f.name from device_folders f where f.id = t.folder_id and f.kind = 'folder') as folder_name, (select u.name from users u where u.id = t.created_by) as created_by_name,
			(t.revoked_at is null and (t.expires_at is null or t.expires_at > now()) and (t.max_uses is null or t.uses < t.max_uses)) as active
		from enrollment_tokens t where ($1 = 0 or t.client_id = $1) and ($2::bigint[] is null or t.client_id = any($2)) order by t.created_at desc`, clientID, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// POST /rmm/enrollment-tokens: the token value is returned once, with ready-to-paste install commands.
func (m *module) createToken(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name         string `json:"name"`
		ClientID     int64  `json:"client_id"`
		DeviceRole   string `json:"device_role"`
		FolderID     *int64 `json:"folder_id"`
		NetBoxSiteID *int64 `json:"netbox_site_id"`
		ExpiresDays  int    `json:"expires_in_days"`
		MaxUses      *int   `json:"max_uses"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ClientID <= 0 {
		return httpx.BadRequest("client_id is required")
	}
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	if in.DeviceRole == "" {
		in.DeviceRole = "auto"
	}
	if !map[string]bool{"auto": true, "workstation": true, "server": true}[in.DeviceRole] {
		return httpx.BadRequest("device_role must be auto, workstation, or server")
	}
	if in.FolderID != nil {
		if err := m.checkDeviceFolder(r.Context(), in.ClientID, *in.FolderID); err != nil {
			return err
		}
	}
	var expires *time.Time
	if in.ExpiresDays > 0 {
		t := time.Now().Add(time.Duration(in.ExpiresDays) * 24 * time.Hour)
		expires = &t
	}
	token, hash := auth.NewToken("kje_")
	var id int64
	err := m.a.DB.QueryRow(r.Context(), `insert into enrollment_tokens(name, token_prefix, token_hash, client_id, device_role, folder_id, netbox_site_id, expires_at, max_uses, created_by)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) returning id`, strings.TrimSpace(in.Name), token[:12], hash, in.ClientID, in.DeviceRole,
		in.FolderID, in.NetBoxSiteID, expires, in.MaxUses, auth.From(r.Context()).ID).Scan(&id)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "enrollment_token", id, in.ClientID, in.Name)
	out := m.installCommands(r, "Token", "token", token)
	out["id"], out["token"] = id, token
	httpx.JSON(w, http.StatusCreated, out)
	return nil
}

// installCommands are the ready-to-paste install commands for a credential: the script's parameter and the agent's
// flag ("Deploy"/"deploy" for a deployment ID, "Token"/"token" for an enrollment token) with its value.
func (m *module) installCommands(r *http.Request, scriptParam, flag, value string) map[string]any {
	base := m.a.PublicURL()
	install := fmt.Sprintf(`& ([scriptblock]::Create((irm '%s/agent/v1/install.ps1'))) -%s '%s'`, base, scriptParam, value)
	return map[string]any{
		// The install command changes nothing where the agent is already installed; the reinstall command replaces it
		// there and enrolls it again with this server and ID.
		"install_command":   install,
		"reinstall_command": install + " -Force",
		"manual_command":    fmt.Sprintf(`.\itkj-agent.exe install --server %s --%s %s`, base, flag, value),
		"download_url":      base + "/agent/v1/download/agent?os=windows&arch=x86_64",
		"agent_published":   m.agentPublished(r),
		// The agent refuses an http:// server unless the install command says --allow-http (-AllowHttp for
		// the script); the commands above leave that to the person installing, on purpose.
		"plain_http": strings.HasPrefix(strings.ToLower(base), "http://"),
	}
}

// GET /rmm/device-folders/{id}/install: the deployment ID of a client root or folder (migration 0170) with its
// install commands. A device installed with it enrolls into that client, and into that folder for a folder.
func (m *module) folderInstall(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var (
		clientID             int64
		kind, name, deployID string
		clientName, approval string
	)
	err = m.a.DB.QueryRow(r.Context(), `select f.client_id, f.kind, f.name, f.deploy_id::text, c.name, c.device_approval
		from device_folders f join clients c on c.id = f.client_id
		where f.id = $1 and f.kind in ('client', 'folder') and c.archived_at is null`, id).Scan(&clientID, &kind, &name, &deployID, &clientName, &approval)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("folder")
	}
	if err != nil {
		return err
	}
	if kind == "client" {
		name = clientName
	}
	out := m.installCommands(r, "Deploy", "deploy", deployID)
	out["folder_id"], out["kind"], out["name"], out["deploy_id"] = id, kind, name, deployID
	out["client_id"], out["client_name"], out["device_approval"] = clientID, clientName, approval
	httpx.OK(w, out)
	return nil
}

func (m *module) agentPublished(r *http.Request) bool {
	var ok bool
	_ = m.a.DB.QueryRow(r.Context(), `select exists(select 1 from agent_releases where component = 'agent' and active)`).Scan(&ok)
	return ok
}

// DELETE /rmm/enrollment-tokens/{id} revokes.
func (m *module) revokeToken(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var name string
	var clientID int64
	err = m.a.DB.QueryRow(r.Context(), `update enrollment_tokens set revoked_at = now() where id = $1 and revoked_at is null
		returning coalesce(nullif(name, ''), token_prefix), coalesce(client_id, 0)`, id).Scan(&name, &clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("enrollment token")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "revoke", "enrollment_token", id, clientID, "Revoked enrollment token "+name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- agent releases (admin)

// releaseCols are the columns of a build row. signature is {signed, source, subject, sha256, subject_sha256,
// timestamped, signed_at}; builds published before signatures were recorded read as not signed.
const releaseCols = `id, version, os, arch, component, sha256, size, active, created_at,
	coalesce(signature, '{"signed": false}'::jsonb) as signature`

func (m *module) listReleases(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select `+releaseCols+` from agent_releases order by created_at desc`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// releaseComponents are the builds that can be published: the agent and its tray helper, the ITKJ Remote
// module the agent installs ("remote"), the viewer technicians install ("viewer"), ITKJ Remote Support for remote
// support with a code ("support", remote_support_seal.go), and the programs of the JIT admin module the agent
// installs (jit_module.go).
var releaseComponents = map[string]bool{"agent": true, "tray": true, "remote": true, "viewer": true, "support": true,
	"jit_broker": true, "jit_ui": true, "jit_credprov": true, "jit_elevprov": true}

// releaseFileNames is the download file name of each component (".exe" is added on Windows, ".dll" for the
// Credential Provider and the elevation provider; see releaseFileName).
var releaseFileNames = map[string]string{"agent": "itkj-agent", "tray": "itkj-tray", "remote": "itkj-remote-host", "viewer": "itkj-remote-viewer",
	"support": "itkj-remote-support",
	"jit_broker": "itkj-jit-broker", "jit_ui": "itkj-jit-ui", "jit_credprov": "itkj_jit_credprov", "jit_elevprov": "itkj_jit_elevprov"}

// releaseFileName is the download file name of a component's build for an operating system.
func releaseFileName(component, osName string) string {
	name := releaseFileNames[component]
	switch {
	case osName != "windows":
		return name
	case jitDLLs[component] != "":
		return name + ".dll"
	default:
		return name + ".exe"
	}
}

var versionRe = regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$`)

// POST /rmm/agent-releases (multipart: file, version, component, os, arch, and optionally rollout = pilot | all
// with pilot_group_id, pilot_percent, max_failures, auto_promote_hours).
//
// A Windows program is signed here, once, when it is published: a file that arrives signed is kept byte for
// byte and its signer recorded; an unsigned one is signed with the instance's identity (or refused when the
// instance only accepts builds the operator signed). The stored checksum and size are those of the file as
// it is served. Other files are stored as they are.
func (m *module) uploadRelease(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 200<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		return httpx.BadRequest("invalid upload (200 MiB limit)")
	}
	defer r.MultipartForm.RemoveAll()
	version, component := r.FormValue("version"), r.FormValue("component")
	osName, arch := nonEmpty(r.FormValue("os"), "windows"), nonEmpty(r.FormValue("arch"), "x86_64")
	if !versionRe.MatchString(version) || !releaseComponents[component] {
		return httpx.BadRequest("version (for example 0.1.0) and component (agent, tray, remote, viewer, support, jit_broker, jit_ui, jit_credprov, or jit_elevprov) are required")
	}
	if component == "support" && osName != "windows" {
		return httpx.BadRequest("ITKJ Remote Support is for Windows only")
	}
	if !map[string]bool{"windows": true, "linux": true, "macos": true}[osName] || !map[string]bool{"x86_64": true, "aarch64": true}[arch] {
		return httpx.BadRequest("invalid os or arch")
	}
	if isJitComponent(component) && osName != "windows" {
		return httpx.BadRequest("the JIT admin module is for Windows only")
	}
	if component == "jit_elevprov" && !jitHasElevprov(version) {
		return httpx.BadRequest("The elevation provider is part of the JIT admin module from version " + jitElevprovSince +
			". A build of " + version + " has three programs: the broker, the user interface, and the Credential Provider.")
	}
	// The rollout the upload asks for is checked before anything is stored: refused settings must not leave the
	// build published (and offered to new installs) behind an error.
	var rollout *rolloutInput
	if component == "agent" {
		var err error
		if rollout, err = m.uploadRollout(r, version, osName, arch); err != nil {
			return err
		}
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		return httpx.BadRequest("file is required")
	}
	defer f.Close()
	dir := filepath.Join(m.a.Cfg.DataDir, "agents")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Each upload gets a file name of its own: replacing a version never writes over the file an agent may be
	// downloading, or one a "Sign again" of the same version is working on. The replaced file is removed once the
	// row points to the new one.
	key := fmt.Sprintf("%s-%s-%s-%s.u%d.bin", component, osName, arch, version, time.Now().UnixNano())
	tmp, err := os.CreateTemp(dir, "upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, h), f)
	tmp.Close()
	if err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	stored := tmp.Name()
	sig, note, signedHow := unsignedSignature(), "", "not signed"
	if osName == "windows" {
		info, err := inspectBuild(stored)
		if err != nil {
			return err
		}
		switch {
		case !info.PE && isJitComponent(component):
			// The agent runs these as SYSTEM (and Windows loads the Credential Provider into the sign-in screen, the
			// elevation provider into the elevation prompt): only a Windows program or DLL, signed here or by its
			// publisher, is accepted.
			return httpx.BadRequest("This file is not a Windows program (.exe or .dll). Upload the JIT admin module's " + releaseFileName(component, osName) + ".")
		case isJitComponent(component):
			// DLLs for the Credential Provider and the elevation provider, programs for the others, for this
			// processor, of this version.
			if err := checkJitProgram(stored, component, arch, version); err != nil {
				return httpx.BadRequest(err.Error())
			}
		}
		switch {
		case component == "support" && !info.PE:
			return httpx.BadRequest("This file is not a Windows program. Upload ITKJ Remote Support's setup file (" + releaseFileName(component, osName) + ").")
		case component == "support" && info.Signed:
			// The server writes its support address into the app before it signs it (remote_support_seal.go), so a
			// build signed elsewhere could only ever talk to whatever address it was given there.
			return httpx.BadRequest(supportSignedHereText)
		case !info.PE: // not a program (an archive, an installer package): stored as it is
		case info.Signed && !info.DigestOK:
			return httpx.BadRequest("This file is signed, but it was changed after it was signed, so Windows and the agents would refuse it. Upload the file exactly as it was signed.")
		case info.Signed:
			sig, signedHow = uploadedSignature(info), "signed by "+info.Subject+" before upload"
		default:
			s, err := m.loadSigningSettings(r.Context())
			if err != nil {
				return err
			}
			if s.Mode == "presigned" && component == "support" {
				return httpx.BadRequest(supportSignedHereText)
			}
			if s.Mode == "presigned" {
				return httpx.BadRequest("This file is not signed, and this server is set to accept only builds you sign yourself. Sign the file on your own computer (for example with SignTool) and upload the signed file, or choose another way to sign under Administration, Code signing.")
			}
			signedPath := stored + ".signed"
			defer os.Remove(signedPath)
			if sig, note, err = m.signBuild(r, stored, signedPath, component, false, nil); err != nil {
				return err
			}
			if sum, size, err = fileSHA256(signedPath); err != nil {
				return err
			}
			stored, signedHow = signedPath, fmt.Sprintf("signed by this server as %v", sig["subject"])
		}
	}
	if err := os.Rename(stored, filepath.Join(dir, key)); err != nil {
		return err
	}
	var id int64
	var oldKey *string
	err = m.a.DB.QueryRow(r.Context(), `with old as (select storage_key from agent_releases where version = $1 and os = $2 and arch = $3 and component = $4)
		insert into agent_releases(version, os, arch, component, storage_key, sha256, size, signature) values($1,$2,$3,$4,$5,$6,$7,$8::text::jsonb)
		on conflict (version, os, arch, component) do update set storage_key = excluded.storage_key, sha256 = excluded.sha256, size = excluded.size,
			signature = excluded.signature, active = true, created_at = now() returning id, (select storage_key from old)`,
		version, osName, arch, component, key, sum, size, jsonText(sig)).Scan(&id, &oldKey)
	if err != nil {
		_ = os.Remove(filepath.Join(dir, key))
		return err
	}
	if oldKey != nil && filepath.Base(*oldKey) != key {
		if err := os.Remove(filepath.Join(dir, filepath.Base(*oldKey))); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("remove the build file an upload replaced", "file", *oldKey, "err", err)
		}
	}
	m.a.Audit(r, "create", "agent_release", id, 0, component+" "+version+" ("+signedHow+")")
	if component == "remote" || component == "viewer" {
		// The module package is part of the policy agents are sent; they install it from there. It never
		// goes through the agent update rollout below.
		m.remoteSettingsChanged()
	}
	if component == "support" {
		m.invalidateRemote() // the support page offers it at once
	}
	if isJitComponent(component) {
		// Remembered once complete, so deleting it later makes an older build a deliberate downgrade.
		if err := m.recordJitRelease(r.Context(), osName, arch, version); err != nil {
			return err
		}
		// The JIT module build is part of the policy too; a new complete build reaches devices that have it on.
		m.jitBuildsChanged()
	}
	// The build's signer joins the publishers agents accept (and a replaced build's signer may leave them).
	m.pruneSigningCertificates(r.Context())
	m.signingChanged()
	out := map[string]any{"id": id, "sha256": sum, "size": size, "signature": sig}
	if note != "" {
		out["signing_note"] = note
	}
	if component == "agent" {
		// rollout = pilot | all starts offering this version (see agentupdate.go); without it the build is
		// only used for new installs, pinned policies, and "update now".
		ro, err := m.rolloutFromUpload(r, rollout)
		if err != nil {
			return err
		}
		if ro != nil {
			out["rollout"] = ro
		} else if started := m.autoRollout(r.Context()); len(started) > 0 {
			out["auto_rollout"] = started
		}
	}
	if component == "agent" || component == "tray" {
		// A device waiting for this exact version (pinned, or requested by a technician) can have it now.
		m.offerUpdatesToAll()
	}
	httpx.JSON(w, http.StatusCreated, out)
	return nil
}

func (m *module) deleteRelease(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	// Deleting an active ITKJ Remote module build while another build for the same platform remains withdraws it: the
	// file goes, the entry stays inactive. Devices that installed it are then told they may go back to the build that
	// remains (allow_downgrade, protocol 9.1); without the entry they would refuse the older package, and with it every
	// later remote access setting, until the deleted version came back (review pass 3). Deleting the inactive entry
	// again removes it for good.
	var key string
	withdrawn := false
	err = m.a.DB.QueryRow(r.Context(), `update agent_releases a set active = false where a.id = $1 and a.component = 'remote' and a.active
			and exists (select 1 from agent_releases o where o.component = a.component and o.os = a.os and o.arch = a.arch and o.id <> a.id and o.active)
		returning a.storage_key`, id).Scan(&key)
	switch {
	case err == nil:
		withdrawn = true
	case errors.Is(err, pgx.ErrNoRows):
		err = m.a.DB.QueryRow(r.Context(), `delete from agent_releases where id = $1 returning storage_key`, id).Scan(&key)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("agent release")
	}
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(key)))
	if withdrawn {
		m.a.Audit(r, "delete", "agent_release", id, 0, "Withdrew an ITKJ Remote build: devices that have it go back to the build that remains")
	} else {
		m.a.Audit(r, "delete", "agent_release", id, 0, "Deleted agent release")
	}
	m.remoteSettingsChanged() // in case it was the remote package
	m.jitBuildsChanged()      // or part of the JIT module build
	m.pruneSigningCertificates(r.Context())
	m.signingChanged() // its signer may no longer be a publisher
	httpx.OK(w, map[string]any{"ok": true, "withdrawn": withdrawn})
	return nil
}

// ---------------------------------------------------------------- groups and scheduled tasks (generic CRUD)

// deviceGroups writes saved device searches. A group that is not shared belongs to the technician who saved it:
// only they (and administrators) see, change, or delete it. Listing, reading, and deleting are the handlers
// below (mountDeviceGroups registers them over the generic ones); create and update stay generic.
var deviceGroups = &crud.Resource{
	Table: "device_groups", Label: "device group", Sort: "t.name", Search: []string{"t.name", "t.description"},
	Fields: []crud.Field{{Name: "name", Required: true}, {Name: "description"}, {Name: "filters", Kind: crud.JSON}, {Name: "shared", Kind: crud.Bool},
		{Name: "created_by", Kind: crud.Int}},
}

func (m *module) mountDeviceGroups(g chi.Router) {
	res := *deviceGroups
	res.BeforeSave = func(r *http.Request, id int64, in map[string]any) error {
		u := auth.From(r.Context())
		if id == 0 {
			in["created_by"] = float64(u.ID) // the saver owns it, whatever the body says (crud takes JSON numbers)
			return nil
		}
		delete(in, "created_by")
		if err := m.groupChangeable(r, id); err != nil {
			return err
		}
		// Sharing is the creator's call: anyone else making a shared group private would hand it to its creator
		// and lose it themselves.
		if _, ok := in["shared"]; ok && !u.IsAdmin() {
			var owner *int64
			if err := m.a.DB.QueryRow(r.Context(), `select created_by from device_groups where id = $1`, id).Scan(&owner); err != nil {
				return err
			}
			if owner != nil && *owner != u.ID {
				var cur bool
				if err := m.a.DB.QueryRow(r.Context(), `select shared from device_groups where id = $1`, id).Scan(&cur); err != nil {
					return err
				}
				if v, _ := in["shared"].(bool); v != cur {
					return httpx.Forbidden("only the technician who saved this group can change who sees it")
				}
			}
		}
		return nil
	}
	res.Mount(g, m.a)
	// These replace the generic list, read, and delete (chi keeps the last handler registered for a route).
	g.Get("/", httpx.H(m.listDeviceGroups))
	g.Get("/{id}", httpx.H(m.getDeviceGroup))
	g.Delete("/{id}", httpx.H(m.deleteDeviceGroup))
}

// groupVisible is the SQL condition for the groups a technician can see; $1 is their user id.
const groupVisible = `(t.shared or t.created_by = $1 or $2)`

func (m *module) groupWritable(r *http.Request, id int64) error {
	u := auth.From(r.Context())
	var ok bool
	err := m.a.DB.QueryRow(r.Context(), `select `+groupVisible+` from device_groups t where t.id = $3`, u.ID, u.IsAdmin(), id).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ok) {
		return httpx.NotFound("device group")
	}
	return err
}

// groupChangeable allows changing or deleting a group the technician can see, except that a shared group someone
// else made needs access to every client: shared groups span clients (an agent rollout's pilot group, for one), and
// a technician limited to some clients must not decide which other clients' devices they pick.
func (m *module) groupChangeable(r *http.Request, id int64) error {
	if err := m.groupWritable(r, id); err != nil {
		return err
	}
	u := auth.From(r.Context())
	if u.AllClients || u.IsAdmin() {
		return nil
	}
	var others bool
	if err := m.a.DB.QueryRow(r.Context(), `select t.shared and coalesce(t.created_by, 0) <> $2 from device_groups t where t.id = $1`, id, u.ID).Scan(&others); err != nil {
		return err
	}
	if others {
		return httpx.Forbidden("a shared group someone else made can be changed only by technicians who work with every client")
	}
	return nil
}

const groupCols = `t.id, t.name, t.description, t.filters, t.shared, t.created_by, t.created_at, t.updated_at,
	(select u.name from users u where u.id = t.created_by) as created_by_name`

// GET /rmm/groups
func (m *module) listDeviceGroups(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	items, err := m.a.QueryMaps(r.Context(), `select `+groupCols+` from device_groups t where `+groupVisible+`
		and ($3 = '' or t.name ilike '%' || $3 || '%' or t.description ilike '%' || $3 || '%')
		order by lower(t.name) limit `+strconv.Itoa(httpx.QInt(r, "limit", 200, 1, 1000)), u.ID, u.IsAdmin(), q)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// GET /rmm/groups/{id}
func (m *module) getDeviceGroup(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.groupWritable(r, id); err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), `select `+groupCols+` from device_groups t where t.id = $1`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// DELETE /rmm/groups/{id}
func (m *module) deleteDeviceGroup(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.groupChangeable(r, id); err != nil {
		return err
	}
	// A group that is the pilot ring of a rollout still in its pilot stage stays: the delete would empty the pilot,
	// and with nobody to succeed the rollout never promotes, without saying why.
	var name string
	err = m.a.DB.QueryRow(r.Context(), `delete from device_groups g where g.id = $1
		and not exists (select 1 from agent_rollouts o where o.pilot_group_id = g.id and o.stage = 'pilot' and o.state <> 'halted')
		returning g.name`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		var version string
		if qerr := m.a.DB.QueryRow(r.Context(), `select version from agent_rollouts where pilot_group_id = $1 and stage = 'pilot' and state <> 'halted'
			order by started_at desc limit 1`, id).Scan(&version); qerr == nil {
			return httpx.Conflict("This group is the pilot ring of the rollout of agent " + version + ". Promote or stop that rollout first, or give it another pilot.")
		}
		return httpx.NotFound("device group")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "device_group", id, 0, name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) scheduledTasks() *crud.Resource {
	return &crud.Resource{
		Table: "scheduled_tasks", Label: "scheduled task", Sort: "t.name", Search: []string{"t.name"},
		Fields: []crud.Field{{Name: "name", Required: true}, {Name: "script_id", Kind: crud.Int, Required: true}, {Name: "targets", Kind: crud.JSON},
			{Name: "schedule", Kind: crud.JSON}, {Name: "run_as"}, {Name: "variables", Kind: crud.JSON}, {Name: "enabled", Kind: crud.Bool}},
		Extra: `, (select s.name from scripts s where s.id = t.script_id) as script_name,
			(select max(st.last_run_at) from schedule_state st where st.item_key = 'task:' || t.id) as last_run_at`,
		BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
			if raw, ok := in["schedule"]; ok {
				b, _ := json.Marshal(raw)
				var s Schedule
				if err := json.Unmarshal(b, &s); err != nil {
					return httpx.BadRequest("invalid schedule")
				}
				if err := m.validatePolicyConfig(map[string]any{"scripts": []any{map[string]any{"id": "x", "script_id": 1, "schedule": raw}}}); err != nil {
					return err
				}
			}
			if ra, ok := in["run_as"].(string); ok && ra != "system" && ra != "user" {
				return httpx.BadRequest("run_as must be system or user")
			}
			// Secret variables are sealed; the placeholder a read returned keeps the stored value.
			if vars, ok := in["variables"].(map[string]any); ok {
				if err := refuseSealedInput(vars); err != nil {
					return err
				}
				ctx := r.Context()
				var scriptID int64
				if f, ok := in["script_id"].(float64); ok {
					scriptID = int64(f)
				}
				var stored map[string]any
				if id > 0 {
					var raw []byte
					var storedScript int64
					if err := m.a.DB.QueryRow(ctx, `select script_id, variables from scheduled_tasks where id = $1`, id).Scan(&storedScript, &raw); err == nil {
						_ = json.Unmarshal(raw, &stored)
						if scriptID == 0 {
							scriptID = storedScript
						} else if scriptID != storedScript {
							stored = nil // another script: its old values do not carry over
						}
					}
				}
				secret, err := m.secretVarNames(ctx, []int64{scriptID})
				if err != nil {
					return err
				}
				sealed, err := m.sealVars(vars, secret[scriptID], stored)
				if err != nil {
					return err
				}
				in["variables"] = sealed
			}
			return nil
		},
		// Secret values are never returned: the placeholder shows that one is set.
		Decorate: func(ctx context.Context, rows []map[string]any) error {
			ids := make([]int64, 0, len(rows))
			for _, row := range rows {
				if id, ok := row["script_id"].(int64); ok {
					ids = append(ids, id)
				}
			}
			secret, err := m.secretVarNames(ctx, ids)
			if err != nil {
				return err
			}
			for _, row := range rows {
				if vars, ok := row["variables"].(map[string]any); ok {
					sid, _ := row["script_id"].(int64)
					row["variables"] = maskVars(vars, secret[sid])
				}
			}
			return nil
		},
	}
}

// keep chi imported for route parameter helpers used by Mount in rmm.go
var _ = chi.URLParam
