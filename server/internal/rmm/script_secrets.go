package rmm

// Secret script variables (type "secret") in scheduled tasks and policy scheduled scripts.
//
// At rest their values are sealed with the vault and stored as "kjsealed:v1:<base64>" inside the variables object,
// so the JSON shape of tasks and policy configs stays the same. They are never returned: reads show
// secretPlaceholder instead, and a save that sends the placeholder back keeps the stored value (matched by task, or
// by policy script entry id and variable name, falling back to the parent policy for an inherited entry). Job
// payloads keep the sealed value too; dispatch opens it just before the job goes to the agent.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"kajigger/internal/httpx"
)

const (
	sealedPrefix = "kjsealed:v1:"
	// secretPlaceholder stands in for a stored secret value in responses. Sent back unchanged, it keeps the value.
	secretPlaceholder = "__kajigger_secret_set__"
)

func isSealed(s string) bool { return strings.HasPrefix(s, sealedPrefix) }

// sealedLike reports a value in the sealed format, whatever its version. The server opens sealed values with the
// vault key, so only values it sealed itself may have that form: one taken from a client would let "Run scripts"
// open any vault ciphertext copied from a database dump or backup (review A2-07).
func sealedLike(s string) bool { return strings.HasPrefix(s, "kjsealed:") }

// refuseSealedInput refuses variable values from a client that are in the sealed format (the placeholder is fine).
func refuseSealedInput[V any](vars map[string]V) error {
	for k, v := range vars {
		if s, ok := any(v).(string); ok && sealedLike(s) {
			return httpx.BadRequest("variable " + k + ": a value may not start with kjsealed:")
		}
	}
	return nil
}

// sealValue seals a plain value for storage. Empty and already sealed values are returned as they are.
func (m *module) sealValue(s string) (string, error) {
	if s == "" || isSealed(s) {
		return s, nil
	}
	b, err := m.a.Vault.Seal(s)
	if err != nil {
		return "", err
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(b), nil
}

// openValue returns the plain value of a sealed one; anything else is returned as it is.
func (m *module) openValue(s string) (string, error) {
	if !isSealed(s) {
		return s, nil
	}
	b, err := base64.StdEncoding.DecodeString(s[len(sealedPrefix):])
	if err != nil {
		return "", errors.New("sealed script variable is not valid base64")
	}
	return m.a.Vault.Open(b)
}

// secretVarNames returns, per script id, the names of its variables of type "secret" (archived scripts included,
// since tasks and policies can still point to them).
func (m *module) secretVarNames(ctx context.Context, ids []int64) (map[int64]map[string]bool, error) {
	out := map[int64]map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := m.a.DB.Query(ctx, `select id, variables from scripts where id = any($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var vars []scriptVar
		_ = json.Unmarshal(raw, &vars)
		set := map[string]bool{}
		for _, v := range vars {
			if v.Type == "secret" {
				set[v.Name] = true
			}
		}
		out[id] = set
	}
	return out, rows.Err()
}

// maskVars returns a copy of a variables object with every secret value replaced by the placeholder: sealed values,
// and plain values of variables the script declares secret (stored before sealing existed).
func maskVars(vars map[string]any, secret map[string]bool) map[string]any {
	if vars == nil {
		return nil
	}
	out := make(map[string]any, len(vars))
	for k, v := range vars {
		s, isStr := v.(string)
		switch {
		case isStr && isSealed(s):
			out[k] = secretPlaceholder
		case isStr && secret[k] && s != "":
			out[k] = secretPlaceholder
		default:
			out[k] = v
		}
	}
	return out
}

// sealVars prepares a variables object from a client for storage. The placeholder becomes the stored value of the
// same variable (the first of stored that has one), or is dropped when there is none; a plain value of a secret
// variable is sealed. stored values may be sealed or (from before sealing) plain.
func (m *module) sealVars(in map[string]any, secret map[string]bool, stored ...map[string]any) (map[string]any, error) {
	if in == nil {
		return nil, nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		s, isStr := v.(string)
		if !isStr {
			out[k] = v
			continue
		}
		if s == secretPlaceholder {
			for _, st := range stored {
				if prev, ok := st[k].(string); ok && prev != "" && prev != secretPlaceholder {
					s = prev
					break
				}
			}
			if s == secretPlaceholder {
				continue // nothing stored to keep: the variable is not set
			}
			if !isSealed(s) {
				// A legacy plain value being kept is sealed now.
				var err error
				if s, err = m.sealValue(s); err != nil {
					return nil, err
				}
			}
			out[k] = s
			continue
		}
		if secret[k] && s != "" && !isSealed(s) {
			var err error
			if s, err = m.sealValue(s); err != nil {
				return nil, err
			}
		}
		out[k] = s
	}
	return out, nil
}

// scriptEntries returns the scheduled script entries of a policy config (cfg["scripts"]).
func scriptEntries(cfg map[string]any) []map[string]any {
	list, _ := cfg["scripts"].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, it := range list {
		if e, ok := it.(map[string]any); ok {
			out = append(out, e)
		}
	}
	return out
}

func entryScriptID(e map[string]any) int64 {
	switch v := e["script_id"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// configSecretNames loads the secret variable names of every script the configs schedule.
func (m *module) configSecretNames(ctx context.Context, cfgs ...map[string]any) (map[int64]map[string]bool, error) {
	var ids []int64
	for _, cfg := range cfgs {
		for _, e := range scriptEntries(cfg) {
			if id := entryScriptID(e); id > 0 {
				ids = append(ids, id)
			}
		}
	}
	return m.secretVarNames(ctx, ids)
}

// maskConfig returns a copy of a policy config whose scheduled scripts show the placeholder for secret values. The
// input is not changed (it may be a cached effective policy).
func maskConfig(cfg map[string]any, secret map[int64]map[string]bool) map[string]any {
	if cfg == nil {
		return nil
	}
	list, ok := cfg["scripts"].([]any)
	if !ok {
		return cfg
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	masked := make([]any, len(list))
	for i, it := range list {
		e, ok := it.(map[string]any)
		if !ok {
			masked[i] = it
			continue
		}
		ce := make(map[string]any, len(e))
		for k, v := range e {
			ce[k] = v
		}
		if vars, ok := e["variables"].(map[string]any); ok {
			ce["variables"] = maskVars(vars, secret[entryScriptID(e)])
		}
		masked[i] = ce
	}
	out["scripts"] = masked
	return out
}

// maskConfigs masks several configs (own, effective, parent's) with one lookup of the scripts they name.
func (m *module) maskConfigs(ctx context.Context, cfgs ...map[string]any) []map[string]any {
	secret, err := m.configSecretNames(ctx, cfgs...)
	if err != nil {
		slog.Warn("look up secret script variables", "err", err)
		secret = map[int64]map[string]bool{}
	}
	out := make([]map[string]any, len(cfgs))
	for i, c := range cfgs {
		out[i] = maskConfig(c, secret)
	}
	return out
}

// sealConfig prepares a policy config from a client for storage, in place: in each scheduled script entry the
// placeholder becomes the stored value of the same entry id and variable (this policy's stored config first, then
// the parent's effective config, for an inherited entry being overridden), and plain secret values are sealed.
func (m *module) sealConfig(ctx context.Context, cfg map[string]any, stored ...map[string]any) error {
	entries := scriptEntries(cfg)
	if len(entries) == 0 {
		return nil
	}
	secret, err := m.configSecretNames(ctx, cfg)
	if err != nil {
		return err
	}
	storedVars := func(entryID string) []map[string]any {
		var out []map[string]any
		for _, st := range stored {
			for _, e := range scriptEntries(st) {
				if id, _ := e["id"].(string); id == entryID {
					if vars, ok := e["variables"].(map[string]any); ok {
						out = append(out, vars)
					}
				}
			}
		}
		return out
	}
	for _, e := range entries {
		vars, ok := e["variables"].(map[string]any)
		if !ok {
			continue
		}
		id, _ := e["id"].(string)
		sealed, err := m.sealVars(vars, secret[entryScriptID(e)], storedVars(id)...)
		if err != nil {
			return err
		}
		e["variables"] = sealed
	}
	return nil
}

// openPayloadVariables opens the sealed variable values of a script job's payload, just before it is sent to the
// agent. Only the variables its script declares secret are opened (secret; nil for an ad hoc job, which has none).
// Any other sealed value (the variable was renamed or is no longer secret since the job was queued), and one that does
// not open (the master key changed), is an unsendable: the script must not run with an empty password or key.
func (m *module) openPayloadVariables(payload json.RawMessage, secret map[string]bool) (json.RawMessage, error) {
	var p map[string]json.RawMessage
	if json.Unmarshal(payload, &p) != nil || p == nil {
		return payload, nil
	}
	raw, ok := p["variables"]
	if !ok {
		return payload, nil
	}
	var vars map[string]string
	if json.Unmarshal(raw, &vars) != nil {
		return payload, nil
	}
	changed := false
	for _, k := range slices.Sorted(maps.Keys(vars)) {
		if !sealedLike(vars[k]) {
			continue
		}
		if !secret[k] {
			return nil, unsendable("the value of " + k + " could not be read: the script no longer has a secret variable of that name")
		}
		plain, err := "", errors.New("unknown format")
		if isSealed(vars[k]) {
			plain, err = m.openValue(vars[k])
		}
		if err != nil {
			slog.Warn("open a sealed script variable", "variable", k, "err", err)
			return nil, unsendable("the value of " + k + " could not be read; enter it again where it is set (the script, task, or policy)")
		}
		vars[k] = plain
		changed = true
	}
	if !changed {
		return payload, nil
	}
	b, err := json.Marshal(vars)
	if err != nil {
		return nil, err
	}
	p["variables"] = b
	return json.Marshal(p)
}

// sealStoredScriptSecrets seals the plain-text values of secret variables stored before sealing existed, in
// scheduled tasks, script defaults, and policy configs. It runs once at startup and is safe to repeat (sealed values are skipped, and
// a row edited meanwhile is left for the next start).
func (m *module) sealStoredScriptSecrets(ctx context.Context) {
	type taskRow struct {
		id, scriptID int64
		vars         map[string]any
		raw          []byte
	}
	var tasks []taskRow
	rows, err := m.a.DB.Query(ctx, `select id, script_id, variables from scheduled_tasks where variables is not null and variables <> '{}'::jsonb`)
	if err != nil {
		slog.Warn("seal stored script secrets: tasks", "err", err)
		return
	}
	for rows.Next() {
		var t taskRow
		if rows.Scan(&t.id, &t.scriptID, &t.raw) == nil && json.Unmarshal(t.raw, &t.vars) == nil {
			tasks = append(tasks, t)
		}
	}
	rows.Close()
	ids := make([]int64, 0, len(tasks))
	for _, t := range tasks {
		ids = append(ids, t.scriptID)
	}
	secret, err := m.secretVarNames(ctx, ids)
	if err != nil {
		slog.Warn("seal stored script secrets: scripts", "err", err)
		return
	}
	for _, t := range tasks {
		sealed, err := m.sealVars(t.vars, secret[t.scriptID])
		if err != nil {
			slog.Warn("seal stored script secrets: task", "task", t.id, "err", err)
			continue
		}
		b, _ := json.Marshal(sealed)
		if string(b) == string(t.raw) || jsonEqual(b, t.raw) {
			continue
		}
		if _, err := m.a.DB.Exec(ctx, `update scheduled_tasks set variables = $2::text::jsonb where id = $1 and variables = $3::text::jsonb`,
			t.id, string(b), string(t.raw)); err != nil {
			slog.Warn("seal stored script secrets: task", "task", t.id, "err", err)
		}
	}

	// Defaults of secret script variables saved before they were sealed (review A2-08).
	type scriptRowRaw struct {
		id  int64
		raw []byte
	}
	var scripts []scriptRowRaw
	rows, err = m.a.DB.Query(ctx, `select id, variables from scripts where variables @> '[{"type": "secret"}]'::jsonb`)
	if err != nil {
		slog.Warn("seal stored script secrets: scripts", "err", err)
		return
	}
	for rows.Next() {
		var s scriptRowRaw
		if rows.Scan(&s.id, &s.raw) == nil {
			scripts = append(scripts, s)
		}
	}
	rows.Close()
	for _, s := range scripts {
		var vars []scriptVar
		if json.Unmarshal(s.raw, &vars) != nil {
			continue
		}
		changed := false
		for i := range vars {
			if vars[i].Type == "secret" && vars[i].Default != "" && !isSealed(vars[i].Default) {
				sealed, err := m.sealValue(vars[i].Default)
				if err != nil {
					slog.Warn("seal stored script secrets: script default", "script", s.id, "err", err)
					continue
				}
				vars[i].Default, changed = sealed, true
			}
		}
		if !changed {
			continue
		}
		b, _ := json.Marshal(vars)
		if _, err := m.a.DB.Exec(ctx, `update scripts set variables = $2::text::jsonb where id = $1 and variables = $3::text::jsonb`,
			s.id, string(b), string(s.raw)); err != nil {
			slog.Warn("seal stored script secrets: script default", "script", s.id, "err", err)
		}
	}

	type policyRow struct {
		id  int64
		raw []byte
	}
	var policies []policyRow
	rows, err = m.a.DB.Query(ctx, `select id, config from policies where jsonb_typeof(config -> 'scripts') = 'array' and jsonb_array_length(config -> 'scripts') > 0`)
	if err != nil {
		slog.Warn("seal stored script secrets: policies", "err", err)
		return
	}
	for rows.Next() {
		var p policyRow
		if rows.Scan(&p.id, &p.raw) == nil {
			policies = append(policies, p)
		}
	}
	rows.Close()
	for _, p := range policies {
		var cfg map[string]any
		if json.Unmarshal(p.raw, &cfg) != nil {
			continue
		}
		if err := m.sealConfig(ctx, cfg); err != nil {
			slog.Warn("seal stored script secrets: policy", "policy", p.id, "err", err)
			continue
		}
		b, _ := json.Marshal(cfg)
		if jsonEqual(b, p.raw) {
			continue
		}
		if _, err := m.a.DB.Exec(ctx, `update policies set config = $2::text::jsonb where id = $1 and config = $3::text::jsonb`,
			p.id, string(b), string(p.raw)); err != nil {
			slog.Warn("seal stored script secrets: policy", "policy", p.id, "err", err)
		}
	}
}

// jsonEqual compares two JSON documents by content.
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return string(xa) == string(ya)
}

// sealPolicyInput seals the secret variables of a policy config being saved. The placeholder resolves to this
// policy's stored config first, then to its parent's effective config (the new parent, then the current one), which
// is where an inherited entry being overridden keeps its value. id is 0 for a new policy.
func (m *module) sealPolicyInput(ctx context.Context, id int64, newParent *int64, clearParent bool, cfg map[string]any) error {
	_ = clearParent // a cleared parent still resolves placeholders of entries copied from it before the save
	for _, e := range scriptEntries(cfg) {
		if vars, ok := e["variables"].(map[string]any); ok {
			if err := refuseSealedInput(vars); err != nil {
				return err
			}
		}
	}
	var stored []map[string]any
	var parents []int64
	if newParent != nil {
		parents = append(parents, *newParent)
	}
	if id > 0 {
		var raw []byte
		var pid *int64
		if err := m.a.DB.QueryRow(ctx, `select config, parent_id from policies where id = $1`, id).Scan(&raw, &pid); err == nil {
			var own map[string]any
			if json.Unmarshal(raw, &own) == nil {
				stored = append(stored, own)
			}
			if pid != nil && (newParent == nil || *newParent != *pid) {
				parents = append(parents, *pid)
			}
		}
	}
	for _, pid := range parents {
		if ep, err := m.effectiveByID(ctx, pid); err == nil {
			stored = append(stored, ep.Raw)
		}
	}
	return m.sealConfig(ctx, cfg, stored...)
}
