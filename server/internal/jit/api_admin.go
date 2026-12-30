package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

func withID(r *http.Request, id int64) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", strconv.FormatInt(id, 10))
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

// ---------------------------------------------------------------- guardrails

// GET /jit/guardrails[?device_id=]: every guardrail row the technician can see, and the effective result for a device.
func (m *module) getGuardrails(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	wh := &where{}
	wh.scoped(r, "g.client_id", true)
	items, err := m.a.QueryMaps(ctx, `select g.id, g.scope_type, g.scope_id, g.client_id, c.name as client_name,
			case g.scope_type when 'folder' then (select name from device_folders where id = g.scope_id)
				when 'device' then (select coalesce(display_name, hostname) from devices where id = g.scope_id) end as scope_name,
			g.body as guardrails, g.updated_by, g.updated_at
		from jit_guardrails g left join clients c on c.id = g.client_id where `+wh.sql()+` order by g.scope_type <> 'global', g.client_id, g.scope_id`, wh.args...)
	if err != nil {
		return err
	}
	out := map[string]any{"items": items, "total": len(items),
		"defaults": EffectiveGuardrails{RequireScan: true, DenyUnsignedAuto: true}}
	if id, ok := httpx.QInt64(r, "device_id"); ok {
		d, err := m.loadDevice(ctx, id)
		if err == nil && auth.From(ctx).ClientAllowed(d.ClientID) {
			if cfg, err := m.loadConfig(ctx, d); err == nil {
				out["effective"] = cfg.Guard
			}
		}
	}
	httpx.OK(w, out)
	return nil
}

// PUT /jit/guardrails {scope_type, scope_id, guardrails}
func (m *module) putGuardrails(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ScopeType  string          `json:"scope_type"`
		ScopeID    int64           `json:"scope_id"`
		Guardrails json.RawMessage `json:"guardrails"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	// Guardrails bound what rules may allow: changed by a person signed in to the portal (D21, review A2-34).
	if err := humanTech(auth.From(r.Context()), false); err != nil {
		return err
	}
	if in.ScopeType == "global" {
		in.ScopeID = 0
	}
	var g Guardrails
	dec := json.NewDecoder(strings.NewReader(string(in.Guardrails)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return httpx.BadRequest("guardrails: " + err.Error())
	}
	ctx := r.Context()
	cid, err := m.scopeClient(ctx, in.ScopeType, in.ScopeID)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	if err := canScope(u, cid); err != nil {
		return err
	}
	// Only administrators loosen guardrails, as with settings.
	if !u.IsAdmin() {
		var oldRaw []byte
		_ = m.a.DB.QueryRow(ctx, `select body from jit_guardrails where scope_type = $1 and scope_id = $2`, in.ScopeType, in.ScopeID).Scan(&oldRaw)
		var old Guardrails
		_ = json.Unmarshal(oldRaw, &old)
		if k := guardrailsLoosened(in.ScopeType == "global", old, g); k != "" {
			return httpx.Forbidden("only an administrator can loosen " + k)
		}
	}
	body, _ := json.Marshal(g)
	if _, err := m.a.DB.Exec(ctx, `insert into jit_guardrails(scope_type, scope_id, client_id, body, updated_by) values($1, $2, $3, $4, $5)
		on conflict (scope_type, scope_id) do update set body = excluded.body, updated_by = excluded.updated_by, updated_at = now()`,
		in.ScopeType, in.ScopeID, cid, body, u.ID); err != nil {
		return err
	}
	m.a.Audit(r, "jit.guardrails", "jit_guardrails", fmt.Sprintf("%s:%d", in.ScopeType, in.ScopeID), deref(cid), "Changed admin access guardrails: "+string(body))
	m.event(ctx, 0, deref(cid), 0, "guardrails.changed", techActor(u), map[string]any{"scope_type": in.ScopeType, "scope_id": in.ScopeID, "guardrails": g})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	return m.getGuardrails(w, r)
}

// guardrailsLoosened returns the first guardrail the change makes less strict at this level, or "". At the global level
// the effective values (defaults included) are compared; at narrower levels a restriction that was on may not be turned
// off, and offline_allow_vm may not be turned on.
func guardrailsLoosened(global bool, old, next Guardrails) string {
	if global {
		a, b := combineGuardrails(old, nil), combineGuardrails(next, nil)
		switch {
		case a.RequireScan && !b.RequireScan:
			return "require_scan"
		case a.DenyOnScanUnavailable && !b.DenyOnScanUnavailable:
			return "deny_on_scan_unavailable"
		case a.DenyUnsignedAuto && !b.DenyUnsignedAuto:
			return "deny_unsigned_auto"
		case a.RequireStrictDescendants && !b.RequireStrictDescendants:
			return "require_strict_descendants"
		case !a.OfflineAllowVM && b.OfflineAllowVM:
			return "offline_allow_vm"
		}
		return ""
	}
	on := func(p *bool) bool { return p != nil && *p }
	switch {
	case on(old.RequireScan) && !on(next.RequireScan):
		return "require_scan"
	case on(old.DenyOnScanUnavailable) && !on(next.DenyOnScanUnavailable):
		return "deny_on_scan_unavailable"
	case on(old.DenyUnsignedAuto) && !on(next.DenyUnsignedAuto):
		return "deny_unsigned_auto"
	case on(old.RequireStrictDescendants) && !on(next.RequireStrictDescendants):
		return "require_strict_descendants"
	case !on(old.OfflineAllowVM) && on(next.OfflineAllowVM):
		return "offline_allow_vm"
	// Removing an explicit "not on virtual machines" lets a broader level's allowance through.
	case old.OfflineAllowVM != nil && !*old.OfflineAllowVM && next.OfflineAllowVM == nil:
		return "offline_allow_vm"
	}
	return ""
}

// ---------------------------------------------------------------- settings

// GET /jit/settings[?client_id=]
func (m *module) getSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var globalRaw []byte
	_ = m.a.DB.QueryRow(ctx, `select body from jit_settings where client_id is null`).Scan(&globalRaw)
	out := map[string]any{"global": json.RawMessage(nonEmpty(string(globalRaw), "{}")), "defaults": defaultSettings(), "limits": limitsJSON()}
	cid, ok := httpx.QInt64(r, "client_id")
	if ok {
		var raw []byte
		err := m.a.DB.QueryRow(ctx, `select body from jit_settings where client_id = $1`, cid).Scan(&raw)
		if err == nil {
			out["client"] = json.RawMessage(raw)
		} else {
			out["client"] = nil
		}
	}
	eff, err := m.loadSettings(ctx, cid)
	if err != nil {
		return err
	}
	out["effective"] = eff
	httpx.OK(w, out)
	return nil
}

func limitsJSON() map[string]any {
	out := map[string]any{}
	for k, l := range settingLimits {
		out[k] = map[string]any{"min": l.min, "max": l.max, "stricter": map[int]string{-1: "lower", 1: "higher"}[l.tighten]}
	}
	for _, k := range presenceKeys {
		out[k] = map[string]any{"min": presenceSettingLimit.min, "max": presenceSettingLimit.max, "stricter": "lower", "off": 0}
	}
	return out
}

// looseningBools are settings whose true value is less strict.
var looseningBools = []string{"qr_login", "techmode", "techmode_convenience_ok", "native_other_providers"}

// PUT /jit/settings {client_id, settings}. The submitted keys are merged into that level's stored values (a key sent as
// null is removed, so it inherits again). Administrators may set anything within the hard limits; for anyone else the
// effective settings after the change are compared with those before, key by key, and nothing may get looser.
func (m *module) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ClientID *int64                     `json:"client_id"`
		Settings map[string]json.RawMessage `json:"settings"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	// The settings include how long access lasts and what needs a second person: changed by a person signed in to the
	// portal (D21, review A2-34).
	if err := humanTech(u, false); err != nil {
		return err
	}
	if err := canScope(u, in.ClientID); err != nil {
		return err
	}
	known := map[string]bool{}
	{
		b, _ := json.Marshal(defaultSettings())
		var keys map[string]any
		_ = json.Unmarshal(b, &keys)
		for k := range keys {
			known[k] = true
		}
	}
	for k, raw := range in.Settings {
		if !known[k] {
			return httpx.BadRequest("unknown setting " + clip(k, 40))
		}
		if string(raw) == "null" {
			continue
		}
		if why := validSetting(k, raw); why != "" {
			return httpx.BadRequest(why)
		}
		if l, ok := settingLimits[k]; ok {
			var v int
			if json.Unmarshal(raw, &v) != nil {
				return httpx.BadRequest(k + " must be a whole number")
			}
			if v < l.min || v > l.max {
				return httpx.BadRequest(fmt.Sprintf("%s must be between %d and %d", k, l.min, l.max))
			}
		}
	}
	var globalRaw, clientRaw []byte
	_ = m.a.DB.QueryRow(ctx, `select body from jit_settings where client_id is null`).Scan(&globalRaw)
	if in.ClientID != nil {
		_ = m.a.DB.QueryRow(ctx, `select body from jit_settings where client_id = $1`, *in.ClientID).Scan(&clientRaw)
	}
	stored := globalRaw
	if in.ClientID != nil {
		stored = clientRaw
	}
	merged := map[string]json.RawMessage{}
	if len(stored) > 0 {
		if err := json.Unmarshal(stored, &merged); err != nil {
			// A level that is not a JSON object (only a write outside the API makes one) cannot be merged into (review
			// W1T3-N8). An administrator's save replaces it with the keys sent; anyone else is refused, as for settings
			// that do not load.
			if !u.IsAdmin() {
				return errConflict("the stored settings cannot be read (they are not a JSON object); an administrator must save them", "settings_unreadable")
			}
			merged = map[string]json.RawMessage{}
		}
	}
	for k, raw := range in.Settings {
		if string(raw) == "null" {
			delete(merged, k)
		} else {
			merged[k] = raw
		}
	}
	body, _ := json.Marshal(merged)
	before, err := settingsFrom(globalRaw, clientRaw)
	if err != nil && !u.IsAdmin() {
		return errConflict("the stored settings cannot be read ("+err.Error()+"); an administrator must save them", "settings_unreadable")
	}
	afterGlobal, afterClient := globalRaw, clientRaw
	if in.ClientID != nil {
		afterClient = body
	} else {
		afterGlobal = body
	}
	after, err := settingsFrom(afterGlobal, afterClient)
	if err != nil {
		return httpx.BadRequest("settings: " + err.Error())
	}
	if !u.IsAdmin() {
		if k := loosened(before, after); k != "" {
			return httpx.Forbidden("only an administrator can loosen " + k)
		}
	}
	if _, err := m.a.DB.Exec(ctx, `insert into jit_settings(client_id, body, updated_by) values($1, $2, $3)
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body, updated_by = excluded.updated_by, updated_at = now()`,
		in.ClientID, body, u.ID); err != nil {
		return err
	}
	m.a.Audit(r, "jit.settings", "jit_settings", "", deref(in.ClientID), "Changed admin access settings")
	m.event(ctx, 0, deref(in.ClientID), 0, "settings.changed", techActor(u), map[string]any{"client_id": in.ClientID, "settings": in.Settings})
	if err := m.markDirty(deref(in.ClientID)); err != nil {
		return err
	}
	q := r.URL.Query()
	if in.ClientID != nil {
		q.Set("client_id", strconv.FormatInt(*in.ClientID, 10))
	}
	r.URL.RawQuery = q.Encode()
	return m.getSettings(w, r)
}

// settingsFrom computes effective settings from the stored global and client bodies, broad to narrow. Each level
// replaces the values it sets, except route_overrides, which add up: a narrower level cannot remove an override.
func settingsFrom(bodies ...[]byte) (Settings, error) {
	s := defaultSettings()
	overrides := []wire.RouteOverride{}
	for _, b := range bodies {
		if len(b) == 0 {
			continue
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return s, err
		}
		var level struct {
			RouteOverrides []wire.RouteOverride `json:"route_overrides"`
		}
		if err := json.Unmarshal(b, &level); err != nil {
			return s, err
		}
		overrides = append(overrides, level.RouteOverrides...)
	}
	s.RouteOverrides = overrides
	s.clamp()
	return s, nil
}

// loosened returns the first setting that is less strict in after than in before, or "".
func loosened(before, after Settings) string {
	toMap := func(s Settings) map[string]any {
		b, _ := json.Marshal(s)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	bm, am := toMap(before), toMap(after)
	keys := make([]string, 0, len(settingLimits))
	for k := range settingLimits {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		l := settingLimits[k]
		b, a := bm[k].(float64), am[k].(float64)
		if (l.tighten < 0 && a > b) || (l.tighten > 0 && a < b) {
			return k
		}
	}
	for _, k := range looseningBools {
		if am[k] == true && bm[k] != true {
			return k
		}
	}
	for _, k := range presenceKeys {
		b, a := bm[k].(float64), am[k].(float64)
		if b != 0 && (a == 0 || a > b) {
			return k
		}
	}
	if before.NativeUnidentified == wire.NativeUnidentifiedDeny && after.NativeUnidentified != wire.NativeUnidentifiedDeny {
		return "native_unidentified"
	}
	if before.NativeDisplayed == wire.NativeDisplayedDeny && after.NativeDisplayed != wire.NativeDisplayedDeny {
		return "native_displayed"
	}
	if before.NativeAutoContinue != wire.NativeAutoContinueOn && after.NativeAutoContinue == wire.NativeAutoContinueOn {
		return "native_auto_continue"
	}
	// Removing an override turns a route back on.
	for _, o := range before.RouteOverrides {
		if !slices.ContainsFunc(after.RouteOverrides, func(x wire.RouteOverride) bool { return sameOverride(o, x) }) {
			return "route_overrides"
		}
	}
	return ""
}

// sameOverride compares two route overrides by route and bounds.
func sameOverride(a, b wire.RouteOverride) bool {
	return a.Route == b.Route && derefS(a.MinBuild) == derefS(b.MinBuild) && derefS(a.MaxBuild) == derefS(b.MaxBuild)
}

// validSetting checks one submitted value of a setting that is not a plain whole number in settingLimits.
func validSetting(k string, raw json.RawMessage) string {
	str := func(allowed ...string) string {
		var v string
		if json.Unmarshal(raw, &v) != nil || !slices.Contains(allowed, v) {
			return k + " must be " + strings.Join(allowed, " or ")
		}
		return ""
	}
	switch k {
	case "native_unidentified":
		return str("deny", "technician")
	case "native_displayed":
		return str("technician", "deny")
	case "native_auto_continue":
		return str("off", "on")
	case "presence_loss_close_techmode_s", "presence_loss_close_login_s":
		var v int
		if json.Unmarshal(raw, &v) != nil || (v != 0 && (v < presenceSettingLimit.min || v > presenceSettingLimit.max)) {
			return fmt.Sprintf("%s must be 0 (off) or between %d and %d", k, presenceSettingLimit.min, presenceSettingLimit.max)
		}
	case "route_overrides":
		var list []wire.RouteOverride
		if err := json.Unmarshal(raw, &list); err != nil {
			return "route_overrides must be a list of {route, min_build, max_build, reason}"
		}
		if len(list) > 32 {
			return "route_overrides holds at most 32 entries"
		}
		for _, o := range list {
			if why := validOverride(o); why != "" {
				return why
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- catalog

const catalogRow = `i.id, ('c-' || i.id) as item_id, i.client_id, c.name as client_name, i.kind, i.title, i.adapter, i.allowed, i.auto,
	i.techmode_only, i.enabled, i.revision, i.created_by, i.created_at, i.updated_at,
	case when i.client_id is null then 'global' else 'client' end as scope, ` + categorySQL + ` as category,
	case when i.kind = 'app' then 'managed_launch' else 'fixed_task' end as route`

// GET /jit/catalog
func (m *module) listCatalog(w http.ResponseWriter, r *http.Request) error {
	wh := &where{}
	wh.scopedGlobal(r, "i.client_id")
	if k := r.URL.Query().Get("kind"); k != "" {
		wh.add("i.kind = ?", k)
	}
	if cats := csv(r, "category"); len(cats) > 0 {
		wh.add("("+categorySQL+") = any(?)", cats)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		like := likePattern(q)
		wh.add("(i.title ilike ? or coalesce(i.adapter, '') ilike ? or coalesce(i.allowed->>'path', '') ilike ? or i.allowed->>'sha256' = lower(?) or ('c-' || i.id) = ?)",
			like, like, like, q, q)
	}
	return m.list(w, r, catalogRow, `jit_catalog_items i left join clients c on c.id = i.client_id`, wh,
		sortClause(r, map[string]string{"title": "i.title", "updated_at": "i.updated_at"}, "i.title"))
}

// GET /jit/catalog/{id}
func (m *module) getCatalog(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	wh := &where{}
	wh.scoped(r, "i.client_id", true)
	wh.add("i.id = ?", id)
	row, err := m.a.QueryMap(r.Context(), `select `+catalogRow+` from jit_catalog_items i left join clients c on c.id = i.client_id where `+wh.sql(), wh.args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("catalog item")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /jit/catalog, PUT /jit/catalog/{id}
func (m *module) saveCatalog(w http.ResponseWriter, r *http.Request) error {
	var in catalogInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := canScope(u, in.ClientID); err != nil {
		return err
	}
	sum, _ := in.Allowed["sha256"].(string)
	in.Auto = false // D-a: an item approves nothing by itself
	allowed, _ := json.Marshal(in.Allowed)
	enabled := in.Enabled == nil || *in.Enabled
	after := catalogItem{Kind: in.Kind, ClientID: in.ClientID, TechmodeOnly: in.TechmodeOnly}
	if in.Adapter != nil {
		after.Adapter = *in.Adapter
	}
	_ = json.Unmarshal(allowed, &after.Allowed)
	var id int64
	var oldClient *int64
	creating := chi.URLParam(r, "id") == ""
	if !creating {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
	}
	itemID := func() string { return fmt.Sprintf("c-%d", id) }
	canPublish := u.Can("jit.publish")
	// What the change did, read and written in one transaction so the effects below never depend on a later read.
	var changedWhy string
	var named, clones []itemGuard
	refused := ""
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var err error
		if !creating {
			var before catalogItem
			var raw []byte
			var wasEnabled bool
			if err := tx.QueryRow(ctx, `select client_id, kind, coalesce(adapter, ''), allowed, techmode_only, enabled from jit_catalog_items
				where id = $1 for update`, id).Scan(&before.ClientID, &before.Kind, &before.Adapter, &raw, &before.TechmodeOnly, &wasEnabled); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return httpx.NotFound("catalog item")
				}
				return err
			}
			if err := canScope(u, before.ClientID); err != nil {
				return err
			}
			_ = json.Unmarshal(raw, &before.Allowed)
			oldClient = before.ClientID
			switch {
			case before.contentHash() != after.contentHash():
				changedWhy = "was edited"
			case wasEnabled && !enabled:
				changedWhy = "was disabled"
			}
			if changedWhy != "" {
				if named, err = rulesNaming(ctx, tx, itemID(), restrictiveActions); err != nil {
					return err
				}
				if len(named) > 0 && !canPublish {
					refused = fmt.Sprintf("catalog item %s is named by %s: changing what it holds or disabling it needs the publish permission", itemID(), named[0].describe())
					return nil
				}
			}
		}
		// Another item with the same content as one a deny or security review rule names would sidestep that rule.
		if creating || changedWhy == "was edited" {
			if clones, err = sameContentGuards(ctx, tx, id, after); err != nil {
				return err
			}
		}
		if len(clones) > 0 && !canPublish {
			refused = fmt.Sprintf("this item holds the same content as catalog item %s, which %s names: saving it needs the publish permission",
				clones[0].ItemID, clones[0].describe())
			return nil
		}
		// An item that would make a bundle too large to send is refused (bundle_size.go): measured before and after.
		var size *sizeCheck
		if enabled {
			if size, err = m.bundleCheck(ctx, tx, deref(in.ClientID)); err != nil {
				return err
			}
		}
		if creating {
			err = tx.QueryRow(ctx, `insert into jit_catalog_items(client_id, kind, title, adapter, allowed, auto, techmode_only, enabled, created_by)
				values($1, $2, $3, $4, $5, $6, $7, $8, $9) returning id`, in.ClientID, in.Kind, in.Title, in.Adapter, allowed, in.Auto, in.TechmodeOnly,
				enabled, u.ID).Scan(&id)
		} else {
			_, err = tx.Exec(ctx, `update jit_catalog_items set client_id = $2, kind = $3, title = $4, adapter = $5, allowed = $6, auto = $7,
				techmode_only = $8, enabled = $9, revision = revision + 1, updated_at = now() where id = $1`,
				id, in.ClientID, in.Kind, in.Title, in.Adapter, allowed, in.Auto, in.TechmodeOnly, enabled)
		}
		if err != nil || !enabled {
			return err
		}
		return size.fits(ctx, tx)
	})
	if err != nil {
		return err
	}
	if refused != "" {
		target := "a new item"
		if !creating {
			target = itemID()
		}
		m.reportGuards(r, append(named, clones...), target, "was refused: "+refused, false)
		return httpx.Forbidden(refused)
	}
	if changedWhy != "" {
		m.itemChanged(r, itemID(), in.ClientID, changedWhy)
	}
	if len(clones) > 0 {
		m.reportGuards(r, clones, itemID(), "was saved with the same content as an item the rule names", true)
	}
	m.a.Audit(r, "jit.catalog_save", "jit_catalog_item", id, deref(in.ClientID), "Saved admin access catalog item "+in.Title)
	if sum != "" {
		if enabled {
			m.lookupLater(ctx, []string{sum}, false) // enabled items now, in the normal lane; disabled ones wait for the daily refresh
		}
	}
	m.event(ctx, 0, deref(in.ClientID), 0, "catalog.saved", techActor(u), map[string]any{"item_id": fmt.Sprintf("c-%d", id), "kind": in.Kind,
		"adapter": in.Adapter, "allowed": in.Allowed, "auto": in.Auto})
	// Both sides change: the old client's devices lose the item, the new client's gain it (every device when either
	// side is global).
	switch {
	case in.ClientID == nil || (!creating && oldClient == nil):
		err = m.markDirty(0)
	default:
		err = m.markDirty(*in.ClientID)
		if oldClient != nil && *oldClient != *in.ClientID {
			err = errors.Join(err, m.markDirty(*oldClient))
		}
	}
	if err != nil {
		return err
	}
	return m.getCatalog(w, withID(r, id))
}

// DELETE /jit/catalog/{id}
func (m *module) deleteCatalog(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var cid *int64
	var title string
	itemID := fmt.Sprintf("c-%d", id)
	var named []itemGuard
	refused := ""
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select client_id, title from jit_catalog_items where id = $1 for update`, id).Scan(&cid, &title); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("catalog item")
			}
			return err
		}
		if err := canScope(u, cid); err != nil {
			return err
		}
		var err error
		if named, err = rulesNaming(ctx, tx, itemID, restrictiveActions); err != nil {
			return err
		}
		if len(named) > 0 && !u.Can("jit.publish") {
			refused = fmt.Sprintf("catalog item %s is named by %s: deleting it needs the publish permission", itemID, named[0].describe())
			return nil
		}
		_, err = tx.Exec(ctx, `delete from jit_catalog_items where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	if refused != "" {
		m.reportGuards(r, named, itemID, "was refused: "+refused, false)
		return httpx.Forbidden(refused)
	}
	m.a.Audit(r, "jit.catalog_delete", "jit_catalog_item", id, deref(cid), "Deleted admin access catalog item "+title)
	m.itemChanged(r, fmt.Sprintf("c-%d", id), cid, "was deleted")
	m.event(ctx, 0, deref(cid), 0, "catalog.deleted", techActor(u), map[string]any{"item_id": fmt.Sprintf("c-%d", id)})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"id": id, "deleted": true})
	return nil
}

// ---------------------------------------------------------------- blocklist

// GET /jit/blocklist: deny-elevation profiles with their entries.
func (m *module) getBlocklist(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	wh := &where{}
	wh.scopedGlobal(r, "p.client_id")
	profiles, err := m.a.QueryMaps(ctx, `select p.id, p.client_id, c.name as client_name, p.name, p.description, p.enforcement, p.enabled, p.builtin,
			p.created_at, p.updated_at, case when p.client_id is null then 'global' else 'client' end as scope
		from jit_blocklist_profiles p left join clients c on c.id = p.client_id where `+wh.sql()+` order by p.builtin desc, p.id`, wh.args...)
	if err != nil {
		return err
	}
	for _, p := range profiles {
		if p["entries"], err = m.a.QueryMaps(ctx, `select id, revision, category, match, user_message, note, placeholder, enabled, created_at, updated_at
			from jit_blocklist_entries where profile_id = $1 order by id`, p["id"]); err != nil {
			return err
		}
	}
	blocked, err := m.a.QueryMaps(ctx, `select b.id, b.client_id, b.sha256, b.reason, b.created_by, u.name as created_by_name, b.created_at,
			case when b.client_id is null then 'global' else 'client' end as scope
		from jit_blocked_digests b left join users u on u.id = b.created_by where `+strings.ReplaceAll(wh.sql(), "p.client_id", "b.client_id")+` order by b.id desc`, wh.args...)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": profiles, "total": len(profiles), "blocked_digests": blocked,
		"note": "Deny elevation refuses administrator rights through admin access. It does not block the program from running."})
	return nil
}

// POST /jit/blocklist/profiles, PUT /jit/blocklist/profiles/{id}
func (m *module) saveProfile(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ClientID    *int64 `json:"client_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Name, in.Description = clip(in.Name, 200), clip(in.Description, 2000)
	if in.Name == "" {
		return httpx.BadRequest("name is required")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	var cid *int64
	if chi.URLParam(r, "id") == "" {
		if err := canScope(u, in.ClientID); err != nil {
			return err
		}
		cid = in.ClientID
		if err := m.a.DB.QueryRow(ctx, `insert into jit_blocklist_profiles(client_id, name, description, enabled) values($1, $2, $3, $4) returning id`,
			in.ClientID, in.Name, in.Description, enabled).Scan(&id); err != nil {
			return err
		}
		// A new profile holds no entries yet: nothing to check.
	} else {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
		if err := m.a.DB.QueryRow(ctx, `select client_id from jit_blocklist_profiles where id = $1`, id).Scan(&cid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("profile")
			}
			return err
		}
		if err := canScope(u, cid); err != nil {
			return err
		}
		// Enabling a profile adds its entries to the hard denies: refused when that makes a bundle too large to send
		// (bundle_size.go).
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var size *sizeCheck
			if enabled {
				var err error
				if size, err = m.bundleCheck(ctx, tx, deref(cid)); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `update jit_blocklist_profiles set name = $2, description = $3, enabled = $4, updated_at = now() where id = $1`,
				id, in.Name, in.Description, enabled); err != nil || !enabled {
				return err
			}
			return size.fits(ctx, tx)
		}); err != nil {
			return err
		}
	}
	m.a.Audit(r, "jit.blocklist_profile", "jit_blocklist_profile", id, deref(cid), fmt.Sprintf("Saved deny-elevation profile %s (enabled %v)", in.Name, enabled))
	m.event(ctx, 0, deref(cid), 0, "blocklist.profile_saved", techActor(u), map[string]any{"profile_id": id, "enabled": enabled})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	return m.getBlocklist(w, r)
}

// POST /jit/blocklist/profiles/{id}/entries, PUT /jit/blocklist/entries/{id}
func (m *module) saveEntry(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ProfileID   int64     `json:"profile_id"`
		Category    string    `json:"category"`
		Match       denyMatch `json:"match"`
		UserMessage string    `json:"user_message"`
		Note        string    `json:"note"`
		Enabled     *bool     `json:"enabled"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Category, in.UserMessage, in.Note = clip(in.Category, 64), clip(in.UserMessage, 1000), clip(in.Note, 2000)
	if in.Category == "" {
		return httpx.BadRequest("category is required")
	}
	in.Match.SHA256, in.Match.SignerSubjectSHA256 = lower(in.Match.SHA256), lower(in.Match.SignerSubjectSHA256)
	for i := range in.Match.OriginalFilename {
		in.Match.OriginalFilename[i] = strings.ToLower(clip(in.Match.OriginalFilename[i], 260))
	}
	if !in.Match.valid() {
		return httpx.BadRequest("match needs sha256 digests, or original_filename together with signer_subject_sha256: never the on-disk name alone")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	enabled := in.Enabled == nil || *in.Enabled
	match, _ := json.Marshal(in.Match)
	var cid *int64
	var id int64
	if strings.HasSuffix(r.URL.Path, "/entries") {
		profileID := in.ProfileID
		if chi.URLParam(r, "id") != "" {
			var err error
			if profileID, err = httpx.ID(r, "id"); err != nil {
				return err
			}
		}
		if profileID <= 0 {
			return httpx.BadRequest("profile_id is required")
		}
		if err := m.a.DB.QueryRow(ctx, `select client_id from jit_blocklist_profiles where id = $1`, profileID).Scan(&cid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("profile")
			}
			return err
		}
		if err := canScope(u, cid); err != nil {
			return err
		}
		// An entry that would make a bundle too large to send is refused (bundle_size.go).
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var size *sizeCheck
			if enabled {
				var err error
				if size, err = m.bundleCheck(ctx, tx, deref(cid)); err != nil {
					return err
				}
			}
			if err := tx.QueryRow(ctx, `insert into jit_blocklist_entries(profile_id, category, match, user_message, note, enabled)
				values($1, $2, $3, $4, $5, $6) returning id`, profileID, in.Category, match, in.UserMessage, in.Note, enabled).Scan(&id); err != nil || !enabled {
				return err
			}
			return size.fits(ctx, tx)
		}); err != nil {
			return err
		}
	} else {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
		if err := m.a.DB.QueryRow(ctx, `select p.client_id from jit_blocklist_entries e join jit_blocklist_profiles p on p.id = e.profile_id where e.id = $1`, id).
			Scan(&cid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("entry")
			}
			return err
		}
		if err := canScope(u, cid); err != nil {
			return err
		}
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var size *sizeCheck
			if enabled {
				var err error
				if size, err = m.bundleCheck(ctx, tx, deref(cid)); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `update jit_blocklist_entries set category = $2, match = $3, user_message = $4, note = $5, enabled = $6,
				placeholder = false, revision = revision + 1, updated_at = now() where id = $1`, id, in.Category, match, in.UserMessage, in.Note, enabled); err != nil || !enabled {
				return err
			}
			return size.fits(ctx, tx)
		}); err != nil {
			return err
		}
	}
	m.a.Audit(r, "jit.blocklist_entry", "jit_blocklist_entry", id, deref(cid), "Saved deny-elevation entry: "+string(match))
	m.event(ctx, 0, deref(cid), 0, "blocklist.entry_saved", techActor(u), map[string]any{"entry_id": id, "match": in.Match, "enabled": enabled})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	return m.getBlocklist(w, r)
}

// DELETE /jit/blocklist/entries/{id}
func (m *module) deleteEntry(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var cid *int64
	if err := m.a.DB.QueryRow(ctx, `select p.client_id from jit_blocklist_entries e join jit_blocklist_profiles p on p.id = e.profile_id where e.id = $1`, id).
		Scan(&cid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("entry")
		}
		return err
	}
	if err := canScope(u, cid); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `delete from jit_blocklist_entries where id = $1`, id); err != nil {
		return err
	}
	m.a.Audit(r, "jit.blocklist_entry_delete", "jit_blocklist_entry", id, deref(cid), "Deleted a deny-elevation entry")
	m.event(ctx, 0, deref(cid), 0, "blocklist.entry_deleted", techActor(u), map[string]any{"entry_id": id})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"id": id, "deleted": true})
	return nil
}

// ---------------------------------------------------------------- exceptions

// GET /jit/exceptions
func (m *module) listExceptions(w http.ResponseWriter, r *http.Request) error {
	wh := &where{}
	wh.scoped(r, "e.client_id", true)
	if r.URL.Query().Get("active") == "true" {
		wh.add("e.revoked_at is null and e.expires_at > now()")
	}
	return m.list(w, r, `e.id, e.scope_type, e.scope_id, e.client_id, c.name as client_name,
		case e.scope_type when 'folder' then (select name from device_folders where id = e.scope_id)
			when 'device' then (select coalesce(display_name, hostname) from devices where id = e.scope_id) end as scope_name,
		e.restriction, e.sha256, e.justification, e.owner_id,
		o.name as owner_name, e.created_by, e.expires_at, e.revoked_at, e.created_at,
		(e.revoked_at is null and e.expires_at > now()) as active`,
		`jit_exceptions e left join clients c on c.id = e.client_id left join users o on o.id = e.owner_id`, wh, "e.id desc")
}

// POST /jit/exceptions {scope_type, scope_id, restriction, sha256[], justification, owner_id, expires_at}
func (m *module) createException(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ScopeType     string    `json:"scope_type"`
		ScopeID       int64     `json:"scope_id"`
		Restriction   string    `json:"restriction"`
		SHA256        []string  `json:"sha256"`
		Justification string    `json:"justification"`
		OwnerID       *int64    `json:"owner_id"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	// An exception waives a restriction: a person signed in to the portal (D21, review A2-34).
	if err := humanTech(auth.From(r.Context()), false); err != nil {
		return err
	}
	if !slices.Contains([]string{"require_scan", "deny_unsigned_auto", "deny_on_scan_unavailable", "reputation_malicious"}, in.Restriction) {
		return httpx.BadRequest("restriction must be require_scan, deny_unsigned_auto, deny_on_scan_unavailable, or reputation_malicious; scan detections, quarantine, and blocklist denies cannot be excepted")
	}
	if in.Restriction == "reputation_malicious" && len(in.SHA256) == 0 {
		return httpx.BadRequest("a reputation exception must name the exact digests it covers")
	}
	in.Justification = clip(in.Justification, 2000)
	if in.Justification == "" {
		return httpx.BadRequest("justification is required")
	}
	if !in.ExpiresAt.After(time.Now()) || in.ExpiresAt.After(time.Now().AddDate(0, 0, 90)) {
		return httpx.BadRequest("expires_at must be within the next 90 days")
	}
	in.SHA256 = lower(in.SHA256)
	for _, s := range in.SHA256 {
		if !isSHA256(s) {
			return httpx.BadRequest("sha256 must hold SHA-256 digests")
		}
	}
	if in.ScopeType == "global" {
		in.ScopeID = 0
	}
	ctx := r.Context()
	cid, err := m.scopeClient(ctx, in.ScopeType, in.ScopeID)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	if err := canScope(u, cid); err != nil {
		return err
	}
	if in.SHA256 == nil {
		in.SHA256 = []string{}
	}
	var id int64
	if err := m.a.DB.QueryRow(ctx, `insert into jit_exceptions(scope_type, scope_id, client_id, restriction, sha256, justification, owner_id, created_by, expires_at)
		values($1, $2, $3, $4, $5, $6, coalesce($7, $8), $8, $9) returning id`, in.ScopeType, in.ScopeID, cid, in.Restriction, in.SHA256,
		in.Justification, in.OwnerID, u.ID, in.ExpiresAt).Scan(&id); err != nil {
		return err
	}
	m.a.Audit(r, "jit.exception_create", "jit_exception", id, deref(cid), fmt.Sprintf("Added an exception to %s (%s %d) until %s",
		in.Restriction, in.ScopeType, in.ScopeID, in.ExpiresAt.UTC().Format(time.RFC3339)))
	m.event(ctx, 0, deref(cid), 0, "exception.created", techActor(u), map[string]any{"exception_id": id, "restriction": in.Restriction,
		"scope_type": in.ScopeType, "scope_id": in.ScopeID, "sha256": in.SHA256, "expires_at": in.ExpiresAt.UTC()})
	if err := m.markDirty(deref(cid)); err != nil { // a reputation exception changes the hard denies in bundles
		return err
	}
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

// DELETE /jit/exceptions/{id}
func (m *module) revokeException(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var cid *int64
	if err := m.a.DB.QueryRow(ctx, `select client_id from jit_exceptions where id = $1`, id).Scan(&cid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("exception")
		}
		return err
	}
	if err := canScope(u, cid); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update jit_exceptions set revoked_at = now() where id = $1 and revoked_at is null`, id); err != nil {
		return err
	}
	m.a.Audit(r, "jit.exception_revoke", "jit_exception", id, deref(cid), "Revoked an admin access exception")
	m.event(ctx, 0, deref(cid), 0, "exception.revoked", techActor(u), map[string]any{"exception_id": id})
	if err := m.markDirty(deref(cid)); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"id": id, "revoked": true})
	return nil
}

// ---------------------------------------------------------------- devices

// GET /jit/devices/{id}: module and key state, capabilities, policy revisions, leases.
func (m *module) getDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	d, err := m.loadDevice(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("device")
	}
	if err != nil {
		return err
	}
	out := map[string]any{"device_id": id, "client_id": d.ClientID, "device_name": d.Hostname, "registered": false}
	row, err := m.a.QueryMap(ctx, `select key_id, state as key_state, pending_key_id, pending_since, broker_version, os, capabilities, pins,
			policy_revision_sent, policy_revision_acked, policy_status,
			(policy_revision_acked = policy_revision_sent and not `+policyStaleSQL+`) as policy_current,
			last_state, last_state_at, last_envelope_at, boot_id, key_approved_by, key_approved_at, registered_at, retired_at,
			first_use_after_retire
		from jit_brokers where device_id = $1`, id)
	if err == nil {
		out["registered"] = true
		for k, v := range row {
			out[k] = v
		}
		if b, _ := m.loadBroker(ctx, id); b != nil {
			out["platform_refused"] = nilIfEmpty(b.platformRefused())
			// D26: the report, its history, and each route's state as the server acts on it, with the policy's
			// route_overrides applied. A broker that needs an update (D31) shows every route unsupported (update_required).
			out["capabilities"], out["capabilities_v"], out["capabilities_readable"] = b.report(), b.ReportV, b.ReportOK
			out["capabilities_rev"] = b.CapsRev
			out["proto"] = b.Proto
			out["module_update_required"] = b.updateRequired()
			// Why the device is issued nothing whatever its policy (update_required, or lab_build: a lab certification
			// build this server refuses, review B1), and whether its broker is a lab build at all.
			out["module_refusal"] = nilIfEmpty(b.moduleRefusal())
			out["lab_build"] = b.labBuild()
			out["lab_builds_allowed"] = labBuildsAllowed.Load()
			if st, err := m.loadSettings(ctx, d.ClientID); err == nil {
				routes := map[string]any{}
				for _, rt := range wire.Routes {
					state, why := routeState(b, rt, st.RouteOverrides)
					rep := routeOf(b.report().Routes, rt)
					routes[string(rt)] = map[string]any{"state": state, "reason": nilIfEmpty(why), "adapter_rev": rep.AdapterRev,
						"auto_rules": rep.AutoRules, "automatic": automaticOn(b, rt, st.RouteOverrides), "acceptance_tested": rep.AcceptanceTested}
				}
				out["routes"] = routes
			}
			if out["capabilities_history"], err = m.capabilitiesHistory(ctx, id); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	out["halted"] = m.halted(ctx, d)
	// What the agent last reported about the module (inventory section "jit"), and what the RMM policy asks for.
	var inv []byte
	var reportedAt *time.Time
	if err := m.a.DB.QueryRow(ctx, `select jit, jit_reported_at from devices where id = $1`, id).Scan(&inv, &reportedAt); err != nil {
		return err
	}
	out["module"], out["module_reported_at"] = nil, reportedAt
	if len(inv) > 0 {
		out["module"] = json.RawMessage(inv)
	}
	out["rmm_policy"] = nil
	policyQR := false
	if h := getHooks(); h.PolicyJIT != nil {
		if p, err := h.PolicyJIT(ctx, id); err == nil {
			out["rmm_policy"] = map[string]any{"jit_enabled": p.Enabled, "qr_login": p.QRLogin, "native_uac": p.NativeUAC}
			policyQR = p.Enabled && p.QRLogin
		}
	}
	s, _ := m.loadSettings(ctx, d.ClientID)
	// QR sign-in needs both switches: the RMM policy installs the tile, the JIT setting (default on) may turn it off.
	// The device must also offer it (the tile is registered).
	offers := false
	if b, _ := m.loadBroker(ctx, id); b != nil {
		offers = b.State == "approved" && b.certified(wire.RouteTechnicianLogin) && b.platformRefused() == ""
	}
	reason := ""
	switch {
	case !policyQR:
		reason = "rmm_policy"
	case !s.QRLogin:
		reason = "setting"
	case !offers:
		reason = "device"
	}
	out["qr_login"] = map[string]any{"effective": reason == "", "rmm_policy": policyQR, "setting": s.QRLogin, "device_offers": offers,
		"off_because": nilIfEmpty(reason)}
	out["settings"] = map[string]any{"qr_login": s.QRLogin, "techmode": s.Techmode, "techmode_convenience_ok": s.TechmodeConvenienceOK,
		"techmode_default_minutes": s.TechmodeDefaultS / 60, "techmode_max_minutes": s.TechmodeMaxS / 60}
	if out["leases"], err = m.a.QueryMaps(ctx, `select `+leaseRow+` from `+leaseFrom+` where l.device_id = $1
		and (l.state in ('starting', 'active', 'closing', 'closure_unverified') or l.disposal_state in ('pending', 'retrying', 'intervention')
			or l.updated_at > now() - interval '1 day') order by l.id desc limit 50`, id); err != nil {
		return err
	}
	if out["techmode"], err = m.a.QueryMaps(ctx, techmodeSelect+` where t.device_id = $1 and (t.state <> 'ended' or t.ended_at > now() - interval '1 day')
		order by t.id desc limit 10`, id); err != nil {
		return err
	}
	if out["temp_accounts"], err = m.a.QueryMaps(ctx, `select lease_uid, sid, name, state, updated_at from jit_temp_accounts where device_id = $1
		and (state <> 'deleted' or updated_at > now() - interval '1 day') order by id desc limit 20`, id); err != nil {
		return err
	}
	if out["pending_requests"], err = m.a.QueryMaps(ctx, `select id, kind, display_name, requester_name, state, version, created_at, expires_at
		from jit_requests where device_id = $1 and state = any($2) and expires_at > now() order by id desc`, id, pendingStates); err != nil {
		return err
	}
	// The hold a native_mismatch put on the device's native route, or null (native_hold.go).
	if out["native_hold"], err = m.nativeHoldJSON(ctx, id); err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// POST /jit/devices/{id}/approve-key {key_id}: accept a changed broker key. key_id must name the pending key, so a
// key that changed again while the technician looked is not accepted by accident.
func (m *module) approveKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		KeyID string `json:"key_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	// Accepting a changed module key lets grants flow to it: a person signed in to the portal (D21, review A2-34).
	if err := humanTech(u, false); err != nil {
		return err
	}
	var oldKey, newKey string
	var clientID int64
	var heldReport *string
	// Until the held key's report is stored below (storeCapabilities, with its history and route alerts), the record
	// holds a report that certifies nothing: the old installation's never speaks for the accepted key (review B1).
	err = m.a.DB.QueryRow(ctx, `with old as (select key_id, pending_capabilities from jit_brokers where device_id = $1)
		update jit_brokers b set public_key = pending_public_key, key_id = pending_key_id, highest_seq = pending_highest_seq, state = 'approved',
			proto = coalesce(pending_proto, 1), pending_proto = null, capabilities = $4::text::jsonb, pending_capabilities = null,
			pending_public_key = null, pending_key_id = null, pending_highest_seq = 0, pending_since = null, key_approved_by = $3,
			key_approved_at = now(), `+markPolicySQL+`, policy_revision_acked = 0, last_state_at = null, retired_at = null,
			first_use_after_retire = false, last_state = last_state - 'policy_status_since' - 'policy_status_alerted', updated_at = now()
		where device_id = $1 and pending_key_id = $2 and pending_public_key is not null
		returning (select key_id from old), b.key_id, (select client_id from devices where id = $1), (select pending_capabilities::text from old)`,
		id, in.KeyID, u.ID, string(canonicalCapabilities(nil, brokerOS{}))).Scan(&oldKey, &newKey, &clientID, &heldReport)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("no pending key with that key_id on this device", "stale_key")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.approve_key", "device", id, clientID, fmt.Sprintf("Accepted a changed admin access module key (%s, was %s)", newKey, oldKey))
	m.event(ctx, id, clientID, 0, "broker.key_approved", techActor(u), map[string]any{"old_key_id": oldKey, "new_key_id": newKey})
	m.resolveAlert(ctx, id, "jit:key_changed", "Key accepted by "+u.Name)
	m.send(id, "key_status", map[string]any{"state": "approved"})
	if pins, err := m.pinsBody(ctx); err == nil {
		m.send(id, "pins", pins)
	}
	// The accepted key's capability report, as of its last register. A key held before the server kept it has none:
	// the report stays one that certifies nothing until the key registers again (fails closed).
	if heldReport != nil {
		if _, err := m.storeCapabilities(ctx, id, json.RawMessage(*heldReport)); err != nil {
			slog.Warn("jit store the accepted key's capability report", "device", id, "err", err)
		}
	}
	// The record now carries the accepted key's contract (pending_proto, as of the held key's last register). A key
	// that last registered without proto 2, or was held before the server kept its proto and has not registered since,
	// needs an update (D31), and a lab build the server refuses is treated the same (review B1): it is issued nothing
	// and halted, as at register.
	b, err := m.loadBroker(ctx, id)
	if err == nil && b != nil && b.ReportV == 2 && b.ReportOK && b.Report.MatrixRev != "" && !b.labBuild() {
		// A release build arrived with a new key (review W1B1-L1): no register follows that would see the lab build. Only
		// a stored report says so; a key held with none is a build the server does not know (review W1T3d4c2-N2).
		m.resolveAlert(ctx, id, labAlertKey, "The accepted key's admin access module is not a lab build")
	}
	if err == nil && b != nil && b.updateRequired() {
		if b.labRefused() {
			m.event(ctx, id, clientID, 0, "broker.lab_build_refused", techActor(u), map[string]any{"key_id": newKey, "on": "key_approved",
				"matrix_rev": b.Report.MatrixRev})
			m.refuseLabBuild(ctx, id, b)
		} else {
			m.event(ctx, id, clientID, 0, "broker.update_required", techActor(u), map[string]any{"key_id": newKey, "on": "key_approved"})
			m.endForUpdate(ctx, id)
		}
		m.send(id, "halt", map[string]any{"on": true})
		return m.getDevice(w, r)
	}
	m.syncPolicy(ctx, id, true) // always a version 2 bundle (policyFor), built for the accepted key
	return m.getDevice(w, r)
}

// POST /jit/devices/{id}/reject-key {key_id}: refuse a changed broker key. The registered key is trusted again (state
// approved, unless it was revoked, or retired when the change came after the module retired its key), and the
// rejected key never becomes pending again. A record that returns to retired no longer trusts the next new key on
// first use: after a suspected clone, the next installation waits for a technician too.
func (m *module) rejectKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		KeyID string `json:"key_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var state, current string
	var clientID int64
	err = m.a.DB.QueryRow(ctx, `update jit_brokers set state = case when state <> 'changed_pending' then state
				when retired_at is not null then 'retired' else 'approved' end,
			rejected_key_ids = (array_append(rejected_key_ids, pending_key_id))[greatest(1, cardinality(rejected_key_ids) - 48):],
			pending_public_key = null, pending_key_id = null, pending_highest_seq = 0, pending_since = null, pending_proto = null, pending_capabilities = null, first_use_after_retire = false,
			updated_at = now()
		where device_id = $1 and pending_key_id = $2
		returning state, key_id, (select client_id from devices where id = $1)`, id, in.KeyID).Scan(&state, &current, &clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("no pending key with that key_id on this device", "stale_key")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.reject_key", "device", id, clientID, fmt.Sprintf("Rejected a changed admin access module key (%s); kept %s", in.KeyID, current))
	m.event(ctx, id, clientID, 0, "broker.key_rejected", techActor(u), map[string]any{"rejected_key_id": in.KeyID, "key_id": current, "state": state})
	m.resolveAlert(ctx, id, "jit:key_changed", "Changed key rejected by "+u.Name)
	return m.getDevice(w, r)
}

// POST /jit/devices/{id}/revoke-key {reason}: stop trusting the device's broker key (and any pending one). A new
// registration then waits for approve-key.
func (m *module) revokeKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = httpx.Decode(r, &in)
	ctx := r.Context()
	u := auth.From(ctx)
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `update jit_brokers set state = 'revoked', updated_at = now() where device_id = $1
		returning (select client_id from devices where id = $1)`, id).Scan(&clientID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("registered module")
		}
		return err
	}
	m.expireIssuedGrants(ctx, id, "broker key revoked")
	m.send(id, "revoke", map[string]any{"scope": "all", "id": nil, "reason": clip(in.Reason, 500), "urgent": true})
	m.send(id, "key_status", map[string]any{"state": "revoked"})
	m.a.Audit(r, "jit.revoke_key", "device", id, clientID, "Revoked the admin access module key")
	m.event(ctx, id, clientID, 0, "broker.key_revoked", techActor(u), map[string]any{"reason": clip(in.Reason, 500)})
	return m.getDevice(w, r)
}

// ---------------------------------------------------------------- audit

// GET /jit/audit: JIT events, newest first, with chain_ok for each device chain on the page.
func (m *module) listAudit(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	full := r.URL.Query().Get("full") == "1" || r.URL.Query().Get("full") == "true"
	// A full verification rereads whole chains and adds a verification record each time: security or admin only.
	if u := auth.From(ctx); full && (u == nil || !u.Can("jit.security")) {
		return httpx.Forbidden("a full chain verification needs admin access security")
	}
	wh := &where{}
	wh.scoped(r, "e.client_id", false)
	if id, ok := httpx.QInt64(r, "device_id"); ok {
		wh.add("e.device_id = ?", id)
	}
	if id, ok := httpx.QInt64(r, "request_id"); ok {
		wh.add("e.request_id = ?", id)
	}
	if k := r.URL.Query().Get("kind"); k != "" {
		wh.add("e.kind like ?", strings.NewReplacer("%", `\%`, "_", `\_`).Replace(k)+"%")
	}
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from jit_events e where `+wh.sql(), wh.args...).Scan(&total); err != nil {
		return err
	}
	limit, offset := httpx.QInt(r, "limit", 100, 1, 500), httpx.QInt(r, "offset", 0, 0, 1<<30)
	args := append(wh.args, limit, offset)
	items, err := m.a.QueryMaps(ctx, `select e.id, e.device_id, e.seq, e.client_id, e.request_id, e.kind, e.body, e.prev_hash, e.hash,
			e.created_at, coalesce(d.display_name, d.hostname) as device_name
		from jit_events e left join devices d on d.id = e.device_id where `+wh.sql()+fmt.Sprintf(` order by e.id desc limit $%d offset $%d`,
		len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	rawBodies(items)
	chains := map[int64]bool{}
	for _, it := range items {
		dev := it["device_id"].(int64)
		if _, done := chains[dev]; !done && len(chains) < 50 {
			chains[dev] = m.chainOK(ctx, dev, full)
		}
		if ok, known := chains[dev]; known {
			it["chain_ok"] = ok
		} else {
			it["chain_ok"] = nil
		}
	}
	// When each chain on the page last had a full verification, and whether it passed.
	lastFull := map[int64]any{}
	for dev := range chains {
		var at time.Time
		var ok bool
		if m.a.DB.QueryRow(ctx, `select verified_at, ok from jit_chain_verifications where device_id = $1 and full_check order by id desc limit 1`, dev).
			Scan(&at, &ok) == nil {
			lastFull[dev] = map[string]any{"verified_at": at, "ok": ok}
		} else {
			lastFull[dev] = nil
		}
	}
	httpx.OK(w, map[string]any{"items": items, "total": total, "chains": chains, "full_verification": lastFull})
	return nil
}

func (m *module) chainOK(ctx context.Context, deviceID int64, full bool) bool {
	var headSeq int64
	var headHash string
	if err := m.a.DB.QueryRow(ctx, `select seq, hash from jit_event_heads where device_id = $1`, deviceID).Scan(&headSeq, &headHash); err != nil {
		return errors.Is(err, pgx.ErrNoRows)
	}
	// Continue from the last verified point unless a full verification is asked for. The row at that point is checked
	// again (its stored hash, and the hash of its body), so a rewritten row there is still caught.
	startSeq, startHash := int64(0), genesisHash
	if !full {
		var cpSeq int64
		var cpHash string
		if m.a.DB.QueryRow(ctx, `select seq, hash from jit_chain_verifications where device_id = $1 and ok order by id desc limit 1`, deviceID).
			Scan(&cpSeq, &cpHash) == nil && cpSeq <= headSeq && cpSeq > 0 {
			var body, prev, hash string
			if err := m.a.DB.QueryRow(ctx, `select body, prev_hash, hash from jit_events where device_id = $1 and seq = $2`, deviceID, cpSeq).
				Scan(&body, &prev, &hash); err != nil || hash != cpHash || chainHash(prev, []byte(body)) != hash {
				return false
			}
			startSeq, startHash = cpSeq, cpHash
		}
	}
	rows, err := m.a.DB.Query(ctx, `select seq, body, prev_hash, hash, coalesce(client_id, 0), coalesce(request_id, 0), coalesce(lease_uid, ''), kind
		from jit_events where device_id = $1 and seq > $2 order by seq`, deviceID, startSeq)
	if err != nil {
		return false
	}
	var list []chainRow
	for rows.Next() {
		var c chainRow
		if rows.Scan(&c.Seq, &c.Body, &c.PrevHash, &c.Hash, &c.ClientID, &c.RequestID, &c.LeaseUID, &c.Kind) != nil {
			rows.Close()
			return false
		}
		list = append(list, c)
	}
	rows.Close()
	ok := verifyChain(deviceID, list, startSeq, startHash, headSeq, headHash)
	// Every full verification is recorded, and every incremental one that got further; the records are append-only.
	if full || (ok && headSeq > startSeq) {
		_, _ = m.a.DB.Exec(ctx, `insert into jit_chain_verifications(device_id, seq, hash, full_check, ok) values($1, $2, $3, $4, $5)`,
			deviceID, headSeq, headHash, full, ok)
	}
	return ok
}

// fullVerifications re-verifies whole chains that have not had a full verification for a day (a few per run).
func (m *module) fullVerifications(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select h.device_id from jit_event_heads h where h.seq > 0 and not exists (
			select 1 from jit_chain_verifications v where v.device_id = h.device_id and v.full_check and v.verified_at > now() - interval '1 day')
		order by h.device_id limit 20`)
	if err != nil {
		return
	}
	ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	for _, id := range ids {
		if !m.chainOK(ctx, id, true) {
			m.event(ctx, id, 0, 0, "audit.chain_broken", systemActor, map[string]any{"device_id": id})
			if id > 0 {
				m.raiseAlert(ctx, Alert{DeviceID: id, Key: "jit:chain", Kind: "jit", Severity: "critical", Title: "Admin access audit trail does not verify",
					Message: "A full verification of this device's admin access event chain failed: rows are missing or were changed.", Notify: true})
			}
		}
	}
}
