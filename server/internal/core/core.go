// Package core has the endpoints every other module builds on: sign-in, users, clients, settings,
// audit log, global search, and the system dashboard.
package core

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	"kajigger/internal/db"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
	"kajigger/internal/retention"
)

type module struct{ a *app.App }

// Mount registers core routes. pub needs no sign-in; priv requires a signed-in technician.
func Mount(pub, priv chi.Router, a *app.App) {
	m := &module{a: a}
	pub.Get("/auth/status", httpx.H(m.authStatus))
	signIn := pub.With(auth.RequireCSRFHeader)
	signIn.Post("/auth/setup", httpx.H(m.setup))
	signIn.Post("/auth/login", httpx.H(m.login))
	signIn.Post("/auth/logout", httpx.H(m.logout))

	// Any signed-in user, including read-only ones, manages their own account.
	self := pub.With(auth.RequireSession)
	self.Patch("/me", httpx.H(m.updateMe))
	self.Post("/me/password", httpx.H(m.changePassword))
	self.Post("/me/totp/setup", httpx.H(m.totpSetup))
	self.Post("/me/totp/enable", httpx.H(m.totpEnable))
	self.Post("/me/totp/disable", httpx.H(m.totpDisable))

	priv.Get("/users", httpx.H(m.listUsers))
	priv.With(auth.RequireAdmin).Post("/users", httpx.H(m.createUser))
	priv.With(auth.RequireAdmin).Patch("/users/{id}", httpx.H(m.updateUser))
	priv.With(auth.RequireAdmin).Delete("/users/{id}", httpx.H(m.deleteUser))
	priv.Get("/roles", httpx.H(m.listRoles))
	priv.With(auth.RequireAdmin).Post("/roles", httpx.H(m.saveRole))
	priv.With(auth.RequireAdmin).Patch("/roles/{id}", httpx.H(m.saveRole))
	priv.With(auth.RequireAdmin).Delete("/roles/{id}", httpx.H(m.deleteRole))

	// Single sign-on (OpenID Connect).
	pub.Get("/auth/sso/start", m.ssoStart)
	pub.Get("/auth/sso/callback", m.ssoCallback)
	priv.With(auth.RequireAdmin).Get("/sso/settings", httpx.H(m.getSSO))
	priv.With(auth.RequireAdmin).Put("/sso/settings", httpx.H(m.putSSO))
	priv.With(auth.RequireAdmin).Post("/sso/test", httpx.H(m.testSSO))

	priv.Route("/clients", func(r chi.Router) {
		r.Use(m.singleCompanyClients)
		res := *clients
		res.BeforeSave = func(r *http.Request, id int64, in map[string]any) error {
			if id == 0 {
				if _, given := in["device_approval"]; !given {
					in["device_approval"] = m.newClientApproval(r.Context())
				}
			}
			return m.checkClientBilling(r, id, in)
		}
		res.Mount(r, a)
		r.Get("/{id}/overview", httpx.H(m.clientOverview))
		fields.Owner{Entity: fields.Client, ClientOf: m.clientExists}.Mount(r, a, "/{id}")
	})

	priv.Get("/settings/mode", httpx.H(m.getMode))
	priv.With(auth.RequireAdmin).Put("/settings/mode", httpx.H(m.putMode))
	priv.Get("/settings/{key}", httpx.H(m.getSetting))
	priv.With(auth.RequireAdmin).Put("/settings/{key}", httpx.H(m.putSetting))
	retention.Mount(priv, a)

	priv.Get("/audit", httpx.H(m.listAudit))
	priv.Get("/activities", httpx.H(m.listActivities))
	priv.Get("/search", httpx.H(m.search))
	priv.Get("/dashboard", httpx.H(m.dashboard))
	priv.Get("/dashboard/cards", httpx.H(m.dashboardCards))

	priv.Get("/api-keys", httpx.H(m.listAPIKeys))
	priv.Post("/api-keys", httpx.H(m.createAPIKey))
	priv.Delete("/api-keys/{id}", httpx.H(m.deleteAPIKey))
}

var clients = &crud.Resource{
	Table: "clients", Label: "client", SoftDelete: true, Sort: "t.name", AccessColumn: "t.id",
	// Deleting a client for good takes its contacts, credentials, documents, files, domains, certificates, licenses,
	// time entries, agreements, and enrollment tokens with it; "Manage clients" archives.
	AdminPermanentDelete: true,
	Search:               []string{"t.name", "t.abbreviation", "t.website", "t.netbox_tenant_name"},
	Fields: []crud.Field{
		{Name: "name", Required: true}, {Name: "abbreviation"}, {Name: "type"}, {Name: "website"}, {Name: "phone"},
		{Name: "email"}, {Name: "address"}, {Name: "city"}, {Name: "state"}, {Name: "postal_code"}, {Name: "country"},
		{Name: "notes"}, {Name: "hourly_rate", Kind: crud.Numeric}, {Name: "tags", Kind: crud.TextArray},
		// The NetBox tenant link is changed only through /clients/{id}/netbox/link, which validates it.
		{Name: "device_approval"},
		{Name: "sla_policy_id", Kind: crud.Int},
		{Name: "billing_email"}, {Name: "net_days", Kind: crud.Int}, {Name: "payment_terms"}, {Name: "tax_exempt", Kind: crud.Bool}, {Name: "card_fee_exempt", Kind: crud.Bool},
		{Name: "tax_id"}, // EIN, VAT, or ABN; matches the client to its accounting customer
	},
	Extra: `,
		(select count(*) from contacts c where c.client_id = t.id and c.archived_at is null) as contact_count,
		(select count(*) from devices d where d.client_id = t.id and d.approval = 'approved') as device_count,
		(select count(*) from devices d where d.client_id = t.id and d.approval = 'approved' and d.online) as devices_online,
		(select count(*) from tickets k where k.client_id = t.id and k.status not in ('resolved', 'closed')) as open_tickets,
		(select count(*) from alerts al where al.client_id = t.id and al.status <> 'resolved') as open_alerts`,
}

// clientBillingFields are the client's billing terms, with the SQL type each compares as. Changing them takes the
// billing.edit permission, not just clients.edit.
var clientBillingFields = []struct{ name, typ string }{
	{"hourly_rate", "numeric"}, {"billing_email", "text"}, {"net_days", "integer"}, {"payment_terms", "text"},
	{"tax_exempt", "boolean"}, {"card_fee_exempt", "boolean"},
}

// checkClientBilling refuses a create or update that sets or changes billing terms without billing.edit. Forms
// send every field back, so an update counts only fields whose value actually changes.
func (m *module) checkClientBilling(r *http.Request, id int64, in map[string]any) error {
	u := auth.From(r.Context())
	if u == nil || u.Can("billing.edit") {
		return nil
	}
	refused := httpx.Forbidden("changing a client's billing terms needs the billing edit permission")
	var conds []string
	var args []any
	for _, f := range clientBillingFields {
		raw, ok := in[f.name]
		if !ok {
			continue
		}
		v := billingValue(raw)
		if id == 0 {
			if v != nil {
				return refused
			}
			continue
		}
		args = append(args, v)
		conds = append(conds, "t."+f.name+" is distinct from $"+itoa(len(args))+"::text::"+f.typ)
	}
	if len(conds) == 0 {
		return nil
	}
	args = append(args, id)
	var changed bool
	err := m.a.DB.QueryRow(r.Context(), "select ("+strings.Join(conds, " or ")+") from clients t where t.id = $"+itoa(len(args)), args...).Scan(&changed)
	if err != nil {
		return err
	}
	if changed {
		return refused
	}
	return nil
}

// billingValue turns a decoded JSON value into the text the comparison casts, as crud stores it: blank is null.
func billingValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

// ---------------------------------------------------------------- settings

// Settings that any signed-in user may read and admins may write through the generic endpoint.
// Integration settings with secrets (NetBox, SMTP) have their own endpoints in their modules.
var openSettings = map[string]bool{"company": true, "tickets": true, "choco": true, "portal": true, "client_defaults": true,
	"certificates": true, auth.SignInSetting: true, dashboardSetting: true}

func (m *module) getSetting(w http.ResponseWriter, r *http.Request) error {
	key := chi.URLParam(r, "key")
	if !openSettings[key] {
		return httpx.NotFound("setting")
	}
	v := map[string]any{}
	if _, err := m.a.GetSetting(r.Context(), key, &v); err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

func (m *module) putSetting(w http.ResponseWriter, r *http.Request) error {
	key := chi.URLParam(r, "key")
	if !openSettings[key] {
		return httpx.NotFound("setting")
	}
	var v map[string]any
	if err := httpx.Decode(r, &v); err != nil {
		return err
	}
	if key == "company" {
		// The business time zone (dates on invoices, schedules, overdue checks); "" or absent means UTC.
		tz, ok := v["timezone"].(string)
		if !ok && v["timezone"] != nil {
			return httpx.BadRequest("timezone must be a time zone name such as America/Chicago")
		}
		if err := db.ValidTimeZone(r.Context(), m.a.DB, tz); err != nil {
			return httpx.BadRequest(err.Error())
		}
	}
	if err := checkSetting(key, v); err != nil {
		return err
	}
	if err := m.a.SetSetting(r.Context(), key, v); err != nil {
		return err
	}
	if key == "company" {
		if err := m.a.LoadTimeZone(r.Context()); err != nil {
			return err
		}
	}
	m.a.Audit(r, "update", "setting", key, 0, "Updated "+key+" settings")
	httpx.OK(w, v)
	return nil
}

// settingShapes lists, per open setting, the fields the server reads and the JSON type each must have. Readers
// unmarshal these settings into maps or structs: a wrong type there breaks a page (the company setting feeds the
// sign-in status) or is silently ignored (a portal switch), so it is refused here instead. Other fields pass through.
var settingShapes = map[string]map[string]string{
	"company": {"name": "string", "phone": "string", "email": "string", "website": "string", "address": "string", "timezone": "string"},
	"portal": {"enabled": "bool", "title": "string", "welcome": "string", "new_tickets": "bool", "show_invoices": "bool",
		"payment_methods": "bool", "show_quotes": "bool", "show_articles": "bool"},
	"choco":   {"lookup_installed": "bool"},
	"tickets": {"autoclose_hours": "number", "work_day_hours": "number"},
	// client_defaults.device_approval is what a new client gets when its creator does not say (review B-01).
	"client_defaults": {"device_approval": "string"},
	// certificates.internal_hosts lets certificate checks connect to private network addresses (review A2-13).
	"certificates": {"internal_hosts": "bool"},
	// sign_in.idle_minutes signs technicians out after this long without using the page (auth.SessionAliveSQL).
	auth.SignInSetting: {"idle_minutes": "number"},
}

// maxSettingText bounds each text field of an open setting (a welcome message is the longest).
const maxSettingText = 4000

// checkSetting validates the fields of an open setting that the server acts on. Other fields pass through.
func checkSetting(key string, v map[string]any) error {
	for field, kind := range settingShapes[key] {
		x, ok := v[field]
		if !ok || x == nil {
			continue
		}
		bad := false
		switch kind {
		case "string":
			s, isStr := x.(string)
			bad = !isStr
			if isStr && len(s) > maxSettingText {
				return httpx.BadRequest(field + " is too long")
			}
		case "bool":
			_, isBool := x.(bool)
			bad = !isBool
		case "number":
			_, isNum := x.(float64)
			bad = !isNum
		}
		if bad {
			return httpx.BadRequest(field + " must be " + map[string]string{"string": "text", "bool": "true or false", "number": "a number"}[kind])
		}
	}
	if key == "client_defaults" {
		if x := v["device_approval"]; x != "automatic" && x != "manual" {
			return httpx.BadRequest("device_approval must be automatic or manual")
		}
		return nil
	}
	if key == auth.SignInSetting {
		f, isNum := v["idle_minutes"].(float64)
		if !isNum || f != math.Trunc(f) || f < auth.MinIdleMinutes || f > auth.MaxIdleMinutes {
			return httpx.BadRequest(fmt.Sprintf("idle_minutes must be a whole number of minutes from %d to %d (7 days)", auth.MinIdleMinutes, auth.MaxIdleMinutes))
		}
		return nil
	}
	if key == dashboardSetting {
		return checkDashboardSetting(v)
	}
	if key != "tickets" {
		return nil
	}
	if x, ok := v["autoclose_hours"]; ok && x != nil {
		f, isNum := x.(float64)
		if !isNum || f != math.Trunc(f) || f < 0 || f > 8760 {
			return httpx.BadRequest("Close resolved tickets after a whole number of hours between 1 and 8,760, or 0 for never.")
		}
	}
	if x, ok := v["work_day_hours"]; ok && x != nil {
		f, isNum := x.(float64)
		if !isNum || f < 1 || f > 24 || f*4 != math.Trunc(f*4) {
			return httpx.BadRequest("The working day must be between 1 and 24 hours, in steps of a quarter hour.")
		}
	}
	return nil
}

// ---------------------------------------------------------------- audit, activities

func (m *module) listAudit(w http.ResponseWriter, r *http.Request) error {
	return m.feed(w, r, "audit_log", "t.summary, t.user_name, t.entity_type, t.action")
}

// auditTypes says which audit entries a technician who is not an administrator may read: those about records their
// role may view. Summaries name what the role cannot otherwise see (ticket subjects, credential names, payment
// amounts), so a type not listed here (users, roles, API keys, settings, server backups and updates, and anything
// added later) stays with administrators. "" means every technician.
var auditTypes = map[string][]string{
	"":             {"client"},
	"tickets.view": {"ticket", "ticket_reply", "ticket_material", "time_entry", "project", "canned reply"},
	"billing.view": {"invoice", "payment", "quote", "agreement", "purchase", "recurring_invoice", "product", "tax rate",
		"autopay_method", "purchase payment method", "work type"},
	"docs.view":        {"contact", "vendor", "document", "file", "folder", "domain", "certificate", "software", "software_assignment"},
	"credentials.view": {"credential"},
	"clients.export":   {"client_export"},
	"devices.view": {"device", "device group", "device_folder", "alert", "patch", "patch_rule", "policy", "script",
		"scheduled task", "job", "backup_monitor", "backup_unmatched", "enrollment_token", "remote_session", "remote_guest_link",
		"remote_support", "library_file", "recovery_key"},
}

// auditPrefixes are type prefixes per permission, for modules that name their types per object kind.
var auditPrefixes = map[string][]string{
	"netbox.view": {"netbox."},
	"jit.view":    {"jit_"},
}

// auditFilter returns the condition that limits audit entries to the types u may read ("true" for administrators),
// adding its arguments to args.
func auditFilter(u *auth.User, args *[]any) string {
	if u == nil {
		return "false"
	}
	if u.IsAdmin() {
		return "true"
	}
	types, prefixes := []string{}, []string{}
	for perm, list := range auditTypes {
		if perm == "" || u.Can(perm) {
			types = append(types, list...)
		}
	}
	for perm, list := range auditPrefixes {
		if u.Can(perm) {
			prefixes = append(prefixes, list...)
		}
	}
	sort.Strings(types)
	sort.Strings(prefixes)
	*args = append(*args, types)
	cond := "(t.entity_type = any($" + itoa(len(*args)) + "::text[])"
	if len(prefixes) > 0 {
		*args = append(*args, prefixes)
		cond += " or exists (select 1 from unnest($" + itoa(len(*args)) + "::text[]) p where starts_with(t.entity_type, p))"
	}
	return cond + ")"
}

func (m *module) listActivities(w http.ResponseWriter, r *http.Request) error {
	return m.feed(w, r, "activities", "t.message, t.kind")
}

// feed lists a time-ordered log table with client/device/user filters and a text search.
func (m *module) feed(w http.ResponseWriter, r *http.Request, table, searchCols string) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+itoa(len(args))))
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("t.client_id = ?", v)
	}
	if c := access.FilterArgs(r, "t.client_id", &args, false); c != "true" {
		where = append(where, c)
	}
	if v, ok := httpx.QInt64(r, "user_id"); ok {
		add("t.user_id = ?", v)
	}
	if table == "activities" {
		if v, ok := httpx.QInt64(r, "device_id"); ok {
			add("t.device_id = ?", v)
		}
		if v := r.URL.Query().Get("kind"); v != "" {
			add("t.kind like ? || '%'", v)
		}
		if v := r.URL.Query().Get("severity"); v != "" {
			add("t.severity = ?", v)
		}
	} else {
		if v := r.URL.Query().Get("entity_type"); v != "" {
			add("t.entity_type = ?", v)
		}
		where = append(where, auditFilter(auth.From(r.Context()), &args))
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		add("concat_ws(' ', "+searchCols+") ilike '%' || ? || '%'", q)
	}
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from "+table+" t where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	extra := ""
	if table == "activities" {
		extra = `, (select coalesce(d.display_name, d.hostname) from devices d where d.id = t.device_id) as device_name,
			(select u.name from users u where u.id = t.user_id) as user_name`
	}
	sql := "select t.*, (select c.name from clients c where c.id = t.client_id) as client_name" + extra +
		" from " + table + " t where " + cond + " order by t.ts desc, t.id desc limit " +
		itoa(httpx.QInt(r, "limit", 50, 1, 500)) + " offset " + itoa(httpx.QInt(r, "offset", 0, 0, 1<<30))
	items, err := m.a.QueryMaps(r.Context(), sql, args...)
	if err != nil {
		return err
	}
	if table == "audit_log" {
		// Where technicians signed in from is for administrators.
		if u := auth.From(r.Context()); u == nil || !u.IsAdmin() {
			for _, it := range items {
				delete(it, "ip")
			}
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// ---------------------------------------------------------------- API keys

func (m *module) listAPIKeys(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	items, err := m.a.QueryMaps(r.Context(), `select k.id, k.name, k.key_prefix, k.expires_at, k.last_used_at, k.created_at, u.name as user_name
		from api_keys k join users u on u.id = k.user_id where k.user_id = $1 or $2 order by k.created_at desc`, u.ID, u.IsAdmin())
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) createAPIKey(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct {
		Name      string  `json:"name"`
		ExpiresAt *string `json:"expires_at"`
		Password  string  `json:"password"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Name) == "" {
		return httpx.BadRequest("name is required")
	}
	// A key outlives the session, skips two-factor, and keeps working after sign-out, so a session alone (a stolen
	// cookie, an unlocked browser) must not be enough to make one.
	if err := m.confirmIdentity(r, u, in.Password, "create an API key"); err != nil {
		return err
	}
	token, hash := auth.NewToken("kjk_")
	var id int64
	if err := m.a.DB.QueryRow(r.Context(), `insert into api_keys(name, key_prefix, key_hash, user_id, expires_at)
		values($1,$2,$3,$4,$5::text::timestamptz) returning id`, strings.TrimSpace(in.Name), token[:10], hash, u.ID, in.ExpiresAt).Scan(&id); err != nil {
		return err
	}
	m.a.Audit(r, "create", "api_key", id, 0, in.Name)
	// The key is shown once; only its hash is stored.
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "key": token})
	return nil
}

func (m *module) deleteAPIKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	u := auth.From(r.Context())
	tag, err := m.a.DB.Exec(r.Context(), `delete from api_keys where id = $1 and (user_id = $2 or $3)`, id, u.ID, u.IsAdmin())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("API key")
	}
	m.a.Audit(r, "delete", "api_key", id, 0, "Revoked API key")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// clientExists returns the client's own id, or not found.
func (m *module) clientExists(ctx context.Context, id int64) (int64, error) {
	var ok bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from clients where id = $1)`, id).Scan(&ok); err != nil {
		return 0, err
	}
	if !ok {
		return 0, httpx.NotFound("client")
	}
	return id, nil
}

// newClientApproval is the device approval a new client gets when its creator does not choose one: the
// client_defaults setting, manual on fresh installs and automatic on installs that had clients before it existed
// (migration 0220). Manual when the setting cannot be read.
func (m *module) newClientApproval(ctx context.Context) string {
	var d struct {
		DeviceApproval string `json:"device_approval"`
	}
	if ok, err := m.a.GetSetting(ctx, "client_defaults", &d); err != nil || !ok || d.DeviceApproval != "automatic" {
		return "manual"
	}
	return "automatic"
}
