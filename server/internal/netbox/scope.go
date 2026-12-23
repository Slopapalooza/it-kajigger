package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

const (
	maxParents  = 500 // parent ids collected for a parent-scoped list without an explicit parent filter
	parentChunk = 100 // parent ids per upstream request, to keep the URL under common request-line limits
)

var (
	errNotConfigured = &httpx.Error{Status: http.StatusConflict, Code: "netbox_not_configured",
		Message: "the NetBox integration is not configured"}
	errNotLinked = &httpx.Error{Status: http.StatusConflict, Code: "netbox_not_linked",
		Message: "this client is not linked to a NetBox tenant"}
)

// httpErr maps NetBox client errors to errors that are safe to return from a handler.
func httpErr(err error) error {
	var ae *APIError
	var ce *ConnError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotConfigured):
		return errNotConfigured
	case errors.Is(err, ErrNoTenant):
		return errNotLinked
	case errors.As(err, &ce):
		return &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_unreachable", Message: "NetBox is unreachable: " + ce.Reason}
	case errors.As(err, &ae):
		switch {
		case ae.Status == http.StatusBadRequest:
			fields := ae.Fields
			if fields == nil {
				fields = map[string]any{"__all__": []string{ae.Detail}}
			}
			return &httpx.Error{Status: http.StatusBadRequest, Code: "netbox_rejected", Message: "NetBox rejected the request", Fields: fields}
		case ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden:
			msg := "the NetBox API token was rejected or lacks permission for this action"
			if ae.Detail != "" {
				msg += " (NetBox said: " + ae.Detail + ")"
			}
			return &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_forbidden", Message: msg}
		case ae.Status == http.StatusNotFound:
			return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Message: "not found in NetBox"}
		case ae.Status == http.StatusConflict:
			msg := ae.Detail
			if msg == "" {
				msg = "NetBox refused the change because other records depend on this one"
			}
			return &httpx.Error{Status: http.StatusConflict, Code: "netbox_conflict", Message: msg}
		case ae.Status >= 300 && ae.Status < 400:
			return &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_unreachable",
				Message: "NetBox answered with a redirect; check the configured URL (http or https, and no extra path)"}
		}
		msg := "NetBox returned an error (HTTP " + strconv.Itoa(ae.Status) + ")"
		if ae.Detail != "" {
			msg += ": " + ae.Detail
		}
		return &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_error", Message: msg}
	}
	return err
}

func fieldError(field, msg string) *httpx.Error {
	return &httpx.Error{Status: http.StatusBadRequest, Code: "invalid", Message: "the request is not valid for this client",
		Fields: map[string]any{field: []string{msg}}}
}

var errTenantLocked = &httpx.Error{Status: http.StatusForbidden, Code: "netbox_tenant_locked",
	Message: "a client-scoped route cannot assign a record to a different tenant"}

// clientLink is the tenant mapping stored on a clients row.
type clientLink struct {
	ClientID   int64
	ClientName string
	TenantID   int64 // 0 when not linked
	TenantSlug string
	TenantName string
}

func loadClientLink(ctx context.Context, a *app.App, clientID int64) (*clientLink, error) {
	l := &clientLink{ClientID: clientID}
	var tid *int64
	var slug, name *string
	err := a.DB.QueryRow(ctx, `select name, netbox_tenant_id, netbox_tenant_slug, netbox_tenant_name from clients where id = $1`,
		clientID).Scan(&l.ClientName, &tid, &slug, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("client")
	}
	if err != nil {
		return nil, err
	}
	if tid != nil {
		l.TenantID = *tid
	}
	if slug != nil {
		l.TenantSlug = *slug
	}
	if name != nil {
		l.TenantName = *name
	}
	return l, nil
}

// scope is the context of one request: the NetBox client plus, on client-scoped routes, the tenant.
type scope struct {
	c        *Client
	clientID int64 // 0 on global routes
	tenant   int64 // 0 on global routes
	// limited is set for a technician with access to selected clients: writes may then reference only this
	// tenant's records and the shared catalog, and fields the guard cannot classify are refused.
	limited bool
}

func (s *scope) clientScoped() bool { return s.tenant > 0 }

func (s *scope) tenantStr() string { return strconv.FormatInt(s.tenant, 10) }

// ---------------------------------------------------------------- ownership

// owns reports whether record id of type t belongs to the scope's tenant.
func (s *scope) owns(ctx context.Context, t *ObjectType, id int64) (bool, error) {
	switch t.Scope {
	case ScopeTenant:
		// The answer's own tenant decides: a NetBox that does not know the tenant filter of this type ignores it.
		items, _, err := s.c.List(ctx, t.Endpoint, url.Values{"id": {strconv.FormatInt(id, 10)}, "tenant_id": {s.tenantStr()},
			"fields": {"id,tenant"}, "limit": {"1"}})
		if err != nil || len(items) == 0 {
			return false, err
		}
		obj, err := decodeObject(items[0])
		if err != nil {
			return false, err
		}
		return s.ownTenant(ctx, obj)
	case ScopeTenantFilter:
		if err := s.c.needComponentTenants(ctx); err != nil {
			return false, err
		}
		n, err := s.c.Count(ctx, t.Endpoint, url.Values{"id": {strconv.FormatInt(id, 10)}, "tenant_id": {s.tenantStr()}})
		return n > 0, err
	case ScopeParent, ScopeSpecial:
		raw, err := s.c.Get(ctx, t.Endpoint, id, nil)
		if IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		obj, err := decodeObject(raw)
		if err != nil {
			return false, err
		}
		return s.ownsObject(ctx, t, id, obj)
	}
	return false, nil // shared catalog records belong to no tenant
}

// ownTenant reports whether a record of a type with a tenant belongs to the scope's tenant. A record without the
// tenant field comes from a NetBox that is too old to have it.
func (s *scope) ownTenant(ctx context.Context, obj map[string]any) (bool, error) {
	if _, ok := obj["tenant"]; !ok {
		return false, s.c.tenantMissing(ctx)
	}
	return refID(obj, "tenant") == s.tenant, nil
}

// ownsObject is owns for a record that was already fetched in full.
func (s *scope) ownsObject(ctx context.Context, t *ObjectType, id int64, obj map[string]any) (bool, error) {
	switch t.Scope {
	case ScopeTenant:
		return s.ownTenant(ctx, obj)
	case ScopeTenantFilter:
		return s.owns(ctx, t, id)
	case ScopeParent:
		for _, p := range t.Parents {
			if p.Field == "" {
				continue
			}
			if pid := refID(obj, p.Field); pid > 0 {
				return s.owns(ctx, byKey[p.Type], pid)
			}
		}
		if t.Generic != nil {
			gid, _ := asID(obj[t.Generic.IDField])
			return s.ownsContentType(ctx, str(obj, t.Generic.TypeField), gid, t.Generic.ContentTypes)
		}
	case ScopeSpecial:
		gid, _ := asID(obj[t.Generic.IDField])
		return s.ownsContentType(ctx, str(obj, t.Generic.TypeField), gid, t.Generic.ContentTypes)
	}
	return false, nil
}

// ownsContentType resolves a generic relation ("dcim.interface", 12) and checks that its target belongs to the tenant.
func (s *scope) ownsContentType(ctx context.Context, contentType string, id int64, allowed []string) (bool, error) {
	if id <= 0 || contentType == "" {
		return false, nil
	}
	if len(allowed) > 0 {
		ok := false
		for _, a := range allowed {
			ok = ok || a == contentType
		}
		if !ok {
			return false, nil
		}
	}
	if contentType == tenantContentType {
		return id == s.tenant, nil
	}
	t := byContentType[contentType]
	if t == nil {
		return false, nil
	}
	return s.owns(ctx, t, id)
}

// fetchOwned loads one record and, on client-scoped routes, hides it (404) unless the tenant owns it.
// Shared catalog records are readable from any scope.
func (s *scope) fetchOwned(ctx context.Context, t *ObjectType, id int64) (json.RawMessage, map[string]any, error) {
	raw, err := s.c.Get(ctx, t.Endpoint, id, nil)
	if IsNotFound(err) {
		return nil, nil, httpx.NotFound(t.LabelSingular)
	}
	if err != nil {
		return nil, nil, httpErr(err)
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return nil, nil, err
	}
	if s.clientScoped() && t.Scope != ScopeGlobal {
		ok, err := s.ownsObject(ctx, t, id, obj)
		if err != nil {
			return nil, nil, httpErr(err)
		}
		if !ok {
			return nil, nil, httpx.NotFound(t.LabelSingular)
		}
	}
	return raw, obj, nil
}

// ---------------------------------------------------------------- write guards

// guardWrite validates and adjusts a create or update body on a client-scoped route so the record cannot
// land in, or move to, another tenant. Guarded relation fields must be plain numeric ids.
func (s *scope) guardWrite(ctx context.Context, t *ObjectType, body map[string]any, creating bool) error {
	if t.Scope == ScopeTenant {
		if creating {
			body["tenant"] = s.tenant
		} else if v, ok := body["tenant"]; ok {
			if id, isID := asID(v); !isID || id != s.tenant {
				return errTenantLocked
			}
		}
	}

	// Parents referenced through a plain foreign key (device, virtual_machine, circuit, ...).
	var firstField string
	present := 0
	for _, p := range t.Parents {
		if p.Field == "" {
			continue
		}
		if firstField == "" {
			firstField = p.Field
		}
		v, ok := body[p.Field]
		if !ok {
			continue
		}
		present++
		pt := byKey[p.Type]
		id, isID := asID(v)
		if !isID {
			return fieldError(p.Field, "Must be the numeric id of a "+strings.ToLower(pt.LabelSingular)+" that belongs to this client.")
		}
		owned, err := s.owns(ctx, pt, id)
		if err != nil {
			return httpErr(err)
		}
		if !owned {
			return fieldError(p.Field, pt.LabelSingular+" not found in this client's tenant.")
		}
	}
	if creating && firstField != "" && present == 0 {
		return fieldError(firstField, "This field is required.")
	}

	// Every other relation in the body (rack, cluster, assigned object, cable terminations, ...).
	if err := s.guardRelations(ctx, t, body); err != nil {
		return err
	}

	// Parents referenced through a generic (content type, id) pair.
	if g := t.Generic; g != nil {
		tv, hasType := body[g.TypeField]
		iv, hasID := body[g.IDField]
		if t.Special == specialTenantAssignment {
			if creating {
				body[g.TypeField], body[g.IDField] = tenantContentType, s.tenant
				return nil
			}
			if hasType {
				if ct, _ := tv.(string); ct != tenantContentType {
					return errTenantLocked
				}
			}
			if hasID {
				if id, isID := asID(iv); !isID || id != s.tenant {
					return errTenantLocked
				}
			}
			return nil
		}
		if !creating && !hasType && !hasID {
			return nil
		}
		if !hasType {
			return fieldError(g.TypeField, "This field is required.")
		}
		if !hasID {
			return fieldError(g.IDField, "This field is required.")
		}
		ct, _ := tv.(string)
		id, isID := asID(iv)
		if !isID {
			return fieldError(g.IDField, "Must be a numeric object id.")
		}
		owned, err := s.ownsContentType(ctx, ct, id, g.ContentTypes)
		if err != nil {
			return httpErr(err)
		}
		if !owned {
			return fieldError(g.IDField, "Object not found in this client's tenant.")
		}
	}
	return nil
}

// guardRelations checks the relation fields guardWrite does not check by name: each must point at a record of this
// client's tenant, a shared catalog record, or a record with no tenant at all (a shared VLAN, for example). Lookups by
// name are refused; NetBox would resolve them across tenants.
func (s *scope) guardRelations(ctx context.Context, t *ObjectType, body map[string]any) error {
	skip := map[string]bool{"tenant": true}
	for _, p := range t.Parents {
		skip[p.Field] = true
	}
	if g := t.Generic; g != nil {
		skip[g.TypeField], skip[g.IDField] = true, true
	}
	for field, v := range body {
		if skip[field] || v == nil {
			continue
		}
		// Cable terminations: lists of {object_type, object_id}.
		if field == "a_terminations" || field == "b_terminations" {
			list, ok := v.([]any)
			if !ok {
				return fieldError(field, "Must be a list of {object_type, object_id}.")
			}
			for _, e := range list {
				em, _ := e.(map[string]any)
				ct, _ := em["object_type"].(string)
				id, isID := asID(em["object_id"])
				if !isID {
					return fieldError(field, "Each termination needs a numeric object_id.")
				}
				if err := s.guardRef(ctx, field, ct, id); err != nil {
					return err
				}
			}
			continue
		}
		// Generic pairs such as assigned_object_type/assigned_object_id or termination_type/termination_id.
		if strings.HasSuffix(field, "_type") && relatedFor(t.Endpoint, field) == nil {
			idField := strings.TrimSuffix(field, "_type") + "_id"
			if iv, ok := body[idField]; ok && iv != nil {
				ct, _ := v.(string)
				id, isID := asID(iv)
				if !isID {
					return fieldError(idField, "Must be a numeric object id.")
				}
				if err := s.guardRef(ctx, idField, ct, id); err != nil {
					return err
				}
			}
			continue
		}
		target := relatedFor(t.Endpoint, field)
		if target == nil {
			if s.limited {
				// NetBox may accept relations the map above does not name (and adds more with new versions).
				if err := s.guardUnknownField(ctx, t, body, field, v); err != nil {
					return err
				}
			}
			continue
		}
		tt := byEndpoint[*target]
		if tt == nil && s.limited {
			return fieldError(field, "This field cannot be set by a technician with access to selected clients.")
		}
		if tt == nil || (tt.Scope == ScopeGlobal && !s.limited) {
			continue // shared catalog records may be used by every client
		}
		values := []any{v}
		if list, ok := v.([]any); ok {
			values = list
		}
		for _, e := range values {
			if e == nil {
				continue
			}
			id, isID := asID(e)
			if !isID {
				return fieldError(field, "Must be the numeric id of a "+strings.ToLower(tt.LabelSingular)+" that belongs to this client.")
			}
			if err := s.guardRef(ctx, field, tt.ContentType, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// guardRef allows a reference to a record of this tenant, a shared catalog record, or a tenant-owned type's record
// that has no tenant. Anything else answers as if it did not exist.
func (s *scope) guardRef(ctx context.Context, field, contentType string, id int64) error {
	notFound := fieldError(field, "Not found in this client's tenant.")
	if contentType == tenantContentType {
		if id != s.tenant {
			return notFound
		}
		return nil
	}
	tt := byContentType[contentType]
	if tt == nil {
		return fieldError(field, "This kind of object cannot be referenced here.")
	}
	if tt.Scope == ScopeGlobal {
		return s.guardCatalogRef(ctx, field, tt, id)
	}
	owned, err := s.owns(ctx, tt, id)
	if err != nil {
		return httpErr(err)
	}
	if owned {
		return nil
	}
	if tt.Scope == ScopeTenant {
		// A record nobody owns (no tenant), such as a VLAN or VRF shared by every site.
		raw, err := s.c.Get(ctx, tt.Endpoint, id, nil)
		if IsNotFound(err) {
			return notFound
		}
		if err != nil {
			return httpErr(err)
		}
		obj, err := decodeObject(raw)
		if err != nil {
			return err
		}
		if tenant, ok := obj["tenant"]; ok && tenant == nil {
			return nil
		}
	}
	return notFound
}

// guardCatalogRef allows a reference to a catalog record (a type with no tenant). Technicians with every client may
// use any; one limited to selected clients only the shared catalog the access layer opens to them, plus a contact
// already assigned to this tenant. Anything else would make NetBox name another client's record in its answer.
func (s *scope) guardCatalogRef(ctx context.Context, field string, tt *ObjectType, id int64) error {
	if !s.limited || access.NetBoxShared(tt.Endpoint) {
		return nil
	}
	if tt.Endpoint == "tenancy/contacts" {
		n, err := s.c.Count(ctx, "tenancy/contact-assignments", url.Values{"object_type": {tenantContentType},
			"object_id": {s.tenantStr()}, "contact_id": {strconv.FormatInt(id, 10)}})
		if err != nil {
			return httpErr(err)
		}
		if n > 0 {
			return nil
		}
	}
	return fieldError(field, "Not found in this client's tenant.")
}

// guardUnknownField decides, for a technician limited to selected clients, a body field the relation map does not
// name. NetBox's field metadata tells relations from values: a relation to an unknown target is refused, custom
// fields that point at objects are checked like relations, and lists of nested objects are refused unless every
// key of every entry is a value or a relation the map names.
func (s *scope) guardUnknownField(ctx context.Context, t *ObjectType, body map[string]any, field string, v any) error {
	refused := fieldError(field, "This field cannot be set from a client's page by a technician with access to selected clients.")
	if field == "custom_fields" {
		return s.guardCustomFields(ctx, t, v)
	}
	fields, err := s.c.meta(ctx, t.Endpoint)
	if err != nil {
		return httpErr(err)
	}
	var f *metaField
	for i := range fields {
		if fields[i].Name == field {
			f = &fields[i]
		}
	}
	if f == nil || f.ReadOnly {
		return nil // NetBox ignores fields it does not take
	}
	// The id half of a generic pair needs its type with it; the pair is then checked together.
	if base, ok := strings.CutSuffix(field, "_id"); ok {
		for _, o := range fields {
			if o.Name == base+"_type" {
				if _, given := body[base+"_type"]; !given {
					return fieldError(field, "Send "+base+"_type with it.")
				}
			}
		}
	}
	switch {
	case f.Type == "object":
		return refused
	case f.Type == "list" && (f.Child == "nested object" || f.Child == "field"):
		list, _ := v.([]any)
		for _, e := range list {
			switch entry := e.(type) {
			case []any:
				continue // a value such as a VLAN ID range; references are ids or objects
			case map[string]any:
				for k, ev := range entry {
					if err := s.guardNestedKey(ctx, f, field, k, ev); err != nil {
						return err
					}
				}
			default:
				return refused // an id: its type is not known here
			}
		}
	case f.Type == "field" && isIDValue(v):
		return refused // a primary key relation: its target is not known here
	}
	return nil
}

// guardNestedKey checks one key of an entry in a list of nested objects (a front port's rear port mapping, for
// example): a relation the map names is checked like any other, a key whose metadata says it holds a value passes,
// and anything else that looks like a reference is refused.
func (s *scope) guardNestedKey(ctx context.Context, f *metaField, field, key string, v any) error {
	if v == nil {
		return nil
	}
	refused := fieldError(field, "This field cannot be set from a client's page by a technician with access to selected clients.")
	if target := relatedCommon[key]; target != "" {
		tt := byEndpoint[target]
		id, isID := asID(v)
		if tt == nil || !isID {
			return refused
		}
		return s.guardRef(ctx, field, tt.ContentType, id)
	}
	switch kind, known := f.ChildFields[key]; {
	case !known || kind == "nested object":
		if isRelationValue(v) {
			return refused
		}
	case kind == "field":
		if isIDValue(v) {
			return refused
		}
	}
	return nil
}

// isRelationValue reports whether v looks like a reference: an id, a list of ids, or a lookup object.
func isRelationValue(v any) bool {
	switch x := v.(type) {
	case json.Number, float64, int, int64:
		return true
	case map[string]any:
		return true
	case []any:
		for _, e := range x {
			if isRelationValue(e) {
				return true
			}
		}
	}
	return false
}

// isIDValue reports whether v is a number or a list of numbers: what a primary key relation takes. JSON data (an
// object) is not.
func isIDValue(v any) bool {
	switch x := v.(type) {
	case json.Number, float64, int, int64:
		return true
	case []any:
		for _, e := range x {
			if !isIDValue(e) {
				return false
			}
		}
		return len(x) > 0
	}
	return false
}

// guardCustomFields checks custom fields that hold objects (NetBox types object and multiobject) like any other
// relation, for a technician limited to selected clients.
func (s *scope) guardCustomFields(ctx context.Context, t *ObjectType, v any) error {
	values, ok := v.(map[string]any)
	if !ok {
		return fieldError("custom_fields", "Must be an object of custom field values.")
	}
	defs, err := s.objectCustomFields(ctx)
	if err != nil {
		return httpErr(err)
	}
	for name, val := range values {
		if val == nil {
			continue
		}
		target, isObject := defs[name]
		if !isObject {
			continue
		}
		field := "custom_fields." + name
		list, isList := val.([]any)
		if !isList {
			list = []any{val}
		}
		for _, e := range list {
			if m, ok := e.(map[string]any); ok {
				e = m["id"]
			}
			id, isID := asID(e)
			if !isID {
				return fieldError(field, "Must be the numeric id of an object that belongs to this client.")
			}
			if err := s.guardRef(ctx, field, target, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// objectCustomFields maps the names of custom fields that hold objects to the content type they hold, cached.
func (s *scope) objectCustomFields(ctx context.Context) (map[string]string, error) {
	const key = "extras/custom-fields\x00objects"
	if v, ok := s.c.cache.get(key); ok {
		return v.(map[string]string), nil
	}
	items, err := s.c.All(ctx, "extras/custom-fields", url.Values{"type": {"object", "multiobject"}}, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, raw := range items {
		var cf struct {
			Name              string `json:"name"`
			Type              any    `json:"type"`
			RelatedObjectType any    `json:"related_object_type"`
		}
		if json.Unmarshal(raw, &cf) != nil || cf.Name == "" {
			continue
		}
		typ := choiceOf(cf.Type)
		if typ != "object" && typ != "multiobject" {
			continue
		}
		out[cf.Name] = contentTypeOf(cf.RelatedObjectType) // "" when unknown: refused by guardRef
	}
	s.c.cache.set(key, out, metaTTL)
	return out, nil
}

// choiceOf reads a NetBox choice ({value, label}) or a plain string.
func choiceOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		s, _ := x["value"].(string)
		return s
	}
	return ""
}

// contentTypeOf reads a content type as NetBox writes it: "dcim.device" or {app_label, model}.
func contentTypeOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		app, _ := x["app_label"].(string)
		model, _ := x["model"].(string)
		if app != "" && model != "" {
			return app + "." + model
		}
	}
	return ""
}

// ---------------------------------------------------------------- lists

// listQuery turns the caller's query string into the query sent to NetBox. In client scope only the parameters in
// listParams go on.
func listQuery(in url.Values, t *ObjectType, clientScoped bool) (url.Values, error) {
	q := url.Values{}
	for k, v := range in {
		if clientScoped {
			if isDroppedParam(k) {
				continue
			}
			if err := checkListParam(k); err != nil {
				return nil, err
			}
		}
		q[k] = append([]string(nil), v...)
	}
	// House convention is sort=-field; NetBox calls it ordering.
	if s := q.Get("sort"); s != "" && !q.Has("ordering") {
		q.Set("ordering", s)
	}
	q.Del("sort")
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 {
		limit = 50
	}
	q.Set("limit", strconv.Itoa(min(limit, maxPageSize)))
	if off, err := strconv.Atoi(q.Get("offset")); err != nil || off < 0 {
		q.Del("offset")
	}
	if omit := heavyOmit[t.Endpoint]; omit != "" && !q.Has("fields") && !q.Has("brief") {
		if cur := q.Get("omit"); cur == "" {
			q.Set("omit", omit)
		} else if !strings.Contains(","+cur+",", ","+omit+",") {
			q.Set("omit", cur+","+omit)
		}
	}
	return q, nil
}

type listResult struct {
	Items []json.RawMessage `json:"items"`
	Total int64             `json:"total"`
	// ParentsTruncated is set when a parent-scoped list could only cover the tenant's first maxParents parents.
	ParentsTruncated bool `json:"parents_truncated,omitempty"`
}

var errOtherTenant = &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_other_tenant",
	Message: "NetBox answered with records of another tenant, so this list is not shown; the server log names the record"}

// checkTenant fails a client's list when it holds a record of another tenant. The list was limited to the tenant, so
// such a record means the limit did not work: leaving out only that record would hide it and make the total wrong. A
// record whose tenant is null belongs to nobody else and passes. One without the field fails the list: NetBox is then
// too old to limit this type to a tenant.
func (s *scope) checkTenant(ctx context.Context, t *ObjectType, items []json.RawMessage) error {
	for _, raw := range items {
		obj, err := decodeObject(raw)
		if err != nil {
			return httpErr(&ConnError{Reason: "NetBox sent an unexpected response"})
		}
		own, err := s.ownTenant(ctx, obj)
		if err != nil {
			return err
		}
		if own || obj["tenant"] == nil {
			continue
		}
		slog.Error("netbox: a client's list held a record of another tenant", "client_id", s.clientID, "tenant_id", s.tenant,
			"endpoint", t.Endpoint, "record_id", objID(obj), "record_tenant_id", refID(obj, "tenant"))
		return errOtherTenant
	}
	return nil
}

// list runs a list query for type t within the scope. q must come from listQuery.
func (s *scope) list(ctx context.Context, t *ObjectType, q url.Values) (*listResult, error) {
	one := func(cached bool) (*listResult, error) {
		var items []json.RawMessage
		var total int64
		var err error
		if cached {
			items, total, err = s.c.ListCached(ctx, t.Endpoint, q)
		} else {
			items, total, err = s.c.List(ctx, t.Endpoint, q)
		}
		if err != nil {
			return nil, httpErr(err)
		}
		return &listResult{Items: items, Total: total}, nil
	}
	if t.Scope == ScopeGlobal {
		return one(true)
	}
	if !s.clientScoped() {
		return one(false)
	}

	switch t.Scope {
	case ScopeTenant:
		q.Set("tenant_id", s.tenantStr())
		askForTenant(q, t)
		res, err := one(false)
		if err != nil {
			return nil, err
		}
		if err := s.checkTenant(ctx, t, res.Items); err != nil {
			return nil, err
		}
		return res, nil

	case ScopeTenantFilter:
		if err := s.c.needComponentTenants(ctx); err != nil {
			return nil, httpErr(err)
		}
		q.Set("tenant_id", s.tenantStr())
		return one(false)

	case ScopeSpecial:
		g := t.Generic
		if t.Special == specialTenantAssignment {
			q.Set(g.TypeField, tenantContentType)
			q.Set(g.IDField, s.tenantStr())
			return one(false)
		}
		// The caller names the object; it must belong to the tenant.
		if len(q[g.TypeField]) != 1 || len(q[g.IDField]) != 1 {
			return nil, httpx.BadRequest("the " + g.TypeField + " and " + g.IDField + " query parameters are required (one value each)")
		}
		id, err := strconv.ParseInt(q.Get(g.IDField), 10, 64)
		if err != nil {
			return nil, httpx.BadRequest("invalid " + g.IDField)
		}
		owned, err := s.ownsContentType(ctx, q.Get(g.TypeField), id, g.ContentTypes)
		if err != nil {
			return nil, httpErr(err)
		}
		if !owned {
			return nil, httpx.NotFound("object")
		}
		return one(false)

	case ScopeParent:
		// Explicit parent ids from the caller: each must belong to the tenant.
		given := false
		for _, p := range t.Parents {
			if p.Filter == "" || !q.Has(p.Filter) {
				continue
			}
			given = true
			pt := byKey[p.Type]
			for _, v := range q[p.Filter] {
				id, err := strconv.ParseInt(v, 10, 64)
				if err != nil || id <= 0 {
					return nil, httpx.BadRequest("invalid " + p.Filter)
				}
				owned, err := s.owns(ctx, pt, id)
				if err != nil {
					return nil, httpErr(err)
				}
				if !owned {
					return nil, httpx.NotFound(pt.LabelSingular)
				}
			}
		}
		if given {
			return one(false)
		}
		// No parent named: restrict to every parent the tenant owns.
		var segments []url.Values
		truncated := false
		for _, p := range t.Parents {
			if p.Filter == "" {
				continue
			}
			ids, trunc, err := s.tenantIDs(ctx, byKey[p.Type])
			if err != nil {
				return nil, httpErr(err)
			}
			truncated = truncated || trunc
			for len(ids) > 0 {
				n := min(parentChunk, len(ids))
				segments = append(segments, url.Values{p.Filter: ids[:n]})
				ids = ids[n:]
			}
		}
		res, err := s.listSegments(ctx, t, q, segments)
		if err != nil {
			return nil, httpErr(err)
		}
		res.ParentsTruncated = truncated
		return res, nil
	}
	return nil, httpx.NotFound("NetBox object type")
}

// tenantIDs returns the ids (as strings) of the tenant's records of a tenant-scoped type, up to maxParents.
func (s *scope) tenantIDs(ctx context.Context, t *ObjectType) (ids []string, truncated bool, err error) {
	items, total, err := s.c.List(ctx, t.Endpoint, url.Values{
		"tenant_id": {s.tenantStr()}, "fields": {"id"}, "ordering": {"id"}, "limit": {strconv.Itoa(maxParents)}})
	if err != nil {
		return nil, false, err
	}
	for _, raw := range items {
		var row struct {
			ID int64 `json:"id"`
		}
		if json.Unmarshal(raw, &row) == nil && row.ID > 0 {
			ids = append(ids, strconv.FormatInt(row.ID, 10))
		}
	}
	return ids, total > int64(len(ids)), nil
}

// listSegments runs one logical list as several upstream queries (each segment adds its own filters) and
// pages across them in segment order. With a single segment the result is exactly NetBox's.
func (s *scope) listSegments(ctx context.Context, t *ObjectType, q url.Values, segments []url.Values) (*listResult, error) {
	res := &listResult{Items: []json.RawMessage{}}
	if len(segments) == 0 {
		return res, nil
	}
	with := func(seg url.Values) url.Values {
		qq := cloneValues(q)
		for k, v := range seg {
			qq[k] = v
		}
		return qq
	}
	if len(segments) == 1 {
		items, total, err := s.c.List(ctx, t.Endpoint, with(segments[0]))
		if err != nil {
			return nil, err
		}
		res.Items, res.Total = items, total
		return res, nil
	}

	counts := make([]int64, len(segments))
	errs := make([]error, len(segments))
	var wg sync.WaitGroup
	for i, seg := range segments {
		wg.Add(1)
		go func() {
			defer wg.Done()
			counts[i], errs[i] = s.c.Count(ctx, t.Endpoint, with(seg))
		}()
	}
	wg.Wait()
	for i := range segments {
		if errs[i] != nil {
			return nil, errs[i]
		}
		res.Total += counts[i]
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	skip, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	for i, seg := range segments {
		if limit <= 0 {
			break
		}
		if skip >= counts[i] {
			skip -= counts[i]
			continue
		}
		qq := with(seg)
		qq.Set("offset", strconv.FormatInt(skip, 10))
		qq.Set("limit", strconv.Itoa(limit))
		items, _, err := s.c.List(ctx, t.Endpoint, qq)
		if err != nil {
			return nil, err
		}
		res.Items = append(res.Items, items...)
		limit -= len(items)
		skip = 0
	}
	return res, nil
}
