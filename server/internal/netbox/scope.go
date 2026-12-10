package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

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
}

func (s *scope) clientScoped() bool { return s.tenant > 0 }

func (s *scope) tenantStr() string { return strconv.FormatInt(s.tenant, 10) }

// ---------------------------------------------------------------- ownership

// owns reports whether record id of type t belongs to the scope's tenant.
func (s *scope) owns(ctx context.Context, t *ObjectType, id int64) (bool, error) {
	switch t.Scope {
	case ScopeTenant, ScopeTenantFilter:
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

// ownsObject is owns for a record that was already fetched in full.
func (s *scope) ownsObject(ctx context.Context, t *ObjectType, id int64, obj map[string]any) (bool, error) {
	switch t.Scope {
	case ScopeTenant:
		return refID(obj, "tenant") == s.tenant, nil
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
			continue
		}
		tt := byEndpoint[*target]
		if tt == nil || tt.Scope == ScopeGlobal {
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
		return nil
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
		if obj["tenant"] == nil {
			return nil
		}
	}
	return notFound
}

// ---------------------------------------------------------------- lists

// Query parameters a client-scoped caller may not set: the tenant is always forced.
var tenantParams = []string{"tenant", "tenant_id", "tenant_group", "tenant_group_id"}

func isTenantParam(key string) bool {
	for _, p := range tenantParams {
		if key == p || strings.HasPrefix(key, p+"__") {
			return true
		}
	}
	return false
}

// listQuery turns the caller's query string into the query sent to NetBox.
func listQuery(in url.Values, t *ObjectType, clientScoped bool) url.Values {
	q := url.Values{}
	for k, v := range in {
		if clientScoped && isTenantParam(k) {
			continue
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
	return q
}

type listResult struct {
	Items []json.RawMessage `json:"items"`
	Total int64             `json:"total"`
	// ParentsTruncated is set when a parent-scoped list could only cover the tenant's first maxParents parents.
	ParentsTruncated bool `json:"parents_truncated,omitempty"`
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
	case ScopeTenant, ScopeTenantFilter:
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
