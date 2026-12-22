package netbox

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// resolve finds the registry type named by the URL and builds the request scope. On client-scoped routes it
// also loads the client's tenant link.
func (m *module) resolve(r *http.Request, clientScoped bool) (*scope, *ObjectType, error) {
	t := byEndpoint[chi.URLParam(r, "app")+"/"+chi.URLParam(r, "model")]
	if t == nil {
		return nil, nil, httpx.NotFound("NetBox object type")
	}
	if !allClients(r) {
		// Global routes list every tenant's records. Catalog types (no tenant) list the same records on every route,
		// so only the shared catalog is open to a technician limited to some clients, wherever it is asked for.
		if (!clientScoped && t.Scope != ScopeGlobal) || (t.Scope == ScopeGlobal && !access.NetBoxShared(t.Endpoint)) {
			return nil, nil, errSelectedClients
		}
	}
	s, _, err := m.scope(r, clientScoped)
	return s, t, err
}

var errSelectedClients = httpx.Forbidden("open infrastructure from the client's page; you have access to selected clients only")

// allClients reports whether the signed-in technician works with every client. Global routes show every
// tenant's records, so a technician limited to some clients may use them only for the shared catalog.
func allClients(r *http.Request) bool {
	u := auth.From(r.Context())
	return u != nil && u.AllClients
}

// scope builds the request scope without a registry type (summary, search).
func (m *module) scope(r *http.Request, clientScoped bool) (*scope, *clientLink, error) {
	s := &scope{}
	var link *clientLink
	if clientScoped {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return nil, nil, err
		}
		if link, err = loadClientLink(r.Context(), m.a, id); err != nil {
			return nil, nil, err
		}
		s.clientID = id
	}
	c, err := NewClient(r.Context(), m.a)
	if err != nil {
		return nil, link, httpErr(err)
	}
	s.c = c
	if clientScoped {
		if link.TenantID == 0 {
			return nil, link, errNotLinked
		}
		s.tenant = link.TenantID
		s.limited = !allClients(r)
	}
	return s, link, nil
}

// readBody decodes a JSON object body, keeping numbers exact. An empty body is allowed when optional is set.
func readBody(r *http.Request, optional bool) (map[string]any, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, httpx.BadRequest("could not read request body")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		if optional {
			return map[string]any{}, nil
		}
		return nil, httpx.BadRequest("request body is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, httpx.BadRequest("invalid JSON: " + err.Error())
	}
	body, ok := v.(map[string]any)
	if !ok {
		return nil, httpx.BadRequest("the request body must be a JSON object (bulk operations are not supported)")
	}
	return body, nil
}

// errCatalogWrite refuses changes to shared catalog records by a technician limited to some clients: a region,
// platform, or tag belongs to every client's records.
var errCatalogWrite = httpx.Forbidden("shared catalog records belong to every client's infrastructure; a technician with access to all clients changes them")

func checkWritable(r *http.Request, t *ObjectType, clientScoped bool) error {
	switch {
	case t.Scope == ScopeGlobal && !allClients(r):
		return errCatalogWrite
	case t.ReadOnly:
		return &httpx.Error{Status: http.StatusMethodNotAllowed, Code: "netbox_read_only",
			Message: t.Label + " are read-only in IT-Kajigger; manage them in NetBox"}
	case !t.writable(clientScoped):
		return &httpx.Error{Status: http.StatusForbidden, Code: "netbox_global_type",
			Message: t.Label + " are a shared catalog; change them through /netbox/o/" + t.Endpoint}
	}
	return nil
}

func display(obj map[string]any, id int64) string {
	if d := str(obj, "display"); d != "" {
		return d
	}
	return "#" + strconv.FormatInt(id, 10)
}

// afterWrite records the audit entry and drops cached counts for the tenant.
func (m *module) afterWrite(r *http.Request, s *scope, t *ObjectType, action string, id int64, name string) {
	verb := map[string]string{"create": "Created", "update": "Updated", "delete": "Deleted"}[action]
	m.a.Audit(r, action, "netbox."+t.ContentType, id, s.clientID, verb+" NetBox "+t.LabelSingular+" "+name)
	switch {
	case s.clientScoped():
		s.c.cache.invalidate(summaryKey(s.tenant))
	case t.Scope != ScopeGlobal:
		// A global-route write to tenant-owned data: the affected tenant is not known here.
		s.c.cache.invalidatePrefix(summaryPrefix)
	}
}

func (m *module) listObjects(clientScoped bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		s, t, err := m.resolve(r, clientScoped)
		if err != nil {
			return err
		}
		q, err := listQuery(r.URL.Query(), t, clientScoped)
		if err != nil {
			return err
		}
		res, err := s.list(r.Context(), t, q)
		if err != nil {
			return err
		}
		httpx.OK(w, res)
		return nil
	}
}

func (m *module) getObject(clientScoped bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		s, t, err := m.resolve(r, clientScoped)
		if err != nil {
			return err
		}
		id, err := httpx.ID(r, "nbid")
		if err != nil {
			return err
		}
		raw, _, err := s.fetchOwned(r.Context(), t, id)
		if err != nil {
			return err
		}
		httpx.OK(w, raw)
		return nil
	}
}

func (m *module) createObject(clientScoped bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		s, t, err := m.resolve(r, clientScoped)
		if err != nil {
			return err
		}
		if err := checkWritable(r, t, clientScoped); err != nil {
			return err
		}
		body, err := readBody(r, false)
		if err != nil {
			return err
		}
		if clientScoped {
			if err := s.guardWrite(r.Context(), t, body, true); err != nil {
				return err
			}
		}
		raw, err := s.c.Create(r.Context(), t.Endpoint, body)
		if err != nil {
			return httpErr(err)
		}
		obj, _ := decodeObject(raw)
		id := objID(obj)
		m.afterWrite(r, s, t, "create", id, display(obj, id))
		httpx.JSON(w, http.StatusCreated, raw)
		return nil
	}
}

func (m *module) updateObject(clientScoped bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		s, t, err := m.resolve(r, clientScoped)
		if err != nil {
			return err
		}
		id, err := httpx.ID(r, "nbid")
		if err != nil {
			return err
		}
		if err := checkWritable(r, t, clientScoped); err != nil {
			return err
		}
		body, err := readBody(r, false)
		if err != nil {
			return err
		}
		if clientScoped {
			if _, _, err := s.fetchOwned(r.Context(), t, id); err != nil {
				return err
			}
			if err := s.guardWrite(r.Context(), t, body, false); err != nil {
				return err
			}
		}
		raw, err := s.c.Update(r.Context(), t.Endpoint, id, body)
		if err != nil {
			if IsNotFound(err) {
				return httpx.NotFound(t.LabelSingular)
			}
			return httpErr(err)
		}
		obj, _ := decodeObject(raw)
		m.afterWrite(r, s, t, "update", id, display(obj, id))
		httpx.OK(w, raw)
		return nil
	}
}

func (m *module) deleteObject(clientScoped bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		s, t, err := m.resolve(r, clientScoped)
		if err != nil {
			return err
		}
		id, err := httpx.ID(r, "nbid")
		if err != nil {
			return err
		}
		if err := checkWritable(r, t, clientScoped); err != nil {
			return err
		}
		// Also the ownership check on client-scoped routes; on global routes it supplies the name for the audit log.
		_, obj, err := s.fetchOwned(r.Context(), t, id)
		if err != nil {
			return err
		}
		if err := s.c.Delete(r.Context(), t.Endpoint, id); err != nil {
			if IsNotFound(err) {
				return httpx.NotFound(t.LabelSingular)
			}
			return httpErr(err)
		}
		m.afterWrite(r, s, t, "delete", id, display(obj, id))
		httpx.OK(w, map[string]any{"ok": true})
		return nil
	}
}

// objectAction serves the few nested NetBox endpoints the UI needs, after checking ownership of the parent:
// ipam/prefixes/{id}/available-ips (GET, POST) and dcim/racks/{id}/elevation (GET).
func (m *module) objectAction(w http.ResponseWriter, r *http.Request) error {
	s, t, err := m.resolve(r, true)
	if err != nil {
		return err
	}
	id, err := httpx.ID(r, "nbid")
	if err != nil {
		return err
	}
	action := chi.URLParam(r, "action")
	ctx := r.Context()
	switch {
	case t.Endpoint == "ipam/prefixes" && action == "available-ips":
		if _, _, err := s.fetchOwned(ctx, t, id); err != nil {
			return err
		}
		path := objPath(t.Endpoint, id) + "available-ips/"
		if r.Method == http.MethodGet {
			q := url.Values{"limit": {strconv.Itoa(httpx.QInt(r, "limit", 50, 1, maxPageSize))}}
			data, _, err := s.c.do(ctx, http.MethodGet, path, q, nil)
			if err != nil {
				return httpErr(err)
			}
			var items []json.RawMessage
			if err := json.Unmarshal(data, &items); err != nil {
				return httpErr(&ConnError{Reason: "NetBox sent an unexpected response"})
			}
			if items == nil {
				items = []json.RawMessage{}
			}
			httpx.OK(w, listResult{Items: items, Total: int64(len(items))})
			return nil
		}
		// POST allocates the next free address in the prefix for this tenant.
		body, err := readBody(r, true)
		if err != nil {
			return err
		}
		ipType := byEndpoint["ipam/ip-addresses"]
		if err := s.guardWrite(ctx, ipType, body, true); err != nil {
			return err
		}
		data, _, err := s.c.do(ctx, http.MethodPost, path, nil, body)
		if err != nil {
			return httpErr(err)
		}
		s.c.invalidate(ipType.Endpoint)
		obj, _ := decodeObject(data)
		ipID := objID(obj)
		m.afterWrite(r, s, ipType, "create", ipID, display(obj, ipID))
		httpx.JSON(w, http.StatusCreated, json.RawMessage(data))
		return nil

	case t.Endpoint == "dcim/racks" && action == "elevation" && r.Method == http.MethodGet:
		if _, _, err := s.fetchOwned(ctx, t, id); err != nil {
			return err
		}
		q := url.Values{}
		for _, k := range []string{"q", "face", "render", "unit_width", "unit_height", "legend_width", "margin_width",
			"exclude", "expand_devices", "include_images", "limit", "offset"} {
			if v := r.URL.Query().Get(k); v != "" {
				q.Set(k, v)
			}
		}
		if q.Get("render") != "svg" {
			q.Del("render")
			if !q.Has("limit") {
				q.Set("limit", "200")
			}
		}
		data, _, err := s.c.do(ctx, http.MethodGet, objPath(t.Endpoint, id)+"elevation/", q, nil)
		if err != nil {
			return httpErr(err)
		}
		if q.Get("render") == "svg" {
			// The drawing is NetBox markup; keep it inert if a browser opens it directly.
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data: http: https:; sandbox")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
			return nil
		}
		items, total, err := decodeList(data)
		if err != nil {
			return httpErr(err)
		}
		httpx.OK(w, listResult{Items: items, Total: total})
		return nil
	}
	return httpx.NotFound("NetBox action")
}
