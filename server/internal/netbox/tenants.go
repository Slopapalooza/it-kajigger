package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

const tenantsEndpoint = "tenancy/tenants"

type tenantInfo struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	URL  string `json:"url"` // NetBox web UI link
}

func (c *Client) tenantInfo(id int64, name, slug string) *tenantInfo {
	return &tenantInfo{ID: id, Name: name, Slug: slug, URL: c.WebURL() + "/tenancy/tenants/" + strconv.FormatInt(id, 10) + "/"}
}

// listTenants returns every NetBox tenant with the client it is linked to, if any. A technician limited to some
// clients gets only the tenants of those clients.
func (m *module) listTenants(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := NewClient(ctx, m.a)
	if err != nil {
		return httpErr(err)
	}
	q := url.Values{"ordering": {"name"}}
	if s := strings.TrimSpace(r.URL.Query().Get("q")); s != "" {
		q.Set("q", s)
	}
	raws, err := c.All(ctx, tenantsEndpoint, q, 10000)
	if err != nil {
		return httpErr(err)
	}
	rows, err := m.a.QueryMaps(ctx, `select id, name, netbox_tenant_id, archived_at is not null as archived
		from clients where netbox_tenant_id is not null`)
	if err != nil {
		return err
	}
	linked := map[int64]map[string]any{}
	for _, row := range rows {
		if tid, ok := row["netbox_tenant_id"].(int64); ok {
			linked[tid] = row
		}
	}
	// A technician limited to some clients sees only the tenants linked to those clients.
	items := make([]map[string]any, 0, len(raws))
	for _, raw := range raws {
		t, err := decodeObject(raw)
		if err != nil {
			continue
		}
		delete(t, "url") // API self-link on the NetBox host; of no use to the browser
		t["client_id"], t["client_name"], t["client_archived"] = nil, nil, false
		row := linked[objID(t)]
		if row != nil {
			t["client_id"], t["client_name"], t["client_archived"] = row["id"], row["name"], row["archived"]
		}
		if access.Limited(r) {
			cid, _ := row["id"].(int64)
			if row == nil || access.Allowed(r, &cid, false) != nil {
				continue
			}
		}
		items = append(items, t)
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// setLink stores (or clears, when tenant is nil) the tenant mapping on a client row.
func (m *module) setLink(ctx context.Context, clientID int64, tenant *tenantInfo) error {
	if tenant == nil {
		_, err := m.a.DB.Exec(ctx, `update clients set netbox_tenant_id = null, netbox_tenant_slug = null,
			netbox_tenant_name = null, updated_at = now() where id = $1`, clientID)
		return err
	}
	_, err := m.a.DB.Exec(ctx, `update clients set netbox_tenant_id = $2, netbox_tenant_slug = $3,
		netbox_tenant_name = $4, updated_at = now() where id = $1`, clientID, tenant.ID, tenant.Slug, tenant.Name)
	return err
}

// linkedClient returns the name of the client holding a tenant link, or "" when the tenant is free.
func (m *module) linkedClient(ctx context.Context, tenantID, exceptClient int64) (string, error) {
	rows, err := m.a.QueryMaps(ctx, `select name from clients where netbox_tenant_id = $1 and id <> $2 limit 1`, tenantID, exceptClient)
	if err != nil || len(rows) == 0 {
		return "", err
	}
	name, _ := rows[0]["name"].(string)
	return name, nil
}

// uniqueSlug returns base, or base-2, base-3, ... whichever is not used yet on the endpoint.
func (c *Client) uniqueSlug(ctx context.Context, endpoint, base string) (string, error) {
	for i := 1; i <= 100; i++ {
		slug := base
		if i > 1 {
			suffix := "-" + strconv.Itoa(i)
			slug = strings.TrimRight(base[:min(len(base), 100-len(suffix))], "-") + suffix
		}
		n, err := c.Count(ctx, endpoint, url.Values{"slug": {slug}})
		if err != nil {
			return "", err
		}
		if n == 0 {
			return slug, nil
		}
	}
	return "", errors.New("netbox: could not find a free slug for " + base)
}

// findOrCreateTenant returns the tenant named like the client, creating it when missing.
// With onlyNew (a technician limited to some clients) an existing tenant of that name is never linked: such a
// technician cannot see other tenants, and renaming a client to match another's tenant must not open its records.
func (m *module) findOrCreateTenant(ctx context.Context, c *Client, clientID int64, clientName string, onlyNew bool) (*tenantInfo, bool, error) {
	name := truncate(strings.TrimSpace(clientName), 100)
	existing, err := c.First(ctx, tenantsEndpoint, url.Values{"name__ie": {name}})
	if err != nil {
		return nil, false, httpErr(err)
	}
	if existing != nil && onlyNew {
		return nil, false, &httpx.Error{Status: http.StatusConflict, Code: "netbox_tenant_exists",
			Message: "NetBox already has a tenant named \"" + name + "\"; an administrator can link it to this client"}
	}
	if existing != nil {
		id := objID(existing)
		other, err := m.linkedClient(ctx, id, clientID)
		if err != nil {
			return nil, false, err
		}
		if other != "" {
			return nil, false, httpx.Conflict("a NetBox tenant named \"" + name + "\" already exists and is linked to client \"" + other + "\"")
		}
		return c.tenantInfo(id, str(existing, "name"), str(existing, "slug")), false, nil
	}
	slug, err := c.uniqueSlug(ctx, tenantsEndpoint, slugify(name, "client"))
	if err != nil {
		return nil, false, httpErr(err)
	}
	raw, err := c.Create(ctx, tenantsEndpoint, map[string]any{"name": name, "slug": slug,
		"description": "IT-Kajigger client"})
	if err != nil {
		return nil, false, httpErr(err)
	}
	t, err := decodeObject(raw)
	if err != nil {
		return nil, false, err
	}
	return c.tenantInfo(objID(t), str(t, "name"), str(t, "slug")), true, nil
}

func (m *module) linkClient(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		TenantID int64 `json:"tenant_id"`
		Create   bool  `json:"create"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if (in.TenantID > 0) == in.Create {
		return httpx.BadRequest("send either tenant_id or create: true")
	}
	link, err := loadClientLink(ctx, m.a, id)
	if err != nil {
		return err
	}
	c, err := NewClient(ctx, m.a)
	if err != nil {
		return httpErr(err)
	}
	if link.TenantID > 0 && link.TenantID != in.TenantID {
		return &httpx.Error{Status: http.StatusConflict, Code: "netbox_already_linked",
			Message: "this client is already linked to NetBox tenant \"" + link.TenantName + "\"; unlink it first"}
	}

	// A technician limited to some clients sees only their clients' tenants, so may create a tenant but not pick
	// an existing one (it may hold another client's records).
	limited := access.Limited(r)
	if limited && !in.Create && in.TenantID != link.TenantID {
		return httpx.Forbidden("an administrator links existing NetBox tenants; you can create a new tenant for this client")
	}

	var tenant *tenantInfo
	created := false
	if in.Create {
		if tenant, created, err = m.findOrCreateTenant(ctx, c, id, link.ClientName, limited); err != nil {
			return err
		}
	} else {
		raw, err := c.Get(ctx, tenantsEndpoint, in.TenantID, nil)
		if IsNotFound(err) {
			return httpx.NotFound("NetBox tenant")
		}
		if err != nil {
			return httpErr(err)
		}
		t, err := decodeObject(raw)
		if err != nil {
			return err
		}
		other, err := m.linkedClient(ctx, in.TenantID, id)
		if err != nil {
			return err
		}
		if other != "" {
			return &httpx.Error{Status: http.StatusConflict, Code: "netbox_tenant_in_use",
				Message: "that NetBox tenant is already linked to client \"" + other + "\""}
		}
		tenant = c.tenantInfo(in.TenantID, str(t, "name"), str(t, "slug"))
	}
	if err := m.setLink(ctx, id, tenant); err != nil {
		return err // a link race on the same tenant hits the unique index and answers 409
	}
	if created {
		m.a.Audit(r, "create", "netbox.tenancy.tenant", tenant.ID, id, "Created NetBox tenant "+tenant.Name)
	}
	m.a.Audit(r, "update", "client", id, id, "Linked client to NetBox tenant "+tenant.Name)
	httpx.OK(w, map[string]any{"linked": true, "created": created, "tenant": tenant})
	return nil
}

func (m *module) unlinkClient(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	link, err := loadClientLink(ctx, m.a, id)
	if err != nil {
		return err
	}
	if link.TenantID > 0 {
		if err := m.setLink(ctx, id, nil); err != nil {
			return err
		}
		m.a.Audit(r, "update", "client", id, id, "Unlinked client from NetBox tenant "+link.TenantName)
	}
	httpx.OK(w, map[string]any{"linked": false, "tenant": nil})
	return nil
}

type syncPair struct {
	ClientID   int64  `json:"client_id"`
	ClientName string `json:"client_name"`
	TenantID   int64  `json:"tenant_id"`
	TenantName string `json:"tenant_name"`
}

// syncTenants pairs clients and tenants by name, then optionally creates the missing side.
func (m *module) syncTenants(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Import bool `json:"import"`
		Export bool `json:"export"`
	}
	if data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20)); len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &in); err != nil {
			return httpx.BadRequest("invalid JSON: " + err.Error())
		}
	}
	c, err := NewClient(ctx, m.a)
	if err != nil {
		return httpErr(err)
	}
	raws, err := c.All(ctx, tenantsEndpoint, url.Values{"ordering": {"id"}}, 10000)
	if err != nil {
		return httpErr(err)
	}
	type tenant struct {
		ID         int64
		Name, Slug string
	}
	tenants := make([]tenant, 0, len(raws))
	tenantByID := map[int64]tenant{}
	for _, raw := range raws {
		if t, err := decodeObject(raw); err == nil {
			tn := tenant{objID(t), str(t, "name"), str(t, "slug")}
			tenants = append(tenants, tn)
			tenantByID[tn.ID] = tn
		}
	}
	rows, err := m.a.QueryMaps(ctx, `select id, name, netbox_tenant_id, netbox_tenant_slug, netbox_tenant_name,
		archived_at is not null as archived from clients order by id`)
	if err != nil {
		return err
	}

	linked, clientsCreated, tenantsCreated := []syncPair{}, []syncPair{}, []syncPair{}
	stale, problems := []syncPair{}, []string{}
	refreshed := 0
	taken := map[int64]bool{} // tenant ids that already have a client
	type client struct {
		ID   int64
		Name string
	}
	var free []client // active clients without a tenant
	for _, row := range rows {
		id, _ := row["id"].(int64)
		name, _ := row["name"].(string)
		tid, isLinked := row["netbox_tenant_id"].(int64)
		archived, _ := row["archived"].(bool)
		switch {
		case isLinked:
			taken[tid] = true
			tn, exists := tenantByID[tid]
			storedName, _ := row["netbox_tenant_name"].(string)
			storedSlug, _ := row["netbox_tenant_slug"].(string)
			if !exists {
				stale = append(stale, syncPair{id, name, tid, storedName})
			} else if tn.Name != storedName || tn.Slug != storedSlug {
				// The tenant was renamed in NetBox; keep the stored copy current.
				if err := m.setLink(ctx, id, c.tenantInfo(tn.ID, tn.Name, tn.Slug)); err != nil {
					return err
				}
				refreshed++
			}
		case !archived:
			free = append(free, client{id, name})
		}
	}

	// 1. Link clients and tenants whose names match, ignoring case.
	byName := map[string][]tenant{}
	for _, tn := range tenants {
		if !taken[tn.ID] {
			key := strings.ToLower(strings.TrimSpace(tn.Name))
			byName[key] = append(byName[key], tn)
		}
	}
	var unmatched []client
	for _, cl := range free {
		key := strings.ToLower(strings.TrimSpace(cl.Name))
		if cands := byName[key]; len(cands) > 0 {
			tn := cands[0]
			byName[key] = cands[1:]
			if err := m.setLink(ctx, cl.ID, c.tenantInfo(tn.ID, tn.Name, tn.Slug)); err != nil {
				return err
			}
			taken[tn.ID] = true
			linked = append(linked, syncPair{cl.ID, cl.Name, tn.ID, tn.Name})
			continue
		}
		unmatched = append(unmatched, cl)
	}

	// 2. Import: a client for every tenant that still has none.
	remainingTenants := 0
	for _, tn := range tenants {
		if taken[tn.ID] {
			continue
		}
		if !in.Import {
			remainingTenants++
			continue
		}
		var id int64
		// Device approval as for any new client (the client_defaults setting, review B-01).
		err := m.a.DB.QueryRow(ctx, `insert into clients(name, netbox_tenant_id, netbox_tenant_slug, netbox_tenant_name, device_approval)
			values($1, $2, $3, $4, coalesce((select value ->> 'device_approval' from settings where key = 'client_defaults'), 'manual'))
			on conflict do nothing returning id`, tn.Name, tn.ID, tn.Slug, tn.Name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			remainingTenants++
			problems = append(problems, "could not create a client for tenant \""+tn.Name+"\": a client with that name already exists")
			continue
		}
		if err != nil {
			return err
		}
		taken[tn.ID] = true
		clientsCreated = append(clientsCreated, syncPair{id, tn.Name, tn.ID, tn.Name})
	}

	// 3. Export: a tenant for every client that still has none.
	remainingClients := 0
	for _, cl := range unmatched {
		if !in.Export {
			remainingClients++
			continue
		}
		tn, _, err := m.findOrCreateTenant(ctx, c, cl.ID, cl.Name, false)
		if err == nil {
			err = m.setLink(ctx, cl.ID, tn)
		}
		if err != nil {
			remainingClients++
			problems = append(problems, "could not create a tenant for client \""+cl.Name+"\": "+err.Error())
			continue
		}
		tenantsCreated = append(tenantsCreated, syncPair{cl.ID, cl.Name, tn.ID, tn.Name})
	}

	m.a.Audit(r, "update", "netbox.tenancy.tenant", "", 0, "Synchronized NetBox tenants: "+
		strconv.Itoa(len(linked))+" linked, "+strconv.Itoa(len(clientsCreated))+" clients created, "+
		strconv.Itoa(len(tenantsCreated))+" tenants created")
	httpx.OK(w, map[string]any{
		"linked": linked, "clients_created": clientsCreated, "tenants_created": tenantsCreated,
		"refreshed": refreshed, "stale_links": stale, "errors": problems,
		"unlinked_clients": remainingClients, "unlinked_tenants": remainingTenants,
	})
	return nil
}

// ---------------------------------------------------------------- summary and search

const summaryPrefix = "summary/"

// summaryKey is the cache "endpoint" under which a tenant's counts are kept.
func summaryKey(tenant int64) string { return summaryPrefix + strconv.FormatInt(tenant, 10) }

// summaryTypes are the types counted for a tenant: everything NetBox can count with one tenant filter.
func summaryTypes() []*ObjectType {
	var out []*ObjectType
	for _, t := range allTypes {
		if t.Scope == ScopeTenant || t.Scope == ScopeTenantFilter || t.Special == specialTenantAssignment {
			out = append(out, t)
		}
	}
	return out
}

func (m *module) summary(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	link, err := loadClientLink(ctx, m.a, id)
	if err != nil {
		return err
	}
	out := map[string]any{"configured": true, "linked": link.TenantID > 0, "tenant": nil, "counts": map[string]any{}}
	c, err := NewClient(ctx, m.a)
	if errors.Is(err, ErrNotConfigured) {
		out["configured"] = false
		httpx.OK(w, out)
		return nil
	}
	if err != nil {
		return err
	}
	if link.TenantID == 0 {
		httpx.OK(w, out)
		return nil
	}
	out["tenant"] = c.tenantInfo(link.TenantID, link.TenantName, link.TenantSlug)

	key := summaryKey(link.TenantID) + "\x00counts"
	if r.URL.Query().Get("refresh") == "" {
		if v, ok := c.cache.get(key); ok {
			out["counts"] = v
			httpx.OK(w, out)
			return nil
		}
	}
	// The tenant may have been deleted in NetBox since it was linked.
	if _, err := c.Get(ctx, tenantsEndpoint, link.TenantID, url.Values{"brief": {"true"}}); err != nil {
		if IsNotFound(err) {
			out["tenant_missing"] = true
			httpx.OK(w, out)
			return nil
		}
		return httpErr(err)
	}
	s := &scope{c: c, clientID: id, tenant: link.TenantID}
	types := summaryTypes()
	noComponents := c.needComponentTenants(ctx) != nil // their counts would be those of every tenant
	counts := make([]any, len(types))
	errs := make([]error, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := url.Values{"tenant_id": {s.tenantStr()}}
			switch {
			case t.Scope == ScopeTenantFilter && noComponents:
				return
			case t.Scope == ScopeTenant:
				// One record comes with the count, to see that NetBox has a tenant for this type.
				q.Set("fields", "id,tenant")
				q.Set("limit", "1")
				items, n, err := c.List(ctx, t.Endpoint, q)
				if err != nil {
					errs[i] = err
				} else if s.checkTenant(ctx, t, items) == nil {
					counts[i] = n
				}
				return
			case t.Special == specialTenantAssignment:
				q = url.Values{t.Generic.TypeField: {tenantContentType}, t.Generic.IDField: {s.tenantStr()}}
			}
			n, err := c.Count(ctx, t.Endpoint, q)
			if err != nil {
				errs[i] = err
				return
			}
			counts[i] = n
		}()
	}
	wg.Wait()
	result := make(map[string]any, len(types))
	partial := false
	for i, t := range types {
		if errs[i] != nil {
			if !skippableAPIError(errs[i]) {
				return httpErr(errs[i]) // NetBox is unreachable or failed; a type it refuses just leaves that count null
			}
			partial = true
		}
		result[t.Key] = counts[i]
	}
	if !partial {
		c.cache.set(key, result, summaryTTL)
	}
	out["counts"] = result
	httpx.OK(w, out)
	return nil
}

type searchHit struct {
	Type          string `json:"type"` // registry key
	Endpoint      string `json:"endpoint"`
	LabelSingular string `json:"label_singular"`
	Icon          string `json:"icon"`
	ID            int64  `json:"id"`
	Display       string `json:"display"`
	Description   string `json:"description"`
}

// search returns the top matches for q across the primary tenant-scoped types.
func (m *module) search(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, _, err := m.scope(r, true)
	if err != nil {
		return err
	}
	term := strings.TrimSpace(r.URL.Query().Get("q"))
	if term == "" {
		httpx.OK(w, map[string]any{"items": []searchHit{}, "total": 0, "totals": map[string]int64{}})
		return nil
	}
	var types []*ObjectType
	for _, t := range allTypes {
		if t.Primary && (t.Scope == ScopeTenant || t.Scope == ScopeTenantFilter) {
			types = append(types, t)
		}
	}
	hits := make([][]searchHit, len(types))
	totals := make([]int64, len(types))
	errs := make([]error, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items, total, err := s.c.List(ctx, t.Endpoint, url.Values{
				"q": {term}, "tenant_id": {s.tenantStr()}, "limit": {"5"}, "brief": {"true"}})
			if err != nil {
				errs[i] = err
				return
			}
			totals[i] = total
			for _, raw := range items {
				var row struct {
					ID          int64  `json:"id"`
					Display     string `json:"display"`
					Description string `json:"description"`
				}
				if json.Unmarshal(raw, &row) == nil {
					hits[i] = append(hits[i], searchHit{t.Key, t.Endpoint, t.LabelSingular, t.Icon, row.ID, row.Display, row.Description})
				}
			}
		}()
	}
	wg.Wait()
	items := []searchHit{}
	byType := map[string]int64{}
	var total int64
	for i, t := range types {
		if errs[i] != nil && !skippableAPIError(errs[i]) {
			return httpErr(errs[i])
		}
		items = append(items, hits[i]...)
		if totals[i] > 0 {
			byType[t.Key] = totals[i]
		}
		total += totals[i]
	}
	httpx.OK(w, map[string]any{"items": items, "total": total, "totals": byType})
	return nil
}

// skippableAPIError reports whether NetBox refused one type of a multi-type request in a way that only means the
// type does not apply (a filter it does not know, a type this token may not read): 400, 403, or 404. A server error
// is not skipped, so a failing NetBox is not shown as an empty result.
func skippableAPIError(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == 400 || ae.Status == 403 || ae.Status == 404)
}
