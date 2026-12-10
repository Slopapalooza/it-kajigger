package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// This file is the contract other modules (rmm) call. Keep the signatures stable.

var (
	// ErrNotConfigured means no NetBox URL/token has been saved yet.
	ErrNotConfigured = errors.New("netbox: integration is not configured")
	// ErrNoTenant means the client is not linked to a NetBox tenant.
	ErrNoTenant = errors.New("netbox: client is not linked to a tenant")
)

// DeviceFacts is what the RMM agent knows about an endpoint, used to find or create its NetBox record.
type DeviceFacts struct {
	ClientID     int64
	Hostname     string
	Role         string // workstation | server
	IsVirtual    bool
	Manufacturer string
	Model        string
	Serial       string
	OSName       string
	OSVersion    string
	CPUCores     int
	RAMBytes     int64
	DiskBytes    int64
	SiteID       int64 // preferred NetBox site id, 0 = pick the tenant's first site (create "Main" if none)
	LocalIPs     []string
	MACs         []string
	// Existing link, if any. When set, the record is updated instead of searched for.
	ObjectType string // "dcim.device" | "virtualization.virtualmachine"
	ObjectID   int64
}

const (
	typeDevice         = "dcim.device"
	typeVM             = "virtualization.virtualmachine"
	devicesEndpoint    = "dcim/devices"
	vmsEndpoint        = "virtualization/virtual-machines"
	managedTag         = "kajigger-managed"
	managedDescription = "Managed by the IT-Kajigger agent"
	ensureCacheTTL     = 10 * time.Minute
)

// ensureLocks serializes find-or-create steps per catalog name, per tenant site, and per device, so
// concurrent EnsureDevice calls in this process never create the same record twice.
var ensureLocks keyedMutex

// EnsureDevice finds (by existing link, then serial, then name within the tenant) or creates the NetBox
// device / virtual machine for an endpoint, updates the facts NetBox tracks, and returns the record.
func EnsureDevice(ctx context.Context, a *app.App, f DeviceFacts) (objectType string, objectID int64, err error) {
	c, err := NewClient(ctx, a)
	if err != nil {
		return "", 0, err
	}
	var clientName string
	var tenant *int64
	err = a.DB.QueryRow(ctx, `select name, netbox_tenant_id from clients where id = $1`, f.ClientID).Scan(&clientName, &tenant)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && tenant == nil) {
		return "", 0, ErrNoTenant
	}
	if err != nil {
		return "", 0, err
	}
	f.Hostname = truncate(strings.TrimSpace(f.Hostname), 64)
	if f.Hostname == "" {
		return "", 0, errors.New("netbox: a host name is required")
	}
	f.Serial = truncate(cleanFact(f.Serial), 50)
	e := &ensurer{c: c, tenant: *tenant, clientName: clientName, f: f}

	unlock := ensureLocks.lock(fmt.Sprintf("device/%d/%s", e.tenant, strings.ToLower(f.Hostname)))
	defer unlock()

	// 1. The record linked earlier, when it still exists and still belongs to the client's tenant (a device moved
	// to another client keeps its old link until this run replaces it).
	if f.ObjectID > 0 && (f.ObjectType == typeDevice || f.ObjectType == typeVM) {
		obj, err := e.get(ctx, f.ObjectType, f.ObjectID)
		if err != nil {
			return "", 0, err
		}
		if obj != nil && refID(obj, "tenant") == e.tenant {
			return f.ObjectType, f.ObjectID, e.update(ctx, f.ObjectType, obj)
		}
	}
	kind := typeDevice
	if f.IsVirtual {
		kind = typeVM
	}
	// 2. A record a human (or an earlier run) already made: same serial, else same name, within the tenant.
	obj, err := e.find(ctx, kind)
	if err != nil {
		return "", 0, err
	}
	if obj != nil {
		return kind, objID(obj), e.update(ctx, kind, obj)
	}
	// 3. A new record. A stale catalog id (deleted in NetBox since it was cached) is retried once.
	obj, err = e.create(ctx, kind)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusBadRequest {
		c.cache.invalidate("ensure")
		obj, err = e.create(ctx, kind)
	}
	if err != nil {
		return "", 0, err
	}
	c.cache.invalidate(summaryKey(e.tenant)) // the tenant's device count just changed
	return kind, objID(obj), nil
}

// ObjectURL returns the NetBox web UI link for a record, or "" when NetBox is not configured.
func ObjectURL(ctx context.Context, a *app.App, objectType string, objectID int64) string {
	cfg, _, err := loadConfig(ctx, a)
	if err != nil || objectID <= 0 {
		return ""
	}
	base := cfg.PublicURL
	if base == "" {
		base = cfg.URL
	}
	if base == "" {
		return ""
	}
	switch objectType {
	case typeDevice:
		return base + "/dcim/devices/" + strconv.FormatInt(objectID, 10) + "/"
	case typeVM:
		return base + "/virtualization/virtual-machines/" + strconv.FormatInt(objectID, 10) + "/"
	}
	return ""
}

// Ensure returns the first record matching lookup, creating it from body when there is none.
// It tolerates losing a creation race against another writer.
func (c *Client) Ensure(ctx context.Context, endpoint string, lookup url.Values, body map[string]any) (obj map[string]any, created bool, err error) {
	if obj, err = c.First(ctx, endpoint, lookup); err != nil || obj != nil {
		return obj, false, err
	}
	raw, err := c.Create(ctx, endpoint, body)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest {
			if again, err2 := c.First(ctx, endpoint, lookup); err2 == nil && again != nil {
				return again, false, nil
			}
		}
		return nil, false, err
	}
	obj, err = decodeObject(raw)
	return obj, true, err
}

type ensurer struct {
	c          *Client
	tenant     int64
	clientName string
	f          DeviceFacts
}

func endpointFor(objectType string) string {
	if objectType == typeVM {
		return vmsEndpoint
	}
	return devicesEndpoint
}

func (e *ensurer) tenantStr() string { return strconv.FormatInt(e.tenant, 10) }

func (e *ensurer) get(ctx context.Context, objectType string, id int64) (map[string]any, error) {
	raw, err := e.c.Get(ctx, endpointFor(objectType), id, url.Values{"omit": {"config_context"}})
	if IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeObject(raw)
}

func (e *ensurer) find(ctx context.Context, objectType string) (map[string]any, error) {
	endpoint := endpointFor(objectType)
	base := url.Values{"tenant_id": {e.tenantStr()}, "omit": {"config_context"}}
	if e.f.Serial != "" {
		q := cloneValues(base)
		q.Set("serial", e.f.Serial)
		if obj, err := e.c.First(ctx, endpoint, q); err != nil || obj != nil {
			return obj, err
		}
	}
	q := cloneValues(base)
	q.Set("name__ie", e.f.Hostname)
	return e.c.First(ctx, endpoint, q)
}

// catalog returns the id of a shared catalog record, creating it when missing. Ids are remembered briefly.
func (e *ensurer) catalog(ctx context.Context, endpoint, name string, lookup url.Values, body func() (map[string]any, error)) (int64, error) {
	key := "ensure\x00" + endpoint + "\x00" + strings.ToLower(name)
	if v, ok := e.c.cache.get(key); ok {
		return v.(int64), nil
	}
	unlock := ensureLocks.lock(key)
	defer unlock()
	if v, ok := e.c.cache.get(key); ok {
		return v.(int64), nil
	}
	obj, err := e.c.First(ctx, endpoint, lookup)
	if err != nil {
		return 0, err
	}
	if obj == nil {
		b, err := body()
		if err != nil {
			return 0, err
		}
		if obj, _, err = e.c.Ensure(ctx, endpoint, lookup, b); err != nil {
			return 0, err
		}
	}
	id := objID(obj)
	e.c.cache.set(key, id, ensureCacheTTL)
	return id, nil
}

// named finds or creates a catalog record that is identified by a unique name and slug.
func (e *ensurer) named(ctx context.Context, endpoint, name string, extra map[string]any) (int64, error) {
	name = truncate(strings.TrimSpace(name), 100)
	return e.catalog(ctx, endpoint, name, url.Values{"name__ie": {name}}, func() (map[string]any, error) {
		slug, err := e.c.uniqueSlug(ctx, endpoint, slugify(name, "item"))
		if err != nil {
			return nil, err
		}
		body := map[string]any{"name": name, "slug": slug}
		for k, v := range extra {
			body[k] = v
		}
		return body, nil
	})
}

func (e *ensurer) roleName() string {
	if strings.EqualFold(strings.TrimSpace(e.f.Role), "server") {
		return "Server"
	}
	return "Workstation"
}

func (e *ensurer) tagID(ctx context.Context) (int64, error) {
	return e.catalog(ctx, "extras/tags", managedTag, url.Values{"slug": {managedTag}}, func() (map[string]any, error) {
		return map[string]any{"name": managedTag, "slug": managedTag, "color": "2196f3",
			"description": "Created or updated by the IT-Kajigger agent"}, nil
	})
}

// platformID resolves the operating system name to a platform, or 0 when the agent reported none.
func (e *ensurer) platformID(ctx context.Context) (int64, error) {
	name := cleanFact(e.f.OSName)
	if name == "" {
		return 0, nil
	}
	return e.named(ctx, "dcim/platforms", name, nil)
}

// siteID picks the preferred site, else the tenant's first site, else creates "<client name> - Main".
func (e *ensurer) siteID(ctx context.Context) (int64, error) {
	if e.f.SiteID > 0 {
		n, err := e.c.Count(ctx, "dcim/sites", url.Values{"id": {strconv.FormatInt(e.f.SiteID, 10)}, "tenant_id": {e.tenantStr()}})
		if err != nil {
			return 0, err
		}
		if n > 0 {
			return e.f.SiteID, nil
		}
	}
	unlock := ensureLocks.lock("site/" + e.tenantStr())
	defer unlock()
	first, err := e.c.First(ctx, "dcim/sites", url.Values{"tenant_id": {e.tenantStr()}, "brief": {"true"}})
	if err != nil {
		return 0, err
	}
	if first != nil {
		return objID(first), nil
	}
	name := truncate(strings.TrimSpace(e.clientName), 100-len(" - Main")) + " - Main"
	slug, err := e.c.uniqueSlug(ctx, "dcim/sites", slugify(name, "main"))
	if err != nil {
		return 0, err
	}
	site, _, err := e.c.Ensure(ctx, "dcim/sites", url.Values{"tenant_id": {e.tenantStr()}, "name__ie": {name}},
		map[string]any{"name": name, "slug": slug, "status": "active", "tenant": e.tenant})
	if err != nil {
		return 0, err
	}
	return objID(site), nil
}

func (e *ensurer) deviceTypeID(ctx context.Context) (int64, error) {
	mfrName := cleanFact(e.f.Manufacturer)
	if mfrName == "" {
		mfrName = "Unknown"
	}
	model := truncate(cleanFact(e.f.Model), 100)
	if model == "" {
		model = "Generic " + e.roleName()
	}
	mfr, err := e.named(ctx, "dcim/manufacturers", mfrName, nil)
	if err != nil {
		return 0, err
	}
	mfrID := strconv.FormatInt(mfr, 10)
	return e.catalog(ctx, "dcim/device-types", mfrID+"/"+model, url.Values{"manufacturer_id": {mfrID}, "model__ie": {model}},
		func() (map[string]any, error) {
			slug, err := e.c.uniqueSlug(ctx, "dcim/device-types", slugify(mfrName+" "+model, "device-type"))
			if err != nil {
				return nil, err
			}
			// Height 0: endpoints are not rack-mounted until someone says so in NetBox.
			return map[string]any{"manufacturer": mfr, "model": model, "slug": slug, "u_height": 0}, nil
		})
}

func (e *ensurer) create(ctx context.Context, objectType string) (map[string]any, error) {
	tag, err := e.tagID(ctx)
	if err != nil {
		return nil, err
	}
	site, err := e.siteID(ctx)
	if err != nil {
		return nil, err
	}
	platform, err := e.platformID(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"name": e.f.Hostname, "site": site, "tenant": e.tenant, "status": "active",
		"tags": []int64{tag}, "description": managedDescription,
	}
	if platform > 0 {
		body["platform"] = platform
	}
	if e.f.Serial != "" {
		body["serial"] = e.f.Serial
	}
	if objectType == typeVM {
		if e.f.CPUCores > 0 {
			body["vcpus"] = e.f.CPUCores
		}
		if mb := memoryMB(e.f.RAMBytes); mb > 0 {
			body["memory"] = mb
		}
		if mb := diskMB(e.f.DiskBytes); mb > 0 {
			body["disk"] = mb
		}
	} else {
		if body["device_type"], err = e.deviceTypeID(ctx); err != nil {
			return nil, err
		}
		role := e.roleName()
		color := map[string]string{"Server": "3f51b5", "Workstation": "009688"}[role]
		if body["role"], err = e.named(ctx, "dcim/device-roles", role, map[string]any{"color": color, "vm_role": role == "Server"}); err != nil {
			return nil, err
		}
	}
	raw, err := e.c.Create(ctx, endpointFor(objectType), body)
	if err != nil {
		return nil, err
	}
	return decodeObject(raw)
}

// update changes only the facts the agent owns: platform, a missing serial, VM sizing, the managed tag, and
// an empty description. Name, site, rack, role, and tenant are never touched.
func (e *ensurer) update(ctx context.Context, objectType string, obj map[string]any) error {
	patch := map[string]any{}
	platform, err := e.platformID(ctx)
	if err != nil {
		return err
	}
	if platform > 0 && refID(obj, "platform") != platform {
		patch["platform"] = platform
	}
	if e.f.Serial != "" && strings.TrimSpace(str(obj, "serial")) == "" {
		patch["serial"] = e.f.Serial
	}
	if objectType == typeVM {
		if e.f.CPUCores > 0 && number(obj, "vcpus") != float64(e.f.CPUCores) {
			patch["vcpus"] = e.f.CPUCores
		}
		if mb := memoryMB(e.f.RAMBytes); mb > 0 && number(obj, "memory") != float64(mb) {
			patch["memory"] = mb
		}
		// NetBox derives disk from the virtual disks once any exist.
		if mb := diskMB(e.f.DiskBytes); mb > 0 && number(obj, "virtual_disk_count") == 0 && number(obj, "disk") != float64(mb) {
			patch["disk"] = mb
		}
	}
	tag, err := e.tagID(ctx)
	if err != nil {
		return err
	}
	tags, tagged := []int64{}, false
	if list, ok := obj["tags"].([]any); ok {
		for _, item := range list {
			if tm, ok := item.(map[string]any); ok {
				id := objID(tm)
				tags = append(tags, id)
				tagged = tagged || id == tag
			}
		}
	}
	if !tagged {
		patch["tags"] = append(tags, tag)
	}
	if strings.TrimSpace(str(obj, "description")) == "" {
		patch["description"] = managedDescription
	}
	if len(patch) == 0 {
		return nil
	}
	_, err = e.c.Update(ctx, endpointFor(objectType), objID(obj), patch)
	return err
}

// cleanFact drops the placeholder strings firmware reports when a field was never filled in.
func cleanFact(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "to be filled by o.e.m.", "default string", "system manufacturer", "system product name",
		"system serial number", "system version", "chassis serial number", "none", "n/a", "na", "unknown",
		"not specified", "not applicable", "not available", "invalid", "oem", "0", "00000000", "123456789":
		return ""
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 { // do not cut a UTF-8 sequence in half
		n--
	}
	return s[:n]
}

// memoryMB converts bytes to the MiB figure NetBox stores for VM memory.
func memoryMB(b int64) int64 { return b / (1 << 20) }

// diskMB converts bytes to the decimal MB figure NetBox stores for VM disk.
func diskMB(b int64) int64 { return b / 1_000_000 }

func number(m map[string]any, key string) float64 {
	switch t := m[key].(type) {
	case json.Number:
		f, _ := t.Float64()
		return f
	case float64:
		return t
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	}
	return 0
}
