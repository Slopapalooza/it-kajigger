package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// maxExportRecords is the most records of one type that Export reads.
const maxExportRecords = 50_000

// ExportTable is one type of a client's infrastructure records as text, for the documentation in a client export.
type ExportTable struct {
	Label    string // "IP Addresses"
	Headings []string
	Rows     [][]string
}

// WirelessKey is the shared key of a wireless LAN or link.
type WirelessKey struct{ SSID, Description, Auth, Key string }

// ExportResult is what Export read. Warnings say what is missing, for the technician who made the export.
type ExportResult struct {
	Tables   []ExportTable
	Wireless []WirelessKey
	Warnings []string
}

// Export reads the client's own NetBox records: every type with a tenant field, and what belongs to those records
// (interfaces, modules, services, and the like), with their list columns and custom fields. The shared catalog, journal
// entries, and the change log are left out. Comments are written for the provider's own staff, so they are included
// only withComments. The result is empty when NetBox is not set up or the client is not linked to a tenant. What
// cannot be read becomes a warning.
func Export(ctx context.Context, a *app.App, clientID int64, withComments bool) (*ExportResult, error) {
	link, err := loadClientLink(ctx, a, clientID)
	if err != nil {
		return nil, err
	}
	if link.TenantID == 0 {
		return &ExportResult{}, nil
	}
	c, err := NewClient(ctx, a)
	if errors.Is(err, ErrNotConfigured) {
		return &ExportResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	return newExporter(&scope{c: c, clientID: clientID, tenant: link.TenantID}, withComments).run(ctx)
}

// exporter reads a tenant's records type by type. It remembers which records are the tenant's, because a type without
// a tenant field is read, and checked, by the record it belongs to.
type exporter struct {
	s            *scope
	withComments bool
	out          *ExportResult
	tables       map[string]ExportTable
	ids          map[string][]string        // by type: the ids of the tenant's records, in the order they were read
	owned        map[string]map[string]bool // the same ids, to look one up
	failed       map[string]bool            // types that could not be read
}

func newExporter(s *scope, withComments bool) *exporter {
	return &exporter{s: s, withComments: withComments, out: &ExportResult{}, tables: map[string]ExportTable{},
		ids: map[string][]string{}, owned: map[string]map[string]bool{}, failed: map[string]bool{}}
}

// exportOrder is the order the types are read in: those with a tenant, those that belong to one of these, and those
// that may point at either (a MAC address at an interface).
func exportOrder() []*ObjectType {
	var tenant, parts, pointing []*ObjectType
	for _, t := range allTypes {
		switch {
		case t.Scope == ScopeTenant:
			tenant = append(tenant, t)
		case t.Scope == ScopeParent && t.Generic != nil:
			pointing = append(pointing, t)
		case t.Scope == ScopeParent, t.Scope == ScopeTenantFilter, t.Special == specialTenantAssignment:
			parts = append(parts, t)
		}
	}
	return slices.Concat(tenant, parts, pointing)
}

func (e *exporter) run(ctx context.Context) (*ExportResult, error) {
	warn := func(format string, args ...any) {
		e.out.Warnings = append(e.out.Warnings, "Infrastructure: "+fmt.Sprintf(format, args...))
	}
	order := exportOrder()
	var orphaned []string
	for i, t := range order {
		if e.ownerFailed(t) {
			e.failed[t.Key] = true
			orphaned = append(orphaned, t.Label)
			continue
		}
		r := &exportRead{seen: map[string]bool{}}
		err := e.read(ctx, t, r)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			reason := strings.TrimSuffix(httpErr(err).Error(), ".")
			var ce *ConnError
			var he *httpx.Error
			if errors.As(err, &ce) || errors.As(err, &he) && he.Code == "netbox_unreachable" {
				// The other types would wait for the same timeout.
				rest := orphaned
				for _, t := range order[i:] {
					rest = append(rest, t.Label)
				}
				warn("%s are missing: %s.", strings.Join(rest, ", "), reason)
				orphaned = nil
				break
			}
			e.failed[t.Key] = true
			warn("%s are missing: %s.", t.Label, reason)
			continue
		}
		if r.more {
			warn("only the first %d %s are included.", maxExportRecords, t.Label)
		}
		if r.foreign > 0 {
			warn("%d of the %s are left out, because NetBox did not show that they belong to this client.", r.foreign, t.Label)
		}
		e.keep(t, r.objs)
	}
	if len(orphaned) > 0 {
		warn("%s are missing, because the records they belong to could not be read.", strings.Join(orphaned, ", "))
	}
	for _, t := range allTypes {
		if table, ok := e.tables[t.Key]; ok {
			e.out.Tables = append(e.out.Tables, table)
		}
	}
	return e.out, nil
}

// ownerFailed reports whether a type that t belongs to, or may point at, could not be read.
func (e *exporter) ownerFailed(t *ObjectType) bool {
	for _, p := range t.Parents {
		if e.failed[p.Type] {
			return true
		}
	}
	if t.Generic != nil {
		for _, ct := range t.Generic.ContentTypes {
			if o := byContentType[ct]; o != nil && e.failed[o.Key] {
				return true
			}
		}
	}
	return false
}

func (e *exporter) keep(t *ObjectType, objs []map[string]any) {
	if len(objs) == 0 {
		return
	}
	e.tables[t.Key] = exportTable(t, objs, e.withComments)
	e.owned[t.Key] = map[string]bool{}
	for _, o := range objs {
		id := strconv.FormatInt(objID(o), 10)
		e.ids[t.Key] = append(e.ids[t.Key], id)
		e.owned[t.Key][id] = true
		if key := str(o, "auth_psk"); key != "" {
			e.out.Wireless = append(e.out.Wireless, WirelessKey{SSID: str(o, "ssid"), Description: str(o, "description"),
				Auth: exportText(o["auth_type"]), Key: key})
		}
	}
}

// exportRead collects the records of one type.
type exportRead struct {
	objs    []map[string]any
	seen    map[string]bool
	read    int
	more    bool // there are others past maxExportRecords
	foreign int  // records that came along and are not the client's
}

// read reads the tenant's records of type t.
func (e *exporter) read(ctx context.Context, t *ObjectType, r *exportRead) error {
	fields := e.fields(t)
	listed := func(q url.Values) ([]json.RawMessage, int64, error) {
		res, err := e.s.list(ctx, t, q)
		if err != nil {
			return nil, 0, err
		}
		return res.Items, res.Total, nil
	}
	if t.Scope == ScopeTenant || t.Scope == ScopeSpecial {
		return e.pages(t, url.Values{"fields": {fields}}, listed, r)
	}
	byParent := false
	for _, p := range t.Parents {
		if p.Filter == "" {
			continue
		}
		byParent = true
		// By the records read before, not by the tenant: an older NetBox ignores that filter for components, and a list
		// by parent through the scope stops at maxParents.
		for ids := range slices.Chunk(e.ids[p.Type], parentChunk) {
			err := e.pages(t, url.Values{"fields": {fields}, p.Filter: ids}, func(q url.Values) ([]json.RawMessage, int64, error) {
				return e.s.c.List(ctx, t.Endpoint, q)
			}, r)
			if err != nil || r.more {
				return err
			}
		}
	}
	if byParent {
		return nil
	}
	return e.pages(t, url.Values{"fields": {fields}}, listed, r)
}

// pages reads a list page by page and keeps the records that are the client's.
func (e *exporter) pages(t *ObjectType, q url.Values, list func(url.Values) ([]json.RawMessage, int64, error), r *exportRead) error {
	for offset := 0; ; {
		page := cloneValues(q)
		page.Set("limit", strconv.Itoa(maxPageSize))
		page.Set("offset", strconv.Itoa(offset))
		items, total, err := list(page)
		if err != nil {
			return err
		}
		for _, raw := range items {
			o, err := decodeObject(raw)
			if err != nil {
				return &ConnError{Reason: "NetBox sent an unexpected response"}
			}
			id := strconv.FormatInt(objID(o), 10)
			switch {
			case r.seen[id]:
			case e.belongs(t, o):
				r.objs = append(r.objs, o)
			case t.Scope == ScopeTenant:
				// The scope has refused records of other tenants. One without a tenant is nobody's, so not the client's.
			default:
				r.foreign++
			}
			r.seen[id] = true
		}
		offset += len(items)
		r.read += len(items)
		if len(items) == 0 || int64(offset) >= total {
			return nil
		}
		if r.read >= maxExportRecords {
			r.more = true
			return nil
		}
	}
}

// belongs reports whether a record names the client's tenant, or a record of the client's that was read before.
func (e *exporter) belongs(t *ObjectType, o map[string]any) bool {
	if t.Scope == ScopeTenant {
		return refID(o, "tenant") == e.s.tenant
	}
	for _, p := range t.Parents {
		if p.Field != "" && e.owned[p.Type][strconv.FormatInt(refID(o, p.Field), 10)] {
			return true
		}
	}
	if g := t.Generic; g != nil {
		id, _ := asID(o[g.IDField])
		if ct := str(o, g.TypeField); ct == tenantContentType {
			return id == e.s.tenant
		} else if to := byContentType[ct]; to != nil {
			return e.owned[to.Key][strconv.FormatInt(id, 10)]
		}
	}
	return false
}

// fields names what Export asks NetBox for: the columns, and what tells whose the record is.
func (e *exporter) fields(t *ObjectType) string {
	fields := []string{"id", "custom_fields", "description"}
	add := func(f string) {
		if f != "" && !slices.Contains(fields, f) {
			fields = append(fields, f)
		}
	}
	for _, col := range t.Columns {
		top, _, _ := strings.Cut(col, ".")
		add(top)
	}
	if t.Scope == ScopeTenant {
		add("tenant")
	}
	for _, p := range t.Parents {
		add(p.Field)
	}
	if t.Generic != nil {
		add(t.Generic.TypeField)
		add(t.Generic.IDField)
	}
	if t.App == "wireless" {
		add("auth_type")
		add("auth_psk")
	}
	if e.withComments {
		add("comments")
	}
	return strings.Join(fields, ",")
}

// exportTable turns records into rows of text. Columns that are empty for every record are left out.
func exportTable(t *ObjectType, objs []map[string]any, withComments bool) ExportTable {
	type column struct {
		heading string
		value   func(map[string]any) string
	}
	var cols []column
	path := func(p string) {
		cols = append(cols, column{exportHeading(p), func(o map[string]any) string { return exportText(at(o, p)) }})
	}
	for _, p := range t.Columns {
		// Counts of related records say nothing outside NetBox.
		if !strings.HasSuffix(p, "_count") {
			path(p)
		}
	}
	if !slices.Contains(t.Columns, "description") {
		path("description")
	}
	names := map[string]bool{}
	for _, o := range objs {
		cf, _ := o["custom_fields"].(map[string]any)
		for name := range cf {
			names[name] = true
		}
	}
	custom := make([]string, 0, len(names))
	for name := range names {
		custom = append(custom, name)
	}
	slices.Sort(custom)
	for _, name := range custom {
		cols = append(cols, column{exportHeading(name), func(o map[string]any) string {
			cf, _ := o["custom_fields"].(map[string]any)
			return exportText(cf[name])
		}})
	}
	if withComments {
		path("comments")
	}

	out := ExportTable{Label: t.Label, Rows: make([][]string, len(objs))}
	for _, c := range cols {
		values, any := make([]string, len(objs)), false
		for i, o := range objs {
			values[i] = c.value(o)
			any = any || values[i] != ""
		}
		if !any {
			continue
		}
		out.Headings = append(out.Headings, c.heading)
		for i := range objs {
			out.Rows[i] = append(out.Rows[i], values[i])
		}
	}
	return out
}

// at follows a column's field path ("site.name").
func at(o map[string]any, path string) any {
	var v any = o
	for _, key := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[key]
	}
	return v
}

// exportText writes a NetBox value for a reader: the label of a choice, the name of a related record.
func exportText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case bool:
		if x {
			return "Yes"
		}
		return "No"
	case json.Number:
		return x.String()
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if pair, ok := e.([]any); ok && len(pair) == 2 { // a range, as in a VLAN group's vid_ranges
				parts = append(parts, exportText(pair[0])+"-"+exportText(pair[1]))
			} else if s := exportText(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		for _, key := range []string{"label", "display", "name", "value"} {
			if s, ok := x[key].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// Headings that the field's name does not give well.
var exportHeadings = map[string]string{
	"cid": "Circuit ID", "vid": "VLAN ID", "vlan": "VLAN", "vrf": "VRF", "ssid": "SSID", "rd": "Route distinguisher",
	"asn": "ASN", "rir": "RIR", "dns_name": "DNS name", "u_height": "Height (U)", "primary_ip4": "Primary IPv4",
	"vcpus": "vCPUs", "memory": "Memory (MB)", "vid_ranges": "VLAN IDs", "interface_a": "Device A", "interface_b": "Device B",
	"mac_address": "MAC address", "mtu": "MTU", "l2vpn": "L2VPN", "part_id": "Part ID", "outside_ip": "Outside IP", "xconnect_id": "Cross-connect ID",
	"port_speed": "Port speed (Kbps)", "maximum_draw": "Maximum draw (W)", "allocated_draw": "Allocated draw (W)", "term_side": "Side",
	"tunnel_id": "Tunnel ID", "commit_rate": "Commit rate (Kbps)", "display": "Name", "ipsec_profile": "IPsec profile",
}

// exportHeading names a column after the record's own field: "device_type.model" is "Device type".
func exportHeading(path string) string {
	field, _, _ := strings.Cut(path, ".")
	if h := exportHeadings[field]; h != "" {
		return h
	}
	h := strings.TrimSpace(strings.ReplaceAll(field, "_", " "))
	if h == "" {
		return field
	}
	return strings.ToUpper(h[:1]) + h[1:]
}
