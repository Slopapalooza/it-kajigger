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

// Export reads the client's own NetBox records: every type with a tenant field, in the registry's order, with its
// list columns and custom fields. Types without a tenant field (interfaces, the shared catalog) are left out.
// Comments are written for the provider's own staff, so they are included only withComments. The result is empty
// when NetBox is not set up or the client is not linked to a tenant. A type that cannot be read becomes a warning.
func Export(ctx context.Context, a *app.App, clientID int64, withComments bool) (*ExportResult, error) {
	out := &ExportResult{}
	link, err := loadClientLink(ctx, a, clientID)
	if err != nil {
		return nil, err
	}
	if link.TenantID == 0 {
		return out, nil
	}
	c, err := NewClient(ctx, a)
	if errors.Is(err, ErrNotConfigured) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	s := &scope{c: c, clientID: clientID, tenant: link.TenantID}
	for _, t := range allTypes {
		if t.Scope != ScopeTenant {
			continue
		}
		objs, more, err := s.exportRecords(ctx, t, withComments)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			reason := strings.TrimSuffix(httpErr(err).Error(), ".")
			var ce *ConnError
			var he *httpx.Error
			if errors.As(err, &ce) || errors.As(err, &he) && he.Code == "netbox_unreachable" {
				// The other types would wait for the same timeout.
				out.Warnings = append(out.Warnings, fmt.Sprintf("Infrastructure from %s on is missing: %s.", t.Label, reason))
				return out, nil
			}
			out.Warnings = append(out.Warnings, fmt.Sprintf("Infrastructure: %s are missing: %s.", t.Label, reason))
			continue
		}
		if more {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Infrastructure: only the first %d %s are included.", maxExportRecords, t.Label))
		}
		if len(objs) == 0 {
			continue
		}
		out.Tables = append(out.Tables, exportTable(t, objs, withComments))
		for _, o := range objs {
			if key := str(o, "auth_psk"); key != "" {
				out.Wireless = append(out.Wireless, WirelessKey{SSID: str(o, "ssid"), Description: str(o, "description"),
					Auth: exportText(o["auth_type"]), Key: key})
			}
		}
	}
	return out, nil
}

// exportRecords reads the tenant's records of type t; more says that there are others past maxExportRecords.
func (s *scope) exportRecords(ctx context.Context, t *ObjectType, withComments bool) (objs []map[string]any, more bool, err error) {
	fields := []string{"id", "tenant", "custom_fields"}
	add := func(f string) {
		if !slices.Contains(fields, f) {
			fields = append(fields, f)
		}
	}
	for _, col := range t.Columns {
		top, _, _ := strings.Cut(col, ".")
		add(top)
	}
	add("description")
	if t.App == "wireless" {
		add("auth_type")
		add("auth_psk")
	}
	if withComments {
		add("comments")
	}
	read := 0
	for {
		q := url.Values{"limit": {strconv.Itoa(maxPageSize)}, "offset": {strconv.Itoa(read)}, "fields": {strings.Join(fields, ",")}}
		res, err := s.list(ctx, t, q)
		if err != nil {
			return nil, false, err
		}
		for _, raw := range res.Items {
			o, err := decodeObject(raw)
			if err != nil {
				return nil, false, &ConnError{Reason: "NetBox sent an unexpected response"}
			}
			// list has refused records of other tenants. One without a tenant belongs to nobody, so not to the client.
			if refID(o, "tenant") == s.tenant {
				objs = append(objs, o)
			}
		}
		read += len(res.Items)
		if len(res.Items) == 0 || int64(read) >= res.Total {
			return objs, false, nil
		}
		if read >= maxExportRecords {
			return objs, true, nil
		}
	}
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
