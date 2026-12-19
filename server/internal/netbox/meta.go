package netbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

type metaChoice struct {
	Value any    `json:"value"`
	Label string `json:"label"`
}

// metaField describes one serializer field, for building create/edit forms.
type metaField struct {
	Name      string       `json:"name"`
	Label     string       `json:"label"`
	Type      string       `json:"type"` // string, integer, boolean, choice, object, list, field, date, datetime, ...
	Required  bool         `json:"required"`
	ReadOnly  bool         `json:"read_only"`
	Many      bool         `json:"many"`
	Choices   []metaChoice `json:"choices"`
	Related   *string      `json:"related"` // "<app>/<model>" endpoint this relation points to, when known
	MaxLength *int         `json:"max_length,omitempty"`
	MinValue  *float64     `json:"min_value,omitempty"`
	MaxValue  *float64     `json:"max_value,omitempty"`
	HelpText  string       `json:"help_text,omitempty"`
	Child     string       `json:"-"` // a list's entry type as NetBox names it ("nested object", "integer", ...)
	// ChildFields are the types of a nested object entry's own fields, when NetBox describes them.
	ChildFields map[string]string `json:"-"`
}

// Relation targets that are the same wherever the field name appears.
var relatedCommon = map[string]string{
	"site": "dcim/sites", "location": "dcim/locations", "region": "dcim/regions", "rack": "dcim/racks",
	"device": "dcim/devices", "device_type": "dcim/device-types", "module_type": "dcim/module-types",
	"platform": "dcim/platforms", "default_platform": "dcim/platforms", "manufacturer": "dcim/manufacturers",
	"tenant": "tenancy/tenants", "cluster": "virtualization/clusters", "virtual_machine": "virtualization/virtual-machines",
	"vrf": "ipam/vrfs", "vlan": "ipam/vlans", "untagged_vlan": "ipam/vlans", "tagged_vlans": "ipam/vlans",
	"qinq_svlan": "ipam/vlans", "tags": "extras/tags", "rir": "ipam/rirs", "asns": "ipam/asns",
	"import_targets": "ipam/route-targets", "export_targets": "ipam/route-targets",
	"primary_ip4": "ipam/ip-addresses", "primary_ip6": "ipam/ip-addresses", "oob_ip": "ipam/ip-addresses",
	"outside_ip": "ipam/ip-addresses", "nat_inside": "ipam/ip-addresses", "ipaddresses": "ipam/ip-addresses",
	"provider": "circuits/providers", "provider_account": "circuits/provider-accounts",
	"provider_network": "circuits/provider-networks", "circuit": "circuits/circuits",
	"tunnel": "vpn/tunnels", "l2vpn": "vpn/l2vpns", "ike_policy": "vpn/ike-policies",
	"ipsec_policy": "vpn/ipsec-policies", "ipsec_profile": "vpn/ipsec-profiles",
	"power_panel": "dcim/power-panels", "power_port": "dcim/power-ports", "module_bay": "dcim/module-bays",
	"module": "dcim/modules", "virtual_chassis": "dcim/virtual-chassis", "master": "dcim/devices",
	"installed_device": "dcim/devices", "rack_type": "dcim/rack-types", "contact": "tenancy/contacts",
	"interface_a": "dcim/interfaces", "interface_b": "dcim/interfaces", "lag": "dcim/interfaces",
	"vdcs": "dcim/virtual-device-contexts", "primary_mac_address": "dcim/mac-addresses",
	"wireless_lans": "wireless/wireless-lans", "rear_port": "dcim/rear-ports", "vlan_group": "ipam/vlan-groups",
	"tenant_group": "tenancy/tenant-groups", "site_group": "dcim/site-groups", "cluster_group": "virtualization/cluster-groups",
	"cluster_type": "virtualization/cluster-types",
}

// Relation targets that depend on the model: role, group, type, parent, and friends.
var relatedByModel = map[string]map[string]string{
	"dcim/sites":                      {"group": "dcim/site-groups"},
	"dcim/locations":                  {"parent": "dcim/locations"},
	"dcim/regions":                    {"parent": "dcim/regions"},
	"dcim/site-groups":                {"parent": "dcim/site-groups"},
	"tenancy/tenant-groups":           {"parent": "tenancy/tenant-groups"},
	"tenancy/contacts":                {"groups": "tenancy/contact-groups", "group": "tenancy/contact-groups"},
	"tenancy/contact-groups":          {"parent": "tenancy/contact-groups"},
	"tenancy/contact-assignments":     {"role": "tenancy/contact-roles"},
	"dcim/racks":                      {"role": "dcim/rack-roles", "group": "dcim/rack-groups"},
	"dcim/devices":                    {"role": "dcim/device-roles", "parent_device": "dcim/devices"},
	"dcim/device-roles":               {"parent": "dcim/device-roles"},
	"dcim/platforms":                  {"parent": "dcim/platforms"},
	"dcim/interfaces":                 {"parent": "dcim/interfaces", "bridge": "dcim/interfaces"},
	"dcim/inventory-items":            {"role": "dcim/inventory-item-roles", "parent": "dcim/inventory-items"},
	"wireless/wireless-lans":          {"group": "wireless/wireless-lan-groups"},
	"wireless/wireless-lan-groups":    {"parent": "wireless/wireless-lan-groups"},
	"ipam/prefixes":                   {"role": "ipam/roles"},
	"ipam/ip-ranges":                  {"role": "ipam/roles"},
	"ipam/vlans":                      {"role": "ipam/roles", "group": "ipam/vlan-groups"},
	"vpn/tunnels":                     {"group": "vpn/tunnel-groups"},
	"vpn/ike-policies":                {"proposals": "vpn/ike-proposals"},
	"vpn/ipsec-policies":              {"proposals": "vpn/ipsec-proposals"},
	"virtualization/virtual-machines": {"role": "dcim/device-roles"},
	"virtualization/interfaces":       {"parent": "virtualization/interfaces", "bridge": "virtualization/interfaces"},
	"virtualization/clusters":         {"type": "virtualization/cluster-types", "group": "virtualization/cluster-groups"},
	"circuits/circuits":               {"type": "circuits/circuit-types"},
}

func relatedFor(endpoint, field string) *string {
	if v, ok := relatedByModel[endpoint][field]; ok {
		return &v
	}
	if v, ok := relatedCommon[field]; ok {
		return &v
	}
	return nil
}

// rawField is one entry of NetBox's OPTIONS "actions" metadata.
type rawField struct {
	Type      string           `json:"type"`
	Required  bool             `json:"required"`
	ReadOnly  bool             `json:"read_only"`
	Label     string           `json:"label"`
	HelpText  string           `json:"help_text"`
	MaxLength *int             `json:"max_length"`
	MinValue  *float64         `json:"min_value"`
	MaxValue  *float64         `json:"max_value"`
	Child     *json.RawMessage `json:"child"`
	Choices   []struct {
		Value       any    `json:"value"`
		DisplayName string `json:"display_name"`
	} `json:"choices"`
}

// orderedFields decodes a JSON object into its members in document order (the serializer's field order).
func orderedFields(data []byte) ([]string, map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, nil, errors.New("not a JSON object")
	}
	var names []string
	values := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		name, _ := tok.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil, err
		}
		names = append(names, name)
		values[name] = v
	}
	return names, values, nil
}

// Meta returns the field metadata NetBox publishes for an endpoint through OPTIONS, cached for ten minutes.
func (c *Client) meta(ctx context.Context, endpoint string) ([]metaField, error) {
	key := endpoint + "\x00meta"
	if v, ok := c.cache.get(key); ok {
		return v.([]metaField), nil
	}
	data, _, err := c.do(ctx, http.MethodOptions, objPath(endpoint, 0), nil, nil)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Actions map[string]json.RawMessage `json:"actions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &ConnError{Reason: "NetBox sent unexpected field metadata"}
	}
	fields := []metaField{}
	actions := doc.Actions["POST"]
	if actions == nil {
		actions = doc.Actions["PUT"]
	}
	if actions != nil {
		names, values, err := orderedFields(actions)
		if err != nil {
			return nil, &ConnError{Reason: "NetBox sent unexpected field metadata"}
		}
		for _, name := range names {
			var rf rawField
			if json.Unmarshal(values[name], &rf) != nil {
				continue
			}
			f := metaField{Name: name, Label: rf.Label, Type: rf.Type, Required: rf.Required, ReadOnly: rf.ReadOnly,
				Choices: []metaChoice{}, MaxLength: rf.MaxLength, MinValue: rf.MinValue, MaxValue: rf.MaxValue, HelpText: rf.HelpText}
			switch {
			case len(rf.Choices) > 0:
				f.Type = "choice"
				for _, ch := range rf.Choices {
					f.Choices = append(f.Choices, metaChoice{Value: ch.Value, Label: ch.DisplayName})
				}
			case rf.Child != nil:
				f.Type, f.Many = "list", true
				var child struct {
					Type     string                     `json:"type"`
					Children map[string]json.RawMessage `json:"children"`
				}
				if json.Unmarshal(*rf.Child, &child) == nil {
					f.Child = child.Type
					for name, raw := range child.Children {
						var cf rawField
						if json.Unmarshal(raw, &cf) == nil {
							if f.ChildFields == nil {
								f.ChildFields = map[string]string{}
							}
							f.ChildFields[name] = cf.Type
						}
					}
				}
			case rf.Type == "nested object":
				f.Type = "object"
			}
			if f.Type == "object" || f.Type == "list" || f.Type == "field" {
				f.Related = relatedFor(endpoint, name)
			}
			fields = append(fields, f)
		}
	}
	c.cache.set(key, fields, metaTTL)
	return fields, nil
}

func (m *module) getMeta(w http.ResponseWriter, r *http.Request) error {
	t := byEndpoint[chi.URLParam(r, "app")+"/"+chi.URLParam(r, "model")]
	if t == nil {
		return httpx.NotFound("NetBox object type")
	}
	c, err := NewClient(r.Context(), m.a)
	if err != nil {
		return httpErr(err)
	}
	fields, err := c.meta(r.Context(), t.Endpoint)
	if err != nil {
		return httpErr(err)
	}
	httpx.OK(w, map[string]any{"type": t, "fields": fields})
	return nil
}
