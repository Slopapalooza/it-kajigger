package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"kajigger/internal/httpx"
)

// listNetBox stands in for NetBox's status, list, and record endpoints. Like NetBox, it adds the values of a saved filter to those
// already in the request, takes several values of one filter as "any of these", ignores filters it does not know, and
// picks the fields of the answer from the last "fields", "omit", or "brief" given.
type listNetBox struct {
	mu      sync.Mutex                  // the summary asks for several types at once
	records map[string][]map[string]any // endpoint -> records
	saved   map[string]url.Values       // saved filters by id and by slug
	deaf    bool                        // the tenant filter has no effect
	version string                      // of NetBox; "" when its status cannot be read
	sent    []url.Values                // the queries received
}

func (n *listNetBox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	endpoint := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
	if endpoint == "status" {
		if n.version == "" {
			http.Error(w, "{}", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"netbox-version": n.version})
		return
	}
	records, ok := n.records[endpoint]
	if app, model, id := cutPath(endpoint); !ok && id != "" {
		for _, rec := range n.records[app+"/"+model] {
			if jsonText(rec["id"]) == id {
				_ = json.NewEncoder(w).Encode(rec)
				return
			}
		}
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	n.sent = append(n.sent, cloneValues(q))
	for _, key := range []string{"filter", "filter_id"} {
		for _, name := range q[key] {
			for k, v := range n.saved[name] {
				q[k] = append(q[k], v...)
			}
		}
	}
	// What a filter compares, or false for a filter this type does not have.
	value := func(rec map[string]any, key string) (string, bool) {
		_, hasTenant := rec["tenant"]
		switch {
		case key == "id":
			return jsonText(rec[key]), true
		case key == "assigned_object_type" || key == "assigned_object_id":
			return jsonText(rec[key]), rec[key] != nil
		case key == "tenant_id" && !n.deaf && hasTenant:
			return refText(rec, "tenant"), true
		case key == "tenant_id" && !n.deaf && rec["device"] != nil: // a component, found through its device
			for _, d := range n.records["dcim/devices"] {
				if refText(rec, "device") == jsonText(d["id"]) {
					return refText(d, "tenant"), true
				}
			}
		case key == "device_id" && rec["device"] != nil:
			return refText(rec, "device"), true
		case key == "device_id" && rec["parent_object_type"] == "dcim.device":
			return jsonText(rec["parent_object_id"]), true
		}
		return "", false
	}
	results := []map[string]any{}
	for _, rec := range records {
		match := true
		for key, wanted := range q {
			if got, known := value(rec, key); known && !slices.Contains(wanted, got) {
				match = false
			}
		}
		if match {
			results = append(results, shape(rec, q))
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"count": len(results), "results": results})
}

// cutPath splits the path of one record ("dcim/devices/11"); id is "" for anything else.
func cutPath(path string) (app, model, id string) {
	if p := strings.Split(path, "/"); len(p) == 3 {
		return p[0], p[1], p[2]
	}
	return "", "", ""
}

// shape returns the fields of a record that the request asked for.
func shape(rec map[string]any, q url.Values) map[string]any {
	last := func(key string) string {
		if v := q[key]; len(v) > 0 {
			return v[len(v)-1]
		}
		return ""
	}
	var only, omit []string
	switch {
	case last("fields") != "":
		only = strings.Split(last("fields"), ",")
	case last("omit") != "":
		omit = strings.Split(last("omit"), ",")
	case last("brief") != "":
		only = []string{"id", "display", "name", "description"}
	}
	out := map[string]any{}
	for k, v := range rec {
		if (only == nil || slices.Contains(only, k)) && !slices.Contains(omit, k) {
			out[k] = v
		}
	}
	return out
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

func refText(rec map[string]any, key string) string {
	ref, _ := rec[key].(map[string]any)
	return jsonText(ref["id"])
}

// newListNetBox has records of tenant 7 (ids 11 to 19) and of tenant 9 (ids 91 to 99), and a saved filter for tenant 9.
func newListNetBox(t *testing.T) (*listNetBox, *Client) {
	t.Helper()
	ref := func(id int) map[string]any { return map[string]any{"id": id, "display": "#" + strconv.Itoa(id)} }
	device := func(id, tenant int) map[string]any {
		return map[string]any{"id": id, "display": "sw" + strconv.Itoa(id), "name": "sw" + strconv.Itoa(id), "tenant": ref(tenant), "serial": "S1"}
	}
	acme := url.Values{"tenant_id": {"9"}, "device_id": {"91"}, "assigned_object_id": {"91"}}
	n := &listNetBox{
		version: "4.5.10",
		records: map[string][]map[string]any{
			"dcim/devices":    {device(11, 7), device(12, 7), device(91, 9)},
			"dcim/interfaces": {{"id": 13, "display": "eth0", "device": ref(11)}, {"id": 93, "display": "eth0", "device": ref(91)}},
			"ipam/services": {{"id": 14, "display": "dns", "parent_object_type": "dcim.device", "parent_object_id": 11},
				{"id": 94, "display": "dns", "parent_object_type": "dcim.device", "parent_object_id": 91}},
			"extras/journal-entries": {{"id": 15, "display": "note", "assigned_object_type": "dcim.device", "assigned_object_id": 11},
				{"id": 95, "display": "note", "assigned_object_type": "dcim.device", "assigned_object_id": 91}},
			"virtualization/virtual-machines": {},
			"dcim/manufacturers":              {{"id": 1, "display": "Maker A"}, {"id": 2, "display": "Maker B"}},
			"ipam/vlans":                      {{"id": 16, "display": "Shared", "vid": 1, "tenant": nil}, {"id": 17, "display": "Office", "vid": 2, "tenant": ref(7)}},
		},
		saved: map[string]url.Values{"1": acme, "acme": acme},
	}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	return n, newClient(Config{URL: srv.URL}, "test")
}

// clientList runs a list the way the client-scoped route does, for a technician with access to selected clients.
func clientList(c *Client, endpoint, query string) ([]string, error) {
	in, err := url.ParseQuery(query)
	if err != nil {
		return nil, err
	}
	s := &scope{c: c, clientID: 5, tenant: 7, limited: true}
	t := byEndpoint[endpoint]
	q, err := listQuery(in, t, true)
	if err != nil {
		return nil, err
	}
	res, err := s.list(context.Background(), t, q)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, raw := range res.Items {
		obj, err := decodeObject(raw)
		if err != nil {
			return nil, err
		}
		ids = append(ids, jsonText(obj["id"]))
	}
	return ids, nil
}

// NetBox adds the values of a saved filter to the request's own, so a client's lists do not pass saved filters on.
func TestClientListsLeaveOutSavedFilters(t *testing.T) {
	n, c := newListNetBox(t)
	for _, tc := range []struct{ endpoint, query, want string }{
		{"dcim/devices", "", "11 12"},
		{"dcim/interfaces", "", "13"},
		{"dcim/interfaces", "device_id=11", "13"},
		{"ipam/services", "device_id=11", "14"},
		{"ipam/services", "", "14"},
		{"extras/journal-entries", "assigned_object_type=dcim.device&assigned_object_id=11", "15"},
	} {
		for _, saved := range []string{"", "filter_id=1", "filter=acme", "filter=acme&filter_id=1", "filter_id=5&filter_id=1"} {
			ids, err := clientList(c, tc.endpoint, tc.query+"&"+saved)
			if got := strings.Join(ids, " "); err != nil || got != tc.want {
				t.Errorf("%s?%s&%s: records %q, %v; want %q", tc.endpoint, tc.query, saved, got, err, tc.want)
			}
		}
	}
	for _, q := range n.sent {
		if q.Has("filter") || q.Has("filter_id") {
			t.Errorf("a saved filter reached NetBox: %s", q.Encode())
		}
	}
	// The global route lists every tenant's records anyway and keeps them.
	if q, err := listQuery(url.Values{"filter_id": {"1"}}, byEndpoint["dcim/devices"], false); err != nil || q.Get("filter_id") != "1" {
		t.Error("the global route should keep the saved filter")
	}
}

// A list of a type with a tenant fails when NetBox answers with a record of another one, whichever fields the caller
// asked for. A record whose tenant is null passes, and types without a tenant are listed as before.
func TestRecordOfAnotherTenantFailsTheList(t *testing.T) {
	n, c := newListNetBox(t)
	n.deaf = true
	for _, query := range []string{"", "brief=true", "brief=1", "fields=id,name", "fields=id", "fields=id,tenant&fields=id", "omit=tenant",
		"omit=serial,tenant", "omit=serial&omit=tenant", "brief=true&omit=tenant", "fields=id&omit=tenant&brief=true"} {
		ids, err := clientList(c, "dcim/devices", query)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadGateway || he.Code != "netbox_other_tenant" {
			t.Errorf("devices?%s: records %v, error %v", query, ids, err)
		} else if strings.Contains(he.Message, "91") || strings.Contains(he.Message, "#9") {
			t.Errorf("the message names the other tenant's record: %s", he.Message)
		}
	}
	for _, tc := range []struct{ endpoint, query, want string }{
		{"ipam/vlans", "", "16 17"},
		{"ipam/vlans", "brief=true", "16 17"},
		{"ipam/vlans", "fields=id", "16 17"},
		{"dcim/manufacturers", "", "1 2"},
		{"dcim/manufacturers", "brief=true", "1 2"},
	} {
		ids, err := clientList(c, tc.endpoint, tc.query)
		if got := strings.Join(ids, " "); err != nil || got != tc.want {
			t.Errorf("%s?%s: records %q, %v; want %q", tc.endpoint, tc.query, got, err, tc.want)
		}
	}
}

// Whatever the caller asks for, NetBox is asked for the tenant too, with only one of "fields", "omit", and "brief".
func TestClientListsAskForTheTenant(t *testing.T) {
	for _, tc := range []struct{ endpoint, query, fields, omit string }{
		{"dcim/devices", "", "", "config_context"},
		{"dcim/sites", "", "", ""},
		{"dcim/devices", "fields=id,name", "id,name,tenant", ""},
		{"dcim/devices", "fields=id,tenant", "id,tenant", ""},
		{"dcim/devices", "fields=id,tenant&fields=name", "id,tenant,name", ""},
		{"dcim/devices", "fields=id&omit=tenant&brief=true", "id,tenant", ""},
		{"dcim/devices", "omit=tenant,serial", "", "serial,config_context"},
		{"dcim/sites", "omit=tenant", "", ""},
		{"ipam/vlans", "brief=true", "id,url,display,description,vid,name,status,tenant", ""},
		{"dcim/racks", "brief=true&omit=tenant", "id,url,display,description,name,status,u_height,tenant", ""},
		// Two devices can have a context of the same name, and two providers a circuit of the same number.
		{"dcim/virtual-device-contexts", "brief=true", "id,url,display,description,name,device,status,identifier,tenant", ""},
		{"circuits/circuits", "brief=true", "id,url,display,description,cid,provider,status,commit_rate,tenant", ""},
	} {
		n, c := newListNetBox(t)
		n.records["dcim/sites"], n.records["dcim/racks"] = nil, nil
		n.records["dcim/virtual-device-contexts"], n.records["circuits/circuits"] = nil, nil
		if _, err := clientList(c, tc.endpoint, tc.query); err != nil {
			t.Errorf("%s?%s: %v", tc.endpoint, tc.query, err)
			continue
		}
		q := n.sent[0]
		if len(q["fields"]) > 1 || len(q["omit"]) > 1 || q.Has("brief") || q.Get("fields") != tc.fields || q.Get("omit") != tc.omit ||
			!slices.Equal(q["tenant_id"], []string{"7"}) {
			t.Errorf("%s?%s: sent %s", tc.endpoint, tc.query, q.Encode())
		}
	}
}

// Client-scoped lists take only the parameters named in listparams.go; the pages' own are all among them.
func TestClientListParameters(t *testing.T) {
	devices := byEndpoint["dcim/devices"]
	for _, key := range []string{"export", "format", "saved_filter", "filters", "auth_psk", "unknown", "unknown__n", ""} {
		_, err := listQuery(url.Values{key: {"1"}}, devices, true)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest || he.Code != "invalid" {
			t.Errorf("%q: %v, want a refusal", key, err)
		} else if !strings.Contains(he.Message, "parameter "+key+";") || !strings.Contains(he.Message, "docs/api/netbox.md") {
			t.Errorf("%q: the message does not name it and the document: %s", key, he.Message)
		}
		if _, err := listQuery(url.Values{key: {"1"}}, devices, false); err != nil {
			t.Errorf("%q on the global route: %v", key, err)
		}
	}
	for _, name := range droppedParams[4:] {
		if listParams[name] {
			t.Errorf("%s is both dropped and passed on", name)
		}
	}

	names := []string{"q", "sort", "ordering", "limit", "offset", "brief", "fields", "omit", "site_id", "device_id", "virtual_machine_id",
		"status", "role", "type", "kind", "protocol", "mode", "action", "term_side", "name__ic", "mask_length__gte", "serial__empty", "cf_contract",
		"cf_contract__n", "changed_object_type", "changed_object_id", "assigned_object_type", "assigned_object_id"}
	// Filters of NetBox 4.5.10 that no page uses but scripts may.
	names = append(names, strings.Fields(`available_power cable_connector circuittermination_id console_port_count console_ports
		console_server_port_count console_server_ports consoleport_id consoleserverport_id device_bay_count device_bays exporting_l2vpn
		exporting_l2vpn_id fhrpgroup front_port_count front_port_id frontport_id has_virtual_device_context importing_l2vpn
		importing_l2vpn_id interface_count interfaces inventory_item_count local_context_data module_bay_count module_bays
		mounting_depth object_type_id outer_depth outer_height outer_unit outer_width owner_group owner_group_id parent_bay_id
		pass_through_ports power_outlet_count power_outlets power_port_count power_ports powerfeed_id poweroutlet_id powerport_id
		primary profile profile_id qinq_svlan_vid rear_port_count rearport_id rf_channel_frequency rf_channel_width termination_z_id
		unit vc_position vc_priority vdc_identifier virtual_chassis_member_or_master virtual_chassis_member_or_master_id
		virtual_circuit_termination_id virtual_disk_count vlan_translation_policy vlan_translation_policy_id wireless_lan_id
		wireless_link_id`)...)
	// The filters of the related-record tabs on detail pages.
	src, err := os.ReadFile("../../../web/src/pages/netbox/related.ts")
	if err != nil {
		t.Fatal(err)
	}
	tabs := 0
	for _, m := range regexp.MustCompile(`(?:\bby|\bgeneric)\("(\w+)"|query: \(r\) => \(\{ (\w+):`).FindAllStringSubmatch(string(src), -1) {
		tabs++
		if m[1] != "" {
			names = append(names, m[1]+"_id")
		} else {
			names = append(names, m[2])
		}
	}
	if tabs < 25 {
		t.Errorf("only %d tab filters found in related.ts", tabs)
	}
	for _, name := range names {
		if _, err := listQuery(url.Values{name: {"1"}}, devices, true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
