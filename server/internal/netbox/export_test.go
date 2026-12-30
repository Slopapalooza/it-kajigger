package netbox

import (
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestExportTable(t *testing.T) {
	decode := func(s string) map[string]any {
		o, err := decodeObject([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	objs := []map[string]any{
		decode(`{"id":1,"name":"Core","status":{"value":"active","label":"Active"},"site":{"id":3,"name":"Main office"},"rack_count":4,
			"comments":"do not tell","custom_fields":{"warranty_end":"2027-01-01","tags":["a","b"],"unused":null}}`),
		decode(`{"id":2,"name":"Edge","status":{"value":"planned","label":"Planned"},"site":null,"custom_fields":{"managed":true}}`),
	}
	got := exportTable(byEndpoint["dcim/locations"], objs, false)
	want := ExportTable{Label: "Locations", Headings: []string{"Name", "Site", "Status", "Managed", "Tags", "Warranty end"},
		Rows: [][]string{{"Core", "Main office", "Active", "", "a, b", "2027-01-01"}, {"Edge", "", "Planned", "Yes", "", ""}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := exportTable(byEndpoint["dcim/locations"], objs, true); got.Headings[len(got.Headings)-1] != "Comments" || got.Rows[0][len(got.Rows[0])-1] != "do not tell" {
		t.Errorf("with comments: %+v", got)
	}
}

func TestExportText(t *testing.T) {
	for in, want := range map[string]string{
		`null`: "", `"  x "`: "x", `false`: "No", `12.50`: "12.50", `[[1,99],[200,300]]`: "1-99, 200-300", `[1,2]`: "1, 2",
		`{"value":"a","label":"A"}`: "A", `{"id":4,"display":"Rack 4","name":"4"}`: "Rack 4", `{"id":4}`: "",
	} {
		dec := json.NewDecoder(strings.NewReader(in))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if got := exportText(v); got != want {
			t.Errorf("exportText(%s) = %q, want %q", in, got, want)
		}
	}
}

// exportFrom runs Export against a stand-in NetBox for tenant 9.
func exportFrom(t *testing.T, c *Client, withComments bool) *ExportResult {
	t.Helper()
	out, err := newExporter(&scope{c: c, clientID: 1, tenant: 9}, withComments).run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fullNetBox answers every type of the registry, with no records unless the test adds some.
func fullNetBox(t *testing.T) (*listNetBox, *Client) {
	fake, c := newListNetBox(t)
	fake.records = map[string][]map[string]any{}
	for _, o := range allTypes {
		fake.records[o.Endpoint] = nil
	}
	return fake, c
}

func column(r *ExportResult, label, heading string) []string {
	for _, t := range r.Tables {
		if at := slices.Index(t.Headings, heading); t.Label == label && at >= 0 {
			var out []string
			for _, row := range t.Rows {
				out = append(out, row[at])
			}
			return out
		}
	}
	return nil
}

// Records with a tenant come from that tenant, and nothing of another tenant or of nobody comes along.
func TestExportStaysInTheTenant(t *testing.T) {
	fake, c := fullNetBox(t)
	mine, theirs := map[string]any{"id": 9, "name": "Mine"}, map[string]any{"id": 8, "name": "Theirs"}
	fake.records["wireless/wireless-lans"] = []map[string]any{
		{"id": 1, "ssid": "Office", "tenant": mine, "auth_psk": "office-key", "auth_type": map[string]any{"value": "wpa-personal", "label": "WPA Personal"}},
		{"id": 2, "ssid": "Neighbor", "tenant": theirs, "auth_psk": "their-key"},
		{"id": 3, "ssid": "Nobody", "tenant": nil, "auth_psk": "no-key"},
	}
	out := exportFrom(t, c, false)
	if len(out.Warnings) != 0 || len(out.Tables) != 1 || !slices.Equal(column(out, "Wireless LANs", "SSID"), []string{"Office"}) {
		t.Errorf("exported %+v, warnings %q", out.Tables, out.Warnings)
	}
	if want := []WirelessKey{{SSID: "Office", Auth: "WPA Personal", Key: "office-key"}}; !slices.Equal(out.Wireless, want) {
		t.Errorf("keys: %v", out.Wireless)
	}
	for _, q := range fake.sent {
		if strings.Contains(q.Get("fields"), "comments") {
			t.Errorf("asked for comments: %v", q)
		}
	}
	// NetBox that ignores the tenant filter: a warning, not another client's records.
	fake.deaf = true
	out = exportFrom(t, c, false)
	if len(out.Tables) != 0 || len(out.Wireless) != 0 || !strings.Contains(strings.Join(out.Warnings, "\n"), "Wireless LANs are missing") {
		t.Errorf("records of another tenant were accepted: %+v, warnings %q", out.Tables, out.Warnings)
	}
}

// Interfaces, services, and other records without a tenant come along when they belong to a record of the client.
func TestExportComponents(t *testing.T) {
	fake, c := fullNetBox(t)
	mine, theirs := map[string]any{"id": 9}, map[string]any{"id": 8}
	ref := func(id int, name string) map[string]any {
		return map[string]any{"id": id, "name": name, "display": name}
	}
	fake.records["dcim/devices"] = []map[string]any{{"id": 1, "name": "sw1", "tenant": mine}, {"id": 2, "name": "sw2", "tenant": theirs}}
	fake.records["virtualization/virtual-machines"] = []map[string]any{{"id": 1, "name": "vm1", "tenant": mine}}
	fake.records["dcim/interfaces"] = []map[string]any{{"id": 11, "name": "eth0", "device": ref(1, "sw1")}, {"id": 12, "name": "eth9", "device": ref(2, "sw2")}}
	// The stand-in does not know the filter for virtual machines, so it answers with the disks of every one.
	fake.records["virtualization/virtual-disks"] = []map[string]any{{"id": 21, "name": "disk0", "size": 64, "virtual_machine": ref(1, "vm1")},
		{"id": 22, "name": "disk9", "size": 64, "virtual_machine": ref(5, "vm5")}}
	fake.records["ipam/services"] = []map[string]any{{"id": 31, "name": "ssh", "parent_object_type": "dcim.device", "parent_object_id": 1},
		{"id": 32, "name": "web", "parent_object_type": "dcim.device", "parent_object_id": 2}}
	fake.records["dcim/mac-addresses"] = []map[string]any{
		{"id": 41, "mac_address": "02:00:00:00:00:01", "assigned_object_type": "dcim.interface", "assigned_object_id": 11, "assigned_object": ref(11, "eth0")},
		{"id": 42, "mac_address": "02:00:00:00:00:09", "assigned_object_type": "dcim.interface", "assigned_object_id": 12, "assigned_object": ref(12, "eth9")},
	}
	out := exportFrom(t, c, false)
	for _, c := range []struct {
		label, heading string
		want           []string
	}{{"Devices", "Name", []string{"sw1"}}, {"Interfaces", "Name", []string{"eth0"}}, {"Interfaces", "Device", []string{"sw1"}},
		{"Virtual Disks", "Name", []string{"disk0"}}, {"Services", "Name", []string{"ssh"}}, {"MAC Addresses", "MAC address", []string{"02:00:00:00:00:01"}}} {
		if got := column(out, c.label, c.heading); !slices.Equal(got, c.want) {
			t.Errorf("%s, %s: %q, want %q", c.label, c.heading, got, c.want)
		}
	}
	all := strings.Join(out.Warnings, "\n")
	if !strings.Contains(all, "1 of the Virtual Disks are left out") || strings.Contains(all, "missing") {
		t.Errorf("warnings: %s", all)
	}

	// Without the devices, nothing says whose their interfaces are.
	delete(fake.records, "dcim/devices")
	out = exportFrom(t, c, false)
	if all := strings.Join(out.Warnings, "\n"); column(out, "Interfaces", "Name") != nil || column(out, "Virtual Disks", "Name") == nil ||
		!strings.Contains(all, "Devices are missing: ") || !regexp.MustCompile(`Interfaces.*MAC Addresses, Services are missing, because`).MatchString(all) {
		t.Errorf("exported %+v\nwarnings: %s", out.Tables, all)
	}
}

// More devices than fit in one request, and all of their interfaces.
func TestExportReadsEveryParent(t *testing.T) {
	fake, c := fullNetBox(t)
	const n = 2*parentChunk + 5
	for i := 1; i <= n; i++ {
		fake.records["dcim/devices"] = append(fake.records["dcim/devices"], map[string]any{"id": i, "name": "d", "tenant": map[string]any{"id": 9}})
		fake.records["dcim/interfaces"] = append(fake.records["dcim/interfaces"], map[string]any{"id": i, "name": strconv.Itoa(i), "device": map[string]any{"id": i}})
	}
	if got := column(exportFrom(t, c, false), "Interfaces", "Name"); len(got) != n {
		t.Errorf("%d interfaces, want %d", len(got), n)
	}
}

// The export reads every type a client's pages show, or leaves it out on purpose.
func TestExportCoversTheRegistry(t *testing.T) {
	read := map[string]bool{}
	for _, o := range exportOrder() {
		read[o.Key] = true
	}
	for _, o := range allTypes {
		out := o.Scope == ScopeGlobal || o.Special == specialObjectScoped // the shared catalog; journal entries and the change log
		if read[o.Key] == out {
			t.Errorf("%s: read %v", o.Key, read[o.Key])
		}
	}
}
