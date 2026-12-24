//go:build integration

// The device type behind each device's icon, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'DeviceType' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
)

// TestDeviceType: the type follows is_virtual, then the server role, then the chassis the agent reports, then a laptop
// model name when the agent reports no chassis or cannot tell; a technician's type wins over all of them, and only the
// four types (or null, back to the detected one) are accepted.
func TestDeviceType(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Device type '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})
	// Pending devices: the NetBox sync after a system report skips them.
	mk := func(name, role string, virtual bool, model string) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval, is_virtual, model)
			values($1, 'dtype-'||$2||'-'||$3, 'x', $2, $4, 'windows', 'pending', $5, nullif($6, '')) returning id`,
			clientID, name, stamp, role, virtual, model).Scan(&id))
		return id
	}
	typeOf := func(id int64) (shown, detected string) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select `+deviceTypeSQL+`, `+deviceDetectedTypeSQL+` from devices d where d.id = $1`, id).Scan(&shown, &detected))
		return
	}
	expect := func(when string, id int64, want string) {
		t.Helper()
		if shown, _ := typeOf(id); shown != want {
			t.Errorf("%s: type %q, want %q", when, shown, want)
		}
	}
	report := func(id int64, system string) {
		t.Helper()
		mustDo(t, m.ingestSystem(ctx, id, json.RawMessage(system)))
	}

	vmDesk := mk("DT-VM", "workstation", true, "Virtual Machine")
	vmServer := mk("DT-VMSRV", "server", true, "Virtual Machine")
	server := mk("DT-SRV", "server", false, "PowerEdge R660")
	latitude := mk("DT-LAT", "workstation", false, "Latitude 7450")
	optiplex := mk("DT-OPTI", "workstation", false, "OptiPlex 7020")
	lenovo := mk("DT-LEN", "workstation", false, "21HDS0X600")
	expect("a virtual workstation", vmDesk, "vm")
	expect("a virtual server", vmServer, "vm")
	expect("a physical server", server, "server")
	expect("a laptop model without a chassis", latitude, "laptop")
	expect("a desktop model without a chassis", optiplex, "desktop")
	expect("a Lenovo machine type without a chassis", lenovo, "desktop")

	// The agent's chassis decides; a report without one keeps what was reported before.
	report(lenovo, `{"chassis":"laptop"}`)
	expect("after a laptop chassis", lenovo, "laptop")
	report(lenovo, `{"hostname":"DT-LEN"}`)
	expect("after a report without a chassis", lenovo, "laptop")
	report(latitude, `{"chassis":"desktop"}`)
	expect("a laptop model with a desktop chassis", latitude, "desktop")
	// It could not tell (or sent something unknown): the model's name decides again.
	report(latitude, `{"chassis":""}`)
	expect("a laptop model when the agent cannot tell", latitude, "laptop")
	report(latitude, `{"chassis":"tablet"}`)
	expect("after a tablet chassis", latitude, "tablet")
	report(optiplex, `{"chassis":"tablet-ish"}`)
	var chassis string
	mustDo(t, a.DB.QueryRow(ctx, `select chassis from devices where id = $1`, optiplex).Scan(&chassis))
	if chassis != "other" {
		t.Errorf("an unknown chassis is stored as %q", chassis)
	}
	expect("a desktop model with an unknown chassis", optiplex, "desktop")
	// The server role wins over a laptop chassis.
	report(server, `{"chassis":"laptop"}`)
	expect("a server with a laptop chassis", server, "server")

	patch := func(id int64, body string) (map[string]any, error) {
		w := httptest.NewRecorder()
		err := m.updateDevice(w, withID(adminRequest("PATCH", "/", body), strconv.FormatInt(id, 10)))
		var out map[string]any
		if err == nil {
			mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		}
		return out, err
	}
	// A technician's type wins and comes back with the device; the detected type stays as it was.
	got, err := patch(optiplex, `{"type_override":"laptop"}`)
	mustDo(t, err)
	if got["device_type"] != "laptop" || got["device_type_detected"] != "desktop" || got["type_override"] != "laptop" {
		t.Errorf("after choosing Laptop: %v, %v, %v", got["device_type"], got["device_type_detected"], got["type_override"])
	}
	got, err = patch(vmServer, `{"type_override":"server"}`)
	mustDo(t, err)
	if got["device_type"] != "server" {
		t.Errorf("a virtual server shown as a server: %v", got["device_type"])
	}
	// It is in the device list too.
	w := httptest.NewRecorder()
	mustDo(t, m.listDevices(w, adminRequest("GET", "/?approval=pending&client_id="+strconv.FormatInt(clientID, 10), "")))
	var list struct {
		Items []map[string]any `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &list))
	listed := map[string]any{}
	for _, it := range list.Items {
		listed[it["hostname"].(string)] = it["device_type"]
	}
	if listed["DT-OPTI"] != "laptop" || listed["DT-SRV"] != "server" || listed["DT-VM"] != "vm" {
		t.Errorf("types in the device list: %v", listed)
	}
	// Anything else is refused and changes nothing; null and "" go back to the detected type.
	if _, err := patch(optiplex, `{"type_override":"phone"}`); statusOf(err) != 400 {
		t.Errorf("an unknown type: %v", err)
	}
	if _, err := patch(optiplex, `{"type_override":3}`); statusOf(err) != 400 {
		t.Errorf("a number as the type: %v", err)
	}
	expect("after refused changes", optiplex, "laptop")
	_, err = patch(optiplex, `{"type_override":null}`)
	mustDo(t, err)
	expect("after going back to automatic", optiplex, "desktop")
	_, err = patch(optiplex, `{"type_override":"tablet"}`)
	mustDo(t, err)
	expect("after choosing Tablet", optiplex, "tablet")

	// A name pattern with the type waits until the type is known, and then goes out with its word.
	fresh := mk("DT-NEW", "workstation", false, "")
	sent := func(id int64, pattern string) string {
		t.Helper()
		stored := map[string]any{"pattern": pattern}
		item := map[string]any{"settings": stored}
		ok, err := m.nameDeviceType(ctx, id, item)
		mustDo(t, err)
		if stored["pattern"] != pattern {
			t.Errorf("the stored pattern changed to %v", stored["pattern"])
		}
		if !ok {
			return ""
		}
		return item["settings"].(map[string]any)["pattern"].(string)
	}
	if got := sent(fresh, "{type}-{serial:4}"); got != "" {
		t.Errorf("before the first inventory: %q", got)
	}
	if got := sent(fresh, "PC-{serial:4}"); got != "PC-{serial:4}" {
		t.Errorf("a pattern without the type: %q", got)
	}
	report(fresh, `{"chassis":""}`)
	for _, c := range []struct {
		id   int64
		want string
	}{{fresh, "DES-{serial:4}"}, {lenovo, "LAP-{serial:4}"}, {optiplex, "TAB-{serial:4}"}, {vmServer, "SER-{serial:4}"}} {
		if got := sent(c.id, "{type:3}-{serial:4}"); got != c.want {
			t.Errorf("device %d: %q, want %q", c.id, got, c.want)
		}
	}
	_, err = patch(vmServer, `{"type_override":""}`)
	mustDo(t, err)
	expect("after an empty type", vmServer, "vm")
	var override *string
	mustDo(t, a.DB.QueryRow(ctx, `select type_override from devices where id = $1`, vmServer).Scan(&override))
	if override != nil {
		t.Errorf("an empty type is stored as %q", *override)
	}
}
