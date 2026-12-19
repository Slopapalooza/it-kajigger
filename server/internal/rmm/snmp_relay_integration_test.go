//go:build integration

package rmm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gosnmp/gosnmp"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// TestSNMPRelay covers the server's half of the agent trap relay: the settings it sends to a relay agent, relayed
// traps (matched only to the relay's monitors, stored once), the agent's status report, and an agent too old to relay.
func TestSNMPRelay(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_ review copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	job := "Relay Job " + stamp

	var clientID, otherClientID, userID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null and id <> $1 order by id limit 1`, clientID).Scan(&otherClientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	newDevice := func(client int64, name string) int64 {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, local_ips)
			values($1, 'relay-'||$2, 'x', $2, 'approved', true, '0.1.19', '{fe80::5,192.168.50.20}') returning id`, client, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	relayID := newDevice(clientID, "RELAY-"+stamp)
	otherID := newDevice(otherClientID, "RELAY-OTHER-"+stamp)
	var monitorIDs []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from tickets where alert_id in (select id from alerts where client_id = $1 and condition_key = any($2))`, clientID, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from alerts where client_id = $1 and condition_key = any($2)`, clientID, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from activities where (data->>'backup_monitor_id')::bigint = any($1) or device_id = any($2)`, monitorIDs, []int64{relayID, otherID})
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'backup_monitor' and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from backup_monitors where id = any($1)`, monitorIDs)
		_, _ = a.DB.Exec(ctx, `delete from backup_unmatched where job like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = any($1)`, []int64{relayID, otherID})
	})
	count := func(q string, args ...any) int {
		t.Helper()
		var c int
		if err := a.DB.QueryRow(ctx, q, args...).Scan(&c); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return c
	}

	user := &auth.User{ID: userID, Name: "Relay test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	m.mountBackups(r, r)
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	// The relay agent is connected and can relay.
	agent := func(caps map[string]bool, version string) *agentConn {
		c := &agentConn{deviceID: relayID, clientID: clientID, approved: true, version: version, caps: caps,
			send: make(chan []byte, 32), done: make(chan struct{})}
		m.hub.add(c)
		return c
	}
	c := agent(map[string]bool{capSNMPRelay: true}, "0.1.19")
	type relayFrame struct {
		Type  string   `json:"type"`
		Ports []int    `json:"ports"`
		Allow []string `json:"allow"`
	}
	nextFrame := func(c *agentConn) *relayFrame {
		t.Helper()
		select {
		case b := <-c.send:
			var f relayFrame
			if err := json.Unmarshal(b, &f); err != nil || f.Type != "snmp_relay" {
				t.Fatalf("unexpected frame %s", b)
			}
			return &f
		default:
			return nil
		}
	}

	// Validation: the relay is the client's device, on a real port, and the monitor names its senders.
	base := map[string]any{"client_id": clientID, "name": "Veeam relay " + stamp, "source": "veeam_br", "job_match": job,
		"snmp_enabled": true, "snmp_source": "192.168.50.0/24", "snmp_community": "s3cret-relay", "snmp_relay_device_id": relayID,
		"snmp_relay_port": 1162, "notify": false}
	with := func(changes map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}
	for _, bad := range []map[string]any{with(map[string]any{"snmp_relay_device_id": otherID}), with(map[string]any{"snmp_relay_port": 70000}),
		with(map[string]any{"snmp_source": ""}), with(map[string]any{"snmp_source": "10.0.0.5, 0.0.0.0/0"}), with(map[string]any{"snmp_source": "::/0"})} {
		if st, res := call("POST", "/backups", bad); st != 400 {
			t.Errorf("expected 400 for %v, got %d %v", bad, st, res)
		}
	}
	if f := nextFrame(c); f != nil {
		t.Errorf("a refused monitor sent settings: %+v", f)
	}

	// Creating the monitor tells the relay to listen, for the monitor's senders only.
	st, res := call("POST", "/backups", base)
	if st != 201 {
		t.Fatalf("create: %d %v", st, res)
	}
	monID := int64(res["id"].(float64))
	monitorIDs = append(monitorIDs, monID)
	if res["snmp_relay_device_name"] != "RELAY-"+stamp || res["snmp_relay_port"].(float64) != 1162 {
		t.Errorf("relay in the monitor row: %v %v", res["snmp_relay_device_name"], res["snmp_relay_port"])
	}
	if f := nextFrame(c); f == nil || fmt.Sprint(f.Ports) != "[1162]" || fmt.Sprint(f.Allow) != "[192.168.50.0/24]" {
		t.Errorf("settings after create: %+v", f)
	}
	if _, list := call("GET", fmt.Sprintf("/backups?device_id=%d", relayID), nil); list["total"].(float64) != 1 {
		t.Errorf("the device filter should include the relay: %v", list["total"])
	}

	// A real trap, as the agent would capture it from the network.
	capture := func(community, jobName, result string) []byte {
		t.Helper()
		ln, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.LocalAddr().(*net.UDPAddr).Port
		client := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: uint16(port), Community: community, Version: gosnmp.Version2c, Timeout: 2 * time.Second}
		if err := client.Connect(); err != nil {
			t.Fatal(err)
		}
		defer client.Conn.Close()
		if _, err := client.SendTrap(gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.31023.1.1.1.0.1"},
			{Name: ".1.3.6.1.4.1.31023.1.1.102", Type: gosnmp.OctetString, Value: jobName},
			{Name: ".1.3.6.1.4.1.31023.1.1.103", Type: gosnmp.OctetString, Value: result},
			{Name: ".1.3.6.1.4.1.31023.1.1.104", Type: gosnmp.OctetString, Value: "relay " + stamp},
		}}); err != nil {
			t.Fatal(err)
		}
		_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 65535)
		n, _, err := ln.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}
	receivedAt := time.Now().Add(-90 * time.Second).UTC()
	trapFrame := func(packet []byte, at time.Time) []byte {
		b, _ := json.Marshal(map[string]any{"type": "snmp_trap", "received_at": at.Format(time.RFC3339Nano), "source": "192.168.50.9",
			"port": 1162, "packet": base64.StdEncoding.EncodeToString(packet)})
		return b
	}
	failed := capture("s3cret-relay", job, "Failed")
	m.handleFrame(ctx, c, trapFrame(failed, receivedAt))
	runs := func() int {
		return count(`select count(*) from backup_runs where monitor_id = $1 and channel = 'snmp'`, monID)
	}
	if n := runs(); n != 1 {
		t.Fatalf("relayed trap runs: %d", n)
	}
	var status string
	var finished time.Time
	if err := a.DB.QueryRow(ctx, `select status, finished_at from backup_runs where monitor_id = $1`, monID).Scan(&status, &finished); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || finished.Sub(receivedAt).Abs() > time.Millisecond {
		t.Errorf("relayed run: %s at %v (received %v)", status, finished, receivedAt)
	}
	// The same trap forwarded twice is stored once.
	m.handleFrame(ctx, c, trapFrame(failed, receivedAt))
	if n := runs(); n != 1 {
		t.Errorf("a repeated relayed trap was stored again: %d", n)
	}
	// The server's own receiver never hands a trap to a relayed monitor.
	pkt, err := (&gosnmp.GoSNMP{}).UnmarshalTrap(failed, false)
	if err != nil {
		t.Fatal(err)
	}
	if m.backupFromTrap(ctx, pkt, "192.168.50.9", trapRelay{}) {
		t.Error("a trap at the server's receiver matched a relayed monitor")
	}
	if n := runs(); n != 1 {
		t.Errorf("runs after a direct trap: %d", n)
	}
	// Another job, or the wrong community: unmatched, with the relay's client and device.
	m.handleFrame(ctx, c, trapFrame(capture("s3cret-relay", "Other "+job, "Success"), time.Now()))
	m.handleFrame(ctx, c, trapFrame(capture("public", job, "Success"), time.Now()))
	if n := count(`select count(*) from backup_unmatched where job like '%'||$1 and client_id = $2 and device_id = $3 and channel = 'snmp'`,
		job, clientID, relayID); n != 2 {
		t.Errorf("unmatched relayed traps: %d", n)
	}
	// A device awaiting approval cannot relay.
	pending := &agentConn{deviceID: relayID, clientID: clientID, approved: false, caps: map[string]bool{capSNMPRelay: true}}
	m.handleFrame(ctx, pending, trapFrame(capture("s3cret-relay", job, "Success"), time.Now()))
	if n := runs(); n != 1 {
		t.Errorf("an unapproved relay was accepted: %d", n)
	}
	// Not a trap at all.
	m.handleFrame(ctx, c, []byte(`{"type":"snmp_trap","source":"192.168.50.9","port":1162,"packet":"aGVsbG8="}`))
	if n := runs(); n != 1 {
		t.Errorf("garbage stored a run: %d", n)
	}

	// A good result, so the relay's report decides the health from here on.
	m.handleFrame(ctx, c, trapFrame(capture("s3cret-relay", job, "Success"), time.Now()))
	health := func() (string, string, int) {
		t.Helper()
		var h, reason string
		if err := a.DB.QueryRow(ctx, `select health, health_reason from backup_monitors where id = $1`, monID).Scan(&h, &reason); err != nil {
			t.Fatal(err)
		}
		open := count(`select count(*) from alerts where client_id = $1 and condition_key = $2 and device_id is null and status <> 'resolved'`,
			clientID, fmt.Sprintf("backup:%d", monID))
		return h, reason, open
	}
	if h, _, open := health(); h != "ok" || open != 0 {
		t.Errorf("after a good result: %s, %d open alerts", h, open)
	}

	// The agent's report, and what the setup page says. A relay that cannot listen blocks the monitor and alerts.
	m.handleFrame(ctx, c, []byte(`{"type":"snmp_relay_state","ports":[{"port":1162,"listening":false,"error":"UDP port 1162 is in use by another program"}],
		"firewall":"skipped","firewall_error":null,"received":4,"forwarded":4,"dropped":0,"queued":0,"extra":"ignored"}`))
	if h, reason, open := health(); h != "blocked" || open != 1 || !strings.Contains(reason, "cannot listen on UDP 1162: UDP port 1162 is in use") {
		t.Errorf("a relay that cannot listen: %s (%s), %d open alerts", h, reason, open)
	}
	st, setup := call("GET", fmt.Sprintf("/backups/%d/setup", monID), nil)
	if st != 200 {
		t.Fatalf("setup: %d %v", st, setup)
	}
	snmp := setup["snmp"].(map[string]any)
	relay, _ := snmp["relay"].(map[string]any)
	if relay == nil {
		t.Fatalf("no relay in the setup: %v", snmp)
	}
	if snmp["host"] != "192.168.50.20" || snmp["port"] != "1162" {
		t.Errorf("setup target: %v:%v", snmp["host"], snmp["port"])
	}
	state, _ := relay["state"].(map[string]any)
	if state == nil || state["firewall"] != "skipped" || !strings.Contains(fmt.Sprint(state["ports"]), "in use") || state["extra"] != nil {
		t.Errorf("relay state: %v", relay["state"])
	}
	if relay["traps"].(float64) < 3 || relay["last_trap_from"] != "192.168.50.9" {
		t.Errorf("relay counters: %v from %v", relay["traps"], relay["last_trap_from"])
	}
	steps, _ := json.Marshal(snmp["steps"])
	if !strings.Contains(string(steps), "192.168.50.20, port 1162") {
		t.Errorf("the Veeam step should name the relay: %s", steps)
	}

	// Naming the sender narrows what the relay accepts.
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", monID), with(map[string]any{"snmp_source": "192.168.50.9"})); st != 200 {
		t.Fatalf("update: %d %v", st, res)
	}
	if f := nextFrame(c); f == nil || fmt.Sprint(f.Allow) != "[192.168.50.9]" {
		t.Errorf("settings after naming the sender: %+v", f)
	}

	// An agent that cannot relay gets nothing, and the setup page says why.
	old := agent(map[string]bool{}, "0.1.18")
	m.pushSNMPRelay(ctx, old)
	if f := nextFrame(old); f != nil {
		t.Errorf("an old agent was sent settings: %+v", f)
	}
	var unsupported string
	if err := a.DB.QueryRow(ctx, `select coalesce(unsupported_version, '') from snmp_relays where device_id = $1`, relayID).Scan(&unsupported); err != nil || unsupported != "0.1.18" {
		t.Errorf("unsupported version: %q %v", unsupported, err)
	}
	_, setup = call("GET", fmt.Sprintf("/backups/%d/setup", monID), nil)
	if v := setup["snmp"].(map[string]any)["relay"].(map[string]any)["unsupported_version"]; v != "0.1.18" {
		t.Errorf("setup should name the old version: %v", v)
	}
	if h, reason, open := health(); h != "blocked" || open != 1 || !strings.Contains(reason, "version 0.1.18") {
		t.Errorf("an agent that cannot relay: %s (%s), %d open alerts", h, reason, open)
	}
	// An updated agent that listens clears the problem and resolves the alert.
	c = agent(map[string]bool{capSNMPRelay: true}, "0.1.19")
	m.handleFrame(ctx, c, []byte(`{"type":"snmp_relay_state","ports":[{"port":1162,"listening":true}],"firewall":"ok","received":0,"forwarded":0,"dropped":0,"queued":0}`))
	if h, reason, open := health(); h != "ok" || open != 0 {
		t.Errorf("after the relay listens again: %s (%s), %d open alerts", h, reason, open)
	}
	// A relay that has been offline too long blocks the monitor too (the worker's sweep notices it).
	if _, err := a.DB.Exec(ctx, `update devices set online = false, last_seen_at = now() - interval '2 hours' where id = $1`, relayID); err != nil {
		t.Fatal(err)
	}
	mon, err := m.backupMonitor(ctx, monID)
	if err != nil {
		t.Fatal(err)
	}
	m.applyBackupHealth(ctx, mon, time.Now(), false)
	if h, reason, open := health(); h != "blocked" || open != 1 || !strings.Contains(reason, "has been offline since") {
		t.Errorf("an offline relay: %s (%s), %d open alerts", h, reason, open)
	}
	if _, err := a.DB.Exec(ctx, `update devices set online = true, last_seen_at = now() where id = $1`, relayID); err != nil {
		t.Fatal(err)
	}
	m.refreshRelayMonitors(ctx, relayID)
	if h, _, open := health(); h != "ok" || open != 0 {
		t.Errorf("after the relay came back: %s, %d open alerts", h, open)
	}

	// A monitor saved before senders were required is left out of the relay and shows why.
	if _, err := a.DB.Exec(ctx, `update backup_monitors set snmp_source = '' where id = $1`, monID); err != nil {
		t.Fatal(err)
	}
	m.pushSNMPRelay(ctx, c)
	if f := nextFrame(c); f == nil || len(f.Ports) != 0 || len(f.Allow) != 0 {
		t.Errorf("settings for a monitor without senders: %+v", f)
	}
	m.refreshRelayMonitors(ctx, relayID)
	if h, reason, _ := health(); h != "blocked" || !strings.Contains(reason, "Name the backup server's address") {
		t.Errorf("a relayed monitor without senders: %s (%s)", h, reason)
	}
	if _, err := a.DB.Exec(ctx, `update backup_monitors set snmp_source = '192.168.50.9' where id = $1`, monID); err != nil {
		t.Fatal(err)
	}

	// Moving the monitor back to the server's receiver, or deleting it, closes the relay's port.
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", monID), with(map[string]any{"snmp_relay_device_id": nil})); st != 200 {
		t.Fatalf("update: %d %v", st, res)
	}
	if f := nextFrame(c); f == nil || len(f.Ports) != 0 {
		t.Errorf("settings after removing the relay: %+v", f)
	}
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", monID), base); st != 200 {
		t.Fatalf("update: %d %v", st, res)
	}
	if f := nextFrame(c); f == nil || len(f.Ports) != 1 {
		t.Errorf("settings after setting the relay again: %+v", f)
	}
	if st, _ := call("DELETE", fmt.Sprintf("/backups/%d", monID), nil); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if f := nextFrame(c); f == nil || len(f.Ports) != 0 {
		t.Errorf("settings after delete: %+v", f)
	}
}
