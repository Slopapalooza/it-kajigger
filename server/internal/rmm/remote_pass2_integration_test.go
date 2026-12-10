//go:build integration

// ITKJ Remote security review (pass 2), against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteReview' -v
package rmm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The opening and peer reports, with and without the session reference the rendezvous server stamps
// (conn_audit_ref): pass 1 tested heartbeat, close, chat, and file reports only.
func TestRemoteReviewOpenAndPeerReports(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	key, err := m.remoteReportKey(ctx)
	mustDo(t, err)
	router := remoteReportRouter(m)
	post := func(deviceID int64, path, body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(key, deviceID)+"/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s from device %d: %d %s", path, deviceID, w.Code, w.Body.String())
		}
	}
	type row struct {
		status string
		conns  []string
		peerIP *string
	}
	read := func(sid string) row {
		t.Helper()
		var r row
		mustDo(t, m.a.DB.QueryRow(ctx, `select status, conn_ids, peer_ip from remote_sessions where id = $1::text::uuid`, sid).
			Scan(&r.status, &r.conns, &r.peerIP))
		return r
	}
	// The fixture's connected sessions are done with; each device gets one launched and one armed session.
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now() - interval '2 hours', conn_ids = '{}'
		where device_id = any($1)`, []int64{f.deviceA, f.deviceB})
	mustDo(t, err)
	session := func(deviceID, clientID int64, status, moduleID string) string {
		t.Helper()
		var sid string
		mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id,
				armed_at, launched_at, ttl_seconds)
			values($1, $2, $3, 'Review tech', 'unattended', $4, $5, now(), case when $4 = 'launched' then now() end, 120)
			returning id::text`, deviceID, clientID, f.userID, status, moduleID).Scan(&sid))
		return sid
	}
	launchedB := session(f.deviceB, f.clientB, "launched", "900000002")
	armedA := session(f.deviceA, f.clientA, "armed", "900000001")

	// Device A names device B's launched session in its opening and peer reports: nothing happens to it.
	post(f.deviceA, "audit/conn", `{"id":"900000002","conn_id":7,"ip":"203.0.113.9","action":"new","conn_audit_ref":"`+launchedB+`|Mallory"}`)
	post(f.deviceA, "audit/conn", `{"id":"900000002","conn_id":7,"peer":["1","Mallory"]}`)
	if r := read(launchedB); r.status != "launched" || len(r.conns) != 0 || r.peerIP != nil {
		t.Errorf("device B's session after device A's reports: %+v", r)
	}

	// Device A's opening report names its own session that is only armed (no technician opened it): it is not
	// tied to the connection, and the peer report then cannot make it connected.
	post(f.deviceA, "audit/conn", `{"id":"900000001","conn_id":4,"ip":"203.0.113.9","action":"new","conn_audit_ref":"`+armedA+`"}`)
	post(f.deviceA, "audit/conn", `{"id":"900000001","conn_id":4,"peer":["1","Mallory"]}`)
	if r := read(armedA); r.status != "armed" || len(r.conns) != 0 {
		t.Errorf("an armed session after reports naming it: %+v, want armed without connections", r)
	}

	// Device B's own reports for its launched session are acted on, by reference and by connection number
	// (the placeholders of every query on this path are exercised).
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":5,"ip":"198.51.100.4:51000","action":"new","conn_audit_ref":"`+strings.ToUpper(launchedB)+`|Dana"}`)
	if r := read(launchedB); r.status != "launched" || len(r.conns) != 1 || r.conns[0] != "5" || r.peerIP == nil || *r.peerIP != "198.51.100.4" {
		t.Errorf("device B's session after its opening report: %+v", r)
	}
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":5,"peer":["987654321","TECH-PC"]}`)
	if r := read(launchedB); r.status != "connected" {
		t.Errorf("device B's session after its peer report: %s, want connected", r.status)
	}
	var peerName string
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(peer_name, '') from remote_sessions where id = $1::text::uuid`, launchedB).Scan(&peerName))
	if peerName != "TECH-PC" {
		t.Errorf("peer name = %q", peerName)
	}
	// A second connection by reference to the now connected session is remembered too (connRemember), and the
	// close of the first leaves the session connected.
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":6,"action":"new","conn_audit_ref":"`+launchedB+`"}`)
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":5,"action":"close"}`)
	if r := read(launchedB); r.status != "connected" || len(r.conns) != 1 || r.conns[0] != "6" {
		t.Errorf("after a second connection and the first one's close: %+v", r)
	}
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":6,"action":"close"}`)
	if r := read(launchedB); r.status != "ended" {
		t.Errorf("after the last connection closed: %s, want ended", r.status)
	}

	// An opening report for a session a technician ended is kicked: the heartbeat then names its connection.
	ended := session(f.deviceB, f.clientB, "launched", "900000002")
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), disconnect_until = now() where id = $1::text::uuid`, ended)
	mustDo(t, err)
	post(f.deviceB, "audit/conn", `{"id":"900000002","conn_id":9,"action":"new","conn_audit_ref":"`+ended+`"}`)
	r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(key, f.deviceB)+"/api/heartbeat", strings.NewReader(`{"id":"900000002","conns":[9]}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"disconnect":[9]`) {
		t.Errorf("heartbeat after a connection to an ended session: %s", w.Body.String())
	}
}

// The agent's arm answer may not name another device's module ID unless this device reports it too (K8).
func TestRemoteReviewArmAnswerID(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp) // A and B both report 900000002
	var deviceC int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch, remote)
		values($1, 'remote-review-c-'||$2, 'x', 'REMOTE-REVIEW-C', 'approved', 'windows', 'x86_64', '{"id": "900 000 003", "installed": true}')
		returning id`, f.clientA, stamp).Scan(&deviceC))
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `delete from activities where device_id = $1`, f.deviceA)
		_, _ = m.a.DB.Exec(context.Background(), `delete from remote_sessions where device_id = $1`, deviceC)
		_, _ = m.a.DB.Exec(context.Background(), `delete from devices where id = $1`, deviceC)
	})
	arming := func(deviceID int64) string {
		t.Helper()
		var sid string
		mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, ttl_seconds)
			values($1, (select client_id from devices where id = $1), $2, 'Review tech', 'unattended', 'arming', 120) returning id::text`,
			deviceID, f.userID).Scan(&sid))
		return sid
	}
	answer := func(deviceID int64, sid, id string) (status, moduleID string) {
		t.Helper()
		raw := []byte(`{"session_id":"` + sid + `","status":"armed","id":"` + id + `"}`)
		mustDo(t, m.onRemoteState(ctx, &agentConn{deviceID: deviceID}, raw))
		var mid *string
		mustDo(t, m.a.DB.QueryRow(ctx, `select status, module_id from remote_sessions where id = $1::text::uuid`, sid).Scan(&status, &mid))
		return status, deref(mid)
	}

	// C reports 900000003 and answers with B's ID: refused.
	if status, _ := answer(deviceC, arming(deviceC), "900000002"); status != "failed" {
		t.Errorf("an arm answer with another device's ID: %s, want failed", status)
	}
	// Its own ID, and a new ID nobody else has (the module's ID changed), are fine.
	if status, mid := answer(deviceC, arming(deviceC), "900000003"); status != "armed" || mid != "900000003" {
		t.Errorf("own ID: %s %s", status, mid)
	}
	if status, mid := answer(deviceC, arming(deviceC), "900000004"); status != "armed" || mid != "900000004" {
		t.Errorf("a new ID: %s %s", status, mid)
	}
	// An ID too long for a module: refused.
	if status, _ := answer(deviceC, arming(deviceC), strings.Repeat("9", 21)); status != "failed" {
		t.Errorf("a 21-digit ID: %s, want failed", status)
	}
	// A reports the same ID as B (a clone): armed, with a warning in its activity feed.
	if status, _ := answer(f.deviceA, arming(f.deviceA), "900000002"); status != "armed" {
		t.Errorf("a clone's own ID: %s, want armed", status)
	}
	var warned int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.duplicate_id'`, f.deviceA).Scan(&warned))
	if warned != 1 {
		t.Errorf("duplicate ID warnings: %d, want 1", warned)
	}
}

// Devices get the token key in their policy only while the device_token_check setting is on.
func TestRemoteReviewTokenKeyInPolicy(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	before, err := m.loadRemoteSettings(ctx)
	mustDo(t, err)
	t.Cleanup(func() {
		_ = m.a.SetSetting(context.Background(), remoteSettingKey, before)
		m.invalidateRemote()
	})
	pub, err := m.remoteTokenPublicKey(ctx)
	mustDo(t, err)
	tokenKey := func(check bool) any {
		t.Helper()
		s := before
		s.DeviceTokenCheck = check
		mustDo(t, m.a.SetSetting(ctx, remoteSettingKey, s))
		m.invalidateRemote()
		ep, err := m.resolvePolicy(ctx, f.deviceA)
		mustDo(t, err)
		server, _ := ep.AgentCfg["remote"].(map[string]any)["server"].(map[string]any)
		if server == nil {
			t.Fatalf("no remote.server in the policy: %v", ep.AgentCfg["remote"])
		}
		return server["token_key"]
	}
	if got := tokenKey(true); got != pub {
		t.Errorf("with the setting on: token_key = %v, want the token public key", got)
	}
	if got := tokenKey(false); got != "" {
		t.Errorf("with the setting off: token_key = %v, want empty", got)
	}
}
