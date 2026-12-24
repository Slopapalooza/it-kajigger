//go:build integration

// Sessions that wait for the device's user to accept, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemotePrompt' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemotePromptTime(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `delete from activities where device_id = $1`, f.deviceB)
	})
	defer func(d time.Duration) { remoteDisarmedGrace = d }(remoteDisarmedGrace)
	remoteDisarmedGrace = 300 * time.Millisecond
	key, err := m.remoteReportKey(ctx)
	mustDo(t, err)
	router := remoteReportRouter(m)
	post := func(path, body string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(key, f.deviceB)+"/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	open := func(conn string) {
		t.Helper()
		post("audit/conn", `{"id":"900000002","conn_id":`+conn+`,"ip":"198.51.100.4","action":"new","conn_audit_ref":"`+f.sidB+`"}`)
	}
	c := &agentConn{deviceID: f.deviceB, clientID: f.clientB, approved: true, version: "0.1.35",
		send: make(chan []byte, 64), done: make(chan struct{})}
	m.hub.add(c)
	t.Cleanup(func() { m.hub.remove(c) })
	frames := func() []map[string]any {
		var out []map[string]any
		for {
			select {
			case b := <-c.send:
				var fr map[string]any
				mustDo(t, json.Unmarshal(b, &fr))
				out = append(out, fr)
			default:
				return out
			}
		}
	}
	says := func(status string) {
		t.Helper()
		mustDo(t, m.onRemoteState(ctx, c, []byte(`{"session_id":"`+f.sidB+`","status":"`+status+`","id":"900000002"}`)))
	}
	sealed, err := m.a.Vault.Seal("session-password")
	mustDo(t, err)
	// A session opened in the viewer when 110 of its 120 seconds were over, as launchRemoteSession leaves it.
	launched := func(mode string, endsIn any) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update remote_sessions set status = 'launched', mode = $2, connected_at = null, ended_at = null, error = null,
				conn_ids = '{}', peer_ip = null, password_enc = $3, disconnect_until = null, armed_at = now() - interval '110 seconds',
				ends_at = now() + make_interval(secs => $4::int)
			where id = $1::text::uuid`, f.sidB, mode, sealed, endsIn)
		mustDo(t, err)
		frames()
	}
	read := func() (status, reason string, sinceArmed float64) {
		t.Helper()
		mustDo(t, m.a.DB.QueryRow(ctx, `select status, coalesce(error, ''), extract(epoch from now() - armed_at)::float8
			from remote_sessions where id = $1::text::uuid`, f.sidB).Scan(&status, &reason, &sinceArmed))
		return
	}

	// ---- the question appears on the device: the time to answer starts again, once
	launched("prompt", nil)
	open("5")
	got := frames()
	if len(got) != 1 || got[0]["action"] != "arm" || got[0]["session_id"] != f.sidB || got[0]["mode"] != "prompt" ||
		got[0]["password"] != "session-password" || got[0]["ttl_seconds"] != float64(120) {
		t.Fatalf("the first connection sent %v, want one arm with the session's own password and time limit", got)
	}
	if _, _, since := read(); since < 100 {
		t.Errorf("the time started again before the device answered (%.0f s)", since)
	}
	says("armed")
	if status, _, since := read(); status != "launched" || since > 30 {
		t.Errorf("after the device's answer: %s, armed %.0f s ago; want launched, armed now", status, since)
	}
	open("6")
	if got := frames(); len(got) != 0 {
		t.Errorf("a second connection sent %v, want nothing", got)
	}

	// ---- the device closed itself, but was armed again right after: the session goes on
	says("disarmed")
	says("armed")
	time.Sleep(3 * remoteDisarmedGrace)
	if status, _, _ := read(); status != "launched" {
		t.Fatalf("a session armed again is %s, want launched", status)
	}

	// ---- nobody answered in time: the session ends with the device's time, and the waiting window is closed
	says("disarmed")
	if status, _, _ := read(); status != "launched" {
		t.Fatalf("an answer given at the last moment has no time to arrive: %s", status)
	}
	time.Sleep(3 * remoteDisarmedGrace)
	if status, reason, _ := read(); status != "expired" || reason != remoteExpiredNotAccepted {
		t.Fatalf("after the time was up: %s (%s), want expired", status, reason)
	}
	if body := post("heartbeat", `{"id":"900000002","conns":[5,6]}`); !strings.Contains(body, `"disconnect":[5,6]`) {
		t.Errorf("the heartbeat's answer %s does not close the waiting connections", body)
	}
	var told int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.ended' and message like '%expired%'`, f.deviceB).Scan(&told))
	if told != 1 {
		t.Errorf("%d expiry activities, want 1", told)
	}

	// ---- a guest session is not armed past its end
	launched("prompt", 45)
	open("7")
	if got := frames(); len(got) != 1 || got[0]["ttl_seconds"].(float64) > 45 || got[0]["ttl_seconds"].(float64) < 30 {
		t.Errorf("a session with 45 seconds left sent %v, want one arm for no longer than that", got)
	}

	// ---- without a question nothing changes: a connection that is being set up keeps its minute
	launched("unattended", nil)
	open("8")
	if got := frames(); len(got) != 0 {
		t.Errorf("an unattended session sent %v, want nothing", got)
	}
	says("armed")
	if _, _, since := read(); since < 100 {
		t.Errorf("an unattended session's time started again (%.0f s)", since)
	}
	says("disarmed")
	time.Sleep(3 * remoteDisarmedGrace)
	if status, _, _ := read(); status != "launched" {
		t.Errorf("an unattended session is %s right after the device closed itself, want launched", status)
	}
}
