//go:build integration

// Sessions that reconnect by themselves (remote_reconnect.go), against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteReconnect' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestRemoteReconnect(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `delete from activities where device_id = $1`, f.deviceB)
	})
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

	// The device's agent: answers each arm with "armed", and records every frame.
	c := &agentConn{deviceID: f.deviceB, clientID: f.clientB, approved: true, version: "0.1.35",
		send: make(chan []byte, 64), done: make(chan struct{})}
	m.hub.add(c)
	agentDone, agentStop := make(chan struct{}), make(chan struct{})
	frameCh := make(chan map[string]any, 64)
	go func() {
		defer close(agentDone)
		for {
			select {
			case b := <-c.send:
				var fr map[string]any
				_ = json.Unmarshal(b, &fr)
				frameCh <- fr
				if fr["action"] == "arm" {
					_ = m.onRemoteState(context.Background(), c, []byte(`{"session_id":"`+fr["session_id"].(string)+`","status":"armed","id":"900000002"}`))
				}
			case <-agentStop:
				return
			}
		}
	}()
	t.Cleanup(func() { m.hub.remove(c); close(agentStop); <-agentDone })
	drain := func() []map[string]any {
		var out []map[string]any
		for {
			select {
			case fr := <-frameCh:
				out = append(out, fr)
			case <-time.After(150 * time.Millisecond):
				return out
			}
		}
	}
	type row struct {
		status      string
		hasPassword bool
		window      bool // reconnect_until is in the future
		rearmed     bool
		err         string
	}
	read := func() row {
		t.Helper()
		var r row
		mustDo(t, m.a.DB.QueryRow(ctx, `select status, password_enc is not null, coalesce(reconnect_until > now(), false),
				rearmed_at is not null, coalesce(error, '') from remote_sessions where id = $1::text::uuid`, f.sidB).
			Scan(&r.status, &r.hasPassword, &r.window, &r.rearmed, &r.err))
		return r
	}
	armFrame := func(what string, frames []map[string]any) {
		t.Helper()
		if len(frames) != 1 || frames[0]["action"] != "arm" || frames[0]["session_id"] != f.sidB || frames[0]["password"] != "session-password" ||
			frames[0]["ttl_seconds"] != float64(remoteKeepArmedSeconds) || frames[0]["mode"] != "unattended" {
			t.Fatalf("%s: frames to the agent %v, want one arm with the session's password for an hour", what, frames)
		}
	}

	// A launched session with its password kept, as launchRemoteSession leaves it.
	sealed, err := m.a.Vault.Seal("session-password")
	mustDo(t, err)
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'launched', connected_at = null, conn_ids = '{}', password_enc = $2
		where id = $1::text::uuid`, f.sidB, sealed)
	mustDo(t, err)
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now() - interval '2 hours', conn_ids = '{}' where id = $1::text::uuid`, f.sidA)
	mustDo(t, err)

	// ---- connected: the device is armed again with the session's password, and the answer is noted
	post("audit/conn", `{"id":"900000002","conn_id":5,"ip":"198.51.100.4","action":"new","conn_audit_ref":"`+f.sidB+`"}`)
	post("audit/conn", `{"id":"900000002","conn_id":5,"peer":["987654321","TECH-PC"]}`)
	armFrame("after connecting", drain())
	if r := read(); r.status != "connected" || !r.hasPassword || !r.rearmed {
		t.Fatalf("after connecting: %+v", r)
	}

	// ---- the device's user signs out: the restarted module no longer has the connection
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set connected_at = now() - interval '1 minute' where id = $1::text::uuid`, f.sidB)
	mustDo(t, err)
	post("heartbeat", `{"id":"900000002"}`)
	if r := read(); r.status != "ended" || !r.hasPassword || !r.window || r.err != remoteLostText {
		t.Fatalf("after the connection was lost: %+v, want ended with the reconnect window open", r)
	}
	if frames := drain(); len(frames) != 0 {
		t.Fatalf("losing the connection sent %v, want nothing (the device stays armed)", frames)
	}

	// ---- the viewer reconnects (the restarted module numbers its connections from 1 again)
	post("audit/conn", `{"id":"900000002","conn_id":1,"ip":"198.51.100.4","action":"new","conn_audit_ref":"`+f.sidB+`"}`)
	post("audit/conn", `{"id":"900000002","conn_id":1,"peer":["987654321","TECH-PC"]}`)
	armFrame("after reconnecting", drain())
	if r := read(); r.status != "connected" || !r.hasPassword || r.window || r.err != "" {
		t.Fatalf("after reconnecting: %+v", r)
	}
	var reconnected int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.connected' and message like 'Remote control reconnected%'`,
		f.deviceB).Scan(&reconnected))
	if reconnected != 1 {
		t.Errorf("reconnected activities: %d, want 1", reconnected)
	}

	// ---- a connected session is armed again before its arm runs out, and not before
	m.sweepReconnects(ctx)
	if frames := drain(); len(frames) != 0 {
		t.Fatalf("a session armed just now was armed again: %v", frames)
	}
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set rearmed_at = now() - interval '41 minutes' where id = $1::text::uuid`, f.sidB)
	mustDo(t, err)
	m.sweepReconnects(ctx)
	armFrame("41 minutes after the last arm", drain())
	// An arm that went unanswered is sent again.
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set rearmed_at = null, connected_at = now() - interval '2 minutes' where id = $1::text::uuid`, f.sidB)
	mustDo(t, err)
	m.sweepReconnects(ctx)
	armFrame("an unanswered arm", drain())

	// ---- a newer session of the device is never replaced by this one being armed again
	var newer string
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id, ttl_seconds)
		values($1, $2, $3, 'Review tech', 'unattended', 'launched', '900000002', 120) returning id::text`, f.deviceB, f.clientB, f.userID).Scan(&newer))
	m.keepArmed(ctx, f.sidB)
	if frames := drain(); len(frames) != 0 {
		t.Fatalf("armed again over a newer session: %v", frames)
	}
	_, err = m.a.DB.Exec(ctx, `delete from remote_sessions where id = $1::text::uuid`, newer)
	mustDo(t, err)

	// ---- the viewer closes, and does not come back: the window closes, the device is disarmed, the password goes
	post("audit/conn", `{"id":"900000002","conn_id":1,"action":"close"}`)
	if r := read(); r.status != "ended" || !r.hasPassword || !r.window {
		t.Fatalf("after the close report: %+v, want ended with the reconnect window open", r)
	}
	m.sweepReconnects(ctx)
	if frames := drain(); len(frames) != 0 {
		t.Fatalf("an open window was closed early: %v", frames)
	}
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set reconnect_until = now() - interval '1 second' where id = $1::text::uuid`, f.sidB)
	mustDo(t, err)
	m.sweepReconnects(ctx)
	if frames := drain(); len(frames) != 1 || frames[0]["action"] != "disarm" || frames[0]["session_id"] != f.sidB {
		t.Fatalf("after the window closed: frames %v, want one disarm", frames)
	}
	if r := read(); r.status != "ended" || r.hasPassword {
		t.Fatalf("after the window closed: %+v, want ended without the password", r)
	}
	// A connection after the window is told to close.
	post("audit/conn", `{"id":"900000002","conn_id":2,"action":"new","conn_audit_ref":"`+f.sidB+`"}`)
	if body := post("heartbeat", `{"id":"900000002","conns":[2]}`); !strings.Contains(body, `"disconnect":[2]`) {
		t.Errorf("heartbeat after a connection to a session whose window closed: %s", body)
	}
	post("audit/conn", `{"id":"900000002","conn_id":2,"peer":["987654321","TECH-PC"]}`)
	if r := read(); r.status != "ended" {
		t.Errorf("a peer report after the window made the session %s", r.status)
	}

	// ---- a technician ends a session that is waiting for its viewer to reconnect
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now() - interval '1 minute', password_enc = $2,
			reconnect_until = now() + interval '2 minutes', disconnect_until = null, conn_ids = '{}'
		where id = $1::text::uuid`, f.sidB, sealed)
	mustDo(t, err)
	apiRow, err := m.remoteSession(ctx, f.sidB)
	mustDo(t, err)
	if apiRow["reconnecting"] != true {
		t.Fatalf("the session row says reconnecting = %v, want true", apiRow["reconnecting"])
	}
	tech := &auth.User{ID: f.userID, Name: "Review tech", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := httptest.NewRequest(http.MethodPost, "/rmm/remote/sessions/"+f.sidB+"/end", strings.NewReader("{}"))
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", f.sidB)
	r = r.WithContext(context.WithValue(auth.WithUser(r.Context(), tech), chi.RouteCtxKey, rc))
	w := httptest.NewRecorder()
	httpx.H(m.endRemoteSession)(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reconnecting":false`) {
		t.Fatalf("end: %d %s", w.Code, w.Body.String())
	}
	if frames := drain(); len(frames) != 1 || frames[0]["action"] != "disarm" || frames[0]["session_id"] != f.sidB {
		t.Fatalf("after End: frames %v, want one disarm", frames)
	}
	var ended, kicked bool
	mustDo(t, m.a.DB.QueryRow(ctx, `select ended_at < now() - interval '30 seconds', disconnect_until is not null from remote_sessions where id = $1::text::uuid`,
		f.sidB).Scan(&ended, &kicked))
	if r := read(); r.status != "ended" || r.hasPassword || r.window || !ended || !kicked {
		t.Fatalf("after End: %+v, kept its end time %v, connections told to close %v", r, ended, kicked)
	}
}
