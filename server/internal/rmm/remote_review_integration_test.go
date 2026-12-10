//go:build integration

// ITKJ Remote security review (pass 1) fixes, against a real database (a throwaway copy; TestMain is in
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

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// remoteReviewFixture is two devices of two clients, each with a connected session whose module reported
// connection 3.
type remoteReviewFixture struct {
	clientA, clientB, deviceA, deviceB int64
	sessionA, sessionB, userID         int64
	sidA, sidB                         string
}

func newRemoteReviewFixture(t *testing.T, ctx context.Context, m *module, stamp string) *remoteReviewFixture {
	t.Helper()
	a := m.a
	f := &remoteReviewFixture{}
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&f.userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Remote review A '||$1) returning id`, stamp).Scan(&f.clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Remote review B '||$1) returning id`, stamp).Scan(&f.clientB))
	device := func(client int64, name, moduleID string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch, remote)
			values($1, 'remote-review-'||$2||'-'||$3, 'x', $2, 'approved', 'windows', 'x86_64', jsonb_build_object('id', $4::text, 'installed', true))
			returning id`, client, name, stamp, moduleID).Scan(&id))
		return id
	}
	// Device A is the compromised one: its agent claims B's module ID.
	f.deviceA = device(f.clientA, "REMOTE-REVIEW-A", "900000002")
	f.deviceB = device(f.clientB, "REMOTE-REVIEW-B", "900000002")
	session := func(deviceID, clientID int64, moduleID string) string {
		var sid string
		mustDo(t, a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id, conn_ids,
				armed_at, launched_at, connected_at, ttl_seconds)
			values($1, $2, $3, 'Review tech', 'unattended', 'connected', $4, '{3}', now() - interval '5 minutes', now() - interval '5 minutes',
				now() - interval '5 minutes', 120) returning id::text`, deviceID, clientID, f.userID, moduleID).Scan(&sid))
		return sid
	}
	f.sidA = session(f.deviceA, f.clientA, "900000001")
	f.sidB = session(f.deviceB, f.clientB, "900000002")
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from remote_sessions where device_id = any($1)`, []int64{f.deviceA, f.deviceB})
		_, _ = a.DB.Exec(ctx, `delete from devices where id = any($1)`, []int64{f.deviceA, f.deviceB})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{f.clientA, f.clientB})
	})
	return f
}

func remoteReportRouter(m *module) http.Handler {
	r := chi.NewRouter()
	r.Route("/d/{credential}/api", func(d chi.Router) {
		d.Post("/heartbeat", m.withRemoteReportCredential(m.remoteHeartbeat, func(w http.ResponseWriter) { httpx.OK(w, map[string]any{}) }))
		d.Post("/audit/conn", m.withRemoteReportCredential(m.remoteAuditConn, remoteReportStored))
		d.Post("/audit/chat", m.withRemoteReportCredential(m.remoteAuditChat, remoteReportStored))
		d.Post("/audit/file", m.withRemoteReportCredential(m.remoteAuditFile, remoteReportStored))
	})
	return r
}

// A device that claims another device's module ID reaches only its own sessions with its reports.
func TestRemoteReviewReportsStayOnTheirDevice(t *testing.T) {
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
	status := func(sid string) string {
		var s string
		mustDo(t, m.a.DB.QueryRow(ctx, `select status from remote_sessions where id = $1::text::uuid`, sid).Scan(&s))
		return s
	}
	messages := func(sid string) int {
		var n int
		mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from remote_session_messages where session_id = $1::text::uuid`, sid).Scan(&n))
		return n
	}

	// Device A, with its own valid credential, reports as B's module.
	post(f.deviceA, "audit/chat", `{"id":"900000002","conn_id":3,"from":"user","text":"forged","nonce":"n1"}`)
	post(f.deviceA, "audit/file", `{"id":"900000002","conn_id":3,"type":1,"path":"C:\\forged"}`)
	post(f.deviceA, "audit/conn", `{"id":"900000002","conn_id":3,"action":"close"}`)
	post(f.deviceA, "heartbeat", `{"id":"900000002"}`)
	if s := status(f.sidB); s != "connected" {
		t.Errorf("device B's session after device A's reports: %s, want connected", s)
	}
	if n := messages(f.sidB); n != 0 {
		t.Errorf("device A's chat reached device B's session (%d messages)", n)
	}
	var files int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.file'`, f.deviceB).Scan(&files))
	if files != 0 {
		t.Errorf("device A's file report was recorded on device B (%d)", files)
	}

	// The same reports from device B itself are acted on: the queries do match what they should.
	post(f.deviceB, "audit/chat", `{"id":"900000002","conn_id":3,"from":"user","text":"real","nonce":"n2"}`)
	if n := messages(f.sidB); n != 1 {
		t.Errorf("device B's own chat: %d messages, want 1", n)
	}
	post(f.deviceB, "heartbeat", `{"id":"900000002"}`)
	if s := status(f.sidB); s != "ended" {
		t.Errorf("device B's session after its own heartbeat without the connection: %s, want ended", s)
	}
	// Device A's heartbeat may end device A's own session (its inventory claims 900000002), which is its own
	// business; a device can always end its own sessions.
}

// A technician limited to client A cannot open client B's session, whatever the spelling of its ID, either
// through the access middleware or in the handlers alone.
func TestRemoteReviewSessionClientCheck(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	limited := &auth.User{ID: f.userID, Name: "Limited tech", Perms: map[string]bool{"devices.view": true, "remote.control": true},
		AllClients: false, ClientIDs: []int64{f.clientA}}
	limited.Role = auth.Level(limited.Perms)

	api := chi.NewRouter()
	api.Route("/api/v1", func(r chi.Router) {
		r.Use(access.Middleware(m.a.DB))
		r.Get("/rmm/remote/sessions/{id}", httpx.H(m.getRemoteSession))
		r.Get("/rmm/remote/sessions/{id}/chat", httpx.H(m.getRemoteSessionChat))
		r.Post("/rmm/remote/sessions/{id}/end", httpx.H(m.endRemoteSession))
	})
	handlers := chi.NewRouter() // the handlers without the middleware
	handlers.Get("/s/{id}", httpx.H(m.getRemoteSession))
	handlers.Get("/s/{id}/chat", httpx.H(m.getRemoteSessionChat))
	handlers.Post("/s/{id}/end", httpx.H(m.endRemoteSession))

	call := func(router http.Handler, method, path string) int {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r = r.WithContext(auth.WithUser(r.Context(), limited))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	for _, id := range []string{f.sidB, strings.ToUpper(f.sidB)} {
		for _, c := range []struct{ method, suffix string }{{"GET", ""}, {"GET", "/chat"}, {"POST", "/end"}} {
			if code := call(api, c.method, "/api/v1/rmm/remote/sessions/"+id+c.suffix); code != http.StatusForbidden {
				t.Errorf("%s %s%s through the middleware: %d, want 403", c.method, id, c.suffix, code)
			}
			if code := call(handlers, c.method, "/s/"+id+c.suffix); code != http.StatusForbidden {
				t.Errorf("%s %s%s in the handler: %d, want 403", c.method, id, c.suffix, code)
			}
		}
	}
	var status string
	mustDo(t, m.a.DB.QueryRow(ctx, `select status from remote_sessions where id = $1::text::uuid`, f.sidB).Scan(&status))
	if status != "connected" {
		t.Errorf("client B's session was changed: %s", status)
	}
	// The technician's own client works, in any spelling.
	for _, id := range []string{f.sidA, strings.ToUpper(f.sidA)} {
		if code := call(api, "GET", "/api/v1/rmm/remote/sessions/"+id); code != http.StatusOK {
			t.Errorf("own client's session %s: %d, want 200", id, code)
		}
	}
	// A malformed ID is a 404 from the handler, not an error.
	if code := call(api, "GET", "/api/v1/rmm/remote/sessions/not-a-uuid"); code != http.StatusNotFound {
		t.Errorf("malformed ID: %d, want 404", code)
	}
}
