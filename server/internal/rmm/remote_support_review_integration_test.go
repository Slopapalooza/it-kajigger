//go:build integration

// Code review 2026-12-18: remote support through the remote session routes (A2-16).
//
//	go test -tags integration ./internal/rmm -run 'RemoteSupportReview' -v
package rmm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// supportReviewRequest is a connected support request of a new client, with its session.
func supportReviewRequest(t *testing.T, ctx context.Context, m *module, stamp string) (clientID int64, reqID, sid string) {
	t.Helper()
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into clients(name) values('Support review '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_support_requests(code_hash, code_digits, code_expires_at, created_by_name, client_id, state,
			person_name, computer_name, entered_ip, module_id, secret_hash)
		values(decode(md5($1), 'hex'), 9, now() + interval '1 hour', 'Review tech', $2, 'connected', 'Pat', 'PAT-PC', '198.51.100.4', '1234567890',
			decode(md5('secret'||$1), 'hex')) returning id::text`, stamp, clientID).Scan(&reqID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_sessions(support_request_id, client_id, user_name, mode, status, module_id, conn_ids,
			armed_at, launched_at, connected_at, ttl_seconds)
		values($1::text::uuid, $2, 'Review tech', 'prompt', 'connected', '1234567890', '{1}', now(), now(), now(), 120) returning id::text`,
		reqID, clientID).Scan(&sid))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from remote_support_requests where id = $1::text::uuid`, reqID)
		_, _ = m.a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})
	return clientID, reqID, sid
}

// A2-16: a support session is reached through /rmm/remote/sessions only with remote.support.
func TestRemoteSupportReviewSessionsNeedThePermission(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	_, reqID, sid := supportReviewRequest(t, ctx, m, stamp)
	var userID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	without := &auth.User{ID: userID, Name: "No support", Perms: map[string]bool{"devices.view": true, "remote.control": true}, AllClients: true}
	without.Role = auth.Level(without.Perms)
	with := &auth.User{ID: userID, Name: "Support", Perms: map[string]bool{"devices.view": true, "remote.control": true, "remote.support": true},
		AllClients: true}
	with.Role = auth.Level(with.Perms)

	router := chi.NewRouter()
	router.Get("/s", httpx.H(m.listRemoteSessions))
	router.Get("/s/{id}", httpx.H(m.getRemoteSession))
	router.Get("/s/{id}/chat", httpx.H(m.getRemoteSessionChat))
	router.Post("/s/{id}/end", httpx.H(m.endRemoteSession))
	call := func(u *auth.User, method, path string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct{ method, suffix string }{{"GET", ""}, {"GET", "/chat"}, {"POST", "/end"}} {
		if code, _ := call(without, c.method, "/s/"+sid+c.suffix); code != http.StatusForbidden {
			t.Errorf("%s %s without remote.support: %d, want 403", c.method, c.suffix, code)
		}
	}
	var state string
	mustDo(t, m.a.DB.QueryRow(ctx, `select state from remote_support_requests where id = $1::text::uuid`, reqID).Scan(&state))
	if state != "connected" {
		t.Errorf("the request was changed without the permission: %s", state)
	}
	if code, body := call(without, "GET", "/s?support=true&limit=500"); code != http.StatusOK || strings.Contains(body, sid) {
		t.Errorf("the list without remote.support: %d, contains the session %v", code, strings.Contains(body, sid))
	}
	if code, _ := call(with, "GET", "/s/"+sid); code != http.StatusOK {
		t.Errorf("with remote.support: %d, want 200", code)
	}
	if code, body := call(with, "GET", "/s?support=true&limit=500"); code != http.StatusOK || !strings.Contains(body, sid) {
		t.Errorf("the list with remote.support: %d, contains the session %v", code, strings.Contains(body, sid))
	}
}
