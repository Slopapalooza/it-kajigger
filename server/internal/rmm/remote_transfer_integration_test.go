//go:build integration

// File transfer for a connected session (lab run of review pass 3, finding 2), against a real database (a throwaway
// copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteReviewTransfer' -v
package rmm

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestRemoteReviewTransfer(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp) // device B: connected session sidB, module 900000002, connection 3
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from activities where device_id = $1`, f.deviceB)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'remote_session' and entity_id = $1`, f.sidB)
	})
	const serverKey = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	m.remote.inst = &remoteInstance{Ready: true, Rendezvous: "rmm.example.com:21116", Key: serverKey,
		Settings: remoteSettings{SessionTTLSeconds: 120}}
	m.remote.at = time.Now().Add(time.Hour) // stays fresh for the test
	key, err := m.remoteTokenKey(ctx)
	mustDo(t, err)

	device := func(remote, overrides, users string) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update devices set remote = $2::text::jsonb, policy_overrides = $3::text::jsonb,
			metrics = jsonb_build_object('logged_in_users', $4::text::jsonb) where id = $1`, f.deviceB, remote, overrides, users)
		mustDo(t, err)
	}
	const running = `{"id": "900000002", "installed": true, "service": "running", "configured": true}`
	const allowed = `{"remote": {"enabled": true, "access": "unattended", "file_transfer": true}}`
	device(running, allowed, `[]`)
	session := func(status, mode string) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update remote_sessions set status = $2, mode = $3, conn_ids = '{3}', ended_at = null, armed_at = now() where id = $1::text::uuid`,
			f.sidB, status, mode)
		mustDo(t, err)
	}

	// The device's agent: answers each arm message with answer(frame), and records every frame.
	c := &agentConn{deviceID: f.deviceB, clientID: f.clientB, approved: true, version: "0.1.23",
		send: make(chan []byte, 64), done: make(chan struct{})}
	m.hub.add(c)
	answer := func(frame map[string]any) string {
		return `{"session_id":"` + frame["session_id"].(string) + `","status":"armed","id":"900000002"}`
	}
	agentDone := make(chan struct{})
	agentStop := make(chan struct{})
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
					_ = m.onRemoteState(context.Background(), c, []byte(answer(fr)))
				}
			case <-agentStop:
				return
			}
		}
	}()
	t.Cleanup(func() { close(agentStop); <-agentDone })
	drain := func() []map[string]any {
		var out []map[string]any
		for {
			select {
			case fr := <-frameCh:
				out = append(out, fr)
			case <-time.After(100 * time.Millisecond):
				return out
			}
		}
	}

	tech := &auth.User{ID: f.userID, Name: "Review tech", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	call := func(u *auth.User) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/rmm/remote/sessions/"+f.sidB+"/transfer?os=windows", strings.NewReader("{}"))
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", f.sidB)
		r = r.WithContext(context.WithValue(auth.WithUser(r.Context(), u), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		httpx.H(m.transferRemoteSession)(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	expect := func(what string, u *auth.User, status int, code string) {
		t.Helper()
		got, body := call(u)
		if got != status || (code != "" && body["code"] != code) {
			t.Errorf("%s: %d %v, want %d %s", what, got, body, status, code)
		}
	}

	// ---- a connected session of this technician: armed again for the same session, and a file-transfer link
	session("connected", "unattended")
	drain()
	status, body := call(tech)
	if status != http.StatusOK {
		t.Fatalf("transfer: %d %v", status, body)
	}
	sent := drain()
	if len(sent) != 1 || sent[0]["action"] != "arm" || sent[0]["session_id"] != f.sidB || sent[0]["mode"] != "unattended" ||
		sent[0]["ttl_seconds"] != float64(120) {
		t.Fatalf("frames to the agent: %v", sent)
	}
	password, _ := sent[0]["password"].(string)
	link, _ := body["launch_url"].(string)
	u, err := url.Parse(link)
	mustDo(t, err)
	if u.Scheme != "itkj-remote-viewer" || u.Host != "file-transfer" || u.Path != "/900000002@rmm.example.com:21116" {
		t.Fatalf("link shape: %s", u.Redacted())
	}
	q := u.Query()
	if len(password) != 32 || q.Get("password") != password || q.Get("key") != serverKey {
		t.Fatal("the link does not carry the password the device was armed with, or the server key")
	}
	p, err := verifyRemoteToken(key.Public().(ed25519.PublicKey), q.Get("token"), "900000002", time.Now())
	mustDo(t, err)
	if p.SID != f.sidB || p.Perm == nil || !p.Perm.FileTransfer || !p.Perm.Keyboard || p.Perm.Terminal || p.Name != "Review tech" {
		t.Fatalf("token payload %+v", p)
	}
	// As long as a session may last, so the viewer can reconnect with it (remote_reconnect.go).
	if left := time.Until(time.Unix(p.Exp, 0)); left < remoteMaxConnected-time.Minute || left > remoteMaxConnected+time.Second {
		t.Fatalf("token lives %s, want about %s from now", left, remoteMaxConnected)
	}
	if body["mode"] != "unattended" {
		t.Errorf("mode %v", body["mode"])
	}
	var st string
	var conns []string
	mustDo(t, m.a.DB.QueryRow(ctx, `select status, conn_ids from remote_sessions where id = $1::text::uuid`, f.sidB).Scan(&st, &conns))
	if st != "connected" || len(conns) != 1 || conns[0] != "3" {
		t.Fatalf("the session changed: %s %v", st, conns)
	}
	// Audit and activity, without the password, the token, or the link.
	var audits, acts int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'remote_transfer' and entity_id = $1
		and position($2 in summary) = 0`, f.sidB, password).Scan(&audits))
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.transfer'
		and position($2 in message || coalesce(data::text, '')) = 0 and position($3 in coalesce(data::text, '')) = 0`,
		f.deviceB, password, q.Get("token")).Scan(&acts))
	if audits != 1 || acts != 1 {
		t.Errorf("audit entries %d, activity entries %d; want 1 each, without secrets", audits, acts)
	}

	// ---- the new connection's reports land on the same session and leave it connected
	rkey, err := m.remoteReportKey(ctx)
	mustDo(t, err)
	router := remoteReportRouter(m)
	report := func(body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(rkey, f.deviceB)+"/api/audit/conn", strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("report: %d %s", w.Code, w.Body.String())
		}
	}
	state := func() (string, []string) {
		var st string
		var conns []string
		mustDo(t, m.a.DB.QueryRow(ctx, `select status, conn_ids from remote_sessions where id = $1::text::uuid`, f.sidB).Scan(&st, &conns))
		return st, conns
	}
	report(`{"id":"900000002","conn_id":4,"action":"new","ip":"192.0.2.9","conn_audit_ref":"` + f.sidB + `"}`)
	report(`{"id":"900000002","conn_id":4,"peer":["900000777","Review tech"]}`)
	if st, conns := state(); st != "connected" || strings.Join(conns, ",") != "3,4" {
		t.Fatalf("after the file transfer connection opened: %s %v", st, conns)
	}
	report(`{"id":"900000002","conn_id":4,"action":"close"}`)
	if st, conns := state(); st != "connected" || strings.Join(conns, ",") != "3" {
		t.Fatalf("after the file transfer connection closed: %s %v", st, conns)
	}

	// ---- refusals
	other := &auth.User{ID: f.userID + 100000, Name: "Other tech", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	expect("another technician", other, http.StatusForbidden, "")
	session("launched", "unattended")
	expect("a launched session", tech, http.StatusConflict, "not_connected")
	session("ended", "unattended")
	expect("an ended session", tech, http.StatusConflict, "session_over")
	session("connected", "unattended")
	device(running, `{"remote": {"enabled": true, "access": "unattended", "file_transfer": false}}`, `[]`)
	expect("policy without file transfer", tech, http.StatusConflict, "file_transfer_off")
	device(running, `{"remote": {"enabled": false}}`, `[]`)
	expect("remote access off", tech, http.StatusConflict, "remote_not_ready")
	device(`{"id": "900000002", "installed": true, "service": "stopped"}`, allowed, `[]`)
	expect("module stopped", tech, http.StatusConflict, "remote_not_ready")
	device(running, allowed, `[]`)
	session("connected", "prompt")
	expect("prompt session, nobody signed in", tech, http.StatusBadRequest, "nobody_signed_in")
	session("connected", "unattended")
	var pending string
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, ttl_seconds)
		values($1, $2, $3, 'Review tech', 'unattended', 'launched', 120) returning id::text`, f.deviceB, f.clientB, f.userID).Scan(&pending))
	expect("another request waiting for its viewer", tech, http.StatusConflict, "remote_busy")
	_, _ = m.a.DB.Exec(ctx, `delete from remote_sessions where id = $1::text::uuid`, pending)
	if n := len(drain()); n != 0 {
		t.Fatalf("a refused request sent %d frames to the agent", n)
	}

	// ---- prompt: someone signed in, so the device is armed in prompt mode
	session("connected", "prompt")
	device(running, allowed, `["LAB\\user"]`)
	if status, body := call(tech); status != http.StatusOK || body["mode"] != "prompt" {
		t.Fatalf("prompt transfer: %d %v", status, body)
	}
	if sent := drain(); len(sent) != 1 || sent[0]["mode"] != "prompt" {
		t.Fatalf("prompt frames: %v", sent)
	}
	session("connected", "unattended")
	device(running, allowed, `[]`)

	// ---- the agent cannot arm: refused with its reason, and told to disarm
	answer = func(frame map[string]any) string {
		return `{"session_id":"` + frame["session_id"].(string) + `","status":"failed","error":"ITKJ Remote did not answer in time"}`
	}
	if status, body := call(tech); status != http.StatusConflict || body["code"] != "transfer_failed" ||
		!strings.Contains(fmt.Sprint(body["error"]), "ITKJ Remote did not answer in time.") {
		t.Fatalf("failed arm: %d %v", status, body)
	}
	if sent := drain(); len(sent) != 2 || sent[1]["action"] != "disarm" || sent[1]["session_id"] != f.sidB {
		t.Fatalf("frames after a failed arm: %v", sent)
	}
	// ---- the agent answers with another remote ID: refused, disarmed
	answer = func(frame map[string]any) string {
		return `{"session_id":"` + frame["session_id"].(string) + `","status":"armed","id":"900000099"}`
	}
	expect("another remote ID", tech, http.StatusConflict, "transfer_failed")
	if sent := drain(); len(sent) != 2 || sent[1]["action"] != "disarm" {
		t.Fatalf("frames after a wrong ID: %v", sent)
	}
	// ---- the session ends while the device is being prepared
	answer = func(frame map[string]any) string {
		// (on the agent's goroutine: no t.Fatal here)
		_, _ = m.a.DB.Exec(context.Background(), `update remote_sessions set status = 'ended', ended_at = now() where id = $1::text::uuid`, f.sidB)
		return `{"session_id":"` + frame["session_id"].(string) + `","status":"armed","id":"900000002"}`
	}
	expect("ended while arming", tech, http.StatusConflict, "session_over")
	if sent := drain(); len(sent) != 2 || sent[1]["action"] != "disarm" {
		t.Fatalf("frames after the session ended: %v", sent)
	}
	var failedActs int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'remote.failed' and data ->> 'file_transfer' = 'true'`,
		f.deviceB).Scan(&failedActs))
	if failedActs != 2 {
		t.Errorf("failed file transfer activities: %d, want 2", failedActs)
	}

	// ---- offline
	m.hub.remove(c)
	session("connected", "unattended")
	expect("offline", tech, http.StatusConflict, "device_offline")
}
