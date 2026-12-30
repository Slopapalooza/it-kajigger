//go:build integration

// Guest remote access (remote_guest.go, remote_guest_public.go), against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteGuest' -v
package rmm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestRemoteGuest(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp) // device B, module 900000002
	var linkIDs []string
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from activities where device_id = $1`, f.deviceB)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'remote_session' and entity_id in
			(select id::text from remote_sessions where device_id = $1)`, f.deviceB)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'remote_guest_link' and entity_id = any($1)`, linkIDs)
		_, _ = m.a.DB.Exec(bg, `delete from remote_sessions where device_id = $1`, f.deviceB)
		_, _ = m.a.DB.Exec(bg, `delete from remote_guest_links where device_id = $1`, f.deviceB)
	})
	// The fixture's sessions are over, so the device is free for a guest.
	_, err := m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now() - interval '1 hour', conn_ids = '{}'
		where device_id = any($1)`, []int64{f.deviceA, f.deviceB})
	mustDo(t, err)

	const serverKey = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	tellChannels := false
	m.remote.inst = &remoteInstance{Ready: true, Rendezvous: "rmm.example.com:21116", Relay: "rmm.example.com:21117", Key: serverKey,
		Settings: remoteSettings{Enabled: true, SessionTTLSeconds: 120, DeviceTokenCheck: true, GuestEnabled: true,
			GuestURL: "https://support.example.com", GuestMaxLinkDays: 7, GuestNotifyChannels: &tellChannels}}
	m.remote.at = time.Now().Add(time.Hour) // stays fresh for the test
	key, err := m.remoteTokenKey(ctx)
	mustDo(t, err)

	device := func(overrides, users string) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update devices set remote = $2::text::jsonb, policy_overrides = $3::text::jsonb,
			metrics = jsonb_build_object('logged_in_users', $4::text::jsonb), isolation_desired = false where id = $1`,
			f.deviceB, `{"id": "900000002", "installed": true, "service": "running", "configured": true}`, overrides, users)
		mustDo(t, err)
		m.policies.clear()
	}
	const allowed = `{"remote": {"enabled": true, "access": "prompt_if_signed_in", "clipboard": true, "file_transfer": false}}`
	device(allowed, `["CORP\\pat"]`)

	// The device's agent: answers each arm with "armed", and records every frame.
	c := &agentConn{deviceID: f.deviceB, clientID: f.clientB, approved: true, version: "0.1.39",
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

	// ---- the technician side
	tech := &auth.User{ID: 0, Name: "Guest test tech", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	techCall := func(h func(http.ResponseWriter, *http.Request) error, method, path string, params map[string]string, body any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		rc := chi.NewRouteContext()
		for k, v := range params {
			rc.URLParams.Add(k, v)
		}
		r = r.WithContext(context.WithValue(auth.WithUser(r.Context(), tech), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		httpx.H(h)(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	deviceID := map[string]string{"id": jsonNum(f.deviceB)}
	makeLink := func(body map[string]any) (string, string) {
		t.Helper()
		code, out := techCall(m.createGuestLink, http.MethodPost, "/rmm/devices/x/guest-links", deviceID, body)
		if code != http.StatusCreated {
			t.Fatalf("create link: %d %v", code, out)
		}
		id, link := out["id"].(string), out["url"].(string)
		linkIDs = append(linkIDs, id)
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Host != "support.example.com" || u.Path != "/guest/" || len(u.Fragment) != guestTokenLen {
			t.Fatalf("link %q", link)
		}
		return id, u.Fragment
	}

	// A link that may connect without asking, under a policy that asks while someone is signed in.
	linkID, token := makeLink(map[string]any{"guest_name": "Pat Smith", "guest_org": "Acme Payroll", "reason": "Payroll export fails",
		"access": "unattended", "clipboard": true, "session_minutes": 30, "device_label": "Payroll PC"})
	// Only the secret's hash is stored, and the secret is in no stored text.
	var stored []byte
	var auditText string
	mustDo(t, m.a.DB.QueryRow(ctx, `select token_hash from remote_guest_links where id = $1::text::uuid`, linkID).Scan(&stored))
	if !bytes.Equal(stored, guestTokenHash(token)) {
		t.Fatal("the stored hash is not the secret's")
	}
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(string_agg(summary || coalesce(meta::text, ''), ' '), '') from audit_log
		where entity_type = 'remote_guest_link' and entity_id = $1`, linkID).Scan(&auditText))
	if auditText == "" || strings.Contains(auditText, token) {
		t.Fatalf("audit for the new link: %q", auditText)
	}
	// What the policy does not allow cannot be put in a link.
	if code, out := techCall(m.createGuestLink, http.MethodPost, "/", deviceID, map[string]any{"guest_name": "X", "reason": "Y",
		"file_transfer": true}); code != http.StatusConflict || out["code"] != "not_allowed_by_policy" {
		t.Errorf("file transfer the policy denies: %d %v", code, out)
	}

	// ---- the guest side
	router := chi.NewRouter()
	m.mountGuest(router)
	guest := func(ip, path, tok string) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"token": tok})
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if csp := w.Header().Get("Content-Security-Policy"); csp != GuestPageCSP || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", path, w.Header())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	const ip = "198.51.100.4"
	if code, out := guest(ip, "/link", strings.Repeat("A", 43)); code != http.StatusNotFound || out["code"] != "invalid_link" {
		t.Fatalf("unknown link: %d %v", code, out)
	}
	code, view := guest(ip, "/link", token)
	if code != http.StatusOK || view["state"] != "active" {
		t.Fatalf("link: %d %v", code, view)
	}
	lv := view["link"].(map[string]any)
	if lv["computer"] != "Payroll PC" || lv["asks"] != "when_signed_in" || lv["clipboard"] != true || lv["file_transfer"] != false ||
		lv["guest_name"] != "Pat Smith" || lv["sessions_left"] != float64(1) || lv["warn_minutes"] != float64(15) {
		t.Errorf("link view: %v", lv)
	}
	var opened int
	mustDo(t, m.a.DB.QueryRow(ctx, `select opened_count from remote_guest_links where id = $1::text::uuid`, linkID).Scan(&opened))
	if opened != 1 {
		t.Errorf("opened_count %d", opened)
	}

	// Start: someone is signed in, so they are asked.
	code, sess := guest(ip, "/sessions", token)
	if code != http.StatusCreated {
		t.Fatalf("start: %d %v", code, sess)
	}
	sid := sess["id"].(string)
	frames := drain()
	if len(frames) != 1 || frames[0]["action"] != "arm" || frames[0]["mode"] != "prompt" || frames[0]["session_id"] != sid {
		t.Fatalf("arm frames: %d, first %v", len(frames), frameSummary(frames))
	}
	if code, out := guest(ip, "/sessions", token); code != http.StatusConflict || out["code"] != "busy" {
		t.Errorf("a second start while one is going: %d %v", code, out)
	}
	if code, out := guest(ip, "/sessions/"+sid, token); code != http.StatusOK || out["status"] != "armed" {
		t.Fatalf("state: %d %v", code, out)
	}

	// Launch: the token ends with the session, names the guest, and carries only what the link allows.
	code, launch := guest(ip, "/sessions/"+sid+"/launch", token)
	if code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, launch)
	}
	lu, err := url.Parse(launch["launch_url"].(string))
	if err != nil || lu.Scheme != remoteScheme || lu.Path != "/900000002@rmm.example.com:21116" || lu.Query().Get("name") != "Payroll PC" {
		t.Fatalf("launch url %v", launch)
	}
	var endsAt time.Time
	mustDo(t, m.a.DB.QueryRow(ctx, `select ends_at from remote_sessions where id = $1::text::uuid`, sid).Scan(&endsAt))
	if d := time.Until(endsAt); d < 29*time.Minute || d > 31*time.Minute {
		t.Errorf("ends_at in %v, want 30 minutes", d)
	}
	p, err := verifyRemoteToken(key.Public().(ed25519.PublicKey), lu.Query().Get("token"), "900000002", time.Now())
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if p.Exp != endsAt.Unix() || p.Name != "Guest: Pat Smith, Acme Payroll" || !p.Perm.Keyboard || !p.Perm.Clipboard || p.Perm.FileTransfer {
		t.Errorf("token payload %+v perm %+v", p, p.Perm)
	}
	if code, out := guest(ip, "/sessions/"+sid+"/launch", token); code != http.StatusConflict || out["code"] != "already_launched" {
		t.Errorf("second launch: %d %v", code, out)
	}

	// The module reports the guest's viewer: the link has been used once.
	reportKey, err := m.remoteReportKey(ctx)
	mustDo(t, err)
	report := remoteReportRouter(m)
	post := func(path, body string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(reportKey, f.deviceB)+"/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		report.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	post("audit/conn", `{"id":"900000002","conn_id":5,"ip":"`+ip+`","action":"new","conn_audit_ref":"`+sid+`"}`)
	hook := webhookChannel(t, m, "minor")
	tellChannels = true
	post("audit/conn", `{"id":"900000002","conn_id":5,"peer":["987654321","PAT-LAPTOP"]}`)
	if n := hook.next(t); n["title"] != "Guest connected" || n["url"] != m.a.PublicURL()+"/guest-links" || n["severity"] != "minor" {
		t.Errorf("the guest connection's channel message: %v", n)
	}
	tellChannels = false
	drain() // keepArmed arms again for reconnects
	var used int
	var status string
	mustDo(t, m.a.DB.QueryRow(ctx, `select l.sessions_used, s.status from remote_guest_links l join remote_sessions s on s.guest_link_id = l.id
		where s.id = $1::text::uuid`, sid).Scan(&used, &status))
	if used != 1 || status != "connected" {
		t.Fatalf("after connecting: used %d, status %s", used, status)
	}
	// A one-session link reads "used", but a reloaded page still sees its session.
	if code, out := guest(ip, "/link", token); code != http.StatusOK || out["state"] != "used" || out["live_session"] == nil {
		t.Errorf("link while its one session is connected: %d %v", code, out)
	}
	if code, out := guest(ip, "/sessions", token); code != http.StatusGone || out["code"] != "used" {
		t.Errorf("start on a used link: %d %v", code, out)
	}

	// A second viewer from another address is told to close; the guest's stays.
	post("audit/conn", `{"id":"900000002","conn_id":6,"ip":"203.0.113.9","action":"new","conn_audit_ref":"`+sid+`"}`)
	if body := post("heartbeat", `{"id":"900000002","conns":[5,6]}`); !strings.Contains(body, `"disconnect":[6]`) {
		t.Errorf("heartbeat with a second viewer: %s", body)
	}
	post("audit/conn", `{"id":"900000002","conn_id":6,"peer":["555000111","SOMEONE-ELSE"]}`)
	var peerName string
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(peer_name, '') from remote_sessions where id = $1::text::uuid`, sid).Scan(&peerName))
	if peerName != "PAT-LAPTOP" {
		t.Errorf("the second viewer renamed the session's peer: %q", peerName)
	}

	// Re-arming for reconnects never runs past the session's end.
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set ends_at = now() + interval '5 minutes', rearmed_at = now() - interval '41 minutes'
		where id = $1::text::uuid`, sid)
	mustDo(t, err)
	m.sweepReconnects(ctx)
	// (The database's clock may be a second or two ahead of this one.)
	if frames := drain(); len(frames) != 1 || frames[0]["action"] != "arm" || frames[0]["ttl_seconds"].(float64) > 305 {
		t.Errorf("re-arm near the end: %d frames, first %v", len(frames), frameSummary(frames))
	}

	// The time limit ends the session, disarms the device, and closes the viewer.
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set ends_at = now() - interval '1 second' where id = $1::text::uuid`, sid)
	mustDo(t, err)
	m.sweepRemoteSessions(ctx)
	if frames := drain(); len(frames) != 1 || frames[0]["action"] != "disarm" {
		t.Errorf("at the time limit: %d frames", len(frames))
	}
	var errText string
	var hasPassword bool
	mustDo(t, m.a.DB.QueryRow(ctx, `select status, coalesce(error, ''), password_enc is not null from remote_sessions where id = $1::text::uuid`, sid).
		Scan(&status, &errText, &hasPassword))
	if status != "ended" || errText != guestTimeLimitText || hasPassword {
		t.Errorf("after the time limit: %s %q password %v", status, errText, hasPassword)
	}
	var hb struct {
		Disconnect []int `json:"disconnect"`
	}
	_ = json.Unmarshal([]byte(post("heartbeat", `{"id":"900000002","conns":[5]}`)), &hb)
	if !slices.Contains(hb.Disconnect, 5) {
		t.Errorf("heartbeat after the time limit: disconnect %v", hb.Disconnect)
	}
	if code, out := guest(ip, "/link", token); out["state"] != "used" || out["link"] != nil {
		t.Errorf("link after its one session: %d %v", code, out)
	}

	// ---- a link that asks, for any number of sessions: withdrawn while its session is going
	link2, token2 := makeLink(map[string]any{"guest_name": "Lee Park", "reason": "Training", "control": false})
	if code, out := guest(ip, "/sessions", token2); code != http.StatusCreated {
		t.Fatalf("start on link 2: %d %v", code, out)
	} else {
		sid = out["id"].(string)
	}
	drain()
	code, w := techCall(m.withdrawGuestLink, http.MethodPost, "/", map[string]string{"id": link2}, map[string]any{"reason": "Done"})
	if code != http.StatusOK || w["state"] != "withdrawn" {
		t.Fatalf("withdraw: %d %v", code, w)
	}
	mustDo(t, m.a.DB.QueryRow(ctx, `select status, coalesce(error, '') from remote_sessions where id = $1::text::uuid`, sid).Scan(&status, &errText))
	if status != "ended" || errText != "The guest link was withdrawn." {
		t.Errorf("session of a withdrawn link: %s %q", status, errText)
	}
	if frames := drain(); len(frames) != 1 || frames[0]["action"] != "disarm" {
		t.Errorf("withdraw: %d frames", len(frames))
	}
	if code, out := guest(ip, "/link", token2); code != http.StatusOK || out["state"] != "withdrawn" || out["link"] != nil {
		t.Errorf("withdrawn link: %d %v", code, out)
	}
	if code, out := guest(ip, "/sessions", token2); code != http.StatusGone || out["code"] != "withdrawn" {
		t.Errorf("start on a withdrawn link: %d %v", code, out)
	}
	if code, _ := techCall(m.extendGuestLink, http.MethodPost, "/", map[string]string{"id": link2}, map[string]any{"expires_in_minutes": 60}); code != http.StatusConflict {
		t.Errorf("extend a withdrawn link: %d", code)
	}

	// ---- refusals on a working link
	link3, token3 := makeLink(map[string]any{"guest_name": "Sam Lee", "reason": "Printer setup"})
	device(allowed, `[]`)
	if code, out := guest(ip, "/sessions", token3); code != http.StatusConflict || out["code"] != "nobody_signed_in" {
		t.Errorf("nobody signed in: %d %v", code, out)
	}
	device(allowed, `["CORP\\pat"]`)
	_, err = m.a.DB.Exec(ctx, `update devices set isolation_desired = true where id = $1`, f.deviceB)
	mustDo(t, err)
	if code, out := guest(ip, "/sessions", token3); code != http.StatusConflict || out["code"] != "isolated" {
		t.Errorf("isolated: %d %v", code, out)
	}
	device(`{"remote": {"enabled": true, "access": "prompt_if_signed_in", "guest": {"links": false}}}`, `["CORP\\pat"]`)
	if code, out := guest(ip, "/link", token3); out["state"] != "paused" || out["link"] != nil {
		t.Errorf("policy without guest links: %d %v", code, out)
	}
	if code, out := guest(ip, "/sessions", token3); code != http.StatusConflict || out["code"] != "paused" {
		t.Errorf("start under a policy without guest links: %d %v", code, out)
	}
	if code, out := techCall(m.createGuestLink, http.MethodPost, "/", deviceID, map[string]any{"guest_name": "X", "reason": "Y"}); code != http.StatusConflict || out["code"] != "guest_not_allowed" {
		t.Errorf("create under a policy without guest links: %d %v", code, out)
	}
	device(allowed, `["CORP\\pat"]`)

	// Expired, then extended.
	_, err = m.a.DB.Exec(ctx, `update remote_guest_links set expires_at = now() - interval '1 minute' where id = $1::text::uuid`, link3)
	mustDo(t, err)
	if code, out := guest(ip, "/sessions", token3); code != http.StatusGone || out["code"] != "expired" {
		t.Errorf("expired link: %d %v", code, out)
	}
	if code, out := techCall(m.extendGuestLink, http.MethodPost, "/", map[string]string{"id": link3}, map[string]any{"expires_in_minutes": 60}); code != http.StatusOK || out["state"] != "active" {
		t.Errorf("extend: %d %v", code, out)
	}

	// The list, for this device.
	r := httptest.NewRequest(http.MethodGet, "/rmm/remote/guest-links?device_id="+jsonNum(f.deviceB), nil)
	r = r.WithContext(auth.WithUser(r.Context(), tech))
	rec := httptest.NewRecorder()
	httpx.H(m.listGuestLinks)(rec, r)
	var list struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	states := map[string]string{}
	for _, it := range list.Items {
		states[it["id"].(string)] = it["state"].(string)
	}
	if list.Total != 3 || states[linkID] != "used" || states[link2] != "withdrawn" || states[link3] != "active" {
		t.Errorf("list: %d %v", list.Total, states)
	}

	// ---- ten unknown links from one address block it, even with a valid link
	const guesser = "203.0.113.50"
	for i := 0; i < guestBadPerWindow; i++ {
		guest(guesser, "/link", strings.Repeat("B", 43))
	}
	if code, out := guest(guesser, "/link", token3); code != http.StatusTooManyRequests || out["code"] != "rate_limited" {
		t.Errorf("a blocked address: %d %v", code, out)
	}
	if code, _ := guest(ip, "/link", token3); code != http.StatusOK {
		t.Errorf("another address was blocked too: %d", code)
	}
}

// frameSummary describes the first frame without its password.
func frameSummary(frames []map[string]any) string {
	if len(frames) == 0 {
		return "none"
	}
	b, _ := json.Marshal(map[string]any{"action": frames[0]["action"], "mode": frames[0]["mode"], "ttl_seconds": frames[0]["ttl_seconds"]})
	return string(b)
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }
