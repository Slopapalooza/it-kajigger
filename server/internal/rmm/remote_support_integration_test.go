//go:build integration

// Remote support with a code (remote_support.go, remote_support_public.go), against a real database (a throwaway copy;
// TestMain is in fields_integration_test.go). A scripted ITKJ Remote Support app enters codes and reports like the
// module does:
//
//	go test -tags integration ./internal/rmm -run 'RemoteSupport' -v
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
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	kmail "kajigger/internal/mail"
)

func TestRemoteSupport(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	techName := "Support test tech " + stamp
	var clientID, ticketID, techID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into users(email, name, password_hash, role_id) values('support-test-'||$1||'@example.invalid', $2, 'x',
		(select id from roles order by id limit 1)) returning id`, stamp, techName).Scan(&techID))
	// Emails are recorded, not sent.
	var mailMu sync.Mutex
	var mails []string
	sendMail := supportSendMail
	supportSendMail = func(_ context.Context, _ *app.App, to []string, subject, body string) error {
		mailMu.Lock()
		defer mailMu.Unlock()
		mails = append(mails, strings.Join(to, ",")+"|"+subject+"|"+body)
		return nil
	}
	t.Cleanup(func() { supportSendMail = sendMail })
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into clients(name) values('Support test '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into tickets(client_id, subject) values($1, 'Printer will not print') returning id`, clientID).Scan(&ticketID))
	t.Cleanup(func() {
		bg := context.Background()
		var ids []string
		rows, _ := m.a.DB.Query(bg, `select id::text from remote_support_requests where created_by_name = $1`, techName)
		for rows.Next() {
			var id string
			_ = rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		_, _ = m.a.DB.Exec(bg, `delete from activities where data->>'support_request_id' = any($1)`, ids)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'remote_session' and entity_id in
			(select id::text from remote_sessions where support_request_id::text = any($1))`, ids)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'remote_support' and entity_id = any($1)`, ids)
		_, _ = m.a.DB.Exec(bg, `delete from remote_support_requests where id::text = any($1)`, ids) // sessions cascade
		_, _ = m.a.DB.Exec(bg, `delete from tickets where id = $1`, ticketID)
		_, _ = m.a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
		_, _ = m.a.DB.Exec(bg, `delete from users where id = $1`, techID)
	})

	const serverKey = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	off := false
	settings := remoteSettings{Enabled: true, SessionTTLSeconds: 120, DeviceTokenCheck: true, SupportEnabled: true,
		SupportURL: "https://support.example.com", GuestNotifyChannels: &off}
	settings.normalizeSupport()
	m.remote.inst = &remoteInstance{Ready: true, Rendezvous: "rmm.example.com:21116", Relay: "rmm.example.com:21117", Key: serverKey,
		Settings: settings}
	m.remote.at = time.Now().Add(time.Hour) // stays fresh for the test
	key, err := m.remoteTokenKey(ctx)
	mustDo(t, err)

	// ---- the technician side
	tech := &auth.User{ID: techID, Name: techName, Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	techCall := func(h func(http.ResponseWriter, *http.Request) error, method string, params map[string]string, body any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/rmm/remote/support", bytes.NewReader(b))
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
	makeCode := func(body map[string]any) (id, code string) {
		t.Helper()
		status, out := techCall(m.createSupportCode, http.MethodPost, nil, body)
		if status != http.StatusCreated {
			t.Fatalf("make a code: %d %v", status, out)
		}
		return out["id"].(string), out["code"].(string)
	}
	req := func(id string) map[string]any {
		t.Helper()
		status, out := techCall(m.getSupport, http.MethodGet, map[string]string{"id": id}, nil)
		if status != http.StatusOK {
			t.Fatalf("get %s: %d %v", id, status, out)
		}
		return out
	}

	// ---- the app's side
	router := chi.NewRouter()
	m.mountSupport(router)
	app := func(ip, path string, body map[string]any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Header().Get("Content-Security-Policy") != SupportPageCSP || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", path, w.Header())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	redeem := func(ip, code, name, computer string) (int, map[string]any) {
		return app(ip, "/app/redeem", map[string]any{"code": code, "name": name, "computer": computer, "windows_user": "user",
			"os": "Windows 11 Pro", "app_version": "1.5.3-itkj.12"})
	}
	report := func(reportURL, path, body string) (int, string) {
		t.Helper()
		u, err := url.Parse(reportURL)
		if err != nil || u.Host != "support.example.com" || !strings.HasPrefix(u.Path, "/support/v1/app/r/") {
			t.Fatalf("report url %q", reportURL)
		}
		r := httptest.NewRequest(http.MethodPost, strings.TrimPrefix(u.Path, "/support/v1")+"/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	// ---- codes: the length follows the lifetime, the digits are shown once and stored only as an HMAC
	status, out := techCall(m.createSupportCode, http.MethodPost, nil, map[string]any{"ticket_id": ticketID, "for_name": "Pat Smith",
		"note": "Printer"})
	if status != http.StatusCreated {
		t.Fatalf("make a code: %d %v", status, out)
	}
	idA, codeA := out["id"].(string), out["code"].(string)
	if len(codeA) != 9 || out["code_display"] != formatSupportCode(codeA) || out["state"] != "code" || out["client_id"] != float64(clientID) ||
		out["page_url"] != "https://support.example.com/support/" {
		t.Fatalf("a day-long code: %v", out)
	}
	if exp, _ := time.Parse(time.RFC3339, out["code_expires_at"].(string)); time.Until(exp) < 23*time.Hour || time.Until(exp) > 25*time.Hour {
		t.Errorf("code expires %v", out["code_expires_at"])
	}
	if row := req(idA); row["code"] != nil {
		t.Error("the code can be read back")
	}
	var stored []byte
	var auditText string
	mustDo(t, m.a.DB.QueryRow(ctx, `select code_hash from remote_support_requests where id = $1::text::uuid`, idA).Scan(&stored))
	if want, _ := m.supportCodeHash(ctx, codeA); !bytes.Equal(stored, want) || bytes.Contains(stored, []byte(codeA)) {
		t.Fatal("the stored hash is not the code's HMAC")
	}
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(string_agg(summary || coalesce(meta::text, ''), ' '), '') from audit_log
		where entity_type = 'remote_support' and entity_id = $1`, idA).Scan(&auditText))
	if auditText == "" || strings.Contains(auditText, codeA) {
		t.Fatalf("audit for the new code: %q", auditText)
	}
	// A code sent by email: the message carries the code and the page.
	status, out = techCall(m.createSupportCode, http.MethodPost, nil, map[string]any{"for_name": "Kim", "email": "kim@example.invalid",
		"send_email": true, "client_id": clientID})
	mailMu.Lock()
	if status != http.StatusCreated || out["email_sent"] != true || len(mails) != 1 ||
		!strings.Contains(mails[0], formatSupportCode(out["code"].(string))) || !strings.Contains(mails[0], "https://support.example.com/support/") {
		t.Errorf("email a code: %d %v %q", status, out, mails)
	}
	mails = nil
	mailMu.Unlock()
	techCall(m.cancelSupport, http.MethodPost, map[string]string{"id": out["id"].(string)}, nil)
	// A ticket of another client is refused.
	if status, out := techCall(m.createSupportCode, http.MethodPost, nil, map[string]any{"ticket_id": ticketID, "client_id": clientID + 100000}); status != http.StatusBadRequest {
		t.Errorf("a ticket of another client: %d %v", status, out)
	}

	// Short codes have six digits, and few may be live at once.
	idB, codeB := makeCode(map[string]any{"code_minutes": 30, "client_id": clientID})
	if len(codeB) != 6 {
		t.Fatalf("a short code has %d digits", len(codeB))
	}
	var extra []string
	for i := 1; i < supportShortPerTech; i++ {
		id, _ := makeCode(map[string]any{"code_minutes": 30})
		extra = append(extra, id)
	}
	if status, out := techCall(m.createSupportCode, http.MethodPost, nil, map[string]any{"code_minutes": 30}); status != http.StatusConflict || out["code"] != "too_many_codes" {
		t.Errorf("one short code too many: %d %v", status, out)
	}
	for _, id := range extra {
		if status, out := techCall(m.cancelSupport, http.MethodPost, map[string]string{"id": id}, nil); status != http.StatusOK || out["state"] != "canceled" {
			t.Fatalf("cancel a code: %d %v", status, out)
		}
	}

	// ---- the app enters code A
	const ip1, ip2, guesser = "198.51.100.10", "198.51.100.20", "203.0.113.66"
	if status, out := app(ip1, "/app/hello", nil); status != http.StatusOK || out["enabled"] != true {
		t.Fatalf("hello: %d %v", status, out)
	}
	if status, out := redeem(guesser, "000000000", "Mallory", "X"); status != http.StatusNotFound || out["code"] != "wrong_code" {
		t.Errorf("a wrong code: %d %v", status, out)
	}
	if status, out := redeem(ip1, codeA, "", "PAT-PC"); status != http.StatusBadRequest || out["code"] != "name_required" {
		t.Errorf("no name: %d %v", status, out)
	}
	status, got := redeem(ip1, formatSupportCode(codeA), "Pat Smith", "PAT-PC")
	if status != http.StatusCreated {
		t.Fatalf("redeem: %d %v", status, got)
	}
	secret, password, reportURL := got["secret"].(string), got["password"].(string), got["report_url"].(string)
	if len(secret) != 43 || len(password) != remotePasswordLength || got["request_id"] != idA || got["rendezvous"] != "rmm.example.com:21116" ||
		got["server_key"] != serverKey || got["token_key"] == "" || got["technician"] != techName {
		t.Fatalf("redeem answer: %v", got)
	}
	// Someone else entering the same code is told it was used, and the request is flagged.
	if status, out := redeem(ip2, codeA, "Lee", "OTHER-PC"); status != http.StatusConflict || out["code"] != "used" {
		t.Errorf("the code from another computer: %d %v", status, out)
	}
	row := req(idA)
	if row["state"] != "waiting" || row["person_name"] != "Pat Smith" || row["computer_name"] != "PAT-PC" || row["reused_ip"] != ip2 ||
		row["app_ready"] != false || row["name_differs"] != false {
		t.Errorf("after redeem: %v", row)
	}
	// The secret is stored only hashed, the password only sealed.
	var sealed []byte
	mustDo(t, m.a.DB.QueryRow(ctx, `select password_enc from remote_support_requests where id = $1::text::uuid`, idA).Scan(&sealed))
	if bytes.Contains(sealed, []byte(password)) {
		t.Fatal("the password is stored in the clear")
	}
	poll := func(sec string) (int, map[string]any) { return app(ip1, "/app/poll", map[string]any{"secret": sec}) }
	if status, out := poll(strings.Repeat("A", 43)); status != http.StatusNotFound || out["code"] != "request_over" {
		t.Errorf("an unknown secret: %d %v", status, out)
	}
	if status, out := app(ip1, "/app/ready", map[string]any{"secret": secret, "module_id": "12ab"}); status != http.StatusBadRequest {
		t.Errorf("a bad module ID: %d %v", status, out)
	}
	if status, out := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idA}, nil); status != http.StatusConflict || out["code"] != "not_ready" {
		t.Errorf("connect before the app is ready: %d %v", status, out)
	}
	if status, out := app(ip1, "/app/ready", map[string]any{"secret": secret, "module_id": "700000001"}); status != http.StatusOK || out["state"] != "waiting" {
		t.Fatalf("ready: %d %v", status, out)
	}
	// The code's maker is emailed, once.
	app(ip1, "/app/ready", map[string]any{"secret": secret, "module_id": "700000001"})
	time.Sleep(300 * time.Millisecond)
	mailMu.Lock()
	if len(mails) != 1 || !strings.HasPrefix(mails[0], "support-test-"+stamp+"@example.invalid|Pat Smith is waiting for remote support|") ||
		strings.Contains(mails[0], codeA) {
		t.Errorf("mails to the maker: %q", mails)
	}
	mails = nil
	mailMu.Unlock()

	// The waiting list.
	r := httptest.NewRequest(http.MethodGet, "/rmm/remote/support?state=waiting", nil)
	r = r.WithContext(auth.WithUser(r.Context(), tech))
	rec := httptest.NewRecorder()
	httpx.H(m.listSupport)(rec, r)
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if i := slices.IndexFunc(list.Items, func(it map[string]any) bool { return it["id"] == idA }); i < 0 || list.Items[i]["app_ready"] != true ||
		list.Items[i]["ticket_number"] == nil {
		t.Fatalf("waiting list: %v", list.Items)
	}

	// ---- Connect, twice (the first launch is replaced), then launch
	status, s1 := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idA}, nil)
	if status != http.StatusCreated || s1["status"] != "armed" {
		t.Fatalf("connect: %d %v", status, s1)
	}
	status, s2 := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idA}, map[string]any{"reason": "Second try"})
	if status != http.StatusCreated {
		t.Fatalf("connect again: %d %v", status, s2)
	}
	sid := s2["id"].(string)
	var s1Status string
	var deviceNull bool
	mustDo(t, m.a.DB.QueryRow(ctx, `select status from remote_sessions where id = $1::text::uuid`, s1["id"]).Scan(&s1Status))
	mustDo(t, m.a.DB.QueryRow(ctx, `select device_id is null from remote_sessions where id = $1::text::uuid`, sid).Scan(&deviceNull))
	if s1Status != "ended" || !deviceNull {
		t.Errorf("the first session is %s; device_id null %v", s1Status, deviceNull)
	}
	if status, out := poll(secret); status != http.StatusOK || out["state"] != "connecting" || out["technician"] != techName {
		t.Errorf("poll while connecting: %d %v", status, out)
	}
	status, launch := techCall(m.launchSupportRequest, http.MethodPost, map[string]string{"id": idA}, nil)
	if status != http.StatusOK || launch["session_id"] != sid {
		t.Fatalf("launch: %d %v", status, launch)
	}
	lu, err := url.Parse(launch["launch_url"].(string))
	if err != nil || lu.Scheme != remoteScheme || lu.Path != "/700000001@rmm.example.com:21116" || lu.Query().Get("password") != password ||
		lu.Query().Get("name") != "Pat Smith on PAT-PC" {
		t.Fatalf("launch url %v", lu)
	}
	var endsAt time.Time
	mustDo(t, m.a.DB.QueryRow(ctx, `select ends_at from remote_sessions where id = $1::text::uuid`, sid).Scan(&endsAt))
	if d := time.Until(endsAt); d < 239*time.Minute || d > 241*time.Minute {
		t.Errorf("ends_at in %v, want 4 hours", d)
	}
	p, err := verifyRemoteToken(key.Public().(ed25519.PublicKey), lu.Query().Get("token"), "700000001", time.Now())
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	// The Accept prompt names the technician's company too (supportTokenName).
	if p.Exp != endsAt.Unix() || p.Name != supportTokenName(techName, kmail.CompanyValues(ctx, m.a)["company_name"]) ||
		!strings.HasPrefix(p.Name, techName) || !p.Perm.Keyboard || !p.Perm.Clipboard || !p.Perm.FileTransfer || p.Perm.Audio {
		t.Errorf("token payload %+v perm %+v", p, p.Perm)
	}
	if status, out := techCall(m.launchSupportRequest, http.MethodPost, map[string]string{"id": idA}, nil); status != http.StatusConflict || out["code"] != "already_launched" {
		t.Errorf("second launch: %d %v", status, out)
	}

	// ---- the app's module reports the technician's viewer
	if status, _ := report(strings.Replace(reportURL, idA+".", idA+".x", 1), "heartbeat", `{"id":"700000001"}`); status != http.StatusUnauthorized {
		t.Errorf("a forged report address: %d", status)
	}
	mustReport := func(path, body string) string {
		t.Helper()
		status, out := report(reportURL, path, body)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", path, status, out)
		}
		return out
	}
	mustReport("audit/conn", `{"id":"700000001","conn_id":5,"ip":"192.0.2.44","action":"new","conn_audit_ref":"`+sid+`"}`)
	// A report naming another module ID is ignored.
	mustReport("audit/conn", `{"id":"700000002","conn_id":5,"peer":["123456789","OTHER"]}`)
	var sStatus string
	mustDo(t, m.a.DB.QueryRow(ctx, `select status from remote_sessions where id = $1::text::uuid`, sid).Scan(&sStatus))
	if sStatus != "launched" {
		t.Fatalf("after a report for another module: %s", sStatus)
	}
	mustReport("audit/conn", `{"id":"700000001","conn_id":5,"peer":["987654321","TECH-LAPTOP"]}`)
	mustDo(t, m.a.DB.QueryRow(ctx, `select status from remote_sessions where id = $1::text::uuid`, sid).Scan(&sStatus))
	if row := req(idA); sStatus != "connected" || row["state"] != "connected" || row["connected_at"] == nil {
		t.Fatalf("after connecting: session %s, request %v", sStatus, row["state"])
	}
	if status, out := poll(secret); status != http.StatusOK || out["state"] != "connected" {
		t.Errorf("poll while connected: %d %v", status, out)
	}
	if status, out := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idA}, nil); status != http.StatusConflict || out["code"] != "busy" {
		t.Errorf("connect while someone is connected: %d %v", status, out)
	}
	// A second viewer is told to close.
	mustReport("audit/conn", `{"id":"700000001","conn_id":6,"ip":"203.0.113.9","action":"new","conn_audit_ref":"`+sid+`"}`)
	if body := mustReport("heartbeat", `{"id":"700000001","conns":[5,6]}`); !strings.Contains(body, `"disconnect":[6]`) {
		t.Errorf("heartbeat with a second viewer: %s", body)
	}

	// ---- the technician ends it: the session closes, the app is told, the ticket gets a note
	if status, out := techCall(m.cancelSupport, http.MethodPost, map[string]string{"id": idA}, map[string]any{"reason": "Fixed"}); status != http.StatusOK || out["state"] != "ended" {
		t.Fatalf("end: %d %v", status, out)
	}
	var hb struct {
		Disconnect []int `json:"disconnect"`
	}
	_ = json.Unmarshal([]byte(mustReport("heartbeat", `{"id":"700000001","conns":[5]}`)), &hb)
	if !slices.Contains(hb.Disconnect, 5) {
		t.Errorf("heartbeat after the end: %v", hb.Disconnect)
	}
	var hasPassword bool
	mustDo(t, m.a.DB.QueryRow(ctx, `select password_enc is not null from remote_support_requests where id = $1::text::uuid`, idA).Scan(&hasPassword))
	if hasPassword {
		t.Error("the password outlived the request")
	}
	if status, out := poll(secret); status != http.StatusOK || out["state"] != "ended" || !strings.Contains(out["message"].(string), "Fixed") {
		t.Errorf("poll after the end: %d %v", status, out)
	}
	var note string
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(string_agg(body, ' '), '') from ticket_replies where ticket_id = $1 and kind = 'system'`, ticketID).Scan(&note))
	if !strings.Contains(note, "Remote support: "+techName+" connected to Pat Smith's computer PAT-PC") {
		t.Errorf("ticket note: %q", note)
	}
	if status, out := redeem(ip1, codeA, "Pat Smith", "PAT-PC"); status != http.StatusGone || out["code"] != "used" {
		t.Errorf("a used code: %d %v", status, out)
	}

	// ---- code B: a request nobody connected to gives its code back
	status, gotB := redeem(ip2, codeB, "Lee Park", "LEE-PC")
	if status != http.StatusCreated {
		t.Fatalf("redeem B: %d %v", status, gotB)
	}
	secretB := gotB["secret"].(string)
	app(ip2, "/app/ready", map[string]any{"secret": secretB, "module_id": "700000003"})
	if status, out := app(ip2, "/app/end", map[string]any{"secret": secretB, "reason": "canceled"}); status != http.StatusOK || out["state"] != "ended" {
		t.Fatalf("the person cancels: %d %v", status, out)
	}
	if row := req(idB); row["state"] != "code" || row["app_ready"] != false {
		t.Errorf("after the person canceled: %v", row)
	}
	if status, _ := poll(secretB); status != http.StatusNotFound {
		t.Errorf("the old secret still works: %d", status)
	}
	// Entered again later; the app is closed without a word: the sweep gives the code back.
	status, gotB = redeem(ip2, codeB, "Lee Park", "LEE-PC")
	if status != http.StatusCreated {
		t.Fatalf("redeem B again: %d %v", status, gotB)
	}
	_, err = m.a.DB.Exec(ctx, `update remote_support_requests set last_seen_at = now() - interval '2 minutes' where id = $1::text::uuid`, idB)
	mustDo(t, err)
	m.sweepRemoteSessions(ctx)
	if row := req(idB); row["state"] != "code" || row["entered_count"] != float64(2) {
		t.Errorf("after the app went quiet: %v", row)
	}
	// Then the code expires.
	_, err = m.a.DB.Exec(ctx, `update remote_support_requests set code_expires_at = now() - interval '1 second' where id = $1::text::uuid`, idB)
	mustDo(t, err)
	m.sweepRemoteSessions(ctx)
	if row := req(idB); row["state"] != "expired" {
		t.Errorf("after the code expired: %v", row["state"])
	}
	if status, out := redeem(ip2, codeB, "Lee Park", "LEE-PC"); status != http.StatusGone || out["code"] != "expired" {
		t.Errorf("an expired code: %d %v", status, out)
	}

	// ---- code C: the time limit, and a dropped session that waits again
	idC, codeC := makeCode(map[string]any{"code_minutes": 240, "client_id": clientID, "for_name": "Sam Lee"})
	status, gotC := redeem(ip2, codeC, "Robin Diaz", "SAM-PC")
	if status != http.StatusCreated {
		t.Fatalf("redeem C: %d %v", status, gotC)
	}
	if row := req(idC); row["name_differs"] != true {
		t.Errorf("a different name is not flagged: %v", row)
	}
	secretC := gotC["secret"].(string)
	app(ip2, "/app/ready", map[string]any{"secret": secretC, "module_id": "700000004"})
	status, sc := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idC}, map[string]any{"view_only": true})
	if status != http.StatusCreated {
		t.Fatalf("connect C: %d %v", status, sc)
	}
	sidC := sc["id"].(string)
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'connected', connected_at = now(), conn_ids = '{7}' where id = $1::text::uuid`, sidC)
	mustDo(t, err)
	_, err = m.a.DB.Exec(ctx, `update remote_support_requests set state = 'connected', connected_at = now() where id = $1::text::uuid`, idC)
	mustDo(t, err)
	// The session closed and its viewer did not come back.
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), reconnect_until = now() - interval '1 second'
		where id = $1::text::uuid`, sidC)
	mustDo(t, err)
	m.sweepRemoteSessions(ctx)
	if row := req(idC); row["state"] != "waiting" {
		t.Errorf("after the session dropped: %v", row["state"])
	}
	// Connect again: the time limit is the first Connect's.
	status, sc2 := techCall(m.connectSupport, http.MethodPost, map[string]string{"id": idC}, nil)
	if status != http.StatusCreated {
		t.Fatalf("connect C again: %d %v", status, sc2)
	}
	var first, second time.Time
	mustDo(t, m.a.DB.QueryRow(ctx, `select ends_at from remote_sessions where id = $1::text::uuid`, sidC).Scan(&first))
	mustDo(t, m.a.DB.QueryRow(ctx, `select ends_at from remote_sessions where id = $1::text::uuid`, sc2["id"]).Scan(&second))
	if !first.Equal(second) {
		t.Errorf("the time limit moved: %v then %v", first, second)
	}
	_, err = m.a.DB.Exec(ctx, `update remote_sessions set ends_at = now() - interval '1 second' where support_request_id = $1::text::uuid`, idC)
	mustDo(t, err)
	m.sweepRemoteSessions(ctx)
	if row := req(idC); row["state"] != "ended" || !strings.Contains(row["end_reason"].(string), "time limit") {
		t.Errorf("after the time limit: %v %v", row["state"], row["end_reason"])
	}

	// ---- guessing: five wrong codes block an address, even for a right code
	idD, codeD := makeCode(map[string]any{"code_minutes": 60})
	for i := 1; i < supportBadPerAddress; i++ {
		redeem(guesser, "111111111", "Mallory", "X")
	}
	if status, out := redeem(guesser, codeD, "Mallory", "X"); status != http.StatusTooManyRequests || out["code"] != "rate_limited" {
		t.Errorf("a blocked address: %d %v", status, out)
	}
	// While six-digit codes are paused, new short codes have nine digits and six-digit codes are refused.
	m.supportLimits.mu.Lock()
	m.supportLimits.pausedUntil = time.Now().Add(time.Hour)
	m.supportLimits.mu.Unlock()
	if status, out := redeem(ip1, codeD, "Pat Smith", "PAT-PC"); status != http.StatusServiceUnavailable || out["code"] != "paused" {
		t.Errorf("a six-digit code while paused: %d %v", status, out)
	}
	status, out = techCall(m.createSupportCode, http.MethodPost, nil, map[string]any{"code_minutes": 30})
	if status != http.StatusCreated || len(out["code"].(string)) != 9 || out["code_note"] == nil {
		t.Errorf("a short code while paused: %d %v", status, out)
	}
	m.supportLimits.mu.Lock()
	m.supportLimits.pausedUntil = time.Time{}
	m.supportLimits.mu.Unlock()

	// ---- turning support off ends every live code
	m.endAllSupport(ctx, "Remote support was turned off for this server.")
	if row := req(idD); row["state"] != "canceled" {
		t.Errorf("a live code after support was turned off: %v", row["state"])
	}
	m.remote.inst.Settings.SupportEnabled = false
	if status, out := redeem(ip1, codeD, "Pat Smith", "PAT-PC"); status != http.StatusServiceUnavailable || out["code"] != "unavailable" {
		t.Errorf("redeem with support off: %d %v", status, out)
	}
	if status, out := techCall(m.createSupportCode, http.MethodPost, nil, nil); status != http.StatusConflict || out["code"] != "support_not_ready" {
		t.Errorf("a code with support off: %d %v", status, out)
	}
}
