//go:build integration

package rmm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestDesktopPreviews covers the server's half of desktop previews: frames from the agent (stored, re-encoded, only
// the newest kept), what the agent is told, the device page's endpoints (audited views, Capture now and its answer),
// retention, and deletion when the policy turns previews off.
func TestDesktopPreviews(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var deviceID int64
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, policy_overrides)
		values($1, 'preview-'||$2, 'x', 'PREVIEW-'||$2, 'approved', true, '0.1.19', '{"desktop_preview": {"enabled": true, "keep": 2}}')
		returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'device' and entity_id = $1::bigint::text`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})
	count := func(q string, args ...any) int {
		t.Helper()
		var c int
		if err := a.DB.QueryRow(ctx, q, args...).Scan(&c); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return c
	}
	previewCount := func() int {
		return count(`select count(*) from device_previews where device_id = $1`, deviceID)
	}
	setOverrides := func(v string) {
		t.Helper()
		if _, err := a.DB.Exec(ctx, `update devices set policy_overrides = $2::jsonb where id = $1`, deviceID, v); err != nil {
			t.Fatal(err)
		}
	}

	// What the agent is told: the section only while previews are on.
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := ep.AgentCfg["desktop_preview"].(map[string]any)
	if sec["enabled"] != true || sec["interval_minutes"] != 5 || sec["notify_user"] != false || sec["keep"] != nil {
		t.Fatalf("agent section: %v", ep.AgentCfg["desktop_preview"])
	}

	c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.19",
		caps: map[string]bool{"desktop_preview": true}, send: make(chan []byte, 32), done: make(chan struct{})}
	frame := func(v map[string]any) {
		t.Helper()
		v["type"] = "desktop_preview"
		// The pictures stand for ones taken minutes apart: forget the last one's arrival (see previewPictureGap).
		previews.mu.Lock()
		delete(previews.pictures, deviceID)
		previews.mu.Unlock()
		raw, _ := json.Marshal(v)
		if err := m.onDesktopPreview(ctx, c, raw); err != nil {
			t.Fatal(err)
		}
	}
	picture := base64.StdEncoding.EncodeToString(testJPEG(t, 640, 360))
	now := time.Now().UTC()
	for i := 3; i >= 1; i-- {
		frame(map[string]any{"status": "ok", "captured_at": now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339),
			"user": "CORP\\jo", "width": 640, "height": 360, "image": picture})
	}
	if n := previewCount(); n != 2 {
		t.Fatalf("kept %d previews, want the newest 2", n)
	}
	var w, h int
	var img []byte
	if err := a.DB.QueryRow(ctx, `select width, height, image from device_previews where device_id = $1 order by captured_at desc limit 1`, deviceID).Scan(&w, &h, &img); err != nil {
		t.Fatal(err)
	}
	if w != 640 || h != 360 || string(img[:3]) != "\xff\xd8\xff" {
		t.Fatalf("stored %dx%d, starts %x", w, h, img[:3])
	}
	// A broken picture is recorded as a failure; the previews stay.
	frame(map[string]any{"status": "ok", "captured_at": now.Format(time.RFC3339), "image": "bm90IGEganBlZw=="})
	var status, message string
	_ = a.DB.QueryRow(ctx, `select status, message from device_preview_state where device_id = $1`, deviceID).Scan(&status, &message)
	if status != "failed" || !strings.Contains(message, "not a JPEG") || previewCount() != 2 {
		t.Fatalf("broken picture: %s %q %d", status, message, previewCount())
	}
	frame(map[string]any{"status": "locked", "captured_at": now.Format(time.RFC3339), "user": "CORP\\jo"})

	// The device page.
	user := &auth.User{ID: userID, Name: "Preview test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/rmm/devices/{id}/desktop-preview", httpx.H(m.getDesktopPreview))
	r.Get("/rmm/devices/{id}/desktop-preview/{pid}/image", httpx.H(m.desktopPreviewImage))
	r.Post("/rmm/devices/{id}/desktop-preview/capture", httpx.H(m.captureDesktopPreview))
	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	type info struct {
		Enabled   bool `json:"enabled"`
		Online    bool `json:"online"`
		Supported *bool
		State     *struct {
			Status string `json:"status"`
			User   string `json:"user"`
		} `json:"state"`
		Items []struct {
			ID              int64   `json:"id"`
			User            string  `json:"user"`
			RequestedByName *string `json:"requested_by_name"`
		} `json:"items"`
		PendingSince *string `json:"pending_since"`
	}
	get := func() info {
		t.Helper()
		rec := call("GET", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview")
		if rec.Code != 200 {
			t.Fatalf("get: %d %s", rec.Code, rec.Body)
		}
		var out info
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	got := get()
	if !got.Enabled || got.Online || len(got.Items) != 2 || got.State == nil || got.State.Status != "locked" || got.Items[0].User != "CORP\\jo" {
		t.Fatalf("device page: %+v", got)
	}
	audits := func() int {
		return count(`select count(*) from audit_log where entity_type = 'device' and entity_id = $1::bigint::text and action = 'desktop_preview.view'`, deviceID)
	}
	imagePath := "/rmm/devices/" + itoa64(deviceID) + "/desktop-preview/" + itoa64(got.Items[0].ID) + "/image"
	rec := call("GET", imagePath)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" || rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("image: %d %v", rec.Code, rec.Header())
	}
	if audits() != 1 {
		t.Fatalf("one audit entry for the first view, got %d", audits())
	}
	if call("GET", imagePath).Code != 200 || audits() != 1 {
		t.Fatalf("a second view within the quarter hour is not audited again (%d)", audits())
	}
	if rec := call("GET", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/999999999/image"); rec.Code != 404 {
		t.Fatalf("unknown preview: %d", rec.Code)
	}

	// Capture now: offline, then connected, then too soon.
	if rec := call("POST", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/capture"); rec.Code != http.StatusConflict {
		t.Fatalf("capture while offline: %d", rec.Code)
	}
	m.hub.add(c)
	rec = call("POST", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/capture")
	if rec.Code != 200 {
		t.Fatalf("capture: %d %s", rec.Code, rec.Body)
	}
	var sent struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
	}
	select {
	case b := <-c.send:
		_ = json.Unmarshal(b, &sent)
	case <-time.After(time.Second):
		t.Fatal("no request reached the agent")
	}
	if sent.Type != "desktop_preview_request" || sent.RequestID == "" {
		t.Fatalf("request: %+v", sent)
	}
	if got := get(); got.PendingSince == nil || !got.Online || got.Supported == nil || !*got.Supported {
		t.Fatalf("pending: %+v", got)
	}
	if rec := call("POST", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/capture"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a second capture right away: %d", rec.Code)
	}
	if count(`select count(*) from audit_log where entity_type = 'device' and entity_id = $1::bigint::text and action = 'desktop_preview.capture'`, deviceID) != 1 {
		t.Fatal("Capture now is audited")
	}
	frame(map[string]any{"request_id": sent.RequestID, "status": "ok", "captured_at": time.Now().UTC().Format(time.RFC3339), "image": picture})
	got = get()
	var userName string
	_ = a.DB.QueryRow(ctx, `select name from users where id = $1`, userID).Scan(&userName)
	if got.PendingSince != nil || got.Items[0].RequestedByName == nil || *got.Items[0].RequestedByName != userName || len(got.Items) != 2 {
		t.Fatalf("answered: %+v", got)
	}
	m.hub.remove(c)

	// An agent too old for previews.
	old := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.18", caps: map[string]bool{},
		send: make(chan []byte, 4), done: make(chan struct{})}
	m.hub.add(old)
	previews.requests = map[int64]previewRequest{}
	if rec := call("POST", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/capture"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "0.1.18") {
		t.Fatalf("old agent: %d %s", rec.Code, rec.Body)
	}
	m.hub.remove(old)

	// Nothing older than 24 hours is shown, and the sweep deletes it.
	if _, err := a.DB.Exec(ctx, `update device_previews set received_at = now() - interval '25 hours' where device_id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if got := get(); len(got.Items) != 0 {
		t.Fatalf("expired previews listed: %d", len(got.Items))
	}
	if rec := call("GET", imagePath); rec.Code != 404 {
		t.Fatalf("expired picture served: %d", rec.Code)
	}
	m.sweepPreviews(ctx)
	if previewCount() != 0 {
		t.Fatal("expired previews were not deleted")
	}

	// Turning previews off deletes everything, and frames that still arrive are not kept.
	frame(map[string]any{"status": "ok", "captured_at": time.Now().UTC().Format(time.RFC3339), "image": picture})
	if previewCount() != 1 {
		t.Fatal("a new preview is kept")
	}
	setOverrides(`{}`)
	m.sweepPreviews(ctx)
	if previewCount() != 0 || count(`select count(*) from device_preview_state where device_id = $1`, deviceID) != 0 {
		t.Fatal("previews and state are deleted when the policy turns previews off")
	}
	frame(map[string]any{"status": "ok", "captured_at": time.Now().UTC().Format(time.RFC3339), "image": picture})
	if previewCount() != 0 {
		t.Fatal("a preview arriving after the policy turned them off was kept")
	}
	if got := get(); got.Enabled || len(got.Items) != 0 {
		t.Fatalf("off: %+v", got)
	}
	if rec := call("POST", "/rmm/devices/"+itoa64(deviceID)+"/desktop-preview/capture"); rec.Code != http.StatusBadRequest {
		t.Fatalf("capture while off: %d", rec.Code)
	}
	ep, err = m.resolvePolicy(ctx, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ep.AgentCfg["desktop_preview"]; ok {
		t.Fatal("the agent is sent nothing while previews are off")
	}

	// The policy editor refuses values out of range.
	if err := m.validatePolicyConfig(map[string]any{"desktop_preview": map[string]any{"enabled": true, "interval_minutes": 1}}); err == nil {
		t.Fatal("an interval of 1 minute was accepted")
	}
	if err := m.validatePolicyConfig(map[string]any{"desktop_preview": map[string]any{"enabled": "yes"}}); err == nil {
		t.Fatal("a section of the wrong shape was accepted")
	}
}
