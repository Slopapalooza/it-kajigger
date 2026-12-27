//go:build integration

// Code review pass 1 fixes, against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'Review' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/retention"
)

// reviewDB skips unless the database is a throwaway one these tests may write to.
func reviewDB(t *testing.T) (context.Context, *module, string) {
	t.Helper()
	u := testApp.Cfg.DatabaseURL
	if !strings.Contains(u, "kajigger_features") && !strings.Contains(u, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a throwaway database (kajigger_features or kajigger_cr_*)")
	}
	ctx := context.Background()
	if err := db.Migrate(ctx, testApp.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: testApp, started: time.Now(), hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	return ctx, m, strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Two installs racing for the last use of an enrollment token: exactly one enrolls.
func TestReviewEnrollTokenLastUse(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, tokenID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	token := "kjt_review_" + stamp
	mustDo(t, a.DB.QueryRow(ctx, `insert into enrollment_tokens(name, token_prefix, token_hash, client_id, max_uses)
		values('Review test token', 'kjt_rev', $1, $2, 1) returning id`, auth.HashToken(token), clientID).Scan(&tokenID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where machine_id like 'review-enroll-'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from enrollment_tokens where id = $1`, tokenID)
	})

	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body, _ := json.Marshal(map[string]any{"token": token, "machine_id": "review-enroll-" + stamp + "-" + string(rune('a'+i)),
				"hostname": "REVIEW-ENROLL-" + string(rune('A'+i))})
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
			r.Header.Set("Content-Type", "application/json")
			if err := m.enroll(w, r); err != nil {
				codes[i] = http.StatusForbidden
				return
			}
			codes[i] = w.Code
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	var uses, devices int
	mustDo(t, a.DB.QueryRow(ctx, `select uses from enrollment_tokens where id = $1`, tokenID).Scan(&uses))
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from devices where machine_id like 'review-enroll-'||$1||'%'`, stamp).Scan(&devices))
	if ok != 1 || uses != 1 || devices != 1 {
		t.Errorf("token with one use: %d enrollments succeeded, uses = %d, devices = %d; want 1, 1, 1 (codes %v)", ok, uses, devices, codes)
	}
}

// A pending agent's frames other than heartbeats and system inventory are dropped.
func TestReviewPendingAgentFrames(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'review-pending-'||$2, 'x', 'REVIEW-PENDING', 'pending') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, deviceID) })
	c := &agentConn{deviceID: deviceID, clientID: clientID, approved: false, caps: map[string]bool{}, send: make(chan []byte, 16), done: make(chan struct{})}

	m.handleFrame(ctx, c, []byte(`{"type":"event","kind":"isolation_changed","severity":"error","data":{"isolated":true,"source":"policy"}}`))
	m.handleFrame(ctx, c, []byte(`{"type":"inventory","note":"system","section":"software","data":{"items":[{"name":"Sneaky","version":"1"}]}}`))
	m.handleFrame(ctx, c, []byte(`{"type":"inventory","section":"system","data":{"os_name":"Review OS"}}`))

	var alerts, software int
	var isolated bool
	var osName *string
	mustDo(t, a.DB.QueryRow(ctx, `select (select count(*) from alerts where device_id = $1), (select count(*) from device_software where device_id = $1),
		isolation_desired, os_name from devices where id = $1`, deviceID).Scan(&alerts, &software, &isolated, &osName))
	if alerts != 0 || software != 0 || isolated {
		t.Errorf("pending device: %d alerts, %d software rows, isolation_desired %v; want none", alerts, software, isolated)
	}
	if osName == nil || *osName != "Review OS" {
		t.Errorf("pending device system inventory was not applied: os_name = %v", osName)
	}
}

// Software inventory's "latest installed" compares versions as numbers, not text.
func TestReviewSoftwareLatestVersion(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	name := "Review test app " + stamp
	var ids []int64
	for i, v := range []string{"9.9.1", "10.0.2", "10.0.10"} {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
			values($1, 'review-sw-'||$2||$3, 'x', 'REVIEW-SW', 'approved') returning id`, clientID, stamp, string(rune('a'+i))).Scan(&id))
		ids = append(ids, id)
		mustDo(t, func() error {
			_, err := a.DB.Exec(ctx, `insert into device_software(device_id, name, version, source) values($1, $2, $3, 'registry')`, id, name, v)
			return err
		}())
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = any($1)`, ids) })

	u := &auth.User{ID: 1, Name: "Review", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := httptest.NewRequest("GET", "/api/v1/rmm/software?q="+strings.ReplaceAll(name, " ", "+"), nil)
	r = r.WithContext(auth.WithUser(r.Context(), u))
	w := httptest.NewRecorder()
	mustDo(t, m.listSoftwareInventory(w, r))
	var out struct {
		Items []map[string]any `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
	if len(out.Items) != 1 || out.Items[0]["latest_version"] != "10.0.10" || out.Items[0]["all_versions"] != nil {
		t.Errorf("software inventory for %q: %v; want one title with latest_version 10.0.10", name, out.Items)
	}
}

// A device group that is not shared is seen and changed only by the technician who saved it (and administrators).
func TestReviewPrivateDeviceGroups(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var users []int64
	rows, err := a.DB.Query(ctx, `select id from users order by id limit 2`)
	mustDo(t, err)
	for rows.Next() {
		var id int64
		mustDo(t, rows.Scan(&id))
		users = append(users, id)
	}
	rows.Close()
	if len(users) < 2 {
		t.Skip("needs two users")
	}
	tech := func(id int64) *auth.User {
		u := &auth.User{ID: id, Name: "Review tech", Perms: map[string]bool{"devices.view": true, "devices.manage": true}, AllClients: true}
		u.Role = auth.Level(u.Perms)
		return u
	}
	owner, other := tech(users[0]), tech(users[1])
	admin := &auth.User{ID: users[1], Name: "Review admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	admin.Role = auth.Level(admin.Perms)

	router := chi.NewRouter()
	router.Route("/groups", m.mountDeviceGroups)
	call := func(u *auth.User, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	name := "Review test private group " + stamp
	w := call(owner, "POST", "/groups/", `{"name":"`+name+`","filters":{"role":"server"},"shared":false,"created_by":`+itoa64(users[1])+`}`)
	if w.Code != http.StatusCreated && w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID        int64 `json:"id"`
		CreatedBy int64 `json:"created_by"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &created))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from device_groups where id = $1`, created.ID) })
	if created.CreatedBy != owner.ID {
		t.Errorf("created_by = %d, want the saver %d (not the id in the body)", created.CreatedBy, owner.ID)
	}
	listed := func(u *auth.User) bool {
		w := call(u, "GET", "/groups/", "")
		return strings.Contains(w.Body.String(), name)
	}
	if !listed(owner) || listed(other) || !listed(admin) {
		t.Errorf("listed for owner/other/admin = %v/%v/%v; want true/false/true", listed(owner), listed(other), listed(admin))
	}
	id := itoa64(created.ID)
	if w := call(other, "GET", "/groups/"+id, ""); w.Code != http.StatusNotFound {
		t.Errorf("another technician reading the group: %d, want 404", w.Code)
	}
	if w := call(other, "PATCH", "/groups/"+id, `{"name":"stolen"}`); w.Code != http.StatusNotFound {
		t.Errorf("another technician renaming the group: %d, want 404", w.Code)
	}
	if w := call(other, "DELETE", "/groups/"+id, ""); w.Code != http.StatusNotFound {
		t.Errorf("another technician deleting the group: %d, want 404", w.Code)
	}
	ctxOther := auth.WithUser(ctx, other)
	if _, _, err := m.deviceWhere(ctxOther, map[string][]string{"group_id": {id}}); err == nil {
		t.Error("another technician filtering devices by the private group: want not found")
	}
	// A shared group: others may rename it, but only its creator changes who sees it.
	if w := call(owner, "PATCH", "/groups/"+id, `{"shared":true}`); w.Code != http.StatusOK {
		t.Fatalf("owner sharing the group: %d %s", w.Code, w.Body.String())
	}
	if w := call(other, "PATCH", "/groups/"+id, `{"shared":false}`); w.Code != http.StatusForbidden {
		t.Errorf("another technician making a shared group private: %d, want 403", w.Code)
	}
	if w := call(other, "PATCH", "/groups/"+id, `{"description":"Review test note","shared":true}`); w.Code != http.StatusOK {
		t.Errorf("another technician editing a shared group without changing sharing: %d %s", w.Code, w.Body.String())
	}
	if w := call(owner, "DELETE", "/groups/"+id, ""); w.Code != http.StatusOK {
		t.Errorf("owner deleting the group: %d %s", w.Code, w.Body.String())
	}
}

// ?id= on the alert list returns that one alert, and only within the technician's clients.
func TestReviewAlertByID(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, otherClient, alertID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null and id <> $1 order by id limit 1`, clientID).Scan(&otherClient))
	mustDo(t, a.DB.QueryRow(ctx, `insert into alerts(client_id, condition_key, kind, severity, title, status)
		values($1, 'review-'||$2, 'review', 'minor', 'Review test alert '||$2, 'resolved') returning id`, clientID, stamp).Scan(&alertID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from alerts where id = $1`, alertID) })
	get := func(u *auth.User) []map[string]any {
		r := httptest.NewRequest("GET", "/api/v1/rmm/alerts?status=all&id="+itoa64(alertID), nil)
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		mustDo(t, m.listAlerts(w, r))
		var out struct {
			Items []map[string]any `json:"items"`
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.Items
	}
	all := &auth.User{ID: 1, Perms: map[string]bool{"devices.view": true}, AllClients: true}
	if got := get(all); len(got) != 1 || got[0]["id"] != float64(alertID) {
		t.Errorf("alert %d by id: %v, want just that alert", alertID, got)
	}
	limited := &auth.User{ID: 1, Perms: map[string]bool{"devices.view": true}, ClientIDs: []int64{otherClient}}
	if got := get(limited); len(got) != 0 {
		t.Errorf("alert of another client by id for a limited technician: %v, want none", got)
	}
}

// Settings that cannot be read purge nothing (the defaults may be shorter than what was chosen).
func TestReviewRetentionUnreadableSettingsPurgeNothing(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var saved []byte
	had := a.DB.QueryRow(ctx, `select value from settings where key = 'retention'`).Scan(&saved) == nil
	t.Cleanup(func() {
		ctx := context.Background()
		if had {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1 where key = 'retention'`, saved)
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = 'retention'`)
		}
	})
	mustDo(t, func() error {
		_, err := a.DB.Exec(ctx, `insert into settings(key, value) values('retention', '"broken"') on conflict (key) do update set value = excluded.value`)
		return err
	}())
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'review-ret-'||$2, 'x', 'REVIEW-RET', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, deviceID) })
	mustDo(t, func() error {
		_, err := a.DB.Exec(ctx, `insert into device_metrics(device_id, ts, cpu_percent) values($1, now() - interval '60 days', 1)`, deviceID)
		return err
	}())
	if got := retention.Purge(ctx, a); len(got) != 0 {
		t.Errorf("purge with unreadable settings deleted %v; want nothing", got)
	}
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_metrics where device_id = $1`, deviceID).Scan(&n))
	if n != 1 {
		t.Errorf("a 60-day-old metric was deleted with unreadable settings")
	}
	if d := m.previewRetention(ctx); d < time.Hour {
		t.Errorf("preview retention with unreadable settings = %v; it must never be under an hour", d)
	}
}

// A resumed rollout counts only failures since the resume toward its failure limit.
func TestReviewRolloutFailuresSinceResume(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	version := "9.9.9-review" + stamp
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	var devs []int64
	for i := range 4 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch)
			values($1, 'review-ro-'||$2||$3, 'x', 'REVIEW-RO', 'approved', 'windows', 'x86_64') returning id`, clientID, stamp, string(rune('a'+i))).Scan(&id))
		devs = append(devs, id)
	}
	var rolloutID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into agent_rollouts(version, os, arch, stage, max_failures, state, failures_since)
		values($1, 'windows', 'x86_64', 'all', 2, 'active', now() - interval '1 hour') returning id`, version).Scan(&rolloutID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from agent_rollouts where id = $1`, rolloutID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = any($1)`, devs)
	})
	fail := func(dev int64, ago string) {
		_, err := a.DB.Exec(ctx, `insert into agent_update_attempts(device_id, version, source, status, failures, finished_at, install_failed_at)
			values($1, $2, 'rollout', 'failed', 1, now() - $3::interval, now() - $3::interval)`, dev, version, ago)
		mustDo(t, err)
	}
	state := func() string {
		var s string
		mustDo(t, a.DB.QueryRow(ctx, `select state from agent_rollouts where id = $1`, rolloutID).Scan(&s))
		return s
	}
	fail(devs[0], "2 days") // before the resume
	fail(devs[1], "2 days")
	fail(devs[2], "0 seconds")
	m.checkRolloutHealth(ctx, devs[2], version)
	if s := state(); s != "active" {
		t.Fatalf("one failure since the resume (limit 2) left the rollout %s; want active", s)
	}
	fail(devs[3], "0 seconds")
	m.checkRolloutHealth(ctx, devs[3], version)
	if s := state(); s != "halted" {
		t.Errorf("two failures since the resume (limit 2) left the rollout %s; want halted", s)
	}
}

// devices.manage changes ASR and agent update overrides; anything else a device overrides needs automation.edit.
func TestReviewGuardedOverrides(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'review-ovr-'||$2, 'x', 'REVIEW-OVR', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, deviceID) })
	user := func(perms ...string) *auth.User {
		p := map[string]bool{}
		for _, x := range perms {
			p[x] = true
		}
		u := &auth.User{ID: 1, Name: "Review", Perms: p, AllClients: true}
		u.Role = auth.Level(u.Perms)
		return u
	}
	manager, editor := user("devices.view", "devices.manage"), user("devices.view", "devices.manage", "automation.edit")
	router := chi.NewRouter()
	router.Patch("/devices/{id}", httpx.H(m.updateDevice))
	patch := func(u *auth.User, overrides string) int {
		r := httptest.NewRequest("PATCH", "/devices/"+itoa64(deviceID), strings.NewReader(`{"policy_overrides":`+overrides+`}`))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK && w.Code != http.StatusForbidden {
			t.Logf("PATCH %s: %d %s", overrides, w.Code, w.Body.String())
		}
		return w.Code
	}
	asr := `{"antivirus":{"asr_rules":{"d4f940ab-401b-4efc-aadc-ad5f3c50688a":"audit"}}}`
	if c := patch(manager, asr); c != http.StatusOK {
		t.Fatalf("devices.manage setting an ASR override: %d", c)
	}
	excl := `{"antivirus":{"asr_rules":{"d4f940ab-401b-4efc-aadc-ad5f3c50688a":"audit"},"exclusions":{"paths":["C:/Review"]}}}`
	if c := patch(manager, excl); c != http.StatusForbidden {
		t.Errorf("devices.manage adding a Defender exclusion: %d, want 403", c)
	}
	if c := patch(editor, excl); c != http.StatusOK {
		t.Fatalf("automation.edit adding a Defender exclusion: %d", c)
	}
	// The device page sends the whole object back: changing only the ASR rule keeps the exclusion and is allowed.
	asr2 := `{"antivirus":{"asr_rules":{"d4f940ab-401b-4efc-aadc-ad5f3c50688a":"block"},"exclusions":{"paths":["C:/Review"]}}}`
	if c := patch(manager, asr2); c != http.StatusOK {
		t.Errorf("devices.manage changing only the ASR rule with the exclusion unchanged: %d", c)
	}
	if c := patch(manager, `{}`); c != http.StatusForbidden {
		t.Errorf("devices.manage clearing every override (including the exclusion): %d, want 403", c)
	}
}

// A different password reported for a stored BitLocker key does not replace the stored one.
func TestReviewRecoveryKeyKept(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'review-rk-'||$2, 'x', 'REVIEW-RK', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from recovery_keys where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})
	keyID := "A1B2C3D4-0000-1111-2222-333344445555"
	first := "111111-222222-333333-444444-555555-666666-777777-888888"
	report := func(pw string) {
		doc := map[string]any{"supported": true, "escrow": true, "volumes": []map[string]any{{"mount_point": "C:", "volume_type": "os",
			"protection": "on", "status": "fully_encrypted", "recovery_keys": []map[string]any{{"id": keyID, "password": pw}}}}}
		raw, _ := json.Marshal(doc)
		mustDo(t, m.ingestEncryption(ctx, deviceID, raw))
	}
	report(first)
	report("999999-888888-777777-666666-555555-444444-333333-222222")
	var sealed []byte
	mustDo(t, a.DB.QueryRow(ctx, `select password_enc from recovery_keys where device_id = $1 and protector_id = $2`, deviceID, keyID).Scan(&sealed))
	got, err := a.Vault.Open(sealed)
	mustDo(t, err)
	if got != first {
		t.Errorf("stored recovery password was replaced by a different report")
	}
	var warned int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'device.recovery_key_mismatch'`, deviceID).Scan(&warned))
	if warned != 1 {
		t.Errorf("mismatch activity entries: %d, want 1", warned)
	}
}
