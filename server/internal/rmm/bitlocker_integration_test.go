//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestBitLockerEnable covers turning BitLocker on from the console: the checks the encryption endpoint shows, the
// request (validation, server checks, one job at a time, audit), the queue an offline device's request waits in (and
// what the agent that connects is asked before the job is sent), and the escrow handshake the agent waits for before
// it encrypts (only a running job's well-formed key is stored, and only a stored key is confirmed).
func TestBitLockerEnable(t *testing.T) {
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
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version)
		values($1, 'bl-'||$2, 'x', 'BL-'||$2, 'approved', true, '0.1.19') returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from recovery_keys where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'device' and entity_id = $1`, fmt.Sprint(deviceID))
		_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})

	user := &auth.User{ID: userID, Name: "BitLocker test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/devices/{id}/encryption", httpx.H(m.deviceEncryption))
	r.Post("/devices/{id}/bitlocker", httpx.H(m.enableBitLocker))
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	encryption := fmt.Sprintf("/devices/%d/encryption", deviceID)
	enable := fmt.Sprintf("/devices/%d/bitlocker", deviceID)

	// The agent's report: C: is not encrypted and every check passed (Secure Boot only warns).
	inventory := func(state string, ready bool) {
		t.Helper()
		doc := map[string]any{"supported": true, "escrow": true,
			"volumes": []map[string]any{{"mount_point": "C:", "label": "Windows", "volume_type": "os", "protection": "off", "status": "fully_decrypted",
				"percent": 0, "method": "None", "protectors": []string{}, "recovery_keys": []any{}}},
			"readiness": map[string]any{"mount_point": "C:", "state": state, "ready": ready, "checks": []map[string]any{
				{"id": "tpm", "label": "TPM", "status": "pass", "detail": "TPM 2.0 is ready."},
				{"id": "secure_boot", "label": "Secure Boot", "status": "warn", "detail": "Secure Boot is off.", "fix": "Turn it on."},
			}}}
		raw, _ := json.Marshal(doc)
		if err := m.ingestEncryption(ctx, deviceID, raw); err != nil {
			t.Fatal(err)
		}
	}

	// Offline, and without a report: nothing can be started.
	st, res := call("GET", encryption, nil)
	if st != 200 || res["can_enable"] != false || res["readiness"] != nil {
		t.Fatalf("before any report: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "has not reported") {
		t.Errorf("enable before any report: %d %v", st, res)
	}

	// Offline, with a last report in which a check failed: nothing waits for the device.
	inventory("blocked", false)
	if st, res := call("GET", encryption, nil); st != 200 || res["can_enable"] != false {
		t.Errorf("offline and blocked: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 {
		t.Errorf("offline and blocked, enable: %d %v", st, res)
	}

	// Offline, and every check passed in the last report: the request waits in the queue for the device.
	inventory("ready", true)
	st, res = call("GET", encryption, nil)
	if res["can_enable"] != true || !strings.Contains(fmt.Sprint(res["server_checks"]), "The device is offline. The request waits in the queue for up to 30 days") {
		t.Errorf("offline device: %v", res)
	}
	connect := func(caps map[string]bool, safe bool) *agentConn {
		c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, safeMode: safe, version: "0.1.19", caps: caps,
			send: make(chan []byte, 64), done: make(chan struct{})}
		m.hub.add(c)
		return c
	}
	// queue asks for BitLocker while the device is offline, and returns the job that waits.
	queue := func() int64 {
		t.Helper()
		if c := m.hub.get(deviceID); c != nil {
			m.hub.remove(c)
		}
		st, res := call("POST", enable, map[string]any{})
		if st != 201 || res["online"] != false || res["action"] != "enable" {
			t.Fatalf("enable for an offline device: %d %v", st, res)
		}
		return int64(res["job_id"].(float64))
	}
	jobState := func(id int64) (status, why string, days float64) {
		t.Helper()
		var e *string
		if err := a.DB.QueryRow(ctx, `select status, error, (extract(epoch from expires_at - created_at) / 86400)::float8 from jobs where id = $1`, id).
			Scan(&status, &e, &days); err != nil {
			t.Fatal(err)
		}
		return status, deref(e), days
	}
	// A configuration's request never waits: the configuration asks again once the device is back.
	if _, err := m.startBitLocker(ctx, &deviceBrief{ID: deviceID, ClientID: clientID, Name: "BL"}, bitlockerRequest{Auto: true}); err == nil ||
		!strings.Contains(err.Error(), "The device is offline.") {
		t.Errorf("a configuration's request for an offline device: %v", err)
	}
	waits := queue()
	if status, _, days := jobState(waits); status != "queued" || days < 29.9 || days > 30.1 {
		t.Errorf("the job of an offline device: %s, expires after %.2f days", status, days)
	}
	var queuedAudits int
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'bitlocker_enable' and entity_id = $1
		and summary like 'Queued turning on BitLocker for C: on % for when it is next online (XTS-AES 128, used space only)'`, fmt.Sprint(deviceID)).Scan(&queuedAudits); err != nil {
		t.Fatal(err)
	}
	if queuedAudits != 1 {
		t.Errorf("audit entries of the queued request: %d", queuedAudits)
	}
	// The job that waits shows with the drive, and nothing more is queued behind it.
	st, res = call("GET", encryption, nil)
	if job, _ := res["enable_job"].(map[string]any); st != 200 || job == nil || job["status"] != "queued" || job["kind"] != bitlockerJobKind ||
		res["can_enable"] != false || !strings.Contains(fmt.Sprint(res["server_checks"]), "already queued for when the device is online") {
		t.Errorf("offline device with a queued job: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "already queued") {
		t.Errorf("second request for an offline device: %d %v", st, res)
	}

	// What an offline device could not be asked is asked of the agent that connects, before the job is sent: one too old
	// to turn BitLocker on, one in safe mode, and one whose policy stopped storing recovery keys meanwhile.
	refused := func(job int64, c *agentConn, why string) {
		t.Helper()
		m.dispatch(ctx, deviceID)
		if status, got, _ := jobState(job); status != "failed" || !strings.Contains(got, why) {
			t.Errorf("job %d: %s %q; want it failed with %q", job, status, got, why)
		}
		select {
		case b := <-c.send:
			t.Errorf("a job that was refused reached the agent: %s", b)
		default:
		}
	}
	refused(waits, connect(map[string]bool{}, false), "Agent 0.1.19 cannot turn BitLocker on. Update the agent")
	waits = queue()
	refused(waits, connect(map[string]bool{bitlockerJobKind: true}, true), "safe mode")
	waits = queue()
	if _, err := a.DB.Exec(ctx, `update devices set policy_overrides = '{"agent":{"escrow_recovery_keys":false}}' where id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}
	refused(waits, connect(map[string]bool{bitlockerJobKind: true}, false), "does not store recovery keys here")
	if _, err := a.DB.Exec(ctx, `update devices set policy_overrides = '{}' where id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}
	// An agent that can: the job that waited is sent when it connects.
	waits = queue()
	able := connect(map[string]bool{bitlockerJobKind: true}, false)
	m.dispatch(ctx, deviceID)
	select {
	case b := <-able.send:
		var sent struct {
			JobID int64  `json:"job_id"`
			Kind  string `json:"kind"`
		}
		if err := json.Unmarshal(b, &sent); err != nil || sent.JobID != waits || sent.Kind != bitlockerJobKind {
			t.Errorf("the job that waited: %s", b)
		}
	default:
		t.Error("the job that waited was not sent when the device came online")
	}
	if status, _, _ := jobState(waits); status != "sent" {
		t.Errorf("the job that waited: %s", status)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "already being turned on") {
		t.Errorf("request while the job that waited runs: %d %v", st, res)
	}
	if _, err := a.DB.Exec(ctx, `update jobs set status = 'canceled', finished_at = now() where id = $1`, waits); err != nil {
		t.Fatal(err)
	}

	// An agent too old to turn BitLocker on, then one in safe mode: refused at once while they are connected.
	connect(map[string]bool{}, false)
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "cannot turn BitLocker on") {
		t.Errorf("old agent: %d %v", st, res)
	}
	connect(map[string]bool{bitlockerJobKind: true}, true)
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "safe mode") {
		t.Errorf("safe mode: %d %v", st, res)
	}
	c := connect(map[string]bool{bitlockerJobKind: true}, false)

	st, res = call("GET", encryption, nil)
	if st != 200 || res["can_enable"] != true {
		t.Fatalf("ready device: %d %v", st, res)
	}
	readiness := res["readiness"].(map[string]any)
	if readiness["mount_point"] != "C:" || len(readiness["checks"].([]any)) != 2 {
		t.Errorf("readiness as stored: %v", readiness)
	}

	// Validation.
	for _, bad := range []map[string]any{{"mount_point": "D:"}, {"mount_point": "C:\\"}, {"encryption_method": "Rot13"}} {
		if st, res := call("POST", enable, bad); st != 400 {
			t.Errorf("%v: expected 400, got %d %v", bad, st, res)
		}
	}

	// A blocked report cannot be started.
	inventory("blocked", false)
	if st, res := call("POST", enable, map[string]any{}); st != 409 {
		t.Errorf("blocked: %d %v", st, res)
	}
	inventory("ready", true)

	// The request queues the job, sends it, and is audited.
	st, res = call("POST", enable, map[string]any{"encryption_method": "XtsAes256", "used_space_only": false})
	if st != 201 || res["online"] != true || res["action"] != "enable" {
		t.Fatalf("enable: %d %v", st, res)
	}
	jobID := int64(res["job_id"].(float64))
	var frame struct {
		Type    string `json:"type"`
		JobID   int64  `json:"job_id"`
		Kind    string `json:"kind"`
		Payload struct {
			MountPoint       string `json:"mount_point"`
			EncryptionMethod string `json:"encryption_method"`
			UsedSpaceOnly    bool   `json:"used_space_only"`
			HardwareTest     bool   `json:"hardware_test"`
		} `json:"payload"`
	}
	select {
	case b := <-c.send:
		if err := json.Unmarshal(b, &frame); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("the job was not sent to the agent")
	}
	if frame.Type != "job" || frame.JobID != jobID || frame.Kind != bitlockerJobKind || frame.Payload.MountPoint != "C:" ||
		frame.Payload.EncryptionMethod != "XtsAes256" || frame.Payload.UsedSpaceOnly || frame.Payload.HardwareTest {
		t.Errorf("job frame: %+v", frame)
	}
	var audited int
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'bitlocker_enable' and entity_id = $1
		and summary like 'Started turning on BitLocker for C: on % (XTS-AES 256, full drive)'`, fmt.Sprint(deviceID)).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Errorf("audit entries: %d", audited)
	}

	// One job at a time.
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "already being turned on") {
		t.Errorf("second request: %d %v", st, res)
	}
	if _, err := m.createJob(ctx, jobSpec{DeviceID: deviceID, Kind: bitlockerJobKind, Name: "twice"}); err == nil {
		t.Error("the database must refuse a second active bitlocker_enable job")
	}

	// The escrow handshake.
	const keyID = "1B2C3D4E-0000-4A5B-8C9D-0123456789AB"
	const password = "111111-222222-333333-444444-555555-666666-777777-888888"
	type ack struct {
		Type        string `json:"type"`
		JobID       int64  `json:"job_id"`
		ProtectorID string `json:"protector_id"`
		Stored      bool   `json:"stored"`
		Error       string `json:"error"`
	}
	escrow := func(job int64, mount, id, pw string) ack {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"type": "bitlocker_escrow", "job_id": job, "mount_point": mount, "protector_id": id, "password": pw})
		m.handleFrame(ctx, c, raw)
		select {
		case b := <-c.send:
			var out ack
			if err := json.Unmarshal(b, &out); err != nil || out.Type != "bitlocker_escrow_ack" {
				t.Fatalf("unexpected frame %s", b)
			}
			if strings.Contains(string(b), "111111") {
				t.Error("the answer must not repeat the password")
			}
			return out
		default:
			t.Fatal("no answer")
			return ack{}
		}
	}
	// Before the job has started on the agent the job is "sent"; that counts.
	for _, bad := range []struct {
		job       int64
		mount, id string
		pw        string
		why       string
	}{
		{jobID + 1000, "C:", keyID, password, "no BitLocker job"},
		{jobID, "D:", keyID, password, "no BitLocker job"},
		{jobID, "C:", "not-an-id", password, "not well formed"},
		{jobID, "C:", keyID, "1234", "not well formed"},
	} {
		got := escrow(bad.job, bad.mount, bad.id, bad.pw)
		if got.Stored || !strings.Contains(got.Error, bad.why) {
			t.Errorf("%+v: %+v", bad, got)
		}
	}
	got := escrow(jobID, "c:", "{"+strings.ToLower(keyID)+"}", password)
	if !got.Stored || got.JobID != jobID || got.ProtectorID != keyID || got.Error != "" {
		t.Fatalf("escrow: %+v", got)
	}
	var sealed []byte
	var active bool
	var volumeType string
	if err := a.DB.QueryRow(ctx, `select password_enc, active, volume_type from recovery_keys where device_id = $1 and protector_id = $2`, deviceID, keyID).
		Scan(&sealed, &active, &volumeType); err != nil {
		t.Fatal(err)
	}
	if opened, err := a.Vault.Open(sealed); err != nil || opened != password || !active || volumeType != "os" {
		t.Errorf("stored key: %v %v %s", err, active, volumeType)
	}
	// Sending it again (the agent repeats it while it waits) stores nothing new and is confirmed again.
	if got := escrow(jobID, "C:", keyID, password); !got.Stored {
		t.Errorf("repeat: %+v", got)
	}
	var keys int
	_ = a.DB.QueryRow(ctx, `select count(*) from recovery_keys where device_id = $1`, deviceID).Scan(&keys)
	if keys != 1 {
		t.Errorf("keys stored: %d", keys)
	}

	// The job finishes; the encryption endpoint shows it, and a finished job stores no more keys.
	final, _ := json.Marshal(map[string]any{"type": "job_update", "job_id": jobID, "status": "success", "final": true,
		"result": map[string]any{"mount_point": "C:", "protector_id": keyID, "status": "encryption_in_progress"}})
	m.handleFrame(ctx, c, final)
	st, res = call("GET", encryption, nil)
	job, _ := res["enable_job"].(map[string]any)
	if st != 200 || job == nil || job["status"] != "success" || int64(job["id"].(float64)) != jobID {
		t.Errorf("enable job: %v", res["enable_job"])
	}
	if got := escrow(jobID, "C:", "AAAAAAAA-0000-4A5B-8C9D-0123456789AB", password); got.Stored {
		t.Errorf("a finished job must not store keys: %+v", got)
	}

	// Windows encrypted C: itself and waits for a protector (found on a real Windows 11 VM). Turning BitLocker on
	// then only protects the drive: it keeps its method, and the request's choices do not apply.
	doc, _ := json.Marshal(map[string]any{"supported": true, "escrow": true,
		"volumes": []map[string]any{{"mount_point": "C:", "label": "Windows", "volume_type": "os", "protection": "off", "status": "fully_encrypted",
			"percent": 100, "method": "XtsAes128", "protectors": []string{}, "recovery_keys": []any{}}},
		"readiness": map[string]any{"mount_point": "C:", "state": "ready", "ready": true, "checks": []map[string]any{
			{"id": "os_volume", "label": "Windows drive", "status": "pass", "detail": "Windows encrypted C: but has not protected it yet."},
		}}})
	if err := m.ingestEncryption(ctx, deviceID, doc); err != nil {
		t.Fatal(err)
	}
	st, res = call("POST", enable, map[string]any{"encryption_method": "XtsAes256", "used_space_only": true, "hardware_test": true})
	if st != 201 {
		t.Fatalf("enable an encrypted drive: %d %v", st, res)
	}
	select {
	case b := <-c.send:
		if err := json.Unmarshal(b, &frame); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("the second job was not sent to the agent")
	}
	if frame.Kind != bitlockerJobKind || frame.Payload.EncryptionMethod != "XtsAes128" || frame.Payload.UsedSpaceOnly || frame.Payload.HardwareTest {
		t.Errorf("job frame for an encrypted drive: %+v", frame)
	}
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'bitlocker_enable' and entity_id = $1 and summary like '%Windows had already encrypted it with XTS-AES 128%'`,
		fmt.Sprint(deviceID)).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Errorf("audit entries for the encrypted drive: %d", audited)
	}
}

// TestBitLockerResume covers a drive BitLocker is set up on whose protection is suspended. Agents report it as blocked;
// the console gets it as suspended, and the request that turns BitLocker on resumes it instead (bitlocker_resume), for
// an online device or queued for an offline one, as long as the drive's recovery key is stored here.
func TestBitLockerResume(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID, deviceID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version)
		values($1, 'blr-'||$2, 'x', 'BLR-'||$2, 'approved', false, '0.1.43') returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from recovery_keys where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'device' and entity_id = $1`, fmt.Sprint(deviceID))
		_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})

	user := &auth.User{ID: userID, Name: "BitLocker test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/devices/{id}/encryption", httpx.H(m.deviceEncryption))
	r.Post("/devices/{id}/bitlocker", httpx.H(m.enableBitLocker))
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	encryption := fmt.Sprintf("/devices/%d/encryption", deviceID)
	enable := fmt.Sprintf("/devices/%d/bitlocker", deviceID)

	// The agent's report: C: is encrypted and has its protectors, but its protection is off. With key, the report
	// carries the drive's recovery key, which this server stores.
	const keyID = "2C3D4E5F-0000-4A5B-8C9D-0123456789AB"
	const password = "111111-222222-333333-444444-555555-666666-777777-888888"
	inventory := func(key bool) {
		t.Helper()
		keys := []any{}
		if key {
			keys = append(keys, map[string]any{"id": keyID, "password": password})
		}
		doc := map[string]any{"supported": true, "escrow": true,
			"volumes": []map[string]any{{"mount_point": "C:", "label": "Windows", "volume_type": "os", "protection": "off", "status": "fully_encrypted",
				"percent": 100, "method": "XtsAes256", "protectors": []string{"tpm", "recovery_password"}, "recovery_keys": keys}},
			"readiness": map[string]any{"mount_point": "C:", "state": "blocked", "ready": false, "checks": []map[string]any{
				{"id": "os_volume", "label": "Windows drive", "status": "fail", "detail": "BitLocker protection is suspended on C:.", "fix": "Run Resume-BitLocker."},
				{"id": "tpm", "label": "TPM", "status": "pass", "detail": "TPM 2.0 is ready."},
			}}}
		raw, _ := json.Marshal(doc)
		if err := m.ingestEncryption(ctx, deviceID, raw); err != nil {
			t.Fatal(err)
		}
	}
	connect := func(caps map[string]bool) *agentConn {
		c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.43", caps: caps,
			send: make(chan []byte, 64), done: make(chan struct{})}
		m.hub.add(c)
		return c
	}

	// Without the drive's recovery key here, protection is not resumed: nobody could unlock the drive afterwards.
	inventory(false)
	st, res := call("GET", encryption, nil)
	readiness, _ := res["readiness"].(map[string]any)
	if st != 200 || readiness == nil || readiness["state"] != "suspended" || res["can_enable"] != false ||
		!strings.Contains(fmt.Sprint(res["server_checks"]), "No recovery key for the drive is stored here.") {
		t.Fatalf("suspended, no key stored: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "No recovery key") {
		t.Errorf("resume without a stored key: %d %v", st, res)
	}

	// With the key stored, the drive can be resumed, and nothing in its report fails any more.
	inventory(true)
	st, res = call("GET", encryption, nil)
	readiness, _ = res["readiness"].(map[string]any)
	if st != 200 || readiness == nil || readiness["state"] != "suspended" || readiness["ready"] != false || res["can_enable"] != true {
		t.Fatalf("suspended, key stored: %d %v", st, res)
	}
	if checks, _ := readiness["checks"].([]any); len(checks) != 1 || checks[0].(map[string]any)["id"] != "os_volume" || checks[0].(map[string]any)["status"] != "warn" {
		t.Errorf("the checks of a suspended drive: %v", readiness["checks"])
	}
	if got := fmt.Sprint(res["server_checks"]); !strings.Contains(got, "The request waits in the queue") || !strings.Contains(got, "A recovery key for the drive is stored here.") {
		t.Errorf("server checks of an offline suspended drive: %v", got)
	}
	// A configuration resumes by its own rules, never through this request.
	if _, err := m.startBitLocker(ctx, &deviceBrief{ID: deviceID, ClientID: clientID, Name: "BLR"}, bitlockerRequest{Auto: true}); err == nil ||
		!strings.Contains(err.Error(), "suspended") {
		t.Errorf("a configuration's request for a suspended drive: %v", err)
	}

	// Offline: the resume job waits for the device. The choices for a new encryption do not apply.
	st, res = call("POST", enable, map[string]any{"encryption_method": "XtsAes128", "used_space_only": false, "hardware_test": true})
	if st != 201 || res["online"] != false || res["action"] != "resume" {
		t.Fatalf("resume for an offline device: %d %v", st, res)
	}
	waits := int64(res["job_id"].(float64))
	var kind, status, payload string
	var days float64
	if err := a.DB.QueryRow(ctx, `select kind, status, payload::text, (extract(epoch from expires_at - created_at) / 86400)::float8 from jobs where id = $1`, waits).
		Scan(&kind, &status, &payload, &days); err != nil {
		t.Fatal(err)
	}
	if kind != bitlockerResumeJob || status != "queued" || strings.Contains(payload, "encryption_method") || !strings.Contains(payload, `"mount_point"`) ||
		days < 29.9 || days > 30.1 {
		t.Errorf("the resume job of an offline device: %s %s %s, expires after %.2f days", kind, status, payload, days)
	}
	var audited, logged int
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'bitlocker_resume' and entity_id = $1
		and summary like 'Queued turning suspended BitLocker protection back on for C: on % for when it is next online'`, fmt.Sprint(deviceID)).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'device.bitlocker_resume'`, deviceID).Scan(&logged); err != nil {
		t.Fatal(err)
	}
	if audited != 1 || logged != 1 {
		t.Errorf("the queued resume: %d audit entries, %d activities", audited, logged)
	}
	st, res = call("GET", encryption, nil)
	if job, _ := res["enable_job"].(map[string]any); st != 200 || job == nil || job["kind"] != bitlockerResumeJob || job["status"] != "queued" || res["can_enable"] != false {
		t.Errorf("suspended drive with a queued job: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "Resuming BitLocker protection is already queued") {
		t.Errorf("second resume request: %d %v", st, res)
	}

	// The agent that connects cannot resume BitLocker yet: the job that waited fails with the reason, and nothing more
	// is started for this agent.
	old := connect(map[string]bool{bitlockerJobKind: true})
	m.dispatch(ctx, deviceID)
	var why *string
	if err := a.DB.QueryRow(ctx, `select status, error from jobs where id = $1`, waits).Scan(&status, &why); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || !strings.Contains(deref(why), "Agent 0.1.43 cannot resume BitLocker. Update the agent to 0.1.44 or later.") {
		t.Errorf("the job that waited for an agent that cannot resume: %s %q", status, deref(why))
	}
	select {
	case b := <-old.send:
		t.Errorf("a job that was refused reached the agent: %s", b)
	default:
	}
	if st, res := call("GET", encryption, nil); st != 200 || res["can_enable"] != false || !strings.Contains(fmt.Sprint(res["server_checks"]), "cannot resume BitLocker") {
		t.Errorf("suspended drive, agent cannot resume: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "cannot resume BitLocker") {
		t.Errorf("resume with an agent that cannot: %d %v", st, res)
	}

	// An agent that can, online: the job is sent at once.
	c := connect(map[string]bool{bitlockerJobKind: true, bitlockerResumeJob: true})
	st, res = call("POST", enable, map[string]any{})
	if st != 201 || res["online"] != true || res["action"] != "resume" {
		t.Fatalf("resume: %d %v", st, res)
	}
	select {
	case b := <-c.send:
		var frame struct {
			Type    string         `json:"type"`
			JobID   int64          `json:"job_id"`
			Kind    string         `json:"kind"`
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(b, &frame); err != nil || frame.Type != "job" || frame.JobID != int64(res["job_id"].(float64)) ||
			frame.Kind != bitlockerResumeJob || len(frame.Payload) != 1 || frame.Payload["mount_point"] != "C:" {
			t.Errorf("resume job frame: %s", b)
		}
	default:
		t.Fatal("the resume job was not sent to the agent")
	}
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'bitlocker_resume' and entity_id = $1
		and summary like 'Started turning suspended BitLocker protection back on for C: on %' and summary not like '%next online%'`, fmt.Sprint(deviceID)).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Errorf("audit entries of the resume: %d", audited)
	}
	// One job at a time, whichever kind.
	if st, res := call("POST", enable, map[string]any{}); st != 409 || !strings.Contains(fmt.Sprint(res["error"]), "BitLocker protection is already being resumed") {
		t.Errorf("second request: %d %v", st, res)
	}

	// Once the drive reports protection on again, there is nothing left to start.
	if _, err := a.DB.Exec(ctx, `update jobs set status = 'success', finished_at = now() where device_id = $1 and status = 'sent'`, deviceID); err != nil {
		t.Fatal(err)
	}
	protected, _ := json.Marshal(map[string]any{"supported": true, "escrow": true,
		"volumes": []map[string]any{{"mount_point": "C:", "label": "Windows", "volume_type": "os", "protection": "on", "status": "fully_encrypted",
			"percent": 100, "method": "XtsAes256", "protectors": []string{"tpm", "recovery_password"}, "recovery_keys": []any{map[string]any{"id": keyID, "password": password}}}},
		"readiness": map[string]any{"mount_point": "C:", "state": "protected", "ready": false, "checks": []map[string]any{}}})
	if err := m.ingestEncryption(ctx, deviceID, protected); err != nil {
		t.Fatal(err)
	}
	st, res = call("GET", encryption, nil)
	if readiness, _ := res["readiness"].(map[string]any); st != 200 || readiness == nil || readiness["state"] != "protected" || res["can_enable"] != false {
		t.Errorf("protected again: %d %v", st, res)
	}
	if st, res := call("POST", enable, map[string]any{}); st != 409 {
		t.Errorf("request for a protected drive: %d %v", st, res)
	}
}

// TestBitLockerFleet covers the BitLocker page: the summary counts drives per readiness state, and the list shows one
// state at a time with this server's checks that did not pass, so only a drive can be started whose agent is able (or
// offline, when the request waits for it) and whose recovery key is stored or will be.
func TestBitLockerFleet(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID int64
	if err := a.DB.QueryRow(ctx, `insert into clients(name) values('BitLocker fleet '||$1) returning id`, stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = any($1)`, ids)
		_, _ = a.DB.Exec(ctx, `delete from recovery_keys where device_id = any($1)`, ids)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = any($1)`, ids)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = any($1)`, ids)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	// One device per case: its name, whether it is online, the volume's status, and the readiness state.
	device := func(name string, online bool, status, state string, failed bool) int64 {
		t.Helper()
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version)
			values($1, 'blf-'||$2, 'x', $2, 'approved', $3, '0.1.36') returning id`, clientID, name+"-"+stamp, online).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		tpm := map[string]any{"id": "tpm", "label": "TPM", "status": "pass", "detail": "TPM 2.0 is ready."}
		if failed {
			tpm = map[string]any{"id": "tpm", "label": "TPM", "status": "fail", "detail": "No TPM was found.", "fix": "Add a TPM."}
		}
		doc := map[string]any{"supported": true, "escrow": true,
			"volumes": []map[string]any{{"mount_point": "C:", "label": "Windows", "volume_type": "os", "protection": "off", "status": status,
				"percent": 40, "method": "XtsAes128", "protectors": []string{}, "recovery_keys": []any{}}},
			"readiness": map[string]any{"mount_point": "C:", "state": state, "ready": state == "ready", "checks": []map[string]any{tpm,
				{"id": "winre", "label": "Windows Recovery Environment", "status": "warn", "detail": "It is turned off."}}}}
		raw, _ := json.Marshal(doc)
		if err := m.ingestEncryption(ctx, id, raw); err != nil {
			t.Fatal(err)
		}
		if online {
			m.hub.add(&agentConn{deviceID: id, clientID: clientID, approved: true, version: "0.1.36", caps: map[string]bool{bitlockerJobKind: true},
				send: make(chan []byte, 64), done: make(chan struct{})})
		}
		return id
	}
	readyOnline := device("BLF-READY", true, "fully_decrypted", "ready", false)
	readyOffline := device("BLF-OFFLINE", false, "fully_decrypted", "ready", false)
	waiting := device("BLF-WAITING", true, "fully_encrypted", "ready", false)
	device("BLF-NOTPM", true, "fully_decrypted", "blocked", true)
	device("BLF-ENCRYPTING", true, "encryption_in_progress", "in_progress", false)
	// A drive whose protection is suspended, offline. Its agent calls it blocked; here it is with the ready ones.
	suspended := device("BLF-SUSPENDED", false, "fully_encrypted", "blocked", false)
	if _, err := a.DB.Exec(ctx, `update devices set encryption = jsonb_set(jsonb_set(encryption, '{volumes,0,protectors}', '["recovery_password","tpm"]'),
		'{readiness,checks}', '[{"id":"os_volume","label":"Windows drive","status":"fail","detail":"BitLocker protection is suspended on C:."}]')
		where id = $1`, suspended); err != nil {
		t.Fatal(err)
	}
	// A device without a readiness report (an older agent) is in no list.
	var old int64
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, encryption)
		values($1, 'blf-old-'||$2, 'x', 'BLF-OLD-'||$2, 'approved', true, '{"supported":true,"volumes":[]}') returning id`, clientID, stamp).Scan(&old); err != nil {
		t.Fatal(err)
	}
	ids = append(ids, old)

	user := &auth.User{ID: userID, Name: "BitLocker test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/bitlocker/summary", httpx.H(m.bitlockerSummary))
	r.Get("/bitlocker/devices", httpx.H(m.listBitLockerDevices))
	get := func(path string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	st, sum := get(fmt.Sprintf("/bitlocker/summary?client_id=%d", clientID))
	if st != 200 || sum["ready"] != float64(3) || sum["suspended"] != float64(1) || sum["blocked"] != float64(1) || sum["in_progress"] != float64(1) ||
		sum["protected"] != float64(0) {
		t.Fatalf("summary: %d %v", st, sum)
	}
	// The suspended drive is no blocked one, so its failed check is no reason either.
	if fmt.Sprint(sum["reasons"]) != "[map[devices:1 id:tpm label:TPM]]" {
		t.Errorf("reasons: %v", sum["reasons"])
	}

	rows := func(view string) map[int64]map[string]any {
		t.Helper()
		st, res := get(fmt.Sprintf("/bitlocker/devices?client_id=%d&view=%s", clientID, view))
		if st != 200 {
			t.Fatalf("%s: %d %v", view, st, res)
		}
		out := map[int64]map[string]any{}
		items, _ := res["items"].([]any)
		for _, it := range items {
			row := it.(map[string]any)
			out[int64(row["id"].(float64))] = row
		}
		if res["total"] != float64(len(out)) {
			t.Errorf("%s: total %v for %d rows", view, res["total"], len(out))
		}
		return out
	}
	ready := rows("ready")
	if len(ready) != 4 {
		t.Fatalf("ready view: %v", ready)
	}
	if ready[readyOnline]["can_enable"] != true || len(ready[readyOnline]["server_checks"].([]any)) != 0 || ready[readyOnline]["encrypted_by_windows"] != nil {
		t.Errorf("online ready device: %v", ready[readyOnline])
	}
	// An offline device can be started: the request waits for it, and the row says so.
	if checks, _ := ready[readyOffline]["server_checks"].([]any); ready[readyOffline]["can_enable"] != true || len(checks) != 1 ||
		checks[0].(map[string]any)["status"] != "info" || !strings.Contains(fmt.Sprint(checks), "The request waits in the queue") {
		t.Errorf("offline ready device: %v", ready[readyOffline])
	}
	// The suspended drive shows as such. Without its recovery key here it cannot be resumed; with it, it can.
	if state := ready[suspended]["readiness"].(map[string]any)["state"]; state != "suspended" || ready[suspended]["can_enable"] != false ||
		!strings.Contains(fmt.Sprint(ready[suspended]["server_checks"]), "No recovery key for the drive is stored here.") {
		t.Errorf("suspended drive without a stored key: %v", ready[suspended])
	}
	if _, err := a.DB.Exec(ctx, `insert into recovery_keys(device_id, client_id, device_name, mount_point, protector_id, password_enc)
		values($1, $2, 'BLF-SUSPENDED', 'C:', '3D4E5F60-0000-4A5B-8C9D-0123456789AB', 'x')`, suspended, clientID); err != nil {
		t.Fatal(err)
	}
	if row := rows("ready")[suspended]; row["can_enable"] != true || row["encrypted_by_windows"] != nil {
		t.Errorf("suspended drive with a stored key: %v", row)
	}
	if ready[waiting]["can_enable"] != true || ready[waiting]["encrypted_by_windows"] != "XtsAes128" {
		t.Errorf("drive Windows encrypted already: %v", ready[waiting])
	}
	if ready[readyOnline]["online"] != true || ready[readyOffline]["online"] != false {
		t.Errorf("online flags: %v / %v", ready[readyOnline]["online"], ready[readyOffline]["online"])
	}

	// A running job is a failed server check: the row cannot be started again, and shows the job.
	var jobID int64
	if err := a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, status) values($1, $2, 'Turn on BitLocker (C:)', '{"mount_point":"C:"}', 'running')
		returning id`, readyOnline, bitlockerJobKind).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	ready = rows("ready")
	job, _ := ready[readyOnline]["enable_job"].(map[string]any)
	if ready[readyOnline]["can_enable"] != false || job == nil || job["id"] != float64(jobID) || job["status"] != "running" || job["kind"] != bitlockerJobKind {
		t.Errorf("device with a running job: %v", ready[readyOnline])
	}

	blocked := rows("blocked")
	if len(blocked) != 1 || !strings.Contains(fmt.Sprint(blocked), "No TPM was found.") {
		t.Errorf("blocked view: %v", blocked)
	}
	for _, row := range blocked {
		if row["can_enable"] != false {
			t.Errorf("a blocked drive can be started: %v", row)
		}
	}
	busy := rows("in_progress")
	if len(busy) != 1 || !strings.Contains(fmt.Sprint(busy), "encryption_in_progress") {
		t.Errorf("in progress view: %v", busy)
	}
	if st, res := get(fmt.Sprintf("/bitlocker/devices?client_id=%d&q=BLF-OFF", clientID)); st != 200 || res["total"] != float64(1) {
		t.Errorf("search: %d %v", st, res)
	}
	if st, _ := get("/bitlocker/devices?view=protected"); st != 400 {
		t.Errorf("unknown view: %d", st)
	}

	// Filters: a server stopped by Secure Boot, and a laptop among the ready drives.
	srv := device("BLF-SRV", true, "fully_decrypted", "blocked", false)
	if _, err := a.DB.Exec(ctx, `update devices set role = 'server', encryption = jsonb_set(encryption, '{readiness,checks}',
		(encryption->'readiness'->'checks') || '[{"id":"secure_boot","label":"Secure Boot","status":"fail","detail":"Secure Boot is off."}]'::jsonb)
		where id = $1`, srv); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec(ctx, `update devices set chassis = 'laptop' where id = $1`, readyOffline); err != nil {
		t.Fatal(err)
	}
	listed := func(query string) []int64 {
		t.Helper()
		st, res := get(fmt.Sprintf("/bitlocker/devices?client_id=%d&%s", clientID, query))
		if st != 200 {
			t.Fatalf("%s: %d %v", query, st, res)
		}
		var out []int64
		for _, it := range res["items"].([]any) {
			out = append(out, int64(it.(map[string]any)["id"].(float64)))
		}
		slices.Sort(out)
		return out
	}
	notpm := int64(0)
	for id := range blocked {
		notpm = id
	}
	both := []int64{min(notpm, srv), max(notpm, srv)}
	for query, want := range map[string][]int64{
		"view=blocked":                          both,
		"view=blocked&role=workstation":         {notpm},
		"view=blocked&role=server":              {srv},
		"view=blocked&reason=secure_boot":       {srv},
		"view=blocked&reason=tpm":               {notpm},
		"view=blocked&reason=tpm,secure_boot":   both,
		"view=ready&online=false":               {min(readyOffline, suspended), max(readyOffline, suspended)},
		"view=ready&device_type=laptop":         {readyOffline},
		"view=blocked&role=workstation&online=": {notpm},
	} {
		if got := listed(query); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", query, got, want)
		}
	}
	// The summary with servers hidden still counts them, and lists the reasons of the drives it shows.
	st, sum = get(fmt.Sprintf("/bitlocker/summary?client_id=%d&role=workstation", clientID))
	servers, _ := sum["servers"].(map[string]any)
	if st != 200 || sum["blocked"] != float64(1) || servers["blocked"] != float64(1) || servers["ready"] != float64(0) ||
		fmt.Sprint(sum["reasons"]) != "[map[devices:1 id:tpm label:TPM]]" {
		t.Errorf("summary without servers: %d %v", st, sum)
	}
	st, sum = get(fmt.Sprintf("/bitlocker/summary?client_id=%d", clientID))
	if st != 200 || sum["blocked"] != float64(2) || len(sum["reasons"].([]any)) != 2 {
		t.Errorf("summary with servers: %d %v", st, sum)
	}
	for _, bad := range []string{"role=admin", "device_type=phone", "online=maybe", "reason=TPM!"} {
		if st, _ := get("/bitlocker/devices?view=blocked&" + bad); st != 400 {
			t.Errorf("%s: got %d, want 400", bad, st)
		}
	}
}
