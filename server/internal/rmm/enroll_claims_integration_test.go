//go:build integration

// Enrollments that wait for a technician, and every way a known device enrolls (docs/agent-protocol.md section 1.1).
package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
)

// request is a technician's request with route parameters.
func (f *enrollFixture) request(method, body string, params map[string]int64) *http.Request {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	rc := chi.NewRouteContext()
	for k, v := range params {
		rc.URLParams.Add(k, strconv.FormatInt(v, 10))
	}
	u := &auth.User{ID: f.userID, Name: "Claims Tech", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	return r.WithContext(context.WithValue(auth.WithUser(r.Context(), u), chi.RouteCtxKey, rc))
}

func (f *enrollFixture) decide(decision string, device, claim int64) error {
	return f.m.decideClaim(decision)(httptest.NewRecorder(), f.request("POST", "", map[string]int64{"id": device, "cid": claim}))
}

func (f *enrollFixture) claims(device int64) []deviceClaim {
	f.t.Helper()
	w := httptest.NewRecorder()
	mustDo(f.t, f.m.getDevice(w, f.request("GET", "", map[string]int64{"id": device})))
	var out struct {
		Claims  []deviceClaim `json:"claims"`
		Waiting int           `json:"claims_waiting"`
	}
	mustDo(f.t, json.Unmarshal(w.Body.Bytes(), &out))
	if out.Waiting != len(out.Claims) {
		f.t.Errorf("claims_waiting is %d for %d claims", out.Waiting, len(out.Claims))
	}
	return out.Claims
}

// oneClaim returns the device's only waiting claim.
func (f *enrollFixture) oneClaim(device int64) deviceClaim {
	f.t.Helper()
	c := f.claims(device)
	if len(c) != 1 {
		f.t.Fatalf("%d claims wait, want 1", len(c))
	}
	return c[0]
}

// inUse enrolls a device and connects it once, so its key counts as used.
func (f *enrollFixture) inUse(machine, host string, extra map[string]any) enrollAnswer {
	f.t.Helper()
	dev := f.must(machine, host, extra)
	a, status := f.connect(dev.Key)
	if a == nil || a.welcome == nil {
		f.t.Fatalf("the first connection: HTTP %d", status)
	}
	_ = a.ws.CloseNow()
	f.wait("the device to go offline", func() bool { return !f.m.hub.online(dev.DeviceID) })
	return dev
}

// silent makes a device's last contact an hour old. Until two minutes after it, a computer with another host name is
// taken for another computer and gets a record of its own.
func (f *enrollFixture) silent(device int64) {
	f.t.Helper()
	mustExec(f.t, f.ctx, f.m.a.DB, `update devices set last_seen_at = now() - interval '1 hour' where id = $1`, device)
}

func (f *enrollFixture) openAlert(device int64) (severity, message string) {
	f.t.Helper()
	_ = f.m.a.DB.QueryRow(f.ctx, `select severity, message from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved'`,
		device, claimAlertKey).Scan(&severity, &message)
	return
}

func (f *enrollFixture) status(key string) int {
	f.t.Helper()
	a, status := f.connect(key)
	if a != nil {
		_ = a.ws.CloseNow()
	}
	return status
}

func TestEnrollClaimAccept(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.must("accept", "ACCEPT-PC", map[string]any{"serial": "SN-1"})
	old := f.online(dev.Key)
	mustExec(t, f.ctx, f.m.a.DB, `update devices set remote = '{"id":"555000111","installed":true,"service":"running"}', remote_reported_at = now() where id = $1`, dev.DeviceID)
	var sid string
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id, ttl_seconds)
		values($1, $2, $3, 'Claims Tech', 'unattended', 'connected', '555000111', 120) returning id::text`, dev.DeviceID, f.clientID, f.userID).Scan(&sid))

	claimed := f.must("accept", "accept-pc", map[string]any{"serial": "SN-1", "os_version": "26H1"})
	if !claimed.Claim {
		t.Fatalf("an enrollment without proof: %+v", claimed)
	}
	waiting, _ := f.connect(claimed.Key)
	if waiting.welcome["claim"] != true || waiting.welcome["deploy_id"] != f.deploy {
		t.Errorf("the welcome of an enrollment that waits: %+v", waiting.welcome)
	}
	if _, ok := waiting.welcome["isolation_desired"]; ok {
		t.Error("the welcome says something about lockdown")
	}
	// Its key opens the connection and nothing else.
	for _, path := range []string{"/whoami", "/library/1"} {
		r, _ := http.NewRequest("GET", f.srv.URL+path, nil)
		r.Header.Set("Authorization", "Bearer "+claimed.Key)
		res, err := http.DefaultClient.Do(r)
		mustDo(t, err)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s with the key of an enrollment that waits: %d", path, res.StatusCode)
		}
	}
	c := f.oneClaim(dev.DeviceID)
	match := map[string]string{}
	for _, fact := range c.Facts {
		match[fact.Field] = fact.Match
	}
	if match["hostname"] != "same" || match["serial"] != "same" || match["os"] != "different" || c.CanSeparate || c.HeldKeyUntil != nil || !c.Connected {
		t.Errorf("the claim on the device page: %+v", c)
	}
	if severity, msg := f.openAlert(dev.DeviceID); severity != "major" || !strings.Contains(msg, "Different: Windows version") || !strings.Contains(msg, "127.0.0.1") {
		t.Errorf("the alert: %s %q", severity, msg)
	}

	mustDo(t, f.decide("accept", dev.DeviceID, c.ID))
	waiting.closed(t)
	old.closed(t)
	if f.m.hub.online(dev.DeviceID) {
		t.Error("the connection with the old key is still the device's")
	}
	var status string
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select status from remote_sessions where id = $1::text::uuid`, sid).Scan(&status))
	if status != "ended" {
		t.Errorf("a remote session to the agent that was replaced is %s", status)
	}
	if s := f.status(dev.Key); s != http.StatusUnauthorized {
		t.Errorf("the replaced key: HTTP %d, want 401", s)
	}
	now := f.online(claimed.Key) // the same key, now the device's
	if got := strings.Join(now.types(), " "); !strings.Contains(got, "policy") {
		t.Errorf("the accepted agent did not get the policy: %q", got)
	}
	if n := len(f.claims(dev.DeviceID)); n != 0 {
		t.Errorf("%d claims left", n)
	}
	if severity, _ := f.openAlert(dev.DeviceID); severity != "" {
		t.Error("the alert stayed open")
	}
	if err := f.decide("accept", dev.DeviceID, c.ID); statusOf(err) != http.StatusConflict {
		t.Errorf("accepting twice: %v", err)
	}
	// The replaced key proves nothing any more, but the page says that the computer had it.
	back := f.must("accept", "ACCEPT-PC", map[string]any{"previous_key": dev.Key, "reenroll": true})
	if back := f.oneClaim(dev.DeviceID); back.HeldKeyUntil == nil {
		t.Errorf("a claim with the replaced key: %+v", back)
	}
	if !back.Claim || f.status(claimed.Key) != http.StatusSwitchingProtocols {
		t.Error("the replaced key took the device back")
	}
}

func TestEnrollClaimReject(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.inUse("reject", "REJECT-PC", nil)
	before := f.record(dev.DeviceID)
	claimed := f.must("reject", "REJECT-PC", nil)
	waiting, _ := f.connect(claimed.Key)
	if severity, _ := f.openAlert(dev.DeviceID); severity != "moderate" {
		t.Errorf("the alert while the device is offline: %q", severity)
	}
	c := f.oneClaim(dev.DeviceID)
	// Another device's page cannot decide it.
	other := f.inUse("reject-2", "OTHER-PC", nil)
	if err := f.decide("accept", other.DeviceID, c.ID); statusOf(err) != http.StatusConflict {
		t.Errorf("deciding through another device: %v", err)
	}
	mustDo(t, f.decide("reject", dev.DeviceID, c.ID))
	waiting.closed(t)
	if s := f.status(claimed.Key); s != http.StatusForbidden {
		t.Errorf("a rejected key: HTTP %d, want 403", s)
	}
	if after := f.record(dev.DeviceID); after != before {
		t.Errorf("rejecting changed the device:\n%s\n%s", before, after)
	}
	if severity, _ := f.openAlert(dev.DeviceID); severity != "" {
		t.Error("the alert stayed open")
	}
	if err := f.decide("accept", dev.DeviceID, c.ID); statusOf(err) != http.StatusConflict {
		t.Errorf("accepting after rejecting: %v", err)
	}
	f.online(dev.Key)
}

// Computers copied from one image: the ones that are evidently different get their own record without a technician, and
// one that is not can be added as a separate device.
func TestEnrollClaimSeparate(t *testing.T) {
	f := newEnrollFixture(t)
	first := f.inUse("image", "IMG-A", nil)
	f.silent(first.DeviceID)
	again := func(host string, extra map[string]any) enrollAnswer {
		t.Helper()
		out := map[string]any{"reenroll": true}
		for k, v := range extra {
			out[k] = v
		}
		return f.must("image", host, out)
	}
	copied := f.must("image", "IMG-B", nil)
	if !copied.Claim {
		t.Fatalf("a copy took the record of a computer that is off: %+v", copied)
	}
	c := f.oneClaim(first.DeviceID)
	if !c.CanSeparate {
		t.Fatalf("a computer with another name: %+v", c)
	}
	mustDo(t, f.decide("separate", first.DeviceID, c.ID))
	if s := f.status(copied.Key); s != http.StatusUnauthorized {
		t.Fatalf("the key after the decision: HTTP %d, want 401, which makes the agent enroll again", s)
	}
	own := again("IMG-B", nil)
	if own.Claim || own.DeviceID == first.DeviceID || own.Approval != "approved" {
		t.Fatalf("the separate device: %+v", own)
	}
	_ = f.online(own.Key).ws.CloseNow()
	_ = f.online(first.Key).ws.CloseNow()
	// Both find their own records with their keys, and keep them.
	if a := again("IMG-A", map[string]any{"previous_key": first.Key}); a.Claim || a.DeviceID != first.DeviceID {
		t.Errorf("the first computer: %+v", a)
	}
	if b := again("IMG-B", map[string]any{"previous_key": own.Key}); b.Claim || b.DeviceID != own.DeviceID {
		t.Errorf("the second computer: %+v", b)
	}
	// Another serial number is another computer, as before, whatever it proves.
	if d := f.must("image", "IMG-C", map[string]any{"serial": "C-1"}); d.Claim && d.DeviceID == own.DeviceID {
		t.Errorf("a third computer: %+v", d)
	}
	// The same name as the device cannot be told apart later.
	same := f.inUse("image-same", "IMG-S", nil)
	f.must("image-same", "IMG-S", nil)
	if err := f.decide("separate", same.DeviceID, f.oneClaim(same.DeviceID).ID); statusOf(err) != http.StatusConflict {
		t.Errorf("a separate device with the same name: %v", err)
	}
}

// The ways a known device enrolls that go through without a technician.
func TestEnrollClaimNotNeeded(t *testing.T) {
	f := newEnrollFixture(t)
	approved := func(what string, a enrollAnswer, device int64) {
		t.Helper()
		if a.Claim || a.Approval != "approved" || a.DeviceID != device {
			t.Errorf("%s: %+v, want device %d approved", what, a, device)
		}
	}
	// The first installation runs again before the agent ever connected; twice.
	first := f.must("ways", "WAYS-PC", nil)
	approved("the first installation again", f.must("ways", "WAYS-PC", nil), first.DeviceID)
	k1 := f.must("ways", "WAYS-PC", nil)
	approved("and once more", k1, first.DeviceID)
	a := f.online(k1.Key)

	// A reinstall that proves the key, while the old agent is still connected.
	k2 := f.must("ways", "WAYS-PC", map[string]any{"previous_key": k1.Key})
	approved("a reinstall with proof", k2, first.DeviceID)
	a.closed(t)
	// Its answer was lost, twice: the agent proves the key it still has.
	k3 := f.must("ways", "WAYS-PC", map[string]any{"previous_key": k1.Key})
	approved("after a lost answer", k3, first.DeviceID)
	k4 := f.must("ways", "WAYS-PC", map[string]any{"previous_key": k1.Key})
	approved("after two lost answers", k4, first.DeviceID)
	_ = f.online(k4.Key).ws.CloseNow()
	f.wait("the device to go offline", func() bool { return !f.m.hub.online(first.DeviceID) })
	if late := f.must("ways", "WAYS-PC", map[string]any{"previous_key": k1.Key}); !late.Claim {
		t.Errorf("the key before, once the current one was used: %+v", late)
	}

	// A restored server knows an earlier key than the agent has: the agent offers the ones it had before.
	mustExec(t, f.ctx, f.m.a.DB, `update devices set agent_key_hash = $2, previous_key_hash = null, key_changed_at = null where id = $1`,
		first.DeviceID, auth.HashToken(k1.Key))
	if s := f.status(k4.Key); s != http.StatusUnauthorized {
		t.Fatalf("a key from after the backup: HTTP %d", s)
	}
	approved("after a restore", f.must("ways", "WAYS-PC", map[string]any{"previous_key": k4.Key, "earlier_keys": []string{"kjd_1_x", k1.Key}, "reenroll": true}), first.DeviceID)

	// Moved to another client: the agent keeps its key, and an enrollment that waits goes with the device.
	moved := f.inUse("moved", "MOVED-PC", nil)
	f.must("moved", "MOVED-PC", nil)
	otherClient, otherDeploy := f.client("Known devices, other " + f.stamp)
	mustDo(t, f.m.updateDevice(httptest.NewRecorder(), f.request("PATCH", fmt.Sprintf(`{"client_id": %d}`, otherClient), map[string]int64{"id": moved.DeviceID})))
	if w := f.online(moved.Key).welcome; w["deploy_id"] != otherDeploy {
		t.Errorf("the welcome after the move: %+v", w)
	}
	if n := len(f.claims(moved.DeviceID)); n != 1 {
		t.Errorf("%d claims moved with the device, want 1", n)
	}
	// Installed again for the first client: a record there, and the moved one stays.
	if a := f.must("moved", "MOVED-PC", nil); a.Claim || a.DeviceID == moved.DeviceID {
		t.Errorf("installed for another client: %+v", a)
	}

	// Removed: its agent stays out, an installation is a new device. A claim's agent goes with the device.
	removed := f.inUse("removed", "REMOVED-PC", nil)
	claimed := f.must("removed", "REMOVED-PC", nil)
	waiting, _ := f.connect(claimed.Key)
	mustDo(t, f.m.deleteDevice(httptest.NewRecorder(), f.request("DELETE", "", map[string]int64{"id": removed.DeviceID})))
	waiting.closed(t)
	if a := f.enroll("removed", "REMOVED-PC", map[string]any{"reenroll": true, "previous_key": removed.Key}); a.Code != "device_removed" {
		t.Errorf("a removed device's agent: %+v", a)
	}
	if a := f.must("removed", "REMOVED-PC", nil); a.Claim || a.Approval != "approved" {
		t.Errorf("a removed device installed again: %+v", a)
	}
}

// A record that waits for approval or was rejected is as closed as an approved one: what a technician decides goes to
// the computer that asked.
func TestEnrollClaimUnapprovedRecord(t *testing.T) {
	f := newEnrollFixture(t)
	mustExec(t, f.ctx, f.m.a.DB, `update clients set device_approval = 'manual' where id = $1`, f.clientID)
	dev := f.inUse("pending", "PENDING-PC", nil)
	if dev.Approval != "pending" || dev.Claim {
		t.Fatalf("a new device of a client with manual approval: %+v", dev)
	}
	other := f.must("pending", "PENDING-PC", nil)
	if !other.Claim {
		t.Fatalf("the record of a device that waits for approval was taken: %+v", other)
	}
	mustDo(t, f.m.deviceVerb("approve")(httptest.NewRecorder(), f.request("POST", "", map[string]int64{"id": dev.DeviceID})))
	f.online(dev.Key)
	if a, _ := f.connect(other.Key); a == nil || a.welcome["approval"] != "pending" {
		t.Errorf("approving the device let the other computer in: %+v", a)
	}
	// Approved since, so the first-installation rule does not give the approval away either.
	fresh := f.must("pending-2", "FRESH-PC", nil)
	mustDo(t, f.m.deviceVerb("approve")(httptest.NewRecorder(), f.request("POST", "", map[string]int64{"id": fresh.DeviceID})))
	if a := f.must("pending-2", "FRESH-PC", nil); !a.Claim {
		t.Errorf("a device approved before it connected was taken: %+v", a)
	}
	// Accepting a computer does not approve the device.
	rejected := f.inUse("pending-3", "REJECTED-PC", nil)
	mustDo(t, f.m.deviceVerb("reject")(httptest.NewRecorder(), f.request("POST", "", map[string]int64{"id": rejected.DeviceID})))
	f.must("pending-3", "REJECTED-PC", nil)
	mustDo(t, f.decide("accept", rejected.DeviceID, f.oneClaim(rejected.DeviceID).ID))
	var approval string
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select approval from devices where id = $1`, rejected.DeviceID).Scan(&approval))
	if approval != "rejected" {
		t.Errorf("accepting a computer made the device %s", approval)
	}
}

// Many enrollments that wait, old ones, and a device in maintenance.
func TestEnrollClaimLimits(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.inUse("flood", "FLOOD-PC", nil)
	before := f.record(dev.DeviceID)
	mustExec(t, f.ctx, f.m.a.DB, `update devices set maintenance_until = now() + interval '1 hour' where id = $1`, dev.DeviceID)

	// The same computer again replaces the one it left behind; an agent that proves its claim's key goes on with it.
	f.must("flood", "FLOOD-PC", nil)
	mustExec(t, f.ctx, f.m.a.DB, `update enrollment_claims set last_seen_at = now() - interval '10 minutes' where device_id = $1`, dev.DeviceID)
	c1 := f.must("flood", "FLOOD-PC", nil)
	id := f.oneClaim(dev.DeviceID).ID
	c2 := f.must("flood", "FLOOD-PC", map[string]any{"previous_key": c1.Key})
	if f.oneClaim(dev.DeviceID).ID != id || f.status(c1.Key) != http.StatusUnauthorized {
		t.Error("an agent that proved its claim's key did not go on with the claim")
	}
	// In maintenance there is no alert; when it ends the sweep raises it.
	if severity, _ := f.openAlert(dev.DeviceID); severity != "" {
		t.Error("an alert for a device in maintenance")
	}
	mustExec(t, f.ctx, f.m.a.DB, `update devices set maintenance_until = null where id = $1`, dev.DeviceID)
	f.m.sweepClaims(f.ctx)
	if severity, _ := f.openAlert(dev.DeviceID); severity == "" {
		t.Error("no alert after maintenance")
	}

	// A connected claim is never pushed out by others; of the rest the longest silent one goes.
	kept, _ := f.connect(c2.Key)
	f.silent(dev.DeviceID)
	total, limited := 4, 0
	for i := range 30 {
		switch a := f.enroll("flood", fmt.Sprintf("FLOOD-%d", i), nil); a.Status {
		case http.StatusOK:
			total++
			if !a.Claim {
				t.Fatalf("enrollment %d took the device: %+v", i, a)
			}
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("enrollment %d: %+v", i, a)
		}
	}
	if limited == 0 || total > claimsPerDeviceHour+1 {
		t.Errorf("%d enrollments let in, %d refused", total, limited)
	}
	list := f.claims(dev.DeviceID)
	if len(list) != maxWaitingClaims {
		t.Errorf("%d claims wait, want %d", len(list), maxWaitingClaims)
	}
	if last := list[len(list)-1]; last.ID != id || !last.Connected {
		t.Errorf("the connected claim was pushed out: %+v", list)
	}
	if after := f.record(dev.DeviceID); after != before {
		t.Errorf("the device changed:\n%s\n%s", before, after)
	}
	var alerts int
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select count(*) from alerts where device_id = $1 and condition_key = $2`, dev.DeviceID, claimAlertKey).Scan(&alerts))
	if alerts != 1 {
		t.Errorf("%d alerts, want 1", alerts)
	}
	// The device itself is not held up: its key works, and so does its proof.
	_ = f.online(dev.Key).ws.CloseNow()
	if a := f.must("flood", "FLOOD-PC", map[string]any{"previous_key": dev.Key}); a.Claim || a.Approval != "approved" {
		t.Errorf("the device's own reinstall during a flood: %+v", a)
	}

	// Nobody heard of them for a week: gone, with the alert. One that is connected stays.
	mustExec(t, f.ctx, f.m.a.DB, `update enrollment_claims set last_seen_at = now() - interval '8 days' where device_id = $1`, dev.DeviceID)
	f.m.sweepClaims(f.ctx)
	if got := f.oneClaim(dev.DeviceID); got.ID != id {
		t.Errorf("left after the sweep: %+v", got)
	}
	_ = kept.ws.CloseNow()
	f.wait("the waiting agent to go", func() bool { return len(f.m.claims.ids()) == 0 })
	mustExec(t, f.ctx, f.m.a.DB, `update enrollment_claims set last_seen_at = now() - interval '8 days' where device_id = $1`, dev.DeviceID)
	f.m.sweepClaims(f.ctx)
	if n := len(f.claims(dev.DeviceID)); n != 0 {
		t.Errorf("%d claims left after a week", n)
	}
	if severity, _ := f.openAlert(dev.DeviceID); severity != "" {
		t.Error("the alert stayed open")
	}
	// Its agent comes back, is told to enroll again, and waits again.
	if s := f.status(c2.Key); s != http.StatusUnauthorized {
		t.Errorf("the key of a claim that ran out: HTTP %d", s)
	}
}

// A connection that signed in with a key and says hello only after the key was replaced, or its claim was decided, is
// not let in.
func TestEnrollClaimLateHello(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.inUse("late", "LATE-PC", nil)
	f.silent(dev.DeviceID)
	first := f.must("late", "LATE-PC", nil)
	second := f.must("late", "LATE-PC-2", nil)
	slowDevice, _ := f.dial(dev.Key)
	slowClaim, _ := f.dial(second.Key)
	var firstID, secondID int64
	for _, c := range f.claims(dev.DeviceID) {
		if c.Hostname == "LATE-PC" {
			firstID = c.ID
		} else {
			secondID = c.ID
		}
	}
	mustDo(t, f.decide("reject", dev.DeviceID, secondID))
	mustDo(t, f.decide("accept", dev.DeviceID, firstID))
	if a := f.hello(slowDevice); a.welcome != nil {
		t.Errorf("a connection with the replaced key was welcomed: %+v", a.welcome)
	}
	if a := f.hello(slowClaim); a.welcome != nil {
		t.Errorf("a connection of a rejected claim was welcomed: %+v", a.welcome)
	}
	if f.m.hub.online(dev.DeviceID) {
		t.Error("the replaced key is the device's connection")
	}
	f.online(first.Key)
}

// Devices from before the upgrade: one that ever connected counts as using its key, whenever it was created.
func TestEnrollClaimUpgradedRecord(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.must("upgraded", "UPGRADED-PC", nil)
	mustExec(t, f.ctx, f.m.a.DB, `update devices set key_used_at = null, last_seen_at = null, created_at = now() - interval '2 days' where id = $1`, dev.DeviceID)
	if a := f.must("upgraded", "UPGRADED-PC", nil); !a.Claim {
		t.Errorf("an old record that never connected was taken: %+v", a)
	}
	// The key it was given works, however late it comes.
	f.online(dev.Key)
	var used *time.Time
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select key_used_at from devices where id = $1`, dev.DeviceID).Scan(&used))
	if used == nil {
		t.Error("the first connection was not recorded")
	}
}
