//go:build integration

// What enrollment does with a device's lockdown and its antivirus report (docs/agent-protocol.md section 1.1).
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// lockDown orders or ends a device's lockdown, as a technician does.
func (f *enrollFixture) lockDown(device int64, on bool) {
	f.t.Helper()
	r := f.request("POST", "", nil)
	mustDo(f.t, f.m.setIsolation(r.Context(), r, device, on, "Suspicious sign-ins"))
}

// lockdown is what the server knows about a device's lockdown.
func (f *enrollFixture) lockdown(device int64) (desired, actual bool, reason string) {
	f.t.Helper()
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select isolation_desired, isolation_actual, coalesce(isolation_reason, '') from devices where id = $1`, device).
		Scan(&desired, &actual, &reason))
	return
}

// alerts lists the device's open alerts with this key, as "severity message".
func (f *enrollFixture) alerts(device int64, key string) string {
	f.t.Helper()
	var s string
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select coalesce(string_agg(severity || ' ' || message, '; '), '') from alerts
		where device_id = $1 and condition_key = $2 and status <> 'resolved'`, device, key).Scan(&s))
	return s
}

// activity is the last thing of this kind recorded about a device, as "severity message".
func (f *enrollFixture) activity(device int64, kind string) string {
	f.t.Helper()
	var s string
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select coalesce((select severity || ' ' || message from activities where device_id = $1 and kind = $2 order by id desc limit 1), '')`,
		device, kind).Scan(&s))
	return s
}

// joins connects with a key as a computer that is in lockdown or not.
func (f *enrollFixture) joins(key string, isolated bool) *fakeAgent {
	f.t.Helper()
	f.isolated = isolated
	defer func() { f.isolated = false }()
	a, status := f.connect(key)
	if a == nil || a.welcome == nil {
		f.t.Fatalf("connecting: HTTP %d", status)
	}
	return a
}

func (f *enrollFixture) leaves(a *fakeAgent, device int64) {
	f.t.Helper()
	_ = a.ws.CloseNow()
	f.wait("the device to go offline", func() bool { return !f.m.hub.online(device) })
}

func says(text string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(text, p) {
			return false
		}
	}
	return true
}

// A device in lockdown is installed again without its key: technicians learn that the computer that waits is out of the
// lockdown, and once accepted it is locked down again.
func TestLockdownOfAnAcceptedComputer(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.inUse("locked", "LOCKED-PC", nil)
	f.silent(dev.DeviceID)
	f.lockDown(dev.DeviceID, true)
	claimed := f.must("locked", "LOCKED-PC", nil)
	if a := f.alerts(dev.DeviceID, claimAlertKey); !says(a, "major ", "The device is in lockdown. That does not reach a computer that waits") {
		t.Errorf("the alert before the computer connects: %q", a)
	}
	if c := f.oneClaim(dev.DeviceID); c.Isolated != nil {
		t.Errorf("the lockdown of a computer that never connected: %v", *c.Isolated)
	}
	waiting := f.joins(claimed.Key, false)
	if _, ok := waiting.welcome["isolation_desired"]; ok {
		t.Error("the welcome says something about lockdown")
	}
	if c := f.oneClaim(dev.DeviceID); c.Isolated == nil || *c.Isolated {
		t.Errorf("a computer out of lockdown that waits: %+v", c)
	}
	// Installed over the old agent, the computer still has its lockdown.
	waiting = f.joins(claimed.Key, true)
	if c := f.oneClaim(dev.DeviceID); c.Isolated == nil || !*c.Isolated {
		t.Errorf("a computer in lockdown that waits: %+v", c)
	}
	if a := f.alerts(dev.DeviceID, claimAlertKey); !says(a, "The device is in lockdown, and the computer that waits says that it is too.", "It says that it is in lockdown.") {
		t.Errorf("the alert once the computer in lockdown is connected: %q", a)
	}
	mustDo(t, f.decide("accept", dev.DeviceID, f.oneClaim(dev.DeviceID).ID))
	waiting.closed(t)
	if a := f.activity(dev.DeviceID, "device.claim_accept"); !says(a, "info ", "The device's lockdown applies to it") {
		t.Errorf("the record of the decision: %q", a)
	}
	now := f.joins(claimed.Key, false)
	if now.welcome["approval"] != "approved" || now.welcome["isolation_desired"] != true || now.welcome["isolation_reason"] != "Suspicious sign-ins" {
		t.Errorf("the welcome of the accepted computer: %+v", now.welcome)
	}
}

// Turned away or made a device of its own, the computer is not under the device's lockdown, and the record says so. One
// that was in lockdown brings it along to its own record.
func TestLockdownOfARefusedComputer(t *testing.T) {
	for _, decision := range []string{"reject", "separate"} {
		t.Run(decision, func(t *testing.T) {
			f := newEnrollFixture(t)
			dev := f.inUse("refused", "REFUSED-A", nil)
			f.silent(dev.DeviceID)
			f.lockDown(dev.DeviceID, true)
			claimed := f.must("refused", "REFUSED-B", nil)
			waiting := f.joins(claimed.Key, true)
			mustDo(t, f.decide(decision, dev.DeviceID, f.oneClaim(dev.DeviceID).ID))
			waiting.closed(t)
			if a := f.activity(dev.DeviceID, "device.claim_"+decision); !says(a, "warning ", "The device's lockdown does not apply to that computer") {
				t.Errorf("the record of the decision: %q", a)
			}
			if desired, _, reason := f.lockdown(dev.DeviceID); !desired || reason != "Suspicious sign-ins" {
				t.Errorf("the device's own lockdown: %v %q", desired, reason)
			}
			if decision == "reject" {
				if s := f.status(claimed.Key); s != http.StatusForbidden {
					t.Errorf("the rejected computer: HTTP %d", s)
				}
				return
			}
			own := f.must("refused", "REFUSED-B", map[string]any{"reenroll": true})
			if own.Claim || own.DeviceID == dev.DeviceID {
				t.Fatalf("the separate device: %+v", own)
			}
			if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
				t.Errorf("a technician decided it, and an alert asks again: %q", a)
			}
			a := f.joins(own.Key, true)
			if a.welcome["isolation_desired"] != true {
				t.Errorf("the separate device was in lockdown, its welcome: %+v", a.welcome)
			}
			if desired, actual, reason := f.lockdown(own.DeviceID); !desired || !actual || reason != keptLockdown {
				t.Errorf("the separate device's lockdown: %v %v %q", desired, actual, reason)
			}
			f.wait("the alert", func() bool {
				return says(f.alerts(own.DeviceID, "lockdown"), "critical ", "until a technician releases it")
			})
			if a := f.activity(own.DeviceID, "lockdown.engaged"); !says(a, "warning REFUSED-B was in lockdown already") {
				t.Errorf("the record of the kept lockdown: %q", a)
			}
			// Released while it is away: from now on the record decides, however often it connects in lockdown.
			f.leaves(a, own.DeviceID)
			f.lockDown(own.DeviceID, false)
			if a := f.joins(own.Key, true); a.welcome["isolation_desired"] != false {
				t.Errorf("after the release: %+v", a.welcome)
			}
		})
	}
}

// A new device keeps the lockdown it comes with, also while it waits for approval; its alert comes with the approval, and
// once. One that is not in lockdown gets none.
func TestLockdownOfANewDevice(t *testing.T) {
	f := newEnrollFixture(t)
	mustExec(t, f.ctx, f.m.a.DB, `update clients set device_approval = 'manual' where id = $1`, f.clientID)
	dev := f.must("new", "NEW-PC", nil)
	a := f.joins(dev.Key, true)
	if a.welcome["approval"] != "pending" || a.welcome["isolation_desired"] != true {
		t.Errorf("the welcome before the approval: %+v", a.welcome)
	}
	r := f.request("POST", "", nil)
	mustDo(t, f.m.setApproval(r.Context(), r, dev.DeviceID, "approved"))
	a.closed(t)
	a = f.joins(dev.Key, true)
	if a.welcome["approval"] != "approved" || a.welcome["isolation_desired"] != true {
		t.Errorf("the welcome after the approval: %+v", a.welcome)
	}
	f.wait("the alert", func() bool { return says(f.alerts(dev.DeviceID, "lockdown"), "critical ") })
	mustExec(t, f.ctx, f.m.a.DB, `update alerts set status = 'resolved', resolved_at = now() where device_id = $1`, dev.DeviceID)
	f.leaves(a, dev.DeviceID)
	a = f.joins(dev.Key, true)
	_ = a.types() // everything the server does at the connect is done
	if again := f.alerts(dev.DeviceID, "lockdown"); again != "" {
		t.Errorf("an alert that a technician closed came back: %q", again)
	}
	plain := f.must("plain", "PLAIN-PC", nil)
	if a := f.joins(plain.Key, false); a.welcome["isolation_desired"] != false {
		t.Errorf("a new device that is not in lockdown: %+v", a.welcome)
	}
}

// A computer that is taken for another one by its host name gets its own record without a technician. When the device
// whose machine ID it reports is in lockdown and gone, that may be how it left the lockdown: an alert says so.
func TestLockdownAndAutomaticSeparateDevice(t *testing.T) {
	f := newEnrollFixture(t)
	for _, c := range []struct {
		name, serial, other string
		connected, alert    bool
	}{
		{name: "gone", alert: true},
		{name: "gone-serial", serial: "S-1", other: "s-1", alert: true},
		{name: "another-serial", serial: "S-1", other: "S-2"},
		{name: "still-connected", connected: true},
	} {
		dev := f.must(c.name, "FIRST-PC", map[string]any{"serial": c.serial})
		f.lockDown(dev.DeviceID, true)
		a := f.joins(dev.Key, true)
		if !c.connected {
			f.leaves(a, dev.DeviceID)
		}
		own := f.must(c.name, "SECOND-PC", map[string]any{"serial": c.other})
		if own.Claim || own.DeviceID == dev.DeviceID {
			t.Fatalf("%s: %+v", c.name, own)
		}
		got := f.alerts(dev.DeviceID, lockdownLostKey)
		if c.alert != says(got, "critical SECOND-PC enrolled as a device of its own") || !c.alert && got != "" {
			t.Errorf("%s: the alert is %q", c.name, got)
		}
		if !c.alert {
			continue
		}
		// It was another computer after all: the device is back, in lockdown.
		f.joins(dev.Key, true)
		f.wait("the alert to be resolved", func() bool { return f.alerts(dev.DeviceID, lockdownLostKey) == "" })
	}
}

// lostAlerts counts all alerts about a lost lockdown the device ever had.
func (f *enrollFixture) lostAlerts(device int64) (n int) {
	f.t.Helper()
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select count(*) from alerts where device_id = $1 and condition_key = $2`, device, lockdownLostKey).Scan(&n))
	return
}

// A new installation of Windows has another machine ID: the computer comes back as a new device, out of its lockdown. Its
// serial number tells, and one alert names both devices. The new device is not locked down by itself.
func TestLockdownAfterWindowsWasInstalledAgain(t *testing.T) {
	f := newEnrollFixture(t)
	serial := "SN-" + f.stamp
	dev := f.must("before", "RESET-PC", map[string]any{"serial": serial})
	f.lockDown(dev.DeviceID, true)
	f.leaves(f.joins(dev.Key, true), dev.DeviceID)

	fresh := f.must("after", "DESKTOP-1", map[string]any{"serial": " " + strings.ToLower(serial)})
	if fresh.Claim || fresh.DeviceID == dev.DeviceID {
		t.Fatalf("another machine ID: %+v", fresh)
	}
	if a := f.alerts(dev.DeviceID, lockdownLostKey); !says(a, "critical DESKTOP-1 enrolled as a new device with the serial number of this device") {
		t.Errorf("the alert: %q", a)
	}
	var raw []byte
	var data struct {
		ID   int64  `json:"other_device_id"`
		Name string `json:"other_device_name"`
	}
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select data from alerts where device_id = $1 and condition_key = $2`, dev.DeviceID, lockdownLostKey).Scan(&raw))
	if mustDo(t, json.Unmarshal(raw, &data)); data.ID != fresh.DeviceID || data.Name != "DESKTOP-1" {
		t.Errorf("the alert leads to %s, want device %d", raw, fresh.DeviceID)
	}
	if a := f.activity(fresh.DeviceID, "lockdown.failed"); !says(a, "warning ", "the serial number of RESET-PC") {
		t.Errorf("what the new device's page says: %q", a)
	}
	if a := f.joins(fresh.Key, false); a.welcome["isolation_desired"] != false {
		t.Errorf("the new device was locked down: %+v", a.welcome)
	}
	if desired, _, _ := f.lockdown(dev.DeviceID); !desired {
		t.Error("the order went from the device in lockdown")
	}
	// Closed by a technician, it does not come back when the same installation enrolls again.
	mustExec(t, f.ctx, f.m.a.DB, `update alerts set status = 'resolved', resolved_at = now() where device_id = $1`, dev.DeviceID)
	f.must("after", "DESKTOP-1", map[string]any{"serial": serial, "previous_key": fresh.Key})
	f.m.sweepLockdownLost(f.ctx)
	if n := f.lostAlerts(dev.DeviceID); n != 1 {
		t.Errorf("%d alerts for one new device", n)
	}
}

// The serial number can arrive with the first inventory, when Windows did not name it in time for the enrollment.
func TestLockdownAndASerialNumberKnownLater(t *testing.T) {
	f := newEnrollFixture(t)
	serial := "LATE-" + f.stamp
	dev := f.must("before", "LATE-PC", map[string]any{"serial": serial})
	f.lockDown(dev.DeviceID, true)
	fresh := f.must("after", "LATE-PC", nil)
	if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
		t.Errorf("without a serial number: %q", a)
	}
	f.joins(fresh.Key, false)
	inventory := func() {
		t.Helper()
		mustDo(t, f.m.onInventory(f.ctx, f.m.hub.get(fresh.DeviceID), []byte(`{"type":"inventory","section":"system","data":{"hostname":"LATE-PC","serial":"`+serial+`","is_virtual":false}}`)))
	}
	inventory()
	if a := f.alerts(dev.DeviceID, lockdownLostKey); !says(a, "critical LATE-PC enrolled as a new device") {
		t.Errorf("once the serial number is known: %q", a)
	}
	mustExec(t, f.ctx, f.m.a.DB, `update alerts set status = 'resolved', resolved_at = now() where device_id = $1`, dev.DeviceID)
	inventory()
	if n := f.lostAlerts(dev.DeviceID); n != 1 {
		t.Errorf("%d alerts after the second inventory", n)
	}
}

// Where the serial number does not say that it is the same computer, or no lockdown is lost, there is no alert.
func TestLockdownAndSerialNumbersThatSayNothing(t *testing.T) {
	f := newEnrollFixture(t)
	otherClient, otherDeploy := f.client("Serial numbers, other " + f.stamp)
	for i, c := range []struct {
		name   string
		serial string         // "own" for one that only these devices have
		before map[string]any // of the device in lockdown
		after  map[string]any // of the new device
		also   int            // further devices with the serial number
		online bool           // one of them is connected
		setup  func(device int64)
	}{
		{name: "empty"},
		{name: "never filled in", serial: "To be filled by O.E.M."},
		{name: "a default", serial: "Default string"},
		{name: "zeros", serial: "00000000"},
		{name: "counting", serial: "123456789"},
		{name: "a new virtual machine", serial: "own", after: map[string]any{"is_virtual": true}},
		{name: "a virtual machine in lockdown", serial: "own", before: map[string]any{"is_virtual": true}},
		{name: "on many devices", serial: "own", also: maxSerialDevices},
		{name: "on another device that is connected", serial: "own", also: 1, online: true},
		{name: "of another client", serial: "own", after: map[string]any{"deploy_id": otherDeploy}},
		{name: "released", serial: "own", setup: func(id int64) { f.lockDown(id, false) }},
	} {
		serial := c.serial
		if serial == "own" {
			serial = "SAME-" + itoa64(int64(i)) + "-" + f.stamp
		}
		fields := func(extra map[string]any) map[string]any {
			out := map[string]any{"serial": serial}
			for k, v := range extra {
				out[k] = v
			}
			return out
		}
		machine := "serial-" + itoa64(int64(i))
		for n := range c.also {
			other := f.must(machine+"-also-"+itoa64(int64(n)), "ALSO-PC", fields(nil))
			if c.online {
				f.joins(other.Key, false)
			}
		}
		dev := f.must(machine, "LOCKED-PC", fields(c.before))
		f.lockDown(dev.DeviceID, true)
		if c.setup != nil {
			c.setup(dev.DeviceID)
		}
		f.must(machine+"-new", "NEW-PC", fields(c.after))
		if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
			t.Errorf("%s: %q", c.name, a)
		}
	}
	var n int
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select count(*) from alerts where client_id = $1`, otherClient).Scan(&n))
	if n != 0 {
		t.Errorf("%d alerts at the other client", n)
	}
	// As a control: a few records of one computer still tell.
	serial := "FEW-" + f.stamp
	dev := f.must("few", "LOCKED-PC", map[string]any{"serial": serial})
	f.lockDown(dev.DeviceID, true)
	for n := range maxSerialDevices {
		f.must("few-"+itoa64(int64(n)), "NEW-"+itoa64(int64(n)), map[string]any{"serial": serial})
		if a := f.alerts(dev.DeviceID, lockdownLostKey); !says(a, "critical NEW-"+itoa64(int64(n))) || f.lostAlerts(dev.DeviceID) != 1 {
			t.Errorf("installed anew %d times: %d alerts, %q", n+1, f.lostAlerts(dev.DeviceID), a)
		}
	}
}

// The alert about a computer that waits follows a lockdown that is ordered or released meanwhile.
func TestClaimAlertFollowsTheLockdown(t *testing.T) {
	f := newEnrollFixture(t)
	const inLockdown = "The device is in lockdown"
	waits := func(machine string) (dev, claimed enrollAnswer) {
		t.Helper()
		dev = f.inUse(machine, "FOLLOW-PC", nil)
		f.silent(dev.DeviceID)
		claimed = f.must(machine, "FOLLOW-PC", nil)
		f.joins(claimed.Key, false)
		if a := f.alerts(dev.DeviceID, claimAlertKey); !says(a, "moderate ") || says(a, inLockdown) {
			t.Fatalf("a computer that waits: %q", a)
		}
		return
	}
	dev, _ := waits("person")
	f.lockDown(dev.DeviceID, true)
	if a := f.alerts(dev.DeviceID, claimAlertKey); !says(a, "major ", inLockdown) {
		t.Errorf("ordered by a technician: %q", a)
	}
	f.lockDown(dev.DeviceID, false)
	if a := f.alerts(dev.DeviceID, claimAlertKey); a == "" || says(a, inLockdown) {
		t.Errorf("released by a technician: %q", a)
	}
	// The device's own agent is back, and locks the computer down by its policy.
	dev, _ = waits("policy")
	f.joins(dev.Key, false)
	mustDo(t, f.m.onEvent(f.ctx, f.m.hub.get(dev.DeviceID), []byte(`{"type":"event","kind":"isolation_changed","severity":"warning","message":"Device isolated",
		"data":{"isolated":true,"source":"policy","reason":"Threat detected"}}`)))
	if a := f.alerts(dev.DeviceID, claimAlertKey); !says(a, "major ", inLockdown) {
		t.Errorf("ordered by the policy: %q", a)
	}
	// A device that connects for the first time, in lockdown.
	fresh := f.must("kept", "KEPT-PC", nil)
	mustExec(t, f.ctx, f.m.a.DB, `update devices set created_at = now() - interval '2 hours' where id = $1`, fresh.DeviceID)
	if a := f.must("kept", "KEPT-PC", nil); !a.Claim {
		t.Fatalf("a record of two hours ago: %+v", a)
	}
	f.joins(fresh.Key, true)
	if a := f.alerts(fresh.DeviceID, claimAlertKey); !says(a, "major ", inLockdown) {
		t.Errorf("a lockdown that the device came with: %q", a)
	}
}

// Maintenance holds the alert about a lost lockdown back, as it does others, and not for good.
func TestLostLockdownDuringMaintenance(t *testing.T) {
	f := newEnrollFixture(t)
	maintenance := func(device int64, on bool) {
		t.Helper()
		mustExec(t, f.ctx, f.m.a.DB, `update devices set maintenance_until = case when $2 then now() + interval '1 hour' end where id = $1`, device, on)
	}
	lose := func(name string) (device, other int64) {
		t.Helper()
		serial := name + "-" + f.stamp
		dev := f.must(name, "MAINTAINED-PC", map[string]any{"serial": serial})
		f.lockDown(dev.DeviceID, true)
		maintenance(dev.DeviceID, true)
		other = f.must(name+"-new", "AFTER-PC", map[string]any{"serial": serial}).DeviceID
		f.m.sweepLockdownLost(f.ctx)
		if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
			t.Errorf("%s: an alert during maintenance: %q", name, a)
		}
		return dev.DeviceID, other
	}
	device, other := lose("held")
	maintenance(device, false)
	f.m.sweepLockdownLost(f.ctx)
	if a := f.alerts(device, lockdownLostKey); !says(a, "critical AFTER-PC enrolled as a new device") {
		t.Errorf("after maintenance: %q", a)
	}
	var leads int64
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select (data ->> 'other_device_id')::bigint from alerts where device_id = $1 and condition_key = $2`, device, lockdownLostKey).Scan(&leads))
	if leads != other {
		t.Errorf("the late alert leads to device %d, want %d", leads, other)
	}
	// Once: closed by a technician, it stays closed.
	mustExec(t, f.ctx, f.m.a.DB, `update alerts set status = 'resolved', resolved_at = now() where device_id = $1`, device)
	f.m.sweepLockdownLost(f.ctx)
	if n := f.lostAlerts(device); n != 1 {
		t.Errorf("%d alerts for one lost lockdown", n)
	}
	// Released and ordered again during maintenance: what happened before is settled.
	device, _ = lose("settled")
	f.lockDown(device, false)
	f.lockDown(device, true)
	maintenance(device, false)
	f.m.sweepLockdownLost(f.ctx)
	if n := f.lostAlerts(device); n != 0 {
		t.Errorf("an alert about a lockdown that was released: %q", f.alerts(device, lockdownLostKey))
	}
}

// An uninstall takes the lockdown off the computer. The order for it stays, technicians are told, and the next
// installation is locked down again.
func TestLockdownAfterAnUninstall(t *testing.T) {
	f := newEnrollFixture(t)
	uninstall := func(key string) {
		t.Helper()
		r, _ := http.NewRequest("POST", f.srv.URL+"/uninstalled", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(r)
		mustDo(t, err)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("uninstalled: HTTP %d", res.StatusCode)
		}
	}
	engaged := func(device int64) {
		t.Helper()
		mustDo(t, f.m.onEvent(f.ctx, f.m.hub.get(device), []byte(`{"type":"event","kind":"isolation_changed","severity":"warning","message":"Device isolated",
			"data":{"isolated":true,"source":"server","reason":"Suspicious sign-ins"}}`)))
	}
	dev := f.must("uninstalled", "UNINSTALLED-PC", nil)
	f.joins(dev.Key, false)
	f.lockDown(dev.DeviceID, true)
	engaged(dev.DeviceID)
	uninstall(dev.Key)
	if desired, actual, _ := f.lockdown(dev.DeviceID); !desired || actual {
		t.Errorf("after the uninstall: ordered %v, in lockdown %v", desired, actual)
	}
	if a := f.alerts(dev.DeviceID, "lockdown"); a != "" {
		t.Errorf("the device still counts as in lockdown: %q", a)
	}
	if a := f.alerts(dev.DeviceID, lockdownLostKey); !says(a, "critical ", "was uninstalled, which ended the lockdown") {
		t.Errorf("the alert: %q", a)
	}
	back := f.must("uninstalled", "UNINSTALLED-PC", map[string]any{"previous_key": dev.Key})
	if back.Claim || back.DeviceID != dev.DeviceID {
		t.Fatalf("installed again: %+v", back)
	}
	if a := f.joins(back.Key, false); a.welcome["isolation_desired"] != true {
		t.Errorf("the welcome after the new installation: %+v", a.welcome)
	}
	engaged(dev.DeviceID)
	if lost, on := f.alerts(dev.DeviceID, lockdownLostKey), f.alerts(dev.DeviceID, "lockdown"); lost != "" || on == "" {
		t.Errorf("in lockdown again: alerts %q and %q", lost, on)
	}
	// Uninstalled once more, and released for good.
	uninstall(back.Key)
	f.lockDown(dev.DeviceID, false)
	if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
		t.Errorf("after the release: %q", a)
	}
	// Without a lockdown an uninstall is only noted.
	free := f.must("free", "FREE-PC", nil)
	f.joins(free.Key, false)
	uninstall(free.Key)
	if a := f.alerts(free.DeviceID, lockdownLostKey); a != "" {
		t.Errorf("a device without a lockdown: %q", a)
	}
}

// What the agent before reported about the antivirus does not count for a computer that was accepted. One that proved to
// be the device keeps its report.
func TestAntivirusReportOfAnAcceptedComputer(t *testing.T) {
	f := newEnrollFixture(t)
	var policyID int64
	mustDo(t, f.m.a.DB.QueryRow(f.ctx, `insert into policies(name, device_class, config) values($1, 'windows_workstation', $2::text::jsonb) returning id`,
		"Accepted "+f.stamp, strings.Replace(avConditionOnly, "%s", "", 1)).Scan(&policyID))
	t.Cleanup(func() { _, _ = f.m.a.DB.Exec(context.Background(), `delete from policies where id = $1`, policyID) })
	folder := testFolder(t, f.ctx, f.m, f.clientID, "Accepted "+f.stamp, true, policyID)

	for _, version := range []string{"0.1.44", "0.1.43"} {
		machine, host := "av-"+version, "AV-"+strings.ReplaceAll(version, ".", "")+"-"+f.stamp
		agent := map[string]any{"agent_version": version}
		dev := f.inUse(machine, host, agent)
		r := &avReportRig{t: t, ctx: f.ctx, m: f.m, id: dev.DeviceID, host: host, policyID: policyID}
		r.set(`folder_id = ` + itoa64(folder) + `, agent_version = '` + version + `'`)
		f.m.policies.clear()
		r.connect(3 * time.Hour)
		r.report(`{"product":"Northwall Endpoint Security","status":null,"other_products":[{"name":"Northwall Endpoint Security","enabled":true}]}`)
		r.software("Northwall Endpoint Security")
		f.m.hub.remove(r.conn)

		proven := f.must(machine, host, map[string]any{"agent_version": version, "previous_key": dev.Key})
		if row := r.row(); proven.Claim || row["av_report_state"] != "current" || row["product"] != "Northwall Endpoint Security" {
			t.Errorf("%s: a proven installation, claim %v: %v", version, proven.Claim, row)
		}
		_ = f.online(proven.Key).ws.CloseNow()
		f.wait("the device to go offline", func() bool { return !f.m.hub.online(dev.DeviceID) })

		claimed := f.must(machine, host, agent)
		if row := r.row(); !claimed.Claim || row["av_report_state"] != "current" {
			t.Errorf("%s: a computer that waits changed the report: %v", version, row)
		}
		mustDo(t, f.decide("accept", dev.DeviceID, f.oneClaim(dev.DeviceID).ID))
		if row := r.row(); row["av_report_overdue"] != true || row["product"] != nil || row["av_known_product"] != nil {
			t.Errorf("%s: right after the decision: %v", version, row)
		}
		r.set(`av_report_due_at = av_report_due_at - interval '1 minute'`) // the database's clock may be ahead of this one
		// Its report is on the way.
		r.connect(time.Hour)
		if version == "0.1.43" {
			r.quiet("an old agent stays silent", avStateOldAgent, "")
			r.connect(3 * time.Hour)
			r.quiet("and nobody can tell", avStateOldAgent, "")
		} else {
			r.quiet("just accepted", avStateWaiting, "")
			r.connect(3 * time.Hour)
			r.alerted("no report came", "There is no current antivirus report from the device")
		}
		r.report(avGood)
		r.quiet("its first report", "current", "")
		if due := r.dueIn(); !near(due, 4*time.Hour) {
			t.Errorf("%s: the next report is due in %v", version, due)
		}
	}
}

// What an agent sends cannot raise the alert that waits for the end of maintenance, or put its data there.
func TestAnAgentCannotAskForTheLostAlert(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.must("asks", "ASKS-PC", nil)
	f.joins(dev.Key, false)
	f.lockDown(dev.DeviceID, true)
	mustDo(t, f.m.onEvent(f.ctx, f.m.hub.get(dev.DeviceID), []byte(`{"type":"event","kind":"isolation_changed","severity":"warning","message":"Made up",
		"data":{"isolated":false,"source":"rollback","`+lostAlertWaits+`":true,"other_device_id":1,"other_device_name":{"a":1}}}`)))
	if a := f.activity(dev.DeviceID, "lockdown.failed"); !says(a, "Made up") {
		t.Errorf("the event itself: %q", a)
	}
	f.m.sweepLockdownLost(f.ctx)
	if a := f.alerts(dev.DeviceID, lockdownLostKey); a != "" {
		t.Errorf("an alert with the agent's own words: %q", a)
	}
}
