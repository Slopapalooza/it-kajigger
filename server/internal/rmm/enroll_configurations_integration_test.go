//go:build integration

// What a device's record says about configurations after another computer became the device, and local administrator
// passwords the server does not hold (docs/agent-protocol.md sections 1.1 and 16.21).
package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"kajigger/internal/compliance"
)

// cfgFixture is a configuration in a policy of one client.
type cfgFixture struct {
	id    int64
	parts map[string]int64 // type -> part
}

func newCfgFixture(t *testing.T, ctx context.Context, m *module, stamp string, clientID int64, parts map[string]string) cfgFixture {
	t.Helper()
	f := cfgFixture{parts: map[string]int64{}}
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into configurations(name, all_clients) values('Accepted '||$1, true) returning id`, stamp).Scan(&f.id))
	for typ, settings := range parts {
		var id int64
		mustDo(t, m.a.DB.QueryRow(ctx, `insert into configuration_parts(configuration_id, position, type, settings) values($1, $2, $3, $4::text::jsonb)
			returning id`, f.id, len(f.parts), typ, settings).Scan(&id))
		f.parts[typ] = id
	}
	cfg, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "c1", "configuration_id": f.id}}})
	var policyID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Accepted '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfg)).Scan(&policyID))
	mustExec(t, ctx, m.a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select id, $1, -1 from device_folders where client_id = $2 and kind = 'client'`, policyID, clientID)
	m.policies.clear()
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = m.a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = m.a.DB.Exec(ctx, `delete from configurations where id = $1`, f.id)
	})
	return f
}

// Another computer that is accepted as the device starts without the results of the computer before: its configurations
// count as not reported, and an update it lacks counts from the decision. Until then, and after a rejection, nothing changes.
func TestEnrollClaimAcceptStartsOver(t *testing.T) {
	f := newEnrollFixture(t)
	db := f.m.a.DB
	cfg := newCfgFixture(t, f.ctx, f.m, f.stamp, f.clientID, map[string]string{"taskbar": `{}`, "admin_password": `{"account": "builtin"}`, "bitlocker": `{}`})
	dev := f.must("starts", "STARTS-PC", nil)
	f.online(dev.Key)
	mustExec(t, f.ctx, db, `update devices set agent_version = '0.1.44', configurations_reported_at = now(),
		patch_summary = jsonb_build_object('last_scan_at', now()) where id = $1`, dev.DeviceID)
	for typ, state := range map[string]string{"taskbar": "failed", "admin_password": "applied", "bitlocker": "applied"} {
		mustExec(t, f.ctx, db, `insert into device_configurations(device_id, part_id, configuration_id, type, state, revision)
			select $1, $2, id, $4, $5, revision from configurations where id = $3`, dev.DeviceID, cfg.parts[typ], cfg.id, typ, state)
	}
	mustExec(t, f.ctx, db, `insert into device_patches(device_id, kind, update_id, title, status, severity, missing_since) values
		($1, 'os', 'listed', 'An old update', 'pending', 'critical', now() - interval '60 days'),
		($1, 'os', 'installed', 'Once installed', 'installed', 'critical', now() - interval '90 days')`, dev.DeviceID)
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `delete from admin_passwords where device_name = 'STARTS-PC'`)
	})
	mustExec(t, f.ctx, db, `insert into admin_passwords(device_id, client_id, device_name, part_id, configuration_id, rotation_id, account_name, account_sid,
		password_enc, state, set_at) values($1, $2, 'STARTS-PC', $3, $4, gen_random_uuid(), 'Administrator', 'S-1-5-21-1-2-3-500', 'x', 'current', now())`,
		dev.DeviceID, f.clientID, cfg.parts["admin_password"], cfg.id)

	expect := func(when, types string, reported bool, checks string) {
		t.Helper()
		var gotTypes string
		var gotReported bool
		var passwords int
		mustDo(t, db.QueryRow(f.ctx, `select coalesce((select string_agg(type, ' ' order by type) from device_configurations where device_id = d.id), ''),
			configurations_reported_at is not null, (select count(*) from admin_passwords where device_id = d.id and state = 'current')
			from devices d where id = $1`, dev.DeviceID).Scan(&gotTypes, &gotReported, &passwords))
		list, err := compliance.Load(f.ctx, f.m.a, compliance.Defaults(), "d.id = $1", []any{dev.DeviceID})
		mustDo(t, err)
		if len(list) != 1 {
			t.Fatalf("%d devices", len(list))
		}
		gotChecks := list[0].Results["configurations"].State + " " + list[0].Results["updates"].State
		if gotTypes != types || gotReported != reported || gotChecks != checks {
			t.Errorf("%s: parts %q, reported %t, checks %q; want %q, %t, %q", when, gotTypes, gotReported, gotChecks, types, reported, checks)
		}
		if passwords != 1 {
			t.Errorf("%s: %d current passwords, want the one of the computer before", when, passwords)
		}
	}
	all, failing := "admin_password bitlocker taskbar", compliance.Fail+" "+compliance.Fail
	f.must("starts", "STARTS-PC", nil)
	expect("while a computer waits", all, true, failing)
	mustDo(t, f.decide("reject", dev.DeviceID, f.oneClaim(dev.DeviceID).ID))
	expect("after a rejection", all, true, failing)
	f.must("starts", "STARTS-PC", nil)
	mustDo(t, f.decide("accept", dev.DeviceID, f.oneClaim(dev.DeviceID).ID))
	// Nobody knows yet how far the accepted computer gets with the configurations.
	expect("after the decision", "bitlocker", false, compliance.Unknown+" "+compliance.Pass)
	// An update that is listed as missing again keeps its date, so that one started over as well.
	var old int
	mustDo(t, db.QueryRow(f.ctx, `select count(*) from device_patches where device_id = $1 and missing_since < now() - interval '1 day'`, dev.DeviceID).Scan(&old))
	if old != 0 {
		t.Errorf("%d updates have been missing since before the decision", old)
	}
}

// A pilot that this device's failure held is not released because its results were cleared: the wait starts over, and so
// the accepted computer has time to report.
func TestEnrollClaimAcceptKeepsThePilot(t *testing.T) {
	f := newEnrollFixture(t)
	db := f.m.a.DB
	cfg := newCfgFixture(t, f.ctx, f.m, f.stamp, f.clientID, map[string]string{"taskbar": `{}`})
	failed, applied := f.must("pilot-failed", "PILOT-1", nil), f.must("pilot-applied", "PILOT-2", nil)
	f.online(failed.Key)
	mustExec(t, f.ctx, db, `update configurations set rollout_stage = 'pilot', pilot_percent = 50, pilot_release_hours = 24,
		pilot_started_at = now() - interval '2 days' where id = $1`, cfg.id)
	for id, state := range map[int64]string{failed.DeviceID: "failed", applied.DeviceID: "applied"} {
		mustExec(t, f.ctx, db, `insert into device_configurations(device_id, part_id, configuration_id, type, state, pilot, revision)
			select $1, $2, id, 'taskbar', $4, true, revision from configurations where id = $3`, id, cfg.parts["taskbar"], cfg.id, state)
	}
	expect := func(when, stage, hold string) {
		t.Helper()
		f.m.releaseDuePilots(f.ctx)
		var gotStage, gotHold string
		mustDo(t, db.QueryRow(f.ctx, `select rollout_stage, pilot_hold from configurations where id = $1`, cfg.id).Scan(&gotStage, &gotHold))
		if gotStage != stage || gotHold != hold {
			t.Errorf("%s: %q, held %q; want %q, %q", when, gotStage, gotHold, stage, hold)
		}
	}
	expect("after the failure", "pilot", "1 pilot device failed")
	f.must("pilot-failed", "PILOT-1", nil)
	mustDo(t, f.decide("accept", failed.DeviceID, f.oneClaim(failed.DeviceID).ID))
	expect("after the decision", "pilot", "")
	mustExec(t, f.ctx, db, `update configurations set pilot_started_at = now() - interval '2 days' where id = $1`, cfg.id)
	expect("after another wait without a failure", "all", "")
}

// A device that reports a password it set and this server does not hold is asked for a new one, once: not while the
// password is held, on its way, or only seems older because the device's clock is wrong.
func TestMissingAdminPasswordIsRequested(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	db := m.a.DB
	f := &enrollFixture{t: t, ctx: ctx, m: m, stamp: stamp}
	clientID, _ := f.client("Missing passwords " + stamp)
	cfg := newCfgFixture(t, ctx, m, stamp, clientID, map[string]string{"admin_password": `{"account": "named", "name": "itkj-admin"}`})
	part := cfg.parts["admin_password"]
	var dev int64
	mustDo(t, db.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'missing-'||$2, 'x', 'MISSING-PC', 'approved', true, '0.1.44', 'windows') returning id`, clientID, stamp).Scan(&dev))
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `delete from admin_passwords where client_id = $1`, clientID)
	})
	conn := &agentConn{deviceID: dev, clientID: clientID, approved: true, version: "0.1.44", send: make(chan []byte, 256), done: make(chan struct{}),
		caps: map[string]bool{"configurations": true, "config.admin_password": true}}
	m.hub.add(conn)

	const day = 24 * time.Hour
	at := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format(time.RFC3339) }
	// report sends a part's state and returns how many rotations the server asked for.
	report := func(rotated, checked any, more map[string]any) int {
		t.Helper()
		item := map[string]any{"id": part, "revision": 1, "type": "admin_password", "state": "applied", "checked_at": checked,
			"rotation": map[string]any{"account": `MISSING-PC\itkj-admin`, "sid": "S-1-5-21-1-2-3-1004", "rotated_at": rotated}}
		for k, v := range more {
			item[k] = v
		}
		data, _ := json.Marshal(map[string]any{"items": []any{item}})
		mustDo(t, m.ingestConfigurations(ctx, conn, data))
		n := 0
		for {
			select {
			case raw := <-conn.send:
				if strings.Contains(string(raw), `"admin_password_rotate"`) && strings.Contains(string(raw), fmt.Sprintf(`"item_id":%d`, part)) {
					n++
				}
			default:
				return n
			}
		}
	}
	// later lets time pass for what the server remembers about its requests.
	later := func(d time.Duration) {
		adminPwLimits.mu.Lock()
		defer adminPwLimits.mu.Unlock()
		k := [2]int64{dev, part}
		for _, asked := range []map[[2]int64]time.Time{adminPwLimits.own, adminPwLimits.rotates} {
			if last, ok := asked[k]; ok {
				asked[k] = last.Add(-d)
			}
		}
	}
	hold := func(state string, ago time.Duration) {
		t.Helper()
		mustExec(t, ctx, db, `delete from admin_passwords where device_id = $1`, dev)
		mustExec(t, ctx, db, `insert into admin_passwords(device_id, client_id, device_name, part_id, configuration_id, rotation_id, account_name, account_sid,
				password_enc, state, escrowed_at, set_at)
			values($1, $2, 'MISSING-PC', $3, $4, gen_random_uuid(), 'itkj-admin', 'S-1-5-21-1-2-3-1004', 'x', $5, now() - make_interval(secs => $6),
				case when $5 <> 'pending' then now() - make_interval(secs => $6) end)`, dev, clientID, part, cfg.id, state, ago.Seconds())
	}

	// Not for a part that is not applied, only reports, or was never rotated, nor for an agent that cannot.
	for name, more := range map[string]map[string]any{"failed": {"state": "failed"}, "report only": {"mode": "report"}} {
		if n := report(at(10*day), at(0), more); n != 0 {
			t.Errorf("%s: asked %d times", name, n)
		}
	}
	if n := report(nil, at(0), nil); n != 0 {
		t.Error("asked before the first rotation")
	}
	conn.caps["config.admin_password"] = false
	if n := report(at(10*day), at(0), nil); n != 0 {
		t.Error("asked an agent that does not rotate passwords")
	}
	conn.caps["config.admin_password"] = true

	// None is held: asked at once, and again after an hour as long as none came, not at every report.
	if n := report(at(10*day), at(0), nil); n != 1 {
		t.Fatalf("no password is held: asked %d times", n)
	}
	var logged int
	mustDo(t, db.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'device.admin_password_rotate' and message like '%itkj-admin%holds none%'`,
		dev).Scan(&logged))
	if logged != 1 {
		t.Errorf("%d activities say that the server asked", logged)
	}
	later(10 * time.Minute)
	if n := report(at(10*day), at(0), nil); n != 0 {
		t.Error("asked again after 10 minutes")
	}
	later(time.Hour)
	if n := report(at(10*day), at(0), nil); n != 1 {
		t.Error("not asked again after an hour without a password")
	}

	for _, tc := range []struct {
		name             string
		state            string
		held             time.Duration // ago, by the server's clock
		rotated, checked time.Duration // ago, by the device's clock
		want             int
	}{
		{"held since the rotation", "current", 10 * day, 10 * day, 0, 0},
		{"on its way", "pending", 0, 10 * day, 0, 0},
		{"on its way and set", "pending", time.Minute, 0, 0, 0},
		{"the device could not tell", "unknown", 10 * day, 10 * day, 0, 0},
		{"the device's clock is three hours ahead", "current", 10 * day, 10*day - 3*time.Hour, -3 * time.Hour, 0},
		{"the device's clock is three hours behind", "current", 10 * day, 10*day + 3*time.Hour, 3 * time.Hour, 0},
		{"a report that took a day to arrive", "current", 10 * day, 10 * day, day, 0},
		{"an older one, after the server was restored", "current", 10 * day, 2 * day, 0, 1},
		{"the device's clock is two months ahead", "current", 10 * day, -50 * day, -60 * day, 0},
		{"the device's clock is two months ahead, and an older one is held", "current", 10 * day, -58 * day, -60 * day, 1},
		{"the device's clock is two months ahead, and none is held", "replaced", 0, -50 * day, -60 * day, 1},
		{"the device's clock was two months ahead at the rotation", "current", 100 * day, -50 * day, 0, 1},
		{"only a replaced one", "replaced", 0, 0, 0, 1},
	} {
		later(2 * time.Hour)
		hold(tc.state, tc.held)
		if n := report(at(tc.rotated), at(tc.checked), nil); n != tc.want {
			t.Errorf("%s: asked %d times, want %d", tc.name, n, tc.want)
		}
	}
	// The part left the device: the password is no longer rotated.
	later(2 * time.Hour)
	mustExec(t, ctx, db, `delete from folder_policies where folder_id in (select id from device_folders where client_id = $1)`, clientID)
	m.policies.clear()
	if n := report(at(2*day), at(0), nil); n != 0 {
		t.Error("asked for a part that left the device")
	}
}
