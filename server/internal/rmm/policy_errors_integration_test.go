//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kajigger/internal/db"
)

// TestPolicyIsNotSentWhenPartOfItCannotBeRead: an agent takes back what a policy no longer lists (configurations,
// library files, the IT folder, the JIT module). So a policy is sent only when every part of it was read: after a
// failed query the device is sent nothing and keeps what it has, and the policy is the same as before once the
// database answers again.
func TestPolicyIsNotSentWhenPartOfItCannotBeRead(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	mustDo(t, db.Migrate(ctx, a.DB))
	newModule := func() *module {
		return &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	}
	m := newModule()
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, deviceID, policyID, fileID, versionID, configID, pilotID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name, abbreviation) values('Policy errors '||$1, 'ACME') returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'pe-'||$2, 'x', 'PE-'||$2, 'approved', true, '0.1.44', 'windows') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from configurations where id = any($1)`, []int64{configID, pilotID})
		_, _ = a.DB.Exec(ctx, `delete from library_files where id = $1`, fileID)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	conn := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.44",
		caps: map[string]bool{"configurations": true, "config.wallpaper": true, "config.time": true, "config.device_name": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(conn)

	mustDo(t, a.DB.QueryRow(ctx, `insert into library_files(name, file_name, all_clients) values('Image '||$1, $1||'-wall.jpg', true) returning id`,
		stamp).Scan(&fileID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into library_versions(file_id, version, sha256, size) values($1, 1, repeat('a', 64), 1000) returning id`,
		fileID).Scan(&versionID))
	mustExec(t, ctx, a.DB, `update library_files set current_version_id = $2 where id = $1`, fileID, versionID)
	part := func(configuration int64, position int, typ string, settings map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(settings)
		mustExec(t, ctx, a.DB, `insert into configuration_parts(configuration_id, position, type, settings) values($1, $2, $3, $4::text::jsonb)`,
			configuration, position, typ, string(raw))
	}
	mustDo(t, a.DB.QueryRow(ctx, `insert into configurations(name, all_clients) values('Office '||$1, true) returning id`, stamp).Scan(&configID))
	part(configID, 0, "wallpaper", map[string]any{"desktop": map[string]any{"file": map[string]any{"file_id": fileID}, "style": "fit"}})
	part(configID, 1, "device_name", map[string]any{"pattern": "{client}-{serial}"})
	// A pilot for this one device: only the list of the pilot's devices says that it takes part.
	mustDo(t, a.DB.QueryRow(ctx, `insert into configurations(name, all_clients, rollout_stage) values('Pilot '||$1, true, 'pilot') returning id`,
		stamp).Scan(&pilotID))
	part(pilotID, 0, "time", map[string]any{"time_zone": "UTC"})
	mustExec(t, ctx, a.DB, `insert into configuration_pilot_devices(configuration_id, device_id) values($1, $2)`, pilotID, deviceID)
	cfg, _ := json.Marshal(map[string]any{
		"configurations": []map[string]any{{"id": "c1", "configuration_id": configID}, {"id": "c2", "configuration_id": pilotID}},
		"files":          []map[string]any{{"id": "f1", "file_id": fileID}},
		"jit":            map[string]any{"enabled": true}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Policy errors '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfg)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = $2 and f.kind = 'client'`, policyID, clientID)

	complete, err := m.resolvePolicy(ctx, deviceID)
	mustDo(t, err)
	section, _ := json.Marshal(complete.AgentCfg)
	for _, s := range []string{`"type":"wallpaper"`, `"type":"time"`, `"client_code":"ACME"`, `"version_id":`, `"jit":{`} {
		if !strings.Contains(string(section), s) {
			t.Fatalf("the complete policy has no %s: %s", s, section)
		}
	}

	forgetBuilds := func() {
		jitBuilds.mu.Lock()
		jitBuilds.offers, jitBuilds.last = nil, nil
		jitBuilds.mu.Unlock()
	}
	t.Cleanup(forgetBuilds)
	for _, tc := range []struct {
		name, fail, restore string
		// fresh: as after a server start, when no earlier state is known to fall back on.
		fresh bool
	}{
		{name: "the configurations", fail: `alter table configurations rename to configurations_away`,
			restore: `alter table configurations_away rename to configurations`},
		{name: "their parts", fail: `alter table configuration_parts rename to configuration_parts_away`,
			restore: `alter table configuration_parts_away rename to configuration_parts`},
		{name: "a pilot's devices", fail: `alter table configuration_pilot_devices rename to configuration_pilot_devices_away`,
			restore: `alter table configuration_pilot_devices_away rename to configuration_pilot_devices`},
		{name: "the client's abbreviation", fail: `alter table clients rename column abbreviation to abbreviation_away`,
			restore: `alter table clients rename column abbreviation_away to abbreviation`},
		{name: "the library", fail: `alter table library_versions rename to library_versions_away`,
			restore: `alter table library_versions_away rename to library_versions`},
		{name: "the IT folder", fail: `alter table clients rename column it_folder to it_folder_away`,
			restore: `alter table clients rename column it_folder_away to it_folder`},
		{name: "the published builds", fail: `alter table agent_releases rename to agent_releases_away`,
			restore: `alter table agent_releases_away rename to agent_releases`, fresh: true},
		{name: "the JIT builds' history", fail: `alter table jit_release_history rename to jit_release_history_away`,
			restore: `alter table jit_release_history_away rename to jit_release_history`, fresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := m
			if tc.fresh {
				m = newModule()
				m.hub.add(conn)
				forgetBuilds()
			}
			conn.policyVer.Store(0)
			mustExec(t, ctx, a.DB, tc.fail)
			restored := false
			restore := func() {
				if !restored {
					restored = true
					mustExec(t, ctx, a.DB, tc.restore)
				}
			}
			defer restore()
			if ep, err := m.resolvePolicy(ctx, deviceID); err == nil {
				got, _ := json.Marshal(ep.AgentCfg)
				t.Errorf("the policy was resolved without %s: %s", tc.name, got)
			}
			m.pushPolicy(ctx, conn)
			if n := len(conn.send); n != 0 {
				t.Errorf("the device was sent %s", <-conn.send)
			}
			// The policy decides whether the device trusts the instance's signing certificate: no guess either.
			m.policies.mu.Lock()
			delete(m.policies.m, deviceID)
			m.policies.mu.Unlock()
			if body, _, ok := m.signingFor(ctx, conn); ok {
				t.Errorf("signing was decided without the policy: %v", body["install_trust"])
			}
			conn.signingVer.Store(1)
			m.pushSigning(ctx, conn)
			if len(conn.send) != 0 || conn.signingVer.Load() != 0 {
				t.Errorf("%d frames, signing version %d; want none, and the next heartbeat to try again", len(conn.send), conn.signingVer.Load())
			}
			restore()
			m.pushPolicy(ctx, conn)
			if len(conn.send) != 1 {
				t.Fatalf("%d frames once the database answers again; want the policy", len(conn.send))
			}
			var frame struct {
				Type    string `json:"type"`
				Version int    `json:"version"`
			}
			mustDo(t, json.Unmarshal(<-conn.send, &frame))
			if frame.Type != "policy" || frame.Version != complete.AgentVer {
				t.Errorf("sent %+v; want the policy with version %d", frame, complete.AgentVer)
			}
		})
	}

	// What was held back goes out with the next heartbeat.
	t.Run("the next heartbeat", func(t *testing.T) {
		conn.signingVer.Store(0)
		mustDo(t, m.onHeartbeat(ctx, conn, []byte(`{"type":"heartbeat","policy_version":0}`)))
		sent := map[string]int{}
		for len(conn.send) > 0 {
			var frame struct {
				Type string `json:"type"`
			}
			mustDo(t, json.Unmarshal(<-conn.send, &frame))
			sent[frame.Type]++
		}
		if sent["policy"] != 1 || sent["signing"] != 1 {
			t.Errorf("sent %v; want the policy and the signing settings", sent)
		}
	})

	// A database that does not answer in time: nothing incomplete is sent, and a large fleet is not tried one by one.
	t.Run("no answer in time", func(t *testing.T) {
		var conns []*agentConn
		for range 5 {
			conns = append(conns, &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.44", caps: conn.caps,
				send: make(chan []byte, 256), done: make(chan struct{})})
		}
		tx, err := a.DB.Begin(ctx)
		mustDo(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		mustExec(t, ctx, tx, `lock table configuration_parts in access exclusive mode`)
		if n := m.pushPolicies(conns, 300*time.Millisecond); n != 3 {
			t.Errorf("tried %d devices while the database did not answer; want 3", n)
		}
		mustDo(t, tx.Rollback(ctx))
		for i, c := range conns {
			for len(c.send) > 0 {
				if f := string(<-c.send); strings.Contains(f, `"type":"policy"`) {
					t.Errorf("device %d was sent %s", i, f)
				}
			}
		}
		if n := m.pushPolicies(conns, policyRefreshLimit); n != len(conns) {
			t.Errorf("tried %d devices; want all", n)
		}
		for i, c := range conns {
			if int(c.policyVer.Load()) != complete.AgentVer {
				t.Errorf("device %d has policy version %d; want %d", i, c.policyVer.Load(), complete.AgentVer)
			}
		}
	})

	// The company's name and contact details, which the tray shows.
	t.Run("the company", func(t *testing.T) {
		mustExec(t, ctx, a.DB, `alter table settings rename to settings_away`)
		defer mustExec(t, ctx, a.DB, `alter table settings_away rename to settings`)
		if _, err := m.effectiveByID(ctx, policyID); err == nil {
			t.Error("the policy was resolved without the company's details")
		}
	})
}

// TestPolicyIsSentWithoutAnUnreadableRemoteKey: a stored key that does not open (another master key) does not open on
// the next try either. It turns remote access off, as before, and holds nothing else back.
func TestPolicyIsSentWithoutAnUnreadableRemoteKey(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	mustDo(t, db.Migrate(ctx, a.DB))
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Remote key '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'rk-'||$2, 'x', 'RK-'||$2, 'approved', true, '0.1.44', 'windows') returning id`, clientID, stamp).Scan(&deviceID))
	saved := map[string][2][]byte{}
	for _, k := range []string{remoteSettingKey, remoteTokenKeySecret, remoteReportKeySecret} {
		var v, enc []byte
		if a.DB.QueryRow(ctx, `select value, value_enc from settings where key = $1`, k).Scan(&v, &enc) == nil {
			saved[k] = [2][]byte{v, enc}
		}
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, k := range []string{remoteSettingKey, remoteTokenKeySecret, remoteReportKeySecret} {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, k)
			if s, ok := saved[k]; ok {
				_, _ = a.DB.Exec(ctx, `insert into settings(key, value, value_enc) values($1, $2::text::jsonb, $3)`, k, nullText(s[0]), s[1])
			}
		}
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	mustExec(t, ctx, a.DB, `delete from settings where key = any($1)`, []string{remoteSettingKey, remoteTokenKeySecret, remoteReportKeySecret})
	mustDo(t, a.SetSetting(ctx, remoteSettingKey, map[string]any{"enabled": true, "device_token_check": true}))
	garbage := []byte("not sealed with this server's master key")
	remoteOf := func(what string) map[string]any {
		t.Helper()
		m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
		ep, err := m.resolvePolicy(ctx, deviceID)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if ep.AgentCfg["library"] == nil {
			t.Fatalf("%s: the rest of the policy is missing: %v", what, ep.AgentCfg)
		}
		sec, _ := ep.AgentCfg["remote"].(map[string]any)
		if sec["enabled"] != false {
			t.Fatalf("%s: remote section %v", what, sec)
		}
		return sec
	}
	mustExec(t, ctx, a.DB, `insert into settings(key, value_enc) values($1, $2)`, remoteReportKeySecret, garbage)
	if server, _ := remoteOf("the report key")["server"].(map[string]any); server == nil || server["api"] != "" {
		t.Errorf("without a report key the device has no address to report to: %v", server)
	}
	mustExec(t, ctx, a.DB, `insert into settings(key, value_enc) values($1, $2)
		on conflict (key) do update set value_enc = excluded.value_enc`, remoteTokenKeySecret, garbage)
	if sec := remoteOf("the token key"); sec["server"] != nil {
		t.Errorf("without the token key the remote section has no server: %v", sec)
	}
}

func nullText(b []byte) *string {
	if b == nil {
		return nil
	}
	s := string(b)
	return &s
}
