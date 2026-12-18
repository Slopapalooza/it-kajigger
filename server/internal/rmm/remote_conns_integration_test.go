//go:build integration

// Code review 2026-12-18, C-01 to C-03: a session's end does not depend on a bounded list of its connections.
//
//	go test -tags integration ./internal/rmm -run 'RemoteConns' -v
package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemoteConnsEndWithoutABoundedList(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var userID, clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Remote conns '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch, remote)
		values($1, 'remote-conns-'||$2, 'x', 'REMOTE-CONNS', 'approved', 'windows', 'x86_64', jsonb_build_object('id', '900000031', 'installed', true))
		returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from remote_sessions where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	full := make([]string, remoteMaxConns)
	for i := range full {
		full[i] = fmt.Sprint(i + 1)
	}
	var sid string
	mustDo(t, a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id, conn_ids,
			armed_at, launched_at, connected_at, ttl_seconds, peer_ip)
		values($1, $2, $3, 'Conns tech', 'unattended', 'connected', '900000031', $4, now() - interval '5 minutes', now() - interval '5 minutes',
			now() - interval '5 minutes', 120, '203.0.113.7') returning id::text`, deviceID, clientID, userID, full).Scan(&sid))

	key, err := m.remoteReportKey(ctx)
	mustDo(t, err)
	router := remoteReportRouter(m)
	post := func(path, body string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/d/"+remoteReportCredential(key, deviceID)+"/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	listed := func(extra ...string) string {
		all := append(append([]string{}, full...), extra...)
		b, _ := json.Marshal(all)
		return string(b)
	}
	heartbeat := func(conns string) []int {
		t.Helper()
		var out struct {
			Disconnect []int `json:"disconnect"`
		}
		mustDo(t, json.Unmarshal([]byte(post("heartbeat", `{"id":"900000031","conns":`+conns+`}`)), &out))
		return out.Disconnect
	}
	src := reportSource{deviceID: deviceID, moduleID: "900000031"}
	alive := func(conns ...string) map[string]bool {
		out := map[string]bool{}
		for _, c := range conns {
			out[c] = true
		}
		return out
	}
	later := func(conns map[string]bool, after time.Duration) []int {
		t.Helper()
		got, err := m.heartbeatDisconnect(ctx, src, conns, time.Now().Add(after))
		mustDo(t, err)
		return got
	}
	same := func(got []int, want ...int) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range want {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	// C-01, fix 2: one connection more than a session takes is closed, not left out.
	post("audit/conn", fmt.Sprintf(`{"id":"900000031","conn_id":33,"ip":"203.0.113.7","action":"new","conn_audit_ref":"%s"}`, sid))
	if got := heartbeat(listed("33")); !same(got, 33) {
		t.Errorf("a 33rd connection: disconnect %v, want [33]", got)
	}

	// C-01, fix 1: a connection no report ever tied to a session is named once the grace has passed, while the
	// session's own are never named.
	all := alive(append(append([]string{}, full...), "33", "40")...)
	if got := heartbeat(listed("33", "40")); !same(got, 33) {
		t.Errorf("an untracked connection at first sight: %v, want [33]", got)
	}
	if got := later(all, remoteUnknownConnGrace+time.Second); !same(got, 33, 40) {
		t.Errorf("an untracked connection after the grace: %v, want [33 40]", got)
	}

	// The session ends, and the minute in which its connections are named at once has passed (C-02: every heartbeat
	// of that minute was refused). The module still lists them, so they are named once the grace has passed.
	mustDo(t, connsExec(ctx, m, `update remote_sessions set status = 'ended', ended_at = now() - interval '2 minutes',
		disconnect_until = now() - interval '1 minute', kick_until = now() - interval '1 minute' where id = $1::text::uuid`, sid))
	if got := heartbeat(listed()); len(got) != 0 {
		t.Errorf("right after the window: %v", got)
	}
	want := make([]int, remoteMaxConns)
	for i := range want {
		want[i] = i + 1
	}
	if got := later(alive(full...), remoteUnknownConnGrace+time.Second); !same(got, want...) {
		t.Errorf("after the grace: %v, want 1 to %d", got, remoteMaxConns)
	}

	// C-03: a kicked connection the module no longer lists leaves kick_conns, so the list holds only open ones.
	var kicked []string
	mustDo(t, a.DB.QueryRow(ctx, `select kick_conns from remote_sessions where id = $1::text::uuid`, sid).Scan(&kicked))
	if len(kicked) != 0 {
		t.Errorf("kick_conns after the module stopped listing 33: %v", kicked)
	}

	// The module restarted and numbers its connections from 1 again: the new session's connection 1 is never named,
	// although the ended session had a connection 1.
	var sid2 string
	mustDo(t, a.DB.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, module_id, conn_ids,
			armed_at, launched_at, connected_at, ttl_seconds)
		values($1, $2, $3, 'Conns tech', 'unattended', 'connected', '900000031', '{1}', now(), now(), now(), 120) returning id::text`,
		deviceID, clientID, userID).Scan(&sid2))
	mustDo(t, connsExec(ctx, m, `update remote_sessions set disconnect_until = now() + interval '1 minute' where id = $1::text::uuid`, sid))
	if got := later(alive("1"), 2*remoteUnknownConnGrace); len(got) == 0 || got[0] == 1 {
		t.Errorf("a live session's connection 1 was named, or nothing was: %v", got)
	}
}

func connsExec(ctx context.Context, m *module, sql string, args ...any) error {
	_, err := m.a.DB.Exec(ctx, sql, args...)
	return err
}
