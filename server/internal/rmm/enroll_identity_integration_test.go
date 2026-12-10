//go:build integration

// Computers that share a Windows machine ID, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'EnrollIdentity' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"kajigger/internal/auth"
)

func TestEnrollIdentity(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Enroll identity '||$1) returning id`, stamp).Scan(&clientID))
	token := "kjt_ident_" + stamp
	mustExec(t, ctx, a.DB, `insert into enrollment_tokens(name, token_prefix, token_hash, client_id) values('Identity test', 'kjt_ide', $1, $2)`,
		auth.HashToken(token), clientID)
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from enrollment_tokens where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})

	enroll := func(machine, host, serial string) int64 {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"token": token, "machine_id": machine, "hostname": host, "serial": serial, "os_family": "windows"})
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		mustDo(t, m.enroll(w, r))
		var out struct {
			DeviceID int64 `json:"device_id"`
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.DeviceID
	}
	seen := func(id int64, ago string) {
		t.Helper()
		mustExec(t, ctx, a.DB, `update devices set last_seen_at = now() - $2::text::interval where id = $1`, id, ago)
	}
	hostOf := func(id int64) string {
		t.Helper()
		var h string
		mustDo(t, a.DB.QueryRow(ctx, `select hostname from devices where id = $1`, id).Scan(&h))
		return h
	}

	// Two computers from one image, no serial numbers (the PTI case): the second gets its own record while the first's
	// agent is connected, and each finds its own record again from then on.
	guid := "clone-" + stamp
	first := enroll(guid, "MM-A", "")
	seen(first, "5 seconds")
	second := enroll(guid, "MM-B", "")
	if second == first {
		t.Fatal("a second computer with the same machine ID took the first one's record")
	}
	if h := hostOf(first); h != "MM-A" {
		t.Errorf("the first record's host name became %q", h)
	}
	seen(second, "5 seconds")
	for range 3 {
		if id := enroll(guid, "MM-A", ""); id != first {
			t.Fatalf("the first computer enrolled into %d, want %d", id, first)
		}
		if id := enroll(guid, "MM-B", ""); id != second {
			t.Fatalf("the second computer enrolled into %d, want %d", id, second)
		}
	}
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from devices where client_id = $1 and machine_id like $2||'%'`, clientID, guid).Scan(&n))
	if n != 2 {
		t.Errorf("%d records for two computers", n)
	}
	var msg, severity string
	mustDo(t, a.DB.QueryRow(ctx, `select message, severity from activities where device_id = $1 order by id limit 1`, second).Scan(&msg, &severity))
	if severity != "warning" || !strings.Contains(msg, "MM-B has the same Windows machine ID as MM-A") {
		t.Errorf("the split was logged as %s %q", severity, msg)
	}

	// A connected agent counts even when the last contact is not recorded yet.
	guid = "live-" + stamp
	live := enroll(guid, "LIVE-A", "")
	m.hub.add(&agentConn{deviceID: live, done: make(chan struct{})})
	if id := enroll(guid, "LIVE-B", ""); id == live {
		t.Error("a second computer took the record of a connected agent")
	}

	// Different serial numbers: another computer even when the first one is offline. Renamed later (the record's host
	// name follows inventory), it still finds its record.
	guid = "serial-" + stamp
	withSerial := enroll(guid, "SN-A", "AAA111")
	if id := enroll(guid, "SN-B", "BBB222"); id == withSerial {
		t.Error("a computer with another serial number took the record")
	} else {
		mustExec(t, ctx, a.DB, `update devices set hostname = 'SN-B-RENAMED' where id = $1`, id)
		if id2 := enroll(guid, "sn-b-renamed", "bbb222 "); id2 != id {
			t.Errorf("the second computer, renamed, enrolled into %d, want its record %d", id2, id)
		}
	}

	// The same computer: a reinstall while its agent is still connected, and a rename while offline, keep the record.
	guid = "same-" + stamp
	same := enroll(guid, "PC-1", "SER1")
	seen(same, "5 seconds")
	if id := enroll(guid, "pc-1", "SER1"); id != same {
		t.Errorf("a reinstall got record %d, want %d", id, same)
	}
	seen(same, "1 hour")
	if id := enroll(guid, "PC-1-NEW", "SER1"); id != same {
		t.Errorf("a renamed computer got record %d, want %d", id, same)
	}
	if h := hostOf(same); h != "PC-1-NEW" {
		t.Errorf("the renamed computer's record kept host name %q", h)
	}
	// Equal placeholder serial numbers do not make computers one, and a third copy does not take the second's record.
	guid = "placeholder-" + stamp
	ph := enroll(guid, "PH-A", "0123456789")
	seen(ph, "5 seconds")
	phB := enroll(guid, "PH-B", "0123456789")
	phC := enroll(guid, "PH-C", "0123456789")
	if phB == ph || phC == ph || phC == phB {
		t.Errorf("three computers with one placeholder serial number got records %d, %d, %d", ph, phB, phC)
	}
	if id := enroll(guid, "PH-B", "0123456789"); id != phB {
		t.Errorf("the second copy enrolled into %d, want %d", id, phB)
	}
}
