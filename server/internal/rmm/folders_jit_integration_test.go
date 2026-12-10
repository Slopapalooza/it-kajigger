//go:build integration

package rmm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// TestFolderMovesMarkAdminAccess: admin access rules and guardrails can be scoped to a folder, so every RMM change
// that moves a device to another folder marks its admin access policy for rebuilding and bumps its generation (review
// W1T3d3-L3): a bulk move, a single move, a folder moved to another parent (the devices under it), and a folder
// deleted with its devices moved up. Devices that do not move are not marked.
func TestFolderMovesMarkAdminAccess(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var c int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Folder JIT '||$1) returning id`, stamp).Scan(&c))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, c)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, c)
	})
	var root int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c).Scan(&root))
	call := func(handler func(http.ResponseWriter, *http.Request) error, method, id, body string) {
		t.Helper()
		r := adminRequest(method, "/", body)
		if id != "" {
			rc := chi.NewRouteContext()
			rc.URLParams.Add("id", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		}
		w := httptest.NewRecorder()
		if err := handler(w, r); err != nil {
			w.Code = statusOf(err)
		}
		if w.Code != 200 && w.Code != 201 {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body.String())
		}
	}
	folder := func(name string, parent int64) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
			c, parent, name).Scan(&id))
		return id
	}
	device := func(name string, folderID int64) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id)
			values($1, 'fjit-'||$2||'-'||$3, 'x', $2, 'approved', $4) returning id`, c, name, stamp, folderID).Scan(&id))
		_, err := a.DB.Exec(ctx, `insert into jit_brokers(device_id, public_key, key_id) values($1, decode(repeat('00', 32), 'hex'), $2)`, id, "fjit-"+itoa64(id))
		mustDo(t, err)
		return id
	}
	gens := func(ids ...int64) []int64 {
		t.Helper()
		out := make([]int64, len(ids))
		for i, id := range ids {
			mustDo(t, a.DB.QueryRow(ctx, `select policy_gen from jit_brokers where device_id = $1`, id).Scan(&out[i]))
		}
		return out
	}
	moved := func(what string, before, after []int64, want ...bool) {
		t.Helper()
		for i := range before {
			if (after[i] > before[i]) != want[i] {
				t.Errorf("%s: device %d generation %d -> %d, want marked %v", what, i, before[i], after[i], want[i])
			}
		}
	}
	fa, fb := folder("A "+stamp, root), folder("B "+stamp, root)
	fa1 := folder("A1 "+stamp, fa)
	fa2 := folder("A2 "+stamp, fa1)
	mover, stay, deep, deeper := device("mover", root), device("stay", root), device("deep", fa1), device("deeper", fa2)
	all := []int64{mover, stay, deep, deeper}

	before := gens(all...)
	call(m.moveDevicesToFolder, "POST", itoa64(fa), `{"device_ids":[`+itoa64(mover)+`]}`)
	moved("a bulk move", before, gens(all...), true, false, false, false)

	before = gens(all...)
	mustDo(t, m.moveDevice(ctx, mover, fb))
	moved("a single move", before, gens(all...), true, false, false, false)

	// The folder and every folder under it.
	before = gens(all...)
	call(m.updateFolder, "PATCH", itoa64(fa1), `{"parent_id":`+itoa64(fb)+`}`)
	moved("a folder moved to another parent", before, gens(all...), false, false, true, true)

	before = gens(all...)
	call(m.deleteFolder, "DELETE", itoa64(fa2), ``)
	moved("a folder deleted", before, gens(all...), false, false, false, true)

	// The device update (review W1T3d4-L1): a new folder marks, a new name does not.
	before = gens(all...)
	call(m.updateDevice, "PATCH", itoa64(stay), `{"folder_id":`+itoa64(fb)+`}`)
	moved("a device updated with a new folder", before, gens(all...), false, true, false, false)
	before = gens(all...)
	call(m.updateDevice, "PATCH", itoa64(stay), `{"display_name":"Renamed `+stamp+`"}`)
	moved("a device renamed", before, gens(all...), false, false, false, false)

	// Inventory (review W1T3d4-N4): is_virtual shapes which rules work offline, so a change marks; the same value does not.
	for i, v := range []string{"true", "true", "false"} {
		before = gens(all...)
		mustDo(t, m.ingestSystem(ctx, deep, []byte(`{"hostname":"deep","is_virtual":`+v+`}`)))
		moved("inventory is_virtual "+v, before, gens(all...), false, false, i != 1, false)
	}
}

// TestDeviceClientChangeEndsAdminAccess: a device moved to another client through PATCH /rmm/devices/{id} loses the
// admin access it held under the old one in the update's own transaction (jit.DeviceClientChanged): its waiting
// request is canceled with the flag device_client_changed, its lease is asked to end (its stored revoke reason is the
// phrase the device shows, not the code: review W1P3-N3), and its Technician Mode lease ends. A move to another folder
// of the same client, or a PATCH naming the client it already has, only marks it.
func TestDeviceClientChangeEndsAdminAccess(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var c1, c2 int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Move JIT A '||$1) returning id`, stamp).Scan(&c1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Move JIT B '||$1) returning id`, stamp).Scan(&c2))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = any($1)`, []int64{c1, c2})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{c1, c2})
	})
	var root, fa, dev, req int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c1).Scan(&root))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
		c1, root, "Move A "+stamp).Scan(&fa))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id)
		values($1, 'mjit-'||$2, 'x', 'mover', 'approved', $3) returning id`, c1, stamp, root).Scan(&dev))
	_, err := a.DB.Exec(ctx, `insert into jit_brokers(device_id, public_key, key_id) values($1, decode(repeat('00', 32), 'hex'), $2)`, dev, "mjit-"+itoa64(dev))
	mustDo(t, err)
	mustDo(t, a.DB.QueryRow(ctx, `insert into jit_requests(client_id, device_id, local_id, kind, route, fingerprint, expires_at, state)
		values($1, $2, 'MV1', 'app', 'managed_launch', 'mjit-'||$3, now() + interval '1 hour', 'awaiting_approval') returning id`, c1, dev, stamp).Scan(&req))
	leaseUID, tmUID := "mjit-lease-"+stamp, "mjit-tm-"+stamp
	_, err = a.DB.Exec(ctx, `insert into jit_leases(lease_uid, client_id, device_id, state) values($1, $2, $3, 'active')`, leaseUID, c1, dev)
	mustDo(t, err)
	// A lease already asked to end, urgently, ten minutes ago: it keeps when, why, and how it was first asked.
	_, err = a.DB.Exec(ctx, `insert into jit_leases(lease_uid, client_id, device_id, state, revoke_requested_at, revoke_reason, revoke_urgent)
		values($1, $2, $3, 'active', now() - interval '10 minutes', 'earlier', true)`, leaseUID+"-asked", c1, dev)
	mustDo(t, err)
	_, err = a.DB.Exec(ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, state, deadline, max_deadline)
		values($1, $2, $3, 'active', now() + interval '15 minutes', now() + interval '1 hour')`, tmUID, c1, dev)
	mustDo(t, err)
	patch := func(body string) {
		t.Helper()
		r := adminRequest("PATCH", "/", body)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", itoa64(dev))
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		if err := m.updateDevice(w, r); err != nil {
			w.Code = statusOf(err)
		}
		if w.Code != 200 {
			t.Fatalf("PATCH %s: %d %s", body, w.Code, w.Body.String())
		}
	}
	gen := func() (g int64) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select policy_gen from jit_brokers where device_id = $1`, dev).Scan(&g))
		return g
	}
	type held struct {
		request          string
		flagged, revoked bool
		techmode         string
	}
	now := func() (h held) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select r.state, 'device_client_changed' = any(r.flags),
				(select l.revoke_requested_at is not null and l.revoke_reason = 'this device was moved to another organization'
					and not l.revoke_urgent
					from jit_leases l where l.device_id = $1 and l.lease_uid = $3),
				(select t.state from jit_techmode_leases t where t.lease_uid = $4)
			from jit_requests r where r.id = $2`, dev, req, leaseUID, tmUID).Scan(&h.request, &h.flagged, &h.revoked, &h.techmode))
		return h
	}
	untouched := held{request: "awaiting_approval", techmode: "active"}
	for _, body := range []string{`{"folder_id":` + itoa64(fa) + `}`, `{"client_id":` + itoa64(c1) + `}`} {
		before := gen()
		patch(body)
		if h := now(); h != untouched || gen() <= before {
			t.Fatalf("PATCH %s within the client: %+v, generation %d -> %d", body, h, before, gen())
		}
	}
	before := gen()
	patch(`{"client_id":` + itoa64(c2) + `}`)
	if h := now(); h != (held{request: "canceled", flagged: true, revoked: true, techmode: "ended"}) || gen() <= before {
		t.Fatalf("PATCH to another client: %+v, generation %d -> %d", h, before, gen())
	}
	if n := func() (n int) {
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_reason = 'earlier'
			and revoke_urgent and revoke_requested_at < now() - interval '9 minutes'`, dev, leaseUID+"-asked").Scan(&n))
		return n
	}(); n != 1 {
		t.Fatal("a lease already asked to end lost when, why, or how it was first asked")
	}
	var client, folderClient int64
	mustDo(t, a.DB.QueryRow(ctx, `select d.client_id, f.client_id from devices d join device_folders f on f.id = d.folder_id where d.id = $1`, dev).
		Scan(&client, &folderClient))
	if client != c2 || folderClient != c2 {
		t.Fatalf("the moved device: client %d, folder of client %d, want %d", client, folderClient, c2)
	}
}

// TestDeviceFolderCheckedUnderLock (review W1P3-N4): the folder a device is put in is checked against its client inside
// the update's transaction, under the device's row lock. A PATCH of the folder, or a bulk move, that waits on a move
// of the device to another client is refused once that move commits, instead of leaving the device in a folder of the
// client it left. A PATCH that names a client and a folder checks the folder against the new client.
func TestDeviceFolderCheckedUnderLock(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var c1, c2 int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Lock A '||$1) returning id`, stamp).Scan(&c1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Lock B '||$1) returning id`, stamp).Scan(&c2))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = any($1)`, []int64{c1, c2})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{c1, c2})
	})
	var root1, root2, fa, fb, dev int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c1).Scan(&root1))
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c2).Scan(&root2))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
		c1, root1, "Lock A "+stamp).Scan(&fa))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
		c2, root2, "Lock B "+stamp).Scan(&fb))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id)
		values($1, 'lock-'||$2, 'x', 'locked', 'approved', $3) returning id`, c1, stamp, root1).Scan(&dev))
	patch := func(body string) (int, string) {
		r := adminRequest("PATCH", "/", body)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", itoa64(dev))
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		if err := m.updateDevice(w, r); err != nil {
			return statusOf(err), err.Error()
		}
		return w.Code, w.Body.String()
	}
	where := func() (client, folder int64) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select client_id, folder_id from devices where id = $1`, dev).Scan(&client, &folder))
		return
	}
	// raced runs change while another transaction holds the device's row and moves it to client to (folder at): change
	// must be waiting on that lock before the move commits.
	raced := func(to, at int64, change func() error) error {
		t.Helper()
		tx, err := a.DB.Begin(ctx)
		mustDo(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		var pid int32
		mustDo(t, tx.QueryRow(ctx, `select pg_backend_pid()`).Scan(&pid))
		_, err = tx.Exec(ctx, `update devices set client_id = $2, folder_id = $3 where id = $1`, dev, to, at)
		mustDo(t, err)
		done := make(chan error, 1)
		go func() { done <- change() }()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var waiting int
			mustDo(t, a.DB.QueryRow(ctx, `select count(*) from pg_stat_activity s where $1 = any(pg_blocking_pids(s.pid))`, pid).Scan(&waiting))
			if waiting > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the change never waited on the device's row lock")
			}
			time.Sleep(20 * time.Millisecond)
		}
		mustDo(t, tx.Commit(ctx))
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("the change did not finish after the move committed")
			return nil
		}
	}

	// A PATCH of the folder to one of client A, waiting on a move to client B.
	var code int
	var body string
	err := raced(c2, root2, func() error {
		code, body = patch(`{"folder_id":` + itoa64(fa) + `}`)
		return nil
	})
	mustDo(t, err)
	if client, folder := where(); code != 400 || client != c2 || folder != root2 {
		t.Fatalf("a folder PATCH that waited on a move to another client: %d %s, device in client %d folder %d", code, body, client, folder)
	}

	// A bulk move to a folder of client B, waiting on a move back to client A: refused by the folder check, not by the
	// database's (client_id, folder_id) key (devices_folder_fk), which would also refuse it, with an error of its own.
	err = raced(c1, root1, func() error { return m.moveDevice(context.Background(), dev, fb) })
	if client, folder := where(); err == nil || err.Error() != "that folder belongs to another client" || client != c1 || folder != root1 {
		t.Fatalf("a bulk move that waited on a move to another client: %v, device in client %d folder %d", err, client, folder)
	}

	// A PATCH of client and folder checks the folder against the new client.
	if code, body := patch(`{"client_id":` + itoa64(c2) + `,"folder_id":` + itoa64(fa) + `}`); code != 400 {
		t.Fatalf("a move to client B into a folder of client A: %d %s", code, body)
	}
	if code, body := patch(`{"client_id":` + itoa64(c2) + `,"folder_id":` + itoa64(fb) + `}`); code != 200 {
		t.Fatalf("a move to client B into its folder: %d %s", code, body)
	}
	if client, folder := where(); client != c2 || folder != fb {
		t.Fatalf("after the move to client B: client %d folder %d", client, folder)
	}
	// A PATCH of the folder alone checks it against the client the device has.
	if code, body := patch(`{"folder_id":` + itoa64(fa) + `}`); code != 400 {
		t.Fatalf("a folder of the old client after the move: %d %s", code, body)
	}
	if code, body := patch(`{"client_id":` + itoa64(c1) + `}`); code != 200 {
		t.Fatalf("a move back to client A: %d %s", code, body)
	}
	if client, folder := where(); client != c1 || folder != root1 {
		t.Fatalf("after the move back to client A, not placed: client %d folder %d", client, folder)
	}
}

// TestDeviceMoveLocksBesideJIT (review W1M-L1): a JIT path holds a device's broker row and then inserts a row that
// references the device, which takes a key-share lock on the device's row. A folder change (PATCH or bulk move) holds
// the device's row and then marks the device, which waits for the broker row: it must lock the device's row no more
// strongly than FOR NO KEY UPDATE, so the JIT insert does not wait at all (here it may wait 300 ms at most, well under
// the deadlock check). A client change must hold FOR UPDATE: the cycle is real, PostgreSQL fails the change (it waited
// first, so it checks first), and the change is retried once, after the JIT side commits; the retry then ends what the
// JIT side stored under the old client. Deleting the device has the client change's shape (review W1M2-N2): the
// strong lock, then the broker row through the cascade; it is retried the same way, and the retry deletes what the JIT
// side stored with the device.
func TestDeviceMoveLocksBesideJIT(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var c1, c2 int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Cycle A '||$1) returning id`, stamp).Scan(&c1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Cycle B '||$1) returning id`, stamp).Scan(&c2))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = any($1)`, []int64{c1, c2})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{c1, c2})
	})
	var root1, fa, fa2, dev int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c1).Scan(&root1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
		c1, root1, "Cycle A1 "+stamp).Scan(&fa))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', $3) returning id`,
		c1, root1, "Cycle A2 "+stamp).Scan(&fa2))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id)
		values($1, 'cycle-'||$2, 'x', 'cycled', 'approved', $3) returning id`, c1, stamp, root1).Scan(&dev))
	_, err := a.DB.Exec(ctx, `insert into jit_brokers(device_id, public_key, key_id) values($1, decode(repeat('00', 32), 'hex'), $2)`, dev, "cjit-"+itoa64(dev))
	mustDo(t, err)
	patch := func(body string) (int, string) {
		r := adminRequest("PATCH", "/", body)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", itoa64(dev))
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		if err := m.updateDevice(w, r); err != nil {
			return statusOf(err), err.Error()
		}
		return w.Code, w.Body.String()
	}
	where := func() (client, folder int64) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select client_id, folder_id from devices where id = $1`, dev).Scan(&client, &folder))
		return
	}
	// beside runs change while a transaction plays the JIT side: it holds the broker row until change waits on it,
	// then inserts a Technician Mode lease of client c1 for the device (lockTimeout: how long that insert may wait for
	// a lock, "" for no limit), then commits. It returns the insert's error and change's.
	beside := func(lockTimeout string, change func() error) (lease string, insertErr, changeErr error) {
		t.Helper()
		tx, err := a.DB.Begin(ctx)
		mustDo(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		var pid int32
		mustDo(t, tx.QueryRow(ctx, `select pg_backend_pid()`).Scan(&pid))
		_, err = tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, dev)
		mustDo(t, err)
		done := make(chan error, 1)
		go func() { done <- change() }()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var waiting int
			mustDo(t, a.DB.QueryRow(ctx, `select count(*) from pg_stat_activity s where $1 = any(pg_blocking_pids(s.pid))`, pid).Scan(&waiting))
			if waiting > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the change never waited on the broker row")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if lockTimeout != "" {
			_, err = tx.Exec(ctx, `select set_config('lock_timeout', $1, true)`, lockTimeout)
			mustDo(t, err)
		}
		lease = "cycle-" + stamp + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		_, insertErr = tx.Exec(ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, state, deadline, max_deadline)
			values($1, $2, $3, 'active', now() + interval '15 minutes', now() + interval '1 hour')`, lease, c1, dev)
		if insertErr == nil {
			mustDo(t, tx.Commit(ctx))
		} else {
			_ = tx.Rollback(ctx)
		}
		select {
		case changeErr = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the change did not finish after the JIT side ended")
		}
		return lease, insertErr, changeErr
	}

	// A folder PATCH: the JIT insert does not wait for it.
	var code int
	var body string
	_, insErr, _ := beside("300ms", func() error { code, body = patch(`{"folder_id":` + itoa64(fa) + `}`); return nil })
	if insErr != nil || code != 200 {
		t.Fatalf("a folder PATCH beside a JIT insert: insert %v, PATCH %d %s", insErr, code, body)
	}
	if client, folder := where(); client != c1 || folder != fa {
		t.Fatalf("after the folder PATCH: client %d folder %d", client, folder)
	}

	// A bulk move: the same.
	_, insErr, moveErr := beside("300ms", func() error { return m.moveDevice(context.Background(), dev, fa2) })
	if insErr != nil || moveErr != nil {
		t.Fatalf("a bulk move beside a JIT insert: insert %v, move %v", insErr, moveErr)
	}
	if client, folder := where(); client != c1 || folder != fa2 {
		t.Fatalf("after the bulk move: client %d folder %d", client, folder)
	}

	// A client change: the deadlock, then the retry, which ends the Technician Mode lease the JIT side stored.
	lease, insErr, _ := beside("", func() error { code, body = patch(`{"client_id":` + itoa64(c2) + `}`); return nil })
	if insErr != nil {
		t.Fatalf("the JIT side lost the deadlock (the test did not force the order it needs): %v", insErr)
	}
	if code != 200 {
		t.Fatalf("a client change beside a JIT insert: %d %s", code, body)
	}
	if client, _ := where(); client != c2 {
		t.Fatalf("after the client change: client %d", client)
	}
	var ended int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jit_techmode_leases where lease_uid = $1 and state = 'ended'
		and end_reason = 'device_client_changed'`, lease).Scan(&ended))
	if ended != 1 {
		t.Fatal("the retried client change did not end the Technician Mode lease stored beside it")
	}

	// A delete: the deadlock, then the retry, which deletes the device with what the JIT side stored.
	lease, insErr, _ = beside("", func() error {
		r := adminRequest("DELETE", "/", "")
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", itoa64(dev))
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		if err := m.deleteDevice(w, r); err != nil {
			code, body = statusOf(err), err.Error()
		} else {
			code, body = w.Code, w.Body.String()
		}
		return nil
	})
	if insErr != nil {
		t.Fatalf("the JIT side lost the deadlock with the delete (the test did not force the order it needs): %v", insErr)
	}
	var left int
	mustDo(t, a.DB.QueryRow(ctx, `select (select count(*) from devices where id = $1) + (select count(*) from jit_techmode_leases
		where lease_uid = $2)`, dev, lease).Scan(&left))
	if code != 200 || left != 0 {
		t.Fatalf("a delete beside a JIT insert: %d %s, %d rows left", code, body, left)
	}
}
