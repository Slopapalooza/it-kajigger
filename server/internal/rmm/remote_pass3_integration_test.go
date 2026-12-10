//go:build integration

// ITKJ Remote security review (pass 3), against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteReview' -v
package rmm

import (
	"context"
	"net/http/httptest"
	"strconv"
	"time"
	"testing"

	"github.com/go-chi/chi/v5"
)

// no_answer (lab run of 2026-12-06, finding 5): a launched session that no connection has reached for 30 seconds says
// so; one that is younger, one a connection reached, and sessions in any other status do not.
func TestRemoteReviewNoAnswer(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	set := func(status, launchedAgo, peerIP, conns string) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update remote_sessions set status = $2, launched_at = now() - $3::text::interval,
				peer_ip = nullif($4, ''), conn_ids = $5::text::text[] where id = $1::text::uuid`, f.sidA, status, launchedAgo, peerIP, conns)
		mustDo(t, err)
	}
	cases := []struct {
		status, launchedAgo, peerIP, conns string
		want                               bool
	}{
		{"launched", "40 seconds", "", "{}", true},
		{"launched", "10 seconds", "", "{}", false},
		{"launched", "40 seconds", "192.0.2.7", "{}", false}, // a connection arrived: waiting at the Accept prompt or signing in
		{"launched", "40 seconds", "", "{3}", false},
		{"armed", "40 seconds", "", "{}", false},
		{"expired", "40 seconds", "", "{}", false},
		{"connected", "40 seconds", "192.0.2.7", "{3}", false},
	}
	for _, c := range cases {
		set(c.status, c.launchedAgo, c.peerIP, c.conns)
		row, err := m.remoteSession(ctx, f.sidA)
		mustDo(t, err)
		if got, _ := row["no_answer"].(bool); got != c.want {
			t.Errorf("%+v: no_answer = %v, want %v", c, row["no_answer"], c.want)
		}
		if _, leaked := row["password_enc"]; leaked {
			t.Fatal("the session row carries password_enc")
		}
	}
}

// Rolling the module back (review pass 3): deleting the module build in use while an older one remains must leave the
// devices that installed it allowed to go back (allow_downgrade); before, the deleted row was gone, nothing ever marked a
// build inactive, and those devices refused the older package and every later remote access setting with it.
func TestRemoteReviewModuleRollback(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	osName := "pass3test" + stamp
	release := func(version string) int64 {
		t.Helper()
		var id int64
		mustDo(t, m.a.DB.QueryRow(ctx, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size)
			values($1, $2, 'x86_64', 'remote', 'pass3-missing-'||$1, repeat('a', 64), 1) returning id`, version, osName).Scan(&id))
		return id
	}
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `delete from agent_releases where os = $1`, osName)
	})
	published := func() remotePackage {
		t.Helper()
		ri, err := m.readRemoteInstance(ctx)
		mustDo(t, err)
		p, ok := ri.packageFor("remote", osName, "x86_64")
		if !ok {
			t.Fatal("no module package published")
		}
		return p
	}
	del := func(id int64) bool {
		t.Helper()
		r := adminRequest("DELETE", "/", "")
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", strconv.FormatInt(id, 10))
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		mustDo(t, m.deleteRelease(w, r))
		var active *bool
		err := m.a.DB.QueryRow(ctx, `select active from agent_releases where id = $1`, id).Scan(&active)
		return err == nil
	}

	older := release("1.5.3-itkj.7")
	mustDo(t, func() error {
		_, err := m.a.DB.Exec(ctx, `update agent_releases set created_at = now() - interval '1 day' where id = $1`, older)
		return err
	}())
	newer := release("1.5.3-itkj.8")
	if p := published(); p.Version != "1.5.3-itkj.8" || p.Withdrawn {
		t.Fatalf("published %s, withdrawn %v; want 1.5.3-itkj.8, an ordinary upgrade", p.Version, p.Withdrawn)
	}
	// Deleting the build in use while itkj.7 remains withdraws it: the entry stays, inactive.
	if !del(newer) {
		t.Fatal("the withdrawn build's entry was deleted")
	}
	if p := published(); p.Version != "1.5.3-itkj.7" || !p.Withdrawn {
		t.Fatalf("published %s, withdrawn %v; want 1.5.3-itkj.7 with allow_downgrade", p.Version, p.Withdrawn)
	}
	sec := map[string]any{}
	ri, err := m.readRemoteInstance(ctx)
	mustDo(t, err)
	applyRemoteSection(map[string]any{}, sec, remotePolicy{Enabled: true}, ri, osName, "x86_64")
	if pkg, _ := sec["package"].(map[string]any); pkg["allow_downgrade"] != true {
		t.Fatalf("policy package %v lacks allow_downgrade", sec["package"])
	}
	// Deleting the inactive entry again removes it for good, and the older build is an ordinary one again.
	if del(newer) {
		t.Fatal("a second delete kept the entry")
	}
	if p := published(); p.Withdrawn {
		t.Fatal("still withdrawn after the newer entry was removed")
	}
	// An older build uploaded after a newer one that is still active is a step back too.
	release("1.5.3-itkj.9")
	mustDo(t, func() error {
		_, err := m.a.DB.Exec(ctx, `update agent_releases set created_at = now() where id = $1`, older)
		return err
	}())
	if p := published(); p.Version != "1.5.3-itkj.7" || !p.Withdrawn {
		t.Fatalf("published %s, withdrawn %v; want 1.5.3-itkj.7 with allow_downgrade", p.Version, p.Withdrawn)
	}
	// The last build of a platform is deleted outright.
	_, _ = m.a.DB.Exec(ctx, `delete from agent_releases where os = $1 and id <> $2`, osName, older)
	if del(older) {
		t.Fatal("the only build was kept")
	}
}

// devices_pending: what to wait for after turning the device token check off, before rolling the rendezvous server
// back. A device counts until it reports the module configured after the last change.
func TestRemoteReviewDevicesPending(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	f := newRemoteReviewFixture(t, ctx, m, stamp)
	report := func(device int64, configured bool, ago string) {
		t.Helper()
		_, err := m.a.DB.Exec(ctx, `update devices set remote = remote || jsonb_build_object('configured', $2::bool),
			remote_reported_at = now() - $3::text::interval where id = $1`, device, configured, ago)
		mustDo(t, err)
	}
	count := func(since *time.Time) int {
		t.Helper()
		n, offline, err := m.remoteDevicesPending(ctx, since)
		mustDo(t, err)
		if offline > n {
			t.Fatalf("offline %d > pending %d", offline, n)
		}
		return n
	}
	report(f.deviceA, true, "0 seconds")
	report(f.deviceB, true, "0 seconds")
	base := count(nil)
	report(f.deviceA, false, "0 seconds")
	if got := count(nil); got != base+1 {
		t.Fatalf("a device that is not configured: pending %d, want %d", got, base+1)
	}
	report(f.deviceA, true, "2 minutes")
	changed := time.Now().Add(-time.Minute)
	withChange := count(&changed)
	report(f.deviceA, true, "0 seconds")
	if got := count(&changed); got != withChange-1 {
		t.Fatalf("a device that reported after the change: pending %d, want %d", got, withChange-1)
	}
}
