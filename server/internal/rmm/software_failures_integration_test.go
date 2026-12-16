//go:build integration

// Failed Chocolatey installs, against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'SoftwareFailures' -v
package rmm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestSoftwareFailures: a package's last install or uninstall job that failed is listed while the package is still
// missing (or still there), with its reason; a later success, the package showing up anyway, or two weeks without a
// try take it off the list. A failed policy install raises no alert, and the alerts such installs raised before are
// resolved at startup.
func TestSoftwareFailures(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'swf-'||$2, 'x', 'SWF-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	tooMany := "Failures\n - notepadplusplus (exited 1) - not installed:\n Error downloading: 429 (Too Many Requests).\n"
	job := func(kind, pkg, name, status, output, age string) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, status, error, output, created_at, finished_at)
			values($1, $2, $3, jsonb_build_object('package', $4::text), 'policy', $5, case when $5 = 'success' then null else 'exit code 1' end, $6,
				now() - $7::text::interval, now() - $7::text::interval) returning id`, deviceID, kind, name, pkg, status, output, age).Scan(&id))
		return id
	}
	job("software_install", "notepadplusplus", "Install Notepad++", "failed", "", "2 days")
	npp := job("software_install", "notepadplusplus", "Install Notepad++", "failed", tooMany, "1 hour")
	job("software_install", "googlechrome", "Install Google Chrome", "failed", "", "3 hours")
	job("software_install", "googlechrome", "Install Google Chrome", "success", "", "2 hours")
	job("software_install", "7zip", "Install 7-Zip", "failed", "", "1 hour")
	mustExec(t, ctx, a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, '7zip', '26.6.0', 'choco', '7zip'),
		($1, 'vlc', '3.0.22', 'choco', 'vlc')`, deviceID)
	vlc := job("software_uninstall", "vlc", "Uninstall VLC", "failed", "", "30 minutes")
	job("software_install", "firefox", "Install Mozilla Firefox", "failed", "", "20 days")

	list, err := m.softwareFailures(ctx, 0, deviceID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range list {
		got = append(got, f.Action+" "+f.Package+" "+f.Name)
	}
	if strings.Join(got, ", ") != "install notepadplusplus Notepad++, uninstall vlc VLC" {
		t.Fatalf("failures: %v", got)
	}
	if list[0].JobID != npp || !strings.Contains(list[0].Reason, "HTTP 429") || list[0].Source != "policy" || list[1].JobID != vlc {
		t.Errorf("failures: %+v", list)
	}
	// Scoped to the technician's clients.
	if list, err := m.softwareFailures(ctx, 0, deviceID, []int64{-1}); err != nil || len(list) != 0 {
		t.Errorf("out of scope: %v %v", list, err)
	}

	// A failed policy install raises no alert; one raised before is resolved at startup.
	m.afterJob(ctx, deviceID, npp, "software_install", "Install Notepad++", "policy", "failed", strPtr("exit code 1"), nil, nil)
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and kind = 'software_failed' and status <> 'resolved'`, deviceID).Scan(&n))
	if n != 0 {
		t.Errorf("%d alert(s) for a failed install", n)
	}
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "software:software_install:Install Notepad++", Kind: "software_failed",
		Severity: "minor", Title: "Install Notepad++ failed", Message: "exit code 1"})
	m.resolveOldSoftwareAlerts(ctx)
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and kind = 'software_failed' and status <> 'resolved'`, deviceID).Scan(&n))
	if n != 0 {
		t.Errorf("%d old install alert(s) still open", n)
	}
}

// TestSoftwareReplaceFailures: a replace that removed the old program and then failed to install the package is
// listed (with what it removed, the reason, and the package that fixes Chocolatey's out-of-step packages) until the
// package is installed, a later install decides instead, or someone clears it, which is audited and not repeatable.
func TestSoftwareReplaceFailures(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'swr-'||$2, 'x', 'SWR-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	outOfStep := "Failures\n - winscp - Unable to resolve dependency: Unable to resolve dependencies. 'notepadplusplus.install 8.9.7' is not compatible with " +
		"'notepadplusplus 8.8.9 constraint: notepadplusplus.install (= 8.8.9)'.\n"
	job := func(kind, pkg, name, status, age string, remove string) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, status, error, output, created_at, finished_at)
			values($1, $2, $3, jsonb_build_object('package', $4::text) || case when $7 = '' then '{}'::jsonb else jsonb_build_object('remove', $7::text::jsonb) end, 'manual', $5,
				case when $5 = 'success' then null else 'exit code 1' end, $8, now() - $6::text::interval, now() - $6::text::interval) returning id`,
			deviceID, kind, name, pkg, status, age, remove, outOfStep).Scan(&id))
		return id
	}
	winscp := job("software_replace", "winscp", "Replace with Chocolatey: winscp", "failed", "2 hours", `[{"name":"WinSCP 5.11.1","version":"5.11.1"}]`)
	// A replace, then an install of the same package: the install decides.
	job("software_replace", "putty", "Replace with Chocolatey: putty", "failed", "3 hours", `[{"name":"PuTTY release 0.76 (64-bit)","version":"0.76.0.0"}]`)
	job("software_install", "putty", "Install putty", "success", "1 hour", "")
	// A replace whose package is installed after all is not a failure.
	job("software_replace", "7zip", "Replace with Chocolatey: 7zip", "failed", "1 hour", `[{"name":"7-Zip 19.00","version":"19.00"}]`)
	mustExec(t, ctx, a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, '7zip', '26.6.0', 'choco', '7zip')`, deviceID)

	list, err := m.softwareFailures(ctx, 0, deviceID, nil)
	mustDo(t, err)
	if len(list) != 1 {
		t.Fatalf("failures: %+v", list)
	}
	f := list[0]
	if f.Action != "replace" || f.Package != "winscp" || f.Name != "WinSCP" || f.JobID != winscp || len(f.Removed) != 1 || f.Removed[0] != "WinSCP 5.11.1" ||
		f.FixPackage == nil || *f.FixPackage != "notepadplusplus" || !strings.Contains(f.Reason, "out of step") {
		t.Errorf("replace failure: %+v", f)
	}

	user := &auth.User{ID: userID, Name: "Clear test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Post("/devices/{id}/software/failures/clear", httpx.H(m.clearSoftwareFailure))
	clear := func(body string) int {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", fmt.Sprintf("/devices/%d/software/failures/clear", deviceID), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(rec, req)
		return rec.Code
	}
	if st := clear(`{}`); st != 400 {
		t.Errorf("no job: %d", st)
	}
	var ok int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from jobs where device_id = $1 and status = 'success' limit 1`, deviceID).Scan(&ok))
	if st := clear(fmt.Sprintf(`{"job_id":%d}`, ok)); st != 404 {
		t.Errorf("a job that succeeded: %d", st)
	}
	if st := clear(fmt.Sprintf(`{"job_id":%d}`, winscp)); st != 200 {
		t.Fatalf("clear: %d", st)
	}
	if st := clear(fmt.Sprintf(`{"job_id":%d}`, winscp)); st != 404 {
		t.Errorf("clear twice: %d", st)
	}
	if list, err := m.softwareFailures(ctx, 0, deviceID, nil); err != nil || len(list) != 0 {
		t.Errorf("after clear: %+v %v", list, err)
	}
	var by *int64
	mustDo(t, a.DB.QueryRow(ctx, `select failure_cleared_by from jobs where id = $1`, winscp).Scan(&by))
	if by == nil || *by != userID {
		t.Errorf("cleared by: %v", by)
	}
	// A new try that fails is listed again.
	job("software_install", "winscp", "Install winscp", "failed", "1 minute", "")
	if list, err := m.softwareFailures(ctx, 0, deviceID, nil); err != nil || len(list) != 1 || list[0].Action != "install" {
		t.Errorf("after a new failure: %+v %v", list, err)
	}
}
