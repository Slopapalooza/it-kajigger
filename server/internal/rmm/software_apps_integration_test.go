//go:build integration

// One row per app, duplicates, and Replace with Chocolatey, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'SoftwareReplace' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestSoftwareReplace: a device with two 7-Zip installs and the 7zip package lists one 7-Zip row with the old install
// as a duplicate; the fleet list names the device; Replace accepts only that app's programs, needs agent 0.1.34, and
// queues a software_replace job that reinstalls the package.
func TestSoftwareReplace(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	if err := m.seedChocoCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	var clientID, userID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, agent_version)
		values($1, 'swr-'||$2, 'x', 'SWR-'||$2, 'approved', '0.1.34') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from audit_log where entity_type = 'device' and entity_id = $1::bigint::text`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	for _, s := range [][4]string{
		{"7-Zip 19.00 (x64 edition)", "19.00.00.0", "registry", ""},
		{"7-Zip 26.06 (x64)", "26.06", "registry", ""},
		{"7zip", "26.6.0", "choco", "7zip"},
		{"7zip.install", "26.6.0", "choco", "7zip.install"},
		{"Mozilla Firefox (x64 en-US)", "146.0", "registry", ""},
	} {
		mustExec(t, ctx, a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, $2, $3, $4, nullif($5, ''))`,
			deviceID, s[0], s[1], s[2], s[3])
	}

	user := &auth.User{ID: userID, Name: "Replace test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/devices/{id}/software", httpx.H(m.deviceSoftware))
	r.Post("/devices/{id}/software/replace", httpx.H(m.replaceSoftware))
	r.Get("/software/duplicates", httpx.H(m.softwareDuplicates))
	call := func(method, path, body string) (int, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	base := "/devices/" + itoa64(deviceID)

	// The device's list: one 7-Zip row, managed, with the old install as its duplicate.
	st, body := call("GET", base+"/software", "")
	var list struct {
		Items []swApp `json:"items"`
	}
	if st != 200 || json.Unmarshal(body, &list) != nil {
		t.Fatalf("software: %d %s", st, body)
	}
	var names []string
	var zip *swApp
	for i, it := range list.Items {
		names = append(names, it.Name)
		if it.Name == "7-Zip 26.06 (x64)" {
			zip = &list.Items[i]
		}
	}
	if strings.Join(names, ", ") != "7-Zip 26.06 (x64), Mozilla Firefox (x64 en-US)" || zip == nil {
		t.Fatalf("rows: %v", names)
	}
	if !zip.Managed || zip.packageID() != "7zip" || labels(zip.Duplicates) != "7-Zip 19.00 (x64 edition) 19.00.00.0" || zip.Replace == nil || !zip.Replace.Force {
		t.Errorf("7-Zip row: %s", body)
	}
	if st, body := call("GET", base+"/software?q=19.00", ""); st != 200 || !strings.Contains(string(body), `"total":1`) {
		t.Errorf("search: %d %s", st, body)
	}

	// The fleet list names the device under 7zip.
	st, body = call("GET", "/software/duplicates", "")
	var dups struct {
		Items []swDuplicate `json:"items"`
	}
	if st != 200 || json.Unmarshal(body, &dups) != nil {
		t.Fatalf("duplicates: %d %s", st, body)
	}
	found := false
	for _, d := range dups.Items {
		for _, dev := range d.Devices {
			if dev.DeviceID == deviceID {
				found = d.Package == "7zip" && d.Name == "7-Zip" && dev.Managed && labels(dev.Replace.Remove) == "7-Zip 19.00 (x64 edition) 19.00.00.0"
			}
		}
	}
	if !found {
		t.Errorf("duplicates miss the device: %s", body)
	}

	// Replace takes only the app's own programs.
	for _, c := range []struct{ body, want string }{
		{`{"package":"7zip","remove":[]}`, "at least one program"},
		{`{"package":"7zip","remove":[{"name":"Mozilla Firefox (x64 en-US)","version":"146.0"}]}`, "is not an install of 7zip"},
		{`{"package":"7zip","remove":[{"name":"7-Zip 19.00 (x64 edition)","version":"19.0"}]}`, "is not an install of 7zip"},
		{`{"package":"googlechrome","remove":[{"name":"7-Zip 19.00 (x64 edition)","version":"19.00.00.0"}]}`, "nothing on this device"},
		{`{"package":"7zip; rm","remove":[{"name":"x"}]}`, "package must be"},
	} {
		if st, body := call("POST", base+"/software/replace", c.body); st != 400 || !strings.Contains(string(body), c.want) {
			t.Errorf("%s: %d %s", c.body, st, body)
		}
	}
	// An agent before 0.1.34 cannot run the job.
	mustExec(t, ctx, a.DB, `update devices set agent_version = '0.1.33' where id = $1`, deviceID)
	if st, body := call("POST", base+"/software/replace", `{"package":"7zip","remove":[{"name":"7-Zip 19.00 (x64 edition)","version":"19.00.00.0"}]}`); st != 400 || !strings.Contains(string(body), "0.1.34") {
		t.Errorf("old agent: %d %s", st, body)
	}
	mustExec(t, ctx, a.DB, `update devices set agent_version = '0.1.34' where id = $1`, deviceID)
	st, body = call("POST", base+"/software/replace", `{"package":"7ZIP","remove":[{"name":"7-Zip 19.00 (x64 edition)","version":"19.00.00.0"}]}`)
	if st != 200 {
		t.Fatalf("replace: %d %s", st, body)
	}
	var kind, name, payload string
	mustDo(t, a.DB.QueryRow(ctx, `select kind, name, payload::text from jobs where device_id = $1 order by id desc limit 1`, deviceID).Scan(&kind, &name, &payload))
	if kind != "software_replace" || name != "Replace with Chocolatey: 7zip" {
		t.Errorf("job: %s %s", kind, name)
	}
	var p SoftwareReplaceJob
	mustDo(t, json.Unmarshal([]byte(payload), &p))
	if p.Package != "7zip" || !p.Force || len(p.Remove) != 1 || p.Remove[0].Name != "7-Zip 19.00 (x64 edition)" || *p.Remove[0].Version != "19.00.00.0" {
		t.Errorf("payload: %s", payload)
	}
	var summary string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where entity_type = 'device' and entity_id = $1::bigint::text order by id desc limit 1`, deviceID).Scan(&summary))
	if !strings.Contains(summary, "remove 7-Zip 19.00 (x64 edition) 19.00.00.0, then install 7zip") {
		t.Errorf("audit: %s", summary)
	}
}

// SoftwareReplaceJob is the software_replace payload as the agent reads it.
type SoftwareReplaceJob struct {
	Package string      `json:"package"`
	Remove  []swProgram `json:"remove"`
	Force   bool        `json:"force"`
}
