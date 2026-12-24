//go:build integration

package rmm

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestFileLibrary drives the file library end to end: chunked uploads (offsets, the vendor's hash), files and versions
// (unique names, archives that may or may not be unpacked, keeping five versions), scope (which clients' devices get a
// file, in the policy section, script jobs, Send now, and the agent's download), what an agent reports, where a file is
// used and refusing to delete it then, the IT folder setting, and what a technician limited to one client sees.
func TestFileLibrary(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	if err := db.Migrate(ctx, testApp.DB); err != nil {
		t.Fatal(err)
	}
	cfg := *testApp.Cfg
	cfg.DataDir = t.TempDir()
	a := &app.App{Cfg: &cfg, DB: testApp.DB, Vault: testApp.Vault}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	var clientA, clientB int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Library A '||$1) returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Library B '||$1) returning id`, stamp).Scan(&clientB))
	newDevice := func(client int64, name, version string) (int64, string) {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
			values($1, 'fl-'||$2||$3, 'x', $3, 'approved', true, $4, 'windows') returning id`, client, stamp, name, version).Scan(&id))
		key := fmt.Sprintf("kjd_%d_%s", id, strings.Repeat("k", 43))
		mustExec(t, ctx, a.DB, `update devices set agent_key_hash = $2 where id = $1`, id, auth.HashToken(key))
		return id, key
	}
	devA, keyA := newDevice(clientA, "FL-A-"+stamp, "0.1.38")
	devB, keyB := newDevice(clientB, "FL-B-"+stamp, "0.1.38")
	devOld, _ := newDevice(clientA, "FL-OLD-"+stamp, "0.1.37")
	connA := &agentConn{deviceID: devA, clientID: clientA, approved: true, version: "0.1.38", caps: map[string]bool{"file_library": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(connA)

	var savedFolder []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'it_folder'`).Scan(&savedFolder)
	var scriptID, policyID int64
	t.Cleanup(func() {
		ctx := context.Background()
		if savedFolder != nil {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1::text::jsonb where key = 'it_folder'`, string(savedFolder))
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = 'it_folder'`)
		}
		for _, d := range []int64{devA, devB, devOld} {
			_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = $1`, d)
			_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, d)
			_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, d)
		}
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from scripts where id = $1`, scriptID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'library_file' and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from library_files where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from library_uploads where name like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = any($1)`, []int64{clientA, clientB})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})

	admin := &auth.User{ID: userID, Name: "Library test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	limited := &auth.User{ID: userID, Name: "Limited", Perms: map[string]bool{"devices.view": true, "devices.run": true}, ClientIDs: []int64{clientB}}
	who := admin
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), who)))
		})
	})
	r.Route("/library", m.mountLibrary)
	r.Get("/devices/{id}/library", httpx.H(m.deviceLibrary))
	r.Get("/it-folder", httpx.H(m.getITFolder))
	r.Put("/it-folder", httpx.H(m.putITFolder))
	r.Put("/clients/{id}/it-folder", httpx.H(m.putClientITFolder))
	r.Post("/devices/{id}/run", httpx.H(m.runOnDevice))
	r.Get("/agent/library/{version}", httpx.H(m.agentLibraryDownload))
	serve := func(method, path string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	call := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader = strings.NewReader("")
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		rec := serve(method, path, rd, nil)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	want := func(code int, res map[string]any, status int, what string) {
		t.Helper()
		if code != status {
			t.Fatalf("%s: %d %v; want %d", what, code, res, status)
		}
	}
	// upload sends content in chunks of at most n bytes and returns the upload id.
	upload := func(name string, content []byte, expected string) string {
		t.Helper()
		code, res := call("POST", "/library/uploads", map[string]any{"name": name, "size": len(content), "expected_sha256": expected})
		want(code, res, 201, "start upload")
		id := res["id"].(string)
		for off := 0; off < len(content); off += 4 {
			end := min(off+4, len(content))
			rec := serve("PUT", fmt.Sprintf("/library/uploads/%s?offset=%d", id, off), bytes.NewReader(content[off:end]), nil)
			if rec.Code != 200 {
				t.Fatalf("chunk at %d: %d %s", off, rec.Code, rec.Body)
			}
		}
		return id
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

	// Uploads: a chunk out of order is refused with what was received; a file over 4 GiB is refused up front.
	code, res := call("POST", "/library/uploads", map[string]any{"name": "big.iso", "size": int64(5 << 30)})
	want(code, res, 413, "too large")
	code, res = call("POST", "/library/uploads", map[string]any{"name": "x " + stamp + ".exe", "size": 10})
	want(code, res, 201, "start")
	uid := res["id"].(string)
	rec := serve("PUT", "/library/uploads/"+uid+"?offset=4", strings.NewReader("abcd"), nil)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"received":0`) {
		t.Fatalf("out of order chunk: %d %s", rec.Code, rec.Body)
	}
	rec = serve("PUT", "/library/uploads/"+uid+"?offset=0", strings.NewReader(strings.Repeat("z", 11)), nil)
	if rec.Code != 400 {
		t.Fatalf("chunk past the size: %d %s", rec.Code, rec.Body)
	}
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Incomplete " + stamp, "all_clients": true})
	want(code, res, 409, "incomplete upload")
	code, _ = call("DELETE", "/library/uploads/"+uid, nil)
	want(code, nil, 200, "cancel")

	// The vendor's hash must match, or nothing is stored.
	tool := []byte("MZ pretend tool " + stamp)
	uid = upload("tool "+stamp+".exe", tool, strings.Repeat("0", 64))
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Tool " + stamp, "all_clients": true})
	if code != 422 || res["code"] != "HashMismatch" {
		t.Fatalf("vendor hash: %d %v", code, res)
	}

	// A file for client A only.
	uid = upload("tool "+stamp+".exe", tool, sum(tool))
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Tool " + stamp, "file_name": "fl-tool-" + stamp + ".exe",
		"client_ids": []int64{clientA}, "note": "first"})
	want(code, res, 201, "create")
	fileID := int64(res["id"].(float64))
	cv := res["current_version"].(map[string]any)
	if cv["sha256"] != sum(tool) || cv["version"].(float64) != 1 || res["is_zip"] != false {
		t.Fatalf("created: %v", res)
	}
	if _, err := os.Stat(m.mustBlob(t, sum(tool))); err != nil {
		t.Fatalf("stored content: %v", err)
	}
	// Names on the device are unique and limited to plain characters.
	uid = upload("other "+stamp+".exe", []byte("other"), "")
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Other " + stamp, "file_name": "FL-TOOL-" + stamp + ".EXE", "all_clients": true})
	want(code, res, 409, "same name")
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Other " + stamp, "file_name": "a&b.exe", "all_clients": true})
	want(code, res, 400, "bad name")
	// A file that is not an archive cannot be unpacked.
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Other " + stamp, "file_name": "fl-other-" + stamp, "all_clients": true,
		"unpack": "library"})
	if code != 422 || res["code"] != "ZipRefused" {
		t.Fatalf("unpack a non-zip: %d %v", code, res)
	}
	// A refused setting keeps the upload: kept as a file, it is added without sending it again.
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Other " + stamp, "file_name": "fl-other-" + stamp, "client_ids": []int64{clientA}})
	want(code, res, 201, "the same upload kept as a file")

	// An archive unpacked into another folder; a bad archive is refused; overlapping folders are refused.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("scanner/scan.exe")
	_, _ = w.Write([]byte("MZ scan " + stamp))
	_ = zw.Close()
	zipped := zbuf.Bytes()
	uid = upload("scanner "+stamp+".zip", zipped, "")
	for _, clash := range []string{`%ProgramData%\ITKJ`, `%ProgramData%\ITKJ\Library\x`} {
		code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Scanner " + stamp, "file_name": "fl-scanner-" + stamp,
			"all_clients": true, "unpack": "folder", "unpack_path": clash})
		want(code, res, 400, "unpack into "+clash)
	}
	code, res = call("POST", "/library", map[string]any{"upload_id": uid, "name": "Scanner " + stamp, "file_name": "fl-scanner-" + stamp,
		"all_clients": true, "unpack": "folder", "unpack_path": `%ProgramFiles%\FL Scanner ` + stamp})
	want(code, res, 201, "create zip")
	zipID := int64(res["id"].(float64))
	if res["is_zip"] != true || res["unpack_path"] != `%ProgramFiles%\FL Scanner `+stamp {
		t.Fatalf("zip file: %v", res)
	}
	code, res = call("GET", fmt.Sprintf("/library/%d/versions/%d/entries", zipID, int64(res["current_version"].(map[string]any)["id"].(float64))), nil)
	if code != 200 || res["total"].(float64) != 1 {
		t.Fatalf("entries: %d %v", code, res)
	}
	code, res = call("PATCH", fmt.Sprintf("/library/%d", fileID), map[string]any{"unpack": "folder", "unpack_path": `%ProgramFiles%\FL Scanner ` + stamp + `\x`})
	want(code, res, 422, "unpack a non-zip by patch")
	var bad bytes.Buffer
	zw = zip.NewWriter(&bad)
	w, _ = zw.Create("../evil.exe")
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	uid = upload("evil "+stamp+".zip", bad.Bytes(), "")
	code, res = call("POST", fmt.Sprintf("/library/%d/versions", zipID), map[string]any{"upload_id": uid})
	if code != 422 || !strings.Contains(fmt.Sprint(res["error"]), "../evil.exe") {
		t.Fatalf("unsafe archive: %d %v", code, res)
	}

	// Versions: the newest five are kept with the current one; make current rolls back.
	var firstVersion int64
	mustDo(t, a.DB.QueryRow(ctx, `select current_version_id from library_files where id = $1`, fileID).Scan(&firstVersion))
	for i := 2; i <= 7; i++ {
		content := []byte(fmt.Sprintf("MZ tool v%d %s", i, stamp))
		uid = upload("tool.exe", content, "")
		code, res = call("POST", fmt.Sprintf("/library/%d/versions", fileID), map[string]any{"upload_id": uid, "note": fmt.Sprint("v", i)})
		want(code, res, 201, "add version")
		if res["version"].(float64) != float64(i) || res["current"] != true {
			t.Fatalf("version %d: %v", i, res)
		}
	}
	var kept int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from library_versions where file_id = $1`, fileID).Scan(&kept))
	if kept != 5 {
		t.Fatalf("kept %d versions; want 5", kept)
	}
	if _, err := os.Stat(m.mustBlob(t, sum(tool))); !os.IsNotExist(err) {
		t.Fatalf("version 1's content should be gone: %v", err)
	}
	code, res = call("GET", fmt.Sprintf("/library/%d", fileID), nil)
	want(code, res, 200, "get")
	versions := res["versions"].([]any)
	oldest := versions[len(versions)-1].(map[string]any)
	if oldest["version"].(float64) != 3 {
		t.Fatalf("oldest kept version: %v", oldest["version"])
	}
	oldestID := int64(oldest["id"].(float64))
	code, res = call("POST", fmt.Sprintf("/library/%d/versions/%d/current", fileID, oldestID), nil)
	want(code, res, 200, "make current")
	if res["current_version"].(map[string]any)["version"].(float64) != 3 {
		t.Fatalf("rolled back: %v", res["current_version"])
	}
	code, res = call("DELETE", fmt.Sprintf("/library/%d/versions/%d", fileID, oldestID), nil)
	want(code, res, 409, "delete the current version")

	// The policy section: client A's device gets the file and the IT folder; client B's does not get the file.
	ep := &effectivePolicy{AgentCfg: map[string]any{}, Cfg: PolicyConfig{Files: []PolicyFile{{ID: "f1", FileID: fileID}, {ID: "f2", FileID: zipID}}}}
	mustDo(t, m.applyLibrary(ctx, ep, clientA))
	lib := ep.AgentCfg["library"].(map[string]any)
	files := lib["files"].([]libEntry)
	if lib["folder"] != defaultITFolder && savedFolder == nil || len(files) != 2 || files[0].FileID != fileID || files[0].VersionID != oldestID ||
		files[1].Unpack != "folder" || files[1].Path == nil {
		t.Fatalf("library section for A: %+v", lib)
	}
	ep = &effectivePolicy{AgentCfg: map[string]any{}, Cfg: PolicyConfig{Files: []PolicyFile{{ID: "f1", FileID: fileID}}}}
	mustDo(t, m.applyLibrary(ctx, ep, clientB))
	if files := ep.AgentCfg["library"].(map[string]any)["files"].([]libEntry); len(files) != 0 {
		t.Fatalf("client B got a file meant for A: %+v", files)
	}

	// The IT folder: refused values, the instance's folder, and a client's own.
	code, res = call("PUT", "/it-folder", map[string]any{"path": `C:\Windows\IT`})
	want(code, res, 400, "system folder")
	code, res = call("PUT", "/it-folder", map[string]any{"path": `%ProgramFiles%\FL Scanner ` + stamp})
	want(code, res, 409, "IT folder in an unpack folder")
	code, res = call("PUT", "/it-folder", map[string]any{"path": `c:/msp it`})
	if code != 200 || res["path"] != `C:\msp it` {
		t.Fatalf("set the IT folder: %d %v", code, res)
	}
	code, res = call("PUT", fmt.Sprintf("/clients/%d/it-folder", clientB), map[string]any{"path": `%ProgramData%\Acme IT`})
	want(code, res, 200, "client folder")
	folderA, err := m.itFolderFor(ctx, clientA)
	mustDo(t, err)
	folderB, err := m.itFolderFor(ctx, clientB)
	mustDo(t, err)
	if folderA != `C:\msp it` || folderB != `%ProgramData%\Acme IT` {
		t.Fatalf("folders: %q %q", folderA, folderB)
	}
	code, res = call("GET", "/it-folder", nil)
	if code != 200 || len(res["clients"].([]any)) < 1 {
		t.Fatalf("get the IT folder: %d %v", code, res)
	}

	// A script with a file variable: the job carries the file; another client's device and an old agent are refused;
	// a scheduled run that cannot have it is recorded as failed.
	vars, _ := json.Marshal([]scriptVar{{Name: "Installer", Type: "file", Default: fmt.Sprint(fileID)}, {Name: "Mode", Type: "string", Default: "quiet"}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into scripts(name, language, content, variables) values('FL script '||$1, 'powershell', 'Start-Process $env:Installer', $2::text::jsonb)
		returning id`, stamp, string(vars)).Scan(&scriptID))
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devA), map[string]any{"script_id": scriptID})
	want(code, res, 201, "run with a file")
	var payload []byte
	mustDo(t, a.DB.QueryRow(ctx, `select payload from jobs where id = $1`, int64(res["job_id"].(float64))).Scan(&payload))
	var p struct {
		Variables map[string]string `json:"variables"`
		Files     []libEntry        `json:"files"`
	}
	mustDo(t, json.Unmarshal(payload, &p))
	if len(p.Files) != 1 || p.Files[0].Variable != "Installer" || p.Files[0].VersionID != oldestID || p.Variables["Mode"] != "quiet" || p.Variables["Installer"] != "" {
		t.Fatalf("job payload: %s", payload)
	}
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devB), map[string]any{"script_id": scriptID})
	if code != 400 || !strings.Contains(fmt.Sprint(res["error"]), "not available to") {
		t.Fatalf("run on another client's device: %d %v", code, res)
	}
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devOld), map[string]any{"script_id": scriptID})
	if code != 409 || res["code"] != "AgentTooOld" {
		t.Fatalf("run on an old agent: %d %v", code, res)
	}
	// A test run from the editor (ad-hoc code) names its library file variables apart.
	adhoc := map[string]any{"language": "powershell", "content": "Get-Item $env:Installer", "files": map[string]string{"Installer": fmt.Sprint(fileID)}}
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devA), adhoc)
	want(code, res, 201, "ad-hoc run with a file")
	mustDo(t, a.DB.QueryRow(ctx, `select payload from jobs where id = $1`, int64(res["job_id"].(float64))).Scan(&payload))
	p.Files = nil
	mustDo(t, json.Unmarshal(payload, &p))
	if len(p.Files) != 1 || p.Files[0].Variable != "Installer" || p.Files[0].FileID != fileID {
		t.Fatalf("ad-hoc payload: %s", payload)
	}
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devOld), adhoc)
	if code != 409 || res["code"] != "AgentTooOld" {
		t.Fatalf("ad-hoc run on an old agent: %d %v", code, res)
	}
	code, res = call("POST", fmt.Sprintf("/devices/%d/run", devB), adhoc)
	want(code, res, 400, "ad-hoc run on another client's device")
	s, err := m.loadScript(ctx, scriptID)
	mustDo(t, err)
	spec, err := m.scriptJob(ctx, s, devB, nil, "", false)
	mustDo(t, err)
	spec.Source = "schedule"
	jobID, err := m.createJob(ctx, spec)
	mustDo(t, err)
	var status, jobErr string
	mustDo(t, a.DB.QueryRow(ctx, `select status, coalesce(error, '') from jobs where id = $1`, jobID).Scan(&status, &jobErr))
	if status != "failed" || !strings.Contains(jobErr, "not available to") {
		t.Fatalf("scheduled run that cannot have the file: %s %q", status, jobErr)
	}

	// Send now: A's device gets a library_fetch job; B's device and the old agent are skipped with reasons.
	code, res = call("POST", fmt.Sprintf("/library/%d/send", fileID), map[string]any{"device_ids": []int64{devA, devB, devOld}})
	if code != 200 || res["queued"].(float64) != 1 || len(res["skipped"].([]any)) != 2 {
		t.Fatalf("send: %d %v", code, res)
	}

	// The agent's download: its client's file only, with ranges.
	cur := oldestID
	var curSum string
	mustDo(t, a.DB.QueryRow(ctx, `select sha256 from library_versions where id = $1`, cur).Scan(&curSum))
	rec = serve("GET", fmt.Sprintf("/agent/library/%d", cur), nil, map[string]string{"Authorization": "Bearer " + keyA})
	got := sha256.Sum256(rec.Body.Bytes())
	if rec.Code != 200 || hex.EncodeToString(got[:]) != curSum || rec.Header().Get("X-Kajigger-SHA256") != curSum {
		t.Fatalf("agent download: %d %s", rec.Code, rec.Header())
	}
	rec = serve("GET", fmt.Sprintf("/agent/library/%d", cur), nil, map[string]string{"Authorization": "Bearer " + keyA, "Range": "bytes=3-"})
	if rec.Code != 206 || rec.Body.Len() == 0 {
		t.Fatalf("range: %d", rec.Code)
	}
	rec = serve("GET", fmt.Sprintf("/agent/library/%d", cur), nil, map[string]string{"Authorization": "Bearer " + keyB})
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "not_in_scope") {
		t.Fatalf("another client's device: %d %s", rec.Code, rec.Body)
	}
	rec = serve("GET", fmt.Sprintf("/agent/library/%d", cur), nil, map[string]string{"Authorization": "Bearer kjd_1_wrong"})
	if rec.Code != 401 {
		t.Fatalf("bad key: %d", rec.Code)
	}

	// What the agent reports: one row per file, the folder state, and the first signature per version.
	report := fmt.Sprintf(`{"folder":{"configured":"C:\\msp it","path":"C:\\msp it","state":"ok","detail":"","writable_by_others":[]},
		"files":[{"file_id":%d,"version_id":%d,"name":"x","path":"C:\\msp it\\Library\\x","state":"present","sources":["policy","bogus"],
			"checked_at":"2026-12-16T10:00:00Z","signature":{"status":"valid","signer":"CN=Example"}},
			{"file_id":999999999,"version_id":1,"state":"present"}],"foreign":["Library\\notes.txt"]}`, fileID, cur)
	// A device of a client the file is not available to cannot set the version's signature (B-07).
	connB := &agentConn{deviceID: devB, clientID: clientB, approved: true, version: "0.1.38", caps: map[string]bool{"file_library": true}}
	forged := strings.Replace(report, `"signer":"CN=Example"`, `"signer":"CN=Forged"`, 1)
	mustDo(t, m.ingestLibrary(ctx, connB, json.RawMessage(forged)))
	var unset bool
	mustDo(t, a.DB.QueryRow(ctx, `select signature is null from library_versions where id = $1`, cur).Scan(&unset))
	if !unset {
		t.Fatal("a device outside the file's scope set its signature")
	}
	mustDo(t, m.ingestLibrary(ctx, connA, json.RawMessage(report)))
	report2 := strings.Replace(report, `"status":"valid","signer":"CN=Example"`, `"status":"unsigned","signer":""`, 1)
	mustDo(t, m.ingestLibrary(ctx, connA, json.RawMessage(report2)))
	var sig []byte
	mustDo(t, a.DB.QueryRow(ctx, `select signature from library_versions where id = $1`, cur).Scan(&sig))
	if !strings.Contains(string(sig), `"valid"`) {
		t.Fatalf("signature: %s", sig)
	}
	code, res = call("GET", fmt.Sprintf("/devices/%d/library", devA), nil)
	if code != 200 || res["supported"] != true || len(res["files"].([]any)) != 1 || len(res["foreign"].([]any)) != 1 {
		t.Fatalf("device library: %d %v", code, res)
	}
	if f := res["files"].([]any)[0].(map[string]any); f["state"] != "present" || fmt.Sprint(f["sources"]) != "[policy]" {
		t.Fatalf("device library file: %v", f)
	}
	code, res = call("GET", fmt.Sprintf("/library/%d", fileID), nil)
	if code != 200 || res["devices"].(map[string]any)["present"].(float64) != 1 {
		t.Fatalf("device counts: %v", res["devices"])
	}
	code, res = call("GET", fmt.Sprintf("/library/%d/devices", fileID), nil)
	if code != 200 || res["total"].(float64) < 1 {
		t.Fatalf("file devices: %d %v", code, res)
	}

	// Where it is used: the script's default, and a policy's Files section. Deleting is refused while it is used.
	cfgJSON, _ := json.Marshal(map[string]any{"files": []map[string]any{{"id": "f1", "file_id": fileID}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config) values('FL policy '||$1, $2::text::jsonb) returning id`, stamp, string(cfgJSON)).Scan(&policyID))
	code, res = call("DELETE", fmt.Sprintf("/library/%d", fileID), nil)
	if code != 409 || res["code"] != "InUse" || len(res["fields"].(map[string]any)["used_by"].([]any)) != 2 {
		t.Fatalf("delete while used: %d %v", code, res)
	}
	if err := m.validatePolicyConfig(map[string]any{"files": []any{map[string]any{"id": "f1", "file_id": float64(999999999)}}}); err == nil {
		t.Fatal("a policy naming a missing file was accepted")
	}

	// A technician limited to client B sees files for all clients and B's, not A's.
	who = limited
	code, res = call("GET", "/library?q="+stamp, nil)
	if code != 200 || res["total"].(float64) != 1 {
		t.Fatalf("limited list: %d %v", code, res)
	}
	code, _ = call("GET", fmt.Sprintf("/library/%d", fileID), nil)
	want(code, nil, 404, "limited get")
	code, res = call("POST", fmt.Sprintf("/library/%d/send", zipID), map[string]any{"device_ids": []int64{devA}})
	if code != 200 || res["queued"].(float64) != 0 {
		t.Fatalf("limited send to another client's device: %d %v", code, res)
	}
	who = admin

	// Deleting once nothing uses it removes its content.
	mustExec(t, ctx, a.DB, `delete from policies where id = $1`, policyID)
	mustExec(t, ctx, a.DB, `delete from scripts where id = $1`, scriptID)
	code, res = call("DELETE", fmt.Sprintf("/library/%d", fileID), nil)
	want(code, res, 200, "delete")
	if _, err := os.Stat(m.mustBlob(t, curSum)); !os.IsNotExist(err) {
		t.Fatalf("content kept after delete: %v", err)
	}
	var audits int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'library_file' and entity_id = $1`, fmt.Sprint(fileID)).Scan(&audits))
	if audits < 10 {
		t.Fatalf("audit records: %d", audits)
	}
}

func (m *module) mustBlob(t *testing.T, sum string) string {
	t.Helper()
	p, err := m.libraryBlob(sum)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

