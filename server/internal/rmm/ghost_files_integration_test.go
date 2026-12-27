//go:build integration

package rmm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestGhostFileTransfers covers the Files panel's routes against a stand-in agent: paths the agent would refuse are
// refused before anything is sent, a download streams with flow control and is audited with its SHA-256, its link
// works once, an upload streams no more than the window ahead of the agent, is checked against what the agent
// staged, and moves into place as a recorded change; size limits, missing expectations, and an old agent are refused.
// Disk space scans are reads, and emptying a temporary folder and removing a user's profile are recorded changes.
func TestGhostFileTransfers(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	var deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'gf-'||$2, 'x', 'GF-'||$2, 'approved', true, '0.1.32', 'windows') returning id`, clientID, stamp).Scan(&deviceID))
	var savedSwitches []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = $1`, ghostSettingKey).Scan(&savedSwitches)
	t.Cleanup(func() {
		ctx := context.Background()
		if savedSwitches != nil {
			_, _ = a.DB.Exec(ctx, `update settings set value = $2::text::jsonb where key = $1`, ghostSettingKey, string(savedSwitches))
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, ghostSettingKey)
		}
		_, _ = a.DB.Exec(ctx, `delete from ghost_operations where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from ghost_workspaces where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'device' and entity_id = $1`, fmt.Sprint(deviceID))
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})
	mustDo(t, a.SetSetting(ctx, ghostSettingKey, ghostSwitches{HostTools: true, Terminal: true}))

	admin := &auth.User{ID: userID, Name: "Files test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), admin)))
		})
	})
	r.Post("/devices/{id}/ghost", httpx.H(m.openGhost))
	r.Post("/ghost/{wid}/call", httpx.H(m.callGhost))
	r.Post("/ghost/{wid}/close", httpx.H(func(w http.ResponseWriter, r *http.Request) error { return m.endGhost(w, r, false) }))
	r.Post("/ghost/{wid}/files/downloads", httpx.H(m.startFileDownload))
	r.Get("/ghost/{wid}/files/downloads/{tid}", httpx.H(m.fileDownload))
	r.Post("/ghost/{wid}/files/uploads", httpx.H(m.startFileUpload))
	r.Put("/ghost/{wid}/files/uploads/{tid}", httpx.H(m.fileUpload))
	serve := func(method, path string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		rec := serve(method, path, strings.NewReader(s))
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	// async runs a request while the test plays the agent.
	async := func(method, path string, body io.Reader) chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- serve(method, path, body) }()
		return done
	}
	asJSON := func(v any) io.Reader { raw, _ := json.Marshal(v); return bytes.NewReader(raw) }

	c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.32",
		caps: map[string]bool{"ghost": true, ghostFilesCap: true, ghostFilesTreeCap: true, ghostFilesScanCap: true, ghostFilesCreateCap: true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(c)
	// next waits for the next frame of a type pushed to the agent.
	next := func(kind string) map[string]any {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case b := <-c.send:
				var f map[string]any
				_ = json.Unmarshal(b, &f)
				if f["type"] == kind {
					return f
				}
			case <-deadline:
				t.Fatalf("no %s reached the agent", kind)
				return nil
			}
		}
	}
	// quiet reports whether no frame of a type reaches the agent for a moment.
	quiet := func(kind string) bool {
		deadline := time.After(300 * time.Millisecond)
		for {
			select {
			case b := <-c.send:
				var f map[string]any
				_ = json.Unmarshal(b, &f)
				if f["type"] == kind {
					return false
				}
			case <-deadline:
				return true
			}
		}
	}
	answer := func(f map[string]any, status string, result any) {
		t.Helper()
		opID, _ := f["op_id"].(string)
		raw, _ := json.Marshal(map[string]any{"request_id": f["request_id"], "workspace_id": f["workspace_id"], "op_id": opID,
			"status": status, "result": result})
		mustDo(t, m.onGhostResult(ctx, c, raw))
	}
	var wid int64
	out := func(tid string, fields map[string]any) {
		t.Helper()
		fields["workspace_id"], fields["transfer_id"] = wid, tid
		raw, _ := json.Marshal(fields)
		mustDo(t, m.onGhostFileOut(ctx, c, raw))
	}
	audited := func(action, text string) bool {
		var n int
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'device' and entity_id = $1 and action = $2
			and strpos(summary, $3) > 0`, fmt.Sprint(deviceID), action, text).Scan(&n)) // LIKE would read \ as an escape
		return n > 0
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

	// Open a workspace and play the agent's "ready".
	opened := make(chan map[string]any, 1)
	go func() {
		_, res := call("POST", fmt.Sprintf("/devices/%d/ghost", deviceID), map[string]any{})
		opened <- res
	}()
	for deadline := time.Now().Add(5 * time.Second); wid == 0 && time.Now().Before(deadline); {
		if err := a.DB.QueryRow(ctx, `select id from ghost_workspaces where device_id = $1 and closed_at is null`, deviceID).Scan(&wid); err == nil {
			m.ghost.mu.Lock()
			waiting := m.ghost.opens[wid] != nil
			m.ghost.mu.Unlock()
			if !waiting {
				wid = 0
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if wid == 0 {
		t.Fatal("the workspace was never offered to the agent")
	}
	open := next("ghost")
	if !strings.Contains(fmt.Sprint(open["read"]), "files") || !strings.Contains(fmt.Sprint(open["write"]), "files") {
		t.Fatalf("the default policy must grant the files panel: %v", open)
	}
	raw, _ := json.Marshal(ghostStateFrame{WorkspaceID: wid, Generation: 0, State: "ready"})
	mustDo(t, m.onGhostState(ctx, c, raw))
	<-opened
	base := fmt.Sprintf("/ghost/%d", wid)

	// Paths the agent would refuse, and transfers through /call, never reach it.
	for _, p := range []string{`\\server\share\x`, `//server/share`, `\\?\C:\x`, `report.txt`} {
		if st, res := call("POST", base+"/call", map[string]any{"operation": "files.list", "params": map[string]any{"path": p}}); st != 400 {
			t.Errorf("%q: %d %v", p, st, res)
		}
	}
	if st, _ := call("POST", base+"/call", map[string]any{"operation": "files.download",
		"params": map[string]any{"path": `C:\x`, "transfer_id": "tr-x"}}); st != 400 {
		t.Errorf("files.download through /call: %d", st)
	}
	if !quiet("ghost_call") {
		t.Fatal("a refused call reached the agent")
	}

	// A listing goes through /call like every panel.
	done := async("POST", base+"/call", asJSON(map[string]any{"operation": "files.list", "params": map[string]any{"path": `C:\Data`}}))
	f := next("ghost_call")
	if f["operation"] != "files.list" || f["op_id"] != nil {
		t.Fatalf("list frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Data`, "items": []any{}, "total": 0})
	if rec := <-done; rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	// A download: opened by a read, streamed no more than the window ahead, audited with its hash.
	content := bytes.Repeat([]byte("0123456789abcdef"), (fileChunkBytes*2+1000)/16)
	done = async("POST", base+"/files/downloads", asJSON(map[string]any{"path": `C:\Data\report.txt`}))
	f = next("ghost_call")
	params, _ := f["params"].(map[string]any)
	tid, _ := params["transfer_id"].(string)
	if f["operation"] != "files.download" || tid == "" || params["path"] != `C:\Data\report.txt` {
		t.Fatalf("download frame: %v", f)
	}
	answer(f, "ok", map[string]any{"transfer_id": tid, "path": `C:\Data\report.txt`, "name": "report.txt", "size": len(content),
		"modified": "2026-12-12T08:30:15.1234567Z"})
	rec := <-done
	var started map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &started)
	href, _ := started["href"].(string)
	if rec.Code != 200 || started["status"] != "ok" || !strings.HasSuffix(href, "/files/downloads/"+tid) {
		t.Fatalf("download start: %d %v", rec.Code, started)
	}
	link := strings.TrimPrefix(href, "/api/v1/rmm")
	got := async("GET", link, nil)
	if s := next("ghost_file"); s["action"] != "start" || s["transfer_id"] != tid {
		t.Fatalf("start frame: %v", s)
	}
	for seq, off := 0, 0; off < len(content); seq++ {
		end := min(off+fileChunkBytes, len(content))
		out(tid, map[string]any{"seq": seq, "data": base64.StdEncoding.EncodeToString(content[off:end])})
		if ack := next("ghost_file"); ack["action"] != "ack" || ack["seq"] != float64(seq) {
			t.Fatalf("ack %d: %v", seq, ack)
		}
		off = end
	}
	out(tid, map[string]any{"state": "done", "size": len(content), "sha256": sum(content)})
	rec = <-got
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatalf("download: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "report.txt") {
		t.Errorf("Content-Disposition: %q", cd)
	}
	if rec.Header().Get("Content-Length") != fmt.Sprint(len(content)) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", rec.Header())
	}
	if !audited("ghost_download", fmt.Sprintf(`Downloaded C:\Data\report.txt (%d bytes, SHA-256 %s)`, len(content), sum(content))) {
		t.Error("the download must be audited with its SHA-256")
	}
	if rec := serve("GET", link, nil); rec.Code != http.StatusGone {
		t.Errorf("a download link works once: %d", rec.Code)
	}

	// A download the agent cannot send is an error, not a broken file.
	done = async("POST", base+"/files/downloads", asJSON(map[string]any{"path": `C:\Data\gone.txt`}))
	f = next("ghost_call")
	params, _ = f["params"].(map[string]any)
	tid, _ = params["transfer_id"].(string)
	answer(f, "ok", map[string]any{"transfer_id": tid, "path": `C:\Data\gone.txt`, "name": "gone.txt", "size": 5})
	<-done
	got = async("GET", fmt.Sprintf("%s/files/downloads/%s", base, tid), nil)
	next("ghost_file")
	out(tid, map[string]any{"state": "failed", "error": "this download is not open on the device"})
	if rec := <-got; rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "not open on the device") {
		t.Errorf("failed download: %d %s", rec.Code, rec.Body)
	}
	if !audited("ghost_download", `Download of C:\Data\gone.txt stopped after 0 of 5 bytes`) {
		t.Error("a failed download must be audited")
	}

	// An agent's refusal of the read comes back as its answer.
	done = async("POST", base+"/files/downloads", asJSON(map[string]any{"path": `C:\Windows\System32\config\SAM`}))
	answer(next("ghost_call"), "refused", nil)
	if rec := <-done; rec.Code != 200 || !strings.Contains(rec.Body.String(), `"refused"`) {
		t.Errorf("refused download: %d %s", rec.Code, rec.Body)
	}

	// Uploads: limited in size, and they must say what the target is expected to be.
	if st, res := call("POST", base+"/files/uploads", map[string]any{"path": `C:\Tools\big.iso`, "size": fileTransferMax + 1,
		"expect": map[string]any{"exists": false}}); st != http.StatusRequestEntityTooLarge {
		t.Errorf("an upload over the limit: %d %v", st, res)
	}
	if st, res := call("POST", base+"/files/uploads", map[string]any{"path": `C:\Tools\x.txt`, "size": 3}); st != 400 {
		t.Errorf("an upload without an expectation: %d %v", st, res)
	}
	if st, res := call("POST", base+"/files/uploads", map[string]any{"path": `\\server\share\x.txt`, "size": 3,
		"expect": map[string]any{"exists": false}}); st != 400 {
		t.Errorf("an upload to a network path: %d %v", st, res)
	}
	if !quiet("ghost_file") {
		t.Fatal("a refused upload reached the agent")
	}

	// An upload: the server sends no more than the window ahead of the agent's acknowledgments, checks what the agent
	// staged, then moves it into place as a recorded change.
	upload := bytes.Repeat([]byte("kajigger"), (fileChunkBytes*(fileWindow+1)+100)/8)
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\new.txt`, "size": len(upload),
		"expect": map[string]any{"exists": false}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	if f["action"] != "upload" || f["size"] != float64(len(upload)) {
		t.Fatalf("upload frame: %v", f)
	}
	out(tid, map[string]any{"state": "ready"})
	rec = <-done
	_ = json.Unmarshal(rec.Body.Bytes(), &started)
	if rec.Code != 200 || started["status"] != "ok" || started["transfer_id"] != tid {
		t.Fatalf("upload start: %d %v", rec.Code, started)
	}
	put := async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(upload))
	var received []byte
	for seq := 0; seq < fileWindow; seq++ {
		d := next("ghost_file")
		if d["action"] != "data" || d["seq"] != float64(seq) {
			t.Fatalf("chunk %d: %v", seq, d)
		}
		b, _ := base64.StdEncoding.DecodeString(d["data"].(string))
		received = append(received, b...)
	}
	if !quiet("ghost_file") {
		t.Fatal("the server sent more than the window ahead of the agent")
	}
	for seq := 0; len(received) < len(upload); seq++ {
		out(tid, map[string]any{"ack": seq})
		d := next("ghost_file")
		b, _ := base64.StdEncoding.DecodeString(d["data"].(string))
		received = append(received, b...)
	}
	if !bytes.Equal(received, upload) {
		t.Fatal("the agent must receive the file as sent")
	}
	out(tid, map[string]any{"state": "staged", "size": len(upload), "sha256": sum(upload)})
	f = next("ghost_call")
	params, _ = f["params"].(map[string]any)
	if f["operation"] != "files.upload" || f["op_id"] == nil || params["sha256"] != sum(upload) || params["transfer_id"] != tid ||
		!strings.Contains(fmt.Sprint(f["expect"]), "exists:false") {
		t.Fatalf("move frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Tools\new.txt`, "size": len(upload), "sha256": sum(upload), "replaced": false})
	rec = <-put
	var moved map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &moved)
	if rec.Code != 200 || moved["status"] != "ok" || moved["op_id"] == nil {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	line := fmt.Sprintf(`Upload new.txt to C:\Tools (%d bytes, SHA-256 %s)`, len(upload), sum(upload))
	var status string
	mustDo(t, a.DB.QueryRow(ctx, `select status from ghost_operations where op_id = $1 and summary = $2`, moved["op_id"], line).Scan(&status))
	if status != "ok" || !audited("ghost_change", line) {
		t.Errorf("the upload must be recorded and audited with its SHA-256: %q", status)
	}

	// Something staged other than what was sent is never moved into place.
	small := []byte("hello")
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\a.txt`, "size": len(small),
		"expect": map[string]any{"exists": false}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "ready"})
	<-done
	put = async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(small))
	next("ghost_file") // the data
	out(tid, map[string]any{"ack": 0})
	out(tid, map[string]any{"state": "staged", "size": len(small), "sha256": sum([]byte("jello"))})
	if c := next("ghost_file"); c["action"] != "cancel" {
		t.Errorf("a mismatch must cancel the upload: %v", c)
	}
	if rec := <-put; rec.Code != http.StatusConflict {
		t.Errorf("a mismatched upload: %d %s", rec.Code, rec.Body)
	}
	if !quiet("ghost_call") {
		t.Error("a mismatched upload must not be moved into place")
	}

	// A body shorter than the size it announced is canceled.
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\b.txt`, "size": 10,
		"expect": map[string]any{"exists": false}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "ready"})
	<-done
	if rec := serve("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader([]byte("short"))); rec.Code != http.StatusConflict {
		t.Errorf("a short upload: %d %s", rec.Code, rec.Body)
	}
	if c := next("ghost_file"); c["action"] != "cancel" {
		t.Errorf("a short upload must be canceled on the device: %v", c)
	}

	// A zero-byte upload is staged at once.
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\empty.txt`, "size": 0,
		"expect": map[string]any{"exists": false}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "staged", "size": 0, "sha256": sum(nil)})
	<-done
	put = async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(nil))
	f = next("ghost_call")
	answer(f, "ok", map[string]any{"path": `C:\Tools\empty.txt`, "size": 0, "sha256": sum(nil), "replaced": false})
	if rec := <-put; rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Errorf("an empty upload: %d %s", rec.Code, rec.Body)
	}

	// A new file is an empty upload that replaces nothing, recorded as what it is.
	for _, bad := range []map[string]any{
		{"path": `C:\Tools\hosts`, "size": 3, "expect": map[string]any{"exists": false}, "purpose": "create"},
		{"path": `C:\Tools\hosts`, "size": 0, "expect": map[string]any{"kind": "file"}, "purpose": "create"},
		{"path": `C:\`, "size": 0, "expect": map[string]any{"exists": false}, "purpose": "create"},
	} {
		if st, res := call("POST", base+"/files/uploads", bad); st != 400 {
			t.Errorf("a new file as %v: %d %v", bad, st, res)
		}
	}
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\hosts`, "size": 0,
		"expect": map[string]any{"exists": false}, "purpose": "create"}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "staged", "size": 0, "sha256": sum(nil)})
	<-done
	put = async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(nil))
	f = next("ghost_call")
	if f["operation"] != "files.upload" || !strings.Contains(fmt.Sprint(f["expect"]), "exists:false") {
		t.Errorf("new file frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Tools\hosts`, "size": 0, "sha256": sum(nil), "replaced": false})
	if rec := <-put; rec.Code != 200 || !audited("ghost_change", `Create empty file C:\Tools\hosts`) {
		t.Errorf("a new file must be recorded as one: %d %s", rec.Code, rec.Body)
	}

	// A new folder is a recorded change.
	if st, res := call("POST", base+"/call", map[string]any{"operation": "files.create_folder", "params": map[string]any{"path": `C:\`}}); st != 400 {
		t.Errorf("a new folder without a name: %d %v", st, res)
	}
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.create_folder", "params": map[string]any{"path": `C:\Tools\Logs`}}))
	f = next("ghost_call")
	if f["operation"] != "files.create_folder" || f["op_id"] == nil {
		t.Errorf("new folder frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Tools\Logs`, "kind": "folder"})
	if rec := <-done; rec.Code != 200 || !audited("ghost_change", `Create folder C:\Tools\Logs`) {
		t.Errorf("a new folder must be recorded: %d %s", rec.Code, rec.Body)
	}

	// Copies, moves, and cancels are checked like every path before they reach the agent.
	for _, bad := range []map[string]any{
		{"operation": "files.copy", "params": map[string]any{"path": `C:\a.txt`, "to": `\\server\share`, "name": "a.txt"}},
		{"operation": "files.move", "params": map[string]any{"path": `C:\a.txt`, "to": `D:\`, "name": `x\y`}},
		{"operation": "files.copy", "params": map[string]any{"path": `C:\a.txt`, "name": "a.txt"}},
		{"operation": "files.cancel", "params": map[string]any{"op_id": "../x"}},
	} {
		if st, res := call("POST", base+"/call", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, res)
		}
	}
	if !quiet("ghost_call") {
		t.Fatal("a refused copy reached the agent")
	}
	// A folder deleted with what it holds is recorded with the counts that were confirmed.
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.delete",
		"params": map[string]any{"path": `C:\Old`, "recursive": true},
		"expect": map[string]any{"kind": "folder", "files": 3, "folders": 1, "links": 0, "bytes": 12}}))
	f = next("ghost_call")
	if p, _ := f["params"].(map[string]any); f["op_id"] == nil || p["recursive"] != true {
		t.Fatalf("recursive delete frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Old`, "complete": true})
	<-done
	if !audited("ghost_change", `Delete folder C:\Old and everything in it (3 files, 1 folders, 0 links, 12 bytes)`) {
		t.Error("a recursive delete must be audited with its counts")
	}
	// Job progress and cancels are reads; a copy is a change.
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.jobs"}))
	if f = next("ghost_call"); f["operation"] != "files.jobs" || f["op_id"] != nil {
		t.Fatalf("jobs frame: %v", f)
	}
	answer(f, "ok", map[string]any{"jobs": []any{}})
	<-done
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.copy",
		"params": map[string]any{"path": `C:\Data\a.txt`, "to": `C:\Backup`, "name": "a.txt"}, "expect": map[string]any{"kind": "file"}}))
	f = next("ghost_call")
	answer(f, "ok", map[string]any{"path": `C:\Backup\a.txt`})
	<-done
	if !audited("ghost_change", `Copy C:\Data\a.txt to C:\Backup\a.txt`) {
		t.Error("a copy must be audited")
	}

	// Disk space: what the server checks never reaches the agent, looking at a scan is a read, and emptying is a change.
	seenAt := "2026-12-26T14:02:11.0412345Z"
	for _, bad := range []map[string]any{
		{"operation": "files.scan", "params": map[string]any{"path": `\\server\share`}},
		{"operation": "files.scan_list", "params": map[string]any{"path": `C:\`}},
		{"operation": "files.scan_places", "params": map[string]any{"scan_id": "../x"}},
		{"operation": "files.empty", "params": map[string]any{"path": `C:\Windows\Temp`, "seen_at": seenAt}},
		{"operation": "files.empty", "params": map[string]any{"path": `C:\Windows\Temp`, "older_than_hours": 24}},
		{"operation": "files.remove_profile", "params": map[string]any{"path": `C:\Users\sam`, "sid": "BWL\\sam"}},
		{"operation": "files.remove_profile", "params": map[string]any{"path": `C:\Users\sam`, "sid": nil, "last_used": "yesterday"}},
	} {
		if st, res := call("POST", base+"/call", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, res)
		}
	}
	if !quiet("ghost_call") {
		t.Fatal("a refused disk space operation reached the agent")
	}
	var recorded int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from ghost_operations where device_id = $1 and operation in ('files.empty', 'files.remove_profile')`, deviceID).Scan(&recorded))
	if recorded != 0 {
		t.Errorf("a refused change must not be recorded: %d", recorded)
	}
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.scan_list", "params": map[string]any{"scan_id": "s-1"}}))
	if f = next("ghost_call"); f["operation"] != "files.scan_list" || f["op_id"] != nil {
		t.Fatalf("scan_list frame: %v", f)
	}
	answer(f, "ok", map[string]any{"scan_id": "s-1", "items": []any{}})
	<-done
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.empty",
		"params": map[string]any{"path": `C:\Windows\Temp`, "older_than_hours": 24, "seen_at": seenAt}, "expect": map[string]any{"kind": "folder"}}))
	f = next("ghost_call")
	if p, _ := f["params"].(map[string]any); f["op_id"] == nil || p["older_than_hours"] != float64(24) || p["seen_at"] != seenAt {
		t.Fatalf("empty frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Windows\Temp`, "place": "windows_temp", "newer_count": 5, "failed_count": 2, "left_count": 1})
	if rec := <-done; rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Errorf("emptying: %d %s", rec.Code, rec.Body)
	}
	line = `Empty C:\Windows\Temp, except what changed in the last 24 hours`
	mustDo(t, a.DB.QueryRow(ctx, `select status from ghost_operations where device_id = $1 and operation = 'files.empty' and summary = $2`,
		deviceID, line).Scan(&status))
	if status != "ok" || !audited("ghost_change", line) {
		t.Errorf("emptying must be recorded and audited: %q", status)
	}
	var message string
	mustDo(t, a.DB.QueryRow(ctx, `select message from activities where device_id = $1 and kind = 'ghost.change' and strpos(message, $2) > 0`,
		deviceID, line).Scan(&message))
	if !strings.Contains(message, "done. Left because they are in use or protected: 3") {
		t.Errorf("the activity must say what was left: %q", message)
	}

	// Removing a user's profile is a change that names whose it is.
	sid := "S-1-5-21-3091827364-1573920486-904216773-1764"
	done = async("POST", base+"/call", asJSON(map[string]any{"operation": "files.remove_profile",
		"params": map[string]any{"path": `C:\Users\sam`, "sid": sid, "last_used": seenAt}, "expect": map[string]any{"kind": "folder"}}))
	f = next("ghost_call")
	if p, _ := f["params"].(map[string]any); f["op_id"] == nil || p["sid"] != sid || p["last_used"] != seenAt {
		t.Fatalf("remove_profile frame: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Users\sam`, "sid": sid, "failed_count": 0, "left_count": 0})
	if rec := <-done; rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Errorf("removing a profile: %d %s", rec.Code, rec.Body)
	}
	line = `Remove the user profile C:\Users\sam (` + sid + `) and everything in it`
	mustDo(t, a.DB.QueryRow(ctx, `select status from ghost_operations where device_id = $1 and operation = 'files.remove_profile' and summary = $2`,
		deviceID, line).Scan(&status))
	if status != "ok" || !audited("ghost_change", line) {
		t.Errorf("removing a profile must be recorded and audited: %q", status)
	}

	// The text editor: opening is audited as such, and a save must name the content it replaces.
	text := []byte("hello")
	done = async("POST", base+"/files/downloads", asJSON(map[string]any{"path": `C:\Tools\notes.txt`, "purpose": "view"}))
	f = next("ghost_call")
	params, _ = f["params"].(map[string]any)
	tid, _ = params["transfer_id"].(string)
	answer(f, "ok", map[string]any{"transfer_id": tid, "path": `C:\Tools\notes.txt`, "name": "notes.txt", "size": len(text)})
	<-done
	got = async("GET", fmt.Sprintf("%s/files/downloads/%s", base, tid), nil)
	next("ghost_file") // start
	out(tid, map[string]any{"seq": 0, "data": base64.StdEncoding.EncodeToString(text)})
	next("ghost_file") // ack
	out(tid, map[string]any{"state": "done", "size": len(text), "sha256": sum(text)})
	if rec := <-got; rec.Code != 200 {
		t.Fatalf("view: %d %s", rec.Code, rec.Body)
	}
	if !audited("ghost_download", `Opened C:\Tools\notes.txt in the text editor (5 bytes`) {
		t.Error("opening in the editor must be audited as such")
	}
	if st, res := call("POST", base+"/files/uploads", map[string]any{"path": `C:\Tools\notes.txt`, "size": 6, "purpose": "edit",
		"expect": map[string]any{"kind": "file", "size": 5}}); st != 400 {
		t.Errorf("a save without the hash it replaces: %d %v", st, res)
	}
	edited := []byte("hello!")
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\notes.txt`, "size": len(edited), "purpose": "edit",
		"expect": map[string]any{"kind": "file", "size": len(text), "sha256": sum(text)}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "ready"})
	<-done
	put = async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(edited))
	next("ghost_file") // the data
	out(tid, map[string]any{"ack": 0})
	out(tid, map[string]any{"state": "staged", "size": len(edited), "sha256": sum(edited)})
	f = next("ghost_call")
	if !strings.Contains(fmt.Sprint(f["expect"]), sum(text)) {
		t.Fatalf("a save must expect the content it replaces: %v", f)
	}
	answer(f, "ok", map[string]any{"path": `C:\Tools\notes.txt`, "size": len(edited), "sha256": sum(edited), "replaced": true})
	if rec := <-put; rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	if !audited("ghost_change", fmt.Sprintf(`Save edits to C:\Tools\notes.txt (6 bytes, SHA-256 %s; was %s)`, sum(edited), sum(text))) {
		t.Error("a save must be recorded with both hashes")
	}

	// Closing the workspace ends a transfer in progress.
	done = async("POST", base+"/files/uploads", asJSON(map[string]any{"path": `C:\Tools\c.txt`, "size": 5,
		"expect": map[string]any{"exists": false}}))
	f = next("ghost_file")
	tid, _ = f["transfer_id"].(string)
	out(tid, map[string]any{"state": "ready"})
	<-done
	put = async("PUT", fmt.Sprintf("%s/files/uploads/%s", base, tid), bytes.NewReader(small))
	next("ghost_file") // the data
	if st, _ := call("POST", base+"/close", map[string]any{}); st != 200 {
		t.Fatalf("close: %d", st)
	}
	if rec := <-put; rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "workspace closed") {
		t.Errorf("an upload when the workspace closes: %d %s", rec.Code, rec.Body)
	}

	// An agent without the disk space scan is told so before anything is sent.
	c.caps = map[string]bool{"ghost": true, ghostFilesCap: true, ghostFilesTreeCap: true}
	for op, params := range map[string]string{"files.scan": `{"path":"C:\\"}`, "files.scan_status": `{}`,
		"files.empty":          `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":"` + seenAt + `"}`,
		"files.remove_profile": `{"path":"C:\\Users\\sam","sid":null,"last_used":null}`} {
		_, err := m.filesCall(ctx, &ghostWorkspace{ID: wid, DeviceID: deviceID}, op, json.RawMessage(params))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != "AgentTooOld" {
			t.Errorf("%s on an agent without ghost_files_scan: %v", op, err)
		}
	}

	// An agent with the Files panel but without whole-folder operations is told so before anything is sent.
	c.caps = map[string]bool{"ghost": true, ghostFilesCap: true}
	if _, err := m.filesCall(ctx, &ghostWorkspace{ID: wid, DeviceID: deviceID}, "files.copy", json.RawMessage(`{"path":"C:\\a","to":"C:\\b","name":"a"}`)); err == nil || !strings.Contains(err.Error(), "newer agent") {
		t.Errorf("an agent without ghost_files_tree: %v", err)
	}
	if _, err := m.filesCall(ctx, &ghostWorkspace{ID: wid, DeviceID: deviceID}, "files.delete", json.RawMessage(`{"path":"C:\\a","recursive":true}`)); err == nil {
		t.Error("a recursive delete must not reach an agent that would read it as a plain delete")
	}
	if _, err := m.filesCall(ctx, &ghostWorkspace{ID: wid, DeviceID: deviceID}, "files.delete", json.RawMessage(`{"path":"C:\\a"}`)); err != nil {
		t.Errorf("a plain delete works on that agent: %v", err)
	}

	// An agent without the Files panel is told so.
	c.caps = map[string]bool{"ghost": true}
	if _, err := m.filesConn(ctx, &ghostWorkspace{ID: wid, DeviceID: deviceID}); err == nil || !strings.Contains(err.Error(), "0.1.32") {
		t.Errorf("an old agent: %v", err)
	}
}
