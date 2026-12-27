package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"kajigger/internal/httpx"
)

func TestCheckLocalPath(t *testing.T) {
	for _, p := range []string{`C:\`, `C:\Users\sam\report.pdf`, `d:/data/x.txt`, `Z:\a b\c`} {
		if err := checkLocalPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"", "  ", `\\server\share\x`, `//server/share/x`, `\\?\C:\x`, `\\.\PhysicalDrive0`, `\??\C:\x`,
		`C:`, `C:x`, `report.pdf`, `\Windows`, `1:\x`, "C:\\" + strings.Repeat("a", fileMaxPath*3)} {
		if err := checkLocalPath(p); err == nil {
			t.Errorf("%q must be refused", p)
		}
	}
	var he *httpx.Error
	if err := checkLocalPath(`\\server\share`); !errors.As(err, &he) || he.Code != "PathRefused" {
		t.Errorf("a network path must say why: %v", err)
	}
}

func TestPathParts(t *testing.T) {
	cases := []struct{ path, base, parent string }{
		{`C:\Users\sam\report.pdf`, "report.pdf", `C:\Users\sam`},
		{`C:\report.pdf`, "report.pdf", `C:\`},
		{`C:/Temp/x/`, "x", `C:\Temp`},
	}
	for _, c := range cases {
		if b, p := baseName(c.path), parentOf(c.path); b != c.base || p != c.parent {
			t.Errorf("%q: %q %q", c.path, b, p)
		}
	}
}

func TestDescribeFileChange(t *testing.T) {
	cases := []struct {
		op             string
		params, expect map[string]any
		want           string
	}{
		{"files.create_folder", map[string]any{"path": `C:\Data\Reports 2027`}, nil, `Create folder C:\Data\Reports 2027`},
		{"files.rename", map[string]any{"path": `C:\a.txt`, "new_name": "b.txt"}, nil, `Rename C:\a.txt to b.txt`},
		{"files.delete", map[string]any{"path": `C:\a.txt`}, map[string]any{"kind": "file"}, `Delete C:\a.txt`},
		{"files.delete", map[string]any{"path": `C:\Old`}, map[string]any{"kind": "folder"}, `Delete folder C:\Old`},
		{"files.upload", map[string]any{"path": `C:\Tools\x.exe`, "size": float64(12), "sha256": "ab"}, nil,
			`Upload x.exe to C:\Tools (12 bytes, SHA-256 ab)`},
		{"files.delete", map[string]any{"path": `C:\Old`, "recursive": true},
			map[string]any{"kind": "folder", "files": float64(3), "folders": float64(1), "links": float64(0), "bytes": float64(12)},
			`Delete folder C:\Old and everything in it (3 files, 1 folders, 0 links, 12 bytes)`},
		{"files.copy", map[string]any{"path": `C:\a.txt`, "to": `D:\Backup\`, "name": "a.txt"}, map[string]any{"kind": "file"},
			`Copy C:\a.txt to D:\Backup\a.txt`},
		{"files.move", map[string]any{"path": `C:\Old`, "to": `C:\Archive`, "name": "Old (2)"}, map[string]any{"kind": "folder"},
			`Move folder C:\Old to C:\Archive\Old (2)`},
		{"files.empty", map[string]any{"path": `C:\Windows\Temp`, "older_than_hours": float64(24)}, map[string]any{"kind": "folder"},
			`Empty C:\Windows\Temp, except what changed in the last 24 hours`},
		{"files.empty", map[string]any{"path": `C:\Users\sam\AppData\Local\Temp`, "older_than_hours": float64(1)}, nil,
			`Empty C:\Users\sam\AppData\Local\Temp, except what changed in the last hour`},
		{"files.empty", map[string]any{"path": `C:\$Recycle.Bin`, "older_than_hours": float64(0)}, nil,
			`Empty the recycle bin on C:, for every user`},
		{"files.empty", map[string]any{"path": `d:/$RECYCLE.BIN/`, "older_than_hours": float64(48)}, nil,
			`Empty the recycle bin on D:, for every user, except what was deleted in the last 48 hours`},
		{"files.empty", map[string]any{"path": `C:\$Recycle.Bin`, "older_than_hours": float64(1)}, nil,
			`Empty the recycle bin on C:, for every user, except what was deleted in the last hour`},
		{"files.empty", map[string]any{"path": `C:\Data\$Recycle.Bin`, "older_than_hours": float64(0)}, nil,
			`Empty C:\Data\$Recycle.Bin`},
		{"files.remove_profile", map[string]any{"path": `C:\Users\sam`, "sid": "S-1-5-21-1-2-3-1001", "last_used": nil}, nil,
			`Remove the user profile C:\Users\sam (S-1-5-21-1-2-3-1001) and everything in it`},
		{"files.remove_profile", map[string]any{"path": `C:\Users\old`, "sid": nil, "last_used": nil}, nil,
			`Remove the leftover profile folder C:\Users\old and everything in it`},
	}
	for _, c := range cases {
		if got := describeChange(c.op, c.params, c.expect); got != c.want {
			t.Errorf("%s: %q, want %q", c.op, got, c.want)
		}
	}
}

func TestFilesOpsAreFiled(t *testing.T) {
	for _, name := range []string{"files.drives", "files.list", "files.properties", "files.hash", "files.download",
		"files.summary", "files.jobs", "files.cancel", "files.scan", "files.scan_status", "files.scan_list", "files.scan_largest",
		"files.scan_places", "files.scan_cancel"} {
		if op, ok := ghostOps[name]; !ok || op.change || op.panel != "files" {
			t.Errorf("%s must be a read of the files panel", name)
		}
	}
	for _, name := range []string{"files.create_folder", "files.rename", "files.delete", "files.upload", "files.copy", "files.move", "files.empty",
		"files.remove_profile"} {
		if op, ok := ghostOps[name]; !ok || !op.change || op.panel != "files" {
			t.Errorf("%s must be a change of the files panel", name)
		}
	}
}

// Transfers go through their own routes: /call refuses them before it looks at the device.
func TestFilesCallRefusesTransfers(t *testing.T) {
	var m *module
	ws := &ghostWorkspace{ID: 1}
	for _, op := range []string{"files.download", "files.upload"} {
		if _, err := m.filesCall(context.Background(), ws, op, json.RawMessage(`{"path":"C:\\x"}`)); err == nil {
			t.Errorf("%s through /call must be refused", op)
		}
	}
}

func TestFileTransfersAreClaimedOnce(t *testing.T) {
	tt := &transferTable{m: map[string]*fileTransfer{}}
	ws := &ghostWorkspace{ID: 7}
	d := &fileTransfer{id: "tr-d", workspaceID: 7, deviceID: 3, userID: 1}
	if err := tt.add(d); err != nil {
		t.Fatal(err)
	}
	if _, err := tt.claim("tr-d", ws, 1, false); err == nil {
		t.Fatal("a download the agent has not opened must not be claimed")
	}
	tt.open(d, `C:\x`, "x", 3, nil)
	if _, err := tt.claim("tr-d", ws, 2, false); err == nil {
		t.Fatal("another technician must not claim it")
	}
	if _, err := tt.claim("tr-d", &ghostWorkspace{ID: 8}, 1, false); err == nil {
		t.Fatal("another workspace must not claim it")
	}
	if _, err := tt.claim("tr-d", ws, 1, true); err == nil {
		t.Fatal("a download must not be claimed as an upload")
	}
	if got, err := tt.claim("tr-d", ws, 1, false); err != nil || got != d {
		t.Fatalf("claim: %v", err)
	}
	if _, err := tt.claim("tr-d", ws, 1, false); err == nil {
		t.Fatal("a download link works once")
	}

	late := &fileTransfer{id: "tr-late", workspaceID: 7, userID: 1}
	_ = tt.add(late)
	tt.open(late, `C:\y`, "y", 1, nil)
	late.created = time.Now().Add(-fileDownloadValid - time.Second)
	if _, err := tt.claim("tr-late", ws, 1, false); err == nil {
		t.Fatal("a download link expires after a minute")
	}

	tt.endWorkspace(7, "the workspace closed")
	select {
	case <-d.ended:
		if d.endedWhy() != "the workspace closed" {
			t.Fatalf("why: %q", d.endedWhy())
		}
	default:
		t.Fatal("closing the workspace must end its transfers")
	}
}

func TestFileTransfersPerTechnician(t *testing.T) {
	tt := &transferTable{m: map[string]*fileTransfer{}}
	for i := range fileTransfersEach {
		if err := tt.add(&fileTransfer{id: "tr-" + string(rune('a'+i)), userID: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tt.add(&fileTransfer{id: "tr-z", userID: 1}); err == nil {
		t.Fatal("a technician's transfers are limited")
	}
	if err := tt.add(&fileTransfer{id: "tr-other", userID: 2}); err != nil {
		t.Fatalf("another technician is not limited by them: %v", err)
	}
	// Ones never claimed are forgotten after two minutes.
	tt.mu.Lock()
	for _, x := range tt.m {
		x.created = time.Now().Add(-3 * time.Minute)
	}
	tt.mu.Unlock()
	if err := tt.add(&fileTransfer{id: "tr-z", userID: 1}); err != nil {
		t.Fatalf("stale transfers must be forgotten: %v", err)
	}
}

func TestFileFramesReachOnlyTheirTransfer(t *testing.T) {
	m := &module{}
	tr := &fileTransfer{id: "tr-frames", workspaceID: 5, deviceID: 9, userID: 1}
	if err := ghostTransfers.add(tr); err != nil {
		t.Fatal(err)
	}
	defer ghostTransfers.remove(tr.id)
	frame := func(ws int64, seq int) []byte {
		b, _ := json.Marshal(map[string]any{"workspace_id": ws, "transfer_id": "tr-frames", "seq": seq, "data": "eA=="})
		return b
	}
	_ = m.onGhostFileOut(context.Background(), &agentConn{deviceID: 10}, frame(5, 0))
	_ = m.onGhostFileOut(context.Background(), &agentConn{deviceID: 9}, frame(6, 0))
	if len(tr.frames) != 0 {
		t.Fatal("frames from another device or workspace must be dropped")
	}
	c := &agentConn{deviceID: 9}
	for i := range cap(tr.frames) {
		_ = m.onGhostFileOut(context.Background(), c, frame(5, i))
	}
	if len(tr.frames) != cap(tr.frames) {
		t.Fatalf("frames: %d", len(tr.frames))
	}
	_ = m.onGhostFileOut(context.Background(), c, frame(5, 999))
	select {
	case <-tr.ended:
	default:
		t.Fatal("a transfer that cannot keep up must end, never block the agent's reader")
	}
}

func TestAttachmentNames(t *testing.T) {
	if got := attachment("report.pdf"); got != `attachment; filename=report.pdf` {
		t.Errorf("plain: %q", got)
	}
	if got := attachment(`Überblick "Q4".xlsx`); !strings.Contains(got, "filename*=utf-8''") || strings.Contains(got, `"Q4"`) {
		t.Errorf("non-ASCII: %q", got)
	}
}

func TestWholeFolderOperationsNeedTheirCapability(t *testing.T) {
	for _, op := range []string{"files.summary", "files.copy", "files.move", "files.jobs", "files.cancel"} {
		if !needsFilesTree(op, false) {
			t.Errorf("%s needs ghost_files_tree", op)
		}
	}
	if !needsFilesTree("files.delete", true) || needsFilesTree("files.delete", false) || needsFilesTree("files.list", false) {
		t.Error("only a recursive delete needs it among the older operations")
	}
}

func TestNewFoldersNeedTheirCapability(t *testing.T) {
	old := map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true, ghostFilesScanCap: true, ghostFilesSavedCap: true}
	var he *httpx.Error
	if err := filesAgentCan(old, "files.create_folder", false); !errors.As(err, &he) || he.Code != "AgentTooOld" || !strings.Contains(he.Message, "newer agent") {
		t.Errorf("files.create_folder on an agent without ghost_files_create: %v", err)
	}
	if err := filesAgentCan(map[string]bool{ghostFilesCap: true, ghostFilesCreateCap: true}, "files.create_folder", false); err != nil {
		t.Errorf("files.create_folder on an agent with ghost_files_create: %v", err)
	}
	for p, want := range map[string]bool{`C:\`: true, `c:/`: true, `C:\\`: true, `C:\Data`: false, `C:\Data\`: false} {
		if isDriveRoot(p) != want {
			t.Errorf("%q: a drive's root is %v", p, !want)
		}
	}
}

func TestDiskSpaceOperationsNeedTheirCapability(t *testing.T) {
	old := map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true}
	scans := map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true, ghostFilesScanCap: true}
	saves := map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true, ghostFilesScanCap: true, ghostFilesSavedCap: true}
	for _, caps := range []map[string]bool{old, scans} {
		var he *httpx.Error
		if err := filesAgentCan(caps, "files.scan_open", false); !errors.As(err, &he) || he.Code != "AgentTooOld" {
			t.Errorf("files.scan_open on an agent that saves no scans: %v", err)
		}
	}
	if err := filesAgentCan(saves, "files.scan_open", false); err != nil {
		t.Errorf("files.scan_open on an agent that saves scans: %v", err)
	}
	for _, op := range []string{"files.scan", "files.scan_status", "files.scan_list", "files.scan_largest", "files.scan_places",
		"files.scan_cancel", "files.empty", "files.remove_profile"} {
		err := filesAgentCan(old, op, false)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusConflict || he.Code != "AgentTooOld" || !strings.Contains(he.Message, "newer agent") {
			t.Errorf("%s on an agent without ghost_files_scan: %v", op, err)
		}
		if err := filesAgentCan(scans, op, false); err != nil {
			t.Errorf("%s on an agent with ghost_files_scan: %v", op, err)
		}
	}
	for _, op := range []string{"files.list", "files.delete", "files.summary", "files.jobs", "files.cancel"} {
		if err := filesAgentCan(old, op, true); err != nil {
			t.Errorf("%s does not need ghost_files_scan: %v", op, err)
		}
	}
	if err := filesAgentCan(map[string]bool{ghostFilesCap: true}, "files.delete", true); err == nil || !strings.Contains(err.Error(), "0.1.35") {
		t.Errorf("a recursive delete on an agent without ghost_files_tree: %v", err)
	}
}

func TestWorkspaceSaysWhatTheAgentCanDo(t *testing.T) {
	m := &module{hub: newHub()}
	m.hub.add(&agentConn{deviceID: 1, caps: map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true}})
	m.hub.add(&agentConn{deviceID: 2, caps: map[string]bool{ghostFilesCap: true, ghostFilesTreeCap: true, ghostFilesScanCap: true, ghostFilesCreateCap: true}})
	for deviceID, want := range map[int64]bool{1: false, 2: true, 3: false} { // 3 is offline
		row := map[string]any{"device_id": deviceID}
		m.decorateWorkspace(row, nil)
		if row["files_scan_supported"] != want {
			t.Errorf("device %d: files_scan_supported is %v", deviceID, row["files_scan_supported"])
		}
		if row["files_create_supported"] != want {
			t.Errorf("device %d: files_create_supported is %v", deviceID, row["files_create_supported"])
		}
	}
}

func TestFilesScanCallChecks(t *testing.T) {
	good := []struct {
		op, params string
		wait       time.Duration
	}{
		{"files.scan", `{"path":"C:\\"}`, 0},
		{"files.scan_open", `{"path":"C:\\"}`, fileScanWait},
		{"files.scan_status", ``, 0},
		{"files.scan_status", `{}`, 0},
		{"files.scan_list", `{"scan_id":"s-4c1e"}`, fileScanWait},
		{"files.scan_list", `{"scan_id":"s-4c1e","path":"C:\\Users","sort":"allocated","desc":true}`, fileScanWait},
		{"files.scan_largest", `{"scan_id":"s-4c1e","path":null,"limit":100}`, fileScanWait},
		{"files.scan_places", `{"scan_id":"s-4c1e"}`, 0},
		{"files.scan_cancel", `{"scan_id":"s-4c1e"}`, 0},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":"2026-12-26T14:02:11.0412345Z"}`, 0},
		{"files.empty", `{"path":"C:\\$Recycle.Bin","older_than_hours":0,"seen_at":"2026-12-26T14:02:11.0412345Z"}`, 0},
		{"files.empty", `{"path":"C:\\$Recycle.Bin","older_than_hours":8760,"seen_at":"2026-12-26T14:02:11Z"}`, 0},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":"S-1-5-21-1-2-3-1001","last_used":"2024-03-01T08:00:00.1234567Z"}`, 0},
		{"files.remove_profile", `{"path":"C:\\Users\\ana","sid":"S-1-12-1-4294967295-2-3-4","last_used":null}`, 0},
		{"files.remove_profile", `{"path":"C:\\Users\\old","sid":null}`, 0},
	}
	for _, c := range good {
		if wait, err := filesScanCall(c.op, json.RawMessage(c.params)); err != nil || wait != c.wait {
			t.Errorf("%s %s: wait %v, %v", c.op, c.params, wait, err)
		}
	}

	const seen = `"seen_at":"2026-12-26T14:02:11.0412345Z"`
	bad := []struct{ op, params string }{
		{"files.scan", ``},
		{"files.scan", `{}`},
		{"files.scan", `[]`},
		{"files.scan", `{"path":""}`},
		{"files.scan", `{"path":"Users"}`},
		{"files.scan_open", ``},
		{"files.scan_open", `{"path":"Users"}`},
		{"files.scan_list", ``},
		{"files.scan_list", `{"path":"C:\\"}`},
		{"files.scan_list", `{"scan_id":""}`},
		{"files.scan_list", `{"scan_id":"s-1","path":""}`},
		{"files.scan_list", `{"scan_id":"s-1","path":"Users"}`},
		{"files.scan_largest", `{"path":"C:\\"}`},
		{"files.scan_largest", `{"scan_id":"../x"}`},
		{"files.scan_largest", `{"scan_id":"s-1","path":"C:"}`},
		{"files.scan_places", `{}`},
		{"files.scan_places", `{"scan_id":"s 1"}`},
		{"files.scan_cancel", `{}`},
		{"files.scan_cancel", `{"scan_id":"` + strings.Repeat("a", 65) + `"}`},
		{"files.empty", ``},
		{"files.empty", `{"older_than_hours":24,` + seen + `}`},
		{"files.empty", `{"path":"Temp","older_than_hours":24,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp",` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":null,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":-1,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":8761,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":1.5,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":"24",` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":99999999999999999999,` + seen + `}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":""}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":"2026-12-26"}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":"2026-12-26 14:02:11"}`},
		{"files.empty", `{"path":"C:\\Windows\\Temp","older_than_hours":24,"seen_at":1798293731}`},
		{"files.remove_profile", ``},
		{"files.remove_profile", `{"sid":"S-1-5-21-1-2-3-1001"}`},
		{"files.remove_profile", `{"path":"sam","sid":"S-1-5-21-1-2-3-1001"}`},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":""}`},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":"CONTOSO\\sam"}`},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":"S-1-5-21-1-2-3-1001.bak"}`},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":7}`},
		{"files.remove_profile", `{"path":"C:\\Users\\sam","sid":"S-1-5-21-1-2-3-1001","last_used":"yesterday"}`},
	}
	for _, c := range bad {
		_, err := filesScanCall(c.op, json.RawMessage(c.params))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest || he.Message == "" {
			t.Errorf("%s %s must be refused with 400: %v", c.op, c.params, err)
		}
	}

	for op, rest := range map[string]string{"files.scan": "", "files.scan_open": "", "files.scan_list": `,"scan_id":"s-1"`, "files.scan_largest": `,"scan_id":"s-1"`,
		"files.empty": `,"older_than_hours":24,` + seen, "files.remove_profile": `,"sid":null`} {
		_, err := filesScanCall(op, json.RawMessage(`{"path":"\\\\server\\share"`+rest+`}`))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest || he.Code != "PathRefused" {
			t.Errorf("%s on a network path must say why: %v", op, err)
		}
	}
}

func TestEmptyLeftText(t *testing.T) {
	for result, want := range map[string]string{
		`{"failed_count":3,"left_count":1,"newer_count":40}`: ". Left because they are in use or protected: 4",
		`{"failed_count":0,"left_count":0,"newer_count":40}`: "",
		`null`: "",
		``:     "",
	} {
		if got := emptyLeftText(json.RawMessage(result)); got != want {
			t.Errorf("%s: %q, want %q", result, got, want)
		}
	}
}

func TestFileNamesAndOpIDs(t *testing.T) {
	for _, ok := range []string{"a.txt", "Report (2).xlsx", "ünïcode"} {
		if !validFileName(ok) {
			t.Errorf("%q should be a valid name", ok)
		}
	}
	for _, bad := range []string{"", "  ", `a\b`, "a/b", "a:b"} {
		if validFileName(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
	if !validOpID("op-abc_123") || validOpID("") || validOpID("op 1") || validOpID("op/../x") {
		t.Error("op ids are letters, digits, - and _")
	}
}
