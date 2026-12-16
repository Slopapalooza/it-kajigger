package rmm

import (
	"context"
	"encoding/json"
	"errors"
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
	}
	for _, c := range cases {
		if got := describeChange(c.op, c.params, c.expect); got != c.want {
			t.Errorf("%s: %q, want %q", c.op, got, c.want)
		}
	}
}

func TestFilesOpsAreFiled(t *testing.T) {
	for _, name := range []string{"files.drives", "files.list", "files.properties", "files.hash", "files.download",
		"files.summary", "files.jobs", "files.cancel"} {
		if op, ok := ghostOps[name]; !ok || op.change || op.panel != "files" {
			t.Errorf("%s must be a read of the files panel", name)
		}
	}
	for _, name := range []string{"files.rename", "files.delete", "files.upload", "files.copy", "files.move"} {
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
