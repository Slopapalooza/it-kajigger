package release

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCreateJSONRefusesATakenName(t *testing.T) {
	dir := t.TempDir()
	if err := CreateJSON(dir, BackupRequestFile, BackupRequest{ID: "first"}, 0o600); err != nil {
		t.Fatal(err)
	}
	err := CreateJSON(dir, BackupRequestFile, BackupRequest{ID: "second"}, 0o600)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create: %v, want fs.ErrExist", err)
	}
	var req BackupRequest
	if found, err := ReadJSON(dir, BackupRequestFile, &req); err != nil || !found || req.ID != "first" {
		t.Fatalf("read back %+v, %v, %v: the first request must stay", req, found, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

func TestWriteJSONReplaces(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"a", "b"} {
		if err := WriteJSON(dir, RequestFile, Request{RunID: id}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var req Request
	if found, err := ReadJSON(dir, RequestFile, &req); err != nil || !found || req.RunID != "b" {
		t.Fatalf("read back %+v, %v, %v", req, found, err)
	}
	if found, err := ReadJSON(filepath.Join(dir, "missing"), RequestFile, &req); found || err != nil {
		t.Fatalf("a missing folder: %v, %v", found, err)
	}
}

func TestReadJSONRefusesALinkOutOfTheFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.json"), []byte(`{"run_id":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "secret.json"), filepath.Join(dir, RequestFile)); err != nil {
		t.Fatal(err)
	}
	var req Request
	if found, err := ReadJSON(dir, RequestFile, &req); err == nil || req.RunID == "secret" {
		t.Fatalf("followed a link out of the folder: %v, %v, %+v", found, err, req)
	}
}
