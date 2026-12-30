//go:build integration

// Registering the bundled builds while an update begins (bundle.go), against a real database (a throwaway copy;
// TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run BundleAndMaintenance -v
package rmm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
)

// An update's backup copies the database, then the data folder. From the moment the running work has settled in
// maintenance mode, the folder must stay as it is: no temporary files of a build being signed, and each registered
// build with its file. The builds that are left are registered when maintenance mode ends.
func TestBundleAndMaintenance(t *testing.T) {
	ctx, _, stamp := reviewDB(t)
	m := get(testApp) // the module ImportBuild uses
	sig, err := m.loadSigningSettings(ctx)
	mustDo(t, err)
	if sig.Mode != "" && sig.Mode != "self_signed" && sig.Mode != "uploaded" {
		t.Skipf("signing mode %q", sig.Mode)
	}
	prefix := "1.5.3-bundletest." + stamp
	oldCfg, oldMaint := *m.a.Cfg, m.a.Maint
	m.a.Cfg.DataDir, m.a.Cfg.BundleDir, m.a.Maint = t.TempDir(), t.TempDir(), app.NewMaintenance(m.a.DB)
	var registered json.RawMessage
	_, err = m.a.GetSetting(ctx, bundleSettingKey, &registered)
	mustDo(t, err)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.Maint.End(bg, "")
		_, _ = m.a.DB.Exec(bg, `delete from agent_releases where component = 'remote' and version like $1||'%'`, prefix)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'agent_release' and summary like '%'||$1||'%'`, prefix)
		_, _ = m.a.DB.Exec(bg, `delete from activities where kind = 'server.bundle' and message like '%'||$1||'%'`, prefix)
		if registered != nil {
			_ = m.a.SetSetting(bg, bundleSettingKey, registered)
		} else {
			_, _ = m.a.DB.Exec(bg, `delete from settings where key = $1`, bundleSettingKey)
		}
		m.a.Cfg.DataDir, m.a.Cfg.BundleDir, m.a.Maint = oldCfg.DataDir, oldCfg.BundleDir, oldMaint
		m.invalidateRemote()
	})

	// Three setup files with a program inside, which signing unpacks into the data folder.
	src := t.TempDir()
	mustDo(t, os.WriteFile(filepath.Join(src, "hello.go"), []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o600))
	cmd := exec.Command("go", "build", "-o", "hello.exe", "hello.go")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build a test program: %v\n%s", err, out)
	}
	hello, err := os.ReadFile(filepath.Join(src, "hello.exe"))
	mustDo(t, err)
	setup := filepath.Join(m.a.Cfg.BundleDir, "setup.exe")
	mustDo(t, os.WriteFile(setup, testSetupFile(hello, `.\ITKJ-Remote.exe`), 0o600))
	sum, size, err := fileSHA256(setup)
	mustDo(t, err)
	builds := make([]bundleBuild, 3)
	for i := range builds {
		builds[i] = bundleBuild{Component: "remote", Version: prefix + "." + string(rune('1'+i)), OS: "windows", Arch: "x86_64", File: "setup.exe", SHA256: sum, Size: size}
	}
	raw, err := json.Marshal(map[string]any{"builds": builds})
	mustDo(t, err)
	mustDo(t, os.WriteFile(filepath.Join(m.a.Cfg.BundleDir, "bundle.json"), raw, 0o600))

	agents := filepath.Join(m.a.Cfg.DataDir, "agents")
	files := func() []string { // what a backup would find there
		t.Helper()
		var names []string
		entries, err := os.ReadDir(agents)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	keys := func() []string { // what the database says is there
		t.Helper()
		var names []string
		mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(array_agg(storage_key), '{}') from agent_releases where component = 'remote' and version like $1||'%'`, prefix).Scan(&names))
		slices.Sort(names)
		return names
	}
	temporary := func(name string) bool { return !strings.HasSuffix(name, ".bin") }

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		m.registerBundle(ctx)
	}()
	for deadline := time.Now().Add(30 * time.Second); !slices.ContainsFunc(files(), temporary); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no build is being signed")
		}
	}
	// A build is being signed: an update turns maintenance mode on and waits.
	mustDo(t, m.a.Maint.Start(ctx, app.MaintenanceInfo{Reason: "update test"}))
	wait, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	mustDo(t, m.a.Maint.Settle(wait))
	before := files()
	if slices.ContainsFunc(before, temporary) {
		t.Errorf("temporary files in the data folder when the backup starts: %v", before)
	}
	if k := keys(); !slices.Equal(k, before) || len(k) == 0 || len(k) == len(builds) {
		t.Errorf("the database lists %v, the data folder has %v; want the same, with builds left to register", k, before)
	}
	for range 20 { // the backup reads the folder
		time.Sleep(100 * time.Millisecond)
		if now := files(); !slices.Equal(now, before) {
			t.Fatalf("the data folder changed during the backup: %v, then %v", before, now)
		}
	}
	_, err = m.a.Maint.End(ctx, "")
	mustDo(t, err)
	select {
	case <-finished:
	case <-time.After(2 * time.Minute):
		t.Fatal("the builds that were left were not registered after maintenance mode")
	}
	if k := keys(); len(k) != len(builds) || !slices.Equal(k, files()) {
		t.Errorf("after maintenance mode the database lists %v, the data folder has %v", k, files())
	}
}
