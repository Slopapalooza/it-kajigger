//go:build integration

// The health endpoint against a real Postgres. Opt-in and read-only, against kajigger_features only:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/serverhealth -v
package serverhealth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

func TestHealthAgainstPostgres(t *testing.T) {
	url := os.Getenv("KAJIGGER_DATABASE_URL")
	if !strings.Contains(url, "kajigger_features") && !strings.Contains(url, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_* copy")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	dir := t.TempDir()
	for name, size := range map[string]int{"files/ab/blob": 3000, "library/tool.exe": 2000, "agents/agent.msi": 1000, "note.txt": 10} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := &app.App{Cfg: &config.Config{DataDir: dir, UpdateDir: dir, Workers: true}, DB: pool}
	m := &module{a: a, s: newSampler(inContainer())}
	m.s.take(time.Now())
	time.Sleep(300 * time.Millisecond)
	m.s.take(time.Now())

	r := chi.NewRouter()
	r.With(auth.RequireAdmin).Get("/system/health", httpx.H(m.get))
	call := func(u *auth.User) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/system/health", nil)
		req = req.WithContext(auth.WithUser(req.Context(), u))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	if w := call(&auth.User{ID: 2, Name: "tech", Perms: map[string]bool{"devices.view": true}}); w.Code != http.StatusForbidden {
		t.Fatalf("a technician got %d, want 403", w.Code)
	}
	w := call(&auth.User{ID: 1, Name: "admin", Perms: map[string]bool{auth.Admin: true}})
	if w.Code != http.StatusOK {
		t.Fatalf("admin got %d: %s", w.Code, w.Body.String())
	}
	var rep report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	d := rep.Database
	if d.Error != "" || d.Version == "" || d.Size == nil || *d.Size <= 0 || len(d.LargestTables) == 0 || d.PingMS == nil {
		t.Fatalf("database: %+v", d)
	}
	if d.Connections == nil || d.MaxConnections == nil || *d.Connections < 1 || *d.Connections > *d.MaxConnections {
		t.Fatalf("connections: %v of %v", d.Connections, d.MaxConnections)
	}
	f := rep.DataFolder
	if f == nil || f.Bytes != 6010 || f.Files != 4 || len(f.Items) != 4 || f.Items[0].Name != "files" || f.Items[3].Name != "" {
		t.Fatalf("data folder: %+v", f)
	}
	// The data and update folders are one folder here, so one disk with both roles.
	if len(rep.Disks) != 1 || strings.Join(rep.Disks[0].Roles, ",") != "data,update" || rep.Disks[0].Total == 0 {
		t.Fatalf("disks: %+v", rep.Disks)
	}
	if rep.UpdateBackupNeed == nil || *rep.UpdateBackupNeed != uint64(*d.Size)+6010+1<<30 {
		t.Fatalf("update backup need: %v", rep.UpdateBackupNeed)
	}
	if rep.Host.CPUPercent == nil || len(rep.History) != 1 || rep.Status == "" || len(rep.Checks) < 3 {
		t.Fatalf("host %+v, history %d, status %q, checks %+v", rep.Host, len(rep.History), rep.Status, rep.Checks)
	}
	t.Logf("status %s; Postgres %s, %d bytes, %d of %d connections, %.2f ms; largest table %s", rep.Status, d.Version, *d.Size,
		*d.Connections, *d.MaxConnections, *d.PingMS, d.LargestTables[0].Name)
	for _, c := range rep.Checks {
		t.Logf("  %-8s %s: %s", c.Status, c.Title, c.Detail)
	}

	// Without the right to read data_directory (a role that is neither superuser nor in pg_read_all_settings), the
	// figures still come back, with no data directory. Nothing is changed: the role is set in a transaction that is
	// rolled back.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `set local role pg_signal_backend`); err != nil {
		t.Skipf("cannot switch to an unprivileged role here: %v", err)
	}
	var version string
	var size int64
	var conns, maxConns int
	var dataDir *string
	if err := tx.QueryRow(ctx, statsSQL).Scan(&version, &size, &conns, &maxConns, &dataDir); err != nil {
		t.Fatalf("stats as an unprivileged role: %v", err)
	}
	if dataDir != nil || version == "" || size <= 0 {
		t.Fatalf("unprivileged: version %q, size %d, data directory %v", version, size, dataDir)
	}
}
