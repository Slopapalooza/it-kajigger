//go:build integration

// The first-run page of a new, a restored, and an updated server, through the API. Needs a migrated database, and
// works in copies of its tables, so it needs no empty one:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/update -run FirstRunPage
package update_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/core"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/update"
	"kajigger/internal/vault"
)

type testServer struct {
	t   *testing.T
	a   *app.App
	api http.Handler
	dir string // the folder shared with the updater
}

// newTestServer is a server with an empty database: a schema of its own with a copy of every table, which holds only
// the roles.
func newTestServer(t *testing.T) *testServer {
	t.Helper()
	base := os.Getenv("KAJIGGER_DATABASE_URL")
	u, err := url.Parse(base)
	if err != nil || (u.Path != "/kajigger_features" && !strings.HasPrefix(u.Path, "/kajigger_cr_")) {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database (kajigger_features or a kajigger_cr_* copy); refusing to use another")
	}
	ctx := context.Background()
	shared, err := db.Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(shared.Close)
	if err := db.Migrate(ctx, shared); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("firstrun_%d", time.Now().UnixNano())
	if _, err := shared.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := shared.Exec(context.Background(), "drop schema "+schema+" cascade"); err != nil {
			t.Error(err)
		}
	})
	if _, err := shared.Exec(ctx, `do $$ declare n text; begin
		for n in select tablename from pg_tables where schemaname = 'public' loop
			execute format('create table `+schema+`.%I (like public.%I including all)', n, n);
		end loop;
		insert into `+schema+`.roles overriding system value select * from public.roles;
	end $$`); err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema+",public")
	u.RawQuery = q.Encode()
	pool, err := db.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	key := bytes.Repeat([]byte{7}, 32)
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{t: t, dir: t.TempDir()}
	cfg := &config.Config{PublicURL: "http://kajigger.test", MasterKey: key, DataDir: t.TempDir(), UpdateDir: s.dir}
	s.a = &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}, Maint: &app.Maintenance{}}
	s.start()
	return s
}

// start is a (re)start of the server: what is in memory is gone.
func (s *testServer) start() {
	s.t.Helper()
	s.a = &app.App{Cfg: s.a.Cfg, DB: s.a.DB, Vault: s.a.Vault, Auth: s.a.Auth, Maint: s.a.Maint}
	r := chi.NewRouter()
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(s.a.Auth.Middleware)
		priv := api.With(auth.Require)
		core.Mount(api, priv, s.a)
		update.Mount(api, priv, s.a)
	})
	s.api = r
	s.a.PrepareSetup(context.Background())
}

// heartbeat is what the updater on the server says about itself.
func (s *testServer) heartbeat(setupMarker bool) {
	s.t.Helper()
	now := time.Now()
	hb := release.Updater{Version: "1.0.0", StartedAt: now, UpdatedAt: now, Now: now, HostDir: "/opt/itkj", Restores: true, FirstRun: true, SetupMarker: setupMarker}
	if err := release.WriteJSON(s.dir, release.UpdaterFile, hb, 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *testServer) code() string {
	s.t.Helper()
	c, err := s.a.SetupCodeForConsole(context.Background(), false)
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (s *testServer) exec(sql string) {
	s.t.Helper()
	if _, err := s.a.DB.Exec(context.Background(), sql); err != nil {
		s.t.Fatal(err)
	}
}

func (s *testServer) call(method, path, code, body string) (int, map[string]any) {
	s.t.Helper()
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	req.Header.Set("X-Requested-With", "kajigger")
	if code != "" {
		req.Header.Set(app.SetupHeader, code)
	}
	w := httptest.NewRecorder()
	httpx.GuardBodies(s.api).ServeHTTP(w, req) // as the server does
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// want calls the API and compares the status and the error code.
func (s *testServer) want(method, path, code, body string, status int, errCode string) map[string]any {
	s.t.Helper()
	got, out := s.call(method, path, code, body)
	if c, _ := out["code"].(string); got != status || c != errCode {
		s.t.Errorf("%s %s: %d %v; want %d %q", method, path, got, out, status, errCode)
	}
	return out
}

func (s *testServer) wantStatus(open, closed bool) {
	s.t.Helper()
	out := s.want("GET", "/auth/status", "", "", 200, "")
	if out["needs_setup"] != open || out["setup_code_required"] != open || out["setup_closed"] != closed {
		s.t.Errorf("status %v; want open %v, closed %v", out, open, closed)
	}
}

// everyRequest lists the first-run page's requests, but the progress of a restore.
var everyRequest = []struct{ method, path, body string }{
	{"POST", "/auth/setup", admin},
	{"GET", "/setup/restore", ""},
	{"POST", "/setup/restore/uploads", `{"name":"a.itkj-backup","size":1000}`},
	{"PUT", "/setup/restore/uploads/0123456789abcdef0123456789abcdef?offset=0", "x"},
	{"DELETE", "/setup/restore/uploads/0123456789abcdef0123456789abcdef", ""},
	{"POST", "/setup/restore", `{"incoming":"a.itkj-backup"}`},
}

const admin = `{"name":"First Admin","email":"first@example.test","password":"a long enough passphrase 42","company":"Example MSP","mode":"msp"}`

func (s *testServer) wantAllRefused(code string, status int, errCode string) {
	s.t.Helper()
	for _, r := range everyRequest {
		s.want(r.method, r.path, code, r.body, status, errCode)
	}
	var users int
	if err := s.a.DB.QueryRow(context.Background(), `select count(*) from users where email = 'first@example.test'`).Scan(&users); err != nil || users != 0 {
		s.t.Errorf("%d accounts were created (%v)", users, err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, release.RequestFile)); err == nil {
		s.t.Error("the updater got a request")
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, release.UploadDir, "*")); len(left) > 0 {
		s.t.Errorf("uploads were taken: %v", left)
	}
}

func TestFirstRunPageOfANewServer(t *testing.T) {
	s := newTestServer(t)
	s.heartbeat(true)
	s.wantStatus(true, false)
	code := s.code()
	s.wantAllRefused("", 403, "setup_code")
	s.wantAllRefused("ABCD-EFGH-JKLM", 403, "setup_code")

	// With the code the page works, also after a restart.
	s.start()
	if again := s.code(); again != code {
		t.Fatalf("the code changed with the restart: %q, %q", code, again)
	}
	if out := s.want("GET", "/setup/restore", code, "", 200, ""); out["blocked"] != "" {
		t.Errorf("restores are blocked: %v", out["blocked"])
	}
	up := s.want("POST", "/setup/restore/uploads", code, `{"name":"a.itkj-backup","size":1000000}`, 201, "")
	s.want("PUT", fmt.Sprintf("/setup/restore/uploads/%v?offset=0", up["id"]), code, strings.Repeat("x", 500000), 200, "")
	s.want("DELETE", fmt.Sprintf("/setup/restore/uploads/%v", up["id"]), code, "", 204, "")
	s.want("POST", "/auth/setup", strings.ToLower(strings.ReplaceAll(code, "-", "")), admin, 200, "")

	s.wantStatus(false, false)
	s.wantAllRefusedAfterSetup(code)
	if left, _ := release.Exists(s.dir, release.SetupCodeFile); left {
		t.Error("the setup code was not used up")
	}

	// The page stays closed when the accounts are gone, also after a restart, with the old code or without one.
	s.exec(`delete from users`)
	for range 2 {
		s.wantStatus(false, true)
		s.wantAllRefused(code, 409, "setup_closed")
		s.start()
	}
	if _, err := s.a.SetupCodeForConsole(context.Background(), false); err != app.ErrSetupClosed {
		t.Errorf("the command line without --reopen: %v", err)
	}

	// The server's command line opens it again, with another code.
	next, err := s.a.SetupCodeForConsole(context.Background(), true)
	if err != nil || next == code {
		t.Fatalf("reopen: %q, %v", next, err)
	}
	s.wantStatus(true, false)
	s.wantAllRefused(code, 403, "setup_code")
	s.want("POST", "/auth/setup", next, admin, 200, "")
}

// wantAllRefusedAfterSetup: a server with accounts refuses the page's requests, code or not.
func (s *testServer) wantAllRefusedAfterSetup(code string) {
	s.t.Helper()
	for _, r := range everyRequest {
		s.want(r.method, r.path, code, r.body, 409, "set_up")
		s.want(r.method, r.path, "", r.body, 409, "set_up")
	}
}

// A server updated from a version without the record has accounts: nothing changes for it, and its page is closed for
// good from the first start on.
func TestFirstRunPageOfAnExistingServer(t *testing.T) {
	s := newTestServer(t)
	for _, f := range []string{release.SetupCodeFile, release.SetupDoneFile} {
		_ = os.Remove(filepath.Join(s.dir, f))
	}
	s.exec(`insert into users(email, name, role_id) select 'tech@example.test', 'Tech', id from roles where builtin = 'admin'`)
	s.start()
	s.wantStatus(false, false)
	s.wantAllRefusedAfterSetup("")
	if left, _ := release.Exists(s.dir, release.SetupCodeFile); left {
		t.Error("an existing server has a setup code")
	}
	s.exec(`delete from users`)
	s.wantStatus(false, true)
	s.wantAllRefused("", 409, "setup_closed")
}

// A database that is new while the update folder is not: closed until the command line opens it. The other way around
// (the folder is new, the database is not), the first start records the server again.
func TestFirstRunPageWithOneSideNew(t *testing.T) {
	s := newTestServer(t)
	done := release.SetupDone{How: release.SetupRestore, At: time.Now(), RunID: "r1", Backup: "20261217-020000-scheduled"}
	if err := release.WriteJSON(s.dir, release.SetupDoneFile, done, 0o644); err != nil {
		t.Fatal(err)
	}
	s.start()
	s.wantStatus(false, true)
	s.wantAllRefused("", 409, "setup_closed")

	s.exec(`insert into users(email, name, role_id) select 'tech@example.test', 'Tech', id from roles where builtin = 'admin'`)
	s.dir = t.TempDir()
	s.a.Cfg.UpdateDir = s.dir
	s.start()
	if ok, _ := release.Exists(s.dir, release.SetupDoneFile); !ok {
		t.Error("the server was not recorded as set up in the new folder")
	}
	s.exec(`delete from users`)
	s.wantStatus(false, true)
}

// The server hands a restore only to an updater that closes the page, and the progress of a restore is shown without
// the code.
func TestFirstRunPageRestores(t *testing.T) {
	s := newTestServer(t)
	s.heartbeat(false)
	code := s.code()
	out := s.want("GET", "/setup/restore", code, "", 200, "")
	if b, _ := out["blocked"].(string); !strings.Contains(b, "KAJIGGER_UPDATER_IMAGE") {
		t.Errorf("an older updater: blocked %q", b)
	}
	s.want("POST", "/setup/restore", code, `{"incoming":"a.itkj-backup"}`, 409, "")

	var id string
	if err := s.a.DB.QueryRow(context.Background(), `insert into update_runs(kind, backup_name, from_version, to_version, manifest,
		signature, requested_by_name, status) values ('restore', 'b', '1.0.0', '1.0.0', '', '', 'First-run page',
		'{"source":"`+release.SourceFirstRun+`"}') returning id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	s.want("GET", "/setup/restore/runs/"+id, "", "", 200, "")
	s.want("GET", "/setup/restore/runs/00000000-0000-4000-8000-000000000000", "", "", 404, "not_found")
}
