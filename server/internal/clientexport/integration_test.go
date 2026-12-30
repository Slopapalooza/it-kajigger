//go:build integration

// The whole life of an export against a real database. Needs a migrated test database (kajigger_features or a
// kajigger_cr_* copy); it removes what it makes.
package clientexport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/aeszip/ziptest"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/kdbx/kdbxtest"
	"kajigger/internal/netbox"
	"kajigger/internal/vault"
)

const testPassword = "a-password-for-this-test"

type harness struct {
	t      *testing.T
	a      *app.App
	m      *module
	srv    *httptest.Server
	as     *auth.User // who the requests come from
	admin  *auth.User
	client int64
	other  int64
	from   string // the Sec-Fetch-Site header of the requests
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	if err := os.Chdir("../.."); err == nil {
		t.Cleanup(func() { _ = os.Chdir("internal/clientexport") })
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "kajigger_features") && !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database (kajigger_features or a kajigger_cr_* copy); refusing to use another")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = t.TempDir()
	h := &harness{t: t, a: &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}, Maint: app.NewMaintenance(pool)}}
	h.m = &module{h.a}

	stamp := strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	hash, err := auth.HashPassword(testPassword)
	h.ok(err)
	h.client = h.insert(`insert into clients(name, phone, notes) values($1, '555-0100', 'pays late') returning id`, "Harborview "+stamp)
	h.other = h.insert(`insert into clients(name) values($1) returning id`, "Neighbor "+stamp)
	uid := h.insert(`insert into users(email, name, password_hash, role_id) values($1, 'Export Tester', $2, (select id from roles where builtin = 'admin')) returning id`,
		"export"+stamp+"@example.test", hash)
	h.admin = &auth.User{ID: uid, Name: "Export Tester", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	h.as = h.admin
	t.Cleanup(func() {
		for _, q := range []string{`delete from client_exports where client_id = any($1) or created_by = $2`, `delete from audit_log where client_id = any($1) or user_id = $2`,
			`delete from files where client_id = any($1) or uploaded_by = $2`, `delete from tickets where client_id = any($1) or created_by = $2`,
			`delete from devices where client_id = any($1) and $2::bigint is not null`, `delete from recovery_keys where client_id = any($1) and $2::bigint is not null`,
			`delete from admin_passwords where client_id = any($1) and $2::bigint is not null`, `delete from clients where id = any($1) and $2::bigint is not null`,
			`delete from custom_fields where key like 'cexp\_%' and $1::bigint[] is not null and $2::bigint is not null`, `delete from users where $1::bigint[] is not null and id = $2`} {
			if _, err := pool.Exec(ctx, q, []int64{h.client, h.other}, uid); err != nil {
				t.Logf("clean up: %v", err)
			}
		}
	})

	r := chi.NewRouter()
	r.Route("/api/v1", func(api chi.Router) {
		priv := api.With(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), h.as)))
			})
		}, access.Middleware(pool))
		Mount(priv, h.a)
	})
	h.srv = httptest.NewServer(r)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) ok(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) insert(sql string, args ...any) int64 {
	h.t.Helper()
	var id int64
	h.ok(h.a.DB.QueryRow(context.Background(), sql, args...).Scan(&id))
	return id
}

func (h *harness) seal(s string) []byte {
	h.t.Helper()
	b, err := h.a.Vault.Seal(s)
	h.ok(err)
	return b
}

// blob stores content the way uploads do and returns its digest.
func (h *harness) blob(content string) string {
	h.t.Helper()
	sum := digest(content)
	dir := filepath.Join(h.a.Cfg.DataDir, "files", sum[:2])
	h.ok(os.MkdirAll(dir, 0o750))
	h.ok(os.WriteFile(filepath.Join(dir, sum), []byte(content), 0o600))
	return sum
}

func (h *harness) call(method, path string, body any) (int, map[string]any, []byte) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, h.srv.URL+"/api/v1/client-exports"+path, bytes.NewReader(b))
	h.ok(err)
	req.Header.Set("Range", "bytes=0-9") // ignored: a download is always the whole file
	if h.from != "" {
		req.Header.Set("Sec-Fetch-Site", h.from)
	}
	resp, err := http.DefaultClient.Do(req)
	h.ok(err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	h.ok(err)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, raw
}

func (h *harness) want(status int, method, path string, body any) map[string]any {
	h.t.Helper()
	got, out, raw := h.call(method, path, body)
	if got != status {
		h.t.Fatalf("%s %s: %d, want %d: %.300s", method, path, got, status, raw)
	}
	return out
}

// make asks for an export and builds it. It returns the export's path and its row once ready.
func (h *harness) make(days int, notes bool) (string, map[string]any) {
	h.t.Helper()
	row := h.want(201, "POST", "", map[string]any{"client_id": h.client, "days": days, "include_notes": notes, "password": testPassword})
	path := fmt.Sprintf("/%.0f", row["id"])
	h.ok(h.m.buildNext(context.Background()))
	row = h.want(200, "GET", path, nil)
	if row["status"] != "ready" {
		h.t.Fatalf("the export is %v: %v", row["status"], row["error"])
	}
	return path, row
}

// open downloads an export and opens it with the keys the page shows.
func (h *harness) open(path string) (files, secrets map[string]string) {
	h.t.Helper()
	keys := h.want(200, "POST", path+"/reveal", nil)
	status, _, raw := h.call("GET", path+"/download", nil)
	if status != 200 {
		h.t.Fatalf("download: %d", status)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	h.ok(err)
	files = map[string]string{}
	for _, f := range zr.File {
		b, err := ziptest.Open(f, keys["zip_key"].(string))
		if err != nil {
			h.t.Fatalf("%s: %v", f.Name, err)
		}
		_, rel, _ := strings.Cut(f.Name, "/")
		files[rel] = string(b)
	}
	secrets, err = kdbxtest.Open([]byte(files["Passwords.kdbx"]), keys["vault_key"].(string))
	h.ok(err)
	return files, secrets
}

// fill gives the client a record of every kind, next to records that must not come along.
func (h *harness) fill() {
	c, o, u := h.client, h.other, h.admin.ID
	h.insert(`insert into contacts(client_id, name, title, department, email, phone, extension, mobile, is_primary, is_billing, is_technical, notes)
		values($1, 'Ann Boss', 'Owner', 'Front office', 'ann@example.test', '555-0101', '12', '555-0102', true, true, true, 'difficult') returning id`, c)
	h.exec(`update clients set abbreviation = 'HRB', type = 'Dental', website = 'https://harborview.test', email = 'office@harborview.test', address = '1 Pier Road',
		city = 'Portland', state = 'ME', postal_code = '04101', country = 'US' where id = $1`, c)
	h.insert(`insert into contacts(client_id, name, archived_at) values($1, 'Archived Person', now()) returning id`, c)
	h.insert(`insert into contacts(client_id, name) values($1, 'Neighbor Person') returning id`, o)
	vendor := h.insert(`insert into vendors(client_id, name, description, contact_name, phone, email, website, account_number, hours, sla, code)
		values($1, 'Internet Inc', 'Fiber line', 'Vic Vendor', '555-0103', 'help@internet.test', 'https://internet.test', 'A-77', '8 to 5', '4 hours', 'PIN-5') returning id`, c)
	h.insert(`insert into domains(client_id, name, description, registrar_id, dns_host_id, web_host_id, mail_host_id, expires_at, ip, name_servers, mail_servers, txt_records)
		values($1, 'harborview.test', 'Main domain', $2, $2, $2, $2, '2027-05-06', '192.0.2.10', 'ns1.internet.test', 'mx1.internet.test', 'v=spf1 -all') returning id`, c, vendor)
	h.insert(`insert into certificates(client_id, name, domain, port, description, issued_by, subject, expires_at, public_key)
		values($1, 'Web server', 'www.harborview.test', 8443, 'Portal', 'Test CA', 'CN=www', '2027-01-02', 'PEM-1') returning id`, c)
	h.insert(`insert into software(client_id, name, version, description, type, license_type, seats, purchase_date, expires_at, vendor_id, key_enc)
		values($1, 'Office suite', '2026', 'For the front desk', 'Productivity', 'Device', 5, '2026-02-03', '2027-02-04', $2, $3) returning id`, c, vendor, h.seal("LICENSE-1"))

	device := func(client int64, name, approval string) int64 {
		return h.insert(`insert into devices(client_id, machine_id, agent_key_hash, hostname, serial, approval, notes) values($1, $2, $2, $3, 'SN1', $4, 'ugly') returning id`,
			client, fmt.Sprintf("cexp-%d-%s", client, name), name, approval)
	}
	pc := device(c, "FRONTDESK", "approved")
	device(c, "UNAPPROVED", "pending")
	moved := device(o, "MOVED", "approved")
	key := `insert into recovery_keys(device_id, client_id, device_name, mount_point, protector_id, password_enc) values($1, $2, $3, 'C:', $4, $5) returning id`
	h.insert(key, pc, c, "FRONTDESK", "KEY-1", h.seal("111-222"))
	h.insert(key, nil, c, "OLDPC", "KEY-2", h.seal("333-444"))   // its device record was deleted
	h.insert(key, moved, c, "MOVED", "KEY-3", h.seal("555-666")) // the device belongs to the other client now
	h.insert(`insert into admin_passwords(device_id, client_id, device_name, part_id, rotation_id, account_name, account_sid, password_enc, state)
		values($1, $2, 'FRONTDESK', 1, gen_random_uuid(), 'localadmin', '', $3, 'current') returning id`, pc, c, h.seal("local-1"))
	h.insert(`insert into admin_passwords(device_id, client_id, device_name, part_id, rotation_id, account_name, account_sid, password_enc, state)
		values($1, $2, 'FRONTDESK', 1, gen_random_uuid(), 'localadmin', '', $3, 'replaced') returning id`, pc, c, h.seal("local-0"))

	cred := `insert into credentials(client_id, name, username_enc, password_enc, otp_secret_enc, notes_enc, archived_at)
		values($1, $2, $3, $4, $5, $6, case when $7 then now() end) returning id`
	h.insert(cred, c, "Odd", h.seal("ro\x01ot"), h.seal("odd-pass"), nil, nil, false)
	h.insert(cred, c, "Firewall", h.seal("admin"), h.seal("fw-pass"), h.seal("JBSWY3DPEHPK3PXP"), h.seal("recovery: 42"), false)
	h.insert(cred, c, "Broken", h.seal("root"), []byte("sealed with another master key...."), nil, nil, false)
	h.insert(cred, c, "Old firewall", nil, h.seal("old-pass"), nil, nil, true)
	h.insert(cred, o, "Neighbor firewall", nil, h.seal("neighbor-pass"), nil, nil, false)

	field := func(label, typ, technicians string) int64 {
		return h.insert(`insert into custom_fields(entity, key, label, type, technicians) values('client', $1, $2, $3, $4) returning id`,
			"cexp_"+strings.ToLower(strings.ReplaceAll(label, " ", "_")), label, typ, technicians)
	}
	value := func(field int64, value *string, enc []byte) {
		_, err := h.a.DB.Exec(context.Background(), `insert into custom_field_values(field_id, client_id, value, value_enc) values($1, $2, $3, $4)`, field, c, value, enc)
		h.ok(err)
	}
	text, hidden := "B-12", "script only"
	value(field("Gate code", "secret", "edit"), nil, h.seal("gate-9876"))
	value(field("Building", "text", "read"), &text, nil)
	value(field("Automation", "text", "hidden"), &hidden, nil)

	folder := h.insert(`insert into folders(client_id, kind, name) values($1, 'document', 'Network') returning id`, c)
	sub := h.insert(`insert into folders(client_id, kind, name, parent_id) values($1, 'document', 'Remote', $2) returning id`, c, folder)
	article := h.insert(`insert into documents(client_id, folder_id, title, content) values($1, $2, 'VPN setup', 'Steps') returning id`, c, sub)
	h.insert(`insert into documents(client_id, title, content, archived_at) values($1, 'Old VPN', 'x', now()) returning id`, c)
	h.insert(`insert into documents(client_id, title, content) values($1, 'Neighbor article', 'x') returning id`, o)
	ticket := h.insert(`insert into tickets(client_id, subject, created_by) values($1, 'Printer: jam', $2) returning id`, c, u)
	neighbors := h.insert(`insert into tickets(client_id, subject, created_by) values($1, 'Neighbor printer', $2) returning id`, o, u)

	files := h.insert(`insert into folders(client_id, kind, name) values($1, 'file', 'Plans') returning id`, c)
	file := func(client any, name, entity string, id any, internal bool, folder any) {
		sum := h.blob("content of " + name)
		h.insert(`insert into files(client_id, name, size, sha256, storage_key, entity_type, entity_id, internal, folder_id, uploaded_by)
			values($1, $2, $3, $4, $4, nullif($5, ''), $6, $7, $8, $9) returning id`, client, name, len("content of "+name), sum, entity, id, internal, folder, u)
	}
	file(c, "floor.pdf", "", nil, false, files)
	file(c, "vpn.png", "document", article, false, nil)
	file(c, "jam.jpg", "ticket", ticket, false, nil)
	file(c, "internal.txt", "ticket", ticket, true, nil)
	file(c, "receipt.pdf", "purchase", 1, false, nil)
	file(o, "neighbor.pdf", "", nil, false, nil)
	file(o, "neighbor.jpg", "ticket", neighbors, false, nil)
	file(nil, "shared.pdf", "", nil, false, nil)
}

func TestExport(t *testing.T) {
	h := newHarness(t)
	h.fill()
	ctx := context.Background()
	if p := h.want(200, "GET", fmt.Sprintf("/preview?client_id=%d", h.client), nil); p["credentials"] != 3.0 || p["files"] != 3.0 || p["recovery_keys"] != 2.0 || p["devices"] != 1.0 {
		t.Errorf("preview: %v", p)
	}

	// Who may ask.
	ask := func(over map[string]any) map[string]any {
		in := map[string]any{"client_id": h.client, "days": 7, "password": testPassword}
		for k, v := range over {
			in[k] = v
		}
		return in
	}
	h.want(400, "POST", "", ask(map[string]any{"days": 31}))
	h.want(400, "POST", "", ask(map[string]any{"days": 0}))
	h.want(404, "POST", "", ask(map[string]any{"client_id": 1 << 40}))
	if e := h.want(403, "POST", "", ask(map[string]any{"password": "wrong"})); e["code"] != "password_required" {
		t.Errorf("wrong password: %v", e)
	}
	key := *h.admin
	key.ViaAPIKey = true
	h.as = &key
	h.want(403, "POST", "", ask(nil))
	h.as = &auth.User{ID: h.admin.ID, Name: "Technician", Role: "technician", AllClients: true,
		Perms: map[string]bool{"credentials.reveal": true, "credentials.view": true, "docs.edit": true, "clients.edit": true}}
	h.want(403, "POST", "", ask(nil))
	h.want(403, "GET", "", nil)
	limited := &auth.User{ID: h.admin.ID, Name: "Limited", Role: "technician", ClientIDs: []int64{h.other}, Perms: map[string]bool{"clients.export": true}}
	h.as = limited
	h.want(403, "POST", "", ask(nil))
	h.want(403, "GET", fmt.Sprintf("/preview?client_id=%d", h.client), nil)
	h.as = h.admin
	var n int
	h.ok(h.a.DB.QueryRow(ctx, `select count(*) from client_exports where client_id = $1`, h.client).Scan(&n))
	if n != 0 {
		t.Fatalf("%d exports were made by refused requests", n)
	}

	path, row := h.make(3, false)
	files, secrets := h.open(path)

	// What is in it, and nothing else.
	var ticket int64
	h.ok(h.a.DB.QueryRow(ctx, `select number from tickets where client_id = $1`, h.client).Scan(&ticket))
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{"Documentation/Certificates.md", "Documentation/Contacts.md", "Documentation/Devices.md", "Documentation/Domains.md", "Documentation/Files.md",
		"Documentation/Knowledge base/Network/Remote/VPN setup.md", "Documentation/Licenses.md", "Documentation/Overview.md", "Documentation/Vendors.md",
		"Files/Articles/VPN setup/vpn.png", "Files/Plans/floor.pdf", fmt.Sprintf("Files/Tickets/%d/jam.jpg", ticket), "Passwords.kdbx", "Read me first.txt"}
	if !slices.Equal(names, want) {
		t.Errorf("files:\n%s\nwant:\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
	for path, want := range map[string]string{
		"Credentials/Firewall/UserName": "admin", "Credentials/Firewall/Password": "fw-pass", "Credentials/Firewall/TimeOtp-Secret-Base32": "JBSWY3DPEHPK3PXP",
		"Credentials/Odd/UserName": "root", "Credentials/Odd/Password": "odd-pass",
		"Credentials/Firewall/Notes": "recovery: 42", "Credentials/Broken/UserName": "root", "Credentials/Broken/Password": "",
		"BitLocker recovery keys/FRONTDESK C:/Password": "111-222", "BitLocker recovery keys/OLDPC C:/Password": "333-444",
		"Local administrator passwords/FRONTDESK/Password": "local-1", "License keys/Office suite/Password": "LICENSE-1",
	} {
		if got, ok := secrets[path]; !ok || got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	all := fmt.Sprint(files, secrets)
	for _, s := range []string{"Neighbor", "neighbor", "Archived Person", "Old firewall", "Old VPN", "UNAPPROVED", "MOVED", "555-666", "local-0", "script only",
		"internal.txt", "receipt.pdf", "shared.pdf", "pays late", "difficult", "ugly"} {
		if strings.Contains(all, s) {
			t.Errorf("the export holds %q", s)
		}
	}
	for _, s := range []string{"gate-9876", "B-12", "Ann Boss", "Owner", "Front office", "ann@example.test", "555-0101", "| 12 |", "555-0102", "Primary, Billing, Technical",
		"HRB", "Dental", "https://harborview.test", "office@harborview.test", "Portland, ME 04101", "Fiber line", "Vic Vendor", "555-0103", "help@internet.test",
		"https://internet.test", "A-77", "8 to 5", "4 hours", "PIN-5", "Main domain", "2027-05-06", "192.0.2.10", "ns1.internet.test", "mx1.internet.test", "v=spf1 -all",
		"www.harborview.test", "8443", "Portal", "Test CA", "CN=www", "2027-01-02", "PEM-1", "For the front desk", "Productivity", "2026-02-03", "2027-02-04",
		"Internet Inc", "content of floor.pdf", fmt.Sprintf("Ticket %d: Printer: jam", ticket)} {
		if !strings.Contains(all, s) {
			t.Errorf("the export does not hold %q", s)
		}
	}
	if strings.Contains(files["Documentation/Overview.md"], "gate-9876") {
		t.Error("a secret field is in the documentation")
	}
	if w := fmt.Sprint(row["warnings"]); !strings.Contains(w, "Credentials: Odd held characters") {
		t.Errorf("characters that were left out were not reported: %s", w)
	}
	if w := fmt.Sprint(row["warnings"]); !strings.Contains(w, "The password of Broken") {
		t.Errorf("a password that does not open was not reported: %s", w)
	}
	ready, _ := time.Parse(time.RFC3339, row["ready_at"].(string))
	expires, _ := time.Parse(time.RFC3339, row["expires_at"].(string))
	if d := expires.Sub(ready); d != 72*time.Hour {
		t.Errorf("kept for %v, want 3 days", d)
	}

	// With notes.
	h.want(200, "DELETE", path, nil)
	path, _ = h.make(1, true)
	files, _ = h.open(path)
	if all := fmt.Sprint(files); !strings.Contains(all, "pays late") || !strings.Contains(all, "difficult") || !strings.Contains(all, "ugly") {
		t.Error("the notes are missing")
	}

	// The list and the audit log never hold a key.
	keys := h.want(200, "POST", path+"/reveal", nil)
	_, _, list := h.call("GET", fmt.Sprintf("?client_id=%d", h.client), nil)
	var audit string
	h.ok(h.a.DB.QueryRow(ctx, `select string_agg(action || ' ' || summary || ' ' || coalesce(meta::text, ''), E'\n' order by id) from audit_log where entity_type = 'client_export' and client_id = $1`, h.client).Scan(&audit))
	for _, k := range []string{keys["zip_key"].(string), keys["vault_key"].(string)} {
		if bytes.Contains(list, []byte(k)) || strings.Contains(audit, k) {
			t.Error("a key is in the list or the audit log")
		}
	}
	for _, action := range []string{"create ", "download ", "view_secret ", "delete "} {
		if !strings.Contains(audit, action) {
			t.Errorf("the audit log has no %q:\n%s", action, audit)
		}
	}

	// Someone else's export, and an API key.
	h.as = limited
	h.want(403, "POST", path+"/reveal", nil)
	h.want(403, "GET", path+"/download", nil)
	h.want(403, "DELETE", path, nil)
	if l := h.want(200, "GET", "", nil); l["total"] != 0.0 {
		t.Errorf("a limited technician sees other clients' exports: %v", l)
	}
	h.as = &key
	h.want(403, "POST", path+"/reveal", nil)
	h.want(403, "GET", path+"/download", nil)
	h.want(403, "DELETE", path, nil)
	h.as = h.admin

	// A link on another site.
	for from, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "none": 200} {
		h.from = from
		h.want(want, "GET", path+"/download", nil)
	}
	h.from = ""
}

func (h *harness) stored() []string {
	h.t.Helper()
	entries, err := os.ReadDir(Dir(h.a))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	_, err := h.a.DB.Exec(context.Background(), sql, args...)
	h.ok(err)
}

// noKeys fails unless the row has given up its file and both keys.
func (h *harness) noKeys(path, status string) {
	h.t.Helper()
	var got string
	var empty bool
	h.ok(h.a.DB.QueryRow(context.Background(), `select status, file_name is null and zip_key_enc is null and vault_key_enc is null from client_exports where id = $1::text::bigint`,
		strings.TrimPrefix(path, "/")).Scan(&got, &empty))
	if got != status || !empty {
		h.t.Errorf("the export is %s (want %s), without file and keys: %v", got, status, empty)
	}
}

func TestExpiry(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Over at once, also before the sweep comes by.
	path, _ := h.make(30, false)
	h.ok(h.m.sweep(ctx))
	if len(h.stored()) != 1 {
		t.Fatalf("the sweep took a file that has not expired: %v", h.stored())
	}
	h.exec(`update client_exports set expires_at = now() where client_id = $1`, h.client)
	h.want(410, "GET", path+"/download", nil)
	h.want(410, "POST", path+"/reveal", nil)
	if row := h.want(200, "GET", path, nil); row["status"] != "expired" {
		t.Errorf("status %v before the sweep", row["status"])
	}
	h.ok(h.m.sweep(ctx))
	h.noKeys(path, "expired")
	if f := h.stored(); len(f) != 0 {
		t.Errorf("left on the server: %v", f)
	}
	h.want(410, "DELETE", path, nil)
	var by string
	h.ok(h.a.DB.QueryRow(ctx, `select user_name from audit_log where entity_type = 'client_export' and action = 'expire' and client_id = $1`, h.client).Scan(&by))
	if by != "System" {
		t.Errorf("the expiry was recorded as done by %q", by)
	}

	// Deleted by hand.
	path, _ = h.make(30, false)
	h.want(200, "DELETE", path, nil)
	h.noKeys(path, "deleted")
	h.want(410, "GET", path+"/download", nil)
	if f := h.stored(); len(f) != 0 {
		t.Errorf("left on the server: %v", f)
	}

	// The database refuses keys without a ready export.
	if _, err := h.a.DB.Exec(ctx, `update client_exports set zip_key_enc = 'x' where client_id = $1`, h.client); err == nil {
		t.Error("a deleted export took a key")
	}

	// What a crash leaves.
	h.ok(os.MkdirAll(Dir(h.a), 0o700))
	old, fresh, foreign := randomName()+".part", randomName()+".part", "keep me"
	for _, n := range []string{old, fresh, foreign} {
		h.ok(os.WriteFile(filepath.Join(Dir(h.a), n), []byte("x"), 0o600))
	}
	past := time.Now().Add(-2 * time.Hour)
	h.ok(os.Chtimes(filepath.Join(Dir(h.a), old), past, past))
	h.ok(os.Chtimes(filepath.Join(Dir(h.a), foreign), past, past))
	path, _ = h.make(30, false)
	h.exec(`update client_exports set ready_at = now() - interval '1 hour' where status = 'ready' and client_id = $1`, h.client)
	h.ok(h.m.sweep(ctx))
	if f := h.stored(); len(f) != 3 || slices.Contains(f, old) {
		t.Errorf("after the sweep: %v", f)
	}

	// The folder is away for a while: the keys stay, because a copy may have been downloaded.
	away := Dir(h.a) + "-away"
	h.ok(os.Rename(Dir(h.a), away))
	for _, empty := range []bool{false, true} {
		if empty {
			h.ok(os.Mkdir(Dir(h.a), 0o700))
		}
		h.ok(h.m.sweep(ctx))
		if row := h.want(200, "GET", path, nil); row["status"] != "ready" || row["file_missing"] != true {
			t.Errorf("without its file the export is %v, missing: %v", row["status"], row["file_missing"])
		}
		if e := h.want(404, "GET", path+"/download", nil); e["code"] != "file_missing" {
			t.Errorf("download without the file: %v", e)
		}
	}
	h.ok(os.Remove(Dir(h.a)))
	h.ok(os.Rename(away, Dir(h.a)))
	h.ok(h.m.sweep(ctx))
	if row := h.want(200, "GET", path, nil); row["status"] != "ready" || row["file_missing"] != false || row["file_name"] != nil {
		t.Errorf("with its file back: %v", row)
	}
	h.open(path)
	h.want(200, "DELETE", path, nil)
}

// Several workers at once make an export once, and one that is deleted while it is made leaves nothing.
func TestAtTheSameTime(t *testing.T) {
	h := newHarness(t)
	h.fill()
	ctx := context.Background()
	ask := map[string]any{"client_id": h.client, "days": 7, "password": testPassword}
	path := fmt.Sprintf("/%.0f", h.want(201, "POST", "", ask)["id"])
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() { errs[i] = h.m.buildNext(ctx) })
	}
	wg.Wait()
	h.ok(errors.Join(errs...))
	var attempts int
	h.ok(h.a.DB.QueryRow(ctx, `select attempts from client_exports where id = $1::text::bigint`, path[1:]).Scan(&attempts))
	if row := h.want(200, "GET", path, nil); row["status"] != "ready" || attempts != 1 || len(h.stored()) != 1 {
		t.Errorf("the export is %v after %d tries, with files %v", row["status"], attempts, h.stored())
	}
	h.want(200, "DELETE", path, nil)

	path = fmt.Sprintf("/%.0f", h.want(201, "POST", "", ask)["id"])
	var once sync.Once
	defer h.fakeNetBox(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { h.want(200, "DELETE", path, nil) }) // while the build waits for NetBox
		_, _ = io.WriteString(w, `{"count":0,"results":[]}`)
	})()
	h.ok(h.m.buildNext(ctx))
	h.noKeys(path, "deleted")
	if f := h.stored(); len(f) != 0 {
		t.Errorf("left on the server: %v", f)
	}
}

func TestQueue(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ask := map[string]any{"client_id": h.client, "days": 7, "password": testPassword}
	row := h.want(201, "POST", "", ask)
	path := fmt.Sprintf("/%.0f", row["id"])
	h.want(409, "POST", "", ask)
	h.want(409, "GET", path+"/download", nil)
	h.want(409, "POST", path+"/reveal", nil)
	h.want(200, "DELETE", path, nil)
	h.ok(h.m.buildNext(ctx))
	h.noKeys(path, "deleted")
	if f := h.stored(); len(f) != 0 {
		t.Errorf("a canceled export was made: %v", f)
	}

	// Another server's build is left alone while it shows signs of life, and taken over when it stops.
	path = fmt.Sprintf("/%.0f", h.want(201, "POST", "", ask)["id"])
	h.exec(`update client_exports set status = 'building', attempts = 1, heartbeat_at = now() - interval '1 minute' where client_id = $1 and status = 'queued'`, h.client)
	h.ok(h.m.buildNext(ctx))
	if row := h.want(200, "GET", path, nil); row["status"] != "building" {
		t.Errorf("a running build was taken over: %v", row["status"])
	}
	h.exec(`update client_exports set heartbeat_at = now() - interval '10 minutes' where client_id = $1 and status = 'building'`, h.client)
	h.ok(h.m.buildNext(ctx))
	if row := h.want(200, "GET", path, nil); row["status"] != "ready" {
		t.Errorf("an abandoned build was not taken over: %v", row["status"])
	}
	h.want(200, "DELETE", path, nil)

	// Three tries, then it has failed.
	path = fmt.Sprintf("/%.0f", h.want(201, "POST", "", ask)["id"])
	h.exec(`update client_exports set status = 'building', attempts = 3, heartbeat_at = now() - interval '10 minutes' where client_id = $1 and status = 'queued'`, h.client)
	h.ok(h.m.buildNext(ctx))
	h.ok(h.m.sweep(ctx))
	h.noKeys(path, "failed")

	// A server that stops puts its build back without counting it as a try.
	path = fmt.Sprintf("/%.0f", h.want(201, "POST", "", ask)["id"])
	stopping, stop := context.WithCancel(ctx)
	netboxDown := h.fakeNetBox(func(w http.ResponseWriter, _ *http.Request) { stop(); <-stopping.Done(); w.WriteHeader(500) })
	_ = h.m.buildNext(stopping)
	netboxDown()
	var status string
	var attempts int
	h.ok(h.a.DB.QueryRow(ctx, `select status, attempts from client_exports where id = $1::text::bigint`, path[1:]).Scan(&status, &attempts))
	if status != "queued" || attempts != 0 {
		t.Errorf("after a stop the export is %s with %d tries", status, attempts)
	}
}

// fakeNetBox links the client to a tenant of a stand-in NetBox until the returned function (or the test) ends it.
func (h *harness) fakeNetBox(answer http.HandlerFunc) func() {
	h.t.Helper()
	ctx := context.Background()
	const cfgKey, tokenKey = "netbox", "netbox.token"
	var cfg, token []byte
	_ = h.a.DB.QueryRow(ctx, `select value from settings where key = $1`, cfgKey).Scan(&cfg)
	_ = h.a.DB.QueryRow(ctx, `select value_enc from settings where key = $1`, tokenKey).Scan(&token)
	srv := httptest.NewServer(answer)
	h.ok(h.a.SetSetting(ctx, cfgKey, netbox.Config{URL: srv.URL, VerifyTLS: true}))
	h.ok(h.a.SetSecret(ctx, tokenKey, "test-token"))
	h.exec(`update clients set netbox_tenant_id = 9 where id = $1`, h.client)
	done := false
	end := func() {
		if done {
			return
		}
		done = true
		srv.Close()
		h.exec(`update clients set netbox_tenant_id = null where id = $1`, h.client)
		h.exec(`delete from settings where key in ($1, $2)`, cfgKey, tokenKey)
		if cfg != nil {
			h.exec(`insert into settings(key, value) values($1, $2)`, cfgKey, cfg)
		}
		if token != nil {
			h.exec(`insert into settings(key, value_enc) values($1, $2)`, tokenKey, token)
		}
	}
	h.t.Cleanup(end)
	return end
}

func TestInfrastructure(t *testing.T) {
	h := newHarness(t)
	defer h.fakeNetBox(func(w http.ResponseWriter, r *http.Request) {
		tenant := map[string]any{"id": 9, "name": "Harborview"}
		items := []map[string]any{}
		switch strings.Trim(r.URL.Path, "/") {
		case "api/dcim/sites":
			items = append(items, map[string]any{"id": 1, "name": "Main office", "tenant": tenant, "status": map[string]any{"value": "active", "label": "Active"}})
		case "api/wireless/wireless-lans":
			items = append(items, map[string]any{"id": 2, "ssid": "Office", "tenant": tenant, "auth_psk": "wifi-key-1"})
		case "api/status":
			_, _ = io.WriteString(w, `{"netbox-version":"4.5.10"}`)
			return
		case "api/dcim/devices":
			items = append(items, map[string]any{"id": 5, "name": "sw1", "tenant": tenant})
		case "api/dcim/interfaces":
			if r.URL.Query().Get("device_id") == "5" {
				items = append(items, map[string]any{"id": 6, "name": "eth0", "device": map[string]any{"id": 5, "name": "sw1"}})
			}
		case "api/dcim/racks":
			http.Error(w, `{"detail":"no permission"}`, http.StatusForbidden)
			return
		}
		if q := r.URL.Query(); q.Get("tenant_id") != "9" && q.Get("object_id") != "9" && q.Get("device_id") != "5" && q.Get("site_id") != "1" {
			t.Errorf("asked NetBox without the tenant or a record of it: %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"count": len(items), "results": items})
	})()
	path, row := h.make(7, false)
	files, secrets := h.open(path)
	if !strings.Contains(files["Documentation/Infrastructure/Sites.md"], "| Main office | Active |") {
		t.Errorf("sites: %q", files["Documentation/Infrastructure/Sites.md"])
	}
	if !strings.Contains(files["Documentation/Infrastructure/Interfaces.md"], "| sw1 | eth0 |") {
		t.Errorf("interfaces: %q", files["Documentation/Infrastructure/Interfaces.md"])
	}
	if secrets["Wi-Fi keys/Office/Password"] != "wifi-key-1" || strings.Contains(files["Documentation/Infrastructure/Wireless LANs.md"], "wifi-key-1") {
		t.Error("the Wi-Fi key is not in the vault, or it is in the documentation")
	}
	if w := fmt.Sprint(row["warnings"]); !strings.Contains(w, "Racks are missing") {
		t.Errorf("warnings: %s", w)
	}
	h.want(200, "DELETE", path, nil)
}
