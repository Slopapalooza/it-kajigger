//go:build integration

package psa

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// TestCredentialImport drives the import endpoints through the access middleware, as the server mounts them: the
// preview shows no secrets and marks likely duplicates, the import seals every secret, skips or keeps duplicates as
// asked, refuses a different file and another client, and audits counts only.
func TestCredentialImport(t *testing.T) {
	requireTestDB(t)
	ctx, a := context.Background(), testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Format("150405.000000")
	newClient := func(name string) int64 {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, name+" "+stamp).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			a.DB.Exec(context.Background(), `delete from audit_log where client_id = $1`, id)
			a.DB.Exec(context.Background(), `delete from clients where id = $1`, id)
		})
		return id
	}
	clientID, otherClient := newClient("Credential import"), newClient("Credential import other")

	// An existing credential the first sample record duplicates: same username, same host, different name.
	user, err := a.Vault.Seal("admin")
	if err != nil {
		t.Fatal(err)
	}
	var existingID int64
	if err := a.DB.QueryRow(ctx, `insert into credentials (client_id, name, uri, username_enc) values ($1, 'Firewall', 'https://FW.example.test/login', $2)
		returning id`, clientID, user).Scan(&existingID); err != nil {
		t.Fatal(err)
	}

	// Same name as the sample's note, but a username the note lacks: a duplicate only when usernames are not compared.
	other, err := a.Vault.Seal("someone")
	if err != nil {
		t.Fatal(err)
	}
	var noteTwinID int64
	if err := a.DB.QueryRow(ctx, `insert into credentials (client_id, name, username_enc) values ($1, 'wi-fi NOTES', $2) returning id`,
		clientID, other).Scan(&noteTwinID); err != nil {
		t.Fatal(err)
	}

	sample, err := os.ReadFile(filepath.Join("internal", "psa", "credimport", "testdata", "bitwarden.json"))
	if err != nil {
		t.Fatal(err)
	}

	m := newModule(a)
	var as *auth.User
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), as)))
		})
	})
	router.Use(access.Middleware(a.DB))
	router.Route("/api/v1/credentials", m.credentialRoutes)
	tech := &auth.User{Name: "Import test", Role: "technician", Perms: map[string]bool{"credentials.view": true, "credentials.edit": true, "credentials.reveal": true},
		AllClients: true}
	noReveal := &auth.User{Name: "Import test", Role: "technician", Perms: map[string]bool{"credentials.view": true, "credentials.edit": true}, AllClients: true}
	limited := &auth.User{Name: "Import test", Role: "technician", Perms: tech.Perms, ClientIDs: []int64{clientID}}
	viewer := &auth.User{Name: "Import test", Role: "technician", Perms: map[string]bool{"credentials.view": true}, AllClients: true}

	call := func(u *auth.User, path string, file []byte, fields map[string]string) (int, map[string]any, string) {
		t.Helper()
		as = u
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, v := range fields {
			_ = mw.WriteField(k, v)
		}
		fw, _ := mw.CreateFormFile("file", "bitwarden_export.json")
		_, _ = fw.Write(file)
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/api/v1/credentials"+path, &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, rec.Body.String()
	}
	cid := strconv.FormatInt(clientID, 10)

	// Preview.
	code, prev, raw := call(tech, "/import/preview", sample, map[string]string{"client_id": cid})
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, raw)
	}
	for _, secret := range []string{"not-a-real-pass", "JBSWY3DPEHPK3PXP", "4111111111111111", "Serial", "Admin portal", "BEGIN KEY"} {
		if strings.Contains(raw, secret) {
			t.Errorf("the preview answer has a secret or note: %q", secret)
		}
	}
	if prev["format"] != "bitwarden_json" || prev["total"] != float64(4) || prev["duplicates"] != float64(1) || prev["ignored"] != float64(1) {
		t.Fatalf("preview summary: %v", prev)
	}
	items := prev["items"].([]any)
	first := items[0].(map[string]any)
	if first["name"] != "Edge firewall" || first["username"] != "admin" || first["folder"] != "Network/Firewalls" ||
		first["has_password"] != true || first["has_otp_secret"] != true || first["suggested"] != true {
		t.Errorf("first row: %v", first)
	}
	if dup, _ := first["duplicate"].(map[string]any); dup == nil || dup["id"] != float64(existingID) {
		t.Errorf("first row duplicate = %v, want credential %d", first["duplicate"], existingID)
	}
	if card := items[2].(map[string]any); card["suggested"] != false || card["reason"] != "Payment details" {
		t.Errorf("card row: %v", card)
	}
	fingerprint, _ := prev["fingerprint"].(string)
	if items[1].(map[string]any)["duplicate"] != nil {
		t.Errorf("the note is a duplicate of a credential with another username: %v", items[1])
	}

	// Without the right to reveal, usernames are not compared: the note matches its namesake by name alone, so the
	// preview answers nothing about the sealed username.
	code, blind, raw := call(noReveal, "/import/preview", sample, map[string]string{"client_id": cid})
	if code != http.StatusOK || blind["duplicates"] != float64(2) || blind["fingerprint"] != fingerprint {
		t.Fatalf("preview without reveal: %d %s", code, raw)
	}
	if dup, _ := blind["items"].([]any)[1].(map[string]any)["duplicate"].(map[string]any); dup == nil || dup["id"] != float64(noteTwinID) {
		t.Errorf("without reveal, the note's duplicate = %v, want credential %d", dup, noteTwinID)
	}

	// Refusals.
	importFields := func(rows, dups, fp string) map[string]string {
		return map[string]string{"client_id": cid, "format": "bitwarden_json", "rows": rows, "duplicates": dups, "fingerprint": fp}
	}
	if code, _, raw := call(tech, "/import", sample, importFields("[0,1]", "skip", strings.Repeat("0", 64))); code != http.StatusConflict {
		t.Errorf("a different fingerprint: %d %s", code, raw)
	}
	changed := bytes.Replace(sample, []byte(`"Wi-Fi notes"`), []byte(`"Wi-Fi notes 2"`), 1)
	if code, _, raw := call(tech, "/import", changed, importFields("[0,1]", "skip", fingerprint)); code != http.StatusConflict {
		t.Errorf("a changed file: %d %s", code, raw)
	}
	for _, rows := range []string{"[9]", "[1,1]", "[-1]", "first"} {
		if code, _, raw := call(tech, "/import", sample, importFields(rows, "skip", fingerprint)); code != http.StatusBadRequest {
			t.Errorf("rows %s: %d %s", rows, code, raw)
		}
	}
	if code, _, raw := call(tech, "/import", sample, importFields("[1]", "maybe", fingerprint)); code != http.StatusBadRequest {
		t.Errorf("duplicates=maybe: %d %s", code, raw)
	}
	if code, _, raw := call(limited, "/import/preview", sample, map[string]string{"client_id": strconv.FormatInt(otherClient, 10)}); code != http.StatusForbidden {
		t.Errorf("a limited technician previewing for another client: %d %s", code, raw)
	}
	if code, _, raw := call(viewer, "/import/preview", sample, map[string]string{"client_id": cid}); code != http.StatusForbidden {
		t.Errorf("a technician without credentials.edit: %d %s", code, raw)
	}
	if code, _, raw := call(tech, "/import/preview", []byte(`{"encrypted": true, "items": []}`), map[string]string{"client_id": cid}); code != http.StatusBadRequest ||
		!strings.Contains(raw, "encrypted") {
		t.Errorf("an encrypted export: %d %s", code, raw)
	}
	if code, _, raw := call(tech, "/import/preview", bytes.Repeat([]byte("a"), 21<<20), map[string]string{"client_id": cid}); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a 21 MiB file: %d %.200s", code, raw)
	}
	var n int
	a.DB.QueryRow(ctx, `select count(*) from credentials where client_id = $1`, clientID).Scan(&n)
	if n != 2 {
		t.Fatalf("refused imports wrote %d credentials", n-2)
	}

	// Import the duplicate, the note, and the SSH key, skipping duplicates; a limited technician of this client may.
	code, res, raw := call(limited, "/import", sample, importFields("[0,1,3]", "skip", fingerprint))
	if code != http.StatusOK || res["imported"] != float64(2) || res["skipped_duplicates"] != float64(1) || res["not_selected"] != float64(1) {
		t.Fatalf("import: %d %s", code, raw)
	}
	type cred struct {
		name, description, uri         string
		username, password, otp, notes string
		hasChanged                     bool
		changed                        time.Time
	}
	load := func() map[string]cred {
		rows, err := a.DB.Query(ctx, `select name, coalesce(description, ''), coalesce(uri, ''), username_enc, password_enc, otp_secret_enc, notes_enc,
			password_changed_at from credentials where client_id = $1 and id <> all($2)`, clientID, []int64{existingID, noteTwinID})
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]cred{}
		for rows.Next() {
			var c cred
			sealed := make([][]byte, 4)
			var changed *time.Time
			if err := rows.Scan(&c.name, &c.description, &c.uri, &sealed[0], &sealed[1], &sealed[2], &sealed[3], &changed); err != nil {
				t.Fatal(err)
			}
			for i, dst := range []*string{&c.username, &c.password, &c.otp, &c.notes} {
				if *dst, err = a.Vault.Open(sealed[i]); err != nil {
					t.Fatal(err)
				}
			}
			if changed != nil {
				c.hasChanged, c.changed = true, *changed
			}
			out[c.name] = c
		}
		return out
	}
	got := load()
	if len(got) != 2 {
		t.Fatalf("imported %d credentials, want 2: %v", len(got), got)
	}
	if note := got["Wi-Fi notes"]; note.notes != "Guest network rotates monthly" || note.password != "" || note.hasChanged {
		t.Errorf("note: %+v", note)
	}
	if key := got["Deploy key"]; !strings.Contains(key.notes, "Private key: -----BEGIN KEY-----") {
		t.Errorf("SSH key notes: %q", key.notes)
	}
	var rawPassword []byte
	a.DB.QueryRow(ctx, `select notes_enc from credentials where client_id = $1 and name = 'Deploy key'`, clientID).Scan(&rawPassword)
	if bytes.Contains(rawPassword, []byte("BEGIN KEY")) {
		t.Error("the notes are stored in clear text")
	}

	// Import the duplicate anyway.
	code, res, raw = call(tech, "/import", sample, importFields("[0]", "import", fingerprint))
	if code != http.StatusOK || res["imported"] != float64(1) || res["skipped_duplicates"] != float64(0) {
		t.Fatalf("import with duplicates: %d %s", code, raw)
	}
	fw := load()["Edge firewall"]
	if fw.username != "admin" || fw.password != "not-a-real-pass-1" || fw.otp != "JBSWY3DPEHPK3PXP" || fw.uri != "https://fw.example.test" ||
		fw.description != "Network/Firewalls" || !strings.Contains(fw.notes, "Serial: FW-0001") || !strings.Contains(fw.notes, "https://10.0.0.1:8443") {
		t.Errorf("firewall: %+v", fw)
	}
	if !fw.hasChanged || fw.changed.UTC().Format("2006-01-02") != "2025-06-01" {
		t.Errorf("firewall password_changed_at = %v, want the export's 2025-06-01", fw.changed)
	}

	// The audit log has one entry per import, with counts and no secrets.
	rows, err := a.DB.Query(ctx, `select summary, coalesce(meta::text, '') from audit_log where client_id = $1 and action = 'import'
		and entity_type = 'credential' order by id`, clientID)
	if err != nil {
		t.Fatal(err)
	}
	var summaries []string
	for rows.Next() {
		var summary, meta string
		if err := rows.Scan(&summary, &meta); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"not-a-real-pass", "JBSWY3DPEHPK3PXP", "admin", "Edge firewall"} {
			if strings.Contains(summary+meta, secret) {
				t.Errorf("the audit entry has %q: %s %s", secret, summary, meta)
			}
		}
		summaries = append(summaries, summary)
	}
	rows.Close()
	want := []string{
		"Imported 2 credentials from Bitwarden (JSON); skipped 1 likely duplicate; 1 not selected",
		"Imported 1 credential from Bitwarden (JSON); 3 not selected",
	}
	if strings.Join(summaries, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit summaries:\n%s\nwant:\n%s", strings.Join(summaries, "\n"), strings.Join(want, "\n"))
	}
}
