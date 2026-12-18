//go:build integration

// Integration tests for the parts of the PSA module that have no HTTP surface: the functions other modules call
// (CreateTicket, AddSystemReply, SaveFile) and the background jobs. They write to the database, so they run only
// against a throwaway one (kajigger_features or a kajigger_cr_* copy) and skip anywhere else:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_cr_psa go test -tags integration ./internal/psa
//
// Configuration comes from server/.env like the server itself. Every test removes the rows it creates.
package psa

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

var testApp *app.App

func TestMain(m *testing.M) {
	// The package directory is server/internal/psa; the server reads .env and ./data relative to server/.
	if err := os.Chdir("../.."); err != nil {
		panic(err)
	}
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		panic(err)
	}
	testApp = &app.App{Cfg: cfg, DB: pool, Vault: v}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

// requireTestDB skips unless the database is a throwaway one these tests may write to (kajigger_features or a
// kajigger_cr_* copy), never the dev server's own database.
func requireTestDB(t *testing.T) {
	t.Helper()
	u := testApp.Cfg.DatabaseURL
	if !strings.Contains(u, "kajigger_features") && !strings.Contains(u, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_* copy")
	}
}

// lockMailSettings makes tests that change the outgoing email settings wait for each other, also across packages
// (go test runs packages at the same time, and they share the database). Call it before saving the settings to restore.
func lockMailSettings(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	conn, err := testApp.DB.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock(7277011)`); err != nil {
		conn.Release()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), `select pg_advisory_unlock(7277011)`)
		conn.Release()
	})
}

// testClient returns any active client to attach test rows to.
func testClient(t *testing.T) int64 {
	t.Helper()
	requireTestDB(t)
	var id int64
	if err := testApp.DB.QueryRow(context.Background(), `select id from clients where archived_at is null order by id limit 1`).Scan(&id); err != nil {
		t.Skipf("no client to test with: %v", err)
	}
	return id
}

func TestCreateTicketMatchesContactAndTakesNotesAndFiles(t *testing.T) {
	ctx, a := context.Background(), testApp
	clientID := testClient(t)
	email := "psa-itest-" + time.Now().Format("150405.000000") + "@example.test"
	var contactID int64
	if err := a.DB.QueryRow(ctx, `insert into contacts(client_id, name, email) values($1, 'PSA Integration Test', $2) returning id`,
		clientID, email).Scan(&contactID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.DB.Exec(ctx, `delete from contacts where id = $1`, contactID) })

	if _, _, err := CreateTicket(ctx, a, TicketInput{ClientID: clientID}); err == nil {
		t.Error("a ticket without a subject was accepted")
	}
	if _, _, err := CreateTicket(ctx, a, TicketInput{Subject: "x", Priority: "urgent"}); err == nil {
		t.Error("an unknown priority was accepted")
	}

	id, number, err := CreateTicket(ctx, a, TicketInput{ClientID: clientID, Subject: "  PSA integration test  ", Details: "Screen is **blank**",
		Source: "agent", RequesterName: "Pat", RequesterEmail: strings.ToUpper(email)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.DB.Exec(ctx, `delete from tickets where id = $1`, id) })
	var gotContact *int64
	var subject, status, priority, source string
	if err := a.DB.QueryRow(ctx, `select contact_id, subject, status, priority, source from tickets where id = $1 and number = $2`, id, number).
		Scan(&gotContact, &subject, &status, &priority, &source); err != nil {
		t.Fatal(err)
	}
	if gotContact == nil || *gotContact != contactID {
		t.Errorf("contact_id = %v, want %d (matched by requester email, ignoring case)", gotContact, contactID)
	}
	if subject != "PSA integration test" || status != "new" || priority != "medium" || source != "agent" {
		t.Errorf("unexpected ticket: %q %s %s %s", subject, status, priority, source)
	}

	if err := AddSystemReply(ctx, a, id, "Alert reset: CPU back to normal"); err != nil {
		t.Fatal(err)
	}
	var kind, author string
	if err := a.DB.QueryRow(ctx, `select kind, author_name from ticket_replies where ticket_id = $1`, id).Scan(&kind, &author); err != nil {
		t.Fatal(err)
	}
	if kind != "system" || author != "System" {
		t.Errorf("reply = %s by %s, want a system reply by System", kind, author)
	}
	if err := AddSystemReply(ctx, a, 1<<60, "nobody home"); err == nil {
		t.Error("a system reply on a missing ticket was accepted")
	}

	// Two files with the same content share one blob; the name never becomes a path.
	content := append([]byte("\x89PNG\r\n\x1a\n"), []byte(email)...)
	var fileIDs []int64
	for _, name := range []string{`..\..\evil/../shot.png`, "second.png"} {
		fid, err := SaveFile(ctx, a, FileInput{ClientID: clientID, EntityType: "ticket", EntityID: id, Name: name, Content: bytes.NewReader(content)})
		if err != nil {
			t.Fatal(err)
		}
		fileIDs = append(fileIDs, fid)
	}
	var name, mime, sha, key string
	var size int64
	if err := a.DB.QueryRow(ctx, `select name, mime, sha256, storage_key, size from files where id = $1`, fileIDs[0]).Scan(&name, &mime, &sha, &key, &size); err != nil {
		t.Fatal(err)
	}
	if name != "shot.png" || mime != "image/png" || size != int64(len(content)) || key != sha[:2]+"/"+sha {
		t.Errorf("unexpected file row: name=%q mime=%q size=%d key=%q", name, mime, size, key)
	}
	path, err := blobPath(a, sha)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := os.ReadFile(path); err != nil || !bytes.Equal(stored, content) {
		t.Errorf("blob at %s does not hold the content (err %v)", path, err)
	}
	m := newModule(a)
	if err := m.deleteFilesWhere(ctx, "id = $1", fileIDs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("blob removed while another row still shares it: %v", err)
	}
	if err := m.deleteFilesWhere(ctx, "id = $1", fileIDs[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("blob still present after its last row was deleted (err %v)", err)
	}
	if _, err := SaveFile(ctx, a, FileInput{Name: "empty.txt", Content: bytes.NewReader(nil)}); err == nil {
		t.Error("an empty file was accepted")
	}
}

func TestAutoCloseTickets(t *testing.T) {
	requireTestDB(t)
	ctx, a := context.Background(), testApp
	// Use our own period, long enough that no ticket already in the database is old enough for it, and put the
	// setting back afterwards (the row, or its absence).
	var before []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'tickets'`).Scan(&before)
	t.Cleanup(func() {
		if before == nil {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = 'tickets'`)
		} else {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1::text::jsonb where key = 'tickets'`, string(before))
		}
	})
	current := map[string]any{}
	_, _ = a.GetSetting(ctx, "tickets", &current)
	current["autoclose_hours"] = 8000
	if err := a.SetSetting(ctx, "tickets", current); err != nil {
		t.Fatal(err)
	}
	hours := autocloseHours(ctx, a)
	if hours != 8000 {
		t.Fatalf("auto-close period reads %d hours, want the 8000 just set", hours)
	}
	// The job closes every stale resolved ticket, so only run it when it can touch nothing but our own rows.
	var others int
	if err := a.DB.QueryRow(ctx, `select count(*) from tickets where status = 'resolved' and updated_at < now() - make_interval(hours => $1)`, hours).Scan(&others); err != nil {
		t.Fatal(err)
	}
	if others > 0 {
		t.Skipf("%d resolved tickets in this database are already due to auto-close", others)
	}
	var stale, fresh int64
	for dst, age := range map[*int64]int{&stale: hours + 1, &fresh: hours - 1} {
		id, _, err := CreateTicket(ctx, a, TicketInput{Subject: "PSA auto-close test"})
		if err != nil {
			t.Fatal(err)
		}
		*dst = id
		t.Cleanup(func() { a.DB.Exec(ctx, `delete from tickets where id = $1`, id) })
		if _, err := a.DB.Exec(ctx, `update tickets set status = 'resolved', resolved_at = now() - make_interval(hours => $2),
			updated_at = now() - make_interval(hours => $2) where id = $1`, id, age); err != nil {
			t.Fatal(err)
		}
	}
	if err := newModule(a).autoCloseTickets(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var closedAt *time.Time
	var notes int
	if err := a.DB.QueryRow(ctx, `select status, closed_at, (select count(*) from ticket_replies r where r.ticket_id = t.id and r.kind = 'system')
		from tickets t where id = $1`, stale).Scan(&status, &closedAt, &notes); err != nil {
		t.Fatal(err)
	}
	if status != "closed" || closedAt == nil || notes != 1 {
		t.Errorf("stale ticket: status=%s closed_at=%v system replies=%d, want closed with one note", status, closedAt, notes)
	}
	if err := a.DB.QueryRow(ctx, `select status from tickets where id = $1`, fresh).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "resolved" {
		t.Errorf("a ticket resolved %d hours ago was closed early (status %s)", hours-1, status)
	}
}

func TestWorkerPassSurvivesPanic(t *testing.T) {
	// A module without an App makes every job dereference nil; the pass must log and return, not crash.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	(&module{}).workerPass(ctx)
}
