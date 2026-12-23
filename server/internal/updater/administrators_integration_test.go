//go:build integration

// The updater's question about a restored database, against the real tables. Needs a migrated database:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/updater -run ActiveAdministrators
//
// Everything happens in a transaction that is rolled back.
package updater

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"kajigger/internal/db"
)

func TestActiveAdministrators(t *testing.T) {
	base := os.Getenv("KAJIGGER_DATABASE_URL")
	u, err := url.Parse(base)
	if err != nil || (u.Path != "/kajigger_features" && !strings.HasPrefix(u.Path, "/kajigger_cr_")) {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database (kajigger_features or a kajigger_cr_* copy); refusing to use another")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, base)
	must(t, err)
	defer pool.Close()
	must(t, db.Migrate(ctx, pool))
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	count := func() (n int) {
		t.Helper()
		must(t, tx.QueryRow(ctx, activeAdministrators).Scan(&n))
		return n
	}
	exec := func(sql string) {
		t.Helper()
		tag, err := tx.Exec(ctx, sql)
		must(t, err)
		if tag.RowsAffected() != 1 {
			t.Fatalf("%s: %d rows", sql, tag.RowsAffected())
		}
	}
	before := count()
	for _, role := range []string{"technician", "readonly"} {
		exec(`insert into users(email, name, role_id) select '` + role + `@administrators.test', 'T', id from roles where builtin = '` + role + `'`)
	}
	if n := count(); n != before {
		t.Errorf("accounts that are no administrators count: %d, want %d", n, before)
	}
	exec(`insert into users(email, name, role_id) select 'admin@administrators.test', 'A', id from roles where builtin = 'admin'`)
	if n := count(); n != before+1 {
		t.Errorf("an administrator does not count: %d, want %d", n, before+1)
	}
	exec(`update users set disabled = true where email = 'admin@administrators.test'`)
	if n := count(); n != before {
		t.Errorf("a disabled administrator counts: %d, want %d", n, before)
	}
}
