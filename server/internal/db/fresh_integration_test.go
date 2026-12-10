//go:build integration

// Fresh-install check: every migration applies to an empty database, in file order (a new install) and in the order
// existing databases ran them (the 0099_* files after 0100-0120), and both give the same schema as an existing,
// migrated database.
//
// It creates and drops two databases, kajigger_cr_fresh and kajigger_cr_fresh2, next to the one in
// KAJIGGER_DATABASE_URL, so it runs only when KAJIGGER_FRESH_DB=1 and that URL names a kajigger_cr_ database.

package db

import (
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var freshNames = []string{"kajigger_cr_fresh", "kajigger_cr_fresh2"}

func TestFreshInstall(t *testing.T) {
	base := os.Getenv("KAJIGGER_DATABASE_URL")
	if os.Getenv("KAJIGGER_FRESH_DB") != "1" {
		t.Skip("set KAJIGGER_FRESH_DB=1 (and KAJIGGER_DATABASE_URL to a kajigger_cr_ database) to run")
	}
	u, err := url.Parse(base)
	if err != nil || !strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), "kajigger_cr_") {
		t.Fatal("KAJIGGER_DATABASE_URL must name a kajigger_cr_ database")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	drop := func() {
		for _, n := range freshNames {
			if _, err := admin.Exec(ctx, "drop database if exists "+n+" with (force)"); err != nil {
				t.Errorf("drop %s: %v", n, err)
			}
		}
	}
	drop()
	defer drop()
	for _, n := range freshNames {
		if _, err := admin.Exec(ctx, "create database "+n); err != nil {
			t.Fatalf("create %s: %v", n, err)
		}
	}
	urlFor := func(name string) string {
		v := *u
		v.Path = "/" + name
		return v.String()
	}

	// A: a new install, through Migrate, twice (the second run must change nothing).
	a, err := Open(ctx, urlFor(freshNames[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := Migrate(ctx, a); err != nil {
		t.Fatalf("fresh install: %v", err)
	}
	if err := Migrate(ctx, a); err != nil {
		t.Fatalf("second run: %v", err)
	}
	names, _ := fs.Glob(migrationFS, "migrations/*.sql")
	var applied int
	if err := a.QueryRow(ctx, `select count(*) from schema_migrations`).Scan(&applied); err != nil || applied != len(names) {
		t.Fatalf("schema_migrations has %d rows, want %d (%v)", applied, len(names), err)
	}

	// B: the order existing databases saw: every file except 0099_*, then the 0099_* files.
	b, err := Open(ctx, urlFor(freshNames[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sort.Strings(names)
	var first, late []string
	for _, n := range names {
		if strings.HasPrefix(n, "migrations/0099_") {
			late = append(late, n)
		} else {
			first = append(first, n)
		}
	}
	if _, err := b.Exec(ctx, `create table schema_migrations (name text primary key, applied_at timestamptz not null default now())`); err != nil {
		t.Fatal(err)
	}
	for _, n := range append(first, late...) {
		sql, _ := migrationFS.ReadFile(n)
		short := strings.TrimPrefix(n, "migrations/")
		if err := pgx.BeginFunc(ctx, b, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `insert into schema_migrations(name) values($1)`, short)
			return err
		}); err != nil {
			t.Fatalf("existing-database order, %s: %v", short, err)
		}
	}

	sa, sb := schema(t, a), schema(t, b)
	if d := diff(sa, sb); d != "" {
		t.Errorf("the 0099 files give a different schema when they run after 0100-0120:\n%s", d)
	}

	// C: the existing database itself, brought up to date.
	c, err := Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := Migrate(ctx, c); err != nil {
		t.Fatalf("migrate the existing database: %v", err)
	}
	if d := diff(sa, schema(t, c)); d != "" {
		t.Errorf("a fresh install differs from the existing database %s:\n%s", strings.TrimPrefix(u.Path, "/"), d)
	}
}

// schema lists columns, indexes, and constraints of the public schema, one line each.
func schema(t *testing.T, pool *pgxpool.Pool) map[string]bool {
	t.Helper()
	ctx := context.Background()
	out := map[string]bool{}
	for _, q := range []string{
		`select 'column ' || table_name || '.' || column_name || ' ' || data_type || ' null=' || is_nullable ||
			' default=' || coalesce(column_default, '') from information_schema.columns where table_schema = 'public'`,
		`select 'index ' || indexname || ': ' || indexdef from pg_indexes where schemaname = 'public'`,
		`select 'constraint ' || conrelid::regclass::text || '.' || conname || ': ' || pg_get_constraintdef(oid)
			from pg_constraint where connamespace = 'public'::regnamespace and contype <> 'n'`,
		`select 'extension ' || extname from pg_extension`,
	} {
		rows, err := pool.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			out[l] = true
		}
	}
	return out
}

func diff(want, got map[string]bool) string {
	var lines []string
	for l := range want {
		if !got[l] {
			lines = append(lines, "  only in the first:  "+l)
		}
	}
	for l := range got {
		if !want[l] {
			lines = append(lines, "  only in the second: "+l)
		}
	}
	sort.Strings(lines)
	if len(lines) > 60 {
		lines = append(lines[:60], fmt.Sprintf("  … and %d more", len(lines)-60))
	}
	return strings.Join(lines, "\n")
}
