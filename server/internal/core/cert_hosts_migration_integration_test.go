//go:build integration

// Migration 0280 keeps certificate checks on internal hosts working where an install already documents them
// (review A2-13). Needs a migrated test database (kajigger_features or a kajigger_cr_* copy); every case runs in a
// transaction that is rolled back.
package core

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestCertificateInternalHostsMigration(t *testing.T) {
	a := testApp(t)
	sql, err := os.ReadFile("internal/db/migrations/0280_certificate_internal_hosts.sql")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for domain, want := range map[string]bool{
		"www.example.com": false, "93.184.216.34": false, "mail.example.org": false,
		"10.0.0.5": true, "192.168.1.20": true, "172.20.1.1": true, "172.32.1.1": false, "100.64.0.1": true,
		"fd12::1": true, "exchange": true, "nas.local": true, "fw.corp": true, "intranet.home.arpa": true,
	} {
		tx, err := a.DB.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var client int64
		if err := tx.QueryRow(ctx, `insert into clients(name) values('migration test') returning id`).Scan(&client); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `delete from certificates`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `insert into certificates(client_id, name, domain) values($1, 'c', $2)`, client, domain); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `delete from settings where key = 'certificates'`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
		var on bool
		err = tx.QueryRow(ctx, `select (value->>'internal_hosts')::boolean from settings where key = 'certificates'`).Scan(&on)
		if err != nil && err != pgx.ErrNoRows {
			t.Fatal(err)
		}
		if on != want {
			t.Errorf("%s: internal hosts %v, want %v", domain, on, want)
		}
		_ = tx.Rollback(ctx)
	}
}
