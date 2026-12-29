// Command testdb prepares a throwaway database for the integration tests. It leaves a blank database as a small
// server that has been set up: every migration applied, an administrator and a technician, two clients, and one
// approved device. The tests borrow these when they need a technician, a client, a second client, or a device,
// and make everything else themselves. The test workflow (.github/workflows/test.yml) runs it against a blank
// database before the tests. By hand, from server/:
//
//	KAJIGGER_DATABASE_URL=postgres://user:password@host/kajigger_cr_mine go run ./cmd/testdb
//	KAJIGGER_DATABASE_URL=... KAJIGGER_MASTER_KEY=$(openssl rand -hex 32) go test -p 1 -tags integration ./...
//
// The tests run one package at a time (-p 1) because the packages share the database, and each full run starts
// from a blank database: some tests count what earlier runs left behind.
//
// It refuses a database whose name does not start with kajigger_cr_, the rule the tests follow, so it cannot
// touch a server's own database. Running it again changes nothing. It is not part of the server and is not in
// the image.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "testdb:", err)
		os.Exit(1)
	}
}

func run() error {
	raw := os.Getenv("KAJIGGER_DATABASE_URL")
	if raw == "" {
		return fmt.Errorf("KAJIGGER_DATABASE_URL is not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("KAJIGGER_DATABASE_URL is not a database address")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if !strings.HasPrefix(name, "kajigger_cr_") {
		return fmt.Errorf("the database is named %q; its name must start with kajigger_cr_", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := db.Open(ctx, raw)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	// The two technicians. Nobody can sign in as either: the password is random and is not kept.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	hash, err := auth.HashPassword(hex.EncodeToString(secret))
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `insert into users(email, name, password_hash, role_id)
		select v.email, v.name, $1, (select id from roles where builtin = v.role)
		from (values ('tests@example.test', 'Test Administrator', 'admin'),
			('technician@example.test', 'Test Technician', 'technician')) as v(email, name, role)
		where not exists (select 1 from users)`, hash); err != nil {
		return fmt.Errorf("the technicians: %w", err)
	}
	// Two clients, so a test can check that one client's records stay out of the other's.
	if _, err := pool.Exec(ctx, `insert into clients(name)
		select v.name from (values ('Test Client One'), ('Test Client Two')) as v(name)
		where not exists (select 1 from clients)`); err != nil {
		return fmt.Errorf("the clients: %w", err)
	}
	// One approved device of the first client. No agent holds its key, so it never reports.
	if _, err := pool.Exec(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family)
		select (select min(id) from clients), 'testdb-device', 'x', 'TEST-PC-01', 'approved', 'windows'
		where not exists (select 1 from devices)`); err != nil {
		return fmt.Errorf("the device: %w", err)
	}
	fmt.Printf("%s is ready for the tests.\n", name)
	return nil
}
