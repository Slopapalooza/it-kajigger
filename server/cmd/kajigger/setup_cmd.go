package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/release"
)

const setupCodeUsage = `usage: kajigger setup-code [--reopen]

Shows the code a new server's first-run page asks for. With --reopen, it opens that page again on a server that was set
up before but has no accounts now.`

// setupCodeCommand is `kajigger setup-code`: it shows the setup code of the first-run page (docs/self-update.md,
// section 11). In Docker:
//
//	docker compose exec kajigger /app/kajigger setup-code
//
// Only the code goes to standard output, so that the install script can read it; everything else goes to standard error.
func setupCodeCommand(args []string) int {
	reopen := len(args) == 1 && args[0] == "--reopen"
	if len(args) > 0 && !reopen {
		fmt.Fprintln(os.Stderr, setupCodeUsage)
		return 2
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	cfg, err := config.Load()
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fail(err)
	}
	defer pool.Close()
	a := &app.App{Cfg: cfg, DB: pool}
	if err := a.LoadServerAddress(ctx); err != nil {
		return fail(noTables(err))
	}
	code, err := a.SetupCodeForConsole(ctx, reopen)
	switch {
	case errors.Is(err, app.ErrSetUp):
		fmt.Fprintf(os.Stderr, "This server has accounts, so its first-run page is closed. Sign in at %s\n", a.PublicURL())
		return 1
	case errors.Is(err, app.ErrSetupClosed):
		rec, _ := a.SetupRecord()
		fmt.Fprintln(os.Stderr, closedText(rec))
		return 1
	case err != nil:
		return fail(noTables(err))
	}
	fmt.Fprintf(os.Stderr, "Open %s and enter this setup code to create the first administrator or restore a backup:\n", a.PublicURL())
	fmt.Println(code)
	return 0
}

// noTables explains the error of a database the server has not set up yet.
func noTables(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "42P01" { // undefined_table
		return errors.New("the server has not set up its database yet; try again in a moment")
	}
	return err
}

// closedText says how a server without accounts was set up before, and how to open its first-run page again.
func closedText(rec *release.SetupDone) string {
	var b strings.Builder
	b.WriteString("This server was set up before, but it has no accounts now, so its first-run page is closed.\n")
	if rec != nil && !rec.At.IsZero() {
		at := rec.At.UTC().Format("2006-01-02 15:04 UTC")
		switch {
		case rec.How == release.SetupRestore:
			fmt.Fprintf(&b, "The backup %s was restored on it on %s, from the address %s.\n", rec.Backup, at, rec.From)
		case rec.From != "":
			fmt.Fprintf(&b, "Its first administrator was created on %s, from the address %s.\n", at, rec.From)
		default: // recorded when a server with accounts started
			fmt.Fprintf(&b, "It had accounts on %s.\n", at)
		}
	}
	b.WriteString("If you emptied or replaced the database yourself, open the page again with: " + app.SetupCommand + " --reopen\n")
	b.WriteString("If you did not, do not set this server up again: take it off the network, and restore a backup on a new one.")
	return b.String()
}
