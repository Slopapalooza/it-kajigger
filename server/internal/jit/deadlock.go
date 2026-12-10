package jit

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// isDeadlock reports whether err is PostgreSQL ending a deadlock by failing this transaction (deadlock_detected).
func isDeadlock(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "40P01"
}

// beginRetried runs fn in a transaction, and once more when PostgreSQL ended a deadlock by failing it (review
// W1M2-N1). A path that holds a device's broker row and then stores a row for the device (every JIT table references
// devices, so the store takes a key-share lock on the device's row) waits for that row while a client change or a
// delete of the device holds it strongly, and that change then waits for the broker row. When PostgreSQL fails this
// side, the retry waits for the change to commit and runs against what it left. fn must work only through tx and set
// what it reports from scratch; the caller acts on the result after.
func beginRetried(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, what string, fn func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, db, fn)
	if isDeadlock(err) {
		slog.Info("jit transaction retried after a deadlock", "what", what)
		err = pgx.BeginFunc(ctx, db, fn)
	}
	return err
}
