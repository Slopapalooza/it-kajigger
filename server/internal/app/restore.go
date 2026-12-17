package app

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// After a restore from a backup (docs/self-update.md, section 7), the database is back at the backup's time, but
// agents remember what the server told them since. Numbers they check against replays (the signed publisher list,
// Admin access policy revisions, Ghost Shell workspaces) and requests they acted on (agent updates) would then go
// backwards. Each module registers a fix-up that moves its part past anything issued after the backup; the restored
// server runs them once, at startup, before it serves agents.

// RestoreKey is the setting that records the last restore of this database.
const RestoreKey = "restore.last"

// Restore says when this database was restored, and from which backup.
type Restore struct {
	RunID         string    `json:"run_id"`
	Backup        string    `json:"backup"`
	BackupTakenAt time.Time `json:"backup_taken_at"`
	RestoredAt    time.Time `json:"restored_at"`
	From          string    `json:"from"` // the version that ran before the restore
	To            string    `json:"to"`   // the version the backup was taken with (the one running now)
	// Fixups lists each fix-up and its outcome ("" for done, else the error).
	Fixups map[string]string `json:"fixups,omitempty"`
}

// RestoreFixup moves one module's state past what agents may have been sent after r.BackupTakenAt.
type RestoreFixup func(ctx context.Context, tx pgx.Tx, r Restore) error

var restoreFixups struct {
	sync.Mutex
	names []string
	fns   map[string]RestoreFixup
}

// OnRestore registers a fix-up to run after a restore. Modules call it from Mount.
func (a *App) OnRestore(name string, fn RestoreFixup) {
	restoreFixups.Lock()
	defer restoreFixups.Unlock()
	if restoreFixups.fns == nil {
		restoreFixups.fns = map[string]RestoreFixup{}
	}
	if _, ok := restoreFixups.fns[name]; !ok {
		restoreFixups.names = append(restoreFixups.names, name)
	}
	restoreFixups.fns[name] = fn
}

// LastRestore returns the last restore of this database, or nil.
func (a *App) LastRestore(ctx context.Context) (*Restore, error) {
	var r Restore
	found, err := a.GetSetting(ctx, RestoreKey, &r)
	if err != nil || !found || r.RunID == "" {
		return nil, err
	}
	return &r, nil
}

// RecentRestore returns the last restore if it happened within window, or nil (also on a database error, which
// the caller treats as no restore: the relaxed rules after a restore are only an extra).
func (a *App) RecentRestore(ctx context.Context, window time.Duration) *Restore {
	r, err := a.LastRestore(ctx)
	if err != nil || r == nil || time.Since(r.RestoredAt) > window {
		return nil
	}
	return r
}

// NamedFixup is a registered fix-up, for tests that run them in a transaction they roll back.
type NamedFixup struct {
	Name string
	Fn   RestoreFixup
}

// RestoreFixupsForTest returns the registered fix-ups in order.
func RestoreFixupsForTest() []NamedFixup {
	restoreFixups.Lock()
	defer restoreFixups.Unlock()
	out := make([]NamedFixup, 0, len(restoreFixups.names))
	for _, n := range restoreFixups.names {
		out = append(out, NamedFixup{n, restoreFixups.fns[n]})
	}
	return out
}

// ApplyRestore runs every registered fix-up for r, each in its own transaction (one that fails is logged and
// recorded, and does not hold the others back), and records r as the last restore.
func (a *App) ApplyRestore(ctx context.Context, r Restore) error {
	restoreFixups.Lock()
	names := append([]string(nil), restoreFixups.names...)
	fns := restoreFixups.fns
	restoreFixups.Unlock()
	r.Fixups = map[string]string{}
	for _, name := range names {
		err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error { return fns[name](ctx, tx, r) })
		if err != nil {
			slog.Error("after a restore", "fixup", name, "err", err)
			r.Fixups[name] = err.Error()
			continue
		}
		r.Fixups[name] = ""
	}
	if err := a.SetSetting(ctx, RestoreKey, r); err != nil {
		return fmt.Errorf("record the restore: %w", err)
	}
	slog.Info("database restored from a backup; agent-facing state moved past the backup", "backup", r.Backup, "taken", r.BackupTakenAt)
	return nil
}
