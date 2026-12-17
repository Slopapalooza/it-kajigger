package jit

import (
	"context"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// restorePolicies runs after the database is restored from a backup (app.OnRestore). Brokers refuse a policy
// bundle whose revision is lower than the one in force, and the restored database may hold a bundle older than
// what brokers received after the backup: forgetting when each was issued makes the server issue a new one, numbered
// from the current time, when the broker connects. Admin access keys replaced after the backup are lost with it;
// brokers refuse what the restored keys sign (docs/self-update.md, section 7).
func restorePolicies(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
	_, err := tx.Exec(ctx, `update jit_brokers set policy_issued_at = null`)
	return err
}
