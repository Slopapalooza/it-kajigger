package auth

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// LoadUser reads a technician's current role and client access from the database, for code that must re-check
// authority outside the request that carried it (the JIT grant issuer re-checks the approver right before it signs).
// It returns pgx.ErrNoRows for an unknown or disabled user.
func LoadUser(ctx context.Context, db *pgxpool.Pool, id int64) (*User, error) {
	return scanUser(db.QueryRow(ctx, `select `+userColumns+` from users u join roles r on r.id = u.role_id
		where u.id = $1 and not u.disabled`, id))
}
