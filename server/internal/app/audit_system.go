package app

import (
	"context"
	"log/slog"
)

// AuditAs records an action outside a request, such as the end of a server update noticed after a restart.
// userID 0 and an empty userName record it as done by the system.
func (a *App) AuditAs(ctx context.Context, userID int64, userName, action, entityType, entityID, summary string) {
	if userName == "" {
		userName = "System"
	}
	_, err := a.DB.Exec(ctx, `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary)
		values((select id from users where id = nullif($1, 0)), $2, $3, $4, nullif($5, ''), $6)`, userID, userName, action, entityType, entityID, summary)
	if err != nil {
		slog.Warn("audit insert failed", "err", err)
	}
}
