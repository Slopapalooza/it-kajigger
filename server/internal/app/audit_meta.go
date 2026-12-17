package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// AuditMeta is Audit with details kept in the entry's meta column, such as what a change replaced and what it wrote.
// meta must never hold a secret.
func (a *App) AuditMeta(r *http.Request, action, entityType string, entityID any, clientID int64, summary string, meta any) {
	var uid *int64
	var uname *string
	if u := auth.From(r.Context()); u != nil {
		if u.ID != 0 {
			uid = &u.ID
		}
		uname = &u.Name
	}
	a.insertAuditMeta(context.WithoutCancel(r.Context()), uid, uname, clientID, action, entityType, entityID, summary, httpx.ClientIP(r), meta)
}

// AuditMetaAs records an action outside a request on behalf of a technician (userID 0: the system), with details in
// meta. It is for outcomes that arrive later than the request that started them, such as a device's answer to a change.
func (a *App) AuditMetaAs(ctx context.Context, userID int64, userName string, clientID int64, action, entityType string,
	entityID any, summary string, meta any) {
	var uid *int64
	if userID != 0 {
		uid = &userID
	}
	if userName == "" {
		userName = "System"
	}
	a.insertAuditMeta(ctx, uid, &userName, clientID, action, entityType, entityID, summary, "", meta)
}

func (a *App) insertAuditMeta(ctx context.Context, uid *int64, uname *string, clientID int64, action, entityType string,
	entityID any, summary, ip string, meta any) {
	var cid *int64
	if clientID > 0 {
		cid = &clientID
	}
	var eid string
	switch v := entityID.(type) {
	case int64:
		eid = strconv.FormatInt(v, 10)
	case int:
		eid = strconv.Itoa(v)
	case string:
		eid = v
	}
	var details *string
	if meta != nil {
		b, err := json.Marshal(meta)
		if err != nil {
			slog.Warn("audit details not stored", "err", err)
		} else {
			s := string(b)
			details = &s
		}
	}
	// A user deleted since keeps their name on the entry, as with Audit.
	_, err := a.DB.Exec(ctx, `insert into audit_log(user_id, user_name, client_id, action, entity_type, entity_id, summary, ip, meta)
		values((select id from users where id = $1), $2, $3, $4, $5, nullif($6, ''), $7, nullif($8, ''), $9::text::jsonb)`,
		uid, uname, cid, action, entityType, eid, summary, ip, details)
	if err != nil {
		slog.Warn("audit insert failed", "err", err)
	}
}

// AuditGuest records an action by someone who is not a user (a guest using a remote access link): no user ID, the
// guest's name as the actor, and the address the request came from.
func (a *App) AuditGuest(r *http.Request, actor string, clientID int64, action, entityType string, entityID any, summary string, meta any) {
	a.insertAuditMeta(context.WithoutCancel(r.Context()), nil, &actor, clientID, action, entityType, entityID, summary, httpx.ClientIP(r), meta)
}
