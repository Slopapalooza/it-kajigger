// Package app holds the shared application context every module receives: database, config, vault,
// plus cross-cutting helpers (audit log, activity feed, settings).
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

// App is passed to every module's Mount function.
type App struct {
	Cfg   *config.Config
	DB    *pgxpool.Pool
	Vault *vault.Vault
	Auth  *auth.Service
	// Maint is maintenance mode (maintenance.go). Modules check Maint.Active() before background work, and use
	// Maint.Begin for background work that writes or removes files in the data folder, so update backups wait for it.
	Maint *Maintenance

	// The operating mode (mode.go): MSP or single company.
	modeCache  modeCache
	forcedMode *Mode

	// The saved server address (address.go); nil or "" means KAJIGGER_PUBLIC_URL.
	address atomic.Pointer[string]

	// The setup code of the first-run page (setup.go).
	setup setupGate
}

// Audit records a technician action. Failures are logged, never returned, so they cannot break the request.
// clientID may be 0 for actions not tied to a client.
func (a *App) Audit(r *http.Request, action, entityType string, entityID any, clientID int64, summary string) {
	var uid *int64
	var uname *string
	if u := auth.From(r.Context()); u != nil {
		// ID 0 is the server itself (System), which has no row in users.
		if u.ID != 0 {
			uid = &u.ID
		}
		uname = &u.Name
	}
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
	// Not canceled with the request: the action already happened, so a browser that disconnects right after it
	// must not take its audit entry along.
	_, err := a.DB.Exec(context.WithoutCancel(r.Context()), `insert into audit_log(user_id, user_name, client_id, action, entity_type, entity_id, summary, ip)
		values($1,$2,$3,$4,$5,nullif($6,''),$7,$8)`, uid, uname, cid, action, entityType, eid, summary, httpx.ClientIP(r))
	if err != nil {
		slog.Warn("audit insert failed", "err", err)
	}
}

// Activity is one entry in the device/client activity feed.
type Activity struct {
	ClientID int64
	DeviceID int64
	UserID   int64
	Kind     string // e.g. device.enrolled, job.finished, alert.triggered
	Severity string // info (default), success, warning, error
	Message  string
	Data     any
}

// LogActivity appends to the activity feed. When only DeviceID is set, the client is looked up.
func (a *App) LogActivity(ctx context.Context, act Activity) {
	if act.Severity == "" {
		act.Severity = "info"
	}
	var data []byte
	if act.Data != nil {
		data, _ = json.Marshal(act.Data)
	}
	_, err := a.DB.Exec(ctx, `insert into activities(client_id, device_id, user_id, kind, severity, message, data)
		values(coalesce(nullif($1,0), (select client_id from devices where id = nullif($2,0))), nullif($2,0), nullif($3,0), $4, $5, $6, $7::text::jsonb)`,
		act.ClientID, act.DeviceID, act.UserID, act.Kind, act.Severity, act.Message, nullableString(data))
	if err != nil {
		slog.Warn("activity insert failed", "err", err)
	}
}

func nullableString(b []byte) *string {
	if b == nil {
		return nil
	}
	s := string(b)
	return &s
}

// GetSetting loads a JSON setting into dst. It returns false when the key is not set.
func (a *App) GetSetting(ctx context.Context, key string, dst any) (bool, error) {
	var raw []byte
	err := a.DB.QueryRow(ctx, `select value from settings where key = $1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && raw == nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, dst)
}

// SetSetting stores a JSON setting.
func (a *App) SetSetting(ctx context.Context, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = a.DB.Exec(ctx, `insert into settings(key, value, updated_at) values($1, $2::text::jsonb, now())
		on conflict (key) do update set value = excluded.value, updated_at = now()`, key, string(raw))
	return err
}

// ErrSecretUnreadable is a stored secret that does not open: it was sealed with another master key, or is damaged.
var ErrSecretUnreadable = errors.New("the stored value could not be read")

// GetSecret returns a sealed setting (API tokens, SMTP passwords). "" when unset. A value that does not open is
// ErrSecretUnreadable.
func (a *App) GetSecret(ctx context.Context, key string) (string, error) {
	var enc []byte
	err := a.DB.QueryRow(ctx, `select value_enc from settings where key = $1`, key).Scan(&enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	s, err := a.Vault.Open(enc)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSecretUnreadable, err)
	}
	return s, nil
}

// SetSecret seals and stores a secret setting. An empty value clears it.
func (a *App) SetSecret(ctx context.Context, key, value string) error {
	enc, err := a.Vault.Seal(value)
	if err != nil {
		return err
	}
	_, err = a.DB.Exec(ctx, `insert into settings(key, value_enc, updated_at) values($1, $2, now())
		on conflict (key) do update set value_enc = excluded.value_enc, updated_at = now()`, key, enc)
	return err
}

// QueryMaps runs a query and returns each row as a JSON-friendly map: a value that JSON cannot hold reads as nil
// (rowToMap).
func (a *App) QueryMaps(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	rows, err := a.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, rowToMap)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

// QueryMap runs a query expected to return one row; pgx.ErrNoRows when there is none.
func (a *App) QueryMap(ctx context.Context, sql string, args ...any) (map[string]any, error) {
	rows, err := a.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectExactlyOneRow(rows, rowToMap)
}
