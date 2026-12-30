package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaintenanceInfo describes an active maintenance window.
type MaintenanceInfo struct {
	Reason      string    `json:"reason"`
	StartedAt   time.Time `json:"started_at"`
	StartedBy   string    `json:"started_by"`
	StartedByID int64     `json:"started_by_id,omitempty"`
	// EndsAt is when maintenance ends by itself, whatever else happens. Always set.
	EndsAt time.Time `json:"ends_at"`
	// RunID is the server update that holds maintenance mode, if any (see internal/update).
	RunID string `json:"run_id,omitempty"`
}

// Maintenance is the server-wide maintenance mode: while it is on, the API refuses changes, background workers
// skip their passes, and agents are held off. The state lives in settings ("maintenance") so that it survives a
// restart (an update starts the new version in maintenance) and so every server sharing the database follows it.
type Maintenance struct {
	db     *pgxpool.Pool
	mu     sync.RWMutex
	cur    *MaintenanceInfo
	active atomic.Bool
	subs   []func(active bool)
	ended  time.Time // when maintenance last ended on this server
	work   int       // pieces of work Begin let in that have not ended
}

const maintenanceKey = "maintenance"

// MaxMaintenance is the longest maintenance window anyone can set; it bounds a forgotten one.
const MaxMaintenance = 8 * time.Hour

// NewMaintenance returns the maintenance state for a database. Call Load before serving.
func NewMaintenance(db *pgxpool.Pool) *Maintenance { return &Maintenance{db: db} }

// Active reports whether maintenance mode is on. Safe on a nil receiver (tests without one).
func (m *Maintenance) Active() bool {
	if m == nil || !m.active.Load() {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cur != nil && time.Now().Before(m.cur.EndsAt)
}

// Info returns a copy of the active window, or nil.
func (m *Maintenance) Info() *MaintenanceInfo {
	if !m.Active() {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := *m.cur
	return &c
}

// EndedAt is when maintenance mode last ended on this server (zero if it has not). Offline checks count from
// then, because agents were held off during maintenance and need a few minutes to come back.
func (m *Maintenance) EndedAt() time.Time {
	if m == nil {
		return time.Time{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ended
}

// OnChange registers fn to run (in its own goroutine) whenever maintenance turns on or off on this server.
func (m *Maintenance) OnChange(fn func(active bool)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.subs = append(m.subs, fn)
	m.mu.Unlock()
}

// Begin counts a piece of work that Settle waits for: a request that changes something, or background work that
// writes or removes files in the data folder. The caller calls done when the work has ended. In maintenance mode the
// work must not start: Begin counts nothing and returns the active window. Safe on a nil receiver.
func (m *Maintenance) Begin() (done func(), on *MaintenanceInfo) {
	if m == nil {
		return func() {}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && time.Now().Before(m.cur.EndsAt) {
		c := *m.cur
		return func() {}, &c
	}
	m.work++
	return sync.OnceFunc(func() {
		m.mu.Lock()
		m.work--
		m.mu.Unlock()
	}), nil
}

// BeginAfter is Begin for work that is not tried again by itself: it first waits for maintenance mode to end. It
// fails only when ctx ends.
func (m *Maintenance) BeginAfter(ctx context.Context) (done func(), err error) {
	for {
		done, on := m.Begin()
		if on == nil {
			return done, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Settle waits until all work Begin let in on this server has ended. Called in maintenance mode, which lets no new
// work in, it returns when nothing changes the data folder anymore. It fails only when ctx ends first.
func (m *Maintenance) Settle(ctx context.Context) error {
	if m == nil {
		return nil
	}
	for {
		m.mu.RLock()
		n := m.work
		m.mu.RUnlock()
		if n == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (m *Maintenance) set(info *MaintenanceInfo) {
	m.mu.Lock()
	was := m.cur != nil
	m.cur = info
	m.active.Store(info != nil)
	if was && info == nil {
		m.ended = time.Now()
	}
	subs := append([]func(bool){}, m.subs...)
	m.mu.Unlock()
	if now := info != nil; now != was {
		if now {
			slog.Warn("maintenance mode on", "reason", info.Reason, "ends_at", info.EndsAt)
		} else {
			slog.Info("maintenance mode off")
		}
		for _, fn := range subs {
			go fn(now)
		}
	}
}

// Start turns maintenance mode on (or replaces the active window).
func (m *Maintenance) Start(ctx context.Context, info MaintenanceInfo) error {
	if info.StartedAt.IsZero() {
		info.StartedAt = time.Now()
	}
	if info.EndsAt.IsZero() || info.EndsAt.Sub(info.StartedAt) > MaxMaintenance {
		info.EndsAt = info.StartedAt.Add(MaxMaintenance)
	}
	raw, err := json.Marshal(info)
	if err != nil {
		return err
	}
	if _, err := m.db.Exec(ctx, `insert into settings(key, value, updated_at) values($1, $2::text::jsonb, now())
		on conflict (key) do update set value = excluded.value, updated_at = now()`, maintenanceKey, string(raw)); err != nil {
		return err
	}
	m.set(&info)
	return nil
}

// End turns maintenance mode off. With runID set it only ends a window held by that update run, so a run that
// finishes late cannot end a window someone started by hand meanwhile.
func (m *Maintenance) End(ctx context.Context, runID string) (bool, error) {
	q := `delete from settings where key = $1`
	args := []any{maintenanceKey}
	if runID != "" {
		q += ` and value->>'run_id' = $2`
		args = append(args, runID)
	}
	tag, err := m.db.Exec(ctx, q, args...)
	if err != nil {
		return false, err
	}
	if err := m.Load(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// Load reads the state from the database. An expired window is removed and recorded in the audit log.
func (m *Maintenance) Load(ctx context.Context) error {
	var raw []byte
	err := m.db.QueryRow(ctx, `select value from settings where key = $1`, maintenanceKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && raw == nil) {
		m.set(nil)
		return nil
	}
	if err != nil {
		return err
	}
	var info MaintenanceInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.EndsAt.IsZero() {
		slog.Warn("unreadable maintenance setting; treating maintenance mode as off", "err", err)
		m.set(nil)
		return nil
	}
	if !time.Now().Before(info.EndsAt) {
		tag, err := m.db.Exec(ctx, `delete from settings where key = $1 and value = $2::text::jsonb`, maintenanceKey, string(raw))
		if err == nil && tag.RowsAffected() > 0 {
			_, _ = m.db.Exec(ctx, `insert into audit_log(user_name, action, entity_type, summary) values('System', 'end', 'maintenance', $1)`,
				"Maintenance mode ended at its end time ("+info.Reason+")")
		}
		m.set(nil)
		return nil
	}
	m.set(&info)
	return nil
}

// Watch reloads the state every few seconds until ctx ends, so an expiry or a change made by another server that
// shares the database takes effect here too.
func (m *Maintenance) Watch(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := m.Load(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("reload maintenance state", "err", err)
		}
	}
}
