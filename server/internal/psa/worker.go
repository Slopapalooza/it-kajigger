package psa

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strconv"
	"time"

	"kajigger/internal/app"
)

const (
	workerInterval     = time.Hour
	workerStartDelay   = time.Minute // let the server finish starting before the first pass
	workerBatch        = 25
	defaultAutoclose   = 72 // hours
	certificateRecheck = "20 hours"
	domainRecheck      = "7 days"
)

// StartWorkers launches PSA background jobs (expiry checks, ticket auto-close).
// One goroutine runs a pass shortly after startup and then every hour until ctx is canceled.
func StartWorkers(ctx context.Context, a *app.App) {
	m := newModule(a)
	// Ticket email: send the queue every 15 seconds, read mailboxes every minute.
	go loop(ctx, a.Maint.Active, 5*time.Second, 15*time.Second, "send ticket email", m.sendOutbox)
	go loop(ctx, a.Maint.Active, 20*time.Second, time.Minute, "read ticket mailboxes", m.pollMailboxes)
	go loop(ctx, a.Maint.Active, 30*time.Second, time.Minute, "check SLA targets", m.checkBreaches)
	go func() {
		ticker := time.NewTicker(workerInterval)
		defer ticker.Stop()
		first := time.NewTimer(workerStartDelay)
		defer first.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-first.C:
			case <-ticker.C:
			}
			if a.Maint.Active() { // maintenance mode: no background work
				continue
			}
			m.workerPass(ctx)
		}
	}()
}

// workerPass runs each job in turn. A job that fails or panics is logged and does not stop the others.
func (m *module) workerPass(ctx context.Context) {
	for _, job := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"refresh certificates", m.refreshStaleCertificates},
		{"refresh domains", m.refreshStaleDomains},
		{"auto-close tickets", m.autoCloseTickets},
	} {
		if ctx.Err() != nil {
			return
		}
		func() {
			defer func() {
				if p := recover(); p != nil {
					slog.Error("psa worker panic", "job", job.name, "panic", p, "stack", string(debug.Stack()))
				}
			}()
			if err := job.run(ctx); err != nil && ctx.Err() == nil {
				slog.Error("psa worker job failed", "job", job.name, "err", err)
			}
		}()
	}
}

// staleIDs returns up to workerBatch active records (of active clients) not checked within maxAge, oldest first.
// table, extra, and maxAge are constants from this file.
func (m *module) staleIDs(ctx context.Context, table, extra, maxAge string) ([]int64, error) {
	rows, err := m.a.QueryMaps(ctx, `select t.id from `+table+` t join clients c on c.id = t.client_id and c.archived_at is null
		where t.archived_at is null `+extra+` and (t.last_checked_at is null or t.last_checked_at < now() - interval '`+maxAge+`')
		order by t.last_checked_at nulls first, t.id limit `+strconv.Itoa(workerBatch))
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		if id, ok := row["id"].(int64); ok {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (m *module) refreshStaleCertificates(ctx context.Context) error {
	ids, err := m.staleIDs(ctx, "certificates", "and t.domain is not null and t.domain <> ''", certificateRecheck)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return nil
		}
		// A host that cannot be reached is recorded in last_error by refreshCertificate; only real failures land here.
		if err := m.refreshCertificate(ctx, id); err != nil {
			slog.Warn("certificate refresh failed", "certificate_id", id, "err", err)
		}
	}
	return nil
}

func (m *module) refreshStaleDomains(ctx context.Context) error {
	ids, err := m.staleIDs(ctx, "domains", "", domainRecheck)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return nil
		}
		if _, err := m.refreshDomain(ctx, id); err != nil {
			slog.Warn("domain refresh failed", "domain_id", id, "err", err)
		}
	}
	return nil
}

// autoCloseTickets closes tickets that have sat in "resolved" without any update for the configured number of
// hours (tickets setting, autoclose_hours; default 72, 0 or less turns it off) and notes it on each ticket.
func (m *module) autoCloseTickets(ctx context.Context) error {
	hours := autocloseHours(ctx, m.a)
	if hours <= 0 {
		return nil
	}
	note := fmt.Sprintf("Ticket closed automatically after %d hours in Resolved without activity", hours)
	tag, err := m.a.DB.Exec(ctx, `with closed as (
			update tickets set status = 'closed', closed_at = now(), resolved_at = coalesce(resolved_at, now()), updated_at = now()
			where status = 'resolved' and updated_at < now() - make_interval(hours => $1)
			returning id)
		insert into ticket_replies(ticket_id, kind, author_name, body) select id, 'system', 'System', $2 from closed`, hours, note)
	if err != nil {
		return err
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("auto-closed resolved tickets", "count", n, "after_hours", hours)
	}
	return nil
}

func autocloseHours(ctx context.Context, a *app.App) int {
	settings := map[string]any{}
	if _, err := a.GetSetting(ctx, "tickets", &settings); err != nil {
		slog.Warn("read tickets setting", "err", err)
		return defaultAutoclose
	}
	switch v := settings["autoclose_hours"].(type) {
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return defaultAutoclose
}

// loop runs job after first and then every interval until ctx is canceled. A failing or panicking run is logged.
func loop(ctx context.Context, paused func() bool, first, interval time.Duration, name string, job func(context.Context) error) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if paused() {
			t.Reset(interval)
			continue
		}
		func() {
			defer func() {
				if p := recover(); p != nil {
					slog.Error("psa worker panic", "job", name, "panic", p, "stack", string(debug.Stack()))
				}
			}()
			if err := job(ctx); err != nil && ctx.Err() == nil {
				slog.Error("psa worker job failed", "job", name, "err", err)
			}
		}()
		t.Reset(interval)
	}
}
