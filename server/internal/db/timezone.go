package db

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The business time zone decides what "today" is: invoice and quote dates, due dates, overdue checks, schedules,
// and every current_date or ::date cast in SQL. It is the company setting's "timezone" (Administration > Settings),
// applied as each pooled connection's PostgreSQL TimeZone. Unset means UTC.

type zoneInfo struct {
	name string // IANA name as PostgreSQL knows it; "" = UTC
	loc  *time.Location
}

var zone atomic.Pointer[zoneInfo]

func init() { zone.Store(&zoneInfo{loc: time.UTC}) }

// Location is the business time zone for date math in Go.
func Location() *time.Location { return zone.Load().loc }

// TimeZoneName is the business time zone's IANA name, "" when it is not set (UTC).
func TimeZoneName() string { return zone.Load().name }

// Today is the current date in the business time zone, at midnight UTC, the way a PostgreSQL date scans.
func Today() time.Time { return DateOf(time.Now()) }

// DateOf is t's calendar date in the business time zone, at midnight UTC.
func DateOf(t time.Time) time.Time {
	y, m, d := t.In(Location()).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// ValidTimeZone checks a time zone name against Go's and PostgreSQL's zone databases. "" is valid (UTC).
func ValidTimeZone(ctx context.Context, pool *pgxpool.Pool, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if _, err := time.LoadLocation(name); err != nil || strings.EqualFold(name, "local") {
		return errors.New("unknown time zone " + name)
	}
	var ok bool
	if err := pool.QueryRow(ctx, `select exists (select 1 from pg_timezone_names where name = $1)`, name).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errors.New("the database does not know the time zone " + name)
	}
	return nil
}

// SetTimeZone makes name the business time zone. Connections pick it up the next time they are acquired.
// Callers validate the name first (ValidTimeZone); an unknown name falls back to UTC.
func SetTimeZone(name string) {
	name = strings.TrimSpace(name)
	loc := time.UTC
	if name != "" {
		l, err := time.LoadLocation(name)
		if err != nil {
			slog.Warn("unknown business time zone; using UTC", "zone", name)
			name = ""
		} else {
			loc = l
		}
	}
	if cur := zone.Load(); cur.name != name {
		slog.Info("business time zone", "zone", name)
	}
	zone.Store(&zoneInfo{name: name, loc: loc})
}

// applyZone sets the connection's TimeZone when it differs from the business time zone. PostgreSQL reports
// TimeZone back to the client, so a connection that already has it costs no round trip.
func applyZone(ctx context.Context, conn *pgx.Conn) {
	want := zone.Load().name
	if want == "" {
		want = "UTC" // unset: UTC, the same as Location
	}
	if conn.PgConn().ParameterStatus("TimeZone") == want {
		return
	}
	if _, err := conn.Exec(ctx, `select set_config('TimeZone', $1, false)`, want); err != nil {
		slog.Warn("could not set the connection time zone", "zone", want, "err", err)
	}
}

func zoneHooks(cfg *pgxpool.Config) {
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		applyZone(ctx, conn)
		return nil
	}
	cfg.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		applyZone(ctx, conn)
		return true, nil
	}
}

// Midnight is the instant a calendar date (as Today and PostgreSQL dates give it) starts in the business time zone,
// for comparing dates with timestamps.
func Midnight(day time.Time) time.Time {
	return time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, Location())
}
