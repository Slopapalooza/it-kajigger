//go:build integration

// Integration test for the purge. Opt-in, against kajigger_features only (or a throwaway copy whose URL carries
// application_name=kajigger_features). It sets long periods, so only rows older than about eight years can go:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/retention -v
package retention

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

func TestPurgeUsesTheConfiguredPeriods(t *testing.T) {
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "kajigger_features") && !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_* copy")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close) // registered first, so it runs after the other cleanups
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	a := &app.App{Cfg: cfg, DB: pool, Vault: v}

	var deviceID, clientID int64
	if err := pool.QueryRow(ctx, `select id, client_id from devices order by id limit 1`).Scan(&deviceID, &clientID); err != nil {
		t.Skipf("no device to test with: %v", err)
	}

	// Keep the stored setting and put it back afterwards.
	saved := map[string]any{}
	had, err := a.GetSetting(ctx, SettingKey, &saved)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = a.SetSetting(context.Background(), SettingKey, saved)
		} else {
			_, _ = pool.Exec(context.Background(), `delete from settings where key = $1`, SettingKey)
		}
	})

	const long = 3000 // days
	set := Defaults()
	for _, k := range []string{Metrics, Activity, Jobs, Alerts, MailLog} {
		set[k] = long
	}
	set[Metrics] = 365 // its maximum
	set[ConditionJobs] = 365
	set[Audit] = 0 // keep forever
	if err := a.SetSetting(ctx, SettingKey, set); err != nil {
		t.Fatal(err)
	}

	stamp := fmt.Sprintf("retention-test-%d", time.Now().UnixNano())
	ago := func(days int) string { return time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339) }
	type probe struct {
		name    string
		table   string
		insert  string // returns ctid::text
		age     int
		deleted bool
		ctid    string
	}
	probes := []*probe{
		{name: "metric past", table: "device_metrics", age: 366, deleted: true,
			insert: `insert into device_metrics(device_id, ts, cpu_percent) select $1, $2::text::timestamptz, 1 where $3::text <> '' returning ctid::text`},
		{name: "metric within", table: "device_metrics", age: 364,
			insert: `insert into device_metrics(device_id, ts, cpu_percent) select $1, $2::text::timestamptz, 1 where $3::text <> '' returning ctid::text`},
		{name: "activity past", table: "activities", age: long + 1, deleted: true,
			insert: `insert into activities(device_id, ts, kind, message) values($1, $2::text::timestamptz, 'test', $3) returning ctid::text`},
		{name: "activity within", table: "activities", age: long - 1,
			insert: `insert into activities(device_id, ts, kind, message) values($1, $2::text::timestamptz, 'test', $3) returning ctid::text`},
		{name: "job past", table: "jobs", age: long + 1, deleted: true,
			insert: `insert into jobs(device_id, created_at, kind, name) values($1, $2::text::timestamptz, 'script', $3) returning ctid::text`},
		{name: "manual job older than the condition period", table: "jobs", age: 400,
			insert: `insert into jobs(device_id, created_at, kind, name) values($1, $2::text::timestamptz, 'script', $3) returning ctid::text`},
		{name: "condition job past", table: "jobs", age: 366, deleted: true,
			insert: `insert into jobs(device_id, created_at, kind, name, source) values($1, $2::text::timestamptz, 'script', $3, 'condition') returning ctid::text`},
		{name: "resolved alert past", table: "alerts", age: long + 1, deleted: true,
			insert: `insert into alerts(device_id, condition_key, kind, title, status, triggered_at, resolved_at)
				values($1, $3, 'test', $3, 'resolved', $2::text::timestamptz, $2::text::timestamptz) returning ctid::text`},
		{name: "resolved alert within", table: "alerts", age: long - 1,
			insert: `insert into alerts(device_id, condition_key, kind, title, status, triggered_at, resolved_at)
				values($1, $3, 'test', $3, 'resolved', $2::text::timestamptz, $2::text::timestamptz) returning ctid::text`},
		{name: "open alert past", table: "alerts", age: long + 1,
			insert: `insert into alerts(device_id, condition_key, kind, title, status, triggered_at)
				values($1, $3 || '-open', 'test', $3, 'open', $2::text::timestamptz) returning ctid::text`},
		{name: "inbound mail past", table: "email_inbound", age: long + 1, deleted: true,
			insert: `insert into email_inbound(created_at, subject, outcome) select $2::text::timestamptz, $3, 'ignored' where $1::bigint > 0 returning ctid::text`},
		{name: "sent mail past", table: "email_outbox", age: long + 1, deleted: true,
			insert: `insert into email_outbox(created_at, kind, to_addrs, subject, body, message_id, status)
				select $2::text::timestamptz, 'test', '{a@example.com}', $3, '', $3 || '-sent', 'sent' where $1::bigint > 0 returning ctid::text`},
		{name: "queued mail past", table: "email_outbox", age: long + 1,
			insert: `insert into email_outbox(created_at, kind, to_addrs, subject, body, message_id, status, next_attempt_at)
				select $2::text::timestamptz, 'test', '{a@example.com}', $3, '', $3 || '-queued', 'queued', now() + interval '10 years' where $1::bigint > 0 returning ctid::text`},
		{name: "audit kept forever", table: "audit_log", age: 3700,
			insert: `insert into audit_log(ts, action, entity_type, summary) select $2::text::timestamptz, 'test', 'test', $3 where $1::bigint > 0 returning ctid::text`},
	}
	for _, p := range probes {
		if err := pool.QueryRow(ctx, p.insert, deviceID, ago(p.age), stamp).Scan(&p.ctid); err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, p := range probes {
			_, _ = pool.Exec(ctx, `delete from `+p.table+` where ctid = $1::text::tid`, p.ctid)
		}
	})

	got := Purge(ctx, a)
	for _, p := range probes {
		var exists bool
		if err := pool.QueryRow(ctx, `select exists (select 1 from `+p.table+` where ctid = $1::text::tid)`, p.ctid).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists == p.deleted {
			t.Errorf("%s (%d days old): deleted = %v, want %v", p.name, p.age, !exists, p.deleted)
		}
	}
	for _, k := range []string{Metrics, Activity, Jobs, ConditionJobs, Alerts, MailLog} {
		if got[k] < 1 {
			t.Errorf("%s: Purge reported %d rows", k, got[k])
		}
	}
	if got[Audit] != 0 {
		t.Errorf("audit log kept forever, but Purge deleted %d rows", got[Audit])
	}

	// The desktop preview period is read in hours.
	set[Previews] = 5
	if err := a.SetSetting(ctx, SettingKey, set); err != nil {
		t.Fatal(err)
	}
	if d := Period(ctx, a, Previews); d != 5*time.Hour {
		t.Errorf("preview period %v, want 5h", d)
	}
}
