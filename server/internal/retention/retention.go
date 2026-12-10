// Package retention holds how long the server keeps history (metrics, activity, jobs, alerts, backup results,
// desktop previews, ticket email logs, the audit log) and the purge that enforces it. The periods are one settings
// object ("retention"); missing keys fall back to the defaults below, which match the periods the server used
// before they were configurable. Administrators change them under Administration > Settings > Data retention.
package retention

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// SettingKey is the settings row that stores the periods.
const SettingKey = "retention"

// Category is one kind of history with its own retention period.
type Category struct {
	Key     string   `json:"key"` // field in the settings object
	Label   string   `json:"label"`
	Hint    string   `json:"hint"`
	Unit    string   `json:"unit"` // "days" or "hours"
	Default int      `json:"default"`
	Min     int      `json:"min"`
	Max     int      `json:"max"`
	Forever bool     `json:"forever"` // 0 (keep forever) is allowed
	tables  []string // tables whose size is shown
	purge   []string // batched deletes; {age} is replaced by the cutoff interval, $1 is the period, $2 the batch size
}

// Keys of the categories, for code that reads one period.
const (
	Metrics         = "metrics_days"
	Activity        = "activity_days"
	Jobs            = "jobs_days"
	ConditionJobs   = "condition_jobs_days"
	Alerts          = "alerts_days"
	BackupRuns      = "backup_runs_days"
	BackupUnmatched = "backup_unmatched_days"
	Previews        = "preview_hours"
	MailLog         = "mail_log_days"
	Audit           = "audit_days"
)

// del returns a batched delete of the rows of table matching cond (which uses {age}).
func del(table, cond string) string {
	return `delete from ` + table + ` where ctid = any(array(select ctid from ` + table + ` where ` + cond + ` limit $2))`
}

// Categories lists every period in the order the settings page shows them.
var Categories = []Category{
	{Key: Metrics, Label: "Device metrics", Hint: "CPU, memory, disk, and network samples behind the device charts.",
		Unit: "days", Default: 14, Min: 1, Max: 365, tables: []string{"device_metrics"},
		purge: []string{del("device_metrics", `ts < now() - {age}`)}},
	{Key: Activity, Label: "Activity feed", Hint: "Device and system events on the Activity pages.",
		Unit: "days", Default: 180, Min: 7, Max: 3650, Forever: true, tables: []string{"activities"},
		purge: []string{del("activities", `ts < now() - {age}`)}},
	{Key: Jobs, Label: "Jobs and their output", Hint: "Scripts, installs, and other jobs run on devices, with what they printed.",
		Unit: "days", Default: 180, Min: 7, Max: 3650, Forever: true, tables: []string{"jobs"},
		purge: []string{del("jobs", `created_at < now() - {age}`)}},
	{Key: ConditionJobs, Label: "Condition check jobs", Hint: "Jobs that monitoring conditions run. They are frequent, so they are kept for a shorter time.",
		Unit: "days", Default: 7, Min: 1, Max: 365,
		purge: []string{del("jobs", `source = 'condition' and created_at < now() - {age}`)}},
	{Key: Alerts, Label: "Resolved alerts", Hint: "Counted from when the alert was resolved. Open alerts are always kept.",
		Unit: "days", Default: 365, Min: 30, Max: 3650, Forever: true, tables: []string{"alerts"},
		purge: []string{del("alerts", `status = 'resolved' and resolved_at < now() - {age}`)}},
	{Key: BackupRuns, Label: "Backup results", Hint: "Results of monitored backup jobs.",
		Unit: "days", Default: 400, Min: 30, Max: 3650, Forever: true, tables: []string{"backup_runs"},
		purge: []string{del("backup_runs", `received_at < now() - {age}`)}},
	{Key: BackupUnmatched, Label: "Unmatched backup reports", Hint: "Reports that no backup monitor claimed, counted from the last one received.",
		Unit: "days", Default: 30, Min: 1, Max: 365, tables: []string{"backup_unmatched"},
		purge: []string{del("backup_unmatched", `last_seen_at < now() - {age}`)}},
	{Key: Previews, Label: "Desktop previews", Hint: "Screenshots that devices send when their policy turns previews on. Older ones are neither kept nor shown.",
		Unit: "hours", Default: 24, Min: 1, Max: 720, tables: []string{"device_previews"}},
	{Key: MailLog, Label: "Ticket email log", Hint: "Received and sent ticket email records (not the ticket replies). Delivery status on old tickets goes with them.",
		Unit: "days", Default: 0, Min: 90, Max: 3650, Forever: true, tables: []string{"email_inbound", "email_outbox"},
		purge: []string{
			del("email_inbound", `created_at < now() - {age}`),
			del("email_outbox", `status <> 'queued' and created_at < now() - {age}`),
		}},
	{Key: Audit, Label: "Audit log", Hint: "Who changed what. Keep it at least a year; many compliance frameworks expect longer.",
		Unit: "days", Default: 0, Min: 365, Max: 3650, Forever: true, tables: []string{"audit_log"},
		purge: []string{del("audit_log", `ts < now() - {age}`)}},
}

func find(key string) *Category {
	for i := range Categories {
		if Categories[i].Key == key {
			return &Categories[i]
		}
	}
	return nil
}

// Settings maps each category key to its period; 0 means keep forever.
type Settings map[string]int

// Get returns the period of key (the default for a key it lacks).
func (s Settings) Get(key string) int {
	if v, ok := s[key]; ok {
		return v
	}
	if c := find(key); c != nil {
		return c.Default
	}
	return 0
}

// Defaults returns the default periods.
func Defaults() Settings {
	s := Settings{}
	for _, c := range Categories {
		s[c.Key] = c.Default
	}
	return s
}

// allowed reports whether v is a valid period for c.
func (c *Category) allowed(v int) bool {
	if v == 0 {
		return c.Forever
	}
	return v >= c.Min && v <= c.Max
}

// rangeText describes the valid range of c, for error messages.
func (c *Category) rangeText() string {
	s := fmt.Sprintf("between %d and %d %s", c.Min, c.Max, c.Unit)
	if c.Forever {
		s += ", or keep forever"
	}
	return s
}

// Load returns the stored periods over the defaults. A stored value outside its range (edited by hand) is
// clamped into it, so the purge never runs with a period shorter than the minimum.
func Load(ctx context.Context, a *app.App) (Settings, error) {
	stored := map[string]any{}
	if _, err := a.GetSetting(ctx, SettingKey, &stored); err != nil {
		return Defaults(), err
	}
	return fromStored(stored), nil
}

// fromStored reads a stored settings object over the defaults, clamping values out of range.
func fromStored(stored map[string]any) Settings {
	s := Defaults()
	for _, c := range Categories {
		f, ok := stored[c.Key].(float64)
		if !ok {
			continue
		}
		v := int(f)
		switch {
		case c.allowed(v):
		case v <= 0 && !c.Forever, v > 0 && v < c.Min:
			v = c.Min
		default:
			v = c.Max
		}
		s[c.Key] = v
	}
	return s
}

// Validate checks a change (some or all keys) and returns it merged over cur.
func Validate(cur Settings, change map[string]any) (Settings, error) {
	next := Settings{}
	for k, v := range cur {
		next[k] = v
	}
	keys := make([]string, 0, len(change))
	for k := range change {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := find(k)
		if c == nil {
			return nil, httpx.BadRequest("unknown retention setting " + k)
		}
		f, ok := change[k].(float64)
		if !ok || f != math.Trunc(f) {
			return nil, httpx.BadRequest(c.Label + ": enter a whole number of " + c.Unit + ".")
		}
		if v := int(f); !c.allowed(v) {
			return nil, httpx.BadRequest(c.Label + ": keep it " + c.rangeText() + ".")
		}
		next[k] = int(f)
	}
	return next, nil
}

// Period returns the period of one category as a duration (0 = keep forever). When the settings cannot be read it
// returns the longest period the category allows (forever where allowed), never a shorter one than configured.
func Period(ctx context.Context, a *app.App, key string) time.Duration {
	c := find(key)
	if c == nil {
		return 0
	}
	unit := 24 * time.Hour
	if c.Unit == "hours" {
		unit = time.Hour
	}
	s, err := Load(ctx, a)
	if err != nil {
		slog.Warn("read retention settings; keeping the most", "err", err)
		if c.Forever {
			return 0
		}
		return time.Duration(c.Max) * unit
	}
	return time.Duration(s.Get(key)) * unit
}

const (
	batchSize  = 5000
	maxBatches = 200 // per statement and run; the next run continues
)

// Purge deletes history older than its retention period and returns the rows deleted per category. Desktop
// previews are not purged here (the RMM module sweeps them with their policy; see Period).
func Purge(ctx context.Context, a *app.App) map[string]int64 {
	// Without the settings nothing is purged: the defaults can be shorter than what an administrator chose.
	s, err := Load(ctx, a)
	if err != nil {
		slog.Warn("read retention settings; nothing purged this time", "err", err)
		return map[string]int64{}
	}
	out := map[string]int64{}
	for _, c := range Categories {
		period := s.Get(c.Key)
		if period <= 0 || len(c.purge) == 0 {
			continue
		}
		age := "make_interval(days => $1)"
		if c.Unit == "hours" {
			age = "make_interval(hours => $1)"
		}
		for _, stmt := range c.purge {
			sql := strings.ReplaceAll(stmt, "{age}", age)
			for range maxBatches {
				if ctx.Err() != nil {
					return out
				}
				tag, err := a.DB.Exec(ctx, sql, period, batchSize)
				if err != nil {
					slog.Warn("purge old history", "category", c.Key, "err", err)
					break
				}
				out[c.Key] += tag.RowsAffected()
				if tag.RowsAffected() < batchSize {
					break
				}
			}
		}
		if n := out[c.Key]; n > 0 {
			slog.Info("purged old history", "category", c.Key, "rows", n, "older_than", fmt.Sprintf("%d %s", period, c.Unit))
		}
	}
	return out
}

// ---------------------------------------------------------------- API

// Mount adds the settings endpoints (administrators only).
func Mount(priv chi.Router, a *app.App) {
	h := &handler{a: a}
	r := priv.With(auth.RequireAdmin)
	r.Get("/settings-retention", httpx.H(h.get))
	r.Put("/settings-retention", httpx.H(h.put))
}

type handler struct{ a *app.App }

type categoryOut struct {
	Category
	Value int    `json:"value"`
	Rows  *int64 `json:"rows,omitempty"`  // estimated rows in its tables
	Bytes *int64 `json:"bytes,omitempty"` // disk used by its tables, with indexes
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) error {
	s, err := Load(r.Context(), h.a)
	if err != nil {
		return err
	}
	sizes := h.sizes(r.Context())
	out := make([]categoryOut, 0, len(Categories))
	for _, c := range Categories {
		o := categoryOut{Category: c, Value: s.Get(c.Key)}
		if len(c.tables) > 0 {
			var rows, bytes int64
			known := true
			for _, t := range c.tables {
				sz, ok := sizes[t]
				known = known && ok
				rows += sz[0]
				bytes += sz[1]
			}
			if known {
				o.Rows, o.Bytes = &rows, &bytes
			}
		}
		out = append(out, o)
	}
	httpx.OK(w, map[string]any{"categories": out})
	return nil
}

// sizes returns the estimated row count and total size of every table a category shows. Estimates come from the
// planner statistics; a table never analyzed (usually a small one) is counted.
func (h *handler) sizes(ctx context.Context) map[string][2]int64 {
	var names []string
	for _, c := range Categories {
		names = append(names, c.tables...)
	}
	out := map[string][2]int64{}
	rows, err := h.a.DB.Query(ctx, `select c.relname, c.reltuples::bigint, pg_total_relation_size(c.oid)
		from pg_class c where c.oid = any($1::text[]::regclass[])`, names)
	if err != nil {
		slog.Warn("retention table sizes", "err", err)
		return out
	}
	var unanalyzed []string
	for rows.Next() {
		var name string
		var n, size int64
		if err := rows.Scan(&name, &n, &size); err != nil {
			rows.Close()
			return out
		}
		if n < 0 {
			unanalyzed = append(unanalyzed, name)
			n = 0
		}
		out[name] = [2]int64{n, size}
	}
	rows.Close()
	for _, name := range unanalyzed { // names come from Categories, not from input
		var n int64
		if err := h.a.DB.QueryRow(ctx, `select count(*) from `+name).Scan(&n); err == nil {
			out[name] = [2]int64{n, out[name][1]}
		}
	}
	return out
}

func (h *handler) put(w http.ResponseWriter, r *http.Request) error {
	var change map[string]any
	if err := httpx.Decode(r, &change); err != nil {
		return err
	}
	cur, err := Load(r.Context(), h.a)
	if err != nil {
		return err
	}
	next, err := Validate(cur, change)
	if err != nil {
		return err
	}
	if err := h.a.SetSetting(r.Context(), SettingKey, next); err != nil {
		return err
	}
	var changes []string
	for _, c := range Categories {
		if before, after := cur.Get(c.Key), next.Get(c.Key); before != after {
			changes = append(changes, fmt.Sprintf("%s %s to %s", c.Label, describe(before, c.Unit), describe(after, c.Unit)))
		}
	}
	if len(changes) > 0 {
		h.a.Audit(r, "update", "setting", SettingKey, 0, "Changed data retention: "+strings.Join(changes, "; "))
	}
	return h.get(w, r)
}

func describe(v int, unit string) string {
	if v == 0 {
		return "forever"
	}
	if v == 1 {
		unit = strings.TrimSuffix(unit, "s")
	}
	return fmt.Sprintf("%d %s", v, unit)
}
