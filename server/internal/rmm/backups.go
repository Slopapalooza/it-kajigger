package rmm

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/psa"
)

// Backup monitoring. A backup monitor belongs to a client and watches one backup job, or every job a source
// reports. A job can span several devices, so devices are optional links. Results arrive by:
//   - email: the ticket mailbox at the monitor's own address (<mailbox>+bk-<code>@<domain>), or from a sender the
//     monitor names, read before the message could become a ticket (backup_ingest.go);
//   - webhook: a unique URL per monitor, which the sample scripts call;
//   - SNMP trap: from the address the monitor names, picked by the job the trap names, at the server's receiver or
//     relayed by an agent on the client's network (snmp_relay.go);
//   - the agent: KJ-BACKUP lines from a report script the monitor runs on a device, or any script;
//   - the API.
// Each result's status comes from the monitor's rules (backup_rules.go, presets in backup_sources.go). The monitor's
// schedule says when a result is due; the health is ok, warning, failed, missed, running, pending, or paused, and
// failed, missed, and (optionally) warning raise a client alert.

// ---------------------------------------------------------------- schedule

// backupSchedule says when a result is expected.
//   - interval: a result at least every Hours hours (missed after that long without one).
//   - days: a result due by Due (HH:MM, the monitor's time zone) on each of Days (0 = Sunday).
//   - failures: the product reports only problems; a problem clears after Hours hours without another.
//   - none: never missed.
type backupSchedule struct {
	Type  string  `json:"type"`
	Hours float64 `json:"hours,omitempty"`
	Days  []int   `json:"days,omitempty"`
	Due   string  `json:"due,omitempty"`
}

var dueClock = regexp.MustCompile(`^([01]\d|2[0-3]):([0-5]\d)$`)

func (s *backupSchedule) validate() error {
	switch s.Type {
	case "interval":
		if s.Hours < 1 || s.Hours > 2160 {
			return errors.New("expect a result every 1 to 2160 hours")
		}
	case "failures":
		if s.Hours < 1 || s.Hours > 720 {
			return errors.New("a problem clears after 1 to 720 hours")
		}
	case "days":
		if len(s.Days) == 0 {
			return errors.New("choose the days a result is due")
		}
		seen := map[int]bool{}
		for _, d := range s.Days {
			if d < 0 || d > 6 || seen[d] {
				return errors.New("days are 0 (Sunday) to 6, each once")
			}
			seen[d] = true
		}
		if !dueClock.MatchString(s.Due) {
			return errors.New("the due time is HH:MM, for example 08:00")
		}
		s.Hours = 0
	case "none":
		s.Hours, s.Days, s.Due = 0, nil, ""
	default:
		return errors.New("the schedule type is interval, days, failures, or none")
	}
	if s.Type != "days" {
		s.Days, s.Due = nil, ""
	}
	return nil
}

// deadlines returns the latest due time at or before now and the one before it.
func (s backupSchedule) deadlines(now time.Time, loc *time.Location) (cur, prev time.Time, ok bool) {
	m := dueClock.FindStringSubmatch(s.Due)
	if s.Type != "days" || m == nil || len(s.Days) == 0 {
		return
	}
	hh, _ := strconv.Atoi(m[1])
	mm, _ := strconv.Atoi(m[2])
	on := map[int]bool{}
	for _, d := range s.Days {
		on[d] = true
	}
	local := now.In(loc)
	found := 0
	for i := 0; i <= 15 && found < 2; i++ {
		day := local.AddDate(0, 0, -i)
		if !on[int(day.Weekday())] {
			continue
		}
		t := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, loc)
		if t.After(now) {
			continue
		}
		if found == 0 {
			cur = t
		} else {
			prev = t
		}
		found++
	}
	return cur, prev, found == 2
}

func hoursText(h float64) string {
	if h == float64(int(h)) {
		if h == 1 {
			return "1 hour"
		}
		return strconv.Itoa(int(h)) + " hours"
	}
	return strconv.FormatFloat(h, 'f', 1, 64) + " hours"
}

// ---------------------------------------------------------------- monitor

type backupMonitor struct {
	ID, ClientID        int64
	Name, Source        string
	JobMatch            string
	Enabled             bool
	EmailEnabled        bool
	EmailCode           string
	EmailFrom           string
	WebhookEnabled      bool
	SNMPEnabled         bool
	SNMPSource          string
	SNMPCommunityEnc    []byte
	SNMPRelayDeviceID   *int64 // traps arrive through this device's agent instead of the server's receiver
	SNMPRelayPort       int
	Relay               *relayInfo // the relay device and its last report, when there is a relay
	AgentEnabled        bool
	AgentDeviceID       *int64
	AgentEvery          int
	Rules               map[string]*backupRuleSet
	Schedule            backupSchedule
	Timezone            string
	AlertFailure        bool
	AlertWarning        bool
	AlertMissed         bool
	FailuresToAlert     int
	Severity            string
	Notify              bool
	CreateTicket        bool
	Health              string
	HealthReason        string
	LastStatus          *string
	LastResultAt        *time.Time
	LastSuccessAt       *time.Time
	LastMessage         string
	LastJob             string // the job of the latest result
	ConsecutiveFailures int
	CreatedAt           time.Time
}

const backupMonitorCols = `id, client_id, name, source, job_match, enabled, email_enabled, email_code, email_from, webhook_enabled,
	snmp_enabled, snmp_source, snmp_community_enc, snmp_relay_device_id, snmp_relay_port, agent_enabled, agent_device_id,
	agent_every_minutes, rules, schedule, timezone, alert_failure, alert_warning, alert_missed, failures_to_alert, severity, notify, create_ticket, health, health_reason,
	last_status, last_result_at, last_success_at, last_message, last_job, consecutive_failures, created_at,
	(select row_to_json(x) from (select coalesce(d.display_name, d.hostname) as name, d.online, d.last_seen_at, r.unsupported_version, r.state
		from devices d left join snmp_relays r on r.device_id = d.id where d.id = backup_monitors.snmp_relay_device_id) x) as relay_info`

func scanBackupMonitor(row pgx.Row) (*backupMonitor, error) {
	var mon backupMonitor
	var rules, sched, relay []byte
	err := row.Scan(&mon.ID, &mon.ClientID, &mon.Name, &mon.Source, &mon.JobMatch, &mon.Enabled, &mon.EmailEnabled, &mon.EmailCode,
		&mon.EmailFrom, &mon.WebhookEnabled, &mon.SNMPEnabled, &mon.SNMPSource, &mon.SNMPCommunityEnc, &mon.SNMPRelayDeviceID,
		&mon.SNMPRelayPort, &mon.AgentEnabled,
		&mon.AgentDeviceID, &mon.AgentEvery, &rules, &sched, &mon.Timezone, &mon.AlertFailure, &mon.AlertWarning, &mon.AlertMissed,
		&mon.FailuresToAlert, &mon.Severity, &mon.Notify, &mon.CreateTicket, &mon.Health, &mon.HealthReason, &mon.LastStatus,
		&mon.LastResultAt, &mon.LastSuccessAt, &mon.LastMessage, &mon.LastJob, &mon.ConsecutiveFailures, &mon.CreatedAt, &relay)
	if err != nil {
		return nil, err
	}
	if len(rules) > 0 {
		_ = json.Unmarshal(rules, &mon.Rules)
	}
	_ = json.Unmarshal(sched, &mon.Schedule)
	if len(relay) > 0 {
		mon.Relay = &relayInfo{}
		_ = json.Unmarshal(relay, mon.Relay)
	}
	return &mon, nil
}

func (m *module) backupMonitors(ctx context.Context, where string, args ...any) ([]*backupMonitor, error) {
	rows, err := m.a.DB.Query(ctx, `select `+backupMonitorCols+` from backup_monitors where `+where+` order by id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*backupMonitor
	for rows.Next() {
		mon, err := scanBackupMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, mon)
	}
	return out, rows.Err()
}

func (m *module) backupMonitor(ctx context.Context, id int64) (*backupMonitor, error) {
	return scanBackupMonitor(m.a.DB.QueryRow(ctx, `select `+backupMonitorCols+` from backup_monitors where id = $1`, id))
}

func (mon *backupMonitor) source() *backupSource {
	if s := backupSourceByKey[mon.Source]; s != nil {
		return s
	}
	return backupSourceByKey["generic"]
}

// ruleSet is the monitor's own rules for a channel, else its source's.
func (mon *backupMonitor) ruleSet(channel string) *backupRuleSet {
	if rs := mon.Rules[channel]; rs != nil {
		return rs
	}
	if rs := mon.source().rules(channel); rs != nil {
		return rs
	}
	return backupSourceByKey["generic"].rules(channel)
}

func (mon *backupMonitor) location() *time.Location {
	if loc, err := time.LoadLocation(mon.Timezone); err == nil {
		return loc
	}
	return time.UTC
}

func (mon *backupMonitor) last() string {
	if mon.LastStatus == nil {
		return ""
	}
	return *mon.LastStatus
}

// missed says whether a due result has not arrived.
func (mon *backupMonitor) missed(now time.Time) (bool, string) {
	s := mon.Schedule
	switch s.Type {
	case "interval":
		h := s.Hours
		if h <= 0 {
			h = 26
		}
		limit := time.Duration(h * float64(time.Hour))
		if mon.LastResultAt == nil {
			if now.Sub(mon.CreatedAt) > limit {
				return true, "No result has arrived since the monitor was set up (expected every " + hoursText(h) + ")"
			}
			return false, ""
		}
		if now.Sub(*mon.LastResultAt) > limit {
			return true, "No result in the last " + hoursText(h)
		}
	case "days":
		loc := mon.location()
		cur, prev, ok := s.deadlines(now, loc)
		if !ok || mon.CreatedAt.After(cur.Add(-time.Hour)) {
			return false, ""
		}
		if mon.LastResultAt == nil || !mon.LastResultAt.After(prev) {
			return true, "No result for the backup due by " + cur.In(loc).Format("Mon Jan 2 15:04")
		}
	}
	return false, ""
}

// evaluate gives the monitor's health, why, and whether it should alert.
func (mon *backupMonitor) evaluate(now time.Time) (health, reason string, alert bool) {
	if !mon.Enabled {
		return "paused", "Paused: results are recorded, but nothing alerts", false
	}
	last, msg := mon.last(), strings.TrimSpace(mon.LastMessage)
	with := func(s string) string {
		if msg != "" {
			return s + ": " + trimRunes(msg, 600)
		}
		return s
	}
	// A monitor that watches more than one job names the job its latest result came from.
	subject, job := "The last backup", strings.TrimSpace(mon.LastJob)
	if job != "" && !strings.EqualFold(job, strings.TrimSpace(mon.JobMatch)) {
		subject = job
	}
	failedText := func() string {
		s := subject + " failed"
		if mon.ConsecutiveFailures > 1 {
			if subject == job {
				s = fmt.Sprintf("%s failed (%d failed results in a row)", job, mon.ConsecutiveFailures)
			} else {
				s = fmt.Sprintf("The last %d backups failed", mon.ConsecutiveFailures)
			}
		}
		return with(s)
	}
	runningText := "A backup is running"
	if subject == job {
		runningText = job + " is running"
	}
	// Results that cannot arrive count as a problem before they are missed (a known failure still comes first).
	blocked := mon.relayProblem(now)
	if mon.Schedule.Type == "failures" {
		h := mon.Schedule.Hours
		if h <= 0 {
			h = 24
		}
		recent := mon.LastResultAt != nil && now.Sub(*mon.LastResultAt) < time.Duration(h*float64(time.Hour))
		switch {
		case recent && last == "failed":
			return "failed", failedText(), mon.AlertFailure && mon.ConsecutiveFailures >= mon.FailuresToAlert
		case blocked != "":
			return "blocked", blocked, mon.AlertMissed
		case recent && last == "warning":
			return "warning", with(subject + " finished with warnings"), mon.AlertWarning
		case recent && last == "running":
			return "running", runningText, false
		}
		return "ok", "No problem reported in the last " + hoursText(h), false
	}
	missed, why := mon.missed(now)
	switch {
	case last == "failed":
		return "failed", failedText(), mon.AlertFailure && mon.ConsecutiveFailures >= mon.FailuresToAlert
	case blocked != "":
		return "blocked", blocked, mon.AlertMissed
	case missed:
		return "missed", why, mon.AlertMissed
	case last == "warning":
		return "warning", with(subject + " finished with warnings"), mon.AlertWarning
	case last == "running":
		return "running", runningText, false
	case last == "success":
		return "ok", subject + " succeeded", false
	}
	return "pending", "Waiting for the first result", false
}

// ---------------------------------------------------------------- results

// backupResult is one result from any channel.
type backupResult struct {
	Channel         string     `json:"channel"`
	Job             string     `json:"job"`
	Status          string     `json:"status"`
	Message         string     `json:"message"`
	StartedAt       *time.Time `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	SizeBytes       *int64     `json:"size_bytes"`
	DurationSeconds *int       `json:"duration_seconds"`
	Raw             string     `json:"-"`
	DedupeKey       string     `json:"dedupe_key,omitempty"` // kept with an unmatched result, so creating a monitor from it stores it once
}

// recordBackupResult stores a result on a monitor and brings its health and alert up to date. It returns false
// when the same result was already stored.
func (m *module) recordBackupResult(ctx context.Context, mon *backupMonitor, res backupResult) (bool, error) {
	switch res.Status {
	case "success", "warning", "failed", "running":
	default:
		return false, fmt.Errorf("unknown backup status %q", res.Status)
	}
	now := time.Now()
	at := now
	if res.FinishedAt != nil {
		at = *res.FinishedAt
	} else if res.Status == "running" && res.StartedAt != nil {
		at = *res.StartedAt
	}
	if at.After(now) {
		at = now
	}
	res.Job, res.Message = trimRunes(strings.TrimSpace(res.Job), 200), trimRunes(strings.TrimSpace(res.Message), 1000)
	var dedupe *string
	if res.DedupeKey != "" {
		k := trimRunes(res.DedupeKey, 400)
		dedupe = &k
	}
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// A result without a time (an agent collection that reports only the state) is the same result as the latest one
	// stored for its device, product, and job when it has the same status, and a new one otherwise: failed, then
	// success, then failed again stores the second failure (review D1-22). Its stored key gets a suffix so it never
	// collides with an older run of the same status.
	if dedupe != nil && strings.HasSuffix(*dedupe, ":none:"+res.Status) {
		base := *dedupe
		prefix := strings.TrimSuffix(base, "none:"+res.Status)
		if _, err := tx.Exec(ctx, `select 1 from backup_monitors where id = $1 for update`, mon.ID); err != nil {
			return false, err
		}
		var latest string
		err := tx.QueryRow(ctx, `select dedupe_key from backup_runs where monitor_id = $1 and left(dedupe_key, length($2)) = $2
			order by id desc limit 1`, mon.ID, prefix).Scan(&latest)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		if latest == base || strings.HasPrefix(latest, base+"#") {
			return false, nil
		}
		k := base + "#" + strconv.FormatInt(now.UnixNano(), 36)
		dedupe = &k
	}
	var runID int64
	err = tx.QueryRow(ctx, `insert into backup_runs(monitor_id, status, channel, job, started_at, finished_at, size_bytes, duration_seconds,
			message, raw, dedupe_key)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) on conflict (monitor_id, dedupe_key) do nothing returning id`,
		mon.ID, res.Status, res.Channel, res.Job, res.StartedAt, res.FinishedAt, res.SizeBytes, res.DurationSeconds, res.Message,
		trimRunes(res.Raw, 20000), dedupe).Scan(&runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var (
		lastStatus           *string
		lastAt, lastOK       *time.Time
		lastMessage, lastJob string
		lastSize             *int64
		consecutive          int
	)
	if err := tx.QueryRow(ctx, `select last_status, last_result_at, last_success_at, last_message, last_job, last_size_bytes, consecutive_failures
		from backup_monitors where id = $1 for update`, mon.ID).Scan(&lastStatus, &lastAt, &lastOK, &lastMessage, &lastJob, &lastSize, &consecutive); err != nil {
		return false, err
	}
	newest := lastAt == nil || !at.Before(*lastAt)
	if res.Status == "running" {
		// A start counts as the latest state only until a result arrives; it is not itself a result. It never
		// replaces a failure: the failed health and its alert stay until a finished result says otherwise.
		if newest && (lastStatus == nil || *lastStatus != "failed") {
			s := "running"
			lastStatus, lastMessage, lastJob = &s, res.Message, res.Job
		}
	} else if newest {
		s := res.Status
		lastStatus, lastAt, lastMessage, lastJob = &s, &at, res.Message, res.Job
		if res.SizeBytes != nil {
			lastSize = res.SizeBytes
		}
		if s == "failed" {
			consecutive++
		} else {
			consecutive = 0
		}
	}
	later := func(a *time.Time, b *time.Time) *time.Time {
		if b == nil || (a != nil && !b.After(*a)) {
			return a
		}
		return b
	}
	if res.Status == "success" || res.Status == "warning" {
		lastOK = later(lastOK, &at)
	}
	lastOK = later(lastOK, res.LastSuccessAt)
	if _, err := tx.Exec(ctx, `update backup_monitors set last_status = $2, last_result_at = $3, last_success_at = $4, last_message = $5,
			last_size_bytes = $6, consecutive_failures = $7, last_job = $8 where id = $1`,
		mon.ID, lastStatus, lastAt, lastOK, lastMessage, lastSize, consecutive, lastJob); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	m.refreshBackupMonitor(ctx, mon.ID, false)
	return true, nil
}

// refreshBackupMonitor re-evaluates a monitor's health and raises or resolves its alert when the health changed
// (or always, with force: after the monitor's settings changed).
func (m *module) refreshBackupMonitor(ctx context.Context, id int64, force bool) {
	mon, err := m.backupMonitor(ctx, id)
	if err != nil {
		return
	}
	m.applyBackupHealth(ctx, mon, time.Now(), force)
}

func (m *module) applyBackupHealth(ctx context.Context, mon *backupMonitor, now time.Time, force bool) {
	health, reason, alert := mon.evaluate(now)
	if health == mon.Health && reason == mon.HealthReason && !force {
		return
	}
	prev := mon.Health
	// Only while no result arrived since mon was read: the minute tick works from a snapshot, and a result recorded
	// meanwhile evaluates the monitor itself (a stale "missed" must not raise an alert).
	tag, err := m.a.DB.Exec(ctx, `update backup_monitors set health = $2, health_reason = $3
		where id = $1 and last_result_at is not distinct from $4 and consecutive_failures = $5`,
		mon.ID, health, reason, mon.LastResultAt, mon.ConsecutiveFailures)
	if err != nil {
		slog.Warn("backup monitor health", "monitor", mon.ID, "err", err)
		return
	}
	if tag.RowsAffected() == 0 {
		return
	}
	mon.Health, mon.HealthReason = health, reason
	if health != prev {
		switch {
		case health == "failed" || health == "missed" || health == "blocked":
			m.a.LogActivity(ctx, app.Activity{ClientID: mon.ClientID, Kind: "backup." + health, Severity: "error", Message: backupTitle(health, mon.Name) + " (" + reason + ")",
				Data: map[string]any{"backup_monitor_id": mon.ID}})
		case health == "ok" && (prev == "failed" || prev == "missed" || prev == "warning" || prev == "blocked"):
			m.a.LogActivity(ctx, app.Activity{ClientID: mon.ClientID, Kind: "backup.recovered", Severity: "success", Message: "Backup succeeded again: " + mon.Name,
				Data: map[string]any{"backup_monitor_id": mon.ID}})
		}
	}
	m.backupAlert(ctx, mon, health, reason, alert)
}

func backupTitle(health, name string) string {
	switch health {
	case "failed":
		return "Backup failed: " + name
	case "missed":
		return "Backup missed: " + name
	case "blocked":
		return "Backup results cannot arrive: " + name
	case "warning":
		return "Backup warning: " + name
	}
	return "Backup: " + name
}

// backupAlert raises, updates, or resolves the monitor's client alert.
func (m *module) backupAlert(ctx context.Context, mon *backupMonitor, health, reason string, alert bool) {
	key := "backup:" + strconv.FormatInt(mon.ID, 10)
	if !alert {
		var id int64
		var ticketID *int64
		err := m.a.DB.QueryRow(ctx, `update alerts set status = 'resolved', resolved_at = now()
			where client_id = $1 and condition_key = $2 and device_id is null and status <> 'resolved' returning id, ticket_id`,
			mon.ClientID, key).Scan(&id, &ticketID)
		if err != nil {
			return
		}
		note := "Backup is healthy again: " + mon.Name
		if health == "paused" {
			note = "Backup monitor paused: " + mon.Name
		}
		m.a.LogActivity(ctx, app.Activity{ClientID: mon.ClientID, Kind: "alert.reset", Severity: "success", Message: "Alert reset: " + note,
			Data: map[string]any{"alert_id": id}})
		if ticketID != nil {
			_ = psa.AddSystemReply(ctx, m.a, *ticketID, note+" ("+reason+")")
		}
		return
	}
	severity := mon.Severity
	if health == "warning" {
		severity = "minor"
	}
	title := backupTitle(health, mon.Name)
	data, _ := json.Marshal(map[string]any{"backup_monitor_id": mon.ID, "health": health})
	var id int64
	err := m.a.DB.QueryRow(ctx, `insert into alerts(device_id, client_id, condition_key, kind, severity, title, message, data)
		values(null, $1, $2, 'backup', $3, $4, $5, $6::text::jsonb)
		on conflict (client_id, condition_key) where status <> 'resolved' and device_id is null do nothing returning id`,
		mon.ClientID, key, severity, title, reason, string(data)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		// Already open: keep it current.
		_, _ = m.a.DB.Exec(ctx, `update alerts set title = $3, message = $4, severity = $5
			where client_id = $1 and condition_key = $2 and device_id is null and status <> 'resolved'`, mon.ClientID, key, title, reason, severity)
		return
	}
	if err != nil {
		slog.Warn("raise backup alert", "monitor", mon.ID, "err", err)
		return
	}
	sev := "warning"
	if severityRank[severity] >= 3 {
		sev = "error"
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: mon.ClientID, Kind: "alert.triggered", Severity: sev, Message: "Alert: " + title,
		Data: map[string]any{"alert_id": id, "severity": severity, "backup_monitor_id": mon.ID}})
	if mon.CreateTicket {
		if _, err := m.ticketForAlert(ctx, id, 0); err != nil {
			slog.Warn("backup alert ticket", "alert", id, "err", err)
		}
	}
	if mon.Notify {
		go m.notify(notification{Severity: severity, Title: title, Message: reason, ClientID: mon.ClientID, AlertID: id,
			Link: fmt.Sprintf("/c/%d/backups?open=%d", mon.ClientID, mon.ID)})
	}
}

// ---------------------------------------------------------------- matching

// bestMonitor picks the most specific of the monitors that claim a result: a named job over "any job", then the
// longer job match, then the oldest.
// claimClients counts the clients the claiming monitors belong to.
func claimClients(list []*backupMonitor) int {
	seen := map[int64]bool{}
	for _, mon := range list {
		seen[mon.ClientID] = true
	}
	return len(seen)
}

func bestMonitor(list []*backupMonitor) *backupMonitor {
	var best *backupMonitor
	for _, mon := range list {
		if best == nil || len(strings.TrimSpace(mon.JobMatch)) > len(strings.TrimSpace(best.JobMatch)) {
			best = mon
		}
	}
	return best
}

// senderMatches compares an email sender with a monitor's sender list: addresses, or domains written @domain (or
// just domain), separated by commas.
func senderMatches(pattern, from string) bool {
	from = strings.ToLower(strings.TrimSpace(from))
	if from == "" {
		return false
	}
	for _, p := range strings.Split(pattern, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		switch {
		case p == "":
		case strings.HasPrefix(p, "@"):
			if strings.HasSuffix(from, p) {
				return true
			}
		case strings.Contains(p, "@"):
			if from == p {
				return true
			}
		default:
			if strings.HasSuffix(from, "@"+p) || strings.HasSuffix(from, "."+p) {
				return true
			}
		}
	}
	return false
}

// addressMatches compares a trap's source with a monitor's list of addresses and CIDR ranges ("" = anywhere).
func addressMatches(pattern, addr string) bool {
	if strings.TrimSpace(pattern) == "" {
		return true
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range strings.Split(pattern, ",") {
		p = strings.TrimSpace(p)
		if pre, err := netip.ParsePrefix(p); err == nil && pre.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(p); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

func validAddressList(pattern string) bool {
	for _, p := range strings.Split(pattern, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(p); err == nil {
			continue
		}
		return false
	}
	return true
}

// ---------------------------------------------------------------- unmatched

type backupUnmatched struct {
	Channel  string
	ClientID int64
	DeviceID int64
	Source   string
	Sender   string
	Job      string
	Status   string
	Summary  string
	Raw      string
	Result   backupResult
}

func (m *module) addUnmatched(ctx context.Context, u backupUnmatched) {
	h := sha1.Sum([]byte(strings.ToLower(strings.Join([]string{u.Channel, strconv.FormatInt(u.ClientID, 10), u.Sender, u.Source, u.Job,
		func() string {
			if u.Job == "" && u.Channel == "snmp" {
				return u.Summary
			}
			return ""
		}()}, "\x00"))))
	res, _ := json.Marshal(u.Result)
	var status *string
	if u.Status != "" {
		status = &u.Status
	}
	// A new entry is kept only while the client (or the unassigned list) has fewer than maxUnmatched, and fewer than
	// maxUnmatchedPerSender from this sender: senders choose the job names and source addresses the fingerprint is made
	// of, so the table must not grow without bound, and one sender must not fill the list for the others (review B-25).
	_, err := m.a.DB.Exec(ctx, `insert into backup_unmatched(fingerprint, channel, client_id, device_id, source, sender, job, status, summary, raw, result)
		select $1,$2,nullif($3,0),nullif($4,0),$5,$6,$7,$8,$9,$10,$11::text::jsonb
		where exists (select 1 from backup_unmatched where fingerprint = $1)
			or (select count(*) from backup_unmatched where client_id is not distinct from nullif($3,0)::bigint) < $12
				and (select count(*) from backup_unmatched where client_id is not distinct from nullif($3,0)::bigint and sender = $6) < $13
		on conflict (fingerprint) do update set count = backup_unmatched.count + 1, last_seen_at = now(), status = excluded.status,
			summary = excluded.summary, raw = excluded.raw, result = excluded.result,
			device_id = coalesce(excluded.device_id, backup_unmatched.device_id)`,
		hex.EncodeToString(h[:]), u.Channel, u.ClientID, u.DeviceID, u.Source, trimRunes(u.Sender, 300), trimRunes(u.Job, 200), status,
		trimRunes(u.Summary, 500), trimRunes(u.Raw, 20000), string(res), maxUnmatched, maxUnmatchedPerSender)
	if err != nil {
		slog.Warn("store unmatched backup result", "err", err)
	}
}

// ---------------------------------------------------------------- agent and API reports

const (
	maxDuration  = 1<<31 - 1 // seconds; the runs column is an integer
	maxUnmatched = 500       // unmatched entries per client, and for results with no client
	// maxUnmatchedPerSender bounds the entries one sender (an address or a mail sender) adds to one list.
	maxUnmatchedPerSender = 50
)

// backupReport is one job's state as a KJ-BACKUP line or the API reports it.
type backupReport struct {
	Product         string   `json:"product"`
	Job             string   `json:"job"`
	Status          string   `json:"status"`
	StartedAt       jsonTime `json:"started_at"`
	FinishedAt      jsonTime `json:"finished_at"`
	LastSuccessAt   jsonTime `json:"last_success_at"`
	SizeBytes       *int64   `json:"size_bytes"`
	DurationSeconds *int     `json:"duration_seconds"`
	Message         string   `json:"message"`
}

// jsonTime accepts RFC 3339 strings, the "/Date(ms)/" form Windows PowerShell 5.1 writes, and null or "".
type jsonTime struct{ t *time.Time }

var msDate = regexp.MustCompile(`^/Date\((-?\d+)`)

func (j *jsonTime) UnmarshalJSON(b []byte) error {
	var s string
	if string(b) == "null" {
		return nil
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("a time must be a string")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if m := msDate.FindStringSubmatch(s); m != nil {
		ms, _ := strconv.ParseInt(m[1], 10, 64)
		t := time.UnixMilli(ms).UTC()
		j.t = &t
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Errorf("times use RFC 3339, like 2026-12-01T02:00:00Z")
	}
	j.t = &t
	return nil
}

var backupStatuses = map[string]string{"success": "success", "succeeded": "success", "ok": "success", "warning": "warning",
	"failed": "failed", "failure": "failed", "error": "failed", "running": "running", "working": "running"}

// clean checks a report and fills in what follows from it.
func (rep *backupReport) clean(now time.Time) error {
	rep.Product, rep.Job, rep.Message = strings.TrimSpace(rep.Product), strings.TrimSpace(rep.Job), strings.TrimSpace(rep.Message)
	if rep.Product == "" || utf8.RuneCountInString(rep.Product) > 100 {
		return errors.New("product is required (at most 100 characters)")
	}
	if utf8.RuneCountInString(rep.Job) > 200 {
		return errors.New("job is at most 200 characters")
	}
	rep.Message = trimRunes(rep.Message, 1000)
	st, ok := backupStatuses[strings.ToLower(strings.TrimSpace(rep.Status))]
	if !ok {
		return errors.New("status must be success, warning, failed, or running")
	}
	rep.Status = st
	for _, t := range []*jsonTime{&rep.StartedAt, &rep.FinishedAt, &rep.LastSuccessAt} {
		if t.t != nil && (t.t.After(now.Add(24*time.Hour)) || t.t.Year() < 2000) {
			t.t = nil // a clock that is far off; better no time than a wrong one
		}
	}
	if rep.SizeBytes != nil && *rep.SizeBytes < 0 {
		rep.SizeBytes = nil
	}
	if rep.DurationSeconds != nil && (*rep.DurationSeconds < 0 || *rep.DurationSeconds > maxDuration) {
		rep.DurationSeconds = nil
	}
	return nil
}

func (rep *backupReport) result(channel string, deviceID int64) backupResult {
	// Without a time, the agent's repeated collections of one state are the same result. An integration's call
	// through the API is an event of its own; calls in the same minute count once.
	key := "none:" + rep.Status
	if channel == "api" {
		key += ":" + time.Now().UTC().Format("2006-01-02T15:04")
	}
	if rep.FinishedAt.t != nil {
		key = rep.FinishedAt.t.UTC().Format(time.RFC3339)
	} else if rep.Status == "running" && rep.StartedAt.t != nil {
		key = "running:" + rep.StartedAt.t.UTC().Format(time.RFC3339)
	}
	raw, _ := json.Marshal(rep)
	return backupResult{Channel: channel, Job: rep.Job, Status: rep.Status, Message: rep.Message, StartedAt: rep.StartedAt.t,
		FinishedAt: rep.FinishedAt.t, LastSuccessAt: rep.LastSuccessAt.t, SizeBytes: rep.SizeBytes, DurationSeconds: rep.DurationSeconds,
		Raw: string(raw), DedupeKey: fmt.Sprintf("%s:%d:%s:%s:%s", channel, deviceID, strings.ToLower(rep.Product), strings.ToLower(rep.Job), key)}
}

func (rep backupReport) MarshalJSON() ([]byte, error) {
	iso := func(t jsonTime) *string {
		if t.t == nil {
			return nil
		}
		s := t.t.UTC().Format(time.RFC3339)
		return &s
	}
	return json.Marshal(map[string]any{"product": rep.Product, "job": rep.Job, "status": rep.Status, "started_at": iso(rep.StartedAt),
		"finished_at": iso(rep.FinishedAt), "last_success_at": iso(rep.LastSuccessAt), "size_bytes": rep.SizeBytes,
		"duration_seconds": rep.DurationSeconds, "message": rep.Message})
}

var backupLine = regexp.MustCompile(`(?m)^[ \t]*KJ-BACKUP[ \t]+(\{[^\n]*\})[ \t\r]*$`)

// parseBackupLines reads the KJ-BACKUP lines in a script's output, at most 100.
func parseBackupLines(output string) (reports []backupReport, problems []string) {
	for _, m := range backupLine.FindAllStringSubmatch(output, 100) {
		var rep backupReport
		if err := json.Unmarshal([]byte(m[1]), &rep); err != nil {
			problems = append(problems, "a KJ-BACKUP line is not valid: "+err.Error())
			continue
		}
		reports = append(reports, rep)
	}
	return reports, problems
}

func backupName(product, job string) string {
	if job == "" {
		return product
	}
	return product + " / " + job
}

// applyBackupLines routes a finished script's KJ-BACKUP lines to monitors and reports what could not be stored.
func (m *module) applyBackupLines(ctx context.Context, deviceID int64, output string) (stored int, problems []string) {
	reports, problems := parseBackupLines(output)
	for _, rep := range reports {
		if err := m.backupFromDevice(ctx, deviceID, rep, "agent"); err != nil {
			problems = append(problems, backupName(rep.Product, rep.Job)+": "+err.Error())
			continue
		}
		stored++
	}
	return stored, problems
}

// backupFromDevice routes a report about a device's backup: to the client's monitor that collects from the device
// (or, without a collecting device, is linked to it) for the same product and job; else to the unmatched list.
func (m *module) backupFromDevice(ctx context.Context, deviceID int64, rep backupReport, channel string) error {
	if err := rep.clean(time.Now()); err != nil {
		return err
	}
	var clientID int64
	var host string
	if err := m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname) from devices where id = $1`, deviceID).Scan(&clientID, &host); err != nil {
		return err
	}
	mons, err := m.backupMonitors(ctx, `client_id = $1 and agent_enabled and (agent_device_id = $2 or (agent_device_id is null and
		exists (select 1 from backup_monitor_devices d where d.monitor_id = backup_monitors.id and d.device_id = $2)))`, clientID, deviceID)
	if err != nil {
		return err
	}
	var claim []*backupMonitor
	for _, mon := range mons {
		src := mon.source()
		if src.AgentProduct != "" && !strings.EqualFold(src.AgentProduct, rep.Product) {
			continue
		}
		if jobMatches(mon.JobMatch, rep.Job) {
			claim = append(claim, mon)
		}
	}
	res := rep.result(channel, deviceID)
	if mon := bestMonitor(claim); mon != nil {
		_, err := m.recordBackupResult(ctx, mon, res)
		return err
	}
	source := ""
	if s := sourceForProduct(rep.Product); s != nil {
		source = s.Key
	}
	m.addUnmatched(ctx, backupUnmatched{Channel: channel, ClientID: clientID, DeviceID: deviceID, Source: source, Sender: host,
		Job: rep.Job, Status: rep.Status, Summary: backupName(rep.Product, rep.Job) + ": " + rep.Status, Raw: res.Raw, Result: res})
	return nil
}

// ---------------------------------------------------------------- secrets and codes

var lowerB32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func randomCode(n int) string {
	b := make([]byte, (n*5+7)/8)
	_, _ = rand.Read(b)
	return lowerB32.EncodeToString(b)[:n]
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// newWebhookToken returns a token with its hash and sealed copy.
func (m *module) newWebhookToken() (token, hash string, enc []byte, err error) {
	token = "kjb_" + randomCode(32)
	enc, err = m.a.Vault.Seal(token)
	return token, hashToken(token), enc, err
}
