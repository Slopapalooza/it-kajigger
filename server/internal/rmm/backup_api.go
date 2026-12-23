package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
	"kajigger/internal/psa"
	"kajigger/internal/retention"
)

// REST for backup monitors. See backups.go.

func (m *module) mountBackups(r, pub chi.Router) {
	h := httpx.H
	r.Get("/backup-sources", h(m.listBackupSources))
	r.Get("/backup-settings", h(m.getBackupSettings))
	r.Put("/backup-settings", h(m.putBackupSettings))
	r.Post("/backup-rules/test", h(m.testBackupRules))
	r.Get("/backups", h(m.listBackupMonitors))
	r.Post("/backups", h(m.createBackupMonitor))
	r.Get("/backups/{id}", h(m.getBackupMonitor))
	r.Put("/backups/{id}", h(m.updateBackupMonitor))
	r.Delete("/backups/{id}", h(m.deleteBackupMonitor))
	r.Put("/backups/{id}/jobs/{job}", h(m.updateBackupJob))
	r.Delete("/backups/{id}/jobs/{job}", h(m.removeBackupJob))
	r.Get("/backups/{id}/runs", h(m.backupMonitorRuns))
	r.Get("/backups/{id}/runs/{run}", h(m.backupMonitorRun))
	r.Get("/backups/{id}/setup", h(m.backupSetup(false)))
	r.Post("/backups/{id}/setup/reveal", h(m.backupSetup(true)))
	r.Post("/backups/{id}/webhook/rotate", h(m.rotateBackupWebhook))
	r.Post("/backups/{id}/email/rotate", h(m.rotateBackupEmail))
	r.Post("/backups/{id}/collect", h(m.collectBackupNow))
	r.Get("/devices/{id}/backup-jobs", h(m.deviceBackupJobs))
	r.Post("/devices/{id}/backup-jobs", h(m.askDeviceBackupJobs))
	r.Post("/backups/{id}/test", h(m.testBackupMonitor))
	r.Get("/backup-unmatched", h(m.listBackupUnmatched))
	r.Delete("/backup-unmatched/{id}", h(m.dismissBackupUnmatched))
	r.Post("/backup-unmatched/{id}/monitor", h(m.monitorFromUnmatched))
	r.Post("/backup-reports", h(m.reportBackup))
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
		pub.Method(method, "/public/backup-hooks/{token}", h(m.backupWebhook))
	}
	psa.BackupMail = m.backupFromEmail
}

// ---------------------------------------------------------------- sources and settings

// GET /rmm/backup-sources: the presets, with their rules.
func (m *module) listBackupSources(w http.ResponseWriter, r *http.Request) error {
	httpx.OK(w, httpx.List{Items: backupSources, Total: int64(len(backupSources))})
	return nil
}

// GET /rmm/backup-settings: the shared backup address, the address monitors' own addresses are built on, and the
// SNMP trap receiver.
func (m *module) getBackupSettings(w http.ResponseWriter, r *http.Request) error {
	s := m.loadBackupSettings(r.Context())
	shared, base := m.backupAddresses(r.Context())
	host, port := m.trapTarget()
	companyTZ, _ := m.a.TimeZoneSetting(r.Context())
	httpx.OK(w, map[string]any{"email_address": s.EmailAddress, "shared_address": shared, "base_address": base,
		"defaults": s.Defaults, "company_timezone": companyTZ,
		"snmp": map[string]any{"listening": snmpListening() != "", "configured": m.a.Cfg.SNMPListen, "host": host, "port": port}})
	return nil
}

// PUT /rmm/backup-settings {email_address?, defaults?}: fields left out keep their saved values.
func (m *module) putBackupSettings(w http.ResponseWriter, r *http.Request) error {
	before := m.loadBackupSettings(r.Context())
	in := before
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.EmailAddress = strings.ToLower(strings.TrimSpace(in.EmailAddress))
	if in.EmailAddress != "" {
		if local, domain, ok := strings.Cut(in.EmailAddress, "@"); !ok || local == "" || !strings.Contains(domain, ".") || strings.ContainsAny(in.EmailAddress, " ,;<>") {
			return httpx.BadRequest("enter one email address, such as backups@example.com")
		}
	}
	d := &in.Defaults
	if _, ok := severityRank[d.Severity]; !ok || d.Severity == "none" {
		return httpx.BadRequest("severity is minor, moderate, major, or critical")
	}
	if d.FailuresToAlert < 1 || d.FailuresToAlert > 20 {
		return httpx.BadRequest("alert after 1 to 20 failures in a row")
	}
	d.Timezone = strings.TrimSpace(d.Timezone)
	if d.Timezone != "" {
		if _, err := time.LoadLocation(d.Timezone); err != nil {
			return httpx.BadRequest("unknown time zone " + d.Timezone)
		}
	}
	if err := m.a.SetSetting(r.Context(), "backups", in); err != nil {
		return err
	}
	if in.EmailAddress != before.EmailAddress {
		m.a.Audit(r, "update", "setting", "backups", 0, "Changed the backup email address to "+nonEmpty(in.EmailAddress, "the ticket mailbox default"))
	}
	if in.Defaults != before.Defaults {
		m.a.Audit(r, "update", "setting", "backups", 0, "Changed the defaults for new backup monitors")
	}
	return m.getBackupSettings(w, r)
}

// trapTarget is where devices send traps: this server's public host and the receiver's port.
func (m *module) trapTarget() (string, string) {
	host := m.a.PublicURL()
	if u, err := url.Parse(m.a.PublicURL()); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	port := "162"
	addr := snmpListening()
	if addr == "" {
		addr = m.a.Cfg.SNMPListen
	}
	if _, p, err := splitHostPort(addr); err == nil && p != "" {
		port = p
	}
	return host, port
}

func splitHostPort(addr string) (string, string, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", errors.New("no port")
	}
	return addr[:i], addr[i+1:], nil
}

// ---------------------------------------------------------------- list and read

const backupMonitorSelect = `select b.id, b.client_id, c.name as client_name, b.name, b.source, b.job_match, b.notes, b.enabled,
	b.email_enabled, b.email_code, b.email_from, b.webhook_enabled, b.snmp_enabled, b.snmp_source, (b.snmp_community_enc is not null) as has_snmp_community,
	b.snmp_relay_device_id, b.snmp_relay_port, (select coalesce(d.display_name, d.hostname) from devices d where d.id = b.snmp_relay_device_id) as snmp_relay_device_name,
	b.agent_enabled, b.agent_device_id, (select coalesce(d.display_name, d.hostname) from devices d where d.id = b.agent_device_id) as agent_device_name,
	b.agent_every_minutes, b.agent_last_run_at, b.agent_problem, b.rules, b.schedule, b.timezone, b.alert_failure, b.alert_warning, b.alert_missed,
	b.failures_to_alert, b.severity, b.notify, b.create_ticket, b.health, b.health_reason, b.last_status, b.last_result_at,
	b.last_success_at, b.last_message, b.last_job, b.last_size_bytes, b.consecutive_failures, b.created_at, b.updated_at,
	coalesce((select json_agg(json_build_object('id', d.id, 'name', coalesce(d.display_name, d.hostname), 'online', d.online)
		order by coalesce(d.display_name, d.hostname)) from backup_monitor_devices x join devices d on d.id = x.device_id where x.monitor_id = b.id), '[]') as devices,
	(select a.id from alerts a where a.client_id = b.client_id and a.device_id is null and a.condition_key = 'backup:' || b.id
		and a.status <> 'resolved' limit 1) as open_alert_id
	from backup_monitors b join clients c on c.id = b.client_id`

const backupHealthOrder = `case b.health when 'failed' then 0 when 'blocked' then 1 when 'missed' then 1 when 'warning' then 2 when 'pending' then 3 when 'running' then 4
	when 'ok' then 5 else 6 end`

// GET /rmm/backups: filters client_id, device_id (linked or collecting), q, state (problem | ok | paused | pending |
// failed | missed | warning). Each monitor has its last 14 days.
func (m *module) listBackupMonitors(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("b.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("(b.agent_device_id = ? or b.snmp_relay_device_id = ? or exists (select 1 from backup_monitor_devices x where x.monitor_id = b.id and x.device_id = ?))", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(b.name ilike '%' || ? || '%' or b.job_match ilike '%' || ? || '%' or c.name ilike '%' || ? || '%' or b.source ilike '%' || ? || '%')", v)
	}
	switch s := q.Get("state"); s {
	case "problem":
		where = append(where, "b.health in ('failed', 'blocked', 'missed', 'warning')")
	case "ok", "paused", "pending", "failed", "blocked", "missed", "warning", "running":
		add("b.health = ?", s)
	}
	where = append(where, access.FilterArgs(r, "b.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from backup_monitors b join clients c on c.id = b.client_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), backupMonitorSelect+` where `+cond+` order by `+backupHealthOrder+`, c.name, b.name
		limit `+strconv.Itoa(httpx.QInt(r, "limit", 200, 1, 1000))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	if err := m.decorateBackupMonitors(r.Context(), items); err != nil {
		return err
	}
	var unmatched int64
	uArgs := []any{}
	uCond := "true"
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		uArgs = append(uArgs, v)
		uCond = "client_id = $1"
	}
	uCond += " and " + access.FilterArgs(r, "client_id", &uArgs, false)
	_ = m.a.DB.QueryRow(r.Context(), "select count(*) from backup_unmatched where "+uCond, uArgs...).Scan(&unmatched)
	httpx.OK(w, map[string]any{"items": items, "total": total, "unmatched": unmatched})
	return nil
}

// decorateBackupMonitors adds each monitor's address, source name, and last 14 days.
func (m *module) decorateBackupMonitors(ctx context.Context, items []map[string]any) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(items))
	for _, it := range items {
		ids = append(ids, it["id"].(int64))
	}
	mons, err := m.backupMonitors(ctx, `id = any($1)`, ids)
	if err != nil {
		return err
	}
	byID := map[int64]*backupMonitor{}
	for _, mon := range mons {
		byID[mon.ID] = mon
	}
	rows, err := m.a.DB.Query(ctx, `select monitor_id, job, coalesce(part, ''), status, coalesce(finished_at, received_at) from backup_runs
		where monitor_id = any($1) and status <> 'running' and coalesce(finished_at, received_at) > now() - interval '24 days'
		order by 5, id`, ids)
	if err != nil {
		return err
	}
	runs := map[int64][]backupRunAt{}
	for rows.Next() {
		var id int64
		var ra backupRunAt
		if rows.Scan(&id, &ra.Job, &ra.Part, &ra.Status, &ra.At) == nil {
			runs[id] = append(runs[id], ra)
		}
	}
	rows.Close()
	_, base := m.backupAddresses(ctx)
	now := time.Now()
	for _, it := range items {
		id := it["id"].(int64)
		mon := byID[id]
		if mon == nil {
			continue
		}
		it["days"] = backupDays(mon, runs[id], now, 14)
		it["email_address"] = ""
		if base != "" {
			it["email_address"] = monitorAddress(base, mon.EmailCode)
		}
		it["source_name"] = mon.source().Name
		if len(mon.Rules) > 0 {
			it["rules"] = mon.Rules // with what the preset adds to them
		}
		delete(it, "email_code")
	}
	return nil
}

type backupRunAt struct {
	Job    string
	Part   string
	Status string
	At     time.Time
}

type backupDay struct {
	Date   string `json:"date"`
	Status string `json:"status"` // success | warning | failed | missed | none
	Count  int    `json:"count"`
}

// backupDays summarizes the last n days in the monitor's time zone: the worst of each job's latest result that day, or
// missed when a result was due (days schedules) and none came. runs are in the order they happened.
func backupDays(mon *backupMonitor, runs []backupRunAt, now time.Time, n int) []backupDay {
	loc := mon.location()
	today := now.In(loc)
	key := func(t time.Time) string { return t.In(loc).Format("2006-01-02") }
	out := make([]backupDay, n)
	index := map[string]int{}
	for i := 0; i < n; i++ {
		d := today.AddDate(0, 0, i-n+1)
		out[i] = backupDay{Date: d.Format("2006-01-02"), Status: "none"}
		index[out[i].Date] = i
	}
	latest := make([]map[string]string, n) // each day's latest result by job
	jobKey := func(job, part string) string { return strings.ToLower(job + "\x00" + part) }
	waiting := map[string]bool{} // system databases without a backup, which are no failure
	for i := range mon.Jobs {
		if j := &mon.Jobs[i]; mon.neverBackedUp(j) {
			waiting[jobKey(j.Job, j.Part)] = true
		}
	}
	for _, ra := range runs {
		job := jobKey(stateJob(mon.JobMatch, ra.Job), ra.Part)
		if i, ok := index[key(ra.At)]; ok && !waiting[job] {
			if latest[i] == nil {
				latest[i] = map[string]string{}
			}
			latest[i][job] = ra.Status
			out[i].Count++
		}
	}
	for i, jobs := range latest {
		for _, status := range jobs {
			if out[i].Status != "failed" && (status == "failed" || out[i].Status != "warning") {
				out[i].Status = status
			}
		}
	}
	if mon.Schedule.Type == "days" {
		// Every due time in range: missed when no result came in its window.
		s := mon.Schedule
		var deadlines []time.Time
		for i := n + 8; i >= 0; i-- {
			d := today.AddDate(0, 0, -i)
			probe := time.Date(d.Year(), d.Month(), d.Day(), 23, 59, 59, 0, loc)
			if probe.After(now) {
				probe = now
			}
			if cur, _, ok := s.deadlines(probe, loc); ok && (len(deadlines) == 0 || cur.After(deadlines[len(deadlines)-1])) {
				deadlines = append(deadlines, cur)
			}
		}
		for j := 1; j < len(deadlines); j++ {
			prev, cur := deadlines[j-1], deadlines[j]
			if cur.Before(mon.CreatedAt.Add(time.Hour)) {
				continue
			}
			got := false
			for _, ra := range runs {
				if ra.At.After(prev) && !ra.At.After(cur) {
					got = true
					break
				}
			}
			if i, ok := index[key(cur)]; ok && !got && out[i].Status == "none" {
				out[i].Status = "missed"
			}
		}
	}
	return out
}

func (m *module) backupMonitorMap(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, backupMonitorSelect+` where b.id = $1`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("backup monitor")
	}
	if err != nil {
		return nil, err
	}
	if err := m.decorateBackupMonitors(ctx, []map[string]any{row}); err != nil {
		return nil, err
	}
	mon, err := m.backupMonitor(ctx, id)
	if err != nil {
		return nil, err
	}
	row["jobs"], row["jobs_limit"] = mon.jobRows(time.Now()), maxMonitorJobs
	return row, nil
}

// GET /rmm/backups/{id}: the monitor with its jobs' own states.
func (m *module) getBackupMonitor(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.backupMonitorMap(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// GET /rmm/backups/{id}/runs?status=&limit=&offset=: newest first.
func (m *module) backupMonitorRuns(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	args := []any{id}
	cond := "monitor_id = $1"
	if s := r.URL.Query().Get("status"); s != "" {
		args = append(args, s)
		cond += " and status = $2"
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from backup_runs where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select id, status, channel, job, coalesce(part, '') as part, started_at, finished_at, received_at, size_bytes, duration_seconds,
			message, raw <> '' as has_raw from backup_runs where `+cond+` order by coalesce(finished_at, received_at) desc, id desc
		limit `+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	// kept_days: how long results are kept (Settings > Data retention); 0 is forever.
	httpx.OK(w, map[string]any{"items": items, "total": total, "kept_days": m.retentionDays(r.Context(), retention.BackupRuns)})
	return nil
}

// GET /rmm/backups/{id}/runs/{run}: one result with what arrived.
func (m *module) backupMonitorRun(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	run, err := httpx.ID(r, "run")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), `select id, status, channel, job, coalesce(part, '') as part, started_at, finished_at, received_at, size_bytes, duration_seconds,
		message, raw from backup_runs where id = $1 and monitor_id = $2`, run, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup result")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- create, update, delete

type backupMonitorInput struct {
	ClientID          int64                     `json:"client_id"`
	Name              string                    `json:"name"`
	Source            string                    `json:"source"`
	JobMatch          string                    `json:"job_match"`
	Notes             string                    `json:"notes"`
	Enabled           *bool                     `json:"enabled"`
	EmailEnabled      bool                      `json:"email_enabled"`
	EmailFrom         string                    `json:"email_from"`
	WebhookEnabled    bool                      `json:"webhook_enabled"`
	SNMPEnabled       bool                      `json:"snmp_enabled"`
	SNMPSource        string                    `json:"snmp_source"`
	SNMPCommunity     *string                   `json:"snmp_community"`       // absent keeps it; "" clears it
	SNMPRelayDeviceID *int64                    `json:"snmp_relay_device_id"` // null: traps go to the server's receiver
	SNMPRelayPort     int                       `json:"snmp_relay_port"`
	AgentEnabled      bool                      `json:"agent_enabled"`
	AgentDeviceID     *int64                    `json:"agent_device_id"`
	AgentEveryMinutes int                       `json:"agent_every_minutes"`
	Rules             map[string]*backupRuleSet `json:"rules"`
	Schedule          *backupSchedule           `json:"schedule"`
	Timezone          string                    `json:"timezone"`
	AlertFailure      *bool                     `json:"alert_failure"`
	AlertWarning      bool                      `json:"alert_warning"`
	AlertMissed       *bool                     `json:"alert_missed"`
	FailuresToAlert   int                       `json:"failures_to_alert"`
	Severity          string                    `json:"severity"`
	Notify            *bool                     `json:"notify"`
	CreateTicket      bool                      `json:"create_ticket"`
	DeviceIDs         []int64                   `json:"device_ids"`
	id                int64                     // the monitor being changed; 0 for a new one
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// clean checks a monitor's settings for a client and fills in the defaults.
func (m *module) cleanBackupInput(ctx context.Context, in *backupMonitorInput, clientID int64) error {
	in.Name, in.JobMatch, in.Notes = strings.TrimSpace(in.Name), strings.TrimSpace(in.JobMatch), strings.TrimSpace(in.Notes)
	in.EmailFrom, in.SNMPSource = strings.TrimSpace(in.EmailFrom), strings.TrimSpace(in.SNMPSource)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 200 {
		return httpx.BadRequest("a name is required (at most 200 characters)")
	}
	src := backupSourceByKey[in.Source]
	if src == nil {
		return httpx.BadRequest("choose what makes the backup")
	}
	if utf8.RuneCountInString(in.JobMatch) > 200 || utf8.RuneCountInString(in.Notes) > 5000 || len(in.EmailFrom) > 300 {
		return httpx.BadRequest("the job match is at most 200 characters, the sender 300, and notes 5000")
	}
	for _, ch := range []struct {
		on   bool
		name string
	}{{in.EmailEnabled, "email"}, {in.WebhookEnabled, "webhook"}, {in.SNMPEnabled, "snmp"}, {in.AgentEnabled, "agent"}} {
		if ch.on && !src.supports(ch.name) {
			return httpx.BadRequest(src.Name + " does not report by " + map[string]string{"email": "email", "webhook": "webhook", "snmp": "SNMP trap", "agent": "the agent"}[ch.name])
		}
	}
	if !validAddressList(in.SNMPSource) {
		return httpx.BadRequest("the trap source is IP addresses or ranges (10.0.0.5, 10.0.0.0/24), separated by commas")
	}
	if in.SNMPCommunity != nil && len(*in.SNMPCommunity) > 100 {
		return httpx.BadRequest("the community string is at most 100 characters")
	}
	if in.SNMPRelayPort == 0 {
		in.SNMPRelayPort = 162
	}
	if in.SNMPRelayPort < 1 || in.SNMPRelayPort > 65535 {
		return httpx.BadRequest("the relay's UDP port is 1 to 65535 (usually 162)")
	}
	if in.SNMPRelayDeviceID != nil && *in.SNMPRelayDeviceID == 0 {
		in.SNMPRelayDeviceID = nil
	}
	if in.SNMPEnabled && in.SNMPRelayDeviceID == nil {
		// The server's receiver is reachable from the internet, where UDP source addresses can be forged: a monitor
		// there names its sources and a community string (a shared secret the backup server puts in each trap).
		if in.SNMPSource == "" {
			return httpx.BadRequest("name the trap source: the server's receiver is reachable from the internet, so a monitor there takes traps only from the addresses it names")
		}
		has := in.SNMPCommunity != nil && strings.TrimSpace(*in.SNMPCommunity) != ""
		if in.SNMPCommunity == nil && in.id != 0 {
			if err := m.a.DB.QueryRow(ctx, `select snmp_community_enc is not null from backup_monitors where id = $1`, in.id).Scan(&has); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if !has {
			return httpx.BadRequest("set a community string: traps that reach the server directly are accepted only with the monitor's community")
		}
		// The community is the only secret in a direct trap: a well-known default is no secret, and two clients using it
		// from the same private range could not be told apart (review B-27). Monitors saved earlier keep theirs until
		// it is changed.
		if in.SNMPCommunity != nil && weakCommunity(*in.SNMPCommunity) {
			return httpx.BadRequest("choose a community string of at least 8 characters that is not a well-known default such as public or private: traps that reach the server directly are accepted on the community alone, or use a relay device")
		}
	}
	if in.SNMPRelayDeviceID != nil {
		var ok bool
		if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from devices where id = $1 and client_id = $2)`, *in.SNMPRelayDeviceID, clientID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.BadRequest("the relay device must belong to the client")
		}
		if in.SNMPEnabled {
			if err := m.relaySenderProblem(ctx, in); err != nil {
				return err
			}
		}
	}
	if in.AgentEnabled {
		if in.AgentDeviceID == nil || *in.AgentDeviceID == 0 {
			return httpx.BadRequest("choose the device that collects the backup results")
		}
		var ok bool
		if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from devices where id = $1 and client_id = $2)`, *in.AgentDeviceID, clientID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.BadRequest("the collecting device must belong to the client")
		}
	} else if in.AgentDeviceID != nil && *in.AgentDeviceID == 0 {
		in.AgentDeviceID = nil
	}
	if in.AgentDeviceID != nil {
		var ok bool
		_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from devices where id = $1 and client_id = $2)`, *in.AgentDeviceID, clientID).Scan(&ok)
		if !ok {
			in.AgentDeviceID = nil
		}
	}
	if in.AgentEveryMinutes == 0 {
		in.AgentEveryMinutes = 240
	}
	if in.AgentEveryMinutes < 5 || in.AgentEveryMinutes > 1440 {
		return httpx.BadRequest("collect every 5 to 1440 minutes")
	}
	for ch, rs := range in.Rules {
		if ch != "email" && ch != "webhook" && ch != "snmp" {
			return httpx.BadRequest("rules are for email, webhook, or snmp")
		}
		if rs == nil {
			delete(in.Rules, ch)
			continue
		}
		if err := rs.validate(); err != nil {
			return httpx.BadRequest(ch + " rules: " + err.Error())
		}
		in.Rules[ch] = rs.withPreset(src.rules(ch))
	}
	if in.Schedule == nil {
		s := src.Schedule
		in.Schedule = &s
	}
	if err := in.Schedule.validate(); err != nil {
		return httpx.BadRequest(err.Error())
	}
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		return httpx.BadRequest("unknown time zone " + in.Timezone)
	}
	if in.FailuresToAlert == 0 {
		in.FailuresToAlert = 1
	}
	if in.FailuresToAlert < 1 || in.FailuresToAlert > 20 {
		return httpx.BadRequest("alert after 1 to 20 failures in a row")
	}
	if in.Severity == "" {
		in.Severity = "major"
	}
	if _, ok := severityRank[in.Severity]; !ok || in.Severity == "none" {
		return httpx.BadRequest("severity is minor, moderate, major, or critical")
	}
	if len(in.DeviceIDs) > 200 {
		return httpx.BadRequest("at most 200 devices")
	}
	if len(in.DeviceIDs) > 0 {
		var n int
		if err := m.a.DB.QueryRow(ctx, `select count(distinct id) from devices where id = any($1) and client_id = $2`, in.DeviceIDs, clientID).Scan(&n); err != nil {
			return err
		}
		if n != len(uniqueIDs(in.DeviceIDs)) {
			return httpx.BadRequest("every linked device must belong to the client")
		}
	}
	return nil
}

func uniqueIDs(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func rulesJSON(rules map[string]*backupRuleSet) any {
	if len(rules) == 0 {
		return nil
	}
	return rules
}

// insertBackupMonitor creates a monitor from checked settings.
func (m *module) insertBackupMonitor(ctx context.Context, r *http.Request, in *backupMonitorInput) (int64, error) {
	_, hash, enc, err := m.newWebhookToken()
	if err != nil {
		return 0, err
	}
	var community []byte
	if in.SNMPCommunity != nil && *in.SNMPCommunity != "" {
		if community, err = m.a.Vault.Seal(*in.SNMPCommunity); err != nil {
			return 0, err
		}
	}
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	err = tx.QueryRow(ctx, `insert into backup_monitors(client_id, name, source, job_match, notes, enabled, email_enabled, email_code, email_from,
			webhook_enabled, webhook_token_hash, webhook_token_enc, snmp_enabled, snmp_source, snmp_community_enc, agent_enabled, agent_device_id,
			agent_every_minutes, rules, schedule, timezone, alert_failure, alert_warning, alert_missed, failures_to_alert, severity, notify, create_ticket,
			snmp_relay_device_id, snmp_relay_port)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30) returning id`,
		in.ClientID, in.Name, in.Source, in.JobMatch, in.Notes, boolOr(in.Enabled, true), in.EmailEnabled, randomCode(8), in.EmailFrom,
		in.WebhookEnabled, hash, enc, in.SNMPEnabled, in.SNMPSource, community, in.AgentEnabled, in.AgentDeviceID, in.AgentEveryMinutes,
		rulesJSON(in.Rules), in.Schedule, in.Timezone, boolOr(in.AlertFailure, true), in.AlertWarning, boolOr(in.AlertMissed, true),
		in.FailuresToAlert, in.Severity, boolOr(in.Notify, true), in.CreateTicket, in.SNMPRelayDeviceID, in.SNMPRelayPort).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `insert into backup_monitor_devices(monitor_id, device_id) select $1, unnest($2::bigint[]) on conflict do nothing`,
		id, uniqueIDs(in.DeviceIDs)); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	m.a.Audit(r, "create", "backup_monitor", id, in.ClientID, "Created backup monitor "+in.Name)
	m.refreshBackupMonitor(ctx, id, true)
	m.refreshSNMPRelays(ctx, in.SNMPRelayDeviceID)
	return id, nil
}

// POST /rmm/backups
func (m *module) createBackupMonitor(w http.ResponseWriter, r *http.Request) error {
	var in backupMonitorInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ClientID == 0 {
		return httpx.BadRequest("choose the client")
	}
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	if err := m.cleanBackupInput(r.Context(), &in, in.ClientID); err != nil {
		return err
	}
	id, err := m.insertBackupMonitor(r.Context(), r, &in)
	if err != nil {
		return err
	}
	row, err := m.backupMonitorMap(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// PUT /rmm/backups/{id}: every setting (the client stays).
func (m *module) updateBackupMonitor(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	cur, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	var in backupMonitorInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ClientID != 0 && in.ClientID != cur.ClientID {
		return httpx.BadRequest("a monitor stays with its client; create a new one for another client")
	}
	in.ClientID, in.id = cur.ClientID, id
	if err := m.cleanBackupInput(r.Context(), &in, cur.ClientID); err != nil {
		return err
	}
	community := cur.SNMPCommunityEnc
	if in.SNMPCommunity != nil {
		community = nil
		if *in.SNMPCommunity != "" {
			if community, err = m.a.Vault.Seal(*in.SNMPCommunity); err != nil {
				return err
			}
		}
	}
	ctx := r.Context()
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rematched, err := rematchBackupJobs(ctx, tx, id, in.Source, in.JobMatch)
	if err != nil {
		return err
	}
	// Other rules, or other senders of traps, can tell the jobs apart in another way.
	changed := []string{}
	before, after := &backupMonitor{Source: cur.Source, Rules: cur.Rules}, &backupMonitor{Source: in.Source, Rules: in.Rules}
	for _, ch := range []string{"email", "webhook", "snmp"} {
		if !reflect.DeepEqual(before.ruleSet(ch), after.ruleSet(ch)) || ch == "snmp" && in.SNMPSource != cur.SNMPSource {
			changed = append(changed, ch)
		}
	}
	if err := forgetBackupParts(ctx, tx, id, changed); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `update backup_monitors set name = $2, source = $3, job_match = $4, notes = $5, enabled = $6, email_enabled = $7,
			email_from = $8, webhook_enabled = $9, snmp_enabled = $10, snmp_source = $11, snmp_community_enc = $12, agent_enabled = $13,
			agent_device_id = $14, agent_every_minutes = $15, rules = $16, schedule = $17, timezone = $18, alert_failure = $19, alert_warning = $20,
			alert_missed = $21, failures_to_alert = $22, severity = $23, notify = $24, create_ticket = $25, snmp_relay_device_id = $26,
			snmp_relay_port = $27, updated_at = now(),
			agent_last_run_at = case when agent_device_id is distinct from $14 or source <> $3 then null else agent_last_run_at end,
			agent_problem = case when agent_device_id is distinct from $14 or source <> $3 then '' else agent_problem end
		where id = $1`,
		id, in.Name, in.Source, in.JobMatch, in.Notes, boolOr(in.Enabled, cur.Enabled), in.EmailEnabled, in.EmailFrom, in.WebhookEnabled,
		in.SNMPEnabled, in.SNMPSource, community, in.AgentEnabled, in.AgentDeviceID, in.AgentEveryMinutes, rulesJSON(in.Rules), in.Schedule,
		in.Timezone, boolOr(in.AlertFailure, true), in.AlertWarning, boolOr(in.AlertMissed, true), in.FailuresToAlert, in.Severity,
		boolOr(in.Notify, true), in.CreateTicket, in.SNMPRelayDeviceID, in.SNMPRelayPort); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from backup_monitor_devices where monitor_id = $1 and device_id <> all($2::bigint[])`, id, uniqueIDs(in.DeviceIDs)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `insert into backup_monitor_devices(monitor_id, device_id) select $1, unnest($2::bigint[]) on conflict do nothing`,
		id, uniqueIDs(in.DeviceIDs)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	m.a.Audit(r, "update", "backup_monitor", id, cur.ClientID, "Changed backup monitor "+in.Name)
	change := ""
	if rematched {
		change = "The jobs that backup monitor " + in.Name + " watches were changed"
	}
	m.refreshChangedBackupMonitor(ctx, id, change)
	m.refreshSNMPRelays(ctx, cur.SNMPRelayDeviceID, in.SNMPRelayDeviceID)
	row, err := m.backupMonitorMap(ctx, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// DELETE /rmm/backups/{id}: the monitor and its history; its open alert is resolved.
func (m *module) deleteBackupMonitor(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mon, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	ctx := r.Context()
	// Delete first: a result arriving in between could otherwise raise an alert after the resolve below.
	if _, err := m.a.DB.Exec(ctx, `delete from backup_monitors where id = $1`, id); err != nil {
		return err
	}
	rows, err := m.a.DB.Query(ctx, `update alerts set status = 'resolved', resolved_at = now()
		where client_id = $1 and condition_key = $2 and device_id is null and status <> 'resolved' returning ticket_id`,
		mon.ClientID, "backup:"+strconv.FormatInt(id, 10))
	if err == nil {
		tickets, _ := pgx.CollectRows(rows, pgx.RowTo[*int64])
		for _, t := range tickets {
			if t != nil {
				_ = psa.AddSystemReply(ctx, m.a, *t, "Backup monitor deleted: "+mon.Name)
			}
		}
	}
	m.a.Audit(r, "delete", "backup_monitor", id, mon.ClientID, "Deleted backup monitor "+mon.Name)
	m.refreshSNMPRelays(ctx, mon.SNMPRelayDeviceID)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// changeBackupJob changes one job of a monitor that takes several, in a transaction that holds the monitor's row.
// change gets the monitor and the row id of the job, and gives the job's name (pgx.ErrNoRows: no such job).
func (m *module) changeBackupJob(r *http.Request, change func(ctx context.Context, tx pgx.Tx, mon *backupMonitor, job int64) (string, error)) (*backupMonitor, string, error) {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return nil, "", err
	}
	jobID, err := httpx.ID(r, "job")
	if err != nil {
		return nil, "", err
	}
	ctx := r.Context()
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	mon, err := scanBackupMonitor(tx.QueryRow(ctx, "select "+backupMonitorCols+" from backup_monitors where id = $1 for update", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", httpx.NotFound("backup monitor")
	}
	if err != nil {
		return nil, "", err
	}
	if !mon.several() {
		return nil, "", httpx.BadRequest("this monitor watches one job: change the monitor's own job and schedule")
	}
	name, err := change(ctx, tx, mon, jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", httpx.NotFound("backup job")
	}
	if err != nil {
		return nil, "", err
	}
	if err := backupJobChanged(ctx, tx, id); err != nil {
		return nil, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, "", err
	}
	if name == "" {
		return mon, "The results without a job name", nil
	}
	return mon, `Job "` + name + `"`, nil
}

// PUT /rmm/backups/{id}/jobs/{job} {schedule}: when this job's own result is due (interval or days), or null to leave
// it to the monitor's schedule.
func (m *module) updateBackupJob(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Schedule *backupSchedule `json:"schedule"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if s := in.Schedule; s != nil {
		if s.Type != "interval" && s.Type != "days" {
			return httpx.BadRequest("a job's schedule type is interval or days")
		}
		if err := s.validate(); err != nil {
			return httpx.BadRequest(err.Error())
		}
	}
	mon, job, err := m.changeBackupJob(r, func(ctx context.Context, tx pgx.Tx, mon *backupMonitor, job int64) (name string, err error) {
		if in.Schedule != nil && mon.Schedule.Type == "failures" {
			return "", httpx.BadRequest("this monitor expects only problems to be reported, so no result of a job is ever due")
		}
		var part string
		err = tx.QueryRow(ctx, `update backup_monitor_jobs set schedule = $3 where id = $1 and monitor_id = $2 and removed_at is null
			returning job, coalesce(part, '')`, job, mon.ID, in.Schedule).Scan(&name, &part)
		return backupJobName(name, part), err
	})
	if err != nil {
		return err
	}
	what := job + ": when a result is due was changed in backup monitor " + mon.Name
	m.a.Audit(r, "update", "backup_monitor", mon.ID, mon.ClientID, what)
	m.refreshChangedBackupMonitor(r.Context(), mon.ID, what)
	row, err := m.backupMonitorMap(r.Context(), mon.ID)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// DELETE /rmm/backups/{id}/jobs/{job}: a job that was renamed or retired no longer counts. Its results stay in the
// history, and its next new result brings it back.
func (m *module) removeBackupJob(w http.ResponseWriter, r *http.Request) error {
	mon, job, err := m.changeBackupJob(r, func(ctx context.Context, tx pgx.Tx, mon *backupMonitor, job int64) (name string, err error) {
		var part string
		if err = tx.QueryRow(ctx, `update backup_monitor_jobs set removed_at = $3, schedule = null, consecutive_failures = 0
			where id = $1 and monitor_id = $2 and removed_at is null returning job, coalesce(part, '')`, job, mon.ID, time.Now()).Scan(&name, &part); err != nil {
			return "", err
		}
		// Removed jobs are remembered so that their old results do not bring them back, the latest ones of them.
		_, err = tx.Exec(ctx, `delete from backup_monitor_jobs where id in (select id from backup_monitor_jobs
			where monitor_id = $1 and removed_at is not null order by removed_at desc offset $2)`, mon.ID, maxMonitorJobs)
		return backupJobName(name, part), err
	})
	if err != nil {
		return err
	}
	verb := " was removed from backup monitor "
	if !strings.HasPrefix(job, "Job") {
		verb = " were removed from backup monitor "
	}
	m.a.Audit(r, "update", "backup_monitor", mon.ID, mon.ClientID, job+verb+mon.Name)
	m.refreshChangedBackupMonitor(r.Context(), mon.ID, job+verb+mon.Name)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /rmm/backups/{id}/webhook/rotate: a new webhook URL; the old one stops working.
func (m *module) rotateBackupWebhook(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mon, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	_, hash, enc, err := m.newWebhookToken()
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `update backup_monitors set webhook_token_hash = $2, webhook_token_enc = $3, updated_at = now() where id = $1`,
		id, hash, enc); err != nil {
		return err
	}
	m.a.Audit(r, "update", "backup_monitor", id, mon.ClientID, "Replaced the webhook URL of backup monitor "+mon.Name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /rmm/backups/{id}/email/rotate: a new monitor address; mail to the old one goes to Unmatched.
func (m *module) rotateBackupEmail(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mon, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `update backup_monitors set email_code = $2, updated_at = now() where id = $1`, id, randomCode(8)); err != nil {
		return err
	}
	m.a.Audit(r, "update", "backup_monitor", id, mon.ClientID, "Replaced the email address of backup monitor "+mon.Name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /rmm/backups/{id}/collect: run the agent's collection now.
func (m *module) collectBackupNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mon, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	src := mon.source()
	if !mon.AgentEnabled || mon.AgentDeviceID == nil || src.AgentScript == "" {
		return httpx.BadRequest("this monitor does not collect with the agent")
	}
	if err := m.collectBackups(r.Context(), *mon.AgentDeviceID, src); err != nil {
		return err
	}
	m.a.Audit(r, "run", "backup_monitor", id, mon.ClientID, "Collected backup results now for "+mon.Name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- setup

var placeholder = regexp.MustCompile(`\{\{([A-Z_]+)(?::([a-z]+))?\}\}`)

func escapeFor(lang, v string) string {
	switch lang {
	case "powershell", "sql":
		return strings.ReplaceAll(v, "'", "''")
	case "sqlps": // PowerShell in single quotes, inside a T-SQL N'' string, inside a cmd.exe "" argument
		return strings.ReplaceAll(strings.ReplaceAll(v, `"`, ""), "'", "''''")
	case "bash":
		return strings.ReplaceAll(v, "'", `'\''`)
	}
	return v
}

func renderStep(st backupStep, vals map[string]string) backupStep {
	fill := func(s, lang string) string {
		return placeholder.ReplaceAllStringFunc(s, func(t string) string {
			mm := placeholder.FindStringSubmatch(t)
			v, ok := vals[mm[1]]
			if !ok {
				return t
			}
			l := mm[2]
			if l == "" {
				l = lang
			}
			return escapeFor(l, v)
		})
	}
	st.Title, st.Text, st.File = fill(st.Title, "text"), fill(st.Text, "text"), fill(st.File, "text")
	st.Code = fill(st.Code, st.Lang)
	return st
}

// GET /rmm/backups/{id}/setup and POST /rmm/backups/{id}/setup/reveal: how to send results to the monitor, with
// sample scripts. The webhook URL and the community string appear only when revealed (which is audited).
func (m *module) backupSetup(reveal bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		mon, err := m.backupMonitor(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("backup monitor")
		}
		if err != nil {
			return err
		}
		src := mon.source()
		shared, base := m.backupAddresses(ctx)
		host, port := m.trapTarget()
		email := ""
		if base != "" {
			email = monitorAddress(base, mon.EmailCode)
		}
		hookURL := m.a.PublicURL() + "/api/v1/public/backup-hooks/••••••••"
		community := "(none)"
		if len(mon.SNMPCommunityEnc) > 0 {
			community = "(hidden)"
		}
		if reveal {
			var enc []byte
			if err := m.a.DB.QueryRow(ctx, `select webhook_token_enc from backup_monitors where id = $1`, id).Scan(&enc); err != nil {
				return err
			}
			token, err := m.a.Vault.Open(enc)
			if err != nil {
				return err
			}
			hookURL = m.a.PublicURL() + "/api/v1/public/backup-hooks/" + token
			if len(mon.SNMPCommunityEnc) > 0 {
				if community, err = m.a.Vault.Open(mon.SNMPCommunityEnc); err != nil {
					return err
				}
			}
			m.a.Audit(r, "reveal", "backup_monitor", id, mon.ClientID, "Viewed the webhook URL and SNMP community of backup monitor "+mon.Name)
		}
		job := mon.JobMatch
		if job == "" {
			job = "YOUR JOB NAME"
		}
		jobClause := ""
		if mon.JobMatch != "" {
			jobClause = fmt.Sprintf(` and the field "job-id" is %s`, mon.JobMatch)
		}
		// With a relay, traps go to the relay device on the client's network instead of this server.
		var relay map[string]any
		if mon.SNMPRelayDeviceID != nil {
			relay = m.relayStatus(ctx, *mon.SNMPRelayDeviceID)
			port = strconv.Itoa(mon.SNMPRelayPort)
			name, _ := relay["device_name"].(string)
			host = "the IP address of " + nonEmpty(name, "the relay device")
			if addrs, _ := relay["addresses"].([]string); len(addrs) > 0 {
				host = addrs[0]
			}
		}
		vals := map[string]string{"MONITOR": mon.Name, "JOB": job, "EMAIL": nonEmpty(email, "this monitor's address"), "SHARED": nonEmpty(shared, "the shared backup address"),
			"CODE": mon.EmailCode, "FILE": "kj-backup-" + mon.EmailCode, "URL": hookURL, "HOST": host, "PORT": port, "COMMUNITY": community,
			"JOB_CLAUSE": jobClause}
		out := map[string]any{"source": src.Key, "source_name": src.Name, "channels": src.Channels, "revealed": reveal, "job_missing": mon.JobMatch == ""}
		for _, ch := range src.Channels {
			steps := []backupStep{}
			for _, st := range src.Setup[ch] {
				steps = append(steps, renderStep(st, vals))
			}
			sec := map[string]any{"enabled": map[string]bool{"email": mon.EmailEnabled, "webhook": mon.WebhookEnabled, "snmp": mon.SNMPEnabled, "agent": mon.AgentEnabled}[ch],
				"steps": steps, "one_per": ""}
			// The preset's rules cannot tell everything apart; a monitor's own rules may.
			if mon.Rules[ch] == nil {
				sec["one_per"] = src.OnePer[ch]
			}
			switch ch {
			case "email":
				sec["address"], sec["shared"], sec["sender"] = email, shared, mon.EmailFrom
			case "webhook":
				sec["url"] = hookURL
			case "snmp":
				sec["listening"], sec["host"], sec["port"], sec["community"], sec["source"] = snmpListening() != "", host, port, community, mon.SNMPSource
				if relay != nil {
					sec["relay"] = relay
				}
			case "agent":
				sec["script"], sec["device_id"], sec["every_minutes"] = src.AgentScript, mon.AgentDeviceID, mon.AgentEvery
			}
			out[ch] = sec
		}
		httpx.OK(w, out)
		return nil
	}
}

// ---------------------------------------------------------------- rule tester

type backupTestInput struct {
	Source      string         `json:"source"`
	Channel     string         `json:"channel"`
	Rules       *backupRuleSet `json:"rules"`     // absent: the monitor's (or the source's) rules
	JobMatch    *string        `json:"job_match"` // absent: the monitor's
	Subject     string         `json:"subject"`
	From        string         `json:"from"`
	Body        string         `json:"body"`
	Text        string         `json:"text"` // an email with headers, a webhook body, or trap variables ("oid = value" lines)
	ContentType string         `json:"content_type"`
	Address     string         `json:"address"` // the trap's source address
	RunID       int64          `json:"run_id"`  // test against a stored result instead
}

// parseEmailText reads "Header: value" lines up to a blank line, then the body.
func parseEmailText(text string) *mail.Inbound {
	in := &mail.Inbound{}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	i := 0
	headers := false
	for ; i < len(lines); i++ {
		l := lines[i]
		if strings.TrimSpace(l) == "" {
			if headers {
				i++
			}
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.ContainsAny(k, " \t") {
			break
		}
		headers = true
		switch strings.ToLower(k) {
		case "subject":
			in.Subject = strings.TrimSpace(v)
		case "from":
			if a := addrPattern.FindString(v); a != "" {
				in.From = strings.ToLower(a)
			}
		case "to":
			for _, a := range addrPattern.FindAllString(v, -1) {
				in.To = append(in.To, strings.ToLower(a))
			}
		}
	}
	if !headers {
		i = 0
	}
	in.Text = strings.TrimSpace(strings.Join(lines[i:], "\n"))
	return in
}

var addrPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

func testInput(in backupTestInput) (*backupInput, error) {
	switch in.Channel {
	case "email":
		msg := &mail.Inbound{Subject: in.Subject, From: strings.ToLower(strings.TrimSpace(in.From)), Text: in.Body}
		if strings.TrimSpace(in.Text) != "" {
			msg = parseEmailText(in.Text)
		}
		return emailInput(msg), nil
	case "webhook":
		return webhookInput(in.ContentType, []byte(in.Text), nil), nil
	case "snmp":
		return textTrapInput(in.Text, in.Address), nil
	}
	return nil, httpx.BadRequest("test email, webhook, or snmp rules")
}

func runBackupTest(in backupTestInput, rs *backupRuleSet, jobMatch string) (map[string]any, error) {
	if rs == nil {
		return nil, httpx.BadRequest("this source has no rules for " + in.Channel)
	}
	if err := rs.validate(); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	input, err := testInput(in)
	if err != nil {
		return nil, err
	}
	out := rs.evaluate(input)
	matches := out.Job == "" || jobMatches(jobMatch, out.Job)
	note := ""
	switch {
	case out.Ignored:
		note = "This message would be skipped: " + out.Reason + "."
	case !matches:
		note = fmt.Sprintf("The job %q does not match this monitor's job match %q, so the result would go to Unmatched.", out.Job, jobMatch)
	default:
		note = "This would be recorded as " + map[string]string{"success": "a success", "warning": "a warning", "failed": "a failure", "running": "running"}[out.Status] + "."
	}
	return map[string]any{"outcome": out, "fields": input.list(), "job_matches": matches, "note": note}, nil
}

// POST /rmm/backups/{id}/test: try rules (the monitor's, or ones being edited) on a sample or a stored result.
func (m *module) testBackupMonitor(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in backupTestInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	mon, err := m.backupMonitor(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("backup monitor")
	}
	if err != nil {
		return err
	}
	if in.RunID != 0 {
		var channel, raw string
		if err := m.a.DB.QueryRow(r.Context(), `select channel, raw from backup_runs where id = $1 and monitor_id = $2`, in.RunID, id).Scan(&channel, &raw); err != nil {
			return httpx.NotFound("backup result")
		}
		in.Channel, in.Text = channel, raw
	}
	rs := in.Rules.withPreset(mon.source().rules(in.Channel))
	if rs == nil {
		rs = mon.ruleSet(in.Channel)
	}
	jm := mon.JobMatch
	if in.JobMatch != nil {
		jm = *in.JobMatch
	}
	out, err := runBackupTest(in, rs, jm)
	if err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// POST /rmm/backup-rules/test: try rules before a monitor exists.
func (m *module) testBackupRules(w http.ResponseWriter, r *http.Request) error {
	var in backupTestInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	rs := in.Rules
	if rs == nil {
		src := backupSourceByKey[in.Source]
		if src == nil {
			src = backupSourceByKey["generic"]
		}
		rs = src.rules(in.Channel)
	}
	jm := ""
	if in.JobMatch != nil {
		jm = *in.JobMatch
	}
	out, err := runBackupTest(in, rs, jm)
	if err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// ---------------------------------------------------------------- unmatched

// GET /rmm/backup-unmatched?client_id=: results no monitor claimed, most recent first.
func (m *module) listBackupUnmatched(w http.ResponseWriter, r *http.Request) error {
	args := []any{}
	cond := "true"
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		args = append(args, v)
		cond = "u.client_id = $1"
	}
	cond += " and " + access.FilterArgs(r, "u.client_id", &args, false)
	items, err := m.a.QueryMaps(r.Context(), `select u.id, u.channel, u.client_id, c.name as client_name, u.device_id,
			(select coalesce(d.display_name, d.hostname) from devices d where d.id = u.device_id) as device_name, u.source, u.sender, u.job,
			u.status, u.summary, u.raw, u.count, u.first_seen_at, u.last_seen_at
		from backup_unmatched u left join clients c on c.id = u.client_id where `+cond+` order by u.last_seen_at desc limit 500`, args...)
	if err != nil {
		return err
	}
	for _, it := range items {
		it["source_name"] = ""
		if s := backupSourceByKey[fmt.Sprint(it["source"])]; s != nil {
			it["source_name"] = s.Name
		}
	}
	httpx.OK(w, map[string]any{"items": items, "total": int64(len(items)), "kept_days": m.retentionDays(r.Context(), retention.BackupUnmatched)})
	return nil
}

// DELETE /rmm/backup-unmatched/{id}
func (m *module) dismissBackupUnmatched(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var clientID *int64
	var summary string
	err = m.a.DB.QueryRow(r.Context(), `delete from backup_unmatched where id = $1 returning client_id, summary`, id).Scan(&clientID, &summary)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("unmatched result")
	}
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	m.a.Audit(r, "delete", "backup_unmatched", id, cid, "Dismissed unmatched backup result "+trimRunes(summary, 200))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /rmm/backup-unmatched/{id}/monitor {monitor settings}: create a monitor from an unmatched result; the result
// becomes its first.
func (m *module) monitorFromUnmatched(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in backupMonitorInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	// The row stays locked until the monitor exists and the row is deleted: a second request for the same result
	// waits, then finds it gone. A failure on the way rolls back and leaves the result listed.
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var raw string
	var result backupResult
	var resJSON []byte
	var fromClient *int64
	if err := tx.QueryRow(ctx, `select raw, result::text, client_id from backup_unmatched where id = $1 for update`, id).Scan(&raw, &resJSON, &fromClient); errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("unmatched result")
	} else if err != nil {
		return err
	}
	_ = json.Unmarshal(resJSON, &result)
	if in.ClientID == 0 {
		return httpx.BadRequest("choose the client")
	}
	// A result that arrived for one client (its device, webhook, or monitor address) must not become another's history.
	if fromClient != nil && *fromClient != in.ClientID {
		return httpx.BadRequest("this result came from another client; create the monitor for that client")
	}
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	if err := m.cleanBackupInput(ctx, &in, in.ClientID); err != nil {
		return err
	}
	monID, err := m.insertBackupMonitor(ctx, r, &in)
	if err != nil {
		return err
	}
	if _, ok := backupStatuses[result.Status]; ok {
		result.Status = backupStatuses[result.Status]
		result.Raw = raw
		if mon, err := m.backupMonitor(ctx, monID); err == nil {
			// The monitor's rules read the job and its part from now on; the list may have used others.
			if part, ok := mon.partOfRaw(result.Channel, raw, result.Job); ok && result.Part == "" {
				result.Part = part
			}
			_, _ = m.recordBackupResult(ctx, mon, result)
		}
	}
	if _, err := tx.Exec(ctx, `delete from backup_unmatched where id = $1`, id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	row, err := m.backupMonitorMap(ctx, monID)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// ---------------------------------------------------------------- API reports

// POST /rmm/backup-reports {monitor_id | device_id, product, job, status, started_at, finished_at, last_success_at,
// size_bytes, duration_seconds, message}: for integrations (with an API key). With monitor_id the result goes to
// that monitor; with device_id it is routed like an agent report.
func (m *module) reportBackup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		MonitorID int64 `json:"monitor_id"`
		DeviceID  int64 `json:"device_id"`
		backupReport
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if in.MonitorID != 0 {
		mon, err := m.backupMonitor(ctx, in.MonitorID)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("backup monitor")
		}
		if err != nil {
			return err
		}
		if err := access.Allowed(r, &mon.ClientID, false); err != nil {
			return err
		}
		if in.Product == "" {
			in.Product = "api"
		}
		if err := in.backupReport.clean(time.Now()); err != nil {
			return httpx.BadRequest(err.Error())
		}
		stored, err := m.recordBackupResult(ctx, mon, in.backupReport.result("api", 0))
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusAccepted, map[string]any{"ok": true, "duplicate": !stored})
		return nil
	}
	clientID, err := m.deviceClient(ctx, in.DeviceID)
	if err != nil {
		return err
	}
	if err := access.Allowed(r, &clientID, false); err != nil {
		return err
	}
	if err := in.backupReport.clean(time.Now()); err != nil {
		return httpx.BadRequest(err.Error())
	}
	if err := m.backupFromDevice(ctx, in.DeviceID, in.backupReport, "api"); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"ok": true})
	return nil
}
