package rmm

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/retention"
)

// runWorkers drives everything time-based: offline detection, schedules, job expiry, and pruning. Offline detection
// and the schedules, whose work grows with the number of devices, run on their own tickers, so a long pass over a
// large fleet does not hold up job expiry, held jobs, and each other (review D1-15).
func (m *module) runWorkers(ctx context.Context) {
	// Nothing is connected right after a restart.
	if _, err := m.a.DB.Exec(ctx, `update devices set online = false where online`); err != nil {
		slog.Warn("reset online flags", "err", err)
	}
	if err := m.seedDefaults(ctx); err != nil {
		slog.Warn("seed RMM defaults", "err", err)
	}
	go m.every(ctx, "offline check", 30*time.Second, func() { m.checkOffline(ctx) })
	go m.every(ctx, "schedules", time.Minute, func() {
		// Before the schedules, so an install window that opens now includes the updates approved now.
		if _, err := m.approveWaitingPatches(ctx); err != nil {
			slog.Warn("approve waiting updates", "err", err)
		}
		m.runSchedules(ctx)
	})
	go m.every(ctx, "update repairs", time.Minute, func() { m.advanceRepairs(ctx, 0) })
	go m.every(ctx, "bitlocker by configuration", time.Minute, func() { m.sweepBitlocker(ctx) })
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if m.a.Maint.Active() { // maintenance mode: no background work
			continue
		}
		n++
		m.safely("housekeeping", func() { m.housekeeping(ctx) })
		m.safely("held jobs", func() { m.dispatchHeld(ctx) })
		m.safely("remote sessions", func() { m.sweepRemoteSessions(ctx) })
		m.safely("ghost shell", func() { m.sweepGhost(ctx) })
		if n%2 == 0 {
			m.safely("agent updates", func() { m.sweepUpdates(ctx) })
			m.safely("waiting enrollments", func() { m.sweepClaims(ctx) })
			m.safely("lost lockdowns", func() { m.sweepLockdownLost(ctx) })
			m.safely("backups", func() { m.backupTick(ctx) })
			m.safely("configuration pilots", func() { m.releaseDuePilots(ctx) })
		}
		if n%4 == 0 {
			// Catches a signing change made through another server that shares this database.
			m.safely("signing", m.refreshSigning)
		}
		if n%120 == 0 {
			m.safely("prune", func() { m.prune(ctx) })
		}
		if n%120 == 2 {
			m.safely("email certificates", func() { m.checkMailCertificates(ctx) })
		}
	}
}

// every runs fn on its own ticker until ctx ends, skipping ticks in maintenance mode. A pass that takes longer than
// the interval delays only its own next pass.
func (m *module) every(ctx context.Context, what string, interval time.Duration, fn func()) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if m.a.Maint.Active() {
			continue
		}
		m.safely(what, fn)
	}
}

func (m *module) safely(what string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("worker panicked", "worker", what, "panic", rec)
		}
	}()
	fn()
}

func (m *module) housekeeping(ctx context.Context) {
	// Devices marked online that no longer have a session (the agent vanished without a clean close).
	ids := []int64{}
	for _, c := range m.hub.all() {
		ids = append(ids, c.deviceID)
	}
	rows, err := m.a.DB.Query(ctx, `update devices set online = false where online and not (id = any($1)) returning id`, ids)
	if err == nil {
		var stale []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				stale = append(stale, id)
			}
		}
		rows.Close()
		for _, id := range stale {
			m.recomputeHealth(ctx, id)
		}
	}
	m.putBackUnsent(ctx)
	// A job sent to a device that is gone without the agent saying it started (written into a connection that was
	// already dead) goes back in the queue, so it waits for the device until it expires like any queued job, instead
	// of timing out (review D1-12). Reconnecting does the same (requeueLost).
	_, _ = m.a.DB.Exec(ctx, `update jobs set status = 'queued', sent_at = null
		where status = 'sent' and started_at is null and sent_at < now() - interval '2 minutes' and not (device_id = any($1))`, ids)
	_, _ = m.a.DB.Exec(ctx, `update jobs set status = 'expired', finished_at = now(), error = 'the device did not come online before the job expired'
		where status = 'queued' and expires_at < now()`)
	// A late final result for one of these is still accepted (onJobUpdate, jobLostError).
	_, _ = m.a.DB.Exec(ctx, `update jobs set status = 'timeout', finished_at = now(), error = $1
		where status in ('sent','running') and coalesce(started_at, sent_at) < now() - make_interval(secs => timeout_seconds + 900)`, jobLostError)
	// Maintenance windows that ended.
	_, _ = m.a.DB.Exec(ctx, `update devices set maintenance_until = null, maintenance_reason = null where maintenance_until < now()`)
}

func (m *module) prune(ctx context.Context) {
	// Metrics, activity, jobs, alerts, backup results, email logs, and the audit log, as configured.
	retention.Purge(ctx, m.a)
	_, _ = m.a.DB.Exec(ctx, `delete from sessions s where not `+auth.SessionAliveSQL)
	m.pruneSoftwareIcons(ctx)
	m.pruneLibraryUploads(ctx)
	m.sweepPreviews(ctx)
	m.pruneOldBuilds(ctx) // agent_builds.go
	m.pruneAdminPasswords(ctx)
	m.pruneUpdateRepairs(ctx) // update_repairs.go
}

type scheduledTask struct {
	ID        int64
	Name      string
	ScriptID  int64
	RunAs     string
	Schedule  Schedule
	Variables map[string]string
	Targets   struct {
		All       bool    `json:"all"`
		ClientIDs []int64 `json:"client_ids"`
		DeviceIDs []int64 `json:"device_ids"`
	}
}

func (t *scheduledTask) matches(deviceID, clientID int64) bool {
	if t.Targets.All {
		return true
	}
	for _, id := range t.Targets.DeviceIDs {
		if id == deviceID {
			return true
		}
	}
	for _, id := range t.Targets.ClientIDs {
		if id == clientID {
			return true
		}
	}
	return false
}

// runSchedules creates the jobs that are due on each connected device. Offline devices are skipped; when they
// reconnect, a script or task run they missed is made up once (Schedule.Due), but a missed install window only
// within a day of its time (Schedule.DueNear), so updates do not install and restart a device in working hours.
func (m *module) runSchedules(ctx context.Context) {
	var tasks []scheduledTask
	rows, err := m.a.DB.Query(ctx, `select id, name, script_id, run_as, schedule, variables, targets from scheduled_tasks where enabled`)
	if err == nil {
		for rows.Next() {
			var t scheduledTask
			var sched, vars, targets []byte
			if rows.Scan(&t.ID, &t.Name, &t.ScriptID, &t.RunAs, &sched, &vars, &targets) == nil {
				_ = json.Unmarshal(sched, &t.Schedule)
				_ = json.Unmarshal(vars, &t.Variables)
				_ = json.Unmarshal(targets, &t.Targets)
				tasks = append(tasks, t)
			}
		}
		rows.Close()
	}
	type dev struct {
		id, clientID int64
		tz           *string
		offset       *int
	}
	var devices []dev
	// The offset comes from the agent: a value that is not a whole number of minutes is ignored rather than
	// failing the query (and with it every schedule on every device).
	rows, err = m.a.DB.Query(ctx, `select id, client_id, timezone,
			case when inventory -> 'system' ->> 'utc_offset_minutes' ~ '^-?[0-9]{1,4}$' then (inventory -> 'system' ->> 'utc_offset_minutes')::int end
		from devices where online and approval = 'approved' and (maintenance_until is null or maintenance_until < now())`)
	if err != nil {
		slog.Warn("schedules: list devices", "err", err)
		return
	}
	for rows.Next() {
		var d dev
		if rows.Scan(&d.id, &d.clientID, &d.tz, &d.offset) == nil {
			devices = append(devices, d)
		}
	}
	rows.Close()

	now := time.Now()
	for _, d := range devices {
		if ctx.Err() != nil || !m.hub.online(d.id) {
			continue
		}
		ep, err := m.cachedPolicy(ctx, d.id)
		if err != nil {
			continue
		}
		loc := deviceLocation(d.tz)
		if loc == time.UTC && d.offset != nil && *d.offset != 0 {
			loc = time.FixedZone("device", *d.offset*60)
		}
		state := map[string]time.Time{}
		srows, err := m.a.DB.Query(ctx, `select item_key, last_run_at from schedule_state where device_id = $1`, d.id)
		if err != nil {
			continue
		}
		for srows.Next() {
			var k string
			var t time.Time
			if srows.Scan(&k, &t) == nil {
				state[k] = t
			}
		}
		srows.Close()
		// claim records the run before queuing. It succeeds only while the stored last run is still the one read
		// above, so a second tick (or a second server on the same database) cannot queue the same occurrence again.
		// It stores the same clock reading Due was given: the database's clock may run behind this server's, and a
		// stored time before the occurrence would make it due again on the next tick (review D1-14).
		claim := func(key string) bool {
			var prev *time.Time
			if t, ok := state[key]; ok {
				prev = &t
			}
			tag, err := m.a.DB.Exec(ctx, `insert into schedule_state(device_id, item_key, last_run_at) values($1,$2,$4)
				on conflict (device_id, item_key) do update set last_run_at = $4
				where schedule_state.last_run_at is not distinct from $3`, d.id, key, prev, now)
			return err == nil && tag.RowsAffected() > 0
		}
		runScript := func(key string, scriptID int64, name, runAs string, vars map[string]string, source string) {
			s, err := m.loadScript(ctx, scriptID)
			if err != nil {
				return
			}
			spec, err := m.scriptJob(ctx, s, d.id, vars, runAs, false)
			if err != nil {
				return
			}
			spec.Source, spec.SourceRef, spec.ExpiresIn = source, key, 24*time.Hour
			if name != "" {
				spec.Name = name
			}
			_, _ = m.createJob(ctx, spec)
		}

		for _, s := range ep.Cfg.Scripts {
			key := "script:" + s.ID
			if s.Disabled || s.ScriptID <= 0 || !s.Schedule.Due(now, state[key], loc) || !claim(key) {
				continue
			}
			runScript(key, s.ScriptID, s.Name, s.RunAs, s.Variables, "policy")
		}
		// Script conditions run their check script on an interval; the result raises or resolves the alert.
		for _, c := range ep.Cfg.Conditions {
			if c.Disabled || c.ID == "" || c.Type != "script" {
				continue
			}
			key, every := "cond:"+c.ID, int(c.num("every_minutes", 60))
			if every < 5 {
				every = 5
			}
			if c.num("script_id", 0) <= 0 || !(Schedule{Type: "interval", EveryMinutes: every}).Due(now, state[key], loc) || !claim(key) {
				continue
			}
			runScript(key, int64(c.num("script_id", 0)), "Check: "+c.Name, c.str("run_as", ""), nil, "condition")
		}
		for i := range tasks {
			t := &tasks[i]
			key := "task:" + itoa64(t.ID)
			if !t.matches(d.id, d.clientID) || !t.Schedule.Due(now, state[key], loc) || !claim(key) {
				continue
			}
			runScript(key, t.ScriptID, t.Name, t.RunAs, t.Variables, "schedule")
		}
		if p := ep.Cfg.Patching; p.Enabled {
			scan := p.ScanSchedule
			if scan.Type == "" {
				scan = Schedule{Type: "interval", EveryMinutes: 24 * 60}
			}
			if scan.Due(now, state["patch_scan"], loc) && claim("patch_scan") {
				_, _ = m.createJob(ctx, jobSpec{DeviceID: d.id, Kind: "patch_scan", Name: "Scan for updates", Source: "policy",
					SourceRef: "patch_scan", Timeout: 3600, ExpiresIn: 12 * time.Hour})
			}
			// A repair for an update that keeps failing goes first; the installs follow it (installAfterRepair).
			if p.InstallSchedule.Type != "" && p.InstallSchedule.DueNear(now, state["patch_install"], loc) && claim("patch_install") && !m.startAutoRepair(ctx, d.id, ep) {
				_, _ = m.installApproved(ctx, d.id, ep, "policy", 0, true, false, []int64{})
			}
		}
		if tp := ep.Cfg.ThirdParty; tp.Enabled && tp.Schedule.Type != "" && tp.Schedule.DueNear(now, state["software_upgrade"], loc) && claim("software_upgrade") {
			_, _ = m.installApproved(ctx, d.id, ep, "policy", 0, false, true, []int64{})
		}
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
