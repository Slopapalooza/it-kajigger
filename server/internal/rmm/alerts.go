package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
	"kajigger/internal/psa"
)

type alertInput struct {
	DeviceID     int64
	Key          string // unique per device while open: cond:<id>, offline, threat, lockdown, ...
	Kind         string
	Severity     string // none | minor | moderate | major | critical
	Title        string
	Message      string
	Data         any
	Notify       bool
	CreateTicket bool
	RunScriptID  int64
	// Escalate replaces an open alert for the same device and key that is less severe: it is resolved and the new one
	// opened in one transaction, which carries its ticket link over (the JIT admin module's alerts, review
	// W1T3d2-L2). Without it an open alert for the key is left as it is.
	Escalate bool
	// Refresh updates the message and data of an open alert for the key when they changed (the Patch failed alert
	// lists the failed updates, which change while it is open).
	Refresh bool
}

// severityOrder is severityRank as a list, for comparing severities in SQL.
var severityOrder = []string{"none", "minor", "moderate", "major", "critical"}

var severityRank = map[string]int{"none": 0, "minor": 1, "moderate": 2, "major": 3, "critical": 4}

// knownSeverity returns s when it is one of the alert severities, else moderate.
func knownSeverity(s string) string {
	if _, ok := severityRank[s]; !ok {
		return "moderate"
	}
	return s
}

// alertNotify sends the notification of a new alert; tests replace it to see what would be sent.
var alertNotify = (*module).notify

// raiseAlert opens an alert unless one is already open for the same device and key, or the device is in
// maintenance mode or not approved. With Escalate, an open alert for the key that is less severe is replaced. It
// returns true when a new alert was created.
func (m *module) raiseAlert(ctx context.Context, in alertInput) bool {
	in.Severity = knownSeverity(in.Severity)
	data := []byte("{}")
	if in.Data != nil {
		data, _ = json.Marshal(in.Data)
	}
	var id, clientID int64
	var host string
	var replaced, ticketID *int64
	// One statement opens the alert: none when the device is in maintenance mode or not approved, or when an alert for
	// the key is open already (review W1T3d3-N3: the common repeat costs one round trip, and no transaction).
	insert := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, ticket *int64) error {
		return q.QueryRow(ctx, `
			with d as (select id, client_id, coalesce(display_name, hostname) as host from devices
				where id = $1 and approval = 'approved' and (maintenance_until is null or maintenance_until < now())),
			ins as (insert into alerts(device_id, client_id, condition_key, kind, severity, title, message, data, ticket_id)
				select d.id, d.client_id, $2, $3, $4, $5, $6, $7::text::jsonb, $8 from d
				on conflict (device_id, condition_key) where status <> 'resolved' do nothing returning id)
			select ins.id, d.client_id, d.host from ins, d`,
			in.DeviceID, in.Key, in.Kind, in.Severity, in.Title, in.Message, string(data), ticket).Scan(&id, &clientID, &host)
	}
	err := insert(m.a.DB, nil)
	// With Escalate, an open alert for the key that is less severe is replaced: resolved, in the statement that reads
	// it, and the new one opened in the same transaction, so a less severe report never closes a more severe one and
	// the row lock orders two reports for one key. Only after the insert found an open alert, and only when that one
	// is less severe; looked at twice, for a less severe one another report opened in between.
	for look := 0; look < 2 && in.Escalate && errors.Is(err, pgx.ErrNoRows); look++ {
		var lower bool
		if err = m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved'
			and coalesce(array_position($3::text[], severity), 0) < array_position($3::text[], $4::text))`,
			in.DeviceID, in.Key, severityOrder, in.Severity).Scan(&lower); err != nil {
			break
		}
		if !lower {
			err = pgx.ErrNoRows
			break
		}
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			replaced, ticketID = nil, nil
			var oldID int64
			err := tx.QueryRow(ctx, `update alerts set status = 'resolved', resolved_at = now()
				where device_id = $1 and condition_key = $2 and status <> 'resolved'
					and coalesce(array_position($3::text[], severity), 0) < array_position($3::text[], $4::text)
				returning id, ticket_id`, in.DeviceID, in.Key, severityOrder, in.Severity).Scan(&oldID, &ticketID)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				replaced = &oldID
			}
			// A conflict (an open alert for the key that stays) or a device that may not have alerts returns no row,
			// which rolls everything back.
			return insert(tx, ticketID)
		})
		if err != nil {
			replaced, ticketID = nil, nil
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if in.Refresh {
			_, _ = m.a.DB.Exec(ctx, `update alerts set message = $3, data = $4::text::jsonb
				where device_id = $1 and condition_key = $2 and status <> 'resolved' and (message is distinct from $3 or data is distinct from $4::text::jsonb)`,
				in.DeviceID, in.Key, in.Message, string(data))
		}
		return false
	}
	if err != nil {
		slog.Warn("raise alert", "device", in.DeviceID, "key", in.Key, "err", err)
		return false
	}
	sev := "warning"
	if severityRank[in.Severity] >= 3 {
		sev = "error"
	}
	act := map[string]any{"alert_id": id, "severity": in.Severity}
	if replaced != nil {
		act["replaces_alert_id"] = *replaced
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: in.DeviceID, Kind: "alert.triggered", Severity: sev,
		Message: "Alert: " + in.Title, Data: act})
	if replaced != nil && ticketID != nil {
		_ = psa.AddSystemReply(ctx, m.a, *ticketID, fmt.Sprintf("Alert raised again as %s: %s", in.Severity, in.Title))
	}
	if in.CreateTicket {
		if _, err := m.ticketForAlert(ctx, id, 0); err != nil {
			slog.Warn("alert ticket", "alert", id, "err", err)
		}
	}
	if in.RunScriptID > 0 {
		if s, err := m.loadScript(ctx, in.RunScriptID); err == nil {
			if spec, err := m.scriptJob(ctx, s, in.DeviceID, nil, "", false); err == nil {
				// The remediation's own result says nothing about the condition: a check script judges that on its
				// next run, so the reference is kept apart from the check's ("cond:<id>").
				spec.Source, spec.SourceRef = "condition", remediationRef+in.Key
				_, _ = m.createJob(ctx, spec)
			}
		}
	}
	if in.Notify {
		go alertNotify(m, notification{Severity: in.Severity, Title: in.Title, Message: in.Message, Device: host, ClientID: clientID, DeviceID: in.DeviceID, AlertID: id})
	}
	return true
}

// remediationRef prefixes the source reference of a condition's remediation script, so its result is not taken
// as the result of the condition's check script.
const remediationRef = "remediation:"

// resolveAlert closes the open alert for a device and key, if any.
func (m *module) resolveAlert(ctx context.Context, deviceID int64, key, note string) {
	var id int64
	var ticketID *int64
	var title string
	err := m.a.DB.QueryRow(ctx, `update alerts set status = 'resolved', resolved_at = now()
		where device_id = $1 and condition_key = $2 and status <> 'resolved' returning id, ticket_id, title`, deviceID, key).Scan(&id, &ticketID, &title)
	if err != nil {
		return
	}
	m.alertWasReset(ctx, deviceID, id, ticketID, title, note)
}

// alertWasReset records an alert the server resolved: in the activity feed, and on its ticket if it has one.
func (m *module) alertWasReset(ctx context.Context, deviceID, id int64, ticketID *int64, title, note string) {
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "alert.reset", Severity: "success", Message: "Alert reset: " + title,
		Data: map[string]any{"alert_id": id}})
	if ticketID != nil {
		_ = psa.AddSystemReply(ctx, m.a, *ticketID, "Alert reset: "+nonEmpty(note, title))
	}
}

// ticketForAlert creates (or returns) the ticket linked to an alert.
func (m *module) ticketForAlert(ctx context.Context, alertID, userID int64) (int64, error) {
	var (
		deviceID, clientID             *int64
		existing                       *int64
		title, message, severity, host string
	)
	// The alert row stays locked until its ticket is linked, so two requests (a double click, or a technician
	// racing the automatic ticket) cannot both create one.
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = tx.QueryRow(ctx, `select a.device_id, a.client_id, a.ticket_id, a.title, a.message, a.severity,
			coalesce((select coalesce(d.display_name, d.hostname) from devices d where d.id = a.device_id), '')
		from alerts a where a.id = $1 for no key update of a`, alertID).Scan(&deviceID, &clientID, &existing, &title, &message, &severity, &host)
	if err != nil {
		return 0, err
	}
	if existing != nil {
		return *existing, nil
	}
	priority := map[string]string{"minor": "low", "moderate": "medium", "major": "high", "critical": "critical"}[severity]
	subject := title
	if host != "" {
		subject = host + ": " + title
	}
	in := psa.TicketInput{AlertID: alertID, Subject: subject, Priority: priority, Source: "alert", CreatedBy: userID,
		Details: fmt.Sprintf("**Alert:** %s\n\n**Severity:** %s\n\n%s\n\n---\nOpened automatically by IT-Kajigger monitoring.", title, severity, message)}
	if deviceID != nil {
		in.DeviceID = *deviceID
	}
	if clientID != nil {
		in.ClientID = *clientID
	}
	ticketID, _, err := psa.CreateTicket(ctx, m.a, in)
	if err != nil {
		return 0, err
	}
	if _, err = tx.Exec(ctx, `update alerts set ticket_id = $2 where id = $1`, alertID, ticketID); err != nil {
		return 0, err
	}
	return ticketID, tx.Commit(ctx)
}

// ---------------------------------------------------------------- condition evaluation

type cachedPolicy struct {
	ep *effectivePolicy
	at time.Time
}

type policyCache struct {
	mu sync.Mutex
	m  map[int64]cachedPolicy
	// offline holds each offline device's offline condition (nil for none) for the offline check, which runs every
	// 30 seconds over every offline device; it is kept longer than m and dropped with it on any policy change.
	offline map[int64]cachedOffline
	// gen rises with every clear, for work that follows policy changes (configurations_bitlocker.go).
	gen int64
}

type cachedOffline struct {
	cond *Condition
	at   time.Time
}

// offlineCacheFor is how long the offline check reuses a device's offline condition. Policy changes clear it.
const offlineCacheFor = 10 * time.Minute

func (pc *policyCache) clear() {
	pc.mu.Lock()
	pc.m = map[int64]cachedPolicy{}
	pc.offline = nil
	pc.gen++
	pc.mu.Unlock()
}

// changedSince reports whether a policy changed since *gen was set by an earlier call, and sets it.
func (pc *policyCache) changedSince(gen *int64) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	// The first call counts as a change: nothing was looked at since the server started.
	changed := *gen != pc.gen+1
	*gen = pc.gen + 1
	return changed
}

// offlineCondition returns the device's enabled offline condition, or nil when its policy has none.
func (m *module) offlineCondition(ctx context.Context, deviceID int64) (*Condition, error) {
	m.policies.mu.Lock()
	c, ok := m.policies.offline[deviceID]
	m.policies.mu.Unlock()
	if ok && time.Since(c.at) < offlineCacheFor {
		return c.cond, nil
	}
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	var found *Condition
	for _, cond := range ep.Cfg.Conditions {
		if cond.Type == "offline" && !cond.Disabled {
			cond := cond
			found = &cond
			break
		}
	}
	m.policies.mu.Lock()
	if m.policies.offline == nil {
		m.policies.offline = map[int64]cachedOffline{}
	}
	m.policies.offline[deviceID] = cachedOffline{cond: found, at: time.Now()}
	m.policies.mu.Unlock()
	return found, nil
}

// cachedPolicy returns the device's effective policy, cached for a minute so heartbeats stay cheap.
func (m *module) cachedPolicy(ctx context.Context, deviceID int64) (*effectivePolicy, error) {
	m.policies.mu.Lock()
	c, ok := m.policies.m[deviceID]
	m.policies.mu.Unlock()
	if ok && time.Since(c.at) < time.Minute {
		return c.ep, nil
	}
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	m.policies.mu.Lock()
	m.policies.m[deviceID] = cachedPolicy{ep: ep, at: time.Now()}
	m.policies.mu.Unlock()
	return ep, nil
}

// evalConditions checks the server-evaluated policy conditions for a device. mt is nil when the trigger
// was not a heartbeat (then metric conditions are skipped).
func (m *module) evalConditions(ctx context.Context, deviceID int64, mt *metrics) {
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return
	}
	var (
		rebootPending bool
		rebootSince   *time.Time // when the device first reported the pending restart (stored, so it survives a server restart)
		avRaw         []byte
		avRep         avReport
		avOverdue     string // what an overdue report means (avOverdueSQL)
		windows       bool
		failedPatches int
		unmonitored   []string // volumes a technician took out of monitoring (volumes.go)
	)
	var av avInventory
	if err := m.a.DB.QueryRow(ctx, `select reboot_pending, reboot_pending_since, av, av_reported_at, av_report_due_at, `+avOverdueSQL+`,
			coalesce(`+avStandInSQL+`, ''), os_family = 'windows', (select count(*) from device_patches p where p.device_id = d.id and p.status = 'failed'),
			coalesce((select array_agg(x.volume) from device_volume_exclusions x where x.device_id = d.id), '{}')
		from devices d where id = $1`, deviceID).Scan(&rebootPending, &rebootSince, &avRaw, &avRep.At, &avRep.Due, &avOverdue, &av.StandIn, &windows, &failedPatches, &unmonitored); err != nil {
		return
	}
	_ = json.Unmarshal(avRaw, &av)
	now := time.Now()
	if rebootPending != (rebootSince != nil) {
		// The restart became pending, or happened: start or end the count (review D1-08).
		if err := m.a.DB.QueryRow(ctx, `update devices set reboot_pending_since = case when reboot_pending then coalesce(reboot_pending_since, $2) end
			where id = $1 returning reboot_pending_since`, deviceID, now).Scan(&rebootSince); err != nil {
			slog.Warn("record when a restart became pending", "device", deviceID, "err", err)
		}
	}
	if windows {
		m.settleAvDue(ctx, deviceID, &avRep, ep, now)
	}
	var current map[string]fields.Current // custom field values, loaded when a condition needs them
	for _, c := range ep.Cfg.Conditions {
		if c.Disabled || c.ID == "" || agentEvaluated[c.Type] || c.Type == "offline" || c.Type == "threat" || c.Type == "script" {
			continue
		}
		var breached, applicable = false, true
		var msg string
		var data any
		duration := time.Duration(c.num("duration_minutes", 0)) * time.Minute
		switch c.Type {
		case "cpu":
			if applicable = mt != nil; applicable {
				th := c.num("threshold", 90)
				breached = mt.CPUPercent >= th
				msg = fmt.Sprintf("CPU usage is %.0f%% (threshold %.0f%%)", mt.CPUPercent, th)
			}
		case "memory":
			if applicable = mt != nil && mt.MemTotal > 0; applicable {
				th := c.num("threshold", 90)
				breached = mt.memPercent() >= th
				msg = fmt.Sprintf("Memory usage is %.0f%% (threshold %.0f%%)", mt.memPercent(), th)
			}
		case "disk_free":
			if applicable = mt != nil && len(mt.Volumes) > 0; applicable {
				thPct, thGB := c.num("threshold_percent", 10), c.num("threshold_gb", 0)
				only := strings.ToUpper(c.str("volume", ""))
				for _, v := range mt.Volumes {
					if v.Total <= 0 || (only != "" && !strings.HasPrefix(strings.ToUpper(v.Name), only)) || volumeExcluded(unmonitored, v.Name) {
						continue
					}
					freePct := float64(v.Free) / float64(v.Total) * 100
					freeGB := float64(v.Free) / (1 << 30)
					if freePct <= thPct || (thGB > 0 && freeGB <= thGB) {
						breached = true
						msg = fmt.Sprintf("Volume %s has %.1f GB free (%.0f%%)", v.Name, freeGB, freePct)
						// Named, so taking the volume out of monitoring resolves this alert (resolveVolumeAlerts).
						data = map[string]any{"volume": volumeKey(v.Name)}
						break
					}
				}
			}
		case "reboot_pending":
			breached, msg = rebootPending, "A restart is pending"
			if duration == 0 {
				duration = time.Duration(c.num("duration_hours", 0)) * time.Hour
			}
		case "uptime":
			if applicable = mt != nil; applicable {
				days := c.num("threshold_days", 30)
				breached = float64(mt.UptimeSeconds) >= days*86400
				msg = fmt.Sprintf("Device has been up for %d days (threshold %.0f)", mt.UptimeSeconds/86400, days)
			}
		case "av_health":
			switch {
			case windows && avRep.overdue(now):
				// What the device reported last may no longer be so. Right after it connected, its report is still on the
				// way, and an open alert stays as it is. It stays, too, when only a newer agent can tell. Another known
				// product settles it.
				switch {
				case avOverdue == avStateOther:
				case avOverdue == avStateOverdue && m.avReportExpected(deviceID, now):
					if defenderAlertsOn(ep) {
						msg = avRep.problem()
					}
				default:
					applicable = false
				}
			case len(avRaw) > 2:
				msg = av.problem(defenderAlertsOn(ep), c.num("max_signature_age_days", 7))
			default:
				applicable = false
			}
			breached = msg != ""
		case "patch_failed":
			if failedPatches > 0 {
				list, err := m.failedUpdatesAtOrAbove(ctx, deviceID, c.str("min_severity", defaultFailedSeverity))
				if err != nil {
					slog.Warn("patch failed condition", "device", deviceID, "err", err)
					continue
				}
				if breached = len(list) > 0; breached {
					msg = failedUpdatesMessage(list)
					if len(list) > maxListedFailures {
						list = list[:maxListedFailures]
					}
					data = map[string]any{"updates": list}
				}
			}
		case "custom_field":
			if current == nil {
				if current, err = fields.CurrentValues(ctx, m.a, deviceID); err != nil {
					slog.Warn("custom field condition", "device", deviceID, "err", err)
					continue
				}
			}
			breached, msg, applicable = fields.Test(current, c.str("field", ""), c.str("operator", ""), c.str("value", ""), c.num("days", 30), now)
		default:
			continue
		}
		if !applicable {
			continue
		}
		key := "cond:" + c.ID
		if !breached {
			m.hub.clearBreach(deviceID, c.ID)
			if c.autoReset() {
				m.resolveAlert(ctx, deviceID, key, "Condition is no longer met")
			}
			continue
		}
		var since time.Time
		if c.Type == "reboot_pending" && rebootSince != nil {
			since = *rebootSince
		} else {
			since = m.hub.breachSince(deviceID, c.ID, now)
		}
		if now.Sub(since) < duration {
			continue
		}
		if duration > 0 {
			msg += " for " + plainDuration(duration)
		}
		m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: key, Kind: c.Type, Severity: c.Severity, Title: nonEmpty(c.Name, msg),
			Message: msg, Data: data, Notify: c.notify(), CreateTicket: c.CreateTicket, RunScriptID: c.RunScriptID, Refresh: c.Type == "patch_failed"})
	}
}

// plainDuration says how long a condition held in words: "15 minutes", "3 hours", "1 day", "1 day 6 hours" (instead of
// Go's "24h0m0s").
func plainDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	unit := func(n int64, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	days, hours, minutes := int64(d/(24*time.Hour)), int64(d%(24*time.Hour)/time.Hour), int64(d%time.Hour/time.Minute)
	var parts []string
	if days > 0 {
		parts = append(parts, unit(days, "day"))
	}
	if hours > 0 {
		parts = append(parts, unit(hours, "hour"))
	}
	if minutes > 0 || len(parts) == 0 {
		parts = append(parts, unit(minutes, "minute"))
	}
	return strings.Join(parts, " ")
}

// avInventory is the part of a device's antivirus inventory (devices.av) that health and alerts read.
type avInventory struct {
	Status *struct {
		RealtimeEnabled  *bool    `json:"realtime_enabled"`
		AntivirusEnabled *bool    `json:"antivirus_enabled"`
		SignatureAgeDays *float64 `json:"signature_age_days"`
		RunningMode      string   `json:"running_mode"`
	} `json:"status"`
	// StatusError says why there is no status although Microsoft Defender is installed: it did not answer. Agents up to
	// 0.1.43 leave it out.
	StatusError string `json:"status_error"`
	// OtherProducts are the antivirus products besides Defender that Windows Security Center reports.
	OtherProducts []struct {
		Name    string `json:"name"`
		Enabled *bool  `json:"enabled"`
	} `json:"other_products"`
	// StandIn is the product known from the software list of a Windows Server, which reports no other products
	// (avStandInSQL).
	StandIn string `json:"-"`
}

// defenderActive reports whether Defender is the active antivirus, with or without real-time protection
// (avDefenderSQL).
func (v avInventory) defenderActive() bool {
	s := v.Status
	return s != nil && (s.AntivirusEnabled == nil || *s.AntivirusEnabled) && !passiveMode.MatchString(s.RunningMode) && !notRunning.MatchString(s.RunningMode)
}

// otherActive reports whether Windows reports an antivirus besides Defender as on. Then Defender being off or in
// passive mode is expected: Windows turns it off when another product registers.
func (v avInventory) otherActive() bool {
	for _, p := range v.OtherProducts {
		if p.Enabled == nil || *p.Enabled {
			return true
		}
	}
	return false
}

// passiveMode matches Defender's running modes beside another antivirus ("Passive Mode", "EDR Block Mode").
var passiveMode = regexp.MustCompile(`(?i)passive|edr block`)

// notRunning matches the running mode of a Defender whose service is stopped or that Windows turned off ("Not running").
var notRunning = regexp.MustCompile(`(?i)^\s*not running`)

// problem is what the av_health condition reports for this inventory, "" when there is nothing to report. It
// reports nothing while another antivirus is active, nor when the policy turns Defender alerts off
// (antivirus.defender_alerts).
func (v avInventory) problem(defenderAlerts bool, maxAgeDays float64) string {
	if v.otherActive() || !defenderAlerts || (v.StandIn != "" && !v.defenderActive()) {
		return ""
	}
	if v.Status == nil {
		switch {
		case v.StatusError != "":
			return "Microsoft Defender does not answer, and no other antivirus is active"
		case len(v.OtherProducts) > 0:
			return "No antivirus is active: " + v.OtherProducts[0].Name + " is turned off, and Microsoft Defender reports no status"
		}
		// Defender is not installed and Windows lists no other product: a server with an antivirus Windows does not know
		// looks the same.
		return ""
	}
	s := v.Status
	switch {
	case notRunning.MatchString(s.RunningMode):
		return "Microsoft Defender is not running, and no other antivirus is active"
	case s.AntivirusEnabled != nil && !*s.AntivirusEnabled:
		return "Microsoft Defender antivirus is disabled, and no other antivirus is active"
	case passiveMode.MatchString(s.RunningMode):
		return "Microsoft Defender is in passive mode, and no other antivirus is active"
	case s.RealtimeEnabled != nil && !*s.RealtimeEnabled:
		return "Real-time protection is turned off"
	case s.SignatureAgeDays != nil && *s.SignatureAgeDays > maxAgeDays:
		return fmt.Sprintf("Antivirus definitions are %.0f days old", *s.SignatureAgeDays)
	}
	return ""
}

// defenderAlertsOn reads antivirus.defender_alerts (default on): whether a device is alerted about Defender being
// off or out of date when no other antivirus is active. It applies whether or not the policy manages Defender.
func defenderAlertsOn(ep *effectivePolicy) bool {
	av, _ := ep.Raw["antivirus"].(map[string]any)
	on, ok := av["defender_alerts"].(bool)
	return !ok || on
}

// onAgentCondition handles a triggered/reset event for a condition the agent evaluates.
func (m *module) onAgentCondition(ctx context.Context, deviceID int64, condID, state, message string) error {
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return err
	}
	for _, c := range ep.Cfg.Conditions {
		if c.ID != condID {
			continue
		}
		key := "cond:" + c.ID
		if state == "triggered" {
			m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: key, Kind: c.Type, Severity: c.Severity,
				Title: nonEmpty(c.Name, message), Message: message, Notify: c.notify(), CreateTicket: c.CreateTicket, RunScriptID: c.RunScriptID})
		} else if c.autoReset() {
			m.resolveAlert(ctx, deviceID, key, message)
		}
		m.recomputeHealth(ctx, deviceID)
		return nil
	}
	return nil
}

// evalThreatAlert keeps one "threat" alert open while a device has active threats.
func (m *module) evalThreatAlert(ctx context.Context, deviceID int64) {
	var n int
	var name *string
	if err := m.a.DB.QueryRow(ctx, `select count(*), max(name) from device_threats where device_id = $1 and status in ('active','failed')`, deviceID).Scan(&n, &name); err != nil {
		return
	}
	if n == 0 {
		m.resolveAlert(ctx, deviceID, "threat", "No active threats remain")
		return
	}
	sev, ticket := "critical", false
	if ep, err := m.cachedPolicy(ctx, deviceID); err == nil {
		if s := ep.Cfg.Antivirus.OnThreat.Severity; s != "" {
			sev = s
		}
		ticket = ep.Cfg.Antivirus.OnThreat.CreateTicket
	}
	title := "Active threat: " + deref(name)
	if n > 1 {
		title = fmt.Sprintf("%d active threats", n)
	}
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "threat", Kind: "threat", Severity: sev, Title: title,
		Message: "Microsoft Defender reports threats that have not been remediated.", Notify: true, CreateTicket: ticket})
}

// checkOffline raises "offline" alerts for devices whose policy has an offline condition.
func (m *module) checkOffline(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select d.id, d.last_seen_at from devices d
		where d.approval = 'approved' and not d.online and d.last_seen_at is not null
			and (d.maintenance_until is null or d.maintenance_until < now())
			and not exists (select 1 from alerts a where a.device_id = d.id and a.condition_key = 'offline' and a.status <> 'resolved')`)
	if err != nil {
		return
	}
	type row struct {
		id   int64
		seen time.Time
	}
	var list []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.seen) == nil {
			list = append(list, r)
		}
	}
	rows.Close()
	for _, r := range list {
		since := r.seen
		if ended := m.a.Maint.EndedAt(); since.Before(ended) {
			since = ended // agents were held off during maintenance mode: count from its end
		}
		if since.Before(m.started) {
			since = m.started // the server was down, so agents could not report: count from its start
		}
		if ctx.Err() != nil {
			return
		}
		c, err := m.offlineCondition(ctx, r.id)
		if err != nil || c == nil {
			continue
		}
		if time.Since(since) >= time.Duration(c.num("duration_minutes", 10))*time.Minute {
			m.raiseAlert(ctx, alertInput{DeviceID: r.id, Key: "offline", Kind: "offline", Severity: c.Severity,
				Title: nonEmpty(c.Name, "Device is offline"), Message: "Last seen " + r.seen.UTC().Format("2006-01-02 15:04 UTC"),
				Notify: c.notify(), CreateTicket: c.CreateTicket})
			m.recomputeHealth(ctx, r.id)
		}
	}
}

// ---------------------------------------------------------------- REST

// GET /rmm/alerts
func (m *module) listAlerts(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("a.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("a.device_id = ?", v)
	}
	// One alert (?id=&status=all), for links that open it; still limited to the technician's clients.
	if v, ok := httpx.QInt64(r, "id"); ok {
		add("a.id = ?", v)
	}
	switch q.Get("status") {
	case "", "active":
		where = append(where, "a.status <> 'resolved'")
	case "all":
	default:
		add("a.status = ?", q.Get("status"))
	}
	if v := q.Get("severity"); v != "" {
		add("a.severity = any(string_to_array(?, ','))", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(a.title ilike '%' || ? || '%' or a.message ilike '%' || ? || '%' or d.hostname ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "a.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from alerts a left join devices d on d.id = a.device_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select a.*, coalesce(d.display_name, d.hostname) as device_name, d.online as device_online,
			(select c.name from clients c where c.id = a.client_id) as client_name,
			(select t.number from tickets t where t.id = a.ticket_id) as ticket_number,
			(select u.name from users u where u.id = a.acknowledged_by) as acknowledged_by_name
		from alerts a left join devices d on d.id = a.device_id where `+cond+`
		order by (a.status = 'resolved'), case a.severity when 'critical' then 0 when 'major' then 1 when 'moderate' then 2 when 'minor' then 3 else 4 end,
			a.triggered_at desc limit `+strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// POST /rmm/alerts/{id}/{action}: ack | resolve | ticket
func (m *module) alertAction(action string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		u := auth.From(r.Context())
		ctx := r.Context()
		var deviceID, clientID *int64
		var title string
		if err := m.a.DB.QueryRow(ctx, `select device_id, client_id, title from alerts where id = $1`, id).Scan(&deviceID, &clientID, &title); err != nil {
			return err
		}
		out := map[string]any{"ok": true}
		switch action {
		case "ack":
			_, err = m.a.DB.Exec(ctx, `update alerts set status = 'acknowledged', acknowledged_at = now(), acknowledged_by = $2 where id = $1 and status = 'open'`, id, u.ID)
		case "resolve":
			_, err = m.a.DB.Exec(ctx, `update alerts set status = 'resolved', resolved_at = now() where id = $1 and status <> 'resolved'`, id)
		case "ticket":
			var ticketID int64
			if ticketID, err = m.ticketForAlert(ctx, id, u.ID); err == nil {
				out["ticket_id"] = ticketID
			}
		}
		if err != nil {
			return err
		}
		var cid int64
		if clientID != nil {
			cid = *clientID
		}
		m.a.Audit(r, action, "alert", id, cid, title)
		if deviceID != nil {
			m.recomputeHealth(ctx, *deviceID)
		}
		httpx.OK(w, out)
		return nil
	}
}
