package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/antivirus"
	"kajigger/internal/app"
	"kajigger/internal/jit"
)

type volume struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	FS    string `json:"fs"`
	Total int64  `json:"total"`
	Free  int64  `json:"free"`
}

type metrics struct {
	CPUPercent    float64  `json:"cpu_percent"`
	MemTotal      int64    `json:"mem_total"`
	MemUsed       int64    `json:"mem_used"`
	UptimeSeconds int64    `json:"uptime_seconds"`
	Volumes       []volume `json:"volumes"`
	NetRxBps      int64    `json:"net_rx_bps"`
	NetTxBps      int64    `json:"net_tx_bps"`
	LoggedInUsers []string `json:"logged_in_users"`
	LastUser      string   `json:"last_user"`
	RebootPending bool     `json:"reboot_pending"`
}

func (mt *metrics) memPercent() float64 {
	if mt.MemTotal <= 0 {
		return 0
	}
	return float64(mt.MemUsed) / float64(mt.MemTotal) * 100
}

// systemVolume returns the OS volume (C: on Windows, / elsewhere), or the first one.
func (mt *metrics) systemVolume() *volume {
	for i := range mt.Volumes {
		if n := strings.ToUpper(mt.Volumes[i].Name); strings.HasPrefix(n, "C:") || n == "/" {
			return &mt.Volumes[i]
		}
	}
	if len(mt.Volumes) > 0 {
		return &mt.Volumes[0]
	}
	return nil
}

func usedPercent(v *volume) float64 {
	if v == nil || v.Total <= 0 {
		return 0
	}
	return float64(v.Total-v.Free) / float64(v.Total) * 100
}

const maxHeartbeatMetrics = 64 << 10

func (m *module) onHeartbeat(ctx context.Context, c *agentConn, raw []byte) error {
	var hb struct {
		Metrics         json.RawMessage `json:"metrics"`
		IsolationActual *bool           `json:"isolation_actual"`
		PolicyVersion   *int            `json:"policy_version"`
	}
	if err := decodeReport(raw, &hb); err != nil {
		return err
	}
	// Metrics are a few hundred bytes; the whole object is stored on the device row every minute, so a runaway
	// agent must not be able to park megabytes there.
	if len(hb.Metrics) > maxHeartbeatMetrics {
		return fmt.Errorf("heartbeat metrics of %d bytes exceed the %d byte limit", len(hb.Metrics), maxHeartbeatMetrics)
	}
	stored, err := fitObject(hb.Metrics, metricsLike)
	if err != nil {
		stored = []byte(`{}`) // the heartbeat counts all the same
	}
	var mt metrics
	if err := decodeReport(stored, &mt); err != nil {
		return err
	}
	if mt.UptimeSeconds > int64(time.Since(firstDeviceTime)/time.Second) {
		mt.UptimeSeconds = 0 // no device runs that long, and the start it stands for may be no time at all
	}
	var desired bool
	var reason *string
	err = m.a.DB.QueryRow(ctx, `update devices set online = true, last_seen_at = now(), metrics = $2::text::jsonb,
			last_user = coalesce(nullif($3,''), last_user), reboot_pending = $4,
			isolation_actual = coalesce($5, isolation_actual),
			last_boot_at = case when $6::bigint > 0 then now() - make_interval(secs => $6::bigint) else last_boot_at end
		where id = $1 returning isolation_desired, isolation_reason`,
		c.deviceID, string(stored), mt.LastUser, mt.RebootPending, hb.IsolationActual, mt.UptimeSeconds).Scan(&desired, &reason)
	if err != nil {
		return err
	}
	if len(stored) > 2 {
		_, _ = m.a.DB.Exec(ctx, `insert into device_metrics(device_id, cpu_percent, mem_percent, disk_percent, net_rx_bps, net_tx_bps)
			values($1,$2,$3,$4,$5,$6) on conflict do nothing`, c.deviceID, mt.CPUPercent, mt.memPercent(), usedPercent(mt.systemVolume()), mt.NetRxBps, mt.NetTxBps)
	}
	if !c.approved {
		return nil
	}
	if hb.PolicyVersion != nil {
		c.policyVer.Store(int64(*hb.PolicyVersion))
		m.pushPolicy(ctx, c)
	}
	if c.signingVer.Load() == 0 {
		m.pushSigning(ctx, c)
	}
	// Re-send desired isolation if the agent has drifted (for example it missed the message while offline).
	if hb.IsolationActual != nil && *hb.IsolationActual != desired {
		c.push(map[string]any{"type": "state", "isolation_desired": desired, "isolation_reason": reason})
	}
	m.evalConditions(ctx, c.deviceID, &mt)
	m.evalConfigAlert(ctx, c.deviceID)
	m.recomputeHealth(ctx, c.deviceID)
	m.considerUpdateSoon(ctx, c)
	m.offerAddressSoon(c)
	if hb.IsolationActual != nil && *hb.IsolationActual {
		m.tellAddressesSoon(c)
	}
	return nil
}

func (m *module) onInventory(ctx context.Context, c *agentConn, raw []byte) error {
	var inv struct {
		Section string          `json:"section"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		return err
	}
	var err error
	switch inv.Section {
	case "system":
		err = m.ingestSystem(ctx, c.deviceID, inv.Data)
		if err == nil {
			// The name and serial it reported (and its client) on its stored local administrator passwords.
			err = refreshAdminPasswordDevice(ctx, m.a.DB, c.deviceID)
		}
	case "software":
		var icons []string
		icons, err = m.ingestSoftware(ctx, c.deviceID, inv.Data)
		if err == nil {
			m.requestSoftwareIcons(ctx, c, icons)
		}
	case "patches":
		err = m.ingestPatches(ctx, c.deviceID, inv.Data)
	case "antivirus":
		err = m.ingestAntivirus(ctx, c.deviceID, inv.Data)
		if err == nil {
			m.evalConditions(ctx, c.deviceID, nil)
		}
	case "threats":
		err = m.ingestThreats(ctx, c.deviceID, inv.Data)
	case "remote":
		err = m.ingestRemote(ctx, c.deviceID, inv.Data)
	case "jit":
		err = m.ingestJit(ctx, c.deviceID, inv.Data)
	case "encryption":
		err = m.ingestEncryption(ctx, c.deviceID, inv.Data)
	case "library":
		err = m.ingestLibrary(ctx, c, inv.Data)
	case "configurations":
		err = m.ingestConfigurations(ctx, c, inv.Data)
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("inventory %s: %w", inv.Section, err)
	}
	_, _ = m.a.DB.Exec(ctx, `update devices set last_inventory_at = now() where id = $1`, c.deviceID)
	m.recomputeHealth(ctx, c.deviceID)
	return nil
}

// ingestAntivirus stores the antivirus report, when it arrived, and by when the next one is due (av_report.go).
func (m *module) ingestAntivirus(ctx context.Context, deviceID int64, data json.RawMessage) error {
	report, err := fitObject(data, avLike)
	if err != nil {
		return err
	}
	if report, err = boundAntivirusReport(report); err != nil {
		return err
	}
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		ep = nil // the default interval
	}
	_, err = m.a.DB.Exec(ctx, `update devices set av = $2::text::jsonb, av_reported_at = now(), av_report_due_at = now() + make_interval(secs => $3)
		where id = $1`, deviceID, string(report), avReportLimit(ep).Seconds())
	return err
}

func (m *module) ingestSystem(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var s struct {
		Hostname     string   `json:"hostname"`
		Domain       string   `json:"domain"`
		OSName       string   `json:"os_name"`
		OSVersion    string   `json:"os_version"`
		OSBuild      string   `json:"os_build"`
		Arch         string   `json:"arch"`
		Manufacturer string   `json:"manufacturer"`
		Model        string   `json:"model"`
		Serial       string   `json:"serial"`
		IsVirtual    *bool    `json:"is_virtual"`
		Chassis      *string  `json:"chassis"` // laptop | desktop | tablet (from 0.1.47) | "" (agents before 0.1.37 leave it out)
		CPUModel     string   `json:"cpu_model"`
		CPUCores     *int     `json:"cpu_cores"`
		RAMBytes     *int64   `json:"ram_bytes"`
		Timezone     string   `json:"timezone"`
		LastBootAt   *string  `json:"last_boot_at"`
		LocalIPs     []string `json:"local_ips"`
		MACs         []string `json:"mac_addresses"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s.LocalIPs == nil {
		s.LocalIPs = []string{}
	}
	if s.MACs == nil {
		s.MACs = []string{}
	}
	s.LastBootAt = validTimestamp(s.LastBootAt)
	// The chassis the agent reported: laptop, desktop, tablet, or other (a rack server, a virtual machine, or a type it could
	// not tell). Left alone when the agent does not report it. With other, the type falls back to the model's name
	// (deviceDetectedTypeSQL).
	var chassis *string
	if s.Chassis != nil {
		c := "other"
		if *s.Chassis == "laptop" || *s.Chassis == "desktop" || *s.Chassis == "tablet" {
			c = *s.Chassis
		}
		chassis = &c
	}
	// The whole section is kept for the device page, unless it is larger than any real one (review B-05): then the
	// columns above are updated and the stored section stays as it was.
	var section *string
	if len(data) <= maxSystemSection {
		v := string(data)
		section = &v
	}
	// is_virtual shapes which admin access rules work offline on the device, so a change marks its policy for rebuilding
	// in the same transaction (review W1T3d4-N4).
	virtualChanged := false
	computer := newComputer{ID: deviceID} // with the serial number known so far
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Read and locked in its own statement: a CTE that locks the row the same statement updates reads nothing.
		var was bool
		if err := tx.QueryRow(ctx, `select is_virtual, coalesce(serial, ''), client_id, hostname from devices where id = $1 for no key update`, deviceID).
			Scan(&was, &computer.Serial, &computer.ClientID, &computer.Hostname); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		_, err := tx.Exec(ctx, `update devices set
			hostname = coalesce($2, hostname), domain = coalesce($3, domain), os_name = coalesce($4, os_name),
			os_version = coalesce($5, os_version), os_build = coalesce($6, os_build), arch = coalesce($7, arch),
			manufacturer = coalesce($8, manufacturer), model = coalesce($9, model), serial = coalesce($10, serial),
			is_virtual = coalesce($11, is_virtual), cpu_model = coalesce($12, cpu_model), cpu_cores = coalesce($13, cpu_cores),
			ram_bytes = coalesce($14, ram_bytes), timezone = coalesce($15, timezone),
			last_boot_at = coalesce($16::text::timestamptz, last_boot_at), local_ips = $17, mac_addresses = $18,
			inventory = case when $19::text is null then inventory else inventory || jsonb_build_object('system', $19::text::jsonb) end, chassis = coalesce($20, chassis), updated_at = now()
		where id = $1`,
			deviceID, nz(s.Hostname), nz(s.Domain), nz(s.OSName), nz(s.OSVersion), nz(s.OSBuild), nz(s.Arch), nz(s.Manufacturer),
			nz(s.Model), nz(s.Serial), s.IsVirtual, nz(s.CPUModel), s.CPUCores, s.RAMBytes, nz(s.Timezone), s.LastBootAt,
			s.LocalIPs, s.MACs, section, chassis)
		if err != nil || s.IsVirtual == nil || *s.IsVirtual == was {
			return err
		}
		virtualChanged = true
		return jit.MarkDevices(ctx, tx, []int64{deviceID})
	})
	if err != nil {
		return err
	}
	if virtualChanged {
		jit.SyncMarked()
	}
	// The enrollment did not name the serial number (Windows did not answer in time): it is looked at now.
	if computer.Serial == "" && computer.ClientID != 0 && s.Serial != "" {
		computer.Serial, computer.Hostname, computer.Virtual = s.Serial, nonEmpty(s.Hostname, computer.Hostname), s.IsVirtual != nil && *s.IsVirtual
		m.noteNewBesideLockdown(ctx, computer, "")
	}
	m.syncNetBoxDebounced(deviceID, time.Now())
	return nil
}

// ingestSoftware stores the software list and returns the icon hashes it names.
func (m *module) ingestSoftware(ctx context.Context, deviceID int64, data json.RawMessage) ([]string, error) {
	var in struct {
		Items []struct {
			Name        string  `json:"name"`
			Version     string  `json:"version"`
			Publisher   string  `json:"publisher"`
			InstallDate *string `json:"install_date"`
			Source      string  `json:"source"`
			PackageID   string  `json:"package_id"`
			SizeBytes   *int64  `json:"size_bytes"`
			Icon        string  `json:"icon"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, err
	}
	n := len(in.Items)
	names, versions, sources := make([]string, 0, n), make([]string, 0, n), make([]string, 0, n)
	publishers, dates, pkgs := make([]*string, 0, n), make([]*string, 0, n), make([]*string, 0, n)
	sizes, icons := make([]*int64, 0, n), make([]*string, 0, n)
	seen := map[string]bool{}
	var hashes []string
	for _, it := range in.Items {
		name := strings.TrimSpace(it.Name)
		if name == "" || len(name) > 400 {
			continue
		}
		if it.Source == "" {
			it.Source = "registry"
		}
		it.InstallDate = validDate(it.InstallDate)
		names, versions, sources = append(names, name), append(versions, strings.TrimSpace(it.Version)), append(sources, it.Source)
		publishers, dates, pkgs = append(publishers, nz(it.Publisher)), append(dates, it.InstallDate), append(pkgs, nz(it.PackageID))
		sizes = append(sizes, it.SizeBytes)
		if validIconHash(it.Icon) {
			icons = append(icons, &it.Icon)
			if !seen[it.Icon] {
				seen[it.Icon] = true
				hashes = append(hashes, it.Icon)
			}
		} else {
			icons = append(icons, nil)
		}
	}
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from device_software where device_id = $1`, deviceID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into device_software(device_id, name, version, publisher, install_date, source, package_id, size_bytes, icon_hash)
			select $1, * from unnest($2::text[], $3::text[], $4::text[], $5::text[]::date[], $6::text[], $7::text[], $8::bigint[], $9::text[])
			on conflict do nothing`, deviceID, names, versions, publishers, dates, sources, pkgs, sizes, icons)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := m.noteInstalledAntivirus(ctx, deviceID, names); err != nil {
		slog.Warn("look for an antivirus in the software list", "device", deviceID, "err", err)
	}
	m.enforceSoftware(ctx, deviceID)
	return hashes, nil
}

func (m *module) ingestThreats(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var in struct {
		Items []struct {
			Key        string   `json:"threat_key"`
			Name       string   `json:"name"`
			Severity   string   `json:"severity"`
			Category   string   `json:"category"`
			Status     string   `json:"status"`
			Resources  []string `json:"resources"`
			Process    string   `json:"process_name"`
			User       string   `json:"user_name"`
			Action     string   `json:"action"`
			DetectedAt *string  `json:"detected_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	okStatus := map[string]bool{"active": true, "quarantined": true, "removed": true, "allowed": true, "failed": true}
	okSeverity := map[string]bool{"low": true, "moderate": true, "high": true, "severe": true}
	seen := make([]string, 0, len(in.Items))
	for _, t := range in.Items {
		if t.Key == "" || t.Name == "" {
			continue
		}
		if !okStatus[t.Status] {
			t.Status = "active"
		}
		if !okSeverity[t.Severity] {
			t.Severity = "unknown"
		}
		t.DetectedAt = validTimestamp(t.DetectedAt)
		res, _ := json.Marshal(t.Resources)
		if t.Resources == nil {
			res = []byte("[]")
		}
		var prev *string
		var isNew bool
		err := m.a.DB.QueryRow(ctx, `
			with old as (select status from device_threats where device_id = $1 and threat_key = $2)
			insert into device_threats(device_id, threat_key, name, severity, category, status, resources, process_name, user_name, action, detected_at, resolved_at)
			values($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8,$9,$10,coalesce($11::text::timestamptz, now()), case when $6 in ('active','failed') then null else now() end)
			on conflict (device_id, threat_key) do update set status = excluded.status, severity = excluded.severity, action = excluded.action,
				resources = excluded.resources, updated_at = now(),
				resolved_at = case when excluded.status in ('active','failed') then null else coalesce(device_threats.resolved_at, now()) end
			returning (select status from old), (xmax = 0)`,
			deviceID, t.Key, t.Name, t.Severity, nz(t.Category), t.Status, string(res), nz(t.Process), nz(t.User), nz(t.Action), t.DetectedAt,
		).Scan(&prev, &isNew)
		if err != nil {
			return err
		}
		seen = append(seen, t.Key)
		if isNew {
			sev := "warning"
			if t.Status == "active" || t.Status == "failed" {
				sev = "error"
			}
			m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "threat.detected", Severity: sev,
				Message: fmt.Sprintf("Threat detected: %s (%s, %s)", t.Name, t.Severity, t.Status),
				Data:    map[string]any{"threat_key": t.Key, "resources": t.Resources}})
		}
	}
	// Active threats that Defender no longer reports have been dealt with.
	if _, err := m.a.DB.Exec(ctx, `update device_threats set status = 'removed', resolved_at = now(), updated_at = now()
		where device_id = $1 and status in ('active','failed') and not (threat_key = any($2))`, deviceID, seen); err != nil {
		return err
	}
	m.evalThreatAlert(ctx, deviceID)
	return nil
}

func (m *module) onEvent(ctx context.Context, c *agentConn, raw []byte) error {
	var ev struct {
		Kind     string         `json:"kind"`
		Severity string         `json:"severity"`
		Message  string         `json:"message"`
		Data     map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return err
	}
	if !map[string]bool{"info": true, "success": true, "warning": true, "error": true}[ev.Severity] {
		ev.Severity = "info"
	}
	ev.Message = truncate(ev.Message, 2000) // whole characters only, or the insert fails on invalid UTF-8
	switch ev.Kind {
	case "agent_update":
		return m.onAgentUpdateEvent(ctx, c, ev.Data, ev.Message)
	case "agent_updated":
		// The new version is running: record it now rather than at the next connect. The event waits on
		// the device until it is delivered, so one from a version that has since been rolled back can
		// arrive late; only the version this connection said hello with counts.
		if to, _ := ev.Data["to"].(string); to != "" && to == c.version {
			_, _ = m.a.DB.Exec(ctx, `update devices set agent_version = $2 where id = $1`, c.deviceID, to)
			m.noteAgentVersion(ctx, c.deviceID, to)
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "agent.agent_updated", Severity: ev.Severity, Message: nonEmpty(ev.Message, ev.Kind), Data: boundEventData(ev.Data)})
	case "library":
		m.onLibraryEvent(ctx, c, ev.Severity, ev.Message, ev.Data)
	case "configuration":
		m.onConfigurationEvent(ctx, c, ev.Severity, ev.Message, ev.Data)
	case "reboot_initiated":
		if src, _ := ev.Data["source"].(string); src == "configuration" {
			m.onConfigurationRestart(ctx, c, ev.Severity, ev.Message, ev.Data)
			return nil
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "agent.reboot_initiated", Severity: ev.Severity, Message: nonEmpty(ev.Message, ev.Kind),
			Data: boundEventData(ev.Data)})
	case "condition":
		id, _ := ev.Data["condition_id"].(string)
		state, _ := ev.Data["state"].(string)
		return m.onAgentCondition(ctx, c.deviceID, id, state, ev.Message)
	case "isolation_changed":
		delete(ev.Data, lostAlertWaits) // the server's own mark
		isolated, _ := ev.Data["isolated"].(bool)
		source, _ := ev.Data["source"].(string)
		reason, _ := ev.Data["reason"].(string)
		if source == "policy" && isolated {
			// The agent isolated itself under the on-threat rule; adopt that as the desired state.
			_, _ = m.a.DB.Exec(ctx, `update devices set isolation_desired = true, isolation_actual = true,
				isolation_reason = $2, isolation_changed_at = now(), isolation_changed_by = null where id = $1`, c.deviceID, nz(reason))
		} else {
			_, _ = m.a.DB.Exec(ctx, `update devices set isolation_actual = $2 where id = $1`, c.deviceID, isolated)
		}
		kind := "lockdown.released"
		if isolated {
			kind = "lockdown.engaged"
		} else if source == "rollback" {
			kind = "lockdown.failed"
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: kind, Severity: ev.Severity, Message: nonEmpty(ev.Message, "Network isolation changed"), Data: boundEventData(ev.Data)})
		if isolated {
			m.lockdownFound(ctx, c.deviceID, "The device is in lockdown")
			m.raiseAlert(ctx, alertInput{DeviceID: c.deviceID, Key: "lockdown", Kind: "lockdown", Severity: "critical",
				Title: "Device is in lockdown", Message: nonEmpty(reason, ev.Message), Notify: true})
		} else {
			m.resolveAlert(ctx, c.deviceID, "lockdown", "Network isolation released")
		}
		if source == "policy" && isolated {
			m.noteClaims(ctx, c.deviceID) // a computer that waits for this device is not in this lockdown
		}
		m.recomputeHealth(ctx, c.deviceID)
	default:
		kind := "agent." + ev.Kind
		if ev.Kind == "threat_detected" {
			kind = "threat.detected"
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: kind, Severity: ev.Severity, Message: nonEmpty(ev.Message, ev.Kind), Data: boundEventData(ev.Data)})
	}
	return nil
}

// validDate keeps a "YYYY-MM-DD" date the agent reported, or drops it. A value PostgreSQL cannot cast (a registry
// install date of 0000-00-00, for example) would otherwise fail the whole statement and lose the rest of the report.
func validDate(s *string) *string {
	if s == nil {
		return nil
	}
	if t, err := time.Parse("2006-01-02", *s); err != nil || !plausibleTime(t, deviceTimeAhead) {
		return nil
	}
	return s
}

// validTimestamp keeps an RFC 3339 timestamp the agent reported, in UTC, or drops it, for the same reason as validDate.
func validTimestamp(s *string) *string { return timestampWithin(s, deviceTimeAhead) }

func timestampWithin(s *string, ahead time.Duration) *string {
	t := deviceTime(s)
	if t == nil || !plausibleTime(*t, ahead) {
		return nil
	}
	utc := t.UTC().Format(time.RFC3339Nano)
	return &utc
}

// checkTimestamp is validTimestamp for when the device last checked something, which is not after its report: when its
// clock is too far ahead, the time of the report stands in.
func checkTimestamp(s *string) *string {
	if t, now := deviceTime(s), time.Now(); t != nil && t.After(now.Add(deviceTimeAhead)) {
		utc := now.UTC().Format(time.RFC3339Nano)
		return &utc
	}
	return validTimestamp(s)
}

// deviceTime reads an RFC 3339 time from a device as its clock has it, however wrong. Agents up to 0.1.49 write some
// times in the format of the Windows region: 2026-12-08T10.20.30Z in Finland or Indonesia, the Buddhist year 2569 in
// Thailand.
func deviceTime(s *string) *time.Time {
	if s == nil {
		return nil
	}
	text := []byte(*s)
	if len(text) > len("2026-12-08T10:20") {
		text[13], text[16] = ':', ':'
		if year, err := strconv.Atoi(string(text[:4])); err == nil && year >= 2500 && year < 2700 {
			copy(text, strconv.Itoa(year-543))
		}
	}
	t, err := time.Parse(time.RFC3339Nano, string(text))
	if err != nil {
		return nil
	}
	return &t
}

// deviceTimeAhead is how far ahead of the server a time from a device may lie. Its clock can be wrong by hours (a time
// zone set wrong, say) or by years; a time beyond this would only mislead, and one near the year 10000 cannot be written
// as JSON in every time zone.
const deviceTimeAhead = 24 * time.Hour

// firstDeviceTime is the first day a PC's clock can be set to.
var firstDeviceTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

func plausibleTime(t time.Time, ahead time.Duration) bool {
	return !t.Before(firstDeviceTime) && !t.After(time.Now().Add(ahead))
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// recomputeHealth derives the device health badge from its current state. Real-time protection being off, or Microsoft
// Defender not answering, counts only while no other antivirus is known to be active; that and an overdue antivirus
// report (av_report.go) count only while the policy has Defender alerts on, as for the av_health condition.
func (m *module) recomputeHealth(ctx context.Context, deviceID int64) {
	defenderAlerts := true
	if ep, err := m.cachedPolicy(ctx, deviceID); err == nil {
		defenderAlerts = defenderAlertsOn(ep)
	}
	if _, err := m.a.DB.Exec(ctx, `update devices d set health = case
			when d.approval <> 'approved' then 'unknown'
			when exists (select 1 from device_threats t where t.device_id = d.id and t.status in ('active','failed')) then 'unhealthy'
			when d.isolation_actual then 'unhealthy'
			when exists (select 1 from alerts a where a.device_id = d.id and a.status <> 'resolved' and a.severity in ('major','critical')) then 'unhealthy'
			when not d.online and d.role = 'server' then 'unhealthy'
			when not d.online then 'unknown'
			when exists (select 1 from alerts a where a.device_id = d.id and a.status <> 'resolved' and a.severity in ('minor','moderate')) then 'attention'
			when d.reboot_pending then 'attention'
			when exists (select 1 from device_patches p where p.device_id = d.id and p.status = 'failed') then 'attention'
			when $2 and $3 and d.os_family = 'windows' and `+avStateSQL+` = '`+avStateOverdue+`' then 'attention'
			when $2 and `+avStandInSQL+` is null and (`+antivirus.RealtimeSQL+` = false
					or (d.av ->> 'status' is null and (coalesce(d.av ->> 'status_error', '') <> '' or d.av -> 'other_products' -> 0 is not null)))
				and not exists (select 1 from jsonb_array_elements(case when jsonb_typeof(d.av -> 'other_products') = 'array'
					then d.av -> 'other_products' else '[]'::jsonb end) o where coalesce(o ->> 'enabled', 'true') <> 'false') then 'attention'
			else 'healthy' end
		where d.id = $1`, deviceID, defenderAlerts, m.avReportExpected(deviceID, time.Now())); err != nil {
		slog.Warn("work out a device's health", "device", deviceID, "err", err)
	}
}

// deviceLocation returns the device's time zone for schedule evaluation (UTC when unknown or not IANA).
func deviceLocation(tz *string) *time.Location {
	if tz == nil || *tz == "" {
		return time.UTC
	}
	if loc, err := time.LoadLocation(*tz); err == nil {
		return loc
	}
	return time.UTC
}
