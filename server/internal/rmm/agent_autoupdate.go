package rmm

// Updating agents automatically (docs/api/rmm.md, "Agent updates"). With the "agent_updates" setting's auto_rollout
// on, each platform's newest agent build starts its rollout on its own, as a technician would under Agent updates:
// when a server update brings it, when it is uploaded without a rollout, and when the setting is turned on. "pilot"
// offers it to 10% of devices for 24 hours, then to everyone; "all" to everyone at once. The failure limit stops it
// like any rollout. A version is started this way once: a rollout someone stopped stays stopped. Off (the default),
// a new build waits for a technician, and a banner says so.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

const (
	agentUpdateSettingKey = "agent_updates"
	autoPilotPercent      = 10
	autoPromoteHours      = 24
)

// agentUpdateSettings is the "agent_updates" setting.
type agentUpdateSettings struct {
	AutoRollout string `json:"auto_rollout"` // off (or "") | pilot | all
	// Builds (version/os/arch) whose rollout was started automatically, so none is started twice.
	AutoStarted []string `json:"auto_started,omitempty"`
}

func (s agentUpdateSettings) on() bool { return s.AutoRollout == "pilot" || s.AutoRollout == "all" }

func (m *module) loadAgentUpdateSettings(ctx context.Context) (agentUpdateSettings, error) {
	var s agentUpdateSettings
	_, err := m.a.GetSetting(ctx, agentUpdateSettingKey, &s)
	return s, err
}

// describeAutoRollout is how an automatic rollout goes, in words.
func describeAutoRollout(stage string) string {
	if stage == "all" {
		return "every device at once"
	}
	return fmt.Sprintf("%d%% of devices for %d hours, then every device", autoPilotPercent, autoPromoteHours)
}

// autoRollout starts the rollout of each platform's newest agent build that has none, when the setting asks for it,
// and returns the versions it started.
func (m *module) autoRollout(ctx context.Context) []string {
	s, err := m.loadAgentUpdateSettings(ctx)
	if err != nil {
		slog.Error("agent update settings", "err", err)
		return nil
	}
	if !s.on() {
		return nil
	}
	rows, err := m.a.DB.Query(ctx, `select r.version, r.os, r.arch, exists (select 1 from agent_rollouts o where o.version = r.version and o.os = r.os and o.arch = r.arch)
		from agent_releases r where r.component = 'agent' and r.active`)
	if err != nil {
		slog.Error("automatic agent rollout", "err", err)
		return nil
	}
	type build struct {
		version, os, arch string
		rolling           bool
	}
	newest := map[string]build{}
	for rows.Next() {
		var b build
		if err := rows.Scan(&b.version, &b.os, &b.arch, &b.rolling); err != nil {
			rows.Close()
			slog.Error("automatic agent rollout", "err", err)
			return nil
		}
		key := b.os + "/" + b.arch
		if cur, ok := newest[key]; !ok || cmpVersion(b.version, cur.version) > 0 {
			newest[key] = b
		}
	}
	rows.Close()
	var started []string
	for _, b := range newest {
		key := b.version + "/" + b.os + "/" + b.arch
		if b.rolling || slices.Contains(s.AutoStarted, key) {
			continue
		}
		in := rolloutInput{Version: b.version, OS: b.os, Arch: b.arch, Stage: s.AutoRollout}
		if in.Stage == "pilot" {
			percent, hours := autoPilotPercent, autoPromoteHours
			in.PilotPercent, in.AutoPromoteHours = &percent, &hours
		}
		id, err := m.startRollout(ctx, in, 0)
		if err != nil {
			slog.Error("automatic agent rollout", "version", b.version, "err", err)
			continue
		}
		s.AutoStarted = append(s.AutoStarted, key)
		if err := m.a.SetSetting(ctx, agentUpdateSettingKey, s); err != nil {
			slog.Error("agent update settings", "err", err)
		}
		msg := fmt.Sprintf("Started the rollout of agent %s on its own (Update agents automatically): %s.", b.version, describeAutoRollout(in.Stage))
		m.a.AuditAs(ctx, 0, "System", "create", "agent_rollout", fmt.Sprint(id), msg)
		m.a.LogActivity(ctx, app.Activity{Kind: "agent.rollout", Severity: "info", Message: msg})
		started = append(started, b.version)
	}
	slices.Sort(started)
	return started
}

// GET /rmm/agent-updates/settings
func (m *module) getAgentUpdateSettings(w http.ResponseWriter, r *http.Request) error {
	s, err := m.loadAgentUpdateSettings(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"auto_rollout": nonEmpty(s.AutoRollout, "off")})
	return nil
}

// PUT /rmm/agent-updates/settings {auto_rollout: off | pilot | all}: admin. Turning it on starts the rollouts it
// would have started already.
func (m *module) putAgentUpdateSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		AutoRollout string `json:"auto_rollout"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.AutoRollout != "off" && in.AutoRollout != "pilot" && in.AutoRollout != "all" {
		return httpx.BadRequest("auto_rollout must be off, pilot, or all")
	}
	ctx := r.Context()
	s, err := m.loadAgentUpdateSettings(ctx)
	if err != nil {
		return err
	}
	s.AutoRollout = in.AutoRollout
	if err := m.a.SetSetting(ctx, agentUpdateSettingKey, s); err != nil {
		return err
	}
	summary := "Update agents automatically: off"
	if s.on() {
		summary = "Update agents automatically: " + describeAutoRollout(s.AutoRollout)
	}
	m.a.Audit(r, "update", "setting", agentUpdateSettingKey, 0, summary)
	started := m.autoRollout(ctx)
	if started == nil {
		started = []string{}
	}
	httpx.OK(w, map[string]any{"auto_rollout": s.AutoRollout, "started": started})
	return nil
}
