package rmm

// Updating agents automatically (docs/api/rmm.md, "Agent updates"). With the "agent_updates" setting's auto_rollout
// on, each platform's newest agent build starts its rollout on its own, as a technician would under Agent updates:
// when a server update brings it, when it is uploaded without a rollout, and when the setting is turned on. "pilot"
// offers it to 10% of devices for 24 hours, then to everyone; "all" to everyone at once. Failures pause it like any
// rollout. A version is started this way once: a rollout someone stopped stays stopped. Off (the default), a new build
// waits for a technician, and a banner says so.
//
// The same setting says whether failures pause a rollout, and after how many devices (pause_on_failures, max_failures;
// checkRolloutHealth in agentupdate.go).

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
	// defaultMaxFailures is how many failed devices pause a rollout unless the setting or the rollout says otherwise.
	defaultMaxFailures = 2
	maxMaxFailures     = 1000
)

// agentUpdateSettings is the "agent_updates" setting.
type agentUpdateSettings struct {
	AutoRollout string `json:"auto_rollout"` // off (or "") | pilot | all
	// Builds (version/os/arch) whose rollout was started automatically, so none is started twice.
	AutoStarted []string `json:"auto_started,omitempty"`
	// How many agent builds to keep per platform; older ones are deleted when nothing needs them
	// (agent_builds.go). Unset means defaultKeepBuilds; 0 keeps every build.
	KeepBuilds *int `json:"keep_builds,omitempty"`
	// Whether a rollout pauses itself (state halted) when devices fail to update. Unset means yes.
	PauseOnFailures *bool `json:"pause_on_failures,omitempty"`
	// How many failed devices pause a rollout that has no number of its own. Unset means defaultMaxFailures.
	MaxFailures *int `json:"max_failures,omitempty"`
}

func (s agentUpdateSettings) on() bool { return s.AutoRollout == "pilot" || s.AutoRollout == "all" }

func (s agentUpdateSettings) pauseOnFailures() bool {
	return s.PauseOnFailures == nil || *s.PauseOnFailures
}

func (s agentUpdateSettings) maxFailures() int {
	if s.MaxFailures == nil {
		return defaultMaxFailures
	}
	return *s.MaxFailures
}

// describePause is what failures do to a rollout, in words.
func (s agentUpdateSettings) describePause() string {
	if !s.pauseOnFailures() {
		return "no"
	}
	if s.maxFailures() == 1 {
		return "yes, after 1 failed device"
	}
	return fmt.Sprintf("yes, after %d failed devices", s.maxFailures())
}

// view is the setting as the API returns it, with the defaults filled in.
func (s agentUpdateSettings) view() map[string]any {
	return map[string]any{"auto_rollout": nonEmpty(s.AutoRollout, "off"), "keep_builds": s.keepBuilds(),
		"pause_on_failures": s.pauseOnFailures(), "max_failures": s.maxFailures()}
}

func validMaxFailures(n int) error {
	if n < 1 || n > maxMaxFailures {
		return httpx.BadRequest(fmt.Sprintf("the failure limit must be between 1 and %d", maxMaxFailures))
	}
	return nil
}

// failurePause reads whether failures pause rollouts, and after how many devices. Settings that cannot be read count
// as the defaults: pausing is the safe side.
func (m *module) failurePause(ctx context.Context) (on bool, limit int) {
	s, err := m.loadAgentUpdateSettings(ctx)
	if err != nil {
		slog.Error("agent update settings", "err", err)
		s = agentUpdateSettings{}
	}
	return s.pauseOnFailures(), s.maxFailures()
}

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
	httpx.OK(w, s.view())
	return nil
}

// PUT /rmm/agent-updates/settings {auto_rollout?: off | pilot | all, keep_builds?: 0 | 1-100, pause_on_failures?: bool,
// max_failures?: 1-1000}: admin. Turning automatic updates on starts the rollouts they would have started already; a
// lower keep_builds deletes the builds it no longer keeps right away. pause_on_failures and max_failures count from the
// next failed update on, also for running rollouts; a rollout that is paused or halted stays so until someone resumes it.
func (m *module) putAgentUpdateSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		AutoRollout     *string `json:"auto_rollout"`
		KeepBuilds      *int    `json:"keep_builds"`
		PauseOnFailures *bool   `json:"pause_on_failures"`
		MaxFailures     *int    `json:"max_failures"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.AutoRollout == nil && in.KeepBuilds == nil && in.PauseOnFailures == nil && in.MaxFailures == nil {
		return httpx.BadRequest("nothing to change: send auto_rollout, keep_builds, pause_on_failures, or max_failures")
	}
	if in.AutoRollout != nil && *in.AutoRollout != "off" && *in.AutoRollout != "pilot" && *in.AutoRollout != "all" {
		return httpx.BadRequest("auto_rollout must be off, pilot, or all")
	}
	if in.KeepBuilds != nil && (*in.KeepBuilds < 0 || *in.KeepBuilds > maxKeepBuilds) {
		return httpx.BadRequest(fmt.Sprintf("keep_builds must be 0 (keep every build) or 1 to %d", maxKeepBuilds))
	}
	if in.MaxFailures != nil {
		if err := validMaxFailures(*in.MaxFailures); err != nil {
			return err
		}
	}
	ctx := r.Context()
	s, err := m.loadAgentUpdateSettings(ctx)
	if err != nil {
		return err
	}
	if in.AutoRollout != nil {
		s.AutoRollout = *in.AutoRollout
	}
	if in.KeepBuilds != nil {
		s.KeepBuilds = in.KeepBuilds
	}
	if in.PauseOnFailures != nil {
		s.PauseOnFailures = in.PauseOnFailures
	}
	if in.MaxFailures != nil {
		s.MaxFailures = in.MaxFailures
	}
	if err := m.a.SetSetting(ctx, agentUpdateSettingKey, s); err != nil {
		return err
	}
	if in.AutoRollout != nil {
		summary := "Update agents automatically: off"
		if s.on() {
			summary = "Update agents automatically: " + describeAutoRollout(s.AutoRollout)
		}
		m.a.Audit(r, "update", "setting", agentUpdateSettingKey, 0, summary)
	}
	if in.KeepBuilds != nil {
		m.a.Audit(r, "update", "setting", agentUpdateSettingKey, 0, "Old agent builds: "+describeKeepBuilds(s.keepBuilds()))
	}
	if in.PauseOnFailures != nil || in.MaxFailures != nil {
		m.a.Audit(r, "update", "setting", agentUpdateSettingKey, 0, "Pause an agent rollout after failures: "+s.describePause())
	}
	started := m.autoRollout(ctx)
	if started == nil {
		started = []string{}
	}
	deleted := m.pruneOldBuilds(ctx)
	if deleted == nil {
		deleted = []string{}
	}
	out := s.view()
	out["started"], out["deleted"] = started, deleted
	httpx.OK(w, out)
	return nil
}
