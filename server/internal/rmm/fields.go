package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
)

// Custom fields on devices: the value endpoints, the variables scripts read, the KJ-FIELD lines scripts print,
// and script conditions (a check script on a schedule whose result raises or resolves an alert).

// deviceClient returns the device's client, or not found.
func (m *module) deviceClient(ctx context.Context, id int64) (int64, error) {
	var clientID int64
	err := m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, id).Scan(&clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, httpx.NotFound("device")
	}
	return clientID, err
}

// fieldsChanged checks the device's conditions again after a technician changed its custom fields.
func (m *module) fieldsChanged(ctx context.Context, deviceID int64) {
	m.evalConditions(ctx, deviceID, nil)
	m.recomputeHealth(ctx, deviceID)
}

// withFieldEnv adds custom field values to a script job's variables; the script's own variables win. The values
// are added when the job is sent, so they are current and secrets are never stored with the job.
func withFieldEnv(payload json.RawMessage, env map[string]string) json.RawMessage {
	var p map[string]json.RawMessage
	if len(env) == 0 || json.Unmarshal(payload, &p) != nil || p == nil {
		return payload
	}
	vars := map[string]string{}
	if raw, ok := p["variables"]; ok {
		_ = json.Unmarshal(raw, &vars)
	}
	for k, v := range env {
		if _, set := vars[k]; !set {
			vars[k] = v
		}
	}
	b, err := json.Marshal(vars)
	if err != nil {
		return payload
	}
	p["variables"] = b
	out, err := json.Marshal(p)
	if err != nil {
		return payload
	}
	return out
}

// afterScript applies a finished script's KJ-FIELD lines and, for a condition check, raises or resolves the alert.
func (m *module) afterScript(ctx context.Context, deviceID, jobID int64, source string, sourceRef *string, status string, exitCode *int) {
	var output string
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `select j.output, d.client_id from jobs j join devices d on d.id = j.device_id where j.id = $1`,
		jobID).Scan(&output, &clientID); err != nil {
		return
	}
	res, err := fields.ApplyOutput(ctx, m.a, deviceID, clientID, jobID, output)
	if err != nil {
		slog.Warn("apply custom fields from a script", "job", jobID, "err", err)
	}
	// Secret field values the script printed are not kept in the stored output (review A2-33).
	if masked, changed, err := fields.MaskSecrets(ctx, m.a, deviceID, res.Output); err != nil {
		slog.Warn("mask secret custom fields in a script's output", "job", jobID, "err", err)
	} else if changed {
		res.Output, res.Masked = masked, true
	}
	if res.Masked {
		_, _ = m.a.DB.Exec(ctx, `update jobs set output = $2 where id = $1`, jobID, res.Output)
	}
	// A list run only lists the product's jobs: its results are set aside (backup_jobs.go).
	listRun := source == "system" && sourceRef != nil && strings.HasPrefix(*sourceRef, listRefPrefix)
	stored, backupProblems := 0, []string(nil)
	if !listRun {
		stored, backupProblems = m.applyBackupLines(ctx, deviceID, res.Output)
	}
	if problems := append(backupProblems, m.storeBackupJobLists(ctx, deviceID, res.Output)...); len(problems) > 0 {
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "backup.report_problem", Severity: "warning",
			Message: "Backup report lines were not stored (" + strings.Join(problems, "; ") + ")", Data: map[string]any{"job_id": jobID}})
	}
	if source == "system" && sourceRef != nil && strings.HasPrefix(*sourceRef, collectionRefPrefix) {
		m.afterBackupCollection(ctx, deviceID, strings.TrimPrefix(*sourceRef, collectionRefPrefix), stored, backupProblems, status, res.Output)
	}
	if len(res.Changed) > 0 || len(res.Problems) > 0 {
		sev, msg := "info", "Script set custom fields: "+strings.Join(res.Changed, ", ")
		if len(res.Changed) == 0 {
			msg = "Script custom field lines were not applied"
		}
		if len(res.Problems) > 0 {
			sev = "warning"
			msg += " (" + strings.Join(res.Problems, "; ") + ")"
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "fields.updated", Severity: sev, Message: msg,
			Data: map[string]any{"job_id": jobID, "changed": res.Changed, "problems": res.Problems}})
	}
	if source == "condition" && sourceRef != nil && !strings.HasPrefix(*sourceRef, remediationRef) {
		m.onScriptCondition(ctx, deviceID, *sourceRef, status, exitCode, res.Output)
	}
	if res.DeviceChanged {
		m.evalConditions(ctx, deviceID, nil)
	}
}

// onScriptCondition raises or resolves a script condition's alert from a check's result. A run that did not
// finish (timed out, canceled, or never started) leaves the alert as it is.
func (m *module) onScriptCondition(ctx context.Context, deviceID int64, ref, status string, exitCode *int, output string) {
	if exitCode == nil || status == "timeout" || status == "canceled" {
		return
	}
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return
	}
	for _, c := range ep.Cfg.Conditions {
		if "cond:"+c.ID != ref || c.Type != "script" || c.Disabled {
			continue
		}
		met, msg := scriptConditionMet(c, *exitCode, output)
		if !met {
			if c.autoReset() {
				m.resolveAlert(ctx, deviceID, ref, "The check passed: "+msg)
			}
			return
		}
		m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: ref, Kind: "script", Severity: c.Severity, Title: nonEmpty(c.Name, msg),
			Message: msg, Notify: c.notify(), CreateTicket: c.CreateTicket, RunScriptID: c.RunScriptID})
		return
	}
}

// scriptConditionMet applies a script condition's test to a check's exit code and output.
func scriptConditionMet(c Condition, exitCode int, output string) (bool, string) {
	met := false
	switch c.str("when", "exit_nonzero") {
	case "exit_code":
		if list, ok := c.Params["exit_codes"].([]any); ok {
			for _, v := range list {
				if n, ok := v.(float64); ok && int(n) == exitCode {
					met = true
				}
			}
		}
	case "output_contains", "output_missing":
		t := strings.ToLower(c.str("text", ""))
		has := t != "" && strings.Contains(strings.ToLower(output), t)
		met = t != "" && has == (c.str("when", "") == "output_contains")
	default:
		met = exitCode != 0
	}
	msg := fmt.Sprintf("The check script exited with code %d", exitCode)
	if last := lastOutputLine(output); last != "" {
		msg = fmt.Sprintf("%s (exit code %d)", last, exitCode)
	}
	return met, msg
}

// lastOutputLine is the last line of output that is not blank or a KJ- line (KJ-FIELD, KJ-BACKUP), at most 300 characters.
func lastOutputLine(output string) string {
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		up := strings.ToUpper(l)
		if l == "" || strings.HasPrefix(up, "KJ-") || l == "[output truncated]" {
			continue
		}
		if utf8.RuneCountInString(l) > 300 {
			l = string([]rune(l)[:300]) + "…"
		}
		return l
	}
	return ""
}

// validateFieldConditions checks the parameters of script and custom field conditions.
func validateFieldConditions(c Condition) error {
	name := nonEmpty(c.Name, c.ID)
	switch c.Type {
	case "script":
		if c.num("script_id", 0) <= 0 && !c.Disabled {
			return httpx.BadRequest("condition " + name + ": choose a check script")
		}
		if n := c.num("every_minutes", 60); n < 5 || n > 1440 {
			return httpx.BadRequest("condition " + name + ": run the check every 5 to 1440 minutes")
		}
		switch c.str("when", "exit_nonzero") {
		case "exit_nonzero":
		case "exit_code":
			if list, _ := c.Params["exit_codes"].([]any); len(list) == 0 {
				return httpx.BadRequest("condition " + name + ": list the exit codes that trigger it")
			}
		case "output_contains", "output_missing":
			if c.str("text", "") == "" {
				return httpx.BadRequest("condition " + name + ": enter the text to look for")
			}
		default:
			return httpx.BadRequest("condition " + name + ": unknown test " + c.str("when", ""))
		}
	case "custom_field":
		if c.str("field", "") == "" {
			return httpx.BadRequest("condition " + name + ": choose a custom field")
		}
		if !fields.Operators[c.str("operator", "")] {
			return httpx.BadRequest("condition " + name + ": unknown comparison " + c.str("operator", ""))
		}
	}
	return nil
}
