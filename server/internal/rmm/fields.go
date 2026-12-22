package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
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

// scriptFieldsCap marks agents that give scripts the custom field values in a script job's `fields`
// (docs/agent-protocol.md section 3). Older ones ignore that key, and refuse a job that has the values among its
// `variables`, whose names may not start with KJ_.
const scriptFieldsCap = "script_fields"

// maxFieldsBytes bounds the field values of one job as they are encoded: an agent drops the connection at a frame
// over 4 MiB, of which the script itself may take 2.
const maxFieldsBytes = 1 << 20

const (
	noteOldAgent      = "This script ran without the custom fields it reads: the device's agent is too old to pass them on. Update the agent."
	noteFieldsMissing = "This script ran without these custom fields: "
)

// withFields adds custom field values to a script job's payload, under a key of their own. They are added when the
// job is sent, so they are current and secrets are never stored with the job. supported says whether the agent passes
// them on (scriptFieldsCap); the values are not sent to one that does not. The note is what the job's page says about
// fields the script does without, "" when there is nothing to say. A script that names a secret field whose value it
// would not get is an unsendable: like a secret variable, it must not run with an empty password or key.
func withFields(payload json.RawMessage, v fields.ScriptValues, supported bool) (out json.RawMessage, note string, err error) {
	var p map[string]json.RawMessage
	if len(v.Env)+len(v.Secret) == 0 || json.Unmarshal(payload, &p) != nil || p == nil {
		return payload, "", nil
	}
	var content string
	_ = json.Unmarshal(p["content"], &content)
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(v.Secret)) {
		readable := v.Secret[name]
		if supported && readable {
			continue
		}
		if namesVariable(content, name) {
			if !readable {
				return nil, "", unsendable("the value of the custom field " + name + " could not be read; enter it again on the device or client")
			}
			return nil, "", unsendable("the script reads the secret custom field " + name + ", and the device's agent is too old to pass it on; update the agent")
		}
		missing = append(missing, name+" (its value could not be read)")
	}
	readsFields := strings.Contains(strings.ToUpper(content), "KJ_")
	if !supported {
		if readsFields {
			note = noteOldAgent
		}
		return payload, note, nil
	}
	send, size := map[string]json.RawMessage{}, 0
	for _, name := range slices.Sorted(maps.Keys(v.Env)) {
		b, err := json.Marshal(v.Env[name])
		if err != nil {
			return nil, "", err
		}
		if size += len(name) + len(b); size > maxFieldsBytes {
			size -= len(name) + len(b)
			missing = append(missing, name+" (the fields together are too large)")
			continue
		}
		send[name] = b
	}
	if len(missing) > 0 && readsFields {
		note = noteFieldsMissing + strings.Join(missing, ", ") + "."
	}
	if p["fields"], err = json.Marshal(send); err != nil {
		return nil, "", err
	}
	out, err = json.Marshal(p)
	return out, note, err
}

// namesVariable reports whether a script's text has the variable's name as a whole word, whatever its case.
func namesVariable(content, name string) bool {
	content, name = strings.ToUpper(content), strings.ToUpper(name)
	word := func(i int) bool {
		return i >= 0 && i < len(content) && (content[i] == '_' || content[i] >= '0' && content[i] <= '9' || content[i] >= 'A' && content[i] <= 'Z')
	}
	for from := 0; ; {
		i := strings.Index(content[from:], name)
		if i < 0 {
			return false
		}
		if i += from; !word(i-1) && !word(i+len(name)) {
			return true
		}
		from = i + 1
	}
}

// fieldVariable is the name of a custom field's variable, as an agent reports it.
var fieldVariable = regexp.MustCompile(`^KJ_(CLIENT_)?FIELD_[A-Za-z0-9_]{1,100}$`)

// noteSkippedFields adds to a job's note the custom fields its agent could not give the script (`skipped_fields` in
// the result), when the script reads custom fields at all.
func (m *module) noteSkippedFields(ctx context.Context, jobID int64, result json.RawMessage) {
	var r struct {
		Skipped []struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		} `json:"skipped_fields"`
	}
	if len(result) == 0 || json.Unmarshal(result, &r) != nil {
		return
	}
	var names []string
	for _, s := range r.Skipped[:min(len(r.Skipped), 50)] {
		if fieldVariable.MatchString(s.Name) {
			names = append(names, s.Name+" ("+clipText(s.Reason, 100)+")")
		}
	}
	if len(names) == 0 {
		return
	}
	if _, err := m.a.DB.Exec(ctx, `update jobs set note = concat_ws(E'\n', note, $2::text)
		where id = $1 and payload->>'content' ilike '%kj\_%'`, jobID,
		noteFieldsMissing+strings.Join(names, ", ")+"."); err != nil {
		slog.Warn("note custom fields a script did not get", "job", jobID, "err", err)
	}
}

// afterScript applies a finished script's KJ-FIELD lines and, for a condition check, raises or resolves the alert.
func (m *module) afterScript(ctx context.Context, deviceID, jobID int64, source string, sourceRef *string, status string, exitCode *int) {
	var output, note string
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `select j.output, d.client_id, coalesce(j.note, '') from jobs j join devices d on d.id = j.device_id where j.id = $1`,
		jobID).Scan(&output, &clientID, &note); err != nil {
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
		m.onScriptCondition(ctx, deviceID, *sourceRef, status, exitCode, res.Output, note)
	}
	if res.DeviceChanged {
		m.evalConditions(ctx, deviceID, nil)
	}
}

// onScriptCondition raises or resolves a script condition's alert from a check's result. A run that did not
// finish (timed out, canceled, or never started) leaves the alert as it is. note is the job's: a check that ran without
// custom fields it reads may have judged wrongly, so its alert says so.
func (m *module) onScriptCondition(ctx context.Context, deviceID int64, ref, status string, exitCode *int, output, note string) {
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
		title := nonEmpty(c.Name, msg)
		if note != "" {
			msg += ". " + note
		}
		if !met {
			if c.autoReset() {
				m.resolveAlert(ctx, deviceID, ref, "The check passed: "+msg)
			}
			return
		}
		m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: ref, Kind: "script", Severity: c.Severity, Title: title,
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
