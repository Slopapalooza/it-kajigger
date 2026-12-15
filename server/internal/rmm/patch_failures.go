package rmm

// Failed updates: which third-party packages an upgrade run failed to update, and what the Patch failed condition
// reports. The condition alerts for failed updates at or above the severity it names (params.min_severity, rated as a
// policy rates updates; third-party updates are unspecified), and its alert lists them.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// defaultFailedSeverity is the lowest severity of a failed update that the Patch failed condition alerts for when the
// condition does not say: Important and Critical. Every failure was too much noise.
const defaultFailedSeverity = "important"

// chocoFailureLine is one entry of the Failures list choco prints at the end of a run:
// " - zoom (exited 1603) - Error while running 'C:\ProgramData\chocolatey\lib\zoom\tools\chocolateyInstall.ps1'."
var chocoFailureLine = regexp.MustCompile(`^\s+-\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s+(?:\(exited (-?\d+)\)\s+)?-\s+(.*)$`)

// chocoFailures reads the packages a choco run failed, and why, from the lines under the last "Failures" heading of
// its output. Keys are lower case.
func chocoFailures(output string) map[string]string {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "Failures" {
			start = i + 1
		}
	}
	out := map[string]string{}
	if start < 0 {
		return out
	}
	for _, l := range lines[start:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		mm := chocoFailureLine.FindStringSubmatch(l)
		if mm == nil {
			if l[0] != ' ' && l[0] != '\t' {
				break // the next part of the output; indented lines continue an entry ("See log for details.")
			}
			continue
		}
		msg := strings.TrimSpace(mm[3])
		if mm[2] != "" {
			msg = "Exit code " + mm[2] + ": " + msg
		}
		out[strings.ToLower(mm[1])] = clipText(msg, 500)
	}
	return out
}

// applySoftwareResults records a failed third-party upgrade run on the device's updates. choco updates every package of
// the run in one go and fails the run when any one fails, so the packages it lists under Failures are marked failed
// with its reason. When the output names none (a timeout, or output cut short), every package of the run that still
// waits is marked failed; the inventory the agent sends after the run marks the ones that did update as installed.
func (m *module) applySoftwareResults(ctx context.Context, deviceID, jobID int64, status string, jobErr *string, payload json.RawMessage) {
	if status == "success" || status == "canceled" {
		return
	}
	var p struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(payload, &p) != nil || len(p.Packages) == 0 {
		return
	}
	var output string
	var exit *int
	if err := m.a.DB.QueryRow(ctx, `select coalesce(output, ''), exit_code from jobs where id = $1`, jobID).Scan(&output, &exit); err != nil {
		slog.Warn("software results", "job", jobID, "err", err)
		return
	}
	failures := chocoFailures(output)
	fallback := "The update run failed"
	switch {
	case status == "timeout":
		fallback = "The update run timed out"
	case jobErr != nil && *jobErr != "":
		fallback += ": " + *jobErr
	case exit != nil:
		fallback += fmt.Sprintf(" (exit code %d)", *exit)
	}
	marked := 0
	for _, pkg := range p.Packages {
		msg, named := failures[strings.ToLower(pkg)]
		if len(failures) > 0 && !named {
			continue // choco names its failures; this one updated
		}
		if !named {
			msg = fallback
		}
		tag, err := m.a.DB.Exec(ctx, `update device_patches set status = 'failed', error = $3, updated_at = now()
			where device_id = $1 and kind = 'software' and lower(update_id) = lower($2) and status = 'approved'`, deviceID, pkg, msg)
		if err != nil {
			slog.Warn("software results", "job", jobID, "err", err)
			return
		}
		marked += int(tag.RowsAffected())
	}
	if marked > 0 {
		_ = refreshPatchSummary(ctx, m.a.DB, []int64{deviceID})
		m.evalConditions(ctx, deviceID, nil)
	}
}

// failedUpdate is a failed update as the Patch failed alert lists it.
type failedUpdate struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	UpdateID string `json:"update_id"`
	KB       string `json:"kb,omitempty"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // as a policy rates it: unrated security updates count as important
	Error    string `json:"error,omitempty"`
}

// maxListedFailures is how many failed updates an alert lists; the message counts the rest.
const maxListedFailures = 25

// failedUpdatesAtOrAbove lists a device's failed updates rated at or above min, highest severity first.
func (m *module) failedUpdatesAtOrAbove(ctx context.Context, deviceID int64, min string) ([]failedUpdate, error) {
	rows, err := m.a.DB.Query(ctx, `select id, kind, update_id, coalesce(kb, ''), title, severity, coalesce(category, ''), coalesce(error, '')
		from device_patches where device_id = $1 and status = 'failed' order by title, id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	floor := patchSeverityRank[min]
	var out []failedUpdate
	for rows.Next() {
		var f failedUpdate
		var category string
		if err := rows.Scan(&f.ID, &f.Kind, &f.UpdateID, &f.KB, &f.Title, &f.Severity, &category, &f.Error); err != nil {
			return nil, err
		}
		if f.Kind == "os" {
			f.Severity = severityKey(&missingPatch{Kind: "os", Severity: f.Severity, Category: category})
		} else {
			f.Severity = "unspecified"
		}
		if patchSeverityRank[f.Severity] >= floor {
			out = append(out, f)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Highest severity first, then by title (stable: the query sorted by title).
	sorted := make([]failedUpdate, 0, len(out))
	for r := patchSeverityRank["critical"]; r >= 0; r-- {
		for _, f := range out {
			if patchSeverityRank[f.Severity] == r {
				sorted = append(sorted, f)
			}
		}
	}
	return sorted, nil
}

// failedUpdatesMessage is the Patch failed alert's message: how many failed, then one line per update with its reason.
func failedUpdatesMessage(list []failedUpdate) string {
	var b strings.Builder
	if len(list) == 1 {
		b.WriteString("1 update failed to install:")
	} else {
		fmt.Fprintf(&b, "%d updates failed to install:", len(list))
	}
	for i, f := range list {
		if i == maxListedFailures {
			fmt.Fprintf(&b, "\n- and %d more", len(list)-i)
			break
		}
		name := f.Title
		if f.KB != "" && !strings.Contains(strings.ToUpper(name), strings.ToUpper(f.KB)) {
			name += " (" + f.KB + ")"
		}
		b.WriteString("\n- " + name)
		if f.Error != "" {
			b.WriteString(": " + f.Error)
		}
	}
	return b.String()
}

// validFailedSeverity checks the Patch failed condition's min_severity.
func validFailedSeverity(c Condition) bool {
	v, ok := c.Params["min_severity"]
	if !ok || v == nil {
		return true
	}
	s, isText := v.(string)
	return isText && patchSeverities[s]
}

// resolveOldUpgradeAlerts resolves the alerts third-party upgrade runs used to raise for themselves ("Update 6
// application(s) failed"). Failed updates now alert through the Patch failed condition, which names them.
func (m *module) resolveOldUpgradeAlerts(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select device_id, condition_key from alerts
		where status <> 'resolved' and kind = 'software_failed' and condition_key like 'software:software_upgrade:%' and device_id is not null`)
	if err != nil {
		slog.Warn("old upgrade alerts", "err", err)
		return
	}
	type key struct {
		device int64
		key    string
	}
	var open []key
	for rows.Next() {
		var k key
		if rows.Scan(&k.device, &k.key) == nil {
			open = append(open, k)
		}
	}
	rows.Close()
	for _, k := range open {
		m.resolveAlert(ctx, k.device, k.key, "Failed updates now alert through the policy's Patch failed condition, which lists them; this device's failed updates are on its Patches tab.")
	}
}
