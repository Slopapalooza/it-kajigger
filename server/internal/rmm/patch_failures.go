package rmm

// Failed updates: which third-party packages an upgrade run failed to update, how often a failed update tries again,
// and what the Patch failed condition reports. The condition alerts for failed updates at or above the severity it
// names (params.min_severity, rated as a policy rates updates; third-party updates are unspecified), and its alert
// lists them.
//
// A failed update stays Failed, with its reason, until it installs, and the scheduled install runs keep trying it
// (installApproved) without a technician approving it again: every install window for its first everyWindowTries
// failures in a row, then less often (failedRetrySQL), down to once a week. Rejecting it stops the tries. A decision,
// an install, or a newer version of a third-party update starts the count over.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"strings"
	"unicode"
)

// defaultFailedSeverity is the lowest severity of a failed update that the Patch failed condition alerts for when the
// condition does not say: Important and Critical. Every failure was too much noise.
const defaultFailedSeverity = "important"

// everyWindowTries is how many installs of an update may fail in a row while the install windows still try it every
// time. Most failures clear on their own (the program was open, the download was turned away, a restart was pending);
// an installer that keeps failing then waits between tries (failedRetrySQL) instead of running every night.
const everyWindowTries = 3

// maxRetryWaitDays is the longest wait between tries of an update that keeps failing: it still tries once a week, so
// it installs once whatever blocks it is fixed, until a technician rejects it.
const maxRetryWaitDays = 7

// retrySlack comes off each wait, so an install window at the same time of day as the failed run, which ended some
// hours after its window opened, is not missed by those hours.
const retrySlack = "12 hours"

// failedRetrySQL is the assignments of an update statement that records one more failed install of a device_patches
// row: status failed, failed_tries one more, last_failed_at now, and retry_after, the earliest time a scheduled install
// run tries it again. retry_after is null (the next install window) for the first everyWindowTries failures; after the
// nth failure from there it is 2^(n-everyWindowTries+1) days away, at most maxRetryWaitDays: 2 days, 4, then a week.
// Expressions in a set list read the row's old values, so failed_tries + 1 is the new count.
var failedRetrySQL = fmt.Sprintf(`status = 'failed', failed_tries = failed_tries + 1, last_failed_at = now(),
	retry_after = case when failed_tries + 1 < %[1]d then null
		else now() + make_interval(days => least(%[2]d, power(2, least(failed_tries + 2 - %[1]d, 8)))::int) - interval '%[3]s' end`,
	everyWindowTries, maxRetryWaitDays, retrySlack)

// clearRetrySQL is the assignments that start an update's failed tries over: after a decision or an install.
const clearRetrySQL = `failed_tries = 0, last_failed_at = null, retry_after = null`

// chocoTooManyReason is the reason for a download Chocolatey's community repository turned away (choco_pacing.go).
const chocoTooManyReason = "Chocolatey's community repository turned the download away: too many downloads from this network in a short time (HTTP 429)."

var (
	// What choco prints for a package as it works through a run: "chocolatey not upgraded. An error occurred during
	// installation:" with the reason on the next, indented line.
	chocoNotUpgraded   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*) not upgraded\. (.*)$`)
	chocoNotUpgradedIn = regexp.MustCompile(`([A-Za-z0-9][A-Za-z0-9._-]*) not upgraded\. An error occurred`)
	chocoNotSuccessful = regexp.MustCompile(`^The upgrade of ([A-Za-z0-9][A-Za-z0-9._-]*) was NOT successful\.`)
	chocoDepFailed     = regexp.MustCompile(`^Failed to install ([A-Za-z0-9][A-Za-z0-9._-]*) because a previous dependency failed\.`)
)

// chocoFailureLine is one entry of the Failures list choco prints at the end of a run:
// " - zoom (exited 1603) - Error while running 'C:\ProgramData\chocolatey\lib\zoom\tools\chocolateyInstall.ps1'."
var chocoFailureLine = regexp.MustCompile(`^\s+-\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s+(?:\(exited (-?\d+)\)\s+)?-\s+(.*)$`)

// chocoFailures reads the packages choco failed, and why, from the lines under each "Failures" heading of its output
// (a job may run choco more than once: the agent first puts out-of-step packages back in step); a later list's entry
// for a package replaces an earlier one's. Keys are lower case.
func chocoFailures(output string) map[string]string {
	out := map[string]string{}
	inList := false
	for _, l := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) == "Failures" {
			inList = true
			continue
		}
		if !inList || strings.TrimSpace(l) == "" {
			continue
		}
		mm := chocoFailureLine.FindStringSubmatch(l)
		if mm == nil {
			if l[0] != ' ' && l[0] != '\t' {
				inList = false // the next part of the output; indented lines continue an entry ("See log for details.")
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

// The lines agent 0.1.39 and later write in a Chocolatey job (docs/agent-protocol.md, section 3). Chocolatey refuses
// to change anything while two installed packages are out of step; the agent then updates those two and runs choco
// again for the packages it refused, after chocoAgainLine and their names. When updating them fails, the job's error
// says so with chocoBlockedError and the pair (a replace's error has it after "installing <package> failed (").
const (
	chocoAgainLine    = "Running Chocolatey again for the packages it refused: "
	chocoBlockedError = "Chocolatey is blocked on this device: "
)

// chocoAppLine is what the agent writes for a package it looked at itself after Chocolatey failed it, which only says that
// the package's script failed: "Windows app package: imageglass: <reason>" (agent 0.1.46 and later) when it could not put
// the package's app in place for all users, or could not remove the program it replaces, and "Package problem: zoom:
// <reason>" for the file a package installs from (agent 0.1.47 and later) or for what Windows Installer's log says about
// the failure (agent 0.1.49 and later).
var chocoAppLine = regexp.MustCompile(`(?m)^(?:Windows app package|Package problem): ([A-Za-z0-9][A-Za-z0-9._-]*): ([^\r\n]+)`)

// What Chocolatey prints when a download's checksum is not the one the package names, and when Windows Installer cannot
// open a package's installer. The folder in the path names the package.
var (
	chocoChecksum    = regexp.MustCompile(`(?m)Checksum for '[^'\r\n]*[\\/]([A-Za-z0-9][A-Za-z0-9._-]*)[\\/][^'\\/\r\n]+[\\/][^'\\/\r\n]+' did not meet '`)
	chocoNoInstaller = regexp.MustCompile(`(?m)Running \[[^\r\n]*[\\/]lib[\\/]([A-Za-z0-9][A-Za-z0-9._-]*)[\\/][^\r\n]*\] was not successful\. Exit code was '1619'`)
)

const (
	chocoChecksumReason = "The file it downloads has changed since the package was made (its checksum is different). This usually means a newer " +
		"version is out and the package has not followed yet: the update works again once it has."
	chocoNoInstallerReason = "Windows Installer could not open the package's installer (1619). Usually the package is broken: its script looks for " +
		"a file the package does not contain. A new version of the package has to fix that."
)

// chocoAppProblems reads why packages of a Chocolatey run failed, keyed in lower case, where more is known than that their
// script failed: the agent's chocoAppLine reasons (the last one for a package counts), else what Chocolatey's output shows.
func chocoAppProblems(output string) map[string]string {
	out := map[string]string{}
	for _, mm := range chocoChecksum.FindAllStringSubmatch(output, -1) {
		out[strings.ToLower(mm[1])] = chocoChecksumReason
	}
	for _, mm := range chocoNoInstaller.FindAllStringSubmatch(output, -1) {
		out[strings.ToLower(mm[1])] = chocoNoInstallerReason
	}
	for _, mm := range chocoAppLine.FindAllStringSubmatch(output, -1) {
		reason := []rune(strings.TrimSpace(mm[2]))
		if len(reason) == 0 {
			continue
		}
		reason[0] = unicode.ToUpper(reason[0])
		out[strings.ToLower(mm[1])] = clipText(string(reason), 500)
	}
	return out
}

// chocoRun is the part of a Chocolatey job's output from one of the agent's chocoAgainLine lines to the next, and the
// packages that line names (none for the part before the first).
type chocoRun struct {
	again []string
	text  string
}

// chocoRuns splits a Chocolatey job's output at the agent's chocoAgainLine lines.
func chocoRuns(output string) []chocoRun {
	runs := []chocoRun{{}}
	var text strings.Builder
	for _, l := range strings.SplitAfter(output, "\n") {
		if names, ok := strings.CutPrefix(strings.TrimRight(l, "\r\n"), chocoAgainLine); ok {
			runs[len(runs)-1].text = text.String()
			text.Reset()
			var again []string
			for _, n := range strings.Split(names, ",") {
				if n = strings.TrimSpace(n); n != "" {
					again = append(again, strings.ToLower(n))
				}
			}
			runs = append(runs, chocoRun{again: again})
			continue
		}
		text.WriteString(l)
	}
	runs[len(runs)-1].text = text.String()
	return runs
}

// chocoLastRun is the output of the last time the agent ran choco for a job's packages (all of it, unless the agent
// ran choco again for packages it refused).
func chocoLastRun(output string) string {
	runs := chocoRuns(output)
	return runs[len(runs)-1].text
}

// chocoUpgradeFailures reads the packages a software_upgrade job failed, and why, keyed in lower case: what each choco
// run of it says (chocoRunFailures), where a package the agent ran choco again for counts by what the later run says.
func chocoUpgradeFailures(output string) map[string]string {
	runs := chocoRuns(output)
	out := chocoRunFailures(runs[0].text)
	for _, run := range runs[1:] {
		for _, pkg := range run.again {
			delete(out, pkg)
		}
		maps.Copy(out, chocoRunFailures(run.text))
	}
	return out
}

// chocoRunFailures reads the packages a choco upgrade run failed, and why, keyed in lower case. It reads both the
// Failures list at the end and what choco says for each package as it goes: choco sometimes stops in the middle of a
// run (it once ended "Value cannot be null" after two failed downloads) and prints no list. A package choco said
// failed without a reason has an empty one. The reason is put in plain words where the output shows a common cause.
func chocoRunFailures(output string) map[string]string {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	plain := func(msg string) string {
		if reason, _ := chocoOutOfStep(msg); reason != "" {
			return reason
		}
		return clipText(msg, 500)
	}
	said := map[string]string{}
	start := 0 // where the part of the output about the current package starts
	for i, l := range lines {
		if strings.HasPrefix(l, "You have ") {
			start = i
		}
		if mm := chocoNotUpgraded.FindStringSubmatch(l); mm != nil {
			pkg := strings.ToLower(mm[1])
			if _, seen := said[pkg]; !seen {
				msg := strings.TrimSpace(mm[2])
				if strings.HasSuffix(msg, ":") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], " ") {
					if next := strings.TrimSpace(lines[i+1]); next != "" {
						msg = next
					}
				}
				if chocoTooMany.MatchString(strings.Join(lines[start:i], "\n")) {
					msg = chocoTooManyReason
				}
				said[pkg] = plain(msg)
			}
			start = i + 1
			continue
		}
		if mm := chocoDepFailed.FindStringSubmatch(l); mm != nil {
			if pkg := strings.ToLower(mm[1]); said[pkg] == "" {
				said[pkg] = strings.TrimSpace(l)
			}
			continue
		}
		if mm := chocoNotSuccessful.FindStringSubmatch(l); mm != nil {
			if pkg := strings.ToLower(mm[1]); !hasKey(said, pkg) {
				said[pkg] = ""
			}
		}
	}
	out := make(map[string]string, len(said))
	for pkg, msg := range said {
		out[pkg] = msg
	}
	for pkg, msg := range chocoFailures(output) {
		// The list repeats the first line ("Exit code 1: x not upgraded. An error occurred during installation:");
		// what choco said for that package as it went has the reason.
		if mm := chocoNotUpgradedIn.FindStringSubmatch(msg); mm != nil && said[strings.ToLower(mm[1])] != "" {
			out[pkg] = said[strings.ToLower(mm[1])]
			continue
		}
		out[pkg] = plain(msg)
	}
	maps.Copy(out, chocoAppProblems(output))
	return out
}

func hasKey(m map[string]string, k string) bool {
	_, ok := m[k]
	return ok
}

// applySoftwareResults records a failed third-party upgrade run on the device's updates. choco updates every package of
// the run in one go and fails the run when any one fails, so only the packages it says failed are marked failed, with
// its reason; the others updated (the inventory the agent sends after the run marks them installed) or were never
// reached and go in the next run. When it names none of the run's packages (a timeout, or output cut short), every
// package of the run is marked failed. Each failure counts one of the update's tries (failedRetrySQL).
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
	failures := chocoUpgradeFailures(output)
	if jobErr != nil && strings.Contains(*jobErr, chocoBlockedError) {
		// The agent tried what the out-of-step reason advises (updating the package) and it failed: its error says so.
		for pkg, msg := range failures {
			if strings.HasPrefix(msg, chocoOutOfStepPrefix) {
				failures[pkg] = clipText(*jobErr, 500)
			}
		}
	}
	if jobErr != nil {
		blameChocoProxy(failures, *jobErr)
	}
	fallback := "The update run failed"
	switch {
	case status == "timeout":
		fallback = "The update run timed out"
	case chocoDamaged(output) != "":
		fallback = chocoDamaged(output)
	case jobErr != nil && *jobErr != "":
		fallback += ": " + *jobErr
	case exit != nil:
		fallback += fmt.Sprintf(" (exit code %d)", *exit)
	}
	namesAny := false
	for _, pkg := range p.Packages {
		namesAny = namesAny || hasKey(failures, strings.ToLower(pkg))
	}
	marked := 0
	for _, pkg := range p.Packages {
		msg, named := failures[strings.ToLower(pkg)]
		if namesAny && !named {
			continue // choco names its failures; this one updated, or waits for the next run
		}
		if msg == "" {
			msg = fallback
		}
		// An approved update, or a failed one a scheduled run tried again.
		tag, err := m.a.DB.Exec(ctx, `update device_patches set `+failedRetrySQL+`, error = $3, updated_at = now()
			where device_id = $1 and kind = 'software' and lower(update_id) = lower($2) and status in ('approved','failed')`, deviceID, pkg, msg)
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
	rows, err := m.a.DB.Query(ctx, `select id, kind, update_id, coalesce(kb, ''), title, rated_severity, coalesce(error, '')
		from device_patches where device_id = $1 and status = 'failed' order by title, id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	floor := patchSeverityRank[min]
	var out []failedUpdate
	for rows.Next() {
		var f failedUpdate
		if err := rows.Scan(&f.ID, &f.Kind, &f.UpdateID, &f.KB, &f.Title, &f.Severity, &f.Error); err != nil {
			return nil, err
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
