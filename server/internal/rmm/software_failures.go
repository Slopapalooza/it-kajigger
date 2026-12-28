package rmm

// Failed Chocolatey installs, uninstalls, and replacements (docs/api/rmm.md, "Software inventory"). A package's last
// install or replace (or uninstall) job on a device that failed, in the last two weeks, while the package is still
// missing (or still there), is a failure, until someone clears it. Failures show on the device's Software tab and in
// Software inventory, with the reason in words; they raise no alert, so a policy package that fails on many devices
// is one list, not an alert per device. A failed replace matters most: the programs it removed are gone, and the
// failure is the only trace of the app on the device.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// softwareFailureDays is how long a failure is listed when nothing tries the package again.
const softwareFailureDays = 14

// softwareReasonMax is the longest job error shown as a reason. Why an existing Chocolatey is not used comes with the
// commands that repair it, which are worth nothing cut short.
const softwareReasonMax = 1000

type swFailure struct {
	DeviceID   int64     `json:"device_id"`
	DeviceName string    `json:"device_name"`
	ClientID   int64     `json:"client_id"`
	ClientName string    `json:"client_name"`
	Online     bool      `json:"online"`
	Action     string    `json:"action"` // install | uninstall | replace
	Package    string    `json:"package"`
	Version    *string   `json:"version"`
	Name       string    `json:"name"` // what the policy or technician called it ("Notepad++")
	Reason     string    `json:"reason"`
	FailedAt   time.Time `json:"failed_at"`
	JobID      int64     `json:"job_id"`
	Source     string    `json:"source"` // policy | manual
	// A replace: the programs it removed before the install failed.
	Removed []string `json:"removed"`
	// Chocolatey refused because two of its packages on the device are out of step: updating this one fixes it.
	FixPackage *string `json:"fix_package"`
}

var (
	chocoFoundAt   = regexp.MustCompile(`'choco' was found at '([^'\r\n]{1,300})'`)
	chocoTooMany   = regexp.MustCompile(`\b429\b[^\r\n]*Too Many Requests`)
	jobVerbPrefix  = regexp.MustCompile(`^(Install|Uninstall) `)
	chocoNotFoundE = "Chocolatey was installed but its executable was not found"
	// NuGet's words when an installed package's exact dependency no longer matches the installed dependency, for
	// example: 'notepadplusplus.install 8.9.7' is not compatible with 'notepadplusplus 8.8.9 constraint:
	// notepadplusplus.install (= 8.8.9)'. Chocolatey then installs nothing on the device.
	chocoOutOfStepRe = regexp.MustCompile(`'([A-Za-z0-9._-]+) ([^'\s]+)' is not compatible with '([A-Za-z0-9._-]+) ([^'\s]+) constraint: ([A-Za-z0-9._-]+) \(([^)]{1,60})\)'`)
)

// chocoOutOfStepPrefix starts the reason chocoOutOfStep gives.
const chocoOutOfStepPrefix = "Chocolatey's packages on this device are out of step: "

// chocoOutOfStep finds Chocolatey refusing to change anything because two installed packages are out of step, and
// says so with the package whose update fixes it (the one whose constraint the other no longer meets).
func chocoOutOfStep(output string) (reason, fix string) {
	mm := chocoOutOfStepRe.FindStringSubmatch(output)
	if mm == nil {
		return "", ""
	}
	dep, depVersion, parent, parentVersion, constraint := mm[1], mm[2], mm[3], mm[4], strings.TrimSpace(mm[6])
	needs := dep + " (" + constraint + ")"
	if v, ok := strings.CutPrefix(constraint, "= "); ok {
		needs = dep + " " + v
	}
	return fmt.Sprintf(chocoOutOfStepPrefix+"%s %s requires %s, but %s %s is installed, "+
		"and Chocolatey installs nothing until that is fixed. Updating %s usually fixes it; then try again.",
		parent, parentVersion, needs, dep, depVersion, parent), parent
}

// chocoDamagedRe matches Chocolatey stopping at a package file in its own folder that it cannot read. It then does nothing
// on the device, whichever package the job is about, and prints no list of failures.
var chocoDamagedRe = regexp.MustCompile(`[\\/]lib[\\/]([A-Za-z0-9][A-Za-z0-9._-]*)[\\/][^'\\/\r\n]+\.nupkg' is not a valid nupkg file`)

// chocoDamaged says so with the package whose file it is; empty when the output shows nothing of the kind.
func chocoDamaged(output string) string {
	mm := chocoDamagedRe.FindStringSubmatch(output)
	if mm == nil {
		return ""
	}
	return "Chocolatey's package file of " + mm[1] + " on this device is damaged, and Chocolatey installs and updates nothing until " +
		"that is repaired. The agent repairs it by itself from version 0.1.49: update the agent, then try again."
}

// chocoOwnCopyAgent is the first agent that installs its own Chocolatey when another product's copy is in PATH (the
// installer then no longer sees that copy; docs/agent-protocol.md, section 3).
const chocoOwnCopyAgent = "0.1.36"

// softwareFailureReason says why a Chocolatey install or uninstall failed, in words where the output shows a cause
// people meet often, else the package's line under Chocolatey's "Failures", else the job's error. agentVersion is
// the device's agent, which decides what to do about another product's copy of Chocolatey.
func softwareFailureReason(pkg, status, jobErr, output, agentVersion string) string {
	output = chocoLastRun(output)
	switch {
	case chocoTooMany.MatchString(output):
		return chocoTooManyReason
	case strings.Contains(output, "An existing Chocolatey installation was detected") || strings.HasPrefix(jobErr, chocoNotFoundE):
		where := ""
		if m := chocoFoundAt.FindStringSubmatch(output); m != nil {
			where = " (" + m[1] + ")"
		}
		reason := "Chocolatey could not be installed: its installer found another product's copy of Chocolatey on this device" + where + " and stopped."
		if cmpVersion(agentVersion, chocoOwnCopyAgent) < 0 {
			reason += " Update this device's agent: from " + chocoOwnCopyAgent + " it installs IT-Kajigger's own Chocolatey beside the other copy."
		}
		return reason
	case status == "timeout":
		return "It ran longer than its time limit and was stopped."
	case strings.Contains(jobErr, chocoBlockedError):
		return clipText(jobErr, softwareReasonMax) // the agent could not put out-of-step packages back in step: it says which
	case strings.Contains(jobErr, chocoProxyError):
		return clipText(jobErr, softwareReasonMax) // Chocolatey got nowhere with the policy's proxy: the agent says why
	}
	if reason := chocoAppProblems(output)[strings.ToLower(pkg)]; reason != "" {
		return reason
	}
	if reason, _ := chocoOutOfStep(output); reason != "" {
		return reason
	}
	if reason := chocoDamaged(output); reason != "" {
		return reason
	}
	if f := chocoFailures(output)[strings.ToLower(pkg)]; f != "" {
		return f
	}
	if jobErr != "" {
		return clipText(jobErr, softwareReasonMax)
	}
	return "The job failed without saying why."
}

// softwareFailures lists the failures on the devices in scope (one client, one device, or all the technician may
// see), by package name, then device. An install and a replace of the same package are one thing to get right: the
// later of the two decides.
func (m *module) softwareFailures(ctx context.Context, clientID, deviceID int64, clients []int64) ([]swFailure, error) {
	rows, err := m.a.DB.Query(ctx, `with last as (
			select distinct on (j.device_id, lower(j.payload->>'package'), j.kind = 'software_uninstall')
				j.id, j.device_id, j.kind, lower(j.payload->>'package') as package, nullif(j.payload->>'version', '') as version, j.name,
				j.status, coalesce(j.error, '') as error, coalesce(j.finished_at, j.created_at) as at, j.source, right(j.output, 20000) as output,
				j.payload -> 'remove' as remove, j.failure_cleared_at
			from jobs j join devices d on d.id = j.device_id
			where j.kind in ('software_install', 'software_uninstall', 'software_replace') and j.status in ('success', 'failed', 'timeout')
				and j.payload ? 'package' and j.created_at > now() - make_interval(days => $4)
				and d.approval = 'approved' and ($1 = 0 or d.client_id = $1) and ($2 = 0 or d.id = $2)
				and ($3::bigint[] is null or d.client_id = any($3))
			order by j.device_id, lower(j.payload->>'package'), j.kind = 'software_uninstall', j.id desc)
		select l.id, l.device_id, coalesce(d.display_name, d.hostname), d.client_id, coalesce(c.name, ''), l.kind, l.package, l.version,
			l.name, l.status, l.error, l.at, l.source, l.output, coalesce(d.agent_version, ''), l.remove
		from last l join devices d on d.id = l.device_id left join clients c on c.id = d.client_id
		where l.status <> 'success' and l.failure_cleared_at is null
			and exists (select 1 from device_software s where s.device_id = l.device_id and s.source = 'choco' and lower(s.package_id) = l.package)
				= (l.kind = 'software_uninstall')
		order by lower(l.name), lower(coalesce(d.display_name, d.hostname))`, clientID, deviceID, clients, softwareFailureDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []swFailure{}
	for rows.Next() {
		var f swFailure
		var kind, status, jobErr, output, agentVersion string
		var remove []byte
		if err := rows.Scan(&f.JobID, &f.DeviceID, &f.DeviceName, &f.ClientID, &f.ClientName, &kind, &f.Package, &f.Version,
			&f.Name, &status, &jobErr, &f.FailedAt, &f.Source, &output, &agentVersion, &remove); err != nil {
			return nil, err
		}
		f.Action = strings.TrimPrefix(kind, "software_")
		f.Name = jobVerbPrefix.ReplaceAllString(f.Name, "")
		if f.Action == "replace" {
			var programs []swProgram
			_ = json.Unmarshal(remove, &programs)
			f.Removed = make([]string, 0, len(programs))
			for _, p := range programs {
				// "WinSCP 5.11.1", not "WinSCP 5.11.1 5.11.1": many programs put their version in their name.
				label := p.label()
				if p.Version != nil && strings.HasSuffix(p.Name, " "+*p.Version) {
					label = p.Name
				}
				f.Removed = append(f.Removed, label)
			}
			f.Name = replacedAppName(programs, f.Package)
		}
		f.Reason = softwareFailureReason(f.Package, status, jobErr, output, agentVersion)
		// Offered where updating that package was not tried: agents from 0.1.39 try it themselves.
		if _, fix := chocoOutOfStep(chocoLastRun(output)); fix != "" && !strings.Contains(jobErr, chocoBlockedError) {
			f.FixPackage = &fix
		}
		f.Online = m.hub.online(f.DeviceID)
		out = append(out, f)
	}
	return out, rows.Err()
}

// replacedAppName names the app a replace was for by the first program it removed, without its version ("WinSCP"
// for "WinSCP 5.11.1"), else by the package.
func replacedAppName(removed []swProgram, pkg string) string {
	if len(removed) == 0 {
		return pkg
	}
	name := strings.TrimSpace(removed[0].Name)
	if v := removed[0].Version; v != nil && *v != "" {
		if base, ok := strings.CutSuffix(name, " "+*v); ok && strings.TrimSpace(base) != "" {
			name = strings.TrimSpace(base)
		}
	}
	return name
}

// POST /rmm/devices/{id}/software/failures/clear {job_id}: takes a failed install, uninstall, or replace off the
// device's Software tab and Software inventory. The job stays in the job history; a later try that fails is listed
// again.
func (m *module) clearSoftwareFailure(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		JobID int64 `json:"job_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.JobID <= 0 {
		return httpx.BadRequest("job_id is required")
	}
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	var by *int64 // an API key acts as no user
	if u := auth.From(ctx); u != nil && u.ID > 0 {
		by = &u.ID
	}
	var name string
	err = m.a.DB.QueryRow(ctx, `update jobs set failure_cleared_at = now(), failure_cleared_by = $3
		where id = $1 and device_id = $2 and kind in ('software_install', 'software_uninstall', 'software_replace')
			and status in ('failed', 'timeout') and failure_cleared_at is null
		returning name`, in.JobID, id, by).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("failed software job")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "device", id, dev.ClientID, fmt.Sprintf("Cleared a failed software job from the Software list of %s: %s", dev.Name, name))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// GET /rmm/software/failures?client_id=&device_id=: failed Chocolatey installs, uninstalls, and replacements.
func (m *module) listSoftwareFailures(w http.ResponseWriter, r *http.Request) error {
	clientID, _ := httpx.QInt64(r, "client_id")
	deviceID, _ := httpx.QInt64(r, "device_id")
	items, err := m.softwareFailures(r.Context(), clientID, deviceID, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// resolveOldSoftwareAlerts resolves the alerts failed Chocolatey jobs raised before failures were listed instead:
// one per failed upgrade run, and one per failed policy install or uninstall.
func (m *module) resolveOldSoftwareAlerts(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select device_id, condition_key from alerts
		where status <> 'resolved' and kind = 'software_failed' and condition_key like 'software:%' and device_id is not null`)
	if err != nil {
		slog.Warn("old software alerts", "err", err)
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
		note := "Failed installs and uninstalls are now listed on the device's Software tab and in Software inventory instead of raising an alert each."
		if strings.HasPrefix(k.key, "software:software_upgrade:") {
			note = "Failed updates now alert through the policy's Patch failed condition, which lists them; this device's failed updates are on its Patching tab."
		}
		m.resolveAlert(ctx, k.device, k.key, note)
	}
}
