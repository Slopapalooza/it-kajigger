package rmm

// Failed Chocolatey installs and uninstalls (docs/api/rmm.md, "Software inventory"). A package's last install (or
// uninstall) job on a device that failed, in the last two weeks, while the package is still missing (or still there),
// is a failure. Failures show on the device's Software tab and in Software inventory, with the reason in words; they
// raise no alert, so a policy package that fails on many devices is one list, not an alert per device.

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// softwareFailureDays is how long a failure is listed when nothing tries the package again.
const softwareFailureDays = 14

type swFailure struct {
	DeviceID   int64     `json:"device_id"`
	DeviceName string    `json:"device_name"`
	ClientID   int64     `json:"client_id"`
	ClientName string    `json:"client_name"`
	Online     bool      `json:"online"`
	Action     string    `json:"action"` // install | uninstall
	Package    string    `json:"package"`
	Version    *string   `json:"version"`
	Name       string    `json:"name"` // what the policy or technician called it ("Notepad++")
	Reason     string    `json:"reason"`
	FailedAt   time.Time `json:"failed_at"`
	JobID      int64     `json:"job_id"`
	Source     string    `json:"source"` // policy | manual
}

var (
	chocoFoundAt   = regexp.MustCompile(`'choco' was found at '([^'\r\n]{1,300})'`)
	chocoTooMany   = regexp.MustCompile(`\b429\b[^\r\n]*Too Many Requests`)
	jobVerbPrefix  = regexp.MustCompile(`^(Install|Uninstall) `)
	chocoNotFoundE = "Chocolatey was installed but its executable was not found"
)

// chocoOwnCopyAgent is the first agent that installs its own Chocolatey when another product's copy is in PATH (the
// installer then no longer sees that copy; docs/agent-protocol.md, section 3).
const chocoOwnCopyAgent = "0.1.36"

// softwareFailureReason says why a Chocolatey install or uninstall failed, in words where the output shows a cause
// people meet often, else the package's line under Chocolatey's "Failures", else the job's error. agentVersion is
// the device's agent, which decides what to do about another product's copy of Chocolatey.
func softwareFailureReason(pkg, status, jobErr, output, agentVersion string) string {
	switch {
	case chocoTooMany.MatchString(output):
		return "Chocolatey's community repository turned the download away: too many downloads from this network in a short time (HTTP 429)."
	case strings.Contains(output, "An existing Chocolatey installation was detected") || strings.HasPrefix(jobErr, chocoNotFoundE):
		where := ""
		if m := chocoFoundAt.FindStringSubmatch(output); m != nil {
			where = " (" + m[1] + ")"
		}
		reason := "Chocolatey could not be installed: its installer found another product's copy of Chocolatey on this device" + where + " and stopped."
		if cmpVersion(agentVersion, chocoOwnCopyAgent) < 0 {
			reason += " Agent " + chocoOwnCopyAgent + " and later installs IT-Kajigger's own Chocolatey next to it: update this device's agent."
		}
		return reason
	case status == "timeout":
		return "It ran longer than its time limit and was stopped."
	}
	if f := chocoFailures(output)[strings.ToLower(pkg)]; f != "" {
		return f
	}
	if jobErr != "" {
		return clipText(jobErr, 500)
	}
	return "The job failed without saying why."
}

// softwareFailures lists the failures on the devices in scope (one client, one device, or all the technician may
// see), by package name, then device.
func (m *module) softwareFailures(ctx context.Context, clientID, deviceID int64, clients []int64) ([]swFailure, error) {
	rows, err := m.a.DB.Query(ctx, `with last as (
			select distinct on (j.device_id, lower(j.payload->>'package'), j.kind)
				j.id, j.device_id, j.kind, lower(j.payload->>'package') as package, nullif(j.payload->>'version', '') as version, j.name,
				j.status, coalesce(j.error, '') as error, coalesce(j.finished_at, j.created_at) as at, j.source, right(j.output, 20000) as output
			from jobs j join devices d on d.id = j.device_id
			where j.kind in ('software_install', 'software_uninstall') and j.status in ('success', 'failed', 'timeout')
				and j.payload ? 'package' and j.created_at > now() - make_interval(days => $4)
				and d.approval = 'approved' and ($1 = 0 or d.client_id = $1) and ($2 = 0 or d.id = $2)
				and ($3::bigint[] is null or d.client_id = any($3))
			order by j.device_id, lower(j.payload->>'package'), j.kind, j.id desc)
		select l.id, l.device_id, coalesce(d.display_name, d.hostname), d.client_id, coalesce(c.name, ''), l.kind, l.package, l.version,
			l.name, l.status, l.error, l.at, l.source, l.output, coalesce(d.agent_version, '')
		from last l join devices d on d.id = l.device_id left join clients c on c.id = d.client_id
		where l.status <> 'success'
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
		if err := rows.Scan(&f.JobID, &f.DeviceID, &f.DeviceName, &f.ClientID, &f.ClientName, &kind, &f.Package, &f.Version,
			&f.Name, &status, &jobErr, &f.FailedAt, &f.Source, &output, &agentVersion); err != nil {
			return nil, err
		}
		f.Action = strings.TrimPrefix(kind, "software_")
		f.Name = jobVerbPrefix.ReplaceAllString(f.Name, "")
		f.Reason = softwareFailureReason(f.Package, status, jobErr, output, agentVersion)
		f.Online = m.hub.online(f.DeviceID)
		out = append(out, f)
	}
	return out, rows.Err()
}

// GET /rmm/software/failures?client_id=&device_id=: failed Chocolatey installs and uninstalls.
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
