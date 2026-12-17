package rmm

// Pacing Chocolatey jobs (docs/api/rmm.md, "Jobs"). Chocolatey's community repository turns downloads away (HTTP 429,
// Too Many Requests) when many come from one address in a short time, as they do when every device behind one
// office's internet line installs or scans at once. A job that reaches the repository therefore takes the next free
// slot of its device's line: the first runs at once, each later one 30 seconds after the one before (2 minutes when
// that line was turned away in the last 2 hours), plus a few random seconds. The more devices share a line, the
// longer it is. A held job waits queued with not_before set; the workers send it when its time comes (dispatchHeld).
//
// A device's line is its public address, the one its agent connects from (recorded at each connection,
// publicAddress). A device whose agent connects from a private address (on the server's own network, or through a
// proxy the server does not trust) has none known, and shares one line with its client's other such devices.

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// chocoPacedKinds are the jobs that reach the Chocolatey repository: installs, upgrades, replaces, and update scans
// (`choco outdated` asks it about every installed package). Uninstalling does not.
var chocoPacedKinds = []string{"software_install", "software_upgrade", "software_replace", "patch_scan"}

const (
	chocoSpacing     = 30 * time.Second
	chocoSpacingSlow = 2 * time.Minute
	chocoJitter      = 10 * time.Second
)

func chocoPaced(kind string) bool {
	for _, k := range chocoPacedKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// chocoLine is the SQL for the line of a device d (see above): its public address, else its client's line.
const chocoLine = `coalesce(nullif(d.public_ip, ''), 'client:' || d.client_id::text)`

// carrierNAT is the shared address space (RFC 6598) an internet provider puts in front of its customers.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// publicAddress is addr when it is a public internet address, else "": loopback, private (RFC 1918, unique local),
// carrier-grade NAT, link-local, and malformed addresses say nothing about which internet line a device is behind.
func publicAddress(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip) {
		return ""
	}
	return ip.String()
}

// chocoSlot picks when a Chocolatey job for a device may start, inside tx, which it locks for the device's line until
// the job is inserted: nil to start at once (nothing ran on that line lately).
func chocoSlot(ctx context.Context, tx pgx.Tx, deviceID int64) (*time.Time, error) {
	var line string
	if err := tx.QueryRow(ctx, `select `+chocoLine+` from devices d where d.id = $1`, deviceID).Scan(&line); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext('kajigger:choco-slot:' || $1))`, line); err != nil {
		return nil, err
	}
	var last *time.Time
	var slow *bool
	err := tx.QueryRow(ctx, `select max(coalesce(j.not_before, j.created_at)),
			bool_or(j.status = 'failed' and j.finished_at > now() - interval '2 hours' and j.output like '%429%Too Many Requests%')
		from jobs j join devices d on d.id = j.device_id
		where `+chocoLine+` = $1 and j.kind = any($2) and j.created_at > now() - interval '6 hours'`, line, chocoPacedKinds).Scan(&last, &slow)
	if err != nil || last == nil {
		return nil, err
	}
	spacing := chocoSpacing
	if slow != nil && *slow {
		spacing = chocoSpacingSlow
	}
	at := last.Add(spacing)
	if !at.After(time.Now()) {
		return nil, nil
	}
	at = at.Add(time.Duration(rand.Int64N(int64(chocoJitter))))
	return &at, nil
}

// dispatchHeld sends the held jobs whose time has come to their connected devices.
func (m *module) dispatchHeld(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select distinct device_id from jobs
		where status = 'queued' and not_before is not null and not_before <= now() and (expires_at is null or expires_at > now())`)
	if err != nil {
		slog.Warn("held jobs", "err", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if m.hub.online(id) {
			m.dispatch(ctx, id)
		}
	}
}
