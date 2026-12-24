package rmm

import (
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Enrollment bounds (review B-05). A deployment ID is enough to enroll, so the server limits how many new devices one
// source address and one deployment ID (or enrollment token) add in an hour. Only new devices count: an agent that
// enrolls again keeps its record. The numbers are generous for a whole office installing from a logon script, and an
// agent treats 429 as "try again later": its install still completes and the service enrolls when it may.
const (
	newDevicesPerAddressHour    = 200
	newDevicesPerCredentialHour = 1000
	// Enrollments that wait for a technician (enroll_claims.go) are counted on their own, so they never use up what
	// new devices may take: for one source, and for one source and one device, so what one source sends for a device
	// takes nothing from the others. An enrollment that proves the device's key is not counted at all.
	claimsPerSourceHour       = 200
	claimsPerSourceDeviceHour = 20
)

// claimSource is what counts as one source address: an IPv4 address, or the /64 network of an IPv6 address, since one
// computer picks its addresses there as it likes.
func claimSource(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// hourlyCounter counts events per key in fixed one-hour windows. In memory: a restart starts the hour over.
type hourlyCounter struct {
	mu   sync.Mutex
	seen map[string]*hourWindow
}

type hourWindow struct {
	start time.Time
	n     int
}

// take counts one event for key and reports whether it was within limit.
func (c *hourlyCounter) take(key string, limit int, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil || len(c.seen) > 100000 {
		c.seen = map[string]*hourWindow{}
	}
	w := c.seen[key]
	if w == nil || now.Sub(w.start) >= time.Hour {
		w = &hourWindow{start: now}
		c.seen[key] = w
	}
	if w.n >= limit {
		return false
	}
	w.n++
	return true
}

var newDeviceEnrollments, claimEnrollments hourlyCounter

// allowNewDevice counts a new device for its source address and credential.
func allowNewDevice(addr, credential string, now time.Time) bool {
	return newDeviceEnrollments.take("addr:"+addr, newDevicesPerAddressHour, now) &&
		newDeviceEnrollments.take("cred:"+credential, newDevicesPerCredentialHour, now)
}

var errEnrollLimited = agentErr(http.StatusTooManyRequests, "rate_limited",
	"too many new devices enrolled from this address or with this deployment ID in the last hour; the agent tries again later")

var errClaimsLimited = agentErr(http.StatusTooManyRequests, "rate_limited",
	"too many computers wait for a technician as this device, or too many came from this address in the last hour; the agent tries again later")

// firstUseWindow is how long a new record whose key was never used may be enrolled again without proof.
const firstUseWindow = time.Hour

// uninstalledKeyFor is how long the key of an uninstalled agent proves which device a new installation is.
const uninstalledKeyFor = 30 * 24 * time.Hour

// maxProofKeys bounds the keys one enrollment may offer as proof: previous_key and earlier_keys.
const maxProofKeys = 4

// knownDevice is what decides whether an enrollment may replace the key of an existing record.
type knownDevice struct {
	ID       int64
	Approval string
	KeyHash  string
	PrevHash *string    // the key before the current one
	Changed  *time.Time // when the current key replaced it
	Used     *time.Time // first connection with the current key
	Created  time.Time
	FolderID int64
	// The key of an agent that was uninstalled, current or before, and when.
	EndedHash *string
	EndedAt   *time.Time
}

// newRecord is what a new device would get from an enrollment.
type newRecord struct {
	Approval string
	FolderID int64
}

// proofHashes returns the hashes of the keys an enrollment offers.
func proofHashes(previous string, earlier []string) []string {
	var out []string
	for _, k := range append([]string{previous}, earlier...) {
		if k != "" && len(k) <= 200 && len(out) < maxProofKeys {
			out = append(out, auth.HashToken(k))
		}
	}
	return out
}

// mayReplaceKey reports whether an enrollment that offers the keys with these hashes gets a new key for the record.
// The machine ID and host name an enrollment names are readable by any user of the computer, and the deployment ID is
// not a secret, so repeating them must not take a device's jobs and secrets. What counts:
//
//   - the current key;
//   - the key before it, while the current one was never used: the answer that carried the current key was lost;
//   - nothing at all, for a record of the last hour whose key was never used and that has the approval and the folder a
//     new device gets now: the first installation runs once more, and a new record would give no less.
//
// The key of an uninstalled agent counts for uninstalledKeyFor. Otherwise heldUntil says until when the device had one
// of the offered keys, if it had.
func (d *knownDevice) mayReplaceKey(offered []string, fresh newRecord, now time.Time) (ok bool, heldUntil *time.Time) {
	var ended *time.Time
	valid := make([]string, 0, len(offered))
	for _, h := range offered {
		if d.EndedHash != nil && h == *d.EndedHash && (d.EndedAt == nil || now.Sub(*d.EndedAt) >= uninstalledKeyFor) {
			ended = d.EndedAt
			continue
		}
		valid = append(valid, h)
	}
	for _, h := range valid {
		if d.KeyHash != "" && h == d.KeyHash {
			return true, nil
		}
	}
	heldUntil = ended
	for _, h := range valid {
		if d.PrevHash != nil && h == *d.PrevHash {
			if d.Used == nil {
				return true, nil
			}
			heldUntil = d.Changed
		}
	}
	return d.Used == nil && d.PrevHash == nil && now.Sub(d.Created) < firstUseWindow &&
		d.Approval == fresh.Approval && d.FolderID == fresh.FolderID, heldUntil
}

// POST /agent/v1/uninstalled: the agent that holds the device's key is being uninstalled. From now on the key opens no
// connection and no other endpoint. It still proves, for uninstalledKeyFor, that a new installation is this device. The
// server counts that time, so what the uninstall leaves on the computer is worth nothing afterward, even if nobody
// removes it.
func (m *module) agentUninstalled(w http.ResponseWriter, r *http.Request) error {
	drainBody(r)
	dev, err := m.authDevice(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var at time.Time
	// The key counts as used: the one before it proves nothing any more. An uninstall releases the computer from a
	// lockdown before it calls; the order for one stays with the device.
	err = m.a.DB.QueryRow(ctx, `update devices set ended_key_hash = agent_key_hash, key_ended_at = now(), key_used_at = coalesce(key_used_at, now()),
			isolation_actual = false
		where id = $1 and agent_key_hash = $2 returning key_ended_at`, dev.ID, dev.keyHash).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentErr(http.StatusUnauthorized, "unknown_device", "this device is not enrolled")
	}
	if err != nil {
		return err
	}
	until := at.Add(uninstalledKeyFor).UTC()
	m.revokeConn(dev.ID)
	m.a.LogActivity(ctx, app.Activity{ClientID: dev.ClientID, DeviceID: dev.ID, Kind: "device.uninstalled", Severity: "info",
		Message: "The agent on " + dev.Hostname + " was uninstalled. Installed again on the same computer by " + until.Format("2006-01-02 15:04 UTC") +
			", it is recognized as this device; after that a technician has to accept it."})
	m.resolveAlert(ctx, dev.ID, "lockdown", "The agent was uninstalled, which ends a lockdown on the computer")
	if dev.Isolation {
		m.lockdownLost(ctx, dev.ID, 0, "", "The agent on "+dev.Hostname+" was uninstalled, which ended the lockdown on the computer. "+
			"The device is locked down again when the agent is installed again and recognized or accepted as this device.")
	}
	m.recomputeHealth(ctx, dev.ID)
	httpx.OK(w, map[string]any{"proves_until": until})
	return nil
}
