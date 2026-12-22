package rmm

import (
	"net/http"
	"sync"
	"time"

	"kajigger/internal/auth"
)

// Enrollment bounds (review B-05). A deployment ID is enough to enroll, so the server limits how many new devices one
// source address and one deployment ID (or enrollment token) add in an hour. Only new devices count: an agent that
// enrolls again keeps its record. The numbers are generous for a whole office installing from a logon script, and an
// agent treats 429 as "try again later": its install still completes and the service enrolls when it may.
const (
	newDevicesPerAddressHour    = 200
	newDevicesPerCredentialHour = 1000
	// Enrollments that wait for a technician (enroll_claims.go) are counted on their own, so they never use up what
	// new devices may take. An enrollment that proves the device's key is not counted at all.
	claimsPerAddressHour = 200
	claimsPerDeviceHour  = 20
)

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
	"too many enrollments for this device wait for a technician or came in the last hour; the agent tries again later")

// firstUseWindow is how long a new record whose key was never used may be enrolled again without proof.
const firstUseWindow = time.Hour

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
//   - nothing at all, for a record of the last hour whose key was never used and that has the approval a new device
//     gets now: the first installation runs once more, and a new record would give no less.
//
// Otherwise heldUntil says until when the device had one of the offered keys, if it had.
func (d *knownDevice) mayReplaceKey(offered []string, newApproval string, now time.Time) (ok bool, heldUntil *time.Time) {
	for _, h := range offered {
		if d.KeyHash != "" && h == d.KeyHash {
			return true, nil
		}
	}
	for _, h := range offered {
		if d.PrevHash != nil && h == *d.PrevHash {
			if d.Used == nil {
				return true, nil
			}
			heldUntil = d.Changed
		}
	}
	return d.Used == nil && d.PrevHash == nil && now.Sub(d.Created) < firstUseWindow && d.Approval == newApproval, heldUntil
}
