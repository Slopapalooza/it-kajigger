package rmm

import (
	"net/http"
	"sync"
	"time"
)

// Enrollment bounds (review B-05). A deployment ID is enough to enroll, so the server limits how many new devices one
// source address and one deployment ID (or enrollment token) add in an hour. Only new devices count: an agent that
// enrolls again keeps its record. The numbers are generous for a whole office installing from a logon script, and an
// agent treats 429 as "try again later": its install still completes and the service enrolls when it may.
const (
	newDevicesPerAddressHour    = 200
	newDevicesPerCredentialHour = 1000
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

var newDeviceEnrollments hourlyCounter

// allowNewDevice counts a new device for its source address and credential.
func allowNewDevice(addr, credential string, now time.Time) bool {
	return newDeviceEnrollments.take("addr:"+addr, newDevicesPerAddressHour, now) &&
		newDeviceEnrollments.take("cred:"+credential, newDevicesPerCredentialHour, now)
}

var errEnrollLimited = agentErr(http.StatusTooManyRequests, "rate_limited",
	"too many new devices enrolled from this address or with this deployment ID in the last hour; the agent tries again later")

// Re-enrolling a device whose agent is connected right now (review B-02). The machine ID and host name an enrollment
// names are readable by any user of the computer, so a request that only repeats them must not take the key of a
// device whose agent is online: it would get the device's jobs and secrets and push the real agent out. A reinstall
// stops the old agent before it enrolls, so it is not affected; one that races the old connection's close is answered
// 409, which agents treat as "try again later". An agent may prove it holds the current key with previous_key.
var errEnrollConnected = agentErr(http.StatusConflict, "device_connected",
	"this device's agent is connected; an enrollment that does not prove its key cannot replace it")

// enrollRefusals throttles the activity entry for refused takeovers to one per device every 10 minutes.
var enrollRefusals struct {
	mu   sync.Mutex
	last map[int64]time.Time
}

func noteEnrollRefusal(deviceID int64, now time.Time) bool {
	enrollRefusals.mu.Lock()
	defer enrollRefusals.mu.Unlock()
	if enrollRefusals.last == nil || len(enrollRefusals.last) > 100000 {
		enrollRefusals.last = map[int64]time.Time{}
	}
	if now.Sub(enrollRefusals.last[deviceID]) < 10*time.Minute {
		return false
	}
	enrollRefusals.last[deviceID] = now
	return true
}
