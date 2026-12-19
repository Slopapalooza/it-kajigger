package psa

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func resetPortalLimiter(t *testing.T) {
	t.Helper()
	portalLimiter.Lock()
	portalLimiter.hits = map[string][]time.Time{}
	portalLimiter.swept = time.Time{}
	portalLimiter.Unlock()
	t.Cleanup(func() {
		portalLimiter.Lock()
		portalLimiter.hits = map[string][]time.Time{}
		portalLimiter.Unlock()
	})
}

// A caller-chosen key is never stored as sent: every key in the map is a 32-byte digest, however long the address.
func TestPortalLimiterStoresDigests(t *testing.T) {
	resetPortalLimiter(t)
	long := strings.Repeat("a", 1<<20) + "@example.test"
	for i := range 3 {
		if portalThrottled("pwacct|"+long, 3, time.Hour) {
			t.Fatalf("throttled after %d attempts", i)
		}
	}
	if !portalThrottled("pwacct|"+long, 3, time.Hour) {
		t.Fatal("the fourth attempt was not throttled")
	}
	portalLimiter.Lock()
	defer portalLimiter.Unlock()
	for k := range portalLimiter.hits {
		if len(k) != 32 {
			t.Fatalf("a key of %d bytes was stored", len(k))
		}
	}
}

// When the map is full of keys that still count, a new key is refused instead of pushing out existing counts.
func TestPortalLimiterFullRefusesNewKeys(t *testing.T) {
	resetPortalLimiter(t)
	now := time.Now()
	portalLimiter.Lock()
	for i := range portalLimiterMaxKeys {
		portalLimiter.hits[strconv.Itoa(i)] = []time.Time{now}
	}
	portalLimiter.swept = now
	portalLimiter.Unlock()
	if !portalThrottled("pw|192.0.2.1|someone@example.test", 6, 10*time.Minute) {
		t.Fatal("a new key was accepted into a full map")
	}
	// Keys not seen for an hour are forgotten, which makes room again.
	portalLimiter.Lock()
	for k := range portalLimiter.hits {
		portalLimiter.hits[k] = []time.Time{now.Add(-2 * time.Hour)}
	}
	portalLimiter.swept = now.Add(-2 * time.Minute)
	portalLimiter.Unlock()
	if portalThrottled("pw|192.0.2.1|someone@example.test", 6, 10*time.Minute) {
		t.Fatal("still refused after old keys aged out")
	}
	portalLimiter.Lock()
	n := len(portalLimiter.hits)
	portalLimiter.Unlock()
	if n != 1 {
		t.Fatalf("%d keys kept, want 1", n)
	}
}
