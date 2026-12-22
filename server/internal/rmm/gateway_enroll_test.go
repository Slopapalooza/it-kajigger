package rmm

import (
	"testing"
	"time"

	"kajigger/internal/auth"
)

// What an enrollment for a known device has to offer to replace its key (protocol section 1.1).
func TestMayReplaceKey(t *testing.T) {
	now := time.Now()
	at := func(ago time.Duration) *time.Time { v := now.Add(-ago); return &v }
	prev := auth.HashToken("before")
	record := func(change func(*knownDevice)) knownDevice {
		d := knownDevice{ID: 1, Approval: "approved", KeyHash: auth.HashToken("current"), Used: at(time.Hour), Created: now.Add(-90 * 24 * time.Hour)}
		if change != nil {
			change(&d)
		}
		return d
	}
	replaced := func(used *time.Time) func(*knownDevice) {
		return func(d *knownDevice) { d.PrevHash, d.Changed, d.Used = &prev, at(2*time.Hour), used }
	}
	fresh := func(d *knownDevice) { d.Used, d.Created = nil, now.Add(-10*time.Minute) }
	for _, c := range []struct {
		name     string
		device   knownDevice
		previous string
		earlier  []string
		approval string // of a new device now
		ok, held bool
	}{
		{"no proof", record(nil), "", nil, "approved", false, false},
		{"another key", record(nil), "other", []string{"others"}, "approved", false, false},
		{"the current key", record(nil), "current", nil, "pending", true, false},
		{"the current key among the earlier ones", record(nil), "newer", []string{"new", "current"}, "approved", true, false},
		{"the current key beyond the limit", record(nil), "a", []string{"b", "c", "d", "current"}, "approved", false, false},
		{"the replaced key, the new one in use", record(replaced(at(time.Hour))), "before", nil, "approved", false, true},
		{"the replaced key, the new one never used", record(replaced(nil)), "before", nil, "approved", true, false},
		{"no proof, the new key never used", record(replaced(nil)), "", nil, "approved", false, false},
		{"a new record", record(fresh), "", nil, "approved", true, false},
		{"a new record that was used", record(func(d *knownDevice) { fresh(d); d.Used = at(time.Minute) }), "", nil, "approved", false, false},
		{"a new record with more approval than a new device gets", record(fresh), "", nil, "pending", false, false},
		{"a new record a technician rejected", record(func(d *knownDevice) { fresh(d); d.Approval = "rejected" }), "", nil, "approved", false, false},
		{"an old record that was never used", record(func(d *knownDevice) { d.Used = nil }), "", nil, "approved", false, false},
		{"a record without a key", record(func(d *knownDevice) { d.KeyHash = "" }), "", []string{""}, "approved", false, false},
	} {
		ok, held := c.device.mayReplaceKey(proofHashes(c.previous, c.earlier), c.approval, now)
		if ok != c.ok || (held != nil) != c.held {
			t.Errorf("%s: replaces %v, held %v; want %v, %v", c.name, ok, held, c.ok, c.held)
		}
	}
}
