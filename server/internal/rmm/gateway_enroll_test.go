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
		d := knownDevice{ID: 1, Approval: "approved", KeyHash: auth.HashToken("current"), Used: at(time.Hour), Created: now.Add(-90 * 24 * time.Hour), FolderID: 7}
		if change != nil {
			change(&d)
		}
		return d
	}
	replaced := func(used *time.Time) func(*knownDevice) {
		return func(d *knownDevice) { d.PrevHash, d.Changed, d.Used = &prev, at(2*time.Hour), used }
	}
	current := auth.HashToken("current")
	uninstalled := func(hash *string, ago time.Duration, and func(*knownDevice)) knownDevice {
		return record(func(d *knownDevice) {
			if and != nil {
				and(d)
			}
			d.EndedHash, d.EndedAt = hash, at(ago)
		})
	}
	const day = 24 * time.Hour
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
		{"a new record in another folder than a new device gets", record(func(d *knownDevice) { fresh(d); d.FolderID = 8 }), "", nil, "approved", false, false},
		{"the key of an agent uninstalled 29 days ago", uninstalled(&current, 29*day, nil), "current", nil, "approved", true, false},
		{"the key of an agent uninstalled 30 days ago", uninstalled(&current, 30*day, nil), "current", nil, "approved", false, true},
		{"no proof after an uninstall", uninstalled(&current, time.Hour, nil), "", nil, "approved", false, false},
		{"the key of an uninstalled agent, its answer lost", uninstalled(&prev, 29*day, replaced(nil)), "before", nil, "approved", true, false},
		{"the same after 30 days", uninstalled(&prev, 31*day, replaced(nil)), "before", nil, "approved", false, true},
		{"the current key after an earlier uninstall", uninstalled(&prev, 90*day, replaced(at(time.Hour))), "current", nil, "approved", true, false},
		{"a record without a key", record(func(d *knownDevice) { d.KeyHash = "" }), "", []string{""}, "approved", false, false},
	} {
		ok, held := c.device.mayReplaceKey(proofHashes(c.previous, c.earlier), newRecord{Approval: c.approval, FolderID: 7}, now)
		if ok != c.ok || (held != nil) != c.held {
			t.Errorf("%s: replaces %v, held %v; want %v, %v", c.name, ok, held, c.ok, c.held)
		}
	}
}

// Which enrollment makes room when another one wants to wait for the same device.
func TestMakeRoom(t *testing.T) {
	now := time.Now()
	// "a1c": from address a, silent for 1 minute, connected.
	list := func(specs ...string) (out []waitingClaim) {
		for i, s := range specs {
			minutes := 0
			for _, c := range s[1:] {
				if c != 'c' {
					minutes = minutes*10 + int(c-'0')
				}
			}
			out = append(out, waitingClaim{ID: int64(i + 1), Source: s[:1], Seen: now.Add(-time.Duration(minutes) * time.Minute), Connected: s[len(s)-1] == 'c'})
		}
		return
	}
	for _, c := range []struct {
		name    string
		waiting []waitingClaim
		source  string
		drop    int64
		ok      bool
	}{
		{"nobody waits", nil, "a", 0, true},
		{"there is room", list("a1", "a2", "b1"), "a", 0, true},
		{"one address replaces its own", list("a1", "a5", "a3"), "a", 2, true},
		{"never its connected ones", list("a9c", "a5", "a7c"), "a", 2, true},
		{"three connected from one address", list("a1c", "a1c", "a1c"), "a", 0, false},
		{"all places taken, one address has most", list("a1", "b9", "a3", "b9", "a2"), "c", 3, true},
		{"even when all of them are connected", list("a1c", "b9c", "a3c", "b9c", "a2c"), "c", 3, true},
		{"an address with two does not push out one with three", list("a1c", "b1c", "a1c", "b1c", "a1c"), "b", 0, false},
		{"it replaces its own", list("a1c", "b1c", "a1c", "b1", "a1c"), "b", 4, true},
		{"an address with one does not push out one with two", list("a1c", "a1c", "b1c", "b1c", "c1c"), "c", 0, false},
		{"five addresses, all there", list("a1c", "b1c", "c1c", "d1c", "e1c"), "f", 0, false},
		{"five addresses, one gone for a moment", list("a1c", "b59", "c1c", "d1c", "e1c"), "f", 0, false},
		{"five addresses, two gone for over an hour", list("a1c", "b61", "c90", "d1c", "e1c"), "f", 3, true},
	} {
		if drop, ok := makeRoom(c.waiting, c.source, now); drop != c.drop || ok != c.ok {
			t.Errorf("%s: drops %d, %v; want %d, %v", c.name, drop, ok, c.drop, c.ok)
		}
	}
}

func TestClaimSource(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
	} {
		if got := claimSource(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
