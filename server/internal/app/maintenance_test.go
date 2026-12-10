package app

import (
	"testing"
	"time"
)

func TestMaintenanceState(t *testing.T) {
	var none *Maintenance
	if none.Active() || none.Info() != nil || !none.EndedAt().IsZero() {
		t.Fatal("a nil Maintenance must read as off")
	}
	m := &Maintenance{}
	changes := make(chan bool, 4)
	m.OnChange(func(on bool) { changes <- on })

	m.set(&MaintenanceInfo{Reason: "test", StartedAt: time.Now(), EndsAt: time.Now().Add(time.Hour)})
	if !m.Active() || m.Info().Reason != "test" {
		t.Fatal("not active after set")
	}
	if on := <-changes; !on {
		t.Fatal("subscriber not told it turned on")
	}
	m.set(&MaintenanceInfo{Reason: "longer", StartedAt: time.Now(), EndsAt: time.Now().Add(2 * time.Hour)})
	select {
	case <-changes:
		t.Fatal("replacing an active window is not a change")
	case <-time.After(50 * time.Millisecond):
	}

	m.set(nil)
	if m.Active() || m.EndedAt().IsZero() {
		t.Fatal("still active, or end time not kept")
	}
	if on := <-changes; on {
		t.Fatal("subscriber not told it turned off")
	}

	// A window past its end time reads as off even before the database copy is removed.
	m.set(&MaintenanceInfo{Reason: "old", StartedAt: time.Now().Add(-2 * time.Hour), EndsAt: time.Now().Add(-time.Minute)})
	if m.Active() || m.Info() != nil {
		t.Fatal("an expired window is active")
	}
}
