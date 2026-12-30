package app

import (
	"context"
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

// Work that began before maintenance mode is waited for, and none begins in it.
func TestMaintenanceWork(t *testing.T) {
	settled := func(m *Maintenance) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		return m.Settle(ctx) == nil
	}
	var none *Maintenance
	done, on := none.Begin()
	done()
	if on != nil || !settled(none) {
		t.Fatal("a nil Maintenance must let work in and have nothing to wait for")
	}

	m := &Maintenance{}
	first, _ := m.Begin()
	second, on := m.Begin()
	if on != nil {
		t.Fatal("work refused outside maintenance mode")
	}
	m.set(&MaintenanceInfo{Reason: "update", StartedAt: time.Now(), EndsAt: time.Now().Add(time.Hour)})
	late, on := m.Begin()
	if on == nil || on.Reason != "update" {
		t.Fatalf("work let in during maintenance mode: %+v", on)
	}
	late() // refused work counts for nothing, also when its done is called
	first()
	first() // and work that ended does not end twice
	if settled(m) {
		t.Fatal("settled with work still running")
	}
	second()
	if !settled(m) {
		t.Fatal("not settled although all work ended")
	}

	// BeginAfter starts when maintenance mode ends, and gives up when its context does.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := m.BeginAfter(ctx); err == nil {
		t.Fatal("work let in during maintenance mode")
	}
	began := make(chan func(), 1)
	go func() {
		done, err := m.BeginAfter(context.Background())
		if err == nil {
			began <- done
		}
	}()
	m.set(nil)
	select {
	case done := <-began:
		if settled(m) {
			t.Error("the work that waited is not counted")
		}
		done()
	case <-time.After(5 * time.Second):
		t.Fatal("waiting work did not begin after maintenance mode")
	}

	// A window past its end time does not hold work back.
	m.set(&MaintenanceInfo{Reason: "old", StartedAt: time.Now().Add(-2 * time.Hour), EndsAt: time.Now().Add(-time.Minute)})
	if done, on := m.Begin(); on != nil {
		t.Error("an expired window refuses work")
	} else {
		done()
	}
}
