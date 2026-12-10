package jit

import (
	"testing"
	"time"
)

var presenceT0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// TestPresenceCutsSpanAtConnect (review W1AT-N1): a frame read on the old connection after the new connect took its time
// cuts the old span at the connect: its time up to the connect still counts, and none of it twice.
func TestPresenceCutsSpanAtConnect(t *testing.T) {
	m := &module{}
	t0 := presenceT0
	m.noteConnected(1, t0)
	m.noteFrame(1, t0.Add(60*time.Second))
	m.noteConnected(1, t0.Add(30*time.Second))
	m.noteFrame(1, t0.Add(200*time.Second))
	// 30 seconds on the old connection and 170 on the new one.
	if !m.revokeHeld(1, t0) {
		t.Fatal("the old connection's time up to the new connect was lost")
	}
	// From 21 seconds: 9 and 170, under 3 minutes. The old span's time past the connect would make it 209.
	if m.revokeHeld(1, t0.Add(21*time.Second)) {
		t.Fatal("the old connection's time past the new connect was counted")
	}
}

// TestPresenceCarriesDroppedSpans (review W1AT-L2): past maxPresenceSpans the oldest span goes and its time is carried
// into the oldest kept, so 400 connections of half a second each add up to 200 seconds.
func TestPresenceCarriesDroppedSpans(t *testing.T) {
	m := &module{}
	t0 := presenceT0
	for i := 0; i < 400; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		m.noteConnected(1, at)
		m.noteFrame(1, at.Add(500*time.Millisecond))
	}
	m.presMu.Lock()
	n := len(m.presence[1].spans)
	m.presMu.Unlock()
	if n > maxPresenceSpans {
		t.Fatalf("%d spans kept, bound %d", n, maxPresenceSpans)
	}
	if !m.revokeHeld(1, t0) {
		t.Fatal("400 half-second connections did not add up to 3 minutes")
	}
	// An ask after the dropped spans: only the 250 connections since count, 125 seconds.
	if m.revokeHeld(1, t0.Add(150*time.Second)) {
		t.Fatal("125 seconds of connections after an ask counted as 3 minutes")
	}
}

// TestCatchUpLimitFromConnect (review W1AT-L1): a broker catches up for at most catchUpLimit after its connect, however
// much it keeps sending without its state.
func TestCatchUpLimitFromConnect(t *testing.T) {
	m := &module{}
	t0 := presenceT0
	m.noteConnected(1, t0)
	if m.catchingUp(1, t0.Add(time.Second)) {
		t.Fatal("a broker that sent nothing on its connection counted as catching up")
	}
	for d := time.Duration(0); d <= 2*time.Minute; d += 10 * time.Second {
		m.noteEnvelope(1, t0.Add(d))
	}
	if !m.catchingUp(1, t0.Add(catchUpLimit-time.Second)) {
		t.Fatal("not catching up inside catchUpLimit")
	}
	if m.catchingUp(1, t0.Add(catchUpLimit+time.Second)) {
		t.Fatal("still catching up past catchUpLimit after the connect, while it keeps sending")
	}
}

// TestStateOfflineReopensCatchUp (review W1AT-N2): a state that says offline, read after one that says online on the same
// connection, was queued while the agent was away: the online one was replayed from before the drop.
func TestStateOfflineReopensCatchUp(t *testing.T) {
	m := &module{}
	now := presenceT0
	m.noteConnected(1, now)
	m.noteEnvelope(1, now)
	steps := []struct {
		online, catching bool
	}{{true, false}, {false, true}, {true, false}}
	for i, s := range steps {
		m.noteState(1, s.online)
		if got := m.catchingUp(1, now.Add(time.Second)); got != s.catching {
			t.Fatalf("step %d: a state online %v: catching up %v", i, s.online, got)
		}
	}
	m.noteConnected(1, now.Add(time.Minute))
	m.noteEnvelope(1, now.Add(time.Minute))
	if !m.catchingUp(1, now.Add(time.Minute+time.Second)) {
		t.Fatal("a new connection kept the last connection's state")
	}
}

// TestAlertHeldAtMost (review W1AT-L1): catching up holds one lease's alert for catchUpMaxDelay at most, from the first
// time it waited, though the broker reconnects every 80 seconds and never sends its state.
func TestAlertHeldAtMost(t *testing.T) {
	m := &module{}
	t0 := presenceT0
	var first, raised time.Time
	for d := time.Duration(0); d < 10*time.Minute; d += 20 * time.Second {
		now := t0.Add(d)
		if d%(80*time.Second) == 0 {
			m.noteConnected(1, now)
		}
		m.noteEnvelope(1, now)
		if !m.catchingUp(1, now) {
			t.Fatalf("not catching up %v after the start, %v after the last connect", d, d%(80*time.Second))
		}
		if !m.alertHeld(1, "L", now) {
			raised = now
			break
		}
		if first.IsZero() {
			first = now
		}
	}
	if first.IsZero() || raised.IsZero() {
		t.Fatalf("held from %v, raised at %v", first, raised)
	}
	if w := raised.Sub(first); w < catchUpMaxDelay || w > catchUpMaxDelay+20*time.Second {
		t.Fatalf("the alert waited %v, want catchUpMaxDelay", w)
	}
	// Another lease waits on its own count.
	if !m.alertHeld(1, "M", raised) {
		t.Fatal("another lease's alert did not wait while the broker was catching up")
	}
	// Caught up: nothing waits, and nothing is recorded.
	m.noteState(1, true)
	if m.alertHeld(1, "N", raised) {
		t.Fatal("an alert waited for a broker that caught up")
	}
	m.mu.Lock()
	_, recorded := m.inUseHeld["1/N"]
	m.mu.Unlock()
	if recorded {
		t.Fatal("a lease whose alert did not wait was recorded as waiting")
	}
}
