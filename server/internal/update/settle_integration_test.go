//go:build integration

// An install that waits for work still changing files (beginInstall), against the database of
// firstrun_integration_test.go:
//
//	go test -tags integration ./internal/update -run InstallWaits
package update_test

import (
	"context"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/release"
	"kajigger/internal/update"
)

// preparedRun is a server whose updater has prepared a run and waits for the install request. The run is a restore,
// which needs no signed release; an update waits in the same place.
func preparedRun(t *testing.T) (s *testServer, state func() (state, reason string)) {
	t.Helper()
	s = newTestServer(t)
	s.a.Maint = app.NewMaintenance(s.a.DB)
	var id string
	if err := s.a.DB.QueryRow(context.Background(), `insert into update_runs(from_version, to_version, manifest, signature, kind, backup_name)
		values('0.1.0', '0.1.0', '', '', 'restore', '20261230-120000-0.1.0-manual') returning id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := release.WriteJSON(s.dir, release.StatusFile, release.Status{RunID: id, Kind: release.RunRestore, State: release.StatePrepared,
		UpdatedAt: time.Now()}, 0o644); err != nil {
		t.Fatal(err)
	}
	return s, func() (state, reason string) {
		t.Helper()
		if err := s.a.DB.QueryRow(context.Background(), `select state, error from update_runs where id::text = $1`, id).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		return state, reason
	}
}

// phase is what the server last asked of the updater, or "".
func (s *testServer) phase() string {
	s.t.Helper()
	var req release.Request
	if _, err := release.ReadJSON(s.dir, release.RequestFile, &req); err != nil {
		s.t.Fatal(err)
	}
	return req.Phase
}

// The updater backs up as soon as it has the install request, so the request must wait for a build being signed.
func TestInstallWaitsForRunningWork(t *testing.T) {
	s, state := preparedRun(t)
	done, _ := s.a.Maint.Begin() // as registerBundle does while it signs a build
	ticked := make(chan struct{})
	go func() {
		defer close(ticked)
		update.Tick(context.Background(), s.a)
	}()
	select {
	case <-ticked:
		t.Fatalf("the install did not wait: request %q", s.phase())
	case <-time.After(5 * time.Second): // longer than the pause every install makes
	}
	if p := s.phase(); p != "" {
		t.Fatalf("request %q while work still changes files", p)
	}
	if !s.a.Maint.Active() {
		t.Fatal("maintenance mode is not on while the install waits, so more work could begin")
	}
	done()
	select {
	case <-ticked:
	case <-time.After(10 * time.Second):
		t.Fatal("the install did not go on after the work ended")
	}
	if p := s.phase(); p != release.PhaseInstall {
		t.Fatalf("request %q after the work ended", p)
	}
	if st, reason := state(); st != release.StateInstalling {
		t.Fatalf("run %s: %s", st, reason)
	}
}

// Work that does not end stops the run before anything is changed, and nothing stays held up.
func TestInstallGivesUpOnEndlessWork(t *testing.T) {
	t.Cleanup(update.SetSettleTimeout(200 * time.Millisecond))
	s, state := preparedRun(t)
	done, _ := s.a.Maint.Begin()
	defer done()
	update.Tick(context.Background(), s.a)
	if st, reason := state(); st != release.StateFailed || reason == "" {
		t.Errorf("run %s: %q", st, reason)
	}
	if p := s.phase(); p != release.PhaseCancel {
		t.Errorf("request %q: the updater must drop the run", p)
	}
	if s.a.Maint.Active() {
		t.Error("maintenance mode stayed on")
	}
}
