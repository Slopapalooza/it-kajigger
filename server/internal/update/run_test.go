package update

import (
	"testing"

	"kajigger/internal/app"
)

// An update does not install into a maintenance window an administrator started by hand while it was prepared.
func TestManualWindow(t *testing.T) {
	if manualWindow(nil, "run-1") {
		t.Error("no window")
	}
	if manualWindow(&app.MaintenanceInfo{Reason: "update", RunID: "run-1"}, "run-1") {
		t.Error("the run's own window (the server restarted after it began) is not a manual one")
	}
	if !manualWindow(&app.MaintenanceInfo{Reason: "moving the database"}, "run-1") {
		t.Error("a window started by hand")
	}
}
