package rmm

import (
	"strings"
	"testing"
)

func TestChocoFailures(t *testing.T) {
	out := strings.Join([]string{
		"Chocolatey v2.3.0",
		"Upgrading the following packages:",
		"googlechrome;zoom;notepadplusplus.install;7zip",
		" - notepadplusplus.install (exited 1) - this line is choco's progress, before the summary",
		"Chocolatey upgraded 2/4 packages. 2 packages failed.",
		" See the log for details (C:\\ProgramData\\chocolatey\\logs\\chocolatey.log).",
		"",
		"Warnings:",
		" - 7zip - 7zip was not upgraded: a newer version is installed",
		"",
		"Failures",
		" - zoom (exited 1603) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\zoom\\tools\\chocolateyInstall.ps1'.",
		"   See log for details.",
		" - GoogleChrome - The remote file either doesn't exist, is unauthorized, or is forbidden.",
		"",
		"Did you know the proceeds of Pro go to the project?",
		" - notchrome - not a failure",
	}, "\r\n")
	got := chocoFailures(out)
	want := map[string]string{
		"zoom":         "Exit code 1603: Error while running 'C:\\ProgramData\\chocolatey\\lib\\zoom\\tools\\chocolateyInstall.ps1'.",
		"googlechrome": "The remote file either doesn't exist, is unauthorized, or is forbidden.",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if n := len(chocoFailures("Chocolatey upgraded 3/3 packages.\n")); n != 0 {
		t.Errorf("a run without failures: %d entries", n)
	}
}

func TestFailedUpdatesMessage(t *testing.T) {
	one := failedUpdatesMessage([]failedUpdate{{Kind: "software", Title: "Zoom", Error: "Exit code 1603: setup failed"}})
	if one != "1 update failed to install:\n- Zoom: Exit code 1603: setup failed" {
		t.Errorf("one: %q", one)
	}
	two := failedUpdatesMessage([]failedUpdate{
		{Kind: "os", Title: "2026-12 Cumulative Update for Windows 11", KB: "KB5070001", Error: "Installation failed (0x80070643)"},
		{Kind: "os", Title: "Security Update (KB5070002)", KB: "KB5070002"},
	})
	want := "2 updates failed to install:\n- 2026-12 Cumulative Update for Windows 11 (KB5070001): Installation failed (0x80070643)\n- Security Update (KB5070002)"
	if two != want {
		t.Errorf("two:\n%s\nwant:\n%s", two, want)
	}
	many := make([]failedUpdate, maxListedFailures+3)
	for i := range many {
		many[i] = failedUpdate{Kind: "software", Title: "App"}
	}
	if msg := failedUpdatesMessage(many); !strings.HasSuffix(msg, "\n- and 3 more") || strings.Count(msg, "\n- App") != maxListedFailures {
		t.Errorf("many: %q", msg)
	}
}

func TestValidFailedSeverity(t *testing.T) {
	for v, ok := range map[any]bool{nil: true, "important": true, "unspecified": true, "urgent": false, 3.0: false} {
		c := Condition{Type: "patch_failed", Params: map[string]any{}}
		if v != nil {
			c.Params["min_severity"] = v
		}
		if validFailedSeverity(c) != ok {
			t.Errorf("min_severity %v: got %v, want %v", v, !ok, ok)
		}
	}
}
