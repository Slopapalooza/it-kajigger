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

// TestChocoUpgradeFailures: a run that stopped after two failed downloads and printed no Failures list names those two
// (in plain words), not the packages it never reached; a Failures list takes its reasons from what choco said earlier.
func TestChocoUpgradeFailures(t *testing.T) {
	stopped := strings.Join([]string{
		"Chocolatey v2.4.1",
		"Upgrading the following packages:",
		"adobereader;chocolatey;dotnet;Firefox;GoogleChrome",
		"",
		"You have adobereader v2024.5.20320 installed. Version 2026.3.22210 is available based on your source(s).",
		" The upgrade of adobereader was successful.",
		"",
		"You have chocolatey v2.4.1 installed. Version 2.8.0 is available based on your source(s).",
		"[NuGet] Error downloading 'chocolatey.2.8.0' from 'https://community.chocolatey.org/api/v2/package/chocolatey/2.8.0'.",
		"[NuGet] Response status code does not indicate success: 429 (Too Many Requests).",
		"chocolatey not upgraded. An error occurred during installation:",
		" Error downloading 'chocolatey.2.8.0' from 'https://community.chocolatey.org/api/v2/package/chocolatey/2.8.0'.",
		"The upgrade of chocolatey was NOT successful.",
		"chocolatey not upgraded. An error occurred during installation:",
		" Error downloading 'chocolatey.2.8.0' from 'https://community.chocolatey.org/api/v2/package/chocolatey/2.8.0'.",
		"",
		"You have dotnet v8.0.0 installed. Version 11.0.1 is available based on your source(s).",
		"dotnet not upgraded. An error occurred during installation:",
		" The remote file either doesn't exist, is unauthorized, or is forbidden.",
		"The upgrade of dotnet-11.0-runtime was NOT successful.",
		"",
		"Chocolatey upgraded 0/0 packages. ",
		"Value cannot be null or an empty string.",
	}, "\r\n")
	got := chocoUpgradeFailures(stopped)
	if got["chocolatey"] != chocoTooManyReason || got["dotnet"] != "The remote file either doesn't exist, is unauthorized, or is forbidden." {
		t.Errorf("reasons: %q", got)
	}
	for _, pkg := range []string{"adobereader", "firefox", "googlechrome"} {
		if _, named := got[pkg]; named {
			t.Errorf("%s is named a failure: %q", pkg, got[pkg])
		}
	}

	listed := strings.Join([]string{
		"You have KB3033929 v1.0.3 installed. Version 1.0.5 is available based on your source(s).",
		"KB3033929 not upgraded. An error occurred during installation:",
		" Error while running 'C:\\ProgramData\\chocolatey\\lib\\KB3033929\\tools\\ChocolateyInstall.ps1'.",
		"Failed to install KB3035131 because a previous dependency failed.",
		"Chocolatey upgraded 1/3 packages. 2 packages failed.",
		"",
		"Failures",
		" - KB3035131 (exited 1) - KB3033929 not upgraded. An error occurred during installation:",
		" - notepadplusplus.install - Unable to resolve dependency: Unable to resolve dependencies. 'notepadplusplus.install 8.9.0' is not compatible with 'notepadplusplus 8.8.9 constraint: notepadplusplus.install (= 8.8.9)'.",
	}, "\n")
	got = chocoUpgradeFailures(listed)
	want := map[string]string{
		"kb3033929": "Error while running 'C:\\ProgramData\\chocolatey\\lib\\KB3033929\\tools\\ChocolateyInstall.ps1'.",
		"kb3035131": "Error while running 'C:\\ProgramData\\chocolatey\\lib\\KB3033929\\tools\\ChocolateyInstall.ps1'.",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if !strings.HasPrefix(got["notepadplusplus.install"], "Chocolatey's packages on this device are out of step: notepadplusplus 8.8.9 requires notepadplusplus.install 8.8.9") {
		t.Errorf("out of step: %q", got["notepadplusplus.install"])
	}
	if n := len(chocoUpgradeFailures("Chocolatey upgraded 3/3 packages.\n")); n != 0 {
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
