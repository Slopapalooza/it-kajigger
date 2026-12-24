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

// TestChocoUpgradeFailuresAfterRepair: the agent put two out-of-step packages back in step and ran choco again for the
// packages it had refused. Those count by the second run (7zip updated, firefox failed on its own); a package that
// failed for its own reason in the first run (googlechrome) stays failed, and the repair run's failures count.
func TestChocoUpgradeFailuresAfterRepair(t *testing.T) {
	refused := "Unable to resolve dependencies. 'crystaldiskinfo.portable 9.7.2' is not compatible with 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'."
	out := strings.Join([]string{
		"Chocolatey upgraded 0/3 packages. 3 packages failed.",
		"",
		"Failures",
		" - 7zip - Unable to resolve dependency: " + refused,
		" - Firefox - Unable to resolve dependency: " + refused,
		" - GoogleChrome (exited -1) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\GoogleChrome\\tools\\chocolateyInstall.ps1'.",
		"",
		"Chocolatey's packages on this device are out of step: crystaldiskinfo 9.9.2 requires crystaldiskinfo.portable (= 9.9.2), which 9.7.2 does not meet. ...",
		"Chocolatey upgraded 2/2 packages.",
		"",
		chocoAgainLine + "7zip, Firefox",
		"Chocolatey upgraded 1/2 packages. 1 packages failed.",
		"",
		"Failures",
		" - Firefox (exited 1603) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\Firefox\\tools\\chocolateyInstall.ps1'.",
	}, "\r\n")
	got := chocoUpgradeFailures(out)
	if _, named := got["7zip"]; named || len(got) != 2 {
		t.Fatalf("failures: %q", got)
	}
	if !strings.HasPrefix(got["firefox"], "Exit code 1603:") || !strings.HasPrefix(got["googlechrome"], "Exit code -1:") {
		t.Errorf("reasons: %q", got)
	}
	if last := chocoLastRun(out); !strings.HasPrefix(last, "Chocolatey upgraded 1/2") {
		t.Errorf("last run: %q", last)
	}
	if runs := chocoRuns("no retry"); len(runs) != 1 || runs[0].text != "no retry" {
		t.Errorf("runs: %+v", runs)
	}

	// Putting them back in step failed: every package choco listed counts, the refused ones as well.
	failedRepair := strings.Join([]string{
		"Failures",
		" - 7zip - Unable to resolve dependency: " + refused,
		"",
		"Chocolatey upgraded 0/2 packages. 2 packages failed.",
		"Failures",
		" - crystaldiskinfo - Failed to install crystaldiskinfo because a previous dependency failed.",
	}, "\n")
	got = chocoUpgradeFailures(failedRepair)
	if !strings.HasPrefix(got["7zip"], chocoOutOfStepPrefix) || got["crystaldiskinfo"] == "" {
		t.Errorf("after a failed repair: %q", got)
	}
}

func TestChocoAppProblems(t *testing.T) {
	// A package that now installs a Windows app: Chocolatey refuses it, the agent installs the app for all users and has
	// Chocolatey record it. Another package failed on its own.
	refused := strings.Join([]string{
		"The upgrade of imageglass was NOT successful.",
		"Error while running 'C:\\ProgramData\\chocolatey\\lib\\imageglass\\tools\\chocolateyinstall.ps1'.",
		"",
		"Failures",
		" - imageglass (exited -1) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\imageglass\\tools\\chocolateyinstall.ps1'.",
		" See log for details.",
		" - zoom (exited 1603) - Error while running 'C:\\x\\chocolateyInstall.ps1'.",
		"",
	}, "\r\n")
	recorded := chocoAgainLine + "imageglass\n The upgrade of imageglass was successful.\r\n\r\nChocolatey upgraded 1/1 packages.\r\n"
	got := chocoUpgradeFailures(refused + recorded)
	if len(got) != 1 || !strings.HasPrefix(got["zoom"], "Exit code 1603:") {
		t.Errorf("after the app was installed: %q", got)
	}
	// The app could not be installed: the agent's reason replaces Chocolatey's, which only names the script.
	got = chocoUpgradeFailures(refused + "Windows app package: imageglass: Windows did not install its app for all users: no\n")
	if got["imageglass"] != "Windows did not install its app for all users: no" || !strings.HasPrefix(got["zoom"], "Exit code 1603:") {
		t.Errorf("the agent's reason: %q", got)
	}
	// The new version is in place, and the old program stayed.
	kept := refused + recorded + "Windows app package: ImageGlass: the new version is installed, but the old program ImageGlass could not be removed: x\n"
	if got = chocoUpgradeFailures(kept); got["imageglass"] != "The new version is installed, but the old program ImageGlass could not be removed: x" {
		t.Errorf("the old program: %q", got)
	}
	if got = chocoAppProblems("Windows app package: x:   \n  Windows app package: y: indented\n"); len(got) != 0 {
		t.Errorf("no reasons: %q", got)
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

// A download that changed and an installer the package does not contain get plain words, also from agents that cannot do
// anything about them; the agent's own reason wins.
func TestChocoFileProblems(t *testing.T) {
	const changed = "GoogleChrome v160.0.8195.45 [Approved]\r\n" +
		"Error - hashes do not match. Actual value was '530D3DEB'.\r\n" +
		`ERROR: Checksum for 'C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey\GoogleChrome\160.0.8195.45\googlechromestandaloneenterprise64.msi' did not meet 'd5659ce5' for checksum type 'sha256'.` + "\r\n" +
		"The upgrade of GoogleChrome was NOT successful.\r\n"
	const missing = "paint.net v5.2.1 [Approved]\r\n" +
		`ERROR: Running ["C:\WINDOWS\System32\msiexec.exe" /i "C:\ProgramData\chocolatey\lib\paint.net\tools\paint.net.5.2.1.winmsi.x64.msi" /qn /norestart /l*v "C:\ProgramData\ITKJ\Temp\0a1b2c3d\chocolatey\paint.net.5.2.1.MsiInstall.log"] was not successful. Exit code was '1619'. Exit code indicates the following: MSI could not be found` + "\r\n" +
		"The upgrade of paint.net was NOT successful.\r\n"
	const list = "\r\nChocolatey upgraded 0/2 packages. 2 packages failed.\r\n\r\nFailures\r\n" +
		` - GoogleChrome (exited -1) - Error while running 'C:\ProgramData\chocolatey\lib\GoogleChrome\tools\chocolateyInstall.ps1'.` + "\r\n See log for details.\r\n" +
		` - paint.net (exited 1619) - Error while running 'C:\ProgramData\chocolatey\lib\paint.net\tools\ChocolateyInstall.ps1'.` + "\r\n See log for details.\r\n"
	got := chocoUpgradeFailures(changed + missing + list)
	if len(got) != 2 || got["googlechrome"] != chocoChecksumReason || got["paint.net"] != chocoNoInstallerReason {
		t.Errorf("from Chocolatey's output: %v", got)
	}
	if got := softwareFailureReason("GoogleChrome", "failed", "exit code -1", changed, "0.1.46"); got != chocoChecksumReason {
		t.Errorf("an install: %q", got)
	}
	// The agent installed one of them and explains the other.
	fixed := changed + missing + list + "Package problem: GoogleChrome: the file it downloads has changed, and nobody signed the new file\r\n" +
		chocoAgainLine + "paint.net\r\n The upgrade of paint.net was successful.\r\n"
	got = chocoUpgradeFailures(fixed)
	if len(got) != 1 || got["googlechrome"] != "The file it downloads has changed, and nobody signed the new file" {
		t.Errorf("with the agent's lines: %v", got)
	}
	// Another exit code of Windows Installer keeps Chocolatey's own words.
	if got := chocoAppProblems(strings.ReplaceAll(missing, "'1619'", "'1603'")); len(got) != 0 {
		t.Errorf("exit code 1603: %v", got)
	}
}
