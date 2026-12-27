package rmm

import (
	"strings"
	"testing"
)

func TestReplacedAppName(t *testing.T) {
	v := func(s string) *string { return &s }
	for _, c := range []struct {
		programs []swProgram
		want     string
	}{
		{[]swProgram{{Name: "WinSCP 5.11.1", Version: v("5.11.1")}}, "WinSCP"},
		{[]swProgram{{Name: "PuTTY release 0.76 (64-bit)", Version: v("0.76.0.0")}}, "PuTTY release 0.76 (64-bit)"},
		{[]swProgram{{Name: "7-Zip", Version: nil}}, "7-Zip"},
		{[]swProgram{{Name: "5.11.1", Version: v("5.11.1")}}, "5.11.1"},
		{nil, "winscp"},
	} {
		if got := replacedAppName(c.programs, "winscp"); got != c.want {
			t.Errorf("%v: %q, want %q", c.programs, got, c.want)
		}
	}
}

func TestSoftwareFailureReason(t *testing.T) {
	tooMany := "[NuGet] Error downloading 'notepadplusplus.8.9.9.1'.\r\n[NuGet] Response status code does not indicate success: 429 (Too Many Requests).\r\n" +
		"Failures\r\n - notepadplusplus (exited 1) - notepadplusplus not installed. An error occurred during installation:\r\n"
	other := "Chocolatey is not installed. Installing it first...\nWARNING: 'choco' was found at 'C:\\Program Files\\Other\\bin\\choco.exe'.\n" +
		"WARNING: An existing Chocolatey installation was detected. Installation will not continue.\n"
	failures := "Chocolatey installed 0/1 packages.\nFailures\n - zoom (exited 1603) - Error while running 'C:\\x\\chocolateyInstall.ps1'.\n"
	const notFound = "Chocolatey was installed but its executable was not found"
	for _, c := range []struct{ pkg, status, err, output, agent, want string }{
		{"notepadplusplus", "failed", "exit code 1", tooMany, "0.1.35", "turned the download away: too many downloads from this network"},
		{"7zip", "failed", notFound, other, "0.1.35", `another product's copy of Chocolatey on this device (C:\Program Files\Other\bin\choco.exe)`},
		{"7zip", "failed", notFound, "", "0.1.35", "another product's copy of Chocolatey on this device and stopped"},
		// Older agents are told to update; from 0.1.36 the agent installs its own copy, so that advice would be wrong.
		{"7zip", "failed", notFound, other, "0.1.35", "and stopped. Update this device's agent: from 0.1.36 it installs IT-Kajigger's own Chocolatey beside the other copy."},
		{"7zip", "failed", notFound, other, "", "Update this device's agent"},
		{"zoom", "timeout", "timed out", "", "0.1.35", "ran longer than its time limit"},
		{"zoom", "failed", "exit code 1", failures + "Windows app package: zoom: it holds more than one app\n", "0.1.46", "It holds more than one app"},
		{"zoom", "failed", "exit code 1603", failures, "0.1.35", "Exit code 1603: Error while running"},
		{"vlc", "failed", "exit code 1", failures, "0.1.35", "exit code 1"},
		{"vlc", "failed", "", "", "0.1.35", "failed without saying why"},
	} {
		if got := softwareFailureReason(c.pkg, c.status, c.err, c.output, c.agent); !strings.Contains(got, c.want) {
			t.Errorf("%s %s (agent %q): %q, want %q", c.pkg, c.err, c.agent, got, c.want)
		}
	}
	// A refusal ends with the commands that repair the folder: all of them are shown.
	folder := `C:\Program Files\Package tools\chocolatey`
	refused := "Chocolatey at " + folder + `\choco.exe is not used: ` + folder + " can be changed by its owner S-1-5-21-1111111111-2222222222-3333333333-1001, who is not an administrator. " +
		"Have an administrator look at what is in it. If all of it belongs to Chocolatey, run in Windows PowerShell as administrator: icacls \"" + folder + `" /setowner "*S-1-5-32-544" /L, then $a = New-Object Security.AccessControl.DirectorySecurity; $a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', 'Access'); (Get-Item -LiteralPath '` + folder + `').SetAccessControl($a). If in doubt, remove it and install Chocolatey again. Then try again`
	if got := softwareFailureReason("7zip", "failed", refused, "", "0.1.44"); got != refused {
		t.Errorf("a refusal with its repair: %q", got)
	}
	// Two of Chocolatey's packages out of step (a failed Replace with Chocolatey on PTI's BS2, 2026-12-16).
	outOfStep := "Installing winscp with Chocolatey...\n[NuGet] One or more unresolved package dependency constraints detected in the Chocolatey lib folder.\n" +
		"Unable to resolve dependency: Unable to resolve dependencies. 'notepadplusplus.install 8.9.7' is not compatible with 'notepadplusplus 8.8.9 constraint: notepadplusplus.install (= 8.8.9)'.\n\n" +
		"Failures\n - winscp - Unable to resolve dependency: Unable to resolve dependencies. 'notepadplusplus.install 8.9.7' is not compatible with 'notepadplusplus 8.8.9 constraint: notepadplusplus.install (= 8.8.9)'.\n\n" +
		"installing winscp failed (exit code 1); removed before that: WinSCP 5.11.1 5.11.1\n"
	want := "Chocolatey's packages on this device are out of step: notepadplusplus 8.8.9 requires notepadplusplus.install 8.8.9, but notepadplusplus.install 8.9.7 is installed, " +
		"and Chocolatey installs nothing until that is fixed. Updating notepadplusplus usually fixes it; then try again."
	if got := softwareFailureReason("winscp", "failed", "exit code 1", outOfStep, "0.1.36"); got != want {
		t.Errorf("out of step: %q", got)
	}
	if _, fix := chocoOutOfStep(outOfStep); fix != "notepadplusplus" {
		t.Errorf("fix package: %q", fix)
	}
	// A damaged package file stops Chocolatey for every package (a failed Replace with Chocolatey, 2026-12-26).
	damaged := "Removing ImageGlass 8.8.4.4...\nInstalling imageglass with Chocolatey...\nChocolatey installed 0/0 packages. \n" +
		`'C:\ProgramData\chocolatey\lib\DotNet3.5\DotNet3.5.nupkg' is not a valid nupkg file. Error: 'The file is not a valid nupkg. File path: C:\ProgramData\chocolatey\lib\DotNet3.5\DotNet3.5.nupkg'.` + "\n"
	if got := softwareFailureReason("imageglass", "failed", "installing imageglass failed (exit code 1); removed before that: ImageGlass 8.8.4.4", damaged, "0.1.48"); !strings.HasPrefix(got, "Chocolatey's package file of DotNet3.5 on this device is damaged") {
		t.Errorf("a damaged package file: %q", got)
	}
	if got := chocoDamaged(strings.ReplaceAll(damaged, `\lib\`, `\cache\`)); got != "" {
		t.Errorf("a download that is no package: %q", got)
	}
	ranged := "'foo.install 2.0' is not compatible with 'foo 1.0 constraint: foo.install (>= 1.0 && < 2.0)'"
	if got, fix := chocoOutOfStep(ranged); !strings.Contains(got, "foo 1.0 requires foo.install (>= 1.0 && < 2.0), but foo.install 2.0 is installed") || fix != "foo" {
		t.Errorf("range constraint: %q %q", got, fix)
	}
	if got, fix := chocoOutOfStep(failures); got != "" || fix != "" {
		t.Errorf("not out of step: %q %q", got, fix)
	}
	// Agent 0.1.39 puts them back in step itself: when that fails, its error is the reason; when it worked and the
	// install still failed, the reason is the second run's.
	blocked := chocoBlockedError + "notepadplusplus 8.8.9 requires notepadplusplus.install (= 8.8.9), which 8.9.7 does not meet, and updating notepadplusplus and notepadplusplus.install failed (exit code 1)."
	if got := softwareFailureReason("winscp", "failed", blocked, outOfStep, "0.1.39"); got != blocked {
		t.Errorf("blocked: %q", got)
	}
	if got := softwareFailureReason("winscp", "failed", "installing winscp failed ("+blocked+")", outOfStep, "0.1.39"); !strings.Contains(got, blocked) {
		t.Errorf("blocked replace: %q", got)
	}
	retried := outOfStep + chocoAgainLine + "winscp\n" + failures
	if got := softwareFailureReason("zoom", "failed", "exit code 1603", retried, "0.1.39"); !strings.Contains(got, "Exit code 1603: Error while running") {
		t.Errorf("after a repair: %q", got)
	}
	for _, agent := range []string{"0.1.36", "0.1.40", "0.2.0"} {
		if got := softwareFailureReason("7zip", "failed", notFound, other, agent); strings.Contains(got, "update this device's agent") ||
			!strings.HasSuffix(got, "and stopped.") {
			t.Errorf("agent %s: %q, want the reason without the update advice", agent, got)
		}
	}
}
