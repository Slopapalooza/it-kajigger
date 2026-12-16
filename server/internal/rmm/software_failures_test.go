package rmm

import (
	"strings"
	"testing"
)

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
		{"7zip", "failed", notFound, other, "0.1.35", "and stopped. Agent 0.1.36 and later installs IT-Kajigger's own Chocolatey next to it: update this device's agent."},
		{"7zip", "failed", notFound, other, "", "update this device's agent"},
		{"zoom", "timeout", "timed out", "", "0.1.35", "ran longer than its time limit"},
		{"zoom", "failed", "exit code 1603", failures, "0.1.35", "Exit code 1603: Error while running"},
		{"vlc", "failed", "exit code 1", failures, "0.1.35", "exit code 1"},
		{"vlc", "failed", "", "", "0.1.35", "failed without saying why"},
	} {
		if got := softwareFailureReason(c.pkg, c.status, c.err, c.output, c.agent); !strings.Contains(got, c.want) {
			t.Errorf("%s %s (agent %q): %q, want %q", c.pkg, c.err, c.agent, got, c.want)
		}
	}
	for _, agent := range []string{"0.1.36", "0.1.40", "0.2.0"} {
		if got := softwareFailureReason("7zip", "failed", notFound, other, agent); strings.Contains(got, "update this device's agent") ||
			!strings.HasSuffix(got, "and stopped.") {
			t.Errorf("agent %s: %q, want the reason without the update advice", agent, got)
		}
	}
}
