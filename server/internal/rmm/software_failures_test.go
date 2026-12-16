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
	for _, c := range []struct{ pkg, status, err, output, want string }{
		{"notepadplusplus", "failed", "exit code 1", tooMany, "turned the download away: too many downloads from this network"},
		{"7zip", "failed", "Chocolatey was installed but its executable was not found", other, `another product's copy of Chocolatey on this device (C:\Program Files\Other\bin\choco.exe)`},
		{"7zip", "failed", "Chocolatey was installed but its executable was not found", "", "another product's copy of Chocolatey on this device and stopped"},
		{"zoom", "timeout", "timed out", "", "ran longer than its time limit"},
		{"zoom", "failed", "exit code 1603", failures, "Exit code 1603: Error while running"},
		{"vlc", "failed", "exit code 1", failures, "exit code 1"},
		{"vlc", "failed", "", "", "failed without saying why"},
	} {
		if got := softwareFailureReason(c.pkg, c.status, c.err, c.output); !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %q, want %q", c.pkg, c.err, got, c.want)
		}
	}
}
