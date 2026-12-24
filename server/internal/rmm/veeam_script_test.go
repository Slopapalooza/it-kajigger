package rmm

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// veeamStubs stands in for the Veeam module: jobs, and sessions filed the way Veeam files them.
const veeamStubs = `
$now = Get-Date
function Import-Module { }
function Get-VBRTaskSession { }
function Id($n) { [guid]('00000000-0000-0000-0000-{0:d12}' -f $n) }
function Job($name, $id, $type, $children) {
    $job = [pscustomobject]@{ Name = $name; Id = (Id $id); JobType = $type; TypeToString = $type; IsScheduleEnabled = $true; Children = $children }
    if ($children) { $job | Add-Member ScriptMethod FindChildJobs { $this.Children | ForEach-Object { [pscustomobject]@{ Id = (Id $_) } } } }
    $job
}
function Session($jobId, $jobName, $result, $hoursAgo, $state = 'Stopped') {
    $start = $now.AddHours(-$hoursAgo)
    [pscustomobject]@{ JobId = (Id $jobId); JobName = $jobName; Result = $result; State = $state; CreationTime = $start; EndTime = $start.AddMinutes(20); Description = "ran $jobName" }
}
function Get-VBRJob {
    Job 'Nightly' 1 'Hyper-V Backup'
    Job 'Archive' 2 'Backup Copy'
    Job 'Offsite' 3 'Backup Copy' @(31, 32)
    Job 'Busy' 4 'Backup Copy' @(41, 42)
    Job 'Old copy' 5 'Legacy VMware Backup Copy'
    Job 'Never ran' 6 'Backup Copy'
}
function Get-VBRBackupSession {
    Session 1 'Nightly' 'Failed' 30
    Session 1 'Nightly' 'Success' 6
    Session 2 'Archive' 'None' 1 'Working'
    Session 21 'Archive\Nightly' 'Success' 29
    Session 21 'Archive\Nightly' 'Warning' 5
    Session 22 'Nightly\Not a copy' 'Failed' 1
    Session 31 'Offsite\One' 'Success' 5
    Session 32 'Offsite\Two' 'Failed' 4
    Session 41 'Busy\One' 'Success' 5
    Session 42 'Busy\Two' 'None' 1 'Working'
    Session 5 'Old copy' 'Success' 5
}
`

// Veeam files a backup copy job's runs under a hidden job for each backup it copies, not under the copy job itself.
func TestVeeamScriptReportsBackupCopyJobs(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	script := ""
	for _, s := range builtinScripts {
		if s.name == "Report backup status: Veeam Backup & Replication" {
			script = s.content
		}
	}
	file := filepath.Join(t.TempDir(), "veeam.ps1")
	if err := os.WriteFile(file, []byte(veeamStubs+script), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	reports, problems := parseBackupLines(string(raw))
	if len(problems) > 0 {
		t.Errorf("problems: %v", problems)
	}
	got := map[string]string{}
	for _, r := range reports {
		got[r.Job] = r.Status
		if r.Job == "Offsite" && !strings.HasPrefix(r.Message, "Two: ") {
			t.Errorf("Offsite does not name the copy that failed: %q", r.Message)
		}
	}
	want := map[string]string{"Nightly": "success", "Archive": "warning", "Offsite": "failed", "Busy": "running", "Old copy": "success"}
	for job, status := range want {
		if got[job] != status {
			t.Errorf("%s: %q, want %q", job, got[job], status)
		}
	}
	if len(got) != len(want) || !strings.Contains(string(raw), "Never ran: no run in the last 30 days") {
		t.Errorf("reports %v from:\n%s", got, raw)
	}
}
