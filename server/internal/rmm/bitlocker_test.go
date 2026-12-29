package rmm

import (
	"strings"
	"testing"
)

func TestReadinessIsCleaned(t *testing.T) {
	yes := true
	in := &encryptionReadiness{MountPoint: "c:", State: "ready", Ready: true, PolicyMethod: "XtsAes256", PolicyUsedSpaceOnly: &yes,
		Checks: []readinessCheck{
			{ID: "tpm", Label: "TPM", Status: "pass", Detail: "TPM 2.0 is ready."},
			{ID: "winre", Label: "Windows Recovery Environment", Status: "whatever", Detail: strings.Repeat("x", 2000)},
		}}
	out := in.cleaned()
	if out == nil || out.MountPoint != "C:" || !out.Ready || out.PolicyMethod != "XtsAes256" || *out.PolicyUsedSpaceOnly != true {
		t.Fatalf("cleaned: %+v", out)
	}
	if out.Checks[1].Status != "info" || len(out.Checks[1].Detail) != 600 {
		t.Errorf("unknown status and long text: %+v", out.Checks[1])
	}

	// A failing check makes it not ready whatever the agent says, and so does any state but ready.
	in.Checks = append(in.Checks, readinessCheck{ID: "edition", Status: "fail"})
	if in.cleaned().Ready {
		t.Error("a failing check must not be ready")
	}
	in.Checks, in.State = nil, "protected"
	if r := in.cleaned(); r == nil || r.Ready {
		t.Errorf("protected: %+v", r)
	}

	// Nothing usable: no readiness at all.
	for _, bad := range []*encryptionReadiness{nil, {MountPoint: "C:\\Windows", State: "ready"}, {MountPoint: "C:", State: "maybe"}} {
		if bad.cleaned() != nil {
			t.Errorf("%+v should be dropped", bad)
		}
	}
	in = &encryptionReadiness{MountPoint: "C:", State: "ready", Ready: true, PolicyMethod: "Rot13"}
	if r := in.cleaned(); r.PolicyMethod != "" || r.Checks == nil {
		t.Errorf("unknown method and missing checks: %+v", r)
	}
}

// A drive BitLocker is set up on whose protection is suspended is no blocked drive to the console: it can be resumed.
func TestSuspendedReadiness(t *testing.T) {
	blocked := func(checks ...readinessCheck) *encryptionReadiness {
		return &encryptionReadiness{MountPoint: "C:", State: "blocked", Checks: append([]readinessCheck{
			{ID: "os_volume", Label: "Windows drive", Status: "fail", Detail: "BitLocker protection is suspended on C:.", Fix: "Run Resume-BitLocker."}}, checks...)}
	}
	suspended := encryptionVolume{MountPoint: "c:", Status: "fully_encrypted", Protection: "off", Protectors: []string{"recovery_password", "tpm"}}
	doc := &encryptionDoc{Supported: true, Volumes: []encryptionVolume{suspended}, Readiness: blocked(
		readinessCheck{ID: "edition", Label: "Windows edition", Status: "pass", Detail: "Windows 11 Pro."},
		readinessCheck{ID: "tpm", Label: "TPM", Status: "fail", Detail: "The TPM is not ready.", Fix: "Clear it."},
		readinessCheck{ID: "pending_restart", Label: "Restart", Status: "warn", Detail: "Windows waits for a restart."},
		readinessCheck{ID: "winre", Label: "Windows Recovery Environment", Status: "fail", Detail: "Off."})}
	if !doc.suspended() {
		t.Fatal("a fully encrypted drive with a TPM protector and protection off is suspended")
	}
	shown := doc.shownReadiness()
	if shown == doc.Readiness || shown.State != "suspended" || shown.Ready || shown.MountPoint != "C:" {
		t.Fatalf("shown: %+v", shown)
	}
	if doc.Readiness.State != "blocked" || doc.Readiness.Checks[0].Status != "fail" {
		t.Errorf("the stored report was changed: %+v", doc.Readiness)
	}
	// Only what bears on resuming stays, and nothing of it fails: the server's own checks decide.
	var ids []string
	for _, c := range shown.Checks {
		ids = append(ids, c.ID+"="+c.Status)
	}
	if got := strings.Join(ids, " "); got != "os_volume=warn tpm=warn pending_restart=warn" {
		t.Errorf("checks: %s", got)
	}
	if firstFailure(shown.Checks) != nil || !strings.Contains(shown.Checks[0].Detail, "suspended") || !strings.Contains(shown.Checks[0].Fix, "Resume") {
		t.Errorf("the drive's own check: %+v", shown.Checks[0])
	}

	for name, d := range map[string]*encryptionDoc{
		"nothing reported":         {Supported: true, Volumes: []encryptionVolume{suspended}},
		"protected":                {Supported: true, Volumes: []encryptionVolume{suspended}, Readiness: &encryptionReadiness{MountPoint: "C:", State: "protected"}},
		"another drive":            {Supported: true, Volumes: []encryptionVolume{{MountPoint: "D:", Status: "fully_encrypted", Protection: "off", Protectors: []string{"tpm"}}}, Readiness: blocked()},
		"still being encrypted":    {Supported: true, Volumes: []encryptionVolume{{MountPoint: "C:", Status: "encryption_in_progress", Protection: "off", Protectors: []string{"tpm"}}}, Readiness: blocked()},
		"encrypted, no protectors": {Supported: true, Volumes: []encryptionVolume{{MountPoint: "C:", Status: "fully_encrypted", Protection: "off"}}, Readiness: blocked()},
		"protection on":            {Supported: true, Volumes: []encryptionVolume{{MountPoint: "C:", Status: "fully_encrypted", Protection: "on", Protectors: []string{"tpm"}}}, Readiness: blocked()},
	} {
		if d.suspended() {
			t.Errorf("%s: counted as suspended", name)
		}
		if d.shownReadiness() != d.Readiness {
			t.Errorf("%s: the console gets something other than the agent's report", name)
		}
	}
}

// What cannot be asked of an offline device is asked when its job is sent: the agent that is connected then.
func TestBitlockerAgentRefusal(t *testing.T) {
	both := map[string]bool{bitlockerJobKind: true, bitlockerResumeJob: true}
	for _, c := range []struct {
		name        string
		conn        *agentConn
		kind        string
		detail, fix string
	}{
		{"able", &agentConn{caps: both, version: "0.1.50"}, bitlockerJobKind, "", ""},
		{"able to resume", &agentConn{caps: both, version: "0.1.50"}, bitlockerResumeJob, "", ""},
		{"safe mode", &agentConn{caps: both, safeMode: true}, bitlockerJobKind, "never turns BitLocker on", "--safe"},
		{"safe mode, resume", &agentConn{caps: both, safeMode: true}, bitlockerResumeJob, "never resumes BitLocker", "--safe"},
		{"old agent", &agentConn{caps: map[string]bool{}, version: "0.1.30"}, bitlockerJobKind, "Agent 0.1.30 cannot turn BitLocker on.", "Update the agent"},
		{"cannot resume yet", &agentConn{caps: map[string]bool{bitlockerJobKind: true}, version: "0.1.43"}, bitlockerResumeJob,
			"Agent 0.1.43 cannot resume BitLocker.", "0.1.44"},
		{"no version", &agentConn{}, bitlockerJobKind, "Agent on this device cannot turn BitLocker on.", "Update the agent"},
	} {
		detail, fix := bitlockerAgentRefusal(c.conn, c.kind)
		if (c.detail == "") != (detail == "") || !strings.Contains(detail, c.detail) || !strings.Contains(fix, c.fix) {
			t.Errorf("%s: %q %q; want %q %q", c.name, detail, fix, c.detail, c.fix)
		}
	}
}
