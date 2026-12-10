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
