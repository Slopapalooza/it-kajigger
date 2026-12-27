package rmm

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUpdateCode(t *testing.T) {
	for in, want := range map[any]string{
		float64(-1047526943): "0xC19001E1", // as the agent sends an HRESULT, read from JSON
		float64(3247440353):  "0xC19001E1",
		float64(0):           "",
		0.5:                  "",
		"0xc19001e1":         "0xC19001E1",
		" 0x80070643 ":       "0x80070643",
		"0x00000000":         "",
		"0x1":                "",
		"boom":               "",
		nil:                  "",
	} {
		if got := updateCode(in); got != want {
			t.Errorf("updateCode(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestCauseOf(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	at := func(days int) *time.Time { b := now.AddDate(0, 0, -days); return &b }
	free := func(gb int64) *int64 { b := gb << 30; return &b }
	failed := now.Add(-time.Hour)
	// The service was turned off that many seconds before the failure.
	off := func(seconds, times int) *serviceOff {
		return &serviceOff{At: failed.Add(-time.Duration(seconds) * time.Second).Format(time.RFC3339), Times: times}
	}
	for _, c := range []struct {
		name       string
		facts      failureFacts
		key        string
		confidence string
		auto       string
		text       string // in the detail or the next step
	}{
		{"a code that names no cause stays unknown", failureFacts{Code: "0xC19001E1", Feature: true, LastBoot: at(2), Evidence: updateEvidence{FreeBytes: free(73)}},
			"unknown", causeUnknown, "", "Restart the device"},
		{"a long time without a restart is named", failureFacts{Code: "0xC19001E1", Feature: true, LastBoot: at(123), Evidence: updateEvidence{FreeBytes: free(73)}},
			"unknown", causeUnknown, "", "has not restarted for 123 days"},
		{"a code nobody explains", failureFacts{Code: "0x80070643"}, "unknown", causeUnknown, "", ""},
		{"no code", failureFacts{Error: "Installation failed"}, "unknown", causeUnknown, "", ""},
		{"little space is only likely", failureFacts{Code: "0xC19001E1", Feature: true, Evidence: updateEvidence{FreeBytes: free(6)}},
			"disk_full", causeLikely, "", "6.0 GB are free"},
		{"little space says nothing about a small update", failureFacts{Code: "0x80070643", Evidence: updateEvidence{FreeBytes: free(6)}}, "unknown", causeUnknown, "", ""},
		{"the code names the full disk", failureFacts{Code: "0x80070070", Evidence: updateEvidence{FreeBytes: free(1)}}, "disk_full", causeLikely, "", "1.0 GB are free."},
		{"damaged system files", failureFacts{Code: "0x80073712"}, "component_store", causeLikely, repairSystem, ""},
		{"damaged download", failureFacts{Code: "0x80242006"}, "download_damaged", causeLikely, repairReset, ""},
		{"a restart is needed", failureFacts{Code: "0x80242014"}, "restart", causeLikely, repairRestart, ""},
		{"another installation, or a restart", failureFacts{Code: "0x80240016"}, "busy", causeLikely, "", ""},
		{"it was the restart", failureFacts{Code: "0x80240016", Evidence: updateEvidence{RebootPending: true}}, "busy", causeFound, repairRestart, ""},
		{"an app", failureFacts{Code: "0xC1900208", Evidence: updateEvidence{BlockingApps: []string{"Old VPN Client"}}}, "app", causeFound, "", "Old VPN Client"},
		{"a driver", failureFacts{Code: "0xC19001E1", Evidence: updateEvidence{BlockingDrivers: []string{"oem12.inf"}}}, "driver", causeFound, "", "oem12.inf"},
		{"a hold", failureFacts{Code: "0xC19001E1", Evidence: updateEvidence{Hold: "56318982"}}, "hold", causeFound, "", "56318982"},
		{"SetupDiag names the cause", failureFacts{Code: "0xC19001E1", Feature: true,
			Evidence: updateEvidence{SetupDiag: &setupDiagFound{Rule: "OptionalComponentInitCBSSessionFailed", Failure: "Servicing is damaged."}}},
			"component_store", causeFound, repairSystem, "Servicing is damaged."},
		{"SetupDiag only says where it stopped", failureFacts{Code: "0xC1900101", Evidence: updateEvidence{SetupDiag: &setupDiagFound{Rule: "FindRollbackFailure"}}},
			"driver", causeLikely, "", ""},
		{"SetupDiag's words for an unknown code", failureFacts{Code: "0xC19001E1", Evidence: updateEvidence{SetupDiag: &setupDiagFound{Rule: "FindDownlevelFailure", Failure: "Last phase: x"}}},
			"unknown", causeUnknown, "", "Last phase: x"},
		{"the service was turned off", failureFacts{Code: "0xC19001E1", FailedAt: &failed, Feature: true, LastBoot: at(123),
			Evidence: updateEvidence{FreeBytes: free(6), Hold: "56318982", ServiceOff: off(8, 84)}},
			"service_turned_off", causeFound, "", "It was disabled 8 seconds before the failure, and at least 84 times in the 7 days up to then. Unless someone did that by hand"},
		{"turned off once", failureFacts{Code: "0x80070422", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(11, 1)}},
			"service_turned_off", causeFound, "", "disabled 11 seconds before the failure. Unless"},
		{"turned off in the same second", failureFacts{Code: "0xC19001E1", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(0, 1)}},
			"service_turned_off", causeFound, "", "right before the failure."},
		{"turned off, but the code names another cause", failureFacts{Code: "0x80073712", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(8, 84)}},
			"component_store", causeLikely, repairSystem, ""},
		{"turned off, and a code nobody explains", failureFacts{Code: "0x80070643", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(9, 84)}},
			"service_turned_off", causeFound, "", ""},
		{"turned off long before", failureFacts{Code: "0xC19001E1", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(61, 84)}},
			"unknown", causeUnknown, "", "Restart the device"},
		{"turned off after the failure", failureFacts{Code: "0xC19001E1", FailedAt: &failed, Evidence: updateEvidence{ServiceOff: off(-2, 84)}},
			"unknown", causeUnknown, "", "Restart the device"},
		{"the service was off already", failureFacts{Code: "0x80070422", FailedAt: &failed}, "service_off", causeLikely, "", "Turn the Windows Update service on again"},
		{"it came back", failureFacts{Error: cameBackError}, "came_back", causeUnknown, "", ""},
		{"no longer offered", failureFacts{Error: notOfferedError}, "not_offered", causeFound, "", ""},
	} {
		got := causeOf(c.facts, now)
		if got.Key != c.key || got.Confidence != c.confidence || got.auto != c.auto || !strings.Contains(got.Detail+" "+got.Next, c.text) {
			t.Errorf("%s: %+v, want %s, %s, auto %q, with %q", c.name, got, c.key, c.confidence, c.auto, c.text)
		}
		if got.Title == "" || got.Next == "" || got.Repairs == nil {
			t.Errorf("%s: incomplete: %+v", c.name, got)
		}
	}
}

// What a policy may do by itself is what the plan allows: never the one that deletes files, and always one that is offered.
func TestCauseCatalog(t *testing.T) {
	check := func(where string, c updateCause) {
		if c.auto != "" && (c.auto == repairSpace || !slices.Contains(c.Repairs, c.auto)) {
			t.Errorf("%s: %q must not run by itself", where, c.auto)
		}
		for _, r := range c.Repairs {
			if _, ok := updateRepairJobs[r]; !ok {
				t.Errorf("%s: unknown repair %q", where, r)
			}
		}
		if c.Key == "" || !strings.HasSuffix(c.Title, ".") || !strings.HasSuffix(c.Next, ".") {
			t.Errorf("%s: %+v", where, c)
		}
	}
	form := regexp.MustCompile(`^0x[0-9A-F]{8}$`)
	for code, c := range causeByCode {
		check(code, c)
		if !form.MatchString(code) {
			t.Errorf("%s is not written the way codes are stored", code)
		}
	}
	for rule, c := range causeByRule {
		check(rule, c)
	}
	// What turned Windows Update off would do so again after a repair.
	if check("turned off", causeTurnedOff); len(causeTurnedOff.Repairs) > 0 || causeTurnedOff.auto != "" {
		t.Errorf("a repair for %+v", causeTurnedOff)
	}
	if _, ok := causeByCode["0xC19001E1"]; ok {
		t.Error("0xC19001E1 names no cause")
	}
}

func TestAutoRepairFor(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Hour)
	damaged := updateCause{Repairs: []string{repairSystem}, auto: repairSystem}
	restart := updateCause{Repairs: []string{repairRestart}, auto: repairRestart}
	done := func(repair, source string) updateRepair { return updateRepair{Repair: repair, Source: source} }
	for _, c := range []struct {
		name       string
		u          failingUpdate
		mayRestart bool
		want       string
	}{
		{"a named cause", failingUpdate{Status: "failed", Cause: damaged}, false, repairSystem},
		{"an unknown cause", failingUpdate{Status: "failed", Cause: updateCause{Repairs: []string{repairRestart}}}, true, ""},
		{"not approved", failingUpdate{Status: "pending", Cause: damaged}, true, ""},
		{"approved again: the update gets its try first", failingUpdate{Status: "approved", Cause: damaged}, true, ""},
		{"it waits between tries", failingUpdate{Status: "failed", Cause: damaged, RetryAfter: &later}, true, ""},
		{"a technician did it already", failingUpdate{Status: "failed", Cause: damaged, Repairs: []updateRepair{done(repairSystem, "manual")}}, true, ""},
		{"another repair before", failingUpdate{Status: "failed", Cause: damaged, Repairs: []updateRepair{done(repairReset, "policy")}}, true, repairSystem},
		{"two repairs before", failingUpdate{Status: "failed", Cause: damaged, Repairs: []updateRepair{done(repairReset, "policy"), done(repairRestart, "policy")}}, true, ""},
		{"a technician's repairs leave the policy its two", failingUpdate{Status: "failed", Cause: damaged,
			Repairs: []updateRepair{done(repairReset, "manual"), done(repairRestart, "manual")}}, true, repairSystem},
		{"a restart where the policy restarts", failingUpdate{Status: "failed", Cause: restart}, true, repairRestart},
		{"a restart where it does not", failingUpdate{Status: "failed", Cause: restart}, false, ""},
	} {
		if got := autoRepairFor(c.u, c.mayRestart, now); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRepairStep(t *testing.T) {
	job := func(s string) *string { return &s }
	for _, c := range []struct {
		name string
		x    repairRow
		want string
	}{
		{"waits for the device", repairRow{status: "running", job: job("queued")}, ""},
		{"runs", repairRow{status: "running", job: job("running")}, ""},
		{"done", repairRow{status: "running", repair: repairReset, job: job("success")}, "success"},
		{"failed", repairRow{status: "running", repair: repairReset, job: job("failed")}, "failed"},
		{"no answer", repairRow{status: "running", job: job("timeout")}, "failed"},
		{"job gone", repairRow{status: "running"}, "failed"},
		{"the restart is only scheduled", repairRow{status: "running", repair: repairRestart, job: job("success")}, "restarting"},
		{"not restarted yet", repairRow{status: "restarting"}, ""},
		{"restarted", repairRow{status: "restarting", restarted: true, late: true}, "success"},
		{"never restarted", repairRow{status: "restarting", late: true}, "failed"},
	} {
		got, reason := repairStep(c.x)
		if got != c.want || (got == "failed") != (reason != "") {
			t.Errorf("%s: %q (%s), want %q", c.name, got, reason, c.want)
		}
	}
}

func TestReadFailures(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`{"update_id":"a","code":"0xc19001e1","failed_at":"2026-12-27T02:50:10Z","times":3,"first_failed_at":"2026-12-19T04:56:00Z",
			"evidence":{"free_bytes":78383153152,"log":["one\u0000","two"],"setupdiag":{"rule":""},"new_field":true}}`),
		json.RawMessage(`{"update_id":"b","code":null,"failed_at":"2026-12-27T02:50:10Z","evidence":{}}`),
		json.RawMessage(`{"update_id":"c","failed_at":"yesterday"}`),
		json.RawMessage(`{"update_id":7}`),
		json.RawMessage(`{"update_id":"d","failed_at":"2026-12-27T02:50:10Z","evidence":{"free_bytes":"a lot"}}`),
		json.RawMessage(`{"update_id":"e","failed_at":"2026-12-27T02:50:24Z","evidence":{"service_off":{"at":"2026-12-27T02:50:16Z","times":84}}}`),
		json.RawMessage(`{"update_id":"f","failed_at":"2026-12-27T02:50:24Z","evidence":{"service_off":{"at":"lately","times":84}}}`),
	}
	got := readFailures(raw)
	if len(got) != 5 || got[0].UpdateID != "a" || got[1].UpdateID != "b" || got[2].UpdateID != "d" {
		t.Fatalf("read %+v", got)
	}
	if got[0].Code != "0xC19001E1" || got[0].Times != 3 || got[0].FirstAt == nil || string(got[0].Evidence) != `{"free_bytes":78383153152,"log":["one","two"]}` {
		t.Errorf("the first failure: %+v, evidence %s", got[0], got[0].Evidence)
	}
	if string(got[3].Evidence) != `{"service_off":{"at":"2026-12-27T02:50:16Z","times":84}}` || got[4].Evidence != nil {
		t.Errorf("when the service was turned off: %s, %s", got[3].Evidence, got[4].Evidence)
	}
	if got[1].Code != "" || got[1].Times != 1 || got[1].Evidence != nil || got[2].Evidence != nil {
		t.Errorf("the others: %+v", got[1:3])
	}
}
