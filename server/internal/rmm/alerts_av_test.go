package rmm

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAvHealthProblem(t *testing.T) {
	cases := []struct {
		name, inv string
		alerts    bool
		want      string
	}{
		{"healthy Defender", `{"status":{"antivirus_enabled":true,"realtime_enabled":true,"signature_age_days":1,"running_mode":"Normal"}}`, true, ""},
		{"Defender disabled, nothing else", `{"status":{"antivirus_enabled":false,"realtime_enabled":false}}`, true,
			"Microsoft Defender antivirus is disabled, and no other antivirus is active"},
		{"Defender disabled, another product on", `{"status":{"antivirus_enabled":false,"realtime_enabled":false},
			"other_products":[{"name":"SentinelOne","enabled":true,"up_to_date":true}]}`, true, ""},
		{"passive mode, another product on", `{"status":{"antivirus_enabled":true,"realtime_enabled":false,"running_mode":"Passive Mode"},
			"other_products":[{"name":"SentinelOne","enabled":true}]}`, true, ""},
		{"passive mode, nothing else", `{"status":{"antivirus_enabled":true,"realtime_enabled":false,"running_mode":"Passive Mode"}}`, true,
			"Microsoft Defender is in passive mode, and no other antivirus is active"},
		{"other product only, no Defender status", `{"other_products":[{"name":"SentinelOne","enabled":true}]}`, true, ""},
		{"other product disabled", `{"status":{"antivirus_enabled":false},"other_products":[{"name":"Old AV","enabled":false}]}`, true,
			"Microsoft Defender antivirus is disabled, and no other antivirus is active"},
		{"real-time off", `{"status":{"antivirus_enabled":true,"realtime_enabled":false,"running_mode":"Normal"}}`, true, "Real-time protection is turned off"},
		{"real-time off, Defender alerts off", `{"status":{"antivirus_enabled":true,"realtime_enabled":false}}`, false, ""},
		{"old definitions", `{"status":{"antivirus_enabled":true,"realtime_enabled":true,"signature_age_days":9}}`, true, "Antivirus definitions are 9 days old"},
		{"Defender not running, nothing else", `{"status":{"am_service_enabled":false,"antivirus_enabled":false,"realtime_enabled":false,
			"signature_age_days":null,"running_mode":"Not running"}}`, true, "Microsoft Defender is not running, and no other antivirus is active"},
		{"Defender not running, another product on", `{"status":{"antivirus_enabled":false,"running_mode":"Not running"},
			"other_products":[{"name":"SentinelOne","enabled":true}]}`, true, ""},
		{"Defender does not answer", `{"product":"unknown","status":null,"status_error":"The service did not start","other_products":[]}`, true,
			"Microsoft Defender does not answer, and no other antivirus is active"},
		{"Defender does not answer, alerts off", `{"status":null,"status_error":"The service did not start"}`, false, ""},
		{"Defender does not answer, another product on", `{"status":null,"status_error":"The service did not start",
			"other_products":[{"name":"SentinelOne","enabled":true}]}`, true, ""},
		{"no Defender status, the only other product off", `{"status":null,"other_products":[{"name":"Old AV","enabled":false}]}`, true,
			"No antivirus is active: Old AV is turned off, and Microsoft Defender reports no status"},
		{"Defender not installed, nothing listed", `{"product":"unknown","status":null,"other_products":[]}`, true, ""},
		{"old definitions, alerts off", `{"status":{"antivirus_enabled":true,"realtime_enabled":true,"signature_age_days":9}}`, false, ""},
	}
	for _, c := range cases {
		var v avInventory
		if err := json.Unmarshal([]byte(c.inv), &v); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := v.problem(c.alerts, 7); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDefenderAlertsOn(t *testing.T) {
	for _, c := range []struct {
		raw  map[string]any
		want bool
	}{
		{map[string]any{}, true},
		{map[string]any{"antivirus": map[string]any{"manage": false}}, true},
		{map[string]any{"antivirus": map[string]any{"defender_alerts": false}}, false},
		{map[string]any{"antivirus": map[string]any{"defender_alerts": true}}, true},
	} {
		if got := defenderAlertsOn(&effectivePolicy{Raw: c.raw}); got != c.want {
			t.Errorf("%v: got %v", c.raw, got)
		}
	}
}

func TestAvReportLimit(t *testing.T) {
	for _, c := range []struct {
		minutes any
		want    time.Duration
	}{
		{nil, 4 * time.Hour},
		{float64(60), 4 * time.Hour},
		{float64(1), 2*time.Hour + 10*time.Minute}, // the agent's shortest interval is 5 minutes
		{float64(1440), 50 * time.Hour},
		{float64(1e9), 14*24*time.Hour + 2*time.Hour}, // and its longest 7 days
		{"60", 4 * time.Hour},
	} {
		agent := map[string]any{}
		if c.minutes != nil {
			agent["inventory_minutes"] = c.minutes
		}
		if got := avReportLimit(&effectivePolicy{Raw: map[string]any{"agent": agent}}); got != c.want {
			t.Errorf("inventory every %v minutes: a report counts for %v, want %v", c.minutes, got, c.want)
		}
	}
	if got := avReportLimit(nil); got != 4*time.Hour {
		t.Errorf("without a policy: %v", got)
	}
}
