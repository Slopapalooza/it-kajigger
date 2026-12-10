package rmm

import (
	"encoding/json"
	"testing"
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
