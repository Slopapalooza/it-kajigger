package rmm

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"kajigger/internal/httpx"
)

func TestAvEnableParams(t *testing.T) {
	features, all, err := avEnableParams(map[string]any{"features": []any{"pua_protection", "realtime_protection", "pua_protection"}})
	if err != nil || all || !reflect.DeepEqual(features, []string{"realtime_protection", "pua_protection"}) {
		t.Fatalf("got %v %v %v; want the agent's order without duplicates", features, all, err)
	}
	features, all, err = avEnableParams(map[string]any{"all": true})
	if err != nil || !all || features == nil || len(features) != 0 {
		t.Fatalf("all: got %v %v %v", features, all, err)
	}
	for name, in := range map[string]map[string]any{
		"nothing":       {},
		"empty list":    {"features": []any{}},
		"not a list":    {"features": "realtime_protection"},
		"unknown":       {"features": []any{"format_disk"}},
		"tamper":        {"features": []any{"tamper_protection"}, "all": true},
		"inspection":    {"features": []any{"network_inspection"}},
		"not a string":  {"features": []any{5}},
		"controlled fa": {"features": []any{"controlled_folder_access"}},
	} {
		_, _, err := avEnableParams(in)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
			t.Errorf("%s: got %v, want a bad request", name, err)
		}
	}
	_, _, err = avEnableParams(map[string]any{"features": []any{"tamper_protection"}})
	if err == nil || !strings.Contains(err.Error(), "Windows Security") {
		t.Errorf("tamper protection gets guidance, got %v", err)
	}
}

func TestAvEnableName(t *testing.T) {
	for _, c := range []struct {
		features []string
		all      bool
		want     string
	}{
		{[]string{"realtime_protection"}, false, "Turn on real-time protection"},
		{[]string{"realtime_protection", "cloud_protection"}, false, "Turn on 2 Defender protections"},
		{[]string{}, true, "Turn on Defender protections"},
	} {
		if got := avEnableName(c.features, c.all); got != c.want {
			t.Errorf("%v %v: got %q, want %q", c.features, c.all, got, c.want)
		}
	}
}

func TestAvTurnsOff(t *testing.T) {
	cfg := map[string]any{"antivirus": map[string]any{
		"manage": true, "realtime_protection": false, "behavior_monitoring": true, "cloud_protection": "disabled",
		"pua_protection": "audit", "network_protection": "enabled",
	}}
	want := map[string]string{"realtime_protection": "off", "cloud_protection": "disabled", "pua_protection": "audit"}
	if got := avTurnsOff(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// Absent keys follow the agent's defaults: real-time protection and behavior monitoring stay on.
	if got := avTurnsOff(map[string]any{"antivirus": map[string]any{"manage": true}}); len(got) != 0 {
		t.Errorf("defaults: got %v", got)
	}
	cfg["antivirus"].(map[string]any)["manage"] = false
	if got := avTurnsOff(cfg); len(got) != 0 {
		t.Errorf("a policy that does not manage Defender turns nothing off, got %v", got)
	}
	if got := avTurnsOff(map[string]any{}); len(got) != 0 {
		t.Errorf("no antivirus section: got %v", got)
	}
}
