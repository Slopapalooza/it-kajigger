package core

import "testing"

func TestCheckTicketsSetting(t *testing.T) {
	ok := []map[string]any{
		{},
		{"autoclose_hours": 0.0},
		{"autoclose_hours": 72.0, "work_day_hours": 8.0},
		{"work_day_hours": 7.5},
		{"work_day_hours": 7.25},
		{"work_day_hours": nil},
		{"anything_else": "kept"},
	}
	for _, v := range ok {
		if err := checkSetting("tickets", v); err != nil {
			t.Errorf("%v: %v", v, err)
		}
	}
	bad := []map[string]any{
		{"autoclose_hours": -1.0},
		{"autoclose_hours": 8761.0},
		{"autoclose_hours": 1.5},
		{"work_day_hours": 0.0},
		{"work_day_hours": 25.0},
		{"work_day_hours": 7.1},
		{"work_day_hours": "8"},
	}
	for _, v := range bad {
		if err := checkSetting("tickets", v); err == nil {
			t.Errorf("accepted %v", v)
		}
	}
	if err := checkSetting("company", map[string]any{"work_day_hours": 99.0}); err != nil {
		t.Errorf("other settings are not checked: %v", err)
	}
}

func TestCheckSettingShapes(t *testing.T) {
	ok := map[string]map[string]any{
		"company": {"name": "Acme IT", "timezone": "", "phone": nil, "tray": map[string]any{"x": 1.0}},
		"portal":  {"enabled": true, "title": "Support", "welcome": "", "show_quotes": false},
		"choco":   {"lookup_installed": false},
	}
	for key, v := range ok {
		if err := checkSetting(key, v); err != nil {
			t.Errorf("%s %v: %v", key, v, err)
		}
	}
	bad := map[string]map[string]any{
		"company": {"name": 12.0},
		"portal":  {"enabled": "yes"},
		"choco":   {"lookup_installed": "false"},
		"tickets": {"autoclose_hours": "72"},
	}
	for key, v := range bad {
		if err := checkSetting(key, v); err == nil {
			t.Errorf("%s accepted %v", key, v)
		}
	}
	long := make([]byte, maxSettingText+1)
	for i := range long {
		long[i] = 'a'
	}
	if err := checkSetting("portal", map[string]any{"welcome": string(long)}); err == nil {
		t.Error("an over-long welcome was accepted")
	}
}

func TestCheckClientDefaults(t *testing.T) {
	for _, ok := range []string{"automatic", "manual"} {
		if err := checkSetting("client_defaults", map[string]any{"device_approval": ok}); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []any{nil, "", "auto", true, 1.0} {
		if err := checkSetting("client_defaults", map[string]any{"device_approval": bad}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
