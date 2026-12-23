package rmm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFirefoxSettings(t *testing.T) {
	s := mustNormalize(t, "firefox", `{"policies": [
		{"name": "Homepage\\URL", "value": "https://intranet.example"},
		{"name": "Homepage\\Locked", "value": true},
		{"name": "PrivateBrowsingModeAvailability", "value": 1},
		{"name": "PopupBlocking\\Allow", "value": ["https://a.example"]},
		{"name": "ExtensionSettings", "value": {"*": {"installation_mode": "blocked"}}},
		{"name": "ManagedBookmarks", "value": [{"toplevel_name": "Acme"}]}]}`)
	want := `firefox:Homepage\URL,firefox:Homepage\Locked,firefox:PrivateBrowsingModeAvailability,firefox:PopupBlocking\Allow,firefox:ExtensionSettings,firefox:ManagedBookmarks`
	if got := strings.Join(conflictKeys("firefox", s), ","); got != want {
		t.Errorf("keys = %s", got)
	}
	if scope := partScope("firefox", s); scope != "machine" {
		t.Errorf("scope = %s", scope)
	}
	deep := strings.Repeat(`{"a":`, 11) + "1" + strings.Repeat("}", 11)
	for in, msg := range map[string]string{
		`{"policies": []}`: "at least one",
		`{"policies": [{"name": "Homepage\\", "value": 1}]}`:                                         "policy name",
		`{"policies": [{"name": "\\Homepage", "value": 1}]}`:                                         "policy name",
		`{"policies": [{"name": "Homepage\\..\\X", "value": 1}]}`:                                    "policy name",
		`{"policies": [{"name": "A\\B\\C\\D\\E", "value": 1}]}`:                                      "policy name",
		`{"policies": [{"name": "PopupBlocking\\Allow\\1", "value": "https://a.example"}]}`:          "policy name",
		`{"policies": [{"name": "A", "value": 1}, {"name": "a", "value": 2}]}`:                       "twice",
		`{"policies": [{"name": "Homepage\\URL", "value": "x"}, {"name": "Homepage", "value": {}}]}`: "is inside Homepage",
		`{"policies": [{"name": "A", "value": null}]}`:                                               "required",
		`{"policies": [{"name": "A", "value": 1.5}]}`:                                                "whole number",
		`{"policies": [{"name": "A", "value": {"x": 1.5}}]}`:                                         "whole numbers",
		`{"policies": [{"name": "A", "value": {"x": 1e400}}]}`:                                       "whole numbers",
		`{"policies": [{"name": "A", "value": {"x": "a\u0000"}}]}`:                                   "NUL",
		`{"policies": [{"name": "A", "value": ["a", {"b": 1}]}]}`:                                    "only text or only objects",
		`{"policies": [{"name": "A", "value": ` + deep + `}]}`:                                       "levels",
		`{"policies": [{"name": "A", "value": {"x": "` + strings.Repeat("a", 16400) + `"}}]}`:        "16,384",
		`{"policies": [{"name": "A", "value": 1, "level": "recommended"}]}`:                          "unknown field",
	} {
		if _, err := cfgTypes["firefox"].normalize(json.RawMessage(in)); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%.90s: err = %v, want %q", in, err, msg)
		}
	}
	if partMinAgent("firefox", s) != configStage3MinAgent {
		t.Error("an offline device needs the stage 3 agent for firefox")
	}
}

func TestBraveSettings(t *testing.T) {
	s := mustNormalize(t, "browser", `{"browsers": ["chrome", "brave"], "policies": [
		{"name": "DefaultNotificationsSetting", "value": 2},
		{"name": "TorDisabled", "value": true, "browsers": ["brave"]}]}`)
	if got := strings.Join(conflictKeys("browser", s), ","); got != "chrome:DefaultNotificationsSetting,brave:DefaultNotificationsSetting,brave:TorDisabled" {
		t.Errorf("keys = %s", got)
	}
	if got := partLabel("browser", s); got != "Chrome and Brave" {
		t.Errorf("label = %s", got)
	}
	all := mustNormalize(t, "browser", `{"browsers": ["brave", "edge", "chrome"], "policies": [{"name": "A", "value": 1}]}`)
	if got := partLabel("browser", all); got != "Chrome, Edge, and Brave" {
		t.Errorf("label = %s", got)
	}
}
