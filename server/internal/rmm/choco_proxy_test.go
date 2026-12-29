package rmm

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestChocoProxyIsCheckedWhenAPolicyIsSaved(t *testing.T) {
	m := &module{}
	for _, c := range []struct{ proxy, want string }{ // want "" = accepted
		{`{"address": "proxy.example.com", "port": 8080}`, ""},
		{`{"address": "proxy", "port": 1}`, ""},
		{`{"address": "10.0.0.5", "port": 65535}`, ""},
		{`{"address": "fd00::5", "port": 3128}`, ""},
		{`{"address": "", "port": 0}`, ""},
		{`{"address": null, "port": null}`, ""},
		{`null`, ""},
		{`{"address": "proxy.example.com"}`, "enter the port too"},
		{`{"port": 8080}`, "enter the address too"},
		{`{"address": "", "port": 8080}`, "enter the address too"},
		{`{"address": "proxy", "port": 65536}`, "1 to 65535"},
		{`{"address": "proxy", "port": -1}`, "1 to 65535"},
		{`{"address": "proxy", "port": "8080"}`, "invalid shape"},
		{`{"address": "proxy", "port": 80.5}`, "invalid shape"},
		{`"proxy:8080"`, "invalid shape"},
		{`{"address": "http://proxy", "port": 8080}`, "alone"},
		{`{"address": "proxy:8080", "port": 8080}`, "alone"},
		{`{"address": "user:secret@proxy", "port": 8080}`, "alone"},
		{`{"address": "proxy --force", "port": 8080}`, "alone"},
		{`{"address": "--force", "port": 8080}`, "alone"},
		{`{"address": "proxy\n", "port": 8080}`, "alone"},
		{`{"address": " proxy", "port": 8080}`, "alone"},
		{`{"address": "proxy/path", "port": 8080}`, "alone"},
		{`{"address": "proxy\"", "port": 8080}`, "alone"},
		{`{"address": "10.0.0.300", "port": 8080}`, "alone"},
		{`{"address": "` + strings.Repeat("a", 64) + `", "port": 8080}`, "alone"},
	} {
		cfg := mustJSON(t, `{"third_party": {"proxy": `+c.proxy+`}}`)
		// A device's own overrides go through the same checks.
		for what, err := range map[string]error{"policy": m.validatePolicyConfig(cfg), "overrides": m.validateOverrides(cfg)} {
			switch {
			case c.want == "" && err != nil:
				t.Errorf("%s %s: refused: %v", what, c.proxy, err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("%s %s: got %v, want an error with %q", what, c.proxy, err, c.want)
			}
		}
	}
}

// The agent's tests read the same sample.
func TestChocoProxyForTheAgent(t *testing.T) {
	section := func(cfg map[string]any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(cfg)
		var pc PolicyConfig
		if err := json.Unmarshal(b, &pc); err != nil {
			t.Fatal(err)
		}
		return pc.ThirdParty.Proxy.chocolateySection()
	}
	office := mustJSON(t, `{"third_party": {"enabled": true, "proxy": {"address": "proxy.example.com", "port": 8080}}}`)
	b, _ := json.Marshal(map[string]any{"chocolatey": section(office)})
	if got, want := mustJSON(t, string(b)), sampleFrame(t, "policy-chocolatey-proxy.json"); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v, the sample is %v", got, want)
	}

	// A policy without a proxy is sent as before, whatever else the section has.
	for _, cfg := range []string{workstationPolicy, serverPolicy, `{}`, `{"third_party": {"proxy": null}}`} {
		if s := section(mustJSON(t, cfg)); s != nil {
			t.Fatalf("a section without a proxy: %v", s)
		}
	}

	// A stronger policy: silent about the proxy, with another one, and with none.
	for child, want := range map[string]string{
		`{"third_party": {"enabled": false}}`:                               "proxy.example.com",
		`{"third_party": {"proxy": {"address": "10.0.0.5", "port": 3128}}}`: "10.0.0.5",
		`{"third_party": {"proxy": {"address": "", "port": 0}}}`:            "",
	} {
		got := ""
		if s := section(mergeConfig(office, mustJSON(t, child))); s != nil {
			got = s["proxy"].(map[string]any)["address"].(string)
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", child, got, want)
		}
	}
}

// Chocolatey only says that it did not find a package, or that a script failed. The agent's error has the reason.
func TestChocoProxyIsNamedAsTheReason(t *testing.T) {
	const why = "Chocolatey could not reach the proxy 10.0.0.5:8080, set in this device's policy (exit code 1)"
	notFound := "Failures\r\n - zoom - zoom not installed. The package was not found with the source(s) listed.\r\n Source(s): 'http://packages.example.test/api/v2/'\r\n"
	if got := softwareFailureReason("zoom", "failed", why, notFound, "0.1.50"); got != why {
		t.Errorf("an install: %q", got)
	}
	replace := "installing zoom failed (" + why + "); removed before that: Zoom 5.1"
	if got := softwareFailureReason("zoom", "failed", replace, notFound, "0.1.50"); got != replace {
		t.Errorf("a replace: %q", got)
	}
	if got := softwareFailureReason("zoom", "failed", "exit code 1", notFound, "0.1.50"); !strings.Contains(got, "not found with the source(s)") {
		t.Errorf("without a proxy: %q", got)
	}

	// In an update run only what comes from the proxy is blamed on it.
	run := func(jobErr string) map[string]string {
		failures := chocoUpgradeFailures("Failures\r\n - zoom (exited 404) - Error while running 'C:\\x\\zoom\\tools\\chocolateyInstall.ps1'.\r\n" +
			" - vlc (exited 1603) - Error while running 'C:\\x\\vlc\\tools\\chocolateyInstall.ps1'.\r\n")
		blameChocoProxy(failures, jobErr)
		return failures
	}
	if got := run(why); got["zoom"] != why || !strings.HasPrefix(got["vlc"], "Exit code 1603: ") {
		t.Errorf("an update run: %v", got)
	}
	if got := run("exit code 404"); !strings.HasPrefix(got["zoom"], "Exit code 404: ") {
		t.Errorf("an update run without a proxy: %v", got)
	}
}
