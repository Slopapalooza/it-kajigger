package rmm

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestStage2Examples: the examples of docs/agent-protocol.md 16.6 to 16.17 are accepted, with their scopes and keys.
func TestStage2Examples(t *testing.T) {
	cases := []struct {
		typ, raw, scope, keys string
	}{
		{"time", `{"time_zone": "W. Europe Standard Time", "automatic_time_zone": null,
			"ntp": {"servers": ["ntp.example.com", "pool.ntp.org"], "interval_minutes": 60, "on_domain": "skip"}}`,
			"machine", "time:time_zone time:ntp"},
		{"registry", `{"hive": "machine", "skip_admins": null, "values": [
			{"path": "SOFTWARE\\Acme\\Client", "name": "Server", "type": "sz", "data": "app.acme.local"},
			{"path": "SOFTWARE\\Acme\\Client", "name": "Port", "type": "dword", "data": 8443},
			{"path": "SOFTWARE\\Acme\\Client", "name": "Legacy", "action": "delete"}]}`,
			"machine", `registry:hklm:software\acme\client|server registry:hklm:software\acme\client|port registry:hklm:software\acme\client|legacy`},
		{"registry", `{"hive": "user", "values": [{"path": "Software\\Acme", "name": "", "type": "qword", "data": "18446744073709551615", "mode": "enforce"}]}`,
			"user", `registry:hku:software\acme|`},
		{"script", `{"run_as": "system", "language": "powershell", "check": "hourly", "timeout_seconds": 300,
			"detect": "if ((Get-Service Spooler).StartType -eq 'Disabled') { exit 0 } else { exit 1 }",
			"fix": "Set-Service Spooler -StartupType Disabled; Stop-Service Spooler -Force"}`, "machine", ""},
		{"script", `{"run_as": "user", "detect": "exit 0", "skip_admins": true}`, "user", ""},
		{"power", `{"plan": "balanced",
			"ac": {"sleep_minutes": 0, "display_minutes": 15, "hibernate_minutes": null, "lid": null, "power_button": "shut_down"},
			"dc": {"sleep_minutes": 15, "display_minutes": 5, "hibernate_minutes": 180, "lid": "sleep", "power_button": "sleep"},
			"hibernate": true}`, "machine",
			"power:ac.display_minutes power:ac.power_button power:ac.sleep_minutes power:dc.display_minutes power:dc.hibernate_minutes " +
				"power:dc.lid power:dc.power_button power:dc.sleep_minutes power:hibernate power:plan"},
		{"screen_lock", `{"inactivity_lock_minutes": 15, "banner": {"title": "Acme Ltd.", "text": "Authorized use only.\nReally."},
			"hide_last_user": true, "require_ctrl_alt_del": false}`, "machine",
			"screen_lock:banner screen_lock:ctrl_alt_del screen_lock:hide_last_user screen_lock:inactivity"},
		{"wallpaper", `{"desktop": {"file": {"file_id": 21, "version_id": 57, "name": "acme-wallpaper.jpg", "sha256": "ab", "size": 1843200},
			"style": "fill", "mode": "once"}, "lock_screen": {"file": {"file_id": 22}}, "skip_admins": false}`, "user",
			"wallpaper:desktop wallpaper:lock_screen"},
		{"wallpaper", `{"lock_screen": {"file": {"file_id": 22}}}`, "machine", "wallpaper:lock_screen"},
		{"local_accounts", `{"administrator": {"rename_to": "acme-admin", "disabled": true}, "guest": {"disabled": true}}`, "machine",
			"accounts:administrator.name accounts:administrator.disabled accounts:guest.disabled"},
		{"explorer", `{"skip_admins": false, "values": {"file_extensions": {"value": true, "mode": "enforce"},
			"hidden_files": {"value": false, "mode": "once"}, "classic_context_menu": {"value": true, "mode": "once"},
			"launch_to": {"value": "this_pc", "mode": "once"}, "nav_gallery": {"value": false, "mode": "once"},
			"desktop_this_pc": {"value": true}, "show_recent": null}}`, "user",
			"explorer:classic_context_menu explorer:desktop_this_pc explorer:file_extensions explorer:hidden_files explorer:launch_to explorer:nav_gallery"},
		{"hardening", `{"smb1_off": true, "smb_signing_required": true, "llmnr_off": true, "netbios_off": true, "wdigest_off": true,
			"lsa_protection": null, "autorun_off": true, "wsh_off": false, "ps_script_block_logging": true,
			"ps_module_logging": true, "remote_assistance_off": true}`, "machine",
			"feature:smb1protocol hardening:autorun_off hardening:llmnr_off hardening:netbios hardening:ps_module_logging " +
				"hardening:ps_script_block_logging hardening:remote_assistance_off hardening:smb_signing_required hardening:wdigest_off hardening:wsh_off"},
		{"restrictions", `{"removable_storage": "read_only", "camera": "allowed", "microsoft_accounts": "no_add",
			"consumer_features": "off", "diagnostic_data": "required", "advertising_id": "off", "activity_history": "off", "location": null}`,
			"machine", "restrictions:activity_history restrictions:advertising_id restrictions:camera restrictions:consumer_features " +
				"restrictions:diagnostic_data restrictions:microsoft_accounts restrictions:removable_storage"},
		{"password_policy", `{"min_length": 12, "max_age_days": 0, "min_age_days": 1, "history": 10, "complexity": true,
			"lockout_threshold": 10, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15, "on_domain": "skip"}`, "machine",
			"password:complexity password:history password:lockout_duration_minutes password:lockout_reset_minutes " +
				"password:lockout_threshold password:max_age_days password:min_age_days password:min_length"},
		{"features_services", `{"features": [{"name": "TelnetClient", "state": "disabled"}, {"name": "NetFx3", "state": "enabled"}],
			"services": [{"name": "Spooler", "startup": "disabled", "status": "stopped"}, {"name": "WSearch", "startup": "automatic_delayed"}]}`,
			"machine", "feature:telnetclient feature:netfx3 service:spooler service:wsearch"},
	}
	for _, c := range cases {
		s := mustNormalize(t, c.typ, c.raw)
		if got := partScope(c.typ, s); got != c.scope {
			t.Errorf("%s scope %s, want %s", c.typ, got, c.scope)
		}
		if got := strings.Join(conflictKeys(c.typ, s), " "); got != c.keys {
			t.Errorf("%s keys\n got %s\nwant %s", c.typ, got, c.keys)
		}
		if strings.Contains(toJSON(s), "null") {
			t.Errorf("%s keeps a null: %s", c.typ, toJSON(s))
		}
	}
	// Defaults and the stored shape.
	if s := mustNormalize(t, "wallpaper", `{"desktop": {"file": {"file_id": 21, "version_id": 57}}}`); toJSON(s) !=
		`{"desktop":{"file":{"file_id":21},"mode":"once","style":"fill"},"skip_admins":false}` {
		t.Fatalf("wallpaper keeps only file_id: %s", toJSON(s))
	}
	if s := mustNormalize(t, "script", `{"run_as": "system", "detect": "exit 0"}`); s["check"] != "hourly" || s["language"] != "powershell" ||
		toJSON(s["timeout_seconds"]) != "300" || s["skip_admins"] != nil {
		t.Fatalf("script defaults: %v", s)
	}
	if s := mustNormalize(t, "registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "B", "type": "binary", "data": "0AfF"}]}`); !strings.Contains(toJSON(s), `"data":"0aff"`) {
		t.Fatalf("binary data: %s", toJSON(s))
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestStage2Refusals: what each stage 2 type refuses, with the field it names.
func TestStage2Refusals(t *testing.T) {
	reg := func(hive, path, name string) string {
		b, _ := json.Marshal(map[string]any{"hive": hive, "values": []any{map[string]any{"path": path, "name": name, "type": "dword", "data": 1}}})
		return string(b)
	}
	bad := []struct{ typ, raw, want string }{
		// Common rules: unknown fields, empty parts.
		{"time", `{"time_zone": "UTC", "dst": true}`, "unknown field"},
		{"time", `{}`, "set at least one setting"},
		{"time", `{"time_zone": null}`, "set at least one setting"},
		{"power", `{"ac": {"sleep_minutes": 1, "turbo": true}}`, "unknown field"},
		{"hardening", `{"smb3_off": true}`, "settings.smb3_off: unknown field"},
		{"restrictions", `{"bluetooth": "off"}`, "settings.bluetooth: unknown field"},
		{"password_policy", `{"max_length": 4}`, "settings.max_length: unknown field"},
		{"password_policy", `{"on_domain": "force"}`, "set at least one setting"},
		{"explorer", `{"values": {"ribbon": {"value": true}}}`, "settings.values.ribbon: unknown setting"},
		{"explorer", `{"values": {}}`, "set at least one value"},
		{"explorer", `{"values": {"bogus": null}}`, "settings.values.bogus: unknown setting"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\Spooler`, "Start"), "use the features_services type"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\Spooler`, "DelayedAutostart"), "use the features_services type"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "MaxCacheTtl"), "the service dnscache"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\WinDefend`, "Start"), "the service windefend"},
		{"registry", reg("machine", `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`, "EnableFirewall"), "firewall store"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\UserManager\Parameters`, "x"), "the service usermanager"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Control\SecurityProviders`, "SecurityProviders"), "loaded into LSASS"},
		{"features_services", `{"services": [{"name": "Appinfo", "startup": "disabled"}]}`, "never managed"},
		{"features_services", `{"services": [{"name": "wcmsvc", "startup": "disabled"}]}`, "never managed"},
		{"features_services", `{"services": [{"name": "UserManager", "startup": "disabled"}]}`, "never managed"},
		{"password_policy", `{"lockout_threshold": 5, "lockout_duration_minutes": 0}`, "at least 1 when a lockout threshold is set"},
		// time
		{"time", `{"time_zone": "Mars Standard Time"}`, "settings.time_zone"},
		{"time", `{"time_zone": "UTC", "automatic_time_zone": true}`, "settings.automatic_time_zone"},
		{"time", `{"ntp": {"servers": []}}`, "1 to 5 servers"},
		{"time", `{"ntp": {"servers": ["bad_host.example"]}}`, "settings.ntp.servers[0]"},
		{"time", `{"ntp": {"servers": ["a.example", "A.example"]}}`, "listed twice"},
		{"time", `{"ntp": {"servers": ["a.example"], "interval_minutes": 10}}`, "settings.ntp.interval_minutes"},
		// registry: the never-written list, typed places, paths, data
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\ITKJEndpointAgent`, "Start"), "IT-Kajigger's own"},
		{"registry", reg("machine", `SOFTWARE\Acme`, "itkjFlag"), "IT-Kajigger's own"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Control\Lsa\OSConfig`, "Security Packages"), "LSASS"},
		{"registry", reg("machine", `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe`, "Debugger"), "hijacks"},
		{"registry", reg("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell"), "every sign-in"},
		{"registry", reg("machine", `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`, `C:\x`), "antivirus"},
		{"registry", reg("machine", `SOFTWARE\Classes\CLSID\{648CD6F3-87E8-46E0-837C-79732EC4E3B4}\InprocServer32`, ""), "JIT module"},
		{"registry", reg("user", `Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}`, ""), "classes hive"},
		{"registry", reg("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "InactivityTimeoutSecs"), "use the screen_lock type"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{1234}`, "NetbiosOptions"), "use the hardening type"},
		{"registry", reg("machine", `SOFTWARE\Policies\Google\Chrome\Recommended`, "HomepageLocation"), "use the browser type"},
		{"registry", reg("machine", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"), "use the hardening type"},
		{"registry", reg("user", `Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`, "HideFileExt"), "use the explorer type"},
		{"registry", reg("machine", `SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings`, "Enabled"), "use the hardening type"},
		{"registry", reg("machine", `SYSTEM\ControlSet001\Services\Acme`, "Start"), `must start with SOFTWARE\ or SYSTEM\CurrentControlSet\`},
		{"registry", reg("machine", `SAM\SAM`, "x"), `must start with`},
		{"registry", reg("machine", `SOFTWARE\\Acme`, "x"), "no empty key names"},
		{"registry", reg("machine", `SOFTWARE\Acme\..`, "x"), "is not a key name"},
		{"registry", reg("machine", `SOFTWARE\A|B`, "x"), "is not a key name"},
		{"registry", `{"hive": "machine", "values": []}`, "1 to 100 values"},
		{"registry", `{"hive": "machine", "skip_admins": true, "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete"}]}`, "only with hive user"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete", "mode": "once"}]}`, "only with hive user"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete", "data": 1}]}`, "takes no type or data"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete"}, {"path": "software\\a", "name": "X", "action": "delete"}]}`, "the same value as settings.values[0]"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "type": "dword", "data": 4294967296}]}`, "settings.values[0].data"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "type": "qword", "data": 5}]}`, "decimal text"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "type": "binary", "data": "abc"}]}`, "hex text"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "type": "multi_sz", "data": ["a", ""]}]}`, "[1]: 1 to 16,384"},
		{"registry", `{"hive": "machine", "values": [{"path": "SOFTWARE\\A", "type": "sz", "data": "a"}]}`, "settings.values[0].name: required"},
		// script
		{"script", `{"run_as": "system"}`, "settings.detect"},
		{"script", `{"run_as": "system", "detect": "` + strings.Repeat("x", cfgScriptMax+1) + `"}`, "1 to 65,536"},
		{"script", `{"run_as": "system", "detect": "exit 0", "fix": ""}`, "settings.fix"},
		{"script", `{"run_as": "system", "detect": "exit 0", "skip_admins": false}`, "only with run_as user"},
		{"script", `{"run_as": "system", "detect": "exit 0", "language": "python"}`, "settings.language"},
		{"script", `{"run_as": "system", "detect": "exit 0", "timeout_seconds": 5}`, "settings.timeout_seconds"},
		// power, screen lock
		{"power", `{"ac": {"sleep_minutes": 1441}}`, "settings.ac.sleep_minutes"},
		{"power", `{"dc": {"lid": "explode"}}`, "settings.dc.lid"},
		{"power", `{"plan": "ultimate"}`, "settings.plan"},
		{"screen_lock", `{"banner": {"title": "Hi"}}`, "settings.banner.text"},
		{"screen_lock", `{"inactivity_lock_minutes": 0}`, "settings.inactivity_lock_minutes"},
		// wallpaper
		{"wallpaper", `{"lock_screen": {"file": {"file_id": 2}}, "skip_admins": true}`, "only with desktop"},
		{"wallpaper", `{"desktop": {"style": "fill"}}`, "settings.desktop.file"},
		{"wallpaper", `{"desktop": {"file": {"file_id": 1, "path": "C:\\x.jpg"}}}`, "unknown field"},
		// local accounts
		{"local_accounts", `{"administrator": {"rename_to": "Administrator"}}`, "rename_to"},
		{"local_accounts", `{"administrator": {"rename_to": "a/b"}}`, "rename_to"},
		{"local_accounts", `{"administrator": {"rename_to": ". ."}}`, "rename_to"},
		{"local_accounts", `{"administrator": {"rename_to": "` + strings.Repeat("a", 21) + `"}}`, "rename_to"},
		// hardening, restrictions, password policy
		{"hardening", `{"wdigest_off": false}`, "settings.wdigest_off"},
		{"hardening", `{"llmnr_off": "yes"}`, "settings"},
		{"restrictions", `{"camera": "read_only"}`, "settings.camera"},
		{"password_policy", `{"min_length": 15}`, "settings.min_length"},
		{"password_policy", `{"max_age_days": 30, "min_age_days": 30}`, "settings.min_age_days"},
		{"password_policy", `{"lockout_duration_minutes": 5, "lockout_reset_minutes": 15}`, "settings.lockout_duration_minutes"},
		{"password_policy", `{"lockout_reset_minutes": 0}`, "settings.lockout_reset_minutes"},
		{"password_policy", `{"history": 3, "on_domain": "always"}`, "settings.on_domain"},
		// features and services
		{"features_services", `{"features": [], "services": []}`, "at least one feature or service"},
		{"features_services", `{"services": [{"name": "ITKJ-Remote", "startup": "disabled"}]}`, "IT-Kajigger's own"},
		{"features_services", `{"services": [{"name": "dnscache", "startup": "disabled"}]}`, "cut the agent off"},
		{"features_services", `{"services": [{"name": "W32Time", "startup": "disabled"}]}`, "time type"},
		{"features_services", `{"services": [{"name": "a\\b", "startup": "manual"}]}`, "settings.services[0].name"},
		{"features_services", `{"services": [{"name": "Spooler", "startup": "manual"}, {"name": "SPOOLER", "startup": "disabled"}]}`, "listed twice"},
		{"features_services", `{"services": [{"name": "Spooler", "startup": "boot"}]}`, "settings.services[0].startup"},
		{"features_services", `{"features": [{"name": "Windows-Defender-Default-Definitions", "state": "disabled"}]}`, "antivirus"},
		{"features_services", `{"features": [{"name": "MicrosoftWindowsPowerShellRoot", "state": "disabled"}]}`, "scripts need it"},
		{"features_services", `{"features": [{"name": "Telnet Client", "state": "disabled"}]}`, "settings.features[0].name"},
	}
	for _, c := range bad {
		if _, err := normalizeSettings(cfgTypes[c.typ], json.RawMessage(c.raw)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s: err = %v, want %q", c.typ, cutRunes(c.raw, 120), err, c.want)
		}
	}
	// PowerShell 2 may be turned off; a registry value next to a typed place is fine.
	mustNormalize(t, "features_services", `{"features": [{"name": "MicrosoftWindowsPowerShellV2Root", "state": "disabled"}]}`)
	mustNormalize(t, "registry", reg("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA"))
	mustNormalize(t, "registry", reg("machine", `SYSTEM\CurrentControlSet\Services\NetBT\Parameters`, "NetbiosOptions"))
	mustNormalize(t, "registry", reg("machine", `SYSTEM\CurrentControlSet\Services\Spooler\Parameters`, "Start"))
}

// TestStage2Bundles: multiple per type, and conflict keys shared across types within one bundle.
func TestStage2Bundles(t *testing.T) {
	p := func(raw string) []cfgPartInput {
		var in []cfgPartInput
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			t.Fatal(err)
		}
		return in
	}
	ok := `[{"type": "registry", "settings": {"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete"}]}},
		{"type": "registry", "settings": {"hive": "user", "values": [{"path": "Software\\A", "name": "x", "action": "delete"}]}},
		{"type": "script", "settings": {"run_as": "system", "detect": "exit 0"}},
		{"type": "script", "settings": {"run_as": "system", "detect": "exit 0"}}]`
	if _, err := applyParts(nil, p(ok)); err != nil {
		t.Fatalf("multiple registry and script parts: %v", err)
	}
	for raw, want := range map[string]string{
		`[{"type": "power", "settings": {"plan": "balanced"}}, {"type": "power", "settings": {"hibernate": true}}]`: "both Power",
		`[{"type": "hardening", "settings": {"smb1_off": true}},
		  {"type": "features_services", "settings": {"features": [{"name": "SMB1Protocol", "state": "disabled"}]}}]`: "both set feature:smb1protocol",
		`[{"type": "registry", "settings": {"hive": "machine", "values": [{"path": "SOFTWARE\\A", "name": "x", "action": "delete"}]}},
		  {"type": "registry", "settings": {"hive": "machine", "values": [{"path": "software\\a", "name": "X", "action": "delete"}]}}]`: "both set registry:hklm",
	} {
		if _, err := applyParts(nil, p(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", raw, err, want)
		}
	}
	if len(windowsTimeZones) < 130 || !windowsTimeZones["W. Europe Standard Time"] || !windowsTimeZones["UTC"] {
		t.Fatalf("time zone list: %d", len(windowsTimeZones))
	}
	// Offline devices: stage 2 types need configStage2MinAgent; the item's state names the version.
	m := &module{hub: newHub()}
	if ok, typeOK := m.configSupport(-1, "0.1.43"); ok || typeOK("time") {
		t.Fatal("0.1.43 supports nothing")
	}
	if ok, typeOK := m.configSupport(-1, configStage2MinAgent); !ok || !typeOK("time") || !typeOK("wifi") {
		t.Fatal("the stage 2 version supports stage 2 types")
	}
	for _, s := range []string{"waiting_download", "waiting_restart"} {
		if cfgStateGroup(s) != "waiting" || !cfgItemStates[s] || !cfgKeyStates[s] {
			t.Errorf("%s is not a waiting state", s)
		}
	}
	rc := &resolvedConfig{Revision: 1}
	if st, detail := cfgDeviceState(rc, &resolvedPart{Type: "wallpaper", Problem: "the image is not available to this client"}, nil); st != "failed" ||
		detail != "the image is not available to this client" {
		t.Fatalf("wallpaper problem: %s %s", st, detail)
	}
	// A part the server cannot send claims no key, so a weaker one applies.
	loaded := map[int64]resolvedConfig{
		1: {ID: 1, Parts: []resolvedPart{{ID: 11, Type: "wallpaper", Keys: []string{"wallpaper:desktop"}, Problem: "x"}}},
		2: {ID: 2, Parts: []resolvedPart{{ID: 21, Type: "wallpaper", Keys: []string{"wallpaper:desktop"}}}},
	}
	out := settleConflicts([]int64{1, 2}, loaded, nil, func(string) bool { return true }, true)
	if out[0].Parts[0].Sent() || !out[1].Parts[0].Sent() || len(out[1].Parts[0].Skip) != 0 {
		t.Fatalf("problem part: %+v", out)
	}
	if wallpaperFileProblem("a.JPEG", 10) != "" || wallpaperFileProblem("a.gif", 10) == "" || wallpaperFileProblem("a.png", wallpaperMaxSize+1) == "" {
		t.Fatal("wallpaper file checks")
	}
}

// TestConfigurationSizeCaps: a configuration's settings take at most 1 MiB, and a device's section at most 3 MiB,
// strongest parts first.
func TestConfigurationSizeCaps(t *testing.T) {
	script := func(n int) cfgPartInput {
		raw, _ := json.Marshal(map[string]any{"run_as": "system", "detect": strings.Repeat("x", n)})
		return cfgPartInput{Type: "script", Settings: raw}
	}
	parts := make([]cfgPartInput, 16)
	for i := range parts {
		parts[i] = script(cfgScriptMax)
	}
	if _, err := applyParts(nil, parts); err == nil || !strings.Contains(err.Error(), "at most 1 MiB") {
		t.Fatalf("16 full scripts: %v", err)
	}
	if _, err := applyParts(nil, parts[:15]); err != nil {
		t.Fatalf("15 full scripts: %v", err)
	}
	big := map[string]any{"detect": strings.Repeat("y", 900_000)}
	var configs []resolvedConfig
	for i := int64(1); i <= 5; i++ {
		configs = append(configs, resolvedConfig{ID: i, Revision: 1, Parts: []resolvedPart{
			{ID: i * 10, Type: "script", Settings: big}, {ID: i*10 + 1, Type: "time", Settings: map[string]any{"time_zone": "UTC"}}}})
	}
	configs[0].Parts[1].Unsupported = true
	capConfigSize(configs)
	var sent []int64
	size := 0
	for i := range configs {
		for j := range configs[i].Parts {
			rp := &configs[i].Parts[j]
			if rp.Sent() {
				sent = append(sent, rp.ID)
				b, _ := json.Marshal(cfgItem(&configs[i], rp))
				size += len(b)
			} else if !rp.Unsupported && rp.Problem != cfgTooLarge {
				t.Fatalf("part %d not sent without the size problem: %+v", rp.ID, rp)
			}
		}
	}
	// The first three scripts fit, with the time parts between them; everything from the fourth script on waits.
	if toJSON(sent) != "[10,20,21,30,31]" || size > cfgSectionMax {
		t.Fatalf("sent %v (%d bytes)", sent, size)
	}
	if st, detail := cfgDeviceState(&configs[4], &configs[4].Parts[0], nil); st != "failed" || detail != cfgTooLarge {
		t.Fatalf("state: %s %s", st, detail)
	}
}
