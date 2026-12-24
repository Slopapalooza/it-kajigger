package compliance

import (
	"strings"
	"testing"
	"time"

	"kajigger/internal/antivirus"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func healthy() *facts {
	seen, name := now.Add(-time.Hour), "Microsoft Windows 11 Pro"
	return &facts{
		device:    Device{Type: "laptop", OSName: &name, LastSeenAt: &seen},
		osVersion: "10.0.26200", osBuild: "26200.7309", encryptionAt: &seen, lastScanAt: &seen, configs: Configurations{Count: 2},
		encryption: []byte(`{"supported": true, "readiness": {"mount_point": "C:"}, "volumes": [{"mount_point": "C:", "protection": "on", "status": "fully_encrypted"}]}`),
		firewall:   []byte(`{"running": true, "profiles": {"domain": true, "private": true, "public": true}, "products": []}`),
		av:         []byte(`{"antivirus_enabled": true, "realtime_enabled": true, "signature_age_days": 1, "running_mode": "Normal"}`),
		avReported: true,
		avState:    "current",
	}
}

func TestChecks(t *testing.T) {
	two := now.Add(-20 * 24 * time.Hour)
	seen := time.Date(2026, 12, 22, 18, 10, 0, 0, time.UTC)
	for _, c := range []struct {
		name, check string
		change      func(*facts, *Settings)
		state       string // of the check
		device      string
		detail      string
	}{
		{"all good", "encryption", func(*facts, *Settings) {}, Pass, Pass, "is on"},
		{"off", "encryption", func(f *facts, _ *Settings) {
			f.encryption = []byte(`{"supported": true, "volumes": [{"mount_point": "C:", "protection": "off", "status": "fully_decrypted"}]}`)
		}, Fail, Fail, "not encrypted"},
		{"suspended", "encryption", func(f *facts, _ *Settings) {
			f.encryption = []byte(`{"supported": true, "volumes": [{"mount_point": "C:", "protection": "off", "status": "fully_encrypted"}]}`)
		}, Fail, Fail, "does not protect"},
		{"never reported", "encryption", func(f *facts, _ *Settings) { f.encryptionAt = nil }, Unknown, Unknown, ""},
		{"a server by default", "encryption", func(f *facts, _ *Settings) { f.device.Type, f.encryptionAt = "server", nil }, NotApplicable, Pass, ""},
		{"a server when all count", "encryption", func(f *facts, s *Settings) {
			f.device.Type, f.encryptionAt, s.EncryptionFor = "server", nil, "all"
		}, Unknown, Unknown, ""},
		{"a desktop when laptops count", "encryption", func(f *facts, s *Settings) {
			f.device.Type, f.encryptionAt, s.EncryptionFor = "desktop", nil, "laptops"
		}, NotApplicable, Pass, ""},
		{"a check that does not count", "encryption", func(f *facts, s *Settings) { f.encryptionAt, s.Checks["encryption"] = nil, false }, Unknown, Pass, ""},
		{"excused", "encryption", func(f *facts, _ *Settings) {
			f.encryptionAt, f.device.Exceptions = nil, map[string]Exception{"encryption": {Reason: "Kiosk"}}
		}, Excepted, Pass, ""},
		{"an exception that is not needed", "encryption", func(f *facts, _ *Settings) {
			f.device.Exceptions = map[string]Exception{"encryption": {Reason: "Kiosk"}}
		}, Pass, Pass, ""},
		{"old agent", "firewall", func(f *facts, _ *Settings) { f.firewall = nil }, Unknown, Unknown, "0.1.44"},
		{"json null", "firewall", func(f *facts, _ *Settings) { f.firewall = []byte("null") }, Unknown, Unknown, ""},
		{"two profiles off", "firewall", func(f *facts, _ *Settings) {
			f.firewall = []byte(`{"running": true, "profiles": {"domain": true, "private": false, "public": false}}`)
		}, Fail, Fail, "private and public networks"},
		{"service stopped", "firewall", func(f *facts, _ *Settings) {
			f.firewall = []byte(`{"running": false, "profiles": {"domain": true, "private": true, "public": true}}`)
		}, Fail, Fail, "not running"},
		{"another firewall", "firewall", func(f *facts, _ *Settings) {
			f.firewall = []byte(`{"running": true, "profiles": {"domain": false}, "products": ["Other Firewall"]}`)
		}, Pass, Pass, "Other Firewall"},
		{"Defender off", "antivirus", func(f *facts, _ *Settings) { f.av = []byte(`{"antivirus_enabled": false}`) }, Fail, Fail, "off"},
		{"another antivirus", "antivirus", func(f *facts, _ *Settings) {
			f.av, f.otherProducts = []byte(`{"antivirus_enabled": false}`), []byte(`[{"name": "Other AV", "enabled": true}]`)
		}, Pass, Pass, "Other AV"},
		{"another antivirus, off", "antivirus", func(f *facts, _ *Settings) {
			f.av, f.otherProducts = []byte(`{"antivirus_enabled": false}`), []byte(`[{"name": "Other AV", "enabled": false}]`)
		}, Fail, Fail, ""},
		{"old definitions", "antivirus", func(f *facts, _ *Settings) {
			f.av = []byte(`{"antivirus_enabled": true, "realtime_enabled": true, "signature_age_days": 9}`)
		}, Fail, Fail, "9 days"},
		{"empty status", "antivirus", func(f *facts, _ *Settings) { f.av = []byte(`{}`) }, Unknown, Unknown, ""},
		{"no current report", "antivirus", func(f *facts, _ *Settings) { f.avState, f.avReportedAt = antivirus.Overdue, &two }, Unknown, Unknown, "the last one came 20 days ago"},
		{"no current report, another antivirus in the last one", "antivirus", func(f *facts, _ *Settings) {
			f.avState, f.otherProducts = antivirus.Overdue, []byte(`[{"name": "Other AV", "enabled": true}]`)
		}, Unknown, Unknown, "no current antivirus report"},
		{"protected when last online", "antivirus", func(f *facts, _ *Settings) { f.avState, f.avLastOnline = antivirus.Kept, &seen }, Pass, Pass,
			"Protected when last online, Dec 22, 6:10 PM"},
		{"off when last online", "antivirus", func(f *facts, _ *Settings) {
			f.avState, f.avLastOnline, f.av = antivirus.Kept, &seen, []byte(`{"antivirus_enabled": true, "realtime_enabled": false}`)
		}, Fail, Fail, "When last online, Dec 22, 6:10 PM: Real-time protection is off"},
		{"old definitions when last online", "antivirus", func(f *facts, _ *Settings) {
			f.avState, f.avLastOnline, f.av = antivirus.Kept, &seen, []byte(`{"antivirus_enabled": true, "realtime_enabled": true, "signature_age_days": 9}`)
		}, Fail, Fail, "When last online, Dec 22, 6:10 PM: Microsoft Defender's definitions are 9 days old"},
		{"nothing known when last online", "antivirus", func(f *facts, _ *Settings) {
			f.avState, f.avLastOnline, f.av = antivirus.Kept, &seen, nil
		}, Unknown, Unknown, "The device reports no antivirus"},
		{"no antivirus report yet", "antivirus", func(f *facts, _ *Settings) { f.av, f.avReported = nil, false }, Unknown, Unknown, "Not known yet"},
		{"an agent that cannot tell", "antivirus", func(f *facts, _ *Settings) { f.avState = antivirus.OldAgent }, Unknown, Unknown, "This version of the agent"},
		{"no current report, excused", "antivirus", func(f *facts, _ *Settings) {
			f.avState, f.device.Exceptions = antivirus.Overdue, map[string]Exception{"antivirus": {Reason: "Kiosk"}}
		}, Excepted, Pass, ""},
		{"overdue updates", "updates", func(f *facts, _ *Settings) { f.overdue, f.oldest = 3, &two }, Fail, Fail, "3 critical or important updates have been missing for up to 20 days"},
		{"overdue and blocked updates", "updates", func(f *facts, _ *Settings) { f.overdue, f.oldest, f.device.BlockedUpdates = 1, &two, 2 }, Fail, Fail,
			"1 critical or important update has been missing for 20 days (2 blocked updates do not count)"},
		{"a blocked update", "updates", func(f *facts, _ *Settings) { f.device.BlockedUpdates = 1 }, Pass, Pass, "(1 blocked update does not count)"},
		{"never scanned", "updates", func(f *facts, _ *Settings) { f.lastScanAt = nil }, Unknown, Unknown, ""},
		{"an old scan", "updates", func(f *facts, s *Settings) {
			old := now.Add(-40 * 24 * time.Hour)
			f.lastScanAt, s.StaleDays = &old, 365
		}, Unknown, Unknown, "40 days ago"},
		{"a scan older than a device may be offline", "updates", func(f *facts, s *Settings) { f.lastScanAt, s.StaleDays = &two, 7 }, Pass, Pass, ""},
		{"failed configuration", "configurations", func(f *facts, _ *Settings) { f.configs.Failed = []string{"Office Wi-Fi"} }, Fail, Fail, "Office Wi-Fi"},
		{"differs", "configurations", func(f *facts, _ *Settings) { f.configs.Differ = []string{"Baseline"} }, Fail, Fail, "Differs from: Baseline"},
		{"not applied yet", "configurations", func(f *facts, _ *Settings) { f.configs.Waiting = []string{"Baseline", "Office Wi-Fi"} }, Unknown, Unknown,
			"Not applied yet: Baseline, Office Wi-Fi"},
		{"one failed, one waits", "configurations", func(f *facts, _ *Settings) {
			f.configs.Failed, f.configs.Waiting = []string{"Baseline"}, []string{"Office Wi-Fi"}
		}, Fail, Fail, "Failed: Baseline"},
		{"all applied", "configurations", func(*facts, *Settings) {}, Pass, Pass, "All are applied"},
		{"unread", "configurations", func(f *facts, _ *Settings) { f.configs = Configurations{Unread: true} }, Unknown, Unknown, "could not be read"},
		{"none", "configurations", func(f *facts, _ *Settings) { f.configs = Configurations{} }, NotApplicable, Pass, ""},
		{"long offline", "windows", func(f *facts, _ *Settings) { old := now.Add(-40 * 24 * time.Hour); f.device.LastSeenAt = &old }, Unknown, Unknown, "30 days"},
		{"long offline, now back", "windows", func(f *facts, _ *Settings) {
			old := now.Add(-40 * 24 * time.Hour)
			f.device.LastSeenAt, f.device.Online = &old, true
		}, Pass, Pass, ""},
	} {
		f, s := healthy(), Defaults()
		c.change(f, &s)
		evaluate(f, s, now)
		r := f.device.Results[c.check]
		if r.State != c.state || f.device.State != c.device || !strings.Contains(r.Detail, c.detail) {
			t.Errorf("%s: check %s (%s), device %s; want %s, %s", c.name, r.State, r.Detail, f.device.State, c.state, c.device)
		}
	}
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{10 * time.Minute: "less than an hour ago", 90 * time.Minute: "1 hour ago", 47 * time.Hour: "47 hours ago", 50 * time.Hour: "2 days ago"} {
		if got := ago(d); got != want {
			t.Errorf("%s: %s, want %s", d, got, want)
		}
	}
}

// One failure decides the device's state, whatever else is unknown.
func TestFailBeatsUnknown(t *testing.T) {
	f, s := healthy(), Defaults()
	f.encryptionAt, f.configs.Failed, f.lastScanAt = nil, []string{"x"}, nil
	evaluate(f, s, now)
	if f.device.State != Fail {
		t.Errorf("state %s", f.device.State)
	}
	if c := Count([]Device{f.device}); c.Total != 1 || c.Fail != 1 || c.Checks["encryption"][Unknown] != 1 || c.Checks["configurations"][Fail] != 1 {
		t.Errorf("tally: %+v", c)
	}
}

func TestWindowsSupport(t *testing.T) {
	for _, c := range []struct{ name, version, build, state, detail string }{
		{"Microsoft Windows 11 Pro", "10.0.26200", "26200", Pass, "October 12, 2027"},
		{"Microsoft Windows 11 Enterprise", "10.0.26200", "26200.1", Pass, "October 10, 2028"},
		{"Microsoft Windows 11 Pro", "10.0.26100", "26100", Fail, "24H2 no longer"},
		{"Microsoft Windows 11 Pro Education", "10.0.26100", "26100", Fail, "24H2"},
		{"Microsoft Windows 11 Education", "10.0.26100", "26100", Pass, "October 12, 2027"},
		{"Microsoft Windows 11 Enterprise LTSC", "", "26100", Pass, "October 9, 2029"},
		{"Microsoft Windows 11 IoT Enterprise LTSC", "", "26100", Pass, "October 10, 2034"},
		{"Microsoft Windows 10 Pro", "10.0.19045", "", Fail, "Windows 10 22H2"},
		{"Microsoft Windows 10 Enterprise LTSC", "", "19044", Pass, "January 12, 2027"},
		{"Microsoft Windows 10 Pro", "", "10240", Fail, "build 10240"},
		{"Microsoft Windows 11 Pro", "", "29500", Pass, "newer"},
		{"Microsoft Windows Server 2019 Standard", "10.0.17763", "17763", Pass, "January 9, 2029"},
		{"Microsoft Windows Server 2012 R2 Standard", "6.3.9600", "9600", Fail, "no longer"},
		{"Microsoft Windows Server 2025 Datacenter", "", "26100", Pass, "November 14, 2034"},
		{"", "", "", Unknown, ""},
	} {
		r := windowsSupport(c.name, c.version, c.build, now)
		if r.State != c.state || !strings.Contains(r.Detail, c.detail) {
			t.Errorf("%s %s%s: %s (%s); want %s (%s)", c.name, c.version, c.build, r.State, r.Detail, c.state, c.detail)
		}
	}
	// Server 2016 stops on January 12, 2027: the last day still counts, the next does not.
	if r := windowsSupport("Windows Server 2016", "", "14393", time.Date(2027, 1, 12, 20, 0, 0, 0, time.UTC)); r.State != Pass {
		t.Errorf("last day: %+v", r)
	}
	if r := windowsSupport("Windows Server 2016", "", "14393", time.Date(2027, 1, 14, 0, 0, 0, 0, time.UTC)); r.State != Fail {
		t.Errorf("after the end: %+v", r)
	}
}

func TestSettingsCheck(t *testing.T) {
	if err := Defaults().Check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"unknown check": func(s *Settings) { s.Checks["tpm"] = true },
		"nothing counts": func(s *Settings) {
			for id := range s.Checks {
				s.Checks[id] = false
			}
		},
		"encryption for": func(s *Settings) { s.EncryptionFor = "phones" },
		"no days":        func(s *Settings) { s.UpdateDays = 0 },
	} {
		s := Defaults()
		change(&s)
		if s.Check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
