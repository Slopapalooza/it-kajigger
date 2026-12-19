package rmm

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSupportDigits(t *testing.T) {
	for minutes, want := range map[int]int{15: 6, 60: 6, 61: 9, 240: 9, 1440: 9, 4320: 9} {
		if got := supportDigits(minutes); got != want {
			t.Errorf("supportDigits(%d) = %d, want %d", minutes, got, want)
		}
	}
}

func TestNewSupportCode(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range []int{6, 9} {
		for i := 0; i < 200; i++ {
			c, err := newSupportCode(n)
			if err != nil {
				t.Fatal(err)
			}
			if len(c) != n || strings.Trim(c, "0123456789") != "" {
				t.Fatalf("code %q for %d digits", c, n)
			}
			seen[c] = true
		}
	}
	if len(seen) < 390 {
		t.Errorf("only %d different codes in 400", len(seen))
	}
}

func TestNormalizeSupportCode(t *testing.T) {
	for in, want := range map[string]string{
		"482913": "482913", "482 913": "482913", " 482-913 ": "482913", "482 913 507": "482913507", "482 913": "482913",
		"48291": "", "4829130": "", "48291a": "", "482.913": "", "": "", "１２３４５６": "",
	} {
		if got := normalizeSupportCode(in); got != want {
			t.Errorf("normalizeSupportCode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := formatSupportCode("482913507"); got != "482 913 507" {
		t.Errorf("formatSupportCode = %q", got)
	}
	if got := formatSupportCode("482913"); got != "482 913" {
		t.Errorf("formatSupportCode = %q", got)
	}
}

func TestSameSupportName(t *testing.T) {
	for _, c := range []struct {
		forName, typed string
		want           bool
	}{
		{"Pat Smith", "Pat Smith", true},
		{"Pat Smith", "pat", true},
		{"Pat Smith", "  PAT   SMITH ", true},
		{"Pat", "Pat Smith", true},
		{"Pat Smith", "Lee Park", false},
		{"", "Anyone", true},
		{"Pat Smith", "", true},
	} {
		if got := sameSupportName(c.forName, c.typed); got != c.want {
			t.Errorf("sameSupportName(%q, %q) = %v", c.forName, c.typed, got)
		}
	}
}

func TestSupportDuration(t *testing.T) {
	for minutes, want := range map[int]string{15: "15 minutes", 60: "1 hour", 240: "4 hours", 1440: "24 hours", 2880: "2 days", 4320: "3 days"} {
		if got := supportDuration(minutes); got != want {
			t.Errorf("supportDuration(%d) = %q, want %q", minutes, got, want)
		}
	}
}

func TestNormalizeSupportSettings(t *testing.T) {
	var s remoteSettings
	s.normalizeSupport()
	if s.SupportCodeMinutes != 1440 || s.SupportMaxCodeDays != 3 || s.SupportWaitMinutes != 30 || s.SupportSessionMinutes != 240 ||
		!s.supportClipboard() || !s.supportFileTransfer() || s.SupportAudio {
		t.Errorf("defaults: %+v", s)
	}
	// A code lifetime past the maximum is brought back to the default within it.
	s = remoteSettings{SupportMaxCodeDays: 1, SupportCodeMinutes: 3 * 1440}
	s.normalizeSupport()
	if s.SupportCodeMinutes != 1440 {
		t.Errorf("code minutes %d", s.SupportCodeMinutes)
	}
}

func TestApplySupportSettings(t *testing.T) {
	s := remoteSettings{}
	s.normalizeSupport()
	on, off, days, minutes := true, false, 1, 60
	url := "https://support.example.com/"
	changed, err := applySupportSettings(&s, supportSettingsInput{SupportEnabled: &on, SupportURL: &url, SupportMaxCodeDays: &days,
		SupportCodeMinutes: &minutes, SupportClipboard: &off})
	if err != nil {
		t.Fatal(err)
	}
	if !s.SupportEnabled || s.SupportURL != "https://support.example.com" || s.SupportMaxCodeDays != 1 || s.SupportCodeMinutes != 60 || s.supportClipboard() {
		t.Errorf("settings %+v", s)
	}
	for _, c := range changed {
		if !strings.HasPrefix(c, "support ") {
			t.Errorf("change %q does not start with \"support \"", c)
		}
	}
	tooLong := 2 * 1440
	if _, err := applySupportSettings(&s, supportSettingsInput{SupportCodeMinutes: &tooLong}); err == nil {
		t.Error("a code lifetime past the maximum was accepted")
	}
	bad := "ftp://x"
	if _, err := applySupportSettings(&s, supportSettingsInput{SupportURL: &bad}); err == nil {
		t.Error("a bad support address was accepted")
	}
	// Lowering the maximum below the code lifetime brings the lifetime down with it.
	s.SupportMaxCodeDays, s.SupportCodeMinutes = 3, 3*1440
	if _, err := applySupportSettings(&s, supportSettingsInput{SupportMaxCodeDays: &days}); err != nil || s.SupportCodeMinutes != 1440 {
		t.Errorf("lower the maximum: %v, code minutes %d", err, s.SupportCodeMinutes)
	}
}

func TestSupportLimiter(t *testing.T) {
	var g supportLimiter
	now := time.Now()
	// Wrong codes from one address block it at the fifth, for an hour; another address is not blocked.
	for i := 1; i <= supportBadPerAddress; i++ {
		blocked, alert := g.wrongCode("198.51.100.1", now)
		if blocked != (i == supportBadPerAddress) || alert {
			t.Fatalf("wrong code %d: blocked %v alert %v", i, blocked, alert)
		}
	}
	if !g.blockedAddress("198.51.100.1", now) {
		t.Error("the address is not blocked")
	}
	// The block is for entering codes: the address's other calls go on (C-05).
	if !g.allowCall("198.51.100.1", now) {
		t.Error("a blocked address cannot make its other calls")
	}
	if g.blockedAddress("198.51.100.2", now) || !g.allowCall("198.51.100.2", now) {
		t.Error("another address is blocked")
	}
	if g.blockedAddress("198.51.100.1", now.Add(supportBlockFor+time.Second)) {
		t.Error("the block did not end")
	}
	// More than supportPauseAfter wrong codes from all addresses in an hour pause six-digit codes, with one alert.
	if p, _ := g.paused(now); p {
		t.Fatal("paused too early")
	}
	alerts := 0
	for i := 0; i < supportPauseAfter; i++ {
		if _, alert := g.wrongCode("203.0.113."+string(rune('a'+i)), now.Add(time.Minute)); alert {
			alerts++
		}
	}
	if p, until := g.paused(now.Add(time.Minute)); !p || until.Before(now.Add(supportPauseFor)) {
		t.Errorf("not paused: %v %v", p, until)
	}
	if alerts != 1 {
		t.Errorf("%d alerts", alerts)
	}
	if _, alert := g.wrongCode("203.0.113.99", now.Add(2*time.Minute)); alert {
		t.Error("a second alert within the hour")
	}
	if p, _ := g.paused(now.Add(2*time.Minute + supportPauseFor + time.Second)); p {
		t.Error("the pause did not end")
	}
	// Downloads.
	for i := 0; i < supportDownloadsPerHour; i++ {
		if !g.allowDownload("192.0.2.1", now) {
			t.Fatalf("download %d refused", i+1)
		}
	}
	if g.allowDownload("192.0.2.1", now) {
		t.Error("download over the limit allowed")
	}
	if !g.allowDownload("192.0.2.1", now.Add(time.Hour+time.Second)) {
		t.Error("downloads stayed refused after an hour")
	}
}

func TestSupportTokenNameNamesTheCompany(t *testing.T) {
	if got := supportTokenName("Alex Kim", "Example IT"); got != "Alex Kim at Example IT" {
		t.Fatalf("got %q", got)
	}
	if got := supportTokenName("Alex Kim", "  "); got != "Alex Kim" {
		t.Fatalf("got %q", got)
	}
	if got := supportTokenName("Alex", "Evil\u202eCo"); got != "Alex at EvilCo" {
		t.Fatalf("got %q", got)
	}
}

// Code review 2026-12-18, C-04, C-05, C-07.
func TestSupportLimiterReview(t *testing.T) {
	now := time.Now()
	// An IPv6 /64 is one address; IPv4 addresses are their own.
	if a, b := supportAddress("2001:db8:1:2::1"), supportAddress("2001:db8:1:2:ffff::9"); a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 /64: %q %q", a, b)
	}
	if supportAddress("2001:db8:1:3::1") == supportAddress("2001:db8:1:2::1") {
		t.Error("two /64 networks share a count")
	}
	if supportAddress("198.51.100.1") == supportAddress("198.51.100.2") {
		t.Error("two IPv4 addresses share a count")
	}
	var g supportLimiter
	for i := 1; i <= supportBadPerAddress; i++ {
		g.wrongCode(fmt.Sprintf("2001:db8:1:2::%x", i), now)
	}
	if !g.blockedAddress("2001:db8:1:2::abcd", now) {
		t.Error("wrong codes from one /64 did not block it")
	}

	// C-05: a live request's calls are counted per request, not per address.
	g = supportLimiter{}
	for i := 0; i < supportCallsPerMinute; i++ {
		g.allowCall("198.51.100.1", now)
	}
	if g.allowCall("198.51.100.1", now) {
		t.Error("the address is not over its limit")
	}
	if !g.allowRequest("req-1", now) {
		t.Error("a busy address cut off a live request")
	}
	for i := 1; i < supportCallsPerMinute; i++ {
		g.allowRequest("req-1", now)
	}
	if g.allowRequest("req-1", now) || !g.allowRequest("req-2", now) {
		t.Error("the per-request limit")
	}

	// C-07: one or two addresses cannot pause six-digit codes; they are blocked instead.
	g = supportLimiter{}
	at := now
	for i := 0; i <= supportPauseAfter; i++ {
		ip := []string{"198.51.100.1", "198.51.100.2"}[i%2]
		g.wrongCode(ip, at)
		at = at.Add(supportBadWindow / 4) // under the per-address limit: 4 in 15 minutes
		if g.blockedAddress(ip, at) && i < supportPauseAfter {
			t.Fatalf("blocked too early, at wrong code %d", i+1)
		}
	}
	if p, _ := g.paused(at); p {
		t.Error("two addresses paused six-digit codes")
	}
	if !g.blockedAddress("198.51.100.1", at) || !g.blockedAddress("198.51.100.2", at) {
		t.Error("the two addresses were not blocked")
	}
	// From three addresses they are paused, as before.
	g = supportLimiter{}
	for i := 0; i <= supportPauseAfter; i++ {
		g.wrongCode([]string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}[i%3], now.Add(time.Duration(i)*time.Second))
	}
	if p, _ := g.paused(now.Add(time.Minute)); !p {
		t.Error("three addresses did not pause six-digit codes")
	}

	// C-04: beyond supportWrongPerMinute wrong codes from all addresses in a minute, no code is tried.
	g = supportLimiter{}
	for i := 0; i < supportWrongPerMinute; i++ {
		if g.busy(now) {
			t.Fatalf("busy after %d wrong codes", i)
		}
		g.wrongCode(fmt.Sprintf("203.0.113.%d", i), now)
	}
	if !g.busy(now.Add(time.Second)) {
		t.Error("not busy")
	}
	if g.busy(now.Add(time.Minute + time.Second)) {
		t.Error("still busy a minute later")
	}
}
