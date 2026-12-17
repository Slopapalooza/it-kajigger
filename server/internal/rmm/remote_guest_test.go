package rmm

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"kajigger/internal/httpx"
)

func TestGuestMode(t *testing.T) {
	cases := []struct {
		policy, link string
		signedIn     bool
		mode         string // "" = refused
	}{
		// A link that asks always asks, and needs someone to ask.
		{"unattended", "prompt", true, "prompt"},
		{"unattended", "prompt", false, ""},
		{"prompt", "prompt", true, "prompt"},
		{"prompt_if_signed_in", "prompt", false, ""},
		// A link that connects without asking never gets past the policy.
		{"unattended", "unattended", true, "unattended"},
		{"unattended", "unattended", false, "unattended"},
		{"prompt", "unattended", true, "prompt"},
		{"prompt", "unattended", false, ""},
		{"prompt_if_signed_in", "unattended", true, "prompt"},
		{"prompt_if_signed_in", "unattended", false, "unattended"},
	}
	for _, c := range cases {
		mode, refusal := guestMode(c.policy, c.link, c.signedIn)
		if mode != c.mode || (mode == "") != (refusal != "") {
			t.Errorf("guestMode(%s, %s, %v) = %q, %q; want %q", c.policy, c.link, c.signedIn, mode, refusal, c.mode)
		}
	}
	for _, c := range []struct{ policy, link, want string }{
		{"prompt_if_signed_in", "unattended", "when_signed_in"},
		{"unattended", "unattended", "never"},
		{"unattended", "prompt", "always"},
		{"prompt", "unattended", "always"},
	} {
		if got := guestAsks(c.policy, c.link); got != c.want {
			t.Errorf("guestAsks(%s, %s) = %s, want %s", c.policy, c.link, got, c.want)
		}
	}
}

func TestCheckGuestLink(t *testing.T) {
	all := remotePolicy{Enabled: true, Access: "prompt_if_signed_in", Clipboard: true, FileTransfer: true, Audio: true, GuestLinks: true}
	ok := guestLinkInput{GuestName: " Pat Smith ", GuestOrg: "Acme Payroll", Reason: "Payroll export fails"}
	sp, err := checkGuestLink(ok, all, 7, "RECEPTION-01")
	if err != nil {
		t.Fatal(err)
	}
	if sp.GuestName != "Pat Smith" || sp.Access != "prompt" || !sp.Control || sp.Clipboard || sp.FileTransfer || sp.Audio {
		t.Errorf("defaults: %+v", sp)
	}
	if sp.SessionMinutes != 180 || sp.ExpiresInMinutes != 24*60 || sp.MaxSessions != nil || sp.DeviceLabel != "RECEPTION-01" {
		t.Errorf("defaults: %+v", sp)
	}

	// Unattended links are one session unless asked otherwise.
	in := ok
	in.Access = "unattended"
	sp, err = checkGuestLink(in, all, 7, "X")
	if err != nil || sp.MaxSessions == nil || *sp.MaxSessions != 1 {
		t.Fatalf("unattended: %+v %v", sp, err)
	}
	many := false
	in.SingleUse = &many
	if sp, _ = checkGuestLink(in, all, 7, "X"); sp.MaxSessions != nil {
		t.Errorf("unattended, any number: %+v", sp)
	}

	refused := func(name string, in guestLinkInput, rp remotePolicy, maxDays int) {
		t.Helper()
		if _, err := checkGuestLink(in, rp, maxDays, "X"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	strict := all
	strict.Access = "prompt"
	in = ok
	in.Access = "unattended"
	refused("unattended under a prompt policy", in, strict, 7)
	noClip := all
	noClip.Clipboard = false
	in = ok
	in.Clipboard = true
	refused("clipboard the policy denies", in, noClip, 7)
	in = ok
	in.GuestName = ""
	refused("no name", in, all, 7)
	in = ok
	in.Reason = "  "
	refused("no reason", in, all, 7)
	in = ok
	in.SessionMinutes = 13 * 60
	refused("session over 12 hours", in, all, 7)
	in = ok
	in.ExpiresInMinutes = 8 * 24 * 60
	refused("link longer than the instance allows", in, all, 7)
	if _, err := checkGuestLink(in, all, 30, "X"); err != nil {
		t.Errorf("8 days with a 30-day maximum: %v", err)
	}
	in = ok
	in.GuestEmail = "not an address"
	refused("bad email", in, all, 7)
	in = ok
	in.SendEmail = true
	refused("email without an address", in, all, 7)
	in = ok
	in.Access = "sometimes"
	refused("unknown access", in, all, 7)

	// Direction-changing characters cannot make the Accept prompt read as someone else's.
	in = ok
	in.GuestName = "Pat‮Smith⁦"
	if sp, _ = checkGuestLink(in, all, 7, "X"); sp.GuestName != "PatSmith" {
		t.Errorf("name: %q", sp.GuestName)
	}
}

func TestGuestTokens(t *testing.T) {
	token, hash, err := newGuestToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != guestTokenLen || !wellFormedGuestToken(token) {
		t.Fatalf("token %q", token)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != guestTokenBytes {
		t.Fatalf("token does not decode to %d bytes", guestTokenBytes)
	}
	if string(hash) != string(guestTokenHash(token)) || len(hash) != 32 {
		t.Fatal("hash")
	}
	for _, bad := range []string{"", token[:42], token + "A", "/" + token[1:], strings.Repeat("=", 43)} {
		if wellFormedGuestToken(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if u := guestLinkURL("https://rmm.example.com/", token); u != "https://rmm.example.com/guest/#"+token {
		t.Errorf("url %s", u)
	}
	if n := guestTokenName("Pat Smith", "Acme Payroll"); n != "Guest: Pat Smith, Acme Payroll" {
		t.Errorf("name %q", n)
	}
	if n := guestTokenName(strings.Repeat("x", 100), ""); len([]rune(n)) > remoteTokenNameMax {
		t.Errorf("name too long: %d", len(n))
	}

	// A guest token is an ordinary session token: it names the guest, ends with the session, and carries only what the
	// link allows within the policy.
	pub, key, _ := ed25519.GenerateKey(nil)
	ends := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	tok := signRemoteToken(key, "11111111-1111-1111-1111-111111111111", "123456789", ends,
		guestPerm(&guestLink{Control: false, Clipboard: true, Audio: true}, remotePolicy{Clipboard: false, Audio: true}), guestTokenName("Pat", ""))
	p, err := verifyRemoteToken(pub, tok, "123456789", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p.Exp != ends.Unix() || p.Name != "Guest: Pat" || p.Perm.Keyboard || p.Perm.Clipboard || !p.Perm.Audio || p.Perm.Terminal || p.Perm.Tunnel {
		t.Errorf("token %+v perm %+v", p, p.Perm)
	}
	if _, err := verifyRemoteToken(pub, tok, "123456789", ends); err == nil {
		t.Error("a guest token was accepted at the session's end")
	}
}

func TestGuestLimiter(t *testing.T) {
	var g guestLimiter
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < guestCallsPerMinute; i++ {
		if !g.allowCall("203.0.113.5", now) {
			t.Fatalf("call %d refused", i)
		}
	}
	if g.allowCall("203.0.113.5", now) {
		t.Fatal("call over the per-minute limit allowed")
	}
	if !g.allowCall("203.0.113.6", now) {
		t.Fatal("another address was limited")
	}
	if !g.allowCall("203.0.113.5", now.Add(61*time.Second)) {
		t.Fatal("still limited a minute later")
	}

	// Ten unknown secrets block the address for 30 minutes.
	for i := 0; i < guestBadPerWindow; i++ {
		g.badSecret("198.51.100.7", now)
	}
	if g.allowCall("198.51.100.7", now.Add(time.Minute)) {
		t.Fatal("blocked address allowed")
	}
	if !g.allowCall("198.51.100.7", now.Add(guestBlockFor+time.Second)) {
		t.Fatal("still blocked after the block")
	}

	// Guessing from many addresses raises one alert an hour.
	alerts := 0
	for i := 0; i < guestScanAlertAt+50; i++ {
		if g.badSecret("192.0.2."+string(rune('a'+i%20)), now) {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("alerts = %d", alerts)
	}

	for i := 0; i < guestDownloadsPerHour; i++ {
		if !g.allowDownload("203.0.113.9", now) {
			t.Fatal("download refused")
		}
	}
	if g.allowDownload("203.0.113.9", now) {
		t.Fatal("download over the limit allowed")
	}
}

func TestGuestSecondViewerAndHosts(t *testing.T) {
	if !guestSecondViewer(true, 1, "203.0.113.5", "198.51.100.7") {
		t.Error("a second viewer from another address was let in")
	}
	if guestSecondViewer(true, 1, "203.0.113.5", "203.0.113.5") || guestSecondViewer(true, 0, "203.0.113.5", "198.51.100.7") ||
		guestSecondViewer(false, 1, "203.0.113.5", "198.51.100.7") {
		t.Error("closed a connection it should keep")
	}
	for host, private := range map[string]bool{"10.20.30.40": true, "127.0.0.1": true, "rmm": true, "rmm.corp": true, "rmm.home.arpa": true,
		"[fd00::1]": true, "rmm.example.com": false, "203.0.113.10": false} {
		if privateHost(host) != private {
			t.Errorf("privateHost(%s) = %v", host, !private)
		}
	}
}

func TestApplyGuestSettings(t *testing.T) {
	t.Setenv("KAJIGGER_ALLOW_HTTP_GUEST", "")
	s := remoteSettings{GuestMaxLinkDays: 7}
	on, days, notify := true, 30, false
	u := "https://Support.Example.com/"
	changed, err := applyGuestSettings(&s, &on, &u, &days, &notify)
	if err != nil {
		t.Fatal(err)
	}
	if !s.GuestEnabled || s.GuestURL != "https://support.example.com" || s.GuestMaxLinkDays != 30 || s.guestNotifyChannels() {
		t.Errorf("settings %+v", s)
	}
	if len(changed) != 4 {
		t.Errorf("changed %v", changed)
	}
	for _, c := range changed {
		if !strings.HasPrefix(c, "guest ") {
			t.Errorf("change %q is not marked as a guest setting", c)
		}
	}
	for _, bad := range []string{"http://support.example.com", "https://support.example.com/guest", "support"} {
		v := bad
		if _, err := applyGuestSettings(&s, nil, &v, nil, nil); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	tooLong := 31
	if _, err := applyGuestSettings(&s, nil, nil, &tooLong, nil); err == nil {
		t.Error("31 days accepted")
	}
}

func TestGuestAnswers(t *testing.T) {
	for _, st := range []string{"withdrawn", "expired", "used", "paused"} {
		var he *httpx.Error
		if err := error(guestStateError(st)); !errors.As(err, &he) || he.Code != st || !strings.HasSuffix(he.Message, ".") {
			t.Errorf("%s: %+v", st, he)
		}
	}
	// The page and its API load nothing from elsewhere, may not be framed, and hand the browser only the viewer's scheme.
	for _, part := range []string{"default-src 'none'", "script-src 'self';", "connect-src 'self';", "frame-ancestors 'none'",
		"frame-src itkj-remote-viewer:;", "base-uri 'none'"} {
		if !strings.Contains(GuestPageCSP, part) {
			t.Errorf("GuestPageCSP lacks %q", part)
		}
	}
}
