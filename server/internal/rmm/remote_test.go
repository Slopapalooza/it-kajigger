package rmm

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func testKey(t *testing.T, fill byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = fill
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func TestRemoteToken(t *testing.T) {
	pub, priv := testKey(t, 1)
	otherPub, _ := testKey(t, 2)
	now := time.Unix(1_800_000_000, 0)
	const sid, id = "7e0c1f6e-2f0a-4c55-9d5e-0b6c3a1f2d44", "123456789"
	token := signRemoteToken(priv, sid, id, now.Add(2*time.Minute), nil, "")

	// The format is part of the contract with the rendezvous server: two base64url parts without padding,
	// the first being the documented JSON, the second an Ed25519 signature over the first part's ASCII bytes.
	first, second, ok := strings.Cut(token, ".")
	if !ok || strings.ContainsAny(token, "=+/") {
		t.Fatalf("token is not two unpadded base64url parts: %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		t.Fatal(err)
	}
	// A token always lists every permission; without one from the policy, keyboard and mouse only.
	if want := `{"v":1,"sid":"` + sid + `","id":"123456789","exp":1800000120,"perm":{"keyboard":true,"clipboard":false,"file_transfer":false,"audio":false,` +
		`"terminal":false,"tunnel":false,"camera":false,"remote_printer":false,"restart":false,"recording":false,` +
		`"block_input":false,"privacy_mode":false,"remote_modify":false}}`; string(payload) != want {
		t.Fatalf("payload = %s, want %s", payload, want)
	}
	sig, err := base64.RawURLEncoding.DecodeString(second)
	if err != nil || !ed25519.Verify(pub, []byte(first), sig) {
		t.Fatalf("the signature does not verify over the first part (err %v)", err)
	}

	p, err := verifyRemoteToken(pub, token, id, now)
	if err != nil || p.SID != sid || p.ID != id || p.V != 1 || p.Perm == nil || !p.Perm.Keyboard || p.Perm.Clipboard {
		t.Fatalf("round trip failed: %+v, %v", p, err)
	}
	// With permissions from the device's policy: every permission is spelled out.
	withPerm := signRemoteToken(priv, sid, id, now.Add(2*time.Minute), &remoteTokenPerm{Keyboard: true, Clipboard: true, FileTransfer: false, Audio: true}, "")
	first2, _, _ := strings.Cut(withPerm, ".")
	payload2, _ := base64.RawURLEncoding.DecodeString(first2)
	if want := `{"v":1,"sid":"` + sid + `","id":"123456789","exp":1800000120,"perm":{"keyboard":true,"clipboard":true,"file_transfer":false,"audio":true,` +
		`"terminal":false,"tunnel":false,"camera":false,"remote_printer":false,"restart":false,"recording":false,` +
		`"block_input":false,"privacy_mode":false,"remote_modify":false}}`; string(payload2) != want {
		t.Fatalf("payload with perm = %s, want %s", payload2, want)
	}
	if p, err := verifyRemoteToken(pub, withPerm, id, now); err != nil || p.Perm == nil || !p.Perm.Keyboard || !p.Perm.Clipboard || p.Perm.FileTransfer || !p.Perm.Audio || p.Perm.Tunnel {
		t.Fatalf("round trip with perm failed: %+v, %v", p, err)
	}
	const basePerm = `{"keyboard":true,"clipboard":false,"file_transfer":false,"audio":false,"terminal":false,"tunnel":false,` +
		`"camera":false,"remote_printer":false,"restart":false,"recording":false,"block_input":false,"privacy_mode":false,"remote_modify":false}`
	// With the technician's name, which the module shows to the device's user: one line, at most 64 characters.
	named := signRemoteToken(priv, sid, id, now.Add(2*time.Minute), nil, "  Dana\r\n Smith\t ")
	first3, _, _ := strings.Cut(named, ".")
	payload3, _ := base64.RawURLEncoding.DecodeString(first3)
	if want := `{"v":1,"sid":"` + sid + `","id":"123456789","exp":1800000120,"perm":` + basePerm + `,"name":"Dana Smith"}`; string(payload3) != want {
		t.Fatalf("payload with name = %s, want %s", payload3, want)
	}
	if p, err := verifyRemoteToken(pub, named, id, now); err != nil || p.Name != "Dana Smith" {
		t.Fatalf("round trip with name failed: %+v, %v", p, err)
	}
	// No HTML escaping, and nothing that turns text around or breaks the line.
	amp := signRemoteToken(priv, sid, id, now.Add(2*time.Minute), nil, "R&D <ops>\u202eevil\u2066\u2028x")
	first4, _, _ := strings.Cut(amp, ".")
	payload4, _ := base64.RawURLEncoding.DecodeString(first4)
	if want := `{"v":1,"sid":"` + sid + `","id":"123456789","exp":1800000120,"perm":` + basePerm + `,"name":"R&D <ops>evilx"}`; string(payload4) != want {
		t.Fatalf("payload with special characters = %s, want %s", payload4, want)
	}
	if p, err := verifyRemoteToken(pub, amp, id, now); err != nil || p.Name != "R&D <ops>evilx" {
		t.Fatalf("round trip with special characters failed: %+v, %v", p, err)
	}
	// The longest token (every permission, a full session ID, the longest name in four-byte characters, or in
	// characters a JSON encoder could escape) stays under the 1024 characters older rendezvous servers accept.
	full := remoteSessionPerm(&remotePolicy{Clipboard: true, FileTransfer: true, Audio: true})
	for _, name := range []string{strings.Repeat("\U0001F600", 100), strings.Repeat("&", 100), strings.Repeat("<>", 100)} {
		if tok := signRemoteToken(priv, sid, "12345678901234567890", now.Add(2*time.Minute), full, name); len(tok) >= 1024 {
			t.Errorf("token for a %q name is %d characters", name[:4], len(tok))
		}
	}
	if got := remoteTokenName(strings.Repeat("é", 200)); len([]rune(got)) != remoteTokenNameMax {
		t.Errorf("a long name is cut to %d characters, got %d", remoteTokenNameMax, len([]rune(got)))
	}
	// A token is not single-use: checking it again gives the same answer.
	if _, err := verifyRemoteToken(pub, token, id, now.Add(time.Minute)); err != nil {
		t.Errorf("second use: %v", err)
	}
	if _, err := verifyRemoteToken(pub, token, "123 456 789", now); err != nil {
		t.Errorf("an ID written in groups should match: %v", err)
	}
	if _, err := verifyRemoteToken(pub, token, id, now.Add(2*time.Minute)); !errors.Is(err, errRemoteTokenExpired) {
		t.Errorf("expired token: got %v", err)
	}
	if _, err := verifyRemoteToken(pub, token, "987654321", now); !errors.Is(err, errRemoteTokenWrongID) {
		t.Errorf("wrong ID: got %v", err)
	}
	if _, err := verifyRemoteToken(otherPub, token, id, now); !errors.Is(err, errRemoteTokenSignature) {
		t.Errorf("wrong key: got %v", err)
	}
	// Tampering: the same signature over a payload that names another ID or a later expiry.
	for name, forged := range map[string]remoteTokenPayload{
		"other id":     {V: 1, SID: sid, ID: "987654321", Exp: now.Add(2 * time.Minute).Unix()},
		"later expiry": {V: 1, SID: sid, ID: id, Exp: now.Add(24 * time.Hour).Unix()},
	} {
		b, _ := json.Marshal(forged)
		bad := base64.RawURLEncoding.EncodeToString(b) + "." + second
		if _, err := verifyRemoteToken(pub, bad, forged.ID, now); !errors.Is(err, errRemoteTokenSignature) {
			t.Errorf("tampered payload (%s): got %v", name, err)
		}
	}
	for _, bad := range []string{"", "abc", ".", first + ".", "." + second, first + ".!!!", token + "x"} {
		if _, err := verifyRemoteToken(pub, bad, id, now); err == nil {
			t.Errorf("malformed token %q was accepted", bad)
		}
	}
}

func TestRemoteSessionPerm(t *testing.T) {
	off := remoteTokenPerm{Keyboard: true}
	if got := remoteSessionPerm(&remotePolicy{Clipboard: true, FileTransfer: true, Audio: true}); *got !=
		(remoteTokenPerm{Keyboard: true, Clipboard: true, FileTransfer: true, Audio: true}) {
		t.Errorf("everything the policy allows: %+v", *got)
	}
	if got := remoteSessionPerm(&remotePolicy{Clipboard: true}); *got != (remoteTokenPerm{Keyboard: true, Clipboard: true}) {
		t.Errorf("clipboard only: %+v", *got)
	}
	// A policy that cannot be read gives no clipboard, file transfer, or audio.
	if got := remoteSessionPerm(nil); *got != off {
		t.Errorf("no policy: %+v", *got)
	}
	// Nothing in a policy turns on the terminal, a tunnel, or the rest.
	got := remoteSessionPerm(&remotePolicy{Enabled: true, Access: "unattended", Clipboard: true, FileTransfer: true, Audio: true})
	if got.Terminal || got.Tunnel || got.Camera || got.RemotePrinter || got.Restart || got.Recording ||
		got.BlockInput || got.PrivacyMode || got.RemoteModify {
		t.Errorf("a permission outside the policy is on: %+v", *got)
	}
}

func TestLaunchURL(t *testing.T) {
	const key = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	got := launchURL("123 456 789", "rmm.example.com:21116", key, "Abc123xyz", "eyJ2IjoxfQ.c2ln-_w", "")
	want := "itkj-remote-viewer://connect/123456789@rmm.example.com:21116?key=OeVuKk5nlHiXp%2BAPNn0Y3pC1Iwpwn44JGqrQCsWqmBw%3D&password=Abc123xyz&token=eyJ2IjoxfQ.c2ln-_w"
	if got != want {
		t.Fatalf("launchURL = %s, want %s", got, want)
	}
	// Prompt mode has no password.
	if got := launchURL("123456789", "10.0.0.5:21116", "a2V5", "", "tok.sig", ""); got != "itkj-remote-viewer://connect/123456789@10.0.0.5:21116?key=a2V5&token=tok.sig" {
		t.Fatalf("prompt mode link = %s", got)
	}
	// An IPv6 rendezvous address keeps its brackets.
	if got := launchURL("123456789", "[2001:db8::1]:21116", "", "", "tok.sig", ""); got != "itkj-remote-viewer://connect/123456789@[2001:db8::1]:21116?token=tok.sig" {
		t.Fatalf("IPv6 link = %s", got)
	}
	// Whatever ends up in the key, password, or token survives a URL parser unchanged.
	u, err := url.Parse(launchURL("123456789", "rmm.example.com:21116", key, "a b&c=d/é+", "t&k=1 2", ""))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != remoteScheme || remoteScheme != "itkj-remote-viewer" || u.Host != "connect" || u.Path != "/123456789@rmm.example.com:21116" {
		t.Fatalf("unexpected link shape: %s", u)
	}
	if q := u.Query(); q.Get("key") != key || q.Get("password") != "a b&c=d/é+" || q.Get("token") != "t&k=1 2" {
		t.Fatalf("query values were not escaped correctly: %v", q)
	}

	// The device's name goes last, for the viewer's title (client patch 0105).
	if got := launchURL("123456789", "10.0.0.5:21116", "a2V5", "", "tok.sig", "KJ-WIN11-TEST"); got != "itkj-remote-viewer://connect/123456789@10.0.0.5:21116?key=a2V5&token=tok.sig&name=KJ-WIN11-TEST" {
		t.Fatalf("link with a name = %s", got)
	}
	for in, want := range map[string]string{
		"Front desk & lobby":                     "Front desk & lobby",
		" PC\u202e1\u0007\n ":                    "PC1",
		strings.Repeat("é", remoteLinkNameMax+5): strings.Repeat("é", remoteLinkNameMax),
		"\u2066\t": "",
	} {
		u, err := url.Parse(launchURL("123456789", "10.0.0.5:21116", "", "", "tok.sig", in))
		if err != nil {
			t.Fatal(err)
		}
		if got, has := u.Query()["name"]; (want == "") != !has || (has && got[0] != want) {
			t.Errorf("name %q in the link: %v, want %q", in, got, want)
		}
	}
}

func TestNewRemotePassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := newRemotePassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 32 || strings.Trim(p, remotePasswordAlphabet) != "" {
			t.Fatalf("password %q is not 32 letters and digits", p)
		}
		if seen[p] {
			t.Fatal("the same password was generated twice")
		}
		seen[p] = true
	}
}

func TestRemoteAddresses(t *testing.T) {
	for _, ok := range []string{"rmm.example.com", "rmm.example.com:21116", "10.0.0.5", "10.0.0.5:443", "relay01", "[2001:db8::1]:21117", "[2001:db8::1]", "2001:db8::1"} {
		if _, _, err := splitRemoteAddress(ok); err != nil {
			t.Errorf("splitRemoteAddress(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://rmm.example.com", "rmm.example.com/path", "rmm example.com", "rmm.example.com:", "rmm.example.com:0",
		"rmm.example.com:70000", "rmm.example.com:+80", "host:port", "-bad.example.com", "user@host", "[10.0.0.1]:80", "[::1"} {
		if _, _, err := splitRemoteAddress(bad); err == nil {
			t.Errorf("splitRemoteAddress(%q) should fail", bad)
		}
	}
	cases := []struct{ setting, public, port, want string }{
		{"", "https://rmm.example.com", remoteRendezvousPort, "rmm.example.com:21116"},
		{"", "http://localhost:8080", remoteRelayPort, "localhost:21117"},
		{"relay.example.net", "https://rmm.example.com", remoteRelayPort, "relay.example.net:21117"},
		{"relay.example.net:443", "https://rmm.example.com", remoteRelayPort, "relay.example.net:443"},
		{"2001:db8::1", "https://rmm.example.com", remoteRendezvousPort, "[2001:db8::1]:21116"},
	}
	for _, c := range cases {
		if got := effectiveRemoteAddress(c.setting, c.public, c.port); got != c.want {
			t.Errorf("effectiveRemoteAddress(%q, %q) = %q, want %q", c.setting, c.public, got, c.want)
		}
	}
	if h := remoteHost("[2001:db8::1]:21116"); h != "2001:db8::1" {
		t.Errorf("remoteHost = %q", h)
	}
	if !validRemoteServerKey("OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=") || validRemoteServerKey("not a key") || validRemoteServerKey("c2hvcnQ=") {
		t.Error("validRemoteServerKey accepts or rejects the wrong things")
	}
}

func TestResolveRemoteMode(t *testing.T) {
	cases := []struct {
		access, requested string
		signedIn          bool
		want              string
		conflict, fails   bool
	}{
		{"unattended", "", false, "unattended", false, false},
		{"unattended", "", true, "unattended", false, false},
		{"unattended", "prompt", true, "prompt", false, false},
		{"unattended", "prompt", false, "", false, true}, // 400: nobody to ask
		{"prompt", "", true, "prompt", false, false},
		{"prompt", "", false, "", false, true},
		{"prompt", "unattended", true, "", true, true}, // 409: prompt policies never allow unattended
		{"prompt", "unattended", false, "", true, true},
		{"prompt_if_signed_in", "", true, "prompt", false, false},
		{"prompt_if_signed_in", "", false, "unattended", false, false},
		{"prompt_if_signed_in", "unattended", false, "unattended", false, false},
		{"prompt_if_signed_in", "unattended", true, "", true, true},
		{"prompt_if_signed_in", "prompt", false, "", false, true},
	}
	for _, c := range cases {
		mode, conflict, refusal := resolveRemoteMode(c.access, c.requested, c.signedIn)
		if mode != c.want || conflict != c.conflict || (refusal != "") != c.fails {
			t.Errorf("resolveRemoteMode(%s, %q, signedIn=%v) = %q, conflict=%v, refusal=%q", c.access, c.requested, c.signedIn, mode, conflict, refusal)
		}
		if refusal != "" && (refusal[0] < 'A' || refusal[0] > 'Z' || !strings.HasSuffix(refusal, ".")) {
			t.Errorf("refusal %q should be a sentence", refusal)
		}
	}
}

func TestParseRemoteConnReport(t *testing.T) {
	cases := []struct {
		name, body string
		want       remoteConnReport
		ok         bool
	}{
		{"new connection", `{"id":"123456789","uuid":"abc","conn_id":3,"session_id":0,"nonce":"n","ip":"203.0.113.7","action":"new",
			"conn_audit_ref":"7E0C1F6E-2f0a-4c55-9d5e-0b6c3a1f2d44"}`,
			remoteConnReport{ModuleID: "123456789", Event: "open", ConnID: "3", Ref: "7e0c1f6e-2f0a-4c55-9d5e-0b6c3a1f2d44", IP: "203.0.113.7"}, true},
		{"new connection without a reference", `{"id":"123456789","conn_id":4,"ip":"203.0.113.7","action":"new","conn_audit_ref":"not-a-uuid"}`,
			remoteConnReport{ModuleID: "123456789", Event: "open", ConnID: "4", IP: "203.0.113.7"}, true},
		{"reference echoed with the technician's name by an older module", `{"id":"123456789","conn_id":5,"ip":"203.0.113.7","action":"new","conn_audit_ref":"7e0c1f6e-2f0a-4c55-9d5e-0b6c3a1f2d44|Dana | Smith"}`,
			remoteConnReport{ModuleID: "123456789", Event: "open", ConnID: "5", Ref: "7e0c1f6e-2f0a-4c55-9d5e-0b6c3a1f2d44", IP: "203.0.113.7"}, true},
		{"peer after sign-in or acceptance", `{"id":"123 456 789","conn_id":3,"session_id":77,"nonce":"n","peer":["987654321","TECH-PC"],"type":0}`,
			remoteConnReport{ModuleID: "123456789", Event: "peer", ConnID: "3", PeerID: "987654321", PeerName: "TECH-PC"}, true},
		{"close", `{"id":123456789,"conn_id":"3","action":"close","something_new":{"a":[1,2]}}`,
			remoteConnReport{ModuleID: "123456789", Event: "close", ConnID: "3"}, true},
		{"peer as an object, mapped address", `{"id":"123456789","action":"new","ip":"::ffff:10.1.2.3","peer":{"id":5,"name":"Kim"}}`,
			remoteConnReport{ModuleID: "123456789", Event: "open", IP: "10.1.2.3", PeerID: "5", PeerName: "Kim"}, true},
		{"unknown action", `{"id":"123456789","action":"renegotiate","ip":"not an address"}`, remoteConnReport{ModuleID: "123456789"}, true},
		{"no id", `{"action":"new"}`, remoteConnReport{Event: "open"}, false},
		{"wrong types everywhere", `{"id":{"x":1},"action":[1],"peer":"nobody","ip":7}`, remoteConnReport{}, false},
		{"not an object", `[1,2,3]`, remoteConnReport{}, false},
		{"not JSON", `id=123456789&action=new`, remoteConnReport{}, false},
		{"empty", ``, remoteConnReport{}, false},
	}
	for _, c := range cases {
		got, ok := parseRemoteConnReport([]byte(c.body))
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v ok=%v, want %+v ok=%v", c.name, got, ok, c.want, c.ok)
		}
	}
}

// A heartbeat lists the module's open connections; a session keeps only the numbers that are still there.
func TestHeartbeatConns(t *testing.T) {
	read := func(body string) map[string]bool {
		var l looseJSON
		if err := json.Unmarshal([]byte(body), &l); err != nil {
			t.Fatal(err)
		}
		return heartbeatConns(l)
	}
	alive := read(`{"id":"123456789","uuid":"u","ver":1005003,"conns":[3,"7"],"modified_at":0}`)
	if len(alive) != 2 || !alive["3"] || !alive["7"] {
		t.Fatalf("conns = %v, want 3 and 7", alive)
	}
	// The module leaves the key out when it has no connection; anything that is not a list counts the same.
	for _, body := range []string{`{"id":"123456789","ver":1005003}`, `{"id":"1","conns":null}`, `{"id":"1","conns":"3"}`, `{"id":"1","conns":[]}`} {
		if got := read(body); len(got) != 0 {
			t.Errorf("%s: conns = %v, want none", body, got)
		}
	}

	kept, changed := keptConns([]string{"3", "5", "7"}, func(c string) bool { return alive[c] })
	if !changed || len(kept) != 2 || kept[0] != "3" || kept[1] != "7" {
		t.Errorf("kept = %v changed = %v, want [3 7] true", kept, changed)
	}
	if kept, changed := keptConns([]string{"3", "7"}, func(c string) bool { return alive[c] }); changed || len(kept) != 2 {
		t.Errorf("nothing lost: kept = %v changed = %v", kept, changed)
	}
	// After a restart the module has none of the old numbers: the session is left with no connection.
	if kept, changed := keptConns([]string{"1"}, func(string) bool { return false }); !changed || kept == nil || len(kept) != 0 {
		t.Errorf("all lost: kept = %#v changed = %v", kept, changed)
	}
}

// A connection's reports in the order the module sends them, parsed and run through the state machine.
func TestRemoteConnEffect(t *testing.T) {
	event := func(body string) string {
		t.Helper()
		rep, ok := parseRemoteConnReport([]byte(body))
		if !ok {
			t.Fatalf("report not accepted: %s", body)
		}
		return rep.Event
	}
	opening := event(`{"id":"123456789","uuid":"u","conn_id":7,"session_id":0,"nonce":"n","ip":"203.0.113.7","action":"new","conn_audit_ref":"7e0c1f6e-2f0a-4c55-9d5e-0b6c3a1f2d44"}`)
	peer := event(`{"id":"123456789","uuid":"u","conn_id":7,"session_id":77,"nonce":"n","peer":["987654321","TECH-PC"],"type":0}`)
	closing := event(`{"id":"123456789","uuid":"u","conn_id":7,"session_id":77,"nonce":"n","action":"close"}`)
	if opening != "open" || peer != "peer" || closing != "close" {
		t.Fatalf("events = %q, %q, %q", opening, peer, closing)
	}
	cases := []struct {
		name        string
		event       string
		status      string
		serverEnded bool
		connsLeft   int
		want        connEffect
	}{
		// The opening report arrives before sign-in or acceptance: it never connects a session.
		{"opening on a launched session only remembers the connection", opening, "launched", false, 0, connRemember},
		{"opening on an armed session", opening, "armed", false, 0, connRemember},
		{"another connection of a connected session", opening, "connected", false, 0, connRemember},
		{"opening again after the session closed by itself", opening, "ended", false, 0, connRemember},
		{"opening for a session a technician ended", opening, "ended", true, 0, connKick},
		{"opening for an expired session", opening, "expired", false, 0, connKick},
		{"opening for a failed session", opening, "failed", false, 0, connKick},
		{"opening for a session that is still arming", opening, "arming", false, 0, connKick},
		// The peer report follows a successful sign-in or the user's acceptance: this is "connected".
		{"peer on a launched session connects it", peer, "launched", false, 0, connConnect},
		{"peer on an armed session (opening report missed)", peer, "armed", false, 0, connConnect},
		{"peer on a connected session only names the peer", peer, "connected", false, 0, connName},
		{"peer after the session closed by itself reconnects it", peer, "ended", false, 0, connReconnect},
		{"accepted after a technician ended the session", peer, "ended", true, 0, connKick},
		{"accepted after the session expired", peer, "expired", true, 0, connKick},
		{"peer for a failed session", peer, "failed", false, 0, connKick},
		// Closing: only a connected session ends, and only with its last connection.
		{"last connection of a connected session closes", closing, "connected", false, 0, connEnd},
		{"one of two connections closes", closing, "connected", false, 1, connIgnore},
		{"declined or failed sign-in: never connected, stays launched", closing, "launched", false, 0, connIgnore},
		{"close on an armed session", closing, "armed", false, 0, connIgnore},
		{"close after a technician ended the session", closing, "ended", true, 0, connIgnore},
		{"close after expiry", closing, "expired", true, 0, connIgnore},
		{"a report that was not understood", "", "launched", false, 0, connIgnore},
	}
	for _, c := range cases {
		if got := remoteConnEffect(c.event, c.status, c.serverEnded, c.connsLeft); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}

	// A prompt-mode session where the user declines the first attempt and accepts the second.
	status := "launched"
	step := func(ev string, left int) connEffect {
		eff := remoteConnEffect(ev, status, false, left)
		switch eff {
		case connConnect, connReconnect:
			status = "connected"
		case connEnd:
			status = "ended"
		}
		return eff
	}
	for i, want := range []struct {
		ev     string
		eff    connEffect
		status string
	}{
		{opening, connRemember, "launched"}, // the Accept prompt is showing
		{closing, connIgnore, "launched"},   // declined: not ended, no duration, the viewer may retry
		{opening, connRemember, "launched"},
		{peer, connConnect, "connected"}, // accepted
		{closing, connEnd, "ended"},
	} {
		if eff := step(want.ev, 0); eff != want.eff || status != want.status {
			t.Fatalf("step %d (%s): effect %d, status %s; want %d, %s", i, want.ev, eff, status, want.eff, want.status)
		}
	}
	if sentence := func(s string) bool { return s[0] >= 'A' && s[0] <= 'Z' && strings.HasSuffix(s, ".") }; !sentence(remoteExpiredNoViewer) || !sentence(remoteExpiredNotAccepted) {
		t.Error("expiry errors are shown to technicians and should be sentences")
	}
}

func TestParseRemoteFileReport(t *testing.T) {
	body := `{"id":"123456789","uuid":"x","peer_id":"987654321","conn_id":3,"type":0,"path":"C:\\Users\\kim\\Desktop","is_file":false,
		"info":"{\"ip\":\"203.0.113.7\",\"name\":\"TECH-PC\",\"num\":2,\"files\":[[\"a.txt\",12],[\"b.txt\",34]]}"}`
	got, ok := parseRemoteFileReport([]byte(body))
	want := remoteFileReport{ModuleID: "123456789", ConnID: "3", PeerID: "987654321", PeerName: "TECH-PC", IP: "203.0.113.7", Direction: "to_device",
		Path: `C:\Users\kim\Desktop`, Count: 2, Files: []remoteFile{{"a.txt", 12}, {"b.txt", 34}}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
	// info as an object, a single file, the other direction.
	got, ok = parseRemoteFileReport([]byte(`{"id":123456789,"type":1,"path":"C:\\x.txt","is_file":true,"info":{"num":1,"files":[["",5]]}}`))
	if !ok || got.Direction != "from_device" || !got.IsFile || got.Count != 1 || len(got.Files) != 1 || got.Files[0].Size != 5 {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
	for _, bad := range []string{``, `nope`, `{"path":"C:\\x"}`, `{"id":"abc"}`} {
		if _, ok := parseRemoteFileReport([]byte(bad)); ok {
			t.Errorf("%q should not be accepted", bad)
		}
	}
	// A broken info field does not lose the rest of the report.
	if got, ok := parseRemoteFileReport([]byte(`{"id":"123456789","path":"C:\\x","info":"{not json"}`)); !ok || got.Path != `C:\x` {
		t.Errorf("got %+v ok=%v", got, ok)
	}
}

func TestParseRemoteChatReport(t *testing.T) {
	now := time.Date(2026, 11, 28, 19, 11, 0, 0, time.UTC)
	sent := now.Add(-3 * time.Second)
	body := `{"id":"123456789","uuid":"x","conn_id":3,"session_id":77,"nonce":"n-1","from":"technician","name":"Dana Tech",
		"text":"  Hello, I am looking at the printer now.\nOne moment.  ","time":` + strconv.FormatInt(sent.UnixMilli(), 10) + `}`
	got, ok := parseRemoteChatReport([]byte(body), now)
	want := remoteChatReport{ModuleID: "123456789", ConnID: "3", Nonce: "n-1", From: "technician", Name: "Dana Tech",
		Text: "Hello, I am looking at the printer now.\nOne moment.", Time: time.UnixMilli(sent.UnixMilli())}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
	// A reply from the device; a clock far off is not trusted; NUL characters are dropped; long text is cut.
	long := strings.Repeat("é", remoteChatTextLimit)
	got, ok = parseRemoteChatReport([]byte(`{"id":123456789,"conn_id":"3","from":"USER","name":"kjadmin","text":"`+long+`\u0000","time":1}`), now)
	if !ok || got.From != "user" || !got.Time.IsZero() || len(got.Text) > remoteChatTextLimit || strings.ContainsRune(got.Text, 0) || !utf8.ValidString(got.Text) {
		t.Fatalf("got from=%q time=%v len=%d ok=%v", got.From, got.Time, len(got.Text), ok)
	}
	if _, ok := parseRemoteChatReport([]byte(`{"id":"1","from":"user","text":"x","time":`+strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10)+`}`), now); !ok {
		t.Error("a report with a future time should still be accepted")
	}
	for _, bad := range []string{``, `nope`, `{"from":"user","text":"x"}`, `{"id":"1","from":"admin","text":"x"}`,
		`{"id":"1","from":"user","text":"   "}`, `{"id":"1","from":"user","text":42}`} {
		if _, ok := parseRemoteChatReport([]byte(bad), now); ok {
			t.Errorf("%q should not be accepted", bad)
		}
	}
}

func TestApplyRemoteSection(t *testing.T) {
	ready := &remoteInstance{Rendezvous: "rmm.example.com:21116", Relay: "relay.example.net:21117", Key: "KEY",
		APIURL: "https://rmm.example.com/remote/v1", Ready: true,
		packages: map[string]remotePackage{"remote/windows/x86_64": {Version: "1.5.3-itkj.1", SHA256: "abc"}}}
	policy := (&PolicyConfig{}).remote()
	policy.Enabled = true
	build := func(ri *remoteInstance, rp remotePolicy, osFamily string) (map[string]any, map[string]any) {
		cfg := mustJSON(t, `{"lockdown": {"allow": ["10.0.0.1", "RMM.example.com"], "allow_dns": true}, "tray": {}}`)
		sec := map[string]any{"enabled": false, "access": rp.Access}
		applyRemoteSection(cfg, sec, rp, ri, osFamily, "")
		cfg["remote"] = sec
		return cfg, sec
	}

	cfg, sec := build(ready, policy, "windows")
	if sec["enabled"] != true {
		t.Fatal("remote should be enabled when the instance is ready and the policy turns it on")
	}
	wantServer := map[string]any{"rendezvous": "rmm.example.com:21116", "relay": "relay.example.net:21117", "key": "KEY", "api": "https://rmm.example.com/remote/v1",
		"token_key": ""}
	wantPackage := map[string]any{"version": "1.5.3-itkj.1", "sha256": "abc", "url": "/agent/v1/download/remote?os=windows&arch=x86_64"}
	if !reflect.DeepEqual(sec["server"], wantServer) || !reflect.DeepEqual(sec["package"], wantPackage) {
		t.Fatalf("server = %v, package = %v", sec["server"], sec["package"])
	}
	// The relay host joins the lockdown allow list; the rendezvous host was already there (case-insensitively).
	if got := cfg["lockdown"].(map[string]any)["allow"]; !reflect.DeepEqual(got, []any{"10.0.0.1", "RMM.example.com", "relay.example.net"}) {
		t.Fatalf("lockdown allow = %v", got)
	}
	enabledVersion := agentConfigVersion(cfg)

	// A new package or a changed setting must change the version agents compare.
	newer := *ready
	newer.packages = map[string]remotePackage{"remote/windows/x86_64": {Version: "1.5.4-itkj.1", SHA256: "def"}}
	if cfg, _ := build(&newer, policy, "windows"); agentConfigVersion(cfg) == enabledVersion {
		t.Error("a new package did not change the policy version")
	}
	moved := *ready
	moved.Relay = "relay2.example.net:21117"
	if cfg, _ := build(&moved, policy, "windows"); agentConfigVersion(cfg) == enabledVersion {
		t.Error("a new relay address did not change the policy version")
	}
	// Devices that check session tokens get the token key; turning that on or off changes the version too.
	checking := *ready
	checking.TokenKey = "VG9rZW4ga2V5IGZvciBzZXNzaW9uIHRva2Vucywgb2s="
	if cfg, sec := build(&checking, policy, "windows"); agentConfigVersion(cfg) == enabledVersion {
		t.Error("the token key did not change the policy version")
	} else if got := sec["server"].(map[string]any)["token_key"]; got != checking.TokenKey {
		t.Errorf("token_key = %v", got)
	}

	// Not ready, turned off in the policy, or no package for the platform: disabled, and lockdown untouched.
	notReady := *ready
	notReady.Ready = false
	off := policy
	off.Enabled = false
	for name, c := range map[string]struct {
		ri       *remoteInstance
		rp       remotePolicy
		osFamily string
	}{"instance not ready": {&notReady, policy, "windows"}, "policy off": {ready, off, "windows"}, "no package for the platform": {ready, policy, "linux"}} {
		cfg, sec := build(c.ri, c.rp, c.osFamily)
		if sec["enabled"] != false {
			t.Errorf("%s: remote should be disabled", name)
		}
		if got := cfg["lockdown"].(map[string]any)["allow"]; !reflect.DeepEqual(got, []any{"10.0.0.1", "RMM.example.com"}) {
			t.Errorf("%s: lockdown allow changed to %v", name, got)
		}
		if _, hasPackage := sec["package"]; hasPackage != (c.osFamily == "windows") {
			t.Errorf("%s: package presence is wrong", name)
		}
	}

	// A policy without a lockdown section still gets the allow list.
	bare := map[string]any{}
	applyRemoteSection(bare, map[string]any{}, policy, ready, "windows", "x86_64")
	if got := bare["lockdown"].(map[string]any)["allow"]; !reflect.DeepEqual(got, []any{"rmm.example.com", "relay.example.net"}) {
		t.Errorf("lockdown allow without a lockdown section = %v", got)
	}
}

func TestRemotePolicyDefaults(t *testing.T) {
	var pc PolicyConfig
	if rp := pc.remote(); rp.Enabled || rp.Access != "prompt_if_signed_in" || !rp.Clipboard || !rp.FileTransfer || !rp.Audio {
		t.Errorf("defaults for a policy without a remote section: %+v", rp)
	}
	// The built-in policies carry the section, and the server default is unattended.
	for name, want := range map[string]string{workstationPolicy: "prompt_if_signed_in", serverPolicy: "unattended"} {
		var cfg PolicyConfig
		if err := json.Unmarshal([]byte(name), &cfg); err != nil {
			t.Fatal(err)
		}
		if rp := cfg.remote(); !rp.Enabled || rp.Access != want || !rp.Clipboard || !rp.FileTransfer || !rp.Audio {
			t.Errorf("built-in policy remote section: %+v, want access %s", rp, want)
		}
	}
	if err := json.Unmarshal([]byte(`{"remote": {"enabled": true, "access": "prompt", "clipboard": false}}`), &pc); err != nil {
		t.Fatal(err)
	}
	if rp := pc.remote(); !rp.Enabled || rp.Access != "prompt" || rp.Clipboard || !rp.FileTransfer {
		t.Errorf("explicit values: %+v", rp)
	}
	m := &module{}
	if err := m.validatePolicyConfig(mustJSON(t, `{"remote": {"enabled": true, "access": "always"}}`)); err == nil {
		t.Error("an unknown access mode should be rejected")
	}
	if err := m.validatePolicyConfig(mustJSON(t, `{"remote": {"enabled": false}}`)); err != nil {
		t.Errorf("a remote section without access should be accepted: %v", err)
	}
}

// The module counts an audit report as stored only when the 2xx answer has an empty body; anything else,
// "{}" included, makes it send the report again and hold back the reports queued behind it.
func TestRemoteAuditAnswersWithAnEmptyBody(t *testing.T) {
	m := &module{}
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request) error{"conn": m.remoteAuditConn, "file": m.remoteAuditFile} {
		rec := httptest.NewRecorder()
		// A body that names no module ID is answered without touching the database.
		if err := handler(rec, httptest.NewRequest(http.MethodPost, "/remote/v1/api/audit/"+name, strings.NewReader(`{"action":"new"}`))); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Errorf("%s: status %d, body %q; want 200 with an empty body", name, rec.Code, rec.Body.String())
		}
	}
}

// Module versions order like semantic versions, so a step from itkj.9 to itkj.10 is not taken for a downgrade.
func TestCmpModuleVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.5.3-itkj.10", "1.5.3-itkj.9", 1},
		{"1.5.3-itkj.3", "1.5.3-itkj.3", 0},
		{"1.5.3", "1.5.3-itkj.3", 1},
		{"1.5.4-itkj.1", "1.5.3-itkj.9", 1},
		{"1.5.3-itkj.2", "1.5.3-itkj.2.1", -1},
		{"1.5.3-alpha", "1.5.3-1", 1},
	} {
		if got := cmpModuleVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpModuleVersion(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := cmpModuleVersion(c.b, c.a); got != -c.want {
			t.Errorf("cmpModuleVersion(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}
