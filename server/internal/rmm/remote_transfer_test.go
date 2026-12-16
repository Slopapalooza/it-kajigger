package rmm

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The file transfer link is the launch link with file-transfer in place of connect (fixes contract of the pass 3
// lab run, finding 2): same parameters, same escaping.
func TestTransferURL(t *testing.T) {
	const key = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	got := transferURL("123 456 789", "rmm.example.com:21116", key, "Abc123xyz", "eyJ2IjoxfQ.c2ln-_w", "")
	want := "itkj-remote-viewer://file-transfer/123456789@rmm.example.com:21116?key=OeVuKk5nlHiXp%2BAPNn0Y3pC1Iwpwn44JGqrQCsWqmBw%3D&password=Abc123xyz&token=eyJ2IjoxfQ.c2ln-_w"
	if got != want {
		t.Fatalf("transferURL = %s, want %s", got, want)
	}
	if launch := launchURL("123 456 789", "rmm.example.com:21116", key, "Abc123xyz", "eyJ2IjoxfQ.c2ln-_w", ""); strings.Replace(launch, "://connect/", "://file-transfer/", 1) != got {
		t.Fatalf("the two links differ in more than the action: %s and %s", launch, got)
	}
	u, err := url.Parse(transferURL("123456789", "[2001:db8::1]:21116", key, "a b&c=d/é+", "t&k=1 2", ""))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != remoteScheme || u.Host != "file-transfer" || u.Path != "/123456789@[2001:db8::1]:21116" {
		t.Fatalf("unexpected link shape: %s", u)
	}
	if q := u.Query(); q.Get("key") != key || q.Get("password") != "a b&c=d/é+" || q.Get("token") != "t&k=1 2" {
		t.Fatalf("query values were not escaped correctly: %v", q)
	}
}

func TestTransferMode(t *testing.T) {
	cases := []struct {
		session, access string
		signedIn        bool
		want            string // "" = refused
	}{
		{"unattended", "unattended", false, "unattended"},
		{"unattended", "unattended", true, "unattended"},
		{"prompt", "unattended", true, "prompt"}, // the technician asked first; the transfer is asked too
		{"prompt", "unattended", false, ""},      // and then needs someone to accept it
		{"prompt", "prompt", true, "prompt"},
		{"prompt", "prompt", false, ""},
		{"unattended", "prompt_if_signed_in", false, "unattended"},
		{"unattended", "prompt_if_signed_in", true, "prompt"}, // someone signed in since: the policy asks them now
		{"prompt", "prompt_if_signed_in", true, "prompt"},
		{"unattended", "prompt", true, "prompt"}, // the policy became stricter since the session started
		{"unattended", "prompt", false, ""},
	}
	for _, c := range cases {
		mode, refusal := transferMode(c.session, c.access, c.signedIn)
		if c.want == "" {
			if refusal == "" || mode != "" {
				t.Errorf("%+v: got %q, want a refusal", c, mode)
			}
			continue
		}
		if mode != c.want || refusal != "" {
			t.Errorf("%+v: got %q (%q), want %q", c, mode, refusal, c.want)
		}
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{
		"nobody is signed in to accept the connection": "Nobody is signed in to accept the connection.",
		"Already a sentence.":                          "Already a sentence.",
		"  élan  ":                                     "Élan.",
		"":                                             "",
	} {
		if got := sentence(in); got != want {
			t.Errorf("sentence(%q) = %q, want %q", in, got, want)
		}
	}
}

// One waiting request per device; only that device's answer for that session reaches it; a new session request for
// the device ends it.
func TestRemoteTransfersWait(t *testing.T) {
	var rt remoteTransfers
	w := rt.start(7, "sid-a")
	if w == nil {
		t.Fatal("no request registered")
	}
	if rt.start(7, "sid-b") != nil {
		t.Fatal("a second request for the same device was registered")
	}
	if rt.answer(8, "sid-a", remoteArmAnswer{armed: true, moduleID: "1"}) {
		t.Fatal("another device's answer was taken")
	}
	if rt.answer(7, "sid-b", remoteArmAnswer{armed: true, moduleID: "1"}) {
		t.Fatal("an answer for another session was taken")
	}
	if !rt.answer(7, "sid-a", remoteArmAnswer{armed: true, moduleID: "123"}) {
		t.Fatal("the answer was not taken")
	}
	if a := <-w.answer; !a.armed || a.moduleID != "123" {
		t.Fatalf("answer %+v", a)
	}
	if rt.answer(7, "sid-a", remoteArmAnswer{armed: true}) {
		t.Fatal("a second answer was taken")
	}
	rt.finish(7, w) // nothing left to remove
	if w2 := rt.start(7, "sid-c"); w2 == nil {
		t.Fatal("the device stayed busy after the answer")
	} else {
		rt.cancel(7, "replaced")
		if a := <-w2.answer; a.armed || a.reason != "replaced" {
			t.Fatalf("canceled answer %+v", a)
		}
		rt.finish(7, w2)
	}
	// finish of an old request does not remove a newer one.
	w3 := rt.start(7, "sid-d")
	rt.finish(7, w)
	if rt.start(7, "sid-e") != nil {
		t.Fatal("finishing an old request removed the newer one")
	}
	rt.finish(7, w3)
}

// The arm message goes to the device; the agent's answer, through onRemoteState, ends the wait before any of the
// normal arming rules (which would touch the database) run.
func TestAwaitTransferArm(t *testing.T) {
	m := &module{hub: newHub()}
	ctx := context.Background()
	frame := map[string]any{"type": "remote", "action": "arm", "session_id": "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f", "password": "pw"}

	// Offline: nothing to send to.
	w := m.transfers.start(5, "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f")
	if res := m.awaitTransferArm(ctx, w, 5, frame); !res.offline {
		t.Fatalf("offline device: %+v", res)
	}
	if m.transfers.start(5, "x") == nil {
		t.Fatal("the request stayed registered")
	}
	m.transfers.cancel(5, "")

	c := &agentConn{deviceID: 5, send: make(chan []byte, 8), done: make(chan struct{})}
	m.hub.add(c)
	play := func(answer string) transferArmResult {
		t.Helper()
		w := m.transfers.start(5, "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f")
		go func() {
			b := <-c.send
			var got map[string]any
			_ = json.Unmarshal(b, &got)
			if got["action"] != "arm" || got["password"] != "pw" {
				t.Errorf("frame sent: %v", got)
			}
			// The session ID arrives in upper case from a careless agent; it is matched case-insensitively.
			if err := m.onRemoteState(ctx, c, []byte(answer)); err != nil {
				t.Error(err)
			}
		}()
		return m.awaitTransferArm(ctx, w, 5, frame)
	}
	if res := play(`{"session_id":"7E0C1F6A-3B1D-4C55-9A39-1F2A9C1D2E3F","status":"armed","id":"123 456 789"}`); !res.armed || res.moduleID != "123456789" {
		t.Fatalf("armed: %+v", res)
	}
	res := play(`{"session_id":"7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f","status":"failed","error":"nobody is signed in to accept the connection"}`)
	if res.armed || res.reason != "Nobody is signed in to accept the connection." {
		t.Fatalf("failed: %+v", res)
	}

	// The technician's request goes away: the wait ends at once.
	cctx, cancel := context.WithCancel(ctx)
	w = m.transfers.start(5, "7e0c1f6a-3b1d-4c55-9a39-1f2a9c1d2e3f")
	go func() { <-c.send; cancel() }()
	start := time.Now()
	if res := m.awaitTransferArm(cctx, w, 5, frame); res.armed || res.offline || time.Since(start) > 5*time.Second {
		t.Fatalf("canceled: %+v", res)
	}
}
