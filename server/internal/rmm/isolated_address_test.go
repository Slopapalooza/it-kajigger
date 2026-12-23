package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/config"
)

// An isolated agent that uses the server's own name hears its addresses, now and then again; nobody else does.
func TestTellIsolatedAgentTheAddresses(t *testing.T) {
	previous := lookupServerName
	defer func() { lookupServerName = previous }()
	looked := make(chan string, 8)
	answer := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("::ffff:203.0.113.10"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::10")}
	var failure error
	lookupServerName = func(_ context.Context, host string) ([]netip.Addr, error) {
		looked <- host
		return answer, failure
	}
	m := &module{a: &app.App{Cfg: &config.Config{PublicURL: "https://rmm.example.com"}}, hub: newHub()}
	conn := func(approved bool, url string) *agentConn {
		return &agentConn{approved: approved, send: make(chan []byte, 4), done: make(chan struct{}), serverURL: url}
	}

	c := conn(true, "https://RMM.example.com:8443")
	m.tellAddressesSoon(c)
	select {
	case b := <-c.send:
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		list, _ := got["server_addresses"].([]any)
		if got["type"] != "state" || !slices.Equal(list, []any{"203.0.113.10", "2001:db8::10"}) {
			t.Fatalf("sent %s", b)
		}
		if _, says := got["isolation_desired"]; says {
			t.Fatalf("the message also asks for a change of the isolation: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was sent")
	}
	if host := <-looked; host != "rmm.example.com" {
		t.Fatalf("looked up %q", host)
	}
	m.tellAddressesSoon(c)
	c.addressesTold.Store(time.Now().Add(-tellAddressesEvery).Unix())
	m.tellAddressesSoon(c)
	select {
	case <-c.send:
	case <-time.After(5 * time.Second):
		t.Fatal("not sent again after a while")
	}
	if n := len(looked); n != 1 {
		t.Fatalf("looked up %d times", n)
	}
	<-looked

	for name, other := range map[string]*agentConn{
		"another name":     conn(true, "https://other.example.com"),
		"an address":       conn(true, "http://10.0.0.5:8080"),
		"not approved":     conn(false, "https://rmm.example.com"),
		"no address known": conn(true, ""),
	} {
		m.tellAddressesSoon(other)
		if other.addressesTold.Load() != 0 {
			t.Errorf("%s: looked the server's name up", name)
		}
	}
	// A lookup that fails sends nothing.
	failure = errors.New("no such host")
	c = conn(true, "https://rmm.example.com")
	m.tellAddressesSoon(c)
	<-looked
	time.Sleep(50 * time.Millisecond)
	if len(c.send) != 0 {
		t.Error("sent something after a failed lookup")
	}
	// The server's address is an IP address: nothing to look up.
	m.a.Cfg.PublicURL = "http://10.0.0.5:8080"
	if host := m.ownNameUsedBy(conn(true, "http://10.0.0.5:8080")); host != "" {
		t.Errorf("would look up %q", host)
	}
}
