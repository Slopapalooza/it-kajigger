package rmm

import (
	"encoding/json"
	"testing"

	"kajigger/internal/app"
	"kajigger/internal/config"
)

func TestAgentServerURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		"https://RMM.example.com:443/":  "https://rmm.example.com",
		"http://10.0.0.5:8080":          "http://10.0.0.5:8080",
		"  https://rmm.example.com  ":   "https://rmm.example.com",
		"https://rmm.example.com:8443":  "https://rmm.example.com:8443",
		"ftp://rmm.example.com":         "ftp://rmm.example.com", // kept as reported (it compares unequal)
		"https://rmm.example.com/x?y=1": "https://rmm.example.com/x?y=1",
	} {
		if got := agentServerURL(in); got != want {
			t.Errorf("agentServerURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOfferAddress(t *testing.T) {
	m := &module{a: &app.App{Cfg: &config.Config{PublicURL: "https://rmm.example.com"}}, hub: newHub()}
	conn := func(approved bool, caps []string, url string) *agentConn {
		c := &agentConn{approved: approved, caps: map[string]bool{}, send: make(chan []byte, 4), done: make(chan struct{}), serverURL: url}
		for _, k := range caps {
			c.caps[k] = true
		}
		return c
	}
	sent := func(c *agentConn) string {
		select {
		case b := <-c.send:
			var v struct{ Type, URL string }
			_ = json.Unmarshal(b, &v)
			return v.Type + " " + v.URL
		default:
			return ""
		}
	}
	moving := conn(true, []string{"server_address"}, "http://10.0.0.5:8080")
	m.offerAddress(moving)
	if got := sent(moving); got != "server_address https://rmm.example.com" {
		t.Fatalf("an agent on another address heard %q", got)
	}
	// Repeated on a heartbeat only after a while.
	m.offerAddressSoon(moving)
	if got := sent(moving); got != "" {
		t.Fatalf("offered again at once: %q", got)
	}
	for name, c := range map[string]*agentConn{
		"already there":    conn(true, []string{"server_address"}, "https://rmm.example.com"),
		"not approved":     conn(false, []string{"server_address"}, "http://10.0.0.5:8080"),
		"old agent":        conn(true, nil, ""),
		"no capability":    conn(true, nil, "http://10.0.0.5:8080"),
		"no address known": conn(true, []string{"server_address"}, ""),
	} {
		m.offerAddress(c)
		if got := sent(c); got != "" {
			t.Errorf("%s: sent %q", name, got)
		}
	}
	// Never towards plain http.
	m.a.Cfg.PublicURL = "http://rmm.example.com"
	c := conn(true, []string{"server_address"}, "https://old.example.com")
	m.offerAddress(c)
	if got := sent(c); got != "" {
		t.Errorf("offered a plain http address: %q", got)
	}
}
