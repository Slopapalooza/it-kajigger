package rmm

import (
	"net/http"
	"strings"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// Moving agents to the server's https address (docs/agent-protocol.md section 2.5, docs/https.md).
//
// Agents 0.1.26 and later report the address they use in hello (server_url) and announce "server_address". While
// the server address is https and an agent uses another one, the server tells it the address: on connect, about
// every fifteen minutes while it stays connected, and at once when an administrator switches. The agent checks the
// new address with GET /agent/v1/whoami before it saves it, so a name it cannot reach never strands it.

// addressOfferEvery is how often a connected agent that still uses another address hears the new one again. The
// agent tests the address each time (it may have failed because of a firewall that has since been opened).
const addressOfferEvery = 15 * time.Minute

// agentServerURL normalizes the address an agent reports, so it compares equal to the server address.
func agentServerURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return ""
	}
	if u, err := app.NormalizeServerURL(raw); err == nil {
		return u
	}
	return truncate(raw, 512)
}

// addressFor returns the address a connection should move to, or "" when it should stay where it is.
func (m *module) addressFor(c *agentConn) string {
	if !c.approved || !c.caps["server_address"] || c.serverURL == "" {
		return ""
	}
	addr := m.a.PublicURL()
	if !strings.HasPrefix(addr, "https://") || addr == c.serverURL {
		return ""
	}
	return addr
}

// offerAddress sends server_address when the agent should move.
func (m *module) offerAddress(c *agentConn) {
	addr := m.addressFor(c)
	if addr == "" {
		return
	}
	c.addressOffer.Store(time.Now().Unix())
	c.push(map[string]any{"type": "server_address", "url": addr})
}

// offerAddressSoon repeats the offer when the last one is old enough (called on heartbeats).
func (m *module) offerAddressSoon(c *agentConn) {
	if time.Since(time.Unix(c.addressOffer.Load(), 0)) >= addressOfferEvery {
		m.offerAddress(c)
	}
}

// offerAddressToAll tells every connected agent after the server address changed. Offers are spaced out a little:
// each agent answers by reconnecting.
func (m *module) offerAddressToAll() {
	go func() {
		for _, c := range m.hub.all() {
			select {
			case <-c.done:
				continue
			default:
			}
			if m.addressFor(c) != "" {
				m.offerAddress(c)
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
}

// GET /agent/v1/whoami: the device the key belongs to. Agents call it at a new server address before they move,
// to see that the address reaches this server and that it knows them.
func (m *module) agentWhoami(w http.ResponseWriter, r *http.Request) error {
	dev, err := m.authDevice(r)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"device_id": dev.ID})
	return nil
}
