package rmm

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Telling an isolated agent the server's addresses (docs/agent-protocol.md section 4.1).
//
// A lockdown can block DNS on the device. The agent then reaches the server at the addresses it knows from before, and
// cannot find out when they change. While it is connected the server looks its own name up for it. Agents up to 0.1.43
// ignore the message.

const (
	// tellAddressesEvery is how often an isolated agent hears the addresses. A change of the server's address has to
	// reach it while the old one still works.
	tellAddressesEvery = 15 * time.Minute
	// maxToldAddresses is as many as the agent keeps.
	maxToldAddresses = 8
)

// lookupServerName looks a name up; tests replace it.
var lookupServerName = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// tellAddressesSoon sends an isolated agent the addresses of the server name it uses, when the last time is long enough
// ago (called on heartbeats). Only the server's own name is looked up: what an agent reports is not.
func (m *module) tellAddressesSoon(c *agentConn) {
	host := m.ownNameUsedBy(c)
	if host == "" || time.Since(time.Unix(c.addressesTold.Load(), 0)) < tellAddressesEvery {
		return
	}
	c.addressesTold.Store(time.Now().Unix())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		found, err := lookupServerName(ctx, host)
		if err != nil {
			slog.Debug("look up the server's own name for an isolated agent", "device", c.deviceID, "err", err)
			return
		}
		if list := addressesForAgent(found); len(list) > 0 {
			c.push(map[string]any{"type": "state", "server_addresses": list})
		}
	}()
}

// ownNameUsedBy returns the host name of the server's address when the agent uses that name, and "" when it uses
// another name or an IP address.
func (m *module) ownNameUsedBy(c *agentConn) string {
	if !c.approved {
		return ""
	}
	own, used := hostOf(m.a.PublicURL()), hostOf(c.serverURL)
	if own == "" || own != used {
		return ""
	}
	if _, err := netip.ParseAddr(own); err == nil {
		return ""
	}
	return own
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// addressesForAgent keeps the addresses another computer can reach the server at. The server's own view of its name can
// differ (a hosts file that points it at this computer).
func addressesForAgent(found []netip.Addr) []string {
	var out []string
	seen := map[netip.Addr]bool{}
	for _, a := range found {
		a = a.Unmap().WithZone("")
		if !a.IsGlobalUnicast() || seen[a] || len(out) == maxToldAddresses {
			continue
		}
		seen[a] = true
		out = append(out, a.String())
	}
	return out
}
