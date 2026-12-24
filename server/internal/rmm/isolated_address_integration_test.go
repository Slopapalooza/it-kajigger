//go:build integration

package rmm

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The heartbeat of an isolated device brings it the server's addresses; that of any other device does not.
func TestHeartbeatTellsAnIsolatedDeviceTheAddresses(t *testing.T) {
	r := newAvReportRig(t, "iso", `{}`)
	previous := lookupServerName
	t.Cleanup(func() { lookupServerName = previous })
	lookupServerName = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	publicURL := r.m.a.Cfg.PublicURL
	t.Cleanup(func() { r.m.a.Cfg.PublicURL = publicURL })
	r.m.a.Cfg.PublicURL = "https://rmm.example.com"
	r.conn.serverURL = r.m.a.PublicURL()
	heartbeat := func(isolated string) bool {
		t.Helper()
		mustDo(t, r.m.onHeartbeat(r.ctx, r.conn, []byte(`{"type":"heartbeat","metrics":{"cpu_percent":1},"isolation_actual":`+isolated+`}`)))
		deadline := time.After(300 * time.Millisecond)
		for {
			select {
			case b := <-r.conn.send:
				if strings.Contains(string(b), `"server_addresses":["203.0.113.10"]`) {
					return true
				}
			case <-deadline:
				return false
			}
		}
	}
	mustExec(t, r.ctx, r.m.a.DB, `update devices set isolation_desired = false where id = $1`, r.id)
	if heartbeat("false") {
		t.Fatal("a device that is not isolated was told the addresses")
	}
	mustExec(t, r.ctx, r.m.a.DB, `update devices set isolation_desired = true where id = $1`, r.id)
	if !heartbeat("true") {
		t.Fatal("an isolated device was not told the addresses")
	}
}
