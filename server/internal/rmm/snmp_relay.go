package rmm

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/httpx"
)

// SNMP trap relay (docs/agent-protocol.md section 12). Traps from a backup server inside a client's network rarely
// reach the server directly, and SNMP v1/v2c is not encrypted on the way. A monitor can name a device on that network
// instead: its agent listens on the monitor's UDP port and forwards every trap over its own connection, and the
// server decodes the packet exactly like one that reached its own receiver. A relayed trap can only belong to the
// monitors that use that relay, so it never lands at another client.

// capSNMPRelay is the capability an agent announces when it can relay (agent 0.1.19 and later).
const capSNMPRelay = "snmp_relay"

// Each relay forwards at most 600 traps a minute; the agent also holds itself to 50 a second.
var snmpRelayLimit = &hookLimiter{limit: 600, hits: map[int64][]time.Time{}}

// snmpRelayConfig is what a relay agent is told: the UDP ports to listen on and the senders to accept.
type snmpRelayConfig struct {
	Ports []int    `json:"ports"`
	Allow []string `json:"allow"` // addresses or ranges; never empty while there are ports
}

// maxRelayAllow caps a relay's sender list (it becomes a firewall rule); the API keeps every relay within it.
const maxRelayAllow = 200

// relayMonitor is what a relay needs to know about one monitor that uses it.
type relayMonitor struct {
	Port   int
	Source string
}

// relayConfigFor works out a device's relay settings from the monitors that use it (paused ones included: a paused
// monitor still records results). It also returns how many monitors use it.
func (m *module) relayConfigFor(ctx context.Context, deviceID int64) (snmpRelayConfig, int, error) {
	rows, err := m.a.DB.Query(ctx, `select snmp_relay_port, snmp_source from backup_monitors
		where snmp_enabled and snmp_relay_device_id = $1`, deviceID)
	if err != nil {
		return snmpRelayConfig{}, 0, err
	}
	defer rows.Close()
	var mons []relayMonitor
	for rows.Next() {
		var rm relayMonitor
		if err := rows.Scan(&rm.Port, &rm.Source); err != nil {
			return snmpRelayConfig{}, 0, err
		}
		mons = append(mons, rm)
	}
	if err := rows.Err(); err != nil {
		return snmpRelayConfig{}, 0, err
	}
	return buildRelayConfig(mons), len(mons), nil
}

// buildRelayConfig merges the monitors' ports and sender lists. A relay only ever accepts senders its monitors name:
// a monitor that names none (saved before senders were required) is left out, so its port stays closed and the
// monitor shows that it cannot receive.
func buildRelayConfig(mons []relayMonitor) snmpRelayConfig {
	cfg := snmpRelayConfig{Ports: []int{}, Allow: []string{}}
	ports := map[int]bool{}
	seen := map[string]bool{}
	for _, rm := range mons {
		entries := addressEntries(rm.Source)
		if len(entries) == 0 {
			continue
		}
		ports[rm.Port] = true
		for _, e := range entries {
			if !seen[e] {
				seen[e] = true
				cfg.Allow = append(cfg.Allow, e)
			}
		}
	}
	for p := range ports {
		cfg.Ports = append(cfg.Ports, p)
	}
	sort.Ints(cfg.Ports)
	sort.Strings(cfg.Allow)
	if len(cfg.Allow) > maxRelayAllow {
		cfg.Allow = cfg.Allow[:maxRelayAllow]
	}
	return cfg
}

// relaySenderProblem checks the senders of a monitor that uses a relay: at least one, none broader than a /8 (IPv4)
// or /32 (IPv6), and at most maxRelayAllow on the relay with its other monitors' senders.
func (m *module) relaySenderProblem(ctx context.Context, in *backupMonitorInput) error {
	entries := addressEntries(in.SNMPSource)
	if len(entries) == 0 {
		return httpx.BadRequest("name the backup server's address (or its range) as the trap source: a relay accepts traps only from senders it names")
	}
	for _, e := range entries {
		if pre, err := netip.ParsePrefix(e); err == nil && ((pre.Addr().Is4() && pre.Bits() < 8) || (!pre.Addr().Is4() && pre.Bits() < 32)) {
			return httpx.BadRequest("the trap source " + e + " is too broad for a relay: name the backup server's address or a smaller range")
		}
	}
	rows, err := m.a.DB.Query(ctx, `select snmp_source from backup_monitors where snmp_enabled and snmp_relay_device_id = $1 and id <> $2`,
		*in.SNMPRelayDeviceID, in.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e] = true
	}
	for rows.Next() {
		var s string
		if rows.Scan(&s) == nil {
			for _, e := range addressEntries(s) {
				seen[e] = true
			}
		}
	}
	if len(seen) > maxRelayAllow {
		return httpx.BadRequest(fmt.Sprintf("a relay accepts at most %d sender addresses or ranges across its monitors; use ranges such as 10.0.0.0/24", maxRelayAllow))
	}
	return rows.Err()
}

// addressEntries splits an address list ("10.0.0.5, 10.0.1.0/24") into normalized entries; bad entries are left out
// (the API refuses them before they are stored).
func addressEntries(list string) []string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if pre, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pre.Masked().String())
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, a.Unmap().String())
		}
	}
	return out
}

// pushSNMPRelay tells a connected agent what to relay. Every agent that can relay is told, also when nothing uses it,
// so a device that stopped being a relay closes its port. An agent that cannot relay while monitors use it is noted,
// so the monitor's setup can say why no traps arrive.
func (m *module) pushSNMPRelay(ctx context.Context, c *agentConn) {
	if !c.approved {
		return
	}
	cfg, n, err := m.relayConfigFor(ctx, c.deviceID)
	if err != nil {
		slog.Warn("SNMP relay settings", "device", c.deviceID, "err", err)
		return
	}
	desired, _ := json.Marshal(cfg)
	if !c.caps[capSNMPRelay] {
		if n > 0 {
			_, _ = m.a.DB.Exec(ctx, `insert into snmp_relays(device_id, desired, unsupported_version) values($1, $2::text::jsonb, $3)
				on conflict (device_id) do update set desired = excluded.desired, unsupported_version = excluded.unsupported_version, sent_at = null`,
				c.deviceID, string(desired), nonEmpty(c.version, "unknown"))
			m.refreshRelayMonitors(ctx, c.deviceID)
		}
		return
	}
	if !c.push(map[string]any{"type": "snmp_relay", "ports": cfg.Ports, "allow": cfg.Allow}) {
		return
	}
	if n > 0 {
		_, _ = m.a.DB.Exec(ctx, `insert into snmp_relays(device_id, desired, sent_at) values($1, $2::text::jsonb, now())
			on conflict (device_id) do update set desired = excluded.desired, sent_at = now(), unsupported_version = null`, c.deviceID, string(desired))
	} else {
		_, _ = m.a.DB.Exec(ctx, `update snmp_relays set desired = $2::text::jsonb, sent_at = now(), unsupported_version = null where device_id = $1`,
			c.deviceID, string(desired))
	}
}

// refreshSNMPRelays re-sends the settings of the given devices (a monitor changed) to those that are online.
func (m *module) refreshSNMPRelays(ctx context.Context, deviceIDs ...*int64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	done := map[int64]bool{}
	for _, id := range deviceIDs {
		if id == nil || *id == 0 || done[*id] {
			continue
		}
		done[*id] = true
		if c := m.hub.get(*id); c != nil {
			m.pushSNMPRelay(ctx, c)
		}
	}
}

// relayedTrap is an snmp_trap frame.
type relayedTrap struct {
	ReceivedAt string `json:"received_at"`
	Source     string `json:"source"`
	Port       int    `json:"port"`
	Packet     string `json:"packet"` // base64 of the UDP payload
}

// maxTrapBytes is the largest packet a relay may forward (agents send at most 16 KiB).
const maxTrapBytes = 64 << 10

// onSNMPTrap decodes a relayed trap and routes it to the relay's monitors.
func (m *module) onSNMPTrap(ctx context.Context, c *agentConn, raw []byte) error {
	var f relayedTrap
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	now := time.Now()
	if !snmpRelayLimit.allow(c.deviceID, now) {
		return nil
	}
	src, err := netip.ParseAddr(strings.TrimSpace(f.Source))
	if err != nil {
		return errors.New("snmp_trap: the source is not an address")
	}
	if len(f.Packet) > maxTrapBytes*4/3+4 {
		return errors.New("snmp_trap: the packet is too large")
	}
	packet, err := base64.StdEncoding.DecodeString(f.Packet)
	if err != nil || len(packet) == 0 {
		return errors.New("snmp_trap: the packet is not base64")
	}
	at := now
	if t, err := time.Parse(time.RFC3339Nano, f.ReceivedAt); err == nil && t.Before(now.Add(time.Minute)) && t.After(now.Add(-7*24*time.Hour)) {
		at = t
	}
	pkt := parseTrap(packet)
	if pkt == nil {
		// Not a v1 or v2c trap: nothing a monitor could read.
		return nil
	}
	// The connection keeps the client the device had when it connected; a device moved since relays for its current
	// client only (review B-26).
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, c.deviceID).Scan(&clientID); err != nil {
		return err
	}
	sum := sha256.Sum256(packet)
	relay := trapRelay{DeviceID: c.deviceID, ClientID: clientID, At: at,
		Key: "relay:" + strconv.FormatInt(c.deviceID, 10) + ":" + at.UTC().Format(time.RFC3339Nano) + ":" + hex.EncodeToString(sum[:8])}
	ip := src.Unmap().String()
	m.safely("relayed snmp trap", func() { m.backupFromTrap(ctx, pkt, ip, relay) })
	_, err = m.a.DB.Exec(ctx, `insert into snmp_relays(device_id, traps, last_trap_at, last_trap_from) values($1, 1, $2, $3)
		on conflict (device_id) do update set traps = snmp_relays.traps + 1, last_trap_at = excluded.last_trap_at, last_trap_from = excluded.last_trap_from`,
		c.deviceID, at, ip)
	return err
}

// relayState is an snmp_relay_state frame: what the agent listens on, and its firewall rule.
type relayState struct {
	Ports []struct {
		Port      int     `json:"port"`
		Listening bool    `json:"listening"`
		Error     *string `json:"error"`
	} `json:"ports"`
	Firewall      string  `json:"firewall"` // ok | failed | skipped | unmanaged | none
	FirewallError *string `json:"firewall_error"`
	Received      int64   `json:"received"`
	Forwarded     int64   `json:"forwarded"`
	Dropped       int64   `json:"dropped"`
	Queued        int64   `json:"queued"`
}

// onSNMPRelayState stores the relay's report (normalized, so nothing unexpected is kept).
func (m *module) onSNMPRelayState(ctx context.Context, c *agentConn, raw []byte) error {
	var st relayState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if len(st.Ports) > 16 {
		st.Ports = st.Ports[:16]
	}
	for i := range st.Ports {
		if st.Ports[i].Error != nil {
			e := trimRunes(*st.Ports[i].Error, 300)
			st.Ports[i].Error = &e
		}
	}
	if st.FirewallError != nil {
		e := trimRunes(*st.FirewallError, 500)
		st.FirewallError = &e
	}
	switch st.Firewall {
	case "ok", "failed", "skipped", "unmanaged", "none":
	default:
		st.Firewall = ""
	}
	b, _ := json.Marshal(st)
	_, err := m.a.DB.Exec(ctx, `insert into snmp_relays(device_id, state, state_at, unsupported_version) values($1, $2::text::jsonb, now(), null)
		on conflict (device_id) do update set state = excluded.state, state_at = now(), unsupported_version = null`, c.deviceID, string(b))
	if err != nil {
		return err
	}
	// What the relay reports decides whether its monitors can receive results.
	m.refreshRelayMonitors(ctx, c.deviceID)
	return nil
}

// refreshRelayMonitors re-evaluates the health of the monitors that use a relay.
func (m *module) refreshRelayMonitors(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select id from backup_monitors where snmp_enabled and snmp_relay_device_id = $1`, deviceID)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		m.refreshBackupMonitor(ctx, id, false)
	}
}

// relayOfflineGrace is how long a relay may be out of touch (a restart, a short outage) before its monitors count as
// unable to receive results.
const relayOfflineGrace = 30 * time.Minute

// relayInfo is a monitor's relay device and the relay's last report.
type relayInfo struct {
	Name        string      `json:"name"`
	Online      bool        `json:"online"`
	LastSeenAt  *time.Time  `json:"last_seen_at"`
	Unsupported *string     `json:"unsupported_version"`
	State       *relayState `json:"state"`
}

// relayProblem says why the monitor's relayed traps cannot arrive, or "" when nothing is known to be wrong.
func (mon *backupMonitor) relayProblem(now time.Time) string {
	if !mon.SNMPEnabled || mon.SNMPRelayDeviceID == nil || mon.Relay == nil {
		return ""
	}
	r := mon.Relay
	name := nonEmpty(r.Name, "the relay device")
	if len(addressEntries(mon.SNMPSource)) == 0 {
		return fmt.Sprintf("Name the backup server's address as the trap source: the relay %s accepts traps only from senders it names", name)
	}
	if r.Unsupported != nil {
		return fmt.Sprintf("The agent on %s (version %s) cannot relay SNMP traps: update it to 0.1.19 or later", name, *r.Unsupported)
	}
	if !r.Online && (r.LastSeenAt == nil || now.Sub(*r.LastSeenAt) > relayOfflineGrace) {
		since := "it was set up"
		if r.LastSeenAt != nil {
			since = r.LastSeenAt.In(mon.location()).Format("Mon Jan 2 15:04")
		}
		return fmt.Sprintf("The relay %s has been offline since %s, so its traps are not arriving", name, since)
	}
	if r.State == nil {
		return ""
	}
	for _, p := range r.State.Ports {
		if p.Port == mon.SNMPRelayPort && !p.Listening {
			why := "it could not open the port"
			if p.Error != nil && *p.Error != "" {
				why = *p.Error
			}
			return fmt.Sprintf("The relay %s cannot listen on UDP %d: %s", name, mon.SNMPRelayPort, why)
		}
	}
	if r.State.Firewall == "failed" {
		why := ""
		if r.State.FirewallError != nil && *r.State.FirewallError != "" {
			why = ": " + *r.State.FirewallError
		}
		return fmt.Sprintf("The relay %s could not open Windows Firewall for UDP %d%s", name, mon.SNMPRelayPort, why)
	}
	return ""
}

// relayStatus describes a monitor's relay for its setup page.
func (m *module) relayStatus(ctx context.Context, deviceID int64) map[string]any {
	out := map[string]any{"device_id": deviceID}
	var name, version string
	var online bool
	var ips []string
	err := m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname), coalesce(agent_version, ''), online, local_ips
		from devices where id = $1`, deviceID).Scan(&name, &version, &online, &ips)
	if err != nil {
		out["missing"] = true
		return out
	}
	out["device_name"], out["agent_version"], out["online"], out["addresses"] = name, version, online, relayAddresses(ips)
	var desired, state []byte
	var sentAt, stateAt, lastTrapAt *time.Time
	var unsupported *string
	var traps int64
	var lastFrom string
	err = m.a.DB.QueryRow(ctx, `select desired, sent_at, unsupported_version, state, state_at, traps, last_trap_at, last_trap_from
		from snmp_relays where device_id = $1`, deviceID).Scan(&desired, &sentAt, &unsupported, &state, &stateAt, &traps, &lastTrapAt, &lastFrom)
	if err == nil {
		out["desired"], out["sent_at"], out["unsupported_version"] = json.RawMessage(desired), sentAt, unsupported
		if len(state) > 0 {
			out["state"] = json.RawMessage(state)
		}
		out["state_at"], out["traps"], out["last_trap_at"], out["last_trap_from"] = stateAt, traps, lastTrapAt, lastFrom
	}
	if online {
		if c := m.hub.get(deviceID); c != nil && !c.caps[capSNMPRelay] {
			out["unsupported_version"] = nonEmpty(c.version, "unknown")
		}
	}
	return out
}

// relayAddresses keeps the device's IPv4 addresses that senders on its network would use (private ones first).
func relayAddresses(ips []string) []string {
	var private, other []string
	for _, s := range ips {
		a, err := netip.ParseAddr(strings.TrimSpace(strings.SplitN(s, "/", 2)[0]))
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			continue
		}
		if a.IsPrivate() {
			private = append(private, a.String())
		} else {
			other = append(other, a.String())
		}
	}
	return append(private, other...)
}
