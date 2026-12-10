package rmm

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildRelayConfig(t *testing.T) {
	cases := []struct {
		name string
		mons []relayMonitor
		want snmpRelayConfig
	}{
		{"nothing uses the device", nil, snmpRelayConfig{Ports: []int{}, Allow: []string{}}},
		{"one monitor, one sender", []relayMonitor{{162, "10.0.0.5"}},
			snmpRelayConfig{Ports: []int{162}, Allow: []string{"10.0.0.5"}}},
		{"senders are merged, normalized, and sorted", []relayMonitor{{1162, "10.0.1.7/24, 10.0.0.5"}, {162, " 10.0.0.5 ,::ffff:10.0.0.9"}},
			snmpRelayConfig{Ports: []int{162, 1162}, Allow: []string{"10.0.0.5", "10.0.0.9", "10.0.1.0/24"}}},
		{"a monitor without senders is left out, port and all", []relayMonitor{{162, "10.0.0.5"}, {1162, ""}},
			snmpRelayConfig{Ports: []int{162}, Allow: []string{"10.0.0.5"}}},
		{"no monitor names a sender: nothing opens", []relayMonitor{{162, ""}, {1162, " , "}},
			snmpRelayConfig{Ports: []int{}, Allow: []string{}}},
	}
	for _, c := range cases {
		if got := buildRelayConfig(c.mons); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// More senders than a firewall rule should carry (the API prevents it): cut, never opened up.
	var many []string
	for i := 0; i < maxRelayAllow+1; i++ {
		many = append(many, "10.1."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250+1))
	}
	if got := buildRelayConfig([]relayMonitor{{162, strings.Join(many, ",")}}); len(got.Allow) != maxRelayAllow {
		t.Errorf("a long sender list should be cut to %d entries, got %d", maxRelayAllow, len(got.Allow))
	}
}

func TestRelayAddresses(t *testing.T) {
	got := relayAddresses([]string{"fe80::1", "203.0.113.4", "127.0.0.1", "169.254.3.3", "192.168.10.20/24", "not an ip", "10.0.0.8"})
	want := []string{"192.168.10.20", "10.0.0.8", "203.0.113.4"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRelayHealth(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	success, failed := "success", "failed"
	relayID := int64(7)
	recent := now.Add(-time.Hour)
	inUse := "UDP port 162 is in use by another program"
	base := func(listening bool) *backupMonitor {
		st := &relayState{Firewall: "ok"}
		mon := &backupMonitor{Name: "Exchange", Enabled: true, Schedule: backupSchedule{Type: "interval", Hours: 26}, Timezone: "UTC",
			AlertFailure: true, AlertMissed: true, FailuresToAlert: 1, CreatedAt: now.Add(-30 * 24 * time.Hour),
			LastStatus: &success, LastResultAt: &recent, SNMPEnabled: true, SNMPSource: "10.0.0.5", SNMPRelayDeviceID: &relayID, SNMPRelayPort: 162,
			Relay: &relayInfo{Name: "UTIL01", Online: true, LastSeenAt: &recent, State: st}}
		raw := `{"ports":[{"port":162,"listening":true}],"firewall":"ok"}`
		if !listening {
			raw = `{"ports":[{"port":162,"listening":false,"error":"` + inUse + `"}],"firewall":"ok"}`
		}
		if err := json.Unmarshal([]byte(raw), mon.Relay.State); err != nil {
			t.Fatal(err)
		}
		return mon
	}

	if h, _, _ := base(true).evaluate(now); h != "ok" {
		t.Errorf("a listening relay: %s", h)
	}
	mon := base(false)
	if h, r, alert := mon.evaluate(now); h != "blocked" || !alert || r != "The relay UTIL01 cannot listen on UDP 162: "+inUse {
		t.Errorf("a relay that cannot listen: %s %v %q", h, alert, r)
	}
	mon.AlertMissed = false
	if _, _, alert := mon.evaluate(now); alert {
		t.Error("a blocked monitor alerts with the missed-result alert, which is off")
	}
	// A known failure still comes first; a paused monitor stays paused.
	mon = base(false)
	mon.LastStatus, mon.ConsecutiveFailures = &failed, 1
	if h, _, _ := mon.evaluate(now); h != "failed" {
		t.Errorf("failed and blocked: %s", h)
	}
	mon.Enabled = false
	if h, _, _ := mon.evaluate(now); h != "paused" {
		t.Errorf("paused and blocked: %s", h)
	}
	// Only the monitor's own port counts, and only while SNMP goes through the relay.
	mon = base(false)
	mon.SNMPRelayPort = 1162
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("another port's problem: %s", h)
	}
	mon = base(false)
	mon.SNMPEnabled = false
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("SNMP off: %s", h)
	}
	// Problems-only products are blocked too.
	mon = base(false)
	mon.Schedule = backupSchedule{Type: "failures", Hours: 24}
	if h, _, _ := mon.evaluate(now); h != "blocked" {
		t.Errorf("problems-only schedule: %s", h)
	}
	// A relayed monitor must name its senders (one saved before that rule shows why it receives nothing).
	mon = base(true)
	mon.SNMPSource = " "
	if h, r, _ := mon.evaluate(now); h != "blocked" || r != "Name the backup server's address as the trap source: the relay UTIL01 accepts traps only from senders it names" {
		t.Errorf("no senders: %s %q", h, r)
	}
	// Firewall, an old agent, and an offline relay.
	mon = base(true)
	fwErr := "access denied"
	mon.Relay.State.Firewall, mon.Relay.State.FirewallError = "failed", &fwErr
	if h, r, _ := mon.evaluate(now); h != "blocked" || r != "The relay UTIL01 could not open Windows Firewall for UDP 162: access denied" {
		t.Errorf("firewall: %s %q", h, r)
	}
	mon = base(true)
	old := "0.1.18"
	mon.Relay.Unsupported = &old
	if h, r, _ := mon.evaluate(now); h != "blocked" || r != "The agent on UTIL01 (version 0.1.18) cannot relay SNMP traps: update it to 0.1.19 or later" {
		t.Errorf("old agent: %s %q", h, r)
	}
	mon = base(true)
	mon.Relay.Online = false
	brief := now.Add(-10 * time.Minute)
	mon.Relay.LastSeenAt = &brief
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("offline for a moment: %s", h)
	}
	long := time.Date(2026, 12, 2, 9, 15, 0, 0, time.UTC)
	mon.Relay.LastSeenAt = &long
	if h, r, _ := mon.evaluate(now); h != "blocked" || r != "The relay UTIL01 has been offline since Wed Dec 2 09:15, so its traps are not arriving" {
		t.Errorf("offline: %s %q", h, r)
	}
}
