package rmm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGhostPolicyDefaults(t *testing.T) {
	g := GhostPolicy{}.resolved()
	if !*g.Enabled {
		t.Fatal("Ghost Shell must be on unless a policy turns it off")
	}
	if !slices.Equal(g.Read, ghostPanels) || !slices.Equal(g.Write, []string{"services", "printers", "processes", "registry", "files"}) {
		t.Fatalf("defaults: read %v write %v", g.Read, g.Write)
	}
	if g.Terminal != "system" || g.RequireCode || g.Notice != "none" || g.Hours != 4 {
		t.Fatalf("defaults: %+v", g)
	}
	no := false
	g = GhostPolicy{Enabled: &no, Read: []string{"events", "unknown", "events"}, Write: []string{"services", "events"},
		Terminal: "off", RequireCode: true, Notice: "tray", Hours: 99}.resolved()
	if !slices.Equal(g.Read, []string{"events"}) {
		t.Fatalf("unknown and repeated panels must be dropped: %v", g.Read)
	}
	if !slices.Equal(g.Write, []string{"events"}) {
		t.Fatalf("writes must be readable panels: %v", g.Write)
	}
	if *g.Enabled || g.Terminal != "off" || !g.RequireCode || g.Notice != "tray" || g.Hours != ghostMaxHours {
		t.Fatalf("explicit values: %+v", g)
	}
}

func TestNightlyDiskScan(t *testing.T) {
	no := false
	if g := (GhostPolicy{}).resolved(); !*g.NightlyScan || g.NightlyScanTime != "03:00" {
		t.Fatalf("defaults: %v at %q", *g.NightlyScan, g.NightlyScanTime)
	}
	if s := (GhostPolicy{NightlyScanTime: "22:30"}).scanSection(); s["enabled"] != true || s["time"] != "22:30" {
		t.Errorf("what the agent is sent: %v", s)
	}
	for why, g := range map[string]GhostPolicy{
		"turned off":             {NightlyScan: &no},
		"no Ghost Shell":         {Enabled: &no},
		"the Files panel closed": {Read: []string{"events", "services"}},
	} {
		if s := g.scanSection(); s != nil {
			t.Errorf("%s: nobody could look at a scan, and the agent is asked for one: %v", why, s)
		}
	}
	for _, ok := range []string{"", "00:00", "03:00", "23:59"} {
		if err := (GhostPolicy{NightlyScanTime: ok}).validate(); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"3:00", "24:00", "03:60", "03:00:00", "noon", " 03:00"} {
		if err := (GhostPolicy{NightlyScanTime: bad}).validate(); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	// Another time is not another grant: open workspaces, and the scans in them, stay.
	sys := "system"
	ws := &ghostWorkspace{Read: ghostPanels, Write: ghostDefaultWrite, Terminal: &sys, ExpiresAt: time.Now().Add(time.Hour)}
	if g := narrowGrant(ws, GhostPolicy{NightlyScan: &no, NightlyScanTime: "01:00"}.resolved(), time.Now()); g.changed {
		t.Errorf("the nightly scan narrowed a grant: %+v", g)
	}
}

func TestGhostOpsMatchTheAgent(t *testing.T) {
	for name, op := range ghostOps {
		if !strings.HasPrefix(name, op.panel+".") || !slices.Contains(ghostPanels, op.panel) {
			t.Fatalf("%s is filed under %s", name, op.panel)
		}
	}
	if !ghostOps["printers.restart_spooler"].change || ghostOps["events.query"].change {
		t.Fatal("change flags are wrong")
	}
}

func TestDescribeChange(t *testing.T) {
	cases := []struct {
		op             string
		params, expect map[string]any
		want           string
	}{
		{"services.control", map[string]any{"name": "Spooler", "action": "restart"}, nil, "Restart service Spooler"},
		{"services.control", map[string]any{"name": "Fax", "action": "set_startup", "startup": "disabled"}, nil,
			"Set the startup type of service Fax to disabled"},
		{"printers.job_control", map[string]any{"printer": "Front Desk", "job_id": 14.0, "action": "cancel"}, nil, "Cancel job 14 on Front Desk"},
		{"printers.job_control", map[string]any{"printer": `\\print01\Tax Room`, "job_id": 3.0, "action": "pause", "user_sid": "S-1-5-21-1-1001", "user": `SRA\tross`}, nil,
			`Pause job 3 on \\print01\Tax Room (SRA\tross's printer)`},
		{"printers.restart_spooler", nil, nil, "Restart the print spooler"},
		{"processes.kill", map[string]any{"pid": 4120.0}, map[string]any{"name": "mmc.exe"}, "End process 4120 (mmc.exe)"},
	}
	for _, c := range cases {
		if got := describeChange(c.op, c.params, c.expect); got != c.want {
			t.Fatalf("%s: got %q, want %q", c.op, got, c.want)
		}
	}
}

func TestTOTPCodesAreUsedOnce(t *testing.T) {
	g := newGhostState()
	now := time.Now()
	if !g.useCode(1, "123456", now) {
		t.Fatal("first use refused")
	}
	if g.useCode(1, "123456", now.Add(10*time.Second)) {
		t.Fatal("a code was accepted twice")
	}
	if !g.useCode(2, "123456", now) {
		t.Fatal("another technician's code is separate")
	}
	if !g.useCode(1, "123456", now.Add(ghostCodeReuse+time.Second)) {
		t.Fatal("the reuse window should have passed")
	}
}

func TestTerminalBufferKeepsTheNewestOutput(t *testing.T) {
	term := &ghostTerm{wake: make(chan struct{})}
	big := strings.Repeat("A", 1<<20)
	for i := 0; i < 6; i++ {
		term.mu.Lock()
		wake := term.wake
		term.appendLocked(big)
		term.mu.Unlock()
		select {
		case <-wake:
		default:
			t.Fatal("an append must wake waiting polls")
		}
	}
	if term.kept > ghostTermKeep {
		t.Fatalf("kept %d bytes, limit %d", term.kept, ghostTermKeep)
	}
	if term.next != 6 || term.chunks[len(term.chunks)-1].Cursor != 5 || term.chunks[0].Cursor == 0 {
		t.Fatalf("cursors: next %d, first %d", term.next, term.chunks[0].Cursor)
	}
}

func TestTerminalOutputMarksGapsAndEnds(t *testing.T) {
	m := &module{ghost: newGhostState()}
	term := &ghostTerm{id: "t-1", deviceID: 9, state: "starting", wake: make(chan struct{}), created: time.Now()}
	m.ghost.terms["t-1"] = term
	c := &agentConn{deviceID: 9}
	frame := func(v map[string]any) []byte { b, _ := json.Marshal(v); return b }
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	ctx := context.Background()
	_ = m.onGhostTermOut(ctx, c, frame(map[string]any{"term_id": "t-1", "seq": 0, "state": "open"}))
	_ = m.onGhostTermOut(ctx, c, frame(map[string]any{"term_id": "t-1", "seq": 1, "data": enc("one")}))
	_ = m.onGhostTermOut(ctx, c, frame(map[string]any{"term_id": "t-1", "seq": 4, "data": enc("four")}))
	// Another device's frame for the same terminal ID is ignored.
	_ = m.onGhostTermOut(ctx, &agentConn{deviceID: 10}, frame(map[string]any{"term_id": "t-1", "seq": 5, "data": enc("x")}))
	if term.state != "open" || len(term.chunks) != 3 {
		t.Fatalf("state %s, %d chunks", term.state, len(term.chunks))
	}
	gap, _ := base64.StdEncoding.DecodeString(term.chunks[1].Data)
	if !strings.Contains(string(gap), "lost") {
		t.Fatalf("no gap marker: %q", gap)
	}
	_ = m.onGhostTermOut(ctx, c, frame(map[string]any{"term_id": "t-1", "seq": 6, "state": "exited", "exit_code": 0}))
	if term.state != "exited" || term.ended.IsZero() || term.exitCode == nil {
		t.Fatalf("end not recorded: %+v", term.state)
	}
}

func TestGhostResultsReachOnlyTheirWaiter(t *testing.T) {
	m := &module{ghost: newGhostState()}
	ch := m.ghost.waitCall("r-1", 9)
	raw, _ := json.Marshal(map[string]any{"request_id": "r-1", "status": "ok", "result": map[string]any{"x": 1}})
	_ = m.onGhostResult(context.Background(), &agentConn{deviceID: 10}, raw)
	select {
	case <-ch:
		t.Fatal("an answer from another device was delivered")
	default:
	}
	_ = m.onGhostResult(context.Background(), &agentConn{deviceID: 9}, raw)
	select {
	case res := <-ch:
		if res.Status != "ok" {
			t.Fatalf("status %s", res.Status)
		}
	default:
		t.Fatal("the answer was not delivered")
	}
}

func TestNarrowGrantOnlyTakesAway(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	sys := "system"
	ws := &ghostWorkspace{Read: []string{"events", "services", "printers"}, Write: []string{"services", "printers"}, Terminal: &sys,
		ExpiresAt: now.Add(3 * time.Hour)}

	// The same policy changes nothing.
	same := GhostPolicy{Read: []string{"events", "services", "printers", "processes"}, Write: []string{"services", "printers", "processes"},
		Terminal: "system", Hours: 4}.resolved()
	if g := narrowGrant(ws, same, now); g.changed {
		t.Errorf("an unchanged policy narrowed the grant: %+v", g)
	}

	// A policy that allows more adds nothing.
	more := GhostPolicy{Hours: 12}.resolved()
	if g := narrowGrant(ws, more, now); g.changed || len(g.read) != 3 {
		t.Errorf("a wider policy changed the grant: %+v", g)
	}

	// Panels, write access, the terminal, and the length are cut to the policy.
	less := GhostPolicy{Read: []string{"events", "printers"}, Write: []string{"services"}, Terminal: "off", Hours: 1}.resolved()
	g := narrowGrant(ws, less, now)
	if !g.changed || strings.Join(g.read, ",") != "events,printers" || len(g.write) != 0 || g.terminal != nil || !g.expires.Equal(now.Add(time.Hour)) {
		t.Errorf("narrowed grant: %+v", g)
	}
}

func TestGhostCodeLimit(t *testing.T) {
	g := newGhostState()
	now := time.Now()
	for i := 0; i < ghostCodeMaxFails; i++ {
		if g.codeBlocked(7, now) {
			t.Fatalf("blocked after %d wrong codes; the limit is %d", i, ghostCodeMaxFails)
		}
		g.codeFailed(7, now)
	}
	if !g.codeBlocked(7, now) {
		t.Error("not blocked after reaching the limit")
	}
	if g.codeBlocked(8, now) {
		t.Error("another technician is blocked too")
	}
	if g.codeBlocked(7, now.Add(ghostCodeWindow+time.Second)) {
		t.Error("still blocked after the window")
	}
}
