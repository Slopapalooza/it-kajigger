package serverhealth

import (
	"strings"
	"testing"
	"time"
)

func TestParseProcStat(t *testing.T) {
	got, err := parseProcStat("cpu  100 5 50 800 20 3 2 0 0 0\ncpu0 50 2 25 400 10 1 1 0 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	// busy = user+nice+system+irq+softirq+steal; idle and iowait are not busy.
	if got.busy != 160 || got.total != 980 {
		t.Fatalf("got %+v", got)
	}
	if _, err := parseProcStat("intr 1 2 3\n"); err == nil {
		t.Fatal("no cpu line should fail")
	}
}

func TestParseMeminfo(t *testing.T) {
	m, err := parseMeminfo("MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    6000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n")
	if err != nil {
		t.Fatal(err)
	}
	if m.total != 16000000*1024 || m.available != 6000000*1024 || m.swapTotal != 2000000*1024 || m.swapFree != 1500000*1024 {
		t.Fatalf("got %+v", m)
	}
	// Without MemAvailable (old kernels): free + buffers + cached.
	m, err = parseMeminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 200 kB\n")
	if err != nil || m.available != 350*1024 {
		t.Fatalf("got %+v, %v", m, err)
	}
	if _, err := parseMeminfo("nothing here"); err == nil {
		t.Fatal("no MemTotal should fail")
	}
}

func TestParseCgroup(t *testing.T) {
	if p, ok := parseCgroupV2Path("0::/\n"); !ok || p != "/" {
		t.Fatalf("v2 root: %q %v", p, ok)
	}
	if p, ok := parseCgroupV2Path("12:memory:/docker/abc\n0::/system.slice/docker-abc.scope\n"); !ok || p != "/system.slice/docker-abc.scope" {
		t.Fatalf("v2 path: %q %v", p, ok)
	}
	if _, ok := parseCgroupV2Path("4:memory:/docker/abc\n"); ok {
		t.Fatal("v1 only has no v2 path")
	}
	for in, want := range map[string]uint64{"max\n": 0, "536870912\n": 512 << 20, "9223372036854771712\n": 0} {
		if got, err := parseLimit(in); err != nil || got != want {
			t.Fatalf("parseLimit(%q) = %d, %v", in, got, err)
		}
	}
	for in, want := range map[string]float64{"max 100000\n": 0, "150000 100000\n": 1.5, "50000\n": 0.5} {
		if got, err := parseCPUMax(in); err != nil || got != want {
			t.Fatalf("parseCPUMax(%q) = %v, %v", in, got, err)
		}
	}
	if n, ok := parseField("anon 10\ninactive_file 4096\nactive_file 5\n", "inactive_file"); !ok || n != 4096 {
		t.Fatalf("inactive_file: %d %v", n, ok)
	}
	if n, ok := parseField("Name:\tkajigger\nVmRSS:\t   51200 kB\n", "VmRSS"); !ok || n != 51200 {
		t.Fatalf("VmRSS: %d %v", n, ok)
	}
	if l, err := parseLoadavg("0.52 0.41 0.30 1/234 5678\n"); err != nil || l[0] != 0.52 || l[2] != 0.30 {
		t.Fatalf("loadavg: %v %v", l, err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestCounterDuration(t *testing.T) {
	const most = time.Duration(1<<63 - 1)
	for _, c := range []struct {
		n    uint64
		unit time.Duration
		want time.Duration
	}{
		{1500, time.Microsecond, 1500 * time.Microsecond},
		{42, time.Nanosecond, 42},
		{1 << 63, time.Nanosecond, most},          // above int64
		{1<<63 - 1, time.Nanosecond, most},        // the largest that fits
		{1 << 60, time.Microsecond, most},         // fits as a count, not in microseconds
		{18446744073709551615, time.Second, most}, // the largest uint64
	} {
		if got := counterDuration(c.n, c.unit); got != c.want || got < 0 {
			t.Errorf("counterDuration(%d, %v) = %v, want %v", c.n, c.unit, got, c.want)
		}
	}
}

func TestAverageNeedsHistory(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var pts []sample
	for i := 20; i >= 0; i-- { // five minutes at 15 seconds
		pts = append(pts, sample{At: now.Add(-time.Duration(i) * 15 * time.Second), CPU: ptr(95.0)})
	}
	if a := averageOf(pts, now, 5*time.Minute); a.cpu == nil || *a.cpu != 95 {
		t.Fatalf("full window: %+v", a)
	}
	// A server up for one minute has no verdict yet.
	if a := averageOf(pts[len(pts)-4:], now, 5*time.Minute); a.cpu != nil {
		t.Fatalf("short history should give no average, got %v", *a.cpu)
	}
}

func TestDiskStatus(t *testing.T) {
	const gb = 1 << 30
	cases := []struct {
		avail, used uint64
		want        string
	}{
		{avail: 50 * gb, used: 50 * gb, want: statusOK},
		{avail: 4 * gb, used: 10 * gb, want: statusWarning},    // under 5 GB free
		{avail: 80 * gb, used: 920 * gb, want: statusWarning},  // 8% free
		{avail: 1 * gb, used: 10 * gb, want: statusCritical},   // under 2 GB free
		{avail: 40 * gb, used: 960 * gb, want: statusCritical}, // 4% free
	}
	for _, c := range cases {
		d := diskOut{Available: c.avail, Used: c.used, UsedPercent: percent(c.used, c.used+c.avail)}
		if got := diskStatus(d); got != c.want {
			t.Errorf("avail %d GB, used %d GB: got %s, want %s", c.avail/gb, c.used/gb, got, c.want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	const gb = 1 << 30
	need := uint64(30 * gb)
	rep := &report{
		Server: serverOut{Container: true, Workers: true},
		Host:   hostOut{MemoryTotal: 8 * gb, MemoryAvailable: gb / 2, MemoryPercent: ptr(93.75)},
		Container: &containerOut{
			MemoryUsed: 900 << 20, MemoryLimit: ptr(uint64(1 * gb)), MemoryPercent: ptr(87.9),
			CPULimit: ptr(2.0),
		},
		Disks:            []diskOut{{Roles: []string{"data", "update"}, Total: 100 * gb, Available: 20 * gb, Used: 80 * gb, UsedPercent: 80, Status: statusOK}},
		Database:         dbOut{PingMS: ptr(0.8), Connections: ptr(90), MaxConnections: ptr(100)},
		UpdateBackupNeed: &need,
	}
	checks := evaluate(rep, averages{cpu: ptr(40.0), containerCPU: ptr(97.0)})
	byKey := map[string]check{}
	for _, c := range checks {
		byKey[c.Key] = c
	}
	if c := byKey["memory"]; c.Status != statusWarning || !strings.HasPrefix(c.Title, "Docker host memory") {
		t.Errorf("memory: %+v", c)
	}
	if c := byKey["container-memory"]; c.Status != statusOK {
		t.Errorf("container memory: %+v", c)
	}
	if c := byKey["container-cpu"]; c.Status != statusWarning {
		t.Errorf("container cpu: %+v", c)
	}
	if c := byKey["database"]; c.Status != statusWarning || !strings.Contains(c.Detail, "90 of 100") {
		t.Errorf("database: %+v", c)
	}
	if c := byKey["update-backup"]; c.Status != statusWarning {
		t.Errorf("update backup: %+v", c)
	}
	if c := byKey["disk:data+update"]; c.Status != statusOK || c.Title != "Disk with the data folder and update folder" {
		t.Errorf("disk: %+v", c)
	}
	if _, ok := byKey["workers"]; ok {
		t.Error("workers are on: no check expected")
	}
	if checks[0].Status == statusOK || checks[len(checks)-1].Status != statusOK {
		t.Errorf("problems should come first: %+v", checks)
	}
	if worst(checks) != statusWarning {
		t.Errorf("worst: %s", worst(checks))
	}

	rep.Database = dbOut{Error: "connection refused"}
	rep.Server.Workers = false
	checks = evaluate(rep, averages{})
	if worst(checks) != statusCritical || checks[0].Key != "database" {
		t.Errorf("database down should be critical and first: %+v", checks)
	}
}

func TestIsLocalHost(t *testing.T) {
	for h, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "/var/run/postgresql": true, "postgres": false, "10.0.0.5": false} {
		if got := isLocalHost(h); got != want {
			t.Errorf("%s: got %v", h, got)
		}
	}
}

func TestFmtSize(t *testing.T) {
	for n, want := range map[uint64]string{512: "512 B", 1536: "1.5 KB", 5 << 30: "5.0 GB"} {
		if got := fmtSize(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}
