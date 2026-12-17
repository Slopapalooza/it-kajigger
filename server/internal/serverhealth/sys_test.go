//go:build linux || windows

package serverhealth

import (
	"testing"
	"time"
)

// The readers work on the systems the server runs on, and their figures make sense.
func TestReadersOnThisSystem(t *testing.T) {
	a, err := readCPUTimes()
	if err != nil || a.total == 0 || a.busy > a.total {
		t.Fatalf("cpu times: %+v, %v", a, err)
	}
	m, err := readMemory()
	if err != nil || m.total == 0 || m.available > m.total {
		t.Fatalf("memory: %+v, %v", m, err)
	}
	d, err := readDisk(".")
	if err != nil || d.total == 0 || d.avail > d.total || d.id == "" {
		t.Fatalf("disk: %+v, %v", d, err)
	}
	if up, ok := hostUptime(); !ok || up <= 0 {
		t.Fatalf("uptime: %v %v", up, ok)
	}
	if processRSS() == 0 {
		t.Fatal("no resident memory")
	}

	s := newSampler(inContainer())
	now := time.Now()
	s.take(now)
	time.Sleep(200 * time.Millisecond)
	s.take(now.Add(200 * time.Millisecond))
	latest, hist := s.snapshot()
	if latest == nil || latest.CPU == nil || *latest.CPU < 0 || *latest.CPU > 100 || len(hist) != 1 {
		t.Fatalf("sample: %+v (%d points)", latest, len(hist))
	}
	t.Logf("cpu %.1f%%, memory %.1f%%, disk %d of %d free, rss %d, container %v, load %v", *latest.CPU, *latest.Memory, d.avail, d.total, processRSS(), inContainer(), readLoad())
	if cg, err := readCgroup(); err == nil {
		t.Logf("cgroup v%d: memory %d used, limit %d; cpu limit %.2f, usage %v", cg.version, cg.memoryUsed, cg.memoryLimit, cg.cpuLimit, cg.cpuUsage)
	}
}
