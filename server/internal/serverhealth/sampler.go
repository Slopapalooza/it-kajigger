package serverhealth

import (
	"context"
	"runtime"
	"sync"
	"time"
)

// sample is one reading of the last hour's history. Percentages; nil where not measured.
type sample struct {
	At              time.Time `json:"t"`
	CPU             *float64  `json:"cpu"`                        // host CPU in use
	Memory          *float64  `json:"memory"`                     // host memory in use
	ContainerCPU    *float64  `json:"container_cpu,omitempty"`    // of the CPU limit, or of all the host's CPUs without one
	ContainerMemory *float64  `json:"container_memory,omitempty"` // of the memory limit; only with one
}

// sampler reads CPU and memory every 15 seconds. CPU use needs two readings (it is the busy share of the time
// between them), so the current figure is always the last 15 seconds.
type sampler struct {
	container bool

	mu        sync.Mutex
	prev      cpuTimes
	havePrev  bool
	prevCg    time.Duration
	prevCgAt  time.Time
	havePrevC bool
	points    []sample // oldest first
}

func newSampler(container bool) *sampler { return &sampler{container: container} }

func (s *sampler) run(ctx context.Context) {
	s.take(time.Now()) // the first reading only primes the counters
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.take(now)
			t.Reset(sampleEvery)
		}
	}
}

func (s *sampler) take(now time.Time) {
	p := sample{At: now.UTC()}
	ct, cerr := readCPUTimes()
	mem, merr := readMemory()
	var cg *cgroupInfo
	if s.container {
		cg, _ = readCgroup()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if cerr == nil {
		if s.havePrev && ct.total > s.prev.total && ct.busy >= s.prev.busy {
			v := percent(ct.busy-s.prev.busy, ct.total-s.prev.total)
			p.CPU = &v
		}
		s.prev, s.havePrev = ct, true
	}
	if merr == nil && mem.total > 0 {
		v := percent(mem.total-mem.available, mem.total)
		p.Memory = &v
	}
	if cg != nil {
		if cg.hasCPU {
			if s.havePrevC && cg.cpuUsage >= s.prevCg && now.After(s.prevCgAt) {
				cores := cg.cpuLimit
				if cores <= 0 {
					cores = float64(runtime.NumCPU())
				}
				v := min(100, float64(cg.cpuUsage-s.prevCg)*100/(float64(now.Sub(s.prevCgAt))*cores))
				p.ContainerCPU = &v
			}
			s.prevCg, s.prevCgAt, s.havePrevC = cg.cpuUsage, now, true
		}
		if cg.memoryLimit > 0 {
			v := percent(cg.memoryUsed, cg.memoryLimit)
			p.ContainerMemory = &v
		}
	}
	if p.CPU == nil && p.ContainerCPU == nil {
		return // the priming reading, or nothing measurable here
	}
	s.points = append(s.points, p)
	if len(s.points) > historyLen {
		s.points = append(s.points[:0:0], s.points[len(s.points)-historyLen:]...)
	}
}

// snapshot returns the latest sample (nil before the first) and a copy of the history.
func (s *sampler) snapshot() (*sample, []sample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]sample{}, s.points...)
	if len(out) == 0 {
		return nil, out
	}
	last := out[len(out)-1]
	return &last, out
}

type averages struct{ cpu, containerCPU *float64 }

// average returns the mean CPU use over the window before now, once the history covers most of it: a server that
// has just started is busy migrating and warming caches, which is not a problem.
func (s *sampler) average(now time.Time, window time.Duration) averages {
	s.mu.Lock()
	defer s.mu.Unlock()
	return averageOf(s.points, now, window)
}

func averageOf(points []sample, now time.Time, window time.Duration) averages {
	var out averages
	var cpuSum, ccpuSum float64
	var cpuN, ccpuN int
	var oldest time.Time
	for _, p := range points {
		if now.Sub(p.At) > window {
			continue
		}
		if oldest.IsZero() {
			oldest = p.At
		}
		if p.CPU != nil {
			cpuSum += *p.CPU
			cpuN++
		}
		if p.ContainerCPU != nil {
			ccpuSum += *p.ContainerCPU
			ccpuN++
		}
	}
	if oldest.IsZero() || now.Sub(oldest) < window*4/5 {
		return out
	}
	if cpuN > 0 {
		v := cpuSum / float64(cpuN)
		out.cpu = &v
	}
	if ccpuN > 0 {
		v := ccpuSum / float64(ccpuN)
		out.containerCPU = &v
	}
	return out
}
