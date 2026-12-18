package serverhealth

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// The readers of Linux's /proc and cgroup files. They take the file's text, so they are tested on any system.

// cpuTimes is the machine's cumulative CPU time: the busy part and the total, in any one unit.
type cpuTimes struct{ busy, total uint64 }

// parseProcStat reads the "cpu" line of /proc/stat (all CPUs together). Idle and I/O wait count as not busy.
func parseProcStat(s string) (cpuTimes, error) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		// user nice system idle iowait irq softirq steal guest guest_nice. Guest time is already in user and nice.
		var t cpuTimes
		for i, v := range f[1:] {
			if i >= 8 {
				break
			}
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return cpuTimes{}, err
			}
			t.total += n
			if i != 3 && i != 4 {
				t.busy += n
			}
		}
		return t, nil
	}
	return cpuTimes{}, errors.New("no cpu line in /proc/stat")
}

// memInfo is the machine's memory in bytes. Available is what can be used without swapping (MemAvailable on Linux).
type memInfo struct {
	total, available    uint64
	swapTotal, swapFree uint64
}

// parseMeminfo reads /proc/meminfo, whose values are in kB.
func parseMeminfo(s string) (memInfo, error) {
	var m memInfo
	var haveAvail bool
	var free, buffers, cached uint64
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		n *= 1024
		switch k {
		case "MemTotal":
			m.total = n
		case "MemAvailable":
			m.available, haveAvail = n, true
		case "MemFree":
			free = n
		case "Buffers":
			buffers = n
		case "Cached":
			cached = n
		case "SwapTotal":
			m.swapTotal = n
		case "SwapFree":
			m.swapFree = n
		}
	}
	if m.total == 0 {
		return memInfo{}, errors.New("no MemTotal in /proc/meminfo")
	}
	if !haveAvail { // kernels before 3.14
		m.available = min(m.total, free+buffers+cached)
	}
	return m, nil
}

// parseLoadavg reads the 1, 5, and 15 minute load averages from /proc/loadavg.
func parseLoadavg(s string) (*[3]float64, error) {
	f := strings.Fields(s)
	if len(f) < 3 {
		return nil, errors.New("short /proc/loadavg")
	}
	var out [3]float64
	for i := range out {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return &out, nil
}

// parseCgroupV2Path returns this process's cgroup v2 path from /proc/self/cgroup (the "0::/path" line).
func parseCgroupV2Path(s string) (string, bool) {
	for _, line := range strings.Split(s, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			return p, true
		}
	}
	return "", false
}

// parseLimit reads a cgroup limit: a number, or "max" (cgroup v2) for none. 0 means no limit.
func parseLimit(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "max" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, err
	}
	// cgroup v1 writes "no limit" as the largest page-aligned number.
	if n >= 1<<62 {
		return 0, nil
	}
	return n, nil
}

// parseCPUMax reads cgroup v2's cpu.max ("quota period", or "max period"): the limit in CPUs, 0 for none.
func parseCPUMax(s string) (float64, error) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, errors.New("empty cpu.max")
	}
	if f[0] == "max" {
		return 0, nil
	}
	quota, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, err
	}
	period := 100000.0
	if len(f) > 1 {
		if period, err = strconv.ParseFloat(f[1], 64); err != nil || period <= 0 {
			return 0, errors.New("bad cpu.max period")
		}
	}
	return quota / period, nil
}

// parseField returns the number after key in "key value" or "key: value unit" lines (memory.stat, cpu.stat,
// /proc/self/status).
func parseField(s, key string) (uint64, bool) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.TrimSuffix(f[0], ":") != key {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		return n, err == nil
	}
	return 0, false
}

// counterDuration turns a CPU time counter in units into a Duration, stopping at the largest Duration instead of
// wrapping around to a negative one.
func counterDuration(n uint64, unit time.Duration) time.Duration {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	d := time.Duration(n)
	if unit > 1 && d > math.MaxInt64/unit {
		return math.MaxInt64
	}
	return d * unit
}
