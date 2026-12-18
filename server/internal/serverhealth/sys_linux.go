//go:build linux

package serverhealth

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// In a container, /proc/stat, /proc/meminfo, and /proc/loadavg are the Docker host's (they are not namespaced),
// while the cgroup files are the container's own. Both are reported, each under its own name.

func readCPUTimes() (cpuTimes, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, err
	}
	return parseProcStat(string(b))
}

func readMemory() (memInfo, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return memInfo{}, err
	}
	return parseMeminfo(string(b))
}

func readLoad() *[3]float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return nil
	}
	l, _ := parseLoadavg(string(b))
	return l
}

func hostUptime() (time.Duration, bool) {
	var si syscall.Sysinfo_t
	if err := syscall.Sysinfo(&si); err != nil {
		return 0, false
	}
	return time.Duration(si.Uptime) * time.Second, true
}

// readDisk measures the file system holding path the way the file library and the updater do (block size times
// blocks), so the numbers here match the ones they act on.
func readDisk(path string) (diskInfo, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return diskInfo{}, err
	}
	bs := uint64(st.Bsize)
	d := diskInfo{total: uint64(st.Blocks) * bs, free: uint64(st.Bfree) * bs, avail: uint64(st.Bavail) * bs}
	var s syscall.Stat_t
	if err := syscall.Stat(path, &s); err == nil {
		d.id = strconv.FormatUint(uint64(s.Dev), 10)
	}
	return d, nil
}

func inContainer() bool {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

func processRSS() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	kb, _ := parseField(string(b), "VmRSS")
	return kb * 1024
}

// readCgroup reads this process's cgroup: its memory and CPU limits and use. Docker puts each container in its own.
func readCgroup() (*cgroupInfo, error) {
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		if p, ok := parseCgroupV2Path(string(b)); ok {
			// With a private cgroup namespace (Docker's default on cgroup v2) the path is "/" and /sys/fs/cgroup is the
			// container's own cgroup; with the host's namespace the path leads to it.
			for _, dir := range []string{filepath.Join("/sys/fs/cgroup", p), "/sys/fs/cgroup"} {
				if _, err := os.Stat(filepath.Join(dir, "memory.current")); err == nil {
					return readCgroupV2(dir)
				}
			}
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/memory/memory.usage_in_bytes"); err == nil {
		return readCgroupV1()
	}
	return nil, errors.New("no cgroup files")
}

func readText(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func readCgroupV2(dir string) (*cgroupInfo, error) {
	c := &cgroupInfo{version: 2}
	cur, err := readText(filepath.Join(dir, "memory.current"))
	if err != nil {
		return nil, err
	}
	usage, err := strconv.ParseUint(strings.TrimSpace(cur), 10, 64)
	if err != nil {
		return nil, err
	}
	c.memoryUsed = usage
	// Page cache the kernel can drop is not counted, as `docker stats` does not count it.
	if st, err := readText(filepath.Join(dir, "memory.stat")); err == nil {
		if inactive, ok := parseField(st, "inactive_file"); ok && inactive < usage {
			c.memoryUsed = usage - inactive
		}
	}
	if s, err := readText(filepath.Join(dir, "memory.max")); err == nil {
		c.memoryLimit, _ = parseLimit(s)
	}
	if s, err := readText(filepath.Join(dir, "cpu.max")); err == nil {
		c.cpuLimit, _ = parseCPUMax(s)
	}
	if s, err := readText(filepath.Join(dir, "cpu.stat")); err == nil {
		if usec, ok := parseField(s, "usage_usec"); ok {
			c.cpuUsage, c.hasCPU = counterDuration(usec, time.Microsecond), true
		}
	}
	return c, nil
}

func readCgroupV1() (*cgroupInfo, error) {
	c := &cgroupInfo{version: 1}
	cur, err := readText("/sys/fs/cgroup/memory/memory.usage_in_bytes")
	if err != nil {
		return nil, err
	}
	usage, err := strconv.ParseUint(strings.TrimSpace(cur), 10, 64)
	if err != nil {
		return nil, err
	}
	c.memoryUsed = usage
	if st, err := readText("/sys/fs/cgroup/memory/memory.stat"); err == nil {
		if inactive, ok := parseField(st, "total_inactive_file"); ok && inactive < usage {
			c.memoryUsed = usage - inactive
		}
	}
	if s, err := readText("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		c.memoryLimit, _ = parseLimit(s)
	}
	quota, qerr := readText("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
	period, perr := readText("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
	if qerr == nil && perr == nil {
		q, err1 := strconv.ParseFloat(strings.TrimSpace(quota), 64)
		p, err2 := strconv.ParseFloat(strings.TrimSpace(period), 64)
		if err1 == nil && err2 == nil && q > 0 && p > 0 {
			c.cpuLimit = q / p
		}
	}
	if s, err := readText("/sys/fs/cgroup/cpuacct/cpuacct.usage"); err == nil {
		if ns, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
			c.cpuUsage, c.hasCPU = counterDuration(ns, time.Nanosecond), true
		}
	}
	return c, nil
}
