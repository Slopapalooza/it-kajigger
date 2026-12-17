//go:build windows

package serverhealth

import (
	"errors"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Windows runs the server only in development (go run ./cmd/kajigger), so this covers the basics: CPU, memory,
// uptime, and disks. There is no load average and no container.

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemTimes          = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64          = kernel32.NewProc("GetTickCount64")
	procGetDiskFreeSpaceExW     = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetVolumePathNameW      = kernel32.NewProc("GetVolumePathNameW")
	procK32GetProcessMemoryInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
)

func filetime(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func readCPUTimes() (cpuTimes, error) {
	var idle, kernel, user syscall.Filetime
	r, _, err := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return cpuTimes{}, err
	}
	// Kernel time includes idle time.
	total := filetime(kernel) + filetime(user)
	return cpuTimes{busy: total - filetime(idle), total: total}, nil
}

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

func readMemory() (memInfo, error) {
	st := memoryStatusEx{}
	st.length = uint32(unsafe.Sizeof(st))
	r, _, err := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r == 0 {
		return memInfo{}, err
	}
	// The page file figures are the commit limit (memory plus page file), not swap: left out.
	return memInfo{total: st.totalPhys, available: st.availPhys}, nil
}

func readLoad() *[3]float64 { return nil }

func hostUptime() (time.Duration, bool) {
	r, _, _ := procGetTickCount64.Call()
	return time.Duration(r) * time.Millisecond, true
}

func readDisk(path string) (diskInfo, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return diskInfo{}, err
	}
	var avail, total, free uint64
	r, _, e := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&avail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
	if r == 0 {
		return diskInfo{}, e
	}
	d := diskInfo{total: total, free: free, avail: avail}
	buf := make([]uint16, syscall.MAX_PATH+1)
	if r, _, _ := procGetVolumePathNameW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); r != 0 {
		d.id = strings.ToUpper(syscall.UTF16ToString(buf))
	}
	return d, nil
}

func inContainer() bool { return false }

type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

// processRSS returns the server's working set, Windows's counterpart of the resident set.
func processRSS() uint64 {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	c := processMemoryCounters{}
	c.cb = uint32(unsafe.Sizeof(c))
	if r, _, _ := procK32GetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(c.cb)); r == 0 {
		return 0
	}
	return uint64(c.workingSetSize)
}

func readCgroup() (*cgroupInfo, error) { return nil, errors.New("no cgroups on Windows") }
