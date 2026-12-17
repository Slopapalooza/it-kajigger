//go:build !linux && !windows

package serverhealth

import (
	"errors"
	"time"
)

// The server runs on Linux (Docker) and, for development, on Windows. Elsewhere the page shows the database and
// folder figures only.

var errUnsupported = errors.New("not measured on this operating system")

func readCPUTimes() (cpuTimes, error)   { return cpuTimes{}, errUnsupported }
func readMemory() (memInfo, error)      { return memInfo{}, errUnsupported }
func readLoad() *[3]float64             { return nil }
func hostUptime() (time.Duration, bool) { return 0, false }
func readDisk(string) (diskInfo, error) { return diskInfo{}, errUnsupported }
func inContainer() bool                 { return false }
func processRSS() uint64                { return 0 }
func readCgroup() (*cgroupInfo, error)  { return nil, errUnsupported }
