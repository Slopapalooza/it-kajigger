package compliance

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// End of updates per Windows build, from Microsoft's release information pages (read 2026-12-12):
// https://learn.microsoft.com/windows/release-health/windows11-release-information,
// https://learn.microsoft.com/windows/release-health/release-information (Windows 10), and
// https://learn.microsoft.com/windows/release-health/windows-server-release-info. A build that stopped getting updates
// before that date and is not listed there with its day has "ended". Add a line per new release.

const ended = "ended"

// windowsRelease is a client build: the last day of updates for Home and Pro, for Enterprise and Education, and for the
// long-term editions (LTSC, and IoT Enterprise LTSC). "" means the build has no such edition.
type windowsRelease struct {
	name, pro, enterprise, ltsc, iotLTSC string
}

var windowsReleases = map[int]windowsRelease{
	26300: {name: "Windows 11 26H2", pro: "2028-10-10", enterprise: "2029-10-09"},
	28000: {name: "Windows 11 26H1", pro: "2028-03-14", enterprise: "2029-03-13"},
	26200: {name: "Windows 11 25H2", pro: "2027-10-12", enterprise: "2028-10-10"},
	26100: {name: "Windows 11 24H2", pro: ended, enterprise: "2027-10-12", ltsc: "2029-10-09", iotLTSC: "2034-10-10"},
	22631: {name: "Windows 11 23H2", pro: ended, enterprise: ended},
	22621: {name: "Windows 11 22H2", pro: ended, enterprise: ended},
	22000: {name: "Windows 11 21H2", pro: ended, enterprise: ended},
	19045: {name: "Windows 10 22H2", pro: ended, enterprise: ended},
	19044: {name: "Windows 10 21H2", pro: ended, enterprise: ended, ltsc: "2027-01-12", iotLTSC: "2032-01-13"},
	17763: {name: "Windows 10 1809", pro: ended, enterprise: ended, ltsc: "2029-01-09", iotLTSC: "2029-01-09"},
	14393: {name: "Windows 10 1607", pro: ended, enterprise: ended, ltsc: ended, iotLTSC: ended},
}

var serverReleases = map[int]struct{ name, end string }{
	26100: {"Windows Server 2025", "2034-11-14"},
	20348: {"Windows Server 2022", "2031-10-14"},
	17763: {"Windows Server 2019", "2029-01-09"},
	14393: {"Windows Server 2016", "2027-01-12"},
}

// A build above these that is not listed is newer than the lists, and taken as supported; one below them is gone.
const (
	knownClientBuilds = 26100
	knownServerBuilds = 26100
)

var buildPattern = regexp.MustCompile(`(?:^|\.)(\d{4,5})(?:\.|$)`)

// windowsBuild reads the build from "26100", "26100.4652", or "10.0.26100".
func windowsBuild(osBuild, osVersion string) int {
	for _, s := range []string{osBuild, osVersion} {
		if m := buildPattern.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
	}
	return 0
}

// windowsSupport says whether Microsoft still sends updates for a device's Windows.
func windowsSupport(osName, osVersion, osBuild string, now time.Time) Result {
	build := windowsBuild(osBuild, osVersion)
	if build == 0 {
		return Result{State: Unknown, Detail: "The device has not reported its Windows version"}
	}
	name := strings.ToLower(osName)
	var release, end string
	if strings.Contains(name, "server") {
		r, ok := serverReleases[build]
		if !ok && build > knownServerBuilds {
			return Result{State: Pass, Detail: fmt.Sprintf("%s (build %d) is newer than the versions known here", strings.TrimSpace(osName), build)}
		}
		if !ok {
			return Result{State: Fail, Detail: fmt.Sprintf("%s (build %d) no longer gets updates", strings.TrimSpace(osName), build), Fix: "Upgrade it to a supported version."}
		}
		release, end = r.name, r.end
	} else {
		r, ok := windowsReleases[build]
		if !ok && build > knownClientBuilds {
			return Result{State: Pass, Detail: fmt.Sprintf("Windows build %d is newer than the versions known here", build)}
		}
		if !ok {
			return Result{State: Fail, Detail: fmt.Sprintf("Windows build %d no longer gets updates", build), Fix: "Upgrade it to a supported version."}
		}
		release, end = r.name, r.pro
		switch {
		case strings.Contains(name, "ltsc") || strings.Contains(name, "ltsb"):
			end = r.ltsc
			if strings.Contains(name, "iot") {
				end = r.iotLTSC
			}
			if end == "" {
				end = r.enterprise
			}
		case strings.Contains(name, "enterprise") || strings.Contains(name, "education") && !strings.Contains(name, "pro education"):
			end = r.enterprise
		}
	}
	if end == ended {
		return Result{State: Fail, Detail: release + " no longer gets updates", Fix: "Upgrade it to a supported version."}
	}
	day, err := time.Parse("2006-01-02", end)
	if err != nil {
		return Result{State: Unknown, Detail: release}
	}
	if now.After(day.AddDate(0, 0, 1)) {
		return Result{State: Fail, Detail: release + " has had no updates since " + day.Format("January 2, 2006"), Fix: "Upgrade it to a supported version."}
	}
	return Result{State: Pass, Detail: release + " gets updates until " + day.Format("January 2, 2006")}
}
