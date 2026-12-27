package rmm

// Why a Windows update failed, in plain words: the one place that turns an error code, and what the device found, into a
// cause, how sure that is, what to do, and which repairs can help. The codes and advice are Microsoft's. A code Microsoft
// does not explain stays unknown: a guess would send a technician the wrong way, and could start a repair for nothing.

import (
	"fmt"
	"strings"
	"time"
)

const (
	causeFound   = "found"   // the device shows it
	causeLikely  = "likely"  // Microsoft's explanation of the code, or a circumstance that often causes it
	causeUnknown = "unknown" // nothing says why
)

// The repairs (update_repairs.go).
const (
	repairReset   = "reset_update_files"
	repairSystem  = "repair_system_files"
	repairSpace   = "free_disk_space"
	repairRestart = "restart"
)

// upgradeSpace is the free space Microsoft asks for before a new version of Windows.
const upgradeSpace = 20 << 30

// longWithoutRestart is after how long without a restart the page suggests one.
const longWithoutRestart = 14 * 24 * time.Hour

const (
	notOfferedError = "Update is no longer offered by Windows Update"
	cameBackError   = "Windows lists it again after the restart, so the installation did not finish"
)

// updateCause is what the UI shows about a failure.
type updateCause struct {
	Key        string `json:"key"`
	Title      string `json:"title"`
	Confidence string `json:"confidence"`
	// Detail is what the device found: names, numbers.
	Detail string `json:"detail,omitempty"`
	Next   string `json:"next"`
	// Repairs are those that can help, the best first.
	Repairs []string `json:"repairs"`
	// auto is the repair a policy may run by itself for this cause.
	auto string
}

// updateEvidence is what a device found about a failure (docs/agent-protocol.md, section 2.3).
type updateEvidence struct {
	FreeBytes       *int64          `json:"free_bytes,omitempty"`
	RebootPending   bool            `json:"reboot_pending,omitempty"`
	ServiceOff      *serviceOff     `json:"service_off,omitempty"`
	SetupResult     string          `json:"setup_result,omitempty"`
	SetupDiag       *setupDiagFound `json:"setupdiag,omitempty"`
	BlockingApps    []string        `json:"blocking_apps,omitempty"`
	BlockingDrivers []string        `json:"blocking_drivers,omitempty"`
	Hold            string          `json:"hold,omitempty"`
	Log             []string        `json:"log,omitempty"`
	Note            string          `json:"note,omitempty"`
}

// serviceOff says that the Windows Update service was disabled right before the failure, and how often in the 7 days up to it, as
// far as the device's event log goes back.
type serviceOff struct {
	At    string `json:"at"`
	Times int    `json:"times"`
}

type setupDiagFound struct {
	Rule    string `json:"rule"`
	Failure string `json:"failure,omitempty"`
	Details string `json:"details,omitempty"`
	Advice  string `json:"advice,omitempty"`
}

var (
	causeDiskFull = updateCause{Key: "disk_full", Title: "There is not enough free disk space.",
		Next: "Free up space, then try again.", Repairs: []string{repairSpace}}
	causeDriver = updateCause{Key: "driver", Title: "A driver keeps Windows from updating.",
		Next: "Update or remove the driver, and unplug devices that are not needed. Then try again."}
	causeApp = updateCause{Key: "app", Title: "An installed app keeps Windows from updating.",
		Next: "Update or uninstall the app, then try again."}
	causeRequirements = updateCause{Key: "requirements", Title: "The device does not meet the requirements of the new version.",
		Next: "Compare the device with Microsoft's requirements, such as TPM 2.0, Secure Boot, and the processor. Reject the update if the device cannot meet them."}
	causeHold = updateCause{Key: "hold", Title: "Microsoft holds this version back for devices like this one.",
		Next: "Wait until Microsoft releases the hold. Microsoft advises against installing the version by hand before that."}
	causeSystemPartition = updateCause{Key: "system_partition", Title: "The system partition is too full.",
		Next: "Make room on the system partition or enlarge it, after a backup. Then try again."}
	causeComponentStore = updateCause{Key: "component_store", Title: "Windows' own files are damaged.",
		Next: "Repair the system files, then try again.", Repairs: []string{repairSystem}, auto: repairSystem}
	causeDownload = updateCause{Key: "download_damaged", Title: "The files of the update are damaged.",
		Next: "Reset the update files, so Windows downloads them again.", Repairs: []string{repairReset}, auto: repairReset}
	causeRestart = updateCause{Key: "restart", Title: "Windows has to restart before it can install this update.",
		Next: "Restart the device, then try again.", Repairs: []string{repairRestart}, auto: repairRestart}
	causeNotDownloaded = updateCause{Key: "not_downloaded", Title: "The update could not be downloaded.",
		Next: "Check the device's internet connection. The next install window tries again."}
	causeNetwork = updateCause{Key: "network", Title: "The device could not reach Windows Update.",
		Next: "Check the network, proxy, and firewall. The next install window tries again."}
	causeAntivirus = updateCause{Key: "antivirus", Title: "Another program got in the way, usually an antivirus product.",
		Next: "Restart the device and try again. If it fails again, look at the antivirus product on the device.", Repairs: []string{repairRestart}}
	// No repair: what turned the service off would do so again.
	causeTurnedOff = updateCause{Key: "service_turned_off", Title: "Something turned off the Windows Update service during the installation.",
		Next: "Unless someone did that by hand, look for another management tool or a script on the device. Remove it, or change what it does: turning off updates in its settings may not be enough. Then try again."}
)

// stoppedCodes say that an installation was stopped from outside: suspended, or because the Windows Update service ended or
// was disabled.
var stoppedCodes = map[string]bool{"0xC19001E1": true, "0x8024001E": true, "0x80070422": true}

// causeByCode has the causes that a code names, by Microsoft's documentation.
var causeByCode = map[string]updateCause{
	"0xC1900101": {Key: "driver", Title: "Windows went back to the old version, usually because of a driver.",
		Next: "Update the drivers and firmware, unplug devices that are not needed, and remove antivirus products from other companies. Then try again."},
	"0xC1900107": {Key: "restart", Title: "An earlier try has not been cleaned up yet.", Next: "Restart the device, then try again.",
		Repairs: []string{repairRestart, repairSpace}, auto: repairRestart},
	"0xC1900200": causeRequirements,
	"0xC1900202": causeRequirements,
	"0xC1900204": {Key: "not_available", Title: "This kind of upgrade is not possible on the device.",
		Next: "Check that the edition and language of the update match the Windows on the device."},
	"0xC1900208": causeApp,
	"0xC190020C": causeDiskFull,
	"0xC190020E": causeDiskFull,
	"0xC19001DF": causeDiskFull,
	"0x80070070": causeDiskFull,
	"0xC1900223": causeNotDownloaded,
	"0x80246007": causeNotDownloaded,
	"0x80240034": causeNotDownloaded,
	"0xC1900403": causeDownload,
	"0x80242006": causeDownload,
	"0x8007000D": causeDownload,
	"0x80242014": causeRestart,
	"0x80070BC9": causeRestart,
	"0x800F081F": causeComponentStore,
	"0x800F0831": causeComponentStore,
	"0x80073701": causeComponentStore,
	"0x8007371B": causeComponentStore,
	"0x80070570": causeComponentStore,
	"0x80073712": causeComponentStore,
	"0x80072EE2": causeNetwork,
	"0x80072EFD": causeNetwork,
	"0x80072EFE": causeNetwork,
	"0x8024402C": causeNetwork,
	"0x80244022": {Key: "server_busy", Title: "The update server was busy.", Next: "The next install window tries again. If this goes on, check the network and proxy."},
	"0x80070020": causeAntivirus,
	"0x80240022": causeAntivirus,
	"0x80240016": {Key: "busy", Title: "Another installation was running, or a restart was pending.", Next: "Restart the device, then try again.",
		Repairs: []string{repairRestart}},
	"0x80070005": {Key: "access_denied", Title: "Windows was denied access to a file or registry key.",
		Next: `Look in C:\Windows\Logs\CBS\CBS.log on the device for what was denied.`},
	"0x80070422": {Key: "service_off", Title: "The Windows Update service is turned off.",
		Next: "Turn the Windows Update service on again, and check whether a policy turns it off."},
}

// causeByRule has the causes that SetupDiag's rules name. The rules left out only say where Setup stopped.
var causeByRule = map[string]updateCause{
	"DiskSpaceBlockInDownLevel":                     causeDiskFull,
	"DiskSpaceFailure":                              causeDiskFull,
	"InsufficientSystemPartitionDiskSpaceHardblock": causeSystemPartition,
	"CompatBlockedApplicationAutoUninstall":         causeApp,
	"CompatBlockedApplicationDismissable":           causeApp,
	"CompatBlockedApplicationManualUninstall":       causeApp,
	"GenericCompatBlock":                            causeRequirements,
	"GatedCompatBlock":                              causeHold,
	"HardblockDeviceOrDriver":                       causeDriver,
	"DeviceInstallHang":                             causeDriver,
	"DriverPackageMissingFileFailure":               causeDriver,
	"UnsignedDriverBootFailure":                     causeDriver,
	"DriverMigrationFailure":                        causeDriver,
	"UnknownDriverMigrationFailure":                 causeDriver,
	"OptionalComponentInitCBSSessionFailed":         causeComponentStore,
	"BitLockerHardblock": {Key: "bitlocker", Title: "BitLocker is on, and the version being installed does not support it.",
		Next: "Check that the edition of the update matches the Windows on the device."},
	"HardblockMismatchedLanguage": {Key: "language", Title: "The update is in another language than the Windows on the device.",
		Next: "Install the version in the language of the device."},
	"SafeModeHardblock": {Key: "safe_mode", Title: "Windows was running in safe mode.", Next: "Start Windows normally, then try again."},
	"VHDHardblock": {Key: "vhd", Title: "Windows starts from a virtual hard disk, which cannot be updated to a new version.",
		Next: "Reject the update for this device."},
	"PortableWorkspaceHardblock": {Key: "windows_to_go", Title: "Windows runs from a Windows To Go drive, which cannot be updated to a new version.",
		Next: "Reject the update for this device."},
	"AuditModeHardblock": {Key: "audit_mode", Title: "Windows is in audit mode: its setup was never finished.", Next: "Finish the setup of Windows on the device, then try again."},
	"DuplicateUserProfileFailure": {Key: "profiles", Title: "The device has a duplicate user profile.",
		Next: "Remove the duplicate profile, after a backup. Then try again."},
}

// failureFacts is what the server knows about the failure of an update.
type failureFacts struct {
	Code     string
	Error    string
	FailedAt *time.Time
	Evidence updateEvidence
	Feature  bool       // a new version of Windows
	LastBoot *time.Time // when Windows last started
}

func gb(b int64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }

// maxServiceOff is how long before a failure the Windows Update service may have been turned off to be its cause.
const maxServiceOff = time.Minute

// turnedOff says when the Windows Update service was turned off during the installation that failed, and "" when it was not.
func (f failureFacts) turnedOff() string {
	off := f.Evidence.ServiceOff
	if off == nil || f.FailedAt == nil {
		return ""
	}
	at := parseDeviceTime(&off.At)
	if at == nil {
		return ""
	}
	before := f.FailedAt.Sub(*at)
	if before < 0 || before > maxServiceOff {
		return ""
	}
	text := "It was disabled right before the failure"
	if s := int(before.Seconds()); s > 1 {
		text = fmt.Sprintf("It was disabled %d seconds before the failure", s)
	}
	if off.Times > 1 {
		text += fmt.Sprintf(", and at least %d times in the 7 days up to then", off.Times)
	}
	return text + "."
}

// causeOf explains a failure. What the device found counts before what the code means in general.
func causeOf(f failureFacts, now time.Time) updateCause {
	c := explain(f, now)
	if c.Repairs == nil {
		c.Repairs = []string{}
	}
	return c
}

func explain(f failureFacts, now time.Time) updateCause {
	e := f.Evidence
	found := func(c updateCause, detail string) updateCause {
		c.Confidence, c.Detail = causeFound, detail
		if c.Key == causeDiskFull.Key {
			c.Detail = strings.TrimSpace(freeSpace(e, f.Feature) + " " + c.Detail)
		}
		return c
	}
	turnedOff := f.turnedOff()
	if turnedOff != "" && stoppedCodes[f.Code] {
		return found(causeTurnedOff, turnedOff)
	}
	if len(e.BlockingApps) > 0 {
		return found(causeApp, "Windows Setup names: "+strings.Join(e.BlockingApps, ", ")+".")
	}
	if len(e.BlockingDrivers) > 0 {
		return found(causeDriver, "Windows Setup names: "+strings.Join(e.BlockingDrivers, ", ")+".")
	}
	if d := e.SetupDiag; d != nil {
		if c, ok := causeByRule[d.Rule]; ok {
			return found(c, d.Failure)
		}
	}
	if e.Hold != "" {
		return found(causeHold, "Safeguard hold "+e.Hold+".")
	}
	switch f.Error {
	case notOfferedError:
		return updateCause{Key: "not_offered", Title: "Windows Update no longer offers this update.", Confidence: causeFound,
			Next: "Nothing to do. The next complete scan takes it off the list."}
	case cameBackError:
		c := updateCause{Key: "came_back", Title: "The update installed, but Windows lists it again after the restart.", Confidence: causeUnknown,
			Next: "The next install window tries again."}
		c.Detail = setupDiagText(e)
		return c
	}
	if c, ok := causeByCode[f.Code]; ok {
		c.Confidence = causeLikely
		switch c.Key {
		case causeDiskFull.Key:
			c.Detail = freeSpace(e, f.Feature)
		case "busy":
			if e.RebootPending {
				c.Confidence, c.Title, c.auto = causeFound, "A restart was pending.", repairRestart
			}
		}
		return c
	}
	if turnedOff != "" {
		return found(causeTurnedOff, turnedOff)
	}
	// The code names no cause. What follows is worth trying first, and starts nothing by itself.
	if f.Feature && e.FreeBytes != nil && *e.FreeBytes < upgradeSpace {
		c := causeDiskFull
		c.Confidence, c.Title, c.Detail = causeLikely, "There may not be enough free disk space.", freeSpace(e, true)
		return c
	}
	c := updateCause{Key: "unknown", Title: "The cause is not known.", Confidence: causeUnknown, Detail: setupDiagText(e), Repairs: []string{repairRestart}}
	switch f.Code {
	case "":
		c.Title = "Windows gave no error code."
	case "0xC19001E1":
		c.Title = "Windows stopped the installation. The error code does not say why."
	case "0x800F0922":
		c.Title = "This error code has more than one cause."
		c.Detail = strings.TrimSpace("Microsoft names two: the device could not reach the update servers, or the system partition is too full. " + c.Detail)
	}
	switch {
	case f.LastBoot != nil && now.Sub(*f.LastBoot) >= longWithoutRestart:
		c.Next = fmt.Sprintf("Windows has not restarted for %d days. Restart the device first, then try again.", int(now.Sub(*f.LastBoot).Hours()/24))
	case e.RebootPending:
		c.Next = "A restart was pending when it failed. Restart the device first, then try again."
	default:
		c.Next = "Restart the device and try again. If it fails again, the details on the device's Patching tab can help to find out why."
	}
	return c
}

// setupDiagText is what SetupDiag wrote about a failure whose rule names no cause.
func setupDiagText(e updateEvidence) string {
	if e.SetupDiag == nil {
		return ""
	}
	return strings.TrimSpace("Microsoft's SetupDiag says: " + nonEmpty(e.SetupDiag.Failure, e.SetupDiag.Rule))
}

func freeSpace(e updateEvidence, feature bool) string {
	if e.FreeBytes == nil {
		return ""
	}
	if feature {
		return gb(*e.FreeBytes) + " are free. A new version of Windows needs about 20 GB."
	}
	return gb(*e.FreeBytes) + " are free."
}
