// Package compliance answers one question per device: does it meet the security requirements that are set? It reads
// what the agents already reported (encryption, firewall, antivirus, updates, Windows version, configurations), so it
// changes nothing and asks devices for nothing. docs/api/rmm.md "Compliance".
package compliance

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"kajigger/internal/antivirus"
	"kajigger/internal/app"
	"kajigger/internal/devices"
	"kajigger/internal/httpx"
	"kajigger/internal/patching"
)

// The states of a check on a device, and of a device (which has no excepted or not_applicable).
const (
	Pass          = "pass"
	Fail          = "fail"
	Unknown       = "unknown"        // the device has not reported enough to tell
	Excepted      = "excepted"       // it fails, and a technician excused the device or everything that fails
	NotApplicable = "not_applicable" // the check is not for this device
)

// Check is one requirement.
type Check struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Requirement string `json:"requirement"` // what a device must have, for the settings and the report
}

// Checks is every check, in the order pages and reports show them.
var Checks = []Check{
	{"encryption", "Drive encryption", "BitLocker protects the Windows drive"},
	{"firewall", "Firewall", "Windows Firewall is on for every kind of network, or another firewall is"},
	{"antivirus", "Antivirus", "An antivirus is on, and Microsoft Defender's definitions are current"},
	{"updates", "Updates", "No critical or important update has been missing for too long (blocked updates do not count)"},
	{"windows", "Windows version", "Microsoft still sends updates for this version of Windows"},
	{"configurations", "Configurations", "Every configuration for the device is applied, and none differs"},
}

// Known reports whether id names a check.
func Known(id string) bool {
	return slices.ContainsFunc(Checks, func(c Check) bool { return c.ID == id })
}

// Result is a check's outcome on a device.
type Result struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
	// AsOf is when the device was last online, for an answer from then that stays while the device is away.
	AsOf *time.Time `json:"as_of,omitempty"`
	// Then is what was wrong at that time, "" when nothing was. Detail says both in the business time zone, for reports;
	// the pages put them together in the time zone of the browser.
	Then string `json:"then,omitempty"`
	// Excused are the failures of configurations that do not count, because a technician excused them one by one.
	Excused []ExcusedFailure `json:"excused,omitempty"`
}

// ExcusedFailure is a part of a configuration that fails on the device for a reason a technician excused.
type ExcusedFailure struct {
	ConfigurationID int64     `json:"configuration_id"`
	Configuration   string    `json:"configuration_name"`
	Part            string    `json:"part"`
	Detail          string    `json:"detail"` // what fails
	Reason          string    `json:"reason"` // why that is all right
	ByName          *string   `json:"created_by_name"`
	At              time.Time `json:"created_at"`
}

// Exception excuses a device from a check.
type Exception struct {
	Reason    string     `json:"reason"`
	Until     *string    `json:"until"` // the last day it counts, YYYY-MM-DD
	ByName    *string    `json:"created_by_name"`
	CreatedAt *time.Time `json:"created_at"`
}

// SettingKey is where the requirements are stored.
const SettingKey = "compliance"

// Settings are the requirements: which checks count, and how strict they are.
type Settings struct {
	Checks map[string]bool `json:"checks"`
	// EncryptionFor: laptops | workstations (laptops and desktops) | all (servers and virtual machines too).
	EncryptionFor string `json:"encryption_for"`
	// UpdateDays is how long a critical or important update may be missing.
	UpdateDays int `json:"update_days"`
	// SignatureDays is how old Microsoft Defender's definitions may be.
	SignatureDays int `json:"signature_days"`
	// StaleDays is how long ago a device may have been online for what it reported to count.
	StaleDays int `json:"stale_days"`
}

// Defaults are the requirements until an administrator changes them.
func Defaults() Settings {
	s := Settings{Checks: map[string]bool{}, EncryptionFor: "workstations", UpdateDays: 14, SignatureDays: 7, StaleDays: 30}
	for _, c := range Checks {
		s.Checks[c.ID] = true
	}
	return s
}

// LoadSettings reads the requirements, with the default for whatever is not stored.
func LoadSettings(ctx context.Context, a *app.App) (Settings, error) {
	s := Defaults()
	stored := Settings{}
	if _, err := a.GetSetting(ctx, SettingKey, &stored); err != nil {
		return s, err
	}
	for id, on := range stored.Checks {
		if Known(id) {
			s.Checks[id] = on
		}
	}
	if stored.EncryptionFor != "" {
		s.EncryptionFor = stored.EncryptionFor
	}
	for _, v := range []struct {
		from int
		to   *int
	}{{stored.UpdateDays, &s.UpdateDays}, {stored.SignatureDays, &s.SignatureDays}, {stored.StaleDays, &s.StaleDays}} {
		if v.from > 0 {
			*v.to = v.from
		}
	}
	return s, nil
}

// Check refuses requirements that make no sense.
func (s Settings) Check() error {
	counted := false
	for id, on := range s.Checks {
		if !Known(id) {
			return httpx.BadRequest(fmt.Sprintf("checks: there is no check %q", id))
		}
		counted = counted || on
	}
	switch {
	case !counted:
		return httpx.BadRequest("checks: at least one check must count")
	case s.EncryptionFor != "laptops" && s.EncryptionFor != "workstations" && s.EncryptionFor != "all":
		return httpx.BadRequest("encryption_for must be laptops, workstations, or all")
	case s.UpdateDays < 1 || s.UpdateDays > 365:
		return httpx.BadRequest("update_days must be between 1 and 365")
	case s.SignatureDays < 1 || s.SignatureDays > 90:
		return httpx.BadRequest("signature_days must be between 1 and 90")
	case s.StaleDays < 1 || s.StaleDays > 365:
		return httpx.BadRequest("stale_days must be between 1 and 365")
	}
	return nil
}

// Device is one device with the outcome of every check.
type Device struct {
	ID         int64                `json:"device_id"`
	Name       string               `json:"device_name"`
	ClientID   int64                `json:"client_id"`
	ClientName string               `json:"client_name"`
	Type       string               `json:"device_type"`
	Role       string               `json:"role"`
	OSName     *string              `json:"os_name"`
	Online     bool                 `json:"online"`
	LastSeenAt *time.Time           `json:"last_seen_at"`
	State      string               `json:"state"`
	Results    map[string]Result    `json:"checks"`
	Exceptions map[string]Exception `json:"exceptions"`
	// Ended are the exceptions whose last day is over, so that a device which fails again says why.
	Ended map[string]Exception `json:"ended_exceptions"`
	// BlockedUpdates is how many critical and important updates the device lacks that do not count, because a technician
	// or a rule blocked them.
	BlockedUpdates int `json:"-"`
}

// facts is what the checks read about a device.
type facts struct {
	device                   Device
	osVersion, osBuild       string
	encryption, firewall, av []byte
	avStatusError            string
	otherProducts            []byte
	avReported               bool       // the device has sent an antivirus report
	avReportedAt             *time.Time // when; nil for one from before the server noted the time
	avState, avStandIn       string     // antivirus.AnswerStateSQL and AnswerStandInSQL
	avLastOnline             *time.Time // antivirus.LastOnlineSQL
	encryptionAt, lastScanAt *time.Time
	overdue                  int
	oldest                   *time.Time
	configs                  Configurations
}

// Configurations is how far a device got with the configurations its policies give it. Names, each once.
type Configurations struct {
	Count   int      // how many it should have
	Failed  []string // a part failed
	Differ  []string // a report-only part differs
	Waiting []string // a part is not applied yet, or the agent is too old for it
	Excused []ExcusedFailure
	Unread  bool // which ones it should have could not be read
}

// ConfigurationsOf reads that for devices. The rmm package, which resolves policies and imports this one, sets it; a
// device it leaves out has none.
var ConfigurationsOf func(ctx context.Context, a *app.App, deviceIDs []int64) (map[int64]Configurations, error)

// Load evaluates the approved Windows devices that where (a condition on devices d, with its arguments) selects, by
// client and name.
func Load(ctx context.Context, a *app.App, s Settings, where string, args []any) ([]Device, error) {
	n := len(args)
	args = append(slices.Clone(args), s.UpdateDays)
	rows, err := a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.client_id, c.name, `+devices.TypeSQL+`, d.role, d.os_name, d.online,
			d.last_seen_at, coalesce(d.os_version, ''), coalesce(d.os_build, ''), d.encryption, d.encryption_at,
			d.inventory -> 'system' -> 'firewall', d.av -> 'status', coalesce(d.av ->> 'status_error', ''), d.av -> 'other_products',
			d.av <> '{}' and d.av_report_due_at is not null, d.av_reported_at, `+antivirus.AnswerStateSQL+`, coalesce(`+antivirus.AnswerStandInSQL+`, ''),
			`+antivirus.LastOnlineSQL+`,
			`+patching.LastSearchSQL("d")+`,
			pt.n, pt.oldest, pt.blocked,
			(select jsonb_object_agg(x.check_id, jsonb_build_object('reason', x.reason, 'until', x.until, 'created_at', x.created_at,
				'created_by_name', (select u.name from users u where u.id = x.created_by), 'ended', coalesce(x.until < current_date, false)))
				from compliance_exceptions x where x.device_id = d.id)
		from devices d join clients c on c.id = d.client_id
		left join lateral (select count(*) filter (where x.late) as n, min(x.missing_since) filter (where x.late) as oldest,
				count(*) filter (where x.blocked) as blocked
			from (select p.missing_since, `+patching.BlockedSQL("p")+` as blocked,
					`+patching.MissingSQL("p")+` and p.missing_since < now() - make_interval(days => $`+fmt.Sprint(n+1)+`) as late
				from device_patches p where p.device_id = d.id) x) pt on true
		where d.approval = 'approved' and d.os_family = 'windows' and c.archived_at is null and `+where+`
		order by lower(c.name), lower(coalesce(d.display_name, d.hostname)), d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found, ids := []*facts{}, []int64{}
	for rows.Next() {
		var f facts
		var exceptions []byte
		d := &f.device
		if err := rows.Scan(&d.ID, &d.Name, &d.ClientID, &d.ClientName, &d.Type, &d.Role, &d.OSName, &d.Online, &d.LastSeenAt, &f.osVersion, &f.osBuild,
			&f.encryption, &f.encryptionAt, &f.firewall, &f.av, &f.avStatusError, &f.otherProducts, &f.avReported, &f.avReportedAt, &f.avState, &f.avStandIn, &f.avLastOnline,
			&f.lastScanAt, &f.overdue, &f.oldest, &d.BlockedUpdates, &exceptions); err != nil {
			return nil, err
		}
		d.Exceptions, d.Ended = map[string]Exception{}, map[string]Exception{}
		if len(exceptions) > 0 {
			var all map[string]struct {
				Exception
				Ended bool `json:"ended"`
			}
			if err := json.Unmarshal(exceptions, &all); err != nil {
				return nil, err
			}
			for id, x := range all {
				if x.Ended {
					d.Ended[id] = x.Exception
				} else {
					d.Exceptions[id] = x.Exception
				}
			}
		}
		found, ids = append(found, &f), append(ids, d.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var configs map[int64]Configurations
	if ConfigurationsOf != nil && len(ids) > 0 {
		if configs, err = ConfigurationsOf(ctx, a, ids); err != nil {
			return nil, err
		}
	}
	now := time.Now()
	out := make([]Device, 0, len(found))
	for _, f := range found {
		f.configs = configs[f.device.ID]
		f.configs.Unread = f.configs.Unread || ConfigurationsOf == nil
		evaluate(f, s, now)
		out = append(out, f.device)
	}
	return out, nil
}

// evaluate runs every check and settles the device's state from those that count: one that fails decides, then one that
// is not known.
func evaluate(f *facts, s Settings, now time.Time) {
	d := &f.device
	d.Results = map[string]Result{}
	stale := d.LastSeenAt == nil || now.Sub(*d.LastSeenAt) > time.Duration(s.StaleDays)*24*time.Hour
	d.State = Pass
	for _, c := range Checks {
		var r Result
		if stale && !d.Online {
			r = Result{State: Unknown, Detail: "The device has not been online for " + days(s.StaleDays) + " or more"}
		} else {
			switch c.ID {
			case "encryption":
				r = encryption(f, s)
			case "firewall":
				r = firewall(f)
			case "antivirus":
				r = antivirusOn(f, s, now)
			case "updates":
				r = updates(f, s, now)
			case "windows":
				r = windowsSupport(deref(d.OSName), f.osVersion, f.osBuild, now)
			case "configurations":
				r = configurations(f)
			}
		}
		if _, ok := d.Exceptions[c.ID]; ok && (r.State == Fail || r.State == Unknown) {
			r.State = Excepted
		}
		d.Results[c.ID] = r
		if !s.Checks[c.ID] {
			continue
		}
		switch {
		case r.State == Fail:
			d.State = Fail
		case r.State == Unknown && d.State != Fail:
			d.State = Unknown
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func days(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

func encryption(f *facts, s Settings) Result {
	switch t := f.device.Type; {
	case s.EncryptionFor == "laptops" && t != "laptop" && t != "tablet":
		return Result{State: NotApplicable, Detail: "Only laptops and tablets must be encrypted"}
	case s.EncryptionFor == "workstations" && t != "laptop" && t != "tablet" && t != "desktop":
		return Result{State: NotApplicable, Detail: "Only laptops, tablets, and desktops must be encrypted"}
	}
	var doc struct {
		Supported bool   `json:"supported"`
		Reason    string `json:"reason"`
		Volumes   []struct {
			MountPoint string `json:"mount_point"`
			VolumeType string `json:"volume_type"`
			Protection string `json:"protection"`
			Status     string `json:"status"`
			Percent    int    `json:"percent"`
		} `json:"volumes"`
		Readiness *struct {
			MountPoint string `json:"mount_point"`
		} `json:"readiness"`
	}
	if f.encryptionAt == nil || json.Unmarshal(f.encryption, &doc) != nil {
		return Result{State: Unknown, Detail: "The device has not reported its drives"}
	}
	mount := "C:"
	if doc.Readiness != nil && doc.Readiness.MountPoint != "" {
		mount = doc.Readiness.MountPoint
	}
	const fix = "Turn BitLocker on from the device's Encryption tab, or by a configuration."
	for _, v := range doc.Volumes {
		if !strings.EqualFold(v.MountPoint, mount) {
			continue
		}
		switch {
		case v.Protection == "on":
			return Result{State: Pass, Detail: "BitLocker is on for " + mount}
		case v.Status == "encryption_in_progress":
			return Result{State: Fail, Detail: fmt.Sprintf("%s is being encrypted (%d%%)", mount, v.Percent)}
		case v.Status == "fully_encrypted":
			return Result{State: Fail, Detail: mount + " is encrypted, but BitLocker does not protect it", Fix: "Resume BitLocker, or turn it on, for this drive."}
		}
		return Result{State: Fail, Detail: mount + " is not encrypted", Fix: fix}
	}
	if !doc.Supported {
		return Result{State: Fail, Detail: strings.TrimSuffix("Drives are not encrypted: "+doc.Reason, ": "), Fix: "Upgrade the device to an edition of Windows with BitLocker."}
	}
	return Result{State: Unknown, Detail: "The device did not report " + mount}
}

func firewall(f *facts) Result {
	var fw *struct {
		Running  *bool           `json:"running"`
		Profiles map[string]bool `json:"profiles"`
		Products []string        `json:"products"`
	}
	if len(f.firewall) == 0 || json.Unmarshal(f.firewall, &fw) != nil || fw == nil {
		return Result{State: Unknown, Detail: "The device has not reported its firewall (needs agent 0.1.44 or later)"}
	}
	const fix = "Turn it on on the device, or keep it on with a configuration."
	if len(fw.Products) > 0 {
		return Result{State: Pass, Detail: strings.Join(fw.Products, ", ") + " is on"}
	}
	if fw.Running != nil && !*fw.Running {
		return Result{State: Fail, Detail: "Windows Firewall is not running", Fix: fix}
	}
	if len(fw.Profiles) == 0 {
		return Result{State: Unknown, Detail: "The firewall's state could not be read"}
	}
	var off []string
	for _, p := range []string{"domain", "private", "public"} {
		if on, ok := fw.Profiles[p]; ok && !on {
			off = append(off, p)
		}
	}
	if len(off) > 0 {
		return Result{State: Fail, Detail: "Windows Firewall is off for " + join(off) + " networks", Fix: fix}
	}
	return Result{State: Pass, Detail: "Windows Firewall is on"}
}

func join(s []string) string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return s[0]
	case 2:
		return s[0] + " and " + s[1]
	}
	return strings.Join(s[:len(s)-1], ", ") + ", and " + s[len(s)-1]
}

var (
	// passiveMode matches Defender's running modes beside another antivirus ("Passive Mode", "EDR Block Mode").
	passiveMode = regexp.MustCompile(`(?i)passive|edr block`)
	// notRunning matches the running mode of a Defender that is stopped or that Windows turned off ("Not running").
	notRunning = regexp.MustCompile(`(?i)^\s*not running`)
)

// antivirusOn is the antivirus check. A device that is away keeps the answer from when it was last online, with the date
// (antivirus.LastOnlineSQL).
func antivirusOn(f *facts, s Settings, now time.Time) Result {
	r := antivirusReported(f, s, now)
	if at := f.avLastOnline; at != nil {
		switch r.State {
		case Pass:
			r.Detail, r.AsOf = antivirus.KeptAnswer(*at, ""), at
		case Fail:
			r.Then = r.Detail
			r.Detail, r.AsOf = antivirus.KeptAnswer(*at, r.Then), at
		}
	}
	return r
}

// antivirusReported is what the device's report says. Only one that counts says that an antivirus is on: without it the
// state is not known, whatever the last report said (internal/antivirus).
func antivirusReported(f *facts, s Settings, now time.Time) Result {
	unknown := func(detail, fix string) Result { return Result{State: Unknown, Detail: detail, Fix: fix} }
	const update = "Update the agent to see it."
	switch f.avState {
	case antivirus.Other:
		return unknown(f.avStandIn+" is installed, but this version of the agent does not report whether it is on", update)
	case antivirus.OldAgent:
		return unknown("This version of the agent does not report while Microsoft Defender is off or does not answer", update)
	case antivirus.Overdue:
		detail := "There is no current antivirus report"
		if f.avReportedAt != nil {
			detail += ": the last one came " + ago(now.Sub(*f.avReportedAt))
		}
		if !f.device.Online {
			return unknown(detail, "The device sends one when it is online again.")
		}
		return unknown(detail, "One comes within two hours of connecting. If not, look at the agent's log.")
	}
	if !f.avReported {
		return unknown("Not known yet: the device has not sent its first antivirus report", "It comes within two hours of connecting.")
	}
	var other []struct {
		Name    string `json:"name"`
		Enabled *bool  `json:"enabled"`
	}
	_ = json.Unmarshal(f.otherProducts, &other)
	for _, p := range other {
		if p.Enabled == nil || *p.Enabled {
			return Result{State: Pass, Detail: strings.TrimSpace(p.Name) + " is on"}
		}
	}
	const excuse = "excuse the device from this check."
	if f.avStandIn != "" {
		return unknown(f.avStandIn+" is installed, but Windows Server does not say whether it is on", "Check it on the server. If it is on, "+excuse)
	}
	var st *struct {
		RealtimeEnabled  *bool    `json:"realtime_enabled"`
		AntivirusEnabled *bool    `json:"antivirus_enabled"`
		SignatureAgeDays *float64 `json:"signature_age_days"`
		RunningMode      string   `json:"running_mode"`
	}
	const fix = "Open the device's Antivirus tab, or set Microsoft Defender in its policy."
	if len(f.av) == 0 || json.Unmarshal(f.av, &st) != nil || st == nil {
		switch {
		case f.avStatusError != "":
			return Result{State: Fail, Detail: "Microsoft Defender does not answer, and no other antivirus is on",
				Fix: "Check on the device that the Microsoft Defender Antivirus service is running."}
		case len(other) > 0:
			return Result{State: Fail, Detail: strings.TrimSpace(other[0].Name) + " is off, and Microsoft Defender reports no status", Fix: "Turn it on on the device."}
		}
		return unknown("The device reports no antivirus that Windows knows of", "Check on the device which one it has. If one is on, "+excuse)
	}
	switch {
	case notRunning.MatchString(st.RunningMode):
		return Result{State: Fail, Detail: "Microsoft Defender is not running, and no other antivirus is on", Fix: fix}
	case st.AntivirusEnabled != nil && !*st.AntivirusEnabled:
		return Result{State: Fail, Detail: "Microsoft Defender is off, and no other antivirus is on", Fix: fix}
	case passiveMode.MatchString(st.RunningMode):
		return Result{State: Fail, Detail: "Microsoft Defender is in passive mode, and no other antivirus is on", Fix: fix}
	case st.RealtimeEnabled == nil:
		return unknown("Microsoft Defender did not say whether it is on", "Open the device's Antivirus tab.")
	case !*st.RealtimeEnabled:
		return Result{State: Fail, Detail: "Real-time protection is off", Fix: fix}
	case st.SignatureAgeDays != nil && *st.SignatureAgeDays > float64(s.SignatureDays):
		return Result{State: Fail, Detail: fmt.Sprintf("Microsoft Defender's definitions are %.0f days old", *st.SignatureAgeDays), Fix: fix}
	}
	return Result{State: Pass, Detail: "Microsoft Defender is on"}
}

// ago is a time in the past in words: hours for the first two days, then days.
func ago(d time.Duration) string {
	switch h := int(d.Hours()); {
	case h < 1:
		return "less than an hour ago"
	case h == 1:
		return "1 hour ago"
	case h < 48:
		return fmt.Sprintf("%d hours ago", h)
	default:
		return days(h/24) + " ago"
	}
}

func updates(f *facts, s Settings, now time.Time) Result {
	blocked := ""
	switch n := f.device.BlockedUpdates; {
	case n == 1:
		blocked = " (1 blocked update does not count)"
	case n > 1:
		blocked = fmt.Sprintf(" (%d blocked updates do not count)", n)
	}
	if f.overdue > 0 {
		what := fmt.Sprintf("%d critical or important updates have", f.overdue)
		if f.overdue == 1 {
			what = "1 critical or important update has"
		}
		age := s.UpdateDays
		if f.oldest != nil {
			age = int(now.Sub(*f.oldest).Hours() / 24)
		}
		if f.overdue > 1 {
			return Result{State: Fail, Detail: fmt.Sprintf("%s been missing for up to %s%s", what, days(age), blocked), Fix: "Install them from the device's Patching tab."}
		}
		return Result{State: Fail, Detail: fmt.Sprintf("%s been missing for %s%s", what, days(age), blocked), Fix: "Install it from the device's Patching tab."}
	}
	if f.lastScanAt == nil {
		return Result{State: Unknown, Detail: "The device has not completed a search for updates yet"}
	}
	// The same limit as in the device report and on the pages, whatever StaleDays says about being online.
	if now.Sub(*f.lastScanAt) > patching.KnownDays*24*time.Hour {
		return Result{State: Unknown, Detail: "The device last completed a search for updates " + days(int(now.Sub(*f.lastScanAt).Hours()/24)) + " ago"}
	}
	return Result{State: Pass, Detail: "No critical or important update has been missing for more than " + days(s.UpdateDays) + blocked}
}

func configurations(f *facts) Result {
	r := configurationsApplied(f)
	r.Excused = f.configs.Excused
	return r
}

func configurationsApplied(f *facts) Result {
	const fix = "The device's Configurations tab shows why."
	c := f.configs
	switch {
	case c.Unread:
		return Result{State: Unknown, Detail: "Which configurations the device should have could not be read"}
	case c.Count == 0:
		return Result{State: NotApplicable, Detail: "No configuration applies to the device"}
	case len(c.Failed) > 0:
		return Result{State: Fail, Detail: "Failed: " + strings.Join(c.Failed, ", "), Fix: fix}
	case len(c.Differ) > 0:
		return Result{State: Fail, Detail: "Differs from: " + strings.Join(c.Differ, ", "), Fix: fix}
	case len(c.Waiting) > 0:
		return Result{State: Unknown, Detail: "Not applied yet: " + strings.Join(c.Waiting, ", "), Fix: fix}
	case len(c.Excused) > 0:
		return Result{State: Excepted, Detail: "All are applied, apart from excused failures"}
	}
	return Result{State: Pass, Detail: "All are applied"}
}

// Tally counts devices per state, and each check's outcomes.
type Tally struct {
	Total, Pass, Fail, Unknown int
	Checks                     map[string]map[string]int // check -> state -> devices
	// BlockedUpdates is how many blocked critical and important updates the devices lack, WithBlocked how many lack one.
	BlockedUpdates, WithBlocked int
}

// Count tallies devices.
func Count(list []Device) Tally {
	t := Tally{Total: len(list), Checks: map[string]map[string]int{}}
	for _, c := range Checks {
		t.Checks[c.ID] = map[string]int{Pass: 0, Fail: 0, Unknown: 0, Excepted: 0, NotApplicable: 0}
	}
	for _, d := range list {
		switch d.State {
		case Pass:
			t.Pass++
		case Fail:
			t.Fail++
		default:
			t.Unknown++
		}
		for id, r := range d.Results {
			t.Checks[id][r.State]++
		}
		if d.BlockedUpdates > 0 {
			t.BlockedUpdates += d.BlockedUpdates
			t.WithBlocked++
		}
	}
	return t
}
