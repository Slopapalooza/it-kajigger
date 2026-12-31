package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Automatic agent updates.
//
// The server decides which version each device should run and says so with an `update` message: when the
// agent connects, every few minutes while it stays connected, and whenever a release, rollout, or policy
// changes. The agent does the work (download, verify, swap, restart, roll back) and reports what happened.
//
// What a device should run, in order:
//  1. A version a technician asked for with "update now" (ignores the policy, the window, and rollouts).
//  2. Nothing, when the policy turns automatic updates off.
//  3. The version the policy pins.
//  4. The newest release with an active rollout that includes the device (pilot ring or everyone).
// Cases 3 and 4 wait for the policy's update window and back off after failures.

// UpdatePolicy is the "agent_update" policy section. It is acted on by the server and never sent to agents.
type UpdatePolicy struct {
	Auto       *bool  `json:"auto"`        // automatic updates; default on
	PinVersion string `json:"pin_version"` // stay on exactly this version
	Window     struct {
		Enabled bool   `json:"enabled"`
		Days    []int  `json:"days"`  // 0 = Sunday; empty = every day
		Start   string `json:"start"` // "HH:MM", device local time
		End     string `json:"end"`   // may be earlier than start (a window across midnight)
	} `json:"window"`
}

func (p UpdatePolicy) auto() bool { return p.Auto == nil || *p.Auto }

func clock(s string, def int) int {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return def
	}
	return t.Hour()*60 + t.Minute()
}

// inWindow reports whether updates may start now. A window across midnight belongs to the day it starts on.
func (p UpdatePolicy) inWindow(now time.Time, loc *time.Location) bool {
	if !p.Window.Enabled {
		return true
	}
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	start, end := clock(p.Window.Start, 0), clock(p.Window.End, 24*60)
	minute := now.Hour()*60 + now.Minute()
	dayOK := func(d time.Weekday) bool {
		if len(p.Window.Days) == 0 {
			return true
		}
		for _, x := range p.Window.Days {
			if x == int(d) {
				return true
			}
		}
		return false
	}
	if start <= end {
		return minute >= start && minute < end && dayOK(now.Weekday())
	}
	if minute >= start {
		return dayOK(now.Weekday())
	}
	return minute < end && dayOK(now.AddDate(0, 0, -1).Weekday())
}

// parseVersion splits "1.2.3" or "1.2.3-rc1" into its numbers and prerelease tag.
func parseVersion(v string) (n [3]int, pre string, ok bool) {
	core := v
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core = v[:i]
		if v[i] == '-' {
			pre = v[i+1:]
			if j := strings.IndexByte(pre, '+'); j >= 0 {
				pre = pre[:j]
			}
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return n, "", false
	}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 {
			return n, "", false
		}
		n[i] = x
	}
	return n, pre, true
}

// cmpVersion orders versions: -1, 0, or 1. A prerelease sorts before its release. Unparseable versions sort
// first and compare as text among themselves.
func cmpVersion(a, b string) int {
	an, ap, aok := parseVersion(a)
	bn, bp, bok := parseVersion(b)
	switch {
	case !aok && !bok:
		return strings.Compare(a, b)
	case !aok:
		return -1
	case !bok:
		return 1
	}
	for i := range an {
		if an[i] != bn[i] {
			if an[i] < bn[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return cmpPrerelease(ap, bp)
}

// cmpPrerelease orders pre-release tags the semver way: dot-separated identifiers compared one by one, numeric
// ones as numbers (so rc.10 is newer than rc.9) and below alphanumeric ones, and a longer tag above its own prefix.
func cmpPrerelease(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		xn, xerr := strconv.ParseUint(x, 10, 64)
		yn, yerr := strconv.ParseUint(y, 10, 64)
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// updateBackoff is how long to wait before offering a version again after it failed n times.
func updateBackoff(failures int) time.Duration {
	steps := []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour}
	if failures < 1 {
		failures = 1
	}
	if failures > len(steps) {
		failures = len(steps)
	}
	return steps[failures-1]
}

const (
	// maxUpdateFailures is when the server stops offering a version to a device by itself.
	maxUpdateFailures = 5
	// maxUnansweredOffers is how often a version is offered to a device that never starts on it before
	// the attempt counts as failed. A device is offered it when it connects and then every updateOfferStands.
	maxUnansweredOffers = 36
	// updateOfferStands is how long an offer stands on a connection before it is repeated, unless the device
	// reports a failure earlier. An agent that is waiting for running jobs gives up by itself after an hour.
	updateOfferStands = time.Hour
	// updateStartedGrace is how long a started update may take before it counts as failed.
	updateStartedGrace = 20 * time.Minute
	// updateCheckEvery is how often a connected device is reconsidered.
	updateCheckEvery = 5 * time.Minute
	// updateSettle is how long nothing is offered to a device after an update restarted its agent. The
	// restart helper of that update is still watching then: it takes a stopping service for a version that
	// did not stay up and puts the previous files back, so a second update in that time ends with the wrong
	// files in place. Agents hold back by themselves for 90 seconds after connecting (since 0.1.18).
	updateSettle = 2 * time.Minute
)

// pilotBucket places a device in one of 100 buckets for a rollout. The rollout id is part of the hash so the
// same devices are not the pilot ring every time.
func pilotBucket(deviceID, rolloutID int64) int {
	h := fnv.New32a()
	fmt.Fprintf(h, "%d:%d", rolloutID, deviceID)
	return int(h.Sum32() % 100)
}

type rollout struct {
	ID           int64
	Version      string
	Stage        string
	PilotGroupID *int64
	PilotPercent int
}

// inPilot reports whether a device belongs to a rollout's pilot ring: the percentage, the group, or both.
func (m *module) inPilot(ctx context.Context, deviceID int64, ro rollout) bool {
	if ro.PilotPercent > 0 && pilotBucket(deviceID, ro.ID) < ro.PilotPercent {
		return true
	}
	if ro.PilotGroupID == nil {
		return false
	}
	where, args, err := m.deviceWhere(ctx, url.Values{"group_id": {strconv.FormatInt(*ro.PilotGroupID, 10)}})
	if err != nil {
		return false
	}
	args = append(args, deviceID)
	var ok bool
	_ = m.a.DB.QueryRow(ctx, "select exists (select 1 from devices d where "+where+" and d.id = $"+strconv.Itoa(len(args))+")", args...).Scan(&ok)
	return ok
}

// updateDecision is what the server concluded for one device.
type updateDecision struct {
	Current string `json:"current_version"`
	Target  string `json:"target_version"` // empty when there is nothing to move to
	Source  string `json:"source"`         // rollout | pin | manual
	// State: current (nothing to do), offer (send it now), waiting (later), off (automatic updates are off),
	// blocked (needs a person).
	State     string `json:"state"`
	Reason    string `json:"reason"`
	downgrade bool
	os, arch  string
}

// updateOffer is an `update` message a connection was sent.
type updateOffer struct {
	version string
	at      time.Time
}

// openOffer returns the offer a connected device may still be working on, or nil: sent on its current connection less
// than updateOfferStands ago, and not reported as failed since. Nothing else is offered meanwhile, whatever the version:
// an agent handles one update at a time, and agents before 0.1.53 answer the third offer they get during an update by
// starting a second update that writes to the same files.
func (m *module) openOffer(ctx context.Context, deviceID int64) (*updateOffer, error) {
	c := m.hub.get(deviceID)
	if c == nil {
		return nil, nil
	}
	o := c.offer.Load()
	if o == nil || time.Since(o.at) >= updateOfferStands {
		return nil, nil
	}
	var open bool
	if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from agent_update_attempts where device_id = $1 and version = $2
		and status in ('offered', 'started'))`, deviceID, o.version).Scan(&open); err != nil || !open {
		return nil, err
	}
	return o, nil
}

type updateDevice struct {
	Approval, OS, Arch, Version string
	Timezone, Requested         *string
	UTCOffset                   *int // minutes east of UTC, as the agent reported it
}

// newestRelease returns the highest active agent version for a platform ("" when none is published). A build
// whose rollout halted itself does not count: the fleet has shown that it should not be installed.
func (m *module) newestRelease(ctx context.Context, os, arch string) string {
	rows, err := m.a.DB.Query(ctx, `select a.version from agent_releases a where a.component = 'agent' and a.active and a.os = $1 and a.arch = $2
		and not exists (select 1 from agent_rollouts r where r.version = a.version and r.os = a.os and r.arch = a.arch and r.state = 'halted')`, os, arch)
	if err != nil {
		return ""
	}
	defer rows.Close()
	best := ""
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil && (best == "" || cmpVersion(v, best) > 0) {
			best = v
		}
	}
	return best
}

func (m *module) releaseExists(ctx context.Context, version, os, arch string) bool {
	var ok bool
	_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from agent_releases where component = 'agent' and active and version = $1 and os = $2 and arch = $3)`,
		version, os, arch).Scan(&ok)
	return ok
}

// rolloutTarget finds the newest version above current whose rollout includes the device.
func (m *module) rolloutTarget(ctx context.Context, deviceID int64, d updateDevice) (string, string) {
	rows, err := m.a.DB.Query(ctx, `select r.id, r.version, r.stage, r.pilot_group_id, r.pilot_percent, r.state
		from agent_rollouts r join agent_releases a on a.version = r.version and a.os = r.os and a.arch = r.arch and a.component = 'agent' and a.active
		where r.os = $1 and r.arch = $2`, d.OS, d.Arch)
	if err != nil {
		return "", ""
	}
	var all []rollout
	states := map[int64]string{}
	for rows.Next() {
		var ro rollout
		var state string
		if rows.Scan(&ro.ID, &ro.Version, &ro.Stage, &ro.PilotGroupID, &ro.PilotPercent, &state) == nil {
			all = append(all, ro)
			states[ro.ID] = state
		}
	}
	rows.Close()
	best, note := "", ""
	for _, ro := range all {
		if cmpVersion(ro.Version, d.Version) <= 0 || (best != "" && cmpVersion(ro.Version, best) <= 0) {
			continue
		}
		if states[ro.ID] != "active" {
			note = "the rollout of " + ro.Version + " is " + states[ro.ID]
			continue
		}
		if ro.Stage == "pilot" && !m.inPilot(ctx, deviceID, ro) {
			note = ro.Version + " is in its pilot stage and this device is not in the pilot ring"
			continue
		}
		best = ro.Version
	}
	if best != "" {
		note = ""
	}
	return best, note
}

// decideUpdate works out what a device should do about its agent version right now.
func (m *module) decideUpdate(ctx context.Context, deviceID int64) (updateDecision, error) {
	var d updateDevice
	err := m.a.DB.QueryRow(ctx, `select approval, os_family, coalesce(nullif(arch, ''), 'x86_64'), coalesce(agent_version, ''), timezone, agent_update_requested,
			-- Guarded like the scheduler's: a malformed offset from the agent must not make every decision fail.
			case when inventory -> 'system' ->> 'utc_offset_minutes' ~ '^-?[0-9]{1,4}$' then (inventory -> 'system' ->> 'utc_offset_minutes')::int end
		from devices where id = $1`, deviceID).Scan(&d.Approval, &d.OS, &d.Arch, &d.Version, &d.Timezone, &d.Requested, &d.UTCOffset)
	if err != nil {
		return updateDecision{}, err
	}
	dec := updateDecision{Current: d.Version, State: "current", os: d.OS, arch: d.Arch}
	if d.Approval != "approved" {
		dec.State, dec.Reason = "blocked", "the device is not approved"
		return dec, nil
	}
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return dec, err
	}
	pol := ep.Cfg.AgentUpdate

	switch {
	case d.Requested != nil && *d.Requested != "":
		dec.Source, dec.downgrade = "manual", true
		dec.Target = *d.Requested
		if dec.Target == "latest" {
			dec.Target = m.newestRelease(ctx, d.OS, d.Arch)
		}
		if dec.Target == "" || !m.releaseExists(ctx, dec.Target, d.OS, d.Arch) {
			dec.State, dec.Reason = "blocked", "the requested version is not published for this platform"
			return dec, nil
		}
	case !pol.auto():
		dec.State, dec.Reason = "off", "automatic updates are turned off by policy"
		return dec, nil
	case pol.PinVersion != "":
		dec.Source, dec.Target, dec.downgrade = "pin", pol.PinVersion, true
		if !m.releaseExists(ctx, dec.Target, d.OS, d.Arch) {
			dec.State, dec.Reason = "blocked", "the pinned version "+dec.Target+" is not published for this platform"
			return dec, nil
		}
	default:
		var note string
		dec.Source = "rollout"
		if dec.Target, note = m.rolloutTarget(ctx, deviceID, d); dec.Target == "" {
			dec.Source, dec.Reason = "", note
			return dec, nil
		}
	}
	if dec.Target == d.Version {
		dec.State, dec.Target = "current", ""
		return dec, nil
	}
	// Not even what a technician asked for is offered while the last update is settling (see updateSettle).
	var settling bool
	_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from agent_update_attempts where device_id = $1
		and status in ('succeeded', 'rolled_back') and finished_at > now() - make_interval(secs => $2))`,
		deviceID, updateSettle.Seconds()).Scan(&settling)
	if settling {
		dec.State, dec.Reason = "waiting", "the device has just updated; the next update is offered two minutes after the last one"
		return dec, nil
	}
	if m.bundling.Load() {
		dec.State, dec.Reason = "waiting", "the server is still adding the builds that came with its own update; the update is offered when they are all in"
		return dec, nil
	}

	var status string
	var failures int
	var startedAt, nextOffer *time.Time
	err = m.a.DB.QueryRow(ctx, `select status, failures, started_at, next_offer_at from agent_update_attempts where device_id = $1 and version = $2`,
		deviceID, dec.Target).Scan(&status, &failures, &startedAt, &nextOffer)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return dec, err
	}
	if status == "started" && startedAt != nil && time.Since(*startedAt) < updateStartedGrace {
		dec.State, dec.Reason = "waiting", "the update is in progress"
		return dec, nil
	}
	if o, err := m.openOffer(ctx, deviceID); err != nil {
		return dec, err
	} else if o != nil {
		at := o.at.UTC().Format("Jan 2 15:04 UTC")
		dec.State, dec.Reason = "waiting", "offered "+at+"; the device is downloading it or waiting for running jobs to finish"
		if o.version != dec.Target {
			dec.Reason = "the device is still working on " + o.version + ", offered " + at
		}
		return dec, nil
	}
	if dec.Source != "manual" {
		if failures >= maxUpdateFailures {
			dec.State, dec.Reason = "blocked", fmt.Sprintf("the update failed %d times; use Update now to try again", failures)
			return dec, nil
		}
		if nextOffer != nil && time.Now().Before(*nextOffer) {
			dec.State, dec.Reason = "waiting", "retrying after "+nextOffer.UTC().Format("Jan 2 15:04 UTC")+" because the last attempt failed"
			return dec, nil
		}
		// Windows reports zone names this server may not know; the reported UTC offset is the fallback,
		// as for scheduled jobs.
		loc := deviceLocation(d.Timezone)
		if loc == time.UTC && d.UTCOffset != nil && *d.UTCOffset != 0 {
			loc = time.FixedZone("device", *d.UTCOffset*60)
		}
		if !pol.inWindow(time.Now(), loc) {
			dec.State, dec.Reason = "waiting", "waiting for the update window ("+pol.Window.Start+" to "+pol.Window.End+", device time)"
			return dec, nil
		}
	}
	dec.State = "offer"
	return dec, nil
}

// considerUpdate offers an update to a connected device when it is due. It reports whether one was sent.
func (m *module) considerUpdate(ctx context.Context, c *agentConn) bool {
	if c == nil || !c.approved || c.safeMode {
		return false
	}
	c.updateCheck.Store(time.Now().Unix())
	// Several changes at once have the device considered several times side by side; the first one's offer must be
	// recorded before the next one decides.
	c.offerMu.Lock()
	defer c.offerMu.Unlock()
	dec, err := m.decideUpdate(ctx, c.deviceID)
	if err != nil {
		slog.Warn("decide agent update", "device", c.deviceID, "err", err)
		return false
	}
	if dec.State != "offer" {
		return false
	}
	var sha string
	var signed bool
	if err := m.a.DB.QueryRow(ctx, `select sha256, coalesce(signature->>'signed' = 'true', false) from agent_releases
		where component = 'agent' and active and version = $1 and os = $2 and arch = $3`,
		dec.Target, dec.os, dec.arch).Scan(&sha, &signed); err != nil {
		return false
	}
	// The download endpoints serve the newest build unless a version is named.
	q := fmt.Sprintf("?os=%s&arch=%s&version=%s", dec.os, dec.arch, url.QueryEscape(dec.Target))
	frame := map[string]any{"type": "update", "version": dec.Target, "url": "/agent/v1/download/agent" + q, "sha256": sha,
		"allow_downgrade": dec.downgrade && cmpVersion(dec.Target, dec.Current) < 0}
	if signed {
		// The agent then also checks the file's signature against its publisher list (protocol section 10).
		frame["signed"] = true
	}
	var traySHA string
	var traySigned bool
	if m.a.DB.QueryRow(ctx, `select sha256, coalesce(signature->>'signed' = 'true', false) from agent_releases
		where component = 'tray' and active and version = $1 and os = $2 and arch = $3`,
		dec.Target, dec.os, dec.arch).Scan(&traySHA, &traySigned) == nil {
		frame["tray_url"], frame["tray_sha256"] = "/agent/v1/download/tray"+q, traySHA
		if traySigned {
			frame["tray_signed"] = true
		}
	}
	var first bool
	if err := m.a.DB.QueryRow(ctx, `insert into agent_update_attempts(device_id, version, from_version, source)
		values($1, $2, nullif($3, ''), $4)
		on conflict (device_id, version) do update set status = 'offered', source = excluded.source, from_version = excluded.from_version,
			offers = agent_update_attempts.offers + 1, offered_at = now(), started_at = null, finished_at = null, reason = null
		where agent_update_attempts.status <> 'started' or agent_update_attempts.started_at < now() - make_interval(secs => $5)
		returning (xmax = 0)`, c.deviceID, dec.Target, dec.Current, dec.Source, updateStartedGrace.Seconds()).Scan(&first); err != nil {
		// No row: the device reported "started" a moment ago, and that attempt stands.
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("record agent update offer", "device", c.deviceID, "err", err)
		}
		return false
	}
	// The agent must know the build's publisher before it verifies the download (protocol section 10).
	m.pushSigning(ctx, c)
	if !c.push(frame) {
		return false
	}
	c.offer.Store(&updateOffer{version: dec.Target, at: time.Now()})
	if first {
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "agent.update_offered",
			Message: fmt.Sprintf("Agent update to %s offered (%s)", dec.Target, map[string]string{"rollout": "rollout", "pin": "pinned by policy", "manual": "requested by a technician"}[dec.Source]),
			Data:    map[string]any{"version": dec.Target, "from": dec.Current, "source": dec.Source}})
	}
	return true
}

// considerUpdateSoon reconsiders a connected device when its last check is old enough (called on heartbeats).
func (m *module) considerUpdateSoon(ctx context.Context, c *agentConn) {
	if time.Since(time.Unix(c.updateCheck.Load(), 0)) >= updateCheckEvery {
		m.considerUpdate(ctx, c)
	}
}

// offerUpdatesToAll reconsiders every connected device after a release, rollout, or policy change. Offers
// are spaced out so a large fleet does not download at the same moment.
func (m *module) offerUpdatesToAll() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		for _, c := range m.hub.all() {
			select {
			case <-c.done:
				continue
			default:
			}
			if m.considerUpdate(ctx, c) {
				time.Sleep(250 * time.Millisecond)
			}
		}
	}()
}

// noteAgentVersion records that a device runs a version: an open attempt for that version has succeeded.
func (m *module) noteAgentVersion(ctx context.Context, deviceID int64, version string) {
	if version == "" {
		return
	}
	var from *string
	err := m.a.DB.QueryRow(ctx, `update agent_update_attempts set status = 'succeeded', finished_at = now(), reason = null, next_offer_at = null,
			install_failed_at = null
		where device_id = $1 and version = $2 and status <> 'succeeded' returning from_version`, deviceID, version).Scan(&from)
	if err == nil {
		msg := "Agent updated to " + version
		if from != nil && *from != "" {
			msg = "Agent updated from " + *from + " to " + version
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "agent.update_succeeded", Severity: "success", Message: msg,
			Data: map[string]any{"version": version}})
		m.resolveAlert(ctx, deviceID, "agent_update", "The agent updated to "+version)
		m.dispatch(ctx, deviceID) // jobs that waited for the update
		m.recheckAfterSettle(deviceID)
	} else {
		// No update of ours brought this version, but it may have been installed by hand after updates failed.
		var from, failed string
		if m.a.DB.QueryRow(ctx, `select coalesce(x.from_version, ''), x.version from alerts a
				join agent_update_attempts x on x.device_id = a.device_id and x.version = a.data ->> 'version'
			where a.device_id = $1 and a.condition_key = 'agent_update' and a.status <> 'resolved'`, deviceID).Scan(&from, &failed) == nil &&
			movedOn(from, failed, version) {
			m.resolveAlert(ctx, deviceID, "agent_update", "The agent now runs "+version)
		}
	}
	// An "update now" request is done once the device runs what was asked for.
	var requested *string
	var os, arch string
	if err := m.a.DB.QueryRow(ctx, `select agent_update_requested, os_family, coalesce(nullif(arch, ''), 'x86_64') from devices where id = $1`,
		deviceID).Scan(&requested, &os, &arch); err != nil || requested == nil {
		return
	}
	if *requested == version || (*requested == "latest" && version == m.newestRelease(ctx, os, arch)) {
		_, _ = m.a.DB.Exec(ctx, `update devices set agent_update_requested = null where id = $1`, deviceID)
	}
}

// recheckAfterSettle looks at a device again when the pause after its last update (updateSettle) is over, so
// that whatever is due next (a technician's request, a newer rollout) does not wait for the regular check.
func (m *module) recheckAfterSettle(deviceID int64) {
	time.AfterFunc(updateSettle+5*time.Second, func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		m.considerUpdate(ctx, m.hub.get(deviceID))
	})
}

// How an agent's reason begins when the build never reached the device (download_verified in the agent's selfupdate.rs;
// every agent so far uses these texts). The tray helper is downloaded before anything is installed, too. Migration 0335
// has the same texts for the attempts from before it.
const trayDownloadFailure = "the tray helper could not be downloaded: "

var downloadFailures = []string{"the download could not be started", "the download was interrupted", "the download returned "}

// neverDownloaded reports whether an agent's reason says that it could not download the build. A file that arrived but
// was refused (hash, signature, version, size) is no such case, nor is any reason this does not know.
func neverDownloaded(reason string) bool {
	reason = strings.TrimPrefix(reason, trayDownloadFailure)
	return slices.ContainsFunc(downloadFailures, func(p string) bool { return strings.HasPrefix(reason, p) })
}

// recordUpdateFailure marks an attempt as failed or rolled back, schedules the retry, raises an alert when
// the device keeps failing, and stops the rollout when too many devices fail. A device that could not download the
// build is recorded and retried like any other, but does not count toward stopping the rollout.
func (m *module) recordUpdateFailure(ctx context.Context, deviceID int64, version, status, reason string) {
	if status != "rolled_back" {
		status = "failed"
	}
	reason = truncate(reason, 1000) // whole characters only, or the insert fails on invalid UTF-8
	var failures int
	var source string
	var counts bool
	// The retry delay follows the failure count after this one. An agent reports "started" once everything is
	// downloaded, so an attempt that started was not a failed download, whatever the reason says.
	err := m.a.DB.QueryRow(ctx, `update agent_update_attempts set status = $3, reason = $4, failures = failures + 1, finished_at = now(),
			install_failed_at = case when $5 and started_at is null then install_failed_at else now() end
		where device_id = $1 and version = $2 and status in ('offered', 'started') returning failures, source, install_failed_at is not null`,
		deviceID, version, status, nz(reason), status == "failed" && neverDownloaded(reason)).Scan(&failures, &source, &counts)
	if err != nil {
		return // no open attempt for that version: a stale or repeated report
	}
	_, _ = m.a.DB.Exec(ctx, `update agent_update_attempts set next_offer_at = $3 where device_id = $1 and version = $2`,
		deviceID, version, time.Now().Add(updateBackoff(failures)))
	// A technician's "update now" ends with the failure of what it asked for, not with a failure of some other
	// version (a rollout attempt that was still open, say).
	var requested *string
	var devOS, devArch string
	if err := m.a.DB.QueryRow(ctx, `select agent_update_requested, os_family, coalesce(nullif(arch, ''), 'x86_64') from devices where id = $1`,
		deviceID).Scan(&requested, &devOS, &devArch); err == nil && requested != nil &&
		(*requested == version || (*requested == "latest" && version == m.newestRelease(ctx, devOS, devArch))) {
		_, _ = m.a.DB.Exec(ctx, `update devices set agent_update_requested = null where id = $1`, deviceID)
	}

	what := "failed"
	if status == "rolled_back" {
		what = "was rolled back"
	}
	msg := fmt.Sprintf("Agent update to %s %s: %s", version, what, nonEmpty(reason, "no reason was reported"))
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "agent.update_" + status, Severity: "error", Message: msg,
		Data: map[string]any{"version": version, "failures": failures}})
	if status == "rolled_back" || failures >= 3 {
		sev := "moderate"
		if failures >= maxUpdateFailures {
			sev = "major"
		}
		data := map[string]any{"version": version, "failures": failures}
		if !m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "agent_update", Kind: "agent_update", Severity: sev,
			Title: "Agent update is failing", Message: msg, Notify: true, Data: data}) {
			// The alert from an earlier failure is still open. Keep it current, and raise it (with a
			// second notification) at the failure after which the server stops trying by itself.
			m.refreshUpdateAlert(ctx, deviceID, sev, msg, data, failures == maxUpdateFailures)
		}
	}
	if source == "rollout" && counts {
		m.checkRolloutHealth(ctx, deviceID, version)
	}
	// Jobs that waited for the update can go out now.
	m.dispatch(ctx, deviceID)
	if status == "rolled_back" {
		m.recheckAfterSettle(deviceID)
	}
}

// refreshUpdateAlert brings a device's open "agent update is failing" alert up to date: the latest reason and
// failure count, and a higher severity when that has risen. An acknowledged alert stays acknowledged.
func (m *module) refreshUpdateAlert(ctx context.Context, deviceID int64, severity, message string, data map[string]any, notify bool) {
	raw, _ := json.Marshal(data)
	var id, clientID int64
	var host, now string
	err := m.a.DB.QueryRow(ctx, `update alerts a set message = $3, data = $4::text::jsonb,
			severity = case when $5 > case a.severity when 'critical' then 4 when 'major' then 3 when 'moderate' then 2 when 'minor' then 1 else 0 end
				then $2 else a.severity end
		from devices d
		where d.id = a.device_id and a.device_id = $1 and a.condition_key = 'agent_update' and a.status <> 'resolved'
		returning a.id, coalesce(d.client_id, 0), coalesce(d.display_name, d.hostname), a.severity`,
		deviceID, severity, message, string(raw), severityRank[severity]).Scan(&id, &clientID, &host, &now)
	if err != nil || !notify {
		return
	}
	go m.notify(notification{Severity: now, Title: "Agent update is failing", Message: message, Device: host, ClientID: clientID, DeviceID: deviceID, AlertID: id})
}

// checkRolloutHealth halts a version's rollout once as many devices have failed as the rollout, or else the
// "agent_updates" setting, allows; never when the setting says that failures do not pause rollouts. A rollout is
// instance-wide, so one client's devices cannot halt it for everyone (review B-06): the failures must come from at
// least two clients, unless the rollout was offered to one client only, and devices enrolled after the rollout
// started do not count. Nor do devices that could not download the build (install_failed_at is null).
func (m *module) checkRolloutHealth(ctx context.Context, deviceID int64, version string) {
	pause, limit := m.failurePause(ctx)
	if !pause {
		return
	}
	var id int64
	var failed int
	err := m.a.DB.QueryRow(ctx, `
		with r0 as (select r.id, r.started_at, r.failures_since from agent_rollouts r, devices me
				where me.id = $1 and r.version = $2 and r.os = me.os_family and r.arch = coalesce(nullif(me.arch, ''), 'x86_64')),
			tried as (select a.status, a.install_failed_at, d.client_id, d.created_at from agent_update_attempts a join devices d on d.id = a.device_id,
				devices me where me.id = $1 and a.version = $2 and a.source = 'rollout'
				and d.os_family = me.os_family and coalesce(nullif(d.arch, ''), 'x86_64') = coalesce(nullif(me.arch, ''), 'x86_64')),
			f as (select count(*) as n, count(distinct t.client_id) as clients from tried t, r0
				where t.status in ('failed', 'rolled_back') and t.install_failed_at >= coalesce(r0.failures_since, '-infinity')
					and t.created_at < r0.started_at),
			o as (select count(distinct client_id) as clients from tried)
		update agent_rollouts r set state = 'halted', updated_at = now(),
			halted_reason = (select n from f) || case when (select n from f) = 1 then ' device' else ' devices' end || ' failed to update or rolled back'
		from r0, f, o
		where r.id = r0.id and r.state = 'active' and f.n >= coalesce(r.max_failures, $3) and (f.clients >= 2 or o.clients <= 1)
		returning r.id, f.n, coalesce(r.max_failures, $3)`, deviceID, version, limit).Scan(&id, &failed, &limit)
	if err != nil {
		return
	}
	devices := "devices"
	if failed == 1 {
		devices = "device"
	}
	msg := fmt.Sprintf("The rollout of agent %s stopped itself: %d %s failed to update or rolled back (limit %d). Devices already on %s stay on it.",
		version, failed, devices, limit, version)
	slog.Warn("agent rollout halted", "version", version, "failed", failed)
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "agent.rollout_halted", Severity: "error", Message: msg,
		Data: map[string]any{"rollout_id": id, "version": version}})
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "agent_rollout:" + version, Kind: "agent_update", Severity: "major",
		Title: "Agent rollout halted", Message: msg, Notify: true, Data: map[string]any{"rollout_id": id, "version": version}})
}

// resolveRolloutAlerts closes the "rollout halted" alerts of a version once a person has dealt with the halt
// (resumed the rollout or removed it).
func (m *module) resolveRolloutAlerts(ctx context.Context, version, note string) {
	key := "agent_rollout:" + version
	rows, err := m.a.DB.Query(ctx, `select device_id from alerts where condition_key = $1 and status <> 'resolved' and device_id is not null`, key)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		m.resolveAlert(ctx, id, key, note)
	}
}

// onAgentUpdateEvent handles the agent's `agent_update` events: started, deferred, failed, rolled_back.
func (m *module) onAgentUpdateEvent(ctx context.Context, c *agentConn, data map[string]any, message string) error {
	version, _ := data["version"].(string)
	state, _ := data["state"].(string)
	reason, _ := data["reason"].(string)
	if version == "" {
		return nil
	}
	switch state {
	case "started":
		_, err := m.a.DB.Exec(ctx, `update agent_update_attempts set status = 'started', started_at = now(), reason = null
			where device_id = $1 and version = $2 and status = 'offered'`, c.deviceID, version)
		return err
	case "deferred":
		_, err := m.a.DB.Exec(ctx, `update agent_update_attempts set reason = $3 where device_id = $1 and version = $2 and status = 'offered'`,
			c.deviceID, version, nz(nonEmpty(reason, message)))
		return err
	case "failed", "rolled_back":
		m.recordUpdateFailure(ctx, c.deviceID, version, state, nonEmpty(reason, message))
	}
	return nil
}

// updateInFlight reports whether a device is in the middle of replacing its agent, when new jobs should wait.
func (m *module) updateInFlight(ctx context.Context, deviceID int64) bool {
	var busy bool
	_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from agent_update_attempts where device_id = $1 and status = 'started'
		and started_at > now() - interval '5 minutes')`, deviceID).Scan(&busy)
	return busy
}

// sweepUpdates runs every minute: updates that never reported back, automatic promotion, and rollouts whose
// release is gone.
func (m *module) sweepUpdates(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select a.device_id, a.version, d.online from agent_update_attempts a join devices d on d.id = a.device_id
		where a.status = 'started' and a.started_at < now() - make_interval(secs => $1) and coalesce(d.agent_version, '') <> a.version
		limit 200`, updateStartedGrace.Seconds())
	if err == nil {
		type lost struct {
			id      int64
			version string
			online  bool
		}
		var all []lost
		for rows.Next() {
			var l lost
			if rows.Scan(&l.id, &l.version, &l.online) == nil {
				all = append(all, l)
			}
		}
		rows.Close()
		for _, l := range all {
			reason := "the device has not come back since it started updating"
			if l.online {
				reason = "the device is still on its old version and did not say why"
			}
			m.recordUpdateFailure(ctx, l.id, l.version, "failed", reason)
		}
	}

	// A device that keeps being offered a version and never starts on it (an agent too old to report why,
	// or one that cannot download) fails like any other, so the retry delays and the failure limit apply.
	stuck, err := m.a.DB.Query(ctx, `select device_id, version, offers from agent_update_attempts
		where status = 'offered' and offers >= $1 limit 200`, maxUnansweredOffers)
	if err == nil {
		type attempt struct {
			id      int64
			version string
			offers  int
		}
		var all []attempt
		for stuck.Next() {
			var a attempt
			if stuck.Scan(&a.id, &a.version, &a.offers) == nil {
				all = append(all, a)
			}
		}
		stuck.Close()
		for _, a := range all {
			m.recordUpdateFailure(ctx, a.id, a.version, "failed",
				fmt.Sprintf("the device was offered the update %d times and never started it", a.offers))
			_, _ = m.a.DB.Exec(ctx, `update agent_update_attempts set offers = 0 where device_id = $1 and version = $2`, a.id, a.version)
		}
	}

	// Promote a pilot that has run long enough with at least one success and, unless the settings say that failures do
	// not pause a rollout, no failures. Devices that could not download the build do not hold it back.
	pause, _ := m.failurePause(ctx)
	prow, err := m.a.DB.Query(ctx, `update agent_rollouts r set stage = 'all', promoted_at = now(), updated_at = now()
		where r.stage = 'pilot' and r.state = 'active' and r.auto_promote_hours is not null
			and r.started_at < now() - make_interval(hours => r.auto_promote_hours)
			and exists (select 1 from agent_update_attempts a join devices d on d.id = a.device_id
				where a.version = r.version and a.source = 'rollout' and a.status = 'succeeded'
					and d.os_family = r.os and coalesce(nullif(d.arch, ''), 'x86_64') = r.arch)
			and (not $1::boolean or not exists (select 1 from agent_update_attempts a join devices d on d.id = a.device_id
				where a.version = r.version and a.source = 'rollout' and a.status in ('failed', 'rolled_back')
					and d.os_family = r.os and coalesce(nullif(d.arch, ''), 'x86_64') = r.arch and a.install_failed_at >= r.failures_since))
		returning r.version`, pause)
	if err == nil {
		promoted, ended := false, "finished without a failed install"
		if !pause {
			ended = "is over"
		}
		for prow.Next() {
			var v string
			if prow.Scan(&v) == nil {
				promoted = true
				m.a.LogActivity(ctx, app.Activity{Kind: "agent.rollout_promoted", Severity: "success",
					Message: "The pilot of agent " + v + " " + ended + "; it is now offered to every device"})
			}
		}
		prow.Close()
		if promoted {
			m.offerUpdatesToAll()
		}
	}
	_, _ = m.a.DB.Exec(ctx, `delete from agent_rollouts r where not exists (select 1 from agent_releases a
		where a.version = r.version and a.os = r.os and a.arch = r.arch and a.component = 'agent')`)
}

// ---------------------------------------------------------------- device view and "update now"

// deviceUpdateState is the agent_update object on a device: what the server intends and the latest attempt.
func (m *module) deviceUpdateState(ctx context.Context, deviceID int64) map[string]any {
	dec, err := m.decideUpdate(ctx, deviceID)
	if err != nil {
		return nil
	}
	out := map[string]any{"current_version": dec.Current, "target_version": nz(dec.Target), "source": nz(dec.Source),
		"state": dec.State, "reason": nz(dec.Reason), "newest_version": nz(m.newestRelease(ctx, dec.os, dec.arch))}
	if dec.State == "offer" {
		// Shown to a person, "offer" reads as pending: it is sent at the next check while the device is connected.
		out["state"] = "pending"
		if !m.hub.online(deviceID) {
			out["reason"] = "the device is offline; the update is offered when it reconnects"
		}
	}
	if ep, err := m.cachedPolicy(ctx, deviceID); err == nil {
		p := ep.Cfg.AgentUpdate
		out["policy"] = map[string]any{"auto": p.auto(), "pin_version": nz(p.PinVersion), "window": p.Window}
	}
	if row, err := m.a.QueryMap(ctx, `select version, from_version, source, status, reason, offers, failures, offered_at, started_at, finished_at, next_offer_at
		from agent_update_attempts where device_id = $1 order by greatest(offered_at, coalesce(finished_at, offered_at)) desc limit 1`, deviceID); err == nil {
		out["last_attempt"] = row
	}
	var requested *string
	_ = m.a.DB.QueryRow(ctx, `select agent_update_requested from devices where id = $1`, deviceID).Scan(&requested)
	out["requested"] = requested
	return out
}

// requestUpdate is "update now": remember what was asked for and offer it at once when the device is connected.
func (m *module) requestUpdate(ctx context.Context, r *http.Request, deviceID int64, version string) (map[string]any, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		version = "latest"
	}
	if version != "latest" && !versionRe.MatchString(version) {
		return nil, httpx.BadRequest("version must look like 1.2.3, or be left out for the newest build")
	}
	dev, err := m.deviceBrief(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	var os, arch, current string
	if err := m.a.DB.QueryRow(ctx, `select os_family, coalesce(nullif(arch, ''), 'x86_64'), coalesce(agent_version, '') from devices where id = $1`,
		deviceID).Scan(&os, &arch, &current); err != nil {
		return nil, err
	}
	target := version
	if target == "latest" {
		target = m.newestRelease(ctx, os, arch)
	}
	if target == "" || !m.releaseExists(ctx, target, os, arch) {
		return nil, httpx.Conflict("that agent version is not published for this device's platform")
	}
	if target == current {
		return map[string]any{"requested": nil, "offered": false, "reason": "the device already runs " + current}, nil
	}
	if _, err := m.a.DB.Exec(ctx, `update devices set agent_update_requested = $2 where id = $1`, deviceID, version); err != nil {
		return nil, err
	}
	// A fresh request clears the failure count that would otherwise hold the update back.
	_, _ = m.a.DB.Exec(ctx, `update agent_update_attempts set next_offer_at = null, failures = 0 where device_id = $1 and version = $2`, deviceID, target)
	m.a.Audit(r, "update_agent", "device", deviceID, dev.ClientID, dev.Name+": agent update to "+target+" requested")
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, UserID: auth.From(ctx).ID, Kind: "agent.update_requested",
		Message: "Agent update to " + target + " requested"})
	offered := m.considerUpdate(ctx, m.hub.get(deviceID))
	out := map[string]any{"requested": version, "target_version": target, "offered": offered}
	if !offered {
		out["reason"] = "the device is not connected; the update is offered when it reconnects"
		if c := m.hub.get(deviceID); c != nil && c.safeMode {
			out["reason"] = "the agent runs in safe mode and does not update itself"
		} else if c != nil {
			if dec, err := m.decideUpdate(ctx, deviceID); err == nil && dec.State == "waiting" {
				out["reason"] = dec.Reason
			}
		}
	}
	return out, nil
}

// POST /rmm/devices/{id}/update-agent {version?}
func (m *module) updateAgentNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Version string `json:"version"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	out, err := m.requestUpdate(r.Context(), r, id, in.Version)
	if err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// ---------------------------------------------------------------- rollouts

type rolloutInput struct {
	Version          string `json:"version"`
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	Stage            string `json:"stage"` // pilot | all
	PilotGroupID     *int64 `json:"pilot_group_id"`
	PilotPercent     *int   `json:"pilot_percent"`
	MaxFailures      *int   `json:"max_failures"` // nil: as the "agent_updates" setting says
	AutoPromoteHours *int   `json:"auto_promote_hours"`
}

// startRollout creates the rollout for a release, or restarts it with new settings.
// checkRollout validates a rollout's settings and returns its pilot percentage. It does not need the build, so an
// upload can check its rollout before storing anything.
func (m *module) checkRollout(ctx context.Context, in rolloutInput) (percent int, err error) {
	if in.PilotPercent != nil {
		percent = *in.PilotPercent
	}
	if in.MaxFailures != nil {
		if err := validMaxFailures(*in.MaxFailures); err != nil {
			return 0, err
		}
	}
	switch {
	case percent < 0 || percent > 100:
		return 0, httpx.BadRequest("the pilot percentage must be between 0 and 100")
	case in.AutoPromoteHours != nil && (*in.AutoPromoteHours < 1 || *in.AutoPromoteHours > 720):
		return 0, httpx.BadRequest("automatic promotion must be between 1 and 720 hours")
	case in.Stage != "all" && percent == 0 && in.PilotGroupID == nil:
		return 0, httpx.BadRequest("a pilot needs a device group, a percentage of devices, or both")
	}
	if in.PilotGroupID != nil {
		var ok bool
		if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from device_groups where id = $1)`, *in.PilotGroupID).Scan(&ok); err != nil || !ok {
			return 0, httpx.BadRequest("that device group does not exist")
		}
	}
	return percent, nil
}

func (m *module) startRollout(ctx context.Context, in rolloutInput, userID int64) (int64, error) {
	in.OS, in.Arch = nonEmpty(in.OS, "windows"), nonEmpty(in.Arch, "x86_64")
	if in.Stage != "all" {
		in.Stage = "pilot"
	}
	if !m.releaseExists(ctx, in.Version, in.OS, in.Arch) {
		return 0, httpx.BadRequest("publish the agent build for that version and platform first")
	}
	percent, err := m.checkRollout(ctx, in)
	if err != nil {
		return 0, err
	}
	var id int64
	err = m.a.DB.QueryRow(ctx, `insert into agent_rollouts(version, os, arch, stage, pilot_group_id, pilot_percent, max_failures, auto_promote_hours, created_by,
			promoted_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,nullif($9,0), case when $4 = 'all' then now() end)
		on conflict (version, os, arch) do update set stage = excluded.stage, state = 'active', halted_reason = null,
			pilot_group_id = excluded.pilot_group_id, pilot_percent = excluded.pilot_percent, max_failures = excluded.max_failures,
			auto_promote_hours = excluded.auto_promote_hours, started_at = now(), failures_since = now(), promoted_at = excluded.promoted_at, updated_at = now()
		returning id`, in.Version, in.OS, in.Arch, in.Stage, in.PilotGroupID, percent, in.MaxFailures, in.AutoPromoteHours, userID).Scan(&id)
	if err != nil {
		return 0, err
	}
	m.offerUpdatesToAll()
	return id, nil
}

const rolloutSelect = `select r.id, r.version, r.os, r.arch, r.stage, r.state, r.pilot_group_id, r.pilot_percent, r.max_failures, r.auto_promote_hours,
	r.halted_reason, r.started_at, r.promoted_at, r.created_at, r.updated_at,
	(select g.name from device_groups g where g.id = r.pilot_group_id) as pilot_group_name,
	(select u.name from users u where u.id = r.created_by) as created_by_name
	from agent_rollouts r`

// POST /rmm/agent-rollouts
func (m *module) createRollout(w http.ResponseWriter, r *http.Request) error {
	var in rolloutInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	id, err := m.startRollout(r.Context(), in, auth.From(r.Context()).ID)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "agent_rollout", id, 0, "Started the rollout of agent "+in.Version+" ("+nonEmpty(in.Stage, "pilot")+")")
	row, err := m.a.QueryMap(r.Context(), rolloutSelect+" where r.id = $1", id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// POST /rmm/agent-rollouts/{id}/{action}: pause | resume | promote
func (m *module) rolloutAction(action string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		var set, guard, refuse string
		switch action {
		case "pause":
			set, guard, refuse = "state = 'paused'", "state = 'active'", "only a running rollout can be paused"
		case "resume":
			// Failures before the resume were looked at by whoever resumed it; the failure limit counts afresh.
			set, guard, refuse = "state = 'active', halted_reason = null, failures_since = now()", "state in ('paused', 'halted')", "the rollout is already running"
		case "promote":
			set, guard, refuse = "stage = 'all', promoted_at = now()", "stage = 'pilot'", "the rollout already goes to every device"
		default:
			return httpx.NotFound("rollout action")
		}
		var version string
		err = m.a.DB.QueryRow(ctx, `update agent_rollouts set `+set+`, updated_at = now() where id = $1 and `+guard+` returning version`, id).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from agent_rollouts where id = $1)`, id).Scan(&exists)
			if !exists {
				return httpx.NotFound("rollout")
			}
			return httpx.Conflict(refuse)
		}
		if err != nil {
			return err
		}
		if action == "resume" {
			// Devices that failed get another try without waiting out their backoff.
			_, _ = m.a.DB.Exec(ctx, `update agent_update_attempts set next_offer_at = null where version = $1 and status in ('failed', 'rolled_back')
				and failures < $2`, version, maxUpdateFailures)
			m.resolveRolloutAlerts(ctx, version, "The rollout of agent "+version+" was resumed")
		}
		past := map[string]string{"pause": "Paused", "resume": "Resumed", "promote": "Promoted"}[action]
		m.a.Audit(r, action, "agent_rollout", id, 0, past+" the rollout of agent "+version)
		m.a.LogActivity(ctx, app.Activity{UserID: auth.From(ctx).ID, Kind: "agent.rollout_" + action, Message: past + " the rollout of agent " + version})
		if action != "pause" {
			m.offerUpdatesToAll()
		}
		row, err := m.a.QueryMap(ctx, rolloutSelect+" where r.id = $1", id)
		if err != nil {
			return err
		}
		httpx.OK(w, row)
		return nil
	}
}

// DELETE /rmm/agent-rollouts/{id}: stop offering the version. Devices that already updated stay on it.
func (m *module) deleteRollout(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var version string
	err = m.a.DB.QueryRow(r.Context(), `delete from agent_rollouts where id = $1 returning version`, id).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("rollout")
	}
	if err != nil {
		return err
	}
	m.resolveRolloutAlerts(r.Context(), version, "The rollout of agent "+version+" was removed")
	m.a.Audit(r, "delete", "agent_rollout", id, 0, "Removed the rollout of agent "+version)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// rolloutFromUpload starts a rollout from the fields of the release upload form: rollout = pilot | all
// ("1" is accepted for all, as older scripts send it).
// uploadRollout reads the rollout an upload asks for (rollout = pilot | all, with its settings) and validates it,
// or returns nil when the upload starts none. The upload calls it before storing the build, so a refused rollout
// never leaves a build published behind a "failed" answer.
func (m *module) uploadRollout(r *http.Request, version, osName, arch string) (*rolloutInput, error) {
	stage := r.FormValue("rollout")
	switch stage {
	case "1":
		stage = "all"
	case "pilot", "all":
	default:
		return nil, nil
	}
	in := rolloutInput{Version: version, OS: osName, Arch: arch, Stage: stage}
	num := func(name string) (*int, error) {
		s := strings.TrimSpace(r.FormValue(name))
		if s == "" {
			return nil, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, httpx.BadRequest(name + " must be a whole number")
		}
		return &n, nil
	}
	var err error
	if in.PilotPercent, err = num("pilot_percent"); err != nil {
		return nil, err
	}
	if in.MaxFailures, err = num("max_failures"); err != nil {
		return nil, err
	}
	if in.AutoPromoteHours, err = num("auto_promote_hours"); err != nil {
		return nil, err
	}
	if g, err := num("pilot_group_id"); err != nil {
		return nil, err
	} else if g != nil {
		v := int64(*g)
		in.PilotGroupID = &v
	}
	if _, err := m.checkRollout(r.Context(), in); err != nil {
		return nil, err
	}
	return &in, nil
}

// rolloutFromUpload starts the rollout uploadRollout read, once the build is stored.
func (m *module) rolloutFromUpload(r *http.Request, in *rolloutInput) (map[string]any, error) {
	if in == nil {
		return nil, nil
	}
	id, err := m.startRollout(r.Context(), *in, auth.From(r.Context()).ID)
	if err != nil {
		return nil, err
	}
	m.a.Audit(r, "create", "agent_rollout", id, 0, "Started the rollout of agent "+in.Version+" ("+in.Stage+") with the upload")
	return m.a.QueryMap(r.Context(), rolloutSelect+" where r.id = $1", id)
}

// ---------------------------------------------------------------- reporting

// GET /rmm/agent-updates/overview: releases with their rollout and progress, the version spread, and the
// devices that need attention.
func (m *module) updatesOverview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	// Builds are global; everything counted or listed about devices stays within the technician's clients.
	allowed := access.Clients(r)
	const scoped = `($1::bigint[] is null or d.client_id = any($1))`
	attempts := func(status string) string {
		return `(select count(*) from agent_update_attempts x join devices d on d.id = x.device_id
			where x.version = a.version and x.status = '` + status + `' and ` + scoped + `) as ` + status
	}
	releases, err := m.a.QueryMaps(ctx, `select a.id, a.version, a.os, a.arch, a.sha256, a.size, a.active, a.created_at,
			exists (select 1 from agent_releases t where t.component = 'tray' and t.active and t.version = a.version and t.os = a.os and t.arch = a.arch) as has_tray,
			(select count(*) from devices d where d.approval = 'approved' and d.os_family = a.os and d.agent_version = a.version and `+scoped+`) as devices_on,
			`+attempts("offered")+`, `+attempts("started")+`, `+attempts("succeeded")+`, `+attempts("failed")+`, `+attempts("rolled_back")+`,
			(select count(*) from agent_update_attempts x join devices d on d.id = x.device_id
				where x.version = a.version and `+neverDownloadedSQL+` and `+scoped+`) as never_downloaded,
			(select to_jsonb(q) from (`+rolloutSelect+` where r.version = a.version and r.os = a.os and r.arch = a.arch) q) as rollout
		from agent_releases a where a.component = 'agent' order by a.created_at desc`, allowed)
	if err != nil {
		return err
	}
	// Newest first by version, not by upload time.
	for i := 1; i < len(releases); i++ {
		for j := i; j > 0; j-- {
			a, _ := releases[j]["version"].(string)
			b, _ := releases[j-1]["version"].(string)
			if cmpVersion(a, b) <= 0 {
				break
			}
			releases[j], releases[j-1] = releases[j-1], releases[j]
		}
	}
	markSuperseded(releases)
	// Device counts and failures cover only the clients the technician works with.
	clients := access.Clients(r)
	versions, err := m.a.QueryMaps(ctx, `select coalesce(nullif(d.agent_version, ''), 'unknown') as version, d.os_family as os, count(*) as devices,
			count(*) filter (where d.online) as online
		from devices d where d.approval = 'approved' and ($1::bigint[] is null or d.client_id = any($1)) group by 1, 2 order by count(*) desc`, clients)
	if err != nil {
		return err
	}
	attention, err := m.updatesNeedingAttention(ctx, clients)
	if err != nil {
		return err
	}
	var total, auto int64
	_ = m.a.DB.QueryRow(ctx, `select count(*) from devices d where approval = 'approved' and ($1::bigint[] is null or d.client_id = any($1))`, clients).Scan(&total)
	_ = m.a.DB.QueryRow(ctx, `select count(*) from devices d where approval = 'approved' and agent_update_requested is not null
		and ($1::bigint[] is null or d.client_id = any($1))`, clients).Scan(&auto)
	httpx.OK(w, map[string]any{"releases": releases, "versions": versions, "attention": attention, "devices": total, "requested": auto})
	return nil
}

// movedOn reports whether a device whose update from one version to another failed has got past that failure: it runs
// the version by now, or one newer than both. A failed step back to an older version is not settled by the device still
// running the newer one.
func movedOn(from, version, current string) bool {
	return current != "" && (current == version || cmpVersion(current, version) > 0 && cmpVersion(current, from) > 0)
}

// maxAttention is how many failed attempts the overview lists.
const maxAttention = 50

// updatesNeedingAttention lists the latest failed and rolled-back attempts, without those the device has moved on from.
// clients limits it to the devices of those clients; nil means every client.
func (m *module) updatesNeedingAttention(ctx context.Context, clients []int64) ([]map[string]any, error) {
	// Versions are compared here, not in SQL, so read little of each attempt until it is known which ones count.
	rows, err := m.a.DB.Query(ctx, `select x.id, coalesce(x.from_version, ''), x.version, coalesce(d.agent_version, '')
		from agent_update_attempts x join devices d on d.id = x.device_id
		where x.status in ('failed', 'rolled_back') and x.version is distinct from d.agent_version
			and ($1::bigint[] is null or d.client_id = any($1))
		order by x.finished_at desc nulls last, x.id desc`, clients)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for len(ids) < maxAttention && rows.Next() {
		var id int64
		var from, version, current string
		if err := rows.Scan(&id, &from, &version, &current); err != nil {
			return nil, err
		}
		if !movedOn(from, version, current) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items, err := m.a.QueryMaps(ctx, attemptSelect+` where x.id = any($1) order by x.finished_at desc nulls last, x.id desc`, ids)
	markMovedOn(items)
	return items, err
}

// markMovedOn sets moved_on on attempt rows: the attempt failed, and the device has got past that since.
func markMovedOn(items []map[string]any) {
	for _, it := range items {
		status, _ := it["status"].(string)
		from, _ := it["from_version"].(string)
		version, _ := it["version"].(string)
		current, _ := it["agent_version"].(string)
		it["moved_on"] = (status == "failed" || status == "rolled_back") && movedOn(from, version, current)
	}
}

// neverDownloadedSQL is true for an attempt x that failed because the device could not download the build, unless an
// earlier try got further: such a device does not count toward pausing the rollout.
const neverDownloadedSQL = `(x.status = 'failed' and x.install_failed_at is null)`

const attemptSelect = `select x.id, x.device_id, x.version, x.from_version, x.source, x.status, x.reason, x.offers, x.failures,
	x.offered_at, x.started_at, x.finished_at, x.next_offer_at, ` + neverDownloadedSQL + ` as never_downloaded,
	coalesce(d.display_name, d.hostname) as device_name, d.client_id, d.online, d.agent_version,
	(select c.name from clients c where c.id = d.client_id) as client_name
	from agent_update_attempts x join devices d on d.id = x.device_id`

// GET /rmm/agent-updates?version=&status=&device_id=&client_id=: what happened on each device.
func (m *module) listUpdateAttempts(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v := q.Get("version"); v != "" {
		add("x.version = ?", v)
	}
	if v := q.Get("status"); v != "" {
		add("x.status = any(string_to_array(?, ','))", v)
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("x.device_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	cond := " where " + strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from agent_update_attempts x join devices d on d.id = x.device_id`+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), attemptSelect+cond+" order by greatest(x.offered_at, coalesce(x.finished_at, x.offered_at)) desc limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	markMovedOn(items)
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// mountUpdates registers the technician routes for agent updates.
func (m *module) mountUpdates(r, admin chi.Router) {
	h := httpx.H
	r.Get("/agent-updates/overview", h(m.updatesOverview))
	r.Get("/agent-updates", h(m.listUpdateAttempts))
	r.Get("/agent-updates/devices", h(m.listDevicesOnVersion))
	r.Get("/agent-updates/settings", h(m.getAgentUpdateSettings))
	admin.Put("/rmm/agent-updates/settings", h(m.putAgentUpdateSettings))
	r.Post("/devices/{id}/update-agent", h(m.updateAgentNow))
	admin.Post("/rmm/agent-rollouts", h(m.createRollout))
	admin.Delete("/rmm/agent-rollouts/{id}", h(m.deleteRollout))
	for _, action := range []string{"pause", "resume", "promote"} {
		admin.Post("/rmm/agent-rollouts/{id}/"+action, h(m.rolloutAction(action)))
	}
}

// validUpdatePolicy checks the agent_update section of a policy or device override before it is saved.
func validUpdatePolicy(raw any) error {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var p UpdatePolicy
	if err := json.Unmarshal(b, &p); err != nil {
		return httpx.BadRequest("the agent update settings have an invalid shape")
	}
	if p.PinVersion != "" && !versionRe.MatchString(p.PinVersion) {
		return httpx.BadRequest("the pinned agent version must look like 1.2.3")
	}
	for _, s := range []string{p.Window.Start, p.Window.End} {
		if s == "" {
			continue
		}
		if _, err := time.Parse("15:04", s); err != nil {
			return httpx.BadRequest("update window times must look like 01:30")
		}
	}
	for _, d := range p.Window.Days {
		if d < 0 || d > 6 {
			return httpx.BadRequest("update window days are 0 (Sunday) to 6 (Saturday)")
		}
	}
	if p.Window.Enabled && clock(p.Window.Start, 0) == clock(p.Window.End, 24*60) {
		return httpx.BadRequest("the update window needs different start and end times")
	}
	return nil
}
