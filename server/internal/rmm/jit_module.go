package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The JIT admin module (docs/jit-admin.md D1, D20, section 4.1) is programs the agent installs as one build: the
// broker (which installs the rest), the per-session user interface, the Credential Provider DLL, and from module
// version 0.1.26 the elevation provider DLL (docs/agent-protocol.md section 14.5). They are published like agent
// builds and offered to devices through the policy's "jit" key. The JIT feature itself (requests, grants, policy
// bundles) lives in internal/jit; this file only gets the module onto devices.

// jitComponents are the module's release components, in the order the agent installs them. A build before
// jitElevprovSince has only the first three (jitComponentsFor).
var jitComponents = []string{"jit_broker", "jit_ui", "jit_credprov", "jit_elevprov"}

// jitDLLs are the components that are DLLs, named as messages call them.
var jitDLLs = map[string]string{"jit_credprov": "the Credential Provider", "jit_elevprov": "the elevation provider"}

const (
	// jitElevprovSince is the first module version that ships the elevation provider (jit_elevprov): from it a build
	// is complete only with all four programs; earlier versions stay complete with three.
	jitElevprovSince = "0.1.26"
	// jitElevprovAgent is the first agent version that installs the elevation provider. An older agent is offered
	// only builds before jitElevprovSince, so it keeps the module it has until it is updated itself.
	jitElevprovAgent = "0.1.26"
)

// atLeastRelease reports whether version is release (major.minor.patch) or later, its prereleases included: a
// release candidate of 0.1.26 already has what 0.1.26 has. An unreadable or empty version is not.
func atLeastRelease(version, release string) bool {
	n, _, ok := parseVersion(version)
	return ok && cmpVersion(fmt.Sprintf("%d.%d.%d", n[0], n[1], n[2]), release) >= 0
}

// jitHasElevprov reports whether a module build of version includes the elevation provider.
func jitHasElevprov(version string) bool { return atLeastRelease(version, jitElevprovSince) }

// jitComponentsFor returns the programs a complete build of version has, in installation order.
func jitComponentsFor(version string) []string {
	if jitHasElevprov(version) {
		return jitComponents
	}
	return jitComponents[:3]
}

// jitAgentTakesElevprov reports whether an agent of agentVersion installs builds with the elevation provider.
func jitAgentTakesElevprov(agentVersion string) bool {
	return atLeastRelease(agentVersion, jitElevprovAgent)
}

func isJitComponent(c string) bool {
	for _, j := range jitComponents {
		if c == j {
			return true
		}
	}
	return false
}

// jitPolicy is the policy's jit section: off unless the policy turns it on.
type jitPolicy struct {
	Enabled bool `json:"enabled"`
	QRLogin bool `json:"qr_login"` // QR technician sign-in: the module registers its Credential Provider
	// NativeUAC turns the native route on (docs/jit-admin.md D27, default off): install and repair add --native-uac, and
	// the installer registers the elevation provider only when the broker finds the route certified on the device.
	NativeUAC bool `json:"native_uac"`
}

// jitPart is one program of a published build.
type jitPart struct {
	SHA256 string
	Signed bool
}

// jitBuild is a complete published build: all programs of one version for one platform (jitComponentsFor).
type jitBuild struct {
	Version string
	Parts   map[string]jitPart // component -> program
	// Withdrawn is true when a newer complete build was ever published for the platform (jit_release_history) or a
	// newer program is no longer active: this one is then a deliberate step back, and agents are told they may
	// downgrade to it.
	Withdrawn bool
}

// jitOffers are the builds offered per platform ("os/arch"; a missing key means none): newest is the newest complete
// build, for agents that install the elevation provider, and legacy the newest complete build before
// jitElevprovSince, for older agents.
type jitOffers struct {
	newest, legacy map[string]*jitBuild
}

// forAgent is the build offered on platform to an agent of agentVersion; nil when there is none.
func (o *jitOffers) forAgent(platform, agentVersion string) *jitBuild {
	if o == nil {
		return nil
	}
	if jitAgentTakesElevprov(agentVersion) {
		return o.newest[platform]
	}
	return o.legacy[platform]
}

// jitBuildState caches the offered builds briefly: they are consulted for every policy a device is sent. last
// stands in when the database cannot be read, so a passing database problem does not take the build away from
// devices (they would then report an error instead of keeping their module current).
type jitBuildState struct {
	mu     sync.Mutex
	offers *jitOffers // nil when not read yet, or when the builds changed
	at     time.Time
	last   *jitOffers
}

const jitBuildTTL = time.Minute

var jitBuilds jitBuildState

// jitBuildsChanged makes connected agents pick up a new, re-signed, or deleted module build: the build is part of
// the policy they are sent, so its version changes with it.
func (m *module) jitBuildsChanged() {
	jitBuilds.mu.Lock()
	jitBuilds.offers = nil
	jitBuilds.mu.Unlock()
	m.policies.clear()
	m.refreshPolicies()
}

// newestJitBuilds reads every module release and picks, per platform, the newest version for which all programs
// are published and active, for agents that install the elevation provider and for older ones.
func (m *module) newestJitBuilds(ctx context.Context) (*jitOffers, error) {
	jitBuilds.mu.Lock()
	if jitBuilds.offers != nil && time.Since(jitBuilds.at) < jitBuildTTL {
		o := jitBuilds.offers
		jitBuilds.mu.Unlock()
		return o, nil
	}
	jitBuilds.mu.Unlock()

	rows, err := m.a.DB.Query(ctx, `select os, arch, version, component, sha256, active, coalesce(signature->>'signed' = 'true', false)
		from agent_releases where component = any($1)`, jitComponents)
	if err != nil {
		return m.lastJitBuilds(err)
	}
	defer rows.Close()
	var list []jitRelease
	for rows.Next() {
		var r jitRelease
		if err := rows.Scan(&r.OS, &r.Arch, &r.Version, &r.Component, &r.SHA256, &r.Active, &r.Signed); err != nil {
			return m.lastJitBuilds(err)
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		return m.lastJitBuilds(err)
	}
	history, err := m.jitHistory(ctx)
	if err != nil {
		return m.lastJitBuilds(err)
	}
	offers := &jitOffers{newest: pickJitBuilds(list, history, true), legacy: pickJitBuilds(list, history, false)}
	jitBuilds.mu.Lock()
	jitBuilds.offers, jitBuilds.last, jitBuilds.at = offers, offers, time.Now()
	jitBuilds.mu.Unlock()
	return offers, nil
}

// jitHistory returns, per platform ("os/arch"), every version of which a complete build was ever published.
func (m *module) jitHistory(ctx context.Context) (map[string][]string, error) {
	rows, err := m.a.DB.Query(ctx, `select os, arch, version from jit_release_history`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	history := map[string][]string{}
	for rows.Next() {
		var osName, arch, version string
		if err := rows.Scan(&osName, &arch, &version); err != nil {
			return nil, err
		}
		platform := osName + "/" + arch
		history[platform] = append(history[platform], version)
	}
	return history, rows.Err()
}

// recordJitRelease notes a module version in jit_release_history once all of its programs (jitComponentsFor) are
// published for the platform. The history outlives the builds: a later delete makes the newest remaining build a
// downgrade.
func (m *module) recordJitRelease(ctx context.Context, osName, arch, version string) error {
	want := jitComponentsFor(version)
	_, err := m.a.DB.Exec(ctx, `insert into jit_release_history(os, arch, version)
		select $1, $2, $3 where (select count(distinct component) from agent_releases
			where os = $1 and arch = $2 and version = $3 and component = any($4) and active) = $5
		on conflict do nothing`, osName, arch, version, want, len(want))
	return err
}

// jitRelease is one row of agent_releases for a module program.
type jitRelease struct {
	OS, Arch, Version, Component, SHA256 string
	Active, Signed                       bool
}

// pickJitBuilds chooses, per platform ("os/arch"), the newest version whose programs are all active: four from
// jitElevprovSince, three before (an elevation provider published for an earlier version is no part of its build).
// A version with a program missing or withdrawn is never offered: the agent installs the programs as one build.
// Without elevprov (for agents before jitElevprovAgent) only versions before jitElevprovSince count, as builds and
// as history. history holds every version ever complete per platform; offering one lower than the highest of them
// allows the downgrade.
func pickJitBuilds(list []jitRelease, history map[string][]string, elevprov bool) map[string]*jitBuild {
	counts := func(version string) bool { return elevprov || !jitHasElevprov(version) }
	type key struct{ platform, version string }
	parts := map[key]map[string]jitPart{}
	inactive := map[string][]string{} // platform -> versions of withdrawn programs
	for _, r := range list {
		if !isJitComponent(r.Component) || !counts(r.Version) || !slices.Contains(jitComponentsFor(r.Version), r.Component) {
			continue
		}
		platform := r.OS + "/" + r.Arch
		if !r.Active {
			inactive[platform] = append(inactive[platform], r.Version)
			continue
		}
		k := key{platform, r.Version}
		if parts[k] == nil {
			parts[k] = map[string]jitPart{}
		}
		parts[k][r.Component] = jitPart{SHA256: strings.ToLower(r.SHA256), Signed: r.Signed}
	}
	builds := map[string]*jitBuild{}
	for k, p := range parts {
		if len(p) != len(jitComponentsFor(k.version)) {
			continue // incomplete: never offered
		}
		if cur := builds[k.platform]; cur == nil || cmpVersion(k.version, cur.Version) > 0 {
			builds[k.platform] = &jitBuild{Version: k.version, Parts: p}
		}
	}
	for platform, b := range builds {
		for _, v := range history[platform] {
			if counts(v) && cmpVersion(v, b.Version) > 0 {
				b.Withdrawn = true
			}
		}
		for _, v := range inactive[platform] {
			if cmpVersion(v, b.Version) > 0 {
				b.Withdrawn = true
			}
		}
	}
	return builds
}

func (m *module) lastJitBuilds(err error) (*jitOffers, error) {
	jitBuilds.mu.Lock()
	defer jitBuilds.mu.Unlock()
	if jitBuilds.last != nil {
		slog.Warn("JIT module builds could not be read; using the last known ones", "err", err)
		return jitBuilds.last, nil
	}
	return nil, err
}

// jitDownloadURL is where the agent downloads one program of a build: an exact version, never "the newest", so
// the programs it installs are always one build.
func jitDownloadURL(component, osFamily, arch, version string) string {
	q := url.Values{"os": {osFamily}, "arch": {arch}, "version": {version}}
	return "/agent/v1/download/" + component + "?" + q.Encode()
}

// jitAgentSection is the agent's "jit" key for a device whose policy turns the module on (docs/agent-protocol.md
// sections 14.1 and 14.5). package is left out when no complete build is published: the agent then reports that,
// and keeps a module it already has. It lists jit_elevprov only for a build that has it.
func jitAgentSection(jp jitPolicy, build *jitBuild, osFamily, arch string) map[string]any {
	sec := map[string]any{"enabled": true, "qr_login": jp.QRLogin, "native_uac": jp.NativeUAC}
	if build == nil {
		return sec
	}
	pkg := map[string]any{"version": build.Version}
	for _, c := range jitComponentsFor(build.Version) {
		p := build.Parts[c]
		part := map[string]any{"url": jitDownloadURL(c, osFamily, arch, build.Version), "sha256": p.SHA256}
		if p.Signed {
			// The agent then also checks the file's signature against its publisher list (protocol section 10).
			part["signed"] = true
		}
		pkg[c] = part
	}
	if build.Withdrawn {
		pkg["allow_downgrade"] = true
	}
	sec["package"] = pkg
	return sec
}

// applyJit adds the "jit" key to the policy a Windows device is sent while its effective policy turns the module
// on, then recomputes the policy version. The key is absent otherwise, which the agent reads as "off" (it then
// removes a module it installed), and policies without JIT hash exactly as before. agentVersion is the device's
// agent: a build with the elevation provider goes only to agents that install it.
func (m *module) applyJit(ctx context.Context, ep *effectivePolicy, osFamily, arch, agentVersion string) {
	jp := ep.Cfg.Jit
	if !jp.Enabled || osFamily != "windows" {
		return
	}
	if arch == "" {
		arch = "x86_64"
	}
	builds, err := m.newestJitBuilds(ctx)
	if err != nil {
		slog.Warn("JIT module builds unavailable; sending the jit key without a build", "err", err)
	}
	ep.AgentCfg["jit"] = jitAgentSection(jp, builds.forAgent(osFamily+"/"+arch, agentVersion), osFamily, arch)
	ep.AgentVer = agentConfigVersion(ep.AgentCfg)
}

// jitReport is what the agent last said about the module (the "jit" inventory section).
type jitReport struct {
	Installed          bool    `json:"installed"`
	Version            *string `json:"version"`
	Broker             string  `json:"broker"`     // running | stopped | missing
	Supervisor         string  `json:"supervisor"` // running | stopped | missing
	CredentialProvider bool    `json:"credential_provider"`
	ElevationProvider  bool    `json:"elevation_provider"` // agent 0.1.26 and later
	Error              *string `json:"error"`
}

// ingestJit stores the "jit" inventory section in devices.jit. Everything in it is untrusted text from the device:
// it is cut to size, and the service states are limited to the three known words.
func (m *module) ingestJit(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var in struct {
		Installed          bool    `json:"installed"`
		Version            *string `json:"version"`
		Broker             string  `json:"broker"`
		Supervisor         string  `json:"supervisor"`
		CredentialProvider bool    `json:"credential_provider"`
		ElevationProvider  bool    `json:"elevation_provider"`
		Error              *string `json:"error"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	rep := cleanJitReport(jitReport{Installed: in.Installed, Version: in.Version, Broker: in.Broker, Supervisor: in.Supervisor,
		CredentialProvider: in.CredentialProvider, ElevationProvider: in.ElevationProvider, Error: in.Error})
	b, _ := json.Marshal(rep)
	if _, err := m.a.DB.Exec(ctx, `update devices set jit = $2::text::jsonb, jit_reported_at = now() where id = $1`, deviceID, string(b)); err != nil {
		return err
	}
	m.jitAlert(ctx, deviceID, rep.Error)
	return nil
}

// jitAlertKey is the condition key of a device's JIT module alert.
const jitAlertKey = "jit"

// jitNotifyCooldown is how long after a device's JIT module alert was resolved a new one is raised without
// notifying anyone: an inventory that flips between an error and none (a misbehaving or compromised agent) must
// not page technicians over and over. The alert itself always follows the report.
const jitNotifyCooldown = time.Hour

// jitAlert keeps a device's JIT module alert in step with the error its agent reports: raised (major) while
// there is one, with the latest message, and resolved once it clears.
func (m *module) jitAlert(ctx context.Context, deviceID int64, reported *string) {
	if reported == nil {
		m.resolveAlert(ctx, deviceID, jitAlertKey, "The JIT admin module reports no error.")
		return
	}
	msg := "The JIT admin module on this device reports: " + *reported
	if m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: jitAlertKey, Kind: "jit", Severity: "major",
		Title: "JIT admin module problem", Message: msg, Data: map[string]any{"error": *reported},
		Notify: !m.jitAlertResolvedRecently(ctx, deviceID)}) {
		return
	}
	// Already open: keep its message current (an acknowledged alert stays acknowledged).
	if _, err := m.a.DB.Exec(ctx, `update alerts set message = $3, data = $4::text::jsonb
		where device_id = $1 and condition_key = $2 and status <> 'resolved' and message is distinct from $3`,
		deviceID, jitAlertKey, msg, jsonText(map[string]any{"error": *reported})); err != nil {
		slog.Warn("jit alert", "device", deviceID, "err", err)
	}
}

// jitAlertResolvedRecently reports whether the device's JIT module alert was resolved within
// [jitNotifyCooldown]. When that cannot be told it says yes, so a database problem never turns into a flood of
// notifications; the alert itself is still raised.
func (m *module) jitAlertResolvedRecently(ctx context.Context, deviceID int64) bool {
	var recent bool
	err := m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = $2
		and status = 'resolved' and resolved_at > now() - make_interval(secs => $3))`,
		deviceID, jitAlertKey, jitNotifyCooldown.Seconds()).Scan(&recent)
	if err != nil {
		slog.Warn("jit alert cool-down", "device", deviceID, "err", err)
		return true
	}
	return recent
}

// cleanJitReport limits what a device reported to what the documented shape allows: known service states, a
// version that looks like one, and an error message cut to size.
func cleanJitReport(in jitReport) jitReport {
	state := func(s string) string {
		if s == "running" || s == "stopped" {
			return s
		}
		return "missing"
	}
	out := jitReport{Installed: in.Installed, Broker: state(in.Broker), Supervisor: state(in.Supervisor),
		CredentialProvider: in.CredentialProvider, ElevationProvider: in.ElevationProvider}
	if in.Version != nil && versionRe.MatchString(*in.Version) {
		v := *in.Version
		out.Version = &v
	}
	if in.Error != nil && strings.TrimSpace(*in.Error) != "" {
		e := clipText(*in.Error, 1000)
		out.Error = &e
	}
	return out
}
