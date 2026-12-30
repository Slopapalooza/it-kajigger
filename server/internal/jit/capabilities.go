package jit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// The capability matrix (docs/jit-admin.md D26 and section 12, docs/jit-capability-matrix.md; types in package
// wire). The certification table lives in the broker; the server keeps what each broker reports, applies the policy's
// route_overrides on top, refuses work on a route the device does not report as certified, keeps a history of every
// change, and raises an alert when a route that rules rely on stops being certified.

// maxCapabilitiesBytes bounds a stored report; a larger one is kept as unreadable (every route unsupported).
const maxCapabilitiesBytes = 64 << 10

// routeReasonInvalid is the reason the server shows for every route of a v2 report it could not read. It is a
// server-side display value (the broker never sends it).
const routeReasonInvalid = "report_invalid"

// routeReasonUpdate is the reason the server shows for every route of a broker that did not register with the
// contract it speaks (D31): whatever that broker reported, it is issued nothing until it is updated. A server-side
// display value, like routeReasonInvalid.
const routeReasonUpdate = "update_required"

// routeReasonLab is the reason the server shows for every route of a lab certification build it refuses (review B1),
// and the device's module_refusal. On the wire such a broker is answered update_required: a release build replaces it.
const routeReasonLab = "lab_build"

// labAlertKey is the device alert raised while the server refuses the device's broker as a lab build.
const labAlertKey = "jit:broker-lab-build"

// labBuildsAllowed is config.Config.JITAllowLabBrokers (KAJIGGER_JIT_ALLOW_LAB_BROKERS), read when the module starts:
// on, lab certification builds are used like release builds (the lab server); off, they are refused.
var labBuildsAllowed atomic.Bool

// setCapabilities reads the stored report into b. Only a capability report v2 is read (D26); anything else
// certifies nothing.
func (b *broker) setCapabilities(raw []byte) {
	b.Report, b.ReportV, b.ReportOK = readCapabilities(raw, b.OS)
}

// readCapabilities parses a stored or reported capability report. v is 2 when a report was sent and 0 when none
// was. Only a readable capability report v2 is read: anything else (an older shape, another version, an unknown value
// that carries authority, a missing route) gives every route unsupported (ok false), and no report gives every route
// not_installed.
func readCapabilities(raw []byte, os brokerOS) (caps wire.Capabilities, v int, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return unsupportedReport(os, "not_installed"), 0, true
	}
	var head struct {
		V          int  `json:"v"`
		Unreadable bool `json:"unreadable"`
	}
	_ = json.Unmarshal(raw, &head)
	if !head.Unreadable && head.V == wire.CapabilitiesVersion && len(raw) <= maxCapabilitiesBytes &&
		json.Unmarshal(raw, &caps) == nil && routesComplete(caps.Routes) {
		if caps.Surfaces == nil {
			caps.Surfaces = []wire.SurfaceRow{}
		}
		return caps, wire.CapabilitiesVersion, true
	}
	return unsupportedReport(os, routeReasonInvalid), wire.CapabilitiesVersion, false
}

func strp(s string) *string { return &s }

// routesComplete reports whether every route has a state (a v2 report that leaves one out is unreadable).
func routesComplete(rr wire.RouteReports) bool {
	for _, rt := range wire.Routes {
		if routeOf(rr, rt).State == "" {
			return false
		}
	}
	return true
}

// unsupportedReport is a report in which no route is certified, each unsupported for reason: what the server reads
// for a device that reported nothing, a report it cannot read, or a broker that needs an update.
func unsupportedReport(os brokerOS, reason string) wire.Capabilities {
	c := wire.Capabilities{V: wire.CapabilitiesVersion, OS: wire.CapOS{Build: os.Build, ProductType: os.ProductType, Arch: os.Arch},
		Security:  wire.SecurityFacts{Join: "unknown", AppControl: "unknown", AppLocker: "unknown"},
		Providers: wire.Providers{Enforcement: wire.EnforcementProvider{Profile: "baseline"}},
		Surfaces:  []wire.SurfaceRow{}}
	for _, rt := range wire.Routes {
		setRoute(&c.Routes, rt, wire.RouteReport{State: wire.RouteUnsupported, Reason: strp(reason), Identity: routeIdentity[rt]})
	}
	return c
}

// report is the device's capability report as v2. A broker that did not register with the contract the server
// speaks gets every route unsupported (update_required), whatever it reported before (D31), and so does a lab build
// the server refuses (lab_build), which keeps its matrix_rev so the device shows what it is.
func (b *broker) report() wire.Capabilities {
	switch {
	case b.Proto != wire.Proto:
		return unsupportedReport(b.OS, routeReasonUpdate)
	case b.labRefused():
		c := unsupportedReport(b.OS, routeReasonLab)
		c.MatrixRev = b.Report.MatrixRev
		return c
	}
	return b.Report
}

// labBuild says whether the broker's stored capability report comes from a lab certification build (Cargo feature
// lab-certification): its matrix_rev carries "-lab" (the broker's REPORTED_MATRIX_REV). Such a build certifies the
// matrix's candidate rows, which no release does (docs/jit-capability-matrix.md).
func (b *broker) labBuild() bool { return isLabRev(b.Report.MatrixRev) }

// labRefused says whether the server refuses the broker as a lab build: every lab build, unless the server allows
// them (labBuildsAllowed). A refused one is treated as a broker that needs an update (updateRequired): it is issued
// nothing, what it holds open ends, and it is told to halt (review B1).
func (b *broker) labRefused() bool { return labRefusedRev(b.Report.MatrixRev) }

// isLabRev says whether a reported matrix_rev is a lab certification build's: it carries "-lab", in any case.
func isLabRev(rev string) bool { return strings.Contains(strings.ToLower(rev), "-lab") }

// labRefusedRev says whether the server refuses a build reporting this matrix_rev (labRefused).
func labRefusedRev(rev string) bool { return isLabRev(rev) && !labBuildsAllowed.Load() }

// moduleRefusal is why the server issues the device nothing whatever its policy: update_required (D31), lab_build
// (review B1), or "".
func (b *broker) moduleRefusal() string {
	switch {
	case b.Proto != wire.Proto:
		return routeReasonUpdate
	case b.labRefused():
		return routeReasonLab
	}
	return ""
}

// certified says whether the device reports a route certified (route_overrides not applied).
func (b *broker) certified(rt wire.Route) bool {
	return routeOf(b.report().Routes, rt).State == wire.RouteCertified
}

// refusedModuleText is why a broker that updateRequired refuses is issued nothing, for technicians.
func refusedModuleText(b *broker) string {
	if b.moduleRefusal() == routeReasonLab {
		return "the admin access module on this device is a lab certification build; this server refuses lab builds"
	}
	return "the admin access module on this device needs an update"
}

// updateRequired says whether the broker must be replaced before it is issued anything: it did not register with the
// contract the server speaks (D31), or it is a lab build the server refuses (review B1). The wire calls both
// update_required; moduleRefusal tells them apart.
func (b *broker) updateRequired() bool { return b.moduleRefusal() != "" }

// build returns the Windows build the device reported (v2 report first).
func (b *broker) build() string {
	if r := b.report(); r.OS.Build != "" {
		return r.OS.Build
	}
	return b.OS.Build
}

// routeState is a route's state on the device as the server acts on it: what the broker reported, then the policy's
// route_overrides (an override turns the route off whatever the device says, D26). A device without a registered
// broker supports nothing.
func routeState(b *broker, route wire.Route, overrides []wire.RouteOverride) (wire.RouteState, string) {
	if b == nil {
		return wire.RouteUnsupported, "not_installed"
	}
	if o := matchingOverride(overrides, route, b.build()); o != nil {
		return wire.RouteOff, "override"
	}
	r := routeOf(b.report().Routes, route)
	if r.State == "" {
		return wire.RouteUnsupported, routeReasonInvalid
	}
	return r.State, derefS(r.Reason)
}

// routeOf returns one route's report.
func routeOf(rr wire.RouteReports, route wire.Route) wire.RouteReport {
	switch route {
	case wire.RouteFixedTask:
		return rr.FixedTask
	case wire.RouteManagedLaunch:
		return rr.ManagedLaunch
	case wire.RouteNativeUAC:
		return rr.NativeUAC
	case wire.RouteTechnicianLogin:
		return rr.TechnicianLogin
	}
	return wire.RouteReport{}
}

// setRoute replaces one route's report.
func setRoute(rr *wire.RouteReports, route wire.Route, r wire.RouteReport) {
	switch route {
	case wire.RouteFixedTask:
		rr.FixedTask = r
	case wire.RouteManagedLaunch:
		rr.ManagedLaunch = r
	case wire.RouteNativeUAC:
		rr.NativeUAC = r
	case wire.RouteTechnicianLogin:
		rr.TechnicianLogin = r
	}
}

// matchingOverride returns the first override that turns route off on build. Bounds are inclusive and compare
// numerically by dotted parts; a shorter bound covers every build it prefixes ("10.0.26200" as the upper bound
// covers 10.0.26200.7840). When the build is unknown, any override for the route applies (fail closed).
func matchingOverride(overrides []wire.RouteOverride, route wire.Route, build string) *wire.RouteOverride {
	parsed, known := parseBuild(build)
	for i := range overrides {
		o := &overrides[i]
		if o.Route != route {
			continue
		}
		if !known {
			return o
		}
		// A bound that cannot be read applies the override (fail closed, review L1).
		if o.MinBuild != nil {
			if lo, ok := parseBound(*o.MinBuild); ok && cmpBuild(parsed, lo) < 0 {
				continue
			}
		}
		if o.MaxBuild != nil {
			if hi, ok := parseBound(*o.MaxBuild); ok && cmpBuild(parsed, hi) > 0 {
				continue
			}
		}
		return o
	}
	return nil
}

// parseBound reads an override bound: a build of at least three parts ("10.0.26200"), so that a bound like "26200"
// is never compared with the first part of a build.
func parseBound(s string) ([]int, bool) {
	b, ok := parseBuild(s)
	return b, ok && len(b) >= 3
}

// parseBuild reads a dotted Windows build ("10.0.26200.7840"): 1 to 4 numeric parts.
func parseBuild(s string) ([]int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if s == "" || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || len(p) > 9 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// cmpBuild compares a build with a bound on the parts both have, as the broker does (caps.rs and grant.rs,
// build_within): a bound covers every build it prefixes ("10.0.26200" covers 10.0.26200.7840), and a build whose
// update revision is unknown ("10.0.26200") matches every bound whose first three parts it equals (the broker's
// security review F13). The server used to count a build's missing parts as 0 against a lower bound, which kept a
// route on where the broker turned it off (gate review, suspected item, confirmed).
func cmpBuild(build, bound []int) int {
	for i := range min(len(build), len(bound)) {
		switch {
		case build[i] < bound[i]:
			return -1
		case build[i] > bound[i]:
			return 1
		}
	}
	return 0
}

// validOverride checks one route override from a technician and returns the first problem.
func validOverride(o wire.RouteOverride) string {
	if !slices.Contains(wire.Routes, o.Route) {
		return "route_overrides: unknown route"
	}
	for _, b := range []*string{o.MinBuild, o.MaxBuild} {
		if b != nil {
			if _, ok := parseBound(*b); !ok {
				return "route_overrides: builds look like 10.0.26200 or 10.0.26200.7840 (at least three parts)"
			}
		}
	}
	if o.MinBuild != nil && o.MaxBuild != nil {
		lo, _ := parseBound(*o.MinBuild)
		hi, _ := parseBound(*o.MaxBuild)
		if cmpBuild(lo, hi) > 0 {
			return "route_overrides: min_build is above max_build"
		}
	}
	if o.Reason != nil && len(*o.Reason) > 200 {
		return "route_overrides: the reason is longer than 200 characters"
	}
	return ""
}

// routeAutomatic says whether automatic rules can approve on a route of a device (docs/api/jit.md, capabilities):
// derived by the server, so lifting the native route's restriction needs no web release.
type routeAutomatic struct {
	Available bool    `json:"available"`
	Reason    *string `json:"reason"`
}

// automaticOn derives a route's automatic availability. Unavailable reasons: the route's own (it is not certified, or
// an override turns it off), not_applicable (technician sign-in has no automatic rules), and native_auto_rules_off
// (the native route, always: automatic rules do not apply to it, whatever the device reports).
func automaticOn(b *broker, route wire.Route, overrides []wire.RouteOverride) routeAutomatic {
	no := func(reason string) routeAutomatic { return routeAutomatic{Reason: &reason} }
	if st, why := routeState(b, route, overrides); st != wire.RouteCertified {
		return no(nonEmpty(why, string(st)))
	}
	switch route {
	case wire.RouteTechnicianLogin:
		return no("not_applicable")
	case wire.RouteNativeUAC:
		// The server reads the native route's auto_rules as off whatever the device reports (gate review C1 and its
		// rerun ruling).
		return no(nativeAutoRulesOff)
	}
	return routeAutomatic{Available: true}
}

// ---------------------------------------------------------------- storing reports

// routeChange is one route whose state changed between two reports.
type routeChange struct {
	Route  wire.Route      `json:"route"`
	From   wire.RouteState `json:"from"`
	To     wire.RouteState `json:"to"`
	Reason *string         `json:"reason"`
}

// diffRoutes lists the routes whose reported state or reason changed. old is nil for the first report.
func diffRoutes(old *wire.Capabilities, cur wire.Capabilities) []routeChange {
	out := []routeChange{}
	for _, rt := range wire.Routes {
		n := routeOf(cur.Routes, rt)
		var o wire.RouteReport
		if old != nil {
			o = routeOf(old.Routes, rt)
		}
		if old == nil || o.State != n.State || derefS(o.Reason) != derefS(n.Reason) {
			out = append(out, routeChange{Route: rt, From: o.State, To: n.State, Reason: n.Reason})
		}
	}
	return out
}

// canonicalCapabilities is what is stored for a report: the parsed report written again (unknown keys dropped), or
// for one that cannot be read, a marker that reads back as unreadable.
func canonicalCapabilities(raw []byte, os brokerOS) []byte {
	caps, v, ok := readCapabilities(raw, os)
	if !ok || v != wire.CapabilitiesVersion {
		// A register without a report is as unreadable as one with a report the server cannot read.
		return []byte(fmt.Sprintf(`{"v":%d,"unreadable":true}`, wire.CapabilitiesVersion))
	}
	out, _ := json.Marshal(caps)
	return out
}

// storeCapabilities records a broker's capability report (raw, as the register envelope carried it). When it
// differs from the stored one it raises capabilities_rev, keeps a history row with the route changes, records the
// event capabilities.changed, and raises (or resolves) the alert for each route that stopped (or started again)
// being certified while rules in force on the device rely on it. It runs its own transaction: call it after the
// register transaction commits. It returns whether the report changed.
func (m *module) storeCapabilities(ctx context.Context, deviceID int64, raw json.RawMessage) (bool, error) {
	var s *capsStored
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var err error
		s, err = m.storeCapabilitiesTx(ctx, tx, deviceID, raw)
		return err
	})
	if err != nil {
		return false, err
	}
	return m.afterCapabilities(ctx, deviceID, s), nil
}

// capsStored is what storeCapabilitiesTx changed, for afterCapabilities to report once the transaction committed.
type capsStored struct {
	changes  []routeChange
	clientID int64
	rev      int64
	cur      wire.Capabilities
}

// storeCapabilitiesTx stores a capability report inside tx, with its revision and history, and marks the bundle. It
// returns nil when the report is the one stored.
func (m *module) storeCapabilitiesTx(ctx context.Context, tx pgx.Tx, deviceID int64, raw json.RawMessage) (*capsStored, error) {
	s := &capsStored{}
	var oldRaw, osRaw []byte
	if err := tx.QueryRow(ctx, `select b.capabilities, b.os, b.capabilities_rev, d.client_id from jit_brokers b
		join devices d on d.id = b.device_id where b.device_id = $1 for update of b`, deviceID).
		Scan(&oldRaw, &osRaw, &s.rev, &s.clientID); err != nil {
		return nil, err
	}
	var os brokerOS
	_ = json.Unmarshal(osRaw, &os)
	stored := canonicalCapabilities(raw, os)
	if s.rev > 0 && jsonEqual(oldRaw, stored) {
		return nil, nil
	}
	var old *wire.Capabilities
	if s.rev > 0 {
		o, _, _ := readCapabilities(oldRaw, os)
		old = &o
	}
	s.cur, _, _ = readCapabilities(stored, os)
	s.changes = diffRoutes(old, s.cur)
	s.rev++
	// What a bundle holds follows the capability report: marked in the same transaction (review W1T3d3-L4).
	if _, err := tx.Exec(ctx, `update jit_brokers set capabilities = $2::text::jsonb, capabilities_rev = $3, `+markPolicySQL+`,
		updated_at = now() where device_id = $1`, deviceID, string(stored), s.rev); err != nil {
		return nil, err
	}
	normalized, _ := json.Marshal(s.cur)
	ch, _ := json.Marshal(s.changes)
	_, err := tx.Exec(ctx, `insert into jit_capability_history(device_id, rev, v, capabilities, changes)
		values($1, $2, $3, $4::text::jsonb, $5::text::jsonb)`, deviceID, s.rev, wire.CapabilitiesVersion, string(normalized), string(ch))
	return s, err
}

// afterCapabilities records and alerts what storeCapabilitiesTx changed, after its commit. It returns whether a route
// changed.
func (m *module) afterCapabilities(ctx context.Context, deviceID int64, s *capsStored) bool {
	if s == nil || s.changes == nil {
		return false
	}
	m.event(ctx, deviceID, s.clientID, 0, "capabilities.changed", systemActor, map[string]any{"rev": s.rev, "v": wire.CapabilitiesVersion,
		"matrix_rev": s.cur.MatrixRev, "changes": s.changes})
	m.routeAlerts(ctx, deviceID, s.changes)
	return true
}

// markDirtyDevice flags one device's bundle for rebuilding.
func (m *module) markDirtyDevice(ctx context.Context, deviceID int64) error {
	return MarkDevices(ctx, m.a.DB, []int64{deviceID})
}

// routeAlerts raises a major alert for each route that stopped being certified while a rule in force on the device
// covers it, and resolves the alert when the route is certified again.
func (m *module) routeAlerts(ctx context.Context, deviceID int64, changes []routeChange) {
	var lost []routeChange
	for _, c := range changes {
		key := "jit:route:" + string(c.Route)
		switch {
		case c.To == wire.RouteCertified && c.From != "" && c.From != wire.RouteCertified:
			m.resolveAlert(ctx, deviceID, key, "The device reports the route certified again.")
		case c.From == wire.RouteCertified:
			lost = append(lost, c)
		}
	}
	if len(lost) == 0 {
		return
	}
	d, err := m.loadDevice(ctx, deviceID)
	if err == nil {
		var cfg *config
		if cfg, err = m.loadConfig(ctx, d); err == nil {
			m.raiseRouteAlerts(ctx, deviceID, cfg, lost)
			return
		}
	}
	slog.Warn("jit route alerts", "device", deviceID, "err", err)
}

// raiseRouteAlerts raises the alert for each lost route that a rule in force on the device covers.
func (m *module) raiseRouteAlerts(ctx context.Context, deviceID int64, cfg *config, lost []routeChange) {
	for _, c := range lost {
		var relying []string
		for _, r := range cfg.Rules {
			if r.Action != "deny" && slices.Contains(r.routes(), c.Route) {
				relying = append(relying, r.ref())
			}
		}
		if len(relying) == 0 {
			continue
		}
		m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: "jit:route:" + string(c.Route), Kind: "jit", Severity: "major",
			Title: "Admin access: a route rules rely on is no longer available",
			Message: fmt.Sprintf("The device reports the %s route %s (%s). %d rule(s) in force on the device cover it and no longer apply there.",
				c.Route, c.To, nonEmpty(derefS(c.Reason), "no reason given"), len(relying)),
			Data: map[string]any{"route": c.Route, "state": c.To, "reason": c.Reason, "rules": relying}, Notify: true})
	}
}

// jsonEqual compares two JSON documents by value.
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

// capabilitiesHistory returns a device's report history, newest first (for GET /jit/devices/{id}).
func (m *module) capabilitiesHistory(ctx context.Context, deviceID int64) ([]map[string]any, error) {
	return m.a.QueryMaps(ctx, `select id, rev, v, changes, capabilities ->> 'matrix_rev' as matrix_rev, created_at
		from jit_capability_history where device_id = $1 order by id desc limit 50`, deviceID)
}

// ---------------------------------------------------------------- GET /jit/capabilities

// capDevice is one device in the fleet view.
type capDevice struct {
	ID         int64
	Name       string
	ClientID   int64
	ClientName string
	FolderID   *int64
	B          *broker
	UpdatedAt  *time.Time
}

// getCapabilities answers GET /api/v1/jit/capabilities: every registered device the technician may see, with each
// route's state as the server acts on it (overrides applied), and the rules in force that are inactive on some of
// those devices because a route they cover is not certified there.
func (m *module) getCapabilities(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	q := r.URL.Query()
	var routeFilter *wire.Route
	if s := q.Get("route"); s != "" {
		rt := wire.Route(s)
		if !slices.Contains(wire.Routes, rt) {
			return httpx.BadRequest("route must be fixed_task, managed_launch, native_uac, or technician_login")
		}
		routeFilter = &rt
	}
	states, reasons := csv(r, "state"), csv(r, "reason")
	for _, s := range states {
		if !slices.Contains([]string{"certified", "handoff", "unsupported", "off"}, s) {
			return httpx.BadRequest("state must be certified, handoff, unsupported, or off")
		}
	}
	limit, offset := httpx.QInt(r, "limit", 100, 1, 1000), httpx.QInt(r, "offset", 0, 0, 1<<30)

	wh := &where{}
	wh.scoped(r, "d.client_id", false)
	// The broker's columns come last, from a derived table, so their unqualified names cannot clash with the device's.
	rows, err := m.a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.client_id, c.name, d.folder_id,
			(select max(h.created_at) from jit_capability_history h where h.device_id = d.id), x.*
		from (select `+brokerColumns+` from jit_brokers where state <> 'retired') x
		join devices d on d.id = x.device_id join clients c on c.id = d.client_id
		where `+wh.sql()+` order by lower(coalesce(d.display_name, d.hostname)), d.id limit 20000`, wh.args...)
	if err != nil {
		return err
	}
	var devs []capDevice
	for rows.Next() {
		var cd capDevice
		b, err := scanBrokerWith(rows, &cd.ID, &cd.Name, &cd.ClientID, &cd.ClientName, &cd.FolderID, &cd.UpdatedAt)
		if err != nil {
			rows.Close()
			return err
		}
		cd.B = b
		devs = append(devs, cd)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// The policy's overrides apply per client.
	overrides := map[int64][]wire.RouteOverride{}
	for _, d := range devs {
		if _, ok := overrides[d.ClientID]; !ok {
			s, err := m.loadSettings(ctx, d.ClientID)
			if err != nil {
				return err
			}
			overrides[d.ClientID] = s.RouteOverrides
		}
	}
	type routeOut struct {
		State      wire.RouteState `json:"state"`
		Reason     *string         `json:"reason"`
		AdapterRev int             `json:"adapter_rev"`
		AutoRules  *wire.AutoRules `json:"auto_rules"`
		Automatic  routeAutomatic  `json:"automatic"`
		// AcceptanceTested is false where the device offers the native route on a Windows release the lab has not tested.
		AcceptanceTested *bool `json:"acceptance_tested"`
	}
	stateOf := func(d capDevice, rt wire.Route) routeOut {
		st, why := routeState(d.B, rt, overrides[d.ClientID])
		rep := routeOf(d.B.report().Routes, rt)
		return routeOut{State: st, Reason: nilIfEmptyPtr(why), AdapterRev: rep.AdapterRev, AutoRules: rep.AutoRules,
			Automatic: automaticOn(d.B, rt, overrides[d.ClientID]), AcceptanceTested: rep.AcceptanceTested}
	}
	keep := func(o routeOut) bool {
		return (len(states) == 0 || slices.Contains(states, string(o.State))) &&
			(len(reasons) == 0 || (o.Reason != nil && slices.Contains(reasons, *o.Reason)))
	}
	items := []map[string]any{}
	for _, d := range devs {
		routes := map[string]routeOut{}
		match := len(states) == 0 && len(reasons) == 0
		for _, rt := range wire.Routes {
			o := stateOf(d, rt)
			routes[string(rt)] = o
			if (routeFilter == nil || *routeFilter == rt) && keep(o) {
				match = true
			}
		}
		if !match {
			continue
		}
		items = append(items, map[string]any{"device_id": d.ID, "device_name": d.Name, "client_id": d.ClientID,
			"client_name": d.ClientName, "matrix_rev": nilIfEmpty(d.B.report().MatrixRev), "proto": d.B.Proto,
			"module_update_required": d.B.updateRequired(), "module_refusal": nilIfEmpty(d.B.moduleRefusal()), "routes": routes,
			"updated_at": d.UpdatedAt})
	}
	total := len(items)
	page := items[min(offset, total):min(offset+limit, total)]

	inactive, err := m.inactiveRules(ctx, r, devs, overrides, routeFilter)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": page, "total": total, "inactive_rules": inactive})
	return nil
}

func nilIfEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// inactiveRules lists the rules in force that cover a route which some of the given devices in their scope do not
// report as certified, with how many such devices and why. Deny rules are left out: a deny on an unavailable route
// changes nothing.
func (m *module) inactiveRules(ctx context.Context, r *http.Request, devs []capDevice, overrides map[int64][]wire.RouteOverride,
	routeFilter *wire.Route) ([]map[string]any, error) {
	out := []map[string]any{}
	if len(devs) == 0 {
		return out, nil
	}
	// Folder ancestry, once.
	parents := map[int64]*int64{}
	rows, err := m.a.DB.Query(ctx, `select id, parent_id from device_folders`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var parent *int64
		if err := rows.Scan(&id, &parent); err != nil {
			rows.Close()
			return nil, err
		}
		parents[id] = parent
	}
	rows.Close()
	ctxOf := func(d capDevice) *deviceCtx {
		dc := &deviceCtx{ID: d.ID, ClientID: d.ClientID}
		for f, n := d.FolderID, 0; f != nil && n < 64; f, n = parents[*f], n+1 {
			dc.FolderPath = append(dc.FolderPath, *f)
		}
		return dc
	}
	u := auth.From(ctx)
	allClients := u != nil && (u.AllClients || u.IsAdmin())
	wh := &where{}
	wh.scoped(r, "r.client_id", true)
	rows, err = m.a.DB.Query(ctx, `select r.id, r.client_id, v.body, v.item_hashes, r.pilot_until from jit_rules r
		join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		where r.state <> 'archived' and r.published_revision is not null and `+wh.sql()+` order by r.id`, wh.args...)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	for rows.Next() {
		var id int64
		var cid *int64
		var raw, hashes []byte
		var pilot *time.Time
		if err := rows.Scan(&id, &cid, &raw, &hashes, &pilot); err != nil {
			rows.Close()
			return nil, err
		}
		var rl Rule
		if json.Unmarshal(raw, &rl) != nil {
			continue
		}
		rl.ID, rl.ClientID, rl.PilotUntil = id, cid, pilot
		if len(hashes) > 0 {
			_ = json.Unmarshal(hashes, &rl.ItemHashes)
		}
		rules = append(rules, rl)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	ctxs := make([]*deviceCtx, len(devs))
	for i, d := range devs {
		ctxs[i] = ctxOf(d)
	}
	for _, rl := range rules {
		if rl.Action == "deny" || !rl.inForceAt(now) {
			continue
		}
		for _, rt := range rl.routes() {
			if routeFilter != nil && rt != *routeFilter {
				continue
			}
			count := 0
			why := map[string]int{}
			for i, d := range devs {
				if rl.ClientID != nil && *rl.ClientID != d.ClientID || !ctxs[i].inScope(rl.ScopeType, rl.ScopeID) {
					continue
				}
				st, reason := routeState(d.B, rt, overrides[d.ClientID])
				if st == wire.RouteCertified {
					continue
				}
				count++
				why[string(st)+": "+nonEmpty(reason, "no reason")]++
			}
			if count == 0 {
				continue
			}
			var reasons []string
			for k := range why {
				reasons = append(reasons, k)
			}
			sort.Strings(reasons)
			// A rule for every client is evaluated for the technician's devices, but its name is shown only to technicians
			// who may see such rules (review A2-19).
			name := rl.Name
			if rl.ClientID == nil && !allClients {
				name = "A rule for all clients"
			}
			out = append(out, map[string]any{"rule_id": rl.ID, "name": name, "route": rt, "devices": count, "reasons": reasons})
		}
	}
	return out, nil
}
