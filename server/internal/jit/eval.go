package jit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kajigger/internal/jit/wire"
)

// Evidence is section 5.1 as the broker reports it. Text fields are untrusted and clipped before storage.
type Evidence struct {
	PathRequested string `json:"path_requested"`
	PathResolved  string `json:"path_resolved"`
	PathFinal     string `json:"path_final"`
	FileID        *struct {
		VolumeSerial string `json:"volume_serial"`
		FileID       string `json:"file_id"`
	} `json:"file_id,omitempty"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Location struct {
		Protected bool     `json:"protected"`
		Staged    bool     `json:"staged"`
		Reasons   []string `json:"reasons"`
		// OwnerAllowance says Protected holds only through D6's trusted-owner allowance, which the native route does
		// not accept (D28).
		OwnerAllowance *bool `json:"owner_allowance,omitempty"`
	} `json:"location"`
	Signature struct {
		State      string `json:"state"` // trusted | untrusted_root | unsigned | invalid | error
		Subject    string `json:"subject"`
		Thumbprint string `json:"thumbprint"`
		Issuer     string `json:"issuer"`
		Timestamp  string `json:"timestamp"`
		// Revocation (contract 2): good | revoked | offline | not_checked, stored as sent (C16); anything else, or none,
		// is not good (N6). A revoked certificate makes the state invalid.
		Revocation *string `json:"revocation,omitempty"`
		Source     *string `json:"source,omitempty"` // embedded | catalog
	} `json:"signature"`
	Version struct {
		ProductName      string `json:"product_name"`
		CompanyName      string `json:"company_name"`
		OriginalFilename string `json:"original_filename"`
		FileVersion      string `json:"file_version"`
		Description      string `json:"description"`
	} `json:"version"`
	Origin struct {
		ZoneID      *int    `json:"zone_id"`
		HostURL     *string `json:"host_url"`
		ReferrerURL *string `json:"referrer_url"`
	} `json:"origin"`
	Scan struct {
		Engine            string  `json:"engine"`
		Result            string  `json:"result"` // no_detection | detected | unavailable | timeout | error
		Threat            *string `json:"threat"`
		EngineVersion     string  `json:"engine_version"`
		SignaturesVersion string  `json:"signatures_version"`
		At                string  `json:"at"`
		// The content the scan covered (contract 2, section 5.1), kept as sent. A clean result for other content than
		// the evidence's counts as no scan (scanResult; gate review, suspected item, confirmed).
		SHA256 *string `json:"sha256,omitempty"`
		FileID *struct {
			VolumeSerial string `json:"volume_serial"`
			FileID       string `json:"file_id"`
		} `json:"file_id,omitempty"`
	} `json:"scan"`
	Posture struct {
		DefenderActive bool  `json:"defender_active"`
		Realtime       bool  `json:"realtime"`
		Quarantined    *bool `json:"quarantined"` // null when the broker cannot tell (D28), stored as sent (C16)
	} `json:"posture"`
	Arguments struct {
		Exact   string `json:"exact"`
		Display string `json:"display"`
		// What the broker hid from the display: how many secret-looking values it replaced, whether it cut the display,
		// and the exact string's length (coordinator decision D-d).
		Redacted    int  `json:"redacted"`
		Truncated   bool `json:"truncated"`
		ExactLength int  `json:"exact_length"`
	} `json:"arguments"`
	WorkingDir  string `json:"working_dir"`
	FileType    string `json:"file_type"` // exe | msi
	CollectedAt string `json:"collected_at"`
	// Reputation is filled by the server (section 10), never taken from the endpoint.
	Reputation *Reputation `json:"reputation,omitempty"`
}

// sanitize clips every untrusted display field. The fields a grant echoes back to the broker (sha256, the exact
// arguments, working_dir) are never changed here: exactValid refuses evidence whose binding fields are out of bounds.
func (e *Evidence) sanitize() {
	e.Reputation = nil
	// The displayed arguments are what an approver without jit.security sees. When they are not the exact string
	// (nothing was redacted, yet they differ) or have to be shortened here, the request counts as having hidden
	// arguments (truncated): only jit.security approves it and it is never automatic (D-d).
	if e.Arguments.Redacted == 0 && e.Arguments.Display != e.Arguments.Exact {
		e.Arguments.Truncated = true
	}
	if d := clip(e.Arguments.Display, maxDisplayArgs); d != e.Arguments.Display {
		e.Arguments.Display = d
		e.Arguments.Truncated = true
	}
	for _, p := range []*string{&e.PathRequested, &e.PathResolved, &e.PathFinal, &e.Signature.Subject, &e.Signature.Issuer,
		&e.Signature.Timestamp, &e.Version.ProductName, &e.Version.CompanyName, &e.Version.OriginalFilename, &e.Version.FileVersion,
		&e.Version.Description, &e.Scan.EngineVersion, &e.Scan.SignaturesVersion, &e.Scan.At, &e.CollectedAt,
		&e.Signature.Thumbprint, &e.Scan.Engine} {
		*p = clip(*p, 512)
	}
	for i := range e.Location.Reasons {
		e.Location.Reasons[i] = clip(e.Location.Reasons[i], 64)
	}
	if len(e.Location.Reasons) > 16 {
		e.Location.Reasons = e.Location.Reasons[:16]
	}
	for _, p := range []**string{&e.Scan.Threat, &e.Origin.HostURL, &e.Origin.ReferrerURL} {
		if *p != nil {
			v := clip(**p, 512)
			*p = &v
		}
	}
	// Revocation and source are enumerations: an unknown revocation reads as not_checked (never good), an unknown
	// source as absent. `revoked` is kept as sent (C16).
	if r := e.Signature.Revocation; r != nil && !slices.Contains([]string{"good", "revoked", "offline", "not_checked"}, *r) {
		nc := "not_checked"
		e.Signature.Revocation = &nc
	}
	if s := e.Signature.Source; s != nil && *s != "embedded" && *s != "catalog" {
		e.Signature.Source = nil
	}
	e.Signature.Thumbprint = strings.ToLower(e.Signature.Thumbprint)
	if f := e.Scan.FileID; f != nil {
		f.VolumeSerial, f.FileID = clip(f.VolumeSerial, 64), clip(f.FileID, 64)
	}
	if e.FileID != nil {
		e.FileID.VolumeSerial, e.FileID.FileID = clip(e.FileID.VolumeSerial, 64), clip(e.FileID.FileID, 64)
	}
	e.FileType = clip(e.FileType, 8)
}

// samePath compares Windows paths case-insensitively, ignoring the \\?\ prefix GetFinalPathNameByHandle adds.
func samePath(a, b string) bool {
	trim := func(p string) string {
		p = strings.TrimPrefix(p, `\\?\UNC\`)
		return strings.TrimPrefix(p, `\\?\`)
	}
	return a != "" && strings.EqualFold(trim(a), trim(b))
}

// maxDisplayArgs is the broker's limit for the displayed argument string; the server never shortens it further
// without marking it truncated.
const maxDisplayArgs = 4096

// exactValid checks the fields bound into the manifest and echoed in grants, without changing them: a lowercase
// hex digest (or none), arguments of at most 8 KiB (for a native request, the prompt's command line limit, review
// C15), a working directory of at most 4 KiB, valid UTF-8 throughout.
func (e *Evidence) exactValid(native bool) string {
	argsLong := len(e.Arguments.Exact) > 8192
	if native {
		argsLong = utf16Len(e.Arguments.Exact) > nativeCommandLineMax
	}
	switch {
	case e.SHA256 != "" && !isSHA256(e.SHA256):
		return "evidence.sha256"
	case e.Scan.SHA256 != nil && !isSHA256(*e.Scan.SHA256):
		return "evidence.scan.sha256"
	case argsLong || !utf8.ValidString(e.Arguments.Exact) || strings.ContainsRune(e.Arguments.Exact, 0):
		return "evidence.arguments.exact"
	case len(e.WorkingDir) > 4096 || !utf8.ValidString(e.WorkingDir) || strings.ContainsFunc(e.WorkingDir, unicode.IsControl):
		return "evidence.working_dir"
	}
	return ""
}

// scanResult is the scan's result for this evidence's content. A result that names other content (scan.sha256 names
// another digest) or names none counts as no scan, except a detection, which still denies. The broker's scan_covers
// reads a scan that names nothing as covering nothing (review W1T3-N4), and binds every scan it reports (bind_scan).
func (e *Evidence) scanResult() string {
	if e.Scan.Result != "detected" && (e.Scan.SHA256 == nil || *e.Scan.SHA256 != e.SHA256) {
		return ""
	}
	return e.Scan.Result
}

// displayName is what queues and dialogs call the program.
func (e *Evidence) displayName() string {
	for _, s := range []string{e.Version.ProductName, e.Version.Description, e.Version.OriginalFilename} {
		if s != "" {
			return clip(s, 200)
		}
	}
	p := e.PathFinal
	if p == "" {
		p = e.PathRequested
	}
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return clip(p, 200)
}

// evalRequest is what evaluation knows about the request.
type evalRequest struct {
	Kind         string // app | task | techmode_launch | techmode
	SHA256       string
	Evidence     *Evidence // nil for tasks without a file
	RequesterSID string
	ItemID       string
	CollectedAt  time.Time
	Reputation   *Reputation // the VirusTotal result for SHA256, when looked up
	// FromCatalog: the operation is the catalog item itself (a technician picked it), not something an endpoint
	// requested that has to match the item.
	FromCatalog bool
	// Route is the route the request asks for (D22). Empty means the route its kind implies.
	Route wire.Route
	// Native is the broker's report on a native prompt (route native_uac): evidence class, prompt kind, observation.
	// For an identified prompt Evidence is the file evidence of the path the prompt showed and SHA256 its digest.
	Native *wire.NativeRequest
}

// route is the request's route: as given, or the one its kind implies.
func (req evalRequest) route() wire.Route {
	if req.Route != "" {
		return req.Route
	}
	if req.Kind == "task" {
		return wire.RouteFixedTask
	}
	return wire.RouteManagedLaunch
}

// arguments is the exact command line a rule's arguments_exact is compared with, and whether one is known. On the
// native route it is what the prompt showed (null: none shown, which never equals an empty string); elsewhere the
// file evidence's exact arguments ("" for tasks).
func (req evalRequest) arguments() (string, bool) {
	if req.route() == wire.RouteNativeUAC {
		if req.Native == nil || req.Native.Observation.Arguments == nil {
			return "", false
		}
		return req.Native.Observation.Arguments.Exact, true
	}
	if req.Evidence != nil {
		return req.Evidence.Arguments.Exact, true
	}
	return "", true
}

// TraceStep is one line of the decision trace: what was checked and what it decided.
type TraceStep struct {
	Step    string `json:"step"`    // identity | halt | hard_deny | guardrail | exception | rule | default | result
	Subject string `json:"subject"` // what was checked (rule id, guardrail name...)
	Result  string `json:"result"`  // pass | deny | match | no_match | skipped | waived | conflict | downgraded | info
	Detail  string `json:"detail"`
}

// EvalResult is the outcome of evaluation.
type EvalResult struct {
	Action              string      `json:"action"` // deny | support_approval | security_review | user_confirm | auto_approve
	ReasonCode          string      `json:"reason_code,omitempty"`
	UserMessage         string      `json:"user_message,omitempty"`
	RuleID              int64       `json:"rule_id,omitempty"`
	RuleRevision        int         `json:"rule_revision,omitempty"`
	MaxSeconds          int         `json:"max_seconds"`
	ChildPolicy         string      `json:"child_policy"`
	RequiredEnforcement string      `json:"required_enforcement"` // baseline | strict
	Flags               []string    `json:"flags,omitempty"`
	Trace               []TraceStep `json:"-"`

	// Contract 2 (D28, D29, gap 29).
	Route string `json:"route,omitempty"`
	// EvidenceClass is the native prompt's class as evaluation used it (displayed or unidentified).
	EvidenceClass string `json:"evidence_class,omitempty"`
	// ChildPolicyEnforced is false under the baseline profile: child processes are observed and reported, not
	// prevented, and the approver must be told so.
	ChildPolicyEnforced bool `json:"child_policy_enforced"`
	// Rules are every rule that applied, in ID order; RuleID is the deciding one (the lowest ID with the winning action).
	Rules []string `json:"rules,omitempty"`
	// Notices are what an approver must be told before approving (what was not checked).
	Notices []string `json:"notices,omitempty"`
	// AcknowledgeRequired: approving this native prompt needs at least one acknowledgment (nativeAcks: an unidentified
	// prompt, a displayed one without a verified publisher, or the class reason publisher_inconsistent).
	AcknowledgeRequired bool `json:"acknowledge_required,omitempty"`
}

type evaluator struct {
	dev     *deviceCtx
	broker  *broker
	cfg     *config
	now     time.Time
	trace   []TraceStep
	flags   []string
	class   wire.EvidenceClass
	notices []string
	ack     bool
	// revocation is the signature's revocation result when an automatic approval would rest on the publisher and it
	// is not good (N6); "" otherwise.
	revocation string
}

// revocationDowngraded records N6 when an automatic outcome was downgraded and the publisher's revocation was not
// confirmed: the flag revocation_unconfirmed, a notice for the approver, and the rule step that says why.
func (ev *evaluator) revocationDowngraded(win Rule) {
	if ev.revocation == "" {
		return
	}
	ev.flags = append(ev.flags, "revocation_unconfirmed")
	ev.notices = append(ev.notices, "The publisher's certificate could not be confirmed as not revoked ("+ev.revocation+"), so this cannot be approved automatically.")
	ev.step("rule", win.ref(), "downgraded", "the signature's revocation is %s, not good: an automatic approval that rests on the publisher needs it (N6)",
		ev.revocation)
}

func (ev *evaluator) step(step, subject, result, format string, args ...any) {
	ev.trace = append(ev.trace, TraceStep{Step: step, Subject: subject, Result: result, Detail: fmt.Sprintf(format, args...)})
}

// evaluate runs design 8.3 in order: identity, enrollment, and key state; halt; hard denies (blocklist, malware,
// quarantine); guardrails and exceptions; rules; then the default (support approval). It is deterministic: the same
// inputs give the same result and trace.
func evaluate(dev *deviceCtx, b *broker, cfg *config, req evalRequest, now time.Time) EvalResult {
	ev := &evaluator{dev: dev, broker: b, cfg: cfg, now: now}
	res := ev.run(req)
	res.Route = string(req.route())
	if res.Route == string(wire.RouteNativeUAC) {
		res.EvidenceClass = string(ev.class)
	}
	if res.Action != "deny" {
		res.Notices = append(res.Notices, ev.notices...)
		res.AcknowledgeRequired = res.AcknowledgeRequired || ev.ack
	}
	for _, f := range ev.flags {
		if !slices.Contains(res.Flags, f) {
			res.Flags = append(res.Flags, f)
		}
	}
	res.Trace = append(ev.trace, TraceStep{Step: "result", Subject: res.Action, Result: res.Action, Detail: res.ReasonCode})
	if res.ChildPolicy == "" {
		res.ChildPolicy = "none"
	}
	if res.RequiredEnforcement == "" {
		res.RequiredEnforcement = "baseline"
	}
	// Under the baseline profile a child policy is observed, not enforced (gap 29).
	res.ChildPolicyEnforced = res.RequiredEnforcement == "strict" && b != nil && b.report().Providers.Enforcement.Strict
	return res
}

func deny(code, msg string) EvalResult {
	return EvalResult{Action: "deny", ReasonCode: code, UserMessage: msg}
}

func (ev *evaluator) run(req evalRequest) EvalResult {
	s := ev.cfg.Settings
	// 1. Identity, enrollment, tenant binding, key state.
	switch {
	case ev.dev.Approval != "approved":
		ev.step("identity", "device", "deny", "the device is not approved (%s)", ev.dev.Approval)
		return deny("authentication_required", "This device is not approved for administrator access.")
	case ev.broker == nil:
		ev.step("identity", "broker", "deny", "the JIT module has not registered")
		return deny("authentication_required", "The admin access module is not registered.")
	case ev.broker.State == "retired":
		ev.step("identity", "broker_key", "deny", "the broker retired key %s: the module was removed because the device's policy turned admin access off", ev.broker.KeyID)
		return deny("authentication_required", retiredDenyMessage)
	case ev.broker.State != "approved":
		ev.step("identity", "broker_key", "deny", "the broker key is %s; a technician with jit.security must accept it", ev.broker.State)
		return deny("authentication_required", "This device's admin access module needs to be confirmed by your IT support team.")
	case ev.broker.labRefused():
		ev.step("identity", "broker_build", "deny", "the broker is a lab certification build (matrix_rev %s); this server refuses lab builds",
			ev.broker.Report.MatrixRev)
		return deny("update_required", "The admin access module on this device needs an update.")
	case ev.broker.updateRequired():
		ev.step("identity", "broker_contract", "deny", "the broker registered with contract %d; it needs an update (D31)", ev.broker.Proto)
		return deny("update_required", "The admin access module on this device needs an update.")
	}
	ev.step("identity", "broker_key", "pass", "device %d, broker key %s approved", ev.dev.ID, ev.broker.KeyID)

	// 2. Halt.
	if ev.cfg.Halted {
		ev.step("halt", ev.cfg.HaltScope, "deny", "new elevation is halted (%s)", ev.cfg.HaltScope)
		return deny("halted", "Administrator access is paused by your IT support team.")
	}
	ev.step("halt", "halt", "pass", "no halt in force")

	// 3. Hard denies: quarantine, detected malware, blocklist, emergency blocks.
	if ev.dev.Isolated {
		ev.step("hard_deny", "quarantine", "deny", "the device is isolated")
		return deny("policy_denied", "This device is isolated. Contact your IT support team.")
	}
	if ev.dev.ActiveThreats > 0 {
		ev.step("hard_deny", "device_threats", "deny", "%d active threat(s) on the device", ev.dev.ActiveThreats)
		return deny("malware_detected", "Administrator access is blocked while a threat is active on this device.")
	}
	if e := req.Evidence; e != nil {
		if e.Scan.Result == "detected" {
			ev.step("hard_deny", "scan", "deny", "the scan detected a threat")
			return deny("malware_detected", "The file was flagged by the malware scan.")
		}
		if q := e.Posture.Quarantined; q != nil && *q {
			ev.step("hard_deny", "posture", "deny", "the endpoint reports quarantine")
			return deny("policy_denied", "This device is quarantined.")
		}
		if rep := req.Reputation; ev.cfg.VTOn && rep.level(ev.cfg.VT) == "deny" {
			if ev.waivedExact("reputation_malicious", req.SHA256) {
				ev.step("exception", "reputation_malicious", "waived", "a security exception names this digest (%d engines flag it as malicious)", rep.Malicious)
			} else {
				ev.step("hard_deny", "reputation", "deny", "VirusTotal: %d engines flag it as malicious (threshold %d)", rep.Malicious, ev.cfg.VT.DenyAtMalicious)
				return deny("malware_detected", reputationDenyMessage)
			}
		}
		if h := matchHardDeny(ev.cfg.HardDenies, e); h != nil {
			if h.Category == "reputation_malicious" {
				ev.step("hard_deny", h.ID, "deny", "VirusTotal flags this digest as malicious")
				return deny("malware_detected", reputationDenyMessage)
			}
			ev.step("hard_deny", h.ID, "deny", "blocklist category %s", h.Category)
			return deny("policy_denied", nonEmpty(h.UserMessage, "This program cannot be run with administrator rights."))
		}
	}
	if req.SHA256 != "" {
		for _, h := range ev.cfg.HardDenies {
			if slices.Contains(h.Match.SHA256, req.SHA256) {
				if h.Category == "reputation_malicious" {
					ev.step("hard_deny", h.ID, "deny", "VirusTotal flags this digest as malicious")
					return deny("malware_detected", reputationDenyMessage)
				}
				ev.step("hard_deny", h.ID, "deny", "blocked digest")
				return deny("policy_denied", nonEmpty(h.UserMessage, "This program cannot be run with administrator rights."))
			}
		}
	}
	ev.step("hard_deny", "blocklist", "pass", "%d deny entries checked", len(ev.cfg.HardDenies))

	// Tasks and palette launches name a catalog item; it must be one this device's catalog offers.
	var item *catalogItem
	if req.ItemID != "" {
		for i := range ev.cfg.Catalog {
			if ev.cfg.Catalog[i].ItemID == req.ItemID {
				item = &ev.cfg.Catalog[i]
			}
		}
		if item == nil {
			ev.step("hard_deny", req.ItemID, "deny", "the catalog item is not available for this device")
			return deny("policy_denied", "This task is not available on this device.")
		}
		if item.TechmodeOnly && req.Kind != "techmode_launch" {
			ev.step("hard_deny", req.ItemID, "deny", "the item is for Technician Mode only")
			return deny("policy_denied", "This task is available only to technicians.")
		}
		// The program an item runs (an application, or a software.install package) is checked against the deny lists
		// like a requested file: blocklist and emergency digests, deny rules' digests, VirusTotal detections.
		if itemSum, _ := item.Allowed["sha256"].(string); itemSum != "" {
			for _, h := range ev.cfg.HardDenies {
				if slices.Contains(h.Match.SHA256, itemSum) {
					ev.step("hard_deny", h.ID, "deny", "the catalog item's program is on a deny list")
					if h.Category == "reputation_malicious" {
						return deny("malware_detected", reputationDenyMessage)
					}
					return deny("policy_denied", nonEmpty(h.UserMessage, "This program cannot be run with administrator rights."))
				}
			}
		}
		// A request naming an item must be exactly that item: its kind, and for an application its digest and arguments.
		if !req.FromCatalog {
			mismatch := ""
			switch item.Kind {
			case "app":
				sum, _ := item.Allowed["sha256"].(string)
				args, _ := item.Allowed["arguments"].(string)
				switch {
				case req.Kind == "task":
					mismatch = "a task request names an application item"
				case sum != "" && req.SHA256 != sum:
					mismatch = "the file's digest is not the item's"
				case sum == "" && (req.Evidence == nil || !samePath(req.Evidence.PathFinal, fmt.Sprint(item.Allowed["path"]))):
					// No pinned digest: the file must at least be the item's file.
					mismatch = "the file is not the item's path"
				case req.Evidence == nil || req.Evidence.Arguments.Exact != args:
					mismatch = "the arguments are not the item's"
				}
			case "task":
				if req.Kind == "app" || req.SHA256 != "" {
					mismatch = "an application request names a task item"
				}
			}
			if mismatch != "" {
				ev.step("hard_deny", req.ItemID, "deny", "%s", mismatch)
				return deny("policy_denied", "This does not match the approved catalog item.")
			}
		}
	}

	// 4. Route and capability requirements (D26), then guardrails, with exceptions to configurable ones.
	strict := ev.broker.report().Providers.Enforcement.Strict
	route := req.route()
	// A request must name a route its kind uses, and a native prompt report travels only with the native route; a
	// mismatch would skip the native rules or another route's certification (review H1, M2).
	if !slices.Contains(allowedRoutes(req.Kind), route) {
		ev.step("guardrail", "route:"+string(route), "deny", "a %s request cannot use the %s route", nonEmpty(req.Kind, "?"), route)
		return deny("bad_request", "This request is not valid.")
	}
	if req.Native != nil && route != wire.RouteNativeUAC {
		ev.step("guardrail", "route:"+string(route), "deny", "the request carries a Windows prompt report but names the %s route", route)
		return deny("bad_request", "This request is not valid.")
	}
	if st, why := routeState(ev.broker, route, s.RouteOverrides); st != wire.RouteCertified {
		ev.step("guardrail", "route:"+string(route), "deny", "the device does not report the %s route certified: %s (%s)",
			route, st, nonEmpty(why, "no reason given"))
		return deny("unsupported_route", routeUnavailableMessage(route, req.Kind))
	}
	ev.step("guardrail", "route:"+string(route), "pass", "the device reports the %s route certified", route)
	if route == wire.RouteManagedLaunch || route == wire.RouteNativeUAC {
		if r := ev.broker.platformRefused(); r != "" {
			ev.step("guardrail", "platform", "deny", "%s", r)
			return deny("enforcement_unavailable", routeUnavailableMessage(route, req.Kind))
		}
	}
	if req.Kind == "techmode" && !ev.cfg.Settings.Techmode {
		ev.step("guardrail", "techmode", "deny", "Technician Mode is turned off in the settings")
		return deny("enforcement_unavailable", "Technician Mode is not available on this device.")
	}
	autoBlocked := []string{}
	if route == wire.RouteNativeUAC {
		if res, stop := ev.native(req, &autoBlocked); stop {
			return res
		}
	}
	g := ev.cfg.Guard
	if g.RequireStrictDescendants && !strict {
		ev.step("guardrail", "require_strict_descendants", "deny", "strict descendant control is required and unavailable")
		return deny("enforcement_unavailable", "This device cannot enforce the required process controls.")
	}
	if e := req.Evidence; e != nil {
		result := e.scanResult()
		clean := result == "no_detection"
		if g.RequireScan && !clean {
			unavailable := result == "unavailable" || result == "timeout" || result == "error" || result == ""
			if unavailable && g.DenyOnScanUnavailable && !ev.waived("deny_on_scan_unavailable", req.SHA256) {
				ev.step("guardrail", "deny_on_scan_unavailable", "deny", "scan result %q", result)
				return deny("scan_unavailable", "The file could not be scanned.")
			}
			if ev.waived("require_scan", req.SHA256) {
				ev.step("exception", "require_scan", "waived", "an exception waives the scan requirement")
			} else {
				autoBlocked = append(autoBlocked, "scan "+nonEmpty(result, "missing"))
				ev.step("guardrail", "require_scan", "info", "scan result %q: automatic approval is not allowed", result)
			}
		}
		if g.DenyUnsignedAuto && e.Signature.State != "trusted" {
			if ev.waived("deny_unsigned_auto", req.SHA256) {
				ev.step("exception", "deny_unsigned_auto", "waived", "an exception allows automatic approval of this unsigned file")
			} else {
				autoBlocked = append(autoBlocked, "signature "+nonEmpty(e.Signature.State, "missing"))
				ev.step("guardrail", "deny_unsigned_auto", "info", "signature %q: automatic approval is not allowed", e.Signature.State)
			}
		}
		if rep := req.Reputation; ev.cfg.VTOn && rep != nil {
			switch {
			case rep.level(ev.cfg.VT) == "review":
				autoBlocked = append(autoBlocked, "reputation")
				ev.flags = append(ev.flags, "reputation_flagged")
				ev.step("guardrail", "reputation", "info", "VirusTotal: %d malicious, %d suspicious: automatic approval is not allowed", rep.Malicious, rep.Suspicious)
			case rep.State == "pending" || rep.State == "unavailable":
				if ev.cfg.VT.DenyOnReputationUnavailable {
					ev.step("guardrail", "deny_on_reputation_unavailable", "deny", "reputation %s", rep.State)
					return deny("scan_unavailable", "The file's reputation could not be checked.")
				}
				ev.step("guardrail", "reputation", "info", "reputation %s (missing evidence)", rep.State)
			case rep.State == "not_found":
				ev.step("guardrail", "reputation", "info", "unknown to VirusTotal")
			case rep.State == "found":
				ev.step("guardrail", "reputation", "info", "VirusTotal: no engine reached a threshold (%d malicious, %d suspicious)", rep.Malicious, rep.Suspicious)
			}
		}
		if e.Arguments.Redacted > 0 || e.Arguments.Truncated {
			// The approver cannot see the whole command line: never automatic, and only jit.security approves it.
			autoBlocked = append(autoBlocked, "hidden arguments")
			ev.flags = append(ev.flags, "arguments_redacted")
			ev.step("guardrail", "arguments", "info", "the displayed arguments are redacted (%d) or truncated: automatic approval is not allowed", e.Arguments.Redacted)
		}
		if req.CollectedAt.IsZero() || ev.now.Sub(req.CollectedAt) > time.Duration(ev.cfg.Settings.EvidenceMaxAgeS)*time.Second {
			autoBlocked = append(autoBlocked, "stale evidence")
			ev.step("guardrail", "evidence_age", "info", "evidence is older than %ds or undated: automatic approval is not allowed", ev.cfg.Settings.EvidenceMaxAgeS)
		}
	}
	ev.step("guardrail", "guardrails", "pass", "mandatory guardrails satisfied")

	// 5. Rules (D29): deny dominates, then security review, then support approval, then user confirmation, then
	// automatic approval; the limits of every rule that applies intersect. Nothing depends on rule or group order.
	var matched []Rule
	// Walk the rules in ID order, so neither the result nor the trace depends on the order they were loaded in.
	ordered := slices.Clone(ev.cfg.Rules)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].ID != ordered[j].ID {
			return ordered[i].ID < ordered[j].ID
		}
		return ordered[i].Revision < ordered[j].Revision
	})
	for _, r := range ordered {
		if !ruleInForce(r, ev.cfg.Catalog) {
			if slices.Contains(r.Match.ItemIDs, req.ItemID) {
				ev.step("rule", r.ref(), "skipped", "a catalog item it names changed since the rule was approved")
			}
			continue
		}
		ok, why := r.matches(req, ev.now)
		if ok {
			ev.step("rule", r.ref(), "match", "%s (%s scope): %s", r.Action, r.ScopeType, why)
			matched = append(matched, r)
		} else if why != "" {
			ev.step("rule", r.ref(), "no_match", "%s", why)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })
	// An explicit override relationship lets a narrower rule replace the one it names (never a deny or a review).
	if len(matched) > 1 {
		drop := map[int64]bool{}
		for _, r := range matched {
			if r.OverridesRuleID == nil {
				continue
			}
			for _, o := range matched {
				// A restricting rule (deny, review, or an unknown action, which reads as deny) is never overridden.
				if o.ID == *r.OverridesRuleID && scopeRank(r.ScopeType) > scopeRank(o.ScopeType) && !o.restricts() {
					drop[o.ID] = true
				}
			}
		}
		for _, o := range matched {
			if drop[o.ID] {
				ev.step("rule", o.ref(), "skipped", "overridden by a narrower rule that names it")
			}
		}
		matched = slices.DeleteFunc(matched, func(r Rule) bool { return drop[r.ID] })
	}
	maxS := s.AppMaxS
	if req.Kind == "techmode" {
		maxS = s.TechmodeMaxS
	}
	if len(matched) == 0 {
		ev.step("default", "default", "match", "no rule decides: support approval")
		return EvalResult{Action: "support_approval", MaxSeconds: maxS}
	}
	// A rule that would approve without a technician but does not match by exact identity (a signer, a path) never
	// approves automatically: it counts as support approval (D29, design 5). So does one that does not allow the working
	// folder the request names (review W1T3d2-L1): it stays matched, so its rank and its limits still count.
	// An action the server does not know reads as deny (review M4).
	downgrade := func(r Rule) string {
		if r.Action != "auto_approve" && r.Action != "user_confirm" {
			return ""
		}
		if !r.exactOnly() {
			return "it does not match by exact identity, so it cannot approve automatically"
		}
		if !r.allowsFolder(req) {
			return "it does not allow the working folder the request names, so it cannot approve automatically"
		}
		return ""
	}
	action := func(r Rule) string {
		if _, ok := actionRank[r.Action]; !ok {
			return "deny"
		}
		if downgrade(r) != "" {
			return "support_approval"
		}
		return r.Action
	}
	for _, r := range matched {
		switch {
		case action(r) == r.Action:
		case action(r) == "deny":
			ev.step("rule", r.ref(), "deny", "unknown action %q reads as deny", clip(r.Action, 40))
		default:
			ev.step("rule", r.ref(), "downgraded", "%s", downgrade(r))
		}
	}
	win := matched[0]
	for _, r := range matched[1:] {
		if actionRank[action(r)] < actionRank[action(win)] {
			win = r
		}
	}
	act := action(win)
	if act == "deny" {
		return EvalResult{Action: "deny", ReasonCode: "policy_denied", UserMessage: nonEmpty(win.UserMessage, s.DeniedText),
			RuleID: win.ID, RuleRevision: win.Revision, Rules: refs(matched)}
	}
	lim := intersect(matched, maxS)
	if len(matched) > 1 {
		ev.step("rule", "combination", "info", "%d rules apply: %s by %s; limits intersected: %ds, child policy %s, enforcement %s, scan %s",
			len(matched), act, win.ref(), lim.maxS, lim.child, lim.enforcement, map[bool]string{true: "required", false: "not required"}[lim.requireScan])
	}
	res := EvalResult{Action: act, RuleID: win.ID, RuleRevision: win.Revision, MaxSeconds: lim.maxS, ChildPolicy: lim.child,
		RequiredEnforcement: lim.enforcement, UserMessage: win.UserMessage, Rules: refs(matched)}
	if lim.enforcement == "strict" && !strict {
		ev.step("rule", win.ref(), "deny", "a rule that applies requires strict descendant control, which is unavailable")
		return deny("enforcement_unavailable", "This device cannot enforce the required process controls.")
	}
	if route == wire.RouteNativeUAC && (act == "auto_approve" || act == "user_confirm") {
		// D28, gate review C1 and its rerun ruling: automatic rules never approve a native prompt, whatever the device
		// reports. A rule would have approved this one; a technician decides, and sees why.
		ev.step("rule", win.ref(), "downgraded", "%s", nativeAutoRulesOff)
		ev.flags = append(ev.flags, nativeAutoRulesOff)
		ev.revocationDowngraded(win)
		ev.notices = append(ev.notices, "A rule would approve this Windows prompt, but automatic rules do not apply to Windows prompts; a technician decides.")
		return EvalResult{Action: "support_approval", MaxSeconds: res.MaxSeconds, ChildPolicy: res.ChildPolicy,
			RequiredEnforcement: res.RequiredEnforcement, Flags: []string{"auto_blocked"}, Rules: res.Rules}
	}
	switch act {
	case "security_review":
		res.Flags = []string{"security_review"}
	case "auto_approve", "user_confirm":
		if lim.requireScan && req.Evidence != nil && req.Evidence.scanResult() != "no_detection" {
			autoBlocked = append(autoBlocked, "a rule requires a clean scan")
		}
		if item != nil && item.digestless() {
			autoBlocked = append(autoBlocked, "the catalog item pins no digest")
		}
		if len(autoBlocked) > 0 {
			ev.step("rule", win.ref(), "downgraded", "automatic approval not allowed (%s): support approval", strings.Join(autoBlocked, ", "))
			ev.revocationDowngraded(win)
			return EvalResult{Action: "support_approval", MaxSeconds: res.MaxSeconds, ChildPolicy: res.ChildPolicy,
				RequiredEnforcement: res.RequiredEnforcement, Flags: []string{"auto_blocked"}, Rules: res.Rules}
		}
	}
	return res
}

// actionRank orders rule actions by precedence (D29): a lower rank wins.
var actionRank = map[string]int{"deny": 0, "security_review": 1, "support_approval": 2, "user_confirm": 3, "auto_approve": 4}

// childRank orders child policies from narrowest: no elevated children, each child needs its own rule, children the
// manifest declares.
var childRank = map[string]int{"none": 0, "each_needs_rule": 1, "manifest": 2}

// limits are the intersected limits of the rules that apply.
type limits struct {
	maxS        int
	child       string
	enforcement string
	requireScan bool
}

// intersect combines the limits of every rule that applies: the shortest time, the narrowest child policy, the
// strongest enforcement, and a scan when any rule requires one.
func intersect(rules []Rule, maxS int) limits {
	l := limits{maxS: maxS, child: "manifest", enforcement: "baseline"}
	for _, r := range rules {
		l.maxS = ruleMax(r, l.maxS)
		c := nonEmpty(r.ChildPolicy, "none")
		if rk, ok := childRank[c]; !ok || rk < childRank[l.child] {
			l.child = c
			if !ok {
				l.child = "none" // an unknown policy reads as the narrowest
			}
		}
		if r.RequireStrictDescendants {
			l.enforcement = "strict"
		}
		l.requireScan = l.requireScan || r.RequireScan
	}
	return l
}

func refs(rules []Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.ref()
	}
	return out
}

// routeUnavailableMessage is what the user is told when a route is not available on the device.
func routeUnavailableMessage(route wire.Route, kind string) string {
	switch {
	case route == wire.RouteNativeUAC:
		return "Asking IT from the Windows prompt is not available on this device. Use Admin Access on your desktop instead."
	case kind == "techmode":
		return "Technician Mode is not available on this device."
	case route == wire.RouteFixedTask:
		return "Restricted tasks are not available on this device."
	}
	return "Elevated applications are not available on this device."
}

// maxNativeArgs is the longest command line a native prompt may show and still be location_from_requester: longer
// readings count as cut until the capability matrix certifies them (D28, section 11.3).
const maxNativeArgs = 256

// nativeAutoRulesOff is the trace detail and flag when a rule would have approved a native prompt: automatic rules do
// not apply to the native route, whatever the device reports (D28, gate review C1 and its rerun ruling).
const nativeAutoRulesOff = "native_auto_rules_off"

// native applies D28 to a native prompt: the prompt kind, the evidence class, and the class reason decide who may
// approve (native_class.go keeps those rules). It returns a result and true when the request ends here; otherwise it
// adds what keeps the outcome from being automatic. Hard denies, the blocklist and the scan have already run on the
// request's evidence, whatever the class.
func (ev *evaluator) native(req evalRequest, autoBlocked *[]string) (EvalResult, bool) {
	n := req.Native
	s := ev.cfg.Settings
	if n == nil {
		ev.class = wire.EvidenceUnidentified
		ev.step("guardrail", "native", "deny", "the native request carries no prompt report")
		return deny("program_unidentified", "Admin Access could not tell which program this Windows prompt is for."), true
	}
	// Automatic rules do not apply to the native route, whatever the device reports (gate review C1, made permanent by
	// its rerun ruling).
	ev.step("guardrail", "native_auto_rules", "info", "automatic rules do not apply to Windows prompts")
	kind := n.Observation.Kind
	switch kind {
	case wire.PromptComClass:
		ev.step("guardrail", "prompt_kind", "deny", "COM elevation: the program that receives the elevated object is unknown")
		return deny("unsupported_route", "This kind of Windows prompt cannot be approved from the prompt. Ask IT through Admin Access on your desktop."), true
	case wire.PromptProgram:
		ev.step("guardrail", "prompt_kind", "pass", "a program prompt")
	default:
		*autoBlocked = append(*autoBlocked, fmt.Sprintf("a %s prompt reaches a technician at most", nonEmpty(string(kind), "unknown")))
		ev.step("guardrail", "prompt_kind", "info", "a %s prompt reaches a technician at most", nonEmpty(string(kind), "unknown"))
	}
	class := n.EvidenceClass
	if !slices.Contains(nativeClasses, class) {
		// identified included: nothing on a Windows prompt proves which file Windows starts (rerun R2).
		ev.class = wire.EvidenceUnidentified
		ev.step("guardrail", "evidence_class", "deny", "%q is not an evidence class of the native route", clip(string(class), 32))
		return deny("program_unidentified", "Admin Access could not tell which program this Windows prompt is for."), true
	}
	if why := nativeClassChecked(n, req.Evidence); why != "" {
		ev.step("guardrail", "class_reason", "downgraded", "%s", why)
		class = n.EvidenceClass // a prompt whose details were not read is unidentified (nativeDetailsChecked)
	}
	reason := ""
	if n.ClassReason != nil {
		reason = string(*n.ClassReason)
	}
	ev.class = class
	// N6: where the file's signature is trusted but its revocation is not good, the approver is told, and a rule that
	// would have approved says so too.
	if e := req.Evidence; e != nil && e.Signature.State == "trusted" {
		if rv := derefS(e.Signature.Revocation); rv != "good" {
			ev.revocation = nonEmpty(clip(rv, 32), "not reported")
		}
	}
	switch class {
	case wire.EvidenceUnidentified:
		if s.NativeUnidentified != wire.NativeUnidentifiedTechnician {
			ev.step("guardrail", "native_unidentified", "deny", "nothing identifies the program and the tenant does not allow technician review")
			return deny("program_unidentified", "Admin Access could not tell which program this Windows prompt is for, so it cannot be approved. Use Admin Access on your desktop instead."), true
		}
		ev.flags = append(ev.flags, "native_unidentified")
		ev.notices = append(ev.notices, "Nothing identifies the program this prompt is for. Approving lets Windows start whatever the prompt asked for, as a temporary administrator.",
			nativeUnknowns, unidentifiedReuseFor(n), "Approving it needs a technician with admin access security.")
		*autoBlocked = append(*autoBlocked, "unidentified prompt")
		ev.step("guardrail", "native_unidentified", "info", "nothing identifies the program: a technician who acknowledges that may approve")
	case wire.EvidenceDisplayed:
		if !nativeDisplayedAllowed(n, s.NativeDisplayed) {
			ev.step("guardrail", "native_displayed", "deny", "the prompt's class reason is %s, and the tenant lets only %s through",
				nonEmpty(reason, "not given"), wire.ClassLocationFromRequester)
			return deny("program_unexamined", "Admin Access could not examine the program's file, which IT requires here. Use Admin Access on your desktop instead."), true
		}
		ev.flags = append(ev.flags, "native_displayed")
		switch {
		case reason == string(wire.ClassLocationFromRequester):
			ev.notices = append(ev.notices, "Admin Access checked the file at the location the prompt showed (hash, signature, blocklist, scan). "+
				"The program that asked for elevation supplied that location, so Windows may start a different file; Admin Access finds out "+
				"only after that file has started, then ends it and raises an alert.")
		case req.Evidence != nil:
			ev.notices = append(ev.notices, "The broker opened and checked a file the prompt named (hash, signature, scan, blocklist), but the "+
				"prompt's class reason is "+nonEmpty(reason, "not given")+", so nothing ties that file to what Windows will start.")
		default:
			ev.notices = append(ev.notices, "The file was not examined: the blocklist, the scan and the signature were not checked ("+
				nonEmpty(reason, "only what the prompt showed is known")+").")
		}
		*autoBlocked = append(*autoBlocked, "a Windows prompt reaches a technician at most")
		ev.step("guardrail", "native_displayed", "info", "displayed (%s): a technician at most", nonEmpty(reason, "no reason given"))
	}
	// The acknowledgments a technician must give before approving (section 8).
	if len(nativeAcks(n)) > 0 {
		ev.ack = true
	}
	return EvalResult{}, false
}

func ruleMax(r Rule, limit int) int {
	if r.MaxSeconds > 0 && r.MaxSeconds < limit {
		return r.MaxSeconds
	}
	return limit
}

// waived reports whether an exception in force waives a restriction for this digest.
func (ev *evaluator) waived(restriction, sum string) bool {
	for _, e := range ev.cfg.Exceptions {
		if e.Restriction == restriction && (len(e.SHA256) == 0 || (sum != "" && slices.Contains(e.SHA256, sum))) {
			return true
		}
	}
	return false
}

// waivedExact is waived for restrictions an exception may lift only by naming the exact digest.
func (ev *evaluator) waivedExact(restriction, sum string) bool {
	for _, e := range ev.cfg.Exceptions {
		if e.Restriction == restriction && sum != "" && slices.Contains(e.SHA256, sum) {
			return true
		}
	}
	return false
}

// matchHardDeny returns the first deny entry the evidence matches. Identity entries need the original file name
// (from the version resource) and the signer subject together; the on-disk name never counts.
func matchHardDeny(entries []hardDeny, e *Evidence) *hardDeny {
	subject := ""
	if e.Signature.Subject != "" {
		sum := sha256.Sum256([]byte(e.Signature.Subject))
		subject = hex.EncodeToString(sum[:])
	}
	orig := strings.ToLower(e.Version.OriginalFilename)
	for i := range entries {
		h := &entries[i]
		if e.SHA256 != "" && slices.Contains(h.Match.SHA256, e.SHA256) {
			return h
		}
		if orig != "" && subject != "" && slices.Contains(lower(h.Match.OriginalFilename), orig) &&
			slices.Contains(h.Match.SignerSubjectSHA256, subject) {
			return h
		}
	}
	return nil
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
