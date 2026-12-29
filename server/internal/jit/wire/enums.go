// Package wire holds the JIT contract 2 relay types shared by the server and the broker (docs/jit-admin.md
// sections 4 to 7, 11 and 12). The JSON samples in docs/jit-samples/ are the reference: the broker's Rust types
// and these types both round-trip them in their tests.
//
// Values that carry authority (routes, evidence classes, attempt, decision and grant states) are refused when
// unknown, and in the reports required.go lists also when left out. Reason codes read an unknown value as "internal",
// as the broker does; tile phases read one as "unavailable"; the native_unidentified setting reads one as "deny".
package wire

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Contract versions (D31). A broker that registers with another proto gets update_required and nothing else.
const (
	Proto               = 2
	ManifestVersion     = 2
	GrantVersion        = 2
	PolicyVersion       = 2
	CapabilitiesVersion = 2
)

// Signature domains new in contract 2 (section 4.2).
const DomainGrantV2 = "itkj-jit-grant-v2"

// parseEnum reads a JSON string that must be one of names. With fallback set, an unknown value reads as fallback.
func parseEnum[T ~string](b []byte, names []T, fallback T, what string) (T, error) {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return "", err
	}
	if slices.Contains(names, T(s)) {
		return T(s), nil
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("unknown %s %q", what, s)
}

// Route is an execution route (D22).
type Route string

const (
	RouteFixedTask       Route = "fixed_task"
	RouteManagedLaunch   Route = "managed_launch"
	RouteNativeUAC       Route = "native_uac"
	RouteTechnicianLogin Route = "technician_login"
)

// Routes lists every route in contract order.
var Routes = []Route{RouteFixedTask, RouteManagedLaunch, RouteNativeUAC, RouteTechnicianLogin}

func (v *Route) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, Routes, "", "route")
	return
}

// Identity is whose rights the work runs with (D22).
type Identity string

const (
	IdentityTempAccount Identity = "temp_account"
	IdentityBrokerTask  Identity = "broker_task"
	IdentityTempLogin   Identity = "temp_login"
)

var identities = []Identity{IdentityTempAccount, IdentityBrokerTask, IdentityTempLogin}

func (v *Identity) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, identities, "", "identity")
	return
}

// EvidenceClass is how much the broker could verify about what a native prompt runs (D28).
type EvidenceClass string

const (
	EvidenceIdentified   EvidenceClass = "identified"
	EvidenceDisplayed    EvidenceClass = "displayed"
	EvidenceUnidentified EvidenceClass = "unidentified"
)

var evidenceClasses = []EvidenceClass{EvidenceIdentified, EvidenceDisplayed, EvidenceUnidentified}

func (v *EvidenceClass) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, evidenceClasses, "", "evidence class")
	return
}

// DecisionState is the state of a decision and its slot (D23).
type DecisionState string

const (
	DecisionRedeemable DecisionState = "redeemable"
	DecisionReserved   DecisionState = "reserved"
	DecisionSpent      DecisionState = "spent"
	DecisionExpired    DecisionState = "expired"
	DecisionRevoked    DecisionState = "revoked"
)

var decisionStates = []DecisionState{DecisionRedeemable, DecisionReserved, DecisionSpent, DecisionExpired, DecisionRevoked}

func (v *DecisionState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, decisionStates, "", "decision state")
	return
}

// AttemptState is the state of one Run now or native attempt (D23).
type AttemptState string

const (
	AttemptObserved AttemptState = "observed"
	AttemptVerified AttemptState = "verified"
	AttemptWaiting  AttemptState = "waiting"
	AttemptReady    AttemptState = "ready"
	AttemptReleased AttemptState = "released"
	AttemptCanceled AttemptState = "canceled"
	AttemptStale    AttemptState = "stale"
	AttemptExpired  AttemptState = "expired"
)

var attemptStates = []AttemptState{AttemptObserved, AttemptVerified, AttemptWaiting, AttemptReady, AttemptReleased,
	AttemptCanceled, AttemptStale, AttemptExpired}

func (v *AttemptState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, attemptStates, "", "attempt state")
	return
}

// AttemptEnd is the state an attempt_state frame may set: the server can end an attempt and never make one ready.
type AttemptEnd string

const (
	AttemptEndCanceled AttemptEnd = "canceled"
	AttemptEndStale    AttemptEnd = "stale"
	AttemptEndExpired  AttemptEnd = "expired"
)

func (v *AttemptEnd) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []AttemptEnd{AttemptEndCanceled, AttemptEndStale, AttemptEndExpired}, "", "attempt end")
	return
}

// GrantFate is what the broker reports about a grant (D23): the only thing that frees a slot.
type GrantFate string

const (
	GrantConsumed GrantFate = "consumed"
	GrantVoid     GrantFate = "void"
)

func (v *GrantFate) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []GrantFate{GrantConsumed, GrantVoid}, "", "grant state")
	return
}

// LeaseState is a lease's state (D25). access_closed is final; closure_unverified needs a technician.
type LeaseState string

const (
	LeaseStarting          LeaseState = "starting"
	LeaseActive            LeaseState = "active"
	LeaseClosing           LeaseState = "closing"
	LeaseAccessClosed      LeaseState = "access_closed"
	LeaseClosureUnverified LeaseState = "closure_unverified"
)

var leaseStates = []LeaseState{LeaseStarting, LeaseActive, LeaseClosing, LeaseAccessClosed, LeaseClosureUnverified}

func (v *LeaseState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, leaseStates, "", "lease state")
	return
}

// LeaseKind is a lease's kind on the relay; native is the native route's (D27).
type LeaseKind string

const (
	LeaseKindApp      LeaseKind = "app"
	LeaseKindTask     LeaseKind = "task"
	LeaseKindLogin    LeaseKind = "login"
	LeaseKindTechmode LeaseKind = "techmode"
	LeaseKindNative   LeaseKind = "native"
)

func (v *LeaseKind) UnmarshalJSON(b []byte) (err error) {
	kinds := []LeaseKind{LeaseKindApp, LeaseKindTask, LeaseKindLogin, LeaseKindTechmode, LeaseKindNative}
	*v, err = parseEnum(b, kinds, "", "lease kind")
	return
}

// DisposalState is how far removing what is left after access closure got (D25).
type DisposalState string

const (
	DisposalNotRequired  DisposalState = "not_required"
	DisposalPending      DisposalState = "pending"
	DisposalRetrying     DisposalState = "retrying"
	DisposalComplete     DisposalState = "complete"
	DisposalIntervention DisposalState = "intervention"
)

var disposalStates = []DisposalState{DisposalNotRequired, DisposalPending, DisposalRetrying, DisposalComplete,
	DisposalIntervention}

func (v *DisposalState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, disposalStates, "", "disposal state")
	return
}

// ExchangeState is the native route's credential exchange (D27).
type ExchangeState string

const (
	ExchangePrepared      ExchangeState = "prepared"
	ExchangeReleased      ExchangeState = "released"
	ExchangeAuthenticated ExchangeState = "authenticated"
	ExchangeStarted       ExchangeState = "started"
	ExchangeFailed        ExchangeState = "failed"
	ExchangeUnused        ExchangeState = "unused"
	ExchangeDropped       ExchangeState = "dropped"
	ExchangeUnconfirmed   ExchangeState = "unconfirmed"
)

var exchangeStates = []ExchangeState{ExchangePrepared, ExchangeReleased, ExchangeAuthenticated, ExchangeStarted,
	ExchangeFailed, ExchangeUnused, ExchangeDropped, ExchangeUnconfirmed}

func (v *ExchangeState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, exchangeStates, "", "exchange state")
	return
}

// WorkloadState is what ran under a native lease (D27).
type WorkloadState string

const (
	WorkloadNotStarted WorkloadState = "not_started"
	WorkloadRunning    WorkloadState = "running"
	WorkloadEnded      WorkloadState = "ended"
	WorkloadNoProcess  WorkloadState = "no_process"
	WorkloadTerminated WorkloadState = "terminated"
)

var workloadStates = []WorkloadState{WorkloadNotStarted, WorkloadRunning, WorkloadEnded, WorkloadNoProcess,
	WorkloadTerminated}

func (v *WorkloadState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, workloadStates, "", "workload state")
	return
}

// RouteState is a route's state in the capability report (D26).
type RouteState string

const (
	RouteCertified   RouteState = "certified"
	RouteHandoff     RouteState = "handoff"
	RouteUnsupported RouteState = "unsupported"
	RouteOff         RouteState = "off"
)

func (v *RouteState) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []RouteState{RouteCertified, RouteHandoff, RouteUnsupported, RouteOff}, "", "route state")
	return
}

// ObservationLevel is what the broker can read from a native prompt (D28).
type ObservationLevel string

const (
	ObservationPath          ObservationLevel = "path"
	ObservationNamePublisher ObservationLevel = "name_publisher"
	ObservationNone          ObservationLevel = "none"
)

func (v *ObservationLevel) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []ObservationLevel{ObservationPath, ObservationNamePublisher, ObservationNone}, "",
		"observation level")
	return
}

// Continuation is how a native prompt continues after approval on a configuration (section 12). "auto" (measured
// by gate P1) also allows "user_yes"; it applies only with the native_auto_continue setting on (U2).
type Continuation string

const (
	ContinuationUserYes Continuation = "user_yes"
	ContinuationAuto    Continuation = "auto"
)

func (v *Continuation) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []Continuation{ContinuationUserYes, ContinuationAuto}, "", "continuation")
	return
}

// AutoRules says whether automatic rules may approve a native prompt on a configuration (D28, section 12). It is
// "on" only where the matrix row records the prototype reruns R1 and R2; until then evaluation sends every native
// prompt to a technician and records why. Unknown reads as off.
type AutoRules string

const (
	AutoRulesOn  AutoRules = "on"
	AutoRulesOff AutoRules = "off"
)

func (v *AutoRules) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []AutoRules{AutoRulesOn, AutoRulesOff}, AutoRulesOff, "auto_rules")
	return
}

// TilePhase is what the provider tile shows (section 3.4). Unknown reads as unavailable.
type TilePhase string

const (
	TileChecking     TilePhase = "checking"
	TileAllowed      TilePhase = "allowed"
	TileAskReason    TilePhase = "ask_reason"
	TileSent         TilePhase = "sent"
	TileStillWaiting TilePhase = "still_waiting"
	TileApproved     TilePhase = "approved"
	TileReleased     TilePhase = "released"
	TileDenied       TilePhase = "denied"
	TileEnded        TilePhase = "ended"
	TileHandoff      TilePhase = "handoff"
	TileUnavailable  TilePhase = "unavailable"
)

var tilePhases = []TilePhase{TileChecking, TileAllowed, TileAskReason, TileSent, TileStillWaiting, TileApproved,
	TileReleased, TileDenied, TileEnded, TileHandoff, TileUnavailable}

func (v *TilePhase) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, tilePhases, TileUnavailable, "tile phase")
	return
}

// NativeUnidentified is what the native route does with a prompt nothing could be read from (D28).
type NativeUnidentified string

const (
	NativeUnidentifiedTechnician NativeUnidentified = "technician"
	NativeUnidentifiedDeny       NativeUnidentified = "deny"
)

func (v *NativeUnidentified) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []NativeUnidentified{NativeUnidentifiedTechnician, NativeUnidentifiedDeny},
		NativeUnidentifiedDeny, "native_unidentified")
	return
}

// NativeDisplayed says whether a technician may approve a native prompt of class displayed, examined or not (D28).
// "deny" refuses every displayed prompt. Unknown reads as "deny".
type NativeDisplayed string

const (
	NativeDisplayedTechnician NativeDisplayed = "technician"
	NativeDisplayedDeny       NativeDisplayed = "deny"
)

func (v *NativeDisplayed) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []NativeDisplayed{NativeDisplayedTechnician, NativeDisplayedDeny}, NativeDisplayedDeny,
		"native_displayed")
	return
}

// PromptKind is what a native prompt asks for (section 11.3). Unknown values are refused: the kind decides who may
// approve.
type PromptKind string

const (
	PromptProgram          PromptKind = "program"
	PromptInstallerPackage PromptKind = "installer_package"
	PromptComClass         PromptKind = "com_class"
	PromptPackagedApp      PromptKind = "packaged_app"
	PromptUnknown          PromptKind = "unknown"
)

func (v *PromptKind) UnmarshalJSON(b []byte) (err error) {
	kinds := []PromptKind{PromptProgram, PromptInstallerPackage, PromptComClass, PromptPackagedApp, PromptUnknown}
	*v, err = parseEnum(b, kinds, "", "prompt kind")
	return
}

// ClassReason says why a native prompt has the evidence class it has (D28, section 11.3): the first check that
// failed, or location_from_requester when every check passed. Since the gate review's rerun ruling a native prompt
// is displayed or unidentified, never identified, and its class reason is never null. The approval wording depends
// on it, so unknown values are refused.
type ClassReason string

const (
	ClassPathNotShown          ClassReason = "path_not_shown"
	ClassPathUnparsed          ClassReason = "path_unparsed"
	ClassFileUnreadable        ClassReason = "file_unreadable"
	ClassLocationUserWritable  ClassReason = "location_user_writable"
	ClassPublisherInconsistent ClassReason = "publisher_inconsistent"
	ClassCommandLineIncomplete ClassReason = "command_line_incomplete"
	ClassNotAProgram           ClassReason = "not_a_program"
	ClassNotAFile              ClassReason = "not_a_file"
	ClassLayoutUnknown         ClassReason = "layout_unknown"
	// ClassDetailsNotRead: the broker read no details line from the prompt, whatever the reason (the opening of "Show
	// more details" not certified, its guard's checks failed, or the opening or the reading after it failed). The
	// class is unidentified: the prompt kind, the location, and the command line are unknown, no file was examined,
	// and the first process cannot be compared (coordinator decision of 2026-12-09, from Fable's ND-H1).
	ClassDetailsNotRead ClassReason = "details_not_read"
	// ClassLocationFromRequester: every check passed for the file the prompt's location line names. The requesting
	// program supplied that line, so it does not say which file Windows starts (rerun R2).
	ClassLocationFromRequester ClassReason = "location_from_requester"
)

func (v *ClassReason) UnmarshalJSON(b []byte) (err error) {
	reasons := []ClassReason{ClassPathNotShown, ClassPathUnparsed, ClassFileUnreadable, ClassLocationUserWritable,
		ClassPublisherInconsistent, ClassCommandLineIncomplete, ClassNotAProgram, ClassNotAFile, ClassLayoutUnknown,
		ClassDetailsNotRead, ClassLocationFromRequester}
	*v, err = parseEnum(b, reasons, "", "class reason")
	return
}

// NativeAutoContinue says whether a native prompt may continue without a second Yes after approval (U2, section
// 11.4). Unknown reads as "off".
type NativeAutoContinue string

const (
	NativeAutoContinueOn  NativeAutoContinue = "on"
	NativeAutoContinueOff NativeAutoContinue = "off"
)

func (v *NativeAutoContinue) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, []NativeAutoContinue{NativeAutoContinueOn, NativeAutoContinueOff}, NativeAutoContinueOff,
		"native_auto_continue")
	return
}

// ReasonCode is a reason category (section 7). Unknown reads as internal.
type ReasonCode string

// ReasonCodes lists every reason code in contract order. The same list is REASON_CODES in the broker's
// jit-common ui.rs and REASON_CODES in web/src/pages/jit/contract.ts; TestReasonCodesMatchEverywhere checks it.
// cleanup_pending is retired: no longer sent, and kept so the three lists stay the same.
var ReasonCodes = []ReasonCode{
	"policy_denied",
	"malware_detected",
	"stale_evidence",
	"scan_unavailable",
	"authentication_required",
	"outside_technician_scope",
	"changed_artifact",
	"changed_session",
	"expired_grant",
	"already_consumed",
	"enforcement_unavailable",
	"connectivity_required",
	"launch_failed",
	"cleanup_pending",
	"rate_limited",
	"cooldown",
	"unsupported_artifact",
	"halted",
	"journal_unavailable",
	"bad_request",
	"stale_attempt",
	"unsupported_route",
	"execution_unconfirmed",
	"access_closure_unverified",
	"disposal_pending",
	"scan_pending",
	"approval_expired",
	"update_required",
	"consumer_unverified",
	"program_unidentified",
	"evidence_changed",
	"prompt_closed",
	"native_wait_expired",
	"credential_unused",
	"sign_in_failed",
	"native_mismatch",
	"credential_dropped",
	"sign_in_unobserved",
	"program_unexamined",
	"native_route_held",
	"grant_reused",
	"techmode_ended",
	"device_client_changed",
	"internal",
}

func (v *ReasonCode) UnmarshalJSON(b []byte) (err error) {
	*v, err = parseEnum(b, ReasonCodes, "internal", "reason code")
	return
}
