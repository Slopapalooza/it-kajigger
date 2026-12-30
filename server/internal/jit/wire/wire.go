package wire

import "encoding/json"

// Every field is always written, null when absent, as in docs/jit-samples/. Slices that the contract shows as
// lists must be non-nil when written (an empty list, not null).

// Up envelope kinds new in contract 2 (section 4.3).
const (
	UpAttempt       = "attempt"
	UpAttemptUpdate = "attempt_update"
	UpGrantState    = "grant_state"
	UpNativeAttempt = "native_attempt"
)

// Down frame kinds new in contract 2 (section 4.4). None of them grants anything; only a signed grant does.
const (
	DownDecision     = "decision"
	DownLaunchIntent = "launch_intent"
	DownGrantQuery   = "grant_query"
	DownAttemptState = "attempt_state"
)

// ---------------------------------------------------------------- shared parts

// Requester is the Windows user a request is for.
type Requester struct {
	SID       string `json:"sid"`
	Name      string `json:"name"`
	LogonID   string `json:"logon_id"`
	SessionID uint32 `json:"session_id"`
}

// Technician names an approving or acting technician.
type Technician struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// HostFacts are what the broker verified about the process hosting a native prompt (D27).
type HostFacts struct {
	Image         string  `json:"image"`
	PID           uint32  `json:"pid"`
	CreatedAt     string  `json:"created_at"`
	SessionID     uint32  `json:"session_id"`
	UserSID       string  `json:"user_sid"`
	Integrity     string  `json:"integrity"`
	Signer        *string `json:"signer"`
	ParentImage   *string `json:"parent_image"`
	ParentService *string `json:"parent_service"`
	Verified      bool    `json:"verified"`
}

// Observation is what the observer read from a native prompt (D28). Untrusted text: shown as read.
type Observation struct {
	ReadAt            string     `json:"read_at"`
	Reader            string     `json:"reader"`
	Kind              PromptKind `json:"kind"`
	ProgramName       *string    `json:"program_name"`
	Publisher         *string    `json:"publisher"`
	PublisherVerified *bool      `json:"publisher_verified"`
	Origin            *string    `json:"origin"`
	Path              *string    `json:"path"`
	// Arguments has the file evidence's shape. Null when the prompt showed none, which never equals an empty command line
	// in a rule match; a cut or redacted command line makes the prompt displayed at best (M11).
	Arguments *ArgumentsEvidence `json:"arguments"`
	// CLSID is set for COM elevation only.
	CLSID *string `json:"clsid"`
	// DetailsOpened says the observer opened the prompt's own "Show more details" to read the path (U4).
	DetailsOpened bool `json:"details_opened"`
}

// ---------------------------------------------------------------- register and capabilities (D26, D31)

// Register is the contract 2 register body.
type Register struct {
	PublicKey     string       `json:"public_key"`
	BrokerVersion string       `json:"broker_version"`
	Proto         int          `json:"proto"`
	OS            OSFacts      `json:"os"`
	Capabilities  Capabilities `json:"capabilities"`
	Pins          *PinIDs      `json:"pins"`
}

type OSFacts struct {
	Build       string `json:"build"`
	ProductType string `json:"product_type"`
	Arch        string `json:"arch"`
}

type PinIDs struct {
	PolicyKeyID string `json:"policy_key_id"`
	GrantKeyID  string `json:"grant_key_id"`
}

// Capabilities is the capability report v2 (section 12).
type Capabilities struct {
	V         int           `json:"v"`
	MatrixRev string        `json:"matrix_rev"`
	OS        CapOS         `json:"os"`
	Security  SecurityFacts `json:"security"`
	Providers Providers     `json:"providers"`
	Routes    RouteReports  `json:"routes"`
	Surfaces  []SurfaceRow  `json:"surfaces"`
	IsVM      bool          `json:"is_vm"`
	Offline   bool          `json:"offline"`
}

type CapOS struct {
	Build          string  `json:"build"`
	FeatureRelease *string `json:"feature_release"`
	ProductType    string  `json:"product_type"`
	Arch           string  `json:"arch"`
}

type SecurityFacts struct {
	AdminProtection     bool                    `json:"admin_protection"`
	UAC                 UACFacts                `json:"uac"`
	AppControl          string                  `json:"app_control"`
	AppLocker           string                  `json:"applocker"`
	CredentialGuard     *bool                   `json:"credential_guard"`
	LSAProtection       *bool                   `json:"lsa_protection"`
	HVCI                *bool                   `json:"hvci"`
	Join                string                  `json:"join"`
	CredentialProviders CredentialProviderFacts `json:"credential_providers"`
	LogonRights         LogonRightFacts         `json:"logon_rights"`
}

type UACFacts struct {
	Enabled         bool   `json:"enabled"`
	UserPrompt      string `json:"user_prompt"`
	SecureDesktop   bool   `json:"secure_desktop"`
	EnumerateAdmins bool   `json:"enumerate_admins"`
}

// CredentialProviderFacts counts other products' sign-in add-ons. Unverified is how many of ThirdParty are not validly
// signed or can be changed by someone other than an administrator (0 from brokers that do not report it).
type CredentialProviderFacts struct {
	ThirdParty int `json:"third_party"`
	Unverified int `json:"unverified"`
	Filters    int `json:"filters"`
}

type LogonRightFacts struct {
	TempAccountInteractive string `json:"temp_account_interactive"`
	SmartcardRequired      bool   `json:"smartcard_required"`
}

type Providers struct {
	Scan        ScanProvider        `json:"scan"`
	Enforcement EnforcementProvider `json:"enforcement"`
}

type ScanProvider struct {
	Engine   string `json:"engine"`
	OnDemand bool   `json:"on_demand"`
}

type EnforcementProvider struct {
	Profile string `json:"profile"`
	Rev     int    `json:"rev"`
	Strict  bool   `json:"strict"`
}

// RouteReports has one entry per route.
type RouteReports struct {
	FixedTask       RouteReport `json:"fixed_task"`
	ManagedLaunch   RouteReport `json:"managed_launch"`
	NativeUAC       RouteReport `json:"native_uac"`
	TechnicianLogin RouteReport `json:"technician_login"`
}

// RouteReport is one route's state on the device. Reason is a route reason (docs/jit-admin.md section 12.1) when
// the state is not certified; Observation, Continuation, and AutoRules are set for the native route only, and so is
// AcceptanceTested, where the route is certified: whether the lab ran the acceptance tests on that Windows release.
type RouteReport struct {
	State        RouteState        `json:"state"`
	AdapterRev   int               `json:"adapter_rev"`
	Reason       *string           `json:"reason"`
	Identity     Identity          `json:"identity"`
	Observation  *ObservationLevel `json:"observation"`
	Continuation *Continuation     `json:"continuation"`
	AutoRules    *AutoRules        `json:"auto_rules"`

	AcceptanceTested *bool `json:"acceptance_tested"`
}

type SurfaceRow struct {
	Surface             string  `json:"surface"`
	Route               *Route  `json:"route"`
	Detected            string  `json:"detected"`
	Evidence            string  `json:"evidence"`
	ExactBinding        bool    `json:"exact_binding"`
	BrokerLaunch        bool    `json:"broker_launch"`
	NativeContinuation  bool    `json:"native_continuation"`
	ExecutionPrevention bool    `json:"execution_prevention"`
	ClosureVerified     bool    `json:"closure_verified"`
	Alternative         *string `json:"alternative"`
}

// ---------------------------------------------------------------- request, attempts, grant state (D23, D27)

// Request is the contract 2 request body.
type Request struct {
	LocalID         string          `json:"local_id"`
	Requester       Requester       `json:"requester"`
	Kind            string          `json:"kind"`
	Route           Route           `json:"route"`
	ManifestVersion int             `json:"manifest_version"`
	ManifestDigest  string          `json:"manifest_digest"`
	Evidence        *Evidence       `json:"evidence"`
	Reason          string          `json:"reason"`
	Ticket          *string         `json:"ticket"`
	ItemID          *string         `json:"item_id"`
	Params          json.RawMessage `json:"params"`
	LocalDecision   *LocalDecision  `json:"local_decision"`
	Attempts        int             `json:"attempts"`
	Native          *NativeRequest  `json:"native"`
	HandoffAttempt  *string         `json:"handoff_attempt"`
}

type LocalDecision struct {
	Action       string  `json:"action"`
	RuleID       *string `json:"rule_id"`
	RuleRevision *int64  `json:"rule_revision"`
}

type NativeRequest struct {
	AttemptID      string        `json:"attempt_id"`
	PromptID       string        `json:"prompt_id"`
	EvidenceClass  EvidenceClass `json:"evidence_class"`
	ClassReason    *ClassReason  `json:"class_reason"`
	Observation    Observation   `json:"observation"`
	Host           HostFacts     `json:"host"`
	RequesterBasis string        `json:"requester_basis"`
	Initiator      string        `json:"initiator"`
	// SentByUser says the user's Yes sent the request (false: the broker sent it early under "allowed"). Only then
	// may the grant say continuation "auto" (section 11.4).
	SentByUser bool `json:"sent_by_user"`
}

// Attempt asks for one attempt-bound grant (D23).
type Attempt struct {
	AttemptID       string         `json:"attempt_id"`
	LocalID         string         `json:"local_id"`
	RequestID       int64          `json:"request_id"`
	DecisionID      int64          `json:"decision_id"`
	SlotID          string         `json:"slot_id"`
	Route           Route          `json:"route"`
	ManifestVersion int            `json:"manifest_version"`
	ManifestDigest  string         `json:"manifest_digest"`
	Requester       Requester      `json:"requester"`
	State           AttemptState   `json:"state"`
	CreatedAt       string         `json:"created_at"`
	ExpiresAt       string         `json:"expires_at"`
	IntentID        *string        `json:"intent_id"`
	Native          *AttemptNative `json:"native"`
}

type AttemptNative struct {
	PromptID      string        `json:"prompt_id"`
	EvidenceClass EvidenceClass `json:"evidence_class"`
	Host          HostFacts     `json:"host"`
}

type AttemptUpdate struct {
	AttemptID  string       `json:"attempt_id"`
	LocalID    string       `json:"local_id"`
	State      AttemptState `json:"state"`
	ReasonCode *ReasonCode  `json:"reason_code"`
	Message    *string      `json:"message"`
	GrantID    *string      `json:"grant_id"`
	LeaseID    *string      `json:"lease_id"`
	At         string       `json:"at"`
}

// GrantState is the broker's answer to a grant. The server frees the slot on it, and only on it.
type GrantState struct {
	GrantID    string      `json:"grant_id"`
	AttemptID  *string     `json:"attempt_id"`
	SlotID     *string     `json:"slot_id"`
	State      GrantFate   `json:"state"`
	ReasonCode *ReasonCode `json:"reason_code"`
	At         string      `json:"at"`
}

type NativeAttempt struct {
	AttemptID     string        `json:"attempt_id"`
	PromptID      string        `json:"prompt_id"`
	LocalID       *string       `json:"local_id"`
	Requester     Requester     `json:"requester"`
	Host          HostFacts     `json:"host"`
	State         AttemptState  `json:"state"`
	EvidenceClass EvidenceClass `json:"evidence_class"`
	Observation   Observation   `json:"observation"`
	Preview       TilePhase     `json:"preview"`
	ReasonCode    *ReasonCode   `json:"reason_code"`
	At            string        `json:"at"`
}

// ---------------------------------------------------------------- lease v2 (D25, D27)

type Lease struct {
	LeaseID     string          `json:"lease_id"`
	GrantID     *string         `json:"grant_id"`
	LocalID     *string         `json:"local_id"`
	AttemptID   *string         `json:"attempt_id"`
	Route       Route           `json:"route"`
	Kind        LeaseKind       `json:"kind"`
	State       LeaseState      `json:"state"`
	StartedAt   string          `json:"started_at"`
	Deadline    string          `json:"deadline"`
	Account     *LeaseAccount   `json:"account"`
	LogonID     *string         `json:"logon_id"`
	Process     *LeaseProcess   `json:"process"`
	Children    []LeaseChild    `json:"children"`
	ParentLease *string         `json:"parent_lease"`
	Technician  *string         `json:"technician"`
	Access      AccessReport    `json:"access"`
	Disposal    DisposalReport  `json:"disposal"`
	Exchange    *ExchangeReport `json:"exchange"`
	Workload    *WorkloadReport `json:"workload"`
	NoRecord    bool            `json:"no_record"`
	Details     []string        `json:"details"`
}

type LeaseAccount struct {
	SID     string `json:"sid"`
	Name    string `json:"name"`
	State   string `json:"state"`
	Profile string `json:"profile"`
}

type LeaseProcess struct {
	PID       uint32  `json:"pid"`
	Image     string  `json:"image"`
	CreatedAt *string `json:"created_at"`
}

type LeaseChild struct {
	PID   uint32 `json:"pid"`
	Image string `json:"image"`
}

type AccessReport struct {
	Checks   []AccessCheck `json:"checks"`
	ClosedAt *string       `json:"closed_at"`
}

type AccessCheck struct {
	Check  string  `json:"check"`
	Result string  `json:"result"`
	Detail *string `json:"detail"`
}

type DisposalReport struct {
	State     DisposalState  `json:"state"`
	Steps     []DisposalStep `json:"steps"`
	UpdatedAt string         `json:"updated_at"`
}

type DisposalStep struct {
	Step     string  `json:"step"`
	Result   string  `json:"result"`
	Attempts int     `json:"attempts"`
	Detail   *string `json:"detail"`
}

type ExchangeReport struct {
	State              ExchangeState `json:"state"`
	PreparedAt         *string       `json:"prepared_at"`
	ReleasedAt         *string       `json:"released_at"`
	AuthenticatedAt    *string       `json:"authenticated_at"`
	StartedAt          *string       `json:"started_at"`
	CredentialClosedAt *string       `json:"credential_closed_at"`
	ReasonCode         *ReasonCode   `json:"reason_code"`
}

type WorkloadReport struct {
	State        WorkloadState `json:"state"`
	FirstProcess *FirstProcess `json:"first_process"`
	EndedAt      *string       `json:"ended_at"`
	Untracked    []LeaseChild  `json:"untracked"`
	// ReasonCode says why the workload reached its state, for example native_mismatch with terminated (delegation
	// item 76). Optional; absent unless set.
	ReasonCode *ReasonCode `json:"reason_code,omitempty"`
}

type FirstProcess struct {
	PID       uint32 `json:"pid"`
	Image     string `json:"image"`
	CreatedAt string `json:"created_at"`
	// Matches compares the first process with the file the broker held, for any program prompt whose file was held,
	// by file identity; null where no file was held or no first process was seen.
	Matches *bool `json:"matches"`
	// SHA256 is the hash of the image that ran, whenever the broker could read it (delegation items 75 and 76);
	// absent otherwise, and the page then shows the hash as not reported.
	SHA256 *string `json:"sha256,omitempty"`
}

// ---------------------------------------------------------------- down frames (section 4.4)

// Decision tells the broker what was decided. Unsigned: it authorizes nothing.
type Decision struct {
	LocalID     string         `json:"local_id"`
	RequestID   int64          `json:"request_id"`
	DecisionID  int64          `json:"decision_id"`
	State       DecisionState  `json:"state"`
	Route       Route          `json:"route"`
	ApprovedAt  *string        `json:"approved_at"`
	RedeemUntil *string        `json:"redeem_until"`
	SlotID      *string        `json:"slot_id"`
	Actor       string         `json:"actor"`
	Approver    *Technician    `json:"approver"`
	Limits      DecisionLimits `json:"limits"`
	ReasonCode  *ReasonCode    `json:"reason_code"`
	UserMessage *string        `json:"user_message"`
}

type DecisionLimits struct {
	ExecutionSeconds    int    `json:"execution_seconds"`
	ChildPolicy         string `json:"child_policy"`
	ChildPolicyEnforced bool   `json:"child_policy_enforced"`
	MaxLaunches         int    `json:"max_launches"`
}

// LaunchIntent asks the broker to start a catalog item inside a Technician Mode lease; the broker answers with an
// attempt, and the item starts only on that attempt's grant.
type LaunchIntent struct {
	IntentID    string          `json:"intent_id"`
	LocalID     string          `json:"local_id"`
	RequestID   int64           `json:"request_id"`
	DecisionID  int64           `json:"decision_id"`
	SlotID      string          `json:"slot_id"`
	LeaseID     string          `json:"lease_id"`
	ItemID      string          `json:"item_id"`
	Params      json.RawMessage `json:"params"`
	Technician  Technician      `json:"technician"`
	RequestedAt string          `json:"requested_at"`
	ExpiresAt   string          `json:"expires_at"`
}

type GrantQuery struct {
	GrantID   string  `json:"grant_id"`
	AttemptID *string `json:"attempt_id"`
	SlotID    *string `json:"slot_id"`
}

type AttemptStateFrame struct {
	AttemptID  string      `json:"attempt_id"`
	LocalID    string      `json:"local_id"`
	State      AttemptEnd  `json:"state"`
	ReasonCode *ReasonCode `json:"reason_code"`
	Message    *string     `json:"message"`
}

// ---------------------------------------------------------------- grant v2 (section 5)

// Grant is the grant statement v2, signed under DomainGrantV2.
type Grant struct {
	V                   int             `json:"v"`
	Type                string          `json:"type"`
	GrantID             string          `json:"grant_id"`
	Nonce               string          `json:"nonce"`
	Issuer              string          `json:"issuer"`
	Aud                 string          `json:"aud"`
	DeviceID            int64           `json:"device_id"`
	ClientID            *int64          `json:"client_id"`
	BootID              string          `json:"boot_id"`
	RequestID           *int64          `json:"request_id"`
	RequestVersion      *int64          `json:"request_version"`
	DecisionID          *int64          `json:"decision_id"`
	LocalID             *string         `json:"local_id"`
	AttemptID           *string         `json:"attempt_id"`
	SlotID              *string         `json:"slot_id"`
	Route               *Route          `json:"route"`
	AdapterRev          *int            `json:"adapter_rev"`
	Identity            *Identity       `json:"identity"`
	EnforcementRev      *int            `json:"enforcement_rev"`
	Evidence            *GrantEvidence  `json:"evidence"`
	Requester           *GrantRequester `json:"requester"`
	Technician          *Technician     `json:"technician"`
	Operation           *Operation      `json:"operation"`
	PrivilegeMode       string          `json:"privilege_mode"`
	ChildPolicy         *string         `json:"child_policy"`
	ChildPolicyEnforced bool            `json:"child_policy_enforced"`
	RequiredEnforcement string          `json:"required_enforcement"`
	PolicyRevision      int64           `json:"policy_revision"`
	IssuedAt            string          `json:"issued_at"`
	RedeemBy            string          `json:"redeem_by"`
	ExecutionSeconds    int             `json:"execution_seconds"`
	ClosureGraceSeconds int             `json:"closure_grace_seconds"`
	MaxLaunches         int             `json:"max_launches"`
	LeaseID             *string         `json:"lease_id"`
	Login               json.RawMessage `json:"login"`
	Techmode            json.RawMessage `json:"techmode"`
	Native              *GrantNative    `json:"native"`
}

// Grant types new in contract 2.
const GrantTypeNativeRelease = "native_release"

type GrantRequester struct {
	SID       string `json:"sid"`
	LogonID   string `json:"logon_id"`
	SessionID uint32 `json:"session_id"`
}

type GrantEvidence struct {
	MaxAgeS     int            `json:"max_age_s"`
	ScanMaxAgeS int            `json:"scan_max_age_s"`
	RequireScan bool           `json:"require_scan"`
	Class       *EvidenceClass `json:"class"`
}

type Operation struct {
	ManifestVersion int             `json:"manifest_version"`
	ManifestDigest  *string         `json:"manifest_digest"`
	SHA256          *string         `json:"sha256"`
	Arguments       *string         `json:"arguments"`
	WorkingDir      *string         `json:"working_dir"`
	ItemID          *string         `json:"item_id"`
	Params          json.RawMessage `json:"params"`
}

// GrantNative names the one prompt a native_release grant may release a credential to (D27).
type GrantNative struct {
	PromptID      string         `json:"prompt_id"`
	Consumer      NativeConsumer `json:"consumer"`
	EvidenceClass EvidenceClass  `json:"evidence_class"`
	AuthS         int            `json:"auth_s"`
	QuietS        int            `json:"quiet_s"`
	// Continuation is "auto" only when the approver was told the work starts without a second Yes (section 11.4).
	Continuation Continuation `json:"continuation"`
}

type NativeConsumer struct {
	Image     string `json:"image"`
	PID       uint32 `json:"pid"`
	CreatedAt string `json:"created_at"`
	SessionID uint32 `json:"session_id"`
}

// ---------------------------------------------------------------- policy v2 (section 6)

type Policy struct {
	V              int             `json:"v"`
	Revision       int64           `json:"revision"`
	DeviceID       int64           `json:"device_id"`
	ClientID       *int64          `json:"client_id"`
	Aud            string          `json:"aud"`
	IssuedAt       string          `json:"issued_at"`
	Halt           bool            `json:"halt"`
	Settings       Settings        `json:"settings"`
	Guardrails     Guardrails      `json:"guardrails"`
	Offline        OfflineSettings `json:"offline"`
	RouteOverrides []RouteOverride `json:"route_overrides"`
	HardDenies     []HardDeny      `json:"hard_denies"`
	AutoRules      []AutoRule      `json:"auto_rules"`
	Catalog        []CatalogItem   `json:"catalog"`
	Branding       Branding        `json:"branding"`
}

type Settings struct {
	PendingLifetimeS   int                `json:"pending_lifetime_s"`
	RedeemS            int                `json:"redeem_s"`
	QRChallengeS       int                `json:"qr_challenge_s"`
	QRLogonS           int                `json:"qr_logon_s"`
	AppMaxS            int                `json:"app_max_s"`
	TechmodeDefaultS   int                `json:"techmode_default_s"`
	TechmodeMaxS       int                `json:"techmode_max_s"`
	LoginDefaultS      int                `json:"login_default_s"`
	LoginMaxS          int                `json:"login_max_s"`
	InactivityS        int                `json:"inactivity_s"`
	DenialCooldownS    int                `json:"denial_cooldown_s"`
	ClosureGraceS      int                `json:"closure_grace_s"`
	WarnBeforeS        []int              `json:"warn_before_s"`
	QRLogin            bool               `json:"qr_login"`
	Techmode           bool               `json:"techmode"`
	TechmodeHotkey     string             `json:"techmode_hotkey"`
	RequestRatePerHour int                `json:"request_rate_per_hour"`
	AttemptGrantS      int                `json:"attempt_grant_s"`
	NativeWaitS        int                `json:"native_wait_s"`
	NativeAuthS        int                `json:"native_auth_s"`
	NativeQuietS       int                `json:"native_quiet_s"`
	NativeUnidentified NativeUnidentified `json:"native_unidentified"`
	NativeDisplayed    NativeDisplayed    `json:"native_displayed"`
	NativeAutoContinue NativeAutoContinue `json:"native_auto_continue"`
	// NativeOtherProviders keeps the native route on where other products' sign-in add-ons are registered, as long as
	// each one is validly signed and only administrators can change it. Brokers before 0.1.52 ignore it.
	NativeOtherProviders bool              `json:"native_other_providers"`
	PresenceLossCloseS   PresenceLossClose `json:"presence_loss_close_s"`
}

// NativeWaitMaxS is the largest native_wait_s the server accepts (plan decision U8 as changed by the prototype's
// gate review): Windows closes the prompt about 122 seconds after it opens, or after the last input (pointer movement
// included), and never earlier than 122 seconds after the Yes that sent the request. The wait is advice, never a
// safety control.
const NativeWaitMaxS = 105

// PresenceLossClose is seconds without contact with the server before a technician's lease begins closure
// (D30, J5); 0 turns it off.
type PresenceLossClose struct {
	Techmode int `json:"techmode"`
	Login    int `json:"login"`
}

type Guardrails struct {
	RequireScan              bool `json:"require_scan"`
	DenyOnScanUnavailable    bool `json:"deny_on_scan_unavailable"`
	DenyUnsignedAuto         bool `json:"deny_unsigned_auto"`
	RequireStrictDescendants bool `json:"require_strict_descendants"`
	OfflineAllowVM           bool `json:"offline_allow_vm"`
}

type OfflineSettings struct {
	MaxPolicyAgeS int `json:"max_policy_age_s"`
	MaxLeaseS     int `json:"max_lease_s"`
}

type RouteOverride struct {
	Route    Route   `json:"route"`
	MinBuild *string `json:"min_build"`
	MaxBuild *string `json:"max_build"`
	Reason   *string `json:"reason"`
}

type Match struct {
	SHA256              []string `json:"sha256"`
	OriginalFilename    []string `json:"original_filename"`
	SignerSubjectSHA256 []string `json:"signer_subject_sha256"`
	ArgumentsExact      *string  `json:"arguments_exact"`
	ItemID              []string `json:"item_id"`
	// Path (contract 2, D29) is the file's exact full path, normalized when the rule is saved and compared with the
	// evidence's path_final ignoring case; never a pattern. Null does not constrain. Only automatic rules carry it,
	// and one that covers native_uac must (H24); hard denies leave it null.
	Path *string `json:"path"`
}

type HardDeny struct {
	ID          string `json:"id"`
	Revision    int64  `json:"revision"`
	Match       Match  `json:"match"`
	Category    string `json:"category"`
	UserMessage string `json:"user_message"`
}

type AutoRule struct {
	ID          string  `json:"id"`
	Revision    int64   `json:"revision"`
	Kind        string  `json:"kind"`
	Routes      []Route `json:"routes"`
	Match       Match   `json:"match"`
	Offline     bool    `json:"offline"`
	MaxS        int     `json:"max_s"`
	ChildPolicy string  `json:"child_policy"`
	UserConfirm bool    `json:"user_confirm"`
	WorkingDir  *string `json:"working_dir"`
	Until       *string `json:"until"`
	StartBy     *string `json:"start_by"`
	FinishBy    *string `json:"finish_by"`
	MaxLaunches *int    `json:"max_launches"`
}

type CatalogItem struct {
	ItemID       string          `json:"item_id"`
	Kind         string          `json:"kind"`
	Title        string          `json:"title"`
	Description  string          `json:"description"`
	Adapter      *string         `json:"adapter"`
	Allowed      json.RawMessage `json:"allowed"`
	Auto         bool            `json:"auto"`
	TechmodeOnly bool            `json:"techmode_only"`
	Route        *Route          `json:"route"`
}

type Branding struct {
	CompanyName  string `json:"company_name"`
	SupportPhone string `json:"support_phone"`
	SupportEmail string `json:"support_email"`
	RequestText  string `json:"request_text"`
	DeniedText   string `json:"denied_text"`
	ApprovedText string `json:"approved_text"`
}

// ---------------------------------------------------------------- evidence v2 (section 5.1)

type Evidence struct {
	PathRequested string            `json:"path_requested"`
	PathResolved  string            `json:"path_resolved"`
	PathFinal     string            `json:"path_final"`
	FileID        FileID            `json:"file_id"`
	Size          int64             `json:"size"`
	SHA256        string            `json:"sha256"`
	Location      Location          `json:"location"`
	Signature     SignatureEvidence `json:"signature"`
	Version       VersionEvidence   `json:"version"`
	Origin        OriginEvidence    `json:"origin"`
	Scan          ScanEvidence      `json:"scan"`
	Posture       Posture           `json:"posture"`
	Arguments     ArgumentsEvidence `json:"arguments"`
	WorkingDir    *string           `json:"working_dir"`
	FileType      string            `json:"file_type"`
	CollectedAt   string            `json:"collected_at"`
}

type FileID struct {
	VolumeSerial string `json:"volume_serial"`
	FileID       string `json:"file_id"`
}

// Location is where the file is. OwnerAllowance (contract 2) says Protected holds only through D6's allowance for
// the file's trusted owner, which the native route's location test does not accept (D28).
type Location struct {
	Protected      bool     `json:"protected"`
	Staged         bool     `json:"staged"`
	Reasons        []string `json:"reasons"`
	OwnerAllowance *bool    `json:"owner_allowance,omitempty"`
}

type SignatureEvidence struct {
	State      string  `json:"state"`
	Subject    *string `json:"subject"`
	Thumbprint *string `json:"thumbprint"`
	Issuer     *string `json:"issuer"`
	Timestamp  *string `json:"timestamp"`
	Revocation *string `json:"revocation"`
	Source     *string `json:"source"`
}

type VersionEvidence struct {
	ProductName      *string `json:"product_name"`
	CompanyName      *string `json:"company_name"`
	OriginalFilename *string `json:"original_filename"`
	FileVersion      *string `json:"file_version"`
	Description      *string `json:"description"`
}

type OriginEvidence struct {
	ZoneID      *int64  `json:"zone_id"`
	HostURL     *string `json:"host_url"`
	ReferrerURL *string `json:"referrer_url"`
}

type ScanEvidence struct {
	Engine            string  `json:"engine"`
	Result            string  `json:"result"`
	Threat            *string `json:"threat"`
	EngineVersion     *string `json:"engine_version"`
	SignaturesVersion *string `json:"signatures_version"`
	At                *string `json:"at"`
	SHA256            *string `json:"sha256"`
	FileID            *FileID `json:"file_id"`
}

// Posture: quarantined is null (unknown) until a check exists.
type Posture struct {
	DefenderActive bool  `json:"defender_active"`
	Realtime       bool  `json:"realtime"`
	Quarantined    *bool `json:"quarantined"`
}

type ArgumentsEvidence struct {
	Exact       string `json:"exact"`
	Display     string `json:"display"`
	Redacted    int    `json:"redacted"`
	Truncated   bool   `json:"truncated"`
	ExactLength int    `json:"exact_length"`
}
