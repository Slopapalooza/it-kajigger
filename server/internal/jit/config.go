package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Settings are the defaults of design 17 (docs/jit-admin.md section 6 "settings") plus the server-only choices.
// The global row holds the MSP's values; a client row overrides them (non-administrators may only tighten).
type Settings struct {
	PendingLifetimeS    int    `json:"pending_lifetime_s"`
	RedeemS             int    `json:"redeem_s"`
	QRChallengeS        int    `json:"qr_challenge_s"`
	QRLogonS            int    `json:"qr_logon_s"`
	AppMaxS             int    `json:"app_max_s"`
	TechmodeDefaultS    int    `json:"techmode_default_s"`
	TechmodeMaxS        int    `json:"techmode_max_s"`
	LoginDefaultS       int    `json:"login_default_s"`
	LoginMaxS           int    `json:"login_max_s"`
	InactivityS         int    `json:"inactivity_s"`
	DenialCooldownS     int    `json:"denial_cooldown_s"`
	ClosureGraceS       int    `json:"closure_grace_s"`
	WarnBeforeS         []int  `json:"warn_before_s"`
	QRLogin             bool   `json:"qr_login"`
	Techmode            bool   `json:"techmode"`
	TechmodeHotkey      string `json:"techmode_hotkey"`
	RequestRatePerHour  int    `json:"request_rate_per_hour"`
	OfflineMaxPolicyAge int    `json:"offline_max_policy_age_s"`
	OfflineMaxLeaseS    int    `json:"offline_max_lease_s"`

	// Contract 2 (docs/jit-admin.md section 7.2). Unknown native_* values read as the stricter choice (D31).
	AttemptGrantS              int                     `json:"attempt_grant_s"`
	NativeWaitS                int                     `json:"native_wait_s"`
	NativeAuthS                int                     `json:"native_auth_s"`
	NativeQuietS               int                     `json:"native_quiet_s"`
	NativeUnidentified         wire.NativeUnidentified `json:"native_unidentified"`
	NativeDisplayed            wire.NativeDisplayed    `json:"native_displayed"`
	NativeAutoContinue         wire.NativeAutoContinue `json:"native_auto_continue"`
	NativeOtherProviders       bool                    `json:"native_other_providers"`
	PresenceLossCloseTechmodeS int                     `json:"presence_loss_close_techmode_s"` // 0 is off (D30)
	PresenceLossCloseLoginS    int                     `json:"presence_loss_close_login_s"`    // 0 is off (D30)
	// RouteOverrides turn a route off for a range of Windows builds (D26). The global and client lists add up: a
	// client can add an override, never remove one the global level has.
	RouteOverrides []wire.RouteOverride `json:"route_overrides"`

	// Server only. (conflict_result is retired, D29: stored values are ignored.)
	PilotRuleDays         int  `json:"pilot_rule_days"`         // a rule drafted from a request expires after this
	EvidenceMaxAgeS       int  `json:"evidence_max_age_s"`      // older evidence cannot be approved automatically
	TechmodeConvenienceOK bool `json:"techmode_convenience_ok"` // the "shared desktop convenience" may be offered
	NotifyNewRequests     bool `json:"notify_new_requests"`

	// Branding texts shown on the endpoint (plain text).
	CompanyName  string `json:"company_name"`
	SupportPhone string `json:"support_phone"`
	SupportEmail string `json:"support_email"`
	RequestText  string `json:"request_text"`
	DeniedText   string `json:"denied_text"`
	ApprovedText string `json:"approved_text"`
}

func defaultSettings() Settings {
	return Settings{PendingLifetimeS: 1800, RedeemS: 300, QRChallengeS: 60, QRLogonS: 60, AppMaxS: 1800, TechmodeDefaultS: 900,
		TechmodeMaxS: 3600, LoginDefaultS: 1800, LoginMaxS: 3600, InactivityS: 300, DenialCooldownS: 300, ClosureGraceS: 60,
		WarnBeforeS: []int{300, 60}, QRLogin: true, Techmode: true, TechmodeHotkey: "Ctrl+Alt+Shift+F12", RequestRatePerHour: 10,
		OfflineMaxPolicyAge: 86400, OfflineMaxLeaseS: 1800, EvidenceMaxAgeS: 900, NotifyNewRequests: true,
		AttemptGrantS: 60, NativeWaitS: 100, NativeAuthS: 30, NativeQuietS: 15,
		NativeUnidentified: wire.NativeUnidentifiedDeny, NativeDisplayed: wire.NativeDisplayedTechnician,
		NativeAutoContinue: wire.NativeAutoContinueOff, PresenceLossCloseTechmodeS: 120, PresenceLossCloseLoginS: 0,
		RouteOverrides: []wire.RouteOverride{}, PilotRuleDays: 14,
		RequestText:  "Tell us what you need administrator access for. A technician reviews every request.",
		DeniedText:   "Administrator access was declined.",
		ApprovedText: "Administrator access was approved for this task."}
}

// settingLimit is the range an administrator may set; "tighten" says which way is stricter for everyone else.
type settingLimit struct {
	min, max int
	tighten  int // -1: lower is stricter, +1: higher is stricter
}

var settingLimits = map[string]settingLimit{
	"pending_lifetime_s":       {60, 86400, -1},
	"redeem_s":                 {30, 300, -1},
	"qr_challenge_s":           {30, 60, -1}, // the sign-in tile shows "expired" within a minute
	"qr_logon_s":               {30, 120, -1},
	"app_max_s":                {60, 3600, -1},
	"techmode_default_s":       {60, 3600, -1},
	"techmode_max_s":           {60, 3600, -1},
	"login_default_s":          {60, 3600, -1},
	"login_max_s":              {60, 3600, -1},
	"inactivity_s":             {60, 3600, -1},
	"denial_cooldown_s":        {0, 86400, +1},
	"closure_grace_s":          {0, 60, -1},
	"request_rate_per_hour":    {1, 120, -1},
	"offline_max_policy_age_s": {0, 86400, -1},
	"offline_max_lease_s":      {0, 1800, -1},
	"evidence_max_age_s":       {60, 86400, -1},
	"attempt_grant_s":          {1, 60, -1},
	"native_wait_s":            {30, wire.NativeWaitMaxS, -1}, // Windows closes the prompt about 122 s after it opens, or after the last input (pointer movement included)
	"native_auth_s":            {5, 60, -1},
	"native_quiet_s":           {5, 300, -1},
	"pilot_rule_days":          {1, 90, -1},
}

// presenceSettingLimit is the range of the presence-loss settings; 0 turns closure off, which is the loosest value (D30).
var presenceSettingLimit = settingLimit{30, 3600, -1}

// presenceKeys are the settings presenceSettingLimit covers.
var presenceKeys = []string{"presence_loss_close_techmode_s", "presence_loss_close_login_s"}

// clamp keeps every setting inside its hard range, whatever is stored.
func (s *Settings) clamp() {
	fix := func(p *int, key string) {
		l := settingLimits[key]
		*p = max(l.min, min(l.max, *p))
	}
	fix(&s.PendingLifetimeS, "pending_lifetime_s")
	fix(&s.RedeemS, "redeem_s")
	fix(&s.QRChallengeS, "qr_challenge_s")
	fix(&s.QRLogonS, "qr_logon_s")
	fix(&s.AppMaxS, "app_max_s")
	fix(&s.TechmodeMaxS, "techmode_max_s")
	fix(&s.TechmodeDefaultS, "techmode_default_s")
	s.TechmodeDefaultS = min(s.TechmodeDefaultS, s.TechmodeMaxS)
	fix(&s.LoginMaxS, "login_max_s")
	fix(&s.LoginDefaultS, "login_default_s")
	s.LoginDefaultS = min(s.LoginDefaultS, s.LoginMaxS)
	fix(&s.InactivityS, "inactivity_s")
	fix(&s.DenialCooldownS, "denial_cooldown_s")
	fix(&s.ClosureGraceS, "closure_grace_s")
	fix(&s.RequestRatePerHour, "request_rate_per_hour")
	fix(&s.OfflineMaxPolicyAge, "offline_max_policy_age_s")
	fix(&s.OfflineMaxLeaseS, "offline_max_lease_s")
	fix(&s.EvidenceMaxAgeS, "evidence_max_age_s")
	fix(&s.AttemptGrantS, "attempt_grant_s")
	fix(&s.NativeWaitS, "native_wait_s")
	fix(&s.NativeAuthS, "native_auth_s")
	fix(&s.NativeQuietS, "native_quiet_s")
	fix(&s.PilotRuleDays, "pilot_rule_days")
	for _, p := range []*int{&s.PresenceLossCloseTechmodeS, &s.PresenceLossCloseLoginS} {
		if *p != 0 {
			*p = max(presenceSettingLimit.min, min(presenceSettingLimit.max, *p))
		}
	}
	// The enum settings unmarshal with their stricter fallback; an empty value (never set) takes the default.
	if s.NativeUnidentified != wire.NativeUnidentifiedTechnician {
		s.NativeUnidentified = wire.NativeUnidentifiedDeny
	}
	if s.NativeDisplayed == "" {
		s.NativeDisplayed = wire.NativeDisplayedTechnician
	}
	if s.NativeDisplayed != wire.NativeDisplayedTechnician {
		s.NativeDisplayed = wire.NativeDisplayedDeny
	}
	if s.NativeAutoContinue != wire.NativeAutoContinueOn {
		s.NativeAutoContinue = wire.NativeAutoContinueOff
	}
	s.RouteOverrides = cleanOverrides(s.RouteOverrides)
	var warn []int
	for _, w := range s.WarnBeforeS {
		if w > 0 && w <= 3600 && len(warn) < 4 {
			warn = append(warn, w)
		}
	}
	s.WarnBeforeS = warn
	if s.WarnBeforeS == nil {
		s.WarnBeforeS = []int{}
	}
	s.TechmodeHotkey = clip(s.TechmodeHotkey, 40)
	for _, p := range []*string{&s.CompanyName, &s.SupportPhone, &s.SupportEmail} {
		*p = clip(*p, 200)
	}
	for _, p := range []*string{&s.RequestText, &s.DeniedText, &s.ApprovedText} {
		*p = clip(*p, 1000)
	}
}

// Guardrails are the mandatory constraints of one scope. Unset fields inherit; set ones combine conservatively.
type Guardrails struct {
	RequireScan              *bool `json:"require_scan,omitempty"`
	DenyOnScanUnavailable    *bool `json:"deny_on_scan_unavailable,omitempty"`
	DenyUnsignedAuto         *bool `json:"deny_unsigned_auto,omitempty"`
	RequireStrictDescendants *bool `json:"require_strict_descendants,omitempty"`
	OfflineAllowVM           *bool `json:"offline_allow_vm,omitempty"`
}

// EffectiveGuardrails is the combined result sent in policy bundles.
type EffectiveGuardrails struct {
	RequireScan              bool `json:"require_scan"`
	DenyOnScanUnavailable    bool `json:"deny_on_scan_unavailable"`
	DenyUnsignedAuto         bool `json:"deny_unsigned_auto"`
	RequireStrictDescendants bool `json:"require_strict_descendants"`
	OfflineAllowVM           bool `json:"offline_allow_vm"`
}

// combineGuardrails merges the global level with the narrower ones (client, folder, device). The global level
// may turn a default restriction off; a narrower level can only turn restrictions on. The one permission
// (offline_allow_vm) is on only when some level allows it and no level refuses it.
func combineGuardrails(global Guardrails, narrower []Guardrails) EffectiveGuardrails {
	e := EffectiveGuardrails{RequireScan: true, DenyUnsignedAuto: true}
	take := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	take(&e.RequireScan, global.RequireScan)
	take(&e.DenyOnScanUnavailable, global.DenyOnScanUnavailable)
	take(&e.DenyUnsignedAuto, global.DenyUnsignedAuto)
	take(&e.RequireStrictDescendants, global.RequireStrictDescendants)
	tighten := func(dst *bool, v *bool) {
		if v != nil && *v {
			*dst = true
		}
	}
	for _, g := range narrower {
		tighten(&e.RequireScan, g.RequireScan)
		tighten(&e.DenyOnScanUnavailable, g.DenyOnScanUnavailable)
		tighten(&e.DenyUnsignedAuto, g.DenyUnsignedAuto)
		tighten(&e.RequireStrictDescendants, g.RequireStrictDescendants)
	}
	allowed, refused := false, false
	for _, g := range append([]Guardrails{global}, narrower...) {
		if g.OfflineAllowVM != nil {
			if *g.OfflineAllowVM {
				allowed = true
			} else {
				refused = true
			}
		}
	}
	e.OfflineAllowVM = allowed && !refused
	return e
}

// broker is a device's registration.
type broker struct {
	DeviceID     int64
	PublicKey    []byte
	KeyID        string
	State        string
	HighestSeq   int64
	PendingKey   []byte
	PendingKeyID string
	PendingSeq   int64
	BootID       string
	Version      string
	OS           brokerOS
	// Report is the stored capability report v2 (D26). Read it through report(), which certifies nothing for a broker
	// that needs an update. ReportV is 2 when the broker sent a report and 0 when it sent none; ReportOK is false when
	// the report could not be read (every route then counts as unsupported).
	Report   wire.Capabilities
	ReportV  int
	ReportOK bool
	// Proto is the contract the broker registered with (D31): 2 for contract 2, 1 otherwise. A broker below 2 is
	// issued nothing (no bundle, grant, or approval) until it registers with proto 2.
	Proto           int
	CapsRev         int64
	RevisionSent    int64
	RevisionAcked   int64
	PolicyDigest    string
	PolicyStatement []byte
	PolicySignature []byte
	PolicyKeyID     string
	// PolicyDirty: the bundle needs a rebuild, because it is flagged or because it was built from an older generation
	// of the configuration (PolicyGenBuilt < PolicyGen, Tier 3d-4).
	PolicyDirty    bool
	PolicyGen      int64 // the generation of the configuration, bumped by every change (markPolicySQL)
	PolicyGenBuilt int64 // the generation the stored bundle was built from
	LastStateAt    *time.Time
	LastState      map[string]any
	PolicyIssuedAt *time.Time
	RejectedKeyIDs []string
	AckedSettings  *bundleSettings // settings of the bundle the device acknowledged, when known
	// FirstUseAfterRetire: a retired record trusts the next new key on first use (set when a retire is accepted,
	// cleared when a technician rejects a key held on the retired record).
	FirstUseAfterRetire bool
	Pins                struct {
		PolicyKeyID string `json:"policy_key_id"`
		GrantKeyID  string `json:"grant_key_id"`
	}
}

type brokerOS struct {
	Build       string `json:"build"`
	ProductType string `json:"product_type"` // workstation | server | domain_controller
	Arch        string `json:"arch"`
}

const brokerColumns = `device_id, public_key, key_id, state, highest_seq, pending_public_key, coalesce(pending_key_id, ''),
	pending_highest_seq, coalesce(boot_id, ''), coalesce(broker_version, ''), os, capabilities, policy_revision_sent,
	policy_revision_acked, coalesce(policy_digest, ''), policy_statement, policy_signature, coalesce(policy_key_id, ''),
	policy_dirty, last_state_at, last_state, policy_issued_at, rejected_key_ids, pins, acked_settings, first_use_after_retire,
	capabilities_rev, proto, policy_gen, policy_gen_built`

func scanBroker(row pgx.Row) (*broker, error) {
	return scanBrokerWith(row)
}

// scanBrokerWith scans brokerColumns after the destinations in pre (columns selected before them).
func scanBrokerWith(row pgx.Row, pre ...any) (*broker, error) {
	b := &broker{}
	var osRaw, capsRaw, stateRaw, pinsRaw, ackedRaw []byte
	if err := row.Scan(append(pre, &b.DeviceID, &b.PublicKey, &b.KeyID, &b.State, &b.HighestSeq, &b.PendingKey, &b.PendingKeyID, &b.PendingSeq,
		&b.BootID, &b.Version, &osRaw, &capsRaw, &b.RevisionSent, &b.RevisionAcked, &b.PolicyDigest, &b.PolicyStatement,
		&b.PolicySignature, &b.PolicyKeyID, &b.PolicyDirty, &b.LastStateAt, &stateRaw, &b.PolicyIssuedAt, &b.RejectedKeyIDs, &pinsRaw, &ackedRaw,
		&b.FirstUseAfterRetire, &b.CapsRev, &b.Proto, &b.PolicyGen, &b.PolicyGenBuilt)...); err != nil {
		return nil, err
	}
	b.PolicyDirty = b.PolicyDirty || b.PolicyGenBuilt != b.PolicyGen
	b.AckedSettings = ackedSettingsOf(ackedRaw)
	_ = json.Unmarshal(pinsRaw, &b.Pins)
	_ = json.Unmarshal(osRaw, &b.OS)
	b.setCapabilities(capsRaw)
	_ = json.Unmarshal(stateRaw, &b.LastState)
	return b, nil
}

func (m *module) loadBroker(ctx context.Context, deviceID int64) (*broker, error) {
	b, err := scanBroker(m.a.DB.QueryRow(ctx, `select `+brokerColumns+` from jit_brokers where device_id = $1`, deviceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// platformRefused says why temporary-account modes are refused on this device (D18), or "".
func (b *broker) platformRefused() string {
	switch {
	case b == nil:
		return "the JIT module has not registered on this device"
	case b.OS.ProductType == "domain_controller":
		return "temporary administrator accounts are refused on domain controllers"
	case b.report().Security.AdminProtection:
		return "Windows Administrator protection is on; elevated applications and sign-ins are not certified with it yet"
	}
	return ""
}

// deviceCtx is what evaluation and bundles need to know about a device.
type deviceCtx struct {
	ID            int64
	ClientID      int64
	ClientName    string
	Hostname      string
	Serial        string
	Approval      string
	IsVirtual     bool
	Isolated      bool
	ActiveThreats int
	FolderPath    []int64 // the device's folder and its ancestors
	// everyScope puts every folder and device of the client in scope: the widest device bundleFits builds for.
	everyScope bool
}

func (m *module) loadDevice(ctx context.Context, deviceID int64) (*deviceCtx, error) {
	d := &deviceCtx{ID: deviceID}
	err := m.a.DB.QueryRow(ctx, `select d.client_id, c.name, coalesce(d.display_name, d.hostname), coalesce(d.serial, ''), d.approval,
			d.is_virtual, d.isolation_desired,
			(select count(*) from device_threats t where t.device_id = d.id and t.status in ('active', 'failed')),
			coalesce((with recursive up(id, parent_id) as (
					select f.id, f.parent_id from device_folders f where f.id = d.folder_id
					union all select f.id, f.parent_id from device_folders f join up on f.id = up.parent_id)
				select array_agg(id) from up), '{}')
		from devices d join clients c on c.id = d.client_id where d.id = $1`, deviceID).
		Scan(&d.ClientID, &d.ClientName, &d.Hostname, &d.Serial, &d.Approval, &d.IsVirtual, &d.Isolated, &d.ActiveThreats, &d.FolderPath)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// inScope reports whether a scope (global, client, folder, device) covers the device.
func (d *deviceCtx) inScope(scopeType string, scopeID int64) bool {
	switch scopeType {
	case "global":
		return true
	case "client":
		return scopeID == d.ClientID
	case "folder":
		return d.everyScope || slices.Contains(d.FolderPath, scopeID)
	case "device":
		return d.everyScope || scopeID == d.ID
	}
	return false
}

// scopeRank orders scopes from broad to narrow.
func scopeRank(scopeType string) int {
	return map[string]int{"global": 0, "client": 1, "folder": 2, "device": 3}[scopeType]
}

// hardDeny is one blocklist entry or blocked digest, as bundles carry it.
type hardDeny struct {
	ID          string    `json:"id"`
	Revision    int       `json:"revision"`
	Match       denyMatch `json:"match"`
	Category    string    `json:"category"`
	UserMessage string    `json:"user_message"`
}

type denyMatch struct {
	SHA256              []string `json:"sha256,omitempty"`
	OriginalFilename    []string `json:"original_filename,omitempty"`
	SignerSubjectSHA256 []string `json:"signer_subject_sha256,omitempty"`
}

// exception waives one configurable restriction in a scope until it expires.
type exception struct {
	ID          int64
	ScopeType   string
	ScopeID     int64
	Restriction string
	SHA256      []string
}

// config is everything that applies to one device.
type config struct {
	Settings   Settings
	Guard      EffectiveGuardrails
	Exceptions []exception
	HardDenies []hardDeny
	Rules      []Rule // published, in force, applicable to the device
	Catalog    []catalogItem
	Halted     bool
	HaltScope  string
	VT         VTSettings // VirusTotal settings; VTOn when lookups are on
	VTOn       bool
	VTFlagged  map[string]bool // digests at the review threshold or worse: never in bundle automatic rules
}

func (m *module) loadSettings(ctx context.Context, clientID int64) (Settings, error) {
	return loadSettingsQ(ctx, m.a.DB, clientID)
}

// configQuerier is what the configuration loaders read through: the pool, or the transaction of a change that is
// not committed yet (bundleFits builds the bundle the change would make).
type configQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func loadSettingsQ(ctx context.Context, q configQuerier, clientID int64) (Settings, error) {
	rows, err := q.Query(ctx, `select body from jit_settings where client_id is null or client_id = $1 order by client_id nulls first`, clientID)
	if err != nil {
		return defaultSettings(), err
	}
	bodies, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return defaultSettings(), err
	}
	s, err := settingsFrom(bodies...)
	if err != nil {
		return s, fmt.Errorf("jit settings: %w", err)
	}
	return s, nil
}

// cleanOverrides drops duplicate route overrides and keeps their order; nil becomes an empty list.
func cleanOverrides(in []wire.RouteOverride) []wire.RouteOverride {
	out := []wire.RouteOverride{}
	seen := map[string]bool{}
	for _, o := range in {
		k := fmt.Sprintf("%s|%s|%s", o.Route, derefS(o.MinBuild), derefS(o.MaxBuild))
		if !seen[k] {
			seen[k] = true
			out = append(out, o)
		}
	}
	return out
}

func (m *module) loadConfig(ctx context.Context, d *deviceCtx) (*config, error) {
	return m.loadConfigQ(ctx, m.a.DB, d)
}

// loadConfigQ is loadConfig reading through q.
func (m *module) loadConfigQ(ctx context.Context, q configQuerier, d *deviceCtx) (*config, error) {
	c := &config{}
	var err error
	if c.Settings, err = loadSettingsQ(ctx, q, d.ClientID); err != nil {
		return nil, err
	}
	if c.Settings.CompanyName == "" {
		c.Settings.CompanyName = d.ClientName
	}
	// Guardrails, broad to narrow.
	rows, err := q.Query(ctx, `select scope_type, scope_id, body from jit_guardrails
		where scope_type = 'global' or client_id = $1 order by case scope_type when 'global' then 0 when 'client' then 1 when 'folder' then 2 else 3 end`, d.ClientID)
	if err != nil {
		return nil, err
	}
	var global Guardrails
	var levels []Guardrails
	for rows.Next() {
		var st string
		var sid int64
		var raw []byte
		if err := rows.Scan(&st, &sid, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		if !d.inScope(st, sid) {
			continue
		}
		var g Guardrails
		if err := json.Unmarshal(raw, &g); err != nil {
			rows.Close()
			return nil, fmt.Errorf("jit guardrails: %w", err)
		}
		if st == "global" {
			global = g
		} else {
			levels = append(levels, g)
		}
	}
	rows.Close()
	c.Guard = combineGuardrails(global, levels)

	// Exceptions in force.
	rows, err = q.Query(ctx, `select id, scope_type, scope_id, restriction, sha256 from jit_exceptions
		where revoked_at is null and expires_at > now() and (client_id is null or client_id = $1) order by id`, d.ClientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e exception
		if err := rows.Scan(&e.ID, &e.ScopeType, &e.ScopeID, &e.Restriction, &e.SHA256); err != nil {
			rows.Close()
			return nil, err
		}
		if d.inScope(e.ScopeType, e.ScopeID) {
			c.Exceptions = append(c.Exceptions, e)
		}
	}
	rows.Close()

	// Hard denies: enabled blocklist entries, then emergency-blocked digests.
	rows, err = q.Query(ctx, `select e.id, e.revision, e.match, e.category, e.user_message from jit_blocklist_entries e
		join jit_blocklist_profiles p on p.id = e.profile_id
		where e.enabled and p.enabled and (p.client_id is null or p.client_id = $1) order by e.id`, d.ClientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var h hardDeny
		var raw []byte
		if err := rows.Scan(&id, &h.Revision, &raw, &h.Category, &h.UserMessage); err != nil {
			rows.Close()
			return nil, err
		}
		if json.Unmarshal(raw, &h.Match) != nil || !h.Match.valid() {
			continue // never sent: an entry that cannot match by identity
		}
		h.ID = fmt.Sprintf("bl-%d", id)
		c.HardDenies = append(c.HardDenies, h)
	}
	rows.Close()
	rows, err = q.Query(ctx, `select id, sha256 from jit_blocked_digests where client_id is null or client_id = $1 order by id`, d.ClientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var sum string
		if err := rows.Scan(&id, &sum); err != nil {
			rows.Close()
			return nil, err
		}
		c.HardDenies = append(c.HardDenies, hardDeny{ID: fmt.Sprintf("bd-%d", id), Revision: 1, Match: denyMatch{SHA256: []string{sum}},
			Category: "emergency_block", UserMessage: "This program has been blocked by your IT support team."})
	}
	rows.Close()

	// Digests VirusTotal flags at the deny threshold (section 10), unless a security exception names the digest for
	// this device's scope. They go into every bundle, so local automatic rules stop matching them too.
	c.VT, c.VTOn = vtConfigQ(ctx, q)
	c.VTFlagged = map[string]bool{}
	if c.VTOn {
		rows, err = q.Query(ctx, `select sha256 from jit_reputation where state = 'found' and (malicious >= $1 or suspicious >= $2)`,
			c.VT.ReviewAtMalicious, c.VT.ReviewAtSuspicious)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sum string
			if rows.Scan(&sum) == nil {
				c.VTFlagged[sum] = true
			}
		}
		rows.Close()
		rows, err = q.Query(ctx, `select sha256 from jit_reputation where state = 'found' and malicious >= $1 order by sha256`, c.VT.DenyAtMalicious)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sum string
			if err := rows.Scan(&sum); err != nil {
				rows.Close()
				return nil, err
			}
			waived := false
			for _, e := range c.Exceptions {
				waived = waived || (e.Restriction == "reputation_malicious" && slices.Contains(e.SHA256, sum))
			}
			if !waived {
				c.HardDenies = append(c.HardDenies, hardDeny{ID: "vt-" + sum[:16], Revision: 1, Match: denyMatch{SHA256: []string{sum}},
					Category: "reputation_malicious", UserMessage: reputationDenyMessage})
			}
		}
		rows.Close()
	}

	// Published rules in force.
	if c.Rules, err = publishedRulesQ(ctx, q, d.ClientID); err != nil {
		return nil, err
	}
	c.Rules = slices.DeleteFunc(c.Rules, func(r Rule) bool { return !d.inScope(r.ScopeType, r.ScopeID) })

	if c.Catalog, err = catalogForQ(ctx, q, d); err != nil {
		return nil, err
	}

	// Halts.
	var scope string
	err = q.QueryRow(ctx, `select scope_type from jit_halts where resumed_at is null and
		(scope_type = 'global' or (scope_type = 'client' and scope_id = $1) or (scope_type = 'device' and scope_id = $2))
		order by case scope_type when 'global' then 0 when 'client' then 1 else 2 end limit 1`, d.ClientID, d.ID).Scan(&scope)
	if err == nil {
		c.Halted, c.HaltScope = true, scope
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return c, nil
}

func (dm denyMatch) valid() bool {
	if len(dm.SHA256) > 0 {
		for _, s := range dm.SHA256 {
			if !isSHA256(s) {
				return false
			}
		}
		return len(dm.OriginalFilename) == 0 && len(dm.SignerSubjectSHA256) == 0
	}
	if len(dm.OriginalFilename) == 0 || len(dm.SignerSubjectSHA256) == 0 {
		return false // identity needs both the original name and the signer; never the on-disk name alone
	}
	for _, s := range dm.SignerSubjectSHA256 {
		if !isSHA256(s) {
			return false
		}
	}
	return true
}

// halted reports whether the device's halt switch is on, for control frames.
func (m *module) halted(ctx context.Context, d *deviceCtx) bool {
	on, _ := m.haltedErr(ctx, d)
	return on
}

// haltedErr is halted with the error of the query, for a caller that must tell "not halted" from "not known".
func (m *module) haltedErr(ctx context.Context, d *deviceCtx) (bool, error) {
	var on bool
	err := m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_halts where resumed_at is null and
		(scope_type = 'global' or (scope_type = 'client' and scope_id = $1) or (scope_type = 'device' and scope_id = $2)))`,
		d.ClientID, d.ID).Scan(&on)
	return on, err
}

func lower(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}
