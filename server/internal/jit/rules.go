package jit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// Rule is one rule revision (design 8.4). The same shape is stored, returned, and accepted.
type Rule struct {
	ID       int64  `json:"id"`
	Revision int    `json:"revision"`
	ClientID *int64 `json:"client_id"`
	Name     string `json:"name"`
	Purpose  string `json:"purpose"`
	OwnerID  *int64 `json:"owner_id"`

	ScopeType string `json:"scope_type"` // global | client | folder | device
	ScopeID   int64  `json:"scope_id"`

	Kind string `json:"kind"` // app | task | techmode_launch
	// Routes are the routes the rule covers (D29). Missing (nil) reads as the routes its kind covered before contract
	// 2; an empty list covers none. Only an editor adds native_uac (plan decision U18).
	Routes []wire.Route `json:"routes"`
	Match  RuleMatch    `json:"match"`
	// WorkingDir is the working folder an application rule that can approve allows besides the program's own (C19):
	// null, only the program's own folder. Omitted when null, so the content hash of a rule without it is unchanged.
	WorkingDir    *string  `json:"working_dir,omitempty"`
	RequesterSIDs []string `json:"requester_sids"`
	PrivilegeMode string   `json:"privilege_mode"` // elevated_app | task

	Action                   string `json:"action"`       // deny | support_approval | user_confirm | auto_approve | security_review
	ChildPolicy              string `json:"child_policy"` // none | each_needs_rule | manifest
	RequireScan              bool   `json:"require_scan"`
	RequireStrictDescendants bool   `json:"require_strict_descendants"`
	Offline                  bool   `json:"offline"`
	// OfflineMaxLaunches bounds how often an offline rule may start work per bundle revision (D30); default 10.
	OfflineMaxLaunches int    `json:"offline_max_launches"`
	MaxSeconds         int    `json:"max_seconds"`
	Persistence        string `json:"persistence"` // none | allowed

	EffectiveFrom   *time.Time `json:"effective_from"`
	EffectiveUntil  *time.Time `json:"effective_until"`
	ReviewDate      *string    `json:"review_date"`
	OverridesRuleID *int64     `json:"overrides_rule_id"`
	RolloutRing     string     `json:"rollout_ring"`
	UserMessage     string     `json:"user_message"`
	// PilotUntil is a field of the rule (jit_rules.pilot_until), never of a revision's body (D29): set by the server
	// on a rule drafted from a request, cleared when a later revision is published. Past it the rule is out of force.
	PilotUntil *time.Time `json:"-"`

	// ItemHashes are the content hashes of the catalog items the revision names, as approved (not part of the body).
	ItemHashes map[string]string `json:"-"`
}

// RuleMatch identifies the artifact or task. Automatic approval needs exact digests (apps) or catalog items (tasks).
type RuleMatch struct {
	SHA256           []string `json:"sha256"`
	SignerSubject    []string `json:"signer_subject"`    // exact subject text; trusted signatures only, except on restricting rules (item 77)
	SignerThumbprint []string `json:"signer_thumbprint"` // trusted signatures only, except on restricting rules (item 77)
	ItemIDs          []string `json:"item_ids"`
	ArgumentsExact   *string  `json:"arguments_exact"` // null: any arguments; "": no arguments
	// Path is the file's exact full path, normalized on save (normalizeRulePath) and compared with the evidence's
	// path_final ignoring case. It narrows a rule and never matches alone; restricting rules refuse it (D29).
	Path *string `json:"path"`
}

func (r Rule) ref() string { return fmt.Sprintf("r-%d@%d", r.ID, r.Revision) }

// kindRoutes are the routes a rule kind covered before contract 2, and the only ones it may cover (D29): task rules
// cover fixed_task; app rules managed_launch and, when an editor adds it, native_uac; Technician Mode launch rules
// managed_launch.
func kindRoutes(kind string) []wire.Route {
	if kind == "task" {
		return []wire.Route{wire.RouteFixedTask}
	}
	return []wire.Route{wire.RouteManagedLaunch}
}

// allowedRoutes are the routes a rule or request of this kind may use. An unknown kind may use none (review N4). A
// Technician Mode launch runs its item: an application item as a managed launch, a task item as the fixed task
// (docs/jit-admin.md, Technician Mode launches; requests.go requestRoutes).
func allowedRoutes(kind string) []wire.Route {
	switch kind {
	case "app":
		return []wire.Route{wire.RouteManagedLaunch, wire.RouteNativeUAC}
	case "task":
		return []wire.Route{wire.RouteFixedTask}
	case "techmode_launch":
		return []wire.Route{wire.RouteManagedLaunch, wire.RouteFixedTask}
	case "techmode":
		return []wire.Route{wire.RouteManagedLaunch}
	}
	return nil
}

// routes returns the routes the rule covers.
func (r Rule) routes() []wire.Route {
	if r.Routes == nil {
		return kindRoutes(r.Kind)
	}
	return r.Routes
}

// pilotExpired reports whether a pilot rule's revision has expired at now.
func (r Rule) pilotExpired(now time.Time) bool {
	return r.PilotUntil != nil && !now.Before(*r.PilotUntil)
}

// notEndedAt reports whether the rule is in force at now or will be later: not past its end date or its pilot's end.
// The bundle size check counts such a rule as in force (review W1T3-L2).
func (r Rule) notEndedAt(now time.Time) bool {
	return !(r.EffectiveUntil != nil && !now.Before(*r.EffectiveUntil)) && !r.pilotExpired(now)
}

// inForceAt reports whether the rule's dates and pilot period allow it at now (catalog binding aside).
func (r Rule) inForceAt(now time.Time) bool {
	return !(r.EffectiveFrom != nil && now.Before(*r.EffectiveFrom)) && !(r.EffectiveUntil != nil && !now.Before(*r.EffectiveUntil)) &&
		!r.pilotExpired(now)
}

// restricts reports whether the rule only restricts (deny, security review). An unknown action counts as one: it
// reads as deny in evaluation.
func (r Rule) restricts() bool {
	return !r.knownAction() || r.Action == "deny" || r.Action == "security_review"
}

// knownAction reports whether the action is one evaluation knows.
func (r Rule) knownAction() bool {
	_, ok := actionRank[r.Action]
	return ok
}

// canApprove reports whether the rule's action can lead to an approval (automatically, after user confirmation, or by
// sending the request to a technician): such rules match signers only by SHA-256 certificate thumbprint (D29).
func (r Rule) canApprove() bool {
	return r.Action == "auto_approve" || r.Action == "user_confirm" || r.Action == "support_approval"
}

func (r Rule) enforcement() string {
	if r.RequireStrictDescendants {
		return "strict"
	}
	return "baseline"
}

// sameOutcome reports whether two matching rules would authorize exactly the same thing.
func (r Rule) sameOutcome(o Rule) bool {
	return r.Action == o.Action && r.MaxSeconds == o.MaxSeconds && r.ChildPolicy == o.ChildPolicy &&
		r.RequireScan == o.RequireScan && r.RequireStrictDescendants == o.RequireStrictDescendants
}

// matches reports whether the rule covers the request; why explains a near miss for the trace ("" when the rule is
// for another kind of request and not worth a trace line).
func (r Rule) matches(req evalRequest, now time.Time) (bool, string) {
	if r.Kind != req.Kind {
		return false, ""
	}
	// Restricting actions apply to every route of the rule's kind, whatever its routes list: deny beats everything.
	// Route opt-in (U18) governs only actions that can approve (review M3, decided under delegation).
	if !r.restricts() && !slices.Contains(r.routes(), req.route()) {
		return false, fmt.Sprintf("does not cover the %s route", req.route())
	}
	if r.pilotExpired(now) {
		return false, "pilot period over (drafted from a request and not reviewed since)"
	}
	if r.EffectiveFrom != nil && now.Before(*r.EffectiveFrom) {
		return false, "not in effect yet"
	}
	if r.EffectiveUntil != nil && !now.Before(*r.EffectiveUntil) {
		return false, "no longer in effect"
	}
	if len(r.RequesterSIDs) > 0 && !slices.Contains(r.RequesterSIDs, req.RequesterSID) {
		return false, "requester not listed"
	}
	m := r.Match
	hit := ""
	// A rule that can approve matches a signer only on a trusted signature (D28; N6's revocation test is evaluation's).
	// A restricting rule matches the signer whenever the signature names one, whatever its state and revocation
	// (delegation item 77): a revoked certificate is when a deny on its signer matters most.
	// The hit names the signature's state, so the approver sees when a deny caught an untrusted or revoked signature.
	subject, thumbprint, state := "", "", ""
	if e := req.Evidence; e != nil && (r.restricts() || e.Signature.State == "trusted") {
		subject, thumbprint = e.Signature.Subject, e.Signature.Thumbprint
		state = nonEmpty(clip(e.Signature.State, 32), "not reported")
	}
	switch {
	case req.SHA256 != "" && slices.Contains(m.SHA256, req.SHA256):
		hit = "exact digest"
	case req.ItemID != "" && slices.Contains(m.ItemIDs, req.ItemID):
		hit = "catalog item " + req.ItemID
	case subject != "" && slices.Contains(m.SignerSubject, subject):
		hit = "signer subject (signature " + state + ")"
	case thumbprint != "" && slices.Contains(lower(m.SignerThumbprint), thumbprint):
		hit = "signer thumbprint (signature " + state + ")"
	default:
		return false, "artifact does not match"
	}
	if m.Path != nil {
		if req.Evidence == nil || !samePath(req.Evidence.PathFinal, *m.Path) {
			return false, "the file's path differs"
		}
	}
	// The working folder is not part of matching (review W1T3d2-L1): a rule applies, with its action and its limits,
	// whatever folder the request names. A folder the rule does not allow only takes away its power to approve without
	// a technician (allowsFolder, in evaluation's action and in localRuleCurrent), so naming a folder can never take a
	// rule that tightens out of the evaluation.
	if m.ArgumentsExact != nil {
		args, known := req.arguments()
		if !known {
			// No command line to compare: a restricting rule matches anyway (fail closed, review N3); a rule that can
			// approve does not.
			if r.restricts() {
				return true, hit + "; the prompt showed no command line, so the rule's arguments are not compared"
			}
			return false, "the prompt showed no command line to compare"
		}
		if args != *m.ArgumentsExact {
			return false, "arguments differ"
		}
	}
	return true, hit
}

// allowsFolder reports whether the rule allows the working folder the request names, as the broker compares it (C19,
// review W1T3a-L3): true when the request names none (it runs in the program's own folder) or the rule names the same
// folder (ASCII case ignored). A rule without a folder allows only the program's own, so a request that names a
// folder, even the program's own, is not allowed by it. Evaluation counts an automatic or user-confirmed rule that
// does not allow the folder as support approval (review W1T3d2-L1); it still applies.
func (r Rule) allowsFolder(req evalRequest) bool {
	e := req.Evidence
	if e == nil || e.WorkingDir == "" {
		return true
	}
	return r.WorkingDir != nil && asciiEqualFold(e.WorkingDir, *r.WorkingDir)
}

// exactOnly reports whether the rule matches only by exact identity: digests or catalog items, with exact
// arguments for applications. Only such rules may approve automatically or travel in policy bundles.
func (r Rule) exactOnly() bool {
	m := r.Match
	if len(m.SignerSubject) > 0 || len(m.SignerThumbprint) > 0 {
		return false
	}
	switch r.Kind {
	case "app":
		return len(m.SHA256) > 0 && len(m.ItemIDs) == 0 && m.ArgumentsExact != nil
	default:
		return len(m.ItemIDs) > 0 || (len(m.SHA256) > 0 && m.ArgumentsExact != nil)
	}
}

// normalizeRulePath normalizes match.path (forward slashes become backslashes; a \\?\ prefix and trailing
// separators are removed) and refuses what is then not a full drive-letter path, has an empty, "." or ".." component,
// or contains a wildcard or a control character (D29).
func normalizeRulePath(p string) (string, error) {
	bad := httpx.BadRequest(`match.path must be a full path such as C:\Program Files\Contoso\setup.exe (no wildcards, no "." or ".." parts)`)
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.TrimPrefix(p, `\\?\`)
	p = strings.TrimRight(p, `\`)
	if len(p) > 4096 || !utf8.ValidString(p) || strings.ContainsAny(p, "*?") || strings.ContainsFunc(p, unicode.IsControl) {
		return "", bad
	}
	if len(p) < 4 || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') || p[1] != ':' || p[2] != '\\' {
		return "", bad
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `:"<>|`) {
			return "", bad
		}
	}
	return p, nil
}

// asciiEqualFold compares two strings ignoring the case of ASCII letters only, as the broker compares folders.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// defaultMaxLaunches is an offline rule's launch count per bundle revision when the rule names none (D30).
const defaultMaxLaunches = 10

var sidRe = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,14}$`)
var itemRe = regexp.MustCompile(`^c-[0-9]{1,18}$`)

// normalize cleans a rule from a technician and returns the first problem.
func (r *Rule) normalize() error {
	r.Name, r.Purpose, r.UserMessage = clip(r.Name, 200), clip(r.Purpose, 2000), clip(r.UserMessage, 1000)
	if r.Name == "" {
		return httpx.BadRequest("name is required")
	}
	if scopeRank(r.ScopeType) == 0 && r.ScopeType != "global" {
		return httpx.BadRequest("scope_type must be global, client, folder, or device")
	}
	if r.ScopeType == "global" {
		r.ScopeID = 0
	} else if r.ScopeID <= 0 {
		return httpx.BadRequest("scope_id is required")
	}
	if !slices.Contains([]string{"app", "task", "techmode_launch"}, r.Kind) {
		return httpx.BadRequest("kind must be app, task, or techmode_launch")
	}
	if !slices.Contains([]string{"deny", "support_approval", "user_confirm", "auto_approve", "security_review"}, r.Action) {
		return httpx.BadRequest("action must be deny, support_approval, user_confirm, auto_approve, or security_review")
	}
	if r.ChildPolicy == "" {
		r.ChildPolicy = "none"
	}
	if !slices.Contains([]string{"none", "each_needs_rule", "manifest"}, r.ChildPolicy) {
		return httpx.BadRequest("child_policy must be none, each_needs_rule, or manifest")
	}
	// Routes: missing means the kind's routes (clients written before contract 2); an empty list covers none.
	if r.Routes == nil {
		r.Routes = kindRoutes(r.Kind)
	}
	var routes []wire.Route
	for _, rt := range wire.Routes { // contract order, no duplicates
		if slices.Contains(r.Routes, rt) {
			routes = append(routes, rt)
		}
	}
	for _, rt := range r.Routes {
		if !slices.Contains(allowedRoutes(r.Kind), rt) {
			return httpx.BadRequest(fmt.Sprintf("a %s rule cannot cover the %s route", r.Kind, rt))
		}
	}
	if routes == nil {
		routes = []wire.Route{}
	}
	r.Routes = routes
	r.PilotUntil = nil // set by the server only, on a draft made from a request
	if r.PrivilegeMode == "" {
		r.PrivilegeMode = map[string]string{"app": "elevated_app", "task": "task", "techmode_launch": "elevated_app"}[r.Kind]
	}
	if !slices.Contains([]string{"elevated_app", "task"}, r.PrivilegeMode) {
		return httpx.BadRequest("privilege_mode must be elevated_app or task")
	}
	if r.Persistence == "" {
		r.Persistence = "none"
	}
	if !slices.Contains([]string{"none", "allowed"}, r.Persistence) {
		return httpx.BadRequest("persistence must be none or allowed")
	}
	if r.RolloutRing == "" {
		r.RolloutRing = "all"
	}
	r.RolloutRing = clip(r.RolloutRing, 40)
	if r.MaxSeconds != 0 && (r.MaxSeconds < 60 || r.MaxSeconds > 3600) {
		return httpx.BadRequest("max_seconds must be 0 (the client's maximum) or between 60 and 3600")
	}
	m := &r.Match
	for i, s := range m.SHA256 {
		m.SHA256[i] = strings.ToLower(strings.TrimSpace(s))
		if !isSHA256(m.SHA256[i]) {
			return httpx.BadRequest("match.sha256 must hold SHA-256 digests (64 hex characters)")
		}
	}
	for i, s := range m.SignerThumbprint {
		m.SignerThumbprint[i] = strings.ToLower(strings.TrimSpace(s))
		switch {
		case hexRe(m.SignerThumbprint[i], 64):
		case hexRe(m.SignerThumbprint[i], 40) && !r.canApprove():
			// A SHA-1 thumbprint may only restrict (deny, security review), never lead to an approval (D29).
		case hexRe(m.SignerThumbprint[i], 40):
			return httpx.BadRequest("match.signer_thumbprint must hold SHA-256 certificate thumbprints (64 hex characters) on a rule that can approve")
		default:
			return httpx.BadRequest("match.signer_thumbprint must hold certificate thumbprints")
		}
	}
	for i, s := range m.SignerSubject {
		m.SignerSubject[i] = clip(s, 512)
		if m.SignerSubject[i] == "" {
			return httpx.BadRequest("match.signer_subject entries cannot be empty")
		}
	}
	for _, s := range m.ItemIDs {
		if !itemRe.MatchString(s) {
			return httpx.BadRequest("match.item_ids must hold catalog item ids such as c-3")
		}
	}
	if m.Path != nil {
		if r.restricts() {
			return httpx.BadRequest("match.path cannot narrow a deny or a security review: a restriction applies wherever the file is")
		}
		p, err := normalizeRulePath(*m.Path)
		if err != nil {
			return err
		}
		m.Path = &p
	}
	if r.WorkingDir != nil && *r.WorkingDir == "" {
		r.WorkingDir = nil
	}
	if r.WorkingDir != nil {
		switch {
		case r.restricts():
			return httpx.BadRequest("working_dir cannot narrow a deny or a security review: a restriction applies whatever the working folder")
		case r.Kind != "app" && r.Kind != "techmode_launch":
			return httpx.BadRequest("working_dir applies to application rules only")
		}
		p, err := normalizeRulePath(*r.WorkingDir)
		if err != nil {
			return httpx.BadRequest(`working_dir must be a full folder path such as C:\Program Files\Contoso (no wildcards, no "." or ".." parts); ` +
				"the device also refuses a folder its user can write to or one on a removable disk")
		}
		r.WorkingDir = &p
	}
	if (r.Action == "auto_approve" || r.Action == "user_confirm") && slices.Contains(r.Routes, wire.RouteNativeUAC) && m.Path == nil {
		return httpx.BadRequest("an automatic rule that covers Windows prompts (native_uac) must bind the file's full path (match.path)")
	}
	if m.ArgumentsExact != nil && len(*m.ArgumentsExact) > 8192 {
		return httpx.BadRequest("match.arguments_exact is too long")
	}
	if len(m.SHA256)+len(m.SignerSubject)+len(m.SignerThumbprint)+len(m.ItemIDs) == 0 {
		return httpx.BadRequest("the rule must match something: digests, a signer, or catalog items")
	}
	if len(m.SHA256) > 500 || len(m.SignerSubject) > 50 || len(m.SignerThumbprint) > 50 || len(m.ItemIDs) > 200 {
		return httpx.BadRequest("too many match entries")
	}
	for _, s := range r.RequesterSIDs {
		if !sidRe.MatchString(s) {
			return httpx.BadRequest("requester_sids must hold Windows SIDs")
		}
	}
	if (r.Action == "auto_approve" || r.Action == "user_confirm") && !r.exactOnly() {
		return httpx.BadRequest("automatic approval needs an exact match: SHA-256 digests with exact arguments, or catalog items; a publisher or path never approves automatically")
	}
	if r.Offline {
		if r.Action != "auto_approve" || !r.exactOnly() {
			return httpx.BadRequest("only exact-match automatic approval rules can work offline")
		}
		if r.MaxSeconds == 0 || r.MaxSeconds > 1800 {
			return httpx.BadRequest("an offline rule needs max_seconds of at most 1800")
		}
		if slices.Contains(r.Routes, wire.RouteNativeUAC) {
			return httpx.BadRequest("the native route has no offline approval: a native prompt always needs the server")
		}
		if r.OfflineMaxLaunches == 0 {
			r.OfflineMaxLaunches = defaultMaxLaunches
		}
		if r.OfflineMaxLaunches < 1 || r.OfflineMaxLaunches > 100 {
			return httpx.BadRequest("offline_max_launches must be between 1 and 100")
		}
	} else {
		r.OfflineMaxLaunches = 0
	}
	if r.EffectiveFrom != nil && r.EffectiveUntil != nil && !r.EffectiveUntil.After(*r.EffectiveFrom) {
		return httpx.BadRequest("effective_until must be after effective_from")
	}
	if r.ReviewDate != nil {
		if _, err := time.Parse("2006-01-02", *r.ReviewDate); err != nil {
			return httpx.BadRequest("review_date must be a date (YYYY-MM-DD)")
		}
	}
	return nil
}

// needsSecondPerson reports whether publishing needs an approver who did not edit the rule (D17): automatic
// approval for more than one device (a folder, a client, or every client), and any rule that overrides another.
func (r Rule) needsSecondPerson() bool {
	return r.OverridesRuleID != nil || ((r.Action == "auto_approve" || r.Action == "user_confirm") && r.ScopeType != "device")
}

// routeNames is a route list as text, for the revision's routes column.
func routeNames(routes []wire.Route) []string {
	out := make([]string, len(routes))
	for i, r := range routes {
		out[i] = string(r)
	}
	return out
}

// expirePilots reports pilot rules whose period is over: it records rule.pilot_expired once per rule and rebuilds the
// affected bundles. Evaluation and bundles already ignore an expired pilot on their own;
// this makes it visible. Meant for the module's worker loop.
func (m *module) expirePilots(ctx context.Context) error {
	rows, err := m.a.DB.Query(ctx, `update jit_rules set pilot_expired_at = now()
		where pilot_until is not null and pilot_until <= now() and pilot_expired_at is null and published_revision is not null
			and state <> 'archived'
		returning id, published_revision, client_id, name, pilot_until`)
	if err != nil {
		return err
	}
	type expired struct {
		id       int64
		revision int
		client   *int64
		name     string
		until    time.Time
	}
	var done []expired
	for rows.Next() {
		var e expired
		if err := rows.Scan(&e.id, &e.revision, &e.client, &e.name, &e.until); err != nil {
			rows.Close()
			return err
		}
		done = append(done, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, e := range done {
		var cid int64
		if e.client != nil {
			cid = *e.client
		}
		m.event(ctx, 0, cid, 0, "rule.pilot_expired", systemActor, map[string]any{"rule_id": e.id, "revision": e.revision,
			"name": e.name, "pilot_until": e.until})
		m.markBackground(cid)
	}
	return nil
}

// publishedRules returns the rules in force for a client (and the global ones).
func (m *module) publishedRules(ctx context.Context, clientID int64) ([]Rule, error) {
	return publishedRulesQ(ctx, m.a.DB, clientID)
}

func publishedRulesQ(ctx context.Context, q configQuerier, clientID int64) ([]Rule, error) {
	rows, err := q.Query(ctx, `select r.id, v.body, v.item_hashes, r.pilot_until from jit_rules r join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		where r.state <> 'archived' and r.published_revision is not null and (r.client_id is null or r.client_id = $1) order by r.id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var id int64
		var raw, hashes []byte
		var pilot *time.Time
		if err := rows.Scan(&id, &raw, &hashes, &pilot); err != nil {
			return nil, err
		}
		var r Rule
		// A published rule the server cannot read could be a deny: the configuration fails instead of dropping it
		// (review L2), so nothing is approved on a policy that is missing a rule.
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("published rule %d cannot be read: %w", id, err)
		}
		// A body that is not an object (JSON null, a list) unmarshals into an empty rule matching nothing (review N2).
		if b := bytes.TrimSpace(raw); len(b) == 0 || b[0] != '{' {
			return nil, fmt.Errorf("published rule %d cannot be read: its body is not an object", id)
		}
		r.PilotUntil = pilot
		if len(hashes) > 0 {
			_ = json.Unmarshal(hashes, &r.ItemHashes)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// scopeClient checks a scope and returns the client it belongs to (nil for global).
func (m *module) scopeClient(ctx context.Context, scopeType string, scopeID int64) (*int64, error) {
	var cid int64
	var err error
	switch scopeType {
	case "global":
		return nil, nil
	case "client":
		err = m.a.DB.QueryRow(ctx, `select id from clients where id = $1`, scopeID).Scan(&cid)
	case "folder":
		err = m.a.DB.QueryRow(ctx, `select client_id from device_folders where id = $1 and client_id is not null`, scopeID).Scan(&cid)
	case "device":
		err = m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, scopeID).Scan(&cid)
	default:
		return nil, httpx.BadRequest("scope_type must be global, client, folder, or device")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.BadRequest("the scope does not exist")
	}
	if err != nil {
		return nil, err
	}
	return &cid, nil
}
