package jit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Policy bundles (section 6): one signed statement per device, rebuilt when anything that applies to it changes.
// The revision only rises and is at least the issue time in Unix seconds, so it keeps rising after a restore.

type bundleSettings struct {
	PendingLifetimeS   int    `json:"pending_lifetime_s"`
	RedeemS            int    `json:"redeem_s"`
	QRChallengeS       int    `json:"qr_challenge_s"`
	QRLogonS           int    `json:"qr_logon_s"`
	AppMaxS            int    `json:"app_max_s"`
	TechmodeDefaultS   int    `json:"techmode_default_s"`
	TechmodeMaxS       int    `json:"techmode_max_s"`
	LoginDefaultS      int    `json:"login_default_s"`
	LoginMaxS          int    `json:"login_max_s"`
	InactivityS        int    `json:"inactivity_s"`
	DenialCooldownS    int    `json:"denial_cooldown_s"`
	ClosureGraceS      int    `json:"closure_grace_s"`
	WarnBeforeS        []int  `json:"warn_before_s"`
	QRLogin            bool   `json:"qr_login"`
	Techmode           bool   `json:"techmode"`
	TechmodeHotkey     string `json:"techmode_hotkey"`
	RequestRatePerHour int    `json:"request_rate_per_hour"`
	AttemptGrantS      int    `json:"attempt_grant_s"` // contract 2 (section 7.2); 0 when the acknowledged bundle lacks it
}

// hardDeniesFor is what a bundle denies on the device itself: the configured hard denies, and every deny rule in
// force that names exact digests for everyone, whatever arguments the program gets. upper is the bundle size check's
// widest bundle (review W1T3-L2): a deny rule that starts later counts as in force, and its message counts as its own
// and the client's denied_text together, so a later change of either stays within what was counted.
func hardDeniesFor(cfg *config, now time.Time, upper bool) []hardDeny {
	out := append([]hardDeny{}, cfg.HardDenies...)
	for _, r := range cfg.Rules {
		inForce := r.inForceAt(now) || upper && r.notEndedAt(now)
		if r.Action == "deny" && inForce && len(r.Match.SHA256) > 0 && len(r.RequesterSIDs) == 0 && r.Match.ArgumentsExact == nil {
			msg := nonEmpty(r.UserMessage, cfg.Settings.DeniedText)
			if upper {
				msg = r.UserMessage + cfg.Settings.DeniedText
			}
			out = append(out, hardDeny{ID: fmt.Sprintf("r-%d", r.ID), Revision: r.Revision, Match: denyMatch{SHA256: r.Match.SHA256},
				Category: "rule_deny", UserMessage: msg})
		}
	}
	return out
}

// selectedRule is an automatic rule that may travel in a bundle, with what the bundle says about it.
type selectedRule struct {
	rule    Rule
	sums    []string // the digests it carries (VirusTotal-flagged ones removed); nil for task rules
	offline bool
	maxS    int
	until   string // RFC 3339: the earlier of effective_until and the pilot's end; "" for none
}

// bundleAutoRules selects the automatic rules a device's bundle carries. Only exact-identity automatic rules travel
// (section 6, design 5), and only when the bundle can express every constraint the rule carries and the server would
// decide the same way; anything else stays a server decision. For the bundle size check's widest device (everyScope)
// the selection is an upper bound (review W1T3-L2): a rule that starts later counts as in force, a rule another rule
// holds back counts as carried, and a rule keeps the digests VirusTotal flags, since each of those can change with no
// save the check sees.
func bundleAutoRules(d *deviceCtx, b *broker, cfg *config) []selectedRule {
	s := cfg.Settings
	now := time.Now()
	upper := d.everyScope
	inForce := func(r Rule) bool { return r.inForceAt(now) || upper && r.notEndedAt(now) }
	var out []selectedRule
	for _, r := range cfg.Rules {
		if r.Action != "auto_approve" && r.Action != "user_confirm" {
			continue
		}
		if !r.exactOnly() || len(r.RequesterSIDs) > 0 || r.RequireStrictDescendants || r.Kind == "techmode_launch" ||
			(r.RequireScan && !cfg.Guard.RequireScan) || !inForce(r) || len(r.routes()) == 0 {
			continue
		}
		// The broker matches task rules by item; a task rule matching only by digest stays on the server.
		if r.Kind == "task" && len(r.Match.ItemIDs) == 0 {
			continue
		}
		// A rule bound to items whose content changed since approval is out of force.
		if !ruleInForce(r, cfg.Catalog) {
			continue
		}
		// An application item without a pinned digest never runs automatically.
		if slices.ContainsFunc(cfg.Catalog, func(c catalogItem) bool { return c.digestless() && slices.Contains(r.Match.ItemIDs, c.ItemID) }) {
			continue
		}
		// Another in-scope rule that could match the same artifact and would change the outcome (a deny, a security
		// review, a different automatic outcome, or an override of this rule) keeps it on the server.
		if !upper && conflictsInBundle(r, cfg.Rules, inForce) {
			continue
		}
		sr := selectedRule{rule: r}
		if r.Kind == "app" {
			// Digests VirusTotal flags (review level or worse) never approve automatically on the device.
			for _, sum := range r.Match.SHA256 {
				if upper || !cfg.VTFlagged[sum] {
					sr.sums = append(sr.sums, sum)
				}
			}
			if len(sr.sums) == 0 {
				continue
			}
		}
		sr.maxS = ruleMax(r, s.AppMaxS)
		sr.offline = r.Offline && (!d.IsVirtual && !b.report().IsVM || cfg.Guard.OfflineAllowVM)
		if sr.offline {
			sr.maxS = min(sr.maxS, s.OfflineMaxLeaseS)
		}
		var until *time.Time
		for _, t := range []*time.Time{r.EffectiveUntil, r.PilotUntil} {
			if t != nil && (until == nil || t.Before(*until)) {
				until = t
			}
		}
		if until != nil {
			sr.until = until.UTC().Format(time.RFC3339)
		}
		out = append(out, sr)
	}
	return out
}

// conflictsInBundle reports whether another rule in force could match what r matches and would decide differently.
// Rules matching by publisher could match any program, so they count as overlapping every application rule.
func conflictsInBundle(r Rule, rules []Rule, inForce func(Rule) bool) bool {
	for _, o := range rules {
		if o.ID == r.ID || o.Kind != r.Kind || !inForce(o) {
			continue
		}
		overlap := len(o.Match.SignerSubject) > 0 || len(o.Match.SignerThumbprint) > 0
		for _, x := range o.Match.SHA256 {
			overlap = overlap || slices.Contains(r.Match.SHA256, x)
		}
		for _, x := range o.Match.ItemIDs {
			overlap = overlap || slices.Contains(r.Match.ItemIDs, x)
		}
		if !overlap {
			continue
		}
		if o.Action == "deny" || o.Action == "security_review" || !o.sameOutcome(r) || (o.OverridesRuleID != nil && *o.OverridesRuleID == r.ID) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- the bundle (section 6)

// buildPolicyV2 assembles a device's bundle, version 2 (the only version a broker accepts, decision 79). Revision and
// issue time are left for signing, and so are the offline bounds of offline rules, which depend on the issue time
// (stampPolicy); everything else here is what the content digest covers.
func buildPolicyV2(d *deviceCtx, b *broker, cfg *config) wire.Policy {
	s := cfg.Settings
	cid := d.ClientID
	p := wire.Policy{V: 2, DeviceID: d.ID, ClientID: &cid, Aud: b.KeyID, Halt: cfg.Halted,
		Settings: wire.Settings{PendingLifetimeS: s.PendingLifetimeS, RedeemS: s.RedeemS, QRChallengeS: s.QRChallengeS,
			QRLogonS: s.QRLogonS, AppMaxS: s.AppMaxS, TechmodeDefaultS: s.TechmodeDefaultS, TechmodeMaxS: s.TechmodeMaxS,
			LoginDefaultS: s.LoginDefaultS, LoginMaxS: s.LoginMaxS, InactivityS: s.InactivityS, DenialCooldownS: s.DenialCooldownS,
			ClosureGraceS: s.ClosureGraceS, WarnBeforeS: s.WarnBeforeS, QRLogin: s.QRLogin, Techmode: s.Techmode,
			TechmodeHotkey: s.TechmodeHotkey, RequestRatePerHour: s.RequestRatePerHour, AttemptGrantS: s.AttemptGrantS,
			NativeWaitS: s.NativeWaitS, NativeAuthS: s.NativeAuthS, NativeQuietS: s.NativeQuietS,
			NativeUnidentified: s.NativeUnidentified, NativeDisplayed: s.NativeDisplayed, NativeAutoContinue: s.NativeAutoContinue,
			NativeOtherProviders: s.NativeOtherProviders,
			PresenceLossCloseS:   wire.PresenceLossClose{Techmode: s.PresenceLossCloseTechmodeS, Login: s.PresenceLossCloseLoginS}},
		Guardrails:     wire.Guardrails(cfg.Guard),
		Offline:        wire.OfflineSettings{MaxPolicyAgeS: s.OfflineMaxPolicyAge, MaxLeaseS: s.OfflineMaxLeaseS},
		RouteOverrides: append([]wire.RouteOverride{}, s.RouteOverrides...),
		HardDenies:     []wire.HardDeny{}, AutoRules: []wire.AutoRule{}, Catalog: []wire.CatalogItem{},
		Branding: wire.Branding{CompanyName: s.CompanyName, SupportPhone: s.SupportPhone, SupportEmail: s.SupportEmail,
			RequestText: s.RequestText, DeniedText: s.DeniedText, ApprovedText: s.ApprovedText}}
	if p.Settings.WarnBeforeS == nil {
		p.Settings.WarnBeforeS = []int{}
	}
	for _, h := range hardDeniesFor(cfg, time.Now(), d.everyScope) {
		p.HardDenies = append(p.HardDenies, wire.HardDeny{ID: h.ID, Revision: int64(h.Revision), Category: h.Category,
			UserMessage: h.UserMessage, Match: fullMatch(h.Match.SHA256, h.Match.OriginalFilename, h.Match.SignerSubjectSHA256, nil, nil, nil)})
	}
	for _, sr := range bundleAutoRules(d, b, cfg) {
		r := sr.rule
		var routes []wire.Route
		for _, rt := range r.routes() {
			// Automatic rules do not apply to the native route (gate review C1 and its rerun ruling): the broker must
			// never predict an automatic approval there.
			if rt == wire.RouteNativeUAC {
				continue
			}
			routes = append(routes, rt)
		}
		if len(routes) == 0 {
			continue
		}
		ar := wire.AutoRule{ID: fmt.Sprintf("r-%d", r.ID), Revision: int64(r.Revision), Kind: r.Kind, Routes: routes,
			Match:   fullMatch(sr.sums, nil, nil, r.Match.ArgumentsExact, r.Match.ItemIDs, r.Match.Path),
			Offline: sr.offline, MaxS: sr.maxS, ChildPolicy: r.ChildPolicy, UserConfirm: r.Action == "user_confirm", WorkingDir: r.WorkingDir}
		if sr.until != "" {
			ar.Until = &sr.until
		}
		if sr.offline {
			n := max(1, r.OfflineMaxLaunches)
			if r.OfflineMaxLaunches == 0 {
				n = defaultMaxLaunches
			}
			ar.MaxLaunches = &n
		}
		p.AutoRules = append(p.AutoRules, ar)
	}
	for _, it := range cfg.Catalog {
		allowed, _ := json.Marshal(it.Allowed)
		var adapter *string
		if it.Adapter != "" {
			a := it.Adapter
			adapter = &a
		}
		route := wire.RouteFixedTask
		if it.Kind == "app" {
			route = wire.RouteManagedLaunch
		}
		p.Catalog = append(p.Catalog, wire.CatalogItem{ItemID: it.ItemID, Kind: it.Kind, Title: it.Title, Adapter: adapter,
			Allowed: allowed, Auto: it.Auto, TechmodeOnly: it.TechmodeOnly, Route: &route})
	}
	return p
}

// fullMatch writes a match with all its keys, empty or null when unused (section 6).
func fullMatch(sums, names, signers []string, args *string, items []string, path *string) wire.Match {
	nn := func(v []string) []string {
		if v == nil {
			return []string{}
		}
		return v
	}
	return wire.Match{SHA256: nn(sums), OriginalFilename: nn(names), SignerSubjectSHA256: nn(signers), ArgumentsExact: args, ItemID: nn(items),
		Path: path}
}

// stampPolicy fills what depends on signing: the revision, the issue time, and each offline rule's start_by (the
// earlier of its until and the issue time plus offline max_policy_age_s) and finish_by (start_by plus offline
// max_lease_s), D30.
func stampPolicy(p wire.Policy, revision int64, now time.Time) wire.Policy {
	p.Revision, p.IssuedAt = revision, now.UTC().Format(time.RFC3339)
	rules := make([]wire.AutoRule, len(p.AutoRules))
	copy(rules, p.AutoRules)
	for i := range rules {
		if !rules[i].Offline {
			continue
		}
		start := now.UTC().Add(time.Duration(p.Offline.MaxPolicyAgeS) * time.Second)
		if rules[i].Until != nil {
			if u, err := time.Parse(time.RFC3339, *rules[i].Until); err == nil && u.Before(start) {
				start = u.UTC()
			}
		}
		finish := start.Add(time.Duration(p.Offline.MaxLeaseS) * time.Second)
		sb, fb := start.Format(time.RFC3339), finish.Format(time.RFC3339)
		rules[i].StartBy, rules[i].FinishBy = &sb, &fb
	}
	p.AutoRules = rules
	return p
}

// policyFor is what a device's bundle holds: the digest of the content, a function that writes the signed statement
// for a revision, and counts for the event. Every bundle is version 2 (decision 79); a broker that did not register
// with proto 2 gets none (syncPolicyErr, D31).
func policyFor(d *deviceCtx, b *broker, cfg *config) (digest string, statement func(rev int64, now time.Time) ([]byte, error), autoRules, hardDenies int, halt bool, err error) {
	p := buildPolicyV2(d, b, cfg)
	raw, err := json.Marshal(p)
	if err != nil {
		return "", nil, 0, 0, false, err
	}
	if size, err := bundleBytes(p); err != nil || size > maxBundleBytes {
		if err == nil {
			err = &bundleTooLargeError{Size: size, policy: p}
		}
		return "", nil, 0, 0, false, err
	}
	sum := sha256.Sum256(raw)
	return "v2:" + hex.EncodeToString(sum[:]), func(rev int64, now time.Time) ([]byte, error) {
		return json.Marshal(stampPolicy(p, rev, now))
	}, len(p.AutoRules), len(p.HardDenies), p.Halt, nil
}

// policyAckWait is how long a grant waits for the device to acknowledge the newest bundle (D26, plan decision 11).
const policyAckWait = 10 * time.Second

// ackState says whether a device holds the newest bundle: it acknowledged exactly the revision the server last signed
// for it, and no rebuild is pending (dirty: flagged, or built from an older generation, policyStaleSQL). A device
// that reports a newer revision than the server sent holds rules the server does not have, after a database restore
// (review W1T3d3-N6): it is not current until it acknowledges a new revision. Otherwise ackState gives a reason a
// technician can read.
func ackState(sent, acked int64, dirty bool) (bool, string) {
	switch {
	case dirty:
		return false, "the device's policy is being rebuilt; it has not received the newest policy yet"
	case acked < sent:
		return false, fmt.Sprintf("the device has not acknowledged policy revision %d yet (it holds %d)", sent, acked)
	case acked > sent:
		return false, fmt.Sprintf("the device holds policy revision %d, newer than the %d the server last sent; a new revision is on its way", acked, sent)
	}
	return true, ""
}

// awaitPolicyAck waits until the device acknowledges the newest policy revision the server sent it (rebuilding and
// sending a pending one first), for at most wait. It returns "" once acknowledged, or a reason a technician can read
// when the wait ends without it; the grant issuer refuses with that reason (D26, gap 39).
func (m *module) awaitPolicyAck(ctx context.Context, deviceID int64, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	synced := false
	for {
		var sent, acked int64
		var dirty bool
		if err := m.a.DB.QueryRow(ctx, `select policy_revision_sent, policy_revision_acked, `+policyStaleSQL+` from jit_brokers where device_id = $1`,
			deviceID).Scan(&sent, &acked, &dirty); err != nil {
			return "", err
		}
		ok, why := ackState(sent, acked, dirty)
		if ok {
			return "", nil
		}
		if dirty && !synced {
			m.syncPolicy(ctx, deviceID, false)
			synced = true
			continue
		}
		if !time.Now().Before(deadline) {
			return why, nil
		}
		select {
		case <-ctx.Done():
			return why, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// syncPolicy brings a device's bundle up to date and sends it when the device does not hold it. force resends the
// current bundle even when the device reports it.
func (m *module) syncPolicy(ctx context.Context, deviceID int64, force bool) {
	if err := m.syncPolicyErr(ctx, deviceID, force, false); err != nil {
		slog.Warn("jit policy bundle", "device", deviceID, "err", err)
	}
}

// bundleMaxAge is when an unchanged bundle is signed again with a new revision: well inside the broker's limits
// (offline rules need policy at most offline_max_policy_age_s old, 24 hours by default; the broker refuses a bundle
// issued more than 7 days earlier).
const bundleMaxAge = 8 * time.Hour

// bundleAgeSlack: the worker marks a bundle bundleMaxAge old by the database's clock, and a pass signs again one older
// than bundleMaxAge less this by the server's, so every mark the age makes signs again (review W1T3d4-N5).
const bundleAgeSlack = time.Minute

// resendStoredPolicy sends a device the bundle the server last signed for it, as stored, without building one
// (review W1T3d-N1), at most once a minute (lastResend). Nothing is sent when the broker is not approved, needs an
// update, or holds a bundle signed with a key other than the one it pins now.
func (m *module) resendStoredPolicy(ctx context.Context, deviceID int64, b *broker) {
	if b == nil || b.State != "approved" || b.updateRequired() || b.PolicyStatement == nil {
		return
	}
	m.mu.Lock()
	recent := time.Since(m.lastResend[deviceID]) < time.Minute
	m.mu.Unlock()
	if recent {
		return
	}
	pk, err := m.signingKey(ctx, "policy", b)
	if err != nil || pk.KeyID != b.PolicyKeyID {
		return
	}
	signed := Signed{KeyID: b.PolicyKeyID, Statement: base64.StdEncoding.EncodeToString(b.PolicyStatement),
		Signature: base64.StdEncoding.EncodeToString(b.PolicySignature)}
	if m.send(deviceID, "policy", map[string]any{"signed": signed}) {
		m.mu.Lock()
		m.lastResend[deviceID] = time.Now()
		m.mu.Unlock()
	}
}

// keepDirty keeps a device's bundle marked for rebuilding when no bundle could be sent (review W1T3-N2): grants are
// refused until the device holds a current policy, and the next pass tries again. Like every writer of the flag it
// bumps the generation (markPolicySQL), so a pass in flight cannot clear it.
func (m *module) keepDirty(ctx context.Context, deviceID int64) error {
	if _, err := m.a.DB.Exec(ctx, `update jit_brokers set `+markPolicySQL+` where device_id = $1`, deviceID); err != nil {
		return fmt.Errorf("keep the policy marked for rebuilding: %w", err)
	}
	return nil
}

// markPolicySQL is the assignment every writer of the rebuild flag makes on a jit_brokers row, other than a pass
// writing its own bundle (Tier 3d-4, review follow-up): it flags the bundle for rebuilding and bumps the generation of
// the device's configuration. A pass that read an older generation signs nothing (buildPolicy compares it under the
// row lock), so a change that lands while a bundle is built is never lost, and an older pass never signs the old
// rules as the newest revision.
const markPolicySQL = `policy_dirty = true, policy_gen = policy_gen + 1`

// policyStaleSQL is true for a jit_brokers row whose bundle is not current: flagged, or built from an older
// generation of the configuration (Tier 3d-4).
const policyStaleSQL = `(policy_dirty or policy_gen_built <> policy_gen)`

// policyLoadedHook, when set (tests only), runs in buildPolicy right after the configuration is loaded, so a test can
// make a change land while a pass is building.
var policyLoadedHook atomic.Pointer[func(deviceID int64)]

// maxPolicyBuilds bounds how often one pass builds again because the configuration changed while it built. After
// that the bundle stays marked, and the next pass builds it (the change that moved the generation starts one).
const maxPolicyBuilds = 3

// errGenerationMoved: the device's configuration changed while the bundle was built (Tier 3d-4). The pass discards
// what it built: nothing is signed, stored, or sent.
var errGenerationMoved = errors.New("the configuration changed while the bundle was built")

// syncPolicyErr does the work of syncPolicy. newRevision signs a new revision even when nothing changed (the broker
// needs one to clear a clock rollback). A build whose generation moved is discarded and done again, at most
// maxPolicyBuilds times.
func (m *module) syncPolicyErr(ctx context.Context, deviceID int64, force, newRevision bool) error {
	for range maxPolicyBuilds {
		if err := m.buildPolicy(ctx, deviceID, force, newRevision); !errors.Is(err, errGenerationMoved) {
			return err
		}
	}
	// A warning and an event, not only a log line (review W1T3d4-N3). It fails closed: the bundle stays marked, the
	// device reads as not current, and the next pass (a state report, a connect, a grant) builds it.
	slog.Warn("jit policy: the configuration kept changing while the bundle was built; it stays marked for the next pass", "device", deviceID)
	var clientID int64
	_ = m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, deviceID).Scan(&clientID)
	m.event(ctx, deviceID, clientID, 0, "policy.build_deferred", systemActor, map[string]any{"builds": maxPolicyBuilds})
	return nil
}

// buildPolicy builds a device's bundle once, from the generation of the configuration read with the broker, and
// signs, stores, and sends it only while that generation is still the current one (errGenerationMoved otherwise).
func (m *module) buildPolicy(ctx context.Context, deviceID int64, force, newRevision bool) error {
	b, err := m.loadBroker(ctx, deviceID)
	if err != nil || b == nil || b.State != "approved" || b.updateRequired() {
		// A broker that needs an update gets no bundle (D31): the one it holds stays as it is, under the halt it was sent.
		return err
	}
	d, err := m.loadDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	// The generation the bundle is built from: read with the broker, before the configuration (Tier 3d-4). A change
	// bumps the generation in or after the transaction that commits it, so a change this pass may have missed has a
	// higher one.
	gen := b.PolicyGen
	var digest string
	var statementFor func(int64, time.Time) ([]byte, error)
	var autoRules, hardDenies int
	var halt, failSafe bool
	cfg, err := m.loadConfig(ctx, d)
	if h := policyLoadedHook.Load(); h != nil {
		(*h)(deviceID)
	}
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		// The configuration does not load: the device gets its last bundle without automatic rules (N5, failsafe.go),
		// halted when the device is halted now (review W1T3-L1). A halt in the last bundle stays: that direction only
		// takes away, until the configuration loads. When the halt cannot be read either, the bundle is halted (review
		// W1T3d-N2): the last bundle's flag may be a stale false. A halt never touches a native prompt (D5).
		loadErr := err
		haltNow := failSafeHalt(m.haltedErr(ctx, d))
		if digest, statementFor, hardDenies, halt, err = failSafePolicy(b, haltNow); err != nil {
			m.configFailed(ctx, d, loadErr, err)
			return withMark(loadErr, m.keepDirty(ctx, deviceID))
		}
		failSafe = true
		m.configFailed(ctx, d, loadErr, nil)
	} else {
		if isFailSafe(b.PolicyDigest) || b.PolicyStatement == nil {
			m.resolveAlert(ctx, deviceID, failSafeAlertKey, "The configuration loads again.")
		}
		digest, statementFor, autoRules, hardDenies, halt, err = policyFor(d, b, cfg)
		var big *bundleTooLargeError
		switch {
		case errors.As(err, &big):
			// Too large to send: the device gets the current policy without automatic rules (review W1T3-L1), or when
			// that is still too large, its last bundle without them and with the current halt flag. The alert says why
			// (bundle_size.go).
			m.noteTooLarge(deviceID, true)
			current := true
			if digest, statementFor, hardDenies, halt, err = failSafeCurrent(big.policy); err != nil {
				current = false
				haltNow := cfg.Halted
				if digest, statementFor, hardDenies, halt, err = failSafePolicy(b, &haltNow); err != nil {
					m.bundleTooLarge(ctx, d, big.Size, false, err)
					return withMark(big, m.keepDirty(ctx, deviceID))
				}
			}
			autoRules, failSafe = 0, true
			m.bundleTooLarge(ctx, d, big.Size, current, nil)
		case err != nil:
			return err
		default:
			m.noteTooLarge(deviceID, false)
			if isFailSafe(b.PolicyDigest) || b.PolicyStatement == nil || b.PolicyDirty {
				// A bundle that was too large stays marked for rebuilding until one is sent.
				m.resolveAlert(ctx, deviceID, bundleSizeAlertKey, "The device's policy fits again.")
			}
		}
	}
	pk, err := m.signingKey(ctx, "policy", b) // the key the broker pinned, until it takes a rotation
	if err != nil {
		return err
	}
	var signed Signed
	var revision int64
	fresh := b.PolicyIssuedAt != nil && time.Since(*b.PolicyIssuedAt) < bundleMaxAge-bundleAgeSlack
	// A device that holds a newer revision than the server sent refuses the stored one as a rollback: it gets a new
	// revision (review W1T3d3-N6).
	ahead := b.RevisionAcked > b.RevisionSent
	if digest == b.PolicyDigest && b.PolicyKeyID == pk.KeyID && b.PolicyStatement != nil && fresh && !newRevision && !ahead {
		// A fail-safe bundle stays marked for rebuilding, so the full one follows once the configuration loads. The
		// stored bundle is what this generation builds: it is recorded as built from it, and the flag cleared, only
		// while the generation is still the current one, in the same statement (Tier 3d-4). Otherwise nothing is
		// written or sent, and the pass builds again.
		tag, err := m.a.DB.Exec(ctx, `update jit_brokers set policy_dirty = $2, policy_gen_built = $3 where device_id = $1 and policy_gen = $3`,
			deviceID, failSafe, gen)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errGenerationMoved
		}
		if b.RevisionAcked == b.RevisionSent && !force {
			return nil
		}
		revision = b.RevisionSent
		signed = Signed{KeyID: b.PolicyKeyID, Statement: base64.StdEncoding.EncodeToString(b.PolicyStatement),
			Signature: base64.StdEncoding.EncodeToString(b.PolicySignature)}
	} else {
		now := time.Now().UTC()
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var sent, cur int64
			var key string
			if err := tx.QueryRow(ctx, `select policy_revision_sent, key_id, policy_gen from jit_brokers where device_id = $1 for update`,
				deviceID).Scan(&sent, &key, &cur); err != nil {
				return err
			}
			if key != b.KeyID {
				return errStaleBroker
			}
			// The configuration changed since the generation was read (Tier 3d-4): this bundle may hold the rules from
			// before the change, so it is not signed. The row lock holds the generation until the bundle is stored.
			if cur != gen {
				return errGenerationMoved
			}
			revision = max(sent+1, now.Unix())
			statement, err := statementFor(revision, now)
			if err != nil {
				return err
			}
			signed = Sign(domainPolicy, statement, pk.Priv)
			sig, _ := base64.StdEncoding.DecodeString(signed.Signature)
			_, err = tx.Exec(ctx, `update jit_brokers set policy_revision_sent = $2, policy_digest = $3, policy_statement = $4,
				policy_signature = $5, policy_key_id = $6, policy_dirty = $7, policy_gen_built = $8,
				policy_issued_at = now(), updated_at = now() where device_id = $1`,
				deviceID, revision, digest, statement, sig, pk.KeyID, failSafe, gen)
			return err
		})
		if err != nil {
			if err == errStaleBroker {
				return nil
			}
			return err
		}
		data := map[string]any{"revision": revision, "digest": digest,
			"v": wire.PolicyVersion, "auto_rules": autoRules, "hard_denies": hardDenies, "halt": halt}
		if failSafe {
			data["fail_safe"] = true
		}
		m.event(ctx, deviceID, d.ClientID, 0, "policy.issued", systemActor, data)
	}
	if m.send(deviceID, "policy", map[string]any{"signed": signed}) {
		m.mu.Lock()
		m.lastResend[deviceID] = time.Now()
		m.mu.Unlock()
	}
	return nil
}

// withMark returns err, joined with the error of the mark that keeps the bundle marked when that failed too.
func withMark(err, markErr error) error {
	if markErr == nil {
		return err
	}
	return errors.Join(err, markErr)
}

type staleBroker struct{}

func (staleBroker) Error() string { return "the broker key changed while the bundle was built" }

var errStaleBroker error = staleBroker{}

// markDirty flags bundles for rebuilding: every device (clientID 0) or one client's. Connected devices get theirs
// right away in the background; the rest when they next report state. A mark that fails is returned (review
// W1T3d3-L4): the change it follows is saved, but a technician must not be told it is in force when no bundle is
// marked, so the API answers with an error (as the halt does) and a background caller tries again.
func (m *module) markDirty(clientID int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.a.DB.Exec(ctx, `update jit_brokers b set `+markPolicySQL+` from devices d
		where d.id = b.device_id and ($1 = 0 or d.client_id = $1)`, clientID); err != nil {
		// The change is saved: every bundle is marked on the next worker tick until that succeeds (review W1T3d4-N2).
		m.remark.Store(true)
		return fmt.Errorf("mark the admin access policies for rebuilding: %w", err)
	}
	go m.syncDirty()
	return nil
}

// markBackground is markDirty for a caller with no one to answer (a worker): a mark that fails is logged, and, as for
// every failed mark, every bundle is marked on the next worker tick until that succeeds (review W1T3d3-L4).
func (m *module) markBackground(clientID int64) {
	if err := m.markDirty(clientID); err != nil {
		slog.Warn("jit mark bundles dirty; every bundle is marked on the next tick", "err", err)
	}
}

// syncDirty rebuilds the dirty bundles of connected devices.
func (m *module) syncDirty() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rows, err := m.a.DB.Query(ctx, `select device_id from jit_brokers where `+policyStaleSQL+` and state = 'approved' order by device_id`)
	if err != nil {
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, id := range ids {
		if m.online(id) {
			m.syncPolicy(ctx, id, false)
		}
	}
}
