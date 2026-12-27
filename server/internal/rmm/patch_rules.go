package rmm

// Patch approval rules (Patching > Auto approve and Blocked). A rule approves (Auto approve) or rejects
// (Blocked) one update, named by KB number, Windows update ID, or Chocolatey package ID, or approves every
// Windows update of one severity or of one category (optionally of one severity in it). It applies everywhere
// (global) or to chosen policies and their child policies.
//
// A severity or category rule can name a level and everything above it ("important+"), approve the optional and
// preview updates a policy holds back (optional), and wait its own number of days after release (defer_days) instead
// of each policy's deferral: the same choices a policy's approval settings offer.
//
// Rules come before a policy's own approval settings. Rules for one update come first, ranked by the device's
// policy stack (its strongest policy, that policy's parents, the next policy, and so on), then global rules; at
// the same place Blocked beats Auto approve. Severity and category rules come next; they only approve, apply only
// where the policy manages Windows updates, and wait out the policy's deferral unless they set their own; when several
// cover an update, the shortest wait wins. Severity rules never cover drivers, feature packs, upgrades, or
// definitions (broadRuleCovers).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// dbtx is satisfied by both the connection pool and a transaction.
type dbtx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// patchSeverities are the severities a severity rule can name; "unspecified" is an update with no rating. A rule can
// add + for that severity and above.
var patchSeverities = map[string]bool{"critical": true, "important": true, "moderate": true, "low": true, "unspecified": true}

// globalRuleRank ranks global rules below any policy's rules.
const globalRuleRank = 1 << 20

const (
	maxRulePolicies = 200
	maxRuleNote     = 500
	maxRuleDefer    = 365
)

type patchRule struct {
	ID        int64
	Action    string // approve | reject
	MatchType string // update | severity | category
	Match     string // lower case
	Rank      int    // place in the device's policy stack (0 = its strongest policy), globalRuleRank = global
	Optional  bool   // also approves optional updates a policy holds back
	DeferDays *int   // days after release; nil = the policy's deferral
}

// loadPatchRules returns the rules that apply to devices with these policies (strongest first, as
// effectivePolicy.policyIDs lists them; none = global rules only), strongest first. A rule's rank is its policy's
// place in the device's stack: each policy, then its parent chain, then the next policy.
func (m *module) loadPatchRules(ctx context.Context, policyIDs []int64) ([]patchRule, error) {
	if policyIDs == nil {
		policyIDs = []int64{}
	}
	rows, err := m.a.DB.Query(ctx, `with recursive chain as (
			select p.id, p.parent_id, s.ord, 0 as depth from unnest($1::bigint[]) with ordinality as s(id, ord) join policies p on p.id = s.id
			union all
			select p.id, p.parent_id, c.ord, c.depth + 1 from policies p join chain c on p.id = c.parent_id where c.depth < 10),
		ranked as (select id, row_number() over (order by ord, depth) - 1 as rank from chain)
		select r.id, r.action, r.match_type, lower(r.match),
			case when r.global then $2 else (select min(k.rank) from patch_rule_policies rp join ranked k on k.id = rp.policy_id where rp.rule_id = r.id) end as rank,
			r.optional, r.defer_days
		from patch_rules r
		where r.global or exists (select 1 from patch_rule_policies rp join ranked k on k.id = rp.policy_id where rp.rule_id = r.id)
		order by rank, r.action = 'approve', r.id`, policyIDs, globalRuleRank)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []patchRule
	for rows.Next() {
		var r patchRule
		if err := rows.Scan(&r.ID, &r.Action, &r.MatchType, &r.Match, &r.Rank, &r.Optional, &r.DeferDays); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// updateRuleFor returns the strongest rule for this one update, or nil. rules are sorted strongest first.
func updateRuleFor(p *missingPatch, rules []patchRule) *patchRule {
	id, kb := strings.ToLower(p.UpdateID), strings.ToLower(p.KB)
	for i := range rules {
		r := &rules[i]
		if r.MatchType == "update" && (r.Match == id || (kb != "" && r.Match == kb)) {
			return r
		}
	}
	return nil
}

// broadRuleFor reports whether a severity or category rule approves this Windows update, and how many days after its
// release: the shortest wait of the rules that cover it, where a rule without its own waits policyDays. approvals are
// the policy's, for the optional updates it holds back.
func broadRuleFor(p *missingPatch, rules []patchRule, approvals map[string]string, policyDays int) (bool, int) {
	found, days := false, 0
	for i := range rules {
		r := &rules[i]
		if !broadRuleCovers(r, p, approvals) {
			continue
		}
		d := policyDays
		if r.DeferDays != nil {
			d = *r.DeferDays
		}
		if !found || d < days {
			days = d
		}
		found = true
	}
	return found, days
}

// ---------------------------------------------------------------- validation

var kbNumber = regexp.MustCompile(`(?i)^(?:kb)?\s*(\d{4,8})$`)

// ruleSpec is a rule as created or changed.
type ruleSpec struct {
	Action    string
	MatchType string
	Match     string
	Kind      string // os | software | "" (looked up)
	KB        string
	Title     string
	Global    bool
	PolicyIDs []int64
	Note      string
	Optional  bool
	DeferDays *int
}

// cleanRuleMatch checks and normalizes what a rule matches. A bare number or "kb 1234567" becomes KB1234567.
func cleanRuleMatch(matchType, match string) (string, error) {
	match = strings.TrimSpace(match)
	switch matchType {
	case "severity":
		match = strings.ToLower(match)
		base, andAbove := strings.CutSuffix(match, "+")
		if !patchSeverities[base] {
			return "", httpx.BadRequest("severity must be critical, important, moderate, low, or unspecified, optionally followed by + for that severity and above")
		}
		if andAbove && base == "critical" {
			return base, nil // nothing is above critical
		}
		return match, nil
	case "category":
		return cleanCategoryMatch(match)
	case "update":
		if mm := kbNumber.FindStringSubmatch(match); mm != nil {
			return "KB" + mm[1], nil
		}
		if !validPackageID(match) {
			return "", httpx.BadRequest("enter a KB number (KB5046617), a Windows update ID, or a Chocolatey package ID")
		}
		return match, nil
	}
	return "", httpx.BadRequest("match_type must be update, severity, or category")
}

// cleanRuleScope checks a rule's scope: global, or one or more existing policies.
func (m *module) cleanRuleScope(ctx context.Context, global bool, ids []int64) ([]int64, error) {
	if global {
		return nil, nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return nil, httpx.BadRequest("choose at least one policy, or make the rule global")
	}
	if len(ids) > maxRulePolicies {
		return nil, httpx.BadRequest(fmt.Sprintf("a rule can name at most %d policies", maxRulePolicies))
	}
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from policies where id = any($1)`, ids).Scan(&n); err != nil {
		return nil, err
	}
	if n != len(ids) {
		return nil, httpx.BadRequest("one of the policies no longer exists")
	}
	return ids, nil
}

// cleanRuleOptions checks a rule's options. They are for severity and category rules: a rule for one update decides
// it right away, optional or not.
func cleanRuleOptions(matchType string, optional bool, deferDays *int) (bool, *int, error) {
	if matchType == "update" {
		if optional || deferDays != nil {
			return false, nil, httpx.BadRequest("a rule for one update decides it right away; optional and defer_days are for severity and category rules")
		}
		return false, nil, nil
	}
	if deferDays != nil && (*deferDays < 0 || *deferDays > maxRuleDefer) {
		return false, nil, httpx.BadRequest(fmt.Sprintf("defer_days must be from 0 to %d", maxRuleDefer))
	}
	return optional, deferDays, nil
}

func cleanRuleNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if len([]rune(note)) > maxRuleNote {
		return "", httpx.BadRequest(fmt.Sprintf("the note can be at most %d characters", maxRuleNote))
	}
	return note, nil
}

// ---------------------------------------------------------------- saving

// savePatchRule creates a rule, or merges it into the rule that already has the same decision for the same
// match with the same options (the scopes join; a note given replaces the old one). For one update it also takes the opposite
// decision out of the same scope: a global rule replaces the opposite rule everywhere, and a policy rule
// takes its policies out of the opposite policy rule. It returns the rule's id.
// What the devices reported about the update fills in s.Kind, s.KB, and s.Title when they are empty.
func savePatchRule(ctx context.Context, tx pgx.Tx, s *ruleSpec, userID int64) (int64, error) {
	if s.MatchType == "update" && (s.Title == "" || s.Kind == "") {
		var kind, kb, title string
		err := tx.QueryRow(ctx, `select p.kind, coalesce(p.kb, ''), p.title from device_patches p
			where lower(p.update_id) = lower($1) or lower(p.kb) = lower($1) order by p.detected_at desc limit 1`, s.Match).Scan(&kind, &kb, &title)
		if err == nil {
			s.Kind, s.KB, s.Title = nonEmpty(s.Kind, kind), nonEmpty(s.KB, kb), nonEmpty(s.Title, title)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return 0, err
		}
	}
	var id int64
	var global bool
	err := tx.QueryRow(ctx, `select id, global from patch_rules where action = $1 and match_type = $2 and lower(match) = lower($3)
			and optional = $4 and defer_days is not distinct from $5 for update`,
		s.Action, s.MatchType, s.Match, s.Optional, s.DeferDays).Scan(&id, &global)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if err := tx.QueryRow(ctx, `insert into patch_rules(action, match_type, match, kind, kb, title, global, note, created_by, optional, defer_days)
			values($1,$2,$3,nullif($4,''),nullif($5,''),nullif($6,''),$7,nullif($8,''),$9,$10,$11) returning id`,
			s.Action, s.MatchType, s.Match, s.Kind, s.KB, s.Title, s.Global, s.Note, userID, s.Optional, s.DeferDays).Scan(&id); err != nil {
			return 0, err
		}
		global = s.Global
	case err != nil:
		return 0, err
	default:
		global = global || s.Global
		if _, err := tx.Exec(ctx, `update patch_rules set global = $2, note = coalesce(nullif($3,''), note),
				kind = coalesce(kind, nullif($4,'')), kb = coalesce(kb, nullif($5,'')), title = coalesce(title, nullif($6,'')), updated_at = now()
			where id = $1`, id, global, s.Note, s.Kind, s.KB, s.Title); err != nil {
			return 0, err
		}
	}
	if global {
		if _, err := tx.Exec(ctx, `delete from patch_rule_policies where rule_id = $1`, id); err != nil {
			return 0, err
		}
	} else if _, err := tx.Exec(ctx, `insert into patch_rule_policies(rule_id, policy_id) select $1, unnest($2::bigint[]) on conflict do nothing`, id, s.PolicyIDs); err != nil {
		return 0, err
	}
	return id, takeOutOpposite(ctx, tx, *s)
}

// takeOutOpposite removes the opposite decision for the same update from the scope a rule now covers.
func takeOutOpposite(ctx context.Context, tx pgx.Tx, s ruleSpec) error {
	if s.MatchType != "update" {
		return nil // severity and category rules only approve
	}
	opposite := map[string]string{"approve": "reject", "reject": "approve"}[s.Action]
	if s.Global {
		_, err := tx.Exec(ctx, `delete from patch_rules where action = $1 and match_type = 'update' and lower(match) = lower($2)`, opposite, s.Match)
		return err
	}
	if _, err := tx.Exec(ctx, `delete from patch_rule_policies rp using patch_rules r
		where r.id = rp.rule_id and r.action = $1 and r.match_type = 'update' and lower(r.match) = lower($2) and not r.global and rp.policy_id = any($3)`,
		opposite, s.Match, s.PolicyIDs); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `delete from patch_rules r where r.action = $1 and r.match_type = 'update' and lower(r.match) = lower($2) and not r.global
		and not exists (select 1 from patch_rule_policies rp where rp.rule_id = r.id)`, opposite, s.Match)
	return err
}

// ---------------------------------------------------------------- applying now

// storedPatch is a device patch as deciding it again reads it.
type storedPatch struct {
	id, device      int64
	p               missingPatch
	status, decided string
	waitUntil       *time.Time // auto_approve_at
}

// dbquery is satisfied by both the connection pool and a transaction.
type dbquery interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// loadStoredPatches reads the patches of approved devices that match cond, a condition on device_patches p, in order.
func loadStoredPatches(ctx context.Context, db dbquery, cond, order string, args ...any) ([]storedPatch, error) {
	rows, err := db.Query(ctx, `select p.id, p.device_id, p.kind, p.update_id, coalesce(p.kb, ''), p.severity, coalesce(p.category, ''),
			to_char(`+releasedSQL+` at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), p.detected_at, p.status, coalesce(p.decided_by, ''), p.optional, p.auto_approve_at
		from device_patches p join devices d on d.id = p.device_id
		where d.approval = 'approved' and (`+cond+`) order by `+order, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []storedPatch
	for rows.Next() {
		var x storedPatch
		if err := rows.Scan(&x.id, &x.device, &x.p.Kind, &x.p.UpdateID, &x.p.KB, &x.p.Severity, &x.p.Category, &x.p.ReleasedAt, &x.p.listedAt,
			&x.status, &x.decided, &x.p.Optional, &x.waitUntil); err != nil {
			return nil, err
		}
		found = append(found, x)
	}
	return found, rows.Err()
}

// patchDecider decides stored patches again with each device's current policy and rules, loading the rules of each
// policy stack once.
type patchDecider struct {
	m     *module
	rules map[string][]patchRule
}

func (m *module) newPatchDecider() *patchDecider {
	return &patchDecider{m: m, rules: map[string][]patchRule{}}
}

// decide returns decidePatchAt's verdict, or "" when the device's policy cannot be read (it was removed meanwhile).
func (d *patchDecider) decide(ctx context.Context, x *storedPatch, now time.Time) (string, string, *time.Time, error) {
	ep, err := d.m.cachedPolicy(ctx, x.device)
	if err != nil {
		return "", "", nil, nil
	}
	ids := ep.policyIDs()
	key := fmt.Sprint(ids)
	rules, ok := d.rules[key]
	if !ok {
		if rules, err = d.m.loadPatchRules(ctx, ids); err != nil {
			return "", "", nil, err
		}
		d.rules[key] = rules
	}
	verdict, by, waitUntil := decidePatchAt(&x.p, ep, rules, managedPackages(ep), now)
	return verdict, by, waitUntil, nil
}

// sameMoment compares two optional times to the second (released_at is read back to the second).
func sameMoment(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Sub(*b).Abs() < time.Second
}

// applyPatchRule re-decides, right away, the patches a new or changed rule covers instead of waiting for each
// device's next scan. Waiting patches take the rules' verdict, a block also stops approved patches that have
// not installed yet, and an approval lifts an earlier rule's block. A technician's rejection stands. A pending patch
// that still waits out a deferral takes the rules' date (a rule's own deferral can move it).
// It returns the number of device patches changed.
func (m *module) applyPatchRule(ctx context.Context, matchType, match string) (int64, error) {
	found, err := loadStoredPatches(ctx, m.a.DB, `p.status in ('pending', 'approved', 'failed', 'rejected')
			and (($1 = 'update' and (lower(p.update_id) = lower($2) or lower(p.kb) = lower($2))) or ($1 <> 'update' and p.kind = 'os' and p.status = 'pending'))`,
		`p.device_id, p.id`, matchType, match)
	if err != nil {
		return 0, err
	}
	dec := m.newPatchDecider()
	now := time.Now()
	var changed int64
	var devices []int64
	broad := patchRule{MatchType: matchType, Match: strings.ToLower(match)}
	for i := range found {
		x := &found[i]
		// The policy's own settings (the optional updates it holds back) are checked by decidePatch below.
		if matchType != "update" && !broadRuleCovers(&broad, &x.p, nil) {
			continue
		}
		verdict, by, waitUntil, err := dec.decide(ctx, x, now)
		if err != nil {
			return changed, err
		}
		if verdict == "" {
			continue
		}
		if x.status == "pending" && verdict == "pending" {
			if !sameMoment(waitUntil, x.waitUntil) {
				if _, err := m.a.DB.Exec(ctx, `update device_patches set auto_approve_at = $2 where id = $1 and status = 'pending'`, x.id, waitUntil); err != nil {
					return changed, err
				}
			}
			continue
		}
		if by != "rule" {
			continue
		}
		apply := (x.status == "pending" && verdict != "pending") ||
			(verdict == "rejected" && (x.status == "approved" || x.status == "failed")) ||
			(verdict == "approved" && x.status == "rejected" && x.decided == "rule")
		if !apply {
			continue
		}
		tag, err := m.a.DB.Exec(ctx, `update device_patches set status = $2, decided_by = 'rule', error = null, `+clearRetrySQL+`, auto_approve_at = null, updated_at = now()
			where id = $1 and status = $3`, x.id, verdict, x.status)
		if err != nil {
			return changed, err
		}
		if tag.RowsAffected() > 0 {
			changed++
			if len(devices) == 0 || devices[len(devices)-1] != x.device {
				devices = append(devices, x.device)
			}
		}
	}
	return changed, refreshPatchSummary(ctx, m.a.DB, devices)
}

// maxWaitingBatch is how many waiting updates one pass of approveWaitingPatches decides.
const maxWaitingBatch = 1000

// approveWaitingPatches approves the updates whose deferral has ended (auto_approve_at), when it ends instead of at
// each device's next scan, so an update approves itself at the time the Patching pages show and makes the next
// install window. Each is decided again with its device's current policy and rules: one they no longer approve
// stays pending, with a new date or waiting for a technician. It holds the rules lock as a scan report does, so a
// rule saved meanwhile waits and then applies to these decisions. It returns the number of updates decided.
func (m *module) approveWaitingPatches(ctx context.Context) (int64, error) {
	var decided int64
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := lockPatchRules(ctx, tx, false); err != nil {
			return err
		}
		found, err := loadStoredPatches(ctx, tx, `p.status = 'pending' and p.auto_approve_at <= now()`,
			`p.auto_approve_at, p.id limit `+fmt.Sprint(maxWaitingBatch))
		if err != nil || len(found) == 0 {
			return err
		}
		dec := m.newPatchDecider()
		now := time.Now()
		seen := map[int64]bool{}
		var devices []int64
		for i := range found {
			x := &found[i]
			verdict, by, waitUntil, err := dec.decide(ctx, x, now)
			if err != nil {
				return err
			}
			switch verdict {
			case "":
				continue
			case "pending":
				if _, err := tx.Exec(ctx, `update device_patches set auto_approve_at = $2 where id = $1 and status = 'pending'`, x.id, waitUntil); err != nil {
					return err
				}
				continue
			}
			tag, err := tx.Exec(ctx, `update device_patches set status = $2, decided_by = nullif($3, ''), auto_approve_at = null, error = null, `+clearRetrySQL+`, updated_at = now()
				where id = $1 and status = 'pending'`, x.id, verdict, by)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				decided++
				if !seen[x.device] {
					seen[x.device] = true
					devices = append(devices, x.device)
				}
			}
		}
		return refreshPatchSummary(ctx, tx, devices)
	})
	return decided, err
}

// managedPackages is the set of Chocolatey packages a policy installs (lower case). The value is false for a package
// the policy keeps at a fixed version: an upgrade of it is never approved automatically.
func managedPackages(ep *effectivePolicy) map[string]bool {
	out := map[string]bool{}
	for _, p := range ep.Cfg.Software.Packages {
		if !p.Disabled && p.Action == "install" {
			out[strings.ToLower(p.Package)] = strings.TrimSpace(p.Version) == ""
		}
	}
	return out
}

// ---------------------------------------------------------------- REST

// GET /rmm/patch-rules?action=approve|reject: rules, severity rules first, then category rules.
func (m *module) listPatchRules(w http.ResponseWriter, r *http.Request) error {
	action := r.URL.Query().Get("action")
	if action != "" && action != "approve" && action != "reject" {
		return httpx.BadRequest("action must be approve or reject")
	}
	items, err := m.a.QueryMaps(r.Context(), `select r.id, r.action, r.match_type, r.match, r.kind, r.kb, r.title, r.global, r.note, r.optional, r.defer_days,
			r.created_at, r.updated_at, (select u.name from users u where u.id = r.created_by) as created_by_name,
			coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name) order by p.name)
				from patch_rule_policies rp join policies p on p.id = rp.policy_id where rp.rule_id = r.id), '[]'::jsonb) as policies
		from patch_rules r where ($1 = '' or r.action = $1)
		order by case r.match_type when 'severity' then 0 when 'category' then 1 else 2 end, case rtrim(r.match, '+') when 'critical' then 0 when 'important' then 1 when 'moderate' then 2 when 'low' then 3 when 'unspecified' then 4 else 5 end,
			r.match, r.defer_days nulls first, r.optional, r.created_at desc`, action)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// POST /rmm/patch-rules: {action, match_type, match, global, policy_ids, note, optional, defer_days, kind, title} -> {id, updated}.
func (m *module) createPatchRule(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Action    string  `json:"action"`
		MatchType string  `json:"match_type"`
		Match     string  `json:"match"`
		Global    *bool   `json:"global"`
		PolicyIDs []int64 `json:"policy_ids"`
		Note      string  `json:"note"`
		Optional  bool    `json:"optional"`
		DeferDays *int    `json:"defer_days"`
		// One-update rules: what the technician picked, so the rule is named before any device reports the update
		// (a package from the catalog). What devices report fills in the rest.
		Kind  string `json:"kind"`
		Title string `json:"title"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.MatchType == "" {
		in.MatchType = "update"
	}
	s, err := m.ruleSpecFrom(r.Context(), in.Action, in.MatchType, in.Match, in.Global == nil || *in.Global, in.PolicyIDs, in.Note)
	if err != nil {
		return err
	}
	if s.MatchType == "update" {
		switch in.Kind {
		case "", "os", "software":
			s.Kind = in.Kind
		default:
			return httpx.BadRequest("kind must be os or software")
		}
		if s.Kind == "software" && kbNumber.MatchString(s.Match) {
			return httpx.BadRequest("a KB number is a Windows update, not third-party software")
		}
		s.Title = clipText(strings.TrimSpace(in.Title), 300)
	}
	if s.Optional, s.DeferDays, err = cleanRuleOptions(s.MatchType, in.Optional, in.DeferDays); err != nil {
		return err
	}
	id, updated, err := m.savePatchRuleNow(r.Context(), &s, auth.From(r.Context()).ID)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "patch_rule", id, 0, m.describeRule(r.Context(), s))
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "updated": updated})
	return nil
}

// PATCH /rmm/patch-rules/{id}: {global, policy_ids, note, optional, defer_days} -> {updated}. What a rule matches is
// fixed. defer_days null goes back to each policy's deferral; left out, it stays.
func (m *module) updatePatchRule(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Global    *bool           `json:"global"`
		PolicyIDs []int64         `json:"policy_ids"`
		Note      *string         `json:"note"`
		Optional  *bool           `json:"optional"`
		DeferDays json.RawMessage `json:"defer_days"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var s ruleSpec
	var note *string
	if err := m.a.DB.QueryRow(ctx, `select action, match_type, match, global, note, coalesce(kind, ''), coalesce(kb, ''), coalesce(title, ''),
			coalesce((select array_agg(policy_id) from patch_rule_policies where rule_id = $1), '{}'), optional, defer_days
		from patch_rules where id = $1`, id).Scan(&s.Action, &s.MatchType, &s.Match, &s.Global, &note, &s.Kind, &s.KB, &s.Title, &s.PolicyIDs,
		&s.Optional, &s.DeferDays); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("patch rule")
		}
		return err
	}
	if in.Global != nil {
		s.Global = *in.Global
		s.PolicyIDs = in.PolicyIDs
	}
	if s.PolicyIDs, err = m.cleanRuleScope(ctx, s.Global, s.PolicyIDs); err != nil {
		return err
	}
	s.Note = derefOr(note, "")
	if in.Note != nil {
		if s.Note, err = cleanRuleNote(*in.Note); err != nil {
			return err
		}
	}
	optional, deferDays := s.Optional, s.DeferDays
	if in.Optional != nil {
		optional = *in.Optional
	}
	if len(in.DeferDays) > 0 {
		deferDays = nil
		if string(in.DeferDays) != "null" {
			var d int
			if err := json.Unmarshal(in.DeferDays, &d); err != nil {
				return httpx.BadRequest("defer_days must be a whole number of days, or null for each policy's deferral")
			}
			deferDays = &d
		}
	}
	if s.Optional, s.DeferDays, err = cleanRuleOptions(s.MatchType, optional, deferDays); err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := lockPatchRules(ctx, tx, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update patch_rules set global = $2, note = nullif($3, ''), optional = $4, defer_days = $5, updated_at = now() where id = $1`,
			id, s.Global, s.Note, s.Optional, s.DeferDays); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				return httpx.Conflict("another rule already approves these updates with the same options; add the policies to that rule, or delete one of them")
			}
			return err
		}
		if _, err := tx.Exec(ctx, `delete from patch_rule_policies where rule_id = $1`, id); err != nil {
			return err
		}
		if !s.Global {
			if _, err := tx.Exec(ctx, `insert into patch_rule_policies(rule_id, policy_id) select $1, unnest($2::bigint[])`, id, s.PolicyIDs); err != nil {
				return err
			}
		}
		return takeOutOpposite(ctx, tx, s)
	})
	if err != nil {
		return err
	}
	updated, err := m.applyPatchRule(ctx, s.MatchType, s.Match)
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "patch_rule", id, 0, m.describeRule(ctx, s))
	httpx.OK(w, map[string]any{"ok": true, "updated": updated})
	return nil
}

// DELETE /rmm/patch-rules/{id}. Decisions already made on devices stay.
func (m *module) deletePatchRule(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var s ruleSpec
	// The policies are read before the delete removes them with the rule, so the audit entry can name them.
	err = m.a.DB.QueryRow(r.Context(), `with scope as (select coalesce(array_agg(policy_id), '{}') as ids from patch_rule_policies where rule_id = $1)
		delete from patch_rules where id = $1
		returning action, match_type, match, global, coalesce(kind, ''), coalesce(kb, ''), coalesce(title, ''), (select ids from scope)`, id).
		Scan(&s.Action, &s.MatchType, &s.Match, &s.Global, &s.Kind, &s.KB, &s.Title, &s.PolicyIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("patch rule")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "patch_rule", id, 0, "Deleted: "+m.describeRule(r.Context(), s))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ruleSpecFrom checks a new rule's fields.
func (m *module) ruleSpecFrom(ctx context.Context, action, matchType, match string, global bool, policyIDs []int64, note string) (ruleSpec, error) {
	s := ruleSpec{Action: action, MatchType: matchType, Global: global}
	if action != "approve" && action != "reject" {
		return s, httpx.BadRequest("action must be approve or reject")
	}
	var err error
	if s.Match, err = cleanRuleMatch(matchType, match); err != nil {
		return s, err
	}
	if (matchType == "severity" || matchType == "category") && action != "approve" {
		return s, httpx.BadRequest(matchType + " rules can only approve; block updates one at a time, or set the " + matchType + " to Reject in a policy")
	}
	if s.PolicyIDs, err = m.cleanRuleScope(ctx, global, policyIDs); err != nil {
		return s, err
	}
	if s.Note, err = cleanRuleNote(note); err != nil {
		return s, err
	}
	return s, nil
}

// savePatchRuleNow saves a rule and applies it to the patches devices already reported.
func (m *module) savePatchRuleNow(ctx context.Context, s *ruleSpec, userID int64) (int64, int64, error) {
	var id int64
	if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := lockPatchRules(ctx, tx, true); err != nil {
			return err
		}
		var err error
		id, err = savePatchRule(ctx, tx, s, userID)
		return err
	}); err != nil {
		return 0, 0, err
	}
	updated, err := m.applyPatchRule(ctx, s.MatchType, s.Match)
	return id, updated, err
}

// describeRule is the audit summary of a rule: what it covers, named the way people know it, and where.
func (m *module) describeRule(ctx context.Context, s ruleSpec) string {
	what := s.Match
	switch {
	case s.MatchType == "severity", s.MatchType == "category":
		what = describeBroadRule(s.MatchType, s.Match)
		var with []string
		if s.Optional {
			with = append(with, "optional and preview updates too")
		}
		if s.DeferDays != nil {
			with = append(with, plural(*s.DeferDays, "day")+" after release")
		}
		if len(with) > 0 {
			what += " (" + strings.Join(with, ", ") + ")"
		}
	case s.Kind == "software":
		// The package ID is what people type for software.
	case s.KB != "":
		what = s.KB
	case s.Title != "":
		what = s.Title
	}
	verb := map[string]string{"approve": "Auto approve", "reject": "Block"}[s.Action]
	scope := "globally"
	if !s.Global {
		var names string
		_ = m.a.DB.QueryRow(ctx, `select coalesce(string_agg(name, ', ' order by name), '') from policies where id = any($1)`, s.PolicyIDs).Scan(&names)
		scope = "on " + nonEmpty(names, "no policies")
	}
	return verb + " " + what + " " + scope
}

func derefOr(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}

// deferralEnd is when an approved Windows update's deferral (the policy's, or the rules' that approved it) ends, days
// after its release, or nil when it does not wait (any more) at the time now. Without a release date it waits from the
// day it was first listed. Definition updates are never deferred: stale definitions are the larger risk.
func deferralEnd(p *missingPatch, days int, now time.Time) *time.Time {
	if days <= 0 || patchCategory(p) == "definitions" {
		return nil
	}
	from := p.listedAt
	if t := deviceTime(p.ReleasedAt); t != nil {
		from = *t
	} else if from.IsZero() {
		from = now
	}
	end := from.Add(time.Duration(days) * 24 * time.Hour).UTC()
	if !now.Before(end) {
		return nil
	}
	return &end
}
