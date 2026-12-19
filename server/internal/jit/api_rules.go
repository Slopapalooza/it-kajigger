package jit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// Rules: draft, review, publish (D17). Publishing an automatic-approval rule for a whole client or every client
// needs a second person with jit.publish; the author cannot be that person.

const ruleFrom = `jit_rules r join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.revision left join clients c on c.id = r.client_id
	left join users au on au.id = v.author_id left join users ap on ap.id = v.approved_by`

const ruleRow = `r.id, r.client_id, c.name as client_name, r.name, r.state, r.revision, r.published_revision, v.state as revision_state,
	v.scope_type, v.scope_id, case v.scope_type when 'global' then 'All clients' when 'client' then c.name
		when 'folder' then (select f.name from device_folders f where f.id = v.scope_id)
		when 'device' then (select coalesce(dv.display_name, dv.hostname) from devices dv where dv.id = v.scope_id) end as scope_name, v.action, v.kind, v.body, v.author_id, au.name as author_name, v.submitted_at, v.approved_by,
	ap.name as approved_by_name, v.approved_at, v.published_at, r.created_at, r.updated_at, r.pilot_until`

// canScope checks that the technician may work with a rule's client (global needs every client).
// namedItemsReviewable refuses approving or publishing a rule naming a catalog item that no longer exists, or one the
// reviewer cannot see: items of the rule's client and global ones, and for a global rule also items of clients the
// reviewer may see (what named_items lists).
func (m *module) namedItemsReviewable(ctx context.Context, u *auth.User, ruleClient *int64, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	items, err := m.itemsByID(ctx, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		it, ok := items[id]
		if !ok {
			return errConflict(fmt.Sprintf("catalog item %s, which this rule names, no longer exists; edit the rule", id), "missing_item")
		}
		if !itemVisible(u, ruleClient, it.ClientID) {
			return errConflict(fmt.Sprintf("this rule names catalog item %s, which you cannot see; someone with access to its client must review it", id), "hidden_item")
		}
	}
	return nil
}

func itemVisible(u *auth.User, ruleClient, itemClient *int64) bool {
	switch {
	case itemClient == nil:
		return true
	case ruleClient != nil:
		return *itemClient == *ruleClient
	default:
		return u.ClientAllowed(*itemClient)
	}
}

func canScope(u *auth.User, clientID *int64) error {
	if clientID == nil {
		if !u.AllClients && !u.IsAdmin() {
			return httpx.Forbidden("rules for every client need access to all clients")
		}
		return nil
	}
	if !u.ClientAllowed(*clientID) {
		return httpx.Forbidden("you do not have access to this client")
	}
	return nil
}

// GET /jit/rules
func (m *module) listRules(w http.ResponseWriter, r *http.Request) error {
	wh := &where{}
	wh.scoped(r, "r.client_id", false)
	if states := csv(r, "state"); len(states) > 0 {
		wh.add("r.state = any(?)", states)
	}
	if actions := csv(r, "action"); len(actions) > 0 {
		wh.add("v.action = any(?)", actions)
	}
	if r.URL.Query().Get("global") == "true" {
		wh.add("r.client_id is null")
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		wh.add("(r.name ilike ? or v.body->>'purpose' ilike ?)", like, like)
	}
	order := sortClause(r, map[string]string{"name": "r.name", "updated_at": "r.updated_at", "created_at": "r.created_at", "state": "r.state"},
		"r.updated_at desc")
	return m.listThen(w, r, ruleRow, ruleFrom, wh, order, m.addItemsChanged)
}

// addItemsChanged sets items_changed on rule rows: true when the published revision names catalog items and their
// content differs from what was approved (or nothing was recorded), so the rule is out of force (see itemsBound).
func (m *module) addItemsChanged(ctx context.Context, rows []map[string]any) error {
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		row["items_changed"] = false
		if id, ok := row["id"].(int64); ok && row["published_revision"] != nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	q, err := m.a.DB.Query(ctx, `select r.id, v.body, v.item_hashes from jit_rules r
		join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision where r.id = any($1)`, ids)
	if err != nil {
		return err
	}
	published := map[int64]Rule{}
	var itemIDs []string
	for q.Next() {
		var id int64
		var body, hashes []byte
		if err := q.Scan(&id, &body, &hashes); err != nil {
			q.Close()
			return err
		}
		var rule Rule
		if json.Unmarshal(body, &rule) != nil {
			continue
		}
		if len(hashes) > 0 {
			_ = json.Unmarshal(hashes, &rule.ItemHashes)
		}
		published[id] = rule
		itemIDs = append(itemIDs, rule.Match.ItemIDs...)
	}
	q.Close()
	if err := q.Err(); err != nil {
		return err
	}
	current, err := m.itemHashes(ctx, itemIDs)
	if err != nil {
		return err
	}
	for _, row := range rows {
		id, _ := row["id"].(int64)
		if rule, ok := published[id]; ok {
			row["items_changed"] = itemsChanged(rule, current)
		}
	}
	return nil
}

// itemsChanged is itemsBound's answer for the catalog as it is now (item id to content hash), negated: a rule
// naming items is out of force when no hashes were recorded or an item it names now has other content.
func itemsChanged(r Rule, current map[string]string) bool {
	if !bindingApplies(r) || len(r.Match.ItemIDs) == 0 {
		return false
	}
	if r.ItemHashes == nil {
		return true
	}
	for _, id := range r.Match.ItemIDs {
		if h, ok := current[id]; ok && r.ItemHashes[id] != h {
			return true
		}
	}
	return false
}

// GET /jit/rules/{id}: the rule with every revision.
func (m *module) getRule(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	wh := &where{}
	wh.scoped(r, "r.client_id", false)
	wh.add("r.id = ?", id)
	row, err := m.a.QueryMap(ctx, `select `+ruleRow+` from `+ruleFrom+` where `+wh.sql(), wh.args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("rule")
	}
	if err != nil {
		return err
	}
	if err := m.addItemsChanged(ctx, []map[string]any{row}); err != nil {
		return err
	}
	if row["revisions"], err = m.a.QueryMaps(ctx, `select v.revision, v.state, v.scope_type, v.scope_id, v.action, v.kind, v.body, v.author_id,
			au.name as author_name, v.submitted_at, v.approved_by, ap.name as approved_by_name, v.approved_at, v.published_by,
			pb.name as published_by_name, v.published_at, v.created_at
		from jit_rule_revisions v left join users au on au.id = v.author_id left join users ap on ap.id = v.approved_by
			left join users pb on pb.id = v.published_by where v.rule_id = $1 order by v.revision desc`, id); err != nil {
		return err
	}
	var body, recordedRaw []byte
	_ = m.a.DB.QueryRow(ctx, `select body, item_hashes from jit_rule_revisions where rule_id = $1 and revision = $2`, id, row["revision"]).
		Scan(&body, &recordedRaw)
	var rule Rule
	row["named_items"] = []map[string]any{}
	row["missing_item_ids"] = []string{}
	if json.Unmarshal(body, &rule) == nil {
		row["needs_second_person"] = rule.needsSecondPerson()
		current, err := m.itemHashes(ctx, rule.Match.ItemIDs)
		if err != nil {
			return err
		}
		row["content_hash"] = ruleReviewHash(body, current)
		// What a reviewer approves: the content of every item the working revision names, as stored now. Only items of
		// the rule's client or global ones (a global rule also shows client items the caller may see).
		var recorded map[string]string
		if len(recordedRaw) > 0 {
			_ = json.Unmarshal(recordedRaw, &recorded)
		}
		ruleClient, _ := row["client_id"].(int64)
		u := auth.From(ctx)
		items, err := m.itemsByID(ctx, rule.Match.ItemIDs)
		if err != nil {
			return err
		}
		named := []map[string]any{}
		// Items the rule names that no longer exist: the rule must be edited (approve and publish answer missing_item).
		missing := []string{}
		for _, itemID := range rule.Match.ItemIDs {
			it, ok := items[itemID]
			if !ok {
				missing = append(missing, itemID)
				continue
			}
			if it.ClientID != nil && !(row["client_id"] != nil && *it.ClientID == ruleClient) &&
				!(row["client_id"] == nil && u.ClientAllowed(*it.ClientID)) {
				continue
			}
			h := it.contentHash()
			var changed any // null: the revision recorded no content for this item (never approved)
			if rh, ok := recorded[itemID]; ok {
				changed = rh != h
			}
			var adapter any
			if it.Adapter != "" {
				adapter = it.Adapter
			}
			named = append(named, map[string]any{"id": itemID, "title": it.Title, "kind": it.Kind, "adapter": adapter,
				"category": itemCategory(it.Kind, it.Adapter), "client_id": it.ClientID, "techmode_only": it.TechmodeOnly,
				"allowed": it.Allowed, "revision": it.Revision, "updated_at": it.UpdatedAt, "content_hash": h,
				"changed_since_approval": changed})
		}
		row["named_items"] = named
		row["missing_item_ids"] = missing
	}
	var editors []int64
	_ = m.a.DB.QueryRow(ctx, `select coalesce(array_agg(distinct v.author_id) filter (where v.author_id is not null), '{}') from jit_rule_revisions v
		join jit_rules r on r.id = v.rule_id where v.rule_id = $1 and v.revision > coalesce(r.published_revision, 0)`, id).Scan(&editors)
	row["editor_ids"] = editors
	// The request the rule was drafted from, for the editor's "fill from request" button: only when the caller can see
	// that request (its client).
	row["source_request"] = nil
	sw := &where{}
	sw.conds = append(sw.conds, access.FilterArgs(r, "q.client_id", &sw.args, false))
	sw.add("q.id = (select source_request_id from jit_rules where id = ?)", id)
	if src, err := m.a.QueryMap(ctx, `select q.id, q.requester_sid, q.requester_name, q.device_id, coalesce(d.display_name, d.hostname) as device_name,
			q.client_id from jit_requests q join devices d on d.id = q.device_id where `+sw.sql(), sw.args...); err == nil {
		row["source_request"] = src
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ruleContentHash is the SHA-256 (hex) of a revision's canonical body: the stored Rule encoded again in field order.
func ruleContentHash(body []byte) string {
	var r Rule
	canon := body
	if json.Unmarshal(body, &r) == nil {
		canon, _ = json.Marshal(r)
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// ruleReviewHash is what a reviewer approves: the rule's canonical body and, when it names catalog items, the content
// hashes of those items now. Without items it is ruleContentHash.
func ruleReviewHash(body []byte, items map[string]string) string {
	if len(items) == 0 {
		return ruleContentHash(body)
	}
	b, _ := json.Marshal(items) // keys sorted
	sum := sha256.Sum256([]byte(ruleContentHash(body) + "\n" + string(b)))
	return hex.EncodeToString(sum[:])
}

// readRule decodes and checks a rule from a technician, and resolves its client from the scope.
func (m *module) readRule(ctx context.Context, r *http.Request) (*Rule, error) {
	var in Rule
	if err := httpx.Decode(r, &in); err != nil {
		return nil, err
	}
	if err := in.normalize(); err != nil {
		return nil, err
	}
	cid, err := m.scopeClient(ctx, in.ScopeType, in.ScopeID)
	if err != nil {
		return nil, err
	}
	in.ClientID = cid
	if err := canScope(auth.From(ctx), cid); err != nil {
		return nil, err
	}
	if in.OverridesRuleID != nil {
		var oc *int64
		if err := m.a.DB.QueryRow(ctx, `select client_id from jit_rules where id = $1`, *in.OverridesRuleID).Scan(&oc); err != nil {
			return nil, httpx.BadRequest("overrides_rule_id names no rule")
		}
		if oc != nil && (cid == nil || *oc != *cid) {
			return nil, httpx.BadRequest("a rule can only override a rule of its own client or a global rule")
		}
	}
	return &in, nil
}

// POST /jit/rules
func (m *module) createRule(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	rule, err := m.readRule(ctx, r)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	id, err := m.insertRule(ctx, u, rule, nil)
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.rule_create", "jit_rule", id, deref(rule.ClientID), "Drafted admin access rule "+rule.Name)
	m.event(ctx, 0, deref(rule.ClientID), 0, "rule.drafted", techActor(u), map[string]any{"rule_id": id, "revision": 1, "action": rule.Action,
		"scope_type": rule.ScopeType, "scope_id": rule.ScopeID})
	r2 := r.Clone(ctx)
	return m.getRule(w, withID(r2, id))
}

// insertRule saves a new rule as revision 1. sourceRequestID is the request a draft was made from (server-set only).
func (m *module) insertRule(ctx context.Context, u *auth.User, rule *Rule, sourceRequestID *int64) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `insert into jit_rules(client_id, name, created_by, source_request_id, pilot_until) values($1, $2, $3, $4, $5)
			returning id`, rule.ClientID, rule.Name, u.ID, sourceRequestID, rule.PilotUntil).Scan(&id); err != nil {
			return err
		}
		rule.ID, rule.Revision = id, 1
		body, _ := json.Marshal(rule)
		_, err := tx.Exec(ctx, `insert into jit_rule_revisions(rule_id, revision, scope_type, scope_id, action, kind, body, author_id,
			routes) values($1, 1, $2, $3, $4, $5, $6, $7, $8)`, id, rule.ScopeType, rule.ScopeID, rule.Action, rule.Kind,
			body, u.ID, routeNames(rule.routes()))
		return err
	})
	return id, err
}

// PUT /jit/rules/{id}: change the working draft, or start a new revision of a published rule.
func (m *module) updateRule(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	rule, err := m.readRule(ctx, r)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	var revision int
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var clientID *int64
		var state, revState string
		if err := tx.QueryRow(ctx, `select r.client_id, r.state, r.revision, v.state from jit_rules r
			join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.revision where r.id = $1 for update of r`, id).
			Scan(&clientID, &state, &revision, &revState); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("rule")
			}
			return err
		}
		if (clientID == nil) != (rule.ClientID == nil) || (clientID != nil && *clientID != *rule.ClientID) {
			return httpx.BadRequest("a rule cannot move to another client; create a new rule")
		}
		if state == "archived" {
			return errConflict("the rule is archived", "archived")
		}
		rule.ID = id
		// Every edit is a new revision: an approval names the revision and content it covers, and everyone who edited
		// a revision since the last publication is excluded from approving it. An unpublished working revision it
		// replaces is superseded.
		if revState != "published" {
			if _, err := tx.Exec(ctx, `update jit_rule_revisions set state = 'superseded' where rule_id = $1 and revision = $2`, id, revision); err != nil {
				return err
			}
		}
		revision++
		rule.Revision = revision
		body, _ := json.Marshal(rule)
		if _, err := tx.Exec(ctx, `insert into jit_rule_revisions(rule_id, revision, scope_type, scope_id, action, kind, body, author_id,
			routes) values($1, $2, $3, $4, $5, $6, $7, $8, $9)`, id, revision, rule.ScopeType, rule.ScopeID, rule.Action, rule.Kind, body, u.ID,
			routeNames(rule.routes())); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update jit_rules set name = $2, revision = $3, state = case when published_revision is null then 'draft' else state end,
			updated_at = now() where id = $1`, id, rule.Name, revision)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.rule_update", "jit_rule", id, deref(rule.ClientID), fmt.Sprintf("Changed admin access rule %s (revision %d)", rule.Name, revision))
	m.event(ctx, 0, deref(rule.ClientID), 0, "rule.changed", techActor(u), map[string]any{"rule_id": id, "revision": revision})
	return m.getRule(w, r)
}

// POST /jit/rules/{id}/submit | approve | publish | archive
// maxDeviceAutoRulesAlone is how many other devices of a client may already have the same automatic device rule,
// published without a second person, before one more needs a second person (review A2-35).
const maxDeviceAutoRulesAlone = 2

func (m *module) ruleStep(step string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		u := auth.From(ctx)
		var clientID *int64
		var name string
		var revision int
		var dirty bool
		var digests []string
		// Approving and publishing name the revision and content the technician looked at.
		var want struct {
			Revision    int    `json:"revision"`
			ContentHash string `json:"content_hash"`
		}
		if step == "approve" || step == "publish" {
			// Approving or publishing a rule makes grants flow, automatically for an automatic rule: a person signed in to
			// the portal does it, never an API key (D21, review A2-34).
			if err := humanTech(u, false); err != nil {
				return err
			}
			if err := httpx.Decode(r, &want); err != nil {
				return err
			}
			if want.Revision <= 0 || want.ContentHash == "" {
				return httpx.BadRequest("revision and content_hash are required")
			}
		}
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var state, revState string
			var published *int
			var author, approver *int64
			var body []byte
			if err := tx.QueryRow(ctx, `select r.client_id, r.name, r.state, r.revision, r.published_revision, v.state, v.author_id, v.approved_by, v.body
				from jit_rules r join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.revision where r.id = $1 for update of r`, id).
				Scan(&clientID, &name, &state, &revision, &published, &revState, &author, &approver, &body); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return httpx.NotFound("rule")
				}
				return err
			}
			if err := canScope(u, clientID); err != nil {
				return err
			}
			var rule Rule
			if err := json.Unmarshal(body, &rule); err != nil {
				return err
			}
			digests = rule.Match.SHA256
			// What the reviewer saw is the rule and the content of the items it names.
			current, err := m.itemHashes(ctx, rule.Match.ItemIDs)
			if err != nil {
				return err
			}
			if (step == "approve" || step == "publish") && (want.Revision != revision || want.ContentHash != ruleReviewHash(body, current)) {
				return errConflict("the rule or a catalog item it names changed since you loaded it; reload it and review it again", "stale_version")
			}
			// A reviewer approves what the rule names, so every named item must exist and be one they can see.
			if step == "approve" || step == "publish" {
				if err := m.namedItemsReviewable(ctx, u, clientID, rule.Match.ItemIDs); err != nil {
					return err
				}
			}
			var approvedItems map[string]string
			if err := tx.QueryRow(ctx, `select item_hashes from jit_rule_revisions where rule_id = $1 and revision = $2`, id, revision).Scan(&approvedItems); err != nil {
				return err
			}
			currentRaw, _ := json.Marshal(current)
			var editors []int64
			if err := tx.QueryRow(ctx, `select coalesce(array_agg(distinct author_id) filter (where author_id is not null), '{}') from jit_rule_revisions
				where rule_id = $1 and revision > coalesce($2, 0)`, id, published).Scan(&editors); err != nil {
				return err
			}
			isAuthor := slices.Contains(editors, u.ID) || (author != nil && *author == u.ID)
			switch step {
			case "submit":
				if revState != "draft" {
					return errConflict("only a draft can be submitted for review", "stale_state")
				}
				_, err := tx.Exec(ctx, `update jit_rule_revisions set state = 'in_review', submitted_at = now() where rule_id = $1 and revision = $2`, id, revision)
				if err == nil {
					_, err = tx.Exec(ctx, `update jit_rules set state = case when published_revision is null then 'in_review' else state end, updated_at = now() where id = $1`, id)
				}
				return err
			case "approve":
				if !u.Can("jit.publish") {
					return httpx.Forbidden("approving rules needs the publish permission")
				}
				if revState != "in_review" {
					return errConflict("only a rule in review can be approved", "stale_state")
				}
				if isAuthor {
					return httpx.Forbidden("someone who edited this rule cannot approve it")
				}
				_, err := tx.Exec(ctx, `update jit_rule_revisions set state = 'approved', approved_by = $3, approved_at = now(), item_hashes = $4::text::jsonb
					where rule_id = $1 and revision = $2`, id, revision, u.ID, string(currentRaw))
				return err
			case "publish":
				if !u.Can("jit.publish") {
					return httpx.Forbidden("publishing rules needs the publish permission")
				}
				if revState == "published" {
					return errConflict("this revision is already published", "stale_state")
				}
				if !slices.Contains([]string{"draft", "in_review", "approved"}, revState) {
					return errConflict("this revision cannot be published", "stale_state")
				}
				if rule.Action == "auto_approve" || rule.Action == "user_confirm" {
					if bad := m.maliciousDigests(ctx, rule.Match.SHA256); len(bad) > 0 {
						return errConflict("VirusTotal flags "+bad[0]+" as malicious; it cannot be approved automatically", "reputation_malicious")
					}
					// Application items without a pinned digest run only with a technician's confirmation.
					if len(rule.Match.ItemIDs) > 0 {
						var n int
						if err := tx.QueryRow(ctx, `select count(*) from jit_catalog_items where ('c-' || id) = any($1) and kind = 'app'
							and coalesce(allowed->>'sha256', '') = ''`, rule.Match.ItemIDs).Scan(&n); err != nil {
							return err
						}
						if n > 0 {
							return errConflict("an application item without a pinned digest cannot be approved automatically", "digestless_item")
						}
					}
				}
				second := rule.needsSecondPerson()
				// The same automatic rule published for one device after another reaches what a client-wide rule would,
				// so past maxDeviceAutoRulesAlone devices of the client it needs the second person too (D17, review A2-35).
				if !second && rule.ScopeType == "device" && (rule.Action == "auto_approve" || rule.Action == "user_confirm") {
					var n int
					if err := tx.QueryRow(ctx, `select count(*) from jit_rules o
						join jit_rule_revisions ov on ov.rule_id = o.id and ov.revision = o.published_revision
						where o.id <> $1 and o.state <> 'archived' and o.client_id is not distinct from $2::bigint and ov.approved_by is null
							and ov.body->>'scope_type' = 'device' and ov.body->>'action' in ('auto_approve', 'user_confirm')
							and ov.body->'match' = (select body->'match' from jit_rule_revisions where rule_id = $1 and revision = $3)`,
						id, clientID, revision).Scan(&n); err != nil {
						return err
					}
					second = n >= maxDeviceAutoRulesAlone
				}
				if second {
					if revState != "approved" || approver == nil || slices.Contains(editors, *approver) || (author != nil && *approver == *author) {
						return httpx.Forbidden("this rule needs approval by a second person with the publish permission first (automatic approval beyond one device, the same automatic rule on several devices, or a rule that overrides another)")
					}
				}
				// An approval covers the items as they were then: an item edited since needs a new review.
				if revState == "approved" && len(rule.Match.ItemIDs) > 0 && !maps.Equal(approvedItems, current) {
					return errConflict("a catalog item this rule names changed since it was approved; submit it for review again", "stale_version")
				}
				// A rule that would make a bundle too large to send is refused (bundle_size.go): measured before and after.
				size, err := m.bundleCheck(ctx, tx, deref(clientID))
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `update jit_rule_revisions set state = 'superseded' where rule_id = $1 and state = 'published'`, id); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `update jit_rule_revisions set state = 'published', published_by = $3, published_at = now(),
					item_hashes = $4::text::jsonb where rule_id = $1 and revision = $2`, id, revision, u.ID, string(currentRaw)); err != nil {
					return err
				}
				dirty = true
				// A pilot is drafted as revision 1; publishing a later revision is the review that ends it (D29).
				if _, err := tx.Exec(ctx, `update jit_rules set state = 'published', published_revision = $2, updated_at = now(),
					pilot_until = case when $2 > 1 then null else pilot_until end,
					pilot_expired_at = case when $2 > 1 then null else pilot_expired_at end where id = $1`, id, revision); err != nil {
					return err
				}
				return size.fits(ctx, tx)
			case "archive":
				if state == "archived" {
					return errConflict("the rule is already archived", "stale_state")
				}
				// Taking a rule out of force changes policy as much as publishing one.
				if published != nil && !u.Can("jit.publish") {
					return httpx.Forbidden("archiving a published rule needs the publish permission")
				}
				dirty = published != nil
				_, err := tx.Exec(ctx, `update jit_rules set state = 'archived', updated_at = now() where id = $1`, id)
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		m.a.Audit(r, "jit.rule_"+step, "jit_rule", id, deref(clientID), fmt.Sprintf("Admin access rule %s: %s (revision %d)", name, step, revision))
		if step == "publish" {
			m.lookupLater(ctx, digests, true)
		}
		m.event(ctx, 0, deref(clientID), 0, "rule."+step, techActor(u), map[string]any{"rule_id": id, "revision": revision})
		if dirty {
			if err := m.markDirty(deref(clientID)); err != nil {
				return err
			}
		}
		return m.getRule(w, r)
	}
}

// POST /jit/rules/simulate {rule}: the devices it would cover and what it would have done to the last 90 days of
// matching requests, evaluated against today's policy with the rule in force (replacing its published revision when
// it has an id).
func (m *module) simulateRule(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Rule Rule `json:"rule"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	rule := in.Rule
	if rule.Name == "" {
		rule.Name = "Simulation"
	}
	if err := rule.normalize(); err != nil {
		return err
	}
	ctx := r.Context()
	cid, err := m.scopeClient(ctx, rule.ScopeType, rule.ScopeID)
	if err != nil {
		return err
	}
	// The scope's client is echoed below: only for a scope the technician may write rules for (review A2-19).
	if err := canScope(auth.From(ctx), cid); err != nil {
		return err
	}
	rule.ClientID = cid
	if rule.Revision == 0 {
		rule.Revision = 1
	}
	// Simulated as if approved now: bound to the items' current content.
	if rule.ItemHashes, err = m.itemHashes(ctx, rule.Match.ItemIDs); err != nil {
		return err
	}
	u := auth.From(ctx)
	visible := func(c int64) bool { return u.ClientAllowed(c) }

	// Devices covered (with a registered module).
	dw := &where{}
	dw.scoped(r, "d.client_id", false)
	if cid != nil {
		dw.add("d.client_id = ?", *cid)
	}
	devices, err := m.a.QueryMaps(ctx, `select d.id, coalesce(d.display_name, d.hostname) as name, d.client_id, c.name as client_name, d.folder_id,
			(b.device_id is not null) as jit_registered
		from devices d join clients c on c.id = d.client_id left join jit_brokers b on b.device_id = d.id where `+dw.sql()+` order by d.id limit 5000`, dw.args...)
	if err != nil {
		return err
	}
	covered := []map[string]any{}
	ctxCache := map[int64]*deviceCtx{}
	for _, d := range devices {
		id := d["id"].(int64)
		dc, err := m.loadDevice(ctx, id)
		if err != nil {
			continue
		}
		ctxCache[id] = dc
		if dc.inScope(rule.ScopeType, rule.ScopeID) {
			covered = append(covered, d)
		}
	}

	// Requests of the last 90 days the rule could match.
	rw := &where{}
	rw.scoped(r, "r.client_id", false)
	rw.add("r.created_at > now() - interval '90 days'")
	rw.add("r.kind = ?", rule.Kind)
	var match []string
	if len(rule.Match.SHA256) > 0 {
		match = append(match, fmt.Sprintf("r.sha256 = any($%d)", len(rw.args)+1))
		rw.args = append(rw.args, rule.Match.SHA256)
	}
	if len(rule.Match.ItemIDs) > 0 {
		match = append(match, fmt.Sprintf("r.item_id = any($%d)", len(rw.args)+1))
		rw.args = append(rw.args, rule.Match.ItemIDs)
	}
	if len(rule.Match.SignerSubject) > 0 {
		match = append(match, fmt.Sprintf("(r.evidence->'signature'->>'subject') = any($%d)", len(rw.args)+1))
		rw.args = append(rw.args, rule.Match.SignerSubject)
	}
	if len(rule.Match.SignerThumbprint) > 0 {
		match = append(match, fmt.Sprintf("lower(r.evidence->'signature'->>'thumbprint') = any($%d)", len(rw.args)+1))
		rw.args = append(rw.args, lower(rule.Match.SignerThumbprint))
	}
	rw.conds = append(rw.conds, "("+strings.Join(match, " or ")+")")
	rows, err := m.a.DB.Query(ctx, `select r.id, r.device_id, r.client_id, r.kind, r.sha256, coalesce(r.item_id, ''), r.requester_sid, r.evidence,
			r.display_name, r.state, coalesce(r.eval_result->>'action', ''), r.created_at
		from jit_requests r where `+rw.sql()+` order by r.id desc limit 500`, rw.args...)
	if err != nil {
		return err
	}
	type histRow struct {
		id, device, client             int64
		kind, sha, item, sid           string
		evidence                       []byte
		display, state, originalAction string
		created                        time.Time
	}
	var hist []histRow
	for rows.Next() {
		var h histRow
		if err := rows.Scan(&h.id, &h.device, &h.client, &h.kind, &h.sha, &h.item, &h.sid, &h.evidence, &h.display, &h.state, &h.originalAction, &h.created); err != nil {
			rows.Close()
			return err
		}
		hist = append(hist, h)
	}
	rows.Close()
	cfgCache := map[int64]*config{}
	brokerCache := map[int64]*broker{}
	now := time.Now()
	results := []map[string]any{}
	changed := 0
	for _, h := range hist {
		if !visible(h.client) {
			continue
		}
		dc := ctxCache[h.device]
		if dc == nil {
			if dc, err = m.loadDevice(ctx, h.device); err != nil {
				continue
			}
			ctxCache[h.device] = dc
		}
		cfg := cfgCache[h.device]
		if cfg == nil {
			if cfg, err = m.loadConfig(ctx, dc); err != nil {
				return err
			}
			// The simulated rule replaces its published revision everywhere, and applies only where it is in scope.
			cfg.Rules = slices.DeleteFunc(slices.Clone(cfg.Rules), func(x Rule) bool { return rule.ID != 0 && x.ID == rule.ID })
			if dc.inScope(rule.ScopeType, rule.ScopeID) {
				cfg.Rules = append(cfg.Rules, rule)
			}
			cfgCache[h.device] = cfg
		}
		b, ok := brokerCache[h.device]
		if !ok {
			b, _ = m.loadBroker(ctx, h.device)
			brokerCache[h.device] = b
		}
		var ev *Evidence
		if len(h.evidence) > 2 {
			ev = &Evidence{}
			_ = json.Unmarshal(h.evidence, ev)
		}
		// Evidence is taken as fresh: the question is what the rule decides, not how old the stored evidence is.
		res := evaluate(dc, b, cfg, evalRequest{Kind: h.kind, SHA256: h.sha, Evidence: ev, RequesterSID: h.sid, ItemID: h.item, CollectedAt: now}, now)
		diff := res.Action != h.originalAction
		if diff {
			changed++
		}
		results = append(results, map[string]any{"request_id": h.id, "device_id": h.device, "client_id": h.client, "display_name": h.display,
			"state": h.state, "created_at": h.created, "original_result": h.originalAction, "effective_result": res.Action,
			"reason_code": nilIfEmpty(res.ReasonCode), "changed": diff, "trace": res.Trace})
	}
	httpx.OK(w, map[string]any{"rule": rule, "devices": covered, "device_count": len(covered), "requests": results,
		"request_count": len(results), "changed_count": changed, "needs_second_person": rule.needsSecondPerson(),
		"in_bundle": rule.exactOnly() && (rule.Action == "auto_approve" || rule.Action == "user_confirm")})
	return nil
}

// POST /jit/requests/{id}/rule-draft: a draft rule prefilled from the request's exact evidence (device scope, exact
// digest and arguments). The author then chooses scope, match strength, child behavior, expiry, and review date.
func (m *module) ruleDraft(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var deviceID, clientID int64
	var kind, sha, display, host string
	var item, route *string
	var evidence []byte
	// The request's route (contract 2) is read through to_jsonb so this works whether or not the column exists yet.
	if err := m.a.DB.QueryRow(ctx, `select r.device_id, r.client_id, r.kind, r.sha256, r.item_id, r.evidence, r.display_name,
			coalesce(d.display_name, d.hostname), to_jsonb(r) ->> 'route' from jit_requests r join devices d on d.id = r.device_id where r.id = $1`, id).
		Scan(&deviceID, &clientID, &kind, &sha, &item, &evidence, &display, &host, &route); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("request")
		}
		return err
	}
	if kind == "techmode" {
		return httpx.BadRequest("Technician Mode requests do not make rules")
	}
	var ev Evidence
	_ = json.Unmarshal(evidence, &ev)
	s, err := m.loadSettings(ctx, clientID)
	if err != nil {
		return err
	}
	review := time.Now().AddDate(0, 0, s.PilotRuleDays).Format("2006-01-02")
	rule := &Rule{Name: clip(fmt.Sprintf("Allow %s on %s", nonEmpty(display, "this program"), host), 200),
		Purpose: fmt.Sprintf("Created from admin access request #%d.", id), OwnerID: &u.ID, ScopeType: "device", ScopeID: deviceID,
		Kind: kind, Action: "auto_approve", ChildPolicy: "none", RequireScan: true, MaxSeconds: s.AppMaxS, ReviewDate: &review}
	native := route != nil && *route == string(wire.RouteNativeUAC)
	if sha != "" {
		args := ev.Arguments.Exact
		if native {
			// A native prompt's operation is the command line the prompt showed, not the file evidence's arguments
			// (review L4). Read through to_jsonb so this works whatever columns hold the native record; without a
			// complete command line there is nothing exact to bind, and the draft is refused.
			var raw []byte
			if err := m.a.DB.QueryRow(ctx, `select to_jsonb(r) -> 'native' -> 'observation' -> 'arguments' from jit_requests r where r.id = $1`,
				id).Scan(&raw); err != nil {
				return err
			}
			var pa *wire.ArgumentsEvidence
			if len(raw) > 0 && string(raw) != "null" {
				pa = &wire.ArgumentsEvidence{}
				if err := json.Unmarshal(raw, pa); err != nil {
					pa = nil
				}
			}
			if pa == nil || pa.Redacted > 0 || pa.Truncated {
				return httpx.BadRequest("the Windows prompt did not show this request's whole command line, so a rule cannot bind it")
			}
			args = pa.Exact
		}
		// The exact arguments may hold secrets; only jit.security may copy them into a rule.
		if args != "" && !u.Can("jit.security") {
			return httpx.Forbidden("this request's arguments are restricted; a technician with admin access security must create the rule")
		}
		rule.Match = RuleMatch{SHA256: []string{sha}, ArgumentsExact: &args}
		if native {
			// An automatic native rule binds the file's path too (D28, H24): the path of the file the broker opened.
			if ev.PathFinal == "" {
				return httpx.BadRequest("the broker did not report the file's path, so a rule for this Windows prompt cannot bind it")
			}
			p := ev.PathFinal
			rule.Match.Path = &p
		}
	} else if item != nil {
		rule.Match = RuleMatch{ItemIDs: []string{*item}}
	}
	// The draft covers the route the request took; an editor may widen it, which then needs approval as usual.
	rule.Routes = kindRoutes(kind)
	if native && kind == "app" {
		rule.Routes = []wire.Route{wire.RouteNativeUAC}
	}
	if err := rule.normalize(); err != nil {
		return err
	}
	// A pilot: out of force after pilot_rule_days unless someone reviews it (D29). normalize clears it; set it after.
	pilot := time.Now().UTC().Add(time.Duration(s.PilotRuleDays) * 24 * time.Hour).Truncate(time.Second)
	rule.PilotUntil = &pilot
	rule.ClientID = &clientID
	newID, err := m.insertRule(ctx, u, rule, &id)
	if err != nil {
		return err
	}
	m.a.Audit(r, "jit.rule_create", "jit_rule", newID, clientID, fmt.Sprintf("Drafted admin access rule from request #%d", id))
	m.event(ctx, deviceID, clientID, id, "rule.drafted", techActor(u), map[string]any{"rule_id": newID, "from_request": id,
		"pilot_until": rule.PilotUntil})
	return m.getRule(w, withID(r, newID))
}
