package jit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
	"kajigger/internal/psa"
)

// ticketNote adds an internal note to a request's linked ticket (D19). Notes never carry credentials, grants,
// argument strings, or anything else from the evidence beyond the program's name.
func (m *module) ticketNote(ctx context.Context, requestID int64, text string) {
	if requestID <= 0 {
		return
	}
	var ticketID *int64
	if err := m.a.DB.QueryRow(ctx, `select ticket_id from jit_requests where id = $1`, requestID).Scan(&ticketID); err != nil || ticketID == nil {
		return
	}
	// Program names, user names, and notes come from endpoints and people: no markup survives into the ticket.
	text = strings.Map(func(r rune) rune {
		if strings.ContainsRune("[]()<>*_`!|~\\", r) {
			return ' '
		}
		return r
	}, text)
	if err := psa.AddSystemReply(context.WithoutCancel(ctx), m.a, *ticketID, clip(text, 2000)); err != nil {
		slog.Warn("jit ticket note", "request", requestID, "err", err)
	}
}

// presenceLimit is how long a device with a broad lease (Technician Mode or a temporary sign-in) may go without a
// state report before the server stops issuing grants for it (design 17).
const presenceLimit = 2 * time.Minute

func (m *module) runWorkers(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	n := 0
	bound := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if m.a.Maint != nil && m.a.Maint.Active() {
			continue
		}
		n++
		if !bound {
			m.safely("jit item bindings", func() { bound = m.upgradeBindings(ctx) == nil })
		}
		// A mark a background change could not make is made for every device (markBackground).
		if m.remark.Swap(false) {
			m.markBackground(0)
		}
		m.safely("jit expiry", func() { m.expire(ctx) })
		// Approvals past their window, and grants whose fate the device has not reported by redeem_by (D23): the device
		// is asked, and a slot is freed only by its answer.
		m.safely("jit decisions", func() { m.expireDecisions(ctx) })
		m.safely("jit grant queries", func() { m.queryGrants(ctx, 0) })
		m.safely("jit presence", func() { m.checkPresence(ctx) })
		m.safely("jit supervisor starting", func() { m.checkSupervisorStarting(ctx) })
		m.safely("jit policy status", func() { m.checkPolicyStatus(ctx) })
		// Requests and grants on devices whose policy turned admin access off end within a minute (contract 4.1). The
		// pass resolves device policies, so it runs in its own goroutine like the bundles.
		if n%2 == 0 {
			m.background(&m.bgOff, "jit admin access off", time.Minute, m.cancelWhereOff)
		}
		// Bundles and VirusTotal run in their own goroutines (one run at a time each), so expiry and presence never wait
		// on signing many bundles or on HTTP.
		if n%4 == 0 {
			m.background(&m.bgBundles, "jit bundles", 4*time.Minute, func(context.Context) { m.syncDirty() })
		}
		// VirusTotal: deferred lookups every minute (oldest first, within the quota); the daily refresh of digests in
		// published automatic rules and catalog items is queued hourly for anything older than a day.
		if n%4 == 1 {
			daily := n%240 == 1
			m.background(&m.bgReputation, "jit reputation", 3*time.Minute, func(bg context.Context) { m.reputationWorker(bg, daily) })
		}
		// Leases a broker keeps in use after their revocation, whether or not it reports them again (review W1T3d4c-L1).
		if n%4 == 3 {
			m.safely("jit leases in use after revocation", func() { m.revokedInUse(ctx, time.Now()) })
			m.safely("jit requests left open by a client change", func() { m.movedLeftovers(ctx) })
		}
		// Rule windows and expiring reputation exceptions are checked on every tick, so bundles are rebuilt within
		// seconds of a boundary (bundles also carry until, which the broker enforces itself).
		m.safely("jit rule windows", func() { m.ruleWindows(ctx) })
		// Pilot rules whose period ended (WS2, rules.go): recorded once and their bundles rebuilt, every minute.
		if n%4 == 2 {
			m.safely("jit pilot rules", func() {
				if err := m.expirePilots(ctx); err != nil {
					slog.Warn("jit pilot rules", "err", err)
				}
			})
		}
		if n%40 == 0 {
			m.safely("jit disposal backlog", func() { m.disposalBacklog(ctx) })
			m.safely("jit key retirement", func() { m.retireKeys(ctx) })
			m.safely("jit chain verification", func() { m.fullVerifications(ctx) })
			// Unchanged bundles are signed again before they get old, at bundleMaxAge, the age at which a pass signs again
			// (review W1T3d4-N5: a lower threshold here marked six times for nothing). Like every writer of the flag, the
			// mark bumps the generation (markPolicySQL).
			m.safely("jit bundle age", func() {
				if _, err := m.a.DB.Exec(ctx, `update jit_brokers set `+markPolicySQL+` where state = 'approved' and not policy_dirty
					and (policy_issued_at is null or policy_issued_at < now() - $1 * interval '1 second')`, int64(bundleMaxAge/time.Second)); err == nil {
					m.syncDirty()
				}
			})
		}
	}
}

// expire ends what ran out of time: pending requests, unredeemed grants (and the requests waiting on them),
// QR challenges, and Technician Mode leases.
func (m *module) expire(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `update jit_requests set state = 'expired', reason_code = 'expired_grant', version = version + 1,
			user_message = 'The request expired before a decision.', updated_at = now()
		where state = any($1) and expires_at <= now() returning id, device_id, client_id`, pendingStates)
	if err == nil {
		m.afterExpiry(ctx, rows, "request.expired")
	}
	// Grants that hold no slot (Technician Mode, sign-ins, renewals) expire at redeem_by. Attempt-bound grants never
	// expire on the server's clock alone: their slots wait for the device's grant_state (expireDecisions, queryGrants).
	rows, err = m.a.DB.Query(ctx, `with g as (update jit_grants set state = 'expired' where state = 'issued' and slot_id is null and redeem_by <= now()
			returning request_id, decision_id)
		update jit_requests r set state = 'expired', reason_code = 'expired_grant', version = version + 1,
			user_message = 'The approval was not used in time.', updated_at = now()
		from g where r.id = g.request_id and r.state = 'approved' and r.decision_id = g.decision_id and r.kind = 'techmode'
		returning r.id, r.device_id, r.client_id`)
	if err == nil {
		m.afterExpiry(ctx, rows, "grant.expired")
	}
	rows, err = m.a.DB.Query(ctx, `update jit_qr_challenges set state = 'expired', updated_at = now() where state in ('pending', 'approved') and expires_at <= now()
		and not exists (select 1 from jit_decisions d join jit_grants g on g.decision_id = d.id where d.challenge_id = jit_qr_challenges.id and g.state not in ('expired', 'invalidated'))
		returning device_id, client_id, local_challenge_id, id::text`)
	if err == nil {
		type exp struct {
			device, client int64
			local, id      string
		}
		var list []exp
		for rows.Next() {
			var e exp
			if rows.Scan(&e.device, &e.client, &e.local, &e.id) == nil {
				list = append(list, e)
			}
		}
		rows.Close()
		for _, e := range list {
			m.event(ctx, e.device, e.client, 0, "qr.expired", systemActor, map[string]any{"challenge_id": e.id})
			m.sendChallengeState(e.device, e.local, &e.id, "expired", "expired_grant")
		}
	}
	_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = 'expired'
		where state <> 'ended' and deadline <= now()`)
	m.closeEndedTechmodeAll(ctx)
}

// disposalBacklog raises or escalates jit:disposal:<uid> for disposals that stay open (minor after an hour, major
// after 7 days).
func (m *module) disposalBacklog(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select device_id, lease_uid, disposal_state, disposal_since from jit_leases
		where disposal_state in ('pending', 'retrying') and disposal_since < now() - interval '1 hour' order by disposal_since limit 1000`)
	if err != nil {
		return
	}
	type open struct {
		device     int64
		uid, state string
		since      time.Time
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (open, error) {
		var o open
		return o, row.Scan(&o.device, &o.uid, &o.state, &o.since)
	})
	if err != nil {
		return
	}
	for _, o := range list {
		m.disposalAlert(ctx, o.device, o.uid, o.state, &o.since)
	}
}

func (m *module) afterExpiry(ctx context.Context, rows pgx.Rows, kind string) {
	type exp struct{ id, device, client int64 }
	var list []exp
	for rows.Next() {
		var e exp
		if rows.Scan(&e.id, &e.device, &e.client) == nil {
			list = append(list, e)
		}
	}
	rows.Close()
	for _, e := range list {
		m.event(ctx, e.device, e.client, e.id, kind, systemActor, nil)
		m.sendRequestState(ctx, e.id)
	}
}

// checkPresence holds broad leases of devices that stopped reporting state: no grants are issued for them (renewal,
// unlock, Technician Mode launches) until state reports resume. The broker's own deadlines keep running regardless.
func (m *module) checkPresence(ctx context.Context) {
	limit := time.Now().Add(-presenceLimit)
	rows, err := m.a.DB.Query(ctx, `update jit_techmode_leases t set presence_lost_at = now()
		from jit_brokers b where b.device_id = t.device_id and t.state <> 'ended' and t.presence_lost_at is null
			and t.started_at < $1 and (b.last_state_at is null or b.last_state_at < $1)
		returning t.id, t.device_id, t.client_id`, limit)
	if err == nil {
		m.presenceLost(ctx, rows, "techmode")
	}
	rows, err = m.a.DB.Query(ctx, `update jit_leases l set presence_lost_at = now()
		from jit_brokers b where b.device_id = l.device_id and l.kind = 'login' and l.state in ('starting', 'active')
			and l.presence_lost_at is null and l.created_at < $1 and (b.last_state_at is null or b.last_state_at < $1)
		returning l.id, l.device_id, l.client_id`, limit)
	if err == nil {
		m.presenceLost(ctx, rows, "login")
	}
}

// checkSupervisorStarting raises the supervisor alert for an approved broker whose reports have said `starting` for
// longer than supervisorStartingCap and that went quiet since (its next report would have raised it): once per run of
// `starting` reports.
func (m *module) checkSupervisorStarting(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `update jit_brokers set last_state = last_state || '{"starting_alerted": true}'::jsonb
		where state = 'approved' and last_state ? 'starting_since' and not coalesce(last_state->>'starting_alerted' = 'true', false)
			and (last_state->>'starting_since')::timestamptz < now() - make_interval(secs => $1)
		returning device_id`, supervisorStartingCap.Seconds())
	if err != nil {
		slog.Warn("jit: checking supervisors reported starting", "err", err)
		return
	}
	var devices []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			devices = append(devices, id)
		}
	}
	rows.Close()
	for _, id := range devices {
		m.raiseAlert(ctx, Alert{DeviceID: id, Key: "jit:supervisor", Kind: "jit", Severity: "major", Title: "JIT supervisor stopped",
			Message: supervisorStartingMessage, Notify: true})
	}
}

// checkPolicyStatus raises the policy alert for an approved broker that last reported its policy as not ok more than
// policyStatusCap ago and has not reported since (C7): onState alerts while it keeps reporting. Once per streak.
func (m *module) checkPolicyStatus(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `update jit_brokers set last_state = last_state || '{"policy_status_alerted": true}'::jsonb
		where state = 'approved' and proto = $2 and last_state ? 'policy_status_since'
			and not coalesce(last_state->>'policy_status_alerted' = 'true', false)
			and (last_state->>'policy_status_since')::timestamptz < now() - make_interval(secs => $1)
		returning device_id, coalesce(policy_status, '')`, policyStatusCap.Seconds(), wire.Proto)
	if err != nil {
		slog.Warn("jit: checking policy status", "err", err)
		return
	}
	type bad struct {
		device int64
		status string
	}
	var list []bad
	for rows.Next() {
		var b bad
		if rows.Scan(&b.device, &b.status) == nil {
			list = append(list, b)
		}
	}
	rows.Close()
	for _, b := range list {
		m.raiseAlert(ctx, policyAlert(b.device, b.status))
	}
}

func (m *module) presenceLost(ctx context.Context, rows pgx.Rows, kind string) {
	type lost struct{ id, device, client int64 }
	var list []lost
	for rows.Next() {
		var l lost
		if rows.Scan(&l.id, &l.device, &l.client) == nil {
			list = append(list, l)
		}
	}
	rows.Close()
	for _, l := range list {
		m.event(ctx, l.device, l.client, 0, "lease.presence_lost", systemActor, map[string]any{"kind": kind, "lease_row": l.id})
		m.raiseAlert(ctx, Alert{DeviceID: l.device, Key: "jit:presence", Kind: "jit", Severity: "major",
			Title: "Admin access: device stopped reporting during broad access",
			Message: "A device with Technician Mode or a temporary sign-in stopped reporting. No new grants are issued for it until it reports again; " +
				"its own deadlines still apply.", Notify: true})
	}
}

// background runs fn in its own goroutine with a deadline, unless the previous run is still going.
func (m *module) background(flag *atomic.Bool, what string, limit time.Duration, fn func(context.Context)) {
	if !flag.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer flag.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		m.safely(what, func() { fn(ctx) })
	}()
}

// ruleWindows rebuilds bundles when a rule's effective window opened or closed recently, and when a reputation
// exception expired (its digest becomes a hard deny again).
func (m *module) ruleWindows(ctx context.Context) {
	now := time.Now()
	m.mu.Lock()
	since := m.windowsChecked
	m.windowsChecked = now
	m.mu.Unlock()
	if since.IsZero() {
		since = now.Add(-12 * time.Minute) // after a restart, catch up on a recent boundary
	}
	// A check that fails marks every bundle (review W1T3d3-N5): a window it could not see may have opened.
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from jit_rules r join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		where ((v.body->>'effective_from')::timestamptz > $1 and (v.body->>'effective_from')::timestamptz <= $2)
			or ((v.body->>'effective_until')::timestamptz > $1 and (v.body->>'effective_until')::timestamptz <= $2)`, since, now).Scan(&n); err != nil {
		slog.Warn("jit rule windows: every bundle is marked", "err", err)
		n = 1
	}
	if n > 0 {
		m.markBackground(0)
		return
	}
	rows, err := m.a.DB.Query(ctx, `select distinct coalesce(client_id, 0) from jit_exceptions where restriction = 'reputation_malicious'
		and revoked_at is null and expires_at > $1 and expires_at <= $2`, since, now)
	var clients []int64
	if err == nil {
		clients, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	if err != nil {
		slog.Warn("jit exception windows: every bundle is marked", "err", err)
		clients = []int64{0}
	}
	if slices.Contains(clients, 0) {
		m.markBackground(0)
		return
	}
	for _, c := range clients {
		m.markBackground(c)
	}
}

// upgradeBindings runs the one-time binding upgrades the migrations marked, and clears each mark:
//   - 0157 marked revisions approved or published before rules were bound to their items. A published one is bound to
//     its items' current content only when no named item changed after it was reviewed (approved, or published
//     without approval); otherwise, and for revisions approved but not published, the mark is cleared and the
//     revision stays unbound (out of force when it grants automatically) until it is reviewed again.
//   - 0158 marked revisions holding version 1 hashes. Each one that still matches its item's content becomes the
//     version 2 hash; any other stays as it is (no longer matching).
//
// Unmarked revisions are never touched: a missing or stale binding stays out of force.
func (m *module) upgradeBindings(ctx context.Context) error {
	rows, err := m.a.DB.Query(ctx, `select v.rule_id, v.revision, v.state, v.body, v.item_hashes, v.item_hashes_backfill,
			coalesce(v.approved_at, v.published_at), r.client_id
		from jit_rule_revisions v join jit_rules r on r.id = v.rule_id where v.item_hashes_backfill or v.item_hashes_v1`)
	if err != nil {
		return err
	}
	type rev struct {
		rule, revision int64
		state          string
		items          []string
		hashes         map[string]string
		backfill       bool
		reviewedAt     *time.Time
		client         *int64
		body           Rule
	}
	var revs []rev
	for rows.Next() {
		var x rev
		var body, hashes []byte
		if err := rows.Scan(&x.rule, &x.revision, &x.state, &body, &hashes, &x.backfill, &x.reviewedAt, &x.client); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal(body, &x.body)
		x.items = x.body.Match.ItemIDs
		if len(hashes) > 0 {
			_ = json.Unmarshal(hashes, &x.hashes)
		}
		revs = append(revs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	dirty := map[int64]bool{}
	for _, x := range revs {
		items, err := m.itemsByID(ctx, x.items)
		if err != nil {
			return err
		}
		var newHashes map[string]string // nil: leave item_hashes as they are
		kind, data := "", map[string]any{"rule_id": x.rule, "revision": x.revision}
		if x.backfill {
			var changed []string
			for id, it := range items {
				if x.reviewedAt == nil || it.UpdatedAt.After(*x.reviewedAt) {
					changed = append(changed, id)
				}
			}
			switch {
			case x.state != "published":
				kind, data["why"] = "rule.items_unbound", "approved before item bindings and not published: review it again"
			case len(changed) > 0:
				slices.Sort(changed)
				kind, data["why"], data["changed_items"] = "rule.items_unbound", "a named item changed after the revision was reviewed", changed
			default:
				newHashes = map[string]string{}
				for id, it := range items {
					newHashes[id] = it.contentHash()
				}
				kind, data["item_hashes"] = "rule.items_bound", newHashes
			}
		} else {
			// A version 1 hash covers kind, adapter, and allowed only. It is rebound to the version 2 hash only when the
			// item has not changed since the revision was reviewed (the 0157 test): otherwise a client or Technician Mode
			// change made after the review would be blessed. Such an item keeps its version 1 hash, which never matches,
			// so the rule stays out of force until it is reviewed again.
			newHashes = map[string]string{}
			rebound, stale := []string{}, []string{}
			for id, h := range x.hashes {
				newHashes[id] = h
				it, ok := items[id]
				if strings.HasPrefix(h, itemHashVersion) || !ok || h != itemContentHashV1(it.Kind, it.Adapter, it.Allowed) {
					continue
				}
				if x.reviewedAt == nil || it.UpdatedAt.After(*x.reviewedAt) {
					stale = append(stale, id)
					continue
				}
				newHashes[id] = it.contentHash()
				rebound = append(rebound, id)
			}
			slices.Sort(rebound)
			slices.Sort(stale)
			kind, data["rebound_items"] = "rule.items_rehashed", rebound
			if len(stale) > 0 {
				kind, data["why"], data["changed_items"] = "rule.items_unbound", "a named item changed after the revision was reviewed", stale
			}
		}
		var raw *string
		if newHashes != nil {
			b, _ := json.Marshal(newHashes)
			s := string(b)
			raw = &s
		}
		tag, err := m.a.DB.Exec(ctx, `update jit_rule_revisions set item_hashes = coalesce($3::text::jsonb, item_hashes),
				item_hashes_backfill = false, item_hashes_v1 = false
			where rule_id = $1 and revision = $2 and (item_hashes_backfill or item_hashes_v1)`, x.rule, x.revision, raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		m.event(ctx, 0, deref(x.client), 0, kind, systemActor, data)
		if kind == "rule.items_unbound" && x.state == "published" && bindingApplies(x.body) {
			m.notify(Notice{Severity: "moderate", Title: "An admin access rule is out of force until it is reviewed again",
				Message: fmt.Sprintf("The %s rule %q names a catalog item that changed after the rule was reviewed, so it no longer approves anything. "+
					"Review it again to put it back in force.", strings.ReplaceAll(x.body.Action, "_", " "), x.body.Name),
				ClientID: deref(x.client), Link: fmt.Sprintf("/jit/rules/%d", x.rule)})
		}
		dirty[deref(x.client)] = true
	}
	for c := range dirty {
		m.markBackground(c)
	}
	return nil
}
