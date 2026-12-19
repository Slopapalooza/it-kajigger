package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// Technician Mode (D11, design 13). The hotkey only creates a request; a technician starts the lease in the portal
// for that device and session. Palette launches are proposals the technician confirms here, unless the client allows
// the labeled shared desktop convenience.

type techmodeRequestBody struct {
	LocalID   string    `json:"local_id"`
	Requester requester `json:"requester"`
	Note      string    `json:"note"`
}

func (m *module) onTechmodeRequest(ctx context.Context, u *upCtx) error {
	var body techmodeRequestBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	if !localIDRe.MatchString(body.LocalID) || !sidRe.MatchString(body.Requester.SID) {
		return nil
	}
	// D31: a broker that did not register with proto 2 gets update_required, and nothing is recorded.
	bv, err := loadBrokerV2(ctx, m.a.DB, u.DeviceID)
	if err != nil {
		return err
	}
	if bv.needsUpdate() {
		m.refuseUpdateRequired(ctx, u, body.LocalID, "techmode.request_refused")
		return nil
	}
	var existing int64
	if m.a.DB.QueryRow(ctx, `select id from jit_requests where device_id = $1 and (local_id = $2 or $2 = any(local_ids))`,
		u.DeviceID, body.LocalID).Scan(&existing) == nil {
		m.sendRequestState(ctx, existing)
		return nil
	}
	if adminAccessOff(ctx, u.DeviceID) {
		m.refuseRequestOff(ctx, u, body.LocalID, "techmode")
		return nil
	}
	d, err := m.loadDevice(ctx, u.DeviceID)
	if err != nil {
		return err
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		return err
	}
	logon := ""
	if logonIDRe.MatchString(body.Requester.LogonID) {
		logon = body.Requester.LogonID
	}
	fp := fingerprint(d.ClientID, d.ID, body.Requester.SID, logon, "techmode", string(wire.RouteManagedLaunch), "")
	var joined int64
	if m.a.DB.QueryRow(ctx, `update jit_requests set attempts = attempts + 1, last_seen_at = now(),
			local_ids = (array_append(local_ids, $2::text))[greatest(1, cardinality(local_ids) - 18):]
		where id = (select id from jit_requests where fingerprint = $1 and state = any($3) and expires_at > now() order by id desc limit 1)
		returning id`, fp, body.LocalID, pendingStates).Scan(&joined) == nil {
		m.sendRequestState(ctx, joined)
		return nil
	}
	// Technician Mode requests have an hourly limit of their own, the same numbers as other requests (review B-24):
	// each one announces itself to technicians. Counted apart, so programs a user ran do not use up the hotkey.
	var perUser, perDevice int
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where requester_sid = $2), count(*) from jit_requests
		where device_id = $1 and created_at > now() - interval '1 hour' and kind = 'techmode'`, d.ID, body.Requester.SID).Scan(&perUser, &perDevice); err != nil {
		return err
	}
	if perUser >= cfg.Settings.RequestRatePerHour || perDevice >= 3*cfg.Settings.RequestRatePerHour {
		m.mu.Lock()
		logIt := time.Since(m.rateLogged[d.ID]) > 10*time.Minute
		if logIt {
			m.rateLogged[d.ID] = time.Now()
		}
		m.mu.Unlock()
		if logIt {
			m.event(ctx, d.ID, d.ClientID, 0, "request.rate_limited", brokerActor, map[string]any{"kind": "techmode",
				"requester_sid": body.Requester.SID, "per_user": perUser, "per_device": perDevice})
		}
		m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "denied",
			"user_message": "Too many requests in the last hour. Please contact your IT support team.", "reason_code": "rate_limited",
			"cooldown_until": nil, "expires_at": nil})
		return nil
	}
	res := evaluate(d, u.Broker, cfg, evalRequest{Kind: "techmode", RequesterSID: body.Requester.SID}, time.Now())
	if u.Pending {
		res = deny("authentication_required", "This device's admin access module needs to be confirmed by your IT support team.")
	}
	state := "awaiting_approval"
	if res.Action == "deny" {
		state = "denied"
	}
	traceRaw, _ := json.Marshal(res.Trace)
	resultRaw, _ := json.Marshal(res)
	msg := res.UserMessage
	if state == "awaiting_approval" {
		msg = "Waiting for a technician to start Technician Mode."
	}
	var id int64
	if err := m.a.DB.QueryRow(ctx, `insert into jit_requests(client_id, device_id, local_id, kind, requester_sid, requester_name, logon_id, session_id,
			fingerprint, display_name, reason, trace, eval_result, state, reason_code, user_message, flags, boot_id, expires_at, route, manifest_version)
		values($1, $2, $3, 'techmode', $4, $5, $6, $7, $8, 'Technician Mode', $9, $10::text::jsonb, $11::text::jsonb, $12, nullif($13, ''), $14,
			'{techmode}', $15, now() + $16::int * interval '1 second', 'managed_launch', 2) returning id`,
		d.ClientID, d.ID, body.LocalID, body.Requester.SID, clip(body.Requester.Name, 200), logon, body.Requester.SessionID, fp,
		clip(body.Note, 1000), string(traceRaw), string(resultRaw), state, res.ReasonCode, msg, u.Env.BootID, cfg.Settings.PendingLifetimeS).Scan(&id); err != nil {
		return err
	}
	m.event(ctx, d.ID, d.ClientID, id, "techmode.requested", brokerActor, map[string]any{"local_id": body.LocalID,
		"requester_sid": body.Requester.SID, "state": state})
	if state == "awaiting_approval" {
		m.announce(ctx, id, d, "Technician Mode", clip(body.Requester.Name, 200), false)
	}
	m.sendRequestState(ctx, id)
	return nil
}

// POST /jit/devices/{id}/techmode
func (m *module) startTechmode(w http.ResponseWriter, r *http.Request) error {
	deviceID, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Minutes     int      `json:"minutes"`
		RequestID   *int64   `json:"request_id"`
		Items       []string `json:"items"`
		Convenience bool     `json:"convenience"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, true); err != nil {
		return err
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	d, err := m.loadDevice(ctx, deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("device")
	}
	if err != nil {
		return err
	}
	if adminAccessOff(ctx, deviceID) {
		return errAdminAccessOff()
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		return err
	}
	s := cfg.Settings
	if !s.Techmode {
		return httpx.BadRequest("Technician Mode is turned off for this client")
	}
	if in.Convenience && !s.TechmodeConvenienceOK {
		return httpx.BadRequest("the shared desktop convenience is not allowed for this client")
	}
	minutes := in.Minutes
	if minutes == 0 {
		minutes = s.TechmodeDefaultS / 60
	}
	if minutes < 1 || minutes*60 > s.TechmodeMaxS {
		return httpx.BadRequest(fmt.Sprintf("minutes must be between 1 and %d", s.TechmodeMaxS/60))
	}
	items := []string{}
	for _, it := range in.Items {
		found := false
		for _, c := range cfg.Catalog {
			found = found || c.ItemID == it
		}
		if !found {
			return httpx.BadRequest("item " + clip(it, 30) + " is not in this device's catalog")
		}
		if in.Convenience && slices.ContainsFunc(cfg.Catalog, func(c catalogItem) bool { return c.ItemID == it && c.digestless() }) {
			return httpx.BadRequest("item " + clip(it, 30) + " pins no digest, so it cannot be part of a shared desktop convenience lease")
		}
		if !slices.Contains(items, it) {
			items = append(items, it)
		}
	}
	if len(items) > 50 {
		return httpx.BadRequest("at most 50 items")
	}
	var leaseID, decisionID, requestID int64
	uid := newUUID()
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// The session comes from the user's hotkey request: a lease is always for a session someone asked from.
		var version int
		q := `select id, version from jit_requests where device_id = $1 and kind = 'techmode' and state = 'awaiting_approval' and expires_at > now()`
		args := []any{deviceID}
		if in.RequestID != nil {
			q += ` and id = $2`
			args = append(args, *in.RequestID)
		}
		err := tx.QueryRow(ctx, q+` order by id desc limit 1 for update`, args...).Scan(&requestID, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return errConflict("no Technician Mode request is waiting on this device: ask the user to press the Technician Mode hotkey", "no_request")
		}
		if err != nil {
			return err
		}
		var active int
		if err := tx.QueryRow(ctx, `select count(*) from jit_techmode_leases where device_id = $1 and state <> 'ended' and deadline > now()`, deviceID).Scan(&active); err != nil {
			return err
		}
		if active > 0 {
			return errConflict("Technician Mode is already active on this device", "already_active")
		}
		now := time.Now()
		if err := tx.QueryRow(ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, technician_id, technician_name, request_id, items,
				convenience, deadline, max_deadline) values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning id`,
			uid, d.ClientID, deviceID, u.ID, u.Name, requestID, items, in.Convenience, now.Add(time.Duration(minutes)*time.Minute),
			now.Add(time.Duration(s.TechmodeMaxS)*time.Second)).Scan(&leaseID); err != nil {
			return err
		}
		params, _ := json.Marshal(map[string]any{"items": items, "convenience": in.Convenience})
		if err := tx.QueryRow(ctx, `insert into jit_decisions(client_id, device_id, kind, request_id, request_version, techmode_id, actor_type,
				user_id, user_name, action, minutes, params) values($1, $2, 'techmode', $3, $4, $5, 'technician', $6, $7, 'approve', $8, $9::text::jsonb)
			returning id`, d.ClientID, deviceID, requestID, version, leaseID, u.ID, u.Name, minutes, string(params)).Scan(&decisionID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update jit_requests set state = 'approved', decision_id = $2, version = version + 1, updated_at = now(),
			user_message = $3 where id = $1`, requestID, decisionID, "Technician Mode started by "+u.Name+".")
		return err
	})
	if err != nil {
		return err
	}
	m.event(ctx, deviceID, d.ClientID, requestID, "techmode.started", techActor(u), map[string]any{"lease_id": uid, "minutes": minutes,
		"items": items, "convenience": in.Convenience})
	refusal, err := m.issueAndReport(ctx, requestID, decisionID)
	auditErr := err
	if refusal != "" {
		auditErr = refusedWith(refusal)
	}
	m.auditIssued(r, "jit.techmode_start", "jit_techmode_lease", leaseID, d.ClientID,
		fmt.Sprintf("Started Technician Mode on %s for %d minutes", d.Hostname, minutes),
		fmt.Sprintf("Asked to start Technician Mode on %s for %d minutes", d.Hostname, minutes), auditErr)
	if refusal != "" {
		_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = $2 where id = $1`, leaseID, "refused: "+refusal)
		m.closeEndedTechmode(ctx, deviceID)
	}
	if err != nil {
		return err
	}
	lease, err := m.a.QueryMap(ctx, techmodeSelect+` where t.id = $1`, leaseID)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"lease": lease, "grant_state": grantStateOf(refusal), "grant_refusal": nilIfEmpty(refusal)})
	return nil
}

const techmodeSelect = `select t.id, t.lease_uid, t.client_id, t.device_id, t.technician_id, t.technician_name, t.request_id, t.items, t.convenience,
	t.state, t.started_at, t.deadline, t.max_deadline, t.presence_lost_at, t.ended_at, t.end_reason from jit_techmode_leases t`

func grantStateOf(refusal string) string {
	if refusal != "" {
		return "refused"
	}
	return "issued"
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func techActor(u *auth.User) actor {
	if u == nil {
		return systemActor
	}
	return actor{Type: "technician", ID: u.ID, Name: u.Name}
}

// POST /jit/techmode/{lease_id}/launch: {item_id} or {request_id}
//
// Contract 2: confirming a palette proposal records a redeemable decision the broker redeems with an attempt; picking
// an item in the portal records a request and a decision with an intent, and the server sends launch_intent (gap 40).
// The broker measures the item and sends an attempt naming the intent; only the grant answering that attempt runs it.
func (m *module) techmodeLaunch(w http.ResponseWriter, r *http.Request) error {
	leaseID, err := httpx.ID(r, "lease_id")
	if err != nil {
		return err
	}
	var in struct {
		ItemID    string         `json:"item_id"`
		RequestID *int64         `json:"request_id"`
		Params    map[string]any `json:"params"` // task items: one of the item's choices
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if (in.ItemID == "") == (in.RequestID == nil) {
		return httpx.BadRequest("send item_id or request_id")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, true); err != nil { // confirming a launch acts with the technician's authority
		return err
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	var deviceID, clientID int64
	var state string
	var items []string
	var owner *int64
	if err := m.a.DB.QueryRow(ctx, `select device_id, client_id, state, items, technician_id from jit_techmode_leases where id = $1`, leaseID).
		Scan(&deviceID, &clientID, &state, &items, &owner); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("Technician Mode lease")
		}
		return err
	}
	// Only the technician who started Technician Mode launches inside it; admin access security may take it over, and
	// that is recorded as such (review A2-17). The issuer checks the same.
	takeover := owner == nil || *owner != u.ID
	if takeover && !u.Can("jit.security") {
		return httpx.Forbidden("only the technician who started this Technician Mode session, or admin access security, can launch in it")
	}
	if adminAccessOff(ctx, deviceID) {
		return errAdminAccessOff()
	}
	if state != "active" {
		return errConflict("the Technician Mode lease is not active", "not_active")
	}
	d, err := m.loadDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		return err
	}
	b, err := m.loadBroker(ctx, deviceID)
	if err != nil {
		return err
	}
	redeemS := redeemSeconds(cfg.Settings, b)
	var decisionID int64
	var requestID *int64
	portal := in.RequestID == nil
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Lock order everywhere: broker row, decision, request.
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		bv, err := loadBrokerV2(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if bv.needsUpdate() {
			return errConflict(bv.refusalText(), "update_required")
		}
		if !portal {
			var version int
			var kind, rstate, route string
			var dev int64
			if err := tx.QueryRow(ctx, `select device_id, kind, state, version, route from jit_requests where id = $1 for update`, *in.RequestID).
				Scan(&dev, &kind, &rstate, &version, &route); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return httpx.NotFound("request")
				}
				return err
			}
			if dev != deviceID || kind != "techmode_launch" {
				return httpx.BadRequest("the request is not a Technician Mode launch on this device")
			}
			// It must come from the lease's session (same user, logon, session) and name an item the lease lists.
			var same bool
			if err := tx.QueryRow(ctx, `select q.requester_sid = lr.requester_sid and lower(q.logon_id) = lower(lr.logon_id)
					and q.session_id is not distinct from lr.session_id and q.item_id = any(t.items)
				from jit_requests q, jit_techmode_leases t join jit_requests lr on lr.id = t.request_id where q.id = $1 and t.id = $2`,
				*in.RequestID, leaseID).Scan(&same); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if !same {
				return httpx.BadRequest("the proposal is not from this Technician Mode lease's session, or names an item the lease does not list")
			}
			if rstate != "awaiting_approval" {
				return errConflict("the request is "+rstate, "stale_state")
			}
			requestID = in.RequestID
			decisionID, err = insertDecision(ctx, tx, newDecision{ClientID: clientID, DeviceID: deviceID, RequestID: *in.RequestID,
				RequestVersion: version, Kind: "techmode_launch", TechmodeID: &leaseID, ActorType: "technician", UserID: &u.ID,
				UserName: u.Name, Action: "approve", State: "redeemable", Route: route, RedeemS: redeemS})
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `update jit_requests set state = 'approved', decision_id = $2, version = version + 1, updated_at = now(),
				user_message = $3 where id = $1`, *in.RequestID, decisionID, "Confirmed by "+u.Name+".")
			return err
		}
		if !slices.Contains(items, in.ItemID) {
			return httpx.BadRequest("the item is not part of this Technician Mode lease")
		}
		// A launch chosen in the portal is a request of its own: kind techmode_launch, source portal, a server-minted
		// local_id, and no manifest digest until the broker measures the item and names the intent in its attempt.
		var item *catalogItem
		for i := range cfg.Catalog {
			if cfg.Catalog[i].ItemID == in.ItemID {
				item = &cfg.Catalog[i]
			}
		}
		if item == nil {
			return httpx.BadRequest("the item is not available for this device")
		}
		if in.Params == nil {
			in.Params = map[string]any{}
		}
		if err := validateParams(item, in.Params); err != nil {
			return err
		}
		// A task's params are signed as the manifest binds them: always an object, {} when the item takes none (C1).
		// An application item takes none (validateParams), so its params stay null.
		var paramsRaw []byte
		if item.Kind == "task" {
			paramsRaw, _ = json.Marshal(in.Params)
		}
		route := wire.RouteManagedLaunch
		if item.Kind == "task" {
			route = wire.RouteFixedTask
		}
		var sid, name, logon, bootID string
		var session *int
		if err := tx.QueryRow(ctx, `select coalesce(r.requester_sid, ''), coalesce(r.requester_name, ''), coalesce(r.logon_id, ''), r.session_id,
				coalesce(b.boot_id, '') from jit_techmode_leases t left join jit_requests r on r.id = t.request_id
				left join jit_brokers b on b.device_id = t.device_id where t.id = $1`, leaseID).Scan(&sid, &name, &logon, &session, &bootID); err != nil {
			return err
		}
		if !sidRe.MatchString(sid) {
			return errConflict("the Technician Mode lease has no requesting session", "no_request")
		}
		local := newUUID()
		sum := ""
		if item.Kind == "app" {
			sum, _ = item.Allowed["sha256"].(string)
		}
		var rid int64
		if err := tx.QueryRow(ctx, `insert into jit_requests(client_id, device_id, local_id, kind, requester_sid, requester_name, logon_id, session_id,
				manifest_digest, fingerprint, display_name, sha256, item_id, params, params_raw, reason, state, flags, source, boot_id, version, expires_at,
				route, manifest_version)
			values($1, $2, $3, 'techmode_launch', $4, $5, $6, $7, '', $8, $9, $10, $11, $12::text::jsonb, $12, $13, 'evaluating', '{techmode}',
				'portal', $14, 1, now() + $15::int * interval '1 second', $16, 2) returning id`,
			clientID, deviceID, local, sid, name, logon, session,
			fingerprint(clientID, deviceID, sid, logon, "techmode_launch", string(route), "portal:"+local),
			item.Title, sum, in.ItemID, nullJSON(paramsRaw), "Chosen in the portal by "+u.Name, bootID, cfg.Settings.PendingLifetimeS,
			string(route)).Scan(&rid); err != nil {
			return err
		}
		requestID = &rid
		decisionID, err = insertDecision(ctx, tx, newDecision{ClientID: clientID, DeviceID: deviceID, RequestID: rid, RequestVersion: 1,
			Kind: "techmode_launch", TechmodeID: &leaseID, ActorType: "technician", UserID: &u.ID, UserName: u.Name, Action: "approve",
			State: "redeemable", Route: string(route), RedeemS: min(redeemS, 120), IntentID: newUUID()})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update jit_requests set state = 'approved', decision_id = $2, version = 2, user_message = $3 where id = $1`,
			rid, decisionID, "Started by "+u.Name+".")
		return err
	})
	if err != nil {
		return err
	}
	whose := ""
	if takeover {
		whose = " in another technician's Technician Mode session (admin access security)"
	}
	m.a.Audit(r, "jit.techmode_launch", "jit_techmode_lease", leaseID, clientID, fmt.Sprintf("Confirmed a Technician Mode launch (%s)%s",
		nonEmpty(in.ItemID, fmt.Sprintf("request %d", deref(requestID))), whose))
	m.event(ctx, deviceID, clientID, deref(requestID), "techmode.launch_confirmed", techActor(u), map[string]any{"techmode_id": leaseID,
		"item_id": in.ItemID, "decision_id": decisionID, "portal": portal, "takeover": takeover})
	ref, err := m.afterApproval(ctx, deref(requestID), decisionID, techActor(u))
	if err != nil {
		return err
	}
	refusal := ""
	if ref != nil {
		if ref.adminOff {
			return errAdminAccessOff()
		}
		refusal = ref.Message
	} else if portal {
		m.sendLaunchIntent(ctx, decisionID)
	}
	httpx.OK(w, map[string]any{"decision_id": decisionID, "decision": m.decisionSummary(ctx, decisionID),
		"grant_state": map[bool]string{true: "refused", false: "none"}[refusal != ""], "grant_refusal": nilIfEmpty(refusal)})
	return nil
}

// sendLaunchIntent asks the broker to measure and start a catalog item a technician picked in the portal inside an
// open Technician Mode lease (section 4.4 "launch_intent"). Unsigned: it authorizes nothing; the broker answers with an
// attempt naming the intent, and only the grant answering that attempt runs the item.
func (m *module) sendLaunchIntent(ctx context.Context, decisionID int64) {
	var li wire.LaunchIntent
	var deviceID int64
	var params []byte
	var requestedAt, until time.Time
	var techID *int64
	err := m.a.DB.QueryRow(ctx, `select d.device_id, d.intent_id::text, r.local_id, r.id, d.id, d.slot_id::text, t.lease_uid, coalesce(r.item_id, ''),
			r.params, d.user_id, d.user_name, d.created_at, d.redeem_until
		from jit_decisions d join jit_requests r on r.id = d.request_id join jit_techmode_leases t on t.id = d.techmode_id
		where d.id = $1 and d.intent_id is not null and d.state = 'redeemable' and d.redeem_until > now() and t.state <> 'ended'`, decisionID).
		Scan(&deviceID, &li.IntentID, &li.LocalID, &li.RequestID, &li.DecisionID, &li.SlotID, &li.LeaseID, &li.ItemID, &params, &techID,
			&li.Technician.Name, &requestedAt, &until)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("jit launch intent", "decision", decisionID, "err", err)
		}
		return
	}
	li.Technician.ID = deref(techID)
	li.Params = json.RawMessage("null")
	if len(params) > 0 {
		li.Params = params
	}
	li.RequestedAt, li.ExpiresAt = requestedAt.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339)
	m.send(deviceID, wire.DownLaunchIntent, li)
}

// decisionSummary is the decision part of an approval answer (docs/api/jit.md "decide").
func (m *module) decisionSummary(ctx context.Context, decisionID int64) map[string]any {
	row, err := m.a.QueryMap(ctx, `select state, redeem_until, slot_id::text as slot_id, route, coalesce(continuation, 'user_yes') as continuation
		from jit_decisions where id = $1`, decisionID)
	if err != nil {
		return nil
	}
	return row
}

// closeEndedTechmode ends the open decisions of a device's ended Technician Mode leases (review L7): nothing approved
// inside Technician Mode may run once the lease ended, and an approval that cannot run is revoked, not left to end as
// spent or expired later. It takes the broker row lock the issuer holds while it signs, so a grant being signed right
// now is either revoked here or refused by the issuer's lease check.
func (m *module) closeEndedTechmode(ctx context.Context, deviceID int64) {
	ctx = context.WithoutCancel(ctx)
	var ends []*decisionEnd
	var grants []string
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		ends, grants = nil, nil
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select d.id from jit_decisions d join jit_techmode_leases t on t.id = d.techmode_id
			where d.device_id = $1 and d.state in ('redeemable', 'reserved') and t.state = 'ended' order by d.id`, deviceID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range ids {
			rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where decision_id = $1 and state = 'issued' returning id::text`, id)
			if err != nil {
				return err
			}
			gs, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			grants = append(grants, gs...)
			de, err := m.endDecisionTx(ctx, tx, id, "revoked", "techmode_ended", "Technician Mode ended.")
			if err != nil {
				return err
			}
			if de != nil {
				ends = append(ends, de)
			}
		}
		return nil
	})
	if err != nil {
		slog.Warn("jit close the decisions of ended Technician Mode", "device", deviceID, "err", err)
		return
	}
	for _, id := range grants {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": "Technician Mode ended", "urgent": true})
	}
	for _, de := range ends {
		m.reportEnd(ctx, de, systemActor)
	}
}

// closeEndedTechmodeAll is closeEndedTechmode for every device that has an open decision under an ended Technician
// Mode lease: the worker's backstop for leases that end by expiry or on paths that do not call it themselves.
func (m *module) closeEndedTechmodeAll(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select distinct d.device_id from jit_decisions d join jit_techmode_leases t on t.id = d.techmode_id
		where d.state in ('redeemable', 'reserved') and t.state = 'ended' and d.device_id is not null limit 200`)
	if err != nil {
		slog.Warn("jit find decisions of ended Technician Mode", "err", err)
		return
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, d := range devices {
		if ctx.Err() != nil {
			return
		}
		m.closeEndedTechmode(ctx, d)
	}
}
