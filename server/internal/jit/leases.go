package jit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// Lease reports from the broker (section 4.3 "lease", D25). A timer reaching zero is not proof that access was
// removed: only a lease reported access_closed, every access check passed or not applicable, is. Access closure is the
// security outcome (alert jit:lease:<uid>); disposal, removing what is left, is maintenance (alert jit:disposal:<uid>)
// and never reopens access.

// leaseReport is a lease report (section 4.3).
type leaseReport struct {
	wire.Lease
}

func parseTime(s *string) *time.Time {
	if s == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	return &t
}

func boundedJSON(raw json.RawMessage, limit int) *string {
	if len(raw) == 0 || string(raw) == "null" || len(raw) > limit || !json.Valid(raw) {
		return nil
	}
	s := string(raw)
	return &s
}

// leaseRoutes are the routes a lease kind can come from.
var leaseRoutes = map[wire.LeaseKind][]wire.Route{
	wire.LeaseKindApp:      {wire.RouteManagedLaunch},
	wire.LeaseKindTask:     {wire.RouteFixedTask},
	wire.LeaseKindLogin:    {wire.RouteTechnicianLogin},
	wire.LeaseKindTechmode: {wire.RouteManagedLaunch},
	wire.LeaseKindNative:   {wire.RouteNativeUAC},
}

var accessChecks = []string{"processes_ended", "sessions_logged_off", "account_disabled", "admin_membership_removed",
	"logon_rights_removed", "desktop_access_removed", "credential_closed"}

// sanitizeLease clips everything the broker wrote as text and drops what the contract does not know.
func sanitizeLease(r *leaseReport) {
	// IDs and timestamps that are not what the contract says are clipped too: they reach the lease row and its events
	// (review B-24).
	clipPtr := func(p *string, n int) *string {
		if p == nil {
			return nil
		}
		return ptr(clip(*p, n))
	}
	if r.GrantID != nil && !isUUID(*r.GrantID) {
		r.GrantID = clipPtr(r.GrantID, 64)
	}
	if r.LocalID != nil && !localIDRe.MatchString(*r.LocalID) {
		r.LocalID = clipPtr(r.LocalID, 64)
	}
	r.StartedAt, r.Deadline = clip(r.StartedAt, 40), clip(r.Deadline, 40)
	r.Access.ClosedAt = clipPtr(r.Access.ClosedAt, 40)
	r.Disposal.UpdatedAt = clip(r.Disposal.UpdatedAt, 40)
	if e := r.Exchange; e != nil {
		e.PreparedAt, e.ReleasedAt, e.AuthenticatedAt = clipPtr(e.PreparedAt, 40), clipPtr(e.ReleasedAt, 40), clipPtr(e.AuthenticatedAt, 40)
		e.StartedAt, e.CredentialClosedAt = clipPtr(e.StartedAt, 40), clipPtr(e.CredentialClosedAt, 40)
	}
	if w := r.Workload; w != nil {
		w.EndedAt = clipPtr(w.EndedAt, 40)
		if w.FirstProcess != nil {
			w.FirstProcess.CreatedAt = clip(w.FirstProcess.CreatedAt, 40)
		}
	}
	if r.Account != nil {
		r.Account.SID, r.Account.Name, r.Account.Profile = clip(r.Account.SID, 100), clip(r.Account.Name, 64), clip(r.Account.Profile, 32)
		// `unknown` (the broker could not confirm the account's state, as at a closure that could not confirm it was
		// disabled) is stored as sent, and so is anything outside the contract's list read (C16).
		if !slices.Contains([]string{"created", "enabled", "disabled", "deleted", "delete_failed", "unknown"}, r.Account.State) {
			r.Account.State = "unknown"
		}
	}
	if r.LogonID != nil && !logonIDRe.MatchString(*r.LogonID) {
		r.LogonID = nil
	}
	if r.ParentLease != nil && !localIDRe.MatchString(*r.ParentLease) {
		r.ParentLease = nil
	}
	if r.Technician != nil {
		t := clip(*r.Technician, 200)
		r.Technician = &t
	}
	checks := r.Access.Checks[:0]
	for _, c := range r.Access.Checks {
		if !slices.Contains(accessChecks, c.Check) || len(checks) >= 16 {
			continue
		}
		if !slices.Contains([]string{"pass", "fail", "not_applicable", "unknown"}, c.Result) {
			c.Result = "unknown" // could not be made: counts as not passed
		}
		if c.Detail != nil {
			d := clip(*c.Detail, 500)
			c.Detail = &d
		}
		checks = append(checks, c)
	}
	r.Access.Checks = checks
	steps := r.Disposal.Steps[:0]
	for _, s := range r.Disposal.Steps {
		if len(steps) >= 16 {
			break
		}
		s.Step, s.Result, s.Attempts = clip(s.Step, 40), clip(s.Result, 20), max(0, min(s.Attempts, 100000))
		if s.Detail != nil {
			d := clip(*s.Detail, 500)
			s.Detail = &d
		}
		steps = append(steps, s)
	}
	r.Disposal.Steps = steps
	if len(r.Details) > 32 {
		r.Details = r.Details[:32]
	}
	for i := range r.Details {
		r.Details[i] = clip(r.Details[i], 500)
	}
	if r.Process != nil {
		r.Process.Image = clip(r.Process.Image, 1024)
		if r.Process.CreatedAt != nil {
			r.Process.CreatedAt = ptr(clip(*r.Process.CreatedAt, 40))
		}
	}
	if len(r.Children) > 256 {
		r.Children = r.Children[:256]
	}
	for i := range r.Children {
		r.Children[i].Image = clip(r.Children[i].Image, 1024)
	}
	if w := r.Workload; w != nil {
		if w.FirstProcess != nil {
			w.FirstProcess.Image = clip(w.FirstProcess.Image, 1024)
			if s := w.FirstProcess.SHA256; s != nil {
				// A hash that is not 64 hex digits is not reported (the page says so), never stored as sent.
				if l := strings.ToLower(*s); isSHA256(l) {
					w.FirstProcess.SHA256 = &l
				} else {
					w.FirstProcess.SHA256 = nil
				}
			}
		}
		if len(w.Untracked) > 256 {
			w.Untracked = w.Untracked[:256]
		}
		for i := range w.Untracked {
			w.Untracked[i].Image = clip(w.Untracked[i].Image, 1024)
		}
	}
}

// accessIncident is how bad an unverified closure is: critical when a check failed or the account is still enabled
// or not known to be otherwise (a temporary administrator that can still act), major otherwise.
func accessIncident(r leaseReport) string {
	if r.Account != nil && (r.Account.State == "enabled" || r.Account.State == "unknown") {
		return "critical"
	}
	for _, c := range r.Access.Checks {
		if c.Result == "fail" {
			return "critical"
		}
	}
	return "major"
}

func (m *module) onLease(ctx context.Context, u *upCtx) error {
	bv, err := loadBrokerV2(ctx, m.a.DB, u.DeviceID)
	if err != nil {
		return err
	}
	var r leaseReport
	malformed := func(why string) error {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "lease.malformed", brokerActor, map[string]any{"lease_id": clip(r.LeaseID, 64), "why": why})
		return nil // acknowledged: resending the same envelope cannot help
	}
	if bv.needsUpdate() {
		return m.leaseUpdateRequired(ctx, u)
	}
	// The no_record short form names nothing but the lease (its route, kind, and reports are null), so it is read
	// before the strict parse.
	var nr struct {
		LeaseID  string   `json:"lease_id"`
		State    string   `json:"state"`
		NoRecord bool     `json:"no_record"`
		Details  []string `json:"details"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(u.Env.Body, &nr) == nil && nr.NoRecord && json.Unmarshal(u.Env.Body, &fields) == nil {
		r.LeaseID = nr.LeaseID
		for _, k := range []string{"grant_id", "local_id", "attempt_id", "logon_id", "account", "process", "exchange", "workload", "started_at"} {
			if v, ok := fields[k]; ok && string(v) != "null" {
				return malformed("no_record")
			}
		}
		if v, ok := fields["children"]; ok && string(v) != "null" && string(v) != "[]" {
			return malformed("no_record")
		}
		if nr.State != string(wire.LeaseClosureUnverified) {
			return malformed("no_record")
		}
		r.State, r.NoRecord, r.Details = wire.LeaseClosureUnverified, true, nr.Details
		return m.onLeaseNoRecord(ctx, u, r)
	}
	if err := json.Unmarshal(u.Env.Body, &r.Lease); err != nil {
		// An unknown or left-out route, kind, state, disposal, exchange, or workload state makes the frame invalid (D31).
		return malformed("body")
	}
	if !slices.Contains(leaseRoutes[r.Kind], r.Route) {
		return malformed("route")
	}
	// Only a native lease has an exchange. A native lease without one ended before the exchange was prepared (making
	// the account failed, or a close, revoke, halt, or route-off came first): it is recorded with its account and
	// closure like any other, and spends nothing, since no credential left the broker (C6).
	if r.Exchange != nil && r.Route != wire.RouteNativeUAC {
		return malformed("exchange")
	}
	// A native lease turns active only at release, and its workload is built from the exchange: one reported active,
	// or with a workload, while it has no exchange is not one an honest broker sends (review T2N1).
	if r.Route == wire.RouteNativeUAC && r.Exchange == nil && (r.State == wire.LeaseActive || r.Workload != nil) {
		return malformed("exchange")
	}
	if !localIDRe.MatchString(r.LeaseID) {
		return malformed("lease_id")
	}
	if r.AttemptID != nil && !isUUID(*r.AttemptID) {
		return malformed("attempt_id")
	}
	sanitizeLease(&r)

	// A lease closed because the device had no record of it is settled: nothing the device reports later changes it.
	var settled bool
	if err := m.a.DB.QueryRow(ctx, `select coalesce(outcome->'no_record' = 'true'::jsonb, false) from jit_leases where device_id = $1 and lease_uid = $2`,
		u.DeviceID, r.LeaseID).Scan(&settled); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if settled {
		slog.Info("jit lease report ignored: the lease was closed without a device record", "device", u.DeviceID, "lease", r.LeaseID, "state", r.State)
		return nil
	}

	// What the lease came from: its grant (when the server issued one) or the broker's request (local decisions).
	kind := string(r.Kind)
	route := string(r.Route)
	var grantID *string
	var requestID, techID, techmodeID, grantTechmode *int64
	grantRevoked, mismatch := false, false
	// movedFrom: what the lease started from belongs to another client than the device's current one (review W1P3-N1):
	// the device moved since.
	movedFrom := false
	var spent *decisionEnd
	var gtype, gattempt string // the named grant's type and attempt, when the device was issued it
	if r.GrantID != nil && isUUID(*r.GrantID) {
		var gid, gstate, groute, gfate string
		var rid, tid, decisionID *int64
		var slot *string
		var gclient int64
		// A grant whose client was deleted (client_id null) belongs to another client than the device's.
		err := m.a.DB.QueryRow(ctx, `select g.id::text, g.type, g.request_id, g.technician_id, g.state, d.techmode_id, coalesce(g.route, ''),
				g.decision_id, g.slot_id::text, coalesce(g.fate, ''), coalesce(g.attempt_id, ''), coalesce(g.client_id, 0)
			from jit_grants g left join jit_decisions d on d.id = g.decision_id where g.id = $1::uuid and g.device_id = $2`,
			*r.GrantID, u.DeviceID).Scan(&gid, &gtype, &rid, &tid, &gstate, &grantTechmode, &groute, &decisionID, &slot, &gfate, &gattempt, &gclient)
		if err != nil {
			gtype, gattempt = "", ""
		}
		switch {
		case err == nil && groute != "" && groute != route:
			// A grant for one route never accounts for a lease on another (item 44): the report is kept unlinked, from the
			// grant and from the request alike.
			mismatch = true
			m.event(ctx, u.DeviceID, u.ClientID, deref(rid), "lease.grant_mismatch", brokerActor, map[string]any{"lease_id": r.LeaseID,
				"grant_id": gid, "grant_route": groute, "lease_route": route})
		case err == nil:
			// The device's own void also leaves a grant invalidated. A native lease outlives a void (credential_dropped
			// closes the credential before the lease ends), so there only a used credential reads as access in use
			// after the grant ended (review L5).
			grantRevoked = gstate == "invalidated" && (gfate != "void" || route != string(wire.RouteNativeUAC) || nativeUsed(r.Exchange))
			grantID, requestID, techID = &gid, rid, tid
			movedFrom = gclient != u.ClientID
			_, _ = m.a.DB.Exec(ctx, `update jit_grants set lease_uid = coalesce(lease_uid, $3) where id = $1::uuid and device_id = $2`,
				gid, u.DeviceID, r.LeaseID)
			// A lease started from an attempt-bound grant proves the grant was used. On the managed routes that spends
			// the decision at once (its grant_state follows); on the native route only the signed grant_state does,
			// because a native lease exists from the moment the account is prepared (section 11.4), but a sign-in seen
			// is proof enough when the grant no longer holds the slot (review L5).
			native := route == string(wire.RouteNativeUAC)
			if slot != nil && decisionID != nil && (!native || nativeUsed(r.Exchange)) {
				if spent, err = m.spendByLease(ctx, u, deref(rid), *decisionID, gid, !native); err != nil {
					return err
				}
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
	}
	// A lease without a grant comes from a local decision: its request, by the local ID. localRevoked: the server took
	// that local approval back (local_decision_revoked, requests.go).
	localRevoked := false
	if requestID == nil && !mismatch && r.LocalID != nil && localIDRe.MatchString(*r.LocalID) {
		var rid, rclient int64
		if m.a.DB.QueryRow(ctx, `select id, 'local_decision_revoked' = any(flags), coalesce(client_id, 0) from jit_requests
			where device_id = $1 and (local_id = $2 or $2 = any(local_ids)) order by id desc limit 1`,
			u.DeviceID, *r.LocalID).Scan(&rid, &localRevoked, &rclient) == nil {
			requestID = &rid
			movedFrom = rclient != u.ClientID
		}
		localRevoked = localRevoked && grantID == nil
	}
	// A broker can open leases under a local approval the server took back without anything from the server (review
	// W1T3d3-L2): each would be a row revoked again at every connect. Past maxStaleLocalLeases open at once on the
	// device, a new one is told to end at each report, and is not recorded.
	if localRevoked && r.State != wire.LeaseAccessClosed && r.State != wire.LeaseClosureUnverified {
		var over bool
		if err := m.a.DB.QueryRow(ctx, `select not exists(select 1 from jit_leases where device_id = $1 and lease_uid = $2)
				and (`+staleLocalOpenSQL+`) >= $3`, u.DeviceID, r.LeaseID, maxStaleLocalLeases).Scan(&over); err != nil {
			return err
		}
		if over {
			m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": r.LeaseID, "reason": localTakenBack, "urgent": true})
			m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: staleLocalCapAlertKey, Kind: "jit", Severity: "major",
				Title: "Admin access keeps starting under approvals that were taken back",
				Message: fmt.Sprintf("The device reports more than %d leases in use under local approvals the server took back. Each is told "+
					"to end, but no more are recorded. Check the device's Admin access tab.", maxStaleLocalLeases),
				Notify: true})
			return nil
		}
	}
	var tmID, tmClient int64
	if m.a.DB.QueryRow(ctx, `select id, coalesce(client_id, 0) from jit_techmode_leases where lease_uid = $1 and device_id = $2`, r.LeaseID, u.DeviceID).
		Scan(&tmID, &tmClient) == nil {
		techmodeID, kind = &tmID, "techmode"
		movedFrom = movedFrom || tmClient != u.ClientID
	}
	// Bounds on what one device can make the server store (review B-24): a new lease that nothing on the server
	// accounts for past maxUnaccountedLeasesPerDay, or any new open lease past maxOpenLeases, is told to end when open,
	// raises one alert, and is not recorded. The envelope is still acknowledged, so the broker's outbox moves on.
	if over, err := m.leaseCapReached(ctx, u, r, grantID == nil && requestID == nil && techmodeID == nil); err != nil || over {
		return err
	}
	var accountRaw, accessRaw, disposalRaw, exchangeRaw, workloadRaw, detailsRaw, processRaw, childrenRaw *string
	marshal := func(v any) *string {
		b, err := json.Marshal(v)
		if err != nil || string(b) == "null" {
			return nil
		}
		s := string(b)
		return &s
	}
	if r.Account != nil {
		accountRaw = marshal(r.Account)
	}
	// The process and children are stored as sanitizeLease left them, never as the device sent them (review L2).
	if r.Process != nil {
		processRaw = marshal(r.Process)
	}
	if len(r.Children) > 0 {
		childrenRaw = marshal(r.Children)
	}
	accessRaw, disposalRaw = marshal(r.Access), marshal(r.Disposal)
	if r.Exchange != nil {
		exchangeRaw = marshal(r.Exchange)
	}
	if r.Workload != nil {
		workloadRaw = marshal(r.Workload)
	}
	if len(r.Details) > 0 {
		detailsRaw = marshal(r.Details)
	}
	closed := r.State == wire.LeaseAccessClosed || r.State == wire.LeaseClosureUnverified
	// When the lease closed (review W1T3d3-N4): the time the device's report gives, never later than now, since the
	// broker keeps a closed lease for a time counted from its own close (revokeLeasesForUpdate asks only within it);
	// when the report gives none, when the server first stores the closure. Never before the lease started (the
	// report's start, else the one stored), or, when no start is known, before the server first stored the lease, and
	// still never later than now, whatever start the report gives (review W1T3d4c-N4): the upsert clamps it, the
	// update from the report's own values (excluded.closed_at is already clamped to the insert's fallback, now).
	var closedAt *time.Time
	if closed {
		now := time.Now()
		closedAt = &now
		if t := parseTime(r.Access.ClosedAt); t != nil && t.Before(now) {
			closedAt = t
		}
	}
	var verified *bool
	if closed {
		v := r.State == wire.LeaseAccessClosed
		verified = &v
	}
	disposalState := string(r.Disposal.State)
	var prev, prevDisposal, prevExchange string
	var leaseRow int64
	var disposalSince *time.Time
	err = m.a.DB.QueryRow(ctx, `with old as (select state, coalesce(disposal_state, '') as disposal_state, coalesce(exchange->>'state', '') as exchange_state
			from jit_leases where device_id = $2 and lease_uid = $1)
		insert into jit_leases(lease_uid, client_id, device_id, kind, grant_id, request_id, techmode_id, local_id, state, started_at, deadline,
			account, process, children, verified, technician_id, closed_at, route, attempt_id, logon_id, parent_lease, access, disposal_state, disposal,
			disposal_since, exchange, workload, details)
		values($1, $3, $2, coalesce(nullif($4, ''), 'app'), $5::text::uuid, $6, $7, $8, $9, $10, $11, $12::text::jsonb, $13::text::jsonb,
			coalesce($14::text::jsonb, '[]'), $15, $16, case when $27::timestamptz is not null
				then least(greatest($27::timestamptz, coalesce($10::timestamptz, now())), now()) end,
			$17, $18, $19, $20,
			$21::text::jsonb, nullif($22, ''), $23::text::jsonb, case when $22 in ('pending', 'retrying', 'intervention') then now() end,
			$24::text::jsonb, $25::text::jsonb, $26::text::jsonb)
		on conflict (device_id, lease_uid) do update set
			-- A closed lease never opens again; between the two closed states the latest report counts (a closure
			-- that later verifies, or a verified one the broker found a leftover of).
			state = case when jit_leases.state in ('access_closed', 'closure_unverified') and excluded.state not in ('access_closed', 'closure_unverified')
				then jit_leases.state else excluded.state end,
			closed_at = coalesce(jit_leases.closed_at,
				case when $27::timestamptz is not null
					then least(greatest($27::timestamptz, coalesce($10::timestamptz, jit_leases.started_at, jit_leases.created_at)), now()) end),
			verified = case when jit_leases.state in ('access_closed', 'closure_unverified') and excluded.verified is null
				then jit_leases.verified else coalesce(excluded.verified, jit_leases.verified) end,
			grant_id = coalesce(jit_leases.grant_id, excluded.grant_id), request_id = coalesce(jit_leases.request_id, excluded.request_id),
			techmode_id = coalesce(jit_leases.techmode_id, excluded.techmode_id),
			started_at = coalesce(excluded.started_at, jit_leases.started_at), deadline = coalesce(excluded.deadline, jit_leases.deadline),
			account = coalesce(excluded.account, jit_leases.account), process = coalesce(excluded.process, jit_leases.process),
			children = case when excluded.children = '[]'::jsonb then jit_leases.children else excluded.children end,
			route = coalesce(jit_leases.route, excluded.route), attempt_id = coalesce(jit_leases.attempt_id, excluded.attempt_id),
			logon_id = coalesce(excluded.logon_id, jit_leases.logon_id), parent_lease = coalesce(jit_leases.parent_lease, excluded.parent_lease),
			access = coalesce(excluded.access, jit_leases.access),
			disposal_state = coalesce(excluded.disposal_state, jit_leases.disposal_state),
			disposal = coalesce(excluded.disposal, jit_leases.disposal),
			disposal_since = case when coalesce(excluded.disposal_state, jit_leases.disposal_state) in ('pending', 'retrying', 'intervention')
				then coalesce(jit_leases.disposal_since, now()) end,
			-- An exchange never goes back (exchangeGoesBack): what the device already reported about the credential stays.
			exchange = case when (jit_leases.exchange->>'state' in ('authenticated', 'started', 'unconfirmed')
					and excluded.exchange->>'state' not in ('authenticated', 'started', 'unconfirmed'))
					or (jit_leases.exchange->>'state' = 'released' and excluded.exchange->>'state' = 'prepared')
				then jit_leases.exchange else coalesce(excluded.exchange, jit_leases.exchange) end,
			workload = coalesce(excluded.workload, jit_leases.workload),
			details = coalesce(excluded.details, jit_leases.details),
			updated_at = now()
		returning id, coalesce((select state from old), ''), coalesce((select disposal_state from old), ''),
			coalesce((select exchange_state from old), ''), disposal_since`,
		r.LeaseID, u.DeviceID, u.ClientID, kind, grantID, requestID, techmodeID, r.LocalID, string(r.State), parseTime(&r.StartedAt),
		parseTime(&r.Deadline), accountRaw, processRaw, childrenRaw, verified, techID,
		route, r.AttemptID, r.LogonID, r.ParentLease, accessRaw, disposalState, disposalRaw, exchangeRaw, workloadRaw, detailsRaw, closedAt).
		Scan(&leaseRow, &prev, &prevDisposal, &prevExchange, &disposalSince)
	if err != nil {
		return err
	}
	m.reportEnd(ctx, spent, brokerActor)
	if r.Account != nil {
		// Logged, not returned (review W1T3a-L1): a refused envelope is sent again in order, so one bad row would hold up
		// every later report of the device. The lease row above already keeps the account as reported.
		if _, err := m.a.DB.Exec(ctx, `insert into jit_temp_accounts(device_id, lease_uid, sid, name, state) values($1, $2, $3, $4, $5)
			on conflict (device_id, lease_uid) do update set sid = excluded.sid, name = excluded.name, state = excluded.state, updated_at = now()`,
			u.DeviceID, r.LeaseID, r.Account.SID, r.Account.Name, r.Account.State); err != nil {
			slog.Warn("jit record a temporary account", "device", u.DeviceID, "lease", r.LeaseID, "state", r.Account.State, "err", err)
		}
	}
	if r.AttemptID != nil {
		_, _ = m.a.DB.Exec(ctx, `update jit_attempts set lease_uid = coalesce(lease_uid, $3), updated_at = now() where device_id = $1 and attempt_id = $2`,
			u.DeviceID, *r.AttemptID, r.LeaseID)
	}
	state := string(r.State)
	if prev != state && !(isClosedLease(prev) && !closed) {
		kindEv := map[string]string{"access_closed": "lease.access_closed", "closure_unverified": "lease.closure_unverified"}[state]
		m.eventLease(ctx, u.DeviceID, u.ClientID, deref(requestID), r.LeaseID, nonEmpty(kindEv, "lease."+state), brokerActor, map[string]any{
			"lease_id": r.LeaseID, "grant_id": grantID, "kind": kind, "route": route, "verified": verified, "account_state": accountStateOf(r)})
	}
	// Access in use that the server already took back: the grant it started from was revoked, its Technician Mode lease
	// ended, the local approval it started from was taken back (review W1T3d-L1), or what it started from belongs to a
	// client the device has left (review W1P3-N1: a revoke, not urgent, as the move's own). The revocation may have
	// been lost, so it is sent again with every such report, and someone is told. Marked revoke-requested, the lease's
	// revoke is also repeated at every connect and register, with no cap, while it is open (resendRevocations): for a
	// local approval that is what ends the lease, since the request revoke is repeated only for the newest few requests
	// of the last day (resendRequestRevocations).
	if !closed {
		tmEnded := false
		if ids := []*int64{techmodeID, grantTechmode}; ids[0] != nil || ids[1] != nil {
			_ = m.a.DB.QueryRow(ctx, `select coalesce(bool_or(state = 'ended'), false) from jit_techmode_leases where id in ($1, $2)`,
				techmodeID, grantTechmode).Scan(&tmEnded)
		}
		var grace *time.Time
		if grantRevoked || tmEnded || localRevoked || movedFrom {
			grace = m.closureGrace(ctx, leaseRow, techmodeID, grantTechmode)
		}
		switch {
		case grantRevoked:
			m.revokeStale(ctx, u, leaseRow, deref(requestID), r, "the grant it started from was revoked", grace)
		case tmEnded:
			m.revokeStale(ctx, u, leaseRow, deref(requestID), r, "its Technician Mode lease ended", grace)
		case localRevoked:
			m.revokeStale(ctx, u, leaseRow, deref(requestID), r, localTakenBack, grace)
		case movedFrom:
			// The move asks every lease it knows of to end, not urgent; one it did not know of is asked the same way at its
			// first report, then judged like any lease the server took back.
			if !m.revokeMoved(ctx, u, leaseRow, deref(requestID), r.LeaseID) {
				m.revokeStale(ctx, u, leaseRow, deref(requestID), r, clientChangedNotice, grace)
			}
		}
	}
	// A lease nothing on the server accounts for (review M3): no grant of this device, no request, no Technician Mode
	// lease. A broker acting on its own ends here.
	if grantID == nil && requestID == nil && techmodeID == nil {
		m.unaccountedLease(ctx, u, r, closed, prev)
	}
	// A Technician Mode lease's deadline is what the device applied (after a renewal, too), never past its maximum.
	if techmodeID != nil && r.State == wire.LeaseActive {
		if dl := parseTime(&r.Deadline); dl != nil {
			_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set deadline = least($2, max_deadline) where id = $1 and state <> 'ended'`, *techmodeID, *dl)
		}
	}
	if techmodeID != nil && closed {
		_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = coalesce(ended_at, now()), end_reason = coalesce(end_reason, 'closed on the device')
			where id = $1`, *techmodeID)
		m.closeEndedTechmode(ctx, u.DeviceID)
	}

	// Access closure: the security outcome.
	alertKey := "jit:lease:" + r.LeaseID
	if closed {
		m.resolveAlert(ctx, u.DeviceID, staleAlertKey(r.LeaseID), "The lease is no longer in use")
		if localRevoked {
			m.resolveStaleLocalCap(ctx, u.DeviceID)
		}
	}
	switch {
	case r.State == wire.LeaseClosureUnverified:
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: alertKey, Kind: "jit", Severity: accessIncident(r),
			Title: "Admin access closure not verified",
			Message: fmt.Sprintf("Lease %s ended without every way its account could act verified as closed (account %s). Check the device's Admin access tab.",
				r.LeaseID, accountStateOf(r)), Notify: true, Data: map[string]any{"lease_id": r.LeaseID, "access": r.Access}})
		if prev != state {
			m.ticketNote(ctx, deref(requestID), fmt.Sprintf("Admin access for request #%d ended, but the device could not verify that access was closed.", deref(requestID)))
		}
	case r.State == wire.LeaseAccessClosed:
		m.resolveAlert(ctx, u.DeviceID, alertKey, "Admin access closed and verified")
		if prev != state {
			m.ticketNote(ctx, deref(requestID), fmt.Sprintf("Admin access for request #%d ended; the device verified that access is closed.", deref(requestID)))
		}
	}

	// Disposal: maintenance, apart from access.
	if disposalState != "" && disposalState != prevDisposal {
		m.eventLease(ctx, u.DeviceID, u.ClientID, deref(requestID), r.LeaseID, "lease.disposal", brokerActor, map[string]any{"lease_id": r.LeaseID,
			"state": disposalState, "previous": nilIfEmpty(prevDisposal)})
	}
	if disposalState != prevDisposal || slices.Contains([]string{"pending", "retrying", "intervention"}, disposalState) {
		m.disposalAlert(ctx, u.DeviceID, r.LeaseID, disposalState, disposalSince)
	}

	if r.Exchange != nil {
		if exchangeGoesBack(wire.ExchangeState(prevExchange), r.Exchange.State) {
			m.eventLease(ctx, u.DeviceID, u.ClientID, deref(requestID), r.LeaseID, "native.exchange_conflict", brokerActor, map[string]any{
				"lease_id": r.LeaseID, "state": r.Exchange.State, "recorded": prevExchange, "attempt_id": r.AttemptID})
		} else {
			m.nativeOutcome(ctx, u, r, deref(requestID), prevExchange)
		}
		m.nativeUngranted(ctx, u, r, deref(requestID), gtype, gattempt, prevExchange)
	}
	// Review V2: every native report that says so is acted on, whatever was stored before, so an interrupted first
	// pass is completed when the device sends the report again.
	if (route == string(wire.RouteNativeUAC) || kind == "native") && nativeMismatchReported(r.Workload) {
		m.nativeMismatch(ctx, u, r, deref(requestID))
	}
	return nil
}

// nativeUngranted flags a native lease whose credential left the broker without the server's grant for it (review
// L6). Contract 2 has no local native release: once the exchange is past prepared, the lease must name a
// native_release grant of this device issued for the lease's own attempt. gtype and gattempt are the named grant's
// type and attempt ("" when the device was never issued it).
func (m *module) nativeUngranted(ctx context.Context, u *upCtx, r leaseReport, requestID int64, gtype, gattempt, prevExchange string) {
	if r.Exchange == nil || r.Exchange.State == wire.ExchangePrepared {
		return
	}
	why := ""
	switch {
	case r.GrantID == nil:
		why = "the lease names no grant"
	case gtype == "":
		why = "the lease names a grant this device was not issued"
	case gtype != wire.GrantTypeNativeRelease:
		why = "the grant the lease names is not a native release"
	case r.AttemptID == nil || gattempt == "" || *r.AttemptID != gattempt:
		why = "the grant the lease names was issued for another attempt"
	default:
		return
	}
	if prevExchange != string(r.Exchange.State) {
		m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, r.LeaseID, "native.ungranted", brokerActor, map[string]any{"lease_id": r.LeaseID,
			"grant_id": r.GrantID, "attempt_id": r.AttemptID, "exchange": r.Exchange.State, "why": why})
	}
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:native-ungranted:" + r.LeaseID, Kind: "jit", Severity: "critical",
		Title: "Administrator credential released without an approval",
		Message: fmt.Sprintf("Lease %s on the Windows prompt route released a temporary administrator's credential, but %s. Check the "+
			"device's Admin access tab.", r.LeaseID, why), Notify: true, Data: map[string]any{"lease_id": r.LeaseID, "why": why}})
}

func isClosedLease(s string) bool { return s == "access_closed" || s == "closure_unverified" }

// unaccountedLease reports a lease no approval on the server accounts for: an event the first time, a major alert,
// and while it is open, a revocation (sent again with every report, like a lease whose grant was revoked).
func (m *module) unaccountedLease(ctx context.Context, u *upCtx, r leaseReport, closed bool, prev string) {
	if prev == "" {
		m.eventLease(ctx, u.DeviceID, u.ClientID, 0, r.LeaseID, "lease.unaccounted", brokerActor, map[string]any{"lease_id": r.LeaseID,
			"kind": r.Kind, "route": r.Route, "grant_id": r.GrantID, "local_id": r.LocalID})
	}
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:lease-unaccounted:" + r.LeaseID, Kind: "jit", Severity: "major",
		Title: "Admin access with no approval on record",
		Message: fmt.Sprintf("The device reported admin access lease %s, but no request, grant, or Technician Mode session on the server "+
			"accounts for it. Check the device's Admin access tab and its module version.", r.LeaseID),
		Notify: true, Data: map[string]any{"lease_id": r.LeaseID}})
	if closed {
		return
	}
	reason := "no approval on record"
	_, _ = m.a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = coalesce(revoke_requested_at, now()), revoke_reason = $3,
		revoke_urgent = true, updated_at = now() where device_id = $1 and lease_uid = $2`, u.DeviceID, r.LeaseID, reason)
	m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": r.LeaseID, "reason": reason, "urgent": true})
}

// spendByLease records that the device used a grant (a lease started from it, or on the native route a sign-in
// seen): the decision is spent and the grant marked consumed. spend says whether that use spends a decision whose
// reservation the grant still holds (the managed routes' lease; on the native route the signed grant_state does). A
// grant that no longer holds the reservation spends the decision whatever spend says (useProvenTx).
func (m *module) spendByLease(ctx context.Context, u *upCtx, requestID, decisionID int64, grantID string, spend bool) (*decisionEnd, error) {
	var de *decisionEnd
	var use provenUse
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, u.DeviceID); err != nil {
			return err
		}
		if spend {
			if _, err := tx.Exec(ctx, `update jit_grants set state = 'consumed', redeemed_at = coalesce(redeemed_at, now())
				where id = $1::uuid and state = 'issued'`, grantID); err != nil {
				return err
			}
		}
		var err error
		de, use, err = m.useProvenTx(ctx, tx, decisionID, grantID, spend)
		return err
	})
	if err != nil {
		return nil, err
	}
	m.afterUseProven(ctx, u, requestID, decisionID, grantID, use, "lease")
	return de, nil
}

// provenUse is what useProvenTx found: whether the use contradicts the slot, and the grants it took back.
type provenUse struct {
	contradicted bool
	revoked      []string
}

// useProvenTx records, inside the caller's transaction (broker row held), that the device used grantID (review L5).
// The grant that holds the decision's reservation spends it when spend is set. A grant that no longer holds it (its
// void freed the slot, or another grant holds it now) proves the approval ran although the device said otherwise:
// the decision is spent whatever spend says, so nothing runs on it again, and a grant now holding the slot is taken
// back. A decision that already ended is left as it is.
func (m *module) useProvenTx(ctx context.Context, tx pgx.Tx, decisionID int64, grantID string, spend bool) (*decisionEnd, provenUse, error) {
	var use provenUse
	var state, holder string
	if err := tx.QueryRow(ctx, `select coalesce(state, ''), coalesce(slot_grant_id::text, '') from jit_decisions where id = $1 for update`,
		decisionID).Scan(&state, &holder); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, use, nil
		}
		return nil, use, err
	}
	switch {
	case state == "reserved" && holder == grantID:
		if !spend {
			return nil, use, nil
		}
		de, err := m.endDecisionTx(ctx, tx, decisionID, "spent", "", "")
		return de, use, err
	case state == "reserved":
		rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where id = $1::text::uuid and state = 'issued' returning id::text`, holder)
		if err != nil {
			return nil, use, err
		}
		if use.revoked, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, use, err
		}
	case state != "redeemable":
		return nil, use, nil
	}
	use.contradicted = true
	de, err := m.endDecisionTx(ctx, tx, decisionID, "spent", "grant_reused", "")
	return de, use, err
}

// afterUseProven tells the device and the technicians what useProvenTx found: the grants it took back are revoked,
// and a use that contradicts the slot is an event and a major alert.
func (m *module) afterUseProven(ctx context.Context, u *upCtx, requestID, decisionID int64, grantID string, use provenUse, how string) {
	for _, id := range use.revoked {
		m.send(u.DeviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": "the approval was already used", "urgent": true})
	}
	if !use.contradicted {
		return
	}
	m.event(ctx, u.DeviceID, u.ClientID, requestID, "grant.used_out_of_turn", systemActor, map[string]any{"grant_id": grantID,
		"decision_id": decisionID, "proof": how, "revoked": use.revoked})
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:grant-reuse:" + grantID, Kind: "jit", Severity: "major",
		Title: "An admin access grant was used after the device gave it up",
		Message: fmt.Sprintf("The device reported grant %s void or no longer holding its approval, then used it (%s). The approval is "+
			"spent so nothing else runs on it. Check the device's Admin access tab.", grantID, how),
		Notify: true, Data: map[string]any{"grant_id": grantID, "decision_id": decisionID, "proof": how}})
}

// nativeUsed says whether a native exchange shows the credential was used: a sign-in seen, work started, or a
// release Windows most likely used (section 11.4).
func nativeUsed(x *wire.ExchangeReport) bool {
	return x != nil && slices.Contains([]wire.ExchangeState{wire.ExchangeAuthenticated, wire.ExchangeStarted, wire.ExchangeUnconfirmed}, x.State)
}

// exchangeGoesBack says whether a report takes back what the device already said about a native lease's credential: a
// use once seen stays seen, and a released credential was never only prepared. The broker's journal allows neither, and
// a grant's void frees its slot only while the stored exchange shows no use (onGrantState). The upsert in onLease keeps
// the stored exchange by the same rule.
func exchangeGoesBack(from, to wire.ExchangeState) bool {
	return (nativeUsed(&wire.ExchangeReport{State: from}) && !nativeUsed(&wire.ExchangeReport{State: to})) ||
		(from == wire.ExchangeReleased && to == wire.ExchangePrepared)
}

// disposalAlert keeps jit:disposal:<uid> in step with a lease's disposal: none while it is not required, complete, or
// just started; minor while it is retrying or has been open for an hour; major once a technician has to intervene or
// it has been open for 7 days.
func (m *module) disposalAlert(ctx context.Context, deviceID int64, leaseUID, state string, since *time.Time) {
	key := "jit:disposal:" + leaseUID
	age := time.Duration(0)
	if since != nil {
		age = time.Since(*since)
	}
	sev := ""
	switch state {
	case "intervention":
		sev = "major"
	case "pending", "retrying":
		switch {
		case age > 7*24*time.Hour:
			sev = "major"
		case state == "retrying" || age > time.Hour:
			sev = "minor"
		}
	case "complete", "not_required":
		m.resolveAlert(ctx, deviceID, key, "Disposal finished")
		return
	}
	if sev == "" {
		return
	}
	m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: key, Kind: "jit", Severity: sev, Title: "Admin access disposal backlog",
		Message: fmt.Sprintf("What lease %s left behind (temporary account, profile, staging folder, or lease task) is not removed yet (%s). "+
			"Access is reported separately; this is maintenance.", leaseUID, state), Notify: sev == "major", Data: map[string]any{"lease_id": leaseUID}})
}

// nativeOutcome records what became of a native release (section 11.5): each final exchange state is an event. A
// first process that is not the file the broker held is nativeMismatch's.
func (m *module) nativeOutcome(ctx context.Context, u *upCtx, r leaseReport, requestID int64, prevExchange string) {
	ex := r.Exchange
	if string(ex.State) != prevExchange {
		code := map[wire.ExchangeState]string{wire.ExchangeFailed: "sign_in_failed", wire.ExchangeUnused: "credential_unused",
			wire.ExchangeDropped: "credential_dropped", wire.ExchangeUnconfirmed: "sign_in_unobserved"}[ex.State]
		data := map[string]any{"lease_id": r.LeaseID, "state": ex.State, "previous": nilIfEmpty(prevExchange), "attempt_id": r.AttemptID}
		if code != "" {
			data["reason_code"] = code
			m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, r.LeaseID, "native."+code, brokerActor, data)
			text := map[string]string{
				"sign_in_failed":     "Windows rejected the administrator credential released for request #%d.",
				"credential_unused":  "The administrator credential released for request #%d was not used.",
				"credential_dropped": "The administrator credential for request #%d was not handed to Windows; the approval can be used again.",
				"sign_in_unobserved": "Windows took the administrator credential for request #%d, but no sign-in was seen; the work may have run.",
			}[code]
			m.ticketNote(ctx, requestID, fmt.Sprintf(text, requestID))
		} else {
			m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, r.LeaseID, "native.exchange", brokerActor, data)
		}
	}
}

// nativeMismatchReported says whether a lease's workload reports a native mismatch: its first process was not the
// file the broker held (first_process.matches false), or the broker ended the work for that reason (reason_code
// native_mismatch, delegation item 76).
func nativeMismatchReported(w *wire.WorkloadReport) bool {
	if w == nil {
		return false
	}
	if fp := w.FirstProcess; fp != nil && fp.Matches != nil && !*fp.Matches {
		return true
	}
	return w.ReasonCode != nil && *w.ReasonCode == wire.ReasonCode("native_mismatch")
}

// nativeMismatchMessage is what the lease and the alert say after a native mismatch (section 11.5).
const nativeMismatchMessage = "A different program ran as administrator on this device before it was ended. Check the device."

// nativeMismatch acts on a native lease whose first process was not the file the broker held (section 11.5): the
// decision behind the lease is spent so no later prompt can use that approval, the device's native route is held,
// and a critical alert carries the path and SHA-256 of what ran. Everything is repeated on every report that says so,
// and each step is done once per lease (review V2): the spend and the hold are no-ops once done (a hold a technician
// cleared is not set again for the same lease), the alert is raised while no alert with its key exists, open or
// resolved, and the event and the ticket note are written while the lease has no native.mismatch event. A report
// the server took in but did not finish acting on is so completed when the device sends it again.
func (m *module) nativeMismatch(ctx context.Context, u *upCtx, r leaseReport, requestID int64) {
	var image, sum string
	var pid any
	if fp := r.Workload.FirstProcess; fp != nil {
		image, sum, pid = fp.Image, derefS(fp.SHA256), fp.PID
	}
	key := "jit:native-mismatch:" + r.LeaseID
	if r.GrantID != nil && isUUID(*r.GrantID) {
		if err := m.spendOnMismatch(ctx, u, requestID, *r.GrantID); err != nil {
			slog.Error("jit: the decision behind a native mismatch could not be spent", "device", u.DeviceID, "lease", r.LeaseID, "err", err)
		}
	}
	m.holdNativeRoute(ctx, u, requestID, r.LeaseID, derefS(r.GrantID), image, sum, key)
	data := map[string]any{"lease_id": r.LeaseID, "reason_code": "native_mismatch", "path": nilIfEmpty(image), "sha256": nilIfEmpty(sum),
		"pid": pid, "attempt_id": r.AttemptID, "grant_id": r.GrantID}
	if requestID > 0 {
		data["request_id"] = requestID
	}
	var alerted, recorded bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = $2),
			exists(select 1 from jit_events where device_id = $1 and lease_uid = $3 and kind = 'native.mismatch')`,
		u.DeviceID, key, r.LeaseID).Scan(&alerted, &recorded); err != nil {
		// Unknown: raise and record (an open alert with the key is not raised twice; a second event is better than none).
		alerted, recorded = false, false
	}
	if !alerted {
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: key, Kind: "jit", Severity: "critical", Title: "Admin access ran a different program",
			Message: nativeMismatchMessage, Notify: true, Data: data})
	}
	if !recorded {
		m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, r.LeaseID, "native.mismatch", brokerActor, data)
		m.ticketNote(ctx, requestID, fmt.Sprintf("Admin access request #%d: %s", requestID, nativeMismatchMessage))
	}
}

// spendOnMismatch spends the decision behind a mismatched native lease's grant (reason native_mismatch), whatever the
// device later says about the grant: no later prompt can use that approval. The lease's own grant is marked consumed
// (a program ran from it), and a grant of the decision that holds its slot now, other than the lease's own, is taken
// back. In the usual order the broker's grant_state consumed at release spent the decision before the first process
// ran, with no reason: the reason native_mismatch is then recorded on it (review V3).
func (m *module) spendOnMismatch(ctx context.Context, u *upCtx, requestID int64, grantID string) error {
	var de *decisionEnd
	var revoked []string
	var relabeled struct{ id, request int64 }
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, u.DeviceID); err != nil {
			return err
		}
		var decisionID *int64
		if err := tx.QueryRow(ctx, `select decision_id from jit_grants where id = $1::uuid and device_id = $2`, grantID, u.DeviceID).
			Scan(&decisionID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if decisionID == nil {
			return nil
		}
		if _, err := tx.Exec(ctx, `update jit_grants set state = 'consumed', redeemed_at = coalesce(redeemed_at, now())
			where id = $1::uuid and state = 'issued'`, grantID); err != nil {
			return err
		}
		var state, holder string
		if err := tx.QueryRow(ctx, `select coalesce(state, ''), coalesce(slot_grant_id::text, '') from jit_decisions where id = $1 for update`,
			*decisionID).Scan(&state, &holder); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if state == "spent" {
			var rid *int64
			err := tx.QueryRow(ctx, `update jit_decisions set reason_code = 'native_mismatch' where id = $1 and state = 'spent' and reason_code is null
				returning request_id`, *decisionID).Scan(&rid)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err == nil {
				relabeled.id, relabeled.request = *decisionID, deref(rid)
			}
			return err
		}
		if state == "reserved" && holder != "" && holder != grantID {
			rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where id = $1::text::uuid and state = 'issued' returning id::text`, holder)
			if err != nil {
				return err
			}
			if revoked, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				return err
			}
		}
		var err error
		de, err = m.endDecisionTx(ctx, tx, *decisionID, "spent", "native_mismatch", "")
		return err
	})
	if err != nil {
		return err
	}
	if relabeled.id > 0 {
		// The device already knows the decision is spent; only the record changes.
		m.event(ctx, u.DeviceID, u.ClientID, relabeled.request, "decision.spent", systemActor,
			map[string]any{"decision_id": relabeled.id, "reason_code": "native_mismatch", "reason_recorded_after_spend": true})
	}
	for _, id := range revoked {
		m.send(u.DeviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": "the approval is spent after a mismatch", "urgent": true})
	}
	m.reportEnd(ctx, de, systemActor)
	return nil
}

// leaseUpdateRequired answers a lease report from a broker that did not register with proto 2 (D31). Such a broker
// is issued nothing, so no lease it reports is accounted for: the report is recorded as an event and not stored, and a
// lease still open is revoked (the broker was sent halt too).
func (m *module) leaseUpdateRequired(ctx context.Context, u *upCtx) error {
	var body struct {
		LeaseID string `json:"lease_id"`
		State   string `json:"state"`
	}
	_ = json.Unmarshal(u.Env.Body, &body)
	id, state := clip(body.LeaseID, 64), clip(body.State, 32)
	m.event(ctx, u.DeviceID, u.ClientID, 0, "lease.update_required", brokerActor, map[string]any{"lease_id": id, "state": state})
	switch state {
	case "starting", "active", "closing":
		if localIDRe.MatchString(id) {
			m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": id, "reason": userText("update_required"), "urgent": true})
		}
	}
	return nil // acknowledged: resending the same envelope cannot help
}

// onLeaseNoRecord closes an open lease the device says it has no record of (its journal was lost, for example by an
// uninstall). Only a lease of this device that the server asked to end, and that is not access_closed, may be closed
// this way (an unverified closure the server asked to settle again included), and only as unverified: the device
// cannot say whether access was removed, so the lease keeps no_record and a technician is warned once. It is not a
// closure failure of that lease, so no per-lease alert is raised.
func (m *module) onLeaseNoRecord(ctx context.Context, u *upCtx, r leaseReport) error {
	if !localIDRe.MatchString(r.LeaseID) {
		return nil
	}
	o := map[string]any{"verified": false, "no_record": true}
	if len(r.Details) > 0 {
		sanitizeLease(&r)
		o["details"] = r.Details
	}
	outcome, _ := json.Marshal(o)
	var id, clientID int64
	var requestID, techmodeID *int64
	var kind, prev string
	err := m.a.DB.QueryRow(ctx, `with old as (select id, state from jit_leases where device_id = $1 and lease_uid = $2
				and state <> 'access_closed' and not coalesce(outcome->'no_record' = 'true'::jsonb, false) and revoke_requested_at is not null
			for update)
		update jit_leases l set state = 'closure_unverified', closed_at = coalesce(l.closed_at, now()), verified = false,
			outcome = $3::text::jsonb, disposal_state = 'intervention', disposal_since = coalesce(l.disposal_since, now()), updated_at = now()
		from old where l.id = old.id
		returning l.id, l.client_id, l.request_id, l.techmode_id, l.kind, old.state`, u.DeviceID, r.LeaseID, string(outcome)).
		Scan(&id, &clientID, &requestID, &techmodeID, &kind, &prev)
	if errors.Is(err, pgx.ErrNoRows) {
		slog.Warn("jit lease report refused: no_record form for a lease that is closed, settled, not revoked, or not this device's", "device", u.DeviceID,
			"lease", r.LeaseID)
		return nil
	}
	if err != nil {
		return err
	}
	m.eventLease(ctx, u.DeviceID, clientID, deref(requestID), r.LeaseID, "lease.closure_unverified", brokerActor, map[string]any{"lease_id": r.LeaseID,
		"kind": kind, "verified": false, "no_record": true, "previous_state": prev})
	if requestID != nil {
		m.ticketNote(ctx, *requestID, fmt.Sprintf("Admin access for request #%d was closed without verified closure: the device has no record of the lease.", *requestID))
	}
	if techmodeID != nil {
		_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = coalesce(ended_at, now()),
			end_reason = coalesce(end_reason, 'the device has no record of it') where id = $1`, *techmodeID)
		m.closeEndedTechmode(ctx, u.DeviceID)
	}
	var device string
	_ = m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname) from devices where id = $1`, u.DeviceID).Scan(&device)
	summary := fmt.Sprintf("Lease %s on %s closed as unverified: the device has no record of it", r.LeaseID, nonEmpty(device, "a device"))
	m.a.AuditAs(ctx, 0, "", "jit.lease_no_record", "jit_lease", fmt.Sprint(id), summary)
	link := fmt.Sprintf("/c/%d/jit/leases", clientID)
	if requestID != nil {
		link = fmt.Sprintf("/c/%d/jit/requests/%d", clientID, *requestID)
	}
	m.resolveAlert(ctx, u.DeviceID, staleAlertKey(r.LeaseID), "The lease was closed without a device record")
	m.resolveStaleLocalCap(ctx, u.DeviceID) // a lease under a taken-back local approval may have ended (review W1T3d4c3-N2)
	m.notify(Notice{Severity: "warning", Title: "Admin access lease closed without a device record",
		Message: fmt.Sprintf("%s reported that it has no record of admin access lease %s (its journal was probably removed). "+
			"The lease is closed as unverified; check the device for a leftover temporary administrator.", nonEmpty(device, "A device"), r.LeaseID),
		Device: device, ClientID: clientID, DeviceID: u.DeviceID, Link: link})
	return nil
}

func staleAlertKey(leaseUID string) string { return "jit:lease-revoked:" + leaseUID }

// revokeStale asks the device again to end a lease whose grant was revoked, whose Technician Mode lease ended, or whose
// local approval the server took back (reason says which). The event is recorded once, when the server first asks. A
// report that shows the lease in use after the broker held the revoke for revokeHeldFor raises the alert at once; the
// worker pass (revokedInUse) raises it for a lease the broker keeps in use without reporting again.
//
// Inside the closure grace of a non-urgent end (grace, from closureGrace; review W5GR2-L1) the device is closing the
// lease on its own time: nothing is sent, the revoke is not made urgent, and no alert is raised. The take-back is still
// recorded, not urgent and dated when the grace began, so the grace cannot restart from it and the worker pass and the
// connect resends cover the lease after it; the next report after the grace is answered as before.
func (m *module) revokeStale(ctx context.Context, u *upCtx, leaseRow, requestID int64, r leaseReport, reason string, grace *time.Time) {
	leaseUID := r.LeaseID
	var requestedAt time.Time
	first, wasUrgent := true, true
	if err := m.a.DB.QueryRow(ctx, `with o as (select revoke_requested_at is null fresh, revoke_urgent was from jit_leases where id = $1)
		update jit_leases set revoke_requested_at = coalesce(revoke_requested_at, $3::timestamptz, now()),
			revoke_reason = coalesce(revoke_reason, $2), revoke_urgent = revoke_urgent or $3::timestamptz is null, updated_at = now()
		where id = $1 returning revoke_requested_at, (select fresh from o), (select was from o)`, leaseRow, reason, grace).
		Scan(&requestedAt, &first, &wasUrgent); err != nil {
		slog.Warn("jit revoke a lease in use after revocation", "device", u.DeviceID, "lease", leaseUID, "err", err)
	}
	if grace != nil {
		if first {
			m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, leaseUID, "lease.revoke_requested", systemActor, map[string]any{"lease_id": leaseUID,
				"reason": reason, "urgent": false, "delivered": false, "closure_grace": true})
		}
		return
	}
	delivered := m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": leaseUID, "reason": reason, "urgent": true})
	if first {
		m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, leaseUID, "lease.revoke_requested", systemActor, map[string]any{"lease_id": leaseUID,
			"reason": reason, "urgent": true, "delivered": delivered})
	} else if !wasUrgent {
		// The first report after a closure grace, or after a non-urgent revoke: the server now asks urgently, once on the
		// timeline (review W1GR-N2).
		m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, leaseUID, "lease.revoke_requested", systemActor, map[string]any{"lease_id": leaseUID,
			"reason": reason, "urgent": true, "escalated": true, "delivered": delivered})
	}
	// Use after the revocation, by the server's clock only (review W1T3d4c-L1, N1, W1T3d4c3-L1, L2): the device's agent
	// has been there for revokeHeldFor since the first ask, over all its connections (the report arrives now). The report
	// that made the server ask never counts (the ask is now), and nor does one read while the broker is still catching
	// up after a reconnect (review W1T3d4c3-N1): its close may be further back in the queue. That waits at most
	// catchUpMaxDelay for one lease in all (alertHeld, review W1AT-L1).
	if first || (r.State != wire.LeaseStarting && r.State != wire.LeaseActive) || !m.revokeHeld(u.DeviceID, requestedAt) ||
		m.alertHeld(u.DeviceID, leaseUID, time.Now()) {
		return
	}
	m.raiseRevokedInUse(ctx, u.DeviceID, leaseUID, reason)
}

// closureGraceHold is how long after a non-urgent end a lease may still be reported in use without counting as use after
// the revocation (review W5GR2-L1): the longest closure grace a device applies (closure_grace_s, at most 60 seconds,
// config.go) and 30 seconds for its close to reach the server.
const closureGraceHold = 90 * time.Second

// The closure grace must end before a lease counts as kept in use (revokeHeldFor), or the worker pass would make a
// revoke urgent inside the grace (review W1GR-N3, W1AT-N3): the build fails if it does not.
const _ = uint64(revokeHeldFor - closureGraceHold - 1)

// closureGrace returns when the server took a lease reported in use back, if that was a non-urgent end less than
// closureGraceHold ago (review W5GR2-L1), by the server's clock; nil otherwise. The ends that count: the lease's own
// revoke, and the end of its Technician Mode lease (its own, or the one its grant was issued under), from its deadline
// when it expired (its time was up, or the device closed it for lost presence and reported the earlier deadline: the
// lease's hard end is that deadline plus the grace) or from the Technician Mode lease's own revoke. The earliest such
// end starts the grace. A Technician Mode lease ended by a move to another client (device_client_changed) counts from
// the move, as the move's revokes are not urgent (review W1P3-N1). Any urgent one (the lease's own revoke marked
// urgent, a Technician Mode lease revoked urgently, even after its deadline (review W1GR-N1), or one ended any other
// way) means no grace. A non-urgent revoke still ends the Technician Mode row at once, and the row still ends at its
// reported deadline, so nothing more is issued under it; only the device's time to close what runs is kept. When a
// Technician Mode lease closes, its broker ends every launch under it (techmode::closed).
func (m *module) closureGrace(ctx context.Context, leaseRow int64, techmodeID, grantTechmode *int64) *time.Time {
	var from *time.Time
	var in bool
	err := m.a.DB.QueryRow(ctx, `with own as (select revoke_requested_at r, revoke_urgent u from jit_leases where id = $1),
		tm as (select case when tl.revoke_urgent then null
				when t.end_reason in ('expired', $5) then least(t.ended_at, t.deadline)
				when tl.revoke_requested_at is not null then tl.revoke_requested_at end r
			from jit_techmode_leases t left join jit_leases tl on tl.device_id = t.device_id and tl.lease_uid = t.lease_uid
			where t.id in ($2, $3) and t.state = 'ended'),
		b as (select least((select r from own), (select min(r) from tm)) f,
			coalesce((select u from own), true) or exists(select 1 from tm where r is null) urgent)
		select f, coalesce(not urgent and f > now() - make_interval(secs => $4::float8), false) from b`,
		leaseRow, techmodeID, grantTechmode, closureGraceHold.Seconds(), clientChangedReason).Scan(&from, &in)
	if err != nil {
		slog.Warn("jit closure grace of a lease", "lease", leaseRow, "err", err)
		return nil
	}
	if !in {
		return nil
	}
	return from
}

// maxStaleLocalLeases bounds the leases one device keeps open under local approvals the server took back (review
// W1T3d3-L2). A local approval is one program run, and a working broker ends a lease within seconds of the request's
// revoke, so 16 open at once is a broker that does not end them. Each recorded one is revoked again at every connect:
// 16 stay far inside the 256-frame send buffer next to the capped resends (resendQueue).
const maxStaleLocalLeases = 16

// staleLocalOpenSQL counts device $1's leases open under local approvals the server took back.
const staleLocalOpenSQL = `select count(*) from jit_leases l join jit_requests q on q.id = l.request_id where l.device_id = $1
	and l.grant_id is null and l.state in ('starting', 'active', 'closing') and l.revoke_requested_at is not null
	and 'local_decision_revoked' = any(q.flags)`

// maxUnaccountedLeasesPerDay and maxOpenLeases bound the lease rows one device can add (review B-24). A working broker
// reports no unaccounted lease at all, and a device runs a handful of leases at once.
const (
	maxUnaccountedLeasesPerDay = 32
	maxOpenLeases              = 128
)

// leaseCapAlertKey is the one alert a device gets for passing either lease bound.
const leaseCapAlertKey = "jit:lease-cap"

// leaseCapReached reports whether a report of a lease the server has not stored yet passes the device's bounds; if so
// it asks an open lease to end and raises the device's one alert.
func (m *module) leaseCapReached(ctx context.Context, u *upCtx, r leaseReport, unaccounted bool) (bool, error) {
	open := r.State != wire.LeaseAccessClosed && r.State != wire.LeaseClosureUnverified
	if !unaccounted && !open {
		return false, nil
	}
	var known bool
	var recent, openNow int
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_leases where device_id = $1 and lease_uid = $2),
			(select count(*) from jit_leases where device_id = $1 and grant_id is null and request_id is null and techmode_id is null
				and created_at > now() - interval '1 day'),
			(select count(*) from jit_leases where device_id = $1 and state in ('starting', 'active', 'closing'))`,
		u.DeviceID, r.LeaseID).Scan(&known, &recent, &openNow); err != nil {
		return false, err
	}
	if known || !(unaccounted && recent >= maxUnaccountedLeasesPerDay || open && openNow >= maxOpenLeases) {
		return false, nil
	}
	if open {
		m.send(u.DeviceID, "revoke", map[string]any{"scope": "lease", "id": r.LeaseID, "reason": "too many leases on this device", "urgent": true})
	}
	m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: leaseCapAlertKey, Kind: "jit", Severity: "major",
		Title: "Admin access reports more leases than the server records",
		Message: fmt.Sprintf("The device reported more than %d leases open at once, or more than %d in a day that no approval accounts for. "+
			"Further ones are told to end and are not recorded. Check the device's Admin access tab.", maxOpenLeases, maxUnaccountedLeasesPerDay),
		Notify: true})
	return true, nil
}

// localTakenBack is the revoke reason of a lease under a local approval the server took back.
const localTakenBack = "the server took back the local approval it started from"

// staleLocalCapAlertKey is the one alert a device gets for passing maxStaleLocalLeases: a fixed key, so at most one.
const staleLocalCapAlertKey = "jit:stale-local-leases"

func accountStateOf(r leaseReport) string {
	if r.Account == nil {
		return "none"
	}
	return r.Account.State
}

// resendGrants sends again, after a reconnect, every grant of a device that can still be redeemed and whose fate the
// broker has not reported. The broker refuses grants it already consumed or journaled void.
func (m *module) resendGrants(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select key_id, statement, signature from jit_grants where device_id = $1 and state = 'issued'
		and fate is null and redeem_by > now()`, deviceID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var keyID string
		var st, sig []byte
		if rows.Scan(&keyID, &st, &sig) != nil {
			return
		}
		m.send(deviceID, "grant", map[string]any{"signed": Signed{KeyID: keyID, Statement: base64.StdEncoding.EncodeToString(st),
			Signature: base64.StdEncoding.EncodeToString(sig)}})
	}
}
