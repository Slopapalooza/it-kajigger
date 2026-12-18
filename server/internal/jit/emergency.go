package jit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// POST /jit/emergency {action, client_id, device_id, technician_id, sha256, reason}
//
//   - halt / resume: stop or allow new elevation everywhere, for a client, or for a device (including offline rules).
//   - suspend_technician / resume_technician: refuse a technician's decisions and use, and revoke their access in use.
//   - block_digest: deny elevation of a program everywhere or for a client, deny its pending requests, and revoke
//     its leases.
func (m *module) emergency(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Action       string `json:"action"`
		ClientID     *int64 `json:"client_id"`
		DeviceID     *int64 `json:"device_id"`
		TechnicianID *int64 `json:"technician_id"`
		SHA256       string `json:"sha256"`
		Reason       string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Reason = clip(in.Reason, 1000)
	ctx := r.Context()
	u := auth.From(ctx)
	if in.Action != "halt" && m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access; you can only halt")
	}
	// Lifting a stop is for a person signed in to the portal; stopping stays open to API keys (D21, review A2-34).
	if in.Action == "resume" || in.Action == "resume_technician" {
		if err := humanTech(u, false); err != nil {
			return err
		}
	}
	switch in.Action {
	case "halt", "resume":
		return m.haltAction(w, r, u, in.Action == "halt", in.ClientID, in.DeviceID, in.Reason)
	case "suspend_technician", "resume_technician":
		if in.TechnicianID == nil {
			return httpx.BadRequest("technician_id is required")
		}
		if !u.AllClients && !u.IsAdmin() {
			return httpx.Forbidden("suspending a technician needs access to all clients")
		}
		return m.suspendAction(w, r, u, in.Action == "suspend_technician", *in.TechnicianID, in.Reason)
	case "block_digest":
		sum := strings.ToLower(strings.TrimSpace(in.SHA256))
		if !isSHA256(sum) {
			return httpx.BadRequest("sha256 must be a SHA-256 digest")
		}
		if err := canScope(u, in.ClientID); err != nil {
			return err
		}
		return m.blockDigest(w, r, u, sum, in.ClientID, in.Reason)
	}
	return httpx.BadRequest("action must be halt, resume, suspend_technician, resume_technician, or block_digest")
}

func (m *module) haltAction(w http.ResponseWriter, r *http.Request, u *auth.User, on bool, clientID, deviceID *int64, reason string) error {
	ctx := r.Context()
	scope, scopeID := "global", int64(0)
	var cid *int64
	switch {
	case deviceID != nil:
		var c int64
		if err := m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, *deviceID).Scan(&c); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("device")
			}
			return err
		}
		scope, scopeID, cid = "device", *deviceID, &c
	case clientID != nil:
		scope, scopeID, cid = "client", *clientID, clientID
	}
	if err := canScope(u, cid); err != nil {
		return err
	}
	if on {
		if _, err := m.a.DB.Exec(ctx, `insert into jit_halts(scope_type, scope_id, reason, created_by) values($1, $2, $3, $4)
			on conflict (scope_type, scope_id) where resumed_at is null do nothing`, scope, scopeID, reason, u.ID); err != nil {
			return err
		}
	} else {
		if _, err := m.a.DB.Exec(ctx, `update jit_halts set resumed_at = now(), resumed_by = $3 where scope_type = $1 and scope_id = $2 and resumed_at is null`,
			scope, scopeID, u.ID); err != nil {
			return err
		}
	}
	devices, err := m.devicesIn(ctx, scope, scopeID)
	if err != nil {
		return err
	}
	// The unsigned halt frame can only turn halt on at the broker; turning it off takes a newer signed policy with
	// halt: false. So every affected device gets a new policy revision now (the halt flag changes its content), and
	// devices that are offline get it when they next report.
	if _, err := m.a.DB.Exec(ctx, `update jit_brokers set `+markPolicySQL+` where device_id = any($1)`, devices); err != nil {
		return err
	}
	sent := 0
	for _, id := range devices {
		if on {
			m.expireIssuedGrants(ctx, id, "admin access halted")
			if m.send(id, "halt", map[string]any{"on": true}) {
				sent++
			}
		}
		if m.online(id) {
			m.syncPolicy(ctx, id, false)
			if !on {
				sent++
			}
		}
	}
	verb := map[bool]string{true: "halt", false: "resume"}[on]
	m.a.Audit(r, "jit."+verb, "jit_halt", fmt.Sprintf("%s:%d", scope, scopeID), deref(cid), fmt.Sprintf("Admin access %s (%s): %s", verb, scope, reason))
	m.event(ctx, deref(deviceID), deref(cid), 0, "emergency."+verb, techActor(u), map[string]any{"scope": scope, "scope_id": scopeID, "reason": reason,
		"devices": len(devices), "delivered": sent})
	httpx.OK(w, map[string]any{"action": verb, "scope_type": scope, "scope_id": scopeID, "devices": len(devices), "delivered": sent})
	return nil
}

// devicesIn lists the devices with a registered module in a scope.
func (m *module) devicesIn(ctx context.Context, scope string, scopeID int64) ([]int64, error) {
	rows, err := m.a.DB.Query(ctx, `select b.device_id from jit_brokers b join devices d on d.id = b.device_id
		where $1 = 'global' or ($1 = 'client' and d.client_id = $2) or ($1 = 'device' and d.id = $2)`, scope, scopeID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

func (m *module) suspendAction(w http.ResponseWriter, r *http.Request, u *auth.User, suspend bool, techID int64, reason string) error {
	ctx := r.Context()
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from users where id = $1`, techID).Scan(&name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("technician")
		}
		return err
	}
	revoked := 0
	if !suspend && techID == u.ID {
		return httpx.Forbidden("you cannot lift your own suspension")
	}
	if suspend {
		if techID == u.ID {
			return httpx.BadRequest("you cannot suspend yourself")
		}
		if _, err := m.a.DB.Exec(ctx, `insert into jit_technician_suspensions(user_id, reason, created_by) values($1, $2, $3)
			on conflict (user_id) where lifted_at is null do nothing`, techID, reason, u.ID); err != nil {
			return err
		}
		// Take back what they authorized that is still usable or in use. Grants and decisions outlive a deleted device
		// with no device (0153): one of those must not fail the take-back on the devices that remain.
		rows, err := m.a.DB.Query(ctx, `select distinct device_id from (
				select device_id from jit_grants where technician_id = $1 and state = 'issued'
				union select device_id from jit_decisions where actor_type = 'technician' and user_id = $1 and state in ('redeemable', 'reserved')
				union select device_id from jit_leases where technician_id = $1 and state in ('starting', 'active', 'closing')
				union select device_id from jit_techmode_leases where technician_id = $1 and state <> 'ended') x
			where device_id is not null`, techID)
		if err != nil {
			return err
		}
		devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, d := range devices {
			m.revokeGrants(ctx, d, 0, techID, "technician suspended")
		}
		if tr, err := m.a.DB.Query(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = 'technician suspended'
			where technician_id = $1 and state <> 'ended' returning device_id`, techID); err == nil {
			if tmDevices, err := pgx.CollectRows(tr, pgx.RowTo[int64]); err == nil {
				for _, d := range tmDevices {
					m.closeEndedTechmode(ctx, d)
				}
			}
		}
		_, _ = m.a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = now(), revoke_reason = 'technician suspended', revoke_urgent = true
			where technician_id = $1 and state in ('starting', 'active', 'closing')`, techID)
		for _, d := range devices {
			if m.send(d, "revoke", map[string]any{"scope": "technician", "id": techID, "reason": nonEmpty(reason, "technician suspended"), "urgent": true}) {
				revoked++
			}
		}
	} else {
		if _, err := m.a.DB.Exec(ctx, `update jit_technician_suspensions set lifted_at = now(), lifted_by = $2 where user_id = $1 and lifted_at is null`,
			techID, u.ID); err != nil {
			return err
		}
	}
	verb := map[bool]string{true: "suspend_technician", false: "resume_technician"}[suspend]
	m.a.Audit(r, "jit."+verb, "user", techID, 0, fmt.Sprintf("Admin access %s: %s (%s)", strings.ReplaceAll(verb, "_", " "), name, reason))
	m.event(ctx, 0, 0, 0, "emergency."+verb, techActor(u), map[string]any{"technician_id": techID, "reason": reason, "devices_notified": revoked})
	httpx.OK(w, map[string]any{"action": verb, "technician_id": techID, "devices_notified": revoked})
	return nil
}

func (m *module) blockDigest(w http.ResponseWriter, r *http.Request, u *auth.User, sum string, clientID *int64, reason string) error {
	ctx := r.Context()
	if _, err := m.a.DB.Exec(ctx, `insert into jit_blocked_digests(client_id, sha256, reason, created_by) values($1, $2, $3, $4)
		on conflict ((coalesce(client_id, 0)), sha256) do nothing`, clientID, sum, reason, u.ID); err != nil {
		return err
	}
	denied, leases := m.denyDigest(ctx, sum, clientID, "program blocked", true, false)
	m.a.Audit(r, "jit.block_digest", "jit_blocked_digest", sum, deref(clientID), "Blocked elevation of "+sum+": "+reason)
	m.event(ctx, 0, deref(clientID), 0, "emergency.block_digest", techActor(u), map[string]any{"sha256": sum, "reason": reason,
		"requests_denied": denied, "leases_revoked": leases})
	if err := m.markDirty(deref(clientID)); err != nil {
		return err
	}
	out := map[string]any{"action": "block_digest", "sha256": sum, "requests_denied": denied, "leases_revoked": leases}
	// A block is never refused for size (bundle_size.go), but it adds a hard deny to every bundle it covers: the answer
	// says when that leaves a client's policy too large to send (review W1T3-L2).
	if over := m.overLimit(ctx, deref(clientID)); len(over) > 0 {
		out["over_limit"] = over
		out["warning"] = fmt.Sprintf("The block is in force, but the admin access policy for %s may now be over the %s a device can "+
			"take (the check counts the widest policy any device there could get): any device whose policy is over gets it without "+
			"automatic rules, and grants are refused until it fits again.",
			strings.Join(over, ", "), mib(maxBundleBytes))
	}
	httpx.OK(w, out)
	return nil
}

// denyDigest takes back everything not yet finished for a digest (everywhere, or one client): pending and authorized
// requests are denied, their unredeemed grants revoked, and, when revokeLeases, running leases revoked urgently with an
// alert. reputation marks a VirusTotal detection: reason malware_detected, and devices whose jit.security exception
// names the digest are left alone.
func (m *module) denyDigest(ctx context.Context, sum string, clientID *int64, why string, revokeLeases, reputation bool) (int, int) {
	code, msg := "policy_denied", "This program has been blocked by your IT support team."
	if reputation {
		code, msg = "malware_detected", reputationDenyMessage
	}
	type row struct {
		id, device, client int64
		uid                string
	}
	collect := func(q string, args ...any) []row {
		rows, err := m.a.DB.Query(ctx, q, args...)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var x row
			if rows.Scan(&x.id, &x.device, &x.client, &x.uid) == nil {
				if !reputation || !m.repWaived(ctx, x.device, sum) {
					out = append(out, x)
				}
			}
		}
		return out
	}
	reqs := collect(`select id, device_id, client_id, '' from jit_requests where sha256 = $1 and ($2::bigint is null or client_id = $2)
		and state = any($3) and (state <> 'approved' or exists(select 1 from jit_decisions od where od.id = jit_requests.decision_id
			and od.state in ('redeemable', 'reserved')))`, sum, clientID, append(append([]string{}, pendingStates...), "approved"))
	for _, x := range reqs {
		tag, err := m.a.DB.Exec(ctx, `update jit_requests set state = 'denied', reason_code = $2, user_message = $3, version = version + 1,
			updated_at = now() where id = $1 and state = any($4) and (state <> 'approved' or exists(select 1 from jit_decisions od
				where od.id = jit_requests.decision_id and od.state in ('redeemable', 'reserved')))`, x.id, code, msg,
			append(append([]string{}, pendingStates...), "approved"))
		if err != nil || tag.RowsAffected() == 0 {
			continue
		}
		m.revokeGrants(ctx, x.device, x.id, 0, why)
		m.event(ctx, x.device, x.client, x.id, "request.denied_digest", systemActor, map[string]any{"sha256": sum, "reason": why})
		m.sendRequestState(ctx, x.id)
	}
	if !revokeLeases {
		return len(reqs), 0
	}
	leases := collect(`select l.id, l.device_id, l.client_id, l.lease_uid from jit_leases l join jit_requests q on q.id = l.request_id
		where q.sha256 = $1 and ($2::bigint is null or l.client_id = $2) and l.state in ('starting', 'active', 'closing')`, sum, clientID)
	for _, l := range leases {
		_, _ = m.a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = now(), revoke_reason = $2, revoke_urgent = true where id = $1`, l.id, why)
		m.send(l.device, "revoke", map[string]any{"scope": "lease", "id": l.uid, "reason": why, "urgent": true})
		m.event(ctx, l.device, l.client, 0, "lease.revoke_requested", systemActor, map[string]any{"lease_id": l.uid, "reason": why, "urgent": true})
		if reputation {
			m.raiseAlert(ctx, Alert{DeviceID: l.device, Key: "jit:reputation:" + sum[:16], Kind: "jit", Severity: "critical",
				Title: "Admin access revoked: program flagged as malicious",
				Message: fmt.Sprintf("VirusTotal now flags SHA-256 %s as malicious. The running admin access lease %s was revoked; check the device.",
					sum, l.uid), Notify: true, Data: map[string]any{"sha256": sum, "lease_id": l.uid}})
		}
	}
	return len(reqs), len(leases)
}

const reputationDenyMessage = "This program was flagged as malicious and cannot be run with administrator rights."

// repWaived reports whether a jit.security exception in force names this exact digest for the device's scope.
func (m *module) repWaived(ctx context.Context, deviceID int64, sum string) bool {
	d, err := m.loadDevice(ctx, deviceID)
	if err != nil {
		return false
	}
	rows, err := m.a.DB.Query(ctx, `select scope_type, scope_id from jit_exceptions where restriction = 'reputation_malicious'
		and $1 = any(sha256) and revoked_at is null and expires_at > now() and (client_id is null or client_id = $2)`, sum, d.ClientID)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var sid int64
		if rows.Scan(&st, &sid) == nil && d.inScope(st, sid) {
			return true
		}
	}
	return false
}
