//go:build integration

package jit

import (
	"context"
	"testing"
)

// TestIntegrationMigrationV2 checks what migration 0160 leaves on any database that holds contract 1 records: every
// record carries a contract 2 name, no contract 1 approval can be redeemed, and an unverified closure is never shown
// as closed.
func TestIntegrationMigrationV2(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	for _, c := range []struct{ what, sql string }{
		{"requests without a route", `select count(*) from jit_requests where route is null`},
		{"failed requests not canceled", `select count(*) from jit_requests where 'failed' = any(flags) and state <> 'canceled'`},
		// A local approval (the broker's own, from its signed policy) is a record of what already ran: spent or revoked
		// from the start, with no slot or redemption window, because nothing is ever issued for it.
		{"approvals without a decision state", `select count(*) from jit_decisions d where d.kind in ('request', 'techmode_launch')
			and d.action in ('approve', 'auto_approve', 'user_confirm') and (d.state is null or d.approved_at is null
				or ((d.slot_id is null or d.redeem_until is null) and not (d.state in ('spent', 'revoked') and exists(select 1 from jit_requests r
					where r.id = d.request_id and r.local_decision is not null and 'local_decision' = any(r.flags)))))`},
		{"decisions with a state that approve nothing", `select count(*) from jit_decisions where state is not null
			and (kind not in ('request', 'techmode_launch') or action not in ('approve', 'auto_approve', 'user_confirm'))`},
		{"contract 1 grants still redeemable", `select count(*) from jit_grants where v = 1 and state = 'issued'`},
		// A technician's approval is spent only by a grant the device consumed, or when its grant was never answered.
		{"spent approvals without a consumed grant", `select count(*) from jit_decisions d where d.state = 'spent' and d.actor_type = 'technician'
			and coalesce(d.reason_code, '') not in ('execution_unconfirmed', 'grant_reused')
			and not exists (select 1 from jit_grants g where g.decision_id = d.id and g.state = 'consumed')`},
		{"open decisions past their window", `select count(*) from jit_decisions where state in ('redeemable', 'reserved')
			and redeem_until < now() - interval '1 day'`},
		{"leases without a route", `select count(*) from jit_leases where route is null`},
		{"closed leases without disposal", `select count(*) from jit_leases where state in ('access_closed', 'closure_unverified') and disposal_state is null`},
		{"access_closed leases not verified", `select count(*) from jit_leases where state = 'access_closed' and verified is not true`},
		{"unverified closures without a close time", `select count(*) from jit_leases where state = 'closure_unverified' and closed_at is null`},
		{"slots held by two issued grants", `select count(*) from (select slot_id from jit_grants where state = 'issued' and slot_id is not null
			group by slot_id having count(*) > 1) x`},
		// Review L8 (migration 0163): a contract 1 approval the update ended is not shown as approved, and its reason
		// is the update, not policy.
		{"approved requests whose approvals the update ended", `select count(*) from jit_requests r where r.state = 'approved'
			and not exists (select 1 from jit_decisions d where d.request_id = r.id and d.state in ('redeemable', 'reserved', 'spent'))
			and exists (select 1 from jit_decisions d where d.request_id = r.id and d.state in ('revoked', 'expired')
				and d.ended_at = d.created_at and d.approved_at = d.created_at)`},
		{"approvals the update ended said to be policy", `select count(*) from jit_decisions where kind in ('request', 'techmode_launch')
			and state = 'revoked' and reason_code = 'policy_denied' and ended_at = created_at and approved_at = created_at`},
	} {
		var n int
		if err := a.DB.QueryRow(ctx, c.sql).Scan(&n); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if n != 0 {
			t.Errorf("%s: %d", c.what, n)
		}
	}
	var updated, requests int
	if err := a.DB.QueryRow(ctx, `select (select count(*) from jit_decisions where reason_code = 'update_required' and ended_at = created_at
		and approved_at = created_at), (select count(*) from jit_requests where reason_code = 'update_required' and state = 'canceled')`).
		Scan(&updated, &requests); err != nil {
		t.Fatal(err)
	}
	t.Logf("approvals the update ended: %d; requests canceled update_required: %d", updated, requests)
}
