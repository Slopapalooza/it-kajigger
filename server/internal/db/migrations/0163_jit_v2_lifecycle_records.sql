-- JIT v2 (WS1 review L8): records migration 0160 left misleading. 0160 gave every contract 1 approval a decision
-- whose created_at, approved_at and ended_at are the same moment; no decision written by the server since has that
-- shape with a revoked or expired state and the request still approved, so the rows below are 0160's own.

-- An approval 0160 ended because its grant could no longer be redeemed (neither redeemed nor expired) was taken back
-- by the update, not by policy.
update jit_decisions set reason_code = 'update_required'
    where kind in ('request', 'techmode_launch') and state = 'revoked' and reason_code = 'policy_denied'
      and ended_at = created_at and approved_at = created_at;

-- A request 0160 left "approved" although none of its decisions can run or ran: canceled with update_required, or
-- expired when its grant had expired before the update.
update jit_requests r set
        state = case when exists (select 1 from jit_decisions d where d.request_id = r.id and d.state = 'expired') then 'expired'
            else 'canceled' end,
        reason_code = case when exists (select 1 from jit_decisions d where d.request_id = r.id and d.state = 'expired')
            then 'approval_expired' else 'update_required' end,
        user_message = case when exists (select 1 from jit_decisions d where d.request_id = r.id and d.state = 'expired')
            then 'The approval can no longer be used. Please ask again.'
            else 'The admin access module on this device needs an update. Please contact your IT support team.' end,
        version = version + 1, updated_at = now()
    where r.state = 'approved'
      and not exists (select 1 from jit_decisions d where d.request_id = r.id and d.state in ('redeemable', 'reserved', 'spent'))
      and exists (select 1 from jit_decisions d where d.request_id = r.id and d.state in ('revoked', 'expired')
          and d.ended_at = d.created_at and d.approved_at = d.created_at);
