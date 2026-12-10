-- JIT admin functional review fixes (docs/api/jit.md).

-- A local approval the server takes back, or an authorization whose grant the server revoked, ends as "revoked":
-- not a denial (nobody denied it) and not an expiry.
alter table jit_requests drop constraint if exists jit_requests_state_check;
alter table jit_requests add constraint jit_requests_state_check check (state in ('captured', 'evaluating', 'awaiting_approval',
    'awaiting_confirmation', 'authorized', 'starting', 'active', 'closing', 'closed', 'cleanup_pending',
    'denied', 'canceled', 'expired', 'superseded', 'failed', 'revoked'));

-- Revocations resent at reconnect keep their urgency.
alter table jit_leases add column if not exists revoke_urgent boolean not null default false;

-- The settings of the policy bundle the device acknowledged: grants never exceed them (a raised maximum the device
-- has not taken yet would make it refuse the grant).
alter table jit_brokers add column if not exists acked_settings jsonb;

-- Indexes for the expiry worker and request detail pages.
create index if not exists jit_grants_issued_idx on jit_grants (state, redeem_by) where state = 'issued';
create index if not exists jit_grants_request_idx on jit_grants (request_id);
create index if not exists jit_leases_request_idx on jit_leases (request_id);
create index if not exists jit_qr_challenges_open_idx on jit_qr_challenges (expires_at) where state in ('pending', 'approved');

-- Catalog items in shapes the broker no longer accepts (contract section 6 "Catalog allowed shapes") are disabled,
-- not rewritten: someone who knows what the item was for fixes it and turns it on again.
update jit_catalog_items set enabled = false, updated_at = now()
where enabled and (
    (kind = 'app' and coalesce(allowed->>'path', '') = '')
    or (adapter = 'software.install' and (allowed ? 'file_type' or allowed ? 'source_url' or jsonb_typeof(allowed->'arguments') = 'string'
        or coalesce(allowed->>'path', '') = '' or not (allowed ? 'type')))
    or (adapter = 'print.clear_queue' and jsonb_typeof(allowed->'printers') is distinct from 'array'));
