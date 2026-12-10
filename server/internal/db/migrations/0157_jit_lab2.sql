-- JIT admin lab pass 2 fixes (docs/api/jit.md).

-- Rule revisions approved or published before rules were bound to their catalog items' content (0155) have no binding,
-- which takes them out of force. They are marked here, once; the server binds each to its items' current content at
-- the next start and clears the mark. Revisions written later are never marked: a missing binding stays out of force.
alter table jit_rule_revisions add column if not exists item_hashes_backfill boolean not null default false;
update jit_rule_revisions set item_hashes_backfill = true
where item_hashes is null and state in ('approved', 'published')
    and case when jsonb_typeof(body->'match'->'item_ids') = 'array' then jsonb_array_length(body->'match'->'item_ids') > 0
        else false end;
create index if not exists jit_rule_revisions_backfill_idx on jit_rule_revisions (rule_id) where item_hashes_backfill;

-- A sign-in challenge the device gave up (the tile canceled it, asked for a new code, or closed) is "canceled", not
-- "failed": "failed" stays for challenges the server could not complete.
alter table jit_qr_challenges drop constraint if exists jit_qr_challenges_state_check;
alter table jit_qr_challenges add constraint jit_qr_challenges_state_check check (state in ('pending', 'approved', 'denied',
    'expired', 'failed', 'canceled', 'account_created', 'credential_released', 'signed_in'));
