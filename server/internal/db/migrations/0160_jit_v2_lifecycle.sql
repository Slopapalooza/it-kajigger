-- JIT design v2, server lifecycle (WS1): contract 2's request, decision, attempt, grant, and lease records
-- (docs/jit-admin.md D23, D25, D27, D31, sections 5.2 and 11; docs/api/jit.md "Contract 2").
--
-- A decision is now separate from its grant: approving records a redeemable decision with one slot, and a grant is
-- issued only for an attempt the device sends, at most one unanswered grant per slot. Records written under
-- contract 1 are mapped to the contract 2 names below and keep everything else.

-- The contract a broker speaks (D31). A broker that does not register with proto 2 gets no grants.
alter table jit_brokers add column if not exists proto integer not null default 1;

-- ---------------------------------------------------------------- requests

alter table jit_requests add column if not exists route text;
alter table jit_requests add column if not exists manifest_version integer not null default 1;
-- The case revision (a denied case reopened as a linked revision, design v2 10.4, is deferred; every case is 1).
alter table jit_requests add column if not exists revision integer not null default 1;
-- Native route (D27): prompt, evidence class, class reason, observation, host facts, requester basis, initiator,
-- sent_by_user. observation.arguments.exact is shown only to jit.security, as the evidence's is.
alter table jit_requests add column if not exists native jsonb;
alter table jit_requests add column if not exists evidence_class text
    check (evidence_class is null or evidence_class in ('identified', 'displayed', 'unidentified'));

update jit_requests set route = case
        when kind = 'task' then 'fixed_task'
        when kind = 'techmode_launch' and sha256 = '' and item_id is not null then 'fixed_task'
        else 'managed_launch' end
    where route is null;
alter table jit_requests alter column route set not null;
alter table jit_requests add constraint jit_requests_route_check
    check (route in ('fixed_task', 'managed_launch', 'native_uac', 'technician_login'));

-- Contract 2 request states: the execution states move to attempts and leases. An approval that ran (or may still
-- run) is "approved"; one the server took back is "canceled"; a contract 1 failure is "canceled" flagged "failed".
alter table jit_requests drop constraint if exists jit_requests_state_check;
update jit_requests set state = 'approved'
    where state in ('authorized', 'starting', 'active', 'closing', 'closed', 'cleanup_pending');
update jit_requests set state = 'canceled', flags = array(select distinct unnest(array_append(flags, 'failed')))
    where state = 'failed';
update jit_requests set state = 'canceled' where state = 'revoked';
alter table jit_requests add constraint jit_requests_state_check check (state in ('captured', 'evaluating', 'awaiting_approval',
    'awaiting_confirmation', 'approved', 'denied', 'canceled', 'superseded', 'expired'));
create index if not exists jit_requests_fingerprint_idx on jit_requests (fingerprint, state);
-- Where a request started: a native prompt's tile is the elevation provider; a hand-off from a closed prompt is the
-- session UI. Both are set by the server.
alter table jit_requests drop constraint if exists jit_requests_source_check;
alter table jit_requests add constraint jit_requests_source_check check (source is null or source in ('context_menu', 'session_ui',
    'techmode_palette', 'portal', 'catalog', 'credential_provider', 'elevation_provider'));

-- ---------------------------------------------------------------- decisions

-- state is set for decisions that approve a request (kinds request and techmode_launch): redeemable until
-- redeem_until, reserved while the grant slot_grant_id holds the slot, then spent, expired, or revoked. Other
-- decisions (denials, Technician Mode, sign-ins, renewals) have no slot and leave it null.
alter table jit_decisions add column if not exists state text
    check (state is null or state in ('redeemable', 'reserved', 'spent', 'expired', 'revoked'));
alter table jit_decisions add column if not exists approved_at timestamptz;
alter table jit_decisions add column if not exists redeem_until timestamptz;
alter table jit_decisions add column if not exists slot_id uuid;
alter table jit_decisions add column if not exists route text;
alter table jit_decisions add column if not exists slot_grant_id uuid;   -- the grant holding the slot's reservation
alter table jit_decisions add column if not exists reason_code text;      -- why it ended (approval_expired, ...)
alter table jit_decisions add column if not exists ended_at timestamptz;
-- What the approver was told about a native prompt's continuation (section 11.4): the grant carries it.
alter table jit_decisions add column if not exists continuation text
    check (continuation is null or continuation in ('user_yes', 'auto'));
-- A Technician Mode launch chosen in the portal (launch_intent): the attempt answering it must name this intent.
alter table jit_decisions add column if not exists intent_id uuid;
create unique index if not exists jit_decisions_slot_uq on jit_decisions (slot_id) where slot_id is not null;
create index if not exists jit_decisions_open_idx on jit_decisions (state, redeem_until) where state in ('redeemable', 'reserved');

update jit_decisions d set route = r.route from jit_requests r where r.id = d.request_id and d.route is null;
update jit_decisions d set
        approved_at = d.created_at,
        slot_id = gen_random_uuid(),
        redeem_until = coalesce((select max(g.redeem_by) from jit_grants g where g.decision_id = d.id), d.created_at + interval '5 minutes'),
        state = case
            when exists (select 1 from jit_grants g where g.decision_id = d.id and g.state = 'redeemed') then 'spent'
            when exists (select 1 from jit_grants g where g.decision_id = d.id and g.state = 'expired') then 'expired'
            else 'revoked' end,
        reason_code = case
            when exists (select 1 from jit_grants g where g.decision_id = d.id and g.state = 'redeemed') then null
            when exists (select 1 from jit_grants g where g.decision_id = d.id and g.state = 'expired') then 'approval_expired'
            else 'policy_denied' end,
        ended_at = d.created_at
    where d.kind in ('request', 'techmode_launch') and d.action in ('approve', 'auto_approve', 'user_confirm') and d.state is null;

-- ---------------------------------------------------------------- grants

-- One decision may now have several grants over time (a grant reported void frees the slot for another attempt);
-- at most one unanswered grant holds a slot.
alter table jit_grants drop constraint if exists jit_grants_decision_id_key;
create index if not exists jit_grants_decision_idx on jit_grants (decision_id);
alter table jit_grants add column if not exists v integer not null default 1;             -- grant statement version
alter table jit_grants add column if not exists attempt_id text;
alter table jit_grants add column if not exists slot_id uuid;
alter table jit_grants add column if not exists route text;
-- The broker's answer (grant_state): the first one is final.
alter table jit_grants add column if not exists fate text check (fate is null or fate in ('consumed', 'void'));
alter table jit_grants add column if not exists fate_reason text;
alter table jit_grants add column if not exists fate_at timestamptz;
alter table jit_grants add column if not exists queried_at timestamptz;                    -- last grant_query sent

alter table jit_grants drop constraint if exists jit_grants_state_check;
alter table jit_grants drop constraint if exists jit_grants_type_check;
-- A contract 1 grant still waiting is never redeemable by a contract 2 broker (another signature domain).
update jit_grants set state = case state when 'redeemed' then 'consumed' when 'revoked' then 'invalidated'
    when 'issued' then 'invalidated' else state end;
alter table jit_grants add constraint jit_grants_state_check check (state in ('issued', 'consumed', 'invalidated', 'expired'));
alter table jit_grants add constraint jit_grants_type_check
    check (type in ('launch', 'task', 'login', 'unlock', 'techmode', 'renewal', 'native_release'));
create unique index if not exists jit_grants_slot_issued_uq on jit_grants (slot_id) where state = 'issued' and slot_id is not null;
create index if not exists jit_grants_attempt_idx on jit_grants (device_id, attempt_id) where attempt_id is not null;
drop index if exists jit_grants_issued_idx;
create index if not exists jit_grants_open_idx on jit_grants (redeem_by) where state = 'issued' and fate is null;

-- ---------------------------------------------------------------- attempts (D23, D27)

-- One Run now attempt, one launch_intent answer, or one native prompt's attempt. Native attempts arrive first as
-- native_attempt (every verified prompt, also those that end without a request) and are linked to the request that
-- names them.
create table if not exists jit_attempts (
    id              bigint generated always as identity primary key,
    attempt_id      text not null,
    -- Like decisions and grants, attempts outlive the device and client they were about (no cascade deletes).
    device_id       bigint references devices(id) on delete set null,
    client_id       bigint references clients(id) on delete set null,
    request_id      bigint references jit_requests(id) on delete set null,
    decision_id     bigint references jit_decisions(id) on delete set null,
    local_id        text,
    route           text not null check (route in ('fixed_task', 'managed_launch', 'native_uac', 'technician_login')),
    slot_id         uuid,
    state           text not null check (state in ('observed', 'verified', 'waiting', 'ready', 'released', 'canceled',
                        'stale', 'expired')),
    manifest_digest text,
    requester_sid   text,
    logon_id        text,
    session_id      integer,
    intent_id       uuid,
    grant_id        uuid,                              -- the attempt's current grant
    lease_uid       text,
    prompt_id       text,                              -- native
    evidence_class  text check (evidence_class is null or evidence_class in ('identified', 'displayed', 'unidentified')),
    host            jsonb,
    observation     jsonb,
    preview         text,
    reason_code     text,
    message         text,
    created_at      timestamptz,                       -- the broker's times
    expires_at      timestamptz,
    received_at     timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    unique (device_id, attempt_id)
);
create index if not exists jit_attempts_request_idx on jit_attempts (request_id);
create index if not exists jit_attempts_decision_idx on jit_attempts (decision_id);

-- ---------------------------------------------------------------- leases (D25, D27)

alter table jit_leases add column if not exists route text;
alter table jit_leases add column if not exists attempt_id text;
alter table jit_leases add column if not exists logon_id text;
alter table jit_leases add column if not exists parent_lease text;
-- Access closure (the security outcome) and disposal (removing what is left) are reported and alerted separately.
alter table jit_leases add column if not exists access jsonb;
alter table jit_leases add column if not exists disposal_state text
    check (disposal_state is null or disposal_state in ('not_required', 'pending', 'retrying', 'complete', 'intervention'));
alter table jit_leases add column if not exists disposal jsonb;
alter table jit_leases add column if not exists disposal_since timestamptz;  -- when disposal became open
alter table jit_leases add column if not exists exchange jsonb;              -- native: credential exchange
alter table jit_leases add column if not exists workload jsonb;              -- native: what ran
alter table jit_leases add column if not exists details jsonb;

alter table jit_leases drop constraint if exists jit_leases_kind_check;
alter table jit_leases add constraint jit_leases_kind_check check (kind in ('app', 'task', 'login', 'techmode', 'native'));
alter table jit_leases drop constraint if exists jit_leases_state_check;
-- A contract 1 lease closed with verified cleanup closed access and disposed of everything; any other closed or
-- cleanup_pending lease is an unverified closure that a technician has to look at.
update jit_leases set disposal_state = case when state = 'closed' and verified is true then 'complete' else 'intervention' end,
        disposal_since = case when state = 'closed' and verified is true then null else coalesce(closed_at, updated_at) end
    where state in ('closed', 'cleanup_pending');
update jit_leases set state = case when state = 'closed' and verified is true then 'access_closed' else 'closure_unverified' end,
        closed_at = coalesce(closed_at, updated_at)
    where state in ('closed', 'cleanup_pending');
update jit_leases l set route = case l.kind when 'task' then 'fixed_task' when 'login' then 'technician_login' else 'managed_launch' end
    where route is null;
alter table jit_leases add constraint jit_leases_state_check
    check (state in ('starting', 'active', 'closing', 'access_closed', 'closure_unverified'));
create index if not exists jit_leases_disposal_idx on jit_leases (disposal_state) where disposal_state in ('pending', 'retrying', 'intervention');
