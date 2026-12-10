-- Just-in-time admin (docs/jit-admin.md, docs/api/jit.md).
--
-- Standard users ask for administrator rights for specific work; a technician or a published rule decides; the
-- endpoint's JIT broker enforces the result. The server keeps the authoritative request, decision, grant, and lease
-- records, signs grants and per-device policy bundles with its own keys, and keeps a hash-chained event trail.

-- The server's JIT policy and grant keys (D3). The private seed is sealed with the vault; only one active key per purpose.
create table jit_keys (
    id          bigint generated always as identity primary key,
    purpose     text not null check (purpose in ('policy', 'grant')),
    key_id      text not null unique,             -- first 16 hex characters of SHA-256 of the public key
    public_key  bytea not null check (length(public_key) = 32),
    key_enc     bytea not null,
    state       text not null default 'active' check (state in ('active', 'retired')),
    created_at  timestamptz not null default now(),
    retired_at  timestamptz
);
create unique index jit_keys_active_uq on jit_keys (purpose) where state = 'active';

-- One JIT broker per device, registered on first use (D3). A different key for a registered device is held as
-- pending until a technician with jit.security accepts it; until then the device gets no grants.
create table jit_brokers (
    device_id             bigint primary key references devices(id) on delete cascade,
    public_key            bytea not null check (length(public_key) = 32),
    key_id                text not null,
    state                 text not null default 'approved' check (state in ('approved', 'changed_pending', 'revoked')),
    highest_seq           bigint not null default 0,  -- highest envelope seq accepted from public_key
    pending_public_key    bytea check (pending_public_key is null or length(pending_public_key) = 32),
    pending_key_id        text,
    pending_highest_seq   bigint not null default 0,
    pending_since         timestamptz,
    boot_id               text,
    broker_version        text,
    os                    jsonb not null default '{}',
    capabilities          jsonb not null default '{}',
    pins                  jsonb not null default '{}',
    policy_revision_sent  bigint not null default 0,
    policy_revision_acked bigint not null default 0,
    policy_status         text,
    policy_digest         text,                       -- digest of the last bundle's content (revision excluded)
    policy_statement      bytea,                      -- the last signed bundle, resent when the device is behind
    policy_signature      bytea,
    policy_key_id         text,
    policy_issued_at      timestamptz,                -- the last bundle is re-issued before the broker's age limits
    policy_dirty          boolean not null default true,
    last_state            jsonb,
    last_state_at         timestamptz,
    last_envelope_at      timestamptz,
    key_approved_by       bigint references users(id) on delete set null,
    key_approved_at       timestamptz,
    registered_at         timestamptz not null default now(),
    updated_at            timestamptz not null default now()
);
create index jit_brokers_key_idx on jit_brokers (key_id);

-- Settings: one global row (client_id null) and optional per-client rows that tighten it.
create table jit_settings (
    id         bigint generated always as identity primary key,
    client_id  bigint references clients(id) on delete cascade,
    body       jsonb not null default '{}',
    updated_by bigint references users(id) on delete set null,
    updated_at timestamptz not null default now()
);
create unique index jit_settings_scope_uq on jit_settings (coalesce(client_id, 0));

-- Mandatory guardrails per scope (D12: global, client, device folder, device). They combine conservatively.
create table jit_guardrails (
    id         bigint generated always as identity primary key,
    scope_type text not null check (scope_type in ('global', 'client', 'folder', 'device')),
    scope_id   bigint not null default 0,              -- 0 for global
    client_id  bigint references clients(id) on delete cascade,
    body       jsonb not null default '{}',
    updated_by bigint references users(id) on delete set null,
    updated_at timestamptz not null default now(),
    check ((scope_type = 'global') = (client_id is null)),
    unique (scope_type, scope_id)
);

-- Narrow, expiring exceptions to configurable guardrails (design 8.5). They never override malware, hard denies,
-- or quarantine.
create table jit_exceptions (
    id            bigint generated always as identity primary key,
    scope_type    text not null check (scope_type in ('global', 'client', 'folder', 'device')),
    scope_id      bigint not null default 0,
    client_id     bigint references clients(id) on delete cascade,
    -- reputation_malicious waives a VirusTotal hard deny (docs/jit-admin.md section 10); it must name exact digests.
    restriction   text not null check (restriction in ('require_scan', 'deny_unsigned_auto', 'deny_on_scan_unavailable', 'reputation_malicious')),
    sha256        text[] not null default '{}',        -- empty = any artifact in scope
    check (restriction <> 'reputation_malicious' or cardinality(sha256) > 0),
    justification text not null check (btrim(justification) <> ''),
    owner_id      bigint references users(id) on delete set null,
    created_by    bigint references users(id) on delete set null,
    expires_at    timestamptz not null,
    revoked_at    timestamptz,
    created_at    timestamptz not null default now()
);
create index jit_exceptions_client_idx on jit_exceptions (client_id);

-- Rules (design 8.4). The rule row tracks its working revision and the published one; the content lives in revisions.
create table jit_rules (
    id                 bigint generated always as identity primary key,
    client_id          bigint references clients(id) on delete cascade,   -- null for global rules
    name               text not null check (btrim(name) <> ''),
    state              text not null default 'draft' check (state in ('draft', 'in_review', 'published', 'archived')),
    revision           integer not null default 1,     -- the working (latest) revision
    published_revision integer,                        -- the revision in force, if any
    created_by         bigint references users(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);
create index jit_rules_client_idx on jit_rules (client_id);

create table jit_rule_revisions (
    rule_id      bigint not null references jit_rules(id) on delete cascade,
    revision     integer not null,
    state        text not null default 'draft' check (state in ('draft', 'in_review', 'approved', 'published', 'superseded', 'archived')),
    scope_type   text not null check (scope_type in ('global', 'client', 'folder', 'device')),
    scope_id     bigint not null default 0,
    action       text not null check (action in ('deny', 'support_approval', 'user_confirm', 'auto_approve', 'security_review')),
    kind         text not null check (kind in ('app', 'task', 'techmode_launch')),
    body         jsonb not null,                      -- the full rule (docs/api/jit.md "Rule")
    author_id    bigint references users(id) on delete set null,
    submitted_at timestamptz,
    approved_by  bigint references users(id) on delete set null,
    approved_at  timestamptz,
    published_by bigint references users(id) on delete set null,
    published_at timestamptz,
    created_at   timestamptz not null default now(),
    primary key (rule_id, revision)
);

-- Catalog of restricted tasks and approved applications (D9).
create table jit_catalog_items (
    id            bigint generated always as identity primary key,
    client_id     bigint references clients(id) on delete cascade,   -- null for every client
    kind          text not null check (kind in ('task', 'app')),
    title         text not null check (btrim(title) <> ''),
    adapter       text,                                -- task adapter (D9); null for apps
    allowed       jsonb not null default '{}',         -- validated parameters (task) or digest, arguments (app)
    auto          boolean not null default false,      -- runs without approval for the users it applies to
    techmode_only boolean not null default false,
    enabled       boolean not null default true,
    revision      integer not null default 1,
    created_by    bigint references users(id) on delete set null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    check ((kind = 'task') = (adapter is not null))
);
create index jit_catalog_client_idx on jit_catalog_items (client_id);

-- Deny-elevation profiles (design 9.1). "Block execution" is a different control and is not offered here.
create table jit_blocklist_profiles (
    id          bigint generated always as identity primary key,
    client_id   bigint references clients(id) on delete cascade,     -- null for every client
    name        text not null check (btrim(name) <> ''),
    description text not null default '',
    enforcement text not null default 'deny_elevation' check (enforcement in ('deny_elevation')),
    enabled     boolean not null default true,
    builtin     boolean not null default false,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create table jit_blocklist_entries (
    id           bigint generated always as identity primary key,
    profile_id   bigint not null references jit_blocklist_profiles(id) on delete cascade,
    revision     integer not null default 1,
    category     text not null,
    -- {"sha256": [...]} or {"original_filename": [...], "signer_subject_sha256": [...]}: artifact identity, never
    -- the on-disk name alone.
    match        jsonb not null,
    user_message text not null default '',
    note         text not null default '',
    placeholder  boolean not null default false,       -- a seeded example to review before relying on it
    enabled      boolean not null default true,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now()
);
create index jit_blocklist_entries_profile_idx on jit_blocklist_entries (profile_id);

-- Digests blocked through emergency controls, global or per client.
create table jit_blocked_digests (
    id         bigint generated always as identity primary key,
    client_id  bigint references clients(id) on delete cascade,
    sha256     text not null check (sha256 ~ '^[0-9a-f]{64}$'),
    reason     text not null default '',
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now()
);
create unique index jit_blocked_digests_uq on jit_blocked_digests (coalesce(client_id, 0), sha256);

-- Emergency halts (global, client, device). An open row (resumed_at null) stops new elevation in its scope.
create table jit_halts (
    id         bigint generated always as identity primary key,
    scope_type text not null check (scope_type in ('global', 'client', 'device')),
    scope_id   bigint not null default 0,
    reason     text not null default '',
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now(),
    resumed_by bigint references users(id) on delete set null,
    resumed_at timestamptz
);
create unique index jit_halts_open_uq on jit_halts (scope_type, scope_id) where resumed_at is null;

-- Technicians suspended from JIT approvals and use.
create table jit_technician_suspensions (
    id         bigint generated always as identity primary key,
    user_id    bigint not null references users(id) on delete cascade,
    reason     text not null default '',
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now(),
    lifted_by  bigint references users(id) on delete set null,
    lifted_at  timestamptz
);
create unique index jit_tech_suspensions_open_uq on jit_technician_suspensions (user_id) where lifted_at is null;

-- Requests (design 14.3, docs/jit-admin.md section 7).
create table jit_requests (
    id               bigint generated always as identity primary key,
    client_id        bigint not null references clients(id) on delete cascade,
    device_id        bigint not null references devices(id) on delete cascade,
    local_id         text not null,                   -- the broker's id for the first attempt
    local_ids        text[] not null default '{}',    -- every broker id that joined this request
    kind             text not null check (kind in ('app', 'task', 'techmode_launch', 'techmode')),
    requester_sid    text not null default '',
    requester_name   text not null default '',
    logon_id         text not null default '',
    session_id       integer,
    manifest_digest  text not null default '',
    fingerprint      text not null,                   -- SHA-256 of client, device, SID, logon ID, kind, manifest digest
    display_name     text not null default '',
    sha256           text not null default '',
    item_id          text,
    params           jsonb,
    params_raw       text,                            -- params exactly as the broker sent them (echoed in grants)
    reason           text not null default '',
    ticket_ref       text not null default '',        -- what the user typed
    ticket_id        bigint references tickets(id) on delete set null,
    evidence         jsonb not null default '{}',     -- section 5.1; arguments.exact is shown only to jit.security
    trace            jsonb not null default '[]',     -- the decision trace
    eval_result      jsonb not null default '{}',     -- action, reason, rule, constraints from evaluation
    local_decision   jsonb,
    state            text not null default 'evaluating' check (state in ('captured', 'evaluating', 'awaiting_approval',
                         'awaiting_confirmation', 'authorized', 'starting', 'active', 'closing', 'closed', 'cleanup_pending',
                         'denied', 'canceled', 'expired', 'superseded', 'failed')),
    reason_code      text,
    user_message     text not null default '',
    flags            text[] not null default '{}',
    needs_security   boolean not null default false,  -- security review: only jit.security may decide
    version          integer not null default 1,
    attempts         integer not null default 1,
    claimed_by       bigint references users(id) on delete set null,
    claimed_at       timestamptz,
    decision_id      bigint,
    cooldown_until   timestamptz,
    linked_from      bigint references jit_requests(id) on delete set null,
    boot_id          text not null default '',
    created_at       timestamptz not null default now(),
    last_seen_at     timestamptz not null default now(),
    expires_at       timestamptz not null,
    updated_at       timestamptz not null default now()
);
create index jit_requests_queue_idx on jit_requests (state, created_at desc);
create index jit_requests_device_idx on jit_requests (device_id, created_at desc);
create index jit_requests_client_idx on jit_requests (client_id, created_at desc);
create index jit_requests_fingerprint_idx on jit_requests (fingerprint, created_at desc);
create index jit_requests_sha_idx on jit_requests (sha256) where sha256 <> '';
create unique index jit_requests_local_uq on jit_requests (device_id, local_id);

-- Technician Mode leases (D11): the authorization; the broker's lease report for it lands in jit_leases.
create table jit_techmode_leases (
    id                bigint generated always as identity primary key,
    lease_uid         text not null unique,
    client_id         bigint not null references clients(id) on delete cascade,
    device_id         bigint not null references devices(id) on delete cascade,
    technician_id     bigint references users(id) on delete set null,
    technician_name   text not null default '',
    request_id        bigint references jit_requests(id) on delete set null,
    items             text[] not null default '{}',
    convenience       boolean not null default false,
    state             text not null default 'starting' check (state in ('starting', 'active', 'ended')),
    started_at        timestamptz not null default now(),
    deadline          timestamptz not null,
    max_deadline      timestamptz not null,            -- the cumulative maximum renewals cannot pass
    presence_lost_at  timestamptz,
    ended_at          timestamptz,
    end_reason        text
);
create index jit_techmode_device_idx on jit_techmode_leases (device_id) where state <> 'ended';

-- Decisions: the authoritative record a grant is issued from.
create table jit_decisions (
    id               bigint generated always as identity primary key,
    client_id        bigint not null references clients(id) on delete cascade,
    device_id        bigint not null references devices(id) on delete cascade,
    kind             text not null check (kind in ('request', 'techmode', 'techmode_launch', 'login', 'unlock', 'renewal')),
    request_id       bigint references jit_requests(id) on delete cascade,
    request_version  integer,
    techmode_id      bigint references jit_techmode_leases(id) on delete cascade,
    challenge_id     uuid,
    lease_id         bigint,
    actor_type       text not null check (actor_type in ('technician', 'rule', 'system')),
    user_id          bigint references users(id) on delete set null,
    user_name        text not null default '',
    action           text not null check (action in ('approve', 'deny', 'needs_info', 'auto_approve', 'user_confirm')),
    rule_id          bigint,
    rule_revision    integer,
    minutes          integer,
    params           jsonb not null default '{}',     -- items, convenience, item_id and the like
    user_note        text not null default '',
    internal_note    text not null default '',
    idempotency_key  text,
    grant_state      text not null default 'none' check (grant_state in ('none', 'issued', 'refused')),
    grant_refusal    text,
    created_at       timestamptz not null default now()
);
create index jit_decisions_request_idx on jit_decisions (request_id);
create unique index jit_decisions_idem_uq on jit_decisions (user_id, idempotency_key) where idempotency_key is not null;
alter table jit_requests add constraint jit_requests_decision_fk foreign key (decision_id) references jit_decisions(id) on delete set null;

-- Grants (section 5). The signed statement is kept for audit and resend; it is never returned through the API.
create table jit_grants (
    id                uuid primary key,
    decision_id       bigint not null unique references jit_decisions(id) on delete cascade,
    client_id         bigint not null references clients(id) on delete cascade,
    device_id         bigint not null references devices(id) on delete cascade,
    request_id        bigint references jit_requests(id) on delete set null,
    type              text not null check (type in ('launch', 'task', 'login', 'unlock', 'techmode', 'renewal')),
    aud               text not null,
    boot_id           text not null,
    key_id            text not null,
    statement         bytea not null,
    signature         bytea not null,
    execution_seconds integer not null,
    redeem_by         timestamptz not null,
    state             text not null default 'issued' check (state in ('issued', 'redeemed', 'expired', 'revoked')),
    lease_uid         text,
    technician_id     bigint references users(id) on delete set null,
    created_at        timestamptz not null default now(),
    redeemed_at       timestamptz
);
create index jit_grants_device_idx on jit_grants (device_id, state);

-- Leases as the broker reports them (section 4.3 "lease").
create table jit_leases (
    id              bigint generated always as identity primary key,
    lease_uid       text not null,
    client_id       bigint not null references clients(id) on delete cascade,
    device_id       bigint not null references devices(id) on delete cascade,
    kind            text not null default 'app' check (kind in ('app', 'task', 'login', 'techmode')),
    grant_id        uuid references jit_grants(id) on delete set null,
    request_id      bigint references jit_requests(id) on delete set null,
    techmode_id     bigint references jit_techmode_leases(id) on delete set null,
    local_id        text,
    state           text not null check (state in ('starting', 'active', 'closing', 'closed', 'cleanup_pending')),
    started_at      timestamptz,
    deadline        timestamptz,
    account         jsonb,
    process         jsonb,
    children        jsonb not null default '[]',
    outcome         jsonb,
    verified        boolean,
    session_id      integer,
    technician_id   bigint references users(id) on delete set null,
    revoke_requested_at timestamptz,
    revoke_reason   text,
    presence_lost_at timestamptz,                     -- a broad lease whose device stopped reporting state
    renewed_seconds integer not null default 0,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    unique (device_id, lease_uid)
);
create index jit_leases_state_idx on jit_leases (state);

-- Temporary local accounts the broker created (D4); never a password.
create table jit_temp_accounts (
    id         bigint generated always as identity primary key,
    device_id  bigint not null references devices(id) on delete cascade,
    lease_uid  text not null,
    sid        text not null default '',
    name       text not null default '',
    state      text not null check (state in ('created', 'enabled', 'disabled', 'deleted', 'delete_failed')),
    updated_at timestamptz not null default now(),
    unique (device_id, lease_uid)
);

-- QR sign-in challenges (D10, design 12.2).
create table jit_qr_challenges (
    id                 uuid primary key,
    client_id          bigint not null references clients(id) on delete cascade,
    device_id          bigint not null references devices(id) on delete cascade,
    local_challenge_id text not null,
    surface            text not null check (surface in ('logon', 'unlock')),
    session_id         integer,
    match_code_hash    text not null,
    attempts           integer not null default 0,
    boot_id            text not null default '',
    state              text not null default 'pending' check (state in ('pending', 'approved', 'denied', 'expired', 'failed',
                           'account_created', 'credential_released', 'signed_in')),
    expires_at         timestamptz not null,
    approved_by        bigint references users(id) on delete set null,
    approved_at        timestamptz,
    minutes            integer,
    lease_uid          text,
    account            jsonb,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    unique (device_id, local_challenge_id)
);

-- Append-only, hash-chained events (D16). device_id 0 is the chain for events without a device. No foreign key:
-- the trail outlives the device it describes.
create table jit_event_heads (
    device_id bigint primary key,
    seq       bigint not null,
    hash      text not null
);

create table jit_events (
    id         bigint generated always as identity primary key,
    device_id  bigint not null,
    seq        bigint not null,
    client_id  bigint,
    request_id bigint,
    lease_uid  text,
    kind       text not null,
    body       text not null,                         -- canonical JSON exactly as hashed
    prev_hash  text not null,
    hash       text not null,
    created_at timestamptz not null default now(),
    unique (device_id, seq)
);
create index jit_events_client_idx on jit_events (client_id, id desc);
create index jit_events_request_idx on jit_events (request_id) where request_id is not null;
create index jit_events_lease_idx on jit_events (device_id, lease_uid) where lease_uid is not null;

create function jit_events_append_only() returns trigger language plpgsql as $$
begin
    raise exception 'jit_events is append-only';
end $$;
create trigger jit_events_no_change before update or delete on jit_events
    for each row execute function jit_events_append_only();

-- VirusTotal hash reputation (docs/jit-admin.md section 10). One row per digest: the cached result, when to look
-- again, and whether a lookup is waiting (wanted_at, oldest first).
create table jit_reputation (
    sha256           text primary key check (sha256 ~ '^[0-9a-f]{64}$'),
    state            text not null check (state in ('pending', 'found', 'not_found', 'unavailable')),
    reason           text,
    malicious        integer not null default 0,
    suspicious       integer not null default 0,
    harmless         integer not null default 0,
    undetected       integer not null default 0,
    timeout          integer not null default 0,
    last_analysis_at timestamptz,
    fetched_at       timestamptz,
    expires_at       timestamptz not null default now(),
    wanted_at        timestamptz,
    updated_at       timestamptz not null default now()
);
create index jit_reputation_queue_idx on jit_reputation (wanted_at) where wanted_at is not null;

-- Lookups sent, for the per-minute and per-day quota (shared by every server on this database).
create table jit_vt_calls (
    id bigint generated always as identity primary key,
    at timestamptz not null default now()
);
create index jit_vt_calls_at_idx on jit_vt_calls (at);

-- Lookup health: back-off after 429, the last error, and an invalid key (alerted once).
create table jit_vt_state (
    id             integer primary key check (id = 1),
    backoff_until  timestamptz,
    last_error     text,
    last_error_at  timestamptz,
    key_invalid    boolean not null default false,
    invalid_alerted boolean not null default false
);
insert into jit_vt_state (id) values (1);

-- Seed: the global settings and guardrails rows, and the "Default deny elevation" profile with placeholder entries.
-- Entries match the file's original name (version resource) together with the Microsoft signer's subject, never the
-- on-disk name alone. The subject hash is SHA-256 of the subject text exactly as the broker reports it.
insert into jit_settings (client_id, body) values (null, '{}');
insert into jit_guardrails (scope_type, scope_id, client_id, body) values ('global', 0, null, '{}');

with p as (
    insert into jit_blocklist_profiles (name, description, builtin)
    values ('Default deny elevation',
            'Programs that are refused administrator rights through admin access. Placeholder entries: review them before relying on this list.',
            true)
    returning id
), signer as (
    select encode(sha256(convert_to('CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US', 'UTF8')), 'hex') as h
)
insert into jit_blocklist_entries (profile_id, category, match, user_message, note, placeholder)
select p.id, v.category, jsonb_build_object('original_filename', jsonb_build_array(v.name), 'signer_subject_sha256', jsonb_build_array(signer.h)),
       'This program cannot be run with administrator rights. Contact your IT support team if you need it.',
       v.note, true
from p, signer, (values
    ('mshta.exe', 'legacy_script_host', 'HTML application host; rarely needed with administrator rights.'),
    ('wscript.exe', 'script_host', 'Windows Script Host; approve a specific task instead.'),
    ('cscript.exe', 'script_host', 'Windows Script Host (console); approve a specific task instead.'),
    ('regsvr32.exe', 'proxy_execution', 'Registers arbitrary DLLs; approve an exact package instead.'),
    ('rundll32.exe', 'proxy_execution', 'Runs arbitrary DLL exports; approve an exact package instead.')
) as v(name, category, note);
