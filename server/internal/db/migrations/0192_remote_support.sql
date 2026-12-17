-- Remote support with a code (docs/plans/remote-support-code.md, docs/remote-access.md "Remote support"): a technician
-- makes a code, the person enters it in ITKJ Remote Support on a computer IT-Kajigger does not manage, and their
-- request waits until a technician connects. One row per code. The code's digits are never stored: code_hash is an
-- HMAC under a sealed server key. The app's own credential is stored as its SHA-256 (secret_hash).
create table remote_support_requests (
    id              uuid primary key default gen_random_uuid(),
    code_hash       bytea not null,
    code_digits     smallint not null check (code_digits in (6, 9)),
    code_expires_at timestamptz not null,
    created_by      bigint references users(id) on delete set null,
    created_by_name text not null,                   -- kept in case the user is deleted
    created_ip      text,
    client_id       bigint references clients(id) on delete set null,
    ticket_id       bigint references tickets(id) on delete set null,
    note            text,                            -- for technicians and the audit log; the app never sees it
    for_name        text,                            -- who the code is for, compared with the name typed in the app
    -- code: made (or given back), not entered; waiting: entered, the app is open; connected: a technician's session
    -- connected; ended, expired (the code was never used in time), canceled (a technician took the code back).
    state           text not null default 'code'
                    check (state in ('code', 'waiting', 'connected', 'ended', 'expired', 'canceled')),
    -- What the person typed and what the app reported (the app's word). entered_ip is the server's own observation.
    person_name     text,
    computer_name   text,
    windows_user    text,
    os              text,
    app_version     text,
    entered_at      timestamptz,
    entered_ip      text,
    entered_count   integer not null default 0,      -- times the code was entered (a code given back can be again)
    secret_hash     bytea unique,
    password_enc    bytea,                           -- the one-session password, sealed while the request lives
    module_id       text,                            -- the app's rendezvous ID, once it registered (ready)
    ready_at        timestamptz,
    last_seen_at    timestamptz,
    wait_until      timestamptz,                     -- a technician must connect before this
    connected_at    timestamptz,
    ended_at        timestamptz,
    ended_by_name   text,
    end_reason      text,
    -- The code was entered again while its request lived (someone else may have entered it first).
    reused_at       timestamptz,
    reused_ip       text,
    reused_name     text,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);
create index remote_support_requests_code_idx on remote_support_requests (code_hash, created_at desc);
create index remote_support_requests_live_idx on remote_support_requests (state, created_at)
    where state in ('code', 'waiting', 'connected');
create index remote_support_requests_created_idx on remote_support_requests (created_at desc);
create index remote_support_requests_client_idx on remote_support_requests (client_id, created_at desc);

-- A support session is a remote session without a device: it belongs to its request.
alter table remote_sessions alter column device_id drop not null;
alter table remote_sessions add column if not exists support_request_id uuid references remote_support_requests(id) on delete cascade;
alter table remote_sessions add constraint remote_sessions_one_target check ((device_id is null) <> (support_request_id is null));
create index if not exists remote_sessions_support_idx on remote_sessions (support_request_id, created_at desc)
    where support_request_id is not null;

-- Who may give remote support with a code: every role that may start remote control (the instance setting is the
-- opt-in).
update roles set permissions = array_append(permissions, 'remote.support'), updated_at = now()
 where 'remote.control' = any(permissions) and not ('remote.support' = any(permissions));

-- ITKJ Remote Support is published like the module and the viewer.
alter table agent_releases drop constraint if exists agent_releases_component_check;
alter table agent_releases add constraint agent_releases_component_check
    check (component in ('agent', 'tray', 'remote', 'viewer', 'support', 'jit_broker', 'jit_ui', 'jit_credprov', 'jit_elevprov'));
