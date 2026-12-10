-- Remote access (ITKJ Remote). See docs/remote-access.md, docs/api/rmm.md, and section 9 of docs/agent-protocol.md.
-- Everything here is additive: nothing is installed on a device until an administrator turns remote access
-- on for the instance and publishes a package.

-- One brokered remote control session. The one-session password is sealed in password_enc and cleared at
-- launch, failure, expiry, or end; it is never returned, logged, or copied anywhere else.
create table remote_sessions (
    id           uuid primary key default gen_random_uuid(),
    device_id    bigint not null references devices(id) on delete cascade,
    client_id    bigint references clients(id) on delete set null,
    user_id      bigint references users(id) on delete set null,   -- the technician who asked
    user_name    text,                                              -- kept in case the user is deleted
    mode         text not null check (mode in ('unattended', 'prompt')),
    reason       text,
    status       text not null default 'arming'
                 check (status in ('arming', 'armed', 'launched', 'connected', 'ended', 'failed', 'expired')),
    error        text,
    module_id    text,                      -- the module's rendezvous ID when it was armed (digits)
    password_enc bytea,
    ttl_seconds  integer not null,          -- session_ttl_seconds when the session was requested
    peer_ip      text,
    peer_name    text,
    created_at   timestamptz not null default now(),
    armed_at     timestamptz,
    launched_at  timestamptz,
    connected_at timestamptz,
    ended_at     timestamptz
);
create index remote_sessions_device_idx on remote_sessions (device_id, created_at desc);
create index remote_sessions_created_idx on remote_sessions (created_at desc);
create index remote_sessions_active_idx on remote_sessions (status, created_at)
    where status in ('arming', 'armed', 'launched', 'connected');

-- What the agent last reported about the module (the "remote" inventory section); null until it has.
alter table devices add column remote jsonb;
alter table devices add column remote_reported_at timestamptz;

-- The module's installer and the technician viewer are published like agent builds.
alter table agent_releases drop constraint if exists agent_releases_component_check;
alter table agent_releases add constraint agent_releases_component_check
    check (component in ('agent', 'tray', 'remote', 'viewer'));

-- Give existing policies a remote section. Only policies without a parent get one: children inherit it, and
-- an explicit copy in a child would hide later changes to its parent. Servers allow unattended access;
-- every other class asks the signed-in user and falls back to unattended when nobody is signed in.
update policies
   set config = config || jsonb_build_object('remote', jsonb_build_object(
           'enabled', true,
           'access', case when device_class = 'windows_server' then 'unattended' else 'prompt_if_signed_in' end,
           'clipboard', true, 'file_transfer', true, 'audio', true)),
       version = version + 1
 where parent_id is null and config -> 'remote' is null;
