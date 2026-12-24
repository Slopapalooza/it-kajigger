-- Enrollments for a known device that do not prove its key (docs/agent-protocol.md section 1.1). The device keeps its key
-- and record; the enrollment waits here, with a key of its own, until a technician decides.
create table enrollment_claims (
    id             bigint generated always as identity primary key,
    device_id      bigint not null references devices(id) on delete cascade,
    client_id      bigint not null references clients(id) on delete cascade, -- it enrolled for; the device may move on
    key_hash       text not null,               -- SHA-256 of the key this enrollment was answered with
    state          text not null default 'waiting' check (state in ('waiting', 'accepted', 'rejected', 'separate')),
    -- What the computer said about itself when it enrolled.
    hostname       text not null,
    os_name        text,
    os_version     text,
    os_build       text,
    arch           text,
    agent_version  text,
    is_virtual     boolean not null default false,
    manufacturer   text,
    model          text,
    serial         text,
    domain         text,
    address        text not null default '',    -- where it enrolled from
    -- It proved the key the device had until this time (null: no key of the device).
    held_key_until timestamptz,
    created_at     timestamptz not null default now(),
    last_seen_at   timestamptz not null default now(),
    alerted_at     timestamptz,                 -- when the device's alert first named it
    decided_at     timestamptz,
    decided_by     bigint references users(id) on delete set null
);
create index enrollment_claims_device on enrollment_claims(device_id, state);

alter table devices
    add column previous_key_hash text,          -- the key before the current one, while the current one was in use
    add column key_changed_at    timestamptz,   -- when the key last replaced one that was in use
    add column key_used_at       timestamptz,   -- the first connection with the current key
    add column ended_key_hash    text,          -- a key whose agent was uninstalled: it opens nothing any more
    add column key_ended_at      timestamptz;   -- when; for 30 days it still proves which device a new installation is

-- Every device that ever connected did so with the key it has.
update devices set key_used_at = coalesce(last_seen_at, created_at) where last_seen_at is not null;
