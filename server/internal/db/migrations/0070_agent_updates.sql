-- Automatic agent updates: staged rollouts of a release, and what happened on each device.

-- A rollout offers one agent release to devices automatically. A release without a rollout is only used for
-- new installs, pinned policies, and "update now".
create table agent_rollouts (
    id                 bigint generated always as identity primary key,
    version            text not null,
    os                 text not null default 'windows',
    arch               text not null default 'x86_64',
    stage              text not null default 'pilot' check (stage in ('pilot', 'all')),
    -- active: being offered; paused: stopped by a person; halted: stopped by itself after failures
    state              text not null default 'active' check (state in ('active', 'paused', 'halted')),
    pilot_group_id     bigint references device_groups(id) on delete set null,
    pilot_percent      integer not null default 0 check (pilot_percent between 0 and 100),
    max_failures       integer not null default 2 check (max_failures between 1 and 1000),
    auto_promote_hours integer check (auto_promote_hours between 1 and 720),  -- null = a person promotes
    halted_reason      text,
    started_at         timestamptz not null default now(),
    promoted_at        timestamptz,
    created_by         bigint references users(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    unique (version, os, arch)
);

-- One row per device and target version: offered, started, and how it ended.
create table agent_update_attempts (
    id            bigint generated always as identity primary key,
    device_id     bigint not null references devices(id) on delete cascade,
    version       text not null,
    from_version  text,
    source        text not null default 'rollout' check (source in ('rollout', 'pin', 'manual')),
    status        text not null default 'offered' check (status in ('offered', 'started', 'succeeded', 'failed', 'rolled_back')),
    reason        text,                       -- why it failed, was rolled back, or is waiting
    offers        integer not null default 1, -- how many times the server offered this version
    failures      integer not null default 0,
    offered_at    timestamptz not null default now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    next_offer_at timestamptz,                -- after a failure: not before this time
    unique (device_id, version)
);
create index agent_update_attempts_version_idx on agent_update_attempts (version, status);
create index agent_update_attempts_started_idx on agent_update_attempts (started_at) where status = 'started';

-- "Update now": the version a technician asked for ('latest' = the newest published build). Cleared when the
-- device reaches it or the attempt ends.
alter table devices add column agent_update_requested text;
