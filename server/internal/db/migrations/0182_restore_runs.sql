-- Restores from Server backups (docs/self-update.md, section 7) are runs like updates: same progress, steps, log,
-- and history. kind: update, restore (from Server backups), rollback (an update's backup, from History).
alter table update_runs add column kind text not null default 'update' check (kind in ('update', 'restore', 'rollback'));
alter table update_runs add column backup_name text not null default '';

-- Agents after a restore (docs/agent-protocol.md, section 1): enrollments the restored server let in although a
-- removal from before the backup refused them (readmitted), and the own re-enrollments of agents whose deployment ID
-- it does not know (unknown_deploy_id, from a client created after the backup). Listed on Server backups so a
-- technician can remove a device again or give a lost deployment ID back to its client.
create table restore_agents (
    id          bigint generated always as identity primary key,
    restore_run text not null,
    what        text not null check (what in ('readmitted', 'unknown_deploy_id')),
    deploy_id   uuid,
    client_id   bigint references clients(id) on delete cascade,
    device_id   bigint references devices(id) on delete set null,
    machine_id  text not null default '',
    hostname    text not null default '',
    ip          text not null default '',
    attempts    integer not null default 1,
    first_at    timestamptz not null default now(),
    last_at     timestamptz not null default now(),
    resolved_at timestamptz,
    resolution  text not null default ''
);
create unique index restore_agents_key on restore_agents (what, coalesce(deploy_id::text, ''), machine_id);

-- A deployment ID the restored server lost with a client created after the backup, given back to the client an
-- administrator chose (Server backups): agents installed with it enroll into that client's root, and the welcome
-- then gives them the client's own ID.
create table deploy_id_aliases (
    deploy_id  uuid primary key,
    client_id  bigint not null references clients(id) on delete cascade,
    created_at timestamptz not null default now(),
    created_by text not null default ''
);
