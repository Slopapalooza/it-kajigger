-- Ghost Shell (docs/ghost-shell.md, agent protocol section 11): background work on a device that never
-- touches the signed-in user's screen. A workspace is an authorization context, not a Windows session.

create table ghost_workspaces (
    id            bigint generated always as identity primary key,
    device_id     bigint not null references devices(id) on delete cascade,
    client_id     bigint not null references clients(id) on delete cascade,
    user_id       bigint not null references users(id) on delete cascade,
    -- Bumped when the grant is replaced; the agent refuses calls for an older generation.
    generation    integer not null default 1,
    profile       text not null default 'host_tools' check (profile in ('host_tools')),
    ticket_id     bigint references tickets(id) on delete set null,
    purpose       text,
    read_panels   text[] not null default '{}',
    write_panels  text[] not null default '{}',
    terminal      text check (terminal in ('system')),
    -- The tray tells the signed-in user that someone is working in the background (policy "notice").
    notice        boolean not null default true,
    -- requested: sent to the agent; ready: the agent holds the grant; reconnecting: the device is offline
    state         text not null default 'requested'
                  check (state in ('requested', 'ready', 'reconnecting', 'closed', 'failed')),
    error         text,
    expires_at    timestamptz not null,
    created_at    timestamptz not null default now(),
    ready_at      timestamptz,
    closed_at     timestamptz,
    closed_by     bigint references users(id) on delete set null,
    close_reason  text
);
create index ghost_workspaces_open on ghost_workspaces (device_id) where closed_at is null;
create index ghost_workspaces_created on ghost_workspaces (created_at desc);

-- Every change made in a workspace, recorded before it is sent. The op_id is what the agent journals, so a
-- change is never run twice even when its answer is lost.
create table ghost_operations (
    id            bigint generated always as identity primary key,
    op_id         text not null unique,
    workspace_id  bigint not null references ghost_workspaces(id) on delete cascade,
    device_id     bigint not null references devices(id) on delete cascade,
    user_id       bigint references users(id) on delete set null,
    operation     text not null,
    summary       text not null,
    params        jsonb not null default '{}',
    expect        jsonb,
    -- pending: sent, no answer yet
    status        text not null default 'pending'
                  check (status in ('pending', 'running', 'ok', 'stale', 'refused', 'failed', 'outcome_unknown')),
    error         text,
    result        jsonb,
    created_at    timestamptz not null default now(),
    finished_at   timestamptz
);
create index ghost_operations_workspace on ghost_operations (workspace_id, created_at desc);
