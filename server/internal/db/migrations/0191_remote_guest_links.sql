-- Guest remote access (docs/plans/guest-remote-access.md, docs/remote-access.md "Guest access"): a link that lets
-- someone outside the company see or control one device through ITKJ Remote until it expires. The link's secret is
-- never stored: token_hash is its SHA-256, so a link cannot be read back from here.
create table remote_guest_links (
    id               uuid primary key default gen_random_uuid(),
    token_hash       bytea not null unique,
    device_id        bigint not null references devices(id) on delete cascade,
    client_id        bigint references clients(id) on delete set null,
    created_by       bigint references users(id) on delete set null,
    created_by_name  text not null,                 -- kept in case the user is deleted
    created_via      text not null default 'technician' check (created_via in ('technician', 'tray')),
    created_ip       text,
    guest_name       text not null,
    guest_org        text,
    guest_email      text,
    reason           text not null,                 -- for technicians and the audit log
    message          text,                          -- shown to the guest on the page
    device_label     text not null,                 -- what the guest page calls the computer
    access           text not null check (access in ('prompt', 'unattended')),
    control          boolean not null default true, -- false: view only
    clipboard        boolean not null default false,
    file_transfer    boolean not null default false,
    audio            boolean not null default false,
    session_minutes  integer not null check (session_minutes between 15 and 720),
    max_sessions     integer check (max_sessions is null or max_sessions >= 1), -- null: any number until it expires
    sessions_used    integer not null default 0,    -- sessions that connected
    expires_at       timestamptz not null,
    withdrawn_at     timestamptz,
    withdrawn_by     bigint references users(id) on delete set null,
    withdrawn_by_name text,
    withdrawn_reason text,
    opened_count     integer not null default 0,
    first_opened_at  timestamptz,
    last_opened_at   timestamptz,
    last_opened_ip   text,
    opened_ips       text[] not null default '{}', -- addresses that opened the page, the first 20
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);
create index remote_guest_links_device_idx on remote_guest_links (device_id, created_at desc);
create index remote_guest_links_created_idx on remote_guest_links (created_at desc);
create index remote_guest_links_live_idx on remote_guest_links (expires_at) where withdrawn_at is null;

-- A guest session belongs to its link, ends at ends_at (the link's session limit, or the link's expiry when that comes
-- first), and keeps the permissions it was started with. kick_conns are connections of the session the device is
-- told to close (a second viewer from another address) while kick_until has not passed.
alter table remote_sessions add column if not exists guest_link_id uuid references remote_guest_links(id) on delete set null;
alter table remote_sessions add column if not exists ends_at timestamptz;
alter table remote_sessions add column if not exists perm jsonb;
alter table remote_sessions add column if not exists kick_conns text[] not null default '{}';
alter table remote_sessions add column if not exists kick_until timestamptz;
create index if not exists remote_sessions_guest_idx on remote_sessions (guest_link_id, created_at desc) where guest_link_id is not null;

-- Who may invite guests: every role that may start remote control (the instance setting is the opt-in).
update roles set permissions = array_append(permissions, 'remote.guest'), updated_at = now()
 where 'remote.control' = any(permissions) and not ('remote.guest' = any(permissions));
