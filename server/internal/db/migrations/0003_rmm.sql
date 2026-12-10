-- RMM: policies, devices, enrollment, scripts, jobs, patches, antivirus, alerts, activities.

create table scripts (
    id              bigint generated always as identity primary key,
    name            text not null,
    description     text,
    category        text not null default 'General',
    language        text not null default 'powershell' check (language in ('powershell', 'cmd', 'bash', 'python')),
    os              text not null default 'windows' check (os in ('windows', 'linux', 'macos', 'any')),
    content         text not null default '',
    default_run_as  text not null default 'system' check (default_run_as in ('system', 'user')),
    timeout_seconds integer not null default 900 check (timeout_seconds between 5 and 86400),
    -- Run-time form: [{name, label, type: string|integer|decimal|checkbox|date|dropdown|ip|secret, default, required, options[]}]
    -- Values reach the script as environment variables named after "name".
    variables       jsonb not null default '[]',
    builtin         boolean not null default false,
    created_by      bigint references users(id) on delete set null,
    updated_by      bigint references users(id) on delete set null,
    archived_at     timestamptz,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);
create unique index scripts_name_uq on scripts (lower(name)) where archived_at is null;

create table script_versions (
    id         bigint generated always as identity primary key,
    script_id  bigint not null references scripts(id) on delete cascade,
    content    text not null,
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now()
);
create index script_versions_script_idx on script_versions(script_id, created_at desc);

-- A policy is the unit of configuration. config holds only what this policy sets;
-- the effective policy is the parent chain merged section by section (see docs/api/rmm.md).
create table policies (
    id           bigint generated always as identity primary key,
    name         text not null,
    description  text,
    device_class text not null default 'windows_workstation'
                 check (device_class in ('windows_workstation', 'windows_server', 'linux', 'macos')),
    parent_id    bigint references policies(id) on delete restrict,
    config       jsonb not null default '{}',
    enabled      boolean not null default true,
    is_default   boolean not null default false,   -- global default for its device_class
    version      integer not null default 1,       -- bumped on every change; agents re-pull when it differs
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now()
);
create unique index policies_name_uq on policies (lower(name));
create unique index policies_default_uq on policies (device_class) where is_default;

-- Per-client default policy for a device class (overrides the global default).
create table client_policies (
    client_id    bigint not null references clients(id) on delete cascade,
    device_class text not null,
    policy_id    bigint not null references policies(id) on delete cascade,
    primary key (client_id, device_class)
);

create table enrollment_tokens (
    id             bigint generated always as identity primary key,
    name           text not null default '',
    token_prefix   text not null,
    token_hash     text not null unique,           -- SHA-256 of the token
    client_id      bigint not null references clients(id) on delete cascade,
    device_role    text not null default 'auto' check (device_role in ('auto', 'workstation', 'server')),
    policy_id      bigint references policies(id) on delete set null,
    netbox_site_id bigint,
    expires_at     timestamptz,
    max_uses       integer,
    uses           integer not null default 0,
    revoked_at     timestamptz,
    created_by     bigint references users(id) on delete set null,
    created_at     timestamptz not null default now()
);

create table devices (
    id                 bigint generated always as identity primary key,
    client_id          bigint not null references clients(id) on delete restrict,
    machine_id         text not null,              -- stable hardware/OS identifier reported by the agent
    agent_key_hash     text not null,              -- SHA-256 of the per-device agent secret
    hostname           text not null,
    display_name       text,
    description        text,
    role               text not null default 'workstation' check (role in ('workstation', 'server')),
    os_family          text not null default 'windows' check (os_family in ('windows', 'linux', 'macos')),
    os_name            text,
    os_version         text,
    os_build           text,
    arch               text,
    domain             text,
    manufacturer       text,
    model              text,
    serial             text,
    is_virtual         boolean not null default false,
    cpu_model          text,
    cpu_cores          integer,
    ram_bytes          bigint,
    last_user          text,
    public_ip          text,
    local_ips          text[] not null default '{}',
    mac_addresses      text[] not null default '{}',
    agent_version      text,
    timezone           text,
    last_boot_at       timestamptz,
    last_seen_at       timestamptz,
    last_inventory_at  timestamptz,
    online             boolean not null default false,
    approval           text not null default 'approved' check (approval in ('pending', 'approved', 'rejected')),
    policy_id          bigint references policies(id) on delete set null,   -- per-device override
    policy_version_applied integer,
    reboot_pending     boolean not null default false,
    health             text not null default 'unknown' check (health in ('healthy', 'attention', 'unhealthy', 'unknown')),
    -- Maintenance mode suppresses alerts and scheduled work until this time.
    maintenance_until  timestamptz,
    maintenance_reason text,
    -- Lockdown (network isolation) state. desired is what technicians/policy want; actual is what the agent reports.
    isolation_desired  boolean not null default false,
    isolation_actual   boolean not null default false,
    isolation_reason   text,
    isolation_changed_at timestamptz,
    isolation_changed_by bigint references users(id) on delete set null,
    -- Latest snapshots reported by the agent.
    metrics            jsonb not null default '{}',   -- cpu %, memory, volumes, uptime
    inventory          jsonb not null default '{}',   -- disks, nics, bios, gpus, services, ...
    av                 jsonb not null default '{}',   -- Microsoft Defender status and preferences
    patch_summary      jsonb not null default '{}',   -- counts by status, last scan/install times
    -- NetBox record this device documents (dcim.device or virtualization.virtualmachine).
    netbox_object_type text,
    netbox_object_id   bigint,
    netbox_synced_at   timestamptz,
    notes              text,
    tags               text[] not null default '{}',
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    unique (client_id, machine_id)
);
create index devices_client_idx on devices(client_id);
create index devices_hostname_trgm on devices using gin (hostname gin_trgm_ops);

alter table tickets add constraint tickets_device_fk foreign key (device_id) references devices(id) on delete set null;
alter table credentials add constraint credentials_device_fk foreign key (device_id) references devices(id) on delete set null;
alter table software_assignments add constraint software_assignments_device_fk foreign key (device_id) references devices(id) on delete cascade;

-- Short-term performance history for device charts (pruned after 14 days).
create table device_metrics (
    device_id   bigint not null references devices(id) on delete cascade,
    ts          timestamptz not null default now(),
    cpu_percent real,
    mem_percent real,
    disk_percent real,                             -- system volume used %
    net_rx_bps  bigint,
    net_tx_bps  bigint,
    primary key (device_id, ts)
);

create table device_software (
    device_id    bigint not null references devices(id) on delete cascade,
    name         text not null,
    version      text not null default '',
    publisher    text,
    install_date date,
    source       text not null default 'registry',  -- registry, choco, appx
    package_id   text,                              -- Chocolatey package id when known
    size_bytes   bigint,
    primary key (device_id, name, version, source)
);
create index device_software_name_idx on device_software (lower(name));

create table device_patches (
    id              bigint generated always as identity primary key,
    device_id       bigint not null references devices(id) on delete cascade,
    update_id       text not null,                  -- Windows Update identity (UpdateID) or choco package id
    kind            text not null default 'os' check (kind in ('os', 'software')),
    kb              text,
    title           text not null,
    severity        text not null default 'unspecified',  -- critical, important, moderate, low, unspecified
    category        text,                           -- Security Updates, Critical Updates, Drivers, Feature Packs, ...
    current_version text,                           -- software patches
    new_version     text,
    size_bytes      bigint,
    released_at     timestamptz,
    status          text not null default 'pending' check (status in ('pending', 'approved', 'rejected', 'installed', 'failed')),
    decided_by      text,                           -- 'policy', 'override', or a technician name
    reboot_required boolean not null default false,
    error           text,
    detected_at     timestamptz not null default now(),
    installed_at    timestamptz,
    updated_at      timestamptz not null default now(),
    unique (device_id, kind, update_id)
);
create index device_patches_status_idx on device_patches (status);

-- Global approve/reject decisions by KB or update id, applied before policy category rules.
create table patch_overrides (
    id         bigint generated always as identity primary key,
    policy_id  bigint references policies(id) on delete cascade,   -- null = global
    match      text not null,                       -- KB number, update id, or package id
    action     text not null check (action in ('approve', 'reject')),
    note       text,
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now()
);

create table device_threats (
    id           bigint generated always as identity primary key,
    device_id    bigint not null references devices(id) on delete cascade,
    threat_key   text not null,                     -- Defender ThreatID + detection id
    name         text not null,
    severity     text not null default 'unknown',   -- low, moderate, high, severe, unknown
    category     text,
    status       text not null default 'active' check (status in ('active', 'quarantined', 'removed', 'allowed', 'failed')),
    resources    jsonb not null default '[]',       -- affected paths
    process_name text,
    user_name    text,
    action       text,
    detected_at  timestamptz not null default now(),
    resolved_at  timestamptz,
    updated_at   timestamptz not null default now(),
    unique (device_id, threat_key)
);
create index device_threats_status_idx on device_threats (status);

-- Work sent to an agent: scripts, commands, software installs, patch scans, AV actions, lockdown, reboot...
create table jobs (
    id          bigint generated always as identity primary key,
    device_id   bigint not null references devices(id) on delete cascade,
    kind        text not null,                      -- see docs/agent-protocol.md
    name        text not null default '',
    payload     jsonb not null default '{}',
    status      text not null default 'queued'
                check (status in ('queued', 'sent', 'running', 'success', 'failed', 'timeout', 'canceled', 'expired')),
    source      text not null default 'manual' check (source in ('manual', 'policy', 'schedule', 'condition', 'system')),
    source_ref  text,                               -- policy item id / scheduled task id that produced the job
    script_id   bigint references scripts(id) on delete set null,
    run_as      text not null default 'system',
    created_by  bigint references users(id) on delete set null,
    created_at  timestamptz not null default now(),
    sent_at     timestamptz,
    started_at  timestamptz,
    finished_at timestamptz,
    expires_at  timestamptz,                        -- queued jobs for offline devices expire after this
    exit_code   integer,
    output      text not null default '',
    error       text
);
create index jobs_device_idx on jobs (device_id, created_at desc);
create index jobs_queue_idx on jobs (device_id, status) where status in ('queued', 'sent', 'running');

-- When each policy schedule / scheduled task last ran on each device.
create table schedule_state (
    device_id   bigint not null references devices(id) on delete cascade,
    item_key    text not null,                      -- e.g. policy:12:script:ab12, task:5, patch_scan
    last_run_at timestamptz not null,
    last_job_id bigint,
    primary key (device_id, item_key)
);

-- Scheduled tasks outside policies: run a script on chosen clients/devices on a schedule.
create table scheduled_tasks (
    id         bigint generated always as identity primary key,
    name       text not null,
    script_id  bigint not null references scripts(id) on delete cascade,
    targets    jsonb not null default '{}',         -- {all: bool, client_ids: [], device_ids: []}
    schedule   jsonb not null default '{}',
    run_as     text not null default 'system',
    variables  jsonb not null default '{}',
    enabled    boolean not null default true,
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table alerts (
    id              bigint generated always as identity primary key,
    device_id       bigint references devices(id) on delete cascade,
    client_id       bigint references clients(id) on delete cascade,
    condition_key   text not null,                  -- policy condition id, or builtin: offline, threat, patch_failed...
    kind            text not null,
    severity        text not null default 'moderate' check (severity in ('none', 'minor', 'moderate', 'major', 'critical')),
    title           text not null,
    message         text not null default '',
    status          text not null default 'open' check (status in ('open', 'acknowledged', 'resolved')),
    data            jsonb not null default '{}',
    ticket_id       bigint references tickets(id) on delete set null,
    triggered_at    timestamptz not null default now(),
    acknowledged_at timestamptz,
    acknowledged_by bigint references users(id) on delete set null,
    resolved_at     timestamptz
);
create index alerts_open_idx on alerts (status, triggered_at desc);
create index alerts_device_idx on alerts (device_id, status);
-- Only one open alert per condition per device.
create unique index alerts_one_open_uq on alerts (device_id, condition_key) where status <> 'resolved';

alter table tickets add constraint tickets_alert_fk foreign key (alert_id) references alerts(id) on delete set null;

-- Activity feed: everything that happened to a device or client (agent and system events).
create table activities (
    id        bigint generated always as identity primary key,
    ts        timestamptz not null default now(),
    client_id bigint references clients(id) on delete cascade,
    device_id bigint references devices(id) on delete cascade,
    user_id   bigint references users(id) on delete set null,
    kind      text not null,                        -- device.enrolled, job.finished, alert.triggered, patch.installed, ...
    severity  text not null default 'info' check (severity in ('info', 'success', 'warning', 'error')),
    message   text not null,
    data      jsonb
);
create index activities_ts_idx on activities (ts desc);
create index activities_device_idx on activities (device_id, ts desc);
create index activities_client_idx on activities (client_id, ts desc);

create table notification_channels (
    id         bigint generated always as identity primary key,
    name       text not null,
    type       text not null check (type in ('email', 'webhook', 'teams', 'slack')),
    config     jsonb not null default '{}',
    config_enc bytea,                               -- secrets (webhook URLs with tokens, SMTP passwords)
    min_severity text not null default 'moderate',
    enabled    boolean not null default true,
    created_at timestamptz not null default now()
);

-- Agent builds served to endpoints for install and self-update.
create table agent_releases (
    id          bigint generated always as identity primary key,
    version     text not null,
    os          text not null default 'windows',
    arch        text not null default 'x86_64',
    component   text not null default 'agent' check (component in ('agent', 'tray')),
    storage_key text not null,
    sha256      text not null,
    size        bigint not null,
    active      boolean not null default true,
    created_at  timestamptz not null default now(),
    unique (version, os, arch, component)
);
