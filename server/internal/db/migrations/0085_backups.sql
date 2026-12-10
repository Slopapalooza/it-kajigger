-- Backup monitoring. A backup monitor watches one backup job (or every job a source reports) for a client. Results
-- arrive by email (into the ticket mailbox, at the monitor's own plus address), webhook (a unique URL per monitor),
-- SNMP trap, the ITKJ agent (a report script on a device), or the API. A monitor can span several devices.
create table backup_monitors (
    id                   bigint generated always as identity primary key,
    client_id            bigint not null references clients(id) on delete cascade,
    name                 text not null,
    source               text not null,                -- a backup source preset: veeam_br, sql_server, ..., generic
    job_match            text not null default '',     -- the job as the product names it ('' = any job; * wildcards)
    notes                text not null default '',
    enabled              boolean not null default true, -- paused monitors keep receiving results but never alert

    -- Email: messages to <mailbox>+bk-<email_code>@<domain> belong to this monitor. Without the tag, a message from
    -- email_from whose job matches is also taken.
    email_enabled        boolean not null default false,
    email_code           text not null unique,
    email_from           text not null default '',     -- an address, or @domain
    -- Webhook: POST /api/v1/public/backup-hooks/<token>.
    webhook_enabled      boolean not null default false,
    webhook_token_hash   text unique,
    webhook_token_enc    bytea,
    -- SNMP traps from snmp_source (an address or CIDR range; '' = anywhere), with the community string if set.
    snmp_enabled         boolean not null default false,
    snmp_source          text not null default '',
    snmp_community_enc   bytea,
    -- Agent: the source's report script runs on agent_device_id every agent_every_minutes.
    agent_enabled        boolean not null default false,
    agent_device_id      bigint references devices(id) on delete set null,
    agent_every_minutes  integer not null default 240 check (agent_every_minutes between 5 and 1440),
    agent_last_run_at    timestamptz,

    rules                jsonb,                         -- per-channel rule overrides: {"email": {...}, "webhook": {...}}
    -- When results are expected: {"type":"interval","hours":26} or {"type":"days","days":[1,2,3,4,5],"due":"08:00"}.
    schedule             jsonb not null default '{"type":"interval","hours":26}',
    timezone             text not null default 'UTC',

    alert_failure        boolean not null default true,
    alert_warning        boolean not null default false,
    alert_missed         boolean not null default true,
    failures_to_alert    integer not null default 1 check (failures_to_alert between 1 and 20),
    severity             text not null default 'major' check (severity in ('minor', 'moderate', 'major', 'critical')),
    notify               boolean not null default true,
    create_ticket        boolean not null default false,

    -- Current state, kept by ingestion and the backup worker.
    health               text not null default 'pending'
                         check (health in ('pending', 'ok', 'warning', 'failed', 'missed', 'running', 'paused')),
    health_reason        text not null default '',
    last_status          text,
    last_result_at       timestamptz,                  -- when the last result happened (its finish time if known)
    last_success_at      timestamptz,
    last_message         text not null default '',
    last_size_bytes      bigint,
    consecutive_failures integer not null default 0,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);
create index backup_monitors_client on backup_monitors(client_id);

-- The systems a monitor protects (optional; a job can span several).
create table backup_monitor_devices (
    monitor_id bigint not null references backup_monitors(id) on delete cascade,
    device_id  bigint not null references devices(id) on delete cascade,
    primary key (monitor_id, device_id)
);
create index backup_monitor_devices_device on backup_monitor_devices(device_id);

create table backup_runs (
    id               bigint generated always as identity primary key,
    monitor_id       bigint not null references backup_monitors(id) on delete cascade,
    status           text not null check (status in ('success', 'warning', 'failed', 'running')),
    channel          text not null check (channel in ('email', 'webhook', 'snmp', 'agent', 'api')),
    job              text not null default '',       -- the job as the result named it
    started_at       timestamptz,
    finished_at      timestamptz,
    received_at      timestamptz not null default now(),
    size_bytes       bigint,
    duration_seconds integer,
    message          text not null default '',
    raw              text not null default '',       -- what arrived (email text, payload, trap variables), trimmed
    dedupe_key       text,                           -- the same result reported twice is stored once
    unique (monitor_id, dedupe_key)
);
create index backup_runs_monitor on backup_runs(monitor_id, received_at desc);

-- Results no monitor claimed: shown so a technician can create the monitor. Repeats of the same source and job
-- are counted on one row.
create table backup_unmatched (
    id               bigint generated always as identity primary key,
    fingerprint      text not null unique,
    channel          text not null,
    client_id        bigint references clients(id) on delete cascade,
    device_id        bigint references devices(id) on delete set null,
    source           text not null default '',       -- the preset it looks like, if any
    sender           text not null default '',       -- email sender, trap source address, or device
    job              text not null default '',
    status           text,
    summary          text not null default '',       -- subject line or first line
    raw              text not null default '',
    result           jsonb not null default '{}',    -- the parsed result, replayed into a monitor created from it
    count            integer not null default 1,
    first_seen_at    timestamptz not null default now(),
    last_seen_at     timestamptz not null default now()
);
create index backup_unmatched_seen on backup_unmatched(last_seen_at desc);

-- Client-level alerts (no device): at most one open per client and condition.
create unique index alerts_one_open_client_uq on alerts (client_id, condition_key) where status <> 'resolved' and device_id is null;
