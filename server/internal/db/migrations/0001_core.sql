-- IT-Kajigger core schema: users, sessions, settings, audit, clients.
-- Portions of the PSA data model are adapted from ITFlow (https://github.com/itflow-org/itflow), AGPL-3.0.

create extension if not exists citext;
create extension if not exists pg_trgm;

create table users (
    id              bigint generated always as identity primary key,
    email           citext not null unique,
    name            text   not null,
    password_hash   text   not null,
    role            text   not null default 'technician' check (role in ('admin', 'technician', 'readonly')),
    totp_secret_enc bytea,
    totp_enabled    boolean not null default false,
    disabled        boolean not null default false,
    preferences     jsonb  not null default '{}',
    last_login_at   timestamptz,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);

create table sessions (
    id           text primary key,              -- SHA-256 of the session token
    user_id      bigint not null references users(id) on delete cascade,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz not null,
    last_seen_at timestamptz not null default now(),
    ip           text,
    user_agent   text
);
create index sessions_user_idx on sessions(user_id);

create table api_keys (
    id           bigint generated always as identity primary key,
    name         text not null,
    key_prefix   text not null,
    key_hash     text not null unique,          -- SHA-256 of the key
    user_id      bigint not null references users(id) on delete cascade,
    expires_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz not null default now()
);

-- Key/value settings. Values that hold secrets are stored sealed in value_enc instead of value.
create table settings (
    key        text primary key,
    value      jsonb,
    value_enc  bytea,
    updated_at timestamptz not null default now()
);

create table clients (
    id                 bigint generated always as identity primary key,
    name               text not null,
    abbreviation       text,
    type               text,
    website            text,
    phone              text,
    email              text,
    address            text,
    city               text,
    state              text,
    postal_code        text,
    country            text,
    notes              text,
    hourly_rate        numeric(10, 2),
    tags               text[] not null default '{}',
    -- NetBox tenant mapping. NetBox stays the source of truth for infrastructure records.
    netbox_tenant_id   bigint,
    netbox_tenant_slug text,
    netbox_tenant_name text,
    -- RMM defaults
    device_approval    text not null default 'automatic' check (device_approval in ('automatic', 'manual')),
    archived_at        timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);
create unique index clients_name_uq on clients (lower(name)) where archived_at is null;
create unique index clients_netbox_tenant_uq on clients (netbox_tenant_id) where netbox_tenant_id is not null;

-- Audit trail of technician actions (who did what). Device/agent events live in activities.
create table audit_log (
    id          bigint generated always as identity primary key,
    ts          timestamptz not null default now(),
    user_id     bigint references users(id) on delete set null,
    user_name   text,
    client_id   bigint references clients(id) on delete set null,
    action      text not null,                  -- create, update, delete, archive, view_secret, login, run, ...
    entity_type text not null,
    entity_id   text,
    summary     text not null default '',
    ip          text,
    meta        jsonb
);
create index audit_log_ts_idx on audit_log (ts desc);
create index audit_log_client_idx on audit_log (client_id, ts desc);
create index audit_log_entity_idx on audit_log (entity_type, entity_id);
