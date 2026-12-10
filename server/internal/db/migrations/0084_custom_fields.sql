-- Custom fields: typed values on devices and clients that technicians edit and scripts read and write.
create table custom_fields (
    id          bigint generated always as identity primary key,
    entity      text not null check (entity in ('device', 'client')),
    key         text not null check (key ~ '^[a-z][a-z0-9_]{0,62}$'),
    label       text not null,
    type        text not null default 'text'
                check (type in ('text', 'multiline', 'number', 'checkbox', 'date', 'select', 'url', 'secret')),
    options     text[] not null default '{}',
    description text not null default '',
    -- technicians: edit | read (shown, not editable) | hidden (automation only)
    technicians text not null default 'edit' check (technicians in ('edit', 'read', 'hidden')),
    -- scripts: none | read (environment variable) | read_write (also KJ-FIELD lines in the output)
    scripts     text not null default 'read_write' check (scripts in ('none', 'read', 'read_write')),
    sort_order  int not null default 0,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),
    unique (entity, key)
);

create table custom_field_values (
    field_id   bigint not null references custom_fields(id) on delete cascade,
    device_id  bigint references devices(id) on delete cascade,
    client_id  bigint references clients(id) on delete cascade,
    value      text,  -- normalized text; null for secrets
    value_enc  bytea, -- secrets, sealed with the vault
    source     text not null default 'technician', -- technician | script | api
    updated_by bigint references users(id) on delete set null,
    job_id     bigint,
    updated_at timestamptz not null default now(),
    check ((device_id is null) <> (client_id is null))
);
create unique index custom_field_values_device on custom_field_values(field_id, device_id) where device_id is not null;
create unique index custom_field_values_client on custom_field_values(field_id, client_id) where client_id is not null;
create index custom_field_values_device_id on custom_field_values(device_id) where device_id is not null;
create index custom_field_values_client_id on custom_field_values(client_id) where client_id is not null;
