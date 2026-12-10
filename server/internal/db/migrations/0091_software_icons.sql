-- Program icons: the agent draws each program's own Windows icon (its DisplayIcon), reports the PNG's SHA-256 with the
-- software inventory, and uploads the icons the server asks for (docs/agent-protocol.md section 2.4). One row per
-- distinct icon for the whole server; rows no device uses are pruned.

create table software_icons (
    hash       text primary key check (hash ~ '^[0-9a-f]{64}$'),  -- SHA-256 of the PNG the agent sent
    png        bytea not null check (length(png) <= 32768),        -- re-encoded by the server
    created_at timestamptz not null default now()
);

alter table device_software add column icon_hash text check (icon_hash ~ '^[0-9a-f]{64}$');

create index device_software_icon_idx on device_software (icon_hash) where icon_hash is not null;
