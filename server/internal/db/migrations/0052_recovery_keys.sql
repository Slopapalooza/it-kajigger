-- Disk encryption status per device, and BitLocker recovery keys held in escrow.

alter table devices
    add column encryption    jsonb not null default '{}',   -- volumes as last reported (never the recovery passwords)
    add column encryption_at timestamptz;

-- One row per recovery password ever reported. A key stays after its protector is removed from the volume
-- (active = false) and after the device record is deleted (device_id = null): a disk that was imaged or pulled
-- before either happened can still ask for it. The password is sealed with the server master key.
create table recovery_keys (
    id            bigint generated always as identity primary key,
    device_id     bigint references devices(id) on delete set null,
    client_id     bigint references clients(id) on delete set null,
    device_name   text not null,                -- kept so the key can be found without the device record
    serial        text,
    mount_point   text not null,
    volume_label  text,
    volume_type   text,
    protector_id  text not null,                -- the "Key ID" on the recovery screen: uppercase, no braces
    password_enc  bytea not null,
    active        boolean not null default true,   -- still a protector on the volume at the last report
    first_seen_at timestamptz not null default now(),
    last_seen_at  timestamptz not null default now(),
    unique (device_id, protector_id)
);
create index recovery_keys_protector_idx on recovery_keys (protector_id text_pattern_ops);
create index recovery_keys_client_idx on recovery_keys (client_id);
