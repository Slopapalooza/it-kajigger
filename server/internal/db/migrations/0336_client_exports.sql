-- Client exports: an encrypted ZIP file with everything stored for a client, for the hand-off to another provider.
-- The file (DATA_DIR/exports) and the two keys that open it exist only while a row is 'ready'; the row itself stays
-- as the record of who exported what. See docs/plans/client-export.md.
create table client_exports (
    id               bigint generated always as identity primary key,
    client_id        bigint references clients(id) on delete set null,
    client_name      text not null,                -- kept so the record still says whose data it was
    status           text not null default 'queued'
                     check (status in ('queued', 'building', 'ready', 'failed', 'expired', 'deleted')),
    days             integer not null check (days between 1 and 30),   -- counted from ready_at
    include_notes    boolean not null default false,                   -- technicians' notes
    created_by       bigint references users(id) on delete set null,
    created_by_name  text not null,
    created_at       timestamptz not null default now(),
    attempts         integer not null default 0,
    heartbeat_at     timestamptz,                  -- while building; an old one means the server stopped
    ready_at         timestamptz,
    expires_at       timestamptz,
    ended_at         timestamptz,                  -- failed, expired, or deleted
    ended_by_name    text,                         -- null: the server
    error            text,
    warnings         text[] not null default '{}', -- what could not be included
    contents         jsonb not null default '{}',  -- counts per kind of record
    size             bigint,
    file_name        text,                         -- under DATA_DIR/exports
    zip_key_enc      bytea,
    vault_key_enc    bytea,
    downloads        integer not null default 0,
    last_download_at timestamptz,
    -- No file and no keys outlive the export.
    check (status = 'ready' or (file_name is null and zip_key_enc is null and vault_key_enc is null)),
    check (status <> 'ready' or (file_name is not null and zip_key_enc is not null and vault_key_enc is not null
                                 and ready_at is not null and expires_at is not null))
);

create index client_exports_client on client_exports(client_id, created_at desc);
create index client_exports_expiry on client_exports(expires_at) where status = 'ready';
-- One export at a time per client.
create unique index client_exports_one_running on client_exports(client_id) where status in ('queued', 'building');
