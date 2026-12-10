-- Server self-update (docs/self-update.md): one row per update run. The updater reports progress in a file; the
-- server running at the time copies it here, so the history survives the restart and a rollback's restore.
create table update_runs (
    id                uuid primary key default gen_random_uuid(),
    from_version      text not null,
    to_version        text not null,
    -- requested, then the updater's states (release.State*): preparing, prepared, installing, verifying,
    -- succeeded, failed, rolling_back, rolled_back, rollback_failed, canceled
    state             text not null default 'requested',
    manifest          text not null,
    signature         text not null,
    notes_url         text not null default '',
    -- Release assets by file name (api and browser download URLs), for importing agent builds after success.
    assets            jsonb not null default '{}'::jsonb,
    requested_by      bigint references users(id) on delete set null,
    requested_by_name text not null default '',
    started_at        timestamptz not null default now(),
    install_at        timestamptz,
    finished_at       timestamptz,
    error             text not null default '',
    backup_dir        text not null default '',
    status            jsonb,
    agent_import      jsonb
);
create index update_runs_started on update_runs(started_at desc);
-- At most one run in progress.
create unique index update_runs_one_active on update_runs((true))
    where state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled');
