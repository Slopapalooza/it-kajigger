-- JIT admin security re-review fixes (docs/api/jit.md).

-- A rule revision that names catalog items is bound to their content (kind, adapter, allowed) as approved:
-- {"c-3": "<sha256 hex of the item's canonical content>"}. Editing an item takes such a rule out of force.
alter table jit_rule_revisions add column if not exists item_hashes jsonb;

-- Chain verification points become append-only too: every verification adds a row (incremental or full).
drop table if exists jit_chain_checkpoints;
create table jit_chain_verifications (
    id          bigint generated always as identity primary key,
    device_id   bigint not null,
    seq         bigint not null,
    hash        text not null,
    full_check  boolean not null,
    ok          boolean not null,
    verified_at timestamptz not null default now()
);
create index jit_chain_verifications_device_idx on jit_chain_verifications (device_id, id desc);
create trigger jit_chain_verifications_no_change before update or delete on jit_chain_verifications
    for each row execute function jit_events_append_only();
create trigger jit_chain_verifications_no_truncate before truncate on jit_chain_verifications
    for each statement execute function jit_events_append_only();

-- VirusTotal lookups a technician asked for count against a per-user daily cap.
alter table jit_vt_calls add column if not exists user_id bigint;
