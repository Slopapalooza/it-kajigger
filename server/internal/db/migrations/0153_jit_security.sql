-- JIT admin security review, batch 1 (docs/api/jit.md).

-- How a browser session was signed in: 'totp' or 'sso' when a second factor was used, null otherwise. Grant-producing
-- JIT actions that need two-factor sign-in (QR approval, starting Technician Mode) check it.
alter table sessions add column if not exists second_factor text check (second_factor is null or second_factor in ('totp', 'sso'));

-- Decisions and grants outlive the device and client they were about: no cascade deletes.
alter table jit_decisions alter column client_id drop not null, alter column device_id drop not null;
alter table jit_decisions drop constraint if exists jit_decisions_client_id_fkey,
    add constraint jit_decisions_client_id_fkey foreign key (client_id) references clients(id) on delete set null;
alter table jit_decisions drop constraint if exists jit_decisions_device_id_fkey,
    add constraint jit_decisions_device_id_fkey foreign key (device_id) references devices(id) on delete set null;
alter table jit_decisions drop constraint if exists jit_decisions_request_id_fkey,
    add constraint jit_decisions_request_id_fkey foreign key (request_id) references jit_requests(id) on delete set null;
alter table jit_decisions drop constraint if exists jit_decisions_techmode_id_fkey,
    add constraint jit_decisions_techmode_id_fkey foreign key (techmode_id) references jit_techmode_leases(id) on delete set null;
alter table jit_grants alter column client_id drop not null, alter column device_id drop not null;
alter table jit_grants drop constraint if exists jit_grants_client_id_fkey,
    add constraint jit_grants_client_id_fkey foreign key (client_id) references clients(id) on delete set null;
alter table jit_grants drop constraint if exists jit_grants_device_id_fkey,
    add constraint jit_grants_device_id_fkey foreign key (device_id) references devices(id) on delete set null;
alter table jit_grants drop constraint if exists jit_grants_decision_id_fkey,
    add constraint jit_grants_decision_id_fkey foreign key (decision_id) references jit_decisions(id) on delete restrict;

-- An idempotency key belongs to one request: reusing it on another request is a new decision, not a 500.
drop index if exists jit_decisions_idem_uq;
create unique index jit_decisions_idem_uq on jit_decisions (user_id, request_id, idempotency_key) where idempotency_key is not null;

-- The event trail cannot be truncated either.
drop trigger if exists jit_events_no_truncate on jit_events;
create trigger jit_events_no_truncate before truncate on jit_events for each statement execute function jit_events_append_only();

-- Broker keys a technician rejected (finding 7): a rejected key never becomes pending again.
alter table jit_brokers add column if not exists rejected_key_ids text[] not null default '{}';

-- Verified prefix of each device's chain: verification continues from here instead of reading the whole chain.
create table if not exists jit_chain_checkpoints (
    device_id   bigint primary key,
    seq         bigint not null,
    hash        text not null,
    verified_at timestamptz not null default now()
);

-- Server key rotation: the old key is "retiring" until every broker pinned the new one; the new key's row keeps the
-- rotation statement (signed by the old key) for brokers that reconnect later.
alter table jit_keys drop constraint if exists jit_keys_state_check;
alter table jit_keys add constraint jit_keys_state_check check (state in ('active', 'retiring', 'retired'));
alter table jit_keys add column if not exists rotate_statement bytea, add column if not exists rotate_signature bytea,
    add column if not exists replaces_key_id text;

-- VirusTotal: which client and device a lookup was for (sub-quotas), and digests that published rules and catalog
-- items name, which are looked up first.
alter table jit_vt_calls add column if not exists client_id bigint, add column if not exists device_id bigint;
create index if not exists jit_vt_calls_scope_idx on jit_vt_calls (client_id, device_id, at);
alter table jit_reputation add column if not exists priority boolean not null default false;

-- Catalog items no longer approve anything by themselves (coordinator decision D-a); the column stays, always false.
update jit_catalog_items set auto = false where auto;
