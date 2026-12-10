-- JIT admin: turning admin access off (docs/jit-admin.md D3, sections 4.1 and 4.3).

-- A broker removed because its device's policy turned admin access off retires its key first. The record keeps the
-- retired key until the next registration: the retired key itself returns the record to approved, and a new key is
-- trusted on first use while the policy turns admin access on and first_use_after_retire is set. That flag is set
-- when a retire is accepted and cleared when a technician rejects a key held on a retired record, so a rejected
-- suspected clone does not re-arm trust on first use. retired_at stays set while a new key that arrived with the
-- policy off waits for a technician, so rejecting that key returns the record to retired.
alter table jit_brokers drop constraint if exists jit_brokers_state_check;
alter table jit_brokers add constraint jit_brokers_state_check check (state in ('approved', 'changed_pending', 'revoked', 'retired'));
alter table jit_brokers add column if not exists retired_at timestamptz;
alter table jit_brokers add column if not exists first_use_after_retire boolean not null default false;
