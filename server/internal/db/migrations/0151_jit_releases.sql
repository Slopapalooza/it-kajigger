-- JIT admin module (docs/jit-admin.md D1, section 4.1): its three programs are published like agent builds and
-- installed by the agent from the policy's "jit" key.
alter table agent_releases drop constraint if exists agent_releases_component_check;
alter table agent_releases add constraint agent_releases_component_check
    check (component in ('agent', 'tray', 'remote', 'viewer', 'jit_broker', 'jit_ui', 'jit_credprov'));

-- What the agent last reported about the module (the "jit" inventory section); null until it has.
alter table devices add column if not exists jit jsonb;
alter table devices add column if not exists jit_reported_at timestamptz;
