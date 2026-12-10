-- JIT admin design v2, server policy and capabilities (docs/jit-admin.md D26, D29, D30; plan workstream WS2).

-- Capability reports (D26). capabilities_rev rises each time what a broker reports changes; the history keeps every
-- version with the route changes it made.
alter table jit_brokers add column if not exists capabilities_rev bigint not null default 0;

create table if not exists jit_capability_history (
    id           bigint generated always as identity primary key,
    device_id    bigint not null references devices(id) on delete cascade,
    rev          bigint not null,                       -- jit_brokers.capabilities_rev of this version
    v            integer not null,                      -- 1: a contract 1 flat report, mapped; 2: capabilities v2
    capabilities jsonb not null,                        -- the report as v2 (a contract 1 report mapped)
    changes      jsonb not null default '[]',           -- [{route, from, to, reason}] against the previous version
    created_at   timestamptz not null default now()
);
create index if not exists jit_capability_history_device_idx on jit_capability_history (device_id, id desc);

-- Rules list the routes they cover (D29).
alter table jit_rule_revisions add column if not exists routes text[] not null default '{}';
alter table jit_rule_revisions drop constraint if exists jit_rule_revisions_routes_check;
alter table jit_rule_revisions add constraint jit_rule_revisions_routes_check
    check (routes <@ array['fixed_task', 'managed_launch', 'native_uac', 'technician_login']::text[]);

-- Existing revisions keep the routes their kind covers today and never gain native_uac (plan decision U18): app and
-- techmode_launch cover managed_launch, task covers fixed_task. The body carries the same list.
update jit_rule_revisions set routes = case kind when 'task' then array['fixed_task']::text[] else array['managed_launch']::text[] end
    where cardinality(routes) = 0 and not (body ? 'routes');
update jit_rule_revisions set routes = coalesce(array(select jsonb_array_elements_text(body -> 'routes')), '{}')
    where body ? 'routes' and jsonb_typeof(body -> 'routes') = 'array';
update jit_rule_revisions set body = jsonb_set(body, '{routes}', to_jsonb(routes)) where not (body ? 'routes');

-- The conflict outcome and its setting are retired (D29).
update jit_settings set body = body - 'conflict_result' where body ? 'conflict_result';

-- A rule drafted from a request is a pilot (D29): out of force after pilot_until unless a later revision was approved
-- and published, which clears it. A field of the rule, never of a revision's body; only the server sets it.
-- pilot_expired_at records that the end was reported (event rule.pilot_expired, once).
alter table jit_rules add column if not exists pilot_until timestamptz;
alter table jit_rules add column if not exists pilot_expired_at timestamptz;
create index if not exists jit_rules_pilot_idx on jit_rules (pilot_until) where pilot_until is not null;
update jit_rule_revisions set body = body - 'pilot_until' where body ? 'pilot_until';
