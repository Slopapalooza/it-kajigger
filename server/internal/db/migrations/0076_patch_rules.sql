-- Patch overrides become approval rules (Patching > Auto approve and Blocked). A rule approves or blocks one
-- update (by KB number, Windows update ID, or Chocolatey package ID), or approves every Windows update of one
-- severity. It applies everywhere (global) or to chosen policies and their child policies.
create table patch_rules (
    id         bigint generated always as identity primary key,
    action     text not null check (action in ('approve', 'reject')),
    match_type text not null default 'update' check (match_type in ('update', 'severity')),
    match      text not null,      -- update: KB number, update ID, or package ID; severity: critical|important|moderate|low|unspecified
    kind       text check (kind in ('os', 'software')),   -- what the update is, when known (display only)
    kb         text,               -- the update's KB number, when known (display only)
    title      text,               -- the update's title, when known (display only)
    global     boolean not null default true,
    note       text,
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    check (match_type = 'update' or (action = 'approve' and match in ('critical', 'important', 'moderate', 'low', 'unspecified')))
);
create unique index patch_rules_match_idx on patch_rules (action, match_type, lower(match));

-- The policies a non-global rule applies to. A rule whose policies were all deleted applies nowhere.
create table patch_rule_policies (
    rule_id   bigint not null references patch_rules(id) on delete cascade,
    policy_id bigint not null references policies(id) on delete cascade,
    primary key (rule_id, policy_id)
);
create index patch_rule_policies_policy_idx on patch_rule_policies (policy_id);

-- One rule per update and decision; overrides for the same update merge (global when any of them was).
insert into patch_rules (action, match, global, note, created_by, created_at, updated_at)
select action, min(match), bool_or(policy_id is null), string_agg(distinct note, '; '),
       (array_agg(created_by order by created_at))[1], min(created_at), max(created_at)
from patch_overrides group by action, lower(match);

insert into patch_rule_policies (rule_id, policy_id)
select distinct r.id, o.policy_id
from patch_overrides o join patch_rules r on r.action = o.action and lower(r.match) = lower(o.match)
where o.policy_id is not null and not r.global;

drop table patch_overrides;

update patch_rules r set (kind, kb, title) = (
    select p.kind, nullif(p.kb, ''), p.title from device_patches p
    where lower(p.update_id) = lower(r.match) or lower(p.kb) = lower(r.match)
    order by p.detected_at desc limit 1)
where exists (select 1 from device_patches p where lower(p.update_id) = lower(r.match) or lower(p.kb) = lower(r.match));

update device_patches set decided_by = 'rule' where decided_by = 'override';
