-- JIT admin security review 3 fixes (docs/api/jit.md).

-- Item content hashes now also cover the item's client and Technician Mode flag ("v2:" hashes). Bindings recorded with
-- the version 1 hash are marked once; at the next start the server replaces each version 1 hash that still matches
-- the item's content with the version 2 hash, and leaves any other (that rule stays out of force).
alter table jit_rule_revisions add column if not exists item_hashes_v1 boolean not null default false;
update jit_rule_revisions v set item_hashes_v1 = true
where v.item_hashes is not null and jsonb_typeof(v.item_hashes) = 'object'
    and exists (select 1 from jsonb_each_text(v.item_hashes) e where e.value not like 'v2:%');
create index if not exists jit_rule_revisions_v1_idx on jit_rule_revisions (rule_id) where item_hashes_v1;
