-- Approval by Windows Update category.
--
-- Windows Update offers some updates only on request: previews of the next cumulative update, and other optional
-- updates (its BrowseOnly flag). Agents report the flag; older agents leave it out, which reads as false.
alter table device_patches add column if not exists optional boolean not null default false;

-- Auto approve rules can name a category, alone ("rollups") or with a severity ("security:important"), beside the
-- severity rules. Every check on patch_rules is replaced by name, whatever the names Postgres gave the old ones.
do $$
declare c text;
begin
    for c in select conname from pg_constraint where conrelid = 'patch_rules'::regclass and contype = 'c' loop
        execute format('alter table patch_rules drop constraint %I', c);
    end loop;
end $$;
alter table patch_rules
    add constraint patch_rules_action_check check (action in ('approve', 'reject')),
    add constraint patch_rules_match_type_check check (match_type in ('update', 'severity', 'category')),
    add constraint patch_rules_kind_check check (kind in ('os', 'software')),
    add constraint patch_rules_match_check check (
        match_type = 'update'
        or (action = 'approve' and match_type = 'severity' and match in ('critical', 'important', 'moderate', 'low', 'unspecified'))
        or (action = 'approve' and match_type = 'category' and match ~ ('^(security|critical_updates|rollups|updates|service_packs|feature_packs|upgrades|drivers|definitions|tools)'
            || '(:(critical|important|moderate|low|unspecified))?$')));
