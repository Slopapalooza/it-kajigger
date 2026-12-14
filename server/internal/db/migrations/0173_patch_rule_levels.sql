-- Auto approve rules by severity or category can do what a policy's approval settings do.
--
-- A severity can name a level and everything above it: "important+" is Important and Critical, and
-- "security:moderate+" is every security update from Moderate up. A rule saved before keeps naming one severity.
-- optional: the rule also approves optional and preview updates that a policy holds back.
-- defer_days: days after release before the rule's approval takes effect; null waits out each policy's deferral.
alter table patch_rules
    add column if not exists optional boolean not null default false,
    add column if not exists defer_days integer;

alter table patch_rules drop constraint if exists patch_rules_match_check;
alter table patch_rules
    add constraint patch_rules_match_check check (
        match_type = 'update'
        or (action = 'approve' and match_type = 'severity' and match ~ '^(critical|important|moderate|low|unspecified)\+?$')
        or (action = 'approve' and match_type = 'category' and match ~ ('^(security|critical_updates|rollups|updates|service_packs|feature_packs|upgrades|drivers|definitions|tools)'
            || '(:(critical|important|moderate|low|unspecified)\+?)?$'))),
    add constraint patch_rules_options_check check (
        (defer_days is null or defer_days between 0 and 365)
        and (match_type <> 'update' or (not optional and defer_days is null)));

-- Rules that approve the same updates with different options are different rules.
drop index if exists patch_rules_match_idx;
create unique index patch_rules_match_idx on patch_rules (action, match_type, lower(match), optional, coalesce(defer_days, -1));
