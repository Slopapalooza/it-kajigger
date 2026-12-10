-- A Ghost Shell ticket is optional audit metadata, never a condition for opening a workspace, so the policy setting
-- "require_ticket" is gone. Remove it from policies and device overrides so nothing shows a setting that does nothing.
update policies set config = config #- '{ghost,require_ticket}' where config->'ghost' ? 'require_ticket';
update devices set policy_overrides = policy_overrides #- '{ghost,require_ticket}' where policy_overrides->'ghost' ? 'require_ticket';
