-- Per-device policy overrides: a partial policy config merged over the device's effective policy
-- (used for attack surface reduction rules on one machine, for example).
alter table devices add column policy_overrides jsonb not null default '{}';
