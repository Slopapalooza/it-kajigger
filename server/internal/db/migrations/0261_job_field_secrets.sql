-- Whether a script job gets the device's and client's secret custom field values (review A2-33). Saved scripts do
-- (scheduled tasks, policy scripts, checks); ad hoc code does only when the technician who started it may reveal
-- secrets. Jobs queued before this keep getting them.
alter table jobs add column if not exists field_secrets boolean not null default true;
