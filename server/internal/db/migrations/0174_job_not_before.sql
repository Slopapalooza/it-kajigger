-- A job that waits its turn: Chocolatey jobs from devices behind one public address start a little apart
-- (rmm/choco_pacing.go). Null: send as soon as the device is connected.
alter table jobs add column not_before timestamptz;
create index jobs_held_idx on jobs (not_before) where status = 'queued' and not_before is not null;
