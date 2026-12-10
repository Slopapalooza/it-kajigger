-- Code review pass 2 (rmm).
--
-- Indexes for the retention purge (internal/retention): each batch looks for the oldest rows by these columns. Device
-- metrics is append-only by time, so a BRIN index is enough and costs almost nothing on insert.
create index if not exists device_metrics_ts_brin on device_metrics using brin (ts);
create index if not exists jobs_created_idx on jobs (created_at);
create index if not exists alerts_resolved_idx on alerts (resolved_at) where status = 'resolved';
create index if not exists backup_runs_received_idx on backup_runs (received_at);
create index if not exists email_outbox_created_idx on email_outbox (created_at);

-- A rollout's failure limit counts failures since it started or was last resumed, not every failure it ever had.
alter table agent_rollouts add column failures_since timestamptz not null default now();
update agent_rollouts set failures_since = started_at;
