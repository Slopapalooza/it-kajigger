-- The jobs a backup monitor has heard from, each with its own latest state (rmm/backup_state.go): a monitor that takes
-- several jobs is as healthy as its worst one. Results that name no job share one row (job ''). Where a message also
-- says which task, plan, or computer a result is from, that is the row's part, and two parts of one name are two jobs.
create table backup_monitor_jobs (
    id                   bigint generated always as identity primary key,
    monitor_id           bigint not null references backup_monitors(id) on delete cascade,
    job                  text not null default '',     -- as its latest result named it; case does not matter
    part                 text,                         -- what tells jobs with one name apart; null: not known yet, read from
                                                       -- the job's last result when the next one arrives
    channel              text not null default '',     -- how the results that named the row arrived
    last_status          text not null check (last_status in ('success', 'warning', 'failed', 'running')),
    last_result_at       timestamptz,
    last_success_at      timestamptz,
    last_message         text not null default '',
    last_size_bytes      bigint,
    consecutive_failures integer not null default 0,
    untimed              boolean not null default false, -- the latest result is a failure without a time: what the product has
                                                       -- on record (a database without a backup), not a run that failed
    schedule             jsonb,                        -- when this job's own result is due; null: not checked by itself
    removed_at           timestamptz,                  -- taken out by a technician; its next new result brings it back
    created_at           timestamptz not null default now()
);
create unique index backup_monitor_jobs_uq on backup_monitor_jobs (monitor_id, lower(job), lower(coalesce(part, '')));

-- The part of the job a result was from; null for results from before parts were read.
alter table backup_runs add column part text;

-- Counts the changes to a monitor's jobs, so a health worked out from an older state is not stored.
alter table backup_monitors add column jobs_rev bigint not null default 0;

-- A monitor that names one job goes on from its own state.
insert into backup_monitor_jobs (monitor_id, job, last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures)
select id, btrim(job_match), last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures
from backup_monitors
where last_status is not null and btrim(job_match) <> '' and strpos(job_match, '*') = 0;

-- A monitor that takes several jobs starts from each job's newest result in its history: the job of the monitor's
-- latest result, and every job that reported within the last 8 days (which covers weekly jobs). An older job may be
-- long gone, and one that the collecting device no longer lists is; either is added by its next result.
with takes as (
    select id, consecutive_failures, agent_device_id,
        case source when 'veeam_br' then 'veeam backup & replication' when 'sql_server' then 'sql server' end as product,
        case when btrim(job_match) = '' then '%'
            else replace(replace(replace(replace(lower(btrim(job_match)), '\', '\\'), '%', '\%'), '_', '\_'), '*', '%') end as pattern
    from backup_monitors
    where btrim(job_match) = '' or strpos(job_match, '*') > 0
), runs as (
    select t.id as monitor_id, r.id, r.job, r.status, r.channel, r.message, r.size_bytes, r.received_at,
        least(coalesce(r.finished_at, r.received_at), r.received_at) as at,
        r.job = '' or lower(r.job) like t.pattern as taken -- not, when the job match was changed since
    from takes t join backup_runs r on r.monitor_id = t.id
    where r.status <> 'running'
), ranked as (
    select runs.*, row_number() over newest_first as n, count(*) filter (where status <> 'failed') over newest_first as good,
        row_number() over (partition by monitor_id order by at desc, id desc) as of_monitor
    from runs
    window newest_first as (partition by monitor_id, lower(job) order by at desc, id desc)
), totals as (
    select monitor_id, lower(job) as job_key, max(at) filter (where status in ('success', 'warning')) as success_at,
        count(*) filter (where status = 'failed' and good = 0) as failures,
        (array_agg(size_bytes order by n) filter (where size_bytes is not null))[1] as size_bytes
    from ranked
    group by 1, 2
)
insert into backup_monitor_jobs (monitor_id, job, last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures)
select r.monitor_id, r.job, r.status, r.at, x.success_at, r.message, x.size_bytes,
    -- An alert that is open now stays open: the monitor's own count goes on with the job that failed last.
    case when r.of_monitor = 1 and r.status = 'failed' then greatest(x.failures, t.consecutive_failures) else x.failures end
from ranked r
join totals x on x.monitor_id = r.monitor_id and x.job_key = lower(r.job)
join takes t on t.id = r.monitor_id
where r.n = 1 and (r.of_monitor = 1 or r.taken and r.at > now() - interval '8 days' and not exists (
    select 1 from backup_device_jobs d
    where r.channel = 'agent' and d.device_id = t.agent_device_id and lower(d.product) = t.product and d.collected_at > r.received_at
        and not exists (select 1 from jsonb_array_elements(d.jobs) l where lower(l ->> 'name') = lower(r.job))));

-- Its history is gone already (Settings > Data retention): its own state is all there is.
insert into backup_monitor_jobs (monitor_id, job, last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures)
select id, last_job, last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures
from backup_monitors m
where last_status is not null and last_result_at is not null and (btrim(job_match) = '' or strpos(job_match, '*') > 0)
    and not exists (select 1 from backup_runs r where r.monitor_id = m.id and r.status <> 'running');

-- A backup that is running now.
insert into backup_monitor_jobs (monitor_id, job, last_status, last_message)
select id, last_job, last_status, last_message
from backup_monitors
where last_status = 'running' and (btrim(job_match) = '' or strpos(job_match, '*') > 0)
on conflict (monitor_id, lower(job), lower(coalesce(part, ''))) do update set last_status = excluded.last_status, last_message = excluded.last_message
    where backup_monitor_jobs.last_status <> 'failed';

-- Databases that the SQL Server report lists without a backup.
update backup_monitor_jobs j set untimed = true
from backup_monitors m
where m.id = j.monitor_id and m.source = 'sql_server' and j.last_status = 'failed' and (
    select r.channel = 'agent' and r.finished_at is null from backup_runs r
    where r.monitor_id = j.monitor_id and lower(r.job) = lower(j.job) and r.status <> 'running'
    order by least(coalesce(r.finished_at, r.received_at), r.received_at) desc, r.id desc limit 1);

-- Failures in a row are counted per job: a monitor shows the highest count of its jobs.
update backup_monitors m set consecutive_failures = j.failures
from (select monitor_id, max(consecutive_failures) as failures from backup_monitor_jobs group by 1) j
where j.monitor_id = m.id and m.consecutive_failures <> j.failures;
