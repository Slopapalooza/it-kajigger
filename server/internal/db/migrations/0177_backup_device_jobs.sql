-- The jobs a backup product on a device has, as its report script last listed them (KJ-BACKUP-JOBS lines,
-- rmm/backup_jobs.go): the monitor form offers them as the job to watch. One row per device and product.
create table if not exists backup_device_jobs (
    device_id    bigint not null references devices(id) on delete cascade,
    product      text not null,
    jobs         jsonb not null default '[]',
    collected_at timestamptz not null default now(),
    primary key (device_id, product)
);

-- The job of a monitor's latest result, so a monitor that watches every job can say which one failed or warned.
alter table backup_monitors add column if not exists last_job text not null default '';
