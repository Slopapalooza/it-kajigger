-- Why a Windows update failed on a device, and the repairs that were tried (internal/rmm/update_failures.go,
-- update_repairs.go). The times ending in _at below that come from the device are by its own clock.
alter table device_patches
    add column failure_code     text,         -- 0xC19001E1
    add column failure_evidence jsonb,        -- what the device found about it
    add column failure_at       timestamptz,  -- device clock: when it last failed
    add column failure_times    int,          -- how often it failed since it was last installed
    add column failure_first_at timestamptz,  -- device clock
    add column result_at        timestamptz,  -- device clock: when our last install of it ended, or the last failure counted
    add column await_restart    boolean not null default false; -- installed, and a restart has to finish it

-- Failures recorded so far have Windows' code as a signed number, some in scientific notation: (-1.047526943e+09).
update device_patches p set
    failure_code = case when x.n <> 0 then '0x' || upper(lpad(to_hex(x.n & 4294967295), 8, '0')) end,
    failure_at = p.last_failed_at,
    error = 'Installation failed' || case when x.n <> 0 then ' (0x' || upper(lpad(to_hex(x.n & 4294967295), 8, '0')) || ')' else '' end
from (select id, substring(error from '\((-?[0-9]+(?:\.[0-9]+)?(?:e\+[0-9]+)?)\)$')::numeric::bigint as n from device_patches
      where kind = 'os' and status = 'failed' and error ~ '^Installation failed \(-?[0-9]{1,12}(\.[0-9]{1,12})?(e\+[0-9]{1,2})?\)$') x
where p.id = x.id;

create table update_repairs (
    id             bigint generated always as identity primary key,
    device_id      bigint not null references devices(id) on delete cascade,
    update_id      text not null,
    title          text not null,
    repair         text not null check (repair in ('reset_update_files', 'repair_system_files', 'free_disk_space', 'restart')),
    cause          text not null default '',   -- key of the cause it is for (update_causes.go)
    source         text not null check (source in ('manual', 'policy')),
    created_by     bigint references users(id) on delete set null,
    created_name   text not null default '',
    then_install   boolean not null default false,
    -- running: its job is queued or runs. restarting: the restart is scheduled.
    status         text not null default 'running' check (status in ('running', 'restarting', 'success', 'failed')),
    error          text,
    job_id         bigint references jobs(id) on delete set null,
    install_job_id bigint references jobs(id) on delete set null,
    created_at     timestamptz not null default now(),
    restart_from   timestamptz,                -- a start of Windows after this is the one it waits for
    give_up_at     timestamptz,
    finished_at    timestamptz
);
create index update_repairs_device_idx on update_repairs (device_id, update_id, created_at);
-- One repair at a time on a device.
create unique index update_repairs_active_idx on update_repairs (device_id) where status in ('running', 'restarting');
