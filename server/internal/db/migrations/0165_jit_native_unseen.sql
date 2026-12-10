-- JIT design v2 (WS1): the floor for native_first_process_unseen (the coordinator's decision on the Fable verification
-- of WS3; docs/jit-admin.md section 11.5).
--
-- A program started from a Windows prompt whose first process the broker did not see may be a decoy written to exit
-- before the process watch opens it. Each such warning raises a major alert; a second one on the same device within 7
-- days holds the device's native route with the reason first_process_unseen_repeated, cleared as a mismatch hold is.
-- jit_native_unseen records each warning once per lease, so a resent warning is not counted twice.

alter table jit_native_holds drop constraint if exists jit_native_holds_reason_check;
alter table jit_native_holds add constraint jit_native_holds_reason_check
    check (reason in ('native_mismatch', 'first_process_unseen_repeated'));

create table if not exists jit_native_unseen (
    id          bigint generated always as identity primary key,
    device_id   bigint not null references devices(id) on delete cascade,
    client_id   bigint not null references clients(id) on delete cascade,
    lease_uid   text,                      -- the lease the warning named; null when it named none (each such one counts)
    request_id  bigint references jit_requests(id) on delete set null,
    seen_at     timestamptz not null default now()
);

create unique index if not exists jit_native_unseen_lease on jit_native_unseen (device_id, lease_uid) where lease_uid is not null;
create index if not exists jit_native_unseen_device on jit_native_unseen (device_id, seen_at desc);
