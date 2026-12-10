-- JIT design v2 (WS1): the native route hold (gate review's rerun ruling; docs/jit-admin.md section 11.5 and
-- delegation item 68; docs/api/jit.md "Native route hold").
--
-- A native_mismatch (the first process started with a released administrator credential was not the file the broker
-- held) holds the device's native route: native requests from it are denied (native_route_held), no native_release
-- grant is issued to it, and its waiting native requests cannot be approved, until a technician with jit.security
-- clears the hold with a note. One open hold per device; a cleared hold keeps its row, who cleared it, and the note.

create table if not exists jit_native_holds (
    id              bigint generated always as identity primary key,
    device_id       bigint not null references devices(id) on delete cascade,
    client_id       bigint not null references clients(id) on delete cascade,
    reason          text not null default 'native_mismatch' check (reason in ('native_mismatch')),
    request_id      bigint references jit_requests(id) on delete set null,
    lease_uid       text,                      -- the lease whose first process did not match
    image           text,                      -- what ran: its path and SHA-256 as the broker reported them
    sha256          text,
    alert_key       text,                      -- the mismatch alert's condition key
    held_at         timestamptz not null default now(),
    cleared_at      timestamptz,
    cleared_by      bigint references users(id) on delete set null,
    cleared_by_name text,
    clear_note      text,
    check ((cleared_at is null) = (clear_note is null))
);

create unique index if not exists jit_native_holds_open on jit_native_holds (device_id) where cleared_at is null;
create index if not exists jit_native_holds_device on jit_native_holds (device_id, id desc);
