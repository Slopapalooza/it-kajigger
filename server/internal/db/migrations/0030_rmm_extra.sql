-- RMM additions: job timeouts and structured results, saved device groups.

alter table jobs add column timeout_seconds integer not null default 900;
alter table jobs add column result jsonb;

-- A saved device search (dynamic group): membership is whatever matches the filters right now.
create table device_groups (
    id          bigint generated always as identity primary key,
    name        text not null,
    description text,
    filters     jsonb not null default '{}',     -- the query parameters of GET /rmm/devices
    shared      boolean not null default true,
    created_by  bigint references users(id) on delete set null,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create unique index device_groups_name_uq on device_groups (lower(name));
