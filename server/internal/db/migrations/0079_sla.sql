-- Service level agreements: business-hours calendars, SLA policies with first response and resolution targets by
-- priority, a policy per client (or the default), and each ticket's due times and breach flags.

create table business_calendars (
    id         bigint generated always as identity primary key,
    name       text not null,
    timezone   text not null default 'UTC',
    -- {"mon": [["08:00","17:00"]], ...}; days not listed are closed. No hours at all means 24x7.
    hours      jsonb not null default '{}',
    holidays   date[] not null default '{}',
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

insert into business_calendars (name, timezone, hours) values ('Business hours', 'UTC',
    '{"mon":[["08:00","17:00"]],"tue":[["08:00","17:00"]],"wed":[["08:00","17:00"]],"thu":[["08:00","17:00"]],"fri":[["08:00","17:00"]]}');

create table sla_policies (
    id                bigint generated always as identity primary key,
    name              text not null,
    description       text,
    calendar_id       bigint references business_calendars(id) on delete set null,   -- null = 24x7
    -- Targets in business minutes; null = no target for that priority.
    response_low      integer, response_medium integer, response_high integer, response_critical integer,
    resolve_low       integer, resolve_medium  integer, resolve_high  integer, resolve_critical  integer,
    -- Time on hold (waiting on the client) does not count toward resolution.
    pause_on_hold     boolean not null default true,
    -- Told when a target is missed, besides the assignee.
    escalate_to       text[] not null default '{}',
    is_default        boolean not null default false,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now()
);
create unique index sla_policies_default_uq on sla_policies (is_default) where is_default;
create unique index sla_policies_name_uq on sla_policies (lower(name));

insert into sla_policies (name, description, calendar_id, response_low, response_medium, response_high, response_critical,
    resolve_low, resolve_medium, resolve_high, resolve_critical)
select 'Standard', 'Business hours, Monday to Friday.', id,
    480, 240, 60, 30, 5 * 540, 3 * 540, 540, 240
from business_calendars where name = 'Business hours';

alter table clients add column sla_policy_id bigint references sla_policies(id) on delete set null;

alter table tickets
    add column sla_policy_id         bigint references sla_policies(id) on delete set null,
    add column response_due_at       timestamptz,
    add column resolve_due_at        timestamptz,
    add column sla_paused_at         timestamptz,
    add column sla_paused_minutes    integer not null default 0,
    add column sla_response_breached boolean not null default false,
    add column sla_resolve_breached  boolean not null default false;
create index tickets_resolve_due_idx on tickets (resolve_due_at) where status not in ('resolved', 'closed');
create index tickets_response_due_idx on tickets (response_due_at) where first_response_at is null and status not in ('resolved', 'closed');
