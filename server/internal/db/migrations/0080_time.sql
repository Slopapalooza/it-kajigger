-- Time tracking: work types with their own rates, time entries (with or without a ticket) that billing reads instead
-- of reply minutes, and one running timer per technician.

create table work_types (
    id              bigint generated always as identity primary key,
    name            text not null,
    description     text,
    -- A fixed hourly rate, or (when null) the client's rate times rate_multiplier.
    rate            numeric(10, 2),
    rate_multiplier numeric(5, 2) not null default 1 check (rate_multiplier >= 0),
    billable        boolean not null default true,
    is_default      boolean not null default false,
    archived_at     timestamptz,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);
create unique index work_types_name_uq on work_types (lower(name)) where archived_at is null;
create unique index work_types_default_uq on work_types (is_default) where is_default;

insert into work_types (name, description, rate_multiplier, billable, is_default) values
    ('Remote support', 'Work done remotely during business hours.', 1, true, true),
    ('Onsite', 'Work at the client''s site.', 1, true, false),
    ('After hours', 'Evenings, weekends, and holidays.', 1.5, true, false),
    ('Travel', 'Travel to and from the client.', 1, true, false),
    ('Internal', 'Work that is never billed: training, meetings, admin.', 1, false, false);

create table time_entries (
    id           bigint generated always as identity primary key,
    user_id      bigint references users(id) on delete set null,
    user_name    text,
    ticket_id    bigint references tickets(id) on delete cascade,
    -- Only for time without a ticket; a ticket's time belongs to the ticket's client.
    client_id    bigint references clients(id) on delete cascade,
    reply_id     bigint unique references ticket_replies(id) on delete cascade,
    work_type_id bigint references work_types(id) on delete set null,
    started_at   timestamptz not null default now(),
    minutes      integer not null check (minutes between 1 and 10080),
    notes        text,
    billable     boolean not null default true,
    invoice_id   bigint references invoices(id) on delete set null,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    check (ticket_id is null or client_id is null)
);
create index time_entries_ticket_idx on time_entries (ticket_id);
create index time_entries_client_idx on time_entries (client_id) where client_id is not null;
create index time_entries_user_idx on time_entries (user_id, started_at desc);
create index time_entries_unbilled_idx on time_entries (ticket_id) where invoice_id is null and billable;
create index time_entries_invoice_idx on time_entries (invoice_id) where invoice_id is not null;

-- Reply minutes become time entries, keeping what was billed where.
insert into time_entries (user_id, user_name, ticket_id, reply_id, work_type_id, started_at, minutes, billable, invoice_id, created_at)
select r.author_user_id, r.author_name, r.ticket_id, r.id, (select id from work_types where is_default),
       r.created_at - make_interval(mins => r.minutes_worked), r.minutes_worked, true, r.invoice_id, r.created_at
from ticket_replies r where r.minutes_worked > 0;

-- Invoice time lines remember exactly which entries they bill.
alter table invoice_items add column time_entry_ids bigint[];
alter table invoice_items add column work_type_id bigint references work_types(id) on delete set null;
update invoice_items it set time_entry_ids = coalesce(
        (select array_agg(e.id) from time_entries e where e.invoice_id = it.invoice_id and e.ticket_id = it.ticket_id),
        -- A void invoice released its time; remember the time it had billed so reopening can take it back.
        (select array_agg(e.id) from time_entries e join invoices i on i.id = it.invoice_id
            where i.status = 'void' and e.ticket_id = it.ticket_id and e.invoice_id is null and e.created_at <= i.created_at))
where it.kind = 'time';

alter table ticket_replies drop column invoice_id;

create table timers (
    user_id      bigint primary key references users(id) on delete cascade,
    ticket_id    bigint references tickets(id) on delete cascade,
    client_id    bigint references clients(id) on delete cascade,
    work_type_id bigint references work_types(id) on delete set null,
    notes        text,
    started_at   timestamptz not null default now()
);
