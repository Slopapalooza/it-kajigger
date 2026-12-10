-- Agreements: a client's recurring contract. Lines are a flat fee, a price per managed device, or a price per contact,
-- counted when each period is billed. An agreement can cover time: work of the covered types is not billed as time
-- and materials, up to the included hours of each period (unlimited when null); time beyond that is billed as usual.

create table agreements (
    id                    bigint generated always as identity primary key,
    client_id             bigint not null references clients(id) on delete cascade,
    name                  text not null,
    status                text not null default 'active' check (status in ('draft', 'active', 'ended')),
    starts_on             date not null default current_date,
    ends_on               date,
    frequency             text not null default 'monthly' check (frequency in ('monthly', 'quarterly', 'annual')),
    next_bill_on          date,      -- the start of the next period to bill (billed in advance)
    last_billed_on        date,
    auto_send             boolean not null default false,
    autopay               boolean not null default false,
    covers_time           boolean not null default false,
    covered_work_type_ids bigint[] not null default '{}',   -- empty = every billable work type
    included_minutes      integer check (included_minutes is null or included_minutes >= 0),
    notes                 text,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),
    check (ends_on is null or ends_on >= starts_on)
);
create index agreements_client_idx on agreements (client_id);
create index agreements_due_idx on agreements (next_bill_on) where status = 'active';

create table agreement_items (
    id           bigint generated always as identity primary key,
    agreement_id bigint not null references agreements(id) on delete cascade,
    position     integer not null default 0,
    kind         text not null default 'fixed' check (kind in ('fixed', 'per_device', 'per_contact')),
    description  text not null,
    quantity     numeric(12, 3) not null default 1,        -- fixed lines only
    unit_price   numeric(12, 2) not null default 0,
    device_role  text not null default 'any' check (device_role in ('any', 'workstation', 'server')),
    product_id   bigint references products(id) on delete set null,
    tax_rate_id  bigint references tax_rates(id) on delete set null
);
create index agreement_items_agreement_idx on agreement_items (agreement_id, position);

alter table time_entries add column agreement_id bigint references agreements(id) on delete set null;
create index time_entries_agreement_idx on time_entries (agreement_id) where agreement_id is not null;
alter table invoices add column agreement_id bigint references agreements(id) on delete set null;
